/* ca_certs.c - the one CA-certificate rule.  See ca_certs.h. */
#include "ca_certs.h"

#include <openssl/err.h>
#include <openssl/x509_vfy.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The host's usual bundle paths: the bot's IRC list, the bot's and the hub's
 * updater list, joined. */
static const char *const k_bundles[] = {
    "/etc/ssl/certs/ca-certificates.crt",                /* Debian, Ubuntu, Alpine, Arch */
    "/etc/pki/tls/certs/ca-bundle.crt",                  /* RHEL, Rocky, Fedora          */
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", /* RHEL (extracted)             */
    "/etc/ssl/ca-bundle.pem",                            /* openSUSE                     */
    "/etc/ssl/cert.pem",                                 /* BSDs, macOS, Alpine          */
};

static ca_choice_t g_choice;
static bool g_made;
static char g_line[2 * CA_PATH_MAX + 256];
static void (*g_log_fn)(void *, const char *);
static void *g_log_ctx;
static bool g_logged;

static unsigned store_count(X509_STORE *s) {
  int n = sk_X509_OBJECT_num(X509_STORE_get0_objects(s));
  return n > 0 ? (unsigned)n : 0;
}

/* A file is usable when OpenSSL reads it and it adds at least one certificate. */
static unsigned file_certs(const char *path) {
  if (access(path, R_OK) != 0) return 0;
  X509_STORE *s = X509_STORE_new();
  if (!s) return 0;
  unsigned n = 0;
  if (X509_STORE_load_locations(s, path, NULL) == 1) n = store_count(s);
  X509_STORE_free(s);
  ERR_clear_error();
  return n;
}

static void flush_log(void) {
  if (g_logged || !g_made || !g_log_fn) return;
  g_logged = true;
  g_log_fn(g_log_ctx, ca_describe());
}

static void make_choice(void) {
  memset(&g_choice, 0, sizeof(g_choice));
  const char *env = getenv("SSL_CERT_FILE");
  if (env && *env) {
    /* the host's list by explicit choice: never replaced by another */
    snprintf(g_choice.path, sizeof(g_choice.path), "%s", env);
    if (strlen(env) >= sizeof(g_choice.path)) {
      g_choice.src = CA_SRC_EXPLICIT_BAD;
      snprintf(g_choice.why, sizeof(g_choice.why), "path too long");
    } else if (access(env, R_OK) != 0) {
      g_choice.src = CA_SRC_EXPLICIT_BAD;
      snprintf(g_choice.why, sizeof(g_choice.why), "cannot read it");
    } else if ((g_choice.certs = file_certs(env)) == 0) {
      g_choice.src = CA_SRC_EXPLICIT_BAD;
      snprintf(g_choice.why, sizeof(g_choice.why), "no certificates in it");
    } else {
      g_choice.src = CA_SRC_HOST;
    }
    g_made = true;
    return;
  }
  bool hooked = false;
#ifdef IRC_TEST_HOOKS
  /* tests only: a colon-separated list replaces the usual paths */
  const char *hl = getenv("CAS_TEST_HOSTLIST");
  if (hl) {
    hooked = true;
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", hl);
    for (char *save = NULL, *p = strtok_r(buf, ":", &save); p; p = strtok_r(NULL, ":", &save)) {
      unsigned n = file_certs(p);
      if (n && strlen(p) < sizeof(g_choice.path)) {
        g_choice.src = CA_SRC_HOST;
        snprintf(g_choice.path, sizeof(g_choice.path), "%s", p);
        g_choice.certs = n;
        g_made = true;
        return;
      }
    }
  }
#endif
  for (size_t i = 0; !hooked && i < sizeof(k_bundles) / sizeof(k_bundles[0]); i++) {
    unsigned n = file_certs(k_bundles[i]);
    if (n) {
      g_choice.src = CA_SRC_HOST;
      snprintf(g_choice.path, sizeof(g_choice.path), "%s", k_bundles[i]);
      g_choice.certs = n;
      g_made = true;
      return;
    }
  }
  /* OpenSSL's own compiled-in default file, for a host whose bundle is
   * elsewhere (a distro libssl knows its layout) */
  const char *def = hooked ? NULL : X509_get_default_cert_file();
  if (def && strlen(def) < sizeof(g_choice.path)) {
    unsigned n = file_certs(def);
    if (n) {
      g_choice.src = CA_SRC_HOST;
      snprintf(g_choice.path, sizeof(g_choice.path), "%s", def);
      g_choice.certs = n;
      g_made = true;
      return;
    }
  }
  /* a build's own pointer to a root CA file, last */
  const char *fb = CA_FALLBACK_FILE;
  if (*fb && strlen(fb) < sizeof(g_choice.path)) {
    unsigned n = file_certs(fb);
    if (n) {
      g_choice.src = CA_SRC_HOST;
      snprintf(g_choice.path, sizeof(g_choice.path), "%s", fb);
      g_choice.certs = n;
      g_made = true;
      return;
    }
  }
  g_choice.src = CA_SRC_NONE;
  g_made = true;
}

const ca_choice_t *ca_choice(void) {
  if (!g_made) make_choice();
  flush_log();
  return &g_choice;
}

const char *ca_describe(void) {
  const ca_choice_t *c = ca_choice();
  switch (c->src) {
  case CA_SRC_HOST:
    snprintf(g_line, sizeof(g_line), "[INFO] CA certificates: the host's list %s (%u certificates)",
             c->path, c->certs);
    break;
  case CA_SRC_EXPLICIT_BAD:
    snprintf(g_line, sizeof(g_line),
             "[WARN] CA certificates: SSL_CERT_FILE=%s is not usable (%s); no other list is used; "
             "fix it, then restart. Certificates will not verify and updates cannot be downloaded",
             c->path, c->why);
    break;
  default:
    snprintf(g_line, sizeof(g_line),
             "[WARN] CA certificates: no usable list on this host; install the ca-certificates "
             "package or set SSL_CERT_FILE, then restart. Certificates will not verify and updates "
             "cannot be downloaded");
    break;
  }
  return g_line;
}

void ca_set_logger(void (*fn)(void *ctx, const char *line), void *ctx) {
  g_log_fn = fn;
  g_log_ctx = ctx;
  flush_log();
}

unsigned ca_load_store(X509_STORE *store) {
  const ca_choice_t *c = ca_choice();
  if (c->src == CA_SRC_HOST) {
    (void)X509_STORE_load_locations(store, c->path, NULL);
    ERR_clear_error();
  }
  return store_count(store);
}

#ifdef HAVE_CURL
CURLcode ca_curl_apply(CURL *h) {
  const ca_choice_t *c = ca_choice();
  /* fail closed: with no CAPATH given curl would use its own default
   * directory, with no CAINFO its own default file; paths that cannot exist
   * make a missing list a failed fetch instead */
  (void)curl_easy_setopt(h, CURLOPT_CAPATH, "/nonexistent/ca-dir-unavailable");
  if (c->src == CA_SRC_NONE) {
    (void)curl_easy_setopt(h, CURLOPT_CAINFO, "/nonexistent/ca-list-unavailable");
    return CURLE_SSL_CACERT_BADFILE;
  }
  /* the host's file, or the unusable SSL_CERT_FILE (curl then fails) */
  CURLcode rc = curl_easy_setopt(h, CURLOPT_CAINFO, c->path);
  if (rc != CURLE_OK) (void)curl_easy_setopt(h, CURLOPT_CAINFO, "/nonexistent/ca-list-unavailable");
  return rc;
}
#endif /* HAVE_CURL */
