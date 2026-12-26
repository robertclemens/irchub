/* ca_certs.h - the one CA-certificate rule of the bot and the hub (2.5.7,
 * docs/plans/2026-12-22_tls_and_hardening_plan.md section 2).
 *
 * Byte-identical in ircbot and irchub (like elf_needs.[ch]); the Rust trees
 * carry the same rule.  Used by the bot's IRC TLS check, the bot's updater and
 * the hub's updater, so all three trust the same list:
 *
 *   1. SSL_CERT_FILE, when set, is the host's list.  An explicit choice: when
 *      it is unusable there is NO fallback (the check then fails closed or
 *      reads as unverified, and the log says why).
 *   2. Otherwise the host's list is the first of the usual bundle paths that
 *      is readable and holds at least one certificate.
 *      Then OpenSSL's compiled-in default file.
 *   3. Then CA_FALLBACK_FILE (below), when a build names one: a path to a root
 *      CA file, never bundled content.  Empty and unused in our builds.
 *   4. None usable: CA_SRC_NONE.  Every certificate check fails, the updater
 *      refuses HTTPS, one [WARN] line says so.  Nothing else stops: a program
 *      without a list still starts, links and talks plain IRC or tls=noverify.
 *      There is no list inside the program.
 *
 * The choice is made on first use and kept; use it from the main thread. */
#ifndef CA_CERTS_H
#define CA_CERTS_H

#include <stdbool.h>
#include <stddef.h>
#include <openssl/x509.h>
#ifdef HAVE_CURL
#include <curl/curl.h>
#endif

#define CA_PATH_MAX 256

/* A build-time pointer to a root CA file, tried after the host's paths; build
 * with -DCA_FALLBACK_FILE='"/path/roots.pem"'.  Empty: none. */
#ifndef CA_FALLBACK_FILE
#define CA_FALLBACK_FILE ""
#endif

typedef enum {
  CA_SRC_HOST = 0,      /* the host's list, path in .path                       */
  CA_SRC_EXPLICIT_BAD,  /* SSL_CERT_FILE is set and unusable: no fallback       */
  CA_SRC_NONE           /* no usable list on this host: nothing verifies        */
} ca_src_t;

typedef struct {
  ca_src_t src;
  char path[CA_PATH_MAX]; /* host file, or the unusable SSL_CERT_FILE */
  unsigned certs;         /* certificates in the chosen list (0 when bad) */
  char why[96];           /* CA_SRC_EXPLICIT_BAD: what is wrong with it   */
} ca_choice_t;

/* The process's choice, made on the first call. */
const ca_choice_t *ca_choice(void);

/* Add the chosen list to store; the number of certificates the store holds
 * afterwards.  Nothing for CA_SRC_EXPLICIT_BAD and CA_SRC_NONE.  Clears OpenSSL's error queue. */
unsigned ca_load_store(X509_STORE *store);

/* One line saying which list is in use ("[INFO] CA certificates: ..." or a
 * "[WARN] ..." for an unusable SSL_CERT_FILE or no list at all), no newline. */
const char *ca_describe(void);

/* The line goes to fn(ctx, line) once per process: at once when a logger is
 * registered and the choice is made, else when the second of the two happens.
 * A process that never registers one never logs. */
void ca_set_logger(void (*fn)(void *ctx, const char *line), void *ctx);

#ifdef HAVE_CURL
/* Point h at the chosen list: CURLOPT_CAINFO for the host's file.  Never curl's
 * own default file or directory: CURLOPT_CAPATH is a path that cannot exist.
 * Not OK (CA_SRC_NONE): the handle is pointed at a CAINFO path that cannot
 * exist, so the fetch fails whatever the caller does with the return value.
 * An unusable SSL_CERT_FILE is handed to curl as it is and fails the same
 * way.  Peer and host verification are the caller's and stay on. */
CURLcode ca_curl_apply(CURL *h);
#endif

#endif /* CA_CERTS_H */
