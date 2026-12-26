/* hub_resolve.c - the resolver thread for peer host names.  See
 * hub_resolve.h.  The thread's only inputs are names the core already
 * checked with hub_hostname_valid; its only outputs are canonical IP texts
 * (hub_sockaddr_ip) and a fixed error kind. */
#include "hub_resolve.h"
#include "utf8_cut.h"

#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum { JOB_FREE = 0, JOB_QUEUED, JOB_RUNNING, JOB_DONE };

typedef struct {
  int st;
  hub_resolve_result_t r;
} job_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static job_t g_jobs[HUB_RESOLVE_JOBS];
static uint64_t g_next_id;
static int g_started;

/* The FCrDNS cache (2.5.7 PL-2), under g_mu like the jobs. */
enum { FC_FREE = 0, FC_QUEUED, FC_RUNNING, FC_DONE };

typedef struct {
  int st;
  bool have;                     /* an answer is held (name may be "")    */
  bool changed;                  /* the answer changed: not yet taken     */
  char ip[HUB_IP_TEXT_MAX];      /* canonical                              */
  char name[HUB_ADDR_MAX];       /* confirmed name, "" = none              */
  time_t at;                     /* answered                               */
  time_t used;                   /* last asked (eviction)                  */
} fc_t;

static fc_t g_fc[HUB_FCRDNS_CACHE];
static int g_fc_running;

static int start_thread(void);

static int lookup(const char *name, hub_resolve_result_t *out) {
  out->n = 0;
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  int rc = getaddrinfo(name, NULL, &hints, &res);
  if (rc != 0) {
    out->err = rc == EAI_NONAME
#ifdef EAI_NODATA
                       || rc == EAI_NODATA
#endif
                   ? HUB_RESOLVE_NOHOST
               : rc == EAI_AGAIN ? HUB_RESOLVE_AGAIN
                                 : HUB_RESOLVE_FAIL;
    return out->err;
  }
  for (const struct addrinfo *a = res; a && out->n < HUB_RESOLVE_MAX; a = a->ai_next) {
    if ((a->ai_family != AF_INET && a->ai_family != AF_INET6) || !a->ai_addr ||
        a->ai_addrlen > sizeof(struct sockaddr_storage))
      continue;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    memcpy(&ss, a->ai_addr, a->ai_addrlen);
    char ip[HUB_IP_TEXT_MAX];
    if (!hub_sockaddr_ip(&ss, ip, sizeof(ip))) continue;
    bool dup = false;
    for (int k = 0; k < out->n && !dup; k++) dup = strcmp(out->addr[k], ip) == 0;
    if (!dup) usnprintf(out->addr[out->n++], HUB_IP_TEXT_MAX, "%s", ip);
  }
  freeaddrinfo(res);
  out->err = out->n > 0 ? HUB_RESOLVE_OK : HUB_RESOLVE_NOHOST;
  return out->err;
}

/* A lookup that did not get an answer (DNS down) is no answer about the name. */
static bool dns_temporary(int rc) { return rc == EAI_AGAIN || rc == EAI_FAIL || rc == EAI_SYSTEM; }

/* The PTR name of ip, kept only when it is a valid host name whose forward
 * lookup holds ip itself; "" otherwise.  False when DNS gave no answer at all
 * (temporary failure): the caller keeps what it held.  Runs on a resolver
 * thread. */
static bool fcrdns(const char *ip, char *out, size_t cap) {
  out[0] = '\0';
  struct sockaddr_storage ss;
  socklen_t sl = 0;
  if (!hub_sockaddr_from_ip(ip, 0, &ss, &sl)) return true;
  char host[1025]; /* NI_MAXHOST (not exposed under _POSIX_C_SOURCE) */
  int rc = getnameinfo((const struct sockaddr *)&ss, sl, host, sizeof(host), NULL, 0, NI_NAMEREQD);
  if (rc != 0) return !dns_temporary(rc);
  host[sizeof(host) - 1] = '\0';
  size_t n = strnlen(host, sizeof(host));
  if (n > 0 && host[n - 1] == '.') host[--n] = '\0'; /* one root dot */
  for (size_t i = 0; i < n; i++)
    if (host[i] >= 'A' && host[i] <= 'Z') host[i] = (char)(host[i] - 'A' + 'a');
  /* a DNS answer is hostile too: only a plain LDH name is looked at */
  if (n >= cap || !hub_hostname_valid(host)) return true;
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  rc = getaddrinfo(host, NULL, &hints, &res);
  if (rc != 0) return !dns_temporary(rc);
  bool ok = false;
  int seen = 0;
  for (const struct addrinfo *a = res; a && !ok && seen < 64; a = a->ai_next, seen++) {
    if ((a->ai_family != AF_INET && a->ai_family != AF_INET6) || !a->ai_addr ||
        a->ai_addrlen > sizeof(struct sockaddr_storage))
      continue;
    struct sockaddr_storage fs;
    memset(&fs, 0, sizeof(fs));
    memcpy(&fs, a->ai_addr, a->ai_addrlen);
    char got[HUB_IP_TEXT_MAX];
    ok = hub_sockaddr_ip(&fs, got, sizeof(got)) && strcmp(got, ip) == 0;
  }
  freeaddrinfo(res);
  if (ok) usnprintf(out, cap, "%s", host);
  return true;
}

/* Under g_mu: take a lookup's result.  Not answered (DNS down): the held name
 * stands, `changed` is left alone, and it is asked again after a miss's wait. */
static void fc_store(fc_t *f, bool answered, const char *name, time_t now) {
  if (answered) {
    if (strcmp(f->name, name) != 0) f->changed = true; /* a first "" is no change */
    usnprintf(f->name, sizeof(f->name), "%s", name);
  } else if (f->name[0]) {
    now -= HUB_FCRDNS_TTL - HUB_FCRDNS_NEG_TTL;
  }
  f->have = true;
  f->at = now;
}

static void *resolver_main(void *arg) {
  (void)arg;
  for (;;) {
    pthread_mutex_lock(&g_mu);
    job_t *j = NULL;
    fc_t *f = NULL;
    while (!j && !f) {
      /* peer dials and console adds first; FCrDNS leaves one thread free */
      for (int i = 0; i < HUB_RESOLVE_JOBS && !j; i++)
        if (g_jobs[i].st == JOB_QUEUED) j = &g_jobs[i];
      for (int i = 0; !j && g_fc_running < g_started - 1 && i < HUB_FCRDNS_CACHE && !f; i++)
        if (g_fc[i].st == FC_QUEUED) f = &g_fc[i];
      if (!j && !f) pthread_cond_wait(&g_cv, &g_mu);
    }
    if (f) {
      f->st = FC_RUNNING;
      g_fc_running++;
      char ip[HUB_IP_TEXT_MAX];
      usnprintf(ip, sizeof(ip), "%s", f->ip);
      pthread_mutex_unlock(&g_mu);

      char name[HUB_ADDR_MAX];
      bool answered = fcrdns(ip, name, sizeof(name));

      pthread_mutex_lock(&g_mu);
      g_fc_running--;
      /* the entry stays this ip's while it runs: eviction takes FC_DONE only */
      fc_store(f, answered, name, time(NULL));
      f->st = FC_DONE;
      pthread_cond_broadcast(&g_cv); /* a waiting FCrDNS lookup may run now */
      pthread_mutex_unlock(&g_mu);
      continue;
    }
    if (!j) { /* never: the wait above ends with one of the two */
      pthread_mutex_unlock(&g_mu);
      continue;
    }
    j->st = JOB_RUNNING;
    char name[HUB_ADDR_MAX];
    usnprintf(name, sizeof(name), "%s", j->r.name);
    pthread_mutex_unlock(&g_mu);

    hub_resolve_result_t r;
    memset(&r, 0, sizeof(r));
    lookup(name, &r);

    pthread_mutex_lock(&g_mu);
    j->r.err = r.err;
    j->r.n = r.n;
    memcpy(j->r.addr, r.addr, sizeof(r.addr));
    j->st = JOB_DONE;
    pthread_mutex_unlock(&g_mu);
  }
  return NULL;
}

/* Started with every signal blocked, so SIGTERM / SIGHUP stay the main
 * thread's (they interrupt its select()). */
static int start_thread(void) {
  sigset_t all, old;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &old);
  /* RS-1: a few threads, so one name whose DNS never answers (up to ~30 s in
   * getaddrinfo) does not hold up every other peer's lookup. */
  int started = 0;
  for (int k = 0; k < HUB_RESOLVE_THREADS; k++) {
    pthread_t t;
    if (pthread_create(&t, NULL, resolver_main, NULL) != 0) break;
    pthread_detach(t);
    started++;
  }
  pthread_sigmask(SIG_SETMASK, &old, NULL);
  return started;
}

uint64_t hub_resolve_start(const char *name) {
  if (!hub_hostname_valid(name)) return 0;
  pthread_mutex_lock(&g_mu);
  uint64_t id = 0;
  if (!g_started) g_started = start_thread();
  for (int i = 0; g_started && i < HUB_RESOLVE_JOBS; i++) {
    if (g_jobs[i].st != JOB_FREE) continue;
    memset(&g_jobs[i].r, 0, sizeof(g_jobs[i].r));
    id = ++g_next_id;
    g_jobs[i].r.id = id;
    usnprintf(g_jobs[i].r.name, sizeof(g_jobs[i].r.name), "%s", name);
    g_jobs[i].st = JOB_QUEUED;
    pthread_cond_signal(&g_cv);
    break;
  }
  pthread_mutex_unlock(&g_mu);
  return id;
}

bool hub_resolve_take(hub_resolve_result_t *out) {
  bool got = false;
  pthread_mutex_lock(&g_mu);
  for (int i = 0; i < HUB_RESOLVE_JOBS && !got; i++) {
    if (g_jobs[i].st != JOB_DONE) continue;
    *out = g_jobs[i].r;
    g_jobs[i].st = JOB_FREE;
    got = true;
  }
  pthread_mutex_unlock(&g_mu);
  return got;
}

int hub_resolve_now(const char *name, hub_resolve_result_t *out) {
  memset(out, 0, sizeof(*out));
  if (!hub_hostname_valid(name)) return out->err = HUB_RESOLVE_NOHOST;
  usnprintf(out->name, sizeof(out->name), "%s", name);
  return lookup(name, out);
}

/* Under g_mu: queue f's lookup, starting the threads if need be. */
static void fc_queue(fc_t *f) {
  if (!g_started) g_started = start_thread();
  if (g_started < 2) return;
  f->st = FC_QUEUED;
  pthread_cond_signal(&g_cv);
}

bool hub_fcrdns_name(const char *ip, char *out, size_t cap, time_t now) {
  if (cap) out[0] = '\0';
  char canon[HUB_IP_TEXT_MAX];
  if (!ip || strnlen(ip, HUB_IP_INPUT_MAX) >= HUB_IP_INPUT_MAX ||
      !hub_ip_canon(ip, canon, sizeof(canon)))
    return false;
  pthread_mutex_lock(&g_mu);
  fc_t *f = NULL, *spare = NULL;
  for (int i = 0; i < HUB_FCRDNS_CACHE && !f; i++) {
    fc_t *e = &g_fc[i];
    if (e->st != FC_FREE && strcmp(e->ip, canon) == 0) {
      f = e;
    } else if (e->st == FC_FREE) {
      if (!spare || spare->st != FC_FREE) spare = e;
    } else if (e->st == FC_DONE && (!spare || (spare->st == FC_DONE && e->used < spare->used))) {
      spare = e; /* least recently asked answer: evicted when full */
    }
  }
  if (!f && spare) {
    memset(spare, 0, sizeof(*spare));
    usnprintf(spare->ip, sizeof(spare->ip), "%s", canon);
    f = spare;
    fc_queue(f);
    if (f->st != FC_QUEUED) f->st = FC_FREE; /* no thread: asked again later */
  } else if (f && f->st == FC_DONE &&
             (now < f->at || now - f->at >= (f->name[0] ? HUB_FCRDNS_TTL : HUB_FCRDNS_NEG_TTL))) {
    fc_queue(f); /* stale: refreshed, the old answer stands meanwhile */
    if (f->st != FC_QUEUED) f->st = FC_DONE;
  }
  bool got = false;
  if (f && f->st != FC_FREE) {
    f->used = now;
    if (f->have && f->name[0] && cap) {
      usnprintf(out, cap, "%s", f->name);
      got = true;
    }
  }
  pthread_mutex_unlock(&g_mu);
  return got;
}

bool hub_fcrdns_take_changed(char *ip, size_t cap) {
  bool got = false;
  pthread_mutex_lock(&g_mu);
  for (int i = 0; i < HUB_FCRDNS_CACHE && !got; i++) {
    fc_t *e = &g_fc[i];
    if (e->st == FC_FREE || !e->changed) continue;
    e->changed = false;
    usnprintf(ip, cap, "%s", e->ip);
    got = true;
  }
  pthread_mutex_unlock(&g_mu);
  return got;
}

const char *hub_resolve_err_text(int err) {
  switch (err) {
  case HUB_RESOLVE_OK: return "resolved";
  case HUB_RESOLVE_NOHOST: return "no such host";
  case HUB_RESOLVE_AGAIN: return "DNS did not answer";
  case HUB_RESOLVE_TIMEOUT: return "the lookup timed out";
  default: return "the lookup failed";
  }
}
