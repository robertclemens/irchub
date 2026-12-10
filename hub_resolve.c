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

enum { JOB_FREE = 0, JOB_QUEUED, JOB_RUNNING, JOB_DONE };

typedef struct {
  int st;
  hub_resolve_result_t r;
} job_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static job_t g_jobs[HUB_RESOLVE_JOBS];
static uint64_t g_next_id;
static bool g_started;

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

static void *resolver_main(void *arg) {
  (void)arg;
  for (;;) {
    pthread_mutex_lock(&g_mu);
    job_t *j = NULL;
    while (!j) {
      for (int i = 0; i < HUB_RESOLVE_JOBS && !j; i++)
        if (g_jobs[i].st == JOB_QUEUED) j = &g_jobs[i];
      if (!j) pthread_cond_wait(&g_cv, &g_mu);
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
static bool start_thread(void) {
  sigset_t all, old;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &old);
  pthread_t t;
  int rc = pthread_create(&t, NULL, resolver_main, NULL);
  pthread_sigmask(SIG_SETMASK, &old, NULL);
  if (rc != 0) return false;
  pthread_detach(t);
  return true;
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

const char *hub_resolve_err_text(int err) {
  switch (err) {
  case HUB_RESOLVE_OK: return "resolved";
  case HUB_RESOLVE_NOHOST: return "no such host";
  case HUB_RESOLVE_AGAIN: return "DNS did not answer";
  case HUB_RESOLVE_TIMEOUT: return "the lookup timed out";
  default: return "the lookup failed";
  }
}
