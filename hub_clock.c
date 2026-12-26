/* hub_clock.c -- 2.5.7 clock check between linked hubs.
 *
 * Each hub asks every linked peer for its wall clock ("Q|<nonce>" in a
 * CMD_PING, every SKEW_QUERY_SECS) and the peer answers "T|<nonce>|<ms>" in
 * a CMD_PING.  The asker holds the answer against its own clock, half a round
 * trip in (NTP's midpoint), keeps the last SKEW_RING offsets and uses their
 * median.  A round trip over SKEW_RTT_MAX_MS, or one where our own wall clock
 * moved differently from the monotonic clock, is dropped: a late frame must
 * not look like skew.
 *
 * The value only drives a warning (above SKEW_WARN_MS, clear below
 * SKEW_CLEAR_MS), the figure in `hub stats` and the peer card, and the
 * console guard (hub_clock_refused).  It is never applied to anything.
 * A 2.5.6 hub ignores a PING payload (v2.5.6 hub_logic.c: the CMD_PING branch
 * of the frame loop reads no payload) and answers with an empty PING: a round
 * trip and no time, so it is never measured; this hub is measured by it only
 * when it is 2.5.7 too. */
#include "hub.h"
#include "utf8_cut.h"

#include <stdio.h>
#include <time.h>

#ifdef IRC_TEST_HOOKS
#undef time
/* Seconds the test has stepped this hub's clock by: the integer in
 * .irchub.test_clock (negative = back), looked at once a second. */
static long test_clock_step(void) {
  static time_t checked;
  static long step;
  time_t real = time(NULL);
  if (real != checked) {
    checked = real;
    FILE *f = fopen(".irchub.test_clock", "r");
    long v = 0;
    if (f) {
      if (fscanf(f, "%ld", &v) != 1) v = 0;
      fclose(f);
    }
    step = v;
  }
  return step;
}
time_t hub_test_time(time_t *t) {
  time_t r = time(NULL) + test_clock_step();
  if (t) *t = r;
  return r;
}
#define HUB_CLOCK_STEP_MS (test_clock_step() * 1000LL)
#else
#define HUB_CLOCK_STEP_MS 0LL
#endif

long long hub_wall_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + HUB_CLOCK_STEP_MS;
}

long long hub_mono_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void hub_skew_init(hub_skew_t *k) { memset(k, 0, sizeof(*k)); }

/* digits only, 1..maxd of them, value <= maxv */
static bool num_field(const char *s, size_t len, size_t maxd, unsigned long long maxv,
                      unsigned long long *out) {
  if (len == 0 || len > maxd) return false;
  unsigned long long v = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (unsigned)(s[i] - '0');
  }
  if (v > maxv) return false;
  *out = v;
  return true;
}

bool hub_skew_parse_query(const char *payload, uint32_t *nonce) {
  if (!payload || payload[0] != 'Q' || payload[1] != '|') return false;
  unsigned long long n;
  if (!num_field(payload + 2, strnlen(payload + 2, 16), 10, 0xffffffffULL, &n)) return false;
  *nonce = (uint32_t)n;
  return true;
}

bool hub_skew_parse_reply(const char *payload, uint32_t *nonce, long long *peer_ms) {
  if (!payload || payload[0] != 'T' || payload[1] != '|') return false;
  const char *p = payload + 2;
  const char *bar = memchr(p, '|', strnlen(p, 32));
  if (!bar) return false;
  unsigned long long n, ms;
  if (!num_field(p, (size_t)(bar - p), 10, 0xffffffffULL, &n)) return false;
  /* 14 digits of milliseconds reach the year 5138; nothing later is a clock */
  if (!num_field(bar + 1, strnlen(bar + 1, 20), 14, 99999999999999ULL, &ms) || ms == 0)
    return false;
  *nonce = (uint32_t)n;
  *peer_ms = (long long)ms;
  return true;
}

static long long ll_abs(long long v) { return v < 0 ? -v : v; }

static void recompute(hub_skew_t *k) {
  long long s[SKEW_RING];
  int n = k->n;
  for (int i = 0; i < n; i++) s[i] = k->ring[i];
  for (int i = 1; i < n; i++) { /* insertion sort, n <= 5 */
    long long v = s[i];
    int j = i - 1;
    while (j >= 0 && s[j] > v) {
      s[j + 1] = s[j];
      j--;
    }
    s[j + 1] = v;
  }
  k->known = n >= SKEW_MIN_SAMPLES;
  k->med_ms = n ? s[n / 2] : 0; /* odd n: the middle; even n: the upper middle */
}

void hub_skew_forget(hub_skew_t *k) {
  k->n = k->head = 0;
  k->known = false;
  k->med_ms = 0;
  k->next_q = 0; /* ask again in 2 s, and every 2 s while the ring fills */
  k->warm = 0;
}

bool hub_skew_add(hub_skew_t *k, long long wall_send_ms, long long wall_recv_ms,
                  long long mono_rtt_ms, long long peer_ms) {
  long long wall_rtt = wall_recv_ms - wall_send_ms;
  if (mono_rtt_ms >= 0 && ll_abs(wall_rtt - mono_rtt_ms) > 1000) {
    /* our own wall clock stepped (NTP, a resumed VM): what the ring holds was
     * measured against the old clock.  Forget it and ask again in 2 s, so the
     * new offset shows after three quick samples, not five slow ones. */
    k->dropped++;
    hub_skew_forget(k);
    return false;
  }
  if (mono_rtt_ms < 0 || mono_rtt_ms > SKEW_RTT_MAX_MS) {
    k->dropped++;
    return false;
  }
  long long off = peer_ms - (wall_send_ms + mono_rtt_ms / 2);
  if (off > SKEW_MAX_MS) off = SKEW_MAX_MS;
  if (off < -SKEW_MAX_MS) off = -SKEW_MAX_MS;
  k->ring[k->head] = off;
  k->head = (k->head + 1) % SKEW_RING;
  if (k->n < SKEW_RING) k->n++;
  k->taken++;
  k->last_ok_mono_ms = hub_mono_ms();
  recompute(k);
  return true;
}

bool hub_skew_expire(hub_skew_t *k, long long now_mono_ms) {
  if ((k->n == 0 && !k->warned) || now_mono_ms - k->last_ok_mono_ms <= SKEW_STALE_MS) return false;
  hub_skew_forget(k);
  k->warned = false;
  return true;
}

/* Our own wall clock moved against the monotonic one by more than 1 s between
 * two looks (the tick runs every maintenance pass): NTP step, resumed VM, test hook.
 * Every ring was measured against the old clock. */
static long long g_step_wall_ms, g_step_mono_ms;
bool hub_clock_stepped(long long wall_ms, long long mono_ms) {
  bool stepped = g_step_mono_ms != 0 &&
                 ll_abs((wall_ms - g_step_wall_ms) - (mono_ms - g_step_mono_ms)) > 1000;
  g_step_wall_ms = wall_ms;
  g_step_mono_ms = mono_ms ? mono_ms : 1;
  return stepped;
}

int hub_skew_cross(hub_skew_t *k) {
  if (!k->known) return 0;
  long long a = ll_abs(k->med_ms);
  if (!k->warned && a > SKEW_WARN_MS) {
    k->warned = true;
    return 1;
  }
  if (k->warned && a < SKEW_CLEAR_MS) {
    k->warned = false;
    return -1;
  }
  return 0;
}

bool hub_skew_guard(const long long *known_ms, int nknown, int linked, long long *mid_ms) {
  if (nknown < 1 || linked < 1) return false;
  int bad = 0;
  long long s[MAX_PEERS + 1];
  int n = nknown < MAX_PEERS + 1 ? nknown : MAX_PEERS + 1;
  for (int i = 0; i < n; i++) {
    s[i] = known_ms[i];
    if (ll_abs(known_ms[i]) > SKEW_REFUSE_MS) bad++;
  }
  for (int i = 1; i < n; i++) {
    long long v = s[i];
    int j = i - 1;
    while (j >= 0 && s[j] > v) {
      s[j + 1] = s[j];
      j--;
    }
    s[j + 1] = v;
  }
  if (mid_ms) *mid_ms = s[n / 2];
  /* two bad links at least: one peer alone (a liar, or the only link) never
   * locks the console, whatever it claims */
  return bad >= 2 && 2 * bad > linked;
}

/* The links this hub measures: authenticated peers on a digest keepalive. */
static int collect(const hub_state_t *state, long long *vals, int cap, int *linked) {
  int nk = 0, nl = 0;
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type != CLIENT_HUB || !hub_p2_digest_keepalive(state, c)) continue;
    nl++;
    if (c->skew.known && nk < cap) vals[nk++] = c->skew.med_ms;
  }
  *linked = nl;
  return nk;
}

bool hub_clock_refused(const hub_state_t *state, long long *mid_ms, int *known, int *linked) {
  long long v[MAX_PEERS + 1];
  int nl = 0;
  int nk = collect(state, v, MAX_PEERS + 1, &nl);
  if (known) *known = nk;
  if (linked) *linked = nl;
  return hub_skew_guard(v, nk, nl, mid_ms);
}

/* "1 min 20 s" style span for log lines */
static void span_text(long long ms, char *out, size_t cap) {
  long long s = (ll_abs(ms) + 500) / 1000;
  if (s >= 3600) usnprintf(out, cap, "%lld h %lld min", s / 3600, (s % 3600) / 60);
  else if (s >= 60) usnprintf(out, cap, "%lld min %lld s", s / 60, s % 60);
  else usnprintf(out, cap, "%lld s", s);
}

static bool g_guard_on;

/* A PING from a linked hub carrying "Q|n" (answered with our clock) or "T|n|ms"
 * (an answer to our query).  true = it was one of ours and is handled; an empty
 * PING (a 2.5.6 hub's answer, or a bot-style keepalive) is not. */
bool hub_clock_rx(hub_state_t *state, hub_client_t *c, const char *payload, size_t len) {
  if (!payload || len == 0 || len > 40 || c->type != CLIENT_HUB) return false;
  char tmp[48];
  memcpy(tmp, payload, len);
  tmp[len] = '\0';
  uint32_t nonce;
  long long peer_ms;
  hub_skew_t *k = &c->skew;
  if (hub_skew_parse_query(tmp, &nonce)) {
    long long now = hub_mono_ms() / 1000; /* not time(): a clock step must not stall it */
    if (k->last_reply == now) return true; /* one answer a second at most */
    k->last_reply = now;
    char buf[48];
    usnprintf(buf, sizeof(buf), "T|%u|%lld", (unsigned)nonce, hub_wall_ms());
    hub_client_send(state, c, CMD_PING, buf);
    return true;
  }
  if (hub_skew_parse_reply(tmp, &nonce, &peer_ms)) {
    if (!k->q_out || nonce != k->q_nonce) return true; /* not the one asked: ignored */
    k->q_out = false;
    hub_skew_add(k, k->q_wall_ms, hub_wall_ms(), hub_mono_ms() - k->q_mono_ms, peer_ms);
    return true;
  }
  return false;
}

/* Every pass of the maintenance loop (cheap; queries are paced by next_q on the
 * monotonic clock): look for a step of our own clock, ask each linked peer, log a
 * crossing once, and note the guard turning on or off. */
void hub_clock_tick(hub_state_t *state) {
  /* schedule on the monotonic clock: a wall clock stepped back an hour would
   * otherwise hold every query for an hour */
  long long now = hub_mono_ms() / 1000;
  bool stepped = hub_clock_stepped(hub_wall_ms(), hub_mono_ms());
  if (stepped)
    hub_log_warning("[CLOCK] this hub's own clock stepped; peer clock readings are measured "
                    "again\n");
  for (int i = 0; i < state->client_count; i++) {
    hub_client_t *c = state->clients[i];
    if (c->type != CLIENT_HUB || !hub_p2_digest_keepalive(state, c)) continue;
    hub_skew_t *k = &c->skew;
    if (stepped) {
      k->q_out = false; /* an answer in flight was asked on the old clock */
      hub_skew_forget(k);
    }
    if (hub_skew_expire(k, hub_mono_ms()))
      hub_log_info("[CLOCK] %s: no clock answer for %lld s; its clock is no longer measured\n",
                   hub_who_client(state, c), SKEW_STALE_MS / 1000);
    if (k->next_q == 0) k->next_q = now + 2;
    if (now >= k->next_q) {
      /* quick queries while the ring fills (link up, our own step): a value in
       * about 6 s; then one every SKEW_QUERY_SECS */
      k->next_q = now + (k->n < SKEW_MIN_SAMPLES && k->warm < SKEW_WARM_MAX ? SKEW_WARM_SECS
                                                                          : SKEW_QUERY_SECS);
      k->warm++;
      char buf[24];
      k->q_nonce = ++k->nonce_ctr;
      usnprintf(buf, sizeof(buf), "Q|%u", (unsigned)k->q_nonce);
      k->q_mono_ms = hub_mono_ms();
      k->q_wall_ms = hub_wall_ms();
      k->q_out = hub_client_send(state, c, CMD_PING, buf);
    }
    int x = hub_skew_cross(k);
    if (x) {
      char sp[48];
      span_text(k->med_ms, sp, sizeof(sp));
      if (x > 0)
        hub_log_warning("[CLOCK] %s: its clock is %s %s this hub's (warning above %lld s): "
                        "records stamped by one of the two are refused by the other past %d s "
                        "ahead; fix the clock of the hub that is wrong\n",
                        hub_who_client(state, c), sp, k->med_ms > 0 ? "ahead of" : "behind",
                        SKEW_WARN_MS / 1000, (int)LWW_MAX_FUTURE);
      else
        hub_log_info("[CLOCK] %s: its clock is within %lld s of this hub's again (%s)\n",
                     hub_who_client(state, c), SKEW_CLEAR_MS / 1000, sp);
    }
  }
  long long mid = 0;
  int nk = 0, nl = 0;
  bool on = hub_clock_refused(state, &mid, &nk, &nl);
  if (on != g_guard_on) {
    g_guard_on = on;
    char sp[48];
    span_text(mid, sp, sizeof(sp));
    if (on)
      hub_log_warning("[CLOCK] this hub's clock is about %s %s most of its linked hubs (%d of %d "
                      "linked hubs measured, most off by more than %lld s): console changes are "
                      "refused until it is fixed\n", sp, mid > 0 ? "behind" : "ahead of", nk, nl,
                      SKEW_REFUSE_MS / 1000);
    else
      hub_log_info("[CLOCK] this hub's clock agrees with most of its linked hubs again: console "
                   "changes allowed\n");
  }
}

bool hub_clock_guard_on(void) { return g_guard_on; }
