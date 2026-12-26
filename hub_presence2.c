/* hub_presence2.c - presence v2, phases 1-2: one versioned record per hub.
 *
 * Plan: docs/plans/2026-11-14_presence_v2_plan.md (§9 phase 1, §10 phase 2).
 * Reference state machine, simulator and differential fuzz:
 * ~/ircbot-testnet/proto/presence2 (SPEC.md).  The Rust hub
 * (irchub.rs/src/presence2.rs) speaks the same frames byte for byte.
 *
 * Each hub publishes {origin, epoch, seq, caps, links, bots}.  epoch is a boot
 * counter kept in P2_EPOCH_FILE, so a clock that steps or runs fast can never
 * make a restart look old.  Each change to it is one D frame (b+ b- l+ l-),
 * flooded at once with a per-origin seen window and split horizon; a seq gap
 * makes the receiver pull the record (R -> S), and a pulled record is passed
 * on, so a repair spreads in one go.  Each bot and each peer link is damped on
 * its own (P2_FLAP_*), so one flapping entity never slows anyone else's news;
 * past a token bucket (P2_BUCKET_*) changes go silent and one snapshot per
 * P2_STORM_GAP_MS carries them.  The whole record is flooded again every
 * P2_FULL_EVERY_MS at a new seq, and every link carries H|count|fnv64 every
 * P2_DIGEST_MS: on a mismatch the two sides swap full digests and pull.
 *
 * Reachability is a breadth-first walk over the records; a link counts only
 * when both ends list it.  It also bounds how long the roster shows
 * something that is gone:
 *   - a reachable hub's record is authoritative for which bots it has: a bot
 *     it no longer lists is dropped at once (hub_roster_p2_reconcile);
 *   - a hub unreachable for P2_GRACE_MS loses its roster entries and its
 *     mesh-map entry (hub_roster_p2_drop_hub), the tree hides it at once.
 * Both run only on change: a record accepted, a roster entry of that hub
 * upserted (hub_p2_roster_touched) or the hub turning reachable again.
 * Both need every linked peer to speak v2 and every mesh-map hub to have a
 * record ("ready"): behind a hub that never publishes nothing can be walked,
 * and today's view stays in charge. */
#include "hub.h"
#include "utf8_cut.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int64_t p2_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---------- validation ---------- */

static bool p2_id_ok(const char *s) {
  size_t n = 0;
  for (; s[n]; n++) {
    char c = s[n];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-')) return false;
  }
  return n >= 1 && n <= P2_ID_MAX;
}

/* 1..19 decimal digits, <= INT64_MAX. */
static bool p2_num_ok(const char *s, uint64_t *out) {
  size_t n = strlen(s);
  if (n < 1 || n > 19) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (uint64_t)(s[i] - '0');
  }
  if (v > (uint64_t)INT64_MAX) return false;
  *out = v;
  return true;
}

/* Split in place on sep; -1 when more than max fields. */
static int p2_split(char *s, char sep, char **f, int max) {
  int n = 0;
  f[n++] = s;
  for (char *c = s; *c; c++) {
    if (*c != sep) continue;
    if (n >= max) return -1;
    *c = '\0';
    f[n++] = c + 1;
  }
  return n;
}

/* Split in place into at most max fields, the last taking the rest. */
static int p2_splitn(char *s, char sep, char **f, int max) {
  int n = 0;
  char *c = s;
  while (n < max - 1) {
    f[n++] = c;
    char *q = strchr(c, sep);
    if (!q) return n;
    *q = '\0';
    c = q + 1;
  }
  f[n++] = c;
  return n;
}

static bool p2_es_sane(uint64_t e, uint64_t s) { return e <= P2_EPOCH_MAX && s <= P2_SEQ_MAX; }

/* ---------- epoch file ---------- */

/* The boot counter on disk.  Only a missing file is a first boot (0, and the
 * file may be written).  A file that cannot be read for any other reason
 * leaves the counter unknown: the unix time stands in, which is above any
 * boot count peers can hold, so they accept the new epoch; the file is
 * kept as it is (*may_write false) while the read error may be transient,
 * and replaced only when its content is not a counter. */
static uint64_t p2_epoch_read(bool *may_write) {
  *may_write = true;
  FILE *f = fopen(P2_EPOCH_FILE, "r");
  if (!f) {
    if (errno == ENOENT) return 0;
    hub_log_warning("[PRESENCE] cannot read %s: %s; the file is kept, the boot counter "
                    "restarts from the clock\n", P2_EPOCH_FILE, strerror(errno));
    *may_write = false;
    return (uint64_t)time(NULL);
  }
  char buf[32] = "";
  bool got = fgets(buf, sizeof(buf), f) != NULL;
  bool ioerr = ferror(f) != 0;
  fclose(f);
  if (ioerr) {
    hub_log_warning("[PRESENCE] cannot read %s: read error; the file is kept, the boot "
                    "counter restarts from the clock\n", P2_EPOCH_FILE);
    *may_write = false;
    return (uint64_t)time(NULL);
  }
  buf[strcspn(buf, "\r\n")] = '\0';
  uint64_t v = 0;
  if (!got || !p2_num_ok(buf, &v) || v >= P2_EPOCH_MAX) {
    hub_log_warning("[PRESENCE] %s unreadable: boot counter restarts from the clock\n",
                    P2_EPOCH_FILE);
    return (uint64_t)time(NULL);
  }
  return v;
}

static void p2_epoch_write(uint64_t epoch) {
  char tmp[64], buf[32];
  usnprintf(tmp, sizeof(tmp), "%s.tmp", P2_EPOCH_FILE);
  int n = usnprintf(buf, sizeof(buf), "%" PRIu64 "\n", epoch);
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  bool ok = fd >= 0;
  if (ok) {
    ok = write(fd, buf, (size_t)n) == (ssize_t)n && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
  }
  if (ok) ok = rename(tmp, P2_EPOCH_FILE) == 0;
  if (ok) (void)fsync_parent(P2_EPOCH_FILE);
  if (!ok) {
    hub_log_error("[PRESENCE] cannot write %s: %s\n", P2_EPOCH_FILE, strerror(errno));
    unlink(tmp);
  }
}

/* ---------- records ---------- */

/* P2-4: one search; the two accessors differ only in constness. */
static int p2_rec_idx(const p2_state_t *p, const char *o) {
  for (int i = 0; i < p->nrecs; i++)
    if (strcmp(p->recs[i].origin, o) == 0) return i;
  return -1;
}

static p2_rec_t *p2_rec_find(p2_state_t *p, const char *o) {
  int i = p2_rec_idx(p, o);
  return i < 0 ? NULL : &p->recs[i];
}

static const p2_rec_t *p2_rec_find_c(const p2_state_t *p, const char *o) {
  int i = p2_rec_idx(p, o);
  return i < 0 ? NULL : &p->recs[i];
}

/* When an unreachable record went (gone_ms); one never reached has none and
 * counts as the newest, so it is the last to be evicted. */
static int64_t p2_gone_key(const p2_rec_t *r) { return r->gone_ms ? r->gone_ms : INT64_MAX; }

/* Find or create.  Full: reuse the record unreachable the longest, never a
 * reachable one. */
static p2_rec_t *p2_rec_get(p2_state_t *p, const char *o) {
  p2_rec_t *r = p2_rec_find(p, o);
  if (r) return r;
  if (p->nrecs < MAX_MESH_HUBS) {
    r = &p->recs[p->nrecs++];
  } else {
    for (int i = 0; i < p->nrecs; i++)
      if (!p->recs[i].reach && (!r || p2_gone_key(&p->recs[i]) < p2_gone_key(r)))
        r = &p->recs[i];
    if (!r) return NULL;
    free(r->bots);
    hub_p2_items_clear(&r->d.items);
    hub_p2_items_clear(&r->d.sn);
  }
  memset(r, 0, sizeof(*r));
  usnprintf(r->origin, sizeof(r->origin), "%s", o);
  return r;
}

static int p2_link_idx(const p2_rec_t *r, const char *id) {
  for (int i = 0; i < r->nlinks; i++)
    if (strcmp(r->links[i], id) == 0) return i;
  return -1;
}

static int p2_bot_idx(const p2_bot_t *b, int n, const char *id) {
  for (int i = 0; i < n; i++)
    if (strcmp(b[i].id, id) == 0) return i;
  return -1;
}

/* S|origin|epoch|seq|ttl|caps|links|bots */
static int p2_snap_frame(const p2_rec_t *r, int ttl, char *out, size_t cap) {
  if (r->caps_missing) return -1;
  size_t o = 0;
  int w = usnprintf(out, cap, "S|%s|%" PRIu64 "|%" PRIu64 "|%d|%s|", r->origin, r->epoch, r->seq,
                   ttl, r->caps[0] ? r->caps : "-");
  if (w < 0 || (size_t)w >= cap) return -1;
  o = (size_t)w;
  if (r->nlinks == 0) {
    if (o + 1 >= cap) return -1;
    out[o++] = '-';
  }
  for (int i = 0; i < r->nlinks; i++) {
    w = usnprintf(out + o, cap - o, "%s%s", i ? "," : "", r->links[i]);
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
  }
  if (o + 1 >= cap) return -1;
  out[o++] = '|';
  if (r->nbots == 0) {
    if (o + 1 >= cap) return -1;
    out[o++] = '-';
  }
  for (int i = 0; i < r->nbots; i++) {
    w = usnprintf(out + o, cap - o, "%s%s:%lld", i ? "," : "", r->bots[i].id, r->bots[i].since);
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
  }
  out[o] = '\0';
  return (int)o;
}

/* ---------- peers ---------- */

/* The configured peer uuid behind an authenticated hub connection, or "". */
static const char *p2_peer_uuid(const hub_state_t *state, const hub_client_t *c) {
  if (!c || c->type != CLIENT_HUB || !c->authenticated || !c->peer_heard || c->fd < 0)
    return "";
  for (int i = 0; i < state->peer_count; i++)
    if (state->peers[i].connected && state->peers[i].fd == c->fd) return state->peers[i].uuid;
  return "";
}

/* Linked peers in configuration order, one connection each. */
static int p2_linked(hub_state_t *state, hub_client_t **out, const char **ids, int max) {
  int n = 0;
  for (int p = 0; p < state->peer_count && n < max; p++) {
    const hub_peer_config_t *pc = &state->peers[p];
    if (!pc->connected || pc->fd <= 0 || !p2_id_ok(pc->uuid)) continue;
    bool dup = false;
    for (int k = 0; k < n; k++)
      if (strcmp(ids[k], pc->uuid) == 0) dup = true;
    if (dup) continue;
    for (int c = 0; c < state->client_count; c++) {
      hub_client_t *cl = state->clients[c];
      if (cl->type == CLIENT_HUB && cl->authenticated && cl->peer_heard && cl->fd == pc->fd) {
        out[n] = cl;
        ids[n] = pc->uuid;
        n++;
        break;
      }
    }
  }
  return n;
}

static bool p2_tx(hub_state_t *state, hub_client_t *c, const char *frame) {
  queued_msg_t *m = queued_msg_new(CMD_PRESENCE2, LANE_DELTA, (const unsigned char *)frame,
                                   (int)strlen(frame));
  if (!m || !peer_enqueue(c, m)) return false;
  state->p2->c_tx++;
  return true;
}

/* To every linked peer but the sender, the origin and the hubs the origin
 * lists as linked (they had it first hand). */
static void p2_relay(hub_state_t *state, const char *frame, const hub_client_t *from,
                     const p2_rec_t *r) {
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  int n = p2_linked(state, cl, ids, MAX_PEERS);
  for (int i = 0; i < n; i++) {
    if (cl[i] == from || strcmp(ids[i], r->origin) == 0 || p2_link_idx(r, ids[i]) >= 0) continue;
    p2_tx(state, cl[i], frame);
    state->p2->c_relays++;
  }
}

static void p2_flood_self(hub_state_t *state) {
  p2_state_t *p = state->p2;
  char *buf = malloc(P2_MAX_FRAME);
  if (!buf) return;
  if (p2_snap_frame(&p->self, P2_TTL_HOPS, buf, P2_MAX_FRAME) >= 0) {
    hub_client_t *cl[MAX_PEERS];
    const char *ids[MAX_PEERS];
    int n = p2_linked(state, cl, ids, MAX_PEERS);
    for (int i = 0; i < n; i++) p2_tx(state, cl[i], buf);
  }
  free(buf);
  p->dirty = false;
  p->last_flood_ms = p2_now_ms();
}

static void p2_send_digest(hub_state_t *state, hub_client_t *c, char kind) {
  p2_state_t *p = state->p2;
  char *buf = malloc(P2_MAX_FRAME);
  if (!buf) return;
  size_t o = 0;
  int w = usnprintf(buf, P2_MAX_FRAME, "%c|%s:%" PRIu64 ":%" PRIu64, kind, p->self.origin,
                   p->self.epoch, p->self.seq);
  bool ok = w > 0 && w < P2_MAX_FRAME;
  if (ok) o = (size_t)w;
  for (int i = 0; ok && i < p->nrecs; i++) {
    if (p->recs[i].epoch == 0 || p->recs[i].caps_missing) continue;
    w = usnprintf(buf + o, P2_MAX_FRAME - o, ",%s:%" PRIu64 ":%" PRIu64, p->recs[i].origin,
                 p->recs[i].epoch, p->recs[i].seq);
    ok = w > 0 && (size_t)w < P2_MAX_FRAME - o;
    if (ok) o += (size_t)w;
  }
  if (ok) p2_tx(state, c, buf);
  free(buf);
}

/* FNV-1a 64 over "origin:epoch:seq;" (with_iseq, the K form:
 * "origin:epoch:seq:iseq;") for us and every complete record with epoch > 0, sorted by
 * origin; *count = entries. */
static uint64_t p2_rec_iseq(const p2_state_t *p, const p2_rec_t *r);
static uint64_t p2_hash(const p2_state_t *p, int *count, bool with_iseq) {
  const p2_rec_t *v[MAX_MESH_HUBS + 1];
  int n = 0;
  v[n++] = &p->self;
  for (int i = 0; i < p->nrecs; i++)
    if (p->recs[i].epoch > 0 && !p->recs[i].caps_missing) v[n++] = &p->recs[i];
  for (int i = 1; i < n; i++)
    for (int k = i; k > 0 && strcmp(v[k - 1]->origin, v[k]->origin) > 0; k--) {
      const p2_rec_t *t = v[k];
      v[k] = v[k - 1];
      v[k - 1] = t;
    }
  uint64_t h = 0xcbf29ce484222325ULL;
  for (int i = 0; i < n; i++) {
    char ent[P2_ID_MAX + 72];
    int w = with_iseq ? usnprintf(ent, sizeof(ent), "%s:%" PRIu64 ":%" PRIu64 ":%" PRIu64 ";",
                                 v[i]->origin, v[i]->epoch, v[i]->seq, p2_rec_iseq(p, v[i]))
                      : usnprintf(ent, sizeof(ent), "%s:%" PRIu64 ":%" PRIu64 ";", v[i]->origin,
                                 v[i]->epoch, v[i]->seq);
    for (int k = 0; k < w && k < (int)sizeof(ent) - 1; k++) {
      h ^= (unsigned char)ent[k];
      h *= 0x100000001b3ULL;
    }
  }
  *count = n;
  return h;
}

static void p2_send_hash(hub_state_t *state, hub_client_t *c) {
  int n = 0;
  uint64_t h = p2_hash(state->p2, &n, false);
  char buf[48];
  usnprintf(buf, sizeof(buf), "H|%d|%016" PRIx64, n, h);
  p2_tx(state, c, buf);
}

static void p2_pull(hub_state_t *state, p2_rec_t *r, hub_client_t *c) {
  int64_t now = p2_now_ms();
  if (now < r->pull_next_ms) return;
  r->pull_next_ms = now + P2_PULL_RETRY_MS;
  char buf[P2_ID_MAX + 8];
  usnprintf(buf, sizeof(buf), "R|%s", r->origin);
  p2_tx(state, c, buf);
  state->p2->c_pulls++;
}

/* ---------- detail (G1): items ---------- */

static bool p2_caps_has(const char *caps, char cap) {
  for (const char *p = caps;;) {
    const char *q = strchr(p, ',');
    size_t n = q ? (size_t)(q - p) : strlen(p);
    if (n == 1 && p[0] == cap) return true;
    if (!q) return false;
    p = q + 1;
  }
}

static bool p2_caps_has_d(const char *caps) { return p2_caps_has(caps, 'd'); }


/* One body field: 1..P2_BODY_MAX bytes, no control byte (the N part splits
 * items on '\n'), never '|' (the frame splits on it). */
static bool p2_field_ok(const char *s) {
  size_t n = strnlen(s, P2_BODY_MAX + 1);
  if (n < 1 || n > P2_BODY_MAX) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c < 0x20 || c == 0x7f || c == '|') return false;
  }
  return true;
}

/* Fields f[0..n) joined with '|' into out (P2_BODY_MAX + 1). */
static bool p2_body_join(char **f, int n, char *out) {
  if (n < 1 || n > P2_BODY_FIELDS_MAX) return false;
  size_t o = 0;
  for (int i = 0; i < n; i++) {
    if (!p2_field_ok(f[i])) return false;
    size_t l = strlen(f[i]);
    if (o + (i ? 1 : 0) + l > P2_BODY_MAX) return false;
    if (i) out[o++] = '|';
    memcpy(out + o, f[i], l);
    o += l;
  }
  out[o] = '\0';
  return true;
}

/* "h" "l" "b" "i" "j" set an item; "l-" "b-" "i-" "j-" remove (b- takes the
 * bot's i and j with it).  h is never removed. */
static bool p2_op_parse(const char *s, char *op, bool *del) {
  if (!s[0] || !strchr("hlbij", s[0])) return false;
  if (s[1] == '\0') {
    *op = s[0];
    *del = false;
    return true;
  }
  if (s[1] == '-' && s[2] == '\0' && s[0] != 'h') {
    *op = s[0];
    *del = true;
    return true;
  }
  return false;
}

static int p2_item_cmp(char op, const char *id, const p2_item_t *it) {
  if (op != it->op) return (unsigned char)op < (unsigned char)it->op ? -1 : 1;
  return strcmp(id, it->id);
}

/* Index of (op, id), or where it would go (the list is sorted). */
static int p2_items_find(const p2_items_t *l, char op, const char *id, bool *found) {
  int lo = 0, hi = l->n;
  while (lo < hi) {
    int mid = lo + (hi - lo) / 2;
    int c = p2_item_cmp(op, id, &l->v[mid]);
    if (c == 0) {
      *found = true;
      return mid;
    }
    if (c < 0)
      hi = mid;
    else
      lo = mid + 1;
  }
  *found = false;
  return lo;
}

void hub_p2_items_clear(p2_items_t *l) {
  for (int i = 0; i < l->n; i++) free(l->v[i].body);
  free(l->v);
  l->v = NULL;
  l->n = l->cap = 0;
}

static int p2_items_remove(p2_items_t *l, char op, const char *id) {
  bool found;
  int i = p2_items_find(l, op, id, &found);
  if (!found) return 0;
  free(l->v[i].body);
  memmove(&l->v[i], &l->v[i + 1], sizeof(p2_item_t) * (size_t)(l->n - i - 1));
  l->n--;
  return 1;
}

/* 1 changed, 0 no change, -1 full (P2_MAX_ITEMS) or out of memory. */
static int p2_items_apply(p2_items_t *l, char op, bool del, const char *id, const char *body) {
  if (del) {
    if (op == 'b') {
      int r = p2_items_remove(l, 'b', id);
      r |= p2_items_remove(l, 'i', id);
      r |= p2_items_remove(l, 'j', id);
      return r;
    }
    return p2_items_remove(l, op, id);
  }
  bool found;
  int i = p2_items_find(l, op, id, &found);
  size_t bl = strlen(body);
  if (found) {
    if (strcmp(l->v[i].body, body) == 0) return 0;
    char *nb = malloc(bl + 1);
    if (!nb) return -1;
    memcpy(nb, body, bl + 1);
    free(l->v[i].body);
    l->v[i].body = nb;
    return 1;
  }
  if (l->n >= P2_MAX_ITEMS) return -1;
  if (l->n == l->cap) {
    int nc = l->cap ? l->cap * 2 : 16;
    if (nc > P2_MAX_ITEMS) nc = P2_MAX_ITEMS;
    p2_item_t *nv = realloc(l->v, sizeof(p2_item_t) * (size_t)nc);
    if (!nv) return -1;
    l->v = nv;
    l->cap = nc;
  }
  char *nb = malloc(bl + 1);
  if (!nb) return -1;
  memcpy(nb, body, bl + 1);
  memmove(&l->v[i + 1], &l->v[i], sizeof(p2_item_t) * (size_t)(l->n - i));
  l->v[i].op = op;
  usnprintf(l->v[i].id, sizeof(l->v[i].id), "%s", id);
  l->v[i].body = nb;
  l->n++;
  return 1;
}

/* A whole body: 1..P2_BODY_FIELDS_MAX fields joined by '|', each one
 * p2_field_ok (never empty), at most P2_BODY_MAX bytes. */
static bool p2_body_ok(const char *body) {
  size_t n = strnlen(body, P2_BODY_MAX + 1);
  if (n < 1 || n > P2_BODY_MAX || body[0] == '|' || body[n - 1] == '|') return false;
  int fields = 1;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)body[i];
    if (c < 0x20 || c == 0x7f) return false;
    if (c == '|' && (body[i + 1] == '|' || ++fields > P2_BODY_FIELDS_MAX)) return false;
  }
  return true;
}

/* For the view builder (hub_logic.c): set one item. */
int hub_p2_items_set(p2_items_t *l, char op, const char *id, const char *body) {
  if (!p2_id_ok(id) || !p2_body_ok(body)) return -1;
  return p2_items_apply(l, op, false, id, body);
}

static uint64_t p2_fnv_str(uint64_t h, const char *s) {
  for (const char *c = s; *c; c++) {
    h ^= (unsigned char)*c;
    h *= 0x100000001b3ULL;
  }
  return h;
}

/* FNV-1a 64 over "op|id|body\n" in list order. */
static uint64_t p2_items_fnv(const p2_items_t *l) {
  uint64_t h = 0xcbf29ce484222325ULL;
  char hd[P2_ID_MAX + 8];
  for (int i = 0; i < l->n; i++) {
    usnprintf(hd, sizeof(hd), "%c|%s|", l->v[i].op, l->v[i].id);
    h = p2_fnv_str(h, hd);
    h = p2_fnv_str(h, l->v[i].body);
    h = p2_fnv_str(h, "\n");
  }
  return h;
}

static bool p2_hex16(const char *s) {
  if (strlen(s) != 16) return false;
  for (const char *c = s; *c; c++)
    if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'f'))) return false;
  return true;
}

/* True when (e, s) is new in d's P2_SEEN_WINDOW-wide I window. */
static bool p2_dseen_new(p2_dst_t *d, uint64_t e, uint64_t s) {
  if (e != d->seen_epoch) {
    if (e < d->seen_epoch) return false;
    d->seen_epoch = e;
    d->seen_hi = s;
    d->seen_mask = 1;
    return true;
  }
  if (s > d->seen_hi) {
    uint64_t sh = s - d->seen_hi;
    d->seen_mask = sh >= P2_SEEN_WINDOW ? 0 : d->seen_mask << sh;
    d->seen_mask |= 1;
    d->seen_hi = s;
    return true;
  }
  uint64_t df = d->seen_hi - s;
  if (df >= P2_SEEN_WINDOW || (d->seen_mask & (1ULL << df))) return false;
  d->seen_mask |= 1ULL << df;
  return true;
}

/* To every linked d-peer but the sender, the origin and its listed links. */
static void p2_relay_d(hub_state_t *state, const char *frame, const hub_client_t *from,
                       const p2_rec_t *r) {
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  int n = p2_linked(state, cl, ids, MAX_PEERS);
  for (int i = 0; i < n; i++) {
    if (!cl[i]->p2_d || cl[i] == from || strcmp(ids[i], r->origin) == 0 ||
        p2_link_idx(r, ids[i]) >= 0)
      continue;
    p2_tx(state, cl[i], frame);
    state->p2->c_drelays++;
  }
}

static size_t p2_item_len(const p2_item_t *it) { return 3 + strlen(it->id) + 1 + strlen(it->body); }

/* An origin's items as N parts, to `only`, or (NULL) to every linked d-peer. */
static void p2_dsnap_send(hub_state_t *state, hub_client_t *only, const char *origin, uint64_t e,
                          uint64_t is, const p2_items_t *l, int ttl) {
  p2_state_t *p = state->p2;
  const size_t area = P2_DFRAME_BUDGET - P2_DHDR_MAX;
  int parts = 1;
  size_t used = 0;
  for (int i = 0; i < l->n; i++) {
    size_t len = p2_item_len(&l->v[i]);
    if (used && used + 1 + len > area) {
      parts++;
      used = len;
    } else {
      used += (used ? 1 : 0) + len;
    }
  }
  if (parts > P2_DPARTS_MAX) {
    p->c_dbad++;
    return;
  }
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  int n = only ? 0 : p2_linked(state, cl, ids, MAX_PEERS);
  char *buf = malloc(P2_DFRAME_BUDGET + 1);
  if (!buf) return;
  int idx = 0;
  for (int part = 0; part < parts; part++) {
    int w = usnprintf(buf, P2_DFRAME_BUDGET + 1, "N|%s|%" PRIu64 "|%" PRIu64 "|%d|%d|%d|", origin,
                     e, is, ttl, part, parts);
    if (w < 0 || w >= (int)P2_DHDR_MAX) break;
    size_t o = (size_t)w, start = o;
    bool any = false;
    while (idx < l->n) {
      const p2_item_t *it = &l->v[idx];
      size_t len = p2_item_len(it);
      if (any && (o - start) + 1 + len > area) break;
      if (any) buf[o++] = '\n';
      w = usnprintf(buf + o, P2_DFRAME_BUDGET + 1 - o, "%c|%s|%s", it->op, it->id, it->body);
      if (w < 0 || (size_t)w >= P2_DFRAME_BUDGET + 1 - o) {
        free(buf);
        return;
      }
      o += (size_t)w;
      any = true;
      idx++;
    }
    if (!any) buf[o++] = '-';
    buf[o] = '\0';
    if (only) {
      p2_tx(state, only, buf);
    } else {
      for (int k = 0; k < n; k++)
        if (cl[k]->p2_d) p2_tx(state, cl[k], buf);
    }
  }
  free(buf);
  p->c_dsnaps++;
}

static void p2_dflood_self(hub_state_t *state) {
  p2_state_t *p = state->p2;
  p2_dsnap_send(state, NULL, p->self.origin, p->self.epoch, p->iseq, &p->own, P2_TTL_HOPS);
}

static bool p2_dpull(hub_state_t *state, p2_rec_t *r, hub_client_t *c) {
  int64_t now = p2_now_ms();
  if (now < r->d.pull_next_ms) return false;
  r->d.pull_next_ms = now + P2_PULL_RETRY_MS;
  char buf[P2_ID_MAX + 8];
  usnprintf(buf, sizeof(buf), "Y|%s", r->origin);
  state->p2->c_dpulls++;
  return p2_tx(state, c, buf);
}

static void p2_dbucket_refill(p2_state_t *p, int64_t now) {
  if (now > p->dbucket_ms) {
    p->dtokens_milli += (now - p->dbucket_ms) * P2_DBUCKET_RATE;
    if (p->dtokens_milli > (int64_t)P2_DBUCKET_BURST * 1000)
      p->dtokens_milli = (int64_t)P2_DBUCKET_BURST * 1000;
  }
  p->dbucket_ms = now;
}

/* One own item change: apply, iseq++, one I (ttl 16) to every linked d-peer
 * (cl/ncl: p2_linked, worked out once by the caller), or the detail storm
 * when the bucket is empty.  False when the change could not be applied. */
static bool p2_d_emit(hub_state_t *state, hub_client_t *const *cl, int ncl, char op, bool del,
                      const char *id, const char *body) {
  p2_state_t *p = state->p2;
  int rc = p2_items_apply(&p->own, op, del, id, body);
  if (rc < 0) {
    p->c_dbad++;
    return false;
  }
  if (rc == 0) return true;
  p->iseq++;
  int64_t now = p2_now_ms();
  p2_dbucket_refill(p, now);
  if (p->dstorm || p->dtokens_milli < 1000) {
    p->dstorm = true;
    return true;
  }
  p->dtokens_milli -= 1000;
  char *buf = malloc(P2_ITEM_FRAME_MAX);
  if (!buf) return true; /* applied; the next full snapshot carries it */
  int w = usnprintf(buf, P2_ITEM_FRAME_MAX, "I|%s|%" PRIu64 "|%" PRIu64 "|%d|%c%s|%s|%s",
                   p->self.origin, p->self.epoch, p->iseq, P2_TTL_HOPS, op, del ? "-" : "", id,
                   del ? "-" : body);
  if (w > 0 && w < (int)P2_ITEM_FRAME_MAX) {
    for (int i = 0; i < ncl; i++)
      if (cl[i]->p2_d) p2_tx(state, cl[i], buf);
    p->c_items++;
  }
  free(buf);
  return true;
}

/* Our own items, rebuilt from live state (hub_roster_p2_own) and published
 * as the differences: bot removals first (b- takes i and j along), then the
 * other removals, then every set in list order.  P2-3 (review 2026-12-13):
 * first a digest of that live state, no allocation; while it matches the
 * last whole rebuild, nothing changed and nothing is rebuilt. */
static void p2_detail_refresh_self(hub_state_t *state) {
  p2_state_t *p = state->p2;
  uint64_t dg = 0;
  hub_roster_p2_own(state, NULL, &dg);
  if (p->own_dg_ok && dg == p->own_dg) return;
  p2_items_t want = {0, 0, NULL};
  if (!hub_roster_p2_own(state, &want, NULL)) {
    hub_p2_items_clear(&want);
    p->own_dg_ok = false;
    return;
  }
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  int ncl = p2_linked(state, cl, ids, MAX_PEERS);
  bool all = true;
  bool found;
  for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < p->own.n;) {
      const p2_item_t *it = &p->own.v[i];
      p2_items_find(&want, it->op, it->id, &found);
      if (found || (pass == 0) != (it->op == 'b')) {
        i++;
        continue;
      }
      char op = it->op, id[P2_ID_MAX + 1];
      usnprintf(id, sizeof(id), "%s", it->id);
      int before = p->own.n;
      all = p2_d_emit(state, cl, ncl, op, true, id, "-") && all;
      if (p->own.n == before) { /* nothing removed (out of memory): move on */
        all = false;
        i++;
      }
    }
  for (int i = 0; i < want.n; i++)
    all = p2_d_emit(state, cl, ncl, want.v[i].op, false, want.v[i].id, want.v[i].body) && all;
  hub_p2_items_clear(&want);
  /* a change that could not be applied is tried again next refresh */
  p->own_dg = dg;
  p->own_dg_ok = all;
}

/* A detail claim about ourselves (I, N, U/V entry). */
static void p2_self_claim(hub_state_t *state, uint64_t e, uint64_t s);
static void p2_dself_claim(hub_state_t *state, uint64_t e, uint64_t is) {
  p2_state_t *p = state->p2;
  if (e >= P2_EPOCH_MAX / 2 || is >= P2_SEQ_MAX / 2) return;
  if (e > p->self.epoch) {
    p2_self_claim(state, e, 0);
    return;
  }
  if (e == p->self.epoch && is > p->iseq) {
    p->iseq = is;
    p->dstorm = true;
    p->c_dheals++;
  }
}

static bool p2_jump_lapsed(const p2_rec_t *r, uint64_t e, uint64_t s) {
  return p2_now_ms() - r->heard_ms >= P2_JUMP_TRUST_MS && e < P2_EPOCH_MAX / 2 &&
         s < P2_SEQ_MAX / 2;
}

/* As p2_jump_refused, but the epoch part is anchored on the S record (its own
 * guard already judged a restart; the detail follows it) and the iseq part on
 * the held detail. */
static bool p2_djump_refused(hub_state_t *state, const hub_client_t *from, const p2_rec_t *r,
                             uint64_t e, uint64_t is) {
  if (strcmp(p2_peer_uuid(state, from), r->origin) == 0 || !r->reach || r->epoch == 0 ||
      p2_jump_lapsed(r, e, is))
    return false;
  if (e > r->epoch + P2_EPOCH_JUMP ||
      (r->d.d_epoch > 0 && e == r->d.d_epoch && is > r->d.d_iseq + P2_SEQ_JUMP)) {
    state->p2->c_jumps++;
    return true;
  }
  return false;
}

/* The origin's items changed: the direct peer's header is read at once (its
 * version gates the sync), the view is rewritten on the next tick. */
static void p2_detail_changed(hub_state_t *state, hub_client_t *from, p2_rec_t *r) {
  r->d.overlay_due = true;
  if (strcmp(p2_peer_uuid(state, from), r->origin) != 0) return;
  bool found;
  int i = p2_items_find(&r->d.items, 'h', r->origin, &found);
  if (found) hub_roster_p2_peer_header(state, from, r->d.items.v[i].body);
}

/* I|origin|epoch|iseq|ttl|op|id|body... (in order, like D) */
static void p2_rx_item(hub_state_t *state, hub_client_t *from, char **f, int n) {
  p2_state_t *p = state->p2;
  uint64_t e, is, ttl;
  char op = 0;
  bool del = false;
  if (n < 8 || !p2_id_ok(f[1]) || !p2_num_ok(f[2], &e) || !p2_num_ok(f[3], &is) ||
      !p2_num_ok(f[4], &ttl) || ttl < 1 || ttl > P2_TTL_HOPS || !p2_es_sane(e, is) || e == 0 ||
      is == 0 || !p2_op_parse(f[5], &op, &del) || !p2_id_ok(f[6]) ||
      (op == 'h' && strcmp(f[6], f[1]) != 0)) {
    p->c_rx_bad++;
    return;
  }
  char *body = malloc(P2_BODY_MAX + 1);
  if (!body) return;
  if (del) {
    if (n != 8 || strcmp(f[7], "-") != 0) {
      p->c_rx_bad++;
      free(body);
      return;
    }
    usnprintf(body, P2_BODY_MAX + 1, "-");
  } else if (!p2_body_join(f + 7, n - 7, body)) {
    p->c_rx_bad++;
    free(body);
    return;
  }
  if (strcmp(f[1], p->self.origin) == 0) {
    p2_dself_claim(state, e, is);
    free(body);
    return;
  }
  p2_rec_t *r = p2_rec_get(p, f[1]);
  if (!r) {
    free(body);
    return;
  }
  p2_dst_t *d = &r->d;
  /* P2-2: the stale and jump checks come first, as in p2_rx_delta: a forged
   * far-ahead frame must not move the dedupe window before it is refused. */
  if (e < d->d_epoch) {
    p->c_dstale++;
    free(body);
    return;
  }
  if (p2_djump_refused(state, from, r, e, is)) {
    free(body);
    return;
  }
  if (!p2_dseen_new(d, e, is)) {
    p->c_ddups++;
    free(body);
    return;
  }
  bool changed = false;
  if (e == d->d_epoch && is == d->d_iseq + 1) {
    int rc = p2_items_apply(&d->items, op, del, f[6], body);
    if (rc < 0) {
      p->c_dbad++;
    } else {
      d->d_iseq = is;
      p->c_dapplied++;
      changed = rc > 0;
    }
  } else if (e > d->d_epoch && is == 1) {
    hub_p2_items_clear(&d->items);
    d->d_epoch = e;
    d->d_iseq = 0;
    changed = true;
    if (p2_items_apply(&d->items, op, del, f[6], body) < 0) {
      p->c_dbad++;
    } else {
      d->d_iseq = 1;
      p->c_dapplied++;
    }
  } else if (!(e == d->d_epoch && is <= d->d_iseq)) {
    p2_dpull(state, r, from); /* a gap: fetch the origin's items */
  }
  if (changed) p2_detail_changed(state, from, r);
  if (ttl > 1) {
    char *buf = malloc(P2_ITEM_FRAME_MAX);
    if (buf) {
      int w = usnprintf(buf, P2_ITEM_FRAME_MAX, "I|%s|%s|%s|%" PRIu64 "|%s|%s|%s", f[1], f[2], f[3],
                       ttl - 1, f[5], f[6], body);
      if (w > 0 && w < (int)P2_ITEM_FRAME_MAX) p2_relay_d(state, buf, from, r);
      free(buf);
    }
  }
  free(body);
}

/* N|origin|epoch|iseq|ttl|part|parts|items: validated whole before use. */
static void p2_rx_dsnap(hub_state_t *state, hub_client_t *from, char **f) {
  p2_state_t *p = state->p2;
  uint64_t e, is, ttl, part, parts;
  if (!p2_id_ok(f[1]) || !p2_num_ok(f[2], &e) || !p2_num_ok(f[3], &is) || !p2_num_ok(f[4], &ttl) ||
      !p2_num_ok(f[5], &part) || !p2_num_ok(f[6], &parts) || ttl > P2_TTL_HOPS ||
      !p2_es_sane(e, is) || e == 0 || parts < 1 || parts > P2_DPARTS_MAX || part >= parts ||
      strlen(f[7]) > P2_DFRAME_BUDGET) {
    p->c_rx_bad++;
    return;
  }
  size_t tl = strlen(f[7]);
  char *work = malloc(tl + 1);
  p2_items_t tmp = {0, 0, NULL};
  char *body = malloc(P2_BODY_MAX + 1);
  char **it = malloc(sizeof(char *) * P2_MAX_ITEMS);
  bool ok = work && body && it;
  if (ok) memcpy(work, f[7], tl + 1);
  if (ok && strcmp(work, "-") != 0) {
    int ni = p2_split(work, '\n', it, P2_MAX_ITEMS);
    ok = ni > 0;
    for (int k = 0; ok && k < ni; k++) {
      char *fl[2 + P2_BODY_FIELDS_MAX];
      char op = 0;
      bool del = false, found = false;
      int nf = p2_split(it[k], '|', fl, 2 + P2_BODY_FIELDS_MAX);
      ok = nf >= 3 && p2_op_parse(fl[0], &op, &del) && !del && p2_id_ok(fl[1]) &&
           !(op == 'h' && strcmp(fl[1], f[1]) != 0) && p2_body_join(fl + 2, nf - 2, body);
      if (ok) p2_items_find(&tmp, op, fl[1], &found);
      ok = ok && !found && p2_items_apply(&tmp, op, false, fl[1], body) > 0;
    }
    if (!ok) p->c_rx_bad++;
  }
  free(it);
  free(body);
  free(work);
  if (!ok) {
    hub_p2_items_clear(&tmp);
    return;
  }
  if (strcmp(f[1], p->self.origin) == 0) {
    hub_p2_items_clear(&tmp);
    p2_dself_claim(state, e, is);
    return;
  }
  p2_rec_t *r = p2_rec_get(p, f[1]);
  if (!r) {
    hub_p2_items_clear(&tmp);
    return;
  }
  p2_dst_t *d = &r->d;
  bool repair = ttl == 0 && e == d->d_epoch && is == d->d_iseq &&
                e == d->repair_epoch && is == d->repair_iseq &&
                from->conn_serial == d->repair_serial &&
                strcmp(p2_peer_uuid(state, from), r->origin) == 0;
  bool drop = false;
  if (!repair && !(e > d->d_epoch || (e == d->d_epoch && is > d->d_iseq))) {
    p->c_dstale++;
    drop = true;
  } else if (p2_djump_refused(state, from, r, e, is)) {
    drop = true;
  } else if (d->sn_on && d->sn_epoch == e && d->sn_iseq == is) {
    if (d->sn_parts != (int)parts) {
      p->c_rx_bad++;
      drop = true;
    }
  } else if (d->sn_on && (e < d->sn_epoch || (e == d->sn_epoch && is < d->sn_iseq))) {
    p->c_dstale++;
    drop = true;
  } else {
    hub_p2_items_clear(&d->sn);
    d->sn_on = true;
    d->sn_epoch = e;
    d->sn_iseq = is;
    d->sn_parts = (int)parts;
    d->sn_mask = 0;
  }
  if (!drop && (d->sn_mask & (1ULL << part))) {
    p->c_ddups++;
    drop = true;
  }
  if (drop) {
    hub_p2_items_clear(&tmp);
    return;
  }
  bool clash = d->sn.n + tmp.n > P2_MAX_ITEMS;
  for (int k = 0; k < tmp.n && !clash; k++) {
    bool found;
    p2_items_find(&d->sn, tmp.v[k].op, tmp.v[k].id, &found);
    clash = found;
  }
  for (int k = 0; k < tmp.n && !clash; k++)
    clash = p2_items_apply(&d->sn, tmp.v[k].op, false, tmp.v[k].id, tmp.v[k].body) < 0;
  hub_p2_items_clear(&tmp);
  if (clash) { /* items repeated across parts, or too many: the snapshot is bad */
    hub_p2_items_clear(&d->sn);
    d->sn_on = false;
    p->c_dbad++;
    return;
  }
  d->sn_mask |= 1ULL << part;
  uint64_t full = parts == 64 ? ~0ULL : (1ULL << parts) - 1;
  if (repair && d->sn_mask == full && p2_items_fnv(&d->sn) != d->repair_hash) {
    hub_p2_items_clear(&d->sn);
    d->sn_on = false;
    p->c_dbad++;
    return;
  }
  uint64_t out_ttl = ttl == 0 ? P2_TTL_HOPS - 1 : ttl - 1;
  if (!repair && out_ttl > 0) {
    char *buf = malloc(P2_MAX_FRAME + 1);
    if (buf) {
      int w = usnprintf(buf, P2_MAX_FRAME + 1, "N|%s|%s|%s|%" PRIu64 "|%s|%s|%s", f[1], f[2], f[3],
                       out_ttl, f[5], f[6], f[7]);
      if (w > 0 && w <= P2_MAX_FRAME) p2_relay_d(state, buf, from, r);
      free(buf);
    }
  }
  if (d->sn_mask == full) {
    hub_p2_items_clear(&d->items);
    d->items = d->sn;
    d->sn.n = d->sn.cap = 0;
    d->sn.v = NULL;
    d->sn_on = false;
    d->repair_epoch = 0;
    d->d_epoch = e;
    d->d_iseq = is;
    d->seen_epoch = e; /* a forged far-ahead I cannot keep later ones out */
    d->seen_hi = is;
    d->seen_mask = 1;
    p->c_dsnap_ok++;
    p2_detail_changed(state, from, r);
  }
}

/* The detail iseq the K digest pairs with a record: held only for its
 * current epoch. */
static uint64_t p2_rec_iseq(const p2_state_t *p, const p2_rec_t *r) {
  if (r == &p->self) return p->iseq;
  return r->d.d_epoch == r->epoch ? r->d.d_iseq : 0;
}

/* kind 'V': our detail digest, asking for theirs ('U') back. */
static void p2_send_ddigest(hub_state_t *state, hub_client_t *c, char kind) {
  p2_state_t *p = state->p2;
  char *buf = malloc(P2_MAX_FRAME);
  if (!buf) return;
  int w = usnprintf(buf, P2_MAX_FRAME, "%c|%s:%" PRIu64 ":%" PRIu64, kind, p->self.origin,
                   p->self.epoch, p->iseq);
  bool ok = w > 0 && w < P2_MAX_FRAME;
  size_t o = ok ? (size_t)w : 0;
  for (int i = 0; ok && i < p->nrecs; i++) {
    const p2_dst_t *d = &p->recs[i].d;
    if (d->d_epoch == 0) continue;
    w = usnprintf(buf + o, P2_MAX_FRAME - o, ",%s:%" PRIu64 ":%" PRIu64, p->recs[i].origin,
                 d->d_epoch, d->d_iseq);
    ok = w > 0 && (size_t)w < P2_MAX_FRAME - o;
    if (ok) o += (size_t)w;
  }
  if (ok) {
    p2_tx(state, c, buf);
    p->c_ddigests++;
  }
  free(buf);
}

/* U / V: pull every origin the sender holds newer detail of.  All entries are
 * checked before any is acted on. */
static bool p2_rx_ddigest(hub_state_t *state, hub_client_t *from, char *list) {
  p2_state_t *p = state->p2;
  char *ent[MAX_MESH_HUBS + 1];
  int n = p2_split(list, ',', ent, MAX_MESH_HUBS + 1);
  if (n < 0) {
    p->c_rx_bad++;
    return false;
  }
  uint64_t es[MAX_MESH_HUBS + 1], is[MAX_MESH_HUBS + 1];
  char *os[MAX_MESH_HUBS + 1];
  for (int i = 0; i < n; i++) {
    char *kv[3] = {NULL, NULL, NULL};
    if (p2_split(ent[i], ':', kv, 3) != 3 || !p2_id_ok(kv[0]) || !p2_num_ok(kv[1], &es[i]) ||
        !p2_num_ok(kv[2], &is[i]) || !p2_es_sane(es[i], is[i])) {
      p->c_rx_bad++;
      return false;
    }
    os[i] = kv[0];
  }
  for (int i = 0; i < n; i++) {
    if (strcmp(os[i], p->self.origin) == 0) {
      p2_dself_claim(state, es[i], is[i]);
      continue;
    }
    p2_rec_t *r = p2_rec_get(p, os[i]);
    if (!r) continue;
    if ((es[i] > r->d.d_epoch || (es[i] == r->d.d_epoch && is[i] > r->d.d_iseq)) &&
        !p2_djump_refused(state, from, r, es[i], is[i]))
      p2_dpull(state, r, from);
  }
  return true;
}

/* Y|origin: that origin's items, to this peer alone (ttl 0). */
static void p2_rx_dpull(hub_state_t *state, hub_client_t *from, const char *o) {
  p2_state_t *p = state->p2;
  if (!p2_id_ok(o)) {
    p->c_rx_bad++;
    return;
  }
  /* CL-13: one full snapshot per origin and link per half retry period.  A
   * requester asks again no sooner than P2_PULL_RETRY_MS (p2_dpull), so a real
   * gap is still answered; a peer that repeats Y| is not. */
  {
    int64_t now = p2_now_ms();
    int slot = -1, oldest = 0;
    for (int i = 0; i < P2_Y_SLOTS; i++) {
      if (strcmp(from->p2_y_o[i], o) == 0) { slot = i; break; }
      if (from->p2_y_ms[i] < from->p2_y_ms[oldest]) oldest = i;
    }
    if (slot >= 0 && now - from->p2_y_ms[slot] < P2_PULL_RETRY_MS / 2) return;
    if (slot < 0) {
      slot = oldest;
      usnprintf(from->p2_y_o[slot], sizeof(from->p2_y_o[slot]), "%s", o);
    }
    from->p2_y_ms[slot] = now;
  }
  if (strcmp(o, p->self.origin) == 0) {
    p2_dsnap_send(state, from, p->self.origin, p->self.epoch, p->iseq, &p->own, 0);
    return;
  }
  const p2_rec_t *r = p2_rec_find(p, o);
  if (r && r->d.d_epoch > 0 && r->d.d_iseq > 0)
    p2_dsnap_send(state, from, o, r->d.d_epoch, r->d.d_iseq, &r->d.items, 0);
}

/* The direct peer's own S says caps d: from now on it gets detail, and both
 * sides send their own items and a detail digest once per link.  A direct
 * peer whose own S has no d (a hub before 2.5.5) is refused (G1 Q3): its
 * presence would never reach this hub.  False = refused. */
static bool p2_dhandshake(hub_state_t *state, hub_client_t *from, const char *origin,
                          const char *caps) {
  p2_state_t *p = state->p2;
  if (strcmp(origin, p2_peer_uuid(state, from)) != 0) return true;
  from->p2_h = p2_caps_has(caps, 'h');
  from->p2_g = p2_caps_has(caps, 'g');  /* 2.5.7: gets gx| lines and digests */
  from->p2_t = p2_caps_has(caps, 't');  /* 2.5.7: gets J| lines (a server's TLS) and digests */
  if (!p2_caps_has_d(caps)) {
    hub_log_warning("[MESH] %s at %s sends no presence detail (a hub before %s): link "
                    "refused; upgrade it by hand to %s\n",
                    hub_who(state, 'h', origin), from->ip, MESH_MIN_VERSION, MESH_MIN_VERSION);
    from->refused = true;
    return false;
  }
  if (from->p2_dsent) return true;
  from->p2_d = true;
  from->p2_dsent = true;
  p2_dsnap_send(state, from, p->self.origin, p->self.epoch, p->iseq, &p->own, 0);
  p2_send_ddigest(state, from, 'V');
  return true;
}

/* ---------- own record: entities, deltas, storm cap ---------- */

static p2_ent_t *p2_ent_get(p2_state_t *p, char kind, const char *id) {
  for (int i = 0; i < p->nents; i++)
    if (p->ents[i].kind == kind && strcmp(p->ents[i].id, id) == 0) return &p->ents[i];
  if (p->nents >= P2_MAX_ENTS) return NULL;
  p2_ent_t *e = &p->ents[p->nents++];
  memset(e, 0, sizeof(*e));
  e->kind = kind;
  size_t n = strnlen(id, sizeof(e->id) - 1); /* ids passed p2_id_ok: never cut */
  memcpy(e->id, id, n);
  e->id[n] = '\0';
  return e;
}

/* A bot or link of ours changed: count the flip; past P2_FLAP_FREE flips in
 * one window it is held 1, 2, 4 ... P2_HOLD_MAX_MS, and the hold publishes the
 * net change when it ends. */
static void p2_ent_event(p2_state_t *p, p2_ent_t *e, bool live, long long since, int64_t now) {
  if (now - e->window_ms >= P2_FLAP_WINDOW_MS) {
    e->flips = 0;
    e->window_ms = now;
  }
  e->flips++;
  e->live = live;
  e->since = since;
  if (e->flips > P2_FLAP_FREE) {
    int sh = e->flips - P2_FLAP_FREE - 1;
    if (sh > 15) sh = 15;
    int64_t hold = (int64_t)1000 << sh;
    e->hold_ms = now + (hold > P2_HOLD_MAX_MS ? P2_HOLD_MAX_MS : hold);
    p->c_held++;
  }
}

static bool p2_take_token(p2_state_t *p, int64_t now) {
  if (now > p->bucket_ms) {
    p->tokens_milli += (now - p->bucket_ms) * P2_BUCKET_RATE;
    if (p->tokens_milli > (int64_t)P2_BUCKET_BURST * 1000) p->tokens_milli = (int64_t)P2_BUCKET_BURST * 1000;
  }
  p->bucket_ms = now;
  if (p->tokens_milli < 1000) return false;
  p->tokens_milli -= 1000;
  return true;
}

/* One published change of ours: seq moves on, and a D goes to every linked
 * peer but `skip` while the bucket allows and no storm snapshot is pending;
 * otherwise the change stays silent and the next snapshot carries it. */
static void p2_publish(hub_state_t *state, hub_client_t *const *cl, int n,
                       const hub_client_t *skip, const char *op, const char *id, long long since,
                       int64_t now) {
  p2_state_t *p = state->p2;
  p->self.seq++;
  bool any = false;
  for (int i = 0; i < n; i++) any = any || cl[i] != skip;
  if (!any) return; /* nobody to tell: link-up sends the record */
  if (p->dirty || !p2_take_token(p, now)) {
    p->dirty = true;
    return;
  }
  char buf[P2_ID_MAX * 2 + 96];
  usnprintf(buf, sizeof(buf), "D|%s|%" PRIu64 "|%" PRIu64 "|%d|%s|%s|%lld", p->self.origin,
           p->self.epoch, p->self.seq, P2_TTL_HOPS, op, id, since);
  for (int i = 0; i < n; i++)
    if (cl[i] != skip) p2_tx(state, cl[i], buf);
  p->c_deltas++;
}

/* Compare the live links and bots with our entities, then publish every
 * entity that is not held and differs from the record.  `skip`: a link
 * coming up gets the whole record instead. */
static void p2_refresh_self(hub_state_t *state, const hub_client_t *skip) {
  p2_state_t *p = state->p2;
  int64_t now = p2_now_ms();
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  /* P2-3: the linked set once for the whole pass (every p2_publish below
   * worked it out again); nl caps only what is listed as our links */
  int ncl = p2_linked(state, cl, ids, MAX_PEERS);
  int nl = ncl > P2_MAX_LINKS ? P2_MAX_LINKS : ncl;
  p2_bot_t bots[P2_MAX_BOTS];
  int nb = 0;
  for (int i = 0; i < state->client_count && nb < P2_MAX_BOTS; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type != CLIENT_BOT || !c->authenticated || c->superseded || !p2_id_ok(c->id) ||
        p2_bot_idx(bots, nb, c->id) >= 0)
      continue;
    usnprintf(bots[nb].id, sizeof(bots[nb].id), "%s", c->id);
    bots[nb].since = (long long)c->connected_at;
    nb++;
  }
  for (int i = 0; i < nl; i++) {
    p2_ent_t *e = p2_ent_get(p, 'l', ids[i]);
    if (e && !e->live) p2_ent_event(p, e, true, 0, now);
  }
  for (int i = 0; i < nb; i++) {
    p2_ent_t *e = p2_ent_get(p, 'b', bots[i].id);
    if (e && (!e->live || e->since != bots[i].since)) p2_ent_event(p, e, true, bots[i].since, now);
  }
  for (int i = 0; i < p->nents; i++) {
    p2_ent_t *e = &p->ents[i];
    if (!e->live) continue;
    bool there = false;
    if (e->kind == 'l')
      for (int k = 0; k < nl && !there; k++) there = strcmp(ids[k], e->id) == 0;
    else
      there = p2_bot_idx(bots, nb, e->id) >= 0;
    if (!there) p2_ent_event(p, e, false, 0, now);
  }
  for (int i = 0; i < p->nents; i++) {
    p2_ent_t *e = &p->ents[i];
    if (now < e->hold_ms) continue;
    if (e->kind == 'l') {
      int k = p2_link_idx(&p->self, e->id);
      if (e->live && k < 0 && p->self.nlinks < P2_MAX_LINKS) {
        usnprintf(p->self.links[p->self.nlinks++], P2_ID_MAX + 1, "%s", e->id);
        p2_publish(state, cl, ncl, skip, "l+", e->id, 0, now);
      } else if (!e->live && k >= 0) {
        memmove(p->self.links[k], p->self.links[k + 1],
                (size_t)(p->self.nlinks - k - 1) * sizeof(p->self.links[0]));
        p->self.nlinks--;
        p2_publish(state, cl, ncl, skip, "l-", e->id, 0, now);
      }
      continue;
    }
    int k = p2_bot_idx(p->self.bots, p->self.nbots, e->id);
    if (e->live && (k < 0 || p->self.bots[k].since != e->since)) {
      if (k < 0) {
        if (p->self.nbots >= P2_MAX_BOTS) continue;
        p2_bot_t *nbuf = realloc(p->self.bots, (size_t)(p->self.nbots + 1) * sizeof(*nbuf));
        if (!nbuf) continue;
        p->self.bots = nbuf;
        k = p->self.nbots++;
        usnprintf(p->self.bots[k].id, sizeof(p->self.bots[k].id), "%s", e->id);
      }
      p->self.bots[k].since = e->since;
      p2_publish(state, cl, ncl, skip, "b+", e->id, e->since, now);
    } else if (!e->live && k >= 0) {
      memmove(&p->self.bots[k], &p->self.bots[k + 1],
              (size_t)(p->self.nbots - k - 1) * sizeof(p->self.bots[0]));
      p->self.nbots--;
      p2_publish(state, cl, ncl, skip, "b-", e->id, 0, now);
    }
  }
  /* Forget entities that are gone, published and past their flap window. */
  for (int i = 0; i < p->nents;) {
    const p2_ent_t *e = &p->ents[i];
    bool listed = e->kind == 'l' ? p2_link_idx(&p->self, e->id) >= 0
                                 : p2_bot_idx(p->self.bots, p->self.nbots, e->id) >= 0;
    if (!e->live && !listed && now >= e->hold_ms && now - e->window_ms >= P2_FLAP_WINDOW_MS) {
      memmove(&p->ents[i], &p->ents[i + 1], (size_t)(p->nents - i - 1) * sizeof(p->ents[0]));
      p->nents--;
      continue;
    }
    i++;
  }
}

/* Someone claims a version of OUR record above ours (a lost epoch file, a bug,
 * a forged frame): jump above it and flood the truth.  Claims near the limits
 * are ignored, so a heal always stays well inside the sane range. */
static void p2_self_claim(hub_state_t *state, uint64_t e, uint64_t s) {
  p2_state_t *p = state->p2;
  if (e >= P2_EPOCH_MAX / 2 || s >= P2_SEQ_MAX / 2) return;
  if (e > p->self.epoch) {
    p->self.epoch = e + 1;
    p->self.seq = 0;
    p->iseq = 0; /* the detail restarts at the new epoch: flood it */
    p->dstorm = true;
    if (!p->epoch_keep) p2_epoch_write(p->self.epoch); /* an unread file may hold a higher count */
    hub_log_warning("[PRESENCE] a peer holds our record at epoch %" PRIu64
                    ": boot counter moved to %" PRIu64 "\n", e, p->self.epoch);
  } else if (e == p->self.epoch && s > p->self.seq) {
    p->self.seq = s;
  } else {
    return;
  }
  p->self.seq++;
  p->dirty = true;
  p->c_heals++;
}

/* Unsigned records: a reachable hub moves its epoch by one per boot and its
 * seq by a few thousand at most between our hearing from it.  A relayed claim
 * far above that is a bug or a forgery that would freeze the origin at the
 * ceiling, so it is refused.  The origin on its own link, an unreachable
 * origin (it may have rebooted many times while cut off), a first sighting,
 * and a record not heard for P2_JUMP_TRUST_MS pass (a stale record can look
 * reachable through a neighbour's links and would otherwise refuse a real
 * restart for good). */
static bool p2_jump_refused(hub_state_t *state, const hub_client_t *from, const p2_rec_t *r,
                            uint64_t e, uint64_t s) {
  if (strcmp(p2_peer_uuid(state, from), r->origin) == 0 || !r->reach || r->epoch == 0 ||
      p2_jump_lapsed(r, e, s))
    return false;
  if (e > r->epoch + P2_EPOCH_JUMP || (e == r->epoch && s > r->seq + P2_SEQ_JUMP)) {
    state->p2->c_jumps++;
    return true;
  }
  return false;
}

/* ---------- frames ---------- */

static void p2_rx_snap(hub_state_t *state, hub_client_t *from, char **f) {
  p2_state_t *p = state->p2;
  uint64_t e, s, ttl;
  if (!p2_id_ok(f[1]) || !p2_num_ok(f[2], &e) || !p2_num_ok(f[3], &s) || !p2_num_ok(f[4], &ttl) ||
      ttl > P2_TTL_HOPS || !p2_es_sane(e, s) || e == 0 || strlen(f[5]) > P2_CAPS_MAX) {
    p->c_rx_bad++;
    return;
  }
  for (const char *c = f[5]; *c; c++)
    if (!((*c >= 'a' && *c <= 'z') || *c == ',' || *c == '-')) {
      p->c_rx_bad++;
      return;
    }
  char links[P2_MAX_LINKS][P2_ID_MAX + 1];
  int nl = 0;
  if (strcmp(f[6], "-") != 0) {
    char *l[P2_MAX_LINKS];
    int n = p2_split(f[6], ',', l, P2_MAX_LINKS);
    if (n < 0) {
      p->c_rx_bad++;
      return;
    }
    for (int i = 0; i < n; i++) {
      for (int k = 0; k < nl; k++)
        if (strcmp(links[k], l[i]) == 0) {
          p->c_rx_bad++;
          return;
        }
      if (!p2_id_ok(l[i])) {
        p->c_rx_bad++;
        return;
      }
      usnprintf(links[nl++], P2_ID_MAX + 1, "%s", l[i]);
    }
  }
  p2_bot_t *bots = NULL;
  int nb = 0;
  if (strcmp(f[7], "-") != 0) {
    char *b[P2_MAX_BOTS];
    int n = p2_split(f[7], ',', b, P2_MAX_BOTS);
    if (n < 0 || !(bots = calloc((size_t)n, sizeof(*bots)))) {
      p->c_rx_bad++;
      return;
    }
    for (int i = 0; i < n; i++) {
      char *kv[2] = {NULL, NULL};
      uint64_t since;
      if (p2_split(b[i], ':', kv, 2) != 2 || !p2_id_ok(kv[0]) || !p2_num_ok(kv[1], &since) ||
          p2_bot_idx(bots, nb, kv[0]) >= 0) {
        free(bots);
        p->c_rx_bad++;
        return;
      }
      usnprintf(bots[nb].id, sizeof(bots[nb].id), "%s", kv[0]);
      bots[nb++].since = (long long)since;
    }
  }
  from->p2_seen = true; /* a well-formed frame, new or not: the peer speaks presence v2 */
  if (!p2_dhandshake(state, from, f[1], strcmp(f[5], "-") ? f[5] : "")) {
    free(bots);
    return;
  }
  if (strcmp(f[1], p->self.origin) == 0) {
    free(bots);
    p2_self_claim(state, e, s);
    return;
  }
  p2_rec_t *r = p2_rec_get(p, f[1]);
  if (!r || !(e > r->epoch || (e == r->epoch && (s > r->seq ||
             (s == r->seq && r->caps_missing)))) ||
      p2_jump_refused(state, from, r, e, s)) {
    free(bots);
    return;
  }
  usnprintf(r->caps, sizeof(r->caps), "%s", strcmp(f[5], "-") ? f[5] : "");
  r->caps_missing = false;
  r->epoch = e;
  r->seq = s;
  r->nlinks = nl;
  memcpy(r->links, links, sizeof(links));
  free(r->bots);
  r->bots = bots;
  r->nbots = nb;
  r->stamp = ++p->stamp_ctr;
  r->rdirty = true;
  r->heard_ms = p2_now_ms();
  r->d.overlay_due = true;
  /* A pulled (ttl 0) record is news to our other peers too: pass it on, so a
   * repair spreads at once instead of one exchange per hop. */
  uint64_t out_ttl = ttl == 0 ? P2_TTL_HOPS - 1 : ttl - 1;
  if (out_ttl > 0) {
    char *buf = malloc(P2_MAX_FRAME);
    if (buf && p2_snap_frame(r, (int)out_ttl, buf, P2_MAX_FRAME) >= 0) p2_relay(state, buf, from, r);
    free(buf);
  }
  /* Reconcile now if it is reachable (the walk next tick catches the rest). */
  if (r->reach) {
    r->rdirty = false;
    hub_roster_p2_reconcile(state, r);
  }
}

/* True when (e, s) is new in r's P2_SEEN_WINDOW-wide window. */
static bool p2_win_new(p2_rec_t *r, uint64_t e, uint64_t s) {
  if (e != r->win_epoch) {
    if (e < r->win_epoch) return false;
    r->win_epoch = e;
    r->win_top = s;
    r->win_mask = 1;
    return true;
  }
  if (s > r->win_top) {
    uint64_t d = s - r->win_top;
    r->win_mask = d >= P2_SEEN_WINDOW ? 0 : r->win_mask << d;
    r->win_mask |= 1;
    r->win_top = s;
    return true;
  }
  uint64_t d = r->win_top - s;
  if (d >= P2_SEEN_WINDOW || (r->win_mask & (1ULL << d))) return false;
  r->win_mask |= 1ULL << d;
  return true;
}

/* Apply one change; false when it cannot be (a list is full): pull instead.
 * Adding what is there or removing what is not leaves the record as the
 * origin has it. */
static bool p2_apply(p2_rec_t *r, const char *op, const char *id, long long since) {
  if (op[0] == 'l') {
    int k = p2_link_idx(r, id);
    if (op[1] == '+') {
      if (k >= 0) return true;
      if (r->nlinks >= P2_MAX_LINKS) return false;
      usnprintf(r->links[r->nlinks++], P2_ID_MAX + 1, "%s", id);
    } else if (k >= 0) {
      memmove(r->links[k], r->links[k + 1], (size_t)(r->nlinks - k - 1) * sizeof(r->links[0]));
      r->nlinks--;
    }
    return true;
  }
  int k = p2_bot_idx(r->bots, r->nbots, id);
  if (op[1] == '+') {
    if (k < 0) {
      if (r->nbots >= P2_MAX_BOTS) return false;
      p2_bot_t *nbuf = realloc(r->bots, (size_t)(r->nbots + 1) * sizeof(*nbuf));
      if (!nbuf) return false;
      r->bots = nbuf;
      k = r->nbots++;
      usnprintf(r->bots[k].id, sizeof(r->bots[k].id), "%s", id);
    }
    r->bots[k].since = since;
  } else if (k >= 0) {
    memmove(&r->bots[k], &r->bots[k + 1], (size_t)(r->nbots - k - 1) * sizeof(r->bots[0]));
    r->nbots--;
  }
  return true;
}

/* D|origin|epoch|seq|ttl|op|id|since */
static void p2_rx_delta(hub_state_t *state, hub_client_t *from, char **f) {
  p2_state_t *p = state->p2;
  uint64_t e, s, ttl, since;
  bool op_ok = (f[5][0] == 'b' || f[5][0] == 'l') && (f[5][1] == '+' || f[5][1] == '-') &&
               f[5][2] == '\0';
  if (!p2_id_ok(f[1]) || !p2_num_ok(f[2], &e) || !p2_num_ok(f[3], &s) || !p2_num_ok(f[4], &ttl) ||
      ttl < 1 || ttl > P2_TTL_HOPS || !p2_es_sane(e, s) || e == 0 || s == 0 || !op_ok ||
      !p2_id_ok(f[6]) || !p2_num_ok(f[7], &since) || (f[5][0] == 'l' && !strcmp(f[6], f[1]))) {
    p->c_rx_bad++;
    return;
  }
  from->p2_seen = true; /* a well-formed frame, new or not: the peer speaks presence v2 */
  if (strcmp(f[1], p->self.origin) == 0) {
    p2_self_claim(state, e, s);
    return;
  }
  p2_rec_t *r = p2_rec_get(p, f[1]);
  if (!r || p2_jump_refused(state, from, r, e, s) || !p2_win_new(r, e, s)) return;
  if (e < r->epoch || (e == r->epoch && s <= r->seq)) return; /* stale: a snapshot had it */
  bool applied = false;
  bool new_epoch = e > r->epoch && s == 1;
  if (e == r->epoch && s == r->seq + 1) {
    applied = p2_apply(r, f[5], f[6], (long long)since);
  } else if (new_epoch) {
    r->epoch = e; /* a restart: its first change, on an empty record */
    r->seq = 0;
    r->caps[0] = '\0';
    r->caps_missing = true;
    r->pull_next_ms = 0;
    r->nlinks = 0;
    free(r->bots);
    r->bots = NULL;
    r->nbots = 0;
    applied = p2_apply(r, f[5], f[6], (long long)since);
  }
  if (applied) {
    r->seq = s;
    r->stamp = ++p->stamp_ctr;
    r->rdirty = true;
    r->d.overlay_due = true;
  }
  if (!applied || new_epoch) {
    p2_pull(state, r, from); /* missing caps, a gap or a full list: fetch the record */
  }
  if (e == r->epoch) r->heard_ms = p2_now_ms();
  if (ttl > 1) {
    char buf[P2_ID_MAX * 2 + 96];
    usnprintf(buf, sizeof(buf), "D|%s|%" PRIu64 "|%" PRIu64 "|%d|%s|%s|%" PRIu64, f[1], e, s,
             (int)ttl - 1, f[5], f[6], since);
    p2_relay(state, buf, from, r);
  }
  if (applied && r->reach) {
    r->rdirty = false;
    hub_roster_p2_reconcile(state, r);
  }
}

/* H|count|hash: a mismatch with ours asks for the sender's full digest. */
static void p2_rx_hash(hub_state_t *state, hub_client_t *from, char **f) {
  p2_state_t *p = state->p2;
  uint64_t cnt;
  size_t hl = strlen(f[2]);
  bool ok = p2_num_ok(f[1], &cnt) && cnt <= MAX_MESH_HUBS + 1 && hl == 16;
  for (size_t i = 0; ok && i < hl; i++)
    ok = (f[2][i] >= '0' && f[2][i] <= '9') || (f[2][i] >= 'a' && f[2][i] <= 'f');
  if (!ok) {
    p->c_rx_bad++;
    return;
  }
  int n = 0;
  char mine[17];
  usnprintf(mine, sizeof(mine), "%016" PRIx64, p2_hash(p, &n, false));
  if ((uint64_t)n == cnt && strcmp(mine, f[2]) == 0) return;
  p->c_digest_miss++;
  p2_send_digest(state, from, 'W');
}

/* G / W: pull every origin the sender holds newer.  All entries are checked
 * before any is acted on: a bad digest does nothing. */
static bool p2_rx_digest(hub_state_t *state, hub_client_t *from, char *list) {
  p2_state_t *p = state->p2;
  char *ent[MAX_MESH_HUBS + 1];
  int n = p2_split(list, ',', ent, MAX_MESH_HUBS + 1);
  if (n < 0) {
    p->c_rx_bad++;
    return false;
  }
  uint64_t es[MAX_MESH_HUBS + 1], ss[MAX_MESH_HUBS + 1];
  char *os[MAX_MESH_HUBS + 1];
  for (int i = 0; i < n; i++) {
    char *kv[3] = {NULL, NULL, NULL};
    if (p2_split(ent[i], ':', kv, 3) != 3 || !p2_id_ok(kv[0]) || !p2_num_ok(kv[1], &es[i]) ||
        !p2_num_ok(kv[2], &ss[i]) || !p2_es_sane(es[i], ss[i])) {
      p->c_rx_bad++;
      return false;
    }
    os[i] = kv[0];
  }
  for (int i = 0; i < n; i++) {
    if (strcmp(os[i], p->self.origin) == 0) {
      p2_self_claim(state, es[i], ss[i]);
      continue;
    }
    p2_rec_t *r = p2_rec_get(p, os[i]);
    if (!r) continue;
    if ((es[i] > r->epoch || (es[i] == r->epoch && (ss[i] > r->seq ||
         (ss[i] == r->seq && r->caps_missing)))) &&
        !p2_jump_refused(state, from, r, es[i], ss[i]))
      p2_pull(state, r, from);
  }
  return true;
}

static void p2_send_k(hub_state_t *state, hub_client_t *c) {
  p2_state_t *p = state->p2;
  int n = 0;
  uint64_t h = p2_hash(p, &n, true);
  char buf[64];
  usnprintf(buf, sizeof(buf), "K|%d|%016" PRIx64 "|%016" PRIx64, n, h, p2_items_fnv(&p->own));
  p2_tx(state, c, buf);
  p->c_keys++;
}

/* K|count|fnv64|ownfnv: versions differ -> both digests; versions agree ->
 * our copy of the sender's own items is checked against its own hash. */
static void p2_rx_k(hub_state_t *state, hub_client_t *from, char **f) {
  p2_state_t *p = state->p2;
  uint64_t cnt;
  if (!p2_num_ok(f[1], &cnt) || cnt > MAX_MESH_HUBS + 1 || !p2_hex16(f[2]) || !p2_hex16(f[3])) {
    p->c_rx_bad++;
    return;
  }
  int n = 0;
  char mine[17];
  usnprintf(mine, sizeof(mine), "%016" PRIx64, p2_hash(p, &n, true));
  if ((uint64_t)n != cnt || strcmp(mine, f[2]) != 0) {
    p->c_digest_miss++;
    p2_send_digest(state, from, 'W');
    p2_send_ddigest(state, from, 'V');
    return;
  }
  p2_rec_t *r = p2_rec_find(p, p2_peer_uuid(state, from));
  if (!r) return;
  char theirs[17];
  usnprintf(theirs, sizeof(theirs), "%016" PRIx64, p2_items_fnv(&r->d.items));
  if (strcmp(theirs, f[3]) != 0 && p2_dpull(state, r, from)) {
    p2_dst_t *d = &r->d;
    /* Only a direct reply at this version may repair equal-version items. */
    if (d->d_epoch == r->epoch && d->d_epoch > 0) {
      if (d->sn_on && d->sn_epoch == d->d_epoch && d->sn_iseq == d->d_iseq) {
        hub_p2_items_clear(&d->sn);
        d->sn_on = false;
      }
      d->repair_epoch = d->d_epoch;
      d->repair_iseq = d->d_iseq;
      d->repair_hash = strtoull(f[3], NULL, 16);
      d->repair_serial = from->conn_serial;
    }
  } else if (strcmp(theirs, f[3]) == 0) {
    r->d.repair_epoch = 0;
  }
}

void hub_p2_rx(hub_state_t *state, hub_client_t *from, const char *payload) {
  p2_state_t *p = state->p2;
  if (!p || !payload) return;
  if (!p2_peer_uuid(state, from)[0]) return; /* not a configured, linked peer */
  p->c_rx++;
  size_t len = strnlen(payload, P2_MAX_FRAME + 1);
  if (len > P2_MAX_FRAME) {
    p->c_rx_bad++;
    return;
  }
  char *copy = malloc(len + 1);
  if (!copy) return;
  memcpy(copy, payload, len + 1);
  char *f[P2_SPLIT_MAX];
  /* N keeps its items (which hold '|') whole in field 7 */
  int n = (copy[0] == 'N' && copy[1] == '|') ? p2_splitn(copy, '|', f, 8)
                                             : p2_split(copy, '|', f, P2_SPLIT_MAX);
  bool d_ok = from->p2_d; /* detail only from a peer whose own S said caps d */
  if (n >= 8 && strcmp(f[0], "I") == 0 && d_ok) {
    p2_rx_item(state, from, f, n);
  } else if (n == 8 && strcmp(f[0], "N") == 0 && d_ok) {
    p2_rx_dsnap(state, from, f);
  } else if (n == 4 && strcmp(f[0], "K") == 0 && d_ok) {
    p2_rx_k(state, from, f);
  } else if (n == 2 && strcmp(f[0], "V") == 0 && d_ok) {
    if (p2_rx_ddigest(state, from, f[1])) p2_send_ddigest(state, from, 'U');
  } else if (n == 2 && strcmp(f[0], "U") == 0 && d_ok) {
    p2_rx_ddigest(state, from, f[1]);
  } else if (n == 2 && strcmp(f[0], "Y") == 0 && d_ok) {
    p2_rx_dpull(state, from, f[1]);
  } else if (n == 8 && strcmp(f[0], "S") == 0) {
    p2_rx_snap(state, from, f);
  } else if (n == 8 && strcmp(f[0], "D") == 0) {
    p2_rx_delta(state, from, f);
  } else if (n == 3 && strcmp(f[0], "H") == 0) {
    p2_rx_hash(state, from, f);
  } else if (n == 2 && strcmp(f[0], "G") == 0) {
    p2_rx_digest(state, from, f[1]);
  } else if (n == 2 && strcmp(f[0], "W") == 0) {
    if (p2_rx_digest(state, from, f[1])) p2_send_digest(state, from, 'G');
  } else if (n == 2 && strcmp(f[0], "R") == 0) {
    if (!p2_id_ok(f[1])) {
      p->c_rx_bad++;
    } else {
      const p2_rec_t *r = strcmp(f[1], p->self.origin) == 0 ? &p->self : p2_rec_find(p, f[1]);
      char *buf = malloc(P2_MAX_FRAME);
      if (buf && r && r->epoch > 0 && p2_snap_frame(r, 0, buf, P2_MAX_FRAME) >= 0)
        p2_tx(state, from, buf);
      free(buf);
    }
  } else if (n < 1 || strlen(f[0]) != 1) {
    p->c_rx_bad++;
  } /* else: a tag of a later phase, ignored */
  free(copy);
}

/* ---------- link-up, tick ---------- */

void hub_p2_init(hub_state_t *state) {
  if (state->p2) return;
  state->p2 = calloc(1, sizeof(*state->p2));
  if (!state->p2) {
    hub_log_error("[PRESENCE] OOM: presence v2 off\n");
    return;
  }
  p2_state_t *p = state->p2;
  usnprintf(p->self.origin, sizeof(p->self.origin), "%s", state->hub_uuid);
  usnprintf(p->self.caps, sizeof(p->self.caps), "%s", P2_CAPS_SELF); /* G1 detail capable */
  bool epoch_may_write;
  p->self.epoch = p2_epoch_read(&epoch_may_write) + 1;
  p->epoch_keep = !epoch_may_write;
  if (epoch_may_write) p2_epoch_write(p->self.epoch);
  int64_t now = p2_now_ms();
  /* The full round lands half a digest period off the digest ticks. */
  p->next_full_ms = now + P2_FULL_EVERY_MS + P2_DIGEST_MS / 2;
  p->next_digest_ms = now + P2_DIGEST_MS;
  p->tokens_milli = (int64_t)P2_BUCKET_BURST * 1000;
  p->bucket_ms = now;
  /* never on a digest or full-round tick */
  p->next_dfull_ms = now + P2_DFULL_EVERY_MS + P2_DIGEST_MS / 3;
  p->dtokens_milli = (int64_t)P2_DBUCKET_BURST * 1000;
  p->dbucket_ms = now;
  p->dstorm_last_ms = now - P2_STORM_GAP_MS;
}

/* A peer link just authenticated: our record (ttl 0, for it alone) and our
 * digest, so each side pulls what the other holds newer, far hubs included. */
void hub_p2_link_up(hub_state_t *state, hub_client_t *peer) {
  p2_state_t *p = state->p2;
  if (!p || !p2_peer_uuid(state, peer)[0]) return;
  p2_refresh_self(state, peer); /* the others hear of this link as a delta */
  char *buf = malloc(P2_MAX_FRAME);
  if (buf && p2_snap_frame(&p->self, 0, buf, P2_MAX_FRAME) >= 0) p2_tx(state, peer, buf);
  free(buf);
  p2_send_digest(state, peer, 'G');
}

/* Every hub here linked to a v2 peer (a dialled link once it has answered) and
 * every hub in the mesh map with a record: only then may the walk say "gone". */
static bool p2_ready(const hub_state_t *state) {
  const p2_state_t *p = state->p2;
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type == CLIENT_HUB && c->authenticated && c->peer_heard && !c->p2_seen) return false;
  }
  for (int i = 0; i < state->mesh_hub_count; i++) {
    const char *u = state->mesh_hubs[i].uuid;
    if (strcmp(u, p->self.origin) == 0) continue;
    const p2_rec_t *r = p2_rec_find_c(p, u);
    if (!r || r->epoch == 0) return false;
  }
  return true;
}

static void p2_reach(hub_state_t *state, int64_t now) {
  p2_state_t *p = state->p2;
  char queue[MAX_MESH_HUBS * 2][P2_ID_MAX + 1];
  int qh = 0, qt = 0;
  bool mark[MAX_MESH_HUBS] = {0};
  for (int i = 0; i < p->self.nlinks && qt < MAX_MESH_HUBS * 2; i++)
    usnprintf(queue[qt++], P2_ID_MAX + 1, "%s", p->self.links[i]);
  while (qh < qt) {
    const p2_rec_t *r = p2_rec_find(p, queue[qh++]);
    if (!r) continue;
    mark[r - p->recs] = true;
    for (int l = 0; l < r->nlinks; l++) {
      const char *q = r->links[l];
      if (strcmp(q, p->self.origin) == 0) continue;
      const p2_rec_t *rq = p2_rec_find(p, q);
      if (rq && rq->epoch > 0 && p2_link_idx(rq, r->origin) < 0) continue;
      bool dup = false;
      for (int k = 0; k < qt && !dup; k++) dup = strcmp(queue[k], q) == 0;
      if (!dup && qt < MAX_MESH_HUBS * 2) usnprintf(queue[qt++], P2_ID_MAX + 1, "%s", q);
    }
  }
  for (int i = 0; i < p->nrecs; i++) {
    p2_rec_t *r = &p->recs[i];
    if (mark[i]) {
      if (!r->reach) r->rdirty = true;
      r->reach = true;
      r->purged = false;
    } else {
      if (r->reach || r->gone_ms == 0) r->gone_ms = now;
      r->reach = false;
    }
  }
  /* Detail reach: over detail hubs only.  From our linked d-peers, then r -> q where both records say caps
   * d and q's record lists r. */
  bool dm[MAX_MESH_HUBS] = {0};
  int dq[MAX_MESH_HUBS], dh = 0, dt = 0;
  hub_client_t *cl[MAX_PEERS];
  const char *ids[MAX_PEERS];
  int nl = p2_linked(state, cl, ids, MAX_PEERS);
  for (int i = 0; i < nl; i++) {
    if (!cl[i]->p2_d) continue;
    const p2_rec_t *r = p2_rec_find(p, ids[i]);
    if (!r || !p2_caps_has_d(r->caps) || dm[r - p->recs]) continue;
    dm[r - p->recs] = true;
    dq[dt++] = (int)(r - p->recs);
  }
  while (dh < dt) {
    const p2_rec_t *r = &p->recs[dq[dh++]];
    for (int l = 0; l < r->nlinks; l++) {
      if (strcmp(r->links[l], p->self.origin) == 0) continue;
      const p2_rec_t *rq = p2_rec_find(p, r->links[l]);
      if (!rq || !p2_caps_has_d(rq->caps) || p2_link_idx(rq, r->origin) < 0 || dm[rq - p->recs])
        continue;
      dm[rq - p->recs] = true;
      dq[dt++] = (int)(rq - p->recs);
    }
  }
  for (int i = 0; i < p->nrecs; i++) p->recs[i].d.dreach = dm[i] && mark[i];
}

static bool p2_rec_current(const p2_rec_t *r) {
  return r->reach && r->d.dreach && r->epoch > 0 && r->d.d_epoch == r->epoch && r->d.d_iseq > 0;
}

/* bot move (hub_logic.c bot_move_act): the target need not be a peer of the
 * bot's hub, only reachable over the mesh now. */
bool hub_p2_hub_reachable(const hub_state_t *state, const char *uuid) {
  const p2_state_t *p = state->p2;
  if (!p || !uuid || !uuid[0]) return false;
  const p2_rec_t *r = p2_rec_find_c(p, uuid);
  return r && r->epoch > 0 && r->reach;
}

const p2_items_t *hub_p2_detail_items(const hub_state_t *state, const char *origin) {
  const p2_state_t *p = state->p2;
  if (!p || !origin) return NULL;
  const p2_rec_t *r = p2_rec_find_c(p, origin);
  return r && p2_rec_current(r) ? &r->d.items : NULL;
}

/* Runs from every maintenance pass; the work below needs no finer clock than
 * P2_TICK_MS, so a busy select() loop does not repeat it per event. */
void hub_p2_tick(hub_state_t *state) {
  p2_state_t *p = state->p2;
  if (!p) return;
  int64_t now = p2_now_ms();
  if (p->last_tick_ms && now - p->last_tick_ms < P2_TICK_MS) return;
  p->last_tick_ms = now;
  p2_refresh_self(state, NULL);
  if (now >= p->next_drefresh_ms) {
    p->next_drefresh_ms = now + P2_DREFRESH_MS;
    p2_detail_refresh_self(state);
  }
  if (p->dstorm && now - p->dstorm_last_ms >= P2_STORM_GAP_MS) {
    p->dstorm = false;
    p->dstorm_last_ms = now;
    p->iseq++;
    p2_dflood_self(state);
    p->c_dstorms++;
  }
  if (now >= p->next_dfull_ms) {
    p->next_dfull_ms = now + P2_DFULL_EVERY_MS;
    p->iseq++;
    p2_dflood_self(state);
  }
  if (now >= p->next_full_ms) {
    p->next_full_ms = now + P2_FULL_EVERY_MS;
    p->self.seq++;
    p->dirty = true;
  }
  if (p->dirty && now - p->last_flood_ms >= P2_STORM_GAP_MS) {
    p2_flood_self(state);
    p->c_snaps++;
  }
  if (now >= p->next_digest_ms) {
    p->next_digest_ms = now + P2_DIGEST_MS;
    hub_client_t *cl[MAX_PEERS];
    const char *ids[MAX_PEERS];
    int n = p2_linked(state, cl, ids, MAX_PEERS);
    for (int i = 0; i < n; i++) {
      if (cl[i]->p2_d)
        p2_send_k(state, cl[i]); /* K replaces H on a detail link */
      else
        p2_send_hash(state, cl[i]);
    }
  }
  p2_reach(state, now);
  bool ready = p2_ready(state);
  p->ready = ready;
  bool rec_due = now >= p->next_reconcile_ms;
  if (rec_due) p->next_reconcile_ms = now + P2_RECONCILE_MS;
  for (int i = 0; i < p->nrecs; i++) {
    p2_rec_t *r = &p->recs[i];
    if (r->epoch == 0) continue;
    if (r->reach) {
      /* Only when its record or its roster entries changed since. */
      if (rec_due && r->rdirty) {
        r->rdirty = false;
        hub_roster_p2_reconcile(state, r);
      }
    } else if (ready && now - r->gone_ms >= P2_GRACE_MS && (!r->purged || r->rdirty)) {
      /* Once per outage, and again only if a late frame brought entries of
       * it back (roster_upsert marks rdirty). */
      r->rdirty = false;
      int n = hub_roster_p2_drop_hub(state, r->origin);
      if (!r->purged && n > 0) {
        hub_log_info("[PRESENCE] %s unreachable: dropped from the mesh view\n",
                     hub_who(state, 'h', r->origin));
        p->c_purges++;
      }
      r->purged = true;
    }
  }
  /* The view from detail: on a change, on turning current, and every
   * P2_DOVERLAY_MS (keeps the view inside BOT_ROSTER_TTL). */
  for (int i = 0; i < p->nrecs; i++) {
    p2_rec_t *r = &p->recs[i];
    bool cur = p2_rec_current(r);
    if (cur && (r->d.overlay_due || !r->d.was_current || now - r->d.overlay_ms >= P2_DOVERLAY_MS)) {
      r->d.overlay_due = false;
      r->d.overlay_ms = now;
      hub_roster_p2_detail(state, r);
      p->c_dviews++;
    }
    r->d.was_current = cur;
  }
}

/* roster_upsert touched an entry of `hub_uuid`: its record is compared with
 * the roster again on the next reconcile pass (P2_RECONCILE_MS), and only
 * then; an idle mesh costs no reconcile work. */
void hub_p2_roster_touched(hub_state_t *state, const char *hub_uuid) {
  if (!state->p2 || !hub_uuid) return;
  p2_rec_t *r = p2_rec_find(state->p2, hub_uuid);
  if (r) r->rdirty = true;
}

/* For display: a hub the walk cannot reach right now (no grace). */
bool hub_p2_hub_gone(const hub_state_t *state, const char *uuid) {
  const p2_state_t *p = state->p2;
  if (!p || !uuid || !uuid[0]) return false;
  const p2_rec_t *r = p2_rec_find_c(p, uuid);
  return r && r->epoch > 0 && !r->reach && p->ready; /* the last tick's p2_ready */
}

/* phase 3: a link whose keepalive is the 15 s digest rather than pings — a
 * connected configured peer: every hub the mesh admits (MESH_MIN_VERSION
 * 2.5.3) runs v2 and sends `H` every P2_DIGEST_MS from link-up.  Its liveness
 * is the digest; it is pinged no more and dropped after P2_LINK_TIMEOUT
 * unheard.  A bot and an unconfigured inbound hub are not such links and keep
 * the ping and CLIENT_TIMEOUT. */
bool hub_p2_digest_keepalive(const hub_state_t *state, const hub_client_t *c) {
  if (!c || c->type != CLIENT_HUB || !c->authenticated) return false;
  for (int p = 0; p < state->peer_count; p++)
    if (state->peers[p].connected && state->peers[p].fd == c->fd) return true;
  return false;
}
