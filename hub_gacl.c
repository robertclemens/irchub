/* hub_gacl.c — mesh-wide ACL bans (2.5.7, docs/plans/2026-12-13_global_acl_plan.md).
 *
 *   gx|<pattern>|<a|c>|<add_ts>|<del_ts>|<by_uuid>|<by_name>|<by_hub>|<reason>|<del_by>
 *
 * Deny only.  One record per (pattern, scope), merged field-wise: the newest
 * add_ts carries by_uuid / by_name / by_hub / reason, the newest del_ts
 * carries del_by.  Live when add_ts > del_ts (same second: deleted, the LWW
 * tie rule).  by_name rides field_codec; a reason never holds '|' (refused
 * when typed, dropped when read).  Synced to peers whose presence S says
 * caps g; written to the config as the same line. */
#include "hub.h"
#include <limits.h>
#include "hub_addr.h"
#include "field_codec.h"
#include "utf8_cut.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool hub_gacl_live(const hub_gacl_t *g) { return g->add_ts > g->del_ts; }

int hub_gacl_live_count(const hub_state_t *state) {
  int n = 0;
  for (int i = 0; i < state->gacl_count; i++) n += hub_gacl_live(&state->gacl[i]);
  return n;
}

hub_gacl_t *hub_gacl_find(hub_state_t *state, const hub_ip_acl_t *e) {
  for (int i = 0; i < state->gacl_count; i++) {
    const hub_ip_acl_t *x = &state->gacl[i].e;
    if (x->family == e->family && x->prefix == e->prefix && x->console == e->console &&
        memcmp(x->net, e->net, sizeof(x->net)) == 0)
      return &state->gacl[i];
  }
  return NULL;
}

/* "" or a 36-character uuid of hex digits and '-'. */
static bool uuid_field_ok(const char *s, size_t n) {
  if (n == 0) return true;
  if (n != 36) return false;
  for (size_t i = 0; i < n; i++)
    if (!isxdigit((unsigned char)s[i]) && s[i] != '-') return false;
  return true;
}

static bool text_ok(const char *s, size_t n) {
  for (size_t i = 0; i < n; i++)
    if ((unsigned char)s[i] < 0x20 || s[i] == 0x7f || s[i] == '|') return false;
  return true;
}

static bool ts_field(const char *s, size_t n, time_t *out) {
  if (n == 0 || n > 19) return false;
  long long v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    int d = s[i] - '0';
    /* GA-1: past i64 max is refused, as Rust's parse::<i64> refuses it */
    if (v > (LLONG_MAX - d) / 10) return false;
    v = v * 10 + d;
  }
  *out = (time_t)v;
  return true;
}

bool hub_gacl_parse(const char *rest, hub_gacl_t *out) {
  memset(out, 0, sizeof(*out));
  const char *f[GACL_FIELDS];
  size_t fl[GACL_FIELDS];
  int n = 0;
  const char *s = rest;
  for (;;) {
    const char *bar = strchr(s, '|');
    if (n == GACL_FIELDS) break;     /* a later version's extra fields: ignored */
    f[n] = s;
    fl[n] = bar ? (size_t)(bar - s) : strcspn(s, "\n");
    n++;
    if (!bar) break;
    s = bar + 1;
  }
  if (n != GACL_FIELDS) return false;
  char pat[IP_ACL_INPUT_MAX];
  if (fl[0] == 0 || fl[0] >= sizeof(pat)) return false;
  memcpy(pat, f[0], fl[0]);
  pat[fl[0]] = '\0';
  if (!hub_ip_acl_parse(pat, &out->e) || strcmp(pat, out->e.pattern) != 0) return false;
  if (fl[1] != 1 || (f[1][0] != 'a' && f[1][0] != 'c')) return false;
  out->e.console = f[1][0] == 'c';
  if (!ts_field(f[2], fl[2], &out->add_ts) || !ts_field(f[3], fl[3], &out->del_ts)) return false;
  if ((out->add_ts == 0 && out->del_ts == 0) || hub_ts_ahead(out->add_ts) ||
      hub_ts_ahead(out->del_ts))
    return false;
  if (!uuid_field_ok(f[4], fl[4]) || !uuid_field_ok(f[6], fl[6]) || !uuid_field_ok(f[8], fl[8]))
    return false;
  char name[3 * ACL_BY_NAME_MAX + 1];
  if (fl[5] >= sizeof(name) || fl[7] > ACL_REASON_MAX || !text_ok(f[7], fl[7])) return false;
  memcpy(name, f[5], fl[5]);
  name[fl[5]] = '\0';
  if (!field_unescape(name, name, sizeof(name)) || strlen(name) > ACL_BY_NAME_MAX) return false;
  for (const char *p = name; *p; p++)
    if ((unsigned char)*p < 0x20 || *p == 0x7f) return false;
  memcpy(out->e.by_uuid, f[4], fl[4]);
  usnprintf(out->e.by_name, sizeof(out->e.by_name), "%s", name);
  memcpy(out->by_hub, f[6], fl[6]);
  memcpy(out->e.reason, f[7], fl[7]);
  memcpy(out->del_by, f[8], fl[8]);
  out->e.added = out->add_ts;
  return true;
}

int hub_gacl_format(const hub_gacl_t *g, char *buf, size_t cap) {
  int w = usnprintf(buf, cap, "gx|%s|%c|%lld|%lld|%s|%s|%s|%s|%s\n", g->e.pattern,
                    g->e.console ? 'c' : 'a', (long long)g->add_ts, (long long)g->del_ts,
                    g->e.by_uuid, field_esc_tmp(g->e.by_name), g->by_hub, g->e.reason, g->del_by);
  return w > 0 && (size_t)w < cap ? w : -1;
}

/* The newest delete stamp a full table may drop: older than the purge age
 * (TOMB_MIN_AGE_OFF when autopurge is off), as evict_oldest_tombstone in
 * hub_storage.c.  A younger tombstone may still be the only thing that
 * stops an old add of that entry coming back (review 2026-12-13 GA-3). */
static time_t droppable_before(const hub_state_t *state) {
  long keep = state->purge_days_setting > 0 ? (long)state->purge_days_setting * 86400L
                                            : TOMB_MIN_AGE_OFF;
  return time(NULL) - keep;
}

/* The oldest tombstone a full table may drop, or -1 (none: the table is
 * full until a purge or the purge age frees one). */
static int droppable_tomb(const hub_state_t *state) {
  time_t before = droppable_before(state);
  int old = -1;
  for (int i = 0; i < state->gacl_count; i++)
    if (!hub_gacl_live(&state->gacl[i]) && state->gacl[i].del_ts < before &&
        (old < 0 || state->gacl[i].del_ts < state->gacl[old].del_ts))
      old = i;
  return old;
}

bool hub_gacl_has_room(const hub_state_t *state) {
  return state->gacl_count < MAX_GLOBAL_ACL || droppable_tomb(state) >= 0;
}

/* Room for one more record: only a tombstone past the purge age goes, never
 * a live one or a younger tombstone (GA-3: the add is refused instead). */
static bool make_room(hub_state_t *state) {
  if (state->gacl_count < MAX_GLOBAL_ACL) return true;
  int old = droppable_tomb(state);
  if (old < 0) return false;
  memmove(&state->gacl[old], &state->gacl[old + 1],
          sizeof(state->gacl[0]) * (size_t)(state->gacl_count - old - 1));
  state->gacl_count--;
  memset(&state->gacl[state->gacl_count], 0, sizeof(state->gacl[0]));
  return true;
}

hub_gacl_t *hub_gacl_merge(hub_state_t *state, const hub_gacl_t *in, int *change) {
  *change = GACL_SAME;
  hub_gacl_t *cur = hub_gacl_find(state, &in->e);
  if (!cur) {
    /* a tombstone a purge just removed is not re-created (PURGE_FLOOR_HOLD) */
    if (!hub_gacl_live(in) && hub_purge_floor_blocks(state, in->del_ts)) return NULL;
    if (!make_room(state)) {
      hub_log_warning("[ACCESS_CONTROL] Global deny list full (%d entries); dropping %s\n",
                      MAX_GLOBAL_ACL, in->e.pattern);
      return NULL;
    }
    cur = &state->gacl[state->gacl_count++];
    *cur = *in;
    cur->e.last_hit = 0;
    cur->e.hits = 0;
    *change = hub_gacl_live(cur) ? GACL_ADDED : GACL_STORED;
    if (*change == GACL_ADDED && hub_gacl_live_count(state) > MAX_GLOBAL_ACL_LIVE)
      hub_log_warning("[ACCESS_CONTROL] The global deny list holds %d live entries, over the "
                      "%d the console allows (concurrent adds on several hubs)\n",
                      hub_gacl_live_count(state), MAX_GLOBAL_ACL_LIVE);
    return cur;
  }
  bool was = hub_gacl_live(cur), touched = false;
  /* GA-2: equal stamps settle by the mesh tie rule (greater string wins), so
   * hubs that saw the same second's writes keep the same by/reason: the
   * full formatted tail "by_uuid|by_name(escaped)|by_hub|reason" for an
   * add, the del_by text for a delete. */
  bool add_tie = false;
  if (in->add_ts == cur->add_ts) {
    char ta[GACL_LINE_MAX], tb[GACL_LINE_MAX];
    usnprintf(ta, sizeof(ta), "%s|%s|%s|%s", in->e.by_uuid, field_esc_tmp(in->e.by_name),
              in->by_hub, in->e.reason);
    usnprintf(tb, sizeof(tb), "%s|%s|%s|%s", cur->e.by_uuid, field_esc_tmp(cur->e.by_name),
              cur->by_hub, cur->e.reason);
    add_tie = strcmp(ta, tb) > 0;
  }
  if (in->add_ts > cur->add_ts || add_tie) {
    cur->add_ts = in->add_ts;
    cur->e.added = in->add_ts;
    memcpy(cur->e.by_uuid, in->e.by_uuid, sizeof(cur->e.by_uuid));
    memcpy(cur->e.by_name, in->e.by_name, sizeof(cur->e.by_name));
    memcpy(cur->by_hub, in->by_hub, sizeof(cur->by_hub));
    memcpy(cur->e.reason, in->e.reason, sizeof(cur->e.reason));
    touched = true;
  }
  if (in->del_ts > cur->del_ts ||
      (in->del_ts == cur->del_ts && strcmp(in->del_by, cur->del_by) > 0)) {
    cur->del_ts = in->del_ts;
    memcpy(cur->del_by, in->del_by, sizeof(cur->del_by));
    touched = true;
  }
  if (!touched) return cur;
  bool now = hub_gacl_live(cur);
  *change = was == now ? GACL_STORED : now ? GACL_ADDED : GACL_REMOVED;
  return cur;
}

bool hub_gacl_append(hub_state_t *state, char *buf, int max_len, int *off) {
  for (int i = 0; i < state->gacl_count; i++) {
    if (max_len - *off <= 1) return false;
    int w = hub_gacl_format(&state->gacl[i], buf + *off, (size_t)(max_len - *off));
    if (w < 0) return false;
    *off += w;
  }
  return true;
}

int hub_gacl_purge(hub_state_t *state, time_t cutoff) {
  int keep = 0, purged = 0;
  for (int i = 0; i < state->gacl_count; i++) {
    hub_gacl_t *g = &state->gacl[i];
    if (!hub_gacl_live(g) && (cutoff == 0 || g->del_ts < cutoff)) {
      purged++;
      continue;
    }
    if (keep != i) state->gacl[keep] = *g;
    keep++;
  }
  for (int i = keep; i < state->gacl_count; i++) memset(&state->gacl[i], 0, sizeof(state->gacl[0]));
  state->gacl_count = keep;
  if (purged) state->config_dirty = true;
  return purged;
}

/* A network join: the old network's entries, tombstones included, are not
 * the new one's. */
void hub_gacl_reset(hub_state_t *state) {
  memset(state->gacl, 0, sizeof(state->gacl));
  state->gacl_count = 0;
  state->config_dirty = true;
}

/* The trusted loopback addresses: same host, as the console's loopback
 * trust (127.0.0.1, ::1).  Other 127/8 addresses are ordinary. */
bool hub_gacl_trusted_lo(const char *ip) {
  return !strcmp(ip, "127.0.0.1") || !strcmp(ip, "::1");
}

/* One of this hub's configured peers: its literal address, its last lookup
 * answers, or the address it last linked from.  A global entry never
 * refuses it (plan D3), nor 127.0.0.1 / ::1. */
bool hub_gacl_exempt(const hub_state_t *state, const char *ip) {
  if (hub_gacl_trusted_lo(ip)) return true;
  for (int i = 0; i < state->peer_count; i++) {
    const hub_peer_config_t *p = &state->peers[i];
    if (!strcmp(p->ip, ip) || (p->remote_ip[0] && !strcmp(p->remote_ip, ip))) return true;
    for (int k = 0; k < p->resolved_n && k < HUB_RESOLVE_MAX; k++)
      if (!strcmp(p->resolved[k], ip)) return true;
  }
  return false;
}
