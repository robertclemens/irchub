/* hub_pool.c — the hub side of the IRC server pool (2.5.4).
 *
 * Plan: docs/plans/2026-10-29_server_pool_plan.md.  The N|/S| records live in
 * global_entries[] (hub_storage.c: hub_storage_put_record, validated by
 * pool_rec.c); this file holds what acts on them: the bots' NETWORK= reports
 * (CMD_SERVER_REPORT), learning the network's name and flagging an entry
 * wrongnet. */
#include "hub.h"
#include "utf8_cut.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Volatile strike list per entry (§4.1): the distinct bots that reported it
 * wrong in the last POOL_STRIKE_WINDOW seconds. */
#define POOL_STRIKE_BOTS    4
#define POOL_STRIKE_WINDOW  3600
#define POOL_STRIKES_NEEDED 2
typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  char bot[POOL_STRIKE_BOTS][64];
  time_t at[POOL_STRIKE_BOTS];
} pool_strikes_t;
static pool_strikes_t g_strikes[MAX_POOL_SERVERS];

/* Volatile: the NETWORK= a "linked" report last warned about, per entry, so
 * the warning is logged once per name (once more after a restart).  Not the
 * record's seen field: that holds a wrongnet entry's name only. */
typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  char net[POOL_NET_NAME_MAX + 1];
} pool_linked_t;
static pool_linked_t g_linked[MAX_POOL_SERVERS];

/* true when this entry was already noted linked under this name; else notes it */
static bool linked_noted(const char *uuid, const char *network) {
  pool_linked_t *slot = NULL;
  for (int i = 0; i < MAX_POOL_SERVERS; i++) {
    if (strcmp(g_linked[i].uuid, uuid) == 0) {
      if (strcmp(g_linked[i].net, network) == 0) return true;
      slot = &g_linked[i];
      break;
    }
    if (!slot && !g_linked[i].uuid[0]) slot = &g_linked[i];
  }
  if (!slot) slot = &g_linked[0]; /* full: more entries than the pool holds */
  usnprintf(slot->uuid, sizeof(slot->uuid), "%s", uuid);
  usnprintf(slot->net, sizeof(slot->net), "%s", network);
  return false;
}

static void announce(hub_state_t *state, const char *key, const char *value, time_t ts) {
  char line[POOL_N_LINE_MAX + POOL_S_LINE_MAX];
  int w = usnprintf(line, sizeof(line), "%s|%s|%lld\n", key, value, (long long)ts);
  if (w > 0 && w < (int)sizeof(line)) hub_broadcast_sync_to_peers(state, line, -1);
  state->config_dirty = true;
  state->bot_config_pending = true;
}

/* The stored N| of `net_id`, or the default (name not learned) with *ts 0. */
static void net_get(const hub_state_t *state, const char *net_id, pool_net_t *out, time_t *ts) {
  int i = hub_global_find(state, "N", net_id);
  if (i >= 0 && pool_net_parse(state->global_entries[i].value, out)) {
    *ts = state->global_entries[i].timestamp;
    return;
  }
  memset(out, 0, sizeof(*out));
  usnprintf(out->net_id, sizeof(out->net_id), "%s", net_id);
  usnprintf(out->label, sizeof(out->label), "%s", net_id);
  out->pace_gap = hub_pool_default_pace();
  *ts = 0;
}

/* The pace gap of a network with no N| stored. */
int hub_pool_default_pace(void) {
#ifdef IRC_TEST_HOOKS
  /* A testnet has every bot on one host and one server: a 15 s gap per slot
   * would hold its tenth bot off IRC for two minutes. */
  const char *hook = getenv("IRCHUB_TEST_POOL_PACE");
  if (hook && hook[0] >= '0' && hook[0] <= '9' && atoi(hook) <= POOL_PACE_GAP_MAX)
    return atoi(hook);
#endif
  return POOL_PACE_GAP_DEFAULT;
}

bool hub_pool_net_put(hub_state_t *state, const pool_net_t *n) {
  pool_net_t cur;
  time_t cur_ts;
  net_get(state, n->net_id, &cur, &cur_ts);
  char v[POOL_N_LINE_MAX];
  if (pool_net_format(n, v, sizeof(v)) < 0) return false;
  time_t ts = hub_lww_next_ts(cur_ts);
  if (!hub_storage_put_record(state, "N", v, ts)) return false;
  announce(state, "N", v, ts);
  return true;
}

bool hub_pool_srv_put(hub_state_t *state, const pool_srv_t *s) {
  char v[POOL_S_LINE_MAX];
  if (pool_srv_format(s, v, sizeof(v)) < 0) return false;
  time_t ts = hub_lww_next_ts(hub_storage_global_ts(state, "S", v));
  if (!hub_storage_put_record(state, "S", v, ts)) return false;
  announce(state, "S", v, ts);
  return true;
}

bool hub_pool_srv_get(const hub_state_t *state, const char *uuid, pool_srv_t *out) {
  int i = hub_global_find(state, "S", uuid);
  return i >= 0 && pool_srv_parse(state->global_entries[i].value, out);
}

/* The newest strike of a record (HP-4: slot 0 may be cleared or expired while
 * the others are fresh, so at[0] says nothing about the record's age). */
static time_t strikes_newest(const pool_strikes_t *p) {
  time_t t = 0;
  for (int i = 0; i < POOL_STRIKE_BOTS; i++)
    if (p->bot[i][0] && p->at[i] > t) t = p->at[i];
  return t;
}

static pool_strikes_t *strikes_for(const char *uuid) {
  pool_strikes_t *free_slot = NULL, *oldest = &g_strikes[0];
  time_t oldest_at = strikes_newest(oldest);
  for (int i = 0; i < MAX_POOL_SERVERS; i++) {
    pool_strikes_t *p = &g_strikes[i];
    if (strcmp(p->uuid, uuid) == 0) return p;
    if (!p->uuid[0] && !free_slot) free_slot = p;
    time_t pa = strikes_newest(p);
    if (pa < oldest_at) {
      oldest = p;
      oldest_at = pa;
    }
  }
  pool_strikes_t *p = free_slot ? free_slot : oldest;
  memset(p, 0, sizeof(*p));
  usnprintf(p->uuid, sizeof(p->uuid), "%s", uuid);
  return p;
}

/* Record bot `who` against entry `uuid`; the number of distinct bots now. */
static int strike(const char *uuid, const char *who, time_t now, bool *added) {
  pool_strikes_t *p = strikes_for(uuid);
  int n = 0, slot = -1;
  for (int i = 0; i < POOL_STRIKE_BOTS; i++) {
    if (p->bot[i][0] && now - p->at[i] > POOL_STRIKE_WINDOW) p->bot[i][0] = '\0';
    if (p->bot[i][0] && strcmp(p->bot[i], who) == 0) slot = i;
  }
  *added = slot < 0;
  if (slot < 0)
    for (int i = 0; i < POOL_STRIKE_BOTS && slot < 0; i++)
      if (!p->bot[i][0]) slot = i;
  if (slot < 0) slot = 0;
  usnprintf(p->bot[slot], sizeof(p->bot[slot]), "%s", who);
  p->at[slot] = now;
  hub_pool_order_touch();
  for (int i = 0; i < POOL_STRIKE_BOTS; i++) n += p->bot[i][0] != '\0';
  return n;
}

/* True when there was a strike entry to clear. */
static bool strikes_clear(const char *uuid) {
  bool had = false;
  for (int i = 0; i < MAX_POOL_SERVERS; i++)
    if (strcmp(g_strikes[i].uuid, uuid) == 0) {
      memset(&g_strikes[i], 0, sizeof(g_strikes[i]));
      hub_pool_order_touch();
      had = true;
    }
  return had;
}

void hub_pool_strikes_clear(const char *uuid) { (void)strikes_clear(uuid); }

/* Bot `who` reported entry `uuid` wrong within POOL_STRIKE_WINDOW. */
static bool strike_live(const char *uuid, const char *who, time_t now) {
  for (int i = 0; i < MAX_POOL_SERVERS; i++) {
    const pool_strikes_t *p = &g_strikes[i];
    if (strcmp(p->uuid, uuid) != 0) continue;
    for (int k = 0; k < POOL_STRIKE_BOTS; k++)
      if (p->bot[k][0] && strcmp(p->bot[k], who) == 0 && now - p->at[k] <= POOL_STRIKE_WINDOW)
        return true;
    return false;
  }
  return false;
}

static int active_bots(const hub_state_t *state) {
  int n = 0;
  for (int i = 0; i < state->bot_count; i++) n += state->bots[i].is_active;
  return n;
}

/* Printable ASCII, no '|', at most cap-1 bytes: a server name for the log. */
static bool printable_field(const char *s, size_t cap) {
  size_t n = strlen(s);
  if (n >= cap) return false;
  for (size_t i = 0; i < n; i++)
    if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] >= 0x7f) return false;
  return true;
}

/* ---- ids of certificate-check reports (2.5.7) ----
 * A hub that takes a report from its own bot gives it an id, "<10 digit
 * seconds><4 hex counter><12 hex random>", and sends it on in the network
 * field (empty in the bot's frame, so the bot does not change).  Every hub passes a report on once: an
 * id already in the ring is dropped, one outside TLS_RPT_AGE seconds of now is
 * dropped, so a loop of hubs ends and a replay is bounded.  The id also orders
 * conflicting reports for one server: the larger id is the later one, and a
 * hub only applies a report whose id beats the one it applied last, so all
 * hubs end with the same result.  2.5.6 hubs ignore the kind (and the field). */
#define TLS_RPT_ID_LEN 26
#define TLS_RPT_AGE    180
#define TLS_RPT_RING   1800 /* >= TLS_REPORTS_PER_MIN (300) * 2 * TLS_RPT_AGE / 60: ids are valid -AGE..+AGE */
static char g_rpt_ring[TLS_RPT_RING][TLS_RPT_ID_LEN + 1];
static int g_rpt_head;

static bool tls_rpt_id_ok(const char *id) {
  if (!id || strlen(id) != TLS_RPT_ID_LEN) return false;
  for (int i = 0; i < TLS_RPT_ID_LEN; i++)
    if (!((id[i] >= '0' && id[i] <= '9') || (i >= 10 && id[i] >= 'a' && id[i] <= 'f'))) return false;
  return true;
}

static bool tls_rpt_id_new(char *out, size_t cap) {
  static unsigned counter; /* orders this hub's own reports within one second */
  unsigned char r[6];
  if (cap <= TLS_RPT_ID_LEN || RAND_bytes(r, sizeof(r)) != 1) return false;
  int n = usnprintf(out, cap, "%010lld%04x", (long long)time(NULL), ++counter & 0xffffu);
  for (int i = 0; i < 6; i++) usnprintf(out + n + 2 * i, cap - (size_t)n - 2 * (size_t)i, "%02x", r[i]);
  return true;
}

/* An id this hub makes comes after the one it applied last for that server (its
 * own clock may be some seconds behind the hub that one came from): what its bot
 * says now is the later word.  Seconds and counter go one past `prev`. */
static void tls_rpt_id_after(char *id, size_t cap, const char *prev) {
  if (!prev[0] || strcmp(id, prev) > 0) return;
  char part[11], tail[TLS_RPT_ID_LEN - 14 + 1];
  usnprintf(part, sizeof(part), "%.10s", prev);
  long long secs = strtoll(part, NULL, 10);
  usnprintf(part, sizeof(part), "%.4s", prev + 10);
  unsigned n = (unsigned)strtoul(part, NULL, 16) + 1;
  if (n > 0xffffu) {
    n = 0;
    secs++;
  }
  usnprintf(tail, sizeof(tail), "%s", id + 14);
  usnprintf(id, cap, "%010lld%04x%s", secs, n, tail);
}

static bool tls_rpt_seen(const char *id) {
  for (int i = 0; i < TLS_RPT_RING; i++)
    if (g_rpt_ring[i][0] && strcmp(g_rpt_ring[i], id) == 0) return true;
  return false;
}

/* An applied id further ahead of the clock than any report may be: this hub's own
 * clock was set back since.  It must not outrank what comes now. */
static bool tls_rpt_id_stale(const char *id, time_t now) {
  char secs[11];
  usnprintf(secs, sizeof(secs), "%.10s", id);
  return id[0] && strtoll(secs, NULL, 10) - (long long)now > TLS_RPT_AGE;
}

static void tls_rpt_remember(const char *id) {
  usnprintf(g_rpt_ring[g_rpt_head], sizeof(g_rpt_ring[0]), "%s", id);
  g_rpt_head = (g_rpt_head + 1) % TLS_RPT_RING;
}

/* A strike that is new here goes to every peer that keeps a pool except the
 * one it came from, which pass it on the same way: the two-bot threshold is
 * mesh-wide although each bot reports only to its own hub.  A bot already
 * struck against the entry is not forwarded again, which ends the flood. */
static void strike_forward(hub_state_t *state, int from_fd, const char *bot, const char *uuid,
                           const char *kind, const char *network, const char *server) {
  char fw[64 + POOL_UUID_LEN + POOL_NET_NAME_MAX + 300];
  int n = usnprintf(fw, sizeof(fw), "%s|%s|%s|%s|%.*s", bot, uuid, kind, network, uprec(server, 255), server);
  if (n <= 0 || n >= (int)sizeof(fw)) return;
  for (int i = 0; i < state->client_count; i++) {
    hub_client_t *c = state->clients[i];
    if (c->type != CLIENT_HUB || !c->authenticated || c->fd == from_fd ||
        hub_peer_version_level(state, c) != 2)
      continue;
    queued_msg_t *m = queued_msg_new(CMD_SERVER_REPORT, LANE_DELTA, (const unsigned char *)fw, n);
    if (m && !peer_enqueue(c, m)) hub_log_warning("[POOL] Could not queue a report to %s\n", c->ip);
  }
}

static void tls_report_apply_id(hub_state_t *state, int from_fd, bool local, const char *bot,
                                const char *who, const pool_srv_t *s, const char *kind,
                                const char *detail, const char *id);

/* One report, from a local bot (from_fd = its fd) or a peer's forward. */
static void report_apply(hub_state_t *state, int from_fd, bool local, const char *bot,
                         const char *who, const char *uuid, const char *kind,
                         const char *network, const char *server) {
  pool_srv_t s;
  if (!hub_pool_srv_get(state, uuid, &s) || s.deleted) return;
  if (pool_tls_kind_ok(kind)) { /* 2.5.7 certificate-check report: its own path */
    /* a bot's own frame has network empty and no id: this hub makes one; a
     * peer's forward carries the id in the network field (see tls_rpt_fresh) */
    tls_report_apply_id(state, from_fd, local, bot, who, &s, kind, server, local ? NULL : network);
    return;
  }
  pool_net_t net;
  time_t net_ts;
  net_get(state, s.net_id, &net, &net_ts);

  if (strcmp(kind, "ok") == 0) {
    if (!network[0]) return;
    if (local && !net.name[0]) {
      /* The first bot to register names the network; then it is locked
       * (plan D6).  A +s admin can change it or add aliases. */
      usnprintf(net.name, sizeof(net.name), "%s", network);
      net.deleted = false;
      if (hub_pool_net_put(state, &net))
        hub_log_info("[POOL] Network %s learned as %s (from %s on %s)\n", net.net_id, network,
                     who, server[0] ? server : s.host);
    }
    /* the strikes were flooded to every hub, so the clear is too (a hub with
     * none left has nothing to pass on: that ends it) */
    if (pool_net_matches(&net, network) && strikes_clear(uuid))
      strike_forward(state, from_fd, bot, uuid, kind, network, server);
    return;
  }
  if (strcmp(kind, "linked") == 0) {
    /* NETWORK= is not ours, but a trusted bot on a verified server proved the
     * link (ircbot netproof_*): usable, and the admin is told how to make it
     * plain.  Noted once per name, never a strike. */
    if (!network[0] || pool_net_matches(&net, network)) return;
    if (strikes_clear(uuid)) strike_forward(state, from_fd, bot, uuid, kind, network, server);
    if (local && !linked_noted(uuid, network))
      hub_log_warning("[POOL] Server %s (%s) says NETWORK=%s, but %s proved it linked to %s; "
                      "to accept that name: server network set alias=%s%s%s\n",
                      s.host, uuid, network, who, net.name, net.aliases,
                      net.aliases[0] ? "," : "", network);
    return;
  }
  if (strcmp(kind, "wrongnet") != 0 && strcmp(kind, "unverified") != 0) return;
  if (!net.name[0] || s.state != POOL_OK) return; /* nothing to be wrong against */
  if (network[0] && pool_net_matches(&net, network)) return; /* a stale report */
  bool added = false;
  int n = strike(uuid, bot, time(NULL), &added);
  if (added) strike_forward(state, from_fd, bot, uuid, kind, network, server);
  if (n < POOL_STRIKES_NEEDED && active_bots(state) > 1) {
    hub_log_info("[POOL] %s reports %s (%s) as %s (NETWORK=%s); %d of %d bots so far\n", who,
                 s.host, uuid, kind, network[0] ? network : "none", n, POOL_STRIKES_NEEDED);
    return;
  }
  s.state = POOL_WRONGNET;
  usnprintf(s.seen, sizeof(s.seen), "%s", network);
  if (!hub_pool_srv_put(state, &s)) {
    /* keep the strikes so the next report retries; say so once per new strike,
     * not on every repeat of a permanent failure */
    if (added)
      hub_log_warning("[POOL] Could not store the wrong-network flag for server %s (%s); "
                      "will retry on the next report\n", s.host, uuid);
    return;
  }
  ++g_hub_stats.pool_flagged;
  hub_log_warning("[POOL] Server %s (%s) flagged wrong network: NETWORK=%s, expected %s "
                  "(%d bot%s); 'server clear' or a network alias undoes it\n",
                  s.host, uuid, network[0] ? network : "none", net.name, n, n == 1 ? "" : "s");
  strikes_clear(uuid);
}

/* Split `payload` into exactly `want` '|' fields in buf; the last may not
 * hold '|'.  false when the shape is wrong. */
static bool report_fields(const char *payload, char *buf, size_t cap, char **f, int want) {
  if (!payload || strlen(payload) >= cap) return false;
  memcpy(buf, payload, strlen(payload) + 1);
  int nf = 0;
  char *p = buf;
  f[nf++] = p;
  for (; *p && nf < want; p++)
    if (*p == '|') { *p = '\0'; f[nf++] = p + 1; }
  return nf == want && !strchr(f[want - 1], '|');
}

static bool report_shape_ok(const char *uuid, const char *network, const char *server) {
  return strlen(uuid) == POOL_UUID_LEN && (!network[0] || pool_net_name_ok(network)) &&
         printable_field(server, 256);
}

void hub_pool_server_report(hub_state_t *state, hub_client_t *client, const char *payload) {
  if (client->type != CLIENT_BOT || !client->authenticated)
    return;
  char buf[POOL_UUID_LEN + POOL_NET_NAME_MAX + 320];
  char *f[4];
  if (!report_fields(payload, buf, sizeof(buf), f, 4) || !report_shape_ok(f[0], f[2], f[3])) {
    /* Once a link: a server name with a '|' in it (2.5.5 A3) would repeat. */
    if (!client->pool_report_bad_noted)
      hub_log_warning("[POOL] Ignored a malformed server report from %s\n",
                      hub_who_client(state, client));
    else
      hub_log_debug("[POOL] Ignored a malformed server report from %s\n",
                    hub_who_client(state, client));
    client->pool_report_bad_noted = true;
    return;
  }
  g_hub_stats.pool_reports++;
  char who[160];
  usnprintf(who, sizeof(who), "%s", hub_who_client(state, client));
  report_apply(state, client->fd, true, client->id, who, f[0], f[1], f[2], f[3]);
}

void hub_pool_peer_report(hub_state_t *state, hub_client_t *peer, const char *payload) {
  if (peer->type != CLIENT_HUB || !peer->authenticated) return;
  char buf[64 + POOL_UUID_LEN + POOL_NET_NAME_MAX + 320];
  char *f[5];
  if (!report_fields(payload, buf, sizeof(buf), f, 5) || !hub_uuid_shape(f[0]) ||
      !report_shape_ok(f[1], f[3], f[4]) || (pool_tls_kind_ok(f[2]) && !tls_rpt_id_ok(f[3]))) {
    hub_log_warning("[POOL] Ignored a malformed server report forwarded by %s\n", peer->ip);
    return;
  }
  /* each name helper may share one static buffer: copy them one at a time */
  char bot_who[128], via[128], who[280];
  usnprintf(bot_who, sizeof(bot_who), "%s", hub_who(state, 'b', f[0]));
  usnprintf(via, sizeof(via), "%s", hub_who_client(state, peer));
  usnprintf(who, sizeof(who), "%s (via %s)", bot_who, via);
  report_apply(state, peer->fd, false, f[0], who, f[1], f[2], f[3], f[4]);
}

/* CMD_BOT_IRC_LINK field 5 (2.5.5): the words a bot sends for an up link
 * off its order's first server. */
bool hub_pool_link_why_ok(const char *w) {
  static const char *const words[] = {"order", "banned", "throttled", "wrongnet",
                                      "failed", "paced",  "jump",      "move"};
  for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++)
    if (strcmp(w, words[i]) == 0) return true;
  return false;
}

bool hub_pool_link_word_ok(const char *w) {
  return strcmp(w, "connecting") == 0 || strcmp(w, "up") == 0 || strcmp(w, "down") == 0 ||
         strcmp(w, "idle") == 0;
}

/* A local bot up on pool entry `ent` whose server says NETWORK=`net`: the
 * first one names a network not learned yet, as an `ok` report does (plan
 * D6; 2.5.5 A2: a bot already on IRC when the pool arrives never sends one). */
static void learn_from_link(hub_state_t *state, const hub_client_t *client, const char *ent,
                            const char *net) {
  pool_srv_t s;
  if (!hub_pool_srv_get(state, ent, &s) || s.deleted) return;
  pool_net_t n;
  time_t nts;
  net_get(state, s.net_id, &n, &nts);
  if (n.name[0]) return;
  usnprintf(n.name, sizeof(n.name), "%s", net);
  n.deleted = false;
  if (hub_pool_net_put(state, &n))
    hub_log_info("[POOL] Network %s learned as %s (from %s on %s)\n", n.net_id, net,
                 hub_who_client(state, client), client->bot_server[0] ? client->bot_server : s.host);
}

bool hub_pool_irc_link(hub_state_t *state, hub_client_t *client, const char *payload) {
  if (client->type != CLIENT_BOT || !client->authenticated || !payload)
    return false;
  char buf[POOL_NET_ID_MAX + POOL_UUID_LEN + POOL_LINK_WORD_MAX + 1100];
  if (strlen(payload) >= sizeof(buf)) return false;
  memcpy(buf, payload, strlen(payload) + 1);
  char *f[5];
  int nf = 0;
  char *p = buf;
  f[nf++] = p;
  for (; *p && nf < 5; p++)
    if (*p == '|') { *p = '\0'; f[nf++] = p + 1; }
  if (nf < 3 || !pool_net_id_ok(f[0]) || !hub_pool_link_word_ok(f[2]) ||
      (f[1][0] && strcmp(f[1], "-") != 0 && strlen(f[1]) != POOL_UUID_LEN))
    return false;
  for (const char *q = f[1]; *q; q++)
    if (!((*q >= '0' && *q <= '9') || (*q >= 'a' && *q <= 'f') || *q == '-')) return false;
  /* 4th field (2.5.4): the server's NETWORK=, "-" while unknown; a bad one
   * reads as unknown, the rest of the report still counts. */
  const char *net = nf >= 4 && strcmp(f[3], "-") != 0 && pool_net_name_ok(f[3]) ? f[3] : "";
  const char *ent = strcmp(f[1], "-") == 0 ? "" : f[1];
  /* 5th field (2.5.5): why an up link is off its order's first; an
   * unknown word reads as none */
  const char *why = nf == 5 && hub_pool_link_why_ok(f[4]) ? f[4] : "";
  bool changed = strcmp(client->bot_irc_entry, ent) != 0 || strcmp(client->bot_irc_link, f[2]) != 0 ||
                 strcmp(client->bot_irc_network, net) != 0 || strcmp(client->bot_irc_why, why) != 0;
  usnprintf(client->bot_irc_why, sizeof(client->bot_irc_why), "%s", why);
  usnprintf(client->bot_irc_entry, sizeof(client->bot_irc_entry), "%s", ent);
  usnprintf(client->bot_irc_link, sizeof(client->bot_irc_link), "%s", f[2]);
  usnprintf(client->bot_irc_network, sizeof(client->bot_irc_network), "%s", net);
  /* every up report, not only a changed one: the entry or the network name
   * may have been missing the first time */
  if (ent[0] && net[0] && strcmp(f[2], "up") == 0) learn_from_link(state, client, ent, net);
  if (changed) hub_pool_order_touch();
  return changed;
}

bool hub_pool_irc_src(hub_state_t *state, hub_client_t *client, const char *payload) {
  if (client->type != CLIENT_BOT || !client->authenticated || !payload) return false;
  char src[ROSTER_IP_MAX + 1] = "";
  /* "-" = none; anything else must be an IPv4/IPv6 literal */
  if (strcmp(payload, "-") != 0 &&
      (strnlen(payload, HUB_IP_INPUT_MAX) >= HUB_IP_INPUT_MAX ||
       !hub_ip_canon(payload, src, sizeof(src)))) {
    hub_log_debug("[POOL] Malformed IRC source from %s dropped\n", hub_who_client(state, client));
    return false;
  }
  if (strcmp(client->bot_irc_src, src) == 0) return false;
  usnprintf(client->bot_irc_src, sizeof(client->bot_irc_src), "%s", src);
  hub_pool_order_touch();
  return true;
}

/* Well-formed UTF-8 without U+FFFD.  A Rust hub reads every payload lossily
 * (bad bytes become U+FFFD), so a name with either would be a different text
 * there: that one entry is left out here and there alike (hub_chan_state_clean),
 * the rest of the list stays. */
static bool chan_utf8_ok(const char *s, size_t n) {
  const unsigned char *p = (const unsigned char *)s;
  for (size_t i = 0; i < n;) {
    unsigned char c = p[i];
    if (c < 0x80) { i++; continue; }
    size_t len = c >= 0xc2 && c <= 0xdf   ? 2
                 : c >= 0xe0 && c <= 0xef ? 3
                 : c >= 0xf0 && c <= 0xf4 ? 4
                                          : 0;
    if (!len || len > n - i) return false;
    for (size_t k = 1; k < len; k++)
      if ((p[i + k] & 0xc0) != 0x80) return false;
    unsigned c1 = p[i + 1];
    if ((c == 0xe0 && c1 < 0xa0) || (c == 0xed && c1 > 0x9f) || (c == 0xf0 && c1 < 0x90) ||
        (c == 0xf4 && c1 > 0x8f))
      return false;
    if (c == 0xef && c1 == 0xbf && p[i + 2] == 0xbd) return false;
    i += len;
  }
  return true;
}

/* One channel name as RFC 2812 has it: a # & + ! start, then no NUL, BEL,
 * CR, LF, space, ',' or ':' (and no other control byte here), < MAX_CHAN. */
static bool chan_name_ok(const char *s, size_t n) {
  if (n < 2 || n >= MAX_CHAN || !strchr("#&+!", s[0])) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c <= 0x20 || c == 0x7f || c == ',' || c == ':') return false;
  }
  return true;
}

/* CMD_BOT_CHAN_STATE / j|: every token well formed or the list is refused whole.
 * A name that is not UTF-8 is well formed here; hub_chan_state_clean drops it. */
bool hub_chan_state_ok(const char *s) {
  size_t n = s ? strlen(s) : 0;
  if (!s || n >= CHAN_STATE_MAX) return false;
  const char *p = s;
  while (*p) {
    const char *end = strchr(p, ',');
    size_t tl = end ? (size_t)(end - p) : strlen(p);
    if (tl == 0) return false;
    if (p[0] == '~') { /* the tail: N more, last token only */
      if (end || tl < 2 || tl > 6) return false;
      for (size_t i = 1; i < tl; i++)
        if (p[i] < '0' || p[i] > '9') return false;
    } else if (p[0] == '-') {
      const char *colon = memchr(p, ':', tl);
      if (!colon || !chan_name_ok(p + 1, (size_t)(colon - p - 1))) return false;
      size_t wl = tl - (size_t)(colon - p) - 1;
      char why[16];
      if (wl == 0 || wl >= sizeof(why)) return false;
      memcpy(why, colon + 1, wl);
      why[wl] = '\0';
      bool known = false;
      for (const char *w = CHAN_STATE_WHYS; *w && !known;) {
        size_t l = strcspn(w, " ");
        known = l == wl && memcmp(w, why, wl) == 0;
        w += l + (w[l] == ' ');
      }
      if (!known) return false;
    } else {
      size_t skip = (p[0] == '@' || p[0] == '%') ? 1 : 0;
      /* '+' is voice only when a channel name follows; "+chan" alone is a
       * +channel the bot is in */
      if (!skip && p[0] == '+' && tl > 2 && strchr("#&+!", p[1])) skip = 1;
      if (!chan_name_ok(p + skip, tl - skip)) return false;
    }
    p += tl + (end ? 1 : 0);
    if (end && !*p) return false; /* a trailing comma */
  }
  return true;
}

/* The list of a hub_chan_state_ok string without the entries whose channel name is
 * not UTF-8 (CL-12): C and Rust hubs then hold the same text.  "~N" (channels not
 * listed) stays as it is.  Returns false when `out` is too small. */
bool hub_chan_state_clean(const char *s, char *out, size_t cap) {
  size_t o = 0;
  if (cap) out[0] = '\0';
  for (const char *p = s; *p;) {
    const char *end = strchr(p, ',');
    size_t tl = end ? (size_t)(end - p) : strlen(p);
    const char *name = p;
    size_t nl = tl;
    if (p[0] == '-') {
      const char *colon = memchr(p, ':', tl);
      name = p + 1;
      nl = colon ? (size_t)(colon - p) - 1 : 0;
    } else if (p[0] == '@' || p[0] == '%' ||
               (p[0] == '+' && tl > 2 && strchr("#&+!", p[1]))) {
      name = p + 1;
      nl = tl - 1;
    }
    if (p[0] == '~' || chan_utf8_ok(name, nl)) {
      if (o + (o ? 1 : 0) + tl + 1 > cap) return false;
      if (o) out[o++] = ',';
      memcpy(out + o, p, tl);
      o += tl;
      out[o] = '\0';
    }
    p += tl + (end ? 1 : 0);
  }
  return true;
}

bool hub_bot_chan_state(hub_state_t *state, hub_client_t *client, const char *payload) {
  (void)state;
  char clean[sizeof(client->bot_chan_state)];
  if (client->type != CLIENT_BOT || !client->authenticated || !hub_chan_state_ok(payload) ||
      !hub_chan_state_clean(payload, clean, sizeof(clean)))
    return false;
  if (strcmp(client->bot_chan_state, clean) == 0) return false;
  usnprintf(client->bot_chan_state, sizeof(client->bot_chan_state), "%s", clean);
  return true;
}

/* ---- the load view: who is on which entry (console server list) ------- */

typedef struct {
  char bot[64];
  char entry[POOL_UUID_LEN + 1];
  char server[ROSTER_SERVER_MAX + 1];
  bool up;           /* else connecting */
  time_t at;         /* local reported_at, newest wins for a bot seen twice */
} view_bot_t;

static void view_add(view_bot_t *v, int *n, int cap, const char *bot, const char *entry,
                     const char *link, const char *server, time_t at) {
  bool up = strcmp(link, "up") == 0;
  if (!entry[0] || (!up && strcmp(link, "connecting") != 0)) return;
  for (int i = 0; i < *n; i++)
    if (strcmp(v[i].bot, bot) == 0) {
      if (at < v[i].at) return;
      usnprintf(v[i].entry, sizeof(v[i].entry), "%s", entry);
      usnprintf(v[i].server, sizeof(v[i].server), "%s", server);
      v[i].up = up;
      v[i].at = at;
      return;
    }
  if (*n >= cap) return;
  view_bot_t *b = &v[(*n)++];
  usnprintf(b->bot, sizeof(b->bot), "%s", bot);
  usnprintf(b->entry, sizeof(b->entry), "%s", entry);
  usnprintf(b->server, sizeof(b->server), "%s", server);
  b->up = up;
  b->at = at;
}

/* One authoritative IRC-link row per bot uuid: this hub's own bot, else the
 * newest roster row (a later row wins a tie).  Every view of the load (the
 * console list, the up/idle counts) reads this selection, filtered after. */
typedef struct {
  const char *uuid, *link, *entry, *server;
  time_t at;
  bool local;
} link_row_t;

static int link_rows(const hub_state_t *state, link_row_t *rows, int cap) {
  int n = 0;
  time_t now = time(NULL);
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type != CLIENT_BOT || !c->authenticated || c->retiring || c->superseded) continue;
    int k = 0;
    while (k < n && strcmp(rows[k].uuid, c->id) != 0) k++;
    if (k < n || n >= cap) continue;
    rows[n++] = (link_row_t){c->id, c->bot_irc_link, c->bot_irc_entry, c->bot_server, now, true};
  }
  for (int i = 0; i < state->roster_count; i++) {
    const bot_roster_t *r = &state->roster[i];
    link_row_t row = {r->bot_uuid, r->irc_link, r->irc_entry, r->server, r->reported_at, false};
    int k = 0;
    while (k < n && strcmp(rows[k].uuid, r->bot_uuid) != 0) k++;
    if (k < n) {
      if (!rows[k].local && r->reported_at >= rows[k].at) rows[k] = row;
    } else if (n < cap) {
      rows[n++] = row;
    }
  }
  return n;
}

/* The view text; its length, or -1. */
static int view_build(hub_state_t *state, char *out, size_t cap) {
  static view_bot_t v[MAX_BOT_ROSTER + MAX_BOTS];
  static link_row_t rows[MAX_BOT_ROSTER + MAX_BOTS];
  int n = 0, vcap = (int)(sizeof(v) / sizeof(v[0]));
  int nr = link_rows(state, rows, vcap);
  for (int i = 0; i < nr; i++)
    if (rows[i].link[0])
      view_add(v, &n, vcap, rows[i].uuid, rows[i].entry, rows[i].link, rows[i].server, rows[i].at);
  /* Distinct real servers (the 004 names) with the bots up on each, and the
   * server index of every bot that is up. */
  static char srv[MAX_BOT_ROSTER + MAX_BOTS][ROSTER_SERVER_MAX + 1];
  static int srv_up[MAX_BOT_ROSTER + MAX_BOTS], bot_srv[MAX_BOT_ROSTER + MAX_BOTS];
  static bool mark[MAX_BOT_ROSTER + MAX_BOTS];
  int ns = 0;
  for (int i = 0; i < n; i++) {
    bot_srv[i] = -1;
    if (!v[i].up || !v[i].server[0]) continue;
    int k = 0;
    while (k < ns && strcasecmp(srv[k], v[i].server) != 0) k++;
    if (k == ns) {
      usnprintf(srv[ns], sizeof(srv[ns]), "%s", v[i].server);
      srv_up[ns++] = 0;
    }
    srv_up[k]++;
    bot_srv[i] = k;
  }
  size_t off = 0;
  for (int g = 0; g < state->global_entry_count; g++) {
    const config_entry_t *e = &state->global_entries[g];
    pool_srv_t s;
    if (e->key[0] != 'S' || e->key[1] || !pool_srv_parse(e->value, &s) || s.deleted) continue;
    /* up = the bots on every real server this entry leads to now (a second
     * name for one server shares its load), plus its own bots whose server
     * is not known yet; connecting = its own bots still dialing. */
    int up = 0, conn = 0;
    memset(mark, 0, sizeof(mark[0]) * (size_t)(ns > 0 ? ns : 1));
    for (int i = 0; i < n; i++) {
      if (strcmp(v[i].entry, s.uuid) != 0) continue;
      if (!v[i].up) conn++;
      else if (bot_srv[i] < 0) up++;
      else mark[bot_srv[i]] = true;
    }
    for (int k = 0; k < ns; k++)
      if (mark[k]) up += srv_up[k];
    int w = usnprintf(out + off, cap - off, "E|%s|%d|%d\n", s.uuid, up, conn);
    if (w < 0 || (size_t)w >= cap - off) return -1;
    off += (size_t)w;
  }
  return (int)off;
}

/* ---- server order (plan 2026-11-24_server_order_plan.md §4, caps §12) ----
 *
 * Every hub computes every bot's server order from the replicated config --
 * the usable S| entries of POOL_DEFAULT_NET (weight, max), the active bots
 * and each bot's origin, the network's pace gap, hs|maxperhost -- and, since
 * 2.5.5, from where each bot is on IRC now (its seat: its own link, else the
 * roster's i|).  Hubs see a link change a moment apart, so their orders agree
 * once the roster settles; a bot takes its order from its own hub only.
 *
 *  origin the host of a bot's published hostmask: an IPv4 address as is
 *         (/32), an IPv6 address as its /64, a name lower-cased.
 *  caps   maxperhost (hard): never more bots of one origin on one server,
 *         counting each sibling's seat and its first (a connected bot does
 *         not move, and goes back to its first when it reconnects).  A bot
 *         with no server under it is unplaced: an empty order, it stays off
 *         IRC.
 *         max (soft, per server): a full server is no bot's first while
 *         another has room; past every max the overflow goes where it is
 *         least over for its weight.
 *  rank   weighted rendezvous: a server's score for a bot is the highest of
 *         its `weight` hashes H(bot|server#k) (k = 0 is H(bot|server)), so
 *         a server is a bot's best with odds in proportion to its weight.
 *  first  bots in uuid order, of the servers under maxperhost, take their
 *         best in the first non-empty class: sibling-free and under share >
 *         sibling-free and under max > under share > under max > least over.
 *         share = floor(bots * w / W), capped by max, plus one more on as
 *         many servers as bots are left over, first come.
 *  rest   position by position, servers under maxperhost only: the best not
 *         yet in the order that no earlier sibling holds at that position
 *         (then: held only by siblings whose order differs so far), under its
 *         max before over it, so siblings that lose their servers together
 *         fall back to different ones.
 *  slot   siblings that share a first server take turns: slot k of m dials
 *         only at a second t with t % (m * pace_gap) == k * pace_gap (one
 *         host, one clock), so two never dial it closer than the gap.
 *
 * A bot dials in that order (ircbot pool.c); a new order never moves a
 * connected bot, it applies at its next connect. */

#define ORDER_DEBOUNCE 2   /* s an input must hold still before a recompute */
#define ORDER_MAXWAIT 15   /* s the first unapplied change may wait at most (CL-10) */
#define ORDER_BACKSTOP 1800 /* s between full looks with no event at all (HP-3) */
#define MPH_SETTLE     300 /* s the server+bot set holds still before an unset maxperhost is written */
#define MPH_HOSTS_MAX  16  /* hosts kept for the console / the log           */

typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  int weight, max;
} ord_srv_t;

typedef struct {
  char uuid[64];
  char origin[MAX_MASK_LEN];
  char src[ROSTER_IP_MAX + 8];    /* the address it dials IRC from (vhost,
                                     else its link's), IPv6 as its /64; ""
                                     = unknown                             */
  int seat;                       /* server it is on now, -1 = none        */
  int first;                      /* -1 = unplaced                         */
  int n;
  unsigned char rk[MAX_POOL_SERVERS];  /* rank order, best first          */
  unsigned char pos[MAX_POOL_SERVERS]; /* the order                       */
  /* servers it reported wrong (wrongnet/unverified) in the last
   * POOL_STRIKE_WINDOW: out of its own order, so its next server is sent
   * at once instead of it waiting out its hold (2.5.7).  Cleared when every
   * server is struck: then there is nothing better to send. */
  bool struck[MAX_POOL_SERVERS];
} ord_bot_t;

typedef struct {
  char uuid[64];
  char line[POOL_R_LINE_MAX];     /* to the bot: the servers it may dial now
                                     (n = 0: unplaced, or every server of
                                     its order full of its host for now)   */
  char whole[POOL_R_LINE_MAX];    /* the whole order (its rank order when
                                     unplaced): slot, server order <bot>   */
  bool first;                     /* placed: first_uuid is its first       */
  char first_uuid[POOL_UUID_LEN + 1];
} ord_out_t;

static ord_out_t g_orders[MAX_BOTS];
static int g_order_count;
static uint64_t g_order_input;
static long long g_order_input_ms; /* monotonic: a wall-clock step must not hold a recompute */
static bool g_order_input_set;     /* false = never: the monotonic clock can be small after boot */
static bool g_order_dirty = true;
static long long g_order_dirty_ms; /* monotonic: the first change not yet applied (CL-10) */
/* the caps as the last recompute saw them (console, log) */
static hub_pool_caps_t g_caps;

static uint64_t fnv64(uint64_t h, const char *s) {
  for (; *s; s++) {
    h ^= (unsigned char)*s;
    h *= 1099511628211ULL;
  }
  return h;
}

/* The bot's rendezvous hash of one (server, k) - the first 8 bytes of
 * SHA-256("<bot>|<server>") for k = 0, of "<bot>|<server>#<k>" above.  The
 * same input the bot's own hrw() used for its view-less order. */
static uint64_t ord_hash(const char *bot, const char *srv, int k) {
  char in[160];
  int n = k ? usnprintf(in, sizeof(in), "%s|%s#%d", bot, srv, k)
            : usnprintf(in, sizeof(in), "%s|%s", bot, srv);
  unsigned char h[EVP_MAX_MD_SIZE];
  unsigned int hl = 0;
  if (n < 0 || (size_t)n >= sizeof(in) || !EVP_Digest(in, (size_t)n, h, &hl, EVP_sha256(), NULL) ||
      hl < 8)
    return 0;
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | h[i];
  return v;
}

/* An address as maxperhost counts it: IPv6 as its /64, IPv4 as is; "" for
 * anything else.  A loopback address (a hub that does not know its public
 * address) names no host across hubs: it is told apart per hub (`hub` is the
 * uuid of the hub that sees the bot). */
static void ord_addr_key(const char *ip, const char *hub, char *out, size_t cap) {
  out[0] = '\0';
  struct in6_addr a6;
  struct in_addr a4;
  if (!ip || !ip[0]) return;
  if (hub_ip_is_loopback(ip)) {
    usnprintf(out, cap, "loopback@%.8s", hub);
  } else if (inet_pton(AF_INET, ip, &a4) == 1) {
    usnprintf(out, cap, "%s", ip);
  } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
    const unsigned char *b = a6.s6_addr;
    usnprintf(out, cap, "%x:%x:%x:%x::/64", (unsigned)(b[0] << 8 | b[1]),
             (unsigned)(b[2] << 8 | b[3]), (unsigned)(b[4] << 8 | b[5]),
             (unsigned)(b[6] << 8 | b[7]));
  }
}

/* The address a bot dials IRC from, as maxperhost counts it: its reported
 * vhost (CMD_BOT_IRC_SRC), else the address its hub link comes from (this
 * hub's public address for a loopback link: hub_bot_addr); its
 * own link here first, else the newest roster row.  Known before the bot's
 * first IRC connect, unlike its h| mask. */
static void ord_src(const hub_state_t *state, const char *bot_uuid, char *out, size_t cap) {
  out[0] = '\0';
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type == CLIENT_BOT && c->authenticated && !c->retiring && strcmp(c->id, bot_uuid) == 0) {
      ord_addr_key(c->bot_irc_src[0] ? c->bot_irc_src : hub_bot_addr(state, c), state->hub_uuid, out,
                   cap);
      return;
    }
  }
  time_t at = 0;
  for (int i = 0; i < state->roster_count; i++) {
    const bot_roster_t *r = &state->roster[i];
    if (strcmp(r->bot_uuid, bot_uuid) != 0 || r->reported_at < at) continue;
    at = r->reported_at;
    ord_addr_key(r->src[0] ? r->src : r->ip, r->hub_uuid, out, cap);
  }
}

/* The origin of a "nick!ident@host" mask: "" without a host; an IPv6
 * address as its /64 ("2001:db8:1:2::/64"), anything else lower-cased (an
 * IPv4 address is its own /32).  What an ircd counts clones by. */
static void ord_origin(const char *mask, char *out, size_t cap) {
  out[0] = '\0';
  const char *at = mask ? strrchr(mask, '@') : NULL;
  if (!at || !at[1]) return;
  struct in6_addr a6;
  if (strchr(at + 1, ':') && inet_pton(AF_INET6, at + 1, &a6) == 1) {
    const unsigned char *b = a6.s6_addr;
    usnprintf(out, cap, "%x:%x:%x:%x::/64", (unsigned)(b[0] << 8 | b[1]),
             (unsigned)(b[2] << 8 | b[3]), (unsigned)(b[4] << 8 | b[5]),
             (unsigned)(b[6] << 8 | b[7]));
    return;
  }
  size_t n = 0;
  for (const char *p = at + 1; *p && n + 1 < cap; p++)
    out[n++] = (*p >= 'A' && *p <= 'Z') ? (char)(*p - 'A' + 'a') : *p;
  out[n] = '\0';
}

static int ord_srv_cmp(const void *a, const void *b) {
  return strcmp(((const ord_srv_t *)a)->uuid, ((const ord_srv_t *)b)->uuid);
}
static int ord_bot_cmp(const void *a, const void *b) {
  return strcmp(((const ord_bot_t *)a)->uuid, ((const ord_bot_t *)b)->uuid);
}

/* Two bots of one host: the same IRC-visible host (h| mask), or the same
 * address they dial IRC from (vhost, else their link's address: known
 * before a new bot's first connect).  Bots with different vhosts on one
 * machine differ in both.  A bot with neither is its own. */
static bool ord_siblings(const ord_bot_t *a, const ord_bot_t *b) {
  return (a->origin[0] && strcmp(a->origin, b->origin) == 0) ||
         (a->src[0] && strcmp(a->src, b->src) == 0);
}

static const char *ord_group_key(const ord_bot_t *b, int group) {
  return group == 0 ? b->origin : b->src;
}

/* The maxperhost an unset network gets: the least that places every bot,
 * the most bots of one origin over the usable servers rounded up, 1 at
 * least. */
static int ord_need(const ord_bot_t *bots, int nb, int ns) {
  int need = 1;
  for (int group = 0; group < 2; group++)
    for (int b = 0; b < nb && ns > 0; b++) {
      const char *key = ord_group_key(&bots[b], group);
      if (!key[0]) continue;
      int count = 0;
      for (int o = 0; o < nb; o++)
        if (strcmp(key, ord_group_key(&bots[o], group)) == 0) count++;
      int v = (count + ns - 1) / ns;
      if (v > need) need = v;
    }
  return need > POOL_MAX_MAX ? POOL_MAX_MAX : need;
}

static bool ord_auto(const hub_state_t *state) {
#ifdef IRC_TEST_HOOKS
  if (getenv("IRCHUB_TEST_POOL_MPH")) return false;
#endif
  return state->maxperhost_ts == 0;
}

/* The hub's maxperhost: *set when hs|maxperhost is stamped; unset, the
 * test hook's value, else `need`.  0 = off. */
static int ord_mph(const hub_state_t *state, int need, bool *set) {
  *set = state->maxperhost_ts > 0;
  if (*set) return state->maxperhost_setting;
#ifdef IRC_TEST_HOOKS
  /* A testnet has every bot on one host: tests that add bots later would
   * find them unplaced.  test_64 sets maxperhost itself. */
  const char *hook = getenv("IRCHUB_TEST_POOL_MPH");
  if (hook && hook[0] >= '0' && hook[0] <= '9' && atoi(hook) <= POOL_MAX_MAX) return atoi(hook);
#endif
  return need;
}

/* The inputs, sorted; their digest.  Returns the bot count. */
static int ord_inputs(const hub_state_t *state, time_t now, ord_srv_t *srv, int *nsrv,
                      ord_bot_t *bots, int *gap, int *mph, bool *mph_set, int *need,
                      uint64_t *digest) {
  int ns = 0, nb = 0;
  for (int i = 0; i < state->global_entry_count && ns < MAX_POOL_SERVERS; i++) {
    const config_entry_t *e = &state->global_entries[i];
    pool_srv_t s;
    if (e->key[0] != 'S' || e->key[1] || !pool_srv_parse(e->value, &s) || s.deleted ||
        s.state != POOL_OK || strcmp(s.net_id, POOL_DEFAULT_NET) != 0)
      continue;
    memcpy(srv[ns].uuid, s.uuid, sizeof(srv[ns].uuid));
    srv[ns].weight = s.weight > 0 ? s.weight : 1;
    srv[ns].max = s.max;
    ns++;
  }
  qsort(srv, (size_t)ns, sizeof(srv[0]), ord_srv_cmp);
  for (int i = 0; i < state->bot_count && nb < MAX_BOTS; i++) {
    const bot_config_t *b = &state->bots[i];
    if (!b->is_active || strlen(b->uuid) != POOL_UUID_LEN) continue;
    memset(&bots[nb], 0, sizeof(bots[nb]));
    usnprintf(bots[nb].uuid, sizeof(bots[nb].uuid), "%s", b->uuid);
    for (int j = 0; j < b->entry_count; j++)
      if (strcmp(b->entries[j].key, "h") == 0)
        ord_origin(b->entries[j].value, bots[nb].origin, sizeof(bots[nb].origin));
    ord_src(state, b->uuid, bots[nb].src, sizeof(bots[nb].src));
    /* its seat: up on IRC on a usable entry */
    char ent[POOL_UUID_LEN + 1];
    bots[nb].seat = -1;
    if (strcmp(hub_pool_bot_link(state, b->uuid, ent, sizeof(ent)), "up") == 0 && ent[0])
      for (int s = 0; s < ns; s++)
        if (strcmp(srv[s].uuid, ent) == 0) bots[nb].seat = s;
    int nstruck = 0;
    for (int s = 0; s < ns; s++) nstruck += bots[nb].struck[s] = strike_live(srv[s].uuid, b->uuid, now);
    if (nstruck == ns) memset(bots[nb].struck, 0, sizeof(bots[nb].struck));
    nb++;
  }
  qsort(bots, (size_t)nb, sizeof(bots[0]), ord_bot_cmp);
  pool_net_t net;
  time_t ts;
  net_get(state, POOL_DEFAULT_NET, &net, &ts);
  *gap = net.pace_gap;
  *need = ord_need(bots, nb, ns);
  *mph = ord_mph(state, *need, mph_set);
  uint64_t h = 14695981039346656037ULL;
  char num[48];
  usnprintf(num, sizeof(num), "g%d|m%d\n", *gap, *mph);
  h = fnv64(h, num);
  for (int i = 0; i < ns; i++) {
    usnprintf(num, sizeof(num), "|%d|%d\n", srv[i].weight, srv[i].max);
    h = fnv64(fnv64(h, srv[i].uuid), num);
  }
  for (int i = 0; i < nb; i++) {
    char st[MAX_POOL_SERVERS + 1];
    for (int s = 0; s < ns; s++) st[s] = bots[i].struck[s] ? 'x' : '.';
    st[ns] = '\0';
    h = fnv64(h, st);
    usnprintf(num, sizeof(num), "|%d\n", bots[i].seat);
    h = fnv64(fnv64(fnv64(fnv64(fnv64(fnv64(h, bots[i].uuid), "|"), bots[i].origin), "|"),
                      bots[i].src), num);
  }
  *nsrv = ns;
  *digest = h;
  return nb;
}

/* Bot b may have server s under maxperhost: its siblings' firsts there (of
 * the bots before b while firsts are being given, of all of them after)
 * stay under mph.  mph 0 = no cap.  Config only: where bots sit now filters
 * the order a bot is sent (ord_seat_ok), never the order itself. */
/* HP-2 (review 2026-12-13): each bot's siblings, ascending, worked out once
 * per ord_compute.  The placement loops ask "is o a sibling of b" up to
 * nb x ns x ns x nb times (100 x 64 x 64 x 100: ~41M string compares, about
 * 120 ms per order at that size); with the lists they visit only the
 * siblings.  Same answers, same orders. */
typedef struct {
  int n;
  unsigned char o[MAX_BOTS];
} ord_sibs_t;

static bool ord_hard_ok(const ord_bot_t *bots, const ord_sibs_t *sb, int s, int mph,
                        bool all_firsts, int b) {
  if (mph <= 0) return true;
  int n = 0;
  for (int k = 0; k < sb->n; k++) {
    int o = sb->o[k];
    n += (all_firsts || o < b) && bots[o].first == s;
  }
  return n < mph;
}

/* Bot b may dial server s now: its siblings on s, plus those off IRC that
 * have s first (they go there next), stay under mph.  A connected bot does
 * not move, so one off its first, or over a cap lowered under it, holds its
 * server until it leaves.  A bot already on its own first keeps it: a
 * sibling still sitting there is the one leaving (it was sent an empty
 * order for ~70 s after maxperhost=1, fixshort 2026-12-01). */
static bool ord_seat_ok(const ord_bot_t *bots, int nb, int b, int s, int mph) {
  if (mph <= 0) return true;
  if (bots[b].seat == s && bots[b].first == s) return true;
  int n = 0;
  for (int o = 0; o < nb; o++) {
    if (o == b || !ord_siblings(&bots[o], &bots[b])) continue;
    n += bots[o].seat == s || (bots[o].seat < 0 && bots[o].first == s);
  }
  return n < mph;
}

/* HP-2: ranks depend only on (bot uuid, server uuids, weights), never on seats
 * or maxperhost, so a reconnect wave that re-runs ord_compute reuses them.
 * One cache per server-set signature (FNV-1a 64 over the servers); a changed
 * set empties it. */
static uint64_t g_rk_sig;
static int g_rk_n;
static char g_rk_uuid[MAX_BOTS][64];
static unsigned char g_rk_rank[MAX_BOTS][MAX_POOL_SERVERS];

static uint64_t ord_srv_sig(const ord_srv_t *srv, int ns) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (int s = 0; s < ns; s++) {
    for (const char *p = srv[s].uuid; *p; p++) {
      h ^= (unsigned char)*p;
      h *= 1099511628211ULL;
    }
    h ^= (uint64_t)(unsigned)srv[s].weight + 0x100u * (uint64_t)(s + 1);
    h *= 1099511628211ULL;
  }
  return h ^ (uint64_t)ns;
}

static void ord_compute(const ord_srv_t *srv, int ns, ord_bot_t *bots, int nb, int mph) {
  uint64_t sig = ord_srv_sig(srv, ns);
  if (sig != g_rk_sig || g_rk_n > MAX_BOTS) {
    g_rk_sig = sig;
    g_rk_n = 0;
  }
  /* rank: each bot's servers by score, best first (ties: server uuid). */
  for (int b = 0; b < nb; b++) {
    int hit = -1;
    for (int c = 0; c < g_rk_n && hit < 0; c++)
      if (strcmp(g_rk_uuid[c], bots[b].uuid) == 0) hit = c;
    if (hit >= 0) {
      memcpy(bots[b].rk, g_rk_rank[hit], sizeof(bots[b].rk));
      bots[b].first = -1;
      bots[b].n = 0;
      continue;
    }
    uint64_t sc[MAX_POOL_SERVERS];
    for (int s = 0; s < ns; s++) {
      uint64_t best = 0;
      for (int k = 0; k < srv[s].weight; k++) {
        uint64_t v = ord_hash(bots[b].uuid, srv[s].uuid, k);
        if (v > best) best = v;
      }
      sc[s] = best;
    }
    /* insertion sort, ns <= 64; equal scores keep uuid order (srv[] sorted) */
    for (int s = 0; s < ns; s++) {
      int j = s;
      while (j > 0 && sc[bots[b].rk[j - 1]] < sc[s]) {
        bots[b].rk[j] = bots[b].rk[j - 1];
        j--;
      }
      bots[b].rk[j] = (unsigned char)s;
    }
    bots[b].first = -1;
    bots[b].n = 0;
    if (g_rk_n < MAX_BOTS) {   /* remember the ranks of this server set */
      usnprintf(g_rk_uuid[g_rk_n], sizeof(g_rk_uuid[0]), "%s", bots[b].uuid);
      memcpy(g_rk_rank[g_rk_n], bots[b].rk, sizeof(bots[b].rk));
      g_rk_n++;
    }
  }
  static ord_sibs_t sibs[MAX_BOTS];
  for (int b = 0; b < nb; b++) {
    sibs[b].n = 0;
    for (int o = 0; o < nb; o++)
      if (o != b && ord_siblings(&bots[o], &bots[b])) sibs[b].o[sibs[b].n++] = (unsigned char)o;
  }
  long long wsum = 0;
  for (int s = 0; s < ns; s++) wsum += srv[s].weight;
  /* the share: floor(nb * w / W) each (capped by max), and the bots that
   * leave over (`extra`, fewer than the servers) one more on as many
   * servers, first come: equal weights land within one of even (7 on 3:
   * 3,2,2, never 3,3,1).  A new order moves no connected bot, so a tight
   * bound costs nothing. */
  int load[MAX_POOL_SERVERS] = {0}, base[MAX_POOL_SERVERS];
  long long given = 0;
  for (int s = 0; s < ns; s++) {
    long long c = wsum > 0 ? (long long)nb * srv[s].weight / wsum : nb;
    if (srv[s].max > 0 && c > srv[s].max) c = srv[s].max;
    base[s] = (int)c;
    given += c;
  }
  int extra = given < nb ? (int)(nb - given) : 0;
  /* first: rank order within maxperhost, by class (see the top). */
  for (int b = 0; b < nb; b++) {
    int pick[5] = {-1, -1, -1, -1, -1};
    for (int r = 0; r < ns; r++) {
      int s = bots[b].rk[r];
      if (bots[b].struck[s] || !ord_hard_ok(bots, &sibs[b], s, mph, false, b)) continue;
      bool sib = false;
      for (int k = 0; k < sibs[b].n && sibs[b].o[k] < b && !sib; k++)
        sib = bots[sibs[b].o[k]].first == s;
      bool room = srv[s].max <= 0 || load[s] < srv[s].max;
      bool under = load[s] < base[s] || (load[s] == base[s] && extra > 0 && room);
      int cls = !sib && under ? 0 : !sib && room ? 1 : under ? 2 : room ? 3 : 4;
      if (cls == 4 && pick[4] >= 0) {
        /* least over its max for its weight: (over + 1) / weight */
        int q = pick[4];
        long long a = (long long)(load[s] - srv[s].max + 1) * srv[q].weight;
        long long c = (long long)(load[q] - srv[q].max + 1) * srv[s].weight;
        if (a < c) pick[4] = s;
        continue;
      }
      if (pick[cls] < 0) pick[cls] = s;
    }
    int f = -1;
    for (int c = 0; c < 5 && f < 0; c++) f = pick[c];
    bots[b].first = f;
    if (f < 0) continue; /* unplaced */
    if (load[f] >= base[f] && extra > 0) extra--;
    load[f]++;
  }
  /* the order: first, then position by position */
  for (int b = 0; b < nb; b++) {
    if (bots[b].first < 0) continue;
    unsigned char out[MAX_POOL_SERVERS];
    bool used[MAX_POOL_SERVERS] = {false};
    int n = 0;
    out[n++] = (unsigned char)bots[b].first;
    used[bots[b].first] = true;
    for (int r = 0; r < ns; r++)
      if (!used[bots[b].rk[r]] && (bots[b].struck[bots[b].rk[r]] ||
                                   !ord_hard_ok(bots, &sibs[b], bots[b].rk[r], mph, true, b)))
        used[bots[b].rk[r]] = true; /* over maxperhost, or reported wrong: never in its order */
    for (int p = n; p < ns; p++) {
      /* tiers: free of every earlier sibling at p > free of the siblings
       * that share this bot's order so far (they lose their servers
       * together) > any; under max before over it within each */
      int tier[6] = {-1, -1, -1, -1, -1, -1};
      for (int r = 0; r < ns; r++) {
        int s = bots[b].rk[r];
        if (used[s]) continue;
        bool held = false, close = false;
        for (int k = 0; k < sibs[b].n && sibs[b].o[k] < b; k++) {
          int o = sibs[b].o[k];
          if (bots[o].n <= p || bots[o].pos[p] != s) continue;
          held = true;
          if (memcmp(bots[o].pos, out, (size_t)p) == 0) close = true;
        }
        bool full = srv[s].max > 0 && load[s] >= srv[s].max;
        int t = (!held ? 0 : !close ? 2 : 4) + (full ? 1 : 0);
        if (tier[t] < 0) tier[t] = s;
      }
      int take = -1;
      for (int t = 0; t < 6 && take < 0; t++) take = tier[t];
      if (take < 0) break;
      out[n++] = (unsigned char)take;
      used[take] = true;
    }
    /* pos[] is the final order (earlier bots' finals are read above
     * through n > p) */
    memcpy(bots[b].pos, out, (size_t)n);
    bots[b].n = n;
  }
}

/* One bot's R| line from n servers of order[] into out. */
static bool ord_line(const ord_srv_t *srv, const unsigned char *order, int n, int slot, int slots,
                     int gap, char *out, size_t cap) {
  static pool_order_t o;
  memset(&o, 0, sizeof(o));
  o.gap = gap;
  o.slots = slots > POOL_ORDER_SLOTS_MAX ? POOL_ORDER_SLOTS_MAX : slots < 1 ? 1 : slots;
  o.slot = slot >= o.slots ? o.slots - 1 : slot;
  o.n = n > POOL_ORDER_MAX ? POOL_ORDER_MAX : n;
  for (int p = 0; p < o.n; p++) memcpy(o.ids[p], srv[order[p]].uuid, sizeof(o.ids[p]));
  return pool_order_format(&o, out, cap) >= 0;
}

/* The caps after a recompute: overflow past max, unplaced bots, the hosts
 * that force maxperhost above 1; logged once when each starts and ends. */
static void ord_caps(const ord_srv_t *srv, int ns, const ord_bot_t *bots, int nb, int mph,
                     bool mph_set, int need) {
  hub_pool_caps_t c;
  memset(&c, 0, sizeof(c));
  c.mph = mph;
  c.mph_set = mph_set;
  c.need = need;
  c.room = 0;
  int load[MAX_POOL_SERVERS] = {0};
  for (int b = 0; b < nb; b++)
    if (bots[b].first >= 0) load[bots[b].first]++;
  for (int s = 0; s < ns; s++) {
    if (srv[s].max <= 0) c.room = -1;
    else if (c.room >= 0) c.room += srv[s].max;
    if (srv[s].max > 0 && load[s] > srv[s].max) c.over += load[s] - srv[s].max;
  }
  c.bots = nb;
  for (int b = 0; b < nb; b++) {
    if (bots[b].first >= 0) continue;
    c.unplaced++;
    if (!bots[b].origin[0] && !bots[b].src[0]) c.unplaced_nohost++;
  }
  /* Host and source groups overlap but are not equivalence classes. */
  for (int group = 0; group < 2; group++)
    for (int b = 0; b < nb; b++) {
      const char *label = ord_group_key(&bots[b], group);
      if (!label[0]) continue;
      bool seen = false;
      int cnt = 0, unpl = 0;
      for (int o = 0; o < nb; o++) {
        if (strcmp(label, ord_group_key(&bots[o], group)) != 0) continue;
        if (o < b) seen = true;
        cnt++;
        unpl += bots[o].first < 0;
      }
      if (seen || (cnt <= ns && !unpl) || c.nhosts >= MPH_HOSTS_MAX) continue;
      /* An identical display row need only be listed once. */
      for (int h = 0; h < c.nhosts && !seen; h++)
        seen = strcmp(c.hosts[h].origin, label) == 0 && c.hosts[h].bots == cnt && c.hosts[h].unplaced == unpl;
      if (!seen) {
        hub_pool_cap_host_t *h = &c.hosts[c.nhosts++];
        usnprintf(h->origin, sizeof(h->origin), "%s", label);
        h->bots = cnt;
        h->unplaced = unpl;
      }
    }
  c.servers = ns;
  if (c.over && !g_caps.over)
    hub_log_warning("[POOL] Every server is at its max: %d bot%s over (room for %d of %d)\n",
                    c.over, c.over == 1 ? "" : "s", c.room, nb);
  else if (!c.over && g_caps.over)
    hub_log_info("[POOL] No server is over its max any more\n");
  if (c.unplaced > g_caps.unplaced) {
    char hl[256] = "";
    size_t o = 0;
    for (int i = 0; i < c.nhosts && o + 1 < sizeof(hl); i++) {
      if (!c.hosts[i].unplaced) continue;
      int w = usnprintf(hl + o, sizeof(hl) - o, "%s%s (%d)", o ? ", " : "", c.hosts[i].origin,
                       c.hosts[i].unplaced);
      if (w < 0 || (size_t)w >= sizeof(hl) - o) break;
      o += (size_t)w;
    }
    hub_log_warning("[POOL] %d bot%s unplaced: maxperhost %d on every server; host%s %s\n",
                    c.unplaced, c.unplaced == 1 ? "" : "s", mph, c.nhosts == 1 ? "" : "s",
                    hl[0] ? hl : "-");
  } else if (!c.unplaced && g_caps.unplaced) {
    hub_log_info("[POOL] Every bot has a server again (maxperhost %d)\n", mph);
  }
  g_caps = c;
}

/* M-24: when the server set and the bot set last changed, on the monotonic
 * clock (s; 0 = not yet seen).  Hash = servers and bots by uuid only (not
 * seats, strikes, weights), order independent. */
static uint64_t g_set_sig;
static long long g_set_at;
static long long g_mono_force; /* a unit probe sets it: seconds standing in for the monotonic clock */

static long long ord_mono_ms(void) { return g_mono_force ? g_mono_force * 1000 : hub_mono_ms(); }
static long long ord_mono_s(void) { return ord_mono_ms() / 1000; }

static uint64_t ord_set_sig(const ord_srv_t *srv, int ns, const ord_bot_t *bots, int nb) {
  uint64_t x = 0;
  for (int i = 0; i < ns; i++) x ^= fnv64(fnv64(14695981039346656037ULL, "s"), srv[i].uuid);
  for (int i = 0; i < nb; i++) x ^= fnv64(fnv64(14695981039346656037ULL, "b"), bots[i].uuid);
  return x ^ ((uint64_t)ns << 32) ^ (uint64_t)nb;
}

static void ord_set_note(uint64_t sig, long long mono_s) {
  if (g_set_at == 0 || sig != g_set_sig) {
    g_set_sig = sig;
    g_set_at = mono_s ? mono_s : 1;
  }
}

/* An unset maxperhost, once the server set and the bot set have held still
 * for MPH_SETTLE (monotonic): stamped at the value that places every bot,
 * worked out without the servers a bot has only struck (a reported-wrong
 * server is a passing state), so later bots do not raise it.  Stamped
 * POOL_AUTO_TS like the automatic TLS value: an admin's value, set at any
 * time, is newer and always wins (Q-C 2026-11-30).  Once stored it stays. */
static void ord_mph_settle(hub_state_t *state, long long mono_s, const ord_srv_t *srv, int ns,
                           const ord_bot_t *bots, int nb) {
  if (!ord_auto(state) || ns == 0 || nb == 0 || g_caps.unplaced || g_set_at == 0 ||
      mono_s - g_set_at < MPH_SETTLE)
    return;
  static ord_bot_t clean[MAX_BOTS];
  memcpy(clean, bots, sizeof(clean[0]) * (size_t)nb);
  for (int b = 0; b < nb; b++) memset(clean[b].struck, 0, sizeof(clean[b].struck));
  int need = ord_need(clean, nb, ns);
  for (;;) {
    ord_compute(srv, ns, clean, nb, need);
    bool placed = true;
    for (int b = 0; b < nb && placed; b++) placed = clean[b].first >= 0;
    if (placed) break;
    if (need >= POOL_MAX_MAX) return;
    need++;
  }
  if (!hub_gsetting_set_auto(state, "maxperhost", need)) return;
  g_caps.mph_set = true;
  char line[HS_LINE_MAX];
  if (hub_gsetting_format(state, "maxperhost", line, sizeof(line)) > 0)
    hub_broadcast_sync_to_peers(state, line, -1);
  if (need > 1)
    hub_log_warning("[POOL] maxperhost set to %d: a host has more bots than there are servers "
                    "(server list names it; add servers or set maxperhost=1)\n", need);
  else
    hub_log_info("[POOL] maxperhost set to 1: every host has a server per bot\n");
}

/* Recompute when the inputs changed and held still; true when any order
 * changed (the caller pushes configs). */
static bool ord_refresh(hub_state_t *state, time_t now) {
  static ord_srv_t srv[MAX_POOL_SERVERS];
  static ord_bot_t bots[MAX_BOTS];
  int ns = 0, gap = 0, mph = 0, need = 1;
  bool mph_set = false;
  uint64_t digest = 0;
  int nb = ord_inputs(state, now, srv, &ns, bots, &gap, &mph, &mph_set, &need, &digest);
  long long mono_s = ord_mono_s();
  ord_set_note(ord_set_sig(srv, ns, bots, nb), mono_s);
  /* CL-10: a change that never holds still for ORDER_DEBOUNCE must not keep the
   * orders stale for ever: ORDER_MAXWAIT s after the first unapplied change the
   * recompute runs anyway. */
  bool force = g_order_input_set && g_order_dirty &&
               ord_mono_ms() - g_order_dirty_ms >= ORDER_MAXWAIT * 1000LL;
  if (digest != g_order_input) {
    if (!g_order_dirty || !g_order_input_set) g_order_dirty_ms = ord_mono_ms();
    g_order_input = digest;
    g_order_input_ms = ord_mono_ms();
    g_order_input_set = true;
    g_order_dirty = true;
    if (!force) return false;
  } else if (g_order_input_set && !force &&
             ord_mono_ms() - g_order_input_ms < ORDER_DEBOUNCE * 1000LL) {
    return false;
  }
  if (!g_order_dirty) {
    g_caps.mph_set = mph_set;
    ord_mph_settle(state, mono_s, srv, ns, bots, nb);
    return false;
  }
  g_order_dirty = false;
  bool changed = false;
  static ord_out_t next[MAX_BOTS];
  int nn = 0;
  if (ns > 0) {
    ord_compute(srv, ns, bots, nb, mph);
    /* The independent groups give a lower bound. Verify the actual order
     * and increase an automatic cap only until every bot has a first. */
    if (ord_auto(state)) {
      for (;;) {
        bool placed = true;
        for (int b = 0; b < nb && placed; b++) placed = bots[b].first >= 0;
        if (placed || mph >= POOL_MAX_MAX) break;
        ord_compute(srv, ns, bots, nb, ++mph);
      }
      need = mph;
    }
    for (int b = 0; b < nb; b++) {
      int slot = 0, slots = 0;
      if (bots[b].first >= 0)
        for (int x = 0; x < nb; x++) {
          bool same = x == b || (ord_siblings(&bots[x], &bots[b]) && bots[x].first == bots[b].first);
          slots += same;
          slot += same && x < b;
        }
      memcpy(next[nn].uuid, bots[b].uuid, sizeof(next[nn].uuid)); /* both [64] */
      /* the order as sent to the bot: the servers it may dial now */
      unsigned char dial[MAX_POOL_SERVERS];
      int ndial = 0;
      for (int p = 0; p < bots[b].n; p++)
        if (ord_seat_ok(bots, nb, b, bots[b].pos[p], mph)) dial[ndial++] = bots[b].pos[p];
      if (!ord_line(srv, dial, ndial, slot, slots, gap, next[nn].line, sizeof(next[nn].line)))
        continue;
      /* the whole order, its rank order when unplaced */
      if (!(bots[b].n ? ord_line(srv, bots[b].pos, bots[b].n, slot, slots, gap, next[nn].whole,
                                 sizeof(next[nn].whole))
                      : ord_line(srv, bots[b].rk, ns, 0, 1, gap, next[nn].whole,
                                 sizeof(next[nn].whole))))
        continue;
      next[nn].first = bots[b].first >= 0;
      if (bots[b].first >= 0)
        memcpy(next[nn].first_uuid, srv[bots[b].first].uuid, sizeof(next[nn].first_uuid));
      nn++;
    }
    ord_caps(srv, ns, bots, nb, mph, mph_set, need);
    ord_mph_settle(state, mono_s, srv, ns, bots, nb);
  } else {
    memset(&g_caps, 0, sizeof(g_caps));
  }
  /* changed = a bot's line differs (or appeared/went) */
  if (nn != g_order_count) changed = true;
  for (int i = 0; i < nn && !changed; i++)
    changed = strcmp(next[i].uuid, g_orders[i].uuid) != 0 ||
              strcmp(next[i].line, g_orders[i].line) != 0 ||
              strcmp(next[i].whole, g_orders[i].whole) != 0 ||
              next[i].first != g_orders[i].first; /* U| (HP-1) */
  if (changed) {
    memcpy(g_orders, next, sizeof(next[0]) * (size_t)nn);
    g_order_count = nn;
    g_hub_stats.pool_orders++;
    hub_log_debug("[POOL] Server orders recomputed: %d bot%s over %d server%s\n", nn,
                  nn == 1 ? "" : "s", ns, ns == 1 ? "" : "s");
  }
  return changed;
}

/* HP-3 (review 2026-12-13): the orders are looked at again only when an
 * input may have moved, not every second.  The bot links (connect,
 * disconnect, retire, CMD_BOT_IRC_LINK / _SRC), the roster (a row added,
 * dropped, or with a new address or link) and the strikes call
 * hub_pool_order_touch(); a config change shows as config_dirty or a new
 * config_writes count and is confirmed by a digest of the config the orders
 * read (servers, network, maxperhost, the bots and their h| masks), so an
 * activity stamp or an ACL hit costs that digest only; a strike leaving
 * POOL_STRIKE_WINDOW is due at its expiry; the hub's public address is
 * compared each second (loopback bots count from it).  ORDER_BACKSTOP is
 * the full look taken anyway, for a roster row that only grew newer than
 * another. */
static unsigned long g_touch = 1, g_touch_seen;
static unsigned long g_cfg_writes_seen;
static uint64_t g_cfg_digest;
static time_t g_full_at, g_strike_due;
static char g_pub_seen[sizeof(((hub_state_t *)0)->public_ip)];

void hub_pool_order_touch(void) { g_touch++; }

static uint64_t ord_cfg_digest(const hub_state_t *state) {
  uint64_t h = 14695981039346656037ULL;
  char num[48];
  for (int i = 0; i < state->global_entry_count; i++) {
    const config_entry_t *e = &state->global_entries[i];
    if ((e->key[0] != 'S' && e->key[0] != 'N') || e->key[1]) continue;
    h = fnv64(fnv64(fnv64(h, e->key), e->value), "\n");
  }
  usnprintf(num, sizeof(num), "m%d|%ld\n", state->maxperhost_setting, (long)state->maxperhost_ts);
  h = fnv64(h, num);
  for (int i = 0; i < state->bot_count; i++) {
    const bot_config_t *b = &state->bots[i];
    h = fnv64(fnv64(h, b->uuid), b->is_active ? "|1" : "|0");
    for (int j = 0; j < b->entry_count; j++)
      if (b->entries[j].key[0] == 'h' && !b->entries[j].key[1])
        h = fnv64(fnv64(h, "|"), b->entries[j].value);
    h = fnv64(h, "\n");
  }
  return h;
}

/* The next time a live strike leaves POOL_STRIKE_WINDOW; 0 = none. */
static time_t strike_next_due(time_t now) {
  time_t due = 0;
  for (int i = 0; i < MAX_POOL_SERVERS; i++)
    for (int k = 0; k < POOL_STRIKE_BOTS; k++) {
      const pool_strikes_t *p = &g_strikes[i];
      if (!p->uuid[0] || !p->bot[k][0]) continue;
      time_t t = p->at[k] + POOL_STRIKE_WINDOW + 1;
      if (t > now && (!due || t < due)) due = t;
    }
  return due;
}

void hub_pool_order_tick(hub_state_t *state, time_t now) {
  static time_t last;
  if (now == last) return;
  last = now;
  hub_pool_tls_tick(state, now); /* 2.5.7: the automatic verify, once a run of passes is old enough */
  bool settle_due = ord_auto(state) && g_caps.servers > 0 && g_caps.bots > 0 && !g_caps.unplaced &&
                    g_set_at && ord_mono_s() - g_set_at >= MPH_SETTLE;
  bool look = settle_due || g_order_dirty || g_touch != g_touch_seen || now - g_full_at >= ORDER_BACKSTOP ||
              (g_strike_due && now >= g_strike_due) || strcmp(g_pub_seen, state->public_ip) != 0;
  uint64_t cfg = g_cfg_digest;
  if (look || state->config_dirty || state->config_writes != g_cfg_writes_seen) {
    g_cfg_writes_seen = state->config_writes;
    cfg = ord_cfg_digest(state);
    look = look || cfg != g_cfg_digest;
  }
  if (!look) return;
  g_touch_seen = g_touch;
  g_cfg_digest = cfg;
  g_full_at = now;
  usnprintf(g_pub_seen, sizeof(g_pub_seen), "%s", state->public_ip);
  g_strike_due = strike_next_due(now);
  if (ord_refresh(state, now)) state->bot_config_pending = true;
}

/* A bot's order as computed: its first server and its slot of slots.  False
 * when it has none. */
bool hub_pool_order_first(const char *bot_uuid, char *first, size_t cap, int *slot, int *slots) {
  for (int i = 0; i < g_order_count; i++) {
    if (strcmp(g_orders[i].uuid, bot_uuid) != 0) continue;
    static pool_order_t o;
    if (!pool_order_parse(g_orders[i].whole, &o)) return false;
    /* "" = unplaced */
    usnprintf(first, cap, "%s", g_orders[i].first ? g_orders[i].first_uuid : "");
    if (slot) *slot = o.slot;
    if (slots) *slots = o.slots;
    return true;
  }
  return false;
}

/* A bot's whole order as computed (its rank order when unplaced) and, per
 * entry, whether the order the bot is sent now keeps
 * it (left out = its host at maxperhost there).  For `server order <bot>`:
 * nothing beyond what every hub already holds.  False when it has none. */
bool hub_pool_order_list(const char *bot_uuid, char (*ids)[POOL_UUID_LEN + 1], bool *sent,
                         int max, int *n) {
  *n = 0;
  for (int i = 0; i < g_order_count; i++) {
    if (strcmp(g_orders[i].uuid, bot_uuid) != 0) continue;
    static pool_order_t whole, line;
    if (!pool_order_parse(g_orders[i].whole, &whole) || !pool_order_parse(g_orders[i].line, &line))
      return false;
    for (int k = 0; k < whole.n && *n < max; k++) {
      memcpy(ids[*n], whole.ids[k], sizeof(ids[0]));
      sent[*n] = false;
      for (int j = 0; j < line.n && !sent[*n]; j++) sent[*n] = strcmp(line.ids[j], whole.ids[k]) == 0;
      (*n)++;
    }
    return true;
  }
  return false;
}

/* Where a pool entry sits in a bot's computed order: *place 1-based, *of
 * the order's length.  False when the bot has no order or the entry is not
 * in it (bot show: "1st of 3 in its order"). */
bool hub_pool_order_place(const char *bot_uuid, const char *entry, int *place, int *of) {
  if (!entry || !entry[0]) return false;
  for (int i = 0; i < g_order_count; i++) {
    if (strcmp(g_orders[i].uuid, bot_uuid) != 0) continue;
    static pool_order_t o;
    if (!pool_order_parse(g_orders[i].line, &o)) return false;
    for (int k = 0; k < o.n; k++)
      if (strcmp(o.ids[k], entry) == 0) {
        *place = k + 1;
        *of = o.n;
        return true;
      }
    return false;
  }
  return false;
}

/* How many bots have this server first (their order, not where they are). */
int hub_pool_order_first_count(const char *srv_uuid) {
  int n = 0;
  for (int i = 0; i < g_order_count; i++)
    n += g_orders[i].first && strcmp(g_orders[i].first_uuid, srv_uuid) == 0;
  return n;
}

/* A bot's IRC link as this hub knows it (its own bot, else the roster): the
 * link word ("" = unknown) and the entry it is on. */
const char *hub_pool_bot_link(const hub_state_t *state, const char *bot_uuid, char *entry,
                              size_t cap) {
  entry[0] = '\0';
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type == CLIENT_BOT && c->authenticated && !c->retiring && strcmp(c->id, bot_uuid) == 0) {
      usnprintf(entry, cap, "%s", c->bot_irc_entry);
      return c->bot_irc_link;
    }
  }
  const char *word = "";
  time_t at = 0;
  for (int i = 0; i < state->roster_count; i++) {
    const bot_roster_t *r = &state->roster[i];
    if (strcmp(r->bot_uuid, bot_uuid) != 0 || r->reported_at < at) continue;
    at = r->reported_at;
    usnprintf(entry, cap, "%s", r->irc_entry);
    word = r->irc_link;
  }
  return word;
}

/* Why a bot's up link is off its order's first, as the bot said (2.5.5
 * CMD_BOT_IRC_LINK field 5): its own link here, else the newest roster row
 * -- the same one hub_pool_bot_link reads.  "" = none said. */
const char *hub_pool_bot_link_why(const hub_state_t *state, const char *bot_uuid) {
  for (int i = 0; i < state->client_count; i++) {
    const hub_client_t *c = state->clients[i];
    if (c->type == CLIENT_BOT && c->authenticated && !c->retiring && strcmp(c->id, bot_uuid) == 0)
      return c->bot_irc_why;
  }
  const char *why = "";
  time_t at = 0;
  for (int i = 0; i < state->roster_count; i++) {
    const bot_roster_t *r = &state->roster[i];
    if (strcmp(r->bot_uuid, bot_uuid) != 0 || r->reported_at < at) continue;
    at = r->reported_at;
    why = r->irc_why;
  }
  return why;
}

/* The bot's origin as the order uses it (the host of its h| mask). */
void hub_pool_bot_origin(const hub_state_t *state, const char *bot_uuid, char *out, size_t cap) {
  out[0] = '\0';
  for (int i = 0; i < state->bot_count; i++) {
    const bot_config_t *b = &state->bots[i];
    if (strcmp(b->uuid, bot_uuid) != 0) continue;
    for (int j = 0; j < b->entry_count; j++)
      if (strcmp(b->entries[j].key, "h") == 0) ord_origin(b->entries[j].value, out, cap);
    return;
  }
}

/* The bots with an order, in uuid order (for the console and rebalance). */
int hub_pool_order_bots(char (*uuids)[64], int max) {
  int n = 0;
  for (int i = 0; i < g_order_count && n < max; i++)
    memcpy(uuids[n++], g_orders[i].uuid, sizeof(uuids[0]));
  return n;
}

const char *hub_pool_order_line(const hub_state_t *state, const char *bot_uuid) {
  (void)state;
  for (int i = 0; i < g_order_count; i++)
    if (strcmp(g_orders[i].uuid, bot_uuid) == 0) return g_orders[i].line;
  return NULL;
}

/* 2.5.7 HP-1: whether a bot's computed order left it unplaced (no server
 * under maxperhost) -- its U| line.  An empty R| is that, or a placed bot
 * whose every server is full of its host for now.  False = no order. */
bool hub_pool_order_unplaced(const char *bot_uuid, bool *unplaced) {
  for (int i = 0; i < g_order_count; i++)
    if (strcmp(g_orders[i].uuid, bot_uuid) == 0) {
      *unplaced = !g_orders[i].first;
      return true;
    }
  return false;
}

/* 2.5.7 PL-2: the I| value for a bot linked to this hub (pool_addr_format):
 * the ip its link comes from (hub_bot_addr), its IRC source, the hub's public
 * ip when that link comes from a private or link-local address (a bot on our
 * LAN behind our NAT shows on IRC at the public ip, the loopback rule; the
 * private ip stays too, for an ircd on the same LAN), and their FCrDNS names
 * as cached so far (a lookup still out is '-'; its answer
 * owes the bot a push, hub_resolve_poll).  False when the bot is not linked
 * here: no I|, the bot keeps the last one it was given. */
bool hub_pool_addr_value(const hub_state_t *state, const char *bot_uuid, char *out, size_t cap) {
  const hub_client_t *c = NULL;
  for (int i = 0; i < state->client_count && !c; i++) {
    const hub_client_t *k = state->clients[i];
    if (k->type == CLIENT_BOT && k->authenticated && !k->retiring && !k->superseded &&
        strcmp(k->id, bot_uuid) == 0)
      c = k;
  }
  if (!c) return false;
  pool_addr_t a;
  memset(&a, 0, sizeof(a));
  time_t now = time(NULL);
  if (!hub_ip_canon(hub_bot_addr(state, c), a.ip, sizeof(a.ip))) return false;
  hub_fcrdns_name(a.ip, a.ip_name, sizeof(a.ip_name), now);
  if (c->bot_irc_src[0] && hub_ip_canon(c->bot_irc_src, a.src, sizeof(a.src)))
    hub_fcrdns_name(a.src, a.src_name, sizeof(a.src_name), now);
  if (state->public_ip[0] && pool_ip_private(c->ip) &&
      hub_ip_canon(state->public_ip, a.pub, sizeof(a.pub)))
    hub_fcrdns_name(a.pub, a.pub_name, sizeof(a.pub_name), now);
  return pool_addr_format(&a, out, cap) > 0;
}

const hub_pool_caps_t *hub_pool_caps(void) { return &g_caps; }

int hub_pool_maxperhost(const hub_state_t *state, bool *set) {
  int need = g_caps.need > 0 ? g_caps.need : 1;
  return ord_mph(state, need, set);
}

int hub_pool_view_text(hub_state_t *state, char *out, size_t cap) {
  return view_build(state, out, cap);
}

/* Bots up on IRC into *up, and of those the ones whose link maps to a pool
 * entry into *on_pool (network show: why no name was learned yet). */
void hub_pool_link_counts(const hub_state_t *state, int *up, int *on_pool) {
  static link_row_t rows[MAX_BOT_ROSTER + MAX_BOTS];
  int nr = link_rows(state, rows, (int)(sizeof(rows) / sizeof(rows[0])));
  *up = *on_pool = 0;
  for (int i = 0; i < nr; i++) {
    if (strcmp(rows[i].link, "up") != 0) continue;
    (*up)++;
    *on_pool += rows[i].entry[0] != '\0';
  }
}

/* Bots idle for want of a server. */
int hub_pool_idle_bots(const hub_state_t *state) {
  static link_row_t rows[MAX_BOT_ROSTER + MAX_BOTS];
  int nr = link_rows(state, rows, (int)(sizeof(rows) / sizeof(rows[0])));
  int n = 0;
  for (int i = 0; i < nr; i++) n += strcmp(rows[i].link, "idle") == 0;
  return n;
}

/* The stored entry an admin names: a uuid, or host[:port] in POOL_DEFAULT_NET
 * (with no port, host:POOL_DEFAULT_PORT first, else the only entry of that
 * host). */
bool hub_pool_find(const hub_state_t *state, const char *what, pool_srv_t *out) {
  if (strlen(what) == POOL_UUID_LEN && hub_pool_srv_get(state, what, out)) return true;
  char host[POOL_HOST_MAX + 1];
  int port = 0;
  if (!pool_hostport_parse(what, host, sizeof(host), &port)) return false;
  char uuid[POOL_UUID_LEN + 1];
  bool typed_port = what[0] == '[' ? strstr(what, "]:") != NULL : strchr(what, ':') != NULL;
  pool_srv_t dead;
  bool have_dead = false;
  if (pool_srv_uuid(POOL_DEFAULT_NET, host, port, uuid) && hub_pool_srv_get(state, uuid, out)) {
    /* CL-09: a tombstone at the default port (a server moved off it) must not
     * hide the one live entry of that host when no port was typed. */
    if (!out->deleted || typed_port) return true;
    dead = *out;
    have_dead = true;
  }
  if (typed_port) return false;
  int hits = 0;
  pool_srv_t one;
  memset(&one, 0, sizeof(one));
  for (int i = 0; i < state->global_entry_count; i++) {
    const config_entry_t *e = &state->global_entries[i];
    pool_srv_t s;
    if (e->key[0] == 'S' && !e->key[1] && pool_srv_parse(e->value, &s) && !s.deleted &&
        strcasecmp(s.host, host) == 0) {
      one = s;
      hits++;
    }
  }
  if (hits == 1) *out = one;
  else if (have_dead) *out = dead;
  return hits == 1 || have_dead;
}

void hub_pool_net_get(const hub_state_t *state, const char *net_id, pool_net_t *out, time_t *ts) {
  net_get(state, net_id, out, ts);
}

/* ==========================================================================
 * 2.5.7: a server's TLS setting (J|) and the bots' certificate-check reports
 * (docs/plans/2026-12-22_tls_and_hardening_plan.md §1).
 *
 * J| is its own replicated record keyed by the server's uuid (pool_rec.h); S|
 * is untouched.  What a bot saw on its last dial of an entry (the certificate
 * verified or not, a plain connect met by a TLS alert) is volatile state here,
 * never stored: it feeds the automatic decision, `server list` and the y/N the
 * console asks before `tls=verify` on a server whose last check failed.
 * ========================================================================== */

#define TLS_LAST_NONE 0
#define TLS_LAST_OK   1
#define TLS_LAST_BAD  2
#define TLS_LAST_NOCA 3
#define TLS_LAST_ERR  4
#define TLS_AUTO_WAIT 86400   /* s of passes with no failure before verify is written */
#define TLS_NEEDS_TTL 86400   /* s a "this port expects TLS" report is shown      */
#define TLS_REPORTS_PER_MIN 300
#define TLS_REPORTS_PER_BOT 30 /* one bot's share of them per minute (DL-24) */
#define TLS_RPT_BOTS 32

typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  int last;
  char reason[POOL_TLS_REASON_MAX + 1];
  char names[POOL_TLS_NAMES_MAX + 1];
  time_t last_at;
  time_t first_ok;      /* start of an unbroken run of passes */
  bool bad_seen;
  time_t noca_at;       /* the newest "no CA list" report: holds back the automatic verify */
  time_t needs_at;      /* the newest "expects TLS" report */
  char rpt_id[TLS_RPT_ID_LEN + 1]; /* id of the last result report applied */
  time_t touched;       /* any report: the eviction order */
} tlschk_t;
static tlschk_t g_tlschk[MAX_POOL_SERVERS];

void hub_pool_tls_reset(void) {
  memset(g_tlschk, 0, sizeof(g_tlschk));
  memset(g_rpt_ring, 0, sizeof(g_rpt_ring));
  g_rpt_head = 0;
}

static tlschk_t *tlschk_find(const char *uuid) {
  for (int i = 0; i < MAX_POOL_SERVERS; i++)
    if (g_tlschk[i].uuid[0] && strcmp(g_tlschk[i].uuid, uuid) == 0) return &g_tlschk[i];
  return NULL;
}

static tlschk_t *tlschk_slot(const char *uuid) {
  tlschk_t *e = tlschk_find(uuid), *oldest = &g_tlschk[0];
  if (e) return e;
  for (int i = 0; i < MAX_POOL_SERVERS; i++) {
    if (!g_tlschk[i].uuid[0]) {
      oldest = &g_tlschk[i];
      break;
    }
    if (g_tlschk[i].touched < oldest->touched) oldest = &g_tlschk[i];
  }
  memset(oldest, 0, sizeof(*oldest));
  usnprintf(oldest->uuid, sizeof(oldest->uuid), "%s", uuid);
  return oldest;
}

/* The J| of `uuid` as stored, deleted or not; false when none. */
static bool tls_find_any(const hub_state_t *state, const char *uuid, pool_tls_t *out, time_t *ts) {
  int i = hub_global_find(state, "J", uuid);
  if (i < 0 || !pool_tls_parse(state->global_entries[i].value, out)) return false;
  if (ts) *ts = state->global_entries[i].timestamp;
  return true;
}

bool hub_pool_tls_get(const hub_state_t *state, const char *uuid, pool_tls_t *out, time_t *ts) {
  pool_tls_t t;
  time_t tts = 0;
  if (!uuid || !tls_find_any(state, uuid, &t, &tts) || t.deleted) return false;
  if (out) *out = t;
  if (ts) *ts = tts;
  return true;
}

bool hub_pool_tls_put(hub_state_t *state, const pool_tls_t *t, time_t ts) {
  char v[POOL_J_LINE_MAX];
  if (pool_tls_format(t, v, sizeof(v)) < 0) return false;
  if (!hub_storage_put_record(state, "J", v, ts)) return false;
  announce(state, "J", v, ts);
  return true;
}

bool hub_pool_tls_admin(hub_state_t *state, const char *uuid, pool_tlsmode_t mode) {
  pool_tls_t cur;
  time_t cur_ts = 0;
  bool have = tls_find_any(state, uuid, &cur, &cur_ts);
  pool_tls_t t;
  memset(&t, 0, sizeof(t));
  usnprintf(t.uuid, sizeof(t.uuid), "%s", uuid);
  t.mode = mode;
  t.by_auto = false;
  t.deleted = false;
  return hub_pool_tls_put(state, &t, hub_lww_next_ts(have ? cur_ts : 0));
}

/* A port move: the TLS setting of `old_uuid` follows the entry to `new_uuid`.
 * The target may already hold a record (a deletion mark of an earlier entry on
 * that port), which a stamp of POOL_AUTO_TS would lose to, so the new record is
 * stamped past it; an admin setting is stamped now (or past it).  `given` is a
 * tls= of the same command and replaces the moved setting.  False when the
 * store refused (a stamp too far ahead of the clock): nothing was written. */
bool hub_pool_tls_move(hub_state_t *state, const char *old_uuid, const char *new_uuid, bool given,
                       pool_tlsmode_t mode) {
  pool_tls_t at_new, jt;
  time_t new_ts = 0, old_ts = 0;
  bool have_new = tls_find_any(state, new_uuid, &at_new, &new_ts);
  if (given) return hub_pool_tls_admin(state, new_uuid, mode);
  if (!hub_pool_tls_get(state, old_uuid, &jt, &old_ts)) return true; /* nothing to carry */
  usnprintf(jt.uuid, sizeof(jt.uuid), "%s", new_uuid);
  time_t ts = jt.by_auto ? (have_new ? hub_ts_add(new_ts, 1) : (time_t)POOL_AUTO_TS)
                         : hub_lww_next_ts(have_new ? new_ts : 0);
  return hub_pool_tls_put(state, &jt, ts);
}

bool hub_pool_tls_forget(hub_state_t *state, const char *uuid) {
  pool_tls_t t;
  time_t ts = 0;
  if (!tls_find_any(state, uuid, &t, &ts) || t.deleted) return false;
  t.deleted = true;
  return hub_pool_tls_put(state, &t, hub_lww_next_ts(ts));
}

/* The automatic write: only while no record exists, always the oldest stamp
 * (an admin record, stamped now or later, wins everywhere after a split). */
static bool tls_auto_write(hub_state_t *state, const pool_srv_t *s, pool_tlsmode_t mode) {
  pool_tls_t t;
  if (tls_find_any(state, s->uuid, &t, NULL)) return false; /* never replaces a record */
  memset(&t, 0, sizeof(t));
  usnprintf(t.uuid, sizeof(t.uuid), "%s", s->uuid);
  t.mode = mode;
  t.by_auto = true;
  return hub_pool_tls_put(state, &t, POOL_AUTO_TS);
}

static int tls_auto_secs(void) {
#ifdef IRC_TEST_HOOKS
  const char *hook = getenv("IRCHUB_TEST_TLS_AUTO_SECS");
  if (hook && hook[0] >= '0' && hook[0] <= '9' && atoi(hook) <= TLS_AUTO_WAIT) return atoi(hook);
#endif
  return TLS_AUTO_WAIT;
}

void hub_pool_tls_tick(hub_state_t *state, time_t now) {
  static time_t last;
  if (now - last < 5) return;
  last = now;
  for (int i = 0; i < MAX_POOL_SERVERS; i++) {
    tlschk_t *e = &g_tlschk[i];
    if (!e->uuid[0] || !e->first_ok || e->bad_seen || now - e->first_ok < tls_auto_secs()) continue;
    if (e->noca_at && now - e->noca_at < tls_auto_secs()) continue; /* a recent "no CA list" */
    pool_srv_t s;
    if (!hub_pool_srv_get(state, e->uuid, &s) || s.deleted || s.port != POOL_TLS_DEFAULT_PORT)
      continue;
    if (tls_auto_write(state, &s, POOL_TLS_VERIFY))
      hub_log_info("[POOL] %s:%d: certificate verified, tls set to verify\n", s.host, s.port);
  }
}

void hub_pool_tls_view(const hub_state_t *state, const pool_srv_t *s, hub_pool_tlsview_t *v) {
  memset(v, 0, sizeof(*v));
  pool_tls_t t;
  time_t jts = 0;
  if (hub_pool_tls_get(state, s->uuid, &t, &jts)) {
    v->have = true;
    v->mode = t.mode;
    v->by_auto = t.by_auto;
  } else {
    v->checking = s->port == POOL_TLS_DEFAULT_PORT;
    v->mode = v->checking ? POOL_TLS_NOVERIFY : POOL_TLS_OFF; /* what bots do: checking = TLS, any certificate */
  }
  const tlschk_t *e = tlschk_find(s->uuid);
  if (!e) return;
  static const char *const word[] = {"", "ok", "bad", "noca", "err"};
  usnprintf(v->last, sizeof(v->last), "%s", word[e->last]);
  usnprintf(v->reason, sizeof(v->reason), "%s", e->reason);
  usnprintf(v->names, sizeof(v->names), "%s", e->names);
  v->last_at = e->last_at;
  v->first_ok = e->first_ok;
  v->bad_seen = e->bad_seen;
  v->needs = e->needs_at && time(NULL) - e->needs_at < TLS_NEEDS_TTL && e->needs_at > jts &&
             (!v->have || v->mode == POOL_TLS_OFF) && !v->checking;
}

/* May bot `bot` report on `entry`?  Only one it was told to dial: in its
 * server order (sent, not held back by maxperhost), or its current link's
 * entry; a bot with no order was told the whole pool. */
static bool tls_report_may_cover(hub_state_t *state, const char *bot, const char *entry) {
  static char ids[POOL_ORDER_MAX][POOL_UUID_LEN + 1];
  bool sent[POOL_ORDER_MAX];
  int n = 0;
  if (!hub_pool_order_list(bot, ids, sent, POOL_ORDER_MAX, &n)) return true;
  for (int k = 0; k < n; k++)
    if (sent[k] && strcmp(ids[k], entry) == 0) return true;
  char cur[POOL_UUID_LEN + 1];
  hub_pool_bot_link(state, bot, cur, sizeof(cur));
  return cur[0] && strcmp(cur, entry) == 0;
}

/* A bot's certificate-check report (kind tls*) for entry `s`.  Untrusted: the
 * detail is cut and cleaned, the entry must be one the bot was told to dial,
 * nothing here writes more than an automatic J| for that entry, and only on
 * the TLS default port while no record exists. */
/* The automatic decision after a failed check: no record yet and the TLS default
 * port, so the server is set to noverify. */
static void tls_bad_decide(hub_state_t *state, const pool_srv_t *s, const char *reason) {
  pool_tls_t cur;
  if (s->port != POOL_TLS_DEFAULT_PORT || tls_find_any(state, s->uuid, &cur, NULL)) return;
  if (tls_auto_write(state, s, POOL_TLS_NOVERIFY))
    hub_log_warning("[POOL] %s:%d: certificate NOT verified (%s), tls set to noverify\n", s->host,
                    s->port, reason[0] ? reason : "no reason given");
}

static void tls_report_apply_id(hub_state_t *state, int from_fd, bool local, const char *bot,
                                const char *who, const pool_srv_t *s, const char *kind,
                                const char *detail, const char *peer_id) {
  static time_t win;
  static int win_n;
  time_t now = time(NULL);
  char id[TLS_RPT_ID_LEN + 1];
  bool from_peer = peer_id != NULL;
  if (from_peer) {
    /* a forward: well formed, recent, never seen (the ring ends a loop) */
    if (!tls_rpt_id_ok(peer_id)) return;
    char secs[11];
    memcpy(secs, peer_id, 10);
    secs[10] = '\0';
    long long age = (long long)now - atoll(secs);
    if (age > TLS_RPT_AGE || age < -TLS_RPT_AGE) return;
    if (tls_rpt_seen(peer_id)) return;
    usnprintf(id, sizeof(id), "%s", peer_id);
  }
  /* DL-24: a report for an entry the bot was not told to dial spends no budget, one
   * bot's reports are limited on their own, and the hub total still holds */
  if (local && !tls_report_may_cover(state, bot, s->uuid)) {
    hub_log_debug("[POOL] Ignored a TLS report from %s on %s:%d: not an entry it was told to dial\n",
                  who, s->host, s->port);
    return;
  }
  if (now - win >= 60 || now < win) {
    win = now;
    win_n = 0;
  }
  if (local) {
    static struct {
      char bot[POOL_UUID_LEN + 1];
      time_t win;
      int n;
    } per[TLS_RPT_BOTS];
    int k = -1, old = 0;
    for (int i = 0; i < TLS_RPT_BOTS; i++) {
      if (per[i].bot[0] && strcmp(per[i].bot, bot) == 0) {
        k = i;
        break;
      }
      if (per[i].win < per[old].win) old = i;
    }
    if (k < 0) {
      k = old;
      memset(&per[k], 0, sizeof(per[k]));
      usnprintf(per[k].bot, sizeof(per[k].bot), "%s", bot);
    }
    if (now - per[k].win >= 60 || now < per[k].win) {
      per[k].win = now;
      per[k].n = 0;
    }
    if (++per[k].n > TLS_REPORTS_PER_BOT) return;
  }
  if (++win_n > TLS_REPORTS_PER_MIN) return;
  if (from_peer) tls_rpt_remember(id);
  char reason[POOL_TLS_REASON_MAX + 1], names[POOL_TLS_NAMES_MAX + 1];
  pool_tls_detail_parse(detail, reason, sizeof(reason), names, sizeof(names));
  int last = strcmp(kind, "tlsok") == 0 ? TLS_LAST_OK
             : strcmp(kind, "tlsbad") == 0 ? TLS_LAST_BAD
             : strcmp(kind, "tlsnoca") == 0 ? TLS_LAST_NOCA
             : strcmp(kind, "tlserr") == 0 ? TLS_LAST_ERR : TLS_LAST_NONE;
  tlschk_t *e = tlschk_slot(s->uuid);
  bool needs = strcmp(kind, "tlsneeds") == 0;
  bool changed;
  if (tls_rpt_id_stale(e->rpt_id, now)) e->rpt_id[0] = '\0';
  if (!from_peer) {
    if (!tls_rpt_id_new(id, sizeof(id))) return;
    tls_rpt_id_after(id, sizeof(id), e->rpt_id);
  }
  /* a forward older (by id) than the one already applied does not change what is
   * shown as the last result, but it still goes on (the other hubs order it by the
   * same rule), and a failure counts in whatever order it comes: it must hold
   * back the automatic verify */
  if (!needs && e->rpt_id[0] && strcmp(id, e->rpt_id) < 0) {
    e->touched = now;
    strike_forward(state, from_fd, bot, s->uuid, kind, id, detail);
    if (last == TLS_LAST_NOCA) e->noca_at = now;
    if (last == TLS_LAST_BAD) {
      e->bad_seen = true;
      e->first_ok = 0;
      tls_bad_decide(state, s, reason);
    }
    return;
  }
  if (needs) {
    changed = e->needs_at == 0 || now - e->needs_at >= TLS_NEEDS_TTL;
    e->needs_at = now;
  } else {
    changed = e->last != last || strcmp(e->reason, reason) != 0 || strcmp(e->names, names) != 0;
    if (!changed && now - e->last_at < 30) { /* the same word again at once: nothing new */
      e->touched = now;
      if (from_peer) {
        usnprintf(e->rpt_id, sizeof(e->rpt_id), "%s", id);
        strike_forward(state, from_fd, bot, s->uuid, kind, id, detail);
      }
      return;
    }
    /* an id that is not sent on orders nothing on the other hubs, so not here */
    if (from_peer || changed) usnprintf(e->rpt_id, sizeof(e->rpt_id), "%s", id);
    e->last = last;
    usnprintf(e->reason, sizeof(e->reason), "%s", reason);
    usnprintf(e->names, sizeof(e->names), "%s", names);
    e->last_at = now;
    if (last == TLS_LAST_OK) {
      if (!e->first_ok) e->first_ok = now;
    } else if (last == TLS_LAST_BAD) {
      e->bad_seen = true;
      e->first_ok = 0;
    } else if (last == TLS_LAST_NOCA) {
      e->noca_at = now; /* a host without a CA list cannot verify: no automatic verify */
    } /* err counts as neither */
  }
  e->touched = now;
  /* tell the other hubs: they take the same view of it (a failure seen by a
   * bot of another hub must hold back our own verify).  A report of our own
   * bot goes out once per change, with a new id; a peer's goes on once, the
   * ring having kept its id. */
  if (from_peer || changed) {
    if (!from_peer) tls_rpt_remember(id);
    strike_forward(state, from_fd, bot, s->uuid, kind, id, detail);
  }
  if (needs) {
    if (changed)
      hub_log_warning("[POOL] %s:%d expects TLS but tls is off: bots cannot connect (reported by "
                      "%s); to fix: server set %s:%d tls=verify\n", s->host, s->port, who, s->host,
                      s->port);
    return;
  }
  if (last == TLS_LAST_BAD && changed)
    hub_log_info("[POOL] %s reports the certificate of %s:%d not verified (%s)\n", who, s->host,
                 s->port, reason[0] ? reason : "no reason given");
  if (last == TLS_LAST_BAD) tls_bad_decide(state, s, reason);
}

bool hub_pool_tls_bot_write(hub_state_t *state, const char *who, const char *data,
                            bool hub_only, char *out, size_t cap, time_t *out_ts) {
  const char *bar = strrchr(data, '|');
  char value[POOL_J_LINE_MAX];
  if (!bar || (size_t)(bar - data) >= sizeof(value)) return false;
  memcpy(value, data, (size_t)(bar - data));
  value[bar - data] = '\0';
  char *end = NULL;
  long long ts = strtoll(bar + 1, &end, 10);
  pool_tls_t in;
  if (!end || *end || ts < 0 || !pool_tls_parse(value, &in)) {
    hub_log_warning("[POOL] Ignored malformed J| record from %s\n", who);
    return false;
  }
  pool_srv_t s;
  if (hub_only) {
    if (ts != 0)
      hub_log_warning("[POOL] opt 'h' active: REJECTED bot-pushed J| record from %s (the pool is "
                      "managed on the hub console)\n", who);
    return false; /* the offer's S| line already said how to take the server */
  }
  /* a bot types a setting, never an automatic one, never a delete (S| del
   * takes the record with it) */
  if (in.by_auto || in.deleted || !hub_pool_srv_get(state, in.uuid, &s) || s.deleted) return false;
  pool_tls_t cur;
  time_t cur_ts = 0;
  bool have = tls_find_any(state, in.uuid, &cur, &cur_ts);
  if (have && !cur.deleted) return false; /* the record held stays: the hub console's */
  if (ts == 0) {
    if (have) return false; /* an offer is never over anything held, a tombstone above all */
    ts = (long long)time(NULL);
  }
  if (pool_tls_format(&in, out, cap) < 0) return false;
  if (!hub_storage_put_record(state, "J", out, (time_t)ts)) return false;
  *out_ts = (time_t)ts;
  hub_log_info("[POOL] %s set tls=%s on %s:%d\n", who, pool_tls_mode_name(in.mode), s.host, s.port);
  return true;
}
