/* hub_netid.c -- 2.5.5 network id and known-hub set.
 *
 * docs/plans/2026-11-28_network_id_plan.md.  A network id is 16 random bytes
 * (32 hex).  Provisional ('P') ids give way to a sealed ('S') one, then to
 * the lower hex; a sealed id never changes.  A hub seals once every
 * configured peer is linked and reports the same id and nothing moved for
 * NETID_SEAL_HOLD.  Two sealed ids that differ never link (hub <-> hub, hub
 * <-> bot).
 *
 * The known-hub set holds the hl| fingerprint of every hub key some hub of
 * this network runs or peers with: each hub announces itself and its
 * configured peers in CMD_PEER_NETID, every hub merges (newest stamp per fp)
 * and passes on what changed.  Entries nobody re-announced within
 * KNOWN_HUB_TTL drop out.  A bot whose hl| names a fingerprint outside the
 * set is held (hub_logic.c hub_bot_foreign_check) -- only once this hub's id
 * is sealed, so a bot is never held on a set the peers have not yet agreed. */
#include "hub.h"
#include "utf8_cut.h"

#include <ctype.h>
#include <errno.h>
#include <openssl/rand.h>

static bool   g_bot_dirty;      /* the id/flag changed: tell the bots      */
static bool   g_known_changed;  /* the set moved: re-check held bots       */
static time_t g_agree_since;    /* every configured peer agrees since      */

bool hub_netid_valid(const char *hex) {
  if (!hex || strlen(hex) != NETID_HEX_LEN) return false;
  for (const char *p = hex; *p; p++)
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
  return true;
}

static bool fp_valid(const char *fp) {
  if (!fp || strlen(fp) != HL_FP_LEN) return false;
  for (const char *p = fp; *p; p++)
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
  return true;
}

static bool uuid_ok(const char *u) {
  if (strlen(u) >= 64) return false;
  for (const char *p = u; *p; p++)
    if (!isalnum((unsigned char)*p) && *p != '-') return false;
  return true;
}

static void id_set(hub_state_t *state, const char *hex_in, bool sealed, const char *why) {
  /* hex_in may be state->net_id itself (a seal): copy before the write */
  char hex[NETID_HEX_LEN + 1];
  usnprintf(hex, sizeof(hex), "%s", hex_in);
  bool same = strcmp(state->net_id, hex) == 0;
  if (same && state->net_sealed == sealed) return;
  usnprintf(state->net_id, sizeof(state->net_id), "%s", hex);
  state->net_sealed = sealed;
  state->net_id_ts = time(NULL);
  state->net_changed_at = state->net_id_ts;
  state->net_dirty = true;
  state->config_dirty = true;
  g_bot_dirty = true;
  g_agree_since = 0;
  if (sealed && same)
    hub_log_info("[NET] network id %.8s sealed (%s)\n", hex, why);
  else
    hub_log_info("[NET] network id %.8s %s (%s)\n", hex,
                 sealed ? "sealed" : "provisional", why);
}

static bool mint_hex(char hex[NETID_HEX_LEN + 1]) {
  unsigned char rnd[NETID_HEX_LEN / 2];
  if (RAND_bytes(rnd, sizeof(rnd)) != 1) return false;
  for (size_t i = 0; i < sizeof(rnd); i++) usnprintf(hex + 2 * i, 3, "%02x", rnd[i]);
  OPENSSL_cleanse(rnd, sizeof(rnd));
  return true;
}

/* A hub with no net_id| (it lost its store) mints a provisional id when it
 * first needs one.  A hub waiting to join (net_join|) never mints. */
void hub_netid_ensure(hub_state_t *state) {
  if (state->net_id[0] || state->net_join[0]) return;
  char hex[NETID_HEX_LEN + 1];
  if (!mint_hex(hex)) {
    hub_log_error("[NET] no random bytes for a network id\n");
    return;
  }
  id_set(state, hex, false, "minted");
}

/* -setup "the first hub of a new network": a sealed id at once (no log:
 * the setup screen says it). */
bool hub_netid_setup_mint(hub_state_t *state) {
  char hex[NETID_HEX_LEN + 1];
  if (!mint_hex(hex)) return false;
  usnprintf(state->net_id, sizeof(state->net_id), "%s", hex);
  state->net_sealed = true;
  state->net_id_ts = time(NULL);
  state->net_join[0] = '\0';
  state->net_join_ts = 0;
  return true;
}

static void known_restamp(hub_state_t *state, time_t now);

/* console `network join` on an empty hub (no peers, no bots; the caller
 * checked and wiped the synced store): forget the id and the known set, wait
 * for `hex` on the first peer link as -setup's "not the first hub" does. */
void hub_netid_join_reset(hub_state_t *state, const char *hex) {
  time_t now = time(NULL);
  hub_log_warning("[NET] leaving network %.8s (%s) to join %.8s: synced config dropped, "
                  "taken from that network on the first link\n",
                  state->net_id[0] ? state->net_id : "none",
                  state->net_id[0] ? (state->net_sealed ? "sealed" : "provisional") : "-", hex);
  state->net_id[0] = '\0';
  state->net_sealed = false;
  state->net_id_ts = 0;
  usnprintf(state->net_join, sizeof(state->net_join), "%s", hex);
  state->net_join_ts = now;
  state->known_hub_count = 0;
  state->net_changed_at = now;
  state->config_dirty = true;
  g_agree_since = 0;
  g_known_changed = true;
  known_restamp(state, now);
}

/* ---- known-hub set ------------------------------------------------------ */

static int known_find(const hub_state_t *state, const char *fp) {
  for (int i = 0; i < state->known_hub_count; i++)
    if (strcmp(state->known_hubs[i].fp, fp) == 0) return i;
  return -1;
}

/* Newest stamp per fp; on a tie a removal wins (gone: `hub del` or a key
 * change dropped it).  true = the set changed. */
static bool known_merge(hub_state_t *state, const char *fp, const char *uuid, time_t ts,
                        bool gone) {
  if (!fp_valid(fp) || !uuid_ok(uuid) || ts <= 0 || hub_ts_ahead(ts)) return false;
  int i = known_find(state, fp);
  if (i >= 0) {
    known_hub_t *k = &state->known_hubs[i];
    /* NI-1: an exact tie of the same state reconciles the uuid: the greater wins */
    if (ts == k->ts && k->gone == gone && uuid[0] && strcmp(uuid, k->uuid) > 0) {
      usnprintf(k->uuid, sizeof(k->uuid), "%s", uuid);
      return true;
    }
    if (ts < k->ts || (ts == k->ts && (k->gone || !gone))) return false;
    k->ts = ts;
    k->gone = gone;
    if (uuid[0]) usnprintf(k->uuid, sizeof(k->uuid), "%s", uuid);
    return true;
  }
  if (state->known_hub_count >= MAX_KNOWN_HUBS) {
    /* Full: the victim and the admission test use one total order (stamp,
     * then fingerprint), so the kept set does not depend on arrival order. */
    int old = 0;
    for (int j = 1; j < state->known_hub_count; j++) {
      const known_hub_t *a = &state->known_hubs[j], *b = &state->known_hubs[old];
      if (a->ts < b->ts || (a->ts == b->ts && strcmp(a->fp, b->fp) < 0)) old = j;
    }
    const known_hub_t *v = &state->known_hubs[old];
    if (v->ts > ts || (v->ts == ts && strcmp(v->fp, fp) >= 0)) return false;
    i = old;
  } else {
    i = state->known_hub_count++;
  }
  known_hub_t *k = &state->known_hubs[i];
  usnprintf(k->fp, sizeof(k->fp), "%s", fp);
  usnprintf(k->uuid, sizeof(k->uuid), "%s", uuid);
  k->ts = ts;
  k->gone = gone;
  return true;
}

/* A stamp for fp that beats the entry stored for it (now, or one past it:
 * a removal stamped by a clock ahead of ours). */
static time_t known_next_ts(const hub_state_t *state, const char *fp, time_t now) {
  int i = known_find(state, fp);
  return i >= 0 && state->known_hubs[i].ts >= now ? hub_ts_add(state->known_hubs[i].ts, 1) : now;
}

/* This hub and its configured peers, stamped now. */
static void known_restamp(hub_state_t *state, time_t now) {
  bool changed = false;
  char fp[HL_FP_LEN + 1];
  hub_crypto_hl_fp(state->hub_ed25519_pub, fp);
  changed |= known_merge(state, fp, state->hub_uuid, known_next_ts(state, fp, now), false);
  for (int i = 0; i < state->peer_count; i++) {
    const hub_peer_config_t *p = &state->peers[i];
    if (!p->has_pubkey || p->net_bad) continue;
    hub_crypto_hl_fp(p->ed_pub, fp);
    changed |= known_merge(state, fp, uuid_ok(p->uuid) ? p->uuid : "",
                           known_next_ts(state, fp, now), false);
  }
  state->known_restamp_at = now;
  if (changed) {
    state->net_dirty = true;
    state->config_dirty = true;
    g_known_changed = true;
  }
}

static bool known_has(const hub_state_t *state, const char *fp, time_t now) {
  char own[HL_FP_LEN + 1];
  hub_crypto_hl_fp(state->hub_ed25519_pub, own);
  if (strcmp(own, fp) == 0) return true;
  for (int i = 0; i < state->peer_count; i++) {
    const hub_peer_config_t *p = &state->peers[i];
    if (!p->has_pubkey || p->net_bad) continue;
    hub_crypto_hl_fp(p->ed_pub, own);
    if (strcmp(own, fp) == 0) return true;
  }
  int i = known_find(state, fp);
  /* a removed key (gone) still counts until KNOWN_HUB_TTL: bots keep a
   * deleted hub in their hl| until an admin changes it, and holding every
   * one of them would cost far more than it guards */
  return i >= 0 && now - state->known_hubs[i].ts < KNOWN_HUB_TTL;
}

/* This hub runs fp, or has it configured for a peer. */
static bool known_ours(const hub_state_t *state, const char *fp) {
  char own[HL_FP_LEN + 1];
  hub_crypto_hl_fp(state->hub_ed25519_pub, own);
  if (strcmp(own, fp) == 0) return true;
  for (int i = 0; i < state->peer_count; i++) {
    const hub_peer_config_t *p = &state->peers[i];
    if (!p->has_pubkey) continue;
    hub_crypto_hl_fp(p->ed_pub, own);
    if (strcmp(own, fp) == 0) return true;
  }
  return false;
}

void hub_netid_key_gone(hub_state_t *state, const unsigned char *ed_pub, const char *uuid) {
  char fp[HL_FP_LEN + 1];
  hub_crypto_hl_fp(ed_pub, fp);
  /* still ours (the same key on another peer entry): nothing to drop */
  if (known_ours(state, fp) || known_find(state, fp) < 0) return;
  time_t now = time(NULL);
  if (known_merge(state, fp, uuid && uuid_ok(uuid) ? uuid : "", known_next_ts(state, fp, now),
                  true)) {
    state->net_dirty = true; /* pass it on */
    state->config_dirty = true;
    g_known_changed = true;
  }
}

/* hl| "<addr>/<fp>,..." -- true when a fingerprint in it is not known; every
 * such "<addr>/<fp>" goes to bad, ','-joined.  Never while the id is provisional. */
bool hub_netid_hl_unknown(const hub_state_t *state, const char *hl, char *bad,
                          size_t bad_cap) {
  if (bad && bad_cap) bad[0] = '\0';
  if (!state->net_sealed || !hl || !hub_hublist_valid(hl)) return false;
  time_t now = time(NULL);
  bool found = false;
  for (const char *p = hl; *p;) {
    const char *end = strchr(p, ',');
    if (!end) end = p + strlen(p);
    const char *slash = memchr(p, '/', (size_t)(end - p));
    if (slash && end - slash - 1 == HL_FP_LEN) {
      char fp[HL_FP_LEN + 1];
      memcpy(fp, slash + 1, HL_FP_LEN);
      fp[HL_FP_LEN] = '\0';
      if (!known_has(state, fp, now)) {
        /* every unknown "<addr>/<fp>", ','-joined (as many as fit) */
        if (bad && bad_cap) {
          size_t o = strlen(bad);
          int w = usnprintf(bad + o, bad_cap - o, "%s%.*s", o ? "," : "", (int)(end - p), p);
          if (w < 0 || (size_t)w >= bad_cap - o) bad[o] = '\0';
        }
        found = true;
      }
    }
    p = *end ? end + 1 : end;
  }
  return found;
}

/* ---- config file -------------------------------------------------------- */

bool hub_netid_load_line(hub_state_t *state, const char *key, const char *value) {
  if (strcmp(key, "net_id") == 0) {
    char hex[NETID_HEX_LEN + 2] = "", flag[4] = "";
    long long ts = 0;
    if (usscanf(value, "%33[^|]|%3[^|]|%lld", hex, flag, &ts) == 3 &&
        hub_netid_valid(hex) && (flag[0] == 'P' || flag[0] == 'S') && !flag[1]) {
      usnprintf(state->net_id, sizeof(state->net_id), "%.*s", NETID_HEX_LEN, hex);
      state->net_sealed = flag[0] == 'S';
      state->net_id_ts = (time_t)(ts > 0 ? ts : 0);
    }
    return true;
  }
  if (strcmp(key, "net_join") == 0) {
    char hex[NETID_HEX_LEN + 2] = "";
    long long ts = 0;
    if (usscanf(value, "%33[^|]|%lld", hex, &ts) == 2 && hub_netid_valid(hex)) {
      usnprintf(state->net_join, sizeof(state->net_join), "%.*s", NETID_HEX_LEN, hex);
      state->net_join_ts = (time_t)(ts > 0 ? ts : 0);
    }
    return true;
  }
  if (strcmp(key, "hubkey") == 0) {
    /* <fp>|<uuid>|<ts>; the uuid may be empty */
    char fp[HL_FP_LEN + 2] = "", uuid[64] = "";
    const char *b1 = strchr(value, '|');
    const char *b2 = b1 ? strchr(b1 + 1, '|') : NULL;
    if (b1 && b2 && b1 - value <= HL_FP_LEN && b2 - b1 - 1 < (long)sizeof(uuid)) {
      memcpy(fp, value, (size_t)(b1 - value));
      fp[b1 - value] = '\0';
      memcpy(uuid, b1 + 1, (size_t)(b2 - b1 - 1));
      uuid[b2 - b1 - 1] = '\0';
      char *endp = NULL;
      errno = 0;
      long long ts = strtoll(b2 + 1, &endp, 10);
      /* "|d" after the stamp: a removed key */
      bool gone = endp && strcmp(endp, "|d") == 0;
      if (endp && errno != ERANGE && (!*endp || gone)) known_merge(state, fp, uuid, (time_t)ts, gone);
    }
    return true;
  }
  return false;
}

/* The net_id| and hubkey| lines; bytes written, -1 when they do not fit. */
int hub_netid_format(const hub_state_t *state, char *out, size_t cap) {
  size_t o = 0;
  out[0] = '\0';
  if (state->net_id[0]) {
    int w = usnprintf(out, cap, "net_id|%s|%c|%lld\n", state->net_id,
                     state->net_sealed ? 'S' : 'P', (long long)state->net_id_ts);
    if (w < 0 || (size_t)w >= cap) return -1;
    o = (size_t)w;
  } else if (state->net_join[0]) {
    int w = usnprintf(out, cap, "net_join|%s|%lld\n", state->net_join,
                     (long long)state->net_join_ts);
    if (w < 0 || (size_t)w >= cap) return -1;
    o = (size_t)w;
  }
  for (int i = 0; i < state->known_hub_count; i++) {
    const known_hub_t *k = &state->known_hubs[i];
    int w = usnprintf(out + o, cap - o, "hubkey|%s|%s|%lld%s\n", k->fp, k->uuid,
                     (long long)k->ts, k->gone ? "|d" : "");
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
  }
  return (int)o;
}

void hub_netid_start(hub_state_t *state) {
  if (!state->net_id[0] && state->bot_count > 0) hub_netid_ensure(state);
  state->net_changed_at = time(NULL);
  known_restamp(state, state->net_changed_at);
  g_known_changed = true;
}

void hub_netid_peers_changed(hub_state_t *state) {
  state->net_changed_at = time(NULL);
  g_agree_since = 0;
  known_restamp(state, state->net_changed_at);
}

/* ---- frames ------------------------------------------------------------- */

static hub_peer_config_t *peer_of(hub_state_t *state, const hub_client_t *c) {
  for (int i = 0; i < state->peer_count; i++)
    if (state->peers[i].connected && state->peers[i].fd == c->fd) return &state->peers[i];
  return NULL;
}

/* A peer link just authenticated: what it said on its last link no longer
 * counts, and ours is the first frame it gets. */
void hub_netid_link_up(hub_state_t *state, hub_client_t *c) {
  hub_peer_config_t *p = peer_of(state, c);
  if (p) {
    p->net_id[0] = '\0';
    p->net_flag = 0;
  }
  state->net_changed_at = time(NULL);
  hub_netid_send_peer(state, c);
}

void hub_netid_send_peer(hub_state_t *state, hub_client_t *c) {
  char buf[64 + MAX_KNOWN_HUBS * (HL_FP_LEN + 64 + 24)];
  int o = usnprintf(buf, sizeof(buf), "%s|%c|", state->net_id,
                   state->net_id[0] ? (state->net_sealed ? 'S' : 'P') : '-');
  time_t now = time(NULL);
  for (int i = 0; i < state->known_hub_count && o > 0 && (size_t)o < sizeof(buf); i++) {
    const known_hub_t *k = &state->known_hubs[i];
    if (now - k->ts >= KNOWN_HUB_TTL) continue;
    int w = usnprintf(buf + o, sizeof(buf) - (size_t)o, "%s%s/%s/%lld%s",
                     buf[o - 1] == '|' ? "" : ",", k->fp, k->uuid, (long long)k->ts,
                     k->gone ? "/d" : "");
    if (w < 0 || (size_t)w >= sizeof(buf) - (size_t)o) break;
    o += w;
  }
  hub_client_send(state, c, CMD_PEER_NETID, buf);
}

void hub_netid_send_bot(hub_state_t *state, hub_client_t *c) {
  hub_netid_ensure(state);
  if (!state->net_id[0]) return;
  char buf[NETID_HEX_LEN + 4];
  usnprintf(buf, sizeof(buf), "%s|%c", state->net_id, state->net_sealed ? 'S' : 'P');
  hub_client_send(state, c, CMD_NET_ID, buf);
}

/* 2.5.7: this hub, holding a network of its own, takes a sealed id from a peer
 * (the network of a new first hub, whose option h sits at HUB_OPT_DEFAULT_TS).  If
 * its own admins never chose an option (stamp 0) record "no flags" one stamp
 * above the default and tell the peers: the peer's default then loses on both
 * sides instead of switching h on over a network that never had it.  Safe to
 * broadcast here: our own CMD_PEER_NETID went out first on every authenticated
 * link (hub_netid_link_up, before any sync, on the dialling and the accepting
 * side), and a peer whose version is not known yet gets the line with its full
 * sync (which carries opt|) instead. */
static void opt_default_refuse(hub_state_t *state, const char *from) {
  if (state->opt_flags_ts != 0) return; /* an option was chosen: untouched */
  state->opt_flags[0] = '\0';
  state->opt_flags_ts = HUB_OPT_DEFAULT_TS + 1;
  state->config_dirty = true;
  char pkt[32];
  usnprintf(pkt, sizeof(pkt), "opt||%lld\n", (long long)state->opt_flags_ts);
  hub_broadcast_sync_to_peers(state, pkt, -1);
  hub_log_warning("[OPT] this hub holds a network of its own and takes network id from %s; "
                  "option h (a new network's default) stays off here: recorded as an explicit "
                  "clear; turn it on with option set h\n", from);
}

/* CMD_PEER_NETID from a peer.  false = the ids cannot meet: the caller drops
 * the link (and takes nothing else from it). */
bool hub_netid_peer_rx(hub_state_t *state, hub_client_t *c, const char *payload) {
  hub_peer_config_t *p = peer_of(state, c);
  char work[64 + MAX_KNOWN_HUBS * (HL_FP_LEN + 64 + 24)];
  if (!payload || strlen(payload) >= sizeof(work)) {
    hub_log_warning("[NET] oversized network id frame from %s: ignored\n", c->ip);
    return true;
  }
  usnprintf(work, sizeof(work), "%s", payload);
  char *list = NULL;
  char *bar1 = strchr(work, '|');
  char *bar2 = bar1 ? strchr(bar1 + 1, '|') : NULL;
  if (!bar1 || !bar2 || bar2 != bar1 + 2) {
    hub_log_warning("[NET] malformed network id frame from %s: ignored\n", c->ip);
    return true;
  }
  *bar1 = '\0';
  char tf = bar1[1];
  list = bar2 + 1;
  const char *tid = work;
  if (tid[0] && (!hub_netid_valid(tid) || (tf != 'P' && tf != 'S'))) {
    hub_log_warning("[NET] malformed network id from %s: ignored\n", c->ip);
    return true;
  }
  char who[160];
  if (p && p->uuid[0]) usnprintf(who, sizeof(who), "%s", hub_who(state, 'h', p->uuid));
  else usnprintf(who, sizeof(who), "hub %s", c->ip);

  /* 2.5.7: whether this hub waits to join a network (read before net_join is cleared) */
  const bool was_joining = state->net_join[0] && !state->net_id[0];

  /* Waiting to join (-setup "not the first hub"): only the network named
   * at setup is taken; any other id is refused, and a peer with none yet
   * gives nothing to take. */
  if (state->net_join[0] && !state->net_id[0]) {
    if (!tid[0]) return true;
    if (strcmp(tid, state->net_join) != 0) {
      if (p && !p->net_bad) {
        hub_log_error("[NET] %s is in network %.8s, but this hub was set up to join "
                      "%.8s: link refused; check the network id (hub show on that hub) "
                      "and re-run -setup\n",
                      who, tid, state->net_join);
        p->net_bad = true;
      }
      return false;
    }
    hub_log_info("[NET] joined network %.8s through %s (set up to join it)\n", tid, who);
    state->net_join[0] = '\0';
    state->net_join_ts = 0;
  }

  bool gives_up_opt = false;
  if (tid[0]) {
    bool ours = state->net_id[0] != '\0';
    bool differ = ours && strcmp(tid, state->net_id) != 0;
    if (differ && state->net_sealed && tf == 'S') {
      if (p && !p->net_bad) {
        hub_log_error("[NET] %s is in network %.8s, this hub in %.8s (both sealed): "
                      "link refused; a hub joins one network only\n",
                      who, tid, state->net_id);
        p->net_bad = true;
        g_known_changed = true; /* its key no longer counts as ours */
      }
      return false;
    }
    if (p) {
      if (p->net_bad)
        hub_log_info("[NET] %s now agrees on network %.8s\n", who, tid);
      p->net_bad = false;
      usnprintf(p->net_id, sizeof(p->net_id), "%.*s", NETID_HEX_LEN, tid);
      p->net_flag = tf;
    }
    /* 2.5.7 option h: a hub that gives up a network of its own for a sealed id
     * (a hub with no id yet that was not waiting to join one, or one holding a
     * provisional id of its own) and holds users or bots, with no option ever
     * chosen, must not take a new network's default opt|h|1 over its admins'
     * silence: it records the explicit clear first (opt_default_refuse). */
    gives_up_opt = tf == 'S' && (ours ? (differ && !state->net_sealed) : !was_joining) &&
                          (state->user_record_count > 0 || state->bot_count > 0);
    if (!ours)
      id_set(state, tid, tf == 'S', "taken from a peer");
    else if (!differ && tf == 'S' && !state->net_sealed)
      id_set(state, tid, true, "a peer sealed it");
    else if (differ && !state->net_sealed &&
             (tf == 'S' || strcmp(tid, state->net_id) < 0))
      id_set(state, tid, tf == 'S', tf == 'S' ? "a peer's sealed id" : "a peer's lower id");
  }

  if (tid[0] && gives_up_opt) opt_default_refuse(state, who);

  bool changed = false, revive = false;
  for (char *sp = NULL, *e = strtok_r(list, ",", &sp); e; e = strtok_r(NULL, ",", &sp)) {
    char *s1 = strchr(e, '/');
    char *s2 = s1 ? strchr(s1 + 1, '/') : NULL;
    if (!s1 || !s2) continue;
    *s1 = '\0';
    *s2 = '\0';
    char *endp = NULL;
    long long ts = strtoll(s2 + 1, &endp, 10);
    /* "<fp>/<uuid>/<ts>[/d]": /d = removed (hub del, a key change) */
    bool gone = endp && strcmp(endp, "/d") == 0;
    if (!endp || (*endp && !gone)) continue;
    if (known_merge(state, e, s1 + 1, (time_t)ts, gone)) {
      changed = true;
      /* removed elsewhere, still in use here: announce it again */
      if (gone && known_ours(state, e)) revive = true;
    }
  }
  if (revive) known_restamp(state, time(NULL));
  if (changed) {
    state->net_dirty = true; /* pass it on */
    state->config_dirty = true;
    g_known_changed = true;
  }
  return true;
}

/* A bot's full push: "ni|<hex>|<P|S>" names the id it holds.  false = it is
 * sealed into another network (the caller refuses it). */
bool hub_netid_bot_ok(hub_state_t *state, hub_client_t *c, const char *payload) {
  for (const char *l = payload; l && *l; l = strchr(l, '\n'), l = l ? l + 1 : NULL) {
    if (!(l[0] == 'n' && l[1] == 'i' && l[2] == '|')) continue;
    char hex[NETID_HEX_LEN + 2] = "", flag = 0;
    const char *v = l + 3;
    size_t n = strcspn(v, "|\n");
    if (n == NETID_HEX_LEN) {
      memcpy(hex, v, n);
      hex[n] = '\0';
      if (v[n] == '|') flag = v[n + 1];
    }
    if (!hub_netid_valid(hex) || flag != 'S') return true; /* none / provisional */
    hub_netid_ensure(state);
    if (state->net_id[0] && strcmp(hex, state->net_id) != 0) {
      hub_log_error("[NET] %s is sealed into network %.8s, this hub is in %.8s: "
                    "nothing taken from it, none sent\n",
                    hub_who_client(state, c), hex, state->net_id);
      return false;
    }
    return true;
  }
  return true;
}

/* ---- tick --------------------------------------------------------------- */

static int seal_hold(void) {
#ifdef IRC_TEST_HOOKS
  /* the testnet cannot wait five minutes per seal */
  const char *hook = getenv("IRCHUB_TEST_SEAL_HOLD");
  if (hook && hook[0] >= '0' && hook[0] <= '9' && atoi(hook) <= NETID_SEAL_HOLD)
    return atoi(hook);
#endif
  return NETID_SEAL_HOLD;
}

void hub_netid_tick(hub_state_t *state, time_t now) {
  if (now - state->known_restamp_at >= KNOWN_HUB_RESTAMP) known_restamp(state, now);

  /* drop what nobody re-announced */
  for (int i = 0; i < state->known_hub_count;) {
    if (now - state->known_hubs[i].ts >= KNOWN_HUB_TTL) {
      state->known_hubs[i] = state->known_hubs[--state->known_hub_count];
      state->config_dirty = true;
      g_known_changed = true;
    } else {
      i++;
    }
  }

  /* Seal: every configured peer linked and on our id, held still. */
  if (state->net_id[0] && !state->net_sealed) {
    bool agree = true;
    for (int i = 0; i < state->peer_count && agree; i++) {
      const hub_peer_config_t *p = &state->peers[i];
      agree = p->connected && strcmp(p->net_id, state->net_id) == 0;
    }
    if (!agree) {
      g_agree_since = 0;
    } else {
      if (!g_agree_since) g_agree_since = now;
      if (now - g_agree_since >= seal_hold() && now - state->net_changed_at >= seal_hold())
        id_set(state, state->net_id, true,
               state->peer_count ? "every peer agreed" : "no peers");
    }
  }

  if (state->net_dirty) {
    state->net_dirty = false;
    for (int i = 0; i < state->client_count; i++) {
      hub_client_t *c = state->clients[i];
      if (c->type == CLIENT_HUB && c->authenticated) hub_netid_send_peer(state, c);
    }
  }
  if (g_bot_dirty) {
    g_bot_dirty = false;
    g_known_changed = true; /* sealing turns the hl| check on */
    for (int i = 0; i < state->client_count; i++) {
      hub_client_t *c = state->clients[i];
      if (c->type == CLIENT_BOT && c->authenticated && !c->retiring)
        hub_netid_send_bot(state, c);
    }
  }
  if (g_known_changed) {
    g_known_changed = false;
    hub_bot_foreign_recheck(state);
  }
}
