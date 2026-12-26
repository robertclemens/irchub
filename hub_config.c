#include <stdarg.h>
#include "hub_uhist.h"
#include "utf8_cut.h"
#include "field_codec.h"
#include <ctype.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

void hub_set_config_pass(hub_state_t *s, const char *pass) {
  /* Store plaintext and lock the page into RAM so it cannot be swapped.
   * See the threat-model comment on hub_state_t.config_pass in hub.h. */
  size_t n = pass ? strlen(pass) : 0;
  if (n >= sizeof(s->config_pass)) n = sizeof(s->config_pass) - 1;
  memcpy(s->config_pass, pass ? pass : "", n);
  memset(s->config_pass + n, 0, sizeof(s->config_pass) - n);
  if (mlock(s->config_pass, sizeof(s->config_pass)) != 0) {
    static bool warned = false; /* HC2-6: once, so a swappable password is known */
    if (!warned) {
      warned = true;
      hub_log_warning("[HUB] mlock of the config password failed: %s\n", strerror(errno));
    }
  }
  hub_config_key_forget(s); /* derived from the old password */
}

void hub_config_key_forget(hub_state_t *s) {
  secure_wipe(s->cfg_key, sizeof(s->cfg_key));
  secure_wipe(s->cfg_key_salt, sizeof(s->cfg_key_salt));
  s->cfg_key_set = false;
}

static void cfg_key_keep(hub_state_t *s, const unsigned char *salt, const unsigned char *key) {
  if (!s->cfg_key_set) mlock(s->cfg_key, sizeof(s->cfg_key));
  memcpy(s->cfg_key_salt, salt, sizeof(s->cfg_key_salt));
  memcpy(s->cfg_key, key, sizeof(s->cfg_key));
  s->cfg_key_set = true;
}

/* ---- a|/o| user record codec (docs/passwordless.md §3.1) ----
 *   uuid|name|pubkey|add/del|last_seen|ts|<reserved, empty>
 * pubkey may be empty (a user not given a key yet). */
static int split_fields(const char *s, const char **f, size_t *fl, int max) {
  int n = 0;
  while (n < max) {
    const char *bar = strchr(s, '|');
    f[n] = s;
    fl[n] = bar ? (size_t)(bar - s) : strlen(s);
    n++;
    if (!bar) break;
    s = bar + 1;
  }
  return n;
}

/* A multi-step path as one comma-separated field ("2.5.0,2.5.1"). */
/* `path` is a char[n][64] passed flat, so a const plan needs no cast */
static void plan_path_join(const char *path, int n, char *out, size_t cap) {
  size_t o = 0;
  out[0] = '\0';
  for (int i = 0; i < n; i++) {
    int w = usnprintf(out + o, cap - o, "%s%s", i ? "," : "", path + (size_t)i * 64);
    if (w < 0 || (size_t)w >= cap - o) break;
    o += (size_t)w;
  }
}

static bool plan_path_split(const char *s, size_t len, char path[][64],
                            int *n) {
  *n = 0;
  size_t i = 0;
  while (i < len) {
    size_t j = i;
    while (j < len && s[j] != ',') j++;
    if (j == i || j - i >= 64 || *n >= MAX_UPGRADE_STEPS) return false;
    memcpy(path[*n], s + i, j - i);
    path[*n][j - i] = '\0';
    if (!hub_upgrade_plan_field_ok(path[*n])) return false;
    (*n)++;
    i = j + 1;
  }
  return true;
}

static bool is_uuid_field(const char *s, size_t len) {
  if (len != 36) return false;
  for (size_t i = 0; i < 36; i++) {
    char c = s[i];
    bool dash = (i == 8 || i == 13 || i == 18 || i == 23);
    if (dash ? c != '-'
             : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F')))
      return false;
  }
  return true;
}

static bool field_pubkey(const char *f, size_t fl, char out[COMBINED_KEY_B64 + 1]) {
  unsigned char raw[64];
  out[0] = '\0';
  if (fl != COMBINED_KEY_B64) return false;
  memcpy(out, f, COMBINED_KEY_B64);
  out[COMBINED_KEY_B64] = '\0';
  if (hub_crypto_pubkey_b64_decode(out, raw)) return true;
  out[0] = '\0';
  return false;
}

bool hub_parse_opt_value(const char *v, char flags[MAX_OPT_FLAGS + 1],
                         time_t *ts) {
  flags[0] = '\0';
  *ts = 0;
  if (!v) return false;
  const char *bar = strchr(v, '|');
  if (!bar) return false;
  int w = 0;
  for (const char *c = v; c < bar && w < MAX_OPT_FLAGS; c++)
    if ((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
        (*c >= '0' && *c <= '9'))
      flags[w++] = *c;
  flags[w] = '\0';
  char *end = NULL;
  errno = 0;
  long long t = strtoll(bar + 1, &end, 10);
  if (errno || end == bar + 1 || (*end && *end != '|' && *end != '\r') ||
      t <= 0)
    return false;
  *ts = (time_t)t;
  return true;
}

bool hub_parse_user_record(const char *data, char type, hub_user_record_t *out) {
  const char *f[8];
  size_t fl[8];
  memset(out, 0, sizeof(*out));
  int nf = split_fields(data, f, fl, 8);
  if (nf < 6 || !is_uuid_field(f[0], fl[0])) return false;
  if (fl[1] == 0 || fl[1] >= sizeof(out->name)) return false;
  for (size_t i = 0; i < fl[1]; i++)   /* HC2-3: no control bytes in a user name */
    if ((unsigned char)f[1][i] < 0x20 || (unsigned char)f[1][i] == 0x7f) return false;
  memcpy(out->uuid, f[0], 36);
  memcpy(out->name, f[1], fl[1]);
  if (fl[2] > 0) {
    if (!field_pubkey(f[2], fl[2], out->pubkey_b64)) return false;
    out->has_pubkey = true;
  }
  out->type = type;
  /* only an exact add or del: any other word is not a deletion */
  if (fl[3] == 3 && strncmp(f[3], "del", 3) == 0) out->is_active = false;
  else if (fl[3] == 3 && strncmp(f[3], "add", 3) == 0) out->is_active = true;
  else return false;
  out->last_seen = (time_t)strtoll(f[4], NULL, 10);
  out->timestamp = (time_t)strtoll(f[5], NULL, 10);
  return true;
}

int hub_format_user_record(const hub_user_record_t *u, char *buf, size_t len) {
  const char *pk = u->has_pubkey ? u->pubkey_b64 : "";
  return usnprintf(buf, len, "%c|%s|%s|%s|%s|%ld|%ld|\n", u->type, u->uuid,
                  u->name, pk, u->is_active ? "add" : "del",
                  (long)u->last_seen, (long)u->timestamp);
}

// FIXED: Replaced EVP_BytesToKey with PKCS5_PBKDF2_HMAC
/* Set by -selftest: a staged build loads and validates the live config but
 * must never rewrite (migrate) it under the build that is still running. */
bool g_hub_config_readonly = false;
bool g_hub_config_loading = false;

/* One plan as a line, for uplan|, uplanr| and CMD_UPGRADE_PLAN alike:
 *   bot_target|hub_target|variant|kind|step|run_id|started|progressed|bot_from|
 *   hub_from|bot_path|hub_path|sel|reruns|self_target|hold_rerun|hold_uuid|
 *   hold_ver|last_run|driver|rev|single|active|left|hold|summary|driver_name
 * Every field but the last passes hub_upgrade_plan_field_ok, here and on the way
 * in, so the line can never split or inject another; hold is free text from
 * upgrade_clean; summary likewise.  driver_name is written empty when it would
 * not pass, so a name can never keep a plan off the wire.  A 13-field line is a
 * 2.5.1 roll-up plan. */
int hub_plan_format(const upgrade_plan_t *pl, char *out, size_t cap) {
  const char *const fields[] = {pl->bot_target, pl->hub_target, pl->variant, pl->kind,
                                pl->run_id, pl->bot_from, pl->hub_from, pl->sel,
                                pl->self_target, pl->hold_uuid, pl->hold_ver, pl->last_run,
                                pl->driver, pl->left};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
    if (!hub_upgrade_plan_field_ok(fields[i])) return -1;
  if (strpbrk(pl->hold, "|\r\n") || strpbrk(pl->summary, "|\r\n")) return -1;
  const char *dn = hub_upgrade_plan_field_ok(pl->driver_name) ? pl->driver_name : "";
  char bp[MAX_UPGRADE_STEPS * 65], hp[MAX_UPGRADE_STEPS * 65];
  plan_path_join(&pl->bot_path[0][0], pl->bot_steps, bp, sizeof(bp));
  plan_path_join(&pl->hub_path[0][0], pl->hub_steps, hp, sizeof(hp));
  int w = usnprintf(out, cap,
                   "%s|%s|%s|%s|%d|%s|%lld|%lld|%s|%s|%s|%s|%s|%d|%s|%d|%s|%s|%s|%s|%lld|%d|%d|%s|%s|%s|%s",
                   pl->bot_target, pl->hub_target, pl->variant, pl->kind, pl->step, pl->run_id,
                   (long long)pl->started, (long long)pl->progressed, pl->bot_from, pl->hub_from,
                   bp, hp, pl->sel, pl->reruns, pl->self_target, pl->hold_rerun ? 1 : 0,
                   pl->hold_uuid, pl->hold_ver, pl->last_run, pl->driver, pl->rev,
                   pl->single ? 1 : 0, pl->active ? 1 : 0, pl->left, pl->hold, pl->summary, dn);
  return w > 0 && (size_t)w < cap ? w : -1;
}

/* False, with *pl undefined, unless the whole line is sound. */
bool hub_plan_parse(const char *body, upgrade_plan_t *pl) {
  /* 13 fields: a 2.5.1 roll-up plan; 25: before the stop reason; 26: before the
   * driver's name; 27: now. */
  const char *f[27];
  size_t fl[27];
  int n = split_fields(body, f, fl, 27);
  memset(pl, 0, sizeof(*pl));
  if ((n != 13 && n != 25 && n != 26 && n != 27) || fl[0] == 0) return false;
  struct { int at; char *dst; size_t cap; } out[] = {
      {0, pl->bot_target, sizeof(pl->bot_target)}, {1, pl->hub_target, sizeof(pl->hub_target)},
      {2, pl->variant, sizeof(pl->variant)},       {3, pl->kind, sizeof(pl->kind)},
      {5, pl->run_id, sizeof(pl->run_id)},         {8, pl->bot_from, sizeof(pl->bot_from)},
      {9, pl->hub_from, sizeof(pl->hub_from)},     {12, pl->sel, sizeof(pl->sel)},
      {14, pl->self_target, sizeof(pl->self_target)}, {16, pl->hold_uuid, sizeof(pl->hold_uuid)},
      {17, pl->hold_ver, sizeof(pl->hold_ver)},    {18, pl->last_run, sizeof(pl->last_run)},
      {19, pl->driver, sizeof(pl->driver)},        {23, pl->left, sizeof(pl->left)},
      {24, pl->hold, sizeof(pl->hold)},           {25, pl->summary, sizeof(pl->summary)},
      {26, pl->driver_name, sizeof(pl->driver_name)}};
  for (size_t i = 0; i < sizeof(out) / sizeof(out[0]); i++) {
    if (out[i].at >= n) continue;
    if (fl[out[i].at] >= out[i].cap) return false;
    memcpy(out[i].dst, f[out[i].at], fl[out[i].at]);
    out[i].dst[fl[out[i].at]] = '\0';
    if ((out[i].at < 24 || out[i].at == 26) && !hub_upgrade_plan_field_ok(out[i].dst))
      return false;
  }
  if (strpbrk(pl->hold, "\r\n") || strpbrk(pl->summary, "\r\n")) return false;
  if (!plan_path_split(f[10], fl[10], pl->bot_path, &pl->bot_steps) ||
      !plan_path_split(f[11], fl[11], pl->hub_path, &pl->hub_steps))
    return false;
  long long step = strtoll(f[4], NULL, 10);
  pl->started = (time_t)strtoll(f[6], NULL, 10);
  pl->progressed = (time_t)strtoll(f[7], NULL, 10);
  pl->active = true;
  if (n >= 25) {
    pl->reruns = atoi(f[13]);
    pl->hold_rerun = f[15][0] == '1';
    pl->rev = strtoll(f[20], NULL, 10);
    pl->single = f[21][0] == '1';
    pl->active = f[22][0] == '1';
  }
  int steps = pl->bot_steps > pl->hub_steps ? pl->bot_steps : pl->hub_steps;
  if (pl->single) return step == 0;
  if (step < 0 || step >= steps) return false;
  pl->step = (int)step;
  return true;
}

/* How many writes have reached the disk.  A write that fails keeps the old file and
 * says nothing else, so an upgrade counts these to know its flush landed. */
static unsigned long g_config_saves = 0;
unsigned long hub_config_saves(void) { return g_config_saves; }

/* A save that fails keeps config_dirty set, whoever called: the change lives only in
 * memory until a write lands.  One log line when saving starts failing and one when it
 * works again; the maintenance tick retries after its debounce, not every turn. */
static bool g_config_failing = false;

static bool config_write_once(hub_state_t *state) {
  if (g_hub_config_readonly) return true;   /* nothing to write: not a failure */
  int estimated_size = (int)(HUB_CONFIG_FIXED_MAX +
                             (size_t)state->bot_count * HUB_CONFIG_PER_BOT_MAX);
  char *buffer = malloc((size_t)estimated_size);
  if (!buffer)
    return false;

  int offset = 0, written = 0;
  bool overflow = false;

#define SAFE_WRITE(...)                                                        \
  do {                                                                         \
    if (!overflow) {                                                           \
      written =                                                                \
          usnprintf(buffer + offset, (size_t)(estimated_size - offset),         \
                   __VA_ARGS__);                                               \
      if (written < 0 || written >= (estimated_size - offset)) {               \
        overflow = true;                                                       \
      } else {                                                                 \
        offset += written;                                                     \
      }                                                                        \
    }                                                                          \
  } while (0)

  /* first, always: config_version_check reads line one */
  SAFE_WRITE("cv|%s|%s|%s\n", CFG_PRODUCT, HUB_VERSION, CFG_MIN_READER);
  SAFE_WRITE("port|%d\n", state->port);
  SAFE_WRITE("bind_ip|%s\n", state->bind_ip[0] ? state->bind_ip : "127.0.0.1");
  if (state->bind_ip6[0]) SAFE_WRITE("bind_ip6|%s\n", state->bind_ip6);
  if (state->public_ip[0])
    SAFE_WRITE("public|%s|%lld\n", state->public_ip, (long long)state->public_ip_at);
  SAFE_WRITE("uuid|%s\n", state->hub_uuid[0] ? state->hub_uuid : "");
  SAFE_WRITE("hub_name|%s\n", state->hub_friendly_name[0] ? state->hub_friendly_name : "");
  /* Persist Lamport seq so it survives restart and stays monotonic. */
  SAFE_WRITE("lamport_seq|%llu\n", (unsigned long long)state->next_lamport_seq);

  /* Log settings set over CMD_ADMIN_SET_LOG_LEVEL / _SIZE: written only when
   * they differ from the defaults, so an untouched hub's file is unchanged. */
  if (state->log_level != HUB_DEFAULT_LOG_LEVEL)
    SAFE_WRITE("log_level|%d\n", state->log_level);
  if (state->console_log_level != HUB_DEFAULT_CONSOLE_LOG_LEVEL)
    SAFE_WRITE("console_log_level|%d\n", state->console_log_level);
  if (state->log_max_size > 0 && state->log_max_size != HUB_LOG_FILE_SIZE)
    SAFE_WRITE("log_size|%d\n", state->log_max_size);

  /* hub set ssh / hub set conn: ssh|<name>|<value> and conn|<name>|<value>,
   * only for values that differ from the built-ins. */
  {
    char cl[1024];
    size_t cn = hub_conn_cfg_lines(&state->conn_cfg, cl, sizeof(cl));
    if (cn != (size_t)-1 && cn > 0) SAFE_WRITE("%s", cl);
  }

  /* purge_days| stays for a hub rolled back to before hs|; hs|autopurge
   * carries the stamp the mesh merges on, and wins at load. */
  if (state->purge_days_setting > 0) {
    SAFE_WRITE("purge_days|%d\n", state->purge_days_setting);
  }
  /* The last upgrade runs (hub_uhist.c): one line each, already escaped. */
  for (int i = 0; i < state->uhist_count; i++)
    SAFE_WRITE("uhist|%s\n", state->uhist[i].body);

  if (!overflow && !hub_gsetting_append(state, buffer, estimated_size, &offset))
    overflow = true;
  /* When the leader last ran the scheduled purge: a restart does not push it
   * another day out. */
  if (state->last_purge > 0)
    SAFE_WRITE("purge_last|%lld\n", (long long)state->last_purge);
  /* The revoke list: permanent, never purged. */
  if (!overflow && !hub_revoke_append(state, buffer, estimated_size, &offset))
    overflow = true;
  /* 2.5.7: the global deny list, live entries and tombstones */
  if (!overflow && !hub_gacl_append(state, buffer, estimated_size, &offset))
    overflow = true;

  /* D3: persist the loopback-trust flag. Always written so the security
   * posture is explicit in the config file rather than implied by absence. */
  SAFE_WRITE("trust_loopback|%d\n", state->trust_loopback ? 1 : 0);
  {
    /* 2.5.5 network id + known-hub set (hub_netid.c) */
    char *nl = malloc(HUB_NETID_LINES_MAX);
    if (!nl || hub_netid_format(state, nl, HUB_NETID_LINES_MAX) < 0) overflow = true;
    else SAFE_WRITE("%s", nl);
    free(nl);
  }

  /* Network opt flags: opt|<letters>|<timestamp>.  Written whenever the
   * value has a timestamp, including a clear (opt||<ts>): without it a
   * restarted hub has ts 0 and adopts the stale flags back from a peer. */
  if (state->opt_flags_ts > 0) {
    SAFE_WRITE("opt|%s|%lld\n", state->opt_flags,
               (long long)state->opt_flags_ts);
  }

  /* The roll-up plan (upgrade plan, Task 13): hub-local, never replicated.
   * rollup|target|variant|kind|min_from|hub_target|plan_set|| — the two
   * trailing slots once held run bases (gone in 2.5.1) and are reserved,
   * always empty.  Every field was checked free of '|' and line breaks before it was
   * accepted (hub_upgrade_plan_field_ok), and is checked again here, so the
   * line can never split or inject another. */
  {
    const pending_rollup_t *r = &state->rollup;
    if (r->have_plan && hub_upgrade_plan_field_ok(r->target) &&
        hub_upgrade_plan_field_ok(r->variant) &&
        hub_upgrade_plan_field_ok(r->kind) &&
        hub_upgrade_plan_field_ok(r->min_from) &&
        hub_upgrade_plan_field_ok(r->hub_target)) {
      SAFE_WRITE("rollup|%s|%s|%s|%s|%s|%lld||\n", r->target, r->variant,
                 r->kind, r->min_from, r->hub_target, (long long)r->plan_set);
    }
  }

  /* The upgrade plan: uplan| when this hub drives it, uplanr| its copy of what
   * the driver published.  See hub_plan_format; a plan that will not format is
   * left out rather than written half. */
  {
    char body[HUB_PLAN_LINE_MAX];
    if (state->plan.active && hub_plan_format(&state->plan, body, sizeof(body)) > 0)
      SAFE_WRITE("uplan|%s\n", body);
    if (state->splan.driver[0] && hub_plan_format(&state->splan, body, sizeof(body)) > 0)
      SAFE_WRITE("uplanr|%s\n", body);
  }

  for (int i = 0; i < state->peer_count; i++) {
    /* Serialize the per-peer Curve25519 pubkey (88 chars base64 of 64-byte
     * combined Ed25519+X25519) as the 5th field. Empty string means "no
     * pubkey known, peer will be refused at connection time". */
    char peer_pub_b64[COMBINED_KEY_B64 + 1] = "";
    if (state->peers[i].has_pubkey) {
      unsigned char combined[COMBINED_KEY_LEN];
      memcpy(combined,                    state->peers[i].ed_pub,    ED25519_KEY_LEN);
      memcpy(combined + ED25519_KEY_LEN,  state->peers[i].x25519_pub, X25519_KEY_LEN);
      char *b64 = base64_encode(combined, COMBINED_KEY_LEN);
      if (b64) {
        usnprintf(peer_pub_b64, sizeof(peer_pub_b64), "%s", b64);
        secure_wipe(b64, strlen(b64));
        free(b64);
      }
      secure_wipe(combined, sizeof(combined));
    }
    SAFE_WRITE("peer|%s|%d|%s|%s|%s\n", state->peers[i].ip, state->peers[i].port,
               state->peers[i].uuid[0] ? state->peers[i].uuid : "",
               state->peers[i].friendly_name[0] ? state->peers[i].friendly_name : "",
               peer_pub_b64);
  }
  if (state->hub_keys_loaded) {
    unsigned char priv64[64], pub64[64];
    memcpy(priv64,      state->hub_ed25519_priv, 32);
    memcpy(priv64 + 32, state->hub_x25519_priv,  32);
    memcpy(pub64,       state->hub_ed25519_pub,  32);
    memcpy(pub64 + 32,  state->hub_x25519_pub,   32);

    char *priv_b64 = base64_encode(priv64, 64);
    char *pub_b64  = base64_encode(pub64,  64);
    /* CL-06: no memory for the encoding fails the save, never a config without its key */
    if (!priv_b64 || !pub_b64) {
      overflow = true;
      hub_log_error("[CONFIG] cannot encode the hub key (out of memory)\n");
    }
    if (priv_b64) {
      SAFE_WRITE("key|%s\n", priv_b64);
      secure_wipe(priv_b64, strlen(priv_b64));
      free(priv_b64);
    }
    if (pub_b64) {
      SAFE_WRITE("pub|%s\n", pub_b64);
      free(pub_b64);
    }
    secure_wipe(priv64, 64);
  }

  // Write Global Entries (skip h/n metadata, a/m/o which use typed arrays,
  // and the retired bot password p)
  for (int i = 0; i < state->global_entry_count; i++) {
    const char *gk = state->global_entries[i].key;
    if (strcmp(gk, "h") == 0 || strcmp(gk, "n") == 0 ||
        strcmp(gk, "a") == 0 || strcmp(gk, "m") == 0 ||
        strcmp(gk, "o") == 0 || strcmp(gk, "p") == 0) {
      continue;
    }
    SAFE_WRITE("%s|%s|%ld\n", gk,
               state->global_entries[i].value,
               (long)state->global_entries[i].timestamp);
    /* A ban's last use (activity, outside the B| record): bu|chan|mask|ts */
    if (gk[0] == 'B' && !gk[1] && state->global_entries[i].last_used > 0) {
      const char *bv = state->global_entries[i].value;
      const char *b1 = strchr(bv, '|'), *b2 = b1 ? strchr(b1 + 1, '|') : NULL;
      if (b2)
        SAFE_WRITE("bu|%.*s|%ld\n", (int)(b2 - bv), bv,
                   (long)state->global_entries[i].last_used);
    }
  }
  /* K|: what the bots saw on IRC, after the c| lines it needs at load. */
  for (int i = 0; i < state->chan_learned_count; i++) {
    char ll[K_LINE_MAX];
    if (hub_learned_format(&state->chan_learned[i], ll, sizeof(ll)) > 0)
      SAFE_WRITE("%s", ll);
    secure_wipe(ll, sizeof(ll));
  }

  // Local IP access lists: w|<pattern>|<added> (allow), x|... (deny)
  for (int i = 0; i < state->ip_allow_count; i++)
    SAFE_WRITE("%s|%s|%ld\n", state->ip_allow[i].console ? "wc" : "w",
               state->ip_allow[i].pattern, (long)state->ip_allow[i].added);
  for (int i = 0; i < state->ip_deny_count; i++)
    SAFE_WRITE("%s|%s|%ld\n", state->ip_deny[i].console ? "xc" : "x",
               state->ip_deny[i].pattern, (long)state->ip_deny[i].added);
  /* 2.5.6: ah|<list>|<pattern>|<last_hit>|<hits> after the lists it names
   * (a key of its own: an older hub reads a third w|/x| field as an op and
   * would drop the entry; it skips an unknown key). */
  for (int pass = 0; pass < 2; pass++) {
    const hub_ip_acl_t *l = pass == 0 ? state->ip_allow : state->ip_deny;
    int n = pass == 0 ? state->ip_allow_count : state->ip_deny_count;
    for (int i = 0; i < n; i++)
      if (l[i].hits)
        SAFE_WRITE("ah|%s%s|%s|%lld|%llu\n", pass == 0 ? "w" : "x", l[i].console ? "c" : "",
                   l[i].pattern, (long long)l[i].last_hit, l[i].hits);
  }
  for (int i = 0; i < state->gacl_count; i++)
    if (state->gacl[i].e.hits)
      SAFE_WRITE("ah|g%s|%s|%lld|%llu\n", state->gacl[i].e.console ? "c" : "",
                 state->gacl[i].e.pattern, (long long)state->gacl[i].e.last_hit,
                 state->gacl[i].e.hits);
  /* 2.5.7: am|<list>|<pattern>|<by_uuid>|<by_name>|<reason>, who added an
   * entry and why: a key of its own for the same reason as ah|.  The name
   * rides field_codec; a reason never holds '|' (refused when typed). */
  for (int pass = 0; pass < 2; pass++) {
    const hub_ip_acl_t *l = pass == 0 ? state->ip_allow : state->ip_deny;
    int n = pass == 0 ? state->ip_allow_count : state->ip_deny_count;
    for (int i = 0; i < n; i++)
      if (l[i].by_uuid[0] || l[i].reason[0])
        SAFE_WRITE("am|%s%s|%s|%s|%s|%s\n", pass == 0 ? "w" : "x", l[i].console ? "c" : "",
                   l[i].pattern, l[i].by_uuid, field_esc_tmp(l[i].by_name), l[i].reason);
  }

  // Write named admin/oper records (a| and o| lines) — every record: a name
  // added, deleted and added again has one record per incarnation (each its
  // own uuid).  Writing only the first per name kept the oldest tombstone and
  // lost the live user on the next start.
  // Format: <a|o>|uuid|name|<pubkey_b64>|add/del|last_seen|timestamp|
  // (pubkey empty when has_pubkey == false; trailing field reserved, empty).
  for (int i = 0; i < state->user_record_count; i++) {
    hub_user_record_t *u = &state->user_records[i];
    char uline[USER_LINE_MAX];
    int ul = hub_format_user_record(u, uline, sizeof(uline));
    if (ul <= 0 || ul >= (int)sizeof(uline)) { overflow = true; break; }
    SAFE_WRITE("%s", uline);
  }

  // Write usermask records (m| lines) — skip masks with no surviving owner
  for (int i = 0; i < state->mask_record_count; i++) {
    hub_mask_record_t *m = &state->mask_records[i];
    bool owned = false;
    for (int j = 0; j < state->user_record_count; j++) {
      if (strcmp(state->user_records[j].uuid, m->uuid) == 0) {
        owned = true;
        break;
      }
    }
    if (!owned) continue;
    SAFE_WRITE("m|%s|%s|%s|%ld|%ld\n",
               m->uuid, m->mask,
               m->is_active ? "add" : "del",
               (long)m->last_used, (long)m->timestamp);
  }

  // Admin flags (uf|) and oper channel bindings (uc|), after the users they
  // name; hub_access_prune keeps them owned.
  for (int i = 0; i < state->uflag_record_count && !overflow; i++) {
    char l[UF_LINE_MAX];
    int w = hub_format_uflag(&state->uflag_records[i], l, sizeof(l));
    if (w <= 0 || w >= (int)sizeof(l)) { overflow = true; break; }
    SAFE_WRITE("%s", l);
  }
  for (int i = 0; i < state->uchan_record_count && !overflow; i++) {
    char l[UC_LINE_MAX];
    int w = hub_format_uchan(&state->uchan_records[i], l, sizeof(l));
    if (w <= 0 || w >= (int)sizeof(l)) { overflow = true; break; }
    SAFE_WRITE("%s", l);
  }

  for (int i = 0; i < state->bot_count; i++) {
    bot_config_t *b = &state->bots[i];
    if (b->uuid[0] == 0)
      continue;

    /* t is the authorization stamp (bot approve / bot authorize); for a uuid
     * authorized before it first connects it is the only line that keeps
     * the record.  A bot added with its key never has one: no t|0 line. */
    if (b->last_sync_time > 0)
      SAFE_WRITE("b|%s|t|%ld\n", b->uuid, (long)b->last_sync_time);

    for (int j = 0; j < b->entry_count; j++) {
      // Special handling for "seen" and "t" - omit value field
      if (strcmp(b->entries[j].key, "seen") == 0 || strcmp(b->entries[j].key, "t") == 0) {
        SAFE_WRITE("b|%s|%s|%ld\n", b->uuid, b->entries[j].key,
                   (long)b->entries[j].timestamp);
      } else {
        SAFE_WRITE("b|%s|%s|%s|%ld\n", b->uuid, b->entries[j].key,
                   b->entries[j].value, (long)b->entries[j].timestamp);
      }
    }

    if (overflow)
      break;
  }
#undef SAFE_WRITE

  if (overflow) {
    hub_log_error("[CONFIG] config exceeds its %d-byte bound; NOT written "
            "(previous file kept)\n", estimated_size);
    secure_wipe(buffer, (size_t)estimated_size);
    free(buffer);
    return false;
  }

  // FIXED: Use PBKDF2 instead of EVP_BytesToKey
  unsigned char salt[SALT_SIZE], key[32], iv[GCM_IV_LEN], tag[GCM_TAG_LEN];
  /* CRITICAL: GCM nonce reuse is catastrophic. Bail out instead of writing
   * with a predictable IV/salt if the RNG is unavailable. */
  if (RAND_bytes(iv, sizeof(iv)) != 1 ||
      (!state->cfg_key_set && RAND_bytes(salt, sizeof(salt)) != 1)) {
    hub_log_error("[HUB] RAND_bytes failed; aborting config write\n");
    secure_wipe(buffer, (size_t)offset);
    free(buffer);
    return false;
  }

  int pbkdf2_ok = 1;
  if (state->cfg_key_set) {
    memcpy(salt, state->cfg_key_salt, sizeof(salt));
    memcpy(key, state->cfg_key, sizeof(key));
  } else {
    /* The kept password in place (NUL-terminated by hub_set_config_pass):
     * no plaintext copy on the stack. */
    pbkdf2_ok = PKCS5_PBKDF2_HMAC(state->config_pass, (int)strlen(state->config_pass),
                                  salt, SALT_SIZE, PBKDF2_ITERATIONS, EVP_sha256(),
                                  32, key);
    if (pbkdf2_ok) cfg_key_keep(state, salt, key);
  }
  if (!pbkdf2_ok) {
    hub_log_error("[HUB] PBKDF2 failed\n");
    secure_wipe(key, sizeof(key));  /* may hold part of an output */
    secure_wipe(buffer, (size_t)offset);
    free(buffer);
    return false;
  }

  unsigned char *ciphertext = malloc((size_t)(offset + 16));
  if (!ciphertext) {
    secure_wipe(key, sizeof(key));
    secure_wipe(buffer, (size_t)offset);
    free(buffer);
    return false;
  }

  int len, cipher_len;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    secure_wipe(key, sizeof(key));
    free(ciphertext);
    secure_wipe(buffer, (size_t)offset);
    free(buffer);
    return false;
  }

  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) != 1 ||
      EVP_EncryptUpdate(ctx, ciphertext, &cipher_len, (unsigned char *)buffer,
                        offset) != 1 ||
      EVP_EncryptFinal_ex(ctx, ciphertext + cipher_len, &len) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, GCM_TAG_LEN, tag) != 1) {
    hub_log_error("[HUB] EVP encryption failed; aborting config write\n");
    EVP_CIPHER_CTX_free(ctx);
    secure_wipe(key, sizeof(key));
    secure_wipe(ciphertext, (size_t)offset + 16);
    free(ciphertext);
    secure_wipe(buffer, (size_t)offset);
    free(buffer);
    return false;
  }
  cipher_len += len;
  EVP_CIPHER_CTX_free(ctx);

  // Write to temp file then rename (atomic operation)
  char tmp[64];
  usnprintf(tmp, sizeof(tmp), "%s.tmp", HUB_CONFIG_FILE);
  /* HC2-1: a stale or planted .tmp is removed, never followed or reused: a
   * fresh 0600 file or nothing. */
  unlink(tmp);
  int tmp_fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  FILE *fp = (tmp_fd >= 0) ? fdopen(tmp_fd, "wb") : NULL;
  if (!fp && tmp_fd >= 0) close(tmp_fd);
  /* Renamed over the config only when every byte reached the disk: with the
   * disk full, a truncated .tmp replaced the good file and the next start
   * failed to decrypt it. */
  bool saved = false;
  if (fp) {
    saved = fwrite(salt, 1, SALT_SIZE, fp) == SALT_SIZE &&
            fwrite(iv, 1, GCM_IV_LEN, fp) == GCM_IV_LEN &&
            fwrite(tag, 1, GCM_TAG_LEN, fp) == GCM_TAG_LEN &&
            fwrite(ciphertext, 1, (size_t)cipher_len, fp) == (size_t)cipher_len &&
            fflush(fp) == 0 && fsync(fileno(fp)) == 0;
    saved = fclose(fp) == 0 && saved;
    saved = saved && rename(tmp, HUB_CONFIG_FILE) == 0;
    if (!saved) {
      unlink(tmp);
    } else {
      (void)fsync_parent(HUB_CONFIG_FILE);
      g_config_saves++;
      state->acl_hits_dirty = false;   /* the ah| lines are on disk */
    }
  }
  if (!saved && !g_config_failing)
    hub_log_error("[HUB] Config write failed: the previous config is kept\n");

  // ADDED: Secure cleanup
  secure_wipe(key, sizeof(key));
  secure_wipe(ciphertext, (size_t)cipher_len);
  free(ciphertext);
  secure_wipe(buffer, (size_t)offset);
  free(buffer);
  return saved;
}

bool hub_config_write(hub_state_t *state) {
  bool ok = config_write_once(state);
  if (!ok) {
    state->config_dirty = true;
    g_config_failing = true;
  } else if (g_config_failing) {
    g_config_failing = false;
    hub_log_info("[CONFIG] Saving the config works again\n");
  }
  return ok;
}

/* Body of a w|/x| line, "<pattern>|<ts>", into the local IP list ('w' allow,
 * 'x' deny).  A pattern that does not parse is dropped and logged rather than
 * guessed at (the old matcher read "10.0.0.0/" as /0, i.e. every address).
 * False when the line should not stay in the file as written: dropped, a
 * duplicate, or not in canonical form. */
static bool load_ip_acl_line(hub_state_t *state, char list, char *v, bool console) {
  const char *name = list == 'w' ? "allowlist" : "denylist";
  char *s_ts = strrchr(v, '|');
  if (!s_ts) {
    hub_log_warning("[CONFIG] Dropping %s line without a timestamp\n", name);
    return false;
  }
  *s_ts = 0;
  char *op = strchr(v, '|');  /* never written; tolerate "<pattern>|add" */
  if (op) {
    *op++ = 0;
    if (strcmp(op, "add") != 0) {
      hub_log_warning("[CONFIG] Dropping %s entry '%.40s' (op '%.8s')\n", name, v, op);
      return false;
    }
  }
  hub_ip_acl_t e;
  if (!hub_ip_acl_parse(v, &e)) {
    hub_log_warning("[CONFIG] Dropping invalid %s entry '%.50s' (not an IP address "
            "or CIDR)\n", name, v);
    return false;
  }
  e.added = (time_t)atoll(s_ts + 1);
  e.console = console;
  ip_acl_add_t r = hub_ip_acl_add(state, list, &e);
  if (r == IP_ACL_FULL)
    hub_log_warning("[CONFIG] %s full (%d); dropping %s\n", name, MAX_IP_ACL_ENTRIES,
            e.pattern);
  return r == IP_ACL_ADDED && !op && strcmp(v, e.pattern) == 0;
}

/* Body of an ah| line, "<w|x|wc|xc>|<pattern>|<last_hit>|<hits>" (2.5.6): the
 * hits of the loaded entry it names (list, scope and canonical pattern).  A
 * line that does not parse, or names no entry, is dropped silently: the
 * next write leaves it out. */
/* The loaded entry an ah| / am| line names: list + scope field ("w", "x",
 * "wc", "xc") and canonical pattern.  NULL when none. */
static hub_ip_acl_t *acl_line_entry(hub_state_t *state, const char *k, size_t kl,
                                    const char *pat, size_t pl) {
  if (kl < 1 || kl > 2 || (k[0] != 'w' && k[0] != 'x' && k[0] != 'g') ||
      (kl == 2 && k[1] != 'c'))
    return NULL;
  bool console = kl == 2;
  if (k[0] == 'g') {   /* 2.5.7: a global entry's hits (ah|g, ah|gc) */
    for (int i = 0; i < state->gacl_count; i++) {
      hub_ip_acl_t *e = &state->gacl[i].e;
      if (e->console == console && strlen(e->pattern) == pl && memcmp(e->pattern, pat, pl) == 0)
        return e;
    }
    return NULL;
  }
  hub_ip_acl_t *l = k[0] == 'w' ? state->ip_allow : state->ip_deny;
  int n = k[0] == 'w' ? state->ip_allow_count : state->ip_deny_count;
  for (int i = 0; i < n; i++)
    if (l[i].console == console && strlen(l[i].pattern) == pl && memcmp(l[i].pattern, pat, pl) == 0)
      return &l[i];
  return NULL;
}

/* Body of an am| line (2.5.7), "<w|x|wc|xc>|<pattern>|<by_uuid>|<by_name>|
 * <reason>": who added the loaded entry it names, and why.  A field out of
 * bounds drops the line silently (the entry stays, without them). */
static void load_ip_acl_meta(hub_state_t *state, const char *v) {
  const char *f[5];
  size_t fl[5];
  if (split_fields(v, f, fl, 5) != 5 || (fl[0] && f[0][0] == 'g')) return;
  hub_ip_acl_t *e = acl_line_entry(state, f[0], fl[0], f[1], fl[1]);
  if (!e) return;
  if (fl[2] != 0 && fl[2] != 36) return;
  for (size_t i = 0; i < fl[2]; i++)
    if (!isxdigit((unsigned char)f[2][i]) && f[2][i] != '-') return;
  char name[3 * ACL_BY_NAME_MAX + 1];
  if (fl[3] >= sizeof(name) || fl[4] > ACL_REASON_MAX) return;
  memcpy(name, f[3], fl[3]);
  name[fl[3]] = '\0';
  if (!field_unescape(name, name, sizeof(name)) || strlen(name) > ACL_BY_NAME_MAX) return;
  for (const char *p = name; *p; p++)
    if ((unsigned char)*p < 0x20 || *p == 0x7f) return;
  for (size_t i = 0; i < fl[4]; i++)
    if ((unsigned char)f[4][i] < 0x20 || f[4][i] == 0x7f) return;
  memcpy(e->by_uuid, f[2], fl[2]);
  e->by_uuid[fl[2]] = '\0';
  usnprintf(e->by_name, sizeof(e->by_name), "%s", name);
  memcpy(e->reason, f[4], fl[4]);
  e->reason[fl[4]] = '\0';
}

static void load_ip_acl_hits(hub_state_t *state, const char *v) {
  const char *f[4];
  size_t fl[4];
  if (split_fields(v, f, fl, 4) != 4) return;
  hub_ip_acl_t *e = acl_line_entry(state, f[0], fl[0], f[1], fl[1]);
  if (!e) return;
  char num[24];
  unsigned long long hits = 0;
  long long last = 0;
  if (fl[2] == 0 || fl[2] >= sizeof(num)) return;
  memcpy(num, f[2], fl[2]);
  num[fl[2]] = '\0';
  for (const char *p = num; *p; p++) if (*p < '0' || *p > '9') return;
  if (fl[2] > 19) return; /* HC2-6: at most 19 digits, which fit a long long */
  errno = 0;
  last = strtoll(num, NULL, 10);
  if (errno) return;
  if (fl[3] == 0 || fl[3] >= 21) return;
  memcpy(num, f[3], fl[3]);
  num[fl[3]] = '\0';
  for (const char *p = num; *p; p++) if (*p < '0' || *p > '9') return;
  errno = 0;
  hits = strtoull(num, NULL, 10);
  if (errno) return;
  e->last_hit = (time_t)last;
  e->hits = hits;
}

// FIXED: Use PBKDF2 and improved error handling
static bool config_load(hub_state_t *state, const char *password);

bool hub_config_load(hub_state_t *state, const char *password) {
  g_hub_config_loading = true;
  bool ok = config_load(state, password);
  g_hub_config_loading = false;
  return ok;
}

/* The products a version line may name: this one and the other program's,
 * whose config a renamed or copied file would be. */
static bool cfg_product_known(const char *p) {
  return strcmp(p, "ircbot") == 0 || strcmp(p, "irchub") == 0;
}

/* "N.N.N", digits only, at most CFG_VERSION_MAX bytes. */
static bool cfg_version_valid(const char *v) {
  size_t n = strlen(v);
  int dots = 0;
  bool digit = false;
  if (n == 0 || n > CFG_VERSION_MAX) return false;
  for (size_t i = 0; i < n; i++) {
    if (v[i] >= '0' && v[i] <= '9') {
      digit = true;
    } else if (v[i] == '.' && digit) {
      dots++;
      digit = false;
    } else {
      return false;
    }
  }
  return dots == 2 && digit;
}

/* The last refusal of config_version_check, one line: the file, the reason
 * and both sides (binary and config, product + version).  -selftest's FAIL
 * line and -id print it; empty after a load it did not refuse. */
static char g_cfg_refusal[256];

const char *hub_config_refusal(void) { return g_cfg_refusal; }

static void cfg_refusal_set(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void cfg_refusal_set(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(g_cfg_refusal, sizeof(g_cfg_refusal), fmt, ap);
  va_end(ap);
}

/* The version line as the summary shows it: printable ASCII only, else
 * "(unprintable)" (it is decrypted config text). */
static void cfg_line_show(const char *p, size_t n, char *out, size_t cap) {
  bool ok = n < cap;
  for (size_t i = 0; ok && i < n; i++)
    ok = (unsigned char)p[i] >= 0x20 && (unsigned char)p[i] < 0x7f;
  if (ok) {
    memcpy(out, p, n);
    out[n] = '\0';
  } else {
    usnprintf(out, cap, "(unprintable)");
  }
}

/* A refusal goes to the log, and on a start to stderr: the person who copied a
 * binary in front of a config reads the terminal, not the log.  -selftest and
 * -id (read-only) print the g_cfg_refusal line instead, first, so the
 * updater's capture of the selftest output holds it. */
static void cfg_version_refuse(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void cfg_version_refuse(const char *fmt, ...) {
  char msg[512];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  hub_log_error("[CONFIG] %s\n", msg);
  if (!g_hub_config_readonly) fprintf(stderr, "[CONFIG] %s\n", msg);
}

/* The config version gate (plan §3): run on the decrypted plaintext before
 * any line is parsed or migrated.  false = refuse; the caller wipes the
 * plaintext and leaves the file alone. */
static bool config_version_check(const char *plain) {
  const char *filename = HUB_CONFIG_FILE;
  g_cfg_refusal[0] = '\0';
  size_t n = strcspn(plain, "\n");
  if (n > 0 && plain[n - 1] == '\r') n--;
  if (n < 3 || strncmp(plain, "cv|", 3) != 0) {
    if (strstr(plain, "\ncv|")) {
      cfg_version_refuse("%s: its version line is not the first line; "
                         "refusing to load it", filename);
      cfg_refusal_set("%s: version line is not the first line: binary %s %s",
                      filename, CFG_PRODUCT, HUB_VERSION);
      return false;
    }
    if (hub_update_version_cmp(CFG_READ_FLOOR, CFG_VERSION_LINE_SINCE) >= 0) {
      cfg_version_refuse("%s was written before %s; this build (irchub %s) "
                         "reads configs from %s on: run %s first, then this build",
                         filename, CFG_VERSION_LINE_SINCE, HUB_VERSION,
                         CFG_READ_FLOOR, CFG_READ_FLOOR);
      cfg_refusal_set("%s: no version line (written before %s): binary %s %s "
                      "reads configs from %s", filename, CFG_VERSION_LINE_SINCE,
                      CFG_PRODUCT, HUB_VERSION, CFG_READ_FLOOR);
      return false;
    }
    hub_log_info("[CONFIG] %s has no version line (written before %s): read "
                 "as before; the next write adds it.\n", filename,
                 CFG_VERSION_LINE_SINCE);
    return true;
  }
  char line[3 + CFG_PRODUCT_MAX + 1 + 2 * CFG_VERSION_MAX + 2];
  char shown[sizeof(line)];
  cfg_line_show(plain, n, shown, sizeof(shown));
  if (n >= sizeof(line)) {
    cfg_version_refuse("%s: malformed version line; refusing to load it", filename);
    cfg_refusal_set("%s: malformed version line: binary %s %s, config %s", filename,
                    CFG_PRODUCT, HUB_VERSION, shown);
    return false;
  }
  memcpy(line, plain, n);
  line[n] = '\0';
  /* cv|<product>|<writer>|<min_reader>: the product first, so a config of
   * the other program is refused before its versions mean anything here */
  char *product = line + 3;
  char *writer = strchr(product, '|');
  if (writer) *writer++ = '\0';
  char *reader = writer ? strchr(writer, '|') : NULL;
  if (reader) *reader++ = '\0';
  if (!reader || !cfg_product_known(product) || !cfg_version_valid(writer) ||
      !cfg_version_valid(reader)) {
    cfg_version_refuse("%s: malformed version line; refusing to load it", filename);
    cfg_refusal_set("%s: malformed version line: binary %s %s, config %s", filename,
                    CFG_PRODUCT, HUB_VERSION, shown);
    return false;
  }
  if (strcmp(product, CFG_PRODUCT) != 0) {
    cfg_version_refuse("%s is an %s config, not an %s one (a renamed or "
                       "copied file?); refusing to load it", filename, product,
                       CFG_PRODUCT);
    cfg_refusal_set("%s: product mismatch: binary %s %s, config %s %s (min reader "
                    "%s)", filename, CFG_PRODUCT, HUB_VERSION, product, writer, reader);
    return false;
  }
  if (hub_update_version_cmp(writer, CFG_READ_FLOOR) < 0) {
    cfg_version_refuse("%s was written by irchub %s; this build (%s) reads "
                       "configs written by %s or newer: run %s first (upgrade "
                       "start takes the steps), then this build",
                       filename, writer, HUB_VERSION, CFG_READ_FLOOR, CFG_READ_FLOOR);
    cfg_refusal_set("%s: config too old: binary %s %s reads configs from %s, "
                    "config %s %s (min reader %s)", filename, CFG_PRODUCT, HUB_VERSION,
                    CFG_READ_FLOOR, product, writer, reader);
    return false;
  }
  if (hub_update_version_cmp(reader, HUB_VERSION) > 0) {
    cfg_version_refuse("%s was written by irchub %s and needs irchub %s or "
                       "newer; this build is %s", filename, writer, reader,
                       HUB_VERSION);
    cfg_refusal_set("%s: binary too old: binary %s %s, config %s %s needs %s or "
                    "newer", filename, CFG_PRODUCT, HUB_VERSION, product, writer, reader);
    return false;
  }
  if (hub_update_version_cmp(writer, HUB_VERSION) > 0)
    hub_log_info("[CONFIG] %s was written by the newer irchub %s: lines this "
                 "build does not know go at its next write.\n", filename, writer);
  return true;
}

static bool config_load(hub_state_t *state, const char *password) {
  g_cfg_refusal[0] = '\0';
  int cfg_bad_users = 0;     /* a|/o| lines that did not parse */
  int cfg_acl_fixed = 0;     /* w|/x| lines dropped, merged or canonicalised */
  struct stat cfg_st;
  if (stat(HUB_CONFIG_FILE, &cfg_st) == 0) {
    if ((cfg_st.st_mode & 0177) != 0)
      hub_log_warning("[HUB] %s has insecure permissions %04o — should be 0600\n",
              HUB_CONFIG_FILE, (unsigned)(cfg_st.st_mode & 0777));
  }
  FILE *fp = fopen(HUB_CONFIG_FILE, "rb");
  if (!fp) {
    if (errno == ENOENT) hub_log_error("[HUB] Config file not found\n");
    else hub_log_error("[HUB] Failed to read %s: %s\n", HUB_CONFIG_FILE, strerror(errno));
    return false;
  }

  unsigned char salt[SALT_SIZE], iv[GCM_IV_LEN], tag[GCM_TAG_LEN];

  if (fread(salt, 1, SALT_SIZE, fp) != SALT_SIZE) {
    if (ferror(fp)) hub_log_error("[HUB] Failed to read %s: %s\n", HUB_CONFIG_FILE, strerror(errno));
    else hub_log_error("[HUB] Failed to read salt\n");
    fclose(fp);
    return false;
  }
  if (fread(iv, 1, GCM_IV_LEN, fp) != GCM_IV_LEN) {
    if (ferror(fp)) hub_log_error("[HUB] Failed to read %s: %s\n", HUB_CONFIG_FILE, strerror(errno));
    else hub_log_error("[HUB] Failed to read IV\n");
    fclose(fp);
    return false;
  }
  if (fread(tag, 1, GCM_TAG_LEN, fp) != GCM_TAG_LEN) {
    if (ferror(fp)) hub_log_error("[HUB] Failed to read %s: %s\n", HUB_CONFIG_FILE, strerror(errno));
    else hub_log_error("[HUB] Failed to read tag\n");
    fclose(fp);
    return false;
  }

  /* HC2-5: unchecked seek/tell, and a size past int range would be cut by the
   * (int) cast below; a config is far smaller than the cap. */
  long fsize = -1;
  if (fseek(fp, 0, SEEK_END) == 0) fsize = ftell(fp);
  long cipher_len = fsize - SALT_SIZE - GCM_IV_LEN - GCM_TAG_LEN;

  if (fsize < 0 || cipher_len <= 0 || cipher_len > (256L << 20)) {
    hub_log_error("[HUB] Invalid config file size\n");
    fclose(fp);
    return false;
  }

  fseek(fp, SALT_SIZE + GCM_IV_LEN + GCM_TAG_LEN, SEEK_SET);
  unsigned char *ciphertext = malloc((size_t)cipher_len);
  if (!ciphertext) {
    fclose(fp);
    return false;
  }

  if (fread(ciphertext, 1, (size_t)cipher_len, fp) != (size_t)cipher_len) {
    if (ferror(fp)) hub_log_error("[HUB] Failed to read %s: %s\n", HUB_CONFIG_FILE, strerror(errno));
    else hub_log_error("[HUB] Failed to read ciphertext\n");
    free(ciphertext);
    fclose(fp);
    return false;
  }
  fclose(fp);

  unsigned char *plaintext = malloc((size_t)(cipher_len + 1));
  if (!plaintext) {
    free(ciphertext);
    return false;
  }

  int plain_len = -1;
  unsigned char key[32];
  if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, SALT_SIZE,
                        PBKDF2_ITERATIONS, EVP_sha256(), 32, key) != 1) {
    hub_log_error("[HUB] PBKDF2 failed\n");
  } else {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx) {
      int pl = 0, fl = 0;
      if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv) == 1 &&
          EVP_DecryptUpdate(ctx, plaintext, &pl, ciphertext, (int)cipher_len) == 1 &&
          EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, GCM_TAG_LEN, tag) == 1 &&
          EVP_DecryptFinal_ex(ctx, plaintext + pl, &fl) > 0) {
        plain_len = pl + fl;
        cfg_key_keep(state, salt, key);
      } else {
        /* Partial plaintext may have been written by EVP_DecryptUpdate before
         * the GCM tag check failed. Wipe it so unverified data doesn't
         * outlive its scope. */
        secure_wipe(plaintext, (size_t)cipher_len + 1);
      }
      EVP_CIPHER_CTX_free(ctx);
    }
  }
  secure_wipe(key, sizeof(key));
  free(ciphertext);
  if (plain_len < 0) {
    hub_log_error("[HUB] Config decryption failed (wrong password, corrupted file, or "
                  "written before 2.5.0: run 2.5.0 once)\n");
    free(plaintext);
    return false;
  }
  plaintext[plain_len] = 0;
  if (!config_version_check((const char *)plaintext)) {
    secure_wipe(plaintext, (size_t)plain_len);
    free(plaintext);
    hub_config_key_forget(state);
    return false;
  }

  // Parse configuration
  state->bot_count = 0;
  state->peer_count = 0;
  state->revoked_count = 0;

  char *saveptr;
  char *line = strtok_r((char *)plaintext, "\n", &saveptr);

  hub_uhist_load_begin();
  hub_storage_set_loading(true);   /* HC2-2: a revoked bot's lines load whatever their order */
  while (line) {
    char *sep = strchr(line, '|');
    if (!sep)
      sep = strchr(line, ':');

    if (sep) {
      *sep = 0;
      char *k = line;
      char *v = sep + 1;

      if (hub_netid_load_line(state, k, v)) {
        /* net_id| / hubkey| (2.5.5) */
      } else if (strcmp(k, "port") == 0) {
        state->port = atoi(v);
      } else if (strcmp(k, "bind_ip") == 0) {
        usnprintf(state->bind_ip, sizeof(state->bind_ip), "%s", v);
      } else if (strcmp(k, "bind_ip6") == 0) {
        usnprintf(state->bind_ip6, sizeof(state->bind_ip6), "%s", v);
      } else if (strcmp(k, "uuid") == 0) {
        usnprintf(state->hub_uuid, sizeof(state->hub_uuid), "%s", v);
      } else if (strcmp(k, "public") == 0) {
        /* public|<ip>|<ts>: only ever a looked-up global IPv4 address (or a
         * test-hooks build's documentation pin, hub_pubip_keepable) */
        char ip[64] = "";
        long long at = 0;
        if (usscanf(v, "%63[^|]|%lld", ip, &at) >= 1 && hub_pubip_keepable(ip)) {
          usnprintf(state->public_ip, sizeof(state->public_ip), "%s", ip);
          state->public_ip_at = (time_t)(at > 0 ? at : 0);
        }
      } else if (strcmp(k, "hub_name") == 0) {
        // Only update if value is non-empty to prevent blanking out existing name
        if (v && v[0]) {
          usnprintf(state->hub_friendly_name, sizeof(state->hub_friendly_name), "%s", v);
        }
      } else if (strcmp(k, "log_level") == 0) {
        long lv = strtol(v, NULL, 10);
        state->log_level = (int)(lv < LOG_NONE ? LOG_NONE
                                 : lv > LOG_DEBUG ? LOG_DEBUG : lv);
      } else if (strcmp(k, "console_log_level") == 0) {
        long lv = strtol(v, NULL, 10);
        state->console_log_level = (int)(lv < LOG_NONE ? LOG_NONE
                                         : lv > LOG_DEBUG ? LOG_DEBUG : lv);
      } else if (strcmp(k, "log_size") == 0) {
        long sz = strtol(v, NULL, 10);
        state->log_max_size = (int)(sz < HUB_LOG_SIZE_MIN ? HUB_LOG_SIZE_MIN
                                    : sz > HUB_LOG_SIZE_MAX ? HUB_LOG_SIZE_MAX
                                                            : sz);
      } else if (strcmp(k, HUB_CONFIG_PURGE_DAYS_KEY) == 0) {
        /* Pre-hs| layout; an hs|autopurge line (stamped) wins over it. */
        if (state->purge_days_ts == 0) {
          state->purge_days_setting = atoi(v);
          if (state->purge_days_setting < 0) state->purge_days_setting = 0;
        }
      } else if (strcmp(k, "hs") == 0) {
        bool changed;
        if (!hub_gsetting_ingest(state, v, &changed))
          hub_log_warning("[CONFIG] Ignoring an hs| line this hub does not know\n");
      } else if (strcmp(k, "purge_last") == 0) {
        long long pl = strtoll(v, NULL, 10);
        state->last_purge = pl > 0 ? (time_t)pl : 0;
      } else if (strcmp(k, "rv") == 0) {
        hub_revoked_t rv;
        if (hub_revoke_parse(v, &rv))
          hub_revoke_merge(state, &rv);
        else
          hub_log_warning("[CONFIG] Ignoring a malformed rv| line\n");
      } else if (strcmp(k, "trust_loopback") == 0) {
        /* D3: exempt 127.0.0.1/::1 from rate limiting only when explicitly set.
         * Absent key -> false (secure default; state is zeroed before load). */
        state->trust_loopback = (v && (v[0] == '1' ||
                                       strcasecmp(v, "true") == 0 ||
                                       strcasecmp(v, "yes")  == 0));
      } else if (strcmp(k, "opt") == 0) {
        /* opt|<letters>|<timestamp>, or opt||<timestamp> after a clear */
        char flags[MAX_OPT_FLAGS + 1];
        time_t ts;
        if (hub_parse_opt_value(v, flags, &ts)) {
          memcpy(state->opt_flags, flags, sizeof(flags));
          state->opt_flags_ts = ts;
        }
      } else if (strcmp(k, "rollup") == 0) {
        /* rollup|target|variant|kind|min_from|hub_target|plan_set|base|hub_base
         * — see hub_config_write; the two base slots are read past and
         * ignored.  A line that does not parse cleanly is
         * dropped whole: no plan is better than half of one. */
        const char *f[9];
        size_t fl[9];
        int n = split_fields(v, f, fl, 9);
        pending_rollup_t *r = &state->rollup;
        struct { char *dst; size_t cap; } out[8] = {
            {r->target, sizeof(r->target)},     {r->variant, sizeof(r->variant)},
            {r->kind, sizeof(r->kind)},         {r->min_from, sizeof(r->min_from)},
            {r->hub_target, sizeof(r->hub_target)}, {NULL, 0},
            {NULL, 0},                          {NULL, 0}};
        bool ok = (n == 8 && fl[0] > 0);
        for (int i = 0; ok && i < 8; i++) {
          if (!out[i].dst) continue;
          if (fl[i] >= out[i].cap) ok = false;
          else {
            memcpy(out[i].dst, f[i], fl[i]);
            out[i].dst[fl[i]] = '\0';
            ok = hub_upgrade_plan_field_ok(out[i].dst);
          }
        }
        long long ts = ok ? strtoll(f[5], NULL, 10) : 0;
        if (ok && ts > 0) {
          r->plan_set = (time_t)ts;
          r->have_plan = true;
        } else {
          memset(r, 0, sizeof(*r));
          hub_log_warning("[CONFIG] Ignoring a malformed rollup| line\n");
        }
      } else if (strcmp(k, "uhist") == 0) {
        if (!hub_uhist_load_line(state, v))
          hub_log_warning("[CONFIG] Ignoring a malformed uhist| line\n");
      } else if (strcmp(k, "uplan") == 0) {
        /* Dropped whole when it does not parse: no plan is better than half of
         * one, and the admin can start again. */
        if (!hub_plan_parse(v, &state->plan)) {
          memset(&state->plan, 0, sizeof(state->plan));
          hub_log_warning("[CONFIG] Ignoring a malformed uplan| line\n");
        } else {
          state->plan.active = true;
        }
      } else if (strcmp(k, "uplanr") == 0) {
        if (!hub_plan_parse(v, &state->splan)) {
          memset(&state->splan, 0, sizeof(state->splan));
          hub_log_warning("[CONFIG] Ignoring a malformed uplanr| line\n");
        }
      } else if (strcmp(k, "lamport_seq") == 0) {
        unsigned long long loaded_seq = 0;
        usscanf(v, "%llu", &loaded_seq);
        /* Bump past max(saved_seq, time_based_floor) so seq stays monotonic
         * even if the clock or the saved value lagged. Shift left 10 bits
         * gives ~1024 seqs/second headroom before any real tick fires. */
        uint64_t time_floor = ((uint64_t)time(NULL)) << 10;
        state->next_lamport_seq = (loaded_seq > time_floor) ? loaded_seq : time_floor;
      } else if (strcmp(k, "key") == 0) {
        int out;
        unsigned char *d = base64_decode(v, &out);
        if (d && out == 64) {
          memcpy(state->hub_ed25519_priv, d,      32);
          memcpy(state->hub_x25519_priv,  d + 32, 32);
          state->hub_keys_loaded = true;
        } else if (d) {
          hub_log_error("[HUB] Hub private key in config is not 64 bytes. "
                  "Re-run -setup with a Curve25519 key.\n");
        }
        if (d) { secure_wipe(d, (size_t)out); free(d); }
      } else if (strcmp(k, "pub") == 0) {
        int out;
        unsigned char *d = base64_decode(v, &out);
        if (d && out == 64) {
          memcpy(state->hub_ed25519_pub, d,      32);
          memcpy(state->hub_x25519_pub,  d + 32, 32);
        }
        if (d) free(d);
      } else if (strcmp(k, "peer") == 0) {
        /* peer|ip|port|uuid|friendly_name|pubkey_b64 (pubkey may be empty) */
        char *f[5] = {0};
        int nf = 0;
        for (char *c = v; nf < 5; nf++) {
          f[nf] = c;
          char *bar = strchr(c, '|');
          if (!bar) { nf++; break; }
          *bar = 0;
          c = bar + 1;
        }
        if (nf < 4 || !f[2][0]) {
          hub_log_warning("[CONFIG] Ignoring malformed peer line\n");
        } else if (state->peer_count < MAX_PEERS) {
          hub_peer_config_t *p = &state->peers[state->peer_count];
          memset(p, 0, sizeof(*p));
          usnprintf(p->ip, sizeof(p->ip), "%s", f[0]);
          p->port = atoi(f[1]);
          usnprintf(p->uuid, sizeof(p->uuid), "%s", f[2]);
          if (f[3][0])
            usnprintf(p->friendly_name, sizeof(p->friendly_name), "%s", f[3]);
          p->has_pubkey = false;
          if (nf >= 5 && f[4][0]) {
            int dec_len = 0;
            unsigned char *dec = base64_decode(f[4], &dec_len);
            if (dec && dec_len == COMBINED_KEY_LEN) {
              memcpy(p->ed_pub,     dec,                   ED25519_KEY_LEN);
              memcpy(p->x25519_pub, dec + ED25519_KEY_LEN, X25519_KEY_LEN);
              p->has_pubkey = true;
            } else {
              hub_log_warning("[PEER] %s pubkey wrong length (%d, need %d) — "
                      "ignoring; v2 auth disabled for this peer\n",
                      hub_who(state, 'h', p->uuid), dec_len, COMBINED_KEY_LEN);
            }
            if (dec) { secure_wipe(dec, (size_t)(dec_len > 0 ? dec_len : 0)); free(dec); }
          }
          p->fd = -1;
          state->peer_count++;
        }
      } else if (strcmp(k, "b") == 0) {
        char *s2 = strchr(v, '|');
        if (s2) {
          *s2 = 0;
          char *uuid = v;
          char *rest = s2 + 1;
          char *s3 = strchr(rest, '|');
          if (s3) {
            *s3 = 0;
            char *bk = rest;
            char *bv = s3 + 1;

            if (strcmp(bk, "t") == 0 || strcmp(bk, "seen") == 0) {
              // Metadata fields without value: b|uuid|t|timestamp or b|uuid|seen|timestamp
              hub_storage_update_entry(state, uuid, bk, "", "", "", atoll(bv));
            } else {
              // Config entry: b|uuid|key|value|timestamp
              char *s4 = strrchr(bv, '|');
              if (s4) {
                *s4 = 0;
                long long ts = atoll(s4 + 1);

                char *pipe1 = strchr(bv, '|');
                if (pipe1) {
                  *pipe1 = 0;
                  char *rest2 = pipe1 + 1;
                  char *pipe2 = strchr(rest2, '|');

                  if (pipe2) {
                    // Three parts: value|extra|op (channel or oper)
                    *pipe2 = 0;
                    char *value = bv;
                    char *extra = rest2;
                    char *op = pipe2 + 1;
                    hub_storage_update_entry(state, uuid, bk, value, extra, op,
                                             ts);
                  } else {
                    // Two parts: value|op (mask)
                    char *value = bv;
                    char *op = rest2;
                    hub_storage_update_entry(state, uuid, bk, value, "", op,
                                             ts);
                  }
                } else {
                  // One part: simple value
                  hub_storage_update_entry(state, uuid, bk, bv, "", "", ts);
                }
              }
            }
          }
        }
      }
      // Older layout of the local IP lists: g|<w|x>|<pattern>|<ts>
      else if (strcmp(k, "g") == 0 &&
               (strncmp(v, "w|", 2) == 0 || strncmp(v, "x|", 2) == 0)) {
        load_ip_acl_line(state, v[0], v + 2, false);
        cfg_acl_fixed++;  /* rewrite as w|/x| */
      }
      // NEW: Handle Global Entries (g|key|value|timestamp)
      else if (strcmp(k, "g") == 0) {
        char *s2 = strchr(v, '|');
        if (s2) {
          *s2 = 0;
          char *gk = v;      // key (c, m, o, a, p)
          char *gv = s2 + 1; // value...|ts

          char *s_ts = strrchr(gv, '|');
          if (s_ts) {
            *s_ts = 0;
            long long ts = atoll(s_ts + 1);

            // Parse complex values based on key
            // c -> value|extra|op
            // m -> value|op
            // o -> value|extra|op
            // a, p -> value

            if (strcmp(gk, "c") == 0 || strcmp(gk, "o") == 0) {
              /* Format: chan|key[|modes]|op — use first pipe for chan,
               * last pipe for op, middle portion = extra (key or key|modes) */
              char *pipe1 = strchr(gv, '|');
              if (pipe1) {
                *pipe1 = 0;
                char *rest = pipe1 + 1;
                char *last = strrchr(rest, '|');
                if (last) {
                  *last = 0;
                  char *op = last + 1;
                  hub_storage_update_global_entry(state, gk, gv, rest, op, ts);
                }
              }
            } else if (strcmp(gk, "m") == 0) {
              char *pipe1 = strchr(gv, '|');
              if (pipe1) {
                *pipe1 = 0;
                char *op = pipe1 + 1;
                // Strip any trailing pipes from op (malformed config entries)
                char *op_end = op + strlen(op);
                while (op_end > op && *(op_end - 1) == '|') {
                  *(--op_end) = '\0';
                }
                hub_storage_update_global_entry(state, gk, gv, "", op, ts);
              }
            } else {
              hub_storage_update_global_entry(state, gk, gv, "", "", ts);
            }
          }
        }
      }
      // Handle a| o| m| lines (typed arrays)
      else if (strcmp(k, "a") == 0 || strcmp(k, "o") == 0) {
        /* hub_parse_user_record: uuid|name|pubkey|act|seen|ts| */
        if (state->user_record_count < MAX_HUB_USER_RECORDS) {
          hub_user_record_t *u = &state->user_records[state->user_record_count];
          if (hub_parse_user_record(v, k[0], u)) {
            state->user_record_count++;
          } else {
            memset(u, 0, sizeof(*u));
            hub_log_warning("[CONFIG] Ignoring malformed %s line\n", k);
            cfg_bad_users++;  /* rewrite without the unparseable line */
          }
        }
      } else if (strcmp(k, "m") == 0) {
        /* uuid|mask|add/del|last_used|timestamp */
        char first[40] = {0};
        char *pipe1 = strchr(v, '|');
        if (pipe1) {
          size_t flen = (size_t)(pipe1 - v);
          if (flen < sizeof(first)) { memcpy(first, v, flen); first[flen] = 0; }
        }
        bool is_new = (strlen(first) == 36 && first[8] == '-' &&
                       first[13] == '-' && first[18] == '-' && first[23] == '-');

        if (is_new && state->mask_record_count < MAX_HUB_USER_MASKS) {
          hub_mask_record_t *m = &state->mask_records[state->mask_record_count];
          memset(m, 0, sizeof(*m));
          char *p1 = strchr(v, '|');           /* after uuid */
          char *p2 = p1 ? strchr(p1+1, '|') : NULL; /* after mask */
          char *p3 = p2 ? strchr(p2+1, '|') : NULL; /* after action */
          char *p4 = p3 ? strchr(p3+1, '|') : NULL; /* after last_used */
          if (p1 && p2 && p3 && p4) {
            usnprintf(m->uuid,     sizeof(m->uuid),     "%.*s", (int)(p1-v),    v);
            usnprintf(m->mask,     sizeof(m->mask),     "%.*s", (int)(p2-p1-1), p1+1);
            m->is_active = (strncmp(p2+1, "add", 3) == 0);
            m->last_used = (time_t)atoll(p3+1);
            m->timestamp = (time_t)atoll(p4+1);
            state->mask_record_count++;
          }
        }
      } else if (strcmp(k, "uf") == 0 || strcmp(k, "uc") == 0) {
        /* Admin flags / oper channel bindings (hub_access.c).  Users load
         * first in this file, but the check is not needed here: records of
         * a user that never loads go with hub_access_prune below. */
        if (!hub_access_ingest(state, k[1], v, false, NULL))
          hub_log_warning("[CONFIG] Ignoring invalid %s line\n", k);
      } else if (strcmp(k, "c") == 0) {
        /* Channel entries: chan|key[|modes]|op|timestamp */
        char *s_ts = strrchr(v, '|');
        if (s_ts) {
          *s_ts = 0;
          long long ts = atoll(s_ts + 1);
          char *pipe1 = strchr(v, '|');
          if (pipe1) {
            *pipe1 = 0;
            char *rest = pipe1 + 1;
            char *last = strrchr(rest, '|');
            if (last) {
              *last = 0;
              hub_storage_update_global_entry(state, k, v, rest, last + 1, ts);
            }
          }
        }
      } else if (strcmp(k, "C") == 0 || strcmp(k, "D") == 0 || strcmp(k, "B") == 0 ||
                 strcmp(k, "N") == 0 || strcmp(k, "S") == 0 || strcmp(k, "J") == 0) {
        /* 2.4.5 records: key|value|ts.  The same ingest point as the wire, so a
         * hand-edited or damaged line is dropped, not trusted.  Case variants
         * of one channel / mask (from an older c|-style store) merge there,
         * newest stamp wins. */
        char *s_ts = strrchr(v, '|');
        if (s_ts) {
          *s_ts = 0;
          hub_storage_put_record(state, k, v, (time_t)atoll(s_ts + 1));
        }
      } else if (strcmp(k, "K") == 0) {
        /* K|chan|key|modes|ts: kept only for a channel managed here (c| is
         * written first); anything else is an orphan and stays behind. */
        if (!hub_learned_ingest(state, v))
          hub_log_debug("[CONFIG] Dropped K| line for a channel not managed here\n");
      } else if (strcmp(k, "bu") == 0) {
        /* bu|<#chan|*>|<mask>|<last_used>: a ban's last use, written right
         * after its B| line (activity, outside LWW).  No live ban: dropped. */
        char *p1 = strchr(v, '|'), *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        if (p2 && !strchr(p2 + 1, '|')) {
          *p1 = 0;
          *p2 = 0;
          time_t *slot = hub_ban_used_slot(state, v, p1 + 1);
          long long lu = atoll(p2 + 1);
          if (slot && lu > (long long)*slot) *slot = (time_t)lu;
        }
      } else if (strcmp(k, "w") == 0 || strcmp(k, "x") == 0 ||
                 strcmp(k, "wc") == 0 || strcmp(k, "xc") == 0) {
        if (!load_ip_acl_line(state, k[0], v, k[1] == 'c'))
          cfg_acl_fixed++;
      } else if (strcmp(k, "ah") == 0) {
        load_ip_acl_hits(state, v);
      } else if (strcmp(k, "am") == 0) {
        load_ip_acl_meta(state, v);
      } else if (strcmp(k, "gx") == 0) {
        hub_gacl_t g;
        int change;
        if (hub_gacl_parse(v, &g)) hub_gacl_merge(state, &g, &change);
        else hub_log_warning("[CONFIG] Dropping invalid gx| line '%.60s'\n", v);
      } else if (strcmp(k, "ssh") == 0 || strcmp(k, "conn") == 0) {
        /* an invalid line leaves the built-in: a damaged file never loosens
         * a limit below its floor */
        if (!hub_conn_cfg_load(&state->conn_cfg, k[0] == 's' ? HUB_CONN_SSH : HUB_CONN_CONN, v))
          hub_log_warning("[CONFIG] Ignoring invalid %s setting '%.40s'\n", k, v);
      }
    }
    line = strtok_r(NULL, "\n", &saveptr);
  }
  hub_storage_set_loading(false);
  hub_uhist_load_end(state);

  /* Deduplicate user records by name: for each name, keep the record with the
   * highest last_seen (ties: highest timestamp; further ties: first loaded).
   * Remap orphaned mask records to the surviving UUID and drop duplicates.
   * This handles the case where multiple hubs independently migrated the same
   * admin/oper name and synced their records here. */
  {
    hub_user_record_t dedup_users[MAX_HUB_USER_RECORDS];
    hub_mask_record_t dedup_masks[MAX_HUB_USER_MASKS];
    int dedup_user_count = 0, dedup_mask_count = 0;
    char uuid_remap[MAX_HUB_USER_RECORDS][2][37]; /* [i][0]=old, [1]=new */
    int remap_count = 0;

    for (int i = 0; i < state->user_record_count; i++) {
      hub_user_record_t *u = &state->user_records[i];
      /* Check if a record with the same type+name already exists in dedup_users */
      int existing = -1;
      for (int j = 0; j < dedup_user_count; j++) {
        /* only two live records are one user (see process_peer_sync); a
         * tombstone is a past incarnation and keeps its own uuid */
        if (u->is_active && dedup_users[j].is_active && dedup_users[j].type == u->type &&
            strcasecmp(dedup_users[j].name, u->name) == 0) {
          existing = j;
          break;
        }
      }
      if (existing < 0) {
        /* First time we see this name: add to dedup set */
        dedup_users[dedup_user_count++] = *u;
      } else {
        /* Duplicate name: keep the better record */
        hub_user_record_t *winner = &dedup_users[existing];
        hub_user_record_t *loser  = u;
        bool incoming_wins = (u->last_seen > winner->last_seen) ||
                             (u->last_seen == winner->last_seen &&
                              u->timestamp > winner->timestamp) ||
                             (u->last_seen == winner->last_seen &&
                              u->timestamp == winner->timestamp &&
                              strcmp(u->uuid, winner->uuid) < 0);
        if (incoming_wins) {
          /* Remap old winner's UUID → incoming's UUID */
          if (remap_count < MAX_HUB_USER_RECORDS) {
            usnprintf(uuid_remap[remap_count][0], 37, "%s", winner->uuid);
            usnprintf(uuid_remap[remap_count][1], 37, "%s", u->uuid);
            remap_count++;
          }
          *winner = *u;
          loser = &state->user_records[i]; /* already u, but for clarity */
        } else {
          /* Remap incoming's UUID → winner's UUID */
          if (remap_count < MAX_HUB_USER_RECORDS) {
            usnprintf(uuid_remap[remap_count][0], 37, "%s", u->uuid);
            usnprintf(uuid_remap[remap_count][1], 37, "%s", winner->uuid);
            remap_count++;
          }
        }
        (void)loser;
        if (remap_count > 0) {
          hub_log_debug("[HUB] Dedup: merged duplicate '%s' %c record\n", u->name, u->type);
        }
      }
    }

    /* Flags and channel bindings follow the surviving uuid */
    for (int r = 0; r < remap_count; r++)
      hub_access_remap_uuid(state, uuid_remap[r][0], uuid_remap[r][1]);

    /* Remap, dedup, and drop orphaned masks */
    for (int i = 0; i < state->mask_record_count; i++) {
      hub_mask_record_t *m = &state->mask_records[i];
      /* Apply UUID remapping (known loser → winner) */
      /* HC2-4: follow a chain (U1 -> U2 -> U3) to its final target; at most
       * remap_count hops, so a cycle cannot spin. */
      for (int hop = 0, moved = 1; moved && hop <= remap_count; hop++) {
        moved = 0;
        for (int r = 0; r < remap_count; r++) {
          if (strcmp(m->uuid, uuid_remap[r][0]) == 0 &&
              strcmp(uuid_remap[r][0], uuid_remap[r][1]) != 0) {
            usnprintf(m->uuid, sizeof(m->uuid), "%s", uuid_remap[r][1]);
            moved = 1;
            break;
          }
        }
      }
      /* Drop masks whose UUID has no surviving owner */
      bool has_owner = false;
      for (int j = 0; j < dedup_user_count; j++) {
        if (strcmp(dedup_users[j].uuid, m->uuid) == 0) {
          has_owner = true;
          break;
        }
      }
      if (!has_owner) {
        hub_log_debug("[HUB] Dedup: dropped orphaned mask '%s' (%s)\n",
                m->mask, hub_who(state, 'u', m->uuid));
        continue;
      }
      /* Check for duplicate (same uuid+mask already in dedup_masks) */
      bool dup = false;
      for (int j = 0; j < dedup_mask_count; j++) {
        if (strcmp(dedup_masks[j].uuid, m->uuid) == 0 &&
            strcasecmp(dedup_masks[j].mask, m->mask) == 0) {
          /* CL-19: the newer change wins (LWW; a delete beats an add on a
           * tie), last_used is the maximum of both; the later last_used
           * alone must not bring a deleted mask back. */
          time_t lu = m->last_used > dedup_masks[j].last_used ? m->last_used
                                                              : dedup_masks[j].last_used;
          if (m->timestamp > dedup_masks[j].timestamp ||
              (m->timestamp == dedup_masks[j].timestamp && dedup_masks[j].is_active &&
               !m->is_active))
            dedup_masks[j] = *m;
          dedup_masks[j].last_used = lu;
          dup = true;
          break;
        }
      }
      if (!dup && dedup_mask_count < MAX_HUB_USER_MASKS)
        dedup_masks[dedup_mask_count++] = *m;
    }

    bool dedup_changed = dedup_user_count != state->user_record_count ||
                         dedup_mask_count != state->mask_record_count;
    if (dedup_changed) {
      hub_log_info("[HUB] Config dedup: users %d->%d, masks %d->%d\n",
              state->user_record_count, dedup_user_count,
              state->mask_record_count, dedup_mask_count);
      memcpy(state->user_records, dedup_users,
             sizeof(hub_user_record_t) * (size_t)dedup_user_count);
      state->user_record_count = dedup_user_count;
      memcpy(state->mask_records, dedup_masks,
             sizeof(hub_mask_record_t) * (size_t)dedup_mask_count);
      state->mask_record_count = dedup_mask_count;
    }
    /* Drop flag / binding records with no user, then give every user that
     * has none what they could do before flags (admins +a, opers *). */
    int access_before = state->uflag_record_count + state->uchan_record_count;
    hub_access_prune(state);
    bool access_changed = state->uflag_record_count + state->uchan_record_count != access_before;
    access_changed |= hub_access_migrate(state) > 0;
    /* One rewrite for all of it: dedup, access migration, and unparseable user
     * lines or IP-list lines that were dropped or canonicalised. */
    if ((dedup_changed || access_changed || cfg_bad_users > 0 || cfg_acl_fixed > 0) &&
        !hub_config_write(state))
      hub_log_warning("[HUB] Config was changed while loading but could not be saved; "
                      "the changes are in memory only and are redone at the next start\n");
  }
  for (int i = 0; i < state->user_record_count; i++) {
    const hub_user_record_t *u = &state->user_records[i];
    if (u->is_active && !u->has_pubkey)
      hub_log_warning("[HUB] %s '%s' has no public key and cannot authenticate until "
              "given one (admin console: userkey)\n",
              u->type == 'a' ? "Admin" : "Oper", u->name);
  }

  secure_wipe(plaintext, (size_t)plain_len);
  free(plaintext);
  return true;
}
