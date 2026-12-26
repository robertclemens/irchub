#ifndef HUB_H
#define HUB_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>   /* PATH_MAX for hub_state_t.executable_path */
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef IRC_TEST_HOOKS
/* 2.5.7 test hook (hub_clock.c): the testnet steps a hub's wall clock by
 * writing seconds to .irchub.test_clock in its directory.  Every time() of the
 * hub then reads the stepped clock, as an NTP step or a VM resume would. */
time_t hub_test_time(time_t *t);
#define time(t) hub_test_time(t)
#endif

#include "pool_rec.h"   /* N| / S| server pool records (shared with ircbot) */
#include "hub_addr.h"   /* IP literals, [v6]:port text (2.5.5 H4) */
#include "hub_resolve.h" /* peer host-name lookups (2.5.6) */

/* A non-blocking call with nothing to do.  POSIX lets EAGAIN and EWOULDBLOCK
 * differ; where they are one value (Linux) testing both trips -Wlogical-op. */
#if EAGAIN == EWOULDBLOCK
#define IO_WOULD_BLOCK(e) ((e) == EAGAIN)
#else
#define IO_WOULD_BLOCK(e) ((e) == EAGAIN || (e) == EWOULDBLOCK)
#endif

/* FD_ISSET for a descriptor already known to be >= 0.  musl does the macro's
 * index math in unsigned long, which -Wsign-conversion reports at every call;
 * the one conversion is spelled out here. */
static inline bool fd_isset(int fd, const fd_set *set) {
  return FD_ISSET((unsigned)fd, set) != 0;
}

#define HUB_CONFIG_FILE ".irchub.cnf"
#define MAX_CLIENTS 192
#define MAX_BOTS 100
#define MAX_PEERS 10
#define MAX_OPT_FLAGS 32

/* Network option flag letters (synced via the 'opt|' record).
 * Each option is a single [a-zA-Z0-9] character; the active set lives in
 * hub_state_t.opt_flags and replicates to bots in CMD_CONFIG_DATA / sync. */
#define OPT_HUB_ONLY_MUTATIONS 'h'
/* 2.5.7: -setup of the first hub of a NEW network writes opt|h at this stamp,
 * the oldest a stamp can be, so any real admin choice anywhere wins over it.  An
 * upgrade keeps the opt| its config has (none stays none).  opt| is plain LWW in
 * process_peer_sync.  The one exception is network-id adoption
 * (hub_netid_peer_rx): a hub that gives up a network of its own (users or bots,
 * no option stamp) for a peer's sealed id records an explicit clear at stamp 2. */
#define HUB_OPT_DEFAULT_TS 1
static inline bool hub_opt_is_default(const char *flags, long long ts) {
  return ts == HUB_OPT_DEFAULT_TS && flags[0] == OPT_HUB_ONLY_MUTATIONS && flags[1] == '\0';
}
/* Set for the duration of a network upgrade window: config mutations (admin
 * commands + bot deltas) are refused until every node reports success and the
 * verification pass completes, or the run aborts.  Task 6 (upgrade freeze). */
#define OPT_CONFIG_FROZEN 'F'
#define MAX_CHAN 65
#define MAX_NICK 32
/* A nick on the election and request paths stays %XX-escaped ('|' is %7C): up to 39
 * characters (what the bots hold, MAX_MEMBER_NICK - 1), three bytes each, and the NUL.
 * A longer one is refused, never cut. */
#define NICK_ESC_MAX_CHARS 39
#define ESC_NICK_MAX (3 * NICK_ESC_MAX_CHARS + 1)
#define MAX_KEY 31
#define MAX_MASK_LEN 256
#define MAX_PASS 128
#define MAX_BUFFER 16384
#define SALT_SIZE 16 // FIXED: Increased from 8 to 16 bytes (128 bits)
#define GCM_IV_LEN 12
#define GCM_TAG_LEN 16
/* PBKDF2-HMAC-SHA256 rounds for the .irchub.cnf and .irchub.pass keys
 * (OWASP's 2023 figure).  2.5.0 moved both files here from 100k; every
 * release since carries min_from 2.5.0 or later, so only this count is read. */
#define PBKDF2_ITERATIONS 600000
/* A bot that knows admin flags and oper channel bindings (uf| / uc|) says
 * "v|3" at the head of its full CMD_CONFIG_PUSH (docs/passwordless.md §3.4);
 * a push whose v| is below that is refused (record-only pushes carry no v|
 * and are taken).  Mirrored in ircbot/bot.h
 * (BOT_PROTO_VERSION). */
#define BOT_PROTO_USER_FLAGS 3
/* The oldest bot or hub this hub links with (2.5.1 plan D1 / D4): a bot's
 * CMD_BOT_PRESENCE or a direct peer's roster header below it drops the link
 * with a "upgrade it by hand" line.  2.5.2 raised it to 2.5.1 (every node
 * reads only PBKDF2 600k files, reports K|, and has dropped .pass.prev);
 * 2.5.4 to 2.5.3: every node speaks the sequenced link framing, presence v2
 * and the hub roll call, and every bot takes tree deltas; 2.5.5 to 2.5.4:
 * every node speaks the server pool, sync digests, config deltas and
 * request-id channel requests; 2.5.6 to 2.5.5: every hub carries presence
 * detail (G1, caps d) and the network id, every bot sends IRC_LINK field 5;
 * 2.5.7 to 2.5.6: every node writes the config version line and speaks the
 * 2.5.6 wire (the 2.5.6 fallbacks stay until 2.5.8). */
#define MESH_MIN_VERSION "2.5.6"
/* Config version line (docs/plans/2026-12-06_config_version_plan.md): every
 * .irchub.cnf starts "cv|<product>|<writer>|<min_reader>" and config_load checks it
 * before any line is parsed.  CFG_READ_FLOOR is the oldest writer this build
 * reads: the newest MIN_FROM floor below HUB_VERSION, raised with every legacy
 * removal.  CFG_MIN_READER goes into every config this build writes and never
 * exceeds CFG_READ_FLOOR, so a build an upgrade fails back to reads it.
 * CFG_VERSION_LINE_SINCE: the first version that writes the line; a config
 * without one predates it and is refused once the floor reaches it.
 * 2.5.7 keeps CFG_READ_FLOOR at 2.5.5 on purpose: a 2.5.6 node writes the
 * line only with its first config write after it starts (no write at load),
 * so it can still hold a config without one when 2.5.7 replaces it. */
#define CFG_READ_FLOOR "2.5.5"
#define CFG_MIN_READER "2.5.5"
#define CFG_VERSION_LINE_SINCE "2.5.6"
#define CFG_VERSION_MAX 15  /* "NNNNN.NNNNN.NNN" */
/* The line's first field: a config of the other program (renamed or copied)
 * is refused before anything in it is read or written. */
#define CFG_PRODUCT "irchub"
#define CFG_PRODUCT_MAX 6
#define KEY_FP_LEN 19              /* "ab12:cd34:ef56:7890" */
#define HUB_PID_FILE ".irchub.pid"
#define HUB_PASS_FILE ".irchub.pass"
#define HUB_CONFIG_PURGE_DAYS_KEY "purge_days"
#define HUB_LOG_FILE ".irchub.log"
#define HUB_LOG_FILE_SIZE (10 * 1024 * 1024)  // 10MB default; log_size| overrides
/* CMD_ADMIN_SET_LOG_SIZE / log_size| bounds (ircbot's L| takes the same). */
#define HUB_LOG_SIZE_MIN 1024
#define HUB_LOG_SIZE_MAX (1024 * 1024 * 1024)

// Curve25519 key constants
#define ED25519_KEY_LEN    32
#define X25519_KEY_LEN     32
#define ED25519_SIG_LEN    64
#define COMBINED_KEY_LEN   64
#define COMBINED_KEY_B64   88

// Log levels
#define LOG_NONE    0
#define LOG_ERROR   1
#define LOG_WARNING 2
#define LOG_INFO    3
#define LOG_DEBUG   4

/* The log FILE is off by default: a production hub writes nothing to disk
 * until log_level| (or the console's "loglevel file") turns it on.  The
 * in-memory ring the SSH consoles read has its own level. */
#define HUB_DEFAULT_LOG_LEVEL         LOG_NONE
#define HUB_DEFAULT_CONSOLE_LOG_LEVEL LOG_DEBUG

// Rate Limiting Settings
#define MAX_IP_RATE_LIMITS 500
#define MAX_CONNECTIONS_PER_IP 5
#define MAX_FAILED_AUTH_ATTEMPTS 3
#define FAILED_AUTH_BLOCK_DURATION 300  // 5 minutes
#define FAILED_AUTH_RESET_TIME 3600     // 1 hour

/* D1 — churn-based (connect/close flood) throttle. Concurrency + failed-auth
 * limits don't catch a rapid connect/close flood; this sliding window does.
 * More than CHURN_MAX_CONNS new connections from one IP within
 * CHURN_WINDOW_SEC seconds triggers a CHURN_BLOCK_SEC temporary block. */
#define CHURN_WINDOW_SEC 10
#define CHURN_MAX_CONNS  30
#define CHURN_BLOCK_SEC  30

/* 13b — connections not yet authenticated (MaxStartups-style random early
 * drop, `hub set conn startups S:R:F`).  Below S of them every new one is
 * taken; from S, a new one from an unknown address is refused with
 * probability R%, rising linearly to 100% at F.  A known address — a
 * configured peer, a bot in the roster, a bot or peer that authenticated
 * here within KNOWN_IP_MEMORY, a recent console login — skips the gate, and
 * so does the rate-limit table being full of live entries, which refuses
 * an unknown address instead of letting it through untracked. */
#define STARTUPS_DEF_START 20
#define STARTUPS_DEF_RATE  30
#define STARTUPS_DEF_FULL  50
#define STARTUPS_MAX       64     /* the most S or F may be set to (R is a percentage) */
#define MAX_KNOWN_IPS      256
#define KNOWN_IP_MEMORY    86400
#define STARTUP_LOG_EVERY  60     /* one refusal warning per this, with a count */
/* PURGE loop suppression.  A purge is flooded to every peer and forwarded on,
 * so on a big mesh each hub sees many copies, some of them minutes late when
 * peer queues back up.  An id is random and never reused, so it is remembered
 * long and in quantity: with 5 ids for 60 s, a late copy or one pushed out by
 * newer purges was taken as new, re-applied and re-flooded, and a 10-hub
 * mesh kept a dozen purges circulating for good.  An id-less purge (a hub
 * that predates the id) can only be told apart by time, so it keeps the short
 * window — a longer one would swallow a second, deliberate purge now. */
/* The full config push to bots is coalesced: however many updates land in a
 * burst (a mass reconnect sends two per bot, and each reaches every hub), the
 * bots get one push per this many seconds, carrying the latest state. */
#define BOT_CONFIG_PUSH_COALESCE 1
/* A bot's first config on a link waits for its presence (the version says
 * whether it takes the pool's N|/S|/R| lines), at most this many seconds:
 * one full config with the pool instead of a pool-less one plus a delta. */
#define CFG_FIRST_HOLD 2
#define MAX_RECENT_PURGES 64
#define PURGE_DEDUP_WINDOW 3600          // seconds an id'd purge is remembered
#define PURGE_ID_HEX 16                  // PURGE|<cutoff>|<id>: 8 random bytes, hex
#define PURGE_FLOOR_HOLD 600             // s a purge refuses re-creating older tombstones

// OP_FORWARD_REQUEST deduplication — prevents packet storms
#define OP_FORWARD_TTL_SECONDS 60        // Drop forwarded OP requests older than 60s
#define MAX_SEEN_FORWARD_IDS   256       // LRU ring of recently-seen OP forward request IDs
/* The longest key the ring is given: the plan keys ("pb:<driver>:<step>",
 * "pc:<started>:<at>") are built in 96-byte buffers.  A key cut to fit would
 * make two different steps look like one. */
#define SEEN_FORWARD_ID_MAX    96

/* Keepalive traffic (CMD_PING and the PONG it draws) is pure noise in the hub
 * log: with every bot and peer exchanging one a minute it buries the lines
 * that matter.  true = never log it; false = log it like any other frame.
 * Only the logging is suppressed -- the keepalives themselves still run.
 * Mirrors HIDEPINGPONG in ircbot/bot.h. */
#define HIDEPINGPONG true

/* This hub's version, reported in the bots tree beside each hub node and the
 * one every upgrade comparison is made against.  Keep in step with VERSION in
 * the Makefile; -D-overridable so a release build can stamp its own version
 * without editing the tree (mirrors BOT_VERSION in ircbot/bot.h). */
#ifndef HUB_VERSION
#define HUB_VERSION "2.5.7"
#endif

/* Signed-release channel for the hub (irchub-releases).  Same Ed25519 key as
 * ircbot's BOT_UPDATE_PUBKEY_B64: one key signs both repos.  All of these are
 * -D-overridable.  A run never names a base: every node reads its own root,
 * the only one its pinned key can verify, so a different release site means
 * a different build.  Only a -DIRC_TEST_HOOKS build (the testnet's) reads the
 * IRCHUB_UPDATE_BASE / _PUBKEY / IRCHUB_BOT_RELEASE_BASE env overrides; see
 * hub_update.c.
 * An empty pubkey DISABLES hub updates (fail-closed).
 *
 * HUB_UPDATE_BASE is the tree ROOT; one variant subdirectory below it holds
 * that build's manifest.  Keeping the root separate is what lets a
 * hub-orchestrated upgrade flip a hub between the C and Rust builds, exactly
 * as it does for a bot: hub_update_commit() appends the variant it was told
 * to install.  Mirrors BOT_UPDATE_BASE in ircbot/bot.h. */
#ifndef HUB_UPDATE_BASE
#define HUB_UPDATE_BASE                                                        \
  "https://raw.githubusercontent.com/robertclemens/irchub-releases/main/"      \
  "irchub"
#endif
/* The variant THIS build is.  The Rust hub answers "rs". */
/* The bots' release tree ROOT (ircbot-releases), for the admin console release
 * list and for walking a bot up via the roll-up.  Mirrors BOT_UPDATE_BASE in
 * ircbot/bot.h; a run's own bot base, when an admin names one, wins. */
#ifndef HUB_BOT_RELEASE_BASE
#define HUB_BOT_RELEASE_BASE                                                   \
  "https://raw.githubusercontent.com/robertclemens/ircbot-releases/main/"      \
  "ircbot"
#endif
#ifndef HUB_UPDATE_VARIANT
#define HUB_UPDATE_VARIANT "c"
#endif
#ifndef HUB_UPDATE_URL
#define HUB_UPDATE_URL HUB_UPDATE_BASE "/" HUB_UPDATE_VARIANT "/releases.txt"
#endif
/* Detached Ed25519 signature over releases.txt (raw 64-byte sig, base64). */
#ifndef HUB_UPDATE_SIG_URL
#define HUB_UPDATE_SIG_URL HUB_UPDATE_BASE "/" HUB_UPDATE_VARIANT "/releases.sig"
#endif
#ifndef HUB_UPDATE_PUBKEY_B64
#define HUB_UPDATE_PUBKEY_B64 "qkXMh/F8TC+cnKuIwrP5TJIynfrLBD+MDUwvkyh9lBU="
#endif
/* Hand-off note written just before a hub-driven upgrade execs the new binary:
 * the restarted process has no memory of the run that replaced it, so it reads
 * the upgrade id from here and answers CMD_UPGRADE_RESULT. */
#define HUB_UPGRADE_MARKER_FILE ".irchub.upgrade"
/* Retained previous binary/config, kept (not deleted) after an upgrade so
 * CMD_UPGRADE_ABORT can put this hub back. */
#define HUB_UPGRADE_PREV_SUFFIX ".prev"
/* How long an upgrade's leftovers stay (<exe>.prev, .irchub.cnf.prev — what
 * upgrade abort and the failback restore — and any .upgrade.stage.old.*): from
 * the newest of them, then hub_update_tidy_tick removes them once no upgrade is
 * running here.  Shown in hub stats as the "tidy" timer while any exists. */
#define HUB_UPGRADE_TIDY_SECS (7 * 86400)
/* The upgrade script's startup watchdog: how long the new build's daemon has
 * to be up and alive before the script keeps it (see write_upgrade_script). */
#define UPGRADE_WATCH_SECS 20
/* The generated installer, written 0700 and exec'd once the old process has
 * let go of its pid lock. */
#define HUB_UPGRADE_SCRIPT "hub_upgrade.sh"
/* Ceilings on what the updater will pull down.  A manifest is a few KB and an
 * unbounded realloc loop against a hostile or broken server is a
 * memory-exhaustion hole; the archive cap is enforced by libcurl itself. */
#define HUB_UPDATE_MAX_MANIFEST (1024 * 1024)
#define HUB_UPDATE_MAX_ARCHIVE (256L * 1024 * 1024)
#define HUB_UPDATE_FETCH_TIMEOUT 300L
/* Per-transfer budget for manifest reads made from the event loop (PREPARE
 * answers, the admin console release list): the hub serves nothing meanwhile. */
#define HUB_UPDATE_QUICK_TIMEOUT 8L
/* The failback's limits, in seconds (see FAILBACK_BODY).  A source build's limit
 * and the confirm window are the reliability plan's agreed values. */
#define UPGRADE_INSTALL_SECS    120
#define UPGRADE_BUILD_SECS      1800
#define UPGRADE_CONFIRM_SECS    300
#define UPGRADE_FAILBACK_EXPIRY 1800
#define UPGRADE_STAGE_BEAT   20    /* a node says it is staging this often */
#define UPGRADE_STAGE_SILENCE 90   /* a node silent this long has left the run */
#define UPGRADE_STAGE_GATE   180   /* a prebuilt's stage limit */
#define UPGRADE_CLASS_RECORDS 5    /* how far back a node's history is read */
#define UPGRADE_SLOW_RESTART 120   /* slower than this usually: a slow host */
#define UPGRADE_STAGE_FLOOR  60    /* the least a known prebuilt stage gets */
#define UPGRADE_BUILD_FLOOR  300   /* the least a known source build gets */
#define UPGRADE_STOP_PERCENT 25    /* more than this share failing stops everything */
#define UPGRADE_SWAP_BACK    90    /* a staged node must be back by now */
#define UPGRADE_STAGE_KEEP   UPGRADE_PREPARE_MAX /* a stage no COMMIT came for is removed: kept as long as
                                    * its PREPARE can still be committed (M-12) */
#define CRON_STATUS_MAX     31   /* yes, silent, manual, no, busy, failed:<why> */
#define CRON_HELPER_TIMEOUT 60   /* a crontab edit that takes longer is killed */
#define CRON_CHECK_SECS     3600 /* how often a node looks at its line */
#define CRON_SILENT_SECS    900  /* no stamp for this long: no cron daemon */
/* Every node of one account edits its one crontab under one lock: a helper that
 * cannot get it exits CRON_RC_BUSY and is run again this soon, spread by pid so
 * a queue of nodes does not meet again at the same second. */
#define CRON_RC_BUSY        5
#define CRON_BUSY_RETRY_MIN 10
#define CRON_BUSY_RETRY_SPAN 21  /* 10..30 s */
/* What preflight asks of the disk, in bytes.  A build's own needs come from the
 * manifest's size column; these cover what it cannot say. */
#define UPGRADE_SPACE_MARGIN      (16ULL * 1024 * 1024)
#define UPGRADE_SPACE_BIN_DEFAULT (64ULL * 1024 * 1024)   /* no size column     */
#define UPGRADE_SPACE_BUILD_C     (256ULL * 1024 * 1024)  /* objects, make      */
#define UPGRADE_SPACE_BUILD_RS    (1536ULL * 1024 * 1024) /* cargo's target dir */
#define UPGRADE_MIN_INODES        64

// Timeout Settings
#define PING_INTERVAL 60
#define CLIENT_TIMEOUT 180
#define CONNECT_TIMEOUT 5

/* D4 — pre-authentication handshake timeout. An accepted connection that has
 * not authenticated within this window is dropped, freeing its MAX_CLIENTS
 * slot far sooner than CLIENT_TIMEOUT (180s). Outbound CLIENT_HUB peers are
 * exempt (they are trusted, operator-configured endpoints). */
#define PREAUTH_TIMEOUT_SEC 10

/* 2.5.7 (HC-1): a bot's first frame is its uuid (BOT_UUID_TEXT_LEN, the
 * legacy frame) or uuid || nonce(BOT_AUTH_NONCE_LEN) (BOT_AUTH_V2_FRAME_LEN):
 * the v2 challenge signature, the bot's answer and the session KDF cover the
 * nonce (handle_bot_authentication). */
#define BOT_UUID_TEXT_LEN 36
#define BOT_AUTH_NONCE_LEN 32
#define BOT_AUTH_V2_FRAME_LEN (BOT_UUID_TEXT_LEN + BOT_AUTH_NONCE_LEN)

/* 2.5.7 (HC-5): a bot or peer link that has not both seen the other side's
 * CMD_LINK_SEQ "offer" and its "go" for ours this long after authentication
 * is dropped (client scan and every received frame). */
#define LINK_SEQ_DEADLINE 15


/* D2 — two-tier client buffers. Unauthenticated clients get a small buffer
 * (enough for the handshake); it is grown to MAX_BUFFER on successful auth.
 * This keeps the unauthenticated footprint ~8KB instead of ~33KB. */
#define PREAUTH_BUF_SIZE 4096
#define PEER_RECONNECT_INTERVAL 120

// Protocol Commands
#define CMD_PING 0x01
#define CMD_CONFIG_PUSH 0x02
#define CMD_CONFIG_PULL 0x03
#define CMD_CONFIG_DATA 0x04
#define CMD_UPDATE_PUBKEY 0x05
#define CMD_PEER_SYNC 0x06
#define CMD_MESH_STATE 0x07
#define CMD_SYNC_REQUEST 0x08  // Hub -> Hub: request peer to immediately send its full sync
/* 0x09 was CMD_INVITE_REQUEST (a bot asking every bot to invite a nick, flooded
 * as invite| sync lines); removed in 2.5.3, the channel-request election does
 * invites.  Never reuse the value. */

#define CMD_ADMIN_AUTH 0x10
#define CMD_ADMIN_LIST_FULL 0x11
/* 0x12 / 0x16 / 0x17 (ADD / GET_PENDING / APPROVE) are retired with bot
 * pending/approve/authorize: bot add is the only way in.  Never reuse. */
#define CMD_ADMIN_ADD 0x12 // RETIRED
#define CMD_ADMIN_DEL 0x13
#define CMD_ADMIN_REGEN_KEYS 0x14
#define CMD_ADMIN_LIST_SUMMARY 0x15
#define CMD_ADMIN_GET_PENDING 0x16 // RETIRED
#define CMD_ADMIN_APPROVE 0x17 // RETIRED
#define CMD_ADMIN_ADD_PEER 0x18
#define CMD_ADMIN_LIST_PEERS 0x19
#define CMD_ADMIN_DEL_PEER 0x1A
#define CMD_ADMIN_GET_PUBKEY 0x1B
/* 0x1C / 0x1D (SET/GET_PRIVKEY) are retired with hub_admin: the hub key never
 * leaves the hub, a backup is a copy of .irchub.cnf.  Never reuse the values. */
#define CMD_ADMIN_SET_PRIVKEY 0x1C // RETIRED
#define CMD_ADMIN_GET_PRIVKEY 0x1D // RETIRED
#define CMD_ADMIN_SET_PUBKEY 0x1E
#define CMD_ADMIN_SYNC_MESH 0x1F
#define CMD_ADMIN_CREATE_BOT 0x32     // 50 decimal
#define CMD_ADMIN_REKEY_BOT 0x20      // Generate new bot keypair
/* 0x21 was CMD_ADMIN_DISCONNECT_BOT (`bot kick`, home hub only); retired in
 * 2.5.5 for `bot move <bot> hub` (CMD_ADMIN_BOT_MOVE, any hub).  Reserved. */
#define CMD_ADMIN_BOT_STATUS 0x22     // Get bot connection info
#define CMD_BOT_KEY_UPDATE 0x40       // Hub -> Bot: New private key update

// Global Config Management Commands
#define CMD_ADMIN_LIST_CHANNELS 0x23  // List all channels
#define CMD_ADMIN_ADD_CHANNEL 0x24    // Add channel
#define CMD_ADMIN_DEL_CHANNEL 0x25    // Remove channel
#define CMD_ADMIN_LIST_MASKS 0x26     // List admin masks
#define CMD_ADMIN_ADD_MASK 0x27       // Add admin mask
#define CMD_ADMIN_DEL_MASK 0x2B       // Remove admin mask
#define CMD_ADMIN_LIST_OPERS 0x2C     // List oper masks
#define CMD_ADMIN_ADD_OPER 0x2D       // Add oper mask
#define CMD_ADMIN_DEL_OPER 0x2E       // Remove oper mask
/* 0x2F (SET_ADMIN_PASS) and 0x30 (SET_BOT_PASS) are retired — passwordless.
 * Kept as names so the hub can answer "retired"; never reuse the values. */
#define CMD_ADMIN_SET_ADMIN_PASS 0x2F // RETIRED
#define CMD_ADMIN_SET_BOT_PASS 0x30   // RETIRED
#define CMD_ADMIN_OP_USER 0x31        // Op a user in a channel

// Bot-to-Bot Op Commands (via Hub)
/* 0x28-0x2A (CMD_OP_REQUEST / _GRANT / _FAILED) and 0x33-0x35
 * (CMD_OP_FORWARD_REQUEST / _GRANT / _FAILED) were the pre-election op path: a
 * bot naming another bot to op it, routed hub to hub.  The channel-request
 * election (CMD_CHAN_REQUEST op) replaced it in 2.5.4; removed in 2.5.5.
 * Never reuse the values. */
/* 0x42 was CMD_PEER_REKEY_BOT (a peer-forwarded bot rekey, never sent: bot keys
 * are per bot and rekey is bot-local); its reject-only handler went in 2.5.5.
 * Never reuse the value. */
#define CMD_BOT_RELAY 0x50  // Bot -> Hub: relay encrypted bot command to target bot by UUID
#define CMD_BOT_MSG   0x51  // Hub -> Bot: relayed encrypted bot command payload

// Tombstone Purge Commands
#define CMD_ADMIN_PURGE_TOMBSTONES 0x36 // Purge tombstoned entries (payload: days or "immediate")
#define CMD_ADMIN_SET_PURGE_DAYS 0x41   // Configure automatic purge (payload: days, 0=disabled)

// Bind IP and IP Access Control Commands
#define CMD_ADMIN_SET_BIND_IP 0x37
#define CMD_ADMIN_LIST_ALLOWLIST 0x38
#define CMD_ADMIN_ADD_ALLOWLIST 0x39
#define CMD_ADMIN_DEL_ALLOWLIST 0x3A
#define CMD_ADMIN_LIST_DENYLIST 0x3B
#define CMD_ADMIN_ADD_DENYLIST 0x3C
#define CMD_ADMIN_DEL_DENYLIST 0x3D
#define CMD_ADMIN_SET_HUB_NAME 0x3E
#define CMD_ADMIN_SET_BIND_PORT 0x3F
#define CMD_ADMIN_SET_LOG_LEVEL 0x43    // Set log level (payload: level 0-4)
#define CMD_ADMIN_SET_LOG_SIZE  0x44    // Set log size limit (payload: size in bytes)
#define CMD_BOT_DELTA           0x45    // Bot -> Hub: single-key change (mesh.md Phase 4)

// Named Admin/Oper/Usermask Commands (v2)
#define CMD_ADMIN_ADD_ADMIN      0x46   // Create admin record + first mask (payload: name|pubkey_b64|mask|access)
#define CMD_ADMIN_DEL_ADMIN      0x47   // Soft-delete admin + all its m| lines (payload: name)
#define CMD_ADMIN_ADD_OPER_RECORD 0x48  // Create oper record + first mask (payload: name|pubkey_b64|mask|access)
#define CMD_ADMIN_DEL_OPER_RECORD 0x49  // Soft-delete oper + all its m| lines (payload: name)
#define CMD_ADMIN_ADD_USERMASK   0x4A   // Add mask to admin or oper by name (payload: name|mask)
#define CMD_ADMIN_DEL_USERMASK   0x4B   // Soft-delete one mask for named user (payload: name|mask)
#define CMD_ADMIN_SET_USERPASS   0x4C   // RETIRED (passwordless); never reuse
#define CMD_ADMIN_MATCH          0x4D   // Query all records for user or * (payload: name or *)
#define CMD_ADMIN_LIST_ADMINS    0x4E   // List all admin records
#define CMD_ADMIN_LIST_OPERS_V2  0x4F   // List all oper records
#define CMD_ADMIN_SET_PEER_PUBKEY 0x52  // Set/replace pubkey on existing peer (payload: UUID:PUBKEY_B64)
#define CMD_ADMIN_SET_OPT_FLAGS   0x53  // Set network opt flag string (payload: <letters>)
#define CMD_ADMIN_GET_OPT_FLAGS   0x54  // Get current network opt flag string
#define CMD_ADMIN_SET_USERKEY     0x55  // Replace a user's public key (payload: name|pubkey_b64)

/* ---- Bot presence (the 'bots' tree) --------------------------------------
 * Deliberately OUTSIDE the config store.  Version / IRC server / uptime are
 * volatile runtime facts: parking them in the LWW config would persist them to
 * disk, replicate them with tombstones, drag them through the purge policy and
 * leave a dead hub's bots reading "online, uptime 40d" forever.  They also do
 * not belong in the per-bot ingest whitelist {t,n,h,pub,seen,d,hl} -- that bound
 * is what makes the payload ceilings above provable, and it stays untouched.
 *
 * So presence rides its own gossip: every hub reports the bots currently
 * connected to IT, peers hold that in memory only, and an entry nobody has
 * refreshed within BOT_ROSTER_TTL is simply dropped.  Nothing to tombstone,
 * nothing to purge, and a hub that dies ages out of the tree on its own.
 * Identity (nick, last-seen) still comes from the persisted config -- read
 * only -- so disconnected bots can still be listed with a real timestamp. */
#define CMD_BOT_PRESENCE 0x56  // Bot -> Hub: version|server|started|variant (volatile)
#define CMD_BOT_ROSTER   0x57  // retired 2.5.6 (read as a no-op; reserve in 2.5.7)
#define CMD_BOT_TREE     0x58  // Hub -> Bot: rendered tree rows (volatile)

/* ---- Channel-access requests (op / unban / invite / key) -----------------
 * A bot locked out of a managed channel (474 banned, 473 invite-only, 475 bad
 * key), or not opped, asks its hub; the channel-request election below picks
 * one bot to act, and CMD_USER_CHAN_RESULT answers the request id.  A `key`
 * answer comes back as CMD_CHAN_REPLY (routed home hub to hub as
 * CMD_CHAN_FWD_REPLY).
 *
 * The requesting bot supplies only `kind|channel|rid`.  The hub fills in the
 * requester's nick and hostmask from its own `n`/`h` records for that
 * authenticated UUID, so a bot can neither request an unban for a mask that
 * is not its own nor have a third party invited.  Mirrors ircbot/bot.h.
 * 0x5A (CMD_CHAN_ACTION, a blind fan-out to every bot) and 0x5C
 * (CMD_CHAN_FWD_REQUEST, its hub to hub flood) were removed in 2.5.5; never
 * reuse the values. */
#define CMD_CHAN_REQUEST 0x59 // Bot -> Hub: kind|channel|rid
#define CMD_CHAN_REPLY   0x5B // Bot <-> Hub: id|kind|chan|status|data
#define CMD_CHAN_FWD_REPLY   0x5D // Hub -> Hub: route a reply home

/* ---- Channel-request election (docs/plans/2026-10-07_chan_election_plan.md)
 * One bot acts, not every bot that could.  The hub asks its own bots whether
 * they can (PROBE -> PROBE_ACK, answered at once from the bot's own state),
 * hands the action to ONE ready bot picked at random (DO -> DONE), and moves
 * on to the next ready bot when that one fails.  With nobody ready here the
 * origin floods the question to the mesh (ELECT_FWD), each hub probes its own
 * bots and answers ELECT_ACK back along the path, and the origin hands it to
 * one hub with a ready bot (ELECT_DO -> ELECT_DONE, along the same path).
 * A bot that has not answered when CHAN_ELECT_PROBE_WAIT runs out counts as
 * a no ("no answer"): every bot the mesh admits answers probes, so it is
 * never sent a blind old-style CMD_OP_GRANT / CMD_CHAN_ACTION (that skipped
 * +bitch).  Mirrors ircbot/bot.h and irchub.rs consts.rs.
 *   PROBE      hub->bot  eid|kind|channel
 *   PROBE_ACK  bot->hub  eid|1| or eid|0|reason
 *   DO         hub->bot  eid|kind|channel|requester|nick|hostmask
 *   DONE       bot->hub  eid|ok|detail or eid|fail|detail
 *   ELECT_FWD  hub->hub  eid|origin_hub|kind|channel|requester|nick|hostmask|origin_ts
 *   ELECT_ACK  hub->hub  eid|hub_uuid|hub_name|asked|ready|0 (the last field
 *              is a reserved slot, always 0 and never read)
 *   ELECT_DO   hub->hub  eid|hub_uuid|elect
 *   ELECT_DONE hub->hub  eid|hub_uuid|hub_name|bot_uuid|bot_nick|status|detail
 *   ELECT_END  hub->hub  eid  (2.5.4: the origin's election is over; every
 *              hub frees its copy and passes it on once)
 * A batched own-op election (2.5.4, docs/plans/2026-11-24_elect_batch_plan.md)
 * serves several bots' own op at once: DO / DONE ids are <eid>.<target bot
 * uuid>, ELECT_DO adds a 4th field "uuid,uuid,..." (the targets still
 * waiting), the picked hub sends ELECT_DONE <eid>.<uuid> per target and then
 * one plain ELECT_DONE (ok: all served, fail: some left).
 * kind = op / invite / unban / key / mode / kick / ban; requester = a bot
 * uuid, or ADMIN.  kick: nick = the target, hostmask = the reason (may be
 * empty).  ban: hostmask = the mask, nick empty on the hubs and "*" in DO
 * (the bot's DO parser needs a field there). */
#define CMD_CHAN_PROBE       0x6D
#define CMD_CHAN_PROBE_ACK   0x6E
#define CMD_CHAN_DO          0x6F
#define CMD_CHAN_DONE        0x70
#define CMD_CHAN_ELECT_FWD   0x71
#define CMD_CHAN_ELECT_ACK   0x72
#define CMD_CHAN_ELECT_DO    0x73
#define CMD_CHAN_ELECT_DONE  0x74
#define CMD_CHAN_ELECT_END   0x99
/* 2.5.4 `channel who` (docs/plans/2026-11-21_channel_who_plan.md): election
 * kind "who" -- any bot in the channel whose WHO list is complete answers,
 * ops not needed.  The picked bot sends its view as CHAN_WHO chunks ahead of
 * DONE; relay hubs pass them up the election path like ELECT_DONE; the origin
 * joins them (CHAN_WHO_MAX, heap, freed with the election) and answers the
 * console channel.who.  Admin -> hub uses the same opcode, payload "#chan".
 *   CHAN_WHO  bot->hub, hub->hub  eid|seq|more|<body chunk>
 * Body (split anywhere; ircbot/bot.h has the lines): t| B| T| M| K| C| N|.
 * A 2.5.3 bot answers the probe "unknown request" and a 2.5.3 hub drops the
 * ELECT_FWD, so old nodes take no part.  Mirrors ircbot/bot.h, consts.rs. */
#define CMD_CHAN_WHO         0x95
/* Server pool (2.5.4, docs/plans/2026-10-29_server_pool_plan.md §4).  Bot ->
 * hub, sent only to a hub that gave the link an N| (so never to 2.5.3):
 *   <entry_uuid>|<kind>|<network>|<server>   kind ok / wrongnet / unverified
 * hub_pool.c: ok names an unlearned network; wrongnet/unverified from
 * POOL_STRIKES_NEEDED distinct bots (or the only bot) flags the entry.  Hub ->
 * hub a new strike is forwarded and passed on:
 *   <bot_uuid>|<entry_uuid>|<kind>|<network>|<server> */
#define CMD_SERVER_REPORT    0x86
/* Bot -> hub, volatile, gated like CMD_SERVER_REPORT:
 *   net|entry|link|network|why (link: connecting/up/down/idle).
 * Entry may be empty or "-", and network and why may be empty, "-" or
 * omitted (unknown network or no reason).
 * Gossiped hub <-> hub as a roster i| line after the bot's b| row (2.5.3 hubs
 * skip unknown roster tags). */
#define CMD_BOT_IRC_LINK     0x96
/* 0x85: reserved (an unreleased load view, replaced by the R| order). */
#define POOL_VIEW_LINE_MAX   (POOL_UUID_LEN + 32)
#define POOL_LINK_WORD_MAX   11
/* CMD_BOT_IRC_LINK field 5 (2.5.5): why a bot's up link is off the first
 * server of its order (hub_pool_link_why_ok); volatile, never stored. */
#define POOL_LINK_WHY_MAX 12
/* CMD_BOT_CHAN_STATE (bot show's channels line): comma-separated tokens, one
 * per managed channel: `@#a` opped, `%#a` halfop, `+#a` voiced, `#a` in,
 * `-#a:<why>` out (CHAN_STATE_WHYS), a final `~N` = N more that did not fit.
 * Validated whole (hub_chan_state_ok); carried in the roster as `j|`. */
#define CHAN_STATE_MAX       1024
#define CHAN_STATE_WHYS      "joining banned invite key full disabled kicked gate noirc"
#define CHAN_WHO_MAX         32768  /* joined body: 500 nicks + topic + key  */
#define CHAN_WHO_TOPIC_MAX   512    /* the bots keep a topic to this          */
#define CMD_ADMIN_INVITE_USER 0x75 // Admin: invite a user (nick|#chan)

/* ---- Modes, settings, bans, flood protection (docs/modes.md, 2.4.5) ------
 * Mirrors ircbot/bot.h and irchub.rs/ircbot.rs consts.rs.
 *   CMD_ADMIN_CHAN_MODE  console->hub  #chan (view) | #chan|<modes>|<arg>... | #chan|-
 *   CMD_ADMIN_CHAN_SET   console->hub  <#chan|default> | <#chan|default>|<tok>|<tok>...
 *   CMD_ADMIN_BAN        console->hub  list|<#c|*|""> | add|<#c|*>|<mask>|<min|perm>|<sticky 0/1>|<reason>
 *                                      | del|<#c|*>|<mask>
 *   CMD_ADMIN_NET_SET    console->hub  "" | flood|<cmd|msg|ctcp>|<N:S|off|default> | ignoretime|<min|default> | sendq|<B:I|default>
 *   CMD_ADMIN_SET_SSH    console->hub  "" | <name>|<value|default> | conn|<name>|<value>
 *   CMD_CHAN_EVENT       bot->hub      #chan|<action>|<target>|<detail>   (D42)
 * CMD_CHAN_EVENT: action is deop reop kick ban unban moderevert limit
 * floodtrip ignore; target (nick or mask) <= CHAN_EVENT_TARGET_MAX bytes,
 * detail <= CHAN_EVENT_DETAIL_MAX, no control characters.  The hub checks the
 * bounds, rate-limits per bot connection (CHAN_EVENT_MAX_PER_WINDOW per
 * CHAN_EVENT_WINDOW seconds, the rest dropped) and writes one info line to
 * its log ring, "chan #c <action> <target> by <botname>: <detail>".  Hub
 * local: never stored, never forwarded to peers or other bots. */
#define CMD_ADMIN_CHAN_MODE 0x76
#define CMD_ADMIN_CHAN_SET  0x77
#define CMD_ADMIN_BAN       0x78
#define CMD_ADMIN_NET_SET   0x79
#define CMD_ADMIN_SET_SSH   0x7A
#define CMD_CHAN_EVENT      0x7B
/* Admin flags / oper channel bindings from the console (user_flags plan §4.1):
 *   CMD_ADMIN_USER_ACCESS console->hub  flags|<name>|<+x-y|letters>
 *                                       chan|add|<name>|<#chan|*>
 *                                       chan|del|<name>|<#chan|*>
 * Answers user.flags / user.chan.  Internal (console only), never on the
 * network; the number is reserved in ircbot/bot.h. */
#define CMD_ADMIN_USER_ACCESS 0x7C
/* A person's channel request from a bot (user_flags plan §5):
 *   CMD_USER_CHAN_REQUEST bot->hub  rid|kind|#chan|user_uuid|nick|nick!user@host
 *   CMD_USER_CHAN_RESULT  hub->bot  rid|ok|detail  or  rid|fail|detail
 * kind = op / invite / unban.  The bot sends it when it cannot act itself;
 * the hub re-checks the user's rights (admin +c, or oper bound to the
 * channel) and runs the channel-request election with the person as the
 * target.  Mirrored in ircbot/bot.h. */
#define CMD_USER_CHAN_REQUEST 0x7D
#define CMD_USER_CHAN_RESULT  0x7E
/* Revoked bots (docs/plans/2026-10-17_bot_revoke_plan.md).  A deleted bot's
 * uuid and key stay on a permanent revoke list; when it connects it is told
 * to wipe its config and exit:
 *   CMD_BOT_RETIRE       hub->bot  empty; in session a sealed frame, in the
 *                                  handshake the 1-byte sealed ACK is 0x7F
 *   CMD_BOT_RETIRE_ACK   bot->hub  "1" config wiped, "0" wipe failed
 *   CMD_ADMIN_LIST_REVOKED console->hub  bot revoked
 * Mirrored in ircbot/bot.h. */
#define CMD_BOT_RETIRE        0x7F
#define CMD_BOT_RETIRE_ACK    0x80
#define CMD_ADMIN_LIST_REVOKED 0x81
/* hub del's preview (docs/plans/2026-10-18_hub_del_refs_plan.md): console ->
 * hub "<uuid|name>"; the reply names the hubs that link to it and the bots
 * whose hl| list holds it. */
#define CMD_ADMIN_PEER_REFS    0x82
/* Review 6: link framing with a sequence (bot<->hub and hub<->hub).  After a
 * link authenticates each side sends "offer"; the side that sees the other's
 * offer answers "go", and every frame it seals after its go carries
 * HUB_LINK_AAD_LEN bytes of AAD: "LNK1" || direction || 64-bit counter (big
 * endian, from 0, not sent).  The counter makes a replayed or reordered
 * frame fail its tag, the direction byte a reflected one (H hub->bot, B
 * bot->hub; between hubs L from the lower uuid, G from the greater).  A
 * node that names its version without having offered is dropped (a stripped
 * offer): every node the mesh admits (MESH_MIN_VERSION) offers. */
#define CMD_LINK_SEQ           0x83
/* channel kick (2.5.3): console -> hub "nick|#chan|reason"; one elected bot
 * kicks (CMD_CHAN_PROBE kind "kick", the reason riding the hostmask slot). */
#define CMD_ADMIN_KICK_USER    0x84
/* Hub<->hub: "R|<body>" one upgrade history record, "D|keep|id:rev:started,..."
 * what the sender holds.  See hub_uhist.c. */
#define CMD_UPGRADE_HISTORY    0x87
#define CMD_UPGRADE_STAGE      0x88  /* Hub -> all: id, get the build ready while the old one runs */
#define CMD_UPGRADE_PROGRESS   0x89  /* node -> Hub: id|uuid|phase|code|note */
#define CMD_UPGRADE_PLAN       0x8A  /* Hub <-> Hub: P|plan, D|started|rev, B|started|rev|ts, C|started|ts */
#define CMD_CRON_SET           0x8B  /* Hub -> Bot: on|off, its production crontab line */

/* ---- Hub roll call (the upgrade gates) ----------------------------------
 * An upgrade starts, and each step of a multi-step plan starts, only with every
 * hub present.  The gossip that says which hubs are linked is second-hand and,
 * with damped event gossip, up to 30 s old: a hub that has just died can still
 * look linked (nightly 2026-11-06, test_95 "hub5 down").  So the gate asks the
 * hubs themselves.  The asking hub floods ROLLCALL to its peers; each hub passes
 * it on (once: the shared seen_forwards ring), remembers the link it arrived on,
 * and answers ROLLCALL_ACK back down that link; a relay routes every ACK of that
 * roll call the same way.  A hub that has not answered within ROLLCALL_WAIT is
 * missing.  An unanswered ACK can only make the gate refuse, never pass it.
 *   ROLLCALL      hub->hub  rid|origin_uuid|origin_ts
 *   ROLLCALL_ACK  hub->hub  rid|hub_uuid
 * Hub <-> hub only.  Every hub the mesh admits answers (MESH_MIN_VERSION
 * 2.5.3 and later), so no hub announces it. */
#define CMD_HUB_ROLLCALL       0x8C
#define CMD_HUB_ROLLCALL_ACK   0x8D
/* Presence v2 (docs/plans/2026-11-14_presence_v2_plan.md, phase 1): one
 * versioned record per hub.  Hub <-> Hub only, text payload, one frame each:
 *   S|origin|epoch|seq|ttl|caps|links|bots   record (ttl 0 = this peer only)
 *   G|origin:epoch:seq,...  W|...            digest (W asks for a G back)
 *   R|origin                                 pull: answer S ttl 0
 * Unknown tags are ignored (later phases add D/H).  hub_presence2.c. */
#define CMD_PRESENCE2          0x8E
/* Phase 5 (presence v2 K): the bots tree is pushed to bots as row deltas, not
 * the whole tree, with the new tree's hash in each; a bot whose hash mismatches
 * pulls the whole tree.  The 300 s whole-tree refresh stays. */
#define CMD_BOT_TREE_DELTA     0x8F  /* Hub -> Bot: <seq>|<fnv64> + +/- row ops */
#define CMD_BOT_TREE_PULL      0x90  /* Bot -> Hub: send me the whole tree      */
/* 2.5.4: a bot's config as a line edit of the text it holds (cfg_delta.h):
 * "<base sha256>|<new sha256>\n" + =n / -n / +line ops.  The bot rebuilds the
 * full text, checks both hashes and runs its full-config apply on it; any
 * doubt is a CMD_CONFIG_PULL, answered with a full CMD_CONFIG_DATA. */
#define CMD_CONFIG_DELTA       0x91  /* Hub -> Bot: config text delta           */
/* `bot resync <nick|uuid|all>`: every hub queues a full config push to the
 * named bot (or all of its bots), whatever they hold.  Hub <-> hub flood
 * "<id>|<ts>|<bot uuid or *>", deduplicated by id (op_forward_seen) and
 * dropped past CFG_RESYNC_TTL; the admin request carries the bot alone. */
#define CMD_CFG_RESYNC         0x92  /* Hub <-> Hub: resync one bot or all      */
#define CMD_ADMIN_BOT_RESYNC   0x93  /* Admin -> Hub: "<nick|uuid|all>"         */
/* `server rebalance force` (2.5.4): move one bot onto the first server of its
 * order.  Hub <-> hub flood "<id>|<ts>|<bot uuid>" (deduplicated by id,
 * dropped past CFG_RESYNC_TTL, only to peers that take the pool); the bot's
 * own hub sends it the frame with its own uuid, and the bot reconnects
 * there unless it is on it already. */
#define CMD_BOT_MOVE           0x98  /* Hub <-> Hub, Hub -> Bot                 */
#define CMD_BOT_CHAN_STATE     0x9A  /* Bot -> Hub: its channels (bot show)      */
#define CMD_BOT_HUB_MOVE       0x9B  /* Hub -> Bot: dial this pinned hub next    */
#define CMD_ADMIN_BOT_MOVE     0x9C  /* console: bot move <bot> hub [<to>]|server <to> */
/* 2.5.5 `bot move` from any hub (plan H2).  A console hub the bot is not on
 * floods "<id>|<ts>|<origin hub uuid>|<admin uuid>|<bot uuid>|<kind>|<to>"
 * (deduplicated by id, dropped past CFG_RESYNC_TTL, only to 2.5.5 peers).
 * The bot's home hub re-checks the admin's +b from its own copy of the user
 * record, acts, and floods "<id>|<origin hub uuid>|<reply text>" back; the
 * origin hands the reply to the console that asked (BOT_MOVE_WAIT s, else
 * bot.no_answer).  kind hub with an empty <to> drops the bot's link (the old
 * `bot kick`; CMD_ADMIN_DISCONNECT_BOT 0x21 is retired and reserved). */
#define CMD_BOT_MOVE_REQ       0x9D  /* Hub <-> Hub flood                        */
#define CMD_BOT_MOVE_ANS       0x9E  /* Hub <-> Hub flood back to the origin     */
#define CMD_ADMIN_ACL_UNBLOCK  0x9F  /* console: acl unblock <ip> (2.5.5)        */
/* 2.5.5 network id (docs/plans/2026-11-28_network_id_plan.md, hub_netid.c).
 * CMD_PEER_NETID: "<hex>|<P|S>|<fp>/<uuid>/<ts>,..." -- the first frame both
 * ends of a peer link send, and again on any change.  CMD_NET_ID: "<hex>|<P|S>"
 * to a bot, the first frame after its auth ACK.  A 2.5.4 node ignores both. */
#define CMD_PEER_NETID         0xA0  /* Hub <-> Hub                              */
#define CMD_NET_ID             0xA1  /* Hub -> Bot                               */
/* CMD_NET_HELD "<addr>/<fp>,...": this bot's config is held because its hub
 * list names hub keys the network does not know; "" = the hold is lifted.
 * Sent only on a change of the hold. */
#define CMD_NET_HELD           0xA2  /* Hub -> Bot                               */
/* console: "show" -- this hub's network id, state, known hubs, held bots;
 * "join|<hex>|<hub add payload>" -- an empty hub (no peers, no bots, no
 * revoked bots) drops its synced store and joins that network (§6). */
#define CMD_ADMIN_NETWORK      0xA3
/* CMD_BOT_IRC_SRC "<ip>|-" (Bot -> Hub, 2.5.5): the address the bot dials IRC
 * from -- its vhost, or "-" = the address its link comes from.  Sent after
 * CMD_NET_ID; volatile (hub_client_t.bot_irc_src,
 * the presence 'b' item's 10th field): maxperhost counts bots of one source
 * as one host (server order plan §12). */
#define CMD_BOT_IRC_SRC        0xA4
/* CMD_ADMIN_SET_PEER_ADDR "<#|uuid|name>|<ip|host>|<port|>" (console -> its
 * own hub, 2.5.6): a linked hub's address; an empty port keeps the current
 * one.  Answered with peer.set setting=address. */
#define CMD_ADMIN_SET_PEER_ADDR 0xA5
/* CMD_REKEY_ACK "ok|<pub_b64>" / "no|<pub_b64>" (hub -> bot, 2.5.7, review
 * 2026-12-13 CM-4): answers a "pub" CMD_BOT_DELTA from a bot that linked
 * with the 68-byte hello: "ok" when the key now stored for it is that one. */
#define CMD_REKEY_ACK           0xA6
/* CMD_BOT_FLOOD (2.5.7, review BF-3): a bot-wide ignore (ircbot botflood.c).
 *   bot -> hub  "<kind>|<source>|<n>:<s>|<since>|<until>": kind cmd (source:
 *               a user record's name), msg / ctcp (a host), quiet ("*"), or
 *               "reset|*|0:0|0|0" = the bot's table is empty now (sent at
 *               every link-up, before its live ignores); until 0 = lifted.
 *   hub <-> hub "<id>|<ts>|<bot uuid>|<kind>|<source>|<n>:<s>|<since>|<until>",
 *               flooded like CMD_CFG_RESYNC (seen ring, FLOOD_FWD_TTL).
 * Every hub keeps the volatile table `flood list` shows (hub_flood_t). */
#define CMD_BOT_FLOOD           0xA7
/* CMD_FLOOD_CLEAR (2.5.7, BF-3): `flood clear`.
 *   hub -> bot  "<source>" or "*" (every ignore, and quiet mode ends); the
 *               bot answers with CMD_BOT_FLOOD lines.
 *   hub <-> hub "<id>|<ts>|<bot uuid>|<source or *>", flooded; the hub the
 *               bot is linked to passes it on to the bot. */
#define CMD_FLOOD_CLEAR         0xA8
/* CMD_ADMIN_FLOOD (console -> its own hub, 2.5.7, BF-3): "list|[bot]" ->
 * flood.list with a flood record per live ignore; "clear|<bot>|<source|all>"
 * (+a) -> flood.clear. */
#define CMD_ADMIN_FLOOD         0xA9
#define MAX_FLOOD_ENTS          256  /* every bot's ignores, mesh-wide (volatile) */
#define FLOOD_SRC_MAX           128  /* a host or user name, as ircbot's   */
#define FLOOD_KIND_MAX          8    /* cmd msg ctcp quiet reset           */
#define FLOOD_FWD_TTL           60   /* s a relayed flood frame stays valid */
#define FLOOD_REPORT_MAX        80   /* CMD_BOT_FLOOD per bot per CHAN_EVENT_WINDOW */
#define NETID_HEX_LEN          32    /* 16 random bytes                          */
#define NETID_SEAL_HOLD        300   /* s every peer agreed, nothing changed     */
#define MAX_KNOWN_HUBS         64    /* the known-hub set (fp of each hub key)   */
#define KNOWN_HUB_TTL          (7 * 86400) /* an entry nobody re-announced      */
#define KNOWN_HUB_RESTAMP      (6 * 3600)  /* each hub re-announces its set     */
#define BOT_MOVE_WAIT          15    /* s the console waits for the home hub     */
#define BOT_MOVE_SLOTS         8     /* remote moves in flight on one hub        */
#define ADDR_WAIT_SLOTS        4     /* console hub adds waiting on a lookup     */
#define ADDR_WAIT_PAYLOAD      768   /* their payload, "join|" + netid + hub add  */
#define ADDR_WAIT_SECS         30    /* longest a console waits for one lookup   */
#define BOT_MOVE_ANS_MAX       2048  /* reply text carried back                  */
#define REBALANCE_WAVE_MAX     5     /* bots moved at once (and <= a quarter)   */
#define REBALANCE_WAVE_WAIT    120   /* s a wave may take before the next      */
#define ORDER_SETTLE_AFTER_LEAVE 6 /* s after unplaced bots left: recompute (2 s) + push */
/* Console -> hub (2.5.4): the server pool.  list | add|<hp>|<k=v,...> |
 * set|<what>|<k=v,...> | del|<what>|<0|1 force> | clear|<what> | net |
 * netset|<k=v,...>.  The changing forms need +s. */
#define CMD_ADMIN_POOL         0x97
#define CFG_RESYNC_TTL         60
/* 2.5.4 hash-first anti-entropy (docs/plans/2026-11-20_sync_digest_plan.md).
 * Hub <-> hub, point-to-point, two shapes:
 *   "v|1\n" + one "s|<kind>|<records>|<sha256hex>\n" per record kind
 *            (kind = a sync line's first field, kinds sorted; a kind's lines
 *            normalised — a|/o| field 5 and m| field 4, the max-merged
 *            activity times, blanked — sorted bytewise and hashed each with
 *            its \n): the periodic round, in place of the full state;
 *   "r|<kind>[,<kind>...]\n" or "r|*\n": send me your records of these.
 * The receiver of a digest pushes its own records of every kind that differs
 * (CMD_PEER_SYNC) and pulls the sender's; both LWW-merge as for any sync.
 * A peer whose version is not known yet gets the full round.  Every
 * SYNC_DIGEST_FULL_EVERY-th round on a link is full anyway (the backstop),
 * and a kind still differing after SYNC_DIGEST_STUCK repaired rounds sends
 * the whole state both ways. */
#define CMD_SYNC_DIGEST        0x94
#define SYNC_DIGEST_FULL_EVERY 6
#define SYNC_DIGEST_STUCK      3
#define SYNC_DIGEST_KIND_MAX   15  /* a kind's bytes (the field before the first |) */
#define SYNC_DIGEST_KINDS_MAX  48  /* kinds per digest / pull                        */
#define SYNC_DIGEST_MAX        (SYNC_DIGEST_KINDS_MAX * (SYNC_DIGEST_KIND_MAX + 90) + 16)
#define SYNC_DIGEST_WARN_EVERY 3600
#define ROLLCALL_WAIT          3   /* seconds the asking hub waits for the answers */
#define ROLLCALL_TTL           30  /* a relayed roll call older than this is dropped */
#define ROLLCALL_KEEP          10  /* seconds a relay routes the answers back */
#define MAX_ROLLCALLS          16  /* in flight here, asked or relayed */
#define ROLLCALL_ID_LEN        33  /* 16 random bytes in hex + NUL */
#define HUB_LINK_AAD_LEN 13
/* Review 7: ephemeral keys of the HUBv3 hellos accepted in the last
 * HELLO_SEEN_SECS (the hello's freshness window); a repeat is a replay. */
#define HELLO_SEEN_MAX  128
#define HELLO_SEEN_SECS 121 /* HM-2: twice the +-60 s skew window, +1: a fast-clocked sender's hello stays acceptable that long */
#define MAX_REVOKED           1024 /* revoke list ceiling; oldest dropped past it */
#define RETIRE_GRACE_SEC      10   /* s an online bot gets to answer CMD_BOT_RETIRE */
#define USER_CHAN_RID_MAX     32   /* rid bytes, [A-Za-z0-9-]              */
#define USER_CHAN_REQ_WINDOW  60   /* s, per bot connection                */
#define USER_CHAN_REQ_MAX     20   /* requests per window, the rest dropped */
#define CHAN_EVENT_TARGET_MAX     120
#define CHAN_EVENT_DETAIL_MAX     160
#define CHAN_EVENT_WINDOW         60
#define CHAN_EVENT_MAX_PER_WINDOW 30
/* kind = "mode" (2.4.5, docs/modes.md §3.1): apply the stored modes of a
 * channel once.  The DO payload carries nothing extra; the elected bot reads
 * the stored C| modes + c| key (it has them in its config) and sends the MODE
 * line(s) that move the live modes there.  DONE ok|detail, or fail|reason; a
 * `channel op` to a nick that is not authorised on a +bitch channel answers
 * fail|bitch, which the origin turns into channel.not_authorised. */
#define CHAN_ELECT_PROBE_WAIT 3   /* s: local bots' answers (whole seconds: >= 2 s) */
#define CHAN_ELECT_MESH_WAIT  5   /* s: other hubs' answers (their probe wait + 2) */
#define CHAN_ELECT_DO_WAIT    5   /* s: one bot's DONE                      */
#define CHAN_ELECT_HUB_WAIT   12  /* s: one hub's ELECT_DONE (it may retry)  */
#define CHAN_ELECT_TTL        40  /* s: hard end of any election            */
/* An origin whose mesh view is still settling holds its mesh ask (CE_HOLD):
 * up to CHAN_ELECT_SETTLE s after start while configured peers are still
 * dialing, or while a peer linked less than that ago has not yet named its
 * version (sync_held).  At most CHAN_ELECT_HOLD_MAX s, once per election;
 * HOLD_MAX + PROBE + MESH + DO + HUB_WAIT stays within CHAN_ELECT_TTL. */
#define CHAN_ELECT_SETTLE     10
#define CHAN_ELECT_HOLD_MAX   10
/* Every hub holds a copy of every election it relays, so the table is the
 * mesh's elections in flight, not this hub's: 16 filled on a 10-hub net
 * (nightly 2026-11-24).  ~25 KB each.  A relay with nothing to do frees
 * its copy CHAN_ELECT_MESH_WAIT s after its answer (ce_tick). */
#define MAX_CHAN_ELECTIONS    64
/* A bot's own request (op / invite / key / unban) may take a slot only while
 * fewer than MAX_CHAN_ELECTIONS - CHAN_ELECT_RESERVE are in flight: the rest
 * stay free for console and person requests (2026-11-24). */
#define CHAN_ELECT_RESERVE    16
/* Own-op batching: an origin op election gathers the local bots' own op
 * requests for its channel CHAN_ELECT_BATCH_WAIT s before it probes, up to
 * CHAN_ELECT_BATCH_MAX bots; only when every hub known has
 * reported its version (which also gates ELECT_END; floor 2.5.4). */
#define CHAN_ELECT_BATCH_WAIT 1
#define CHAN_ELECT_BATCH_MAX  32
/* "Election table full": one warning, then a count every this many s. */
#define CHAN_ELECT_FULL_LOG   60
#define CHAN_ELECT_REASON_MAX 48

/* --- Network-wide upgrade coordination (console-initiated rolling upgrade).
 * Fan PREPARE out to bots + peer hubs, collect READY/UNABLE acks routed home by
 * origin_fd (like a channel request), then COMMIT node-by-node and await RESULT.  Mirror
 * in ircbot/bot.h, irchub.rs/consts.rs, ircbot.rs/consts.rs and
 * docs/ARCHITECTURE.md.  Payloads are '|'-delimited text. */
#define CMD_UPGRADE_PREPARE      0x5E // Hub -> Bot: id|ver|variant|kind|min_from|base; Hub -> Hub: id|ver|variant|kind|min_from||hub_ver[|selection]
#define CMD_UPGRADE_READY        0x5F // Bot/Hub -> Hub: id|uuid|cur|variant|arch|libc|ok|reason
#define CMD_UPGRADE_COMMIT       0x60 // Hub -> node: id|ver|variant; between hubs a 4th field names the node addressed (empty = the hub itself)
#define CMD_UPGRADE_RESULT       0x61 // node -> Hub: id|uuid|status|new_ver|detail
#define CMD_UPGRADE_ABORT        0x62 // Hub -> bot: id|reason; between hubs id|uuid|reason (empty uuid = the hub itself)
#define CMD_ADMIN_UPGRADE_NET    0x63 // console -> Hub: ver|variant|kind|min_from|base|hub_ver|hub_base|selection
#define CMD_ADMIN_UPGRADE_STATUS 0x64 // console -> Hub: ""=poll, "abort"=stop+roll back

/* Sealed bot-to-bot relay across hubs.  CMD_BOT_RELAY names its target by
 * uuid only; when that bot is not connected here the hub stamps the frame
 * with a request id and floods it to its peers, each of which delivers it
 * (as CMD_BOT_MSG) if the target is one of its own bots and otherwise passes
 * it on minus the link it came in on.  The id goes through the shared
 * seen_forwards ring, so a cycle in the peer graph cannot keep it moving,
 * and a frame older than BOT_RELAY_FWD_TTL is dropped.  The sender uuid is
 * the one the ORIGIN hub authenticated; the target bot still checks the
 * sealed payload against that sender's key (AAD binding), so a peer cannot
 * forge a command.  Hub <-> hub only: bots never see this opcode.
 * Payload: id|origin_ts|sender_uuid|target_uuid|cipher:tag */
#define CMD_BOT_RELAY_FWD 0x65
#define BOT_RELAY_FWD_TTL 30 /* seconds a forwarded relay stays deliverable */
/* CMD_BOT_RELAY a local bot may send per second; the rest are dropped.  Each
 * one not for a local bot goes to every peer, so one bot could fill them. */
#define BOT_RELAY_PER_SEC 20
/* A client with output queued that takes no byte of it for this long is
 * dropped: a bot or peer that stopped reading only looks connected. */
#define WRITE_STALL_TIMEOUT 60
/* 2.5.7: a bot whose own queue overflowed (its replies dropped oldest) and
 * that has taken no byte for this long is dropped: a reading bot never fills
 * its lanes, so this is a flood the bot does not read, not a slow link. */
#define OVERFLOW_STALL_TIMEOUT 10
/* A full DELTA/BULK lane's drop warning: one line per client this often. */
#define QUEUE_DROP_LOG_EVERY 60
/* A bot whose new session replaces a live one more often than this in an
 * hour is warned about: two processes with one key, or a stolen key. */
#define BOT_REPLACE_WARN_PER_HOUR 3

/* Drop the roll-up plan mesh-wide.  Every hub that followed a run keeps that
 * run's plan in its own .irchub.cnf (a hub-local `rollup|` line) and walks any
 * bot that comes back behind it up to the target; an admin's
 * CMD_ADMIN_UPGRADE_STATUS "forget" drops it on the hub it is logged into and
 * floods this frame so every other hub drops its copy too.  Loop-suppressed
 * by the seen_forwards ring like CMD_BOT_RELAY_FWD, refused while the config
 * freeze (a run in flight) is up.  Hub <-> hub only.
 * Payload: id|origin_ts */
#define CMD_UPGRADE_FORGET 0x66
#define UPGRADE_FORGET_TTL 60 /* seconds a forwarded forget stays valid */

/* A config broadcast: the payload of CMD_PEER_SYNC, sent by a hub to EVERY
 * peer it is linked to (minus the one it forwards for).  What it adds is that
 * fact, which the receiver may rely on when it forwards what it accepted: a
 * peer the sender is linked to right now already has the frame first hand,
 * so the forwarder skips it (hub_broadcast_sync_to_peers' split horizon).  On
 * a full mesh that turns one copy of every accepted update from every hub
 * into none.  Point-to-point syncs (the reply to CMD_SYNC_REQUEST, the sync a
 * new link opens with) stay CMD_PEER_SYNC: a forwarder must reach everyone
 * with those.  Every hub the mesh admits knows it. */
#define CMD_PEER_BCAST 0x67
/* After a peer link drops, ask the remaining peers for a full sync this many
 * seconds later: a forwarder may have skipped us on the strength of that
 * link in the moment before the drop reached its gossip. */
#define SYNC_RESYNC_AFTER_LINK_LOSS 5

/* Admin -> Hub: this hub's traffic counters since it started (read-only,
 * empty payload).  Reply lines, zero rows left out:
 *   stats|up=<s>
 *   cfg|full=<n>|full_bytes=<n>|delta=<n>|delta_bytes=<n>|delta_of=<n>|same=<n>|lost=<n>|pull=<n>
 *                                          config pushes to bots
 *   tree|full=<n>|full_bytes=<n>|delta=<n>|delta_bytes=<n>|delta_of=<n>|pull=<n>
 *                                          (delta_of: the full bytes the deltas
 *                                          replaced; saved = delta_of - delta_bytes)
 *                                          bot tree pushes (2.5.4)
 *   sync|frames=<n>|noop=<n>|records=<n>|applied=<n>   PEER_SYNC/BCAST in
 *   op|0x<cc>|rx=<frames>/<bytes>|tx=<frames>/<bytes>
 * "same" = a push skipped because that bot was already sent the identical
 * config; "lost" = a queued push dropped on overflow (that bot is re-sent the
 * next one in full).  rx counts every authenticated frame this hub decrypted,
 * tx every frame it sent from its outbound queues (the ping/pong keepalive and
 * direct admin/bot replies are not queued and not counted). */
#define CMD_ADMIN_STATS 0x68

/* ---- Activity (last seen / last used) -----------------------------------
 * An admin/oper's last_seen and a usermask's last_used are max-merged values
 * OUTSIDE the LWW config: they only ever rise, a rise is never a config
 * change (no record forward, no bot push), and every hub converges on the
 * latest time any node saw.  A node reports a record only on its first use
 * within an ACTIVITY_BUCKET (a clock hour), with that use's exact time; later
 * uses in the same bucket stay local.  A hub that receives CMD_ACTIVITY keeps
 * max(stored, ts) and forwards to its other peers only the lines that raised
 * its value, so a flood dies out without a seen-set.  PEER_SYNC / CONFIG_PUSH
 * max-merge the same fields as a repair path (anti-entropy).
 * A ban's last use (a bot saw an unauthorised member match a listed,
 * non-sticky ban) cannot ride its B| line, whose last field before the stamp
 * is the op: it lives beside the record (config_entry_t.last_used), is saved
 * as a bu| line in the cnf, and a hub repairs a peer by sending all of them
 * as CMD_ACTIVITY right after the link's initial sync (hub_activity_send_bans).
 * Mirrors ircbot/bot.h, irchub.rs + ircbot.rs consts.rs.
 *
 *   CMD_ACTIVITY        bot -> hub, hub <-> hub.  Lines:
 *                         a|<user_uuid>|<ts>          (admin or oper)
 *                         m|<user_uuid>|<mask>|<ts>
 *                         B|<#chan|*>|<mask>|<ts>     (a listed ban's last use)
 *   CMD_ACTIVITY_QUERY  bot -> hub: <req_id>|users   or
 *                                   <req_id>|masks|<user_uuid or *>
 *                       ("masks" answers that user's a| line too)
 *   CMD_ACTIVITY_REPLY  hub -> bot: first line <req_id>|<more>, then a|/m|
 *                       lines; chunked under MAX_BUFFER, more=0 on the last. */
#define CMD_ACTIVITY       0x69
#define CMD_ACTIVITY_QUERY 0x6A
#define CMD_ACTIVITY_REPLY 0x6B
#define ACTIVITY_BUCKET    3600 /* report the first use per this many seconds */
/* A reported time this far ahead of our clock is refused: activity only
 * rises, so one bogus future stamp would stick for good. */
#define ACTIVITY_MAX_FUTURE 300
#define ACTIVITY_REQ_ID_MAX 32

/* ---- SSH admin console (docs/console.md) --------------------------------
 * The hub's only admin interface: an SSH server on the hub's own port, run on
 * a console thread (hub_console.c) that never touches hub_state_t.  Each
 * logged-in console reaches the core over its own socketpair, as an admin
 * connection that is already authenticated (hub_client_t.internal): plaintext
 * frames len(4, big-endian) || op(1) || payload.  CMD_CONSOLE is the one
 * opcode that exists only there -- console -> core "sub|<topics>" /
 * "get|tree" / "get|log", core -> console "<topic>|<data>" events.  It
 * never appears on the network; a bot or peer sending it is ignored like any
 * other opcode it has no business sending.  Mirrors irchub.rs consts.rs. */
#define CMD_CONSOLE        0x6C
#define CONSOLE_REPLY      0x00  /* core -> console: reply to the request   */
#define CONSOLE_MAX_PREAUTH   8     /* SSH connections not yet logged in    */
#define CONSOLE_MAX_PREAUTH_CAP 64  /* ceiling `hub set ssh preauth` accepts */
#define CONSOLE_MAX_SESSIONS  8     /* open consoles                        */
#define CONSOLE_LOGIN_GRACE   20    /* connect -> running shell, seconds    */
#define CONSOLE_IDLE_TIMEOUT  1800  /* seconds without a keystroke          */
#define CONSOLE_MAX_AUTH_TRIES 3    /* refused keys before the drop         */
/* The first bytes of an accepted connection decide console vs. bot/peer.  A
 * sender that has not produced 4 bytes within this window is treated as the
 * bot/peer protocol (whose own pre-auth timeout then applies). */
#define CONSOLE_SNIFF_MS      2000
/* Core-side queue towards one console.  A reply that does not fit closes the
 * console (fail-secure); an event or log line that does not fit is dropped
 * and counted ("drop|<n>"). */
#define CONSOLE_CORE_OUTQ_MAX (1024 * 1024)
/* In-memory ring of recent log lines the log view and "log on" replay. */
#define CONSOLE_LOG_RING      1024
#define CONSOLE_LOG_LINE_MAX  512
/* Coalescing of pushed events. */
#define CONSOLE_NAME_MAX      64

#define MAX_PENDING_CHAN_REQUESTS 200
#define CHAN_REQUEST_TIMEOUT 45   // Reap a pending request with no reply

/* ---- Network upgrade run (CMD_UPGRADE_*, CMD_ADMIN_UPGRADE_NET) ----------
 * One run at a time per hub: the whole point is that exactly one plan drives
 * the mesh while the config is frozen. */
/* A run spans the whole mesh, not one hub's clients: every registered bot
 * (the config holds at most MAX_BOTS mesh-wide), every hub the mesh can know
 * (MAX_MESH_HUBS remote plus MAX_PEERS direct), plus this hub.  Sized to
 * MAX_CLIENTS + 1 it left 10 bots out of an 11-hub, 100-bot network. */
#define MAX_UPGRADE_NODES (MAX_BOTS + MAX_MESH_HUBS + MAX_PEERS + 1)
/* Downstream routes a follower remembers for a run it is only relaying: one
 * per node it forwarded an answer for.  See upgrade_route_t. */
#define MAX_UPGRADE_ROUTES MAX_UPGRADE_NODES
#define UPGRADE_PREPARE_TIMEOUT 45  /* stop waiting for READY acks          */
/* PREPARE also stays open this long after the node table last grew: a hub
 * several hops out is unknown to the driver until its first READY arrives. */
#define UPGRADE_PREPARE_SETTLE 3
#define UPGRADE_COMMIT_TIMEOUT 420  /* a node must be back, upgraded, by now */
/* Bots go in waves so a channel never loses every bot at once, and peer hubs
 * go one at a time so the mesh never fully drops. */
#define UPGRADE_BOT_WAVE_MAX 4
#define UPGRADE_BOT_WAVE_DIVISOR 4  /* never commit more than 1/N of the bots */
/* How long a CMD_UPGRADE_PREPARE this hub acknowledged stays commitable.  A
 * driver that stalls mid-roll has to ask again rather than commit against a
 * stale plan.  Mirrors UPGRADE_PREPARE_TTL in ircbot/bot.h. */
#define UPGRADE_PREPARE_TTL 900
/* The absolute bound on one PREPARE: however alive the run is, a COMMIT this
 * long after the PREPARE is refused.  UPGRADE_PREPARE_TTL then counts only the
 * silence of the run (hub: the director's plan beat for this run id; bot: the
 * link the PREPARE came over), not the age of the PREPARE.  Mirrors ircbot/bot.h. */
#define UPGRADE_PREPARE_MAX 21600
/* A selective run (CMD_ADMIN_UPGRADE_NET's 8th field) names at most this many
 * nodes; an empty selection is the whole network. */
#define MAX_UPGRADE_SELECT 16
/* Releases listed by the admin console "releases" query, per product. */
#define MAX_UPGRADE_RELEASES 24
/* A bot back on the target that never sends its ready report is taken as
 * done after this long (it runs; its channels are its own business). */
#define UPGRADE_OPS_GRACE 240
/* The staged new binary's -selftest must finish within this many seconds. */
#define UPGRADE_SELFTEST_SECS 15

/* ---- Offline roll-up (upgrade plan, Task 7) ----------------------------
 * A node that was down, or homed elsewhere, when a run went through comes
 * back on the old build.  The hub brings it up to the last completed run's
 * target by itself, ONE node at a time and WITHOUT freezing the config: a
 * single late bot is not a reason to hold the whole network's config still.
 * Bounded on purpose — a node that keeps failing must not be re-committed on
 * every reconnect. */
#define ROLLUP_MAX_TRIES   3    /* per node, per hub lifetime               */
#define ROLLUP_COOLDOWN    900  /* seconds between attempts on one node     */
#define ROLLUP_SETTLE      20   /* seconds after a node appears before we try */
#define ROLLUP_STAGE_WAIT 3    /* READY, then this long to say it can stage */
#define ROLLUP_TIMEOUT     300  /* give up on one attempt after this        */
#define UPGRADE_RESULT_RELAY_MAX 640 /* longest UPGRADE_RESULT passed between hubs */
#define MAX_ROLLUP_TRIES   64   /* nodes remembered in the attempt ledger   */
/* A plan only exists while somebody is owed it: it is dropped as soon as every
 * registered bot and every known hub is on the target, and after this long
 * regardless -- a bot down for a day is likely coming back, one down for
 * months is not, and its admin can still run an upgrade by hand. */
#define ROLLUP_PLAN_TTL    (7 * 86400)
/* HL4-13: "is anyone still owed the plan" (bots x clients + roster, every hub)
 * is asked at most this often, not on every maintenance second; a finished
 * plan is dropped within a minute. */
#define ROLLUP_OWED_SECS   60

/* ---- Upgrade history (hub_uhist.c) --------------------------------------
 * The last runs, one uhist| line each, replicated hub to hub.  UHIST_NODE_MAX
 * holds a node with its string fields escaped as they come in practice (every
 * field fully %XX-escaped could reach about 1450 bytes); only the whole record
 * is bounded, by UHIST_LINE_MAX, and one that does not fit is not kept.  The
 * 6144 holds the header (the selection is the only long field). */
#define MAX_UPGRADE_HISTORY 20
#define UHIST_DEFAULT_KEEP  10
#define UHIST_NODE_FIELDS   14
#define UHIST_HEADER_FIELDS 20
#define UHIST_NODE_MAX      1280
#define UHIST_LINE_MAX ((size_t)6144 + (size_t)MAX_UPGRADE_NODES * UHIST_NODE_MAX)
/* D|keep| plus id:rev:started for every record. */
#define UHIST_DIGEST_MAX (32 + MAX_UPGRADE_HISTORY * (64 + 20 + 20 + 17 + 3))
#define UHIST_MIN_PREFIX    4   /* upgrade history <run>: shortest id prefix */

/* ---- Multi-step upgrades (2.5.1) ---------------------------------------
 * A target a node cannot jump to directly (it sits below the release's
 * min_from) is reached through the intermediate releases the manifests name.
 * The hub an admin starts the upgrade on plans the whole path up front and
 * drives it as a sequence of ordinary runs, one per step, every node
 * finishing a step before any starts the next.  The plan is persisted in
 * this hub's own .irchub.cnf (an `uplan|` line) because the hub restarts
 * onto each step itself. */
#define MAX_UPGRADE_STEPS    16    /* longer paths are refused at start     */
#define UPGRADE_PLAN_SETTLE  60    /* seconds between steps, and after boot */
#define UPGRADE_PLAN_TTL     86400 /* a plan with no progress for this long is dropped */
#define UPGRADE_PLAN_MESH_WAIT 300 /* how long a next step waits for the mesh to relink */
#define UPGRADE_PLAN_RERUNS  3     /* a step cut off this often goes on hold */
#define MAX_PLAN_LEFT        12    /* nodes one plan remembers leaving behind; then it holds again */
/* One plan line at its caps: paths, selection, and the short fields around them. */
#define HUB_PLAN_LINE_MAX    (MAX_UPGRADE_STEPS * 65 * 2 + MAX_UPGRADE_SELECT * 80 + MAX_PLAN_LEFT * 37 + 1536)
#define UPGRADE_PLAN_BEAT    60    /* the driver says it is alive this often */
#define UPGRADE_DRIVER_SILENCE 900 /* then a copy that cannot reach the director stops */
/* An `upgrade abort` is re-sent to every peer link that comes up for this
 * long, so a planner restarting onto a step when it was typed still gets it. */
#define UPGRADE_CANCEL_HOLD  600
/* s after a restart that its RESULT goes to every new peer link */
#define UPGRADE_RESULT_RESEND 60

typedef struct {
  bool   active;
  char   bot_target[64];      /* the final targets the admin asked for     */
  char   hub_target[64];      /* "" = hubs are not moved                   */
  char   variant[8];
  char   kind[8];
  char   sel[MAX_UPGRADE_SELECT * 80]; /* the admin's selection, as typed  */
  char   bot_from[64];        /* the oldest bot / hub when it was planned  */
  char   hub_from[64];
  char   bot_path[MAX_UPGRADE_STEPS][64];
  int    bot_steps;
  char   hub_path[MAX_UPGRADE_STEPS][64];
  int    hub_steps;
  int    step;                /* 0-based: the step running, or next        */
  char   run_id[64];          /* the run driving `step`; "" = none yet     */
  time_t started;
  time_t progressed;          /* last step started or finished            */
  time_t next_at;             /* volatile: when the next step may start    */
  time_t mesh_until;          /* volatile: stop waiting for the mesh then  */
  char   summary[192];        /* why it ended (kept after it stops)        */
  /* Who drives it, and how many times it has changed: every hub keeps a copy
   * (hub_state_t.splan), and the highest (started, rev) is the truth. */
  char   driver[64];
  char   driver_name[64];    /* its name when it published, for logs   */
  long long rev;
  bool   single;              /* one plain run, published but with no steps */
  int    reruns;              /* a step cut off by restarts, and run again  */
  char   self_target[64];     /* this hub's own swap is waiting to be seen  */
  char   last_run[64];        /* the step that closed: who to wait for      */
  /* A plan on hold: the network sits at its last closed step, and says why. */
  char   hold[192];
  bool   hold_rerun;          /* resuming runs this step again, else the next */
  char   hold_uuid[64];       /* it resumes itself once this node ... */
  char   hold_ver[64];        /* ... runs this */
  char   left[MAX_PLAN_LEFT * 37 + 1]; /* comma list: upgrade continue left these behind */
} upgrade_plan_t;

/* A stored run: the line as it came, plus what the merge compares. */
typedef struct {
  char *body;
  char id[64];
  long long rev;
  time_t started;
} uhist_rec_t;

/* A run parsed for reading or amending; never kept in the store. */
typedef struct {
  char kind[2];       /* b, h, s = the driver                             */
  char state[16];
  char uuid[64];
  char name[64];
  char from[64];
  char to[64];
  char base[8];
  char want[8];
  char arch[32];
  char libc[16];
  long long committed, back, done;
  char reason[128];
  /* Newer readers only; an older one stops at reason. */
  char code[16];     /* why it did not make it: disk, net, selftest, ... */
  char build[8];     /* bin or src */
  long long stage_s; /* how long getting it ready took */
} uhist_node_t;

typedef struct {
  char id[64];
  long long rev;
  char driver_uuid[64];
  char driver_name[64];
  char by[64];
  long long started, rolling_at, ended;
  char result[16];
  char bot_ver[64];
  char hub_ver[64];
  char variant[8];
  char kind[8];
  char min_from[64];
  long long plan_id;
  int step, steps;
  char sel[MAX_UPGRADE_SELECT * 72];
  char summary[192];
  uhist_node_t *nodes; /* heap; hub_uhist_view_free */
  int node_count;
} uhist_view_t;

typedef struct {
  char request_id[64];
  char requester_uuid[64];  // Bot that is locked out
  char kind[8];             // "unban" | "invite" | "key"
  char channel[MAX_CHAN];
  int origin_fd;            // Peer fd the request came from, -1 if local bot
  uint64_t origin_serial;   // ...and that link's conn_serial
  time_t timestamp;
  bool active;
} pending_chan_request_t;


#define MESH_ANTI_ENTROPY_INTERVAL 300
#define MAX_BOT_ENTRIES 64

#define MAX_HUB_USER_RECORDS 40   // max combined admin + oper records
/* The admin floor (hub_admin_floor_restore): +a removals stamped within
 * this many seconds of the newest one are one race and are all undone; the
 * ring of remembered 'a' flag drops. */
#define ADMIN_FLOOR_WINDOW   60
#define ADMIN_DROP_LOG       16
#define MAX_HUB_USER_MASKS   200  // max total usermask records across all users
/* Admin flags and oper channel bindings (user_flags plan §3.1).  The letters
 * in their canonical order: a full, b bots, c channels, h hub, o opers,
 * u upgrades.  Mirrored in ircbot/bot.h. */
#define USER_FLAG_LETTERS    "abchosu"  /* s: server pool (2.5.4) */
#define USER_FLAGS_MAX       7
#define MAX_HUB_USER_FLAGS   MAX_HUB_USER_RECORDS  /* one uf| per user record */
#define MAX_HUB_CHAN_BINDS   400  /* uc| records, live and tombstones */
/* The stamp hub_access_migrate writes: older than any real record. */
#define USER_ACCESS_MIGRATE_TS 1

/* ==========================================================================
 * Bulk-payload ceilings (Change 5) — hard upper bounds on generated config /
 * sync payloads, derived entirely from the record-count macros above so they
 * auto-track whatever an operator sets.  These bound the *allocation cap*, not
 * the bytes actually sent (payloads carry only real records at real sizes).
 *
 * These are true hard bounds because ingest is bounded: per-bot state is
 * restricted to the whitelist {t,n,h,pub,seen,d,hl} with per-key value caps in
 * hub_storage_update_entry, so a bot has at most BOT_SYNC_FIELDS entries whose
 * lines never approach value[1024].  Keep this shared contract identical with
 * ircbot/bot.h (MAX_CONFIG_PAYLOAD).
 * ========================================================================== */
#define BOT_SYNC_FIELDS   9      /* {t,n,h,pub,seen,d,hl} = 7, +slack (pm went in 2.5.5); hl has its own HK_LINE_MAX */
#define GLOBAK_LINE_MAX   1088   /* config_entry_t: key[32]+value[1024]+ts+seps */
#define BOT_FIELD_LINE    320    /* per-bot line: capped value (<=MAX_MASK_LEN) */
#define USER_LINE_MAX     384    /* a|/o|: uuid+name+COMBINED_KEY_B64+stamps */
#define MASK_LINE_MAX     352    /* m|: uuid+MAX_MASK_LEN */
#define BLINE_MAX         448    /* b|<mask>|<uuid>|<pubkey>|<ts> trusted-bot line */
#define HM_LINE_MAX       (3 + 20 + 1 + MAX_MASK_LEN + 1) /* hm|<ts>|<mask>\n, own mask */
#define PEER_LINE_MAX     256    /* peer|/opt| sync lines */
#define UF_LINE_MAX       96     /* uf|<uuid>|<flags>|<ts> */
#define UC_LINE_MAX       160    /* uc|<uuid>|<chan>|add/del|<ts> */
#define RV_LINE_MAX       256    /* rv|uuid|pub|pub_ts|nick|wiped|del_ts */
#define HS_LINE_MAX       96     /* hs|<name>|<value>|<ts> */
#define MAX_CRON_RECS     128    /* single-node cron settings: hs|cr.<b|h>.<uuid> */
#define HUB_GSETTINGS_MAX 8      /* hs| settings the registry may hold */
/* hl|<addr>/<fp>,...: the hubs a bot dials, pushed by the bot, stored as its
 * per-bot entry "hl" (never sent to bots).  <fp> = hex of SHA-256(the hub's
 * Ed25519 key)[0..8].  Mirrors ircbot's bot.h. */
#define HL_ADDR_MAX       80
#define HL_FP_LEN         16
#define HL_ENTRIES_MAX    10     /* ircbot MAX_HUBS */
#define HL_VALUE_MAX      (HL_ENTRIES_MAX * (HL_ADDR_MAX + 1 + HL_FP_LEN + 1))
#define HK_LINE_MAX       (HL_VALUE_MAX + 64)  /* b|<uuid>|hl|<value>|<ts> */
/* 2.5.7 global deny list (hub_gacl_t, below): live entries, live +
 * tombstones, fields of a gx| line, and one gx| line at its caps. */
#define MAX_GLOBAL_ACL_LIVE 64
#define MAX_GLOBAL_ACL      128
#define GACL_FIELDS         9
#define GACL_LINE_MAX       640
/* What rv| and hs| add to a bulk payload at their caps. */
#define REVOKE_RECORDS_MAX \
  ( MAX_REVOKED * RV_LINE_MAX + (HUB_GSETTINGS_MAX + MAX_CRON_RECS) * HS_LINE_MAX + \
    MAX_GLOBAL_ACL * GACL_LINE_MAX )   /* + gx| (2.5.7), which rides with them */
/* What uf| and uc| add to a bulk payload at their caps. */
#define USER_ACCESS_RECORDS_MAX \
  ( MAX_HUB_USER_FLAGS * UF_LINE_MAX + MAX_HUB_CHAN_BINDS * UC_LINE_MAX )
#define PAYLOAD_SLACK     8192

/* ---- Modes / settings / bans records (docs/modes.md §2, 2.4.5) ----------
 * C|<#chan>|<modes>|<settings>|<op>|<ts>   channel settings (console only)
 * D|<modes>|<settings>|<ts>                network defaults (console only)
 * B|<#chan|*>|<mask>|<expires>|<flags>|<setter>|<reason>|<op>|<ts>   one ban
 * They live in global_entries[] beside c|, under the same LWW store.  Every
 * field is capped at the single ingest point (hub_storage_put_record), and the
 * bulk ceilings below grow by exactly these counts x line sizes, so they stay
 * hard bounds.  Mirrored in ircbot/bot.h.  MAX_BANS_TOTAL counts live bans
 * AND tombstones. */
#define MAX_CHANNELS        MAX_BOT_ENTRIES /* c| and C| records each      */
#define C_MODES_MAX         64    /* modes field, e.g. "+stnkl 20"          */
#define C_SETTINGS_MAX      512   /* C| settings field                      */
#define D_SETTINGS_MAX      512   /* D| settings field                      */
#define BAN_MASK_MAX        120
#define BAN_REASON_MAX      120
#define BAN_SETTER_MAX      64    /* admin name or bot uuid, with the NUL   */
#define MAX_BANS_PER_CHAN   100
#define MAX_GLOBAL_BANS     100   /* bans whose channel is "*"              */
#define MAX_BANS_TOTAL      (MAX_CHANNELS * MAX_BANS_PER_CHAN + MAX_GLOBAL_BANS)
/* One serialized line each: tag + every field at its cap + op + 20-digit
 * stamp + separators + newline, rounded up. */
#define C_LINE_MAX          704
#define D_LINE_MAX          640
#define B_LINE_MAX          448
/* K|<#chan>|<key>|<modes>|<ts>: what the bots saw on IRC (learned key, M_K /
 * M_I bits).  Never existence: kept only while the channel's c| is add, one
 * per channel, dropped with it (docs/plans/2026-10-20_learned_state_purge_plan.md). */
#define K_LINE_MAX          (2 + MAX_CHAN + MAX_KEY + 32)
#define K_MODES_MASK        (64 | 128)   /* M_K | M_I */
/* bu|<#chan|*>|<mask>|<last_used>: a ban's last use, cnf only (activity). */
#define BU_LINE_MAX         (MAX_CHAN + BAN_MASK_MAX + 32)
/* Server pool (docs/plans/2026-10-29_server_pool_plan.md, 2.5.4): N| one
 * per network, S| one per server entry, both in global_entries[] under the
 * same LWW store (hub_storage_put_record, validated by pool_rec.c).  Live S|
 * entries are capped at MAX_POOL_SERVERS and their tombstones, which are never
 * autopurged (they stop a re-migration reviving a deleted server), at
 * MAX_POOL_TOMBS; past that the oldest tombstone goes.  Mirrored in
 * ircbot/bot.h. */
#define MAX_NETWORKS        4     /* v1 uses POOL_DEFAULT_NET only          */
#define MAX_POOL_SERVERS    64
#define MAX_POOL_TOMBS      64
#define POOL_RECORDS_MAX \
  ( MAX_NETWORKS * POOL_N_LINE_MAX + \
    (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_S_LINE_MAX + \
    (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_J_LINE_MAX + /* 2.5.7: one J| per S| */ \
    POOL_R_LINE_MAX )  /* a bot's R| order (in its payload only) */
/* global_entries[]: the old c/m/o rows (MAX_BOT_ENTRIES), then C, D, B, N, S,
 * and (2.5.7) J: the TLS setting of a server, one per S| entry. */
#define MAX_GLOBAL_ENTRIES \
  ( MAX_BOT_ENTRIES + MAX_CHANNELS + 1 + MAX_BANS_TOTAL + MAX_NETWORKS + \
    MAX_POOL_SERVERS + MAX_POOL_TOMBS + MAX_POOL_SERVERS + MAX_POOL_TOMBS )
#define GLOBAL_IDX_SLOTS    ( 2 * MAX_GLOBAL_ENTRIES )  /* open addressing, load <= 0.5 */
/* Live bans of one channel: rep = index + 1 of a B entry that names it. */
typedef struct { int rep; int live; } global_ban_slot_t;
#define BOT_BANS_PER_CHAN   10    /* live bans one bot may hold per channel  */
#define TOMB_MIN_AGE_OFF    (7 * 86400L) /* tombstone age kept when purge is off */
#define BAN_BOT_SLACK       60    /* s a bot-written ban may exceed bantime */
#define BANTIME_DEFAULT_MIN 120   /* built-in bantime (minutes)             */
#define BAN_SWEEP_INTERVAL  60    /* s between expiry sweeps                */
/* What C|, D|, B| and K| add to a bulk payload at their caps. */
#define MODES_RECORDS_MAX \
  ( MAX_CHANNELS * C_LINE_MAX + D_LINE_MAX + MAX_BANS_TOTAL * B_LINE_MAX + \
    MAX_CHANNELS * K_LINE_MAX )

/* Bot config payload (hub_generate_bot_payload): globals + users + masks +
 * this bot's own fields + one b| line per other bot. */
#define MAX_CONFIG_PAYLOAD \
  ( MAX_BOT_ENTRIES      * GLOBAK_LINE_MAX + \
    MAX_HUB_USER_RECORDS * USER_LINE_MAX   + \
    MAX_HUB_USER_MASKS   * MASK_LINE_MAX   + \
    USER_ACCESS_RECORDS_MAX                + \
    BOT_SYNC_FIELDS      * BOT_FIELD_LINE  + \
    MAX_BOTS             * BLINE_MAX       + \
    HM_LINE_MAX                                + \
    MODES_RECORDS_MAX                          + \
    POOL_RECORDS_MAX                           + \
    POOL_IU_LINES_MAX                          + \
    PAYLOAD_SLACK )

/* Hub<->hub full-state sync (hub_generate_sync_packet): globals + users +
 * masks + every bot's fields + peer/opt lines. */
#define MAX_SYNC_PAYLOAD \
  ( MAX_BOT_ENTRIES      * GLOBAK_LINE_MAX + \
    MAX_HUB_USER_RECORDS * USER_LINE_MAX   + \
    MAX_HUB_USER_MASKS   * MASK_LINE_MAX   + \
    USER_ACCESS_RECORDS_MAX                + \
    MAX_BOTS * BOT_SYNC_FIELDS * BOT_FIELD_LINE + \
    MAX_BOTS             * HK_LINE_MAX     + \
    MAX_PEERS            * PEER_LINE_MAX   + \
    MODES_RECORDS_MAX                          + \
    POOL_RECORDS_MAX                           + \
    REVOKE_RECORDS_MAX                         + \
    PAYLOAD_SLACK )

/* hub_config_write() buffer: every serialized section at its bound, with the
 * per-bot term scaled by the bots actually present.  A config that does not
 * fit is NOT written (the old file is kept) — never a truncated one.
 * ircbot-testnet's tools/c/hub_tool.h derives HUB_TOOL_MAX_CONFIG from this at
 * MAX_BOTS. */
/* The persisted roll-up plan (see pending_rollup_t): rollup| + target,
 * variant, kind, min_from, hub_target, plan_set and two empty base slots. */
#define ROLLUP_LINE_MAX 1536
/* net_id| + every hubkey| line (hub_netid_format). */
#define HUB_NETID_LINES_MAX \
  ((size_t)64 + (size_t)MAX_KNOWN_HUBS * (8 + HL_FP_LEN + 64 + 24))
#define HUB_CONFIG_FIXED_MAX \
  ( (size_t)8192 + HUB_NETID_LINES_MAX + (size_t)ROLLUP_LINE_MAX + \
    /* the multi-step plan: uplan| and uplanr| lines, each up to HUB_PLAN_LINE_MAX */ \
    (size_t)2 * HUB_PLAN_LINE_MAX + \
    (size_t)MAX_UPGRADE_HISTORY * UHIST_LINE_MAX + \
    (size_t)MAX_BOT_ENTRIES      * GLOBAK_LINE_MAX + \
    (size_t)MAX_HUB_USER_RECORDS * USER_LINE_MAX   + \
    (size_t)MAX_HUB_USER_MASKS   * MASK_LINE_MAX   + \
    (size_t)USER_ACCESS_RECORDS_MAX                + \
    (size_t)MODES_RECORDS_MAX                      + \
    (size_t)POOL_RECORDS_MAX                       + \
    (size_t)REVOKE_RECORDS_MAX                     + \
    (size_t)MAX_BANS_TOTAL       * BU_LINE_MAX     + \
    (size_t)2 * MAX_IP_ACL_ENTRIES * IP_ACK_LINE_MAX + \
    (size_t)2 * MAX_IP_ACL_ENTRIES * IP_ACL_HIT_LINE_MAX + \
    (size_t)2 * MAX_IP_ACL_ENTRIES * ACL_META_LINE_MAX + \
    (size_t)MAX_GLOBAL_ACL * IP_ACL_HIT_LINE_MAX + \
    (size_t)MAX_PEERS            * 512 )
#define HUB_CONFIG_PER_BOT_MAX ((size_t)MAX_BOT_ENTRIES * 1100)

/* Largest bulk lane payload — buffers on the config/sync paths size to this. */
#define MAX_BULK_PAYLOAD \
  ((MAX_CONFIG_PAYLOAD) > (MAX_SYNC_PAYLOAD) ? (MAX_CONFIG_PAYLOAD) \
                                             : (MAX_SYNC_PAYLOAD))

/* ==========================================================================
 * Bot-presence gossip sizing (the 'bots' tree).  Same macro-derived discipline
 * as the ceilings above: every bound below follows from MAX_BOTS / MAX_PEERS,
 * so raising either retracks the buffers automatically.  None of this touches
 * the config store — see the CMD_BOT_PRESENCE block near the opcodes.
 * ========================================================================== */
#define BOT_PRESENCE_INTERVAL 60   /* presence view refresh (P2_DOVERLAY_MS)  */
/* Every bot (MESH_MIN_VERSION 2.5.3) applies CMD_BOT_TREE_DELTA and checks
 * the tree hash a keepalive PING carries ("t|<fnv64hex>"). */
/* Every bot (MESH_MIN_VERSION 2.5.4) takes CMD_CONFIG_DELTA and checks the
 * config hash a keepalive carries ("c|<sha256hex>", a second line after any
 * t|) once it holds a base. */
/* Change pushes are coalesced: news from the mesh (peer gossip, links, TTL
 * expiry) reaches bots at most once per BOT_TREE_COALESCE — it is already up
 * to a gossip interval old — while a change to this hub's own bots goes out
 * within BOT_TREE_COALESCE_LOCAL.  A quiet mesh pushes at once (leading edge);
 * the flag is held until the push, so the latest tree always lands. */
#define BOT_TREE_COALESCE       30
#define BOT_TREE_COALESCE_LOCAL 2
/* A bot's CMD_BOT_TREE_PULLs are served at most once per this many seconds;
 * one inside the gap is held and served when it ends (hub_tree_pull). */
#define TREE_PULL_MIN_GAP       2
#define BOT_ROSTER_TTL        240  /* entry nobody refreshed since -> dropped */
#define ROSTER_VERSION_MAX    15   /* "2.3.0", with room to grow             */
#define ROSTER_VARIANT_MAX    7    /* code base: "c" / "rs"                  */
/* The longest CMD_BOT_PRESENCE payload read: version|server|started|variant|
 * cron|link_ord at their caps (a 64-bit number is at most 20 digits), plus
 * room for fields a newer bot adds.  Anything longer is cut, and then the
 * link-order counter (last) is not trusted: it reads 0. */
#define BOT_PRESENCE_MAX \
  (ROSTER_VERSION_MAX + ROSTER_SERVER_MAX + 20 + ROSTER_VARIANT_MAX + CRON_STATUS_MAX + 20 + 5 + 64)
#define ROSTER_SERVER_MAX     63   /* host:port of the bot's IRC link        */
#define ROSTER_IP_MAX         45   /* INET6_ADDRSTRLEN - 1                   */
#define TREE_ROW_MAX          256  /* one tree row at its field caps         */
/* One entry per (reporting hub, bot).  A hub only ever reports bots connected
 * to itself, so the mesh-wide worst case is every hub carrying MAX_BOTS. */
#define MAX_BOT_ROSTER        ((MAX_PEERS + 1) * MAX_BOTS)
/* Hubs the tree can know mesh-wide, direct peers or not.  Presence v2
 * floods each hub's record hop by hop, so a chain or a star still draws every
 * hub; this bounds the per-origin bookkeeping. */
#define MAX_MESH_HUBS         64
/* Hub rows are hung no deeper than this; the bots render up to depth 32. */
#define MAX_TREE_DEPTH        30
/* A forwarder trusts a sender's reported links (for the sync split horizon)
 * only while the report is this fresh: past two missed view refreshes
 * (P2_DOVERLAY_MS) it forwards to everyone, as a hub that never reported
 * links is. */
#define SYNC_SPLIT_HORIZON_FRESH (2 * BOT_PRESENCE_INTERVAL + 10)
/* Tree rows: every hub node, every bot beneath one, plus the disconnected
 * tail (bounded by the bots the config knows about). */
#define MAX_TREE_ROWS         (MAX_MESH_HUBS + MAX_PEERS + 1 + MAX_BOT_ROSTER + MAX_BOTS)
/* Open-addressed uuid set for one tree (hub_build_tree's "each bot once", the
 * delta builder's row keys): a power of two at least twice MAX_TREE_ROWS. */
#define TREE_USET_SLOTS       4096
_Static_assert(TREE_USET_SLOTS >= 2 * MAX_TREE_ROWS &&
                   (TREE_USET_SLOTS & (TREE_USET_SLOTS - 1)) == 0,
               "tree uuid set: a power of two, at most half full");
#define MAX_TREE_PAYLOAD      ((MAX_TREE_ROWS) * TREE_ROW_MAX + PAYLOAD_SLACK)

/* ==========================================================================
 * Mesh transport tuning (see docs/mesh.md)
 * ========================================================================== */
#define LANE_COUNT                3
#define MAX_QUEUE_PER_LANE        256          /* per peer/client, per lane */
/* Must hold one full bulk payload plus concurrent small-lane traffic (deltas,
 * op grants) on a connection — a multiple of the bulk ceiling.  Enforced cap,
 * not a reservation, so a large value costs nothing until actually queued. */
#define MAX_QUEUED_BYTES_PER_PEER (3 * (MAX_BULK_PAYLOAD))

/* Change 5 guard: a single bulk payload must fit within a connection's queue
 * byte budget, else a full config/sync could never be enqueued.  Compile-time
 * so a future macro change that breaks the relationship fails the build rather
 * than silently dropping payloads at runtime. */
_Static_assert(UHIST_DIGEST_MAX + 16 <= MAX_SYNC_PAYLOAD,
               "upgrade history digest must fit a peer frame");
_Static_assert(UHIST_LINE_MAX + 16 <= MAX_SYNC_PAYLOAD,
               "one upgrade history record must fit a peer frame");
_Static_assert(MAX_QUEUED_BYTES_PER_PEER >= MAX_BULK_PAYLOAD,
               "per-peer queue budget must hold at least one bulk payload");
#define BULK_SOFT_BUDGET_BPS      (32 * 1024)
#define DELTA_HARD_BUDGET_BPS     (64 * 1024)

/* Lane indices (lower = higher priority). LANE_URGENT must be 0 so the drain
 * loop can rely on numeric ordering. */
typedef enum {
  LANE_URGENT = 0,   /* elections, upgrade control, CHAN_* answers   */
  LANE_DELTA  = 1,   /* small per-key deltas (b|uuid|h|...), global add/del */
  LANE_BULK   = 2,   /* CMD_PEER_SYNC, CMD_MESH_STATE, CMD_CONFIG_DATA  */
} lane_t;

typedef struct {
  char key[32];
  char value[1024];
  time_t timestamp;
  time_t last_used;   /* B| only: last ban match, max-merged outside LWW */
} config_entry_t;

/* K| (hub_storage.c hub_learned_*): one per managed channel. */
typedef struct {
  char   chan[MAX_CHAN];
  char   key[MAX_KEY];
  int    modes;          /* K_MODES_MASK bits */
  time_t ts;
} hub_chan_learned_t;

typedef struct {
  char   uuid[37];
  char   name[64];
  /* Per-user Curve25519 combined pubkey (Ed25519 + X25519), base64-encoded
   * (88 chars + NUL) — the user's only credential: SSH console logins and bot
   * ~A2 commands verify against it.  Empty (has_pubkey false) for a user not
   * yet given a key; such a user can authenticate nowhere.  The
   * matching private key lives only on the user's machine. */
  char   pubkey_b64[COMBINED_KEY_B64 + 1];
  bool   has_pubkey;
  char   type;         /* 'a' = admin, 'o' = oper */
  bool   is_active;    /* false when action == "del" */
  time_t last_seen;
  time_t timestamp;
} hub_user_record_t;

typedef struct {
  char   uuid[37];     /* matches hub_user_record_t.uuid */
  char   mask[MAX_MASK_LEN];
  bool   is_active;    /* false when action == "del" */
  time_t last_used;    /* 0 = never used */
  time_t timestamp;
} hub_mask_record_t;

/* Admin flags (docs/plans/2026-10-16_user_flags_plan.md §3.1):
 *   uf|<user_uuid>|<flags>|<ts>
 * One per user uuid, LWW (newer stamp; a tie keeps the fewer rights -- see
 * hub_uflags_accepts).  flags: letters of USER_FLAG_LETTERS in that order,
 * each once; "" = none.  No record = no flags (fail closed, R3). */
typedef struct {
  char   uuid[37];
  char   flags[USER_FLAGS_MAX + 1];
  time_t timestamp;
} hub_uflag_record_t;

/* Oper channel binding (§3.1):
 *   uc|<user_uuid>|<#chan|*>|add/del|<ts>
 * LWW per (uuid, channel), channel compared case-insensitively; a same-second
 * delete wins.  "*" = every channel.  No live binding = no access (R3). */
typedef struct {
  char   uuid[37];
  char   chan[MAX_CHAN];
  bool   is_active;
  time_t timestamp;
} hub_uchan_record_t;

typedef struct {
  char uuid[64];
  config_entry_t entries[MAX_BOT_ENTRIES];
  int entry_count;
  bool is_active;
  time_t last_sync_time;
} bot_config_t;

/* One revoked bot: rv|<uuid>|<pub>|<pub_ts>|<nick>|<wiped_ts>|<del_ts>.
 * Union-merged across hubs (hub_revoke_merge), never purged. */
typedef struct {
  char uuid[37];
  char pub[COMBINED_KEY_B64 + 1];
  time_t pub_ts;
  char nick[MAX_NICK];
  time_t wiped_ts;         /* last time it connected and wiped itself (0 = never) */
  time_t del_ts;
} hub_revoked_t;

/* ---- Network upgrade orchestration --------------------------------------
 * Modeled on the old op request table: a run carries its own id, routes its
 * status back down origin_fd, and every node it touches gets a row here.
 * Volatile on purpose — a hub that restarts mid-run has no business resuming
 * someone else's plan; it comes back with the freeze flag still set in the
 * replicated opt record and an admin clears it explicitly. */
typedef enum {
  UPG_NODE_PENDING = 0, /* PREPARE sent, no answer yet                   */
  UPG_NODE_READY,       /* answered ready; waiting for its turn          */
  UPG_NODE_UNABLE,      /* answered not-ready (reason says why)          */
  UPG_NODE_COMMITTED,   /* COMMIT sent; waiting for the restart          */
  UPG_NODE_DONE,        /* back on the target version                    */
  UPG_NODE_FAILED       /* said fail, or never came back in time         */
} upgrade_node_state_t;

typedef struct {
  char uuid[64];        /* bot uuid, or a peer hub's OWN hub uuid         */
  /* Display label: a peer hub is known to the mesh by its friendly name,
   * while every upgrade frame it sends is keyed by its uuid, so the table is
   * keyed by uuid and prints this.  "" for a bot (its uuid is its name). */
  char name[64];
  char kind;            /* 'b' bot, 'h' peer hub, 's' this hub           */
  char via[64];         /* peer hub a remote bot is reached through, else "" */
  int  fd;              /* the connection it was reached on, -1 if gone  */
  uint64_t conn_serial; /* a local bot's: tells a new link from an old one on the same fd */
  char cur_version[ROSTER_VERSION_MAX + 1]; /* what it ran when the run found it (status "from"; never moved to the target) */
  char variant[8];      /* "c" / "rs"                                    */
  /* The variant a selective run asked for THIS node ("name=c"), "" = the
   * run's own.  Sent in its PREPARE and COMMIT. */
  char want_variant[8];
  bool not_selected;    /* a selective run left it out: not a failure    */
  /* When a committed bot was first seen back on the target (its presence,
   * or a follower's "back").  That is not "done": the bot reports ok itself
   * once it is re-opped where it was (the next wave would otherwise leave a
   * channel before this bot holds ops in it again).  0 = not seen back yet. */
  time_t back_at;
  char arch[32];
  char libc[16];
  upgrade_node_state_t state;
  char reason[128];
  time_t committed_at;
  time_t done_at;       /* when it ended in the run (upgrade history)     */
  bool commit_timed_out; /* only a timed-out bot may recover from presence */
  /* A hub node's READY says how many of ITS local bots it relayed PREPARE
   * to; the driver holds PREPARE open until that many relayed READYs are in,
   * so a peer's bots are never missed for answering a moment after it. */
  int relayed;
  /* Order its READY reached the driver in (1, 2, ...; 0 = none yet).  A
   * follower answers before it relays anything from below it, and every
   * answer travels the same FIFO peer links up, so a hub's READY always
   * lands ahead of any hub it routes for: descending ready_seq is
   * deepest-first along the COMMIT routes (see hub_upgrade_tick). */
  int ready_seq;
  /* Staging: this node said it can stage, and how that is going. */
  bool can_stage, staged, is_src, left;
  char stage_phase[16], stage_code[16];
  char stage_pct[8], stage_detail[48]; /* "~60%", "120 of 200 crates": how far it has got */
  time_t stage_sent, stage_last, staged_at;
  int stage_limit;      /* its limit for a prebuilt, from its history */
  int build_limit;      /* and for a source build */
  char cls;             /* f fast, s slow, p problem, u unknown */
  bool counted;         /* this failure has been weighed */
  /* Put back, or kept from moving, because its build was stopped: not a
   * failure of its own, so the next failure percentage leaves it out (the
   * state and reason still say what happened to it). */
  bool put_back;
} upgrade_node_t;

/* One downstream node a FOLLOWER relays for.  A run reaches every hub in the
 * mesh, whatever shape it is wired in: each follower re-broadcasts PREPARE to
 * its own peers and forwards the answers back toward the driver, so a node
 * several hops away is still a node of the run.  COMMIT and ABORT travel the
 * same path in reverse, hop by hop, and this is the hop: "the peer I heard
 * <uuid> from is where a frame for <uuid> goes next". */
typedef struct {
  char uuid[64];  /* the node the driver is addressing                     */
  char via[64];   /* hub uuid of the peer it was learned from (next hop)   */
} upgrade_route_t;

typedef enum {
  UPG_IDLE = 0,
  UPG_PREPARE,  /* PREPARE fanned out, collecting READY/UNABLE           */
  UPG_ROLLING,  /* committing nodes wave by wave                         */
  UPG_DONE,
  UPG_FAILED,
  UPG_STAGING,  /* nodes getting the build ready; nothing has changed yet  */
  UPG_PARTIAL,  /* it ran, and some nodes did not take it                  */
  UPG_ABORTED
} upgrade_phase_t;

typedef struct {
  bool   active;
  char   id[64];              /* generate_request_id()                   */
  char   by[64];              /* the admin who typed it (upgrade history) */
  long long plan_id;          /* its plan's `started`; 0 = a one-step run */
  int    plan_step, plan_steps;
  time_t rolling_at;
  char   target_ver[64];
  char   variant[8];          /* "" = keep each node's own variant       */
  char   kind[8];             /* "" = let each node pick bin/src         */
  char   min_from[64];        /* "*" = any                               */
  /* The hubs' own target.  ircbot and irchub are separate products with
   * separate version lines and separate release trees, so a hub node is
   * never checked against `target_ver` — that is the bots'.  An empty
   * hub_ver leaves every hub on the build it runs. */
  char   hub_ver[64];
  int    origin_fd;           /* admin connection that started it, or -1 */
  time_t started;
  time_t phase_started;
  upgrade_phase_t phase;
  upgrade_node_t nodes[MAX_UPGRADE_NODES];
  int    node_count;
  time_t last_added;          /* when the node table last grew           */
  int    ready_seq_next;      /* last upgrade_node_t.ready_seq handed out */
  char   summary[192];        /* why it ended, shown by UPGRADE_STATUS   */
  /* Selective run: only these nodes move; every other node answers into
   * "not selected".  select_count == 0 is the whole network. */
  struct {
    char uuid[64];
    char variant[8];          /* "" = the run's variant                  */
  } select[MAX_UPGRADE_SELECT];
  int    select_count;
  char   sel_wire[MAX_UPGRADE_SELECT * 72]; /* uuid[=v],... for peers    */
  bool   build_stopped;       /* a build was stopped: the plan holds        */
  bool   hubs_stopped;        /* a peer hub failed: no more hubs move       */
} pending_upgrade_t;

/* The plan a completed run left behind, and the one node being walked up to
 * it right now.  The plan is persisted in this hub's own .irchub.cnf (a
 * `rollup|` line, hub-local and never replicated) so a restart does not forget what the network is
 * supposed to be running; the attempt in flight and the retry ledger stay
 * volatile.  The roll-up is a convenience, never the record of what the
 * network runs (that is each node's own presence), and it only ever chases a
 * target some other bot is demonstrably running (hub_rollup_target_proven). */
typedef struct {
  bool   have_plan;
  char   target[64];
  char   variant[8];
  char   kind[8];
  char   min_from[64];
  char   hub_target[64];  /* the run's hub target, "" = hubs were not moved */
  time_t plan_set;
  time_t owed_at;         /* HL4-13: last hub_rollup_owed check */

  /* The attempt in flight, if any. */
  bool   active;
  char   id[64];          /* its own run id, distinct from any real run  */
  char   uuid[64];        /* the node being rolled up                    */
  char   node_kind;       /* 'b' a local bot, 'h' a directly linked hub  */
  char   step[64];        /* the version THIS attempt installs           */
  time_t started;
  bool   committed;
  time_t ready_at;        /* READY came: the node has a moment to say it stages */
  bool   staging;         /* told to stage, and waiting for it */
  time_t stage_last;
  /* committed with nothing staged, the node staged first and says it is
   * staged: only the swap is left (review UT-4/UP-6) */
  bool   commit_swap;
} pending_rollup_t;

typedef struct {
  char   uuid[64];
  time_t last_try;
  int    tries;
  char   step[64];   /* the last attempt, for upgrade status */
  char   note[128];
} rollup_try_t;

typedef struct {
  char ip[64];
  int active_connections;    // Current active connections from this IP
  int failed_auth_count;     // Failed authentication attempts
  time_t last_failed_auth;   // Timestamp of last failed auth
  time_t blocked_until;      // Temporary block expiration (0 if not blocked)
  time_t first_seen;         // For cleanup of old entries
  time_t churn_window_start; // D1: start of current connect-rate window
  int    churn_count;        // D1: new connections counted in current window
  /* 2.5.5: the block on show in acl list, and its escalation memory */
  time_t block_start;        // start of the current (or latest) block
  time_t last_block;         // start of the latest strike block (escalation memory)
  int    level;              // strike blocks in a row within SSH_BLOCK_MEMORY
  int    strikes;            // strikes that started the current block
  int    dropped;            // connects refused during the current block
  char   reason[48];         // why the current block started
} ip_rate_limit_t;

/* Per-hub connection limits (hub_connlimits.c).  `hub set ssh ...` (the SSH
 * console's own limits) and `hub set conn ...` (the limits shared by every
 * connection) edit this; it lives in .irchub.cnf as `ssh|<name>|<value>` and
 * `conn|<name>|<value>` lines, written only for values that differ from the
 * built-ins.  The main thread owns it; the console thread gets a copy
 * published under hub_console.c's mutex (console_publish_limits). */
typedef struct {
  /* ssh group */
  int preauth;       /* SSH logins in progress, all addresses               */
  int preauthip;     /* ... and from one address (<= preauth)               */
  int sessions;      /* open consoles                                       */
  int grace;         /* connect -> shell, seconds                           */
  int authtries;     /* refused keys per connection before the drop         */
  int idle;          /* seconds without a keystroke                         */
  int authfail_n, authfail_s;   /* refused SSH logins per address per window */
  int connect_n, connect_s;     /* new SSH connections per address / window  */
  int block;         /* base SSH block, seconds (doubles per repeat)        */
  int cmdrate_n, cmdrate_s;     /* console commands per session / window     */
  /* conn group: shared by bots, peers and SSH */
  int perip;                    /* connections at once from one address      */
  int churn_n, churn_s, churn_block;  /* new connections per window -> block */
  int fail_n, fail_s, fail_block;     /* failed logins per window -> block   */
  int startups_start, startups_rate, startups_full;  /* 13b random early drop */
} hub_conn_cfg_t;

/* Built-ins (the former compile-time constants). */
#define SSH_DEF_PREAUTHIP   2
#define SSH_DEF_AUTHFAIL_N  3
#define SSH_DEF_AUTHFAIL_S  3600
#define SSH_DEF_CONNECT_N   6
#define SSH_DEF_CONNECT_S   60
#define SSH_DEF_BLOCK       300
#define SSH_DEF_CMDRATE_N   20
#define SSH_DEF_CMDRATE_S   10
#define SSH_BLOCK_MAX       86400   /* escalation ceiling: 24 h            */
#define SSH_BLOCK_MEMORY    86400   /* a repeat within this doubles        */
#define MAX_SSH_IPS         256
#define SSH_SUCCESS_MEMORY  86400   /* an address with a console login this recent skips the
                                       connect window and the churn block (not authfail/ACL) */

/* One address in the SSH-only table (D26): refused logins and the connect
 * window of connections that sniffed as SSH.  Separate from ip_rate_limit_t,
 * so an admin's mistyped keys never block a bot or peer on the same address. */
typedef struct {
  char   ip[64];
  time_t win_start;      /* connect window */
  int    conn_n;
  time_t fail_last;      /* refused-login window */
  int    fail_n;
  time_t blocked_until;
  time_t last_block;     /* start of the latest block (escalation memory) */
  int    level;          /* blocks in a row within SSH_BLOCK_MEMORY */
  time_t last_seen;
  time_t last_success;   /* latest successful console auth (0 = never) */
  int    dropped;        /* 2.5.5: SSH connects refused during the current block */
  int    strikes;        /* what started the current block (logins or connects) */
  char   reason[48];
} ssh_ip_t;

/* IP allow/deny list entry (the admin console 0x38-0x3D).  The lists are local to
 * this hub: never replicated to peers, never pushed to bots; config lines
 * w|<pattern>|<ts> (allow) and x|<pattern>|<ts> (deny), wc|/xc| for the
 * console scope.  IPv4 or IPv6 (2.5.5 H4).  pattern is canonical
 * (hub_ip_format of the network, host bits cleared): a bare address, or
 * network/N when N is shorter than the family's 32 / 128 bits.
 * family/net/prefix are its parsed form (IPv4 in net[0..3]). */
#define MAX_IP_ACL_ENTRIES 64          /* per list */
#define IP_ACL_PATTERN_MAX 44          /* canonical: 39-char IPv6 + "/128" + NUL */
#define IP_ACL_INPUT_MAX   50          /* typed / loaded: 45-char IPv6 text + "/128" + NUL */
#define IP_ACK_LINE_MAX    72          /* xc|<pattern>|<20-char ts>\n + NUL */
#define IP_ACL_HIT_LINE_MAX 96         /* ah|xc|<pattern>|<20-char ts>|<20-digit hits>\n + NUL */
/* 2.5.7: who set an entry and why (am| lines, acl list BY / REASON).  The
 * reason is typed text: at most ACL_REASON_MAX bytes of UTF-8, no control
 * characters and no '|' (as a ban reason); the name rides field_codec, so
 * its stored form is up to 3x. */
#define ACL_REASON_MAX     120
#define ACL_BY_NAME_MAX    63          /* hub_user_record_t.name - 1 */
#define ACL_META_LINE_MAX  512         /* am|xc|<pattern>|<uuid>|<name esc>|<reason>\n + NUL */
_Static_assert(6 + IP_ACL_PATTERN_MAX + 37 + 3 * ACL_BY_NAME_MAX + ACL_REASON_MAX + 4 <=
               ACL_META_LINE_MAX, "ACL_META_LINE_MAX fits a whole am| line");
typedef struct {
  char     pattern[IP_ACL_PATTERN_MAX];
  uint8_t  net[16];          /* network bytes, host bits cleared */
  int      family;           /* AF_INET or AF_INET6 */
  int      prefix;           /* 0..32 (AF_INET) or 0..128 (AF_INET6) */
  time_t   added;
  bool     console;          /* D27: applies only once the first bytes say SSH */
  /* 2.5.6: the last connection this entry decided and how many it decided
   * (acl list LAST HIT / HITS).  Kept in memory; written (ah| lines) with
   * the next config write, at the latest on a graceful shutdown. */
  time_t   last_hit;
  unsigned long long hits;
  /* 2.5.7: the admin who added it (uuid, and the name it had then) and the
   * reason typed; all "" for an entry from an older config. */
  char     by_uuid[37];
  char     by_name[ACL_BY_NAME_MAX + 1];
  char     reason[ACL_REASON_MAX + 1];
} hub_ip_acl_t;

/* 2.5.7: a mesh-wide deny entry (hub_gacl.c), synced as
 *   gx|<pattern>|<a|c>|<add_ts>|<del_ts>|<by_uuid>|<by_name>|<by_hub>|<reason>|<del_by>
 * e carries pattern/net/scope, who added it and why, and this hub's own hits
 * (never synced; saved as ah|g / ah|gc).  Live when add_ts > del_ts.
 * MAX_GLOBAL_ACL counts live entries AND tombstones; an add past
 * MAX_GLOBAL_ACL_LIVE live entries is refused. */
/* MAX_GLOBAL_ACL_LIVE / MAX_GLOBAL_ACL / GACL_LINE_MAX: above, with
 * REVOKE_RECORDS_MAX (the bulk ceilings use them). */
_Static_assert(3 + IP_ACL_PATTERN_MAX + 3 + 2 * 20 + 3 * 37 + 3 * ACL_BY_NAME_MAX +
               ACL_REASON_MAX + 12 <= GACL_LINE_MAX, "GACL_LINE_MAX fits a whole gx| line");
typedef struct {
  hub_ip_acl_t e;
  time_t       add_ts, del_ts;
  char         by_hub[37];   /* the hub the add was typed on */
  char         del_by[37];   /* the admin who removed it (uuid) */
} hub_gacl_t;

/* One bot-wide ignore a bot reported (CMD_BOT_FLOOD, 2.5.7 BF-3). */
typedef struct {
  char   bot[64];                    /* the bot's uuid */
  char   kind[FLOOD_KIND_MAX];       /* cmd msg ctcp quiet */
  char   source[FLOOD_SRC_MAX + 1];  /* host, user name, or "*" */
  int    n, s;                       /* the limit it tripped */
  time_t since, until;               /* unix seconds; until > now = live */
} hub_flood_t;
enum { GACL_SAME, GACL_STORED, GACL_ADDED, GACL_REMOVED };

/* The hub a delayed `hub set address` is for: its uuid, else the address it
 * had when the lookup began (an old config's hub has no uuid yet). */
typedef struct {
  bool set;
  char uuid[64];
  char ip[HUB_ADDR_MAX];
  int  port;
} hub_addr_pin_t;

typedef struct {
  /* The address as configured: an IP literal (canonical text) or, since
   * 2.5.6, a lowercase host name (hub_addr_canon), looked up per dial. */
  char ip[HUB_ADDR_MAX];
  int port;
  char uuid[64];            // Remote peer's UUID
  char friendly_name[64];   // Remote peer's friendly name
  char remote_ip[64];       // Actual connection IP (from socket)
  bool connected;
  int fd;
  int remote_connected_count;
  int remote_total_peers;
  time_t last_mesh_report;
  /* What the remote hub reported in its presence h item.  Volatile and
   * never serialized: these only feed the bots tree's uptime/version columns. */
  time_t remote_started;
  char   remote_version[ROSTER_VERSION_MAX + 1];
  /* Its code base ("c" / "rs"), from the roster's v| line; "" until a hub
   * that sends one reports in. */
  char   remote_variant[ROSTER_VARIANT_MAX + 1];
  /* When the link last went down (volatile, 0 = not since this hub started):
   * the console's "down since". */
  time_t link_down_at;

  /* Peer auth (HUBv3): per-peer Curve25519 public keys. has_pubkey is
   * required — a peer without one is refused (there is no shared secret). */
  unsigned char ed_pub[ED25519_KEY_LEN];
  unsigned char x25519_pub[X25519_KEY_LEN];
  bool has_pubkey;
  /* 2.5.5 network id it reported on this link (volatile; "" = none yet) and
   * whether that id disagreed with ours, both sealed (link refused, logged
   * once until it agrees). */
  char net_id[NETID_HEX_LEN + 1];
  char net_flag;            /* 'P' / 'S' / 0 */
  bool net_bad;
  /* 2.5.6, a host-name address only (volatile): the lookup in flight for
   * the next dial (0 = none), the last good answer (hub show's resolved
   * row, ip_known) and the last failure.  dial_next rotates the dial
   * through the answer's addresses, one per attempt. */
  uint64_t resolve_job;
  time_t resolve_started;   /* RS-1: when resolve_job began */
  char     resolved[HUB_RESOLVE_MAX][HUB_IP_TEXT_MAX];
  int      resolved_n;
  time_t   resolved_at;
  int      resolve_err;     /* HUB_RESOLVE_*, of the last lookup */
  time_t   resolve_err_at;
  unsigned dial_next;
  /* hub set <hub> address (volatile): dial at the next hub_check_peers, not
   * at the next PEER_RECONNECT_INTERVAL round. */
  bool     dial_now;
} hub_peer_config_t;

/* One entry of the known-hub set: the fingerprint (hl| form) of a hub key
 * some hub of this network runs or peers with, and when it was last
 * announced (the announcer's clock).  hub_netid.c. */
typedef struct {
  char   fp[HL_FP_LEN + 1];
  char   uuid[64];          /* informational, may be "" */
  time_t ts;
  bool   gone;              /* removed (hub del, a key change): left out of
                               network show, still known until KNOWN_HUB_TTL
                               (no bot is held for it); a hub still using it
                               re-announces it */
} known_hub_t;

typedef enum { CLIENT_BOT, CLIENT_ADMIN, CLIENT_HUB } client_type_t;

/* Core-side state of one SSH console (hub_console_core.c).  Allocated only
 * for an internal admin connection; NULL on every network client. */
struct hub_console_link;

/* Queued outbound message — pre-encryption.  payload is malloc'd. */
typedef struct queued_msg {
  uint8_t            cmd;                /* protocol opcode (CMD_*) */
  lane_t             lane;               /* which lane this lives in (for accounting) */
  /* Coalesce key: typically "<origin_hub_uuid>|<key>|<bot_uuid>" — up to
   * 36 + 16 + 36 + separators ≈ 90 chars. Sized with headroom. */
  char               coalesce_key[160];
  uint64_t           lamport_seq;        /* monotonic per origin_hub_uuid */
  char               origin_hub_uuid[64];
  int                payload_len;
  unsigned char     *payload;            /* malloc'd plaintext */
  /* A config push to a bot (CMD_CONFIG_DATA / CMD_CONFIG_DELTA from
   * send_config_to_bot): written, it moves the bot's cfg_base; a PURGE line,
   * also CMD_CONFIG_DATA, does not. */
  bool               cfg_frame;
  struct queued_msg *next;
} queued_msg_t;

typedef struct {
  queued_msg_t *head;
  queued_msg_t *tail;
  int           count;
  int           bytes;     /* sum of payload_len in this lane */
} queue_lane_t;

typedef enum {
  BOT_AUTH_IDLE = 0,
  BOT_AUTH_UUID_RECEIVED,
  BOT_AUTH_CHALLENGE_SENT,
  BOT_AUTH_SIGNATURE_RECEIVED,
  BOT_AUTH_COMPLETE,
  BOT_AUTH_QUARANTINE   /* revoked bot proved its key, told to retire */
} bot_auth_state_t;

/* 2.5.7 clock check (hub_clock.c): what one linked peer's clock looks like
 * from here.  Volatile, per link: it dies with the connection.  Never used to
 * set anything: only the warning, hub stats and the console guard read it. */
#define SKEW_RING 5
typedef struct {
  long long ring[SKEW_RING]; /* last offsets, ms: peer clock minus ours      */
  int n;                     /* samples held (<= SKEW_RING)                  */
  int head;                  /* next slot to write                           */
  long long med_ms;          /* median of the ring, once `known`             */
  bool known;                /* SKEW_MIN_SAMPLES held                        */
  bool warned;               /* above SKEW_WARN_MS, not yet below SKEW_CLEAR_MS */
  bool q_out;                /* a query is outstanding                       */
  uint32_t q_nonce;          /* ... its nonce                                */
  long long q_mono_ms;       /* ... sent at (monotonic ms)                   */
  long long q_wall_ms;       /* ... sent at (our wall clock, ms)             */
  uint32_t nonce_ctr;
  int warm;                  /* queries sent since the ring was empty        */
  long long next_q;          /* next query due (monotonic s; 0 = in 2 s)     */
  long long last_reply;      /* last query answered (monotonic s, rate limit) */
  long long last_ok_mono_ms; /* newest kept sample (monotonic ms)            */
  uint32_t taken, dropped;   /* samples kept / refused (late or odd)         */
} hub_skew_t;

#define P2_Y_SLOTS        8     /* origins remembered per link for the Y| rate limit */
typedef struct {
  int fd;
  char ip[64];
  char id[64];
  unsigned char session_key[32];
  bool authenticated;
  client_type_t type;
  time_t last_seen;
  time_t last_pong_sent;
  hub_skew_t skew;              /* 2.5.7: a peer link: its clock against ours */
  time_t relay_window;          /* second the relay count is for         */
  int relay_count;              /* CMD_BOT_RELAY in that second           */
  time_t write_wait_since;      /* output queued, no byte taken since     */
  time_t drop_logged;           /* last queue-drop warning for this client */
  int drop_unlogged;            /* drops since, not yet in a warning       */
  time_t overflow_at;           /* 2.5.7: its own lane last dropped oldest  */
  bool query_held_logged;       /* 2.5.7: "query before sequencing" logged  */
  bool superseded;              /* a newer session of this bot replaced it */
  bool p2_seen;                 /* peer: it sent a CMD_PRESENCE2 record     */
  bool p2_d;                    /* peer: its own S said caps d (G1 detail)   */
  bool p2_h;                    /* peer supports history body fingerprints */
  bool p2_g;                    /* peer: its own S said caps g (2.5.7 gx|)   */
  bool p2_t;                    /* peer: its own S said caps t (2.5.7 J|, a server's TLS) */
  bool p2_dsent;                /* ... and our detail snapshot went to it    */
  char p2_y_o[P2_Y_SLOTS][64];  /* CL-13: origins this peer's Y| was answered for, */
  int64_t p2_y_ms[P2_Y_SLOTS];  /* ... and when (monotonic ms)               */
  bool peer_heard;              /* peer: a frame from it opened (a dialled  */
                                /* link is not up until the far end speaks) */
  bool result_relayed;          /* this link's one relayed UPGRADE_RESULT  */
  /* Review 6 (CMD_LINK_SEQ): its offer seen, our go queued / sealed, its go
   * seen; the counters of the frames sealed / opened since. */
  bool link_offered;
  bool link_go_queued;
  char link_dir_tx;             /* direction bytes of our / its frames      */
  char link_dir_rx;
  bool link_tx_seq;
  bool link_rx_seq;
  uint64_t link_tx_ctr;
  uint64_t link_rx_ctr;
  time_t auth_at;               /* 2.5.7 (HC-5): when the link authenticated;
                                   LINK_SEQ_DEADLINE runs from here (0 = n/a) */
  time_t replace_window;        /* start of the hour replace_count is for  */
  int replace_count;            /* live sessions of this bot replaced      */
  time_t connected_at;             // D4: when the socket was accepted/created
  bool inbound;                    // accepted on the listener (subject to the IP lists)
  /* bot del of this connected bot: CMD_BOT_RETIRE sent at retire_sent; every
   * other frame from it is dropped, and it is closed on CMD_BOT_RETIRE_ACK or
   * after RETIRE_GRACE_SEC. */
  bool retiring;
  time_t retire_sent;
  /* CMD_BOT_RETIRE could not be queued: closed at the next maintenance pass. */
  bool retire_unsent;
  /* Its uuid is on the revoke list: the handshake checks the revoke list's
   * key and ends in BOT_AUTH_QUARANTINE (CMD_BOT_RETIRE as the ACK). */
  bool quarantine;
  /* An SSH console's socketpair end (docs/console.md): an admin connection
   * the console thread already authenticated.  Plaintext frames, no pings,
   * no CLIENT_TIMEOUT (the console has its own idle timeout). */
  bool internal;
  /* Never reused while the process lives (hub_next_conn_serial): what a late
   * answer is bound to, so a console that took over a closed one's fd never
   * gets a reply it did not ask for. */
  uint64_t conn_serial;
  struct hub_console_link *console;
  /* First-bytes sniff of an accepted connection: until 4 bytes are there (or
   * CONSOLE_SNIFF_MS passed) it is not read, so an "SSH-" stream can be
   * handed to the console thread untouched. */
  bool sniff_pending;
  long long sniff_deadline_ms;
  /* Review 16: an outbound peer link whose non-blocking connect() is still
   * in flight (since dial_started), to the peer with uuid dial_uuid.  Only
   * its writability is watched; hub_finish_dials completes it. */
  bool dialing;
  time_t dial_started;
  char dial_uuid[64];
  char dial_hp[HUB_HOSTPORT_MAX];             /* CL-02: that peer's "address:port" (tells apart peers with no uuid yet) */
  /* Set by a handler that found this bot or peer below MESH_MIN_VERSION (or
   * a push below BOT_PROTO_USER_FLAGS): the dispatch then drops the link. */
  bool refused;
  /* A hard send() error or a full URGENT lane: the maintenance pass drops the
   * link (a part-sent frame would break the stream). */
  bool send_dead;
  /* HM-4: set where increment_active_connections ran for this client, so a
   * dial (never counted) does not lower the peer address's counter. */
  bool conn_counted;
  /* 2.5.5 network id, bots: hl_checked = this link's hl| was looked at (or
   * the bot sent a push without one); foreign_hold = it names a hub key the
   * network never knew, so nothing is taken from it and no config goes to it
   * (hub_bot_foreign_check).  hold_logged: its warning went out this link. */
  bool hl_checked;
  bool foreign_hold;
  bool hold_logged;
  /* It pushed ni| sealed into another network: held for good on this link
   * (no hl| lifts it) until it drops itself on our CMD_NET_ID.  The link is
   * not cut here: a cut could drop the queued CMD_NET_ID with it, and the
   * bot would redial this hub at once instead of skipping it. */
  bool net_mismatch;
  /* A peer whose version is not known yet: no config sync goes to it and
   * none from it is taken in (hub_peer_enqueue_sync / process_peer_sync)
   * until its first roster names a version at MESH_MIN_VERSION or newer;
   * then hub_peer_sync_release sends a full sync and asks for one. */
  bool sync_held;
  /* CMD_CHAN_EVENT rate limit for this connection (CHAN_EVENT_MAX_PER_WINDOW
   * per CHAN_EVENT_WINDOW seconds); dropped events are counted. */
  time_t chan_ev_window;
  int    chan_ev_count;
  int    chan_ev_dropped;
  /* CMD_BOT_FLOOD rate limit (FLOOD_REPORT_MAX per CHAN_EVENT_WINDOW, BF-3) */
  time_t flood_ev_window;
  int    flood_ev_count;
  /* CMD_USER_CHAN_REQUEST rate limit for this connection */
  time_t uchan_req_window;
  int    uchan_req_count;
  unsigned char *recv_buf;         // D2: heap; PREAUTH_BUF_SIZE then MAX_BUFFER
  int           recv_cap;          // D2: allocated capacity of recv_buf
  bot_auth_state_t bot_auth_state;
  unsigned char challenge[32];
  unsigned char bot_eph_x25519_priv[32];
  unsigned char bot_eph_x25519_pub[32];
  bool bot_eph_priv_set;
  /* 2.5.7 (HC-1): the bot sent uuid || nonce (v2 handshake); its nonce, kept
   * only until the session key is derived, then wiped. */
  bool bot_auth_v2;
  unsigned char bot_nonce[BOT_AUTH_NONCE_LEN];
  int recv_len;
  int recv_off;                 /* unread data is recv_buf[recv_off..recv_len) */

  /* ---- Outbound queue (per-lane FIFOs, drained on POLLOUT) ---- */
  queue_lane_t out_lanes[LANE_COUNT];
  int          out_total_bytes;

  /* In-flight cipher buffer for partial writes.  When non-empty the FD must
   * be watched for writability until offset == len, before any new message
   * is encrypted. */
  unsigned char *writing_buf;      // D2: heap; PREAUTH_BUF_SIZE then MAX_BUFFER+64
  int           writing_cap;       // D2: allocated capacity of writing_buf
  int           writing_len;
  int           writing_offset;

  /* Per-peer/client byte-rate accounting (1-second window). */
  time_t        bw_window_start;
  int           bw_bytes_in_window;

  /* Presence this bot reported via CMD_BOT_PRESENCE.  Per connection, and
   * volatile on purpose: a bot that reconnects re-reports, and a bot that
   * never reports simply shows blank fields in the tree.  Never persisted. */
  char   bot_version[ROSTER_VERSION_MAX + 1];
  char   bot_server[ROSTER_SERVER_MAX + 1];
  /* Server pool (CMD_BOT_IRC_LINK, volatile): the pool entry the bot's IRC
   * link uses and its state ("connecting"/"up"/"down"/"idle", "" = unknown). */
  char   bot_irc_entry[POOL_UUID_LEN + 1];
  char   bot_irc_link[12];
  char   bot_irc_network[POOL_NET_NAME_MAX + 1]; /* 005 NETWORK= (IRC_LINK 4th field) */
  char   bot_irc_why[POOL_LINK_WHY_MAX + 1];      /* IRC_LINK 5th field (2.5.5), "" = none */
  char   bot_irc_src[ROSTER_IP_MAX + 1];  /* CMD_BOT_IRC_SRC: its vhost, canonical; "" = none */
  bool   pool_report_bad_noted; /* a malformed server report was logged (once a link) */
  char   bot_chan_state[CHAN_STATE_MAX];          /* CMD_BOT_CHAN_STATE, "" = none   */
  char   bot_variant[ROSTER_VARIANT_MAX + 1]; /* "c" / "rs", "" = unreported */
  char   bot_cron[CRON_STATUS_MAX + 1];       /* "" = unreported */
  int    cron_sent;                           /* last CMD_CRON_SET + 1, 0 = none */
  bool   late_prepared;                       /* joined a run in flight already */
  bool   plan_capable;                        /* a peer that speaks CMD_UPGRADE_PLAN */
  time_t bot_started;              /* bot's own start time, 0 = unreported  */
  uint64_t bot_link_ord;           /* phase 4: bot's link-order counter, 0 = unreported */

  /* SHA-256 of the last full config queued to this bot (CMD_CONFIG_DATA), so
   * a broadcast push that would repeat it is skipped.  Only valid while that
   * push is known to be on its way: cleared when a queued config is dropped
   * on overflow and whenever the bot sends a config push of its own. */
  unsigned char cfg_sent_hash[32];
  bool          cfg_sent_valid;
  /* Config deltas (2.5.4, plan §4.3a).  cfg_base is S, the exact text this
   * bot holds once every config frame already written to its socket is
   * applied (NULL = unknown: the next push is full); cfg_base_hash its
   * SHA-256, what the keepalive's c| vouches for.  cfg_next is the text the
   * one queued config frame (cfg_queued) leaves the bot holding: at most one
   * is queued (per-bot coalesce key), it always has base S, and a newer push
   * replaces it with delta(S -> newer), never a delta on top of it.  When the
   * frame is written, S := cfg_next.  A frame lost on overflow leaves S as it
   * was and sets cfg_owed, which the next flush honours.  Both texts are
   * wiped on replace and teardown (hub_cfg_delta_release). */
  char         *cfg_base;
  size_t        cfg_base_len;
  unsigned char cfg_base_hash[32];
  char         *cfg_writing; /* plaintext baseline awaiting final send */
  size_t        cfg_writing_len;
  char         *cfg_next;
  size_t        cfg_next_len;
  bool          cfg_queued;
  bool          cfg_owed;
  /* CFG_FIRST_HOLD: when the first config was held (0 = not held), and
   * whether the hold is over (a config may go out). */
  time_t        cfg_hold_at;
  bool          cfg_hold_done;
  /* Hash-first anti-entropy (CMD_SYNC_DIGEST), for a peer link: rounds sent
   * (every SYNC_DIGEST_FULL_EVERY-th is full), the kinds that differed in
   * consecutive rounds and how many times, and the last stuck warning. */
  int           sd_rounds;
  int           sd_stuck_n;
  struct { char kind[SYNC_DIGEST_KIND_MAX + 1]; int n; } sd_stuck[SYNC_DIGEST_KINDS_MAX];
  time_t        sd_warned;
  /* This connection has pushed its config once: the first push is answered
   * with a full config even when it changed nothing (a reconnecting bot may
   * hold a stale copy, e.g. its own old key after a rekey). */
  bool          pushed;

  /* SHA-256 of the last bot tree queued to this bot (CMD_BOT_TREE): a change
   * push that would repeat it is skipped.
   * Cleared when a queued tree is dropped on overflow. */
  bool          tree_sent_valid;
  uint64_t      tree_sent_seq;     /* phase 5: the tree version this bot holds  */
  time_t        tree_pull_at;      /* last CMD_BOT_TREE_PULL served             */
  bool          tree_pull_due;     /* one came inside TREE_PULL_MIN_GAP: held   */
} hub_client_t;

// Track recently processed PURGE messages to prevent feedback loops
typedef struct {
  time_t cutoff;       // PURGE cutoff timestamp
  char id[PURGE_ID_HEX + 1]; // origin's purge id ("" from pre-id hubs)
  time_t received_at;  // When this PURGE was received/processed
} recent_purge_t;

// Track recently seen OP_FORWARD_REQUEST IDs to prevent packet storms
typedef struct {
  char   request_id[SEEN_FORWARD_ID_MAX]; // Unique request ID
  time_t seen_at;        // When we first processed this request
  uint64_t id_hash;      /* HL3-9: FNV-1a of the id as given, compared first */
} seen_forward_t;

/* `channel who` (hub_chanwho.c): the origin's join of one bot's CHAN_WHO
 * chunks, and the parsed view of the joined body. */
typedef struct {
  char  *buf;                            /* heap, CHAN_WHO_MAX + 1          */
  size_t len;
  int    seq;                            /* the next chunk expected         */
  bool   done, bad;                      /* more=0 seen / out of order, cap */
} chanwho_acc_t;
typedef struct {
  int  rank;                             /* 0 @, 1 %, 2 +, 3 none           */
  char nick[MAX_NICK];
} chanwho_nick_t;
typedef struct {
  bool topic_known, modes_known, capped;
  char topic[CHAN_WHO_TOPIC_MAX], topic_by[MAX_MASK_LEN], modes[64], key[64];
  long long topic_at, limit;
  chanwho_nick_t *nicks;                 /* heap, sorted irssi-style        */
  int  n, cnt[4];                        /* per rank                        */
} chanwho_view_t;
void chanwho_reset(chanwho_acc_t *a);   /* wipe + free, all fields zero   */
/* 0 joined; -1 dropped (bad seq/order, no memory), -2 over CHAN_WHO_MAX.
 * seq "0" starts afresh (the next bot's answer). */
int  chanwho_add(chanwho_acc_t *a, const char *seqs, const char *more, const char *body,
                 size_t bl);
bool chanwho_complete(const chanwho_acc_t *a);
int  chanwho_parse(const char *body, chanwho_view_t *v); /* 0 ok, -1 no memory */
void chanwho_view_free(chanwho_view_t *v);

/* One election (see CMD_CHAN_PROBE).  `from_fd` is the peer the question came
 * from (-1: this hub started it); `admin_fd` the console owed the answer. */
typedef enum {
  CE_PROBE,      /* asking our own bots                                 */
  CE_LOCAL_DO,   /* one of our bots was handed the action               */
  CE_MESH_WAIT,  /* origin: flooded, collecting the other hubs' answers  */
  CE_MESH_DO,    /* origin: one hub was handed the action               */
  CE_ACKED,      /* relay: answered the origin, routing DO/DONE now     */
  CE_HOLD,       /* origin: its mesh view is still settling (restart or
                    relink); asks the mesh once it has, CHAN_ELECT_HOLD_MAX */
  CE_GATHER      /* origin, batched own op: collecting the local bots' own op
                    requests for CHAN_ELECT_BATCH_WAIT s before the probe   */
} chan_elect_phase_t;

typedef struct {
  char uuid[64];
  char nick[MAX_NICK];
  char st;                               /* a asked, y ready, n no, t tried */
  char reason[CHAN_ELECT_REASON_MAX];
} chan_elect_bot_t;

typedef struct {
  char uuid[64];
  char name[64];
  int  fd;                               /* the peer its answer came from */
  uint64_t serial;                       /* ...and that link's conn_serial */
  int  asked, ready;
  bool tried;
} chan_elect_hub_t;

/* One bot a batched own-op election serves.  st: p waiting, d handed to the
 * current bot / hub, o opped, x denied (+bitch).  reply_fd -1 on a relay. */
typedef struct {
  char   uuid[64];
  char   nick[ESC_NICK_MAX];
  char   hostmask[MAX_MASK_LEN];
  char   rid[USER_CHAN_RID_MAX + 1];
  int    reply_fd;
  uint64_t reply_serial;
  char   st;
} chan_elect_target_t;

typedef struct {
  bool   active;
  char   id[64];
  bool   origin;
  bool   flooded;                        /* origin: ELECT_FWD went out      */
  int    from_fd;
  uint64_t from_serial;                  /* from_fd's conn_serial         */
  int    admin_fd;
  uint64_t admin_serial;                 /* admin_fd's conn_serial        */
  char   kind[8];
  char   channel[MAX_CHAN];
  char   requester[64];
  char   nick[ESC_NICK_MAX];
  char   hostmask[MAX_MASK_LEN];
  chan_elect_phase_t phase;
  time_t phase_at, created;
  chan_elect_bot_t bots[MAX_CLIENTS];
  int    bot_n;
  chan_elect_hub_t hubs[MAX_MESH_HUBS];
  int    hub_n;
  /* the most hubs any answer said it knows, itself included: a hub that has
   * just restarted or relinked may know only its neighbours yet, and must
   * not take their answers for the whole mesh's */
  int    mesh_known;
  bool   held;                           /* CE_HOLD was used (only once)   */
  char   doing[64];                      /* bot (CE_LOCAL_DO) or hub uuid  */
  /* a person's request from a bot (CMD_USER_CHAN_REQUEST): the answer goes
   * back to that connection as CMD_USER_CHAN_RESULT; reply_fd -1 = none */
  int    reply_fd;
  uint64_t reply_serial;
  char   reply_rid[USER_CHAN_RID_MAX + 1];
  /* the requesting bot's OWN op / invite / key / unban (CMD_CHAN_REQUEST with
   * a rid, 2.5.4): answered ok / none / denied, never fail (2026-11-23 plan) */
  bool   reply_own;
  /* kind "ban" (ban add / channel ban): the record just stored, for the
   * ban.added answer the console gets when the election ends */
  time_t ban_expires;
  bool   ban_sticky, ban_existed;
  char   ban_reason[BAN_REASON_MAX + 1];
  /* kind "who", origin only: the CHAN_WHO chunks joined (hub_chanwho.c;
   * freed by ce_release) */
  chanwho_acc_t who;
  /* a batched own op (heap, CHAN_ELECT_BATCH_MAX; freed by ce_release); NULL
   * for every other election.  tg[0] is the requester above. */
  chan_elect_target_t *tg;
  int    tg_n;
} chan_elect_t;

/* One roll call (see CMD_HUB_ROLLCALL).  As the asking hub: the hubs it waits
 * on and which have answered.  As a relay: the link to route answers back on. */
typedef enum { RC_FOR_START = 1, RC_FOR_STEP = 2 } rollcall_purpose_t;
typedef struct {
  bool   active;
  bool   origin;
  char   id[ROLLCALL_ID_LEN];
  time_t started;
  int    from_fd;                        /* relay: the peer it came from */
  uint64_t from_serial;                  /* ...and that link's conn_serial */
  rollcall_purpose_t purpose;            /* origin only */
  int    want_n;
  char   want[MAX_MESH_HUBS][64];        /* origin: uuid of every hub asked */
  char   want_name[MAX_MESH_HUBS][64];
  bool   got[MAX_MESH_HUBS];
} hub_rollcall_t;

/* One bot's live presence, as reported by the hub it is connected to.  Purely
 * in-memory: never written to the config, never tombstoned, never purged.  An
 * entry whose reported_at falls behind BOT_ROSTER_TTL is dropped, so a bot
 * that disconnects — or a whole hub that dies — ages out on its own. */
typedef struct {
  char   hub_uuid[64];                    /* hub that reported this bot   */
  char   hub_name[64];                    /* its friendly name, for display */
  char   bot_uuid[64];
  char   nick[MAX_NICK];
  char   version[ROSTER_VERSION_MAX + 1];
  char   variant[ROSTER_VARIANT_MAX + 1]; /* code base: "c" / "rs" / ""  */
  char cron[CRON_STATUS_MAX + 1];
  char   server[ROSTER_SERVER_MAX + 1];   /* the bot's IRC link           */
  time_t connected_at;                    /* bot's own start, for uptime  */
  time_t link_since;                      /* bot -> its hub link, 0 = unknown */
  uint64_t link_ord;                      /* phase 4: bot's link-order counter, 0 = unknown */
  char   ip[ROSTER_IP_MAX + 1];           /* bot's address as its hub sees it */
  char   src[ROSTER_IP_MAX + 1];          /* 2.5.5: its IRC vhost (p2 'b' field 10), "" = none */
  time_t reported_at;                     /* local clock: drives the TTL  */
  uint64_t p2_stamp;                      /* arrival order vs presence v2 records */
  char   irc_entry[POOL_UUID_LEN + 1];    /* pool: the entry its IRC link uses (i|) */
  char   irc_link[12];                    /* pool: connecting / up / down / idle    */
  char   irc_network[POOL_NET_NAME_MAX + 1]; /* i| field 4: the server's NETWORK=     */
  char   irc_why[POOL_LINK_WHY_MAX + 1];  /* p2 i field 5: why off its order's first */
  char   chan_state[CHAN_STATE_MAX];      /* j|: the bot's channels (bot show)       */
} bot_roster_t;

/* One peer link a hub reports in its presence l item: a peer it is
 * configured with and whether that link is up right now. */
typedef struct {
  char uuid[64];
  char name[64];
  bool online;
} mesh_link_t;

/* What this hub knows about another hub anywhere in the mesh, from that
 * hub's presence v2 detail (hub_roster_p2_detail).  Volatile like the roster:
 * dropped once nothing refreshed it within BOT_ROSTER_TTL. */
typedef struct {
  char        uuid[64];
  char        name[64];
  time_t      started;
  char        version[ROSTER_VERSION_MAX + 1];
  char        variant[ROSTER_VARIANT_MAX + 1];
  char        cron[CRON_STATUS_MAX + 1];
  mesh_link_t links[MAX_PEERS];
  int         link_count;
  bool        have_links;   /* its l items have been applied              */
  time_t      links_at;     /* local clock: when that list was last applied */
  time_t      reported_at;  /* local clock: drives the TTL                */
} mesh_hub_t;

/* ---- Presence v2, phases 1-2 (hub_presence2.c) ----
 * Each hub publishes one record {origin, epoch, seq, caps, links, bots}.
 * epoch is a boot counter persisted in P2_EPOCH_FILE (never the clock), seq
 * counts published changes.  Records are flooded (ttl, split horizon) when
 * they change, pulled on link-up through a digest, and walked breadth-first
 * for reachability: a link counts only when both ends list it.  Since 2.5.6
 * (G1) the records and their detail items are the only presence gossip. */
#define P2_EPOCH_FILE     ".irchub.epoch"
#define P2_TTL_HOPS       16
#define P2_MAX_LINKS      16
#define P2_MAX_BOTS       128
#define P2_ID_MAX         63
#define P2_CAPS_MAX       15
#define P2_MAX_FRAME      16384
#define P2_EPOCH_MAX      (1ULL << 40)
#define P2_SEQ_MAX        (1ULL << 48)
#define P2_EPOCH_JUMP     1024ULL      /* relayed epoch jump refused above this */
#define P2_SEQ_JUMP       (1ULL << 20) /* ... and seq jump in one epoch         */
#define P2_PULL_RETRY_MS  2000
#define P2_GRACE_MS       5000         /* unreachable this long = gone for decisions */
#define P2_FULL_EVERY_MS  300000       /* own record re-flooded at a new seq      */
#define P2_RECONCILE_MS   1000
#define P2_TICK_MS        100          /* hub_p2_tick runs at most this often    */
/* phase 2: deltas, damping, storm cap, compact digest */
#define P2_SEEN_WINDOW    64           /* per-origin seen window for D frames    */
#define P2_FLAP_WINDOW_MS 30000
#define P2_FLAP_FREE      4            /* flips per window before damping        */
#define P2_HOLD_MAX_MS    30000
#define P2_BUCKET_RATE    20           /* deltas per second ...                  */
#define P2_BUCKET_BURST   100          /* ... with this burst; past it: snapshots */
#define P2_STORM_GAP_MS   1000         /* at most one storm snapshot per gap     */
#define P2_DIGEST_MS      15000        /* H|count|fnv64 on every link            */
#define P2_MAX_ENTS       (2 * (P2_MAX_BOTS + P2_MAX_LINKS)) /* live + damped gone */
/* phase 3: the 15 s digest is the keepalive on a v2 peer link, so idle links
 * carry no pings and a link silent for 3 missed digests is dropped. */
#define P2_LINK_TIMEOUT   45           /* s: drop a v2 peer link unheard this long */
/* The jump guard trusts a held record only while its origin is heard: past
 * one full re-flood and a link timeout without a word, a far-ahead claim is
 * taken (below half the ceilings), so a stale record that still looks
 * reachable through a neighbour's links cannot refuse a real restart for good. */
#define P2_JUMP_TRUST_MS  (P2_FULL_EVERY_MS + P2_LINK_TIMEOUT * 1000)

/* ---- Presence v2 detail (G1, 2.5.5; docs/plans/2026-11-27_g1_presence_carry_design.md)
 * What the retired roster round (CMD_BOT_ROSTER, 2.5.6) carried, as one item per
 * entity of each origin: `h` this hub (name, started, version, variant, cron),
 * `l` a configured peer (name, online, position), `b` a bot (the b| fields),
 * `i` its IRC link, `j` its channels.  Key (op, id); the body is the fields
 * joined by '|', "-" for empty.  Each origin counts its item changes in its
 * own `iseq` (the S seq counts record changes only);
 * the detail epoch is the S epoch.  Only sent on a link whose peer's own S
 * said caps `d`.  Frames (CMD_PRESENCE2, d-links only):
 *   I|origin|epoch|iseq|ttl|op|id|body...   one change (op h l b i j; l- b- i- j- remove)
 *   N|origin|epoch|iseq|ttl|part|parts|items  snapshot part, items "op|id|body" by '\n'
 *   K|count|fnv64|ownfnv                    replaces H on a d-link
 *   V|o:e:i,... / U|...                     detail digest (V asks for U back)
 *   Y|origin                                pull: answered with that origin's N at ttl 0 */
#define P2_CAPS_SELF       "d,g,v,h,t" /* h: history fingerprints; d: detail (G1); g: global ACL (2.5.7);
                                      v: HUBv4 hello (2.5.7, pins the peer);
                                      t: J| records, a server's TLS setting (2.5.7) */
#define P2_BODY_FIELDS_MAX 12                    /* b has 9; room for later fields */
#define P2_BODY_MAX        (CHAN_STATE_MAX + 64) /* the longest: a j body          */
#define P2_MAX_ITEMS       (1 + MAX_PEERS + 3 * P2_MAX_BOTS)
#define P2_SPLIT_MAX       (7 + P2_BODY_FIELDS_MAX) /* I: 7 header fields + body  */
#define P2_DFRAME_BUDGET   8192                  /* one N part                     */
#define P2_DHDR_MAX        128                   /* N header, generous             */
#define P2_DPARTS_MAX      64
#define P2_DFULL_EVERY_MS  1800000               /* own items re-flooded (backstop) */
#define P2_DBUCKET_RATE    20                    /* item changes per second ...    */
#define P2_DBUCKET_BURST   100                   /* ... past it: one N per storm gap */
#define P2_DREFRESH_MS     1000                  /* own items rebuilt from live state */
#define P2_DOVERLAY_MS     ((int64_t)BOT_PRESENCE_INTERVAL * 1000) /* view rewrite + TTL */
#define P2_ITEM_FRAME_MAX  (P2_ID_MAX * 2 + 96 + P2_BODY_MAX)
_Static_assert(P2_ITEM_FRAME_MAX < P2_DFRAME_BUDGET - P2_DHDR_MAX, "an item fits one N part");
_Static_assert(P2_DFRAME_BUDGET + P2_DHDR_MAX <= P2_MAX_FRAME, "an N part fits a frame");
_Static_assert(P2_MAX_FRAME <= MAX_BUFFER, "a presence frame fits the buffer");

typedef struct {
  char  op;                            /* h l b i j                          */
  char  id[P2_ID_MAX + 1];
  char *body;                          /* heap                               */
} p2_item_t;

typedef struct {
  int        n, cap;
  p2_item_t *v;                        /* heap, sorted by (op, id)           */
} p2_items_t;

/* The detail held of one other origin. */
typedef struct {
  p2_items_t items;
  uint64_t   d_epoch, d_iseq;
  uint64_t   seen_epoch, seen_hi, seen_mask; /* I seen window (P2_SEEN_WINDOW) */
  int64_t    pull_next_ms;
  bool       dreach;                   /* reached over detail hubs only      */
  uint64_t   repair_epoch, repair_iseq, repair_hash, repair_serial; /* matched K */
  bool       sn_on;                    /* a snapshot is being collected      */
  uint64_t   sn_epoch, sn_iseq, sn_mask;
  int        sn_parts;
  p2_items_t sn;
  bool       overlay_due, was_current;
  int64_t    overlay_ms;               /* last view rewrite                  */
} p2_dst_t;

typedef struct {
  char      id[P2_ID_MAX + 1];
  long long since;                     /* its link to the origin (unix s)  */
} p2_bot_t;

typedef struct {
  char      origin[P2_ID_MAX + 1];
  uint64_t  epoch, seq;                /* epoch 0 = known name, no record yet */
  char      caps[P2_CAPS_MAX + 1];
  bool      caps_missing;              /* epoch first seen in a delta        */
  char      links[P2_MAX_LINKS][P2_ID_MAX + 1];
  int       nlinks;
  p2_bot_t *bots;                      /* heap, nbots entries                */
  int       nbots;
  uint64_t  stamp;                     /* bot_roster_t.p2_stamp order at accept */
  int64_t   pull_next_ms;
  int64_t   gone_ms;                   /* monotonic: when it became unreachable */
  bool      reach, purged;
  bool      rdirty;                    /* roster or record changed: reconcile */
  uint64_t  win_epoch, win_top, win_mask; /* D seen window (P2_SEEN_WINDOW)  */
  int64_t   heard_ms;                  /* monotonic: last S/D at its epoch   */
  p2_dst_t  d;                         /* G1 detail                          */
} p2_rec_t;

/* One of our bots or peer links, damped on its own (P2_FLAP_*). */
typedef struct {
  char      id[P2_ID_MAX + 1];
  char      kind;                      /* 'b' bot, 'l' peer link             */
  bool      live;
  long long since;                     /* bot: its link time while live      */
  int       flips;
  int64_t   window_ms, hold_ms;        /* flap window start, hold until      */
} p2_ent_t;

typedef struct {
  p2_rec_t  self;
  p2_rec_t  recs[MAX_MESH_HUBS];
  int       nrecs;
  bool      dirty;                     /* storm pending: snapshot instead of D */
  int64_t   last_flood_ms, next_full_ms, next_reconcile_ms, next_digest_ms;
  int64_t   last_tick_ms;              /* P2_TICK_MS gate                    */
  uint64_t  stamp_ctr;
  p2_ent_t  ents[P2_MAX_ENTS];
  int       nents;
  int64_t   tokens_milli, bucket_ms;   /* storm cap token bucket             */
  bool      ready;                     /* last tick's p2_ready()             */
  uint64_t  c_rx, c_rx_bad, c_tx, c_relays, c_pulls, c_heals, c_jumps, c_purges;
  uint64_t  c_deltas, c_snaps, c_held, c_digest_miss;
  /* G1 detail */
  p2_items_t own;
  uint64_t  iseq;
  bool      dstorm;                    /* detail storm: N instead of I       */
  int64_t   dstorm_last_ms, dtokens_milli, dbucket_ms, next_dfull_ms, next_drefresh_ms;
  uint64_t  c_items, c_dapplied, c_drelays, c_dsnaps, c_dsnap_ok, c_dpulls, c_ddigests, c_keys;
  uint64_t  c_dheals, c_ddups, c_dstale, c_dbad, c_dstorms, c_dviews;
  /* P2-3: digest of the live state `own` was last rebuilt from; the
   * refresh skips the rebuild while it holds (own_dg_ok) */
  uint64_t  own_dg;
  bool      own_dg_ok;
  bool      epoch_keep;  /* the epoch file could not be read at start: never replaced */
} p2_state_t;

/* Traffic counters since start, answered by CMD_ADMIN_STATS.  Readers diff two snapshots.
 * elect.started counts committed starts; provisional increments may be
 * undone within request handling. */
typedef struct {
  uint64_t rx_frames[256], rx_bytes[256];  /* by opcode, decrypted frames   */
  uint64_t tx_frames[256], tx_bytes[256];  /* by opcode, queued frames sent */
  uint64_t cfg_full;      /* full configs queued to a bot (CMD_CONFIG_DATA) */
  uint64_t cfg_full_bytes;
  uint64_t cfg_delta;     /* config deltas queued (CMD_CONFIG_DELTA)        */
  uint64_t cfg_delta_bytes;
  uint64_t cfg_delta_of;  /* full-text bytes those deltas stood in for      */
  uint64_t cfg_same;      /* skipped: that bot already has this exact one  */
  uint64_t cfg_lost;      /* queued config dropped on lane overflow        */
  uint64_t cfg_pull;      /* CMD_CONFIG_PULLs served (a bot's hash check)   */
  uint64_t pool_reports;  /* CMD_SERVER_REPORTs taken in (server pool)       */
  uint64_t pool_flagged;  /* entries this hub flagged wrong network          */
  uint64_t pool_orders;   /* server-order recomputes that changed an order   */
  uint64_t tree_full;     /* whole bot trees queued (CMD_BOT_TREE)          */
  uint64_t tree_full_bytes;
  uint64_t tree_delta;    /* tree row deltas queued (CMD_BOT_TREE_DELTA)    */
  uint64_t tree_delta_bytes;
  uint64_t tree_delta_of; /* whole-tree bytes those deltas stood in for     */
  uint64_t tree_pull;     /* CMD_BOT_TREE_PULLs served                      */
  uint64_t sync_frames;   /* PEER_SYNC / PEER_BCAST frames processed       */
  uint64_t sync_noop;     /* ... of which changed nothing                  */
  uint64_t sync_records;  /* record lines in them                          */
  uint64_t sync_applied;  /* ... of which were new and applied             */
  uint64_t sd_tx;         /* CMD_SYNC_DIGEST rounds sent (2.5.4)            */
  uint64_t sd_rx;         /* ... received and compared                      */
  uint64_t sd_match;      /* ... of which matched: nothing to repair        */
  uint64_t sd_kinds;      /* kinds that differed and were exchanged         */
  uint64_t sd_full;       /* whole-state fallbacks (stuck or malformed)     */
  uint64_t el_started;    /* channel-request elections this hub held a copy of */
  uint64_t el_batched;    /* own op requests that joined a batch instead     */
  uint64_t el_refused;    /* ... refused: the table was full                */
  uint64_t el_ended;      /* relay copies freed by ELECT_END                */
} hub_stats_t;
/* One per process (the daemon is single-threaded); defined in hub_logic.c. */
extern hub_stats_t g_hub_stats;

typedef struct {
  int listen_fd;
  int listen_fd6;            /* 2.5.5 H4: the bind_ip6 listener, or -1     */
  int port;
  char bind_ip[64];          // IP this hub advertises itself as in mesh
  char bind_ip6[64];         /* 2.5.5 H4: a second, IPv6-only listener beside an
                              * IPv4 bind_ip; "" = none.  This hub only (never
                              * synced, never in a handshake). */
  /* What the listener actually bound at startup: bind_ip / port changed
   * since take effect on the next start (the console's "pending"). */
  char listen_ip[64];
  char listen_ip6[64];       /* 2.5.5 H4: what bind_ip6 bound, or ""        */
  int listen_port;
  /* This hub's public IPv4 address as the DNS "what is my address" servers
   * see it (hub_pubip.c): looked up at -setup, every start and daily, kept
   * as public|<ip>|<ts>.  Display and advice only; never set by hand. */
  char public_ip[64];
  time_t public_ip_at;
  /* 2.5.5 network id (hub_netid.c): net_id|<hex>|<P|S>|<ts> in the config.
   * Provisional ids give way (sealed wins, then lower hex); a sealed id
   * never changes.  net_changed_at drives the seal hold, net_dirty the
   * announcement to peers and bots. */
  char   net_id[NETID_HEX_LEN + 1];
  bool   net_sealed;
  time_t net_id_ts;
  time_t net_changed_at;
  bool   net_dirty;
  /* -setup "not the first hub": net_join|<hex>|<ts>, the network this hub
   * joins on its first link (no id of its own until then, never minted). */
  char   net_join[NETID_HEX_LEN + 1];
  time_t net_join_ts;
  known_hub_t known_hubs[MAX_KNOWN_HUBS]; /* hubkey|<fp>|<uuid>|<ts> */
  int    known_hub_count;
  time_t known_restamp_at;
  char hub_uuid[64];         // This hub's UUID
  char hub_friendly_name[64]; // This hub's friendly name
  /* /proc/self/exe — the binary an upgrade replaces, and the one
   * <exe>.prev sits beside; its directory is the cwd (instance_dir_enter).
   * Resolved once in main(); see hub_update.c. */
  char executable_path[PATH_MAX];
  /* config_pass holds the plaintext AES-GCM config-file password for the
   * lifetime of the process (needed on every config write), the only
   * plaintext copy after startup: the key derivation reads it in place,
   * main()'s startup buffer is wiped at the handoff.  It is mlock'd
   * so the OS cannot page it to swap, and OPENSSL_cleanse'd at shutdown.
   *
   * Threat model: mlock prevents swap-file / hibernate leaks.  A root process
   * with ptrace or /proc/<pid>/mem access CAN still read this field while the
   * hub is running — that is unavoidable without hardware-backed key storage.
   * The real defences are OS-level: ptrace_scope, process isolation, and
   * filesystem permissions on the config file itself. */
  char config_pass[128];
  /* Review 23: the config key, derived once (the load, else the first write)
   * and reused with the salt it was derived with; every write takes a fresh
   * IV.  A 600k-round PBKDF2 per write stalled the event loop ~0.5 s.  Reset
   * by hub_set_config_pass (a new password derives anew); mlock'd with
   * config_pass, wiped at shutdown. */
  unsigned char cfg_key[32];
  unsigned char cfg_key_salt[SALT_SIZE];
  bool cfg_key_set;
  /* Review 7: the hello replay cache (HELLO_SEEN_MAX, a ring). */
  unsigned char hello_seen[HELLO_SEEN_MAX][32];
  time_t hello_seen_at[HELLO_SEEN_MAX];
  int hello_seen_next;

  unsigned char hub_ed25519_priv[32];
  unsigned char hub_ed25519_pub[32];
  unsigned char hub_x25519_priv[32];
  unsigned char hub_x25519_pub[32];
  bool hub_keys_loaded;

  hub_client_t *clients[MAX_CLIENTS];
  int client_count;

  bot_config_t bots[MAX_BOTS];
  int bot_count;

  // GLOBAL CONFIG STORE (Shared by all bots)
  config_entry_t global_entries[MAX_GLOBAL_ENTRIES];
  int global_entry_count;
  /* Derived from global_entries[] (hub_storage.c): hash index of (class,
   * folded identity) -> entry index + 1, entries per class, and live bans per
   * channel.  hub_global_reindex() rebuilds all of it. */
  int global_idx[GLOBAL_IDX_SLOTS];
  global_ban_slot_t global_ban_chan[GLOBAL_IDX_SLOTS];
  int global_n_old, global_n_C, global_n_D, global_n_B;
  int global_n_N, global_n_S, global_n_S_live; /* pool: networks, entries, live entries */
  int global_n_J;               /* 2.5.7: TLS settings of servers (live and deleted) */
  /* K|: what the bots saw on IRC, one per live channel (never a tombstone). */
  hub_chan_learned_t chan_learned[MAX_CHANNELS];
  int chan_learned_count;

  // Named admin/oper records and their usermasks
  hub_user_record_t user_records[MAX_HUB_USER_RECORDS];
  int user_record_count;
  hub_mask_record_t mask_records[MAX_HUB_USER_MASKS];
  int mask_record_count;
  hub_uflag_record_t uflag_records[MAX_HUB_USER_FLAGS];
  int uflag_record_count;
  /* uf| changes that took 'a' away, as (uuid, the new uf| stamp): the uf|
   * no longer says it held 'a', and the admin floor must know
   * (hub_admin_floor_restore).  Memory only, a ring. */
  struct { char uuid[37]; time_t ts; } adrop[ADMIN_DROP_LOG];
  int adrop_next;
  bool floor_retry;    /* deferred until LWW timestamps are admissible */
  bool floor_warned;   /* "no full admin, nothing to restore" logged once */
  hub_uchan_record_t uchan_records[MAX_HUB_CHAN_BINDS];
  int uchan_record_count;

  hub_peer_config_t peers[MAX_PEERS];
  int peer_count;

  hub_revoked_t revoked[MAX_REVOKED];  /* permanent: never purged */
  int revoked_count;

  pending_chan_request_t pending_chan_requests[MAX_PENDING_CHAN_REQUESTS];
  chan_elect_t chan_elections[MAX_CHAN_ELECTIONS];
  /* `bot move` asked here for a bot on another hub (CMD_BOT_MOVE_REQ). */
  struct {
    bool     active;
    char     id[64];
    char     who[MAX_NICK + 40];
    int      admin_fd;
    uint64_t admin_serial;
    time_t   deadline;
  } bot_move_wait[BOT_MOVE_SLOTS];
  /* 2.5.6: a hub add / network join naming a host name, waiting on its
   * lookup; the command runs again (addr_ok set) when the answer lands. */
  struct {
    bool     active;
    uint64_t job;
    int      admin_fd;
    uint64_t admin_serial;
    int      cmd;
    char     payload[ADDR_WAIT_PAYLOAD];
    time_t   deadline;
    /* hub set address: the hub the lookup is for (its uuid, else the address
     * it had), so the re-run cannot land on another hub after a delete */
    hub_addr_pin_t pin;
  } addr_wait[ADDR_WAIT_SLOTS];
  /* set around the re-run of a hub set address (points into addr_wait) */
  const hub_addr_pin_t *addr_pin;
  /* the finished lookup a re-run hub add / network join may use, else NULL */
  const hub_resolve_result_t *addr_ok;
  hub_rollcall_t rollcalls[MAX_ROLLCALLS];
  /* The upgrade start waiting on its roll call (one at a time); the console
   * is answered when the roll call ends. */
  struct {
    bool active;
    char rc[ROLLCALL_ID_LEN];
    int admin_fd;
    uint64_t admin_serial;
    time_t asked;  /* when the console asked: an abort typed after it cancels it */
    char payload[MAX_UPGRADE_SELECT * 80 + 512];
  } upg_start_wait;
  /* A plan step's roll call: rc while it runs, then the outcome until the step
   * gate reads it. */
  struct {
    char rc[ROLLCALL_ID_LEN];
    int  outcome;            /* 0 none or running, 1 every hub answered, 2 some did not */
    int  missing;
    time_t at;               /* when the outcome came: a stale one is not read */
    char gone[320];
  } step_rollcall;

  /* The network upgrade this hub is driving, if any (one at a time). */
  pending_upgrade_t upgrade;
  uhist_rec_t uhist[MAX_UPGRADE_HISTORY]; /* newest first (hub_uhist.c) */
  int uhist_count;
  int uhist_keep_setting;  /* hs|upgradehistory; 0 = UHIST_DEFAULT_KEEP */
  time_t uhist_keep_ts;
  /* Production crontab lines: off until an admin says otherwise.  The last
   * command wins by timestamp, a single node's or the global one. */
  int bot_cron_setting, hub_cron_setting;  /* hs|botcron, hs|hubcron: 0 off, 1 on */
  time_t bot_cron_ts, hub_cron_ts;
  struct {
    char uuid[64];
    char kind;  /* 'b' or 'h' */
    int on;
    time_t ts;
  } cron_recs[MAX_CRON_RECS];
  int cron_rec_count;
  /* The plan as every hub knows it: this hub's own copy of what its driver last
   * published, and when it last heard the driver. */
  upgrade_plan_t splan;
  time_t splan_seen, plan_beat;

  /* The upgrade this hub has agreed to take from ANOTHER hub, if any.  The
   * mesh is flat, so a hub is a follower and a driver at the same time and the
   * two must not share state: `upgrade` above is the run this hub drives,
   * these fields are a run someone else drives.  CMD_UPGRADE_COMMIT carries
   * only the id and the version, so the release base the driver named at
   * PREPARE time is remembered here; an id that never went through PREPARE, or
   * one older than UPGRADE_PREPARE_TTL, is refused.  Volatile — the upgrade
   * itself hands over through HUB_UPGRADE_MARKER_FILE because exec() takes all
   * of this with it. */
  char   follow_id[64];
  char   follow_origin[64];  /* uuid of the hub driving the followed run  */
  char   follow_target[64];     /* the bots' target (relayed COMMITs)    */
  char   follow_hub_target[64]; /* this hub's own target, "" = stay put  */
  char   follow_variant[8];
  /* What the followed run asked of this hub's BOTS: the run's own variant
   * ("" = each keeps its own) and a selective run's uuid[=v],... list.  A
   * local bot's presence is only reported up as that bot's success when it
   * is on the build it was asked for — a same-version C<->Rust switch is
   * otherwise "done" the moment the OLD process re-announces itself. */
  char   follow_bot_variant[8];
  char   follow_sel[MAX_UPGRADE_SELECT * 72];
  bool   follow_self_ready;  /* this hub itself can take the followed run */
  time_t follow_prepared;
  char upgrade_installed_id[64]; /* the run whose restart made this process */
  /* 2.5.7 (review UP-6): a COMMIT of this hub that found no staged build.
   * The stage child gets it ready (its beats keep the driver waiting) and
   * hub_upgrade_commit_wait_tick commits once it is staged, or answers when
   * it fails; the event loop never downloads or tests a build itself.  peer:
   * the hub the COMMIT came from, "" = this hub drives the run. */
  char commit_wait_id[64];
  char commit_wait_ver[64];
  char commit_wait_var[8];
  char commit_wait_peer[64];
  /* That run's RESULT, sent on every peer link that comes up for
   * UPGRADE_RESULT_RESEND s after the restart (the first link alone may be
   * gone or still settling); the driver drops the copies. */
  char upgrade_report_status[32];
  char upgrade_report_detail[192];
  time_t upgrade_report_until;
  /* Nodes below this hub in the followed run's fan-out tree (its own peers'
   * subtrees).  Rebuilt for every run; see upgrade_route_t. */
  upgrade_route_t follow_routes[MAX_UPGRADE_ROUTES];
  int    follow_route_count;

  /* Offline roll-up (see pending_rollup_t). */
  pending_rollup_t rollup;
  upgrade_plan_t   plan;             /* a multi-step upgrade this hub drives */
  /* The last `upgrade abort` this hub issued or relayed (see
   * UPGRADE_CANCEL_HOLD): its id, when the admin typed it (mesh clock), and
   * when this hub heard it (local clock). */
  char             upgrade_cancel_id[64];
  time_t           upgrade_cancel_issued;
  time_t           upgrade_cancel_seen;
  rollup_try_t     rollup_tries[MAX_ROLLUP_TRIES];
  int              rollup_try_count;

  ip_rate_limit_t ip_limits[MAX_IP_RATE_LIMITS];
  int ip_limits_count;

  /* IP allow/deny lists (local only, see hub_ip_acl_t).  ip_acl_changed makes
   * hub_maintenance close inbound connections the lists no longer permit. */
  hub_ip_acl_t ip_allow[MAX_IP_ACL_ENTRIES];
  int ip_allow_count;
  hub_ip_acl_t ip_deny[MAX_IP_ACL_ENTRIES];
  int ip_deny_count;
  /* 2.5.7: the mesh-wide deny list (hub_gacl.c), live + tombstones */
  hub_gacl_t gacl[MAX_GLOBAL_ACL];
  int gacl_count;
  /* 2.5.7 (BF-3): every bot's bot-wide ignores, from CMD_BOT_FLOOD (ours and
   * relayed); volatile, entries past `until` are dropped. */
  hub_flood_t floods[MAX_FLOOD_ENTS];
  int flood_count;
  bool ip_acl_changed;
  /* 2.5.6: an entry's hits changed since the config was last written; the
   * graceful shutdown writes it then (never on the hit path). */
  bool acl_hits_dirty;

  hub_conn_cfg_t conn_cfg;               /* hub set ssh / hub set conn      */
  ssh_ip_t       ssh_ips[MAX_SSH_IPS];   /* D26: SSH-only failure table     */
  int            ssh_ip_count;
  /* 13b: addresses a bot or peer authenticated from (hub_known_ip_note). */
  struct { char ip[64]; time_t last_ok; } known_ips[MAX_KNOWN_IPS];
  int            known_ip_count;
  time_t         startup_logged;         /* last refusal warning            */
  int            startup_unlogged;       /* refusals since, not yet logged  */

  int maxperhost_setting;  // hs|maxperhost: bots of one origin per IRC server (0 = off)
  time_t maxperhost_ts;    // its stamp; 0 = unset (computed, written after MPH_SETTLE)
  int purge_days_setting;  // Days threshold for tombstone purge (0 = disabled)
  time_t purge_days_ts;    // hs|autopurge stamp (LWW across hubs)
  bool trust_loopback;     // D3: if true, 127.0.0.1/::1 bypass rate limiting
                           //     (default false — secure by default)
  int pid_fd;  // File descriptor for PID file lock
  volatile bool running;

  // PURGE deduplication: prevent feedback loops in peer mesh
  recent_purge_t recent_purges[MAX_RECENT_PURGES];
  int recent_purge_count;
  time_t last_scheduled_purge;  // Timestamp of last scheduled purge this hub initiated
  /* Purge floor: until purge_floor_until, a tombstone stamped before
   * purge_floor is not re-created (a sync built before the purge, landing
   * after it, would bring it back).  Memory only. */
  time_t purge_floor;
  time_t purge_floor_until;

  // OP_FORWARD_REQUEST deduplication: LRU ring prevents infinite re-broadcast storms
  seen_forward_t seen_forwards[MAX_SEEN_FORWARD_IDS];
  int seen_forward_head;  // Next slot to write (ring index)

  int log_level;       // Log FILE level (LOG_NONE, LOG_ERROR, etc.)
  int console_log_level; // Console log ring level (console_log_level|)
  int log_max_size;    // Max log file size in bytes (default 10MB)

  /* Network options pushed to bots/peers via the 'opt|' record. Each letter
   * in opt_flags is an enabled flag (see OPT_* in this header). */
  char opt_flags[MAX_OPT_FLAGS + 1];
  time_t opt_flags_ts;

  /* Debounced config write: set dirty flag instead of writing immediately.
   * hub_maintenance flushes at most once every CONFIG_WRITE_DEBOUNCE_S seconds.
   * This prevents N PBKDF2 calls when N peer syncs arrive in a burst. */
  bool config_dirty;
  /* Successful config writes: a change made and saved between two looks
   * still shows as a new count (HP-3, the server-order tick). */
  unsigned long config_writes;
  /* A full config push to every local bot is owed (see
   * hub_flush_bot_config): set by every change bots must see, sent at most
   * once per BOT_CONFIG_PUSH_COALESCE by the maintenance loop. */
  bool bot_config_pending;
  time_t last_bot_config_push;
  time_t last_config_write;
  bool mesh_state_dirty;    /* set on peer connect/disconnect; clears after gossip */

  /* Mesh transport: monotonic Lamport sequence stamped onto outgoing deltas
   * (carried as the trailing field of the wire format). On load from disk we
   * bump this past any plausibly recent value to keep monotonicity even if
   * the system clock or stored value lags. */
  uint64_t next_lamport_seq;

  /* ---- Bot presence (volatile; never serialized) ---- */
  bot_roster_t roster[MAX_BOT_ROSTER];
  int          roster_count;
  time_t       hub_started;        /* this hub's own uptime base           */
  /* Phase 5: the last whole tree pushed, for row deltas.  A change sends every
   * current bot (`tree_sent_seq` == `tree_seq`) the diff from this to the new
   * tree; others get the whole tree.  FNV-1a 64 is the tree hash carried in
   * each delta so a bot can tell it diverged and pull the whole tree. */
  char        *tree_last;
  int          tree_last_len;
  uint64_t     tree_last_fnv;
  uint64_t     tree_seq;
  bool         tree_dirty;         /* roster changed: push to bots next tick */
  bool         tree_dirty_local;   /* ...by one of our own bots (short gap)  */
  time_t       last_tree_change_push; /* coalescing clock (BOT_TREE_COALESCE) */
  mesh_hub_t   mesh_hubs[MAX_MESH_HUBS]; /* every hub heard from, any hop  */
  int          mesh_hub_count;
  uint32_t     link_mask;          /* peers linked at the last tick (bit p)  */
  p2_state_t  *p2;                 /* presence v2 (heap; NULL until hub_p2_init) */
  time_t       resync_due_at;      /* ask peers for a sync then (0 = none)  */

  /* Maintenance clocks of hub_maintenance() / hub_check_peers() (last run;
   * 0 = not yet).  CMD_ADMIN_STATS shows the countdowns. */
  time_t       last_anti_entropy;
  time_t       last_mesh_gossip;
  time_t       last_client_scan;
  time_t       last_ip_cleanup;
  time_t       last_purge;
  time_t       last_peer_check;

  /* SSH console (hub_console_core.c): the core's end of the control
   * socketpair to the console thread, -1 when the console is not running. */
  int          console_ctl_fd;
} hub_state_t;

#define CONFIG_WRITE_DEBOUNCE_S 5

// --- Prototypes ---
void hub_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
/* Send the owed full config push to every local bot (maintenance loop). */
void hub_flush_bot_config(hub_state_t *state, time_t now);
/* The running hub's state (hub_main.c): the level macros below read
 * g_state->log_level / console_log_level, and stay silent while it is NULL. */
extern hub_state_t *g_state;

/* One log line goes to two sinks, each with its own level: the log file
 * (log_level) and the SSH consoles' in-memory ring (console_log_level).  A
 * line is formatted when either wants it; hub_log_at() then writes it to
 * each sink whose level is at least `level`.  A bare hub_log() counts as
 * LOG_ERROR: written at every level but LOG_NONE. */
void hub_log_at(int level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
#define hub_log_on(lvl) \
    (g_state && (g_state->log_level >= (lvl) || g_state->console_log_level >= (lvl)))

// Log level filtering macros - these check the log level before calling hub_log.
// The tag is glued to the caller's format by string-literal concatenation, so a
// message with no varargs stays warning-free under -Wpedantic (an empty
// __VA_ARGS__ after a named parameter is not valid C11).
#define hub_log_error(...) \
    do { if (hub_log_on(LOG_ERROR)) hub_log_at(LOG_ERROR, "[ERROR] " __VA_ARGS__); } while(0)
#define hub_log_warning(...) \
    do { if (hub_log_on(LOG_WARNING)) hub_log_at(LOG_WARNING, "[WARNING] " __VA_ARGS__); } while(0)
#define hub_log_info(...) \
    do { if (hub_log_on(LOG_INFO)) hub_log_at(LOG_INFO, "[INFO] " __VA_ARGS__); } while(0)
#define hub_log_debug(...) \
    do { if (hub_log_on(LOG_DEBUG)) hub_log_at(LOG_DEBUG, "[DEBUG] " __VA_ARGS__); } while(0)

bool hub_config_load(hub_state_t *state, const char *password);
/* The last version-line refusal, one line naming the file, the reason and the
 * binary's and the config's product + version; "" if the load was not
 * refused by it (-selftest / -id print it). */
const char *hub_config_refusal(void);
bool hub_config_write(hub_state_t *state);   /* false = not written (HM-3) */
unsigned long hub_config_saves(void);
/* hub_config_write() is a no-op while this is set (-selftest). */
extern bool g_hub_config_readonly;
/* true while hub_config_load runs: stamps on disk are this hub's own record
 * and are kept whatever the clock says (a box booting with its clock in the
 * past must not drop its config), so hub_ts_ahead lets them through. */
extern bool g_hub_config_loading;

/* a|/o| record codec (docs/passwordless.md §3.1), shared by config load,
 * peer sync and bot pushes: uuid|name|pubkey|act|seen|ts|.  pubkey may be
 * empty; anything else that is not a valid key refuses the line. */
bool hub_parse_user_record(const char *data, char type, hub_user_record_t *out);
/* Full line incl. "\n". */
int hub_format_user_record(const hub_user_record_t *u, char *buf, size_t len);
/* The stamp arithmetic below clamps at LLONG_MAX: that is the time_t ceiling
 * only where time_t is 64 bits (every supported target; HH-1). */
_Static_assert(sizeof(time_t) == sizeof(long long), "hub.h: stamp clamps assume a 64-bit time_t");
/* Timestamp for changing an EXISTING replicated record: now, but always past
 * its previous stamp.  Peers and bots accept only a strictly newer timestamp,
 * so an add and a remove in the same second would tie and the remove would
 * never replicate (a removed admin staying active elsewhere). */
static inline time_t hub_lww_next_ts(time_t prev) {
  time_t now = time(NULL);
  return now > prev ? now : prev < LLONG_MAX ? prev + 1 : prev;
}

/* A replicated record's stamp may run at most LWW_MAX_FUTURE past this
 * node's clock.  Linked nodes agree within the 60 s handshake window, so a
 * stamp beyond it (2.5.7: 300 s, was 3600) is hostile or broken: refused on every store, it can neither
 * win LWW for good nor run the stamp arithmetic past LLONG_MAX.  The margin
 * leaves room for hub_lww_next_ts stepping past now under a burst of edits.
 * Hub-side only: bots take records from their hub, which already refused. */
#define LWW_MAX_FUTURE 300
static inline bool hub_ts_ahead(time_t ts) {
  return !g_hub_config_loading && ts > time(NULL) + LWW_MAX_FUTURE;
}

/* t + d for stamp arithmetic, stopping at LLONG_MAX (a stamp loaded from a
 * config written before LWW_MAX_FUTURE may sit there). */
static inline time_t hub_ts_add(time_t t, time_t d) {
  return t > LLONG_MAX - d ? LLONG_MAX : t + d;
}

/* LWW acceptance for a replicated add/del record: a strictly newer stamp wins,
 * and on an exact tie a delete beats an add.  hub_lww_next_ts only separates
 * writes made on ONE node; two nodes stamping the same second (a bot's part
 * reaching one hub while another hub still holds the add) tie, and with a
 * plain "newer wins" each side keeps its own copy and refuses the other's
 * forever.  Delete-over-add is deterministic, so every node converges.
 * Mirrored in ircbot bot.h (lww_accepts) -- the rule must match on both. */
static inline bool hub_lww_accepts(time_t in_ts, bool in_active,
                                   time_t cur_ts, bool cur_active) {
  if (hub_ts_ahead(in_ts)) return false;
  return in_ts > cur_ts || (in_ts == cur_ts && cur_active && !in_active);
}

/* The tie key of a stored c| value: "<chan>|<key>|<op>".  A bot re-pushes its
 * c| line at the SAME stamp with the channel modes it has seen as a third
 * field ("<chan>|<key>|<modes>|<op>"), and the admin/storage path stores
 * "<chan>|<key>|<op>"; the modes field must not decide a tie, so it is
 * dropped.  Any other shape (m|/o| values, "<chan>||<op>") is kept whole.
 * Mirrored in ircbot bot.h (lww_accepts_ckey). */
static inline void hub_c_tie_key(const char *v, char *out, size_t cap) {
  size_t bars = 0;
  for (const char *p = v; *p; p++)
    if (*p == '|') bars++;
  if (bars == 3) {
    const char *b2 = strchr(strchr(v, '|') + 1, '|'); /* '|' before modes */
    const char *b3 = strchr(b2 + 1, '|');             /* '|' before op */
    snprintf(out, cap, "%.*s%s", (int)(b2 - v), v, b3);
  } else {
    snprintf(out, cap, "%s", v);
  }
}

/* hub_lww_accepts for a c|/m|/o| global whose value is a string: on an exact
 * tie with the same activity the byte-wise greater value wins (as C|/B|,
 * per-bot entries and opt do), so two admins writing different values in
 * the same second leave every hub on the same one.  For key "c" the compare
 * uses hub_c_tie_key, so a value that differs only in the modes field is
 * refused (stored kept).  Mirrored in ircbot only by lww_accepts_ckey. */
static inline bool hub_lww_accepts_val(const char *key, time_t in_ts, bool in_active,
                                       const char *in_val, time_t cur_ts,
                                       bool cur_active, const char *cur_val) {
  if (hub_lww_accepts(in_ts, in_active, cur_ts, cur_active)) return true;
  if (hub_ts_ahead(in_ts) || in_ts != cur_ts || in_active != cur_active) return false;
  if (strcmp(key, "c") == 0) {
    char a[1024], b[1024];
    hub_c_tie_key(in_val, a, sizeof(a));
    hub_c_tie_key(cur_val, b, sizeof(b));
    return strcmp(a, b) > 0;
  }
  return strcmp(in_val, cur_val) > 0;
}

/* LWW acceptance for the network opt flags (one value, no add/del).  Newer
 * stamp wins; on a tie the byte-wise greater flag string wins, so every node
 * picks the same side -- and a set ("h") beats a clear (""), the stricter
 * policy.  Mirrored in ircbot bot.h (opt_accepts). */
static inline bool hub_opt_accepts(time_t in_ts, const char *in_flags,
                                   time_t cur_ts, const char *cur_flags) {
  if (hub_ts_ahead(in_ts)) return false;
  return in_ts > cur_ts ||
         (in_ts == cur_ts && strcmp(in_flags, cur_flags) > 0);
}

/* Whether a stored c/m/o global value ("...|add" / "...|del") is live: its op
 * is the last '|' field. */
static inline bool hub_global_value_active(const char *value) {
  const char *last = value ? strrchr(value, '|') : NULL;
  return !(last && strcmp(last + 1, "del") == 0);
}

/* Value of an opt line, "<letters>|<ts>" — including the "|<ts>" form a
 * clear produces, which a plain "%[^|]|%lld" scan rejects.  flags gets only
 * [a-zA-Z0-9]; false if the timestamp is missing or not positive. */
bool hub_parse_opt_value(const char *v, char flags[MAX_OPT_FLAGS + 1],
                         time_t *ts);

// Curve25519 crypto functions
bool hub_crypto_generate_combined_keypair(unsigned char priv_out[64],
                                          unsigned char pub_out[64]);
void hub_crypto_split_combined(const unsigned char in[64],
                               unsigned char ed_out[32],
                               unsigned char x_out[32]);
bool hub_crypto_ed25519_sign(const unsigned char ed_priv[32],
                             const unsigned char *msg, size_t msg_len,
                             unsigned char sig_out[64]);
bool hub_crypto_ed25519_verify(const unsigned char ed_pub[32],
                               const unsigned char *msg, size_t msg_len,
                               const unsigned char sig[64]);
bool hub_crypto_x25519_derive(const unsigned char x_priv[32],
                              const unsigned char x_peer_pub[32],
                              unsigned char shared_out[32]);
bool hub_crypto_hkdf_sha256(const unsigned char *ikm, size_t ikm_len,
                            const unsigned char *salt, size_t salt_len,
                            const unsigned char *info, size_t info_len,
                            unsigned char *out, size_t out_len);
/* Combined public key (ed_pub || x_pub) from a combined private key. */
bool hub_crypto_combined_pub_from_priv(const unsigned char priv[64],
                                       unsigned char pub[64]);
/* Strict: canonical base64 of exactly 64 bytes, neither half all zero. */
bool hub_crypto_pubkey_b64_decode(const char *b64, unsigned char out[64]);
/* "ab12:cd34:ef56:7890" — first 8 bytes of SHA-256(pub64). */
void hub_crypto_key_fingerprint(const unsigned char pub[64],
                                char out[KEY_FP_LEN + 1]);
/* Fingerprint of an 88-char key string, or "(no key)"/"(bad key)". */
void hub_crypto_key_fingerprint_b64(const char *b64, char out[KEY_FP_LEN + 1]);
void hub_crypto_hl_fp(const unsigned char ed_pub[32], char out[HL_FP_LEN + 1]);

// AES-GCM
int aes_gcm_decrypt(const unsigned char *input, int input_len,
                    const unsigned char *key, unsigned char *output,
                    unsigned char *tag);
int aes_gcm_encrypt(const unsigned char *plain, int plain_len,
                    const unsigned char *key, unsigned char *output,
                    unsigned char *tag);
int aes_gcm_decrypt_aad(const unsigned char *input, int input_len,
                        const unsigned char *aad, int aad_len,
                        const unsigned char *key, unsigned char *output,
                        unsigned char *tag);
int aes_gcm_encrypt_aad(const unsigned char *plain, int plain_len,
                        const unsigned char *aad, int aad_len,
                        const unsigned char *key, unsigned char *output,
                        unsigned char *tag);

// Rate limiting and IP access control functions
bool is_ip_allowed(hub_state_t *state, const char *ip);
bool hub_startup_admit(hub_state_t *state, const char *ip);
void hub_known_ip_note(hub_state_t *state, const char *ip);
/* D2: allocate a client's recv/writing buffers at `size` (and writing at
 * size+64). Returns false on OOM. Used at accept/connect time. */
bool hub_client_alloc_buffers(hub_client_t *c, int size);
/* D2: grow a client's buffers to MAX_BUFFER on successful authentication.
 * Idempotent (no-op if already full size). Returns false on OOM. */
bool hub_client_promote_buffers(hub_client_t *c);
void increment_active_connections(hub_state_t *state, const char *ip);
void decrement_active_connections(hub_state_t *state, const char *ip);
void cleanup_old_ip_limits(hub_state_t *state);
/* 2.5.5: end the blocks whose time is up (one log line each, with the number
 * of connects refused during it).  Main thread, every few seconds. */
void hub_ip_blocks_tick(hub_state_t *state, time_t now);
/* A strike against a connection that never logged in (garbage before the
 * handshake, a failed login); 3 in the authfail window block the address. */
void hub_ip_strike(hub_state_t *state, const char *ip, const char *why);
/* Accept-time allow/deny decision; logs a refusal. */
bool check_ip_access_lists(hub_state_t *state, const char *ip);
/* Same decision, silent: deny wins; a non-empty allowlist must match; an
 * address that does not parse is refused whenever either list has entries. */
bool hub_ip_acl_permits(const hub_state_t *state, const char *ip);
/* "addr" or "addr/N" (hub_addr.c): addr an IPv4 or IPv6 literal (not an
 * IPv4-mapped ::ffff: one), N decimal with no sign or leading zero, at most 2
 * digits and <= 32 for IPv4, 3 digits and <= 128 for IPv6, into a canonical
 * entry with the host bits cleared (added = 0).  False on anything else. */
bool hub_ip_acl_parse(const char *in, hub_ip_acl_t *out);
/* 2.5.7: entry e covers address ip (any scope). */
bool hub_ip_acl_covers(const hub_ip_acl_t *e, const char *ip);
/* 0 = permitted, 1 = on the denylist, 2 = not on a non-empty allowlist, over
 * the entries of one scope (console or not) of the client's family. */
/* 0 permit, 1 local deny, 2 not in the allow list, 3 global deny (2.5.7). */
int hub_ip_acl_verdict(const hub_state_t *state, const char *ip, bool console);
/* hub_ip_acl_verdict for a connection being decided (2.5.6): the entry that
 * decided it (the deny entry that matched, or the allow entry that let it
 * in) takes a hit -- last_hit, hits, acl_hits_dirty.  Only the accept-time
 * check and the console admission call it. */
int hub_ip_acl_check(hub_state_t *state, const char *ip, bool console);
/* Entries of one scope in a list. */
int hub_ip_acl_scope_count(const hub_ip_acl_t *list, int count, bool console);
/* Strict unsigned decimal for admin numeric fields (indices, days, ports):
 * 1-10 ASCII digits, nothing else -- no sign, space, suffix or empty string --
 * and value <= max.  atoi() read "7d" as 7, "c3cd..." as 0 and "" as 0; in
 * DEL_PEER a UUID starting with digits deleted the peer at that index, and in
 * PURGE_TOMBSTONES a typo meant "purge every tombstone now". */
bool hub_parse_uint(const char *s, unsigned long max, unsigned long *out);
/* A hub friendly name: 1-63 bytes of [A-Za-z0-9._-].  The name travels inside
 * '|'-separated config lines and handshakes, ':'/','-separated mesh gossip and
 * the ':'-separated ADD_PEER payload, so any other byte could forge a field or
 * a whole record ("x|203.0.113.77|0" after a newline).  Applied to
 * SET_HUB_NAME, the setup wizard and names learned from peers. */
bool hub_name_valid(const char *name);
bool hub_user_name_valid(const char *name);
bool hub_uuid_valid(const char *s);
bool hub_peer_key_decode(const char *b64, unsigned char key[COMBINED_KEY_LEN]);
bool hub_peer_add(hub_state_t *state, const char *ip, int port, const char *uuid,
                  const char *name, const char *key_b64, const char **code, char *msg,
                  size_t cap, const char **hint);
/* hub_peer_add's checks alone (nothing added): what a hub add naming a host
 * name passes before its lookup is queued. */
bool hub_peer_add_check(hub_state_t *state, const char *ip, int port, const char *uuid,
                        const char *name, const char *key_b64, const char **code, char *msg,
                        size_t cap, const char **hint);
/* 2.5.6 hub add / network join by host name: res answers a waiting console
 * command (true; it runs again with the answer, or is refused), else false.
 * The tick refuses the ones past ADDR_WAIT_SECS; forget drops a console's. */
bool hub_addr_wait_answer(hub_state_t *state, const hub_resolve_result_t *res);
void hub_addr_wait_tick(hub_state_t *state, time_t now);
void hub_addr_wait_forget(hub_state_t *state, const hub_client_t *c);
/* "8-4-4-4-12" hex: the shape of every node and user uuid. */
bool hub_uuid_shape(const char *u);
/* Log labels (any log line naming a node or user by uuid names it too):
 * "bot bunny_ (<uuid>)", "hub hubtbl (<uuid>)", "admin admin (<uuid>)",
 * "oper x (<uuid>)"; a name nobody knows reads "?", so "bot ? (<uuid>)".
 * kind: 'b' bot, 'h' hub, 'u' admin/oper, 0 = whichever knows the uuid.
 * hub_who_client labels a connection: a bot by its uuid, a peer by its name
 * and uuid, a console by its admin.  Both return one of HUB_WHO_SLOTS
 * rotating thread-local buffers, so one log line can carry several labels. */
#define HUB_WHO_SLOTS 4
#define HUB_WHO_MAX   160
const char *hub_who(const hub_state_t *state, char kind, const char *uuid);
const char *hub_who_client(const hub_state_t *state, const hub_client_t *c);
/* A bot's address as the network sees it (2.5.7): its link's address, but
 * this hub's public address when the bot came in over loopback (same host)
 * and that address is known.  Shown in bot list, sent in its presence item,
 * and what maxperhost groups by.  ACLs, limits and logs keep c->ip. */
const char *hub_bot_addr(const hub_state_t *state, const hub_client_t *c);
/* Owe one local bot a config push on the next flush (2.5.7: its I| changed). */
void hub_bot_config_owe(hub_client_t *c);
/* list: 'w' (allow) or 'x' (deny).  Add refuses a duplicate (same network
 * and prefix) or a full list; remove matches the same way. */
typedef enum { IP_ACL_ADDED, IP_ACL_DUPLICATE, IP_ACL_FULL, IP_ACL_BAD_LIST } ip_acl_add_t;
ip_acl_add_t hub_ip_acl_add(hub_state_t *state, char list, const hub_ip_acl_t *e);
bool hub_ip_acl_remove(hub_state_t *state, char list, const hub_ip_acl_t *e);

/* ---- Connection limits (hub_connlimits.c) --------------------------------
 * Setting table behind `hub set ssh|conn`, the SSH-only address table (D26) and
 * the eviction choice.  Main thread, except hub_ssh_evict_pick. */
enum { HUB_CONN_SSH = 0, HUB_CONN_CONN = 1 };
typedef enum { HUB_CONN_OK, HUB_CONN_UNKNOWN, HUB_CONN_BAD } hub_conn_set_t;
void hub_conn_cfg_defaults(hub_conn_cfg_t *c);
int  hub_conn_cfg_count(int group);
const char *hub_conn_cfg_name(int group, int idx);
bool hub_conn_cfg_get(const hub_conn_cfg_t *c, int group, const char *name, char *out, size_t cap);
bool hub_conn_cfg_default(int group, const char *name, char *out, size_t cap);
bool hub_conn_cfg_is_default(const hub_conn_cfg_t *c, int group, const char *name);
int  hub_conn_cfg_preauthip(const hub_conn_cfg_t *c);
hub_conn_set_t hub_conn_cfg_set(hub_conn_cfg_t *c, int group, const char *name,
                                const char *value, char *why, size_t whycap);
bool hub_conn_cfg_load(hub_conn_cfg_t *c, int group, const char *body);
size_t hub_conn_cfg_lines(const hub_conn_cfg_t *c, char *out, size_t cap);
void hub_conn_cfg_fix(hub_conn_cfg_t *c);
bool hub_ssh_table_connect(ssh_ip_t *tab, int *count, const hub_conn_cfg_t *cfg,
                           const char *ip, time_t now, int *new_block);
void hub_ssh_table_success(ssh_ip_t *tab, int *count, const char *ip, time_t now);
/* The address's row, or NULL (never creates one). */
const ssh_ip_t *hub_ssh_table_peek(const ssh_ip_t *tab, int count, const char *ip);
/* True when `ip` authenticated a console within SSH_SUCCESS_MEMORY. */
bool hub_ssh_table_recent_ok(const ssh_ip_t *tab, int count, const char *ip, time_t now);
void hub_ssh_table_failed(ssh_ip_t *tab, int *count, const hub_conn_cfg_t *cfg,
                          const char *ip, time_t now, int *new_block);
int  hub_ssh_evict_pick(const char *const *ips, const long long *start_ms, int n,
                        const char *new_ip);
/* The console scope of the ACL (D27): same decision as hub_ip_acl_permits, over
 * the entries written with the `console` word. */
bool hub_ip_acl_permits_console(const hub_state_t *state, const char *ip);

bool hub_storage_update_entry(hub_state_t *state, const char *uuid,
                              const char *key, const char *value,
                              const char *extra, const char *op, time_t ts);
void hub_storage_set_loading(bool on);   /* HC2-2: config load in progress */
bool hub_storage_update_global_entry(hub_state_t *state, const char *key,
                                     const char *value, const char *extra,
                                     const char *op, time_t ts);
/* Stored timestamp of the global entry that `value` under `key` addresses
 * (same match as the update above), or 0 if there is none. */
time_t hub_storage_global_ts(const hub_state_t *state, const char *key,
                             const char *value);
/* ---- Modes / settings / bans store (hub_storage.c + hub_modes.c) -------- */

/* Status every store-side modes function returns; the console renders it. */
typedef enum {
  HUB_MODES_OK = 0,
  HUB_MODES_BAD_CHAN,     /* not a channel name (or "*" where one is needed)  */
  HUB_MODES_NOT_MANAGED,  /* no live c| record: channel.not_found             */
  HUB_MODES_BAD_MODES,    /* mode string fails docs/modes.md §3.2: channel.bad_mode */
  HUB_MODES_BAD_SETTING,  /* unknown name / bad value / bad range; `bad` names it */
  HUB_MODES_TOO_LONG,     /* a field is over its cap                          */
  HUB_MODES_BAD_MASK,     /* ban mask empty, too long, or has a bad character */
  HUB_MODES_BAD_REASON,   /* ban reason too long or has a control character   */
  HUB_MODES_BAD_EXPIRY,   /* expiry in the past or absurdly far               */
  HUB_MODES_PROTECTED,    /* ban.protected: overlaps a trusted bot / usermask */
  HUB_MODES_NOT_FOUND,    /* ban del: no such live ban                        */
  HUB_MODES_FULL,         /* MAX_BANS_PER_CHAN / MAX_GLOBAL_BANS / MAX_BANS_TOTAL */
  HUB_MODES_FROZEN        /* an upgrade run holds the config freeze           */
} hub_modes_status_t;

/* One C| (channel settings) or D| (network defaults) record, live. */
typedef struct {
  bool   present;                       /* a live record exists            */
  char   chan[MAX_CHAN];                /* stored spelling ("" for D|)     */
  char   modes[C_MODES_MAX + 1];        /* "" = network default            */
  char   settings[C_SETTINGS_MAX + 1];  /* only overrides, "" = none       */
  time_t ts;
} hub_chanset_t;

/* One live B| ban. */
typedef struct {
  char   chan[MAX_CHAN];                /* "#chan" or "*"                  */
  char   mask[BAN_MASK_MAX + 1];
  time_t expires;                       /* absolute unix time, 0 = permanent */
  char   flags[8];                      /* "s" = sticky, "" = none         */
  char   setter[BAN_SETTER_MAX];        /* admin name or bot uuid          */
  char   reason[BAN_REASON_MAX + 1];
  time_t ts;
  time_t last_used;                     /* last match a bot reported, 0 = never */
} hub_ban_t;

/* ASCII case-insensitive equality (channel names, ban masks; D39). */
bool hub_ascii_ieq(const char *a, const char *b);
/* Whether two stored values of global key `key` are the same RECORD: c|/C|
 * compare the channel field, B| the channel and mask (all ASCII
 * case-insensitive), the singletons a/p/D always match, every other key its
 * first field case-sensitively.  `a`/`b` may be a full stored value or just
 * its identity prefix. */
bool hub_global_identity_eq(const char *key, const char *a, const char *b);
/* Syntax check of one stored C/D/B value (all fields, caps, charsets, op).
 * The single validator behind every ingest path. */
bool hub_record_valid(const char *key, const char *value);
/* Store one C|, D| or B| record (full stored value incl. its op, no stamp)
 * under LWW: newer stamp wins; on a tie a delete beats an add, otherwise the
 * byte-wise greater value wins.  Validates, applies the per-class ceilings
 * (MAX_CHANNELS, MAX_BANS_PER_CHAN, MAX_GLOBAL_BANS, MAX_BANS_TOTAL), keeps
 * the stored spelling of the channel/mask.  False = rejected or not newer. */
bool hub_storage_put_record(hub_state_t *state, const char *key,
                            const char *value, time_t ts);
/* Room for one more global entry of `key`'s class (c/m/o, C, D, B). */
bool hub_global_room(const hub_state_t *state, const char *key);
/* Index of the stored global entry `value` addresses under `key`, or -1. */
int hub_global_find(const hub_state_t *state, const char *key, const char *value);
/* After global_entries[] was changed behind the store's back (the purge
 * compaction): rebuild the index and counts.  hub_global_note_new(i): entry i
 * was just appended. */
void hub_global_reindex(hub_state_t *state);
void hub_global_note_new(hub_state_t *state, int i);

/* Channel stamp for a delete that must beat the channel's c|, C| and every
 * B| line: past the newest stored stamp of any of them. */
time_t hub_chan_del_stamp(const hub_state_t *state, const char *chan);
/* Write `del` on the channel's C| and B| lines with stamp `ts` (LWW decides
 * each); announce: also send them to the peers and owe the bots a push.  The
 * c| line itself is the caller's.  Returns how many records changed. */
int hub_chan_cascade_del(hub_state_t *state, const char *chan, time_t ts, bool announce);
/* True when `chan` has a live c| record (ASCII case-insensitive); copies the
 * stored spelling to `name` when not NULL. */
bool hub_chan_live(const hub_state_t *state, const char *chan, char *name, size_t cap);

/* K| (learned channel state).  put: only while `chan` is live; LWW on ts,
 * a tie to the byte-wise greater "key|modes".  ingest: one "chan|key|modes|ts"
 * body (after "K|"), validated; true when stored.  drop: forget it (the
 * channel went).  append: every K| line to buf at *off (false when full). */
const hub_chan_learned_t *hub_learned_find(const hub_state_t *state, const char *chan);
bool hub_learned_put(hub_state_t *state, const char *chan, const char *key, int modes,
                     time_t ts);
bool hub_learned_ingest(hub_state_t *state, const char *body);
void hub_learned_drop(hub_state_t *state, const char *chan);
int hub_learned_format(const hub_chan_learned_t *l, char *buf, size_t cap);
bool hub_learned_append(const hub_state_t *state, char *buf, int cap, int *off);
/* The purge's orphan sweep over global records: C|, B| (not "*") and K| of a
 * channel with no live c|.  Returns how many went (purge_note'd by caller
 * through `note`, may be NULL). */
int hub_purge_chan_orphans(hub_state_t *state,
                           void (*note)(void *, const char *kind, const char *name,
                                        time_t ts), void *arg);
/* A tombstone stamped `ts` that this hub does not hold may not be created
 * while a purge's floor holds (PURGE_FLOOR_HOLD). */
bool hub_purge_floor_blocks(const hub_state_t *state, time_t ts);
void hub_purge_floor_set(hub_state_t *state, time_t cutoff);

/* §3.2 mode string ("+stnkl 20", "" = default) and §4 settings string
 * ("bitch=1,flood join=5:60"): HUB_MODES_OK or BAD_MODES / BAD_SETTING /
 * TOO_LONG.  `bad` (may be NULL) receives the offending token. */
hub_modes_status_t hub_modes_check(const char *modes);
hub_modes_status_t hub_settings_check(const char *settings, bool net_default,
                                      char *bad, size_t bad_cap);
/* The setting table, for the console's views: NULL name past the end;
 * kind is "flag" / "num" / "flood" / "sendq" (NULL for an unknown name); net_only =
 * lives only in D| (the bot floods, ignoretime and sendq). */
int hub_setting_count(void);
const char *hub_setting_name(int i);
const char *hub_setting_kind(const char *name);
bool hub_setting_net_only(const char *name);
/* Range of a numeric setting; false for a flag, a flood or an unknown name. */
bool hub_setting_range(const char *name, long *lo, long *hi);
/* One name/value against the contract's names and ranges. */
hub_modes_status_t hub_setting_check(const char *name, const char *value,
                                     bool net_default);
/* Value of `name` in a settings string; false if it is not there. */
bool hub_settings_get(const char *settings, const char *name, char *out, size_t cap);
/* Set (value) or remove (value NULL) one token in a settings string of
 * capacity `cap`; HUB_MODES_TOO_LONG when it would not fit. */
hub_modes_status_t hub_settings_set(char *settings, size_t cap, const char *name,
                                    const char *value);
/* Effective value of a setting for a channel: channel C| override, else the
 * D| default, else the built-in.  Returns 'c' / 'n' / 'b' for the source, 0
 * for an unknown name.  chan NULL: network level only. state NULL: built-in only. */
int hub_setting_effective(const hub_state_t *state, const char *chan,
                          const char *name, char *out, size_t cap);

/* C| / D| store.  put replaces the whole record (the caller merges); both
 * empty writes a delete (back to defaults).  Needs a live c| for C|. */
bool hub_chanset_get(const hub_state_t *state, const char *chan, hub_chanset_t *out);
hub_modes_status_t hub_chanset_put(hub_state_t *state, const char *chan,
                                   const char *modes, const char *settings);
bool hub_netset_get(const hub_state_t *state, hub_chanset_t *out);
hub_modes_status_t hub_netset_put(hub_state_t *state, const char *modes,
                                  const char *settings);

/* Bans.  chan is "#chan" (must be a live channel) or "*".  expires 0 =
 * permanent.  add is also the update of an existing mask.  On PROTECTED,
 * `who` (may be NULL) receives what the mask would hit ("bot <nick>" /
 * "user <name>").  The §6.2 step 1 check (members in the channel) is the
 * bot's. */
hub_modes_status_t hub_ban_protected(const hub_state_t *state, const char *mask,
                                     char *who, size_t who_cap);
hub_modes_status_t hub_ban_add(hub_state_t *state, const char *chan, const char *mask,
                               time_t expires, bool sticky, const char *setter,
                               const char *reason, char *who, size_t who_cap);
hub_modes_status_t hub_ban_del(hub_state_t *state, const char *chan, const char *mask);
/* Live bans of `chan` ("*" = global only, NULL = all), oldest first, up to
 * `max`; returns how many were written. */
int hub_ban_list(const hub_state_t *state, const char *chan, hub_ban_t *out, int max);
/* The last-used slot of the live ban (chan, mask), NULL when there is none. */
time_t *hub_ban_used_slot(hub_state_t *state, const char *chan, const char *mask);
/* A ban a bot pushed (B| line body without the tag, and its stamp): accepted
 * only under the contract's bot rules; the caller forwards on true. */
bool hub_ban_bot_write(hub_state_t *state, const char *bot_uuid, const char *value,
                       time_t ts);
/* 60 s sweep: `del` for every expired ban, announced to peers and bots. */
void hub_bans_sweep(hub_state_t *state, time_t now);
time_t hub_bans_sweep_last(void); /* hub stats: the last sweep (0 = none yet) */
/* CMD_CHAN_EVENT from an authenticated bot (validate, rate-limit, log). */
void hub_chan_event_receive(hub_state_t *state, hub_client_t *client, const char *payload);
/* Start the apply-once election (kind "mode") for `channel` on behalf of
 * `admin` (the console owed the answer, or NULL).  The answer comes later on
 * that console: ok "channel.mode" {chan, by, by_uuid, hub_name, asked, hubs}
 * or error "channel.nobody".  False = the election table is full. */
bool hub_chan_mode_apply(hub_state_t *state, const char *channel,
                         const hub_client_t *admin);

/* Soft-delete a registered bot: a d|1 tombstone stamped past any earlier 'd'.
 * False when the uuid is unknown or already deleted; *ts_out = the stamp. */
bool hub_storage_delete(hub_state_t *state, const char *uuid, time_t *ts_out);

/* hub_access.c — admin flags (uf|) and oper channel bindings (uc|),
 * docs/plans/2026-10-16_user_flags_plan.md */
bool hub_uflags_canon(const char *in, char *out, size_t cap);
bool hub_uflags_edit(const char *cur, const char *spec, char *out, size_t cap);
bool hub_uflags_accepts(time_t in_ts, const char *in, time_t cur_ts, const char *cur);
bool hub_uchan_name_ok(const char *chan);
hub_uflag_record_t *hub_uflag_find(hub_state_t *state, const char *uuid);
hub_uchan_record_t *hub_uchan_find(hub_state_t *state, const char *uuid, const char *chan);
bool hub_uflag_put(hub_state_t *state, const char *uuid, const char *flags, time_t ts);
bool hub_uchan_put(hub_state_t *state, const char *uuid, const char *chan, bool active,
                   time_t ts);
const char *hub_user_flags(hub_state_t *state, const char *uuid);
bool hub_user_has_flag(hub_state_t *state, const char *uuid, char flag);
bool hub_user_chan_ok(hub_state_t *state, const char *uuid, const char *chan);
int hub_user_chan_count(hub_state_t *state, const char *uuid, bool *global);
int hub_format_uflag(const hub_uflag_record_t *r, char *buf, size_t cap);
int hub_format_uchan(const hub_uchan_record_t *r, char *buf, size_t cap);
bool hub_access_ingest(hub_state_t *state, char kind, const char *body, bool need_user,
                       bool *changed);
int hub_access_migrate(hub_state_t *state);
/* After a peer sync or bot push: no active admin holding +a → undo the +a
 * removals of the race.  Returns the sync lines for the peers (malloc'd) or
 * NULL; *restored = admins brought back.  from labels the log line. */
char *hub_admin_floor_restore(hub_state_t *state, const char *from, int *restored);
void hub_access_remap_uuid(hub_state_t *state, const char *from, const char *to);
void hub_access_prune(hub_state_t *state);
int hub_access_purge(hub_state_t *state, time_t cutoff);
bool hub_access_append(hub_state_t *state, char *buf, int cap, int *off,
                       bool (*keep)(hub_state_t *, const char *uuid, void *), void *arg);
void hub_user_chans(hub_state_t *state, const char *uuid, char *out, size_t cap);
time_t hub_access_next_ts(hub_state_t *state, const char *uuid);
int hub_access_chan_change(hub_state_t *state, const char *uuid, bool add, const char *chan,
                           char *out, size_t cap);
/* hub_logic.c: one sync payload onto peer c's queue, or held while c's
 * version is not known (every sync to a peer goes through it). */
void hub_peer_enqueue_sync(hub_state_t *state, hub_client_t *c, uint8_t op, lane_t lane,
                           const char *payload, const char *coalesce, uint64_t seq);

void hub_generate_sync_packet(hub_state_t *state, char *buffer, int max_len);
/* One periodic anti-entropy round (2.5.4): a CMD_SYNC_DIGEST of `full` to
 * each peer that takes one, the full state to the others and on every
 * SYNC_DIGEST_FULL_EVERY-th round. */
void hub_anti_entropy_round(hub_state_t *state, const char *full);
/* A bot's config: it always carries an N| line for POOL_DEFAULT_NET, the
 * stored one or the default, which is how the bot knows this hub keeps the
 * pool (every bot takes it: floor 2.5.4). */
void hub_generate_bot_payload(hub_state_t *state, const char *uuid, char *buffer,
                              int max_len);
/* Usable S| entries of network `net_id`: live, state ok. */
int hub_pool_eligible_count(const hub_state_t *state, const char *net_id);
/* hub_pool.c: store + announce (peers, owed bot pushes) one N| / S| record,
 * stamped past the stored one; read an S| by uuid; a CMD_SERVER_REPORT. */
bool hub_pool_net_put(hub_state_t *state, const pool_net_t *n);
bool hub_pool_srv_put(hub_state_t *state, const pool_srv_t *s);
bool hub_pool_srv_get(const hub_state_t *state, const char *uuid, pool_srv_t *out);
void hub_pool_strikes_clear(const char *uuid);
/* 2.5.7 J| (a server's TLS setting): the live record of `uuid` (false when
 * none or deleted; *ts its stamp), store + announce one (the stamp is
 * hub_lww_next_ts for an admin record, POOL_AUTO_TS for an automatic one),
 * an admin write / delete, and the per-server certificate-check state the
 * bots reported (volatile, never stored).  The check state of the server list
 * row of `uuid`: hub_pool_tls_view. */
bool hub_pool_tls_get(const hub_state_t *state, const char *uuid, pool_tls_t *out, time_t *ts);
bool hub_pool_tls_put(hub_state_t *state, const pool_tls_t *t, time_t ts);
bool hub_pool_tls_admin(hub_state_t *state, const char *uuid, pool_tlsmode_t mode);
bool hub_pool_tls_forget(hub_state_t *state, const char *uuid);
bool hub_pool_tls_move(hub_state_t *state, const char *old_uuid, const char *new_uuid, bool given,
                       pool_tlsmode_t mode);
typedef struct {
  bool have;                   /* a live J record                            */
  pool_tlsmode_t mode;         /* the record's (off when none)                */
  bool by_auto;
  bool checking;               /* no record, on the TLS default port          */
  char last[8];                /* "", ok, bad, noca, err: the last check       */
  char reason[POOL_TLS_REASON_MAX + 1];
  char names[POOL_TLS_NAMES_MAX + 1];
  time_t last_at;
  bool needs;                  /* a bot's plain connect got a TLS alert        */
  time_t first_ok;             /* start of an unbroken run of passes (0 none)  */
  bool bad_seen;               /* a real failure was reported                  */
} hub_pool_tlsview_t;
void hub_pool_tls_view(const hub_state_t *state, const pool_srv_t *s, hub_pool_tlsview_t *v);
void hub_pool_tls_tick(hub_state_t *state, time_t now);
void hub_pool_tls_reset(void);
/* A bot's J|<value>|<ts> push (bot console `+server <host> verify`).  Same
 * rules as hub_pool_bot_write: opt h refuses, never over an existing live
 * record, the server must be live. */
bool hub_pool_tls_bot_write(hub_state_t *state, const char *who, const char *data,
                            bool hub_only, char *out, size_t cap, time_t *out_ts);
/* HP-3: an input of the server orders may have moved (a bot link, the
 * roster, a strike): the next order tick looks again. */
void hub_pool_order_touch(void);
void hub_pool_server_report(hub_state_t *state, hub_client_t *client, const char *payload);
/* A strike forwarded by a peer: <bot_uuid>|<entry>|<kind>|<network>|<server>. */
void hub_pool_peer_report(hub_state_t *state, hub_client_t *peer, const char *payload);
/* CMD_BOT_IRC_SRC: store the bot's IRC source (vhost); true when it changed. */
bool hub_pool_irc_src(hub_state_t *state, hub_client_t *client, const char *payload);
/* CMD_BOT_IRC_LINK: store the bot's link state; true when it changed. */
bool hub_pool_irc_link(hub_state_t *state, hub_client_t *client, const char *payload);
bool hub_chan_state_ok(const char *s);
bool hub_chan_state_clean(const char *s, char *out, size_t cap);
bool hub_bot_chan_state(hub_state_t *state, hub_client_t *client, const char *payload);
const char *hub_pool_bot_link_why(const hub_state_t *state, const char *bot_uuid);
bool hub_pool_link_why_ok(const char *w);
bool hub_pool_link_word_ok(const char *w);
/* Once a second: recompute the bots' server orders when their inputs changed
 * (debounced) and owe every bot a config push when one did; the R| line of a
 * bot (NULL when none). */
void hub_pool_order_tick(hub_state_t *state, time_t now);
/* The pace gap of a network with no N| stored (POOL_PACE_GAP_DEFAULT; test
 * hook IRCHUB_TEST_POOL_PACE). */
int hub_pool_default_pace(void);
/* The order a bot keeps to (empty list when there are no current candidates; see U). */
const char *hub_pool_order_line(const hub_state_t *state, const char *bot_uuid);
/* 2.5.7 HP-1: a bot's order left it unplaced (its U| line); false = no order. */
bool hub_pool_order_unplaced(const char *bot_uuid, bool *unplaced);
/* 2.5.7 PL-2: a bot's I| value (hub-seen ip, IRC source, FCrDNS names) when
 * it is linked to this hub; false = not linked here (no I| line). */
bool hub_pool_addr_value(const hub_state_t *state, const char *bot_uuid, char *out, size_t cap);
/* The caps as the last order recompute saw them (plan §12). */
typedef struct {
  char origin[MAX_MASK_LEN];
  int bots;      /* active bots of this origin                     */
  int unplaced;  /* of them, with no server under maxperhost       */
} hub_pool_cap_host_t;
typedef struct {
  int mph;            /* maxperhost in force (0 = off)                     */
  bool mph_set;       /* hs|maxperhost stamped (else computed: need)       */
  int need;           /* the least maxperhost that places every bot        */
  int servers, bots;
  int room;           /* sum of max, -1 when a server has none             */
  int over;           /* bots past their first server's max                */
  int unplaced;
  int unplaced_nohost;
  int nhosts;         /* hosts with more bots than servers, or unplaced    */
  hub_pool_cap_host_t hosts[16];
} hub_pool_caps_t;
const hub_pool_caps_t *hub_pool_caps(void);
/* maxperhost in force; *set when hs|maxperhost is stamped. */
int hub_pool_maxperhost(const hub_state_t *state, bool *set);
bool hub_pool_order_first(const char *bot_uuid, char *first, size_t cap, int *slot, int *slots);
bool hub_pool_order_place(const char *bot_uuid, const char *entry, int *place, int *of);
bool hub_pool_order_list(const char *bot_uuid, char (*ids)[POOL_UUID_LEN + 1], bool *sent,
                         int max, int *n);
int hub_pool_order_first_count(const char *srv_uuid);
int hub_pool_order_bots(char (*uuids)[64], int max);
const char *hub_pool_bot_link(const hub_state_t *state, const char *bot_uuid, char *entry,
                              size_t cap);
void hub_pool_bot_origin(const hub_state_t *state, const char *bot_uuid, char *out, size_t cap);
/* `server rebalance force` driver (hub_logic.c), once a second. */
void hub_rebalance_tick(hub_state_t *state, time_t now);
/* The console: the view text (E| lines), bots idle for want of a server, an
 * entry by uuid or host[:port], a network's N| (default when none stored). */
int hub_pool_view_text(hub_state_t *state, char *out, size_t cap);
int hub_pool_idle_bots(const hub_state_t *state);
/* Bots up on IRC, and how many of them on a pool entry (network show). */
void hub_pool_link_counts(const hub_state_t *state, int *up, int *on_pool);
/* hub_logic.c: 2 = peer c's version is known and current, 1 = older, 0 = unknown. */
int hub_peer_version_level(hub_state_t *state, const hub_client_t *c);
bool hub_pool_find(const hub_state_t *state, const char *what, pool_srv_t *out);
void hub_pool_net_get(const hub_state_t *state, const char *net_id, pool_net_t *out, time_t *ts);
/* A bot-pushed S|<value>|<ts> line's data (plan §4, §5.2, §5.6): opt h
 * refused; ts 0 (migration) only when no record exists, stamped now; an
 * existing entry keeps its admin fields (a bot sets add/del only); the last
 * usable entry is never deleted by a bot.  On success *out holds the stored
 * value and *out_ts its stamp. */
/* nick!user@host, three non-empty parts, printable ASCII, no '*' or '?'. */
bool hub_hostmask_literal(const char *h);
bool hub_pool_bot_write(hub_state_t *state, const char *who, const char *data,
                        bool hub_only, char *out, size_t cap, time_t *out_ts);
int  hub_broadcast_sync_report(hub_state_t *state, const char *payload, int exclude_fd,
                               int *ok_fds);
void hub_broadcast_sync_to_peers(hub_state_t *state, const char *payload,
                                 int exclude_fd);

// cutoff==0: purge all tombstones; cutoff>0: purge tombstones older than cutoff.
// tombs (may be NULL) gets one tomb|kind|id|name|ts record per tombstone.
struct reply;
int hub_execute_purge(hub_state_t *state, time_t cutoff, struct reply *tombs);

/* hub_revoke.c: the permanent revoke list (rv|) and mesh-wide settings (hs|) */
hub_revoked_t *hub_revoke_find(hub_state_t *state, const char *uuid);
bool hub_revoke_merge(hub_state_t *state, const hub_revoked_t *in);
bool hub_revoke_parse(const char *rest, hub_revoked_t *out);
int  hub_revoke_format(const hub_revoked_t *r, char *buf, size_t cap);
bool hub_revoke_append(hub_state_t *state, char *buf, int max_len, int *off);
/* hub_gacl.c — the mesh-wide deny list (2.5.7). */
bool hub_gacl_live(const hub_gacl_t *g);
int hub_gacl_live_count(const hub_state_t *state);
/* Room for one more global deny record: a free slot, or a tombstone past the
 * purge age (review 2026-12-13 GA-3). */
bool hub_gacl_has_room(const hub_state_t *state);
hub_gacl_t *hub_gacl_find(hub_state_t *state, const hub_ip_acl_t *e);
/* rest = the line after "gx|".  False on any field out of bounds. */
bool hub_gacl_parse(const char *rest, hub_gacl_t *out);
/* The whole "gx|...\n" line; -1 when it does not fit. */
int hub_gacl_format(const hub_gacl_t *g, char *buf, size_t cap);
/* Merge one record; *change = GACL_SAME / STORED (merged, same liveness) /
 * ADDED / REMOVED.  The stored record, NULL when dropped. */
hub_gacl_t *hub_gacl_merge(hub_state_t *state, const hub_gacl_t *in, int *change);
bool hub_gacl_append(hub_state_t *state, char *buf, int max_len, int *off);
int hub_gacl_purge(hub_state_t *state, time_t cutoff);
void hub_gacl_reset(hub_state_t *state);
int hub_p2_hubs_without(hub_state_t *state, char cap, char *out, size_t outcap);
/* A configured peer of this hub, or 127.0.0.1 / ::1: never refused by a
 * global entry. */
bool hub_gacl_exempt(const hub_state_t *state, const char *ip);
bool hub_gacl_trusted_lo(const char *ip);
bool hub_revoke_from_bot(hub_state_t *state, const bot_config_t *b);
int  hub_retire_revoked_bots(hub_state_t *state);
/* A bot's hl| hub list is well formed (hub_storage.c). */
bool hub_hublist_valid(const char *v);

/* hub_netid.c -- network id + known-hub set (2.5.5). */
bool hub_netid_valid(const char *hex);
bool hub_netid_load_line(hub_state_t *state, const char *key, const char *value);
int  hub_netid_format(const hub_state_t *state, char *out, size_t cap);
void hub_netid_ensure(hub_state_t *state);
bool hub_netid_setup_mint(hub_state_t *state);
void hub_netid_start(hub_state_t *state);
void hub_netid_link_up(hub_state_t *state, hub_client_t *c);
void hub_netid_send_peer(hub_state_t *state, hub_client_t *c);
void hub_netid_send_bot(hub_state_t *state, hub_client_t *c);
bool hub_netid_peer_rx(hub_state_t *state, hub_client_t *c, const char *payload);
bool hub_netid_bot_ok(hub_state_t *state, hub_client_t *c, const char *payload);
bool hub_netid_hl_unknown(const hub_state_t *state, const char *hl,
                          char *bad, size_t bad_cap);
void hub_netid_tick(hub_state_t *state, time_t now);
void hub_netid_peers_changed(hub_state_t *state);
/* `hub del` / `hub set key`: the old key is marked removed mesh-wide (gone:
 * off network show) unless a hub still uses it (hub_netid.c). */
void hub_netid_key_gone(hub_state_t *state, const unsigned char *ed_pub, const char *uuid);
/* hub_logic.c: re-check every linked bot's stored hl| after the known set
 * moved (holds start or lift). */
void hub_bot_foreign_recheck(hub_state_t *state);
void hub_netid_join_reset(hub_state_t *state, const char *hex);
bool hub_revoke_mark_wiped(hub_state_t *state, const char *uuid, time_t now, char *line,
                           size_t cap);
int  hub_gsetting_format(hub_state_t *state, const char *name, char *buf, size_t cap);
bool hub_gsetting_set(hub_state_t *state, const char *name, int value);
bool hub_gsetting_set_auto(hub_state_t *state, const char *name, int value);
bool hub_gsetting_ingest(hub_state_t *state, const char *rest, bool *changed);
bool hub_gsetting_append(hub_state_t *state, char *buf, int max_len, int *off);
void hub_gsettings_reset(hub_state_t *state);
int hub_plan_format(const upgrade_plan_t *pl, char *out, size_t cap);
bool hub_plan_parse(const char *body, upgrade_plan_t *pl);
void hub_plan_boot(hub_state_t *state);
bool hub_cron_wanted(const hub_state_t *state, char kind, const char *uuid);
bool hub_cron_set_one(hub_state_t *state, char kind, const char *uuid, bool on, char *line, size_t cap);
void hub_cron_prune(hub_state_t *state, char kind);

/* Send PURGE|<cutoff>|<id> to every peer hub, under a fresh random id that
 * this hub records as seen.  False (nothing sent) if no id could be drawn. */
int hub_broadcast_purge(hub_state_t *state, time_t cutoff, int *linked, int *held);

// Leader election: Check if this hub should initiate scheduled purges
// (Hub with smallest UUID in connected mesh leads)
bool hub_should_initiate_scheduled_purge(hub_state_t *state);

bool hub_handle_client_data(hub_state_t *state, hub_client_t *client);
bool handle_bot_authentication(hub_state_t *state, hub_client_t *client,
                               unsigned char *data, int packet_len);
void hub_disconnect_client(hub_state_t *state, hub_client_t *c);
uint64_t hub_next_conn_serial(void);
void hub_chan_elect_forget_admin(hub_state_t *state, const hub_client_t *c);
void hub_bot_move_forget_admin(hub_state_t *state, const hub_client_t *c);
void hub_broadcast_mesh_state(hub_state_t *state);

/* ---- Bot presence / the 'bots' tree (hub_logic.c) ----
 * hub_presence_tick drives both halves on the maintenance clock: presence v2
 * (hub_p2_tick) carries this hub's own connected bots to the peers, and it
 * pushes a refreshed tree down to the bots when the roster changed (the
 * keepalive tree hash covers a quiet mesh).  hub_roster_expire drops entries past the
 * TTL; hub_roster_mark_dirty asks for a push (`local`: one of our own bots
 * changed, pushed within BOT_TREE_COALESCE_LOCAL). */
void hub_presence_tick(hub_state_t *state, time_t now);
/* One step of the rolling network upgrade per maintenance tick: collect
 * READY acks, commit the next wave, time out a node that never came back.
 * A no-op unless a run is active. */
void hub_upgrade_tick(hub_state_t *state, time_t now);
/* Report the outcome of an upgrade another hub drove, once there is a peer to
 * tell.  A no-op unless HUB_UPGRADE_MARKER_FILE says this process is that
 * upgrade's restart; the marker is read and removed exactly once, so whichever
 * peer link comes up first carries the answer. */
void hub_upgrade_report_pending(hub_state_t *state, hub_client_t *peer);
/* Queue every known ban last-use to a freshly linked peer as CMD_ACTIVITY
 * B| lines, on the bulk lane behind the initial sync (repair path). */
void hub_activity_send_bans(hub_state_t *state, hub_client_t *peer);

/* ---- The hub's own self-update (hub_update.c) ---------------------------
 * The hub side of the network upgrade: what a node needs in order to *be*
 * upgraded, as opposed to the orchestration that drives other nodes.  Built
 * with HAVE_CURL; without it every entry point reports the feature
 * unavailable rather than falling back to anything. */
/* Could this hub move to `target_ver`?  Answered at PREPARE time, before
 * anything is downloaded.  `min_from` is what the driving hub sent ("" or "*"
 * = let the manifest decide); `reason` explains a false. */
bool hub_update_can_take(const char *target_ver, const char *variant,
                         const char *min_from, char *reason,
                         size_t reason_size);
/* One release a manifest lists: its version and date. */
typedef struct {
  char version[64];
  char date[16];
} hub_release_t;
/* Fetch and verify the manifest at <root>/<variant> and list its distinct
 * versions, newest first.  Returns the count, or -1 with *err set. */
int hub_update_list_releases(const char *root, const char *variant,
                             hub_release_t *out, int max, const char **err);
/* CMD_UPGRADE_COMMIT.  Returns false with *err set and nothing touched; on
 * success it does not return -- the process is replaced and reports the
 * outcome after the restart. */
/* The bots' ircbot-releases root this hub reads (see hub_update.c). */
const char *hub_update_bot_root(void);
/* Highest version `cur_ver` may take right now on the way to `target_ver`,
 * read from the release tree at <root>/<variant> ("" = this hub's own root).
 * Walks a node that sits below a target's min_from_version there one release
 * at a time. */
bool hub_update_next_step(const char *root, const char *variant,
                          const char *cur_ver, const char *target_ver,
                          char *out, size_t out_size, char *reason,
                          size_t reason_size);

bool hub_update_commit(hub_state_t *state, const char *upgrade_id,
                       const char *target_ver, const char *variant,
                       const char **err);
/* CMD_UPGRADE_ABORT: restore <exe>.prev / .irchub.cnf.prev and restart onto
 * them.  False when there is nothing retained to go back to. */
bool hub_update_rollback(hub_state_t *state, const char *reason);
void hub_update_failback_confirm(void);
void hub_update_failback_confirm_retry(void);
void hub_upgrade_flush_aborts(hub_state_t *state);
bool hub_upgrade_follow_fresh(const hub_state_t *state, time_t now);
const char *hub_update_cron_status(void);
time_t hub_update_cron_next(void); /* hub stats: when it looks at its line next */
time_t hub_update_tidy_due(const char *exe);  /* 0: nothing to tidy */
bool hub_update_tidy_tick(const char *exe, bool busy);
void hub_update_cron_set(bool on);
bool hub_update_cron_tick(const char *exe);
bool hub_update_install_in_progress(void);
/* Drop the short-lived verified-manifest cache (hub_update.c). */
void hub_update_manifest_cache_clear(void);
bool hub_update_has_build(const char *root, const char *variant, const char *ver, const char *arch,
                          const char *libc);
void hub_update_stage_start(const char *exe, const char *id, const char *ver, const char *variant);
void hub_update_stage_clear(void);
void hub_update_stage_clear_for(const char *id);
int hub_update_stage_state(const char *id, const char *ver, const char *variant, char *code,
                           size_t code_size, char *note, size_t note_size);
void hub_update_stage_boot_clean(void);
void hub_update_stage_unsaid(void);
int hub_update_stage_main(const char *ver, const char *variant, const char *work);
bool hub_update_stage_tick(char *id, size_t id_size, char *out, size_t out_size);
bool hub_update_failback_note(char *out, size_t out_size);
bool hub_upgrade_marker_write(const char *upgrade_id, const char *target_ver,
                              const char *variant);
/* True when `s` may be one field of an upgrade plan: no '|', no line break,
 * no shell metacharacter or blank, and short enough for any plan field.  The
 * same rule gates what a follower accepts at PREPARE and what the rollup|
 * config line carries, so a peer can never split or inject a config line. */
bool hub_upgrade_plan_field_ok(const char *s);
void hub_rollcall_tick(hub_state_t *state, time_t now);

/* hub_pubip.c — public address lookup (OpenDNS, Google, Cloudflare). */
#define PUBIP_SOURCES 3
#define PUBIP_REFRESH 86400 /* a good answer is looked up again daily */
#define PUBIP_RETRY 3600    /* after every server failed */
bool hub_pubip_lookup(char *out, size_t cap, int *src);
void hub_pubip_tick(hub_state_t *state, time_t now);
bool hub_pubip_parse(int i, unsigned short id, const unsigned char *b, size_t n,
                     char *out, size_t cap);
bool hub_pubip_is_global(const char *ip);
/* is_global, or in a test-hooks build also an RFC 5737 documentation address */
bool hub_pubip_keepable(const char *ip);
const char *hub_pubip_source_name(int i);
/* The address other nodes should dial, for printouts: the public one when
 * known, else a specific bind address, else NULL (a wildcard tells nobody). */
const char *hub_dial_address(const hub_state_t *state);
/* Reads and removes the hand-off marker hub_update_commit() left behind. */
bool hub_update_take_pending(char *id_out, size_t id_size, char *ver_out,
                             size_t ver_size, char *variant_out,
                             size_t variant_size);
/* Compare two version strings, tolerating a leading 'v' on either side. */
int hub_update_version_cmp(const char *a, const char *b);
/* ---- 2.5.7 clock check (hub_clock.c) --------------------------------------
 * Linked hubs measure each other's wall clock over CMD_PING: "Q|<nonce>" asks,
 * "T|<nonce>|<unix ms>" answers (a 2.5.6 hub ignores a PING payload and
 * answers with an empty PING, which gives only a round trip).  The number is
 * used for the warning, hub stats and the console guard and nothing else. */
#define SKEW_WARN_MS      30000LL   /* warn above                            */
#define SKEW_CLEAR_MS     20000LL   /* ... clear below (hysteresis)          */
#define SKEW_REFUSE_MS    60000LL   /* console changes refused above (as the handshake) */
#define SKEW_MIN_SAMPLES  3         /* samples before a value counts         */
#define SKEW_QUERY_SECS   20        /* between queries on a link             */
#define SKEW_WARM_SECS    2         /* ... while the ring is filling (first SKEW_WARM_MAX) */
#define SKEW_WARM_MAX     8
#define SKEW_RTT_MAX_MS   3000LL    /* a slower round trip is not a sample   */
#define SKEW_STALE_MS     150000LL  /* no sample for this long: forgotten    */
#define SKEW_MAX_MS       (10LL * 366 * 86400 * 1000) /* clamp: ten years   */
void hub_skew_init(hub_skew_t *k);
/* "T|<nonce>|<ms>" -> nonce, ms; false for anything else (length, digits, range). */
bool hub_skew_parse_reply(const char *payload, uint32_t *nonce, long long *peer_ms);
/* "Q|<nonce>" -> nonce; false for anything else. */
bool hub_skew_parse_query(const char *payload, uint32_t *nonce);
/* One answered query: our wall clock at send and at receipt, the monotonic
 * round trip, the peer's wall clock.  false = not a sample (late, or our own
 * clock stepped meanwhile). */
bool hub_skew_add(hub_skew_t *k, long long wall_send_ms, long long wall_recv_ms,
                  long long mono_rtt_ms, long long peer_ms);
/* A link that stopped answering: after SKEW_STALE_MS without a kept sample the
 * ring is forgotten (also when a step already emptied it: the warning still goes) (the value must not outlive what was measured) and the
 * warning is cleared.  true = something was forgotten. */
void hub_skew_forget(hub_skew_t *k);
bool hub_clock_stepped(long long wall_ms, long long mono_ms);
bool hub_skew_expire(hub_skew_t *k, long long now_mono_ms);
/* Hysteresis: +1 when the value crosses above SKEW_WARN_MS, -1 when it falls
 * below SKEW_CLEAR_MS, else 0.  Needs `known`. */
int hub_skew_cross(hub_skew_t *k);
/* Guard: refuse when more than half of the `linked` peers, and at least two of
 * them, are off by more than SKEW_REFUSE_MS (so one peer alone never can).  *mid_ms = the median of
 * the known values (the peers' view of us is its negative). */
bool hub_skew_guard(const long long *known_ms, int nknown, int linked, long long *mid_ms);
long long hub_wall_ms(void);
long long hub_mono_ms(void);
/* This hub's guard: the per-link values of hub_state, see hub_logic.c. */
bool hub_clock_refused(const hub_state_t *state, long long *mid_ms, int *known, int *linked);
void hub_clock_tick(hub_state_t *state);
bool hub_clock_rx(hub_state_t *state, hub_client_t *c, const char *payload, size_t len);
bool hub_clock_guard_on(void);
/* Keepalive PING payload for `c`: "t|<tree fnv64>", then for a 2.5.4+ bot
 * "\nc|<config sha256>", either left out when not current; "" for neither
 * (hub_logic.c).  128 bytes hold both. */
void hub_bot_ping_payload(const hub_state_t *state, const hub_client_t *c, char *out,
                          size_t cap);
/* Wipe and free a client's config-delta texts (cfg_base / cfg_next). */
void hub_cfg_delta_release(hub_client_t *c);
/* Host capability probe answered in CMD_UPGRADE_READY. */
void hub_update_host_arch(char *out, size_t out_size);
void hub_update_host_libc(char *out, size_t out_size);
const char *hub_update_host_variant(void);
/* irchub -checkupdate [variant]: verify the release channel, print, exit. */
int hub_update_check_cli(const char *variant);
void hub_roster_expire(hub_state_t *state, time_t now);
void hub_roster_mark_dirty(hub_state_t *state, bool local);
/* Presence v2 hooks into the roster (hub_logic.c): drop every entry of
 * `hub_uuid` and its mesh-map hub; make the roster match a record's bot list
 * (drop entries older than `stamp` that the record no longer lists, add a
 * bare entry for a listed bot nobody reported yet).  Both return changes. */
int  hub_roster_p2_drop_hub(hub_state_t *state, const char *hub_uuid);
int  hub_roster_p2_reconcile(hub_state_t *state, const p2_rec_t *rec);
/* G1 detail (hub_logic.c): our own items from live state; the view written
 * from an origin's current items; a direct peer's h item (false: refused). */
bool hub_roster_p2_own(hub_state_t *state, p2_items_t *out, uint64_t *digest);
void hub_roster_p2_detail(hub_state_t *state, const p2_rec_t *rec);
bool hub_roster_p2_peer_header(hub_state_t *state, hub_client_t *from, const char *body);
/* hub_presence2.c */
void hub_p2_init(hub_state_t *state);
void hub_p2_link_up(hub_state_t *state, hub_client_t *peer);
void hub_p2_rx(hub_state_t *state, hub_client_t *peer, const char *payload);
void hub_p2_tick(hub_state_t *state);
bool hub_p2_hub_gone(const hub_state_t *state, const char *uuid);
bool hub_p2_digest_keepalive(const hub_state_t *state, const hub_client_t *c);
void hub_p2_roster_touched(hub_state_t *state, const char *hub_uuid);
/* bot move: a hub the reachability walk reaches now; an origin's items when
 * its detail is current (else NULL). */
bool hub_p2_hub_reachable(const hub_state_t *state, const char *uuid);
const p2_items_t *hub_p2_detail_items(const hub_state_t *state, const char *origin);
int  hub_p2_items_set(p2_items_t *l, char op, const char *id, const char *body);
void hub_p2_items_clear(p2_items_t *l);
/* Phase 2: whether the v2 view stands in for today's 60 s rounds. */
void hub_chan_elect_tick(hub_state_t *state, time_t now);
void hub_bot_move_tick(hub_state_t *state, time_t now);

/* ---- Mesh transport: per-peer outbound queue (see docs/mesh.md) ---- */

/* Build a queued message from an opcode + plaintext payload.  Caller passes
 * payload data which is copied; ownership of the returned struct is
 * transferred to peer_enqueue, which consumes it even when it refuses (the
 * caller must not free or read it after the call).  Returns NULL on alloc
 * failure. */
queued_msg_t *queued_msg_new(uint8_t cmd, lane_t lane,
                             const unsigned char *payload, int payload_len);
void queued_msg_set_coalesce(queued_msg_t *m, const char *origin_hub_uuid,
                             uint64_t lamport_seq, const char *coalesce_key);
void queued_msg_free(queued_msg_t *m);

/* Enqueue m on peer's lane.  Performs coalescing if m->coalesce_key[0] != 0
 * and a same-key message exists in the lane (replaces in place, frees the
 * passed-in m).  Returns true on success.  On URGENT lane overflow, returns
 * false and the caller should treat the peer as failed. */
bool peer_enqueue(hub_client_t *peer, queued_msg_t *m);
/* A frame to a linked bot or peer: LANE_URGENT, drained at once (never a
 * direct write).  false = not queued. */
bool hub_client_send(hub_state_t *state, hub_client_t *c, uint8_t cmd,
                     const char *payload);

/* Drain queued messages to the socket; called when select() reports
 * writable.  Encrypts each message with peer->session_key just before send,
 * tracks partial writes via peer->writing_*. */
void peer_drain_writable(hub_state_t *state, hub_client_t *peer);

/* True if peer has anything pending — either a partial in-flight write or
 * any non-empty lane.  Used by main loop to decide whether to set POLLOUT. */
bool peer_has_pending_writes(hub_client_t *peer);
bool peer_wants_write_now(hub_client_t *peer, time_t now);
long hub_budget_wake_us(hub_state_t *state, time_t now, long usec);

/* True when recv_buf already holds a whole frame (or a length prefix the pump
 * will refuse).  hub_handle_client_data takes at most 8 frames per call for
 * fairness; the main loop must come back for the rest without waiting for
 * new bytes, or they sit unread until the sender's next packet. */
bool hub_client_has_buffered_frame(const hub_client_t *c);

/* Free all queued messages (called from hub_disconnect_client). */
void peer_queue_destroy(hub_client_t *peer);

/* Allocate the next outgoing Lamport sequence number for this hub. */
uint64_t hub_next_lamport_seq(hub_state_t *state);

/* ---- SSH admin console, core side (hub_console_core.c) -------------------
 * Everything here runs on the main thread.  hub_console_start spawns the
 * console thread (hub_console.c) and publishes the host key and the admin
 * credentials to it; hub_console_stop joins it at shutdown. */
bool hub_console_start(hub_state_t *state);
/* Publish state->conn_cfg to the console thread (start, and after each change). */
void hub_console_limits_changed(hub_state_t *state);
void hub_console_stop(hub_state_t *state);
/* Re-publish the host key after the hub key changed (REGEN_KEYS etc.). */
void hub_console_hostkey_changed(hub_state_t *state);
/* The accepted connection's first bytes are "SSH-": give its socket to the
 * console thread and drop the client from the core (the fd stays open). */
void hub_console_handoff(hub_state_t *state, hub_client_t *c);
/* The control socketpair is readable: logins, refusals, audit lines. */
void hub_console_ctl_read(hub_state_t *state);
/* One pass of the main loop: publish changed credentials, push events and
 * log lines to the consoles that asked for them. */
void hub_console_tick(hub_state_t *state);
/* A plaintext frame on an internal connection (hub_handle_client_data). */
bool hub_console_frame(hub_state_t *state, hub_client_t *c, uint8_t op,
                       const char *payload, int payload_len);
/* Queue one frame to a console.  op CONSOLE_REPLY never drops: false = the
 * queue is over its cap and the console must be closed.  Events are dropped
 * (and counted) instead. */
bool hub_console_send(hub_client_t *c, uint8_t op, const void *data, size_t len);
bool hub_console_has_pending(const hub_client_t *c);
void hub_console_drain(hub_state_t *state, hub_client_t *c);
void hub_console_link_free(hub_client_t *c);
/* Allocate the log ring (mmap'd, mlock'd, MADV_DONTDUMP); false = no ring. */
bool hub_console_log_ring_init(void);
void hub_console_log_ring_relock(void);   /* M-22: lock it again after fork */
/* hub_log_at feeds every line at or under console_log_level in here. */
void hub_console_log_append(int level, const char *line, size_t len);
/* Snapshots the core takes of itself (hub_logic.c). */
int  hub_console_tree_rows(hub_state_t *state, char *buf, int max_len);
void hub_console_status_line(hub_state_t *state, const char *tree,
                             char *out, size_t out_size);
void hub_console_upg_line(hub_state_t *state, char *out, size_t out_size);
void hub_console_ssh_failed(hub_state_t *state, const char *ip);
bool hub_console_ssh_admit(hub_state_t *state, const char *ip);
void hub_console_note_login(hub_state_t *state, const char *name, const char *ip);

void hub_set_config_pass(hub_state_t *s, const char *pass);
void hub_link_offer(hub_state_t *state, hub_client_t *c, const char *peer_uuid);
/* 2.5.7 (HC-5): the link missed LINK_SEQ_DEADLINE (logged; caller drops it). */
bool hub_link_seq_overdue(hub_state_t *state, hub_client_t *c, time_t now);
void hub_config_key_forget(hub_state_t *s);
void secure_wipe(void *ptr, size_t len);
bool fsync_parent(const char *path);
bool hub_try_uuid_v4(char *buffer, size_t len);
void generate_uuid_v4(char *buffer, size_t len);

char *base64_encode(const unsigned char *input, int length);
unsigned char *base64_decode(const char *input, int *out_len);

#endif
