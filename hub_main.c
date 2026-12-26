#include "hub_uhist.h"
#include "utf8_cut.h"
#include "ca_certs.h"
#include "hub_console.h"
#include "cli_fmt.h"
#include "field_codec.h"
#if defined(__GLIBC__)
#include <malloc.h>   /* for mallopt(); glibc-only, guarded like its use in main() */
#endif
#include <stdarg.h>
#include <signal.h>
#include <ctype.h>
#include <time.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <inttypes.h>
#include <sys/utsname.h>
#include <fcntl.h>
#include <termios.h>
#include <pwd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <limits.h>


static FILE *log_fp = NULL;
hub_state_t *g_state = NULL;  // Global state pointer for use in hub_log() and other global functions

/* Open HUB_LOG_FILE at 0600. open(O_CREAT,0600)+fdopen is used rather than
 * fopen("a") so the mode never depends on the caller's umask, and the fchmod
 * tightens a log that already exists with looser permissions — mode= only
 * applies on creation, so an inherited 0644 file would otherwise stay 0644.
 * Same guard the codebase documents in keygen.c.  The handle is used only if
 * it is a regular file and its mode is 0600 (or could be made so); a
 * truncating open empties it only after that check, so a FIFO, device or a
 * file of someone else's is never written to or cut.  Silent on failure:
 * the logger must not log about itself. */
static void hub_log_refused(void) {
    /* The refusal stays (a symlinked or foreign log is never followed); it is
     * said once on stderr, the logger itself cannot log about it. */
    static bool said;
    if (said) return;
    said = true;
    fprintf(stderr, "[WARN] %s: cannot be used as the log (a symlink, not a regular file, or not "
            "writable: %s); logging is off until it is removed\n", HUB_LOG_FILE,
            strerror(errno));
}

static FILE *hub_log_open(bool truncate) {
    /* O_NONBLOCK: a FIFO in the log's place must not block the open. */
    int fd = open(HUB_LOG_FILE, O_CREAT | O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                  0600);
    if (fd < 0) {
        hub_log_refused();
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        ((st.st_mode & 0777) != 0600 && fchmod(fd, 0600) != 0) ||
        (truncate && ftruncate(fd, 0) != 0)) {
        if (!S_ISREG(st.st_mode)) errno = EINVAL;
        close(fd);
        hub_log_refused();
        return NULL;
    }
    FILE *fp = fdopen(fd, "a");
    if (!fp) close(fd);
    return fp;
}

/* Length of the valid UTF-8 sequence starting at p (at most n bytes long), or
 * 0 when the bytes there are not one (overlong, surrogate, > U+10FFFF, cut). */
static size_t hub_log_utf8_len(const unsigned char *p, size_t n) {
    size_t len;
    unsigned min;
    unsigned cp;
    if (p[0] >= 0xC2 && p[0] <= 0xDF)      { len = 2; min = 0x80;    cp = p[0] & 0x1F; }
    else if (p[0] >= 0xE0 && p[0] <= 0xEF) { len = 3; min = 0x800;   cp = p[0] & 0x0F; }
    else if (p[0] >= 0xF0 && p[0] <= 0xF4) { len = 4; min = 0x10000; cp = p[0] & 0x07; }
    else return 0;
    if (n < len) return 0;
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        cp = (cp << 6) | (p[i] & 0x3F);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
    return len;
}

/* Write one formatted log message with every byte an attacker could use to
 * forge or garble the log made inert.  Log arguments routinely carry
 * pre-authentication network input (a claimed bot UUID, a peer name), so:
 * control bytes and invalid UTF-8 become \xHH, and a newline inside the
 * message is followed by an indent so it can never start a line that looks
 * like a fresh "[timestamp]" entry.  Only the message's final newline is kept
 * as-is. */
/* Returns the bytes it wrote (the size cap counts them, HM-10). */
static size_t hub_log_write_sanitized(FILE *fp, const char *msg, size_t n) {
    const unsigned char *p = (const unsigned char *)msg;
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c == '\n') {
            fputc('\n', fp);
            out++;
            if (i + 1 < n) {
                fputs("    ", fp);
                out += 4;
            }
        } else if (c == '\t' || (c >= 0x20 && c < 0x7F)) {
            fputc(c, fp);
            out++;
        } else if (c >= 0x80) {
            size_t ul = hub_log_utf8_len(p + i, n - i);
            if (ul) {
                fwrite(p + i, 1, ul, fp);
                out += ul;
                i += ul - 1;
            } else {
                fprintf(fp, "\\x%02X", c);
                out += 4;
            }
        } else {
            fprintf(fp, "\\x%02X", c);
            out += 4;
        }
    }
    return out;
}

/* HM-10 (review 2026-12-13): the path/inode and size checks run at most once
 * a second; between them the size cap counts the bytes written here.  The
 * per-line fflush stays: the log is read live (tail, the testnet), and a
 * crash keeps every line written before it. */
static long long g_log_size;    /* bytes in the file, as far as we know */
static time_t g_log_checked;    /* when the path and size were last checked */

/* After an open: the file's real size. */
static void hub_log_size_reset(void) {
    struct stat st;
    g_log_size = (log_fp && fstat(fileno(log_fp), &st) == 0) ? (long long)st.st_size : 0;
}

/* The file sink: the size-capped, inode-checked HUB_LOG_FILE.  Returns
 * without writing when the file cannot be opened. */
static void hub_log_file_write(const char *time_buf, const char *msg, size_t len) {
    time_t now = time(NULL);
    if (log_fp && now != g_log_checked) {
        g_log_checked = now;
        // Check if the path still points to the same inode as our open fd.
        // A plain stat() check misses the case where the file was deleted and
        // recreated (different inode) — the old fd silently writes to the
        // unlinked inode while the new path belongs to a different file.
        struct stat st_path, st_fd;
        if (stat(HUB_LOG_FILE, &st_path) != 0 ||  // path gone
            fstat(fileno(log_fp), &st_fd) != 0 ||
            st_fd.st_ino != st_path.st_ino || st_fd.st_dev != st_path.st_dev) {
            fclose(log_fp);  // path replaced with a different file
            log_fp = NULL;
        } else {
            g_log_size = (long long)st_fd.st_size;  // truncated from outside, say
        }
    }

    // Reopen if not open
    if (!log_fp) {
        log_fp = hub_log_open(false);
        if (!log_fp) {
            return;  // Silent fail if can't open
        }
        hub_log_size_reset();
        g_log_checked = now;
    }

    // Check file size using g_state->log_max_size if available
    int log_max_size = (g_state && g_state->log_max_size > 0) ?
                       g_state->log_max_size : HUB_LOG_FILE_SIZE;

    if (g_log_size >= log_max_size) {
        // File exceeded size limit, truncate it
        fclose(log_fp);
        log_fp = hub_log_open(true);
        if (!log_fp) {
            return;  // Silent fail if can't reopen
        }
        int w = fprintf(log_fp, "[%s] Log file truncated (size limit reached)\n", time_buf);
        g_log_size = w > 0 ? w : 0;
        fflush(log_fp);
        /* fall through: the line that tripped the cap is kept, after it */
    }

    int w = fprintf(log_fp, "[%s] ", time_buf);
    if (w > 0) g_log_size += w;
    g_log_size += (long long)hub_log_write_sanitized(log_fp, msg, len);
    fflush(log_fp);
}

static void hub_log_v(int level, const char *format, va_list ap)
    __attribute__((format(printf, 2, 0)));
static void hub_log_v(int level, const char *format, va_list ap) {
    /* Which sinks take a line at this level.  Before g_state exists (early
     * startup) only the file does, as it always did. */
    bool to_file = !g_state || g_state->log_level >= level;
    bool to_ring = g_state && g_state->console_log_level >= level;
    if (!to_file && !to_ring) return;

    time_t now = time(NULL);
    struct tm tmv, *t = localtime_r(&now, &tmv);
    char time_buf[32];
    if (!t || !strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", t))
        usnprintf(time_buf, sizeof(time_buf), "?");

    char stack_msg[2048];
    char *msg = stack_msg;
    va_list ap2;
    va_copy(ap2, ap);
    int need = vusnprintf(stack_msg, sizeof(stack_msg), format, ap);
    if (need < 0) {
        va_end(ap2);
        return;
    }
    if ((size_t)need >= sizeof(stack_msg)) {
        msg = malloc((size_t)need + 1);
        if (!msg) {
            msg = stack_msg;  /* keep the (cut) message rather than nothing */
            need = (int)sizeof(stack_msg) - 1;
        } else {
            vusnprintf(msg, (size_t)need + 1, format, ap2);
        }
    }
    va_end(ap2);

    if (to_file) hub_log_file_write(time_buf, msg, (size_t)need);
    if (to_ring) {
        /* The SSH consoles' log view reads the same lines from memory; the
         * ring is fed whether or not the file could be written. */
        char ring_line[CONSOLE_LOG_LINE_MAX];
        int rl = usnprintf(ring_line, sizeof(ring_line), "[%s] %.*s", time_buf,
                          need, msg);
        if (rl > 0)
            hub_console_log_append(level, ring_line,
                                   rl < (int)sizeof(ring_line)
                                       ? (size_t)rl
                                       : sizeof(ring_line) - 1);
        secure_wipe(ring_line, sizeof(ring_line));
    }
    if (msg != stack_msg) {
        secure_wipe(msg, (size_t)need);  /* log args can hold key material */
        free(msg);
    }
    secure_wipe(stack_msg, sizeof(stack_msg));
}

/* Level filtering is the caller's (the hub_log_error / _warning / _info /
 * _debug macros test hub_log_on() first); this only picks the sinks. */
void hub_log_at(int level, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    hub_log_v(level, format, ap);
    va_end(ap);
}

void hub_log(const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    hub_log_v(LOG_ERROR, format, ap);
    va_end(ap);
}

/* M-23: a usermask as the record stores it.  The record line is '|'-
 * separated, so a '|' (or a literal %7C spelling) is written escaped, as
 * `user mask add` stores it.  False when the stored form does not fit. */
static bool setup_mask_store(const char *mask, char *out, size_t cap, bool *changed) {
    *changed = field_needs_escape(mask);
    if (!*changed) {
        usnprintf(out, cap, "%s", mask);
        return strlen(mask) < cap;
    }
    return field_escape(mask, out, cap);
}


/* Lock the secret-bearing fields of the state into RAM.  Memory locks are
 * not inherited across fork, so main() calls this before and again after
 * daemonize() (M-22); warn = the one-time stderr warning of the first call
 * (stderr is /dev/null once detached). */
static void lock_state_secrets(hub_state_t *st, bool warn) {
    struct { void *p; size_t n; const char *what; } locks[] = {
        { st->config_pass,      sizeof(st->config_pass),      "config_pass"      },
        { st->hub_ed25519_priv, sizeof(st->hub_ed25519_priv), "hub_ed25519_priv" },
        { st->hub_x25519_priv,  sizeof(st->hub_x25519_priv),  "hub_x25519_priv"  },
        { st->user_records,     sizeof(st->user_records),     "user_records"     },
    };
    for (size_t i = 0; i < sizeof(locks)/sizeof(locks[0]); i++)
        if (mlock(locks[i].p, locks[i].n) != 0 && warn)
            fprintf(stderr, "Warning: mlock(%s) failed - "
                            "secrets may reach swap.\n", locks[i].what);
}

static void daemonize(void) {
    pid_t pid;

    // First fork: detach from the calling process
    pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid > 0) exit(0);   // parent exits

    // Become session leader, detach from controlling terminal
    if (setsid() < 0) { perror("setsid"); exit(1); }

    // Second fork: prevent re-acquisition of a controlling terminal
    pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid > 0) exit(0);   // intermediate parent exits

    // Tighten umask; stay in the working directory so relative paths (.pid, .log) resolve
    umask(0077);

    // Redirect stdin/stdout/stderr to /dev/null
    int devnull = open("/dev/null", O_RDWR);
    if (devnull < 0) exit(1);
    dup2(devnull, STDIN_FILENO);
    dup2(devnull, STDOUT_FILENO);
    dup2(devnull, STDERR_FILENO);
    if (devnull > STDERR_FILENO) close(devnull);
}

/* Set by SIGTERM/SIGINT; the main loop exits and main() shuts down in order.
 * The handler itself does nothing else: stdio, unlink and exit() from a
 * handler are unsafe (the signal can land inside malloc or hub_log), and an
 * exit() there skipped the pending config write and the secret wipes. */
static volatile sig_atomic_t g_hub_stop_signal = 0;

static void handle_signal(int sig) {
    g_hub_stop_signal = sig;
}

/* Connection serials start at 1 and only grow: at one connection per
 * nanosecond a 64-bit counter would take ~584 years to wrap. */
uint64_t hub_next_conn_serial(void) {
    static uint64_t next = 0;
    return ++next;
}

void hub_disconnect_client(hub_state_t *state, hub_client_t *c) {
    if (!c) return;

    /* A console that goes away is owed nothing any more. */
    if (c->internal) {
      hub_chan_elect_forget_admin(state, c);
      hub_bot_move_forget_admin(state, c);
      hub_addr_wait_forget(state, c);
    }

    /* fd -1: a socket handed to the SSH console, not a disconnect */
    if (c->fd >= 0) {
        /* An authenticated bot or peer hub by name and uuid (a dropped peer
         * read "client 127.0.0.1"); consoles and unauthenticated sockets have
         * only their address. */
        if (c->authenticated && (c->type == CLIENT_BOT || c->type == CLIENT_HUB))
            hub_log_info("[HUB] Disconnecting %s at %s (FD: %d)\n",
                         hub_who_client(state, c), c->ip, c->fd);
        else
            hub_log_info("[HUB] Disconnecting client %s (FD: %d)\n", c->ip, c->fd);
    }

    if (c->conn_counted) decrement_active_connections(state, c->ip);
    if (c->type == CLIENT_BOT && c->authenticated) hub_pool_order_touch(); /* HP-3 */

    // 1. Update Peer Status FIRST
    for(int p = 0; p < state->peer_count; p++) {
        if (state->peers[p].fd == c->fd && c->fd != -1) {
            state->peers[p].connected = false;
            state->peers[p].fd = -1;
            state->peers[p].link_down_at = time(NULL);
            state->mesh_state_dirty = true;
            /* Its uptime stops being a fact the moment the link drops; the
             * bots beneath it age out of the roster on the TTL. */
            state->peers[p].remote_started = 0;
            hub_roster_mark_dirty(state, false); /* a whole branch just went away */
        }
    }
    /* A bot leaving changes the tree (presence v2 carries it to the peers). */
    if (c->type == CLIENT_BOT && c->authenticated) hub_roster_mark_dirty(state, true);

    // 2. Close Socket
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;

    // 3. Remove from Array (Swap with last)
    for (int i = 0; i < state->client_count; i++) {
        if (state->clients[i] == c) {
            state->clients[i] = state->clients[--state->client_count];
            break;
        }
    }

    // 4. Wipe sensitive data and free memory
    if (c->internal) hub_console_link_free(c);
    secure_wipe(c->session_key, sizeof(c->session_key));
    secure_wipe(c->bot_eph_x25519_priv, sizeof(c->bot_eph_x25519_priv));
    c->bot_eph_priv_set = false;
    secure_wipe(c->bot_nonce, sizeof(c->bot_nonce));
    if (c->recv_buf) secure_wipe(c->recv_buf, (size_t)c->recv_len);
    hub_cfg_delta_release(c); /* the bot's config texts (S and the queued one) */
    /* Free per-peer outbound queues + in-flight ciphertext.  Done after the
     * fd is closed so no drain attempts can race. */
    peer_queue_destroy(c);
    /* D2: release the heap-allocated client buffers. */
    free(c->recv_buf);
    free(c->writing_buf);
    free(c);
}

/* A fresh X25519 keypair for one sealed box (the hello's eph key).  2.5.7
 * (HM-1): made before the hello is signed, so the v4 signature covers its
 * public half.  False = none (eph_priv wiped). */
static bool hub_seal_eph_new(unsigned char eph_priv[32], unsigned char eph_pub[32]) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *pk = NULL;
    size_t len = 32;
    bool ok = ctx && EVP_PKEY_keygen_init(ctx) > 0
                  && EVP_PKEY_keygen(ctx, &pk) > 0
                  && EVP_PKEY_get_raw_private_key(pk, eph_priv, &len) > 0 && len == 32
                  && EVP_PKEY_get_raw_public_key(pk, eph_pub,  &len) > 0 && len == 32;
    if (pk)  EVP_PKEY_free(pk);
    if (ctx) EVP_PKEY_CTX_free(ctx);
    if (!ok) secure_wipe(eph_priv, 32);
    return ok;
}

/* Sealed-box sender for peer connections: eph_pub(32) || IV || ct || tag to
 * hub_x25519_pub, with the caller's eph keypair (hub_seal_eph_new).  The
 * caller wipes eph_priv. */
static int hub_seal_send(const unsigned char hub_x25519_pub[32],
                         const unsigned char eph_priv[32],
                         const unsigned char eph_pub[32],
                         const unsigned char *plain_in, int plain_len,
                         const unsigned char *info, size_t info_len,
                         unsigned char *out, int out_max,
                         unsigned char session_key_out[32]) {
    if (out_max < 32 + GCM_IV_LEN + plain_len + GCM_TAG_LEN) return -1;

    unsigned char shared[32];
    bool ok = hub_crypto_x25519_derive(eph_priv, hub_x25519_pub, shared);
    if (!ok) return -1;

    unsigned char session_key[32];
    ok = hub_crypto_hkdf_sha256(shared, 32, eph_pub, 32, info, info_len, session_key, 32);
    secure_wipe(shared, 32);
    if (!ok) return -1;

    memcpy(out, eph_pub, 32);
    unsigned char tag[GCM_TAG_LEN];
    int enc_len = aes_gcm_encrypt(plain_in, plain_len, session_key, out + 32, tag);
    if (enc_len <= 0) { secure_wipe(session_key, 32); return -1; }
    memcpy(out + 32 + enc_len, tag, GCM_TAG_LEN);

    memcpy(session_key_out, session_key, 32);
    secure_wipe(session_key, 32);
    return 32 + enc_len + GCM_TAG_LEN;
}

static void hub_peer_handshake(hub_state_t *state, hub_client_t *c,
                                const hub_peer_config_t *peer) {
    if (!state->hub_keys_loaded) {
        hub_log_error("[PEER] No Curve25519 keys loaded; cannot handshake\n");
        hub_disconnect_client(state, c);
        return;
    }

    if (!peer || !peer->has_pubkey) {
        hub_log_warning("[PEER] Peer has no registered pubkey — refusing to connect. "
                "Re-add this peer with its Curve25519 pubkey (HUBv3 auth needs it).\n");
        hub_disconnect_client(state, c);
        return;
    }

    unsigned char pack[1024];
    int msg_len;

    /* 2.5.7 (HM-1): the box's eph key first, so the v4 signature covers it */
    unsigned char eph_priv[32], eph_pub[32];
    if (!hub_seal_eph_new(eph_priv, eph_pub)) {
        hub_log_error("[PEER] Ephemeral X25519 keygen failed\n");
        hub_disconnect_client(state, c);
        return;
    }

    {
        /* Build the transcript the signature commits to. The receiver
         * reconstructs the same transcript from the parsed fields and the
         * stored peer record before verifying. */
        time_t now = time(NULL);
        char ts_str[32];
        usnprintf(ts_str, sizeof(ts_str), "%lld", (long long)now);

        char transcript[512];
        int tlen = usnprintf(transcript, sizeof(transcript),
                            "irchub-peer-auth-v3|%s|%s|%d|%s|%s",
                            state->hub_uuid, ts_str, state->port,
                            state->hub_friendly_name, state->bind_ip);
        /* 2.5.7 (HM-1): v4 also binds the recipient's uuid and the box's
         * eph key: "irchub-peer-auth-v4|uuid|ts|port|name|bind_ip|<to_uuid>|
         * <eph_b64>".  The v3 signature stays for 2.5.6 acceptors, which
         * read six tokens and ignore the "v4=" one. */
        char transcript4[640];
        int tlen4 = -1;
        char *eph_b64 = peer->uuid[0] ? base64_encode(eph_pub, 32) : NULL;
        if (eph_b64) {
            tlen4 = usnprintf(transcript4, sizeof(transcript4),
                              "irchub-peer-auth-v4|%s|%s|%d|%s|%s|%s|%s",
                              state->hub_uuid, ts_str, state->port,
                              state->hub_friendly_name, state->bind_ip,
                              peer->uuid, eph_b64);
            free(eph_b64);
        }
        if (tlen < 0 || tlen >= (int)sizeof(transcript) ||
            (peer->uuid[0] && (tlen4 < 0 || tlen4 >= (int)sizeof(transcript4)))) {
            hub_log_error("[PEER] v3/v4 transcript too long (or eph encode failed)\n");
            secure_wipe(eph_priv, 32);
            hub_disconnect_client(state, c);
            return;
        }

        unsigned char sig[ED25519_SIG_LEN], sig4[ED25519_SIG_LEN];
        if (!hub_crypto_ed25519_sign(state->hub_ed25519_priv,
                                     (unsigned char *)transcript, (size_t)tlen,
                                     sig) ||
            (tlen4 > 0 && !hub_crypto_ed25519_sign(state->hub_ed25519_priv,
                                                   (unsigned char *)transcript4,
                                                   (size_t)tlen4, sig4))) {
            hub_log_error("[PEER] v3/v4 Ed25519 sign failed\n");
            secure_wipe(eph_priv, 32);
            hub_disconnect_client(state, c);
            return;
        }

        char *sig_b64 = base64_encode(sig, ED25519_SIG_LEN);
        char *sig4_b64 = tlen4 > 0 ? base64_encode(sig4, ED25519_SIG_LEN) : NULL;
        if (!sig_b64 || (tlen4 > 0 && !sig4_b64)) {
            hub_log_error("[PEER] v3/v4 signature base64 encode failed\n");
            free(sig_b64);
            free(sig4_b64);
            secure_wipe(eph_priv, 32);
            hub_disconnect_client(state, c);
            return;
        }

        /* A peer added without its uuid gets the v3 hello alone (no v4
         * recipient to bind); hub add asks for the uuid. */
        msg_len = usnprintf((char *)pack, sizeof(pack),
                           "HUBv3|%s|%d|%s|%s|%s|%s%s%s",
                           state->hub_uuid, state->port,
                           state->hub_friendly_name, state->bind_ip,
                           ts_str, sig_b64, sig4_b64 ? "|v4=" : "",
                           sig4_b64 ? sig4_b64 : "");
        secure_wipe(sig_b64, strlen(sig_b64));
        free(sig_b64);
        if (sig4_b64) {
            secure_wipe(sig4_b64, strlen(sig4_b64));
            free(sig4_b64);
        }

        if (msg_len < 0 || msg_len >= (int)sizeof(pack)) {
            hub_log_error("[PEER] v3 packet too long\n");
            secure_wipe(eph_priv, 32);
            hub_disconnect_client(state, c);
            return;
        }
    }

    /* enc[0..3] is the frame length: the frame goes out in one write */
    unsigned char enc[4 + MAX_BUFFER];
    static const unsigned char PEER_INFO[] = "irchub-peer-session-v1";
    const unsigned char *seal_target = peer->x25519_pub;
    int enc_len = hub_seal_send(seal_target, eph_priv, eph_pub,
                                pack, msg_len + 1,
                                PEER_INFO, sizeof(PEER_INFO) - 1,
                                enc + 4, sizeof(enc) - 4, c->session_key);
    secure_wipe(eph_priv, 32);
    secure_wipe(pack, sizeof(pack));

    if (enc_len <= 0) {
        hub_log_error("[PEER] Sealed-box encryption failed\n");
        hub_disconnect_client(state, c);
        return;
    }

    uint32_t net_len = htonl((uint32_t)enc_len);
    memcpy(enc, &net_len, 4);
    if (write(c->fd, enc, (size_t)(4 + enc_len)) != (ssize_t)(4 + enc_len)) {
        hub_log_warning("[PEER] Handshake write failed\n");
        hub_disconnect_client(state, c);
        return;
    }

    c->authenticated = true;
    /* D2/Change 5: grow buffers to the per-type bulk size now that the peer is
     * authenticated (c->type == CLIENT_HUB → MAX_SYNC_PAYLOAD) — the full sync
     * below rides these.  Runs before any bulk frame is queued. */
    if (!hub_client_promote_buffers(c)) {
        hub_log_error("[PEER] Buffer promotion OOM for %s — disconnecting\n", c->ip);
        hub_disconnect_client(state, c);
        return;
    }
    hub_log_info("[PEER] Handshake complete with %s\n", c->ip);
    hub_link_offer(state, c, peer->uuid);
    hub_netid_link_up(state, c); /* 2.5.5: our network id before any sync */
    /* hub_p2_link_up waits for the first frame back (peer_heard): a hub that
     * is frozen still accepts the TCP connect, and must not look linked. */
    /* If this process is the product of an upgrade a peer drove, close that
     * run out now that there is a peer to tell (no-op otherwise). */
    hub_upgrade_report_pending(state, c);
    hub_uhist_send_digest(state, c);
    /* Send a full config sync immediately via the BULK queue.  The queue
     * enforces a per-peer byte budget (BULK_SOFT_BUDGET_BPS = 32 KB/s) so
     * simultaneous startup of all 10 hubs no longer creates a cascade that
     * fills socket buffers.  Each hub's BULK drain is naturally staggered
     * by the select() cycle time.  This replaces the old approach of deferring
     * the first sync to anti-entropy (up to 90 s wait). */
    {
        /* Heap, sized to the sync ceiling like the accepting side: a 16 KB
         * stack buffer cut the dialing side's startup sync short. */
        char *full_sync = malloc(MAX_SYNC_PAYLOAD);
        if (!full_sync) {
            /* the first sync waits for anti-entropy; the bans still go (HM-8) */
            hub_log_error("[PEER] OOM building initial sync for %s\n", c->ip);
        } else {
            hub_generate_sync_packet(state, full_sync, MAX_SYNC_PAYLOAD);
            hub_peer_enqueue_sync(state, c, CMD_PEER_SYNC, LANE_BULK, full_sync,
                                  "handshake_sync", hub_next_lamport_seq(state));
            secure_wipe(full_sync, strlen(full_sync)); /* it carries join keys */
            free(full_sync);
        }
    }
    hub_activity_send_bans(state, c);
}

/* Queued like every frame after the handshake: a ping sent straight to the
 * socket landed inside a part-sent sync frame and broke the link. */
static bool send_ping(hub_state_t *state, hub_client_t *c) {
    char tp[128]; /* a bot's ping carries its tree and config hashes (hub_bot_ping_payload) */
    hub_bot_ping_payload(state, c, tp, sizeof(tp));
    return hub_client_send(state, c, CMD_PING, tp[0] ? tp : NULL);
}

/* Interval timers of the main loop.  The wall-clock fields in the state stay
 * (the stats view shows them, purge_last| persists one), but whether a timer is
 * due is decided on the monotonic clock: after the wall clock is set back,
 * `now - last` stays negative until real time catches up and a timer judged on
 * it stalls (no config write, no anti-entropy, no peer redial) for as long as
 * the correction was.  A slot starts from the age its wall field shows. */
enum { TM_GOSSIP, TM_ENTROPY, TM_CONFIG, TM_IPCLEAN, TM_SCAN, TM_PEERS, TM_N };
static long long g_tm_at[TM_N];
static bool g_tm_set[TM_N];

static bool timer_due(int slot, time_t wall_last, time_t now, long long secs) {
    long long m = hub_mono_ms();
    if (!g_tm_set[slot]) {
        long long age = now > wall_last ? (long long)(now - wall_last) : 0;
        g_tm_at[slot] = m - age * 1000;
        g_tm_set[slot] = true;
    }
    return m - g_tm_at[slot] >= secs * 1000;
}

static void timer_fire(int slot) {
    g_tm_at[slot] = hub_mono_ms();
    g_tm_set[slot] = true;
}

/* The wall clock was set (stepped) when it moved by something other than the
 * time the monotonic clock says passed.  The per-client stamps (last_seen,
 * connected_at, the write-stall and dial starts) and the timer stamps shown in
 * the stats are wall-clock values that other code sends or stores, so they stay
 * wall clock: on a step they are moved by the step, which keeps every age as it
 * was.  Without it a step back keeps dead clients (their age goes negative) and
 * a step forward drops healthy ones (their age jumps).  0 means "never" and is
 * left alone.  Steps under HUB_STEP_MIN_S are second-rounding, not steps. */
#define HUB_STEP_MIN_S 3
#define SHIFT_STAMP(t) do { if ((t) > 0) (t) += (time_t)d; } while (0)
static void hub_clock_rebase(hub_state_t *state, time_t now) {
    static bool seeded;
    static time_t prev_wall;
    static long long prev_mono;
    long long m = hub_mono_ms();
    long long d = 0;
    if (seeded) d = (long long)(now - prev_wall) - (m - prev_mono) / 1000;
    seeded = true;
    prev_wall = now;
    prev_mono = m;
    if (d > -HUB_STEP_MIN_S && d < HUB_STEP_MIN_S) return;
    for (int i = 0; i < state->client_count; i++) {
        hub_client_t *c = state->clients[i];
        SHIFT_STAMP(c->last_seen);
        SHIFT_STAMP(c->connected_at);
        SHIFT_STAMP(c->write_wait_since);
        SHIFT_STAMP(c->overflow_at);
        SHIFT_STAMP(c->dial_started);
    }
    SHIFT_STAMP(state->last_mesh_gossip);
    SHIFT_STAMP(state->last_anti_entropy);
    SHIFT_STAMP(state->last_client_scan);
    SHIFT_STAMP(state->last_ip_cleanup);
    SHIFT_STAMP(state->last_peer_check);
    SHIFT_STAMP(state->last_config_write);
    SHIFT_STAMP(state->last_purge);
    /* The rest: stamps that only live in memory and only mean "how long ago".
     * Not moved: stored, gossiped, shown or peer-compared ones (records' stamps,
     * hub_started, bot_started, peers' last_mesh_report / link_down_at /
     * resolved_at, public_ip_at, ban_expires, adrop ts, upgrade run and node
     * stamps that go to the history, upg_start_wait.asked / upgrade_cancel_issued
     * which meet a peer's stamp), and the bw / relay one-second windows (equality
     * only, a step just starts a new window). */
    for (int i = 0; i < state->client_count; i++) {
        hub_client_t *c = state->clients[i];
        SHIFT_STAMP(c->last_pong_sent);
        SHIFT_STAMP(c->drop_logged);
        SHIFT_STAMP(c->replace_window);
        SHIFT_STAMP(c->retire_sent);
        SHIFT_STAMP(c->chan_ev_window);
        SHIFT_STAMP(c->flood_ev_window);
        SHIFT_STAMP(c->uchan_req_window);
        SHIFT_STAMP(c->cfg_hold_at);
        SHIFT_STAMP(c->sd_warned);
        SHIFT_STAMP(c->tree_pull_at);
        SHIFT_STAMP(c->auth_at); /* is compared with recent_purges received_at: both move */
    }
    for (int i = 0; i < state->ip_limits_count; i++) {
        ip_rate_limit_t *e = &state->ip_limits[i];
        SHIFT_STAMP(e->first_seen);
        SHIFT_STAMP(e->last_failed_auth);
        SHIFT_STAMP(e->churn_window_start);
        SHIFT_STAMP(e->blocked_until);
        SHIFT_STAMP(e->block_start);
        SHIFT_STAMP(e->last_block);
    }
    for (int i = 0; i < state->ssh_ip_count; i++) {
        ssh_ip_t *e = &state->ssh_ips[i];
        SHIFT_STAMP(e->win_start);
        SHIFT_STAMP(e->fail_last);
        SHIFT_STAMP(e->blocked_until);
        SHIFT_STAMP(e->last_block);
        SHIFT_STAMP(e->last_seen);
        SHIFT_STAMP(e->last_success);
    }
    for (int i = 0; i < state->known_ip_count; i++) SHIFT_STAMP(state->known_ips[i].last_ok);
    for (int i = 0; i < state->recent_purge_count; i++)
        SHIFT_STAMP(state->recent_purges[i].received_at);
    for (int i = 0; i < MAX_SEEN_FORWARD_IDS; i++) SHIFT_STAMP(state->seen_forwards[i].seen_at);
    for (int i = 0; i < HELLO_SEEN_MAX; i++) SHIFT_STAMP(state->hello_seen_at[i]);
    for (int i = 0; i < state->roster_count; i++) SHIFT_STAMP(state->roster[i].reported_at);
    for (int i = 0; i < state->mesh_hub_count; i++) {
        SHIFT_STAMP(state->mesh_hubs[i].reported_at);
        SHIFT_STAMP(state->mesh_hubs[i].links_at); /* is compared with connected_at: both move */
    }
    for (int i = 0; i < MAX_PENDING_CHAN_REQUESTS; i++)
        SHIFT_STAMP(state->pending_chan_requests[i].timestamp);
    for (int i = 0; i < MAX_CHAN_ELECTIONS; i++) {
        SHIFT_STAMP(state->chan_elections[i].phase_at);
        SHIFT_STAMP(state->chan_elections[i].created);
    }
    for (int i = 0; i < MAX_ROLLCALLS; i++) SHIFT_STAMP(state->rollcalls[i].started);
    for (int i = 0; i < BOT_MOVE_SLOTS; i++) SHIFT_STAMP(state->bot_move_wait[i].deadline);
    for (int i = 0; i < ADDR_WAIT_SLOTS; i++) SHIFT_STAMP(state->addr_wait[i].deadline);
    for (int i = 0; i < state->peer_count; i++) SHIFT_STAMP(state->peers[i].resolve_started);
    SHIFT_STAMP(state->last_bot_config_push);
    SHIFT_STAMP(state->last_tree_change_push);
    SHIFT_STAMP(state->resync_due_at);
    SHIFT_STAMP(state->startup_logged);
    SHIFT_STAMP(state->known_restamp_at);
    SHIFT_STAMP(state->net_changed_at);
    SHIFT_STAMP(state->step_rollcall.at);
    /* upgrade: only what stays in memory and meets no peer's stamp */
    SHIFT_STAMP(state->follow_prepared);
    SHIFT_STAMP(state->upgrade_report_until);
    SHIFT_STAMP(state->upgrade_cancel_seen);
    SHIFT_STAMP(state->splan_seen);
    SHIFT_STAMP(state->plan_beat);
    SHIFT_STAMP(state->splan.next_at);
    SHIFT_STAMP(state->splan.mesh_until);
    SHIFT_STAMP(state->plan.next_at);
    SHIFT_STAMP(state->plan.mesh_until);
    SHIFT_STAMP(state->upgrade.phase_started);
    SHIFT_STAMP(state->upgrade.last_added);
    SHIFT_STAMP(state->rollup.owed_at);
    SHIFT_STAMP(state->rollup.started);
    SHIFT_STAMP(state->rollup.ready_at);
    SHIFT_STAMP(state->rollup.stage_last);
    for (int i = 0; i < state->rollup_try_count; i++) SHIFT_STAMP(state->rollup_tries[i].last_try);
    hub_log_info("[CLOCK] The system clock was set %s by %lld s; timers and ages are kept\n",
                 d < 0 ? "back" : "forward", d < 0 ? -d : d);
}

/* CL-01: when the last client scan ran (monotonic ms); a scan far later than its
 * 5 s means this loop stalled, and then the peers' frames still wait in the socket
 * buffers: last_seen is old although the links are healthy. */
static long long g_scan_prev_ms;
#define SCAN_STALL_MS 30000LL

static void hub_maintenance(hub_state_t *state) {
    time_t now = time(NULL);
    hub_clock_rebase(state, now);

    if (state->last_mesh_gossip == 0) state->last_mesh_gossip = now;
    if (state->last_client_scan == 0) state->last_client_scan = now;
    if (state->last_ip_cleanup  == 0) state->last_ip_cleanup  = now;

    /* Bot presence: gossip our own bots to the peers, expire entries nobody
     * refreshed, and push the tree to bots when it changed.  All volatile —
     * see the CMD_BOT_PRESENCE block in hub.h. */
    hub_presence_tick(state, now);
    hub_clock_tick(state);         /* peers' clocks: queries, warning, guard */
    hub_pool_order_tick(state, now); /* the bots' server orders */
    hub_rebalance_tick(state, now);  /* server rebalance force waves */

    /* Rolling network upgrade: one step per tick (no-op unless running). */
    hub_upgrade_tick(state, now);

    /* Channel-request elections: probe windows and hand-off timeouts. */
    hub_chan_elect_tick(state, now);
    hub_bot_move_tick(state, now);

    /* Hub roll calls (the upgrade gates): end the ones whose wait ran out. */
    hub_rollcall_tick(state, now);

    /* This hub's public address: at start, then daily (never blocks). */
    hub_pubip_tick(state, now);

    /* 2.5.5 network id: seal, announce, known-hub set upkeep. */
    hub_netid_tick(state, now);

    /* Expired bans: one `del` per ban, self-throttled to BAN_SWEEP_INTERVAL. */
    hub_bans_sweep(state, now);

    /* The full config push owed to the bots, coalesced across a burst. */
    hub_flush_bot_config(state, now);

    /* Mesh state gossip: every 5 min as heartbeat, or immediately when peer
     * topology changes (connect/disconnect sets mesh_state_dirty). */
    if (state->mesh_state_dirty || timer_due(TM_GOSSIP, state->last_mesh_gossip, now, 301)) {
        state->last_mesh_gossip = now;
        timer_fire(TM_GOSSIP);
        state->mesh_state_dirty = false;
        if (state->peer_count > 0)
            hub_broadcast_mesh_state(state);
    }

    /* Anti-entropy: stagger first fire 30–90 s, then every MESH_ANTI_ENTROPY_INTERVAL */
    if (state->last_anti_entropy == 0) {
        unsigned int jitter = 30 + (unsigned int)(rand() % 61);
        state->last_anti_entropy = now - (time_t)(MESH_ANTI_ENTROPY_INTERVAL - jitter);
    }
    if (timer_due(TM_ENTROPY, state->last_anti_entropy, now, MESH_ANTI_ENTROPY_INTERVAL + 1)) {
        state->last_anti_entropy = now;
        timer_fire(TM_ENTROPY);
        if (state->peer_count > 0) {
            /* Heap, sized to the sync ceiling: a 16 KB buffer truncated
             * anti-entropy the same way it truncated the startup sync. */
            char *full_sync = malloc(MAX_SYNC_PAYLOAD);
            if (full_sync) {
                hub_generate_sync_packet(state, full_sync, MAX_SYNC_PAYLOAD);
                hub_anti_entropy_round(state, full_sync);
                secure_wipe(full_sync, strlen(full_sync)); /* it carries join keys */
                free(full_sync);
            } else {
                hub_log_error("[MESH] OOM building anti-entropy sync\n");
            }
            for (int i = 0; i < state->client_count; i++) {
                hub_client_t *pc = state->clients[i];
                if (pc->type == CLIENT_HUB && pc->authenticated)
                    hub_uhist_send_digest(state, pc);
            }
        }
    }

    /* Config write debounce */
    if (state->config_dirty &&
        timer_due(TM_CONFIG, state->last_config_write, now, CONFIG_WRITE_DEBOUNCE_S)) {
        /* HM-3: a failed write keeps the dirty flag and retries after the
         * debounce interval (the failure is logged by hub_config_write). */
        if (hub_config_write(state)) {
          state->config_dirty = false;
          state->config_writes++;
        }
        state->last_config_write = now;
        timer_fire(TM_CONFIG);
    }

    /* IP allow/deny lists changed: the accept-time check only sees new
     * connections, so close the inbound ones the lists no longer permit.
     * (The admin who made the change is permitted: the change is refused
     * otherwise.)  Outbound peer links are operator-configured, not listed. */
    if (state->ip_acl_changed) {
        state->ip_acl_changed = false;
        for (int i = 0; i < state->client_count; i++) {
            hub_client_t *c = state->clients[i];
            if (c->inbound && !hub_ip_acl_permits(state, c->ip)) {
                hub_log_warning("[ACCESS_CONTROL] Closing %s: no longer permitted by "
                        "the allow/deny lists\n", c->ip);
                hub_disconnect_client(state, c);
                i--;
            }
        }
    }

    hub_ip_blocks_tick(state, now);   /* 2.5.5: end expired blocks (logged) */

    /* IP rate-limit cleanup: every 5 minutes */
    if (timer_due(TM_IPCLEAN, state->last_ip_cleanup, now, 301)) {
        cleanup_old_ip_limits(state);
        state->last_ip_cleanup = now;
        timer_fire(TM_IPCLEAN);
    }

    /* Scheduled tombstone purge: daily, leader only */
    if (state->purge_days_setting > 0) {
        /* never later than now: a host that starts with a 1970 clock and is set
         * right would carry it decades ahead and not purge again */
        if (state->last_purge == 0 || state->last_purge > now) state->last_purge = now;
        if (now - state->last_purge > 86400) {
            state->last_purge = now;
            state->config_dirty = true;   /* purge_last|: a restart keeps the day */
            long long clk_mid = 0;
            if (hub_clock_refused(state, &clk_mid, NULL, NULL)) {
                /* the manual `hub purge` obeys the clock check; its cutoff would
                 * be wrong on every hub it reaches (a clock ahead removes deletion
                 * marks early).  Tried again at the next daily round. */
                hub_log_warning("[CLOCK] Scheduled purge skipped: this hub's clock is off from "
                                "the hubs it is linked to\n");
            } else if (hub_should_initiate_scheduled_purge(state)) {
                hub_log_info("[HUB] Running scheduled purge (older than %d days)\n",
                        state->purge_days_setting);
                time_t cutoff = now - ((time_t)state->purge_days_setting * 86400);
                int purged = hub_execute_purge(state, cutoff, NULL);
                if (purged > 0)
                    hub_log_info("[HUB] Scheduled purge removed %d tombstones\n", purged);
                int linked = 0, held = 0;
                int queued = hub_broadcast_purge(state, cutoff, &linked, &held);
                if (queued < 0)
                    hub_log_error("[HUB] Scheduled purge could not be sent to the other hubs\n");
                else if (queued + held < linked)
                    hub_log_warning("[HUB] Scheduled purge reached %d of %d linked hub(s); %d wait "
                                    "for their version, %d could not be queued\n", queued, linked,
                                    held, linked - queued - held);
                else if (linked > 0)
                    hub_log_info("[HUB] Scheduled purge sent to %d linked hub(s)%s\n", queued,
                                 held ? " (the rest follows when their version is known)" : "");
            } else {
                hub_log_info("[HUB] Scheduled purge skipped (not elected leader in mesh)\n");
            }
        }
    }

    /* Client timeout/ping scan: every 5 s (was every 250 ms — no need to scan
     * 50+ clients 4x/sec when the ping window is 60 s and timeout is 180 s). */
    if (timer_due(TM_SCAN, state->last_client_scan, now, 5)) {
        state->last_client_scan = now;
        timer_fire(TM_SCAN);
        long long scan_ms = hub_mono_ms();
        bool stalled = g_scan_prev_ms && scan_ms - g_scan_prev_ms > SCAN_STALL_MS;
        g_scan_prev_ms = scan_ms;
        if (state->floor_retry) {
            int restored;
            char *floor = hub_admin_floor_restore(state, "deferred recovery", &restored);
            if (floor) {
                hub_broadcast_sync_to_peers(state, floor, -1);
                free(floor);
            }
        }
        for (int i = 0; i < state->client_count; i++) {
            hub_client_t *c = state->clients[i];
            /* An SSH console has no pings: the console thread owns its idle
             * timeout, and the socketpair closes when the session does. */
            if (c->internal) continue;
            /* Phase 3: a v2 peer link lives on the 15 s digest, so it is dropped
             * after P2_LINK_TIMEOUT (3 missed digests) rather than CLIENT_TIMEOUT. */
            bool p2_keepalive = hub_p2_digest_keepalive(state, c);
            /* A dialled peer link that has not answered gets no longer either. */
            bool unheard = c->type == CLIENT_HUB && c->authenticated && !c->peer_heard;
            /* after a stall of this loop every link gets a fresh interval */
            if (stalled && c->last_seen < now) c->last_seen = now;
            time_t idle_limit = (p2_keepalive || unheard) ? P2_LINK_TIMEOUT : CLIENT_TIMEOUT;
            if ((now - c->last_seen) > idle_limit) {
                hub_log_warning("[HUB] Client %s timed out.\n", c->ip);
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* 2.5.7 (HC-5): sequenced both ways by LINK_SEQ_DEADLINE */
            if (hub_link_seq_overdue(state, c, now)) {
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            if (c->send_dead) {
                hub_log_warning("[HUB] %s: send failed — dropping\n", hub_who_client(state, c));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* 2.5.7: a bot that overflowed its own queue during this stall
             * and took nothing for OVERFLOW_STALL_TIMEOUT floods replies it
             * does not read: dropped well before WRITE_STALL_TIMEOUT. */
            if (c->type == CLIENT_BOT && peer_has_pending_writes(c) &&
                c->write_wait_since > 0 && c->overflow_at >= c->write_wait_since &&
                (now - c->write_wait_since) > OVERFLOW_STALL_TIMEOUT) {
                hub_log_warning("[HUB] %s overflowed its queue and took no output for %lds — "
                                "dropping\n", hub_who_client(state, c),
                                (long)(now - c->write_wait_since));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* Output queued and none of it taken for WRITE_STALL_TIMEOUT: the
             * other end stopped reading (14b).  It reconnects once healthy. */
            if (peer_has_pending_writes(c) && c->write_wait_since > 0 &&
                (now - c->write_wait_since) > WRITE_STALL_TIMEOUT) {
                hub_log_warning("[HUB] %s took no output for %lds — dropping\n",
                                hub_who_client(state, c), (long)(now - c->write_wait_since));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* D4: reap connections that never authenticated within the pre-auth
             * window. Uses connected_at (not last_seen) so a slowloris that
             * dribbles bytes to keep last_seen fresh is still dropped. Outbound
             * CLIENT_HUB peers are trusted, operator-configured endpoints and
             * are exempt. */
            if (!c->authenticated && c->type != CLIENT_HUB &&
                (now - c->connected_at) > PREAUTH_TIMEOUT_SEC) {
                if (c->bot_auth_state == BOT_AUTH_QUARANTINE)
                    hub_log_info("[REVOKE] Revoked %s did not answer the wipe (an "
                                 "older build?); closed\n", hub_who_client(state, c));
                else
                    hub_log_warning("[HUB] Pre-auth timeout for %s (%lds, no handshake) — "
                            "dropping\n", c->ip, (long)(now - c->connected_at));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* A deleted bot that could not be told CMD_BOT_RETIRE. */
            if (c->retiring && c->retire_unsent) {
                hub_log_info("[REVOKE] Deleted %s could not be told to wipe; closed\n",
                             hub_who_client(state, c));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* A deleted bot told CMD_BOT_RETIRE that never answered. */
            if (c->retiring && (now - c->retire_sent) > RETIRE_GRACE_SEC) {
                hub_log_info("[REVOKE] Deleted %s did not answer the wipe; closed\n",
                             hub_who_client(state, c));
                hub_disconnect_client(state, c);
                i--;
                continue;
            }
            /* Phase 3: no ping on a v2 peer link — its 15 s digest is the
             * keepalive; other clients keep the 60 s ping. */
            if (c->authenticated && !p2_keepalive && (now - c->last_seen) > PING_INTERVAL) {
                if (!send_ping(state, c)) {
                    hub_log_warning("[HUB] Ping failed to %s. Disconnecting.\n", c->ip);
                    hub_disconnect_client(state, c);
                    i--;
                    continue;
                }
            }
        }
    }
}

static bool peer_dialing(const hub_state_t *state, const hub_peer_config_t *pc);

/* Start a non-blocking dial of peer i at ip (an IP literal: the address
 * itself, or one its host name resolved to).  false = it could not start. */
static bool peer_dial(hub_state_t *state, int i, const char *ip, time_t now) {
    hub_peer_config_t *pc = &state->peers[i];
    char hp[HUB_HOSTPORT_MAX];
    hub_hostport_format(hp, sizeof(hp), pc->ip, pc->port);
    struct sockaddr_storage peer_addr;
    socklen_t peer_len = 0;
    int fam = hub_sockaddr_from_ip(ip, pc->port, &peer_addr, &peer_len);
    if (!fam) return false;

    /* Review 16: non-blocking, finished by hub_finish_dials from the
     * main loop; a blocking connect() froze the hub for up to
     * CONNECT_TIMEOUT per unreachable peer. */
    int sockfd = socket(fam, SOCK_STREAM, 0);
    if (sockfd < 0) return false;
    int fl = fcntl(sockfd, F_GETFL, 0);
    if (fl < 0 || fcntl(sockfd, F_SETFL, fl | O_NONBLOCK) < 0) {
        close(sockfd);
        return false;
    }
    if (connect(sockfd, (struct sockaddr *)&peer_addr, peer_len) != 0 &&
        errno != EINPROGRESS) {
        if (strcmp(ip, pc->ip) != 0)
            hub_log_warning("[PEER] Failed to connect to %s (%s): %s\n", hp, ip, strerror(errno));
        else
            hub_log_warning("[PEER] Failed to connect to %s\n", hp);
        close(sockfd);
        return false;
    }
    if (state->client_count >= MAX_CLIENTS) {
        close(sockfd);
        hub_log_warning("[PEER] Client limit reached.\n");
        return false;
    }
    hub_client_t *c = calloc(1, sizeof(hub_client_t));
    /* D2: outbound peers immediately exchange bulk anti-entropy sync, so
     * allocate full-size buffers up front. */
    if (!c || !hub_client_alloc_buffers(c, MAX_BUFFER)) {
        free(c);
        close(sockfd);
        return false;
    }
    c->fd = sockfd;
    c->conn_serial = hub_next_conn_serial();
    /* the address dialed: rate limits, logs and ACLs see the IP */
    usnprintf(c->ip, sizeof(c->ip), "%s", ip);
    c->type = CLIENT_HUB;
    /* Named as an inbound peer is once it authenticates, so what logs a
     * link's id names this one too. */
    usnprintf(c->id, sizeof(c->id), "%s",
             pc->friendly_name[0] ? pc->friendly_name : "HUB-PEER");
    c->last_seen = now;
    c->connected_at = now;  /* D4 (exempt: CLIENT_HUB) */
    c->dialing = true;
    c->dial_started = now;
    usnprintf(c->dial_uuid, sizeof(c->dial_uuid), "%s", pc->uuid);
    usnprintf(c->dial_hp, sizeof(c->dial_hp), "%s", hp);
    state->clients[state->client_count++] = c;
    return true;
}

/* Dial peer i at the addresses its host name resolved to: the next one in
 * turn (dial_next), then the rest of the answer while a connect() fails at
 * once (no route for that family). */
static void peer_dial_resolved(hub_state_t *state, int i, time_t now) {
    hub_peer_config_t *pc = &state->peers[i];
    for (int k = 0; k < pc->resolved_n; k++) {
        unsigned idx = pc->dial_next++ % (unsigned)pc->resolved_n;
        char hp[HUB_HOSTPORT_MAX];
        hub_hostport_format(hp, sizeof(hp), pc->ip, pc->port);
        hub_log_debug("[PEER] Attempting to connect to %s (%s)...\n", hp, pc->resolved[idx]);
        if (peer_dial(state, i, pc->resolved[idx], now)) return;
    }
}

/* 2.5.6: answers of the resolver thread.  A dial lookup feeds its peer (the
 * dial goes out at once); a console hub add's is hub_logic's. */
static void hub_resolve_poll(hub_state_t *state) {
    hub_resolve_result_t res;
    time_t now = time(NULL);
    while (hub_resolve_take(&res)) {
        if (hub_addr_wait_answer(state, &res)) continue;
        int i = -1;
        for (int k = 0; k < state->peer_count && i < 0; k++)
            if (state->peers[k].resolve_job == res.id) i = k;
        if (i < 0) continue;              /* the peer was deleted meanwhile */
        hub_peer_config_t *pc = &state->peers[i];
        pc->resolve_job = 0;
        if (strcmp(pc->ip, res.name) != 0) continue;   /* its address changed */
        char hp[HUB_HOSTPORT_MAX];
        hub_hostport_format(hp, sizeof(hp), pc->ip, pc->port);
        if (res.err != HUB_RESOLVE_OK) {
            pc->resolve_err = res.err;
            pc->resolve_err_at = now;
            hub_log_warning("[PEER] Cannot dial %s for %s: %s\n", hp,
                            hub_who(state, 'h', pc->uuid), hub_resolve_err_text(res.err));
            continue;
        }
        bool same = res.n == pc->resolved_n;
        for (int k = 0; same && k < res.n; k++)
            same = strcmp(res.addr[k], pc->resolved[k]) == 0;
        if (!same) {
            if (pc->resolved_n > 0)
                hub_log_info("[PEER] %s now resolves to %s%s\n", pc->ip, res.addr[0],
                             res.n > 1 ? " (and more)" : "");
            memcpy(pc->resolved, res.addr, sizeof(pc->resolved));
            pc->resolved_n = res.n;
            pc->dial_next = 0;
        }
        pc->resolved_at = now;
        pc->resolve_err = HUB_RESOLVE_OK;
        if (pc->connected || peer_dialing(state, pc)) continue;
        peer_dial_resolved(state, i, now);
    }
    hub_addr_wait_tick(state, now);
    /* 2.5.7 PL-2: an FCrDNS answer changed: the local bots at that address
     * (link, IRC source, or our public ip for a private link) owe an I| push
     * (hash-checked, coalesced). */
    char fip[HUB_IP_TEXT_MAX];
    while (hub_fcrdns_take_changed(fip, sizeof(fip))) {
        for (int k = 0; k < state->client_count; k++) {
            hub_client_t *c = state->clients[k];
            if (c->type != CLIENT_BOT || !c->authenticated) continue;
            char at[HUB_IP_TEXT_MAX] = "";
            if ((hub_ip_canon(hub_bot_addr(state, c), at, sizeof(at)) && strcmp(at, fip) == 0) ||
                strcmp(c->bot_irc_src, fip) == 0 ||
                (pool_ip_private(c->ip) && state->public_ip[0] &&
                 hub_ip_canon(state->public_ip, at, sizeof(at)) && strcmp(at, fip) == 0))
                hub_bot_config_owe(c);
        }
    }
}

static void hub_check_peers(hub_state_t *state) {
    time_t now = time(NULL);

    hub_resolve_poll(state);
    /* hub set <hub> address marks its peer dial_now: that one goes out at
     * once; the round over every peer keeps its interval. */
    bool round = timer_due(TM_PEERS, state->last_peer_check, now, PEER_RECONNECT_INTERVAL);
    bool any_now = false;
    for (int i = 0; i < state->peer_count && !any_now; i++) any_now = state->peers[i].dial_now;
    if (!round && !any_now) return;
    if (round) {
        state->last_peer_check = now;
        timer_fire(TM_PEERS);
    }

    for (int i = 0; i < state->peer_count; i++) {
        hub_peer_config_t *pc = &state->peers[i];
        if (!round && !pc->dial_now) continue;
        pc->dial_now = false;
        if (pc->connected || peer_dialing(state, pc)) continue;
        char hp[HUB_HOSTPORT_MAX];
        hub_hostport_format(hp, sizeof(hp), pc->ip, pc->port);

        /* 2.5.6: a host name is looked up again for every attempt, on the
         * resolver thread (getaddrinfo blocks; this is the event loop); the
         * dial goes out from hub_resolve_poll when the answer lands. */
        if (hub_addr_is_name(pc->ip)) {
            if (pc->resolve_job) {
                /* RS-1: a lookup that outlives its deadline is given up on (its late
                 * answer matches no job and is dropped); the next round asks again. */
                if (now - pc->resolve_started > HUB_DIAL_RESOLVE_SECS) {
                    pc->resolve_job = 0;
                    pc->resolve_err = HUB_RESOLVE_TIMEOUT;
                    pc->resolve_err_at = now;
                    hub_log_warning("[PEER] Cannot dial %s for %s: %s\n", hp,
                                    hub_who(state, 'h', pc->uuid),
                                    hub_resolve_err_text(HUB_RESOLVE_TIMEOUT));
                }
                continue;                           /* still being looked up */
            }
            pc->resolve_started = now;
            pc->resolve_job = hub_resolve_start(pc->ip);
            if (!pc->resolve_job)
                hub_log_warning("[PEER] Cannot look up %s for %s: resolver busy\n", hp,
                                hub_who(state, 'h', pc->uuid));
            continue;
        }
        hub_log_debug("[PEER] Attempting to connect to %s...\n", hp);
        if (!hub_ip_parse(pc->ip, (uint8_t[16]){0})) {
            hub_log_warning("[PEER] Bad address %s for peer %s: not an IPv4 or IPv6 "
                            "address or a host name\n", pc->ip,
                            hub_who(state, 'h', pc->uuid));
            continue;
        }
        peer_dial(state, i, pc->ip, now);
    }
}

/* Whether the dial c is to peer pc: by uuid, and for a peer with no uuid yet
 * (CL-02: "" would match every such dial) by its address and port too. */
static bool dial_is_for(const hub_client_t *c, const hub_peer_config_t *pc) {
    if (strcmp(c->dial_uuid, pc->uuid) != 0) return false;
    if (pc->uuid[0]) return true;
    char hp[HUB_HOSTPORT_MAX];
    hub_hostport_format(hp, sizeof(hp), pc->ip, pc->port);
    return strcmp(c->dial_hp, hp) == 0;
}

/* A dial to this peer is in flight. */
static bool peer_dialing(const hub_state_t *state, const hub_peer_config_t *pc) {
    for (int i = 0; i < state->client_count; i++)
        if (state->clients[i]->dialing && dial_is_for(state->clients[i], pc))
            return true;
    return false;
}

/* Review 16: finish the dials hub_check_peers started.  Writable means the
 * connect() is done: SO_ERROR says how.  Up, the socket goes back to
 * blocking with the SO_SNDTIMEO the old blocking dial had (everything after
 * the connect is as before) and the HUBv3 handshake runs, unless the peer
 * linked to us meanwhile (then this dial is not needed).  Past
 * CONNECT_TIMEOUT it is given up, as the blocking connect gave up. */
static void hub_finish_dials(hub_state_t *state, fd_set *write_fds) {
    time_t now = time(NULL);
    for (int i = 0; i < state->client_count; i++) {
        hub_client_t *c = state->clients[i];
        if (!c->dialing) continue;
        int p = -1;
        for (int k = 0; k < state->peer_count && p < 0; k++)
            if (dial_is_for(c, &state->peers[k])) p = k;
        bool ready = fd_isset(c->fd, write_fds);
        if (!ready && now - c->dial_started <= CONNECT_TIMEOUT && p >= 0) continue;
        int err = 0;
        socklen_t el = sizeof(err);
        if (ready && getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0) err = errno;
        c->dialing = false;
        if (p < 0 || state->peers[p].connected) {
            /* the peer was deleted, or it linked to us first */
            hub_disconnect_client(state, c);
            i--;
            continue;
        }
        if (!ready || err != 0) {
            char hp[HUB_HOSTPORT_MAX];
            hub_hostport_format(hp, sizeof(hp), state->peers[p].ip, state->peers[p].port);
            if (strcmp(c->ip, state->peers[p].ip) != 0)
                hub_log_warning("[PEER] Failed to connect to %s (%s)%s%s\n", hp, c->ip,
                                ready ? ": " : " (timed out)", ready ? strerror(err) : "");
            else
                hub_log_warning("[PEER] Failed to connect to %s%s%s\n", hp,
                                ready ? ": " : " (timed out)", ready ? strerror(err) : "");
            hub_disconnect_client(state, c);
            i--;
            continue;
        }
        int fl = fcntl(c->fd, F_GETFL, 0);
        struct timeval timeout = {CONNECT_TIMEOUT, 0};
        if (fl < 0 || fcntl(c->fd, F_SETFL, fl & ~O_NONBLOCK) < 0 ||
            setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0)
            hub_log_error("[HUB] socket options failed for %s\n", c->ip);
        c->last_seen = now;
        state->peers[p].connected = true;
        state->peers[p].fd = c->fd;
        state->mesh_state_dirty = true;
        int before = state->client_count;
        hub_peer_handshake(state, c, &state->peers[p]);
        if (state->client_count < before) i--;  /* the handshake dropped it */
    }
}


static cli_input_t read_pass_hidden(const char *prompt, char *buf, size_t len) {
    printf("%s", prompt);
    fflush(stdout);
    cli_input_t status = cli_read_hidden(buf, len, true);
    if (status != CLI_INPUT_ERROR && status != CLI_INPUT_INVALID) printf("\n");
    return status;
}

/* cli_ask_secret for a password that already exists in a config: any bytes, as the
 * start prompt takes them (2.5.6 -setup accepted non-ASCII; DL-21). */
static cli_input_t ask_secret_legacy(const char *label, char *buf, size_t len) {
    printf("    %-*s ", CLI_LABEL_W, label);
    fflush(stdout);
    cli_input_t status = cli_read_hidden(buf, len, true);
    if (status == CLI_INPUT_ERROR || status == CLI_INPUT_INVALID) return status;
    for (int i = 0; i < 8; i++) fputs(cli_g(CLI_G_SECRET), stdout);
    fputs("\n", stdout);
    return status;
}

static void passfile_build_context(char *buf, size_t len) {
    struct stat home_st;
    struct utsname uts;
    struct passwd *pw = getpwuid(getuid());
    memset(&home_st, 0, sizeof(home_st));
    memset(&uts, 0, sizeof(uts));
    if (pw && pw->pw_dir) stat(pw->pw_dir, &home_st);
    uname(&uts);
    usnprintf(buf, len, "%ju:%ju:%u:%u:%.*s",
             (uintmax_t)home_st.st_ino, (uintmax_t)home_st.st_dev,
             (unsigned int)getuid(), (unsigned int)getgid(), uprec(uts.machine, 64), uts.machine);
}

static bool passfile_derive_key(const char *ctx, const unsigned char *salt,
                                int iterations, unsigned char *key) {
    return PKCS5_PBKDF2_HMAC(ctx, (int)strlen(ctx), salt, SALT_SIZE,
                             iterations, EVP_sha256(), 32, key) == 1;
}

/* Wipe a local copy of the config password and unlock it; returns rc so
 * an exit path reads `return pass_exit(pw, 1);`. */
static int pass_exit(char pw[MAX_PASS], int rc) {
    secure_wipe(pw, MAX_PASS);
    munlock(pw, MAX_PASS);
    return rc;
}

/* HM-9: the one cleanup for an early exit after the config password or the
 * hub keys exist in `state`: wipe both, forget the derived config key, and
 * (run path, pid file held) remove the pid file before the lock goes.
 * Returns rc so an exit path reads `return state_exit(&state, 1, false);`. */
static int state_exit(hub_state_t *st, int rc, bool pid_held) {
    secure_wipe(st->hub_ed25519_priv, sizeof(st->hub_ed25519_priv));
    secure_wipe(st->hub_x25519_priv, sizeof(st->hub_x25519_priv));
    OPENSSL_cleanse(st->config_pass, sizeof(st->config_pass));
    hub_config_key_forget(st);
    munlock(st->config_pass, sizeof(st->config_pass));
    if (pid_held) {
        unlink(HUB_PID_FILE);
        if (st->pid_fd >= 0) {
            close(st->pid_fd);
            st->pid_fd = -1;
        }
    }
    return rc;
}

/* out_pass: the caller locks it (mlock) and wipes it (pass_exit). */
static bool passfile_load(const char *path, char *out_pass, size_t out_len) {
    struct stat st;
    bool ok = false;
    /* HM-7: one open (no symlink), then the owner and mode of that very file */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    if (st.st_uid != getuid()) {
        fprintf(stderr, "[WARN] .irchub.pass: wrong owner, ignoring.\n");
        close(fd);
        return false;
    }
    if ((st.st_mode & 0777) != 0600) {
        fprintf(stderr, "[WARN] .irchub.pass: must be 0600, ignoring.\n");
        close(fd);
        return false;
    }
    size_t overhead = SALT_SIZE + GCM_IV_LEN + GCM_TAG_LEN;
    unsigned char buf[SALT_SIZE + GCM_IV_LEN + MAX_PASS - 1 + GCM_TAG_LEN];
    if (st.st_size <= (off_t)overhead || st.st_size > (off_t)sizeof(buf) ||
        (size_t)st.st_size - overhead >= out_len) {
        close(fd);
        return false;
    }
    size_t total = (size_t)st.st_size;
    unsigned char extra;
    if (read(fd, buf, total) != (ssize_t)total || read(fd, &extra, 1) != 0) {
        close(fd);
        return false;
    }
    close(fd);
    unsigned char *enc_blk = buf + SALT_SIZE;
    int enc_len = (int)(total - SALT_SIZE - GCM_TAG_LEN);
    unsigned char *tag = enc_blk + enc_len;
    unsigned char key[32];
    char ctx[256];
    passfile_build_context(ctx, sizeof(ctx));
    int dec_len = -1;
    if (passfile_derive_key(ctx, buf, PBKDF2_ITERATIONS, key))
        dec_len = aes_gcm_decrypt(enc_blk, enc_len, key, (unsigned char *)out_pass, tag);
    if (dec_len > 0 && (size_t)dec_len < out_len &&
        cli_valid_input(out_pass, (size_t)dec_len, true)) {
        out_pass[dec_len] = 0;
        ok = true;
    } else {
        secure_wipe(out_pass, out_len);
        fprintf(stderr, "[WARN] .irchub.pass: decryption failed "
                        "(wrong machine, tampered, or written before 2.5.0), "
                        "falling through.\n");
    }
    secure_wipe(key, sizeof(key));
    secure_wipe(ctx, sizeof(ctx));
    return ok;
}

/* File layout: [SALT_SIZE][IV+ciphertext from aes_gcm_encrypt][GCM_TAG_LEN]
 * aes_gcm_encrypt prepends the random IV to its output automatically.
 * aes_gcm_decrypt expects that same IV+ciphertext block as input.        */
static bool passfile_create(const char *path, const char *password) {
    unsigned char salt[SALT_SIZE];
    unsigned char key[32];
    unsigned char tag[GCM_TAG_LEN];
    char ctx[256];
    bool ok = false;

    if (RAND_bytes(salt, sizeof(salt)) != 1) {
        fprintf(stderr, "RNG failure.\n");
        goto done;
    }

    passfile_build_context(ctx, sizeof(ctx));
    if (!passfile_derive_key(ctx, salt, PBKDF2_ITERATIONS, key)) {
        fprintf(stderr, "Key derivation failed.\n");
        goto done;
    }

    int pass_len = (int)strlen(password);
    /* aes_gcm_encrypt output = GCM_IV_LEN (prepended) + ciphertext */
    unsigned char *enc_buf = malloc((size_t)(GCM_IV_LEN + pass_len));
    if (!enc_buf) goto done;

    int enc_len = aes_gcm_encrypt((const unsigned char *)password, pass_len,
                                  key, enc_buf, tag);
    if (enc_len <= 0) {
        fprintf(stderr, "Encryption failed.\n");
        free(enc_buf);
        goto done;
    }

    /* Written beside it and renamed over it, so a rewrite (-p) never leaves
     * a half-written pass file. */
    char tmp[PATH_MAX];
    if (usnprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) {
        free(enc_buf); goto done;
    }
    unlink(tmp);   /* HM-7: a stale or planted .tmp is replaced, never followed */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { perror("open"); free(enc_buf); goto done; }

    if (fchmod(fd, 0600) != 0) {
        perror("fchmod"); close(fd); remove(tmp); free(enc_buf); goto done;
    }

    ok = (write(fd, salt,    SALT_SIZE)   == SALT_SIZE &&
          write(fd, enc_buf, (size_t)enc_len)     == enc_len   &&
          write(fd, tag,     GCM_TAG_LEN) == GCM_TAG_LEN);

    if (!ok) perror("write .irchub.pass");
    if (ok && fsync(fd) != 0) { perror("fsync .irchub.pass"); ok = false; }
    if (close(fd) != 0) ok = false;
    if (ok && rename(tmp, path) != 0) { perror("rename .irchub.pass"); ok = false; }
    if (ok) (void)fsync_parent(path);
    if (!ok) remove(tmp);
    free(enc_buf);

done:
    secure_wipe(key, sizeof(key));
    secure_wipe(ctx, sizeof(ctx));
    return ok;
}

/* Process hardening: keep secrets out of anything that lands on disk.
 *
 * PR_SET_DUMPABLE(0) suppresses the core dump on a crash.  Without it a crash
 * hands every admin/oper plaintext password in user_records[], plus
 * config_pass and both hub private keys, to core_pattern -- on a default
 * Ubuntu host that pipes to systemd-coredump, i.e. straight to disk.  It also
 * blocks same-uid ptrace attach, complementing kernel.yama.ptrace_scope.
 *
 * RLIMIT_CORE 0 covers the same ground and is inherited across exec.
 *
 * Neither defends against root.  Called before any config or key material is
 * loaded.  Mirrors harden_process() in ircbot/main.c. */
static void harden_process(void) {
    /* Private by default whatever the shell's umask (Ubuntu's is 002): the
     * setup wizard, pid, log and upgrade staging all inherit it. */
    umask(0077);
    struct rlimit rl = { 0, 0 };
    setrlimit(RLIMIT_CORE, &rl);
#ifdef PR_SET_DUMPABLE
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

/* Instance directory: .irchub.cnf/.pass/.pid/.log/.upgrade and hub_upgrade.sh
 * all live beside the binary, so the hub behaves the same whatever the
 * caller's cwd -- cron starts jobs in $HOME.  One binary per hub.  Our own
 * path comes from /proc/self/exe (argv[0] has no directory when launched
 * through PATH); fills `exe` with it and chdir()s to its directory.  That
 * directory holds the binary an upgrade replaces, its .prev and the upgrade
 * script, so refuse one another user owns and chmod go-w one group/other can
 * write -- they could swap any of them. */
static bool instance_dir_enter(char *exe, size_t exe_len) {
    ssize_t n = readlink("/proc/self/exe", exe, exe_len - 1);
    if (n <= 0 || (size_t)n >= exe_len - 1) {
        fprintf(stderr, "Cannot resolve my own path (/proc/self/exe)\n");
        return false;
    }
    exe[n] = '\0';
    char dir[PATH_MAX];
    usnprintf(dir, sizeof(dir), "%s", exe);
    char *slash = strrchr(dir, '/');
    if (!slash) {
        fprintf(stderr, "Cannot resolve my own directory from %s\n", exe);
        return false;
    }
    slash[slash == dir ? 1 : 0] = '\0';
    /* fd-based from here on: the directory inspected is the one fixed and
     * entered. */
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat st;
    if (dfd < 0 || fstat(dfd, &st) != 0) {
        if (dfd >= 0) close(dfd);
        fprintf(stderr, "Cannot stat my own directory %s\n", dir);
        return false;
    }
    if (st.st_uid != geteuid()) {
        close(dfd);
        fprintf(stderr, "Refusing to run from %s: it must be owned by this "
                        "user\n", dir);
        return false;
    }
    /* Group/other write (a 002 umask makes 0775 directories): we own it, so
     * close the hole rather than refuse -- refusing turned every upgrade on
     * such a host into a watchdog rollback and a fresh install into a dead
     * start.  Nothing is weakened: the directory was open before we ran. */
    if (st.st_mode & (S_IWGRP | S_IWOTH)) {
        mode_t m = st.st_mode & 07777 & ~(mode_t)(S_IWGRP | S_IWOTH);
        if (fchmod(dfd, m) != 0) {
            fprintf(stderr, "Refusing to run from %s: group/other can write it "
                            "and chmod go-w failed (%s)\n", dir, strerror(errno));
            close(dfd);
            return false;
        }
        fprintf(stderr, "Removed group/other write from %s (now %04o)\n", dir,
                (unsigned)m);
    }
    if (fchdir(dfd) != 0) {
        close(dfd);
        fprintf(stderr, "Cannot change to my own directory %s\n", dir);
        return false;
    }
    close(dfd);
    return true;
}

/* 2.5.5 H4: an AF_INET6 listener on the wildcard "::" is dual-stack
 * (IPV6_V6ONLY 0: IPv4 clients arrive as ::ffff:a.b.c.d, which
 * hub_sockaddr_ip turns back into a.b.c.d); on a specific IPv6 address it is
 * IPv6 only.  Set explicitly: the default is the host's net.ipv6.bindv6only.
 * Nothing to do for AF_INET.  False when the option could not be set. */
static bool hub_listen_v6only(int fd, int fam, const char *ip) {
    if (fam != AF_INET6) return true;
    int only = hub_ip_is_wild(ip) ? 0 : 1;
    return setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)) == 0;
}

/* -setup: can this hub listen on ip:port?  A throwaway socket bound and
 * listened like the real listener, then closed.  why gets the reason. */
static bool setup_test_bind(const char *ip, int port, char *why, size_t cap) {
    struct sockaddr_storage sa;
    socklen_t sl = 0;
    int fam = hub_sockaddr_from_ip(ip, port, &sa, &sl);
    if (!fam) {
        usnprintf(why, cap, "not an IPv4 or IPv6 address");
        return false;
    }
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) {
        usnprintf(why, cap, "%s", strerror(errno));
        return false;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    (void)hub_listen_v6only(fd, fam, ip);   /* as the real listener: "::" is dual-stack */
    bool ok = bind(fd, (struct sockaddr *)&sa, sl) == 0 && listen(fd, 1) == 0;
    int e = errno;
    close(fd);
    if (ok) return true;
    if (e == EADDRINUSE) usnprintf(why, cap, "port %d is already in use", port);
    else if (e == EADDRNOTAVAIL) usnprintf(why, cap, "%s is not an address of this host", ip);
    else if (e == EACCES) usnprintf(why, cap, "ports below 1024 need privileges");
    else usnprintf(why, cap, "%s", strerror(e));
    return false;
}

/* -setup: read a user's public key — the pasted 88-char key, or a path to
 * their .public.b64 — show its fingerprint and confirm.  False on EOF. */
static bool setup_read_pubkey(const char *who, char out[COMBINED_KEY_B64 + 1]) {
    for (;;) {
        char in[PATH_MAX];
        unsigned char raw[COMBINED_KEY_LEN];
        out[0] = '\0';
        cli_ask("public key", in, sizeof(in));
        if (cli_input_ended()) return false;
        if (in[0] == '\0') {
            cli_err("a public key is required: run ./keygen %s on the admin's machine", who);
            continue;
        }
        /* Private and public key files have the same shape; refuse a keygen
         * private file by name before it gets published in the a| record. */
        if (strstr(in, ".private.")) {
            cli_err("that is a PRIVATE key file: it stays with the admin; give the .public.b64");
            continue;
        }
        if (hub_crypto_pubkey_b64_decode(in, raw)) {
            memcpy(out, in, COMBINED_KEY_B64);   /* validated: exactly 88 */
        } else {
            FILE *f = fopen(in, "r");
            char line[256] = {0};
            if (f) {
                if (!fgets(line, sizeof(line), f)) line[0] = '\0';
                fclose(f);
                line[strcspn(line, " \t\r\n")] = '\0';
            }
            if (!line[0] || !hub_crypto_pubkey_b64_decode(line, raw)) {
                cli_err("not an 88-char public key%s (the .public.b64, never the .private.b64)",
                        f ? " in that file" : "");
                continue;
            }
            memcpy(out, line, COMBINED_KEY_B64);
        }
        out[COMBINED_KEY_B64] = '\0';
        char fp[KEY_FP_LEN + 1];
        hub_crypto_key_fingerprint(raw, fp);
        cli_kv("fingerprint", "%s", fp);
        if (cli_ask_yes("use this key?", true)) return true;
        if (cli_input_ended()) return false;
    }
}

/* The two lines other nodes paste, from -setup's summary and -id.  The
 * address is the looked-up public one, else a specific bind (a wildcard
 * tells nobody). */
static void print_paste_lines(const hub_state_t *state, const char *pub_b64) {
    const char *dial = hub_dial_address(state);
    const char *ip = dial ? dial : "<this-hub's-address>";
    const char *name = state->hub_friendly_name[0] ? state->hub_friendly_name : "-";
    cli_skv("other hubs", "paste on the console of EACH hub that links to this one:");
    printf("\n   hub add %s %d %s %s %s\n\n", ip, state->port, state->hub_uuid, name, pub_b64);
    cli_note("Hub links are not shared through the mesh: every hub this one links "
             "with needs this line, and this hub needs a hub add for each of them.");
    cli_skv("bots", "paste on IRC (or give to ircbot -setup):");
    char hp[HUB_HOSTPORT_MAX];   /* "[v6]:port": what the bot's +hub reads */
    hub_hostport_format(hp, sizeof(hp), ip, state->port);
    printf("\n   +hub %s %s\n\n", hp, pub_b64);
    if (state->public_ip[0])
        cli_note("%s is this host's public address; hubs and bots on the same LAN "
                 "can dial its LAN address instead.", state->public_ip);
}

/* -setup "not the first hub": the network id and one hub of that network,
 * one field per prompt, each asked again until it is valid; the hub is added
 * through hub_peer_add (the console hub add's checks).  false = stdin ended. */
static bool setup_join_network(hub_state_t *state) {
    cli_note("Read these from a hub already on the network: ./irchub -id on its machine, "
             "or hub show <name> on the console of any hub of the network.");
    char nid[64] = "";
    for (;;) {
        cli_ask("network id", nid, sizeof(nid));
        if (cli_input_ended()) return false;
        for (char *p = nid; *p; p++) *p = (char)tolower((unsigned char)*p);
        if (hub_netid_valid(nid)) break;
        cli_err("32 hex digits (the \"network id\" line of -id or hub show)");
    }
    cli_note("A hub of that network to link to:");
    char addr[256] = "", canon[HUB_ADDR_MAX];
    static hub_resolve_result_t looked;   /* the answer hub_peer_add keeps */
    for (;;) {
        cli_ask("address", addr, sizeof(addr));
        if (cli_input_ended()) return false;
        int kind = hub_addr_canon(addr, canon, sizeof(canon));
        if (kind && kind != HUB_ADDR_NAME) break;
        if (!kind) {
            cli_err("an IPv4 or IPv6 address, or a host name");
            continue;
        }
        /* 2.5.6: a host name is looked up now (blocking: the hub is not
         * running yet); one that does not resolve is asked again */
        if (hub_resolve_now(canon, &looked) == HUB_RESOLVE_OK) {
            char list[HUB_RESOLVE_MAX * (HUB_IP_TEXT_MAX + 2)] = "";
            size_t o = 0;
            for (int k = 0; k < looked.n; k++)
                o += (size_t)usnprintf(list + o, sizeof(list) - o, "%s%s", k ? ", " : "",
                                       looked.addr[k]);
            cli_note("%s resolves to %s", canon, list);
            state->addr_ok = &looked;
            break;
        }
        cli_err("%s: %s", canon, hub_resolve_err_text(looked.err));
    }
    int port = 0;
    for (;;) {
        char pb[16] = "";
        cli_ask("port", pb, sizeof(pb));
        if (cli_input_ended()) return false;
        char *end = NULL;
        long v = strtol(pb, &end, 10);
        if (pb[0] && end && !*end && v >= 1 && v <= 65535) {
            port = (int)v;
            break;
        }
        cli_err("a port, 1-65535");
    }
    char uuid[64] = "";
    for (;;) {
        cli_ask("uuid", uuid, sizeof(uuid));
        if (cli_input_ended()) return false;
        for (char *p = uuid; *p; p++) *p = (char)tolower((unsigned char)*p);
        if (hub_uuid_valid(uuid) && strcmp(uuid, state->hub_uuid) != 0) break;
        cli_err(hub_uuid_valid(uuid) ? "that is this hub's own uuid"
                                     : "a uuid, 8-4-4-4-12 hex digits");
    }
    char name[64] = "";
    for (;;) {
        cli_ask("name", name, sizeof(name));
        if (cli_input_ended()) return false;
        if (strcmp(name, "-") == 0 || hub_name_valid(name)) break;
        cli_err("letters, digits, '.', '_' or '-' (or - for none)");
    }
    if (strcmp(name, "-") == 0) name[0] = '\0';
    char key[COMBINED_KEY_B64 + 8] = "";
    for (;;) {
        cli_ask("public key", key, sizeof(key));
        if (cli_input_ended()) return false;
        unsigned char raw[COMBINED_KEY_LEN];
        bool ok = hub_peer_key_decode(key, raw);
        bool own = ok && memcmp(raw, state->hub_ed25519_pub, ED25519_KEY_LEN) == 0 &&
                   memcmp(raw + ED25519_KEY_LEN, state->hub_x25519_pub, X25519_KEY_LEN) == 0;
        secure_wipe(raw, sizeof(raw));
        if (ok && !own) break;
        cli_err(own ? "that is this hub's own key"
                    : "the 88-character public key (the \"public key\" line)");
    }
    const char *code = NULL, *hint = NULL;
    char msg[256];
    bool added = hub_peer_add(state, canon, port, uuid, name, key, &code, msg, sizeof(msg),
                              &hint);
    state->addr_ok = NULL;
    if (!added) {
        cli_err("%s", msg);
        return false;
    }
    usnprintf(state->net_join, sizeof(state->net_join), "%.*s", NETID_HEX_LEN, nid);
    state->net_join_ts = time(NULL);
    cli_ok("joins network %s through %s", nid, name[0] ? name : canon);
    return true;
}

/* -id: print this hub's name, uuid, public key and fingerprints — what
 * another hub's `hub add` and a bot's -setup / +hub need — from the config
 * (the key lives there; hub_public.b64 is only -setup's copy), and exit.
 * Read-only: no daemon, no PID lock, no config rewrite. */
static int run_identity(hub_state_t *state, char *password) {
    g_hub_config_readonly = true;
    hub_set_config_pass(state, password);
    secure_wipe(password, MAX_PASS);
    bool ok = hub_config_load(state, state->config_pass);
    OPENSSL_cleanse(state->config_pass, sizeof(state->config_pass));
    hub_config_key_forget(state);
    /* The public key is derived from the private key, not taken from the
     * stored pub| copy: that is what peers and bots must pin. */
    unsigned char priv64[64], pub64[64];
    memcpy(priv64, state->hub_ed25519_priv, 32);
    memcpy(priv64 + 32, state->hub_x25519_priv, 32);
    bool derived = ok && state->hub_keys_loaded &&
                   hub_crypto_combined_pub_from_priv(priv64, pub64);
    secure_wipe(priv64, sizeof(priv64));
    OPENSSL_cleanse(state->hub_ed25519_priv, sizeof(state->hub_ed25519_priv));
    OPENSSL_cleanse(state->hub_x25519_priv, sizeof(state->hub_x25519_priv));
    if (!ok) {
        if (hub_config_refusal()[0])
            fprintf(stderr, "Cannot load %s\n", hub_config_refusal());
        else
            fprintf(stderr, "Cannot load %s (wrong password?).\n", HUB_CONFIG_FILE);
        return 1;
    }
    if (!derived || !state->hub_uuid[0]) {
        fprintf(stderr, "%s has no hub key or uuid; re-run -setup.\n", HUB_CONFIG_FILE);
        return 1;
    }
    if (memcmp(pub64, state->hub_ed25519_pub, 32) != 0 ||
        memcmp(pub64 + 32, state->hub_x25519_pub, 32) != 0)
        fprintf(stderr, "Note: the stored public key does not match the private key; "
                        "the key below is the right one (console: hub set pubkey).\n");
    char *pub_b64 = base64_encode(pub64, 64);
    if (!pub_b64) return 1;
    char fp[KEY_FP_LEN + 1], ssh_fp[80];
    hub_crypto_key_fingerprint(pub64, fp);
    console_ssh_fingerprint(pub64, ssh_fp, sizeof(ssh_fp));
    char listen_hp[HUB_HOSTPORT_MAX];
    hub_hostport_format(listen_hp, sizeof(listen_hp),
                        state->bind_ip[0] ? state->bind_ip : "0.0.0.0", state->port);
    cli_header("irchub", HUB_VERSION, "identity");
    printf("\n");
    cli_skv("name", "%s", state->hub_friendly_name[0] ? state->hub_friendly_name : "-");
    cli_skv("uuid", "%s", state->hub_uuid);
    cli_skv("listening", "%s", listen_hp);
    /* -id stays read-only: a fresh lookup is shown (and used for the paste
     * lines below) but never written; on failure, the address the running
     * hub last looked up. */
    {
        char fresh[sizeof(state->public_ip)];
        int src = -1;
        if (hub_pubip_lookup(fresh, sizeof(fresh), &src)) {
            usnprintf(state->public_ip, sizeof(state->public_ip), "%s", fresh);
            cli_skv("public", "%s (looked up now)", state->public_ip);
        } else if (state->public_ip[0] && state->public_ip_at > 0) {
            char when[32];
            struct tm tmv;
            localtime_r(&state->public_ip_at, &tmv);
            strftime(when, sizeof(when), "%Y-%m-%d %H:%M", &tmv);
            cli_skv("public", "%s (lookup failed; last looked up %s)", state->public_ip, when);
        } else if (state->public_ip[0]) {
            cli_skv("public", "%s (lookup failed; stored)", state->public_ip);
        } else {
            cli_skv("public", "(lookup failed; none stored)");
        }
    }
    if (state->net_id[0])
        cli_skv("network id", "%s %s %s", state->net_id, cli_g(CLI_G_DOT),
                state->net_sealed ? "sealed" : "provisional");
    else if (state->net_join[0])
        cli_skv("network id", "joining %s (on the first link to a hub of it)",
                state->net_join);
    else
        cli_skv("network id", "none yet (set when the first bot or hub links)");
    cli_skv("public key", "%s", pub_b64);
    cli_skv("fingerprint", "%s", fp);
    cli_skv("host key", "ssh-ed25519 %s", ssh_fp);
    print_paste_lines(state, pub_b64);
    cli_rule();
    free(pub_b64);
    return 0;
}

/* ca_certs.c's one line of which CA list the process trusts, into the log. */
static void ca_log_line(void *ctx, const char *line) {
    (void)ctx;
    if (strncmp(line, "[WARN] ", 7) == 0) hub_log_warning("%s\n", line + 7);
    else hub_log_info("%s\n", line + (strncmp(line, "[INFO] ", 7) == 0 ? 7 : 0));
}

int main(int argc, char *argv[]) {
    harden_process();
    /* No stdio buffer on stdin: a buffered stream keeps the typed or piped
     * config password in its buffer after fgets() returns, out of reach of
     * every wipe.  Unbuffered, the only copy is the caller's (wiped). */
    setvbuf(stdin, NULL, _IONBF, 0);

    /* DoS hardening: each accepted connection allocates a ~33 KB hub_client_t.
     * glibc keeps freed chunks of that size in the arena (they exceed the
     * default trim threshold but sit below the dynamic mmap threshold), so a
     * rapid connect/close flood grows RSS unboundedly even though the structs
     * are freed.  Force allocations >= 32 KB through mmap so free() returns
     * them to the OS, and lower the trim threshold, bounding RSS under churn.
     * This tuning is glibc-arena-specific; other allocators (notably FreeBSD's
     * jemalloc) already return such allocations to the OS, so it is skipped
     * there. */
#if defined(__GLIBC__)
    mallopt(M_MMAP_THRESHOLD, 32 * 1024);
    mallopt(M_TRIM_THRESHOLD, 64 * 1024);
#endif

    bool setup_mode = false;
    bool passfile_mode = false;
    bool selftest_mode = false;
    bool identity_mode = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-setup") == 0) setup_mode = true;
        if (strcmp(argv[i], "-p")     == 0) passfile_mode = true;
        if (strcmp(argv[i], "-id")    == 0) identity_mode = true;
        /* -checkupdate [variant]: verify the release channel and exit; needs
         * no config, no password and no PID lock. */
        if (strcmp(argv[i], "-checkupdate") == 0)
            return hub_update_check_cli(i + 1 < argc ? argv[i + 1] : NULL);
        /* -selftest: could this binary run here, on this config?  No daemon,
         * no PID lock, no network, no config rewrite — run on a STAGED build
         * by the updater before anything is swapped. */
        if (strcmp(argv[i], "-selftest") == 0) selftest_mode = true;
        /* -stage <ver> <variant> <work-dir>: the updater's own stage process (see
         * hub_update_stage_main); no config, no password, no PID lock. */
        if (strcmp(argv[i], "-stage") == 0)
            return hub_update_stage_main(i + 1 < argc ? argv[i + 1] : NULL,
                                         i + 2 < argc ? argv[i + 2] : NULL,
                                         i + 3 < argc ? argv[i + 3] : NULL);
    }

    /* -selftest stays in the caller's directory: the updater runs a staged
     * build from a scratch subdirectory, against this hub's config. */
    static char self_exe[PATH_MAX];
    if (!selftest_mode && !instance_dir_enter(self_exe, sizeof(self_exe)))
        return 1;

    static hub_state_t state;
    memset(&state, 0, sizeof(state));
    state.console_ctl_fd = -1;

    /* Lock the secret-bearing fields into RAM so they cannot reach swap or a
     * hibernation image.  hub_state_t is ~8.1 MB -- bots[] alone is 6.8 MB of
     * public config entries -- so it exceeds RLIMIT_MEMLOCK (4 MB here) and
     * cannot be locked wholesale the way ircbot's bot_state_t is.  Lock only
     * what is actually secret: ~14 KB total.  peers[] is deliberately absent,
     * it holds only public keys (hub_peer_config_t: ed_pub / x25519_pub).
     * Best-effort; a failure here is not fatal. */
    lock_state_secrets(&state, true);
    /* The console log ring lives in its own mlock'd, MADV_DONTDUMP mapping
     * (hub_console_core.c); allocated before the first line is logged. */
    (void)hub_console_log_ring_init();
    state.running = true;
    g_state = &state;
    state.log_level = HUB_DEFAULT_LOG_LEVEL;
    state.console_log_level = HUB_DEFAULT_CONSOLE_LOG_LEVEL;
    state.log_max_size = HUB_LOG_FILE_SIZE;
    hub_conn_cfg_defaults(&state.conn_cfg);

    if (selftest_mode) {
        /* The swap happens in this directory: one another user owns is
         * refused at start (a group/other-writable one we own is tightened
         * there). */
        struct stat dst;
        if (stat(".", &dst) != 0 || dst.st_uid != geteuid()) {
            printf("selftest: FAIL this directory is not owned by this user\n");
            return 1;
        }
        if (access(HUB_CONFIG_FILE, R_OK) != 0) {
            printf("selftest: FAIL no readable %s\n", HUB_CONFIG_FILE);
            return 1;
        }
        char pw[MAX_PASS];
        memset(pw, 0, sizeof(pw));
        mlock(pw, sizeof(pw));
        if (!passfile_load(HUB_PASS_FILE, pw, sizeof(pw)) || !pw[0]) {
            /* 2.5.1 reads only the 600k key; a pass file 2.5.0 never got to
             * rewrite is refused here so the upgrade reports it instead of
             * leaving a hub that cannot start. */
            pass_exit(pw, 0);
            printf("selftest: FAIL cannot read %s (written before 2.5.0? restart "
                   "once on 2.5.0, or rewrite it with -p)\n", HUB_PASS_FILE);
            return 1;
        }
        g_hub_config_readonly = true;
        hub_set_config_pass(&state, pw);
        pass_exit(pw, 0);
        bool ok = hub_config_load(&state, state.config_pass);
        OPENSSL_cleanse(state.config_pass, sizeof(state.config_pass));
        hub_config_key_forget(&state);
        OPENSSL_cleanse(state.hub_ed25519_priv, sizeof(state.hub_ed25519_priv));
        OPENSSL_cleanse(state.hub_x25519_priv, sizeof(state.hub_x25519_priv));
        if (!ok) {
            if (hub_config_refusal()[0])
                printf("selftest: FAIL %s\n", hub_config_refusal());
            else
                printf("selftest: FAIL cannot load %s\n", HUB_CONFIG_FILE);
            return 1;
        }
        printf("selftest: OK irchub %s %s\n", HUB_VERSION,
               hub_update_host_variant());
        return 0;
    }

    if (setup_mode) {
        /* as ircbot -setup: never write over a config, this hub's or a file
         * copied or renamed into its place, without reading it first */
        if (access(HUB_CONFIG_FILE, F_OK) == 0) {
            fprintf(stderr, "Error: Config file '%s' already exists.\n", HUB_CONFIG_FILE);
            return 1;
        }
        cli_header("irchub", HUB_VERSION, "setup");
        cli_note("No %s here yet: these steps write one, encrypted with a config password.",
                 HUB_CONFIG_FILE);
        char admin_name[64], admin_pub_b64[COMBINED_KEY_B64 + 1], admin_uuid[37];
        char pub_b64_keep[COMBINED_KEY_B64 + 1], id_fp[KEY_FP_LEN + 1], sshfp[80];
        bool first_hub = true;
        for (;;) {
            int step = 0;
            /* a restart (no at the summary) begins from nothing */
            state.user_record_count = 0;
            state.mask_record_count = 0;
            state.peer_count = 0;
            state.known_hub_count = 0;
            state.net_id[0] = state.net_join[0] = '\0';
            state.net_sealed = false;
            state.net_id_ts = state.net_join_ts = 0;
            state.opt_flags[0] = '\0';
            state.opt_flags_ts = 0;
            memset(admin_name, 0, sizeof(admin_name));
            memset(admin_pub_b64, 0, sizeof(admin_pub_b64));
            pub_b64_keep[0] = id_fp[0] = sshfp[0] = '\0';

            cli_step(++step, "Listening");
            cli_note("bind ip: one IPv4 or IPv6 address of this host to listen on, :: for "
                     "every IPv4 and IPv6 address, or empty for 0.0.0.0 (every IPv4 "
                     "address).  Both are test-bound before going on.");
            for (;;) {
                char port_buf[16];
                cli_ask("port", port_buf, sizeof(port_buf));
                if (cli_input_ended()) return 1;
                char *end = NULL;
                long v = strtol(port_buf, &end, 10);
                if (!(port_buf[0] && end && *end == '\0' && v > 0 && v < 65536)) {
                    cli_err("a port is 1-65535");
                    continue;
                }
                state.port = (int)v;
                char bind_buf[sizeof(state.bind_ip)];
                memset(bind_buf, 0, sizeof(bind_buf));
                cli_ask("bind ip (empty = 0.0.0.0)", bind_buf, sizeof(bind_buf));
                if (cli_input_ended()) return 1;
                /* stored canonical (a mapped ::ffff:a.b.c.d as a.b.c.d) */
                char canon[HUB_IP_TEXT_MAX];
                if (bind_buf[0] && !hub_ip_canon(bind_buf, canon, sizeof(canon))) {
                    cli_err("not an IPv4 (a.b.c.d) or IPv6 address, or leave it empty "
                            "for 0.0.0.0");
                    continue;
                }
                usnprintf(state.bind_ip, sizeof(state.bind_ip), "%s",
                         bind_buf[0] ? canon : "0.0.0.0");
                char why[160], hp[HUB_HOSTPORT_MAX];
                hub_hostport_format(hp, sizeof(hp), state.bind_ip, state.port);
                if (!setup_test_bind(state.bind_ip, state.port, why, sizeof(why))) {
                    cli_err("cannot listen on %s: %s", hp, why);
                    continue;
                }
                cli_ok("%s is free%s", hp,
                       !bind_buf[0] ? " (0.0.0.0: every address of this host)"
                       : strcmp(state.bind_ip, "::") == 0
                           ? " (every IPv4 and IPv6 address of this host)" : "");
                break;
            }

            /* What other hubs and bots should dial.  Display only: it fills the
             * paste lines below, and the running hub looks it up again at every
             * start and daily (public| in the config). */
            cli_step(++step, "Public address");
            cli_note("Looked up over DNS (OpenDNS, then Google, then Cloudflare).");
            {
                int src = -1;
                if (hub_pubip_lookup(state.public_ip, sizeof(state.public_ip), &src)) {
                    state.public_ip_at = time(NULL);
                    cli_ok("%s (%s)", state.public_ip,
                           src >= 0 ? hub_pubip_source_name(src) : "test hook");
                } else {
                    state.public_ip[0] = '\0';
                    state.public_ip_at = 0;
                    cli_note("no answer: the lines below show <this-hub's-address>; the "
                             "running hub tries again at start (hub show prints it).");
                }
            }

            cli_step(++step, "Name");
            cli_note("Shown on every console and in the mesh; 1-63 letters, digits, '.', '_' "
                     "or '-'.");
            for (;;) {
                char name_buf[128];
                cli_ask("name", name_buf, sizeof(name_buf));
                if (cli_input_ended()) {
                    cli_err("no hub name given");
                    return 1;
                }
                if (strlen(name_buf) > 63) {
                    cli_err("longer than 63 characters");
                    continue;
                }
                if (hub_name_valid(name_buf)) {
                    memcpy(state.hub_friendly_name, name_buf, strlen(name_buf) + 1);
                    break;
                }
                cli_err("it is written into config lines and hub handshakes: 1-63 letters, "
                        "digits, '.', '_' or '-'");
            }

            cli_step(++step, "Config password");
            {
                char cfg_pass1[MAX_PASS], cfg_pass2[MAX_PASS];
                mlock(cfg_pass1, sizeof(cfg_pass1));
                mlock(cfg_pass2, sizeof(cfg_pass2));
                for (;;) {
                    cli_input_t first = cli_ask_secret("password", cfg_pass1, sizeof(cfg_pass1));
                    if (first == CLI_INPUT_LONG) {
                        cli_err("that password is too long (at most %d characters): pick another",
                                MAX_PASS - 1);
                        continue;
                    }
                    cli_input_t confirm = first == CLI_INPUT_OK
                        ? cli_ask_secret("confirm", cfg_pass2, sizeof(cfg_pass2)) : first;
                    if (confirm == CLI_INPUT_END || confirm == CLI_INPUT_ERROR ||
                        confirm == CLI_INPUT_INVALID) {
                        if (confirm != CLI_INPUT_END) fprintf(stderr, "Password input error.\n");
                        pass_exit(cfg_pass1, 0);
                        pass_exit(cfg_pass2, 0);
                        return state_exit(&state, 1, false);
                    }
                    if (confirm == CLI_INPUT_OK && cfg_pass1[0] &&
                        strcmp(cfg_pass1, cfg_pass2) == 0) {
                        cli_ok("the passwords match");
                        break;
                    }
                    cli_err("the passwords do not match, or are empty: again");
                    secure_wipe(cfg_pass1, sizeof(cfg_pass1));
                    secure_wipe(cfg_pass2, sizeof(cfg_pass2));
                }
                hub_set_config_pass(&state, cfg_pass1);
                pass_exit(cfg_pass1, 0);
                pass_exit(cfg_pass2, 0);
            }

            /* Per-hub independent keypair (no shared-keypair mesh).
             * Generate fresh; export only the public key.  The private key stays
             * inside the encrypted .irchub.cnf — no plaintext hub_private.b64
             * file is dumped any more. */
            cli_step(++step, "Identity (generated here, Curve25519)");
            generate_uuid_v4(state.hub_uuid, sizeof(state.hub_uuid));
            {
                unsigned char priv64[64], pub64[64];
                if (!hub_crypto_generate_combined_keypair(priv64, pub64)) {
                    cli_err("key generation failed");
                    return state_exit(&state, 1, false);
                }
                hub_crypto_split_combined(priv64, state.hub_ed25519_priv, state.hub_x25519_priv);
                hub_crypto_split_combined(pub64,  state.hub_ed25519_pub,  state.hub_x25519_pub);
                state.hub_keys_loaded = true;
                hub_crypto_key_fingerprint(pub64, id_fp);

                char *pub_b64 = base64_encode(pub64, 64);
                secure_wipe(priv64, 64);
                if (pub_b64) {
                    usnprintf(pub_b64_keep, sizeof(pub_b64_keep), "%s", pub_b64);
                    free(pub_b64);
                }
                /* What ssh shows admins on their first login to the console. */
                console_ssh_fingerprint(state.hub_ed25519_pub, sshfp, sizeof(sshfp));
                cli_kv("uuid", "%s", state.hub_uuid);
                cli_kv("public key", "%s", pub_b64_keep);
                cli_kv("fingerprint", "%s", id_fp);
                cli_kv("host key", "ssh-ed25519 %s", sshfp);
                cli_note("Setup will also write the public key to hub_public.b64; the private key never "
                         "leaves this machine (it is stored encrypted in %s).  ./irchub -id "
                         "prints all of this again at any time.", HUB_CONFIG_FILE);
            }

            /* Admin user setup — creates the first a| and m| records.  Admins
             * have no password: the operator generates the admin's keypair on the
             * admin's own machine (keygen <name>) and imports only the PUBLIC key
             * here.  The hub never sees or prints a user's private key. */
            /* 2.5.5: the network this hub belongs to.  The first hub of a new
             * network seals an id now; any other hub names that id and one hub
             * of the network, and takes the id, admins and config from it on
             * its first link (net_join|, hub_netid.c). */
            cli_step(++step, "Network");
            cli_note("Every hub and bot of one network shares its network id; hubs of "
                     "different networks never link.");
            first_hub = cli_ask_yes("Is this the first hub of a new network?", true);
            if (cli_input_ended()) return state_exit(&state, 1, false);
            if (first_hub) {
                if (!hub_netid_setup_mint(&state)) {
                    cli_err("no random bytes for a network id");
                    return state_exit(&state, 1, false);
                }
                cli_ok("network id %s (sealed)", state.net_id);
                /* 2.5.7: a new network starts with option h on, at the oldest
                 * stamp, so any admin's choice beats it */
                usnprintf(state.opt_flags, sizeof(state.opt_flags), "%c", OPT_HUB_ONLY_MUTATIONS);
                state.opt_flags_ts = HUB_OPT_DEFAULT_TS;
            } else if (!setup_join_network(&state)) {
                return state_exit(&state, 1, false);
            }

            if (first_hub) {
                cli_step(++step, "First admin");
                cli_note("The first named admin can log in to this hub's SSH console and command "
                         "bots over IRC.  Admins sign in with a Curve25519 key, not a password: on "
                         "the admin's own machine run ./keygen <name> (irchub/bin/keygen or "
                         "ircbot/utils/keygen), keep the <ts>_<name>.private.b64 there (chmod 600) "
                         "and give the <ts>_<name>.public.b64 here.");
                while (admin_name[0] == '\0') {
                    cli_ask("name", admin_name, sizeof(admin_name));
                    if (cli_input_ended()) break;
                    if (admin_name[0] && !hub_user_name_valid(admin_name)) {
                        cli_err("a name of 1-63 printable characters without spaces, "
                                "*?!@|:%%, or a leading # or &");
                        admin_name[0] = '\0';
                    }
                }
                if (!admin_name[0]) {
                    cli_err("no admin name given: setup stopped");
                    return state_exit(&state, 1, false);
                }
                if (!setup_read_pubkey(admin_name, admin_pub_b64)) {
                    cli_err("no public key given: setup stopped");
                    return state_exit(&state, 1, false);
                }

                /* Generate UUID and create the user record */
                generate_uuid_v4(admin_uuid, sizeof(admin_uuid));
                time_t now = time(NULL);
                if (state.user_record_count < MAX_HUB_USER_RECORDS) {
                    hub_user_record_t *u = &state.user_records[state.user_record_count++];
                    memset(u, 0, sizeof(*u));
                    usnprintf(u->uuid,       sizeof(u->uuid),       "%s", admin_uuid);
                    usnprintf(u->name,       sizeof(u->name),       "%s", admin_name);
                    usnprintf(u->pubkey_b64, sizeof(u->pubkey_b64), "%s", admin_pub_b64);
                    u->has_pubkey = true;
                    u->type = 'a'; u->is_active = true; u->timestamp = now;
                }

                cli_note("Usermasks the admin is known by on IRC (e.g. nick!*@*.example.com); an "
                         "empty line ends the list, at least one.");
                int masks_added = 0;
                while (state.mask_record_count < MAX_HUB_USER_MASKS) {
                    char mask_buf[MAX_MASK_LEN] = {0}, label[24];
                    usnprintf(label, sizeof(label), "usermask %d", masks_added + 1);
                    cli_ask(label, mask_buf, sizeof(mask_buf));
                    if (cli_input_ended()) break;
                    if (mask_buf[0] == '\0') {
                        if (masks_added == 0) {
                            cli_err("at least one usermask");
                            continue;
                        }
                        break;
                    }
                    if (!strchr(mask_buf, '!') || !strchr(mask_buf, '@')) {
                        cli_err("a usermask holds '!' and '@' (nick!user@host)");
                        continue;
                    }
                    char mask_esc[MAX_MASK_LEN];
                    bool mask_changed = false;
                    if (!setup_mask_store(mask_buf, mask_esc, sizeof(mask_esc), &mask_changed)) {
                        cli_err("a usermask of at most %d bytes once '|' is written as %%7C",
                                MAX_MASK_LEN - 1);
                        continue;
                    }
                    if (mask_changed)
                        cli_note("'|' in a usermask is stored as %s", "%7C");
                    hub_mask_record_t *m = &state.mask_records[state.mask_record_count++];
                    memset(m, 0, sizeof(*m));
                    usnprintf(m->uuid, sizeof(m->uuid), "%s", admin_uuid);
                    usnprintf(m->mask, sizeof(m->mask), "%s", mask_esc);
                    m->is_active = true; m->timestamp = now;
                    masks_added++;
                }
            } else {
                cli_step(++step, "Admins");
                cli_note("None asked here: admins, users, channels and bans come from the "
                         "network when this hub first links.");
            }

            /* The summary: every answer, and what to paste elsewhere. */
            cli_summary("Summary");
            cli_skv("name", "%s", state.hub_friendly_name);
            char listen_hp[HUB_HOSTPORT_MAX];
            hub_hostport_format(listen_hp, sizeof(listen_hp), state.bind_ip, state.port);
            cli_skv("listening", "%s%s", listen_hp,
                    hub_ip_is_wild(state.bind_ip) ? " (every address)" : "");
            cli_skv("public", "%s", state.public_ip[0] ? state.public_ip : "(not found)");
            cli_skv("uuid", "%s", state.hub_uuid);
            cli_skv("key", "%s", id_fp);
            cli_skv("host key", "ssh-ed25519 %s", sshfp);
            if (first_hub) {
                cli_skv("network id", "%s %s sealed (new network)", state.net_id,
                        cli_g(CLI_G_DOT));
                cli_skv("option h", "on: bots cannot push admins, opers, usermasks, channels "
                        "or servers; use the hub console (option set - turns it off)");
            } else {
                const hub_peer_config_t *jp = &state.peers[0];
                char jhp[HUB_HOSTPORT_MAX], jfp[KEY_FP_LEN + 1];
                unsigned char jk[COMBINED_KEY_LEN];
                memcpy(jk, jp->ed_pub, ED25519_KEY_LEN);
                memcpy(jk + ED25519_KEY_LEN, jp->x25519_pub, X25519_KEY_LEN);
                hub_crypto_key_fingerprint(jk, jfp);
                hub_hostport_format(jhp, sizeof(jhp), jp->ip, jp->port);
                cli_skv("network id", "%s %s joins it on the first link", state.net_join,
                        cli_g(CLI_G_DOT));
                cli_skv("links to", "%s %s %s %s key %s",
                        jp->friendly_name[0] ? jp->friendly_name : "-", cli_g(CLI_G_DOT),
                        jhp, cli_g(CLI_G_DOT), jfp);
                cli_skv("its uuid", "%s", jp->uuid);
                cli_skv("admins", "from the network (none here until it links)");
            }
            if (first_hub) {
                unsigned char raw[COMBINED_KEY_LEN];
                char fp[KEY_FP_LEN + 1] = "";
                if (hub_crypto_pubkey_b64_decode(admin_pub_b64, raw))
                    hub_crypto_key_fingerprint(raw, fp);
                cli_skv("admin", "%s %s key %s", admin_name, cli_g(CLI_G_DOT), fp[0] ? fp : "?");
            }
            for (int i = 0; i < state.mask_record_count; i++)
                cli_skv(i == 0 ? "usermasks" : "", "%s", state.mask_records[i].mask);
            if (first_hub)
                cli_skv("admin login", "ssh -i <ts>_%s_ed25519 -p %d %s@%s", admin_name,
                        state.port, admin_name,
                        hub_dial_address(&state) ? hub_dial_address(&state) : "<this hub>");
            print_paste_lines(&state, pub_b64_keep);
            if (!first_hub)
                cli_note("Paste the hub add line above on the console of %s: that is the "
                         "network's consent.  Until then this hub dials it and is refused.",
                         state.peers[0].friendly_name[0] ? state.peers[0].friendly_name
                                                         : state.peers[0].ip);
            cli_rule();
            if (cli_ask_yes("write " HUB_CONFIG_FILE "?", true)) break;
            if (cli_input_ended()) return state_exit(&state, 1, false);
            cli_note("Starting over.");
            secure_wipe(state.hub_ed25519_priv, 32);
            secure_wipe(state.hub_x25519_priv,  32);
            secure_wipe(state.config_pass, sizeof(state.config_pass));
        }

        if (!hub_config_write(&state)) {
            cli_err("could not write %s", HUB_CONFIG_FILE);
            return state_exit(&state, 1, false);
        }
        secure_wipe(state.config_pass, sizeof(state.config_pass));
        hub_config_key_forget(&state);
        printf("\n");
        char tmp[] = "hub_public.b64.XXXXXX";
        int pfd = mkstemp(tmp);
        bool exported = pfd >= 0 && pub_b64_keep[0] &&
                        write(pfd, pub_b64_keep, strlen(pub_b64_keep)) == (ssize_t)strlen(pub_b64_keep) &&
                        fchmod(pfd, 0644) == 0 && fsync(pfd) == 0;
        if (pfd >= 0 && close(pfd) != 0) exported = false;
        if (!exported || rename(tmp, "hub_public.b64") != 0) {
            if (pfd >= 0) unlink(tmp);
            cli_err("wrote %s, but public key export failed. Use ./irchub -id", HUB_CONFIG_FILE);
            return state_exit(&state, 1, false);
        }
        cli_ok("wrote %s and hub_public.b64", HUB_CONFIG_FILE);
        cli_kv("next", "./irchub -p, then ./irchub");
        if (first_hub) {
            cli_note("-p writes a machine-bound password file, so the hub starts without "
                     "typing the password; ./irchub alone asks for it.  The admin's SSH key "
                     "is the <ts>_%s_ed25519 keygen wrote with the IRC key.", admin_name);
            cli_note("Option h is ON for this new network: bots cannot create or change "
                     "admins, opers, usermasks or channels, and a bot that joins with its own "
                     "admins or IRC servers has them refused (logged by the hub).  Add them "
                     "from the console: bot add, user/channel commands, server add.  "
                     "option set - turns h off, after which any single bot could create "
                     "admins.");
        } else {
            cli_note("-p writes a machine-bound password file, so the hub starts without "
                     "typing the password; ./irchub alone asks for it.  Once it links it "
                     "takes the network's id, admins, options and config; the network's admins log "
                     "in here with their own keys.");
        }
        printf("\n");

        secure_wipe(state.hub_ed25519_priv, 32);
        secure_wipe(state.hub_x25519_priv,  32);
        return 0;
    }

    /* -p: create/replace .irchub.pass from an interactive password prompt */
    if (passfile_mode) {
        char pass1[MAX_PASS], pass2[MAX_PASS];
        memset(pass1, 0, sizeof(pass1));
        memset(pass2, 0, sizeof(pass2));
        mlock(pass1, sizeof(pass1));
        mlock(pass2, sizeof(pass2));
        cli_header("irchub", HUB_VERSION, "password file");
        cli_note("%s holds the config password, bound to this machine, so the hub starts "
                 "without typing it.", HUB_PASS_FILE);
        printf("\n");
        /* an existing config's password may hold any bytes (DL-21) */
        struct stat cfg_probe;
        bool cfg_exists = lstat(HUB_CONFIG_FILE, &cfg_probe) == 0 || errno != ENOENT;
        for (;;) {
            cli_input_t first = cfg_exists ? ask_secret_legacy("password", pass1, sizeof(pass1))
                                           : cli_ask_secret("password", pass1, sizeof(pass1));
            if (first == CLI_INPUT_LONG) {
                /* CF2-1: no config password is longer, so this one cannot be it */
                secure_wipe(pass1, sizeof(pass1));
                cli_err("that password is too long (at most %d characters)", MAX_PASS - 1);
                continue;
            }
            if (first == CLI_INPUT_ERROR || first == CLI_INPUT_INVALID) {
                fprintf(stderr, "Password input error.\n");
                return pass_exit(pass2, pass_exit(pass1, 1));
            }
            if (!pass1[0]) {
                cli_err("the password cannot be empty");
                pass_exit(pass1, 0);
                pass_exit(pass2, 0);
                return 1;
            }
            cli_input_t confirm = cfg_exists ? ask_secret_legacy("confirm", pass2, sizeof(pass2))
                                             : cli_ask_secret("confirm", pass2, sizeof(pass2));
            if (confirm == CLI_INPUT_END) return pass_exit(pass2, pass_exit(pass1, 1));
            if (confirm == CLI_INPUT_ERROR || confirm == CLI_INPUT_INVALID) {
                fprintf(stderr, "Password input error.\n");
                return pass_exit(pass2, pass_exit(pass1, 1));
            }
            if (confirm == CLI_INPUT_OK && strcmp(pass1, pass2) == 0) break;
            cli_err("the passwords do not match: again");
            secure_wipe(pass1, sizeof(pass1));
            secure_wipe(pass2, sizeof(pass2));
        }

        secure_wipe(pass2, sizeof(pass2));
        struct stat cfg_stat;
        bool ok = true;
        if (lstat(HUB_CONFIG_FILE, &cfg_stat) == 0 || errno != ENOENT) {
            g_hub_config_readonly = true;
            hub_set_config_pass(&state, pass1);
            ok = hub_config_load(&state, state.config_pass);
            secure_wipe(state.config_pass, sizeof(state.config_pass));
            hub_config_key_forget(&state);
            secure_wipe(state.hub_ed25519_priv, sizeof(state.hub_ed25519_priv));
            secure_wipe(state.hub_x25519_priv, sizeof(state.hub_x25519_priv));
            if (!ok) cli_err("cannot load config, password file unchanged");
        }
        if (ok) ok = passfile_create(HUB_PASS_FILE, pass1);
        pass_exit(pass1, 0);
        pass_exit(pass2, 0);
        if (ok) {
            cli_ok("wrote %s (0600, bound to this machine)", HUB_PASS_FILE);
            cli_kv("next", "./irchub");
            printf("\n");
            return 0;
        }
        cli_err("could not write %s", HUB_PASS_FILE);
        return 1;
    }

    /* Refuse to proceed without a config — avoids prompting into a dead end */
    if (access(HUB_CONFIG_FILE, F_OK) != 0) {
        fprintf(stderr, "No config file found. First run: ./irchub -setup\n");
        return 1;
    }

    /* Password resolution: .irchub.pass → stdin prompt.  This buffer is the
     * only copy until the handoff to state.config_pass: locked in RAM, and
     * every exit until then wipes it (pass_exit). */
    char _hub_plain_pass[MAX_PASS];
    memset(_hub_plain_pass, 0, sizeof(_hub_plain_pass));
    mlock(_hub_plain_pass, sizeof(_hub_plain_pass));
    {
        /* 1. Machine-bound password file */
        if (!_hub_plain_pass[0])
            passfile_load(HUB_PASS_FILE, _hub_plain_pass, sizeof(_hub_plain_pass));

        /* 2. Interactive prompt — only reached if no passfile */
        if (!_hub_plain_pass[0]) {
            /* 2.5.6 cut a longer password to its first MAX_PASS-1 bytes before it
             * encrypted the config, so such a config only opens with the cut one
             * (the GCM tag proves it is the very key 2.5.6 used).  2.5.7 setup
             * refuses a longer password, so a longer one here is that case or a
             * wrong password; either way the load decides. */
            cli_keep_cut(true);
            cli_input_t status = read_pass_hidden("Config Password: ", _hub_plain_pass,
                                                  sizeof(_hub_plain_pass));
            cli_keep_cut(false);
            if (status == CLI_INPUT_LONG) {
                fprintf(stderr, "[WARN] The password is longer than %d characters: only the first "
                        "%d count (as in 2.5.6)\n",
                        MAX_PASS - 1, MAX_PASS - 1);
                status = CLI_INPUT_OK;
            }
            if (status == CLI_INPUT_ERROR || status == CLI_INPUT_INVALID) {
                fprintf(stderr, "Password input error.\n");
                return pass_exit(_hub_plain_pass, 1);
            }
            if (status == CLI_INPUT_LONG) {
                if (identity_mode)
                    fprintf(stderr, "Cannot load %s (wrong password?).\n", HUB_CONFIG_FILE);
                else
                    printf("Config load failed. Run -setup.\n");
                return pass_exit(_hub_plain_pass, 1);
            }
            if (!_hub_plain_pass[0]) {
                fprintf(stderr, "No password provided.\n");
                return pass_exit(_hub_plain_pass, 1);
            }
        }
    }

    if (identity_mode)
        return pass_exit(_hub_plain_pass, run_identity(&state, _hub_plain_pass));

    if (hub_update_install_in_progress()) {
        fprintf(stderr, "An upgrade is installing here; not starting\n");
        return pass_exit(_hub_plain_pass, 0);
    }
    /* The stage is cleaned only once the pid lock is held (below): the
     * keepalive cron line starts a second copy every few minutes, and that
     * copy must not delete the running hub's staged build. */
    {
        /* While stderr is still the terminal: say so if the log cannot be used
         * (after daemonize() nobody would see it). */
        FILE *probe = hub_log_open(false);
        if (probe) fclose(probe);
    }
    fflush(stdout); /* or the buffered lines are written again by the fork */
    /* CL-07: after daemonize() stdout and stderr are /dev/null; keep the terminal of an
     * interactive start for the one line a failed config load must say */
    int term_fd = isatty(STDERR_FILENO) ? fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3) : -1;
    daemonize();
    /* Memory locks are not inherited across fork (M-22): lock again what the
     * parent locked.  The warning was given before the fork. */
    mlock(_hub_plain_pass, sizeof(_hub_plain_pass));
    lock_state_secrets(&state, false);
    hub_console_log_ring_relock();

    /* Seed rand() after the double-fork so each hub process gets a different
     * sequence — used to stagger anti-entropy timing across the mesh. */
    srand((unsigned int)(time(NULL) ^ getpid()));

    log_fp = hub_log_open(false);
    hub_log_size_reset();
    g_log_checked = time(NULL);
    ca_set_logger(ca_log_line, NULL); /* which CA list the updater trusts, once */

    /* A stop or ignore that cannot be installed is fatal: without the orderly
     * stop the pending config write and the secret wipes would be skipped. */
    const char *sig_failed = NULL;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) sig_failed = "SIGPIPE";
    /* HM-6: a stray SIGHUP (a closed terminal, a tool that HUPs daemons) no
     * longer kills the hub without its orderly stop; the log caps and
     * reopens itself, and the config is the hub's own, so nothing reloads */
    int sig_errno = errno;
    if (!sig_failed && signal(SIGHUP, SIG_IGN) == SIG_ERR) {
        sig_failed = "SIGHUP";
        sig_errno = errno;
    }
    if (!sig_failed) {
        /* No SA_RESTART: a stop signal interrupts select() at once. */
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handle_signal;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGINT, &sa, NULL) != 0) {
            sig_failed = "SIGINT";
            sig_errno = errno;
        } else if (sigaction(SIGTERM, &sa, NULL) != 0) {
            sig_failed = "SIGTERM";
            sig_errno = errno;
        }
    }
    if (sig_failed) {
        hub_log_error("[HUB] Cannot install the %s handler: %s\n", sig_failed,
                      strerror(sig_errno));
        return state_exit(&state, 1, false);
    }

    /* The binary an upgrade replaces, and the one <exe>.prev sits beside
     * (resolved by instance_dir_enter() at startup). */
    usnprintf(state.executable_path, sizeof(state.executable_path), "%s", self_exe);

    // Create PID file with exclusive lock
    int pid_fd = open(HUB_PID_FILE, O_CREAT | O_RDWR, 0600);
    if (pid_fd == -1) {
        hub_log_error("Cannot create PID file\n");
        return pass_exit(_hub_plain_pass, 1);
    }
    if (flock(pid_fd, LOCK_EX | LOCK_NB) == -1) {
        /* Started by the production cron line: stamp the running hub's pid
         * file, its proof that cron fires (hub_update_cron_tick). */
        const char *cron_env = getenv("IRC_CRON");
        if (cron_env && strcmp(cron_env, "1") == 0) (void)futimens(pid_fd, NULL);
        hub_log_error("Hub already running (PID file locked)\n");
        close(pid_fd);
        return pass_exit(_hub_plain_pass, 1);
    }
    /* A stage belongs to one process: only the holder of the lock may clear
     * what a dead one left. */
    hub_update_stage_boot_clean();
    char pid_str[16];
    usnprintf(pid_str, sizeof(pid_str), "%d\n", getpid());
    /* A file an unclean stop left may be longer than the new pid: write over it, then
     * cut to the length written (a full disk cannot leave it empty; a rollback script
     * must not read joined digits) and check both. */
    if (pwrite(pid_fd, pid_str, strlen(pid_str), 0) != (ssize_t)strlen(pid_str) ||
        ftruncate(pid_fd, (off_t)strlen(pid_str)) < 0) {
        hub_log_warning("Failed to write PID\n");
    }
    state.pid_fd = pid_fd;

    /* The config password must be in place BEFORE the load: hub_config_load()
     * rewrites the file itself when it dedups or migrates records (passwordless
     * migration drops every password on the first start), and that write reads
     * state.config_pass — unset, it would re-encrypt the config under an empty
     * password and lock the hub out on the next start. */
    hub_set_config_pass(&state, _hub_plain_pass);
    /* The kept copy is in place: the load reads it (it never writes
     * config_pass), and this one goes now. */
    pass_exit(_hub_plain_pass, 0);
    if (!hub_config_load(&state, state.config_pass)) {
        printf("Config load failed. Run -setup.\n");
        if (log_fp) fprintf(log_fp, "Config load failed.\n");
        if (term_fd >= 0) {
            static const char msg[] = "irchub: cannot load " HUB_CONFIG_FILE
                                      ": wrong password, or a config this build cannot read "
                                      "(see the log)\n";
            (void)!write(term_fd, msg, sizeof(msg) - 1);
            close(term_fd);
        }
        return state_exit(&state, 1, true);
    }
    if (term_fd >= 0) close(term_fd);
    hub_uhist_boot(&state);
    hub_plan_boot(&state);
    hub_p2_init(&state); /* bumps the boot counter: after the config gave us our uuid */

    /* Ensure next_lamport_seq is above the time-based floor even on first
     * boot (when no lamport_seq key exists in config).  The config loader
     * sets it if the key is present; this covers the first-boot case. */
    {
        uint64_t time_floor = ((uint64_t)time(NULL)) << 10;
        if (state.next_lamport_seq < time_floor)
            state.next_lamport_seq = time_floor;
    }

    // Set default bind_ip if not configured
    if (!state.bind_ip[0]) {
        usnprintf(state.bind_ip, sizeof(state.bind_ip), "127.0.0.1");
    }

    if (!state.hub_keys_loaded) {
        hub_log_error("[HUB] No Curve25519 keypair in config. Re-run -setup.\n");
        return state_exit(&state, 1, true);
    }
    hub_netid_start(&state); /* 2.5.5: network id + this hub's own key in the set */
    if (state.net_join[0])
        hub_log_info("[NET] set up to join network %.8s: it links to its configured hub, "
                     "then takes the network's id, admins and config; no console login "
                     "until then\n", state.net_join);

    /* Per-hub independent keypairs (no shared-keypair mesh).
     * Peers without a registered pubkey are refused at handshake time —
     * the operator must add each peer with its own pubkey via the console. */
    {
        int peerless = 0;
        for (int i = 0; i < state.peer_count; i++)
            if (!state.peers[i].has_pubkey) peerless++;
        if (peerless > 0) {
            hub_log_warning("[HUB] %d linked hub(s) lack a Curve25519 pubkey and "
                    "will be refused on connect. Re-add them with the key ./irchub -id "
                    "prints on that hub (console: hub add / hub set <hub> key).\n",
                    peerless);
        }
    }

    hub_log_info("[HUB] Started on port %d (PID: %d)\n", state.port, getpid());

    /* 2.5.5 H4: bind_ip picks the family.  An IPv4 literal (0.0.0.0 = every
     * IPv4 address) listens AF_INET as before; an IPv6 literal listens
     * AF_INET6, "::" dual-stack (hub_listen_v6only).  An empty or invalid
     * bind_ip falls back to 0.0.0.0 as before. */
    struct sockaddr_storage addr;
    socklen_t addr_len = 0;
    int listen_fam = 0;
    if (state.bind_ip[0] && strcmp(state.bind_ip, "0.0.0.0") != 0) {
        listen_fam = hub_sockaddr_from_ip(state.bind_ip, state.port, &addr, &addr_len);
        char hp[HUB_HOSTPORT_MAX];
        hub_hostport_format(hp, sizeof(hp), state.bind_ip, state.port);
        if (!listen_fam)
            hub_log_warning("[HUB] Invalid bind_ip: %s, using 0.0.0.0\n", state.bind_ip);
        else if (hub_ip_is_wild(state.bind_ip))
            hub_log_info("[HUB] Binding to %s (all interfaces, IPv4 and IPv6)\n", hp);
        else
            hub_log_info("[HUB] Binding to %s\n", hp);
    } else {
        hub_log_info("[HUB] Binding to 0.0.0.0:%d (all interfaces)\n", state.port);
    }
    if (!listen_fam)
        listen_fam = hub_sockaddr_from_ip("0.0.0.0", state.port, &addr, &addr_len);

    int opt = 1;
    state.listen_fd = socket(listen_fam, SOCK_STREAM, 0);
    int bind_err = 0;
    if (state.listen_fd >= 0) {
        setsockopt(state.listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        if (!hub_listen_v6only(state.listen_fd, listen_fam, state.bind_ip))
            hub_log_warning("[HUB] Cannot set IPV6_V6ONLY on the listener: %s\n",
                            strerror(errno));
        if (bind(state.listen_fd, (struct sockaddr*)&addr, addr_len) < 0) bind_err = errno;
    } else {
        bind_err = errno;
    }
    /* 2.5.5 H4: "::" on a host with IPv6 turned off (no AF_INET6, or no IPv6
     * address at all) listens on every IPv4 address instead, as 0.0.0.0. */
    if (bind_err && listen_fam == AF_INET6 && hub_ip_is_wild(state.bind_ip) &&
        (bind_err == EAFNOSUPPORT || bind_err == EADDRNOTAVAIL)) {
        hub_log_warning("[HUB] IPv6 is off on this host (%s): listening on 0.0.0.0:%d, IPv4 "
                        "only\n", strerror(bind_err), state.port);
        if (state.listen_fd >= 0) close(state.listen_fd);
        listen_fam = hub_sockaddr_from_ip("0.0.0.0", state.port, &addr, &addr_len);
        state.listen_fd = socket(listen_fam, SOCK_STREAM, 0);
        bind_err = state.listen_fd < 0 ? errno : 0;
        if (state.listen_fd >= 0) {
            setsockopt(state.listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
            if (bind(state.listen_fd, (struct sockaddr*)&addr, addr_len) < 0) bind_err = errno;
        }
    }
    if (state.listen_fd < 0) {
        hub_log_error("[HUB] Cannot open the listening socket: %s\n", strerror(bind_err));
        return state_exit(&state, 1, true);
    }
    if (bind_err) {
        hub_log_error("[HUB] Bind failed\n");
        return state_exit(&state, 1, true);
    }

    /* As the Rust hub: a listen() that fails is a bind that failed (2.5.5). */
    if (listen(state.listen_fd, 10) < 0) {
        hub_log_error("[HUB] Bind failed\n");
        return state_exit(&state, 1, true);
    }
    /* HM-5: non-blocking, so an accept() after a connection that was reset
     * between select and accept (BSD kernels drop it) cannot block the loop. */
    (void)fcntl(state.listen_fd, F_SETFL, fcntl(state.listen_fd, F_GETFL, 0) | O_NONBLOCK);
    {
        /* the address actually bound, in canonical text (listen_ip) */
        uint8_t la[16] = {0};
        if (listen_fam == AF_INET)
            memcpy(la, &((const struct sockaddr_in *)(const void *)&addr)->sin_addr, 4);
        else
            memcpy(la, &((const struct sockaddr_in6 *)(const void *)&addr)->sin6_addr, 16);
        if (hub_ip_format(listen_fam, la, state.listen_ip, sizeof(state.listen_ip)) < 0)
            state.listen_ip[0] = '\0';
    }
    state.listen_port = state.port;

    /* 2.5.5 H4: bind_ip6 = a second listener, IPv6 only, beside an IPv4
     * bind_ip (one IPv4 and one IPv6 address of a host with several).  It is
     * an extra: a failure is logged and the hub runs on bind_ip alone. */
    state.listen_fd6 = -1;
    state.listen_ip6[0] = '\0';
    if (state.bind_ip6[0] && listen_fam != AF_INET) {
        hub_log_warning("[HUB] bind_ip6 %s ignored: bind_ip is IPv6 already\n", state.bind_ip6);
    } else if (state.bind_ip6[0]) {
        struct sockaddr_storage a6;
        socklen_t l6 = 0;
        char hp6[HUB_HOSTPORT_MAX];
        hub_hostport_format(hp6, sizeof(hp6), state.bind_ip6, state.port);
        int fd6 = hub_sockaddr_from_ip(state.bind_ip6, state.port, &a6, &l6) == AF_INET6
                      ? socket(AF_INET6, SOCK_STREAM, 0) : -1;
        int only = 1;
        if (fd6 >= 0 &&
            (setsockopt(fd6, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0 ||
             setsockopt(fd6, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof(only)) < 0 ||
             bind(fd6, (struct sockaddr *)&a6, l6) < 0 || listen(fd6, 10) < 0)) {
            hub_log_warning("[HUB] Cannot listen on %s too: %s (IPv4 only)\n", hp6,
                            strerror(errno));
            close(fd6);
            fd6 = -1;
        } else if (fd6 < 0) {
            hub_log_warning("[HUB] Cannot listen on %s too: not an IPv6 address of this host "
                            "(IPv4 only)\n", hp6);
        }
        if (fd6 >= 0) {
            (void)fcntl(fd6, F_SETFL, fcntl(fd6, F_GETFL, 0) | O_NONBLOCK);   /* HM-5 */
            state.listen_fd6 = fd6;
            uint8_t la6[16];
            memcpy(la6, &((const struct sockaddr_in6 *)(const void *)&a6)->sin6_addr, 16);
            if (hub_ip_format(AF_INET6, la6, state.listen_ip6, sizeof(state.listen_ip6)) < 0)
                state.listen_ip6[0] = '\0';
            hub_log_info("[HUB] Also listening on %s (IPv6)\n", hp6);
        }
    }

    /* The SSH admin console (docs/console.md) shares this port: its thread
     * starts before the first accept.  A hub whose console cannot start
     * still serves its bots and peers, but no admin can reach it. */
    if (!hub_console_start(&state))
        hub_log_error("[CONSOLE] SSH console unavailable — no admin access to "
                      "this hub until it restarts\n");

    while (state.running && !g_hub_stop_signal) {
        hub_check_peers(&state);
        hub_maintenance(&state);

        fd_set read_fds, write_fds;
        FD_ZERO(&read_fds);
        FD_ZERO(&write_fds);
        FD_SET(state.listen_fd, &read_fds);
        int max_fd = state.listen_fd;
        if (state.listen_fd6 >= 0) {
            FD_SET(state.listen_fd6, &read_fds);
            if (state.listen_fd6 > max_fd) max_fd = state.listen_fd6;
        }
        if (state.console_ctl_fd >= 0) {
            FD_SET(state.console_ctl_fd, &read_fds);
            if (state.console_ctl_fd > max_fd) max_fd = state.console_ctl_fd;
        }
        bool sniffing = false;
        struct timeval loop_tv;
        gettimeofday(&loop_tv, NULL);
        const time_t loop_now = loop_tv.tv_sec;

        for (int i = 0; i < state.client_count; i++) {
            hub_client_t *c = state.clients[i];
            if (c->fd > 0) {
                /* A dial in flight: only its writability (hub_finish_dials). */
                if (c->dialing) {
                    FD_SET(c->fd, &write_fds);
                    if (c->fd > max_fd) max_fd = c->fd;
                    continue;
                }
                /* Not read until its first bytes are known (see below). */
                if (c->sniff_pending) {
                    sniffing = true;
                    if (c->fd > max_fd) max_fd = c->fd;
                    continue;
                }
                FD_SET(c->fd, &read_fds);
                /* Only watch writability if the per-peer queue or in-flight
                 * cipher buffer has bytes pending. Otherwise select() would
                 * spin returning writable for every idle socket and waste
                 * CPU — exactly the failure mode docs/cpu.md warned about. */
                if (peer_wants_write_now(c, loop_now)) {
                    FD_SET(c->fd, &write_fds);
                }
                if (c->fd > max_fd) {
                    max_fd = c->fd;
                }
            }
        }

        /* Short timeout (250 ms) so the drain loop and maintenance ticks
         * don't stall when nothing is happening. Existing 1-second timeout
         * was acceptable when there was no outbound queue to service; with
         * queues we want to revisit drain opportunities promptly without
         * busy-waiting. */
        struct timeval tv = {0, 250 * 1000};
        /* Frames already read but not yet handled (the pump's 8-per-call
         * cap): poll instead of sleeping, so they are handled this pass. */
        for (int i = 0; i < state.client_count; i++) {
            if (hub_client_has_buffered_frame(state.clients[i])) {
                tv.tv_usec = 0;
                break;
            }
        }
        if (sniffing && tv.tv_usec > 10 * 1000) tv.tv_usec = 10 * 1000;
        {
            /* data held back for the per-second budget is not watched for
             * writability (see peer_wants_write_now): wake as the second turns */
            long wake = hub_budget_wake_us(&state, loop_now, (long)loop_tv.tv_usec);
            if (wake > 0 && wake < (long)tv.tv_usec) tv.tv_usec = wake;
        }
        int nsel = select(max_fd + 1, &read_fds, &write_fds, NULL, &tv);
        int sel_errno = errno;
        /* the clock may have been set while we waited: move the stamps before a
         * frame read now writes a new one, or that one would be moved twice */
        hub_clock_rebase(&state, time(NULL));
        errno = sel_errno;
        if (nsel < 0) {
            if (errno != EINTR) {
                /* HM-11: a persistent EBADF/EINVAL must not hot-spin */
                static bool select_logged = false;
                if (!select_logged) {
                    select_logged = true;
                    hub_log_error("[HUB] select failed: %s\n", strerror(errno));
                }
                struct timespec back = {0, 100 * 1000 * 1000};
                nanosleep(&back, NULL);
            }
            continue;
        }

        /* Dials whose connect() finished (or timed out) first: a finished
         * one is a peer whose handshake goes out now. */
        hub_finish_dials(&state, &write_fds);

        /* ---- Drain writable peers FIRST.  This keeps URGENT op-flow
         * traffic prompt and prevents queues from accumulating across the
         * read pass (which can itself enqueue more outbound traffic). ---- */
        for (int i = 0; i < state.client_count; i++) {
            hub_client_t *c = state.clients[i];
            if (c->fd > 0 && fd_isset(c->fd, &write_fds)) {
                peer_drain_writable(&state, c);
            }
        }

        for (int li = 0; li < 2; li++) {
          int lfd = li ? state.listen_fd6 : state.listen_fd;
          if (lfd < 0 || !fd_isset(lfd, &read_fds)) continue;
            /* 2.5.5 H4: either family; a v4-mapped client is IPv4 from here
             * on (ACLs, rate limits, logs, roster ip). */
            struct sockaddr_storage ca;
            socklen_t len = sizeof(ca);
            memset(&ca, 0, sizeof(ca));
            int new_fd = accept(lfd, (struct sockaddr*)&ca, &len);

            if (new_fd >= 0) {
                char incoming_ip[64];
                bool have_ip = hub_sockaddr_ip(&ca, incoming_ip, sizeof(incoming_ip)) != 0;

                if (!have_ip) {
                    /* not AF_INET / AF_INET6: nothing to match or limit by */
                    hub_log_warning("[HUB] Connection with an unknown address family %d "
                                    "rejected\n", (int)ca.ss_family);
                    close(new_fd);
                } else if (!check_ip_access_lists(&state, incoming_ip)) {
                    // Check access lists first
                    hub_log_warning("[HUB] Connection from %s rejected (access control)\n", incoming_ip);
                    close(new_fd);
                } else if (!hub_startup_admit(&state, incoming_ip)) {
                    close(new_fd);   /* logged inside, at most once a minute */
                } else if (!is_ip_allowed(&state, incoming_ip)) {
                    close(new_fd);   /* logged inside (a block: at its start and end) */
                } else if (state.client_count < MAX_CLIENTS) {
                    hub_client_t *c = calloc(1, sizeof(hub_client_t));
                    /* D2: unauthenticated clients get a small buffer; it is
                     * grown to MAX_BUFFER once the handshake completes. */
                    if (c && hub_client_alloc_buffers(c, PREAUTH_BUF_SIZE)) {
                        c->fd = new_fd;
                        c->conn_serial = hub_next_conn_serial();
                        usnprintf(c->ip, sizeof(c->ip), "%s", incoming_ip);
                        c->last_seen = time(NULL);
                        c->connected_at = c->last_seen;  /* D4: pre-auth clock */
                        c->inbound = true;
                        c->last_pong_sent = 0;
                        /* First bytes decide: "SSH-" goes to the console. */
                        c->sniff_pending = true;
                        {
                            struct timeval snow;
                            gettimeofday(&snow, NULL);
                            c->sniff_deadline_ms = (long long)snow.tv_sec * 1000 +
                                                   snow.tv_usec / 1000 + CONSOLE_SNIFF_MS;
                        }
                        state.clients[state.client_count++] = c;

                        increment_active_connections(&state, c->ip);
                        c->conn_counted = true;

                        hub_log_info("[HUB] Incoming connect: %s\n", c->ip);
                    } else {
                        free(c);
                        close(new_fd);
                    }
                } else {
                    close(new_fd);
                }
            }
        }

        if (state.console_ctl_fd >= 0 && fd_isset(state.console_ctl_fd, &read_fds))
            hub_console_ctl_read(&state);

        /* First-bytes sniff.  Bot and peer frames start with a 4-byte length;
         * "SSH-" read as one is ~1.4 GB, never valid, so the split is exact.
         * The bytes are only peeked: the console gets the stream untouched. */
        if (sniffing) {
            struct timeval snow;
            gettimeofday(&snow, NULL);
            long long now_ms = (long long)snow.tv_sec * 1000 + snow.tv_usec / 1000;
            for (int i = 0; i < state.client_count; i++) {
                hub_client_t *c = state.clients[i];
                if (!c->sniff_pending || c->fd <= 0) continue;
                unsigned char head[4];
                ssize_t n = recv(c->fd, head, sizeof(head), MSG_PEEK | MSG_DONTWAIT);
                if (n == 4) {
                    c->sniff_pending = false;
                    if (memcmp(head, "SSH-", 4) == 0) {
                        hub_console_handoff(&state, c);
                        i--;
                    }
                } else if (n == 0 ||
                           (n < 0 && !IO_WOULD_BLOCK(errno) && errno != EINTR)) {
                    hub_disconnect_client(&state, c);
                    i--;
                } else if (now_ms >= c->sniff_deadline_ms) {
                    c->sniff_pending = false;   /* bot/peer protocol from here */
                }
            }
        }

        for (int i = 0; i < state.client_count; i++) {
            hub_client_t *c = state.clients[i];
            
            if (c->fd <= 0 || c->sniff_pending) continue;

            if (fd_isset(c->fd, &read_fds)) {
                /* Frames are consumed by moving recv_off; the buffer is
                 * compacted only once it has no room left to read into. */
                if (c->recv_off > 0 && c->recv_len == c->recv_cap) {
                    memmove(c->recv_buf, c->recv_buf + c->recv_off,
                            (size_t)(c->recv_len - c->recv_off));
                    c->recv_len -= c->recv_off;
                    c->recv_off = 0;
                }
                int space = c->recv_cap - c->recv_len;  /* D2: per-client cap */

                if (space > 0) {
                    int n = (int)read(c->fd, c->recv_buf + c->recv_len, (size_t)space);

                    if (n <= 0) {
                        hub_disconnect_client(&state, c);
                        i--;
                        continue;
                    }
                    c->last_seen = time(NULL);
                    c->recv_len += n;
                } else if (!hub_client_has_buffered_frame(c)) {
                    /* Full buffer and no whole frame in it: cannot happen
                     * with a valid length prefix, so the stream is bad. */
                    hub_log_warning("[HUB] Buffer overflow %s\n", c->ip);
                    hub_disconnect_client(&state, c);
                    i--;
                    continue;
                }
                /* A full buffer that still holds whole frames is not an
                 * overflow: handle them and read the rest next pass. */
                if (!hub_handle_client_data(&state, c)) {
                    i--;
                }
            } else if (hub_client_has_buffered_frame(c)) {
                /* Nothing new on the socket, but frames left over from an
                 * earlier read: without this they wait for the sender's next
                 * packet (a burst of peer records took minutes). */
                if (!hub_handle_client_data(&state, c)) {
                    i--;
                }
            }
        }

        /* Events and log lines for the SSH consoles. */
        hub_console_tick(&state);
    }
    
    /* Shutdown.  The locked pid file is what says "this hub is running" (to
     * tooling, and to a second copy's single-instance check), so it goes
     * last: first the port and every link close and acknowledged changes
     * still inside the write debounce reach the config, then the file is
     * unlinked while still locked, then the lock is released.  Dropping it
     * first let an immediate restart find the port still bound. */
    hub_log_info("[HUB] Shutting down (signal %d).\n", (int)g_hub_stop_signal);
    if (state.listen_fd6 >= 0) {
        close(state.listen_fd6);
        state.listen_fd6 = -1;
    }
    if (state.listen_fd >= 0) {
        close(state.listen_fd);
        state.listen_fd = -1;
    }
    while (state.client_count > 0)
        hub_disconnect_client(&state, state.clients[state.client_count - 1]);
    hub_console_stop(&state);
    /* 2.5.6: the ACL hits are only ever written here or with a config write
     * made for something else: a hit never writes the file by itself. */
    if (state.acl_hits_dirty) state.config_dirty = true;
    int exit_rc = 0;
    if (state.config_dirty) {
        if (hub_config_write(&state)) {
            state.config_dirty = false;
        } else {
            hub_log_error("[HUB] The last config change could not be saved at shutdown\n");
            exit_rc = 1;
        }
    }

    secure_wipe(state.hub_ed25519_priv, 32);
    secure_wipe(state.hub_x25519_priv,  32);
    OPENSSL_cleanse(state.config_pass,   sizeof(state.config_pass));
    hub_config_key_forget(&state);
    munlock(state.config_pass, sizeof(state.config_pass));

    unlink(HUB_PID_FILE);
    if (state.pid_fd >= 0) {
        close(state.pid_fd);
        state.pid_fd = -1;
    }
    if (log_fp) {
        fclose(log_fp);
        log_fp = NULL;
    }

    return exit_rc;
}
