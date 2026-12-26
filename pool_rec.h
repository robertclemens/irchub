/* pool_rec.h — server pool records N|, S| and R| (2.5.4).
 *
 * Byte-identical in irchub and ircbot (like cfg_delta.[ch] and
 * glob_overlap.[ch]).  Plan: irchub/docs/plans/2026-10-29_server_pool_plan.md
 * §3.  Pure apart from SHA-256 (OpenSSL EVP): no I/O, no globals.
 *
 * Stored value (the line minus its "N|"/"S|" tag and its trailing |<ts>):
 *   N: <net_id>|<label>|<name>|<aliases csv>|<split_wait min>|<pace_gap s>|<add|del>
 *   S: <uuid>|<net_id>|<host>|<port>|<weight>|<max>|<state>|<seen>|<add|del>
 *   R: <gen 8 hex>|<slot>|<slots>|<pace_gap s>|<uuid>,<uuid>,...
 *      slot (0-based) of slots = the bots of one origin with this first
 *      server; with slots > 1 a dial waits for a second t where
 *      t % (slots * pace_gap) == slot * pace_gap (one host, one clock);
 *      no uuids = no current candidates; U distinguishes placed from unplaced
 *      a bot's server order, computed by the hubs (never stored on a hub,
 *      cached by the bot; server order plan 2026-11-24)
 *   I: <hub-seen ip>|<its fcrdns name|->|<irc src ip|->|<its fcrdns name|->|
 *      <hub public ip|->|<its fcrdns name|->
 *      (2.5.7 PL-2) the addresses this bot's hub knows for it, outside IRC:
 *      the ip its hub link comes from (the hub's public ip for a loopback
 *      link), the source it dials IRC from (CMD_BOT_IRC_SRC), and the hub's
 *      public ip when the link comes from a private or link-local address
 *      (pool_ip_private: a bot on the hub's LAN behind its NAT), each with
 *      its forward-confirmed reverse DNS name; computed per hub link, in
 *      that link's payload only, never stored (hub) or saved (bot); stamp 0
 *   U: <1 unplaced|0 placed> (2.5.7 HP-1) why an empty R| order is empty:
 *      1 = no server has room under maxperhost, 0 = placed, every server of
 *      its order full of its host for now (a seat frees later); stamp 0
 *
 * An S| uuid is derived, never chosen: the first 16 bytes of
 * SHA-256(<net_id> "|" <key>) with the RFC 9562 version-8 / variant bits set,
 * where <key> = lower(host without one trailing '.') ":" port.  Every entry
 * has an explicit port (1..65535): one typed without gets POOL_DEFAULT_PORT,
 * so "host" and "host:6667" are one entry.  The same server added on any hub or bot is the same record, and a
 * value whose uuid does not match its own net_id/host/port is refused.
 *
 *   J: <uuid>|<verify|noverify|off>|<admin|auto>|<add|del>   (2.5.7, stamp ts)
 *      the TLS setting of the S| entry <uuid>: its own record, so S| stays
 *      byte for byte what 2.5.6 parses.  Any port.  `admin`: typed by an
 *      admin; `auto`: decided by the hubs from the bots' certificate checks
 *      (hub_pool.c), always stamped POOL_AUTO_TS so any admin record wins
 *      after a split, and between two automatic ones verify beats noverify
 *      (the byte-wise greater value wins a stamp tie, "verify" > "noverify").
 *      A server with no J record was added before 2.5.7: on 6697 it is
 *      "checking" (TLS, any certificate, the result reported), else off. */
#ifndef POOL_REC_H
#define POOL_REC_H

#include <stdbool.h>
#include <stddef.h>

#define POOL_NET_ID_MAX      16   /* [a-z0-9-], immutable                 */
#define POOL_NET_LABEL_MAX   32
#define POOL_NET_NAME_MAX    64   /* a NETWORK= value                     */
#define POOL_NET_ALIASES     8    /* aliases per network                  */
#define POOL_NET_ALIASES_MAX (POOL_NET_ALIASES * (POOL_NET_NAME_MAX + 1))
#define POOL_SPLIT_WAIT_MAX  1440 /* minutes                              */
#define POOL_PACE_GAP_DEFAULT 15  /* s between two dials of one server     */
#define POOL_PACE_GAP_MAX    600  /* s; 0 = no pacing                     */
#define POOL_ORDER_MAX       64   /* servers in one R| order              */
#define POOL_ORDER_SLOTS_MAX 1000 /* bots in one slot group               */
#define POOL_HOST_MAX        253
#define POOL_WEIGHT_MAX      100
#define POOL_MAX_MAX         100  /* soft cap on bots per entry; 0 = none */
#define POOL_UUID_LEN        36
#define POOL_DEFAULT_NET     "main"
#define POOL_DEFAULT_PORT    6667

/* One serialized line each at its caps: tag + fields + op + 20-digit stamp +
 * separators + newline, rounded up. */
#define POOL_N_LINE_MAX \
  (2 + POOL_NET_ID_MAX + POOL_NET_LABEL_MAX + POOL_NET_NAME_MAX + \
   POOL_NET_ALIASES_MAX + 4 + 3 + 3 + 20 + 16)
#define POOL_S_LINE_MAX \
  (2 + POOL_UUID_LEN + POOL_NET_ID_MAX + POOL_HOST_MAX + 5 + 3 + 4 + 8 + \
   POOL_NET_NAME_MAX + 3 + 20 + 16)
#define POOL_R_LINE_MAX \
  (2 + 8 + 4 + 4 + 3 + 4 + POOL_ORDER_MAX * (POOL_UUID_LEN + 1) + 20 + 16)
/* I| (2.5.7 PL-2): an IP literal's text (INET6_ADDRSTRLEN) and a DNS name. */
#define POOL_IP_TEXT_MAX     46
#define POOL_DNS_NAME_MAX    253
#define POOL_I_LINE_MAX \
  (2 + 3 * (POOL_IP_TEXT_MAX + 1 + POOL_DNS_NAME_MAX + 1) + 20 + 16)
#define POOL_U_LINE_MAX      (2 + 1 + 1 + 20 + 16)
/* J| (2.5.7): tag + uuid + mode + by + op + separators + stamp, rounded up. */
#define POOL_J_LINE_MAX      (2 + POOL_UUID_LEN + 1 + 8 + 1 + 5 + 1 + 3 + 1 + 20 + 16)
#define POOL_AUTO_TS         1    /* the oldest stamp: any admin record is newer */
#define POOL_TLS_DEFAULT_PORT 6697 /* a server with no J| on this port is "checking" */
/* What I| and U| add to a bot's payload (one each). */
#define POOL_IU_LINES_MAX    (POOL_I_LINE_MAX + POOL_U_LINE_MAX)

typedef enum { POOL_OK = 0, POOL_WRONGNET, POOL_DISABLED } pool_state_t;

/* The TLS setting of a server (J|).  Values are ordered loosest first. */
typedef enum { POOL_TLS_OFF = 0, POOL_TLS_NOVERIFY, POOL_TLS_VERIFY } pool_tlsmode_t;

typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  pool_tlsmode_t mode;
  bool by_auto;            /* decided by the hubs, not typed by an admin */
  bool deleted;
} pool_tls_t;

typedef struct {
  char net_id[POOL_NET_ID_MAX + 1];
  char label[POOL_NET_LABEL_MAX + 1];
  char name[POOL_NET_NAME_MAX + 1];
  char aliases[POOL_NET_ALIASES_MAX + 1];
  int split_wait;
  int pace_gap;              /* 0..POOL_PACE_GAP_MAX           */
  bool deleted;
} pool_net_t;

typedef struct {
  char uuid[POOL_UUID_LEN + 1];
  char net_id[POOL_NET_ID_MAX + 1];
  char host[POOL_HOST_MAX + 1];
  int port;                /* 1..65535                       */
  int weight;              /* 1..POOL_WEIGHT_MAX             */
  int max;                 /* 0..POOL_MAX_MAX, 0 = none      */
  pool_state_t state;
  char seen[POOL_NET_NAME_MAX + 1]; /* NETWORK= that flagged it */
  bool deleted;
} pool_srv_t;

typedef struct {
  unsigned int gen;        /* FNV-1a 32 of the rest of the value          */
  int slot;                /* 0..slots-1                                 */
  int slots;               /* 1..POOL_ORDER_SLOTS_MAX                    */
  int gap;                 /* the network's pace gap                     */
  int n;                   /* 0..POOL_ORDER_MAX (0 = no current candidates)           */
  char ids[POOL_ORDER_MAX][POOL_UUID_LEN + 1];
} pool_order_t;

/* I| (2.5.7 PL-2).  "" = none (a '-' on the wire); ip is never empty. */
typedef struct {
  char ip[POOL_IP_TEXT_MAX];            /* hub-seen ip                     */
  char ip_name[POOL_DNS_NAME_MAX + 1];  /* its fcrdns name                 */
  char src[POOL_IP_TEXT_MAX];           /* the IRC source (vhost) ip       */
  char src_name[POOL_DNS_NAME_MAX + 1]; /* its fcrdns name                 */
  char pub[POOL_IP_TEXT_MAX];           /* hub public ip (private ip only) */
  char pub_name[POOL_DNS_NAME_MAX + 1]; /* its fcrdns name                 */
} pool_addr_t;

/* J| values (see the top).  parse: false on any shape error or a uuid that
 * is not 36 lower-case hex-and-dash characters; `out` may be NULL.  format
 * returns the length or -1. */
bool pool_tls_parse(const char *value, pool_tls_t *out);
int pool_tls_format(const pool_tls_t *t, char *buf, size_t cap);
const char *pool_tls_mode_name(pool_tlsmode_t m);
bool pool_tls_mode_parse(const char *s, pool_tlsmode_t *out);
/* Is `s` shaped like a pool uuid (8-4-4-4-12 lower-case hex)? */
bool pool_uuid_shape(const char *s);

/* The bot's certificate-check reports (CMD_SERVER_REPORT, 2.5.7).  The frame
 * is the 2.5.6 one, <uuid>|<kind>|<network>|<detail>, with a kind a 2.5.6 hub
 * does not know (it reads the shape, then ignores the kind):
 *   tlsok     the certificate verified             (detail empty)
 *   tlsbad    a real certificate failure           (detail: reason[; names: n n])
 *   tlsnoca   no CA certificates on this host      (detail: reason)
 *   tlserr    the handshake failed for another reason (detail: reason)
 *   tlsneeds  a plain connection got a TLS alert: this port expects TLS
 * network is always empty.  The detail is printable ASCII, no '|', at most
 * POOL_TLS_DETAIL_MAX bytes.  All of it is untrusted: pool_tls_detail_parse
 * cuts and cleans what it takes. */
#define POOL_TLS_REASON_MAX  120
#define POOL_TLS_NAMES_MAX   120
#define POOL_TLS_NAME_MAX    64
#define POOL_TLS_DETAIL_MAX  (POOL_TLS_REASON_MAX + 9 + POOL_TLS_NAMES_MAX)
bool pool_tls_kind_ok(const char *kind);
/* Printable ASCII only (other bytes become '?'), '|' and ',' dropped to ' ',
 * at most cap-1 bytes; returns the length. */
size_t pool_tls_clean(const char *in, char *out, size_t cap);
/* A name list: names of [A-Za-z0-9.*_:-] (at most POOL_TLS_NAME_MAX each),
 * single-space separated; anything else in `in` is a separator.  Returns the
 * length.  cap is at least POOL_TLS_NAMES_MAX + 1. */
size_t pool_tls_clean_names(const char *in, char *out, size_t cap);
/* detail <- reason ["; names: " names]; its length, or -1. */
int pool_tls_detail_format(const char *reason, const char *names, char *out, size_t cap);
/* The reverse, cleaned; either out may be NULL. */
void pool_tls_detail_parse(const char *detail, char *reason, size_t rcap, char *names,
                           size_t ncap);

/* A net_id: 1..POOL_NET_ID_MAX of [a-z0-9-]. */
bool pool_net_id_ok(const char *s);
/* A host: 1..POOL_HOST_MAX of [A-Za-z0-9.-] not starting with '-', or a
 * bracketed IPv6 literal [hex:.]. */
bool pool_host_ok(const char *s);
/* pool_host_ok plus: a bracketed host must hold a real IPv6 address (admin entry). */
bool pool_host_dialable(const char *s);
/* A NETWORK= value: 1..POOL_NET_NAME_MAX printable ASCII, no '|' or ','. */
bool pool_net_name_ok(const char *s);

/* The derived uuid for (net_id, host, port) into out[POOL_UUID_LEN + 1].
 * False on a bad net_id/host or a port outside 1..65535. */
bool pool_srv_uuid(const char *net_id, const char *host, int port, char *out);

/* Parse a stored value (see top).  False on any shape, cap or charset
 * error, or (S) a uuid that is not the derived one.  `out` may be NULL. */
bool pool_net_parse(const char *value, pool_net_t *out);
bool pool_srv_parse(const char *value, pool_srv_t *out);

/* Format a stored value (no tag, no stamp).  Returns the length, or -1 if it
 * did not fit or the record is invalid. */
int pool_net_format(const pool_net_t *n, char *buf, size_t cap);
int pool_srv_format(const pool_srv_t *s, char *buf, size_t cap);

/* R| values.  Format fills o->gen from the rest and returns the length or
 * -1; parse refuses a gen that does not match and a repeated or malformed id.
 * An empty order (no ids) is valid: U| says why it is empty.  `out` may be NULL. */
int pool_order_format(pool_order_t *o, char *buf, size_t cap);
bool pool_order_parse(const char *value, pool_order_t *out);

/* An IPv4 or IPv6 literal (inet_pton, never DNS), < POOL_IP_TEXT_MAX. */
bool pool_ip_ok(const char *s);
/* A DNS host name: LDH labels of 1-63 bytes ('-' never first or last), at
 * most POOL_DNS_NAME_MAX bytes, no trailing dot, at least one dot or the
 * single label "localhost", a last label not all digits. */
bool pool_dns_name_ok(const char *s);
/* Two IP literals name one address (an IPv4-mapped IPv6 one = its IPv4). */
bool pool_ip_same(const char *a, const char *b);
/* PL-2: a private or link-local IP literal (IPv4 10/8, 172.16/12,
 * 192.168/16, 100.64/10, 169.254/16; IPv6 fc00::/7, fe80::/10; the
 * IPv4-mapped forms too).  Loopback is not (the hub handles it apart). */
bool pool_ip_private(const char *s);

/* I| values.  Format writes "<ip>|<name|->|<src|->|<name|->|<pub|->|<name|->"
 * (no tag, no stamp) and returns the length, or -1 on a bad field or no
 * room; a name that is not pool_dns_name_ok goes out as '-'.  Parse refuses
 * any shape, length or charset error.  `out` may be NULL. */
int pool_addr_format(const pool_addr_t *a, char *buf, size_t cap);
bool pool_addr_parse(const char *value, pool_addr_t *out);
/* U| values: "1" (unplaced) or "0" (placed).  False on anything else. */
bool pool_unplaced_parse(const char *value, bool *unplaced);

/* PL-2: is `host` (the host part of an ident@host a peer sees us as) one of
 * the I| addresses or names (hub-seen, IRC source, hub public), or the bot's
 * own vhost ip (`vhost`, "" or NULL
 * = none; used only when it is an IP literal)?  IPs compare as addresses,
 * names ASCII case-insensitively; a host that is neither an IP literal nor
 * a DNS name (a cloak, '?') never matches. */
bool pool_addr_host_matches(const pool_addr_t *a, const char *vhost, const char *host);

/* ASCII case-insensitive match of `network` against a network's name and
 * aliases.  An empty name matches nothing (the caller decides "not learned"). */
bool pool_net_matches(const pool_net_t *n, const char *network);

/* The text of a state, and back.  pool_state_parse false if unknown. */
const char *pool_state_name(pool_state_t s);
bool pool_state_parse(const char *s, pool_state_t *out);

/* Split "host[:port]" or "[v6][:port]" as typed by an admin; a missing port
 * is POOL_DEFAULT_PORT.  False on a bad host or port. */
bool pool_hostport_parse(const char *in, char *host, size_t hcap, int *port);

#endif /* POOL_REC_H */
