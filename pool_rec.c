/* pool_rec.c — server pool records N|, S| and R| (2.5.4).  See pool_rec.h.
 * Byte-identical in irchub and ircbot. */
#include "pool_rec.h"
#include "utf8_cut.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define POOL_FIELDS_MAX 9

static char afold(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

/* Split `value` into exactly `want` '|'-separated fields in scratch `buf`. */
static bool split_fields(const char *value, int want, char *buf, size_t cap,
                         char *f[POOL_FIELDS_MAX]) {
  size_t n = strlen(value);
  if (want > POOL_FIELDS_MAX || n >= cap) return false;
  memcpy(buf, value, n + 1);
  int k = 0;
  char *p = buf;
  f[k++] = p;
  for (; *p; p++) {
    if (*p != '|') continue;
    if (k == want) return false;
    *p = '\0';
    f[k++] = p + 1;
  }
  return k == want;
}

/* A decimal 0..hi with no sign, no leading zero (except "0"), ≤ 5 digits. */
static bool num_ok(const char *s, int hi, int *out) {
  size_t n = strlen(s);
  if (n == 0 || n > 5 || (n > 1 && s[0] == '0')) return false;
  int v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (s[i] - '0');
  }
  if (v > hi) return false;
  if (out) *out = v;
  return true;
}

static bool op_parse(const char *s, bool *deleted) {
  if (strcmp(s, "add") == 0) { *deleted = false; return true; }
  if (strcmp(s, "del") == 0) { *deleted = true; return true; }
  return false;
}

bool pool_net_id_ok(const char *s) {
  size_t n = s ? strlen(s) : 0;
  if (n == 0 || n > POOL_NET_ID_MAX) return false;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
  }
  return true;
}

bool pool_host_ok(const char *s) {
  size_t n = s ? strlen(s) : 0;
  if (n == 0 || n > POOL_HOST_MAX) return false;
  if (s[0] == '[') {
    if (n < 4 || s[n - 1] != ']') return false;
    bool colon = false;
    for (size_t i = 1; i + 1 < n; i++) {
      char c = afold(s[i]);
      if (c == ':') colon = true;
      else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '.')) return false;
    }
    return colon;
  }
  if (s[0] == '-' || s[0] == '.') return false;
  bool alnum = false;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
      alnum = true;
    else if (c == '.') {
      if (i + 1 < n && s[i + 1] == '.') return false;
    } else if (c == '-') {
      /* a label may not start or end with '-' (review 2026-12-13 PR-1) */
      if ((i + 1 < n && s[i + 1] == '.') || (i > 0 && s[i - 1] == '.')) return false;
    } else
      return false;
  }
  if (s[n - 1] == '-') return false;
  return alnum;
}

bool pool_host_dialable(const char *s) {
  if (!pool_host_ok(s)) return false;
  size_t n = strlen(s);
  if (s[0] != '[') return true;
  char lit[POOL_HOST_MAX + 1];
  memcpy(lit, s + 1, n - 2);
  lit[n - 2] = '\0';
  struct in6_addr a;
  return inet_pton(AF_INET6, lit, &a) == 1;
}

bool pool_net_name_ok(const char *s) {
  size_t n = s ? strlen(s) : 0;
  if (n == 0 || n > POOL_NET_NAME_MAX) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c <= 0x20 || c >= 0x7f || c == '|' || c == ',') return false;
  }
  return true;
}

/* Up to POOL_NET_ALIASES names, comma separated, no empty items; "" valid.
 * One scan: each item is a pool_net_name_ok name, ended by ',' or the end
 * (review PR-3: no copy, no strtok_r skipping empty items). */
static bool aliases_ok(const char *s) {
  size_t n = strlen(s);
  if (n == 0) return true;
  if (n > POOL_NET_ALIASES_MAX) return false;
  int count = 0;
  size_t len = 0;
  for (size_t i = 0; i <= n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == ',' || c == '\0') {
      if (len == 0 || ++count > POOL_NET_ALIASES) return false;
      len = 0;
      continue;
    }
    if (c <= 0x20 || c >= 0x7f || c == '|' || ++len > POOL_NET_NAME_MAX) return false;
  }
  return true;
}

/* Printable text without '|' (a label); "" valid. */
static bool text_ok(const char *s, size_t cap) {
  size_t n = strlen(s);
  if (n > cap) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c < 0x20 || c >= 0x7f || c == '|') return false;
  }
  return true;
}

bool pool_srv_uuid(const char *net_id, const char *host, int port, char *out) {
  if (!pool_net_id_ok(net_id) || !pool_host_ok(host) || port < 1 || port > 65535)
    return false;
  char key[POOL_NET_ID_MAX + 1 + POOL_HOST_MAX + 8];
  size_t hl = strlen(host);
  if (hl > 1 && host[hl - 1] == '.') hl--;
  size_t k = (size_t)usnprintf(key, sizeof(key), "%s|", net_id);
  for (size_t i = 0; i < hl; i++) key[k++] = afold(host[i]);
  k += (size_t)usnprintf(key + k, sizeof(key) - k, ":%d", port);
  unsigned char h[EVP_MAX_MD_SIZE];
  unsigned int hlen = 0;
  if (!EVP_Digest(key, k, h, &hlen, EVP_sha256(), NULL) || hlen < 16) return false;
  h[6] = (unsigned char)((h[6] & 0x0f) | 0x80); /* version 8 */
  h[8] = (unsigned char)((h[8] & 0x3f) | 0x80); /* RFC 9562 variant */
  static const char hex[] = "0123456789abcdef";
  int o = 0;
  for (int i = 0; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10) out[o++] = '-';
    out[o++] = hex[h[i] >> 4];
    out[o++] = hex[h[i] & 15];
  }
  out[o] = '\0';
  return true;
}

const char *pool_state_name(pool_state_t s) {
  return s == POOL_WRONGNET ? "wrongnet" : s == POOL_DISABLED ? "disabled" : "ok";
}

bool pool_state_parse(const char *s, pool_state_t *out) {
  pool_state_t v;
  if (strcmp(s, "ok") == 0) v = POOL_OK;
  else if (strcmp(s, "wrongnet") == 0) v = POOL_WRONGNET;
  else if (strcmp(s, "disabled") == 0) v = POOL_DISABLED;
  else return false;
  if (out) *out = v;
  return true;
}

bool pool_net_parse(const char *value, pool_net_t *out) {
  char buf[POOL_N_LINE_MAX];
  char *f[POOL_FIELDS_MAX];
  pool_net_t n;
  if (!value || !split_fields(value, 7, buf, sizeof(buf), f)) return false;
  if (!pool_net_id_ok(f[0]) || !text_ok(f[1], POOL_NET_LABEL_MAX)) return false;
  if (f[2][0] && !pool_net_name_ok(f[2])) return false;
  if (!aliases_ok(f[3]) || !num_ok(f[4], POOL_SPLIT_WAIT_MAX, &n.split_wait) ||
      !num_ok(f[5], POOL_PACE_GAP_MAX, &n.pace_gap) || !op_parse(f[6], &n.deleted))
    return false;
  if (out) {
    usnprintf(n.net_id, sizeof(n.net_id), "%s", f[0]);
    usnprintf(n.label, sizeof(n.label), "%s", f[1]);
    usnprintf(n.name, sizeof(n.name), "%s", f[2]);
    usnprintf(n.aliases, sizeof(n.aliases), "%s", f[3]);
    *out = n;
  }
  return true;
}

bool pool_srv_parse(const char *value, pool_srv_t *out) {
  char buf[POOL_S_LINE_MAX];
  char *f[POOL_FIELDS_MAX];
  pool_srv_t s;
  if (!value || !split_fields(value, 9, buf, sizeof(buf), f)) return false;
  if (strlen(f[0]) != POOL_UUID_LEN || !pool_net_id_ok(f[1]) || !pool_host_ok(f[2]) ||
      !num_ok(f[3], 65535, &s.port) || s.port < 1 || !num_ok(f[4], POOL_WEIGHT_MAX, &s.weight) ||
      s.weight < 1 || !num_ok(f[5], POOL_MAX_MAX, &s.max) ||
      !pool_state_parse(f[6], &s.state) || !op_parse(f[8], &s.deleted))
    return false;
  /* seen is set only on a wrongnet entry */
  if (f[7][0] && (s.state != POOL_WRONGNET || !pool_net_name_ok(f[7]))) return false;
  char want[POOL_UUID_LEN + 1];
  if (!pool_srv_uuid(f[1], f[2], s.port, want) || strcmp(want, f[0]) != 0) return false;
  if (out) {
    memcpy(s.uuid, want, sizeof(s.uuid));
    usnprintf(s.net_id, sizeof(s.net_id), "%s", f[1]);
    usnprintf(s.host, sizeof(s.host), "%s", f[2]);
    usnprintf(s.seen, sizeof(s.seen), "%s", f[7]);
    *out = s;
  }
  return true;
}

int pool_net_format(const pool_net_t *n, char *buf, size_t cap) {
  int w = usnprintf(buf, cap, "%s|%s|%s|%s|%d|%d|%s", n->net_id, n->label, n->name,
                   n->aliases, n->split_wait, n->pace_gap, n->deleted ? "del" : "add");
  if (w < 0 || (size_t)w >= cap || !pool_net_parse(buf, NULL)) return -1;
  return w;
}

int pool_srv_format(const pool_srv_t *s, char *buf, size_t cap) {
  int w = usnprintf(buf, cap, "%s|%s|%s|%d|%d|%d|%s|%s|%s", s->uuid, s->net_id, s->host,
                   s->port, s->weight, s->max, pool_state_name(s->state), s->seen,
                   s->deleted ? "del" : "add");
  if (w < 0 || (size_t)w >= cap || !pool_srv_parse(buf, NULL)) return -1;
  return w;
}

static bool ieq(const char *a, const char *b) {
  for (; *a && *b; a++, b++)
    if (afold(*a) != afold(*b)) return false;
  return *a == *b;
}

bool pool_net_matches(const pool_net_t *n, const char *network) {
  if (!n || !network || !network[0] || !n->name[0]) return false;
  if (ieq(n->name, network)) return true;
  const char *p = n->aliases;
  while (*p) {
    const char *e = strchr(p, ',');
    size_t len = e ? (size_t)(e - p) : strlen(p);
    char one[POOL_NET_NAME_MAX + 1];
    if (len <= POOL_NET_NAME_MAX) {
      memcpy(one, p, len);
      one[len] = '\0';
      if (ieq(one, network)) return true;
    }
    if (!e) break;
    p = e + 1;
  }
  return false;
}

bool pool_hostport_parse(const char *in, char *host, size_t hcap, int *port) {
  if (!in || !host || !port || hcap == 0) return false;
  const char *colon = NULL;
  if (in[0] == '[') {
    const char *rb = strchr(in, ']');
    if (!rb) return false;
    if (rb[1] == ':') colon = rb + 1;
    else if (rb[1] != '\0') return false;
  } else {
    colon = strrchr(in, ':');
  }
  size_t hl = colon ? (size_t)(colon - in) : strlen(in);
  if (hl == 0 || hl >= hcap) return false;
  memcpy(host, in, hl);
  host[hl] = '\0';
  *port = POOL_DEFAULT_PORT;
  if (colon && (!num_ok(colon + 1, 65535, port) || *port == 0)) return false;
  return pool_host_ok(host);
}

/* ---- J| (2.5.7) ---------------------------------------------------------- */

static bool uuid_shape(const char *s, size_t n);
bool pool_uuid_shape(const char *s) { return s && uuid_shape(s, strlen(s)); }

const char *pool_tls_mode_name(pool_tlsmode_t m) {
  return m == POOL_TLS_VERIFY ? "verify" : m == POOL_TLS_NOVERIFY ? "noverify" : "off";
}

bool pool_tls_mode_parse(const char *s, pool_tlsmode_t *out) {
  pool_tlsmode_t v;
  if (!s) return false;
  if (strcmp(s, "verify") == 0) v = POOL_TLS_VERIFY;
  else if (strcmp(s, "noverify") == 0) v = POOL_TLS_NOVERIFY;
  else if (strcmp(s, "off") == 0) v = POOL_TLS_OFF;
  else return false;
  if (out) *out = v;
  return true;
}

bool pool_tls_parse(const char *value, pool_tls_t *out) {
  char buf[POOL_J_LINE_MAX];
  char *f[POOL_FIELDS_MAX];
  pool_tls_t t;
  if (!value || !split_fields(value, 4, buf, sizeof(buf), f)) return false;
  if (!pool_uuid_shape(f[0]) || !pool_tls_mode_parse(f[1], &t.mode) || !op_parse(f[3], &t.deleted))
    return false;
  if (strcmp(f[2], "admin") == 0) t.by_auto = false;
  else if (strcmp(f[2], "auto") == 0) t.by_auto = true;
  else return false;
  if (out) {
    memcpy(t.uuid, f[0], POOL_UUID_LEN + 1);
    *out = t;
  }
  return true;
}

int pool_tls_format(const pool_tls_t *t, char *buf, size_t cap) {
  int w = usnprintf(buf, cap, "%s|%s|%s|%s", t->uuid, pool_tls_mode_name(t->mode),
                    t->by_auto ? "auto" : "admin", t->deleted ? "del" : "add");
  if (w < 0 || (size_t)w >= cap || !pool_tls_parse(buf, NULL)) return -1;
  return w;
}

bool pool_tls_kind_ok(const char *kind) {
  return kind && (strcmp(kind, "tlsok") == 0 || strcmp(kind, "tlsbad") == 0 ||
                  strcmp(kind, "tlsnoca") == 0 || strcmp(kind, "tlserr") == 0 ||
                  strcmp(kind, "tlsneeds") == 0);
}

size_t pool_tls_clean(const char *in, char *out, size_t cap) {
  size_t o = 0;
  if (!out || cap == 0) return 0;
  for (; in && *in && o + 1 < cap; in++) {
    unsigned char c = (unsigned char)*in;
    out[o++] = (c == '|' || c == ',') ? ' ' : (c < 0x20 || c >= 0x7f) ? '?' : (char)c;
  }
  out[o] = '\0';
  return o;
}

static bool name_char(unsigned char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
         c == '*' || c == '_' || c == ':' || c == '-';
}

size_t pool_tls_clean_names(const char *in, char *out, size_t cap) {
  size_t o = 0;
  if (!out || cap == 0) return 0;
  out[0] = '\0';
  const size_t limit = cap - 1 < POOL_TLS_NAMES_MAX ? cap - 1 : POOL_TLS_NAMES_MAX;
  for (const char *p = in; p && *p;) {
    while (*p && !name_char((unsigned char)*p)) p++;
    const char *e = p;
    while (*e && name_char((unsigned char)*e)) e++;
    size_t n = (size_t)(e - p);
    if (n == 0) break;
    if (n > POOL_TLS_NAME_MAX) n = POOL_TLS_NAME_MAX;
    size_t need = n + (o ? 1 : 0);
    if (o + need > limit) break;
    if (o) out[o++] = ' ';
    memcpy(out + o, p, n);
    o += n;
    p = e;
  }
  out[o] = '\0';
  return o;
}

int pool_tls_detail_format(const char *reason, const char *names, char *out, size_t cap) {
  char r[POOL_TLS_REASON_MAX + 1], n[POOL_TLS_NAMES_MAX + 1];
  pool_tls_clean(reason ? reason : "", r, sizeof(r));
  pool_tls_clean_names(names ? names : "", n, sizeof(n));
  int w = n[0] ? usnprintf(out, cap, "%s; names: %s", r, n) : usnprintf(out, cap, "%s", r);
  return (w < 0 || (size_t)w >= cap) ? -1 : w;
}

void pool_tls_detail_parse(const char *detail, char *reason, size_t rcap, char *names,
                           size_t ncap) {
  char d[POOL_TLS_DETAIL_MAX + 1];
  pool_tls_clean(detail ? detail : "", d, sizeof(d));
  char *sep = strstr(d, "; names: ");
  if (sep) *sep = '\0';
  if (reason && rcap) {
    char r[POOL_TLS_REASON_MAX + 1];
    pool_tls_clean(d, r, sizeof(r));
    usnprintf(reason, rcap, "%s", r);
  }
  if (names && ncap) {
    char n[POOL_TLS_NAMES_MAX + 1];
    pool_tls_clean_names(sep ? sep + 9 : "", n, sizeof(n));
    usnprintf(names, ncap, "%s", n);
  }
}

/* ---- R| ------------------------------------------------------------------ */

static unsigned int fnv32(const char *s, size_t n) {
  unsigned int h = 2166136261u;
  for (size_t i = 0; i < n; i++) {
    h ^= (unsigned char)s[i];
    h *= 16777619u;
  }
  return h;
}

static bool uuid_shape(const char *s, size_t n) {
  if (n != POOL_UUID_LEN) return false;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    bool dash = i == 8 || i == 13 || i == 18 || i == 23;
    if (dash ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
  }
  return true;
}

/* "<slot>|<slots>|<gap>|<ids>" of o into buf; its length or -1. */
static int order_body(const pool_order_t *o, char *buf, size_t cap) {
  if (o->n < 0 || o->n > POOL_ORDER_MAX || o->slots < 1 || o->slots > POOL_ORDER_SLOTS_MAX ||
      o->slot < 0 || o->slot >= o->slots ||
      o->gap < 0 || o->gap > POOL_PACE_GAP_MAX)
    return -1;
  int w = usnprintf(buf, cap, "%d|%d|%d|", o->slot, o->slots, o->gap);
  if (w < 0 || (size_t)w >= cap) return -1;
  size_t off = (size_t)w;
  for (int i = 0; i < o->n; i++) {
    if (!uuid_shape(o->ids[i], strlen(o->ids[i]))) return -1;
    for (int j = 0; j < i; j++)
      if (strcmp(o->ids[i], o->ids[j]) == 0) return -1;
    w = usnprintf(buf + off, cap - off, "%s%s", i ? "," : "", o->ids[i]);
    if (w < 0 || (size_t)w >= cap - off) return -1;
    off += (size_t)w;
  }
  return (int)off;
}

int pool_order_format(pool_order_t *o, char *buf, size_t cap) {
  char body[POOL_R_LINE_MAX];
  int bl = order_body(o, body, sizeof(body));
  if (bl < 0) return -1;
  o->gen = fnv32(body, (size_t)bl);
  int w = usnprintf(buf, cap, "%08x|%s", o->gen, body);
  if (w < 0 || (size_t)w >= cap) return -1;
  return w;
}

bool pool_order_parse(const char *value, pool_order_t *out) {
  pool_order_t o; /* local: nothing partial outlives a failed parse (PR-2) */
  char buf[POOL_R_LINE_MAX];
  char *f[POOL_FIELDS_MAX];
  if (!value || !split_fields(value, 5, buf, sizeof(buf), f)) return false;
  if (strlen(f[0]) != 8) return false;
  unsigned int gen = 0;
  for (int i = 0; i < 8; i++) {
    char c = f[0][i];
    int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    if (d < 0) return false;
    gen = gen << 4 | (unsigned int)d;
  }
  memset(&o, 0, sizeof(o));
  if (!num_ok(f[1], POOL_ORDER_SLOTS_MAX, &o.slot) ||
      !num_ok(f[2], POOL_ORDER_SLOTS_MAX, &o.slots) || !num_ok(f[3], POOL_PACE_GAP_MAX, &o.gap))
    return false;
  const char *p = f[4];
  while (*p) {
    const char *c = strchr(p, ',');
    size_t n = c ? (size_t)(c - p) : strlen(p);
    if (o.n >= POOL_ORDER_MAX || !uuid_shape(p, n)) return false;
    memcpy(o.ids[o.n], p, n);
    o.ids[o.n][n] = '\0';
    for (int j = 0; j < o.n; j++)
      if (strcmp(o.ids[j], o.ids[o.n]) == 0) return false;
    o.n++;
    if (!c) break;
    p = c + 1;
    if (!*p) return false; /* trailing ',' */
  }
  /* n = 0: no current candidates; U distinguishes placement */
  char body[POOL_R_LINE_MAX];
  int bl = order_body(&o, body, sizeof(body));
  if (bl < 0 || fnv32(body, (size_t)bl) != gen) return false;
  o.gen = gen;
  if (out) *out = o;
  return true;
}

/* ---- I| / U| (2.5.7 PL-2, HP-1) ---------------------------------------- */

/* s as 16 bytes (IPv4 as ::ffff:a.b.c.d), false when not a literal. */
static bool ip16(const char *s, uint8_t out[16]) {
  if (!s || strnlen(s, POOL_IP_TEXT_MAX) >= POOL_IP_TEXT_MAX) return false;
  struct in_addr v4;
  if (inet_pton(AF_INET, s, &v4) == 1) {
    memset(out, 0, 10);
    out[10] = out[11] = 0xff;
    memcpy(out + 12, &v4, 4);
    return true;
  }
  struct in6_addr v6;
  if (inet_pton(AF_INET6, s, &v6) != 1) return false;
  memcpy(out, &v6, 16);
  return true;
}

bool pool_ip_ok(const char *s) {
  uint8_t a[16];
  return ip16(s, a);
}

bool pool_ip_same(const char *a, const char *b) {
  uint8_t x[16], y[16];
  return ip16(a, x) && ip16(b, y) && memcmp(x, y, sizeof(x)) == 0;
}

bool pool_ip_private(const char *s) {
  uint8_t a[16];
  if (!ip16(s, a)) return false;
  static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (memcmp(a, mapped, sizeof(mapped)) == 0) {
    const uint8_t *v = a + 12;
    return v[0] == 10 || (v[0] == 172 && (v[1] & 0xf0) == 16) ||
           (v[0] == 192 && v[1] == 168) || (v[0] == 100 && (v[1] & 0xc0) == 64) ||
           (v[0] == 169 && v[1] == 254);
  }
  return (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80);
}

bool pool_dns_name_ok(const char *s) {
  if (!s) return false;
  size_t n = strnlen(s, POOL_DNS_NAME_MAX + 1);
  if (n == 0 || n > POOL_DNS_NAME_MAX) return false;
  size_t label = 0, dots = 0;
  bool digits = true;
  for (size_t i = 0; i <= n; i++) {
    char c = i < n ? s[i] : '.';
    if (c == '.') {
      if (label == 0 || label > 63 || s[i - 1] == '-') return false;
      if (i < n) dots++;
      label = 0;
      continue;
    }
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    bool digit = c >= '0' && c <= '9';
    if (!alpha && !digit && c != '-') return false;
    if (c == '-' && label == 0) return false;
    if (label == 0) digits = true;
    if (!digit) digits = false;
    label++;
  }
  if (digits) return false;
  return dots > 0 || ieq(s, "localhost");
}

int pool_addr_format(const pool_addr_t *a, char *buf, size_t cap) {
  if (!a || !pool_ip_ok(a->ip) || (a->src[0] && !pool_ip_ok(a->src)) ||
      (a->pub[0] && !pool_ip_ok(a->pub)))
    return -1;
  const char *in = pool_dns_name_ok(a->ip_name) ? a->ip_name : "-";
  const char *sn = a->src[0] && pool_dns_name_ok(a->src_name) ? a->src_name : "-";
  const char *pn = a->pub[0] && pool_dns_name_ok(a->pub_name) ? a->pub_name : "-";
  int w = usnprintf(buf, cap, "%s|%s|%s|%s|%s|%s", a->ip, in, a->src[0] ? a->src : "-", sn,
                    a->pub[0] ? a->pub : "-", pn);
  if (w < 0 || (size_t)w >= cap) return -1;
  return w;
}

/* One I| name field: '-' = none, else a DNS name. */
static bool addr_name_take(const char *f, char *out, size_t cap) {
  if (strcmp(f, "-") == 0) {
    out[0] = '\0';
    return true;
  }
  if (!pool_dns_name_ok(f) || strlen(f) >= cap) return false;
  memcpy(out, f, strlen(f) + 1);
  return true;
}

bool pool_addr_parse(const char *value, pool_addr_t *out) {
  pool_addr_t a; /* local: nothing partial outlives a failed parse */
  char buf[POOL_I_LINE_MAX];
  char *f[POOL_FIELDS_MAX];
  if (!value || !split_fields(value, 6, buf, sizeof(buf), f)) return false;
  memset(&a, 0, sizeof(a));
  if (!pool_ip_ok(f[0])) return false;
  memcpy(a.ip, f[0], strlen(f[0]) + 1);
  if (!addr_name_take(f[1], a.ip_name, sizeof(a.ip_name))) return false;
  if (strcmp(f[2], "-") != 0) {
    if (!pool_ip_ok(f[2])) return false;
    memcpy(a.src, f[2], strlen(f[2]) + 1);
  }
  if (!addr_name_take(f[3], a.src_name, sizeof(a.src_name))) return false;
  if (!a.src[0] && a.src_name[0]) return false; /* a name for no address */
  if (strcmp(f[4], "-") != 0) {
    if (!pool_ip_ok(f[4])) return false;
    memcpy(a.pub, f[4], strlen(f[4]) + 1);
  }
  if (!addr_name_take(f[5], a.pub_name, sizeof(a.pub_name))) return false;
  if (!a.pub[0] && a.pub_name[0]) return false;
  if (out) *out = a;
  return true;
}

bool pool_unplaced_parse(const char *value, bool *unplaced) {
  if (!value || (strcmp(value, "1") != 0 && strcmp(value, "0") != 0)) return false;
  if (unplaced) *unplaced = value[0] == '1';
  return true;
}

bool pool_addr_host_matches(const pool_addr_t *a, const char *vhost, const char *host) {
  if (!a || !host) return false;
  if (pool_ip_ok(host)) {
    if (pool_ip_same(host, a->ip) || (a->src[0] && pool_ip_same(host, a->src)) ||
        (a->pub[0] && pool_ip_same(host, a->pub)))
      return true;
    return vhost && vhost[0] && pool_ip_same(host, vhost);
  }
  if (!pool_dns_name_ok(host)) return false;
  return (a->ip_name[0] && ieq(host, a->ip_name)) || (a->src_name[0] && ieq(host, a->src_name)) ||
         (a->pub_name[0] && ieq(host, a->pub_name));
}
