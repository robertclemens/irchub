/* hub_addr.c - IP literals, host:port text and the IP allow/deny lists
 * (2.5.5 H4: IPv6 on the hub).  See hub_addr.h for the address rules.
 *
 * Everything here reads hostile text (console payloads, config lines, peer
 * gossip) or socket addresses: each input is length-bounded with strnlen
 * before it is copied, and only inet_pton reads an IP literal.  A peer
 * address may also be a host name: here it is only checked and lowered;
 * hub_resolve.c looks it up, off the event loop.  The canonical text
 * is written by hub_ip_format, not inet_ntop: glibc prints "::1.2.3.4" for
 * ::/96 addresses where musl and Rust print "::102:304", and the C hub
 * (glibc and static musl builds) and the Rust hub must show and store the
 * same bytes. */
#include "hub.h"
#include "utf8_cut.h"
#include "hub_addr.h"

#include <limits.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <strings.h>

int hub_ip_parse(const char *s, uint8_t a[16]) {
  if (!s || !a) return 0;
  size_t n = strnlen(s, HUB_IP_INPUT_MAX);
  if (n == 0 || n >= HUB_IP_INPUT_MAX) return 0;
  memset(a, 0, 16);
  struct in_addr v4;
  struct in6_addr v6;
  /* glibc and musl inet_pton(AF_INET) both take only a strict dotted quad:
   * no short forms, no octal / leading zeros, no spaces. */
  if (inet_pton(AF_INET, s, &v4) == 1) {
    memcpy(a, &v4, 4);
    return AF_INET;
  }
  /* AF_INET6 takes no zone ("fe80::1%eth0"): link-local scopes are refused. */
  if (inet_pton(AF_INET6, s, &v6) == 1) {
    memcpy(a, &v6, 16);
    return AF_INET6;
  }
  return 0;
}

bool hub_ip6_mapped(const uint8_t a[16]) {
  static const uint8_t pfx[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  return memcmp(a, pfx, sizeof(pfx)) == 0;
}

int hub_ip_format(int fam, const uint8_t a[16], char *out, size_t cap) {
  if (!a || !out || cap == 0) return -1;
  int w;
  if (fam == AF_INET) {
    w = usnprintf(out, cap, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    return w > 0 && (size_t)w < cap ? w : -1;
  }
  if (fam != AF_INET6) return -1;
  /* RFC 5952: the longest run of two or more zero groups (the first on a
   * tie) becomes "::"; groups in lowercase hex without leading zeros. */
  unsigned g[8];
  for (int i = 0; i < 8; i++) g[i] = (unsigned)a[2 * i] << 8 | a[2 * i + 1];
  int best = -1, best_len = 0;
  for (int i = 0; i < 8;) {
    if (g[i] != 0) {
      i++;
      continue;
    }
    int j = i;
    while (j < 8 && g[j] == 0) j++;
    if (j - i > best_len) {
      best = i;
      best_len = j - i;
    }
    i = j;
  }
  if (best_len < 2) best = -1;
  size_t o = 0;
  for (int i = 0; i < 8; i++) {
    if (i == best) {
      w = usnprintf(out + o, cap - o, "::");
      i += best_len - 1;
    } else {
      bool after_gap = best >= 0 && i == best + best_len;
      w = usnprintf(out + o, cap - o, "%s%x", i == 0 || after_gap ? "" : ":", g[i]);
    }
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
  }
  return (int)o;
}

int hub_ip_canon(const char *s, char *out, size_t cap) {
  uint8_t a[16];
  int fam = hub_ip_parse(s, a);
  if (fam == AF_INET6 && hub_ip6_mapped(a)) {
    memmove(a, a + 12, 4);
    fam = AF_INET;
  }
  if (!fam || hub_ip_format(fam, a, out, cap) < 0) return 0;
  return fam;
}

bool hub_hostname_valid(const char *s) {
  if (!s) return false;
  size_t n = strnlen(s, HUB_ADDR_MAX);
  if (n == 0 || n >= HUB_ADDR_MAX) return false;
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
  return dots > 0 || strcasecmp(s, "localhost") == 0;
}

int hub_addr_canon(const char *s, char *out, size_t cap) {
  if (!s || !out || cap == 0) return 0;
  int fam = hub_ip_canon(s, out, cap);
  if (fam) return fam;
  size_t n = strnlen(s, HUB_ADDR_MAX);
  if (!hub_hostname_valid(s) || n >= cap) return 0;
  for (size_t i = 0; i < n; i++)
    out[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] - 'A' + 'a' : s[i]);
  out[n] = '\0';
  return HUB_ADDR_NAME;
}

bool hub_addr_is_name(const char *addr) {
  uint8_t a[16];
  return addr && addr[0] && !hub_ip_parse(addr, a) && hub_hostname_valid(addr);
}

int hub_sockaddr_ip(const struct sockaddr_storage *ss, char *out, size_t cap) {
  if (!ss || !out || cap == 0) return 0;
  out[0] = '\0';
  uint8_t a[16] = {0};
  int fam;
  if (ss->ss_family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)(const void *)ss;
    memcpy(a, &s4->sin_addr, 4);
    fam = AF_INET;
  } else if (ss->ss_family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)(const void *)ss;
    memcpy(a, &s6->sin6_addr, 16);
    fam = AF_INET6;
    /* a dual-stack listener hands IPv4 clients over as ::ffff:a.b.c.d:
     * they are shown, rate-limited and matched as plain IPv4 */
    if (hub_ip6_mapped(a)) {
      memmove(a, a + 12, 4);
      fam = AF_INET;
    }
  } else {
    return 0;
  }
  return hub_ip_format(fam, a, out, cap) < 0 ? 0 : fam;
}

int hub_sockaddr_from_ip(const char *ip, int port, struct sockaddr_storage *ss,
                         socklen_t *len) {
  if (!ss || !len || port < 0 || port > 65535) return 0;
  uint8_t a[16];
  int fam = hub_ip_parse(ip, a);
  memset(ss, 0, sizeof(*ss));
  if (fam == AF_INET) {
    struct sockaddr_in *s4 = (struct sockaddr_in *)(void *)ss;
    s4->sin_family = AF_INET;
    s4->sin_port = htons((uint16_t)port);
    memcpy(&s4->sin_addr, a, 4);
    *len = (socklen_t)sizeof(*s4);
  } else if (fam == AF_INET6) {
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)(void *)ss;
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons((uint16_t)port);
    memcpy(&s6->sin6_addr, a, 16);
    *len = (socklen_t)sizeof(*s6);
  }
  return fam;
}

const char *hub_limit_key(const char *ip, char *out, size_t cap) {
  uint8_t a[16];
  if (!ip || hub_ip_parse(ip, a) != AF_INET6 || hub_ip6_mapped(a)) return ip ? ip : "";
  memset(a + 8, 0, 8);
  char t[HUB_IP_TEXT_MAX];
  if (hub_ip_format(AF_INET6, a, t, sizeof(t)) < 0) return ip;
  int w = usnprintf(out, cap, "%s/64", t);
  return (w > 0 && (size_t)w < cap) ? out : ip;
}

bool hub_ip_is_wild(const char *ip) {
  if (!ip || !ip[0]) return true;
  uint8_t a[16], zero[16] = {0};
  int fam = hub_ip_parse(ip, a);
  return fam && memcmp(a, zero, fam == AF_INET ? 4 : 16) == 0;
}

/* 127.0.0.0/8 or ::1 (accepted addresses are already unmapped). */
bool hub_ip_is_loopback(const char *ip) {
  uint8_t a[16], one[16] = {0};
  one[15] = 1;
  int fam = ip ? hub_ip_parse(ip, a) : 0;
  if (fam == AF_INET) return a[0] == 127;
  return fam == AF_INET6 && memcmp(a, one, 16) == 0;
}

/* 1-5 decimal digits, no sign or leading zero, 1..65535. */
static bool port_ok(const char *s, int *out) {
  size_t n = strnlen(s, 6);
  if (n == 0 || n > 5 || s[0] == '0') return false;
  int v = 0;
  for (size_t i = 0; i < n; i++) {
    if (s[i] < '0' || s[i] > '9') return false;
    v = v * 10 + (s[i] - '0');
  }
  if (v < 1 || v > 65535) return false;
  *out = v;
  return true;
}

bool hub_hostport_parse(const char *in, char *host, size_t hcap, int *port, int defport) {
  if (!in || !host || !port || hcap == 0) return false;
  host[0] = '\0';
  size_t n = strnlen(in, HUB_HOSTPORT_MAX);
  if (n == 0 || n >= HUB_HOSTPORT_MAX) return false;
  const char *h, *rest;   /* the host text and what follows it */
  size_t hl;
  if (in[0] == '[') {
    const char *rb = memchr(in, ']', n);
    if (!rb) return false;                       /* "[::1" */
    h = in + 1;
    hl = (size_t)(rb - h);
    bool colon = false;
    for (size_t i = 0; i < hl; i++) {
      char c = h[i];
      if (c == ':') colon = true;
      else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F') || c == '.'))
        return false;
    }
    if (!colon) return false;                    /* "[]", "[1.2.3.4]" */
    rest = rb + 1;
    if (*rest && *rest != ':') return false;     /* "[::1]x" */
  } else {
    const char *c1 = memchr(in, ':', n);
    if (c1 && memchr(c1 + 1, ':', n - (size_t)(c1 + 1 - in)))
      return false;                              /* "::1:80": needs [ ] */
    h = in;
    hl = c1 ? (size_t)(c1 - in) : n;
    for (size_t i = 0; i < hl; i++) {
      char c = h[i];
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            c == '.' || c == '-' || c == '_'))
        return false;
    }
    rest = in + hl;
  }
  if (hl == 0 || hl >= hcap) return false;
  if (*rest == ':') {
    if (!port_ok(rest + 1, port)) return false;  /* "[::1]:", ":0", ":65536" */
  } else {
    if (defport < 1 || defport > 65535) return false;
    *port = defport;
  }
  memcpy(host, h, hl);
  host[hl] = '\0';
  return true;
}

/* ==========================================================================
 * IP allow/deny lists (moved here from hub_logic.c for H4)
 * ========================================================================== */

bool hub_ip_acl_parse(const char *in, hub_ip_acl_t *out) {
  if (!in || !out) return false;
  size_t n = strnlen(in, IP_ACL_INPUT_MAX);
  if (n == 0 || n >= IP_ACL_INPUT_MAX) return false;

  char addr[IP_ACL_INPUT_MAX];
  memcpy(addr, in, n + 1);
  char *slash = strchr(addr, '/');
  if (slash) *slash = '\0';

  uint8_t a[16];
  int fam = hub_ip_parse(addr, a);
  if (!fam) return false;
  /* An IPv4 client is always matched as IPv4 (mapped addresses are unmapped
   * at accept): a ::ffff: entry could never match, so it is refused. */
  if (fam == AF_INET6 && hub_ip6_mapped(a)) return false;
  const int bits = fam == AF_INET ? 32 : 128;

  int prefix = bits;
  if (slash) {
    /* Decimal digits only, no sign/space/leading zero, at most 2 (IPv4) or 3
     * (IPv6): atoi() once turned "10.0.0.0/" or "/x" into prefix 0, which
     * matches every address. */
    const char *p = slash + 1;
    size_t plen = strlen(p);
    if (plen == 0 || plen > (fam == AF_INET ? 2u : 3u) || (plen > 1 && p[0] == '0'))
      return false;
    prefix = 0;
    for (size_t i = 0; i < plen; i++) {
      if (p[i] < '0' || p[i] > '9') return false;
      prefix = prefix * 10 + (p[i] - '0');
    }
    if (prefix > bits) return false;
  }

  /* clear the host bits */
  for (int i = 0; i < 16; i++) {
    int keep = prefix - 8 * i;   /* bits of byte i inside the prefix */
    if (keep <= 0) a[i] = 0;
    else if (keep < 8) a[i] = (uint8_t)(a[i] & (0xFFu << (8 - keep)));
  }
  memset(out, 0, sizeof(*out));
  memcpy(out->net, a, sizeof(out->net));
  out->family = fam;
  out->prefix = prefix;

  char buf[HUB_IP_TEXT_MAX];
  if (hub_ip_format(fam, a, buf, sizeof(buf)) < 0) return false;
  int w = prefix == bits
        ? usnprintf(out->pattern, sizeof(out->pattern), "%s", buf)
        : usnprintf(out->pattern, sizeof(out->pattern), "%s/%d", buf, prefix);
  return w > 0 && w < (int)sizeof(out->pattern);
}

/* The first prefix bits of a and b agree (prefix <= 128). */
static bool prefix_eq(const uint8_t a[16], const uint8_t b[16], int prefix) {
  int whole = prefix / 8, rem = prefix % 8;
  if (memcmp(a, b, (size_t)whole) != 0) return false;
  if (rem == 0) return true;
  unsigned m = (0xFFu << (8 - rem)) & 0xFFu;
  return (a[whole] & m) == (b[whole] & m);
}

/* Entries of one scope: console (D27, applies once the first bytes say SSH)
 * or not (every inbound connection).  The two scopes never mix: an allowlist
 * with only console entries leaves bots and peers unrestricted.  Only entries
 * of the client's family are compared. */
/* The first entry of that scope matching the address, -1 for none. */
static int ip_acl_first_match(const hub_ip_acl_t *list, int count, int fam,
                              const uint8_t a[16], bool console) {
  for (int i = 0; i < count; i++)
    if (list[i].console == console && list[i].family == fam &&
        prefix_eq(a, list[i].net, list[i].prefix))
      return i;
  return -1;
}

/* Does entry e cover address ip (scope not compared)? */
bool hub_ip_acl_covers(const hub_ip_acl_t *e, const char *ip) {
  uint8_t a[16] = {0};
  int fam = hub_ip_parse(ip, a);
  if (fam == AF_INET6 && hub_ip6_mapped(a)) {
    memmove(a, a + 12, 4);
    fam = AF_INET;
  }
  return fam && fam == e->family && prefix_eq(a, e->net, e->prefix);
}

static bool ip_acl_match(const hub_ip_acl_t *list, int count, int fam, const uint8_t a[16],
                         bool console) {
  return ip_acl_first_match(list, count, fam, a, console) >= 0;
}

int hub_ip_acl_scope_count(const hub_ip_acl_t *list, int count, bool console) {
  int n = 0;
  for (int i = 0; i < count; i++)
    if (list[i].console == console) n++;
  return n;
}

/* The first live global entry of that scope covering the address, -1 none. */
static int gacl_first_match(const hub_state_t *state, int fam, const uint8_t a[16],
                            bool console) {
  for (int i = 0; i < state->gacl_count; i++) {
    const hub_gacl_t *g = &state->gacl[i];
    if (hub_gacl_live(g) && g->e.console == console && g->e.family == fam &&
        prefix_eq(a, g->e.net, g->e.prefix))
      return i;
  }
  return -1;
}

int hub_ip_acl_verdict(const hub_state_t *state, const char *ip, bool console) {
  uint8_t a[16] = {0};
  int fam = hub_ip_parse(ip, a);
  if (fam == AF_INET6 && hub_ip6_mapped(a)) {  /* never stored so; be sure */
    memmove(a, a + 12, 4);
    fam = AF_INET;
  }
  bool parsed = fam != 0;

  /* 2.5.7: a live global deny wins over everything local (plan D4); never
   * over this hub's own peers or loopback (D3).  3 = refused by it. */
  if (parsed && gacl_first_match(state, fam, a, console) >= 0 && !hub_gacl_exempt(state, ip))
    return 3;
  if (hub_ip_acl_scope_count(state->ip_deny, state->ip_deny_count, console) > 0 &&
      (!parsed || ip_acl_match(state->ip_deny, state->ip_deny_count, fam, a, console)))
    return 1;
  if (hub_ip_acl_scope_count(state->ip_allow, state->ip_allow_count, console) > 0 &&
      (!parsed || !ip_acl_match(state->ip_allow, state->ip_allow_count, fam, a, console)))
    return 2;
  return 0;
}

int hub_ip_acl_check(hub_state_t *state, const char *ip, bool console) {
  int v = hub_ip_acl_verdict(state, ip, console);
  if (v == 2) return v;                  /* not in the allow list: no entry */
  uint8_t a[16] = {0};
  int fam = hub_ip_parse(ip, a);
  if (fam == AF_INET6 && hub_ip6_mapped(a)) {
    memmove(a, a + 12, 4);
    fam = AF_INET;
  }
  if (!fam) return v;
  if (v == 3) {
    int g = gacl_first_match(state, fam, a, console);
    if (g >= 0) {
      state->gacl[g].e.last_hit = time(NULL);
      if (state->gacl[g].e.hits < ULLONG_MAX) state->gacl[g].e.hits++;
      state->acl_hits_dirty = true;
    }
    return v;
  }
  hub_ip_acl_t *l = v == 1 ? state->ip_deny : state->ip_allow;
  int i = ip_acl_first_match(l, v == 1 ? state->ip_deny_count : state->ip_allow_count, fam,
                             a, console);
  if (i < 0) return v;                   /* passed with no allow list in scope */
  l[i].last_hit = time(NULL);
  if (l[i].hits < ULLONG_MAX) l[i].hits++;
  state->acl_hits_dirty = true;
  return v;
}

bool hub_ip_acl_permits(const hub_state_t *state, const char *ip) {
  return hub_ip_acl_verdict(state, ip, false) == 0;
}

bool hub_ip_acl_permits_console(const hub_state_t *state, const char *ip) {
  return hub_ip_acl_verdict(state, ip, true) == 0;
}

static hub_ip_acl_t *ip_acl_list(hub_state_t *state, char list, int **count) {
  if (list == 'w') { *count = &state->ip_allow_count; return state->ip_allow; }
  if (list == 'x') { *count = &state->ip_deny_count;  return state->ip_deny; }
  return NULL;
}

static int ip_acl_find(const hub_ip_acl_t *list, int count, const hub_ip_acl_t *e) {
  for (int i = 0; i < count; i++)
    if (list[i].family == e->family && list[i].prefix == e->prefix &&
        memcmp(list[i].net, e->net, sizeof(e->net)) == 0 && list[i].console == e->console)
      return i;
  return -1;
}

ip_acl_add_t hub_ip_acl_add(hub_state_t *state, char list, const hub_ip_acl_t *e) {
  int *count;
  hub_ip_acl_t *l = ip_acl_list(state, list, &count);
  if (!l) return IP_ACL_BAD_LIST;
  if (ip_acl_find(l, *count, e) >= 0) return IP_ACL_DUPLICATE;
  if (*count >= MAX_IP_ACL_ENTRIES) return IP_ACL_FULL;
  l[(*count)++] = *e;
  return IP_ACL_ADDED;
}

bool hub_ip_acl_remove(hub_state_t *state, char list, const hub_ip_acl_t *e) {
  int *count;
  hub_ip_acl_t *l = ip_acl_list(state, list, &count);
  if (!l) return false;
  int i = ip_acl_find(l, *count, e);
  if (i < 0) return false;
  memmove(&l[i], &l[i + 1], sizeof(*l) * (size_t)(*count - i - 1));
  (*count)--;
  memset(&l[*count], 0, sizeof(*l));
  return true;
}
