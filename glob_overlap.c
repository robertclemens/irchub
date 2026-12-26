#include "glob_overlap.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stddef.h>
#include <string.h>

/* ASCII-only fold: a locale must never change what a ban mask protects. */
static unsigned char gfold(unsigned char c) {
  return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
}

bool glob_overlap(const char *a, const char *b) {
  if (!a || !b)
    return true;
  size_t la = strlen(a), lb = strlen(b);
  if (la > GLOB_OVERLAP_MAX || lb > GLOB_OVERLAP_MAX)
    return true;

  /* ov[i][j]: do a[i..] and b[j..] share a string?  Filled from the ends
   * backwards; only the row below (i+1) and the current row are needed. */
  unsigned char row_a[GLOB_OVERLAP_MAX + 2], row_b[GLOB_OVERLAP_MAX + 2];
  unsigned char *next = row_a, *cur = row_b;

  for (size_t i = la + 1; i-- > 0;) {
    for (size_t j = lb + 1; j-- > 0;) {
      unsigned char r;
      if (i == la && j == lb) {
        r = 1;
      } else {
        bool sa = (i < la && a[i] == '*');
        bool sb = (j < lb && b[j] == '*');
        r = 0;
        if (sa) {
          /* a's star takes nothing, or swallows b[j] (any element of b). */
          if (next[j])
            r = 1;
          else if (j < lb && cur[j + 1])
            r = 1;
        }
        if (!r && sb) {
          if (cur[j + 1])
            r = 1;
          else if (i < la && next[j])
            r = 1;
        }
        if (!r && i < la && j < lb && !sa && !sb) {
          unsigned char x = (unsigned char)a[i], y = (unsigned char)b[j];
          if ((x == '?' || y == '?' || gfold(x) == gfold(y)) && next[j + 1])
            r = 1;
        }
      }
      cur[j] = r;
    }
    unsigned char *t = next;
    next = cur;
    cur = t;
  }
  /* The last row filled (i == 0) was swapped into `next`. */
  return next[0] != 0;
}

/* Split "nick!user@host" into its three parts (each at most GLOB_OVERLAP_MAX
 * bytes, which a whole pattern within the limit always satisfies). */
static bool hm_split(const char *m, char nick[], char user[], char host[]) {
  const char *bang = strchr(m, '!');
  const char *at = bang ? strchr(bang + 1, '@') : NULL;
  if (!at || strlen(m) > GLOB_OVERLAP_MAX)
    return false;
  memcpy(nick, m, (size_t)(bang - m));
  nick[bang - m] = '\0';
  memcpy(user, bang + 1, (size_t)(at - bang - 1));
  user[at - bang - 1] = '\0';
  memcpy(host, at + 1, strlen(at + 1) + 1);
  return true;
}

/* Host pattern kind: 'i' address, 'n' name, 'a' unknown (either).  Digits and
 * wildcards alone make an address only in dotted shape -- a digit first and a
 * dot somewhere ("149.76.*.*") and no label mixes a wildcard with digits
 * ("1*.*", "12*" match "123-45-67-89.dyn.isp.net", so they stay 'a'); "*1*",
 * "*.5*" or "2?" also match names ("host1.example.com"), so they stay 'a' and
 * overlap both. */
static char host_kind(const char *h) {
  bool digit = false, other = false, dot = false, mixed = false;
  bool ldigit = false, lwild = false; /* this label holds a digit / a wildcard */
  bool hexonly = true, wild = false;  /* only hex digits and wildcards, with a wildcard */
  const char *h0 = h;
  for (; *h; h++) {
    unsigned char c = (unsigned char)*h;
    if (c == ':')
      return 'i';
    if (c == '*' || c == '?')
      wild = true;
    else if (!isxdigit(c))
      hexonly = false;
    if (c >= '0' && c <= '9') {
      digit = ldigit = true;
    } else if (c == '.') {
      dot = true;
      ldigit = lwild = false;
    } else if (c == '*' || c == '?') {
      lwild = true;
    } else {
      other = true;
    }
    if (ldigit && lwild)
      mixed = true;
  }
  /* "2a02*" is the start of an IPv6 address as well as of a name: unknown */
  if (hexonly && wild && !dot)
    return 'a';
  return other ? 'n'
         : (digit && dot && !mixed && h0[0] >= '0' && h0[0] <= '9') ? 'i' : 'a';
}

/* A CIDR host: an address part (hex digits, '.', ':' and wildcards, with a dot
 * or a colon) then '/'.  A cloak like "user/" followed by a wildcard is a name, not a range. */
static bool host_is_cidr(const char *h) {
  const char *sl = strchr(h, '/');
  if (!sl || sl == h) return false;
  bool dot = false;
  for (const char *p = h; p < sl; p++) {
    if (*p == '.' || *p == ':') dot = true;
    else if (!isxdigit((unsigned char)*p) && *p != '*' && *p != '?') return false;
  }
  return dot;
}

/* A literal address or CIDR host as a network: family (4 or 6), the address
 * bytes and the prefix length.  An IPv4-mapped IPv6 address with a prefix of
 * at least 96 bits counts as the IPv4 one.  Anything else (a wildcard, a
 * prefix that is not 1..3 digits or is over 32 / 128, text inet_pton refuses)
 * is "unknown" and the caller fails closed. */
typedef struct {
  int fam, len;
  unsigned char ad[16];
} hm_net_t;

/* An address mask with a wildcard ("71.23.*", "2001:db8:1:2:*") as the network
 * of its whole leading part, so a ban CIDR is compared with it by prefix:
 * IPv4: the whole octets before the first wildcard (a half-written one, as in
 * "71.2*", is dropped); IPv6: the whole groups before it, and only when no "::"
 * stands before it.  Whatever else, a prefix that could hold an IPv4-mapped
 * address, or nothing before the wildcard, stays unknown (the caller fails
 * closed).  A mask such as "71.23.*" may also match a host name; that cannot
 * lie in a CIDR. */
static bool net_overlap(const hm_net_t *x, const hm_net_t *y);
static bool wild_net(const char *buf, hm_net_t *n) {
  const char *w = strpbrk(buf, "*?");
  if (!strchr(buf, ':')) {
    int k = 0;
    const char *p = buf;
    while (k < 4) {
      int v = 0, dg = 0;
      const char *q = p;
      while (q < w && *q >= '0' && *q <= '9' && dg < 4) { v = v * 10 + (*q++ - '0'); dg++; }
      if (dg < 1 || dg > 3 || v > 255 || (dg > 1 && *p == '0') || q >= w || *q != '.') break;
      n->ad[k++] = (unsigned char)v;
      p = q + 1;
    }
    n->fam = 4;
    n->len = 8 * k;
    return k > 0;
  }
  int k = 0;
  const char *p = buf;
  while (k < 8) {
    int v = 0, dg = 0;
    const char *q = p;
    while (q < w && isxdigit((unsigned char)*q) && dg < 5) {
      v = v * 16 + (*q <= '9' ? *q - '0' : (*q | 32) - 'a' + 10);
      q++;
      dg++;
    }
    if (dg < 1 || dg > 4 || q >= w || *q != ':') break;
    n->ad[2 * k] = (unsigned char)(v >> 8);
    n->ad[2 * k + 1] = (unsigned char)v;
    k++;
    p = q + 1;
  }
  n->fam = 6;
  n->len = 16 * k;
  if (k == 0) return false;
  /* the leading part may also be text of an IPv4-mapped address */
  static const unsigned char mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  hm_net_t m = {.fam = 6, .len = 96};
  memcpy(m.ad, mapped, 16);
  return !net_overlap(n, &m);
}

static bool host_net(const char *h, hm_net_t *n) {
  char buf[GLOB_OVERLAP_MAX + 1];
  size_t hl = strlen(h);
  if (hl > GLOB_OVERLAP_MAX) return false;
  memcpy(buf, h, hl + 1);
  char *sl = strchr(buf, '/');
  int plen = -1;
  if (sl) {
    *sl++ = '\0';
    size_t dl = strlen(sl);
    if (dl < 1 || dl > 3) return false;
    plen = 0;
    for (size_t i = 0; i < dl; i++) {
      if (sl[i] < '0' || sl[i] > '9') return false;
      plen = plen * 10 + (sl[i] - '0');
    }
  }
  memset(n, 0, sizeof(*n));
  if (strpbrk(buf, "*?")) return !sl && wild_net(buf, n);
  if (strchr(buf, ':')) {
    if (inet_pton(AF_INET6, buf, n->ad) != 1) return false;
    n->fam = 6;
    n->len = plen < 0 ? 128 : plen;
    if (n->len > 128) return false;
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (n->len >= 96 && memcmp(n->ad, mapped, 12) == 0) {
      memmove(n->ad, n->ad + 12, 4);
      memset(n->ad + 4, 0, 12);
      n->fam = 4;
      n->len -= 96;
    }
  } else {
    if (inet_pton(AF_INET, buf, n->ad) != 1) return false;
    n->fam = 4;
    n->len = plen < 0 ? 32 : plen;
    if (n->len > 32) return false;
  }
  return true;
}

/* Do two networks share an address: same family, and the first min(len) bits equal. */
static bool net_overlap(const hm_net_t *x, const hm_net_t *y) {
  if (x->fam != y->fam) {
    /* the families differ, but an IPv6 prefix shorter than 96 bits that holds
     * ::ffff:0:0/96 holds every IPv4 address as well ("::/0", "::/4") */
    const hm_net_t *v6 = x->fam == 6 ? x : y;
    if (v6->len >= 96) return false;
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    for (int i = 0; i < v6->len; i += 8) {
      int left = v6->len - i;
      unsigned char mask = left >= 8 ? 0xff : (unsigned char)(0xff << (8 - left));
      if ((v6->ad[i / 8] & mask) != (mapped[i / 8] & mask)) return false;
    }
    return true;
  }
  int bits = x->len < y->len ? x->len : y->len;
  for (int i = 0; i < bits; i += 8) {
    int left = bits - i;
    unsigned char mask = left >= 8 ? 0xff : (unsigned char)(0xff << (8 - left));
    if ((x->ad[i / 8] & mask) != (y->ad[i / 8] & mask)) return false;
  }
  return true;
}

bool hostmask_overlap(const char *a, const char *b) {
  if (!a || !b)
    return true;
  char an[GLOB_OVERLAP_MAX + 1], au[GLOB_OVERLAP_MAX + 1], ah[GLOB_OVERLAP_MAX + 1];
  char bn[GLOB_OVERLAP_MAX + 1], bu[GLOB_OVERLAP_MAX + 1], bh[GLOB_OVERLAP_MAX + 1];
  if (!hm_split(a, an, au, ah) || !hm_split(b, bn, bu, bh))
    return glob_overlap(a, b);
  /* A CIDR host ("1.2.0.0/16") is not compared as text: a literal address or
   * CIDR on the other side is compared by its real prefix (families never
   * overlap); a wildcard (or a prefix that is not valid) makes it unknown and
   * it overlaps (fails closed); a plain name cannot. */
  bool ca = host_is_cidr(ah), cb = host_is_cidr(bh);
  if (ca || cb) {
    if (!(ca && cb) && host_kind(ca ? bh : ah) == 'n')
      return false;
    if (!glob_overlap(an, bn) || !glob_overlap(au, bu))
      return false;
    hm_net_t x, y;
    if (host_net(ah, &x) && host_net(bh, &y))
      return net_overlap(&x, &y);
    return true;
  }
  char ka = host_kind(ah), kb = host_kind(bh);
  if (ka != 'a' && kb != 'a' && ka != kb)
    return false;
  return glob_overlap(an, bn) && glob_overlap(au, bu) && glob_overlap(ah, bh);
}
