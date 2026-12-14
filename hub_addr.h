/* hub_addr.h - IP literals and host:port text (2.5.5 H4, IPv6 on the hub).
 *
 * The hub listens, accepts and dials over IPv4 and IPv6.  Every address it
 * keeps (client->ip, peers[].ip, bind_ip, listen_ip) is a bare IP literal in
 * canonical text: dotted quad for IPv4, RFC 5952 for IPv6 (lowercase, the
 * longest run of zero groups as "::", never a dotted tail), and an IPv4-mapped
 * ::ffff:a.b.c.d is always kept as plain a.b.c.d.  Only text shown or pasted
 * as host:port carries brackets: "[v6]:port", "v4:port" (the bot's hub dial
 * and pool_hostport_parse read the same form).
 *
 * hub_hostport_format is static inline so the console renderer
 * (hub_console_fmt.c, also built alone by the testnet's console fuzzer) needs
 * no other object.  Everything else lives in hub_addr.c. */
#ifndef HUB_ADDR_H
#define HUB_ADDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/* Longest canonical IP text + NUL ("ffff:...:ffff" is 39; INET6_ADDRSTRLEN). */
#define HUB_IP_TEXT_MAX   46
/* Longest IP literal text taken as input (strnlen bound before any parse). */
#define HUB_IP_INPUT_MAX  64
/* "[" + 63-byte host + "]:" + 5 port digits + NUL: any ip[64] field fits. */
/* A peer address (hub add, -setup, the config's peer| line): an IP literal
 * or a host name of at most 253 bytes, + NUL. */
#define HUB_ADDR_MAX      254
/* "[" + the longest address + "]:" + 5 port digits + NUL. */
#define HUB_HOSTPORT_MAX  (HUB_ADDR_MAX + 8)
/* hub_addr_canon's answer for a host name (an IP literal answers its family). */
#define HUB_ADDR_NAME     0x100

/* host:port text for display and paste lines: "[host]:port" when the host
 * holds a ':' (IPv6), else "host:port" (IPv4 output is byte-identical to the
 * old "%s:%d").  A NULL host prints "?"; a port outside 0..65535 prints 0
 * (none is ever stored; the bound keeps the text within HUB_HOSTPORT_MAX).
 * snprintf's return. */
static inline int hub_hostport_format(char *out, size_t cap, const char *host, long long port) {
  const char *h = host ? host : "?";
  bool v6 = strchr(h, ':') != NULL;
  unsigned p = port >= 0 && port <= 65535 ? (unsigned)port : 0u;
  return snprintf(out, cap, "%s%s%s:%u", v6 ? "[" : "", h, v6 ? "]" : "", p);
}

/* Raw parse of an IPv4 or IPv6 literal (inet_pton, never DNS) into a[16]
 * (IPv4 in a[0..3]).  AF_INET / AF_INET6, or 0.  A mapped ::ffff:a.b.c.d
 * comes back as AF_INET6: see hub_ip6_mapped / hub_ip_canon. */
int hub_ip_parse(const char *s, uint8_t a[16]);
/* a is in ::ffff:0:0/96 (an IPv4 address carried as IPv6). */
bool hub_ip6_mapped(const uint8_t a[16]);
/* Canonical text of fam/a into out (cap >= HUB_IP_TEXT_MAX); length or -1. */
int hub_ip_format(int fam, const uint8_t a[16], char *out, size_t cap);
/* Parse s, turn a mapped address into IPv4, write the canonical text: the
 * family it ends up as, or 0 (not a literal / no room). */
int hub_ip_canon(const char *s, char *out, size_t cap);
/* The canonical (unmapped) text of an accepted socket address; family or 0. */
int hub_sockaddr_ip(const struct sockaddr_storage *ss, char *out, size_t cap);
/* ip:port into ss for bind() / connect(): a literal only; family or 0. */
int hub_sockaddr_from_ip(const char *ip, int port, struct sockaddr_storage *ss,
                         socklen_t *len);
/* The key per-address limits count under (2.5.5 H4, review L1): an IPv6
 * client gets a whole /64 (one host's usual allotment), shown as
 * "2001:db8:1:2::/64"; IPv4 and anything else stays as given.  Returns out,
 * or ip itself when it is kept. */
const char *hub_limit_key(const char *ip, char *out, size_t cap);
/* "", "0.0.0.0" or an all-zero IPv6 literal ("::"): every address. */
bool hub_ip_is_wild(const char *ip);
/* 127.0.0.0/8 or ::1. */
bool hub_ip_is_loopback(const char *ip);
/* "[v6]:port", "host:port", or with defport > 0 a bare "host" / "[v6]".
 * host gets the address without brackets.  An unbracketed text with two or
 * more ':' ("::1:80") is refused as ambiguous: IPv6 with a port needs [ ].
 * Port: 1-5 digits, no sign or leading zero, 1-65535.  Syntax only: callers
 * that need a literal check host with hub_ip_parse. */
/* A host name a peer address may hold: LDH labels of 1-63 bytes ('-' never
 * first or last), 253 bytes at most, no trailing dot, at least one dot or
 * the single label "localhost", and a last label that is not all digits (so
 * a mistyped IPv4 address such as 999.1.1.1 is never taken for a name).
 * Letters in either case; hub_addr_canon lowers them. */
bool hub_hostname_valid(const char *s);
/* A peer address into its stored form: an IP literal as hub_ip_canon (its
 * family back), a host name in lowercase (HUB_ADDR_NAME back), else 0. */
int hub_addr_canon(const char *s, char *out, size_t cap);
/* The address is a host name (stored form): what the dial looks up. */
bool hub_addr_is_name(const char *addr);
bool hub_hostport_parse(const char *in, char *host, size_t hcap, int *port, int defport);

#endif /* HUB_ADDR_H */
