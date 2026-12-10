/* hub_resolve.h - host-name lookups for peer addresses (2.5.6,
 * docs/plans/2026-12-07_hub_hostname_plan.md).
 *
 * A peer address may be a host name.  getaddrinfo blocks, and the dial, hub
 * add and network join all run on the event loop, so those lookups go to one
 * resolver thread: hub_resolve_start queues a name, the thread looks it up,
 * and the core collects the answer with hub_resolve_take on a later pass of
 * the loop.  The thread starts with the first lookup (a hub whose peers are
 * all IP literals never starts it) and never touches hub_state_t.
 *
 * -setup runs before the loop and asks with hub_resolve_now (blocking).
 *
 * The outcome is one of a few fixed kinds, never gai_strerror's text: glibc
 * and musl word it differently, and the C and Rust consoles must print the
 * same bytes. */
#ifndef HUB_RESOLVE_H
#define HUB_RESOLVE_H

#include <stdbool.h>
#include <stdint.h>
#include "hub_addr.h"

/* Addresses kept from one lookup, in the resolver's order. */
#define HUB_RESOLVE_MAX 4
/* Lookups queued or running at once: a dial per peer plus a few console adds. */
#define HUB_RESOLVE_JOBS 16

enum {
  HUB_RESOLVE_OK = 0,
  HUB_RESOLVE_NOHOST,   /* the name does not exist, or has no IPv4/IPv6 address */
  HUB_RESOLVE_AGAIN,    /* no answer from DNS (a temporary failure)             */
  HUB_RESOLVE_FAIL,     /* any other failure                                    */
  HUB_RESOLVE_TIMEOUT   /* the core gave up waiting (never the thread's answer) */
};

typedef struct {
  uint64_t id;
  char name[HUB_ADDR_MAX];
  int err;                                   /* HUB_RESOLVE_*            */
  int n;                                     /* addresses, 0..MAX         */
  char addr[HUB_RESOLVE_MAX][HUB_IP_TEXT_MAX]; /* canonical IP text        */
} hub_resolve_result_t;

/* Queue a lookup of name (a valid host name).  The job id (> 0), or 0 when
 * the queue is full or the thread cannot start. */
uint64_t hub_resolve_start(const char *name);
/* One finished lookup into *out; false = none is ready. */
bool hub_resolve_take(hub_resolve_result_t *out);
/* Look name up now, blocking (-setup only); fills *out, returns out->err. */
int hub_resolve_now(const char *name, hub_resolve_result_t *out);
/* The outcome in words: "no such host", "DNS did not answer", ... */
const char *hub_resolve_err_text(int err);

#endif /* HUB_RESOLVE_H */
