/* hub_resolve.h - host-name lookups for peer addresses (2.5.6,
 * docs/plans/2026-12-07_hub_hostname_plan.md).
 *
 * A peer address may be a host name.  getaddrinfo blocks, and the dial, hub
 * add and network join all run on the event loop, so those lookups go to a
 * small pool of resolver threads (HUB_RESOLVE_THREADS): hub_resolve_start
 * queues a name, a thread looks it up, and the core collects the answer with
 * hub_resolve_take on a later pass of the loop.  The threads start with the
 * first lookup (a hub whose peers are all IP literals never starts them) and
 * never touch hub_state_t.
 *
 * -setup runs before the loop and asks with hub_resolve_now (blocking).
 *
 * The outcome is one of a few fixed kinds, never gai_strerror's text: glibc
 * and musl word it differently, and the C and Rust consoles must print the
 * same bytes. */
#ifndef HUB_RESOLVE_H
#define HUB_RESOLVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "hub_addr.h"

/* Addresses kept from one lookup, in the resolver's order. */
#define HUB_RESOLVE_MAX 4
/* Lookups queued or running at once: a dial per peer plus a few console adds. */
#define HUB_RESOLVE_JOBS 16
#define HUB_RESOLVE_THREADS 3      /* resolver threads (RS-1) */
#define HUB_DIAL_RESOLVE_SECS 15   /* a peer dial lookup older than this is given up on */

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

/* 2.5.7 PL-2: forward-confirmed reverse DNS (FCrDNS) of a bot's addresses,
 * for the I| line of its config.  The same threads answer it: the PTR name
 * of an ip, kept only when it is a valid host name and resolves back to
 * that ip.  Answers are cached per ip (HUB_FCRDNS_CACHE entries, least
 * recently asked evicted), a confirmed name for HUB_FCRDNS_TTL, a miss
 * (no PTR, a bad name, no confirm) for HUB_FCRDNS_NEG_TTL.  A DNS failure
 * (no answer at all) keeps the name held, if any, and asks again after
 * HUB_FCRDNS_NEG_TTL.
 * At most HUB_FCRDNS_RUNNING lookups run at once, so one thread is always
 * left for peer dials, which go first. */
#define HUB_FCRDNS_CACHE   256
#define HUB_FCRDNS_TTL     3600   /* s a confirmed name is kept           */
#define HUB_FCRDNS_NEG_TTL 600    /* s a miss is kept                     */
#define HUB_FCRDNS_RUNNING (HUB_RESOLVE_THREADS - 1)

/* Queue a lookup of name (a valid host name).  The job id (> 0), or 0 when
 * the queue is full or the thread cannot start. */
uint64_t hub_resolve_start(const char *name);
/* One finished lookup into *out; false = none is ready. */
bool hub_resolve_take(hub_resolve_result_t *out);
/* Look name up now, blocking (-setup only); fills *out, returns out->err. */
int hub_resolve_now(const char *name, hub_resolve_result_t *out);
/* The event loop's view of ip's FCrDNS name: copies the cached name into
 * out ("" = none or not known yet) and returns true when there is one.  A
 * missing or stale entry queues a lookup (never blocks); a stale name is
 * still given until its answer replaces it. */
bool hub_fcrdns_name(const char *ip, char *out, size_t cap, time_t now);
/* One ip whose cached answer changed since it was last taken (its I| lines
 * need a push); false = none. */
bool hub_fcrdns_take_changed(char *ip, size_t cap);

/* The outcome in words: "no such host", "DNS did not answer", ... */
const char *hub_resolve_err_text(int err);

#endif /* HUB_RESOLVE_H */
