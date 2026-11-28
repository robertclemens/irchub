/* field_codec: '|' inside one record field (2.5.5 plan H3).
 *
 * IRC allows '|' in nicks and channel names; our records are '|'-separated.
 * A name is written with '|' as "%7C", and '%' as "%25" only where it would
 * otherwise read as an escape (before 7C, 7c or 25).  Decoding turns %7C, %7c
 * and %25 back and keeps every other '%' as it is.  A value with no '|' and no
 * such '%' sequence is byte-identical either way, so older nodes and stored
 * values read the same.  Byte-identical in irchub and ircbot. */
#ifndef FIELD_CODEC_H
#define FIELD_CODEC_H

#include <stdbool.h>
#include <stddef.h>

/* raw -> field.  False (out = "") when the result does not fit in cap. */
bool field_escape(const char *in, char *out, size_t cap);
/* field -> raw.  False (out = "") when it does not fit; never longer than in,
 * so out may be in itself. */
bool field_unescape(const char *in, char *out, size_t cap);
/* True when in holds something field_escape would change. */
bool field_needs_escape(const char *in);
/* An escaped copy of raw for a record writer's argument list: one of
 * FIELD_ESC_SLOTS rotating static buffers (single-threaded callers only).
 * "" when it does not fit (the record's own checks then refuse it). */
#define FIELD_ESC_SLOTS 8
#define FIELD_ESC_CAP   1600
const char *field_esc_tmp(const char *raw);
/* Decode s in place. */
void field_unescape_inplace(char *s);

#endif
