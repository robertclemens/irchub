/* utf8_cut.h — cutting text into fixed buffers without splitting a UTF-8
 * character.  Byte-identical in irchub and ircbot.  The Rust ports cut at
 * character boundaries everywhere (cstr::trunc, sscanf), so these keep the
 * two implementations' output the same when a field is too long. */
#ifndef UTF8_CUT_H
#define UTF8_CUT_H

#include <stdarg.h>
#include <stddef.h>

/* Where a cut of s[0..len) must end so no character is split: len, or the
 * start of a trailing lead byte whose sequence runs past len. */
size_t utf8_cut(const char *s, size_t len);

/* snprintf / vsnprintf whose truncated result never ends in half a
 * character.  Return what vsnprintf returns. */
int usnprintf(char *buf, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int vusnprintf(char *buf, size_t cap, const char *fmt, va_list ap)
    __attribute__((format(printf, 3, 0)));

/* %.*s width for "at most max bytes of s" in whole characters. */
int uprec(const char *s, size_t max);

/* After a sscanf %N[...] / %Ns conversion: drop a trailing character the
 * width cut short. */
void utf8_drop_cut_tail(char *s);

/* sscanf whose %N[...] / %Ns conversions that filled their whole width N
 * drop a trailing character the width cut short (Rust's scanner stops at the
 * character before it).  Anything else is exactly sscanf. */
int usscanf(const char *str, const char *fmt, ...)
    __attribute__((format(scanf, 2, 3)));

#endif
