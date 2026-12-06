/* utf8_cut.c — see utf8_cut.h.  Byte-identical in irchub and ircbot. */
#include "utf8_cut.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

size_t utf8_cut(const char *s, size_t len) {
  const unsigned char *p = (const unsigned char *)s;
  if (len == 0) return 0;
  size_t i = len - 1;
  int back = 0;
  while (i > 0 && back < 3 && (p[i] & 0xC0) == 0x80) {
    i--;
    back++;
  }
  size_t need = p[i] >= 0xF0 && p[i] <= 0xF7 ? 4 : p[i] >= 0xE0 && p[i] < 0xF0 ? 3
              : p[i] >= 0xC0 && p[i] < 0xE0 ? 2 : 1;
  return i + need > len ? i : len;
}

int vusnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
  int r = vsnprintf(buf, cap, fmt, ap);
  if (cap > 0 && r >= 0 && (size_t)r >= cap) buf[utf8_cut(buf, cap - 1)] = '\0';
  return r;
}

int usnprintf(char *buf, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = vusnprintf(buf, cap, fmt, ap);
  va_end(ap);
  return r;
}

int uprec(const char *s, size_t max) {
  size_t n = strnlen(s, max);
  return (int)(n == max && s[n] ? utf8_cut(s, n) : n);
}

void utf8_drop_cut_tail(char *s) {
  size_t n = strlen(s);
  s[utf8_cut(s, n)] = '\0';
}

int usscanf(const char *str, const char *fmt, ...) {
  va_list ap, walk;
  va_start(ap, fmt);
  va_copy(walk, ap);
  int r = vsscanf(str, fmt, ap);
  va_end(ap);
  int k = 0; /* assigned conversions seen so far */
  for (const char *f = fmt; r > 0 && *f; f++) {
    if (*f != '%') continue;
    f++;
    if (*f == '%') continue;
    bool skip = false;
    if (*f == '*') {
      skip = true;
      f++;
    }
    size_t width = 0;
    while (*f >= '0' && *f <= '9') width = width * 10 + (size_t)(*f++ - '0');
    while (*f == 'h' || *f == 'l' || *f == 'j' || *f == 'z' || *f == 't' || *f == 'L') f++;
    char conv = *f;
    if (!conv) break;
    if (conv == '[') {
      f++;
      if (*f == '^') f++;
      if (*f == ']') f++;
      while (*f && *f != ']') f++;
      if (!*f) break;
    }
    if (skip) continue;
    if (conv == 'n') {
      (void)va_arg(walk, void *);
      continue;
    }
    if (k >= r) break;
    k++;
    if (conv == 's' || conv == '[') {
      char *out = va_arg(walk, char *);
      if (width && strlen(out) == width) utf8_drop_cut_tail(out);
    } else {
      (void)va_arg(walk, void *);
    }
  }
  va_end(walk);
  return r;
}
