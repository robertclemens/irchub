/* field_codec: '|' inside one record field.  See field_codec.h. */
#include "field_codec.h"

#include <string.h>

static bool is_esc(const char *p) {
  return p[0] == '%' && ((p[1] == '7' && (p[2] == 'C' || p[2] == 'c')) ||
                         (p[1] == '2' && p[2] == '5'));
}

bool field_needs_escape(const char *in) {
  for (const char *p = in; *p; p++)
    if (*p == '|' || is_esc(p)) return true;
  return false;
}

bool field_escape(const char *in, char *out, size_t cap) {
  size_t o = 0;
  if (!cap) return false;
  for (const char *p = in; *p; p++) {
    const char *e = *p == '|' ? "%7C" : is_esc(p) ? "%25" : NULL;
    size_t n = e ? 3 : 1;
    if (o + n >= cap) {
      out[0] = '\0';
      return false;
    }
    if (e)
      memcpy(out + o, e, 3);
    else
      out[o] = *p;
    o += n;
  }
  out[o] = '\0';
  return true;
}

bool field_unescape(const char *in, char *out, size_t cap) {
  size_t o = 0;
  if (!cap) return false;
  for (const char *p = in; *p;) {
    char c = *p;
    size_t step = 1;
    if (is_esc(p)) {
      c = p[1] == '7' ? '|' : '%';
      step = 3;
    }
    if (o + 1 >= cap) {
      out[0] = '\0';
      return false;
    }
    out[o++] = c;
    p += step;
  }
  out[o] = '\0';
  return true;
}

const char *field_esc_tmp(const char *raw) {
  static char slot[FIELD_ESC_SLOTS][FIELD_ESC_CAP];
  static unsigned next;
  if (!raw || !field_needs_escape(raw)) return raw ? raw : "";
  char *o = slot[next++ % FIELD_ESC_SLOTS]; /* a slot only when one is used */
  field_escape(raw, o, FIELD_ESC_CAP);
  return o;
}

void field_unescape_inplace(char *s) {
  if (s && strchr(s, '%')) field_unescape(s, s, strlen(s) + 1);
}
