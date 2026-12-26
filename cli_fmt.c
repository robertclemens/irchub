#include "cli_fmt.h"
#include "utf8_cut.h"

#include <ctype.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static int g_utf8 = -1; /* -1 = not looked at yet */

/* UTF-8 when the first set of LC_ALL, LC_CTYPE, LANG names it (the order
 * the C library itself uses); setlocale() is never called. */
static bool utf8(void) {
  if (g_utf8 < 0) {
    const char *v = getenv("LC_ALL");
    if (!v || !*v) v = getenv("LC_CTYPE");
    if (!v || !*v) v = getenv("LANG");
    char low[64] = "";
    for (size_t i = 0; v && v[i] && i < sizeof(low) - 1; i++)
      low[i] = (char)tolower((unsigned char)v[i]);
    g_utf8 = strstr(low, "utf-8") || strstr(low, "utf8");
  }
  return g_utf8 == 1;
}

const char *cli_g(cli_glyph_t g) {
  static const char *const U[] = {"─", "·", "✓", "✗", "…", "·"};
  static const char *const A[] = {"-", "-", "ok", "x", "...", "*"};
  if ((int)g < 0 || g > CLI_G_SECRET) return "?";
  return utf8() ? U[g] : A[g];
}

static void rep(const char *s, int n) {
  for (int i = 0; i < n; i++) fputs(s, stdout);
}

void cli_rule(void) {
  fputs(" ", stdout);
  rep(cli_g(CLI_G_RULE), CLI_W);
  fputs("\n", stdout);
}

void cli_header(const char *prog, const char *version, const char *what) {
  printf("\n %s %s %s %s\n", prog, version, cli_g(CLI_G_DOT), what);
  cli_rule();
}

void cli_step(int n, const char *title) { printf("\n %d  %s\n", n, title); }

/* Text wrapped at CLI_W, indented to the answers' column. */
static void wrap(const char *indent, const char *text) {
  size_t ind = strlen(indent);
  const char *p = text;
  while (*p) {
    while (*p == ' ') p++;
    if (!*p) break;
    size_t room = CLI_W > ind ? CLI_W - ind : 20, take = 0, last_space = 0;
    /* width counted in characters; a forced cut falls between them (CF2-2) */
    size_t chars = 0;
    while (p[take] && p[take] != '\n' && chars < room) {
      if (p[take] == ' ') last_space = take;
      take++;
      while (((unsigned char)p[take] & 0xC0) == 0x80) take++;
      chars++;
    }
    if (p[take] && p[take] != '\n' && last_space) take = last_space;
    size_t show = take;
    while (show && p[show - 1] == ' ') show--; /* no trailing blanks */
    printf("%s%.*s\n", indent, (int)show, p);
    p += take;
    if (*p == '\n') p++;
  }
}

void cli_note(const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vusnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  wrap("    ", buf);
}

void cli_kv(const char *label, const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vusnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  printf("    %-*s %s\n", CLI_LABEL_W, label, buf);
}

__attribute__((format(printf, 2, 0))) static void mark(cli_glyph_t g, const char *fmt, va_list ap) {
  char buf[1024];
  vusnprintf(buf, sizeof(buf), fmt, ap);
  printf("    %s %s\n", cli_g(g), buf);
}

void cli_ok(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  mark(CLI_G_OK, fmt, ap);
  va_end(ap);
}

void cli_err(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  mark(CLI_G_FAIL, fmt, ap);
  va_end(ap);
}

/* Legacy unlock uses the original C password bytes. New input is ASCII. */
bool cli_valid_input(const char *buf, size_t len, bool legacy) {
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c == 0 || (!legacy && (c < 0x20 || c > 0x7e))) return false;
  }
  return true;
}

static bool input_ended;
static bool keep_cut;

void cli_keep_cut(bool on) {
  keep_cut = on;
}

bool cli_input_ended(void) {
  return input_ended;
}

static cli_input_t read_line(char *buf, size_t len, bool legacy) {
  size_t used = 0;
  bool any = false, cr = false, invalid = false, long_line = false;
  cli_input_t status = CLI_INPUT_OK;
  int c;
  for (;;) {
    errno = 0;
    c = getchar();
    if (c == EOF) {
      if (ferror(stdin) && errno == EINTR) {
        clearerr(stdin);
        continue;
      }
      if (ferror(stdin)) status = CLI_INPUT_ERROR;
      else if (!any) status = CLI_INPUT_END;
      else if (cr) {
        if (!legacy) invalid = true;
        else if (used < len - 1) buf[used++] = '\r';
        else long_line = true;
      }
      break;
    }
    any = true;
    if (c == '\n') break;
    if (cr) {
      if (!legacy) invalid = true;
      else if (used < len - 1) buf[used++] = '\r';
      else long_line = true;
    }
    cr = c == '\r';
    if (cr) continue;
    if (c == 0 || (!legacy && (c < 0x20 || c > 0x7e))) invalid = true;
    if (used < len - 1) buf[used++] = (char)c;
    else long_line = true;
  }
  OPENSSL_cleanse(&c, sizeof(c));
  if (status == CLI_INPUT_OK) {
    if (invalid) status = CLI_INPUT_INVALID;
    else if (long_line) status = CLI_INPUT_LONG;
    else if (!cli_valid_input(buf, used, legacy)) status = CLI_INPUT_INVALID;
  }
  input_ended = status == CLI_INPUT_END || status == CLI_INPUT_ERROR;
  if (status == CLI_INPUT_LONG && keep_cut) buf[used] = '\0'; /* the cut text stays: 2.5.6's reading */
  else if (status != CLI_INPUT_OK) OPENSSL_cleanse(buf, len);
  else buf[used] = '\0';
  return status;
}

void cli_ask(const char *label, char *buf, size_t len) {
  for (;;) {
    printf("    %-*s ", CLI_LABEL_W, label);
    fflush(stdout);
    cli_input_t status = read_line(buf, len, false);
    if (status != CLI_INPUT_INVALID && status != CLI_INPUT_LONG) return;
    cli_err("enter printable ASCII within the field length");
  }
}

cli_input_t cli_read_hidden(char *buf, size_t len, bool legacy) {
  struct termios oldt;
  if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
    if (errno == ENOTTY) return read_line(buf, len, legacy);
    OPENSSL_cleanse(buf, len);
    return CLI_INPUT_ERROR;
  }
  struct termios newt = oldt;
  newt.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
  if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) != 0) {
    (void)tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    OPENSSL_cleanse(buf, len);
    return CLI_INPUT_ERROR;
  }
  struct termios applied;
  cli_input_t status = CLI_INPUT_ERROR;
  if (tcgetattr(STDIN_FILENO, &applied) == 0 &&
      !(applied.c_lflag & (ECHO | ECHONL)))
    status = read_line(buf, len, legacy);
  else
    OPENSSL_cleanse(buf, len);
  if (tcsetattr(STDIN_FILENO, TCSANOW, &oldt) != 0) {
    (void)tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    OPENSSL_cleanse(buf, len);
    return CLI_INPUT_ERROR;
  }
  return status;
}

cli_input_t cli_ask_secret(const char *label, char *buf, size_t len) {
  printf("    %-*s ", CLI_LABEL_W, label);
  fflush(stdout);
  cli_input_t status = cli_read_hidden(buf, len, false);
  if (status == CLI_INPUT_ERROR || status == CLI_INPUT_INVALID) return status;
  rep(cli_g(CLI_G_SECRET), 8);
  fputs("\n", stdout);
  return status;
}

bool cli_ask_yes(const char *label, bool dflt) {
  char a[16];
  for (;;) {
    printf("    %s %s ", label, dflt ? "(Y/n)" : "(y/N)");
    fflush(stdout);
    cli_input_t status = read_line(a, sizeof(a), false);
    if (status == CLI_INPUT_END || status == CLI_INPUT_ERROR) return false;
    if (status == CLI_INPUT_OK) return a[0] ? a[0] == 'y' || a[0] == 'Y' : dflt;
    cli_err("enter printable ASCII within the field length");
  }
}

void cli_summary(const char *title) {
  printf("\n %s %s ", cli_g(CLI_G_RULE), title);
  int used = 3 + (int)strlen(title) + 1; /* " ─ title " */
  rep(cli_g(CLI_G_RULE), CLI_W + 1 - used > 0 ? CLI_W + 1 - used : 3);
  fputs("\n", stdout);
}

void cli_skv(const char *label, const char *fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vusnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  printf("   %-*s %s\n", CLI_SLABEL_W, label, buf);
}

const char *cli_short(const char *s, char *out, size_t cap) {
  size_t n = s ? strlen(s) : 0;
  if (n <= 16) usnprintf(out, cap, "%s", s ? s : "");
  else usnprintf(out, cap, "%.*s%s%s", uprec(s, 8), s, cli_g(CLI_G_MORE), s + n - 4);
  return out;
}
