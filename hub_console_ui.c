/* SSH admin console — one session's user interface.  docs/console.md.
 *
 * Runs on the console thread only.  Everything the admin sees is built here:
 * the line-mode transcript (TERM=dumb, the testnet's interface) and the
 * full-screen irssi-style console (output pane, network tree, status bar,
 * input line), with the key parser, the command language and the sanitizer
 * that keeps text from bots, peers and logs from reaching the terminal as
 * escape sequences.  No libssh, no hub_state_t. */
#include "hub_console_fmt.h"
#include "utf8_cut.h"
#include "hub_addr.h"
#include "field_codec.h"
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <strings.h>

/* ==========================================================================
 * Byte buffers
 * ========================================================================== */
/* Room for n more bytes; false (and b->oom) when it cannot be had.  The old
 * block is wiped: it may hold a typed key. */
static bool cbuf_room(cbuf_t *b, size_t n) {
  if (b->len + n <= b->cap) return true;
  size_t cap = b->cap ? b->cap : 4096;
  while (cap < b->len + n) cap *= 2;
  unsigned char *np = malloc(cap);
  if (!np) {
    b->oom = true;
    return false;
  }
  if (b->p) {
    memcpy(np, b->p, b->len);
    secure_wipe(b->p, b->cap);
    free(b->p);
  }
  b->p = np;
  b->cap = cap;
  return true;
}

void cbuf_add(cbuf_t *b, const void *data, size_t n) {
  if (n == 0 || !cbuf_room(b, n)) return;
  memcpy(b->p + b->len, data, n);
  b->len += n;
}

void cbuf_adds(cbuf_t *b, const char *s) { cbuf_add(b, s, strlen(s)); }

static void cbuf_addf(cbuf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void cbuf_addf(cbuf_t *b, const char *fmt, ...) {
  char tmp[512];
  va_list ap;
  va_start(ap, fmt);
  int n = vusnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  /* UI1-3: when cut, vusnprintf has moved the NUL back to a UTF-8 boundary:
   * the text is strlen(tmp), not the buffer size. */
  if (n > 0) cbuf_add(b, tmp, (size_t)n < sizeof(tmp) ? (size_t)n : strlen(tmp));
}

void cbuf_consume(cbuf_t *b, size_t n) {
  if (n >= b->len) {
    if (b->p) secure_wipe(b->p, b->len);
    b->len = 0;
    return;
  }
  memmove(b->p, b->p + n, b->len - n);
  b->len -= n;
  secure_wipe(b->p + b->len, n);
}

void cbuf_free(cbuf_t *b) {
  if (b->p) secure_wipe(b->p, b->cap);
  free(b->p);
  b->p = NULL;
  b->len = b->cap = 0;
}

/* ==========================================================================
 * Text: UTF-8, display width, sanitizer (docs/console.md §5)
 * ========================================================================== */
size_t console_utf8_len(const unsigned char *p, size_t n) {
  size_t len;
  unsigned min, cp;
  if (n == 0) return 0;
  if (p[0] < 0x80) return 1;
  if (p[0] >= 0xC2 && p[0] <= 0xDF)      { len = 2; min = 0x80;    cp = p[0] & 0x1F; }
  else if (p[0] >= 0xE0 && p[0] <= 0xEF) { len = 3; min = 0x800;   cp = p[0] & 0x0F; }
  else if (p[0] >= 0xF0 && p[0] <= 0xF4) { len = 4; min = 0x10000; cp = p[0] & 0x07; }
  else return 0;
  if (n < len) return 0;
  for (size_t i = 1; i < len; i++) {
    if ((p[i] & 0xC0) != 0x80) return 0;
    cp = (cp << 6) | (p[i] & 0x3F);
  }
  if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
  return len;
}

/* Code point of a valid sequence (console_utf8_len said len). */
static unsigned utf8_cp(const unsigned char *p, size_t len) {
  if (len == 1) return p[0];
  unsigned cp = p[0] & (len == 2 ? 0x1Fu : len == 3 ? 0x0Fu : 0x07u);
  for (size_t i = 1; i < len; i++) cp = (cp << 6) | (p[i] & 0x3F);
  return cp;
}

size_t console_sanitize(const char *in, size_t n, char *out, size_t cap) {
  const unsigned char *p = (const unsigned char *)in;
  size_t o = 0;
  if (cap == 0) return 0;
  for (size_t i = 0; i < n && o + 1 < cap;) {
    unsigned char c = p[i];
    if (c == '\t') {
      out[o++] = ' ';
      i++;
    } else if (c < 0x20 || c == 0x7f) {
      i++;
    } else if (c < 0x80) {
      out[o++] = (char)c;
      i++;
    } else {
      size_t ul = console_utf8_len(p + i, n - i);
      if (!ul) {
        out[o++] = '?';
        i++;
        continue;
      }
      unsigned cp = utf8_cp(p + i, ul);
      if ((cp >= 0x80 && cp <= 0x9F) ||   /* C1 controls */
          /* UI1-2 / FM1-1: bidi and invisible format controls reorder or hide
           * text on a bidi-aware terminal: dropped like C1. */
          cp == 0x061C || cp == 0x200E || cp == 0x200F ||
          (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x2069) ||
          cp == 0xFEFF) {
        i += ul;
        continue;
      }
      if (o + ul >= cap) break;
      memcpy(out + o, p + i, ul);
      o += ul;
      i += ul;
    }
  }
  out[o] = '\0';
  return o;
}

/* Terminal cells a code point takes: 0 for combining marks, 2 for the wide
 * East Asian ranges and emoji, else 1.  Mirrored in irchub.rs. */
static int cp_width(unsigned cp) {
  if (cp >= 0x0300 && cp <= 0x036F) return 0;
  if (cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFE0F) return 0;
  if ((cp >= 0x1100 && cp <= 0x115F) || (cp >= 0x2E80 && cp <= 0xA4CF) ||
      (cp >= 0xAC00 && cp <= 0xD7A3) || (cp >= 0xF900 && cp <= 0xFAFF) ||
      (cp >= 0xFE30 && cp <= 0xFE4F) || (cp >= 0xFF00 && cp <= 0xFF60) ||
      (cp >= 0xFFE0 && cp <= 0xFFE6) || (cp >= 0x1F300 && cp <= 0x1F64F) ||
      (cp >= 0x1F900 && cp <= 0x1F9FF) || (cp >= 0x20000 && cp <= 0x3FFFD))
    return 2;
  return 1;
}

/* Decode the next character of an already-sanitized string. */
static size_t next_char(const char *s, size_t n, unsigned *cp, int *w) {
  size_t ul = console_utf8_len((const unsigned char *)s, n);
  if (!ul) ul = 1;
  *cp = utf8_cp((const unsigned char *)s, ul);
  *w = cp_width(*cp);
  return ul;
}

/* Case-insensitive (ASCII) substring test. */
static bool ci_contains(const char *hay, const char *needle) {
  size_t nl = strlen(needle);
  if (nl == 0) return true;
  for (; *hay; hay++)
    if (strncasecmp(hay, needle, nl) == 0) return true;
  return false;
}

static int str_width(const char *s);
int console_str_width(const char *s) { return str_width(s); }
int console_uprec(const char *s, size_t max) { return uprec(s, max); }
size_t console_next_char(const char *s, size_t n, unsigned *cp, int *w) {
  return next_char(s, n, cp, w);
}

static int str_width(const char *s) {
  int w = 0;
  size_t n = strlen(s);
  for (size_t i = 0; i < n;) {
    unsigned cp;
    int cw;
    i += next_char(s + i, n - i, &cp, &cw);
    w += cw;
  }
  return w;
}

/* End offset of the segment of `s` (from `start`) that fits in `width` cells
 * (hard wrap).  Always advances by at least one character. */
static size_t wrap_end(const char *s, size_t len, size_t start, int width) {
  int w = 0;
  size_t i = start;
  while (i < len) {
    unsigned cp;
    int cw;
    size_t ul = next_char(s + i, len - i, &cp, &cw);
    if (w + cw > width && i > start) break;
    w += cw;
    i += ul;
  }
  return i;
}

/* At most this many rows of one scrollback line: sb_layout draws no more, and
 * wrap_rows counts no more, so sb_floor / scroll_view page by what is drawn. */
#define SB_LINE_ROWS 256

static int wrap_rows(const char *s, int width) {
  size_t len = strlen(s);
  if (len == 0 || width <= 0) return 1;
  int rows = 0;
  for (size_t i = 0; i < len && rows < SB_LINE_ROWS; rows++) i = wrap_end(s, len, i, width);
  return rows;
}

/* ==========================================================================
 * Scrollback: a ring of sanitized lines, each with a colour class
 * ========================================================================== */

typedef struct {
  char   *text;
  uint8_t kind;
  uint8_t level;      /* log view: LOG_ERROR..LOG_DEBUG */
} sline_t;

typedef struct {
  sline_t  *v;
  int       cap;
  long long first;    /* sequence number of the oldest line kept */
  long long next;     /* sequence number the next line gets      */
} sback_t;

static void sb_init(sback_t *sb, int cap) {
  sb->v = calloc((size_t)cap, sizeof(sline_t));
  sb->cap = sb->v ? cap : 0;
  sb->first = sb->next = 0;
}

static void sb_free(sback_t *sb) {
  for (int i = 0; i < sb->cap; i++) free(sb->v[i].text);
  free(sb->v);
  sb->v = NULL;
  sb->cap = 0;
}

static void sb_add(sback_t *sb, const char *text, int kind, int level) {
  if (!sb->cap) return;
  sline_t *l = &sb->v[sb->next % sb->cap];
  free(l->text);
  l->text = strdup(text);
  l->kind = (uint8_t)kind;
  l->level = (uint8_t)level;
  sb->next++;
  if (sb->next - sb->first > sb->cap) sb->first = sb->next - sb->cap;
}

static const sline_t *sb_get(const sback_t *sb, long long seq) {
  if (seq < sb->first || seq >= sb->next || !sb->cap) return NULL;
  return &sb->v[seq % sb->cap];
}

static void sb_clear(sback_t *sb) {
  for (int i = 0; i < sb->cap; i++) {
    free(sb->v[i].text);
    sb->v[i].text = NULL;
  }
  sb->first = sb->next;
}

/* ==========================================================================
 * Key parser
 * ========================================================================== */
enum {
  K_NONE = 0, K_CHAR, K_ENTER, K_BS, K_TAB, K_UP, K_DOWN, K_LEFT, K_RIGHT,
  K_HOME, K_END, K_PGUP, K_PGDN, K_DEL, K_ESC, K_F, K_ALT, K_ALT_LEFT,
  K_ALT_RIGHT, K_CTRL, K_PASTE_BEGIN, K_PASTE_END
};

typedef struct {
  int      type;
  unsigned cp;   /* K_CHAR / K_ALT: the character; K_F: 1-12; K_CTRL: letter */
} ckey_t;

/* Decode one CSI / SS3 sequence (without the leading ESC).  The xterm,
 * PuTTY, linux-console, rxvt and tmux spellings of the same key all land on
 * the same ckey_t. */
static ckey_t decode_seq(const unsigned char *s, size_t n) {
  ckey_t k = {K_NONE, 0};
  if (n >= 2 && s[0] == 'O') {             /* SS3 */
    switch (s[1]) {
    case 'A': k.type = K_UP; break;
    case 'B': k.type = K_DOWN; break;
    case 'C': k.type = K_RIGHT; break;
    case 'D': k.type = K_LEFT; break;
    case 'H': k.type = K_HOME; break;
    case 'F': k.type = K_END; break;
    case 'P': k.type = K_F; k.cp = 1; break;
    case 'Q': k.type = K_F; k.cp = 2; break;
    case 'R': k.type = K_F; k.cp = 3; break;
    case 'S': k.type = K_F; k.cp = 4; break;
    case 'M': k.type = K_ENTER; break;
    }
    return k;
  }
  if (n < 2 || s[0] != '[') return k;
  if (n == 3 && s[1] == '[') {             /* linux console F1-F5: ESC [ [ A */
    if (s[2] >= 'A' && s[2] <= 'E') { k.type = K_F; k.cp = (unsigned)(s[2] - 'A' + 1); }
    return k;
  }
  unsigned char fin = s[n - 1];
  /* parameters: ESC [ p1 ; p2 fin */
  int p1 = 0, p2 = 0, which = 0;
  for (size_t i = 1; i + 1 < n; i++) {
    if (s[i] >= '0' && s[i] <= '9') {
      int *p = which ? &p2 : &p1;
      if (*p < 1000) *p = *p * 10 + (s[i] - '0');
    } else if (s[i] == ';') {
      which = 1;
    }
  }
  bool alt = (p2 == 3 || p2 == 4);          /* xterm modifier 3 = Alt */
  switch (fin) {
  case 'A': k.type = K_UP; break;
  case 'B': k.type = K_DOWN; break;
  case 'C': k.type = alt ? K_ALT_RIGHT : K_RIGHT; break;
  case 'D': k.type = alt ? K_ALT_LEFT : K_LEFT; break;
  case 'H': k.type = K_HOME; break;
  case 'F': k.type = K_END; break;
  case 'P': k.type = K_F; k.cp = 1; break;
  case 'Q': k.type = K_F; k.cp = 2; break;
  case 'R': k.type = K_F; k.cp = 3; break;
  case 'S': k.type = K_F; k.cp = 4; break;
  case '~':
    switch (p1) {
    case 1: case 7: k.type = K_HOME; break;
    case 4: case 8: k.type = K_END; break;
    case 3: k.type = K_DEL; break;
    case 5: k.type = K_PGUP; break;
    case 6: k.type = K_PGDN; break;
    case 11: case 12: case 13: case 14: case 15:
      k.type = K_F; k.cp = (unsigned)(p1 - 10); break;
    case 17: case 18: case 19: case 20: case 21:
      k.type = K_F; k.cp = (unsigned)(p1 - 11); break;
    case 23: case 24: k.type = K_F; k.cp = (unsigned)(p1 - 12); break;
    case 200: k.type = K_PASTE_BEGIN; break;
    case 201: k.type = K_PASTE_END; break;
    }
    break;
  }
  return k;
}

/* Length of a complete escape sequence at s (s[0] == ESC), 0 if it is not
 * complete yet, -1 if it can never be one (then ESC stands alone). */
static int seq_complete(const unsigned char *s, size_t n) {
  if (n < 2) return 0;
  if (s[1] == '[') {
    if (n >= 3 && s[2] == '[') return n >= 4 ? 4 : 0;   /* ESC [ [ A */
    for (size_t i = 2; i < n; i++) {
      if (s[i] >= 0x40 && s[i] <= 0x7e) return (int)i + 1;
      if (i > 16) return -1;
    }
    return 0;
  }
  if (s[1] == 'O') return n >= 3 ? 3 : 0;
  return 2;                                            /* Alt + key */
}

/* ==========================================================================
 * Session state
 * ========================================================================== */
enum { V_CONSOLE = 0, V_LOG, V_NET, V_UPG, V_STATS, V_COUNT };
static const char *const VIEW_NAME[V_COUNT] = {"console", "log", "network",
                                               "upgrades", "stats"};

/* y/N, type an exact word, or type a number that becomes the payload */
typedef enum { CF_NONE = 0, CF_YN, CF_TYPE } confirm_t;

/* What a request in flight was for: replies come back in order. */
enum { RQ_USER = 0, RQ_PRE, RQ_VIEW_UPG, RQ_VIEW_STATS, RQ_VIEW_RUN };

/* A read made before a confirmation so the question can name the object
 * (D2): what it reads, and what the question is built from. */
enum pre {
  PRE_NONE = 0, PRE_BOT_DEL, PRE_PEER_DEL, PRE_OPT, PRE_USER_DEL,
  PRE_USER_KEY, PRE_UPG_START, PRE_NET_JOIN, PRE_POOL_TLS
};

typedef struct {
  int  kind;
  int  seq;              /* the command number */
  char words[32];        /* "bot list" */
  char audit[320];       /* what the audit line says was asked */
  int  audit_level;
  int  mode;             /* FMT_MODE_* */
  char run_id[64];       /* RQ_VIEW_RUN: the run asked for */
} pending_rq_t;

#define MAX_PENDING_RQ 16
#define MAX_QUEUED_LINES 256
#define MAX_AUDIT 16

typedef struct {
  char name[64];
  int  hubs_up, hubs_total, bots_on, bots_total;
  char upg[24];
  bool frozen, rollup, split;
  int  loglevel, consolelevel;
  bool have;
} status_t;

/* The command a pre-read is for, and what its question needs. */
typedef struct {
  int           pre;
  uint8_t       op;
  unsigned char payload[1024];
  size_t        len;
  char          arg[256];      /* the object: uuid, #, name, flags        */
  char          extra[2][CONSOLE_INPUT_MAX]; /* upgrade start: hub=, nodes= (never cut: M-18) */
  pending_rq_t  rq;
} pend_cmd_t;

/* One entry of the full-screen console view: a finished line, or a reply
 * kept as it came so it can be laid out again at a new width (D5). */
typedef struct {
  char   *text;     /* a line, or NULL for a reply                         */
  uint8_t kind;
  char   *reply;    /* the reply's records                                 */
  char    words[32];
  int     mode;
} centry_t;

struct console_ui {
  bool line_mode, ascii;
  int  cols, rows;
  char admin[CONSOLE_NAME_MAX], ip[64], hubname[64];
  /* this admin's flags, from the core's "me" event (user_flags plan R4):
   * a command the flags do not cover is refused here, before any y/N; the
   * hub checks again.  have_flags false = not told yet, no check. */
  char flags[USER_FLAGS_MAX + 1];
  bool have_flags;
  cbuf_t term, core;

  /* input line */
  char in[CONSOLE_INPUT_MAX];
  int  in_len, in_cur;          /* bytes */
  int  in_scroll;               /* first visible cell */
  char *hist[CONSOLE_HISTORY];
  int  hist_n, hist_pos;
  char hist_stash[CONSOLE_INPUT_MAX];

  /* key parser */
  unsigned char esc[32];
  int  esc_len;
  long long esc_ms;
  bool pasting;
  unsigned char utf8[4];
  int  utf8_len;
  bool last_cr;

  /* commands */
  int  seq;
  int  ncmds;                   /* commands run, for the goodbye line */
  bool user_busy;               /* a user command is in flight */
  pending_rq_t rq[MAX_PENDING_RQ];
  int  rq_n;
  char *queued[MAX_QUEUED_LINES];
  int  queued_n;
  confirm_t confirming;
  int  confirm_seq;
  char confirm_want[128];
  uint8_t confirm_op;
  unsigned char confirm_payload[1024];
  size_t confirm_len;
  pending_rq_t confirm_rq;
  pend_cmd_t pend;
  /* line mode: events held back while a command's output is pending */
  cbuf_t held;
  unsigned long dropped;

  /* display settings (docs/console.md §2 display) */
  bool raw;                     /* display format raw */
  int  width_set;               /* line mode: 0 default, -1 auto, else n */
  bool events_on;               /* line mode: human event lines */
  bool greeted;
  long long now_ms, start_ms;

  /* data from the core */
  status_t st;
  char *tree;                   /* rows, '\n'-separated */
  char *upg_text, *stats_text;  /* view 4 / 5 replies */
  /* View 4: the history run picked with the arrows, and its details. */
  int  upg_sel, upg_runs;
  char upg_sel_id[64];
  char *run_text;
  char run_id[64];              /* what run_text was last asked for */
  long long run_rev;
  long long upg_at, stats_at;
  char last_upg[256];
  bool log_on;                  /* line mode: "log on" */
  int  log_sub_level;

  /* full screen */
  int  view;
  sback_t sb[V_COUNT];          /* V_CONSOLE and V_LOG are used */
  int view_lines[V_COUNT];      /* views 4 and 5: lines the last draw laid out */
  centry_t *ent;                /* V_CONSOLE entries, a ring */
  long long ent_first, ent_next;
  int  render_w;                /* width the console view was laid out at */
  long long anchor[V_COUNT];    /* bottom line shown; -1 = live */
  bool act[V_COUNT];
  bool pane_user_off;           /* F3 on a wide terminal */
  bool overlay;                 /* F3 on a narrow terminal */
  int  log_show;                /* LOG_ERROR..LOG_DEBUG */
  char filter[128];
  bool paused;
  long long paused_next;        /* log lines at/after this are held */
  char search[128];
  bool searching;               /* the input line is a search prompt */
  int  net_sel;
  char **prev_rows;
  int  prev_n;
  bool dirty, full_redraw;
  long long resize_ms, last_draw_ms, last_clock_ms;
  long long last_input_ms;
  bool started;

  int       idle_s;                /* hub set ssh idle                       */
  int       cmd_n, cmd_s;          /* hub set ssh cmdrate                    */
  long long rate_start_ms;         /* start of the current command window    */
  int       rate_used;             /* commands started in it                 */
  bool      from_queue;            /* run_line is replaying a held line      */

  char audit_msg[MAX_AUDIT][384];
  int  audit_lvl[MAX_AUDIT];
  int  audit_n;

  bool closing;
  char close_why[64];
};

/* ==========================================================================
 * Command table (docs/console.md §2): <noun> <verb> [args] (D15)
 * ========================================================================== */
enum bk {
  B_NONE, B_ARG, B_PIPE, B_PEER_ADD, B_HUB_SHOW, B_CHAN_ADD, B_CHAN_SET,
  B_CHAN_OP, B_OPT_SET, B_LOG_SET, B_PURGE, B_HUB_SET, B_ACL, B_USER_LIST,
  B_USER_ADD, B_USER_SET, B_USER_MASK, B_UPG_RELEASES, B_UPG_HISTORY, B_UPG_KEEP, B_UPG_START, B_FIXED, B_LOCAL,
  B_CHAN_MODES, B_BAN, B_NET_SET, B_USER_CHAN, B_CHAN_KICK, B_POOL, B_NET_JOIN, B_FLOOD
};

#define POOL_ADD_USAGE \
  "server add <host[:port]> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>]"
#define POOL_SET_USAGE \
  "server set <host[:port]|uuid> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>] [enabled=on|off] [port=<1-65535>]"

/* A server setting typed as two words ("port 6697"): the words server add
 * and server set take. */
static bool pool_set_key(const char *w, bool add) {
  static const char *const keys[] = {"weight", "max", "tls", "enabled", "port"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
    if (!strcmp(w, keys[i])) return !add || i < 3;
  return false;
}

typedef struct {
  const char *cmd, *sub;
  uint8_t     op;
  enum bk     build;
  int         nargs, optargs;
  confirm_t   confirm;
  int         pre;
  const char *fixed;
  const char *usage;
  const char *help;
  const char *args;     /* help <group>: a second line for the arguments */
} cmd_def_t;

static const cmd_def_t CMDS[] = {
  {"help", NULL, 0, B_LOCAL, 0, 4, CF_NONE, 0, NULL, "help [group [command [topic ...]]]", "the command groups, one group's commands, one command in full, or one of its topics (? does the same)", NULL},
  {"quit", NULL, 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "quit", "close this console", NULL},
  {"exit", NULL, 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "exit", "the same as quit: close this console", NULL},
  {"bot", "list", CMD_ADMIN_LIST_FULL, B_NONE, 0, 0, CF_NONE, 0, NULL, "bot list", "every registered bot: state, hub, version, last seen", NULL},
  {"bot", "show", CMD_ADMIN_LIST_FULL, B_ARG, 1, 0, CF_NONE, 0, NULL, "bot show <uuid|nick>", "one bot in detail", NULL},
  {"bot", "summary", CMD_ADMIN_LIST_SUMMARY, B_NONE, 0, 0, CF_NONE, 0, NULL, "bot summary", "every bot's nick and uuid", NULL},
  {"bot", "revoked", CMD_ADMIN_LIST_REVOKED, B_NONE, 0, 0, CF_NONE, 0, NULL, "bot revoked", "deleted bots: told to wipe their config if they ever connect", NULL},
  {"bot", "add", CMD_ADMIN_CREATE_BOT, B_PIPE, 3, 0, CF_NONE, 0, NULL, "bot add <nick> <uuid> <key>", "register a bot from the identity its -setup printed", "uuid and key: run ./ircbot -id on the bot's host"},
  {"bot", "del", CMD_ADMIN_DEL, B_ARG, 1, 0, CF_YN, PRE_BOT_DEL, NULL, "bot del <uuid|nick>", "delete a bot everywhere for good (asks y/N; wipes its config and stops it)", NULL},
  {"bot", "move", CMD_ADMIN_BOT_MOVE, B_PIPE, 2, 1, CF_NONE, 0, NULL, "bot move <uuid|nick> hub [<to>] | server <to>", "move a bot to another of its hubs, or its IRC link to another pool server; hub with no <to> drops its hub link (it dials a hub of its list)", "works from any hub; hub list shows where bots are"},
  {"bot", "rekey", CMD_ADMIN_REKEY_BOT, B_ARG, 1, 0, CF_NONE, 0, NULL, "bot rekey <uuid>", "how to rekey a bot (only the bot can)", NULL},
  {"bot", "resync", CMD_ADMIN_BOT_RESYNC, B_ARG, 1, 0, CF_NONE, 0, NULL, "bot resync <uuid|nick|all>", "send a bot (or every bot) its whole config again, from whichever hub it is on", NULL},
  {"bot", "tree", CMD_CONSOLE, B_FIXED, 0, 0, CF_NONE, 0, "get|tree", "bot tree", "every hub and bot as a tree", NULL},
  {"bot", "set", CMD_ADMIN_NET_SET, B_NET_SET, 0, 3, CF_NONE, 0, NULL, "bot set [flood <cmd|msg|ctcp> <N:S|off|default> | ignoretime <min|default> | sendq <B:I|default> | cron <global|nick|uuid> <on|off>]", "show the bot settings, or change one (every bot gets it; cron: every bot, or one until the next global)", NULL},
  {"hub", "show", CMD_ADMIN_GET_PUBKEY, B_HUB_SHOW, 0, 1, CF_NONE, 0, NULL, "hub show [#|uuid|name]", "this hub (identity, key, listener, counts), alone or by its own uuid / name, or one linked hub in detail", NULL},
  {"hub", "list", CMD_ADMIN_LIST_PEERS, B_NONE, 0, 0, CF_NONE, 0, NULL, "hub list", "the other hubs, the mesh links and their health", NULL},
  {"hub", "add", CMD_ADMIN_ADD_PEER, B_PEER_ADD, 5, 0, CF_NONE, 0, NULL, "hub add <ip|host> <port> <uuid> <name|-> <key>", "link another hub", "uuid and key: hub show or ./irchub -id on that hub"},
  {"hub", "del", CMD_ADMIN_DEL_PEER, B_ARG, 1, 0, CF_YN, PRE_PEER_DEL, NULL, "hub del <uuid|name>", "unlink a hub from this hub only (shows which hubs and bots still list it; asks y/N)", NULL},
  {"hub", "set", 0, B_HUB_SET, 0, 4, CF_NONE, 0, NULL, "hub set <setting> <value> | hub set ssh|conn [<name> <value|default>] | hub set <#|uuid|name> key <key> | hub set <#|uuid|name> address <ip|host> [<port>] | hub set cron <global|#|uuid|name> <on|off>", "name, bindip, bindip6, port, pubkey or autopurge; ssh and conn: this hub's connection limits (alone: the table); <hub> key: replace a linked hub's key; <hub> address: a linked hub that moved; cron: every hub, or one until the next global", NULL},
  {"hub", "sync", CMD_ADMIN_SYNC_MESH, B_NONE, 0, 0, CF_NONE, 0, NULL, "hub sync", "send a full sync to every linked hub", NULL},
  {"hub", "stats", CMD_ADMIN_STATS, B_NONE, 0, 0, CF_NONE, 0, NULL, "hub stats", "traffic, connections and maintenance timers", NULL},
  {"hub", "rekey", CMD_ADMIN_REGEN_KEYS, B_NONE, 0, 0, CF_TYPE, 0, NULL, "hub rekey", "new hub keypair; every other hub and bot must re-learn it", NULL},
  {"hub", "purge", CMD_ADMIN_PURGE_TOMBSTONES, B_PURGE, 1, 0, CF_YN, 0, NULL, "hub purge <now|days>", "purge tombstones now, or those older than <days> (daily: hub set autopurge)", NULL},
  {"log", "show", CMD_CONSOLE, B_FIXED, 0, 0, CF_NONE, 0, "get|log", "log show", "log levels, sizes and this session's log", NULL},
  {"log", "set", 0, B_LOG_SET, 2, 0, CF_NONE, 0, NULL, "log set file|console|size <value>", "the file or console ring level, or the file size limit", "level: none error warning info debug or 0-4 · size: <MB>, <n>k or <n>b, at most 1024 MB"},
  {"log", "on", 0, B_LOCAL, 0, 1, CF_NONE, 0, NULL, "log on [level]", "line mode: stream hub log lines", NULL},
  {"log", "off", 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "log off", "line mode: stop the log lines", NULL},
  {"log", "filter", 0, B_LOCAL, 1, 64, CF_NONE, 0, NULL, "log filter <text|clear>", "full screen: log view lines containing <text>", NULL},
  {"acl", "list", CMD_ADMIN_LIST_ALLOWLIST, B_NONE, 0, 0, CF_NONE, 0, NULL, "acl list", "the allow and deny lists, and the temporary blocks in force", NULL},
  {"acl", "add", 0, B_ACL, 2, 1, CF_NONE, 0, NULL, "acl add allow|deny <ip[/n]> [console] [global] [reason]", "add an address or network (console: applies only to SSH logins; global: deny on every hub), with an optional reason", NULL},
  {"acl", "del", 0, B_ACL, 2, 2, CF_YN, 0, NULL, "acl del allow|deny <ip[/n]> [console] [global]", "remove an address or network (asks y/N; global: from every hub)", NULL},
  {"acl", "unblock", CMD_ADMIN_ACL_UNBLOCK, B_ARG, 1, 0, CF_NONE, 0, NULL, "acl unblock <ip>", "lift a temporary block now and forget its repeats", "acl list shows the blocks"},
  {"option", "list", CMD_ADMIN_GET_OPT_FLAGS, B_NONE, 0, 0, CF_NONE, 0, NULL, "option list", "the network option flags", NULL},
  {"option", "set", CMD_ADMIN_SET_OPT_FLAGS, B_OPT_SET, 1, 0, CF_YN, PRE_OPT, NULL, "option set <flags|->", "set the network option flags (- clears)", NULL},
  {"user", "list", 0, B_USER_LIST, 0, 1, CF_NONE, 0, NULL, "user list [admin|oper]", "every user (or one role): key, last seen, masks", NULL},
  {"user", "show", CMD_ADMIN_MATCH, B_ARG, 1, 0, CF_NONE, 0, NULL, "user show <name|*>", "one user (or all) with masks and their last use", NULL},
  {"user", "add", 0, B_USER_ADD, 5, 0, CF_NONE, 0, NULL, "user add admin|oper <name> <key> <mask> <flags|channels>", "add an admin (with flags) or an oper (with channels)", "admin flags: +a full, or b c h o u · oper channels: * or #a,#b"},
  {"user", "del", CMD_ADMIN_DEL_ADMIN, B_ARG, 1, 0, CF_YN, PRE_USER_DEL, NULL, "user del <name>", "remove a user and their masks", NULL},
  {"user", "set", CMD_ADMIN_SET_USERKEY, B_USER_SET, 3, 0, CF_YN, PRE_USER_KEY, NULL, "user set <name> key <key> | user set <name> flags <+x-y>", "replace a user's key (asks y/N), or an admin's flags", NULL},
  {"user", "chan", CMD_ADMIN_USER_ACCESS, B_USER_CHAN, 3, 0, CF_NONE, 0, NULL, "user chan add|del <name> <#chan|*>", "give an oper a channel (or * = every channel), or take it away", NULL},
  {"user", "mask", 0, B_USER_MASK, 3, 0, CF_NONE, 0, NULL, "user mask add|del <name> <mask>", "add or remove a usermask (del asks y/N)", NULL},
  {"channel", "list", CMD_ADMIN_LIST_CHANNELS, B_NONE, 0, 0, CF_NONE, 0, NULL, "channel list", "every managed channel with its settings", NULL},
  {"channel", "show", CMD_ADMIN_LIST_CHANNELS, B_ARG, 1, 0, CF_NONE, 0, NULL, "channel show <#chan>", "one channel in detail", NULL},
  {"channel", "who", CMD_CHAN_WHO, B_ARG, 1, 0, CF_NONE, 0, NULL, "channel who <#chan>", "topic, modes and members, as one bot in the channel sees them now", NULL},
  {"channel", "add", CMD_ADMIN_ADD_CHANNEL, B_CHAN_ADD, 1, 1, CF_NONE, 0, NULL, "channel add <#chan> [key]", "add (or re-add) a channel", NULL},
  {"channel", "del", CMD_ADMIN_DEL_CHANNEL, B_ARG, 1, 0, CF_YN, 0, NULL, "channel del <#chan>", "remove it from every bot (asks y/N)", NULL},
  {"channel", "mode", CMD_ADMIN_CHAN_MODE, B_CHAN_MODES, 1, 3, CF_NONE, 0, NULL, "channel mode <#chan> [<+modes> [key] [limit] | -]", "show the channel's modes, or store them and apply them once", "modes: i m n p s t k l · - = the network default"},
  {"channel", "set", CMD_ADMIN_CHAN_SET, B_CHAN_SET, 1, 48, CF_NONE, 0, NULL, "channel set <#chan|default> [+opt|-opt|<name> <value>|flood <type> <N:S|off>]", "show a channel's settings, or change them (default = the network default)", NULL},
  {"channel", "op", CMD_ADMIN_OP_USER, B_CHAN_OP, 2, 0, CF_NONE, 0, NULL, "channel op <#chan> <nick>", "have one opped bot op a user", NULL},
  {"channel", "invite", CMD_ADMIN_INVITE_USER, B_CHAN_OP, 2, 0, CF_NONE, 0, NULL, "channel invite <#chan> <nick>", "have one opped bot invite a user", NULL},
  {"channel", "kick", CMD_ADMIN_KICK_USER, B_CHAN_KICK, 2, 0, CF_NONE, 0, NULL, "channel kick <#chan> <nick> [reason]", "have one opped bot kick a user (never a bot or authorised user)", NULL},
  {"channel", "ban", CMD_ADMIN_BAN, B_BAN, 2, 0, CF_NONE, 0, NULL, "channel ban <#chan|*> <mask> [<min>|perm] [sticky] [reason]", "the same as ban add: list a ban, and one opped bot sets it now", NULL},
  {"server", "list", CMD_ADMIN_POOL, B_POOL, 0, 0, CF_NONE, 0, NULL, "server list", "the IRC servers every hub-managed bot dials from, and the bots on each", NULL},
  {"server", "add", CMD_ADMIN_POOL, B_POOL, 1, 4, CF_NONE, 0, NULL, POOL_ADD_USAGE, "add a server to the pool (or bring back a removed one); tls= says how bots connect (off when not given)", NULL},
  {"server", "set", CMD_ADMIN_POOL, B_POOL, 2, 8, CF_NONE, PRE_POOL_TLS, NULL, POOL_SET_USAGE, "change one server's tls setting, weight, cap, port or whether bots use it", NULL},
  {"server", "del", CMD_ADMIN_POOL, B_POOL, 1, 1, CF_YN, 0, NULL, "server del <host[:port]|uuid> [force]", "remove a server (asks y/N; the last usable one only with force)", NULL},
  {"server", "clear", CMD_ADMIN_POOL, B_POOL, 1, 0, CF_NONE, 0, NULL, "server clear <host[:port]|uuid>", "undo a wrong-network flag", NULL},
  {"server", "order", CMD_ADMIN_POOL, B_POOL, 0, 1, CF_NONE, 0, NULL, "server order [nick|uuid]", "each bot's assigned server and where it is now; name one for its whole order", NULL},
  {"server", "rebalance", CMD_ADMIN_POOL, B_POOL, 0, 1, CF_NONE, 0, NULL, "server rebalance [force|stop]", "how many bots are off their assigned server; force moves them there in waves", NULL},
  {"server", "network", CMD_ADMIN_POOL, B_POOL, 0, 5, CF_NONE, 0, NULL, "server network [show | set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> maxperhost=<0-100>]", "the IRC network the bots check for: show it, or set its name, other names, the pace gap, maxperhost", NULL},
  {"network", "show", CMD_ADMIN_NETWORK, B_FIXED, 0, 0, CF_NONE, 0, "show", "network show", "this hub's network id, whether it is sealed, the hubs the network knows, held bots", NULL},
  {"network", "join", CMD_ADMIN_NETWORK, B_NET_JOIN, 6, 0, CF_YN, PRE_NET_JOIN, NULL, "network join <netid> <ip|host> <port> <uuid> <name|-> <key>", "join a network (only a hub with no hubs and no bots; asks y/N)", "netid: network show on a hub of it; the rest as hub add"},
  {"ban", "list", CMD_ADMIN_BAN, B_BAN, 0, 1, CF_NONE, 0, NULL, "ban list [#chan|*]", "the network's listed bans (one channel, or * = every channel)", NULL},
  {"ban", "add", CMD_ADMIN_BAN, B_BAN, 2, 0, CF_NONE, 0, NULL, "ban add <#chan|*> <mask> [<min>|perm] [sticky] [reason]", "list a ban; one opped bot sets it on the channel now (never on a bot or user)", NULL},
  {"ban", "del", CMD_ADMIN_BAN, B_BAN, 2, 0, CF_NONE, 0, NULL, "ban del <#chan|*> <mask>", "remove a listed ban", NULL},
  {"flood", "list", CMD_ADMIN_FLOOD, B_FLOOD, 0, 1, CF_NONE, 0, NULL, "flood list [bot]", "the ignores bots hold now: command, message and CTCP floods, and quiet mode", NULL},
  {"flood", "clear", CMD_ADMIN_FLOOD, B_FLOOD, 2, 0, CF_NONE, 0, NULL, "flood clear <bot> <host|user|all>", "have a bot drop its ignores of a host or user (all: every ignore and quiet mode; asks y/N)", NULL},
  {"upgrade", "status", CMD_ADMIN_UPGRADE_STATUS, B_FIXED, 0, 0, CF_NONE, 0, "", "upgrade status", "the upgrade run on this hub", NULL},
  {"upgrade", "releases", CMD_ADMIN_UPGRADE_STATUS, B_UPG_RELEASES, 0, 0, CF_NONE, 0, NULL, "upgrade releases", "releases both products offer, and the nodes", NULL},
  {"upgrade", "history", CMD_ADMIN_UPGRADE_STATUS, B_UPG_HISTORY, 0, 1, CF_NONE, 0, NULL, "upgrade history [<run>]", "the last upgrade runs; <run> shows one with every node", NULL},
  {"upgrade", "keep", CMD_ADMIN_UPGRADE_STATUS, B_UPG_KEEP, 1, 0, CF_NONE, 0, NULL, "upgrade keep <1-20>", "how many runs every hub keeps (default 10)", NULL},
  {"upgrade", "start", CMD_ADMIN_UPGRADE_NET, B_UPG_START, 1, 4, CF_YN, PRE_UPG_START, NULL, "upgrade start bot=<ver> [hub=<ver>] [nodes=<a,b=c>]", "start a rolling network upgrade (shows the plan, asks y/N)", NULL},
  {"upgrade", "abort", CMD_ADMIN_UPGRADE_STATUS, B_FIXED, 0, 0, CF_YN, 0, "abort", "upgrade abort", "stop the run and roll back", NULL},
  {"upgrade", "continue", CMD_ADMIN_UPGRADE_STATUS, B_FIXED, 0, 0, CF_YN, 0, "continue", "upgrade continue", "resume an upgrade on hold, leaving behind the node it waits for", NULL},
  {"upgrade", "forget", CMD_ADMIN_UPGRADE_STATUS, B_FIXED, 0, 0, CF_YN, 0, "forget", "upgrade forget", "drop the roll-up plan on every hub", NULL},
  {"display", "show", 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "display show", "this session's display settings", NULL},
  {"display", "view", 0, B_LOCAL, 1, 0, CF_NONE, 0, NULL, "display view <1-5>", "full screen: console, log, network, upgrades, stats", NULL},
  {"display", "pane", 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "display pane", "full screen: show or hide the tree pane (F3)", NULL},
  {"display", "ascii", 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "display ascii", "plain ASCII glyphs for this session (again: Unicode)", NULL},
  {"display", "format", 0, B_LOCAL, 1, 0, CF_NONE, 0, NULL, "display format pretty|raw", "laid-out output, or the records as the hub sends them", NULL},
  {"display", "width", 0, B_LOCAL, 1, 0, CF_NONE, 0, NULL, "display width <60-250|auto>", "line mode: the output width", NULL},
  {"display", "events", 0, B_LOCAL, 1, 0, CF_NONE, 0, NULL, "display events on|off", "line mode: a line for each hub, bot and upgrade change", NULL},
  {"display", "clear", 0, B_LOCAL, 0, 0, CF_NONE, 0, NULL, "display clear", "full screen: clear the current view", NULL},
};
#define NCMDS ((int)(sizeof(CMDS) / sizeof(CMDS[0])))

/* The root nouns, in help order, with what each groups. */
static const struct {
  const char *name, *what;
} GROUPS[] = {
  {"bot", "registered bots"},      {"hub", "this hub and the hubs it links to"},
  {"log", "the hub log"},          {"acl", "IP allow / deny lists"},
  {"option", "network option flags"}, {"user", "admins and opers"},
  {"channel", "managed channels"},
  {"server", "the IRC server pool and network"}, {"network", "this hub's network id"},
  {"ban", "listed bans"},
  {"flood", "bots' flood ignores"},
  {"upgrade", "rolling upgrades"},
  {"display", "this session's screen"},
};
#define NGROUPS ((int)(sizeof(GROUPS) / sizeof(GROUPS[0])))

/* The admin flag a command needs to change something (user_flags plan §2):
 * shown by help, checked before a request goes out (ui_flag_needed; the hub
 * checks every request again).  "a/o": +a for an admin, +o for an oper. */
static const struct {
  const char *cmd, *sub, *flag;
} CMD_FLAGS[] = {
  {"bot", "add", "b"},
  {"bot", "del", "b"},     {"bot", "rekey", "b"},
  {"bot", "move", "b"},
  {"bot", "resync", "b"},
  {"bot", "set", "b"},
  {"hub", "add", "h"},     {"hub", "del", "h"},       {"hub", "set", "h"},
  {"hub", "sync", "h"},    {"hub", "rekey", "h"},     {"hub", "purge", "h"},
  {"log", "set", "h"},     {"acl", "add", "h"},       {"acl", "del", "h"},
  {"acl", "unblock", "h"},
  {"option", "set", "a"},
  {"user", "add", "a/o"},  {"user", "del", "a/o"},    {"user", "set", "a/o"},
  {"user", "mask", "a/o"}, {"user", "chan", "o"},
  {"channel", "add", "c"}, {"channel", "del", "c"},   {"channel", "mode", "c"},
  {"channel", "set", "c"}, {"channel", "op", "c"},    {"channel", "invite", "c"},
  {"channel", "kick", "c"}, {"channel", "ban", "c"},
  {"ban", "add", "c"},     {"ban", "del", "c"},
  {"server", "add", "s"},  {"server", "set", "s"},    {"server", "del", "s"},
  {"server", "clear", "s"}, {"server", "network", "s"}, {"server", "rebalance", "s"},
  {"network", "join", "a"},
  {"flood", "clear", "a"},
  {"upgrade", "start", "u"}, {"upgrade", "abort", "u"}, {"upgrade", "forget", "u"},
  {"upgrade", "continue", "u"},
  {"upgrade", "keep", "u"},
};
#define NCMDFLAGS ((int)(sizeof(CMD_FLAGS) / sizeof(CMD_FLAGS[0])))

static const char *cmd_flag(const cmd_def_t *d) {
  for (int i = 0; d->sub && i < NCMDFLAGS; i++)
    if (!strcmp(CMD_FLAGS[i].cmd, d->cmd) && !strcmp(CMD_FLAGS[i].sub, d->sub))
      return CMD_FLAGS[i].flag;
  return NULL;
}

/* The commands with a view form that needs no flag. */
static bool cmd_flag_dual(const cmd_def_t *d) {
  return d->sub && ((!strcmp(d->cmd, "bot") && !strcmp(d->sub, "set")) ||
                    (!strcmp(d->cmd, "hub") && !strcmp(d->sub, "set")) ||
                    (!strcmp(d->cmd, "channel") &&
                     (!strcmp(d->sub, "mode") || !strcmp(d->sub, "set"))) ||
                    (!strcmp(d->cmd, "server") && !strcmp(d->sub, "network")));
}

static const char *flag_word(char f) {
  switch (f) {
  case 'a': return "full admin";
  case 'b': return "bots";
  case 'c': return "channels";
  case 'h': return "hub";
  case 'o': return "opers";
  case 's': return "servers";
  case 'u': return "upgrades";
  default:  return "?";
  }
}

/* The commands flag f allows, from CMD_FLAGS: "bot add, del · ban add".
 * "a/o" rows count for a and for o. */
static void flag_cmds(char f, char *out, size_t cap) {
  size_t o = 0;
  const char *prev = NULL;
  out[0] = '\0';
  for (int i = 0; i < NCMDFLAGS; i++) {
    const char *fl = CMD_FLAGS[i].flag;
    bool hit = !strcmp(fl, "a/o") ? f == 'a' || f == 'o' : fl[0] == f && !fl[1];
    if (!hit || o + 1 >= cap) continue;
    bool same = prev && !strcmp(prev, CMD_FLAGS[i].cmd);
    int w = same ? usnprintf(out + o, cap - o, ", %s", CMD_FLAGS[i].sub)
                 : usnprintf(out + o, cap - o, "%s%s %s", o ? " · " : "", CMD_FLAGS[i].cmd,
                            CMD_FLAGS[i].sub);
    if (w > 0) o += (size_t)w < cap - o ? (size_t)w : cap - o - 1;
    prev = CMD_FLAGS[i].cmd;
  }
}

/* help <group> <command> (§2.2): each argument, then examples that run as
 * typed.  args: "name\ttext" lines; examples: one per line. */
#define EX_UUID "00010203-0405-4607-8809-0a0b0c0d0e0f"
#define EX_KEY  "O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig=="
static const struct {
  const char *cmd, *sub, *args, *examples;
} CMD_HELP[] = {
  {"help", NULL,
   "group\tone of: bot hub log acl option user channel ban upgrade display\n"
   "command\tone of that group's commands: its arguments, its topics and examples\n"
   "topic\ta setting or keyword the command takes (help <group> <command> lists them), "
   "then any topic under that one (help hub set ssh preauth)\n"
   "?\ttyped in place of help it does the same; Tab completes every level",
   "help\nhelp bot\nhelp bot set\nhelp bot set cron\nhelp hub set ssh preauth\n? upgrade start"},
  {"quit", NULL, NULL, "quit"},
  {"exit", NULL, "(alias)\tthe same command as quit", "exit"},
  {"bot", "list", NULL, "bot list"},
  {"bot", "show", "uuid|nick\tthe bot's uuid or its current nick (Tab completes both)",
   "bot show alpha\nbot show " EX_UUID},
  {"bot", "summary", NULL, "bot summary"},
  {"bot", "revoked", NULL, "bot revoked"},
  {"bot", "add",
   "nick\tthe bot's IRC nick\n"
   "uuid\tthe bot's uuid.  Where to get it: on the bot's host, in its directory, run "
   "./ircbot -id (it asks for the config password unless .ircbot.pass is there); it "
   "prints the uuid, the key and this whole bot add line.  -setup printed the same two "
   "values when the bot was made\n"
   "key\tthe bot's 88-character base64 public key, from the same ./ircbot -id",
   "bot add alpha " EX_UUID " " EX_KEY},
  {"bot", "del", "uuid|nick\tthe bot's uuid or its nick (Tab completes both); asks y/N.  The "
   "bot is told to wipe its config and exit, now if it is connected, else whenever it next "
   "connects to any hub; its uuid can never be added again",
   "bot del alpha\nbot del " EX_UUID},
  {"bot", "move", "uuid|nick\ta connected bot, on this hub or any other (Tab completes both); "
   "the bot's own hub does the move, and checks your +b itself\n"
   "hub|server\thub: another hub in the bot's own hub list (a key it pinned) that is linked to "
   "the bot's hub; server: a usable server of the pool\n"
   "to\tthe hub's name or uuid, or the server's host[:port].  hub with no <to> drops the bot's "
   "hub link: it dials a hub of its list again (maybe the same one)",
   "bot move alpha hub hub2\nbot move alpha hub\nbot move alpha server irc2.example.net:6667"},
  {"bot", "rekey", "uuid\tthe bot's uuid; prints how to rekey it on its host",
   "bot rekey " EX_UUID},
  {"bot", "resync", "uuid|nick|all\tthe bot's uuid or its nick (Tab completes both), or all.  "
   "Bots are normally sent only what changed and check what they hold against the hub at each "
   "keepalive, pulling the whole config on any mismatch; this sends it whole now, from the hub "
   "each bot is connected to",
   "bot resync alpha\nbot resync all"},
  {"bot", "tree", NULL, "bot tree"},
  {"flood", "list", "bot\tone bot's ignores (its uuid or nick; Tab completes both); alone: every "
   "bot's.  Each row: the kind (cmd: a user's commands, msg / ctcp: a host's messages or CTCPs, "
   "quiet: the bot's ignore table filled within a minute), the source, the limit it went over, "
   "and since / until",
   "flood list\nflood list alpha"},
  {"flood", "clear", "bot\tthe bot's uuid or nick (Tab completes both)\n"
   "host|user|all\tthe host or user name a row of flood list shows, or all: every ignore, and "
   "quiet mode ends (asks y/N).  The bot drops them and reports back; flood list shows the rest",
   "flood clear alpha evil.example.net\nflood clear alpha all"},
  {"bot", "set",
   "(none)\tshows every bot setting: its value, where it comes from, its default\n"
   "flood <type>\tcmd, msg or ctcp (below), then N:S = more than N in S seconds trips it "
   "(N 1-1000, S 1-3600), off = no limit, default = back to the built-in\n"
   "ignoretime\tminutes (1-1440), or default\n"
   "sendq\tB:I = B lines (1-100) at once, then one every I ms (0-10000, 0 = no delay), or "
   "default\n"
   "cron\tglobal, or a bot's nick or uuid, then on or off: the keepalive crontab line on "
   "each bot's host (global = every bot; one bot keeps its own until the next global).  "
   "help bot set cron has the whole of it\n"
   "(scope)\tflood, ignoretime and sendq: every bot on every hub gets the same values; only "
   "cron can be set per bot",
   "bot set\nbot set flood cmd 10:30\nbot set flood msg off\nbot set ignoretime 20\nbot set sendq 5:250\nbot set sendq default\n"
   "bot set cron global on\nbot set cron alpha off"},
  {"hub", "show", "#|uuid|name\talone or this hub's own uuid / name: this hub; else a linked "
   "hub by the number hub list shows, its uuid, or its name",
   "hub show\nhub show 1\nhub show east"},
  {"hub", "list", NULL, "hub list"},
  {"hub", "add",
   "ip|host\tthe other hub's address: an IPv4 or IPv6 address, or a host name.  A host name "
   "is looked up before the hub is added (a name that does not resolve is refused) and again "
   "for every connection attempt; hub show <hub> shows what it resolved to\n"
   "port\tits listening port, 1-65535\n"
   "uuid\tits uuid.  Where to get it: hub show in that hub's console, or ./irchub -id in "
   "that hub's directory on its host (it asks for the config password unless .irchub.pass "
   "is there); -id also prints this whole hub add line\n"
   "name|-\ta name for it, or - to learn its name from that hub\n"
   "key\tits 88-character public key, from the same hub show or ./irchub -id.  Its "
   "hub_public.b64 is only -setup's copy and goes stale after a hub rekey there",
   "hub add 203.0.113.7 6697 " EX_UUID " east " EX_KEY "\n"
   "hub add 203.0.113.7 6697 " EX_UUID " - " EX_KEY "\n"
   "hub add east.example.org 6697 " EX_UUID " east " EX_KEY},
  {"hub", "del", "uuid|name\tthe hub's uuid or name, as hub list shows it. It is unlinked on this "
   "hub only: first you see which other hubs link to it and which bots list it, with what "
   "to run on each (hub del there, -hub on the bot)",
   "hub del east\nhub del " EX_UUID},
  {"hub", "set",
   "setting\tname, bindip, bindip6, port, pubkey or autopurge; alone it shows them all. ssh and conn "
   "are this hub's connection limits: hub set ssh | hub set conn show them; ssh <name> "
   "<value|default> changes one (ssh: preauth preauthip sessions grace authtries idle "
   "authfail connect block cmdrate; conn: perip churn authfail startups). N:S is N per S seconds; "
   "block doubles per repeat within 24 h up to 24 h. A change applies to the next "
   "connection\n"
   "value\tname: this hub's name · bindip: the address it listens on · bindip6: a second, "
   "IPv6-only one beside an IPv4 bindip (off = none) · port: 1-65535 · "
   "pubkey: the key its private key derives (a new key is hub rekey) · "
   "autopurge: days to keep tombstones, 0 = off\n"
   "#|uuid|name key\ta linked hub (its number in hub list, its uuid, or its name), then "
   "key and its new 88-character public key: hub show or ./irchub -id on that hub\n"
   "cron\tglobal, or a hub's list number, uuid or name (this hub's too), then on or off: the "
   "keepalive crontab line on each hub's host (global = every hub; one hub keeps its own until "
   "the next global).  help hub set cron has the whole of it",
   "hub set\nhub set name west\nhub set port 6697\nhub set autopurge 30\nhub set ssh\n"
   "hub set ssh preauth 16\nhub set ssh authfail 3:3600\nhub set conn perip 8\n"
   "hub set conn churn 30:10:30\nhub set east key " EX_KEY "\n"
   "hub set cron global on\nhub set cron east off"},
  {"hub", "sync", NULL, "hub sync"},
  {"hub", "stats", NULL, "hub stats"},
  {"hub", "rekey", "(confirm)\tyou type this hub's name to go ahead; every other hub and bot "
   "must then learn the new key",
   "hub rekey"},
  {"hub", "purge", "now|days\tnow purges every tombstone; a number purges those older "
   "than that many days (asks y/N).  To purge on a schedule: hub set autopurge <days>, "
   "checked daily on every hub.  Deleted bots stay on bot revoked either way",
   "hub purge now\nhub purge 30"},
  {"log", "show", NULL, "log show"},
  {"log", "set",
   "file|console|size\twhich: the log file's level, the console ring's level, or the file "
   "size limit\n"
   "value\ta level (none error warning info debug, or 0-4) for file and console; for size "
   "<MB>, <n>k or <n>b, at most 1024 MB",
   "log set file info\nlog set console debug\nlog set size 50\nlog set size 512k"},
  {"log", "on", "level\tnone error warning info debug, or 0-4 (default info)",
   "log on\nlog on debug"},
  {"log", "off", NULL, "log off"},
  {"log", "filter", "text|clear\tthe rest of the line is the text a log view line must "
   "contain (any case); clear drops the filter",
   "log filter UPGRADE\nlog filter east\nlog filter clear"},
  {"acl", "list", NULL, "acl list"},
  {"acl", "add",
   "allow|deny\twhich list\n"
   "ip[/n]\tan IPv4 or IPv6 address, or a network as address/prefix\n"
   "console\toptional scope word: the entry applies only once the connection says SSH "
   "(bots and other hubs are not affected); without it the entry applies to everything\n"
   "global\toptional, deny only: the entry goes to every hub of the network and wins over "
   "their allow lists; never your own address, a hub's or a bot's\n"
   "reason\toptional, the rest of the line (120 bytes, no |); quote it if it starts with "
   "console or global.  acl list shows it, and who added the entry",
   "acl add allow 203.0.113.0/24\nacl add deny 198.51.100.9 port scanner\nacl add allow 203.0.113.7 console\nacl add deny 192.0.2.0/24 global scanners"},
  {"acl", "del",
   "allow|deny\twhich list\n"
   "ip[/n]\tthe entry exactly as acl list shows it\n"
   "console\tgive it for an entry that was added with it (asks y/N)\n"
   "global\ta global entry: removed from every hub",
   "acl del deny 198.51.100.9\nacl del allow 203.0.113.7 console\nacl del deny 192.0.2.0/24 global"},
  {"acl", "unblock",
   "ip\tthe address as acl list shows it under Blocked (IPv6: any address of the /64, or "
   "the /64 itself); lifts its block on everything and on the console, and its next block "
   "starts from the base length again",
   "acl unblock 198.51.100.9\nacl unblock 2001:db8:1:2::/64"},
  {"option", "list", NULL, "option list"},
  {"option", "set", "flags|-\tthe whole new set of flag letters (it replaces the old "
   "set; option list explains each); - clears them all (asks y/N)",
   "option set h\noption set -"},
  {"user", "list", "admin|oper\tonly that role (default both)",
   "user list\nuser list oper"},
  {"user", "show", "name|*\ta user's name, or * for every user", "user show admin\nuser show *"},
  {"user", "add",
   "admin|oper\tthe role\n"
   "name\tthe user's name\n"
   "key\ttheir 88-character public key (keygen's <stamp>_<name>.public.b64)\n"
   "mask\ta first usermask, nick!user@host (* and ? match)\n"
   "flags\tan admin: +a for a full admin (every command), or the letters of what they may "
   "change: b bots, c channels, h hub, o opers, u upgrades (+chu; listed below); every "
   "admin may log in and view everything\n"
   "channels\tan oper: * for every channel, or the channels, comma-separated (#ircbot,#dev); "
   "on each they may op, invite, unban, key",
   "user add admin admin2 " EX_KEY " admin2!*@* +a\n"
   "user add admin dana " EX_KEY " dana!*@* +chu\n"
   "user add oper alice " EX_KEY " alice!*@*.example.net *\n"
   "user add oper alice " EX_KEY " alice!*@*.example.net #ircbot"},
  {"user", "del", "name\tthe user, either role; their masks go too (an admin: type the "
   "name to confirm; an oper: y/N)", "user del alice"},
  {"user", "set",
   "name\tthe user\n"
   "key|flags\tthe setting: key (anyone's; your own needs no flag) or flags (an admin's, "
   "needs +a)\n"
   "value\tkey: their new 88-character public key (asks y/N) · flags: +c-u adds and removes, "
   "chu or +a replaces them all (the letters are listed below)",
   "user set alice key " EX_KEY "\nuser set dana flags +b-u\nuser set dana flags +a"},
  {"user", "chan",
   "add|del\tgive the channel, or take it away\n"
   "name\tthe oper\n"
   "#chan|*\ta channel, or * for every channel; * and channels exclude each other (add * "
   "drops the channels, add #c drops *), del * takes everything away",
   "user chan add alice #ops\nuser chan del alice #dev\nuser chan add alice *\nuser chan del alice *"},
  {"user", "mask",
   "add|del\tadd a mask, or remove one (del asks y/N)\n"
   "name\tthe user\n"
   "mask\tnick!user@host (* and ? match)",
   "user mask add alice alice!*@203.0.113.*\nuser mask del alice alice!*@*.example.net"},
  {"channel", "list", NULL, "channel list"},
  {"channel", "show", "#chan\tthe channel's name", "channel show #ops"},
  {"channel", "who", "#chan\tthe channel; one bot in it (no ops needed) is picked to answer",
   "channel who #ops"},
  {"channel", "add", "#chan\tthe channel's name\nkey\tits channel key, if it has one",
   "channel add #ops\nchannel add #ops s3cret"},
  {"channel", "del", "#chan\tthe channel; every bot parts it (asks y/N)", "channel del #ops"},
  {"channel", "mode",
   "#chan\tthe channel; alone it shows its stored and live modes\n"
   "+modes\tthe modes it should have, from i m n p s t k l with + and - (+nt, +stnkl key 20, "
   "-i); stored on every hub and bot, then applied once by one opped bot\n"
   "key, limit\tthe argument +k takes (no space or comma, 30 bytes), then the one +l takes "
   "(1-99999), left to right\n"
   "-\tgo back to the network default (+nt unless the network sets one)",
   "channel mode #ops\nchannel mode #ops +nt\nchannel mode #ops +stnkl s3cret 20\n"
   "channel mode #ops -"},
  {"channel", "set",
   "#chan|default\tthe channel, or default for the network default every channel inherits; "
   "alone it lists every setting, its value, where it comes from and its default\n"
   "+name -name\tturn an on/off option (below) on or off; several in one line\n"
   "name value\ta valued setting (below) and its new value, or default to drop the "
   "channel's own value and inherit again\n"
   "flood type\tone of the channel floods (below), then N:S = more than N in S seconds from "
   "one host trips it, off = no limit here, default = inherit\n"
   "(who)\tonly unauthorised members are acted on, and only by an opped bot",
   "channel set #ops\nchannel set #ops +bitch +enforcemodes\nchannel set #ops bantime 60\n"
   "channel set #ops bantime default\nchannel set #ops flood join 10:60\n"
   "channel set #ops flood chan off\nchannel set default -dynamicbans"},
  {"channel", "op", "#chan\tthe channel\nnick\tthe user's current nick on IRC",
   "channel op #ops alice"},
  {"channel", "invite", "#chan\tthe channel\nnick\tthe user's current nick on IRC",
   "channel invite #ops alice"},
  {"channel", "kick",
   "#chan\tthe channel\nnick\tthe user's current nick on IRC (never a bot or an authorised "
   "user)\nreason\tthe rest of the line (120 bytes; default: kicked)",
   "channel kick #ops mallory\nchannel kick #ops mallory stop flooding"},
  {"channel", "ban",
   "(alias)\tthe same command as ban add, with the same arguments\n"
   "#chan|*\tthe channel (one opped bot there sets the ban now), or * for every managed "
   "channel (the bots set it as they sweep)\n"
   "mask\tnick!user@host (* and ? match); refused if it would also match a bot or an "
   "authorised user\n"
   "min|perm\thow long it lasts (default perm)\n"
   "sticky\tthe bots put it back at once if an op removes it from the channel\n"
   "reason\tthe rest of the line (120 bytes)",
   "channel ban #ops *!*@203.0.113.7\nchannel ban #ops *!*@203.0.113.7 60 spam"},
  {"ban", "list", "#chan|*\tonly that channel's bans, or * for the global ones (default: all)",
   "ban list\nban list #ops\nban list *"},
  {"ban", "add",
   "#chan|*\tthe channel, or * for every managed channel\n"
   "mask\tnick!user@host (* and ? match); refused if it would also match a bot or an "
   "authorised user\n"
   "min|perm\thow long it lasts (default perm)\n"
   "sticky\tthe bots put it back at once if an op removes it from the channel\n"
   "reason\tthe rest of the line (120 bytes)",
   "ban add #ops *!*@203.0.113.7\nban add * *!*@*.badhost.example 1440 sticky open proxy"},
  {"ban", "del", "#chan|*\tas listed by ban list\nmask\tthe mask exactly as ban list shows it",
   "ban del #ops *!*@203.0.113.7"},
  {"server", "list", NULL, "server list"},
  {"server", "order", "nick|uuid\tone bot and its whole order (Tab completes); without it every bot",
   "server order\nserver order bunny_"},
  {"server", "rebalance",
   "force\tmove the bots that are off their assigned server there, a few at a time: at most 5 bots and a quarter of those up per wave, one "
   "per host, the next wave when they are back and the pace gap has passed\n"
   "stop\tstop the waves this hub drives",
   "server rebalance\nserver rebalance force"},
  {"network", "show", NULL, "network show"},
  {"network", "join",
   "netid\tthe network's id: network show on a hub of it\n"
   "ip|host port uuid name key\tone hub of that network, as hub add takes it",
   "network join 3f9a0c...e1c1 203.0.113.5 7777 <uuid> hub1 <key>"},
  {"server", "add",
   "host[:port]\tthe server; no port = 6667\n"
   "tls=\tverify (a bad certificate is refused), noverify (encrypted, any certificate) or off "
   "(plain text; the default, on every port)\n"
   "weight=\t1-100 (default 1): a weight-2 server takes twice the bots\n"
   "max=\t0-100 (default 0, no cap): at most this many bots start on it",
   "server add irc.example.net\nserver add irc.example.net:6697 tls=verify weight=2 max=20"},
  {"server", "set",
   "host[:port]|uuid\tas server list shows it (a host alone: its only entry)\n"
   "tls=\tverify, noverify or off: how bots connect (any port)\n"
   "weight=\t1-100: its share of the bots\nmax=\t0-100 (0 = no cap): at most this many start on it\n"
   "enabled=\toff: no bot dials it (bots on it stay); on: back in use\n"
   "port=\t1-65535: move it to another port (its tls setting goes with it)\n"
   "force\twith enabled=off on the last usable server\n"
   "key value\tthe same as key=value (port 6697); several in one line",
   "server set irc.example.net tls=verify\nserver set irc.example.net weight=3\n"
   "server set irc.example.net enabled=off\nserver set irc.example.net port 6697"},
  {"server", "del",
   "host[:port]|uuid\tas server list shows it; bots on it stay until they disconnect\n"
   "force\tneeded for the last usable server: without one no bot can reconnect",
   "server del irc.old.example\nserver del irc.old.example force"},
  {"server", "clear", "host[:port]|uuid\ta server flagged wrong network (server list)",
   "server clear irc.example.net"},
  {"server", "network",
   "show\tthe network name, other names, pace and usable servers (the default)\n"
   "set name=\tthe NETWORK= value the bots check (learned from the first bot that connects)\n"
   "set alias=\tother names accepted, comma separated (up to 8), or - for none\n"
   "set pace=\ts between two dials of one server from one host (default 15, 0 = off)\n"
   "set maxperhost=\tbots of one host on one server, never more (0 = off)",
   "server network\nserver network set name=EFnet\nserver network set alias=EFNet\nserver network set pace=30\n"
   "server network set maxperhost=1"},
  {"upgrade", "status", NULL, "upgrade status"},
  {"upgrade", "releases", NULL, "upgrade releases"},
  {"upgrade", "history", "run\tthe run, as upgrade history lists it, or the start of its id (4 or more characters)",
   "upgrade history\nupgrade history 83aac614"},
  {"upgrade", "keep", "n\thow many runs every hub keeps, 1 to 20; the oldest go first",
   "upgrade keep 15"},
  {"upgrade", "start",
   "bot=<ver>\tthe bot version to move to, as upgrade releases lists it (required)\n"
   "hub=<ver>\talso move the hubs to this version (- or left out = leave them)\n"
   "nodes=<sel>\tonly these nodes: names or uuids, comma-separated; name=c or name=rs "
   "also switches that node's build (default: the whole network)\n"
   "(confirm)\tit shows the plan, then asks y/N to start",
   "upgrade start bot=2.4.5\nupgrade start bot=2.4.5 hub=2.4.4\n"
   "upgrade start bot=2.4.5 nodes=alpha,beta=rs"},
  {"upgrade", "abort", NULL, "upgrade abort"},
  {"upgrade", "continue", NULL, "upgrade continue"},
  {"upgrade", "forget", NULL, "upgrade forget"},
  {"display", "show", NULL, "display show"},
  {"display", "view", "1-5\t1 console, 2 log, 3 network, 4 upgrades, 5 stats (Alt+1..5)",
   "display view 2"},
  {"display", "pane", NULL, "display pane"},
  {"display", "ascii", NULL, "display ascii"},
  {"display", "format", "pretty|raw\tpretty lays replies out; raw shows the records as the "
   "hub sent them",
   "display format raw\ndisplay format pretty"},
  {"display", "width", "60-250|auto\tthe columns to lay output out for; auto follows the "
   "terminal",
   "display width 100\ndisplay width auto"},
  {"display", "events", "on|off\ta line for each hub, bot and upgrade change",
   "display events on"},
  {"display", "clear", NULL, "display clear"},
};
#define NCMDHELP ((int)(sizeof(CMD_HELP) / sizeof(CMD_HELP[0])))

/* ==========================================================================
 * Help topics: help <group> <command> <topic> [<topic>]
 * Every keyword a command takes where it picks what changes (a setting, a
 * form, an option word) has a page of its own, listed by the page above it;
 * Tab offers the same words.  The setting families (channel options, the
 * floods, the connection limits) come from the tables behind the settings
 * views, so a new setting there gets its page here too.
 * ========================================================================== */
typedef struct {
  const char *path;  /* the command's words, then the topic's: "bot set cron" */
  const char *brief, *usage, *text, *examples;
} topic_t;

#define CRON_TOPIC_TEXT(who, list, tag, pass)                                                  \
  "The keepalive crontab line on each " who "'s host: every 5 minutes it starts the " who      \
  " if it is not running (the line ends # " tag ":production:<dir>:).\n"                       \
  "on adds the line, off removes only that tagged line; no other crontab line is ever "        \
  "changed.  A hand-written line that runs the same binary path is left alone and shows as "   \
  "manual.  The " who " needs " pass " in its directory to start unattended.\n"                \
  "A " who " looks at its line once an hour, and at once when its setting changes.  The CRON " \
  "column of " list " shows what it found: yes, silent (cron has not run the line for 15 "     \
  "min), manual, no, busy (another node held the crontab lock; it tries again in 10-30 s) or " \
  "failed (" who " show has why)."

#define SRV_WEIGHT_TEXT                                                                         \
  "1-100 (default 1).  Each bot's assigned server is picked with odds in proportion to its weight, " \
  "and a server takes at most its share, bots x weight / total weight (rounded up): with "        \
  "weights 1, 1 and 2 and 8 bots, up to 4 start on the weight-2 server and 2 on each other.  "    \
  "Every usable server stays in every bot's order as a fallback.  A new value applies at each "   \
  "bot's next connect; server rebalance force moves them now."
#define SRV_TLS_TEXT                                                                            \
  "verify: the bot checks the server's certificate against the host's CA list "  \
  "and the name it dialled; a bad certificate is refused before anything is sent, and the "  \
  "bot tries the name's next address, then the next server.  noverify: TLS with any certificate "          \
  "(encrypted, the server's identity unchecked).  off: plain text, on every port.  Any port can be TLS: "   \
  "no tls= means off, 6697 included.  A server added before 2.5.7 has no setting: on 6697 it is "          \
  "'checking' (TLS, any certificate, the result reported: noverify at once if the certificate fails, "     \
  "verify after a day of good checks), on any other port off.  A round-robin name can be verify too: "     \
  "the certificate must carry that name."
#define SRV_MAX_TEXT                                                                            \
  "0-100 (default 0, no cap): at most this many bots get it as their assigned server; the rest "    \
  "start on another under its share.  It is soft: spreading one host's bots over different "      \
  "servers comes first, and when every server is full the bots still get one.  A bot can still "  \
  "fall back to it, so it is not a connection limit.  For a server that limits connections per "  \
  "network or per host."

static const topic_t TOPICS[] = {
  /* bot set */
  {"bot set flood", "how many commands, messages or CTCPs a bot takes before it acts",
   "bot set flood <cmd|msg|ctcp> <N:S|off|default>",
   "N:S = more than N in S seconds trips it (N 1-1000, S 1-3600); off = no limit; default = "
   "back to the built-in.\n"
   "cmd counts per user: extras are dropped, 3x the rate ignores the user.  msg and ctcp count "
   "per host: the host is ignored for ignoretime.  Every bot on every hub gets the same values.",
   "bot set flood cmd 10:30\nbot set flood msg off\nbot set flood ctcp default"},
  {"bot set ignoretime", "how long a flooding host or user stays ignored",
   "bot set ignoretime <min|default>",
   "Minutes, 1-1440; default = back to the built-in 10 min.  Every bot gets the same value.",
   "bot set ignoretime 20\nbot set ignoretime default"},
  {"bot set sendq", "how fast a bot talks to its IRC server", "bot set sendq <B:I|default>",
   "B lines (1-100) at once, then one every I ms (0-10000, 0 = no delay); default = back to the "
   "built-in 10:100.  Every bot gets the same value.",
   "bot set sendq 5:250\nbot set sendq default"},
  {"bot set cron", "the keepalive crontab line on each bot's host (default off)",
   "bot set cron <global|nick|uuid> <on|off>",
   CRON_TOPIC_TEXT("bot", "bot list", "ircbot", ".ircbot.pass") "\n"
   "global = every bot; a nick or uuid = that bot only, until the next global (Tab completes "
   "both).",
   "bot set cron global on\nbot set cron alpha off\nbot set cron global off"},
  {"bot resync all", "every bot, from whichever hub each is on", "bot resync all",
   "Sends every bot its whole config again instead of only what changed.", "bot resync all"},
  /* hub set */
  {"hub set name", "this hub's name", "hub set name <name>",
   "A-Z a-z 0-9 . _ -, 1-63 characters.",
   "hub set name west"},
  {"hub set bindip", "the address this hub listens on", "hub set bindip <ip>",
   "Takes effect at the next restart; hub set shows the pending value until then.",
   "hub set bindip 0.0.0.0"},
  {"hub set bindip6", "a second, IPv6-only address to listen on", "hub set bindip6 <v6 address|off>",
   "Beside an IPv4 bindip, for a host with several addresses (bindip :: already takes both "
   "families).  Takes effect at the next restart; off removes it.",
   "hub set bindip6 2001:db8::10"},
  {"hub set port", "the port this hub listens on", "hub set port <1-65535>",
   "Takes effect at the next restart; bots and hubs that dial this hub need the new port.",
   "hub set port 6697"},
  {"hub set pubkey", "store this hub's public key again", "hub set pubkey <key>",
   "The 88-character key its private key derives; refused if it does not match.  A new key "
   "is hub rekey.",
   "hub set pubkey " EX_KEY},
  {"hub set autopurge", "purge tombstones older than <days>, daily", "hub set autopurge <days>",
   "0 = off.  Checked daily on every hub; hub purge clears them by hand.",
   "hub set autopurge 30\nhub set autopurge 0"},
  {"hub set ssh", "this hub's SSH console limits", "hub set ssh [<name> <value|default>]",
   "Alone it shows every limit, its value and its built-in.  A change applies to the next "
   "connection.  N:S is N per S seconds.",
   "hub set ssh\nhub set ssh preauth 16\nhub set ssh authfail 3:3600"},
  {"hub set conn", "this hub's connection limits (bots, hubs and SSH)",
   "hub set conn [<name> <value|default>]",
   "Alone it shows every limit, its value and its built-in.  A change applies to the next "
   "connection.  N:S is N per S seconds; B is seconds blocked.",
   "hub set conn\nhub set conn perip 8\nhub set conn churn 30:10:30"},
  {"hub set key", "replace a linked hub's public key", "hub set <#|uuid|name> key <key>",
   "The hub by its number in hub list, its uuid or its name (Tab completes names and uuids), "
   "then its new 88-character public key: hub show or ./irchub -id on that hub.",
   "hub set east key " EX_KEY},
  {"hub set address", "a linked hub's new address (it moved)",
   "hub set <#|uuid|name> address <ip|host> [<port>]",
   "The hub by its number in hub list, its uuid or its name (Tab completes names and uuids), "
   "then its new address: an IPv4 or IPv6 address, or a host name, as hub add takes it; no "
   "port keeps the one it has.  A host name is looked up first (a name that does not resolve "
   "is refused) and again for every connection attempt.  A link this hub dialled is dropped "
   "and the new address dialled at once; a link the other hub dialled in stays up.  Its uuid, "
   "name and key stay.  On this hub only: every hub that dials it needs the same.",
   "hub set east address east.example.org\nhub set east address 203.0.113.7 6697\n"
   "hub set 2 address 2001:db8::7"},
  {"hub set cron", "the keepalive crontab line on each hub's host (default off)",
   "hub set cron <global|#|uuid|name> <on|off>",
   CRON_TOPIC_TEXT("hub", "hub list", "irchub", ".irchub.pass") "\n"
   "global = every hub; a hub list number, uuid or name (this hub's too) = that hub only, "
   "until the next global (Tab completes names and uuids).",
   "hub set cron global on\nhub set cron east off\nhub set cron global off"},
  {"hub purge now", "every tombstone, whatever its age", "hub purge now",
   "Asks y/N.  Deleted bots stay on bot revoked.", "hub purge now"},
  /* log */
  {"log set file", "the log file's level", "log set file <level>",
   "none error warning info debug, or 0-4: that level and worse are written.", "log set file info"},
  {"log set console", "the console log ring's level", "log set console <level>",
   "none error warning info debug, or 0-4: what the log view and log on can show.",
   "log set console debug"},
  {"log set size", "the log file's size limit", "log set size <MB|<n>k|<n>b>",
   "<MB>, <n>k or <n>b, at most 1024 MB.", "log set size 50\nlog set size 512k"},
  {"log filter clear", "drop the log view filter", "log filter clear",
   "The log view shows every line again.", "log filter clear"},
  /* acl */
  {"acl add allow", "the allow list", "acl add allow <ip[/n]> [console] [reason]",
   "Once the allow list has an entry, only the addresses on it may connect (console entries: only SSH logins).",
   "acl add allow 203.0.113.0/24"},
  {"acl add deny", "the deny list", "acl add deny <ip[/n]> [console] [global] [reason]",
   "A listed address is refused, and an open inbound connection from it is closed.",
   "acl add deny 198.51.100.9"},
  {"acl add console", "the entry applies to SSH logins only", "acl add allow|deny <ip[/n]> console",
   "Bots and other hubs are not affected; without it the entry applies to everything.",
   "acl add allow 203.0.113.7 console"},
  {"acl add global", "deny on every hub of the network", "acl add deny <ip[/n]> [console] global [reason]",
   "Deny only. Every hub gets the entry and it wins over their own allow lists; a hub never refuses its own peers by it. Refused when it covers your address, a hub's or a bot's.",
   "acl add deny 192.0.2.0/24 global scanners"},
  {"acl add reason", "why the entry is there", "acl add allow|deny <ip[/n]> [console] [global] <reason>",
   "The rest of the line, at most 120 bytes and no |; quote it if it starts with console or global. acl list shows it with the admin who added the entry.",
   "acl add deny 198.51.100.9 port scanner"},
  {"acl del allow", "remove an allow list entry", "acl del allow <ip[/n]> [console]",
   "The entry exactly as acl list shows it (asks y/N).", "acl del allow 203.0.113.0/24"},
  {"acl del deny", "remove a deny list entry", "acl del deny <ip[/n]> [console] [global]",
   "The entry exactly as acl list shows it (asks y/N).", "acl del deny 198.51.100.9"},
  {"acl del console", "an entry that was added with console", "acl del allow|deny <ip[/n]> console",
   "Give it for an entry that was added with it.", "acl del allow 203.0.113.7 console"},
  {"acl del global", "a global entry, from every hub", "acl del deny <ip[/n]> [console] global",
   "Removes it on every hub of the network (asks y/N).", "acl del deny 192.0.2.0/24 global"},
  /* user */
  {"user list admin", "admins only", "user list admin", "Every admin with key, last seen and masks.",
   "user list admin"},
  {"user list oper", "opers only", "user list oper", "Every oper with key, last seen and masks.",
   "user list oper"},
  {"user add admin", "an admin, with flags", "user add admin <name> <key> <mask> <flags>",
   "flags: +a for a full admin (every command), or the letters of what they may change: b bots, "
   "c channels, h hub, o opers, u upgrades (+chu).  Every admin may log in and view everything.",
   "user add admin dana " EX_KEY " dana!*@* +chu"},
  {"user add oper", "an oper, with channels", "user add oper <name> <key> <mask> <channels>",
   "channels: * for every channel, or the channels, comma-separated (#ircbot,#dev); on each "
   "they may op, invite, unban, key.",
   "user add oper alice " EX_KEY " alice!*@*.example.net #ircbot"},
  {"user set key", "replace a user's key", "user set <name> key <key>",
   "Anyone's (your own needs no flag); their new 88-character public key.  Asks y/N.",
   "user set alice key " EX_KEY},
  {"user set flags", "an admin's flags", "user set <name> flags <+x-y|letters|+a>",
   "+c-u adds and removes, chu or +a replaces them all.  Needs +a.",
   "user set dana flags +b-u\nuser set dana flags +a"},
  {"user chan add", "give an oper a channel", "user chan add <name> <#chan|*>",
   "* = every channel; * and channels exclude each other (add * drops the channels, add #c "
   "drops *).",
   "user chan add alice #ops\nuser chan add alice *"},
  {"user chan del", "take a channel away from an oper", "user chan del <name> <#chan|*>",
   "del * takes everything away.", "user chan del alice #dev\nuser chan del alice *"},
  {"user mask add", "add a usermask", "user mask add <name> <mask>",
   "nick!user@host (* and ? match).", "user mask add alice alice!*@203.0.113.*"},
  {"user mask del", "remove a usermask", "user mask del <name> <mask>",
   "The mask exactly as user show lists it (asks y/N).",
   "user mask del alice alice!*@*.example.net"},
  /* channel */
  {"channel set default", "the network default every channel inherits",
   "channel set default [+opt|-opt|<name> <value|default>|flood <type> <N:S|off|default>]",
   "A channel without its own value for a setting follows this one; default on a setting here "
   "goes back to the built-in.",
   "channel set default\nchannel set default -dynamicbans\nchannel set default bantime 60"},
  {"channel set flood", "the channel floods: chan ctcp join nick deop kick ban",
   "channel set <#chan|default> flood <type> <N:S|off|default>",
   "N:S = more than N in S seconds from one host trips it; off = no limit here; default = "
   "inherit.  Only unauthorised members are acted on, and only by an opped bot.",
   "channel set #ops flood join 10:60\nchannel set #ops flood chan off"},
  {"channel ban perm", "the ban never expires (the default)",
   "channel ban <#chan|*> <mask> perm [sticky] [reason]", "Without a duration a ban is perm.",
   "channel ban #ops *!*@203.0.113.7 perm"},
  {"channel ban sticky", "put the ban back at once if an op removes it",
   "channel ban <#chan|*> <mask> [<min>|perm] sticky [reason]",
   "The bots set it again as soon as they see it lifted.",
   "channel ban #ops *!*@203.0.113.7 60 sticky"},
  /* ban */
  {"ban add perm", "the ban never expires (the default)", "ban add <#chan|*> <mask> perm [sticky] [reason]",
   "Without a duration a ban is perm.", "ban add #ops *!*@203.0.113.7 perm"},
  {"ban add sticky", "put the ban back at once if an op removes it",
   "ban add <#chan|*> <mask> [<min>|perm] sticky [reason]",
   "The bots set it again as soon as they see it lifted.",
   "ban add * *!*@*.badhost.example 1440 sticky open proxy"},
  /* server */
  {"server add weight=", "this server's share of the bots (default 1)", "server add <host[:port]> weight=<1-100>",
   SRV_WEIGHT_TEXT, "server add irc.example.net weight=2"},
  {"server add tls=", "how bots connect to this server (default off)",
   "server add <host[:port]> tls=verify|noverify|off", SRV_TLS_TEXT,
   "server add irc.example.net:6697 tls=verify\nserver add irc.example.net:9999 tls=noverify"},
  {"server add max=", "a soft cap on the bots that start on it (default 0, no cap)",
   "server add <host[:port]> max=<0-100>", SRV_MAX_TEXT, "server add irc.example.net max=20"},
  {"server set weight=", "this server's share of the bots", "server set <host[:port]|uuid> weight=<1-100>",
   SRV_WEIGHT_TEXT, "server set irc.example.net weight=3\nserver set irc.example.net weight 3"},
  {"server set tls=", "how bots connect to this server", "server set <host[:port]|uuid> tls=verify|noverify|off",
   SRV_TLS_TEXT "  When the last certificate check of this server failed, tls=verify asks y/N first: with "
   "verify no bot can connect to it until the certificate is fixed.  An automatic noverify (set by "
   "the 2.5.7 upgrade when a certificate failed) keeps its warning in server list until verify or "
   "an explicit tls=noverify is set.",
   "server set irc.example.net tls=verify\nserver set irc.example.net:6697 tls=noverify"},
  {"server set max=", "a soft cap on the bots that start on it", "server set <host[:port]|uuid> max=<0-100>",
   SRV_MAX_TEXT, "server set irc.example.net max=20\nserver set irc.example.net max=0"},
  {"server set enabled=", "whether bots dial this server", "server set <host[:port]|uuid> enabled=on|off [force]",
   "off: no bot dials it any more and it leaves every bot's server order; bots already on it stay "
   "until they disconnect.  on: back in the orders.  Turning off the last usable server needs force "
   "(no bot could reconnect).  server list shows it as disabled.",
   "server set irc.example.net enabled=off\nserver set irc.example.net enabled=on"},
  {"server set port=", "move this server to another port", "server set <host[:port]|uuid> port=<1-65535>",
   "The entry is named by host and port, so the hub adds host:<new port> with this entry's weight, "
   "max and enabled, and removes host:<old port>.  A wrong-network flag does not carry over: the "
   "bots check the new port afresh.  Bots on the old port stay until they disconnect, then dial the "
   "new one.\n"
   "Its tls setting moves with it (any port can be TLS).  Refused if "
   "host:<new port> is already in the pool.",
   "server set irc.example.net port=6697\nserver set irc.example.net port 6697"},
  {"server set force", "turn off the last usable server", "server set <host[:port]|uuid> enabled=off force",
   "Only with enabled=off on the last server bots can use: no bot can reconnect until one is "
   "added or turned back on.",
   "server set irc.example.net enabled=off force"},
  {"server del force", "remove the last usable server", "server del <host[:port]|uuid> force",
   "Without it the last server bots can use is not removed: no bot could reconnect.",
   "server del irc.old.example force"},
  {"server rebalance force", "move the bots that are off their assigned server",
   "server rebalance force",
   "In waves: at most 5 bots and a quarter of those off their assigned server per wave, one bot per "
   "host, the next wave once they are back and the pace gap has passed.  Run on one hub; server "
   "rebalance alone shows how many are off.",
   "server rebalance force"},
  {"server rebalance stop", "stop the waves this hub drives", "server rebalance stop",
   "Bots already moved stay where they are.", "server rebalance stop"},
  /* server network */
  {"server network show", "the IRC network the bots check for", "server network [show]",
   "Its NETWORK= name, the other names accepted, the pace gap, maxperhost and how many servers "
   "are usable.",
   "server network"},
  {"server network set", "change the IRC network's name, other names, pace or maxperhost",
   "server network set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> maxperhost=<0-100>",
   "One or more of name=, alias=, pace= and maxperhost= in one line; help server network set "
   "<name> for each.",
   "server network set name=EFnet pace=30"},
  {"server network set name=", "the network name the bots check", "server network set name=<NETWORK>",
   "The NETWORK= value a server sends in its 005 line, 1-64 characters (no | or ,), matched "
   "without case.  Learned from the first bot that connects, then kept: a bot leaves a server "
   "that names another network unless another bot proves it is linked to ours, and two bots "
   "reporting one server flag it wrong network (server list, server clear).",
   "server network set name=EFnet"},
  {"server network set alias=", "other names accepted for the network", "server network set alias=<a,b,...>|-",
   "Up to 8 names, comma separated; they replace the list (- for none).  For a network whose "
   "servers announce more than one name; the hub suggests one when a bot proves such a server is "
   "linked.",
   "server network set alias=EFNet,efnet.org\nserver network set alias=-"},
  {"server network set pace=", "seconds between two dials of one server from one host",
   "server network set pace=<0-600>",
   "Default 15, 0 = off.  Bots on one host that share an assigned server take turns, so the server "
   "never sees two connects from that host closer than this; it avoids the connect bursts that "
   "get a host banned.  Applies to the next server orders.",
   "server network set pace=30\nserver network set pace=0"},
  {"server network set maxperhost=", "bots of one host on one server, never more",
   "server network set maxperhost=<0-100>",
   "A hard cap, 0 = off: the hubs never give one server more bots from one host (an IPv4 "
   "address, an IPv6 /64) than this, so a server's clone limit cannot ban the host.  A bot with "
   "no server left under it is unplaced and stays off IRC until a server or a slot frees up "
   "(server list names the host).  Not set, the hubs use the least that places every bot and "
   "write it once they have been up 5 minutes.  A lower value moves no connected bot; it "
   "applies at their next connect, or now with server rebalance force.  A server's max is "
   "the soft cap: past every max the extra bots still get a server.",
   "server network set maxperhost=1\nserver network set maxperhost=0"},
  /* upgrade */
  {"upgrade start bot=", "the bot version to move to (required)", "upgrade start bot=<ver>",
   "As upgrade releases lists it.", "upgrade start bot=2.4.5"},
  {"upgrade start hub=", "also move the hubs to this version", "upgrade start bot=<ver> hub=<ver>",
   "- or left out = leave the hubs where they are.", "upgrade start bot=2.4.5 hub=2.4.4"},
  {"upgrade start nodes=", "only these nodes", "upgrade start bot=<ver> nodes=<a,b=c>",
   "Names or uuids, comma-separated; name=c or name=rs also switches that node's build "
   "(default: the whole network).",
   "upgrade start bot=2.4.5 nodes=alpha,beta=rs"},
};
#define NTOPICS ((int)(sizeof(TOPICS) / sizeof(TOPICS[0])))

#define TOPIC_SET_MAX 40
typedef struct {
  topic_t t[TOPIC_SET_MAX];
  int     n;
  size_t  used;
  char    pool[16384];
} topic_set_t;

static const char *tset_str(topic_set_t *s, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static const char *tset_str(topic_set_t *s, const char *fmt, ...) {
  size_t room = sizeof(s->pool) - s->used;
  if (room < 2) return "";
  char *r = s->pool + s->used;
  va_list ap;
  va_start(ap, fmt);
  int w = vusnprintf(r, room, fmt, ap);
  va_end(ap);
  if (w < 0) {
    r[0] = '\0';
    w = 0;
  }
  s->used += (size_t)w + 1 < room ? (size_t)w + 1 : room;
  return r;
}

static void tset_add(topic_set_t *s, const char *path, const char *brief, const char *usage,
                     const char *text, const char *ex) {
  if (s->n >= TOPIC_SET_MAX) return;
  s->t[s->n++] = (topic_t){path, brief, usage, text, ex};
}

static const char *topic_name(const char *path) {
  const char *sp = strrchr(path, ' ');
  return sp ? sp + 1 : path;
}

/* The first word of a built-in value, for an example: "120 min" -> 120. */
static const char *tset_word(topic_set_t *s, const char *v) {
  return tset_str(s, "%.*s", (int)strcspn(v, " "), v);
}

/* The topics right under `parent` ("bot set", "hub set ssh"), in help order. */
static void topic_children(const char *parent, topic_set_t *s) {
  s->n = 0;
  s->used = 0;
  size_t pl = strlen(parent);
  for (int i = 0; i < NTOPICS; i++) {
    const char *p = TOPICS[i].path;
    if (strncasecmp(p, parent, pl) || p[pl] != ' ' || strchr(p + pl + 1, ' ')) continue;
    if (s->n < TOPIC_SET_MAX) s->t[s->n++] = TOPICS[i];
  }
  const char *n, *def, *what;
  bool bot_flood = !strcasecmp(parent, "bot set flood");
  if (bot_flood || !strcasecmp(parent, "channel set flood")) {
    for (int i = 0; fmt_setting_info(i, bot_flood, &n, &def, &what); i++) {
      if (strncmp(n, "flood ", 6)) continue;
      const char *ty = n + 6;
      if (bot_flood)
        tset_add(s, tset_str(s, "bot set flood %s", ty), what,
                 tset_str(s, "bot set flood %s <N:S|off|default>", ty),
                 tset_str(s, "Built-in: %s.\nN:S = more than N in S seconds trips it (N "
                          "1-1000, S 1-3600); off = no limit; default = back to the built-in.  "
                          "Every bot gets the same value.", def),
                 tset_str(s, "bot set flood %s %s\nbot set flood %s default", ty, def, ty));
      else
        tset_add(s, tset_str(s, "channel set flood %s", ty), what,
                 tset_str(s, "channel set <#chan|default> flood %s <N:S|off|default>", ty),
                 tset_str(s, "Built-in: %s.\nN:S = more than N in S seconds from one host "
                          "trips it; off = no limit here; default = inherit (a channel from "
                          "default, default from the built-in).  Only unauthorised members are "
                          "acted on, and only by an opped bot.", def),
                 tset_str(s, "channel set #ops flood %s %s\nchannel set #ops flood %s default",
                          ty, def, ty));
    }
  } else if (!strcasecmp(parent, "channel set")) {
    for (int i = 0; fmt_setting_info(i, false, &n, &def, &what); i++) {
      if (!strncmp(n, "flood ", 6)) continue;
      if (fmt_setting_is_flag(n))
        tset_add(s, tset_str(s, "channel set %s", n), what,
                 tset_str(s, "channel set <#chan|default> +%s | -%s", n, n),
                 tset_str(s, "Built-in: %s.\n+%s turns it on, -%s off; several options "
                          "can go in one line.  On default it is what every channel without "
                          "its own value follows.", def, n, n),
                 tset_str(s, "channel set #ops +%s\nchannel set default -%s", n, n));
      else
        tset_add(s, tset_str(s, "channel set %s", n), what,
                 tset_str(s, "channel set <#chan|default> %s <value|default>", n),
                 tset_str(s, "Built-in: %s.\ndefault drops the channel's own value, so it "
                          "inherits again.", def),
                 tset_str(s, "channel set #ops %s %s\nchannel set #ops %s default", n,
                          tset_word(s, def), n));
    }
  } else if (!strcasecmp(parent, "hub set ssh") || !strcasecmp(parent, "hub set conn")) {
    const char *grp = parent + 8;
    for (int i = 0; fmt_limit_info(i, &def, &n, &what); i++) {
      if (strcasecmp(def, grp)) continue;
      tset_add(s, tset_str(s, "hub set %s %s", def, n), what,
               tset_str(s, "hub set %s %s <value|default>", def, n),
               tset_str(s, "hub set %s shows its value here and its built-in; default goes "
                        "back to the built-in.  This hub only; a change applies to the next "
                        "connection.", def),
               tset_str(s, "hub set %s %s default", def, n));
    }
  }
}

/* The topic `word` under `parent` (a leading + or - is the channel option's
 * sign, not its name), or NULL. */
/* A topic by its word; "weight" finds "weight=" (and the other way round). */
static const topic_t *topic_find(const char *parent, const char *word, topic_set_t *s) {
  if (word[0] == '+' || word[0] == '-') word++;
  topic_children(parent, s);
  size_t wl = strlen(word);
  if (wl && word[wl - 1] == '=') wl--;
  for (int i = 0; i < s->n; i++) {
    const char *t = topic_name(s->t[i].path);
    size_t tl = strlen(t);
    if (tl && t[tl - 1] == '=') tl--;
    if (wl && tl == wl && !strncasecmp(t, word, wl)) return &s->t[i];
  }
  return NULL;
}

/* The topics under `parent`: a table of name and brief, or (compact, where a
 * settings table above already explains them) one line of names. */
static void help_topic_list(const fmt_ctx_t *c, flines_t *f, const char *parent, bool compact) {
  topic_set_t *s = malloc(sizeof(*s));
  if (!s) return;
  topic_children(parent, s);
  if (s->n) {
    char line[1024];
    flines_add(f, RL_NORMAL, "");
    usnprintf(line, sizeof(line), " Topics  help %s <topic> for one", parent);
    flines_add(f, RL_HEAD, line);
    if (compact) {
      size_t o = (size_t)usnprintf(line, sizeof(line), "  ");
      for (int i = 0; i < s->n && o + 2 < sizeof(line); i++)
        o += (size_t)usnprintf(line + o, sizeof(line) - o, " %s", topic_name(s->t[i].path));
      flines_add(f, RL_NORMAL, line);
    } else {
      int nw = 0;
      for (int i = 0; i < s->n; i++) {
        int w = console_str_width(topic_name(s->t[i].path));
        if (w > nw) nw = w;
      }
      if (nw > 16) nw = 16;
      for (int i = 0; i < s->n; i++) {
        const char *nm = topic_name(s->t[i].path);
        int w = console_str_width(nm);
        usnprintf(line, sizeof(line), "   %s%*s  %s", nm, w < nw ? nw - w : 0, "", s->t[i].brief);
        flines_add(f, RL_NORMAL, line);
      }
    }
    (void)c;
  }
  free(s);
}

static const char *const LEVEL_WORD[] = {"none", "error", "warning", "info", "debug"};

/* ==========================================================================
 * Output helpers
 * ========================================================================== */
static void audit(console_ui_t *ui, int level, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void audit(console_ui_t *ui, int level, const char *fmt, ...) {
  if (ui->audit_n >= MAX_AUDIT) return;
  va_list ap;
  va_start(ap, fmt);
  vusnprintf(ui->audit_msg[ui->audit_n], sizeof(ui->audit_msg[0]), fmt, ap);
  va_end(ap);
  ui->audit_lvl[ui->audit_n++] = level;
}

bool ui_take_audit(console_ui_t *ui, int *level, char *buf, size_t cap) {
  if (ui->audit_n == 0) return false;
  *level = ui->audit_lvl[0];
  usnprintf(buf, cap, "%s", ui->audit_msg[0]);
  ui->audit_n--;
  memmove(ui->audit_msg[0], ui->audit_msg[1], sizeof(ui->audit_msg[0]) * (size_t)ui->audit_n);
  memmove(ui->audit_lvl, ui->audit_lvl + 1, sizeof(int) * (size_t)ui->audit_n);
  return true;
}

static void core_frame(console_ui_t *ui, uint8_t op, const void *p, size_t n) {
  uint32_t nl = htonl((uint32_t)(1 + n));
  if (!cbuf_room(&ui->core, 5 + n)) return;   /* whole frame or none; ui_tick ends the session */
  cbuf_add(&ui->core, &nl, 4);
  cbuf_add(&ui->core, &op, 1);
  cbuf_add(&ui->core, p, n);
}

static void subscribe(console_ui_t *ui) {
  char s[64];
  if (ui->line_mode) {
    if (ui->log_on) usnprintf(s, sizeof(s), "sub|status,tree,upg,log=%d", ui->log_sub_level);
    else usnprintf(s, sizeof(s), "sub|status,tree,upg");
  } else {
    usnprintf(s, sizeof(s), "sub|status,tree,upg,log=%d,logreplay", LOG_DEBUG);
  }
  core_frame(ui, CMD_CONSOLE, s, strlen(s));
}

/* Line mode: one line of output (already sanitized), ending in CRLF. */
static void lm_line(console_ui_t *ui, const char *s) {
  char *a = ui->ascii ? fmt_ascii(s) : NULL;
  cbuf_adds(&ui->term, a ? a : s);
  free(a);
  cbuf_add(&ui->term, "\r\n", 2);
}

/* Line mode: the prompt and whatever is typed so far. */
static void lm_prompt(console_ui_t *ui) {
  cbuf_adds(&ui->term, ui->confirming ? "? " : "> ");
  cbuf_add(&ui->term, ui->in, (size_t)ui->in_len);
}

/* Line mode: a command is in flight or a typed line waits its turn (a rate
 * token, an earlier command): no prompt is owed yet, so nothing may print
 * over one — the waiting line's reply would land on it. */
static bool line_pending(const console_ui_t *ui) {
  return ui->user_busy || ui->confirming || ui->queued_n > 0;
}

/* Line mode: something arrives while the admin is at the prompt.  A CR puts
 * it over the prompt (a reader takes the text after a line's last CR), then
 * the prompt and the partial input are printed again.  While a command is in
 * flight it is held until that command's marker. */
static void lm_async(console_ui_t *ui, const char *text) {
  bool hold = line_pending(ui);
  char *a = ui->ascii ? fmt_ascii(text) : NULL;
  if (a) text = a;
  /* the size it will take: CRLF per line, the CR over the prompt, and the
   * prompt printed again; one dropped event counts once */
  size_t need = hold ? 0 : 1 + 2 + (size_t)ui->in_len;
  for (const char *p = text; *p;) {
    const char *nl = strchr(p, '\n');
    size_t n = nl ? (size_t)(nl - p) : strlen(p);
    need += n + 2;
    p = nl ? nl + 1 : p + n;
  }
  if (ui->term.len + ui->held.len + need > CONSOLE_TERM_OUTQ_MAX) {
    ui->dropped++;
    free(a);
    return;
  }
  cbuf_t *b = hold ? &ui->held : &ui->term;
  if (!hold) cbuf_add(b, "\r", 1);
  for (const char *p = text; *p;) {           /* one CRLF line per '\n' */
    const char *nl = strchr(p, '\n');
    size_t n = nl ? (size_t)(nl - p) : strlen(p);
    cbuf_add(b, p, n);
    cbuf_add(b, "\r\n", 2);
    p = nl ? nl + 1 : p + n;
  }
  free(a);
  if (!hold) lm_prompt(ui);
}

/* The width output is laid out for (§1.4). */
static int main_width(const console_ui_t *ui);
static int out_width(const console_ui_t *ui) {
  if (!ui->line_mode) return main_width(ui);
  if (ui->width_set > 0) return ui->width_set;
  if (ui->width_set < 0) {
    int w = ui->cols;
    return w < CONSOLE_MIN_COLS ? CONSOLE_MIN_COLS : w > CONSOLE_WIDTH_MAX ? CONSOLE_WIDTH_MAX : w;
  }
  return CONSOLE_LINE_WIDTH;
}

static long long now_s(void) { return (long long)time(NULL); }

/* "HH:MM:SSZ" now (UTC, D3) */
static void clock_utc(char *out, size_t cap, bool secs) {
  long long t = now_s();
  long long s = ((t % 86400) + 86400) % 86400;
  if (secs) usnprintf(out, cap, "%02lld:%02lld:%02lldZ", s / 3600, s / 60 % 60, s % 60);
  else usnprintf(out, cap, "%02lld:%02lldZ", s / 3600, s / 60 % 60);
}

static void session_log_phrase(const console_ui_t *ui, char *out, size_t cap);

static void ctx_init(const console_ui_t *ui, fmt_ctx_t *c, int mode, char *slog, size_t slog_cap) {
  memset(c, 0, sizeof(*c));
  c->width = out_width(ui);
  /* full screen keeps its lines in Unicode and shows them through
   * fmt_ascii, so display ascii can change every line both ways */
  c->ascii = ui->ascii && ui->line_mode;
  c->now = now_s();
  c->admin = ui->admin;
  c->ip = ui->ip;
  c->hubname = ui->hubname;
  c->mode = mode;
  session_log_phrase(ui, slog, slog_cap);
  c->session_log = slog;
}

/* Full screen: add a line to a view's scrollback. */
static void fs_add(console_ui_t *ui, int view, const char *text, int kind, int level) {
  /* the console view is rebuilt on a glyph change (relayout), so it holds
   * the shown form; other views are filtered as drawn (rb_text) */
  char *a = ui->ascii && view == V_CONSOLE ? fmt_ascii(text) : NULL;
  sb_add(&ui->sb[view], a ? a : text, kind, level);
  free(a);
  if (view != ui->view && (view != V_LOG || level <= LOG_WARNING)) ui->act[view] = true;
  ui->dirty = true;
}

static void ent_push(console_ui_t *ui, const char *text, int kind, const char *reply,
                     const char *words, int mode) {
  if (!ui->ent) return;
  centry_t *e = &ui->ent[ui->ent_next % CONSOLE_SCROLLBACK];
  free(e->text);
  free(e->reply);
  memset(e, 0, sizeof(*e));
  e->text = text ? strdup(text) : NULL;
  e->reply = reply ? strdup(reply) : NULL;
  e->kind = (uint8_t)kind;
  if (words) usnprintf(e->words, sizeof(e->words), "%s", words);
  e->mode = mode;
  ui->ent_next++;
  if (ui->ent_next - ui->ent_first > CONSOLE_SCROLLBACK)
    ui->ent_first = ui->ent_next - CONSOLE_SCROLLBACK;
}

/* Full screen: a finished console-view line (kept for a re-layout). */
static void fs_line(console_ui_t *ui, const char *text, int kind) {
  fs_add(ui, V_CONSOLE, text, kind, LOG_INFO);
  ent_push(ui, text, kind, NULL, NULL, 0);
}

static void fs_timestamped(console_ui_t *ui, int view, const char *text, int kind) {
  char buf[CONSOLE_INPUT_MAX + 32], t[16];
  clock_utc(t, sizeof(t), true);
  usnprintf(buf, sizeof(buf), "%s %s", t, text);
  if (view == V_CONSOLE) fs_line(ui, buf, kind);
  else fs_add(ui, view, buf, kind, LOG_INFO);
}

/* Lines into the current output: line mode prints, the full screen keeps. */
static void emit_flines(console_ui_t *ui, flines_t *f) {
  if (!ui->raw) fmt_wrap(f, out_width(ui));
  for (int i = 0; i < f->n; i++) {
    if (ui->line_mode) lm_line(ui, f->v[i].text);
    else fs_line(ui, f->v[i].text, f->v[i].role);
  }
}

/* A console-side note (help, a refused command) in either mode. */
static void note(console_ui_t *ui, const char *text, int kind) {
  if (ui->line_mode) lm_line(ui, text);
  else fs_timestamped(ui, V_CONSOLE, text, kind);
}

/* Render a reply into lines (pretty) for the current width. */
static void render_reply(const console_ui_t *ui, const char *text, size_t len,
                         const char *words, int mode, flines_t *out) {
  creply_t rep;
  creply_parse(text, len, &rep);
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, mode, slog, sizeof(slog));
  c.ascii = ui->ascii;              /* re-rendered by relayout() on a change */
  fmt_reply(&c, &rep, words, out);
  creply_free(&rep);
}

/* Raw format: the records as the hub sent them, sanitized, one per line. */
static void raw_lines(const char *text, size_t len, flines_t *out, int role) {
  size_t end = len;
  while (end > 0 && (text[end - 1] == '\n' || text[end - 1] == '\r')) end--;
  for (size_t i = 0; i < end;) {
    size_t j = i;
    while (j < end && text[j] != '\n') j++;
    size_t n = j - i;
    if (n > 0 && text[i + n - 1] == '\r') n--;
    char *clean = malloc(n + 2);
    if (clean) {
      console_sanitize(text + i, n, clean, n + 2);
      flines_add(out, role, clean);
      free(clean);
    }
    i = j + 1;
  }
}

/* Show a reply: laid out (pretty) or as records (raw). */
static void show_reply(console_ui_t *ui, const char *text, size_t len, const char *words,
                       int mode, bool err) {
  flines_t f = {0};
  if (ui->raw) {
    raw_lines(text, len, &f, err ? RL_ERR : RL_NORMAL);
    emit_flines(ui, &f);
  } else if (ui->line_mode) {
    render_reply(ui, text, len, words, mode, &f);
    emit_flines(ui, &f);
  } else {
    /* kept as records so a resize lays it out again (D5) */
    render_reply(ui, text, len, words, mode, &f);
    for (int i = 0; i < f.n; i++) fs_add(ui, V_CONSOLE, f.v[i].text, f.v[i].role, LOG_INFO);
    char *copy = malloc(len + 1);
    if (copy) {
      memcpy(copy, text, len);
      copy[len] = '\0';
      ent_push(ui, NULL, 0, copy, words, mode);
      free(copy);
    }
  }
  flines_free(&f);
}

/* ==========================================================================
 * Replies and events from the core
 * ========================================================================== */
static void flush_held(console_ui_t *ui) {
  if (ui->held.len) {
    cbuf_add(&ui->term, ui->held.p, ui->held.len);
    ui->held.len = 0;
  }
}

static void run_line(console_ui_t *ui, const char *line);
static void confirm_answer(console_ui_t *ui, const char *answer, bool cancelled);

/* hub set ssh cmdrate: at most cmd_n commands start per cmd_s seconds.  A
 * token is taken when a command starts; without one the line waits in the
 * queue (never dropped) and tick releases it when the window turns over. */
static bool rate_take(console_ui_t *ui) {
  if (ui->now_ms - ui->rate_start_ms >= (long long)ui->cmd_s * 1000) {
    ui->rate_start_ms = ui->now_ms;
    ui->rate_used = 0;
  }
  if (ui->rate_used >= ui->cmd_n) return false;
  ui->rate_used++;
  return true;
}

static bool rate_ready(const console_ui_t *ui) {
  return ui->now_ms - ui->rate_start_ms >= (long long)ui->cmd_s * 1000 ||
         ui->rate_used < ui->cmd_n;
}

/* The command in flight finished: held events, then the next queued line.
 * from_reply: it ended with the core's answer (asynchronously), so line mode
 * owes the prompt here; otherwise the input handler prints it. */
static void command_done(console_ui_t *ui, bool from_reply) {
  ui->user_busy = false;
  ui->dirty = true;
  /* Lines typed ahead: the next one answers a confirmation a queued
   * command asked for, as it would have at the prompt. */
  while (!ui->user_busy && ui->queued_n > 0 && !ui->closing) {
    /* a command (not a confirmation answer) needs a rate token; none: it
     * stays at the head and tick comes back for it */
    if (!ui->confirming && !rate_ready(ui)) break;
    char *next = ui->queued[0];
    ui->queued_n--;
    memmove(ui->queued, ui->queued + 1, sizeof(char *) * (size_t)ui->queued_n);
    if (ui->confirming) {
      confirm_answer(ui, next, false);
    } else {
      ui->from_queue = true;
      run_line(ui, next);
      ui->from_queue = false;
    }
    secure_wipe(next, strlen(next));
    free(next);
  }
  if (ui->line_mode && from_reply && !ui->user_busy && ui->queued_n == 0 && !ui->closing) {
    if (ui->confirming) {
      lm_prompt(ui);
    } else {
      flush_held(ui);
      lm_prompt(ui);
    }
  }
}

static void marker_ok(console_ui_t *ui, int seq, const char *words) {
  if (ui->line_mode) {
    char m[96];
    usnprintf(m, sizeof(m), "[ok #%d] %s", seq, words);
    lm_line(ui, m);
  }
}

/* The error marker: "<msg>" (pretty) or "<code>: <msg>" (raw, D6). */
static void marker_err(console_ui_t *ui, int seq, const char *code, const char *msg) {
  if (!ui->line_mode) return;
  char m[CONSOLE_INPUT_MAX + 96];
  if (ui->raw && code && *code)
    usnprintf(m, sizeof(m), "[err #%d] %s: %s", seq, code, msg && *msg ? msg : code);
  else
    usnprintf(m, sizeof(m), "[err #%d] %s", seq, msg && *msg ? msg : code ? code : "failed");
  lm_line(ui, m);
}

/* A console-side refusal: the ✗ block (pretty), then the marker. */
static void refuse(console_ui_t *ui, int seq, const char *code, const char *msg,
                   const char *hint) {
  if (!ui->raw && strcmp(code, "cmd.cancelled") != 0) {
    fmt_ctx_t c;
    char slog[128];
    ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
    flines_t f = {0};
    fmt_error(&c, msg, hint, &f);
    emit_flines(ui, &f);
    flines_free(&f);
  }
  marker_err(ui, seq, code, msg);
}

/* A hub-side refusal the console found itself (a D2 pre-read that ends the
 * command): raw format shows it as the err| record the hub would have sent,
 * escaped the same way (docs/console.md §3.1), then the marker. */
static void esc_kv(char *out, size_t cap, size_t *o, const char *key, const char *val) {
  usnprintf(out + *o, cap - *o, "|%s=", key);
  *o += strlen(out + *o);
  for (const char *p = val; *p && *o + 4 < cap; p++) {
    const char *e = *p == '%' ? "%25" : *p == '|' ? "%7C" : *p == '\n' ? "%0A"
                  : *p == '\r' ? "%0D" : NULL;
    if (e) {
      memcpy(out + *o, e, 3);
      *o += 3;
    } else {
      out[(*o)++] = *p;
    }
  }
  out[*o] = '\0';
}

static void refuse_hub(console_ui_t *ui, int seq, const char *code, const char *msg,
                       const char *hint) {
  if (!ui->raw) {
    refuse(ui, seq, code, msg, hint);
    return;
  }
  char rec[1024];
  usnprintf(rec, sizeof(rec), "err|%s", code);
  size_t o = strlen(rec);
  esc_kv(rec, sizeof(rec), &o, "msg", msg);
  if (hint) esc_kv(rec, sizeof(rec), &o, "hint", hint);
  flines_t f = {0};
  raw_lines(rec, o, &f, RL_ERR);
  emit_flines(ui, &f);
  flines_free(&f);
  marker_err(ui, seq, code, msg);
}

/* ✓ result of a console-side command (display, log on/off, …). */
static void local_ok(console_ui_t *ui, const char *what, const char *subject,
                     const char *effect_text) {
  if (ui->raw) return;
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  flines_t f = {0};
  fmt_ok(&c, what, subject, &f);
  if (effect_text) {
    char e[256];
    usnprintf(e, sizeof(e), "   %s %s", fmt_glyph(&c, G_BULLET), effect_text);
    flines_add(&f, RL_NORMAL, e);
  }
  emit_flines(ui, &f);
  flines_free(&f);
}

static void send_request(console_ui_t *ui, uint8_t op, const void *payload,
                         size_t len, const pending_rq_t *rq);
static void ask_confirm(console_ui_t *ui, confirm_t kind, const char *want,
                        const char *question);
static void pre_reply(console_ui_t *ui, const pending_rq_t *rq, const char *text, size_t len);

static void upg_sync_sel(console_ui_t *ui);

static void on_reply(console_ui_t *ui, const char *text, size_t len) {
  if (ui->rq_n == 0) return;   /* nothing asked: ignore */
  pending_rq_t rq = ui->rq[0];
  ui->rq_n--;
  memmove(ui->rq, ui->rq + 1, sizeof(pending_rq_t) * (size_t)ui->rq_n);

  if (rq.kind == RQ_VIEW_RUN) {
    /* Answers an older pick: dropped, and the current one is asked for next. */
    creply_t rep;
    creply_parse(text, len, &rep);
    const char *id = rv(&rep.res, "id");
    if (!strcmp(id ? id : rq.run_id, ui->upg_sel_id)) {
      free(ui->run_text);
      ui->run_text = malloc(len + 1);
      if (ui->run_text) {
        memcpy(ui->run_text, text, len);
        ui->run_text[len] = '\0';
      }
    }
    creply_free(&rep);
    upg_sync_sel(ui);
    ui->dirty = true;
    return;
  }
  if (rq.kind == RQ_VIEW_UPG || rq.kind == RQ_VIEW_STATS) {
    char **dst = rq.kind == RQ_VIEW_UPG ? &ui->upg_text : &ui->stats_text;
    free(*dst);
    *dst = malloc(len + 1);
    if (*dst) {
      memcpy(*dst, text, len);
      (*dst)[len] = '\0';
    }
    if (rq.kind == RQ_VIEW_UPG) upg_sync_sel(ui);
    ui->dirty = true;
    return;
  }
  if (rq.kind == RQ_PRE) {
    pre_reply(ui, &rq, text, len);
    return;
  }
  if (rq.kind != RQ_USER) return;

  creply_t rep;
  creply_parse(text, len, &rep);
  bool err = rep.err;
  char code[64], msg[320];
  usnprintf(code, sizeof(code), "%s", rep.code ? rep.code : "");
  usnprintf(msg, sizeof(msg), "%s", err && rv(&rep.res, "msg") ? rv(&rep.res, "msg") : "");
  creply_free(&rep);
  show_reply(ui, text, len, rq.words, rq.mode, err);
  if (err) marker_err(ui, rq.seq, code, msg);
  else marker_ok(ui, rq.seq, rq.words);
  audit(ui, rq.audit_level, "[CONSOLE] %s@%s #%d %s -> %s%s%s%.*s", ui->admin, ui->ip,
        rq.seq, rq.audit, err ? "err: " : "ok", err ? code : "", err ? ": " : "",
        err ? uprec(msg, 120) : 0, err ? msg : "");
  command_done(ui, true);
}

static void parse_status(console_ui_t *ui, const char *data) {
  status_t st;
  memset(&st, 0, sizeof(st));
  usnprintf(st.upg, sizeof(st.upg), "-");
  char buf[512];
  usnprintf(buf, sizeof(buf), "%s", data);
  char *save = NULL;
  for (char *f = strtok_r(buf, "|", &save); f; f = strtok_r(NULL, "|", &save)) {
    char *eq = strchr(f, '=');
    if (!eq) continue;
    *eq = '\0';
    const char *v = eq + 1;
    if (!strcmp(f, "name")) console_sanitize(v, strlen(v), st.name, sizeof(st.name));
    else if (!strcmp(f, "hubs")) usscanf(v, "%d/%d", &st.hubs_up, &st.hubs_total);
    else if (!strcmp(f, "bots")) usscanf(v, "%d/%d", &st.bots_on, &st.bots_total);
    else if (!strcmp(f, "upg")) console_sanitize(v, strlen(v), st.upg, sizeof(st.upg));
    else if (!strcmp(f, "frozen")) st.frozen = atoi(v) != 0;
    else if (!strcmp(f, "rollup")) st.rollup = atoi(v) != 0;
    else if (!strcmp(f, "split")) st.split = atoi(v) != 0;
    else if (!strcmp(f, "loglevel")) st.loglevel = atoi(v);
    else if (!strcmp(f, "consolelevel")) st.consolelevel = atoi(v);
  }
  st.have = true;
  ui->st = st;
  if (st.name[0]) usnprintf(ui->hubname, sizeof(ui->hubname), "%s", st.name);
}

static void request_view(console_ui_t *ui, int kind, long long now_ms) {
  /* Replies come back in request order, and a command may be answered late
   * (channel op waits for a bot): refresh only between commands. */
  if (ui->user_busy) return;
  for (int i = 0; i < ui->rq_n; i++)
    if (ui->rq[i].kind == kind) return;         /* one at a time */
  if (ui->rq_n >= MAX_PENDING_RQ) return;
  pending_rq_t *r = &ui->rq[ui->rq_n++];
  memset(r, 0, sizeof(*r));
  r->kind = kind;
  if (kind == RQ_VIEW_UPG) {
    core_frame(ui, CMD_ADMIN_UPGRADE_STATUS, "", 0);
    ui->upg_at = now_ms;
  } else {
    core_frame(ui, CMD_ADMIN_STATS, "", 0);
    ui->stats_at = now_ms;
  }
}

/* View 4: ask for the details of the run picked.  False when it cannot go out
 * now; the next status or details reply tries again. */
static bool request_run(console_ui_t *ui, const char *id) {
  if (ui->user_busy || ui->rq_n >= MAX_PENDING_RQ) return false;
  for (int i = 0; i < ui->rq_n; i++)
    if (ui->rq[i].kind == RQ_VIEW_RUN) return false;
  pending_rq_t *r = &ui->rq[ui->rq_n++];
  memset(r, 0, sizeof(*r));
  r->kind = RQ_VIEW_RUN;
  usnprintf(r->run_id, sizeof(r->run_id), "%s", id);
  char payload[96];
  int n = usnprintf(payload, sizeof(payload), "history|%s", id);
  if (n < 0 || (size_t)n >= sizeof(payload)) {   /* UI1-1: never read past payload */
    ui->rq_n--;
    return false;
  }
  core_frame(ui, CMD_ADMIN_UPGRADE_STATUS, payload, (size_t)n);
  return true;
}

/* Hold the pick to the runs the last status listed: the top row follows the
 * newest run, any other stays on its run while newer ones arrive. */
static void upg_sync_sel(console_ui_t *ui) {
  ui->upg_runs = 0;
  if (!ui->upg_text) return;
  creply_t rep;
  creply_parse(ui->upg_text, strlen(ui->upg_text), &rep);
  int n = 0, at = -1;
  for (int i = 0; i < rep.n; i++) {
    if (strcmp(rep.r[i].type, "run")) continue;
    if (ui->upg_sel > 0 && rv(&rep.r[i], "id") && !strcmp(rv(&rep.r[i], "id"), ui->upg_sel_id))
      at = n;
    n++;
  }
  if (at < 0) at = ui->upg_sel < n ? ui->upg_sel : n - 1;
  ui->upg_runs = n;
  ui->upg_sel = at < 0 ? 0 : at;
  if (n == 0) {
    ui->upg_sel_id[0] = ui->run_id[0] = '\0';
    free(ui->run_text);
    ui->run_text = NULL;
    creply_free(&rep);
    return;
  }
  for (int i = 0, k = 0; i < rep.n; i++) {
    if (strcmp(rep.r[i].type, "run")) continue;
    if (k++ != at) continue;
    const char *id = rv(&rep.r[i], "id");
    long long rev = rvi(&rep.r[i], "rev", 0);
    if (id && strcmp(id, ui->upg_sel_id)) {
      usnprintf(ui->upg_sel_id, sizeof(ui->upg_sel_id), "%s", id);
      free(ui->run_text);
      ui->run_text = NULL;
      ui->run_id[0] = '\0';   /* nothing cached: ask again, even for a run asked for before */
    }
    if (id && (strcmp(id, ui->run_id) || rev != ui->run_rev) && request_run(ui, id)) {
      usnprintf(ui->run_id, sizeof(ui->run_id), "%s", id);
      ui->run_rev = rev;
    }
    break;
  }
  creply_free(&rep);
}

/* Human event lines (§3, D14): pretty only; line mode with display events
 * on, the full-screen console view always. */
static bool human_events(const console_ui_t *ui) {
  return !ui->raw && (!ui->line_mode || ui->events_on);
}

static void human_event(console_ui_t *ui, const char *text, int kind) {
  if (ui->line_mode) lm_async(ui, text);
  else fs_timestamped(ui, V_CONSOLE, text, kind);
}

/* ---- tree rows ---- */
typedef struct {
  char type;          /* H B D */
  int  depth;
  char name[64], uuid[64], ver[24], var[8], server[72], cron[48];
  bool online;
  long long started;  /* H/B: start time, D: last seen */
} trow_t;

static int parse_tree(const char *tree, trow_t *out, int max);
static bool parse_tree_row(char *row, trow_t *t);
#define MAX_TROWS 1400

/* A comma list of bot names for one event line, at most EVENT_NAMES_MAX
 * names, then "+N more". */
#define EVENT_NAMES_MAX 8
typedef struct {
  char s[320];
} sb_line_t;

/* Room kept after the names for " +N more" (N up to 5 digits). */
#define EVENT_MORE_RESERVE 12

static void sbl_name(sb_line_t *l, const char *name, int idx) {
  size_t o = strlen(l->s);
  if (idx < EVENT_NAMES_MAX && sizeof(l->s) > o + EVENT_MORE_RESERVE + 1)
    usnprintf(l->s + o, sizeof(l->s) - o - EVENT_MORE_RESERVE, "%s%.*s", idx ? ", " : "",
              uprec(name, 40), name);
}

/* " +N more" after the names when there were more than EVENT_NAMES_MAX. */
static void sbl_more(sb_line_t *l, int n) {
  size_t o = strlen(l->s);
  if (n > EVENT_NAMES_MAX) usnprintf(l->s + o, sizeof(l->s) - o, " +%d more", n - EVENT_NAMES_MAX);
}

/* UI1-4 (review 2026-12-13): the B rows of a tree by uuid, so "the first B
 * row of the other tree with this uuid" is a binary search, not a scan. */
typedef struct {
  const char *uuid;
  int idx;
} trow_key_t;

static int trow_key_cmp(const void *x, const void *y) {
  const trow_key_t *p = x, *q = y;
  int c = strcmp(p->uuid, q->uuid);
  return c ? c : (p->idx > q->idx) - (p->idx < q->idx);
}

static int trow_keys(const trow_t *rows, int n, trow_key_t *keys) {
  int k = 0;
  for (int i = 0; i < n; i++)
    if (rows[i].type == 'B') keys[k++] = (trow_key_t){rows[i].uuid, i};
  qsort(keys, (size_t)k, sizeof(keys[0]), trow_key_cmp);
  return k;
}

/* The lowest row index of a B row with `uuid`, or `none`. */
static int trow_find(const trow_key_t *keys, int nk, const char *uuid, int none) {
  int lo = 0, hi = nk;
  while (lo < hi) {
    int mid = lo + (hi - lo) / 2;
    if (strcmp(keys[mid].uuid, uuid) < 0) lo = mid + 1;
    else hi = mid;
  }
  return lo < nk && strcmp(keys[lo].uuid, uuid) == 0 ? keys[lo].idx : none;
}

/* What changed between two trees, as a line each (D14).  The rows live on
 * the heap for the call (they were static: ~840 KB held for good, and safe
 * only while every session ran on the one console thread). */
typedef struct {
  trow_t a[MAX_TROWS], b[MAX_TROWS];
  trow_key_t ka[MAX_TROWS], kb[MAX_TROWS];
  bool came[MAX_TROWS], went[MAX_TROWS];
} tree_work_t;

/* The same hub in two trees: by uuid, by name when either row has none. */
static bool same_hub(const trow_t *a, int i, const trow_t *b, int j) {
  if (i < 0 || j < 0) return i < 0 && j < 0;
  if (a[i].uuid[0] && b[j].uuid[0]) return !strcmp(a[i].uuid, b[j].uuid);
  return !strcmp(a[i].name, b[j].name);
}

static void tree_events(console_ui_t *ui, const char *old, const char *cur) {
  tree_work_t *w = malloc(sizeof(*w));
  if (!w) return;
  trow_t *a = w->a, *b = w->b;
  int na = parse_tree(old, a, MAX_TROWS), nb = parse_tree(cur, b, MAX_TROWS);
  int nka = trow_keys(a, na, w->ka), nkb = trow_keys(b, nb, w->kb);
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  char line[512];
  /* bots in / out / moved: the hub is the nearest H row above; hubs are
   * told apart by uuid, the name is for display (and the fallback when a row
   * has no uuid) */
  int ha[MAX_TROWS], hb[MAX_TROWS];
  const char *hub_a[MAX_TROWS], *hub_b[MAX_TROWS];
  int h = -1;
  for (int i = 0; i < na; i++) {
    if (a[i].type == 'H') h = i;
    ha[i] = h;
    hub_a[i] = h < 0 ? "" : a[h].name;
  }
  h = -1;
  for (int j = 0; j < nb; j++) {
    if (b[j].type == 'H') h = j;
    hb[j] = h;
    hub_b[j] = h < 0 ? "" : b[h].name;
  }
  /* other hubs up / down.  A hub out of reach takes its bots out of our
   * tree, but they may still be on it: they are named with the hub as
   * unseen, not as disconnected; a hub back brings its bots in one line. */
  bool *came = w->came, *went = w->went;
  memset(came, 0, sizeof(came[0]) * (size_t)(nb > 0 ? nb : 1));
  memset(went, 0, sizeof(went[0]) * (size_t)(na > 0 ? na : 1));
  for (int j = 0; j < nb; j++) {
    if (b[j].type != 'H' || b[j].depth < 1) continue;
    for (int i = 0; i < na; i++) {
      if (a[i].type != 'H' || strcmp(a[i].uuid, b[j].uuid) || strcmp(a[i].name, b[j].name)) continue;
      if (a[i].online != b[j].online) {
        sb_line_t names = {0};
        int n = 0;
        if (b[j].online) {
          for (int k = 0; k < nb; k++) {
            if (b[k].type != 'B' || hb[k] != j) continue;
            int m = trow_find(w->ka, nka, b[k].uuid, na);
            if (m < na) continue; /* it was in the tree already */
            came[k] = true;
            sbl_name(&names, b[k].name, n++);
          }
          sbl_more(&names, n);
          if (n)
            usnprintf(line, sizeof(line), "%s hub %s is back %s %d bot%s with it: %s",
                      fmt_glyph(&c, G_ON), b[j].name, fmt_glyph(&c, G_DASH), n, n == 1 ? "" : "s",
                      names.s);
          else
            usnprintf(line, sizeof(line), "%s hub %s is back", fmt_glyph(&c, G_ON), b[j].name);
        } else {
          for (int k = 0; k < na; k++) {
            if (a[k].type != 'B' || ha[k] != i) continue;
            int m = trow_find(w->kb, nkb, a[k].uuid, nb);
            if (m < nb) continue; /* still in the tree (moved) */
            went[k] = true;
            sbl_name(&names, a[k].name, n++);
          }
          sbl_more(&names, n);
          if (n)
            usnprintf(line, sizeof(line),
                      "%s hub %s out of reach (down, or split from us) %s %d bot%s behind it unseen: %s",
                      fmt_glyph(&c, G_WARN), b[j].name, fmt_glyph(&c, G_DASH), n, n == 1 ? "" : "s",
                      names.s);
          else
            usnprintf(line, sizeof(line), "%s hub %s out of reach (down, or split from us)",
                      fmt_glyph(&c, G_WARN), b[j].name);
        }
        human_event(ui, line, b[j].online ? RL_DIM : RL_WARN);
      }
      break;
    }
  }
  for (int j = 0; j < nb; j++) {
    if (b[j].type != 'B' || came[j]) continue;
    int i = trow_find(w->ka, nka, b[j].uuid, na);
    if (i == na) {
      usnprintf(line, sizeof(line), "%s bot %s connected to %s", fmt_glyph(&c, G_ON), b[j].name,
                hub_b[j]);
      human_event(ui, line, RL_DIM);
    } else if (!same_hub(a, ha[i], b, hb[j])) {
      usnprintf(line, sizeof(line), "%s bot %s moved from %s to %s", fmt_glyph(&c, G_ON),
                b[j].name, hub_a[i], hub_b[j]);
      human_event(ui, line, RL_DIM);
    }
  }
  for (int i = 0; i < na; i++) {
    if (a[i].type != 'B' || went[i]) continue;
    int j = trow_find(w->kb, nkb, a[i].uuid, nb);
    if (j == nb) {
      usnprintf(line, sizeof(line), "%s bot %s disconnected from %s", fmt_glyph(&c, G_OFF),
                a[i].name, hub_a[i]);
      human_event(ui, line, RL_DIM);
    }
  }
  free(w);
}

/* After login: what the mesh looks like, once (§2.1). */
static void greet_status(console_ui_t *ui) {
  if (ui->greeted) return;
  ui->greeted = true;
  if (ui->raw || ui->seq > 0) return;
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  char l1[256], l2[64];
  const char *dot = fmt_glyph(&c, G_DOT);
  usnprintf(l1, sizeof(l1), " hubs %d/%d up %s bots %d/%d online %s log file %s, console %s",
            ui->st.hubs_up, ui->st.hubs_total, dot, ui->st.bots_on, ui->st.bots_total, dot,
            ui->st.loglevel >= 0 && ui->st.loglevel <= 4 ? LEVEL_WORD[ui->st.loglevel] : "?",
            ui->st.consolelevel >= 0 && ui->st.consolelevel <= 4 ? LEVEL_WORD[ui->st.consolelevel] : "?");
  usnprintf(l2, sizeof(l2), " type help for commands");
  if (ui->line_mode) {
    lm_async(ui, l1);
    lm_async(ui, l2);
  } else {
    fs_line(ui, l1, RL_DIM);
    fs_line(ui, l2, RL_DIM);
  }
}

static void on_event(console_ui_t *ui, const char *payload, size_t len,
                     long long now_ms) {
  const char *bar = memchr(payload, '|', len);
  if (!bar) return;
  size_t tl = (size_t)(bar - payload);
  const char *data = bar + 1;
  size_t dl = len - tl - 1;
  char topic[16];
  /* a NUL inside the topic would end it early for strcmp below */
  if (tl >= sizeof(topic) || memchr(payload, '\0', tl)) return;
  memcpy(topic, payload, tl);
  topic[tl] = '\0';

  if (!strcmp(topic, "me")) {
    /* "flags=<letters>": only letters of USER_FLAG_LETTERS are kept */
    if (dl > 6 && !memcmp(data, "flags=", 6)) {
      size_t o = 0;
      for (size_t i = 6; i < dl && o < USER_FLAGS_MAX; i++)
        if (data[i] && strchr(USER_FLAG_LETTERS, data[i])) ui->flags[o++] = data[i];
      ui->flags[o] = '\0';
    } else {
      ui->flags[0] = '\0';
    }
    ui->have_flags = true;
    return;
  }
  if (!strcmp(topic, "status")) {
    char *clean = malloc(dl + 1);
    if (!clean) return;
    console_sanitize(data, dl, clean, dl + 1);
    parse_status(ui, clean);
    if (ui->line_mode) {
      char *line = malloc(dl + 32);
      if (line) {
        usnprintf(line, dl + 32, "[evt status] %s", clean);
        lm_async(ui, line);
        free(line);
      }
    }
    free(clean);
    greet_status(ui);
    ui->dirty = true;
  } else if (!strcmp(topic, "tree")) {
    /* each row keeps its newline, and a last row without one gains it:
     * at most dl + 1 bytes of rows, then the NUL */
    char *tree = malloc(dl + 2);
    if (!tree) return;
    /* sanitize each row, keep the newlines */
    size_t o = 0;
    int rows = 0;
    for (size_t i = 0; i < dl;) {
      size_t j = i;
      while (j < dl && data[j] != '\n') j++;
      if (j > i) {
        o += console_sanitize(data + i, j - i, tree + o, dl + 2 - o);
        tree[o++] = '\n';
        rows++;
      }
      i = j + 1;
    }
    tree[o] = '\0';
    if (ui->line_mode) {
      size_t cap = o + (size_t)rows * 12 + 64;
      char *blk = malloc(cap);
      if (blk) {
        size_t b = (size_t)usnprintf(blk, cap, "[evt tree] begin %d\n", rows);
        for (const char *p = tree; *p;) {
          const char *nl = strchr(p, '\n');
          size_t n = nl ? (size_t)(nl - p) : strlen(p);
          b += (size_t)usnprintf(blk + b, cap - b, "[evt tree] %.*s\n", (int)n, p);
          p = nl ? nl + 1 : p + n;
        }
        usnprintf(blk + b, cap - b, "[evt tree] end");
        lm_async(ui, blk);
        free(blk);
      }
    }
    if (ui->tree && human_events(ui)) tree_events(ui, ui->tree, tree);
    free(ui->tree);
    ui->tree = tree;
    ui->dirty = true;
  } else if (!strcmp(topic, "upg")) {
    char clean[256];
    console_sanitize(data, dl, clean, sizeof(clean));
    if (ui->line_mode) {
      char line[300];
      usnprintf(line, sizeof(line), "[evt upg] %s", clean);
      lm_async(ui, line);
    } else if (ui->view == V_UPG) {
      request_view(ui, RQ_VIEW_UPG, now_ms);
    }
    if (human_events(ui) && strcmp(clean, ui->last_upg)) {
      /* <id>|<phase>|<done>/<total>|<failed> */
      char f[4][64] = {"", "", "", ""};
      int k = 0;
      for (const char *p = clean; k < 4;) {
        const char *q = strchr(p, '|');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        usnprintf(f[k++], sizeof(f[0]), "%.*s", (int)(n < 63 ? n : 63), p);
        if (!q) break;
        p = q + 1;
      }
      char line[300];
      usnprintf(line, sizeof(line), "upgrade %s: %s done (%s)%s%s%s", f[0], f[2], f[1],
                atoi(f[3]) > 0 ? ", " : "", atoi(f[3]) > 0 ? f[3] : "", atoi(f[3]) > 0 ? " failed" : "");
      if (clean[0]) human_event(ui, line, atoi(f[3]) > 0 ? RL_WARN : RL_DIM);
    }
    usnprintf(ui->last_upg, sizeof(ui->last_upg), "%s", clean);
  } else if (!strcmp(topic, "log")) {
    const char *b2 = memchr(data, '|', dl);
    if (!b2) return;
    char lvl[16];
    size_t ll = (size_t)(b2 - data);
    if (ll >= sizeof(lvl)) return;
    memcpy(lvl, data, ll);
    lvl[ll] = '\0';
    char clean[CONSOLE_LOG_LINE_MAX + 8];
    console_sanitize(b2 + 1, dl - ll - 1, clean, sizeof(clean));
    int level = LOG_INFO;
    for (int i = 1; i <= LOG_DEBUG; i++)
      if (!strcmp(lvl, LEVEL_WORD[i])) level = i;
    if (ui->line_mode) {
      if (!ui->log_on) return;
      char line[CONSOLE_LOG_LINE_MAX + 48];
      if (ui->raw) {
        usnprintf(line, sizeof(line), "[log %s] %s", LEVEL_WORD[level], clean);
      } else {
        char t[16];
        clock_utc(t, sizeof(t), true);
        usnprintf(line, sizeof(line), "[log %s %s] %s", LEVEL_WORD[level], t, clean);
      }
      lm_async(ui, line);
    } else {
      int kind = level == LOG_ERROR ? RL_ERR : level == LOG_WARNING ? RL_WARN
               : level == LOG_DEBUG ? RL_DIM : RL_NORMAL;
      fs_add(ui, V_LOG, clean, kind, level);
    }
  } else if (!strcmp(topic, "drop")) {
    /* the payload is not NUL-terminated: parse a bounded copy */
    char num[24];
    size_t nl = dl < sizeof(num) - 1 ? dl : sizeof(num) - 1;
    memcpy(num, data, nl);
    num[nl] = '\0';
    ui->dropped += strtoul(num, NULL, 10);
  }
}

void ui_core_frame(console_ui_t *ui, uint8_t op, const char *payload, size_t len,
                   long long now_ms) {
  ui->now_ms = now_ms;
  if (op == CONSOLE_REPLY) on_reply(ui, payload, len);
  else if (op == CMD_CONSOLE) on_event(ui, payload, len, now_ms);
}

/* ==========================================================================
 * Running a command line
 * ========================================================================== */
/* channel set <#chan> takes the hub's 16 tokens of up to three words each
 * (flood <type> <value>): 3 + 16 * 3 = 51. */
#define MAX_WORDS 52

typedef struct {
  char  buf[CONSOLE_INPUT_MAX];
  char *w[MAX_WORDS];
  int   n;
  size_t off[MAX_WORDS];   /* where each word starts in the original line */
  bool  more;             /* words past MAX_WORDS were left over */
  const char *line;        /* the line itself (outlives the words_t) */
} words_t;

/* 2.5.5 H3: is argument k (0 = the first after the command words) a nick, a
 * channel or a mask?  Those may hold '|' and go out escaped. */
static bool name_arg(const cmd_def_t *c, const words_t *ws, int argi, int k) {
  static const struct {
    const char *cmd, *sub;
    unsigned args; /* bit k: argument k */
  } T[] = {
    {"bot", "show", 1u},       {"bot", "del", 1u},          {"bot", "move", 1u},
    {"bot", "resync", 1u},     {"bot", "add", 1u},          {"server", "order", 1u},
    {"user", "chan", 4u},      {"user", "mask", 4u},        {"user", "add", 24u},        {"channel", "show", 1u},
    {"channel", "who", 1u},    {"channel", "add", 1u},      {"channel", "del", 1u},
    {"channel", "mode", 1u},   {"channel", "set", 1u},      {"channel", "op", 3u},
    {"channel", "invite", 3u}, {"channel", "kick", 3u},     {"channel", "ban", 3u},
    {"ban", "list", 1u},       {"ban", "add", 3u},          {"ban", "del", 3u},
    {"flood", "list", 1u},     {"flood", "clear", 1u},
  };
  if (!c->sub || k < 0 || k > 30) return false;
  if (!strcmp(c->cmd, "bot") && !strcmp(c->sub, "set"))
    return k == 1 && argi < ws->n && !strcasecmp(ws->w[argi], "cron");
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++)
    if (!strcmp(c->cmd, T[i].cmd) && !strcmp(c->sub, T[i].sub)) return (T[i].args >> k) & 1u;
  return false;
}

static void split_words(const char *line, words_t *ws) {
  usnprintf(ws->buf, sizeof(ws->buf), "%s", line);
  ws->line = line;
  ws->n = 0;
  char *p = ws->buf;
  while (*p && ws->n < MAX_WORDS) {
    while (*p == ' ') p++;
    if (!*p) break;
    ws->off[ws->n] = (size_t)(p - ws->buf);
    ws->w[ws->n++] = p;
    while (*p && *p != ' ') p++;
    if (*p) *p++ = '\0';
  }
  while (*p == ' ') p++;
  ws->more = *p != '\0';
}

static bool cmd_has_subs(const char *cmd);
static const cmd_def_t *find_cmd(const words_t *ws, int *argi) {
  const char *c = strcmp(ws->w[0], "?") ? ws->w[0] : "help";   /* ? = help */
  for (int i = 0; i < NCMDS; i++) {
    if (strcasecmp(CMDS[i].cmd, c) != 0) continue;
    if (CMDS[i].sub) {
      if (ws->n >= 2 && strcasecmp(CMDS[i].sub, ws->w[1]) == 0) {
        *argi = 2;
        return &CMDS[i];
      }
    } else {
      *argi = 1;
      return &CMDS[i];
    }
  }
  return NULL;
}

static bool chan_mode_word_ok(const char *m) {
  return (m[0] == '+' || m[0] == '-') && strlen(m) <= 16 && strspn(m, "+-imnpstkl") == strlen(m);
}

/* M-15/M-16: does this command line carry a channel key?  `channel add
 * <#chan> <key>` and `channel mode <#chan> <modes> <key> ...` do; their
 * words past the channel (add) or past the mode string (mode) are secret.
 * One rule for the history and the audit line. */
static bool line_has_key(const cmd_def_t *c, const words_t *ws, int argi) {
  if (!c) return false;
  if (c->op == CMD_ADMIN_ADD_CHANNEL) return ws->n > argi + 1;
  if (c->op == CMD_ADMIN_CHAN_MODE) {
    if (ws->n <= argi + 2) return false;
    /* a plain limit (+l 20) is no secret; any other word might be a key */
    const char *m = ws->w[argi + 1], *v = ws->w[argi + 2];
    return !(chan_mode_word_ok(m) && !strchr(m, 'k') && ws->n == argi + 3 &&
             strspn(v, "0123456789") == strlen(v));
  }
  return false;
}

/* The line as the console meant to run it: the leading spaces and the one
 * optional slash gone (what run_line executes). */
static const char *line_cmd_text(const char *line) {
  while (*line == ' ') line++;
  return line[0] == '/' ? line + 1 : line;
}

/* What the audit line says was asked.  A command with a key is written
 * from its parsed parts, never from the typed text. */
static void audit_text(const cmd_def_t *c, const words_t *ws, int argi, const char *l,
                       char *out, size_t cap) {
  if (!line_has_key(c, ws, argi)) {
    usnprintf(out, cap, "%.*s", uprec(l, 300), l);
    return;
  }
  const char *chan = ws->w[argi];
  bool chan_ok = chan[0] == '#' || chan[0] == '&';
  if (c->op == CMD_ADMIN_ADD_CHANNEL) {
    usnprintf(out, cap, "channel add %.*s <key hidden>", chan_ok ? uprec(chan, 64) : 0, chan_ok ? chan : "");
    return;
  }
  const char *m = ws->w[argi + 1];
  bool mode_ok = chan_mode_word_ok(m);
  usnprintf(out, cap, "channel mode %.*s %.*s <key hidden>", chan_ok ? uprec(chan, 64) : 0,
            chan_ok ? chan : "", mode_ok ? 16 : 0, mode_ok ? m : "");
}

static bool cmd_known_word(const char *w) {
  for (int i = 0; i < NCMDS; i++)
    if (strcasecmp(CMDS[i].cmd, w) == 0) return true;
  return false;
}

/* help <group> <command>: usage, what it does, each argument, examples. */
static void help_command(const fmt_ctx_t *c, flines_t *f, const cmd_def_t *d) {
  char words[32], line[1024];
  usnprintf(words, sizeof(words), "%s%s%s", d->cmd, d->sub ? " " : "", d->sub ? d->sub : "");
  const char *args = NULL, *ex = NULL;
  for (int i = 0; i < NCMDHELP; i++)
    if (!strcmp(CMD_HELP[i].cmd, d->cmd) &&
        (CMD_HELP[i].sub ? d->sub && !strcmp(CMD_HELP[i].sub, d->sub) : !d->sub)) {
      args = CMD_HELP[i].args;
      ex = CMD_HELP[i].examples;
    }
  char right[64];
  const char *conf = d->confirm == CF_YN ? "asks y/N" : d->confirm == CF_TYPE ? "type to confirm" : NULL;
  if (d->sub) usnprintf(right, sizeof(right), "%s%shelp %s for the group", conf ? conf : "",
                        conf ? " · " : "", d->cmd);
  else usnprintf(right, sizeof(right), "%s", conf ? conf : "");
  fmt_title(c, f, words, right[0] ? right : NULL);
  usnprintf(line, sizeof(line), "   %s", d->usage);
  flines_add(f, RL_NORMAL, line);
  usnprintf(line, sizeof(line), "   %s", d->help);
  flines_add(f, RL_DIM, line);
  /* the admin flag it needs (plan §2) */
  const char *fl = cmd_flag(d);
  if (fl && !strcmp(fl, "a/o"))
    usnprintf(line, sizeof(line), "   needs +a for an admin, +o for an oper%s",
              !strcmp(d->sub, "set") ? " (your own key: none)" : "");
  else if (fl && cmd_flag_dual(d))
    usnprintf(line, sizeof(line), "   changing needs +%s (%s); viewing needs none", fl, flag_word(fl[0]));
  else if (fl)
    usnprintf(line, sizeof(line), "   needs +%s (%s)", fl, flag_word(fl[0]));
  if (fl) flines_add(f, RL_DIM, line);
  /* "name<TAB>text" lines as a two-column list; a long name puts its text
   * on the next line */
  if (args) {
    flines_add(f, RL_NORMAL, "");
    flines_add(f, RL_HEAD, " Arguments");
    int nw = 0;
    for (const char *p = args; *p;) {
      const char *tab = strchr(p, '\t'), *nl = strchr(p, '\n');
      if (!nl) nl = p + strlen(p);
      int w = tab && tab < nl ? (int)(tab - p) : 0;
      if (w > nw && w <= 16) nw = w;
      p = *nl ? nl + 1 : nl;
    }
    for (const char *p = args; *p;) {
      const char *tab = strchr(p, '\t'), *nl = strchr(p, '\n');
      if (!nl) nl = p + strlen(p);
      if (!tab || tab > nl) tab = p;
      int w = (int)(tab - p);
      const char *t = tab == p ? p : tab + 1;
      if (w <= nw) {
        usnprintf(line, sizeof(line), "   %.*s%*s  %.*s", w, p, nw - w, "", (int)(nl - t), t);
        flines_add(f, RL_NORMAL, line);
      } else {
        usnprintf(line, sizeof(line), "   %.*s", w, p);
        flines_add(f, RL_NORMAL, line);
        usnprintf(line, sizeof(line), "   %*s  %.*s", nw, "", (int)(nl - t), t);
        flines_add(f, RL_NORMAL, line);
      }
      p = *nl ? nl + 1 : nl;
    }
  } else {
    flines_add(f, RL_DIM, "   (no arguments)");
  }
  /* channel set / bot set: every setting, its built-in default and what
   * it does (one table, hub_console_fmt.c, also behind the settings views) */
  bool net_set = !strcmp(d->cmd, "bot") && d->sub && !strcmp(d->sub, "set");
  if (net_set || (!strcmp(d->cmd, "channel") && d->sub && !strcmp(d->sub, "set"))) {
    flines_add(f, RL_NORMAL, "");
    flines_add(f, RL_HEAD, " Settings: name, built-in default, what it does");
    const char *n, *def, *what;
    for (int i = 0; fmt_setting_info(i, net_set, &n, &def, &what); i++) {
      usnprintf(line, sizeof(line), "   %-13s %-8s %s", n, def, what);
      flines_add(f, RL_NORMAL, line);
    }
  }
  /* the topics under it: help <group> <command> <topic> */
  if (d->sub) {
    char parent[48];
    usnprintf(parent, sizeof(parent), "%s %s", d->cmd, d->sub);
    help_topic_list(c, f, parent,
                    net_set || (!strcmp(d->cmd, "channel") && !strcmp(d->sub, "set")));
  }
  /* user add / user set: what each admin flag allows (from CMD_FLAGS) */
  if (!strcmp(d->cmd, "user") && d->sub && (!strcmp(d->sub, "add") || !strcmp(d->sub, "set"))) {
    flines_add(f, RL_NORMAL, "");
    flines_add(f, RL_HEAD, " Admin flags: letter, name, what it lets the admin change");
    static const char LETTERS[] = USER_FLAG_LETTERS;
    char cmds[512];
    for (const char *p = LETTERS; *p; p++) {
      flag_cmds(*p, cmds, sizeof(cmds));
      if (*p == 'a')
        usnprintf(line, sizeof(line), "   +a  %-10s every command; only +a: %s on an admin",
                  flag_word('a'), cmds);
      else
        usnprintf(line, sizeof(line), "   +%c  %-10s %s%s", *p, flag_word(*p), cmds,
                  *p == 'o' ? " on an oper" : "");
      flines_add(f, RL_NORMAL, line);
    }
    flines_add(f, RL_NORMAL, "   no flag        log in, view everything, set your own key");
    flines_add(f, RL_DIM, "   letters combine (+chu); +a covers them all");
  }
  if (ex) {
    flines_add(f, RL_NORMAL, "");
    flines_add(f, RL_HEAD, strchr(ex, '\n') ? " Examples" : " Example");
    for (const char *p = ex; *p;) {
      const char *nl = strchr(p, '\n');
      if (!nl) nl = p + strlen(p);
      usnprintf(line, sizeof(line), "   %.*s", (int)(nl - p), p);
      flines_add(f, RL_CMD, line);          /* never wrapped: it copies as typed */
      p = *nl ? nl + 1 : nl;
    }
  }
}

/* help <group> <command> <topic> [<topic>]: one topic in full, then the
 * topics under it.  `d` is the command it belongs to (the flag it needs). */
static void help_topic(console_ui_t *ui, const cmd_def_t *d, const topic_t *t,
                       const char *parent) {
  fmt_ctx_t c;
  char slog[128], right[96], line[1024];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  flines_t f = {0};
  usnprintf(right, sizeof(right), "help %s for the %s", parent,
            strchr(strchr(parent, ' ') + 1, ' ') ? "topic" : "command");
  fmt_title(&c, &f, t->path, right);
  usnprintf(line, sizeof(line), "   %s", t->usage);
  flines_add(&f, RL_NORMAL, line);
  usnprintf(line, sizeof(line), "   %s", t->brief);
  flines_add(&f, RL_DIM, line);
  const char *fl = cmd_flag(d);
  if (fl && !strcmp(fl, "a/o"))
    flines_add(&f, RL_DIM, "   needs +a for an admin, +o for an oper");
  else if (fl) {
    usnprintf(line, sizeof(line), "   changing needs +%s (%s)", fl, flag_word(fl[0]));
    flines_add(&f, RL_DIM, line);
  }
  if (t->text && t->text[0]) {
    flines_add(&f, RL_NORMAL, "");
    for (const char *p = t->text; *p;) {
      const char *nl = strchr(p, '\n');
      if (!nl) nl = p + strlen(p);
      usnprintf(line, sizeof(line), "   %.*s", (int)(nl - p), p);
      flines_add(&f, RL_NORMAL, line);
      p = *nl ? nl + 1 : nl;
    }
  }
  help_topic_list(&c, &f, t->path, false);
  if (t->examples && t->examples[0]) {
    flines_add(&f, RL_NORMAL, "");
    flines_add(&f, RL_HEAD, strchr(t->examples, '\n') ? " Examples" : " Example");
    for (const char *p = t->examples; *p;) {
      const char *nl = strchr(p, '\n');
      if (!nl) nl = p + strlen(p);
      usnprintf(line, sizeof(line), "   %.*s", (int)(nl - p), p);
      flines_add(&f, RL_CMD, line);
      p = *nl ? nl + 1 : nl;
    }
  }
  emit_flines(ui, &f);
  flines_free(&f);
}

/* help: the groups; help <group>: its commands; help <group> <command>: one
 * command in full (§2.2). */
static void show_help(console_ui_t *ui, const char *topic, const cmd_def_t *one) {
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  flines_t f = {0};
  char right[96], line[512];
  const char *dot = fmt_glyph(&c, G_DOT);
  if (one) {
    help_command(&c, &f, one);
  } else if (!topic) {
    usnprintf(right, sizeof(right), "%d groups %s help <group> for its commands", NGROUPS, dot);
    fmt_title(&c, &f, "Commands", right);
    for (int g = 0; g < NGROUPS; g++) {
      /* the separator, once per verb */
      char sep[8];
      usnprintf(sep, sizeof(sep), " %s ", dot);
      char joined[512] = "";
      size_t jo = 0;
      bool first = true;
      for (int i = 0; i < NCMDS; i++) {
        if (!CMDS[i].sub || strcmp(CMDS[i].cmd, GROUPS[g].name)) continue;
        jo += (size_t)usnprintf(joined + jo, sizeof(joined) - jo, "%s%s", first ? "" : sep,
                                CMDS[i].sub);
        if (jo >= sizeof(joined)) jo = sizeof(joined) - 1; /* UI1-5: clamp */
        first = false;
      }
      usnprintf(line, sizeof(line), "   %-9s %-22s %s", GROUPS[g].name, GROUPS[g].what, joined);
      if (console_str_width(line) <= c.width) {
        flines_add(&f, RL_NORMAL, line);
      } else {
        usnprintf(line, sizeof(line), "   %-9s %s", GROUPS[g].name, GROUPS[g].what);
        flines_add(&f, RL_NORMAL, line);
        usnprintf(line, sizeof(line), "             %s", joined);
        flines_add(&f, RL_DIM, line);
      }
    }
    usnprintf(line, sizeof(line), "   help [group [command [topic]]] %s ? does the same %s quit (or exit)", dot,
              dot);
    flines_add(&f, RL_NORMAL, line);
    if (!ui->line_mode) {
      flines_add(&f, RL_NORMAL, "");
      flines_add(&f, RL_DIM, " Keys  Alt+1..5 views, Alt+Left/Right cycle, F2 log level, F3 tree pane,");
      flines_add(&f, RL_DIM, "       PgUp/PgDn/Home/End scroll, Tab completes, Up/Down history, Ctrl-C cancels");
    }
  } else {
    int n = 0, uw = 0;
    for (int i = 0; i < NCMDS; i++)
      if (!strcasecmp(CMDS[i].cmd, topic)) {
        n++;
        int w = console_str_width(CMDS[i].usage);
        if (w > uw) uw = w;
      }
    if (uw > 34) uw = 34;
    usnprintf(right, sizeof(right), "%d command%s %s help %s <command> for one", n,
              n == 1 ? "" : "s", dot, topic);
    fmt_title(&c, &f, topic, right);
    for (int i = 0; i < NCMDS; i++) {
      if (strcasecmp(CMDS[i].cmd, topic)) continue;
      int w = console_str_width(CMDS[i].usage);
      /* the help text, then the flag it needs: [+c], [+a|+o] */
      char hx[320];
      const char *fl = cmd_flag(&CMDS[i]);
      if (fl && !strcmp(fl, "a/o")) usnprintf(hx, sizeof(hx), "%s  [+a|+o]", CMDS[i].help);
      else if (fl) usnprintf(hx, sizeof(hx), "%s  [+%s]", CMDS[i].help, fl);
      else usnprintf(hx, sizeof(hx), "%s", CMDS[i].help);
      if (w <= uw && 1 + uw + 2 + console_str_width(hx) <= c.width) {
        usnprintf(line, sizeof(line), " %s%*s  %s", CMDS[i].usage, uw - w, "", hx);
        flines_add(&f, RL_NORMAL, line);
      } else {
        usnprintf(line, sizeof(line), " %s", CMDS[i].usage);
        flines_add(&f, RL_NORMAL, line);
        usnprintf(line, sizeof(line), " %*s  %s", uw, "", hx);
        flines_add(&f, RL_NORMAL, line);
      }
      if (CMDS[i].args) {
        usnprintf(line, sizeof(line), " %*s  %s", uw, "", CMDS[i].args);
        flines_add(&f, RL_DIM, line);
      }
    }
  }
  emit_flines(ui, &f);
  flines_free(&f);
}

static int level_arg(const char *a) {
  if (strlen(a) == 1 && a[0] >= '0' && a[0] <= '4') return a[0] - '0';
  for (int i = 0; i <= LOG_DEBUG; i++)
    if (strcasecmp(a, LEVEL_WORD[i]) == 0) return i;
  if (strcasecmp(a, "warn") == 0) return LOG_WARNING;
  return -1;
}

static bool all_digits(const char *s) {
  if (!*s || strlen(s) > 10) return false;
  for (; *s; s++)
    if (!isdigit((unsigned char)*s)) return false;
  return true;
}

/* key=value option of "upgrade" commands; returns the value or NULL. */
static const char *kv_opt(const char *arg, const char *key) {
  size_t kl = strlen(key);
  return (strncasecmp(arg, key, kl) == 0 && arg[kl] == '=') ? arg + kl + 1 : NULL;
}

static void send_request(console_ui_t *ui, uint8_t op, const void *payload,
                         size_t len, const pending_rq_t *rq) {
  if (ui->rq_n >= MAX_PENDING_RQ) {
    refuse(ui, rq->seq, "cmd.busy", "too many requests in flight", NULL);
    command_done(ui, false); /* the prompt comes back, as after any refusal (UI1-6) */
    return;
  }
  ui->rq[ui->rq_n++] = *rq;
  core_frame(ui, op, payload, len);
  ui->user_busy = true;
}

static void session_log_phrase(const console_ui_t *ui, char *out, size_t cap) {
  if (ui->line_mode) {
    if (ui->log_on)
      usnprintf(out, cap, "%s and worse (log on)", LEVEL_WORD[ui->log_sub_level]);
    else
      usnprintf(out, cap, "off (log on [level] streams it here)");
  } else {
    usnprintf(out, cap, "log view (Alt+2): %s and worse%s%s", LEVEL_WORD[ui->log_show],
              ui->filter[0] ? ", filter " : "", ui->filter);
  }
}

static void display_show(console_ui_t *ui) {
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  flines_t f = {0};
  char right[64], v[192];
  if (ui->line_mode) usnprintf(right, sizeof(right), "line mode %d", out_width(ui));
  else usnprintf(right, sizeof(right), "full screen %d%s%d", ui->cols, "×", ui->rows);
  fmt_title(&c, &f, "Display", right);
  const int L = 9;
  if (!ui->line_mode) {
    usnprintf(v, sizeof(v), "%s (Alt+%d)", VIEW_NAME[ui->view], ui->view + 1);
    fmt_card_line(&c, &f, L, "view", v, RL_NORMAL);
    bool shown = ui->cols >= CONSOLE_PANE_MIN_COLS ? !ui->pane_user_off : ui->overlay;
    fmt_card_line(&c, &f, L, "tree pane", shown ? "shown (F3 hides it)" : "hidden (F3 shows it)", RL_NORMAL);
  }
  fmt_card_line(&c, &f, L, "glyphs", ui->ascii ? "ascii" : "unicode", RL_NORMAL);
  fmt_card_line(&c, &f, L, "format", ui->raw ? "raw" : "pretty", RL_NORMAL);
  if (ui->line_mode) {
    if (ui->width_set < 0) usnprintf(v, sizeof(v), "auto (%d)", out_width(ui));
    else usnprintf(v, sizeof(v), "%d", out_width(ui));
    fmt_card_line(&c, &f, L, "width", v, RL_NORMAL);
    fmt_card_line(&c, &f, L, "events", ui->events_on ? "on" : "off", RL_NORMAL);
    fmt_card_line(&c, &f, L, "colors", "off (line mode)", RL_NORMAL);
  } else {
    usnprintf(v, sizeof(v), "%d for output", out_width(ui));
    fmt_card_line(&c, &f, L, "width", v, RL_NORMAL);
    fmt_card_line(&c, &f, L, "colors", "on", RL_NORMAL);
  }
  session_log_phrase(ui, v, sizeof(v));
  fmt_card_line(&c, &f, L, "log", v, RL_NORMAL);
  emit_flines(ui, &f);
  flines_free(&f);
}

static void set_view(console_ui_t *ui, int v, long long now_ms);

static void local_command(console_ui_t *ui, const cmd_def_t *c, const words_t *ws,
                          int argi, const char *line, int seq, const char *words) {
  const char *a1 = ws->n > argi ? ws->w[argi] : NULL;
  char from[64];
  if (!strcmp(c->cmd, "help")) {
    if (a1 && !cmd_known_word(a1)) {
      char m[96];
      usnprintf(m, sizeof(m), "no command group \"%.*s\"", uprec(a1, 40), a1);
      refuse(ui, seq, "cmd.unknown", m, "help");
      return;
    }
    const cmd_def_t *one = NULL;
    const char *a2 = ws->n > argi + 1 ? ws->w[argi + 1] : NULL;
    if (a1 && (a2 || !cmd_has_subs(a1))) {
      for (int i = 0; i < NCMDS && !one; i++)
        if (!strcasecmp(CMDS[i].cmd, a1) &&
            (CMDS[i].sub ? a2 && !strcasecmp(CMDS[i].sub, a2) : !a2))
          one = &CMDS[i];
      if (!one) {
        char m[128], h[64];
        usnprintf(m, sizeof(m), "%s has no command %.*s", a1, uprec(a2 ? a2 : "", 40), a2 ? a2 : "");
        usnprintf(h, sizeof(h), "help %s", a1);
        refuse(ui, seq, "cmd.unknown", m, h);
        return;
      }
    }
    /* help <group> <command> <topic> [<topic>] */
    if (one && one->sub && ws->n > argi + 2) {
      topic_set_t *s = malloc(sizeof(*s));
      if (!s) {
        refuse(ui, seq, "cmd.failed", "out of memory", NULL);
        return;
      }
      char parent[160], path[160];
      usnprintf(parent, sizeof(parent), "%s %s", one->cmd, one->sub);
      topic_t t = {0};
      bool found = true;
      for (int k = argi + 2; k < ws->n; k++) {
        const topic_t *hit = topic_find(parent, ws->w[k], s);
        if (!hit) {
          char m[224], h[176];
          usnprintf(m, sizeof(m), "%s has no topic %.*s", parent, uprec(ws->w[k], 40), ws->w[k]);
          usnprintf(h, sizeof(h), "help %s", parent);
          refuse(ui, seq, "cmd.unknown", m, h);
          found = false;
          break;
        }
        t = *hit;
        /* the next word looks under this one; its strings stay in `s` until then */
        usnprintf(path, sizeof(path), "%s", hit->path);
        if (k + 1 < ws->n) usnprintf(parent, sizeof(parent), "%s", path);
      }
      if (found) {
        /* the parent of the page shown: the path without its last word */
        usnprintf(parent, sizeof(parent), "%.*s", (int)(topic_name(path) - path - 1), path);
        help_topic(ui, one, &t, parent);
      }
      free(s);
      if (!found) return; /* refused: no ok marker */
    } else {
      show_help(ui, a1, one);
    }
  } else if (!strcmp(c->cmd, "quit") || !strcmp(c->cmd, "exit")) { /* exit = quit */
    if (!ui->raw) {
      char m[160], d[32];
      long long s = (ui->now_ms - ui->start_ms) / 1000;
      if (s < 0) s = 0;
      usnprintf(d, sizeof(d), "%02lld:%02lld:%02lld", s / 3600, s / 60 % 60, s % 60);
      fmt_ctx_t cx;
      char slog[128];
      ctx_init(ui, &cx, FMT_MODE_NORMAL, slog, sizeof(slog));
      const char *dot = fmt_glyph(&cx, G_DOT);
      usnprintf(m, sizeof(m), " Goodbye %s %s session %s %s %d command%s", ui->admin, dot, d, dot,
                ui->ncmds, ui->ncmds == 1 ? "" : "s");
      note(ui, m, RL_DIM);
    }
    marker_ok(ui, seq, words);
    ui->closing = true;
    usnprintf(ui->close_why, sizeof(ui->close_why), "quit");
    return;
  } else if (!strcmp(c->cmd, "log")) {
    if (!strcmp(c->sub, "filter")) {
      if (ui->line_mode) {
        refuse(ui, seq, "cmd.mode", "only in the full-screen console", "log on [level] in line mode");
        return;
      }
      const char *rest = line + ws->off[argi];
      usnprintf(from, sizeof(from), "%s", ui->filter[0] ? ui->filter : "-");
      if (!strcasecmp(rest, "clear")) ui->filter[0] = '\0';
      else usnprintf(ui->filter, sizeof(ui->filter), "%s", rest);
      ui->dirty = true;
      char s[300];
      usnprintf(s, sizeof(s), "filter   %s %s %s", from, "→",
                ui->filter[0] ? ui->filter : "-");
      local_ok(ui, "Log", s, NULL);
    } else {
      if (!ui->line_mode) {
        refuse(ui, seq, "cmd.mode", "the log is the Alt+2 view in the full-screen console", NULL);
        return;
      }
      if (!strcmp(c->sub, "on")) {
        int lvl = a1 ? level_arg(a1) : LOG_INFO;
        if (lvl <= 0) {
          refuse(ui, seq, "cmd.bad_arg", "level: error, warning, info or debug", "log on [level]");
          return;
        }
        ui->log_on = true;
        ui->log_sub_level = lvl;
        char s[96], e[96];
        usnprintf(s, sizeof(s), "%s and worse", LEVEL_WORD[lvl]);
        usnprintf(e, sizeof(e), "the ring keeps %s; log off stops it",
                  ui->st.have && ui->st.consolelevel >= 0 && ui->st.consolelevel <= 4
                      ? LEVEL_WORD[ui->st.consolelevel] : "what its level says");
        local_ok(ui, "Log stream on", s, e);
      } else {
        ui->log_on = false;
        local_ok(ui, "Log stream off", NULL, NULL);
      }
      subscribe(ui);
    }
  } else if (!strcmp(c->cmd, "display")) {
    const char *sub = c->sub;
    bool fs_only = !strcmp(sub, "view") || !strcmp(sub, "pane") || !strcmp(sub, "clear");
    bool lm_only = !strcmp(sub, "width") || !strcmp(sub, "events");
    if (fs_only && ui->line_mode) {
      refuse(ui, seq, "cmd.mode", "only in the full-screen console", NULL);
      return;
    }
    if (lm_only && !ui->line_mode) {
      refuse(ui, seq, "cmd.mode", "only in line mode", NULL);
      return;
    }
    const char *arrow = "→";      /* lm_line / fs_add show it as -> */
    char s[160];
    if (!strcmp(sub, "show")) {
      display_show(ui);
    } else if (!strcmp(sub, "view")) {
      if (!a1 || strlen(a1) != 1 || a1[0] < '1' || a1[0] > '5') {
        refuse(ui, seq, "cmd.bad_arg", "view 1-5", "display view <1-5>");
        return;
      }
      usnprintf(from, sizeof(from), "%s", VIEW_NAME[ui->view]);
      set_view(ui, a1[0] - '1', ui->now_ms);
      usnprintf(s, sizeof(s), "view   %s %s %s", from, arrow, VIEW_NAME[ui->view]);
      local_ok(ui, "Display", s, NULL);
    } else if (!strcmp(sub, "pane")) {
      bool was;
      if (ui->cols >= CONSOLE_PANE_MIN_COLS) {
        was = !ui->pane_user_off;
        ui->pane_user_off = !ui->pane_user_off;
      } else {
        was = ui->overlay;
        ui->overlay = !ui->overlay;
      }
      usnprintf(s, sizeof(s), "tree pane   %s %s %s (F3 toggles)", was ? "shown" : "hidden", arrow,
                was ? "hidden" : "shown");
      local_ok(ui, "Display", s, NULL);
    } else if (!strcmp(sub, "ascii")) {
      bool was = ui->ascii;
      ui->ascii = !ui->ascii;
      ui->full_redraw = true;
      ui->render_w = -1;
      usnprintf(s, sizeof(s), "glyphs   %s %s %s", was ? "ascii" : "unicode", "→",
                ui->ascii ? "ascii" : "unicode");
      local_ok(ui, "Display", s, NULL);
    } else if (!strcmp(sub, "format")) {
      bool raw;
      if (!strcasecmp(a1, "raw")) raw = true;
      else if (!strcasecmp(a1, "pretty")) raw = false;
      else {
        refuse(ui, seq, "cmd.bad_arg", "format: pretty or raw", "display format pretty|raw");
        return;
      }
      bool was = ui->raw;
      usnprintf(s, sizeof(s), "format   %s %s %s%s", was ? "raw" : "pretty", arrow,
                raw ? "raw" : "pretty", raw ? " (records as the hub sends them)" : "");
      local_ok(ui, "Display", s, NULL);
      ui->raw = raw;
    } else if (!strcmp(sub, "width")) {
      int was = out_width(ui);
      unsigned long width = all_digits(a1) ? strtoul(a1, NULL, 10) : 0;
      if (!strcasecmp(a1, "auto")) {
        ui->width_set = -1;
      } else if (width >= CONSOLE_WIDTH_MIN && width <= CONSOLE_WIDTH_MAX) {
        ui->width_set = (int)width;
      } else {
        refuse(ui, seq, "cmd.bad_arg", "width: 60-250 or auto", "display width <60-250|auto>");
        return;
      }
      usnprintf(s, sizeof(s), "width   %d %s %d%s", was, arrow, out_width(ui),
                ui->width_set < 0 ? " (auto)" : "");
      local_ok(ui, "Display", s, NULL);
    } else if (!strcmp(sub, "events")) {
      bool on;
      if (!strcasecmp(a1, "on")) on = true;
      else if (!strcasecmp(a1, "off")) on = false;
      else {
        refuse(ui, seq, "cmd.bad_arg", "events: on or off", "display events on|off");
        return;
      }
      usnprintf(s, sizeof(s), "events   %s %s %s", ui->events_on ? "on" : "off", arrow, on ? "on" : "off");
      ui->events_on = on;
      local_ok(ui, "Display", s, NULL);
    } else if (!strcmp(sub, "clear")) {
      if (ui->view == V_CONSOLE || ui->view == V_LOG) sb_clear(&ui->sb[ui->view]);
      if (ui->view == V_CONSOLE) {
        for (long long e = ui->ent_first; e < ui->ent_next; e++) {
          centry_t *x = &ui->ent[e % CONSOLE_SCROLLBACK];
          free(x->text);
          free(x->reply);
          memset(x, 0, sizeof(*x));
        }
        ui->ent_first = ui->ent_next;
      }
      ui->anchor[ui->view] = -1;
      usnprintf(s, sizeof(s), "%s view cleared", VIEW_NAME[ui->view]);
      local_ok(ui, "Display", s, NULL);
    }
    ui->dirty = true;
  }
  marker_ok(ui, seq, words);
}

/* Build the request (op and payload); false (with *why, *hint) when the
 * arguments are bad.  *op starts as the table's opcode and *confirm as its
 * confirmation; a command whose arguments pick the opcode sets both. */
/* A hub add payload from <ip> <port> <uuid> <name|-> <key> (a[0..4]).
 * 2.5.5 H4: the address may be IPv6 (typed bare or as [v6]); it goes out
 * bracketed, "[v6]:port:...", so its ':' never split the payload.  The hub
 * checks it is a literal.  No other argument may hold a ':'.  -1 = refused. */
static int peer_add_payload(const char *const *a, char *o, size_t cap, const char **why) {
  const char *ip = a[0];
  size_t il = strlen(ip);
  bool br = il >= 2 && ip[0] == '[' && ip[il - 1] == ']';
  if (br) {
    ip++;
    il -= 2;
  }
  if (memchr(ip, '[', il) || memchr(ip, ']', il)) {
    *why = "the address is an IPv4 or IPv6 address or a host name";
    return -1;
  }
  for (int i = 1; i < 5; i++)
    if (strchr(a[i], ':')) {
      *why = "':' is not allowed in an argument here";
      return -1;
    }
  bool v6 = memchr(ip, ':', il) != NULL;
  return usnprintf(o, cap, "%s%.*s%s:%s:%s:%s:%s", v6 ? "[" : "", (int)il, ip, v6 ? "]" : "",
                   a[1], a[2], strcmp(a[3], "-") ? a[3] : "", a[4]);
}

static bool build_payload(console_ui_t *ui, const cmd_def_t *c, const words_t *ws,
                          int argi, unsigned char *out, size_t *outlen, uint8_t *op,
                          confirm_t *confirm, int *mode, const char **why,
                          const char **hint) {
  (void)ui;
  int na = ws->n - argi;
  const char *const *a = (const char *const *)&ws->w[argi];
  char *o = (char *)out;
  size_t cap = 1024;
  int w = 0;
  *hint = c->usage;
  switch (c->build) {
  case B_NONE:
  case B_LOCAL:
    *outlen = 0;
    return true;
  case B_FIXED:
    *outlen = (size_t)usnprintf(o, cap, "%s", c->fixed);
    return true;
  case B_ARG:
    w = usnprintf(o, cap, "%s", a[0]);
    break;
  case B_PIPE: {
    size_t off = 0;
    for (int i = 0; i < na; i++) {
      int k = usnprintf(o + off, cap - off, "%s%s", i ? "|" : "", a[i]);
      if (k < 0 || (size_t)k >= cap - off) {
        *why = "arguments too long";
        return false;
      }
      off += (size_t)k;
    }
    *outlen = off;
    return true;
  }
  case B_PEER_ADD:
    w = peer_add_payload(a, o, cap, why);
    if (w < 0) return false;
    break;
  case B_NET_JOIN: {
    /* join|<netid>|<hub add payload> */
    size_t hl = strlen(a[0]);
    bool hex = hl == 32;
    for (size_t i = 0; hex && i < hl; i++) hex = isxdigit((unsigned char)a[0][i]) != 0;
    if (!hex) {
      *why = "the network id is 32 hex digits (network show on a hub of that network)";
      return false;
    }
    int k = usnprintf(o, cap, "join|%s|", a[0]);
    int pw = peer_add_payload(a + 1, o + k, cap - (size_t)k, why);
    if (pw < 0) return false;
    w = k + pw;
    break;
  }
  case B_HUB_SHOW:
    /* alone: this hub; with an argument: that linked hub */
    if (na == 0) {
      *outlen = 0;
      return true;
    }
    *op = CMD_ADMIN_LIST_PEERS;
    w = usnprintf(o, cap, "%s", a[0]);
    break;
  case B_CHAN_ADD:
    w = usnprintf(o, cap, "%s|%s", a[0], na > 1 ? a[1] : "");
    break;
  case B_CHAN_SET: {
    /* <#chan|default> then tokens: +opt / -opt, <name> <value> as
     * name=value, flood <type> <value> as "flood type=value".  Names and
     * values are lowercased; the hub validates them. */
    size_t off = 0;
    int k = usnprintf(o, cap, "%s", a[0]);
    if (k < 0 || (size_t)k >= cap) {
      *why = "arguments too long";
      return false;
    }
    off = (size_t)k;
    for (int i = 1; i < na;) {
      /* a token that does not fit is refused, never sent cut (UI2-3) */
      char tok[96];
      int tl;
      if ((a[i][0] == '+' || a[i][0] == '-') && a[i][1]) {
        tl = usnprintf(tok, sizeof(tok), "%s", a[i]);
        i++;
      } else if (!strcasecmp(a[i], "flood")) {
        if (i + 2 >= na) {
          *why = "flood takes a type and a value";
          *hint = "channel set <#chan|default> flood <chan|ctcp|join|nick|deop|kick|ban> <N:S|off|default>";
          return false;
        }
        tl = usnprintf(tok, sizeof(tok), "flood %s=%s", a[i + 1], a[i + 2]);
        i += 3;
      } else {
        if (i + 1 >= na) {
          static char m[96];
          usnprintf(m, sizeof(m), "say a value for %.*s (or default)", uprec(a[i], 40), a[i]);
          *why = m;
          *hint = "channel set <#chan|default> <name> <value|default>";
          return false;
        }
        tl = usnprintf(tok, sizeof(tok), "%s=%s", a[i], a[i + 1]);
        i += 2;
      }
      if (tl < 0 || (size_t)tl >= sizeof(tok)) {
        *why = "arguments too long";
        return false;
      }
      for (char *t = tok; *t; t++) *t = (char)tolower((unsigned char)*t);
      k = usnprintf(o + off, cap - off, "|%s", tok);
      if (k < 0 || (size_t)k >= cap - off) {
        *why = "arguments too long";
        return false;
      }
      off += (size_t)k;
    }
    *outlen = off;
    return true;
  }
  case B_CHAN_MODES: {
    size_t off = 0;
    for (int i = 0; i < na; i++) {
      int k = usnprintf(o + off, cap - off, "%s%s", i ? "|" : "", a[i]);
      if (k < 0 || (size_t)k >= cap - off) {
        *why = "arguments too long";
        return false;
      }
      off += (size_t)k;
    }
    *outlen = off;
    return true;
  }
  case B_POOL: {
    /* server list/add/set/del/clear/network (CMD_ADMIN_POOL) */
    for (int i = 0; i < na; i++)
      if (strchr(a[i], '|')) {
        *why = "'|' is not allowed here";
        return false;
      }
    if (!strcmp(c->sub, "network")) {
      if (na == 0 || (na == 1 && !strcasecmp(a[0], "show"))) {
        w = usnprintf(o, cap, "net");
        break;
      }
      if (strcasecmp(a[0], "set") || na < 2) {
        *why = "server network [show | set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> "
               "maxperhost=<0-100>]";
        return false;
      }
      /* set name=<x> alias=<a,b>: one k=v list, an alias list's ',' as ';' */
      size_t off = (size_t)usnprintf(o, cap, "netset|");
      for (int i = 1; i < na; i++) {
        if (!strchr(a[i], '=')) {
          *why = "server network set takes name=<NETWORK>, alias=<a,b,...>, pace=<0-600> "
                 "and/or maxperhost=<0-100>";
          return false;
        }
        /* UI2-2: every byte is checked against cap, the ',' and the copy */
        if (off + 1 >= cap) {
          *why = "arguments too long";
          return false;
        }
        if (i > 1) o[off++] = ',';
        for (const char *p = a[i]; *p; p++) {
          if (off + 1 >= cap) {
            *why = "arguments too long";
            return false;
          }
          o[off++] = *p == ',' ? ';' : *p;
        }
        o[off] = '\0';
      }
      *outlen = off;
      return true;
    }
    if (!strcmp(c->sub, "list")) {
      w = usnprintf(o, cap, "list");
      break;
    }
    if (!strcmp(c->sub, "order")) {
      w = usnprintf(o, cap, "order|%s", na > 0 ? a[0] : "");
      break;
    }
    if (!strcmp(c->sub, "rebalance")) {
      const char *word = na > 0 ? a[0] : "";
      if (word[0] && strcasecmp(word, "force") && strcasecmp(word, "stop")) {
        *why = "server rebalance [force|stop]";
        return false;
      }
      w = usnprintf(o, cap, "rebalance|%s", !strcasecmp(word, "force") ? "force"
                                             : !strcasecmp(word, "stop") ? "stop" : "");
      break;
    }
    if (strchr(a[0], ',')) {
      *why = "one server: host[:port] or its uuid";
      return false;
    }
    if (!strcmp(c->sub, "del")) {
      bool force = na > 1 && !strcasecmp(a[1], "force");
      if (na > 1 && !force) {
        *why = "server del <host[:port]|uuid> [force]";
        return false;
      }
      w = usnprintf(o, cap, "del|%s|%d", a[0], force ? 1 : 0);
      break;
    }
    if (!strcmp(c->sub, "clear")) {
      w = usnprintf(o, cap, "clear|%s", a[0]);
      break;
    }
    /* add / set: host-or-uuid, then settings as key=value or key value
     * ("force" alone for set) */
    bool is_add = !strcmp(c->sub, "add");
    const char *pool_use = is_add ? POOL_ADD_USAGE : POOL_SET_USAGE;
    int k0 = usnprintf(o, cap, "%s|%s|", c->sub, a[0]);
    if (k0 < 0 || (size_t)k0 >= cap) {
      *why = "arguments too long";
      return false;
    }
    size_t off = (size_t)k0;
    int kvn = 0;
    bool tls_verify = false;
    for (int i = 1; i < na; i++) {
      bool force = !is_add && !strcasecmp(a[i], "force");
      char joined[64];
      const char *word = a[i];
      if (!force && !strchr(a[i], '=') && i + 1 < na && pool_set_key(a[i], is_add) &&
          !strchr(a[i + 1], '=')) {
        int jl = usnprintf(joined, sizeof(joined), "%s=%s", a[i], a[i + 1]);
        if (jl < 0 || (size_t)jl >= sizeof(joined)) { /* refused, never sent cut (UI2-3) */
          *why = "arguments too long";
          return false;
        }
        word = joined;
        i++;
      }
      if (!force && (!strchr(word, '=') || strchr(word, ','))) {
        *why = pool_use;
        return false;
      }
      if (!strcasecmp(word, "tls=verify")) tls_verify = true;
      int k = usnprintf(o + off, cap - off, "%s%s", kvn++ ? "," : "", force ? "force=1" : word);
      if (k < 0 || (size_t)k >= cap - off) {
        *why = "arguments too long";
        return false;
      }
      off += (size_t)k;
    }
    if (!is_add && kvn == 0) {
      *why = pool_use;
      return false;
    }
    /* tls=verify on a server whose last certificate check failed: the console
     * reads that first (PRE_POOL_TLS) and asks y/N; any other set is sent at once */
    if (!is_add && tls_verify) *confirm = CF_YN;
    *outlen = off;
    return true;
  }
  case B_BAN: {
    if (!strcmp(c->sub, "list")) {
      w = usnprintf(o, cap, "list|%s", na > 0 ? a[0] : "");
      break;
    }
    if (!strcmp(c->sub, "del")) {
      w = usnprintf(o, cap, "del|%s|%s", a[0], a[1]);
      break;
    }
    /* add <#chan|*> <mask> [<min>|perm] [sticky] [reason...]: the reason is
     * the rest of the line as typed */
    int i = 2;
    char dur[16] = "perm";
    bool sticky = false;
    if (i < na && strlen(a[i]) > 7 && strspn(a[i], "0123456789") == strlen(a[i])) {
      *why = "a ban lasts 1 to 5256000 minutes (10 years), or perm";
      return false;
    }
    if (i < na && (!strcasecmp(a[i], "perm") || all_digits(a[i]))) {
      if (all_digits(a[i])) {
        unsigned long m = strtoul(a[i], NULL, 10);
        if (strlen(a[i]) > 7 || m < 1 || m > 5256000ul) {
          *why = "a ban lasts 1 to 5256000 minutes (10 years), or perm";
          return false;
        }
        usnprintf(dur, sizeof(dur), "%lu", m);
      }
      i++;
    }
    if (i < na && !strcasecmp(a[i], "sticky")) {
      sticky = true;
      i++;
    }
    char reason[256] = "";
    if (i < na && ws->line) {
      usnprintf(reason, sizeof(reason), "%s", ws->line + ws->off[argi + i]);
      size_t rl = strlen(reason);
      while (rl > 0 && reason[rl - 1] == ' ') reason[--rl] = '\0';
      if (rl > 120 || strchr(reason, '|')) {
        *why = "a ban reason is at most 120 bytes and has no '|'";
        return false;
      }
    }
    w = usnprintf(o, cap, "add|%s|%s|%s|%d|%s", a[0], a[1], dur, sticky ? 1 : 0, reason);
    break;
  }
  case B_NET_SET: {
    if (na == 0) {
      *outlen = 0;
      return true;
    }
    if (!strcasecmp(a[0], "flood") && na == 3) {
      w = usnprintf(o, cap, "flood|%s|%s", a[1], a[2]);
    } else if (!strcasecmp(a[0], "ignoretime") && na == 2) {
      w = usnprintf(o, cap, "ignoretime|%s", a[1]);
    } else if (!strcasecmp(a[0], "sendq") && na == 2) {
      w = usnprintf(o, cap, "sendq|%s", a[1]);
    } else if (!strcasecmp(a[0], "cron") && na == 3) {
      /* a nick keeps its case: lowered below only if it is the word global */
      w = usnprintf(o, cap, "botcron|%s|%s", a[1], a[2]);
      break;
    } else {
      *why = "bot set flood <cmd|msg|ctcp> <N:S|off|default>, ignoretime <min|default>, sendq <B:I|default>, or cron <global|nick|uuid> <on|off>";
      return false;
    }
    for (char *t = o; *t; t++) *t = (char)tolower((unsigned char)*t);
    break;
  }
  case B_CHAN_OP:
    w = usnprintf(o, cap, "%s|%s", a[1], a[0]);   /* the hub takes nick|chan */
    break;
  case B_CHAN_KICK: {
    /* kick <#chan> <nick> [reason...]: nick|chan|reason, the reason being the
     * rest of the line as typed (as ban add's) */
    char reason[256] = "";
    if (na > 2 && ws->line) {
      usnprintf(reason, sizeof(reason), "%s", ws->line + ws->off[argi + 2]);
      size_t rl = strlen(reason);
      while (rl > 0 && reason[rl - 1] == ' ') reason[--rl] = '\0';
      if (rl > 120 || strchr(reason, '|')) {
        *why = "a kick reason is at most 120 bytes and has no '|'";
        return false;
      }
    }
    w = usnprintf(o, cap, "%s|%s|%s", a[1], a[0], reason);
    break;
  }
  case B_OPT_SET:
    w = usnprintf(o, cap, "%s", strcmp(a[0], "-") ? a[0] : "");
    break;
  case B_LOG_SET: {
    if (!strcasecmp(a[0], "size")) {
      /* <n> MB, <n>k KiB or <n>b bytes, at most 1024 MB (the hub clamps it
       * to its own limits) */
      char num[16];
      size_t al = strlen(a[1]);
      unsigned long long mult = 1024ull * 1024ull;
      usnprintf(num, sizeof(num), "%s", a[1]);
      if (al > 1 && al < sizeof(num) && strchr("kKbB", a[1][al - 1])) {
        mult = (a[1][al - 1] == 'k' || a[1][al - 1] == 'K') ? 1024ull : 1ull;
        num[al - 1] = '\0';
      }
      /* UI2-1: an argument of 16+ characters is refused (no cut to 15), and
       * the product is range-checked before it can wrap. */
      unsigned long long nv = (al < sizeof(num) && all_digits(num)) ? strtoull(num, NULL, 10) : 0;
      unsigned long long v = nv <= (1024ull * 1024ull * 1024ull) / mult ? nv * mult : 0;
      if (v < 1 || v > 1024ull * 1024ull * 1024ull) {
        *why = "size: <MB>, <n>k or <n>b, at most 1024 MB";
        *hint = "log set size <MB|nk|nb>";
        return false;
      }
      uint32_t bytes = htonl((uint32_t)v);
      memcpy(out, &bytes, 4);
      *outlen = 4;
      *op = CMD_ADMIN_SET_LOG_SIZE;
      *confirm = CF_NONE;
      return true;
    }
    /* <target><level>: target 0 = the log file, 1 = the console log */
    int target;
    if (!strcasecmp(a[0], "file")) target = 0;
    else if (!strcasecmp(a[0], "console")) target = 1;
    else {
      *why = "say file, console or size";
      return false;
    }
    int lvl = level_arg(a[1]);
    if (lvl < 0) {
      *why = "level: none, error, warning, info, debug or 0-4";
      return false;
    }
    out[0] = (unsigned char)target;
    out[1] = (unsigned char)lvl;
    *outlen = 2;
    *op = CMD_ADMIN_SET_LOG_LEVEL;
    *confirm = CF_YN;
    return true;
  }
  case B_PURGE:
    if (!strcasecmp(a[0], "now")) w = usnprintf(o, cap, "immediate");
    else if (all_digits(a[0]) && atol(a[0]) > 0) w = usnprintf(o, cap, "%s", a[0]);
    else {
      *why = "purge now, or purge <days>";
      return false;
    }
    break;
  case B_HUB_SET: {
    if (na == 0) {
      /* the settings table: hub show's record, laid out as one */
      *op = CMD_ADMIN_GET_PUBKEY;
      *mode = FMT_MODE_HUB_SETTINGS;
      *outlen = 0;
      return true;
    }
    if (!strcasecmp(a[0], "cron")) {
      if (na != 3) {
        *why = "usage: hub set cron <global|#|uuid|name> <on|off>";
        return false;
      }
      *op = CMD_ADMIN_NET_SET;
      w = usnprintf(o, cap, "hubcron|%s|%s", a[1], a[2]);
      break;
    }
    if (!strcasecmp(a[0], "ssh") || !strcasecmp(a[0], "conn")) {
      bool conn = !strcasecmp(a[0], "conn");
      *op = CMD_ADMIN_SET_SSH;
      if (na == 1) {
        *mode = FMT_MODE_LIMITS;
        w = conn ? usnprintf(o, cap, "conn") : 0;
        if (!conn) o[0] = '\0';
        break;
      }
      if (na != 3) {
        *why = conn ? "usage: hub set conn <perip|churn|authfail|startups> <value|default>"
                    : "usage: hub set ssh <name> <value|default>";
        return false;
      }
      w = usnprintf(o, cap, "%s%s|%s", conn ? "conn|" : "", a[1], a[2]);
      for (char *t = o; *t; t++) *t = (char)tolower((unsigned char)*t);
      break;
    }
    if ((na == 3 || na == 4) &&
        (!strcasecmp(a[1], "address") || !strcasecmp(a[1], "addr"))) {
      /* hub set <#|uuid|name> address <ip|host> [<port>]: a linked hub that moved */
      for (int i = 0; i < na; i++)
        if (strchr(a[i], '|')) {
          *why = "'|' is not allowed in an argument here";
          return false;
        }
      *op = CMD_ADMIN_SET_PEER_ADDR;
      w = usnprintf(o, cap, "%s|%s|%s", a[0], a[2], na == 4 ? a[3] : "");
      break;
    }
    if (na == 3 && !strcasecmp(a[1], "key")) {
      /* hub set <#|uuid|name> key <key>: a linked hub's key */
      if (strchr(a[0], ':') || strchr(a[2], ':')) {
        *why = "':' is not allowed in an argument here";
        return false;
      }
      *op = CMD_ADMIN_SET_PEER_PUBKEY;
      w = usnprintf(o, cap, "%s:%s", a[0], a[2]);
      break;
    }
    if (na > 2) {
      *why = na == 4 ? "usage: hub set <#|uuid|name> address <ip|host> [<port>]"
                     : "hub set takes a setting and one value";
      return false;
    }
    static const struct { const char *name; uint8_t op; } HS[] = {
      {"name", CMD_ADMIN_SET_HUB_NAME}, {"bindip", CMD_ADMIN_SET_BIND_IP},
      {"port", CMD_ADMIN_SET_BIND_PORT}, {"pubkey", CMD_ADMIN_SET_PUBKEY},
      {"autopurge", CMD_ADMIN_SET_PURGE_DAYS}, {"bindip6", CMD_ADMIN_SET_BIND_IP}};
    int k = -1;
    for (int i = 0; i < 6; i++)
      if (!strcasecmp(a[0], HS[i].name)) k = i;
    if (k < 0) {
      static char m[96];
      usnprintf(m, sizeof(m), "unknown hub setting \"%.*s\"", uprec(a[0], 40), a[0]);
      *why = m;
      *hint = "name, bindip, bindip6, port, pubkey, autopurge, ssh, conn, <hub> key <key>, or "
              "<hub> address <ip|host> [<port>]";
      return false;
    }
    if (na < 2) {
      *why = "say the new value";
      return false;
    }
    *op = HS[k].op;
    /* bindip6 rides CMD_ADMIN_SET_BIND_IP as "6|<v6|off>" (an IP never starts "6|") */
    w = k == 5 ? usnprintf(o, cap, "6|%s", a[1]) : usnprintf(o, cap, "%s", a[1]);
    break;
  }
  case B_ACL: {
    bool add = !strcmp(c->sub, "add");
    if (!strcasecmp(a[0], "allow")) *op = add ? CMD_ADMIN_ADD_ALLOWLIST : CMD_ADMIN_DEL_ALLOWLIST;
    else if (!strcasecmp(a[0], "deny")) *op = add ? CMD_ADMIN_ADD_DENYLIST : CMD_ADMIN_DEL_DENYLIST;
    else {
      *why = "say which list";
      return false;
    }
    /* <ip[/n]> [console] [global] [reason...] (2.5.7): global = the
     * mesh-wide deny list; the reason is the rest of the line as typed, add
     * only; quoted, it may start with a scope word */
    int i = 2;
    bool cscope = false, global = false;
    if (i < na && !strcasecmp(a[i], "console")) {
      cscope = true;
      i++;
    }
    if (i < na && !strcasecmp(a[i], "global")) {
      global = true;
      i++;
    }
    char reason[ACL_REASON_MAX + 8] = "";
    if (i < na) {
      if (!add || !ws->line) {
        *why = "the scope words are console and global";
        *hint = "acl del allow|deny <ip[/n]> [console] [global]";
        return false;
      }
      const char *rest = ws->line + ws->off[argi + i];
      size_t rl = strlen(rest);
      /* an unquoted scope word here is a scope typed in the wrong order (or twice),
       * never a reason: it must not widen the rule */
      if (rest[0] != '"' && (!strcasecmp(a[i], "console") || !strcasecmp(a[i], "global"))) {
        *why = "scope words go in the order console, global (quote a reason that starts with one)";
        *hint = "acl add allow|deny <ip[/n]> [console] [global] [reason]";
        return false;
      }
      while (rl > 0 && rest[rl - 1] == ' ') rl--;
      if (rl >= 2 && rest[0] == '"' && rest[rl - 1] == '"') {
        rest++;
        rl -= 2;
      }
      if (rl > ACL_REASON_MAX || memchr(rest, '|', rl)) {
        *why = "an acl reason is at most 120 bytes and has no '|'";
        return false;
      }
      memcpy(reason, rest, rl);
      reason[rl] = '\0';
    }
    w = reason[0] || global
            ? usnprintf(o, cap, "%s|%s|%s|%s", a[1], cscope ? "console" : "",
                        global ? "global" : "", reason)
            : usnprintf(o, cap, "%s%s", a[1], cscope ? "|console" : "");
    break;
  }
  case B_USER_LIST:
    if (na == 0) {
      *op = CMD_ADMIN_LIST_ADMINS;
      w = usnprintf(o, cap, "*");
    } else if (!strcasecmp(a[0], "admin")) {
      *op = CMD_ADMIN_LIST_ADMINS;
      w = 0;
      o[0] = '\0';
    } else if (!strcasecmp(a[0], "oper")) {
      *op = CMD_ADMIN_LIST_OPERS_V2;
      w = 0;
      o[0] = '\0';
    } else {
      *why = "role is admin or oper";
      return false;
    }
    break;
  case B_USER_ADD:
    if (!strcasecmp(a[0], "admin")) *op = CMD_ADMIN_ADD_ADMIN;
    else if (!strcasecmp(a[0], "oper")) *op = CMD_ADMIN_ADD_OPER_RECORD;
    else {
      *why = "role is admin or oper";
      return false;
    }
    w = usnprintf(o, cap, "%s|%s|%s|%s", a[1], a[2], a[3], a[4]);
    break;
  case B_USER_SET:
    if (!strcasecmp(a[1], "flags")) {
      *op = CMD_ADMIN_USER_ACCESS;
      *confirm = CF_NONE;
      w = usnprintf(o, cap, "flags|%s|%s", a[0], a[2]);
      break;
    }
    if (strcasecmp(a[1], "key")) {
      *why = "unknown user setting";
      *hint = "settings: key, flags";
      return false;
    }
    w = usnprintf(o, cap, "%s|%s", a[0], a[2]);
    break;
  case B_USER_CHAN:
    if (strcasecmp(a[0], "add") && strcasecmp(a[0], "del")) {
      *why = "say add or del";
      return false;
    }
    w = usnprintf(o, cap, "chan|%s|%s|%s", !strcasecmp(a[0], "add") ? "add" : "del", a[1], a[2]);
    break;
  case B_USER_MASK:
    if (!strcasecmp(a[0], "add")) {
      *op = CMD_ADMIN_ADD_USERMASK;
      *confirm = CF_NONE;
    } else if (!strcasecmp(a[0], "del")) {
      *op = CMD_ADMIN_DEL_USERMASK;
      *confirm = CF_YN;
    } else {
      *why = "say add or del";
      return false;
    }
    w = usnprintf(o, cap, "%s|%s", a[1], a[2]);
    break;
  case B_UPG_RELEASES:
    w = usnprintf(o, cap, "releases");
    break;
  case B_UPG_HISTORY:
    w = na ? usnprintf(o, cap, "history|%s", a[0]) : usnprintf(o, cap, "history");
    break;
  case B_UPG_KEEP:
    w = usnprintf(o, cap, "keep|%s", a[0]);
    break;
  case B_UPG_START: {
    const char *botv = "", *hubv = "", *nodes = "";
    for (int i = 0; i < na; i++) {
      const char *v;
      if ((v = kv_opt(a[i], "bot"))) botv = v;
      else if ((v = kv_opt(a[i], "hub"))) hubv = strcmp(v, "-") ? v : "";
      else if ((v = kv_opt(a[i], "nodes"))) nodes = v;
      else {
        *why = "options: bot=<ver> hub=<ver> nodes=<list>";
        return false;
      }
    }
    if (!*botv) {
      *why = "say which bot version: bot=<ver> (upgrade releases lists them)";
      return false;
    }
    /* ver|variant|kind|min_from|base|hub_ver|hub_base|sel — variant, kind
     * and min_from are left to each node, as hub_admin always did.  The two
     * base slots stay empty: every node fetches from its own compiled-in
     * release root, the only one its pinned key can verify. */
    w = usnprintf(o, cap, "%s|||||%s||%s", botv, hubv, nodes);
    break;
  }
  case B_FLOOD:
    /* 2.5.7 (BF-3): list|[bot] ; clear|<bot>|<source|all> (all asks y/N) */
    if (!strcmp(c->sub, "list")) {
      w = usnprintf(o, cap, "list|%s", na > 0 ? a[0] : "");
      break;
    }
    if (!strcasecmp(a[1], "all")) *confirm = CF_YN;
    w = usnprintf(o, cap, "clear|%s|%s", a[0], !strcasecmp(a[1], "all") ? "all" : a[1]);
    break;
  }
  if (w < 0 || (size_t)w >= cap) {
    *why = "arguments too long";
    return false;
  }
  *outlen = (size_t)w;
  return true;
}

/* Enter a confirmation: the question as [confirm #N] (line mode) or a
 * highlighted line, and the next input line answers it. */
static void ask_confirm(console_ui_t *ui, confirm_t kind, const char *want,
                        const char *question) {
  ui->confirming = kind;
  usnprintf(ui->confirm_want, sizeof(ui->confirm_want), "%s", want ? want : "");
  if (ui->line_mode) {
    char m[CONSOLE_INPUT_MAX];
    usnprintf(m, sizeof(m), "[confirm #%d] %s", ui->confirm_seq, question);
    lm_line(ui, m);
  } else {
    fs_timestamped(ui, V_CONSOLE, question, RL_WARN);
  }
}

static void stage_confirm(console_ui_t *ui, int seq, uint8_t op, const unsigned char *p,
                          size_t n, const pending_rq_t *rq) {
  ui->confirm_seq = seq;
  ui->confirm_op = op;
  memcpy(ui->confirm_payload, p, n);
  ui->confirm_len = n;
  ui->confirm_rq = *rq;
}

/* Warning lines above a question (hub rekey). */
static void warn_lines(console_ui_t *ui, const char *const *lines, int n) {
  if (ui->raw) return;
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  flines_t f = {0};
  char l[300];
  for (int i = 0; i < n; i++) {
    if (i == 0) usnprintf(l, sizeof(l), " %s %s", fmt_glyph(&c, G_WARN), lines[i]);
    else usnprintf(l, sizeof(l), "   %s", lines[i]);
    flines_add(&f, RL_WARN, l);
  }
  emit_flines(ui, &f);
  flines_free(&f);
}

static const char *opt_meaning(char f) {
  return f == 'h' ? "hub-only mutation" : f == 'F' ? "config frozen" : "unknown flag";
}

/* "2.4.8 → 2.5.0 → 2.5.1" from a releases "path" record; returns the number
 * of steps (0 when there is no record). */
static int upg_path_text(const crec_t *p, const char *arrow, char *out, size_t cap) {
  out[0] = '\0';
  const char *st = p ? rv(p, "steps") : NULL;
  if (!st || !*st) return 0;
  size_t o = 0;
  int n = 0, w = usnprintf(out, cap, "%s", rv(p, "from") ? rv(p, "from") : "");
  if (w > 0) o = (size_t)w;
  char work[256];
  usnprintf(work, sizeof(work), "%s", st);
  char *save = NULL;
  for (char *t = strtok_r(work, ",", &save); t && o < cap; t = strtok_r(NULL, ",", &save)) {
    w = usnprintf(out + o, cap - o, "%s%s %s", o ? " " : "", arrow, t);
    if (w < 0) break;
    o += (size_t)w;
    n++;
  }
  return n;
}

/* 8-4-4-4-12 hex: a uuid the hub can resolve again. */
static bool uuid_shape(const char *s) {
  if (strlen(s) != 36) return false;
  for (int i = 0; i < 36; i++) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (s[i] != '-') return false;
    } else if (!isxdigit((unsigned char)s[i])) {
      return false;
    }
  }
  return true;
}

/* A pre-read came back: the question names the object, or the command ends
 * here with what the read found (D2). */
static void pre_reply(console_ui_t *ui, const pending_rq_t *rq, const char *text, size_t len) {
  pend_cmd_t *pc = &ui->pend;
  creply_t rep;
  creply_parse(text, len, &rep);
  if (rep.err || !rep.ok) {
    show_reply(ui, text, len, rq->words, FMT_MODE_NORMAL, true);
    char code[64], msg[320];
    usnprintf(code, sizeof(code), "%s", rep.code ? rep.code : "");
    usnprintf(msg, sizeof(msg), "%s", rv(&rep.res, "msg") ? rv(&rep.res, "msg") : "failed");
    marker_err(ui, rq->seq, code, msg);
    audit(ui, rq->audit_level, "[CONSOLE] %s@%s #%d %s -> err: %s", ui->admin, ui->ip, rq->seq,
          pc->rq.audit, code);
    creply_free(&rep);
    command_done(ui, true);
    return;
  }
  fmt_ctx_t c;
  char slog[128];
  ctx_init(ui, &c, FMT_MODE_NORMAL, slog, sizeof(slog));
  const char *arrow = fmt_glyph(&c, G_ARROW);
  char q[CONSOLE_INPUT_MAX - 64];
  confirm_t kind = CF_YN;
  char want[128] = "";
  const crec_t *r0 = NULL;
  for (int i = 0; i < rep.n && !r0; i++) r0 = &rep.r[i];
  stage_confirm(ui, rq->seq, pc->op, pc->payload, pc->len, &pc->rq);
  bool ok = true;
  const char *fail_code = NULL;
  char fail_msg[256] = "", fail_hint[256] = "";
  switch (pc->pre) {
  case PRE_BOT_DEL: {
    const crec_t *b = NULL;
    for (int i = 0; i < rep.n && !b; i++)
      if (!strcmp(rep.r[i].type, "bot")) b = &rep.r[i];
    /* no bot record with a uuid: nothing is staged */
    if (!b || !rv(b, "uuid") || !uuid_shape(rv(b, "uuid"))) {
      ok = false;
      fail_code = "bot.not_found";
      usnprintf(fail_msg, sizeof(fail_msg), "no registered bot is called or has the uuid \"%.*s\"",
                uprec(pc->arg, 64), pc->arg);
      usnprintf(fail_hint, sizeof(fail_hint), "bot list");
      break;
    }
    const char *nick = b && rvs(b, "nick") ? rv(b, "nick") : pc->arg;
    bool on = b && rvb(b, "online");
    bool local = on && rv(b, "hub") && !strcmp(rv(b, "hub"), "local");
    char u8[16];
    const char *id = b && rv(b, "uuid") ? rv(b, "uuid") : pc->arg;
    usnprintf(u8, sizeof(u8), "%.*s%s", uprec(id, 8), id,
              fmt_glyph(&c, G_ELL));
    /* a nick was typed: the request names the bot by the uuid it resolved to */
    if (b && rvs(b, "uuid") && strlen(rv(b, "uuid")) < sizeof(ui->confirm_payload)) {
      ui->confirm_len = strlen(rv(b, "uuid"));
      memcpy(ui->confirm_payload, rv(b, "uuid"), ui->confirm_len);
    }
    if (local)
      usnprintf(q, sizeof(q), "Delete bot %s (%s) for good? It is online on this hub: it wipes its config and exits. (y/N)", nick, u8);
    else if (on)
      usnprintf(q, sizeof(q), "Delete bot %s (%s) for good? It is online on %s: it wipes its config and exits. (y/N)", nick, u8,
                rvs(b, "hub_name") ? rv(b, "hub_name") : "another hub");
    else
      usnprintf(q, sizeof(q), "Delete bot %s (%s) for good? It is offline: it wipes its config if it ever connects. (y/N)", nick, u8);
    break;
  }
  case PRE_PEER_DEL: {
    /* hub del: the hub, who else still knows it, then the question */
    const crec_t *t = NULL;
    int others = 0, nb = 0;
    for (int i = 0; i < rep.n; i++) {
      const crec_t *r = &rep.r[i];
      if (!t && !strcmp(r->type, "peer")) t = r;
      else if (!strcmp(r->type, "hubref") && !rvb(r, "self")) others++;
      else if (!strcmp(r->type, "botref")) nb++;
    }
    if (!t) {
      ok = false;
      fail_code = "peer.not_found";
      usnprintf(fail_msg, sizeof(fail_msg), "no hub %s: none with that uuid or name", pc->arg);
      usnprintf(fail_hint, sizeof(fail_hint), "hub list");
      break;
    }
    show_reply(ui, text, len, rq->words, FMT_MODE_NORMAL, false);
    const char *nm = rvs(t, "name") ? rv(t, "name") : rvs(t, "ip") ? rv(t, "ip") : pc->arg;
    char id[96];
    if (rvs(t, "uuid")) usnprintf(id, sizeof(id), "%.*s", uprec(rv(t, "uuid"), 8), rv(t, "uuid"));
    else console_hostport(id, sizeof(id), rv(t, "ip"), rvi(t, "port", 0));
    /* a name was typed: the request names the hub by the uuid it resolved to */
    if (rvs(t, "uuid") && strlen(rv(t, "uuid")) < sizeof(ui->confirm_payload)) {
      ui->confirm_len = strlen(rv(t, "uuid"));
      memcpy(ui->confirm_payload, rv(t, "uuid"), ui->confirm_len);
    }
    if (!others && !nb) {
      usnprintf(q, sizeof(q), "Unlink %s (%s)? No other hub links to it and no bot lists it. (y/N)",
                nm, id);
    } else {
      char who[96];
      if (others && nb)
        usnprintf(who, sizeof(who), "%d more hub%s and %d bot%s", others, others == 1 ? "" : "s", nb,
                  nb == 1 ? "" : "s");
      else if (others)
        usnprintf(who, sizeof(who), "%d more hub%s", others, others == 1 ? "" : "s");
      else
        usnprintf(who, sizeof(who), "%d bot%s", nb, nb == 1 ? "" : "s");
      usnprintf(q, sizeof(q), "Unlink %s (%s) from this hub only? %s still list it. (y/N)", nm, id, who);
    }
    break;
  }
  case PRE_OPT: {
    const char *cur = rv(&rep.res, "flags") ? rv(&rep.res, "flags") : "";
    /* what the hub will store: letters and digits, each once */
    char nf[64] = "";
    size_t o = 0;
    for (const char *p = pc->arg; *p && o + 1 < sizeof(nf); p++)
      if (isalnum((unsigned char)*p) && !strchr(nf, *p)) {
        nf[o++] = *p;
        nf[o] = '\0';
      }
    char changes[256] = "";
    size_t co = 0;
    /* co counts what usnprintf wanted: once it reaches the end nothing more
     * is appended (sizeof - co would wrap) */
    for (const char *p = nf; *p; p++)
      if (!strchr(cur, *p) && co + 1 < sizeof(changes))
        co += (size_t)usnprintf(changes + co, sizeof(changes) - co, "%sadds %c: %s", co ? "; " : "", *p,
                                opt_meaning(*p));
    for (const char *p = cur; *p; p++)
      if (!strchr(nf, *p) && co + 1 < sizeof(changes))
        co += (size_t)usnprintf(changes + co, sizeof(changes) - co, "%sremoves %c: %s", co ? "; " : "",
                                *p, opt_meaning(*p));
    /* 2.5.7: the one change that opens the network to its bots: said first */
    const char *hoff = strchr(cur, 'h') && !strchr(nf, 'h')
        ? "Turning h off lets any single bot create admins (who can log in to this console), "
          "opers, usermasks and channels for the whole network. " : "";
    usnprintf(q, sizeof(q), "%sChange flags %s %s %s%s%s%s? (y/N)", hoff, cur[0] ? cur : "none", arrow,
              nf[0] ? nf : "none", co ? " (" : "", changes, co ? ")" : "");
    break;
  }
  case PRE_USER_DEL:
  case PRE_USER_KEY: {
    /* the named user's record (MATCH sends only it), and its masks */
    const crec_t *u = NULL;
    int masks = 0;
    for (int i = 0; i < rep.n; i++) {
      if (!u && !strcmp(rep.r[i].type, "user") && rv(&rep.r[i], "name") &&
          !strcasecmp(rv(&rep.r[i], "name"), pc->arg))
        u = &rep.r[i];
      else if (u && !strcmp(rep.r[i].type, "mask")) masks++;
      else if (u && !strcmp(rep.r[i].type, "user")) break;
    }
    if (!u) {
      ok = false;
      fail_code = "user.not_found";
      usnprintf(fail_msg, sizeof(fail_msg), "no user called \"%s\"", pc->arg);
      usnprintf(fail_hint, sizeof(fail_hint), "user list");
      break;
    }
    const char *name = rv(u, "name") ? rv(u, "name") : pc->arg;
    bool admin = rv(u, "role") && !strcmp(rv(u, "role"), "admin");
    if (pc->pre == PRE_USER_DEL) {
      if (admin) {
        kind = CF_TYPE;
        usnprintf(want, sizeof(want), "%s", name);
        usnprintf(q, sizeof(q), "Type %s to remove admin %s and their %d mask%s:", name, name, masks,
                  masks == 1 ? "" : "s");
      } else {
        usnprintf(q, sizeof(q), "Remove oper %s and their %d mask%s? (y/N)", name, masks,
                  masks == 1 ? "" : "s");
      }
    } else {
      usnprintf(q, sizeof(q), "Replace %s's key %s with the new one?%s (y/N)", name,
                rvs(u, "fp") ? rv(u, "fp") : "(none)", admin ? " Their open consoles close." : "");
    }
    break;
  }
  case PRE_UPG_START: {
    /* the plan card: how many nodes already run the target (D2), and the
     * steps the hub would take to get there */
    const char *bv = pc->arg, *hv = pc->extra[0];
    const crec_t *bpath = NULL, *hpath = NULL;
    int b_on = 0, b_to = 0, h_on = 0, h_to = 0;
    for (int i = 0; i < rep.n; i++) {
      const crec_t *nd = &rep.r[i];
      if (!strcmp(nd->type, "path")) {
        if (rv(nd, "product") && !strcmp(rv(nd, "product"), "hub")) hpath = nd;
        else bpath = nd;
        continue;
      }
      if (strcmp(nd->type, "node")) continue;
      bool bot = rv(nd, "kind") && !strcmp(rv(nd, "kind"), "bot");
      const char *ver = rv(nd, "ver") ? rv(nd, "ver") : "";
      if (bot && !strcmp(ver, bv)) b_on++;
      else if (bot) b_to++;
      else if (hv[0] && !strcmp(ver, hv)) h_on++;
      else h_to++;
    }
    if (!ui->raw) {
      flines_t f = {0};
      fmt_title(&c, &f, "Upgrade plan", NULL);
      char v[512], pb[256], ph[256];
      int nb = upg_path_text(bpath, arrow, pb, sizeof(pb));
      int nh = hv[0] ? upg_path_text(hpath, arrow, ph, sizeof(ph)) : 0;
      if (nb > 1) usnprintf(v, sizeof(v), "%s   (%d already on it, %d to upgrade)", pb, b_on, b_to);
      else usnprintf(v, sizeof(v), "%s %s   (%d already on it, %d to upgrade)", arrow, bv, b_on, b_to);
      fmt_card_line(&c, &f, 6, "bots", v, RL_NORMAL);
      if (hv[0] && nh > 1) usnprintf(v, sizeof(v), "%s   (%d already on it, %d to upgrade)", ph, h_on, h_to);
      else if (hv[0]) usnprintf(v, sizeof(v), "%s %s   (%d already on it, %d to upgrade)", arrow, hv, h_on, h_to);
      else usnprintf(v, sizeof(v), "stay where they are");
      fmt_card_line(&c, &f, 6, "hubs", v, RL_NORMAL);
      fmt_card_line(&c, &f, 6, "nodes", pc->extra[1][0] ? pc->extra[1] : "whole network", RL_NORMAL);
      int steps = nb > nh ? nb : nh;
      if (steps > 1) {
        usnprintf(v, sizeof(v), "%d, one full run each; every node finishes a step before the next", steps);
        fmt_card_line(&c, &f, 6, "steps", v, RL_NORMAL);
        fmt_card_line(&c, &f, 6, "", "upgrade abort stops the rest and rolls back only the step running", RL_DIM);
      }
      if (bpath && rvs(bpath, "err")) {
        usnprintf(v, sizeof(v), "no path: %s", rv(bpath, "err"));
        fmt_card_line(&c, &f, 6, "", v, RL_WARN);
      }
      /* Every node already on the version and no build switch asked for: the
       * run will move nothing, and the likely intent was name=c / name=rs. */
      if (b_to == 0 && (!hv[0] || h_to == 0) && !strchr(pc->extra[1], '='))
        fmt_card_line(&c, &f, 6, "",
                      "nothing to move; to switch a node's build add =c or =rs (nodes=<name>=rs)",
                      RL_DIM);
      /* What history says, before anything is touched. */
      char src[256] = "", prob[256] = "", none[256] = "", down[256] = "";
      long long secs = 0, longest = 0;
      int n_fast = 0;
#define UPG_NAME_ADD(buf, ...) do { size_t l_ = strlen(buf); \
    if (l_ + 2 < sizeof(buf)) usnprintf(buf + l_, sizeof(buf) - l_, __VA_ARGS__); } while (0)
      for (int i = 0; i < rep.n; i++) {
        const crec_t *nd = &rep.r[i];
        if (strcmp(nd->type, "past")) continue;
        const char *cl = rv(nd, "class") ? rv(nd, "class") : "u";
        const char *nm = rv(nd, "name") ? rv(nd, "name") : "?";
        if (rvs(nd, "blocked")) {
          usnprintf(v, sizeof(v), "%s: %s", nm, rv(nd, "blocked"));
          fmt_card_line(&c, &f, 8, "blocked", v, RL_WARN);
        }
        if (rvb(nd, "down")) {
          UPG_NAME_ADD(down, "%s%s (last on %s)", down[0] ? ", " : "", nm,
                       rv(nd, "last") ? rv(nd, "last") : "?");
          continue;
        }
        long long stage = rvi(nd, "stage_src", 0);
        if (stage > longest) longest = stage;
        if (stage > 0) UPG_NAME_ADD(src, "%s%s (%lld s to build)", src[0] ? ", " : "", nm, stage);
        long long restart = rvi(nd, "restart", 0) / 4;
        if (restart > 0) secs = restart > LLONG_MAX - secs ? LLONG_MAX : secs + restart;
        if (*cl == 'f') n_fast++;
        else if (*cl == 'p') UPG_NAME_ADD(prob, "%s%s%s%s", prob[0] ? ", " : "", nm,
                                          rvs(nd, "code") ? ": " : "", rvs(nd, "code") ? rv(nd, "code") : "");
        else if (*cl == 'u') UPG_NAME_ADD(none, "%s%s", none[0] ? ", " : "", nm);
      }
#undef UPG_NAME_ADD
      secs = longest > LLONG_MAX - secs ? LLONG_MAX : secs + longest;
      if (secs) {
        usnprintf(v, sizeof(v), "about %lld min", secs / 60 + 1);
        fmt_card_line(&c, &f, 8, "time", v, RL_NORMAL);
      }
      if (n_fast) {
        usnprintf(v, sizeof(v), "%d node(s), quick last time", n_fast);
        fmt_card_line(&c, &f, 8, "fast", v, RL_NORMAL);
      }
      if (src[0]) fmt_card_line(&c, &f, 8, "source", src, RL_NORMAL);
      if (prob[0]) fmt_card_line(&c, &f, 8, "problem", prob, RL_WARN);
      if (none[0]) fmt_card_line(&c, &f, 8, "no record", none, RL_DIM);
      if (down[0]) {
        fmt_card_line(&c, &f, 8, "down", down, RL_WARN);
        fmt_card_line(&c, &f, 8, "", "walked up when they return; one the mesh has passed must be "
                      "upgraded by hand", RL_DIM);
      }
      emit_flines(ui, &f);
      flines_free(&f);
    }
    usnprintf(q, sizeof(q), "Start the upgrade? (y/N)");
    break;
  }
  case PRE_POOL_TLS: {
    const crec_t *r = &rep.res;
    const char *last = rvs(r, "tls_last") ? rv(r, "tls_last") : "";
    if (strcmp(last, "bad") && strcmp(last, "err")) {
      /* the last check did not fail: nothing to ask, the command goes now */
      send_request(ui, pc->op, pc->payload, pc->len, &pc->rq);
      creply_free(&rep);
      return;
    }
    /* confirmed: the hub is told to go ahead, on the TLS setting only */
    static const char add_force[] = ",tlsyes=1";
    if (ui->confirm_len + sizeof(add_force) < sizeof(ui->confirm_payload)) {
      memcpy(ui->confirm_payload + ui->confirm_len, add_force, sizeof(add_force) - 1);
      ui->confirm_len += sizeof(add_force) - 1;
    }
    char sub[300];
    usnprintf(sub, sizeof(sub), "%s:%lld", rvs(r, "host") ? rv(r, "host") : pc->arg,
              rvi(r, "port", 0));
    char l1[400];
    usnprintf(l1, sizeof(l1), "The last certificate check of %s failed: %s.", sub,
              rvs(r, "tls_reason") ? rv(r, "tls_reason") : "no reason given");
    const char *lines[2] = {l1, "With verify no bot can connect to it until the certificate is fixed."};
    warn_lines(ui, lines, 2);
    usnprintf(q, sizeof(q), "Set tls=verify on %s anyway? (y/N)", sub);
    break;
  }
  case PRE_NET_JOIN: {
    const crec_t *r = &rep.res;
    long long peers = rvi(r, "peers", 0), bots = rvi(r, "bots", 0), rvk = rvi(r, "revoked", 0);
    if (peers || bots || rvk) {
      ok = false;
      fail_code = "network.not_empty";
      usnprintf(fail_msg, sizeof(fail_msg),
                "this hub has %lld hub%s and %lld bot%s (%lld revoked): only an empty hub joins; "
                "re-create it (-setup) to join another network",
                peers, peers == 1 ? "" : "s", bots, bots == 1 ? "" : "s", rvk);
      usnprintf(fail_hint, sizeof(fail_hint), "network show");
      break;
    }
    char l1[200];
    if (rvs(r, "id"))
      usnprintf(l1, sizeof(l1), "This hub leaves network %.*s (%s) for %.*s.", uprec(rv(r, "id"), 8), rv(r, "id"),
                rv(r, "state") ? rv(r, "state") : "?", uprec(pc->arg, 8), pc->arg);
    else
      usnprintf(l1, sizeof(l1), "This hub joins network %.*s.", uprec(pc->arg, 8), pc->arg);
    const char *lines[3] = {
        l1,
        "Its admins, opers, channels, servers and settings are dropped now; that network's arrive on the first link.",
        "This console stops working: log in again with an admin key of that network once it has linked."};
    warn_lines(ui, lines, 3);
    usnprintf(q, sizeof(q), "Join network %.*s through %s? (y/N)", uprec(pc->arg, 8), pc->arg,
              pc->extra[0][0] ? pc->extra[0] : "that hub");
    break;
  }
  default:
    usnprintf(q, sizeof(q), "Go ahead? (y/N)");
  }
  creply_free(&rep);
  if (!ok) {
    refuse_hub(ui, rq->seq, fail_code, fail_msg, fail_hint[0] ? fail_hint : NULL);
    audit(ui, LOG_INFO, "[CONSOLE] %s@%s #%d %s -> err: %s", ui->admin, ui->ip, rq->seq,
          pc->rq.audit, fail_code);
    command_done(ui, true);
    return;
  }
  ask_confirm(ui, kind, want, q);
  /* lines typed ahead answer it; then the prompt */
  command_done(ui, true);
}

/* The flag this command line needs, as far as the console can tell (the hub
 * knows a target user's role; those are left to it).  0 = none. */
static char ui_flag_needed(const cmd_def_t *c, const words_t *ws, int argi) {
  int na = ws->n - argi;
  const char *a0 = na > 0 ? ws->w[argi] : "", *a1 = na > 1 ? ws->w[argi + 1] : "";
  if (!c->sub) return 0;
  if (!strcmp(c->cmd, "user")) {
    if (!strcmp(c->sub, "add"))
      return !strcasecmp(a0, "admin") ? 'a' : !strcasecmp(a0, "oper") ? 'o' : 0;
    if (!strcmp(c->sub, "set")) return !strcasecmp(a1, "flags") ? 'a' : 0;
    if (!strcmp(c->sub, "chan")) return 'o';
    return 0;
  }
  if (!strcmp(c->cmd, "bot") && !strcmp(c->sub, "set")) return na > 0 ? 'b' : 0;
  if (!strcmp(c->cmd, "hub") && !strcmp(c->sub, "set"))
    return na == 0 || (na == 1 && (!strcasecmp(a0, "ssh") || !strcasecmp(a0, "conn"))) ? 0 : 'h';
  if (!strcmp(c->cmd, "channel") && (!strcmp(c->sub, "mode") || !strcmp(c->sub, "set")))
    return na > 1 ? 'c' : 0;
  if (!strcmp(c->cmd, "server") && !strcmp(c->sub, "network"))
    return na > 0 && !strcasecmp(a0, "set") ? 's' : 0;
  /* the bare preview needs no flag, as at the core (mf_payload_mutates) */
  if (!strcmp(c->cmd, "server") && !strcmp(c->sub, "rebalance")) return na > 0 ? 's' : 0;
  const char *f = cmd_flag(c);
  return f && !f[1] ? f[0] : 0;
}

static void run_line(console_ui_t *ui, const char *line) {
  while (*line == ' ') line++;
  if (!*line) return;
  /* Held lines (busy, confirming, or waiting for a rate token) go first. */
  bool held_for_rate = false;
  if (ui->user_busy || ui->confirming || (!ui->from_queue && ui->queued_n > 0) ||
      (!ui->from_queue && (held_for_rate = !rate_take(ui)))) {
    char *dup = ui->queued_n < MAX_QUEUED_LINES ? strdup(line) : NULL;
    if (dup) ui->queued[ui->queued_n++] = dup;
    else note(ui, "busy: line dropped", RL_ERR);
    if (held_for_rate && !ui->line_mode && ui->queued_n == 1)
      note(ui, "too many commands: held until the next window (hub set ssh cmdrate)", RL_DIM);
    return;
  }
  if (ui->from_queue) (void)rate_take(ui);
  const char *l = line[0] == '/' ? line + 1 : line;
  int seq = ++ui->seq;
  ui->ncmds++;
  words_t ws;
  split_words(l, &ws);
  if (ws.n == 0) {
    refuse(ui, seq, "cmd.empty", "empty command", NULL);
    return;
  }
  if (!ui->line_mode) {
    char echo[CONSOLE_INPUT_MAX + 4];
    usnprintf(echo, sizeof(echo), "> %s", l);
    fs_timestamped(ui, V_CONSOLE, echo, RL_CMD);
  }
  if (ws.more) { /* never act on a line cut short */
    refuse(ui, seq, "cmd.usage", "too many words on one line", NULL);
    return;
  }
  int argi = 1;
  const cmd_def_t *c = find_cmd(&ws, &argi);
  if (!c) {
    if (cmd_known_word(ws.w[0])) {
      char m[128], h[64];
      if (ws.n >= 2) usnprintf(m, sizeof(m), "%s has no command %.*s", ws.w[0], uprec(ws.w[1], 40), ws.w[1]);
      else usnprintf(m, sizeof(m), "%s needs a command", ws.w[0]);
      usnprintf(h, sizeof(h), "help %s", ws.w[0]);
      refuse(ui, seq, "cmd.usage", m, h);
    } else {
      char m[128];
      usnprintf(m, sizeof(m), "unknown command \"%.*s\"", uprec(ws.w[0], 40), ws.w[0]);
      refuse(ui, seq, "cmd.unknown", m, "help");
    }
    return;
  }
  char words[32];
  usnprintf(words, sizeof(words), "%s%s%s", c->cmd, c->sub ? " " : "", c->sub ? c->sub : "");
  int na = ws.n - argi;
  bool rest_arg = (c->build == B_LOCAL && c->sub && !strcmp(c->sub, "filter")) ||
                  (c->build == B_BAN && strcmp(c->sub, "list") && strcmp(c->sub, "del")) ||
                  c->build == B_CHAN_KICK || (c->build == B_ACL && !strcmp(c->sub, "add"));
  if (na < c->nargs || (!rest_arg && na > c->nargs + c->optargs)) {
    char m[160];
    usnprintf(m, sizeof(m), "usage: %s", c->usage);
    refuse(ui, seq, "cmd.usage", m, NULL);
    return;
  }
  /* A nick, channel or mask may hold '|' (plan H3): it goes out escaped
   * (field_codec.h); anywhere else '|' would split the payload. */
  char esc_pool[CONSOLE_INPUT_MAX * 3];
  size_t esc_off = 0;
  for (int i = argi; i < ws.n; i++) {
    if (c->build == B_LOCAL) break;
    if (name_arg(c, &ws, argi, i - argi) && field_needs_escape(ws.w[i])) {
      char *e = esc_pool + esc_off;
      if (!field_escape(ws.w[i], e, sizeof(esc_pool) - esc_off)) {
        refuse(ui, seq, "cmd.bad_arg", "argument too long", NULL);
        return;
      }
      esc_off += strlen(e) + 1;
      ws.w[i] = e;
    } else if (strchr(ws.w[i], '|')) {
      refuse(ui, seq, "cmd.bad_arg", "'|' is not allowed in an argument", NULL);
      return;
    }
  }
  if (c->build == B_LOCAL) {
    local_command(ui, c, &ws, argi, l, seq, words);
    return;
  }

  unsigned char payload[1024];
  size_t plen = 0;
  const char *why = NULL, *hint = NULL;
  uint8_t op = c->op;
  confirm_t confirm = c->confirm;
  int mode = FMT_MODE_NORMAL;
  if (!build_payload(ui, c, &ws, argi, payload, &plen, &op, &confirm, &mode, &why, &hint)) {
    refuse(ui, seq, "cmd.bad_arg", why ? why : "bad arguments", hint);
    return;
  }
  /* plan R4: refused here, before any read or y/N, when this admin's flags
   * (the core's "me" event) do not cover it; the hub checks again */
  char need = ui_flag_needed(c, &ws, argi);
  if (need && ui->have_flags && !strchr(ui->flags, 'a') && !strchr(ui->flags, need)) {
    char m[64];
    usnprintf(m, sizeof(m), "this needs +%c (%s)", need, flag_word(need));
    refuse(ui, seq, "user.no_flag", m,
           need == 'a' ? "ask a full admin (+a)" : "ask a full admin (+a) for the flag");
    return;
  }

  pending_rq_t rq;
  memset(&rq, 0, sizeof(rq));
  rq.kind = RQ_USER;
  rq.seq = seq;
  rq.mode = mode;
  usnprintf(rq.words, sizeof(rq.words), "%s", words);
  audit_text(c, &ws, argi, l, rq.audit, sizeof(rq.audit));
  rq.audit_level = (confirm != CF_NONE || op == CMD_ADMIN_SET_LOG_LEVEL) ? LOG_WARNING : LOG_INFO;

  const char *a1 = na > 0 ? ws.w[argi] : "";
  if (confirm == CF_NONE) {
    send_request(ui, op, payload, plen, &rq);
    return;
  }

  /* D2: read first, so the question names the object */
  if (c->pre != PRE_NONE) {
    pend_cmd_t *pc = &ui->pend;
    memset(pc, 0, sizeof(*pc));
    pc->pre = c->pre;
    pc->op = op;
    memcpy(pc->payload, payload, plen);
    pc->len = plen;
    pc->rq = rq;
    usnprintf(pc->arg, sizeof(pc->arg), "%s", a1);
    uint8_t pop = 0;
    char pp[CONSOLE_INPUT_MAX + 256] = "";
    switch (c->pre) {
    case PRE_BOT_DEL:
      pop = CMD_ADMIN_LIST_FULL;
      usnprintf(pp, sizeof(pp), "%s", a1);
      break;
    case PRE_PEER_DEL:
      pop = CMD_ADMIN_PEER_REFS;
      usnprintf(pp, sizeof(pp), "%s", a1);
      break;
    case PRE_OPT:
      pop = CMD_ADMIN_GET_OPT_FLAGS;
      usnprintf(pc->arg, sizeof(pc->arg), "%s", strcmp(a1, "-") ? a1 : "");
      break;
    case PRE_USER_DEL:
    case PRE_USER_KEY:
      pop = CMD_ADMIN_MATCH;
      usnprintf(pp, sizeof(pp), "%s", a1);
      break;
    case PRE_UPG_START: {
      pop = CMD_ADMIN_UPGRADE_STATUS;
      for (int i = argi; i < ws.n; i++) {
        const char *v;
        if ((v = kv_opt(ws.w[i], "bot"))) usnprintf(pc->arg, sizeof(pc->arg), "%s", v);
        else if ((v = kv_opt(ws.w[i], "hub"))) usnprintf(pc->extra[0], sizeof(pc->extra[0]), "%s", strcmp(v, "-") ? v : "");
        else if ((v = kv_opt(ws.w[i], "nodes"))) usnprintf(pc->extra[1], sizeof(pc->extra[1]), "%s", v);
      }
      /* with the targets, the hub also answers the path the run would take */
      {
        /* M-18: the card and the preview show the whole selection or the
         * command is refused; a cut list is never confirmed */
        int pl = usnprintf(pp, sizeof(pp), "releases|%s|%s|%s", pc->arg, pc->extra[0], pc->extra[1]);
        if (pl < 0 || (size_t)pl >= sizeof(pp)) {
          refuse(ui, seq, "cmd.bad_arg", "the upgrade selection is too long to show", NULL);
          return;
        }
      }
      break;
    }
    case PRE_POOL_TLS:
      /* what the last certificate check of this server said */
      pop = CMD_ADMIN_POOL;
      usnprintf(pp, sizeof(pp), "tlscheck|%s", a1);
      break;
    case PRE_NET_JOIN:
      /* is this hub empty, and what id does it hold now */
      pop = CMD_ADMIN_NETWORK;
      usnprintf(pp, sizeof(pp), "show");
      usnprintf(pc->extra[0], sizeof(pc->extra[0]), "%s", na > 4 && strcmp(ws.w[argi + 4], "-")
                                                              ? ws.w[argi + 4] : na > 1 ? ws.w[argi + 1] : "");
      break;
    }
    pending_rq_t pr = rq;
    pr.kind = RQ_PRE;
    send_request(ui, pop, pp, strlen(pp), &pr);
    return;
  }

  /* Ask first; the next line answers. */
  stage_confirm(ui, seq, op, payload, plen, &rq);
  char q[CONSOLE_INPUT_MAX - 64];
  char want[128] = "";
  confirm_t kind = CF_YN;
  const char *a2 = na > 1 ? ws.w[argi + 1] : "";
  if (op == CMD_ADMIN_REGEN_KEYS) {
    const char *hn = ui->hubname[0] ? ui->hubname : "hub";
    char l1[160];
    usnprintf(l1, sizeof(l1), "hub rekey makes a new identity for %s.", hn);
    const char *lines[3] = {l1,
                            "Every hub and bot link drops now; each other hub runs hub set <uuid> key, each bot +hub with the new key.",
                            "Back up .irchub.cnf first: the old key is overwritten."};
    warn_lines(ui, lines, 3);
    kind = CF_TYPE;
    usnprintf(want, sizeof(want), "%s", hn);
    usnprintf(q, sizeof(q), "Type %s to go ahead:", hn);
  } else if (op == CMD_ADMIN_PURGE_TOMBSTONES) {
    if (!strcasecmp(a1, "now")) usnprintf(q, sizeof(q), "Purge every tombstone now, here and on all other hubs? (y/N)");
    else usnprintf(q, sizeof(q), "Purge tombstones older than %s days, here and on all other hubs? (y/N)", a1);
  } else if (op == CMD_ADMIN_DEL_ALLOWLIST || op == CMD_ADMIN_DEL_DENYLIST) {
    char pl[sizeof(payload) + 1];   /* 2.5.7: a global entry says so */
    memcpy(pl, payload, plen);
    pl[plen] = '\0';
    if (strstr(pl, "|global"))
      usnprintf(q, sizeof(q), "Remove %s from the global deny list, on every hub? (y/N)", a2);
    else
      usnprintf(q, sizeof(q), "Remove %s from the %s list? (y/N)", a2,
                op == CMD_ADMIN_DEL_ALLOWLIST ? "allow" : "deny");
  } else if (op == CMD_ADMIN_SET_LOG_LEVEL) {
    int lvl = level_arg(a2);
    usnprintf(q, sizeof(q), "Set the %s log level to %s? (y/N)", payload[0] ? "console" : "file",
              lvl >= 0 && lvl <= 4 ? LEVEL_WORD[lvl] : a2);
  } else if (op == CMD_ADMIN_DEL_USERMASK) {
    usnprintf(q, sizeof(q), "Remove mask %s from %s? (y/N)", na > 2 ? ws.w[argi + 2] : "", a2);
  } else if (op == CMD_ADMIN_DEL_CHANNEL) {
    usnprintf(q, sizeof(q), "Remove %s from every bot? They part it. (y/N)", a1);
  } else if (op == CMD_ADMIN_POOL && !strcmp(c->sub, "del")) {
    if (!strcasecmp(a2, "force"))
      usnprintf(q, sizeof(q), "Remove %s from the pool? If it is the last server, removing it "
                "could take all bots off IRC. (y/N)", a1);
    else
      usnprintf(q, sizeof(q), "Remove %s from the pool? Bots on it stay until they disconnect. (y/N)",
                a1);
  } else if (op == CMD_ADMIN_UPGRADE_STATUS && !strcmp(c->sub, "abort")) {
    usnprintf(q, sizeof(q), "Abort the running upgrade and roll back what it moved? (y/N)");
  } else if (op == CMD_ADMIN_UPGRADE_STATUS && !strcmp(c->sub, "forget")) {
    usnprintf(q, sizeof(q), "Forget the roll-up plan here and on every hub? (y/N)");
  } else {
    usnprintf(q, sizeof(q), "Really %s? (y/N)", words);
  }
  ask_confirm(ui, kind, want, q);
}

static void confirm_answer(console_ui_t *ui, const char *answer, bool cancelled) {
  confirm_t kind = ui->confirming;
  ui->confirming = CF_NONE;
  bool ok = !cancelled;
  if (ok) {
    if (kind == CF_YN) {
      ok = !strcasecmp(answer, "y") || !strcasecmp(answer, "yes");
    } else {
      ok = !strcmp(answer, ui->confirm_want);
    }
  }
  if (!ok) {
    refuse(ui, ui->confirm_seq, "cmd.cancelled", "cancelled", NULL);
    audit(ui, LOG_INFO, "[CONSOLE] %s@%s #%d %s -> cancelled", ui->admin, ui->ip,
          ui->confirm_seq, ui->confirm_rq.audit);
    secure_wipe(ui->confirm_payload, sizeof(ui->confirm_payload));
    command_done(ui, false);
    return;
  }
  send_request(ui, ui->confirm_op, ui->confirm_payload, ui->confirm_len,
               &ui->confirm_rq);
  secure_wipe(ui->confirm_payload, sizeof(ui->confirm_payload));
}

/* ==========================================================================
 * Input line
 * ========================================================================== */
static void hist_add(console_ui_t *ui, const char *line) {
  if (!*line) return;
  words_t ws;
  split_words(line_cmd_text(line), &ws);
  int argi = 0;
  const cmd_def_t *cmd = ws.n ? find_cmd(&ws, &argi) : NULL;
  bool sensitive = line_has_key(cmd, &ws, argi);
  secure_wipe(&ws, sizeof(ws));
  if (sensitive) return;
  if (ui->hist_n > 0 && !strcmp(ui->hist[ui->hist_n - 1], line)) return;
  if (ui->hist_n == CONSOLE_HISTORY) {
    free(ui->hist[0]);
    memmove(ui->hist, ui->hist + 1, sizeof(char *) * (CONSOLE_HISTORY - 1));
    ui->hist_n--;
  }
  char *dup = strdup(line);
  if (dup) ui->hist[ui->hist_n++] = dup; /* UI2-4: skip the entry on OOM */
}

static void in_set(console_ui_t *ui, const char *s) {
  usnprintf(ui->in, sizeof(ui->in), "%s", s);
  ui->in_len = (int)strlen(ui->in);
  ui->in_cur = ui->in_len;
}

static void in_insert(console_ui_t *ui, const char *bytes, int n) {
  if (ui->in_len + n >= (int)sizeof(ui->in)) return;
  memmove(ui->in + ui->in_cur + n, ui->in + ui->in_cur, (size_t)(ui->in_len - ui->in_cur));
  memcpy(ui->in + ui->in_cur, bytes, (size_t)n);
  ui->in_len += n;
  ui->in_cur += n;
  ui->in[ui->in_len] = '\0';
  if (ui->line_mode) cbuf_add(&ui->term, bytes, (size_t)n);   /* echo */
}

/* Start of the character before byte offset `at`. */
static int prev_char(const char *s, int at) {
  int i = at - 1;
  while (i > 0 && ((unsigned char)s[i] & 0xC0) == 0x80) i--;
  return i < 0 ? 0 : i;
}

static int next_char_off(const char *s, int len, int at) {
  int i = at + 1;
  while (i < len && ((unsigned char)s[i] & 0xC0) == 0x80) i++;
  return i > len ? len : i;
}

static void in_delete(console_ui_t *ui, int from, int to) {
  if (from >= to) return;
  memmove(ui->in + from, ui->in + to, (size_t)(ui->in_len - to));
  ui->in_len -= to - from;
  ui->in[ui->in_len] = '\0';
  if (ui->in_cur > to) ui->in_cur -= to - from;
  else if (ui->in_cur > from) ui->in_cur = from;
}

static void in_backspace(console_ui_t *ui) {
  if (ui->in_cur == 0) return;
  int p = prev_char(ui->in, ui->in_cur);
  in_delete(ui, p, ui->in_cur);
  if (ui->line_mode) cbuf_adds(&ui->term, "\b \b");
}

/* What Tab offers for one argument of a command (docs/console.md §2). */
enum ck { CK_NONE, CK_GROUP, CK_WORDS, CK_BOT, CK_BOT_ON, CK_BOT_NICK, CK_HUB_NAME,
          CK_HUB_SELF /* CK_HUB_NAME with this hub too */, CK_CHSET, CK_NETSET, CK_HUBSET };

typedef struct {
  const char *cmd, *sub;
  int         pos;   /* argument index after cmd [sub]; -1 = any */
  enum ck     kind;
  const char *words; /* CK_WORDS: space separated */
} arg_comp_t;

#define LEVEL_WORDS "none error warning info debug"
static const arg_comp_t ARG_COMP[] = {
  {"help", NULL, 0, CK_GROUP, NULL},
  {"bot", "show", 0, CK_BOT_NICK, NULL},
  {"server", "order", 0, CK_BOT_NICK, NULL},
  {"bot", "del", 0, CK_BOT_NICK, NULL},
  {"bot", "move", 0, CK_BOT_ON, NULL},
  {"bot", "move", 1, CK_WORDS, "hub server"},
  {"bot", "rekey", 0, CK_BOT, NULL},
  {"bot", "resync", 0, CK_BOT_NICK, "all"},
  {"flood", "list", 0, CK_BOT_NICK, NULL},
  {"flood", "clear", 0, CK_BOT_NICK, NULL},
  {"flood", "clear", 1, CK_WORDS, "all"},
  {"bot", "set", 0, CK_WORDS, "flood ignoretime sendq cron"},
  {"bot", "set", -1, CK_NETSET, NULL},
  {"hub", "show", 0, CK_HUB_SELF, NULL},
  {"hub", "del", 0, CK_HUB_NAME, NULL},
  {"hub", "set", -1, CK_HUBSET, NULL},
  {"hub", "purge", 0, CK_WORDS, "now"},
  {"log", "set", 0, CK_WORDS, "file console size"},
  {"log", "set", 1, CK_WORDS, LEVEL_WORDS}, /* after file|console */
  {"log", "on", 0, CK_WORDS, LEVEL_WORDS},
  {"log", "filter", 0, CK_WORDS, "clear"},
  {"acl", "add", 0, CK_WORDS, "allow deny"},
  {"acl", "del", 0, CK_WORDS, "allow deny"},
  {"acl", "add", 2, CK_WORDS, "console global"},
  {"acl", "del", 2, CK_WORDS, "console global"},
  {"acl", "add", 3, CK_WORDS, "global"},
  {"acl", "del", 3, CK_WORDS, "global"},
  {"user", "list", 0, CK_WORDS, "admin oper"},
  {"user", "add", 0, CK_WORDS, "admin oper"},
  {"user", "set", 1, CK_WORDS, "key flags"},
  {"user", "chan", 0, CK_WORDS, "add del"},
  {"user", "mask", 0, CK_WORDS, "add del"},
  {"channel", "set", 0, CK_WORDS, "default"},
  {"channel", "set", -1, CK_CHSET, NULL},
  {"server", "add", -1, CK_WORDS, "tls=verify tls=noverify tls=off weight= max="},
  {"server", "set", -1, CK_WORDS, "tls=verify tls=noverify tls=off weight= max= enabled=on enabled=off port= force"},
  {"server", "del", 1, CK_WORDS, "force"},
  {"server", "network", 0, CK_WORDS, "show set"},
  {"server", "network", -1, CK_WORDS, "name= alias= pace= maxperhost="},
  {"ban", "list", 0, CK_WORDS, "*"},
  {"ban", "add", 0, CK_WORDS, "*"},
  {"ban", "add", 2, CK_WORDS, "perm sticky"},
  {"ban", "add", 3, CK_WORDS, "sticky"},
  {"ban", "del", 0, CK_WORDS, "*"},
  {"channel", "ban", 0, CK_WORDS, "*"},
  {"channel", "ban", 2, CK_WORDS, "perm sticky"},
  {"channel", "ban", 3, CK_WORDS, "sticky"},
  {"upgrade", "start", -1, CK_WORDS, "bot= hub= nodes="},
  {"display", "view", 0, CK_WORDS, "1 2 3 4 5"},
  {"display", "format", 0, CK_WORDS, "pretty raw"},
  {"display", "width", 0, CK_WORDS, "auto"},
  {"display", "events", 0, CK_WORDS, "on off"},
};
#define NARGCOMP ((int)(sizeof(ARG_COMP) / sizeof(ARG_COMP[0])))

/* channel set: the setting words that fit after the words before this one
 * (p1 = the previous word, p2 = the one before it). */
#define CHSET_FLAGS_ON  "+enforcemodes +bitch +protectops +revenge +stopnethack +enforcebans " \
                        "+dynamicbans +dontkickops +cycle +dynamiclimit"
#define CHSET_FLAGS_OFF "-enforcemodes -bitch -protectops -revenge -stopnethack -enforcebans " \
                        "-dynamicbans -dontkickops -cycle -dynamiclimit"
#define CHSET_VALUED    "bantime bantype banidle limitgap limitdelay flood"
static const char *chset_words(const char *prefix, const char *p1, const char *p2) {
  if (!strcasecmp(p1, "flood")) return "chan ctcp join nick deop kick ban";
  if (!strcasecmp(p2, "flood")) return "off default";
  static const char *const valued[] = {"bantime", "bantype", "banidle", "limitgap", "limitdelay"};
  for (size_t i = 0; i < sizeof(valued) / sizeof(valued[0]); i++)
    if (!strcasecmp(p1, valued[i])) return "default";
  if (prefix[0] == '+') return CHSET_FLAGS_ON;
  if (prefix[0] == '-') return CHSET_FLAGS_OFF;
  return CHSET_VALUED;
}

static const char *netset_words(const char *p1, const char *p2) {
  if (!strcasecmp(p1, "flood")) return "cmd msg ctcp";
  if (!strcasecmp(p2, "flood")) return "off default";
  if (!strcasecmp(p1, "ignoretime") || !strcasecmp(p1, "sendq")) return "default";
  if (!strcasecmp(p1, "cron")) return "global"; /* and the bots' nicks and uuids */
  if (!strcasecmp(p2, "cron")) return "on off";
  return "";
}

/* hub set <setting> | ssh <name> <value> | conn <name> <value> | <hub> key <key> |
 * <hub> address <ip|host> [<port>] */
static const char *hubset_words(int pos, const char *p1, const char *p2) {
  if (pos == 0) return "name bindip bindip6 port pubkey autopurge ssh conn cron";
  if (pos == 1 && !strcasecmp(p1, "cron")) return "global"; /* and the hubs' names and uuids */
  if (pos == 2 && !strcasecmp(p2, "cron")) return "on off";
  if (pos == 1 && !strcasecmp(p1, "ssh"))
    return "preauth preauthip sessions grace authtries idle authfail connect block cmdrate";
  if (pos == 1 && !strcasecmp(p1, "conn")) return "perip churn authfail startups";
  static const char *const own[] = {"name", "bindip", "bindip6", "port", "pubkey", "autopurge"};
  bool is_own = false;
  for (size_t i = 0; i < sizeof(own) / sizeof(own[0]); i++) is_own |= !strcasecmp(p1, own[i]);
  if (pos == 1 && !is_own) return "key address";
  if (pos == 2 && (!strcasecmp(p2, "ssh") || !strcasecmp(p2, "conn"))) return "default";
  return "";
}

static bool cmd_has_subs(const char *cmd) {
  for (int i = 0; i < NCMDS; i++)
    if (CMDS[i].sub && !strcasecmp(CMDS[i].cmd, cmd)) return true;
  return false;
}

/* Tab candidates for the word at word_idx; w[0..word_idx-1] are the words
 * before it (w[0] without its '/').  Arguments only complete where a command
 * takes a known kind of value: never a bot or hub name in place of an ip, a
 * pubkey or an admin name. */
static int completions(console_ui_t *ui, int word_idx, char w[][64],
                       const char *prefix, const char **out, int max,
                       char pool[][72], int *pooln, const char *p1, const char *p2) {
  int n = 0;
  size_t pl = strlen(prefix);
#define ADD_CAND(s)                                                         \
  do {                                                                      \
    bool dup_ = false;                                                      \
    for (int k_ = 0; k_ < n; k_++) dup_ |= !strcmp(out[k_], (s));           \
    if (!dup_ && n < max && !strncasecmp((s), prefix, pl)) out[n++] = (s);  \
  } while (0)
  if (word_idx == 0) {
    for (int i = 0; i < NCMDS; i++) ADD_CAND(CMDS[i].cmd);
    return n;
  }
  if (!strcmp(w[0], "?")) usnprintf(w[0], 64, "help");
  /* help <group> <command> */
  if (!strcasecmp(w[0], "help") && word_idx == 2) {
    for (int i = 0; i < NCMDS; i++)
      if (CMDS[i].sub && !strcasecmp(CMDS[i].cmd, w[1])) ADD_CAND(CMDS[i].sub);
    return n;
  }
  /* help <group> <command> <topic> [<topic>] */
  if (!strcasecmp(w[0], "help") && (word_idx == 3 || word_idx == 4)) {
    char parent[200];
    const char *up = p1[0] == '+' || p1[0] == '-' ? p1 + 1 : p1;
    if (word_idx == 3) usnprintf(parent, sizeof(parent), "%s %s", w[1], w[2]);
    else usnprintf(parent, sizeof(parent), "%s %s %s", w[1], w[2], up);
    topic_set_t *s = malloc(sizeof(*s));
    if (!s) return n;
    topic_children(parent, s);
    /* +bit / -bit: a channel option keeps the sign it was typed with */
    bool sign = (prefix[0] == '+' || prefix[0] == '-') && !strcasecmp(parent, "channel set");
    for (int i = 0; i < s->n && *pooln < 128; i++) {
      const char *nm = topic_name(s->t[i].path);
      if (sign && !fmt_setting_is_flag(nm)) continue;
      if (sign) usnprintf(pool[*pooln], 72, "%c%s", prefix[0], nm);
      else usnprintf(pool[*pooln], 72, "%s", nm);
      size_t before = (size_t)n;
      ADD_CAND(pool[*pooln]);
      if ((size_t)n > before) (*pooln)++;
    }
    free(s);
    return n;
  }
  if (!strcasecmp(w[0], "help") && word_idx > 4) return 0;
  bool subs = cmd_has_subs(w[0]);
  if (word_idx == 1 && subs) {
    for (int i = 0; i < NCMDS; i++)
      if (CMDS[i].sub && !strcasecmp(CMDS[i].cmd, w[0])) ADD_CAND(CMDS[i].sub);
    return n;
  }
  /* which command, and which of its arguments */
  const char *sub = NULL;
  int pos = word_idx - 1;
  if (subs) {
    for (int i = 0; i < NCMDS; i++)
      if (CMDS[i].sub && !strcasecmp(CMDS[i].cmd, w[0]) && !strcasecmp(CMDS[i].sub, w[1]))
        sub = CMDS[i].sub;
    if (!sub) return 0;
    pos--;
  }
  if (!strcasecmp(w[0], "log") && sub && !strcmp(sub, "set") && pos == 1 &&
      strcasecmp(w[2], "file") && strcasecmp(w[2], "console"))
    return 0;
  const arg_comp_t *ac = NULL;
  for (int i = 0; i < NARGCOMP && !ac; i++)
    if (!strcasecmp(ARG_COMP[i].cmd, w[0]) &&
        (ARG_COMP[i].sub ? sub && !strcmp(ARG_COMP[i].sub, sub) : !sub) &&
        (ARG_COMP[i].pos < 0 || ARG_COMP[i].pos == pos))
      ac = &ARG_COMP[i];
  if (!ac) return 0;
  if (ac->kind == CK_GROUP) {
    for (int i = 0; i < NGROUPS; i++) ADD_CAND(GROUPS[i].name);
    return n;
  }
  enum ck kind = ac->kind;
  if (ac->kind == CK_WORDS || ac->kind == CK_CHSET || ac->kind == CK_NETSET ||
      ac->kind == CK_HUBSET) {
    const char *words = ac->kind == CK_WORDS ? ac->words
                        : ac->kind == CK_CHSET ? chset_words(prefix, p1, p2)
                        : ac->kind == CK_HUBSET ? hubset_words(pos, p1, p2)
                                                : netset_words(p1, p2);
    for (const char *p = words; *p && *pooln < 128;) {
      size_t l = strcspn(p, " ");
      usnprintf(pool[*pooln], 72, "%.*s", (int)l, p);
      size_t before = (size_t)n;
      ADD_CAND(pool[*pooln]);
      if ((size_t)n > before) (*pooln)++;
      p += l;
      while (*p == ' ') p++;
    }
    /* bot set cron <nick|uuid>, hub set cron <name|uuid>, hub set <hub> key:
     * the nodes too */
    if (ac->kind == CK_NETSET && pos == 1 && !strcasecmp(p1, "cron")) kind = CK_BOT_NICK;
    else if (ac->kind == CK_HUBSET && pos == 1 && !strcasecmp(p1, "cron")) kind = CK_HUB_SELF;
    else if (ac->kind == CK_HUBSET && pos == 0) kind = CK_HUB_NAME;
    else return n;
  } else if (ac->words) {
    /* a node, or one of these words (bot resync all) */
    for (const char *p = ac->words; *p && *pooln < 128;) {
      size_t l = strcspn(p, " ");
      usnprintf(pool[*pooln], 72, "%.*s", (int)l, p);
      size_t before = (size_t)n;
      ADD_CAND(pool[*pooln]);
      if ((size_t)n > before) (*pooln)++;
      p += l;
      while (*p == ' ') p++;
    }
  }
  /* uuids (and for show / kick / del / hub show, names) from the tree rows:
   * H|depth|name|uuid|..., B|depth|nick|uuid|..., D|nick|uuid|... (offline) */
  for (const char *p = ui->tree; p && *p && n < max && *pooln < 128;) {
    const char *nl = strchr(p, '\n');
    size_t ll = nl ? (size_t)(nl - p) : strlen(p);
    char row[TREE_ROW_MAX + 1];
    if (ll < sizeof(row)) {
      memcpy(row, p, ll);
      row[ll] = '\0';
      trow_t t;
      const char *cand[2] = {NULL, NULL};
      if (parse_tree_row(row, &t)) {
        if ((kind == CK_HUB_NAME || kind == CK_HUB_SELF) && t.type == 'H' &&
            (kind == CK_HUB_SELF || t.depth != 0)) {
          cand[0] = t.name;
          cand[1] = t.uuid;
        } else if ((kind == CK_BOT || kind == CK_BOT_ON || kind == CK_BOT_NICK) && t.type == 'B') {
          cand[0] = t.uuid;
          if (kind != CK_BOT) cand[1] = t.name;
        } else if ((kind == CK_BOT || kind == CK_BOT_NICK) && t.type == 'D') {
          cand[0] = t.uuid;
          if (kind == CK_BOT_NICK) cand[1] = t.name;
        }
      }
      for (int k = 0; k < 2 && *pooln < 128; k++) {
        if (!cand[k] || !cand[k][0] || !strcmp(cand[k], "-")) continue;
        usnprintf(pool[*pooln], 72, "%s", cand[k]);
        size_t before = (size_t)n;
        ADD_CAND(pool[*pooln]);
        if ((size_t)n > before) (*pooln)++;
      }
    }
    p = nl ? nl + 1 : NULL;
  }
  return n;
#undef ADD_CAND
}

static void complete(console_ui_t *ui) {
  int ws = ui->in_cur;
  while (ws > 0 && ui->in[ws - 1] != ' ') ws--;
  char prefix[CONSOLE_INPUT_MAX];
  usnprintf(prefix, sizeof(prefix), "%.*s", ui->in_cur - ws, ui->in + ws);
  /* the words before this one (the first without its '/') */
  char w[3][64] = {"", "", ""};
  char prev1[64] = "", prev2[64] = "";   /* the two words just before this one */
  int idx = 0;
  for (int i = 0; i < ws;) {
    while (i < ws && ui->in[i] == ' ') i++;
    if (i >= ws) break;
    int s = i;
    while (i < ws && ui->in[i] != ' ') i++;
    if (idx < 3) {
      int skip = (idx == 0 && ui->in[s] == '/') ? 1 : 0;
      usnprintf(w[idx], sizeof(w[0]), "%.*s", i - s - skip, ui->in + s + skip);
    }
    memcpy(prev2, prev1, sizeof(prev2));
    usnprintf(prev1, sizeof(prev1), "%.*s", i - s, ui->in + s);
    idx++;
  }
  const char *pfx = (idx == 0 && prefix[0] == '/') ? prefix + 1 : prefix;
  const char *out[64];
  char pool[128][72];
  int pooln = 0;
  int n = completions(ui, idx, w, pfx, out, 64, pool, &pooln, prev1, prev2);
  if (n == 0) return;
  size_t common = strlen(out[0]);
  for (int i = 1; i < n; i++) {
    size_t k = 0;
    while (k < common && out[i][k] && tolower((unsigned char)out[i][k]) ==
                                        tolower((unsigned char)out[0][k]))
      k++;
    common = k;
  }
  size_t have = strlen(pfx);
  if (common > have || n == 1) {
    /* a key= option takes its value right after the '=' */
    bool space = n == 1 && out[0][strlen(out[0]) - 1] != '=';
    char add[128];
    usnprintf(add, sizeof(add), "%.*s%s", (int)(common - have), out[0] + have,
             space ? " " : "");
    in_insert(ui, add, (int)strlen(add));
  } else if (!ui->line_mode) {
    char line[512] = "";
    size_t o = 0;
    for (int i = 0; i < n && o + 2 < sizeof(line); i++)
      o += (size_t)usnprintf(line + o, sizeof(line) - o, "%s%s", i ? "  " : "", out[i]);
    note(ui, line, RL_RULE);
  }
  ui->dirty = true;
}

static void on_enter(console_ui_t *ui) {
  char line[CONSOLE_INPUT_MAX];
  usnprintf(line, sizeof(line), "%s", ui->in);
  ui->in_len = ui->in_cur = ui->in_scroll = 0;
  ui->in[0] = '\0';
  ui->hist_pos = ui->hist_n;
  if (ui->line_mode) cbuf_add(&ui->term, "\r\n", 2);

  if (ui->searching) {
    ui->searching = false;
    usnprintf(ui->search, sizeof(ui->search), "%.*s", uprec(line, 127), line);
    ui->dirty = true;
    return;
  }
  if (ui->confirming) {
    confirm_answer(ui, line, false);
  } else {
    const char *l = line;
    while (*l == ' ') l++;
    if (!*l) {
      if (ui->line_mode) lm_prompt(ui);
      return;
    }
    hist_add(ui, line);
    ui->hist_pos = ui->hist_n; /* after the add: Up must land on this line */
    run_line(ui, line);
  }
  secure_wipe(line, sizeof(line));
  if (ui->line_mode && !ui->closing && !ui->user_busy && ui->queued_n == 0) {
    if (!ui->confirming) flush_held(ui);
    lm_prompt(ui);
  }
  ui->dirty = true;
}

static void cancel_input(console_ui_t *ui) {
  if (ui->line_mode) cbuf_adds(&ui->term, "^C\r\n");
  ui->in_len = ui->in_cur = ui->in_scroll = 0;
  ui->in[0] = '\0';
  if (ui->searching) {
    ui->searching = false;
  } else if (ui->confirming) {
    confirm_answer(ui, "", true);
  }
  if (ui->line_mode && !line_pending(ui)) {
    flush_held(ui);
    lm_prompt(ui);
  }
  ui->dirty = true;
}

/* Log view search: move the anchor to the next/previous line containing the
 * search text. */
static bool log_line_visible(const console_ui_t *ui, const sline_t *l);

static long long sb_bottom(const console_ui_t *ui, int view);

static void search_step(console_ui_t *ui, int dir) {
  if (!ui->search[0]) return;
  sback_t *sb = &ui->sb[V_LOG];
  /* live: from the bottom shown, that row included going back; an anchor
   * outside the retained rows starts at the nearest end */
  long long at = ui->anchor[V_LOG], first;
  if (at < 0) first = dir < 0 ? sb_bottom(ui, V_LOG) : sb_bottom(ui, V_LOG) + 1;
  else if (at < sb->first) first = dir < 0 ? sb->first - 1 : sb->first;
  else if (at >= sb->next) first = dir < 0 ? sb->next - 1 : sb->next;
  else first = at + dir;
  for (long long s = first; s >= sb->first && s < sb->next; s += dir) {
    const sline_t *l = sb_get(sb, s);
    if (l && l->text && log_line_visible(ui, l) && ci_contains(l->text, ui->search)) {
      ui->anchor[V_LOG] = s;
      ui->dirty = true;
      return;
    }
  }
}

static void scroll_view(console_ui_t *ui, int dir);
static long long sb_floor(const console_ui_t *ui, int view, int W, int H);

static void set_view(console_ui_t *ui, int v, long long now_ms) {
  ui->view = (v + V_COUNT) % V_COUNT;
  ui->act[ui->view] = false;
  if (ui->view == V_UPG) request_view(ui, RQ_VIEW_UPG, now_ms);
  if (ui->view == V_STATS) request_view(ui, RQ_VIEW_STATS, now_ms);
  ui->dirty = true;
}

static void net_rows_count(const console_ui_t *ui, int *n);
static int net_list_rows(int H, int n, int *detail);

static void handle_key(console_ui_t *ui, ckey_t k, long long now_ms) {
  if (ui->line_mode) {
    switch (k.type) {
    case K_CHAR: {
      unsigned char b[4];
      int n = 0;
      unsigned cp = k.cp;
      if (cp < 0x80) b[n++] = (unsigned char)cp;
      else if (cp < 0x800) { b[n++] = (unsigned char)(0xC0 | (cp >> 6)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
      else if (cp < 0x10000) { b[n++] = (unsigned char)(0xE0 | (cp >> 12)); b[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
      else { b[n++] = (unsigned char)(0xF0 | (cp >> 18)); b[n++] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F)); b[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
      in_insert(ui, (const char *)b, n);
      break;
    }
    case K_ENTER: on_enter(ui); break;
    case K_BS: in_backspace(ui); break;
    case K_TAB: in_insert(ui, " ", 1); break;
    case K_CTRL:
      if (k.cp == 'c') cancel_input(ui);
      else if (k.cp == 'd' && ui->in_len == 0) {
        in_set(ui, "quit");
        cbuf_adds(&ui->term, "quit");
        on_enter(ui);
      }
      break;
    default: break;
    }
    return;
  }

  bool empty = ui->in_len == 0;
  ui->dirty = true;
  switch (k.type) {
  case K_CHAR: {
    if (empty && !ui->searching && !ui->confirming && ui->view == V_LOG) {
      if (k.cp == ' ') {
        ui->paused = !ui->paused;
        ui->paused_next = ui->sb[V_LOG].next;
        return;
      }
      if (k.cp == '/') {
        ui->searching = true;
        return;
      }
      if (k.cp == 'n' || k.cp == 'N') {
        search_step(ui, k.cp == 'n' ? -1 : 1);
        return;
      }
    }
    unsigned char b[4];
    int n = 0;
    unsigned cp = k.cp;
    if (cp < 0x80) b[n++] = (unsigned char)cp;
    else if (cp < 0x800) { b[n++] = (unsigned char)(0xC0 | (cp >> 6)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) { b[n++] = (unsigned char)(0xE0 | (cp >> 12)); b[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
    else { b[n++] = (unsigned char)(0xF0 | (cp >> 18)); b[n++] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F)); b[n++] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[n++] = (unsigned char)(0x80 | (cp & 0x3F)); }
    in_insert(ui, (const char *)b, n);
    break;
  }
  case K_ENTER: on_enter(ui); break;
  case K_BS: in_backspace(ui); break;
  case K_DEL:
    if (ui->in_cur < ui->in_len)
      in_delete(ui, ui->in_cur, next_char_off(ui->in, ui->in_len, ui->in_cur));
    break;
  case K_LEFT: if (ui->in_cur > 0) ui->in_cur = prev_char(ui->in, ui->in_cur); break;
  case K_RIGHT: if (ui->in_cur < ui->in_len) ui->in_cur = next_char_off(ui->in, ui->in_len, ui->in_cur); break;
  case K_HOME:
    /* With nothing typed, Home is End's opposite: the top of the view. */
    if (empty && ui->in_cur == 0) {
      if (ui->view == V_CONSOLE || ui->view == V_LOG)
        ui->anchor[ui->view] = sb_floor(ui, ui->view, main_width(ui), ui->rows - 3);
      else if (ui->view == V_UPG || ui->view == V_STATS)
        ui->anchor[ui->view] = -1;
      else if (ui->view == V_NET)
        ui->net_sel = 0;
      ui->dirty = true;
    }
    ui->in_cur = 0;
    break;
  case K_END:
    if (empty || ui->in_cur == ui->in_len) {
      ui->anchor[ui->view] = -1;
      if (ui->view == V_LOG) ui->paused = false;
      if (ui->view == V_NET && empty) {
        int n = 0;
        net_rows_count(ui, &n);
        ui->net_sel = n ? n - 1 : 0;
      }
    }
    ui->in_cur = ui->in_len;
    break;
  case K_UP:
  case K_DOWN:
    if (ui->view == V_NET && empty) {
      int n = 0;
      net_rows_count(ui, &n);
      ui->net_sel += k.type == K_UP ? -1 : 1;
      if (ui->net_sel >= n) ui->net_sel = n - 1;
      if (ui->net_sel < 0) ui->net_sel = 0;
      break;
    }
    if (ui->view == V_UPG && empty && ui->upg_runs > 0) {
      int sel = ui->upg_sel + (k.type == K_UP ? -1 : 1);
      if (sel >= ui->upg_runs) sel = ui->upg_runs - 1;
      if (sel < 0) sel = 0;
      if (sel != ui->upg_sel) {
        /* The pick goes by index here: upg_sync_sel looks an id up, so name
         * the row first. */
        ui->upg_sel = sel;
        ui->upg_sel_id[0] = '\0';
        ui->anchor[V_UPG] = -1;
        upg_sync_sel(ui);
      }
      break;
    }
    if (k.type == K_UP && ui->hist_pos > 0) {
      if (ui->hist_pos == ui->hist_n) usnprintf(ui->hist_stash, sizeof(ui->hist_stash), "%s", ui->in);
      in_set(ui, ui->hist[--ui->hist_pos]);
    } else if (k.type == K_DOWN && ui->hist_pos < ui->hist_n) {
      ui->hist_pos++;
      in_set(ui, ui->hist_pos == ui->hist_n ? ui->hist_stash : ui->hist[ui->hist_pos]);
    }
    break;
  case K_PGUP:
  case K_PGDN:
    if (ui->view == V_NET) {
      /* View 3 pages its pick: the list follows it, as with Up/Down. */
      int n = 0;
      net_rows_count(ui, &n);
      int shown = net_list_rows(ui->rows - 3, n, NULL) - 1;
      int page = shown > 2 ? shown - 1 : 1;
      ui->net_sel += k.type == K_PGUP ? -page : page;
      if (ui->net_sel >= n) ui->net_sel = n - 1;
      if (ui->net_sel < 0) ui->net_sel = 0;
      break;
    }
    scroll_view(ui, k.type == K_PGUP ? -1 : 1);
    break;
  case K_TAB: complete(ui); break;
  case K_F:
    if (k.cp == 2) {
      ui->log_show = ui->log_show <= LOG_ERROR ? LOG_DEBUG : ui->log_show - 1;
    } else if (k.cp == 3) {
      if (ui->cols >= CONSOLE_PANE_MIN_COLS) ui->pane_user_off = !ui->pane_user_off;
      else ui->overlay = !ui->overlay;
    }
    break;
  case K_ALT:
    if (k.cp >= '1' && k.cp <= '5') set_view(ui, (int)(k.cp - '1'), now_ms);
    break;
  case K_ALT_LEFT: set_view(ui, ui->view - 1, now_ms); break;
  case K_ALT_RIGHT: set_view(ui, ui->view + 1, now_ms); break;
  case K_ESC:
    if (ui->searching) ui->searching = false;
    ui->overlay = false;
    break;
  case K_CTRL:
    switch (k.cp) {
    case 'c': cancel_input(ui); break;
    case 'l': ui->full_redraw = true; break;
    case 'u': in_delete(ui, 0, ui->in_cur); break;
    case 'a': ui->in_cur = 0; break;
    case 'e': ui->in_cur = ui->in_len; break;
    case 'w': {
      int p = ui->in_cur;
      while (p > 0 && ui->in[p - 1] == ' ') p--;
      while (p > 0 && ui->in[p - 1] != ' ') p--;
      in_delete(ui, p, ui->in_cur);
      break;
    }
    }
    break;
  default: break;
  }
}

static void feed_char(console_ui_t *ui, unsigned cp, long long now_ms) {
  ckey_t k = {K_CHAR, cp};
  if (ui->pasting && (cp == '\r' || cp == '\n' || cp == '\t')) k.cp = ' ';
  handle_key(ui, k, now_ms);
}

static void feed_seq(console_ui_t *ui, const unsigned char *s, size_t n, long long now_ms) {
  /* s[0] == ESC */
  ckey_t k = {K_NONE, 0};
  if (n == 2) {
    unsigned char c = s[1];
    k.type = K_ALT;
    k.cp = c;
  } else if (n >= 3 && s[1] == 0x1b) {        /* ESC ESC [ D: Alt+arrow */
    ckey_t in = decode_seq(s + 2, n - 2);
    if (in.type == K_LEFT) k.type = K_ALT_LEFT;
    else if (in.type == K_RIGHT) k.type = K_ALT_RIGHT;
    else k = in;
  } else {
    k = decode_seq(s + 1, n - 1);
  }
  if (k.type == K_PASTE_BEGIN) { ui->pasting = true; return; }
  if (k.type == K_PASTE_END) { ui->pasting = false; return; }
  if (k.type != K_NONE) handle_key(ui, k, now_ms);
}

void ui_input(console_ui_t *ui, const unsigned char *data, size_t n, long long now_ms) {
  /* M-20: line mode answers every input line into the output queue; a client
   * that reads nothing must not grow it without bound: past the budget the
   * session closes and further input is dropped. */
  if (ui->closing) return;
  if (ui->line_mode && ui->term.len + ui->held.len > CONSOLE_TERM_OUTQ_MAX) {
    ui->closing = true;
    usnprintf(ui->close_why, sizeof(ui->close_why), "output not read");
    return;
  }
  ui->last_input_ms = now_ms;
  ui->now_ms = now_ms;
  for (size_t i = 0; i < n; i++) {
    unsigned char b = data[i];
    /* only a CR right before this byte makes an LF part of CRLF */
    bool was_cr = ui->last_cr;
    ui->last_cr = false;
    if (ui->esc_len > 0) {
      if (ui->esc_len < (int)sizeof(ui->esc)) ui->esc[ui->esc_len++] = b;
      int done;
      if (ui->esc_len >= 2 && ui->esc[1] == 0x1b) {
        /* ESC ESC ...: the inner sequence decides */
        int inner = ui->esc_len >= 3 ? seq_complete(ui->esc + 1, (size_t)ui->esc_len - 1) : 0;
        done = inner > 0 ? inner + 1 : inner;
        if (ui->esc_len == 2) done = 0;
      } else {
        done = seq_complete(ui->esc, (size_t)ui->esc_len);
      }
      if (done > 0) {
        feed_seq(ui, ui->esc, (size_t)done, now_ms);
        ui->esc_len = 0;
      } else if (done < 0 || ui->esc_len >= (int)sizeof(ui->esc)) {
        ui->esc_len = 0;               /* garbage: dropped */
      }
      continue;
    }
    /* UI2-5: a byte that is not a continuation (10xxxxxx) ends the pending
     * sequence unfinished; it is handled below as a fresh byte, so an Enter
     * or ESC after a stray lead byte is not lost. */
    if (ui->utf8_len > 0 && (b & 0xC0) != 0x80) ui->utf8_len = 0;
    if (ui->utf8_len > 0) {
      ui->utf8[ui->utf8_len++] = b;
      size_t need = (ui->utf8[0] >= 0xF0) ? 4 : (ui->utf8[0] >= 0xE0) ? 3 : 2;
      if ((size_t)ui->utf8_len == need) {
        size_t ul = console_utf8_len(ui->utf8, need);
        if (ul == need) {
          unsigned cp = utf8_cp(ui->utf8, need);
          if (!(cp >= 0x80 && cp <= 0x9F)) feed_char(ui, cp, now_ms);
        }
        ui->utf8_len = 0;
      }
      continue;
    }
    if (b == 0x1b) {
      ui->esc[0] = b;
      ui->esc_len = 1;
      ui->esc_ms = now_ms;
      continue;
    }
    ui->last_cr = (b == '\r');
    if (b == '\r' || b == '\n') {
      if (b == '\n' && was_cr) continue;          /* CRLF = one Enter */
      if (ui->pasting) feed_char(ui, ' ', now_ms);
      else handle_key(ui, (ckey_t){K_ENTER, 0}, now_ms);
    } else if (b == 0x7f || b == 0x08) {
      handle_key(ui, (ckey_t){K_BS, 0}, now_ms);
    } else if (b == '\t') {
      if (ui->pasting) feed_char(ui, ' ', now_ms);
      else handle_key(ui, (ckey_t){K_TAB, 0}, now_ms);
    } else if (b < 0x20) {
      if (!ui->pasting) handle_key(ui, (ckey_t){K_CTRL, (unsigned)('a' + b - 1)}, now_ms);
    } else if (b < 0x80) {
      feed_char(ui, b, now_ms);
    } else if (b >= 0xC2 && b <= 0xF4) {
      ui->utf8[0] = b;
      ui->utf8_len = 1;
    }
    if (ui->closing) return;
  }
}

/* ==========================================================================
 * Full-screen renderer
 * ========================================================================== */
#define SGR_RESET  "0"
#define SGR_TITLE  "0;1;36"
#define SGR_LINE   "0;36"
#define SGR_STATUS "0;37;44"
#define SGR_ALERT  "0;1;37;41"
#define SGR_WARNBG "0;1;33;44"
#define SGR_SEL    "0;7"

static const char *kind_sgr(int kind) {
  switch (kind) {
  case RL_CMD:   return "0;1";
  case RL_ERR:   return "0;31";
  case RL_OK:    return "0;32";
  case RL_TITLE: return "0;1;36";
  case RL_RULE:  return "0;36";
  case RL_HEAD:  return "0;1";
  case RL_WARN:  return "0;33";
  case RL_DIM:   return "0;90";
  case RL_SEL:   return SGR_SEL;
  default:       return SGR_RESET;
  }
}

/* Box drawing, or its ASCII stand-in (/ascii). */
static const char *G(const console_ui_t *ui, const char *utf8) {
  if (!ui->ascii) return utf8;
  if (!strcmp(utf8, "│")) return "|";
  if (!strcmp(utf8, "─")) return "-";
  if (!strcmp(utf8, "┬")) return "+";
  if (!strcmp(utf8, "▾")) return "v";
  if (!strcmp(utf8, "▸")) return ">";
  if (!strcmp(utf8, "…")) return "...";
  if (!strcmp(utf8, "├")) return "|";
  if (!strcmp(utf8, "└")) return "`";
  if (!strcmp(utf8, "●")) return "*";
  if (!strcmp(utf8, "○")) return "o";
  return "?";
}

typedef struct {
  cbuf_t b;
  int    w;        /* cells used */
  int    max;      /* cells allowed */
  bool   ascii;    /* display ascii: non-ASCII through fmt_ascii_char */
} rowb_t;

static void rb_start(rowb_t *r, int max) {
  r->b.len = 0;
  r->w = 0;
  r->max = max;
}

static void rb_sgr(rowb_t *r, const char *sgr) {
  cbuf_adds(&r->b, "\x1b[");
  cbuf_adds(&r->b, sgr);
  cbuf_add(&r->b, "m", 1);
}

/* The character at s: its byte length, and the cells it takes in this row
 * (and the ASCII text it is drawn as, if any).  Drawing and the input
 * viewport both measure with this. */
static size_t rb_cell(const rowb_t *r, const char *s, size_t n, int *cw, const char **a) {
  unsigned cp;
  size_t ul = next_char(s, n, &cp, cw);
  *a = NULL;
  if (r->ascii && (unsigned char)s[0] >= 0x80) {
    size_t al;
    *a = fmt_ascii_char(s, n, &al);
    if (*a) *cw = (int)strlen(*a);
  }
  return ul;
}

/* Append sanitized text, at most `cells` cells (and never past the row). */
static void rb_text(rowb_t *r, const char *s, int cells) {
  size_t n = strlen(s);
  int lim = r->max - r->w;
  if (cells >= 0 && cells < lim) lim = cells;
  int used = 0;
  for (size_t i = 0; i < n;) {
    int cw;
    const char *a;
    size_t ul = rb_cell(r, s + i, n - i, &cw, &a);
    if (used + cw > lim) break;
    if (a) cbuf_adds(&r->b, a);
    else cbuf_add(&r->b, s + i, ul);
    used += cw;
    i += ul;
  }
  r->w += used;
}

static void rb_fill(rowb_t *r, const char *glyph, int n) {
  for (int i = 0; i < n && r->w < r->max; i++) {
    cbuf_adds(&r->b, glyph);
    r->w++;
  }
}

static void rb_pad(rowb_t *r, int upto) {
  if (upto > r->max) upto = r->max;
  while (r->w < upto) {
    cbuf_add(&r->b, " ", 1);
    r->w++;
  }
}

/* Text right-aligned in a field of `width` cells. */
static void rb_right(rowb_t *r, const char *s, int width) {
  int sw = str_width(s);
  if (sw > width) sw = width;
  rb_pad(r, r->w + (width - sw));
  rb_text(r, s, width);
}

/* Copy a (sanitized) field into dst[cap]: at most cap-1 bytes, never
 * splitting a UTF-8 character, so a cut field still renders cleanly. */
static void copy_field(char *dst, size_t cap, const char *src) {
  size_t n = strlen(src), o = 0;
  if (cap == 0) return;
  while (o < n) {
    size_t ul = console_utf8_len((const unsigned char *)src + o, n - o);
    if (!ul) ul = 1;
    if (o + ul > cap - 1) break;
    o += ul;
  }
  memcpy(dst, src, o);
  dst[o] = '\0';
}

/* A row's depth comes off the wire: keep it in 0..TREE_DEPTH_MAX so the
 * indent sums (depth * 2) cannot overflow. */
#define TREE_DEPTH_MAX 99
static int tree_depth(const char *s) {
  int d = atoi(s);
  return d < 0 ? 0 : d > TREE_DEPTH_MAX ? TREE_DEPTH_MAX : d;
}

/* One tree row to a trow_t, empty fields kept; false when it is not a row. */
static bool parse_tree_row(char *row, trow_t *t) {
  char *f[10] = {0};
  int nf = 0;
  /* keep empty fields: split by hand */
  char *q = row;
  while (nf < 10) {
    f[nf++] = q;
    char *bar = strchr(q, '|');
    if (!bar) break;
    *bar = '\0';
    q = bar + 1;
  }
  memset(t, 0, sizeof(*t));
  t->type = f[0][0];
  if (t->type == 'H' && nf >= 9) {
    t->depth = tree_depth(f[1]);
    copy_field(t->name, sizeof(t->name), f[2]);
    copy_field(t->uuid, sizeof(t->uuid), f[3]);
    t->online = atoi(f[4]) != 0;
    copy_field(t->ver, sizeof(t->ver), f[6]);
    copy_field(t->var, sizeof(t->var), f[7]);
    t->started = atoll(f[8]);
    if (nf >= 10) copy_field(t->cron, sizeof(t->cron), f[9]);
    return true;
  }
  if (t->type == 'B' && nf >= 9) {
    t->depth = tree_depth(f[1]);
    copy_field(t->name, sizeof(t->name), f[2]);
    copy_field(t->uuid, sizeof(t->uuid), f[3]);
    copy_field(t->ver, sizeof(t->ver), f[4]);
    copy_field(t->server, sizeof(t->server), f[5]);
    copy_field(t->var, sizeof(t->var), f[7]);
    t->started = atoll(f[8]);
    if (nf >= 10) copy_field(t->cron, sizeof(t->cron), f[9]);
    t->online = true;
    return true;
  }
  if (t->type == 'D' && nf >= 4) {
    t->depth = 1;
    copy_field(t->name, sizeof(t->name), f[1]);
    copy_field(t->uuid, sizeof(t->uuid), f[2]);
    t->started = atoll(f[3]);
    return true;
  }
  return false;
}

static int parse_tree(const char *tree, trow_t *out, int max) {
  int n = 0;
  for (const char *p = tree; p && *p && n < max;) {
    const char *nl = strchr(p, '\n');
    size_t ll = nl ? (size_t)(nl - p) : strlen(p);
    char row[TREE_ROW_MAX + 1];
    if (ll < sizeof(row)) {
      memcpy(row, p, ll);
      row[ll] = '\0';
      trow_t t;
      if (parse_tree_row(row, &t)) out[n++] = t;
    }
    p = nl ? nl + 1 : NULL;
  }
  return n;
}

static void fmt_age(long long since, char *out, size_t cap) {
  if (cap > 0) out[0] = '\0';
  if (cap < 24) return;
  if (since <= 0) {
    usnprintf(out, cap, "--");
    return;
  }
  long long d = (long long)time(NULL) - since;
  if (d < 0) d = 0;
  if (d < 60) usnprintf(out, cap, "%llds", d);
  else if (d < 3600) usnprintf(out, cap, "%lldm", d / 60);
  else if (d < 86400) usnprintf(out, cap, "%lldh", d / 3600);
  else usnprintf(out, cap, "%lldd", d / 86400);
}

/* One pane line for tree row i. */
static void tree_line(const console_ui_t *ui, rowb_t *r, const trow_t *t, int i,
                      const trow_t *all, int n, int width, int folded) {
  /* folded >= 0: a hub row standing for its bots (the pane folded to fit):
   * ▸, and the bot count where the version goes */
  int start = r->w;
  bool wide_ver = width >= 30, wide_var = width >= 26, wide_up = width >= 34;
  int right = (wide_ver ? 9 : 0) + 2 + (wide_var ? 3 : 0) + (wide_up ? 5 : 0);
  /* no version column to hold a folded hub's count: it follows the name */
  char nm[96];
  if (folded >= 0 && !wide_ver) usnprintf(nm, sizeof(nm), "%s (%d)", t->name, folded);
  else usnprintf(nm, sizeof(nm), "%s", t->name);
  int indent = t->type == 'D' ? 0 : t->depth * 2;
  if (indent > width / 3) indent = width / 3;
  /* A deep row gives up indent before its name is cut: tnhub10 at depth 9 of
   * a chain read "tnhub1" in a 38-column pane. */
  int room = width - right - 2 - str_width(nm);
  if (indent > room) indent = room > 0 ? room : 0;
  rb_pad(r, start + indent);
  if (t->type == 'H') {
    rb_sgr(r, "0;1");
    rb_text(r, G(ui, folded >= 0 ? "▸" : "▾"), 1);
    rb_text(r, " ", 1);
  } else if (t->type == 'B') {
    bool last = true;
    for (int k = i + 1; k < n; k++) {
      if (all[k].type == 'B' && all[k].depth == t->depth) { last = false; break; }
      if (all[k].type != 'B' || all[k].depth < t->depth) break;
    }
    rb_sgr(r, SGR_RESET);
    rb_text(r, G(ui, last ? "└" : "├"), 1);
    rb_text(r, " ", 1);
  } else {
    rb_sgr(r, "0;90");
    rb_text(r, "  ", 2);
  }
  int name_w = width - (r->w - start) - right;
  if (name_w < 1) name_w = 1;
  char bots[24] = "";
  if (folded >= 0) usnprintf(bots, sizeof(bots), "%d %s", folded, folded == 1 ? "bot" : "bots");
  rb_text(r, nm, name_w);
  rb_pad(r, start + width - right);
  if (wide_ver) {
    rb_sgr(r, "0;90");
    rb_right(r, folded >= 0 ? bots : t->type == 'D' ? "" : (strcmp(t->ver, "-") ? t->ver : ""), 8);
    rb_text(r, " ", 1);
  }
  rb_sgr(r, t->online ? "0;32" : "0;31");
  rb_text(r, G(ui, t->online ? "●" : "○"), 1);
  rb_text(r, " ", 1);
  if (wide_var) {
    /* padded to the column's end in drawn cells (rb_text counts display
     * width), not by strlen: a non-ASCII variant kept the columns after it */
    int var0 = r->w;
    rb_sgr(r, SGR_RESET);
    rb_text(r, strcmp(t->var, "-") ? t->var : "", 2);
    rb_pad(r, var0 + 2);
    rb_text(r, " ", 1);
  }
  if (wide_up) {
    char age[24];
    fmt_age(t->type == 'D' ? 0 : t->started, age, sizeof(age));
    rb_sgr(r, "0;90");
    rb_right(r, age, 4);
    rb_text(r, " ", 1);
  }
  rb_sgr(r, SGR_RESET);
  rb_pad(r, start + width);
}

/* A pane line that is no tree row: "… N more", "N not connected", the
 * truncation note. */
static void tree_note_line(const console_ui_t *ui, rowb_t *r, int indent, const char *glyph,
                           const char *glyph_sgr, const char *text, int width) {
  int start = r->w;
  if (indent > width / 3) indent = width / 3;
  rb_pad(r, start + indent);
  if (glyph) {
    rb_sgr(r, glyph_sgr);
    rb_text(r, G(ui, glyph), 1);
    rb_text(r, " ", 1);
  }
  rb_sgr(r, "0;90");
  int w = width - (r->w - start);
  rb_text(r, text, w < 1 ? 1 : w);
  rb_sgr(r, SGR_RESET);
  rb_pad(r, start + width);
}

/* Tree pane, folded to fit (no keys: view 3 lists everything).  A tree that
 * fits is drawn whole.  Otherwise every other hub folds to one line with its
 * bot count; our own hub (row 0) keeps as many of its bots as the rows left
 * allow, then "… N more"; the not-connected rows fold to one line when they
 * do not fit beside the hubs; our hub folds too when not even two rows are
 * left for its bots; past that the last row says how much is cut. */
enum { PL_ROW, PL_FOLD, PL_MORE, PL_DSUM, PL_TRUNC };
typedef struct {
  int kind, idx, count;
} pline_t;

/* The bots listed under hub row i: they follow it (pre-order). */
static int tree_hub_bots(const trow_t *tr, int n, int i) {
  int c = 0;
  for (int k = i + 1; k < n && tr[k].type == 'B'; k++) c++;
  return c;
}

static int pane_plan(const trow_t *tr, int n, int H, pline_t *out, int cap) {
  int m = 0;
  if (H < 1 || cap < 1) return 0;
  if (n <= H) {
    for (int i = 0; i < n && m < cap; i++) out[m++] = (pline_t){PL_ROW, i, 0};
    return m;
  }
  bool local = n > 0 && tr[0].type == 'H';
  int hubs = 0, nd = 0;
  for (int i = local ? 1 : 0; i < n; i++) {
    if (tr[i].type == 'H') hubs++;
    else if (tr[i].type == 'D') nd++;
  }
  int local_bots = local ? tree_hub_bots(tr, n, 0) : 0;
  bool fold_d = (local ? 1 : 0) + hubs + nd > H;
  int fixed = (local ? 1 : 0) + hubs + (nd ? (fold_d ? 1 : nd) : 0);
  int budget = H - fixed, show = local_bots, more = 0;
  bool fold_local = false;
  if (local_bots > budget) {
    if (budget >= 2) {
      show = budget - 1;
      more = local_bots - show;
    } else {
      show = 0;
      fold_local = true;
    }
  }
  bool d_done = false;
  for (int i = 0; i < n && m < cap; i++) {
    const trow_t *t = &tr[i];
    if (t->type == 'H') {
      int b = tree_hub_bots(tr, n, i);
      bool fold = !(local && i == 0) || fold_local;
      out[m++] = fold ? (pline_t){PL_FOLD, i, b} : (pline_t){PL_ROW, i, 0};
      if (!fold) {
        for (int k = 0; k < show && m < cap; k++) out[m++] = (pline_t){PL_ROW, i + 1 + k, 0};
        if (more && m < cap) out[m++] = (pline_t){PL_MORE, i, more};
      }
      i += b;
    } else if (t->type == 'D' && fold_d) {
      if (!d_done) out[m++] = (pline_t){PL_DSUM, i, nd};
      d_done = true;
    } else {
      out[m++] = (pline_t){PL_ROW, i, 0};
    }
  }
  if (m > H) {
    out[H - 1] = (pline_t){PL_TRUNC, 0, m - (H - 1)};
    m = H;
  }
  return m;
}

/* ---- scrollback views ---- */
static bool log_line_visible(const console_ui_t *ui, const sline_t *l) {
  if (l->level > ui->log_show) return false;
  if (ui->filter[0] && !ci_contains(l->text ? l->text : "", ui->filter)) return false;
  return true;
}

static bool sb_visible(const console_ui_t *ui, int view, const sline_t *l) {
  if (!l || !l->text) return false;
  return view != V_LOG || log_line_visible(ui, l);
}

static long long sb_bottom(const console_ui_t *ui, int view) {
  const sback_t *sb = &ui->sb[view];
  if (ui->anchor[view] >= 0) return ui->anchor[view];
  if (view == V_LOG && ui->paused) return ui->paused_next - 1;
  return sb->next - 1;
}

typedef struct {
  long long seq;
  size_t from, to;
} seg_t;

/* The oldest line a pane may end on: the one that fills it with everything
 * older.  Ending higher up would draw a few lines and leave the rest blank, or
 * nothing at all when the oldest lines are filtered out. */
static long long sb_floor(const console_ui_t *ui, int view, int W, int H) {
  const sback_t *sb = &ui->sb[view];
  /* a paused log ends at its pause: lines held behind it are not shown, so
   * they cannot fill the pane (it may stay partly empty) */
  long long end = view == V_LOG && ui->paused && ui->paused_next < sb->next ? ui->paused_next : sb->next;
  long long last = end - 1;
  int rows = 0;
  for (long long s = sb->first; s < end; s++) {
    const sline_t *l = sb_get(sb, s);
    if (!sb_visible(ui, view, l)) continue;
    last = s;
    rows += wrap_rows(l->text, W);
    if (rows >= H) break;
  }
  return last;
}

/* The rows a scrollback view shows, top to bottom, ending at its bottom line. */
static int sb_layout(const console_ui_t *ui, int view, int W, int H, seg_t *segs) {
  const sback_t *sb = &ui->sb[view];
  int filled = 0;
  long long bottom = sb_bottom(ui, view);
  long long floor_line = sb_floor(ui, view, W, H);
  if (bottom < floor_line) bottom = floor_line;
  for (long long s = bottom; s >= sb->first && filled < H; s--) {
    const sline_t *l = sb_get(sb, s);
    if (!sb_visible(ui, view, l)) continue;
    size_t len = strlen(l->text);
    seg_t tmp[SB_LINE_ROWS];
    int nt = 0;
    if (len == 0) tmp[nt++] = (seg_t){s, 0, 0};
    for (size_t i = 0; i < len && nt < SB_LINE_ROWS;) {
      size_t e = wrap_end(l->text, len, i, W);
      tmp[nt++] = (seg_t){s, i, e};
      i = e;
    }
    for (int k = nt - 1; k >= 0 && filled < H; k--) segs[H - 1 - filled++] = tmp[k];
  }
  /* shift to the top when there are fewer rows than the pane */
  if (filled < H) {
    memmove(segs, segs + (H - filled), sizeof(seg_t) * (size_t)filled);
  }
  return filled;
}

static void scroll_view(console_ui_t *ui, int dir) {
  int v = ui->view;
  int H = ui->rows - 3;
  if (H < 1) return;
  if (v == V_CONSOLE || v == V_LOG) {
    const sback_t *sb = &ui->sb[v];
    int W = main_width(ui);
    long long floor_line = sb_floor(ui, v, W, H);
    /* From where the pane is drawn: an anchor the ring has since rolled
     * past (lines dropped while scrolled up) is shown at the floor, and
     * paging from below sb->first would stop before moving at all. */
    long long s = sb_bottom(ui, v);
    if (s < floor_line) s = floor_line;
    int moved = 0;
    while (moved < H - 1) {
      long long ns = s + dir;
      if (ns < sb->first) break;
      if (ns >= sb->next) {
        ui->anchor[v] = -1;
        if (v == V_LOG) ui->paused = false;
        ui->dirty = true;
        return;
      }
      s = ns;
      const sline_t *l = sb_get(sb, s);
      if (sb_visible(ui, v, l)) moved += wrap_rows(l->text, W);
    }
    ui->anchor[v] = s < floor_line ? floor_line : s;
  } else {
    /* A one-page view has nowhere to go; a longer one stops at its last page. */
    long long top = ui->anchor[v] < 0 ? 0 : ui->anchor[v];
    top += dir * (H - 1);
    long long last = ui->view_lines[v] - H;
    if (top > last) top = last;
    if (top <= 0) top = -1;
    ui->anchor[v] = top;
  }
  ui->dirty = true;
}

/* Views 4 and 5: the upgrade status / statistics reply, laid out by the
 * same renderer as the commands (no result line), from line anchor[view]. */
static void view_rows(console_ui_t *ui, int view, const char *text, int W,
                      int H, rowb_t *rows, int col0) {
  flines_t f = {0};
  if (!text) {
    flines_add(&f, RL_DIM, "(asking the hub...)");
  } else {
    creply_t rep;
    creply_parse(text, strlen(text), &rep);
    fmt_ctx_t c;
    char slog[128];
    ctx_init(ui, &c, FMT_MODE_VIEW, slog, sizeof(slog));
    c.ascii = ui->ascii;
    c.width = W;
    c.height = H;
    if (view == V_UPG && ui->upg_sel_id[0]) c.upg_sel = ui->upg_sel_id;
    fmt_reply(&c, &rep, view == V_UPG ? "upgrade status" : "hub stats", &f);
    creply_free(&rep);
    if (view == V_UPG && ui->upg_sel_id[0]) {
      flines_add(&f, RL_NORMAL, "");
      if (ui->run_text) {
        creply_t one;
        creply_parse(ui->run_text, strlen(ui->run_text), &one);
        fmt_reply(&c, &one, "upgrade history", &f);
        creply_free(&one);
      } else {
        flines_add(&f, RL_DIM, "(asking the hub...)");
      }
    }
  }
  ui->view_lines[view] = f.n;
  long long top = ui->anchor[view] < 0 ? 0 : ui->anchor[view];
  /* The reply can shrink under a scrolled view: never past its last page. */
  if (top > f.n - H) top = f.n > H ? f.n - H : 0;
  if (ui->anchor[view] < 0 && f.n > H) {
    /* Not scrolled by hand: show the pick and as much of its details as fit. */
    int sel = -1;
    for (int i = 0; i < f.n && sel < 0; i++)
      if (f.v[i].role == RL_SEL) sel = i;
    if (sel >= 0) top = f.n - H < sel ? f.n - H : sel;
  }
  int y = 0;
  for (int i = (int)(top < f.n ? top : f.n); i < f.n && y < H; i++, y++) {
    rb_sgr(&rows[y], kind_sgr(f.v[i].role));
    rb_text(&rows[y], f.v[i].text, W);
    rb_sgr(&rows[y], SGR_RESET);
    rb_pad(&rows[y], col0 + W);
  }
  flines_free(&f);
}

static void net_rows_count(const console_ui_t *ui, int *n) {
  static trow_t tr[MAX_TROWS];
  *n = parse_tree(ui->tree, tr, MAX_TROWS);
}

/* View 3's list height in nodes for a pane H rows tall and n nodes: the
 * details take 5 rows when they fit, the header one. */
static int net_list_rows(int H, int n, int *detail) {
  int d = n ? 5 : 0;
  int list_h = H - d;
  if (list_h < 1) {
    list_h = H;
    d = 0;
  }
  if (detail) *detail = d;
  return list_h;
}

/* View 3: every tree column, and the selected node's details. */
static void net_view(console_ui_t *ui, int W, int H, rowb_t *rows, int col0) {
  static trow_t tr[MAX_TROWS];
  int n = parse_tree(ui->tree, tr, MAX_TROWS);
  if (ui->net_sel >= n) ui->net_sel = n ? n - 1 : 0;
  int detail;
  int list_h = net_list_rows(H, n, &detail);
  /* Row 0 is the header, so the list shows list_h - 1 nodes: keep the pick
   * among them (counting list_h hid it one row below the last line). */
  int shown = list_h - 1 > 0 ? list_h - 1 : 1;
  int top = 0;
  if (ui->net_sel >= shown) top = ui->net_sel - shown + 1;
  rb_sgr(&rows[0], "0;1");
  rb_text(&rows[0], n ? "node                            version   base  up     cron    server / uuid"
                      : "(no tree yet)", W);
  rb_pad(&rows[0], col0 + W);
  for (int y = 1; y < list_h && top + y - 1 < n; y++) {
    int i = top + y - 1;
    const trow_t *t = &tr[i];
    rowb_t *r = &rows[y];
    rb_sgr(r, i == ui->net_sel ? SGR_SEL : SGR_RESET);
    char name[128];
    usnprintf(name, sizeof(name), "%*s%s %s", t->type == 'D' ? 0 : t->depth * 2, "",
             t->type == 'H' ? "hub" : t->type == 'B' ? "bot" : "off", t->name);
    rb_text(r, name, 32);
    rb_pad(r, col0 + 32);
    char age[24];
    fmt_age(t->type == 'D' ? 0 : t->started, age, sizeof(age));
    char rest[256];
    char cron[16];
    usnprintf(cron, sizeof(cron), "%s", t->cron[0] && strcmp(t->cron, "-") ? t->cron : "-");
    char *colon = strchr(cron, ':');
    if (colon) *colon = '\0';
    usnprintf(rest, sizeof(rest), "%-9s %-5s %-6s %-7s %s", strcmp(t->ver, "-") ? t->ver : "",
             strcmp(t->var, "-") ? t->var : "", age, cron,
             t->type == 'B' ? t->server : t->uuid);
    rb_text(r, rest, W - 32);
    rb_pad(r, col0 + W);
  }
  if (detail && n) {
    const trow_t *t = &tr[ui->net_sel];
    char line[256], when[64] = "--";
    if (t->started > 0) fmt_when(t->started, now_s(), when, sizeof(when));
    const char *kind = t->type == 'H' ? "hub" : t->type == 'B' ? "bot" : "bot (not connected)";
    int y0 = H - detail;
    rb_sgr(&rows[y0], SGR_LINE);
    rb_fill(&rows[y0], G(ui, "─"), W);
    usnprintf(line, sizeof(line), "%s %s  %s", kind, t->name, t->online ? "online" : "offline");
    rb_sgr(&rows[y0 + 1], "0;1"); rb_text(&rows[y0 + 1], line, W); rb_pad(&rows[y0 + 1], col0 + W);
    usnprintf(line, sizeof(line), "uuid     %s", t->uuid);
    rb_sgr(&rows[y0 + 2], SGR_RESET); rb_text(&rows[y0 + 2], line, W); rb_pad(&rows[y0 + 2], col0 + W);
    usnprintf(line, sizeof(line), "version  %s %s   server %s   cron %s", t->ver, t->var,
             t->server[0] ? t->server : "-", t->cron[0] ? t->cron : "-");
    rb_text(&rows[y0 + 3], line, W); rb_pad(&rows[y0 + 3], col0 + W);
    usnprintf(line, sizeof(line), "%s  %s", t->type == 'D' ? "last seen" : "started  ", when);
    rb_text(&rows[y0 + 4], line, W); rb_pad(&rows[y0 + 4], col0 + W);
  }
}

static void status_bar(console_ui_t *ui, rowb_t *r, long long now_ms, bool pane_hidden) {
  typedef struct { char text[96]; int prio; const char *sgr; } seg;
  seg s[16];
  int n = 0;
  char clk[16];
  clock_utc(clk, sizeof(clk), false);
#define SEG(p, sg, ...) do { if (n < 16) { usnprintf(s[n].text, sizeof(s[n].text), __VA_ARGS__); s[n].prio = p; s[n].sgr = sg; n++; } } while (0)
  const char *hn = ui->hubname[0] ? ui->hubname : "hub";
  SEG(1, SGR_STATUS, "%s %.*s %.*s", clk, uprec(hn, 40), hn, uprec(ui->admin, 40), ui->admin);
  if (ui->st.have) {
    SEG(2, SGR_STATUS, "hubs %d/%d", ui->st.hubs_up, ui->st.hubs_total);
    SEG(2, SGR_STATUS, "bots %d/%d", ui->st.bots_on, ui->st.bots_total);
    if (strcmp(ui->st.upg, "-")) SEG(3, SGR_WARNBG, "UPG %s", ui->st.upg);
    if (ui->st.frozen) SEG(3, SGR_ALERT, "FROZEN");
    if (ui->st.rollup) SEG(3, SGR_WARNBG, "ROLLUP");
    if (ui->st.split) SEG(3, SGR_ALERT, "SPLIT");
  }
  if (pane_hidden) SEG(3, SGR_STATUS, "F3:tree");
  if (ui->view == V_LOG)
    SEG(4, SGR_STATUS, "%s%s%.*s show:%s", VIEW_NAME[ui->view], ui->filter[0] ? " /" : "",
        uprec(ui->filter, 40), ui->filter, LEVEL_WORD[ui->log_show]);
  else
    SEG(4, SGR_STATUS, "%s", VIEW_NAME[ui->view]);
  if (ui->st.have && ui->st.loglevel >= 0 && ui->st.loglevel <= LOG_DEBUG &&
      ui->st.consolelevel >= 0 && ui->st.consolelevel <= LOG_DEBUG)
    SEG(4, SGR_STATUS, "log file:%s console:%s", LEVEL_WORD[ui->st.loglevel],
        LEVEL_WORD[ui->st.consolelevel]);
  if (ui->paused) SEG(4, SGR_WARNBG, "PAUSED");
  {
    char act[32] = "";
    size_t o = 0;
    for (int v = 0; v < V_COUNT; v++)
      if (ui->act[v] && o + 3 < sizeof(act))
        o += (size_t)usnprintf(act + o, sizeof(act) - o, "%s%d", o ? "," : "", v + 1);
    if (o) SEG(5, SGR_STATUS, "[Act: %s]", act);
  }
  long long idle_left = ui->idle_s - (now_ms - ui->last_input_ms) / 1000;
  if (idle_left <= 60) SEG(6, SGR_ALERT, "idle %llds", idle_left < 0 ? 0 : idle_left);
#undef SEG
  /* drop the lowest priority until it fits */
  for (;;) {
    int w = 1;
    for (int i = 0; i < n; i++) w += str_width(s[i].text) + 3;
    if (w <= r->max || n <= 1) break;
    int worst = 0;
    for (int i = 1; i < n; i++)
      if (s[i].prio >= s[worst].prio) worst = i;
    memmove(&s[worst], &s[worst + 1], sizeof(seg) * (size_t)(n - worst - 1));
    n--;
  }
  rb_sgr(r, SGR_STATUS);
  rb_text(r, " ", 1);
  for (int i = 0; i < n; i++) {
    if (i) {
      rb_sgr(r, SGR_STATUS);
      rb_text(r, " ", 1);
      rb_text(r, G(ui, "│"), 1);
      rb_text(r, " ", 1);
    }
    rb_sgr(r, s[i].sgr);
    rb_text(r, s[i].text, -1);
  }
  rb_sgr(r, SGR_STATUS);
  rb_pad(r, r->max);
  rb_sgr(r, SGR_RESET);
}

/* The output pane's width (the terminal minus the tree pane). */
static int main_width(const console_ui_t *ui) {
  int C = ui->cols;
  bool wide = C >= CONSOLE_PANE_MIN_COLS;
  int pane_w = 0;
  if (wide && !ui->pane_user_off) {
    pane_w = C * 30 / 100;
    if (pane_w < CONSOLE_PANE_MIN) pane_w = CONSOLE_PANE_MIN;
    if (pane_w > CONSOLE_PANE_MAX) pane_w = CONSOLE_PANE_MAX;
  }
  if (!wide && ui->overlay) pane_w = C - 20 < CONSOLE_PANE_MIN ? C - 20 : CONSOLE_PANE_MIN;
  if (pane_w < 0) pane_w = 0;
  return pane_w ? C - pane_w - 1 : C;
}

/* D5: the console view laid out again for a new width — every reply it
 * holds is rendered anew from its records. */
static void relayout(console_ui_t *ui) {
  int w = main_width(ui);
  if (ui->render_w == w || !ui->ent) return;
  ui->render_w = w;
  sb_clear(&ui->sb[V_CONSOLE]);
  for (long long e = ui->ent_first; e < ui->ent_next; e++) {
    const centry_t *x = &ui->ent[e % CONSOLE_SCROLLBACK];
    if (x->text) {
      char *a = ui->ascii ? fmt_ascii(x->text) : NULL;
      sb_add(&ui->sb[V_CONSOLE], a ? a : x->text, x->kind, LOG_INFO);
      free(a);
    } else if (x->reply) {
      flines_t f = {0};
      render_reply(ui, x->reply, strlen(x->reply), x->words, x->mode, &f);
      for (int i = 0; i < f.n; i++) sb_add(&ui->sb[V_CONSOLE], f.v[i].text, f.v[i].role, LOG_INFO);
      flines_free(&f);
    }
  }
  ui->anchor[V_CONSOLE] = -1;
}

static void compose(console_ui_t *ui, rowb_t *rows, int *cur_row, int *cur_col,
                    long long now_ms) {
  int C = ui->cols, R = ui->rows;
  for (int y = 0; y < R; y++) {
    rb_start(&rows[y], y == R - 1 ? C - 1 : C);
    rows[y].ascii = ui->ascii;
  }
  if (C < CONSOLE_MIN_COLS || R < CONSOLE_MIN_ROWS) {
    rb_text(&rows[0], "terminal too small (40x10 at least)", -1);
    for (int y = 0; y < R; y++) rb_pad(&rows[y], rows[y].max);
    *cur_row = 0;
    *cur_col = 0;
    return;
  }
  bool wide = C >= CONSOLE_PANE_MIN_COLS;
  int pane_w = 0;
  if (wide && !ui->pane_user_off) {
    pane_w = C * 30 / 100;
    if (pane_w < CONSOLE_PANE_MIN) pane_w = CONSOLE_PANE_MIN;
    if (pane_w > CONSOLE_PANE_MAX) pane_w = CONSOLE_PANE_MAX;
  }
  /* On a narrow terminal F3 lays the tree over the right of the screen,
   * squeezing the output pane while it is shown. */
  bool overlay = !wide && ui->overlay;
  if (overlay) pane_w = C - 20 < CONSOLE_PANE_MIN ? C - 20 : CONSOLE_PANE_MIN;
  if (pane_w < 0) pane_w = 0;
  int main_w = main_width(ui);
  int H = R - 3;

  /* title row */
  {
    rowb_t *r = &rows[0];
    rb_sgr(r, SGR_LINE);
    rb_text(r, G(ui, "─"), 1);
    rb_text(r, " ", 1);
    char label[64];
    usnprintf(label, sizeof(label), "[%d:%s]", ui->view + 1, VIEW_NAME[ui->view]);
    rb_sgr(r, SGR_TITLE);
    rb_text(r, label, -1);
    rb_sgr(r, SGR_LINE);
    rb_text(r, " ", 1);
    rb_fill(r, G(ui, "─"), main_w - r->w);
    if (pane_w) {
      rb_text(r, G(ui, "┬"), 1);
      rb_text(r, G(ui, "─"), 1);
      rb_sgr(r, SGR_TITLE);
      rb_text(r, " network ", -1);
      rb_sgr(r, SGR_LINE);
      rb_fill(r, G(ui, "─"), C - r->w);
    }
    rb_sgr(r, SGR_RESET);
  }

  /* main pane */
  rowb_t *body = &rows[1];
  if (ui->view == V_CONSOLE || ui->view == V_LOG) {
    seg_t *segs = calloc((size_t)H, sizeof(seg_t));
    int filled = segs ? sb_layout(ui, ui->view, main_w, H, segs) : 0;
    for (int y = 0; y < filled; y++) {
      const sline_t *l = sb_get(&ui->sb[ui->view], segs[y].seq);
      if (!l || !l->text) continue;
      char buf[CONSOLE_INPUT_MAX * 2];
      size_t n = segs[y].to - segs[y].from;
      /* a row of 3-byte glyphs (or zero-width marks) can outgrow buf: cut
       * where no character is split, or the terminal gets half of one */
      if (n >= sizeof(buf)) n = utf8_cut(l->text + segs[y].from, sizeof(buf) - 1);
      memcpy(buf, l->text + segs[y].from, n);
      buf[n] = '\0';
      bool hit = ui->view == V_LOG && ui->search[0] && ci_contains(l->text, ui->search) &&
                 ui->anchor[V_LOG] == segs[y].seq;
      rb_sgr(&body[y], hit ? SGR_SEL : kind_sgr(l->kind));
      rb_text(&body[y], buf, main_w);
      rb_sgr(&body[y], SGR_RESET);
    }
    free(segs);
  } else if (ui->view == V_NET) {
    net_view(ui, main_w, H, body, 0);
  } else {
    const char *text = ui->view == V_UPG ? ui->upg_text : ui->stats_text;
    view_rows(ui, ui->view, text, main_w, H, body, 0);
  }
  for (int y = 0; y < H; y++) {
    rb_sgr(&body[y], SGR_RESET);
    rb_pad(&body[y], main_w);
  }

  /* tree pane */
  if (pane_w > 0) {
    static trow_t tr[MAX_TROWS];
    static pline_t plan[MAX_TROWS + 2];
    int n = parse_tree(ui->tree, tr, MAX_TROWS);
    int m = pane_plan(tr, n, H, plan, MAX_TROWS + 2);
    for (int y = 0; y < H; y++) {
      rowb_t *r = &body[y];
      rb_sgr(r, SGR_LINE);
      rb_text(r, G(ui, "│"), 1);
      rb_sgr(r, SGR_RESET);
      if (y >= m) {
        rb_pad(r, r->w + pane_w);
        continue;
      }
      const pline_t *p = &plan[y];
      char note[64];
      switch (p->kind) {
      case PL_ROW: tree_line(ui, r, &tr[p->idx], p->idx, tr, n, pane_w, -1); break;
      case PL_FOLD: tree_line(ui, r, &tr[p->idx], p->idx, tr, n, pane_w, p->count); break;
      case PL_MORE:
        usnprintf(note, sizeof(note), "%s %d more", G(ui, "…"), p->count);
        tree_note_line(ui, r, (tr[p->idx].depth + 1) * 2, "└", SGR_RESET, note, pane_w);
        break;
      case PL_DSUM:
        usnprintf(note, sizeof(note), "%d not connected", p->count);
        tree_note_line(ui, r, 0, "○", "0;31", note, pane_w);
        break;
      default:
        usnprintf(note, sizeof(note), "%s +%d more, Alt+3", G(ui, "…"), p->count);
        tree_note_line(ui, r, 0, NULL, NULL, note, pane_w);
        break;
      }
    }
  }

  /* status bar + input */
  status_bar(ui, &rows[R - 2], now_ms, !wide && !overlay);
  {
    rowb_t *r = &rows[R - 1];
    const char *prompt = ui->searching ? "search: " : ui->confirming ? "confirm> " : "> ";
    rb_sgr(r, ui->confirming ? "0;1;33" : "0;1");
    rb_text(r, prompt, -1);
    rb_sgr(r, SGR_RESET);
    int pw = r->w;
    int avail = r->max - pw;
    int cw = 0;
    for (size_t k = 0; k < (size_t)ui->in_cur;) {
      int w;
      const char *a;
      k += rb_cell(r, ui->in + k, (size_t)ui->in_cur - k, &w, &a);
      cw += w;
    }
    if (cw < ui->in_scroll) ui->in_scroll = cw;
    if (cw >= ui->in_scroll + avail) ui->in_scroll = cw - avail + 1;
    /* skip in_scroll cells */
    size_t len = (size_t)ui->in_len, i = 0;
    int skipped = 0;
    while (i < len && skipped < ui->in_scroll) {
      int w;
      const char *a;
      i += rb_cell(r, ui->in + i, len - i, &w, &a);
      skipped += w;
    }
    rb_text(r, ui->in + i, avail);
    rb_pad(r, r->max);
    *cur_row = R - 1;
    *cur_col = pw + cw - skipped;
  }
}

static void draw(console_ui_t *ui, long long now_ms) {
  if (ui->line_mode || ui->term.len + 64 > CONSOLE_TERM_OUTQ_MAX) return;
  size_t room = CONSOLE_TERM_OUTQ_MAX - ui->term.len - 64;
  bool pending = false;
  relayout(ui);
  int R = ui->rows;
  rowb_t *rows = calloc((size_t)R, sizeof(rowb_t));
  if (!rows) return;
  int cr = 0, cc = 0;
  compose(ui, rows, &cr, &cc, now_ms);
  if (ui->prev_n != R) {
    for (int i = 0; i < ui->prev_n; i++) free(ui->prev_rows[i]);
    free(ui->prev_rows);
    ui->prev_rows = calloc((size_t)R, sizeof(char *));
    ui->prev_n = ui->prev_rows ? R : 0;
    ui->full_redraw = true;
  }
  cbuf_adds(&ui->term, "\x1b[?25l");
  if (ui->full_redraw) cbuf_adds(&ui->term, "\x1b[0m\x1b[H\x1b[2J");
  for (int y = 0; y < R; y++) {
    cbuf_add(&rows[y].b, "", 1);           /* NUL-terminate for compare */
    const char *txt = (const char *)rows[y].b.p;
    if (!txt) txt = "";
    if (!ui->full_redraw && ui->prev_rows && ui->prev_rows[y] &&
        !strcmp(ui->prev_rows[y], txt))
      continue;
    size_t cost = strlen(txt) + 24;
    if (cost > room) {
      pending = true;
      if (ui->prev_rows) for (int i = y; i < R; i++) {
        free(ui->prev_rows[i]);
        ui->prev_rows[i] = NULL;
      }
      break;
    }
    room -= cost;
    cbuf_addf(&ui->term, "\x1b[%d;1H", y + 1);
    cbuf_adds(&ui->term, txt);
    cbuf_adds(&ui->term, "\x1b[0m");
    if (ui->prev_rows) {
      free(ui->prev_rows[y]);
      ui->prev_rows[y] = strdup(txt);
    }
  }
  /* Restore the cursor after every batch, including a partial redraw. */
  cbuf_addf(&ui->term, "\x1b[%d;%dH\x1b[?25h", cr + 1, cc + 1);
  for (int y = 0; y < R; y++) cbuf_free(&rows[y].b);
  free(rows);
  ui->full_redraw = false;
  ui->dirty = pending;
  ui->last_draw_ms = now_ms;
}

/* ==========================================================================
 * Lifecycle
 * ========================================================================== */
console_ui_t *ui_new(bool line_mode, int cols, int rows, const char *admin,
                     const char *ip, const char *hubname) {
  console_ui_t *ui = calloc(1, sizeof(*ui));
  if (!ui) return NULL;
  ui->line_mode = line_mode;
  ui->cols = cols > 0 && cols < 1000 ? cols : 80;
  ui->rows = rows > 0 && rows < 1000 ? rows : 24;
  console_sanitize(admin, strlen(admin), ui->admin, sizeof(ui->admin));
  console_sanitize(ip, strlen(ip), ui->ip, sizeof(ui->ip));
  console_sanitize(hubname, strlen(hubname), ui->hubname, sizeof(ui->hubname));
  if (!line_mode) {
    sb_init(&ui->sb[V_CONSOLE], CONSOLE_SCROLLBACK);
    sb_init(&ui->sb[V_LOG], CONSOLE_LOG_SCROLLBACK);
    ui->ent = calloc(CONSOLE_SCROLLBACK, sizeof(centry_t));
  }
  ui->idle_s = CONSOLE_IDLE_TIMEOUT;
  ui->cmd_n = SSH_DEF_CMDRATE_N;
  ui->cmd_s = SSH_DEF_CMDRATE_S;
  ui->render_w = -1;
  for (int v = 0; v < V_COUNT; v++) ui->anchor[v] = -1;
  ui->log_show = LOG_DEBUG;
  ui->log_sub_level = LOG_INFO;
  ui->st.loglevel = -1;
  ui->st.consolelevel = -1;
  ui->full_redraw = true;
  return ui;
}

void ui_set_limits(console_ui_t *ui, int idle_s, int cmd_n, int cmd_s) {
  if (idle_s >= 60) ui->idle_s = idle_s;
  if (cmd_n >= 1 && cmd_s >= 1) {
    ui->cmd_n = cmd_n;
    ui->cmd_s = cmd_s;
  }
}

void ui_free(console_ui_t *ui) {
  if (!ui) return;
  for (int v = 0; v < V_COUNT; v++) sb_free(&ui->sb[v]);
  for (int i = 0; i < ui->hist_n; i++) free(ui->hist[i]);
  for (int i = 0; i < ui->queued_n; i++) {
    secure_wipe(ui->queued[i], strlen(ui->queued[i]));
    free(ui->queued[i]);
  }
  for (int i = 0; i < ui->prev_n; i++) free(ui->prev_rows[i]);
  free(ui->prev_rows);
  for (int i = 0; ui->ent && i < CONSOLE_SCROLLBACK; i++) {
    free(ui->ent[i].text);
    free(ui->ent[i].reply);
  }
  free(ui->ent);
  free(ui->tree);
  free(ui->upg_text);
  free(ui->run_text);
  free(ui->stats_text);
  cbuf_free(&ui->term);
  cbuf_free(&ui->core);
  cbuf_free(&ui->held);
  secure_wipe(ui, sizeof(*ui));
  free(ui);
}

void ui_start(console_ui_t *ui, long long now_ms) {
  ui->last_input_ms = now_ms;
  ui->now_ms = ui->start_ms = now_ms;
  ui->started = true;
  subscribe(ui);
  /* §2.1: "irchub console" stays the first words (scripts look for it); the
   * mesh summary follows once the first status event is in */
  char hello[320];
  usnprintf(hello, sizeof(hello), "irchub console %s (%s) %s %s %s admin %s from %s",
            HUB_VERSION, HUB_UPDATE_VARIANT, "·",
            ui->hubname[0] ? ui->hubname : "hub", "·", ui->admin, ui->ip);
  if (ui->line_mode) {
    lm_line(ui, hello);
    lm_prompt(ui);
    return;
  }
  /* alternate screen, bracketed paste */
  cbuf_adds(&ui->term, "\x1b[?1049h\x1b[?2004h\x1b[H\x1b[2J");
  fs_line(ui, hello, RL_TITLE);
  ui->dirty = true;
}

void ui_resize(console_ui_t *ui, int cols, int rows, long long now_ms) {
  if (cols > 0 && cols < 1000) ui->cols = cols;
  if (rows > 0 && rows < 1000) ui->rows = rows;
  ui->resize_ms = now_ms;
  ui->dirty = true;
  ui->full_redraw = true;
  if (ui->cols >= CONSOLE_PANE_MIN_COLS) ui->overlay = false;
}

void ui_tick(console_ui_t *ui, long long now_ms) {
  if (!ui->started) return;
  ui->now_ms = now_ms;
  if ((ui->term.oom || ui->core.oom) && !ui->closing) {
    ui->closing = true;   /* output or a request was lost: end, do not go on with a wrong screen */
    usnprintf(ui->close_why, sizeof(ui->close_why), "out of memory");
    return;
  }
  if (ui->esc_len > 0 && now_ms - ui->esc_ms >= CONSOLE_ESC_MS) {
    if (ui->esc_len == 1) handle_key(ui, (ckey_t){K_ESC, 0}, now_ms);
    ui->esc_len = 0;
  }
  if (now_ms - ui->last_input_ms >= (long long)ui->idle_s * 1000 && !ui->closing) {
    ui->closing = true;
    usnprintf(ui->close_why, sizeof(ui->close_why), "idle timeout");
    return;
  }
  /* lines held by the command rate go out as the window turns over */
  if (ui->queued_n > 0 && !ui->user_busy && !ui->confirming && !ui->closing && rate_ready(ui)) {
    int before = ui->queued_n;
    command_done(ui, false);
    if (ui->line_mode && ui->queued_n < before && !ui->closing) {
      if (ui->confirming && !ui->user_busy && ui->queued_n == 0) {
        lm_prompt(ui);   /* the question the last held line asked: "? " */
      } else if (!line_pending(ui)) {
        flush_held(ui);
        lm_prompt(ui);
      }
    }
  }
  if (ui->dropped && ui->term.len < CONSOLE_TERM_OUTQ_MAX / 2) {
    char m[64];
    unsigned long n = ui->dropped;
    ui->dropped = 0;
    if (ui->line_mode) {
      usnprintf(m, sizeof(m), "[evt drop] %lu", n);
      lm_async(ui, m);
      if (ui->dropped) ui->dropped = n;   /* the notice itself was refused: keep the real count */
    } else {
      usnprintf(m, sizeof(m), "[%lu lines dropped]", n);
      fs_add(ui, V_LOG, m, RL_WARN, LOG_ERROR);
    }
  }
  if (ui->line_mode) return;

  if (ui->view == V_UPG && now_ms - ui->upg_at >= CONSOLE_UPG_REFRESH_MS)
    request_view(ui, RQ_VIEW_UPG, now_ms);
  if (ui->view == V_STATS && now_ms - ui->stats_at >= CONSOLE_STATS_REFRESH_MS)
    request_view(ui, RQ_VIEW_STATS, now_ms);
  /* the clock, and the idle countdown in its last minute */
  long long idle_left = ui->idle_s - (now_ms - ui->last_input_ms) / 1000;
  long long tick = idle_left <= 60 ? 1000 : 60000;
  if (now_ms / tick != ui->last_clock_ms / tick) {
    ui->last_clock_ms = now_ms;
    ui->dirty = true;
  }
  if ((ui->dirty || ui->full_redraw) && now_ms - ui->resize_ms >= CONSOLE_RESIZE_MS &&
      now_ms - ui->last_draw_ms >= 30 && ui->term.len < CONSOLE_TERM_OUTQ_MAX)
    draw(ui, now_ms);
}

bool ui_busy(const console_ui_t *ui) {
  return ui->user_busy || ui->queued_n > 0 || ui->confirming;
}

cbuf_t *ui_term_out(console_ui_t *ui) { return &ui->term; }
cbuf_t *ui_core_out(console_ui_t *ui) { return &ui->core; }

bool ui_closing(const console_ui_t *ui, const char **why) {
  if (why) *why = ui->close_why;
  return ui->closing;
}

void ui_goodbye(console_ui_t *ui, const char *why) {
  if (ui->line_mode) {
    char m[128];
    usnprintf(m, sizeof(m), "\r\n[closed] %s\r\n", why ? why : "");
    cbuf_adds(&ui->term, m);
    return;
  }
  cbuf_adds(&ui->term, "\x1b[0m\x1b[?2004l\x1b[?25h\x1b[?1049l");
  cbuf_addf(&ui->term, "irchub console closed: %s\r\n", why ? why : "");
}
