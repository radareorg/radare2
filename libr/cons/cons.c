/* radare2 - LGPL - Copyright 2008-2026 - pancake */

#include <r_cons.h>
#include <r_util/r_print.h>

R_LIB_VERSION(r_cons);

static void r_cons_context_free_internal(RConsContext *ctx);

struct r_cons_terminal_t {
	RList *consoles;
	RCons *foreground;
	RCons *raw_owner;
	RThreadLock lock;
#if R2__UNIX__ && !defined(__wasi__) && !EMSCRIPTEN
	struct termios mode;
#elif R2__WINDOWS__
	HANDLE input;
	DWORD mode;
	DWORD raw_mode;
	DWORD raw_xterm;
	UINT old_cp;
#endif
};

static RConsTerminal Gterminal = {
	.lock = R_THREAD_LOCK_INIT
};

#define CONS_NATIVE_CURRENT (HAVE_TH_LOCAL || !WANT_THREADS || !HAVE_PTHREAD)

#if CONS_NATIVE_CURRENT
static R_TH_LOCAL RCons *I = NULL;
#endif

static RCons *cons_current(void) {
#if CONS_NATIVE_CURRENT
	return I;
#else
	RCons *current = NULL;
	RListIter *iter;
	RCons *candidate;
	const R_TH_TID self = r_th_self ();
	r_th_lock_enter (&Gterminal.lock);
	r_list_foreach_prev (Gterminal.consoles, iter, candidate) {
		if (r_th_tid_equal (candidate->main_tid, self)) {
			current = candidate;
			break;
		}
	}
	r_th_lock_leave (&Gterminal.lock);
	return current;
#endif
}

static void cons_current_set(RCons *cons) {
#if CONS_NATIVE_CURRENT
	I = cons;
#else
	if (!cons || !cons->terminal) {
		return;
	}
	RConsTerminal *terminal = cons->terminal;
	r_th_lock_enter (&terminal->lock);
	r_list_iter_to_top (terminal->consoles,
		r_list_contains (terminal->consoles, cons));
	r_th_lock_leave (&terminal->lock);
#endif
}

#define R_CONS_CHILD_SETTINGS_SIZE \
	(r_offsetof (RCons, is_embedded) + sizeof (bool) - r_offsetof (RCons, rows))
#define R_CONS_CAPTURE_SIZE \
	(r_offsetof (RConsContext, lastMode) + sizeof (bool) - r_offsetof (RConsContext, grep))

// Write a string literal/array to fd; returns true on full write.
// The argument MUST be a string literal or char[] (sizeof must be the array size).
#define WRITE_LIT(fd, s) (write ((fd), (s), sizeof (s) - 1) == (int)(sizeof (s) - 1))

#if R2__UNIX__ || R2__WINDOWS__
static void __break_signal(int sig) {
	RCons *cons = Gterminal.foreground;
	if (cons) {
		r_cons_context_break (cons->context);
	}
}
#endif

#if R2__WINDOWS__
static BOOL __w32_control(DWORD type) {
	if (type == CTRL_C_EVENT) {
		__break_signal (2); // SIGINT
		eprintf ("^C pressed\n");
		return true;
	}
	return false;
}
#endif

static unsigned int count_output_lines(const char *buffer, size_t len) {
	unsigned int lines = 0;
	const char *ptr = buffer;
	const char *end = buffer + len;

	while (ptr < end) {
		const char *nl = memchr (ptr, '\n', end - ptr);
		lines++;
		if (!nl) {
			break;
		}
		ptr = nl + 1;
	}
	return lines;
}

#define MOAR (4096 * 8)
#define R_CONS_MOVE_LAST (1024 * 1024)

static bool cons_palloc(RCons *cons, size_t moar) {
	RConsContext *C = cons->context;
	if (moar == 0 || moar > ST32_MAX) {
		return false;
	}
	if (!C->buffer) {
		if (moar > SIZE_MAX - MOAR) {
			return false;
		}
		size_t new_sz = moar + MOAR;
		void *temp = calloc (1, new_sz);
		if (temp) {
			free (C->buffer);
			C->buffer_sz = new_sz; // Maintain int for C->buffer_sz
			C->buffer = temp;
			C->buffer[0] = '\0';
		} else {
			return false;
		}
	} else if (moar + C->buffer_len > C->buffer_sz) {
		size_t new_sz = moar + (C->buffer_sz * 2); // Exponential growth
		if (new_sz < C->buffer_sz || new_sz < moar + C->buffer_len) {
			new_sz = moar + C->buffer_sz + MOAR; // Ensure enough space
		}
		if (new_sz < C->buffer_sz) { // Check for overflow
			return false;
		}
		void *new_buffer = realloc (C->buffer, new_sz);
		if (!new_buffer) {
			return false;
		}
		C->buffer = new_buffer;
		C->buffer_sz = new_sz;
	}
	return true;
}

#include "private.h"

R_IPI void cons_buffer_set(RConsContext *ctx, R_OWNED char * R_NULLABLE s) {
	free (ctx->buffer);
	ctx->buffer = s;
	ctx->buffer_len = s? strlen (s): 0;
	ctx->buffer_sz = s? ctx->buffer_len + 1: 0;
}

typedef struct {
	bool breaked;
	RConsEvent event_interrupt;
	void *event_interrupt_data;
} RConsBreakStack;

static void break_stack_free(void *ptr) {
	RConsBreakStack *b = (RConsBreakStack *)ptr;
	free (b);
}

// Context stack frame; parent owns a context ref, child is a weak alias.
typedef struct {
	R_TH_TID tid;
	RConsContext *parent;
	RConsContext *child;
} ConsCtxFrame;

static void grep_word_free(RConsGrepWord *gw) {
	if (gw) {
		free (gw->str);
		free (gw);
	}
}

static void cons_grep_reset(RConsGrep *grep) {
	R_FREE (grep->str);
	r_list_free (grep->strings);
	ZERO_FILL (*grep);
	grep->strings = r_list_newf ((RListFree)grep_word_free);
	grep->line = -1;
	grep->sort = -1;
	grep->sort_invert = false;
}

static void init_cons_capture(RConsContext *ctx) {
	memset (&ctx->grep, 0, R_CONS_CAPTURE_SIZE);
	ctx->break_stack = r_stack_newf (6, break_stack_free);
	ctx->marks = r_list_newf (free);
	r_str_constpool_init (&ctx->constpool);
	cons_grep_reset (&ctx->grep);
	ctx->pageable = true;
}

/*
 * Update the color_limit based on TERM environment variable.
 *
 * This function provides a basic, hard-coded mapping from TERM values to
 * maximum color capabilities. It is intentionally simple and does not implement
 * full terminfo/capability detection.
 *
 * LIMITATIONS NOT YET IMPLEMENTED:
 * - No terminfo/termcap-based capability detection
 * - No runtime probing of terminal capabilities
 * - No support for other terminal attributes (bold, italics, underline, etc.)
 * - No handling of proprietary terminal sequences
 * - No detection of terminal size or geometry constraints
 * - No support for dynamic TERM changes after startup
 * - No consideration of terminal multiplexers (screen/tmux) capability passthrough
 * - No handling of terminal emulation compatibility layers
 */
static void rcons_update_color_limit_from_term(RCons *cons) {
	int limit = COLOR_MODE_16M; // Default to no limit
	// standard truecolor advertisement wins over any TERM heuristic
	char *colorterm = r_sys_getenv ("COLORTERM");
	if (R_STR_ISNOTEMPTY (colorterm) && (!strcmp (colorterm, "truecolor") || !strcmp (colorterm, "24bit"))) {
		free (colorterm);
		cons->context->color_limit = limit;
		return;
	}
	free (colorterm);
	char *term = r_sys_getenv ("TERM");
	// alacritty, kitty, ghostty, wezterm, foot, konsole-256color, iterm2, ..
	if (R_STR_ISNOTEMPTY (term)) {
		if (!strcmp (term, "dumb")) {
			limit = COLOR_MODE_DISABLED;
		} else if (!strcmp (term, "vt100") || !strcmp (term, "vt102") ||
			!strcmp (term, "vt220") || !strcmp (term, "vt200") ||
			r_str_startswith (term, "vt2")) {
			limit = COLOR_MODE_DISABLED;
		} else if (!strcmp (term, "cons25")) {
			limit = COLOR_MODE_DISABLED;
		} else if (strstr (term, "16color")) {
			limit = COLOR_MODE_16;
		} else if (strstr (term, "256color")) {
			// requires extra check for COLORTERM=truecolor|24bit
			// but it's the standard, and 99% of them support truecolor
			// limit = COLOR_MODE_256;
			limit = COLOR_MODE_16M;
		} else if (!strcmp (term, "ansi") || !strcmp (term, "screen")) {
			limit = COLOR_MODE_16;
		}
	}
	cons->context->color_limit = limit;
	free (term);
}

static void init_cons_context(RCons *cons) {
	RConsContext *ctx = cons->context;
	r_ref_init (ctx, r_cons_context_free_internal);
	init_cons_capture (ctx);
	ctx->lastEnabled = true;
	ctx->color_mode = COLOR_MODE_DISABLED;
	ctx->color_limit = COLOR_MODE_16M;
	r_cons_pal_init (cons);
	rcons_update_color_limit_from_term (cons);
}

#if R2__UNIX__ && !__wasi__
volatile sig_atomic_t sigwinchFlag;
static void resize(int sig) {
	sigwinchFlag = 1;
}
#endif

static void cons_terminal_attach(RCons *cons) {
	RCons *current = cons_current ();
	r_th_lock_enter (&Gterminal.lock);
	const bool first = !Gterminal.consoles;
	if (first) {
		Gterminal.consoles = r_list_new ();
		Gterminal.foreground = cons;
	} else if (current && Gterminal.foreground == current) {
		Gterminal.foreground = cons;
	}
	r_list_append (Gterminal.consoles, cons);
	cons->terminal = &Gterminal;
#if EMSCRIPTEN || __wasi__
#elif R2__UNIX__
	if (first) {
		tcgetattr (0, &Gterminal.mode);
		r_sys_signal (SIGWINCH, resize);
	}
	memcpy (&cons->term_buf, &Gterminal.mode, sizeof (cons->term_buf));
	memcpy (&cons->term_raw, &cons->term_buf, sizeof (cons->term_raw));
	cons->term_raw.c_iflag &= ~ (BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
	cons->term_raw.c_lflag &= ~ (ECHO | ECHONL | ICANON | ISIG | IEXTEN);
	cons->term_raw.c_cflag &= ~ (CSIZE | PARENB);
	cons->term_raw.c_cflag |= CS8;
	cons->term_raw.c_cc[VMIN] = 1; // Solaris stuff hehe
#elif R2__WINDOWS__
	if (first) {
		Gterminal.old_cp = GetConsoleOutputCP ();
		Gterminal.input = GetStdHandle (STD_INPUT_HANDLE);
		GetConsoleMode (Gterminal.input, &Gterminal.mode);
		if (!SetConsoleCtrlHandler ((PHANDLER_ROUTINE)__w32_control, TRUE)) {
			R_LOG_ERROR ("Cannot set control console handler");
		}
	}
	cons->term_buf = Gterminal.mode;
	cons->term_raw = 0;
#endif
	r_th_lock_leave (&Gterminal.lock);
}

static void cons_terminal_detach(RCons *cons) {
	RConsTerminal *terminal = cons->terminal;
#if CONS_NATIVE_CURRENT
	const bool current = cons == cons_current ();
	if (current) {
		cons_current_set (NULL);
	}
#endif
	if (!terminal) {
		return;
	}
	r_th_lock_enter (&terminal->lock);
	if (terminal->raw_owner == cons) {
		terminal->raw_owner = NULL;
	}
	r_list_delete_data (terminal->consoles, cons);
#if CONS_NATIVE_CURRENT
	if (current) {
		RListIter *iter;
		RCons *candidate;
		r_list_foreach_prev (terminal->consoles, iter, candidate) {
			if (r_th_tid_equal (candidate->main_tid, r_th_self ())) {
				cons_current_set (candidate);
				break;
			}
		}
	}
#endif
	if (terminal->foreground == cons) {
		terminal->foreground = r_list_first (terminal->consoles);
	}
	if (r_list_empty (terminal->consoles)) {
#if R2__WINDOWS__
		r_cons_enable_mouse (cons, false);
		if (terminal->old_cp) {
			(void)SetConsoleOutputCP (terminal->old_cp);
			// chcp doesn't pick up the code page switch for some reason
			(void)r_sys_cmdf ("chcp %u > NUL", terminal->old_cp);
		}
		if (!SetConsoleCtrlHandler ((PHANDLER_ROUTINE)__w32_control, FALSE)) {
			R_LOG_ERROR ("Cannot unset control console handler");
		}
#endif
		r_list_free (terminal->consoles);
		terminal->consoles = NULL;
		terminal->foreground = NULL;
	}
	cons->terminal = NULL;
	r_th_lock_leave (&terminal->lock);
}

static RCons *cons_new(RConsContext *context) {
	RCons *cons = R_NEW0 (RCons);
	cons->context = context? context: R_NEW0 (RConsContext);
	cons->ctx_stack = r_list_newf (free);
	cons->lock = r_th_lock_new (true);
	cons->main_tid = r_th_self ();
	if (!context) {
		init_cons_context (cons);
	}
	cons->input_state.bufactive = true;
	cons->rgbstr = r_cons_rgb_str_off;
	cons->enable_highlight = true;
	cons->is_wine = -1;
	cons->blankline = true;
	RVecFdPairs_init (&cons->fds);
	cons->fdin = stdin;
	cons->fdout = 1;
	cons->maxpage = 102400;
	if (!context) {
		cons->use_utf8 = r_cons_is_utf8 ();
		r_cons_get_size (cons, &cons->pagesize);
#if R2__WINDOWS__
		cons->vtmode = win_is_vtcompat (cons);
		if (!cons->vtmode && cons->context->color_limit > COLOR_MODE_16) {
			// the legacy console translation only understands 16 color
			// ansi sequences, 256/truecolor ones would print as garbage
			cons->context->color_limit = COLOR_MODE_16;
		}
#else
		cons->vtmode = 2;
#endif
		cons_terminal_attach (cons);
	}
	cons->line = r_line_new (cons);
	return cons;
}

R_API RCons *r_cons_new(void) {
	RCons *cons = cons_new (NULL);
	cons_current_set (cons);
	return cons;
}

R_API RCons *r_cons_thready(RCons *cons) {
	R_RETURN_VAL_IF_FAIL (cons, NULL);
	cons->context->unbreakable = true;
	cons->is_embedded = true;
	r_sys_signable (false);
	return cons;
}

R_API void r_cons_free(RCons *cons) {
	R_RETURN_IF_FAIL (cons);
	cons_terminal_detach (cons);
	r_cons_readflush (cons);
	r_line_free (cons->line);
	while (!r_list_empty (cons->ctx_stack)) {
		r_cons_pop (cons);
	}
	r_unref (cons->context);
	r_list_free (cons->ctx_stack);
	R_FREE (cons->pager);
	R_FREE (cons->wasm_redirect_file);
	r_th_lock_free (cons->lock);
	RVecFdPairs_fini (&cons->fds);
	free (cons);
}

R_API bool r_cons_is_initialized(void) {
	return cons_current () != NULL;
}

R_API RColor r_cons_color_random(RCons *cons, ut8 alpha) {
	RColor rcolor = { 0 };
	RConsContext *ctx = cons->context;
	if (ctx->color_mode > COLOR_MODE_16) {
		rcolor.r = r_num_rand (0xff);
		rcolor.g = r_num_rand (0xff);
		rcolor.b = r_num_rand (0xff);
		rcolor.a = alpha;
		return rcolor;
	}
	int r = r_num_rand (16);
	switch (r) {
	case 0:
	case 1: rcolor = (RColor)RColor_RED; break;
	case 2:
	case 3: rcolor = (RColor)RColor_WHITE; break;
	case 4:
	case 5: rcolor = (RColor)RColor_GREEN; break;
	case 6:
	case 7: rcolor = (RColor)RColor_MAGENTA; break;
	case 8:
	case 9: rcolor = (RColor)RColor_YELLOW; break;
	case 10:
	case 11: rcolor = (RColor)RColor_CYAN; break;
	case 12:
	case 13: rcolor = (RColor)RColor_BLUE; break;
	case 14:
	case 15: rcolor = (RColor)RColor_GRAY; break;
	}
	if (r & 1) {
		rcolor.attr = R_CONS_ATTR_BOLD;
	}
	return rcolor;
}

R_API void r_cons_print_justify(RCons *cons, const char *str, int j, char c) {
	int i, o, len;
	for (o = i = len = 0; str[i]; i++, len++) {
		if (str[i] == '\n') {
			r_cons_memset (cons, ' ', j);
			if (c) {
				r_cons_memset (cons, c, 1);
				r_cons_memset (cons, ' ', 1);
			}
			r_cons_write (cons, str + o, len);
			if (str[o + len] == '\n') {
				r_cons_newline (cons);
			}
			o = i + 1;
			len = 0;
		}
	}
	if (len > 1) {
		r_cons_write (cons, str + o, len);
	}
}

R_API void r_cons_print_at(RCons *cons, const char *_str, int x, char y, int w, int h) {
	int i, o, len;
	int cols = 0;
	int rows = 0;
	if (x < 0 || y < 0) {
		int H, W = r_cons_get_size (cons, &H);
		if (x < 0) {
			x += W;
		}
		if (y < 0) {
			y += H;
		}
	}
	// TODO: what happens if w == 0 || h == 0?
	char *str = r_str_ansi_crop (_str, 0, 0, w + 1, h);
	r_cons_print (cons, R_CONS_CURSOR_SAVE);
	for (o = i = len = 0; str[i]; i++, len++) {
		if (w < 0 || rows >= h) {
			break;
		}
		if (str[i] == '\n') {
			r_cons_gotoxy (cons, x, y + rows);
			size_t ansilen = r_str_ansi_len (str + o);
			cols = R_MIN (w, ansilen);
			const char *end = r_str_ansi_chrn (str + o, cols);
			cols = end - (str + o);
			r_cons_write (cons, str + o, R_MIN (len, cols));
			o = i + 1;
			len = 0;
			rows++;
		}
	}
	if (len > 1) {
		r_cons_gotoxy (cons, x, y + rows);
		r_cons_write (cons, str + o, len);
	}
	r_cons_print (cons, Color_RESET);
	r_cons_print (cons, R_CONS_CURSOR_RESTORE);
	free (str);
}

R_API RCons *r_cons_global(RCons *c) {
	if (c) {
		cons_current_set (c);
		RConsTerminal *terminal = c->terminal;
		if (terminal) {
			r_th_lock_enter (&terminal->lock);
			terminal->foreground = c;
			r_th_lock_leave (&terminal->lock);
		}
	}
	return cons_current ();
}

R_API RCons *r_cons_singleton(void) {
	RCons *cons = cons_current ();
	if (!cons) {
		cons = r_cons_new ();
	}
	return cons;
}

R_API void r_cons_break_clear(RCons *cons) {
	RConsContext *ctx = cons->context;
	ctx->was_breaked = false;
	ctx->breaked = false;
}

static bool cons_context_break_push(RCons *cons, RConsContext *context, RConsBreak cb, void *user, bool sig) {
	if (!context || !context->break_stack) {
		return false;
	}
	const bool first = r_stack_is_empty (context->break_stack);
	RConsBreakStack *b = R_NEW0 (RConsBreakStack);
	b->event_interrupt = context->event_interrupt;
	b->event_interrupt_data = context->event_interrupt_data;
	if (!r_stack_push (context->break_stack, b)) {
		break_stack_free (b);
		return false;
	}
	if (first) {
		context->breaked = false;
#if R2__UNIX__
		if (!context->unbreakable && !cons->is_embedded) {
			if (sig && r_cons_context_is_main (cons, context)) {
				r_sys_signal (SIGINT, __break_signal);
			}
		}
#endif
	}
	context->event_interrupt = cb;
	context->event_interrupt_data = user;
	return true;
}

R_API void r_cons_context_break_push(RCons *cons, RConsContext *context, RConsBreak cb, void *user, bool sig) {
	cons_context_break_push (cons, context, cb, user, sig);
}

R_API void r_cons_context_break_pop(RCons *cons, RConsContext *context, bool sig) {
	if (!context || !context->break_stack) {
		return;
	}
	// restore old state
	RConsBreakStack *b = r_stack_pop (context->break_stack);
	if (b) {
		context->event_interrupt = b->event_interrupt;
		context->event_interrupt_data = b->event_interrupt_data;
		break_stack_free (b);
	} else {
		// there is not more elements in the stack
#if R2__UNIX__ && !__wasi__
		if (sig && !cons->is_embedded && r_cons_context_is_main (cons, context)) {
			if (!context->unbreakable) {
				r_sys_signal (SIGINT, SIG_IGN);
			}
		}
#endif
		context->was_breaked = context->breaked;
		context->breaked = false;
	}
}

R_API bool r_cons_is_interactive(RCons *cons) {
	return cons->context->is_interactive;
}

R_API bool r_cons_was_breaked(RCons *cons) {
	// Only clear an observed break so a concurrent SIGINT survives a negative poll.
	if (r_cons_is_breaked (cons) || cons->context->was_breaked) {
		r_cons_break_clear (cons);
		return true;
	}
	return false;
}

static inline bool cons_timeout_check_due(ut64 deadline) {
	ut64 now = 0;
#if defined(__linux__) && !R2_UEFI && defined(CLOCK_MONOTONIC_COARSE) && defined(CLOCK_MONOTONIC)
	struct timespec ts;
	if (!clock_gettime (CLOCK_MONOTONIC_COARSE, &ts)) {
		now = ts.tv_sec * R_USEC_PER_SEC + ts.tv_nsec / R_NSEC_PER_USEC;
	}
#endif
	// Allow for coarse clock lag by using the exact clock near expiration.
	return !now || now + 10 * R_USEC_PER_MSEC >= deadline;
}

R_API bool r_cons_is_breaked(RCons *cons) {
	RConsContext *C = cons->context;
	if (R_UNLIKELY (cons->cb_break)) {
		cons->cb_break (cons->user);
	}
	const ut64 deadline = cons->timeout;
	if (R_UNLIKELY (deadline) && cons_timeout_check_due (deadline)) {
		const ut64 now = r_time_now_mono ();
		if (now > deadline) {
			if (!cons->timeout_break) {
				R_LOG_INFO ("Timeout interruption after %"PFMT64u"s", (ut64)((now - deadline) / R_USEC_PER_SEC));
			}
			C->breaked = true;
			C->was_breaked = true;
			cons->timeout_break = true;
		}
	}
	if (R_UNLIKELY (C->breaked && !C->was_breaked)) {
		C->was_breaked = true;
	}
	if (cons->timeout_break && !cons->timeout_warned) {
		R_LOG_WARN ("Stopped because of timeout");
		C->breaked = true;
		C->was_breaked = true;
		cons->timeout_warned = true;
	}
	return R_UNLIKELY (C && C->breaked);
}

// UNUSED. but maybe fancy for visual magic imho
R_API void r_cons_line(RCons *cons, int x, int y, int x2, int y2, int ch) {
	char chstr[2] = { ch, 0 };
	int X, Y;
	for (X = x; X < x2; X++) {
		for (Y = y; Y < y2; Y++) {
			r_cons_gotoxy (cons, X, Y);
			r_cons_print (cons, chstr);
		}
	}
}

#ifdef __sun
	static inline void cfmakeraw (struct termios * tm) {
		tm->c_cflag &= ~ (CSIZE | PARENB);
		tm->c_cflag |= CS8;
		tm->c_iflag &= ~ (IMAXBEL | IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
		tm->c_oflag &= ~OPOST;
		tm->c_lflag &= ~ (ECHO | ECHONL | ICANON | ISIG | IEXTEN);
	}
#endif

R_API int r_cons_get_cur_line(void) {
	int curline = 0;
#if R2__WINDOWS__
	CONSOLE_SCREEN_BUFFER_INFO info;
	if (!GetConsoleScreenBufferInfo (GetStdHandle (STD_OUTPUT_HANDLE), &info)) {
		return 0;
	}
	curline = info.dwCursorPosition.Y - info.srWindow.Top;
#endif

#if R2__UNIX__ && !__wasi__
	char buf[8];
	struct termios save, raw;
	// flush the Arrow keys escape keys which was messing up the output
	fflush (stdout);
	(void)tcgetattr (0, &save);
	cfmakeraw (&raw);
	(void)tcsetattr (0, TCSANOW, &raw);
	if (isatty (fileno (stdin))) {
		if (WRITE_LIT (1, R_CONS_GET_CURSOR_POSITION)) {
			if (read (0, buf, sizeof (buf)) != sizeof (buf)) {
				if (isdigit ((ut8)buf[2])) {
					curline = (buf[2] - '0');
				}
				if (isdigit ((ut8)buf[3])) {
					curline = curline * 10 + (buf[3] - '0');
				}
			}
		}
	}
	(void)tcsetattr (0, TCSANOW, &save);
#endif
	return curline;
}

R_API void r_cons_break_timeout(RCons *cons, int timeout) {
	if (timeout > 0) {
		const ut64 now = r_time_now_mono ();
		const ut64 new_deadline = now + ((ut64)timeout * R_USEC_PER_SEC);
		if (cons->timeout) {
			if (cons->timeout_break || cons->timeout <= now) {
				return;
			}
			if (cons->timeout < new_deadline) {
				return;
			}
		}
		cons->timeout = new_deadline;
		cons->otimeout = timeout;
		cons->timeout_break = false;
		cons->timeout_warned = false;
	} else {
		cons->otimeout = 0;
		cons->timeout = 0;
		cons->timeout_break = false;
		cons->timeout_warned = false;
	}
}

R_API void r_cons_set_click(RCons *R_NONNULL cons, int x, int y) {
	R_RETURN_IF_FAIL (cons);
	cons->click_x = x;
	cons->click_y = y;
	cons->click_set = true;
	cons->mouse_event = true;
}

R_API bool r_cons_get_click(RCons *R_NONNULL cons, int *x, int *y) {
	R_RETURN_VAL_IF_FAIL (cons, false);
	if (x) {
		*x = cons->click_x;
	}
	if (y) {
		*y = cons->click_y;
	}
	bool set = cons->click_set;
	cons->click_set = false;
	return set;
}

R_API void r_cons_enable_highlight(RCons *cons, const bool enable) {
	cons->enable_highlight = enable;
}

R_API bool r_cons_enable_mouse(RCons *cons, const bool enable) {
	if (!cons->terminal) {
		return false;
	}
	bool enabled = cons->mouse;
#if R2__WINDOWS__
	HANDLE h = GetStdHandle (STD_INPUT_HANDLE);
	DWORD mode = 0;
	GetConsoleMode (h, &mode);
	mode |= ENABLE_EXTENDED_FLAGS;
	mode |= enable
		? (mode | ENABLE_MOUSE_INPUT) & ~ENABLE_QUICK_EDIT_MODE
		: (mode & ~ENABLE_MOUSE_INPUT) | ENABLE_QUICK_EDIT_MODE;
	if (SetConsoleMode (h, mode)) {
		cons->mouse = enable;
	}
#else
	// the line editor restores the mouse state on every line it reads: only
	// a change is written, or each command printed escapes into pipes and logs
	if (cons->vtmode == 2 && enable != cons->mouse) {
		// 1002 reports motion events while a button is pressed (click+drag)
		const char *click = enable
			? (cons->drag_enabled? "\x1b[?1000;1002;1006h": "\x1b[?1000;1006h")
			: "\x1b[?1000;1002;1006;1015l";
		const size_t click_len = strlen (click);
		if (write (2, click, click_len) != click_len) {
			enabled = false;
		} else {
			cons->mouse = enable;
		}
	}
#endif
	return enabled;
}

R_API void r_cons_fill_line(RCons *cons) {
	char white[1024];
	int cols = cons->columns - 1;
	if (cols < 1) {
		return;
	}
	char *p = (cols >= sizeof (white))? malloc (cols + 1): white;
	if (p) {
		memset (p, ' ', cols);
		p[cols] = 0;
		r_cons_print (cons, p);
		if (white != p) {
			free (p);
		}
	}
}

R_API void r_cons_filter(RCons *cons) {
	RConsContext *ctx = cons->context;
	/* grep */
	if (ctx->filter || ctx->grep.tokens_used || (ctx->grep.strings && r_list_length (ctx->grep.strings) > 0) || ctx->grep.less || ctx->grep.json) {
		(void)r_cons_grepbuf (cons);
		ctx->filter = false;
	}
	/* html */
	if (ctx->is_html) {
		char *input = r_str_ndup (ctx->buffer, ctx->buffer_len);
		char *res = r_str_html_strip (input, NULL);
		if (res) {
			cons_buffer_set (ctx, res);
		}
		free (input);
	}
	if (ctx->tmp_html) {
		ctx->is_html = ctx->was_html;
		ctx->tmp_html = false;
		ctx->was_html = false;
	}
}

R_API void r_cons_context_break(RConsContext *context) {
	if (R_LIKELY (context)) {
		context->breaked = true;
		context->was_breaked = true;
		if (context->event_interrupt) {
			context->event_interrupt (context->event_interrupt_data);
		}
	}
}

static bool lastMatters(RConsContext *C) {
	if (!C->lastEnabled) {
		return false;
	}
	return (C->buffer_len > 0 &&
		(C->lastEnabled && !C->filter && r_list_empty (C->grep.strings)) && !C->grep.tokens_used && !C->grep.less && !C->grep.json && !C->is_html);
}

R_API void r_cons_flush(RCons *cons) {
	r_th_lock_enter (cons->lock);
	RConsContext *ctx = cons->context;
	const char *tee = cons->teefile;
	if (ctx->noflush) {
		goto beach;
	}
	if (cons->null) {
		r_cons_reset (cons);
		goto beach;
	}
	// large plain writes hand their buffer over as the last output instead of copying it
	bool move_last = false;
	if (lastMatters (ctx)) {
#if !__wasi__
		move_last = ctx->buffer_len >= R_CONS_MOVE_LAST && R_STR_ISEMPTY (cons->highlight)
			&& !(r_cons_is_interactive (cons) && cons->fdout == 1);
#endif
		if (!move_last) {
			// snapshot of the output
			if (ctx->buffer_len > ctx->lastLength) {
				free (ctx->lastOutput);
				ctx->lastOutput = malloc (ctx->buffer_len + 1);
			}
			ctx->lastLength = ctx->buffer_len;
			memcpy (ctx->lastOutput, ctx->buffer, ctx->buffer_len);
		}
	} else {
		ctx->lastMode = false;
	}
	r_cons_filter (cons);
	if (!ctx->buffer || ctx->buffer_len < 1) {
		r_cons_reset (cons);
		goto beach;
	}
	if (r_cons_is_interactive (cons) && cons->fdout == 1) {
		/* Use a pager if the output doesn't fit on the terminal window. */
		if (ctx->pageable && R_STR_ISNOTEMPTY (cons->pager) && ctx->buffer_len > 0 && r_str_char_count (ctx->buffer, '\n') >= cons->rows) {
			ctx->buffer[ctx->buffer_len - 1] = 0;
			if (!strcmp (cons->pager, "..")) {
				ctx->pageable = false;
				r_cons_less_str (cons, ctx->buffer, NULL);
				r_cons_reset (cons);
				goto beach;
			}
			r_cons_set_raw (cons, false);
			r_sys_cmd_str_full (cons->pager, ctx->buffer, -1, NULL, NULL, NULL);
			r_cons_reset (cons);
		} else if (cons->maxpage > 0 && ctx->buffer_len > cons->maxpage) {
			unsigned int lines = count_output_lines (ctx->buffer, ctx->buffer_len);
			if (lines > 0 && !r_cons_yesno (cons, 'n', "Do you want to print %u lines? (y/N)", lines)) {
				r_cons_reset (cons);
				goto beach;
			}
			// fix | more | less problem
			r_cons_set_raw (cons, true);
		}
	}
	if (R_STR_ISNOTEMPTY (tee)) {
		FILE *d = r_sandbox_fopen (tee, "a+");
		if (d) {
			if (ctx->buffer_len != fwrite (ctx->buffer, 1, ctx->buffer_len, d)) {
				R_LOG_ERROR ("r_cons_flush: fwrite: error (%s)", tee);
			}
			fclose (d);
		} else {
			R_LOG_ERROR ("Cannot write on '%s'", tee);
		}
	}
#if __wasi__
	// TODO: this is a workaround, needs further investigation and wasm testsuite before removing this code
	if (cons->wasm_redirect_file) {
		bool res = r_file_dump (cons->wasm_redirect_file, (const ut8 *)ctx->buffer, ctx->buffer_len, cons->wasm_redirect_append);
		if (!res) {
			R_LOG_ERROR ("r_cons_flush: r_file_dump: error (%s)", cons->wasm_redirect_file);
		}
		R_FREE (cons->wasm_redirect_file);
		r_cons_reset (cons);
		goto beach;
	}
#endif
	r_cons_highlight (cons, cons->highlight);

	if (r_cons_is_interactive (cons) && !r_sandbox_enable (false)) {
		if (cons->linesleep > 0 && cons->linesleep < 1000) {
			size_t i = 0;
			int pagesize = R_MAX (1, cons->pagesize);
			char *ptr = ctx->buffer;
			char *nl = strchr (ptr, '\n');
			size_t len = ctx->buffer_len;
			ctx->buffer[ctx->buffer_len] = 0;
			r_cons_break_push (cons, NULL, NULL);
			while (nl && !r_cons_is_breaked (cons)) {
				__cons_write (cons, ptr, nl - ptr + 1);
				if (cons->linesleep && ! (i % pagesize)) {
					r_sys_usleep (cons->linesleep * 1000);
				}
				ptr = nl + 1;
				nl = strchr (ptr, '\n');
				i++;
			}
			__cons_write (cons, ptr, ctx->buffer + len - ptr);
			r_cons_break_pop (cons);
		} else {
			__cons_write (cons, ctx->buffer, ctx->buffer_len);
		}
	} else {
		__cons_write (cons, ctx->buffer, ctx->buffer_len);
	}
	if (move_last) {
		free (ctx->lastOutput);
		char *last = realloc (ctx->buffer, ctx->buffer_len + 1);
		ctx->lastOutput = last? last: ctx->buffer;
		ctx->lastLength = ctx->buffer_len;
		ctx->buffer = NULL;
		ctx->buffer_sz = 0;
	}

	r_cons_reset (cons);
	if (ctx->tmp_html) {
		ctx->is_html = ctx->was_html;
		ctx->tmp_html = false;
		ctx->was_html = false;
	}
beach:
	r_th_lock_leave (cons->lock);
}

R_API bool r_cons_is_windows(void) {
#if R2__WINDOWS__
	return true;
#else
	char *e = r_sys_getenv ("WSL_INTEROP");
	bool res = R_STR_ISNOTEMPTY (e);
	free (e);
	return res;
#endif
}

// check if the given file descriptor is attached to a terminal
// use 0 for stdin (interactivity, keys, prompts) and 1 for stdout (colors, ansi)
R_API bool r_cons_isatty(int fd) {
#if R2_WASM_BROWSER
	/* browsers expose a single terminal stream */
	(void)fd;
	extern int r2_js_is_tty (void) __attribute__((import_module ("r2"), import_name ("is_tty")));
	if ((void *)r2_js_is_tty != NULL) {
		return r2_js_is_tty () != 0;
	}
	/* Fallback to false if import not available */
	return false;
#elif R2__UNIX__ && !defined(__wasi__)
	return isatty (fd);
#elif R2__WINDOWS__
	HANDLE h = INVALID_HANDLE_VALUE;
	switch (fd) {
	case 0:
		h = GetStdHandle (STD_INPUT_HANDLE);
		break;
	case 2:
		h = GetStdHandle (STD_ERROR_HANDLE);
		break;
	case 1:
		h = GetStdHandle (STD_OUTPUT_HANDLE);
		break;
	default:
		return false;
	}
	DWORD mode;
	return h && h != INVALID_HANDLE_VALUE && GetConsoleMode (h, &mode);
#else
	/* non-UNIX do not have ttys */
	(void)fd;
	return false;
#endif
}

R_API void r_cons_invert(RCons *cons, int set, int color) {
	r_cons_print (cons, R_CONS_INVERT (set, color));
}

#if R2__WINDOWS__
static int win_xterm_get_cur_pos(RCons *cons, int *xpos) {
	int ypos = 0;
	if (!WRITE_LIT (cons->fdout, R_CONS_GET_CURSOR_POSITION)) {
		return 0;
	}
	int ch;
	char pos[16];
	size_t i;
	bool is_reply;
	do {
		is_reply = true;
		ch = r_cons_readchar (cons);
		if (ch != 0x1b) {
			while ((ch = r_cons_readchar_timeout (cons, 25))) {
				if (ch < 1) {
					return 0;
				}
				if (ch == 0x1b) {
					break;
				}
			}
		}
		(void)r_cons_readchar (cons);
		for (i = 0; i < R_ARRAY_SIZE (pos) - 1; i++) {
			ch = r_cons_readchar (cons);
			if ((!i && !isdigit (ch)) || // dumps arrow keys etc.
				(i == 1 && ch == '~')) { // dumps PgUp, PgDn etc.
				is_reply = false;
				break;
			}
			if (ch == ';') {
				pos[i] = 0;
				break;
			}
			pos[i] = ch;
		}
	} while (!is_reply);
	pos[R_ARRAY_SIZE (pos) - 1] = 0;
	ypos = atoi (pos);
	for (i = 0; i < R_ARRAY_SIZE (pos) - 1; i++) {
		if ((ch = r_cons_readchar (cons)) == 'R') {
			pos[i] = 0;
			break;
		}
		pos[i] = ch;
	}
	pos[R_ARRAY_SIZE (pos) - 1] = 0;
	*xpos = atoi (pos);

	return ypos;
}

static bool w32_xterm_get_size(RCons *cons) {
	if (!WRITE_LIT (cons->fdout, R_CONS_CURSOR_SAVE)) {
		return false;
	}
	if (!WRITE_LIT (cons->fdout, "\x1b[999;999H")) {
		return false;
	}
	int columns;
	int rows = win_xterm_get_cur_pos (cons, &columns);
	if (rows) {
		cons->rows = rows;
		cons->columns = columns;
	} // otherwise reuse previous values
	return WRITE_LIT (cons->fdout, R_CONS_CURSOR_RESTORE);
}
#endif

// This function will never return rows or cols lower than 0
R_API int r_cons_get_size(RCons *cons, int *R_NULLABLE rows) {
	R_RETURN_VAL_IF_FAIL (cons, 0);
	bool pick_defaults = false;
#if R2__WINDOWS__
	CONSOLE_SCREEN_BUFFER_INFO csbi;
	bool ret = GetConsoleScreenBufferInfo (GetStdHandle (STD_OUTPUT_HANDLE), &csbi);
	if (ret) {
		cons->columns = csbi.srWindow.Right - csbi.srWindow.Left + 1;
		cons->rows = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
	} else {
		if (cons->term_xterm) {
			ret = w32_xterm_get_size (cons);
		}
		if (!ret || (cons->columns == -1 && cons->rows == 0)) {
			pick_defaults = true;
		}
	}
#elif R2__UNIX__ && !__wasi__
	struct winsize win = { 0 };
	if (isatty (0) && !ioctl (0, TIOCGWINSZ, &win)) {
		if ((!win.ws_col) || (!win.ws_row)) {
			char ttybuf[64];
			const char *tty = NULL;
			if (isatty (1)) {
				if (!ttyname_r (1, ttybuf, sizeof (ttybuf))) {
					tty = ttybuf;
				}
			}
			int fd = open (r_str_get_fail (tty, "/dev/tty"), O_RDONLY);
			if (fd != -1) {
				int ret = ioctl (fd, TIOCGWINSZ, &win);
				if (ret || !win.ws_col || !win.ws_row) {
					pick_defaults = true;
				}
				close (fd);
			}
		}
		if (!pick_defaults) {
			cons->columns = win.ws_col;
			cons->rows = win.ws_row;
		}
	} else {
		pick_defaults = true;
	}
#endif
	if (pick_defaults || cons->columns < 1 || cons->rows < 1) {
		char *cols = r_sys_getenv ("COLUMNS");
		cons->columns = cols? atoi (cols): 80;
		free (cols);
		char *rows = r_sys_getenv ("ROWS");
		cons->rows = rows? atoi (rows): 23;
		free (rows);
	}
#if SIMULATE_ADB_SHELL
	cons->rows = 0;
	cons->columns = 0;
#else
	if (cons->rows < 0) {
		cons->rows = 0;
	}
	if (cons->columns < 0) {
		cons->columns = 0;
	}
#endif
	if (cons->force_columns) {
		cons->columns = cons->force_columns;
	}
	if (cons->force_rows) {
		cons->rows = cons->force_rows;
	}
	if (cons->fix_columns) {
		cons->columns += cons->fix_columns;
	}
	if (cons->fix_rows) {
		cons->rows += cons->fix_rows;
	}
	if (cons->rows < 0) {
		cons->rows = 0;
	}
	if (rows) {
		*rows = cons->rows;
	}
	cons->rows = R_MAX (0, cons->rows);
	return R_MAX (0, cons->columns);
}

#if 0
Enable/Disable scrolling in terminal:
FMI: cd libr/cons/t ; make ti ; ./ti
smcup: disable terminal scrolling(fullscreen mode)
rmcup: enable terminal scrolling(normal mode)
#endif
R_API bool r_cons_set_cup(bool enable) {
#if R2__UNIX__
	const char *code = enable
		? "\x1b[?1049h"
		"\x1b"
		"7\x1b[?47h"
		: "\x1b[?1049l"
		"\x1b[?47l"
		"\x1b"
		"8";
	const size_t code_len = strlen (code);
	if (write (2, code, code_len) != code_len) {
		return false;
	}
	fflush (stdout);
#elif R2__WINDOWS__
	RCons *cons = cons_current ();
	if (cons && cons->vtmode) {
		if (enable) {
			const char *code = enable // xterm + xterm-color
				? "\x1b[?1049h\x1b"
				"7\x1b[?47h"
				: "\x1b[?1049l\x1b[?47l"
				"\x1b"
				"8";
			const size_t code_len = strlen (code);
			if (write (2, code, code_len) != code_len) {
				return false;
			}
		}
		fflush (stdout);
	}
#endif
	return true;
}

/* swap color from foreground to background, returned value must be freed */
R_API char *r_cons_swap_ground(const char *col) {
	if (!col) {
		return NULL;
	}
	if (r_str_startswith (col, "\x1b[48;5;")) { // BG
		return r_str_newf ("\x1b[38;5;%s", col + 7);
	}
	if (r_str_startswith (col, "\x1b[38;5;")) { // FG
		return r_str_newf ("\x1b[48;5;%s", col + 7);
	}
	if (r_str_startswith (col, "\x1b[4")) { // ISBG
		return r_str_newf ("\x1b[3%s", col + 3);
	}
	if (r_str_startswith (col, "\x1b[3")) { // ISFG
		return r_str_newf ("\x1b[4%s", col + 3);
	}
	return strdup (col);
}

static void mygrep(RCons *cons, const char *grep) {
	r_cons_grep_expression (cons, grep);
	r_cons_grepbuf (cons);
}

R_API void r_cons_bind(RCons *cons, RConsBind *bind) {
	R_RETURN_IF_FAIL (cons && bind);
	bind->cons = cons;
	bind->get_size = r_cons_get_size;
	bind->get_cursor = r_cons_get_cursor;
	bind->cb_printf = r_cons_printf;
	bind->cb_write = r_cons_write;
	bind->cb_flush = r_cons_flush;
	bind->cb_grep = mygrep;
	bind->is_breaked = r_cons_is_breaked;
}

#if WITH_STATIC_THEMES
#include "d_themes.inc.c"

R_API const RConsTheme *r_cons_themes(void) {
	return (const RConsTheme *)d_themes;
}

#else
R_API const RConsTheme *r_cons_themes(void) {
	return NULL;
}
#endif

R_API void r_cons_set_utf8(RCons *cons, bool b) {
	cons->use_utf8 = b;
#if R2__WINDOWS__
	if (b) {
		if (IsValidCodePage (CP_UTF8)) {
			if (!SetConsoleOutputCP (CP_UTF8)) {
				r_sys_perror ("r_cons_set_utf8");
			}
#if UNICODE
			UINT inCP = CP_UTF8;
#else
			UINT inCP = GetACP ();
#endif
			if (!SetConsoleCP (inCP)) {
				r_sys_perror ("r_cons_set_utf8");
			}
		} else {
			R_LOG_WARN ("UTF-8 Codepage not installed");
		}
	} else {
		UINT acp = GetACP ();
		if (!SetConsoleCP (acp) || !SetConsoleOutputCP (acp)) {
			r_sys_perror ("r_cons_set_utf8");
		}
	}
#endif
}

static int kons_chop(RCons *cons, int len) {
	RConsContext *ctx = cons->context;
	if (ctx->buffer_limit > 0) {
		if (ctx->buffer_len + len >= ctx->buffer_limit) {
			if (ctx->buffer_len >= ctx->buffer_limit) {
				ctx->breaked = true;
				return 0;
			}
			return ctx->buffer_limit - ctx->buffer_len;
		}
	}
	return len;
}

R_API void r_cons_memset(RCons *cons, char ch, int len) {
	R_RETURN_IF_FAIL (cons && len > 0);
	RConsContext *C = cons->context;
	if (C->breaked) {
		return;
	}
	if (!cons->null && len > 0) {
		if ((len = kons_chop (cons, len)) < 1) {
			return;
		}
		if (cons_palloc (cons, len + 1)) {
			memset (C->buffer + C->buffer_len, ch, len);
			C->buffer_len += len;
			C->buffer[C->buffer_len] = 0;
		}
	}
}

#define SIXTEEN_MEGS (1024 * 1024 * 16)

R_API bool r_cons_write(RCons *cons, const void *data, size_t len) {
	R_RETURN_VAL_IF_FAIL (data && len > 0, false);
	const char *str = data;
	RConsContext *ctx = cons->context;
	if (ctx->breaked) {
		return false;
	}
	if (cons->echo && write (2, str, len) != (int)len) {
		return false;
	}
	const bool brk = cons->break_word && r_mem_mem ((const ut8 *)str, len, (const ut8 *)cons->break_word, cons->break_word_len);
	bool ret = true;
	if (!cons->null) {
		R_CRITICAL_ENTER (cons);
		// str may point into the buffer that cons_palloc reallocates
		const size_t off = (uintptr_t)str - (uintptr_t)ctx->buffer;
		const bool inbuf = ctx->buffer && off < ctx->buffer_len;
		size_t done = 0;
		while (done < len) {
			const int want = R_MIN (SIXTEEN_MEGS, len - done);
			const int n = kons_chop (cons, want);
			if (n < 1 || !cons_palloc (cons, n + 1)) {
				ret = false;
				break;
			}
			const char *src = inbuf? ctx->buffer + off: str;
			memmove (ctx->buffer + ctx->buffer_len, src + done, n);
			ctx->buffer_len += n;
			ctx->buffer[ctx->buffer_len] = 0;
			if (n < want) {
				break;
			}
			done += n;
		}
		R_CRITICAL_LEAVE (cons);
	}
	if (ctx->flush) {
		r_cons_flush (cons);
	}
	if (brk) {
		ctx->breaked = true;
	}
	return ret;
}

R_API void r_cons_mark(RCons *cons, ut64 addr, const char *name) {
	RConsMark *mark = R_NEW0 (RConsMark);
	RConsContext *ctx = cons->context;
	mark->addr = addr;
	int row = 0, col = r_cons_get_cursor (cons, &row);
	mark->name = r_str_constpool_get (&ctx->constpool, name);
	mark->pos = ctx->buffer_len;
	mark->col = col;
	mark->row = row;
	r_list_append (ctx->marks, mark);
}

R_API RConsMark *r_cons_mark_at(RCons *cons, ut64 addr, const char *name) {
	RConsContext *C = cons->context;
	RListIter *iter;
	RConsMark *mark;
	r_list_foreach (C->marks, iter, mark) {
		if (R_STR_ISNOTEMPTY (name)) {
			if (!mark->name || strcmp (mark->name, name)) {
				continue;
			}
			return mark;
		}
		if (addr != UT64_MAX && mark->addr == addr) {
			return mark;
		}
	}
	return NULL;
}

R_API void r_cons_breakword(RCons *cons, const char *R_NULLABLE s) {
	free (cons->break_word);
	if (s) {
		cons->break_word = strdup (s);
		cons->break_word_len = strlen (s);
	} else {
		cons->break_word = NULL;
		cons->break_word_len = 0;
	}
}

R_API void r_cons_clear_buffer(RCons *cons) {
	if (cons->vtmode) {
		// not implemented or ignored by most terminals out there...
		if (write (1, "\x1b"
			"c\x1b[3J",
			6) != 6) {
			cons->context->breaked = true;
		}
	}
}

R_API void r_cons_set_raw(RCons *cons, bool is_raw) {
	RConsTerminal *terminal = cons->terminal;
	if (!terminal) {
		return;
	}
	r_th_lock_enter (&terminal->lock);
	bool unchanged = is_raw && terminal->raw_owner == cons;
#if R2__WINDOWS__
	unchanged &= terminal->raw_mode == cons->term_raw && terminal->raw_xterm == cons->term_xterm;
#endif
	if (unchanged) {
		terminal->foreground = cons;
		r_th_lock_leave (&terminal->lock);
		return;
	}
	terminal->raw_owner = NULL;
#if R2_WASM_BROWSER
	/* Notify JS side about terminal mode change */
	extern void r2_js_set_raw_mode (int raw) __attribute__((import_module ("r2"), import_name ("set_raw_mode")));
	if ((void *)r2_js_set_raw_mode != NULL) {
		r2_js_set_raw_mode (is_raw? 1: 0);
	}
#elif R2__UNIX__ && !defined(__wasi__)
	struct termios *term_mode;
	if (is_raw) {
		cons->term_raw.c_lflag &= ~ (ECHO | ECHONL | ICANON | ISIG | IEXTEN);
		term_mode = &cons->term_raw;
	} else {
		term_mode = &cons->term_buf;
	}
	if (tcsetattr (0, TCSANOW, term_mode) == -1) {
		r_th_lock_leave (&terminal->lock);
		return;
	}
#elif R2__WINDOWS__
	if (cons->term_xterm) {
		char *stty = r_file_path ("stty");
		if (!stty || *stty == 's') {
			cons->term_xterm = false;
		}
		free (stty);
	}
	if (cons->term_xterm) {
		const char *cmd = is_raw
			? "stty raw -echo"
			: "stty raw echo";
		if (r_sandbox_system (cmd, 1)) {
			r_th_lock_leave (&terminal->lock);
			return;
		}
	} else {
		if (!SetConsoleMode (terminal->input, is_raw? cons->term_raw: cons->term_buf)) {
			r_th_lock_leave (&terminal->lock);
			return;
		}
	}
	terminal->raw_mode = cons->term_raw;
	terminal->raw_xterm = cons->term_xterm;
#elif !__wasi__
#warning No raw console supported for this platform
#endif
	terminal->foreground = cons;
	terminal->raw_owner = is_raw? cons: NULL;
	r_th_lock_leave (&terminal->lock);
}

R_API void r_cons_newline(RCons *cons) {
	if (!cons->null) {
		r_cons_print (cons, "\n");
	}
}

R_API void r_cons_printf_list(RCons *cons, const char *format, va_list ap) {
	va_list ap2, ap3;

	va_copy (ap2, ap);
	va_copy (ap3, ap);
	if (cons->null || !format) {
		va_end (ap2);
		va_end (ap3);
		return;
	}
	r_th_lock_enter (cons->lock);
	if (strchr (format, '%')) {
		if (cons_palloc (cons, MOAR + strlen (format) * 20)) {
			bool need_retry = true;
			while (need_retry) {
				need_retry = false;
				size_t left = cons->context->buffer_sz - cons->context->buffer_len;
				size_t written = vsnprintf (cons->context->buffer + cons->context->buffer_len, left, format, ap3);
				if (written >= left) {
					if (cons_palloc (cons, written + 1)) {
						va_end (ap3);
						va_copy (ap3, ap2);
						need_retry = true; // Retry with larger buffer
					} else {
						// Allocation failed, use available space
						size_t added = (left > 0)? left - 1: 0;
						cons->context->buffer_len += added;
						cons->context->breaked = true; // Indicate truncation
					}
				} else {
					cons->context->buffer_len += written;
				}
			}
		} else {
			cons->context->breaked = true; // Initial allocation failed
		}
	} else {
		r_cons_print (cons, format);
	}
	r_th_lock_leave (cons->lock);
	va_end (ap2);
	va_end (ap3);
}

R_API void r_cons_println(RCons *cons, const char *str) {
	r_cons_print (cons, str);
	r_cons_newline (cons);
}

R_API void r_cons_column(RCons *cons, int c) {
	RConsContext *ctx = cons->context;
	char *b = malloc (ctx->buffer_len + 1);
	if (!b) {
		return;
	}
	memcpy (b, ctx->buffer, ctx->buffer_len);
	b[ctx->buffer_len] = 0;
	r_cons_reset (cons);
	// align current buffer N chars right
	r_cons_print_justify (cons, b, c, 0);
	free (b);
	r_cons_gotoxy (cons, 0, 0);
}

R_API void r_cons_gotoxy(RCons *cons, int x, int y) {
#if R2__WINDOWS__
	r_cons_win_gotoxy (cons, 1, x, y);
#else
	r_cons_printf (cons, "\x1b[%d;%dH", y, x);
#endif
}

R_API void r_cons_reset(RCons *cons) {
	RConsContext *c = cons->context;
	if (c->buffer) {
		c->buffer[0] = '\0';
	}
	c->buffer_len = 0;
	cons->lines = 0;
	cons->lastline = c->buffer;
	cons_grep_reset (&c->grep);
	c->pageable = true;
}

R_API void r_cons_reset_colors(RCons *cons) {
	r_cons_print (cons, Color_RESET_BG Color_RESET);
}

R_API bool r_cons_reset_terminal(RCons *cons) {
	R_RETURN_VAL_IF_FAIL (cons && cons->context, false);
#if R2__WINDOWS__
	if (!cons->vtmode) {
		r_cons_win_clear (cons);
		r_cons_show_cursor (cons, true);
		return true;
	}
#endif
	int fd = cons->fdout > 0? cons->fdout: 1;
	size_t len = strlen (Color_RESET_TERMINAL);
	if (write (fd, Color_RESET_TERMINAL, len) != (int)len) {
		cons->context->breaked = true;
		return false;
	}
	return true;
}

static void r_cons_context_free_internal(RConsContext *ctx) {
	r_cons_context_pal_free (ctx);
	r_stack_free (ctx->break_stack);
	r_str_constpool_fini (&ctx->constpool);
	r_list_free (ctx->marks);
	r_list_free (ctx->grep.strings);
	free (ctx->grep.str);
	free (ctx->grep.json_path);
	r_list_free (ctx->sorted_lines);
	r_list_free (ctx->unsorted_lines);
	free (ctx->buffer);
	free (ctx->lastOutput);
	free (ctx);
}

R_API RConsContext *r_cons_context_clone(RConsContext *ctx) {
	R_RETURN_VAL_IF_FAIL (ctx, NULL);
	RConsContext *c = r_mem_dup (ctx, sizeof (RConsContext));
	if (!c) {
		return NULL;
	}
	r_ref_init (c, r_cons_context_free_internal);
	init_cons_capture (c);
	if (ctx->lastOutput) {
		c->lastOutput = ctx->lastLength? malloc (ctx->lastLength): NULL;
		if (c->lastOutput) {
			memcpy (c->lastOutput, ctx->lastOutput, ctx->lastLength);
		}
		c->lastLength = c->lastOutput? ctx->lastLength: 0;
	}
	c->noflush = true;
	c->pal_dirty = false;
	c->pal.rainbow = NULL;
	c->pal.rainbow_sz = 0;
	pal_clone (c);
	return c;
}

R_API RCons *r_cons_new_child(RCons *parent) {
	R_RETURN_VAL_IF_FAIL (parent && parent->context, NULL);
	r_th_lock_enter (parent->lock);
	RConsContext *context = r_cons_context_clone (parent->context);
	RCons *child = context? cons_new (context): NULL;
	if (child) {
		memcpy (&child->rows, &parent->rows, R_CONS_CHILD_SETTINGS_SIZE);
		child->is_embedded = true;
	}
	r_th_lock_leave (parent->lock);
	return child;
}

R_API bool r_cons_context_is_main(RCons *cons, RConsContext *ctx) {
	R_RETURN_VAL_IF_FAIL (cons && ctx, false);
	if (r_list_length (cons->ctx_stack) == 0) {
		return true;
	}
	// The bottom frame's parent is the main context.
	ConsCtxFrame *first_frame = r_list_get_n (cons->ctx_stack, 0);
	return ctx == first_frame->parent;
}

R_API void r_cons_break_end(RCons *cons) {
	RConsContext *C = cons->context;
	C->breaked = false;
	cons->timeout = 0;
#if R2__UNIX__ && !__wasi__
	if (!C->unbreakable && !cons->is_embedded) {
		r_sys_signal (SIGINT, SIG_IGN);
	}
#endif
	if (!r_stack_is_empty (C->break_stack)) {
		// recreate another a new break stack
		r_stack_free (C->break_stack);
		C->break_stack = r_stack_newf (6, break_stack_free);
		C->event_interrupt_data = NULL;
		C->event_interrupt = NULL;
	}
}

R_API void r_cons_break_push(RCons *cons, RConsBreak cb, void *user) {
	r_th_lock_enter (cons->lock);
	RConsContext *ctx = cons->context;
	r_cons_context_break_push (cons, ctx, cb, user, true);
	r_th_lock_leave (cons->lock);
}

R_API void r_cons_break_pop(RCons *cons) {
	r_th_lock_enter (cons->lock);
	RConsContext *ctx = cons->context;
	// Preserve the active deadline while unwinding nested break scopes.
	const bool has_outer_break = ctx->break_stack && r_stack_size (ctx->break_stack) > 1;
	if (!has_outer_break) {
		cons->timeout = 0;
	}
	r_cons_context_break_pop (cons, ctx, true);
	r_th_lock_leave (cons->lock);
}

static bool cons_break_bind_begin(void *user) {
	RCons *cons = user;
	r_th_lock_enter (cons->lock);
	RConsContext *ctx = cons->context;
	const bool ok = cons_context_break_push (cons, ctx, ctx->event_interrupt, ctx->event_interrupt_data, true);
	r_th_lock_leave (cons->lock);
	return ok;
}

static bool cons_break_bind_check(void *user) {
	return r_cons_is_breaked (user);
}

static void cons_break_bind_end(void *user) {
	r_cons_break_pop (user);
}

R_API RBreakBind r_cons_break_bind(RCons *cons) {
	R_RETURN_VAL_IF_FAIL (cons, ((RBreakBind){0}));
	return (RBreakBind) {
		.user = cons,
		.begin = cons_break_bind_begin,
		.check = cons_break_bind_check,
		.end = cons_break_bind_end,
	};
}

R_API void *r_cons_sleep_begin(RCons *cons) {
	R_CRITICAL_ENTER (cons);
	if (cons->cb_sleep_begin) {
		return cons->cb_sleep_begin (cons->user);
	}
	return NULL;
}

R_API void r_cons_sleep_end(RCons *cons, void *user) {
	if (cons->cb_sleep_end) {
		cons->cb_sleep_end (cons->user, user);
	}
	R_CRITICAL_LEAVE (cons);
}

R_API void r_cons_trim(RCons *cons) {
	RConsContext *c = cons->context;
	while (c->buffer_len > 0) {
		char ch = c->buffer[c->buffer_len - 1];
		if (ch != '\n' && !IS_WHITESPACE (ch)) {
			break;
		}
		c->buffer_len--;
	}
}

R_API bool r_cons_drop(RCons *cons, int n) {
	RConsContext *c = cons->context;
	if (n > c->buffer_len) {
		c->buffer_len = 0;
		return false;
	}
	c->buffer_len -= n;
	return true;
}

R_API void r_cons_push(RCons *cons) {
	r_th_lock_enter (cons->lock);
	RConsContext *nc = r_cons_context_clone (cons->context);
	ConsCtxFrame *frame = R_NEW0 (ConsCtxFrame);
	frame->tid = r_th_self ();
	frame->parent = cons->context;
	frame->child = nc;
	r_list_push (cons->ctx_stack, frame);
	cons->context = nc;
	// global hacks
	RCons *Gcons = r_cons_singleton ();
	if (cons == Gcons) {
		Gcons->context = nc;
	}
	cons->lines = 0;
	cons->lastline = NULL;
	r_th_lock_leave (cons->lock);
}

// Restore one context stack frame; cons->lock must be held.
static void cons_pop_frame(RCons *cons, RListIter *iter) {
	ConsCtxFrame *frame = iter->data;
	ConsCtxFrame *above = iter->n? iter->n->data: NULL;
	RConsContext *child = frame->child;
	RConsContext *parent = frame->parent;
	// Propagate child presentation changes before freeing it.
	const bool mode_changed = parent->color_mode != child->color_mode;
	if (child->pal_dirty) {
		memcpy (&parent->cpal, &child->cpal, sizeof (parent->cpal));
		parent->pal_dirty = true;
		r_cons_context_rainbow_free (parent);
	}
	if ((mode_changed || child->pal_dirty) && !parent->pal_batch) {
		if (parent->pal.rainbow && !child->pal.rainbow) {
			child->pal.rainbow = parent->pal.rainbow;
			child->pal.rainbow_sz = parent->pal.rainbow_sz;
			parent->pal.rainbow = NULL;
			parent->pal.rainbow_sz = 0;
		}
		RConsPrintablePalette previous = parent->pal;
		parent->pal = child->pal;
		child->pal = previous;
	} else if (mode_changed) {
		parent->pal_dirty = true;
	}
	parent->color_mode = child->color_mode;
	if (above && above->parent == child) {
		// Hand parent to the frame that was pushed above this child.
		above->parent = parent;
	} else if (cons->context == child) {
		cons->context = parent;
		// global hacks
		RCons *Gcons = r_cons_singleton ();
		if (cons == Gcons) {
			Gcons->context = parent;
		}
	} else {
		// Unbalanced push/pop pairing; do not leak the parent
		R_LOG_WARN ("Unbalanced cons context pop");
		r_unref (parent);
	}
	r_unref (child);
	r_list_split_iter (cons->ctx_stack, iter);
	free (iter);
	free (frame);
}

R_API bool r_cons_pop(RCons *cons) {
	r_th_lock_enter (cons->lock);
	if (r_list_empty (cons->ctx_stack)) {
		r_th_lock_leave (cons->lock);
		R_LOG_INFO ("Nothing to pop");
		return false;
	}
	// Prefer this thread's top frame so concurrent captures cannot free each other.
	const R_TH_TID self = r_th_self ();
	RListIter *iter = cons->ctx_stack->tail;
	while (iter) {
		ConsCtxFrame *frame = iter->data;
		if (r_th_tid_equal (frame->tid, self)) {
			break;
		}
		iter = iter->p;
	}
	if (!iter) {
		// Fall back to the stack top during teardown.
		iter = cons->ctx_stack->tail;
	}
	cons_pop_frame (cons, iter);
	r_th_lock_leave (cons->lock);
	return true;
}

R_API void r_cons_echo(RCons *cons, const char *msg) {
	if (msg) {
		if (cons->echodata) {
			r_strbuf_append (cons->echodata, msg);
			r_strbuf_append_n (cons->echodata, "\n", 1);
		} else {
			cons->echodata = r_strbuf_new (msg);
		}
	} else {
		if (cons->echodata) {
			char *data = r_strbuf_drain (cons->echodata);
			r_cons_print (cons, data);
			r_cons_newline (cons);
			cons->echodata = NULL;
			free (data);
		}
	}
}

R_API void r_cons_show_cursor(RCons *cons, int cursor) {
	RConsContext *C = cons->context;
#if R2__WINDOWS__
	if (cons->vtmode) {
#endif
		if (write (1, cursor? "\x1b[?25h": "\x1b[?25l", 6) != 6) {
			C->breaked = true;
		}
#if R2__WINDOWS__
	} else {
		static R_TH_LOCAL HANDLE hStdout = NULL;
		static R_TH_LOCAL DWORD size = -1;
		CONSOLE_CURSOR_INFO cursor_info;
		if (!hStdout) {
			hStdout = GetStdHandle (STD_OUTPUT_HANDLE);
		}
		if (size == -1) {
			GetConsoleCursorInfo (hStdout, &cursor_info);
			size = cursor_info.dwSize;
		}
		cursor_info.dwSize = size;
		cursor_info.bVisible = cursor? TRUE: FALSE;
		SetConsoleCursorInfo (hStdout, &cursor_info);
	}
#endif
}

R_API void r_cons_print_clear(RCons *cons) {
	r_cons_print (cons, "\x1b[0;0H\x1b[0m");
}

R_API char *r_cons_lastline(RCons *cons, int *len) {
	RConsContext *c = cons->context;
	char *start = c->buffer;
	char *b = start + c->buffer_len;
	while (b > start) {
		b--;
		if (*b == '\n') {
			b++;
			break;
		}
	}
	if (len) {
		*len = (int)(start + c->buffer_len - b);
	}
	return b;
}

#if 0
// same as r_cons_lastline (), but len will be the number of
// utf-8 characters excluding ansi escape sequences as opposed to just bytes
R_API char *r_cons_lastline_utf8_ansi_len(RCons *cons, int *len) {
	RConsContext *c = cons->context;
	if (!len) {
		return r_cons_lastline (cons, 0);
	}

	char *start = c->buffer;
	char *b = start + c->buffer_len;
	int l = 0;
	int last_possible_ansi_end = 0;
	char ch = '\0';
	char ch2;
	while (b > start) {
		ch2 = ch;
		ch = *b;

		if (ch == '\n') {
			b++;
			l--;
			break;
		}

		// utf-8
		if ((ch & 0xc0) != 0x80) {
			l++;
		}

		// ansi
		if (ch == 'J' || ch == 'm' || ch == 'H') {
			last_possible_ansi_end = l - 1;
		} else if (ch == '\x1b' && ch2 == '[') {
			l = last_possible_ansi_end;
		}

		b--;
	}

	*len = l;
	return b;
}
#endif

R_API void r_cons_highlight(RCons *cons, const char *word) {
	if (!cons->enable_highlight) {
		r_cons_enable_highlight (cons, true);
		return;
	}
	RConsContext *C = cons->context;
	if (R_STR_ISEMPTY (word) || !C->buffer) {
		R_FREE (cons->highlight);
		return;
	}
	if (!cons->highlight || strcmp (word, cons->highlight)) {
		free (cons->highlight);
		cons->highlight = strdup (word);
	}
	int *cpos = NULL;
	char *clean = r_str_ndup (C->buffer, C->buffer_len);
	int l = clean? r_str_ansi_filter (clean, NULL, &cpos, -1): -1;
	char *rword = r_str_newf ("%s%s%s", R_CONS_INVERT (true, true), word, R_CONS_INVERT (false, true));
	if (l > 0 && cpos && rword) {
		// reallocs the buffer in place, or frees it and returns NULL
		char *res = r_str_replace_thunked (C->buffer, clean, cpos, l, word, rword, 1);
		C->buffer = NULL;
		cons_buffer_set (C, res);
	}
	free (rword);
	free (clean);
	free (cpos);
}

R_API void r_cons_set_interactive(RCons *cons, bool x) {
	RConsContext *ctx = cons->context;
	cons->lasti = ctx->is_interactive;
	ctx->is_interactive = x;
}

R_API void r_cons_set_last_interactive(RCons *cons) {
	cons->context->is_interactive = cons->lasti;
}

R_API void r_cons_last(RCons *cons) {
	RConsContext *ctx = cons->context;
	if (!ctx->lastEnabled) {
		return;
	}
	ctx->lastMode = true;
	if (ctx->lastLength > 0) {
		r_cons_write (cons, ctx->lastOutput, ctx->lastLength);
	}
}

R_API void r_cons_clear_line(RCons *cons, bool err, bool flush) {
#if R2__WINDOWS__
	r_cons_win_clear_line (cons, err? 2: 1);
#else
	fprintf (err? stderr: stdout, "%s", R_CONS_CLEAR_LINE);
#endif
	if (flush) {
		fflush (err? stderr: stdout);
	}
}

R_API void r_cons_clear(RCons *cons) {
	cons->lines = 0;
#if R2__WINDOWS__
	r_cons_win_clear (cons);
#else
	r_cons_print (cons, Color_RESET R_CONS_CLEAR_SCREEN);
#endif
}

R_API void r_cons_clear00(RCons *cons) {
	R_RETURN_IF_FAIL (cons);
	r_cons_clear (cons);
	r_cons_gotoxy (cons, 0, 0);
}

R_API char *r_cons_drain(RCons *cons, size_t *size) {
	R_RETURN_VAL_IF_FAIL (cons, NULL);
	r_th_lock_enter (cons->lock);
	RConsContext *context = cons->context;
	const size_t length = context->buffer_len;
	char *output = NULL;
	if (length) {
		// shrink the spare capacity, usually without moving the block
		output = realloc (context->buffer, length + 1);
		if (!output) {
			output = context->buffer;
		}
		context->buffer = NULL;
		context->buffer_len = 0;
		context->buffer_sz = 0;
	}
	r_cons_reset (cons);
	r_th_lock_leave (cons->lock);
	if (size) {
		*size = length;
	}
	return output;
}

R_API bool r_cons_merge_output(RCons *parent, RCons *child) {
	R_RETURN_VAL_IF_FAIL (parent && child && parent != child, false);
	size_t size;
	char *output = r_cons_drain (child, &size);
	const bool result = !size || r_cons_write (parent, output, size);
	free (output);
	return result;
}

#define ENABLE_GETCURSOR 0

/* return the aproximated x,y of cursor before flushing */
R_API int r_cons_get_cursor(RCons *cons, int *rows) {
#if ENABLE_GETCURSOR
	// TODO: this is too slow and not really useful, rewrite this function with the most optimized possible way
	// TODO: we need to handle GOTOXY and CLRSCR ansi escape code too
	// This implementation is very slow and a bottleneck when enable-getcursor is set
	RConsContext *c = C;
	int i, col = 0;
	int row = 0;
	for (i = 0; i < c->buffer_len; i++) {
		// ignore ansi chars, copypasta from r_str_ansi_len
		if (c->buffer[i] == 0x1b) {
			char ch2 = c->buffer[i + 1];
			char *str = c->buffer;
			if (ch2 == '\\') {
				i++;
			} else if (ch2 == ']') {
				if (!strncmp (str + 2 + 5, "rgb:", 4)) {
					i += 18;
				}
			} else if (ch2 == '[') {
				for (i++; str[i] && str[i] != 'J' && str[i] != 'm' && str[i] != 'H'; i++) {
					;
				}
			}
		} else if (c->buffer[i] == '\n') {
			row++;
			col = 0;
		} else {
			col++;
		}
	}
	if (rows) {
		*rows = row;
	}
	return col;
#else
	if (rows) {
		*rows = 0;
	}
	return 0;
#endif
}

R_API const char *r_cons_get_buffer(RCons *cons, size_t *buffer_len) {
	RConsContext *ctx = cons->context;
	if (buffer_len) {
		*buffer_len = ctx->buffer_len;
	}
	// check len otherwise it will return trash
	return (ctx->buffer_len > 0)? ctx->buffer: NULL;
}

#if 0
#if R2__WINDOWS__
R_IPI int r_cons_is_vtcompat(RCons *cons) {
	DWORD major;
	DWORD minor;
	DWORD release = 0;
	char *cmd_session = r_sys_getenv ("SESSIONNAME");
	if (cmd_session) {
		free (cmd_session);
		return 2;
	}
	// Windows Terminal
	char *wt_session = r_sys_getenv ("WT_SESSION");
	if (wt_session) {
		free (wt_session);
		return 2;
	}
	char *alacritty = r_sys_getenv ("ALACRITTY_LOG");
	if (alacritty) {
		free (alacritty);
		return 1;
	}
	char *term = r_sys_getenv ("TERM");
	if (term) {
		if (strstr (term, "xterm")) {
			cons->term_xterm = true;
			free (term);
			return 2;
		}
		cons->term_xterm = false;
		free (term);
	}
	char *ansicon = r_sys_getenv ("ANSICON");
	if (ansicon) {
		free (ansicon);
		return 1;
	}
	bool win_support = 0;
	RSysInfo *info = r_sys_info ();
	if (info && info->version) {
		char *save_ptr = NULL;
		char *dot = r_str_tok_r (info->version, ".", &save_ptr);
		major = atoi (dot);
		dot = r_str_tok_r (NULL, ".", &save_ptr);
		minor = atoi (dot);
		if (info->release) {
			release = atoi (info->release);
		}
		if (major > 10
			|| (major == 10 && minor > 0)
			|| (major == 10 && minor == 0 && release >= 1703)) {
			win_support = 1;
		}
	}
	r_sys_info_free (info);
	return win_support;
}
#endif
#endif

R_API void r_cons_set_title(RCons *cons, const char *str) {
#if R2__WINDOWS__
#if defined(_UNICODE)
	wchar_t *wstr = r_utf8_to_utf16_l (str, strlen (str));
	if (wstr) {
		SetConsoleTitleW (wstr);
		R_FREE (wstr);
	}
#else // defined(_UNICODE)
	SetConsoleTitle (str);
#endif // defined(_UNICODE)
#else
	r_cons_printf (cons, "\x1b]0;%s\007", str);
#endif
}

R_API void r_cons_zero(RCons *cons) {
	if (cons->line) {
		cons->line->zerosep = true;
	}
	if (write (1, "", 1) != 1) {
		cons->context->breaked = true;
	}
}

R_API void r_cons_print(RCons *cons, const char *str) {
	R_RETURN_IF_FAIL (str);
	if (cons->null) {
		return;
	}
	size_t len = strlen (str);
	if (len > 0) {
		r_cons_write (cons, str, len);
	}
}

R_API int r_cons_printf(RCons *cons, const char *format, ...) {
	va_list ap;
	if (R_STR_ISEMPTY (format)) {
		return -1;
	}
	va_start (ap, format);
	r_cons_printf_list (cons, format, ap);
	va_end (ap);
	return 0;
}

// print one command line for '*' modes, see r_strbuf_append_cmdf
R_API void r_cons_print_cmdf(RCons *cons, const char *fmt, ...) {
	RStrBuf sb;
	va_list ap;
	r_strbuf_init (&sb);
	va_start (ap, fmt);
	if (r_strbuf_vappend_cmdf (&sb, fmt, ap)) {
		r_cons_print (cons, r_strbuf_get (&sb));
	}
	va_end (ap);
	r_strbuf_fini (&sb);
}

R_API void r_cons_break(RCons *cons) {
	if (!cons) {
		cons = cons_current ();
		if (!cons) {
			return;
		}
	}
	r_cons_context_break (cons->context);
#if R2__UNIX__ && !__wasi__
	if (!cons->is_embedded) {
		/* Trigger a SIGINT so threads or blocking syscalls can be interrupted.
		 * Skip when embedded in a GUI (is_embedded) because raise(SIGINT)
		 * would kill the host application's event loop. */
		raise (SIGINT);
	}
#endif
}

R_API void r_cons_set_embedded(RCons *cons, bool embedded) {
	if (!cons) {
		cons = r_cons_singleton ();
	}
	cons->is_embedded = embedded;
	r_sys_signable (!embedded);
}
