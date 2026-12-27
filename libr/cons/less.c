/* radare2 - LGPL - Copyright 2014-2026 - pancake */

#include <r_cons.h>
#include <r_regex.h>
#include <r_util.h>
#include "private.h"

static const char *r_cons_less_help = \
	" u/space  - page up/down (same as ^B / ^F)\n"
	" jk       - line down/up\n"
	" wheel    - scroll up/down\n"
	" gG       - begin/end buffer\n"
	" /        - search in buffer\n"
	" _        - enter the hud mode\n"
	" n/p      - next/prev search result\n"
	" :        - command prompt (w <path>, q; empty returns)\n"
	" q        - quit\n"
	" ?        - show this help\n"
	"\n";

R_API int r_cons_less_str(RCons * R_NONNULL cons, const char * R_NONNULL str, const char * R_NULLABLE exitkeys) {
	R_RETURN_VAL_IF_FAIL (R_STR_ISNOTEMPTY (str), 0);
	if (!r_cons_is_interactive (cons)) {
		r_cons_println (cons, str);
		R_LOG_WARN ("Internal less requires scr.interactive=true");
		return 0;
	}

	const bool in_help = str == r_cons_less_help;
	RRegex *rx = NULL;
	int w, h, ch, to, ui = 1, from = 0, i;
	int ret = 0;
	int last_from = -1, last_w = -1, last_h = -1;

	// rcons kills str after flushing the buffer, so we must keep a copy
	char *ostr = strdup (str);
	if (!ostr) {
		return 0;
	}
	char *p = strdup (str);
	if (!p) {
		free (ostr);
		return 0;
	}
	size_t count = 0;
	size_t *lines = r_str_split_lines (p, &count);
	if (!lines) {
		free (p);
		free (ostr);
		return 0;
	}
	const int lines_count = count;
	RList **mla = calloc (lines_count, sizeof (RList *));
	if (!mla) {
		free (p);
		free (ostr);
		free (lines);
		return 0;
	}
	for (i = 0; i < lines_count; i++) {
		mla[i] = r_list_newf (free);
	}
	const bool mouse_enabled = cons->mouse;
	r_cons_set_raw (cons, true);
	r_cons_enable_mouse (cons, true);
	r_cons_show_cursor (cons, false);
	r_cons_reset (cons);
	h = 0;
	while (ui) {
		w = r_cons_get_size (cons, &h);
		h = R_MAX (1, h);
		from = R_MAX (0, R_MIN (from, lines_count - 1));
		to = from + R_MIN (h, lines_count - from);
		if (from != last_from || w != last_w || h != last_h) {
			pager_printpage (cons, p, lines, mla, from, to, w);
			last_from = from;
			last_w = w;
			last_h = h;
		}
		ch = r_cons_readchar (cons);
		if (exitkeys && ch > 0 && strchr (exitkeys, ch)) {
			ret = ch;
			break;
		}
		ch = r_cons_arrow_to_hjkl (cons, ch);
		if (cons->mouse_event && (ch == 'h' || ch == 'l')) {
			continue;
		}
		switch (ch) {
		case '_':
			free (r_cons_hud_string (cons, ostr));
			r_cons_set_raw (cons, true);
			r_cons_enable_mouse (cons, true);
			r_cons_show_cursor (cons, false);
			last_from = -1;
			break;
		case '?':
			if (!in_help) {
				(void)r_cons_less_str (cons, r_cons_less_help, NULL);
				r_cons_set_raw (cons, true);
				r_cons_show_cursor (cons, false);
				last_from = -1;
			}
			break;
		case 'h': // ^B
		case 'u':
		case 'K':
			from = R_MAX (0, from - h);
			break;
		case 'l': // ^F
		case ' ':
		case 'J':
			from += R_MIN (h, lines_count - 1 - from);
			break;
		case 'g': from = 0; break;
		case 'G': from = lines_count - h; break;
		case -1: // EOF
		case '\x03': // ^C
		case 'q': ui = 0; break;
		case '\r':
		case '\n':
		case 'j':
			if (from < lines_count - 1) {
				from++;
			}
			break;
		case 'k':
			if (from > 0) {
				from--;
			}
			break;
		case ':': {
			char *prompt = r_line_get_prompt (cons->line);
			if (!prompt) {
				break;
			}
			r_cons_reset_colors (cons);
			for (;;) {
				const char *command = r_cons_visual_readln (cons, ":", NULL);
				if (!command) {
					break;
				}
				command = r_str_trim_head_ro (command);
				if (!*command) {
					break;
				}
				if (!strcmp (command, "q")) {
					ui = 0;
					break;
				}
				if (*command == 'w' && IS_WHITESPACE (command[1])) {
					const char *path = r_str_trim_head_ro (command + 1);
					if (*path) {
						if (r_file_dump (path, (const ut8 *)ostr, -1, false)) {
							R_LOG_INFO ("Written to '%s'", path);
						}
						continue;
					}
				}
				R_LOG_ERROR ("Use w <path> or q; empty input returns to the pager");
			}
			r_line_set_prompt (cons->line, prompt);
			free (prompt);
			last_from = -1;
			break;
		}
		case '/': { /* search */
			last_from = -1;
			char *prompt = r_line_get_prompt (cons->line);
			if (!prompt) {
				break;
			}
			r_cons_reset_colors (cons);
			r_line_set_prompt (cons->line, "/");
			r_cons_show_cursor (cons, true);
			const char *sreg = r_line_readline (cons);
			r_line_set_prompt (cons->line, prompt);
			free (prompt);
			r_cons_set_raw (cons, true);
			r_cons_show_cursor (cons, false);
			if (!sreg) {
				break;
			}
			/* repeat last search if empty string is provided */
			if (sreg[0]) { /* prepare for a new search */
				RRegex *new_rx = r_regex_new (sreg, "");
				if (!new_rx) {
					break;
				}
				r_regex_free (rx);
				rx = new_rx;
			} else { /* we got an empty string */
				from = pager_next_match (from, mla, lines_count);
				break;
			}
			/* find all occurrences */
			if (pager_all_matches (p, rx, mla, lines, lines_count)) {
				from = pager_next_match (from, mla, lines_count);
			}
			break;
		}
		case 'n': 	/* next match */
			/* search already performed */
			if (rx) {
				from = pager_next_match (from, mla, lines_count);
			}
			break;
		case 'N':
		case 'p': 	/* previous match */
			if (rx) {
				from = pager_prev_match (from, mla);
			}
			break;
		}
	}
	for (i = 0; i < lines_count; i++) {
		r_list_free (mla[i]);
	}
	free (mla);
	r_regex_free (rx);
	free (lines);
	free (p);
	r_cons_reset_colors (cons);
	r_cons_enable_mouse (cons, mouse_enabled);
	r_cons_set_raw (cons, false);
	r_cons_show_cursor (cons, true);
	free (ostr);
	return ret;
}

R_API void r_cons_less(RCons *cons) {
	(void)r_cons_less_str (cons, cons->context->buffer, NULL);
}
