/* radare2 - LGPL - Copyright 2007-2026 - pancake */

#include <r_util/r_print.h>
#include <r_util/r_base36.h>
#include <r_util/r_str.h>
#include <r_anal.h>
#include "print_priv.h"

#define DFLT_ROWS 16
#define MAX_ROWS 0x1000000

static const char hex[16] = "0123456789ABCDEF";

R_API const char *r_print_ellipsis(RPrint *p, int *width, int *bytes) {
	const bool use_utf8 = p ? (p->flags & R_PRINT_FLAGS_USEUTF8) : false;
	if (width) {
		*width = use_utf8 ? 1 : 3;
	}
	if (bytes) {
		*bytes = 3;
	}
	return use_utf8 ? "…" : "...";
}

R_API void r_print_portionbar(RPrint *p, const ut64 *portions, int n_portions) {
	R_RETURN_IF_FAIL (p);
	const int use_color = p->flags & R_PRINT_FLAGS_COLOR;
	int i, j;
	ut64 total = 0LL;
	for (i = 0; i < n_portions; i++) {
		ut64 sum = total + portions[i];
		if (total > sum) {
			R_LOG_ERROR ("portionbar overflow aborted");
			return;
		}
		total = sum;
	}
	r_print_printf (p, "[");
	if (total == 0) {
		total = 1;
	}
	for (i = 0; i < n_portions; i++) {
		int pc = portions[i] * 100 / total;
		// adjust pc to screen columns
		pc = pc * p->width / 100;
		if (use_color) {
			r_print_printf (p, "\x1b[%dm", 31 + (i % 8));
		}
		if (pc == 0) {
			pc = 1;
		}
		for (j = 0; j < pc; j++) {
			r_print_printf (p, "%c", 'A'+ i);
		}
		if (use_color) {
			r_print_printf (p, Color_RESET);
		}
	}
	r_print_printf (p, "]\n");
}

R_API char *r_print_columns(RPrint *p, const ut8 *buf, int len, int height) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return NULL;
	}
	const int cols = (p->consb.get_size && p->consb.cons) ? p->consb.get_size (p->consb.cons, NULL) : 78;
	// row levels are 255 - i * (255 / rows), which needs at least one step per row
	const int rows = height > 0 ? R_MIN (height, 255) : 10;
	if (!buf || len < 1 || cols < 1) {
		return r_strbuf_drain (sb);
	}
	// reserve room on the right for the value ruler: " | ff"
	const int ruler_width = 5;
	// one plot column next to the ruler is still useful
	const bool ruler = cols > ruler_width;
	const int plot_cols = ruler ? cols - ruler_width : cols;
	// fold every sample into its plot column, keeping the peak, so squeezing never drops one
	ut8 *peaks = malloc (plot_cols);
	if (!peaks) {
		r_strbuf_free (sb);
		return NULL;
	}
	int i, j;
	for (j = 0; j < plot_cols; j++) {
		const ut64 from = (ut64)j * len / plot_cols;
		ut64 to = (ut64)(j + 1) * len / plot_cols;
		if (to <= from) {
			// fewer samples than columns: stretch the sample over several columns
			to = from + 1;
		}
		ut8 peak = 0;
		ut64 k;
		for (k = from; k < to; k++) {
			peak = R_MAX (peak, buf[k]);
		}
		peaks[j] = peak;
	}
	bool colors = (p->flags & R_PRINT_FLAGS_COLOR) && p->consb.cons;
	const bool useutf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	const char *vline = useutf8 ? RUNE_LINE_VERT : "|";
	const char *block = useutf8 ? R_UTF8_BLOCK : "#";
	const char *kol[5] = {0};
	if (colors) {
		RConsPrintablePalette *pal = &p->consb.cons->context->pal;
		kol[0] = pal->call;
		kol[1] = pal->jmp;
		kol[2] = pal->cjmp;
		kol[3] = pal->mov;
		kol[4] = pal->nop;
	}
	const char *line = p->histblock ? block : vline;
	const char *hit_suffix = (colors || p->histblock) ? Color_RESET : "";
	bool has_color = colors || p->histblock;
	for (i = 0; i < rows; i++) {
		// a bar reaches a row when its value is at least the level the ruler shows for it
		const ut8 level = 255 - i * (255 / rows);
		const char *hit_prefix = colors ? kol[i * 5 / rows] : (p->histblock ? Color_BGGRAY : "");
		bool is_bottom = (i + 1 == rows);
		for (j = 0; j < plot_cols; j++) {
			if (peaks[j] >= level || (colors && is_bottom)) {
				if (has_color) {
					r_strbuf_appendf (sb, "%s%s%s", hit_prefix, line, hit_suffix);
				} else {
					r_strbuf_append (sb, line);
				}
			} else if (is_bottom) {
				r_strbuf_append (sb, "_");
			} else {
				r_strbuf_append (sb, " ");
			}
		}
		if (ruler) {
			r_strbuf_appendf (sb, " %s %02x", vline, level);
		}
		r_strbuf_append (sb, "\n");
	}
	free (peaks);
	return r_strbuf_drain (sb);
}

/* muta charset session will be initialized in r_print_init below */

R_API int r_util_lines_getline(ut64 *lines_cache, int lines_cache_sz, ut64 off) {
	int imax = lines_cache_sz;
	int imin = 0;
	int imid = 0;

	while (imin <= imax) {
		imid = imin + ((imax - imin) / 2);
		if (lines_cache[imid] == off) {
			return imid + 1;
		}
		if (lines_cache[imid] < off) {
			imin = imid + 1;
		} else {
			imax = imid - 1;
		}
	}
	return imin;
}

static void r_print_stereogram_private(const char *bump, int w, int h, char *out, int size) {
	char data[32768] = {0};
	const char string[] = "Az+|.-=/^@_pT";
	const int string_len = strlen (string);

	int x, s, l = 0, l2 = 0, ch;
	int skip = 7;
	int bumpi = 0, outi = 0;
	if (!bump || !out) {
		return;
	}
	for (; bump[bumpi] && outi < size;) {
		l = l2 = 0;
		for (x = 0; bump[bumpi] && outi < size && x < w; x++) {
			ch = string[x % string_len];
			if (!l && x > skip) {
				s = bump[bumpi++];
				if (s >= '0' && s <= '9') {
					s = '0' - s;
				} else {
					switch (s) {
					case 0:
						bumpi--;
					/* passthru */
					case '\n':
						s = 0;
						l = 1;
						break;
					case ' ':
						s = 0;
						break;
					default:
						s = -2;
						break;
					}
				}
			} else {
				s = 0;
			}
			s += skip;
			s = x - s;
			if (s >= 0) {
				ch = data[s];
			}
			if (!ch) {
				ch = *string;
			}
			data[x] = ch;
			if (outi >= size) {
				break;
			}
			out[outi++] = ch;
		}
		out[outi++] = '\n';
		s = 'a';
		while (!l && s != '\n') {
			s = bump[bumpi++];
			if (!s) {
				bumpi--;
				break;
			}
		}
	}
	out[outi] = 0;
}

R_API char* r_print_stereogram(const char *bump, int w, int h) {
	if (w < 1 || h < 1) {
		return NULL;
	}
	ut64 size = w * (ut64) h * 2;
	if (size > UT32_MAX) {
		return NULL;
	}
	char *out = calloc (1, size * 2);
	if (out != NULL) {
		r_print_stereogram_private (bump, w, h, out, size);
	}
	return out;
}

#define STEREOGRAM_IN_COLOR 1
R_API char* r_print_stereogram_bytes(const ut8 *buf, int len) {
	int i, bumpi;
	int scr_width = 80;
	if (!buf || len < 1) {
		return NULL;
	}
	int cols = scr_width;
	int rows = len / cols;

	int size = (2 + cols) * rows;
	char *bump = malloc (size + 1); //(cols+2) * rows);
	if (!bump) {
		return NULL;
	}
	for (i = bumpi = 0; bumpi < size && i < len; i++) {
		int v = buf[i] / 26;
		if (i && !(i % scr_width)) {
			bump[bumpi++] = '\n';
		}
		bump[bumpi++] = '0' + v;
	}
	bump[bumpi] = 0;
	char *ret = r_print_stereogram (bump, cols, rows);
	free (bump);
	return ret;
}

R_API char *r_print_stereogram_render(RPrint * R_NONNULL p, const char *ret) {
	R_RETURN_VAL_IF_FAIL (p && ret, NULL);
	RStrBuf *sb = r_strbuf_new ("");
	int i;
	const int use_color = p->flags & R_PRINT_FLAGS_COLOR;
	if (use_color) {
		for (i = 0; ret[i]; i++) {
			r_strbuf_appendf (sb, "\x1b[%dm%c", 30 + (ret[i] % 8), ret[i]);
		}
		r_strbuf_append (sb, "\x1b[0m\n");
	} else {
		r_strbuf_appendf (sb, "%s\n", ret);
	}
	return r_strbuf_drain (sb);
}

R_API void r_print_init(RPrint *p) {
	R_RETURN_IF_FAIL (p);
	r_str_ncpy (p->datefmt, "%Y-%m-%d %H:%M:%S %u", sizeof (p->datefmt));
	p->pairs = true;
	p->resetbg = true;
	//p->cb_printf = libc_printf;
	// p->oprintf = nullprinter;
	p->stride = 0;
	p->bytespace = 0;
	p->datezone = 0;
	p->col = 0;
	p->width = 78;
	p->cols = 16;
	p->cur_enabled = false;
	p->cur = p->ocur = -1;
	p->formats = sdb_new0 ();
	p->addrmod = 4;
	p->flags =
		R_PRINT_FLAGS_COLOR |
		R_PRINT_FLAGS_OFFSET |
		R_PRINT_FLAGS_HEADER |
		R_PRINT_FLAGS_ADDRMOD;
	// p->seggrn = 4;
	p->zoom = R_NEW0 (RPrintZoom);
	p->reg = NULL;
	p->get_register = NULL;
	p->get_register_value = NULL;
	p->lines_cache = NULL;
	p->calc_row_offsets = true;
	p->row_offsets_sz = 0;
	p->row_offsets = NULL;
	p->vflush = true;
	p->screen_bounds = 0;
	p->esc_bslash = false;
	p->strconv_mode = NULL;
	memset (&p->consb, 0, sizeof (p->consb));
	p->io_unalloc_ch = '.';
	p->enable_progressbar = true;
	// Charset callbacks are set by RCore; nothing to do here
	memset (&p->priv, 0, sizeof (p->priv));
	p->priv.zoom_mode = -1;
}

R_API RPrint* r_print_new(void) {
	RPrint *p = R_NEW0 (RPrint);
	r_print_init (p);
	return p;
}

R_API bool r_print_fini(RPrint * R_NONNULL p) {
	R_RETURN_VAL_IF_FAIL (p, false);
	sdb_free (p->formats);
	p->formats = NULL;
	free (p->codevarname);
	free (p->spinmsg);
	R_FREE (p->strconv_mode);
	if (p->zoom) {
		free (p->zoom->buf);
		free (p->zoom);
		p->zoom = NULL;
	}
	R_FREE (p->lines_cache);
	R_FREE (p->row_offsets);
	// Charset callbacks/context are owned by RCore; do not free here
	r_unref (p->config);
	return true;
}

R_API void r_print_free(RPrint *p) {
	if (!p) {
		return;
	}
	r_print_fini (p);
	free (p);
}

// dummy setter can be removed
R_API void r_print_set_flags(RPrint *p, int _flags) {
	p->flags = _flags;
}

R_API void r_print_unset_flags(RPrint *p, int flags) {
	p->flags = p->flags & (p->flags ^ flags);
}

R_API void r_print_set_cursor(RPrint *p, int enable, int ocursor, int cursor) {
	if (!p) {
		return;
	}
	p->cur_enabled = enable;
	p->ocur = ocursor;
	if (cursor < 0) {
		cursor = 0;
	}
	p->cur = cursor;
}

R_API bool r_print_have_cursor(RPrint *p, int cur, int len) {
	if (!p || !p->cur_enabled) {
		return false;
	}
	if (p->ocur != -1) {
		int from = p->ocur;
		int to = p->cur;
		if (from > to) {
				int tmp = from;
				from = to;
				to = tmp;
			}
		do {
			if (cur + len - 1 >= from && cur + len - 1 <= to) {
				return true;
			}
		} while (--len);
	} else if (p->cur >= cur && p->cur <= cur + len - 1) {
		return true;
	}
	return false;
}

R_API bool r_print_cursor_pointer(RPrint *p, int cur, int len) {
	R_RETURN_VAL_IF_FAIL (p, false);
	if (!p->cur_enabled) {
		return false;
	}
	int to = p->cur;
	do {
		if (cur + len - 1 == to) {
			return true;
		}
	} while (--len);
	return false;
}

R_API bool r_print_cursor_strbuf(RPrint *p, RStrBuf *sb, int cur, int len, int set) {
	R_RETURN_VAL_IF_FAIL (sb, false);
	if (!p || !r_print_have_cursor (p, cur, len)) {
		return true;
	}
	return r_strbuf_append (sb, R_CONS_INVERT (set, 1));
}

R_API void r_print_cursor(RPrint *p, int cur, int len, int set) {
	R_RETURN_IF_FAIL (p);
	if (r_print_have_cursor (p, cur, len)) {
		r_print_printf (p, "%s", R_CONS_INVERT (set, 1));
	}
}

static int r_print_addr_base(RPrint *p) {
	if (p) {
		if (p->coreb.cfgGetI) {
			ut64 base = p->coreb.cfgGetI (p->coreb.core, "asm.addr.base");
			if (base == 8 || base == 10 || base == 16 || base == 36) {
				return (int)base;
			}
		}
		if (p->base36) {
			return 36;
		}
		if (p->flags & R_PRINT_FLAGS_ADDRDEC) {
			return 10;
		}
	}
	return 16;
}

static int r_print_addr_tostring(RPrint *p, ut64 addr, char *buf, size_t buf_size) {
	bool use_segoff = p ? (p->flags & R_PRINT_FLAGS_SEGOFF) : false;
	bool use_color = p ? (p->flags & R_PRINT_FLAGS_COLOR) : false;
	int addrbase = r_print_addr_base (p);
	bool dec = addrbase == 10;
	bool mod = p ? (p->flags & R_PRINT_FLAGS_ADDRMOD) : false;
	char ch = p ? ((p->addrmod && mod) ? ((addr % p->addrmod) ? ' ' : ',') : ' ') : ' ';
	if (p && (p->flags & R_PRINT_FLAGS_COMPACT) && p->col == 1) {
		ch = '|';
	}
	if (p && p->pava) {
		p->iob.p2v (p->iob.io, addr, &addr);
	}
	const char *pre = Color_GREEN;
	if (use_color && p) {
		RCons *cons = p->consb.cons;
		if (cons) {
			if (p->flags & R_PRINT_FLAGS_RAINBOW) {
				if (cons->rgbstr) {
					pre = cons->rgbstr (cons, p->priv.rgbstr, sizeof (p->priv.rgbstr), addr);
				}
			} else if (cons->context && cons->context->pal.addr) {
				pre = cons->context->pal.addr;
			}
		}
	}
	// Note: Color_RESET is only needed in use_color paths, so it's inlined directly in those format strings
	if (addrbase == 8) {
		if (use_color) {
			return snprintf (buf, buf_size, "%s0%" PFMT64o Color_RESET "%c", pre, addr, ch);
		}
		return snprintf (buf, buf_size, "0%" PFMT64o "%c", addr, ch);
	}
	if (addrbase == 36) {
		char b36str[16];
		b36_fromnum (b36str, addr);
		if (use_color) {
			return snprintf (buf, buf_size, "%s%s" Color_RESET "%c", pre, b36str, ch);
		}
		return snprintf (buf, buf_size, "%s%c", b36str, ch);
	}
	if (use_segoff) {
		const ut32 a = addr & 0xffff;
		const ut32 s = (addr - a) >> ((p && p->config) ? p->config->seggrn : 4);
		if (dec) {
			if (use_color) {
				return snprintf (buf, buf_size, "%s%9d:%-5d" Color_RESET "%c", pre, s & 0xffff, a & 0xffff, ch);
			}
			return snprintf (buf, buf_size, "%9d:%-5d%c", s & 0xffff, a & 0xffff, ch);
		}
		if (use_color) {
			return snprintf (buf, buf_size, "%s%04x:%04x" Color_RESET "%c", pre, s & 0xffff, a & 0xffff, ch);
		}
		return snprintf (buf, buf_size, "%04x:%04x%c", s & 0xffff, a & 0xffff, ch);
	}
	if (dec) {
		if (use_color) {
			return snprintf (buf, buf_size, "%s%10" PFMT64d Color_RESET "%c", pre, addr, ch);
		}
		return snprintf (buf, buf_size, "%10" PFMT64d "%c", addr, ch);
	}
	if (use_color) {
		if (p && p->wide_offsets) {
			return snprintf (buf, buf_size, "%s0x%016" PFMT64x Color_RESET "%c", pre, addr, ch);
		}
		return snprintf (buf, buf_size, "%s0x%08" PFMT64x Color_RESET "%c", pre, addr, ch);
	}
	if (p && p->wide_offsets) {
		return snprintf (buf, buf_size, "0x%016" PFMT64x "%c", addr, ch);
	}
	return snprintf (buf, buf_size, "0x%08" PFMT64x "%c", addr, ch);
}

static char *r_print_font_render_cfg(RPrint *p, const char *key, const char *s) {
	const char *font = (p && p->coreb.cfgGet)? p->coreb.cfgGet (p->coreb.core, key): NULL;
	return R_STR_ISNOTEMPTY (font)? r_font_render (s, font): NULL;
}

static void r_print_font_print_cfg(RPrint *p, const char *key, const char *s) {
	char *rendered = r_print_font_render_cfg (p, key, s);
	r_print_printf (p, "%s", rendered? rendered: s);
	free (rendered);
}

R_API bool r_print_addr_strbuf(RPrint *p, RStrBuf *sb, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (sb, false);
	char buf[64];
	r_print_addr_tostring (p, addr, buf, sizeof (buf));
	return r_strbuf_append (sb, buf);
}

static void r_print_addr(RPrint *p, ut64 addr) {
	char buf[64];
	r_print_addr_tostring (p, addr, buf, sizeof (buf));
	r_print_font_print_cfg (p, "scr.font.addr", buf);
}

static int print_offset_len(ut64 off) {
	char buf[64];
	snprintf (buf, sizeof (buf), "0x%08" PFMT64x, off);
	return strlen (buf);
}

R_API bool r_print_offset_strbuf(RPrint *p, RStrBuf *sb, ut64 off, int invert, int delta, const char *label) {
	R_RETURN_VAL_IF_FAIL (p && p->config && sb, false);
	const int addrbase = r_print_addr_base (p);
	const int offdec = addrbase == 10;
	const int segbas = p->config->segbas;
	const int seggrn = p->config->seggrn;
	const int offseg = (p->flags & R_PRINT_FLAGS_SEGOFF) != 0;
	const bool base8 = addrbase == 8;
	const bool base36 = addrbase == 36;
	char space[32] = { 0 };
	const char *reset = p->resetbg? Color_RESET: Color_RESET_NOBG;
	const bool show_color = p->flags & R_PRINT_FLAGS_COLOR;
	char rgbstr[32];
	const char *k = "";
	const char *inv = "";
	bool ok = true;

	if (show_color) {
		RCons *cons = p->consb.cons;
		k = (cons && cons->context)? cons->context->pal.addr: "";
		inv = invert? R_CONS_INVERT (true, true): "";
		if ((p->flags & R_PRINT_FLAGS_RAINBOW) && cons && cons->rgbstr) {
			k = cons->rgbstr (cons, rgbstr, sizeof (rgbstr), off);
		}
		if (!k) {
			k = "";
		}
	}
	if ((delta > 0 || label) && (!offseg || base8 || base36)) {
		char delta_str[32] = "";
		if (delta > 0) {
			if (base36) {
				char b36str[16];
				b36_fromnum (b36str, delta);
				snprintf (delta_str, sizeof (delta_str), "+%s", b36str);
			} else {
				const char *fmt = base8? "+0%o": offdec? "+%d": "+0x%x";
				snprintf (delta_str, sizeof (delta_str), fmt, delta);
			}
		}
		const int sz = print_offset_len (off);
		const int sz2 = strlen (delta_str);
		if (label) {
			const int label_padding = 10;
			ok &= r_strbuf_appendf (sb, "%s%s%s%s%s", k, inv, label, show_color? reset: "", delta_str);
			ok &= r_strbuf_pad (sb, ' ', sz - sz2 + label_padding);
		} else {
			ok &= r_strbuf_pad (sb, ' ', show_color? sz - sz2: sz - 5 - sz2 - 3);
			ok &= r_strbuf_appendf (sb, "%s%s", delta_str, reset);
		}
		return ok && (!show_color || r_strbuf_append (sb, " "));
	}
	if (base8) {
		if (show_color) {
			ok &= r_strbuf_appendf (sb, "%s%s0%" PFMT64o "%s", k, inv, off, reset);
		} else {
			ok &= r_strbuf_appendf (sb, "0%" PFMT64o, off);
		}
		return ok && r_strbuf_append (sb, " ");
	}
	if (base36) {
		char b36str[16];
		b36_fromnum (b36str, off);
		if (show_color) {
			ok &= r_strbuf_appendf (sb, "%s%s%s%s", k, inv, b36str, reset);
		} else {
			ok &= r_strbuf_append (sb, b36str);
		}
		return ok && r_strbuf_append (sb, " ");
	}
	if (show_color) {
		if (offseg) {
			ut32 s, a;
			r_num_segaddr (off, segbas, seggrn, &s, &a);
			if (offdec) {
				snprintf (space, sizeof (space), "%d:%d", s, a);
				ok &= r_strbuf_appendf (sb, "%s%s%9s%s", k, inv, space, reset);
			} else {
				ok &= r_strbuf_appendf (sb, "%s%s%04x:%04x%s", k, inv, s, a, reset);
			}
		} else if (offdec) {
			snprintf (space, sizeof (space), "%" PFMT64u, off);
			ok &= r_strbuf_appendf (sb, "%s%s%10s%s", k, inv, space, reset);
		} else if (p->wide_offsets) {
			ok &= r_strbuf_appendf (sb, "%s%s0x%016" PFMT64x "%s", k, inv, off, reset);
		} else {
			ok &= r_strbuf_appendf (sb, "%s%s0x%08" PFMT64x "%s", k, inv, off, reset);
		}
		return ok && r_strbuf_append (sb, " ");
	}
	if (offseg) {
		ut32 s, a;
		r_num_segaddr (off, segbas, seggrn, &s, &a);
		if (offdec) {
			snprintf (space, sizeof (space), "%d:%d", s & 0xffff, a & 0xffff);
			return r_strbuf_appendf (sb, "%9s%s", space, reset);
		}
		return r_strbuf_appendf (sb, "%04x:%04x", s & 0xffff, a & 0xffff);
	}
	if (offdec) {
		snprintf (space, sizeof (space), "%" PFMT64u, off);
		return r_strbuf_appendf (sb, "%10s", space);
	}
	return r_strbuf_appendf (sb, "0x%08" PFMT64x " ", off);
}

R_API void r_print_offset(RPrint *p, ut64 off, int invert, int delta, const char *label) {
	R_RETURN_IF_FAIL (p);
	RStrBuf sb;
	r_strbuf_init (&sb);
	if (r_print_offset_strbuf (p, &sb, off, invert, delta, label) && !r_strbuf_is_empty (&sb)) {
		r_print_printf (p, "%s", r_strbuf_get (&sb));
	}
	r_strbuf_fini (&sb);
}

// Reading the palette requires it to remain stable during the call.
#define PRINT_COLOR_DEF(p, field, fallback) ((p)->consb.cons && (p)->consb.cons->context->pal.field? (p)->consb.cons->context->pal.field: (fallback))

R_API char* r_print_hexpair(RPrint *p, const char *str, int n) {
	R_RETURN_VAL_IF_FAIL (p && str, NULL);
	const char *s, *lastcol = Color_WHITE;
	RStrBuf *sb = r_strbuf_new ("");
	int colors = p->flags & R_PRINT_FLAGS_COLOR;
	const char *color_0x00 = "";
	const char *color_0x7f = "";
	const char *color_0xff = "";
	const char *color_text = "";
	const char *color_other = "";
	int bs = p->bytespace;
	/* XXX That's hacky as shit.. but partially works O:) */
	/* TODO: Use r_print_set_cursor for win support */
	int cur = R_MIN (p->cur, p->ocur);
	int ocur = R_MAX (p->cur, p->ocur);
	int ch, i;

	if (colors) {
		color_0x00 = PRINT_COLOR_DEF (p, b0x00, Color_GREEN);
		color_0x7f = PRINT_COLOR_DEF (p, b0x7f, Color_YELLOW);
		color_0xff = PRINT_COLOR_DEF (p, b0xff, Color_RED);
		color_text = PRINT_COLOR_DEF (p, btext, Color_MAGENTA);
		color_other = PRINT_COLOR_DEF (p, other, "");
	}
	if (p->cur_enabled && cur == -1) {
		cur = ocur;
	}
	ocur++;
	for (s = str, i = 0; *s; i++) {
		int d_inc = 2;
		if (p->cur_enabled) {
			if (i == ocur - n) {
				r_strbuf_append (sb, Color_RESET);
			}
			if (colors) {
				r_strbuf_append (sb, lastcol);
			}
			if (i >= cur - n && i < ocur - n) {
				r_strbuf_append (sb, R_CONS_INVERT (true, true));
			}
		}
		if (colors) {
			if (p->nbcolor > 0) {
				// colorize N first bytes only
				// used for op+arg in disasm hexpairs
				lastcol = (i < p->nbcolor) ? color_0x00: color_0x7f;
			} else if (s[0] == '0' && s[1] == '0') {
				lastcol = color_0x00;
			} else if (s[0] == '7' && s[1] == 'f') {
				lastcol = color_0x7f;
			} else if (s[0] == 'f' && s[1] == 'f') {
				lastcol = color_0xff;
			} else {
				ch = r_hex_pair2bin (s);
				if (ch == -1) {
					break;
				}
				lastcol = IS_PRINTABLE (ch) ? color_text: color_other;
			}
			if (n >= 0 && p->colorfor) {
				const char *color = p->colorfor (p->user, n + i, r_hex_pair2bin (s), false);
				if (color) {
					lastcol = color;
				}
			}
			r_strbuf_append (sb, lastcol);
		}
		if (s[0] == '.') {
			d_inc = 1;
		}
		r_strbuf_append_n (sb, s, d_inc);
		s += d_inc;
		if (bs) {
			r_strbuf_append (sb, " ");
		}
	}
	if (colors || p->cur_enabled) {
		if (p->resetbg) {
			r_strbuf_append (sb, Color_RESET);
		} else {
			r_strbuf_append (sb, Color_RESET_NOBG);
		}
	}
	return r_strbuf_drain (sb);
}

R_API const char *r_print_byte_color(RPrint *p, ut64 addr, int ch) {
	if (p && p->flags & R_PRINT_FLAGS_RAINBOW) {
		// EXPERIMENTAL
		int bg = (p->flags & R_PRINT_FLAGS_NONHEX)? 48: 38;
		snprintf (p->priv.colorbuffer, sizeof (p->priv.colorbuffer), "\033[%d;5;%dm", bg, ch);
		return p->priv.colorbuffer;
	}
	// check for flag colors
	if (p && p->colorfor) {
		const char *r = p->colorfor (p->user, addr, ch, false);
		if (r) {
			return r;
		}
	}
	const bool use_color = (p && p->flags & R_PRINT_FLAGS_COLOR);
	if (!use_color) {
		return NULL;
	}
	switch (ch) {
	case 0x00: return PRINT_COLOR_DEF (p, b0x00, Color_GREEN);
	case 0x7F: return PRINT_COLOR_DEF (p, b0x7f, Color_YELLOW);
	case 0xFF: return PRINT_COLOR_DEF (p, b0xff, Color_RED);
	default: return IS_PRINTABLE (ch)? PRINT_COLOR_DEF (p, btext, Color_MAGENTA): PRINT_COLOR_DEF (p, other, Color_WHITE);
	}
	return NULL;
}


static int r_print_byte_tostring(RPrint *p, ut64 addr, const char *fmt, int idx, ut8 ch, char *buf, size_t buf_size) {
	ut8 rch = ch;
	if (!IS_PRINTABLE (ch) && fmt[0] == '%' && fmt[1] == 'c') {
		rch = '.';
	}
	int len = 0;
	bool have_cursor = p && r_print_have_cursor (p, idx, 1);
	if (have_cursor) {
		len += snprintf (buf + len, buf_size - len, "%s", R_CONS_INVERT (1, 1));
	}
	if (p && p->flags & R_PRINT_FLAGS_COLOR) {
		const char *bytecolor = r_print_byte_color (p, addr, ch);
		if (bytecolor) {
			len += snprintf (buf + len, buf_size - len, "%s", bytecolor);
		}
		len += snprintf (buf + len, buf_size - len, fmt, rch);
		if (bytecolor) {
			len += snprintf (buf + len, buf_size - len, "%s", Color_RESET);
		}
	} else {
		len += snprintf (buf + len, buf_size - len, fmt, rch);
	}
	if (have_cursor) {
		len += snprintf (buf + len, buf_size - len, "%s", R_CONS_INVERT (0, 1));
	}
	return len;
}

R_API bool r_print_byte_strbuf(RPrint *p, RStrBuf *sb, ut64 addr, const char *fmt, int idx, ut8 ch) {
	R_RETURN_VAL_IF_FAIL (sb, false);
	char buf[64];
	r_print_byte_tostring (p, addr, fmt, idx, ch, buf, sizeof (buf));
	return r_strbuf_append (sb, buf);
}

static void r_print_byte(RPrint *p, ut64 addr, const char *fmt, int idx, ut8 ch) {
	char buf[64];
	r_print_byte_tostring (p, addr, fmt, idx, ch, buf, sizeof (buf));
	r_print_printf (p, "%s", buf);
}

static int r_print_string_strbuf(RPrint *p, RStrBuf *sb, ut64 seek, const ut8 *buf, int len, int options) {
	(void)seek;
	RCons *cons = (p && p->consb.cons)? p->consb.cons: NULL;
	int i;
	bool wide = (options & R_PRINT_STRING_WIDE);
	bool wide32 = (options & R_PRINT_STRING_WIDE32);
	bool zeroend = (options & R_PRINT_STRING_ZEROEND);
	bool wrap = p && (options & R_PRINT_STRING_WRAP);
	bool urlencode = (options & R_PRINT_STRING_URLENCODE);
	bool only_printable = (options & R_PRINT_STRING_ONLY_PRINTABLE);
	bool is_interactive = cons ? cons->context->is_interactive: false;
	bool esc_nl = (options & R_PRINT_STRING_ESC_NL);
	bool use_color = p && (p->flags & R_PRINT_FLAGS_COLOR);
	RConsIsBreaked is_breaked = p? p->consb.is_breaked: false;
	int col = 0;

	i = 0;
	for (; i < len; i++) {
		if (cons && is_breaked && is_breaked (cons)) {
			break;
		}
		if (wide32) {
			int j = i;
			while (buf[j] == '\0' && j < (i + 3)) {
				j++;
			}
			i = j;
		}
		if (zeroend && buf[i] == '\0') {
			break;
		}
		r_print_cursor_strbuf (p, sb, i, 1, 1);
		const ut8 b = buf[i];
		if (b == '\n') {
			col = 0;
		}
		col++;
		if (urlencode) {
			// TODO: some ascii can be bypassed here
			r_strbuf_appendf (sb, "%%%02x", b);
		} else if (b == '\\') {
			r_strbuf_append (sb, "\\\\");
		} else if (b == '\n' && !esc_nl) {
			r_strbuf_append (sb, "\n");
			if (use_color && is_interactive) {
				r_strbuf_append (sb, R_CONS_CLEAR_FROM_CURSOR_TO_EOL);
			}
		} else if (IS_PRINTABLE (b)) {
			r_strbuf_appendf (sb, "%c", b);
		} else if (only_printable) {
			break;
		} else {
			r_strbuf_appendf (sb, "\\x%02x", b);
		}
		r_print_cursor_strbuf (p, sb, i, 1, 0);
		if (wrap && col + 1 >= p->width) {
			r_strbuf_append (sb, "\n");
			col = 0;
		}
		if (wide) {
			i++;
		}
	}
	r_strbuf_append (sb, "\n");
	return i;
}

R_API int r_print_string(RPrint *p, ut64 seek, const ut8 *buf, int len, int options) {
	RStrBuf sb;
	r_strbuf_init (&sb);
	const int ret = r_print_string_strbuf (p, &sb, seek, buf, len, options);
	if (!r_strbuf_is_empty (&sb)) {
		r_print_printf (p, "%s", r_strbuf_get (&sb));
	}
	r_strbuf_fini (&sb);
	return ret;
}

static bool checkSparse(const ut8 *p, int len, int ch) {
	int i;
	ut8 q = *p;
	if (ch && ch != q) {
		return false;
	}
	for (i = 1; i < len; i++) {
		if (p[i] != q) {
			return false;
		}
	}
	return true;
}

static bool isAllZeros(const ut8 *buf, int len) {
	int i;
	for (i = 0; i < len; i++) {
		if (buf[i] != 0) {
			return false;
		}
	}
	return true;
}

R_API void r_print_hexii(RPrint *rp, ut64 addr, const ut8 *buf, int len, int step) {
	bool c = rp->flags & R_PRINT_FLAGS_COLOR;
	const char *color_0xff = c? PRINT_COLOR_DEF (rp, b0xff, Color_RED): "";
	const char *color_text = c? PRINT_COLOR_DEF (rp, btext, Color_MAGENTA): "";
	const char *color_other = c? PRINT_COLOR_DEF (rp, other, Color_WHITE): "";
	const char *color_reset = c? Color_RESET: "";
	int i, j;
	bool show_offset = rp->show_offset;

	if (rp->flags & R_PRINT_FLAGS_HEADER) {
		r_print_printf (rp, "         ");
		for (i = 0; i < step; i++) {
			r_print_printf (rp, "%3X", i);
		}
		r_print_printf (rp, "\n");
	}

	for (i = 0; i < len; i += step) {
		int inc = R_MIN (step, (len - i));
		if (isAllZeros (buf + i, inc)) {
			continue;
		}
		if (show_offset) {
			r_print_printf (rp, "%8"PFMT64x":", addr + i);
		}
		for (j = 0; j < inc; j++) {
			ut8 ch = buf[i + j];
			if (ch == 0x00) {
				r_print_printf (rp, "   ");
			} else if (ch == 0xff) {
				r_print_printf (rp, "%s ##%s", color_0xff, color_reset);
			} else if (IS_PRINTABLE (ch)) {
				r_print_printf (rp, "%s .%c%s", color_text, ch, color_reset);
			} else {
				r_print_printf (rp, "%s %02x%s", color_other, ch, color_reset);
			}
		}
		r_print_printf (rp, "\n");
	}
	r_print_printf (rp, "%8"PFMT64x" ]\n", addr + i);
}

/* set screen_bounds to addr if the cursor is not visible on the screen anymore.
 * Note: screen_bounds is set only the first time this happens. */
R_API void r_print_set_screenbounds(RPrint *p, ut64 addr) {
	R_RETURN_IF_FAIL (p);

	if (!p->screen_bounds) {
		return;
	}
	if (!p->consb.get_size) {
		return;
	}
	if (!p->consb.get_cursor) {
		return;
	}

	if (p->screen_bounds == 1) {
		int r, rc;
		(void)p->consb.get_size (p->consb.cons, &r);
		(void)p->consb.get_cursor (p->consb.cons, &rc);

		if (rc > r - 1) {
			p->screen_bounds = addr;
		}
	}
}

R_API bool r_print_section_strbuf(RPrint *p, RStrBuf *sb, ut64 at) {
	R_RETURN_VAL_IF_FAIL (sb, false);
	if (!p || !(p->flags & R_PRINT_FLAGS_SECTION)) {
		return true;
	}
	const char *s = p->get_section_name? p->get_section_name (p->user, at): "";
	return r_strbuf_appendf (sb, "%20.19s ", s? s: "");
}

static void r_print_section(RPrint *p, ut64 at) {
	RStrBuf sb;
	r_strbuf_init (&sb);
	if (r_print_section_strbuf (p, &sb, at) && !r_strbuf_is_empty (&sb)) {
		r_print_printf (p, "%s", r_strbuf_get (&sb));
	}
	r_strbuf_fini (&sb);
}

static bool invalidchar(char ch) {
	return !ch || !IS_PRINTABLE (ch) || isspace (ch & 0xff);
}

// TODO: this function shouldnt exist at all, we should use r_strbuf and the callers must use r_cons apis instead
R_API void r_print_printf(const RPrint *p, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);

	if (p && p->consb.cb_printf) {
		RCons *cons = p->consb.cons;
		char buf[1024];

		va_list ap_copy;
		va_copy (ap_copy, ap);
		int needed = vsnprintf (buf, sizeof (buf), fmt, ap_copy);
		va_end (ap_copy);

		if (needed >= 0 && (size_t)needed < sizeof (buf)) {
			p->consb.cb_printf (cons, "%s", buf);
		} else {
			// Allocate enough memory (+1 for null terminator)
			char *heapbuf = (char *)malloc (needed + 1);
			if (heapbuf) {
				vsnprintf (heapbuf, needed + 1, fmt, ap);
				p->consb.cb_printf (cons, "%s", heapbuf);
				free (heapbuf);
			} else {
				// Allocation failed; fallback to truncated version
				p->consb.cb_printf (cons, "%s", buf);
			}
		}
#if 0
	} else if (p && p->cb_printf) {
		char buf[1024];
		vsnprintf (buf, sizeof (buf), fmt, ap);
		r_print_printf (p, "%s", buf);
#endif
	} else {
		vprintf (fmt, ap);
	}

	va_end (ap);
}

static RVecPrintColorSpan *print_color_spans(RPrint *p, ut64 addr, size_t len) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	if (!p->colorspans || !len) {
		return NULL;
	}
	const ut64 last = (len - 1 > UT64_MAX - addr)? UT64_MAX: addr + len - 1;
	RVecPrintColorSpan *spans = p->colorspans (p->user, addr, last);
	if (spans && RVecPrintColorSpan_empty (spans)) {
		RVecPrintColorSpan_free (spans);
		return NULL;
	}
	return spans;
}

// NULL unless a flag color is in the range; release the spans with RVecPrintColorSpan_free
R_API RVecPrintColorSpan *r_print_color_spans(RPrint *p, ut64 addr, size_t len) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	if (!(p->flags & R_PRINT_FLAGS_COLOR)) {
		return NULL;
	}
	return print_color_spans (p, addr, len);
}

// NULL unless a flag color is in the range; release the spans with RVecPrintColorSpan_free
R_API RVecPrintColorSpan *r_print_color_spans_force(RPrint *p, ut64 addr, size_t len) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	return print_color_spans (p, addr, len);
}

R_API const char *r_print_color_spans_at(const RPrint *p, const RVecPrintColorSpan *spans, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	if (!spans) {
		return NULL;
	}
	if (p->colormask) {
		addr &= p->colormask;
	}
	size_t lo = 0;
	size_t hi = RVecPrintColorSpan_length (spans);
	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2;
		const RPrintColorSpan *span = RVecPrintColorSpan_at (spans, mid);
		if (addr < span->from) {
			hi = mid;
		} else if (addr > span->last) {
			lo = mid + 1;
		} else {
			return span->color;
		}
	}
	return NULL;
}

// the flag color of the word at `at` comes first, the rest is colored as it was before the flags:
// the unmapped color if asked for, then the colorfor hook at `fallback`
R_API const char *r_print_word_color(RPrint *p, const RVecPrintColorSpan *spans, ut64 at, ut64 fallback, ut64 value, bool unmapped) {
	R_RETURN_VAL_IF_FAIL (p, NULL);
	const char *color = r_print_color_spans_at (p, spans, at);
	if (color) {
		return color;
	}
	if (unmapped && !p->iob.addr_is_mapped (p->iob.io, at)) {
		return p->consb.cons->context->pal.ai_unmap;
	}
	return p->colorfor? p->colorfor (p->user, fallback, value, true): NULL;
}

// THREAD-SAFETY: r_print_hexdump reads p->flags, p->consb.cons->context->pal,
// and various callbacks (colorfor, offname, offsize, iob) without locking.
// Concurrent mutation of RPrint or its callbacks during hexdump is unsafe.
R_API void r_print_hexdump(RPrint *p, ut64 addr, const ut8 *buf, int len, int base, int step, size_t zoomsz) {
	R_RETURN_IF_FAIL (buf && len > 0);
	bool c = p? (p->flags & R_PRINT_FLAGS_COLOR): false;
	const bool trimlast = p->flags & R_PRINT_FLAGS_TRIMLAST;
	const char *color_title = c? PRINT_COLOR_DEF (p, addr, Color_MAGENTA): "";
	int inc = p? p->cols : 16;
	size_t i, j, k;
	int sparse_char = 0;
	int stride = 0;
	int col = 0; // selected column (0=none, 1=hex, 2=ascii)
	int use_sparse = 0;
	bool use_header = true;
	bool use_hdroff = true;
	bool use_offset = true;
	bool compact = false;
	bool use_segoff = false;
	bool pairs = false; // should default to true i think
	const char *bytefmt = "%02x";
	const char *pre = "";
	int last_sparse = 0;
	ut64 gap_lines = 2;
	size_t sparse_start = 0;
	size_t sparse_end = 0;
	bool use_hexa = true;
	bool use_align = false;
	bool use_unalloc = false;
	const char *a, *b;
	int K = 0;
	bool hex_style = false;
	if (step < 1) {
		step = 1;
	}
	if (step < len) {
		len = len - (len % step);
	}
	if (p) {
		pairs = p->pairs;
		use_sparse = p->flags & R_PRINT_FLAGS_SPARSE;
		if (use_sparse && p->coreb.cfgGetI) {
			gap_lines = p->coreb.cfgGetI (p->coreb.core, "hex.gaplines");
		}
		use_header = p->flags & R_PRINT_FLAGS_HEADER;
		use_hdroff = p->flags & R_PRINT_FLAGS_HDROFF;
		use_segoff = p->flags & R_PRINT_FLAGS_SEGOFF;
		use_align = p->flags & R_PRINT_FLAGS_ALIGN;
		use_offset = p->flags & R_PRINT_FLAGS_OFFSET;
		hex_style = p->flags & R_PRINT_FLAGS_STYLE;
		use_hexa = !(p->flags & R_PRINT_FLAGS_NONHEX);
		use_unalloc = p->flags & R_PRINT_FLAGS_UNALLOC;
		compact = p->flags & R_PRINT_FLAGS_COMPACT;
		inc = p->cols; // row width
		col = p->col;
		stride = p->stride;
	}
	if (!use_hexa) {
		inc *= 4;
	}
	if (inc < 1) {
		inc = 1;
	}
	if (zoomsz < 1) {
		zoomsz = 1;
	}
	switch (base) {
	case -10:
	case -11:
		bytefmt = "0x%08x ";
		pre = " ";
		if (inc < 4) {
			inc = 4;
		}
		break;
	case -1:
	case -2:
		bytefmt = "0x%08x ";
		pre = "  ";
		if (inc < 4) {
			inc = 4;
		}
		break;
	case 8:
		bytefmt = "%03o";
		pre = " ";
		break;
	case 10:
		bytefmt = "%3d";
		pre = " ";
		break;
	case 11:
		bytefmt = "%3u";
		pre = " ";
		break;
	case 16:
		if (inc < 2) {
			inc = 2;
			use_header = false;
		}
		break;
	case 3:
	case 24:
		bytefmt = "0x%06x ";
		pre = " ";
		if (inc < 3) {
			inc = 3;
		}
		break;
	case 32:
		bytefmt = "0x%08x ";
		pre = " ";
		if (inc < 4) {
			inc = 4;
		}
		break;
	case 64:
		bytefmt = "0x%016x ";
		pre = " ";
		if (inc < 8) {
			inc = 8;
		}
		break;
	}
	RVecPrintColorSpan *flag_colors = (c && (base == 32 || base == 64))? r_print_color_spans (p, addr, len): NULL;
	ut64 gap_size;
	if (r_mul_overflow_ut64 (gap_lines, inc, &gap_size)) {
		gap_size = UT64_MAX;
	}
	const char *space = hex_style? ".": " ";
	// TODO: Use base to change %03o and so on
	if (step == 1 && base < 0) {
		use_header = false;
	}
	if (use_header) {
		if (c) {
			r_print_printf (p, "%s", color_title);
		}
		if (base < 32) {
			// XXX: use r_print_addr_header
			int i, delta = 0;
			char soff[32];
			if (use_offset) {
				if (hex_style) {
					r_print_printf (p, "%s", "..offset..");
				} else {
					r_print_printf (p, "%s", "- offset -");
					if (p && p->wide_offsets) {
						r_print_printf (p, "%s", "       ");
					}
				}
			} else {
				delta--;
			}
			if (use_segoff) {
				int seggrn = (p && p->config)? p->config->seggrn: 4;
				ut32 s, a;
				a = addr & 0xffff;
				s = ((addr - a) >> seggrn) & 0xffff;
				snprintf (soff, sizeof (soff), "%04x:%04x ", s, a);
				delta += strlen (soff) - 10;
			} else {
				snprintf (soff, sizeof (soff), "0x%08" PFMT64x, addr);
				delta += strlen (soff) - 9;
			}
			if (compact) {
				delta--;
			}
			for (i = 0; i < delta; i++) {
				r_print_printf (p, "%s", space);
			}
			/* column after number, before hex data */
			r_print_printf (p, "%s", (col == 1)? "|": space);
			if (use_hdroff)  {
				k = addr & 0xf;
				K = (addr >> 4) & 0xf;
			} else {
				k = 0; // TODO: ??? SURE??? config.seek & 0xF;
			}
			if (use_hexa) {
				/* extra padding for offsets > 8 digits */
				for (i = 0; i < inc; i++) {
					r_print_printf (p, "%s", pre);
					if (base < 0) {
						if (i & 1) {
							r_print_printf (p, "%s", space);
						}
					}
					if (use_hdroff) {
						if ((((i + k) >> 4) + K) % 16) {
							r_print_printf (p, "%c%c",
								hex[(((i+k) >> 4) + K) % 16],
								hex[(i + k) % 16]);
						} else {
							r_print_printf (p, " %c", hex[(i + k) % 16]);
						}
					} else {
						r_print_printf (p, " %c", hex[(i + k) % 16]);
					}
					if (i & 1 || !pairs) {
						if (!compact) {
							r_print_printf (p, "%s", col != 1? space: ((i + 1) < inc)? space: "|");
						}
					}
				}
			}
			/* ascii column */
			if (compact) {
				r_print_printf (p, "%s", col > 0? "|": space);
			} else {
				r_print_printf (p, "%s", col == 2? "|": space);
			}
			if (!p || !(p->flags & R_PRINT_FLAGS_NONASCII)) {
				for (i = 0; i < inc; i++) {
					r_print_printf (p, "%c", hex[(i + k) % 16]);
				}
			}
			if (col == 2) {
				r_print_printf (p, "|");
			}
			/* print comment header*/
			if (p && p->use_comments && !compact) {
				if (col != 2) {
					r_print_printf (p, "%s", " ");
				}
				if (!hex_style) {
					r_print_font_print_cfg (p, "scr.font.cmt", " comment");
				}
			}
			r_print_printf (p, "%s", "\n");
		}

		if (c) {
			r_print_printf (p, "%s", Color_RESET);
		}
	}

	// is this necessary?
	if (p) {
		r_print_set_screenbounds (p, addr);
	}
	int rowbytes;
	int rows = 0;
	int bytes = 0;
	int char_pos = 0;
	bool printValue = true;
	bool oPrintValue = true;
	bool isPxr = (p && p->flags & R_PRINT_FLAGS_REFS);
	bool be = p? (p->config? R_ARCH_CONFIG_IS_BIG_ENDIAN (p->config): R_SYS_ENDIAN): R_SYS_ENDIAN;

	for (i = j = 0; i < len; i += (stride? stride: inc)) {
		if (p && p->consb.cons && p->consb.cons->context && p->consb.cons->context->breaked) {
			break;
		}
		if (use_sparse) {
			j = i;
		}
		rowbytes = inc;
		if (use_align) {
			int sz = (p && p->offsize)? p->offsize (p->user, addr + j): -1;
			if (sz > 0) { // flags with size 0 dont work
				rowbytes = sz;
			}
		}

		if (use_sparse) {
			if (i >= sparse_end) {
				sparse_start = i;
				sparse_end = i + 1;
				while (sparse_end < len && buf[sparse_end] == buf[i]) {
					sparse_end++;
				}
			}
			if (sparse_end - sparse_start >= gap_size && i + inc <= len && checkSparse (buf + i, inc, 0)) {
				if (sparse_char != buf[i]) {
					last_sparse = 0;
				}
				if (i + inc == len || (i + 2 * (size_t)inc <= len &&
					checkSparse (buf + i + inc, inc, buf[i]))) {
					if (i + 2 * (size_t)inc >= len || (i + 3 * (size_t)inc <= len &&
						checkSparse (buf + i + 2 * (size_t)inc, inc, buf[i]))) {
						sparse_char = buf[i];
						last_sparse++;
						if (last_sparse == 2) {
							r_print_printf (p, "%s", " ...\n");
							continue;
						}
						if (last_sparse > 2) {
							continue;
						}
					} else {
						last_sparse = 0;
					}
				} else {
					last_sparse = 0;
				}
			} else {
				last_sparse = 0;
			}
		}
		ut64 at = addr + (j * zoomsz);
		if (use_offset && (!isPxr || inc < 4)) {
			r_print_section (p, at);
			r_print_addr (p, at);
		}
		int row_have_cursor = -1;
		ut64 row_have_addr = UT64_MAX;
		if (use_hexa) {
			if (!compact && !isPxr) {
				r_print_printf (p, "%s", (col == 1)? "|": " ");
			}
			for (j = i; j < i + inc; j++) {
				if (j != i && use_align && rowbytes == inc) {
					int sz = (p && p->offsize)? p->offsize (p->user, addr + j): -1;
					if (sz >= 0) {
						rowbytes = bytes;
					}
				}
				if (row_have_cursor == -1) {
					if (p && r_print_cursor_pointer (p, j, 1)) {
						row_have_cursor = j - i;
						row_have_addr = addr + j;
					}
				}
				if (!compact && ((j >= len) || bytes >= rowbytes)) {
					if (col == 1) {
						if (j + 1 >= inc + i) {
							r_print_printf (p, "%s", j % 2? "  |": "| ");
						} else {
							r_print_printf (p, "%s", j % 2? "   ": "  ");
						}
					} else {
						if (base == 32) {
							r_print_printf (p, "%s", (j % 4)? "   ": "  ");
						} else if (base == 10) {
							r_print_printf (p, "%s", j % 2? "     ": "  ");
						} else {
							r_print_printf (p, "%s", j % 2? "   ": "  ");
						}
					}
					continue;
				}
				const char *hl = (hex_style && p && p->offname (p->user, addr + j))? Color_INVERT: NULL;
				if (hl) {
					r_print_printf (p, "%s", hl);
				}
				if (p && (base == 32 || base == 64)) {
					int left = len - i;
					// TODO: check step. it should be 2/4 for base(32) and 8 for base64
					ut64 n = 0;
					size_t sz_n = (base == 64)? sizeof (ut64): (step == 2)? sizeof (ut16): sizeof (ut32);
					sz_n = R_MIN (left, sz_n);
					if (j + sz_n > len) {
						// oob
						j += sz_n;
						continue;
					}
#if R_SYS_ENDIAN
					if (base == 32) {
						// only needed for big endian
						ut32 n32 = 0;
						r_mem_swaporcopy ((ut8 *)&n32, buf + j, 4, be);
						switch (sz_n) {
						case 1:
							n = n32 & 0xff;
							break;
						case 2:
							n = n32 & 0xffff;
							break;
						case 3:
							n = n32 & 0xffffff;
							break;
						case 4:
							n = n32;
							break;
						}
					} else {
						ut64 n64 = 0;
						r_mem_swaporcopy ((ut8 *) &n64, buf + j, 8, be);
						switch (sz_n) {
						case 1:
							n = n64 & 0xff;
							break;
						case 2:
							n = n64 & 0xffff;
							break;
						case 3:
							n = n64 & 0xffffff;
							break;
						case 4:
							n = n64 & 0xffffffff;
							break;
						default:
							n = n64;
							break;
						}
					}
#else
					r_mem_swaporcopy ((ut8 *) &n, buf + j, sz_n, be);
#endif
					r_print_cursor (p, j, sz_n, 1);
					// stub for colors
					if (p && p->colorfor) {
						a = r_print_word_color (p, flag_colors, addr + j, addr, n, true);
						if (a && *a) {
							b = Color_RESET;
						} else {
							a = b = "";
						}
					} else {
						a = b = "";
					}
					printValue = true;
					bool hasNull = false;
					if (isPxr) {
						if (n == 0) {
							if (oPrintValue) {
								hasNull = true;
							}
							printValue = false;
						}
					}
					if (printValue) {
						if (use_offset && !hasNull && isPxr) {
							r_print_section (p, at);
							r_print_addr (p, addr + j * zoomsz);
						}
						if (base == 64) {
							r_print_printf (p, "%s0x%016" PFMT64x "%s  ", a, (ut64) n, b);
						} else if (step == 2) {
							r_print_printf (p, "%s0x%04x%s ", a, (ut16) n, b);
						} else {
							r_print_printf (p, "%s0x%08x%s ", a, (ut32) n, b);
						}
					} else {
						if (hasNull) {
							const char *n = p? p->offname (p->user, addr + j): NULL;
							r_print_section (p, at);
							r_print_addr (p, addr + j * zoomsz);
							r_print_printf (p, "..[ null bytes ]..   00000000 %s\n", r_str_get (n));
						}
					}
					r_print_cursor (p, j, sz_n, 0);
					oPrintValue = printValue;
					j += step - 1;
				} else if (base == -8) {
					if (j + 7 < len) {
						long long w = r_read_ble64 (buf + j, be);
						r_print_cursor (p, j, 8, 1);
						r_print_printf (p, "%23" PFMT64d " ", (st64)w);
						r_print_cursor (p, j, 8, 0);
					}
					j += 7;
				} else if (base == -9) {
					if (j + 7 < len) {
						st64 w = r_read_ble64 (buf + j, be);
						r_print_cursor (p, j, 8, 1);
						r_print_printf (p, "%23" PFMT64u " ", (st64)w);
						r_print_cursor (p, j, 8, 0);
					}
					j += 7;
				} else if (base == -2) { // pxu1
					ut8 w = buf[j];
					r_print_cursor (p, j, 1, 1);
					r_print_printf (p, "%4u ", w);
					r_print_cursor (p, j, 1, 0);
				} else if (base == -1) { // pxd1
					st8 w = r_read_ble8 (buf + j);
					r_print_cursor (p, j, 1, 1);
					r_print_printf (p, "%4d ", w);
					r_print_cursor (p, j, 1, 0);
				} else if (base == -10) {
					if (j + 1 < len) {
						st16 w = r_read_ble16 (buf + j, be);
						r_print_cursor (p, j, 2, 1);
						r_print_printf (p, "%7d ", w);
						r_print_cursor (p, j, 2, 0);
					}
					j += 1;
				} else if (base == 48) { // px3
					if (j + 2 < len) {
						ut32 w = r_read_ble24 (buf + j, be);
						r_print_cursor (p, j, 3, 1);
						r_print_printf (p, "0x%06x ", (w & 0xFFFFff));
						r_print_cursor (p, j, 3, 0);
					}
					j += 2;
				} else if (base == -11) { // pxu2
					if (j + 1 < len) {
						ut16 w = r_read_ble16 (buf + j, be);
						r_print_cursor (p, j, 2, 1);
						r_print_printf (p, "%7u ", (w & 0xFFFF));
						r_print_cursor (p, j, 2, 0);
					}
					j += 1;
				} else if (base == 10) { // "pxd2"
					if (j + 3 < len) {
						int w = r_read_ble32 (buf + j, be);
						r_print_cursor (p, j, 4, 1);
						r_print_printf (p, "%13d ", w);
						r_print_cursor (p, j, 4, 0);
					}
					j += 3;
				} else if (base == 11) { // "pxu"
					if (j + 3 < len) {
						int w = r_read_ble32 (buf + j, be);
						r_print_cursor (p, j, 4, 1);
						r_print_printf (p, "%13u ", w);
						r_print_cursor (p, j, 4, 0);
					}
					j += 3;
				} else {
					if (j >= len) {
						break;
					}
					if (p && use_unalloc && !p->iob.is_valid_offset (p->iob.io, addr + j, false)) {
						char ch = p->io_unalloc_ch;
						char dbl_ch_str[] = { ch, ch, 0 };
						r_print_printf (p, "%s", dbl_ch_str);
					} else {
						r_print_byte (p, addr + j, bytefmt, j, buf[j]);
					}
					bool mustspace = false;
					if (pairs && !compact && (inc & 1)) {
						mustspace = (rows % 2) ? !(j&1) : (j&1);
					} else if (bytes % 2 || !pairs) {
						if (col == 1) {
							if (j + 1 < inc + i) {
								mustspace = !compact;
							} else {
								r_print_printf (p, "%s", "|");
							}
						} else {
							mustspace = !compact;
						}
					}
					if (mustspace) {
						r_print_printf (p, "%s", " ");
					}
				}
				if (hl) {
					r_print_printf (p, "%s", Color_RESET);
				}
				bytes++;
			}
		}
		if (printValue) {
			if (compact) {
				if (col == 0) {
					r_print_printf (p, "%s", " ");
				} else if (col == 1) {
					//r_print_printf (p, "%s", " ");
				} else {
					r_print_printf (p, "%s", (col == 2)? "|": "");
				}
			} else {
				r_print_printf (p, "%s", (col == 2)? "|": " ");
			}
			if (!pairs) {
				if (i + inc > len) {
					const int done = ((i + inc) - len) / 2;
					for (j = 0; j < done; j++) {
						r_print_printf (p, "%s", " ");
					}
				}
			}
			if (!p || !(p->flags & R_PRINT_FLAGS_NONASCII)) {
				bytes = 0;
				size_t end = i + inc;
				for (j = i; j < end; j++) {
					if (j != i && use_align && bytes >= rowbytes) {
						int sz = (p && p->offsize)? p->offsize (p->user, addr + j): -1;
						if (sz >= 0) {
							r_print_printf (p, "%s", " ");
							break;
						}
					}
					if (j >= len || (use_align && bytes >= rowbytes)) {
						break;
					}
					ut8 ch = (use_unalloc && p && !p->iob.is_valid_offset (p->iob.io, addr + j, false))
						? ' ' : buf[j];
					if (p && p->charset_decode && char_pos <= j) {
						ut8 *out = NULL;
						int consumed = 0;
						int olen = p->charset_decode (p->charset_ctx, buf + j, len - j, &out, &consumed);
						if (olen > 0 && out) {
							ut8 c0 = out[0];
							ut8 c1 = (olen > 1)? out[1]: 0;
							if (invalidchar (c0) && invalidchar (c1)) {
								r_print_printf (p, "%c", c0? '.': '?');
							} else {
								r_print_printf (p, "%s", out);
							}
							free (out);
							if (consumed > 1) {
								char_pos = j + consumed;
								j = char_pos - 1;
							}
						} else {
							r_print_byte (p, addr + j, "%c", j, ch);
						}
					} else {
						r_print_byte (p, addr + j, "%c", j, ch);
					}
					bytes++;
				}
			}
			/* ascii column */
			if (col == 2) {
				r_print_printf (p, "%s", "|");
			}
			bool eol = false;
			if (!eol && p && p->flags & R_PRINT_FLAGS_REFS) {
				ut64 off = UT64_MAX;
				if (inc == 8) {
					if (i + sizeof (ut64) - 1 < len) {
						off = r_read_le64 (buf + i);
					}
				} else if (inc == 4) {
					if (i + sizeof (ut32) - 1 < len) {
						off = r_read_le32 (buf + i);
					}
				} else if (inc == 2 && base == 16) {
					if (i + sizeof (ut16) - 1 < len) {
						off = r_read_le16 (buf + i);
						if (off == 0) {
							off = UT64_MAX;
						}
					}
				}
				if (p->hasrefs && off != UT64_MAX) {
					char *rstr = p->hasrefs (p->user, addr + i, false);
					if (R_STR_ISNOTEMPTY (rstr)) {
						r_print_printf (p, " @ %s", rstr);
					}
					free (rstr);
					rstr = p->hasrefs (p->user, off, true);
					if (R_STR_ISNOTEMPTY (rstr)) {
						r_print_printf (p, " %s", rstr);
					}
					free (rstr);
				}
			}
			bool first = true;
			if (eol) {
				// do nothing
			} else if (p && p->use_comments) {
				if (!pairs) {
					for (; j < i + inc; j++) {
						r_print_printf (p, "%s", " ");
					}
				}
				for (j = i; j < i + inc; j++) {
					if (use_align && (j-i) >= rowbytes) {
						break;
					}
					if (p && p->offname) {
						a = p->offname (p->user, addr + j);
						if (p->colorfor && R_STR_ISNOTEMPTY (a)) {
							const char *color = p->colorfor (p->user, addr + j, addr + j, true);
							r_print_printf (p, "%s  ; ", r_str_get (color));
							r_print_font_print_cfg (p, "scr.font.flag", a);
							if (color) {
								r_print_printf (p, "%s", Color_RESET);
							}
						}
					}
					char *comment = p->get_comments (p->user, addr + j);
					if (comment) {
						// r_str_ansi_strip (comment);
						if (p && p->colorfor) {
							a = p->colorfor (p->user, addr + j, addr + j, true);
							if (R_STR_ISEMPTY (a)) {
								a = "";
							}
						} else {
							a = "";
						}
						if (strchr (comment, '\n')) {
							char *s = strdup (comment);
							char *q = s;
							while (true) {
								char *nl = strchr (q, '\n');
								if (nl) {
									*nl = 0;
								}
								if (first) {
									r_print_printf (p, "%s 2; ", a);
									r_print_font_print_cfg (p, "scr.font.cmt", q);
									first = false;
								} else {
									char *a = r_str_pad (NULL, 0, ' ', 8 + (p->cols * 4));
									r_print_printf (p, "%s; ", a);
									r_print_font_print_cfg (p, "scr.font.cmt", q);
									free (a);
								}
						// 		r_print_printf (p, "\n");

								if (!nl) {
									break;
								}
								q = nl + 1;
							}
							free (s);
						} else {
							r_print_printf (p, "%s ; ", a);
							r_print_font_print_cfg (p, "scr.font.cmt", comment);
							// r_print_printf (p, "\n");
						}
						free (comment);
					}
				}
			}
			if (use_align && rowbytes < inc && bytes >= rowbytes) {
				i -= (inc - bytes);
			}
			if (trimlast) {
				if (i + inc < len) {
					r_print_printf (p, "%s", "\n");
				}
			} else {
				r_print_printf (p, "%s", "\n");
			}
		}
		rows++;
		bytes = 0;
		if (p && R_STR_ISNOTEMPTY (p->cfmt)) {
			if (row_have_cursor != -1) {
				int i = 0;
				r_print_printf (p, "%s", " _________");
				if (!compact) {
					r_print_printf (p, "%s", "_");
				}
				for (i = 0; i < row_have_cursor; i++) {
					if (!pairs || (!compact && i % 2)) {
						r_print_printf (p, "%s", "___");
					} else {
						r_print_printf (p, "%s", "__");
					}
				}
				r_print_printf (p, "%s", "__|\n");
				r_print_printf (p, "| cmd.hexcursor = %s\n", p->cfmt);
				p->coreb.cmdf (p->coreb.core,
						"%s @ 0x%08"PFMT64x, p->cfmt, row_have_addr);
			}
		}
	}
	RVecPrintColorSpan_free (flag_colors);
}

static int print_strbuf_printf(RCons *cons, const char *fmt, ...) {
	RStrBuf *sb = cons->user;
	const size_t len = r_strbuf_length (sb);
	va_list ap;
	va_start (ap, fmt);
	bool appended = r_strbuf_vappendf (sb, fmt, ap);
	va_end (ap);
	return appended? (int)(r_strbuf_length (sb) - len): -1;
}

R_API void r_print_hexdump_strbuf(RPrint *p, RStrBuf *sb, ut64 addr, const ut8 *buf, int len, int base, int step, size_t zoomsz) {
	R_RETURN_IF_FAIL (p && sb);
	RCons cons = { 0 };
	cons.context = p->consb.cons? p->consb.cons->context: NULL;
	cons.user = sb;
	RPrint print = *p;
	print.consb.cons = &cons;
	print.consb.cb_printf = print_strbuf_printf;
	r_print_hexdump (&print, addr, buf, len, base, step, zoomsz);
}

R_API void r_print_hexdump_simple(const ut8 *buf, int len) {
	r_print_hexdump (NULL, 0, buf, len, 16, 16, 0);
}

static const char* getbytediff(RPrint *p, char *fmt, size_t fmt_size, ut8 a, ut8 b) {
	if (*fmt) {
		if (a == b) {
			snprintf (fmt, fmt_size, "%s%02x" Color_RESET, p->consb.cons->context->pal.graph_true, a);
		} else {
			snprintf (fmt, fmt_size, "%s%02x" Color_RESET, p->consb.cons->context->pal.graph_false, a);
		}
	} else {
		snprintf (fmt, fmt_size, "%02x", a);
	}
	return fmt;
}

static const char* getchardiff(RPrint *p, char *fmt, size_t fmt_size, ut8 a, ut8 b) {
	const char ch = IS_PRINTABLE (a)? a: '.';
	if (*fmt) {
		if (a == b) {
			snprintf (fmt, fmt_size, "%s%c" Color_RESET, p->consb.cons->context->pal.graph_true, ch);
		} else {
			snprintf (fmt, fmt_size, "%s%c" Color_RESET, p->consb.cons->context->pal.graph_false, ch);
		}
	} else {
		snprintf (fmt, fmt_size, "%c", ch);
	}
	return fmt;
}

#define BD(a, b) getbytediff (p, fmt, sizeof (fmt), (a)[i + j], (b)[i + j])
#define CD(a, b) getchardiff (p, fmt, sizeof (fmt), (a)[i + j], (b)[i + j])

static ut8* M(const ut8 *b, int len) {
	ut8 *r = malloc (len + 16);
	if (r) {
		memset (r, 0xff, len + 16);
		memcpy (r, b, len);
	}
	return r;
}

// TODO: add support for cursor
R_API void r_print_hexdiff(RPrint *p, ut64 aa, const ut8 *_a, ut64 ba, const ut8 *_b, int len, int scndcol) {
	char linediff, fmt[64];
	int color = (p && (p->flags & R_PRINT_FLAGS_COLOR));
	int diffskip = (p && (p->flags & R_PRINT_FLAGS_DIFFOUT));
	int i, j, min;
	ut8 *a = M (_a, len);
	ut8 *b = M (_b, len);
	if (!a || !b) {
		free (a);
		free (b);
		return;
	}
	for (i = 0; i < len; i += 16) {
		min = R_MIN (16, len - i);
		linediff = (memcmp (a + i, b + i, min))? '!': '|';
		if (diffskip && linediff == '|') {
			continue;
		}
		r_print_printf (p, "0x%08" PFMT64x " ", aa + i);
		for (j = 0; j < min; j++) {
			*fmt = color;
			r_print_cursor (p, i + j, 1, 1);
			r_print_printf (p, "%s", BD (a, b));
			r_print_cursor (p, i + j, 1, 0);
		}
		r_print_printf (p, " ");
		for (j = 0; j < min; j++) {
			*fmt = color;
			r_print_cursor (p, i + j, 1, 1);
			r_print_printf (p, "%s", CD (a, b));
			r_print_cursor (p, i + j, 1, 0);
		}
		if (scndcol) {
			r_print_printf (p, " %c 0x%08" PFMT64x " ", linediff, ba + i);
			for (j = 0; j < min; j++) {
				*fmt = color;
				r_print_cursor (p, i + j, 1, 1);
				r_print_printf (p, "%s", BD (b, a));
				r_print_cursor (p, i + j, 1, 0);
			}
			r_print_printf (p, " ");
			for (j = 0; j < min; j++) {
				*fmt = color;
				r_print_cursor (p, i + j, 1, 1);
				r_print_printf (p, "%s", CD (b, a));
				r_print_cursor (p, i + j, 1, 0);
			}
			r_print_printf (p, "\n");
		} else {
			r_print_printf (p, " %c\n", linediff);
		}
	}
	free (a);
	free (b);
}

R_API R_OWNED char *r_print_bytes(RPrint *p, const ut8 *buf, int len, const char *fmt, const char sep) {
	R_RETURN_VAL_IF_FAIL (fmt && buf && len > 0, NULL);
	size_t i;
	RStrBuf *sb = r_strbuf_new ("");
	for (i = 0; i < len; i++) {
		r_strbuf_appendf (sb, fmt, buf[i]);
		if (sep && i + 1 < len) {
			r_strbuf_appendf (sb, "%c", sep);
		}
	}
	return r_strbuf_drain (sb);
}

R_API void r_print_raw(RPrint *p, ut64 addr, const ut8 *buf, int len, int offlines) {
	switch (offlines) {
	case 0:
		p->consb.cb_write (p->consb.cons, buf, len);
		break;
	case 2:
	{
		int i, j, cols = p->cols * 4;
		char ch;
		for (i = 0; i < len; i += cols) {
			r_print_printf (p, "0x%08"PFMT64x"  ", addr + i);
			for (j = 0; j < cols; j++) {
				if ((i + j) >= len) {
					break;
				}
				ch = buf[i + j];
				if (p->cur_enabled) {
					r_print_cursor (p, i + j, 1, 1);
					r_print_printf (p, "%c", IS_PRINTABLE (ch)? ch: ' ');
					r_print_cursor (p, i + j, 1, 0);
				} else {
					r_print_printf (p, "%c", IS_PRINTABLE (ch)? ch: ' ');
				}
			}
			r_print_printf (p, "\n");
		}
		break;
	}
	default:
	{
		const ut8 *o, *q;
		ut64 off;
		bool mustbreak = false;
		int i, linenum_abs, linenum = 1;
		o = q = buf;
		i = 0;
		do {
			off = addr + (int) (size_t) (q - buf);
			linenum_abs = r_util_lines_getline (p->lines_cache, p->lines_cache_sz, off);
			if (p->lines_cache_sz > 0 && p->lines_abs) {
				r_print_printf (p, "%d 0x%08" PFMT64x " ", linenum_abs, off);
			} else {
				r_print_printf (p, "+%d 0x%08" PFMT64x " ", linenum, off);
			}
			for (; i < len && *q && *q != '\n'; q++, i++) {
				// just loop
			}
			if ((i + 1) >= len || !*q) {
				mustbreak = true;
			}
			if ((q - o) > 0) {
				p->consb.cb_write (p->consb.cons, o, (int) (size_t) (q - o));
			}
			r_print_printf (p, "\n");
			linenum++;
			q++;
			o = q;
			i++;
		} while (!mustbreak);
		break;
	}
	}
}

#if 0
// unused
R_API char *r_print_c(RPrint *p, const ut8 *str, int len) {
	int i, inc = p->width / 6;
	const char *namenm = p->codevarname;
	char *namesz = NULL;
	RStrBuf *sb = r_strbuf_new ("");
	if (R_STR_ISEMPTY (namenm)) {
		namenm = "buffer";
		namesz = strdup ("_BUFFER_SIZE");
	} else {
		namesz = r_str_newf ("_%s_SIZE", namenm);
		r_str_case (namesz, true);
	}

	r_strbuf_appendf (sb, "#define %s %d\n"
		"unsigned char %s[%s] = {\n", namesz, len, namenm, namesz);
	free (namesz);
	for (i = 0; !r_print_is_interrupted () && i < len;) {
		char *bs = r_print_byte_str (p, (ut64)i, "0x%02x", i, str[i]);
		r_strbuf_append (sb, ", ");
		i++;
		if (i < len) {
			r_strbuf_append (sb, ", ");
		}
		if (!(i % inc)) {
			r_strbuf_append (sb, "\n");
		}
	}
	r_strbuf_append (sb, "};\n");
	return r_strbuf_drain (sb);
}
#endif

R_API void r_print_spinbar(RPrint *p, const char *msg) {
	R_RETURN_IF_FAIL (p);
	p->spinpos++;
	const char *a[6] = {
		"/", "-", "\\", "|",
	};
#if 0
	const char *_a[6] = {
		"_", ".", "-", "`", "-", "."
	};
	const char *u[] = {
		"⠇", "⢰" , "⢸"
		"⢹",
		"⣰",
	};
	const char *n[10] = {
		"⣿", // 0
		"⢺", // 1
		"⣝", // 2
		"⡑", // 3
		"⢳", // 4
		"⣯", // 6
		"⡝", // 7
		"⣭", // 8
		"⢻", // 9
	};
#endif
	int x = p->spinpos % 4; // 6;
	if (msg) {
		free (p->spinmsg);
		p->spinmsg = strdup (msg);
	}
	eprintf (R_CONS_CLEAR_LINE"\r[%s] %s", a[x], r_str_get (p->spinmsg));
	fflush (stderr);
}

/* TODO: handle screen width */
R_API void r_print_progressbar(RPrint *p, int pc, int _cols, const char *title) {
	R_RETURN_IF_FAIL (p);
	const bool utf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	// TODO: add support for colors
	int i, cols = (_cols == -1)? 78: _cols;
	const char *h_line = utf8 ? RUNE_LONG_LINE_HORIZ : "-";
	const char *block = utf8 ? R_UTF8_BLOCK : "#";

	pc = R_MAX (0, R_MIN (100, pc));
	if (p->flags & R_PRINT_FLAGS_HEADER) {
		r_print_printf (p, "%4d%% ", pc);
	}
	cols -= 15;
#if 1
	r_print_printf (p, "[");
	for (i = cols * pc / 100; i; i--) {
		r_print_printf (p, "%s", block);
	}
	for (i = cols - (cols * pc / 100); i; i--) {
		r_print_printf (p, "%s", h_line);
	}
	r_print_printf (p, "]");
#else
	// TODO .implement more precisse progressbars
	double ratio = (double)pc / cols;
	eprintf ("radtio %lf\n", ratio);
	// const char *portion[] = { "·", "▏", "▍", "▋", "▊", "█","█"};
	const char *portion[] = { " ", "▏", "▍", "▋", "▊", "█","█"};
	int a = (cols * pc) / 100;
	int b = cols - (a % cols);
	int c = a - b;

	int jeje = ratio * a;
	int jeje2 = ratio * a;

	// TODO: honor scr.demo here and make some animation
	// for (i = (cols * pc) / 100; i; i--) {
	for (i = 0; i < a - 1; i++) {
		r_print_printf (p, "%s", block);
	}
	int r = ((pc * 100) / cols);
	int d = (c / 100) / 6;
	int k = r - a;
	// eprintf ("DD %d\n", jeje - a);
	// eprintf ("%d: cols=%d a: %d %d %d %d r=%d\n", pc, cols, a, b,c,d, r);
	r_print_printf (p, "%s", portion[k%6]);
	for (i = cols - a; i; i--) {
		r_print_printf (p, " ");
		// r_print_printf (p, "·");
	}
#endif
}

/* TODO: handle screen width */
R_API void r_print_progressbar_with_count(RPrint *p, unsigned int pc, unsigned int total, int _cols, bool reset_line) {
	R_RETURN_IF_FAIL (p);
	int i, cols = (_cols == -1)? 78: _cols;
	const bool enable_colors = p && (p->flags & R_PRINT_FLAGS_COLOR);
	const char *h_line = (p->flags & R_PRINT_FLAGS_USEUTF8) ? RUNE_LONG_LINE_HORIZ : "-";
	const char *block = (p->flags & R_PRINT_FLAGS_USEUTF8) ? R_UTF8_BLOCK : "#";

	total = R_MAX (1, total);
	pc = R_MAX (0, R_MIN (total, pc));
	if (reset_line) {
		r_print_printf (p, "\r");
	}
	if (p->flags & R_PRINT_FLAGS_HEADER) {
		if (enable_colors) {
			r_print_printf (p, "%s%4d%s%% %s%6d%s/%6d%s ", Color_GREEN, pc * 100 / total, Color_RESET, Color_GREEN, pc, Color_RESET, total, Color_YELLOW);
		} else {
			r_print_printf (p, "%4d%% %6d/%6d ", pc * 100 / total, pc, total);
		}
		// TODO: determine string length of the numbers
		cols -= 20;
	}
	if (cols > 0) {
		if (enable_colors) {
			r_print_printf (p, "[%s", Color_YELLOW);
		} else {
			r_print_printf (p, "[");
		}
		for (i = cols * pc / total; i; i--) {
			r_print_printf (p, "%s", block);
		}
		if (enable_colors) {
			r_print_printf (p, "%s", Color_RESET);
		}
		for (i = cols - (cols * pc / total); i; i--) {
			r_print_printf (p, "%s", h_line);
		}
		if (enable_colors) {
			r_print_printf (p, "%s]", Color_RESET);
		} else {
			r_print_printf (p, "]");
		}
	}
}

R_API void r_print_rangebar(RPrint *p, ut64 startA, ut64 endA, ut64 min, ut64 max, int cols) {
	const bool useutf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	const char *h_line = useutf8 ? RUNE_LONG_LINE_HORIZ : "-";
	const char *block = useutf8 ? R_UTF8_BLOCK : "#";
	const bool show_colors = p->flags & R_PRINT_FLAGS_COLOR;
	int j = 0;
	RStrBuf *sb = r_strbuf_new ("|");
	if (cols < 1) {
		cols = 1;
	}
	int mul = (max - min) / cols;
	bool isFirst = true;
	for (j = 0; j < cols; j++) {
		ut64 startB = min + (j * mul);
		ut64 endB = min + (((ut64)j + 1) * (ut64)mul);
		if (R_INBETWEEN (startA, endA, startB, endB)) {
			if (show_colors & isFirst) {
				r_strbuf_append (sb, Color_GREEN);
				isFirst = false;
			}
			r_strbuf_append (sb, block);
		} else {
			if (!isFirst) {
				// TODO: bug? this cb_printf leaks output outside the strbuf being accumulated
				p->consb.cb_printf (p->consb.cons, Color_RESET);
			}
			r_strbuf_append (sb, h_line);
		}
	}
	r_strbuf_append (sb, "|");
	char *s = r_strbuf_drain (sb);
	r_print_printf (p, "%s", s);
	free (s);
}

R_API void r_print_zoom_buf(RPrint *p, RPrintZoomCallback cb, void *user, ut64 from, ut64 to, int len, int maxlen) {
	ut8 *bufz = NULL, *bufz2 = NULL;
	int i, j = 0;
	ut64 size = (to - from);
	size = len? size / len: 0;

	if (maxlen < 2) {
		maxlen = 1024 * 1024;
	}
	if (size > maxlen) {
		size = maxlen;
	}
	if (size < 1) {
		size = 1;
	}
	if (len < 1) {
		len = 1;
	}

	bufz = (ut8 *) calloc (1, len);
	if (!bufz) {
		return;
	}
	bufz2 = (ut8 *) calloc (1, size);
	if (!bufz2) {
		free (bufz);
		return;
	}
	for (i = 0; i < len; i++) {
		if (p->consb.cons->context->breaked) {
			break;
		}
		if (p->iob.read_at (p->iob.io, from + j, bufz2, size) != size) {
			break;
		}
		bufz[i] = cb (user, p->zoom->mode, from + j, bufz2, size);
		j += size;
	}
	free (bufz2);
	free (p->zoom->buf);
	p->zoom->buf = bufz;
	p->zoom->from = from;
	p->zoom->to = to;
	p->zoom->size = len;
}

R_API void r_print_zoom(RPrint *p, RPrintZoomCallback cb, void *user, ut64 from, ut64 to, int len, int maxlen) {
	ut64 size = (to - from);
	r_print_zoom_buf (p, cb, user, from, to, len, maxlen);
	size = len? size / len: 0;
	p->flags &= ~R_PRINT_FLAGS_HEADER;
	r_print_hexdump (p, from, p->zoom->buf, p->zoom->size, 16, 1, size);
	p->flags |= R_PRINT_FLAGS_HEADER;
}

static inline void printHistBlock(RPrint *p, int k, int cols) {
	RConsPrintablePalette *pal = &p->consb.cons->context->pal;
	const bool useutf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	const char *h_line = useutf8 ? RUNE_LONG_LINE_HORIZ : "-";
	const char *block = useutf8 ? R_UTF8_BLOCK : "#";
	const char *kol[5];
	kol[0] = pal->nop;
	kol[1] = pal->mov;
	kol[2] = pal->cjmp;
	kol[3] = pal->jmp;
	kol[4] = pal->call;
	if (cols < 1) {
		cols = 1;
	}
	const bool show_colors = (p && (p->flags & R_PRINT_FLAGS_COLOR));
	if (show_colors) {
		int idx = (int) ((k * 5) / cols);
		const char *str = kol[idx % 5];
		if (p->histblock) {
			r_print_printf (p, "%s%s%s", str, block, Color_RESET);
		} else {
			r_print_printf (p, "%s%s%s", str, h_line, Color_RESET);
		}
	} else {
		if (p->histblock) {
			r_print_printf (p, "%s", block);
		} else {
			r_print_printf (p, "%s", h_line);
		}
	}
}

R_API void r_print_fill(RPrint *p, const ut8 *arr, int size, ut64 addr, int step) {
	R_RETURN_IF_FAIL (p && arr);
	const bool show_colors = (p && (p->flags & R_PRINT_FLAGS_COLOR));
	const bool show_offset = (p && (p->flags & R_PRINT_FLAGS_OFFSET));
	bool useutf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	const char *v_line = useutf8 ? RUNE_LINE_VERT : "|";
	int i = 0, j;

#define INC 5
#if TOPLINE
	if (arr[0] > 1) {
		r_print_printf (p, "         ");
		if (addr != UT64_MAX && step > 0) {
			r_print_printf (p, "           ");
		}
		if (arr[0] > 1) {
			for (i = 0; i < arr[0]; i += INC) {
				r_print_printf (p, h_line);
			}
		}
		r_print_printf (p, "\n");
	}
#endif
	// get the max of columns
	int cols = 0;
	for (i = 0; i < size; i++) {
		cols = arr[i] > cols ? arr[i] : cols;
	}
	int div = R_MAX (255 / (p->cols * 3), 1);
	cols /= div;
	for (i = 0; i < size; i++) {
		if (addr != UT64_MAX && step > 0) {
			ut64 at = addr + (i * step);
			if (show_offset) {
				if (p->cur_enabled) {
					if (i == p->cur) {
						r_print_printf (p, Color_INVERT"> 0x%08" PFMT64x " "Color_RESET, at);
						if (p->num) {
							p->num->value = at;
						}
					} else {
						r_print_printf (p, "  0x%08" PFMT64x " ", at);
					}
				} else {
					r_print_printf (p, "0x%08" PFMT64x " ", at);
				}
			}
			r_print_printf (p, "%03x %04x %s", i, arr[i], v_line);
		} else {
			r_print_printf (p, "%s", v_line);
		}
		for (j = 0; j < arr[i] / div; j++) {
			printHistBlock (p, j, cols);
		}
		if (show_colors) {
			r_print_printf (p, "%s", Color_RESET);
		}
		r_print_printf (p, "\n");
	}
}

R_API void r_print_2bpp_row(RPrint *p, ut8 *buf, const char **colors) {
	const bool useColor = p? (p->flags & R_PRINT_FLAGS_COLOR): false;
	int i, c = 0;
	for (i = 0; i < 8; i++) {
		if (buf[1] & ((1 << 7) >> i)) {
			c = 2;
		}
		if (buf[0] & ((1 << 7) >> i)) {
			c++;
		}
		const char *chstr = ".=*@";
		const char ch = chstr[c % 4];
		if (useColor) {
			const char *color = colors[c]; // c is by definition 0, 1, 2 or 3
			if (p) {
				r_print_printf (p, "%s%c%c"Color_RESET, color, ch, ch);
			} else {
				printf ("%s%c%c"Color_RESET, color, ch, ch);
			}
		} else {
			if (p) {
				r_print_printf (p, "%c%c", ch, ch);
			} else {
				printf ("%c%c", ch, ch);
			}
		}
		c = 0;
	}
}

static void r_print_2bpp_newline(RPrint *p, bool useColor) {
	if (p) {
		if (useColor) {
			r_print_printf (p, Color_RESET "\n");
		} else {
			r_print_printf (p, "\n");
		}
	} else {
		printf ("\n");
	}
}

R_API void r_print_2bpp_tiles(RPrint *p, ut8 *buf, size_t buflen, ut32 tiles, const char **colors) {
	if (!tiles) {
		return;
	}
	if (!colors) {
		colors = (const char *[]) {
			Color_BGWHITE,
			Color_BGRED,
			Color_BGBLUE,
			Color_BGBLACK,
		};
	}
	int i, r;
	const bool useColor = p? (p->flags & R_PRINT_FLAGS_COLOR): false;
	int rows = buflen / tiles;
	int row, delta = 0;
	// hex.cols = 64 = 256 byte stride
	int stride = tiles * 16;
	bool eof = false;
	for (row = 1; row < rows; row++) {
		for (i = 0; i < 8 && !eof; i++) {
			for (r = 0; r < tiles; r++) {
				//int off = delta + 2 * i + r * 16;
				int off = delta + (2 * i) + (r * 16);
				if (off >= buflen) {
					eof = true;
					break;
				}
				r_print_2bpp_row (p, buf + off, colors);
			}
			r_print_2bpp_newline (p, useColor);
		}
		delta += stride;
	}
}

// probably move somewhere else. RPrint doesnt needs to know about the R_ANAL_ enums
R_API const char* r_print_color_op_type(RPrint *p, ut32 anal_type) {
	RConsPrintablePalette *pal = &p->consb.cons->context->pal;
	switch (anal_type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_NOP:
		return pal->nop;
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_MOD:
	case R_ANAL_OP_TYPE_LENGTH:
		return pal->math;
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_NOR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SAL:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_ROR:
	case R_ANAL_OP_TYPE_CPL:
		return pal->bin;
	case R_ANAL_OP_TYPE_IO:
		return pal->swi;
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_UJMP:
		return pal->ujmp;
	case R_ANAL_OP_TYPE_IJMP:
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_IRJMP:
	case R_ANAL_OP_TYPE_MJMP:
		return pal->jmp;
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_UCJMP:
	case R_ANAL_OP_TYPE_SWITCH:
		return pal->cjmp;
	case R_ANAL_OP_TYPE_CMP:
	case R_ANAL_OP_TYPE_ACMP:
		return pal->cmp;
	case R_ANAL_OP_TYPE_UCALL:
		return pal->ucall;
	case R_ANAL_OP_TYPE_ICALL:
	case R_ANAL_OP_TYPE_RCALL:
	case R_ANAL_OP_TYPE_IRCALL:
	case R_ANAL_OP_TYPE_UCCALL:
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_CCALL:
		return pal->call;
	case R_ANAL_OP_TYPE_NEW:
	case R_ANAL_OP_TYPE_SWI:
		return pal->swi;
	case R_ANAL_OP_TYPE_ILL:
	case R_ANAL_OP_TYPE_TRAP:
		return pal->trap;
	case R_ANAL_OP_TYPE_CRET:
	case R_ANAL_OP_TYPE_RET:
		return pal->ret;
	case R_ANAL_OP_TYPE_CAST:
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_CMOV: // TODO: add cmov cathegory?
		return pal->mov;
	case R_ANAL_OP_TYPE_PUSH:
	case R_ANAL_OP_TYPE_UPUSH:
	case R_ANAL_OP_TYPE_RPUSH:
	case R_ANAL_OP_TYPE_LOAD:
		return pal->push;
	case R_ANAL_OP_TYPE_POP:
	case R_ANAL_OP_TYPE_STORE:
		return pal->pop;
	case R_ANAL_OP_TYPE_CRYPTO:
		return pal->crypto;
	case R_ANAL_OP_TYPE_NULL:
		return pal->other;
	case R_ANAL_OP_TYPE_UNK:
	default:
		return pal->invalid;
	}
}

static void colorize_append(RStrBuf *sb, const char *src, char ch) {
	if (src) {
		r_strbuf_append (sb, src);
	}
	if (ch) {
		r_strbuf_append_n (sb, &ch, 1);
	}
}

static bool issymbol(char c) {
	switch (c) {
	case '$':
	case ':':
	case '+':
	case '-':
	/* case '/': not good for dalvik */
	case '>':
	case '<':
	case '(':
	case ')':
	case '*':
	case '%':
	case ']':
	case '[':
	case ',':
	case ' ':
	case '{':
	case '}':
		return true;
	default:
		return false;
	}
}

static bool check_arg_name(RPrint *print, char *p, ut64 func_addr) {
	if (func_addr && print->exists_var) {
		int z;
		for (z = 0; p[z] && (isalpha (p[z] & 0xff) || isdigit (p[z] & 0xff) || p[z] == '_'); z++) {
			;
		}
		char tmp = p[z];
		p[z] = '\0';
		bool ret = print->exists_var (print, func_addr, p);
		p[z] = tmp;
		return ret;
	}
	return false;
}

static bool ishexprefix(char *p) {
	return (p[0] == '0' && p[1] == 'x');
}

static bool is_not_token(const char p) {
	if (isalpha (p & 0xff) || isdigit (p & 0xff)) {
		return true;
	}
	switch (p) {
	case '.':
	case '_':
		return true;
	}
	return false;
}

static bool is_flag(const char *p) {
	while (*p && !isalpha (*p & 0xff) && !isdigit (*p & 0xff)) {
		if (*p == 0x1b) {
			while (*p && *p != 'm') {
				p++;
			}
			if (!*p) {
				break;
			}
		}
		p++;
	}
	const char *e = p;
	while (*e && is_not_token (*e)) {
		e++;
	}
	if (*p == 'r' && isdigit (p[1] & 0xff)) {
		p++;
	}
	return (e - p) > 3;
}

static const char *theme_immediate_color(const RConsContext *ctx, size_t index) {
#define IMM_COLOR(field) { r_offsetof (RConsPalette, field), r_offsetof (RConsPrintablePalette, field) }
	static const struct {
		size_t raw;
		size_t printable;
	} colors[R_PRINT_IMM_COLORS] = {
		IMM_COLOR (b0x00),
		IMM_COLOR (b0x7f),
		IMM_COLOR (b0xff),
		IMM_COLOR (fname),
		IMM_COLOR (nop),
		IMM_COLOR (push),
		IMM_COLOR (diff_match),
	};
#undef IMM_COLOR
	const RColor *raw = (const RColor *) ((const ut8 *)&ctx->cpal + colors[index].raw);
	const char *color = *(char *const *) ((const ut8 *)&ctx->pal + colors[index].printable);
	return raw->a == ALPHA_FG && R_STR_ISNOTEMPTY (color)? color: NULL;
}

static const char *foreground_sgr(const char *color) {
	color += 2;
	while (color[0] && color[1] == ';') {
		color += 2;
	}
	return color;
}

static void immediate_colors_init(RPrintImmColors *colors, const RConsContext *ctx) {
	const char *styles[R_PRINT_IMM_COLORS];
	size_t i, j;
	for (i = 0; i < R_PRINT_IMM_COLORS; i++) {
		const char *color = theme_immediate_color (ctx, i);
		if (!color || !r_str_startswith (color, "\x1b[")) {
			continue;
		}
		const char *sgr = foreground_sgr (color);
		for (j = 0; j < colors->count; j++) {
			if (!strcmp (sgr, styles[j])) {
				break;
			}
		}
		if (j == colors->count) {
			styles[j] = sgr;
			colors->palette[colors->count++] = i;
		}
	}
	if (colors->count > 1) {
		colors->assignments = ht_uu_new0 ();
		colors->available = (1ULL << colors->count) - 1;
	}
	colors->initialized = true;
}

static size_t immediate_color_slot(RPrintImmColors *colors, ut64 value) {
	const size_t preferred = value % colors->count;
	if (colors->assignments) {
		bool found;
		const ut64 slot = ht_uu_find (colors->assignments, value, &found);
		if (found) {
			return slot;
		}
		if (colors->available) {
			const ut64 remaining = colors->available & (UT64_MAX << preferred);
			const int next = r_bits_ctz64 (remaining? remaining: colors->available);
			if (ht_uu_insert (colors->assignments, value, next)) {
				colors->available &= ~(1ULL << next);
				return next;
			}
		}
	}
	return preferred;
}

static const char *immediate_color(const RConsContext *ctx, RPrintImmColors *colors, ut64 value, const char *fallback) {
	size_t index;
	if (colors) {
		if (!colors->initialized) {
			immediate_colors_init (colors, ctx);
		}
		if (!colors->count) {
			return fallback;
		}
		index = colors->palette[immediate_color_slot (colors, value)];
	} else {
		index = value % R_PRINT_IMM_COLORS;
	}
	const char *color = theme_immediate_color (ctx, index);
	return color? color: fallback;
}

R_IPI bool r_print_reg_rainbow_enabled (RPrint *print);
R_IPI char *r_print_reg_rainbow_color (RPrint *print, const char *p);

R_API char *r_print_colorize_opcode_scoped(RPrint *print, char *p, const char *reg, const char *num, bool partial_reset, ut64 func_addr, RPrintImmColors *colors) {
	R_RETURN_VAL_IF_FAIL (print && reg && num, NULL);
	bool expect_reg = true;
	int i, k, is_mod, is_float = 0, is_arg = 0;
	bool was_ansi = false;
	bool was_ansi_reset = false;
	const char *reset = partial_reset ? Color_RESET_NOBG : Color_RESET;
	const size_t reset_len = strlen (reset);
	const size_t ansi_reset_len = strlen (Color_RESET);
	const size_t ansi_reset_nb_len = strlen (Color_RESET_NOBG);
	char previous = '\0';
	RCons *cons = print->consb.cons;
	const char *color_flag = cons? cons->context->pal.flag: NULL;
	const char *var_type = cons? cons->context->pal.var_type: NULL;
	const RConsContext *imm_context = cons && (print->flags & R_PRINT_FLAGS_UNIQIMM) && cons->context->color_mode
		? cons->context: NULL;
	RStrBuf sb;

	if (R_STR_ISEMPTY (p)) {
		return NULL;
	}
#if 0
	// bool is_jmp = p && (*p == 'j' || ((*p == 'c') && (p[1] == 'a')))? 1: 0;
	// uncomment to ignore color of call/jmp arguments and inherit the op one
	if (is_jmp) {
		return strdup (p);
	}
#endif
	r_str_trim (p);
	r_strbuf_init (&sb);
	r_strbuf_reserve (&sb, strlen (p) * 2);
	for (i = 0; p[i]; i++) {
		const bool prev_was_ansi = was_ansi;
		const bool prev_was_ansi_reset = was_ansi_reset;
		was_ansi = false;
		was_ansi_reset = false;
		if (i > 0 && p[i - 1] == ' ' && (p[i] == '0' && p[i + 1] == 0)) {
			colorize_append (&sb, imm_context? immediate_color (imm_context, colors, 0, num): num, '0');
			i++;
			break;
		}
		const bool negative = p[i] == '-' && isdigit ((ut8)p[i + 1]);
		const bool color_sign = negative && imm_context && !prev_was_ansi && issymbol (previous);
		if (negative) {
			if (!color_sign) {
				colorize_append (&sb, num, '-');
			}
			i++;
		}
		/* colorize numbers */
		const bool is_number = (ishexprefix (p + i) && previous != ':')
			|| (isdigit (p[i] & 0xff) && issymbol (previous));
		if (!prev_was_ansi && is_number) {
			const char *num2 = num;
			ut64 n = r_num_get (NULL, p + i);
			const char *name = (print->offname && color_flag && print->offname (print->user, n))? color_flag: NULL;
			if (name) {
				num2 = name;
			} else if (imm_context) {
				num2 = immediate_color (imm_context, colors, negative? -n: n, num);
			}
			r_strbuf_append (&sb, num2);
			if (color_sign) {
				r_strbuf_append_n (&sb, "-", 1);
			}
		}
		previous = p[i];
		if (is_arg && r_print_reg_rainbow_enabled (print) && (i < 1 || issymbol (p[i - 1]))
			&& (isalpha (p[i] & 0xff) || p[i] == '_')) {
			char *color = r_print_reg_rainbow_color (print, p + i);
			if (color) {
				r_strbuf_append (&sb, color);
				free (color);
			}
		}
		switch (p[i]) {
		case 0x1b: {
			const char *ansi = p + i;
			while (p[i] && p[i] != 'm') {
				i++;
			}
			if (p[i] == 'm') {
				i++;
			}
			const size_t ansi_len = p + i - ansi;
			r_strbuf_append_n (&sb, ansi, ansi_len);
			was_ansi_reset = (ansi_len == ansi_reset_len && !memcmp (ansi, Color_RESET, ansi_reset_len))
				|| (ansi_len == ansi_reset_nb_len && !memcmp (ansi, Color_RESET_NOBG, ansi_reset_nb_len));
			was_ansi = true;
			i--;
			continue;
		}
		case '$':
			colorize_append (&sb, num, '$');
			continue;
		case '+':
		case '-':
		case '/':
		case '>':
		case '<':
		case '(':
		case ')':
		case '*':
		// case '%': // fix at&t reg colors
		case ']':
		case '[':
		case ',':
			/* ugly trick for dalvik */
			if (is_float) {
				/* do nothing, keep going until next */
				is_float = 0;
			} else if (is_arg) {
				if (prev_was_ansi && prev_was_ansi_reset) {
					break;
				}
				bool found_var = check_arg_name (print, p + i + 1, func_addr);
				colorize_append (&sb, reset, p[i]);
				const char *np = p + i + 1;
				while (*np && isspace (*np & 0xff)) {
					np++;
				}
				const bool next_is_num = (*np == '$' || isdigit (*np & 0xff));
				const bool immediate_space = isspace (p[i + 1] & 0xff);
				if (!(next_is_num && (p[i] == '[' || !immediate_space))) {
					const char *color = reg;
					if (found_var && var_type) {
						color = var_type;
					}
					expect_reg = false;
					if (is_flag (p + i) && color_flag) {
						color = color_flag;
					}
					r_strbuf_append (&sb, color);
				}
				continue;
			}
			break;
		case ' ':
			is_arg = 1;
			if (prev_was_ansi) {
				break;
			}
			// find if next ',' before ' ' is found
			is_mod = 0;
			is_float = 0;
			for (k = i + 1; p[k]; k++) {
				if (p[k] == 'e' && p[k + 1] == '+') {
					is_float = 1;
					break;
				}
				if (p[k] == ' ') {
					break;
				}
				if (p[k] == ',') {
					is_mod = 1;
					break;
				}
			}
			if (is_float) {
				r_strbuf_append (&sb, num);
			}
			if (!p[k]) {
				is_mod = 1;
			}
			if (is_mod) {
				// COLOR FOR REGISTER
				if (is_flag (p + i)) {
					if (color_flag) {
						r_strbuf_append (&sb, color_flag);
					}
				} else {
					if (expect_reg) {
						r_strbuf_append (&sb, reg);
					}
				}
			}
			break;
		case '0': /* address */
			if (p[i + 1] == 'x') {
				if ((print->flags & R_PRINT_FLAGS_SECSUB) && print->iob.map_get_at) {
					RIOMap *map = print->iob.map_get_at (print->iob.io, r_num_get (NULL, p + i));
					if (map && map->name) {
						colorize_append (&sb, map->name, '.');
					}
				}
			}
			break;
		}
		colorize_append (&sb, NULL, p[i]);
	}
	const char *out = r_strbuf_get (&sb);
	size_t len = r_strbuf_length (&sb);
	if (len < reset_len || memcmp (out + len - reset_len, reset, reset_len)) {
		r_strbuf_append (&sb, reset);
	}
	return r_strbuf_drain_nofree (&sb);
}

R_API char *r_print_colorize_opcode(RPrint *print, char *p, const char *reg, const char *num, bool partial_reset, ut64 func_addr) {
	return r_print_colorize_opcode_scoped (print, p, reg, num, partial_reset, func_addr, NULL);
}

// reset the status of row_offsets
R_API void r_print_init_rowoffsets(RPrint *p) {
	if (p->calc_row_offsets) {
		R_FREE (p->row_offsets);
		p->row_offsets_sz = 0;
	}
}

// set the offset, from the start of the printing, of the i-th row
R_API void r_print_set_rowoff(RPrint *p, int i, ut32 offset, bool overwrite) {
	if (!overwrite) {
		return;
	}
	// pD counts bytes, so the row index can be as large as a meta item
	if (i < 0 || i >= MAX_ROWS) {
		return;
	}
	if (!p->row_offsets || i >= p->row_offsets_sz) {
		// grow in a local so the capacity cannot overflow below MAX_ROWS
		int new_sz = (p->row_offsets && p->row_offsets_sz > 0)? p->row_offsets_sz: R_MAX (i + 1, DFLT_ROWS);
		while (i >= new_sz) {
			new_sz = R_MIN (new_sz * 2, MAX_ROWS);
		}
		ut32 *row_offsets = r_array_resize (p->row_offsets, new_sz, sizeof (ut32));
		if (!row_offsets) {
			return;
		}
		p->row_offsets = row_offsets;
		p->row_offsets_sz = new_sz;
	}
	p->row_offsets[i] = offset;
}

// return the offset, from the start of the printing, of the i-th row.
// if the line index is not valid, UT32_MAX is returned.
R_API ut32 r_print_rowoff(RPrint *p, int i) {
	if (i < 0 || i >= p->row_offsets_sz) {
		return UT32_MAX;
	}
	return p->row_offsets[i];
}

// return the index of the row that contains the given offset or -1 if
// that row doesn't exist.
R_API int r_print_row_at_off(RPrint *p, ut32 offset) {
	int i = 0;
	ut32 tt;
	while ((tt = r_print_rowoff (p, i)) != UT32_MAX && tt <= offset) {
		i++;
	}
	return tt != UT32_MAX? i - 1: -1;
}

R_API int r_print_get_cursor(RPrint *p) {
	return p->cur_enabled? p->cur: 0;
}

R_API int r_print_jsondump(RPrint *p, const ut8 *buf, int len, int wordsize) {
	ut16 *buf16 = (ut16*) buf;
	ut32 *buf32 = (ut32*) buf;
	ut64 *buf64 = (ut64*) buf;
	// TODDO: support p==NULL too
	if (!p || !buf || len < 1 || wordsize < 1) {
		return 0;
	}
	int bytesize = wordsize / 8;
	if (bytesize < 1) {
		bytesize = 8;
	}
	int i, words = (len / bytesize);
	r_print_printf (p, "[");
	bool be = p->config? R_ARCH_CONFIG_IS_BIG_ENDIAN (p->config): R_SYS_ENDIAN;
	for (i = 0; i < words; i++) {
		switch (wordsize) {
		case 8: {
			r_print_printf (p, "%s%d", i ? "," : "", buf[i]);
			break;
		}
		case 16: {
			ut16 w16 = r_read_ble16 (&buf16[i], be);
			r_print_printf (p, "%s%hd", i ? "," : "", w16);
			break;
		}
		case 32: {
			ut32 w32 = r_read_ble32 (&buf32[i], be);
			r_print_printf (p, "%s%d", i ? "," : "", w32);
			break;
		}
		case 64: {
			ut64 w64 = r_read_ble64 (&buf64[i], be);
			r_print_printf (p, "%s%"PFMT64d, i ? "," : "", w64);
			break;
		}
		}
	}
	r_print_printf (p, "]\n");
	return words;
}

R_API void r_print_hex_from_bin(RPrint *p, char *bin_str) {
	int i, j, index;
	const int len = strlen (bin_str);
	if (!len) {
		return;
	}
	ut64 n, *buf = calloc (sizeof (ut64), ((len + 63) / 64));
	if (!buf) {
		R_LOG_ERROR ("allocation failed");
		return;
	}
	for (i = len - 1, index = 0; i >= 0; i -= 64, index++) {
		n = 0;
		for (j = 0; j < 64 && i - j >= 0; j++) {
			n += (ut64) (bin_str[i - j] - '0') << j;
		}
		buf[index] = n;
	}
	index--;
	r_print_printf (p, "0x");
	while (buf[index] == 0 && index > 0) {
		index--;
	}
	r_print_printf (p, "%" PFMT64x, buf[index]);
	index--;
	for (i = index; i >= 0; i--) {
		r_print_printf (p, "%016" PFMT64x, buf[i]);
	}
	r_print_printf (p, "\n");
	free (buf);
}

#if 0
R_API void r_print_bin_from_str(RPrint *p, char *str) {
	int i = 0;
	int len = strlen (str);
	for (i = 0; i < len; i++) {
		ut8 ch = str[i];
		if (p) {
			p->cb_eprintf ("%d%d%d%d%d%d%d%d",
				ch & 128? 1: 0,
				ch & 64? 1: 0,
				ch & 32? 1: 0,
				ch & 16? 1: 0,
				ch & 8? 1: 0,
				ch & 4? 1: 0,
				ch & 2? 1: 0,
				ch & 1? 1: 0);
		} else {
			printf ("%d%d%d%d%d%d%d%d",
				ch & 128? 1: 0,
				ch & 64? 1: 0,
				ch & 32? 1: 0,
				ch & 16? 1: 0,
				ch & 8? 1: 0,
				ch & 4? 1: 0,
				ch & 2? 1: 0,
				ch & 1? 1: 0);
		}
	}
}
#endif

R_API RBraile r_print_braile(int u) {
#define CH0(x) ((x) >> 8)
#define CH1(x) ((x) & 0xff)
	RBraile b = {0};
	b.str[0] = 0xe2;
	b.str[1] = 0xa0 | CH0(u);
	b.str[2] = 0x80 | CH1(u);
	b.str[3] = 0;
	return b;
}

R_API void r_print_graphline(RPrint *p, const ut8 *buf, size_t len) {
	const bool useutf8 = p->flags & R_PRINT_FLAGS_USEUTF8;
	if (useutf8) {
		size_t i;
		for (i = 0; i < len; i++) {
			int brailechar = 0;
			const ut8 ch = buf[i];
			switch (0|(ch / 64)) {
			case 0:
				brailechar = _BR30 + _BR31;
				break;
			case 1:
				brailechar = _BR20 + _BR21;
				break;
			case 2:
				brailechar = _BR10 + _BR11;
				break;
			case 3:
				brailechar = _BR00 + _BR01;
				break;
			}
			if (brailechar) {
				RBraile b = r_print_braile (brailechar);
				r_print_printf (p, "%s\n", b.str);
			}
		}
	} else {
		const char *chars = "_.-'\"`";
		size_t i;
		for (i = 0; i < len; i++) {
			r_print_printf (p, "%c", chars[buf[i] / 50]);
		}
	}
	r_print_printf (p, "\n");
}
