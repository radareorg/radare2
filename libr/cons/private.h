#ifndef R_CONS_PRIVATE_H
#define R_CONS_PRIVATE_H

#include <r_util.h>

R_IPI void pager_color_line(RCons *cons, const char *line, RStrBuf *p, RList *ml);
R_IPI void pager_printpage(RCons *cons, const char *line, int *index, RList **mla, int from, int to, int w);
R_IPI int pager_next_match(int from, RList **mla, int lcount);
R_IPI int pager_prev_match(int from, RList **mla);
R_IPI bool pager_all_matches(const char *s, RRegex *rx, RList **mla, int *lines, int lcount);
R_IPI int *pager_splitlines(char *s, int *lines_count);
R_IPI void pal_clone(RConsContext *ctx);
R_IPI st8 r_cons_rgb_ansi16(ut8 r, ut8 g, ut8 b);
R_IPI void cons_buffer_set(RConsContext *ctx, R_OWNED char * R_NULLABLE s);

enum {
	CONS_KEY_CTRL_UP = 0x100,
	CONS_KEY_CTRL_DOWN,
	CONS_KEY_CTRL_RIGHT,
	CONS_KEY_CTRL_LEFT,
};

R_IPI int cons_read_csi1(RCons *cons, const char *suffix);

typedef struct r_cons_canvas_attrs_t RConsCanvasAttrs;
R_IPI void canvas_attrs_set(RConsCanvasAttrs *a, ut64 loc, const char *style);

static inline void __cons_write_ll(RCons *cons, const char *buf, int len) {
#if R2__WINDOWS__
	if (cons->vtmode) {
		(void) write (cons->fdout, buf, len);
	} else {
		if (cons->fdout == 1) {
			r_cons_win_print (cons, buf, len, false);
		} else {
			R_IGNORE_RETURN (write (cons->fdout, buf, len));
		}
	}
#else
	if (cons->fdout < 1) {
		cons->fdout = 1;
	}
	R_IGNORE_RETURN (write (cons->fdout, buf, len));
#endif
}

static inline void __cons_write(RCons *cons, const char *obuf, size_t olen) {
	const size_t bucket = 64 * 1024;
	size_t i;
	for (i = 0; olen - i > bucket; i += bucket) {
		__cons_write_ll (cons, obuf + i, (int)bucket);
	}
	if (i < olen) {
		__cons_write_ll (cons, obuf + i, (int)(olen - i));
	}
}

#endif
