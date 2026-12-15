/* radare2 - LGPL - Copyright 2026 - pancake */

#ifndef R2_DMH_OUTPUT_H
#define R2_DMH_OUTPUT_H

static void hprint(RStrBuf *sb, const char *fmt, ...) R_PRINTF_CHECK(2, 3);

static void hprint(RStrBuf *sb, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	r_strbuf_vappendf (sb, fmt, ap);
	va_end (ap);
}

// heap lists are read from the target, a corrupted one may never reach its end
static bool hvisit(RCore *core, SetU *visited, ut64 addr) {
	if (r_cons_is_breaked (core->cons)) {
		return false;
	}
	if (set_u_contains (visited, addr)) {
		R_LOG_WARN ("Cyclic list at 0x%" PFMT64x, addr);
		return false;
	}
	set_u_add (visited, addr);
	return true;
}

#endif
