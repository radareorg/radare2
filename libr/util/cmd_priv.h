#ifndef R_CMD_PRIVATE_H
#define R_CMD_PRIVATE_H

#include <r_util.h>

// Keep each raw command on one line without changing earlier commands.
static inline R_PRINTF_CHECK(2, 3) bool append_cmdf(RStrBuf *sb, const char *fmt, ...) {
	R_RETURN_VAL_IF_FAIL (sb && fmt, false);
	const size_t start = sb->len;
	if (!r_strbuf_append_n (sb, "'", 1)) {
		return false;
	}
	va_list ap;
	va_start (ap, fmt);
	const bool ok = r_strbuf_vappendf (sb, fmt, ap);
	va_end (ap);
	if (!ok || !r_strbuf_append_n (sb, "\n", 1)) {
		sb->len = start;
		r_strbuf_get (sb)[start] = 0;
		return false;
	}
	char *buf = r_strbuf_get (sb);
	size_t i;
	for (i = start + 1; i < sb->len - 1; i++) {
		if (buf[i] == '\r' || buf[i] == '\n') {
			buf[i] = ' ';
		}
	}
	return true;
}

#endif
