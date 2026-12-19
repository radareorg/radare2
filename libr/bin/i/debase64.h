/* radare2 - LGPL - Copyright 2026 - radare2 contributors */

#ifndef R_BIN_DEBASE64_H
#define R_BIN_DEBASE64_H

#include <r_util.h>

static inline int normalize_base64_text(ut8 *buf, int len) {
	int i;
	// Only infer wide ASCII from four or more complete, consistently padded pairs.
	if (len >= 8 && !(len % 2) && (!buf[0] || !buf[1])) {
		const int lo = buf[0]? 0: 1;
		for (i = 0; i < len; i += 2) {
			const ut8 ch = buf[i + lo];
			if (buf[i + 1 - lo] || !IS_PRINTABLE (ch)) {
				return 0;
			}
			buf[i / 2] = ch;
		}
		buf[len / 2] = 0;
		return len / 2;
	}
	for (i = 0; i < len;) {
		if (IS_PRINTABLE (buf[i])) {
			i++;
			continue;
		}
		RRune rune;
		const int n = r_utf8_decode (buf + i, len - i, &rune);
		if (!n || !r_isprint (rune)) {
			return 0;
		}
		i += n;
	}
	return len;
}

static inline R_OWNED char *r_bin_string_decode_base64(const char *src, int *outlen) {
	char *text = NULL;
	size_t len = src? strlen (src): 0;
	// Strict Base64 shrinks on each step. Keep the last fully printable layer.
	while (len && len <= ST32_MAX && !(len % 4)) {
		int size;
		ut8 *next = r_base64_decode_dyn (src, (int)len, &size, true);
		if (!next) {
			break;
		}
		size = normalize_base64_text (next, size);
		if (!size) {
			free (next);
			break;
		}
		free (text);
		text = (char *)next;
		src = text;
		len = size;
	}
	*outlen = text? (int)len: 0;
	return text;
}

#endif
