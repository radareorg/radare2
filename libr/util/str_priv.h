#ifndef R_STR_PRIVATE_H
#define R_STR_PRIVATE_H

#include <r_util.h>

static inline int name_utf8_size(const char *s) {
	if ((ut8)*s < 0x80) {
		return 0;
	}
	RRune ch;
	int size = r_utf8_decode ((const ut8 *)s, -1, &ch);
	return size > 1 && ch >= 0xa0 && ch != 0x2028 && ch != 0x2029? size: 0;
}

// Match C0, DEL and C1, including standalone C1 bytes outside valid UTF-8.
static inline const char *str_find_control(const char *str, const char *allowed) {
	const ut8 *p = (const ut8 *)str;
	while (p && *p) {
		RRune ch;
		int len = *p < 0x80? 0: r_utf8_decode (p, -1, &ch);
		if (!len) {
			ch = *p;
			len = 1;
		}
		if ((ch < ' ' && !strchr (allowed, ch)) || (ch >= 0x7f && ch <= 0x9f)) {
			return (const char *)p;
		}
		p += len;
	}
	return NULL;
}

static inline char *str_filter_controls(char *str, const char *allowed, char replacement) {
	char *p = str;
	while ((p = (char *)str_find_control (p, allowed))) {
		*p++ = replacement;
	}
	return str;
}

// Return a filtered copy, or NULL without allocating when there is nothing to filter.
static inline char *str_filter_controls_dup(const char *str, const char *allowed, char replacement) {
	return str_find_control (str, allowed)? str_filter_controls (strdup (str), allowed, replacement): NULL;
}

#endif
