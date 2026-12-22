/* radare2 - LGPL - Copyright 2026 - radare2 contributors */

#ifndef R_BIN_ASCII_H
#define R_BIN_ASCII_H

#include <r_util.h>

// Stop at the first non-printable byte, or a backslash when scanning escaped strings.
static inline int ascii_run(const ut8 *p, int len, bool escape) {
	const ut64 ones = 0x0101010101010101ULL;
	int i;
	for (i = 0; i <= len - 8; i += 8) {
		ut64 word;
		memcpy (&word, p + i, sizeof (word));
		// A high bit flags non-ASCII, a borrow below space, or DEL + 1.
		ut64 flags = word | (word - ' ' * ones) | (word + ones);
		if (escape) {
			flags |= (word ^ ('\\' * ones)) - ones;
		}
		if (flags & 0x8080808080808080ULL) {
			break;
		}
	}
	while (i < len && IS_PRINTABLE (p[i]) && (!escape || p[i] != '\\')) {
		i++;
	}
	return i;
}

#endif
