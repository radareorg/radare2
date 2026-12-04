/* radare2 - LGPL - Copyright 2026 - pancake */

#ifndef R_STR_NOISE_H
#define R_STR_NOISE_H

#include <r_types.h>

#define R_STR_NOISE_WINDOW 256

typedef struct {
	size_t offset;
	bool noisy;
} RStringNoise;

static inline bool string_is_noise(RStringNoise *window, const ut8 *buf, size_t len, size_t offset, size_t text_length, ut8 level) {
	// A long decoded run is strong evidence even in an otherwise noisy window.
	if (text_length >= 24) {
		return false;
	}
	const size_t start = offset - offset % R_STR_NOISE_WINDOW;
	if (window->offset != start) {
		window->offset = start;
		window->noisy = false;
		// Count distinct bytes once per window. Text and padding usually reuse far fewer bytes.
		const size_t size = R_MIN (len - start, R_STR_NOISE_WINDOW);
		const size_t max_distinct = R_MAX (size, 64) * (100 - R_MIN (level, 100)) / 100;
		bool seen[256] = {0};
		size_t distinct = 0;
		size_t i;
		for (i = start; i < start + size; i++) {
			const ut8 ch = buf[i];
			if (!seen[ch]) {
				seen[ch] = true;
				distinct++;
				if (distinct > max_distinct) {
					window->noisy = true;
					break;
				}
			}
		}
	}
	return window->noisy;
}

#endif
