/* radare2 - LGPL - Copyright 2026 - radare2 contributors */

#ifndef R_BIN_DEBASE64_H
#define R_BIN_DEBASE64_H

#include <r_bin.h>
#include "ascii.h"

static inline int base64_utf16_text(ut8 **data, int len, bool big_endian) {
	// One UTF-16 code unit needs at most three UTF-8 bytes, a pair needs four.
	st32 capacity;
	if (len <= 2 || len % 2 || r_mul_overflow_st32 ((len - 2) / 2, 3, &capacity)
			|| r_add_overflow_st32 (capacity, 1, &capacity)) {
		return 0;
	}
	ut8 *utf8 = malloc (capacity);
	if (!utf8) {
		return 0;
	}
	int i, out = 0;
	for (i = 2; i < len;) {
		RRune rune;
		const int n = r_utf16_decode (*data + i, len - i, &rune, big_endian);
		if (!n || (rune >= 0xd800 && rune <= 0xdfff) || !r_isprint (rune)) {
			free (utf8);
			return 0;
		}
		out += r_utf8_encode (utf8 + out, rune);
		i += R_MAX (2, n);
	}
	utf8[out] = 0;
	free (*data);
	*data = utf8;
	return out;
}

static inline int normalize_base64_text(ut8 **data, int len) {
	ut8 *buf = *data;
	int i;
	if (len && buf[0] >= 0xef) {
		const RStrEnc bom = r_utf_bom_encoding (buf, len);
		if (bom == R_STRING_ENC_UTF16LE || bom == R_STRING_ENC_UTF16BE) {
			return base64_utf16_text (data, len, bom == R_STRING_ENC_UTF16BE);
		}
		if (bom == R_STRING_ENC_UTF8) {
			len -= 3;
			memmove (buf, buf + 3, len + 1);
		}
	} else if (len >= 8 && !(len % 2) && (!buf[0] || !buf[1])) {
		// Without a BOM require at least four consistently padded ASCII pairs.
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
			i += ascii_run (buf + i, len - i, false);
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

static inline ut8 *decode_base64_layer(const char *src, int len, int *size) {
	const int marker = sizeof ("base64:") - 1;
	const int scheme = sizeof ("data:") - 1;
	const char *payload = src;
	if (len >= marker && src[marker - 1] == ':' && !r_str_ncasecmp (src, "base64:", marker)) {
		payload += marker;
	} else if (len > scheme + marker && src[scheme - 1] == ':' && !r_str_ncasecmp (src, "data:", scheme)) {
		const char *comma = memchr (src + scheme, ',', len - scheme);
		if (!comma || comma - src < scheme + marker || r_str_ncasecmp (comma - marker, ";base64", marker)) {
			return NULL;
		}
		payload = comma + 1;
	}
	len -= payload - src;
	if (!len) {
		return NULL;
	}
	int tail = len % 4;
	if (!tail) {
		if (payload[len - 1] != '=') {
			return r_base64_decode_dyn (payload, len, size, true);
		}
		tail = payload[len - 2] == '='? 2: 3;
		len -= 4;
	} else if (payload == src || tail == 1) {
		// Only explicit markers justify inferring omitted padding.
		return NULL;
	} else {
		len -= tail;
	}
	// Zero sextets expose any nonzero discarded bits in the first unused byte.
	char quartet[4] = { 'A', 'A', 'A', 'A' };
	memcpy (quartet, payload + len, tail);
	st32 prefix, capacity;
	if (r_mul_overflow_st32 (len / 4, 3, &prefix) || r_add_overflow_st32 (prefix, 7, &capacity)) {
		return NULL;
	}
	ut8 *buf = malloc (capacity);
	if (!buf) {
		return NULL;
	}
	if ((len && r_base64_decode (buf, payload, len, true) != prefix)
			|| r_base64_decode (buf + prefix, quartet, sizeof (quartet), true) != 3
			|| buf[prefix + tail - 1]) {
		free (buf);
		return NULL;
	}
	*size = prefix + tail - 1;
	return buf;
}

static inline R_OWNED char *r_bin_string_decode_base64_len(const char *src, size_t len, int *outlen) {
	char *text = NULL;
	*outlen = 0;
	while (len && len <= ST32_MAX) {
		int size;
		ut8 *next = decode_base64_layer (src, (int)len, &size);
		if (!next) {
			break;
		}
		size = normalize_base64_text (&next, size);
		if (!size) {
			free (next);
			break;
		}
		free (text);
		text = (char *)next;
		*outlen = size;
		// UTF-16 can expand into UTF-8, but only shrinking layers can nest.
		if ((size_t)size >= len) {
			break;
		}
		src = text;
		len = size;
	}
	return text;
}

static inline R_OWNED char *r_bin_string_decode_base64(const char *src, int *outlen) {
	return r_bin_string_decode_base64_len (src, src? strlen (src): 0, outlen);
}

static inline void decode_bin_string(RBinString *str, int minlen) {
	int len;
	char *text = r_bin_string_decode_base64 (str->string, &len);
	if (len >= minlen) {
		free (str->string);
		str->string = text;
		str->type = R_STRING_TYPE_BASE64;
	} else {
		free (text);
	}
}

#endif
