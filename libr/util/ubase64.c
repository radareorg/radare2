/* Original code from:
 * dmc - dynamic mail client -- author: pancake
 * See LICENSE file for copyright and license details.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <r_util.h>

static const char cb64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Standard and URL-safe sextets; invalid bytes (including padding) set the sign bit.
static const st8 cd64[256] = {
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, 62, -1, 63,
	52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -1, -1, -1,
	-1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
	15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, 63,
	-1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
	41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
	-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
};

static void local_b64_encode(const ut8 in[3], char out[4], int len) {
	if (len < 1) {
		return;
	}
	out[0] = cb64[in[0] >> 2];
	out[1] = cb64[((in[0] & 0x03) << 4) | ((len > 1)? ((in[1] & 0xf0) >> 4): 0)];
	out[2] = (len > 1? cb64[((in[1] & 0x0f) << 2) | (len > 2? ((in[2] & 0xc0) >> 6): 0)]: '=');
	out[3] = (len > 2? cb64[in[2] & 0x3f]: '=');
}

// emit the bytes encoded by an incomplete group of nchars sextets
static int local_b64_flush(const ut8 v[4], int nchars, ut8 *out) {
	switch (nchars) {
	case 4:
		out[2] = (v[2] << 6) | v[3];
		// fallthrough
	case 3:
		out[1] = (v[1] << 4) | (v[2] >> 2);
		// fallthrough
	case 2:
		out[0] = (v[0] << 2) | (v[1] >> 4);
		break;
	default:
		return 0;
	}
	return nchars - 1;
}

static int local_b64_decode_strict(ut8 *bout, const char *bin, int len) {
	if (len % 4) {
		return -1;
	}
	// Only the final quartet can contain padding.
	const int end = len && bin[len - 1] == '='? len - 4: len;
	int in, out = 0;
	for (in = 0; in < end; in += 4) {
		const int a = cd64[(ut8)bin[in]];
		const int b = cd64[(ut8)bin[in + 1]];
		const int c = cd64[(ut8)bin[in + 2]];
		const int d = cd64[(ut8)bin[in + 3]];
		if ((a | b | c | d) < 0) {
			return -1;
		}
		bout[out++] = (a << 2) | (b >> 4);
		bout[out++] = (b << 4) | (c >> 2);
		bout[out++] = (c << 6) | d;
	}
	if (end < len) {
		const int nchars = bin[end + 2] == '='? 2: 3;
		ut8 v[4] = {0};
		int i;
		for (i = 0; i < nchars; i++) {
			const int val = cd64[(ut8)bin[end + i]];
			if (val < 0) {
				return -1;
			}
			v[i] = (ut8)val;
		}
		out += local_b64_flush (v, nchars, bout + out);
	}
	bout[out] = 0;
	return out;
}

R_API int r_base64_decode(ut8 *bout, const char *bin, int len, bool strict) {
	R_RETURN_VAL_IF_FAIL (bout && bin, -1);
	if (len < 0) {
		const size_t slen = strlen (bin);
		if (slen > ST32_MAX) {
			return -1;
		}
		len = slen;
	}
	if (strict) {
		return local_b64_decode_strict (bout, bin, len);
	}
	// tolerant mode: skip invalid bytes (newlines, spaces, junk) instead of
	// truncating, let '=' close the current group and recover trailing
	// groups of unpadded input
	ut8 v[4] = {0};
	int in, out = 0, nchars = 0;
	for (in = 0; in < len; in++) {
		const char c = bin[in];
		if (c == '=') {
			out += local_b64_flush (v, nchars, bout + out);
			nchars = 0;
			continue;
		}
		const int val = cd64[(ut8)c];
		if (val < 0) {
			continue;
		}
		v[nchars++] = (ut8)val;
		if (nchars == 4) {
			out += local_b64_flush (v, 4, bout + out);
			nchars = 0;
		}
	}
	out += local_b64_flush (v, nchars, bout + out);
	bout[out] = 0;
	return out;
}

R_API ut8 *r_base64_decode_dyn(const char *in, int len, int *olen, bool strict) {
	R_RETURN_VAL_IF_FAIL (in, NULL);
	if (olen) {
		*olen = 0;
	}
	const size_t slen = len < 0? strlen (in): (size_t)len;
	if (slen > ST32_MAX) {
		return NULL;
	}
	ut8 *bout = malloc ((((slen / 4) + 1) * 3) + 1);
	if (!bout) {
		return NULL;
	}
	int res = r_base64_decode (bout, in, (int)slen, strict);
	if (res < 0) {
		free (bout);
		return NULL;
	}
	if (olen) {
		*olen = res;
	}
	return bout;
}

R_API int r_base64_encode(char *bout, const ut8 *bin, int len) {
	int in, out;
	if (len < 0) {
		len = strlen ((const char *)bin);
	}
	for (in = out = 0; in < len; in += 3, out += 4) {
		local_b64_encode (bin + in, (char *)bout + out,
			(len - in) > 3 ? 3 : len - in);
	}
	bout[out] = 0;
	return out;
}

R_API char *r_base64_encode_dyn(const ut8 *str, int len) {
	R_RETURN_VAL_IF_FAIL (str, NULL);
	const size_t slen = len < 0? strlen ((const char *)str): (size_t)len;
	size_t olen;
	if (r_add_overflow (slen, (size_t)2, &olen)
			|| r_mul_overflow (olen / 3, (size_t)4, &olen)
			|| r_add_overflow (olen, (size_t)1, &olen)) {
		return NULL;
	}
	char *bout = (char *)malloc (olen);
	if (!bout) {
		return NULL;
	}
	size_t in, out;
	for (in = out = 0; in < slen; in += 3, out += 4) {
		local_b64_encode (str + in, bout + out,
			(int)R_MIN (slen - in, 3));
	}
	bout[out] = 0;
	return bout;
}
