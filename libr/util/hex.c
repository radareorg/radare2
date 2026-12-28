/* radare - LGPL - Copyright 2007-2026 - pancake */

#include <r_util.h>

static const char abc[] = "0123456789abcdef";

static int hex_digit_value(ut8 c) {
	if (isdigit (c)) {
		return c - '0';
	}
	const int lc = tolower (c);
	if (lc >= 'a' && lc <= 'f') {
		return lc - 'a' + 10;
	}
	return -1;
}

R_API bool r_hex_to_byte(ut8 *val, ut8 c) {
	R_RETURN_VAL_IF_FAIL (val, false);
	int v = hex_digit_value (c);
	if (v != -1) {
		*val <<= 4;
		*val |= v & 0xf;
		return true;
	}
	return false;
}

// takes 'c' byte and fills 2 bytes in the val string
R_API void r_hex_from_byte(char *val, ut8 c) {
	val[0] = abc[(c >> 4) & 0xf];
	val[1] = abc[c & 0xf];
	// val[2] = 0
}

// reads the bytes of a string up to its closing delimiter and leaves *code on
// the terminator, or at the end of the text when there is none
static char *hex_from_quoted(char *out, const char **code, char quote, bool triple) {
	const char *iter = *code;
	for (; *iter; iter++) {
		if (triple? (iter[0] == quote && iter[1] == quote && iter[2] == quote): *iter == quote) {
			*code = iter;
			return out;
		}
		const ut8 it0 = (ut8)*iter;
		if (it0 == '\\') {
			iter++;
			switch (iter[0]) {
			case 'e': *out++ = '1'; *out++ = 'b'; break;
			case 'r': *out++ = '0'; *out++ = 'd'; break;
			case 'n': *out++ = '0'; *out++ = 'a'; break;
			case 'x': {
				ut8 c1 = iter[1];
				if (!c1) {
					return NULL;
				}
				ut8 c2 = iter[2];
				if (!c2) {
					return NULL;
				}
				int n1 = hex_digit_value (c1);
				int n2 = hex_digit_value (c2);
				if (n1 < 0 || n2 < 0) {
					return NULL;
				}
				*out++ = abc[n1];
				*out++ = abc[n2];
				iter += 2;
				break;
			  }
			default:
				if (iter[0] == quote) {
					const ut8 escaped = (ut8)*iter;
					*out++ = abc[escaped >> 4];
					*out++ = abc[escaped & 0xf];
				}
				return NULL;
			}
		} else {
			*out++ = abc[it0 >> 4];
			*out++ = abc[it0 & 0xf];
		}
	}
	*code = iter;
	return out;
}

// reads one Python literal at *code, on its opening quote, and leaves *code
// after its closing delimiter
static char *hex_from_py_literal(char *out, const char **code) {
	const char quote = **code;
	const char triple[4] = { quote, quote, quote, 0 };
	const bool is_triple = r_str_startswith (*code, triple);
	const char *iter = *code + (is_triple? 3: 1);
	char *res = hex_from_quoted (out, &iter, quote, is_triple);
	*code = (*iter == quote)? iter + (is_triple? 3: 1): iter;
	return res;
}

R_API char *r_hex_from_py_str(char *out, const char *code) {
	// a triple quoted string is one literal delimited by three quotes, so a
	// quote of that kind inside it is payload rather than its end
	if (*code != '"' && *code != '\'') {
		return NULL;
	}
	return hex_from_py_literal (out, &code);
}

typedef const char *(*SkipCommentFunc)(const char *);

static const char *skip_comment_py(const char *code) {
	if (*code != '#') {
		return code;
	}
	const char *end = strchr (code, '\n');
	return end ? end + 1 : code + 1;
}

static char *hex_from_array(char *out, const char *code, char open, char close, SkipCommentFunc skip_comment) {
	R_RETURN_VAL_IF_FAIL (out && code, NULL);
	if (*code != open || !strchr (code, close)) {
		return NULL;
	}
	code++;
	for (; *code; code++) {
		const char *comma = strchr (code, ',');
		if (!comma) {
			comma = strchr (code, close);
		}
		if (!comma) {
			break;
		}
		char *_word = r_str_ndup (code, comma - code);
		const char *word = _word;
		if (skip_comment) {
			word = skip_comment (word);
		}
		while (*word == ' ' || *word == '\t' || *word == '\n') {
			word++;
			if (skip_comment) {
				word = skip_comment (word);
			}
		}
		if (isdigit ((ut8)*word)) {
			ut8 n = (ut8)r_num_math (NULL, word);
			*out++ = abc[(n >> 4) & 0xf];
			*out++ = abc[n & 0xf];
		}
		free (_word);
		code = comma;
		if (*code == close) {
			break;
		}
	}
	return out;
}

R_API char *r_hex_from_py_array(char *out, const char *code) {
	return hex_from_array (out, code, '[', ']', skip_comment_py);
}

R_API char* r_hex_from_py(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	char * const ret = malloc (strlen (code) * 3);
	if (!ret) {
		return NULL;
	}
	*ret = '\0';
	char *out = ret;
	const char *tmp_code = strchr (code, '=');
	if (tmp_code) {
		code = tmp_code;
	}
	for (; *code && *code != '[' && *code != '\''
	  && *code != '"'; code++) {
		code = skip_comment_py (code);
		if (!*code) {
			break;
		}
	}
	if (*code == '[') {
		out = r_hex_from_py_array (out, code);
	} else if (*code == '"' || *code == '\'') {
		// Python joins adjacent literals of the same quote into one string, the
		// way C does, so the value does not end at the first closing quote
		const char quote = *code;
		for (;;) {
			out = hex_from_py_literal (out, &code);
			if (!out) {
				break;
			}
			const char *next = strchr (code, quote);
			const char *line = strchr (code, '\n');
			if (!next || (line && next > line)) {
				break;
			}
			code = next;
		}
	}
	if (!out) {
		free (ret);
		return NULL;
	}
	*out = '\0';
	return ret;
}

R_API char *r_hex_from_c_str(char *out, const char **code) {
	R_RETURN_VAL_IF_FAIL (out && code, NULL);
	const char *iter = *code;
	if (*iter != '\'' && *iter != '"') {
		return NULL;
	}
	const char quote = *iter;
	iter++;
	char *res = hex_from_quoted (out, &iter, quote, false);
	*code = iter;
	return res;
}

static const char *skip_comment_c(const char *code) {
	if (r_str_startswith (code, "/*")) {
		const char *end = strstr (code, "*/");
		if (end) {
			return end + 2;
		}
		R_LOG_ERROR ("Missing closing comment");
	} else if (r_str_startswith (code, "//")) {
		const char *end = strchr (code, '\n');
		if (end) {
			return end + 1;
		}
	}
	return code;
}

R_API char *r_hex_from_c_array(char *out, const char *code) {
	return hex_from_array (out, code, '{', '}', skip_comment_c);
}

/* convert:
 *    char *foo = "\x41\x23\x42\x1b";
 * into:
 *    4123421b
 */
R_API char *r_hex_from_c(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	char * const ret = malloc (strlen (code) * 3);
	if (!ret) {
		return NULL;
	}
	*ret = '\0';
	char *out = ret;
	const char *tmp_code = strchr (code, '=');
	if (tmp_code) {
		code = tmp_code;
	}
	for (; *code != '\0' && *code != '{' && *code != '"'; code++) {
		code = skip_comment_c (code);
		if (!*code) {
			break;
		}
	}
	if (*code == '{') {
		out = r_hex_from_c_array (out, code);
	} else if (*code == '"') {
		const char *s1, *s2;
		s1 = code;
		do {
			code = s1;
			out = r_hex_from_c_str (out, &code);
			if (!out || !*code) {
				break;
			}
			s1 = strchr (code + 1, '"');
			s2 = strchr (code + 1, ';');
		} while (s1 && s2 && (s1 <= s2));
	}
	if (!out) {
		free (ret);
		return NULL;
	}
	*out = '\0';
	return ret;
}

R_API char *r_hex_from_js(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	const char *s1 = strchr (code, '\'');
	const char *s2 = strchr (code, '"');

	/* a script may use only one of the two quote characters, so the string
	 * starts at whichever one comes first */
	const char *start;
	if (!s1) {
		start = s2;
	} else if (!s2) {
		start = s1;
	} else {
		start = (s1 < s2)? s1: s2;
	}
	if (!start) {
		return NULL;
	}

	const char quote = *start;
	const char *end = strchr (start + 1, quote);

	/* the string isn't properly terminated */
	if (!end) {
		return NULL;
	}

	size_t slen = end - start;
	char *str = r_str_ndup (start + 1, slen - 1);

	/* assuming base64 input, output will always be shorter */
	ut8 *b64d = malloc (slen);
	if (!b64d) {
		free (str);
		return NULL;
	}

	int olen = r_base64_decode (b64d, str, slen - 1, true);
	free (str);
	if (olen < 1) {
		free (b64d);
		return NULL;
	}

	char *out = r_hex_bin2strdup (b64d, olen);
	free (b64d);
	return out;
}

/* convert
 * "\x41\x23\x42\x1b"
 * "\x41\x23\x42\x1b"
 * into
 * 4123421b4123421b
 */
R_API char *r_hex_no_code(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	char * const ret = calloc (1, strlen (code) * 3);
	if (!ret) {
		return NULL;
	}
	*ret = '\0';
	char *out = ret;
	out = r_hex_from_c_str (out, &code);
	if (!out) {
		free (ret);
		return NULL;
	}
	code = *code? strchr (code + 1, '"'): NULL;
	*out = '\0';
	while (out && code) {
		*out = '\0';
		out = r_hex_from_c_str (out, &code);
		code = *code? strchr (code + 1, '"'): NULL;
	}
	return ret;
}

R_API char *r_hex_from_code(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	if (!strchr (code, '=')) {
		return r_hex_no_code (code);
	}
	/* C language */
	if (strstr (code, "char") || strstr (code, "int")) {
		return r_hex_from_c (code);
	}
	/* JavaScript */
	if (strstr (code, "var")) {
		return r_hex_from_js (code);
	}
	/* Python */
	return r_hex_from_py (code);
}

/* int byte = r_hex_pair2bin("A0"); */
// (0A) => 10 || -1 (on error)
R_API int r_hex_pair2bin(const char *arg) {
	R_RETURN_VAL_IF_FAIL (arg, 0);
	ut8 *ptr, c = 0, d = 0;
	ut32 j = 0;

	for (ptr = (ut8*)arg; ;ptr = ptr + 1) {
		if (!*ptr || *ptr == ' ' || j == 2) {
			break;
		}
		d = c;
		if (*ptr != '.' && !r_hex_to_byte (&c, *ptr)) {
			R_LOG_ERROR ("Invalid hexa string at char '%c' (%s)", *ptr, arg);
			return -1;
		}
		c |= d;
		if (j++ == 0) {
			c <<= 4;
		}
	}
	return (int)c;
}

R_API int r_hex_bin2str(const ut8 *in, int len, char *out) {
	R_RETURN_VAL_IF_FAIL ((in || len == 0) && len >= 0 && out, 0);
	int i;
	for (i = 0; i < len; i++, out += 2) {
		r_hex_from_byte (out, in[i]);
	}
	*out = 0;
	return len;
}

R_API char *r_hex_bin2strdup(const ut8 *in, int len) {
	R_RETURN_VAL_IF_FAIL ((in || len == 0) && len >= 0, NULL);
	size_t outlen = 1;
	if (r_mul_overflow ((size_t)len, (size_t)2, &outlen)
			|| r_add_overflow (outlen, (size_t)1, &outlen)) {
		return NULL;
	}
	char *out = malloc (outlen);
	if (out) {
		r_hex_bin2str (in, len, out);
	}
	return out;
}

R_API ut8 *r_hex_str2bin_dup(const char *in, size_t *len) {
	R_RETURN_VAL_IF_FAIL (in, NULL);
	int res = 0;
	ut8 *out = NULL;
	size_t inlen = strlen (in);
	if (inlen > 0) {
		out = malloc ((inlen + 1) / 2);
		if (out) {
			res = r_hex_str2bin (in, out);
			if (res < 1) {
				res = 0;
				R_FREE (out);
			}
		}
	}
	if (len) {
		*len = res;
	}
	return out;
}

R_API int r_hex_str2bin(const char *in, ut8 *out) {
	R_RETURN_VAL_IF_FAIL (in, 0);
	long nibbles = 0;

	while (in && *in) {
		ut8 tmp;
		/* skip hex prefix */
		if (*in == '0' && in[1] == 'x') {
			in += 2;
		}
		/* read hex digits */
		while (r_hex_to_byte (out ? &out[nibbles/2] : &tmp, *in)) {
			nibbles++;
			in++;
		}
		if (*in == '\\' && in[1] == 'x'
				&& IS_HEXCHAR (in[2]) && IS_HEXCHAR (in[3])) {
			in += 2;
			continue;
		}
		if (*in == '\0') {
			break;
		}
		/* comments */
		if (*in == '#' || (*in == '/' && in[1] == '/')) {
			if ((in = strchr (in, '\n'))) {
				in++;
			}
			continue;
		} else if (*in == '/' && in[1] == '*') {
			if ((in = strstr (in, "*/"))) {
				in += 2;
			}
			continue;
		} else if (!IS_WHITESPACE (*in) && *in != '\n') {
			/* this is not a valid string */
			return 0;
		}
		/* ignore character */
		in++;
	}

	if (nibbles % 2) {
		if (out) {
			r_hex_to_byte (&out[nibbles / 2], '0');
		}
		return -((nibbles + 1) / 2);
	}

	return nibbles / 2;
}

// get the hex chars from start of string, until first non-hex char, as a heap
// allocated ut8* buffer
R_API int r_hex_str2bin_until_new(const char *in, ut8 **out) {
	R_RETURN_VAL_IF_FAIL (in && out, -1);
	size_t len = strlen (in);
	if (len <= 1) {
		return 0;
	}
	len = (len + 1) / 2;

	int ret = -1;
	size_t nibbles = 0;
	ut8 *buf = calloc (1, len);
	if (buf) {
		while (r_hex_to_byte (buf + (nibbles / 2), *in)) {
			nibbles++;
			in++;
		}

		if (!nibbles || nibbles % 2) {
			ret = 0;
		} else {
			ret = nibbles / 2;
			*out = (ut8*)realloc (buf, ret);
			if (!*out) {
				ret = -1;
			}
		}

		if (ret <= 0) {
			free (buf);
		}
	}
	return ret;
}

R_API int r_hex_str2binmask(const char *in, ut8 *out, ut8 *mask) {
	R_RETURN_VAL_IF_FAIL (in && out && mask, 0);
	char *kw = strdup (in);
	char *ms = strdup (in);
	if (!kw || !ms) {
		free (kw);
		free (ms);
		return 0;
	}
	char *k, *m;
	for (k = kw, m = ms; *k; k++, m++) {
		if (*k == '.' || *k == '?') {
			*k = '0';
			*m = '0';
		} else if (*k == '0' && k[1] == 'x') {
			k++;
			m++;
		} else if (IS_HEXCHAR (*k)) {
			*m = 'f';
		}
	}
	int klen = r_hex_str2bin (kw, out);
	int mlen = r_hex_str2bin (ms, mask);
	free (kw);
	free (ms);
	bool has_nibble = (klen < 0);
	if (klen < 0) {
		klen = -klen;
	}
	if (mlen < 0) {
		mlen = -mlen;
	}
	if (klen > 0) {
		if (mlen < klen) {
			memset (mask + mlen, 0xff, klen - mlen);
		}
		if (has_nibble) {
			return -klen;
		}
		return klen;
	}
	return 0;
}

R_API st64 r_hex_bin_truncate(ut64 in, int n) {
	switch (n) {
	case 1:
		if ((in & UT8_GT0)) {
			return UT64_8U | in;
		}
		return in&UT8_MAX;
	case 2:
		if ((in & UT16_GT0)) {
			return UT64_16U | in;
		}
		return in&UT16_MAX;
	case 4:
		if ((in & UT32_GT0)) {
			return UT64_32U | in;
		}
		return in&UT32_MAX;
	case 8:
		return in&UT64_MAX;
	}
	return in;
}

// Check if str contains only hexadecimal characters and return length of bytes or -1
R_API int r_hex_str_is_valid(const char* str) {
	R_RETURN_VAL_IF_FAIL (str, -1);
	int i, len = 0;
	if (r_str_startswith (str, "0x")) {
		str += 2;
	}
	for (i = 0; str[i] != '\0'; i++) {
		if (IS_HEXCHAR (str[i])) {
			len++;
		}
		if (IS_HEXCHAR (str[i]) || IS_WHITESPACE (str[i])) {
			continue;
		}
		return -1; //if we're here, then str isn't valid
	}
	return len;
}
