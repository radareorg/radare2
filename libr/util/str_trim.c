/* radare - LGPL - Copyright 2007-2022 - pancake */

#include <r_util.h>

// TODO: simplify this horrible loop
R_API void r_str_trim_path(char *s) {
	R_RETURN_IF_FAIL (s);
	char *src, *dst, *p;
	int i = 0;
	if (R_STR_ISEMPTY (s)) {
		return;
	}
	dst = src = s + 1;
	while (*src) {
		if (*(src - 1) == '/' && *src == '.' && *(src + 1) == '.') {
			if (*(src + 2) == '/' || *(src + 2) == '\0') {
				p = dst - 1;
				while (s != p) {
					if (*p == '/') {
						if (i) {
							dst = p + 1;
							i = 0;
							break;
						}
						i = 1;
					}
					p--;
				}
				if (s == p && *p == '/') {
					dst = p + 1;
				}
				src += 2;
				if (!*src) {
					// trailing "/..", do not step over the terminator
					break;
				}
			} else {
				*dst = *src;
				dst++;
			}
		} else if (*src == '/' && *(src + 1) == '.' && (*(src + 2) == '/' || *(src + 2) == '\0')) {
			src++;
		} else if (*src != '/' || *(src - 1) != '/') {
			*dst = *src;
			dst++;
		}
		src++;
	}
	if (dst > s + 1 && *(dst - 1) == '/') {
		*(dst - 1) = 0;
	} else {
		*dst = 0;
	}
}

R_API char* r_str_trim_lines(char *str) {
	RList *list = r_str_split_list (str, "\n", 0);
	char *s;
	RListIter *iter;
	RStrBuf *sb = r_strbuf_new ("");
	r_list_foreach (list, iter, s) {
		//r_str_ansi_trim (s, -1, 99999);
		r_str_ansi_filter (s, NULL, NULL, -1);
		r_str_trim (s);
		if (*s) {
			r_strbuf_appendf (sb, "%s\n", s);
		}
	}
	r_list_free (list);
	free (str);
	return r_strbuf_drain (sb);
}

R_API void r_str_trim_emptylines(char *str) {
	r_str_trim_tail (str);
	char *r = str;
	while (*r) {
		if (*r == '\n') {
			r++;
			// skip empty lines
			char *nl = r;
			while (*r && *r != '\n') {
				if (!isspace (*r)) {
					break;
				}
				r++;
			}
			if (*r == '\n') {
				r_str_cpy (nl, r + 1);
			}
		}
		if (!*r) {
			break;
		}
		r++;
	}
}

R_API char *r_str_trim_dup(const char *str) {
	char *a = strdup (str);
	r_str_trim (a);
	return a;
}

R_API char *r_str_trim_ndup(const char *str, size_t n) {
	char *a = r_str_ndup (str, n);
	r_str_trim (a);
	return a;
}

// Returns a pointer to the first non-whitespace character of str.
// TODO: Find a better name: to r_str_trim_head_ro(), r_str_skip_head or so
R_API const char *r_str_trim_head_ro(const char *str) {
	R_RETURN_VAL_IF_FAIL (str, NULL);
	for (; *str && IS_WHITECHAR (*str); str++) {
		;
	}
	return str;
}

R_API char *r_str_trim_head_digits(const char *str) {
	R_RETURN_VAL_IF_FAIL (str, NULL);
	const char *p = str;
	for (; isdigit ((ut8)*p); p++) {
		;
	}
	return (char *)p;
}

// TODO: find better name
R_API const char *r_str_trim_head_wp(const char *str) {
	R_RETURN_VAL_IF_FAIL (str, NULL);
	for (; *str && !IS_WHITESPACE (*str); str++) {
		;
	}
	return str;
}

// remove in-place spaces from the head of the string.
R_API void r_str_trim_head(char *str) {
	R_RETURN_IF_FAIL (str);
	char *p = (char *)r_str_trim_head_ro (str);
	if (p && p != str) {
		memmove (str, p, strlen (p) + 1);
	}
}

static bool is_escapable(char ch) {
	switch (ch) {
	case '@':
	case '"':
	case '\'':
	case '!':
	case '#':
	case '$':
	case '&':
	case '*':
	case '(':
	case ')':
	case '<':
	case '>':
	case '|':
	case ';':
	case '`':
	case '~':
		return true;
	}
	return false;
}

// Remove one matching pair of outer quotes, preserving the contents literally.
R_API void r_str_unquote(char *str) {
	R_RETURN_IF_FAIL (str);
	size_t len = strlen (str);
	if (len >= 2 && (*str == '"' || *str == '\'') && str[len - 1] == *str) {
		str[len - 1] = 0;
		memmove (str, str + 1, len - 1);
	}
}

R_API void r_str_trim_args(char *str) {
	R_RETURN_IF_FAIL (str);
	char q = 0;
	char *s = str;
	char *d = str;
	char *quote = NULL;
	while (*s) {
		if (*s == '\\') {
			char *slashes = s;
			size_t i;
			while (*s == '\\') {
				s++;
			}
			size_t nslashes = s - slashes;
			if (*s && (nslashes & 1) && is_escapable (*s)) {
				for (i = 1; i < nslashes; i++) {
					*d++ = '\\';
				}
				*d++ = *s++;
				continue;
			}
			for (i = 0; i < nslashes; i++) {
				*d++ = '\\';
			}
			continue;
		}
		switch (*s) {
		case '\'':
		case '"':
			if (q) {
				if (q == *s) {
					q = 0;
					quote = NULL;
					s++;
					continue;
				}
			} else {
				q = *s;
				quote = d;
				s++;
				continue;
			}
			break;
		}
		*d++ = *s++;
	}
	*d = 0;
	if (quote) {
		memmove (quote + 1, quote, d - quote + 1);
		*quote = q;
	}
}

// Remove whitespace chars from the tail of the string, replacing them with
// null bytes. The string is changed in-place.
R_API void r_str_trim_tail(char *str) {
	R_RETURN_IF_FAIL (str);
	size_t length = strlen (str);
	while (length && IS_WHITECHAR ((ut8)str[length - 1])) {
		length--;
	}
	str[length] = 0;
}

static inline size_t str_ntrim(char *str, size_t length) {
	if (!length) {
		str[0] = 0;
		return 0;
	}
	size_t end = length;
	while (end && IS_WHITECHAR ((ut8)str[end - 1])) {
		end--;
	}
	if (!end) {
		str[0] = 0;
		return 0;
	}
	size_t start = 0;
	if (IS_WHITECHAR ((ut8)str[0])) {
		do {
			start++;
		} while (start < end && IS_WHITECHAR ((ut8)str[start]));
	}
	const size_t len = end - start;
	if (start) {
		memmove (str, str + start, len);
	}
	str[len] = 0;
	return len;
}

// Removes spaces from the head of the string, and zeros out whitespaces from
// the tail of the string. The string is changed in place.
R_API void r_str_trim(char *str) {
	R_RETURN_IF_FAIL (str);
	str_ntrim (str, strlen (str));
}

R_API size_t r_str_ntrim(char *str, size_t length) {
	R_RETURN_VAL_IF_FAIL (str, 0);
	return str_ntrim (str, length);
}

// no copy, like trim_head+tail but with trim_head_ro, beware heap issues
// TODO: rename to r_str_trim_weak() ?
R_API char *r_str_trim_nc(char *str) {
	char *s = (char *)r_str_trim_head_ro (str);
	r_str_trim_tail (s);
	return s;
}

/* supposed to chop a string with ansi controls to max length of n. */
R_API int r_str_ansi_trim(char *str, int str_len, int n) {
	R_RETURN_VAL_IF_FAIL (str, 0);
	char ch, ch2;
	int back = 0, i = 0, len = 0;
	/* simple case - no need to cut */
	if (str_len < 0) {
		str_len = strlen (str);
	}
	if (n >= str_len) {
		str[str_len] = 0;
		return str_len;
	}
	while ((i < str_len) && str[i] && len < n && n > 0) {
		ch = str[i];
		ch2 = str[i + 1];
		if (ch == 0x1b) {
			if (ch2 == '\\') {
				i++;
			} else if (ch2 == ']') {
				if (i + 11 <= str_len && !strncmp (str + i + 7, "rgb:", 4)) {
					i += 18;
				}
			} else if (ch2 == '[') {
				for (i++; (i < str_len) && str[i] && str[i] != 'J' && str[i] != 'm' && str[i] != 'H';
					i++) {
					;
				}
			}
		} else if ((str[i] & 0xc0) != 0x80) {
			len++;
		}
		i++;
		back = i; /* index in the original array */
	}
	back = R_MIN (back, str_len);
	str[back] = 0;
	return back;
}
