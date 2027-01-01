/* radare - LGPL - Copyright 2009-2027 - pancake, nibble */

#ifndef R_ASM_SOURCE_H
#define R_ASM_SOURCE_H

#include <r_asm.h>

R_IPI char *asm_expand_macros(char *source);

static inline bool asm_directive(const char *input, const char *name) {
	size_t len = strlen (name);
	return !strncmp (input, name, len) && (!input[len] || isspace ((ut8)input[len]));
}

static inline bool is_hash_comment(const char *line, const char *hash, bool hash_indirect) {
	if (R_BETWEEN ('0', hash[1], '9') || hash[1] == '-') {
		return false;
	}
	if (hash[1] == '+') {
		const char *number = hash + 2;
		number += strspn (number, " \t");
		if (isdigit ((ut8)*number)) {
			return r_str_trim_head_ro (line) == hash;
		}
	}
	if (hash[1] == '$' || hash[1] == '%' || (hash_indirect && hash[1] == '(')) {
		return r_str_trim_head_ro (line) == hash;
	}
	const char *comma = memchr (line, ',', hash - line);
	if (!comma) {
		return true;
	}
	for (comma++; comma < hash && isspace ((ut8)*comma); comma++) {
	}
	return comma != hash;
}

static inline char *asm_find_unquoted(char *str, const char *chars) {
	bool quoted = false;
	for (; *str; str++) {
		if (quoted && *str == '\\' && str[1]) {
			str++;
		} else if (*str == '"') {
			quoted = !quoted;
		} else if (!quoted && strchr (chars, *str)) {
			return str;
		}
	}
	return NULL;
}

static inline void asm_strip_comments(RAsm *a, char *source, bool semicolon_comments) {
	const bool hash_indirect = !r_str_casecmp (r_str_get (R_UNWRAP3 (a, config, arch)), "lh5801");
	char *line = source;
	char *p = source;
	while ((p = asm_find_unquoted (p, ";#\n/"))) {
		char *end = NULL;
		if (*p == '/' && p[1] == '*') {
			end = strstr (p + 2, "*/");
			end = end? end + 2: p + strlen (p);
		} else if ((*p == ';' && semicolon_comments) || (*p == '#' && is_hash_comment (line, p, hash_indirect))) {
			end = p + strcspn (p, "\r\n");
		}
		if (end) {
			while (p < end) {
				if (*p == '\n' || *p == '\r') {
					line = p + 1;
				} else {
					*p = ' ';
				}
				p++;
			}
		} else {
			if (*p == '\n' || *p == ';') {
				line = p + 1;
			}
			p++;
		}
	}
}

#endif
