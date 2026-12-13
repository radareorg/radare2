#define TOKEN_MAX_LEN 23
typedef char bpf_token[TOKEN_MAX_LEN + 1];

#define TOKEN_EQ(x, s) (!strcmp ((x), (s)))
#define PARSE_NEED(x) \
	if (!(x)) { \
		return false; \
	}
#define PARSE_STR(x, s) PARSE_NEED (TOKEN_EQ (x, s))

static inline bool is_arithmetic(char c) {
	return c == '+' || c == '-';
}

static inline bool is_separator(char c, bool split_commas) {
	return c == '(' || c == ')' || c == '[' || c == ']' || (split_commas && c == ',');
}

static int token_next(const char **cursor, bool split_commas, bpf_token token) {
	const char *start = *cursor;
	while (*start == ' ' || *start == '\t') {
		start++;
	}
	if (!*start || *start == ';') {
		return 0;
	}
	if (!isgraph ((ut8)*start)) {
		return -1;
	}
	const char *end = start + 1;
	if (!is_separator (*start, split_commas)) {
		while (isgraph ((ut8)*end) && *end != ';' && !is_separator (*end, split_commas) && !is_arithmetic (*end)) {
			if (end - start == TOKEN_MAX_LEN) {
				return -1;
			}
			end++;
		}
	}
	const int len = end - start;
	memcpy (token, start, len);
	token[len] = 0;
	*cursor = end;
	return len;
}
