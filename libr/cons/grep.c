/* radare - LGPL - Copyright 2009-2026 - pancake, nibble */

#include <errno.h>
#include <r_cons.h>
#include <r_util/r_print.h>
#include <r_util/r_json.h>
#include <r_util/r_strbuf.h>
#include <sdb/sdb.h>
#include "private.h"

// R2R db/cmd/cons_grep

#define GREP_ZOOM_MAX 4096

static char *strchr_ns(char *s, const char ch) {
	if (!s) {
		return NULL;
	}
	char *p;
	while ((p = strchr (s, ch)) != NULL) {
		if (p > s && *(p - 1) == '\\') {
			memmove (p - 1, p, strlen (p) + 1);
			s = p;
		} else {
			return p;
		}
	}
	return NULL;
}

static RCoreHelpMessage help_detail_tilde = {
	"Usage: [command]~[modifier][word,word][endmodifier][[column]][:line]\n"
	"modifier:", "", "",
	" &",        "", "all words must match to grep the line",
	" $[n]",     "", "sort numerically / alphabetically the Nth column",
	" $",        "", "sort in alphabetic order",
	" $$",       "", "sort + uniq",
	" $!",       "", "inverse alphabetical sort",
	" $!!",      "", "reverse the lines (like the `tac` tool)",
	" ,",        "", "token to define another keyword",
	" +",        "", "case insensitive grep (grep -i)",
	" *",        "", "zoom level",
	" ^",        "", "words must be placed at the beginning of line",
	" !",        "", "negate grep",
	" ?",        "", "count number of matching lines",
	" ?.",       "", "count number chars",
	" ??",       "", "show this help message",
	" ?ea",      "", "convert text into seven segment style ascii art",
	" :s..e",    "", "show lines s-e",
	" ..",       "", "internal 'less'",
	" ...",      "", "internal 'hud' (like V_)",
	" ....",     "", "internal 'hud' in one line",
	" :)",       "", "parse C-like output from decompiler",
	" :))",      "", "code syntax highlight",
	" :}",       "", "indent C code honoring braces",
	" :D",       "", "render Markdown as text",
	" <50",      "", "perform zoom to the given text width on the buffer",
	" <>",       "", "xml indentation",
	" {:",       "", "human friendly indentation (yes, it's a smiley)",
	" {:..",     "", "less the output of {:",
	" {:...",    "", "hud the output of {:",
	" {}",       "", "json indentation",
	" {}..",     "", "less json indentation",
	" {}...",    "", "hud json indentation",
	" {=}",       "", "gron-like output (key=value)",
	" {path}",   "", "json path grep",
	" {[a:b]}",  "", "slice JSON rows a to b, excluding b",
	" {[:].k,v}", "", "keep fields k and v in each JSON object",
	"endmodifier:", "", "",
	" $",        "", "words must be placed at the end of line",
	"column:", "", "",
	" [n]",      "", "show only column n",
	" [-n]",     "", "show only column n from the end",
	" [n-m]",    "", "show column n to m",
	" [n-]",     "", "show all columns starting from column n",
	" [i,j,k]",  "", "show the columns i, j and k",
	"Examples:", "", "",
	" i~:0",     "", "show first line of 'i' output",
	" i~:-2",    "", "show the second to last line of 'i' output",
	" i~:0..3",  "", "show first three lines of 'i' output",
	" pdj~{[:3].addr,opcode}", "", "address and opcode of the first 3 ops",
	" pd~mov",   "", "disasm and grep for mov",
	" pi~[0]",   "", "show only opcode",
	" i~0x400$", "", "show lines ending with 0x400",
	" cat README.md~:D", "", "render a Markdown file",
	NULL
};

static void grep_word_free(RConsGrepWord *gw) {
	if (gw) {
		free (gw->str);
		free (gw);
	}
}

static bool grep_token_parse_columns(RCons *cons, RConsGrep *grep, char *str);
static int grep_line(RCons *cons, RStrBuf *line, const char *in, size_t rawlen, bool keep_color);

R_API void r_cons_grep_help(RCons *cons) {
	r_cons_cmd_help (cons, help_detail_tilde);
}

static void grep_parse_range(RCons *cons, RConsGrep *grep, char *token) {
	char *sep = strstr (token, "..");
	if (sep) {
		*sep = '\0';
	}
	int first = *token? r_num_get (cons->num, token): 0;
	int last = sep? (sep[2]? r_num_get (cons->num, sep + 2): 0): first + 1;
	int begin = grep->range_line != 2? grep->f_line: 0;
	int end = grep->range_line != 2? grep->l_line: 0;
	grep->f_line = first < 0? end + first: begin + first;
	grep->l_line = last <= 0? end + last: begin + last;
	if (end && ((end < 0) == (grep->l_line < 0))) {
		grep->l_line = R_MIN (end, grep->l_line);
	}
	grep->range_line = 1;
}

R_API void r_cons_grep_expression(RCons *cons, const char *str) {
	if (R_STR_ISEMPTY (str)) {
		return;
	}
	RConsContext *ctx = cons->context;
	RConsGrep *grep = &ctx->grep;
	char *buf = strdup (str);
	if (!buf) {
		R_LOG_ERROR ("r_cons_grep: cannot allocate buffer");
		return;
	}
	size_t buf_len = strlen (buf);
	if (buf[buf_len - 1] == '?') {
		grep->counter = 1;
		buf[buf_len - 1] = '\0';
	}

	char *ptrs[R_CONS_GREP_COUNT];
	size_t ptrs_length = 1;
	ptrs[0] = buf;
	char *ptr = buf;

	while ((ptrs[ptrs_length] = strchr (ptr, '~'))) {
		*(ptrs[ptrs_length]) = '\0';
		ptrs[ptrs_length]++;
		ptr = ptrs[ptrs_length];
		ptrs_length++;
		if (ptrs_length >= R_CONS_GREP_COUNT) {
			R_LOG_ERROR ("too many nested greps");
			goto cleanup;
		}
	}

	R_FREE (grep->str);
	ctx->sorted_column = 0;
	size_t i;
	if (!grep->strings) {
		grep->strings = r_list_newf ((RListFree)grep_word_free);
	}
	grep->range_line = 2; // there is no :
	int range_stage = -1;
	int token_stage = -1;
	for (i = 0; i < ptrs_length; i++) {
		bool gw_begin = false;
		bool gw_neg = false;
		bool gw_end = false;
		bool gw_amp = false;
		bool gw_icase = false;
		ptr = ptrs[i];
		char *end_ptr = NULL, *ptr2 = NULL, *ptr3 = NULL;
		while (*ptr) {
			switch (*ptr) {
			case ':':
				if (ptr[1] == ')') { // ":)"
					if (ptr[2] == ')') { // ":))"
						grep->colorcode = true;
						ptr++;
					}
					grep->code = true;
					ptr++;
				} else if (ptr[1] == '}') { // ":}"
					grep->codindent = true;
					ptr++;
				} else if (ptr[1] == 'D') { // ":D"
					grep->markdown = true;
					ptr++;
				}
				goto while_end;
			case '.':
				if (ptr[1] == '.') {
					if (ptr[2] == '.') {
						if (ptr[3] == '.') {
							grep->less = 3;
						} else {
							grep->less = 2;
						}
					} else {
						grep->less = 1;
					}
					goto cleanup;
				}
				goto while_end;
			case '{':
				if (ptr[1] == ':') {
					grep->human = true; // human friendly indentation ij~{:
					grep->json = true;
					if (r_str_startswith (ptr, "{:...")) {
						grep->hud = true;
					} else if (r_str_startswith (ptr, "{:..")) {
						grep->less = 1;
					}
					ptr++;
				} else if (ptr[1] == '=' && ptr[2] == '}') {
					grep->gron = true;
					ptr += 2;
				} else if (ptr[1] == '}') {
					// standard json indentation
					grep->json = true;
					if (r_str_startswith (ptr, "{}...")) {
						grep->hud = true;
					} else if (r_str_startswith (ptr, "{}..")) {
						grep->less = 1;
					}
					ptr++;
				} else {
					char *jsonPath = strdup (ptr + 1);
					char *jsonPathEnd = strchr (jsonPath, '}');
					if (jsonPathEnd) {
						*jsonPathEnd = 0;
						free (grep->json_path);
						grep->json_path = jsonPath;
						grep->json = true;
					} else {
						free (jsonPath);
					}
					goto cleanup;
				}
				ptr++;
				break;
			case '$':
				ptr++;
				grep->sort = 0;
				if (*ptr == '!') {
					if (ptr[1] == '!') {
						grep->sort = -1;
						ptr++;
					}
					grep->sort_invert = true;
					ptr++;
				} else if (*ptr == '$') {
					grep->sort_uniq = true;
				} else {
					grep->sort_invert = false;
				}
				ptr = r_str_trim_head_digits (ptr);
				if (*ptr == ':') {
					ptr++;
					grep->sort_row = atoi (ptr);
					ptr = r_str_trim_head_digits (ptr);
				}
				break;
			case '&':
				ptr++;
				gw_amp = true;
				break;
			case '<':
				ptr++;
				if (*ptr == '>') {
					grep->xml = true;
				} else {
					const int zoom = atoi (ptr);
					if (zoom < 0 || zoom > GREP_ZOOM_MAX) {
						R_LOG_ERROR ("Invalid zoom width %d (0..%d)", zoom, GREP_ZOOM_MAX);
					} else {
						grep->zoom = zoom;
					}
					ptr = r_str_trim_head_digits (ptr);
				}
				break;
			case '+':
				ptr++;
				gw_icase = true;
				break;
			case '^':
				ptr++;
				gw_begin = true;
				break;
			case '!':
				ptr++;
				gw_neg = true;
				break;
			case '?':
				ptr++;
				grep->counter = 1;
				if (*ptr == '.') {
					grep->charCounter = true;
					ptr++;
				} else if (!strcmp (ptr, "ea")) {
					grep->ascart = true;
				} else if (*ptr == '?') {
					cons->context->filter = true;
					r_cons_grep_help (cons);
					goto cleanup;
				}
				break;
			default:
				goto while_end;
			}
		}
while_end:
		ptr2 = strchr (ptr, '[');
		ptr3 = strchr (ptr, ']');

		if (ptr2 && ptr3 && ptr2 < ptr3) {
			token_stage = (int)i;
			end_ptr = ptr2;
			ptrdiff_t cols_len = ptr3 - ptr2 - 1;
			char *cols = cols_len > INT_MAX? NULL: r_str_ndup (ptr2 + 1, (int)cols_len);
			if (!cols || !grep_token_parse_columns (cons, grep, cols)) {
				ZERO_FILL (grep->tokens);
				grep->tokens_used = 0;
			}
			free (cols);
		}

		ptr2 = strchr_ns (ptr, ':'); // line number
		if (ptr2 && ptr2[1] != ':' && ptr2[1] && (isdigit (ptr2[1]) || ptr2[1] == '-' || ptr2[1] == '.')) {
			range_stage = (int)i;
			end_ptr = end_ptr ? R_MIN (end_ptr, ptr2) : ptr2;
			grep_parse_range (cons, grep, ptr2 + 1);
		}
		if (end_ptr) {
			*end_ptr = '\0';
		}

		int len = strlen (ptr);
		if (len > 1 && ptr[len - 1] == '$' && ptr[len - 2] != '\\') {
			gw_end = true;
			ptr[len - 1] = '\0';
		}

		// comma-only words are empty keywords, keep modifiers active
		if (*ptr && ptr[strspn (ptr, ",")]) {
			if (!grep->str) {
				grep->str = strdup (ptr);
			} else {
				char *s = r_str_newf (",%s", ptr);
				grep->str = r_str_append (grep->str, s);
				free (s);
			}
			char *optr;
			do {
				optr = ptr;
				ptr = strchr (ptr, ','); // grep keywords
				if (ptr) {
					*ptr++ = '\0';
				}
				int wlen = strlen (optr);
				if (!wlen) {
					continue;
				}
				RConsGrepWord *gw = R_NEW0 (RConsGrepWord);
				gw->str = strdup (optr);
				gw->group = (int)i;
				gw->amp = gw_amp;
				gw->begin = gw_begin;
				gw->neg = gw_neg;
				gw->end = gw_end;
				gw->icase = gw_icase;
				r_list_append (grep->strings, gw);
			} while (ptr);
		}
	}
	if (range_stage >= 0 && range_stage < token_stage) {
		grep->range_line = -1;
	}

	if (!grep->str) {
		RConsGrepWord *gw = R_NEW0 (RConsGrepWord);
		gw->str = strdup ("");
		grep->str = strdup ("");
		r_list_append (grep->strings, gw);
	}
cleanup:
	free (buf);
}

// Finds and returns next intgrep expression, unescapes escaped twiddles
static char *find_next_intgrep(char *cmd, const char *quotes) {
	do {
		char *p = (char *)r_str_firstbut (cmd, '~', quotes);
		if (!p) {
			break;
		}
		if (p == cmd || *(p - 1) != '\\') {
			return (char *)p;
		}
		// twiddle unescape
		r_str_cpy (p - 1, p);
		cmd = p + 1;
	} while (*cmd);
	return NULL;
}

/*
 * Removes grep part from *cmd* and returns newly allocated string
 * with reshaped grep expression.
*/
static char *preprocess_filter_expr(char *cmd, const char *quotes) {
	char *p1 = find_next_intgrep (cmd, quotes);
	if (!p1) {
		return NULL;
	}
	*p1 = '\0'; // remove grep part from cmd
	char *p2;
	char *ns = NULL;
	// parse words between '~'
	while ((p2 = find_next_intgrep (p1 + 1, quotes))) {
		ns = r_str_appendlen (ns, p1 + 1, (int)(p2 - p1 - 1));
		ns = r_str_append (ns, "~");
		p1 = p2;
	}
	return r_str_append (ns, p1 + 1);
}

R_API void r_cons_grep_parsecmd(RCons *cons, char *cmd, const char *quotestr) {
	R_RETURN_IF_FAIL (cmd && quotestr);
	char *ptr = preprocess_filter_expr (cmd, quotestr);
	if (ptr) {
		r_str_trim (cmd);
		r_cons_grep_expression (cons, ptr);
		free (ptr);
	}
}

R_API char *r_cons_grep_strip(char *cmd, const char *quotestr) {
	char *ptr = NULL;
	if (cmd) {
		ptr = preprocess_filter_expr (cmd, quotestr);
		r_str_trim (cmd);
	}
	return ptr;
}

static int cmp(const void *a, const void *b, void *user) {
	char *da = NULL;
	char *db = NULL;
	if (!a || !b) {
		ptrdiff_t diff = (char*)a - (char*)b;
		if (diff > INT_MAX) {
			return INT_MAX;
		}
		if (diff < INT_MIN) {
			return INT_MIN;
		}
		return (int)diff;
	}
	const char *ca = r_str_trim_head_ro (a);
	const char *cb = r_str_trim_head_ro (b);
	RCons *cons = (RCons*)user;
	RConsContext *ctx = cons->context;
	if (ctx->sorted_column > 0) {
		da = strdup (ca);
		db = strdup (cb);
		int colsa = r_str_word_set0 (da);
		int colsb = r_str_word_set0 (db);
		ca = (colsa > ctx->sorted_column)? r_str_word_get0 (da, ctx->sorted_column): "";
		cb = (colsb > ctx->sorted_column)? r_str_word_get0 (db, ctx->sorted_column): "";
	}
	bool na_num = r_str_isnumber (ca);
	bool nb_num = r_str_isnumber (cb);
	if (na_num && nb_num) {
		ut64 na = r_num_get (NULL, ca);
		ut64 nb = r_num_get (NULL, cb);
		bool aneg = *ca == '-' && na;
		bool bneg = *cb == '-' && nb;
		int ret = aneg != bneg? bneg - aneg: (na > nb) - (na < nb);
		free (da);
		free (db);
		return ret;
	}
	if (na_num != nb_num) {
		// keep numeric and non-numeric values in separate ordered groups
		// so mixed columns still have a total order for sorting
		free (da);
		free (db);
		return na_num? -1: 1;
	}
	if (da && db) {
		a = ca;
		b = cb;
	}
	int res = strcmp (a, b);
	free (da);
	free (db);
	return res;
}

// Skip one value in command output without converting numbers or unescaping strings.
static const char *json_value_end(const char *p) {
	if (*p != '[' && *p != '{' && *p != '"') {
		if (*p == '-' || isdigit ((ut8)*p)) {
			return p + strspn (p, "-0123456789.eE+");
		}
		if (r_str_startswith (p, "null") || r_str_startswith (p, "true")) {
			return p + 4;
		}
		return r_str_startswith (p, "false")? p + 5: NULL;
	}
	char close[R_PRINT_JSON_DEPTH_LIMIT];
	size_t depth = 0;
	do {
		switch (*p) {
		case 0:
			return NULL;
		case '"':
			p = r_str_firstbut_escape (p + 1, '"', "");
			if (!p) {
				return NULL;
			}
			break;
		case '[':
		case '{':
			if (depth == sizeof (close)) {
				return NULL;
			}
			close[depth++] = *p == '['? ']': '}';
			break;
		case ']':
		case '}':
			if (!depth || *p != close[depth - 1]) {
				return NULL;
			}
			depth--;
			break;
		}
		p++;
	} while (depth);
	return p;
}

static const char *json_next(const char *p, char close) {
	if (!p) {
		return NULL;
	}
	p = r_str_trim_head_ro (p);
	if (*p != ',') {
		return *p == close? p: NULL;
	}
	p = r_str_trim_head_ro (p + 1);
	return *p && *p != close? p: NULL;
}

static bool json_field_matches(const RStrsStore *fields, RStrs key) {
	ut32 i;
	for (i = 0; i < r_strs_store_count (fields); i++) {
		if (r_strs_equals (key, r_strs_store_get (fields, i))) {
			return true;
		}
	}
	return false;
}

static const char *json_project_object(RStrBuf *out, const char *p, const RStrsStore *fields) {
	if (*p != '{' || !r_strbuf_append (out, "{")) {
		return NULL;
	}
	bool comma = false;
	p = r_str_trim_head_ro (p + 1);
	while (p && *p != '}') {
		const char *start = p;
		const char *end = *p == '"'? json_value_end (p): NULL;
		if (!end) {
			return NULL;
		}
		p = r_str_trim_head_ro (end);
		if (*p != ':') {
			return NULL;
		}
		p = json_value_end (r_str_trim_head_ro (p + 1));
		if (!p) {
			return NULL;
		}
		if (json_field_matches (fields, r_strs_new (start + 1, end - 1))) {
			if ((comma && !r_strbuf_append (out, ",")) || !r_strbuf_append_n (out, start, p - start)) {
				return NULL;
			}
			comma = true;
		}
		p = json_next (p, '}');
	}
	return p && r_strbuf_append (out, "}")? p + 1: NULL;
}

static char *json_slice(RCons *cons, const char *p, ut64 from, ut64 to, const RStrsStore *fields) {
	p = r_str_trim_head_ro (p);
	if (*p != '[') {
		return NULL;
	}
	if (from >= to) {
		return strdup ("[]");
	}
	RStrBuf *out = r_strbuf_new ("[");
	p = r_str_trim_head_ro (p + 1);
	ut64 i;
	for (i = 0; i < to && *p != ']'; i++) {
		if (r_cons_is_breaked (cons)) {
			goto fail;
		}
		if (i > from && !r_strbuf_append (out, ",")) {
			goto fail;
		}
		if (i >= from && fields) {
			p = json_project_object (out, p, fields);
		} else {
			const char *start = p;
			p = json_value_end (p);
			if (p && i >= from && !r_strbuf_append_n (out, start, p - start)) {
				goto fail;
			}
		}
		p = json_next (p, ']');
		if (!p) {
			goto fail;
		}
	}
	if (r_strbuf_append (out, "]")) {
		return r_strbuf_drain (out);
	}
fail:
	r_strbuf_free (out);
	return NULL;
}

static char *grep_json_path(RCons *cons, const char *buf, char *path) {
	char *slice = strrchr (path, '[');
	if (!slice || !strchr (slice, ':')) {
		return sdb_json_get_str (buf, path);
	}
	char *end;
	errno = 0;
	ut64 from = strtoull (slice + 1, &end, 10);
	if (*end != ':') {
		return sdb_json_get_str (buf, path);
	}
	if (errno == ERANGE || (slice[1] != ':' && !isdigit ((ut8)slice[1]))) {
		goto invalid;
	}
	*slice = 0;
	end++;
	ut64 to = isdigit ((ut8)*end)? strtoull (end, &end, 10): UT64_MAX;
	if (*end != ']' || errno == ERANGE) {
		goto invalid;
	}
	RStrsStore *fields = NULL;
	if (end[1]) {
		if (end[1] != '.') {
			goto invalid;
		}
		fields = r_strs_store_split (end + 2, -1, ",", true);
		if (!fields) {
			return strdup ("null");
		}
		if (json_field_matches (fields, R_STRS_LIT (""))) {
			r_strs_store_free (fields);
			goto invalid;
		}
	}
	char *nested = *path? sdb_json_get_str (buf, path): NULL;
	char *res = json_slice (cons, *path? r_str_get (nested): buf, from, to, fields);
	free (nested);
	if (!res && !r_cons_is_breaked (cons)) {
		R_LOG_ERROR ("Expected a JSON array%s", fields? " of objects": "");
	}
	r_strs_store_free (fields);
	return res? res: strdup ("null");
invalid:
	R_LOG_ERROR ("Invalid JSON slice, use [start:end] or [start:end].key,key");
	return strdup ("null");
}

static char *gron_object_path(const char *root, const char *key) {
	if (r_name_check (key) && !strpbrk (key, ".:")) {
		return r_str_newf ("%s.%s", root, key);
	}
	char *escaped = r_str_escape_json (key, -1);
	char *path = r_str_newf ("%s[\"%s\"]", root, escaped);
	free (escaped);
	return path;
}

static void gron(RStrBuf *sb, RJson *node, const char *root) {
	switch (node->type) {
	case R_JSON_ARRAY:
	case R_JSON_OBJECT:
		{
			bool object = node->type == R_JSON_OBJECT;
			r_strbuf_appendf (sb, "%s = %s;\n", root, object? "{}": "[]");
			RJson *cn;
			int n = 0;
			for (cn = node->children.first; cn; cn = cn->next, n++) {
				char *newroot = object? gron_object_path (root, cn->key): r_str_newf ("%s[%d]", root, n);
				gron (sb, cn, newroot);
				free (newroot);
			}
		}
		break;
	case R_JSON_STRING:
		{
			char *estr = r_str_encoded_json (node->str_value, -1, PJ_ENCODING_STR_DEFAULT);
			r_strbuf_appendf (sb, "%s = \"%s\";\n", root, estr);
			free (estr);
		}
		break;
	case R_JSON_BOOLEAN:
		r_strbuf_appendf (sb, "%s = %s;\n", root, r_str_bool (node->num.u_value));
		break;
	case R_JSON_INTEGER:
		r_strbuf_appendf (sb, "%s = %"PFMT64d";\n", root, node->num.u_value);
		break;
	case R_JSON_NULL:
		r_strbuf_appendf (sb, "%s = null;\n", root);
		break;
	case R_JSON_DOUBLE:
		r_strbuf_appendf (sb, "%s = %lf;\n", root, node->num.dbl_value);
		break;
	}
}

static inline ut64 cmpstrings(const void *a) {
	return r_str_hash64 (a);
}

#include <r_core.h>


#define GREP_TOKEN_BIAS 128
#define GREP_TOKEN_OPEN R_CONS_GREP_TOKENS

static int grep_token_pack(int begin, int end) {
	return ((begin + GREP_TOKEN_BIAS) << 16) | (end + GREP_TOKEN_BIAS);
}

static void grep_token_unpack(int token, int *begin, int *end) {
	*begin = (token >> 16) - GREP_TOKEN_BIAS;
	*end = (token & 0xffff) - GREP_TOKEN_BIAS;
}

static bool grep_token_in_bounds(int n) {
	return n >= -R_CONS_GREP_TOKENS && n < R_CONS_GREP_TOKENS;
}

static bool grep_token_parse_number(RCons *cons, const char *str, int *n) {
	if (R_STR_ISEMPTY (str)) {
		return false;
	}
	if ((*str == '-' || *str == '+') && !str[1]) {
		return false;
	}
	*n = (int)r_num_get (cons->num, str);
	return grep_token_in_bounds (*n);
}

static bool grep_token_add(RConsGrep *grep, int begin, int end) {
	if (grep->tokens_used >= R_CONS_GREP_TOKENS || !grep_token_in_bounds (begin)) {
		return false;
	}
	if (end != GREP_TOKEN_OPEN && !grep_token_in_bounds (end)) {
		return false;
	}
	grep->tokens[grep->tokens_used++] = grep_token_pack (begin, end);
	return true;
}

static char *grep_token_range_sep(char *str) {
	char *p = str;
	if (*p == '-' || *p == '+') {
		p++;
	}
	for (; *p; p++) {
		if (*p == '-') {
			return p;
		}
	}
	return NULL;
}

static bool grep_token_parse_columns(RCons *cons, RConsGrep *grep, char *str) {
	char *next = str;
	while (next) {
		char *item = next;
		char *comma = strchr (item, ',');
		if (comma) {
			*comma = '\0';
			next = comma + 1;
		} else {
			next = NULL;
		}
		r_str_trim (item);
		if (!*item) {
			continue;
		}
		int begin = 0;
		int end = 0;
		char *sep = grep_token_range_sep (item);
		if (sep) {
			*sep = '\0';
			r_str_trim (item);
			if (!grep_token_parse_number (cons, item, &begin)) {
				return false;
			}
			char *endstr = sep + 1;
			r_str_trim (endstr);
			if (*endstr) {
				if (!grep_token_parse_number (cons, endstr, &end)) {
					return false;
				}
			} else {
				end = GREP_TOKEN_OPEN;
			}
		} else {
			if (!grep_token_parse_number (cons, item, &begin)) {
				return false;
			}
			end = begin;
		}
		if (!grep_token_add (grep, begin, end)) {
			return false;
		}
	}
	return true;
}

static bool grep_token_resolve(int token, int col, int cols) {
	int begin = 0;
	int end = 0;
	grep_token_unpack (token, &begin, &end);
	begin = begin < 0 ? cols + begin : begin;
	if (end == GREP_TOKEN_OPEN) {
		end = cols - 1;
	} else {
		end = end < 0 ? cols + end : end;
	}
	return R_BETWEEN (begin, col, end);
}

static bool grep_token_selected(RConsGrep *grep, int col, int cols) {
	size_t i;
	for (i = 0; i < grep->tokens_used; i++) {
		if (grep_token_resolve (grep->tokens[i], col, cols)) {
			return true;
		}
	}
	return false;
}

static void colorcode(RCons *cons) {
	char *res = r_str_ndup (cons->context->buffer, cons->context->buffer_len);
	if (!res) {
		return;
	}
	r_str_ansi_strip (res);
	RConsCodeColors codepal = r_cons_codecolors (cons);
	char *cres = r_print_code_tocolor (res, &codepal);
	free (res);
	cons_buffer_set (cons->context, cres);
}

static void grep_set_count(RCons *cons, int count) {
	cons_buffer_set (cons->context, r_str_newf ("%d\n", count));
	if (cons->num) {
		cons->num->value = count;
	}
}

static bool grep_line_hit(RConsGrep *grep, const char *buf) {
	RListIter *iter;
	RConsGrepWord *gw;
	int group = -1;
	bool hit = true;
	r_list_foreach (grep->strings, iter, gw) {
		const bool require_all = gw->amp || gw->neg;
		if (group != gw->group) {
			if (!hit) {
				return false;
			}
			group = gw->group;
			hit = require_all;
		}
		if (hit != require_all) {
			continue;
		}
		const char *p = gw->icase? r_str_casestr (buf, gw->str): strstr (buf, gw->str);
		bool word_hit = p != NULL;
		if (word_hit && gw->begin) {
			word_hit = p == buf;
		}
		if (word_hit && gw->end) {
			word_hit = gw->icase? r_str_iendswith (buf, gw->str): r_str_endswith (buf, gw->str);
		}
		hit = gw->neg? !word_hit: word_hit;
	}
	return hit;
}

static int grep_prepare_line(RStrBuf *line, const char *in, size_t len) {
	if (!r_strbuf_setbin (line, (const ut8 *)in, len)) {
		return -1;
	}
	char *s = r_strbuf_get (line);
	return !memchr (s, '\x1b', len)? (int)len: r_str_ansi_filter (s, NULL, NULL, len);
}

R_API void r_cons_grepbuf(RCons *cons) {
	const char *buf = cons->context->buffer;
	size_t len = cons->context->buffer_len;
	RConsGrep *grep = &cons->context->grep;
	const bool explicit_range = grep->range_line != 2;
	bool generated_range = false;
	const char *in = buf;
	if (cons->context->filter) {
		cons_buffer_set (cons->context, NULL);
		return;
	}
	if (grep->markdown) {
		char *sbuf = r_str_ndup (buf, len);
		if (sbuf) {
			RMarkdownOptions options = {
				.color = cons->context->color_mode > 0,
				.utf8 = cons->use_utf8,
				.utf8_curvy = cons->use_utf8_curvy,
			};
			char *res = r_str_md2txt_ex (sbuf, &options, r_cons_get_size (cons, NULL), true);
			free (sbuf);
			if (res) {
				cons_buffer_set (cons->context, res);
			}
		}
		return;
	}
	if (grep->codindent) {
		char *sbuf = r_str_ndup (cons->context->buffer, cons->context->buffer_len);
		if (sbuf) {
			char *res = r_print_code_indent (sbuf);
			free (sbuf);
			if (res) {
				cons_buffer_set (cons->context, res);
			}
		}
		return;
	}
	if (grep->colorcode) {
		colorcode (cons);
		grep->sort = 0;
		grep->code = false;
		return;
	}
	if (grep->code) {
		char *sbuf = r_str_ndup (cons->context->buffer, cons->context->buffer_len);
		if (sbuf) {
			char *res = r_str_tokenize_json (sbuf);
			if (!res) {
				free (sbuf);
				return;
			}
			char *nres = r_print_json_indent (res, cons->context->color_mode, "  ", NULL);
			free (res);
			free (sbuf);
			cons_buffer_set (cons->context, nres? r_str_append (nres, "\n"): strdup (""));
		}
		return;
	}

	if ((!len || R_STR_ISEMPTY (buf)) && (grep->gron || grep->json || grep->less)) {
		grep->gron = false;
		grep->json = false;
		grep->hud = false;
		grep->less = 0;
		return;
	}
	if (grep->ascart) {
		char *sbuf = r_str_ndup (cons->context->buffer, cons->context->buffer_len);
		if (sbuf) {
			r_str_ansi_filter (sbuf, NULL, NULL, -1);
			cons_buffer_set (cons->context, r_str_ss (sbuf, NULL, 0));
			free (sbuf);
		}
		return;
	}
	if (grep->zoom) {
		char *out = r_str_scale (in, grep->zoom * 2, grep->zoomy? grep->zoomy: grep->zoom);
		if (out) {
			cons_buffer_set (cons->context, out);
		}
		grep->zoom = 0;
		grep->zoomy = 0;
		return;
	}
	if (grep->gron) {
		RJson *node = r_json_parsedup (cons->context->buffer);
		if (!node) {
			return;
		}
		RStrBuf *sb = r_strbuf_new ("");
		gron (sb, node, "json");
		char *out = r_strbuf_drain (sb);
		r_json_free (node);
		cons_buffer_set (cons->context, out);
		in = buf = out;
		len = cons->context->buffer_len;
		goto continuation;
	}
	if (grep->xml) {
		// parse and indent xml
		char *x = r_str_ndup (buf, len);
		cons_buffer_set (cons->context, r_xml_indent (x));
		free (x);
		return;
	}
	if (grep->json) {
		if (grep->json_path) {
			char *u = grep_json_path (cons, buf, grep->json_path);
			if (u) {
				cons_buffer_set (cons->context, u);
				grep->json = false;
				r_cons_newline (cons);
			}
			R_FREE (grep->json_path);
		} else {
			const char *palette[] = {
				cons->context->pal.graph_false, // f
				cons->context->pal.graph_true, // t
				cons->context->pal.num, // k
				cons->context->pal.comment, // v
				Color_RESET,
				NULL
			};
			char *bb = r_str_ndup (buf, len);
			r_str_ansi_filter (bb, NULL, NULL, -1);
			char *out = (cons->context->grep.human)
				? r_print_json_human (bb)
				: r_print_json_indent (bb, cons->context->color_mode, "  ", palette);
			free (bb);
			if (!out) {
				return;
			}
			cons_buffer_set (cons->context, out);
			grep->json = false;
			in = buf = out;
			len = cons->context->buffer_len;
			cons->context->grep_color = true;
			cons->context->grep_color = false;
			if (grep->hud) {
				grep->hud = false;
				free (r_cons_hud_string (cons, cons->context->buffer));
				return;
			}
			if (grep->less) {
				grep->less = 0;
				r_cons_less_str (cons, cons->context->buffer, NULL);
				return;
			}
		}
		if (r_list_empty (grep->strings)) {
			return;
		}
		buf = cons->context->buffer;
		len = cons->context->buffer_len;
		grep->range_line = 1;
		generated_range = true;
		goto continuation;
		// cons->lines = ?? return 3;
	}
	if (grep->less) {
		int less = grep->less;
		grep->less = 0;
		if (less == 3) {
			char *res = r_cons_hud_line_string (cons, buf);
			if (res) {
				r_cons_println (cons, res);
				free (res);
			}
		} else if (less == 2) {
			char *res = r_cons_hud_string (cons, buf);
			if (res) {
				r_cons_println (cons, res);
				free (res);
			}
		} else {
			r_cons_less_str (cons, buf, NULL);
			cons_buffer_set (cons->context, NULL);
		}
		return;
	}
	RStrBuf *ob = NULL;
continuation:
	ob = r_strbuf_new ("");
	int char_count = 0;
	int selected_lines = 0;
	// if we modify cons->lines we should update I.context->buffer too
	cons->lines = 0;
	const bool is_range_line_grep_only = grep->range_line != 2 && R_STR_ISEMPTY (grep->str);
	const bool sort = grep->sort != -1 || grep->sort_invert;
	RStrBuf line = {0};
	in = buf;
	if (grep->range_line != 2 && (grep->f_line < 0 || grep->l_line < 0)) {
		// Stop at the first requested match when both bounds are relative to the end.
		const bool tail = !sort && grep->f_line < 0 && grep->l_line <= 0;
		int matches = 0;
		const char *end = len? r_str_rchr (buf, buf + len - 1, '\n'): NULL;
		while (end) {
			const char *prev = end > buf? r_str_rchr (buf, end - 1, '\n'): NULL;
			const char *start = prev? prev + 1: buf;
			if (is_range_line_grep_only) {
				matches++;
			} else if (start < end) {
				int tl = grep_prepare_line (&line, start, end - start);
				if (tl < 0) {
					r_strbuf_fini (&line);
					r_strbuf_free (ob);
					return;
				}
				matches += grep_line_hit (grep, r_strbuf_get (&line));
			}
			if (tail && matches + grep->f_line == 0) {
				in = start;
				break;
			}
			end = prev;
		}
		if (grep->f_line < 0) {
			grep->f_line += matches;
			if (grep->f_line < 0) {
				grep->f_line = 0;
			}
		}
		if (grep->l_line <= 0) {
			grep->l_line += matches;
		}
	} else if (grep->range_line != 2 && !grep->l_line) {
		grep->l_line = ST32_MAX;
	}
	if (grep->range_line != 2 && grep->f_line >= grep->l_line) {
		// an inverted range selects no lines
		in = buf + len;
	}
	while ((size_t)(in - buf) < len) {
		const char *p = strchr (in, '\n');
		if (!p) {
			break;
		}
		size_t l = p - in;
		if (l || is_range_line_grep_only) {
			int ret = grep_line (cons, &line, in, l, cons->context->grep_color);
			if (ret < 0) {
				r_strbuf_fini (&line);
				r_strbuf_free (ob);
				return;
			}
			char *tline = r_strbuf_get (&line);
			const bool show = grep->range_line == 2 ||
				(grep->f_line >= 0 && cons->lines >= grep->f_line && cons->lines < grep->l_line);
			if ((!ret && is_range_line_grep_only && !grep->tokens_used) || ret > 0) {
				if (grep->charCounter && show && (explicit_range || !generated_range || !cons->lines)) {
					char_count += ret + 1;
				}
				if (show && !grep->counter && !sort) {
					if (cons->context->grep_highlight) {
						char *str = r_str_ndup (tline, ret);
						RListIter *iter;
						RConsGrepWord *gw;
						r_list_foreach (grep->strings, iter, gw) {
							char *newstr = r_str_newf (Color_INVERT"%s"Color_RESET, gw->str);
							if (str && newstr) {
								if (gw->icase) {
									str = r_str_replace_icase (str, gw->str, newstr, 1, 1);
								} else {
									str = r_str_replace (str, gw->str, newstr, 1);
								}
							}
							free (newstr);
						}
						if (str) {
							r_strbuf_append (ob, str);
							r_strbuf_append (ob, "\n");
							free (str);
						}
					} else {
						r_strbuf_append_n (ob, tline, ret);
						r_strbuf_append (ob, "\n");
					}
				}
				selected_lines += generated_range || show;
				cons->lines++;
			} else if (!ret && is_range_line_grep_only && grep->range_line < 0) {
				cons->lines++;
			}
		}
		in = p + 1;
	}
	r_strbuf_fini (&line);

	// count before uniq
	if (grep->counter && !grep->sort_uniq) {
		grep_set_count (cons, grep->charCounter? char_count: selected_lines);
		r_strbuf_free (ob);
		return;
	}
	cons_buffer_set (cons->context, r_strbuf_drain (ob));
	ob = NULL;
	if (sort) {
		RListIter *iter;
		char *str;
		int output_lines = 0;
		RConsContext *ctx = cons->context;
		ctx->sorted_column = grep->sort;

		if (ctx->sorted_lines) {
			if (grep->sort != -1) {
				r_list_sort_with_user (ctx->sorted_lines, cmp, cons);
			}
			if (grep->sort_invert) {
				r_list_reverse (ctx->sorted_lines);
			}
			if (grep->sort_uniq) {
				r_list_uniq_inplace (ctx->sorted_lines, cmpstrings);
				r_list_free (ctx->unsorted_lines);
				ctx->unsorted_lines = NULL;
			}
			RStrBuf *sb = r_strbuf_new ("");
			RList *lists[2] = { ctx->unsorted_lines, ctx->sorted_lines };
			int i;
			for (i = 0; i < 2; i++) {
				r_list_foreach (lists[i], iter, str) {
					if (*str) {
						r_strbuf_append (sb, str);
						r_strbuf_append (sb, "\n");
						output_lines++;
					}
				}
			}
			cons_buffer_set (ctx, r_strbuf_drain (sb));
			cons->lines = output_lines;
			r_list_free (ctx->sorted_lines);
			ctx->sorted_lines = NULL;
			r_list_free (ctx->unsorted_lines);
			ctx->unsorted_lines = NULL;
		}
	}
	// count after uniq
	if (grep->counter && grep->sort_uniq) {
		grep_set_count (cons, grep->charCounter? cons->context->buffer_len: cons->lines);
	}
}

static int grep_line(RCons *cons, RStrBuf *line, const char *in, size_t rawlen, bool keep_color) {
	int len = grep_prepare_line (line, in, rawlen);
	if (len < 0) {
		return -1;
	}
	char *buf = r_strbuf_get (line);
	RConsGrep *grep = &cons->context->grep;
	const char *delims = " |,;=\t";
	int outlen = 0;
	size_t i;
	RConsContext *ctx = cons->context;
	if (grep_line_hit (grep, buf)) {
		if (grep->tokens_used && (grep->range_line == 2 || R_BETWEEN (grep->f_line, cons->lines, grep->l_line))) {
			int cols_count = 0;
			const char *tok = buf + strspn (buf, delims);
			while (*tok) {
				cols_count++;
				tok += strcspn (tok, delims);
				tok += strspn (tok, delims);
			}
			tok = buf + strspn (buf, delims);
			for (i = 0; i < cols_count; i++) {
				const size_t toklen = strcspn (tok, delims);
				const char *next = tok + toklen;
				next += strspn (next, delims);
				if (grep_token_selected (grep, i, cols_count)) {
					if (outlen) {
						buf[outlen++] = ' ';
					}
					memmove (buf + outlen, tok, toklen);
					outlen += toklen;
				}
				tok = next;
			}
			len = outlen;
		} else if (keep_color && (size_t)len < rawlen) {
			memcpy (buf, in, rawlen);
			len = rawlen;
		}
	} else {
		len = 0;
	}
	if (len > 0 && (!grep->counter || grep->sort_uniq) && (grep->sort != -1 || grep->sort_invert)) {
		const char ch = buf[len];
		buf[len] = 0;
		if (!ctx->sorted_lines) {
			ctx->sorted_lines = r_list_newf (free);
		}
		if (!ctx->unsorted_lines) {
			ctx->unsorted_lines = r_list_newf (free);
		}
		RList *target = (grep->sort == -1 || cons->lines >= grep->sort_row)?
			ctx->sorted_lines: ctx->unsorted_lines;
		r_list_append (target, strdup (buf));
		buf[len] = ch;
	}

	return len;
}

R_API int r_cons_grep_line(RCons *cons, char *buf, int len) {
	R_RETURN_VAL_IF_FAIL (buf && len >= 0, 0);
	RStrBuf line = {0};
	int ret = grep_line (cons, &line, buf, len, true);
	if (ret > 0) {
		memcpy (buf, r_strbuf_get (&line), ret);
	}
	r_strbuf_fini (&line);
	return R_MAX (ret, 0);
}

#if 0
R_API void r_cons_grep(RCons * R_NONNULL cons, const char *grep) {
	R_RETURN_IF_FAIL (grep);
	r_cons_grep_expression (cons, grep);
	r_cons_grepbuf (cons);
}
#endif
