/* radare - LGPL - Copyright 2027 - pancake */

#include "asm_source.h"

#define MACRO_MAX_DEPTH 64
#define MACRO_MAX_BYTES (64 * 1024 * 1024)

typedef struct {
	char *name;
	char *fallback;
	char *value;
	bool local;
} MacroParam;

typedef struct {
	char *name;
	RList *params;
	RList *body;
	HtPP *symbols;
	bool active;
} AsmMacro;

typedef struct {
	HtPP *macros;
	RStrBuf output;
	char prefix[24];
	ut32 serial;
	size_t remaining;
} MacroContext;

static void macro_free(HtPPKv *kv) {
	AsmMacro *macro = kv->value;
	r_list_free (macro->params);
	r_list_free (macro->body);
	ht_pp_free (macro->symbols);
	free (macro);
	free (kv->key);
}

static char *macro_argument(char **args) {
	char *arg = *args;
	char closing[MACRO_MAX_DEPTH];
	size_t depth = 0;
	char quote = 0;
	char *p;
	for (p = arg; *p; p++) {
		if (quote) {
			if (*p == '\\' && p[1]) {
				p++;
			} else if (*p == quote) {
				quote = 0;
			}
		} else if (*p == '"' || *p == '\'') {
			quote = *p;
		} else if (strchr ("([{", *p)) {
			if (depth == sizeof (closing)) {
				return NULL;
			}
			closing[depth++] = *p == '('? ')': *p == '['? ']': '}';
		} else if (strchr (")]}", *p)) {
			if (!depth || closing[--depth] != *p) {
				return NULL;
			}
		} else if (!depth && *p == ',') {
			break;
		}
	}
	if (depth || quote) {
		return NULL;
	}
	*args = *p? p + 1: NULL;
	*p = 0;
	r_str_trim (arg);
	return arg;
}

static bool macro_params(AsmMacro *macro, char *args, bool local) {
	while (args) {
		char *name = macro_argument (&args);
		if (!name) {
			R_LOG_ERROR ("Invalid parameter list in macro '%s'", macro->name);
			return false;
		}
		char *fallback = local? NULL: strchr (name, '=');
		if (fallback) {
			*fallback++ = 0;
			r_str_trim (name);
			r_str_trim (fallback);
		}
		if (!r_name_check (name) || strchr (name, ':') || (fallback && !*fallback)) {
			R_LOG_ERROR ("Invalid parameter or local '%s' in macro '%s'", name, macro->name);
			return false;
		}
		MacroParam *param = R_NEW0 (MacroParam);
		param->name = name;
		param->fallback = fallback;
		param->local = local;
		if (!r_list_append (macro->params, param)) {
			free (param);
			return false;
		}
		if (!ht_pp_insert (macro->symbols, name, param)) {
			R_LOG_ERROR ("Duplicate parameter or local '%s' in macro '%s'", name, macro->name);
			return false;
		}
	}
	return true;
}

static AsmMacro *macro_define(MacroContext *ctx, char *name) {
	r_str_trim (name);
	char *args = strpbrk (name, " \t");
	if (args) {
		*args++ = 0;
	}
	if (!r_name_check (name) || strchr (name, ':')) {
		R_LOG_ERROR ("Invalid macro name '%s'", name);
		return NULL;
	}
	AsmMacro *macro = R_NEW0 (AsmMacro);
	if (!ht_pp_insert (ctx->macros, name, macro)) {
		R_LOG_ERROR ("Duplicate macro '%s'", name);
		free (macro);
		return NULL;
	}
	macro->name = name;
	macro->params = r_list_newf (free);
	macro->body = r_list_new ();
	macro->symbols = ht_pp_new0 ();
	if (!macro->params || !macro->body || !macro->symbols || !macro_params (macro, args, false)) {
		return NULL;
	}
	return macro;
}

static bool macro_bind(AsmMacro *macro, char *args) {
	MacroParam *param;
	RListIter *it;
	r_list_foreach (macro->params, it, param) {
		if (param->local) {
			continue;
		}
		char *value = args? macro_argument (&args): "";
		if (!value) {
			R_LOG_ERROR ("Invalid arguments to macro '%s'", macro->name);
			return false;
		}
		param->value = *value? value: param->fallback;
		if (!param->value) {
			R_LOG_ERROR ("Missing argument '%s' for macro '%s'", param->name, macro->name);
			return false;
		}
	}
	if (args) {
		R_LOG_ERROR ("Too many arguments for macro '%s'", macro->name);
		return false;
	}
	return true;
}

// Count intermediate text too, including nested calls that produce no output.
static bool macro_append(MacroContext *ctx, RStrBuf *sb, const char *s, size_t len) {
	if (len > ctx->remaining) {
		R_LOG_ERROR ("Macro expansion limit exceeded");
		return false;
	}
	ctx->remaining -= len;
	return r_strbuf_append_n (sb, s, len);
}

static bool macro_substitute(MacroContext *ctx, AsmMacro *macro, const char *prefix, char *line, RStrBuf *sb) {
	if (!macro->symbols->count) {
		return macro_append (ctx, sb, line, strlen (line));
	}
	char *p = line;
	while (*p) {
		if (*p == '"' || *p == '\'') {
			char quote = *p++;
			while (*p && *p != quote) {
				if (*p == '\\' && p[1]) {
					p++;
				}
				p++;
			}
			if (*p) {
				p++;
			}
			continue;
		}
		if (*p == ':' || !r_name_validate_char (*p)) {
			p++;
			continue;
		}
		char *start = p;
		do {
			p++;
		} while (*p != ':' && r_name_validate_char (*p));
		char saved = *p;
		*p = 0;
		MacroParam *param = ht_pp_find (macro->symbols, start, NULL);
		*p = saved;
		if (!param) {
			continue;
		}
		if (!macro_append (ctx, sb, line, start - line)) {
			return false;
		}
		if (param->local && !macro_append (ctx, sb, prefix, strlen (prefix))) {
			return false;
		}
		const char *value = param->local? param->name: param->value;
		if (!macro_append (ctx, sb, value, strlen (value))) {
			return false;
		}
		line = p;
	}
	return macro_append (ctx, sb, line, p - line);
}

static bool macro_expand_line(MacroContext *ctx, char *line, int depth) {
	char *end = line + strcspn (line, ": \t");
	if (*end == ':' && r_name_validate_first (*line)) {
		if (!r_strbuf_append_n (&ctx->output, line, end + 1 - line)
				|| !r_strbuf_append (&ctx->output, "\n")) {
			return false;
		}
		line = (char *)r_str_trim_head_ro (end + 1);
		if (!*line) {
			return true;
		}
		end = line + strcspn (line, " \t");
	}
	char saved = *end;
	*end = 0;
	AsmMacro *macro = ht_pp_find (ctx->macros, line, NULL);
	*end = saved;
	if (!macro) {
		return r_strbuf_append (&ctx->output, line) && r_strbuf_append (&ctx->output, "\n");
	}
	if (macro->active) {
		R_LOG_ERROR ("Recursive macro '%s'", macro->name);
		return false;
	}
	if (depth >= MACRO_MAX_DEPTH) {
		R_LOG_ERROR ("Macro nesting limit exceeded");
		return false;
	}
	char *args = (char *)r_str_trim_head_ro (end);
	if (!macro_bind (macro, *args? args: NULL)) {
		return false;
	}
	macro->active = true;
	char prefix[40];
	snprintf (prefix, sizeof (prefix), "%s%u_", ctx->prefix, ++ctx->serial);
	RListIter *it;
	char *body;
	r_list_foreach (macro->body, it, body) {
		RStrBuf expanded = {0};
		bool ok = macro_substitute (ctx, macro, prefix, body, &expanded)
			&& macro_expand_line (ctx, r_strbuf_get (&expanded), depth + 1);
		r_strbuf_fini (&expanded);
		if (!ok) {
			return false;
		}
	}
	macro->active = false;
	return true;
}

static bool macro_process(MacroContext *ctx, char *source) {
	AsmMacro *macro = NULL;
	while (source) {
		char *line = source;
		source = asm_find_unquoted (line, ";\r\n");
		if (source) {
			*source++ = 0;
		}
		r_str_trim (line);
		if (!*line) {
			continue;
		}
		if (asm_directive (line, ".macro")) {
			if (macro) {
				R_LOG_ERROR ("Nested macro definition in '%s'", macro->name);
				return false;
			}
			macro = macro_define (ctx, line + strlen (".macro"));
			if (!macro) {
				return false;
			}
		} else if (asm_directive (line, ".endmacro")) {
			if (!macro || strcmp (line, ".endmacro")) {
				R_LOG_ERROR ("Unexpected .endmacro");
				return false;
			}
			macro = NULL;
		} else if (asm_directive (line, ".local")) {
			if (!macro) {
				R_LOG_ERROR (".local outside macro");
				return false;
			}
			if (!macro_params (macro, line + strlen (".local"), true)) {
				return false;
			}
		} else if (macro) {
			if (!r_list_append (macro->body, line)) {
				return false;
			}
		} else if (!macro_expand_line (ctx, line, 0)) {
			return false;
		}
	}
	if (macro) {
		R_LOG_ERROR ("Unterminated macro '%s'", macro->name);
		return false;
	}
	return true;
}

R_IPI char *asm_expand_macros(char *source) {
	MacroContext ctx = {
		.macros = ht_pp_new (NULL, macro_free, NULL),
		.remaining = MACRO_MAX_BYTES,
	};
	if (!ctx.macros) {
		return NULL;
	}
	// Keep generated local labels separate from all source identifiers.
	ut32 id = 0;
	do {
		snprintf (ctx.prefix, sizeof (ctx.prefix), "__rasm_%u_", id++);
	} while (strstr (source, ctx.prefix));
	bool ok = macro_process (&ctx, source);
	ht_pp_free (ctx.macros);
	if (!ok) {
		r_strbuf_fini (&ctx.output);
		return NULL;
	}
	return r_strbuf_drain_nofree (&ctx.output);
}
