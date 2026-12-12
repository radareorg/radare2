/* radare2 - LGPL - Copyright 2020-2026 - nimmumanoj, pancake */

#include <r_core.h>
#include <r_codemeta.h>

R_API void r_codemeta_item_copy(RCodeMetaItem *dst, RCodeMetaItem *src) {
	R_RETURN_IF_FAIL (dst && src);
	*dst = *src;
	switch (dst->type) {
	case R_CODEMETA_TYPE_FUNCTION_NAME:
		dst->reference.name = strdup (dst->reference.name);
		break;
	case R_CODEMETA_TYPE_LOCAL_VARIABLE:
	case R_CODEMETA_TYPE_FUNCTION_PARAMETER:
		dst->variable.name = strdup (dst->variable.name);
		break;
	default:
		break;
	}
}

R_API RCodeMetaItem *r_codemeta_item_clone(RCodeMetaItem *mi) {
	R_RETURN_VAL_IF_FAIL (mi, NULL);
	RCodeMetaItem *dst = R_NEW (RCodeMetaItem);
	r_codemeta_item_copy (dst, mi);
	return dst;
}

R_API RCodeMeta *r_codemeta_clone(RCodeMeta *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	RCodeMeta *r = r_codemeta_new (code->code);
	RCodeMetaItem *mi;
	R_VEC_FOREACH (&code->annotations, mi) {
		r_codemeta_add_item (r, mi);
	}
	return r;
}

R_API RCodeMeta *R_NONNULL r_codemeta_new(const char *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	RCodeMeta *r = R_NEW0 (RCodeMeta);
	r->tree = r_crbtree_new (NULL);
	r->tree_dirty = true;
	r->code = strdup (code);
	RVecCodeMetaItem_init (&r->annotations);
	return r;
}

R_API RCodeMetaItem *R_NONNULL r_codemeta_item_new(void) {
	return R_NEW0 (RCodeMetaItem);
}

R_API void r_codemeta_item_free(RCodeMetaItem *mi) {
	if (R_LIKELY (mi)) {
		r_codemeta_item_fini (mi);
		free (mi);
	}
}

R_API void r_codemeta_item_fini(RCodeMetaItem *mi) {
	R_RETURN_IF_FAIL (mi);
	switch (mi->type) {
	case R_CODEMETA_TYPE_FUNCTION_NAME:
		free (mi->reference.name);
		break;
	case R_CODEMETA_TYPE_LOCAL_VARIABLE:
	case R_CODEMETA_TYPE_FUNCTION_PARAMETER:
		free (mi->variable.name);
		break;
	case R_CODEMETA_TYPE_CONSTANT_VARIABLE:
	case R_CODEMETA_TYPE_OFFSET:
	case R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT:
	case R_CODEMETA_TYPE_GLOBAL_VARIABLE:
		break;
	}
}

R_API bool r_codemeta_item_is_reference(RCodeMetaItem *mi) {
	R_RETURN_VAL_IF_FAIL (mi, false);
	return mi->type == R_CODEMETA_TYPE_GLOBAL_VARIABLE || mi->type == R_CODEMETA_TYPE_CONSTANT_VARIABLE || mi->type == R_CODEMETA_TYPE_FUNCTION_NAME;
}

R_API bool r_codemeta_item_is_variable(RCodeMetaItem *mi) {
	R_RETURN_VAL_IF_FAIL (mi, false);
	return mi->type == R_CODEMETA_TYPE_LOCAL_VARIABLE || mi->type == R_CODEMETA_TYPE_FUNCTION_PARAMETER;
}

R_API void r_codemeta_free(RCodeMeta *code) {
	if (R_LIKELY (code)) {
		RVecCodeMetaItem_fini (&code->annotations);
		r_crbtree_free (code->tree);
		r_free (code->code);
		r_free (code);
	}
}

static inline size_t annotation_mid(const RCodeMetaItem *mi) {
	return mi->start + ((mi->end - mi->start) / 2);
}

static int cmp_ins(void *incoming, void *in, void *user) {
	const RCodeMetaItem *a = incoming;
	const RCodeMetaItem *b = in;
	const size_t am = annotation_mid (a);
	const size_t bm = annotation_mid (b);
	if (am != bm) {
		return am < bm? -1: 1;
	}
	const int parity = (int)((a->end - a->start) & 1) - (int)((b->end - b->start) & 1);
	return parity? parity: (int)a->type - (int)b->type;
}

R_API void r_codemeta_add_item(RCodeMeta *code, RCodeMetaItem *mi) {
	R_RETURN_IF_FAIL (code && mi);
	RCodeMetaItem item;
	r_codemeta_item_copy (&item, mi);
	RVecCodeMetaItem_push_back (&code->annotations, &item);
	code->tree_dirty = true;
}

static void codemeta_build_tree(RCodeMeta *code) {
	if (!code->tree_dirty) {
		return;
	}
	r_crbtree_clear (code->tree);
	RCodeMetaItem *mi;
	R_VEC_FOREACH (&code->annotations, mi) {
		r_crbtree_insert (code->tree, mi, cmp_ins, NULL);
	}
	code->tree_dirty = false;
}

R_API RVecCodeMetaItemPtr *r_codemeta_at(RCodeMeta *code, size_t offset) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	return r_codemeta_in (code, offset, offset + 1);
}

R_API RVecCodeMetaItemPtr *r_codemeta_in(RCodeMeta *code, size_t start, size_t end) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	RVecCodeMetaItemPtr *r = RVecCodeMetaItemPtr_new ();
	if (!r) {
		return NULL;
	}
	codemeta_build_tree (code);
	// Any annotation that reaches start has a midpoint of at least start / 2.
	const size_t min_mid = start / 2;
	RRBNode *first = NULL;
	RRBNode *node = code->tree->root;
	while (node) {
		const bool before = annotation_mid (node->data) < min_mid;
		if (!before) {
			first = node;
		}
		node = node->link[before];
	}
	for (node = first; node; node = r_rbnode_next (node)) {
		RCodeMetaItem *mi = node->data;
		if (start < mi->end && mi->start < end) {
			RVecCodeMetaItemPtr_push_back (r, &mi);
		}
	}
	return r;
}

static int line_end_cmp(const ut64 *a, const ut64 *b) {
	return (*a > *b) - (*a < *b);
}

R_API RVecCodeMetaOffset *r_codemeta_line_offsets(RCodeMeta *code) {
	R_RETURN_VAL_IF_FAIL (code, NULL);
	RVecCodeMetaOffset *r = RVecCodeMetaOffset_new ();
	if (!r) {
		return NULL;
	}
	RVecCodeMetaOffset ends;
	RVecCodeMetaOffset_init (&ends);
	RBitset *unmapped = r_bitset_new ();
	size_t cur = 0;
	const size_t len = strlen (code->code);
	do {
		const char *next = strchr (code->code + cur, '\n');
		const size_t line = RVecCodeMetaOffset_length (r);
		ut64 *end = RVecCodeMetaOffset_emplace_back (&ends);
		ut64 *offset = RVecCodeMetaOffset_emplace_back (r);
		if (!end || !offset || !r_bitset_set (unmapped, line)) {
			RVecCodeMetaOffset_free (r);
			r = NULL;
			goto beach;
		}
		cur = next? (next - code->code) + 1: len;
		*end = cur;
		*offset = UT64_MAX;
	} while (cur < len);
	codemeta_build_tree (code);
	RRBNode *node;
	RCodeMetaItem *mi;
	// The first offset annotation in tree order wins each line.
	r_crbtree_foreach (code->tree, node, RCodeMetaItem, mi) {
		if (mi->type != R_CODEMETA_TYPE_OFFSET) {
			continue;
		}
		ut64 start = mi->start;
		const size_t first = RVecCodeMetaOffset_upper_bound (&ends, &start, line_end_cmp);
		ut64 line = r_bitset_find_next (unmapped, first);
		while (line != UT64_MAX
				&& (line? *RVecCodeMetaOffset_at (&ends, line - 1): 0) < mi->end) {
			*RVecCodeMetaOffset_at (r, line) = mi->offset.offset;
			r_bitset_unset (unmapped, line);
			line = r_bitset_find_next (unmapped, line);
		}
	}
beach:
	RVecCodeMetaOffset_fini (&ends);
	r_bitset_free (unmapped);
	return r;
}

typedef struct CodeMetaPrintContext {
	RStrBuf *sb;
	RConsPrintablePalette *pal;
	RCore *core;
	const char *text;
	const ut64 *offsets;
	size_t offsets_len;
	size_t line_idx;
	size_t cur;
	size_t width;
	void (*print_bar) (struct CodeMetaPrintContext *, ut64);
} CodeMetaPrintContext;

#define PAL(x, def) ((ctx->pal && ctx->pal->x)? ctx->pal->x: def)
#define PCOL(x) \
	do { \
		if (ctx->pal) { \
			r_strbuf_append (ctx->sb, (x)); \
		} \
	} while (0)

// print address offset in the left margin bar
static void print_offset_in_binary_line_bar(CodeMetaPrintContext *ctx, ut64 offset) {
	size_t width = R_CLAMP (ctx->width, 8, 16) - 8;
	r_strbuf_append (ctx->sb, "    ");
	if (offset == UT64_MAX) {
		r_strbuf_pad (ctx->sb, ' ', 10 + width);
	} else {
		PCOL (PAL (addr, Color_GREEN));
		r_strbuf_appendf (ctx->sb, "0x%08" PFMT64x, offset);
		PCOL (Color_RESET);
	}
	r_strbuf_append (ctx->sb, "    |");
}

// print disassembly instruction in the left margin bar
static void print_disasm_in_binary_line_bar(CodeMetaPrintContext *ctx, ut64 offset) {
	const int width = 40;
	r_strbuf_append (ctx->sb, "    ");
	if (offset == UT64_MAX) {
		r_strbuf_pad (ctx->sb, ' ', width);
	} else if (ctx->core) {
		char *res = ctx->core->anal->coreb.cmdStrF (ctx->core,
			"pid 1 @ 0x%" PFMT64x " @e:asm.flags=0@e:asm.lines=0@e:asm.bytes=0",
			offset);
		r_str_trim (res);
		int w = r_str_ansi_len (res);
		if (w >= width) {
			char *p = (char *)r_str_ansi_chrn (res, width);
			if (p) {
				*p = 0;
			}
		}
		r_strbuf_append (ctx->sb, res);
		if (w < width) {
			r_strbuf_pad (ctx->sb, ' ', width - w);
		}
		free (res);
	} else {
		PCOL (PAL (addr, Color_GREEN));
		r_strbuf_appendf (ctx->sb, "0x%08" PFMT64x, offset);
		PCOL (Color_RESET);
		r_strbuf_pad (ctx->sb, ' ', width - 11);
	}
	r_strbuf_append (ctx->sb, "    |");
}

// print line bar at start of new lines
static inline void print_line_bar(CodeMetaPrintContext *ctx) {
	if (ctx->offsets && (ctx->cur == 0 || ctx->text[ctx->cur - 1] == '\n')) {
		ut64 off = (ctx->line_idx < ctx->offsets_len)? ctx->offsets[ctx->line_idx]: 0;
		ctx->print_bar (ctx, off);
		ctx->line_idx++;
	}
}

static char *r_codemeta_print_internal(RCodeMeta *code, RVecCodeMetaOffset *line_offsets, RAnal *anal, bool doprint) {
	if (RVecCodeMetaItem_empty (&code->annotations)) {
		return r_str_newf ("%s\n", code->code);
	}

	CodeMetaPrintContext context = { 0 };
	CodeMetaPrintContext *ctx = &context;
	ctx->sb = r_strbuf_new ("");
	ctx->text = code->code;
	ctx->offsets = line_offsets? RVecCodeMetaOffset_at (line_offsets, 0): NULL;
	ctx->offsets_len = line_offsets? RVecCodeMetaOffset_length (line_offsets): 0;
	ctx->print_bar = doprint? print_disasm_in_binary_line_bar: print_offset_in_binary_line_bar;

	// compute offset_width based on max address
	if (line_offsets) {
		ut64 *offset;
		ut64 offset_max = 0;
		R_VEC_FOREACH (line_offsets, offset) {
			if (*offset != UT64_MAX && *offset > offset_max) {
				offset_max = *offset;
			}
		}
		while (offset_max) {
			ctx->width++;
			offset_max >>= 4;
		}
		if (ctx->width < 4) {
			ctx->width = 4;
		}
	}

	// setup core and palette (pal is NULL if colors disabled)
	if (anal && anal->coreb.core) {
		ctx->core = anal->coreb.core;
		RCons *cons = ctx->core->cons;
		if (cons && cons->context && cons->context->color_mode) {
			ctx->pal = &cons->context->pal;
		}
	} else {
		R_LOG_WARN ("No core for codemeta");
	}

	const size_t len = strlen (code->code);
	RCodeMetaItem *annotation;
	R_VEC_FOREACH (&code->annotations, annotation) {
		if (annotation->type != R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT) {
			continue;
		}

		// pick color for syntax highlight type
		const char *color = Color_RESET;
		switch (annotation->syntax_highlight.type) {
		case R_SYNTAX_HIGHLIGHT_TYPE_COMMENT: color = PAL (comment, Color_WHITE); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD: color = PAL (pop, Color_MAGENTA); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE: color = PAL (var_type, Color_BLUE); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME: color = PAL (fname, Color_RED); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE: color = PAL (num, Color_YELLOW); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER: color = PAL (args, Color_CYAN); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE: color = PAL (var_name, Color_GREEN); break;
		case R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE: color = PAL (flag, Color_CYAN); break;
		default: break;
		}

		// print uncolored chunk before this annotation
		for (; ctx->cur < annotation->start && ctx->cur < len; ctx->cur++) {
			print_line_bar (ctx);
			r_strbuf_append_n (ctx->sb, ctx->text + ctx->cur, 1);
		}

		// print highlighted chunk
		PCOL (color);
		for (; ctx->cur < annotation->end && ctx->cur < len; ctx->cur++) {
			if (ctx->offsets && (ctx->cur == 0 || ctx->text[ctx->cur - 1] == '\n')) {
				PCOL (Color_RESET);
				ut64 off = (ctx->line_idx < ctx->offsets_len)? ctx->offsets[ctx->line_idx]: 0;
				ctx->print_bar (ctx, off);
				ctx->line_idx++;
				PCOL (color);
			}
			r_strbuf_append_n (ctx->sb, ctx->text + ctx->cur, 1);
		}
		PCOL (Color_RESET);
	}

	// print remaining code
	for (; ctx->cur < len; ctx->cur++) {
		print_line_bar (ctx);
		r_strbuf_append_n (ctx->sb, ctx->text + ctx->cur, 1);
	}
	return r_strbuf_drain (ctx->sb);
}

R_API char *r_codemeta_print_disasm(RCodeMeta *code, RVecCodeMetaOffset *line_offsets, void *anal) {
	return r_codemeta_print_internal (code, line_offsets, anal, true);
}

R_API char *r_codemeta_print2(RCodeMeta *code, RVecCodeMetaOffset *line_offsets, void *anal) {
	return r_codemeta_print_internal (code, line_offsets, anal, false);
}

// TODO rename R_API char *r_codemeta_print_offsets (RCodeMeta *code, RVecCodeMetaOffset *line_offsets, bool d) {
R_API char *r_codemeta_print(RCodeMeta *code, RVecCodeMetaOffset *line_offsets) {
	R_LOG_DEBUG ("RCodeMetaPrint is deprecated: use RCodeMetaPrint2 instead");
	return r_codemeta_print_internal (code, line_offsets, NULL, false);
}

typedef struct {
	RCodeMeta *code;
	RStrBuf *sb;
} CodeMetaCommentData;

static bool foreach_offset_annotation(void *user, const ut64 offset, const void *val) {
	CodeMetaCommentData *data = user;
	const RCodeMetaItem *annotation = val;
	char *b64statement = r_base64_encode_dyn ((const ut8 *)data->code->code + annotation->start, annotation->end - annotation->start);
	r_strbuf_appendf (data->sb, "'@0x%"PFMT64x"'CCu base64:%s\n", annotation->offset.offset, b64statement);
	free (b64statement);
	return true;
}

R_API char *r_codemeta_print_comment_cmds(RCodeMeta *code) {
	RCodeMetaItem *annotation;
	HtUP *ht = ht_up_new0 ();
	R_VEC_FOREACH (&code->annotations, annotation) {
		if (annotation->type != R_CODEMETA_TYPE_OFFSET) {
			continue;
		}
		// choose the "best" annotation at a single offset
		RCodeMetaItem *prev_annot = ht_up_find (ht, annotation->offset.offset, NULL);
		if (prev_annot) {
			if (annotation->end - annotation->start < prev_annot->end - prev_annot->start) {
				continue;
			}
		}
		ht_up_update (ht, annotation->offset.offset, annotation);
	}
	CodeMetaCommentData data = {
		.code = code,
		.sb = r_strbuf_new ("")
	};
	ht_up_foreach (ht, foreach_offset_annotation, &data);
	ht_up_free (ht);
	return r_strbuf_drain (data.sb);
}

R_API char *r_codemeta_print_json(RCodeMeta *code) {
	PJ *pj = pj_new ();

	pj_o (pj);
	pj_ks (pj, "code", code->code);

	pj_k (pj, "annotations");
	pj_a (pj);

	char *type_str;
	RCodeMetaItem *annotation;
	R_VEC_FOREACH (&code->annotations, annotation) {
		pj_o (pj);
		pj_kn (pj, "start", (ut64)annotation->start);
		pj_kn (pj, "end", (ut64)annotation->end);
		switch (annotation->type) {
		case R_CODEMETA_TYPE_OFFSET:
			pj_ks (pj, "type", "offset");
			pj_kn (pj, "offset", annotation->offset.offset);
			break;
		case R_CODEMETA_TYPE_FUNCTION_NAME:
			pj_ks (pj, "type", "function_name");
			pj_ks (pj, "name", annotation->reference.name);
			pj_kn (pj, "offset", annotation->reference.offset);
			break;
		case R_CODEMETA_TYPE_GLOBAL_VARIABLE:
			pj_ks (pj, "type", "global_variable");
			pj_kn (pj, "offset", annotation->reference.offset);
			break;
		case R_CODEMETA_TYPE_CONSTANT_VARIABLE:
			pj_ks (pj, "type", "constant_variable");
			pj_kn (pj, "offset", annotation->reference.offset);
			break;
		case R_CODEMETA_TYPE_LOCAL_VARIABLE:
			pj_ks (pj, "type", "local_variable");
			pj_ks (pj, "name", annotation->variable.name);
			break;
		case R_CODEMETA_TYPE_FUNCTION_PARAMETER:
			pj_ks (pj, "type", "function_parameter");
			pj_ks (pj, "name", annotation->variable.name);
			break;
		case R_CODEMETA_TYPE_SYNTAX_HIGHLIGHT:
			pj_ks (pj, "type", "syntax_highlight");
			type_str = NULL;
			switch (annotation->syntax_highlight.type) {
			case R_SYNTAX_HIGHLIGHT_TYPE_KEYWORD:
				type_str = "keyword";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_COMMENT:
				type_str = "comment";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_DATATYPE:
				type_str = "datatype";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_NAME:
				type_str = "function_name";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_FUNCTION_PARAMETER:
				type_str = "function_parameter";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_LOCAL_VARIABLE:
				type_str = "local_variable";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_CONSTANT_VARIABLE:
				type_str = "constant_variable";
				break;
			case R_SYNTAX_HIGHLIGHT_TYPE_GLOBAL_VARIABLE:
				type_str = "global_variable";
				break;
			}
			if (type_str) {
				pj_ks (pj, "syntax_highlight", type_str);
			}
			break;
		}
		pj_end (pj);
	}
	pj_end (pj);
	pj_end (pj);
	return pj_drain (pj);
}
