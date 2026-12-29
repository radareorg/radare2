/* radare - LGPL - Copyright 2015-2026 - pancake */

#include <r_core.h>
#include <r_core_priv.h>
#include "../../switch.h"
#include "pdc_ast.h"
#include "pdc_flow.h"
#include "pdc_opt.h"

// R2R db/cmd/cmd_pdc

R_VEC_TYPE (RVecPdcTrycatch, const RBinTrycatch *);

typedef enum {
	PDC_EMU_VISIT,
	PDC_EMU_FORK,
	PDC_EMU_POP,
	PDC_EMU_RESET
} PdcEmuAction;

typedef struct {
	ut64 addr;
	PdcEmuAction action;
} PdcEmuStep;
R_VEC_TYPE (RVecPdcEmuStep, PdcEmuStep);

enum {
	PDC_INLINE_MAX_DEPTH = 16,
	PDC_INLINE_MAX_CALLS = 128
};

typedef struct pdc_state_t {
	RCore *core;
	RStrBuf *out;
	RStrBuf *codestr;
	PJ *pj;
	bool show_asm;
	bool show_addr;
	bool structured;
	Sdb *goto_cache;
	Sdb *db;
	RBitset *marked;
	RBitset *switch_addrs;
	bool named_gotos; // structured walk done: a goto out of the function reads as its name
	RAnalFunction *fcn;
	ut64 bb_jump; // edges of the block being rendered, owned by its region in structured mode
	ut64 bb_fail;
	HtUP *conds; // block addr => recovered condition, recovered once per block
	HtUP *blocks; // block address => emulated disassembly
	HtUU *conflicts; // call address => argument registers with competing definitions
	PdcFlow flow;
	bool capture_ops;
	const char *r0;
	ut64 last_addr; // anchor of the last printed line
	char *transfer; // pending transfer the current block's own jump renders
	RVecPdcTrycatch trys; // entries touching the function, borrowed from the binary
	int open_trys; // try braces printed and not yet closed
	ut64 attached; // handler being rendered attached to its try close
	struct pdc_state_t *parent;
	const char *inline_prefix;
	bool inline_calls;
	ut32 inline_count;
} PDCState;

static bool emit_inline_call(PDCState *state, ut64 addr, int indent, const char *line);

static const char *pseudo_arg_name(RAnal *anal, const char *arg) {
	const char *first = r_anal_cc_location_first (anal, arg);
	if (first) {
		arg = first;
	}
	if (!strcmp (arg, "^") || !strcmp (arg, "^-")) {
		return "stack";
	}
	return arg;
}

typedef enum {
	TYPE_NONE = 0,
	TYPE_STR = 1,
	TYPE_SYM = 2
} RFindType;

typedef struct _find_ctx {
	char *comment;
	char *left;
	char *right;
	char *linebegin;
	int leftlen;
	int rightlen;
	int leftpos;
	int leftcolor;
	int commentcolor;
	int rightcolor;
	int linecount;
	int type;
} RFindCTX;

static void set_left_token(RFindCTX *ctx, char *token) {
	ctx->left = token;
	while (!isspace (*(ctx->left - ctx->leftcolor))) {
		ctx->leftcolor++;
	}
	ctx->leftcolor--;
	ctx->leftpos = ctx->left - ctx->linebegin;
}

static void set_right_token(RFindCTX *ctx, char *token) {
	ctx->right = token;
	while (!isspace (*(ctx->right - ctx->rightcolor))) {
		ctx->rightcolor++;
	}
	ctx->rightcolor--;
}

static void set_left_length(RFindCTX *ctx, const char *in, int extra) {
	if (!ctx->leftlen && isspace (*in)) {
		ctx->leftlen = in - ctx->left + extra;
	}
}

static void set_right_length(RFindCTX *ctx, const char *in, int extra) {
	if (ctx->right) {
		ctx->rightlen = in - ctx->right + extra;
	}
}

static void find_function_name(RFindCTX *ctx, const char *in) {
	ctx->right = (char *) (in - 1);
	while (isalpha (*ctx->right) || *ctx->right == '_' || *ctx->right == '*') {
		ctx->right--;
	}
	if (*ctx->right == ' ') {
		ctx->right--;
		while (isalpha (*ctx->right) || *ctx->right == '_' || *ctx->right == '*') {
			ctx->right--;
		}
		ctx->right++;
	}
	set_right_token (ctx, ctx->right);
}

static void swap_strings(RFindCTX *ctx) {
	char *copy = NULL;
	size_t len;
	char *leftend = ctx->left + ctx->leftlen;
	// swapping in place needs the left token to end before the comment and within its own line
	if (leftend > ctx->comment || (ctx->linecount > 0 && leftend > ctx->linebegin)) {
		return;
	}
	if (ctx->leftlen > ctx->rightlen) {
		len = ctx->leftlen;
		copy = R_NEWS (char, len);
		if (!copy) {
			return;
		}
		memmove (copy, ctx->left, len);
		memmove (ctx->left, ctx->right, ctx->rightlen);
		memset (ctx->left + ctx->rightlen, ' ', ctx->leftlen - ctx->rightlen);
		memmove (ctx->comment - ctx->leftlen + ctx->rightlen, ctx->comment, ctx->right - ctx->comment);
		memmove (ctx->right - ctx->leftlen + ctx->rightlen, copy, ctx->leftlen);
	} else if (ctx->leftlen < ctx->rightlen) {
		if (ctx->linecount < 1) {
			len = ctx->rightlen;
			copy = R_NEWS (char, len);
			if (!copy) {
				return;
			}
			memcpy (copy, ctx->right, len);
			memcpy (ctx->right + ctx->rightlen - ctx->leftlen, ctx->left, ctx->leftlen);
			memmove (ctx->left + ctx->rightlen, leftend, ctx->right - leftend);
			memcpy (ctx->left, copy, ctx->rightlen);
		} else {
			memset (ctx->right - ctx->leftpos, ' ', ctx->leftpos);
			*(ctx->right - ctx->leftpos - 1) = '\n';
			memset (ctx->left, ' ', ctx->leftlen);
			memset (ctx->linebegin - ctx->leftlen, ' ', ctx->leftlen);
		}
	} else {
		len = ctx->leftlen;
		copy = R_NEWS (char, len);
		if (!copy) {
			return;
		}
		memcpy (copy, ctx->right, len);
		memcpy (ctx->right, ctx->left, len);
		memcpy (ctx->left, copy, len);
	}

	free (copy);
}

static bool starts_quoted(const char *begin, const char *p) {
	return *p == '"' || (*p == '\'' && (p == begin || (!isalnum ((ut8)p[-1]) && p[-1] != '_')));
}

// r2 renders comments as "<whitespace>; text", arch pseudo templates emit ';' with no space before it
static bool is_comment_semicolon(const char *begin, const char *p) {
	return *p == ';' && (p == begin || IS_WHITECHAR (p[-1]));
}

static void find_and_change(char *in, int len) {
	if (len < 1) {
		return;
	}
	RFindCTX ctx = { 0 };
	char *start = in;
	char *end = in + len;
	for (ctx.linebegin = in; in < end; in++) {
		if (!ctx.comment && starts_quoted (start, in)) {
			in = (char *)pdc_skip_quoted (in) - 1;
			continue;
		}
		if (*in == '\n' || !*in) {
			if (ctx.type == TYPE_SYM && ctx.linecount < 1) {
				ctx.linecount++;
				ctx.linebegin = in + 1;
				continue;
			}
			if (ctx.type != TYPE_NONE && ctx.right && ctx.left && ctx.rightlen > 0 && ctx.leftlen > 0) {
				swap_strings (&ctx);
			}
			memset (&ctx, 0, sizeof (ctx));
			ctx.linebegin = in + 1;
		} else if (!ctx.comment && in > start && in[1] == ' ' && is_comment_semicolon (start, in)) {
			ctx.comment = in - 1;
			ctx.comment[1] = '/';
			ctx.comment[2] = '/';
		} else if (!ctx.comment && ctx.type == TYPE_NONE && in + 3 < end) {
			if (r_str_startswith (in, "str.")) {
				ctx.type = TYPE_STR;
				set_left_token (&ctx, in);
			} else if (r_str_startswith (in, "sym.")) {
				ctx.type = TYPE_SYM;
				set_left_token (&ctx, in);
			}
		} else if (ctx.type == TYPE_STR) {
			set_left_length (&ctx, in, 0);
			if (ctx.comment && *in == '"' && in[-1] != '\\') {
				if (!ctx.right) {
					set_right_token (&ctx, in);
				} else {
					set_right_length (&ctx, in, 1);
				}
			}
		} else if (ctx.type == TYPE_SYM) {
			set_left_length (&ctx, in, 3);
			if (ctx.comment && *in == '(' && isalpha (in[-1]) && !ctx.right) {
				find_function_name (&ctx, in);
			} else if (ctx.comment && *in == ')' && in[1] != '\'') {
				set_right_length (&ctx, in, 1);
			}
		}
	}
}

static void unvisit(RList *visited, RAnalBlock *bb) {
	RListIter *iter;
	RAnalBlock *b;
	r_list_foreach (visited, iter, b) {
		if (b->addr == bb->addr) {
			r_list_delete (visited, iter);
			break;
		}
	}
}

static void handle_goto_comments(char **p) {
	if (r_str_startswith (*p, "// goto")) {
		char *dsnl = strchr (*p, '\n');
		if (dsnl) {
			memmove (*p, dsnl + 1, strlen (dsnl + 1) + 1);
			*p = dsnl;
		}
	}
}

static void handle_indented_comments(char **p, char *nl, int spaces) {
	if (nl && spaces > 4) {
		*nl = ' ';
		memmove (nl + 1, *p, strlen (*p) + 1);
		*p = strchr (nl + 1, '\n');
	}
}

static void remove_double_spaces(char *s) {
	char *p = s;
	while (*p) {
		char *nlnl = strstr (p, "  \n");
		if (!nlnl) {
			break;
		}
		char *prev = (char *)r_str_rchr (p, nlnl, '\n');
		if (!prev) {
			break;
		}
		memmove (prev + 1, nlnl + 3, strlen (nlnl + 3) + 1);
		p = prev + 2;
	}
}

static char *next_comment(char *s, char *line_end) {
	const char *begin = s;
	while (*s && (!line_end || s < line_end)) {
		if (starts_quoted (begin, s)) {
			s = (char *)pdc_skip_quoted (s);
			continue;
		}
		if (r_str_startswith (s, " // ")) {
			return s;
		}
		s++;
	}
	return NULL;
}

static void dedup_comments(char *s) {
	char *line = s;
	while (*line) {
		char *line_end = strchr (line, '\n');
		char *comment = next_comment (line, line_end);
		while (comment) {
			char *next = next_comment (comment + 4, line_end);
			if (!next) {
				break;
			}
			char *after = next_comment (next + 4, line_end);
			char *next_end = after? after: line_end;
			if (!next_end) {
				next_end = next + strlen (next);
			}
			const char *text = comment + 4;
			const char *next_text = next + 4;
			size_t text_len = next - text;
			size_t next_len = next_end - next_text;
			bool repeated = text_len == next_len && !strncmp (text, next_text, text_len);
			if (!repeated && text_len < next_len && next_text[text_len] == '(') {
				repeated = !strncmp (text, next_text, text_len);
			}
			if (repeated) {
				size_t removed = next - comment;
				memmove (comment, next, strlen (next) + 1);
				if (line_end) {
					line_end -= removed;
				}
				continue;
			}
			comment = next;
		}
		if (!line_end) {
			break;
		}
		line = line_end + 1;
	}
}

static char *comments_to_c(char *s) {
	if (!strchr (s, ';')) {
		return s;
	}
	RStrBuf *sb = r_strbuf_new ("");
	const char *chunk = s;
	const char *p;
	for (p = s; *p; p++) {
		if (starts_quoted (s, p)) {
			p = pdc_skip_quoted (p) - 1;
		} else if (is_comment_semicolon (s, p)) {
			r_strbuf_append_n (sb, chunk, p - chunk);
			r_strbuf_append (sb, "//");
			chunk = p + 1;
		}
	}
	r_strbuf_append_n (sb, chunk, p - chunk);
	free (s);
	return r_strbuf_drain (sb);
}

static char *cleancomments(char *s) {
	char *p = s;
	char *nl = NULL;
	int spaces = 0;
	bool ispfx = false;
	while (*p) {
		if (starts_quoted (s, p)) {
			p = (char *)pdc_skip_quoted (p);
			continue;
		} else if (*p == '\n') {
			nl = p;
			spaces = 0;
			ispfx = true;
		} else if (r_str_startswith (p, "//")) {
			if (r_str_startswith (p, "// goto")) {
				handle_goto_comments (&p);
				continue;
			}
			handle_indented_comments (&p, nl, spaces);
			if (!p) {
				break;
			}
			spaces = 0;
			nl = p;
		} else if (*p == ' ') {
			if (ispfx) {
				spaces++;
			}
		} else {
			ispfx = false;
			spaces = 0;
		}
		p++;
	}
	s = r_str_replace (s, "\n\n", "\n", true);
	remove_double_spaces (s);
	dedup_comments (s);
	return s;
}

#define K_INDENT(x) r_strf("loc.%" PFMT64x, x)

static inline RStrBuf *state_sb(PDCState *state) {
	return state->pj? state->codestr: state->out;
}

static void print_str(PDCState *state, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	r_strbuf_vappendf (state_sb (state), fmt, ap);
	va_end (ap);
}

static void annotate_offset(PDCState *state, size_t start, ut64 addr) {
	if (state->pj) {
		pj_o (state->pj);
		pj_kn (state->pj, "start", start);
		pj_kn (state->pj, "end", r_strbuf_length (state->codestr));
		pj_kn (state->pj, "offset", addr);
		pj_ks (state->pj, "type", "offset");
		pj_end (state->pj);
	}
}

static void print_asm(PDCState *state, RStrBuf *sb, ut64 addr, bool padded) {
	RAnalBlock *bb = r_anal_function_bbget_in (state->core->anal, state->fcn, addr);
	const PdcBlock *cached = bb? ht_up_find (state->blocks, bb->addr, NULL): NULL;
	const RAnalOp *op = cached? RVecDisasmOp_find_sorted (&cached->ops, &addr, r_core_disasm_op_cmp): NULL;
	const char *s = op? op->mnemonic: NULL;
	char *fallback = NULL;
	if (R_STR_ISEMPTY (s)) {
		fallback = r_core_cmd_strf (state->core, "pi 1 @e:scr.color=0@e:asm.pseudo=0@e:asm.addr=1@ 0x%08" PFMT64x, addr);
		r_str_trim (fallback);
		s = r_str_get (fallback);
	}
	r_strbuf_appendf (sb, " 0x%08" PFMT64x " | %s", addr, s);
	if (padded) {
		r_strbuf_pad (sb, ' ', 30 - r_str_ansi_len (s));
		r_strbuf_append (sb, " | ");
	}
	free (fallback);
}

static void print_pipe_header(PDCState *state, ut64 addr) {
	print_str (state, " 0x%08" PFMT64x " | ", addr);
	if (state->show_asm) {
		r_strbuf_pad (state_sb (state), ' ', 30);
		print_str (state, " | ");
	}
}

static int tc_depth(PDCState *state, ut64 addr);

static void print_newline(PDCState *state, ut64 addr, int indent, bool synthetic) {
	RStrBuf *sb = state_sb (state);
	if (!synthetic) {
		state->last_addr = addr;
	}
	// a line inside an exception region indents like any structured body
	indent += tc_depth (state, addr);
	r_strbuf_append (sb, "\n");
	if (state->show_asm) {
		if (synthetic) {
			print_pipe_header (state, addr);
		} else {
			print_asm (state, sb, addr, true);
		}
	} else if (state->show_addr) {
		const char *lead = state->pj? "": " ";
		r_strbuf_appendf (sb, "%s0x%08" PFMT64x " | ", lead, addr);
	}
	r_strbuf_pad (sb, ' ', indent * 4);
}

// an instruction the structure absorbed keeps its row, with no code column.
static void print_asm_only(PDCState *state, ut64 addr) {
	RStrBuf *sb = state_sb (state);
	r_strbuf_append (sb, "\n");
	print_asm (state, sb, addr, false);
	state->last_addr = addr;
}

// synthetic lines get no asm column; an instruction line keeps its own
static void print_line_at(PDCState *state, ut64 addr, int indent, bool synthetic, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	print_newline (state, addr, indent, synthetic);
	const size_t start = r_strbuf_length (state->codestr);
	r_strbuf_vappendf (state_sb (state), fmt, ap);
	va_end (ap);
	annotate_offset (state, start, addr);
}

#define print_line(s, a, i, ...) print_line_at (s, a, i, true, __VA_ARGS__)
#define print_insn_line(s, a, i, ...) print_line_at (s, a, i, false, __VA_ARGS__)

static bool bb_addr_is_goto_target(RAnalFunction *fcn, ut64 addr) {
	RListIter *cit;
	RAnalBlock **iter;
	RAnalBlock *b;
	RAnalCaseOp *co;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		b = *iter;
		if (b->jump == addr || b->fail == addr) {
			return true;
		}
		RAnalSwitchOp *sop = b->switch_op;
		if (!sop) {
			continue;
		}
		if (valid_addr (sop->def_val) && sop->def_val == addr) {
			return true;
		}
		r_list_foreach (sop->cases, cit, co) {
			if (co->jump == addr) {
				return true;
			}
		}
	}
	return false;
}

static int bb_last_op_type(RCore *core, RAnalBlock *bb);

// "catch (std::exception) { // try 0xfrom..0xto", typeless kinds drop the parens
static char *tc_handler_tag(const RBinTrycatch *tc) {
	const char *ty = NULL;
	if (tc->kind == R_BIN_TRYCATCH_CATCH || tc->kind == R_BIN_TRYCATCH_UNSPECIFIED) {
		ty = tc->type? tc->type: (tc->catch_all? "...": NULL);
	}
	return ty
		? r_str_newf ("catch (%s) { // try 0x%08" PFMT64x "..0x%08" PFMT64x, ty, tc->from, tc->to)
		: r_str_newf ("%s { // try 0x%08" PFMT64x "..0x%08" PFMT64x, r_bin_trycatch_kind_tostring (tc->kind), tc->from, tc->to);
}

static const RBinTrycatch *trycatch_handler_at(PDCState *state, ut64 addr) {
	const RBinTrycatch **iter;
	R_VEC_FOREACH (&state->trys, iter) {
		const RBinTrycatch *tc = *iter;
		if (tc->handler == addr) {
			return tc;
		}
	}
	return NULL;
}

// sibling LSDA type entries repeat the same region, which needs one mark only
static bool tc_region_seen(PDCState *state, const RBinTrycatch *tc) {
	const RBinTrycatch **iter;
	R_VEC_FOREACH (&state->trys, iter) {
		const RBinTrycatch *p = *iter;
		if (p == tc) {
			break;
		}
		if (p->from == tc->from && p->to == tc->to
				&& p->handler == tc->handler && p->kind == tc->kind) {
			return true;
		}
	}
	return false;
}

// regions containing the address; print_newline shifts its lines by this
static int tc_depth(PDCState *state, ut64 addr) {
	int depth = 0;
	const RBinTrycatch **iter;
	R_VEC_FOREACH (&state->trys, iter) {
		const RBinTrycatch *tc = *iter;
		if (addr >= tc->from && addr < tc->to && !tc_region_seen (state, tc)) {
			depth++;
		}
	}
	return depth;
}

static void render_bb_body_lines(PDCState *state, RAnalBlock *bb, int indent);
static bool bb_addr_is_goto_target(RAnalFunction *fcn, ut64 addr);

// a handler only the exception path enters renders cuddled on its try close,
// which is where C puts it; one reached by normal flow stays in its own place
static bool attach_handler(PDCState *state, const RBinTrycatch *tc, int indent) {
	RAnalBlock *hb = r_anal_get_block_at (state->core->anal, tc->handler);
	if (!hb || r_bitset_test (state->marked, hb->addr)
			|| !r_anal_function_contains (state->fcn, tc->handler)
			|| bb_addr_is_goto_target (state->fcn, tc->handler)) {
		return false;
	}
	char *tag = tc_handler_tag (tc);
	print_line_at (state, tc->to, indent, true, "} %s", tag);
	free (tag);
	const ut64 jump = state->bb_jump;
	const ut64 fail = state->bb_fail;
	const ut64 attached = state->attached;
	state->attached = tc->handler;
	render_bb_body_lines (state, hb, indent + 1);
	state->attached = attached;
	state->bb_jump = jump;
	state->bb_fail = fail;
	print_line_at (state, tc->handler, indent, true, "}");
	return true;
}

// region boundaries render as real braces; print_newline adds the depth of the
// anchor, which includes the opening region itself, so the header passes it back
static void emit_trycatch_marks(PDCState *state, ut64 addr, int indent) {
	const RBinTrycatch **iter;
	R_VEC_FOREACH (&state->trys, iter) {
		const RBinTrycatch *tc = *iter;
		if (tc_region_seen (state, tc)) {
			continue;
		}
		if (addr == tc->to && state->open_trys > 0) {
			state->open_trys--;
			if (!attach_handler (state, tc, indent)) {
				print_line_at (state, addr, indent, true, "} // end try");
			}
		}
		if (addr == tc->from) {
			print_line_at (state, addr, indent - 1, true, "try { // %s at 0x%08" PFMT64x, r_bin_trycatch_kind_tostring (tc->kind), tc->handler);
			state->open_trys++;
		}
	}
}

// without per-line addresses the orphan pass anchors boundary braces on the
// edges of the block that contains them
static void orphan_trycatch_bounds(PDCState *state, RAnalBlock *bb, bool opening) {
	const ut64 end = bb->addr + bb->size;
	const RBinTrycatch **iter;
	R_VEC_FOREACH (&state->trys, iter) {
		const RBinTrycatch *tc = *iter;
		if (tc_region_seen (state, tc)) {
			continue;
		}
		if (!opening && tc->to > bb->addr && tc->to <= end && state->open_trys > 0) {
			print_line_at (state, tc->to, 1, true, "} // end try");
			state->open_trys--;
		}
		if (opening && tc->from >= bb->addr && tc->from < end) {
			print_line_at (state, tc->from, 0, true, "try { // %s at 0x%08" PFMT64x, r_bin_trycatch_kind_tostring (tc->kind), tc->handler);
			state->open_trys++;
		}
	}
}

static void pdc_collect_trycatch(RCore *core, RAnalFunction *fcn, RVecPdcTrycatch *res) {
	if (!r_config_get_b (core->config, "pdc.trycatch")) {
		return;
	}
	RBinFile *bf = r_bin_cur (core->bin);
	const RVecRBinTrycatch *all = bf? r_bin_file_get_trycatch (bf): NULL;
	if (!all) {
		return;
	}
	const RBinTrycatch *tc;
	R_VEC_FOREACH (all, tc) {
		if (r_anal_function_contains (fcn, tc->from) || r_anal_function_contains (fcn, tc->handler)) {
			RVecPdcTrycatch_push_back (res, &tc);
		}
	}
}

// a case flag names the orphan it labels, renames included, so never truncate it
static char *orphan_tag(RCore *core, ut64 addr) {
	RFlagItem *fi = r_flag_get_in (core->flags, addr);
	if (!fi || !r_str_startswith (fi->name, "case.")) {
		return strdup ("orphan");
	}
	const char *val = r_str_lchr (fi->name, '.') + 1;
	// the jmptbl flag carries the case value in decimal, as disasm reads it
	const int nval = atoi (val);
	if (IS_PRINTABLE (nval)) {
		return r_str_newf ("case '%c'", nval);
	}
	return r_str_newf ("case %s", val);
}

static inline RAnalBlock *fcn_block(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	return addr != UT64_MAX? r_anal_function_bbget_at (anal, fcn, addr): NULL;
}

static bool pdc_is_ret_only_bb(RCore *core, ut64 addr) {
	RAnalBlock *bb = addr != UT64_MAX? r_anal_bb_from_offset (core->anal, addr): NULL;
	if (!bb || bb->jump != UT64_MAX || bb->fail != UT64_MAX) {
		return false;
	}
	int t = bb_last_op_type (core, bb);
	if (t != R_ANAL_OP_TYPE_RET && t != R_ANAL_OP_TYPE_CRET) {
		return false;
	}
	// only the stack cleanup can go unsaid
	int i;
	for (i = 0; i + 1 < bb->ninstr; i++) {
		RAnalOp *op = r_core_anal_op (core, r_anal_bb_opaddr_i (bb, i), R_ARCH_OP_MASK_BASIC);
		const bool cleanup = op && (op->type == R_ANAL_OP_TYPE_NOP || op->type == R_ANAL_OP_TYPE_POP
			|| op->type == R_ANAL_OP_TYPE_LEAVE || (op->type == R_ANAL_OP_TYPE_ADD && op->stackop == R_ANAL_STACK_INC));
		r_anal_op_free (op);
		if (!cleanup) {
			return false;
		}
	}
	return true;
}

// a target this rendering prints no label for reads as its function; both label
// emitters (regions and the orphan pass) label block starts the function contains
static char *goto_str(PDCState *state, ut64 addr) {
	RAnal *anal = state->core->anal;
	const bool labeled = fcn_block (anal, state->fcn, addr);
	if (state->named_gotos && valid_addr (addr) && !labeled) {
		RAnalFunction *f = r_anal_get_function_at (anal, addr);
		// a loc is a jump table case body, named by its case label
		if (f && f->type != R_ANAL_FCN_TYPE_LOC) {
			return r_str_newf ("goto %s;", f->name);
		}
	}
	return r_str_newf ("goto loc_0x%08" PFMT64x ";", addr);
}

static char *goto_or_return(PDCState *state, ut64 dst_addr) {
	if (!pdc_is_ret_only_bb (state->core, dst_addr)) {
		return goto_str (state, dst_addr);
	}
	return state->r0? r_str_newf ("return %s;", state->r0): strdup ("return;");
}

static void print_goto_or_return(PDCState *state, ut64 dst_addr, const char *prefix) {
	char *s = goto_or_return (state, dst_addr);
	print_str (state, "%s%s", prefix, s);
	free (s);
}

static void print_goto_or_return_line(PDCState *state, ut64 dst_addr, int indent) {
	char *s = goto_or_return (state, dst_addr);
	print_line (state, dst_addr, indent, "%s", s);
	free (s);
}

static void print_goto(PDCState *state, RAnalBlock *bb, ut64 dst_addr, ut64 curr_addr, int indent) {
	if (dst_addr == UT64_MAX || curr_addr == dst_addr) {
		return;
	}
	r_strf_buffer (64);
	Sdb *gc = state->goto_cache;
	if (sdb_exists (gc, r_strf ("%" PFMT64x ".to.%" PFMT64x, bb->addr, dst_addr))
		|| sdb_exists (gc, r_strf ("%" PFMT64x ".to.%" PFMT64x, curr_addr, dst_addr))
		|| sdb_exists (gc, r_strf ("return.%" PFMT64x, bb->addr))) {
		return;
	}
	sdb_setf (gc, "1", 0, "%" PFMT64x ".to.%" PFMT64x, bb->addr, dst_addr);
	sdb_setf (gc, "1", 0, "%" PFMT64x ".to.%" PFMT64x, curr_addr, dst_addr);

	if (dst_addr != bb->addr) {
		print_newline (state, bb->addr, indent, true);
		print_goto_or_return (state, dst_addr, " ");
	}
}

static void print_goto_direct(PDCState *state, RAnalBlock *bb, ut64 dst_addr, ut64 curr_addr, int indent) {
	if (dst_addr == UT64_MAX) {
		return;
	}
	r_strf_buffer (64);
	const char *key = r_strf ("%" PFMT64x ".addr", curr_addr);
	if (!sdb_exists (state->goto_cache, key)) {
		sdb_set (state->goto_cache, key, "1", 0);
		print_newline (state, bb->addr, indent, true);
		print_goto_or_return (state, dst_addr, "");
	}
}

#define PRINTF(...) print_str(&state, __VA_ARGS__)
#define NEWLINE(addr, indent) print_newline(&state, addr, indent, false)
#define PRINTGOTO(dst_addr, curr_addr) print_goto(&state, bb, dst_addr, curr_addr, indent)
#define PRINTGOTO_DIRECT(dst_addr, curr_addr) print_goto_direct(&state, bb, dst_addr, curr_addr, indent)

static ut64 bb_last_op_addr(RAnalBlock *bb) {
	return bb->ninstr > 0? r_anal_bb_opaddr_i (bb, bb->ninstr - 1): UT64_MAX;
}

static int bb_last_op_type(RCore *core, RAnalBlock *bb) {
	const ut64 last_addr = bb_last_op_addr (bb);
	if (last_addr == UT64_MAX) {
		return -1;
	}
	RAnalOp *lop = r_core_anal_op (core, last_addr, R_ARCH_OP_MASK_BASIC);
	if (!lop) {
		return -1;
	}
	int t = lop->type & R_ANAL_OP_TYPE_MASK;
	r_anal_op_free (lop);
	return t;
}

// the block's last instruction, where its condition is decided
static ut64 bb_cond_addr(RAnalBlock *bb) {
	const ut64 at = bb_last_op_addr (bb);
	return at == UT64_MAX? bb->addr: at;
}

static bool bb_ends_with_terminator(RCore *core, RAnalBlock *bb) {
	int t = bb_last_op_type (core, bb);
	return t == R_ANAL_OP_TYPE_JMP || t == R_ANAL_OP_TYPE_UJMP
		|| t == R_ANAL_OP_TYPE_RET || t == R_ANAL_OP_TYPE_CRET;
}

static void kvfree(HtUPKv *kv) {
	free (kv->value);
}

static void pdc_block_free(HtUPKv *kv) {
	PdcBlock *block = kv->value;
	RVecDisasmOp_fini (&block->ops);
	RVecPdcEffect_fini (&block->effects);
	free (block->raw);
	free (block);
}

static const char *call_args_end(const char *args) {
	int depth = 1;
	const char *p = args;
	while (*p) {
		if (*p == '"' || *p == '\'') {
			p = pdc_skip_quoted (p);
			continue;
		}
		if (*p == '(') {
			depth++;
		} else if (*p == ')' && !--depth) {
			return p;
		}
		p++;
	}
	return NULL;
}

static void append_call_args(PDCState *state, RStrBuf *out, const char *callee, const char *args, const char *end, ut64 at) {
	RCore *core = state->core;
	if (state->flow.bits && !state->flow.incomplete && !state->conflicts) {
		state->conflicts = pdc_call_conflicts (core, &state->flow, state->blocks);
	}
	const ut64 mixed = state->conflicts? ht_uu_find (state->conflicts, at, NULL): 0;
	RAnal *anal = core->anal;
	const char *cc = r_anal_cc_func (anal, callee);
	const int word = cc? r_anal_cc_wordsize (anal, cc): 0;
	bool slots_known = true;
	const char *arg = args;
	const char *p;
	int index = 0;
	int depth = 0;
	for (p = args; p <= end; p++) {
		if (p < end && (*p == '"' || *p == '\'')) {
			p = pdc_skip_quoted (p) - 1;
			continue;
		}
		if (p < end && *p == '(') {
			depth++;
		} else if (p < end && *p == ')') {
			depth--;
		}
		if (p != end && (*p != ',' || depth)) {
			continue;
		}
		const char *value = r_str_trim_head_ro (arg);
		const char *last = p;
		while (last > value && IS_WHITECHAR (last[-1])) {
			last--;
		}
		char *type = r_type_func_args_type (anal->sdb_types, callee, index);
		char *resolved = type? r_type_resolve_typedef (anal->sdb_types, type): NULL;
		const char *effective = resolved? resolved: type;
		const bool pointer = effective && strchr (effective, '*');
		if (effective && !pointer && (r_anal_type_bitsize (anal, effective) > word * 8
				|| R_STR_CMP_ANY (effective, "float", "double", "long double"))) {
			slots_known = false;
		}
		const char *digits = value;
		if (last - value > 2 && r_str_startswith (value, "0x")) {
			digits += 2;
		}
		const bool zero = digits < last && digits + strspn (digits, "0") == last;
		char *number_end;
		ut64 address = strtoull (value, &number_end, 0);
		const bool invalid_pointer = pointer && number_end > value && number_end == last
			&& !r_io_is_valid_offset (core->io, address, R_PERM_R);
		RAnalCCArgSlot slot;
		const char *reg = NULL;
		const bool unresolved = (zero && (pointer || !type)) || invalid_pointer;
		if (cc && slots_known && (unresolved || mixed || state->flow.incomplete)
				&& r_anal_cc_argslot (anal, cc, index, -1, false, &slot) && slot.reg) {
			RRegItem *ri = r_reg_get (anal->reg, slot.reg, -1);
			if (state->flow.incomplete || (ri && (unresolved || (mixed & pdc_gpr_mask (&state->flow, ri, false))))) {
				reg = slot.reg;
			}
			r_unref (ri);
		}
		free (resolved);
		free (type);
		if (reg) {
			r_strbuf_append (out, reg);
		} else {
			r_strbuf_append_n (out, value, last - value);
		}
		if (p != end) {
			r_strbuf_append (out, ", ");
		}
		arg = p + 1;
		index++;
	}
}

static bool promote_call_comment(PDCState *state, RStrBuf *out, char *line) {
	RCore *core = state->core;
	char *body = (char *)r_str_trim_head_ro (line);
	const char *offset = NULL;
	if (r_str_startswith (body, "0x")) {
		offset = body;
		char *space = strchr (body, ' ');
		body = space? (char *)r_str_trim_head_ro (space): body;
	}
	char *first = next_comment (body, NULL);
	if (!first) {
		return false;
	}
	const char *tail = first;
	while (tail > body && IS_WHITECHAR (tail[-1])) {
		tail--;
	}
	const bool tailcall = r_str_startswith (body, "goto ");
	if (!tailcall && (tail - body < 2 || strncmp (tail - 2, "()", 2))) {
		return false;
	}
	char *comment;
	for (comment = first; comment; comment = next_comment (comment + 4, NULL)) {
		char *text = comment + 4;
		char *open = strchr (text, '(');
		char *next = next_comment (text, NULL);
		if (!open || (next && open >= next)) {
			continue;
		}
		char *name = open;
		while (name > text && (isalnum ((ut8)name[-1]) || strchr ("_.$:", name[-1]))) {
			name--;
		}
		if (name == open) {
			continue;
		}
		char *callee = r_str_ndup (name, open - name);
		if (!callee) {
			return false;
		}
		const char *ret = r_type_func_ret (core->anal->sdb_types, callee);
		char *prefix = r_str_ndup (text, name - text);
		if (!prefix) {
			free (callee);
			return false;
		}
		r_str_trim (prefix);
		bool valid = !*prefix || (ret && !strcmp (prefix, ret));
		free (prefix);
		const char *end = valid? call_args_end (open + 1): NULL;
		const char *after = end? r_str_trim_head_ro (end + 1): NULL;
		if (!end || (next && end >= next) || (next? after != next + 1: *after)) {
			free (callee);
			continue;
		}
		const char *target_start = tailcall? body + 5: body;
		char *target = r_str_ndup (target_start, tail - target_start - (tailcall? 0: 2));
		if (!target) {
			free (callee);
			return false;
		}
		r_str_trim (target);
		if (tailcall) {
			RFlagItem *flag = r_flag_get (core->flags, target);
			RAnalFunction *fcn = r_anal_get_function_byname (core->anal, target);
			ut64 addr = flag? flag->addr: fcn? fcn->addr: r_num_get (NULL, target);
			if ((!flag && !fcn && !r_anal_get_function_at (core->anal, addr))
					|| r_anal_function_contains (state->fcn, addr)) {
				free (target);
				free (callee);
				return false;
			}
		}
		const char *base = r_str_startswith (target, "sym.imp.")? target + 8: target;
		const char *bare = base;
		while (*bare == '_') {
			bare++;
		}
		r_strbuf_append_n (out, line, body - line);
		if (tailcall) {
			r_strbuf_append (out, "return ");
		} else if (ret && strcmp (ret, "void") && strcmp (ret, "VOID")) {
			RAnal *anal = core->anal;
			const char *cc = r_anal_cc_func (anal, callee);
			const bool floating = R_STR_CMP_ANY (ret, "float", "double", "long double");
			const char *loc = cc? (floating? r_anal_cc_fpret (anal, cc, 0): r_anal_cc_ret (anal, cc, 0)): NULL;
			const char *reg = loc? r_anal_cc_location_first (anal, loc): NULL;
			RRegItem *ri = reg? r_reg_get (anal->reg, reg, -1): NULL;
			if (ri) {
				r_strbuf_appendf (out, "%s = ", reg);
				r_unref (ri);
			}
		}
		r_strbuf_appendf (out, "%s (", !strcmp (bare, callee)? base: callee);
		free (target);
		if (end - open != 5 || strncmp (open + 1, "void", 4)) {
			const ut64 at = offset? r_num_get (NULL, offset): UT64_MAX;
			append_call_args (state, out, callee, open + 1, end, at);
		}
		free (callee);
		r_strbuf_append (out, ")");
		if (tailcall) {
			r_strbuf_append (out, ";");
		}
		char *previous;
		for (previous = first; previous != comment; previous = next_comment (previous + 4, NULL)) {
			const char *text = previous + 4;
			if (!r_str_startswith (text, "0x") && !r_str_startswith (text, "sym.")
					&& !r_str_startswith (text, "reloc.") && !r_str_startswith (text, "[0x")) {
				char *last = next_comment (previous + 4, NULL);
				r_strbuf_append_n (out, previous, last - previous);
			}
		}
		r_strbuf_append (out, end + 1);
		return true;
	}
	return false;
}

static char *promote_calls(PDCState *state, char *code) {
	RStrBuf *out = r_strbuf_new ("");
	RList *lines = r_str_split_list (code, "\n", 0);
	if (!lines) {
		r_strbuf_free (out);
		return code;
	}
	RListIter *iter;
	char *line;
	r_list_foreach (lines, iter, line) {
		if (!promote_call_comment (state, out, line)) {
			r_strbuf_append (out, line);
		}
		if (iter->n) {
			r_strbuf_append (out, "\n");
		}
	}
	r_list_free (lines);
	free (code);
	return r_strbuf_drain (out);
}

static char *fetch_bb_pseudo(PDCState *state, RAnalBlock *bb) {
	const PdcBlock *block = ht_up_find (state->blocks, bb->addr, NULL);
	const char *raw = block? block->raw: NULL;
	char *code = R_STR_ISEMPTY (raw)? NULL: strdup (raw);
	if (!code) {
		return NULL;
	}
	code = r_str_replace (code, "\n\n", "\n", true);
	code = comments_to_c (code);
	code = cleancomments (code);
	size_t len = strlen (code);
	if (len < 1) {
		free (code);
		return NULL;
	}
	code[len - 1] = 0;
	find_and_change (code, len);
	code = promote_calls (state, code);
	return pdc_optimize (state->core, code, &block->ops);
}

// a block the walk still owes: unvisited and belonging to the function
static RAnalBlock *pending_block(PDCState *state, RBitset *vis, ut64 addr) {
	RAnalBlock *bb = r_anal_get_block_at (state->core->anal, addr);
	if (!bb || r_bitset_test (vis, addr) || !r_list_contains (bb->fcns, state->fcn)) {
		return NULL;
	}
	return bb;
}

static const char *line_after_addr(const char *line, ut64 * R_NULLABLE addr);
static ut64 goto_target(PDCState *state, const char *tok);

static char *capture_parallel_branch(PDCState *state, RAnalBlock *bb, const char *raw) {
	const char *packet = strstr (raw, "parallel { if (");
	if (!packet) {
		return NULL;
	}
	const char *line = packet;
	while (line > raw && line[-1] != '\n') {
		line--;
	}
	if (r_str_trim_head_ro (line_after_addr (line, NULL)) != packet) {
		return NULL;
	}
	const char *open = strchr (packet, '(');
	const char *close = call_args_end (open + 1);
	if (!close || !r_str_startswith (close, ") goto ") || goto_target (state, close + 7) != bb->jump) {
		return NULL;
	}
	const char *rest = strstr (close, " || ");
	const char *end = strchr (close, '\n');
	if (!rest || !end || rest > end) {
		return NULL;
	}
	// The condition uses the same incoming registers as the other slots.
	const ut64 at = bb_cond_addr (bb);
	return r_str_newf ("%.*sparallel { taken_%" PFMT64x " = %.*s%.*s\n%.*sif (taken_%" PFMT64x ") goto 0x%" PFMT64x "%s",
		(int)(packet - raw), raw, at, (int)(close - open + 1), open, (int)(end - rest), rest,
		(int)(packet - line), line, at, bb->jump, end);
}

static void emulate_block(PDCState *state, RAnalBlock *bb, HtUP *bytes, const ut8 *saved, int len) {
	RCore *core = state->core;
	RReg *reg = core->anal->reg;
	if (bb->parent_reg_arena) {
		r_reg_arena_restore (reg, bb->parent_reg_arena);
		r_reg_arena_free (bb->parent_reg_arena);
		bb->parent_reg_arena = NULL;
	} else {
		r_reg_arena_poke (reg, saved, len);
	}
	ut8 *buf = ht_up_find (bytes, bb->addr, NULL);
	if (!buf) {
		if (state->flow.fcn) {
			pdc_flow_incomplete (&state->flow);
		}
		return;
	}
	PdcBlock *block = R_NEW0 (PdcBlock);
	block->bb = bb;
	block->index = state->blocks->count;
	RVecDisasmOp *ops = state->capture_ops? &block->ops: NULL;
	if (ops && bb->ninstr > 0) {
		(void)RVecDisasmOp_reserve (ops, bb->ninstr);
	}
	RCons *cons = r_core_get_cons (core);
	const ut64 oaddr = core->addr;
	const bool html = r_config_get_b (core->config, "scr.html");
	r_config_set_b (core->config, "scr.html", false);
	r_core_seek (core, bb->addr, true);
	r_cons_push (cons);
	RCoreDisasmCapture capture = { .ops = ops, .assembly = state->show_asm };
	if (state->flow.bits && !state->flow.incomplete) {
		state->flow.effects = &block->effects;
		capture.on_op = pdc_record_effect;
		capture.on_reg = pdc_record_reg;
		capture.user = &state->flow;
	}
	// pD would shrink the blocksize to bb->size, which clips string arguments.
	r_core_print_disasm_with_ops (core, bb->addr, buf, bb->size, bb->size, 0, NULL, true, false, NULL, NULL, &capture);
	pdc_finish_effect (&state->flow);
	state->flow.effects = NULL;
	const char *raw = r_str_get (r_cons_get_buffer (cons, NULL));
	if (bb->fail != UT64_MAX && bb->jump != UT64_MAX) {
		block->raw = capture_parallel_branch (state, bb, raw);
	}
	if (!block->raw) {
		block->raw = strdup (raw);
	}
	r_cons_pop (cons);
	r_core_seek (core, oaddr, true);
	r_config_set_b (core->config, "scr.html", html);
	if (!ht_up_insert (state->blocks, bb->addr, block)) {
		if (state->flow.fcn) {
			pdc_flow_incomplete (&state->flow);
		}
		pdc_block_free (&(HtUPKv){ .value = block });
	}
}

static void push_step(RVecPdcEmuStep *steps, ut64 addr, PdcEmuAction action) {
	PdcEmuStep step = { addr, action };
	RVecPdcEmuStep_push_back (steps, &step);
}

// the target starts from the registers its predecessor just left behind
static void push_successor(PDCState *state, RVecPdcEmuStep *steps, RBitset *vis, ut64 addr, bool enter) {
	RAnal *anal = state->core->anal;
	RAnalBlock *bb = pending_block (state, vis, addr);
	if (!bb) {
		return;
	}
	if (anal->last_disasm_reg && !bb->parent_reg_arena) {
		bb->parent_reg_arena = r_reg_arena_clone (anal->last_disasm_reg);
	}
	push_step (steps, addr, enter? PDC_EMU_FORK: PDC_EMU_VISIT);
}

typedef struct {
	PDCState *state;
	RVecPdcEmuStep *steps;
	RBitset *vis;
	bool fork;
} PdcSuccessors;

static bool push_successor_cb(ut64 addr, void *user) {
	PdcSuccessors *ctx = user;
	push_successor (ctx->state, ctx->steps, ctx->vis, addr, ctx->fork);
	return true;
}

static void push_successors(PDCState *state, RVecPdcEmuStep *steps, RBitset *vis, RAnalBlock *bb) {
	const bool fork = bb->switch_op || (bb->fail != UT64_MAX && bb->jump != UT64_MAX && bb->jump != bb->fail);
	PdcSuccessors ctx = { state, steps, vis, fork };
	size_t first = RVecPdcEmuStep_length (steps);
	r_anal_block_successor_addrs_foreach (bb, push_successor_cb, &ctx);
	// Reverse the appended steps so the walk still pops jump, fail, cases, default.
	size_t last = RVecPdcEmuStep_length (steps);
	while (last - first > 1) {
		PdcEmuStep *a = RVecPdcEmuStep_at (steps, first++);
		PdcEmuStep *b = RVecPdcEmuStep_at (steps, --last);
		const PdcEmuStep tmp = *a;
		*a = *b;
		*b = tmp;
	}
}

static bool cache_layer_empty(RIO *io) {
	const RIOCacheLayer *layer = r_list_last (io->cache.layers);
	return layer && RVecRIOCacheItemPtr_empty (layer->vec);
}

// A fork can borrow an empty layer if it leaves it empty for its siblings.
static void emulate_dfs(PDCState *state, RBitset *vis, HtUP *bytes, const ut8 *saved, int len) {
	RIO *io = state->core->io;
	RVecPdcEmuStep steps;
	RVecPdcEmuStep_init (&steps);
	push_step (&steps, state->fcn->addr, PDC_EMU_VISIT);
	PdcEmuStep *top;
	while ((top = RVecPdcEmuStep_last (&steps))) {
		const PdcEmuStep step = *top;
		RVecPdcEmuStep_pop_back (&steps);
		if (step.action == PDC_EMU_RESET) {
			if (!cache_layer_empty (io)) {
				r_io_cache_pop (io);
				r_io_cache_push (io);
			}
			continue;
		}
		if (step.action == PDC_EMU_POP) {
			r_io_cache_pop (io);
			continue;
		}
		RAnalBlock *bb = pending_block (state, vis, step.addr);
		if (!bb) {
			continue;
		}
		r_bitset_set (vis, step.addr);
		if (step.action == PDC_EMU_FORK) {
			if (cache_layer_empty (io)) {
				push_step (&steps, step.addr, PDC_EMU_RESET);
			} else {
				r_io_cache_push (io);
				push_step (&steps, step.addr, PDC_EMU_POP);
			}
		}
		emulate_block (state, bb, bytes, saved, len);
		push_successors (state, &steps, vis, bb);
	}
	RVecPdcEmuStep_fini (&steps);
}

// emulate once in CFG order so the text does not depend on render order
static void pdc_emulate_blocks(PDCState *state) {
	RCore *core = state->core;
	RReg *reg = core->anal->reg;
	r_reg_arena_push (reg);
	const bool debugging = r_config_get_b (core->config, "cfg.debug");
	const bool temp_stack = !debugging && !sdb_const_get (core->sdb, "aeim.fd", 0);
	if (temp_stack) {
		r_core_cmd0 (core, "aeim");
	} else if (!debugging && !r_reg_getv (reg, "SP")) {
		// Analysis can leave the stack mapped after clearing the registers.
		REsil *esil = core->anal->esil;
		if (esil && esil->stack_size) {
			const ut64 sp = esil->stack_addr + (esil->stack_size / 2);
			r_reg_setv (reg, "SP", sp);
			if (!r_reg_getv (reg, "BP")) {
				r_reg_setv (reg, "BP", sp);
			}
		}
	}
	int len = 0;
	ut8 *saved = r_reg_arena_peek (reg, &len);
	RBitset *vis = r_bitset_new ();
	HtUP *bytes = ht_up_new (NULL, kvfree, NULL);
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&state->fcn->bbs, iter) {
		bb = *iter;
		// A straight run without a fork or a cycle has just one reaching path.
		if (!state->flow.fcn && (bb->switch_op || bb->jump <= bb->addr || bb->fail <= bb->addr
				|| (bb->jump != UT64_MAX && bb->fail != UT64_MAX))) {
			pdc_flow_init (&state->flow, state->fcn);
		}
		// a seed left behind by another command would outrank the walk
		r_reg_arena_free (bb->parent_reg_arena);
		bb->parent_reg_arena = NULL;
		// stores may hit code; disassemble the bytes as they were
		ut8 *buf = malloc (bb->size);
		if (buf) {
			r_io_read_at (core->io, bb->addr, buf, bb->size);
			ht_up_insert (bytes, bb->addr, buf);
		}
	}
	emulate_dfs (state, vis, bytes, saved, len);
	R_VEC_FOREACH (&state->fcn->bbs, iter) {
		bb = *iter;
		if (!r_bitset_test (vis, bb->addr)) {
			r_bitset_set (vis, bb->addr);
			emulate_block (state, bb, bytes, saved, len);
		}
		r_reg_arena_free (bb->parent_reg_arena);
		bb->parent_reg_arena = NULL;
	}
	if (state->capture_ops) {
		// Code written during emulation may differ from the original decode.
		R_VEC_FOREACH (&state->fcn->bbs, iter) {
			bb = *iter;
			ut8 *buf = ht_up_find (bytes, bb->addr, NULL);
			if (buf && r_io_cache_read_at (core->io, bb->addr, buf, bb->size)) {
				PdcBlock *block = ht_up_find (state->blocks, bb->addr, NULL);
				if (block) {
					RVecDisasmOp_fini (&block->ops);
				}
			}
		}
	}
	ht_up_free (bytes);
	r_bitset_free (vis);
	free (saved);
	if (temp_stack && sdb_const_get (core->sdb, "aeim.fd", 0)) {
		r_core_cmd0 (core, "aeim-");
	}
	r_reg_arena_pop (reg);
}

// the raw render leads each line with the address column pdc strips
static const char *line_after_addr(const char *line, ut64 * R_NULLABLE addr) {
	if (*line != '0') {
		return line;
	}
	if (addr) {
		ut64 at = r_num_get (NULL, line);
		if (at && at != UT64_MAX) {
			*addr = at;
		}
	}
	const char *s = strchr (line, ' ');
	return s? r_str_trim_head_ro (s + 1): "";
}

static bool is_known_loop_header(PDCState *state, ut64 addr) {
	return sdb_num_getf (state->db, NULL, "loop_header.%" PFMT64x, addr) != 0;
}

static bool line_is_goto(const char *line) {
	return r_str_startswith (line, "goto ") || r_str_startswith (line, "jmp ");
}

static bool line_is_cond_goto(const char *line) {
	return r_str_startswith (line, "if ") && strstr (line, "goto ");
}

// a rendered goto target: loc_ label, bare number or flag name, else UT64_MAX
static ut64 goto_target(PDCState *state, const char *tok) {
	tok = r_str_trim_head_ro (tok);
	if (r_str_startswith (tok, "loc_")) {
		tok += 4;
	}
	if (isdigit ((unsigned char)*tok)) {
		return r_num_get (NULL, tok);
	}
	char *name = r_str_ndup (tok, strcspn (tok, " \t;"));
	RFlagItem *fi = name? r_flag_get (state->core->flags, name): NULL;
	free (name);
	return fi? fi->addr: UT64_MAX;
}

// only the block's own two edges are its region's; other transfers survive
static bool line_targets_own_edge(PDCState *state, const char *line) {
	const char *p = strstr (line, "goto ");
	if (p) {
		p += 5;
	} else {
		p = strstr (line, "jmp ");
		if (!p) {
			return false;
		}
		p += 4;
	}
	const ut64 dst = goto_target (state, p);
	// an unset jump or fail edge is UT64_MAX too, so it must not match
	return dst != UT64_MAX && (dst == state->bb_jump || dst == state->bb_fail);
}

static bool line_is_known_loop_goto(PDCState *state, const char *line) {
	const char *num = line_is_goto (line)? strstr (line, "0x"): NULL;
	ut64 dst = num? r_num_get (NULL, num): 0;
	return dst && dst != UT64_MAX && is_known_loop_header (state, dst);
}

static bool part_of_a_switch(PDCState *state, ut64 addr) {
	return state->switch_addrs && r_bitset_test (state->switch_addrs, addr);
}

static void collect_switch_addrs(PDCState *state) {
	state->switch_addrs = r_bitset_new ();
	if (!state->fcn) {
		return;
	}
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&state->fcn->bbs, iter) {
		bb = *iter;
		RAnalSwitchOp *sop = bb->switch_op;
		if (!sop) {
			continue;
		}
		if (sop->addr != UT64_MAX) {
			r_bitset_set (state->switch_addrs, sop->addr);
		}
		if (sop->jump_addr != UT64_MAX) {
			r_bitset_set (state->switch_addrs, sop->jump_addr);
		}
		int i;
		for (i = 0; i < sop->deps_count; i++) {
			r_bitset_set (state->switch_addrs, sop->deps[i]);
		}
	}
}

static void emit_code_lines(PDCState *state, char *code, ut64 start_addr, int indent) {
	// a region ending on this block head closes before its handler opens; an
	// attached handler already got its header from its try close
	emit_trycatch_marks (state, start_addr, indent);
	const RBinTrycatch *h = (start_addr == state->attached)? NULL: trycatch_handler_at (state, start_addr);
	if (h) {
		char *tag = tc_handler_tag (h);
		print_line (state, start_addr, indent, "%s", tag);
		free (tag);
		indent++;
	}
	RList *lines = r_str_split_list (code, "\n", 0);
	RListIter *iter;
	const char *line;
	ut64 addr = start_addr;
	ut64 jump_at = UT64_MAX;
	ut64 mark_at = start_addr;
	r_list_foreach (lines, iter, line) {
		line = line_after_addr (line, &addr);
		if (addr != mark_at) {
			emit_trycatch_marks (state, addr, indent);
			mark_at = addr;
		}
		if (part_of_a_switch (state, addr)) {
			continue;
		}
		if (R_STR_ISEMPTY (line)) {
			continue;
		}
		const char *t = r_str_trim_head_ro (line);
		if (state->structured && (line_is_goto (t) || line_is_cond_goto (t))
				&& line_targets_own_edge (state, t)) {
			if (line_is_goto (t)) {
				jump_at = addr;
			}
			continue;
		}
		// drop a tail goto into a loop header the while/do already owns
		if (line_is_goto (t) && ((state->switch_addrs && strstr (t, "switch table"))
				|| line_is_known_loop_goto (state, t))) {
			continue;
		}
		if (!emit_inline_call (state, addr, indent, line)) {
			print_insn_line (state, addr, indent, "%s", line);
		}
	}
	r_list_free (lines);
	if (jump_at != UT64_MAX) {
		// the block's own jump renders the transfer after it, past a delay slot
		if (state->transfer) {
			print_insn_line (state, jump_at, indent, "%s", state->transfer);
			R_FREE (state->transfer);
		} else if (state->show_asm) {
			print_asm_only (state, jump_at);
		}
	}
	if (h) {
		print_line (state, addr, indent - 1, "}");
	}
}

static void emit_close_braces(PDCState *state, ut64 addr, int from, int to) {
	int i;
	for (i = from; i > to; i--) {
		print_newline (state, addr, i, false);
		print_str (state, "}");
	}
}

static char *pdc_prefix_lines(const char *s, const char *prefix, bool addr_pipe) {
	if (R_STR_ISEMPTY (s)) {
		return strdup (prefix);
	}
	RStrBuf *sb = r_strbuf_new ("");
	while (*s) {
		if (!addr_pipe) {
			// the prefix replaces pdb's own leading indent
			s += strspn (s, " \t");
		}
		const char *end = s + strcspn (s, "\n");
		r_strbuf_append (sb, prefix);
		if (end - s > 2 && r_str_startswith (s, "0x")) {
			const char *p = s + 2;
			while (p < end && IS_HEXCHAR (*p)) {
				p++;
			}
			if (p > s + 2) {
				if (addr_pipe) {
					r_strbuf_append_n (sb, s, p - s);
					r_strbuf_append (sb, " |");
					s = p;
				} else {
					s = p + strspn (p, " \t");
				}
			}
		}
		r_strbuf_append_n (sb, s, end - s);
		if (*end == '\n') {
			r_strbuf_append (sb, "\n");
			s = end + 1;
		} else {
			break;
		}
	}
	return r_strbuf_drain (sb);
}

static void mark_bb_visited(PDCState *state, RList *visited, RAnalBlock *cbb) {
	r_bitset_set (state->marked, cbb->addr);
	if (!r_list_contains (visited, cbb)) {
		r_list_append (visited, cbb);
	}
}

typedef struct {
	ut64 value;
	ut64 jump;
	bool first; // no lower value shares this target, so this run owns the body
} PDCSwCase;

static int pdc_case_cmp(const void *a, const void *b) {
	const PDCSwCase *ca = a;
	const PDCSwCase *cb = b;
	return (ca->value > cb->value) - (ca->value < cb->value);
}

static char *find_switch_expr(RCore *core, RAnalFunction *fcn, RAnalBlock *sw_bb) {
	RAnalBlock **iter;
	RAnalBlock *pred;
	char *result = NULL;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		pred = *iter;
		if (pred == sw_bb) {
			continue;
		}
		if (pred->jump != sw_bb->addr && pred->fail != sw_bb->addr) {
			continue;
		}
		int ninstr = (pred->ninstr > 0)? pred->ninstr: 8;
		char *dis = r_core_cmd_strf (core, "pi %d @e:asm.pseudo=0@e:scr.color=0@ 0x%08" PFMT64x, ninstr, pred->addr);
		if (R_STR_ISEMPTY (dis)) {
			free (dis);
			continue;
		}
		RList *lines = r_str_split_list (dis, "\n", 0);
		RListIter *liter;
		char *line;
		r_list_foreach (lines, liter, line) {
			const char *t = r_str_trim_head_ro (line);
			if (!r_str_startswith (t, "cmp ")) {
				continue;
			}
			const char *op1 = r_str_trim_head_ro (t + 4);
			const char *comma = strchr (op1, ',');
			if (!comma || comma <= op1) {
				continue;
			}
			free (result);
			result = r_str_ndup (op1, comma - op1);
			if (result) {
				r_str_trim (result);
			}
		}
		r_list_free (lines);
		free (dis);
		if (result) {
			return result;
		}
	}
	return strdup ("switch_var");
}

static void render_bb_body_lines(PDCState *state, RAnalBlock *bb, int indent) {
	if (r_bitset_test (state->marked, bb->addr)) {
		return;
	}
	char *code = fetch_bb_pseudo (state, bb);
	// mark only once the body is in hand, so a failed fetch leaves the block to the orphan pass
	if (code) {
		r_bitset_set (state->marked, bb->addr);
		state->bb_jump = bb->jump;
		state->bb_fail = bb->fail;
		emit_code_lines (state, code, bb->addr, indent);
		state->bb_jump = state->bb_fail = UT64_MAX;
		free (code);
	}
}

static void emit_case_label(PDCState *state, ut64 lo, ut64 hi, ut64 target, int indent, int base) {
	char *value = core_switch_case_format (lo, base);
	if (lo != hi) {
		char *end = core_switch_case_format (hi, base);
		value = r_str_appendf (value, "...%s", end);
		free (end);
	}
	char *chars = NULL;
	if (!base && IS_PRINTABLE (lo) && IS_PRINTABLE (hi)) {
		chars = core_switch_case_format (lo, 1);
		if (lo != hi) {
			char *end = core_switch_case_format (hi, 1);
			chars = r_str_appendf (chars, "..%s", end);
			free (end);
		}
	}
	print_line (state, target, indent, "case %s: // %s%s0x%08" PFMT64x,
		value, r_str_get (chars), chars? " ": "", target);
	free (chars);
	free (value);
}

static bool pdc_range_is_contiguous(const PDCSwCase *arr, int from, int to) {
	int i;
	for (i = from; i < to; i++) {
		if (arr[i + 1].value != arr[i].value + 1) {
			return false;
		}
	}
	return true;
}

static void render_arm_body(PDCState *state, RList *visited, ut64 target, int indent) {
	if (target == UT64_MAX) {
		return;
	}
	RAnalBlock *cbb = r_anal_bb_from_offset (state->core->anal, target);
	if (cbb && r_anal_function_contains (state->fcn, target) && !r_list_contains (visited, cbb)) {
		render_bb_body_lines (state, cbb, indent);
		if (!bb_ends_with_terminator (state->core, cbb)) {
			print_line (state, target, indent, "break;");
		}
		mark_bb_visited (state, visited, cbb);
	} else {
		print_goto_or_return_line (state, target, indent);
	}
}

// value-sorted, de-duplicated case table; *n returns its length, caller frees
static PDCSwCase *switch_cases(RAnalSwitchOp *sop, int *n) {
	*n = 0;
	const int ncases = sop->cases? r_list_length (sop->cases): 0;
	if (ncases < 1) {
		return NULL;
	}
	PDCSwCase *arr = R_NEWS0 (PDCSwCase, ncases);
	if (!arr) {
		return NULL;
	}
	int i = 0;
	RListIter *iter;
	RAnalCaseOp *co;
	r_list_foreach (sop->cases, iter, co) {
		// build_switch skips unresolved entries too, so neither side invents an arm
		if (co->jump == UT64_MAX) {
			continue;
		}
		arr[i].value = co->value;
		arr[i].jump = co->jump;
		i++;
	}
	qsort (arr, i, sizeof (PDCSwCase), pdc_case_cmp);
	HtUU *seen = ht_uu_new0 ();
	int w = 0;
	int r;
	for (r = 0; r < i; r++) {
		if (w > 0 && arr[w - 1].value == arr[r].value
				&& arr[w - 1].jump == arr[r].jump) {
			continue;
		}
		arr[w] = arr[r];
		arr[w].first = !seen || !ht_uu_find (seen, arr[r].jump, NULL);
		if (seen) {
			ht_uu_insert (seen, arr[r].jump, 1);
		}
		w++;
	}
	ht_uu_free (seen);
	*n = w;
	return arr;
}

// where a jump table arm comes from: the region AST, or the linear walk
typedef struct {
	RList *visited;
	PdcRegion *sw;
	RBitset *gotos;
} PdcArms;

static void render_switch_cases(PDCState *state, RAnalBlock *sw_bb, PdcArms *arms, int indent);

static void render_switch(PDCState *state, RAnalBlock *sw_bb, RList *visited, int indent) {
	PdcArms arms = { .visited = visited };
	render_switch_cases (state, sw_bb, &arms, indent);
}

// end of the assigned operand in "dst = src", "dst op= src", "dst++" and "dst--"
static char *assigned_end(char *line) {
	char *p;
	for (p = line; *p; p++) {
		if (*p == '=' && p > line && p[1] == ' ') {
			const bool shift = p - line > 1 && p[-1] == p[-2];
			if (strchr ("<>", p[-1])? shift: !strchr ("=!", p[-1])) {
				while (p > line && strchr (" +-*/&|^<>", p[-1])) {
					p--;
				}
				return p;
			}
		}
	}
	return r_str_endswith (line, "++") || r_str_endswith (line, "--")? p - 2: NULL;
}

// whether running the line changes the value of an expression evaluated before it
static bool line_changes(RReg *reg, char *line, char *expr) {
	// arm post-indexed accesses append ", base += offset"
	char *next = strstr (line, " += ");
	while (next && next > line && *next != ',') {
		next--;
	}
	if (next == line) {
		next = NULL;
	}
	if (next) {
		*next = 0;
	}
	char *end = assigned_end (line);
	const char saved = end? *end: 0;
	if (end) {
		*end = 0;
	}
	const bool changes = end && strchr (line, '[')
		? strchr (expr, '[') != NULL
		: pdc_regs_overlap (reg, line, expr);
	if (end) {
		*end = saved;
	}
	if (next) {
		*next = ',';
		return changes || line_changes (reg, next + 2, expr);
	}
	return changes;
}

static bool sets_flags(PDCState *state, const PdcBlock *block, ut64 addr) {
	RAnalOp *op = RVecDisasmOp_find_sorted (&block->ops, &addr, r_core_disasm_op_cmp);
	RAnalOp *owned = op? NULL: r_core_anal_op (state->core, addr, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_ESIL);
	op = op? op: owned;
	const bool res = op && strstr (r_strbuf_get (&op->esil), "zf,:=");
	r_anal_op_free (owned);
	return res;
}

static const char *find_minus(const char *s) {
	int depth = 0;
	for (; *s; s++) {
		if (*s == '[' || *s == '(') {
			depth++;
		} else if (*s == ']' || *s == ')') {
			depth--;
		} else if (!depth && r_str_startswith (s, " - ")) {
			return s;
		}
	}
	return NULL;
}

static char *extract_loop_cond(PDCState *state, RAnalBlock *bb) {
	const PdcBlock *block = ht_up_find (state->blocks, bb->addr, NULL);
	if (!block || R_STR_ISEMPTY (block->raw)) {
		return NULL;
	}
	char *code = strdup (block->raw);
	char *result = NULL;
	RReg *reg = state->core->anal->reg;
	char *vexpr = NULL;
	bool changed = false; // an operand of vexpr is overwritten before the branch
	bool computed = false; // flags come from an arithmetic result instead of a compare
	RList *lines = r_str_split_list (code, "\n", 0);
	RListIter *iter;
	char *line;
	r_list_foreach (lines, iter, line) {
		ut64 addr = UT64_MAX;
		char *t = (char *)line_after_addr (line, &addr);
		const char *g = r_str_startswith (t, "if ")? strstr (t, "goto "): NULL;
		if (!g) {
			char *p;
			for (p = t; *p; p++) {
				if (starts_quoted (t, p)) {
					p = (char *)pdc_skip_quoted (p) - 1;
				} else if (is_comment_semicolon (t, p)) {
					*p = 0;
					break;
				}
			}
			r_str_trim_tail (t);
			if (r_str_startswith (t, "~ ")) {
				t = (char *)r_str_trim_head_ro (t + 1); // overlapped instruction mark
			}
			if (r_str_startswith (t, "v = ")) {
				vexpr = t + 4;
				changed = computed = false;
			} else if (addr != UT64_MAX && !strstr (t, "v = ") && sets_flags (state, block, addr)) {
				char *end = assigned_end (t);
				if (end) {
					*end = 0;
				}
				vexpr = end && !strchr (t, ' ')? t: NULL;
				changed = false;
				computed = true;
			} else if (vexpr && !changed) {
				changed = line_changes (reg, t, vexpr);
			}
			continue;
		}
		if (goto_target (state, g + 5) != bb->jump) {
			continue;
		}
		const char *open = strchr (t, '(');
		const char *close = open? call_args_end (open + 1): NULL;
		if (close && close > open + 1) {
			free (result);
			result = r_str_ndup (open + 1, close - open - 1);
			if (result) {
				r_str_trim (result);
			}
		}
	}
	r_list_free (lines);
	const bool uses_v = result && (!strcmp (result, "v") || !strcmp (result, "!v")
		|| r_str_startswith (result, "v ") || r_str_startswith (result, "((unsigned) v) "));
	if (uses_v && computed) {
		// v was not assigned here, and only the result against zero is known
		char *folded = NULL;
		if (vexpr && !changed && *result != '(') {
			folded = !strcmp (result, "v")? r_str_newf ("%s != 0", vexpr)
				: *result == '!'? r_str_newf ("%s == 0", vexpr)
				: r_str_newf ("%s%s", vexpr, result + 1);
		}
		free (result);
		result = folded;
	} else if (uses_v && changed && *result == '(' && find_minus (vexpr)) {
		// the sign of a difference does not tell the unsigned order
		R_FREE (result);
	} else if (uses_v && vexpr && !changed) {
		const char *minus = find_minus (vexpr);
		char *vlhs = minus? r_str_ndup (vexpr, minus - vexpr): NULL;
		const char *vrhs = minus? r_str_trim_head_ro (minus + 3): NULL;
		char *folded = NULL;
		if (!strcmp (result, "v")) {
			folded = strdup (vexpr);
		} else if (!strcmp (result, "!v")) {
			folded = vlhs? r_str_newf ("%s == %s", vlhs, vrhs): r_str_newf ("!(%s)", vexpr);
		} else if (vlhs && r_str_endswith (result, " 0")) {
			const bool sign = *result == 'v';
			const char *rest = result + strlen (sign? "v ": "((unsigned) v) ");
			char *op = r_str_ndup (rest, strlen (rest) - 2);
			r_str_trim (op);
			folded = r_str_newf ("%s%s %s %s", sign? "": "(unsigned) ", vlhs, op, vrhs);
			free (op);
		} else if (r_str_startswith (result, "v ")) {
			folded = r_str_newf ("(%s)%s", vexpr, result + 1);
		}
		free (vlhs);
		if (folded) {
			free (result);
			result = folded;
		}
	}
	free (code);
	return result;
}

static char *invert_cond(const char *cond);

static char *cond_str(PDCState *state, RAnalBlock *bb, bool invert) {
	bool found = false;
	char *cond = ht_up_find (state->conds, bb->addr, &found);
	if (!found) {
		cond = extract_loop_cond (state, bb);
		ht_up_insert (state->conds, bb->addr, cond);
	}
	if (!cond) {
		return r_str_newf ("%scond_0x%08" PFMT64x, invert? "!": "", bb->addr);
	}
	return invert? invert_cond (cond): strdup (cond);
}

static bool line_is_branch_to(const char *line, const char *target_hex) {
	const char *t = r_str_trim_head_ro (line);
	return strstr (t, target_hex) && (line_is_goto (t) || line_is_cond_goto (t));
}

static RAnalBlock *render_loop_while(PDCState *state, RAnalBlock *test_bb, RList *visited, int indent);

static void emit_bb_body_no_back_jump(PDCState *state, RAnalBlock *bb, ut64 back_target, int indent) {
	char *code = fetch_bb_pseudo (state, bb);
	if (!code) {
		return;
	}
	RList *lines = r_str_split_list (code, "\n", 0);
	RListIter *iter;
	const char *line;
	ut64 addr = bb->addr;
	char back_hex[32];
	snprintf (back_hex, sizeof (back_hex), "0x%08" PFMT64x, back_target);
	char back_hex_short[32];
	snprintf (back_hex_short, sizeof (back_hex_short), "0x%" PFMT64x, back_target);
	ut64 mark_at = UT64_MAX;
	r_list_foreach (lines, iter, line) {
		const char *rendered = line;
		if (*rendered == '0') {
			ut64 at = r_num_get (NULL, rendered);
			if (at && at != UT64_MAX) {
				addr = at;
			}
			const char *s = strchr (rendered, ' ');
			rendered = s? r_str_trim_head_ro (s + 1): "";
		}
		if (addr != mark_at) {
			emit_trycatch_marks (state, addr, indent);
			mark_at = addr;
		}
		if (R_STR_ISEMPTY (rendered)) {
			continue;
		}
		if (part_of_a_switch (state, addr)) {
			continue;
		}
		if (line_is_branch_to (rendered, back_hex)
				|| line_is_branch_to (rendered, back_hex_short)) {
			continue;
		}
		if (line_is_known_loop_goto (state, r_str_trim_head_ro (rendered))) {
			continue;
		}
		if (!emit_inline_call (state, addr, indent, rendered)) {
			print_newline (state, addr, indent, false);
			print_str (state, "%s", rendered);
		}
	}
	r_list_free (lines);
	free (code);
}

// Renders body+tail-test as while, single-bb self-loop as do/while; returns post-loop exit bb or NULL.
static RAnalBlock *render_loop_while(PDCState *state, RAnalBlock *test_bb, RList *visited, int indent) {
	if (test_bb->jump == UT64_MAX || test_bb->fail == UT64_MAX
			|| !r_anal_function_contains (state->fcn, test_bb->jump)
			|| !r_anal_function_contains (state->fcn, test_bb->fail)) {
		return NULL;
	}
	bool self_loop = (test_bb->jump == test_bb->addr);
	if (!self_loop && test_bb->jump >= test_bb->addr) {
		return NULL;
	}
	char *cond = cond_str (state, test_bb, false);
	print_newline (state, test_bb->addr, indent, false);
	if (self_loop) {
		print_str (state, "do {");
	} else {
		print_str (state, "while (%s) {", cond);
	}
	if (self_loop) {
		emit_bb_body_no_back_jump (state, test_bb, test_bb->addr, indent + 1);
		mark_bb_visited (state, visited, test_bb);
		print_newline (state, test_bb->addr, indent, false);
		print_str (state, "} while (%s);", cond);
	} else {
		ut64 body_start = test_bb->jump;
		ut64 body_end = test_bb->addr;
		RList *sorted = r_list_new ();
		RListIter *iter;
		RAnalBlock **bb_iter;
		RAnalBlock *b;
		if (sorted) {
			R_VEC_FOREACH (&state->fcn->bbs, bb_iter) {
				b = *bb_iter;
				if (b->addr >= body_start && b->addr < body_end) {
					r_list_append (sorted, b);
				}
			}
		}
		// nested loop tests: bbs in [body_start,body_end) whose back-jump stays inside.
		ut64 owned_lo[16];
		ut64 owned_hi[16];
		int nowned = 0;
		r_list_foreach (sorted, iter, b) {
			if (b->jump != UT64_MAX && b->fail != UT64_MAX
					&& b->jump < b->addr
					&& b->jump >= body_start
					&& b->addr < body_end
					&& nowned < 16) {
				owned_lo[nowned] = b->jump;
				owned_hi[nowned] = b->addr;
				nowned++;
			}
		}
		r_list_foreach (sorted, iter, b) {
			if (r_bitset_test (state->marked, b->addr)) {
				continue;
			}
			bool is_nested_test = false;
			int oi;
			for (oi = 0; oi < nowned; oi++) {
				if (owned_hi[oi] == b->addr) {
					is_nested_test = true;
					break;
				}
			}
			if (is_nested_test) {
				render_loop_while (state, b, visited, indent + 1);
				continue;
			}
			bool owned = false;
			for (oi = 0; oi < nowned; oi++) {
				if (b->addr >= owned_lo[oi] && b->addr < owned_hi[oi]) {
					owned = true;
					break;
				}
			}
			if (owned) {
				continue;
			}
			if (b->switch_op) {
				render_switch (state, b, visited, indent + 1);
				mark_bb_visited (state, visited, b);
				continue;
			}
			if (b->fail != UT64_MAX) {
				RAnalBlock *fb = fcn_block (state->core->anal, state->fcn, b->fail);
				if (fb && fb->switch_op) {
					emit_bb_body_no_back_jump (state, b, test_bb->addr, indent + 1);
					mark_bb_visited (state, visited, b);
					render_switch (state, fb, visited, indent + 1);
					mark_bb_visited (state, visited, fb);
					continue;
				}
			}
			emit_bb_body_no_back_jump (state, b, test_bb->addr, indent + 1);
			mark_bb_visited (state, visited, b);
		}
		r_list_free (sorted);
		mark_bb_visited (state, visited, test_bb);
		print_newline (state, test_bb->addr, indent, false);
		print_str (state, "}");
	}
	free (cond);
	return r_anal_bb_from_offset (state->core->anal, test_bb->fail);
}

// the switch header is the one opener with a trailing comment; a '{' anywhere
// else in a line is data, as in the label of case 123
static bool pdc_line_opens_brace(const char *line) {
	return r_str_endswith (line, "{") || strstr (line, "{ // ");
}

static bool pdc_line_is_brace(const char *line) {
	return !strcmp (line, "{") || !strcmp (line, "}") || !strcmp (line, "} else {");
}

typedef struct {
	RStrBuf *sb;
	ut64 addr;
	int depth; // braces this comment opened and has not closed
} PdcCmt;

static void pdc_cmt_free(PdcCmt *c) {
	r_strbuf_free (c->sb);
	free (c);
}

static PdcCmt *pdc_cmt_at(RList *cmts, ut64 addr) {
	RListIter *iter;
	PdcCmt *c;
	r_list_foreach (cmts, iter, c) {
		if (c->addr == addr) {
			return c;
		}
	}
	c = R_NEW0 (PdcCmt);
	c->addr = addr;
	c->sb = r_strbuf_new (NULL);
	r_list_append (cmts, c);
	return c;
}

static void pdc_print_comment(RCore *core, ut64 addr, const char *text) {
	char *b64 = r_base64_encode_dyn ((const ut8 *)text, -1);
	if (b64) {
		r_cons_printf (r_core_get_cons (core), "'@0x%08"PFMT64x"'CCu base64:%s\n", addr, b64);
		free (b64);
	}
}

static void pdc_comment_add(RList *cmts, ut64 addr, const char *line) {
	PdcCmt *c = pdc_cmt_at (cmts, addr);
	// a brace never leads a comment and only closes what it opened
	if (pdc_line_is_brace (line)
			&& (r_strbuf_is_empty (c->sb) || (*line == '}' && c->depth < 1))) {
		return;
	}
	if (!r_strbuf_is_empty (c->sb)) {
		r_strbuf_append (c->sb, "\n");
	}
	r_strbuf_append (c->sb, line);
	if (pdc_line_opens_brace (line)) {
		c->depth++;
	}
	if (*line == '}') {
		c->depth--;
	}
}

// the address and body of a pdco/pdca line: `0xaddr | [asm |] body`
static const char *pdc_line_body(RCore *core, const char *line, ut64 *addr) {
	if (!r_str_startswith (line, "0x")) {
		return NULL;
	}
	const char *hex = line + 2;
	while (IS_HEXCHAR (*hex)) {
		hex++;
	}
	const char *q = r_str_trim_head_ro (hex);
	if (hex == line + 2 || *q != '|') {
		return NULL;
	}
	*addr = r_num_get (core->num, line);
	const char *body = r_str_trim_head_ro (q + 1);
	return (*body == '|')? r_str_trim_head_ro (body + 1): body;
}

static void pdc_print_comment_cmds(RCore *core, const char *s, bool join) {
	RList *cmts = join? r_list_newf ((RListFree)pdc_cmt_free): NULL;
	RList *lines = r_str_split_duplist (s, "\n", true);
	RListIter *iter;
	const char *line;
	r_list_foreach (lines, iter, line) {
		ut64 addr = UT64_MAX;
		const char *body = pdc_line_body (core, line, &addr);
		if (!body || R_STR_ISEMPTY (body) || r_str_startswith (body, "// callconv:")) {
			continue;
		}
		if (cmts) {
			pdc_comment_add (cmts, addr, body);
		} else if (!pdc_line_is_brace (body)) {
			// without the join, one comment per line
			pdc_print_comment (core, addr, body);
		}
	}
	r_list_free (lines);
	PdcCmt *c;
	r_list_foreach (cmts, iter, c) {
		if (!r_strbuf_is_empty (c->sb)) {
			pdc_print_comment (core, c->addr, r_strbuf_get (c->sb));
		}
	}
	r_list_free (cmts);
}

static bool case_table_has(const PDCSwCase *arr, int n, ut64 target) {
	int i;
	for (i = 0; i < n; i++) {
		if (arr[i].jump == target) {
			return true;
		}
	}
	return false;
}

static void collect_goto_targets(PDCState *state, PdcRegion *r, RBitset *gotos) {
	if (r->type == PDC_R_GOTO) {
		r_bitset_set (gotos, r->addr);
	}
	if (r->type == PDC_R_SWITCH) {
		RAnalBlock *bb = r_anal_get_block_at (state->core->anal, r->addr);
		int n = 0;
		PDCSwCase *arr = bb && bb->switch_op? switch_cases (bb->switch_op, &n): NULL;
		int c;
		// mid-run entries repeat their own target, so only run starts count
		for (c = 0; c < n; c++) {
			const bool run_start = !c || arr[c].jump != arr[c - 1].jump;
			if (run_start && !arr[c].first) {
				r_bitset_set (gotos, arr[c].jump);
			}
		}
		if (arr && valid_addr (bb->switch_op->def_val)
				&& case_table_has (arr, n, bb->switch_op->def_val)) {
			r_bitset_set (gotos, bb->switch_op->def_val);
		}
		free (arr);
	}
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		collect_goto_targets (state, *it, gotos);
	}
}

// invert a condition by flipping its top-level comparison; fall back to !(cond)
static char *invert_cond(const char *cond) {
	static const char *const ops[][2] = {
		{ "==", "!=" }, { "!=", "==" }, { "<=", ">" }, { ">=", "<" }, { "<", ">=" }, { ">", "<=" }
	};
	// an already negated condition inverts by unwrapping, not by stacking another !
	if (r_str_startswith (cond, "!(") && r_str_endswith (cond, ")")) {
		int depth = 0;
		const char *p;
		for (p = cond + 1; *p; p++) {
			depth += (*p == '(') - (*p == ')');
			if (!depth) {
				break;
			}
		}
		// only when the negation spans the whole condition, so `!(a) == b` is left alone
		if (*p && !p[1]) {
			return r_str_ndup (cond + 2, p - cond - 2);
		}
	}
	if (*cond == '!' && cond[1] && !cond[1 + strspn (cond + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.")]) {
		return strdup (cond + 1);
	}
	// flipping one operand of a compound condition needs De Morgan, so negate it whole
	if (strstr (cond, "&&") || strstr (cond, "||")) {
		return r_str_newf ("!(%s)", cond);
	}
	int depth = 0;
	const char *p;
	for (p = cond; *p; p++) {
		if (*p == '(') {
			depth++;
		} else if (*p == ')') {
			depth--;
		} else if (depth == 0 && p > cond && p[-1] == ' ') {
			size_t i;
			for (i = 0; i < R_ARRAY_SIZE (ops); i++) {
				const size_t olen = strlen (ops[i][0]);
				// flip only space-delimited operators so `<<`, `>>` or `->` never match
				if (!strncmp (p, ops[i][0], olen) && p[olen] == ' ') {
					char *lhs = r_str_ndup (cond, p - cond);
					r_str_trim (lhs);
					const char *rhs = r_str_trim_head_ro (p + olen);
					char *res = r_str_newf ("%s %s %s", lhs, ops[i][1], rhs);
					free (lhs);
					return res;
				}
			}
		}
	}
	return r_str_newf ("!(%s)", cond);
}

static void render_region(PDCState *state, PdcRegion *r, int indent, RBitset *gotos, ut64 from);
static void render_ifelse(PDCState *state, PdcRegion *r, RAnalBlock *bb, int indent, RBitset *gotos);
static void render_switch_region(PDCState *state, PdcRegion *r, RAnalBlock *bb, int indent, RBitset *gotos);

static bool region_is_transfer(PdcRegion *r);

static PdcRegion *region_first_child(PdcRegion *r) {
	PdcRegion **first = RVecPdcRegionPtr_at (&r->children, 0);
	return first? *first: NULL;
}

static PdcRegion *region_child_at(PdcRegion *r, ut64 addr) {
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		if ((*it)->addr == addr) {
			return *it;
		}
	}
	return NULL;
}

// whether the region's last statement already transfers control elsewhere
static bool region_tail_transfers(PDCState *state, PdcRegion *r) {
	switch (r->type) {
	case PDC_R_GOTO:
	case PDC_R_BREAK:
	case PDC_R_CONTINUE:
		return true;
	case PDC_R_SEQ: {
		PdcRegion **last = RVecPdcRegionPtr_last (&r->children);
		return last? region_tail_transfers (state, *last): false;
	}
	case PDC_R_BB: {
		RAnalBlock *bb = r_anal_get_block_at (state->core->anal, r->addr);
		// a jump to the block's own edge is dropped, a ret or ujmp is not
		const int t = bb? bb_last_op_type (state->core, bb): -1;
		return t == R_ANAL_OP_TYPE_RET || t == R_ANAL_OP_TYPE_CRET
			|| t == R_ANAL_OP_TYPE_UJMP;
	}
	case PDC_R_IFELSE: {
		// both arms must leave, or control falls out of the conditional
		PdcRegion **a = RVecPdcRegionPtr_at (&r->children, 0);
		PdcRegion **b = RVecPdcRegionPtr_at (&r->children, 1);
		return a && b && region_tail_transfers (state, *a)
			&& region_tail_transfers (state, *b);
	}
	default:
		return false;
	}
}

static bool region_emits_cond(PdcRegion *r, RAnalBlock *bb) {
	switch (r->type) {
	case PDC_R_IF:
	case PDC_R_IFELSE:
		return true;
	case PDC_R_WHILE:
	case PDC_R_DOWHILE:
		// a bodyless loop renders a do/while test only as a self edge
		return region_first_child (r)? r->type == PDC_R_WHILE: bb->jump == bb->addr;
	default:
		return false;
	}
}

// the header carries work too, so emit while (true) plus an explicit break
static void render_loop(PDCState *state, PdcRegion *r, RAnalBlock *bb, int indent, RBitset *gotos) {
	PdcRegion *body = region_first_child (r);
	if (!body && !region_emits_cond (r, bb)) {
		// no body and no self edge: degrade rather than emit an empty loop
		render_bb_body_lines (state, bb, indent);
		return;
	}
	const ut64 at = bb_cond_addr (bb);
	if (!body) {
		// an unconditional self edge never exits, so there is nothing to test
		const bool forever = bb->fail == UT64_MAX;
		print_line (state, bb->addr, indent, forever? "while (true) {": "do {");
		render_bb_body_lines (state, bb, indent + 1);
		if (forever) {
			print_insn_line (state, at, indent, "}");
			return;
		}
		char *tc = cond_str (state, bb, false);
		print_insn_line (state, at, indent, "} while (%s);", tc);
		free (tc);
		return;
	}
	// braces pair on the loop entry; the exit test sits on its branch
	print_line (state, bb->addr, indent, "while (true) {");
	if (body->role != PDC_ROLE_HEAD) {
		// a body that heads the loop block is its conditional, and renders it
		render_bb_body_lines (state, bb, indent + 1);
	}
	if (region_emits_cond (r, bb)) {
		// the header picks between body and exit; break on the exit edge
		char *ec = cond_str (state, bb, body->role == PDC_ROLE_JUMP);
		print_insn_line (state, at, indent + 1, "if (%s) {", ec);
		print_line (state, at, indent + 2, "break;");
		print_line (state, at, indent + 1, "}");
		free (ec);
	}
	if (body->role == PDC_ROLE_HEAD) {
		// the loop region already emitted this block's label and owns its lines
		if (body->type == PDC_R_SWITCH) {
			render_switch_region (state, body, bb, indent + 1, gotos);
		} else if (body->type == PDC_R_BB) {
			render_bb_body_lines (state, bb, indent + 1);
		} else {
			render_ifelse (state, body, bb, indent + 1, gotos);
		}
	} else {
		render_region (state, body, indent + 1, gotos, at);
	}
	PdcRegion **rest = RVecPdcRegionPtr_at (&r->children, 1);
	if (rest) {
		render_region (state, *rest, indent + 1, gotos, UT64_MAX);
	}
	print_line (state, bb->addr, indent, "}");
}

static void render_arm(PDCState *state, PdcArms *arms, ut64 target, int indent, bool owns_body) {
	if (!arms->sw) {
		render_arm_body (state, arms->visited, target, indent);
		return;
	}
	if (!owns_body) {
		print_goto_or_return_line (state, target, indent);
		return;
	}
	PdcRegion *arm = region_child_at (arms->sw, target);
	if (arm) {
		// an arm's transfer belongs with its case label
		render_region (state, arm, indent, arms->gotos, target);
		if (region_tail_transfers (state, arm)) {
			return;
		}
	}
	print_line (state, target, indent, "break;");
}

// jump table emitter shared by the linear and the region renderers
static void render_switch_cases(PDCState *state, RAnalBlock *sw_bb, PdcArms *arms, int indent) {
	RAnalSwitchOp *sop = sw_bb->switch_op;
	int n = 0;
	PDCSwCase *arr = switch_cases (sop, &n);
	if (!arr) {
		return;
	}
	char *expr = find_switch_expr (state->core, state->fcn, sw_bb);
	const ut64 table_addr = valid_addr (sop->daddr)? sop->daddr: sw_bb->addr;
	const ut64 at = bb_cond_addr (sw_bb);
	const int base = core_switch_case_base (state->core, core_switch_dispatch_addr (sop));
	print_line (state, at, indent,
		"switch (%s) { // jump table of %d cases at 0x%08" PFMT64x,
		expr, n, table_addr);
	free (expr);
	int c = 0;
	while (c < n) {
		int k = c;
		while (k + 1 < n && arr[k + 1].jump == arr[c].jump) {
			k++;
		}
		const ut64 target = arr[c].jump;
		if (k - c >= 2 && pdc_range_is_contiguous (arr, c, k)) {
			emit_case_label (state, arr[c].value, arr[k].value, target, indent + 1, base);
		} else {
			int j;
			for (j = c; j <= k; j++) {
				emit_case_label (state, arr[j].value, arr[j].value, target, indent + 1, base);
			}
		}
		render_arm (state, arms, target, indent + 2, arr[c].first);
		c = k + 1;
	}
	if (valid_addr (sop->def_val)) {
		print_line (state, sop->def_val, indent + 1,
			"default: // 0x%08" PFMT64x, sop->def_val);
		render_arm (state, arms, sop->def_val, indent + 2,
			!case_table_has (arr, n, sop->def_val));
	}
	print_line (state, at, indent, "}");
	free (arr);
}

static void render_switch_region(PDCState *state, PdcRegion *r, RAnalBlock *bb, int indent, RBitset *gotos) {
	render_bb_body_lines (state, bb, indent);
	// mark even on a failed body fetch, or the hoist pass emits the table twice
	r_bitset_set (state->marked, bb->addr);
	PdcArms arms = { .sw = r, .gotos = gotos };
	render_switch_cases (state, bb, &arms, indent);
}

// an arm holding nothing but the jump to what follows renders no text
static bool region_is_silent(PDCState *state, PdcRegion *r, RBitset *gotos) {
	if (r->type != PDC_R_BB || state->show_asm || r_bitset_test (gotos, r->addr)) {
		return false;
	}
	RAnalBlock *bb = r_anal_get_block_at (state->core->anal, r->addr);
	if (!bb || bb->ninstr != 1 || bb->jump == UT64_MAX || bb_last_op_type (state->core, bb) != R_ANAL_OP_TYPE_JMP) {
		return false;
	}
	const PdcBlock *block = ht_up_find (state->blocks, bb->addr, NULL);
	const char *raw = block? block->raw: NULL;
	const char *nl = raw? strchr (raw, '\n'): NULL;
	return raw && (!nl || !nl[1]) && line_is_goto (line_after_addr (raw, NULL));
}

static void render_ifelse(PDCState *state, PdcRegion *r, RAnalBlock *bb, int indent, RBitset *gotos) {
	render_bb_body_lines (state, bb, indent);
	PdcRegion *then_arm = *RVecPdcRegionPtr_at (&r->children, 0);
	PdcRegion *else_arm = (r->type == PDC_R_IFELSE)? *RVecPdcRegionPtr_at (&r->children, 1): NULL;
	// pseudo says `if (cond) goto jump`, so the fall-through arm reads as the then
	if (else_arm && then_arm->role == PDC_ROLE_JUMP && else_arm->role == PDC_ROLE_FAIL) {
		PdcRegion *tmp = then_arm;
		then_arm = else_arm;
		else_arm = tmp;
	}
	if (else_arm && (region_is_silent (state, then_arm, gotos) || region_is_silent (state, else_arm, gotos))) {
		const bool swap = region_is_silent (state, then_arm, gotos);
		r_bitset_set (state->marked, swap? then_arm->addr: else_arm->addr);
		then_arm = swap? else_arm: then_arm;
		else_arm = NULL;
	}
	// nothing falls out of a bare transfer, so the other arm needs no else
	const bool flat = else_arm && (region_is_transfer (then_arm) || region_is_transfer (else_arm));
	if (flat && !region_is_transfer (then_arm)) {
		PdcRegion *tmp = then_arm;
		then_arm = else_arm;
		else_arm = tmp;
	}
	char *cond = cond_str (state, bb, then_arm->role == PDC_ROLE_FAIL);
	const ut64 at = bb_cond_addr (bb);
	print_insn_line (state, at, indent, "if (%s) {", cond);
	render_region (state, then_arm, indent + 1, gotos, at);
	if (else_arm && !flat) {
		print_line (state, at, indent, "} else {");
		render_region (state, else_arm, indent + 1, gotos, at);
	}
	print_line (state, at, indent, "}");
	free (cond);
	if (flat) {
		render_region (state, else_arm, indent, gotos, at);
	}
}

// a block that falls off the end of the function still returns
static void render_exit_return(PDCState *state, RAnalBlock *bb, int indent) {
	if (bb->jump != UT64_MAX || bb->fail != UT64_MAX
			|| bb_ends_with_terminator (state->core, bb)) {
		return;
	}
	print_line (state, state->last_addr, indent, state->r0? "return %s;": "return;", state->r0);
}

static bool region_is_transfer(PdcRegion *r) {
	return r->type == PDC_R_BREAK || r->type == PDC_R_CONTINUE || r->type == PDC_R_GOTO;
}

static char *transfer_str(PDCState *state, PdcRegion *r) {
	switch (r->type) {
	case PDC_R_BREAK:
		return strdup ("break;");
	case PDC_R_CONTINUE:
		return strdup ("continue;");
	case PDC_R_GOTO:
		return goto_str (state, r->addr);
	default:
		return NULL;
	}
}

static void render_seq(PDCState *state, PdcRegion *r, int indent, RBitset *gotos, ut64 from) {
	const size_t n = RVecPdcRegionPtr_length (&r->children);
	size_t i;
	for (i = 0; i < n; i++) {
		PdcRegion *c = *RVecPdcRegionPtr_at (&r->children, i);
		// unreachable after a region whose every path leaves
		if (i > 0 && region_is_transfer (c)
				&& region_tail_transfers (state, *RVecPdcRegionPtr_at (&r->children, i - 1))) {
			continue;
		}
		if (c->type == PDC_R_BB && i + 1 < n) {
			state->transfer = transfer_str (state, *RVecPdcRegionPtr_at (&r->children, i + 1));
		}
		const bool handoff = state->transfer != NULL;
		render_region (state, c, indent, gotos, from);
		// only the first child is entered by that branch
		from = UT64_MAX;
		if (handoff && !state->transfer) {
			i++;
		}
		R_FREE (state->transfer);
	}
}

// from: the branch that takes a transfer heading r; UT64_MAX anchors it on the
// last line printed instead, which is where a fall-through leaves
static void render_region(PDCState *state, PdcRegion *r, int indent, RBitset *gotos, ut64 from) {
	if (r->type == PDC_R_SEQ) {
		render_seq (state, r, indent, gotos, from);
		return;
	}
	if (region_is_transfer (r)) {
		char *s = transfer_str (state, r);
		print_line (state, (from == UT64_MAX)? state->last_addr: from, indent, "%s", s);
		free (s);
		return;
	}
	RAnalBlock *bb = r_anal_get_block_at (state->core->anal, r->addr);
	if (!bb) {
		return;
	}
	if (!r->copy && r_bitset_test (gotos, r->addr)) {
		print_line (state, r->addr, indent, "loc_0x%08" PFMT64x ":", r->addr);
	}
	switch (r->type) {
	case PDC_R_IF:
	case PDC_R_IFELSE:
		render_ifelse (state, r, bb, indent, gotos);
		break;
	case PDC_R_WHILE:
	case PDC_R_DOWHILE:
		render_loop (state, r, bb, indent, gotos);
		break;
	case PDC_R_SWITCH:
		render_switch_region (state, r, bb, indent, gotos);
		break;
	default: {
		// a copy prints regardless of its original, and leaves it to be printed
		const bool marked = r_bitset_test (state->marked, bb->addr);
		if (r->copy) {
			r_bitset_unset (state->marked, bb->addr);
		}
		render_bb_body_lines (state, bb, indent);
		if (r->copy && !marked) {
			r_bitset_unset (state->marked, bb->addr);
		} else if (r->copy) {
			r_bitset_set (state->marked, bb->addr);
		}
		render_exit_return (state, bb, indent);
		break;
	}
	}
}

// a conditional heading a block anal no longer knows would drop an arm
static bool regions_have_blocks(PDCState *state, PdcRegion *r) {
	const bool loop = r->type == PDC_R_WHILE || r->type == PDC_R_DOWHILE;
	if (loop || r->type == PDC_R_IF || r->type == PDC_R_IFELSE) {
		if (!r_anal_get_block_at (state->core->anal, r->addr)) {
			return false;
		}
	}
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		if (!regions_have_blocks (state, *it)) {
			return false;
		}
	}
	return true;
}

// renders the whole function from the region AST, or returns false to defer to the linear pass
static bool pdc_structured_body(PDCState *state, int indent) {
	PdcPlan *plan = pdc_plan_build (state->core, state->fcn, RVecPdcTrycatch_empty (&state->trys));
	if (!plan || !plan->root) {
		pdc_plan_free (plan);
		return false;
	}
	PdcRegion *root = plan->root;
	const bool reducible = plan->complete && regions_have_blocks (state, root);
	if (reducible) {
		// scoped to this walk: the later orphan switch pass renders blocks no region owns
		const bool was_structured = state->structured;
		state->structured = true;
		RBitset *gotos = r_bitset_new ();
		state->named_gotos = true;
		collect_goto_targets (state, root, gotos);
		render_region (state, root, indent, gotos, UT64_MAX);
		r_bitset_free (gotos);
		state->structured = was_structured;
	}
	pdc_plan_free (plan);
	R_LOG_DEBUG ("pdc: structured=%d 0x%08" PFMT64x, reducible, state->fcn->addr);
	return reducible;
}

static char *pdc_color_rows(RCore *core, char *line, RConsCodeColors *colors) {
	const char *highlight = r_config_get (core->config, "asm.highlight");
	const ut64 hl = R_STR_ISNOTEMPTY (highlight)? r_num_math (core->num, highlight): UT64_MAX;
	const ut64 pc = r_reg_getv (core->anal->reg, "PC");
	const char *addr_color = R_CONS_COLOR_DEF (addr, "");
	const char *line_color = R_CONS_COLOR_DEF (linehl, Color_BGBLUE);
	RStrBuf *out = r_strbuf_new ("");
	while (*line) {
		char *next = strchr (line, '\n');
		if (next) {
			*next++ = 0;
		}
		bool highlighted = false;
		if (r_str_startswith (line, " 0x")) {
			char *end;
			ut64 addr = strtoull (line + 1, &end, 16);
			if (r_str_startswith (end, " | ")) {
				highlighted = hl != UT64_MAX && addr == hl;
				r_strbuf_appendf (out, " %s%s%s", highlighted? line_color: "", addr_color, addr == pc? Color_INVERT: "");
				r_strbuf_append_n (out, line + 1, end - line - 1);
				r_strbuf_append (out, highlighted? Color_RESET_NOBG: Color_RESET);
				line = end;
			}
		}
		if (*line) {
			char *code = r_print_code_tocolor (line, colors);
			if (highlighted) {
				code = r_str_replace (code, Color_RESET, Color_RESET_NOBG, true);
			}
			r_strbuf_append (out, code);
			r_strbuf_append (out, Color_RESET);
			free (code);
		}
		if (!next) {
			break;
		}
		r_strbuf_append (out, "\n");
		line = next;
	}
	return r_strbuf_drain (out);
}

static bool pdc_decompile_function(RCore *core, const char *input, PDCState *parent, const char *inline_prefix, char **inline_output) {
	RCons *cons = r_core_get_cons (core);
	bool show_c_headers = *input == 'c';
	const bool block_output = !strcmp (input, "jb");
	if (*input == 't') {
		RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_NULL);
		if (!fcn) {
			R_LOG_ERROR ("Cannot find function at 0x%08" PFMT64x, core->addr);
			return false;
		}
		char *dump = pdc_ast_dump (core, fcn);
		if (dump) {
			r_cons_print (cons, dump);
			free (dump);
		}
		return true;
	}

	PDCState state = { 0 };
	state.parent = parent;
	state.inline_prefix = inline_prefix;
	state.inline_calls = !block_output && r_config_get_b (core->config, "pdc.inline");
	RVecPdcTrycatch_init (&state.trys);
	state.core = core;
	state.out = r_strbuf_new ("");
	state.codestr = r_strbuf_new ("");
	state.goto_cache = sdb_new0 ();
	state.db = sdb_new0 ();
	state.marked = r_bitset_new ();
	state.pj = (*input == 'j')? r_core_pj_new (core): NULL;
	state.show_asm = (*input == 'a');
	const bool comment_cmds = *input == '*';
	state.show_addr = state.show_asm || (*input == 'o') || comment_cmds;
	state.fcn = r_anal_get_fcn_in (core->anal, core->addr, R_ANAL_FCN_TYPE_NULL);

	ut64 queuegoto = 0LL;
	const char *blocktype = "else";
	RConfigHold *hc = r_config_hold_new (core->config);
	if (!hc || !state.fcn) {
		if (!state.fcn) {
			R_LOG_ERROR ("Cannot find function in 0x%08" PFMT64x, core->addr);
		}
		r_config_hold_free (hc);
		pj_free (state.pj);
		sdb_free (state.db);
		sdb_free (state.goto_cache);
		r_bitset_free (state.marked);
		if (state.switch_addrs) {
			r_bitset_free (state.switch_addrs);
		}
		r_strbuf_free (state.out);
		r_strbuf_free (state.codestr);
		return false;
	}
	if (!block_output) {
		state.conds = ht_up_new (NULL, kvfree, NULL);
		collect_switch_addrs (&state);
		pdc_collect_trycatch (core, state.fcn, &state.trys);
	}
	state.attached = UT64_MAX;
	r_config_hold (hc, "asm.pseudo", "asm.decode", "asm.lines", "asm.bytes", "asm.stackptr", NULL);
	r_config_hold (hc, "asm.addr", "asm.flags", "asm.lines.fcn", "asm.comments", "asm.switch", NULL);
	r_config_hold (hc, "asm.functions", "asm.section", "asm.cmt.col", "asm.sub.names", NULL);
	r_config_hold (hc, "scr.color", "emu.str", "asm.emu", "emu.write", NULL);
	r_config_hold (hc, "io.va", "io.cache", "asm.syntax", "asm.addr.relto", "asm.addr.base", NULL);
	r_config_hold (hc, "emu.pre", "emu.bb", "asm.tabs", NULL);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_b (core->config, "asm.stackptr", false);
	r_config_set_b (core->config, "asm.pseudo", true);
	r_config_set_b (core->config, "asm.decode", false);
	r_config_set_b (core->config, "asm.sub.names", true);
	r_config_set_b (core->config, "asm.lines", false);
	r_config_set_b (core->config, "asm.bytes", false);
	r_config_set_b (core->config, "asm.addr", true);
	r_config_set_b (core->config, "asm.flags", false);
	r_config_set_b (core->config, "asm.switch", false);
	r_config_set_b (core->config, "asm.emu", true);
	r_config_set_b (core->config, "emu.str", true);
	r_config_set_b (core->config, "emu.write", true);
	r_config_set_b (core->config, "emu.pre", false);
	r_config_set_b (core->config, "emu.bb", false);
	r_config_set_b (core->config, "asm.lines.fcn", false);
	r_config_set_b (core->config, "asm.comments", true);
	r_config_set_b (core->config, "asm.functions", false);
	r_config_set_i (core->config, "asm.tabs", 0);
	r_config_set_b (core->config, "asm.section", false);
	r_config_set_i (core->config, "asm.cmt.col", 30);
	r_config_set_b (core->config, "io.cache", true);
	r_config_set (core->config, "asm.syntax", "intel");
	r_config_set (core->config, "asm.addr.relto", "");
	r_config_set_i (core->config, "asm.addr.base", 16);
	state.blocks = ht_up_new (NULL, pdc_block_free, NULL);
	state.capture_ops = state.show_asm || r_config_get_b (core->config, "pdc.optimize");
	r_io_cache_push (core->io);
	pdc_emulate_blocks (&state);

	r_strf_buffer (64);
	RAnalBlock *bb = r_anal_function_bbget_at (core->anal, state.fcn, state.fcn->addr);
	if (!bb && !RVecAnalBlockPtr_empty (&state.fcn->bbs)) {
		bb = *RVecAnalBlockPtr_at (&state.fcn->bbs, 0);
	}
	int indent = 0;
	int nindent = 1;
	int n_bb = (int)RVecAnalBlockPtr_length (&state.fcn->bbs);

	if (state.pj) {
		pj_o (state.pj);
		pj_ka (state.pj, "annotations");
	}
	const char *fcncc = r_anal_function_cc (state.fcn);
	const char *cc = fcncc? fcncc: "default";
	const char *cc_a0 = r_anal_cc_argloc (state.core->anal, cc, 0, 0, -1);
	const char *cc_a1 = r_anal_cc_argloc (state.core->anal, cc, 1, 0, -1);
	const char *a0 = cc_a0? pseudo_arg_name (state.core->anal, cc_a0): r_reg_alias_getname (state.core->anal->reg, R_REG_ALIAS_A0);
	const char *a1 = cc_a1? pseudo_arg_name (state.core->anal, cc_a1): r_reg_alias_getname (state.core->anal->reg, R_REG_ALIAS_A1);
	// interned: blocks with other arch or bits hints reload the reg profile and free its alias names
	state.r0 = r_str_constpool_get (&state.core->anal->constpool, r_reg_alias_getname (state.core->anal->reg, R_REG_ALIAS_R0));
	const char *r0 = state.r0;
	if (!inline_output && !block_output) {
		if (show_c_headers) {
			PRINTF ("// global registers\n");
			PRINTF ("int stack[1024];\n");
			PRINTF ("unsigned long long *qword = &stack;\n");
			PRINTF ("unsigned int *dword = &stack;\n");
			PRINTF ("unsigned short *word = &stack;\n");
			PRINTF ("unsigned char *byte = &stack;\n");
			PRINTF ("int %s, %s;\n", a0, a1);
			PRINTF ("// This function contains %d basic blocks and its %d long.",
				n_bb,
				(int)r_anal_function_realsize (state.fcn));
			NEWLINE (state.fcn->addr, indent);
			const char *S0 = "esp";
			PRINTF ("static inline void push(int reg) {%s -= %d; stack[%s] = reg; }\n", S0, (int)sizeof (int), S0);
			PRINTF ("static inline int pop() {int r = stack[%s]; %s += %d; return r; }\n", S0, S0, (int)sizeof (int));
			PRINTF ("\n");
		}
		char *cc = fcncc? r_anal_cc_get (core->anal, fcncc): NULL;
		if (R_STR_ISNOTEMPTY (cc)) {
			r_str_trim (cc);
			if (state.show_addr || state.show_asm) {
				print_pipe_header (&state, state.fcn->addr);
			}
			PRINTF ("// callconv: %s\n", cc);
		}
		free (cc);
		if (state.show_addr || state.show_asm) {
			print_pipe_header (&state, state.fcn->addr);
		}
		char *fs = r_anal_function_get_signature_string (state.fcn);
		if (R_STR_ISNOTEMPTY (fs)) {
			fs = r_str_replace (fs, " ()", " (void)", false);
			r_str_replace_char (fs, ';', ' ');
			r_str_trim (fs);
			PRINTF ("%s {", fs);
		} else {
			PRINTF ("int %s (void) {", state.fcn->name);
		}
		free (fs);
	}
	indent++;
	RList *visited = r_list_newf (NULL);
	state.last_addr = state.fcn->addr;
	if (block_output) {
		RAnalBlock **iter;
		R_VEC_FOREACH (&state.fcn->bbs, iter) {
			render_bb_body_lines (&state, *iter, 0);
			r_bitset_set (state.marked, (*iter)->addr);
		}
		bb = NULL;
	}
	const bool structured = !block_output && r_config_get_b (core->config, "pdc.structured")
		&& pdc_structured_body (&state, indent);
	if (structured) {
		bb = NULL;
	}
	// pre-pass: mark loop header bbs so emit_code_lines can strip stale gotos to them
	if (bb) {
		RAnalBlock **piter;
		RAnalBlock *pbb;
		R_VEC_FOREACH (&state.fcn->bbs, piter) {
			pbb = *piter;
			if (pbb->jump != UT64_MAX && pbb->fail != UT64_MAX
					&& pbb->jump <= pbb->addr
					&& r_anal_function_contains (state.fcn, pbb->jump)
					&& r_anal_function_contains (state.fcn, pbb->fail)) {
				sdb_num_setf (state.db, 1, 0, "loop_header.%" PFMT64x, pbb->addr);
			}
		}
	}
	while (bb) {
		r_list_append (visited, bb);
		indent = 2;
		// drain indent stack after a structural renderer to avoid spurious trailing returns
		if (r_bitset_test (state.marked, bb->addr)
				&& sdb_num_get (state.db,
					r_strf ("structured.%" PFMT64x, bb->addr), 0)) {
			RAnalBlock *next = NULL;
			while (true) {
				ut64 pop_addr = sdb_array_pop_num (state.db, "indent", NULL);
				if (pop_addr == UT64_MAX) {
					break;
				}
				if (r_bitset_test (state.marked, pop_addr)) {
					continue;
				}
				next = r_anal_bb_from_offset (core->anal, pop_addr);
				if (next) {
					break;
				}
			}
			if (!next) {
				break;
			}
			bb = next;
			continue;
		}
		// body+tail-test loop pattern: bb's back-edge points into an earlier body bb
		if (!r_bitset_test (state.marked, bb->addr)
				&& bb->fail != UT64_MAX
				&& bb->jump != UT64_MAX
				&& bb->jump <= bb->addr
				&& r_anal_function_contains (state.fcn, bb->jump)
				&& r_anal_function_contains (state.fcn, bb->fail)) {
			ut64 test_addr = bb->addr;
			RAnalBlock *exit_bb = render_loop_while (&state, bb, visited, indent - 1);
			if (exit_bb) {
				sdb_setf (state.goto_cache, "1", 0, "%" PFMT64x ".addr", test_addr);
				r_bitset_set (state.marked, test_addr);
				sdb_num_setf (state.db, 1, 0, "structured.%" PFMT64x, test_addr);
				sdb_num_setf (state.db, 1, 0, "structured.%" PFMT64x, exit_bb->addr);
				if (r_bitset_test (state.marked, exit_bb->addr)) {
					break;
				}
				bb = exit_bb;
				continue;
			}
		}
		char *code = fetch_bb_pseudo (&state, bb);
		if (!code) {
			R_LOG_ERROR ("Empty code here");
			break;
		}
		if (!r_bitset_test (state.marked, bb->addr)) {
			bool mustprint = !queuegoto || queuegoto != bb->addr || bb->jump == bb->addr;
			if (mustprint) {
				if (queuegoto && queuegoto != UT64_MAX) {
					queuegoto = 0LL;
				}
				if (bb_addr_is_goto_target (state.fcn, bb->addr)) {
					print_newline (&state, bb->addr, indent - 1, true);
					PRINTF ("loc_0x%08" PFMT64x ":", bb->addr);
				}
				emit_code_lines (&state, code, bb->addr, indent);
				r_bitset_set (state.marked, bb->addr);
			}
		}
		free (code);
		{
			RAnalBlock *sw_bb = NULL;
			if (bb->switch_op) {
				sw_bb = bb;
			} else {
				RAnalBlock *fb = fcn_block (core->anal, state.fcn, bb->fail);
				if (fb && fb->switch_op) {
					sw_bb = fb;
				}
			}
			if (sw_bb) {
				render_switch (&state, sw_bb, visited, indent - 1);
				r_bitset_set (state.marked, sw_bb->addr);
				sdb_num_setf (state.db, 1, 0, "structured.%" PFMT64x, sw_bb->addr);
				if (!r_list_contains (visited, sw_bb)) {
					r_list_append (visited, sw_bb);
				}
				sdb_setf (state.goto_cache, "1", 0, "%" PFMT64x ".addr", bb->addr);
				sdb_setf (state.goto_cache, "1", 0, "%" PFMT64x ".to.%" PFMT64x, bb->addr, sw_bb->addr);
				break;
			}
		}
		bool closed = false;
		bool resume_from_indent = false;
		ut64 gotoaddr = UT64_MAX;
		const bool has_jump = bb->jump != UT64_MAX;
		if (bb->fail != UT64_MAX) {
			PRINTGOTO_DIRECT (bb->fail, bb->addr);
		} else if (has_jump) {
			gotoaddr = bb->jump;
		} else {
			closed = true;
		}
		if (sdb_const_getf (state.db, 0, "loc.%" PFMT64x, bb->addr)) {
			unvisit (visited, bb);
			R_LOG_DEBUG ("// 0x%08" PFMT64x " already analyzed", bb->addr);
			ut64 addr = sdb_array_pop_num (state.db, "indent", NULL);
			if (addr == UT64_MAX) {
				closed = true;
				if (!bb_ends_with_terminator (core, bb)) {
					print_newline (&state, bb->addr, indent, true);
					PRINTF (r0? "return %s;": "return;", r0);
					sdb_setf (state.goto_cache, "1", 0, "return.%" PFMT64x, bb->addr);
				}
				RAnalBlock *nbb = fcn_block (core->anal, state.fcn, bb->fail);
				if (bb->fail != UT64_MAX && (!nbb || r_list_contains (visited, nbb))) {
					nbb = fcn_block (core->anal, state.fcn, bb->jump);
					if (!nbb) {
						break;
					}
					if (bb->jump == bb->addr) {
						R_LOG_DEBUG ("Basic block loop found at 0x%08" PFMT64x, bb->jump);
						if (r_list_contains (visited, nbb)) {
							break;
						}
						r_list_append (visited, nbb);
					} else if (r_list_contains (visited, nbb)) {
						nbb = NULL;
					}
				}
				if (!nbb) {
					break;
				}
				PRINTGOTO (nbb->addr, gotoaddr);
				bb = nbb;
				indent--;
				continue;
			}
			if (addr != bb->addr) {
				queuegoto = addr;
			}
			bb = r_anal_bb_from_offset (core->anal, addr);
			if (!bb) {
				R_LOG_ERROR ("failed block");
				break;
			}
			nindent = sdb_num_getf (state.db, NULL, "loc.%" PFMT64x, addr);
			if (indent > nindent && !strcmp (blocktype, "else")) {
				emit_close_braces (&state, addr, indent, nindent);
			}
			indent = nindent - 1;
		} else {
			sdb_set (state.db, K_INDENT (bb->addr), "passed", 0);
			if (has_jump) {
				int swap = 1;
				ut64 jump = swap? bb->jump: bb->fail;
				ut64 fail = swap? bb->fail: bb->jump;
				RAnalBlock *jump_bb = fcn_block (core->anal, state.fcn, jump);
				RAnalBlock *fail_bb = fcn_block (core->anal, state.fcn, fail);
				if (!jump_bb) {
					NEWLINE (jump, indent);
					PRINTF ("// chop");
					if (!fail_bb) {
						break;
					}
					jump = fail;
					jump_bb = fail_bb;
					fail_bb = NULL;
				}
				fail = fail_bb? fail: UT64_MAX;
				if (sdb_const_getf (state.db, 0, "loc.%" PFMT64x, jump)) {
					if (fail_bb && !sdb_const_getf (state.db, 0, "loc.%" PFMT64x, fail)) {
						bb = fail_bb;
					} else if (fail == UT64_MAX) {
						resume_from_indent = true;
					} else {
						R_LOG_ERROR ("pdc: unknown branch from 0x%08" PFMT64x, jump);
					}
				} else {
					bb = jump_bb;
					if (fail != UT64_MAX) {
						indent++;
						if (sdb_const_getf (state.db, 0, "loc.%" PFMT64x, bb->fail)) {
							R_LOG_DEBUG ("There's already a block at 0x%" PFMT64x, bb->addr);
						} else {
							sdb_array_push_num (state.db, "indent", fail, 0);
							sdb_num_set (state.db, K_INDENT (fail), indent, 0);
						}
					} else {
						sdb_array_push_num (state.db, "indent", jump, 0);
						sdb_num_set (state.db, K_INDENT (jump), indent, 0);
						blocktype = (jump <= bb->addr)? "while": "else";
						NEWLINE (bb->addr, indent);
						indent += 2;
					}
				}
			}
			if ((!has_jump && !closed) || resume_from_indent) {
				ut64 addr = sdb_array_pop_num (state.db, "indent", NULL);
				if (addr == UT64_MAX) {
					NEWLINE (bb->addr, indent);
					PRINTF ("break;");
					break;
				}
				bb = r_anal_bb_from_offset (core->anal, addr);
				nindent = sdb_num_getf (state.db, NULL, "loc.%" PFMT64x, addr);
				if (bb && indent > nindent) {
					emit_close_braces (&state, bb->addr, indent, nindent);
				}
				print_newline (&state, addr, nindent, true);
				PRINTF ("goto loc_0x%08" PFMT64x ";", addr);
				indent = nindent;
			}
			PRINTGOTO (bb? bb->addr: UT64_MAX, gotoaddr);
		}
	}
	RAnalBlock **iter;
	// hoist unconsumed switch dispatchers before orphan labels
	R_VEC_FOREACH (&state.fcn->bbs, iter) {
		bb = *iter;
		if (!bb->switch_op) {
			continue;
		}
		if (r_list_contains (visited, bb)) {
			continue;
		}
		if (r_bitset_test (state.marked, bb->addr)) {
			continue;
		}
		render_switch (&state, bb, visited, 2);
		r_list_append (visited, bb);
		r_bitset_set (state.marked, bb->addr);
	}
	// orphans render at the walk depth: labels one level in, statements two
	indent = 2;
	R_VEC_FOREACH (&state.fcn->bbs, iter) {
		bb = *iter;
		if (r_list_contains (visited, bb)) {
			continue;
		}
		if (r_bitset_test (state.marked, bb->addr)) {
			continue;
		}
		char *s;
		if (state.inline_calls) {
			s = fetch_bb_pseudo (&state, bb);
		} else {
			const PdcBlock *block = ht_up_find (state.blocks, bb->addr, NULL);
			// Keep instruction offsets until call arguments have been resolved.
			s = strdup (r_str_get (block? block->raw: NULL));
			s = comments_to_c (s);
			s = r_str_replace (s, "goto ", "// goto loc_", true);
			s = cleancomments (s);
			s = promote_calls (&state, s);
			s = pdc_optimize (core, s, block? &block->ops: NULL);
			if (state.show_asm) {
				RList *rows = r_str_split_list (s, "\n", 0);
				char *row;
				RStrBuf *sb = r_strbuf_new ("");
				RListIter *iter;
				ut64 oldat = 0;
				r_list_foreach (rows, iter, row) {
					if (R_STR_ISEMPTY (row)) {
						continue;
					}
					ut64 at = r_num_math (NULL, row);
					if (!at) {
						at = oldat;
					}
					oldat = at;
					char *space = strchr (row, ' ');
					if (space) {
						row = (char *)r_str_trim_head_ro (space + 1);
					}
					print_asm (&state, sb, at, true);
					r_strbuf_appendf (sb, "%s\n", row);
				}
				free (s);
				r_list_free (rows);
				s = r_strbuf_drain (sb);
			} else if (state.show_addr) {
				char *os = pdc_prefix_lines (s, " ", true);
				free (s);
				s = os;
			} else {
				char *ind = r_str_pad (NULL, 0, ' ', indent * 4);
				char *os = pdc_prefix_lines (s, r_str_get (ind), false);
				free (ind);
				free (s);
				s = os;
			}
		}
		if (R_STR_ISNOTEMPTY (r_str_trim_head_ro (s))) {
			const size_t start = r_strbuf_length (state.codestr);
			state.last_addr = bb->addr;
			orphan_trycatch_bounds (&state, bb, true);
			const RBinTrycatch *h = trycatch_handler_at (&state, bb->addr);
			if (h) {
				char *tag = tc_handler_tag (h);
				print_line (&state, bb->addr, 1, "%s", tag);
				free (tag);
			}
			const bool labeled = bb_addr_is_goto_target (state.fcn, bb->addr);
			if (!labeled && (state.show_asm || state.show_addr)) {
				// without a label the block starts on its body lines, which carry their own columns
				PRINTF ("\n");
			} else if (state.show_asm) {
				print_newline (&state, bb->addr, 0, true);
			} else if (state.show_addr) {
				NEWLINE (bb->addr, 0);
			} else {
				NEWLINE (bb->addr, labeled? 1: 0);
			}
			if (state.inline_calls) {
				if (labeled) {
					char *tag = orphan_tag (core, bb->addr);
					PRINTF ("loc_0x%08" PFMT64x ": // %s", bb->addr, tag);
					free (tag);
				}
				emit_code_lines (&state, s, bb->addr, indent);
			} else if (labeled) {
				char *tag = orphan_tag (core, bb->addr);
				PRINTF ("loc_0x%08" PFMT64x ": // %s\n%s", bb->addr, tag, s);
				free (tag);
			} else {
				PRINTF ("%s", s);
			}
			if (bb->jump == UT64_MAX) {
				if (!bb_ends_with_terminator (core, bb)) {
					print_newline (&state, bb->addr, indent, true);
					PRINTF (r0? "return %s;": "return;", r0);
					sdb_setf (state.goto_cache, "1", 0, "return.%" PFMT64x, bb->addr);
				}
			} else {
				ut64 nextbbaddr = UT64_MAX;
				RAnalBlock **next;
				for (next = iter + 1; next != R_VEC_END_ITER (&state.fcn->bbs); next++) {
					if (!r_list_contains (visited, *next) && !r_bitset_test (state.marked, (*next)->addr)) {
						nextbbaddr = (*next)->addr;
						break;
					}
				}
				PRINTGOTO (bb->jump, nextbbaddr);
			}
			if (h) {
				print_line (&state, bb->addr, 1, "}");
			}
			orphan_trycatch_bounds (&state, bb, false);
			annotate_offset (&state, start, bb->addr);
		}
		free (s);
	}
	r_list_free (visited);
	// balance the region braces whose end never rendered; the epilogue anchors
	// on addresses inside those regions, so drop the depth shift first
	RVecPdcTrycatch_fini (&state.trys);
	while (state.open_trys > 0) {
		state.open_trys--;
		print_line (&state, state.last_addr, 1 + state.open_trys, "} // end try");
	}
	indent = 0;
	if (!inline_output && !block_output) {
		print_line (&state, state.last_addr, indent, "}");
	}
	PRINTF ("\n");
	r_io_cache_pop (core->io);
	ht_uu_free (state.conflicts);
	ht_uu_free (state.flow.locations);
	ht_up_free (state.blocks);
	ht_up_free (state.conds);
	r_config_hold_restore (hc);
	r_config_hold_free (hc);
	if (state.pj) {
		pj_end (state.pj);
		char *kode = r_strbuf_drain (state.codestr);
		pj_ks (state.pj, "code", kode);
		pj_end (state.pj);
		char *j = pj_drain (state.pj);
		r_cons_println (cons, j);
		free (kode);
		free (j);
		r_strbuf_free (state.out);
	} else {
		char *s = r_strbuf_drain (state.out);
		if (inline_output) {
			*inline_output = s;
		} else if (comment_cmds) {
			pdc_print_comment_cmds (core, s, structured);
		} else if (r_config_get_i (state.core->config, "scr.color") > 0) {
			RConsCodeColors codecolors = r_cons_codecolors (cons);
			char *ss = state.show_addr? pdc_color_rows (core, s, &codecolors): r_print_code_tocolor (s, &codecolors);
			free (s);
			s = ss;
		}
		if (!inline_output && !comment_cmds) {
			r_cons_println (cons, s);
		}
		if (!inline_output) {
			free (s);
		}
		r_strbuf_free (state.codestr);
	}
	free (state.transfer);
	sdb_free (state.db);
	sdb_free (state.goto_cache);
	r_bitset_free (state.marked);
	if (state.switch_addrs) {
		r_bitset_free (state.switch_addrs);
	}
	return true;
}

static bool same_reg_storage(RReg *reg, const char *a, size_t alen, const char *b) {
	char *name = r_str_ndup (a, alen);
	RRegItem *ra = name? r_reg_get (reg, name, -1): NULL;
	RRegItem *rb = r_reg_get (reg, b, -1);
	const bool same = ra && rb && ra->arena == rb->arena && ra->offset == rb->offset;
	r_unref (ra);
	r_unref (rb);
	free (name);
	return same;
}

static char *inline_line(RReg *reg, const char *line, const char *prefix, const char *retreg, bool tail, bool *jumps) {
	RStrBuf *out = r_strbuf_new ("");
	const char *p = line;
	while (*p) {
		if (starts_quoted (line, p)) {
			const char *end = pdc_skip_quoted (p);
			r_strbuf_append_n (out, p, end - p);
			p = end;
			continue;
		}
		if (r_str_startswith (p, "//")) {
			r_strbuf_append (out, p);
			break;
		}
		const bool word = p == line || (!isalnum ((ut8)p[-1]) && p[-1] != '_' && p[-1] != '.');
		if (word && r_str_startswith (p, "loc_0x")) {
			char *end;
			ut64 target = strtoull (p + 6, &end, 16);
			if (end > p + 6) {
				r_strbuf_appendf (out, "%s_loc_0x%08" PFMT64x, prefix, target);
				p = end;
				continue;
			}
		} else if (word && r_str_startswith (p, "return")
				&& (!p[6] || IS_WHITECHAR (p[6]) || p[6] == ';')) {
			const char *value = r_str_trim_head_ro (p + 6);
			const char *end = value;
			while (*end && *end != ';' && !r_str_startswith (end, "//")) {
				if (starts_quoted (value, end)) {
					end = pdc_skip_quoted (end);
				} else {
					end++;
				}
			}
			const char *last = end;
			while (last > value && IS_WHITECHAR (last[-1])) {
				last--;
			}
			const size_t len = last - value;
			const bool assign = len && retreg && !same_reg_storage (reg, value, len, retreg);
			// an unconditional return on the last line falls through to the continuation
			if (tail && p == r_str_trim_head_ro (line)) {
				if (assign) {
					r_strbuf_appendf (out, "%s = ", retreg);
					r_strbuf_append_n (out, value, len);
					r_strbuf_append (out, ";");
				}
				break;
			}
			r_strbuf_append (out, "{ ");
			if (assign) {
				r_strbuf_appendf (out, "%s = ", retreg);
				r_strbuf_append_n (out, value, len);
				r_strbuf_append (out, "; ");
			}
			r_strbuf_appendf (out, "goto %s_end; }", prefix);
			*jumps = true;
			if (r_str_startswith (end, "//")) {
				r_strbuf_append (out, " ");
			}
			p = *end == ';'? end + 1: end;
			continue;
		}
		r_strbuf_append_n (out, p++, 1);
	}
	return r_strbuf_drain (out);
}

// number of non-empty top level arguments of the rendered call, -1 if unparseable
static int inline_call_argc(const char *line) {
	const char *begin = strchr (line, '(') + 1;
	const char *end = call_args_end (begin);
	if (!end) {
		return -1;
	}
	int argc = 0;
	int depth = 0;
	bool empty = true;
	const char *p;
	for (p = begin; p <= end; p++) {
		if (p < end && starts_quoted (begin, p)) {
			p = pdc_skip_quoted (p) - 1;
			empty = false;
			continue;
		}
		if (p == end || (*p == ',' && !depth)) {
			argc += !empty;
			empty = true;
			continue;
		}
		if (strchr ("([{", *p)) {
			depth++;
		} else if (strchr (")]}", *p)) {
			depth--;
		}
		if (!IS_WHITECHAR (*p)) {
			empty = false;
		}
	}
	return argc;
}

// the body of a callee output line, skipping the xref comments of the callee
static const char *inline_body(RCore *core, const char *row, ut64 *at) {
	row = r_str_trim_head_ro (row);
	if (!pdc_line_body (core, row, at)) {
		return NULL;
	}
	const char *body = strchr (row, '|') + 1;
	if (*body == ' ') {
		body++;
	}
	const char *text = r_str_trim_head_ro (body);
	if (r_str_startswith (text, "//") && strstr (text, "XREF")) {
		return NULL;
	}
	return body;
}

static bool emit_inline_call(PDCState *state, ut64 addr, int indent, const char *line) {
	if (!state->inline_calls || !strchr (line, '(') || r_str_startswith (r_str_trim_head_ro (line), "//")) {
		return false;
	}
	RCore *core = state->core;
	RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_BASIC);
	RAnalFunction *callee = op && (op->type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_CALL
		&& !op->delay && op->jump != UT64_MAX
		? r_anal_get_function_at (core->anal, op->jump): NULL;
	r_anal_op_free (op);
	if (!callee || !(callee->attrs & R_ANAL_FCN_ATTR_INLINE) || RVecAnalBlockPtr_empty (&callee->bbs)) {
		return false;
	}
	PDCState *ancestor, *root = state;
	int depth = 0;
	for (ancestor = state; ancestor; ancestor = ancestor->parent) {
		if (ancestor->fcn == callee || ++depth >= PDC_INLINE_MAX_DEPTH) {
			return false;
		}
		root = ancestor;
	}
	if (root->inline_count >= PDC_INLINE_MAX_CALLS) {
		return false;
	}
	const int argc = inline_call_argc (line);
	if (argc < 0) {
		return false;
	}
	const char *cc = r_anal_function_cc (callee);
	int index;
	// stack arguments would be off by the return address once the call is gone
	for (index = 0; index < argc; index++) {
		RAnalCCArgSlot slot;
		if (!cc || !r_anal_cc_argslot (core->anal, cc, index, argc, false, &slot) || !slot.reg) {
			return false;
		}
	}
	char *prefix = r_str_newf ("%s_0x%08" PFMT64x,
		state->inline_prefix? state->inline_prefix: "inline", addr);
	root->inline_count++;
	const ut64 saved_addr = core->addr;
	r_core_seek (core, callee->addr, true);
	char *code = NULL;
	bool ok = pdc_decompile_function (core, "o", state, prefix, &code);
	r_core_seek (core, saved_addr, true);
	if (!ok || R_STR_ISEMPTY (code)) {
		free (prefix);
		free (code);
		return false;
	}
	RList *lines = r_str_split_list (code, "\n", 0);
	if (!lines) {
		free (prefix);
		free (code);
		return false;
	}
	print_insn_line (state, addr, indent, "{ // inline %s", callee->name);
	// the caller already loaded the argument registers before the call
	const char *retreg = cc? r_anal_cc_ret (core->anal, cc, 0): NULL;
	retreg = retreg? pseudo_arg_name (core->anal, retreg): state->r0;
	const int call_indent = indent + tc_depth (state, addr);
	RListIter *iter, *last = NULL;
	const char *row;
	ut64 at;
	r_list_foreach (lines, iter, row) {
		if (inline_body (core, row, &at)) {
			last = iter;
		}
	}
	bool jumps = false;
	r_list_foreach (lines, iter, row) {
		const char *body = inline_body (core, row, &at);
		if (!body) {
			continue;
		}
		char *rendered = inline_line (core->anal->reg, body, prefix, retreg, iter == last, &jumps);
		if (R_STR_ISNOTEMPTY (r_str_trim_head_ro (rendered))) {
			print_insn_line (state, at, call_indent - tc_depth (state, at), "%s", rendered);
		}
		free (rendered);
	}
	if (jumps) {
		print_line (state, addr, indent + 1, "%s_end:;", prefix);
	}
	print_line (state, addr, indent, "}");
	state->last_addr = addr;
	r_list_free (lines);
	free (prefix);
	free (code);
	return true;
}

R_IPI bool pdc_decompile(RCore *core, const char *input) {
	return pdc_decompile_function (core, input, NULL, NULL, NULL);
}
