/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_CORE_CMD_PDC_INC_C
#define R_CORE_CMD_PDC_INC_C

#include "../visual_modes.h"

static void pdc_block_free(HtUPKv *kv) {
	r_strbuf_free (kv->value);
}

static const char *pdc_mode(const char *decompiler, const char *mode) {
	return !strcmp (decompiler, "pdd") && !strcmp (mode, "j")? "A": mode;
}

static RCodeMeta *pdc_annotated(char *output) {
	RJson *json = output && *r_str_trim_head_ro (output) == '{'? r_json_parsedup (output): NULL;
	free (output);
	const char *text = json && json->type == R_JSON_OBJECT? r_json_get_str (json, "code"): NULL;
	const RJson *annotations = text? r_json_get (json, "annotations"): NULL;
	if (!annotations || annotations->type != R_JSON_ARRAY) {
		r_json_free (json);
		return NULL;
	}
	RCodeMeta *code = r_codemeta_new (text);
	const size_t length = strlen (text);
	const RJson *annotation;
	for (annotation = annotations->children.first; annotation; annotation = annotation->next) {
		if (annotation->type != R_JSON_OBJECT || !r_str_eq (r_json_get_str (annotation, "type"), "offset")) {
			continue;
		}
		const RJson *start = r_json_get (annotation, "start");
		const RJson *end = r_json_get (annotation, "end");
		const RJson *offset = r_json_get (annotation, "offset");
		if (!start || !end || !offset || start->type != R_JSON_INTEGER || end->type != R_JSON_INTEGER
				|| start->num.u_value >= end->num.u_value || end->num.u_value > length) {
			continue;
		}
		ut64 addr;
		if (offset->type == R_JSON_INTEGER) {
			addr = offset->num.u_value;
		} else if (offset->type == R_JSON_STRING && r_str_isnumber (offset->str_value) && *offset->str_value != '-') {
			// r2dec emits decimal addresses as strings.
			addr = strtoull (offset->str_value, NULL, 10);
		} else {
			continue;
		}
		RCodeMetaItem item = { .start = start->num.u_value, .end = end->num.u_value,
			.type = R_CODEMETA_TYPE_OFFSET, .offset.offset = addr };
		r_codemeta_add_item (code, &item);
	}
	r_json_free (json);
	return code;
}

R_IPI HtUP *r_core_pdc_blocks(RCore *core, RAnalFunction *fcn) {
	char *output = r_core_cmd_strf (core, "pdcjb @e:cmd.bbgraph= @ 0x%"PFMT64x, fcn->addr);
	RCodeMeta *code = pdc_annotated (output);
	if (!code) {
		R_LOG_ERROR ("Decompiler did not produce annotated code");
		return NULL;
	}
	HtUP *bodies = ht_up_new (NULL, pdc_block_free, NULL);
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	if (bodies && offsets) {
		char *line = code->code;
		ut64 *offset;
		R_VEC_FOREACH (offsets, offset) {
			char *end = strchr (line, '\n');
			size_t size = end? end + 1 - line: strlen (line);
			RAnalBlock *bb = r_anal_function_bbget_in (core->anal, fcn, *offset);
			if (bb) {
				RStrBuf *body = ht_up_find (bodies, bb->addr, NULL);
				if (!body) {
					body = r_strbuf_new (NULL);
					if (!ht_up_insert (bodies, bb->addr, body)) {
						r_strbuf_free (body);
						body = NULL;
					}
				}
				if (body) {
					r_strbuf_append_n (body, line, size);
				}
			}
			line += size;
		}
	}
	RVecCodeMetaOffset_free (offsets);
	r_codemeta_free (code);
	return bodies;
}

typedef struct {
	RInterval block;
	ut64 addr;
	ut64 best;
	size_t line;
} PdcTarget;

static PdcTarget pdc_target(RCore *core, RAnalFunction *fcn, ut64 addr) {
	RAnalBlock *bb = r_anal_bb_from_offset (core->anal, addr);
	RInterval block = {0};
	if (bb && r_list_contains (bb->fcns, fcn)) {
		block = (RInterval) { bb->addr, bb->size };
	}
	return (PdcTarget) { block, addr, UT64_MAX, SZT_MAX };
}

// Only replace a repeated offset at the entry, where the signature precedes the body.
static void pdc_track(PdcTarget *t, ut64 addr, size_t line, ut64 entry) {
	if (!r_itv_contain (t->block, addr) || (addr == t->best && addr != entry)) {
		return;
	}
	if (t->best > t->addr? addr < t->best: addr >= t->best && addr <= t->addr) {
		t->best = addr;
		t->line = line;
	}
}

static char *pdc_source(RCore *core, const char *cmd, ut64 addr) {
	char *text = r_core_cmd_strf (core, "%so @e:cmd.bbgraph=,log.quiet=true @ 0x%"PFMT64x, cmd, addr);
	if (text && strchr (text, '|')) {
		return text;
	}
	free (text);
	// Some backends only expose offsets through their annotations.
	RCodeMeta *code = pdc_annotated (r_core_cmd_strf (core, "%s%s @e:cmd.bbgraph=,log.quiet=true @ 0x%"PFMT64x, cmd, pdc_mode (cmd, "j"), addr));
	if (!code) {
		return NULL;
	}
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	text = r_codemeta_print2 (code, offsets, core->anal);
	RVecCodeMetaOffset_free (offsets);
	r_codemeta_free (code);
	return text;
}

static void pdc_cache_free(HtPPKv *kv) {
	free (kv->key);
	free (kv->value);
}

static char *pdc_cached_source(RCore *core, const char *cmd, RAnalFunction *fcn, int color) {
	RCorePriv *priv = core->priv;
	char *key = r_str_newf ("%s:%d:%"PFMT64x":%s", cmd, color, fcn->addr, fcn->name);
	const char *cached = key && priv->pdc_cache? ht_pp_find (priv->pdc_cache, key, NULL): NULL;
	if (cached) {
		free (key);
		return strdup (cached);
	}
	char *text = pdc_source (core, cmd, fcn->addr);
	if (key && text) {
		if (priv->pdc_cache && priv->pdc_cache->count >= 64) {
			visual_pdc_clear (core);
		}
		if (!priv->pdc_cache) {
			priv->pdc_cache = ht_pp_new (NULL, pdc_cache_free, NULL);
		}
		if (priv->pdc_cache && ht_pp_insert (priv->pdc_cache, key, text)) {
			text = strdup (text);
		}
	}
	free (key);
	return text;
}

typedef struct {
	char *text;
	size_t *lines;
	size_t count;
	size_t seek;
	size_t pc;
	ut64 end;
} PdcLines;

static PdcLines pdc_lines(RCore *core, const char *cmd, RAnalFunction *fcn, ut64 addr, ut64 pc_addr, bool visual, int color) {
	if (!fcn) {
		RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_DISASM);
		char *line = r_str_newf (" 0x%08"PFMT64x" | %s", addr, op && op->mnemonic? op->mnemonic: "invalid");
		ut64 end = addr + (op && op->size > 0? op->size: 1);
		r_anal_op_free (op);
		return (PdcLines) { line, NULL, line? 1: 0, addr == core->addr? 0: SZT_MAX, addr == pc_addr? 0: SZT_MAX, end };
	}
	PdcTarget seek = pdc_target (core, fcn, core->addr);
	PdcTarget pc = pc_addr == core->addr? seek: pdc_target (core, fcn, pc_addr);
	const ut64 entry = fcn->addr;
	const ut64 end = visual? r_anal_function_max_addr (fcn): 0;
	char *text = visual? pdc_cached_source (core, cmd, fcn, color): pdc_source (core, cmd, core->addr);
	size_t count = 0;
	size_t *lines = r_str_split_lines (text, &count);
	if (count && !text[lines[count - 1]]) {
		count--;
	}
	bool space = false;
	// pd:co repeats the entry address on the calling convention and signature.
	const size_t header = count && !strcmp (cmd, "pd:c")? (strstr (text, "// callconv:")? 2: 1): 0;
	bool mapped = false;
	size_t i;
	for (i = 0; i < count; i++) {
		const char *line = text + lines[i];
		const char *bar = strchr (line, '|');
		if (!bar) {
			continue;
		}
		if (!i) {
			space = bar[1] == ' ';
		}
		if (!visual) {
			lines[i] = bar + 1 - text + (space && bar[1] == ' ');
		}
		const char *hex = r_str_nstr (line, "0x", bar - line);
		if (i >= header && hex && IS_HEXCHAR (hex[2])) {
			const ut64 addr = strtoull (hex, NULL, 16);
			mapped = true;
			pdc_track (&seek, addr, i, entry);
			pdc_track (&pc, addr, i, entry);
		}
	}
	return (PdcLines) { text, lines, mapped? count: 0, seek.line, pc.line, end };
}

static void pdc_print_lines(RCore *core, PdcLines *src, size_t first, size_t limit, bool visual, bool highlight) {
	const char *pc_color = visual? Color_BGGREEN Color_BLACK: Color_BGRED Color_WHITE;
	size_t i;
	for (i = first; i < src->count && i - first < limit; i++) {
		char *line = src->text + (src->lines? src->lines[i]: 0);
		if (highlight && (i == src->seek || i == src->pc)) {
			r_str_ansi_strip (line);
			r_cons_printf (core->cons, "%s%s" Color_RESET "\n", i == src->pc? pc_color: Color_BGYELLOW Color_BLACK, line);
		} else {
			r_cons_println (core->cons, line);
		}
	}
	free (src->lines);
	free (src->text);
}

static bool pdc_render(RCore *core, const char *cmd, RAnalFunction *fcn, bool visual) {
	const int color = r_config_get_i (core->config, "scr.color");
	const bool debug = r_config_get_b (core->config, "cfg.debug");
	const bool highlight = color && (core->vmode || debug || r_config_get_b (core->config, "pdc.highlight"));
	if (!visual && !highlight) {
		return false;
	}
	ut64 pc_addr = core->visual.oldpc;
	RCorePriv *priv = core->priv;
	if (!core->vmode || priv->panel_pdc_rows) {
		pc_addr = debug? r_debug_reg_get (core->dbg, "PC"): r_reg_getv (core->anal->reg, "PC");
	}
	ut64 start = visual && fcn? r_anal_function_min_addr (fcn): core->addr;
	PdcLines current = pdc_lines (core, cmd, fcn, core->addr, pc_addr, visual, color);
	if (!visual || !current.count) {
		pdc_print_lines (core, &current, 0, current.count, visual, highlight);
		return current.count != 0;
	}
	int height = priv->panel_pdc_rows;
	if (!height) {
		r_cons_get_size (core->cons, &height);
	}
	size_t rows = R_MAX (height, 1);
	PdcLines previous[5];
	size_t context = R_MIN (R_ARRAY_SIZE (previous), rows - 1);
	size_t first = current.seek != SZT_MAX && current.seek > context? current.seek - context: 0;
	size_t needed = current.seek < context? context - current.seek: 0;
	size_t n = 0, skip = 0;
	while (needed && start && !r_cons_is_breaked (core->cons)) {
		ut64 addr = r_core_prevop_addr_force (core, start, 1);
		if (addr >= start || !r_io_is_valid_offset (core->io, addr, 0)) {
			break;
		}
		RAnalFunction *prev = r_anal_get_fcn_in (core->anal, addr, 0);
		start = prev? r_anal_function_min_addr (prev): addr;
		PdcLines part = pdc_lines (core, cmd, prev, addr, pc_addr, true, color);
		if (!part.count) {
			pdc_print_lines (core, &part, 0, 0, true, highlight);
			break;
		}
		previous[n++] = part;
		size_t take = R_MIN (part.count, needed);
		skip = part.count - take;
		needed -= take;
		rows -= take;
	}
	while (n) {
		PdcLines *part = &previous[--n];
		pdc_print_lines (core, part, skip, part->count, true, highlight);
		skip = 0;
	}
	pdc_print_lines (core, &current, first, rows, true, highlight);
	rows -= R_MIN (rows, current.count - first);
	ut64 addr = current.end;
	while (rows && addr > core->addr && r_io_is_valid_offset (core->io, addr, 0) && !r_cons_is_breaked (core->cons)) {
		RAnalFunction *next = r_anal_get_fcn_in (core->anal, addr, 0);
		PdcLines part = pdc_lines (core, cmd, next, addr, pc_addr, true, color);
		pdc_print_lines (core, &part, 0, rows, true, highlight);
		if (!part.count || part.end <= addr) {
			break;
		}
		rows -= R_MIN (rows, part.count);
		addr = part.end;
	}
	return true;
}

static bool pdc_run(RCore *core, const char *cmd, const char *rest) {
	RCorePriv *priv = core->priv;
	const bool linear_panel = priv->panel_pdc_rows && !strcmp (rest, "l");
	if (*rest && !linear_panel) {
		return !r_core_cmdf (core, "%s%s", cmd, pdc_mode (cmd, rest));
	}
	const bool builtin = !strcmp (cmd, "pd:c");
	const bool alias = *cmd == '$' && !strpbrk (cmd, " \t;!");
	RConfigNode *node = r_config_node_get (core->config, "cmd.pdc");
	const bool plugin = r_str_startswith (cmd, "pd:") && isalpha ((ut8)cmd[3]) && !cmd[4];
	if (!plugin && !alias && !r_list_find (node->options, cmd, (RListComparator)strcmp)) {
		return !r_core_cmd0 (core, cmd);
	}
	const bool visual = core->vmode && (linear_panel || (!priv->panel_cursor && visual_is_pdc (&core->visual)));
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
	if (!fcn && !visual) {
		return !r_core_cmd0 (core, !builtin && !alias? "pd $r": cmd);
	}
	if (pdc_render (core, cmd, fcn, visual)) {
		return true;
	}
	size_t before, after;
	r_cons_get_buffer (core->cons, &before);
	const bool ok = !r_core_cmd0 (core, cmd);
	const char *out = r_cons_get_buffer (core->cons, &after);
	if (after == before || (after > before && !*r_str_trim_head_ro (out + before))) {
		r_cons_drop (core->cons, after - before);
		return !r_core_cmd0 (core, "pd $r");
	}
	return ok;
}

static RCmdResult pdc_router_callback(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *rest = ctx->subcmd.a;
	const char *configured = r_str_trim_head_ro (r_config_get (core->config, "cmd.pdc"));
	if (r_cmd_handler_is_recursive ()) {
		return (RCmdResult) { .status = r_core_cmdf (core, "pd:c%s", rest) != 0 };
	}
	if (R_STR_ISEMPTY (configured) || R_STR_CMP_ANY (configured, "pdc", "pd:c")) {
		return (RCmdResult) { .status = !pdc_run (core, "pd:c", rest) };
	}
	if (!strcmp (rest, "jb")) {
		rest = "j";
	}
	char *decompiler = strdup (configured);
	RConfigHold *hc = r_config_hold_new (core->config);
	r_config_hold (hc, "asm.addr.relto", "asm.addr.base", NULL);
	r_config_set (core->config, "asm.addr.relto", "");
	r_config_set_i (core->config, "asm.addr.base", 16);
	if (strstr (decompiler, "!*") || strstr (decompiler, "#!")) {
		if (!strcmp (rest, "*")) {
			rest = " -r2";
		} else if (!strcmp (rest, "=")) {
			rest = " -a";
		}
	}
	const bool failed = !pdc_run (core, decompiler, rest);
	r_config_hold_restore (hc);
	r_config_hold_free (hc);
	free (decompiler);
	return (RCmdResult) { .status = failed };
}

static RCmdResult pdc_block_callback(RCmdContext *ctx) {
	RCore *core = ctx->user;
	if (r_cmdctx_help (ctx)) {
		r_cons_println (core->cons, "Usage: pdcb\nDecompile the current basic block using cmd.pdc (without importing comments)");
		return (RCmdResult) { 0 };
	}
	if (!r_strs_empty (ctx->subcmd) || r_cmdctx_argc (ctx)) {
		return (RCmdResult) { .status = 1 };
	}
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
	RAnalBlock *bb = fcn? r_anal_function_bbget_in (core->anal, fcn, core->addr): NULL;
	if (!bb) {
		R_LOG_ERROR ("No basic block at 0x%"PFMT64x, core->addr);
		return (RCmdResult) { .status = 1 };
	}
	HtUP *blocks = r_core_pdc_blocks (core, fcn);
	if (!blocks) {
		return (RCmdResult) { .status = 1 };
	}
	RStrBuf *body = ht_up_find (blocks, bb->addr, NULL);
	if (body) {
		r_cons_print (core->cons, r_strbuf_get (body));
	}
	ht_up_free (blocks);
	return (RCmdResult) { 0 };
}

static bool r_core_cmd_pdc_init(RCmd *cmd) {
	return r_cmd_register (cmd, "pdc", pdc_router_callback, NULL)
		&& r_cmd_register (cmd, "pdcb", pdc_block_callback, NULL);
}

#endif
