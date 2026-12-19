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

static char *pdc_source(RCore *core, const char *cmd) {
	char *text = r_core_cmd_strf (core, "%so @e:cmd.bbgraph=,log.quiet=true", cmd);
	if (text && strchr (text, '|')) {
		return text;
	}
	free (text);
	// Some backends only expose offsets through their annotations.
	RCodeMeta *code = pdc_annotated (r_core_cmd_strf (core, "%s%s @e:cmd.bbgraph=,log.quiet=true", cmd, pdc_mode (cmd, "j")));
	if (!code) {
		return NULL;
	}
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	text = r_codemeta_print2 (code, offsets, core->anal);
	RVecCodeMetaOffset_free (offsets);
	r_codemeta_free (code);
	return text;
}

static bool pdc_render(RCore *core, const char *cmd, RAnalFunction *fcn, bool visual) {
	const int color = r_config_get_i (core->config, "scr.color");
	const bool debug = r_config_get_b (core->config, "cfg.debug");
	const bool highlight = color && (core->vmode || debug || r_config_get_b (core->config, "pdc.highlight"));
	if (!visual && !highlight) {
		return false;
	}
	PdcTarget seek = pdc_target (core, fcn, core->addr);
	ut64 pc_addr = core->visual.oldpc;
	if (!core->vmode) {
		pc_addr = debug? r_debug_reg_get (core->dbg, "PC"): r_reg_getv (core->anal->reg, "PC");
	}
	PdcTarget pc = pc_addr == core->addr? seek: pdc_target (core, fcn, pc_addr);
	RCorePriv *priv = core->priv;
	char *key = visual? r_str_newf ("%s:%d:%"PFMT64x":%s", cmd, color, fcn->addr, fcn->name): NULL;
	const bool cached = key && priv->pdc_text && !strcmp (key, priv->pdc_key);
	char *text = cached? strdup (priv->pdc_text): pdc_source (core, cmd);
	if (key && !cached) {
		free (priv->pdc_key);
		free (priv->pdc_text);
		priv->pdc_key = key;
		priv->pdc_text = text? strdup (text): NULL;
	} else {
		free (key);
	}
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
			pdc_track (&seek, addr, i, fcn->addr);
			pdc_track (&pc, addr, i, fcn->addr);
		}
	}
	const char *pc_color = visual? Color_BGGREEN Color_BLACK: Color_BGRED Color_WHITE;
	const size_t first = visual && seek.line != SZT_MAX && seek.line > 5? seek.line - 5: 0;
	for (i = first; mapped && i < count; i++) {
		char *line = text + lines[i];
		if (highlight && (i == seek.line || i == pc.line)) {
			r_str_ansi_strip (line);
			r_cons_printf (core->cons, "%s%s" Color_RESET "\n", i == pc.line? pc_color: Color_BGYELLOW Color_BLACK, line);
		} else {
			r_cons_println (core->cons, line);
		}
	}
	free (lines);
	free (text);
	return mapped;
}

static bool pdc_run(RCore *core, const char *cmd, const char *rest) {
	if (*rest) {
		return !r_core_cmdf (core, "%s%s", cmd, pdc_mode (cmd, rest));
	}
	const bool builtin = !strcmp (cmd, "pd:c");
	const bool alias = *cmd == '$' && !strpbrk (cmd, " \t;!");
	RConfigNode *node = r_config_node_get (core->config, "cmd.pdc");
	const bool plugin = r_str_startswith (cmd, "pd:") && isalpha ((ut8)cmd[3]) && !cmd[4];
	if (!plugin && !alias && !r_list_find (node->options, cmd, (RListComparator)strcmp)) {
		return !r_core_cmd0 (core, cmd);
	}
	const bool visual = core->vmode && visual_is_pdc (&core->visual);
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
	if (!fcn) {
		return !r_core_cmd0 (core, visual || (!builtin && !alias)? "pd $r": cmd);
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
