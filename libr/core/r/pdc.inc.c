/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_CORE_CMD_PDC_INC_C
#define R_CORE_CMD_PDC_INC_C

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
	ut64 from;
	ut64 addr;
	size_t line;
} PdcTarget;

static PdcTarget pdc_target(RCore *core, RAnalFunction *fcn, ut64 addr) {
	RAnalBlock *bb = r_anal_bb_from_offset (core->anal, addr);
	const ut64 from = bb && r_list_contains (bb->fcns, fcn)? bb->addr: UT64_MAX;
	return (PdcTarget) { from, addr, SZT_MAX };
}

// Keep the closest preceding statement in the same basic block.
static void pdc_track(PdcTarget *target, ut64 addr, size_t line) {
	if (addr >= target->from && addr <= target->addr) {
		target->line = line;
		target->from = addr + 1;
	}
}

typedef struct {
	PdcTarget seek;
	PdcTarget pc;
	bool visual;
	bool color;
} PdcView;

static bool pdc_print_lines(RCore *core, PdcView view, char *text, RVecCodeMetaOffset *offsets) {
	size_t count = 0;
	size_t *lines = r_str_split_lines (text, &count);
	if (count && !text[lines[count - 1]]) {
		count--;
	}
	bool mapped = false;
	bool space = false;
	size_t i;
	for (i = 0; i < count; i++) {
		ut64 addr = UT64_MAX;
		if (offsets) {
			const ut64 *at = RVecCodeMetaOffset_at (offsets, i);
			addr = at? *at: UT64_MAX;
		} else {
			// Keep the backend's syntax colors and indentation after the offset column.
			const char *line = text + lines[i];
			const char *bar = strchr (line, '|');
			if (!bar) {
				continue;
			}
			const char *hex = strstr (line, "0x");
			if (hex && hex < bar && IS_HEXCHAR (hex[2])) {
				addr = strtoull (hex, NULL, 16);
			}
			if (!i) {
				space = bar[1] == ' ';
			}
			if (!view.visual) {
				lines[i] = bar + 1 - text + (space && bar[1] == ' ');
			}
		}
		if (addr != UT64_MAX) {
			mapped = true;
			pdc_track (&view.seek, addr, i);
			pdc_track (&view.pc, addr, i);
		}
	}
	const char *pc_color = view.visual? Color_BGGREEN Color_BLACK: Color_BGRED Color_WHITE;
	const size_t first = view.visual && view.seek.line != SZT_MAX && view.seek.line > 5? view.seek.line - 5: 0;
	for (i = first; mapped && i < count; i++) {
		char *line = text + lines[i];
		if (view.color && (i == view.seek.line || i == view.pc.line)) {
			r_str_ansi_strip (line);
			r_cons_printf (core->cons, "%s%s" Color_RESET "\n", i == view.pc.line? pc_color: Color_BGYELLOW Color_BLACK, line);
		} else {
			r_cons_println (core->cons, line);
		}
	}
	free (lines);
	free (text);
	return mapped;
}

static bool pdc_render(RCore *core, const char *decompiler) {
	PdcView view = {
		.visual = core->vmode && core->visual.printidx == R_CORE_VISUAL_MODE_DC,
		.color = r_config_get_i (core->config, "scr.color") > 0,
		.pc = { .from = UT64_MAX, .line = SZT_MAX }
	};
	if (!view.visual && !view.color) {
		return false;
	}
	// cmd.pdc also accepts arbitrary commands. Only append modes to decompilers and aliases.
	const bool builtin = !strcmp (decompiler, "pd:c");
	if (!builtin) {
		RConfigNode *node = r_config_node_get (core->config, "cmd.pdc");
		const bool alias = *decompiler == '$' && !strpbrk (decompiler, " \t;!");
		if (!alias && !r_list_find (node->options, decompiler, (RListComparator)strcmp)) {
			return false;
		}
	}
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
	if (!fcn) {
		return view.visual && !r_core_cmd0 (core, "pd $r");
	}
	view.seek = pdc_target (core, fcn, core->addr);
	if (view.color) {
		ut64 addr = core->visual.oldpc;
		if (!core->vmode) {
			addr = r_config_get_b (core->config, "cfg.debug")? r_debug_reg_get (core->dbg, "PC"): r_reg_getv (core->anal->reg, "PC");
		}
		view.pc = addr == core->addr? view.seek: pdc_target (core, fcn, addr);
	}
	char *text;
	if (!builtin) {
		text = r_core_cmd_strf (core, "%so @e:cmd.bbgraph=,log.quiet=true", decompiler);
		if (pdc_print_lines (core, view, text, NULL)) {
			return true;
		}
	}
	char *output = r_core_cmd_strf (core, "%s%s @e:cmd.bbgraph=,log.quiet=true", decompiler, pdc_mode (decompiler, "j"));
	RCodeMeta *code = pdc_annotated (output);
	if (!code) {
		return false;
	}
	RVecCodeMetaOffset *offsets = r_codemeta_line_offsets (code);
	if (!offsets) {
		r_codemeta_free (code);
		return false;
	}
	if (view.visual) {
		text = r_codemeta_print2 (code, offsets, core->anal);
	} else {
		RConsCodeColors colors = r_cons_codecolors (core->cons);
		text = r_print_code_tocolor (code->code, &colors);
	}
	r_codemeta_free (code);
	const bool printed = pdc_print_lines (core, view, text, offsets);
	RVecCodeMetaOffset_free (offsets);
	if (printed && builtin && !view.visual) {
		r_cons_newline (core->cons);
	}
	return printed;
}

static bool pdc_run(RCore *core, const char *decompiler, const char *rest) {
	if (!*rest && pdc_render (core, decompiler)) {
		return true;
	}
	return !r_core_cmdf (core, "%s%s", decompiler, pdc_mode (decompiler, rest));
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
