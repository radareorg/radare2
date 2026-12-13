/* radare - LGPL - Copyright 2015-2026 - pancake, phix33 */

#include <r_core.h>

typedef struct pdc_view_cache_t PdcViewCache;

R_IPI bool pdc_decompile(RCore *core, const char *input, PdcViewCache *cache);
R_IPI PdcViewCache *pdc_view_cache_new(void);
R_IPI void pdc_view_cache_free(PdcViewCache *cache);

static RCoreHelpMessage help_msg_pdc = {
	"Usage: pd:c[acjlot*]", "", "experimental, unreliable and hacky pseudo-decompiler",
	"pd:c", "", "pseudo decompile function in current offset",
	"pd:c*", "", "emit decompiled lines as CCu comment commands",
	"pd:ca", "", "side by side comparing assembly and pseudo",
	"pd:cc", "", "pseudo-decompile with C helpers around",
	"pd:cd", "", "debugger view: offsets and pseudo scrolled to the seek, program counter in green",
	"pd:cl", "", "linear pseudo-decompilation scrolling across functions",
	"pd:co", "", "show associated offset next to pseudecompiled output",
	"pd:cj", "", "in json format for codemeta annotations (used by frontends like iaito)",
	"pd:cjb", "", "annotated basic block statements without function-wide structuring",
	"pd:ct", "", "dump the structuring region AST (decompiler debug)",
	NULL
};

static ut64 find_nextop(RCore *core, ut64 addr) {
	RAnalOp *op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT);
	size_t opsz = 1;
	if (op && (int)op->size > 0) {
		opsz = op->size;
	} else {
		const int minopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
		if (minopsz > 1) {
			opsz = minopsz;
		}
	}
	r_anal_op_free (op);
	if (UT64_MAX - (ut64)opsz < addr) {
		return UT64_MAX;
	}
	return addr + opsz;
}

// problematic for non-linear functions
// TODO: resort all lines from the decompiler by offset and then use that as guide
static ut64 find_endfunc(RCore *core, ut64 addr) {
	ut64 res = UT64_MAX;
	RList *funcs = r_anal_get_functions_in (core->anal, addr);
	if (funcs) {
		RAnalFunction *f = (RAnalFunction *)r_list_get_n (funcs, 0);
		if (f) {
			res = r_anal_function_max_addr (f);
		}
		r_list_free (funcs);
	}
	return res;
}

static ut64 find_nextfunc(RCore *core, ut64 addr, int range) {
	while (range-- > 0) {
		RAnalFunction *f = r_anal_get_function_at (core->anal, addr);
		if (f) {
			return addr;
		}
		addr = find_nextop (core, addr);
	}
	return UT64_MAX;
}

static void linear_pseudo(RCore *core, const char *arg) {
	RCons *cons = r_core_get_cons (core);
	int rows = (int)r_num_math (core->num, arg);
	int h;
	r_cons_get_size (cons, &h);
	if (rows < 1) {
		rows = h;
	}
	char *offpos = NULL;
	int lines = 0;
	RStrBuf *sb = r_strbuf_new ("");
	ut64 nextaddr = UT64_MAX;
	ut64 initial_addr = core->addr;
	ut64 addr = initial_addr;
repeat:;
	offpos = NULL;
	char *cur = r_core_cmd_str (core, "pd:co");
	if (cur) {
		// we have a function, but we need to find the
		// current offset inside the output of the decompiler
		int retries = 10;
	repeat_inside:;
		char *off = r_str_newf ("0x%08" PFMT64x, addr);
		offpos = strstr (cur, off);
		if (!offpos) {
			addr = find_nextop (core, addr);
			if (retries > 0) {
				retries--;
				free (off);
				off = r_str_newf ("0x%08" PFMT64x, addr);
				goto repeat_inside;
			}
			R_FREE (cur);
		}
		R_FREE (off);
	}
	if (offpos) {
		while (offpos > cur) {
			if (*offpos == '\n') {
				offpos++;
				break;
			}
			offpos--;
		}
		r_strbuf_append (sb, offpos);
		lines += r_str_char_count (offpos, '\n');
		ut64 eof = find_endfunc (core, addr);
		if (eof != UT64_MAX) {
			nextaddr = find_nextop (core, eof);
		}
	} else {
		nextaddr = addr;
	}
	free (cur);
	cur = NULL;
	ut64 nextfunc = find_nextfunc (core, nextaddr, 128);
	if (lines < rows) {
#undef ATSTR
#define ATSTR "@e:asm.lines=0@e:asm.pseudo=true@e:asm.bytes=0@e:emu.str=true"
		if (nextfunc == UT64_MAX) {
			char *res = r_core_cmd_strf (core, "pd %d @0x%08" PFMT64x ATSTR, rows - lines, addr);
			r_strbuf_append (sb, res);
			free (res);
		} else {
			char *res = r_core_cmd_strf (core, "pD %" PFMT64d " @0x%08" PFMT64x ATSTR, nextfunc - addr, addr);
			r_strbuf_append (sb, res);
			lines += r_str_char_count (res, '\n');
			free (res);
			addr = nextfunc;
			r_core_seek (core, nextfunc, true);
			goto repeat;
		}
#undef ATSTR
	}
	char *s = r_strbuf_drain (sb);
	r_cons_print (cons, s);
	free (s);
	r_core_seek (core, initial_addr, true);
}

static RCmdResult pseudo_help(RCmdContext *ctx) {
	const size_t length = r_strs_len (ctx->subcmd) - 1;
	if (length && length < ST32_MAX) {
		char *subhelp = r_str_newf ("pd:c%.*s", (int)length, ctx->subcmd.a);
		const int matches = subhelp? r_cons_cmd_help_match (ctx->cons, help_msg_pdc, subhelp, 0, true): 0;
		free (subhelp);
		if (matches > 0) {
			return (RCmdResult) { 0 };
		}
	}
	r_cons_cmd_help (ctx->cons, help_msg_pdc);
	return (RCmdResult) { 0 };
}

static RCmdResult pseudo_callback(RCmdContext *ctx) {
	RCore *core = ctx->user;
	if (r_cmdctx_help (ctx)) {
		return pseudo_help (ctx);
	}
	const char *tail = ctx->subcmd.a;
	if (r_strs_lastch (ctx->subcmd) == 'l') {
		linear_pseudo (core, tail + 1);
		return (RCmdResult) { 0 };
	}
	RCorePluginSession *cps = ctx->handler_user;
	const bool ok = pdc_decompile (core, tail, cps->data);
	return (RCmdResult) { .status = ok? 0: 1 };
}

static bool plugin_init(RCorePluginSession *cps) {
	RCore *core = cps->core;
	RConfig *cfg = core->config;
	r_config_lock (cfg, false);
	RConfigNode *node = r_config_set_b (cfg, "pdc.structured", true);
	r_config_node_desc (node, "emit structured if/else instead of goto in pdc");
	node = r_config_set_b (cfg, "pdc.trycatch", true);
	r_config_node_desc (node, "render the exception regions of the bin as try/catch blocks");
	node = r_config_set_b (cfg, "pdc.optimize", true);
	r_config_node_desc (node, "simplify register expressions and remove dead assignments in pdc");
	node = r_config_set_b (cfg, "pdc.inline", false);
	r_config_node_desc (node, "expand calls to functions marked inline in pdc");
	node = r_config_set_b (cfg, "pdc.highlight", true);
	r_config_node_desc (node, "highlight the lines of the current seek (yellow) and program counter (red) in pdc");
	node = r_config_set_b (cfg, "pdc.linenum", false);
	r_config_node_desc (node, "show line numbers in pdc, like vi's set number");
	r_config_lock (cfg, true);
	cps->data = pdc_view_cache_new ();
	return true;
}

static bool plugin_fini(RCorePluginSession *cps) {
	R_RETURN_VAL_IF_FAIL (cps && cps->core, false);
	RCore *core = cps->core;
	pdc_view_cache_free (cps->data);
	cps->data = NULL;
	// r_core_fini frees the config before it unloads the core plugins
	if (core->config) {
		r_config_rm (core->config, "pdc.structured");
		r_config_rm (core->config, "pdc.trycatch");
		r_config_rm (core->config, "pdc.optimize");
		r_config_rm (core->config, "pdc.inline");
		r_config_rm (core->config, "pdc.highlight");
		r_config_rm (core->config, "pdc.linenum");
	}
	return true;
}

RCorePlugin r_core_plugin_pseudo = {
	.meta = {
		.name = "pseudo",
		.desc = "pd:c pseudo decompiler",
		.license = "LGPL-3.0-only",
		.author = "pancake",
	},
	.init = plugin_init,
	.fini = plugin_fini,
	.command = "pd:c",
	.call_ctx = pseudo_callback,
};

#ifndef R2_PLUGIN_INCORE
RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_CORE,
	.data = &r_core_plugin_pseudo,
	.version = R2_VERSION
};
#endif
