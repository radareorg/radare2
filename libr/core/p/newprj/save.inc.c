/* radare - MIT - Copyright 2024-2026 - pancake */

#define R_LOG_ORIGIN "prj"

#include "newprj.h"

static ut64 rprj_le32_reserve(RBuffer *b) {
	const ut64 at = r_buf_at (b);
	rprj_write_le32 (b, 0);
	return at;
}

static void rprj_le32_patch(RBuffer *b, ut64 at, ut32 v) {
	ut8 buf[4];
	r_write_le32 (buf, v);
	r_buf_write_at (b, at, buf, sizeof (buf));
}

static bool flag_foreach_cb(RFlagItem *fi, void *user) {
	RPrjCursor *cur = user;
	R2ProjectAddr addr = rprj_mod_addr (cur, fi->addr);
	const ut32 space_idx = fi->space? fi->space->privtag: UT32_MAX;
	const RFlagItemMeta *fim = r_flag_get_meta (cur->core->flags, fi->id);
	const char *rn = (fi->realname && fi->realname != fi->name
			&& strcmp (fi->realname, fi->name))? fi->realname: NULL;
	const char *rw = (R_STR_ISNOTEMPTY (fi->rawname)
			&& strcmp (fi->rawname, fi->name)
			&& (!rn || strcmp (fi->rawname, rn)))? fi->rawname: NULL;
	const char *strings[] = {
		rn, rw, fim? fim->type: NULL, fim? fim->color: NULL,
		fim? fim->comment: NULL, fim? fim->alias: NULL
	};
	ut8 record[RPRJ_FLAG_SIZE + (1 + R_ARRAY_SIZE (strings)) * sizeof (ut32)];
	ut8 *tail = record + RPRJ_FLAG_SIZE;
	ut8 extras = fi->demangled? RPRJ_FLAG_DEMANGLED: 0;
	if (space_idx != UT32_MAX) {
		extras |= RPRJ_FLAG_SPACE;
		r_write_le32 (tail, space_idx);
		tail += sizeof (ut32);
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (strings); i++) {
		if (R_STR_ISNOTEMPTY (strings[i])) {
			extras |= RPRJ_FLAG_REALNAME << i;
			r_write_le32 (tail, rprj_st_append (cur->st, strings[i]));
			tail += sizeof (ut32);
		}
	}
	r_write_le32 (record, rprj_st_append (cur->st, fi->name));
	r_write_le32 (record + 4, addr.mod);
	r_write_le64 (record + 8, addr.delta);
	r_write_le32 (record + 16, fi->size);
	record[20] = extras;
	r_buf_write (cur->b, record, tail - record);
	return true;
}

static void rprj_flag_write(RPrjCursor *cur) {
	// Seed the privtags first
	RSpaceIter *sit;
	RSpace *sp;
	r_flag_space_foreach (cur->core->flags, sit, sp) {
		if (sp) {
			sp->privtag = R_STR_ISNOTEMPTY (sp->name)
				? rprj_st_append (cur->st, sp->name)
				: UT32_MAX;
		}
	}
	rprj_write_le32 (cur->b, (ut32)r_flag_count (cur->core->flags, NULL));
	r_flag_foreach (cur->core->flags, flag_foreach_cb, cur);
}

static void rprj_cmnt_write_one(RPrjCursor *cur, RIntervalNode *node, RAnalMetaItem *mi) {
	ut64 va = node->start;
	R2ProjectAddr addr = rprj_mod_addr (cur, va);
	const ut64 size = r_meta_node_size (node);
	R2ProjectComment cmnt = {
		.text = rprj_st_append (cur->st, mi->str),
		.mod = addr.mod,
		.delta = addr.delta,
		.size = size,
	};
	rprj_cmnt_write_record (cur->b, &cmnt);
}

static void rprj_meta_write(RPrjCursor *cur, RAnalMetaType type) {
	RIntervalTreeIter it;
	RAnalMetaItem *item;
	r_interval_tree_foreach (&cur->core->anal->meta, it, item) {
		RIntervalNode *node = r_interval_tree_iter_get (&it);
		if (item->type == type && R_STR_ISNOTEMPTY (item->str)) {
			rprj_cmnt_write_one (cur, node, item);
		}
	}
}

static void rprj_cmnt_write(RPrjCursor *cur) {
	rprj_meta_write (cur, R_META_TYPE_COMMENT);
}

static void rprj_vart_write(RPrjCursor *cur) {
	rprj_meta_write (cur, R_META_TYPE_VARTYPE);
}

static void rprj_fmt_write(RPrjCursor *cur) {
	rprj_meta_write (cur, R_META_TYPE_FORMAT);
}

static const char *rprj_sdb_addr(const char *key, ut64 *addr, const char **suffix) {
	const char *number = NULL;
	if (r_str_startswith (key, "global.inferred.0x") || r_str_startswith (key, "global.semantic.0x")
		|| r_str_startswith (key, "global.layout.0x") || r_str_startswith (key, "global.field.conflict.0x")) {
		number = strstr (key, ".0x");
		if (number) {
			number += 3;
		}
	} else if (r_str_startswith (key, "link.") || r_str_startswith (key, "offset.")
		|| r_str_startswith (key, "calllink.")) {
		number = strchr (key, '.') + 1;
	}
	if (!number || !isxdigit ((ut8)*number)) {
		return NULL;
	}
	char *end;
	errno = 0;
	*addr = strtoull (number, &end, 16);
	if (errno == ERANGE || (*end && *end != '.')) {
		return NULL;
	}
	*suffix = end;
	return number;
}

static bool rprj_type_write_cb(void *user, const char *key, const char *value) {
	RPrjCursor *cur = user;
	ut64 addr;
	const char *suffix;
	if (r_str_startswith (key, "range.") || rprj_sdb_addr (key, &addr, &suffix)) {
		return true;
	}
	rprj_write_le32 (cur->b, rprj_st_append (cur->st, key));
	rprj_write_le32 (cur->b, rprj_st_append (cur->st, value));
	return true;
}

static bool rprj_sdb_addr_write_cb(void *user, const char *key, const char *value) {
	RPrjCursor *cur = user;
	ut64 addr;
	const char *suffix;
	if (rprj_sdb_addr (key, &addr, &suffix)) {
		rprj_write_le32 (cur->b, rprj_st_append (cur->st, key));
		rprj_write_le32 (cur->b, rprj_st_append (cur->st, value));
		rprj_write_project_addr (cur->b, rprj_mod_addr (cur, addr));
	}
	return true;
}

static void rprj_type_write(RPrjCursor *cur) {
	sdb_foreach (cur->core->anal->sdb_types, rprj_type_write_cb, cur);
}

static void rprj_tlnk_write(RPrjCursor *cur) {
	sdb_foreach (cur->core->anal->sdb_types, rprj_sdb_addr_write_cb, cur);
}

static bool rprj_global_write_cb(void *user, const char *key, const char *value) {
	if (r_str_startswith (key, "global.")) {
		return rprj_sdb_addr_write_cb (user, key, value);
	}
	return true;
}

static void rprj_global_write(RPrjCursor *cur) {
	sdb_foreach (cur->core->anal->sdb, rprj_global_write_cb, cur);
}

static void rprj_xref_write_one(RPrjCursor *cur, RAnalRef *ref) {
	R2ProjectAddr from = rprj_mod_addr (cur, ref->at);
	R2ProjectAddr to = rprj_mod_addr (cur, ref->addr);
	rprj_write_project_addr (cur->b, from);
	rprj_write_project_addr (cur->b, to);
	rprj_write_le32 (cur->b, ref->type);
}

static void rprj_xref_write(RPrjCursor *cur) {
	RVecAnalRef *refs = r_anal_refs_get (cur->core->anal, UT64_MAX);
	const ut64 count_at = rprj_le32_reserve (cur->b);
	ut32 count = 0;
	if (refs) {
		RAnalRef *ref;
		R_VEC_FOREACH (refs, ref) {
			rprj_xref_write_one (cur, ref);
			count++;
		}
		RVecAnalRef_free (refs);
	}
	rprj_le32_patch (cur->b, count_at, count);
}

static ut32 rprj_color_index(RVecPrjColor *colors, RColor *color) {
	if (!rprj_color_is_set (color)) {
		return UT32_MAX;
	}
	ut32 idx = 0;
	RColor *it;
	R_VEC_FOREACH (colors, it) {
		if (rprj_color_eq (it, color)) {
			return idx;
		}
		idx++;
	}
	RColor *copy = RVecPrjColor_emplace_back (colors);
	*copy = *color;
	return idx;
}

// Find existing attrs row matching fcn (by content), or intern a new one. Single pass dedup.
static ut32 rprj_fcn_attr_intern(RPrjCursor *cur, RVecPrjFunctionAttr *attrs, RAnalFunction *fcn) {
	const ut32 type = (ut32)fcn->type;
	const ut32 bits = (ut32)fcn->bits;
	const ut32 saved_attrs = fcn->attrs;
	const ut64 stack = (ut64)fcn->maxstack;
	const char *cc = R_STR_ISNOTEMPTY (fcn->callconv)? fcn->callconv: NULL;
	ut32 idx = 0;
	R2ProjectFunctionAttr *it;
	R_VEC_FOREACH (attrs, it) {
		const char *itcc = it->cc != UT32_MAX? rprj_st_get (cur->st, it->cc): NULL;
		if (it->type == type && it->bits == bits && it->attrs == saved_attrs && it->origin == fcn->origin
				&& it->stack == stack
				&& !strcmp (r_str_get (itcc), r_str_get (cc))) {
			return idx;
		}
		idx++;
	}
	R2ProjectFunctionAttr *slot = RVecPrjFunctionAttr_emplace_back (attrs);
	slot->cc = cc? rprj_st_append (cur->st, cc): UT32_MAX;
	slot->type = type;
	slot->bits = bits;
	slot->attrs = saved_attrs;
	slot->origin = fcn->origin;
	slot->stack = stack;
	return idx;
}

static void rprj_function_collect_colors(RVecPrjColor *colors, RAnalFunction *fcn) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		rprj_color_index (colors, &bb->color);
	}
}

static void rprj_var_write_one(RPrjCursor *cur, RAnalVar *var) {
	rprj_write_le32 (cur->b, rprj_st_append (cur->st, var->name));
	rprj_write_le32 (cur->b, rprj_st_append (cur->st, var->type));
	rprj_write_le32 (cur->b, (ut32)var->delta);
	rprj_write_u8 (cur->b, (ut8)var->kind);
	rprj_write_u8 (cur->b, var->isarg? 1: 0);
	rprj_write_u8 (cur->b, 0);
	rprj_write_u8 (cur->b, 0);
}

static void rprj_function_write_one(RPrjCursor *cur, RAnalFunction *fcn, ut32 attr_idx, RVecPrjColor *colors) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	ut32 nbbs = 0;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		nbbs++;
	}
	const ut32 nvars = (ut32)RVecAnalVarPtr_length (&fcn->vars);
	rprj_write_le32 (cur->b, rprj_st_append (cur->st, fcn->name));
	rprj_write_project_addr (cur->b, rprj_mod_addr (cur, fcn->addr));
	rprj_write_le32 (cur->b, attr_idx);
	rprj_write_le32 (cur->b, nbbs);
	rprj_write_le32 (cur->b, nvars);
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		rprj_write_project_addr (cur->b, rprj_mod_addr (cur, bb->addr));
		rprj_write_le64 (cur->b, bb->size);
		rprj_write_project_addr (cur->b, rprj_mod_addr (cur, bb->jump));
		rprj_write_project_addr (cur->b, rprj_mod_addr (cur, bb->fail));
		rprj_write_le32 (cur->b, rprj_color_index (colors, &bb->color));
	}
	RAnalVar **var;
	R_VEC_FOREACH (&fcn->vars, var) {
		rprj_var_write_one (cur, *var);
	}
}

// Function owners are interned already. Store each string once per project.
static ut32 rprj_owner_string(RPrjCursor *cur, HtUU *strings, const char *name) {
	if (!name) {
		return UT32_MAX;
	}
	bool found;
	ut64 key = (ut64)(size_t)name;
	ut32 index = ht_uu_find (strings, key, &found);
	if (!found) {
		index = rprj_st_append (cur->st, name);
		ht_uu_insert (strings, key, index);
	}
	return index;
}

// Older readers skip this optional section and see the same function records.
static void rprj_owners_write(RPrjCursor *cur) {
	HtUU *strings = NULL;
	ut64 at = 0;
	ut32 ordinal = 0;
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (r_anal_get_fcns (cur->core->anal), iter, fcn) {
		if (!fcn || R_STR_ISEMPTY (fcn->name)) {
			continue;
		}
		if (fcn->module || fcn->object) {
			if (!strings) {
				strings = ht_uu_new0 ();
				rprj_entry_begin (cur->b, &at, RPRJ_OWNERS, 1);
			}
			rprj_write_le32 (cur->b, ordinal);
			rprj_write_le32 (cur->b, rprj_owner_string (cur, strings, fcn->module));
			rprj_write_le32 (cur->b, rprj_owner_string (cur, strings, fcn->object));
		}
		ordinal++;
	}
	if (strings) {
		rprj_entry_end (cur->b, at);
		ht_uu_free (strings);
	}
}

static void rprj_function_write(RPrjCursor *cur) {
	RVecPrjColor colors;
	RVecPrjFunctionAttr attrs;
	RVecPrjColor_init (&colors);
	RVecPrjFunctionAttr_init (&attrs);
	RListIter *iter;
	RAnalFunction *fcn;
	RList *fcns = r_anal_get_fcns (cur->core->anal);
	ut32 nfcns = 0;
	r_list_foreach (fcns, iter, fcn) {
		if (fcn && R_STR_ISNOTEMPTY (fcn->name)) {
			nfcns++;
		}
	}
	ut32 *fcn_attr_idx = nfcns? R_NEWS0 (ut32, nfcns): NULL;
	ut32 ai = 0;
	r_list_foreach (fcns, iter, fcn) {
		if (!fcn || R_STR_ISEMPTY (fcn->name)) {
			continue;
		}
		fcn_attr_idx[ai++] = rprj_fcn_attr_intern (cur, &attrs, fcn);
		rprj_function_collect_colors (&colors, fcn);
	}
	rprj_write_le32 (cur->b, (ut32)RVecPrjColor_length (&colors));
	RColor *color;
	R_VEC_FOREACH (&colors, color) {
		rprj_write_color (cur->b, color);
	}
	rprj_write_le32 (cur->b, (ut32)RVecPrjFunctionAttr_length (&attrs));
	R2ProjectFunctionAttr *attr;
	R_VEC_FOREACH (&attrs, attr) {
		rprj_write_le32 (cur->b, attr->cc);
		rprj_write_le32 (cur->b, attr->type);
		rprj_write_le32 (cur->b, attr->bits);
		rprj_write_le32 (cur->b, attr->attrs | ((ut32)attr->origin << 28));
		rprj_write_le64 (cur->b, attr->stack);
	}
	const ut64 count_at = rprj_le32_reserve (cur->b);
	ut32 count = 0;
	ai = 0;
	r_list_foreach (fcns, iter, fcn) {
		if (!fcn || R_STR_ISEMPTY (fcn->name)) {
			continue;
		}
		rprj_function_write_one (cur, fcn, fcn_attr_idx[ai++], &colors);
		count++;
	}
	rprj_le32_patch (cur->b, count_at, count);
	free (fcn_attr_idx);
	RVecPrjFunctionAttr_fini (&attrs);
	RVecPrjColor_fini (&colors);
}

typedef struct {
	RPrjCursor *cur;
} HintsCtx;

static bool rprj_hints_collect_cb(ut64 addr, const RVecAnalAddrHintRecord *records, void *user) {
	HintsCtx *ctx = (HintsCtx*)user;
	RPrjCursor *cur = ctx->cur;
	const RAnalAddrHintRecord *record;
	R_VEC_FOREACH (records, record) {
		ut32 kind = 0;
		ut64 val = 0;
		switch (record->type) {
		case R_ANAL_ADDR_HINT_TYPE_IMMBASE:
			kind = 1;
			val = (ut64)record->immbase;
			break;
		case R_ANAL_ADDR_HINT_TYPE_NEW_BITS:
			kind = 2;
			val = (ut64)record->newbits;
			break;
		default:
			break;
		}
		if (!kind) {
			continue;
		}
		R2ProjectAddr paddr = rprj_mod_addr (cur, addr);
		R2ProjectHint hint = {
			.kind = kind,
			.mod = paddr.mod,
			.delta = paddr.delta,
			.value = val,
		};
		rprj_hint_write (cur->b, &hint);
	}
	return true;
}

static void rprj_hints_write(RPrjCursor *cur) {
	HintsCtx ctx = { cur };
	r_anal_addr_hints_foreach (cur->core->anal, rprj_hints_collect_cb, &ctx);
}

static ut32 rprj_st_append_opt(R2ProjectStringTable *st, const char *s) {
	return R_STR_ISNOTEMPTY (s)? rprj_st_append (st, s): UT32_MAX;
}

static ut32 rprj_breakpoint_flags(const RBreakpointItem *bp) {
	return (bp->trace? RPRJ_BREAKPOINT_TRACE: 0)
		| (bp->enabled? RPRJ_BREAKPOINT_ENABLED: 0);
}

static void rprj_breakpoint_write_one(RPrjCursor *cur, RBreakpointItem *bp) {
	if (bp->internal || bp->swstep) {
		return;
	}
	R2ProjectBreakpoint pbp = {
		.addr = rprj_mod_addr (cur, bp->addr),
		.name = rprj_st_append_opt (cur->st, bp->name),
		.data = rprj_st_append_opt (cur->st, bp->data),
		.cond = rprj_st_append_opt (cur->st, bp->cond),
		.expr = rprj_st_append_opt (cur->st, bp->expr),
		.size = (ut32)bp->size,
		.perm = (ut32)bp->perm,
		.hw = (ut32)bp->hw,
		.flags = rprj_breakpoint_flags (bp),
		.togglehits = (ut32)bp->togglehits,
		.hits = (ut32)bp->hits,
	};
	rprj_breakpoint_write_record (cur->b, &pbp);
}

static void rprj_breakpoint_write(RPrjCursor *cur) {
	if (!cur->core->dbg || !cur->core->dbg->bp) {
		return;
	}
	RBreakpointItem *bp;
	RListIter *iter;
	r_list_foreach (cur->core->dbg->bp->bps, iter, bp) {
		rprj_breakpoint_write_one (cur, bp);
	}
}

static bool rprj_signal_write_cb(void *user, const char *k, const char *v) {
	RPrjCursor *cur = (RPrjCursor *)user;
	if (!r_str_startswith (k, "cfg.")) {
		return true;
	}
	const int signum = atoi (k + 4);
	if (signum < 1) {
		return true;
	}
	const int option = atoi (v);
	R2ProjectSignal sig = {
		.signum = (ut32)signum,
		.option = (ut32)option,
	};
	rprj_signal_write_record (cur->b, &sig);
	return true;
}

static void rprj_signal_write(RPrjCursor *cur) {
	if (cur->core->dbg && cur->core->dbg->sgnls) {
		sdb_foreach (cur->core->dbg->sgnls, rprj_signal_write_cb, cur);
	}
}

static bool rprj_eval_name_is_saveable(const char *name) {
	// TODO this information nust be tied to the config vars and this function must go away soon or late
	static const char *skip_prefixes[] = {
		"dir.",
		"bin.limit", //triggers binreload wtf
		"file.",
		"prj.",
		"scr.",
		"env.",
		"stdin",
		"pdb.",
		"cfg.user",
		"log.",
		"cfg.debug",
		"cfg.prefixdump",
		"cfg.sandbox",
		"cmd.log",
		"dbg.backend",
		"dbg.btalgo",
		"http.",
		"key.",
		NULL,
	};
	int i;
	for (i = 0; skip_prefixes[i]; i++) {
		if (r_str_startswith (name, skip_prefixes[i])) {
			return false;
		}
	}
	return true;
}

static void rprj_eval_write(RPrjCursor *cur) {
	RBuffer *b = cur->b;
	const ut64 count_at = rprj_le32_reserve (b);
	ut32 count = 0;
	RListIter *iter;
	RConfigNode *node;
	r_list_foreach (cur->core->config->nodes, iter, node) {
		if (r_config_node_is_ro (node) || R_STR_ISEMPTY (node->name) || !rprj_eval_name_is_saveable (node->name)) {
			continue;
		}
		const char *val = r_config_get (cur->core->config, node->name);
		const ut32 k = rprj_st_append (cur->st, node->name);
		const ut32 v = rprj_st_append (cur->st, val);
		if (k == UT32_MAX || v == UT32_MAX) {
			continue;
		}
		rprj_write_le32 (b, k);
		rprj_write_le32 (b, v);
		count++;
	}
	rprj_le32_patch (b, count_at, count);
}

static void rprj_info_write_entry(RPrjCursor *cur) {
	const char *prj_name = r_config_get (cur->core->config, "prj.name");
	const char *prj_user = r_config_get (cur->core->config, "cfg.user");
	R2ProjectInfo info = {
		.name = rprj_st_append (cur->st, r_str_get (prj_name)),
		.user = rprj_st_append (cur->st, r_str_get (prj_user)),
		.time = r_time_now ()
	};
	rprj_info_write (cur->b, &info);
}

static void rprj_strs_write_entry(RPrjCursor *cur) {
	rprj_st_write (cur->b, cur->st);
}

typedef void (*RPrjEntryWriter)(RPrjCursor *cur);

static void rprj_write_entry(RPrjCursor *cur, ut32 type, RPrjEntryWriter fn) {
	ut64 at;
	if (rprj_entry_begin (cur->b, &at, type, 1)) {
		fn (cur);
		rprj_entry_end (cur->b, at);
	}
}

static bool r_core_newprj_save(RCore *core, const char *file) {
	RBuffer *b = r_buf_new ();
	rprj_header_write (b);
	R2ProjectStringTable st = {0};
	RPrjCursor cur = {
		.core = core,
		.st = &st,
		.b = b,
	};
	RVecPrjMod_init (&cur.mods);
	cur.maps = rprj_maps_current (&cur);
	if (cur.maps && !RVecPrjMod_reserve (&cur.mods, RVecPrjMap_length (cur.maps))) {
		RVecPrjMap_free (cur.maps);
		r_unref (b);
		return false;
	}
	rprj_write_entry (&cur, RPRJ_INFO, rprj_info_write_entry);
	rprj_write_entry (&cur, RPRJ_MAPS, rprj_maps_write);
	rprj_write_entry (&cur, RPRJ_MODS, rprj_mods_write);
	rprj_write_entry (&cur, RPRJ_EVAL, rprj_eval_write);
	rprj_write_entry (&cur, RPRJ_TYPE, rprj_type_write);
	rprj_write_entry (&cur, RPRJ_FLAG, rprj_flag_write);
	rprj_write_entry (&cur, RPRJ_TLNK, rprj_tlnk_write);
	rprj_write_entry (&cur, RPRJ_GLOB, rprj_global_write);
	rprj_write_entry (&cur, RPRJ_CMNT, rprj_cmnt_write);
	rprj_write_entry (&cur, RPRJ_VART, rprj_vart_write);
	rprj_write_entry (&cur, RPRJ_FMT, rprj_fmt_write);
	rprj_write_entry (&cur, RPRJ_HINT, rprj_hints_write);
	rprj_owners_write (&cur);
	rprj_write_entry (&cur, RPRJ_FUNC, rprj_function_write);
	rprj_write_entry (&cur, RPRJ_XREF, rprj_xref_write);
	rprj_write_entry (&cur, RPRJ_BRKP, rprj_breakpoint_write);
	rprj_write_entry (&cur, RPRJ_SIGS, rprj_signal_write);
	rprj_write_entry (&cur, RPRJ_STRS, rprj_strs_write_entry);
	RVecPrjMap_free (cur.maps);
	ut64 size;
	const ut8 *data = r_buf_data (b, &size);
	const bool ok = r_file_dump (file, data, size, false);
	if (!ok) {
		R_LOG_ERROR ("Cannot write file");
	}
	r_unref (b);
	RVecPrjMod_fini (&cur.mods);
	free (st.data);
	return ok;
}
