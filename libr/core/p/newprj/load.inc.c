/* radare - MIT - Copyright 2024-2026 - pancake */

#define R_LOG_ORIGIN "prj"

#include "newprj.h"
#include "../../../util/cmd_priv.h"

static bool rprj_global_clear_cb(void *user, const char *key, const char *value) {
	if (r_str_startswith (key, "global.")) {
		sdb_unset (user, key, 0);
	}
	return true;
}

static void rprj_type_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	while (rprj_entry_has (b, next_entry, 8)) {
		ut32 key_index, value_index;
		if (!rprj_read_le32 (b, &key_index) || !rprj_read_le32 (b, &value_index)) {
			break;
		}
		const char *key = rprj_st_get (cur->st, key_index);
		const char *value = rprj_st_get (cur->st, value_index);
		if (!key || !value) {
			R_LOG_WARN ("Invalid type string index");
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      %s = %s\n", key, value);
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			sdb_set (cur->core->anal->sdb_types, key, value, 0);
		}
	}
	if (rprj_entry_remaining (b, next_entry)) {
		R_LOG_WARN ("Truncated type record");
	}
}

static void rprj_sdb_addr_load(RPrjCursor *cur, int mode, ut64 next_entry, bool global) {
	RBuffer *b = cur->b;
	while (rprj_entry_has (b, next_entry, RPRJ_SDB_ADDR_SIZE)) {
		ut8 record[RPRJ_SDB_ADDR_SIZE];
		if (!rprj_read_exact (b, record, sizeof (record))) {
			break;
		}
		const ut32 key_index = r_read_le32 (record);
		const ut32 value_index = r_read_le32 (record + 4);
		R2ProjectAddr addr = { .mod = r_read_le32 (record + 8), .delta = r_read_le64 (record + 12) };
		ut64 va;
		const char *key = rprj_st_get (cur->st, key_index);
		const char *value = rprj_st_get (cur->st, value_index);
		if (!key || !value || r_str_startswith (key, "global.") != global
			|| !rprj_mod_va (cur, &addr, &va)) {
			R_LOG_WARN ("Invalid type address record");
			continue;
		}
		ut64 original;
		const char *suffix;
		const char *number = rprj_sdb_addr (key, &original, &suffix);
		if (!number || (!global && *suffix)) {
			R_LOG_WARN ("Invalid type address key %s", key);
			continue;
		}
		char *rebased = r_str_newf (global? "%.*s%" PFMT64x "%s": "%.*s%08" PFMT64x "%s",
			(int)(number - key), key, va, suffix);
		if (!rebased) {
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      %s = %s\n", rebased, value);
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			RAnal *anal = cur->core->anal;
			if (!global && r_str_startswith (rebased, "link.")) {
				r_anal_types_set_link (anal, value, va);
			} else {
				sdb_set (global? anal->sdb: anal->sdb_types, rebased, value, 0);
			}
		}
		free (rebased);
	}
	if (rprj_entry_remaining (b, next_entry)) {
		R_LOG_WARN ("Truncated type address record");
	}
}

static bool rprj_eval_needs_approval(const RConfigNode *node, const char *name, const char *value) {
	if (!rprj_eval_name_is_saveable (name)) {
		return true;
	}
	if (!strcmp (name, "arch.platform") || !strcmp (name, "cfg.editor") || !strcmp (name, "dbg.linkurl")
			|| !strcmp (name, "dbg.profile") || !strcmp (name, "hud.path")
			|| !strcmp (name, "anal.bb.maxsize")) {
		return true;
	}
	return *value && r_str_startswith (name, "cmd.") && (!node || !r_config_node_is_bool (node));
}

static void rprj_eval_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	RCore *core = cur->core;
	R2ProjectStringTable *st = cur->st;
	ut32 count = 0;
	if (!rprj_entry_has (b, next_entry, sizeof (count)) || !rprj_read_le32 (b, &count)) {
		R_LOG_WARN ("Truncated eval entry");
		return;
	}
	const ut64 bmax = rprj_entry_remaining (b, next_entry) / 8;
	if (count > bmax) {
		R_LOG_WARN ("Invalid eval record count %u", count);
		count = (ut32)bmax;
	}
	ut32 i;
	for (i = 0; i < count; i++) {
		ut32 k, v;
		if (!rprj_entry_has (b, next_entry, 8) || !rprj_read_le32 (b, &k) || !rprj_read_le32 (b, &v)) {
			R_LOG_WARN ("Truncated eval record %u/%u", i, count);
			break;
		}
		const char *name = rprj_st_get (st, k);
		const char *value = rprj_st_get (st, v);
		if (!name || !value) {
			R_LOG_WARN ("Invalid eval string index (%u,%u)", k, v);
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      %s = %s\n", name, value);
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			append_cmdf (cur->out, "e %s=%s", name, value);
		}
		if (mode & R_CORE_NEWPRJ_MODE_DIFF) {
			const char *curval = r_config_get (core->config, name);
			if (curval && strcmp (curval, value)) {
				append_cmdf (cur->out, "e %s=%s", name, curval);
			}
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			const RConfigNode *node = r_config_node_get (core->config, name);
			if (cur->sandbox && node && (node->flags & CN_SENSITIVE)) {
				continue;
			}
			// Skip redundant string scans. Other callbacks may restore state even for equal values.
			if (node && (!strncmp (name, "bin.str.", 8) || !strcmp (name, "bin.charset"))
					&& !strcmp (node->value, value)) {
				continue;
			}
			if (!rprj_eval_needs_approval (node, name, value)
					|| (cur->run_cmds && (!node || strcmp (node->value, value)))) {
				r_config_set (core->config, name, value);
			}
		}
	}
}

static bool rprj_find_tables(RPrjCursor *cur, const ut8 *data, ut64 size, RInterval *maps, RInterval *mods) {
	R2ProjectStringTable *st = cur->st;
	ut64 at = RPRJ_HEADER_SIZE;
	while (at < size) {
		R2ProjectEntry entry;
		if (!rprj_entry_read (cur->b, at, size, &entry)) {
			return false;
		}
		const RInterval payload = { at + RPRJ_ENTRY_SIZE, entry.size - RPRJ_ENTRY_SIZE };
		if (entry.type == RPRJ_STRS && !st->view) {
			st->view = data + payload.addr;
			st->size = payload.size;
		} else if (entry.type == RPRJ_MAPS && !maps->addr) {
			*maps = payload;
		} else if (entry.type == RPRJ_MODS && !mods->addr) {
			*mods = payload;
		}
		at += entry.size;
	}
	if (!st->view) {
		R_LOG_ERROR ("Missing string table (RPRJ_STRS) in project file");
		return false;
	}
	if (!st->size || st->view[st->size - 1]) {
		R_LOG_ERROR ("Invalid string table (RPRJ_STRS) in project file");
		return false;
	}
	return true;
}

static bool read_flag_extra_str(RPrjCursor *cur, ut64 next_entry, const char **out) {
	RBuffer *b = cur->b;
	ut32 idx;
	if (!rprj_entry_has (b, next_entry, sizeof (idx)) || !rprj_read_le32 (b, &idx)) {
		return false;
	}
	*out = rprj_st_get (cur->st, idx);
	return *out != NULL;
}

static bool read_flag_extras(RPrjCursor *cur, ut8 extras, ut64 next_entry, RPrjFlagExtras *fe) {
	static const struct { ut8 bit; size_t off; } tbl[] = {
		{ RPRJ_FLAG_SPACE,    r_offsetof (RPrjFlagExtras, space) },
		{ RPRJ_FLAG_REALNAME, r_offsetof (RPrjFlagExtras, realname) },
		{ RPRJ_FLAG_RAWNAME,  r_offsetof (RPrjFlagExtras, rawname) },
		{ RPRJ_FLAG_TYPE,     r_offsetof (RPrjFlagExtras, type) },
		{ RPRJ_FLAG_COLOR,    r_offsetof (RPrjFlagExtras, color) },
		{ RPRJ_FLAG_COMMENT,  r_offsetof (RPrjFlagExtras, comment) },
		{ RPRJ_FLAG_ALIAS,    r_offsetof (RPrjFlagExtras, alias) },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (tbl); i++) {
		if (extras & tbl[i].bit) {
			const char **slot = (const char **)((char *)fe + tbl[i].off);
			if (!read_flag_extra_str (cur, next_entry, slot)) {
				return false;
			}
		}
	}
	return true;
}

static void rprj_print_flag_script(RPrjCursor *cur, RFlagItem *fi);
static bool rprj_flag_differs(RFlag *flags, RFlagItem *fi, ut64 addr, ut64 size, RPrjFlagExtras *fe, ut8 extras);
static bool rprj_diff_flag_foreach_cb(RFlagItem *fi, void *user);

static void rprj_flag_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	R2ProjectStringTable *st = cur->st;
	ut32 fcount = 0;
	if (!rprj_entry_has (b, next_entry, sizeof (fcount)) || !rprj_read_le32 (b, &fcount)) {
		R_LOG_WARN ("Truncated flag entry");
		return;
	}
	const ut64 bmax = rprj_entry_remaining (b, next_entry) / RPRJ_FLAG_SIZE;
	if (fcount > bmax) {
		R_LOG_WARN ("Invalid flag record count %u", fcount);
		fcount = (ut32)bmax;
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
		r_flag_reserve (core->flags, fcount);
	}
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	HtUU *seen = diff? ht_uu_new0 (): NULL;
	if (diff && !seen) {
		return;
	}
	ut32 i;
	for (i = 0; i < fcount; i++) {
		if (!rprj_entry_has (b, next_entry, RPRJ_FLAG_SIZE)) {
			R_LOG_WARN ("Truncated flag record %u/%u", i, fcount);
			break;
		}
		R2ProjectFlag flag;
		if (!rprj_flag_read (b, &flag)) {
			R_LOG_WARN ("Truncated flag record %u/%u", i, fcount);
			break;
		}
		RPrjFlagExtras fe = {0};
		if (!read_flag_extras (cur, flag.extras, next_entry, &fe)) {
			R_LOG_WARN ("Truncated or invalid flag extras %u/%u", i, fcount);
			break;
		}
		const char *flag_name = rprj_st_get (st, flag.name);
		if (!flag_name) {
			R_LOG_WARN ("Invalid flag string index %u", flag.name);
			continue;
		}
		R2ProjectAddr addr = {
			.mod = flag.mod,
			.delta = flag.delta,
		};
		ut64 va = UT64_MAX;
		if (!rprj_mod_va (cur, &addr, &va)) {
			R_LOG_WARN ("Cannot resolve address for flag %s", flag_name);
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			// flag names are sanitized by r_flag_set; meta fields may contain
			// arbitrary bytes and are intentionally skipped here until the
			// flag subcommands support a base64 form (like CCu).
			r_strbuf_appendf (cur->out, fe.space? "'fs %s\n": "'fs *\n", fe.space);
			append_cmdf (cur->out, "f %s %"PFMT64u" 0x%08"PFMT64x,
				flag_name, flag.size, va);
		}
		if (diff) {
			RFlagItem *fi = r_flag_get (core->flags, flag_name);
			if (fi) {
				ht_uu_insert (seen, fi->id, 1);
				if (rprj_flag_differs (core->flags, fi, va, flag.size, &fe, flag.extras)) {
					rprj_print_flag_script (cur, fi);
				}
			} else {
				append_cmdf (cur->out, "f- %s", flag_name);
			}
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			RFlagItem *fi = r_flag_set (core->flags, flag_name, va, flag.size);
			if (!fi) {
				continue;
			}
			// override autospace's prefix match with what the file encoded
			fi->space = r_spaces_add (&core->flags->spaces, fe.space);
			fi->demangled = (flag.extras & RPRJ_FLAG_DEMANGLED);
			if (fe.realname) {
				r_flag_item_set_realname (core->flags, fi, fe.realname);
			}
			if (fe.rawname && strcmp (fe.rawname, flag_name)) {
				r_flag_item_set_rawname (core->flags, fi, fe.rawname);
			}
			if (fe.type) {
				r_flag_item_set_type (core->flags, fi, fe.type);
			}
			if (fe.space && !strcmp (fe.space, "globals")) {
				sdb_unsetf (core->anal->sdb, 0, "global.inferred.0x%" PFMT64x, va);
				sdb_unsetf (core->anal->sdb, 0, "global.semantic.0x%" PFMT64x, va);
				sdb_unsetf (core->anal->sdb, 0, "global.layout.0x%" PFMT64x, va);
			}
			if (fe.color) {
				r_flag_item_set_color (core->flags, fi, fe.color);
			}
			if (fe.comment) {
				r_flag_item_set_comment (core->flags, fi, fe.comment);
			}
			if (R_STR_ISNOTEMPTY (fe.alias)) {
				r_flag_item_set_alias (core->flags, fi, fe.alias);
			}
		}
	}
	if (diff) {
		R2ProjectDiffCtx ctx = { cur, seen };
		r_flag_foreach (core->flags, rprj_diff_flag_foreach_cb, &ctx);
	}
	ht_uu_free (seen);
}

static void rprj_block_load(RPrjCursor *cur, RAnalFunction *fcn, R2ProjectBlock *pbb, int mode, ut64 fcn_addr, RColor *colors, ut32 ncolors) {
	ut64 va = UT64_MAX;
	ut64 jump = UT64_MAX;
	ut64 fail = UT64_MAX;
	if (!rprj_mod_va (cur, &pbb->addr, &va)
			|| !rprj_mod_va (cur, &pbb->jump, &jump)
			|| !rprj_mod_va (cur, &pbb->fail, &fail)) {
		R_LOG_WARN ("Cannot resolve basic block for function %s", fcn? fcn->name: "?");
		return;
	}
	if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
		append_cmdf (cur->out, "afb+ 0x%08"PFMT64x" 0x%08"PFMT64x" %"PFMT64u" 0x%08"PFMT64x" 0x%08"PFMT64x,
			fcn? fcn->addr: fcn_addr, va, pbb->size, jump, fail);
		if (pbb->color < ncolors) {
			RColor *color = colors + pbb->color;
			append_cmdf (cur->out, "afbc rgb:%02x%02x%02x 0x%08"PFMT64x,
				color->r, color->g, color->b, va);
		}
	}
	if (!(mode & R_CORE_NEWPRJ_MODE_LOAD) || !fcn || !pbb->size) {
		return;
	}
	// blocks are read and hashed when created, apply the same limit as the analysis
	const ut64 maxsize = R_MIN (r_config_get_i (cur->core->config, "anal.bb.maxsize"), ST32_MAX);
	if (pbb->size > maxsize) {
		R_LOG_WARN ("Skipping basic block at 0x%08"PFMT64x" larger than anal.bb.maxsize", va);
		return;
	}
	RAnalBlock *bb = r_anal_function_bbget_at (cur->core->anal, fcn, va);
	if (!bb) {
		bb = r_anal_get_block_at (cur->core->anal, va);
		if (!bb) {
			bb = r_anal_create_block (cur->core->anal, va, pbb->size);
		}
		if (bb) {
			r_anal_function_add_block (fcn, bb);
		}
	}
	if (bb) {
		r_anal_block_set_size (bb, pbb->size);
		bb->jump = jump;
		bb->fail = fail;
		if (pbb->color < ncolors) {
			bb->color = colors[pbb->color];
		} else {
			memset (&bb->color, 0, sizeof (bb->color));
		}
	}
}

// noreturn is emitted as tn by the callers, it also updates the noreturn database
static void rprj_print_attrs(RPrjCursor *cur, ut64 va, char op, ut32 attrs) {
	char *letters = r_anal_function_attrs_tostring (attrs & ~(R_ANAL_FCN_ATTR_NORETURN | R_ANAL_FCN_ATTR_COMPUTED), false);
	if (*letters) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afia%c %s", va, op, letters);
	}
	free (letters);
}

static void rprj_function_attr_load(RPrjCursor *cur, RAnalFunction *fcn, R2ProjectFunctionAttr *attr, const char *name, ut64 va, int mode) {
	if (!attr) {
		return;
	}
	const char *cc = attr->cc != UT32_MAX? rprj_st_get (cur->st, attr->cc): NULL;
	if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
		if (R_STR_ISNOTEMPTY (cc)) {
			append_cmdf (cur->out, "0x%08"PFMT64x"'afc %s", va, cc);
		}
		if (attr->attrs & R_ANAL_FCN_ATTR_NORETURN) {
			append_cmdf (cur->out, "tn 0x%08"PFMT64x, va);
		}
		rprj_print_attrs (cur, va, '+', attr->attrs);
		if (attr->origin) {
			append_cmdf (cur->out, "0x%08"PFMT64x"'afio %s", va, r_anal_function_origin_name (attr->origin));
		}
	}
	if ((mode & R_CORE_NEWPRJ_MODE_LOAD) && fcn) {
		fcn->type = attr->type;
		fcn->bits = attr->bits;
		fcn->maxstack = (int)(st64)attr->stack;
		fcn->attrs = attr->attrs;
		fcn->origin = attr->origin;
		if (R_STR_ISNOTEMPTY (cc)) {
			// the project saves the name but not a custom definition, so the
			// saved value is restored rather than validated away
			r_anal_function_store_callconv (cur->core->anal, fcn, cc);
		}
		if (fcn->attrs & R_ANAL_FCN_ATTR_NORETURN) {
			r_anal_noreturn_add (cur->core->anal, name, va);
		}
	}
}

static void rprj_var_load(RPrjCursor *cur, RAnalFunction *fcn, R2ProjectVar *pvar, int mode, ut64 fcn_addr, st64 stack) {
	const char *name = rprj_st_get (cur->st, pvar->name);
	const char *type = rprj_st_get (cur->st, pvar->type);
	if (!name) {
		R_LOG_WARN ("Invalid function variable name index %u", pvar->name);
		return;
	}
	if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
		const char *typ = type? type: "";
		switch (pvar->kind) {
		case R_ANAL_VAR_KIND_REG:
			{
				RRegItem *reg = cur->core->anal->reg
					? r_reg_index_get (cur->core->anal->reg, R_ABS (pvar->delta))
					: NULL;
				if (reg) {
					append_cmdf (cur->out, "0x%08"PFMT64x"'afvr %s %s %s",
						fcn_addr, reg->name, name, typ);
				}
			}
			break;
		case R_ANAL_VAR_KIND_BPV:
			append_cmdf (cur->out, "0x%08"PFMT64x"'afvb %d %s %s",
				fcn_addr, pvar->delta, name, typ);
			break;
		case R_ANAL_VAR_KIND_SPV:
			{
				const st64 delta = cur->core->anal->opt.var_newstack? pvar->delta: stack + pvar->delta;
				append_cmdf (cur->out, "0x%08"PFMT64x"'afvs %"PFMT64d" %s %s",
					fcn_addr, delta, name, typ);
			}
			break;
		default:
			break;
		}
	}
	if ((mode & R_CORE_NEWPRJ_MODE_LOAD) && fcn) {
		r_anal_function_set_var (fcn, pvar->delta, pvar->kind, type, -1, pvar->isarg, name);
	}
}

static void rprj_diff_var_free(R2ProjectDiffVar *var) {
	if (var) {
		free (var->name);
		free (var->type);
		free (var);
	}
}

static R2ProjectDiffVar *rprj_diff_var_find(RList *vars, ut8 kind, st32 delta) {
	RListIter *iter;
	R2ProjectDiffVar *var;
	r_list_foreach (vars, iter, var) {
		if (var->kind == kind && var->delta == delta) {
			return var;
		}
	}
	return NULL;
}

static R2ProjectDiffBlock *rprj_diff_block_find(RList *bbs, ut64 addr) {
	RListIter *iter;
	R2ProjectDiffBlock *bb;
	r_list_foreach (bbs, iter, bb) {
		if (bb->addr == addr) {
			return bb;
		}
	}
	return NULL;
}

static R2ProjectDiffXref *rprj_diff_xref_find(RList *xrefs, ut64 from, ut64 to, ut32 type) {
	RListIter *iter;
	R2ProjectDiffXref *xref;
	r_list_foreach (xrefs, iter, xref) {
		if (xref->from == from && xref->to == to
				&& R_ANAL_REF_TYPE_MASK (xref->type) == R_ANAL_REF_TYPE_MASK (type)) {
			return xref;
		}
	}
	return NULL;
}

static void rprj_print_meta_script(RPrjCursor *cur, RAnalMetaType type, ut64 addr, const char *text) {
	const bool vartype = type == R_META_TYPE_VARTYPE;
	if (R_STR_ISEMPTY (text)) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'%s-", addr, vartype? "Ct": "CC");
		return;
	}
	char *b64 = sdb_encode ((const ut8 *)text, strlen (text));
	if (b64) {
		append_cmdf (cur->out, "@0x%08"PFMT64x"'%s base64:%s",
			addr, vartype? "Ct=": "CCu", b64);
		free (b64);
	}
}

static void rprj_print_flag_script(RPrjCursor *cur, RFlagItem *fi) {
	if (!fi || R_STR_ISEMPTY (fi->name)) {
		return;
	}
	const char *space = fi->space? fi->space->name: NULL;
	r_strbuf_appendf (cur->out, space? "'fs %s\n": "'fs *\n", space);
	append_cmdf (cur->out, "f %s %"PFMT64u" 0x%08"PFMT64x,
		fi->name, fi->size, fi->addr);
	if (fi->realname && strcmp (fi->realname, fi->name)) {
		char *rn = sdb_encode ((const ut8 *)fi->realname, strlen (fi->realname));
		const char *raw = R_STR_ISNOTEMPTY (fi->rawname)? fi->rawname: fi->name;
		char *rw = sdb_encode ((const ut8 *)raw, strlen (raw));
		if (rn && rw) {
			append_cmdf (cur->out, "@0x%08"PFMT64x"'fu= 1 %s %s %s",
				fi->addr, fi->name, rw, rn);
		}
		free (rn);
		free (rw);
	}
	const RFlagItemMeta *fim = r_flag_get_meta (cur->core->flags, fi->id);
	if (!fim) {
		return;
	}
	if (R_STR_ISNOTEMPTY (fim->color)) {
		append_cmdf (cur->out, "fc %s=%s", fi->name, fim->color);
	}
	if (R_STR_ISNOTEMPTY (fim->comment)) {
		char *b64 = sdb_encode ((const ut8 *)fim->comment, strlen (fim->comment));
		if (b64) {
			append_cmdf (cur->out, "fC %s base64:%s", fi->name, b64);
			free (b64);
		}
	}
	if (R_STR_ISNOTEMPTY (fim->alias)) {
		append_cmdf (cur->out, "fa %s %s", fi->name, fim->alias);
	}
}

static bool rprj_flag_differs(RFlag *flags, RFlagItem *fi, ut64 addr, ut64 size, RPrjFlagExtras *fe, ut8 extras) {
	if (!fi || fi->addr != addr || fi->size != size) {
		return true;
	}
	const char *space = fi->space? fi->space->name: NULL;
	if (strcmp (r_str_get (space), r_str_get (fe->space))) {
		return true;
	}
	if ((fi->demangled? RPRJ_FLAG_DEMANGLED: 0) != (extras & RPRJ_FLAG_DEMANGLED)) {
		return true;
	}
	const char *realname = (fi->realname && strcmp (fi->realname, fi->name))? fi->realname: NULL;
	const char *rawname = (R_STR_ISNOTEMPTY (fi->rawname) && strcmp (fi->rawname, fi->name))? fi->rawname: NULL;
	if (strcmp (r_str_get (realname), r_str_get (fe->realname))) {
		return true;
	}
	if (strcmp (r_str_get (rawname), r_str_get (fe->rawname))) {
		return true;
	}
	const RFlagItemMeta *fim = r_flag_get_meta (flags, fi->id);
	return strcmp (r_str_get (fim? fim->type: NULL), r_str_get (fe->type))
		|| strcmp (r_str_get (fim? fim->color: NULL), r_str_get (fe->color))
		|| strcmp (r_str_get (fim? fim->comment: NULL), r_str_get (fe->comment))
		|| strcmp (r_str_get (fim? fim->alias: NULL), r_str_get (fe->alias));
}

static void rprj_print_xref_script(RPrjCursor *cur, RAnalRef *ref) {
	append_cmdf (cur->out, "ax%c 0x%08"PFMT64x" 0x%08"PFMT64x,
		(char)R_ANAL_REF_TYPE_MASK (ref->type), ref->addr, ref->at);
}

static void rprj_print_hint_script(RPrjCursor *cur, ut64 addr, RAnalAddrHintType ht, int value) {
	const char *cmd = (ht == R_ANAL_ADDR_HINT_TYPE_IMMBASE)? "ahi": "ahb";
	append_cmdf (cur->out, "0x%08"PFMT64x"'%s %d", addr, cmd, value);
}

static bool rprj_diff_flag_foreach_cb(RFlagItem *fi, void *user) {
	R2ProjectDiffCtx *ctx = (R2ProjectDiffCtx *)user;
	if (fi && !ht_uu_find (ctx->seen, fi->id, NULL)) {
		rprj_print_flag_script (ctx->cur, fi);
	}
	return true;
}

static bool rprj_diff_hints_cb(ut64 addr, const RVecAnalAddrHintRecord *records, void *user) {
	R2ProjectDiffCtx *ctx = (R2ProjectDiffCtx *)user;
	const RAnalAddrHintRecord *record;
	R_VEC_FOREACH (records, record) {
		ut64 key = (addr << 8) | (ut64)record->type;
		if (ht_uu_find (ctx->seen, key, NULL)) {
			continue;
		}
		switch (record->type) {
		case R_ANAL_ADDR_HINT_TYPE_IMMBASE:
			rprj_print_hint_script (ctx->cur, addr, record->type, record->immbase);
			break;
		case R_ANAL_ADDR_HINT_TYPE_NEW_BITS:
			rprj_print_hint_script (ctx->cur, addr, record->type, record->newbits);
			break;
		default:
			break;
		}
	}
	return true;
}

static bool rprj_current_hint_value(RAnal *anal, ut64 addr, RAnalAddrHintType type, int *value) {
	const RVecAnalAddrHintRecord *records = r_anal_addr_hints_at (anal, addr);
	if (!records) {
		return false;
	}
	const RAnalAddrHintRecord *record;
	R_VEC_FOREACH (records, record) {
		if (record->type == type) {
			*value = type == R_ANAL_ADDR_HINT_TYPE_IMMBASE? record->immbase: record->newbits;
			return true;
		}
	}
	return false;
}

static void rprj_print_var_script(RPrjCursor *cur, RAnalFunction *fcn, RAnalVar *var) {
	if (!var || R_STR_ISEMPTY (var->name)) {
		return;
	}
	const char *type = r_str_get (var->type);
	switch (var->kind) {
	case R_ANAL_VAR_KIND_REG:
		if (R_STR_ISNOTEMPTY (var->regname)) {
			append_cmdf (cur->out, "0x%08"PFMT64x"'afvr %s %s %s",
				fcn->addr, var->regname, var->name, type);
		}
		break;
	case R_ANAL_VAR_KIND_BPV:
		// nothing restores bp_off on replay (af+ and the loader both leave it 0), so bp deltas stay raw
		append_cmdf (cur->out, "0x%08"PFMT64x"'afvb %d %s %s",
			fcn->addr, var->delta, var->name, type);
		break;
	case R_ANAL_VAR_KIND_SPV:
		// the afS emitted above restores the frame these offsets are relative to
		append_cmdf (cur->out, "0x%08"PFMT64x"'afvs %"PFMT64d" %s %s",
			fcn->addr,
			r_anal_var_frame_delta (cur->core->anal, fcn, var->kind, var->delta),
			var->name, type);
		break;
	default:
		break;
	}
}

static void rprj_owner_cmd(RPrjCursor *cur, ut64 va, char field, const char *name) {
	if (!name) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afi%c-", va, field);
		return;
	}
	char *encoded = r_base64_encode_dyn ((const ut8 *)name, -1);
	if (encoded) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afi%c base64:%s", va, field, encoded);
		free (encoded);
	}
}

static void rprj_print_owner(RPrjCursor *cur, ut64 va, const char *module, const char *object) {
	if (module) {
		rprj_owner_cmd (cur, va, 'm', module);
	}
	if (object) {
		rprj_owner_cmd (cur, va, 'c', object);
	}
}

static void rprj_print_function_attrs(RPrjCursor *cur, RAnalFunction *fcn) {
	if (R_STR_ISNOTEMPTY (fcn->callconv)) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afc %s", fcn->addr, fcn->callconv);
	}
	// always emitted, even for an empty frame, because the afv[bs] offsets are relative to it
	append_cmdf (cur->out, "0x%08"PFMT64x"'afS %d", fcn->addr, fcn->maxstack);
	if (fcn->attrs & R_ANAL_FCN_ATTR_NORETURN) {
		append_cmdf (cur->out, "tn 0x%08"PFMT64x, fcn->addr);
	}
	rprj_print_owner (cur, fcn->addr, fcn->module, fcn->object);
	rprj_print_attrs (cur, fcn->addr, '+', fcn->attrs);
	if (fcn->origin) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afio %s", fcn->addr, r_anal_function_origin_name (fcn->origin));
	}
}

static void rprj_print_function_script(RPrjCursor *cur, RAnalFunction *fcn) {
	if (!fcn || R_STR_ISEMPTY (fcn->name)) {
		return;
	}
	append_cmdf (cur->out, "af+ 0x%08"PFMT64x" %s", fcn->addr, fcn->name);
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		append_cmdf (cur->out, "afb+ 0x%08"PFMT64x" 0x%08"PFMT64x" %"PFMT64u" 0x%08"PFMT64x" 0x%08"PFMT64x,
			fcn->addr, bb->addr, bb->size, bb->jump, bb->fail);
		if (rprj_color_is_set (&bb->color)) {
			append_cmdf (cur->out, "afbc rgb:%02x%02x%02x 0x%08"PFMT64x,
				bb->color.r, bb->color.g, bb->color.b, bb->addr);
		}
	}
	// after the blocks, before the vars: afS needs a resolvable function and sets the frame the afv[bs] offsets use
	rprj_print_function_attrs (cur, fcn);
	RAnalVar **var;
	R_VEC_FOREACH (&fcn->vars, var) {
		rprj_print_var_script (cur, fcn, *var);
	}
}

static void rprj_diff_function_blocks(RPrjCursor *cur, RAnalFunction *fcn, RList *pbbs) {
	RListIter *iter;
	RAnalBlock **bb_iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, bb_iter) {
		bb = *bb_iter;
		R2ProjectDiffBlock *pbb = rprj_diff_block_find (pbbs, bb->addr);
		if (pbb) {
			pbb->seen = true;
		}
		const bool has_color = rprj_color_is_set (&bb->color);
		if (!pbb || pbb->size != bb->size || pbb->jump != bb->jump || pbb->fail != bb->fail) {
			append_cmdf (cur->out, "afb+ 0x%08"PFMT64x" 0x%08"PFMT64x" %"PFMT64u" 0x%08"PFMT64x" 0x%08"PFMT64x,
				fcn->addr, bb->addr, bb->size, bb->jump, bb->fail);
		}
		if ((pbb && (pbb->has_color != has_color || (has_color && !rprj_color_eq (&pbb->color, &bb->color))))
				|| (!pbb && has_color)) {
			if (has_color) {
				append_cmdf (cur->out, "afbc rgb:%02x%02x%02x 0x%08"PFMT64x,
					bb->color.r, bb->color.g, bb->color.b, bb->addr);
			} else {
				append_cmdf (cur->out, "afbc- 0x%08"PFMT64x, bb->addr);
			}
		}
	}
	R2ProjectDiffBlock *pbb;
	r_list_foreach (pbbs, iter, pbb) {
		if (!pbb->seen) {
			append_cmdf (cur->out, "afb- 0x%08"PFMT64x, pbb->addr);
		}
	}
}

static void rprj_diff_function_attrs(RPrjCursor *cur, RAnalFunction *fcn, R2ProjectFunctionAttr *attr) {
	const char *cc = attr && attr->cc != UT32_MAX? rprj_st_get (cur->st, attr->cc): NULL;
	const ut32 changed = (attr? attr->attrs: 0) ^ fcn->attrs;
	if (fcn->origin != (attr? attr->origin: 0)) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afio %s", fcn->addr, r_anal_function_origin_name (fcn->origin));
	}
	const st64 stack = attr? (st64)attr->stack: 0;
	if (strcmp (r_str_get (cc), r_str_get (fcn->callconv))) {
		if (R_STR_ISNOTEMPTY (fcn->callconv)) {
			append_cmdf (cur->out, "0x%08"PFMT64x"'afc %s", fcn->addr, fcn->callconv);
		}
	}
	if (stack != fcn->maxstack) {
		append_cmdf (cur->out, "0x%08"PFMT64x"'afS %d", fcn->addr, fcn->maxstack);
	}
	if (changed & R_ANAL_FCN_ATTR_NORETURN) {
		r_strbuf_appendf (cur->out, fcn->attrs & R_ANAL_FCN_ATTR_NORETURN
			? "'tn 0x%08"PFMT64x"\n"
			: "'tn- 0x%08"PFMT64x"\n", fcn->addr);
	}
	rprj_print_attrs (cur, fcn->addr, '+', changed & fcn->attrs);
	rprj_print_attrs (cur, fcn->addr, '-', changed & ~fcn->attrs);
}

static void rprj_diff_function_vars(RPrjCursor *cur, RAnalFunction *fcn, RList *pvars) {
	RAnalVar **varp;
	R_VEC_FOREACH (&fcn->vars, varp) {
		RAnalVar *var = *varp;
		R2ProjectDiffVar *pvar = rprj_diff_var_find (pvars, var->kind, var->delta);
		if (pvar) {
			pvar->seen = true;
		}
		if (!pvar || pvar->isarg != (var->isarg? 1: 0)
				|| strcmp (r_str_get (pvar->name), r_str_get (var->name))
				|| strcmp (r_str_get (pvar->type), r_str_get (var->type))) {
			rprj_print_var_script (cur, fcn, var);
		}
	}
	RListIter *iter;
	R2ProjectDiffVar *pvar;
	r_list_foreach (pvars, iter, pvar) {
		if (!pvar->seen && R_STR_ISNOTEMPTY (pvar->name)) {
			append_cmdf (cur->out, "0x%08"PFMT64x"'afv- %s", fcn->addr, pvar->name);
		}
	}
}

static bool rprj_function_resolve(RPrjCursor *cur, int mode, R2ProjectFunction *pfcn,
		R2ProjectFunctionAttr *attrs, ut32 nattrs, HtUU *pfcns, ut64 *out_va, RAnalFunction **out_fcn) {
	RCore *core = cur->core;
	const char *name = rprj_st_get (cur->st, pfcn->name);
	ut64 va = UT64_MAX;
	RAnalFunction *fcn = NULL;
	if (!rprj_mod_va (cur, &pfcn->addr, &va)) {
		*out_va = va;
		*out_fcn = NULL;
		return false;
	}
	if (mode & R_CORE_NEWPRJ_MODE_DIFF) {
		ht_uu_insert (pfcns, va, 1);
		fcn = r_anal_get_function_at (core->anal, va);
	}
	if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
		append_cmdf (cur->out, "af+ 0x%08"PFMT64x" %s", va, name? name: "");
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
		fcn = r_anal_get_function_at (core->anal, va);
		if (!fcn) {
			R2ProjectFunctionAttr *attr = pfcn->attr < nattrs? attrs + pfcn->attr: NULL;
			fcn = r_anal_create_function (core->anal, name, va, attr? attr->type: 0, NULL);
		}
		if (fcn && name) {
			(void)r_ref (fcn);
			r_anal_function_rename (fcn, name);
			const bool registered = r_anal_function_is_registered (fcn);
			r_unref (fcn);
			if (!registered) {
				fcn = NULL;
			}
		}
		if (fcn) {
			r_anal_function_delete_all_vars (fcn);
		}
	}
	if (pfcn->attr < nattrs) {
		rprj_function_attr_load (cur, fcn, attrs + pfcn->attr, name, va, mode);
	}
	*out_va = va;
	*out_fcn = fcn;
	return true;
}

static void rprj_function_diff_block(RPrjCursor *cur, R2ProjectBlock *pbb, RList *pbbs, RColor *colors, ut32 ncolors) {
	R2ProjectDiffBlock *dbb = R_NEW0 (R2ProjectDiffBlock);
	dbb->size = pbb->size;
	rprj_mod_va (cur, &pbb->addr, &dbb->addr);
	rprj_mod_va (cur, &pbb->jump, &dbb->jump);
	rprj_mod_va (cur, &pbb->fail, &dbb->fail);
	if (pbb->color < ncolors) {
		dbb->has_color = true;
		dbb->color = colors[pbb->color];
	}
	r_list_append (pbbs, dbb);
}

static void rprj_function_diff_var(RPrjCursor *cur, R2ProjectVar *pvar, RList *pvars) {
	const char *vname = rprj_st_get (cur->st, pvar->name);
	if (!vname) {
		return;
	}
	R2ProjectDiffVar *dvar = R_NEW0 (R2ProjectDiffVar);
	dvar->name = strdup (vname);
	dvar->type = strdup (r_str_get (rprj_st_get (cur->st, pvar->type)));
	dvar->delta = pvar->delta;
	dvar->kind = pvar->kind;
	dvar->isarg = pvar->isarg;
	r_list_append (pvars, dvar);
}

static void rprj_function_load(RPrjCursor *cur, int mode, ut64 next_entry, const ut8 *owners, ut32 nowners) {
	RBuffer *b = cur->b;
	RCore *core = cur->core;
	ut32 count = 0;
	ut32 ncolors = 0;
	RColor *colors = NULL;
	R2ProjectFunctionAttr *attrs = NULL;
	HtUU *pfcns = NULL;
	RList *pbbs = NULL;
	RList *pvars = NULL;
	if (!rprj_entry_has (b, next_entry, sizeof (ncolors)) || !rprj_read_le32 (b, &ncolors)) {
		R_LOG_WARN ("Truncated function entry");
		return;
	}
	ut64 remaining = rprj_entry_remaining (b, next_entry);
	if (ncolors > remaining / RPRJ_COLOR_SIZE) {
		R_LOG_WARN ("Invalid function color table size %u", ncolors);
		return;
	}
	if (ncolors > 0) {
		colors = R_NEWS0 (RColor, ncolors);
		if (!colors) {
			return;
		}
		ut32 i;
		for (i = 0; i < ncolors; i++) {
			if (!rprj_read_color (b, colors + i)) {
				R_LOG_WARN ("Truncated function color record %u/%u", i, ncolors);
				goto cleanup;
			}
		}
	}
	ut32 nattrs = 0;
	if (!rprj_entry_has (b, next_entry, sizeof (nattrs)) || !rprj_read_le32 (b, &nattrs)) {
		R_LOG_WARN ("Truncated function attribute table");
		goto cleanup;
	}
	remaining = rprj_entry_remaining (b, next_entry);
	if (nattrs > remaining / RPRJ_FUNCTION_ATTR_SIZE) {
		R_LOG_WARN ("Invalid function attribute table size %u", nattrs);
		goto cleanup;
	}
	if (nattrs > 0) {
		attrs = R_NEWS0 (R2ProjectFunctionAttr, nattrs);
		if (!attrs) {
			goto cleanup;
		}
		ut32 i;
		for (i = 0; i < nattrs; i++) {
			if (!rprj_function_attr_read (b, attrs + i)) {
				R_LOG_WARN ("Truncated function attribute record %u/%u", i, nattrs);
				goto cleanup;
			}
		}
	}
	if (!rprj_entry_has (b, next_entry, sizeof (count)) || !rprj_read_le32 (b, &count)) {
		R_LOG_WARN ("Truncated function count");
		goto cleanup;
	}
	const ut64 fbmax = rprj_entry_remaining (b, next_entry) / RPRJ_FUNCTION_SIZE;
	if (count > fbmax) {
		R_LOG_WARN ("Invalid function record count %u", count);
		count = (ut32)fbmax;
	}
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	pfcns = diff? ht_uu_new0 (): NULL;
	if (diff && !pfcns) {
		goto cleanup;
	}
	ut32 i;
	for (i = 0; i < count && r_buf_at (b) < next_entry; i++) {
		R2ProjectFunction pfcn;
		if (!rprj_entry_has (b, next_entry, RPRJ_FUNCTION_SIZE) || !rprj_function_read (b, &pfcn)) {
			R_LOG_WARN ("Truncated function record %u/%u", i, count);
			break;
		}
		ut64 va = UT64_MAX;
		RAnalFunction *fcn = NULL;
		const bool resolved = rprj_function_resolve (cur, mode, &pfcn, attrs, nattrs, pfcns, &va, &fcn);
		const char *module = NULL, *object = NULL;
		if (nowners && r_read_le32 (owners) == i) {
			module = rprj_st_get (cur->st, r_read_le32 (owners + 4));
			object = rprj_st_get (cur->st, r_read_le32 (owners + 8));
			owners += RPRJ_OWNER_SIZE;
			nowners--;
		}
		if (resolved && (mode & R_CORE_NEWPRJ_MODE_SCRIPT)) {
			rprj_print_owner (cur, va, module, object);
		}
		if (fcn && (mode & R_CORE_NEWPRJ_MODE_LOAD)) {
			r_anal_function_set_owner (fcn, module, object);
		}
		if (!resolved) {
			R_LOG_WARN ("Cannot resolve function record %u/%u", i, count);
		}
		pbbs = diff? r_list_newf (free): NULL;
		pvars = diff? r_list_newf ((RListFree)rprj_diff_var_free): NULL;
		const ut64 bbmax = rprj_entry_remaining (b, next_entry) / RPRJ_BLOCK_SIZE;
		if (pfcn.nbbs > bbmax) {
			R_LOG_WARN ("Invalid basic block count %u in function %u/%u", pfcn.nbbs, i, count);
			pfcn.nbbs = (ut32)bbmax;
		}
		ut32 j;
		for (j = 0; j < pfcn.nbbs && r_buf_at (b) < next_entry; j++) {
			R2ProjectBlock pbb;
			if (!rprj_entry_has (b, next_entry, RPRJ_BLOCK_SIZE) || !rprj_block_read (b, &pbb)) {
				R_LOG_WARN ("Truncated basic block record %u/%u in function %u/%u", j, pfcn.nbbs, i, count);
				goto cleanup;
			}
			if (resolved) {
				if (diff) {
					rprj_function_diff_block (cur, &pbb, pbbs, colors, ncolors);
				}
				rprj_block_load (cur, fcn, &pbb, mode, va, colors, ncolors);
			}
		}
		const st64 fstack = pfcn.attr < nattrs? (st64)attrs[pfcn.attr].stack: 0;
		if (resolved && (mode & R_CORE_NEWPRJ_MODE_SCRIPT)) {
			// always emitted, even for an empty frame, because the afvs offsets below are relative to it
			append_cmdf (cur->out, "0x%08"PFMT64x"'afS %"PFMT64d, va, fstack);
		}
		const ut64 vbmax = rprj_entry_remaining (b, next_entry) / RPRJ_VAR_SIZE;
		if (pfcn.nvars > vbmax) {
			R_LOG_WARN ("Invalid variable count %u in function %u/%u", pfcn.nvars, i, count);
			pfcn.nvars = (ut32)vbmax;
		}
		for (j = 0; j < pfcn.nvars && r_buf_at (b) < next_entry; j++) {
			R2ProjectVar pvar;
			if (!rprj_entry_has (b, next_entry, RPRJ_VAR_SIZE) || !rprj_var_read (b, &pvar)) {
				R_LOG_WARN ("Truncated variable record %u/%u in function %u/%u", j, pfcn.nvars, i, count);
				goto cleanup;
			}
			if (resolved) {
				if (diff) {
					rprj_function_diff_var (cur, &pvar, pvars);
				}
				rprj_var_load (cur, fcn, &pvar, mode, va, fstack);
			}
		}
		if (diff && resolved) {
			const char *name = rprj_st_get (cur->st, pfcn.name);
			if (!fcn) {
				append_cmdf (cur->out, "af- 0x%08"PFMT64x, va);
			} else {
				if (name && strcmp (name, r_str_get (fcn->name))) {
					append_cmdf (cur->out, "afn %s 0x%08"PFMT64x, fcn->name, va);
				}
				if (strcmp (r_str_get (module), r_str_get (fcn->module))) {
					rprj_owner_cmd (cur, va, 'm', fcn->module);
					object = NULL;
				}
				if (strcmp (r_str_get (object), r_str_get (fcn->object))) {
					rprj_owner_cmd (cur, va, 'c', fcn->object);
				}
				rprj_diff_function_attrs (cur, fcn, pfcn.attr < nattrs? attrs + pfcn.attr: NULL);
				rprj_diff_function_blocks (cur, fcn, pbbs);
				rprj_diff_function_vars (cur, fcn, pvars);
			}
		}
		r_list_free (pvars);
		r_list_free (pbbs);
		pvars = NULL;
		pbbs = NULL;
	}
	if (diff) {
		RListIter *iter;
		RAnalFunction *fcn;
		RList *fcns = r_anal_get_fcns (core->anal);
		r_list_foreach (fcns, iter, fcn) {
			if (fcn && !ht_uu_find (pfcns, fcn->addr, NULL)) {
				rprj_print_function_script (cur, fcn);
			}
		}
	}
cleanup:
	r_list_free (pvars);
	r_list_free (pbbs);
	ht_uu_free (pfcns);
	free (attrs);
	free (colors);
}

static void rprj_info_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	if (!rprj_entry_has (b, next_entry, RPRJ_INFO_SIZE)) {
		R_LOG_WARN ("Truncated project info entry");
		return;
	}
	R2ProjectInfo cmds = {0};
	if (!rprj_info_read (b, &cmds)) {
		R_LOG_WARN ("Truncated project info entry");
		return;
	}
	const char *name = rprj_st_get (cur->st, cmds.name);
	const char *user = rprj_st_get (cur->st, cmds.user);
	if (!name || !user) {
		R_LOG_WARN ("Invalid project info string index (%u,%u)", cmds.name, cmds.user);
		return;
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOG) {
		r_strbuf_append (cur->out, "    ProjectInfo {\n");
		r_strbuf_appendf (cur->out, "      Name: %s\n", name);
		r_strbuf_appendf (cur->out, "      User: %s\n", user);
		r_strbuf_append (cur->out, "    }\n");
	}
	if (mode & R_CORE_NEWPRJ_MODE_DIFF) {
		const char *cur_name = r_config_get (core->config, "prj.name");
		const char *cur_user = r_config_get (core->config, "cfg.user");
		if (strcmp (r_str_get (cur_name), name)) {
			append_cmdf (cur->out, "e prj.name=%s", r_str_get (cur_name));
		}
		if (strcmp (r_str_get (cur_user), user)) {
			append_cmdf (cur->out, "e cfg.user=%s", r_str_get (cur_user));
		}
	}
}

static void rprj_meta_load(RPrjCursor *cur, int mode, ut64 next_entry, RAnalMetaType type) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	const bool vartype = type == R_META_TYPE_VARTYPE;
	const char *kind = vartype? "type annotation": "comment";
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	HtUU *seen = diff? ht_uu_new0 (): NULL;
	if (diff && !seen) {
		return;
	}
	while (rprj_entry_remaining (b, next_entry) >= RPRJ_CMNT_SIZE) {
		const ut64 at = r_buf_at (b);
		R2ProjectComment cmnt;
		if (!rprj_cmnt_read (b, &cmnt)) {
			R_LOG_WARN ("Truncated %s record at 0x%08"PFMT64x, kind, at);
			break;
		}
		const char *cmnt_text = rprj_st_get (cur->st, cmnt.text);
		if (!cmnt_text) {
			R_LOG_WARN ("Invalid %s string index %u", kind, cmnt.text);
			continue;
		}
		R2ProjectAddr addr = { .mod = cmnt.mod, .delta = cmnt.delta };
		ut64 va = UT64_MAX;
		if (!rprj_mod_va (cur, &addr, &va)) {
			R_LOG_WARN ("Cannot resolve address for %s %s", kind, cmnt_text);
			continue;
		}
		char *b64 = sdb_encode ((const ut8 *)cmnt_text, strlen (cmnt_text));
		if (b64) {
			char *cmd = r_str_newf (vartype? "Ct= base64:%s": "CCu base64:%s", b64);
			if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
				append_cmdf (cur->out, "@0x%08"PFMT64x"'%s", va, cmd);
			}
			if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
				r_core_call_at (core, va, cmd);
			}
			free (cmd);
			free (b64);
		}
		if (diff) {
			ht_uu_insert (seen, va, 1);
			const char *current = r_meta_get_string (core->anal, type, va);
			if (strcmp (r_str_get (current), cmnt_text)) {
				rprj_print_meta_script (cur, type, va, current);
			}
		}
	}
	if (diff) {
		RIntervalTreeIter it;
		RAnalMetaItem *item;
		r_interval_tree_foreach (&core->anal->meta, it, item) {
			RIntervalNode *node = r_interval_tree_iter_get (&it);
			if (item->type == type && !ht_uu_find (seen, node->start, NULL)) {
				rprj_print_meta_script (cur, type, node->start, item->str);
			}
		}
	}
	ht_uu_free (seen);
}

static void rprj_cmnt_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	rprj_meta_load (cur, mode, next_entry, R_META_TYPE_COMMENT);
}

static void rprj_vart_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	rprj_meta_load (cur, mode, next_entry, R_META_TYPE_VARTYPE);
}

static void rprj_fmt_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	while (rprj_entry_has (b, next_entry, RPRJ_CMNT_SIZE)) {
		R2ProjectComment format;
		if (!rprj_cmnt_read (b, &format)) {
			break;
		}
		const char *text = rprj_st_get (cur->st, format.text);
		R2ProjectAddr addr = { .mod = format.mod, .delta = format.delta };
		ut64 va, end;
		if (!text || !format.size || !rprj_mod_va (cur, &addr, &va)
			|| r_add_overflow (va, format.size - 1, &end)) {
			R_LOG_WARN ("Invalid format record");
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      0x%08" PFMT64x " %" PFMT64u " %s\n", va, format.size, text);
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			r_meta_set (cur->core->anal, R_META_TYPE_FORMAT, va, format.size, text);
		}
	}
	if (rprj_entry_remaining (b, next_entry)) {
		R_LOG_WARN ("Truncated format record");
	}
}

static void rprj_xref_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	ut32 count = 0;
	if (!rprj_entry_has (b, next_entry, sizeof (count)) || !rprj_read_le32 (b, &count)) {
		R_LOG_WARN ("Truncated xref entry");
		return;
	}
	const ut64 bmax = rprj_entry_remaining (b, next_entry) / RPRJ_XREF_SIZE;
	if (count > bmax) {
		R_LOG_WARN ("Invalid xref record count %u", count);
		count = (ut32)bmax;
	}
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	RList *seen = diff? r_list_newf (free): NULL;
	ut32 i;
	for (i = 0; i < count; i++) {
		R2ProjectXref xref;
		if (!rprj_entry_has (b, next_entry, RPRJ_XREF_SIZE) || !rprj_xref_read (b, &xref)) {
			R_LOG_WARN ("Truncated xref record %u/%u", i, count);
			break;
		}
		ut64 from = UT64_MAX;
		ut64 to = UT64_MAX;
		if (!rprj_mod_va (cur, &xref.from, &from) || !rprj_mod_va (cur, &xref.to, &to)) {
			R_LOG_WARN ("Cannot resolve xref record %u/%u", i, count);
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			append_cmdf (cur->out, "ax%c 0x%08"PFMT64x" 0x%08"PFMT64x,
				(char)R_ANAL_REF_TYPE_MASK (xref.type), to, from);
		}
		if (diff) {
			R2ProjectDiffXref *dx = R_NEW (R2ProjectDiffXref);
			dx->from = from;
			dx->to = to;
			dx->type = xref.type;
			r_list_append (seen, dx);
			RVecAnalRef *refs = r_anal_refs_get (core->anal, from);
			bool found = false;
			if (refs) {
				RAnalRef *ref;
				R_VEC_FOREACH (refs, ref) {
					if (ref->at == from && ref->addr == to
							&& R_ANAL_REF_TYPE_MASK (ref->type) == R_ANAL_REF_TYPE_MASK (xref.type)) {
						found = true;
						break;
					}
				}
				RVecAnalRef_free (refs);
			}
			if (!found) {
				append_cmdf (cur->out, "ax- 0x%08"PFMT64x" 0x%08"PFMT64x, to, from);
			}
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
			r_anal_xrefs_set (core->anal, from, to, xref.type);
		}
	}
	if (diff) {
		RVecAnalRef *refs = r_anal_refs_get (core->anal, UT64_MAX);
		if (refs) {
			RAnalRef *ref;
			R_VEC_FOREACH (refs, ref) {
				if (!rprj_diff_xref_find (seen, ref->at, ref->addr, ref->type)) {
					rprj_print_xref_script (cur, ref);
				}
			}
			RVecAnalRef_free (refs);
		}
	}
	r_list_free (seen);
}

static void rprj_hint_apply(RPrjCursor *cur, int mode, ut64 va, ut32 hint_kind, int value, HtUU *seen) {
	RCore *core = cur->core;
	const bool immbase = hint_kind == 1;
	const RAnalAddrHintType ht = immbase? R_ANAL_ADDR_HINT_TYPE_IMMBASE: R_ANAL_ADDR_HINT_TYPE_NEW_BITS;
	if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
		rprj_print_hint_script (cur, va, ht, value);
	}
	if (mode & R_CORE_NEWPRJ_MODE_DIFF) {
		ht_uu_insert (seen, (va << 8) | (ut64)ht, 1);
		int curval = 0;
		if (!rprj_current_hint_value (core->anal, va, ht, &curval) || curval != value) {
			if (curval) {
				rprj_print_hint_script (cur, va, ht, curval);
			} else {
				// bare ah- clears every hint, so the address must be an argument
				append_cmdf (cur->out, "ah- 0x%08"PFMT64x, va);
			}
		}
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOAD) {
		if (immbase) {
			r_anal_hint_set_immbase (core->anal, va, value);
		} else {
			r_anal_hint_set_newbits (core->anal, va, value);
		}
	}
}

static void rprj_hint_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	HtUU *seen = diff? ht_uu_new0 (): NULL;
	if (diff && !seen) {
		return;
	}
	while (rprj_entry_remaining (b, next_entry) >= RPRJ_HINT_SIZE) {
		const ut64 at = r_buf_at (b);
		R2ProjectHint hint;
		if (!rprj_hint_read (b, &hint)) {
			R_LOG_WARN ("Truncated hint record at 0x%08"PFMT64x, at);
			break;
		}
		R2ProjectAddr addr = { .mod = hint.mod, .delta = hint.delta };
		ut64 va = UT64_MAX;
		if (!rprj_mod_va (cur, &addr, &va) || va == UT64_MAX) {
			R_LOG_WARN ("Cannot resolve hint record at 0x%08"PFMT64x, at);
			continue;
		}
		if (hint.kind == 1 || hint.kind == 2) {
			rprj_hint_apply (cur, mode, va, hint.kind, (int)hint.value, seen);
		}
	}
	if (diff) {
		R2ProjectDiffCtx ctx = { cur, seen };
		r_anal_addr_hints_foreach (cur->core->anal, rprj_diff_hints_cb, &ctx);
	}
	ht_uu_free (seen);
}

static const char *rprj_breakpoint_module_name(RPrjCursor *cur, R2ProjectAddr *addr) {
	R2ProjectMod *mod = RVecPrjMod_at (&cur->mods, addr->mod);
	if (!mod) {
		return NULL;
	}
	const char *file = rprj_st_get (cur->st, mod->file);
	return R_STR_ISNOTEMPTY (file)? file: rprj_st_get (cur->st, mod->name);
}

static void rprj_print_breakpoint(RPrjCursor *cur, const RBreakpointItem *bp) {
	r_strbuf_append (cur->out, "'dbb 0\n");
	if (bp->perm & (R_BP_PROT_READ | R_BP_PROT_WRITE | R_BP_PROT_ACCESS)) {
		const int rw = R_BP_PROT_READ | R_BP_PROT_WRITE;
		const char *perm = (bp->perm & R_BP_PROT_ACCESS) || (bp->perm & rw) == rw? "rw"
			: bp->perm & R_BP_PROT_WRITE? "w": "r";
		append_cmdf (cur->out, "dbw 0x%08"PFMT64x" %s", bp->addr, perm);
	} else if (bp->hw == R_BP_TYPE_HW) {
		append_cmdf (cur->out, "dbH 0x%08"PFMT64x, bp->addr);
	} else {
		r_strbuf_appendf (cur->out, "db 0x%08"PFMT64x" @e:dbg.hwbp=false\n", bp->addr);
	}
	if (bp->trace) {
		append_cmdf (cur->out, "dbte 0x%08"PFMT64x, bp->addr);
	}
	if (!bp->enabled || bp->togglehits) {
		append_cmdf (cur->out, "db%c 0x%08"PFMT64x" %d",
			bp->enabled? 'e': 'd', bp->addr, bp->togglehits);
	}
	if (R_STR_ISNOTEMPTY (bp->data)) {
		append_cmdf (cur->out, "dbc 0x%08"PFMT64x" %s", bp->addr, bp->data);
	}
	if (R_STR_ISNOTEMPTY (bp->cond)) {
		append_cmdf (cur->out, "dbC 0x%08"PFMT64x" %s", bp->addr, bp->cond);
	}
	if (R_STR_ISNOTEMPTY (bp->name)) {
		append_cmdf (cur->out, "@0x%08"PFMT64x"'dbn %s", bp->addr, bp->name);
	}
	if (R_STR_ISNOTEMPTY (bp->expr)) {
		append_cmdf (cur->out, "@0x%08"PFMT64x"'dbx %s", bp->addr, bp->expr);
	}
	if (cur->core->dbg && cur->core->dbg->bp->delta) {
		append_cmdf (cur->out, "dbb %"PFMT64d, cur->core->dbg->bp->delta);
	}
}

static bool rprj_breakpoint_differs(const RBreakpointItem *saved, const RBreakpointItem *bp) {
	return bp->size != saved->size || bp->perm != saved->perm || bp->hw != saved->hw
		|| bp->togglehits != saved->togglehits || bp->hits != saved->hits
		|| rprj_breakpoint_flags (bp) != rprj_breakpoint_flags (saved)
		|| strcmp (r_str_get (saved->name), r_str_get (bp->name))
		|| strcmp (r_str_get (saved->data), r_str_get (bp->data))
		|| strcmp (r_str_get (saved->cond), r_str_get (bp->cond))
		|| strcmp (r_str_get (saved->expr), r_str_get (bp->expr));
}

static void rprj_breakpoint_set_string(char **dst, const char *src) {
	free (*dst);
	*dst = R_STR_ISNOTEMPTY (src)? strdup (src): NULL;
}

static void rprj_breakpoint_add(RBreakpoint *bp, const RBreakpointItem *saved) {
	RBreakpointItem *bpi = r_bp_get_at (bp, saved->addr);
	if (bpi && (bpi->internal || bpi->swstep)) {
		return;
	}
	if (bpi && (bpi->size != saved->size || bpi->perm != saved->perm || bpi->hw != saved->hw)) {
		r_bp_del (bp, saved->addr);
		bpi = NULL;
	}
	if (!bpi) {
		// The project address is already rebased; do not apply dbb again.
		const st64 delta = bp->delta;
		bp->delta = 0;
		if (saved->hw == R_BP_TYPE_FAULT) {
			r_bp_add_fault (bp, saved->addr, saved->size, saved->perm);
			bpi = r_bp_get_at (bp, saved->addr);
		} else if (saved->perm & (R_BP_PROT_READ | R_BP_PROT_WRITE | R_BP_PROT_ACCESS)) {
			bpi = r_bp_watch_add (bp, saved->addr, saved->size, saved->hw, saved->perm);
		} else if (saved->hw == R_BP_TYPE_HW) {
			bpi = r_bp_add_hw (bp, saved->addr, saved->size, saved->perm);
		} else {
			bpi = r_bp_add_sw (bp, saved->addr, saved->size, saved->perm);
		}
		bp->delta = delta;
	}
	if (!bpi) {
		R_LOG_WARN ("Cannot restore breakpoint at 0x%08"PFMT64x, saved->addr);
		return;
	}
	rprj_breakpoint_set_string (&bpi->name, saved->name);
	rprj_breakpoint_set_string (&bpi->data, saved->data);
	rprj_breakpoint_set_string (&bpi->cond, saved->cond);
	rprj_breakpoint_set_string (&bpi->expr, saved->expr);
	rprj_breakpoint_set_string (&bpi->module_name, saved->module_name);
	bpi->module_delta = saved->module_delta;
	bpi->delta = bpi->addr - bp->baddr;
	bpi->enabled = saved->enabled;
	bpi->trace = saved->trace;
	bpi->togglehits = saved->togglehits;
	bpi->hits = saved->hits;
}

static void rprj_breakpoint_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	HtUU *seen = diff? ht_uu_new0 (): NULL;
	if (diff && !seen) {
		return;
	}
	while (rprj_entry_remaining (b, next_entry)) {
		const ut64 at = r_buf_at (b);
		R2ProjectBreakpoint bp;
		if (!rprj_entry_has (b, next_entry, RPRJ_BREAKPOINT_SIZE) || !rprj_breakpoint_read (b, &bp)) {
			R_LOG_WARN ("Truncated breakpoint record at 0x%08"PFMT64x, at);
			break;
		}
		ut64 va = UT64_MAX;
		if (!rprj_mod_va (cur, &bp.addr, &va) || va == UT64_MAX) {
			R_LOG_WARN ("Cannot resolve breakpoint record at 0x%08"PFMT64x, at);
			continue;
		}
		// watchpoints, hardware and fault breakpoints cover a range without reading it
		const bool sw = bp.hw == R_BP_TYPE_SW && !(bp.perm & (R_BP_PROT_READ | R_BP_PROT_WRITE | R_BP_PROT_ACCESS));
		if (!bp.size || bp.size > ST32_MAX - 16 || bp.togglehits > ST32_MAX || bp.hits > ST32_MAX
				|| (sw && bp.size > RPRJ_BREAKPOINT_SW_MAXSIZE)
				|| !bp.perm || (bp.perm & ~(R_PERM_RWX | R_BP_PROT_ACCESS))
				|| (bp.hw != R_BP_TYPE_SW && bp.hw != R_BP_TYPE_HW && bp.hw != R_BP_TYPE_FAULT)
				|| (bp.flags & ~(RPRJ_BREAKPOINT_TRACE | RPRJ_BREAKPOINT_ENABLED))) {
			R_LOG_WARN ("Invalid breakpoint record at 0x%08"PFMT64x, at);
			continue;
		}
		RBreakpointItem saved = {
			.addr = va,
			.size = bp.size,
			.perm = bp.perm,
			.hw = bp.hw,
			.enabled = !!(bp.flags & RPRJ_BREAKPOINT_ENABLED),
			.trace = !!(bp.flags & RPRJ_BREAKPOINT_TRACE),
			.togglehits = bp.togglehits,
			.hits = bp.hits,
			.name = (char *)rprj_st_get (cur->st, bp.name),
			.data = (char *)rprj_st_get (cur->st, bp.data),
			.cond = (char *)rprj_st_get (cur->st, bp.cond),
			.expr = (char *)rprj_st_get (cur->st, bp.expr),
			.module_name = (char *)rprj_breakpoint_module_name (cur, &bp.addr),
			.module_delta = bp.addr.mod != UT32_MAX? bp.addr.delta: 0,
		};
		if ((bp.name != UT32_MAX && !saved.name) || (bp.data != UT32_MAX && !saved.data)
				|| (bp.cond != UT32_MAX && !saved.cond) || (bp.expr != UT32_MAX && !saved.expr)) {
			R_LOG_WARN ("Invalid breakpoint strings at 0x%08"PFMT64x, at);
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      0x%08"PFMT64x" size=%u perm=%u hw=%u flags=0x%x name=%s\n",
				va, bp.size, bp.perm, bp.hw, bp.flags, r_str_get (saved.name));
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			rprj_print_breakpoint (cur, &saved);
		}
		if (diff) {
			ht_uu_insert (seen, va, 1);
			RBreakpointItem *curbp = cur->core->dbg && cur->core->dbg->bp
				? r_bp_get_at (cur->core->dbg->bp, va): NULL;
			if (curbp && (curbp->internal || curbp->swstep)) {
				continue;
			}
			if (!curbp) {
				append_cmdf (cur->out, "db- 0x%08"PFMT64x, va);
			} else if (rprj_breakpoint_differs (&saved, curbp)) {
				append_cmdf (cur->out, "db- 0x%08"PFMT64x, va);
				rprj_print_breakpoint (cur, curbp);
			}
		}
		if ((mode & R_CORE_NEWPRJ_MODE_LOAD) && cur->core->dbg && cur->core->dbg->bp) {
			if (cur->sandbox) {
				// breakpoint commands run later on hit, outside the load policy
				saved.data = saved.cond = NULL;
			}
			rprj_breakpoint_add (cur->core->dbg->bp, &saved);
		}
	}
	if (diff && cur->core->dbg && cur->core->dbg->bp) {
		RBreakpointItem *bp;
		RListIter *iter;
		r_list_foreach (cur->core->dbg->bp->bps, iter, bp) {
			if (!bp->internal && !bp->swstep && !ht_uu_find (seen, bp->addr, NULL)) {
				rprj_print_breakpoint (cur, bp);
			}
		}
	}
	ht_uu_free (seen);
}

static void rprj_print_signal_option(RPrjCursor *cur, ut32 signum, ut32 option) {
	if (!option) {
		append_cmdf (cur->out, "dko-%u", signum);
	} else if (option & R_DBG_SIGNAL_CONT) {
		append_cmdf (cur->out, "dko %u cont", signum);
	} else if (option & R_DBG_SIGNAL_SKIP) {
		append_cmdf (cur->out, "dko %u skip", signum);
	}
}

static bool rprj_signal_diff_cb(void *user, const char *k, const char *v) {
	R2ProjectDiffCtx *ctx = (R2ProjectDiffCtx *)user;
	if (!r_str_startswith (k, "cfg.")) {
		return true;
	}
	const int signum = atoi (k + 4);
	const int option = atoi (v);
	if (signum > 0 && option && !ht_uu_find (ctx->seen, (ut64)signum, NULL)) {
		rprj_print_signal_option (ctx->cur, (ut32)signum, (ut32)option);
	}
	return true;
}

static void rprj_signal_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RBuffer *b = cur->b;
	const bool diff = (mode & R_CORE_NEWPRJ_MODE_DIFF) != 0;
	HtUU *seen = diff? ht_uu_new0 (): NULL;
	if (diff && !seen) {
		return;
	}
	while (rprj_entry_remaining (b, next_entry)) {
		const ut64 at = r_buf_at (b);
		R2ProjectSignal sig;
		if (!rprj_entry_has (b, next_entry, RPRJ_SIGNAL_SIZE) || !rprj_signal_read (b, &sig)) {
			R_LOG_WARN ("Truncated signal record at 0x%08"PFMT64x, at);
			break;
		}
		if (!sig.signum || sig.signum > ST32_MAX || (sig.option & ~(R_DBG_SIGNAL_CONT | R_DBG_SIGNAL_SKIP))) {
			R_LOG_WARN ("Invalid signal record at 0x%08"PFMT64x, at);
			continue;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      signal=%u option=%u\n", sig.signum, sig.option);
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			rprj_print_signal_option (cur, sig.signum, sig.option);
		}
		if (diff) {
			ht_uu_insert (seen, (ut64)sig.signum, 1);
			const int option = cur->core->dbg? r_debug_signal_what (cur->core->dbg, (int)sig.signum): 0;
			if (option != (int)sig.option) {
				rprj_print_signal_option (cur, sig.signum, (ut32)option);
			}
		}
		if ((mode & R_CORE_NEWPRJ_MODE_LOAD) && cur->core->dbg) {
			r_debug_signal_setup (cur->core->dbg, (int)sig.signum, (int)sig.option);
		}
	}
	if (diff && cur->core->dbg && cur->core->dbg->sgnls) {
		R2ProjectDiffCtx ctx = { cur, seen };
		sdb_foreach (cur->core->dbg->sgnls, rprj_signal_diff_cb, &ctx);
	}
	ht_uu_free (seen);
}

static void rprj_strs_log(RPrjCursor *cur, const ut8 *data, ut32 data_size) {
	ut64 i = 0;
	while (i < data_size) {
		const ut8 *nul = memchr (data + i, 0, data_size - i);
		if (!nul) {
			break;
		}
		const ut32 len = (ut32)(nul - (data + i));
		r_strbuf_appendf (cur->out, "      => (%u) %s\n", len, (const char *)data + i);
		i += len + 1;
	}
}

static void rprj_cmds_load(RPrjCursor *cur, int mode, ut64 next_entry) {
	RCore *core = cur->core;
	RBuffer *b = cur->b;
	if (mode & R_CORE_NEWPRJ_MODE_LOG) {
		r_strbuf_append (cur->out, "    [\n");
	}
	while (r_buf_at (b) < next_entry) {
		char *script;
		if (!rprj_string_read (b, next_entry, &script)) {
			R_LOG_ERROR ("Cannot read string");
			break;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (cur->out, "      '%s'\n", script);
		}
		if ((mode & R_CORE_NEWPRJ_MODE_CMD) && cur->run_cmds) {
			r_core_cmd0 (core, script);
		}
		free (script);
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOG) {
		r_strbuf_append (cur->out, "    ]\n");
	}
}

// Show the commands and config changes that require approval.
static int rprj_cmds_list(RPrjCursor *cur, RStrBuf *sb) {
	RBuffer *b = cur->b;
	const ut64 last = r_buf_size (b);
	ut64 at = RPRJ_HEADER_SIZE;
	R2ProjectEntry entry;
	int count = 0;
	while (at < last && rprj_entry_read (b, at, last, &entry)) {
		const ut64 next_entry = at + entry.size;
		ut32 n, k, v;
		char *script;
		if (entry.type == RPRJ_CMDS) {
			while (r_buf_at (b) < next_entry && rprj_string_read (b, next_entry, &script)) {
				char *escaped = r_str_escape_utf8 (script, false, true);
				r_strbuf_appendf (sb, "  %s\n", escaped);
				free (escaped);
				free (script);
				count++;
			}
		} else if (entry.type == RPRJ_EVAL && rprj_entry_has (b, next_entry, 4) && rprj_read_le32 (b, &n)) {
			while (n-- > 0 && rprj_entry_has (b, next_entry, 8) && rprj_read_le32 (b, &k) && rprj_read_le32 (b, &v)) {
				const char *name = rprj_st_get (cur->st, k);
				const char *value = rprj_st_get (cur->st, v);
				if (name && value) {
					const RConfigNode *node = r_config_node_get (cur->core->config, name);
					if (!rprj_eval_needs_approval (node, name, value) || (node && !strcmp (node->value, value))) {
						continue;
					}
					char *escaped_name = r_str_escape_utf8 (name, false, true);
					char *escaped = r_str_escape_utf8 (value, false, true);
					r_strbuf_appendf (sb, "  e %s=%s\n", escaped_name, escaped);
					free (escaped_name);
					free (escaped);
					count++;
				}
			}
		}
		at = next_entry;
	}
	return count;
}

// embedded commands only run after the user reviews and accepts them
static bool rprj_cmds_approve(RPrjCursor *cur) {
	if (cur->sandbox) {
		return false;
	}
	RCore *core = cur->core;
	RStrBuf *sb = r_strbuf_new ("");
	const int count = rprj_cmds_list (cur, sb);
	bool run = false;
	if (count && r_cons_is_interactive (core->cons)) {
		r_cons_printf (core->cons, "This project runs %d embedded command(s):\n%s", count, r_strbuf_get (sb));
		r_cons_flush (core->cons);
		run = r_cons_yesno (core->cons, 'n', "Run them? (y/N)");
		if (!run) {
			R_LOG_INFO ("Skipping %d commands embedded in the project", count);
		}
	} else if (count) {
		R_LOG_WARN ("Skipping %d commands embedded in the project, load it with scr.interactive=true to review them", count);
	}
	r_strbuf_free (sb);
	return run;
}

static bool rprj_load_mods(RPrjCursor *cur, RInterval mods, int mode) {
	const size_t count = mods.size / RPRJ_REGION_SIZE;
	if (!count) {
		return true;
	}
	if (r_buf_seek (cur->b, mods.addr, SEEK_SET) < 0 || !RVecPrjMod_reserve (&cur->mods, count)) {
		return false;
	}
	size_t i;
	for (i = 0; i < count; i++) {
		R2ProjectMod *mod = RVecPrjMod_emplace_back (&cur->mods);
		if (!mod || !rprj_region_read (cur->b, mod, &mod->csum)) {
			R_LOG_ERROR ("Cannot read mod");
			return false;
		}
		R_LOG_DEBUG ("MOD: %s + 0x%08"PFMT64x, rprj_st_get (cur->st, mod->name), mod->vmin);
	}
	// Opening a project restores maps at the recorded addresses.
	if (!(mode & R_CORE_NEWPRJ_MODE_RIO)) {
		rprj_mods_rebase (cur);
	}
	return true;
}

static char *rprj_load(RCore *core, RBuffer *b, int mode, bool sandbox) {
	R2ProjectHeader hdr;
	if (!rprj_header_read (b, &hdr)) {
		R_LOG_ERROR ("Invalid file type");
		return NULL;
	}
	if (hdr.version < 5 || hdr.version > RPRJ_VERSION) {
		R_LOG_ERROR ("Unsupported project version %d (this build understands version %d)", hdr.version, RPRJ_VERSION);
		return NULL;
	}
	R2ProjectStringTable st = {0};
	RStrBuf *out = r_strbuf_new ("");
	RPrjCursor cur = {
		.core = core,
		.st = &st,
		.b = b,
		.out = out,
		.sandbox = sandbox,
	};
	if (mode & R_CORE_NEWPRJ_MODE_LOG) {
		r_strbuf_append (out, "Project {\n");
		r_strbuf_append (out, "  Header {\n");
		r_strbuf_appendf (out, "    magic = 0x%08x OK\n", hdr.magic);
		r_strbuf_appendf (out, "    version = %d\n", hdr.version);
		r_strbuf_append (out, "  }\n");
	}
	RVecPrjMod_init (&cur.mods);
	bool valid = false;
	RInterval maps = {0}, mods = {0};
	ut64 bsz;
	const ut8 *data = r_buf_data (b, &bsz);
	if (!data || !rprj_find_tables (&cur, data, bsz, &maps, &mods)) {
		goto done;
	}
	cur.run_cmds = (mode & (R_CORE_NEWPRJ_MODE_LOAD | R_CORE_NEWPRJ_MODE_CMD)) && rprj_cmds_approve (&cur);
	if (mode & R_CORE_NEWPRJ_MODE_RIO) {
		if (core->dbg) {
			r_bp_del_all (core->dbg->bp);
			r_debug_signal_fini (core->dbg);
			r_debug_signal_init (core->dbg);
		}
		r_core_cmd0 (core, "o--");
		sdb_foreach (core->anal->sdb, rprj_global_clear_cb, core->anal->sdb);
		r_config_set (core->config, "prj.name", "");
		if (maps.size && r_buf_seek (b, maps.addr, SEEK_SET) >= 0) {
			rprj_maps_restore (&cur, r_itv_end (maps));
		}
	}
	if (!rprj_load_mods (&cur, mods, mode)) {
		goto done;
	}

	R2ProjectEntry entry;
	ut64 entry_at = RPRJ_HEADER_SIZE;
	const ut8 *owners = NULL;
	ut32 nowners = 0;
	int n = 0;
	while (entry_at < bsz) {
		if (!rprj_entry_read (b, entry_at, bsz, &entry)) {
			goto done;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_appendf (out, "  Entry<%s> {\n", rprj_entry_type_tostring (entry.type));
			r_strbuf_appendf (out, "    type = 0x%02x\n", entry.type);
			r_strbuf_appendf (out, "    size = %d\n", entry.size);
		}
		if (mode & R_CORE_NEWPRJ_MODE_SCRIPT) {
			r_strbuf_appendf (out, "'f entry%d.%s=0x%08"PFMT64x"\n", n, rprj_entry_type_tostring (entry.type), r_buf_at (b));
		}
		const ut64 next_entry = entry_at + entry.size;
		switch (entry.type) {
		case RPRJ_STRS:
			if (mode & R_CORE_NEWPRJ_MODE_LOG) {
				rprj_strs_log (&cur, data + entry_at + RPRJ_ENTRY_SIZE, entry.size - RPRJ_ENTRY_SIZE);
			}
			break;
		case RPRJ_MODS:
		case RPRJ_MAPS:
			break;
		case RPRJ_CMDS:
			rprj_cmds_load (&cur, mode, next_entry);
			break;
		case RPRJ_INFO:
			rprj_info_load (&cur, mode, next_entry);
			break;
		case RPRJ_CMNT:
			rprj_cmnt_load (&cur, mode, next_entry);
			break;
		case RPRJ_VART:
			rprj_vart_load (&cur, mode, next_entry);
			break;
		case RPRJ_FMT:
			rprj_fmt_load (&cur, mode, next_entry);
			break;
		case RPRJ_TYPE:
			rprj_type_load (&cur, mode, next_entry);
			break;
		case RPRJ_TLNK:
			rprj_sdb_addr_load (&cur, mode, next_entry, false);
			break;
		case RPRJ_GLOB:
			rprj_sdb_addr_load (&cur, mode, next_entry, true);
			break;
		case RPRJ_FLAG:
			rprj_flag_load (&cur, mode, next_entry);
			break;
		case RPRJ_EVAL:
			rprj_eval_load (&cur, mode, next_entry);
			break;
		case RPRJ_XREF:
			rprj_xref_load (&cur, mode, next_entry);
			break;
		case RPRJ_OWNERS:
			owners = data + entry_at + RPRJ_ENTRY_SIZE;
			nowners = (entry.size - RPRJ_ENTRY_SIZE) / RPRJ_OWNER_SIZE;
			break;
		case RPRJ_FUNC:
			rprj_function_load (&cur, mode, next_entry, owners, nowners);
			nowners = 0;
			break;
		case RPRJ_HINT:
			rprj_hint_load (&cur, mode, next_entry);
			break;
		case RPRJ_BRKP:
			rprj_breakpoint_load (&cur, mode, next_entry);
			break;
		case RPRJ_SIGS:
			rprj_signal_load (&cur, mode, next_entry);
			break;
		}
		if (mode & R_CORE_NEWPRJ_MODE_LOG) {
			r_strbuf_append (out, "  }\n");
		}
		entry_at = next_entry;
		n++;
	}
	if (mode & R_CORE_NEWPRJ_MODE_LOG) {
		r_strbuf_append (out, "}\n");
	}
	valid = true;
done:
	RVecPrjMod_fini (&cur.mods);
	if (!valid) {
		r_strbuf_free (out);
		return NULL;
	}
	return r_strbuf_drain (out);
}

typedef struct {
	RCore *core;
	RBuffer *b;
	int mode;
	bool sandbox;
} RPrjLoad;

static void *rprj_load_cb(void *user) {
	RPrjLoad *load = user;
	return rprj_load (load->core, load->b, load->mode, load->sandbox);
}

// sandboxed loads skip commands and file maps, the scope also confines what remains
static char *r_core_newprj_load(RCore *core, const char *file, int mode) {
	RBuffer *b = r_buf_new_from_file (file);
	if (!b) {
		R_LOG_ERROR ("Cannot open file");
		return NULL;
	}
	const bool prj_sandbox = r_config_get_b (core->config, "prj.sandbox");
	RPrjLoad load = { core, b, mode, prj_sandbox || r_sandbox_enable (false) };
	char *out = prj_sandbox
		? r_sandbox_run (R_SANDBOX_GRAIN_DISK | R_SANDBOX_GRAIN_FILES, rprj_load_cb, &load)
		: rprj_load_cb (&load);
	r_unref (b);
	return out;
}
