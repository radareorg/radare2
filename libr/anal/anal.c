/* radare - LGPL - Copyright 2009-2025 - pancake, nibble */

#include <r_anal.h>
#include <r_anal_priv.h>
#include <r_core.h>
#include "signature_priv.h"
#include <config.h>
#include "../config.h"
#include "../util/cmd_priv.h"

R_LIB_VERSION(r_anal);

#define DEFAULT_FCNPREFIX_RADIUS 0x1000

static RAnalPlugin *anal_static_plugins[] = {
	R_ANAL_STATIC_PLUGINS
};

static const char *r_anal_choose_fcnprefix(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, "fcn");

	const char *defpfx = anal->opt.defprefix;
	if (R_STR_ISEMPTY (defpfx)) {
		defpfx = "fcn";
	}
	if (!anal->opt.dynprefix || !anal->flb.f) {
		return defpfx;
	}
	if (!anal->flb.f) {
		return defpfx;
	}
	const char *marker = anal->opt.prefix_marker;
	if (R_STR_ISEMPTY (marker)) {
		marker = "pfx.fcn.";
	}
	ut64 radius = anal->opt.prefix_radius ? anal->opt.prefix_radius : DEFAULT_FCNPREFIX_RADIUS;
#if 0
	RFlagItem *fi = r_flag_closest_in_space (anal->flb.f, "prefix", addr, radius);
	if (fi && !r_str_startswith (fi->name, marker)) {
		return defpfx;
	}
#else
	// Find closest flag in "prefix" space and validate marker
	RFlagItem *fi = r_flag_closest_with_prefix (anal->flb.f, marker, addr, radius);
#endif
	if (!fi || R_STR_ISEMPTY (fi->name)) {
		return defpfx;
	}
	const char *suffix = fi->name + strlen (marker);
	return *suffix? suffix: defpfx;
}

static bool has_byte_prefix(const ut8 *buf, int len, ut8 byte, int count) {
	if (!buf || len < count || count < 1) {
		return false;
	}
	int i;
	for (i = 0; i < count; i++) {
		if (buf[i] != byte) {
			return false;
		}
	}
	return true;
}

R_API bool r_anal_is_invalid_code(RAnal *anal, const ut8 *buf, int len, bool check_zeros) {
	R_RETURN_VAL_IF_FAIL (buf && len > 0, false);
	int prefix_count = anal && anal->opt.nonull > 0 ? anal->opt.nonull : 32;
	prefix_count = R_MAX (prefix_count, 1);
	prefix_count = R_MIN (prefix_count, 32);
	return (check_zeros && has_byte_prefix (buf, len, 0x00, prefix_count))
		|| has_byte_prefix (buf, len, 0xff, prefix_count);
}

R_API void r_anal_set_limits(RAnal *anal, ut64 from, ut64 to) {
	free (anal->limit);
	anal->limit = R_NEW0 (RAnalRange);
	anal->limit->from = from;
	anal->limit->to = to;
}

R_API void r_anal_unset_limits(RAnal *anal) {
	R_RETURN_IF_FAIL (anal);
	R_FREE (anal->limit);
}

static void meta_unset_for(REvent *ev, int type, void *user, void *data) {
	RSpaces *s = (RSpaces *)ev->user;
	RAnal *anal = container_of (s, RAnal, meta_spaces);
	RSpaceEvent *se = (RSpaceEvent *)data;
	r_meta_space_unset_for (anal, se->data.unset.space);
}

static void meta_count_for(REvent *ev, int type, void *user, void *data) {
	RSpaces *s = (RSpaces *)ev->user;
	RAnal *anal = container_of (s, RAnal, meta_spaces);
	RSpaceEvent *se = (RSpaceEvent *)data;
	se->res = r_meta_space_count_for (anal, se->data.count.space);
}

static void zign_unset_for(REvent *ev, int type, void *user, void *data) {
	RSpaces *s = (RSpaces *)ev->user;
	RAnal *anal = container_of (s, RAnal, zign_spaces);
	RSpaceEvent *se = (RSpaceEvent *)data;
	r_sign_space_unset_for (anal, se->data.unset.space);
}

static void zign_count_for(REvent *ev, int type, void *user, void *data) {
	RSpaces *s = (RSpaces *)ev->user;
	RAnal *anal = container_of (s, RAnal, zign_spaces);
	RSpaceEvent *se = (RSpaceEvent *)data;
	se->res = r_sign_space_count_for (anal, se->data.count.space);
}

static void zign_rename_for(REvent *ev, int type, void *user, void *data) {
	RSpaces *s = (RSpaces *)ev->user;
	RAnal *anal = container_of (s, RAnal, zign_spaces);
	RSpaceEvent *se = (RSpaceEvent *)data;
	r_sign_space_rename_for (anal, se->data.rename.space,
		se->data.rename.oldname, se->data.rename.newname);
}

void r_anal_hint_storage_init(RAnal *a);
void r_anal_hint_storage_fini(RAnal *a);

static void r_meta_item_free(void *_item) {
	if (_item) {
		RAnalMetaItem *item = _item;
		free (item->str);
		free (item);
	}
}

static bool anal_esil_mem_switch(void *mem, ut32 idx) {
	RAnal *anal = mem;
	return anal->iob.bank_use (anal->iob.io, idx);
}

static bool anal_esil_mem_read(void *mem, ut64 addr, ut8 *buf, int len) {
	RAnal *anal = mem;
	if (R_UNLIKELY (r_anal_esil_mem_wraps (anal->esil, addr, len))) {
		if (anal->esil->addrmask == UT64_MAX) {
			memset (buf, 0xff, len);
			return false;
		}
		return r_anal_esil_mem_wrap (anal->esil, addr, buf, NULL, len);
	}
	memset (buf, 0xff, len);
	RIORegion region;
	if (!anal->iob.get_region_at (anal->iob.io, &region, addr)) {
		return true;	//XXX: should be false
	}
	if (!(region.perm & R_PERM_R)) {
		return false;
	}
	if (!r_itv_contain (region.itv, addr + len - 1)) {
		const int _len = r_itv_end (region.itv) - addr;
		return anal_esil_mem_read (mem, r_itv_end (region.itv), &buf[_len], len - _len)
			&& anal->iob.read_at (anal->iob.io, addr, buf, _len) == _len;
	}
	// do not set esil->trap or esil->trap_code here. esil handles that on it's own
	// do not invoke esil cmd_ioer, it does not exist anymore. core_esil is supposed to handle this
	return anal->iob.read_at (anal->iob.io, addr, buf, len) == len;
}

static bool anal_esil_mem_write(void *mem, ut64 addr, const ut8 *buf, int len) {
	RAnal *anal = mem;
	if (R_UNLIKELY (r_anal_esil_mem_wraps (anal->esil, addr, len))) {
		return anal->esil->addrmask != UT64_MAX && r_anal_esil_mem_wrap (anal->esil, addr, NULL, buf, len);
	}
	RIORegion region;
	if (!r_anal_esil_writable_region (&anal->iob, &region, addr)) {
		return false;
	}
	if (!r_itv_contain (region.itv, addr + len - 1)) {
		const int _len = r_itv_end (region.itv) - addr;
		return anal_esil_mem_write (mem, r_itv_end (region.itv), &buf[_len], len - _len)
			&& anal->iob.write_at (anal->iob.io, addr, buf, _len);
	}
	// do not set esil->trap or esil->trap_code here. esil handles that on it's own
	// do not invoke esil cmd_ioer, it does not exist anymore. core_esil is supposed to handle this
	return anal->iob.write_at (anal->iob.io, addr, buf, len);
}

static bool anal_esil_set_bits(void *user, int bits) {
	RAnal *anal = user;
	if (anal->coreb.core && anal->coreb.setArchBits) {
		anal->coreb.setArchBits (anal->coreb.core, NULL, bits);
		return true;
	}
	return r_anal_set_bits (anal, bits);
}

// every key write to the convention db lands here, whichever caller made it
static void cc_changed(Sdb *s, void *user, const char *k, const char *v) {
	RAnal *anal = user;
	R_ANAL_PRIV (anal)->cc_generation++;
	r_anal_cc_cache_reset (anal);
}

// Take nullable RArchConfig as argument?
R_API RAnal *r_anal_new(void) {
	RAnal *anal = R_NEW0 (RAnal);
	if (!r_str_constpool_init (&anal->constpool)) {
		free (anal);
		return NULL;
	}
	anal->cmpval = UT64_MAX;
	anal->lea_jmptbl_ip = UT64_MAX;
	anal->priv = R_NEW0 (RAnalPriv);
	R_ANAL_PRIV (anal)->types_dirty = true;
	anal->bb_tree = NULL;
	anal->ht_addr_fun = ht_up_new0 ();
	anal->ht_name_fun = ht_pp_new0 ();
	anal->config = r_arch_config_new ();
	anal->arch = r_arch_new ();
	anal->esil_goto_limit = R_ESIL_GOTO_LIMIT;
	anal->opt.stateful = true;
	anal->opt.nopskip = true; // skip nops in code analysis
	anal->opt.hpskip = false; // skip `mov reg,reg` and `lea reg,[reg]`
	anal->opt.vars_maxbbsize = 16 * 1024;
	anal->opt.vars_maxframe = 8 * 1024;
	anal->gp = 0LL;
	anal->sdb = sdb_new0 ();
	anal->cxxabi = R_ANAL_CPP_ABI_ITANIUM;
	anal->opt.noncode = false; // do not analyze data by default
	anal->lock = r_th_lock_new (true);
	r_anal_backtrace_init (anal);
	r_spaces_init (&anal->meta_spaces, "CS");
	r_event_hook (anal->meta_spaces.event, R_SPACE_EVENT_UNSET, meta_unset_for, NULL);
	r_event_hook (anal->meta_spaces.event, R_SPACE_EVENT_COUNT, meta_count_for, NULL);

	r_spaces_init (&anal->zign_spaces, "zs");
	r_event_hook (anal->zign_spaces.event, R_SPACE_EVENT_UNSET, zign_unset_for, NULL);
	r_event_hook (anal->zign_spaces.event, R_SPACE_EVENT_COUNT, zign_count_for, NULL);
	r_event_hook (anal->zign_spaces.event, R_SPACE_EVENT_RENAME, zign_rename_for, NULL);
	r_anal_hint_storage_init (anal);
	anal->threads = r_list_newf (free);
	r_interval_tree_init (&anal->meta, r_meta_item_free);
	anal->sdb_types = sdb_ns (anal->sdb, "types", 1);
	anal->sdb_fmts = sdb_ns (anal->sdb, "spec", 1);
	anal->sdb_cc = sdb_ns (anal->sdb, "cc", 1);
	sdb_hook (anal->sdb_cc, cc_changed, anal);
	anal->sdb_zigns = sdb_ns (anal->sdb, "zigns", 1);
	anal->sdb_classes = sdb_ns (anal->sdb, "classes", 1);
	anal->sdb_classes_attrs = sdb_ns (anal->sdb_classes, "attrs", 1);
	anal->zign_path = strdup ("");
	anal->reg = r_reg_new ();
	REsilOptions esil_opt = r_esil_options (anal->reg, NULL);
	esil_opt.addrsize = 1;
	esil_opt.ifaces.mem = (REsilMemInterface) {
		.mem = anal,
		.mem_switch = anal_esil_mem_switch,
		.mem_read = anal_esil_mem_read,
		.mem_write = anal_esil_mem_write,
	};
	esil_opt.ifaces.util = (REsilUtilInterface) {
		.user = anal,
		.set_bits = anal_esil_set_bits,
	};
	anal->esil = r_esil_new (&esil_opt);
	anal->esil->anal = anal;
	(void)r_anal_pin_init (anal);
	(void)r_anal_xrefs_init (anal);
	anal->diff_thbb = R_ANAL_THRESHOLDBB;
	anal->diff_thfcn = R_ANAL_THRESHOLDFCN;
	anal->syscall = r_syscall_new ();
	r_flag_bind_init (anal->flb);
	anal->last_disasm_reg = NULL;
	anal->stackptr = 0;
	anal->lineswidth = 0;
	anal->fcns = r_list_newf (r_anal_function_unregister);
	anal->leaddrs = NULL;
	anal->imports = r_list_newf (free);
	r_libstore_new (&anal->libstore, anal, anal_static_plugins, (RListFree)r_anal_plugin_free, NULL, (RLibPluginAddCb)r_anal_plugin_add, NULL);
	R_DIRTY_SET (anal);
	return anal;
}

R_API bool r_anal_plugin_remove(RAnal *anal, RAnalPlugin *plugin) {
	R_RETURN_VAL_IF_FAIL (anal && plugin, false);
	// XXX TODO
	return true;
}

R_API void r_anal_plugin_free(RAnalPlugin *p) {
	if (p && p->fini) {
		p->fini (NULL);
	}
}

void __block_free_rb(RBNode *node, void *user);

static void anal_priv_free(RAnal * R_NONNULL a) {
	r_anal_cc_cache_reset (a);
	ht_up_free (R_ANAL_PRIV (a)->reg_usage);
	free (R_ANAL_PRIV (a)->types_libraries);
	sdb_free (R_ANAL_PRIV (a)->types_index);
	free (R_ANAL_PRIV (a)->types_subsystem);
	free (R_ANAL_PRIV (a)->dir_prefix);
	free (a->priv);
}

R_API void r_anal_free(RAnal *a) {
	if (!a) {
		return;
	}
	// sdb_cc outlives anal when another sdb holds a reference to anal->sdb
	sdb_unhook (a->sdb_cc, cc_changed);
	/* TODO: Free anals here */
	free (a->pincmd);
	r_list_free (a->fcns);
	ht_up_free (a->ht_addr_fun);
	ht_pp_free (a->ht_name_fun);
	if (a->visited) {
		r_bitset_free (a->visited);
	}
	RVecAnalAddr_fini (&a->tailcalls);
	r_anal_hint_storage_fini (a);
	r_anal_xrefs_free (a);
	r_th_lock_free (a->lock);
	r_interval_tree_fini (&a->meta);
	r_unref (a->config);
	r_arch_free (a->arch);
	a->arch = NULL;
	free (a->zign_path);
	free (a->opt.tparser);
	r_libstore_free (a->libstore);
	r_rbtree_free (a->bb_tree, __block_free_rb, NULL);
	r_spaces_fini (&a->meta_spaces);
	r_spaces_fini (&a->zign_spaces);
	r_anal_pin_fini (a);
	r_syscall_free (a->syscall);
	r_unref (a->reg);
	r_list_free (a->threads);
	r_list_free (a->leaddrs);
	sdb_free (a->sdb);
	a->esil->anal = NULL;
	r_esil_free (a->esil);
	r_reg_arena_free (a->last_disasm_reg);
	r_list_free (a->imports);
	r_str_constpool_fini (&a->constpool);
	r_anal_backtrace_fini (a);
	anal_priv_free (a);
	free (a);
}

R_API void r_anal_set_user_ptr(RAnal *anal, void *user) {
	anal->user = user;
}

R_API bool r_anal_plugin_add(RAnal *anal, RAnalPlugin *foo) {
	R_RETURN_VAL_IF_FAIL (anal && foo, false);
	if (foo->init) {
		foo->init (anal);
	}
	r_list_append (anal->libstore->plugins, foo);
	return true;
}


R_API char *r_anal_mnemonics(RAnal *anal, int id, bool json) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RArchSession *session = R_UNWRAP3 (anal, arch, session);
	RArchPluginMnemonicsCallback am = R_UNWRAP3 (session, plugin, mnemonics);
	return am? am (session, id, json): NULL;
}

R_API bool r_anal_use(RAnal *anal, const char *name) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	char *old_arch = anal->config && *anal->config->arch? strdup (anal->config->arch): NULL;
	if (anal->arch) {
		bool res = r_arch_use (anal->arch, anal->config, name);
		if (res) {
			RArchSession *session = anal->arch->session;
			const char *new_arch = session && session->plugin? session->plugin->arch: name;
			r_arch_config_use (anal->config, new_arch);
	//		anal->cur = NULL;
			r_anal_set_reg_profile (anal, NULL);
			if (!old_arch || !new_arch || strcmp (old_arch, new_arch)) {
				R_ANAL_PRIV (anal)->types_dirty = true;
				r_anal_types_prepare (anal);
			}
			free (old_arch);
			return true;
		}
	}
	free (old_arch);
	// R_LOG_DEBUG ("no plugin found");
	return false;
}

R_API char *r_anal_get_reg_profile(RAnal *anal) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RArchSession *session = R_UNWRAP3 (anal, arch, session);
	RArchPluginRegistersCallback regs = R_UNWRAP3 (session, plugin, regs);
	return regs? regs (session): NULL;
}

// R2_600 review this:
// deprecate.. or at least reuse get_reg_profile...
R_DEPRECATE R_API bool r_anal_set_reg_profile(RAnal *anal, const char *p) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	char *rp = NULL;
	bool ret = false;
	if (!p) {
		rp = r_anal_get_reg_profile (anal);
		p = (const char *)rp;
	}
	if (R_STR_ISNOTEMPTY (p)) {
		if (anal->config) {
			r_reg_set_endian (anal->reg, anal->config->endian);
		}
		ret = r_reg_set_profile_string (anal->reg, p);
	}
	free (rp);
	return ret;
}

R_API bool r_anal_set_triplet(RAnal *anal, const char * R_NULLABLE os, const char * R_NULLABLE arch, int bits) {
	R_RETURN_VAL_IF_FAIL (anal && anal->config, false);
	if (R_STR_ISEMPTY (os)) {
		os = R_SYS_OS;
	}
	if (R_STR_ISEMPTY (arch)) {
		arch = anal->config->arch;
	}
	if (bits < 1) {
		bits = anal->config->bits;
	}
	const bool os_changed = !anal->config->os || strcmp (anal->config->os, os);
	if (os_changed) {
		char *copy = strdup (os);
		if (!copy) {
			return false;
		}
		free (anal->config->os);
		anal->config->os = copy;
		R_ANAL_PRIV (anal)->types_dirty = true;
	}
	if (bits != anal->config->bits) {
		return r_anal_set_bits (anal, bits);
	}
	if (os_changed) {
		// os-dependent register aliases (e.g. arm64 =SN) must follow
		r_anal_set_reg_profile (anal, NULL);
		r_anal_types_prepare (anal);
	}
	return true;
}

R_API bool r_anal_set_os(RAnal *anal, const char *os) {
	R_RETURN_VAL_IF_FAIL (anal && os, false);
	return r_anal_set_triplet (anal, os, NULL, -1);
}

R_API bool r_anal_set_bits(RAnal *anal, int bits) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	int obits = anal->config->bits;
	r_arch_config_set_bits (anal->config, bits);
	r_arch_set_bits (anal->arch, bits);
	if (bits != obits) {
		r_anal_set_reg_profile (anal, NULL);
		// loads only when the new bits select other type databases (arm/thumb do not)
		r_anal_types_prepare (anal);
	}
	return true;
}

// see 'aobm' command
R_API ut8 *r_anal_mask(RAnal *anal, int size, const ut8 *data, ut64 at) {
	R_RETURN_VAL_IF_FAIL (anal && data && size > 0, NULL);

	RAnalOp *op = r_anal_op_new ();
	if (!op) {
		return NULL;
	}
	ut8 *ret = r_mem_set (0xff, size);
	if (!ret) {
		free (op);
		return NULL;
	}

	// TODO: use the bitfliping thing to guess the mask in here
	const bool x86 = !strcmp (anal->config->arch, "x86");
	int idx = 0;
	while (idx < size) {
		int oplen = r_anal_op (anal, op, at, data + idx, size - idx,
			R_ARCH_OP_MASK_BASIC | (x86? R_ARCH_OP_MASK_VAL: 0));
		if (oplen < 1) {
			break;
		}
		// plugins can report the full length of an instruction that does not fit
		const int len = R_MIN (oplen, size - idx);
		bool arithmetic_immediate = false;
		const RArchValue *dst = RVecRArchValue_at (&op->dsts, 0);
		const char *reg = dst? dst->reg: NULL;
		const bool stack_reg = reg && (!strcmp (reg, "rsp")
			|| !strcmp (reg, "esp") || !strcmp (reg, "sp"));
		if (x86 && !stack_reg && (st64)op->val > 10) {
			switch (op->type & R_ANAL_OP_TYPE_MASK) {
			case R_ANAL_OP_TYPE_ADD:
			case R_ANAL_OP_TYPE_SUB:
			case R_ANAL_OP_TYPE_MUL:
			case R_ANAL_OP_TYPE_AND:
			case R_ANAL_OP_TYPE_OR:
			case R_ANAL_OP_TYPE_XOR:
				arithmetic_immediate = true;
				break;
			}
		}
		if ((op->ptr != UT64_MAX || op->jump != UT64_MAX || arithmetic_immediate)
				&& op->nopcode > 0 && op->nopcode < len) {
			memset (ret + idx + op->nopcode, 0, len - op->nopcode);
		}
		idx += oplen;
		at += oplen;
		r_anal_op_fini (op);
	}

	r_anal_op_free (op);
	return ret;
}

R_API void r_anal_trace_bb(RAnal *anal, ut64 addr) {
	R_RETURN_IF_FAIL (anal);
	RAnalBlock *bb = r_anal_get_block_at (anal, addr);
	if (bb && !bb->traced) {
		bb->traced = true;
		R_DIRTY_SET (anal);
	}
}

R_API RList* r_anal_get_fcns(RAnal *anal) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	return anal->fcns;
}

R_API bool r_anal_op_is_eob(RAnalOp *op) {
	R_RETURN_VAL_IF_FAIL (op, false);
	if (op->eob) {
		return true;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_IJMP:
	case R_ANAL_OP_TYPE_IRJMP:
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_RET:
	case R_ANAL_OP_TYPE_CRET:
	case R_ANAL_OP_TYPE_COND | R_ANAL_OP_TYPE_TRAP:
	case R_ANAL_OP_TYPE_TRAP:
		return true;
	default:
		return false;
	}
}

R_API void r_anal_purge(RAnal *anal) {
	R_RETURN_IF_FAIL (anal);
	r_anal_hint_clear (anal, R_ANAL_ADDR_HINT_TYPE_ALL);
	r_interval_tree_fini (&anal->meta);
	r_interval_tree_init (&anal->meta, r_meta_item_free);
	sdb_reset (anal->sdb_types);
	sdb_reset (anal->sdb_zigns);
	sdb_reset (anal->sdb_classes);
	sdb_reset (anal->sdb_classes_attrs);
	r_anal_pin_fini (anal);
	r_anal_pin_init (anal);
	r_anal_cc_reset (anal);
	r_list_purge (anal->fcns);
	(void)r_anal_xrefs_init (anal);
	r_anal_purge_imports (anal);
}

R_API bool r_anal_is_aligned(RAnal *anal, const ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	const int align = r_arch_info (anal->arch, R_ARCH_INFO_CODE_ALIGN);
	return align <= 1 || !(addr % align);
}

typedef struct {
	RAnal *anal;
	RStrBuf *sb;
} NoreturnListCtx;

static bool __nonreturn_print_commands(void *p, const char *k, const char *v) {
	NoreturnListCtx *ctx = p;
	if (!strcmp (v, "func")) {
		char *query = r_str_newf ("func.%s.noreturn", k);
		if (sdb_bool_get (ctx->anal->sdb_types, query, NULL)) {
			append_cmdf (ctx->sb, "tnn %s", k);
		}
		free (query);
	}
	if (r_str_startswith (k, "addr.")) {
		append_cmdf (ctx->sb, "tna 0x%s %s", k + 5, v);
	}
	return true;
}

static bool __nonreturn_print(void *p, const char *k, const char *v) {
	NoreturnListCtx *ctx = p;
	if (r_str_startswith (k, "func.") && r_str_endswith (k, ".noreturn") && r_str_is_true (v)) {
		// the name may hold dots (a demangled variadic one does): strip the suffix, not at a dot
		const int len = strlen (k) - strlen ("func.") - strlen (".noreturn");
		r_strbuf_appendf (ctx->sb, "%.*s\n", len, k + strlen ("func."));
	}
	if (r_str_startswith (k, "addr.")) {
		char *off;
		if (!(off = strdup (k + strlen ("addr.")))) {
			return 1;
		}
		char *ptr = strstr (off, ".noreturn");
		if (ptr) {
			*ptr = 0;
			r_strbuf_appendf (ctx->sb, "0x%s\n", off);
		}
		free (off);
	}
	return true;
}

R_API char *r_anal_noreturn_list(RAnal *anal, int mode) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	NoreturnListCtx ctx = { anal, r_strbuf_new ("") };
	switch (mode) {
	case 1:
	case '*':
	case 'r':
		sdb_foreach (anal->sdb_types, __nonreturn_print_commands, &ctx);
		break;
	default:
		sdb_foreach (anal->sdb_types, __nonreturn_print, &ctx);
		break;
	}
	return r_strbuf_drain (ctx.sb);
}

#define K_NORET_ADDR(x) r_strf ("addr.%"PFMT64x".noreturn", x)

static void noreturn_set_attr(RAnal *anal, ut64 addr, bool enable) {
	RAnalFunction *fcn = r_anal_get_function_at (anal, addr);
	if (fcn) {
		r_anal_function_set_attr (fcn, R_ANAL_FCN_ATTR_NORETURN, enable);
	}
}

static bool noreturn_set(RAnal *anal, const char *name, ut64 addr, bool enable) {
	Sdb *types = anal->sdb_types;
	const char *value = enable? "true": "";
	if (addr != UT64_MAX) {
		if (!enable && !r_anal_noreturn_at_addr (anal, addr)) {
			return false;
		}
		r_strf_buffer (64);
		if (!sdb_set (types, K_NORET_ADDR (addr), value, 0)) {
			return false;
		}
		noreturn_set_attr (anal, addr, enable);
		return true;
	}
	if (R_STR_ISEMPTY (name)) {
		return false;
	}
	const char *current = noreturn_value (types, name);
	char *key = current? NULL: function_signature_name_key (types, name, true);
	const char *type_name = key? key: name;
	if (!enable) {
		if (!r_str_is_true (key? noreturn_value (types, key): current)) {
			free (key);
			return false;
		}
		r_anal_noreturn_clear_attrs (anal, type_name);
	}
	bool ok = sdb_setf (types, value, 0, "func.%s.noreturn", type_name);
	free (key);
	return ok;
}

R_API bool r_anal_noreturn_add(RAnal *anal, const char * R_NULLABLE name, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	return noreturn_set (anal, name, addr, true);
}

static bool noreturn_drop_cb(void *user, const char *key, const char *value) {
	RAnal *anal = user;
	if (!r_str_endswith (key, ".noreturn") || !r_str_is_true (value)) {
		return true;
	}
	if (r_str_startswith (key, "addr.")) {
		const ut64 addr = strtoull (key + strlen ("addr."), NULL, 16);
		r_strf_buffer (64);
		if (!strcmp (key, K_NORET_ADDR (addr))) {
			noreturn_set_attr (anal, addr, false);
		}
	} else if (!r_str_startswith (key, "func.")) {
		return true;
	}
	return sdb_unset (anal->sdb_types, key, 0);
}

R_API bool r_anal_noreturn_drop(RAnal *anal, const char *expr) {
	R_RETURN_VAL_IF_FAIL (anal && expr, false);
	const char *name = r_str_trim_head_ro (expr);
	if (!strcmp (name, "*")) {
		r_anal_noreturn_clear_attrs (anal, NULL);
		return sdb_foreach (anal->sdb_types, noreturn_drop_cb, anal);
	}
	if (!*name) {
		return false;
	}
	RFlag *flags = anal->flb.f;
	RFlagItem *flag = flags? r_flag_get (flags, name): NULL;
	const char *err = NULL;
	ut64 addr = flag? flag->addr: r_num_math_err (flags? flags->num: NULL, name, &err);
	if (!err && noreturn_set (anal, NULL, addr, false)) {
		return true;
	}
	return !r_str_startswith (name, "0x") && noreturn_set (anal, name, UT64_MAX, false);
}

R_API bool r_anal_noreturn_at_addr(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	r_strf_buffer (64);
	return sdb_bool_get (anal->sdb_types, K_NORET_ADDR (addr), NULL);
}

#define MAX_NORETURN_DEPTH 32

static ut64 noreturn_target(RAnal *anal, ut64 addr) {
	if (addr == UT64_MAX || !anal->iob.read_at) {
		return UT64_MAX;
	}
	ut8 buf[16];
	const int len = anal->iob.read_at (anal->iob.io, addr, buf, sizeof (buf));
	if (len < 1 || len > sizeof (buf)) {
		return UT64_MAX;
	}
	RAnalOp op;
	const int size = r_anal_op (anal, &op, addr, buf, len, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_VAL);
	if (size < 1 || size > len) {
		r_anal_op_fini (&op);
		return UT64_MAX;
	}
	ut64 target = UT64_MAX;
	switch (op.type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_JMP:
		target = op.jump != UT64_MAX? op.jump: op.ptr;
		break;
	case R_ANAL_OP_TYPE_UCALL:
	case R_ANAL_OP_TYPE_RCALL:
	case R_ANAL_OP_TYPE_ICALL:
	case R_ANAL_OP_TYPE_IRCALL:
		target = op.ptr;
		break;
	case R_ANAL_OP_TYPE_CALL:
		target = op.jump;
		break;
	}
	r_anal_op_fini (&op);
	return target == addr? UT64_MAX: target;
}

R_API bool r_anal_noreturn_at(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	// Bound chains of calls and jumps when anal.noret.refs follows a cycle.
	int depth;
	for (depth = 0; depth < MAX_NORETURN_DEPTH && addr != UT64_MAX; depth++) {
		const char *value = noreturn_lookup (anal, addr, NULL, NULL);
		if (value) {
			return r_str_is_true (value);
		}
		if (!anal->opt.recursive_noreturn) {
			break;
		}
		addr = noreturn_target (anal, addr);
	}
	return false;
}

R_API const char * R_NONNULL r_anal_fcn_prefix_at(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, "fcn");
	return r_anal_choose_fcnprefix (anal, addr);
}

R_API void r_anal_bind(RAnal *anal, RAnalBind *b) {
	R_RETURN_IF_FAIL (anal && b);
	b->anal = anal;
	b->get_fcn_in = r_anal_get_fcn_in;
	b->get_hint = r_anal_hint_get;
	b->encode = (RAnalEncode)r_anal_opasm; // TODO rename to encode.. and use r_arch_encode when all plugs are moved
	b->decode = (RAnalDecode)r_anal_op; // TODO rename to decode
	b->opinit = r_anal_op_init;
	b->mnemonics = r_anal_mnemonics;
	b->opfini = r_anal_op_fini;
	b->use = r_anal_use;
}

R_API RList *r_anal_preludes(RAnal *anal) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	if (anal->arch->session) {
		const char *const a = anal->arch->session? anal->arch->session->config->arch: "";
		const char *const b = anal->config->arch;
		if (!strcmp (a, b)) {
			RList *l = r_list_newf ((RListFree)r_search_keyword_free);
			RList *ap = r_arch_session_preludes (anal->arch->session);
			RListIter *iter;
			char *s;
			r_list_foreach (ap, iter, s) {
				r_list_append (l, r_search_keyword_new_hexstr (s, NULL));
			}
			r_list_free (ap);
			return l;
		}
	}
	return NULL;
}

// Match the same repeating mask as the keyword search used by aap.
static bool match_prelude(const RSearchKeyword *kw, const ut8 *data, int len) {
	if (!kw || kw->keyword_length > len) {
		return false;
	}
	if (!kw->binmask_length) {
		return !memcmp (data, kw->bin_keyword, kw->keyword_length);
	}
	int i;
	for (i = 0; i < kw->keyword_length; i++) {
		if ((data[i] ^ kw->bin_keyword[i]) & kw->bin_binmask[i % kw->binmask_length]) {
			return false;
		}
	}
	return true;
}

R_API bool r_anal_is_prelude(RAnal *anal, ut64 addr, const ut8 *data, int len) {
	R_RETURN_VAL_IF_FAIL (anal, false);
	if (addr == UT64_MAX) {
		return false;
	}
	ut8 *owned = NULL;
	RFlagItem *flag = anal->flag_get (anal->flb.f, false, addr); // XXX should get a list
	if (flag) {
		if (r_str_startswith (flag->name, "func.")) {
			return true;
		}
		if (r_str_startswith (flag->name, "fcn.")) {
			return true;
		}
		if (r_str_startswith (flag->name, "sym.")) {
			return true;
		}
	}
	if (!data) {
		const int maxis = r_arch_info (anal->arch, R_ARCH_INFO_MAXOP_SIZE);
		owned = malloc (maxis);
		if (!owned) {
			return false;
		}
		data = owned;
		len = anal->iob.read_at (anal->iob.io, addr, (ut8 *)owned, maxis);
		if (len < 1) {
			free (owned);
			return false;
		}
	}
	RList *l = r_anal_preludes (anal);
	if (l) {
		RSearchKeyword *kw;
		RListIter *iter;
		r_list_foreach (l, iter, kw) {
			if (match_prelude (kw, data, len)) {
				r_list_free (l);
				free (owned);
				return true;
			}
		}
		r_list_free (l);
	}
	free (owned);
	return false;
}

R_API void r_anal_add_import(RAnal *anal, const char *imp) {
	RListIter *it;
	const char *eimp;
	r_list_foreach (anal->imports, it, eimp) {
		if (!strcmp (eimp, imp)) {
			return;
		}
	}
	char *cimp = strdup (imp);
	if (!cimp) {
		return;
	}
	R_DIRTY_SET (anal);
	r_list_push (anal->imports, cimp);
}

R_API void r_anal_remove_import(RAnal *anal, const char *imp) {
	RListIter *it;
	const char *eimp;
	r_list_foreach (anal->imports, it, eimp) {
		if (!strcmp (eimp, imp)) {
			R_DIRTY_SET (anal);
			r_list_delete (anal->imports, it);
			return;
		}
	}
}

R_API void r_anal_purge_imports(RAnal *anal) {
	R_RETURN_IF_FAIL (anal);
	r_list_purge (anal->imports);
	R_DIRTY_SET (anal);
}

R_API char *r_anal_cmd(RAnal *anal, const char *cmd) {
	R_RETURN_VAL_IF_FAIL (anal && cmd, NULL);
	RListIter *iter;
	RAnalPlugin *ap;
	char *res = NULL;
	r_list_foreach (anal->libstore->plugins, iter, ap) {
		if (ap->cmd) {
			res = ap->cmd (anal, cmd);
			if (res) {
				return res;
			}
		}
	}
	return NULL;
}
