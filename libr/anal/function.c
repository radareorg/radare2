/* radare - LGPL - Copyright 2019-2025 - pancake, thestr4ng3r */

#include <r_anal_priv.h>

R_API void r_anal_function_set_owner(RAnalFunction *fcn, const char *module, const char *object) {
	R_RETURN_IF_FAIL (fcn && fcn->anal);
	RStrConstPool *pool = &fcn->anal->constpool;
	fcn->module = R_STR_ISNOTEMPTY (module)? r_str_constpool_get (pool, module): NULL;
	fcn->object = R_STR_ISNOTEMPTY (object)? r_str_constpool_get (pool, object): NULL;
}

static bool get_functions_block_cb(RAnalBlock *block, void *user) {
	RList *list = user;
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (block->fcns, iter, fcn) {
		if (r_list_contains (list, fcn)) {
			continue;
		}
		r_list_push (list, fcn);
	}
	return true;
}

R_API RList *r_anal_get_functions_in(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RList *list = r_list_new ();
	if (list) {
		r_anal_blocks_foreach_in (anal, addr, get_functions_block_cb, list);
	}
	return list;
}

static bool __fcn_exists(RAnal *anal, const char *name, ut64 addr) {
	// check if name is already registered
	bool found = false;
	if (addr == UT64_MAX) {
		R_LOG_ERROR ("Invalid function address (-1) '%s'", name);
		return true;
	}
	if (!name) {
		R_LOG_ERROR ("TODO: Empty function name, we must auto generate one");
		return true;
	}
	RAnalFunction *f = ht_pp_find (anal->ht_name_fun, name, &found);
	if (f && found) {
		if (f->addr != addr) {
			const char *const nopskipmsg = (anal->opt.nopskip)? "Try disabling `e anal.nopskip=false`": "";
			R_LOG_WARN ("Unaligned function '%s' at 0x%08"PFMT64x" (vs 0x%08"PFMT64x")%s", name, addr, f->addr, nopskipmsg);
		}
		return true;
	}
	// check if there's a function already in the given address
	found = false;
	f = ht_up_find (anal->ht_addr_fun, addr, &found);
	if (f && found) {
		R_LOG_WARN ("Function already defined in 0x%08"PFMT64x, addr);
		return true;
	}
	return false;
}

static void function_free(RAnalFunction *fcn);

R_API RAnalFunction *r_anal_function_new(RAnal *anal) {
	// XXX fcn->name is null because its r_anal_create_function the one that must be called
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RAnalFunction *fcn = R_NEW0 (RAnalFunction);
	fcn->anal = anal;
	fcn->addr = UT64_MAX;
	fcn->callconv = r_str_constpool_get (&anal->constpool, r_anal_cc_default (anal));
	fcn->bits = anal->config->bits;
	RVecAnalBlockPtr_init (&fcn->bbs);
	fcn->bbs_sorted = true;
	fcn->diff = r_anal_diff_new ();
	fcn->has_changed = true;
	fcn->bp_frame = true;
	fcn->swift_roles = UT8_MAX;
	fcn->meta._min = UT64_MAX;
	fcn->stack_pop = R_ANAL_CC_STACK_POP_UNKNOWN;
	fcn->meta.numrefs = -1;
	fcn->meta.numcallrefs = -1;
	RVecAnalVarPtr_init (&fcn->vars);
	fcn->ts = r_time_now ();
	r_ref_init (fcn, function_free);
	return fcn;
}

static void function_detach_blocks(RAnalFunction *fcn) {
	r_freeze_detach (&fcn->frozen_bbs);
	RAnalBlock **it;
	R_VEC_FOREACH (&fcn->bbs, it) {
		r_list_delete_data ((*it)->fcns, fcn);
		r_unref (*it);
	}
	RVecAnalBlockPtr_fini (&fcn->bbs);
	fcn->meta._min = UT64_MAX;
}

R_IPI void r_anal_function_unregister(void *data) {
	RAnalFunction *fcn = data;
	RAnal *anal = fcn->anal;
	fcn->registered = false;
	ht_up_delete (anal->ht_addr_fun, fcn->addr);
	ht_pp_delete (anal->ht_name_fun, fcn->name);
	function_detach_blocks (fcn);
	r_unref (fcn);
}

static void function_free(RAnalFunction *fcn) {
	function_detach_blocks (fcn);
	ht_up_free (fcn->inst_vars);
	r_anal_function_vars_fini (fcn);

	ht_up_free (fcn->labels);
	ht_pp_free (fcn->label_addrs);

	free (fcn->name);
	free (fcn->realname);
	free (fcn->pin);
	free (fcn->fingerprint);
	r_anal_diff_free (fcn->diff);
	r_list_free (fcn->imports);
	free (fcn);
}

R_API void r_anal_function_free(R_OWNED RAnalFunction *fcn) {
	if (fcn && !fcn->registered) {
		function_detach_blocks (fcn);
	}
	r_unref (fcn);
}

// names come from binaries and users and reach terminals and generated r2 scripts
static bool function_name_filter(char *s) {
	bool changed = false;
	char *p;
	for (p = s; p && *p; p++) {
		if ((ut8)*p < ' ' || *p == 0x7f || *p == ';' || *p == '`' || *p == '|') {
			*p = '_';
			changed = true;
		}
	}
	return changed;
}

R_API bool r_anal_add_function(RAnal *anal, RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (anal && fcn && fcn->anal == anal, false);
	if (fcn->registered) {
		return false;
	}
	bool filtered = function_name_filter (fcn->name);
	if (R_STR_ISEMPTY (fcn->name)) {
		R_LOG_WARN ("Unnamed function at 0x%08"PFMT64x, fcn->addr);
		// r_sys_breakpoint ();
		free (fcn->name);
		const char *fcnprefix = r_anal_fcn_prefix_at (anal, fcn->addr);
		fcn->name = r_str_newf ("%s.%"PFMT64x, fcnprefix, fcn->addr);
	}
	if (filtered && !r_anal_function_rename_unique (fcn, fcn->name)) {
		return false;
	}
	if (__fcn_exists (anal, fcn->name, fcn->addr)) {
		return false;
	}
	// The address is final here, so a bare dyncc marker resolves against it.
	r_anal_function_store_callconv (anal, fcn, fcn->callconv);
	if (anal->cb.on_fcn_new) {
		anal->cb.on_fcn_new (anal, anal->user, fcn);
	}
	if (!ht_pp_insert (anal->ht_name_fun, fcn->name, fcn)) {
		return false;
	}
	if (!ht_up_insert (anal->ht_addr_fun, fcn->addr, fcn)) {
		ht_pp_delete (anal->ht_name_fun, fcn->name);
		return false;
	}
	R_MASK_SET (fcn->attrs, R_ANAL_FCN_ATTR_NORETURN, r_anal_noreturn_at_addr (anal, fcn->addr));
	// Keep the caller's reference until the notifications finish.
	r_list_append (anal->fcns, r_ref (fcn));
	fcn->registered = true;
	if (anal->flg_fcn_set) {
		anal->flg_fcn_set (anal->flb.f, fcn->name, fcn->addr, r_anal_function_size_from_entry (fcn));
	}
	if (fcn->registered) {
		REventFunction event = { .addr = fcn->addr, .fcn = fcn };
		r_event_send (anal->ev, R_EVENT_FUNCTION_ADDED, &event);
	}
	if (!fcn->registered) {
		return false;
	}
	r_unref (fcn);
	return true;
}

R_API RAnalFunction *r_anal_create_function(RAnal *anal, const char *name, ut64 addr, int type, RAnalDiff *diff) {
	R_RETURN_VAL_IF_FAIL (anal && addr != UT64_MAX, NULL);
	RAnalFunction *fcn = r_anal_function_new (anal);
	fcn->addr = addr;
	fcn->type = type;
	fcn->callconv = r_str_constpool_get (&anal->constpool, r_anal_cc_default (anal));
	fcn->bits = anal->config->bits;
	if (name) {
		free (fcn->name);
		fcn->name = strdup (name);
	} else {
		const char *fcnprefix = r_anal_fcn_prefix_at (anal, fcn->addr);
		fcn->name = r_str_newf ("%s.%08"PFMT64x, fcnprefix, fcn->addr);
	}
	if (diff) {
		fcn->diff->type = diff->type;
		fcn->diff->addr = diff->addr;
		R_FREE (fcn->diff->name);
		if (diff->name) {
			fcn->diff->name = strdup (diff->name);
		}
	}
	if (!r_anal_add_function (anal, fcn)) {
		r_anal_function_free (fcn);
		return NULL;
	}
	return fcn;
}

R_API bool r_anal_function_delete(RAnal *anal, RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (anal && fcn && fcn->anal == anal, false);
	if (!fcn->registered) {
		return false;
	}
	ut64 fcn_addr = fcn->addr;
	bool found = r_list_delete_data (anal->fcns, fcn);
	if (found) {
		REventFunction event = { .addr = fcn_addr };
		r_event_send (anal->ev, R_EVENT_FUNCTION_DELETED, &event);
	}
	return found;
}

R_API RAnalFunction *r_anal_get_function_at(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	bool found = false;
	RAnalFunction *f = ht_up_find (anal->ht_addr_fun, addr, &found);
	if (f && found) {
		return f;
	}
	return NULL;
}

R_API bool r_anal_function_relocate(RAnalFunction *fcn, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (fcn, false);
	RAnal *anal = fcn->anal;
	if (fcn->addr == addr) {
		return true;
	}
	if (r_anal_get_function_at (anal, addr)) {
		return false;
	}
	if (fcn->registered) {
		if (!ht_up_insert (anal->ht_addr_fun, addr, fcn)) {
			return false;
		}
		ht_up_delete (anal->ht_addr_fun, fcn->addr);
	}
	fcn->addr = addr;
	fcn->meta.numrefs = -1;
	return true;
}

R_API bool r_anal_function_rename(RAnalFunction *fcn, const char *name) {
	R_RETURN_VAL_IF_FAIL (fcn && R_STR_ISNOTEMPTY (name), false);
	RAnal *anal = fcn->anal;
	char *newname = strdup (name);
	if (!newname) {
		return false;
	}
	function_name_filter (newname);
	RAnalFunction *existing = ht_pp_find (anal->ht_name_fun, newname, NULL);
	if (existing || (fcn->name && !strcmp (fcn->name, newname))) {
		free (newname);
		return !existing || existing == fcn;
	}
	char *oldname = fcn->name;
	const bool registered = fcn->registered;
	if (registered) {
		if (!ht_pp_insert (anal->ht_name_fun, newname, fcn)) {
			free (newname);
			return false;
		}
		ht_pp_delete (anal->ht_name_fun, oldname);
	}
	fcn->name = newname;
	(void)r_ref (fcn);
	REventFunction event = { .addr = fcn->addr, .fcn = fcn };
	r_event_send (anal->ev, R_EVENT_FUNCTION_RENAMED, &event);
	if (registered && fcn->registered && anal->cb.on_fcn_rename) {
		anal->cb.on_fcn_rename (anal, anal->user, fcn, oldname);
	}
	free (oldname);
	r_unref (fcn);
	return true;
}

static int find_bb_cmp(RAnalBlock *const *a, const void *b) {
	ut64 addr = *(const ut64 *)b;
	return ((*a)->addr > addr) - ((*a)->addr < addr);
}

static int bb_addr_cmp(RAnalBlock *const *a, RAnalBlock *const *b) {
	return find_bb_cmp (a, &(*b)->addr);
}

R_API void r_anal_function_sort_blocks(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn);
	if (!fcn->bbs_sorted) {
		r_freeze_detach (&fcn->frozen_bbs);
		RVecAnalBlockPtr_sort (&fcn->bbs, bb_addr_cmp);
		fcn->bbs_sorted = true;
	}
}

R_API RFreeze *r_anal_freeze_functions(RAnal *anal) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	return r_freeze_list (anal->fcns, R_REF_LAYOUT (RAnalFunction));
}

R_API RFreeze *r_anal_function_freeze_blocks(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	return r_freeze_vec (&fcn->frozen_bbs, &fcn->bbs, RAnalBlock);
}

R_API RAnalBlock *r_anal_function_bbget_at(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (fcn && addr != UT64_MAX, NULL);
	if (!fcn->bbs_sorted) {
		RAnalBlock *bb = r_anal_get_block_at (fcn->anal, addr);
		return bb && r_list_contains (bb->fcns, fcn)? bb: NULL;
	}
	RAnalBlock **start = R_VEC_START_ITER (&fcn->bbs);
	RAnalBlock **end = R_VEC_END_ITER (&fcn->bbs);
	if (start == end || addr < start[0]->addr || addr > end[-1]->addr) {
		return NULL;
	}
	RAnalBlock **bb = RVecAnalBlockPtr_find_sorted (&fcn->bbs, &addr, find_bb_cmp);
	return bb? *bb: NULL;
}

R_API void r_anal_function_add_block(RAnalFunction *fcn, RAnalBlock *bb) {
	R_RETURN_IF_FAIL (fcn && bb);
	if (r_list_contains (bb->fcns, fcn)) {
		return;
	}
	size_t len = RVecAnalBlockPtr_length (&fcn->bbs);
	if (fcn->bbs_sorted && len && (*RVecAnalBlockPtr_last (&fcn->bbs))->addr > bb->addr) {
		fcn->bbs_sorted = false;
	}
	r_freeze_detach (&fcn->frozen_bbs);
	RAnalBlock **slot = RVecAnalBlockPtr_emplace_back (&fcn->bbs);
	if (!slot) {
		return;
	}
	*slot = bb;
	r_list_append (bb->fcns, fcn);
	(void)r_ref (bb);
	fcn->meta.numcallrefs = -1;

	if (fcn->meta._min != UT64_MAX) {
		if (bb->addr + bb->size > fcn->meta._max) {
			fcn->meta._max = bb->addr + bb->size;
		}
		if (bb->addr < fcn->meta._min) {
			fcn->meta._min = bb->addr;
		}
	}

	if (fcn->anal->cb.on_fcn_bb_new) {
		fcn->anal->cb.on_fcn_bb_new (fcn->anal, fcn->anal->user, fcn, bb);
	}
}

static int find_bb_ptr_cmp(RAnalBlock *const *a, const void *b) {
	return *a != b;
}

R_API void r_anal_function_remove_block(RAnalFunction *fcn, RAnalBlock *bb) {
	R_RETURN_IF_FAIL (fcn && bb);
	size_t idx = fcn->bbs_sorted
		? RVecAnalBlockPtr_find_sorted_index (&fcn->bbs, &bb->addr, find_bb_cmp)
		: RVecAnalBlockPtr_find_index (&fcn->bbs, bb, find_bb_ptr_cmp);
	if (idx == SZT_MAX || *RVecAnalBlockPtr_at (&fcn->bbs, idx) != bb) {
		return;
	}
	r_freeze_detach (&fcn->frozen_bbs);
	r_list_delete_data (bb->fcns, fcn);

	if (fcn->meta._min != UT64_MAX
		&& (fcn->meta._min == bb->addr || fcn->meta._max == bb->addr + bb->size)) {
		// If a block is removed at the beginning or end, updating min/max is not trivial anymore, just invalidate
		fcn->meta._min = UT64_MAX;
	}

	RVecAnalBlockPtr_remove (&fcn->bbs, idx);
	fcn->meta.numcallrefs = -1;
	r_unref (bb);
}

static void ensure_fcn_range(RAnalFunction *fcn) {
	if (fcn->meta._min != UT64_MAX) { // recalculate only if invalid
		return;
	}
	ut64 minval = UT64_MAX;
	ut64 maxval = UT64_MIN;
	RAnalBlock *block;
	RAnalBlock **iter;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		block = *iter;
		if (block->addr < minval) {
			minval = block->addr;
		}
		if (block->addr + block->size > maxval) {
			maxval = block->addr + block->size;
		}
	}
	fcn->meta._min = minval;
	fcn->meta._max = minval == UT64_MAX ? UT64_MAX : maxval;
}

R_API ut64 r_anal_function_linear_size(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	ensure_fcn_range (fcn);
	return fcn->meta._max - fcn->meta._min;
}

R_API ut64 r_anal_function_min_addr(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	ensure_fcn_range (fcn);
	return fcn->meta._min;
}

R_API ut64 r_anal_function_max_addr(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	ensure_fcn_range (fcn);
	return fcn->meta._max;
}



R_API ut64 r_anal_function_size_from_entry(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	ensure_fcn_range (fcn);
	return fcn->meta._min == UT64_MAX ? 0 : fcn->meta._max - fcn->addr;
}

R_API ut64 r_anal_function_realsize(const RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, UT64_MAX);
	RAnalBlock **iter;
	RAnalBlock *bb;
	ut64 sz = 0;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		sz += bb->size;
	}
	return sz;
}

static bool fcn_in_cb(RAnalBlock *block, void *user) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (block->fcns, iter, fcn) {
		if (fcn == user) {
			return false;
		}
	}
	return true;
}

R_API bool r_anal_function_contains(RAnalFunction *fcn, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (fcn, false);
	if (addr == UT64_MAX) {
		return false;
	}
	// fcn_in_cb breaks with false if it finds the fcn
	return !r_anal_blocks_foreach_in (fcn->anal, addr, fcn_in_cb, fcn);
}

R_API bool r_anal_function_was_modified(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, false);
	RAnalBlock **it;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, it) {
		bb = *it;
		if (r_anal_block_was_modified (bb)) {
			return true;
		}
	}
	return false;
}

R_API int r_anal_function_coverage(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	int total = (int)RVecAnalBlockPtr_length (&fcn->bbs);
	if (total == 0) {
		return 0;
	}
	RAnalBlock **iter;
	RAnalBlock *bb;
	int traced = 0;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->traced != 0) {
			traced++;
		}
	}
	return (traced * 100) / total;
}

// The convention a bare "dyncc" stands for: what the bin plugin says about the
// function's address, or "reg" when nothing does. Only once the address is known.
static const char *resolved_callconv(RAnal *anal, RAnalFunction *fcn, const char *callconv) {
	if (strcmp (callconv, "dyncc") || fcn->addr == UT64_MAX) {
		return callconv;
	}
	const char *resolved = anal->binb.get_cc? anal->binb.get_cc (anal->binb.bin, fcn->addr): NULL;
	return resolved? resolved: "reg";
}

// Store the convention a caller decided on, resolved. The one writer; a
// NULL or empty name clears the convention, and interning a name that fails
// leaves the function as it was.
R_API bool r_anal_function_store_callconv(RAnal *anal, RAnalFunction *fcn, const char *callconv) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, false);
	const char *pooled = NULL;
	if (R_STR_ISNOTEMPTY (callconv)) {
		pooled = r_str_constpool_get (&anal->constpool, resolved_callconv (anal, fcn, callconv));
		if (!pooled) {
			return false;
		}
	}
	const char *self = pooled? r_anal_cc_roleloc (anal, pooled, r_str_startswith (pooled, "dyncc:")? "T": "self"): NULL;
	R_MASK_SET (fcn->attrs, R_ANAL_FCN_ATTR_METHOD, R_STR_ISNOTEMPTY (self));
	if (fcn->callconv == pooled) {
		return true;
	}
	fcn->callconv = pooled;
	return true;
}

// The convention a user named, which has to be one the target defines.
R_API bool r_anal_function_set_callconv(RAnal *anal, RAnalFunction *fcn, const char *callconv) {
	R_RETURN_VAL_IF_FAIL (anal && fcn && R_STR_ISNOTEMPTY (callconv), false);
	if (!r_anal_cc_exist (anal, callconv)) {
		return false;
	}
	return r_anal_function_store_callconv (anal, fcn, callconv);
}

typedef struct {
	RGraph *graph;
	HtUP *nodes;
	RGraphNode *from;
} EdgeCtx;

// a successor outside the function (tail jump, noreturn split) is not an edge
static bool add_edge_cb(ut64 addr, void *user) {
	EdgeCtx *ctx = user;
	RGraphNode *to = ht_up_find (ctx->nodes, addr, NULL);
	if (to) {
		r_graph_add_edge (ctx->graph, ctx->from, to);
	}
	return true;
}

R_API RGraph *r_anal_function_get_graph(RAnalFunction *fcn, RGraphNode **node_ptr, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (fcn && !RVecAnalBlockPtr_empty (&fcn->bbs), NULL);
	HtUP *nodes = ht_up_new0 ();
	RGraph *g = r_graph_new ();
	if (node_ptr) {
		*node_ptr = NULL;
	}
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		RGraphNode *node = r_graph_add_node (g, bb);
		if (node_ptr && !node_ptr[0] && bb->addr <= addr && addr < (bb->addr + bb->size)) {
			*node_ptr = node;
		}
		ht_up_insert (nodes, bb->addr, node);
	}
	EdgeCtx ctx = { g, nodes, NULL };
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->jump == UT64_MAX && bb->fail == UT64_MAX && (!bb->switch_op || r_list_empty (bb->switch_op->cases))) {
			continue;
		}
		ctx.from = ht_up_find (nodes, bb->addr, NULL);
		r_anal_block_successor_addrs_foreach (bb, add_edge_cb, &ctx);
	}
	ht_up_free (nodes);
	return g;
}

R_API bool r_anal_function_switches_foreach(RAnalFunction *fcn, RAnalFunctionSwitchCb cb, void *user) {
	R_RETURN_VAL_IF_FAIL (fcn && cb, false);
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (!bb || !bb->switch_op) {
			continue;
		}
		if (!cb (fcn, bb, bb->switch_op, user)) {
			return false;
		}
	}
	return true;
}
