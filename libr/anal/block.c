/* radare - LGPL - Copyright 2019-2025 - pancake, thestr4ng3r */

#include <r_anal_priv.h>
#include <r_hash.h>
#include <r_core.h>

typedef struct recurse_depth_first_ctx_t {
	RAnalBlock *bb;
	RListIter *switch_it;
} RecurseDepthFirstCtx;

R_VEC_TYPE(RVecRecurseDepthFirstCtx, RecurseDepthFirstCtx);

#define unwrap(rbnode) container_of(rbnode, RAnalBlock, _rb)

// rename to instr_at
R_API ut64 r_anal_block_ninstr(RAnalBlock *block, int pos) {
	R_RETURN_VAL_IF_FAIL (block, UT64_MAX);
	if (pos < 1) {
		return block->addr;
	}
	if (pos > block->ninstr) {
		return UT64_MAX;
	}
	// ensure pos is > 0 because first check is pos < 1
	return block->addr + block->op_pos[pos - 1];
}

static void __max_end(RBNode *node) {
	RAnalBlock *block = unwrap (node);
	block->_max_end = block->addr + block->size;
	int i;
	for (i = 0; i < 2; i++) {
		if (node->child[i]) {
			ut64 end = unwrap (node->child[i])->_max_end;
			if (end > block->_max_end) {
				block->_max_end = end;
			}
		}
	}
}

static int __bb_addr_cmp(const void *incoming, const RBNode *in_tree, void *user) {
	ut64 incoming_addr = *(ut64 *)incoming;
	const RAnalBlock *in_tree_block = container_of (in_tree, const RAnalBlock, _rb);
	if (in_tree_block) {
		ut64 itaddr = in_tree_block->addr;
		if (incoming_addr < itaddr) {
			return -1;
		}
		if (incoming_addr > itaddr) {
			return 1;
		}
	}
	return 0;
}

#define DFLT_NINSTR 3

static void block_free(RAnalBlock *bb) {
	if (!bb) {
		return;
	}
	RAnal *anal = bb->anal;
	if (anal) {
		if (R_ANAL_PRIV (anal)->reg_usage) {
			ht_up_delete (R_ANAL_PRIV (anal)->reg_usage, (ut64)(size_t)bb);
		}
		// a deleted block kept alive by a reference is no longer in the tree, and its address may have a new block
		if (r_rbtree_find (anal->bb_tree, &bb->addr, __bb_addr_cmp, NULL) == &bb->_rb) {
			r_rbtree_aug_delete (&anal->bb_tree, &bb->addr, __bb_addr_cmp, NULL, NULL, NULL, __max_end);
		}
	}
	free (bb->esil);
	r_anal_cond_free (bb->cond);
	free (bb->fingerprint);
	r_anal_diff_free (bb->diff);
	free (bb->op_bytes);
	r_anal_switch_op_free (bb->switch_op);
	r_list_free (bb->fcns);
	free (bb->op_pos);
	r_reg_arena_free (bb->parent_reg_arena);
	free (bb);
}

static RAnalBlock *block_new(RAnal *a, ut64 addr, ut64 size) {
	RAnalBlock *block = R_NEW0 (RAnalBlock);
	block->addr = addr;
	block->size = size;
	block->anal = a;
	r_ref_init (block, block_free);
	block->jump = UT64_MAX;
	block->fail = UT64_MAX;
#if R2_590
	// use rvec here
#else
	block->op_pos = R_NEWS0 (ut16, DFLT_NINSTR);
	block->op_pos_size = DFLT_NINSTR;
#endif
	block->stackptr = 0;
	block->parent_stackptr = INT_MAX;
	block->cmpval = UT64_MAX;
	block->fcns = r_list_new ();
	if (size) {
		r_anal_block_update_hash (block);
	}
	return block;
}

R_IPI void __block_free_rb(RBNode *node, void *user) {
	RAnalBlock *block = unwrap (node);
	block->anal = NULL;
	r_unref (block);
}

static void block_unref(RAnalBlock *block) {
	r_unref (block);
}

static void block_reset_rb(RBNode *node, void *user) {
	RAnalBlock *block = unwrap (node);
	RListIter *iter;
	RAnalFunction *fcn;
	// Clear owner lists in bulk; release their block references in tree order.
	r_list_foreach (block->fcns, iter, fcn) {
		r_freeze_detach (&fcn->frozen_bbs);
		RVecAnalBlockPtr_clear (&fcn->bbs);
		fcn->meta._min = UT64_MAX;
		fcn->meta.numcallrefs = -1;
	}
	// Functionless blocks retain their creation reference until reset.
	int refs = R_MAX (1, r_list_length (block->fcns));
	r_list_purge (block->fcns);
	block->anal = NULL;
	while (refs-- > 0) {
		r_unref (block);
	}
}

R_API void r_anal_block_reset(RAnal *a) {
	R_RETURN_IF_FAIL (a);
	RBTree tree = a->bb_tree;
	a->bb_tree = NULL;
	ht_up_free (R_ANAL_PRIV (a)->reg_usage);
	R_ANAL_PRIV (a)->reg_usage = NULL;
	r_rbtree_free (tree, block_reset_rb, NULL);
}

R_API RAnalBlock *r_anal_get_block_at(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	if (addr == UT64_MAX || !anal->bb_tree) {
		return NULL;
	}
	RBNode *node = r_rbtree_find (anal->bb_tree, &addr, __bb_addr_cmp, NULL);
	return node? unwrap (node): NULL;
}

// This is a special case of what r_interval_node_all_in () does
static bool all_in(RAnalBlock *node, ut64 addr, RAnalBlockCb cb, void *user) {
	while (node && addr < node->addr) {
		node = unwrap (node->_rb.child[0]);
	}
	if (!node || addr >= node->_max_end) {
		return true;
	}
	if (addr < node->addr + node->size && !cb (node, user)) {
		return false;
	}
	return all_in (unwrap (node->_rb.child[0]), addr, cb, user)
		&& all_in (unwrap (node->_rb.child[1]), addr, cb, user);
}

R_API bool r_anal_blocks_foreach_in(RAnal *anal, ut64 addr, RAnalBlockCb cb, void *user) {
	return all_in (anal->bb_tree? unwrap (anal->bb_tree): NULL, addr, cb, user);
}

static bool block_list_cb(RAnalBlock *block, void *user) {
	RList *list = user;
	r_list_push (list, r_ref (block));
	return true;
}

R_API RList *r_anal_get_blocks_in(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RList *list = r_list_newf ((RListFree)block_unref);
	if (list) {
		r_anal_blocks_foreach_in (anal, addr, block_list_cb, list);
	}
	return list;
}

static void all_intersect(RAnalBlock *node, ut64 addr, ut64 end, RAnalBlockCb cb, void *user) {
	while (node && end <= node->addr) {
		node = unwrap (node->_rb.child[0]);
	}
	if (!node || addr >= node->_max_end) {
		return;
	}
	if (addr < node->addr + node->size) {
		cb (node, user);
	}
	all_intersect (unwrap (node->_rb.child[0]), addr, end, cb, user);
	all_intersect (unwrap (node->_rb.child[1]), addr, end, cb, user);
}

R_API void r_anal_blocks_foreach_intersect(RAnal *anal, ut64 addr, ut64 size, RAnalBlockCb cb, void *user) {
	all_intersect (anal->bb_tree? unwrap (anal->bb_tree): NULL, addr, addr + size, cb, user);
}

R_API RList *r_anal_get_blocks_intersect(RAnal *anal, ut64 addr, ut64 size) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	RList *list = r_list_newf ((RListFree)block_unref);
	if (R_LIKELY (list)) {
		r_anal_blocks_foreach_intersect (anal, addr, size, block_list_cb, list);
	}
	return list;
}

R_API RAnalBlock *r_anal_create_block(RAnal *anal, ut64 addr, ut64 size) {
	R_RETURN_VAL_IF_FAIL (anal, NULL);
	// UT64_MAX is never found by r_anal_get_block_at, so it can't be kept unique in bb_tree
	if (addr == UT64_MAX || r_anal_get_block_at (anal, addr)) {
		return NULL;
	}
	R_CRITICAL_ENTER (anal);
	RAnalBlock *block = block_new (anal, addr, size);
	if (block) {
		r_rbtree_aug_insert (&anal->bb_tree, &block->addr, &block->_rb, __bb_addr_cmp, NULL, __max_end);
	}
	R_CRITICAL_LEAVE (anal);
	return block;
}

R_API void r_anal_delete_block_at(RAnal *anal, ut64 addr) {
	RAnalBlock *bb = r_anal_get_block_at (anal, addr);
	if (bb) {
		r_anal_delete_block (bb);
	}
}

R_API void r_anal_delete_block(RAnalBlock *bb) {
	RAnalBlock *rbb = r_ref (bb);
	while (!r_list_empty (rbb->fcns)) {
		RListIter *iter, *iter2;
		RAnalFunction *fcn;
		r_list_foreach_safe (rbb->fcns, iter, iter2, fcn) {
			r_anal_function_remove_block (fcn, rbb);
		}
	}
	r_rbtree_aug_delete (&bb->anal->bb_tree, &bb->addr, __bb_addr_cmp, NULL, NULL, NULL, __max_end);
	r_unref (rbb);
}

R_API void r_anal_block_set_size(RAnalBlock *block, ut64 size) {
	if (block->size == size) {
		return;
	}

	// Update the block's function's cached ranges
	RAnalFunction *fcn;
	RListIter *iter;
	r_list_foreach (block->fcns, iter, fcn) {
		if (fcn->meta._min != UT64_MAX && fcn->meta._max == block->addr + block->size) {
			fcn->meta._max = block->addr + size;
		}
	}

	// Do the actual resize
	block->size = size;
	r_rbtree_aug_update_sum (block->anal->bb_tree, &block->addr, &block->_rb, __bb_addr_cmp, NULL, __max_end);
}

R_API bool r_anal_block_relocate(RAnalBlock *block, ut64 addr, ut64 size) {
	R_RETURN_VAL_IF_FAIL (block, false);
	if (block->addr == addr) {
		r_anal_block_set_size (block, size);
		r_anal_block_update_hash (block);
		return true;
	}
	if (addr == UT64_MAX || r_anal_get_block_at (block->anal, addr)) {
		// Two blocks at the same addr is illegal you know...
		return false;
	}

	// Update the block's function's cached ranges, and drop their call counts: the calls moved
	RAnalFunction *fcn;
	RListIter *iter;
	r_list_foreach (block->fcns, iter, fcn) {
		fcn->bbs_sorted = false;
		fcn->meta.numcallrefs = -1;
		if (fcn->meta._min != UT64_MAX) {
			if (addr + size > fcn->meta._max) {
				// we extend after the maximum, so we are the maximum afterwards.
				fcn->meta._max = addr + size;
			} else if (block->addr + block->size == fcn->meta._max && addr + size != block->addr + block->size) {
				// we were the maximum before and may not be it afterwards, not trivial to recalculate.
				fcn->meta._min = UT64_MAX;
				continue;
			}
			if (addr < fcn->meta._min) {
				// less than the minimum, we know that we are the minimum afterwards.
				fcn->meta._min = addr;
			} else if (block->addr == fcn->meta._min && addr != block->addr) {
				// we were the minimum before and may not be it afterwards, not trivial to recalculate.
				fcn->meta._min = UT64_MAX;
			}
		}
	}

	r_rbtree_aug_delete (&block->anal->bb_tree, &block->addr, __bb_addr_cmp, NULL, NULL, NULL, __max_end);
	block->addr = addr;
	block->size = size;
	r_anal_block_update_hash (block);
	r_rbtree_aug_insert (&block->anal->bb_tree, &block->addr, &block->_rb, __bb_addr_cmp, NULL, __max_end);
	return true;
}

R_API RAnalBlock *r_anal_block_split(RAnalBlock *bbi, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (bbi, NULL);
	RAnal *anal = bbi->anal;
	R_RETURN_VAL_IF_FAIL (bbi && addr >= bbi->addr && addr < bbi->addr + bbi->size && addr != UT64_MAX, 0);
	if (addr == bbi->addr) {
		return r_ref (bbi); // ref to be consistent with splitted return ref-count
	}

	if (r_anal_get_block_at (bbi->anal, addr)) {
		// can't have two bbs at the same addr
		return NULL;
	}

	// create the second block
	RAnalBlock *bb = block_new (anal, addr, bbi->addr + bbi->size - addr);
	if (!bb) {
		return NULL;
	}
	bb->jump = bbi->jump;
	bb->fail = bbi->fail;
	bb->parent_stackptr = bbi->stackptr;
	bb->switch_op = bbi->switch_op;

	// resize the first block
	r_anal_block_set_size (bbi, addr - bbi->addr);
	bbi->jump = addr;
	bbi->fail = UT64_MAX;
	bbi->switch_op = NULL;
	r_anal_block_update_hash (bbi);

	// insert the second block into the tree
	r_rbtree_aug_insert (&anal->bb_tree, &bb->addr, &bb->_rb, __bb_addr_cmp, NULL, __max_end);

	// insert the second block into all functions of the first
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (bbi->fcns, iter, fcn) {
		r_anal_function_add_block (fcn, bb);
	}

	// recalculate offset of instructions in both bb and bbi
	int i;
	i = 0;
	while (i < bbi->ninstr && r_anal_bb_offset_inst (bbi, i) < bbi->size) {
		i++;
	}
	int new_bbi_instr = i;
	if (bb->addr - bbi->addr == r_anal_bb_offset_inst (bbi, i)) {
		bb->ninstr = 0;
		while (i < bbi->ninstr) {
			ut16 off_op = r_anal_bb_offset_inst (bbi, i);
			if (off_op >= bbi->size + bb->size) {
				break;
			}
			if (!r_anal_bb_set_offset (bb, bb->ninstr, off_op - bbi->size)) {
				break;
			}
			bb->ninstr++;
			i++;
		}
	}
	bbi->ninstr = new_bbi_instr;
	return bb;
}

R_API bool r_anal_block_merge(RAnalBlock *a, RAnalBlock *b) {
	R_RETURN_VAL_IF_FAIL (a && b, false);
	if (!r_anal_block_is_contiguous (a, b)) {
		return false;
	}

	// check if function lists are identical
	if (r_list_length (a->fcns) != r_list_length (b->fcns)) {
		return false;
	}
	RAnalFunction *fcn;
	RListIter *iter;
	r_list_foreach (a->fcns, iter, fcn) {
		if (!r_list_contains (b->fcns, fcn)) {
			return false;
		}
	}

	// Keep a ref to b, but remove all references of b from its functions
	b = r_ref (b);
	while (!r_list_empty (b->fcns)) {
		r_anal_function_remove_block (r_list_first (b->fcns), b);
	}

	// merge ops from b into a
	size_t i;
	for (i = 0; i < b->ninstr; i++) {
		ut64 addr = a->size + r_anal_bb_offset_inst (b, i);
		if (!r_anal_bb_set_offset (a, a->ninstr++, addr)) {
			break;
		}
	}

	// merge everything else into a
	a->size += b->size;
	a->jump = b->jump;
	a->fail = b->fail;
	if (a->switch_op) {
		if (a->anal->verbose) {
			R_LOG_INFO ("Dropping switch table at 0x%" PFMT64x " of block at 0x%" PFMT64x, a->switch_op->addr, a->addr);
		}
		r_anal_switch_op_free (a->switch_op);
	}
	a->switch_op = b->switch_op;
	b->switch_op = NULL;
	r_anal_block_update_hash (a);

	// kill b completely
	block_free (b);

	// invalidate ranges of a's functions
	r_list_foreach (a->fcns, iter, fcn) {
		fcn->meta._min = UT64_MAX;
	}

	return true;
}



R_API bool r_anal_block_successor_addrs_foreach(RAnalBlock *block, RAnalAddrCb cb, void *user) {
#define CB_ADDR(addr) \
	do { \
		if (addr == UT64_MAX) { \
			break; \
		} \
		if (!cb (addr, user)) { \
			return false; \
		} \
	} while (0);

	CB_ADDR (block->jump);
	CB_ADDR (block->fail);
	if (block->switch_op) {
		RListIter *iter;
		RAnalCaseOp *caseop;
		// callers building CFGs miss an edge without the default; 0 means unset
		// (jmptbl.c maps the UT64_MAX "none" to 0), so it is not a target
		ut64 def = block->switch_op->def_val;
		if (def == block->jump || def == block->fail) {
			def = 0;
		}
		if (block->switch_op->cases) {
			r_list_foreach (block->switch_op->cases, iter, caseop) {
				if (caseop->jump == def) {
					def = 0;
				}
				CB_ADDR (caseop->jump);
			}
		}
		if (def) {
			CB_ADDR (def);
		}
	}

	return true;
#undef CB_ADDR
}

typedef struct r_anal_block_recurse_context_t {
	RAnal *anal;
	RVecAnalAddr to_visit;
	RBitset *visited;
} RAnalBlockRecurseContext;

static bool block_recurse_successor_cb(ut64 addr, void *user) {
	RAnalBlockRecurseContext *ctx = user;
	if (!r_bitset_set (ctx->visited, addr)) {
		// already visited
		return true;
	}
	RVecAnalAddr_push_back (&ctx->to_visit, &addr);
	return true;
}

R_API bool r_anal_block_recurse(RAnalBlock *block, RAnalBlockCb cb, void *user) {
	bool breaked = false;
	RAnalBlockRecurseContext ctx;
	ctx.anal = block->anal;
	RVecAnalAddr_init (&ctx.to_visit);
	ctx.visited = r_bitset_new ();

	r_bitset_set (ctx.visited, block->addr);
	RVecAnalAddr_push_back (&ctx.to_visit, &block->addr);

	while (!RVecAnalAddr_empty (&ctx.to_visit)) {
		const ut64 addr = *RVecAnalAddr_last (&ctx.to_visit);
		RVecAnalAddr_pop_back (&ctx.to_visit);
		RAnalBlock *cur = r_anal_get_block_at (ctx.anal, addr);
		if (cur) {
			(void)r_ref (cur);
			breaked = !cb (cur, user);
			if (!breaked && r_anal_get_block_at (ctx.anal, cur->addr) == cur) {
				r_anal_block_successor_addrs_foreach (cur, block_recurse_successor_cb, &ctx);
			}
			r_unref (cur);
			if (breaked) {
				break;
			}
		}
	}

	r_bitset_free (ctx.visited);
	RVecAnalAddr_fini (&ctx.to_visit);
	return !breaked;
}

R_API bool r_anal_block_recurse_followthrough(RAnalBlock *block, RAnalBlockCb cb, void *user) {
	bool breaked = false;
	RAnalBlockRecurseContext ctx;
	ctx.anal = block->anal;
	RVecAnalAddr_init (&ctx.to_visit);
	ctx.visited = r_bitset_new ();

	r_bitset_set (ctx.visited, block->addr);
	RVecAnalAddr_push_back (&ctx.to_visit, &block->addr);

	RCore *core = ctx.anal->coreb.core;
	RCons *cons = core->cons;
	while (!RVecAnalAddr_empty (&ctx.to_visit) && !r_cons_is_breaked (cons)) {
		const ut64 addr = *RVecAnalAddr_last (&ctx.to_visit);
		RVecAnalAddr_pop_back (&ctx.to_visit);
		RAnalBlock *cur = r_anal_get_block_at (ctx.anal, addr);
		if (cur) {
			(void)r_ref (cur);
			if (cb (cur, user)) {
				if (r_anal_get_block_at (ctx.anal, cur->addr) == cur) {
					r_anal_block_successor_addrs_foreach (cur, block_recurse_successor_cb, &ctx);
				}
			} else {
				breaked = true;
			}
			r_unref (cur);
		}
	}

	r_bitset_free (ctx.visited);
	RVecAnalAddr_fini (&ctx.to_visit);
	return !breaked;
}

R_API bool r_anal_block_recurse_depth_first(RAnalBlock *block, RAnalBlockCb cb, R_NULLABLE RAnalBlockCb on_exit, void *user) {
	if (!block) {
		return false;
	}
	RVecRecurseDepthFirstCtx path;
	RVecRecurseDepthFirstCtx_init (&path);
	RBitset *visited = r_bitset_new ();
	RAnal *anal = block->anal;
	RAnalBlock *cur_bb = block;
	RecurseDepthFirstCtx ctx = { cur_bb, NULL };
	RVecRecurseDepthFirstCtx_push_back (&path, &ctx);
	r_bitset_set (visited, cur_bb->addr);
	if (!cb (cur_bb, user)) {
		goto beach;
	}
	do {
		if (RVecRecurseDepthFirstCtx_length (&path) < 1) {
			break;
		}
		RecurseDepthFirstCtx *cur_ctx = RVecRecurseDepthFirstCtx_at (&path, RVecRecurseDepthFirstCtx_length (&path) - 1);
		cur_bb = cur_ctx->bb;
		if (cur_bb->jump != UT64_MAX && !r_bitset_test (visited, cur_bb->jump)) {
			cur_bb = r_anal_get_block_at (anal, cur_bb->jump);
			if (!cur_bb) {
				r_bitset_set (visited, cur_ctx->bb->jump);
				continue;
			}
		} else if (cur_bb->fail != UT64_MAX && !r_bitset_test (visited, cur_bb->fail)) {
			cur_bb = r_anal_get_block_at (anal, cur_bb->fail);
			if (!cur_bb) {
				r_bitset_set (visited, cur_ctx->bb->fail);
				continue;
			}
		} else {
			RAnalCaseOp *cop = NULL;
			if (cur_bb->switch_op && !cur_ctx->switch_it) {
				cur_ctx->switch_it = cur_bb->switch_op->cases->head;
				cop = r_list_first (cur_bb->switch_op->cases);
			} else if (cur_ctx->switch_it) {
				while ((cur_ctx->switch_it = r_list_iter_get_next (cur_ctx->switch_it))) {
					cop = r_list_iter_get_data (cur_ctx->switch_it);
					if (!r_bitset_test (visited, cop->jump)) {
						break;
					}
					cop = NULL;
				}
			}
			cur_bb = cop? r_anal_get_block_at (anal, cop->jump): NULL;
		}
		if (cur_bb) {
			if (r_bitset_set (visited, cur_bb->addr)) {
				RecurseDepthFirstCtx ctx = { cur_bb, NULL };
				RVecRecurseDepthFirstCtx_push_back (&path, &ctx);
				bool breaked = !cb (cur_bb, user);
				if (breaked) {
					break;
				}
			}
		} else {
			if (on_exit) {
				on_exit (cur_ctx->bb, user);
			}
			RVecRecurseDepthFirstCtx_pop_back (&path);
		}
	} while (!RVecRecurseDepthFirstCtx_empty (&path));

beach:
	r_bitset_free (visited);
	RVecRecurseDepthFirstCtx_fini (&path);
	return true; // false!breaked;
}

static bool recurse_list_cb(RAnalBlock *block, void *user) {
	RList *list = user;
	r_list_push (list, r_ref (block));
	return true;
}

R_API RList *r_anal_block_recurse_list(RAnalBlock *block) {
	R_RETURN_VAL_IF_FAIL (block, NULL);
	RList *ret = r_list_newf ((RListFree)block_unref);
	if (ret) {
		r_anal_block_recurse (block, recurse_list_cb, ret);
	}
	return ret;
}

R_API void r_anal_block_add_switch_case(RAnalBlock *block, ut64 switch_addr, ut64 case_value, ut64 case_addr) {
	if (!block->switch_op) {
		block->switch_op = r_anal_switch_op_new (switch_addr, 0, 0, 0);
	}
	r_anal_switch_op_add_case (block->switch_op, case_addr, case_value, case_addr);
}

R_API void r_anal_switch_op_add_deps(RAnal *anal, ut64 switch_addr, ut64 from, ut64 to) {
	R_RETURN_IF_FAIL (anal && switch_addr != UT64_MAX && from != UT64_MAX && to != UT64_MAX && from < to);
	RAnalBlock *block = r_anal_bb_from_offset (anal, switch_addr);
	if (!block || !block->switch_op) {
		return;
	}
	RAnalSwitchOp *sop = block->switch_op;
	if (sop->addr != switch_addr && sop->jump_addr != switch_addr) {
		return;
	}
	int i;
	for (i = 0; i < block->ninstr; i++) {
		ut64 at = r_anal_bb_opaddr_i (block, i);
		if (at == UT64_MAX) {
			break;
		}
		if (at >= from && at < to) {
			r_anal_switch_op_add_dep (sop, at);
		}
	}
}

R_API bool r_anal_block_op_starts_at(RAnalBlock *bb, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (bb, false);
	if (!r_anal_block_contains (bb, addr)) {
		return false;
	}
	ut64 off = addr - bb->addr;
	if (off == 0) {
		return true;
	}
	if (off > UT16_MAX) {
		return false;
	}
	if (bb->ninstr < 1) {
		return true;
	}
	size_t i;
	for (i = 0; i < bb->ninstr; i++) {
		ut16 inst_off = r_anal_bb_offset_inst (bb, i);
		if (inst_off > off) {
			break;
		}
		if (off == inst_off) {
			return true;
		}
	}
	return false;
}

typedef struct {
	RAnal *anal;
	RAnalBlock *cur_parent;
	ut64 dst;
	RVecAnalBlockPtr /*<RAnalBlock>*/ *next_visit; // accumulate block of the next level in the tree
	HtUP /*<RAnalBlock>*/ *visited; // maps addrs to their previous block (or NULL for entry)
} PathContext;

static bool shortest_path_successor_cb(ut64 addr, void *user) {
	PathContext *ctx = user;
	if (ht_up_find_kv (ctx->visited, addr, NULL)) {
		// already visited
		return true;
	}
	ht_up_insert (ctx->visited, addr, ctx->cur_parent);
	RAnalBlock *block = r_anal_get_block_at (ctx->anal, addr);
	if (block) {
		RVecAnalBlockPtr_push_back (ctx->next_visit, &block);
	}
	return addr != ctx->dst; // break if we found our destination
}

// Add code/call/data ref destinations from block to the visit list
static bool add_refs(RAnalBlock *block, PathContext *ctx) {
	RAnalFunction *f = r_anal_get_fcn_in (ctx->anal, block->addr, 0);
	if (!f) {
		return true;
	}

	RVecAnalRef *refs = r_anal_function_get_refs (f);
	if (!refs) {
		return true;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		int rt = R_ANAL_REF_TYPE_MASK (ref->type);
		// Follow CODE, CALL, and DATA refs
		if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL || rt == R_ANAL_REF_TYPE_DATA) {
			if (r_anal_block_contains (block, ref->at)) {
				ut64 target = ref->addr;
				if (ht_up_find_kv (ctx->visited, target, NULL)) {
					continue;
				}
				ht_up_insert (ctx->visited, target, block);
				RAnalBlock *target_block = r_anal_get_block_at (ctx->anal, target);
				if (target_block) {
					RVecAnalBlockPtr_push_back (ctx->next_visit, &target_block);
				}
				if (target == ctx->dst) {
					RVecAnalRef_free (refs);
					return false;
				}
			}
		}
	}

	RVecAnalRef_free (refs);
	return true;
}

static ut64 bb_addr_for(RAnal *a, ut64 n) {
	RListIter *iter;
	RAnalBlock *bb;
	RList *blocks = r_anal_get_blocks_in (a, n);
	r_list_foreach (blocks, iter, bb) {
		return bb->addr;
	}
	return n;
}

R_API RList /*<RAnalBlock *>*/ *R_NULLABLE r_anal_block_shortest_path(RAnalBlock *block, ut64 dst) {
	ut64 dstbb_addr = bb_addr_for (block->anal, dst);

	RList *ret = NULL;
	PathContext ctx;
	ctx.anal = block->anal;
	ctx.dst = dstbb_addr;

	// two vectors to swap cur_visit/next_visit
	RVecAnalBlockPtr visit_a;
	RVecAnalBlockPtr_init (&visit_a);
	RVecAnalBlockPtr visit_b;
	RVecAnalBlockPtr_init (&visit_b);
	ctx.next_visit = &visit_a;
	RVecAnalBlockPtr *cur_visit = &visit_b; // cur visit is the current level in the tree

	ctx.visited = ht_up_new0 ();
	if (!ctx.visited) {
		goto beach;
	}

	ht_up_insert (ctx.visited, block->addr, NULL);
	RVecAnalBlockPtr_push_back (cur_visit, &block);

	RCore *core = ctx.anal->coreb.core;
	RCons *cons = core? core->cons: NULL;

	// BFS
	while (!RVecAnalBlockPtr_empty (cur_visit)) {
		if (cons && r_cons_is_breaked (cons)) {
			goto beach;
		}
		RAnalBlock **it;
		R_VEC_FOREACH (cur_visit, it) {
			RAnalBlock *cur = *it;
			ctx.cur_parent = cur;
			// Add block successors (jump/fail/switch edges)
			r_anal_block_successor_addrs_foreach (cur, shortest_path_successor_cb, &ctx);
			if (!add_refs (cur, &ctx)) {
				goto done_bfs;
			}
		}
		RVecAnalBlockPtr *tmp = cur_visit;
		cur_visit = ctx.next_visit;
		ctx.next_visit = tmp;
		RVecAnalBlockPtr_clear (ctx.next_visit);
	}

done_bfs: {
	// reconstruct the path
	bool found = false;
	RAnalBlock *prev = ht_up_find (ctx.visited, dstbb_addr, &found);
	RAnalBlock *dst_block = r_anal_get_block_at (block->anal, dstbb_addr);
	if (found && dst_block) {
		ret = r_list_newf ((RListFree)block_unref);
		r_list_prepend (ret, r_ref (dst_block));
		while (prev) {
			r_list_prepend (ret, r_ref (prev));
			prev = ht_up_find (ctx.visited, prev->addr, NULL);
		}
	}
}

beach:
	ht_up_free (ctx.visited);
	RVecAnalBlockPtr_fini (&visit_a);
	RVecAnalBlockPtr_fini (&visit_b);
	return ret;
}

static ut32 block_xxhash(RAnalBlock *block, ut8 *buf) {
	R_RETURN_VAL_IF_FAIL (block && buf, 0);
	int digest_len = 0;
	ut8 *digest = block->anal->mb.hash (&block->anal->mb, "xxhash", buf, block->size, &digest_len);
	if (!digest || digest_len < 4) {
		return 0;
	}
	ut32 hash = r_read_le32 (digest);
	free (digest);
	return hash;
}

R_API bool r_anal_block_was_modified(RAnalBlock *block) {
	R_RETURN_VAL_IF_FAIL (block, false);
	if (!block->bbhash) {
		return false;
	}
	if (!block->anal->iob.read_at) {
		return false;
	}
	ut8 *buf = malloc (block->size);
	if (!buf) {
		return false;
	}
	if (block->anal->iob.read_at (block->anal->iob.io, block->addr, buf, block->size) != block->size) {
		free (buf);
		return false;
	}
	ut32 cur_hash = block_xxhash (block, buf);
	free (buf);
	return block->bbhash != cur_hash;
}

R_API void r_anal_block_update_hash(RAnalBlock *block) {
	R_RETURN_IF_FAIL (block);
	if (!block->anal->iob.read_at) {
		return;
	}
	if (block->size < 1) {
		return;
	}
	ut8 *buf = malloc (block->size);
	if (buf) {
		if (block->anal->iob.read_at (block->anal->iob.io, block->addr, buf, block->size) != block->size) {
			free (buf);
			return;
		}
		ut32 hash = block_xxhash (block, buf);
		if (hash) {
			block->bbhash = hash;
		}
		free (buf);
	}
}

typedef struct {
	RAnalBlock *block;
	bool reachable;
} NoreturnSuccessor;

static void noreturn_successor_free(HtUPKv *kv) {
	NoreturnSuccessor *succ = kv->value;
	r_unref (succ->block);
	free (succ);
}

static bool noreturn_successors_cb(RAnalBlock *block, void *user) {
	if (!block) {
		return false;
	}
	HtUP *succs = user;
	NoreturnSuccessor *succ = R_NEW0 (NoreturnSuccessor);
	succ->block = r_ref (block);
	succ->reachable = false; // reset for first iteration
	ht_up_insert (succs, block->addr, succ);
	return true;
}

typedef struct {
	HtUP *succs;
	RVecAnalBlockPtr pending;
} NoreturnReachability;

static bool noreturn_mark_succ_cb(ut64 addr, void *user) {
	NoreturnReachability *ctx = user;
	NoreturnSuccessor *succ = ht_up_find (ctx->succs, addr, NULL);
	if (succ && !succ->reachable) {
		succ->reachable = true;
		RVecAnalBlockPtr_push_back (&ctx->pending, &succ->block);
	}
	return true;
}

// Blocks outside the chopped tree, such as landing pads, are roots too.
static void noreturn_mark_roots(NoreturnReachability *ctx, RAnalFunction *fcn, RAnalBlock *chopped) {
	HtUP *succs = ctx->succs;
	NoreturnSuccessor *self = ht_up_find (succs, chopped->addr, NULL);
	self->reachable = true;
	if (succs->count == 1) {
		return;
	}
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		NoreturnSuccessor *succ = ht_up_find (succs, bb->addr, NULL);
		if (!succ) {
			r_anal_block_successor_addrs_foreach (bb, noreturn_mark_succ_cb, ctx);
		} else if (bb->addr == fcn->addr) {
			noreturn_mark_succ_cb (bb->addr, ctx);
		}
	}
	while (!RVecAnalBlockPtr_empty (&ctx->pending)) {
		bb = *RVecAnalBlockPtr_last (&ctx->pending);
		RVecAnalBlockPtr_pop_back (&ctx->pending);
		r_anal_block_successor_addrs_foreach (bb, noreturn_mark_succ_cb, ctx);
	}
}

typedef struct {
	HtUP *succs;
	RAnalFunction *fcn;
	ut64 addr;
	bool removed;
} NoreturnAccess;

static bool noreturn_access_cb(RAnalBlock *bb, void *user) {
	NoreturnAccess *acc = user;
	NoreturnSuccessor *succ = ht_up_find (acc->succs, bb->addr, NULL);
	if (!succ && !r_list_contains (bb->fcns, acc->fcn)) {
		return true;
	}
	if (!r_anal_block_op_starts_at (bb, acc->addr)) {
		return true;
	}
	// An overlapping live block can still use the same instruction.
	acc->removed = succ && !succ->reachable;
	return acc->removed;
}

static void noreturn_prune_accesses(RAnalFunction *fcn, HtUP *succs, ut64 from, ut64 end) {
	NoreturnAccess acc = { .succs = succs, .fcn = fcn };
	size_t i = RVecAnalVarPtr_length (&fcn->vars);
	while (i > 0) {
		RAnalVar *var = *RVecAnalVarPtr_at (&fcn->vars, --i);
		size_t j = RVecAnalVarAccess_length (&var->accesses);
		if (!j) {
			continue;
		}
		while (j > 0) {
			acc.addr = fcn->addr + RVecAnalVarAccess_at (&var->accesses, --j)->offset;
			acc.removed = acc.addr >= from && acc.addr < end;
			// Tail jumps can forward arguments from blocks owned by another function.
			if (acc.removed || succs->count > 1) {
				r_anal_blocks_foreach_in (fcn->anal, acc.addr, noreturn_access_cb, &acc);
				if (acc.removed) {
					r_anal_var_remove_access_at (var, acc.addr);
				}
			}
		}
		if (RVecAnalVarAccess_empty (&var->accesses)) {
			r_anal_function_delete_var (fcn, var);
		}
	}
}

static bool noreturn_remove_unreachable_cb(void *user, const ut64 k, const void *v) {
	RAnalFunction *fcn = user;
	NoreturnSuccessor *succ = (NoreturnSuccessor *)v;
	if (!succ->reachable && r_list_contains (succ->block->fcns, fcn)) {
		r_anal_function_remove_block (fcn, succ->block);
	}
	succ->reachable = false; // reset for next iteration
	return true;
}

static bool noreturn_get_blocks_cb(void *user, const ut64 k, const void *v) {
	RList *blocks = user;
	NoreturnSuccessor *succ = (NoreturnSuccessor *)v;
	r_list_push (blocks, r_ref (succ->block));
	return true;
}

static bool noreturn_check_predecessor_cb(RAnalBlock *block, void *user) {
	RAnalBlock *chopped = user;
	return block->addr + block->size != chopped->addr;
}

R_API RAnalBlock *r_anal_block_chop_noreturn(RAnalBlock *block, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (block, NULL);
	// A noreturn call that is the block's last instruction chops at the block
	// end, which is not "contained". The size is already right; the edges out
	// of it are not, and control does not reach them.
	const ut64 end = block->addr + block->size;
	const bool ends_the_block = addr == end;
	if ((!r_anal_block_contains (block, addr) && !ends_the_block)
			|| addr == block->addr) {
		return block;
	}
	block = r_ref (block);

	// Cache all recursive successors of block here.
	// These are the candidates that we might have to remove from functions later.
	// the successors are blocks of the functions holding block, size the table once for them
	ut32 nsuccs = 0;
	RListIter *fit;
	RAnalFunction *owner;
	r_list_foreach (block->fcns, fit, owner) {
		nsuccs += (int)RVecAnalBlockPtr_length (&owner->bbs);
	}
	HtUP *succs = ht_up_new_size (nsuccs, NULL, noreturn_successor_free, NULL); // maps block addr (ut64) => NoreturnSuccessor *
	if (!succs) {
		return block;
	}
	if (block->jump == UT64_MAX && block->fail == UT64_MAX && !block->switch_op) {
		noreturn_successors_cb (block, succs);
	} else {
		r_anal_block_recurse (block, noreturn_successors_cb, succs);
	}
	NoreturnReachability reachability = { .succs = succs };
	RVecAnalBlockPtr_init (&reachability.pending);
	if (succs->count > 1 && !RVecAnalBlockPtr_reserve (&reachability.pending, succs->count)) {
		ht_up_free (succs);
		r_unref (block);
		return block;
	}

	// Chop the block. Resize and remove all destination addrs
	r_anal_block_set_size (block, addr - block->addr);
	while (block->ninstr > 0 && r_anal_bb_offset_inst (block, block->ninstr - 1) >= block->size) {
		block->ninstr--;
	}
	r_anal_block_update_hash (block);
	block->jump = UT64_MAX;
	block->fail = UT64_MAX;
	r_anal_switch_op_free (block->switch_op);
	block->switch_op = NULL;

	// Now, for each fcn, check which of our successors are still reachable in the function remove and the ones that are not.
	RListIter *it;
	RAnalFunction *fcn;
	// We need to clone the list because block->fcns will get modified in the loop
	RList *fcns_cpy = r_list_clone (block->fcns, NULL);
	r_list_foreach (fcns_cpy, it, fcn) {
		noreturn_mark_roots (&reachability, fcn, block);
		noreturn_prune_accesses (fcn, succs, addr, end);
		ht_up_foreach (succs, noreturn_remove_unreachable_cb, fcn);
		fcn->ninstr = r_anal_function_instrcount (fcn);
		fcn->meta.numcallrefs = -1;
	}
	r_list_free (fcns_cpy);
	RVecAnalBlockPtr_fini (&reachability.pending);

	// This last step isn't really critical, but nice to have.
	// Prepare to merge blocks with their predecessors if possible
	RList merge_blocks;
	r_list_init (&merge_blocks);
	merge_blocks.free = (RListFree)block_unref;
	ht_up_foreach (succs, noreturn_get_blocks_cb, &merge_blocks);
	bool merge_needed = succs->count > 1 || !block->addr
		|| !r_anal_blocks_foreach_in (block->anal, block->addr - 1, noreturn_check_predecessor_cb, block);

	// Free/unref BEFORE doing the merge!
	// Some of the blocks might not be valid anymore later!
	ht_up_free (succs);

	ut64 block_addr = block->addr; // save the addr to identify the block. the automerge might free it so we must not use the pointer!

	r_unref (block);
	// Do the actual merge
	if (merge_needed) {
		r_anal_block_automerge (&merge_blocks);
	}

	// No try to recover the pointer to the block if it still exists
	RAnalBlock *ret = NULL;
	for (it = merge_blocks.head; it && (block = it->data, 1); it = it->n) {
		if (block->addr == block_addr) {
			// block is still there
			ret = block;
			break;
		}
	}

	r_list_purge (&merge_blocks);
	return ret;
}

typedef struct {
	HtUP *predecessors; // maps a block to its predecessor if it has exactly one, or NULL if there are multiple or the predecessor has multiple successors
	HtUP *visited_blocks; // during predecessor search, mark blocks whose successors we already checked. Value is void *-casted count of successors
	HtUP *blocks; // addresses of the blocks we might want to merge with their predecessors => RAnalBlock *

	RAnalBlock *cur_pred;
	size_t cur_succ_count;
} AutomergeCtx;

// Called on the successors cur_pred inherited from the block that was just merged into it
static bool automerge_merged_successor_cb(ut64 addr, void *user) {
	if (addr == UT64_MAX) {
		return true;
	}
	AutomergeCtx *ctx = user;
	ctx->cur_succ_count++;
	RAnalBlock *block = ht_up_find (ctx->blocks, addr, NULL);
	if (block && ht_up_find (ctx->predecessors, (ut64) (size_t)block, NULL)) {
		// its single predecessor was the merged block, which is freed now, so point to cur_pred instead
		ht_up_update (ctx->predecessors, (ut64) (size_t)block, ctx->cur_pred);
	}
	return true;
}

static bool automerge_predecessor_successor_cb(ut64 addr, void *user) {
	if (addr == UT64_MAX) {
		return true;
	}
	AutomergeCtx *ctx = user;
	ctx->cur_succ_count++;
	RAnalBlock *block = ht_up_find (ctx->blocks, addr, NULL);
	if (!block) {
		// we shouldn't merge this one so GL_DONT_CARE
		return true;
	}
	bool found;
	RAnalBlock *pred = ht_up_find (ctx->predecessors, (ut64) (size_t)block, &found);
	if (found) {
		if (pred) {
			// only one predecessor found so far, but we are the second so there are multiple now
			ht_up_update (ctx->predecessors, (ut64) (size_t)block, NULL);
		} // else: already found multiple predecessors, nothing to do
	} else {
		// no predecessor found yet, this is the only one until now
		ht_up_insert (ctx->predecessors, (ut64) (size_t)block, ctx->cur_pred);
	}
	return true;
}

static bool automerge_get_predecessors_cb(void *user, ut64 k) {
	if (k == UT64_MAX) {
		return true;
	}
	AutomergeCtx *ctx = user;
	const RAnalFunction *fcn = (const RAnalFunction *) (size_t)k;
	RAnalBlock **it;
	RAnalBlock *block;
	R_VEC_FOREACH (&fcn->bbs, it) {
		block = *it;
		bool already_visited;
		ht_up_find (ctx->visited_blocks, (ut64) (size_t)block, &already_visited);
		if (already_visited) {
			continue;
		}
		ctx->cur_pred = block;
		ctx->cur_succ_count = 0;
		r_anal_block_successor_addrs_foreach (block, automerge_predecessor_successor_cb, ctx);
		ht_up_insert (ctx->visited_blocks, (ut64) (size_t)block, (void *)ctx->cur_succ_count);
	}
	return true;
}

// Try to find the contiguous predecessors of all given blocks and merge them if possible,
// i.e. if there are no other blocks that have this block as one of their successors
R_API void r_anal_block_automerge(RList *blocks) {
	R_RETURN_IF_FAIL (blocks);
	const ut32 count = r_list_length (blocks);
	AutomergeCtx ctx = {
		.predecessors = ht_up_new_size (count, NULL, NULL, NULL),
		.visited_blocks = ht_up_new_size (count, NULL, NULL, NULL),
		.blocks = ht_up_new_size (count, NULL, NULL, NULL)
	};

	SetU *relevant_fcns = set_u_new ();
	if (!ctx.predecessors || !ctx.visited_blocks || !ctx.blocks || !relevant_fcns) {
		goto beach;
	}

	// Get all the functions and prepare ctx.blocks
	RListIter *it;
	RAnalBlock *block;
	r_list_foreach (blocks, it, block) {
		RListIter *fit;
		RAnalFunction *fcn;
		r_list_foreach (block->fcns, fit, fcn) {
			set_u_add (relevant_fcns, (ut64) (size_t)fcn);
		}
		ht_up_insert (ctx.blocks, block->addr, block);
	}

	// Get the single predecessors we might want to merge with
	set_u_foreach (relevant_fcns, automerge_get_predecessors_cb, &ctx);

	// Now finally do the merging
	RListIter *tmp;
	r_list_foreach_safe (blocks, it, tmp, block) {
		RAnalBlock *predecessor = ht_up_find (ctx.predecessors, (ut64) (size_t)block, NULL);
		if (!predecessor) {
			continue;
		}
		size_t pred_succs_count = (size_t)ht_up_find (ctx.visited_blocks, (ut64) (size_t)predecessor, NULL);
		if (pred_succs_count != 1) {
			// we can only merge this predecessor if it has exactly one successor
			continue;
		}

		if (r_anal_block_merge (predecessor, block)) { // r_anal_block_merge () does checks like contiguous, to that's fine
			// block was merged into predecessor, it is now freed!
			// Update number of successors of the predecessor and make sure all
			// blocks that had block as their predecessor now point to predecessor,
			// or we would uaf. Those are exactly the successors predecessor inherited.
			ctx.cur_pred = predecessor;
			ctx.cur_succ_count = 0;
			r_anal_block_successor_addrs_foreach (predecessor, automerge_merged_successor_cb, &ctx);
			ht_up_update (ctx.visited_blocks, (ut64) (size_t)predecessor, (void *)ctx.cur_succ_count);
			// Remove it from the list
			r_list_split_iter (blocks, it);
			free (it);
		}
	}

beach:
	ht_up_free (ctx.predecessors);
	ht_up_free (ctx.visited_blocks);
	ht_up_free (ctx.blocks);
	set_u_free (relevant_fcns);
}
