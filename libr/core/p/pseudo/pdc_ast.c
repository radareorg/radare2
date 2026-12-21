/* radare - LGPL - Copyright 2026 - pancake, phix33 */

// Region-AST structuring pass for the native pdc decompiler.
// Builds an if/else/loop/switch region tree over the function CFG using the
// dominator/post-dominator trees and DFS back edges. The `pdct` command dumps
// it; the structured pdc renderer (pdc.structured) consumes the tree.

#include <r_core.h>
#include "pdc_ast.h"

typedef struct {
	RAnal *anal;
	RAnalFunction *fcn;
	RGraph *cfg;
	RGraphNode *entry;
	RGraph *dom_tree; // owned
	HtUU *dom_pre; // lazily built dominator-tree DFS entry time
	HtUU *dom_post; // dominator-tree DFS exit time
	ut64 dom_tick;
	HtUU *ipdom;	// block addr => immediate post-dominator addr (UT64_MAX => exit)
	HtUP *loops;	// natural-loop header addr => HtUU* member set
	HtUP *dom_nodes;	// block addr => its node in dom_tree
	HtUU *order;	// block addr => DFS finish index, higher runs earlier
	HtUU *pending;	// blocks an enclosing run places later
	HtUU *emitted;	// block addr => 1 (each block heads a region at most once)
	ut64 finished;
} PdcCtx;

R_VEC_TYPE (RVecPdcAddr, ut64);

static PdcRegion *region_new(PdcRegionType type, ut64 addr) {
	PdcRegion *r = R_NEW0 (PdcRegion);
	r->type = type;
	r->addr = addr;
	r->exit = UT64_MAX;
	RVecPdcRegionPtr_init (&r->children);
	return r;
}

static void region_free(PdcRegion *r) {
	if (!r) {
		return;
	}
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		region_free (*it);
	}
	RVecPdcRegionPtr_fini (&r->children);
	free (r);
}

static void region_add_child(PdcRegion *parent, PdcRegion *child, PdcRole role) {
	if (child) {
		child->role = role;
		RVecPdcRegionPtr_push_back (&parent->children, &child);
	}
}

// the conditional headed by addr, or NULL when neither arm yields a region
static PdcRegion *region_cond(ut64 addr, PdcRegion *then_r, PdcRegion *else_r) {
	if (then_r && else_r) {
		PdcRegion *r = region_new (PDC_R_IFELSE, addr);
		region_add_child (r, then_r, PDC_ROLE_JUMP);
		region_add_child (r, else_r, PDC_ROLE_FAIL);
		return r;
	}
	if (!then_r && !else_r) {
		return NULL;
	}
	PdcRegion *r = region_new (PDC_R_IF, addr);
	region_add_child (r, then_r? then_r: else_r, then_r? PDC_ROLE_JUMP: PDC_ROLE_FAIL);
	return r;
}

static ut64 htuu_get(HtUU *m, ut64 key, ut64 dflt) {
	bool found = false;
	const ut64 v = ht_uu_find (m, key, &found);
	return found? v: dflt;
}

static void ensure_dom_intervals(PdcCtx *ctx);

// DFS intervals make each nontrivial dominance query constant time.
static bool dominates(PdcCtx *ctx, ut64 a, ut64 b) {
	// Every node dominates itself; the entry dominates every reachable node.
	if (a == b || a == ctx->fcn->addr) {
		return true;
	}
	if (!ctx->dom_pre) {
		ensure_dom_intervals (ctx);
	}
	if (!ctx->dom_pre || !ctx->dom_post) {
		return false;
	}
	const ut64 ap = htuu_get (ctx->dom_pre, a, UT64_MAX);
	const ut64 bp = htuu_get (ctx->dom_pre, b, UT64_MAX);
	if (ap == UT64_MAX || bp == UT64_MAX) {
		return false;
	}
	return ap <= bp && htuu_get (ctx->dom_post, b, UT64_MAX) <= htuu_get (ctx->dom_post, a, 0);
}

// grow the natural loop of a dominating header: header plus every node that
// reaches the latch without passing through the header
static void back_edge_cb(const RGraphEdge *e, RGraphVisitor *vis) {
	PdcCtx *ctx = vis->data;
	RAnalBlock *hb = e->to? e->to->data: NULL;
	RAnalBlock *tb = e->from? e->from->data: NULL;
	if (!hb || !tb || !dominates (ctx, hb->addr, tb->addr)) {
		return;
	}
	HtUU *set = ht_up_find (ctx->loops, hb->addr, NULL);
	if (!set) {
		set = ht_uu_new0 ();
		ht_uu_update (set, hb->addr, 1);
		ht_up_update (ctx->loops, hb->addr, set);
	}
	if (htuu_get (set, tb->addr, 0)) {
		return;
	}
	ht_uu_update (set, tb->addr, 1);
	RList *wl = r_list_new ();
	r_list_push (wl, e->from);
	RGraphNode *n;
	while ((n = r_list_pop (wl))) {
		RGraphNode **pit;
		R_VEC_FOREACH (&n->in_nodes, pit) {
			RAnalBlock *pb = (*pit)->data;
			if (pb && !htuu_get (set, pb->addr, 0)) {
				ht_uu_update (set, pb->addr, 1);
				r_list_push (wl, *pit);
			}
		}
	}
	r_list_free (wl);
}

static bool free_loop_set_cb(void *user, const ut64 k, const void *v) {
	ht_uu_free ((HtUU *)v);
	return true;
}

// dom/pdom tree node data is the *CFG* graph node, whose data is the RAnalBlock
static RAnalBlock *treenode_block(RGraphNode *tn) {
	RGraphNode *cnode = tn? (RGraphNode *)tn->data: NULL;
	return cnode? (RAnalBlock *)cnode->data: NULL;
}

static void mark_dom_enter(RGraphNode *n, RGraphVisitor *vis) {
	PdcCtx *ctx = vis->data;
	RAnalBlock *bb = treenode_block (n);
	if (bb) {
		ht_up_update (ctx->dom_nodes, bb->addr, n);
		ht_uu_update (ctx->dom_pre, bb->addr, ++ctx->dom_tick);
	}
}

static void mark_dom_leave(RGraphNode *n, RGraphVisitor *vis) {
	PdcCtx *ctx = vis->data;
	RAnalBlock *bb = treenode_block (n);
	if (bb) {
		ht_uu_update (ctx->dom_post, bb->addr, ++ctx->dom_tick);
	}
}

static void ensure_dom_intervals(PdcCtx *ctx) {
	if (ctx->dom_pre) {
		return;
	}
	if (!ctx->dom_tree) {
		ctx->dom_tree = r_graph_dom_tree (ctx->cfg, ctx->entry);
		if (!ctx->dom_tree) {
			return;
		}
	}
	ctx->dom_pre = ht_uu_new0 ();
	ctx->dom_post = ht_uu_new0 ();
	if (!ctx->dom_pre || !ctx->dom_post) {
		return;
	}
	RGraphVisitor dom_vis = { .discover_node = mark_dom_enter,
		.finish_node = mark_dom_leave, .data = ctx };
	RListIter *it;
	RGraphNode *n;
	r_list_foreach (ctx->dom_tree->nodes, it, n) {
		if (RVecGraphNodePtr_empty (&n->in_nodes)) {
			r_graph_dfs_node (ctx->dom_tree, n, &dom_vis);
			break;
		}
	}
}

// fill dst[block addr] = tree-parent block addr (UT64_MAX for the root / sink)
static void collect_idom(HtUU *dst, RGraph *tree) {
	RListIter *it;
	RGraphNode *tn;
	r_list_foreach (tree->nodes, it, tn) {
		RAnalBlock *bb = treenode_block (tn);
		if (!bb) {
			continue;
		}
		ut64 parent = UT64_MAX;
		if (!RVecGraphNodePtr_empty (&tn->in_nodes)) {
			RGraphNode **p = RVecGraphNodePtr_at (&tn->in_nodes, 0);
			RAnalBlock *pb = p? treenode_block (*p): NULL;
			if (pb) {
				parent = pb->addr;
			}
		}
		ht_uu_update (dst, bb->addr, parent);
	}
}

static bool block_is_exit(RAnalBlock *bb) {
	return bb->jump == UT64_MAX && bb->fail == UT64_MAX
		&& (!bb->switch_op || r_list_empty (bb->switch_op->cases));
}

static PdcRegion *region_seq(PdcCtx *ctx, ut64 addr);

static bool is_pending(PdcCtx *ctx, ut64 addr) {
	return htuu_get (ctx->pending, addr, 0) || htuu_get (ctx->emitted, addr, 0);
}

static void set_pending(PdcCtx *ctx, ut64 addr, bool pending) {
	ht_uu_update (ctx->pending, addr, pending);
}

typedef struct {
	PdcCtx *ctx;
	HtUU *set;
	ut64 exit;
	ut64 order;
} PdcExit;

static void consider_exit(PdcExit *e, ut64 addr) {
	RAnalBlock *bb = addr != UT64_MAX && !htuu_get (e->set, addr, 0)
		? r_anal_function_bbget_at (e->ctx->anal, e->ctx->fcn, addr): NULL;
	if (bb && !block_is_exit (bb)) {
		const ut64 order = htuu_get (e->ctx->order, addr, 0);
		if (e->exit == UT64_MAX || order < e->order) {
			e->exit = addr;
			e->order = order;
		}
	}
}

static bool loop_exit_cb(void *user, const ut64 addr, const ut64 v) {
	PdcExit *e = user;
	RAnalBlock *bb = r_anal_function_bbget_at (e->ctx->anal, e->ctx->fcn, addr);
	if (bb) {
		consider_exit (e, bb->jump);
		consider_exit (e, bb->fail);
	}
	return true;
}

// where control merges after the loop, else the last block it leaves to
static ut64 loop_exit_addr(PdcCtx *ctx, HtUU *set, ut64 h) {
	ut64 x = htuu_get (ctx->ipdom, h, UT64_MAX);
	int guard = RVecAnalBlockPtr_length (&ctx->fcn->bbs);
	while (x != UT64_MAX && htuu_get (set, x, 0) && guard-- > 0) {
		x = htuu_get (ctx->ipdom, x, UT64_MAX);
	}
	if (x == UT64_MAX) {
		PdcExit e = { ctx, set, UT64_MAX, 0 };
		ht_uu_foreach (set, loop_exit_cb, &e);
		x = e.exit;
	}
	return x;
}

// blocks dominated by addr that several paths reach, the last one to run first.
// They follow addr's region instead of being buried in one of its arms.
static void collect_merges(PdcCtx *ctx, ut64 addr, RVecPdcAddr *merges) {
	RGraphNode *tn = ht_up_find (ctx->dom_nodes, addr, NULL);
	if (!tn) {
		return;
	}
	RGraphNode **it;
	R_VEC_FOREACH (&tn->out_nodes, it) {
		RAnalBlock *bb = treenode_block (*it);
		if (!bb || is_pending (ctx, bb->addr)) {
			continue;
		}
		RGraphNode *node = (*it)->data;
		RGraphNode **pit;
		ut64 first = UT64_MAX;
		bool merge = false;
		R_VEC_FOREACH (&node->in_nodes, pit) {
			RAnalBlock *pb = (*pit)->data;
			if (pb && pb->addr != first && !dominates (ctx, bb->addr, pb->addr)) {
				merge = first != UT64_MAX;
				first = pb->addr;
				if (merge) {
					break;
				}
			}
		}
		if (!merge) {
			continue;
		}
		const ut64 order = htuu_get (ctx->order, bb->addr, 0);
		RVecPdcAddr_push_back (merges, &bb->addr);
		size_t i = RVecPdcAddr_length (merges) - 1;
		for (; i > 0; i--) {
			ut64 *prev = RVecPdcAddr_at (merges, i - 1);
			if (htuu_get (ctx->order, *prev, 0) <= order) {
				break;
			}
			*RVecPdcAddr_at (merges, i) = *prev;
			*prev = bb->addr;
		}
		set_pending (ctx, bb->addr, true);
	}
}

static PdcRegion *region_run(PdcCtx *ctx, ut64 addr, RVecPdcAddr *merges);

static PdcRegion *build_switch(PdcCtx *ctx, RAnalBlock *bb) {
	const ut64 join = htuu_get (ctx->ipdom, bb->addr, UT64_MAX);
	PdcRegion *sw = region_new (PDC_R_SWITCH, bb->addr);
	RVecPdcAddr targets;
	RVecPdcAddr_init (&targets);
	HtUU *seen = ht_uu_new0 ();
	RListIter *it;
	RAnalCaseOp *co;
	r_list_foreach (bb->switch_op->cases, it, co) {
		if (co->jump != UT64_MAX && !htuu_get (seen, co->jump, 0)) {
			ht_uu_update (seen, co->jump, 1);
			RVecPdcAddr_push_back (&targets, &co->jump);
		}
	}
	const ut64 defv = bb->switch_op->def_val;
	if (valid_addr (defv) && !htuu_get (seen, defv, 0)) {
		RVecPdcAddr_push_back (&targets, &defv);
	}
	ut64 *target;
	// an arm that runs into another one jumps to its label
	R_VEC_FOREACH (&targets, target) {
		const bool own = *target != join && !htuu_get (ctx->emitted, *target, 0)
			&& dominates (ctx, bb->addr, *target);
		ht_uu_update (seen, *target, own? 2: 1);
		if (own) {
			set_pending (ctx, *target, true);
		}
	}
	R_VEC_FOREACH (&targets, target) {
		if (htuu_get (seen, *target, 0) == 2) {
			set_pending (ctx, *target, false);
		}
		region_add_child (sw, region_seq (ctx, *target), PDC_ROLE_CASE);
	}
	RVecPdcAddr_fini (&targets);
	ht_uu_free (seen);
	return sw;
}

static bool has_cases(RAnalBlock *bb) {
	return bb->switch_op && !r_list_empty (bb->switch_op->cases);
}

static PdcRegion *build_cond(PdcCtx *ctx, RAnalBlock *bb) {
	PdcRegion *then_r = region_seq (ctx, bb->jump);
	return region_cond (bb->addr, then_r, region_seq (ctx, bb->fail));
}

static PdcRegion *build_loop(PdcCtx *ctx, RAnalBlock *bb, HtUU *set, RVecPdcAddr *merges, ut64 *next) {
	const ut64 h = bb->addr;
	const ut64 j = bb->jump;
	const ut64 f = bb->fail;
	const bool j_in = j != UT64_MAX && htuu_get (set, j, 0);
	const bool f_in = f != UT64_MAX && htuu_get (set, f, 0);
	const bool head = has_cases (bb) || (j_in && f_in);
	ut64 body_start = UT64_MAX;
	PdcRegionType lt = PDC_R_DOWHILE;
	if (!head && j != UT64_MAX && f != UT64_MAX && j_in != f_in) {
		body_start = j_in? j: f;
		*next = j_in? f: j;
		if (body_start != h) {
			lt = PDC_R_WHILE;
		}
	} else {
		// header does not test the exit: one-way, or both successors stay in
		body_start = j_in? j: (f_in? f: UT64_MAX);
		*next = loop_exit_addr (ctx, set, h);
	}
	PdcRegion *loop = region_new (lt, h);
	// merges inside the loop belong to its body, the others run after it
	RVecPdcAddr inner, outer;
	RVecPdcAddr_init (&inner);
	RVecPdcAddr_init (&outer);
	ut64 *it;
	R_VEC_FOREACH (merges, it) {
		RVecPdcAddr_push_back (htuu_get (set, *it, 0)? &inner: &outer, it);
	}
	RVecPdcAddr_fini (merges);
	*merges = outer;
	const bool own_exit = *next != UT64_MAX && !is_pending (ctx, *next);
	if (own_exit) {
		set_pending (ctx, *next, true);
	}
	if (head) {
		PdcRegion *r = has_cases (bb)? build_switch (ctx, bb): build_cond (ctx, bb);
		region_add_child (loop, r, PDC_ROLE_HEAD);
		if (!RVecPdcAddr_empty (&inner)) {
			region_add_child (loop, region_run (ctx, UT64_MAX, &inner), PDC_ROLE_SEQ);
		}
	} else if (body_start != UT64_MAX && body_start != h) {
		region_add_child (loop, region_run (ctx, body_start, &inner),
			(body_start == j)? PDC_ROLE_JUMP: PDC_ROLE_FAIL);
	}
	if (own_exit) {
		set_pending (ctx, *next, false);
	}
	RVecPdcAddr_fini (&inner);
	return loop;
}

// build the region headed by bb; *next is where control continues after it
static PdcRegion *build_region(PdcCtx *ctx, RAnalBlock *bb, RVecPdcAddr *merges, ut64 *next) {
	*next = UT64_MAX;
	ht_uu_update (ctx->emitted, bb->addr, 1);
	collect_merges (ctx, bb->addr, merges);
	HtUU *loop_set = ht_up_find (ctx->loops, bb->addr, NULL);
	if (loop_set) {
		return build_loop (ctx, bb, loop_set, merges, next);
	}
	if (has_cases (bb)) {
		return build_switch (ctx, bb);
	}
	if (bb->jump != UT64_MAX && bb->fail != UT64_MAX) {
		return build_cond (ctx, bb);
	}
	// one-way (continue the enclosing seq) or return block; a block may carry
	// only a fail edge (fall-through split) with no jump
	*next = (bb->jump != UT64_MAX)? bb->jump: bb->fail;
	return region_new (PDC_R_BB, bb->addr);
}

// walks from addr and then from each merge, ending every path in a transfer
static PdcRegion *region_run(PdcCtx *ctx, ut64 addr, RVecPdcAddr *merges) {
	PdcRegion *seq = region_new (PDC_R_SEQ, addr);
	ut64 cur = addr;
	while (true) {
		if (cur == UT64_MAX) {
			ut64 *last = RVecPdcAddr_last (merges);
			if (!last) {
				break;
			}
			cur = *last;
			RVecPdcAddr_pop_back (merges);
			set_pending (ctx, cur, false);
		}
		// a tail call or a jump into a neighbour would splice its blocks in here
		RAnalBlock *bb = is_pending (ctx, cur)? NULL: r_anal_function_bbget_at (ctx->anal, ctx->fcn, cur);
		if (!bb) {
			region_add_child (seq, region_new (PDC_R_GOTO, cur), PDC_ROLE_SEQ);
			cur = UT64_MAX;
			continue;
		}
		RVecPdcAddr found;
		RVecPdcAddr_init (&found);
		region_add_child (seq, build_region (ctx, bb, &found, &cur), PDC_ROLE_SEQ);
		ut64 *it;
		R_VEC_FOREACH (&found, it) {
			RVecPdcAddr_push_back (merges, it);
		}
		RVecPdcAddr_fini (&found);
	}
	PdcRegion **first = RVecPdcRegionPtr_at (&seq->children, 0);
	if (!first) {
		region_free (seq);
		return NULL;
	}
	seq->addr = (*first)->addr;
	if (RVecPdcRegionPtr_length (&seq->children) == 1) {
		PdcRegion *only = *first;
		RVecPdcRegionPtr_fini (&seq->children);
		free (seq);
		return only;
	}
	return seq;
}

static PdcRegion *region_seq(PdcCtx *ctx, ut64 addr) {
	RVecPdcAddr merges;
	RVecPdcAddr_init (&merges);
	PdcRegion *r = region_run (ctx, addr, &merges);
	RVecPdcAddr_fini (&merges);
	return r;
}

static const char *region_kind(PdcRegionType t) {
	switch (t) {
	case PDC_R_BB: return "bb";
	case PDC_R_SEQ: return "seq";
	case PDC_R_IF: return "if";
	case PDC_R_IFELSE: return "if-else";
	case PDC_R_WHILE: return "while";
	case PDC_R_DOWHILE: return "do-while";
	case PDC_R_SWITCH: return "switch";
	case PDC_R_BREAK: return "break";
	case PDC_R_CONTINUE: return "continue";
	case PDC_R_GOTO: return "goto";
	}
	return "?";
}

static void dump_region(PdcRegion *r, int indent, RStrBuf *sb) {
	r_strbuf_appendf (sb, "%*s%s 0x%08" PFMT64x "\n",
		indent * 2, "", region_kind (r->type), r->addr);
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		dump_region (*it, indent + 1, sb);
	}
}

typedef struct pdc_scope_t {
	const struct pdc_scope_t *up;
	ut64 brk;	// where break leaves this scope
	ut64 cont;	// where continue restarts it, UT64_MAX for a switch
} PdcScope;

// break binds to the innermost loop or switch and continue to the innermost
// loop, which the CFG walk cannot tell apart
static void classify_transfers(PdcRegion *r, const PdcScope *scope) {
	if (r->type == PDC_R_GOTO && scope) {
		const PdcScope *s = scope;
		while (s && s->cont == UT64_MAX) {	// continue skips switch scopes
			s = s->up;
		}
		if (s && r->addr == s->cont) {
			r->type = PDC_R_CONTINUE;
		} else if (r->addr == scope->brk) {
			r->type = PDC_R_BREAK;
		}
	}
	PdcScope inner = { scope, r->exit, r->addr };
	const PdcScope *sub = scope;
	if (r->type == PDC_R_WHILE || r->type == PDC_R_DOWHILE) {
		sub = &inner;
	} else if (r->type == PDC_R_SWITCH) {
		inner.cont = UT64_MAX;
		sub = &inner;
	}
	PdcRegion **it;
	R_VEC_FOREACH (&r->children, it) {
		classify_transfers (*it, sub);
	}
}

static bool is_loop(PdcRegion *r) {
	return r->type == PDC_R_WHILE || r->type == PDC_R_DOWHILE;
}

// what runs when the i-th child of r falls through
static ut64 child_follow(PdcRegion *r, size_t i, ut64 follow) {
	if (r->type == PDC_R_SEQ || is_loop (r)) {
		PdcRegion **after = RVecPdcRegionPtr_at (&r->children, i + 1);
		if (after) {
			return (*after)->addr;
		}
	}
	return is_loop (r)? r->addr: follow;
}

// drops the gotos that reach what runs next anyway, returns true when nothing is left of r
static bool drop_gotos(PdcRegion *r, ut64 follow) {
	if (r->type == PDC_R_GOTO) {
		return r->addr == follow;
	}
	if (is_loop (r) || r->type == PDC_R_SWITCH) {
		r->exit = follow;
	}
	size_t i;
	for (i = RVecPdcRegionPtr_length (&r->children); i > 0; i--) {
		PdcRegion *c = *RVecPdcRegionPtr_at (&r->children, i - 1);
		// a loop needs its body, where the goto reads as a continue
		if (drop_gotos (c, child_follow (r, i - 1, follow)) && !is_loop (r)) {
			region_free (c);
			RVecPdcRegionPtr_remove (&r->children, i - 1);
		} else if (c->type == PDC_R_SEQ && RVecPdcRegionPtr_length (&c->children) == 1) {
			PdcRegion *only = *RVecPdcRegionPtr_at (&c->children, 0);
			only->role = c->role;
			*RVecPdcRegionPtr_at (&r->children, i - 1) = only;
			RVecPdcRegionPtr_fini (&c->children);
			free (c);
		}
	}
	const size_t left = RVecPdcRegionPtr_length (&r->children);
	if (r->type == PDC_R_SEQ) {
		return !left;
	}
	if (r->type == PDC_R_IF || r->type == PDC_R_IFELSE) {
		r->type = left > 1? PDC_R_IFELSE: left? PDC_R_IF: PDC_R_BB;
	}
	return false;
}

#define PDC_COPY_MAXOPS 6

// repeats short blocks that return or run into what follows the goto
static void copy_blocks(RAnalFunction *fcn, PdcRegion *r, ut64 follow) {
	if (r->type == PDC_R_GOTO) {
		RAnalBlock *bb = r_anal_function_bbget_at (fcn->anal, fcn, r->addr);
		if (bb && bb->ninstr <= PDC_COPY_MAXOPS && !has_cases (bb)) {
			const bool oneway = bb->jump == UT64_MAX || bb->fail == UT64_MAX;
			const ut64 next = bb->jump == UT64_MAX? bb->fail: bb->jump;
			if (oneway && (next == UT64_MAX || next == follow)) {
				r->type = PDC_R_BB;
				r->copy = true;
			}
		}
	}
	size_t i;
	for (i = 0; i < RVecPdcRegionPtr_length (&r->children); i++) {
		copy_blocks (fcn, *RVecPdcRegionPtr_at (&r->children, i), child_follow (r, i, follow));
	}
}

void pdc_plan_free(PdcPlan *plan) {
	if (plan) {
		region_free (plan->root);
		free (plan);
	}
}

// a two-way block left to the orphan pass would lose one of its successors
static bool blocks_are_owned(RAnalFunction *fcn, HtUU *emitted) {
	RAnalBlock **it;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, it) {
		bb = *it;
		if (bb->jump != UT64_MAX && bb->fail != UT64_MAX
				&& !htuu_get (emitted, bb->addr, 0)) {
			return false;
		}
	}
	return true;
}

static void finish_cb(RGraphNode *n, RGraphVisitor *vis) {
	PdcCtx *ctx = vis->data;
	RAnalBlock *bb = n->data;
	if (bb) {
		ht_uu_update (ctx->order, bb->addr, ++ctx->finished);
	}
}

PdcPlan *pdc_plan_build(RCore *core, RAnalFunction *fcn, bool copy_exits) {
	R_RETURN_VAL_IF_FAIL (core && fcn, NULL);
	RGraphNode *entry = NULL;
	RGraph *g = r_anal_function_get_graph (fcn, &entry, fcn->addr);
	if (!g || !entry) {
		r_graph_free (g);
		return NULL;
	}
	PdcCtx ctx = {
		.anal = core->anal,
		.fcn = fcn,
		.cfg = g,
		.entry = entry,
		.dom_pre = NULL,
		.dom_post = NULL,
		.ipdom = ht_uu_new0 (),
		.loops = ht_up_new0 (),
		.dom_nodes = ht_up_new0 (),
		.order = ht_uu_new0 (),
		.pending = ht_uu_new0 (),
		.emitted = ht_uu_new0 ()
	};

	RGraphVisitor vis = { .back_edge = back_edge_cb, .finish_node = finish_cb, .data = &ctx };
	r_graph_dfs_node (g, entry, &vis);
	ensure_dom_intervals (&ctx);

	// add a virtual sink (addr UT64_MAX reads as "past function exit") so
	// post-dominance is well-defined on multi-exit functions
	RAnalBlock sink_bb = { .addr = UT64_MAX, .jump = UT64_MAX, .fail = UT64_MAX };
	RGraphNode *sink = r_graph_add_node (g, &sink_bb);
	if (sink) {
		RListIter *it;
		RGraphNode *cn;
		r_list_foreach (g->nodes, it, cn) {
			if (cn == sink) {
				continue;
			}
			RAnalBlock *bb = (RAnalBlock *)cn->data;
			if (bb && block_is_exit (bb)) {
				r_graph_add_edge (g, cn, sink);
			}
		}
		RGraph *pdt = r_graph_pdom_tree (g, sink);
		if (pdt) {
			collect_idom (ctx.ipdom, pdt);
			r_graph_free (pdt);
		}
	}

	PdcRegion *root = region_seq (&ctx, fcn->addr);
	// the orphan renderer drops a successor, so give unreached blocks a region
	if (root) {
		RAnalBlock **bit;
		RAnalBlock *b;
		PdcRegion *extra = NULL;
		R_VEC_FOREACH (&fcn->bbs, bit) {
			b = *bit;
			if (htuu_get (ctx.emitted, b->addr, 0)) {
				continue;
			}
			PdcRegion *r = region_seq (&ctx, b->addr);
			if (!r) {
				continue;
			}
			if (!extra) {
				extra = region_new (PDC_R_SEQ, root->addr);
				region_add_child (extra, root, PDC_ROLE_SEQ);
				root = extra;
			}
			region_add_child (extra, r, PDC_ROLE_SEQ);
		}
	}

	r_graph_free (ctx.dom_tree);
	r_graph_free (g);
	ht_uu_free (ctx.dom_pre);
	ht_uu_free (ctx.dom_post);
	ht_uu_free (ctx.ipdom);
	ht_up_free (ctx.dom_nodes);
	ht_uu_free (ctx.order);
	ht_uu_free (ctx.pending);
	ht_up_foreach (ctx.loops, free_loop_set_cb, NULL);
	ht_up_free (ctx.loops);
	if (root) {
		drop_gotos (root, UT64_MAX);
		classify_transfers (root, NULL);
		if (copy_exits) {
			copy_blocks (fcn, root, UT64_MAX);
		}
	}
	PdcPlan *plan = R_NEW0 (PdcPlan);
	plan->root = root;
	plan->complete = blocks_are_owned (fcn, ctx.emitted);
	ht_uu_free (ctx.emitted);
	return plan;
}

char *pdc_ast_dump(RCore *core, RAnalFunction *fcn) {
	PdcPlan *plan = pdc_plan_build (core, fcn, true);
	RStrBuf *sb = r_strbuf_new ("");
	if (plan && plan->root) {
		dump_region (plan->root, 0, sb);
	}
	pdc_plan_free (plan);
	return r_strbuf_drain (sb);
}
