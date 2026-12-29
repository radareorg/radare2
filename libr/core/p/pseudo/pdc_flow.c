/* radare - LGPL - Copyright 2026 */

#include "pdc_flow.h"

// R2R db/cmd/cmd_pdc_flow

static void pdc_flow_incomplete(PdcFlow *flow) {
	if (!flow->incomplete) {
		flow->incomplete = true;
		R_LOG_WARN ("pdc: incomplete argument tracking at 0x%" PFMT64x "; using register arguments", flow->fcn->addr);
	}
}

// Give up to 64 distinct locations a bit each. Never alias excess locations.
static ut64 location_mask(PdcFlow *flow, RAnalVarKind kind, int delta, bool create) {
	const ut64 key = ((ut64)kind << 32) | (ut32)delta;
	ut64 mask = ht_uu_find (flow->locations, key, NULL);
	if (!mask && create) {
		if (!flow->next || !ht_uu_insert (flow->locations, key, flow->next)) {
			pdc_flow_incomplete (flow);
			return 0;
		}
		mask = flow->next;
		flow->next <<= 1;
	}
	return mask;
}

// Track naturally aligned GPR words, including their narrower aliases.
ut64 pdc_gpr_mask(PdcFlow *flow, const RRegItem *reg, bool create) {
	const int bits = flow->bits;
	if (!reg || reg->type != R_REG_TYPE_GPR || reg->arena != R_REG_TYPE_GPR
			|| reg->offset < 0 || reg->size < 1 || bits < 1
			|| reg->size > bits - reg->offset % bits || reg->offset / bits == flow->pcword) {
		return 0;
	}
	return location_mask (flow, R_ANAL_VAR_KIND_REG, reg->offset / bits, create);
}

void pdc_flow_init(PdcFlow *flow, RAnalFunction *fcn) {
	flow->fcn = fcn;
	flow->locations = ht_uu_new0 ();
	flow->next = 1;
	RRegItem *pc = r_reg_get (fcn->anal->reg, "PC", -1);
	flow->bits = pc? pc->size: fcn->anal->config->bits;
	flow->pcword = pc && pc->type == R_REG_TYPE_GPR && pc->arena == R_REG_TYPE_GPR
		&& pc->offset >= 0 && flow->bits > 0? pc->offset / flow->bits: -1;
	r_unref (pc);
	// A frame slot that is never read cannot feed a recovered argument.
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var->kind == R_ANAL_VAR_KIND_BPV || var->kind == R_ANAL_VAR_KIND_SPV) {
			RAnalVarAccess *access;
			R_VEC_FOREACH (&var->accesses, access) {
				if (access->type & R_PERM_R) {
					location_mask (flow, var->kind, var->delta, true);
					if (flow->incomplete) {
						return;
					}
					break;
				}
			}
		}
	}
}

static bool same_literal(const PdcEffect *a, const PdcEffect *b) {
	return a && b && a->literal_bits && a->literal_bits == b->literal_bits && a->value == b->value;
}

static bool merge_values(PdcFlowBlock *dst, const PdcValues *src) {
	if (!dst->reached) {
		dst->in = *src;
		dst->reached = true;
		return true;
	}
	const ut64 old = dst->in.mixed;
	dst->in.mixed |= src->mixed;
	ut64 remaining = (dst->in.defined | src->defined) & ~dst->in.mixed;
	while (remaining) {
		const int i = r_bits_ctz64 (remaining);
		const PdcEffect *a = dst->in.defs[i];
		const PdcEffect *b = src->defs[i];
		if (a != b && !same_literal (a, b)) {
			dst->in.mixed |= (ut64)1 << i;
		}
		remaining &= remaining - 1;
	}
	return old != dst->in.mixed;
}

static ut64 call_writes(PdcFlow *flow, RAnal *anal, RAnalOp *op) {
	const char *cc = r_anal_call_convention (anal, op);
	if (!cc) {
		cc = r_anal_cc_default (anal);
	}
	if (!cc) {
		return 0;
	}
	if (!flow->cc || strcmp (flow->cc, cc)) {
		flow->cc = r_str_constpool_get (&anal->constpool, cc);
		flow->clobbers = 0;
		RListIter *it;
		RRegItem *ri;
		r_list_foreach (r_reg_get_list (anal->reg, R_REG_TYPE_GPR), it, ri) {
			if (ri->size == flow->bits && r_anal_cc_isclobber (anal, cc, ri->name)) {
				flow->clobbers |= pdc_gpr_mask (flow, ri, true);
			}
		}
	}
	return flow->clobbers;
}

static void note_access(PdcFlow *flow, ut64 mask, int perm, bool full) {
	const ut64 written = (perm & R_PERM_W)? mask: 0;
	flow->pending->reads |= (perm & R_PERM_R)? mask: 0;
	flow->pending->writes |= written;
	flow->full |= full? written: 0;
}

// Follow recovered frame variables, not arbitrary memory or formatted names.
static void stack_effect(PdcFlow *flow, RAnalOp *op, bool rmw) {
	RVecAnalVarPtr *vars = r_anal_function_get_vars_used_at (flow->fcn, op->addr);
	if (!vars) {
		return;
	}
	RAnalVar **it;
	R_VEC_FOREACH (vars, it) {
		RAnalVar *var = *it;
		if (var->kind != R_ANAL_VAR_KIND_BPV && var->kind != R_ANAL_VAR_KIND_SPV) {
			continue;
		}
		const RAnalVarAccess *access = r_anal_var_get_access_at (var, op->addr);
		if (!access) {
			continue;
		}
		const ut64 mask = location_mask (flow, var->kind, var->delta, false);
		if (!mask && (access->type & R_PERM_R)) {
			pdc_flow_incomplete (flow);
			return;
		}
		// Variable analysis can record a read-modify-write as just a read.
		note_access (flow, mask, access->type | (rmw? R_PERM_W: 0), true);
	}
}

// Use the decoder's register access summary (including implicit operands).
static void register_access(PdcFlow *flow, RAnal *anal, const char *name, int perm, bool observed) {
	if (!name) {
		return;
	}
	RRegItem *ri = r_reg_get (anal->reg, name, R_REG_TYPE_GPR);
	ut64 mask = pdc_gpr_mask (flow, ri, true);
	if (observed && (perm & R_PERM_W)) {
		if (mask && !flow->observed && flow->pending->literal_bits) {
			flow->pending->literal_bits = R_MIN (flow->pending->literal_bits, ri->size);
		}
		flow->observed |= mask;
	} else if (observed) {
		mask &= ~flow->observed;
	}
	note_access (flow, mask, perm, ri && ri->size == flow->bits);
	r_unref (ri);
}

static void operand_access(PdcFlow *flow, RAnal *anal, const RAnalValue *val, int perm) {
	if (val->type == R_ANAL_VAL_MEM || val->memref) {
		perm = R_PERM_R;
	}
	register_access (flow, anal, val->reg, perm, false);
	register_access (flow, anal, val->regdelta, R_PERM_R, false);
}

// The existing ESIL hooks supplement the static summary, not replace it.
void pdc_record_reg(void *user, RAnal *anal, const char *name, bool write) {
	PdcFlow *flow = user;
	if (!flow->pending || flow->incomplete) {
		return;
	}
	register_access (flow, anal, name, write? R_PERM_W: R_PERM_R, true);
}

static void summarize_value(PdcFlow *flow, RAnal *anal, RAnalOp *op, int type) {
	PdcEffect *effect = flow->pending;
	const RAnalValue *src = RVecRArchValue_at (&op->srcs, 0);
	const RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	const bool predicated = (op->type & R_ANAL_OP_TYPE_COND) || (op->cond > R_ANAL_CONDTYPE_AL && op->cond < R_ANAL_CONDTYPE_NV);
	// Register conversions write unconditionally; their ESIL branch selects the value.
	const bool conversion = (type == R_ANAL_OP_TYPE_CAST || (type == R_ANAL_OP_TYPE_MOV && op->sign))
		&& effect->reads && effect->writes && src && dst && src->reg && dst->reg && !src->memref && !dst->memref;
	effect->conditional = predicated || (!conversion && strstr (r_strbuf_get (&op->esil), "?{"));
	if (effect->conditional && !effect->writes && !op->access && !r_anal_op_nonlinear (op->type)) {
		pdc_flow_incomplete (flow);
	}
	if (!src || !dst) {
		return;
	}
	const int width = dst->memref? dst->memref * 8: flow->bits;
	if (width < 1 || width > 64) {
		return;
	}
	if (type == R_ANAL_OP_TYPE_MOV && src->type == R_ANAL_VAL_IMM) {
		effect->literal_bits = width;
		effect->value = src->imm;
	} else if (type == R_ANAL_OP_TYPE_XOR && RVecRArchValue_length (&op->srcs) == 1
			&& !dst->memref && !src->memref && dst->reg && src->reg && !strcmp (dst->reg, src->reg)
			&& r_arch_info (anal->arch, R_ARCH_INFO_WODST) != 1) {
		effect->literal_bits = width;
		flow->erase = true;
	}
}

void pdc_finish_effect(PdcFlow *flow) {
	PdcEffect *effect = flow->pending;
	if (!effect) {
		return;
	}
	flow->pending = NULL;
	if (flow->incomplete || (!effect->writes && !effect->site)) {
		RVecPdcEffect_pop_back (flow->effects);
		return;
	}
	const ut64 partial = effect->writes & ~flow->full;
	// Only a complete overwrite of one location may equate literals.
	if (partial || (effect->writes & (effect->writes - 1)) || (!flow->erase && (effect->reads & effect->writes))) {
		effect->literal_bits = 0;
	}
	if (effect->literal_bits) {
		effect->value &= r_num_bitmask (effect->literal_bits);
		if (flow->erase) {
			effect->reads = 0;
		}
	}
	effect->reads |= partial;
}

bool pdc_record_effect(void *user, RAnal *anal, RAnalOp *op) {
	PdcFlow *flow = user;
	pdc_finish_effect (flow);
	if (flow->incomplete) {
		return false;
	}
	PdcEffect *effect = RVecPdcEffect_emplace_back (flow->effects);
	if (!effect) {
		pdc_flow_incomplete (flow);
		return false;
	}
	flow->pending = effect;
	const int type = op->type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND;
	const bool call = type == R_ANAL_OP_TYPE_CALL || type == R_ANAL_OP_TYPE_UCALL;
	*effect = (PdcEffect){ .addr = op->addr, .site = call || type == R_ANAL_OP_TYPE_JMP || type == R_ANAL_OP_TYPE_UJMP };
	flow->full = flow->observed = 0;
	flow->erase = false;
	if (effect->site) {
		effect->writes = flow->full = call? call_writes (flow, anal, op): 0;
		effect->conditional = call && (op->type & R_ANAL_OP_TYPE_COND);
		return false;
	}
	bool rmw = false;
	if (op->access) {
		RListIter *it;
		RAnalValue *val;
		r_list_foreach (op->access, it, val) {
			operand_access (flow, anal, val, val->access);
			rmw |= val->memref && (val->access & (R_PERM_R | R_PERM_W)) == (R_PERM_R | R_PERM_W);
		}
	} else {
		RAnalValue *val;
		R_VEC_FOREACH (&op->srcs, val) {
			operand_access (flow, anal, val, R_PERM_R);
		}
		R_VEC_FOREACH (&op->dsts, val) {
			operand_access (flow, anal, val, type == R_ANAL_OP_TYPE_CMP? R_PERM_R: R_PERM_W);
		}
	}
	stack_effect (flow, op, rmw);
	summarize_value (flow, anal, op, type);
	return !flow->incomplete && (!op->access || !effect->writes || (effect->writes & ~flow->full));
}

static bool transfer(PdcValues *values, const PdcEffect *effect, HtUU *sites) {
	if (effect->site && values->mixed
			&& !ht_uu_update (sites, effect->addr, values->mixed | ht_uu_find (sites, effect->addr, NULL))) {
		return false;
	}
	ut64 writes = effect->writes;
	// A may-write that assigns the already-known literal changes nothing.
	if (effect->conditional && writes && !(values->mixed & effect->reads)
			&& same_literal (values->defs[r_bits_ctz64 (writes)], effect)) {
		return true;
	}
	if (effect->conditional || (values->mixed & effect->reads)) {
		values->mixed |= writes;
	} else if (!effect->site) {
		// A call clobber is a new definition, not proof of a concrete value.
		values->mixed &= ~writes;
	}
	values->defined |= writes;
	while (writes) {
		values->defs[r_bits_ctz64 (writes)] = effect;
		writes &= writes - 1;
	}
	return true;
}

R_VEC_TYPE (RVecPdcBlockPtr, PdcBlock *);

typedef struct {
	HtUP *blocks;
	RVecPdcBlockPtr work;
	const PdcValues *out;
} PdcWalk;

static bool merge_successor(ut64 addr, void *user) {
	PdcWalk *walk = user;
	PdcBlock *block = ht_up_find (walk->blocks, addr, NULL);
	if (block) {
		PdcFlowBlock *dst = &block->flow[0];
		if (merge_values (dst, walk->out) && !dst->queued) {
			dst->queued = true;
			RVecPdcBlockPtr_push_back (&walk->work, &block);
		}
	}
	return true;
}

// Revisit only on first reach or when an input becomes ambiguous.
HtUU *pdc_call_conflicts(RCore *core, PdcFlow *flow, HtUP *blocks) {
	HtUU *sites = ht_uu_new0 ();
	const size_t count = blocks->count;
	PdcWalk walk = { .blocks = blocks };
	if (count != RVecAnalBlockPtr_length (&flow->fcn->bbs)
			|| !RVecPdcBlockPtr_reserve (&walk.work, count)) {
		goto incomplete;
	}
	PdcBlock *entry = ht_up_find (blocks, flow->fcn->addr, NULL);
	if (!entry) {
		goto incomplete;
	}
	entry->flow[0].reached = true;
	RVecPdcBlockPtr_push_back (&walk.work, &entry);
	while (!RVecPdcBlockPtr_empty (&walk.work) && !r_cons_is_breaked (core->cons)) {
		PdcBlock *block = *RVecPdcBlockPtr_last (&walk.work);
		RVecPdcBlockPtr_pop_back (&walk.work);
		PdcFlowBlock *cur = &block->flow[0];
		cur->queued = false;
		PdcValues out = cur->in;
		PdcEffect *effect;
		R_VEC_FOREACH (&block->effects, effect) {
			if (!transfer (&out, effect, sites)) {
				goto incomplete;
			}
		}
		walk.out = &out;
		r_anal_block_successor_addrs_foreach (block->bb, merge_successor, &walk);
	}
	if (!RVecPdcBlockPtr_empty (&walk.work)) {
		goto incomplete;
	}
	goto done;
incomplete:
	pdc_flow_incomplete (flow);
done:
	RVecPdcBlockPtr_fini (&walk.work);
	return sites;
}
