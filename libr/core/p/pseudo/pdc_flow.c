/* radare - LGPL - Copyright 2026 */

#include "pdc_flow.h"

// R2R db/cmd/cmd_pdc_flow

// Give up to 64 distinct locations a bit each. Never alias excess locations.
static ut64 location_mask(PdcFlow *flow, RAnalVarKind kind, int delta) {
	const ut64 key = ((ut64)kind << 32) | (ut32)delta;
	ut64 mask = ht_uu_find (flow->locations, key, NULL);
	if (!mask && flow->next) {
		mask = flow->next;
		flow->next <<= 1;
		ht_uu_insert (flow->locations, key, mask);
	}
	return mask;
}

// Track naturally aligned GPR words, including their narrower aliases.
ut64 pdc_gpr_mask(PdcFlow *flow, const RRegItem *reg) {
	const int bits = flow->bits;
	if (!reg || reg->type != R_REG_TYPE_GPR || reg->arena != R_REG_TYPE_GPR
			|| reg->offset < 0 || reg->size < 1 || bits < 1
			|| reg->size > bits - reg->offset % bits) {
		return 0;
	}
	return location_mask (flow, R_ANAL_VAR_KIND_REG, reg->offset / bits);
}

void pdc_flow_init(PdcFlow *flow, RAnalFunction *fcn) {
	flow->fcn = fcn;
	flow->locations = ht_uu_new0 ();
	flow->next = 1;
	RRegItem *pc = r_reg_get (fcn->anal->reg, "PC", -1);
	flow->bits = pc? pc->size: fcn->anal->config->bits;
	flow->pc = pdc_gpr_mask (flow, pc);
	r_unref (pc);
}

// Only conflicting definitions veto a concrete hint. NULL is the function input.
typedef struct {
	const PdcEffect *defs[64];
	ut64 mixed;
} PdcValues;

typedef struct {
	PdcValues in;
	bool reached;
	bool queued;
} PdcFlowBlock;

static bool merge_values(PdcFlowBlock *dst, const PdcValues *src) {
	if (!dst->reached) {
		dst->in = *src;
		dst->reached = true;
		return true;
	}
	const ut64 old = dst->in.mixed;
	dst->in.mixed |= src->mixed;
	ut64 remaining = ~dst->in.mixed;
	while (remaining) {
		const int i = r_bits_ctz64 (remaining);
		const PdcEffect *a = dst->in.defs[i];
		const PdcEffect *b = src->defs[i];
		if (a != b && (!a || !b || !a->literal_bits
				|| a->literal_bits != b->literal_bits || a->value != b->value)) {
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
				flow->clobbers |= pdc_gpr_mask (flow, ri);
			}
		}
	}
	return flow->clobbers;
}

// Follow recovered frame variables, not arbitrary memory or formatted names.
static void stack_effect(PdcFlow *flow, RAnalOp *op, PdcEffect *effect, bool rmw) {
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
		const ut64 mask = location_mask (flow, var->kind, var->delta);
		if (access->type & R_PERM_R) {
			effect->reads |= mask;
		}
		// A read-modify-write may only have a read recorded by variable analysis.
		if (rmw || (access->type & R_PERM_W)) {
			effect->writes |= mask;
		}
	}
}

static void literal_effect(RAnal *anal, RAnalOp *op, PdcEffect *effect, int width) {
	const RAnalValue *src = RVecRArchValue_at (&op->srcs, 0);
	const RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	if (!src || !dst) {
		return;
	}
	const int type = op->type & R_ANAL_OP_TYPE_MASK;
	if (type == R_ANAL_OP_TYPE_XOR && width && RVecRArchValue_length (&op->srcs) == 1) {
		// Two-operand xor of a register with itself is an overwrite.
		if (dst->reg && src->reg && !dst->memref && !src->memref && !strcmp (dst->reg, src->reg)
				&& r_arch_info (anal->arch, R_ARCH_INFO_WODST) != 1) {
			effect->reads = 0;
			effect->literal_bits = width;
		}
	} else if (type == R_ANAL_OP_TYPE_MOV && src->type == R_ANAL_VAL_IMM) {
		if (dst->memref > 0 && dst->memref <= 8) {
			width = dst->memref * 8;
		} else if (effect->reads) {
			return;
		}
		// AArch64 writes Wn before zero-extending it into Xn.
		effect->literal_bits = width;
		effect->value = src->imm & r_num_bitmask (width);
	}
}

// Resolve register aliases while this instruction's register profile is active.
static void register_effect(PdcFlow *flow, RAnal *anal, RAnalOp *op, PdcEffect *effect) {
	const char *esil = r_strbuf_get (&op->esil);
	RStrs input = r_strs_from (esil);
	RStrs token;
	ut64 prev = 0;
	ut64 full = 0;
	int width = 0;
	int first_width = 0;
	const ut32 mem = R_ESIL_OP_TYPE_MEM_READ | R_ESIL_OP_TYPE_MEM_WRITE;
	bool memory = false;
	bool rmw = false;
	while (r_strs_next_token (&input, ",", &token)) {
		const bool named = isalpha ((ut8)*token.a);
		if (!prev && !named && !r_strs_findc (token, '[')) {
			continue;
		}
		const REsilOp *eop = r_esil_get_op (anal->esil, token);
		if (eop && (eop->type & mem)) {
			memory = true;
			rmw |= (eop->type & mem) == mem;
		}
		if (prev && eop && (eop->type & R_ESIL_OP_TYPE_REG_WRITE)) {
			if (eop->type & R_ESIL_OP_TYPE_MATH) {
				effect->reads |= prev;
			}
			if (!effect->writes) {
				first_width = width;
			}
			effect->writes |= prev;
			if (width == flow->bits) {
				full |= prev;
			}
		} else {
			effect->reads |= prev & ~effect->writes;
		}
		prev = 0;
		if (!eop && named) {
			char *name = r_strs_tostring (token);
			RRegItem *ri = name? r_reg_get (anal->reg, name, R_REG_TYPE_GPR): NULL;
			prev = pdc_gpr_mask (flow, ri) & ~flow->pc;
			width = ri? ri->size: 0;
			r_unref (ri);
			free (name);
		}
	}
	// A partial or conditional assignment can retain the old value.
	effect->reads |= effect->writes & ~full;
	if (memory) {
		stack_effect (flow, op, effect, rmw);
	}
	if (!effect->writes) {
		return;
	}
	if (strstr (esil, "?{")) {
		effect->reads |= effect->writes;
		return;
	}
	literal_effect (anal, op, effect, effect->writes == full? first_width: 0);
}

void pdc_record_effect(void *user, RAnal *anal, RAnalOp *op) {
	PdcFlow *flow = user;
	const int type = op->type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND;
	const bool call = type == R_ANAL_OP_TYPE_CALL || type == R_ANAL_OP_TYPE_UCALL;
	PdcEffect effect = { .addr = op->addr, .site = call || type == R_ANAL_OP_TYPE_JMP || type == R_ANAL_OP_TYPE_UJMP };
	if (call) {
		effect.writes = call_writes (flow, anal, op);
	} else if (anal->esil) {
		register_effect (flow, anal, op, &effect);
	}
	if (effect.writes || effect.site) {
		RVecPdcEffect_push_back (flow->effects, &effect);
	}
}

static void transfer(PdcValues *values, const PdcEffect *effect, HtUU *sites) {
	if (effect->site && values->mixed) {
		ht_uu_update (sites, effect->addr, values->mixed | ht_uu_find (sites, effect->addr, NULL));
	}
	ut64 writes = effect->writes;
	if (values->mixed & effect->reads) {
		values->mixed |= writes;
	} else if (!effect->site) {
		// A call clobber is a new definition, not proof of a concrete value.
		values->mixed &= ~writes;
	}
	while (writes) {
		values->defs[r_bits_ctz64 (writes)] = effect;
		writes &= writes - 1;
	}
}

// Revisit a block only on first reach or when another input becomes ambiguous.
HtUU *pdc_call_conflicts(RCore *core, RAnalFunction *fcn, HtUP *blocks) {
	HtUU *sites = ht_uu_new0 ();
	RGraphNode *entry = NULL;
	RGraph *cfg = r_anal_function_get_graph (fcn, &entry, fcn->addr);
	if (!cfg || !entry) {
		r_graph_free (cfg);
		return sites;
	}
	RVecGraphNodePtr work = {0};
	PdcFlowBlock *flow = NULL;
	size_t size;
	if (r_mul_overflow ((size_t)cfg->n_nodes, sizeof (PdcFlowBlock), &size)
			|| !RVecGraphNodePtr_reserve (&work, cfg->n_nodes)) {
		goto done;
	}
	flow = calloc (1, size);
	if (!flow) {
		goto done;
	}
	flow[entry->idx].reached = true;
	RVecGraphNodePtr_push_back (&work, &entry);
	while (!RVecGraphNodePtr_empty (&work) && !r_cons_is_breaked (core->cons)) {
		RGraphNode *node = *RVecGraphNodePtr_last (&work);
		RVecGraphNodePtr_pop_back (&work);
		PdcFlowBlock *cur = &flow[node->idx];
		cur->queued = false;
		RAnalBlock *bb = node->data;
		PdcBlock *block = ht_up_find (blocks, bb->addr, NULL);
		PdcValues out = cur->in;
		if (block) {
			PdcEffect *effect;
			R_VEC_FOREACH (&block->effects, effect) {
				transfer (&out, effect, sites);
			}
		}
		RGraphNode **it;
		R_VEC_FOREACH (&node->out_nodes, it) {
			PdcFlowBlock *dst = &flow[(*it)->idx];
			if (merge_values (dst, &out) && !dst->queued) {
				dst->queued = true;
				RVecGraphNodePtr_push_back (&work, it);
			}
		}
	}
done:
	free (flow);
	RVecGraphNodePtr_fini (&work);
	r_graph_free (cfg);
	return sites;
}
