/* radare - LGPL - Copyright 2026 */

#ifndef R2_PDC_FLOW_H
#define R2_PDC_FLOW_H

#include <r_core_priv.h>

typedef struct {
	ut64 addr;
	ut64 reads;
	ut64 writes;
	ut64 value;
	int literal_bits;
	bool site;
	bool conditional;
} PdcEffect;

R_VEC_TYPE (RVecPdcEffect, PdcEffect);

// Only conflicting definitions veto a concrete hint. NULL is the function input.
typedef struct {
	const PdcEffect *defs[64];
	ut64 mixed;
	ut64 defined;
} PdcValues;

typedef struct {
	PdcValues in;
	bool reached;
	bool queued;
} PdcFlowBlock;

typedef struct {
	RVecDisasmOp ops;
	RVecPdcEffect effects;
	char *raw;
	RAnalBlock *bb;
	PdcFlowBlock flow[]; // present only when argument tracking is active
} PdcBlock;

typedef struct {
	RAnalFunction *fcn;
	HtUU *locations;
	ut64 next;
	int bits;
	int pcword;
	const char *cc;
	ut64 clobbers;
	RVecPdcEffect *effects;
	PdcEffect *pending;
	ut64 full;
	ut64 observed;
	bool incomplete;
	bool erase;
} PdcFlow;

void pdc_flow_init(PdcFlow *flow, RAnalFunction *fcn);
ut64 pdc_gpr_mask(PdcFlow *flow, const RRegItem *reg, bool create);
void pdc_finish_effect(PdcFlow *flow);
void pdc_record_reg(void *user, RAnal *anal, const char *name, bool write);
bool pdc_record_effect(void *user, RAnal *anal, RAnalOp *op);
HtUU *pdc_call_conflicts(RCore *core, PdcFlow *flow, HtUP *blocks);

#endif
