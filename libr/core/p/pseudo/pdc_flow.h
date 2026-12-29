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
} PdcEffect;

R_VEC_TYPE (RVecPdcEffect, PdcEffect);

typedef struct {
	RVecDisasmOp ops;
	RVecPdcEffect effects;
	char *raw;
} PdcBlock;

typedef struct {
	RAnalFunction *fcn;
	HtUU *locations;
	ut64 next;
	int bits;
	ut64 pc;
	const char *cc;
	ut64 clobbers;
	RVecPdcEffect *effects;
} PdcFlow;

void pdc_flow_init(PdcFlow *flow, RAnalFunction *fcn);
ut64 pdc_gpr_mask(PdcFlow *flow, const RRegItem *reg);
void pdc_record_effect(void *user, RAnal *anal, RAnalOp *op);
HtUU *pdc_call_conflicts(RCore *core, RAnalFunction *fcn, HtUP *blocks);

#endif
