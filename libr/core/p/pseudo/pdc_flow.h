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

typedef struct {
	RVecDisasmOp ops;
	RVecPdcEffect effects;
	char *raw;
	RAnalBlock *bb;
	size_t index;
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
	PdcEffect pending;
	ut64 full;
	ut64 observed;
	bool incomplete;
	bool active;
	bool erase;
	bool need_observed;
} PdcFlow;

void pdc_flow_init(PdcFlow *flow, RAnalFunction *fcn);
ut64 pdc_gpr_mask(PdcFlow *flow, const RRegItem *reg, bool create);
void pdc_flow_incomplete(PdcFlow *flow);
void pdc_finish_effect(PdcFlow *flow);
void pdc_record_reg(void *user, RAnal *anal, const char *name, bool write);
void pdc_record_effect(void *user, RAnal *anal, RAnalOp *op);
HtUU *pdc_call_conflicts(RCore *core, PdcFlow *flow, HtUP *blocks);

#endif
