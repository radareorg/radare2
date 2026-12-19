/* radare2 - LGPL - Copyright 2026 */

#ifndef R_ARCH_PACKET_H
#define R_ARCH_PACKET_H

#include <r_arch.h>

static inline PJ *packet_begin(void) {
	PJ *pj = pj_new ();
	if (pj) {
		pj_o (pj);
		pj_ko (pj, "packet");
		pj_ki (pj, "version", 1);
		pj_ka (pj, "slots");
	}
	return pj;
}

static inline void packet_bits(PJ *pj, int offset, int width) {
	pj_a (pj);
	pj_i (pj, offset);
	pj_i (pj, width);
	pj_end (pj);
}

static inline void packet_end(PJ *pj, RAnalOp *op, bool modeled) {
	pj_end (pj);
	pj_kb (pj, "modeled", modeled);
	pj_end (pj);
	pj_end (pj);
	r_strbuf_set (&op->opex, pj_string (pj));
	pj_free (pj);
}

#endif
