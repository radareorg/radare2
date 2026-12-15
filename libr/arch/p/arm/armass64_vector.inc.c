/* radare2 - LGPL - Copyright 2024-2026 - hakarrr */
/* AdvSIMD vector and scalar-FP opcode handlers for the arm64 assembler.
 * Included from armass64.c; build with R_ARM64_ASM_VECTOR defined as 0 to leave
 * all vector and scalar FP/SIMD support out of size-sensitive builds. */
typedef struct {
	const char *name;
	ut32 base; /* u<<29 | opc<<11 */
	int mode; /* 0: integer, size from operand; 1: float s/d; 2: logic, fixed size */
	int fixsz; /* mode 0: max size (3 when .d allowed); mode 2: size field value */
} V3Same;

static const V3Same v3same[] = {
	{ "shadd", 0x00000000, 0, 2 },
	{ "sqadd", 0x00000800, 0, 3 },
	{ "srhadd", 0x00001000, 0, 2 },
	{ "shsub", 0x00002000, 0, 2 },
	{ "sqsub", 0x00002800, 0, 3 },
	{ "cmgt", 0x00003000, 0, 3 },
	{ "cmge", 0x00003800, 0, 3 },
	{ "sshl", 0x00004000, 0, 3 },
	{ "sqshl", 0x00004800, 0, 3 },
	{ "srshl", 0x00005000, 0, 3 },
	{ "sqrshl", 0x00005800, 0, 3 },
	{ "smax", 0x00006000, 0, 2 },
	{ "smin", 0x00006800, 0, 2 },
	{ "sabd", 0x00007000, 0, 2 },
	{ "saba", 0x00007800, 0, 2 },
	{ "add", 0x00008000, 0, 3 },
	{ "cmtst", 0x00008800, 0, 3 },
	{ "mla", 0x00009000, 0, 2 },
	{ "mul", 0x00009800, 0, 2 },
	{ "smaxp", 0x0000a000, 0, 2 },
	{ "sminp", 0x0000a800, 0, 2 },
	{ "addp", 0x0000b800, 0, 3 },
	{ "uhadd", 0x20000000, 0, 2 },
	{ "uqadd", 0x20000800, 0, 3 },
	{ "urhadd", 0x20001000, 0, 2 },
	{ "uhsub", 0x20002000, 0, 2 },
	{ "uqsub", 0x20002800, 0, 3 },
	{ "cmhi", 0x20003000, 0, 3 },
	{ "cmhs", 0x20003800, 0, 3 },
	{ "ushl", 0x20004000, 0, 3 },
	{ "uqshl", 0x20004800, 0, 3 },
	{ "urshl", 0x20005000, 0, 3 },
	{ "uqrshl", 0x20005800, 0, 3 },
	{ "umax", 0x20006000, 0, 2 },
	{ "umin", 0x20006800, 0, 2 },
	{ "uabd", 0x20007000, 0, 2 },
	{ "uaba", 0x20007800, 0, 2 },
	{ "sub", 0x20008000, 0, 3 },
	{ "cmeq", 0x20008800, 0, 3 },
	{ "mls", 0x20009000, 0, 2 },
	{ "pmul", 0x20009800, 0, 0 },
	{ "umaxp", 0x2000a000, 0, 2 },
	{ "uminp", 0x2000a800, 0, 2 },
	{ "and", 0x00001800, 2, 0 },
	{ "bic", 0x00001800, 2, 1 },
	{ "orr", 0x00001800, 2, 2 },
	{ "orn", 0x00001800, 2, 3 },
	{ "eor", 0x20001800, 2, 0 },
	{ "bsl", 0x20001800, 2, 1 },
	{ "bit", 0x20001800, 2, 2 },
	{ "bif", 0x20001800, 2, 3 },
	{ "sqdmulh", 0x0000b000, 3, 0 },
	{ "sqrdmulh", 0x2000b000, 3, 0 },
	{ "fminnm", 0x0000c000, 1, 1 },
	{ "fmls", 0x0000c800, 1, 1 },
	{ "fsub", 0x0000d000, 1, 1 },
	{ "fmin", 0x0000f000, 1, 1 },
	{ "frsqrts", 0x0000f800, 1, 1 },
	{ "fminnmp", 0x2000c000, 1, 1 },
	{ "fabd", 0x2000d000, 1, 1 },
	{ "fcmgt", 0x2000e000, 1, 1 },
	{ "facgt", 0x2000e800, 1, 1 },
	{ "fminp", 0x2000f000, 1, 1 },
	{ "fmaxnm", 0x0000c000, 1, 0 },
	{ "fmla", 0x0000c800, 1, 0 },
	{ "fadd", 0x0000d000, 1, 0 },
	{ "fmulx", 0x0000d800, 1, 0 },
	{ "fcmeq", 0x0000e000, 1, 0 },
	{ "fmax", 0x0000f000, 1, 0 },
	{ "frecps", 0x0000f800, 1, 0 },
	{ "fmaxnmp", 0x2000c000, 1, 0 },
	{ "faddp", 0x2000d000, 1, 0 },
	{ "fmul", 0x2000d800, 1, 0 },
	{ "fcmge", 0x2000e000, 1, 0 },
	{ "facge", 0x2000e800, 1, 0 },
	{ "fmaxp", 0x2000f000, 1, 0 },
	{ "fdiv", 0x2000f800, 1, 0 },
	{ NULL, 0, 0, 0 }
};

/* AdvSIMD narrow (xtn/sqxtn/uqxtn/sqxtun/fcvtn/bfcvtn/fcvtxn, the "2" suffix sets
   Q and widens the destination) and widen (fcvtl, "2" sets Q and widens the source)
   two-reg ops. Same two-reg misc frame, scalar forms for sqxtn/uqxtn/sqxtun and
   fcvtxn. */
static ut32 vnarrow_op(ArmOp *op) {
	static const struct { const char *name; ut32 U, opc; int foff, minsz, maxsz, scalar; } rows[] = {
		{ "xtn", 0, 0x12, 0, 0, 2, 0 }, { "sqxtun", 1, 0x12, 0, 0, 2, 1 },
		{ "sqxtn", 0, 0x14, 0, 0, 2, 1 }, { "uqxtn", 1, 0x14, 0, 0, 2, 1 },
		{ "fcvtn", 0, 0x16, -1, 1, 2, 0 }, { "bfcvtn", 0, 0x16, 1, 1, 1, 0 },
		{ "fcvtxn", 1, 0x16, -1, 2, 2, 1 },
		{ "fcvtl", 0, 0x17, -2, 2, 3, 0 },
		{ NULL, 0, 0, 0, 0, 0, 0 },
	};
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2);
	Operand *d = &op->operands[0], *n = &op->operands[1];
	check_cond (d->type == ARM_FP && n->type == ARM_FP);
	const char *m = op->mnemonic;
	int two = 0;
	char mbuf[16];
	r_str_ncpy (mbuf, m, sizeof (mbuf) - 1);
	int mlen = strlen (mbuf);
	if (mlen > 1 && mbuf[mlen - 1] == '2') {
		mbuf[mlen - 1] = '\0';
		two = 1;
	}
	int i;
	for (i = 0; rows[i].name && strcmp (mbuf, rows[i].name); i++) {
	}
	check_cond (rows[i].name);
	const bool widen = !strcmp (mbuf, "fcvtl");
	if (d->reg_type & ARM_SIMD) {
		check_cond (n->reg_type & ARM_SIMD);
		check_cond (!(d->sp_val & 0x8000) && !(n->sp_val & 0x8000));
		int dsz = d->sp_val & 3, dq = (d->sp_val >> 3) & 1;
		int nsz = n->sp_val & 3, nq = (n->sp_val >> 3) & 1;
		check_cond (dsz >= rows[i].minsz && dsz <= rows[i].maxsz);
		if (widen) {
			/* destination is always V128; Q and the "2" suffix widen the source */
			check_cond (dq && nq == two && nsz == dsz - 1);
		} else {
			/* source is always V128; Q and the "2" suffix widen the destination */
			check_cond (dq == two && nq && nsz == dsz + 1);
		}
		data = (two << 30) | (rows[i].U << 29) | 0x0e200800 | ((dsz + rows[i].foff) << 22) | \
			(rows[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31);
	} else {
		check_cond (!two && !widen && rows[i].scalar);
		int dsz = (d->reg_type & ARM_REG8)? 0: (d->reg_type & ARM_REG16)? 1: (d->reg_type & ARM_REG32)? 2: 3;
		int nsz = (n->reg_type & ARM_REG8)? 0: (n->reg_type & ARM_REG16)? 1: (n->reg_type & ARM_REG32)? 2: 3;
		check_cond (dsz <= 2 && nsz == dsz + 1);
		check_cond (dsz >= rows[i].minsz && dsz <= rows[i].maxsz);
		data = 0x5e200800 | (rows[i].U << 29) | ((dsz + rows[i].foff) << 22) | (rows[i].opc << 12) | \
			((n->reg & 31) << 5) | (d->reg & 31);
	}
	return r_swap_ut32 (data);
}

/* AdvSIMD two-reg misc: vector 0 Q U 01110 size 10000 opc 10 Rn Rd,
   scalar 01 U 11110 size 10000 opc 10 Rn Rd. mode 0: vector BHS; mode 1: vector
   BHSD (.d requires Q) plus scalar d only (abs/neg); mode 2: vector B with a fixed
   size field; mode 3: vector S only (urecpe/ursqrte); mode 4: mode 1 plus all
   scalar sizes (suqadd/usqadd) */
static ut32 v2misc_op(ArmOp *op) {
	static const struct { const char *name; ut32 U, opc; int mode, fixsz, f16; } m2[] = {
		{ "abs", 0, 0xb, 1, 0, 0 }, { "neg", 1, 0xb, 1, 0, 0 },
		{ "cls", 0, 0x4, 0, 0, 0 }, { "clz", 1, 0x4, 0, 0, 0 },
		{ "cnt", 0, 0x5, 2, 0, 0 }, { "not", 1, 0x5, 2, 0, 0 },
		{ "mvn", 1, 0x5, 2, 0, 0 }, { "rbit", 1, 0x5, 2, 1, 0 },
		{ "urecpe", 0, 0x1c, 3, 0, 0 }, { "ursqrte", 1, 0x1c, 3, 0, 0 },
		{ "suqadd", 0, 0x3, 4, 0, 0 }, { "usqadd", 1, 0x3, 4, 0, 0 },
		{ "fabs", 0, 0xf, 5, 1, 1 }, { "fneg", 1, 0xf, 5, 1, 1 },
		{ "fsqrt", 1, 0x1f, 5, 1, 1 },
		{ "frintn", 0, 0x18, 5, 0, 1 }, { "frintp", 0, 0x18, 5, 1, 1 },
		{ "frintm", 0, 0x19, 5, 0, 1 }, { "frintz", 0, 0x19, 5, 1, 1 },
		{ "frinta", 1, 0x18, 5, 0, 1 }, { "frintx", 1, 0x19, 5, 0, 1 },
		{ "frinti", 1, 0x19, 5, 1, 1 },
		{ "frint64z", 0, 0x1f, 5, 0, 0 }, { "frint64x", 1, 0x1f, 5, 0, 0 },
		{ "frecpe", 0, 0x1d, 6, 1, 1 }, { "frsqrte", 1, 0x1d, 6, 1, 1 },
		{ "fcvtns", 0, 0x1a, 6, 0, 1 }, { "fcvtnu", 1, 0x1a, 6, 0, 1 },
		{ "fcvtps", 0, 0x1a, 6, 1, 1 }, { "fcvtpu", 1, 0x1a, 6, 1, 1 },
		{ "fcvtms", 0, 0x1b, 6, 0, 1 }, { "fcvtmu", 1, 0x1b, 6, 0, 1 },
		{ "fcvtzs", 0, 0x1b, 6, 1, 1 }, { "fcvtzu", 1, 0x1b, 6, 1, 1 },
		{ "fcvtas", 0, 0x1c, 6, 0, 1 }, { "fcvtau", 1, 0x1c, 6, 0, 1 },
		{ "scvtf", 0, 0x1d, 6, 0, 1 }, { "ucvtf", 1, 0x1d, 6, 0, 1 },
		{ NULL, 0, 0, 0, 0, 0 },
	};
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2);
	Operand *d = &op->operands[0], *n = &op->operands[1];
	check_cond (d->type == ARM_FP && n->type == ARM_FP && d->reg_type == n->reg_type);
	int i;
	for (i = 0; m2[i].name && strcmp (op->mnemonic, m2[i].name); i++) {
	}
	check_cond (m2[i].name);
	ut32 sz;
	ut32 extra = 0;
	if (d->reg_type & ARM_SIMD) {
		check_cond (!(d->sp_val & 0x8000));
		int size = d->sp_val & 3;
		int q = (d->sp_val >> 3) & 1;
		switch (m2[i].mode) {
		case 0:
			check_cond (size <= 2);
			sz = size;
			break;
		case 2:
			check_cond (size == 0);
			sz = m2[i].fixsz;
			break;
		case 3:
			check_cond (size == 2);
			sz = size;
			break;
		case 5:
		case 6:
			/* float: size field is {b23, S}; fp16 sets S and bits 20-19 */
			if (size == 1) {
				check_cond (m2[i].f16);
				sz = (m2[i].fixsz << 1) | 1;
				extra = 0x3 << 19;
			} else if (size == 2) {
				sz = m2[i].fixsz << 1;
			} else {
				check_cond (size == 3 && q);
				sz = (m2[i].fixsz << 1) | 1;
			}
			break;
		default:
			check_cond (size != 3 || q);
			sz = size;
			break;
		}
		data = (q << 30) | (m2[i].U << 29) | 0x0e200800 | extra | (sz << 22) | (m2[i].opc << 12) | \
			((n->reg & 31) << 5) | (d->reg & 31);
	} else {
		if (m2[i].mode == 6) {
			if (d->reg_type & ARM_REG16) {
				check_cond (m2[i].f16);
				sz = (m2[i].fixsz << 1) | 1;
				extra = 0x3 << 19;
			} else if (d->reg_type & ARM_REG32) {
				sz = m2[i].fixsz << 1;
			} else {
				check_cond (d->reg_type & ARM_REG64);
				sz = (m2[i].fixsz << 1) | 1;
			}
		} else if (m2[i].mode == 1) {
			check_cond (d->reg_type & ARM_REG64);
			sz = 3;
		} else {
			check_cond (m2[i].mode == 4);
			sz = (d->reg_type & ARM_REG8)? 0: (d->reg_type & ARM_REG16)? 1: (d->reg_type & ARM_REG32)? 2: 3;
		}
		data = 0x5e200800 | (m2[i].U << 29) | extra | (sz << 22) | (m2[i].opc << 12) | \
			((n->reg & 31) << 5) | (d->reg & 31);
	}
	return r_swap_ut32 (data);
}

static ut32 v3same_op(ArmOp *op, const char *m) {
	if (op->operands_count != 3) {
		return UT32_MAX;
	}
	int i;
	for (i = 0; i < 3; i++) {
		if (op->operands[i].type != ARM_FP || !(op->operands[i].reg_type & ARM_SIMD) || (op->operands[i].sp_val & 0x8000)) {
			return UT32_MAX;
		}
	}
	ut16 sv = op->operands[0].sp_val;
	if (op->operands[1].sp_val != sv || op->operands[2].sp_val != sv) {
		return UT32_MAX;
	}
	int size = sv & 3;
	int q = (sv >> 3) & 1;
	for (i = 0; v3same[i].name; i++) {
		if (strcmp (m, v3same[i].name)) {
			continue;
		}
		int sz;
		if (v3same[i].mode == 1 && size == 1) {
			/* FP16: opcode {00,opc}, size {S,1,0} (bit21 = 0) */
			return r_swap_ut32 ((v3same[i].base & 0x20000000) | (q << 30) | (v3same[i].fixsz << 23) | (1 << 22) | 0x0e000400 | \
				(v3same[i].base & 0x3800) | ((op->operands[2].reg & 31) << 16) | ((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
		}
		if (v3same[i].mode == 2) {
			if (size != 0) {
				return UT32_MAX;
			}
			sz = v3same[i].fixsz;
		} else if (v3same[i].mode == 1) {
			if (size == 2) {
				sz = v3same[i].fixsz << 1;
			} else if (size == 3 && q) {
				sz = (v3same[i].fixsz << 1) | 1;
			} else {
				return UT32_MAX;
			}
		} else if (v3same[i].mode == 3) {
			if (size != 1 && size != 2) {
				return UT32_MAX;
			}
			sz = size;
		} else {
			if (size > v3same[i].fixsz || (size == 3 && !q)) {
				return UT32_MAX;
			}
			sz = size;
		}
		return r_swap_ut32 (v3same[i].base | (q << 30) | (sz << 22) | 0x0e200400 | \
			((op->operands[2].reg & 31) << 16) | ((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
	}
	return UT32_MAX;
}

static bool vsimd_elem(Operand *o, int *ts, int *idx) {
	if (o->type != ARM_FP || !(o->reg_type & ARM_SIMD) || !(o->sp_val & 0x8000)) {
		return false;
	}
	*ts = o->sp_val & 3;
	*idx = (o->sp_val >> 2) & 0xf;
	return true;
}

static ut32 vins_op(ArmOp *op) {
	if (op->operands_count != 2) {
		return UT32_MAX;
	}
	int tsd, idxd, tss, idxs;
	if (!vsimd_elem (&op->operands[0], &tsd, &idxd) || !vsimd_elem (&op->operands[1], &tss, &idxs)) {
		return UT32_MAX;
	}
	ut32 imm5 = (idxd << (tsd + 1)) | (1 << tsd);
	ut32 imm4 = idxs << tss;
	return r_swap_ut32 (0x6e000400 | (imm5 << 16) | (imm4 << 11) | \
		((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
}


typedef struct {
	const char *name;
	ut32 base; /* U<<29 | opc<<12 */
	int mode; /* 0: int h/s; 1: long int (128-bit dst, Q = src width); 2: fp h/s/d; 3: fcmla; 4: fp16-long */
	int qexp; /* mode 1: expected Q (0 plain, 1 for the "2" variants); -1 otherwise */
} VElem;

static const VElem velem[] = {
	{ "mla", 0x20000000, 0, -1 },
	{ "mls", 0x20004000, 0, -1 },
	{ "mul", 0x00008000, 0, -1 },
	{ "sqdmulh", 0x0000c000, 0, -1 },
	{ "sqrdmulh", 0x0000d000, 0, -1 },
	{ "sqrdmlah", 0x2000d000, 0, -1 },
	{ "sqrdmlsh", 0x2000f000, 0, -1 },
	{ "smlal", 0x00002000, 1, 0 },
	{ "smlal2", 0x00002000, 1, 1 },
	{ "sqdmlal", 0x00003000, 1, 0 },
	{ "sqdmlal2", 0x00003000, 1, 1 },
	{ "smlsl", 0x00006000, 1, 0 },
	{ "smlsl2", 0x00006000, 1, 1 },
	{ "sqdmlsl", 0x00007000, 1, 0 },
	{ "sqdmlsl2", 0x00007000, 1, 1 },
	{ "smull", 0x0000a000, 1, 0 },
	{ "smull2", 0x0000a000, 1, 1 },
	{ "sqdmull", 0x0000b000, 1, 0 },
	{ "sqdmull2", 0x0000b000, 1, 1 },
	{ "umlal", 0x20002000, 1, 0 },
	{ "umlal2", 0x20002000, 1, 1 },
	{ "umlsl", 0x20006000, 1, 0 },
	{ "umlsl2", 0x20006000, 1, 1 },
	{ "umull", 0x2000a000, 1, 0 },
	{ "umull2", 0x2000a000, 1, 1 },
	{ "fmla", 0x00001000, 2, -1 },
	{ "fmls", 0x00005000, 2, -1 },
	{ "fmul", 0x00009000, 2, -1 },
	{ "fmulx", 0x20009000, 2, -1 },
	{ "fmlal", 0x00000000, 4, -1 },
	{ "fmlsl", 0x00004000, 4, -1 },
	{ "fmlal2", 0x20008000, 4, -1 },
	{ "fmlsl2", 0x2000c000, 4, -1 },
	{ "fcmla", 0x20001000, 3, -1 },
	{ NULL, 0, 0, 0 }
};

static ut32 velem_op(ArmOp *op) {
	if (op->operands_count < 3 || op->operands_count > 4) {
		return UT32_MAX;
	}
	int tse, idx;
	if (!vsimd_elem (&op->operands[2], &tse, &idx)) {
		return UT32_MAX;
	}
	if (op->operands[0].type != ARM_FP || !(op->operands[0].reg_type & ARM_SIMD) || (op->operands[0].sp_val & 0x8000) ||
		op->operands[1].type != ARM_FP || !(op->operands[1].reg_type & ARM_SIMD) || (op->operands[1].sp_val & 0x8000)) {
		return UT32_MAX;
	}
	int szd = op->operands[0].sp_val & 3, qd = (op->operands[0].sp_val >> 3) & 1;
	int szn = op->operands[1].sp_val & 3, qn = (op->operands[1].sp_val >> 3) & 1;
	const char *m = op->mnemonic;
	int i;
	for (i = 0; velem[i].name; i++) {
		if (strcmp (m, velem[i].name)) {
			continue;
		}
		int mode = velem[i].mode;
		int sz, q;
		ut32 H = 0, L = 0, M = 0, rm4;
		ut32 reg = op->operands[2].reg & 31;
		ut32 opc = velem[i].base;
		if (mode == 0) {
			if (szd != szn || qd != qn || tse != szn || (szn != 1 && szn != 2)) {
				return UT32_MAX;
			}
			sz = szn;
			q = qn;
		} else if (mode == 1) {
			/* dest is always 128-bit, double-width; Q selects the source width */
			if (qd != 1 || szd != szn + 1 || qn != velem[i].qexp || tse != szn || (szn != 1 && szn != 2)) {
				return UT32_MAX;
			}
			sz = szn;
			q = qn;
		} else if (mode == 4) {
			/* fp16-long: h element with size field forced to 2, dst double-width */
			if (tse != 1 || szn != 1 || qn != 0 || szd != 2 || idx > 7 || reg > 15) {
				return UT32_MAX;
			}
			sz = 2;
			q = qd;
			H = (idx >> 2) & 1; L = (idx >> 1) & 1; M = idx & 1;
			rm4 = reg;
			return r_swap_ut32 ((q << 30) | opc | 0x0f000000 | (sz << 22) | (L << 21) | (M << 20) | \
				(rm4 << 16) | (H << 11) | ((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
		} else if (mode == 3) {
			/* fcmla vd.T, vn.T, vm.ts[i], rot */
			if (op->operands_count != 4 || op->operands[3].type != ARM_CONSTANT) {
				return UT32_MAX;
			}
			ut64 r = op->operands[3].immediate;
			if (r != 0 && r != 90 && r != 180 && r != 270) {
				return UT32_MAX;
			}
			if (szd != szn || qd != qn || tse != szn || (szn != 1 && szn != 2) || idx > 1) {
				return UT32_MAX;
			}
			sz = szn;
			q = qn;
			opc = 0x20001000 | (((r / 90) << 1) << 12);
			if (sz == 1) {
				L = idx & 1; M = (reg >> 4) & 1;
			} else {
				H = idx & 1; M = (reg >> 4) & 1;
			}
			rm4 = reg & 15;
			return r_swap_ut32 ((q << 30) | opc | 0x0f000000 | (sz << 22) | (L << 21) | (M << 20) | \
				(rm4 << 16) | (H << 11) | ((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
		} else {
			/* fp: element ts sets the size field; vd/vn must match */
			if (tse == 1) {
				sz = 0;
			} else if (tse == 2) {
				sz = 2;
			} else if (tse == 3) {
				sz = 3;
			} else {
				return UT32_MAX;
			}
			if (szd != tse || szn != tse || qd != qn || (sz == 3 && !qd)) {
				return UT32_MAX;
			}
			q = qn;
		}
		if (sz == 1 || sz == 0) { /* h: idx H:L:M, Rm 4-bit */
			if (reg > 15 || idx > 7) {
				return UT32_MAX;
			}
			H = (idx >> 2) & 1; L = (idx >> 1) & 1; M = idx & 1;
			rm4 = reg;
		} else if (sz == 2) { /* s: idx H:L, M is Rm bit 4 */
			if (idx > 3) {
				return UT32_MAX;
			}
			H = (idx >> 1) & 1; L = idx & 1; M = (reg >> 4) & 1;
			rm4 = reg & 15;
		} else { /* d: idx H, L = 0 */
			if (idx > 1) {
				return UT32_MAX;
			}
			H = idx & 1; M = (reg >> 4) & 1;
			rm4 = reg & 15;
		}
		return r_swap_ut32 ((q << 30) | opc | 0x0f000000 | (sz << 22) | (L << 21) | (M << 20) | \
			(rm4 << 16) | (H << 11) | ((op->operands[1].reg & 31) << 5) | (op->operands[0].reg & 31));
	}
	return UT32_MAX;
}


typedef struct {
	const char *name;
	ut32 opc; /* already << 12 */
	int count;
	ut32 L;
} VLS;

static const VLS vls[] = {
	{ "st1", 0x7000, 1, 0 }, { "st1", 0xa000, 2, 0 }, { "st1", 0x6000, 3, 0 }, { "st1", 0x2000, 4, 0 },
	{ "st2", 0x8000, 2, 0 }, { "st3", 0x4000, 3, 0 }, { "st4", 0x0000, 4, 0 },
	{ "ld1", 0x7000, 1, 1 }, { "ld1", 0xa000, 2, 1 }, { "ld1", 0x6000, 3, 1 }, { "ld1", 0x2000, 4, 1 },
	{ "ld2", 0x8000, 2, 1 }, { "ld3", 0x4000, 3, 1 }, { "ld4", 0x0000, 4, 1 },
	{ NULL, 0, 0, 0 }
};

static ut32 vls_op(ArmOp *op) {
	const char *m = op->mnemonic;
	int i, ti, n = 0;
	while (n < op->operands_count && op->operands[n].type == ARM_FP &&
		(op->operands[n].reg_type & ARM_SIMD) && !(op->operands[n].sp_val & 0xC000)) {
		n++;
	}
	for (ti = 0; vls[ti].name; ti++) {
		if (!strcmp (m, vls[ti].name) && vls[ti].count == n &&
			(op->operands_count == n + 1 || op->operands_count == n + 2)) {
			break;
		}
	}
	if (!vls[ti].name) {
		return UT32_MAX;
	}
	/* ld2-ld4/st2-st4 allow .2d; only .1d is reserved there */
	if (m[2] != '1' && n > 0 && (op->operands[0].sp_val & 3) == 3 && !((op->operands[0].sp_val >> 3) & 1)) {
		return UT32_MAX;
	}
	int count = vls[ti].count;
	int sz = -1, q = 0, rd0 = -1;
	for (i = 0; i < count; i++) {
		Operand *o = &op->operands[i];
		if (o->type != ARM_FP || !(o->reg_type & ARM_SIMD) || (o->sp_val & 0x8000)) {
			return UT32_MAX;
		}
		if (!i) {
			sz = o->sp_val & 3;
			q = (o->sp_val >> 3) & 1;
			rd0 = o->reg;
		} else if (o->sp_val != (ut16)((q << 3) | sz) || o->reg != ((rd0 + i) & 31)) {
			return UT32_MAX;
		}
	}
	Operand *mem = &op->operands[count];
	if (mem->type != ARM_GPR || !(mem->reg_type & ARM_REG64)) {
		return UT32_MAX;
	}
	ut32 word = (q << 30) | 0x0c000000 | (vls[ti].L << 22) | vls[ti].opc | (sz << 10) | ((mem->reg & 31) << 5) | (rd0 & 31);
	if (op->operands_count == count + 2) {
		Operand *pi = &op->operands[count + 1];
		ut32 rm;
		if (pi->type == ARM_CONSTANT) {
			if (pi->immediate != (ut64)count * (q? 16: 8)) {
				return UT32_MAX;
			}
			rm = 31;
		} else if (pi->type == ARM_GPR && (pi->reg_type & ARM_REG64) && (pi->reg & 31) != 31) {
			rm = pi->reg & 31;
		} else {
			return UT32_MAX;
		}
		word |= 0x00800000 | (rm << 16);
	}
	return r_swap_ut32 (word);
}


static ut32 vls1_op(ArmOp *op) {
	const char *m = op->mnemonic;
	int L, R = 0, rep = 0, count;
	if (m[0] == 's') {
		L = 0;
	} else if (r_str_startswith (m, "ld") && strchr (m, 'r')) {
		L = 1;
		rep = 1;
	} else if (r_str_startswith (m, "ld")) {
		L = 1;
	} else {
		return UT32_MAX;
	}
	if (m[2] < '1' || m[2] > '4') {
		return UT32_MAX;
	}
	count = m[2] - '0';
	/* list regs: element form for lane ops, full arrangement for replicate */
	int n = 0;
	bool elem = !rep;
	while (n < op->operands_count && op->operands[n].type == ARM_FP && (op->operands[n].reg_type & ARM_SIMD) &&
		(elem? (op->operands[n].sp_val & 0x8000): !(op->operands[n].sp_val & 0xC000))) {
		n++;
	}
	if (n != count || (op->operands_count != n + 1 && op->operands_count != n + 2)) {
		return UT32_MAX;
	}
	int i, rd0 = op->operands[0].reg;
	for (i = 1; i < n; i++) {
		if (op->operands[i].sp_val != op->operands[0].sp_val || op->operands[i].reg != ((rd0 + i) & 31)) {
			return UT32_MAX;
		}
	}
	Operand *mem = &op->operands[n];
	if (mem->type != ARM_GPR || !(mem->reg_type & ARM_REG64)) {
		return UT32_MAX;
	}
	ut32 Q = 0, S = 0, sz = 0, opc;
	if (rep) {
		int asz = op->operands[0].sp_val & 3;
		Q = (op->operands[0].sp_val >> 3) & 1;
		opc = count <= 2? 6: 7;
		R = count & 1? 0: 1;
		sz = asz;
		S = 0;
	} else {
		int ts = op->operands[0].sp_val & 3;
		int idx = (op->operands[0].sp_val >> 2) & 0xf;
		opc = (ts == 3? 2: ts) << 1;
		if (count >= 3) {
			opc |= 1;
		}
		R = (count == 2 || count == 4)? 1: 0;
		if (ts == 0) { /* b: idx = Q:S:sz */
			sz = idx & 3; S = (idx >> 2) & 1; Q = (idx >> 3) & 1;
		} else if (ts == 1) { /* h: idx = Q:S:sz{1} */
			sz = (idx & 1) << 1; S = (idx >> 1) & 1; Q = (idx >> 2) & 1;
		} else if (ts == 2) { /* s: idx = Q:S */
			sz = 0; S = idx & 1; Q = (idx >> 1) & 1;
		} else { /* d: idx = Q */
			sz = 1; S = 0; Q = idx & 1;
		}
	}
	ut32 word = (Q << 30) | 0x0d000000 | (L << 22) | (R << 21) | (opc << 13) | (S << 12) | (sz << 10) |
		((mem->reg & 31) << 5) | (rd0 & 31);
	if (op->operands_count == n + 2) {
		Operand *pi = &op->operands[n + 1];
		int ts = rep? (op->operands[0].sp_val & 3): (op->operands[0].sp_val & 3);
		ut32 rm;
		if (pi->type == ARM_CONSTANT) {
			if (pi->immediate != (ut64)count << ts) {
				return UT32_MAX;
			}
			rm = 31;
		} else if (pi->type == ARM_GPR && (pi->reg_type & ARM_REG64) && (pi->reg & 31) != 31) {
			rm = pi->reg & 31;
		} else {
			return UT32_MAX;
		}
		word |= 0x00800000 | (rm << 16);
	}
	return r_swap_ut32 (word);
}

// scalar floating-point data processing (half, single and double precision)
static ut32 fscalar(ArmOp *op, const char *str) {
	const char *m = op->mnemonic;
	if (op->operands_count < 2 || op->operands[0].type != ARM_FP || (op->operands[0].reg_type & ARM_SIMD)) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1];
	int dt = (d->reg_type & ARM_REG32)? 0: (d->reg_type & ARM_REG64)? 1: (d->reg_type & ARM_REG16)? 3: -1;
	if (dt < 0) {
		return UT32_MAX;
	}
	int i;
	// fcsel (the trailing condition parses as an extra operand, like for csel)
	if (!strcmp (m, "fcsel")) {
		Operand *m3 = &op->operands[2];
		int cond = cond_code (str);
		if (op->operands_count < 3 || cond < 0 || m3->type != ARM_FP || \
			n->reg_type != d->reg_type || m3->reg_type != d->reg_type) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0x1e200c00 | (dt << 22) | ((m3->reg & 31) << 16) | (cond << 12) | \
			((n->reg & 31) << 5) | (d->reg & 31));
	}
	// fccmp and fccmpe: fccmp fn, fm, #nzcv, cond
	if (!strncmp (m, "fccmp", 5)) {
		int cond = cond_code (str);
		Operand *nzcv = &op->operands[2];
		if (op->operands_count < 3 || cond < 0 || n->type != ARM_FP || n->reg_type != d->reg_type || \
			nzcv->type != ARM_CONSTANT || nzcv->immediate > 15) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0x1e200400 | (dt << 22) | ((n->reg & 31) << 16) | (cond << 12) | \
			((d->reg & 31) << 5) | ((m[5] == 'e'? 1: 0) << 4) | (nzcv->immediate & 15));
	}
	// fused multiply-add: fmadd, fmsub, fnmadd, fnmsub
	static const struct { const char *name; ut32 bits; } fused[] = {
		{ "fmadd", 0x000000 }, { "fmsub", 0x008000 },
		{ "fnmadd", 0x200000 }, { "fnmsub", 0x208000 },
	};
	if (op->operands_count == 4) {
		Operand *m3 = &op->operands[2], *a = &op->operands[3];
		if (n->type != ARM_FP || m3->type != ARM_FP || a->type != ARM_FP) {
			return UT32_MAX;
		}
		for (i = 0; i < 4; i++) {
			if (strcmp (m, fused[i].name)) {
				continue;
			}
			if (n->reg_type != d->reg_type || m3->reg_type != d->reg_type || a->reg_type != d->reg_type) {
				return UT32_MAX;
			}
			return r_swap_ut32 (0x1f000000 | (dt << 22) | fused[i].bits | ((m3->reg & 31) << 16) | \
				((a->reg & 31) << 10) | ((n->reg & 31) << 5) | (d->reg & 31));
		}
		return UT32_MAX;
	}
	// fcmp and fcmpe, register and zero forms
	if (!strncmp (m, "fcmp", 4)) {
		if (op->operands_count != 2) {
			return UT32_MAX;
		}
		if (n->type == ARM_CONSTANT) {
			if (n->immediate) {
				return UT32_MAX;
			}
			return r_swap_ut32 (0x1e202000 | (dt << 22) | ((d->reg & 31) << 5) | \
				((m[4] == 'e'? 1: 0) << 4) | 8);
		}
		if (n->type != ARM_FP || n->reg_type != d->reg_type) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0x1e202000 | (dt << 22) | ((n->reg & 31) << 16) | \
			((d->reg & 31) << 5) | ((m[4] == 'e'? 1: 0) << 4));
	}
	// fcvt between precisions: ftype field is the source, opc the destination
	if (!strcmp (m, "fcvt")) {
		int st = (n->reg_type & ARM_REG32)? 0: (n->reg_type & ARM_REG64)? 1: (n->reg_type & ARM_REG16)? 3: -1;
		if (op->operands_count != 2 || n->type != ARM_FP || st < 0 || st == dt) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0x1e204000 | (st << 22) | ((dt == 3? 7: dt + 4) << 15) | \
			((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (n->type != ARM_FP || n->reg_type != d->reg_type) {
		return UT32_MAX;
	}
	if (op->operands_count == 3) {
		// two sources
		static const char *ops2[] = { "fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul" };
		Operand *m3 = &op->operands[2];
		if (m3->type != ARM_FP || m3->reg_type != d->reg_type) {
			return UT32_MAX;
		}
		for (i = 0; i < 9; i++) {
			if (!strcmp (m, ops2[i])) {
				return r_swap_ut32 (0x1e200800 | (dt << 22) | ((m3->reg & 31) << 16) | (i << 12) | \
					((n->reg & 31) << 5) | (d->reg & 31));
			}
		}
		return UT32_MAX;
	}
	if (op->operands_count == 2) {
		// one source
		static const struct { const char *name; int opc; } ops1[] = {
			{ "fmov", 0 }, { "fabs", 1 }, { "fneg", 2 }, { "fsqrt", 3 },
			{ "frintn", 8 }, { "frintp", 9 }, { "frintm", 10 }, { "frintz", 11 },
			{ "frinta", 12 }, { "frintx", 14 }, { "frinti", 15 },
		};
		for (i = 0; i < 11; i++) {
			if (!strcmp (m, ops1[i].name)) {
				return r_swap_ut32 (0x1e204000 | (dt << 22) | (ops1[i].opc << 15) | \
					((n->reg & 31) << 5) | (d->reg & 31));
			}
		}
	}
	return UT32_MAX;
}

// AdvSIMD shift by immediate, vector and scalar
static ut32 shiftimm(ArmOp *op, bool scalar) {
	const char *m0 = op->mnemonic;
	if (op->operands_count != 3 || op->operands[2].type != ARM_CONSTANT) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1];
	if (d->type != ARM_FP || n->type != ARM_FP) {
		return UT32_MAX;
	}
	// kinds: 0 right, 1 left, 2 narrow, 3 long, 4 fp fixed-point
	// smask: destination element sizes allowed in scalar form (bit 0 = b, .. bit 3 = d)
	static const struct { const char *name; int u, opc, kind, smask; } sh[] = {
		{ "sshr", 0, 0, 0, 8 }, { "ssra", 0, 2, 0, 8 }, { "srshr", 0, 4, 0, 8 }, { "srsra", 0, 6, 0, 8 },
		{ "ushr", 1, 0, 0, 8 }, { "usra", 1, 2, 0, 8 }, { "urshr", 1, 4, 0, 8 }, { "ursra", 1, 6, 0, 8 },
		{ "sri", 1, 8, 0, 8 },
		{ "shl", 0, 10, 1, 8 }, { "sli", 1, 10, 1, 8 },
		{ "sqshl", 0, 14, 1, 15 }, { "uqshl", 1, 14, 1, 15 }, { "sqshlu", 1, 12, 1, 15 },
		{ "shrn", 0, 16, 2, 0 }, { "rshrn", 0, 17, 2, 0 },
		{ "sqshrn", 0, 18, 2, 7 }, { "sqrshrn", 0, 19, 2, 7 },
		{ "sqshrun", 1, 16, 2, 7 }, { "sqrshrun", 1, 17, 2, 7 },
		{ "uqshrn", 1, 18, 2, 7 }, { "uqrshrn", 1, 19, 2, 7 },
		{ "sshll", 0, 20, 3, 0 }, { "ushll", 1, 20, 3, 0 },
		{ "scvtf", 0, 28, 4, 14 }, { "ucvtf", 1, 28, 4, 14 },
		{ "fcvtzs", 0, 31, 4, 14 }, { "fcvtzu", 1, 31, 4, 14 },
	};
	char mbuf[16];
	r_str_ncpy (mbuf, m0, sizeof (mbuf) - 1);
	int two = 0;
	int mlen = strlen (mbuf);
	if (mlen > 1 && mbuf[mlen - 1] == '2') {
		mbuf[mlen - 1] = '\0';
		two = 1;
	}
	int i;
	for (i = 0; i < (int)(sizeof (sh) / sizeof (sh[0])); i++) {
		if (strcmp (mbuf, sh[i].name)) {
			continue;
		}
		int kind = sh[i].kind;
		int dsz, dq, nsz, nq;
		if (scalar) {
			if (d->reg_type & ARM_SIMD || n->reg_type & ARM_SIMD) {
				return UT32_MAX;
			}
			dsz = (d->reg_type & ARM_REG8)? 0: (d->reg_type & ARM_REG16)? 1: (d->reg_type & ARM_REG32)? 2: 3;
			nsz = (n->reg_type & ARM_REG8)? 0: (n->reg_type & ARM_REG16)? 1: (n->reg_type & ARM_REG32)? 2: 3;
			dq = nq = 0;
			if (two || !(sh[i].smask & (1 << dsz))) {
				return UT32_MAX;
			}
		} else {
			if (!(d->reg_type & ARM_SIMD) || !(n->reg_type & ARM_SIMD) || (d->sp_val & 0xc000) || (n->sp_val & 0xc000)) {
				return UT32_MAX;
			}
			dsz = d->sp_val & 3; dq = (d->sp_val >> 3) & 1;
			nsz = n->sp_val & 3; nq = (n->sp_val >> 3) & 1;
		}
		int ts = dsz; // element size driving immh; narrow takes the destination, long the source
		if (kind == 3) {
			ts = nsz;
		}
		if (kind == 0 || kind == 4) {
			if (dsz != nsz || dq != nq || (!scalar && ts == 3 && !dq)) {
				return UT32_MAX;
			}
			if (kind == 4 && ts < 1) {
				// no b float
				return UT32_MAX;
			}
		} else if (kind == 1) {
			if (dsz != nsz || dq != nq || (!scalar && ts == 3 && !dq)) {
				return UT32_MAX;
			}
		} else if (kind == 2) {
			// destination one size below the source; the "2" form fills the upper half
			if (dsz + 1 != nsz || dsz > 2 || two != dq || (!scalar && !nq)) {
				return UT32_MAX;
			}
		} else if (kind == 3) {
			// destination one size above the source, always 128 bit; "2" reads the upper half
			if (nsz + 1 != dsz || nsz > 2 || scalar || !dq || two != nq) {
				return UT32_MAX;
			}
		}
		int esz = 8 << ts;
		ut64 imm = op->operands[2].immediate;
		int imm7;
		if (kind == 1 || kind == 3) {
			if (imm >= (ut64)esz) {
				return UT32_MAX;
			}
			imm7 = esz + (int)imm;
		} else {
			if (!imm || imm > (ut64)esz) {
				return UT32_MAX;
			}
			imm7 = esz * 2 - (int)imm;
		}
		if (imm7 < esz || imm7 >= esz * 2) {
			return UT32_MAX;
		}
		ut32 base = scalar? 0x5f000400: 0x0f000400;
		if (!scalar) {
			base |= (kind == 2 || kind == 3)? (ut32)two << 30: (ut32)dq << 30;
		}
		return r_swap_ut32 (base | (sh[i].u << 29) | (imm7 << 16) | (sh[i].opc << 11) | \
			((n->reg & 31) << 5) | (d->reg & 31));
	}
	return UT32_MAX;
}

// scalar AdvSIMD three-same and long operations on b, h, s and d registers
/* ARMv8 crypto: AES, SHA-1 and SHA-256 */
static ut32 vcrypto_op(ArmOp *op) {
	// form: 0 = vd.16b,vn.16b  1 = vd.4s,vn.4s  2 = vd.4s,vn.4s,vm.4s
	//       3 = qd,sn,vm.4s    4 = qd,qn,vm.4s  5 = sd,sn
	static const struct { const char *name; ut32 base; int form; } ct[] = {
		{ "aese",      0x4e284800, 0 },
		{ "aesd",      0x4e285800, 0 },
		{ "aesmc",     0x4e286800, 0 },
		{ "aesimc",    0x4e287800, 0 },
		{ "sha1c",     0x5e000000, 3 },
		{ "sha1p",     0x5e001000, 3 },
		{ "sha1m",     0x5e002000, 3 },
		{ "sha1su0",   0x5e003000, 2 },
		{ "sha256h",   0x5e004000, 4 },
		{ "sha256h2",  0x5e005000, 4 },
		{ "sha256su1", 0x5e006000, 2 },
		{ "sha1h",     0x5e280800, 5 },
		{ "sha1su1",   0x5e281800, 1 },
		{ "sha256su0", 0x5e282800, 1 },
	};
	int i, form = -1, nops;
	ut32 base = 0;
	for (i = 0; i < (int)(sizeof (ct) / sizeof (ct[0])); i++) {
		if (!strcmp (op->mnemonic, ct[i].name)) {
			base = ct[i].base;
			form = ct[i].form;
			break;
		}
	}
	if (form < 0) {
		return UT32_MAX;
	}
	nops = (form == 0 || form == 1 || form == 5)? 2: 3;
	if (op->operands_count != nops) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || n->type != ARM_FP) {
		return UT32_MAX;
	}
	switch (form) {
	case 0: /* vd.16b, vn.16b */
		if (!(d->reg_type & ARM_SIMD) || d->sp_val != 8 || !(n->reg_type & ARM_SIMD) || n->sp_val != 8) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((n->reg & 31) << 5) | (d->reg & 31));
	case 1: /* vd.4s, vn.4s */
		if (!(d->reg_type & ARM_SIMD) || d->sp_val != 10 || !(n->reg_type & ARM_SIMD) || n->sp_val != 10) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((n->reg & 31) << 5) | (d->reg & 31));
	case 2: /* vd.4s, vn.4s, vm.4s */
		if (!(d->reg_type & ARM_SIMD) || d->sp_val != 10 || !(n->reg_type & ARM_SIMD) || n->sp_val != 10 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != 10) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	case 3: /* qd, sn, vm.4s */
		if ((d->reg_type & (ARM_REG128 | ARM_SIMD)) != ARM_REG128 || \
			(n->reg_type & (ARM_REG32 | ARM_SIMD)) != ARM_REG32 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != 10) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	case 4: /* qd, qn, vm.4s */
		if ((d->reg_type & (ARM_REG128 | ARM_SIMD)) != ARM_REG128 || \
			(n->reg_type & (ARM_REG128 | ARM_SIMD)) != ARM_REG128 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != 10) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	case 5: /* sd, sn */
		if ((d->reg_type & (ARM_REG32 | ARM_SIMD)) != ARM_REG32 || \
			(n->reg_type & (ARM_REG32 | ARM_SIMD)) != ARM_REG32) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	return UT32_MAX;
}

/* AdvSIMD across-lane (vector -> scalar) and scalar pairwise */
static ut32 vacross_op(ArmOp *op) {
	// kind: 0 = b/h/s same-size dst; 1 = h/s/d widening dst; 2 = fp; 3 = scalar pairwise
	static const struct { const char *name; int u; int opc; int kind; } at[] = {
		{ "addv",    0, 0x1b, 0 },
		{ "smaxv",   0, 0x0a, 0 },
		{ "sminv",   0, 0x1a, 0 },
		{ "umaxv",   1, 0x0a, 0 },
		{ "uminv",   1, 0x1a, 0 },
		{ "saddlv",  0, 0x03, 1 },
		{ "uaddlv",  1, 0x03, 1 },
		{ "fmaxnmv", 0, 0x0c, 2 },
		{ "fmaxv",   0, 0x0f, 2 },
		{ "fminnmv", 1, 0x0c, 2 },
		{ "fminv",   1, 0x0f, 2 },
		{ "addp",    0, 0x1b, 3 },
		{ "faddp",   0, 0x0d, 3 },
	};
	int i;
	for (i = 0; i < (int)(sizeof (at) / sizeof (at[0])); i++) {
		if (!strcmp (op->mnemonic, at[i].name)) {
			break;
		}
	}
	if (i == (int)(sizeof (at) / sizeof (at[0])) || op->operands_count != 2) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1];
	if (d->type != ARM_FP || (d->reg_type & ARM_SIMD) || n->type != ARM_FP || !(n->reg_type & ARM_SIMD) || (n->sp_val & 0x8000)) {
		return UT32_MAX;
	}
	int ts = n->sp_val & 3, q = (n->sp_val >> 3) & 1;
	if (at[i].kind == 3) {
		/* scalar pairwise: addp dd, vn.2d; faddp hd/sd/dd, vn.2h/.2s/.2d */
		int u, size;
		if (at[i].opc == 0x1b) { /* addp */
			if (!(d->reg_type & ARM_REG64) || ts != 3 || !q) {
				return UT32_MAX;
			}
			u = 0; size = 3;
		} else { /* faddp (capstone has no FP16 scalar pairwise decode) */
			if (ts == 2 && !q && (d->reg_type & ARM_REG32)) {
				u = 1; size = 0;
			} else if (ts == 3 && q && (d->reg_type & ARM_REG64)) {
				u = 1; size = 1;
			} else {
				return UT32_MAX;
			}
		}
		return r_swap_ut32 (0x5e300800 | (u << 29) | (size << 22) | (at[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (at[i].kind == 2) {
		/* fp across: .4h Q0 U0 / .8h Q1 U0 / .4s Q1 U1, size = {sz1, 0} */
		int u, dsz;
		if (ts == 1) {
			u = 0; dsz = ARM_REG16;
		} else if (ts == 2 && q) {
			u = 1; dsz = ARM_REG32;
		} else {
			return UT32_MAX;
		}
		if (!(d->reg_type & dsz)) {
			return UT32_MAX;
		}
		return r_swap_ut32 ((q << 30) | (u << 29) | 0x0e300800 | ((at[i].u << 1) << 22) | (at[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	/* integer: dst b/h/s (kind 0) or h/s/d widening (kind 1); .4s sources need Q = 1 */
	int dsz = at[i].kind == 0? ts: ts + 1;
	static const int dw[] = { ARM_REG8, ARM_REG16, ARM_REG32, ARM_REG64 };
	if (ts > 2 || (ts == 2 && !q) || !(d->reg_type & dw[dsz])) {
		return UT32_MAX;
	}
	return r_swap_ut32 ((q << 30) | (at[i].u << 29) | 0x0e300800 | (ts << 22) | (at[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
}

static ut32 vsm34_op(ArmOp *op);

static ut32 sadv(ArmOp *op) {
	const char *m = op->mnemonic;
	if (op->operands_count < 2 || op->operands[0].type != ARM_FP || (op->operands[0].reg_type & ARM_SIMD)) {
		return UT32_MAX;
	}
	{
		ut32 r = vcrypto_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vacross_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vsm34_op (op);
		if (r != UT32_MAX) {
			return r;
		}
	}
	Operand *d = &op->operands[0], *n = &op->operands[1];
	int sz = (d->reg_type & ARM_REG8)? 0: (d->reg_type & ARM_REG16)? 1: (d->reg_type & ARM_REG32)? 2: (d->reg_type & ARM_REG64)? 3: -1;
	if (sz < 0) {
		return UT32_MAX;
	}
	// scalar movi d, 64-bit byte-replicated immediate
	if (!strcmp (m, "movi") && op->operands_count == 2 && n->type == ARM_CONSTANT && sz == 3) {
		int i, imm8 = 0;
		ut64 imm = n->immediate;
		for (i = 0; i < 8; i++) {
			ut8 byte = (imm >> (i * 8)) & 0xff;
			if (byte == 0xff) {
				imm8 |= 1 << i;
			} else if (byte) {
				return UT32_MAX;
			}
		}
		return r_swap_ut32 (0x2f00e400 | ((imm8 >> 5) << 16) | ((imm8 & 31) << 5) | (d->reg & 31));
	}
	// scalar copy: mov bd, vn.T[i] is the scalar form of dup
	if (!strcmp (m, "mov") && op->operands_count == 2 && n->type == ARM_FP && \
		(n->reg_type & ARM_SIMD) && (n->sp_val & 0x8000)) {
		int ts = n->sp_val & 3, idx = (n->sp_val >> 2) & 0xf;
		if (ts != sz || idx >= (16 >> ts)) {
			return UT32_MAX;
		}
		ut32 imm5 = (idx << (ts + 1)) | (1 << ts);
		return r_swap_ut32 (0x5e000400 | (imm5 << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (op->operands_count != 3 || n->type != ARM_FP) {
		return UT32_MAX;
	}
	Operand *m3 = &op->operands[2];
	int i;
	// scalar shift by immediate
	if (m3->type == ARM_CONSTANT) {
		ut32 r = shiftimm (op, true);
		if (r != UT32_MAX) {
			return r;
		}
	}
	// scalar indexed-element: fd, fn, vm.T[i]
	if (m3->type == ARM_FP && (m3->reg_type & ARM_SIMD) && (m3->sp_val & 0x8000)) {
		int ts = m3->sp_val & 3, idx = (m3->sp_val >> 2) & 0xf;
		// long: sources one size below the destination
		static const struct { const char *name; int opc; } elong[] = {
			{ "sqdmlal", 3 }, { "sqdmlsl", 7 }, { "sqdmull", 11 },
		};
		for (i = 0; i < 3; i++) {
			if (strcmp (m, elong[i].name)) {
				continue;
			}
			int ssz = (n->reg_type & ARM_REG16)? 1: (n->reg_type & ARM_REG32)? 2: -1;
			int imax = ts == 1? 8: 4;
			if (ssz < 0 || ssz != ts || sz != ssz + 1 || idx >= imax || (ts == 1 && m3->reg > 15)) {
				return UT32_MAX;
			}
			ut32 w = 0x5f000000 | (ts << 22) | (elong[i].opc << 12);
			if (ts == 1) {
				w |= ((idx & 4) >> 2) << 11 | ((idx & 2) >> 1) << 21 | (idx & 1) << 20 | (m3->reg & 15) << 16;
			} else {
				w |= ((idx & 2) >> 1) << 11 | (idx & 1) << 21 | (m3->reg & 15) << 16 | ((m3->reg & 16) >> 4) << 20;
			}
			return r_swap_ut32 (w | ((n->reg & 31) << 5) | (d->reg & 31));
		}
		if (n->reg_type != d->reg_type || sz != ts || sz < 1 || sz > 3) {
			return UT32_MAX;
		}
		// szf: the size field the row expects for this element size
		static const struct { const char *name; int u, opc; ut8 szf[4]; } selem[] = {
			{ "fmla", 0, 1, { 0xff, 0, 2, 3 } }, { "fmls", 0, 5, { 0xff, 0, 2, 3 } },
			{ "fmul", 0, 9, { 0xff, 0, 2, 3 } }, { "fmulx", 1, 9, { 0xff, 0, 2, 3 } },
			{ "sqdmulh", 0, 12, { 0xff, 1, 2, 0xff } }, { "sqrdmulh", 0, 13, { 0xff, 1, 2, 0xff } },
			{ "sqrdmlah", 1, 13, { 0xff, 1, 2, 0xff } }, { "sqrdmlsh", 1, 15, { 0xff, 1, 2, 0xff } },
		};
		for (i = 0; i < 8; i++) {
			if (strcmp (m, selem[i].name) || selem[i].szf[sz] == 0xff) {
				continue;
			}
			if (ts == 1) {
				if (idx > 7 || m3->reg > 15) {
					return UT32_MAX;
				}
				return r_swap_ut32 (0x5f000000 | (selem[i].u << 29) | (selem[i].szf[sz] << 22) | \
					(((idx & 2) >> 1) << 21) | ((idx & 1) << 20) | ((m3->reg & 15) << 16) | \
					(selem[i].opc << 12) | (((idx & 4) >> 2) << 11) | ((n->reg & 31) << 5) | (d->reg & 31));
			}
			if (idx > 3 || (sz == 3 && idx > 1)) {
				return UT32_MAX;
			}
			ut32 w = 0x5f000000 | (selem[i].u << 29) | (selem[i].szf[sz] << 22) | \
				((m3->reg & 15) << 16) | (((m3->reg & 16) >> 4) << 20) | (selem[i].opc << 12) | \
				((n->reg & 31) << 5) | (d->reg & 31);
			if (sz == 3) {
				w |= (idx & 1) << 11;
			} else {
				w |= ((idx & 2) >> 1) << 11 | (idx & 1) << 21;
			}
			return r_swap_ut32 (w);
		}
		return UT32_MAX;
	}
	// scalar compare against zero
	if (m3->type == ARM_CONSTANT && !m3->immediate) {
		if (n->reg_type != d->reg_type) {
			return UT32_MAX;
		}
		static const struct { const char *name; int u, opc, fp; } zcmp[] = {
			{ "cmeq", 0, 9, 0 }, { "cmge", 1, 8, 0 }, { "cmgt", 0, 8, 0 },
			{ "cmle", 1, 9, 0 }, { "cmlt", 0, 10, 0 },
			{ "fcmeq", 0, 13, 1 }, { "fcmge", 1, 12, 1 }, { "fcmgt", 0, 12, 1 },
			{ "fcmle", 1, 13, 1 }, { "fcmlt", 0, 14, 1 },
		};
		for (i = 0; i < 10; i++) {
			if (strcmp (m, zcmp[i].name)) {
				continue;
			}
			if (zcmp[i].fp) {
				if (sz < 1) {
					return UT32_MAX;
				}
				// half precision sets the extra bits 20:19 and keeps the size field at 3
				ut32 w = 0x5e200800 | (zcmp[i].u << 29) | ((sz == 1? 3: sz) << 22) | \
					(zcmp[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31);
				if (sz == 1) {
					w |= 0x180000;
				}
				return r_swap_ut32 (w);
			}
			if (sz != 3) {
				return UT32_MAX;
			}
			return r_swap_ut32 (0x5e200800 | (zcmp[i].u << 29) | (3 << 22) | (zcmp[i].opc << 12) | \
				((n->reg & 31) << 5) | (d->reg & 31));
		}
		return UT32_MAX;
	}
	if (m3->type != ARM_FP) {
		return UT32_MAX;
	}
	// long operations: sources one size below the destination
	static const struct { const char *name; int opc; } slong[] = {
		{ "sqdmlal", 18 }, { "sqdmlsl", 22 }, { "sqdmull", 26 },
	};
	for (i = 0; i < 3; i++) {
		if (strcmp (m, slong[i].name)) {
			continue;
		}
		int ssz = (n->reg_type & ARM_REG16)? 1: (n->reg_type & ARM_REG32)? 2: -1;
		if (ssz < 0 || m3->reg_type != n->reg_type || sz != ssz + 1) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0x5e200000 | (ssz << 22) | (slong[i].opc << 11) | \
			((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (n->reg_type != d->reg_type || m3->reg_type != d->reg_type) {
		return UT32_MAX;
	}
	// three-same: base carries bit 21, b23 the high opcode bit for float rows, szlo..szhi the
	// allowed sizes; szmode 0 puts the element size in bits 23:22, szmode 1 (single/double
	// float) puts the precision in bit 22 and keeps bit 23 for the opcode
	static const struct { const char *name; ut32 base; int u, opc, b23, szlo, szhi, szmode; } s3[] = {
		{ "sqadd", 0x5e200400, 0, 1, 0, 0, 3, 0 }, { "sqsub", 0x5e200400, 0, 5, 0, 0, 3, 0 },
		{ "uqadd", 0x5e200400, 1, 1, 0, 0, 3, 0 }, { "uqsub", 0x5e200400, 1, 5, 0, 0, 3, 0 },
		{ "cmeq", 0x5e200400, 1, 17, 0, 3, 3, 0 }, { "cmtst", 0x5e200400, 0, 17, 0, 3, 3, 0 },
		{ "cmge", 0x5e200400, 0, 7, 0, 3, 3, 0 }, { "cmgt", 0x5e200400, 0, 6, 0, 3, 3, 0 },
		{ "cmhi", 0x5e200400, 1, 6, 0, 3, 3, 0 }, { "cmhs", 0x5e200400, 1, 7, 0, 3, 3, 0 },
		{ "sshl", 0x5e200400, 0, 8, 0, 3, 3, 0 }, { "srshl", 0x5e200400, 0, 10, 0, 3, 3, 0 },
		{ "sqrshl", 0x5e200400, 0, 11, 0, 0, 3, 0 }, { "sqshl", 0x5e200400, 0, 9, 0, 0, 3, 0 },
		{ "ushl", 0x5e200400, 1, 8, 0, 3, 3, 0 }, { "urshl", 0x5e200400, 1, 10, 0, 3, 3, 0 },
		{ "uqrshl", 0x5e200400, 1, 11, 0, 0, 3, 0 }, { "uqshl", 0x5e200400, 1, 9, 0, 0, 3, 0 },
		{ "sqdmulh", 0x5e200400, 0, 22, 0, 1, 2, 0 }, { "sqrdmulh", 0x5e200400, 1, 22, 0, 1, 2, 0 },
		{ "sqrdmlah", 0x5e000400, 1, 16, 0, 1, 2, 0 }, { "sqrdmlsh", 0x5e000400, 1, 17, 0, 1, 2, 0 },
		// floating point, single and double
		{ "fmulx", 0x5e200400, 0, 27, 0, 2, 3, 1 }, { "fcmeq", 0x5e200400, 0, 28, 0, 2, 3, 1 },
		{ "fcmge", 0x5e200400, 1, 28, 0, 2, 3, 1 }, { "fcmgt", 0x5e200400, 1, 28, 1, 2, 3, 1 },
		{ "facge", 0x5e200400, 1, 29, 0, 2, 3, 1 }, { "facgt", 0x5e200400, 1, 29, 1, 2, 3, 1 },
		{ "frecps", 0x5e200400, 0, 31, 0, 2, 3, 1 }, { "frsqrts", 0x5e200400, 0, 31, 1, 2, 3, 1 },
		{ "fabd", 0x5e200400, 1, 26, 1, 2, 3, 1 },
		// floating point, half precision: separate region with the size field fixed to 1
		{ "fmulx", 0x5e000400, 0, 3, 0, 1, 1, 0 }, { "fcmeq", 0x5e000400, 0, 4, 0, 1, 1, 0 },
		{ "fcmge", 0x5e000400, 1, 4, 0, 1, 1, 0 }, { "fcmgt", 0x5e000400, 1, 4, 1, 1, 1, 0 },
		{ "facge", 0x5e000400, 1, 5, 0, 1, 1, 0 }, { "facgt", 0x5e000400, 1, 5, 1, 1, 1, 0 },
		{ "frecps", 0x5e000400, 0, 7, 0, 1, 1, 0 }, { "frsqrts", 0x5e000400, 0, 7, 1, 1, 1, 0 },
		{ "fabd", 0x5e000400, 1, 2, 1, 1, 1, 0 },
	};
	for (i = 0; i < (int)(sizeof (s3) / sizeof (s3[0])); i++) {
		if (strcmp (m, s3[i].name) || sz < s3[i].szlo || sz > s3[i].szhi) {
			continue;
		}
		ut32 szf = s3[i].szmode? (sz & 1): sz;
		return r_swap_ut32 (s3[i].base | (s3[i].u << 29) | (s3[i].b23 << 23) | (szf << 22) | \
			(s3[i].opc << 11) | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	return UT32_MAX;
}

/* value of an 8-bit modified immediate float (abc:defgh) at element size sz (1=h, 2=s, 3=d) */
static double modimm_fval(int imm8, int sz) {
	int a = (imm8 >> 7) & 1, b = (imm8 >> 6) & 1, c = (imm8 >> 5) & 1, defgh = imm8 & 31;
	if (sz == 2) {
		ut32 exp = ((1 - b) << 7) | (b? 0x7c: 0) | (c << 1);
		ut32 bits = ((ut32)a << 31) | (exp << 23) | ((ut32)defgh << 19);
		float f;
		memcpy (&f, &bits, 4);
		return (double)f;
	}
	if (sz == 3) {
		ut64 exp = ((ut64)(1 - b) << 10) | (b? 0x3fc: 0) | ((ut64)c << 1);
		ut64 bits = ((ut64)a << 63) | (exp << 52) | ((ut64)defgh << 48);
		double dv;
		memcpy (&dv, &bits, 8);
		return dv;
	}
	int hb = (a << 15) | ((((1 - b) << 4) | (b? 0x0c: 0) | (c << 1)) << 10) | (defgh << 6);
	double v = (1.0 + (hb & 0x3ff) / 1024.0) * ldexp (1.0, ((hb >> 10) & 0x1f) - 15);
	return (hb & 0x8000)? -v: v;
}

/* AdvSIMD modified immediate: movi/mvni/orr/bic/fmov vd.T, #imm{, shift} */
static ut32 vmodi_op(ArmOp *op, const char *str) {
	const char *m = op->mnemonic;
	int kind;
	if (!strcmp (m, "movi")) {
		kind = 0;
	} else if (!strcmp (m, "mvni")) {
		kind = 1;
	} else if (!strcmp (m, "orr")) {
		kind = 2;
	} else if (!strcmp (m, "bic")) {
		kind = 3;
	} else if (!strcmp (m, "fmov")) {
		kind = 4;
	} else {
		return UT32_MAX;
	}
	if (op->operands_count < 2 || op->operands_count > 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *im = &op->operands[1];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || (d->sp_val & 0xC000) || im->type != ARM_CONSTANT) {
		return UT32_MAX;
	}
	int sz = d->sp_val & 3, q = (d->sp_val >> 3) & 1;
	int rd = d->reg & 31;
	int shift = -1;
	bool msl = false;
	if (op->operands_count == 3) {
		Operand *sh = &op->operands[2];
		if (sh->type != ARM_SHIFT || (sh->shift != ARM_LSL && sh->shift != ARM_MSL)) {
			return UT32_MAX;
		}
		msl = sh->shift == ARM_MSL;
		shift = sh->shift_amount;
	}
	ut64 imm = im->immediate;
	if (kind == 4) {
		/* fmov vd.T, float: the parsed constant lost the fraction, re-read the token */
		if (op->operands_count != 2 || sz < 1) {
			return UT32_MAX;
		}
		const char *comma = strrchr (str, ',');
		if (!comma) {
			return UT32_MAX;
		}
		const char *ftok = comma + 1;
		while (isspace ((ut8)*ftok)) {
			ftok++;
		}
		if (*ftok == '#') {
			ftok++;
		}
		while (isspace ((ut8)*ftok)) {
			ftok++;
		}
		char *end = NULL;
		double dv = strtod (ftok, &end);
		if (end == ftok) {
			return UT32_MAX;
		}
		while (isspace ((ut8)*end)) {
			end++;
		}
		if (*end) {
			return UT32_MAX; // trailing junk after the float
		}
		int best = -1, i;
		for (i = 0; i < 256; i++) {
			double v = modimm_fval (i, sz);
			double tol = 6e-9 * (fabs (v) > 1.0? fabs (v): 1.0);
			if (fabs (dv - v) <= tol) {
				best = i;
				break;
			}
		}
		if (best < 0 || (sz == 3 && !q)) {
			return UT32_MAX;
		}
		ut32 w = (q << 30) | ((sz == 3) << 29) | ((sz == 1)? 0x0f00fc00: (0x0f000400 | (15 << 12)));
		return r_swap_ut32 (w | ((best >> 5) << 16) | ((best & 31) << 5) | rd);
	}
	if (kind == 2 || kind == 3) {
		if (imm > 0xff || msl) {
			return UT32_MAX;
		}
		int cmode;
		if (sz == 1) {
			if (shift != -1 && shift != 0 && shift != 8) {
				return UT32_MAX;
			}
			cmode = (shift == 8)? 11: 9;
		} else if (sz == 2) {
			if (shift > 24 || (shift != -1 && (shift & 7))) {
				return UT32_MAX;
			}
			cmode = 1 + (((shift < 0? 0: shift) >> 3) << 1);
		} else {
			return UT32_MAX;
		}
		return r_swap_ut32 ((q << 30) | ((kind == 3) << 29) | 0x0f000400 | ((imm >> 5) << 16) | (cmode << 12) | ((imm & 31) << 5) | rd);
	}
	if (kind == 0 && sz == 3) {
		/* movi vd.2d, 64-bit byte-replicated immediate */
		if (op->operands_count != 2) {
			return UT32_MAX;
		}
		int i, imm8 = 0;
		for (i = 0; i < 8; i++) {
			ut8 byte = (imm >> (i * 8)) & 0xff;
			if (byte == 0xff) {
				imm8 |= 1 << i;
			} else if (byte) {
				return UT32_MAX;
			}
		}
		return r_swap_ut32 ((q << 30) | (1 << 29) | 0x0f00e400 | ((imm8 >> 5) << 16) | ((imm8 & 31) << 5) | rd);
	}
	if (imm > 0xff) {
		return UT32_MAX;
	}
	int cmode = -1;
	if (sz == 0) {
		if (kind != 0 || shift != -1) {
			return UT32_MAX;
		}
		cmode = 14;
	} else if (sz == 1) {
		if (msl || (shift != -1 && shift != 0 && shift != 8)) {
			return UT32_MAX;
		}
		cmode = (shift == 8)? 10: 8;
	} else if (sz == 2) {
		if (msl) {
			if (shift != 8 && shift != 16) {
				return UT32_MAX;
			}
			cmode = (shift == 16)? 13: 12;
		} else {
			if (shift > 24 || (shift != -1 && (shift & 7))) {
				return UT32_MAX;
			}
			cmode = ((shift < 0? 0: shift) >> 3) << 1;
		}
	} else {
		return UT32_MAX;
	}
	return r_swap_ut32 ((q << 30) | ((kind == 1) << 29) | 0x0f000400 | ((imm >> 5) << 16) | (cmode << 12) | ((imm & 31) << 5) | rd);
}

/* AdvSIMD permute: uzp1/uzp2/trn1/trn2/zip1/zip2 vd.T, vn.T, vm.T */
static ut32 vperm_op(ArmOp *op) {
	const char *m = op->mnemonic;
	static const struct { const char *name; ut32 opc; } perms[] = {
		{ "uzp1", 0x06 }, { "uzp2", 0x16 }, { "trn1", 0x0a },
		{ "trn2", 0x1a }, { "zip1", 0x0e }, { "zip2", 0x1e },
	};
	int i;
	for (i = 0; i < 6; i++) {
		if (!strcmp (m, perms[i].name)) {
			break;
		}
	}
	if (i == 6 || op->operands_count != 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || (d->sp_val & 0xC000) ||
		n->type != ARM_FP || !(n->reg_type & ARM_SIMD) || n->sp_val != d->sp_val ||
		m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != d->sp_val) {
		return UT32_MAX;
	}
	int sz = d->sp_val & 3, q = (d->sp_val >> 3) & 1;
	if (sz == 3 && !q) {
		return UT32_MAX;
	}
	return r_swap_ut32 ((q << 30) | 0x0e000000 | (sz << 22) | ((m3->reg & 31) << 16) | (perms[i].opc << 10) | ((n->reg & 31) << 5) | (d->reg & 31));
}

/* AdvSIMD table lookup: tbl/tbx vd.Ta, {vn.16b[, ...]}, vm.Ta */
static ut32 vtbl_op(ArmOp *op) {
	const char *m = op->mnemonic;
	int opc;
	if (!strcmp (m, "tbl")) {
		opc = 0;
	} else if (!strcmp (m, "tbx")) {
		opc = 1;
	} else {
		return UT32_MAX;
	}
	int cnt = op->operands_count - 2; /* table register count */
	if (cnt < 1 || cnt > 4) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *idx = &op->operands[op->operands_count - 1];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || (d->sp_val & 0xC000) || (d->sp_val & 3) != 0 ||
		idx->type != ARM_FP || !(idx->reg_type & ARM_SIMD) || idx->sp_val != d->sp_val) {
		return UT32_MAX;
	}
	int i, rn = op->operands[1].reg & 31;
	for (i = 1; i <= cnt; i++) {
		Operand *t = &op->operands[i];
		/* capstone always prints the table registers as .16b */
		if (t->type != ARM_FP || !(t->reg_type & ARM_SIMD) || t->sp_val != 8 || (t->reg & 31) != ((rn + i - 1) & 31)) {
			return UT32_MAX;
		}
	}
	return r_swap_ut32 (((d->sp_val >> 3) & 1) << 30 | 0x0e000000 | ((idx->reg & 31) << 16) | ((cnt - 1) << 13) | (opc << 12) | (rn << 5) | (d->reg & 31));
}

/* AdvSIMD three-different: long (saddl...), wide (saddw...), narrow (addhn...) */
static ut32 vlong_op(ArmOp *op) {
	const char *m = op->mnemonic;
	size_t ml = strlen (m);
	int q;
	char base[16];
	if (ml > 3 && m[ml - 1] == '2') {
		/* trailing 2 = high-half form */
		q = 1;
		ml--;
		if (ml >= sizeof (base)) {
			return UT32_MAX;
		}
		memcpy (base, m, ml);
		base[ml] = 0;
		m = base;
	} else {
		q = 0;
	}
	static const struct { const char *name; int opc; int u; int kind; int szmask; } lt[] = {
		{ "saddl", 0, 0, 0, 7 }, { "uaddl", 0, 1, 0, 7 },
		{ "saddw", 1, 0, 1, 7 }, { "uaddw", 1, 1, 1, 7 },
		{ "ssubl", 2, 0, 0, 7 }, { "usubl", 2, 1, 0, 7 },
		{ "ssubw", 3, 0, 1, 7 }, { "usubw", 3, 1, 1, 7 },
		{ "addhn", 4, 0, 2, 7 }, { "raddhn", 4, 1, 2, 7 },
		{ "sabal", 5, 0, 0, 7 }, { "uabal", 5, 1, 0, 7 },
		{ "subhn", 6, 0, 2, 7 }, { "rsubhn", 6, 1, 2, 7 },
		{ "sabdl", 7, 0, 0, 7 }, { "uabdl", 7, 1, 0, 7 },
		{ "smlal", 8, 0, 0, 7 }, { "umlal", 8, 1, 0, 7 },
		{ "sqdmlal", 9, 0, 0, 6 }, { "smlsl", 10, 0, 0, 7 },
		{ "umlsl", 10, 1, 0, 7 }, { "sqdmlsl", 11, 0, 0, 6 },
		{ "smull", 12, 0, 0, 7 }, { "umull", 12, 1, 0, 7 },
		{ "sqdmull", 13, 0, 0, 6 }, { "pmull", 14, 0, 0, 1 },
	};
	int i;
	for (i = 0; i < 26; i++) {
		if (!strcmp (m, lt[i].name)) {
			break;
		}
	}
	if (i == 26 || op->operands_count != 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || (d->sp_val & 0xC000) ||
		n->type != ARM_FP || !(n->reg_type & ARM_SIMD) || (n->sp_val & 0xC000) ||
		m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || (m3->sp_val & 0xC000)) {
		return UT32_MAX;
	}
	int szd = d->sp_val & 3, qd = (d->sp_val >> 3) & 1;
	int szn = n->sp_val & 3, qn = (n->sp_val >> 3) & 1;
	int szm = m3->sp_val & 3, qm = (m3->sp_val >> 3) & 1;
	int size;
	if (lt[i].kind == 0) { /* long: dst wide q1, srcs narrow at q */
		size = szd - 1;
		if (!qd || szd < 1 || szn != size || qn != q || szm != size || qm != q) {
			return UT32_MAX;
		}
	} else if (lt[i].kind == 1) { /* wide: dst and src1 wide q1, src2 narrow at q */
		size = szd - 1;
		if (!qd || szd < 1 || szn != szd || !qn || szm != size || qm != q) {
			return UT32_MAX;
		}
	} else { /* narrow: dst narrow at q, srcs wide q1 */
		size = szd;
		if (qd != q || szd > 2 || szn != szd + 1 || !qn || szm != szd + 1 || !qm) {
			return UT32_MAX;
		}
	}
	if (!(lt[i].szmask & (1 << size))) {
		return UT32_MAX;
	}
	return r_swap_ut32 ((q << 30) | (lt[i].u << 29) | 0x0e200000 | (size << 22) | ((m3->reg & 31) << 16) | (lt[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
}

/* ARMv8.2 dot products: vector (sdot/udot/usdot) and indexed (sdot/udot/usdot/sudot) */
static ut32 vdot_op(ArmOp *op) {
	static const struct { const char *name; int u; int mixed; bool vec; } dt[] = {
		{ "sdot",  0, 0, true },
		{ "udot",  1, 0, true },
		{ "usdot", 0, 1, true },
		{ "sudot", 0, 1, false },
	};
	int i;
	for (i = 0; i < 4; i++) {
		if (!strcmp (op->mnemonic, dt[i].name)) {
			break;
		}
	}
	if (i == 4 || op->operands_count != 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || n->type != ARM_FP || !(n->reg_type & ARM_SIMD)) {
		return UT32_MAX;
	}
	/* vd .2s/.4s, vn .8b/.16b, same Q */
	int q = (d->sp_val >> 3) & 1;
	if ((d->sp_val & 7) != 2 || n->sp_val != (q << 3)) {
		return UT32_MAX;
	}
	if (m3->type == ARM_FP && (m3->reg_type & ARM_SIMD) && (m3->sp_val & 0x8000)) {
		/* indexed: vm.4b[i], i < 4; sudot encodes with size 0, the others size=2 */
		int ts = m3->sp_val & 3, idx = (m3->sp_val >> 2) & 0xf, cnt = (m3->sp_val >> 8) & 0xf;
		if (ts != 0 || cnt != 4 || idx > 3) {
			return UT32_MAX;
		}
		int size = dt[i].vec? 2: 0;
		ut32 w = (q << 30) | (dt[i].u << 29) | 0x0f000000 | (size << 22) | ((idx & 1) << 21) | ((m3->reg & 31) << 16) | ((0xe | dt[i].mixed) << 12) | ((idx >> 1) << 11) | ((n->reg & 31) << 5) | (d->reg & 31);
		return r_swap_ut32 (w);
	}
	/* vector: vd.Ts, vn.Tb, vm.Tb */
	if (!dt[i].vec || m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != (q << 3)) {
		return UT32_MAX;
	}
	ut32 w = (q << 30) | (dt[i].u << 29) | 0x0e809400 | ((m3->reg & 31) << 16) | ((0x12 | dt[i].mixed) << 11) | ((n->reg & 31) << 5) | (d->reg & 31);
	return r_swap_ut32 (w);
}

/* fp16 fused multiply-add long: fmlal/fmlsl vd.Ts, vn.Th, vm.Th (fmlal2/fmlsl2 excluded:
 * their words collide with uminp/sminp in capstone's decode table, so they cannot be
 * round-trip verified) */
static ut32 vfmlal_op(ArmOp *op) {
	ut32 base;
	if (!strcmp (op->mnemonic, "fmlal")) {
		base = 0x0e20ec00;
	} else if (!strcmp (op->mnemonic, "fmlsl")) {
		base = 0x0ea0ec00;
	} else if (!strcmp (op->mnemonic, "fmlal2")) {
		base = 0x2e20cc00;
	} else if (!strcmp (op->mnemonic, "fmlsl2")) {
		base = 0x2ea0cc00;
	} else {
		return UT32_MAX;
	}
	if (op->operands_count != 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || n->type != ARM_FP || !(n->reg_type & ARM_SIMD) || \
		m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD)) {
		return UT32_MAX;
	}
	int q = (d->sp_val >> 3) & 1;
	int sh = q? 1: 0x2001; /* .4h (low half of V128) or .2h (V64, 32-bit marker) */
	if (d->sp_val != ((q << 3) | 2) || n->sp_val != sh || m3->sp_val != sh) {
		return UT32_MAX;
	}
	return r_swap_ut32 (base | (q << 30) | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
}

/* ARMv8.2+ crypto extensions: SM3, SM4, SHA3/SHA-512, eor3/bcax, xar */
static ut32 vsm34_op(ArmOp *op) {
	// form: 0 = vd.T,vn.T  1 = vd.T,vn.T,vm.T  2 = qd,qn,vm.2d  3 = vd.4s,vn.4s,vm.s[i]
	//       4 = vd.T,vn.T,vm.T,va.T  5 = vd.2d,vn.2d,vm.2d,#imm6
	static const struct { const char *name; ut32 base; int form; int spv; } st[] = {
		{ "sm4e",      0xcec08400, 0, 10 },
		{ "sha512su0", 0xcec08000, 0, 11 },
		{ "sm4ekey",   0xce60c800, 1, 10 },
		{ "sm3partw1", 0xce60c000, 1, 10 },
		{ "sm3partw2", 0xce60c400, 1, 10 },
		{ "sha512su1", 0xce608800, 1, 11 },
		{ "rax1",      0xce608c00, 1, 11 },
		{ "sha512h",   0xce608000, 2, 0 },
		{ "sha512h2",  0xce608400, 2, 0 },
		{ "sm3tt1a",   0xce408000, 3, 0 },
		{ "sm3tt1b",   0xce408400, 3, 0 },
		{ "sm3tt2a",   0xce408800, 3, 0 },
		{ "sm3tt2b",   0xce408c00, 3, 0 },
		{ "sm3ss1",    0xce400000, 4, 10 },
		{ "eor3",      0xce000000, 4, 8 },
		{ "bcax",      0xce200000, 4, 8 },
		{ "xar",       0xce800000, 5, 0 },
	};
	int i, form = -1, spv = 0;
	ut32 base = 0;
	for (i = 0; i < (int)(sizeof (st) / sizeof (st[0])); i++) {
		if (!strcmp (op->mnemonic, st[i].name)) {
			base = st[i].base;
			form = st[i].form;
			spv = st[i].spv;
			break;
		}
	}
	if (form < 0) {
		return UT32_MAX;
	}
	int nops = (form == 0)? 2: (form <= 3)? 3: 4;
	if (op->operands_count != nops) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2], *a = &op->operands[3];
	if (d->type != ARM_FP || n->type != ARM_FP) {
		return UT32_MAX;
	}
	if (form == 2) {
		if ((d->reg_type & (ARM_REG128 | ARM_SIMD)) != ARM_REG128 || \
			(n->reg_type & (ARM_REG128 | ARM_SIMD)) != ARM_REG128 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != 11) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (form == 3) {
		if (!(d->reg_type & ARM_SIMD) || d->sp_val != 10 || !(n->reg_type & ARM_SIMD) || n->sp_val != 10 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || !(m3->sp_val & 0x8000) || \
			(m3->sp_val & 3) != 2 || ((m3->sp_val >> 2) & 0xf) > 3) {
			return UT32_MAX;
		}
		int idx = (m3->sp_val >> 2) & 0xf;
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | (idx << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (form == 5) {
		if (!(d->reg_type & ARM_SIMD) || d->sp_val != 11 || !(n->reg_type & ARM_SIMD) || n->sp_val != 11 || \
			m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != 11 || \
			a->type != ARM_CONSTANT || a->immediate > 63) {
			return UT32_MAX;
		}
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((a->immediate & 63) << 10) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (!(d->reg_type & ARM_SIMD) || d->sp_val != spv || !(n->reg_type & ARM_SIMD) || n->sp_val != spv) {
		return UT32_MAX;
	}
	if (form == 0) {
		return r_swap_ut32 (base | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD) || m3->sp_val != spv) {
		return UT32_MAX;
	}
	if (form == 1) {
		return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	/* form 4 */
	if (a->type != ARM_FP || !(a->reg_type & ARM_SIMD) || a->sp_val != spv) {
		return UT32_MAX;
	}
	return r_swap_ut32 (base | ((m3->reg & 31) << 16) | ((a->reg & 31) << 10) | ((n->reg & 31) << 5) | (d->reg & 31));
}

/* BF16: bfdot and bfmlalb/bfmlalt, vector and indexed forms */
static ut32 vbf16_op(ArmOp *op) {
	static const struct { const char *name; int bt; bool mlal; } bt[] = {
		{ "bfdot", 0, false }, { "bfmlalb", 0, true }, { "bfmlalt", 1, true },
	};
	int i;
	for (i = 0; i < 3; i++) {
		if (!strcmp (op->mnemonic, bt[i].name)) {
			break;
		}
	}
	if (i == 3 || op->operands_count != 3) {
		return UT32_MAX;
	}
	Operand *d = &op->operands[0], *n = &op->operands[1], *m3 = &op->operands[2];
	if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || n->type != ARM_FP || !(n->reg_type & ARM_SIMD) || \
		m3->type != ARM_FP || !(m3->reg_type & ARM_SIMD)) {
		return UT32_MAX;
	}
	if (m3->sp_val & 0x8000) {
		int ts = m3->sp_val & 3, idx = (m3->sp_val >> 2) & 0xf, cnt = (m3->sp_val >> 8) & 0xf;
		if (ts != 1) {
			return UT32_MAX;
		}
		if (bt[i].mlal) {
			// bfmlalb/bfmlalt vd.4s, vn.8h, vm.h[idx]: idx < 8, vm <= v15
			if (d->sp_val != 10 || n->sp_val != 9 || cnt > 1 || idx > 7 || m3->reg > 15) {
				return UT32_MAX;
			}
			return r_swap_ut32 ((bt[i].bt << 30) | 0x0fc0f000 | ((idx & 3) << 20) | \
				((m3->reg & 15) << 16) | ((idx >> 2) << 11) | ((n->reg & 31) << 5) | (d->reg & 31));
		}
		// bfdot vd.Ts, vn.Th, vm.2h[idx]: idx < 4
		int q = (d->sp_val >> 3) & 1;
		if (d->sp_val != ((q << 3) | 2) || n->sp_val != ((q << 3) | 1) || cnt != 2 || idx > 3) {
			return UT32_MAX;
		}
		return r_swap_ut32 ((q << 30) | 0x0f40f000 | ((idx & 1) << 21) | ((m3->reg & 31) << 16) | \
			((idx >> 1) << 11) | ((n->reg & 31) << 5) | (d->reg & 31));
	}
	if (bt[i].mlal) {
		// bfmlalb/bfmlalt vd.4s, vn.8h, vm.8h: the b/t selector is the Q bit
		if (d->sp_val != 10 || n->sp_val != 9 || m3->sp_val != 9) {
			return UT32_MAX;
		}
		return r_swap_ut32 ((bt[i].bt << 30) | 0x2ec0fc00 | ((m3->reg & 31) << 16) | \
			((n->reg & 31) << 5) | (d->reg & 31));
	}
	// bfdot vd.Ts, vn.Th, vm.Th
	int q = (d->sp_val >> 3) & 1;
	if (d->sp_val != ((q << 3) | 2) || n->sp_val != ((q << 3) | 1) || m3->sp_val != ((q << 3) | 1)) {
		return UT32_MAX;
	}
	return r_swap_ut32 ((q << 30) | 0x2e40fc00 | ((m3->reg & 31) << 16) | \
		((n->reg & 31) << 5) | (d->reg & 31));
}

static ut32 vsimd(ArmOp *op, const char *str) {
	const char *m = op->mnemonic;
	if (op->operands_count >= 2 && op->operands[1].type == ARM_CONSTANT) {
		ut32 r = vmodi_op (op, str);
		if (r != UT32_MAX) {
			return r;
		}
	}
	{
		ut32 r = vperm_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vtbl_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vlong_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vcrypto_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vdot_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vfmlal_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vbf16_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vsm34_op (op);
		if (r != UT32_MAX) {
			return r;
		}
	}
	// vector compare against zero: cmeq/cmge/cmgt/cmle/cmlt and fcm* vd.T, vn.T, #0
	if (op->operands_count == 3 && op->operands[2].type == ARM_CONSTANT && !op->operands[2].immediate) {
		Operand *d = &op->operands[0], *n = &op->operands[1];
		if (d->type == ARM_FP && n->type == ARM_FP && (d->reg_type & ARM_SIMD) && \
				!(d->sp_val & 0x8000) && n->reg_type == d->reg_type && n->sp_val == d->sp_val) {
			int sz = d->sp_val & 3, q = (d->sp_val >> 3) & 1, i;
			static const struct { const char *name; int u, opc, fp; } zcmp[] = {
				{ "cmeq", 0, 9, 0 }, { "cmge", 1, 8, 0 }, { "cmgt", 0, 8, 0 },
				{ "cmle", 1, 9, 0 }, { "cmlt", 0, 10, 0 },
				{ "fcmeq", 0, 13, 1 }, { "fcmge", 1, 12, 1 }, { "fcmgt", 0, 12, 1 },
				{ "fcmle", 1, 13, 1 }, { "fcmlt", 0, 14, 1 },
			};
			for (i = 0; i < 10; i++) {
				if (strcmp (m, zcmp[i].name)) {
					continue;
				}
				if (zcmp[i].fp && (sz < 2 || (sz == 3 && !q))) {
					return UT32_MAX;
				}
				if (!zcmp[i].fp && sz == 3 && !q) {
					return UT32_MAX;
				}
				return r_swap_ut32 (0x0e200800 | (q << 30) | (zcmp[i].u << 29) | \
					(sz << 22) | (zcmp[i].opc << 12) | ((n->reg & 31) << 5) | (d->reg & 31));
			}
		}
	}
	if (op->operands_count == 3 && op->operands[2].type == ARM_CONSTANT) {
		ut32 r = shiftimm (op, false);
		if (r != UT32_MAX) {
			return r;
		}
	}
	if (!strncmp (m, "ld", 2) || !strncmp (m, "st", 2)) {
		ut32 r = vls_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		return vls1_op (op);
	}
	if (!strcmp (m, "dup")) {
		if (op->operands_count != 2) {
			return UT32_MAX;
		}
		Operand *d = &op->operands[0], *s = &op->operands[1];
		if (d->type != ARM_FP || !(d->reg_type & ARM_SIMD) || (d->sp_val & 0x8000)) {
			return UT32_MAX;
		}
		int sz = d->sp_val & 3, q = (d->sp_val >> 3) & 1;
		if (sz == 3 && !q) {
			return UT32_MAX;
		}
		if (s->type == ARM_FP && (s->reg_type & ARM_SIMD) && (s->sp_val & 0x8000)) {
			int ts = s->sp_val & 3, idx = (s->sp_val >> 2) & 0xf;
			if (ts != sz || idx >= (16 >> ts)) {
				return UT32_MAX;
			}
			ut32 imm5 = (idx << (ts + 1)) | (1 << ts);
			return r_swap_ut32 ((q << 30) | 0x0e000400 | (imm5 << 16) | ((s->reg & 31) << 5) | (d->reg & 31));
		}
		if (s->type == ARM_GPR && !(s->reg_type & ARM_SP)) {
			if (sz == 3? !(s->reg_type & ARM_REG64): !(s->reg_type & ARM_REG32)) {
				return UT32_MAX;
			}
			return r_swap_ut32 ((q << 30) | 0x0e000c00 | ((1 << sz) << 16) | ((s->reg & 31) << 5) | (d->reg & 31));
		}
		return UT32_MAX;
	}
	if (!strcmp (m, "mov") || !strcmp (m, "ins")) {
		if (op->operands_count == 2 && op->operands[1].reg_type & ARM_SIMD && (op->operands[1].sp_val & 0x8000)) {
			return vins_op (op);
		}
		if (op->operands_count == 2 && op->operands[0].reg_type & ARM_SIMD && op->operands[1].reg_type & ARM_SIMD) {
			/* mov vd.T, vn.T is an alias of orr vd.T, vn.T, vn.T */
			op->operands[2] = op->operands[1];
			op->operands_count = 3;
			return v3same_op (op, "orr");
		}
		return UT32_MAX;
	}
	if (op->operands_count >= 3 && op->operands[2].type == ARM_FP && (op->operands[2].sp_val & 0x8000)) {
		return velem_op (op);
	}
	{
		ut32 r = v2misc_op (op);
		if (r != UT32_MAX) {
			return r;
		}
		r = vnarrow_op (op);
		if (r != UT32_MAX) {
			return r;
		}
	}
	return v3same_op (op, op->mnemonic);
}
