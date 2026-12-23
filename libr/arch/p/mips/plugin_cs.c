/* radare2 - LGPL - Copyright 2013-2024 - pancake */

#include <r_asm.h>
#include <r_endian.h>
#include "mips_utils.h"
#include <capstone/capstone.h>
#include <capstone/mips.h>

R_IPI bool mips_assemble(const char *str, ut64 pc, ut32 *word, int bits);

// https://www.mrc.uidaho.edu/mrc/people/jff/digital/MIPSir.html

#define OPCOUNT()  insn->detail->mips.op_count
#define OPERAND(x) insn->detail->mips.operands[x]
#define REGID(x)   OPERAND (x).reg
#define IMM(x)     OPERAND (x).imm
#if CS_API_MAJOR >= 6
#define IS_SP(r)   ((r) == MIPS_REG_SP || (r) == MIPS_REG_SP_64)
#else
#define IS_SP(r)   ((r) == MIPS_REG_SP)
#endif
#define REG(x)     r_str_get (cs_reg_name (*handle, REGID (x)))
#define MEMBASE(x) r_str_get (cs_reg_name (*handle, OPERAND (x).mem.base))
#define MEMINDEX(x) OPERAND (x).mem.index
#define MEMDISP(x)  OPERAND (x).mem.disp
// TODO scale and disp

#define SET_VAL(op,i) \
	if ((i) < OPCOUNT () && OPERAND (i).type == MIPS_OP_IMM) {\
		(op)->val = OPERAND (i).imm;\
	}

#define CREATE_SRC_DST_3(op) \
	src0 = RVecRArchValue_emplace_back (&(op)->srcs);\
	src1 = RVecRArchValue_emplace_back (&(op)->srcs);\
	dst = RVecRArchValue_emplace_back (&(op)->dsts);

#define CREATE_SRC_DST_2(op) \
	src0 = RVecRArchValue_emplace_back (&(op)->srcs);\
	dst = RVecRArchValue_emplace_back (&(op)->dsts);

#define SET_SRC_DST_3_REGS(op) \
	CREATE_SRC_DST_3 (op); \
	dst->reg = REG (0); \
	src0->reg = REG (1); \
	src1->reg = REG (2);

#define SET_SRC_DST_3_IMM(op) \
	CREATE_SRC_DST_3 (op);\
	dst->reg = REG (0);\
	src0->reg = REG (1);\
	src1->imm = IMM (2);

#define SET_SRC_DST_2_REGS(op) \
	CREATE_SRC_DST_2 (op);\
	dst->reg = REG (0);\
	src0->reg = REG (1);

#define SET_SRC_DST_2_REG_OR_IMM(op) \
	if (OPERAND (0).type == MIPS_OP_REG) {\
		dst = RVecRArchValue_emplace_back (&(op)->dsts);\
		dst->reg = REG (0);\
		if (OPERAND (1).type == MIPS_OP_REG) {\
			src0 = RVecRArchValue_emplace_back (&(op)->srcs);\
			src0->reg = REG (1);\
		} else if (OPERAND (1).type == MIPS_OP_IMM) {\
			src0 = RVecRArchValue_emplace_back (&(op)->srcs);\
			src0->imm = IMM (1);\
		}\
	}

#define SET_SRC_DST_3_REG_OR_IMM(op) \
	if (OPERAND (2).type == MIPS_OP_IMM) {\
		SET_SRC_DST_3_IMM (op);\
	} else if (OPERAND (2).type == MIPS_OP_REG) {\
		SET_SRC_DST_3_REGS (op);\
	}

// ESIL macros:

// put the sign bit on the stack
#define ES_IS_NEGATIVE(arg) "1,"arg",ROL,1,&"


// Call with delay slot.
#define ES_CALL_DR(ra, addr) "pc,4,+,"ra",=,"ES_J_D(addr)
#define ES_CALL_D(addr) ES_CALL_DR("ra", addr)

// Call without delay slot.
#define ES_CALL_NDR(ra, addr) "pc,"ra",=,"ES_J_ND(addr)
#define ES_CALL_ND(addr) ES_CALL_NDR("ra", addr)

// Delay-slot helper macros.
// Trap if executed in a delay slot.
#define ES_TRAP_DS(addr) "$ds,!,!,?{," addr ",1,TRAP,BREAK,},"
// Jump with delay slot: record target and mark delay.
#define ES_J_D(addr) addr",SETJT,1,SETD"
// Jump without delay slot: update PC immediately.
#define ES_J_ND(addr) addr",pc,:="
// For likely branches: skip delay slot by advancing PC over it.
#define ES_SKIP_NXT() "pc,4,+,pc,:="

#define ES_B(x) "0xff,"x",&"
#define ES_H(x) "0xffff,"x",&"
#define ES_W(x) "0xffffffff,"x",&"
// esil '<' is signed: biasing by the sign bit makes it order values unsigned
#define ES_U(x) "0x8000000000000000,"x",^"

// sign extend 32 -> 64
#define ES_SIGN32_64(arg)	es_sign_n_64 (as, op, arg, 32)
#define ES_SIGN16_64(arg)	es_sign_n_64 (as, op, arg, 16)

#define ES_ADD_CK32_OVERF(x, y, z) es_add_ck (op, x, y, z, 32)
#define ES_ADD_CK64_OVERF(x, y, z) es_add_ck (op, x, y, z, 64)

// * cs6 compatibility *
#if CS_API_MAJOR == 6
// XXX - There are more options than EQ or QB, need to be tested:
#define MIPS_INS_CMPU MIPS_INS_CMPU_EQ_QB
#define MIPS_INS_CMPGU MIPS_INS_CMPGU_EQ_QB
#define MIPS_INS_CMPGDU MIPS_INS_CMPGDU_EQ_QB
#define MIPS_INS_SHRAV MIPS_INS_SHRAV_QB
#define MIPS_INS_SHRAV_R MIPS_INS_SHRAV_R_QB
#define MIPS_INS_SHRA MIPS_INS_SHRA_QB
#define MIPS_INS_SHRA_R MIPS_INS_SHRA_R_QB
#define MIPS_INS_SHRL MIPS_INS_SHRL_QB

// XXX - don't know if there should be _D or _W, went for _D:
#define MIPS_INS_BZ MIPS_INS_BZ_D
#define MIPS_INS_MOV MIPS_INS_MOV_D
#define MIPS_INS_FSUB MIPS_INS_FSUB_D
#define MIPS_INS_NEGU MIPS_INS_ALIAS_NEGU
#define MIPS_INS_LDI MIPS_INS_LDI_D
#define MIPS_INS_SUBV MIPS_INS_SUBV_D
#define MIPS_INS_SUBVI MIPS_INS_SUBVI_D
#define MIPS_INS_FMSUB MIPS_INS_FMSUB_D
#define MIPS_INS_SUBS_S MIPS_INS_SUBS_S_D
#define MIPS_INS_SUBS_U MIPS_INS_SUBS_U_D
#define MIPS_INS_SUBUH MIPS_INS_SUBUH_QB
#define MIPS_INS_SUBUH_R MIPS_INS_SUBUH_R_QB
#define MIPS_INS_MULV MIPS_INS_MULV_D
#define MIPS_INS_MULSA MIPS_INS_MULSA_W_PH
#define MIPS_INS_FMUL MIPS_INS_FMUL_D
#define MIPS_INS_FDIV MIPS_INS_FDIV_D
#define MIPS_INS_DIV_U MIPS_INS_DIV_U_D
#define MIPS_INS_BNZ MIPS_INS_BNZ_D
#define MIPS_INS_BNEG MIPS_INS_BNEG_D
#define MIPS_INS_BNEGI MIPS_INS_BNEGI_D

#define MIPS_REG_25 MIPS_REG_T9
#endif
// *********************

static inline void es_sign_n_64(RArchSession *as, RAnalOp *op, const char *arg, int bit) {
	if (as->config->bits == 64) {
		r_strbuf_appendf (&op->esil, ",%d,%s,~,%s,=,", bit, arg, arg);
	} else {
		r_strbuf_append (&op->esil, ",");
	}
}

// spelled out with >> so the fill does not depend on the ASR width rule
static inline void es_dsra(RAnalOp *op, const char *cnt, const char *rt, const char *rd) {
	r_strbuf_appendf (&op->esil,
		"%s,%s,>>,63,%s,>>,?{,%s,64,-,0xffffffffffffffff,<<,}{,0,},|,%s,=",
		cnt, rt, rt, cnt, rd);
}

// esil ROR takes its width from the config, so the rotate is spelled out here
static inline void es_drotr(RAnalOp *op, const char *cnt, const char *rt, const char *rd) {
	r_strbuf_appendf (&op->esil, "%s,%s,>>,%s,64,-,%s,<<,|,%s,=",
		cnt, rt, cnt, rt, rd);
}

static void es_msa_bz(RAnalOp *op, const cs_insn *insn, const char *reg, const char *target) {
	r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x), op->addr);
	const char *suffix = strrchr (insn->mnemonic, '.');
	if (suffix && suffix[1] == 'v') {
		r_strbuf_appendf (&op->esil, "%sl,%sh,|,!", reg, reg);
	} else {
		int bits = 64;
		if (suffix) {
			switch (suffix[1]) {
			case 'b': bits = 8; break;
			case 'h': bits = 16; break;
			case 'w': bits = 32; break;
			}
		}
		ut64 mask = UT64_MAX >> (64 - bits);
		int half, shift;
		r_strbuf_append (&op->esil, "0");
		for (half = 0; half < 2; half++) {
			for (shift = 0; shift < 64; shift += bits) {
				if (bits == 64) {
					r_strbuf_appendf (&op->esil, ",%s%c,!,|", reg, half? 'h': 'l');
				} else {
					r_strbuf_appendf (&op->esil, ",0x%"PFMT64x",%d,%s%c,>>,&,!,|",
						mask, shift, reg, half? 'h': 'l');
				}
			}
		}
	}
	r_strbuf_appendf (&op->esil, ",?{," ES_J_D ("%s") ",}", target);
}

// the quotient goes to lo and the remainder to hi, sharing one narrowing shape
static inline void es_div(RArchSession *as, RAnalOp *op, int id, const char *rs, const char *rt, bool mod) {
	const bool sign = id == MIPS_INS_DIV || id == MIPS_INS_DDIV;
	const char *aop = mod? (sign? "~%": "%"): (sign? "~/": "/");
	const char *dst = mod? "hi": "lo";
	if (id == MIPS_INS_DDIV || id == MIPS_INS_DDIVU) {
		r_strbuf_appendf (&op->esil, "%s,%s,%s,%s,=,", rt, rs, aop, dst);
		return;
	}
	if (sign) {
		r_strbuf_appendf (&op->esil, ES_W ("32,%s,~,32,%s,~,%s") ",%s,=", rt, rs, aop, dst);
	} else {
		r_strbuf_appendf (&op->esil, ES_W (ES_W ("%s") "," ES_W ("%s") ",%s") ",%s,=",
			rt, rs, aop, dst);
	}
	es_sign_n_64 (as, op, dst, 32);
}

static inline void es_add_ck(RAnalOp *op, const char *a1, const char *a2, const char *re, int bit) {
	ut64 mask = 1ULL << (bit-1);
	r_strbuf_appendf (&op->esil,
		"0x%" PFMT64x ",%s,%s,%s,+,^,%s,%s,%s,+,^,&,&,?{,0x%" PFMT64x ",1,TRAP,}{,%s,%s,+,%s,=,}",
		mask, a1, a1, a2, a2, a1, a2, op->addr, a1, a2, re);
}

#define ESIL_LOAD(size) \
	r_strbuf_appendf (&op->esil, "%s,["size"],%s,=",\
		ARG(1), REG(0))

#define ESIL_LOAD_SIGNED(size, sbits) \
	r_strbuf_appendf (&op->esil, sbits",%s,["size"],~,%s,=",\
		ARG(1), REG(0))

// dsp indexed loads: rd, index(base)
#define ESIL_LOAD_INDEXED(size, sbits) \
	r_strbuf_appendf (&op->esil, sbits"%s,%s,+,["size"],%s%s,=",\
		REG(1), REG(2), *sbits? "~,": "", REG(0))

static void opex(RStrBuf *buf, csh handle, cs_insn *insn) {
	int i;
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ka (pj, "operands");
	cs_mips *x = &insn->detail->mips;
	for (i = 0; i < x->op_count; i++) {
		cs_mips_op *op = x->operands + i;
		pj_o (pj);
		switch (op->type) {
		case MIPS_OP_REG:
			{
				const char *rn = cs_reg_name (handle, op->reg);
				pj_ks (pj, "type", "reg");
				pj_ks (pj, "value", rn? rn: "");
			}
			break;
		case MIPS_OP_IMM:
			pj_ks (pj, "type", "imm");
			pj_kN (pj, "value", op->imm);
			break;
		case MIPS_OP_MEM:
			pj_ks (pj, "type", "mem");
			if (op->mem.base != MIPS_REG_INVALID) {
				pj_ks (pj, "base", cs_reg_name (handle, op->mem.base));
			}
			pj_kN (pj, "disp", op->mem.disp);
			break;
		default:
			pj_ks (pj, "type", "invalid");
			break;
		}
		pj_end (pj); /* o operand */
	}
	pj_end (pj); /* a operands */
	pj_end (pj);

	r_strbuf_init (buf);
	r_strbuf_append (buf, pj_string (pj));
	pj_free (pj);
}

static const char *arg(csh *handle, cs_insn *insn, char *buf, size_t buf_sz, int n) {
	*buf = 0;
	if (n < 0 || n >= insn->detail->mips.op_count) {
		return buf;
	}
	switch (insn->detail->mips.operands[n].type) {
	case MIPS_OP_INVALID:
		break;
	case MIPS_OP_REG:
		snprintf (buf, buf_sz, "%s",
			r_str_get (cs_reg_name (*handle, insn->detail->mips.operands[n].reg)));
		break;
	case MIPS_OP_IMM:
		{
			st64 x = (st64)insn->detail->mips.operands[n].imm;
			snprintf (buf, buf_sz, "%"PFMT64d, x);
		}
		break;
	case MIPS_OP_MEM:
		{
			int disp = insn->detail->mips.operands[n].mem.disp;
			if (disp < 0) {
				snprintf (buf, buf_sz, "%"PFMT64d",%s,-",
					(ut64)(-insn->detail->mips.operands[n].mem.disp),
					r_str_get (cs_reg_name (*handle, insn->detail->mips.operands[n].mem.base)));
			} else {
				snprintf (buf, buf_sz, "0x%"PFMT64x",%s,+",
					(ut64)insn->detail->mips.operands[n].mem.disp,
					r_str_get (cs_reg_name (*handle, insn->detail->mips.operands[n].mem.base)));
			}
		}
		break;
	}
	return buf;
}

#define ARG(x) (*str[(x)]? str[(x)]: arg (handle, insn, str[(x)], sizeof (str[(x)]), (x)))

static int analop_esil(RArchSession *as, RAnalOp *op, csh *handle, cs_insn *insn) {
	char str[8][32] = {{0}};
	int i;
	ut64 addr = op->addr;

	r_strbuf_init (&op->esil);
	r_strbuf_set (&op->esil, "");

	if (insn) {
		addr = insn->address;
		// caching operands
		for (i = 0; i < insn->detail->mips.op_count && i < 8; i++) {
			*str[i] = 0;
			ARG (i);
		}
	}

	if (insn) {
		switch (insn->id) {
		case MIPS_INS_NOP:
			r_strbuf_set (&op->esil, ",");
			break;
		case MIPS_INS_BREAK:
			r_strbuf_setf (&op->esil, "%"PFMT64d",%" PFMT64d ",TRAP", (st64)IMM (0), (st64)IMM (0));
			break;
		case MIPS_INS_SD:
			r_strbuf_appendf (&op->esil, "%s,%s,=[8]",
				ARG (0), ARG (1));
			break;
		case MIPS_INS_SW:
			r_strbuf_appendf (&op->esil, "%s,%s,=[4]",
				ARG (0), ARG (1));
			break;
		case MIPS_INS_SWL:
		case MIPS_INS_SWR:
		case MIPS_INS_SDL:
		case MIPS_INS_SDR:
			{
				const bool wide = insn->id == MIPS_INS_SDL || insn->id == MIPS_INS_SDR;
				const bool left = insn->id == MIPS_INS_SWL || insn->id == MIPS_INS_SDL;
				mips_esil_unaligned (&op->esil, as->config, ARG (1), ARG (0), wide? 8: 4, left, true);
			}
			break;
		case MIPS_INS_SH:
			r_strbuf_appendf (&op->esil, "%s,%s,=[2]",
				ARG (0), ARG (1));
			break;
		case MIPS_INS_SWC1:
			r_strbuf_setf (&op->esil, "%s,$", ARG (1));
			break;
		case MIPS_INS_SB:
			r_strbuf_appendf (&op->esil, "%s,%s,=[1]",
				ARG (0), ARG (1));
			break;
		case MIPS_INS_CMP:
		case MIPS_INS_CMPU:
		case MIPS_INS_CMPGU:
		case MIPS_INS_CMPGDU:
		case MIPS_INS_CMPI:
			r_strbuf_appendf (&op->esil, "%s,%s,==", ARG (1), ARG (0));
			break;
		case MIPS_INS_DSLL:
		case MIPS_INS_DSLL32:
		case MIPS_INS_DSLLV:
		case MIPS_INS_DSRL:
		case MIPS_INS_DSRL32:
		case MIPS_INS_DSRLV:
		case MIPS_INS_DSRA:
		case MIPS_INS_DSRA32:
		case MIPS_INS_DSRAV:
		case MIPS_INS_DROTR:
		case MIPS_INS_DROTR32:
		case MIPS_INS_DROTRV:
			{
				const int id = insn->id;
				const bool var = id == MIPS_INS_DSLLV || id == MIPS_INS_DSRLV
					|| id == MIPS_INS_DSRAV || id == MIPS_INS_DROTRV;
				const bool wide = id == MIPS_INS_DSLL32 || id == MIPS_INS_DSRL32
					|| id == MIPS_INS_DSRA32 || id == MIPS_INS_DROTR32;
				const char *rt = ARG (1);
				const char *rd = ARG (0);
				char cnt[sizeof (str[0]) + 8];
				if (var) {
					snprintf (cnt, sizeof (cnt), "0x3f,%s,&", ARG (2));
				} else {
					snprintf (cnt, sizeof (cnt), "%d", (int)IMM (2) + (wide? 32: 0));
				}
				if (id == MIPS_INS_DSRA || id == MIPS_INS_DSRA32 || id == MIPS_INS_DSRAV) {
					es_dsra (op, cnt, rt, rd);
				} else if (id == MIPS_INS_DROTR || id == MIPS_INS_DROTR32 || id == MIPS_INS_DROTRV) {
					es_drotr (op, cnt, rt, rd);
				} else {
					const bool left = id == MIPS_INS_DSLL || id == MIPS_INS_DSLL32
						|| id == MIPS_INS_DSLLV;
					r_strbuf_appendf (&op->esil, "%s,%s,%s,%s,=",
						cnt, rt, left? "<<": ">>", rd);
				}
			}
			break;
		case MIPS_INS_DIV:
		case MIPS_INS_DIVU:
		case MIPS_INS_DDIV:
		case MIPS_INS_DDIVU:
			{
				const int first = OPCOUNT () == 3? 1: 0;
				const char *rs = ARG (first);
				const char *rt = ARG (first + 1);
				es_div (as, op, insn->id, rs, rt, false);
				es_div (as, op, insn->id, rs, rt, true);
			}
			break;
		case MIPS_INS_DMULT:
		case MIPS_INS_DMULTU:
			// L* is unsigned: hi needs each sign out
			r_strbuf_appendf (&op->esil, "%s,%s,L*,lo,=", ARG (0), ARG (1));
			if (insn->id == MIPS_INS_DMULT) {
				r_strbuf_appendf (&op->esil, ",63,%s,>>,%s,*,SWAP,-,63,%s,>>,%s,*,SWAP,-",
					ARG (0), ARG (1), ARG (1), ARG (0));
			}
			r_strbuf_append (&op->esil, ",hi,=");
			break;
		case MIPS_INS_MADD:
		case MIPS_INS_MADDU:
		case MIPS_INS_MSUB:
		case MIPS_INS_MSUBU:
			// the dsp form names its own accumulator, which r2 has no register for
			if (OPCOUNT () != 2) {
				break;
			}
			// hi must be built before lo is overwritten
			{
				const int id = insn->id;
				const char *aop = (id == MIPS_INS_MSUB || id == MIPS_INS_MSUBU)? "-": "+";
				const char *ext = (id == MIPS_INS_MADDU || id == MIPS_INS_MSUBU)
					? "0xffffffff,%s,&,0xffffffff,%s,&,*": "32,%s,~,32,%s,~,*";
				char prod[80];
				snprintf (prod, sizeof (prod), ext, ARG (0), ARG (1));
				r_strbuf_appendf (&op->esil,
					"32,%s,32,hi,<<,0xffffffff,lo,&,+,%s,>>,hi,=", prod, aop);
				ES_SIGN32_64 ("hi");
				r_strbuf_appendf (&op->esil,
					"0xffffffff,%s,0xffffffff,lo,&,%s,&,lo,=", prod, aop);
				ES_SIGN32_64 ("lo");
			}
			break;
		case MIPS_INS_SEB:
		case MIPS_INS_SEH:
			r_strbuf_appendf (&op->esil, "%d,%s,~,%s,=",
				(insn->id == MIPS_INS_SEB)? 8: 16, ARG (1), ARG (0));
			break;
		case MIPS_INS_CLZ:
		case MIPS_INS_DCLZ:
			r_strbuf_appendf (&op->esil, "%d,%s,CLZ,%s,=",
				(insn->id == MIPS_INS_CLZ)? 32: 64, ARG (1), ARG (0));
			break;
		case MIPS_INS_CLO:
		case MIPS_INS_DCLO:
			r_strbuf_appendf (&op->esil, "%d,0xffffffffffffffff,%s,^,CLZ,%s,=",
				(insn->id == MIPS_INS_CLO)? 32: 64, ARG (1), ARG (0));
			break;
		case MIPS_INS_WSBH:
			r_strbuf_appendf (&op->esil,
				"8,0xff00ff00,%s,&,>>,8,0x00ff00ff,%s,&,<<,|,%s,=",
				ARG (1), ARG (1), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_DSBH:
			r_strbuf_appendf (&op->esil,
				"8,0xff00ff00ff00ff00,%s,&,>>,8,0x00ff00ff00ff00ff,%s,&,<<,|,%s,=",
				ARG (1), ARG (1), ARG (0));
			break;
		case MIPS_INS_DSHD:
			r_strbuf_appendf (&op->esil,
				"16,0xffff0000ffff0000,%s,&,>>,16,0x0000ffff0000ffff,%s,&,<<,|,%s,=,"
				"32,%s,>>,32,0xffffffff,%s,&,<<,|,%s,=",
				ARG (1), ARG (1), ARG (0), ARG (0), ARG (0), ARG (0));
			break;
		case MIPS_INS_EXT:
		case MIPS_INS_DEXT:
		case MIPS_INS_DEXTM:
		case MIPS_INS_DEXTU:
			{
				const int pos = IMM (2) + ((insn->id == MIPS_INS_DEXTU)? 32: 0);
				const int size = IMM (3) + ((insn->id == MIPS_INS_DEXTM)? 32: 0);
				r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%d,%s,>>,&,%s,=",
					r_num_bitmask (size), pos, ARG (1), ARG (0));
				if (insn->id == MIPS_INS_EXT) {
					ES_SIGN32_64 (ARG (0));
				}
			}
			break;
		case MIPS_INS_INS:
		case MIPS_INS_DINS:
		case MIPS_INS_DINSM:
		case MIPS_INS_DINSU:
			{
				const int pos = IMM (2) + ((insn->id == MIPS_INS_DINSU)? 32: 0);
				const int size = IMM (3) + ((insn->id == MIPS_INS_DINSM)? 32: 0);
				const bool word = insn->id == MIPS_INS_INS;
				const ut64 mask = r_num_bitmask (size) << pos;
				const ut64 keep = word? (~mask & UT32_MAX): ~mask;
				r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,&,0x%"PFMT64x",%d,%s,<<,&,|,%s,=",
					keep, ARG (0), mask, pos, ARG (1), ARG (0));
				if (word) {
					ES_SIGN32_64 (ARG (0));
				}
			}
			break;
		case MIPS_INS_ROTR:
		case MIPS_INS_ROTRV:
			// a 32-bit rotate, masked back to a word
			r_strbuf_appendf (&op->esil,
				"0x1f,%s,&," ES_W ("%s") ",>>,0x1f,%s,&,32,-," ES_W ("%s")
				",<<,0xffffffff,&,|,%s,=",
				ARG (2), ARG (1), ARG (2), ARG (1), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_SHRAV:
		case MIPS_INS_SHRAV_R:
		case MIPS_INS_SHRA:
		case MIPS_INS_SHRA_R:
		case MIPS_INS_SRA:
			r_strbuf_appendf (&op->esil,
				"0xffffffff,%s,%s,>>,&,31,%s,>>,?{,%s,32,-,0xffffffff,<<,0xffffffff,&,}{,0,},|,%s,=",
				ARG (2), ARG (1), ARG (1), ARG (2), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_SRAV:
			// like SRA but the shift amount is rs & 0x1f
			r_strbuf_appendf (&op->esil,
				"0xffffffff,%s,0x1f,&,%s,>>,&,31,%s,>>,?{,%s,0x1f,&,32,-,0xffffffff,<<,0xffffffff,&,}{,0,},|,%s,=",
				ARG (2), ARG (1), ARG (1), ARG (2), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_SHRL:
			// suffix 'S' forces conditional flag to be updated
		case MIPS_INS_SRLV:
		case MIPS_INS_SRL:
			// srl shifts the zero-extended low word, not the whole register
			r_strbuf_appendf (&op->esil, "0x1f,%s,&," ES_W ("%s") ",>>,%s,=",
				ARG (2), ARG (1), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_SLLV:
		case MIPS_INS_SLL:
			r_strbuf_appendf (&op->esil, "0x1f,%s,&,%s,<<,%s,=",
				ARG (2), ARG (1), ARG (0));
			ES_SIGN32_64 (ARG (0));
			break;
		case MIPS_INS_BALC:
			// BALC address
			// Branch And Link, Compact. Unconditional PC relative branch to address,
			// placing return address in register $31.
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_ND ("%s"), addr, ARG (0));
			break;
		case MIPS_INS_BAL:
		case MIPS_INS_JAL:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_D ("%s"), addr, ARG (0));
			break;
		case MIPS_INS_JALR:
		case MIPS_INS_JALRS:
			if (OPCOUNT () < 2) {
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_D ("%s"), addr, ARG (0));
			} else {
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_DR ("%s", "%s"), addr, ARG (0), ARG (1));
			}
			break;
		case MIPS_INS_JALRC: // no delay
			if (OPCOUNT () < 2) {
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_ND ("%s"), addr, ARG (0));
			} else {
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_CALL_NDR ("%s", "%s"), addr, ARG (0), ARG (1));
			}
			break;
		case MIPS_INS_JRADDIUSP:
			// increment stackpointer in X and jump to %ra
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,sp,+=," ES_J_D ("ra"), addr, ARG (0));
			break;
		case MIPS_INS_JRC:
		case MIPS_INS_BC:
			// JRC rt
			// Jump Register, Compact. Unconditional jump to address in register $rt.
			// BC address
			// Branch, Compact. Unconditional PC relative branch to address.
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_J_ND ("%s"), addr, ARG (0));
			break;
		case MIPS_INS_JR:
		case MIPS_INS_J:
		case MIPS_INS_B: // ???
			// jump to address with conditional
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "" ES_J_D ("%s"), addr, ARG (0));
			break;
		case MIPS_INS_BNEC:
				// BNEC rs, rt, address
				// Branch Not Equal, Compact. PC relative branch to address if register $rs is not equal to
				// register $rt.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BNE: // bne $s, $t, offset
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BNEL:
				// BNEL rs, rt, offset
				// To compare GPRs then do a PC-relative conditional branch; execute the delay slot only if
				// the branch is taken.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BEQC:
				// BEQC rs, rt, address
				// Branch if Equal, Compact. PC relative branch to address if registers $rs and $rt are are equal.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,!,?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BEQ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,!,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BEQL:
				// BEQL rs, rt, offset
				// To compare GPRs then do a PC-relative conditional branch; execute the delay slot only if
				// the branch is taken.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,^,!,?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
					addr, ARG (0), ARG (1), ARG (2));
				break;
		case MIPS_INS_BEQZC:
				// BEQZC rt, address # when rt and address are in range
				// Branch if Equal to Zero, Compact. PC relative branch to address if register $rt equals zero.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,!,?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BZ:
#if CS_API_MAJOR >= 6
		case MIPS_INS_BZ_B:
		case MIPS_INS_BZ_H:
		case MIPS_INS_BZ_W:
		case MIPS_INS_BZ_V:
#endif
				es_msa_bz (op, insn, ARG (0), ARG (1));
				break;
		case MIPS_INS_BEQZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,!,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BNEZC:
				// BNEZC rt, address
				// Branch if Not Equal to Zero, Compact. PC relative branch to address if register $rt is not equal to zero.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BNEZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BEQZALC:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,!,?{," ES_CALL_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BLEZC:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,<=,?{," ES_J_ND ("%s") ",},",
				addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BLEZ:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,<=,?{," ES_J_D ("%s") ",},",
				addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BLEZL:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,<=,?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
				addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BGEC:
				// BGEC rs, rt, address
				// Branch if Greater than or Equal, Compact. PC relative branch to address if register $rs
				// is greater than or equal to register $rt.
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "%s,%s,>=,?{," ES_J_ND ("%s") ",}",
					addr, ARG (1), ARG (0), ARG (2));
				break;
		case MIPS_INS_BGEZC:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",!,?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGEZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",!,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGEZL:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",!,?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGEZAL:
				// the link (ra=pc+8) is unconditional; only the jump is conditional
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "pc,4,+,ra,=," ES_IS_NEGATIVE ("%s") ",!,?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGEZALC:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",!,?{," ES_CALL_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGTZALC:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,>,?{," ES_CALL_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BLTZAL:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "pc,4,+,ra,=," ES_IS_NEGATIVE ("%s") ",?{," ES_J_D ("%s") ",}",
						addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BLTZC:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",?{," ES_J_ND ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BLTZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",?{," ES_J_D ("%s") ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BLTZL:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) ES_IS_NEGATIVE ("%s") ",?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
					addr, ARG (0), ARG (1));
				break;
		case MIPS_INS_BGTZC:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,>,?{," ES_J_ND ("%s") ",},",
					addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BGTZ:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,>,?{," ES_J_D ("%s") ",},",
					addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BGTZL:
			r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "0,%s,>,?{," ES_J_D ("%s") ",}{," ES_SKIP_NXT () ",}",
					addr, ARG (0), ARG (1));
			break;
		case MIPS_INS_BTEQZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "t,!,?{," ES_J_D ("%s") ",}", addr, ARG (0));
				break;
		case MIPS_INS_BTNEZ:
				r_strbuf_appendf (&op->esil, ES_TRAP_DS ("0x%"PFMT64x) "t,?{," ES_J_D ("%s") ",}", addr, ARG (0));
				break;
			case MIPS_INS_MOV:
			case MIPS_INS_MOVE:
				r_strbuf_appendf (&op->esil, "%s,%s,=", ARG (1), REG (0));
				break;
			case MIPS_INS_MOVZ:
			case MIPS_INS_MOVF:
				r_strbuf_appendf (&op->esil, "0,%s,==,$z,?{,%s,%s,=,}",
					ARG (2), ARG (1), REG (0));
				break;
			case MIPS_INS_MOVN:
				r_strbuf_appendf (&op->esil, "0,%s,==,$z,!,?{,%s,%s,=,}",
					ARG (2), ARG (1), REG (0));
				break;
			case MIPS_INS_MOVT:
				r_strbuf_appendf (&op->esil, "1,%s,==,$z,?{,%s,%s,=,}",
					ARG (2), ARG (1), REG (0));
				break;
			case MIPS_INS_FSUB:
			case MIPS_INS_SUB:
			case MIPS_INS_SUBU:
			case MIPS_INS_DSUB:
			case MIPS_INS_DSUBU:
				r_strbuf_appendf (&op->esil, "%s,%s,-,%s,=",
					ARG (2), ARG (1), ARG (0));
				if (insn->id == MIPS_INS_SUB || insn->id == MIPS_INS_SUBU) {
					ES_SIGN32_64 (ARG (0));
				}
				break;
			case MIPS_INS_NEG:
			case MIPS_INS_NEGU:
				r_strbuf_appendf (&op->esil, "%s,0,-,%s,=",
					ARG (1), ARG (0));
				ES_SIGN32_64 (ARG (0));
				break;

			/** signed -- sets overflow flag */
			case MIPS_INS_ADD:
			case MIPS_INS_ADDI:
				ES_ADD_CK32_OVERF (ARG(1), ARG(2), ARG(0));
				break;
			case MIPS_INS_DADD:
			case MIPS_INS_DADDI:
				ES_ADD_CK64_OVERF (ARG(1), ARG(2), ARG(0));
				break;
			/** unsigned */
			case MIPS_INS_DADDU:
			case MIPS_INS_ADDU:
			case MIPS_INS_ADDIU:
			case MIPS_INS_DADDIU:
				{
					const char *arg0 = ARG(0);
					const char *arg1 = ARG(1);
					const char *arg2 = ARG(2);
					if (*arg2 == '-') {
						r_strbuf_appendf (&op->esil, "%s,%s,-,%s,=",
							arg2+1, arg1, arg0);
					} else {
						r_strbuf_appendf (&op->esil, "%s,%s,+,%s,=",
							arg2, arg1, arg0);
					}
					if (insn->id == MIPS_INS_ADDU || insn->id == MIPS_INS_ADDIU) {
						ES_SIGN32_64 (arg0);
					}
				}
				break;
			case MIPS_INS_LI:
			case MIPS_INS_LDI:
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,=", (ut64)IMM(1), ARG(0));
				break;
			case MIPS_INS_LUI:
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x "0000,%s,=", (ut64)IMM(1), ARG(0));
				ES_SIGN32_64 (ARG (0));
				break;
			case MIPS_INS_LB:
				op->sign = true;
				ESIL_LOAD_SIGNED ("1", "8");
				break;
			case MIPS_INS_LBU:
				ESIL_LOAD ("1");
				break;
			case MIPS_INS_LW:
			case MIPS_INS_LL:
				// on mips64 the word is sign-extended; lwu is the other form
				if (as->config->bits == 64) {
					ESIL_LOAD_SIGNED ("4", "32");
				} else {
					ESIL_LOAD ("4");
				}
				break;
			// COP2 register numbers do not refer to GPRs. The profile lacks a COP2 bank.
			case MIPS_INS_LWC2:
			case MIPS_INS_LDC2:
			case MIPS_INS_SWC2:
			case MIPS_INS_SDC2:
				break;
			case MIPS_INS_LWC1:
			case MIPS_INS_LWU:
				ESIL_LOAD ("4");
				break;
			case MIPS_INS_LWL:
			case MIPS_INS_LWR:
			case MIPS_INS_LDL:
			case MIPS_INS_LDR:
				{
					const bool wide = insn->id == MIPS_INS_LDL || insn->id == MIPS_INS_LDR;
					const bool left = insn->id == MIPS_INS_LWL || insn->id == MIPS_INS_LDL;
					mips_esil_unaligned (&op->esil, as->config, ARG (1), REG (0), wide? 8: 4, left, false);
				}
				break;
			case MIPS_INS_LDC1:
			case MIPS_INS_LLD:
			case MIPS_INS_LD:
				ESIL_LOAD ("8");
				break;

			case MIPS_INS_LH:
				op->sign = true;
				ESIL_LOAD_SIGNED ("2", "16");
				break;
			case MIPS_INS_LBUX:
				ESIL_LOAD_INDEXED ("1", "");
				break;
			case MIPS_INS_LHX:
				op->sign = true;
				ESIL_LOAD_INDEXED ("2", "16,");
				break;
			case MIPS_INS_LWX:
				ESIL_LOAD_INDEXED ("4", "");
				break;
			case MIPS_INS_LHU:
				ESIL_LOAD ("2");
				break;

			case MIPS_INS_AND:
			case MIPS_INS_ANDI:
				{
					const char *arg0 = ARG(0);
					const char *arg1 = ARG(1);
					const char *arg2 = ARG(2);
					if (!strcmp (arg0, arg1)) {
						r_strbuf_appendf (&op->esil, "%s,%s,&=", arg2, arg1);
					} else {
						r_strbuf_appendf (&op->esil, "%s,%s,&,%s,=", arg2, arg1, arg0);
					}
				}
				break;
			case MIPS_INS_OR:
			case MIPS_INS_ORI:
				{
				const char *arg0 = ARG(0);
				const char *arg1 = ARG(1);
				const char *arg2 = ARG(2);
				r_strbuf_appendf (&op->esil, "%s,%s,|,%s,=",
					arg2, arg1, arg0);
				}
				break;
			case MIPS_INS_XOR:
			case MIPS_INS_XORI:
				{
					const char *arg0 = ARG(0);
					const char *arg1 = ARG(1);
					const char *arg2 = ARG(2);
					r_strbuf_appendf (&op->esil, "%s,%s,^,%s,=",
						arg2, arg1, arg0);
				}
				break;
			case MIPS_INS_NOT:
				r_strbuf_appendf (&op->esil, "%s,0xffffffffffffffff,^,%s,=", ARG (1), ARG (0));
				break;
			case MIPS_INS_NOR:
				{
					const char *arg0 = ARG(0);
					const char *arg1 = ARG(1);
					const char *arg2 = ARG(2);
					r_strbuf_appendf (&op->esil, "%s,%s,|,0xffffffffffffffff,^,%s,=",
						arg2, arg1, arg0);
				}
				break;
			case MIPS_INS_SLT:
			case MIPS_INS_SLTI:
			case MIPS_INS_SLTU:
			case MIPS_INS_SLTIU:
				{
					const bool two = OPCOUNT () < 3;
					const bool sign = insn->id == MIPS_INS_SLT || insn->id == MIPS_INS_SLTI;
					const char *rt = two? ARG (1): ARG (2);
					const char *rs = two? ARG (0): ARG (1);
					const char *rd = two? "t": ARG (0);
					if (sign && as->config->bits != 64) {
						// sign extend both operands so an immediate such as -1 equals a 32 bit register holding 0xffffffff
						r_strbuf_appendf (&op->esil, "32,%s,~,32,%s,~,<,%s,=", rt, rs, rd);
					} else {
						r_strbuf_appendf (&op->esil, sign? "%s,%s,<,%s,=":
							(as->config->bits == 64)? ES_U("%s")","ES_U("%s")",<,%s,=":
							ES_W("%s")","ES_W("%s")",<,%s,=", rt, rs, rd);
					}
				}
				break;
			case MIPS_INS_MUL:
				r_strbuf_appendf (&op->esil, ES_W("%s,%s,*")",%s,=", ARG(1), ARG(2), ARG(0));
				ES_SIGN32_64 (ARG(0));
				break;
			case MIPS_INS_MULT:
				// signed: sign-extend both operands so hi holds the signed high word
				r_strbuf_appendf (&op->esil, ES_W("32,%s,~,32,%s,~,*")",lo,=", ARG (0), ARG (1));
				ES_SIGN32_64 ("lo");
				r_strbuf_appendf (&op->esil, ES_W("32,32,%s,~,32,%s,~,*,>>")",hi,=", ARG (0), ARG (1));
				ES_SIGN32_64 ("hi");
				break;
			case MIPS_INS_MULTU:
				// the low words are the operands: masking the product is not enough
				r_strbuf_appendf (&op->esil, ES_W(ES_W("%s")","ES_W("%s")",*")",lo,=",
					ARG (0), ARG (1));
				ES_SIGN32_64 ("lo");
				r_strbuf_appendf (&op->esil, "32,"ES_W("%s")","ES_W("%s")",*,>>,hi,=",
					ARG (0), ARG (1));
				ES_SIGN32_64 ("hi");
				break;
			case MIPS_INS_MFLO:
				r_strbuf_appendf (&op->esil, "lo,%s,=", REG (0));
				break;
			case MIPS_INS_MFHI:
				r_strbuf_appendf (&op->esil, "hi,%s,=", REG (0));
				break;
			case MIPS_INS_MTLO:
				r_strbuf_appendf (&op->esil, "%s,lo,=", REG (0));
				ES_SIGN32_64 ("lo");
				break;
			case MIPS_INS_MTHI:
				r_strbuf_appendf (&op->esil, "%s,hi,=", REG (0));
				ES_SIGN32_64 ("hi");
				break;
		default:
			return -1;
		}
	}
	return 0;
}

static const char *parse_reg_name(csh handle, cs_insn *insn, int reg_num) {
	switch (OPERAND (reg_num).type) {
	case MIPS_OP_REG:
		return cs_reg_name (handle, OPERAND (reg_num).reg);
	case MIPS_OP_MEM:
		if (OPERAND (reg_num).mem.base != MIPS_REG_INVALID) {
			return cs_reg_name (handle, OPERAND (reg_num).mem.base);
		}
	default:
		break;
	}
	return NULL;
}

static void op_fillval(RArchSession *as, RAnalOp *op, csh *handle, cs_insn *insn) {
	RAnalValue *dst, *src0, *src1;
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_LOAD:
		if (OPERAND (0).type == MIPS_OP_REG) {
			dst = RVecRArchValue_emplace_back (&op->dsts);
			dst->reg = parse_reg_name (*handle, insn, 0);
		}
		if (OPERAND (1).type == MIPS_OP_MEM) {
			src0 = RVecRArchValue_emplace_back (&op->srcs);
			src0->reg = parse_reg_name (*handle, insn, 1);
			src0->memref = op->refptr;
			src0->delta = OPERAND (1).mem.disp;
		}
		break;
	case R_ANAL_OP_TYPE_STORE:
		if (OPERAND (1).type == MIPS_OP_MEM) {
			dst = RVecRArchValue_emplace_back (&op->dsts);
			dst->reg = parse_reg_name (*handle, insn, 1);
			dst->memref = op->refptr;
			dst->delta = OPERAND (1).mem.disp;
		}
		break;
	case R_ANAL_OP_TYPE_ROR:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_OR:
		SET_SRC_DST_3_REG_OR_IMM (op);
		break;
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_MOV:
		SET_SRC_DST_2_REG_OR_IMM (op);
		break;
	case R_ANAL_OP_TYPE_DIV: // UDIV
#if 0
capstone bug
------------
	$ r2 -a mips -e cfg.bigendian=1 -c "wx 0083001b" malloc://512
	// should be 3 regs, right?
	[0x00000000]> aoj~{}
	[
	  {
	    "opcode": "divu zero, a0, v1",
	    "disasm": "divu zero, a0, v1",
	    "mnemonic": "divu",
	    "sign": false,
	    "prefix": 0,
	    "id": 192,
	    "opex": {
	      "operands": [
		{
		  "type": "reg",
		  "value": "a0"
		},
		{
		  "type": "reg",
		  "value": "v1"
		}
	      ]
	    },
#endif
		if (OPERAND (0).type == MIPS_OP_REG && OPERAND (1).type == MIPS_OP_REG && OPERAND (2).type == MIPS_OP_REG) {
			SET_SRC_DST_3_REGS (op);
		} else if (OPERAND (0).type == MIPS_OP_REG && OPERAND (1).type == MIPS_OP_REG) {
			SET_SRC_DST_2_REGS (op);
		} else {
			R_LOG_ERROR ("Unknown div at 0x%08"PFMT64x, op->addr);
		}
		break;
	}
	if (OPCOUNT () == 3 && (insn->id == MIPS_INS_SLT || insn->id == MIPS_INS_SLTU ||
			insn->id == MIPS_INS_SLTI || insn->id == MIPS_INS_SLTIU)) {
		SET_SRC_DST_3_REG_OR_IMM (op);
	}
}

static void set_opdir(RAnalOp *op) {
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_LOAD:
		op->direction = R_ANAL_OP_DIR_READ;
		break;
	case R_ANAL_OP_TYPE_STORE:
		op->direction = R_ANAL_OP_DIR_WRITE;
		break;
	case R_ANAL_OP_TYPE_LEA:
		op->direction = R_ANAL_OP_DIR_REF;
		break;
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_UCALL:
		op->direction = R_ANAL_OP_DIR_EXEC;
		break;
	default:
		break;
	}
}

static int get_capstone_mode(RArchSession *as) {
	int mode = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config)? CS_MODE_BIG_ENDIAN: CS_MODE_LITTLE_ENDIAN;
	const char *cpu = as->config->cpu;
	if (R_STR_ISNOTEMPTY (cpu)) {
		if (!strcmp (cpu, "micro")) {
			mode |= CS_MODE_MICRO;
		} else if (!strcmp (cpu, "r6")) {
			mode |= CS_MODE_MIPS32R6;
		} else if (!strcmp (cpu, "v3") || !strcmp (cpu, "mips3")) {
			mode |= CS_MODE_MIPS3;
		} else if (!strcmp (cpu, "v2") || !strcmp (cpu, "mips2")) {
			mode |= CS_MODE_MIPS2;
		}
	}
#if CS_API_MAJOR >= 6
	if (as->config->bits == 64 && !strcmp (r_str_get (cpu), "octeon")) {
		return mode | CS_MODE_OCTEON;
	}
	if (!(mode & (CS_MODE_MICRO | CS_MODE_MIPS32R6 | CS_MODE_MIPS3 | CS_MODE_MIPS2))) {
		mode |= (as->config->bits == 64)? CS_MODE_MIPS64R2: CS_MODE_MIPS32R2;
	}
#endif
	mode |= (as->config->bits == 64)? CS_MODE_MIPS64: CS_MODE_MIPS32;
	return mode;
}

#define CSINC MIPS
#define CSINC_MODE get_capstone_mode(as)
#include "../capstone.inc.c"

typedef struct plugin_data_t {
	CapstonePluginData cpd;
	RRegItem reg;
	ut64 t9_pre;
	ut64 t9_adj;
} PluginData;


static bool init(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);

	if (as->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}

	PluginData *pd = R_NEW0 (PluginData);
	pd->t9_pre = UT64_MAX;
	pd->t9_adj = UT64_MAX;
	as->data = pd;
	if (!r2cs_handle (as, &pd->cpd)) {
		R_FREE (as->data);
		return false;
	}
	return true;
}

static bool fini(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	PluginData *pd = as->data;
	r2cs_fini (pd? &pd->cpd: NULL);
	R_FREE (as->data);
	return true;
}

static bool reset(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, false);
	PluginData *pd = as->data;
	pd->t9_pre = UT64_MAX;
	pd->t9_adj = UT64_MAX;
	return true;
}

static csh cs_handle_for_session(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, 0);
	PluginData *pd = as->data;
	bool config_changed;
	csh handle = r2cs_update_handle (as, &pd->cpd, &config_changed);
	if (handle && config_changed) {
		reset (as);
	}
	return handle;
}

// t9_pre only survives writes the decoder models (gp-load set, addiu lo-adjust); any other write to t9 stales it
static void t9_invalidate(PluginData *pd, RAnalOp *op, cs_insn *insn) {
	if (pd->t9_pre == UT64_MAX || insn->detail->mips.op_count < 1) {
		return;
	}
	if (OPERAND (0).type != MIPS_OP_REG || REGID (0) != MIPS_REG_T9) {
		return;
	}
	if ((insn->id == MIPS_INS_ADDIU || insn->id == MIPS_INS_DADDIU) && insn->detail->mips.op_count == 3
			&& OPERAND (1).type == MIPS_OP_REG && REGID (1) == MIPS_REG_T9 && OPERAND (2).type == MIPS_OP_IMM) {
		// decode runs several times per op; apply the lo-adjust only once per address
		if (pd->t9_adj != op->addr) {
			pd->t9_pre += IMM (2);
			pd->t9_adj = op->addr;
		}
		return;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_NULL: // slt/mflo and friends leave no type; treat any untyped op0 write as a clobber
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_MOD:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_CMOV:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_ROR:
		pd->t9_pre = UT64_MAX;
		break;
	}
}

// decode cannot see register values, so a mask held in a register is trusted
static RAnalStackOp and_sp_stackop(cs_insn *insn) {
	if (OPCOUNT () != 3 || REGID (0) != MIPS_REG_SP) {
		return R_ANAL_STACK_NULL;
	}
	const bool sp1 = REGID (1) == MIPS_REG_SP;
	const bool sp2 = REGID (2) == MIPS_REG_SP;
	if (sp1 == sp2) {
		return sp1? R_ANAL_STACK_NOP: R_ANAL_STACK_NULL;
	}
	return REGID (sp1? 2: 1) == MIPS_REG_ZERO? R_ANAL_STACK_NULL: R_ANAL_STACK_ALIGN;
}

// target is the first immediate operand; reg-first forms (bgezal, bltzal, ...) keep it in op1, not op0
static void set_jump_target(RAnalOp *op, cs_insn *insn) {
	int i;
	for (i = 0; i < OPCOUNT (); i++) {
		if (OPERAND (i).type == MIPS_OP_IMM) {
			op->jump = IMM (i);
			return;
		}
	}
}

#if CS_API_MAJOR >= 6
static unsigned int mips_resolve_alias_id(const cs_insn *insn) {
	// alias mnemonics that are also real instructions, alias_id is 0 for the rest
	switch (insn->alias_id) {
	case MIPS_INS_ALIAS_B: return MIPS_INS_B;
	case MIPS_INS_ALIAS_BAL: return MIPS_INS_BAL;
	case MIPS_INS_ALIAS_BEQZ: return MIPS_INS_BEQZ;
	case MIPS_INS_ALIAS_BEQZC: return MIPS_INS_BEQZC;
	case MIPS_INS_ALIAS_BNEZ: return MIPS_INS_BNEZ;
	case MIPS_INS_ALIAS_BNEZC: return MIPS_INS_BNEZC;
	case MIPS_INS_ALIAS_JALRC: return MIPS_INS_JALRC;
	case MIPS_INS_ALIAS_JR: return MIPS_INS_JR;
	case MIPS_INS_ALIAS_JRC: return MIPS_INS_JRC;
	case MIPS_INS_ALIAS_LI: return MIPS_INS_LI;
	case MIPS_INS_ALIAS_MOVE: return MIPS_INS_MOVE;
	case MIPS_INS_ALIAS_NEG: return MIPS_INS_NEG;
	case MIPS_INS_ALIAS_NEGU: return MIPS_INS_NEGU;
	case MIPS_INS_ALIAS_NOP: return MIPS_INS_NOP;
	case MIPS_INS_ALIAS_NOT: return MIPS_INS_NOT;
	case MIPS_INS_ALIAS_SW: return MIPS_INS_SW;
	}
	return insn->id;
}

static bool mips_alias_omits_zero(unsigned int alias_id) {
	switch (alias_id) {
	case MIPS_INS_ALIAS_BEQZL:
	case MIPS_INS_ALIAS_BNEZL:
	case MIPS_INS_ALIAS_DNEG:
	case MIPS_INS_ALIAS_DNEGU:
		return true;
	}
	return false;
}
#endif

#if CS_API_MAJOR < 6
// Capstone 5 selects Octeon bit branches for the standard MIPS64 COP2 transfers.
static void decode_cop2_transfer(RArchSession *as, csh handle, cs_insn *insn, const ut8 *buf) {
	switch (insn->id) {
	case MIPS_INS_BBIT0:
	case MIPS_INS_BBIT032:
	case MIPS_INS_BBIT1:
	case MIPS_INS_BBIT132:
		break;
	default:
		return;
	}
	if (as->config->bits != 64 || !strcmp (r_str_get (as->config->cpu), "octeon") ||
			OPCOUNT () != 3 || OPERAND (0).type != MIPS_OP_REG || insn->size != 4) {
		return;
	}
	const ut32 word = r_read_ble32 (buf, R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config));
	const bool store = word & 0x20000000;
	const bool wide = word & 0x10000000;
	const int rt = (word >> 16) & 31;
	const int disp = (st16)word;
	const mips_reg base = REGID (0);
	insn->id = store? (wide? MIPS_INS_SDC2: MIPS_INS_SWC2): (wide? MIPS_INS_LDC2: MIPS_INS_LWC2);
	snprintf (insn->mnemonic, sizeof (insn->mnemonic), "%c%cc2", store? 's': 'l', wide? 'd': 'w');
	char offset[24] = { 0 };
	if (disp) {
		snprintf (offset, sizeof (offset), "%s0x%x", disp < 0? "-": "", R_ABS (disp));
	}
	snprintf (insn->op_str, sizeof (insn->op_str), "%d, %s(%s)", rt, offset, cs_reg_name (handle, base));
	OPCOUNT () = 2;
	OPERAND (0).type = MIPS_OP_IMM;
	IMM (0) = rt;
	OPERAND (1).type = MIPS_OP_MEM;
	OPERAND (1).mem.base = base;
	OPERAND (1).mem.disp = disp;
}

// Capstone 5 only decodes c.cond.s/d with fcc0.
static bool decode_fp_compare(const CapstonePluginData *cpd, const RAnalOp *op, RArchCSInsn *csi) {
	if (op->size < 4 || (cpd->cs_mode & (CS_MODE_MICRO | CS_MODE_MIPS32R6 | CS_MODE_MIPS2 | CS_MODE_MIPS3))) {
		return false;
	}
	const ut32 word = r_read_ble32 (op->bytes, cpd->bigendian);
	const unsigned cc = (word >> 8) & 7;
	if (!cc || (word & 0xffc000f0) != 0x46000030) {
		return false;
	}
	ut8 buf[4];
	r_write_ble32 (buf, word & ~0x700, cpd->bigendian);
	cs_insn *insn = &csi->insn;
	if (!r2cs_disasm_iter (cpd->cs_handle, buf, sizeof (buf), op->addr, csi) || insn->id != MIPS_INS_C || OPCOUNT () != 2) {
		return false;
	}
	OPERAND (2) = OPERAND (1);
	OPERAND (1) = OPERAND (0);
	REGID (0) = MIPS_REG_FCC0 + cc;
	OPCOUNT () = 3;
	snprintf (insn->op_str, sizeof (insn->op_str), "fcc%u, f%u, f%u", cc, (word >> 11) & 31, (word >> 16) & 31);
	return true;
}
#endif

// Keep legacy COP encodings separate from MSA and Loongson extensions.
static bool decode_cop_function(RArchSession *as, RAnalOp *op, RArchDecodeMask mask, csh handle, cs_insn *insn, bool decoded) {
	const char *cpu = as->config->cpu;
	if (as->config->bits != 64 || op->size < 4 || R_STR_ISEMPTY (cpu)) {
		return false;
	}
	const ut32 word = r_read_ble32 (op->bytes, R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config));
	if ((word & 0xffe0003f) == 0x4b000000 && !strcmp (cpu, "loongson2f")) {
		const int fd = (word >> 6) & 31;
		const int fs = (word >> 11) & 31;
		const int ft = (word >> 16) & 31;
		op->type = R_ANAL_OP_TYPE_ADD;
		op->family = R_ANAL_OP_FAMILY_VEC;
		op->sign = true;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = r_str_newf ("paddsh f%d, f%d, f%d", fd, fs, ft);
		}
		if (mask & (R_ARCH_OP_MASK_OPEX | R_ARCH_OP_MASK_VAL)) {
			OPCOUNT () = 3;
			OPERAND (0).type = OPERAND (1).type = OPERAND (2).type = MIPS_OP_REG;
			REGID (0) = MIPS_REG_F0 + fd;
			REGID (1) = MIPS_REG_F0 + fs;
			REGID (2) = MIPS_REG_F0 + ft;
		}
	} else if ((word & 0xf2000000) == 0x42000000 && (!strcmp (cpu, "mips3") || !strcmp (cpu, "v3"))) {
		// Capstone enables bz.b even on MIPS III, which predates MSA.
		if (decoded && (word & 0xffe00000) != 0x47000000) {
			return false;
		}
		op->type = R_ANAL_OP_TYPE_UNK;
		op->val = word & 0x1ffffff;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = r_str_newf ("c%u 0x%" PFMT64x, (word >> 26) & 3, op->val);
		}
		if (mask & R_ARCH_OP_MASK_OPEX) {
			OPCOUNT () = 1;
			OPERAND (0).type = MIPS_OP_IMM;
			IMM (0) = op->val;
		}
	} else {
		return false;
	}
	op->size = 4;
	if (mask & R_ARCH_OP_MASK_OPEX) {
		opex (&op->opex, handle, insn);
	}
	if ((mask & R_ARCH_OP_MASK_VAL) && op->type == R_ANAL_OP_TYPE_ADD) {
		op_fillval (as, op, &handle, insn);
	}
	return true;
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	const int len = op->size;
	const bool stateful = mask & R_ARCH_OP_MASK_STATEFUL;
	csh handle = cs_handle_for_session (as);
	if (!handle) {
		return false;
	}
	PluginData *pd = as->data;

// XXX no arch->cpu ?!?! CS_MODE_MICRO, N64
	if (op->mnemonic) {
		*op->mnemonic = 0;
	}
	RArchCSInsn csi;
	bool ok = r2cs_disasm_iter (handle, buf, len, addr, &csi);
#if CS_API_MAJOR < 6
	if (ok) {
		decode_cop2_transfer (as, handle, &csi.insn, buf);
	} else {
		ok = decode_fp_compare (&pd->cpd, op, &csi);
	}
#endif
	cs_insn *insn = &csi.insn;
	if (decode_cop_function (as, op, mask, handle, insn, ok)) {
		return true;
	}
	if (!ok || insn->size < 1) {
		op->size = mips_archinfo (as, R_ARCH_INFO_INVOP_SIZE);
		op->type = R_ANAL_OP_TYPE_ILL;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = strdup ("invalid");
		}
		return true;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = r_str_newf ("%s%s%s",
			insn->mnemonic,
			insn->op_str[0]?" ":"",
			insn->op_str);
		if (op->mnemonic) {
			r_str_replace_char (op->mnemonic, '$', 0);
		}
		if (R_STR_ISEMPTY (op->mnemonic)) {
			insn->id = MIPS_INS_INVALID;
		}
	}
#if CS_API_MAJOR >= 6
	insn->id = mips_resolve_alias_id (insn);
	// no real insn id for these aliases: keep beql/bnel/dsub/dsubu and restore the omitted $zero
	if (mips_alias_omits_zero (insn->alias_id) && OPCOUNT () == 2) {
		OPERAND (2) = OPERAND (1);
		OPERAND (1).type = MIPS_OP_REG;
		OPERAND (1).reg = MIPS_REG_ZERO;
		insn->detail->mips.op_count = 3;
	}
#endif
	op->id = insn->id;
	op->size = insn->size;
	op->refptr = 0;
	switch (insn->id) {
	case MIPS_INS_INVALID:
		op->type = R_ANAL_OP_TYPE_ILL;
		break;
	case MIPS_INS_LB:
	case MIPS_INS_LBU:
	case MIPS_INS_LBUX:
		op->refptr = 1;
		/* fallthrough */
	case MIPS_INS_LW:
	case MIPS_INS_LWC1:
	case MIPS_INS_LWC2:
	case MIPS_INS_LWL:
	case MIPS_INS_LWR:
	case MIPS_INS_LWXC1:
		if (!op->refptr) {
			op->refptr = 4;
		}
		/* fallthrough */
	case MIPS_INS_LD:
	case MIPS_INS_LDC1:
	case MIPS_INS_LDC2:
	case MIPS_INS_LDL:
	case MIPS_INS_LDR:
	case MIPS_INS_LDXC1:
			op->type = R_ANAL_OP_TYPE_LOAD;
			if (!op->refptr) {
				op->refptr = 8;
			}
			switch (OPERAND (1).type) {
			case MIPS_OP_MEM:
				if (OPERAND (1).mem.base == MIPS_REG_GP) {
					op->ptr = as->config->gp + OPERAND (1).mem.disp;
					if (stateful && REGID (0) == MIPS_REG_T9) {
						pd->t9_pre = op->ptr;
						pd->t9_adj = UT64_MAX;
						RBin *bin = as->arch->binb.bin;
						const ut64 ptrv = mips_read_ptr_at (bin, op->ptr, R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config), as->config->bits);
						if (ptrv != UT64_MAX) {
							pd->t9_pre = ptrv;
						}
					}
				} else if (stateful && REGID (0) == MIPS_REG_T9) {
					pd->t9_pre = UT64_MAX;
				}
				break;
		case MIPS_OP_IMM:
			op->ptr = OPERAND (1).imm;
			break;
		case MIPS_OP_REG:
			// wtf?
			break;
		default:
			break;
		}
		// TODO: fill
		break;
	case MIPS_INS_SDC2:
	case MIPS_INS_SWC2:
		op->refptr = insn->id == MIPS_INS_SDC2? 8: 4;
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case MIPS_INS_SD:
	case MIPS_INS_SW:
	case MIPS_INS_SB:
	case MIPS_INS_SH:
	case MIPS_INS_SWC1:
	case MIPS_INS_SWL:
	case MIPS_INS_SWR:
	case MIPS_INS_SWXC1:
	case MIPS_INS_SDL:
	case MIPS_INS_SDR:
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case MIPS_INS_NOP:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case MIPS_INS_SYSCALL:
		op->type = R_ANAL_OP_TYPE_SWI;
		break;
	case MIPS_INS_BREAK:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	case MIPS_INS_JALR:
		op->type = R_ANAL_OP_TYPE_UCALL;
		op->delay = 1;
		if (REGID (0) == MIPS_REG_25) {
			op->type = R_ANAL_OP_TYPE_RCALL;
			if (stateful) {
				op->jump = pd->t9_pre;
				pd->t9_pre = UT64_MAX;
			}
		}
		break;
	case MIPS_INS_JAL:
	case MIPS_INS_JALS:
	case MIPS_INS_JALX:
	case MIPS_INS_JRADDIUSP:
	case MIPS_INS_BAL:
	// (no blezal/bgtzal or blezall/bgtzall, only blezalc/bgtzalc)
	case MIPS_INS_BLTZAL: // Branch on < 0 and link
	case MIPS_INS_BGEZAL: // Branch on >= 0 and link
	case MIPS_INS_BLTZALL: // "likely" versions
	case MIPS_INS_BGEZALL:
	case MIPS_INS_BLTZALC: // compact versions
	case MIPS_INS_BLEZALC:
	case MIPS_INS_BGEZALC:
	case MIPS_INS_BGTZALC:
	case MIPS_INS_JIALC:
	case MIPS_INS_JIC:
		op->type = R_ANAL_OP_TYPE_CALL;
		set_jump_target (op, insn);
		if (insn->id == MIPS_INS_JRADDIUSP && OPCOUNT () > 0 && OPERAND (0).type == MIPS_OP_IMM) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -IMM (0);
		}

		switch (insn->id) {
		case MIPS_INS_JIALC:
		case MIPS_INS_JIC:
		case MIPS_INS_BLTZALC:
		case MIPS_INS_BLEZALC:
		case MIPS_INS_BGEZALC:
		case MIPS_INS_BGTZALC:
			// compact versions (no delay)
			op->delay = 0;
			op->fail = addr + 4;
			break;
		default:
			op->delay = 1;
			op->fail = addr + 8;
			break;
		}
		break;
	case MIPS_INS_LI:
	case MIPS_INS_LUI:
		SET_VAL (op, 1);
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case MIPS_INS_MOVE:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case MIPS_INS_ADD:
	case MIPS_INS_ADDI:
	case MIPS_INS_ADDU:
	case MIPS_INS_ADDIU:
	case MIPS_INS_DADD:
	case MIPS_INS_DADDI:
	case MIPS_INS_DADDIU:
		SET_VAL (op, 2);
		op->sign = (insn->id == MIPS_INS_ADDI || insn->id == MIPS_INS_ADD);
		op->type = R_ANAL_OP_TYPE_ADD;
		if (OPCOUNT () == 3 && IS_SP (REGID (0)) && IS_SP (REGID (1)) && OPERAND (2).type == MIPS_OP_IMM) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -IMM(2);
		}
		break;
	case MIPS_INS_ADDIUSP:
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -IMM (0);
		break;
	case MIPS_INS_ADDIUS5:
		if (IS_SP (REGID (0))) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -IMM (1);
		}
		break;
	case MIPS_INS_SUB:
	case MIPS_INS_SUBV:
	case MIPS_INS_SUBVI:
	case MIPS_INS_DSUBU:
	case MIPS_INS_FSUB:
	case MIPS_INS_FMSUB:
	case MIPS_INS_SUBU:
	case MIPS_INS_DSUB:
	case MIPS_INS_SUBS_S:
	case MIPS_INS_SUBS_U:
	case MIPS_INS_SUBUH:
	case MIPS_INS_SUBUH_R:
		SET_VAL (op,2);
		op->sign = insn->id == MIPS_INS_SUB;
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case MIPS_INS_ROTR:
	case MIPS_INS_ROTRV:
	case MIPS_INS_DROTR:
	case MIPS_INS_DROTR32:
	case MIPS_INS_DROTRV:
		op->type = R_ANAL_OP_TYPE_ROR;
		SET_VAL (op, 2);
		break;
	case MIPS_INS_MADD:
	case MIPS_INS_MADDU:
	case MIPS_INS_MSUB:
	case MIPS_INS_MSUBU:
	case MIPS_INS_MULV:
	case MIPS_INS_MULT:
	case MIPS_INS_MULSA:
	case MIPS_INS_FMUL:
	case MIPS_INS_MUL:
	case MIPS_INS_DMULT:
	case MIPS_INS_DMULTU:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case MIPS_INS_XOR:
	case MIPS_INS_XORI:
		SET_VAL (op,2);
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case MIPS_INS_AND:
		op->stackop = and_sp_stackop (insn);
		/* fallthrough */
	case MIPS_INS_ANDI:
		SET_VAL (op,2);
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case MIPS_INS_NOT:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case MIPS_INS_OR:
	case MIPS_INS_ORI:
		SET_VAL (op,2);
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case MIPS_INS_DIV:
	case MIPS_INS_DIVU:
	case MIPS_INS_DDIV:
	case MIPS_INS_DDIVU:
	case MIPS_INS_FDIV:
	case MIPS_INS_DIV_S:
	case MIPS_INS_DIV_U:
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case MIPS_INS_CMPGDU:
	case MIPS_INS_CMPGU:
	case MIPS_INS_CMPU:
	case MIPS_INS_CMPI:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case MIPS_INS_BBIT0:
	case MIPS_INS_BBIT032:
	case MIPS_INS_BBIT1:
	case MIPS_INS_BBIT132:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->delay = 1;
		op->fail = addr + 8;
		// The first immediate is the bit index.
		if (OPCOUNT () == 3 && OPERAND (2).type == MIPS_OP_IMM) {
			op->jump = IMM (2);
		}
		break;
	case MIPS_INS_J:
	case MIPS_INS_B:
	case MIPS_INS_BZ:
#if CS_API_MAJOR >= 6
	case MIPS_INS_BZ_B:
	case MIPS_INS_BZ_H:
	case MIPS_INS_BZ_W:
	case MIPS_INS_BZ_V:
#endif
	case MIPS_INS_BEQ:
	case MIPS_INS_BEQC:
	case MIPS_INS_BEQZ:
	case MIPS_INS_BEQZC:
	case MIPS_INS_BNZ:
	case MIPS_INS_BNE:
	case MIPS_INS_BNEC:
	case MIPS_INS_BNEL:
	case MIPS_INS_BEQL:
	case MIPS_INS_BNEZ:
	case MIPS_INS_BNEZC:
	case MIPS_INS_BNEG:
	case MIPS_INS_BNEGI:
	case MIPS_INS_BTEQZ:
	case MIPS_INS_BTNEZ:
	case MIPS_INS_BLTZ:
	case MIPS_INS_BLTZL:
	case MIPS_INS_BLEZ:
	case MIPS_INS_BLEZL:
	case MIPS_INS_BGEZ:
	case MIPS_INS_BGEZL:
	case MIPS_INS_BGTZ:
	case MIPS_INS_BGTZL:
	case MIPS_INS_BLEZC:
	case MIPS_INS_BGEZC:
	case MIPS_INS_BLTZC:
	case MIPS_INS_BGTZC:
		if (insn->id == MIPS_INS_J || insn->id == MIPS_INS_B ) {
			op->type = R_ANAL_OP_TYPE_JMP;
		} else {
			op->type = R_ANAL_OP_TYPE_CJMP;
		}

		set_jump_target (op, insn);

		switch (insn->id) {
		case MIPS_INS_BEQC:
		case MIPS_INS_BEQZC:
		case MIPS_INS_BNEC:
		case MIPS_INS_BNEZC:
		case MIPS_INS_BLEZC:
		case MIPS_INS_BGEZC:
		case MIPS_INS_BLTZC:
		case MIPS_INS_BGTZC:
			// compact versions (no delay)
			op->delay = 0;
			op->fail = addr+4;
			break;
		default:
			op->delay = 1;
			op->fail = addr+8;
			break;
		}

		break;
	case MIPS_INS_JR:
	case MIPS_INS_JRC:
		op->type = R_ANAL_OP_TYPE_RJMP;
		op->delay = 1;
		// register is $ra, so jmp is a return
		if (insn->detail->mips.operands[0].reg == MIPS_REG_RA) {
			op->type = R_ANAL_OP_TYPE_RET;
			if (stateful) {
				pd->t9_pre = UT64_MAX;
			}
		}
		if (stateful && REGID (0) == MIPS_REG_25) {
			op->jump = pd->t9_pre;
			pd->t9_pre = UT64_MAX;
		}
		break;
	case MIPS_INS_SLT:
	case MIPS_INS_SLTI:
		op->sign = true;
		SET_VAL (op, 2);
		break;
	case MIPS_INS_SLTIU:
		SET_VAL (op, 2);
		break;
	case MIPS_INS_SHRAV:
	case MIPS_INS_SHRAV_R:
	case MIPS_INS_SHRA:
	case MIPS_INS_SHRA_R:
	case MIPS_INS_SRA:
	case MIPS_INS_SRAV:
	case MIPS_INS_DSRA:
	case MIPS_INS_DSRA32:
	case MIPS_INS_DSRAV:
		op->type = R_ANAL_OP_TYPE_SAR;
		SET_VAL (op,2);
		break;
	case MIPS_INS_SHRL:
	case MIPS_INS_SRLV:
	case MIPS_INS_SRL:
	case MIPS_INS_DSRL:
	case MIPS_INS_DSRL32:
	case MIPS_INS_DSRLV:
		op->type = R_ANAL_OP_TYPE_SHR;
		SET_VAL (op,2);
		break;
	case MIPS_INS_SLLV:
	case MIPS_INS_SLL:
	case MIPS_INS_DSLL:
	case MIPS_INS_DSLL32:
	case MIPS_INS_DSLLV:
		op->type = R_ANAL_OP_TYPE_SHL;
		SET_VAL (op,2);
		break;
	}
	if (stateful) {
		t9_invalidate (pd, op, insn);
	}
	set_opdir (op);
	if (insn && mask & R_ARCH_OP_MASK_OPEX) {
		opex (&op->opex, handle, insn);
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		if (analop_esil (as, op, &handle, insn) != 0) {
			r_strbuf_fini (&op->esil);
		}
	}
	if (mask & R_ARCH_OP_MASK_VAL) {
		op_fillval (as, op, &handle, insn);
	}
	return true;
}

static char *get_reg_profile(RArchSession * as) {
	const char *p = NULL;
	switch (as->config->bits) {
	default:
	case 32: p =
		"=PC    pc\n"
		"=SP    sp\n"
		"=BP    fp\n"
		"=RA    ra\n"
		"=SN    v0\n"
		"=A0    a0\n"
		"=A1    a1\n"
		"=A2    a2\n"
		"=A3    a3\n"
		"=R0    v0\n"
		"=R1    v1\n"
		"gpr	zero	.32	?	0\n"
		"gpr	at	.32	4	0\n"
		"gpr	v0	.32	8	0\n"
		"gpr	v1	.32	12	0\n"
		"gpr	a0	.32	16	0\n"
		"gpr	a1	.32	20	0\n"
		"gpr	a2	.32	24	0\n"
		"gpr	a3	.32	28	0\n"
		"gpr	t0	.32	32	0\n"
		"gpr	t1	.32	36	0\n"
		"gpr	t2 	.32	40	0\n"
		"gpr	t3 	.32	44	0\n"
		"gpr	t4 	.32	48	0\n"
		"gpr	t5 	.32	52	0\n"
		"gpr	t6 	.32	56	0\n"
		"gpr	t7 	.32	60	0\n"
		"gpr	s0	.32	64	0\n"
		"gpr	s1	.32	68	0\n"
		"gpr	s2	.32	72	0\n"
		"gpr	s3	.32	76	0\n"
		"gpr	s4 	.32	80	0\n"
		"gpr	s5 	.32	84	0\n"
		"gpr	s6 	.32	88	0\n"
		"gpr	s7 	.32	92	0\n"
		"gpr	t8 	.32	96	0\n"
		"gpr	t9 	.32	100	0\n"
		"gpr	k0 	.32	104	0\n"
		"gpr	k1 	.32	108	0\n"
		"gpr	gp 	.32	112	0\n"
		"gpr	sp	.32	116	0\n"
		"gpr	fp	.32	120	0\n"
		"gpr	ra	.32	124	0\n"
		"gpr	pc	.32	128	0\n"
		"gpr	hi	.32	132	0\n"
		"gpr	lo	.32	136	0\n"
		"gpr	t	.32	140	0\n";
		break;
	case 64: p =
		"=PC    pc\n"
		"=SP    sp\n"
		"=BP    fp\n"
		"=RA    ra\n"
		"=A0    a0\n"
		"=A1    a1\n"
		"=A2    a2\n"
		"=A3    a3\n"
		"=SN    v0\n"
		"=R0    v0\n"
		"=R1    v1\n"
		"gpr	zero	.64	?	0\n"
		"gpr	at	.64	8	0\n"
		"gpr	v0	.64	16	0\n"
		"gpr	v1	.64	24	0\n"
		"gpr	a0	.64	32	0\n"
		"gpr	a1	.64	40	0\n"
		"gpr	a2	.64	48	0\n"
		"gpr	a3	.64	56	0\n"
		"gpr	t0	.64	64	0\n"
		"gpr	t1	.64	72	0\n"
		"gpr	t2 	.64	80	0\n"
		"gpr	t3 	.64	88	0\n"
		"gpr	t4 	.64	96	0\n"
		"gpr	t5 	.64	104	0\n"
		"gpr	t6 	.64	112	0\n"
		"gpr	t7 	.64	120	0\n"
		"gpr	s0	.64	128	0\n"
		"gpr	s1	.64	136	0\n"
		"gpr	s2	.64	144	0\n"
		"gpr	s3	.64	152	0\n"
		"gpr	s4 	.64	160	0\n"
		"gpr	s5 	.64	168	0\n"
		"gpr	s6 	.64	176	0\n"
		"gpr	s7 	.64	184	0\n"
		"gpr	t8 	.64	192	0\n"
		"gpr	t9 	.64	200	0\n"
		"gpr	k0 	.64	208	0\n"
		"gpr	k1 	.64	216	0\n"
		"gpr	gp 	.64	224	0\n"
		"gpr	sp	.64	232	0\n"
		"gpr	fp	.64	240	0\n"
		"gpr	ra	.64	248	0\n"
		"gpr	pc	.64	256	0\n"
		"gpr	hi	.64	264	0\n"
		"gpr	lo	.64	272	0\n"
		"gpr	t	.64	280	0\n";
		break;
	}
	RStrBuf profile;
	r_strbuf_init (&profile);
	r_strbuf_set (&profile, p);
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config);
	int i;
	for (i = 0; i < 32; i++) {
		r_strbuf_appendf (&profile,
			"vec128@fpu\tw%d\t.128\t%d\t0\n"
			"fpu\tw%dl\t.64\t%d\t0\n"
			"fpu\tw%dh\t.64\t%d\t0\n",
			i, i * 16, i, i * 16 + (be? 8: 0), i, i * 16 + (be? 0: 8));
	}
	return r_strbuf_drain_nofree (&profile);
}

static char *mnemonics(RArchSession *as, int id, bool json) {
	return r2cs_mnemonics (as, cs_handle_for_session (as), id, json);
}

static RList *preludes(RArchSession *as) {
	RList *l = r_list_newf (free);
	r_list_append (l, strdup ("27bd0000 ffffff00"));
	return l;
}

static bool encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	if (mask & R_ARCH_ENCODE_MASK_SIZING) {
		op->size = 4;
		return true;
	}
	ut32 word;
	if (!mips_assemble (op->mnemonic, op->addr, &word, as->config->bits)) {
		return false;
	}
	ut8 buf[4];
	r_write_ble32 (buf, word, R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config));
	return r_anal_op_set_bytes (op, op->addr, buf, sizeof (buf));
}

const RArchPlugin r_arch_plugin_mips_cs = {
	.meta = {
		.name = "mips",
		.author = "pancake",
		.desc = "Capstone MIPS analyzer",
		.license = "Apache-2.0",
	},
	.arch = "mips",
	.cpus = "mips32/64,mips1,mips2,mips3,mips4,mips5,mips32,mips32r2,mips64,mips64r2,micro,r6,v3,v2,octeon,loongson2f",
	.regs = get_reg_profile,
	.info = mips_archinfo,
	.preludes = preludes,
	.bits = R_SYS_BITS_PACK3 (16, 32, 64),
	.endian = R_SYS_ENDIAN_LITTLE | R_SYS_ENDIAN_BIG,
	.init = init,
	.fini = fini,
	.reset = reset,
	.decode = decode,
	.encode = encode,
	.mnemonics = mnemonics,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_mips_cs,
	.version = R2_VERSION
};
#endif
