/* radare2 - LGPL - Copyright 2013-2026 - pancake */

#include <r_arch.h>
#include <sdb/ht_uu.h>

#define CAPSTONE_AARCH64_COMPAT_HEADER
#define CAPSTONE_ARM_COMPAT_HEADER
#include <capstone/capstone.h>
#include <capstone/arm.h>
#include <r_util/r_assert.h>
#include "../capstone.inc.c"
#include "arm_hacks.inc.c"
#include "arm_code_endian.h"
#include "asm_arm_hacks.inc.c"
#include "arm_regprofile.inc.c"
#include "arm64_sve.inc.c"
#include "arm64_crypto.inc.c"

// branch to the code pointer on the stack: bit 0 selects thumb, which M profile cores cannot leave
static const char *arm_bx(RArchSession *as) {
	return strstr (r_str_get (as->config->cpu), "cortex")
		? "DUP,pc,:=,DUP,1,&,?{,16,BITS,1,tf,:=,0xfffffffe,&,pc,:=,}{,7,TRAP,}"
		: "DUP,pc,:=,DUP,1,&,?{,16,BITS,1,tf,:=,0xfffffffe,&,pc,:=,}{,2,&,?{,0,8,TRAP,},32,BITS,0,tf,:=,}";
}

static bool esilcb(RArchSession *as, REsil *esil, RArchEsilAction action) {
	if (!esil) {
		return false;
	}
	switch (action) {
	case R_ARCH_ESIL_ACTION_INIT:
		if (as->config->bits != 64) {
			return !esil->reg_if.reg_write || r_esil_reg_write_silent (esil, "tf", as->config->bits == 16);
		}
		return r_esil_set_op (esil, "ARM64_SHA256SU0", arm64_sha256su0, 0, 2, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_CRYPTO, NULL)
			&& r_esil_set_op (esil, "ARM64_SHA256SU1", arm64_sha256su1, 0, 3, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_CRYPTO, NULL)
			&& r_esil_set_op (esil, "ARM64_SHA256H", arm64_sha256h, 0, 3, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_CRYPTO, NULL)
			&& r_esil_set_op (esil, "ARM64_SHA256H2", arm64_sha256h2, 0, 3, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_CRYPTO, NULL)
			&& r_esil_set_op (esil, "ARM64_SVE_UNARY", arm64_sve_unary, 0, 1, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_REG_WRITE, NULL)
			&& r_esil_set_op (esil, "ARM64_SVE_CLEAR", arm64_sve_clear, 0, 1, R_ESIL_OP_TYPE_CUSTOM | R_ESIL_OP_TYPE_REG_WRITE, NULL);
	case R_ARCH_ESIL_ACTION_FINI:
		r_esil_del_op (esil, "ARM64_SHA256SU0");
		r_esil_del_op (esil, "ARM64_SHA256SU1");
		r_esil_del_op (esil, "ARM64_SHA256H");
		r_esil_del_op (esil, "ARM64_SHA256H2");
		r_esil_del_op (esil, "ARM64_SVE_UNARY");
		r_esil_del_op (esil, "ARM64_SVE_CLEAR");
		return true;
	default:
		return false;
	}
}

typedef char RStringShort[32];

typedef struct plugin_data_t {
	bool bigendian;
	bool code_bigendian;
	int bits;
	unsigned sve_vl;
	char *cpu;
	csh cs_handle;
	HtUU *ht_itblock; // it address -> slot count << 16 | encoding
	HtUU *ht_it; // address -> it address << 3 | slot
	ut64 it_addr; // the it whose block capstone is decoding
	ut64 it_next;
	int it_count;
	int it_pending;
	int last_syntax;
} PluginData;

static inline csh *cs_handle_for_session(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, NULL);
	PluginData *pd = (PluginData*) as->data;
	return &(pd->cs_handle);
}

/* arm64 */
#define IMM64(x) (ut64)(insn->detail->arm64.operands[x].imm)
#define INSOP64(x) insn->detail->arm64.operands[x]

/* arm32 */
#define REG(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm.operands[x].reg))
#define REG64(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm64.operands[x].reg))
#define REGID64(x) insn->detail->arm64.operands[x].reg
#define REGID(x) insn->detail->arm.operands[x].reg
#define IMM(x) (ut32)(insn->detail->arm.operands[x].imm)
#define INSOP(x) insn->detail->arm.operands[x]
#define MEMBASE(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm.operands[x].mem.base))
#define MEMBASE64(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm64.operands[x].mem.base))
#define REGBASE(x) insn->detail->arm.operands[x].mem.base
#define REGBASE64(x) insn->detail->arm64.operands[x].mem.base
// s/index/base|reg/
#define MEMINDEX(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm.operands[x].mem.index))
#define HASMEMINDEX(x) (insn->detail->arm.operands[x].mem.index != ARM_REG_INVALID)
#define MEMINDEX64(x) r_str_getf (cs_reg_name (*handle, insn->detail->arm64.operands[x].mem.index))
#define HASMEMINDEX64(x) ((arm64_reg)insn->detail->arm64.operands[x].mem.index != ARM64_REG_INVALID)
#define ISMEMINDEXSUB(x) insn->detail->arm.operands[x].subtracted
#define MEMDISP(x) arm_mem_disp32 (&insn->detail->arm.operands[x])
#define MEMDISP64(x) (ut64)insn->detail->arm64.operands[x].mem.disp
#define ISIMM(x) (insn->detail->arm.operands[x].type == ARM_OP_IMM)
#define ISREG(x) (insn->detail->arm.operands[x].type == ARM_OP_REG)
#define ISREG64(x) ((arm64_op_type)insn->detail->arm64.operands[x].type == ARM64_OP_REG)
#define ISMEM(x) (insn->detail->arm.operands[x].type == ARM_OP_MEM)
#define ISMEM64(x) ((arm64_op_type)insn->detail->arm64.operands[x].type == ARM64_OP_MEM)
#define EXT64(x) decode_sign_ext (insn->detail->arm64.operands[x].ext)

#define LSHIFT(x) insn->detail->arm.operands[x].mem.lshift
#define LSHIFT2(x) insn->detail->arm.operands[x].shift.value // Dangerous, returns value even if isn't LSL
#define LSHIFT2_64(x) insn->detail->arm64.operands[x].shift.value
#define OPCOUNT() insn->detail->arm.op_count
#define OPCOUNT64() insn->detail->arm64.op_count
#define ISSHIFTED(x) (insn->detail->arm.operands[x].shift.type != ARM_SFT_INVALID && insn->detail->arm.operands[x].shift.value != 0)
#define ISSHIFTED64(x) ((arm64_shifter)insn->detail->arm64.operands[x].shift.type != ARM64_SFT_INVALID && insn->detail->arm64.operands[x].shift.value != 0)
#define SHIFTTYPE(x) insn->detail->arm.operands[x].shift.type
#define SHIFTVALUE(x) insn->detail->arm.operands[x].shift.value

#if CS_API_MAJOR < 6
#define SHIFTTYPEREG(x) (\
		SHIFTTYPE(x) == ARM_SFT_ASR_REG || SHIFTTYPE(x) == ARM_SFT_LSL_REG || \
		SHIFTTYPE(x) == ARM_SFT_LSR_REG || SHIFTTYPE(x) == ARM_SFT_ROR_REG || \
		SHIFTTYPE(x) == ARM_SFT_RRX_REG)
#define ISWRITEBACK32() (insn->detail->arm.writeback == true)
#define ISWRITEBACK64() (insn->detail->arm64.writeback == true)
#define PSTATE() op->pstate
#define SYS() (ut64)op->sys
#define PREFETCH() op->prefetch
#define BARRIER() op->barrier
#else
// *********************
// CS6 compatibility:
#define SHIFTTYPEREG(x) (\
		SHIFTTYPE(x) == ARM_SFT_ASR_REG || SHIFTTYPE(x) == ARM_SFT_LSL_REG || \
		SHIFTTYPE(x) == ARM_SFT_LSR_REG || SHIFTTYPE(x) == ARM_SFT_ROR_REG)
#define ISWRITEBACK32() (insn->detail->writeback == true)
#define ISWRITEBACK64() ISWRITEBACK32 ()
#define PSTATE() op->sysop.alias.pstateimm0_15
#define SYS() (ut64)op->sysop.reg.tlbi
#define PREFETCH() op->sysop.alias.prfm
#define BARRIER() op->sysop.alias.db
// *********************
#endif

// the operand types are not flags, so they cannot be tested with &
#define ISIMM64(x) ((arm64_op_type)insn->detail->arm64.operands[x].type == ARM64_OP_IMM || \
	(arm64_op_type)insn->detail->arm64.operands[x].type == ARM64_OP_CIMM || \
	(arm64_op_type)insn->detail->arm64.operands[x].type == ARM64_OP_FP)

#define ISPREINDEX32() (((OPCOUNT () == 2) && (ISMEM (1)) && (ISWRITEBACK32 ())) || ((OPCOUNT () == 3) && (ISMEM (2)) && (ISWRITEBACK32 ())))
#define ISPOSTINDEX32() (((OPCOUNT () == 3) && (ISIMM (2) || ISREG (2)) && (ISWRITEBACK32 ())) || ((OPCOUNT () == 4) && (ISIMM (3) || ISREG (3)) && (ISWRITEBACK32 ())))
#define ISPREINDEX64() (((OPCOUNT64 () == 2) && (ISMEM64 (1)) && (ISWRITEBACK64 ())) || ((OPCOUNT64 () == 3) && (ISMEM64 (2)) && (ISWRITEBACK64 ())))
#define ISPOSTINDEX64() (((OPCOUNT64 () == 3) && (ISIMM64 (2)) && (ISWRITEBACK64 ())) || ((OPCOUNT64 () == 4) && (ISIMM64 (3)) && (ISWRITEBACK64 ())))

// *********************
// CS6 compatibility:
#if CS_API_MAJOR == 6

#define ARM_INS_NOP ARM_INS_ALIAS_NOP
#define ARM_INS_VPUSH ARM_INS_ALIAS_VPUSH
#define ARM_INS_VPOP ARM_INS_ALIAS_VPOP

#define ARM64_INS_MNEG ARM64_INS_ALIAS_MNEG
#define ARM64_INS_NOP ARM64_INS_ALIAS_NOP
#define ARM64_INS_CMP ARM64_INS_ALIAS_CMP
#define ARM64_INS_CMN ARM64_INS_ALIAS_CMN
#define ARM64_INS_TST ARM64_INS_ALIAS_TST
#define ARM64_INS_CSET ARM64_INS_ALIAS_CSET
#define ARM64_INS_CINC ARM64_INS_ALIAS_CINC
#define ARM64_INS_CSETM ARM64_INS_ALIAS_CSETM
#define ARM64_INS_CINV ARM64_INS_ALIAS_CINV
#define ARM64_INS_CNEG ARM64_INS_ALIAS_CNEG
#define ARM64_INS_MVN ARM64_INS_ALIAS_MVN
#define ARM64_INS_BFI ARM64_INS_ALIAS_BFI
#define ARM64_INS_BFXIL ARM64_INS_ALIAS_BFXIL
#define ARM64_INS_SBFIZ ARM64_INS_ALIAS_SBFIZ
#define ARM64_INS_UBFIZ ARM64_INS_ALIAS_UBFIZ
#define ARM64_INS_SBFX ARM64_INS_ALIAS_SBFX
#define ARM64_INS_UBFX ARM64_INS_ALIAS_UBFX
#define ARM64_INS_NEGS ARM64_INS_ALIAS_NEGS
#define ARM64_INS_NGC ARM64_INS_ALIAS_NGC
#define ARM64_INS_NGCS ARM64_INS_ALIAS_NGCS
#define ARM64_INS_PACIA1716 ARM64_INS_ALIAS_PACIA1716
#define ARM64_INS_PACIASP ARM64_INS_ALIAS_PACIASP
#define ARM64_INS_PACIAZ ARM64_INS_ALIAS_PACIAZ
#define ARM64_INS_PACIB1716 ARM64_INS_ALIAS_PACIB1716
#define ARM64_INS_PACIBSP ARM64_INS_ALIAS_PACIBSP
#define ARM64_INS_PACIBZ ARM64_INS_ALIAS_PACIBZ
#define ARM64_INS_AUTIA1716 ARM64_INS_ALIAS_AUTIA1716
#define ARM64_INS_AUTIASP ARM64_INS_ALIAS_AUTIASP
#define ARM64_INS_AUTIAZ ARM64_INS_ALIAS_AUTIAZ
#define ARM64_INS_AUTIB1716 ARM64_INS_ALIAS_AUTIB1716
#define ARM64_INS_AUTIBSP ARM64_INS_ALIAS_AUTIBSP
#define ARM64_INS_AUTIBZ ARM64_INS_ALIAS_AUTIBZ
#define ARM64_INS_XPACLRI ARM64_INS_ALIAS_XPACLRI
#define ARM64_INS_IC ARM64_INS_ALIAS_IC
#define ARM64_INS_DC ARM64_INS_ALIAS_DC
#define ARM64_INS_NEGS ARM64_INS_ALIAS_NEGS

// ARM64_OP_*:

#define ARM64_OP_PSTATE ARM64_OP_PSTATEIMM0_15
#define ARM64_PSTATE_SPSEL ARM64_PSTATEIMM0_15_SPSEL
#define ARM64_PSTATE_DAIFSET ARM64_PSTATEIMM0_15_DAIFSET
#define ARM64_PSTATE_DAIFCLR ARM64_PSTATEIMM0_15_DAIFCLR

#define ARM64_OP_SYS ARM64_OP_TLBI
#define ARM64_OP_PREFETCH ARM64_OP_PRFM
#define ARM64_OP_BARRIER ARM64_OP_DB

// GRP
#define ARM64_GRP_CRC ARM64_FEATURE_HASCRC
#define ARM64_GRP_NEON ARM64_FEATURE_HASNEON
#define ARM64_GRP_FPARMV8 ARM64_FEATURE_HASFPARMV8

#define ARM_GRP_CRC ARM_FEATURE_HASCRC
#define ARM_GRP_NEON ARM_FEATURE_HASNEON
#define ARM_GRP_FPARMV8 ARM_FEATURE_HASFPARMV8
#endif
// *********************

#define BITMASK_BY_WIDTH_COUNT 64
static const ut64 bitmask_by_width[BITMASK_BY_WIDTH_COUNT] = {
	0x1, 0x3, 0x7, 0xf, 0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff,
	0xfff, 0x1fff, 0x3fff, 0x7fff, 0xffff, 0x1ffff, 0x3ffff, 0x7ffff,
	0xfffff, 0x1fffff, 0x3fffff, 0x7fffff, 0xffffff, 0x1ffffffLL, 0x3ffffffLL,
	0x7ffffffLL, 0xfffffffLL, 0x1fffffffLL, 0x3fffffffLL, 0x7fffffffLL, 0xffffffffLL,
	0x1ffffffffLL, 0x3ffffffffLL, 0x7ffffffffLL, 0xfffffffffLL, 0x1fffffffffLL,
	0x3fffffffffLL, 0x7fffffffffLL, 0xffffffffffLL, 0x1ffffffffffLL, 0x3ffffffffffLL,
	0x7ffffffffffLL, 0xfffffffffffLL, 0x1fffffffffffLL, 0x3fffffffffffLL, 0x7fffffffffffLL,
	0xffffffffffffLL, 0x1ffffffffffffLL, 0x3ffffffffffffLL, 0x7ffffffffffffLL,
	0xfffffffffffffLL, 0x1fffffffffffffLL, 0x3fffffffffffffLL, 0x7fffffffffffffLL,
	0xffffffffffffffLL, 0x1ffffffffffffffLL, 0x3ffffffffffffffLL, 0x7ffffffffffffffLL,
	0xfffffffffffffffLL, 0x1fffffffffffffffLL, 0x3fffffffffffffffLL, 0x7fffffffffffffffLL, 0xffffffffffffffffLL
};

static const char *shift_type_name(arm_shifter type) {
	switch (type) {
	case ARM_SFT_ASR:
		return "asr";
	case ARM_SFT_LSL:
		return "lsl";
	case ARM_SFT_LSR:
		return "lsr";
	case ARM_SFT_ROR:
		return "ror";
	case ARM_SFT_RRX:
		return "rrx";
	case ARM_SFT_ASR_REG:
		return "asr_reg";
	case ARM_SFT_LSL_REG:
		return "lsl_reg";
	case ARM_SFT_LSR_REG:
		return "lsr_reg";
	case ARM_SFT_ROR_REG:
		return "ror_reg";
#if CS_API_MAJOR < 6
	case ARM_SFT_RRX_REG:
		return "rrx_reg";
#endif
	default:
		return "";
	}
}

static const char *vector_data_type_name(arm_vectordata_type type) {
	switch (type) {
	case ARM_VECTORDATA_I8:
		return "i8";
	case ARM_VECTORDATA_I16:
		return "i16";
	case ARM_VECTORDATA_I32:
		return "i32";
	case ARM_VECTORDATA_I64:
		return "i64";
	case ARM_VECTORDATA_S8:
		return "s8";
	case ARM_VECTORDATA_S16:
		return "s16";
	case ARM_VECTORDATA_S32:
		return "s32";
	case ARM_VECTORDATA_S64:
		return "s64";
	case ARM_VECTORDATA_U8:
		return "u8";
	case ARM_VECTORDATA_U16:
		return "u16";
	case ARM_VECTORDATA_U32:
		return "u32";
	case ARM_VECTORDATA_U64:
		return "u64";
	case ARM_VECTORDATA_P8:
		return "p8";
	case ARM_VECTORDATA_F32:
		return "f32";
	case ARM_VECTORDATA_F64:
		return "f64";
	case ARM_VECTORDATA_F16F64:
		return "f16.f64";
	case ARM_VECTORDATA_F64F16:
		return "f64.f16";
	case ARM_VECTORDATA_F32F16:
		return "f32.f16";
	case ARM_VECTORDATA_F16F32:
		return "f16.f32";
	case ARM_VECTORDATA_F64F32:
		return "f64.f32";
	case ARM_VECTORDATA_F32F64:
		return "f32.f64";
	case ARM_VECTORDATA_S32F32:
		return "s32.f32";
	case ARM_VECTORDATA_U32F32:
		return "u32.f32";
	case ARM_VECTORDATA_F32S32:
		return "f32.s32";
	case ARM_VECTORDATA_F32U32:
		return "f32.u32";
	case ARM_VECTORDATA_F64S16:
		return "f64.s16";
	case ARM_VECTORDATA_F32S16:
		return "f32.s16";
	case ARM_VECTORDATA_F64S32:
		return "f64.s32";
	case ARM_VECTORDATA_S16F64:
		return "s16.f64";
	case ARM_VECTORDATA_S16F32:
		return "s16.f64";
	case ARM_VECTORDATA_S32F64:
		return "s32.f64";
	case ARM_VECTORDATA_U16F64:
		return "u16.f64";
	case ARM_VECTORDATA_U16F32:
		return "u16.f32";
	case ARM_VECTORDATA_U32F64:
		return "u32.f64";
	case ARM_VECTORDATA_F64U16:
		return "f64.u16";
	case ARM_VECTORDATA_F32U16:
		return "f32.u16";
	case ARM_VECTORDATA_F64U32:
		return "f64.u32";
	default:
		return "";
	}
}

static const char *cc_name(arm_cc cc) {
	switch (cc) {
	case ARM_CC_EQ: // Equal                      Equal
		return "eq";
	case ARM_CC_NE: // Not equal                  Not equal, or unordered
		return "ne";
	case ARM_CC_HS: // Carry set                  >, ==, or unordered
		return "hs";
	case ARM_CC_LO: // Carry clear                Less than
		return "lo";
	case ARM_CC_MI: // Minus, negative            Less than
		return "mi";
	case ARM_CC_PL: // Plus, positive or zero     >, ==, or unordered
		return "pl";
	case ARM_CC_VS: // Overflow                   Unordered
		return "vs";
	case ARM_CC_VC: // No overflow                Not unordered
		return "vc";
	case ARM_CC_HI: // Unsigned higher            Greater than, or unordered
		return "hi";
	case ARM_CC_LS: // Unsigned lower or same     Less than or equal
		return "ls";
	case ARM_CC_GE: // Greater than or equal      Greater than or equal
		return "ge";
	case ARM_CC_LT: // Less than                  Less than, or unordered
		return "lt";
	case ARM_CC_GT: // Greater than               Greater than
		return "gt";
	case ARM_CC_LE: // Less than or equal         <, ==, or unordered
		return "le";
	default:
		return "";
	}
}

static void opex(RStrBuf *buf, csh handle, cs_insn *insn) {
	int i;
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ka (pj, "operands");
	cs_arm *x = &insn->detail->arm;
	for (i = 0; i < x->op_count; i++) {
		cs_arm_op *op = x->operands + i;
		pj_o (pj);
		switch (op->type) {
		case ARM_OP_REG:
			pj_ks (pj, "type", "reg");
			pj_ks (pj, "value", cs_reg_name (handle, op->reg));
			break;
		case ARM_OP_IMM:
			pj_ks (pj, "type", "imm");
			pj_ki (pj, "value", op->imm);
			break;
		case ARM_OP_MEM:
			pj_ks (pj, "type", "mem");
			if (op->mem.base != ARM_REG_INVALID) {
				pj_ks (pj, "base", cs_reg_name (handle, op->mem.base));
			}
			if (op->mem.index != ARM_REG_INVALID) {
				pj_ks (pj, "index", cs_reg_name (handle, op->mem.index));
			}
			pj_ki (pj, "scale", op->mem.scale);
			pj_ki (pj, "disp", op->mem.disp);
			break;
		case ARM_OP_FP:
			pj_ks (pj, "type", "fp");
			pj_kd (pj, "value", op->fp);
			break;
		case ARM_OP_CIMM:
			pj_ks (pj, "type", "cimm");
			pj_ki (pj, "value", op->imm);
			break;
		case ARM_OP_PIMM:
			pj_ks (pj, "type", "pimm");
			pj_ki (pj, "value", op->imm);
			break;
		case ARM_OP_SETEND:
			pj_ks (pj, "type", "setend");
			switch (op->setend) {
			case ARM_SETEND_BE:
				pj_ks (pj, "value", "be");
				break;
			case ARM_SETEND_LE:
				pj_ks (pj, "value", "le");
				break;
			default:
				pj_ks (pj, "value", "invalid");
				break;
			}
			break;
		case ARM_OP_SYSREG: {
			// arm_sysreg IDs are not arm_reg IDs. Keep Capstone's spelling, including field masks.
			char operands[sizeof (insn->op_str)];
			r_str_ncpy (operands, insn->op_str, sizeof (operands));
			const int count = r_str_split (operands, ',');
			const char *name = i < count? r_str_word_get0 (operands, i): "";
			pj_ks (pj, "type", "sysreg");
			pj_ks (pj, "value", r_str_trim_head_ro (name));
			break;
		}
		default:
			pj_ks (pj, "type", "invalid");
			break;
		}
		if (op->shift.type != ARM_SFT_INVALID) {
			pj_ko (pj, "shift");
			switch (op->shift.type) {
			case ARM_SFT_ASR:
			case ARM_SFT_LSL:
			case ARM_SFT_LSR:
			case ARM_SFT_ROR:
			case ARM_SFT_RRX:
				pj_ks (pj, "type", shift_type_name (op->shift.type));
				pj_kn (pj, "value", (ut64)op->shift.value);
				break;
			case ARM_SFT_ASR_REG:
			case ARM_SFT_LSL_REG:
			case ARM_SFT_LSR_REG:
			case ARM_SFT_ROR_REG:
#if CS_API_MAJOR < 6
			case ARM_SFT_RRX_REG:
				pj_ks (pj, "type", shift_type_name (op->shift.type));
				pj_ks (pj, "value", cs_reg_name (handle, op->shift.value));
				break;
#endif
			default:
				break;
			}
			pj_end (pj); /* o shift */
		}
		if (op->vector_index != -1) {
			pj_ki (pj, "vector_index", op->vector_index);
		}
		if (op->subtracted) {
			pj_kb (pj, "subtracted", true);
		}
		pj_end (pj); /* o operand */
	}
	pj_end (pj); /* a operands */
	if (x->usermode) {
		pj_kb (pj, "usermode", true);
	}
	if (x->update_flags) {
		pj_kb (pj, "update_flags", true);
	}
	if (ISWRITEBACK32 ()) {
		pj_kb (pj, "writeback", true);
	}
	if (x->vector_size) {
		pj_ki (pj, "vector_size", x->vector_size);
	}
	if (x->vector_data != ARM_VECTORDATA_INVALID) {
		pj_ks (pj, "vector_data", vector_data_type_name (x->vector_data));
	}
	if (x->cps_mode != ARM_CPSMODE_INVALID) {
		pj_ki (pj, "cps_mode", x->cps_mode);
	}
	if (x->cps_flag != ARM_CPSFLAG_INVALID) {
		pj_ki (pj, "cps_flag", x->cps_flag);
	}
	if ((arm_cc)x->cc != ARM_CC_INVALID && (arm_cc)x->cc != ARM_CC_AL) {
		pj_ks (pj, "cc", cc_name (x->cc));
	}
	// XXX: No ARM_MB_INVALID for cs6
	if (x->mem_barrier /* != ARM_MB_INVALID */) {
		pj_ki (pj, "mem_barrier", x->mem_barrier - 1);
	}
	pj_end (pj);

	r_strbuf_init (buf);
	r_strbuf_append (buf, pj_string (pj));
	pj_free (pj);
}

static int arm64_reg_width(int reg) {
	switch (reg) {
	case ARM64_REG_W0:
	case ARM64_REG_W1:
	case ARM64_REG_W2:
	case ARM64_REG_W3:
	case ARM64_REG_W4:
	case ARM64_REG_W5:
	case ARM64_REG_W6:
	case ARM64_REG_W7:
	case ARM64_REG_W8:
	case ARM64_REG_W9:
	case ARM64_REG_W10:
	case ARM64_REG_W11:
	case ARM64_REG_W12:
	case ARM64_REG_W13:
	case ARM64_REG_W14:
	case ARM64_REG_W15:
	case ARM64_REG_W16:
	case ARM64_REG_W17:
	case ARM64_REG_W18:
	case ARM64_REG_W19:
	case ARM64_REG_W20:
	case ARM64_REG_W21:
	case ARM64_REG_W22:
	case ARM64_REG_W23:
	case ARM64_REG_W24:
	case ARM64_REG_W25:
	case ARM64_REG_W26:
	case ARM64_REG_W27:
	case ARM64_REG_W28:
	case ARM64_REG_W29:
	case ARM64_REG_W30:
	case ARM64_REG_S0:
	case ARM64_REG_S1:
	case ARM64_REG_S2:
	case ARM64_REG_S3:
	case ARM64_REG_S4:
	case ARM64_REG_S5:
	case ARM64_REG_S6:
	case ARM64_REG_S7:
	case ARM64_REG_S8:
	case ARM64_REG_S9:
	case ARM64_REG_S10:
	case ARM64_REG_S11:
	case ARM64_REG_S12:
	case ARM64_REG_S13:
	case ARM64_REG_S14:
	case ARM64_REG_S15:
	case ARM64_REG_S16:
	case ARM64_REG_S17:
	case ARM64_REG_S18:
	case ARM64_REG_S19:
	case ARM64_REG_S20:
	case ARM64_REG_S21:
	case ARM64_REG_S22:
	case ARM64_REG_S23:
	case ARM64_REG_S24:
	case ARM64_REG_S25:
	case ARM64_REG_S26:
	case ARM64_REG_S27:
	case ARM64_REG_S28:
	case ARM64_REG_S29:
	case ARM64_REG_S30:
	case ARM64_REG_S31:
		return 32;
	default:
		break;
	}
	return 64;
}

static const char *cc_name64(arm64_cc cc) {
	switch (cc) {
	case ARM64_CC_EQ: // Equal
		return "eq";
	case ARM64_CC_NE: // Not equal:                 Not equal, or unordered
		return "ne";
	case ARM64_CC_HS: // Unsigned higher or same:   >, ==, or unordered
		return "hs";
	case ARM64_CC_LO: // Unsigned lower or same:    Less than
		return "lo";
	case ARM64_CC_MI: // Minus, negative:           Less than
		return "mi";
	case ARM64_CC_PL: // Plus, positive or zero:    >, ==, or unordered
		return "pl";
	case ARM64_CC_VS: // Overflow:                  Unordered
		return "vs";
	case ARM64_CC_VC: // No overflow:               Ordered
		return "vc";
	case ARM64_CC_HI: // Unsigned higher:           Greater than, or unordered
		return "hi";
	case ARM64_CC_LS: // Unsigned lower or same:    Less than or equal
		return "ls";
	case ARM64_CC_GE: // Greater than or equal:     Greater than or equal
		return "ge";
	case ARM64_CC_LT: // Less than:                 Less than, or unordered
		return "lt";
	case ARM64_CC_GT: // Signed greater than:       Greater than
		return "gt";
	case ARM64_CC_LE: // Signed less than or equal: <, ==, or unordered
		return "le";
	default:
		return "";
	}
}

static const char *extender_name(arm64_extender extender) {
	switch (extender) {
	case ARM64_EXT_UXTB:
		return "uxtb";
	case ARM64_EXT_UXTH:
		return "uxth";
	case ARM64_EXT_UXTW:
		return "uxtw";
	case ARM64_EXT_UXTX:
		return "uxtx";
	case ARM64_EXT_SXTB:
		return "sxtb";
	case ARM64_EXT_SXTH:
		return "sxth";
	case ARM64_EXT_SXTW:
		return "sxtw";
	case ARM64_EXT_SXTX:
		return "sxtx";
	default:
		return "";
	}
}

static const char *vas_name(arm64_vas vas) {
	switch (vas) {
	case ARM64_VAS_8B:
		return "8b";
	case ARM64_VAS_16B:
		return "16b";
	case ARM64_VAS_4H:
		return "4h";
	case ARM64_VAS_8H:
		return "8h";
	case ARM64_VAS_2S:
		return "2s";
	case ARM64_VAS_4S:
		return "4s";
	case ARM64_VAS_2D:
		return "2d";
	case ARM64_VAS_1D:
		return "1d";
	case ARM64_VAS_1Q:
		return "1q";
#if CS_API_MAJOR > 4
	case ARM64_VAS_4B:
		return "8b";
	case ARM64_VAS_2H:
		return "2h";
	case ARM64_VAS_1S:
		return "1s";
#if CS_API_MAJOR < 6
	case ARM64_VAS_1B:
		return "8b";
	case ARM64_VAS_1H:
		return "1h";
#endif
#endif
	default:
		return "";
	}
}

static int vas_size(arm64_vas vas) {
	switch (vas) {
	case ARM64_VAS_8B:
	case ARM64_VAS_16B:
		return 8;
	case ARM64_VAS_4H:
	case ARM64_VAS_8H:
		return 16;
	case ARM64_VAS_2S:
	case ARM64_VAS_4S:
		return 32;
	case ARM64_VAS_2D:
	case ARM64_VAS_1D:
		return 64;
	case ARM64_VAS_1Q:
		return 128;
#if CS_API_MAJOR > 4
	case ARM64_VAS_4B:
		return 8;
	case ARM64_VAS_2H:
		return 16;
	case ARM64_VAS_1S:
		return 32;
#if CS_API_MAJOR == 6
	case AARCH64LAYOUT_VL_B:
		return 8;
	case AARCH64LAYOUT_VL_H:
		return 16;
	case AARCH64LAYOUT_VL_S:
		return 32;
	case AARCH64LAYOUT_VL_D:
		return 64;
	case AARCH64LAYOUT_VL_Q:
		return 128;
#endif
#if CS_API_MAJOR < 6
	case ARM64_VAS_1B:
		return 8;
	case ARM64_VAS_1H:
		return 16;
#endif
#endif
	default:
		return 64;
	}
}

static int vas_count(arm64_vas vas) {
	switch (vas) {
	case ARM64_VAS_16B:
		return 16;
	case ARM64_VAS_8B:
	case ARM64_VAS_8H:
		return 8;
	case ARM64_VAS_4S:
	case ARM64_VAS_4H:
		return 4;
	case ARM64_VAS_2D:
	case ARM64_VAS_2S:
		return 2;
	case ARM64_VAS_1D:
	case ARM64_VAS_1Q:
		return 1;
#if CS_API_MAJOR > 4
	case ARM64_VAS_4B:
		return 4;
	case ARM64_VAS_2H:
		return 2;
#if CS_API_MAJOR == 6
	// v6 encodes a scalar lane as a bare layout without element count
	case AARCH64LAYOUT_VL_B:
	case AARCH64LAYOUT_VL_H:
	case AARCH64LAYOUT_VL_S:
	case AARCH64LAYOUT_VL_D:
	case AARCH64LAYOUT_VL_Q:
		return 1;
#endif
#if CS_API_MAJOR < 6
	case ARM64_VAS_1B:
	case ARM64_VAS_1H:
#endif
	case ARM64_VAS_1S:
		return 1;
#endif
	default:
		return 64;
	}
}

#if CS_API_MAJOR == 4
static const char *vess_name(arm64_vess vess) {
	switch (vess) {
	case ARM64_VESS_B:
		return "b";
	case ARM64_VESS_H:
		return "h";
	case ARM64_VESS_S:
		return "s";
	case ARM64_VESS_D:
		return "d";
	default:
		return "";
	}
}
#endif

#if CS_API_MAJOR == 4
static int vess_size(arm64_vess vess) {
	switch (vess) {
	case ARM64_VESS_B:
		return 8;
	case ARM64_VESS_H:
		return 16;
	case ARM64_VESS_S:
		return 32;
	case ARM64_VESS_D:
		return 64;
	default:
		return 64;
	}
}
#endif

static void opex64(RStrBuf *buf, csh handle, cs_insn *insn) {
	int i;
	PJ *pj = pj_new ();
	pj_o (pj);
	pj_ka (pj, "operands");
	cs_arm64 *x = &insn->detail->arm64;
	for (i = 0; i < x->op_count; i++) {
		cs_arm64_op *op = x->operands + i;
		pj_o (pj);
		switch (op->type) {
		case ARM64_OP_REG:
			{
			pj_ks (pj, "type", "reg");
			const char *rn = cs_reg_name (handle, op->reg);
			if (rn) {
				pj_ks (pj, "value", rn);
			}
			}
			break;
		case ARM64_OP_REG_MRS:
			pj_ks (pj, "type", "reg_mrs");
			// TODO value
			break;
		case ARM64_OP_REG_MSR:
			pj_ks (pj, "type", "reg_msr");
			// TODO value
			break;
		case ARM64_OP_IMM:
			pj_ks (pj, "type", "imm");
			pj_kN (pj, "value", op->imm);
			break;
		case ARM64_OP_MEM:
			pj_ks (pj, "type", "mem");
			if ((arm64_reg) op->mem.base != ARM64_REG_INVALID) {
				pj_ks (pj, "base", cs_reg_name (handle, op->mem.base));
			}
			if ((arm64_reg) op->mem.index != ARM64_REG_INVALID) {
				pj_ks (pj, "index", cs_reg_name (handle, op->mem.index));
			}
			pj_ki (pj, "disp", op->mem.disp);
			break;
		case ARM64_OP_FP:
			pj_ks (pj, "type", "fp");
			pj_kd (pj, "value", op->fp);
			break;
		case ARM64_OP_CIMM:
			pj_ks (pj, "type", "cimm");
			pj_kN (pj, "value", op->imm);
			break;
		case ARM64_OP_PSTATE:
			pj_ks (pj, "type", "pstate");
			switch (PSTATE ()) {
			case ARM64_PSTATE_SPSEL:
				pj_ks (pj, "value", "spsel");
				break;
			case ARM64_PSTATE_DAIFSET:
				pj_ks (pj, "value", "daifset");
				break;
			case ARM64_PSTATE_DAIFCLR:
				pj_ks (pj, "value", "daifclr");
				break;
			default:
				pj_ki (pj, "value", PSTATE ());
			}
			break;
		case ARM64_OP_SYS:
			pj_ks (pj, "type", "sys");
			pj_kn (pj, "value", SYS ());
			break;
		case ARM64_OP_PREFETCH:
			pj_ks (pj, "type", "prefetch");
			pj_ki (pj, "value", PREFETCH () - 1);
			break;
		case ARM64_OP_BARRIER:
			pj_ks (pj, "type", "prefetch");
			pj_ki (pj, "value", BARRIER () - 1);
			break;
		default:
			pj_ks (pj, "type", "invalid");
			break;
		}
		if ((arm64_shifter)op->shift.type != ARM64_SFT_INVALID) {
			pj_ko (pj, "shift");
			switch (op->shift.type) {
			case ARM64_SFT_LSL:
				pj_ks (pj, "type", "lsl");
				break;
			case ARM64_SFT_MSL:
				pj_ks (pj, "type", "msl");
				break;
			case ARM64_SFT_LSR:
				pj_ks (pj, "type", "lsr");
				break;
			case ARM64_SFT_ASR:
				pj_ks (pj, "type", "asr");
				break;
			case ARM64_SFT_ROR:
				pj_ks (pj, "type", "ror");
				break;
			default:
				break;
			}
			pj_kn (pj, "value", (ut64)op->shift.value);
			pj_end (pj);
		}
		if ((arm64_extender) op->ext != ARM64_EXT_INVALID) {
			pj_ks (pj, "ext", extender_name (op->ext));
		}
		if (op->vector_index != -1) {
			pj_ki (pj, "vector_index", op->vector_index);
		}
		if ((arm64_vas)op->vas != ARM64_VAS_INVALID) {
			pj_ks (pj, "vas", vas_name (op->vas));
		}
#if CS_API_MAJOR == 4
		if (op->vess != ARM64_VESS_INVALID) {
			pj_ks (pj, "vess", vess_name (op->vess));
		}
#endif
		pj_end (pj);
	}
	pj_end (pj);
	if (x->update_flags) {
		pj_kb (pj, "update_flags", true);
	}
	if (ISWRITEBACK32 ()) {
		pj_kb (pj, "writeback", true);
	}
	if ((arm64_cc)x->cc != ARM64_CC_INVALID && (arm64_cc)x->cc != ARM64_CC_AL && (arm64_cc)x->cc != ARM64_CC_NV) {
		pj_ks (pj, "cc", cc_name64 (x->cc));
	}
	pj_end (pj);

	r_strbuf_init (buf);
	r_strbuf_append (buf, pj_string (pj));
	pj_free (pj);
}

// uxtx extends nothing; the narrower unsigned extenders are masks
static int decode_zero_ext(arm64_extender extender) {
	switch (extender) {
	case ARM64_EXT_UXTB:
		return 8;
	case ARM64_EXT_UXTH:
		return 16;
	case ARM64_EXT_UXTW:
		return 32;
	default:
		break;
	}
	return 0;
}

static int decode_sign_ext(arm64_extender extender) {
	switch (extender) {
	case ARM64_EXT_SXTB:
		return 8;
	case ARM64_EXT_SXTH:
		return 16;
	case ARM64_EXT_SXTW:
		return 32;
	case ARM64_EXT_SXTX:
		return 64;
	default:
		break;
	}

	return 0;
}

static const char *E_OP_SR = ">>";
static const char *E_OP_SL = "<<";
static const char *E_OP_RR = "ROR";
static const char *E_OP_ASR = "ASR";
static const char *E_OP_AR = "ASR";
static const char *E_OP_VOID = "";

static const char *decode_shift(arm_shifter shift) {
	switch (shift) {
	case ARM_SFT_ASR:
	case ARM_SFT_ASR_REG:
		return E_OP_ASR;
	case ARM_SFT_LSR:
	case ARM_SFT_LSR_REG:
		return E_OP_SR;
	case ARM_SFT_LSL:
	case ARM_SFT_LSL_REG:
		return E_OP_SL;
	case ARM_SFT_ROR:
	case ARM_SFT_RRX:
	case ARM_SFT_ROR_REG:
#if CS_API_MAJOR < 6
	case ARM_SFT_RRX_REG:
		return E_OP_RR;
#endif
	default:
		break;
	}
	return E_OP_VOID;
}

static const char *decode_shift_64(arm64_shifter shift) {
	switch (shift) {
	case ARM64_SFT_ASR:
		return E_OP_AR;
	case ARM64_SFT_LSR:
		return E_OP_SR;
	case ARM64_SFT_LSL:
	case ARM64_SFT_MSL:
		return E_OP_SL;
	case ARM64_SFT_ROR:
		return E_OP_RR;
	default:
		break;
	}
	return E_OP_VOID;
}

#define DECODE_SHIFT(x) decode_shift(insn->detail->arm.operands[x].shift.type)
#define DECODE_SHIFT64(x) decode_shift_64(insn->detail->arm64.operands[x].shift.type)

static int arm_mem_disp32(const cs_arm_op *operand) {
	// Capstone 6 reports subtraction separately from the displacement.
	const int disp = operand->mem.disp;
	return operand->subtracted && disp > 0? -disp: disp;
}

static unsigned int regsize32(cs_insn *insn, int n) {
	R_RETURN_VAL_IF_FAIL (n >= 0 && n < insn->detail->arm.op_count, 0);
	unsigned int reg = insn->detail->arm.operands[n].reg;
	if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31) {
		return 8;
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		return 16;
	}
	return 4; // s0-s31, r0-r15
}

static int regsize64(cs_insn *insn, int n) {
	unsigned int reg = insn->detail->arm64.operands[n].reg;
	if ((reg >= ARM64_REG_S0 && reg <= ARM64_REG_S31) ||
		(reg >= ARM64_REG_W0 && reg <= ARM64_REG_W30) ||
		reg == ARM64_REG_WZR) {
		return 4;
	}
	if (reg >= ARM64_REG_B0 && reg <= ARM64_REG_B31) {
		return 1;
	}
	if (reg >= ARM64_REG_H0 && reg <= ARM64_REG_H31) {
		return 2;
	}
	if ((reg >= ARM64_REG_Q0 && reg <= ARM64_REG_Q31) ||
#if CS_API_MAJOR < 6
		(reg >= ARM64_REG_V0 && reg <= ARM64_REG_V31) ) {
#else
		(false) ) {
#endif
		return 16;
	}
	return 8;
}

#define REGSIZE64(x) regsize64 (insn, x)
#define REGSIZE32(x) regsize32 (insn, x)
#define REGBITS64(x) (8 * regsize64 (insn, x))
#define REGBITS32(x) (8 * regsize32 (insn, x))

static inline bool is_vector_op(const cs_arm64_op *op) {
#if CS_API_MAJOR == 4
	return op->vess || op->vas;
#else
	return op->vas;
#endif
}

static int vector_size(cs_arm64_op *op) {
#if CS_API_MAJOR == 4
	if (op->vess) {
		return vess_size (op->vess);
	}
#endif
	if (op->vas) {
		return vas_size (op->vas);
	}
	return 64;
}

// return postfix
const char* arm_prefix_cond(RAnalOp *op, int cond_type) {
	const char *close_cond[2];
	close_cond[0] = "\0";
	close_cond[1] = ",}\0";
	int close_type = 0;
	switch (cond_type) {
	case ARM_CC_EQ:
		close_type = 1;
		r_strbuf_append (&op->esil, "zf,?{,");
		break;
	case ARM_CC_NE:
		close_type = 1;
		r_strbuf_append (&op->esil, "zf,!,?{,");
		break;
	case ARM_CC_HS:
		close_type = 1;
		r_strbuf_append (&op->esil, "cf,?{,");
		break;
	case ARM_CC_LO:
		close_type = 1;
		r_strbuf_append (&op->esil, "cf,!,?{,");
		break;
	case ARM_CC_MI:
		close_type = 1;
		r_strbuf_append (&op->esil, "nf,?{,");
		break;
	case ARM_CC_PL:
		close_type = 1;
		r_strbuf_append (&op->esil, "nf,!,?{,");
		break;
	case ARM_CC_VS:
		close_type = 1;
		r_strbuf_append (&op->esil, "vf,?{,");
		break;
	case ARM_CC_VC:
		close_type = 1;
		r_strbuf_append (&op->esil, "vf,!,?{,");
		break;
	case ARM_CC_HI:
		close_type = 1;
		r_strbuf_append (&op->esil, "cf,zf,!,&,?{,");
		break;
	case ARM_CC_LS:
		close_type = 1;
		r_strbuf_append (&op->esil, "cf,!,zf,|,?{,");
		break;
	case ARM_CC_GE:
		close_type = 1;
		r_strbuf_append (&op->esil, "nf,vf,^,!,?{,");
		break;
	case ARM_CC_LT:
		close_type = 1;
		r_strbuf_append (&op->esil, "nf,vf,^,?{,");
		break;
	case ARM_CC_GT:
		// zf == 0 && nf == vf
		close_type = 1;
		r_strbuf_append (&op->esil, "zf,!,nf,vf,^,!,&,?{,");
		break;
	case ARM_CC_LE:
		// zf == 1 || nf != vf
		close_type = 1;
		r_strbuf_append (&op->esil, "zf,nf,vf,^,|,?{,");
		break;
	case ARM_CC_AL:
		// always executed
		break;
	default:
		break;
	}
	return close_cond[close_type];
}

/* arm64 */

static const char *arg(RArchSession *as, csh *handle, cs_insn *insn, char *buf, size_t buf_sz, int n) {
	buf[0] = 0;
	switch (insn->detail->arm.operands[n].type) {
	case ARM_OP_REG:
		if (SHIFTTYPE (n) == ARM_SFT_RRX) {
			// capstone gives rrx a shift value of 0; it shifts the carry flag into bit 31
			snprintf (buf, buf_sz, "31,cf,<<,1,%s,>>,|", REG (n));
		} else if (ISSHIFTED (n)) {
			if (SHIFTTYPEREG (n)) {
				// the shift count is Rs[7:0]
				snprintf (buf, buf_sz, "0xff,%s,&,%s,%s",
						cs_reg_name(*handle, LSHIFT2(n)),
						REG (n), DECODE_SHIFT (n));
			} else {
				snprintf (buf, buf_sz, "%u,%s,%s", LSHIFT2 (n), REG (n), DECODE_SHIFT (n));
			}
		} else {
			snprintf (buf, buf_sz, "%s",
			r_str_getf (cs_reg_name (*handle,
				insn->detail->arm.operands[n].reg)));
		}
		break;
	case ARM_OP_IMM:
		if (as->config->bits == 64) {
			// 64bit only
			snprintf (buf, buf_sz, "%"PFMT64d, (ut64)
					insn->detail->arm.operands[n].imm);
		} else {
			// 32bit only
			snprintf (buf, buf_sz, "%"PFMT64d, (ut64)(ut32)
					insn->detail->arm.operands[n].imm);
		}
		break;
	case ARM_OP_MEM:
		break;
	case ARM_OP_FP:
		snprintf (buf, buf_sz, "%lf", insn->detail->arm.operands[n].fp);
		break;
	default:
		break;
	}
	return buf;
}

#define ARG(x) arg(as, handle, insn, str[x], sizeof (str[x]), x)

#define VEC64(n) insn->detail->arm64.operands[n].vess
#define VEC64_APPEND(sb, n, i) vector64_append(sb, handle, insn, n, i)

// capstone v6 names the vector forms d0..d31 and q0..q31, the esil banks are v0..v31
static void vector64_split_name(const char *rn, const char **bank, const char **base) {
	const bool valias = R_STR_ISNOTEMPTY (rn) && (rn[0] == 'd' || rn[0] == 'q') && isdigit ((ut8)rn[1]);
	*bank = valias? "v": "";
	*base = valias? rn + 1: rn;
}

static void vector64_append(RStrBuf *sb, csh *handle, cs_insn *insn, int n, int i) {
	cs_arm64_op op = INSOP64 (n);
	if (op.vector_index != -1) {
		i = op.vector_index;
	}
	if (is_vector_op (&op) && i != -1) {
		int size = vector_size (&op);
		int shift = i * size;
		char *regc = "l";
		if (shift >= 64) {
			shift -= 64;
			regc = "h";
		}
		const char *vbank, *vname;
		vector64_split_name (REG64 (n), &vbank, &vname);

		size_t s = sizeof (bitmask_by_width) / sizeof (*bitmask_by_width);
		int width = size > 0? (size - 1) % s: 0;
		if (shift > 0) {
			r_strbuf_appendf (sb, "0x%"PFMT64x",%d,%s%s%s,>>,&",
				bitmask_by_width[width], shift, vbank, vname, regc);
		} else {
			r_strbuf_appendf (sb, "0x%"PFMT64x",%s%s%s,&",
				bitmask_by_width[width], vbank, vname, regc);
		}
	} else {
		r_strbuf_appendf (sb, "%s", REG64 (n));
	}
}

#define VEC64_DST_APPEND(sb, n, i) vector64_dst_append(sb, handle, insn, n, i)

static void vector64_dst_append(RStrBuf *sb, csh *handle, cs_insn *insn, int n, int i) {
	cs_arm64_op op = INSOP64 (n);

	if (op.vector_index != -1) {
		i = op.vector_index;
	}
	if (!is_vector_op (&op) || i == -1) {
		r_strbuf_append (sb, REG64 (n));
		return;
	}
	int size = vector_size (&op);
	int shift = i * size;
	char *regc = "l";
	if (shift >= 64) {
		shift -= 64;
		regc = "h";
	}
	const char *vbank, *vname;
	vector64_split_name (REG64 (n), &vbank, &vname);
	// the lane covers the whole half; the final '=' comes from the caller
	if (size >= 64 && !shift) {
		r_strbuf_appendf (sb, "%s%s%s", vbank, vname, regc);
		return;
	}
	ut64 mask = (size > 0 && size <= 64)? bitmask_by_width[size - 1]: 1;
	// keep the old bits that lie outside the lane being written
	ut64 clear = shift? ~(mask << shift): ~mask;
	if (shift) {
		r_strbuf_appendf (sb, "%d,SWAP,0x%"PFMT64x",&,<<,%s%s%s,0x%"PFMT64x",&,|,%s%s%s",
			shift, mask, vbank, vname, regc, clear, vbank, vname, regc);
	} else {
		r_strbuf_appendf (sb, "0x%"PFMT64x",&,%s%s%s,0x%"PFMT64x",&,|,%s%s%s",
			mask, vbank, vname, regc, clear, vbank, vname, regc);
	}
}

#define SHIFTED_IMM64(n, sz) shifted_imm64 (&INSOP64 (n), sz)

static ut64 shifted_imm64(const cs_arm64_op *op, int sz) {
	const ut64 imm = op->imm;
	const int sft = op->shift.value;
	switch (op->shift.type) {
	case ARM64_SFT_MSL:
		return (imm << sft) | ((1 << sft) - 1);
	case ARM64_SFT_LSL:
		return imm << sft;
	case ARM64_SFT_LSR:
		return imm >> sft;
	case ARM64_SFT_ROR:
		return (imm >> sft)|(imm << (sz - sft));
	case ARM64_SFT_ASR:
		switch (sz) {
		case 8: return (st8)imm >> sft;
		case 16: return (st16)imm >> sft;
		case 32: return (st32)imm >> sft;
		default: return (st64)imm >> sft;
		}
	default:
		return imm;
	}
}

#define ARG64_APPEND(sb, n) arg64_append (sb, handle, insn, n, -1, 0)
#define ARG64_SIGN_APPEND(sb, n, s) arg64_append (sb, handle, insn, n, -1, s)
#define VECARG64_APPEND(sb, n, i, s) arg64_append (sb, handle, insn, n, i, s)
#define COMMA(sb) r_strbuf_append (sb, ",")

static void arg64_append(RStrBuf *sb, csh *handle, cs_insn *insn, int n, int i, int sign) {
	cs_arm64_op op = INSOP64 (n);

	int size = 64;
	if (ISREG64 (n)) {
		size = REGSIZE64 (n) * 8;
	}

	if (ISIMM64 (n)) {
		if (!ISSHIFTED64 (n)) {
			ut64 imm = SHIFTED_IMM64 (n, size);
			r_strbuf_appendf (sb, "0x%"PFMT64x, imm);
			return;
		}
	}
	const char *rn = (ISMEM64 (n) && HASMEMINDEX64 (n))
		? MEMINDEX64 (n): REG64 (n);
	int shift = LSHIFT2_64 (n);
	int signext = EXT64 (n);
	const int zeroext = decode_zero_ext (op.ext);
	if (sign && !signext) {
		signext = size;
	}
	// a64 extends the register first and shifts the extended value
	if (shift) {
		r_strbuf_appendf (sb, "%d,", shift);
	}
	if (signext) {
		r_strbuf_appendf (sb, "%d,", signext);
	} else if (zeroext) {
		r_strbuf_appendf (sb, "0x%"PFMT64x",", r_num_bitmask (zeroext));
	}

	if (is_vector_op (&op)) {
		VEC64_APPEND (sb, n, i);
	} else {
		if (n > 0 && ISIMM64 (n) && !ISMEM64 (n)) {
			r_strbuf_appendf (sb, "%d", (int)IMM64 (n));
		} else {
			r_strbuf_append (sb, rn);
		}
	}

	if (signext) {
		r_strbuf_append (sb, ",~");
	} else if (zeroext) {
		r_strbuf_append (sb, ",&");
	}
	if (shift) {
		r_strbuf_appendf (sb, ",%s", DECODE_SHIFT64 (n));
	}
}

#define OPCALL(opchar) arm64math(as, op, addr, buf, len, handle, insn, opchar, 0, 0, 0)
#define OPCALL_NEG(opchar) arm64math(as, op, addr, buf, len, handle, insn, opchar, 1, 0, 0)
#define OPCALL_SIGN(opchar, sign) arm64math(as, op, addr, buf, len, handle, insn, opchar, 0, sign, 0)
#define OPCALL_FLAGS(opchar, fl) arm64math(as, op, addr, buf, len, handle, insn, opchar, 0, 0, fl)
#define OPCALL_NEG_FLAGS(opchar, fl) arm64math(as, op, addr, buf, len, handle, insn, opchar, 1, 0, fl)

static void arm64math(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn, const char *opchar, int negate, int sign, char flags) {
	cs_arm64_op dst = INSOP64 (0);
	int i, c = (OPCOUNT64 () > 2) ? 1 : 0;

	if (dst.vas) {
		int end = vas_count (dst.vas);
		for (i = 0; i < end; i++) {
			VECARG64_APPEND (&op->esil, c + 1, i, sign);
			if (negate) {
				r_strbuf_append (&op->esil, ",-1,^");
			}
			COMMA (&op->esil);
			VECARG64_APPEND (&op->esil, c, i, sign);
			r_strbuf_appendf (&op->esil, ",%s,", opchar);
			VEC64_DST_APPEND (&op->esil, 0, i);
			r_strbuf_append (&op->esil, ",=");
			if (i < end - 1) {
				COMMA (&op->esil);
			}
		}
	} else {
		if (flags) {
			const int bits = REGBITS64 (0);
			if (flags == 'l') {
				r_strbuf_append (&op->esil, "0,");
			}
			VECARG64_APPEND (&op->esil, c + 1, -1, sign);
			if (negate) {
				r_strbuf_append (&op->esil, ",-1,^");
			}
			if (flags == 'a') {
				// a - (-b) drives $c/$o through esil old/cur as an addition
				r_strbuf_append (&op->esil, ",-1,*");
			}
			COMMA (&op->esil);
			VECARG64_APPEND (&op->esil, c, -1, sign);
			switch (flags) {
			case 'a':
				r_strbuf_appendf (&op->esil, ",==,$z,zf,:=,%d,$s,nf,:=,%d,$c,cf,:=,%d,$o,vf,:=,", bits - 1, bits - 1, bits - 1);
				break;
			case 's':
				// $o after == is unsound for subtraction, V needs ((a^b)&(a^(a-b)))>>msb
				r_strbuf_appendf (&op->esil, ",==,$z,zf,:=,%d,$s,nf,:=,%d,$b,!,cf,:=,%d,", bits - 1, bits, bits - 1);
				VECARG64_APPEND (&op->esil, c + 1, -1, sign);
				COMMA (&op->esil);
				VECARG64_APPEND (&op->esil, c, -1, sign);
				r_strbuf_append (&op->esil, ",^,");
				VECARG64_APPEND (&op->esil, c + 1, -1, sign);
				COMMA (&op->esil);
				VECARG64_APPEND (&op->esil, c, -1, sign);
				r_strbuf_append (&op->esil, ",-,");
				VECARG64_APPEND (&op->esil, c, -1, sign);
				r_strbuf_append (&op->esil, ",^,&,>>,1,&,vf,:=,");
				break;
			case 'l':
				// A64 flag-setting logical ops set NZ from the result and clear CV
				r_strbuf_appendf (&op->esil, ",%s,==,$z,zf,:=,%d,$s,nf,:=,0,cf,:=,0,vf,:=,", opchar, bits - 1);
				break;
			}
		}
		VECARG64_APPEND (&op->esil, c + 1, -1, sign);
		if (negate) {
			r_strbuf_append (&op->esil, ",-1,^");
		}
		COMMA (&op->esil);
		VECARG64_APPEND (&op->esil, c, -1, sign);
		r_strbuf_appendf (&op->esil, ",%s,", opchar);
		VEC64_DST_APPEND (&op->esil, 0, -1);
		r_strbuf_append (&op->esil, ",=");
	}
}

#define FPOPCALL(opchar) arm64fpmath(as, op, addr, buf, len, handle, insn, opchar, 0)
#define FPOPCALL_NEGATE(opchar) arm64fpmath(as, op, addr, buf, len, handle, insn, opchar, 1)

// floating point math instruction helper
static void arm64fpmath(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn, const char *opchar, int negate) {
	int i, size = REGSIZE64 (1)*8;

	cs_arm64_op dst = INSOP64 (0);
	int start = -1;
	int end = 0;
	int convert = size == 64 ? 0 : 1;
	if (dst.vas) {
		start = 0;
		end = vas_count(dst.vas);
	}

	for (i = start; i < end; i++) {
		if (convert) {
			r_strbuf_appendf (&op->esil, "%d,DUP,", size);
		}
		VEC64_APPEND (&op->esil, 2, i);
		if (convert) {
			r_strbuf_append (&op->esil, ",F2D");
		}
		if (negate) {
			r_strbuf_append (&op->esil, ",-F");
		}
		if (convert) {
			r_strbuf_appendf (&op->esil, ",%d", size);
		}
		COMMA (&op->esil);
		VEC64_APPEND (&op->esil, 1, i);
		if (convert) {
			r_strbuf_appendf (&op->esil, ",F2D,F%s,D2F,", opchar);
		} else {
			r_strbuf_appendf (&op->esil, ",F%s,", opchar);
		}
		VEC64_DST_APPEND (&op->esil, 0, i);
		r_strbuf_append (&op->esil, ",=");
		if (i < end - 1) {
			COMMA (&op->esil);
		}
	}
}

// w0..w30 -> 0..30, wsp -> 31, anything else -> -1
static int arm64_wreg_bit(const char *tok, size_t len) {
	if (len == 3 && !memcmp (tok, "wsp", 3)) {
		return 31;
	}
	if (len < 2 || len > 3 || tok[0] != 'w' || !isdigit ((ut8)tok[1])) {
		return -1;
	}
	if (len == 3 && !isdigit ((ut8)tok[2])) {
		return -1;
	}
	int n = atoi (tok + 1);
	return n <= 30? n: -1;
}

static int arm64_vreg_bit(const char *tok, size_t len) {
	if (len < 2 || len > 4 || !strchr ("bhsdvq", tok[0]) || !isdigit ((ut8)tok[1])) {
		return -1;
	}
	int reg = tok[1] - '0';
	size_t end = 2;
	if (end < len && isdigit ((ut8)tok[end])) {
		reg = reg * 10 + tok[end++] - '0';
	}
	if (end < len && (tok[0] == 'v' || tok[0] == 'q') && strchr ("lh", tok[end])) {
		end++;
	}
	return end == len && reg < 32? reg: -1;
}

// W writes zero-extend into X; the profile maps wN onto xN's low half only
static ut32 arm64_esil_zext_regs(RAnalOp *op, bool scalable) {
	const char *tok = r_strbuf_get (&op->esil);
	if (R_STR_ISEMPTY (tok)) {
		return 0;
	}
	ut32 regs = 0, vectors = 0;
	const char *prev = NULL;
	size_t prevlen = 0;
	while (tok) {
		const char *end = strchr (tok, ',');
		size_t len = end? (size_t)(end - tok): strlen (tok);
		// '=' assigns; "==" "<=" ">=" compare and "=[N]" stores
		bool assign = len > 0 && tok[len - 1] == '='
			&& !(len == 2 && strchr ("=<>", tok[0]))
			&& !memchr (tok, '[', len);
		if (assign && prev) {
			const int bit = arm64_wreg_bit (prev, prevlen);
			if (bit >= 0) {
				regs |= 1u << bit;
			} else {
				const int vec = arm64_vreg_bit (prev, prevlen);
				if (vec >= 0) {
					vectors |= 1u << vec;
				}
			}
		}
		prev = tok;
		prevlen = len;
		tok = end? end + 1: NULL;
	}
	int n;
	for (n = 0; n < 31; n++) {
		if (regs & (1u << n)) {
			r_strbuf_appendf (&op->esil, ",w%d,x%d,=", n, n);
		}
	}
	if (regs & (1u << 31)) {
		r_strbuf_append (&op->esil, ",wsp,sp,=");
	}
	const ut32 vector_writes = vectors;
	for (n = 0; scalable && vectors; n++, vectors >>= 1) {
		if (vectors & 1) {
			r_strbuf_appendf (&op->esil, ",%d,ARM64_SVE_CLEAR", n);
		}
	}
	return vector_writes;
}

// Narrow FP/SIMD writes clear the rest of the register; lane inserts preserve it.
static void arm64_esil_zext_vupper(RAnalOp *op, csh *handle, cs_insn *insn, ut32 vector_writes) {
	if (R_STR_ISEMPTY (r_strbuf_get (&op->esil))) {
		return;
	}
	switch (insn->id) {
	case ARM64_INS_LD1:
	case ARM64_INS_LD2:
	case ARM64_INS_LD3:
	case ARM64_INS_LD4:
	case ARM64_INS_LD1R:
	case ARM64_INS_LD2R:
	case ARM64_INS_LD3R:
	case ARM64_INS_LD4R:
	case ARM64_INS_ST1:
	case ARM64_INS_ST2:
	case ARM64_INS_ST3:
	case ARM64_INS_ST4:
		// structure accesses write whole register lists through their own
		// ESIL, including the upper-half zeroing of D-form loads; the access
		// bits capstone v5 reports for these forms are unreliable
		return;
	default:
		break;
	}
	int i;
	// The lane index of an indexed structure access applies to every
	// register in its list, so one indexed write operand means all the
	// vector writes of the instruction are lane inserts. These keep the
	// rest of their register and must not be zero-extended.
	for (i = 0; i < OPCOUNT64 (); i++) {
		cs_arm64_op o = INSOP64 (i);
		if (ISREG64 (i) && (o.access & CS_AC_WRITE) && o.vector_index != -1) {
			return;
		}
	}
	for (i = 0; i < OPCOUNT64 (); i++) {
		cs_arm64_op dst = INSOP64 (i);
		const char *name;
		int bits, n;
		if (!ISREG64 (i) || dst.vector_index != -1) {
			continue;
		}
		name = cs_reg_name (*handle, dst.reg);
		if (!name || !strchr ("bhsdvq", name[0]) || !isdigit ((ut8)name[1])) {
			continue;
		}
		n = atoi (name + 1);
		// Capstone can omit write access for half-precision FP destinations.
		if (!(dst.access & CS_AC_WRITE) && (i || !(vector_writes & (1u << n)))) {
			continue;
		}
		bits = dst.vas? vas_count (dst.vas) * vector_size (&dst): REGBITS64 (i);
		if (bits < 8 || bits >= 128) {
			continue;
		}
		if (bits < 64) {
			r_strbuf_appendf (&op->esil, ",0x%"PFMT64x",v%dl,&=", bitmask_by_width[bits - 1], n);
		}
		r_strbuf_appendf (&op->esil, ",0,v%dh,=", n);
	}
}

#if CS_API_MAJOR > 4
static void arm64_subp_esil(RAnalOp *op, csh *handle, cs_insn *insn, bool flags, bool compare) {
	const int first = compare? 0: 1;
	char left[64], right[64];
	snprintf (left, sizeof (left), "56,%s,~", REG64 (first));
	snprintf (right, sizeof (right), "56,%s,~", REG64 (first + 1));
	if (flags) {
		r_strbuf_setf (&op->esil,
			"%s,%s,==,$z,zf,:=,63,$s,nf,:=,64,$b,!,cf,:=,"
			"63,%s,%s,^,%s,%s,-,%s,^,&,>>,vf,:=",
			right, left, right, left, right, left, left);
	}
	if (!compare && (arm64_reg)REGID64 (0) != ARM64_REG_XZR) {
		COMMA (&op->esil);
		r_strbuf_appendf (&op->esil, "%s,%s,-,%s,=", right, left, REG64 (0));
	}
}
#endif

// the system registers the profile states, by encoding (op0:op1:CRn:CRm:op2)
static const char *arm64_profile_sysreg(cs_insn *insn, int n) {
	cs_arm64_op *op = &insn->detail->arm64.operands[n];
#if CS_API_MAJOR < 6
	// capstone 5 builds differ: the bundled one tags these sys, others use the mrs/msr types
	ut32 enc;
	if (op->type == ARM64_OP_SYS) {
		enc = op->sys;
	} else if (op->type == ARM64_OP_REG_MRS || op->type == ARM64_OP_REG_MSR) {
		enc = op->reg;
	} else {
		return NULL;
	}
#else
	if (op->type != AARCH64_OP_SYSREG) {
		return NULL;
	}
	const ut32 enc = op->sysop.reg.sysreg;
#endif
	switch (enc) {
	case 0xde82: return "tpidr_el0";
	case 0xde83: return "tpidrro_el0";
	case 0xda10: return "nzcv";
	case 0xda20: return "fpcr";
	}
	return NULL;
}

// always-true conditions emit no opener, so only the taken arm is written
static void arm64_esil_cond_select(RAnalOp *op, const char *postfix, const char *taken, const char *other, const char *dst) {
	if (*postfix) {
		r_strbuf_appendf (&op->esil, "%s,}{,%s,},%s,=", taken, other, dst);
	} else {
		r_strbuf_appendf (&op->esil, "%s,%s,=", taken, dst);
	}
}

static const char *arm64_esil_cond_alt(int id) {
	switch (id) {
	case ARM64_INS_CINC:
	case ARM64_INS_CSINC:
		return "1,%s,+";
	case ARM64_INS_CINV:
	case ARM64_INS_CSINV:
		return "%s,-1,^";
	default:
		return "%s,0,-";
	}
}

// LD1/ST1/LD2-4/ST2-4 single and multiple structures and LD1R/LD2R-4R:
// contiguous per-element accesses in the ISA loop order (for r { for e }
// for the LD1/ST1 family, for e { for r } when interleaving), plus
// post-indexed structure forms walk the base by the architecture-fixed access
// footprint; Capstone omits that immediate for most of them, so derive it.
// Returns the memory operand index, or -1 when the layout is unknown or the
// delta is only known at runtime (register walk)
static int vec_ldst_wb(cs_insn *insn, st64 *off) {
	if (!ISWRITEBACK64 ()) {
		return -1;
	}
	const int argc = OPCOUNT64 ();
	int memi = argc - 1;
	if (!ISMEM64 (memi)) {
		memi--; // LD1 keeps the post-index offset in a separate operand
	}
	if (memi < 1 || !ISMEM64 (memi)) {
		return -1;
	}
	int r;
	for (r = 0; r < memi; r++) {
		if (!ISREG64 (r) || !is_vector_op (&INSOP64 (r))) {
			return -1;
		}
	}
	if (memi + 1 < argc && ISIMM64 (memi + 1)) {
		*off = (st64)IMM64 (memi + 1);
		return memi;
	}
	if (memi + 1 < argc && ISREG64 (memi + 1)) {
		return -1;
	}
	bool indexed = false;
	for (r = 0; r < memi; r++) {
		if (INSOP64 (r).vector_index != -1) {
			indexed = true;
			break;
		}
	}
#if CS_API_MAJOR == 6
	// v6 flags lane-indexed structures as writeback even without a post operand
	if (indexed && MEMDISP64 (memi) == 0) {
		return -1;
	}
#endif
	bool replicate = false;
	switch (insn->id) {
	case ARM64_INS_LD1R:
	case ARM64_INS_LD2R:
	case ARM64_INS_LD3R:
	case ARM64_INS_LD4R:
		replicate = true;
		break;
	default:
		break;
	}
	int ebytes = vector_size (&INSOP64 (0)) / 8;
	int lanes = indexed? 1: vas_count (INSOP64 (0).vas);
	if (memi > 4 || ebytes < 1 || ebytes > 8 || lanes < 1) {
		return -1;
	}
	*off = (indexed || replicate)? (st64)memi * ebytes: (st64)memi * lanes * ebytes;
	return memi;
}

// post-indexed structure accesses on SP move the stack by the writeback
// delta, like the pre/post-indexed pair forms
static void arm64_vec_ldst_stack(RAnalOp *op, cs_insn *insn) {
	st64 off;
	int memi = vec_ldst_wb (insn, &off);
	if (memi >= 0 && (arm64_reg)REGBASE64 (memi) == ARM64_REG_SP) {
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -off;
	}
}

// post-index writeback
static void arm64_esil_vec_ldst(RAnalOp *op, csh *handle, cs_insn *insn, bool big_endian) {
	const ut32 id = insn->id;
	const int argc = OPCOUNT64 ();
	int memi = argc - 1;
	bool is_store, interleave, replicate, indexed;
	int nregs, r, lanes, ebytes, total, k;
	int lane; // shared lane index of the indexed (single structure) forms
	cs_arm64_op op0;
	const char *base;
	ut64 disp, off;
	if (!ISMEM64 (memi)) {
		memi--; // LD1 keeps the post-index offset in a separate operand
	}
	if (memi < 1 || !ISMEM64 (memi) || !ISREG64 (0) || !is_vector_op (&INSOP64 (0))) {
		return;
	}
	is_store = false;
	interleave = false;
	replicate = false;
	switch (id) {
	case ARM64_INS_ST1:
		is_store = true;
		break;
	case ARM64_INS_ST2:
	case ARM64_INS_ST3:
	case ARM64_INS_ST4:
		is_store = true;
		interleave = true;
		break;
	case ARM64_INS_LD2:
	case ARM64_INS_LD3:
	case ARM64_INS_LD4:
		interleave = true;
		break;
	case ARM64_INS_LD1R:
	case ARM64_INS_LD2R:
	case ARM64_INS_LD3R:
	case ARM64_INS_LD4R:
		replicate = true;
		break;
	default:
		break;
	}
	nregs = memi;
	lane = -1;
	for (r = 0; r < nregs; r++) {
		if (!ISREG64 (r) || !is_vector_op (&INSOP64 (r))) {
			return;
		}
		if (INSOP64 (r).vector_index != -1) {
			lane = INSOP64 (r).vector_index;
		}
	}
	op0 = INSOP64 (0);
	indexed = lane != -1;
	lanes = indexed? 1: vas_count (op0.vas);
	ebytes = vector_size (&op0) / 8;
	if (lanes < 1 || ebytes < 1 || ebytes > 8 || nregs < 1 || nregs > 4) {
		return;
	}
	base = MEMBASE64 (memi);
	// no structure form has an addressing offset, so element addressing
	// starts at the base: v5 reports disp 0 while v6 parks the post-index
	// delta there, which the element loop must not see
	disp = (ut64)MEMDISP64 (memi);
#if CS_API_MAJOR == 6
	if (ISWRITEBACK64 ()) {
		disp = 0;
	}
#endif
	// one memory access per (register, lane) element: linear per register for
	// LD1/ST1, per lane across registers when interleaving, one element
	// replicated over the lanes for LDxR, shared lane for the indexed forms
	total = indexed? nregs: nregs * lanes;
	off = disp;
	if (!big_endian && !indexed && !interleave && !replicate && lanes * ebytes == 16) {
		// LD1/ST1 family Q forms fill whole registers from contiguous
		// memory: two 8-byte accesses per register instead of one per
		// element. Only while the data is little-endian, when the memory
		// order matches the lane order; the per-element loop below decodes
		// every element value through the data byte order instead
		for (r = 0; r < nregs; r++) {
			ut64 lo = disp + (ut64)r * 16;
			const char *vbank, *vname;
			vector64_split_name (REG64 (r), &vbank, &vname);
			if (is_store) {
				r_strbuf_appendf (&op->esil, "%s%sl,0x%" PFMT64x ",%s,+,=[8],%s%sh,0x%" PFMT64x ",%s,+,=[8]",
					vbank, vname, lo, base, vbank, vname, lo + 8, base);
			} else {
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,+,[8],%s%sl,=,0x%" PFMT64x ",%s,+,[8],%s%sh,=",
					lo, base, vbank, vname, lo + 8, base, vbank, vname);
			}
			if (r + 1 < nregs) {
				COMMA (&op->esil);
			}
		}
	} else if (replicate && ebytes < 8 && (lanes * ebytes == 16 || lanes * ebytes == 8)) {
		// LDxR replicates one element over the whole register or over the
		// low 64 bits: read it once and spread it across the lanes with a
		// multiply; the single element read stays correct under
		// cfg.bigendian because esil decodes its value
		ut64 spread = UT64_MAX / (((ut64)1 << (ebytes * 8)) - 1);
		const bool full = lanes * ebytes == 16;
		for (r = 0; r < nregs; r++) {
			const char *vbank, *vname;
			vector64_split_name (REG64 (r), &vbank, &vname);
			if (full) {
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,+,[%d],0x%" PFMT64x ",*,tmp,=,tmp,%s%sl,=,tmp,%s%sh,=",
					disp + (ut64)r * ebytes, base, ebytes, spread, vbank, vname, vbank, vname);
			} else {
				// the D forms leave the upper half to the zeroing below
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,+,[%d],0x%" PFMT64x ",*,tmp,=,tmp,%s%sl,=",
					disp + (ut64)r * ebytes, base, ebytes, spread, vbank, vname);
			}
			if (r + 1 < nregs) {
				COMMA (&op->esil);
			}
		}
	} else {
		for (k = 0; k < total; k++) {
			int rr, el;
			if (indexed) {
				rr = k;
				el = lane;
				off = disp + (ut64)k * ebytes;
			} else if (replicate) {
				rr = k / lanes;
				el = k % lanes;
				off = disp + (ut64)rr * ebytes; // re-read for each lane
			} else if (interleave) {
				rr = k % nregs;
				el = k / nregs;
				off = disp + (ut64)k * ebytes;
			} else {
				rr = k / lanes;
				el = k % lanes;
				off = disp + (ut64)k * ebytes;
			}
			if (k > 0) {
				COMMA (&op->esil);
			}
			if (is_store) {
				VECARG64_APPEND (&op->esil, rr, el, 0);
				r_strbuf_appendf (&op->esil, ",0x%" PFMT64x ",%s,+,=[%d]", off, base, ebytes);
			} else {
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,+,[%d],", off, base, ebytes);
				VEC64_DST_APPEND (&op->esil, rr, el);
				r_strbuf_append (&op->esil, ",=");
			}
		}
	}
	if (!is_store && !indexed && lanes * ebytes == 8) {
		// structures that only fill the low 64 bits of each register zero the
		// upper halves, for every register of the list; the zext pass skips
		// these instructions, so zero them all here
		for (r = 0; r < nregs; r++) {
			const char *vbank, *vname;
			vector64_split_name (REG64 (r), &vbank, &vname);
			r_strbuf_appendf (&op->esil, ",0,%s%sh,=", vbank, vname);
		}
	}
	bool wb = ISWRITEBACK64 ();
#if CS_API_MAJOR == 6
	// v6 flags lane-indexed structures as writeback even without a post operand
	wb = wb && (!indexed || OPCOUNT64 () > memi + 1 || MEMDISP64 (memi) != 0);
#endif
	if (wb) {
		st64 wboff;
		if (memi + 1 < argc && ISREG64 (memi + 1)) {
			r_strbuf_appendf (&op->esil, ",%s,%s,+,%s,=", REG64 (memi + 1), base, base);
		} else if (vec_ldst_wb (insn, &wboff) >= 0) {
			r_strbuf_appendf (&op->esil, ",0x%" PFMT64x ",%s,+,%s,=", (ut64)wboff, base, base);
		}
	}
}

// reverse bytes of the 64-bit chunk src into dst at the granularity the
// instruction mirrors over; the tmp staging lets src and dst alias (e.g. rev x0, x0)
static void arm64_esil_rev_dword(RStrBuf *sb, const char *src, const char *dst, int id) {
	switch (id) {
	case ARM64_INS_REV16:
		// REV16: swap bytes within each 16-bit halfword
		r_strbuf_appendf (sb,
			"8,0xff00ff00ff00ff00,%s,&,>>,tmp,=,"
			"8,0x00ff00ff00ff00ff,%s,&,<<,tmp,|=,tmp,%s,=",
			src, src, dst);
		break;
	case ARM64_INS_REV32:
		// REV32: reverse bytes within each 32-bit word
		r_strbuf_appendf (sb,
			"24,0x000000ff000000ff,%s,&,<<,tmp,=,"
			"16,0x000000ff000000ff,8,%s,>>,&,<<,tmp,|=,"
			"8,0x000000ff000000ff,16,%s,>>,&,<<,tmp,|=,"
			"0x000000ff000000ff,24,%s,>>,&,tmp,|=,tmp,%s,=",
			src, src, src, src, dst);
		break;
	default:
		// REV64: reverse bytes across the whole chunk
		r_strbuf_appendf (sb,
			"56,0xff,%s,&,<<,tmp,=,"
			"48,0xff,8,%s,>>,&,<<,tmp,|=,"
			"40,0xff,16,%s,>>,&,<<,tmp,|=,"
			"32,0xff,24,%s,>>,&,<<,tmp,|=,"
			"24,0xff,32,%s,>>,&,<<,tmp,|=,"
			"16,0xff,40,%s,>>,&,<<,tmp,|=,"
			"8,0xff,48,%s,>>,&,<<,tmp,|=,"
			"0xff,56,%s,>>,&,tmp,|=,tmp,%s,=",
			src, src, src, src, src, src, src, src, dst);
		break;
	}
}

// vector REV*: reverse the element-sized lanes within the chunk the
// instruction flips over (16 bits for REV16, 32 for REV32, 64 for REV64);
// same shift-OR lane moves as the merged vector REV32
static void arm64_esil_rev_vector(RAnalOp *op, csh *handle, cs_insn *insn) {
	cs_arm64_op src = INSOP64 (1);
	const int chunk_bits = (insn->id == ARM64_INS_REV16)? 16: (insn->id == ARM64_INS_REV32)? 32: 64;
	const int lane_bits = vector_size (&src);
	const int bits = vas_count (src.vas) * lane_bits;
	if (lane_bits < 8 || lane_bits >= chunk_bits || (bits != 64 && bits != 128)) {
		// reserved arrangement for this instruction, nothing to emulate
		return;
	}
	const int halves = bits / 64;
	const char *suffix[2] = { "l", "h" };
	const int lanes = 64 / lane_bits;
	const int flip = (chunk_bits / lane_bits) - 1;
	const char *vbank, *vname;
	vector64_split_name (REG64 (0), &vbank, &vname);
	int half, lane;
	for (half = 0; half < halves; half++) {
		r_strbuf_append (&op->esil, half? ",0": "0");
		for (lane = 0; lane < lanes; lane++) {
			COMMA (&op->esil);
			VEC64_APPEND (&op->esil, 1, half * lanes + (lane ^ flip));
			r_strbuf_appendf (&op->esil, ",%d,SWAP,<<,|", lane * lane_bits);
		}
		r_strbuf_appendf (&op->esil, ",%s%s%s,=", vbank, vname, suffix[half]);
	}
}

// apply a per-lane unary op over each vas lane of src into dst
static void arm64_esil_vec_unary(RAnalOp *op, csh *handle, cs_insn *insn) {
	cs_arm64_op src = INSOP64 (1);
	int lanes = vas_count (src.vas);
	int lane_bits = vector_size (&src);
	const int bits = lanes * lane_bits;
	int i;
	if (insn->id == ARM64_INS_RBIT && (lane_bits != 8 || (bits != 64 && bits != 128))) {
		// reserved arrangement for this instruction, nothing to emulate
		return;
	}
	for (i = 0; i < lanes; i++) {
		if (i > 0) {
			COMMA (&op->esil);
		}
		switch (insn->id) {
		case ARM64_INS_CNT:
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_append (&op->esil, ",POPCNT,");
			break;
		case ARM64_INS_CLS:
			// leading sign bits per lane: CLZ of x ^ (x << 1), with bit 0 set
			// to stop the count at lane_bits - 1; same trick as the scalar case
			r_strbuf_appendf (&op->esil, "%d,1,", lane_bits);
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_append (&op->esil, ",<<,");
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_append (&op->esil, ",^,1,|,CLZ,");
			break;
		case ARM64_INS_CLZ:
			r_strbuf_appendf (&op->esil, "%d,", lane_bits);
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_append (&op->esil, ",CLZ,");
			break;
		case ARM64_INS_FABS:
		case ARM64_INS_FNEG:
			r_strbuf_appendf (&op->esil, "0x%"PFMT64x",", insn->id == ARM64_INS_FABS
				? UT64_MAX >> (65 - lane_bits): (ut64)1 << (lane_bits - 1));
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_appendf (&op->esil, ",%s,", insn->id == ARM64_INS_FABS? "&": "^");
			break;
		case ARM64_INS_RBIT:
		{
			// reuse the scalar bit-reversal loop for the bits of this byte lane
			const char *prev = r_strbuf_get (&op->esil);
			int target = 4;
			const char *c;
			for (c = prev; c && *c; c++) {
				target += (*c == ',');
			}
			r_strbuf_append (&op->esil, "0,tmp,=,0,DUP,DUP,DUP,7,-,");
			VECARG64_APPEND (&op->esil, 1, i, 0);
			r_strbuf_appendf (&op->esil, ",>>,1,&,<<,tmp,+=,7,-,?{,++,%d,GOTO,},tmp,", target);
			break;
		}
		}
		VEC64_DST_APPEND (&op->esil, 0, i);
		r_strbuf_append (&op->esil, ",=");
	}
}

// SVE destinations use Z or P registers
static bool arm64_esil_sve_form(cs_insn *insn) {
#if CS_API_MAJOR > 4
	const int reg = INSOP64 (0).reg;
	return (reg >= ARM64_REG_Z0 && reg <= ARM64_REG_Z31) ||
		(reg >= ARM64_REG_P0 && reg <= ARM64_REG_P15);
#else
	return false;
#endif
}

static void arm64_emit_sve_unary(RAnalOp *op, const ut8 *buf) {
	r_strbuf_setf (&op->esil, "0x%08"PFMT32x",ARM64_SVE_UNARY", r_read_le32 (buf));
}

static int analop64_esil(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn) {
	r_strbuf_init (&op->esil);
	r_strbuf_set (&op->esil, "");

	const char *postfix = arm_prefix_cond (op, insn->detail->arm64.cc);
	const ut32 id = insn->id;

	switch (id) {
	case ARM64_INS_BRK:
		r_strbuf_setf (&op->esil, "0,%d,TRAP", (int) (IMM64 (0) & 0xffff));
		break;
	case ARM64_INS_SHA256SU0:
		r_strbuf_setf (&op->esil, "%d,%d,ARM64_SHA256SU0", atoi (REG64 (1) + 1), atoi (REG64 (0) + 1));
		break;
	case ARM64_INS_SHA256SU1:
	case ARM64_INS_SHA256H:
	case ARM64_INS_SHA256H2:
		r_strbuf_setf (&op->esil, "%d,%d,%d,%s", atoi (REG64 (2) + 1), atoi (REG64 (1) + 1), atoi (REG64 (0) + 1),
			insn->id == ARM64_INS_SHA256SU1? "ARM64_SHA256SU1": insn->id == ARM64_INS_SHA256H? "ARM64_SHA256H": "ARM64_SHA256H2");
		break;
	case ARM64_INS_MOVI: {
		cs_arm64_op dst = INSOP64 (0);
		const int bits = dst.vas? vector_size (&dst): REGBITS64 (0);
		const int lanes = dst.vas? vas_count (dst.vas): 1;
		if ((bits != 8 && bits != 16 && bits != 32 && bits != 64) || bits * lanes > 128) {
			break;
		}
		const ut64 value = SHIFTED_IMM64 (1, bits) & bitmask_by_width[bits - 1];
		ut64 half = 0;
		int shift;
		for (shift = 0; shift < 64; shift += bits) {
			half |= value << shift;
		}
		if (dst.vas) {
			const char *vbank, *vname;
			vector64_split_name (REG64 (0), &vbank, &vname);
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",%s%sl,=,0x%"PFMT64x",%s%sh,=", half, vbank, vname, bits * lanes == 128? half: 0, vbank, vname);
		} else {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",%s,=", half, REG64 (0));
		}
		break;
	}
	case ARM64_INS_CMHI: {
		const int bits = vector_size (&INSOP64 (1));
		const int lanes = vas_count (INSOP64 (1).vas);
		if ((bits != 8 && bits != 16 && bits != 32 && bits != 64) || bits * lanes < 64 || bits * lanes > 128) {
			break;
		}
		op->type = R_ANAL_OP_TYPE_CMP;
		int half, i;
		const int halves = bits * lanes / 64;
		for (half = 0; half < halves; half++) {
			r_strbuf_append (&op->esil, half? ",0": "0");
			for (i = 0; i < 64 / bits; i++) {
				r_strbuf_append (&op->esil, ",");
				VEC64_APPEND (&op->esil, 1, half * (64 / bits) + i);
				r_strbuf_append (&op->esil, ",");
				VEC64_APPEND (&op->esil, 2, half * (64 / bits) + i);
				r_strbuf_appendf (&op->esil, ",==,%d,$b,0x%"PFMT64x",*,%d,SWAP,<<,|", bits, bitmask_by_width[bits - 1], i * bits);
			}
		}
		const char *vbank, *vname;
		vector64_split_name (REG64 (0), &vbank, &vname);
		if (halves == 2) {
			r_strbuf_appendf (&op->esil, ",%s%sh,=", vbank, vname);
		} else {
			r_strbuf_appendf (&op->esil, ",0,%s%sh,=", vbank, vname);
		}
		r_strbuf_appendf (&op->esil, ",%s%sl,=", vbank, vname);
		break;
	}
	case ARM64_INS_UMINV: {
		const int bits = vector_size (&INSOP64 (1));
		const int lanes = vas_count (INSOP64 (1).vas);
		if ((bits != 8 && bits != 16 && bits != 32) || lanes < 4 || bits * lanes > 128) {
			break;
		}
		op->type = R_ANAL_OP_TYPE_MOV;
		r_strbuf_setf (&op->esil, "0x%"PFMT64x",tmp,=", bitmask_by_width[bits - 1]);
		int i;
		for (i = 0; i < lanes; i++) {
			r_strbuf_append (&op->esil, ",tmp,");
			VEC64_APPEND (&op->esil, 1, i);
			r_strbuf_appendf (&op->esil, ",==,%d,$b,?{,", bits);
			VEC64_APPEND (&op->esil, 1, i);
			r_strbuf_append (&op->esil, ",tmp,=,}");
		}
		r_strbuf_appendf (&op->esil, ",tmp,%s,=", REG64 (0));
		break;
	}
	case ARM64_INS_REV:
	case ARM64_INS_REV64:
	{
		cs_arm64_op src = INSOP64 (1);
		if (arm64_esil_sve_form (insn)) {
			break;
		}
		if (is_vector_op (&src)) {
			arm64_esil_rev_vector (op, handle, insn);
		} else if (REGSIZE64 (1) == 8) {
			arm64_esil_rev_dword (&op->esil, REG64 (1), REG64 (0), insn->id);
		} else {
			// REV Wd, Wn reverses the whole word
			r_strbuf_setf (&op->esil,
				"24,0xff,%s,&,<<,tmp,=,"
				"16,0xff,8,%s,>>,&,<<,tmp,|=,"
				"8,0xff,16,%s,>>,&,<<,tmp,|=,"
				"0xff,24,%s,>>,&,tmp,|=,tmp,%s,=",
				REG64 (1), REG64 (1), REG64 (1), REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_REV32:
	{
		cs_arm64_op src = INSOP64 (1);
		if (is_vector_op (&src)) {
			arm64_esil_rev_vector (op, handle, insn);
		} else {
			arm64_esil_rev_dword (&op->esil, REG64 (1), REG64 (0), insn->id);
		}
		break;
	}
	case ARM64_INS_REV16:
	{
		cs_arm64_op src = INSOP64 (1);
		if (is_vector_op (&src)) {
			arm64_esil_rev_vector (op, handle, insn);
		} else if (REGSIZE64 (1) == 8) {
			arm64_esil_rev_dword (&op->esil, REG64 (1), REG64 (0), insn->id);
		} else {
			// REV16 Wd, Wn swaps bytes within each 16-bit halfword of the word
			r_strbuf_setf (&op->esil,
				"8,0xff00ff00,%s,&,>>,tmp,=,"
				"8,0x00ff00ff,%s,&,<<,tmp,|=,tmp,%s,=",
				REG64 (1), REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_ADR:
		// TODO: must be 21bit signed
		r_strbuf_setf (&op->esil,
			"%"PFMT64d",%s,=", IMM64 (1), REG64 (0));
		break;
	case ARM64_INS_SMADDL:
		r_strbuf_setf (&op->esil, "%d,%s,~,%d,%s,~,*,%s,+,%s,=",
			REGBITS64 (1), REG64 (2), REGBITS64 (1), REG64 (1), REG64 (3), REG64 (0));
		break;
	case ARM64_INS_SMSUBL:
		r_strbuf_setf (&op->esil, "%d,%s,~,%d,%s,~,*,%s,-,%s,=",
			REGBITS64 (1), REG64 (2), REGBITS64 (1), REG64 (1), REG64 (3), REG64 (0));
		break;
	case ARM64_INS_UMADDL:
#if CS_API_MAJOR >= 6
	case ARM64_INS_MADDPT:
#endif
	case ARM64_INS_MADD:
		r_strbuf_setf (&op->esil, "%s,%s,*,%s,+,%s,=",
			REG64 (2), REG64 (1), REG64 (3), REG64 (0));
		break;
	case ARM64_INS_UMSUBL:
#if CS_API_MAJOR >= 6
	case ARM64_INS_MSUBPT:
#endif
	case ARM64_INS_MSUB:
		r_strbuf_setf (&op->esil, "%s,%s,*,%s,-,%s,=",
			REG64 (2), REG64 (1), REG64 (3), REG64 (0));
		break;
#if CS_API_MAJOR < 6
	// capstone 6 has no ids for these, it reports them as aliases of umsubl and smsubl
	case ARM64_INS_UMNEGL:
#endif
	case ARM64_INS_MNEG:
		r_strbuf_setf (&op->esil, "%s,%s,*,0,-,%s,=",
			REG64 (2), REG64 (1), REG64 (0));
		break;
#if CS_API_MAJOR < 6
	case ARM64_INS_SMNEGL:
		r_strbuf_setf (&op->esil, "%d,%s,~,%d,%s,~,*,0,-,%s,=",
			REGBITS64 (1), REG64 (2), REGBITS64 (1), REG64 (1), REG64 (0));
		break;
#endif
#if CS_API_MAJOR >= 6
	case ARM64_INS_ADDPT:
		if (REG64 (0)[0] != 'z') {
			OPCALL ("+");
		}
		break;
#endif
#if CS_API_MAJOR > 4
	case ARM64_INS_ADDG:
#endif
	case ARM64_INS_ADD:
		OPCALL ("+");
		break;
	case ARM64_INS_ADC:
		r_strbuf_setf (&op->esil, "cf,%s,+,%s,+,%s,=",
			REG64 (2), REG64 (1), REG64 (0));
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_SUBG:
		// Model address subtraction without the system-controlled tag selection.
		OPCALL ("-");
		break;
	case ARM64_INS_SUBP:
		arm64_subp_esil (op, handle, insn, false, false);
		break;
	case ARM64_INS_SUBPS:
		arm64_subp_esil (op, handle, insn, true, false);
		break;
#if CS_API_MAJOR == 5
	case ARM64_INS_CMPP:
		arm64_subp_esil (op, handle, insn, true, true);
		break;
#endif
#endif
#if CS_API_MAJOR >= 6
	case ARM64_INS_SUBPT:
		if (REG64 (0)[0] != 'z') {
			OPCALL ("-");
		}
		break;
#endif
	case ARM64_INS_SUB:
		OPCALL ("-");
		break;
	case ARM64_INS_SBC:
	case ARM64_INS_NGC: {
		// rd = rn + ~rm + C; ngc is the rn=xzr form
		const bool ngc = OPCOUNT64 () == 2;
		const char *rn = ngc? "0": REG64 (1);
		const char *rm = ngc? REG64 (1): REG64 (2);
		r_strbuf_setf (&op->esil, "cf,%s,-1,^,+,%s,+,%s,=", rm, rn, REG64 (0));
		break;
	}
	case ARM64_INS_NGCS:
#if CS_API_MAJOR > 4
	case ARM64_INS_SBCS:
#endif
	{
		// AddWithCarry (rn, ~rm, C) like ADCS; V reduces to ((rn^rm)&(rn^r))>>msb
		const int bits = REGBITS64 (0);
		const bool ngc = OPCOUNT64 () == 2;
		const char *rn = ngc? "0": REG64 (1);
		const char *rm = ngc? REG64 (1): REG64 (2);
		char sum[80];
		if (bits == 32) {
			snprintf (sum, sizeof (sum), "0xffffffff,cf,%s,-1,^,+,%s,+,&", rm, rn);
		} else {
			snprintf (sum, sizeof (sum), "cf,%s,-1,^,+,%s,+", rm, rn);
		}
		r_strbuf_setf (&op->esil,
			"0,%s,==,$z,zf,:=,%d,$s,nf,:=,"
			"%s,%s,==,%d,$b,cf,%s,%s,^,!,&,|,"
			"%d,%s,%s,^,%s,%s,^,&,>>,vf,:=,"
			"cf,%s,-1,^,+,%s,+,%s,=,cf,:=",
			sum, bits - 1,
			rn, sum, bits, rn, sum,
			bits - 1, rm, rn, sum, rn,
			rm, rn, REG64 (0));
		break;
	}
	case ARM64_INS_SMULL2:
	case ARM64_INS_SMULL:
		OPCALL_SIGN ("*", REGBITS64 (1));
		break;
	case ARM64_INS_UMULL2:
	case ARM64_INS_UMULL:
	case ARM64_INS_MUL:
		OPCALL ("*");
		break;
	case ARM64_INS_UMULH:
		r_strbuf_setf (&op->esil, "%s,%s,L*,POP,%s,=",
			REG64 (2), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_SMULH:
		// the unsigned high half, corrected by the sign of each source
		r_strbuf_setf (&op->esil, "63,%s,>>,%s,*,63,%s,>>,%s,*,+,%s,%s,L*,POP,-,%s,=",
			REG64 (1), REG64 (2), REG64 (2), REG64 (1), REG64 (2), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_AND:
		OPCALL ("&");
		break;
	case ARM64_INS_ORR:
		OPCALL ("|");
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_NAND:
		OPCALL_NEG ("&");
		break;
	case ARM64_INS_ADDS:
		OPCALL_FLAGS ("+", 'a');
		break;
	case ARM64_INS_ADCS: {
		const int bits = REGBITS64 (0);
		char sum[64];
		if (bits == 32) {
			snprintf (sum, sizeof (sum), "0xffffffff,cf,%s,+,%s,+,&", REG64 (2), REG64 (1));
		} else {
			snprintf (sum, sizeof (sum), "cf,%s,+,%s,+", REG64 (2), REG64 (1));
		}
		// C=(r<a)|(cf&(r==a)) and V=(~(a^b)&(a^r))>>msb; the new carry stays on the stack until the sum stored below has read the old cf
		r_strbuf_setf (&op->esil,
			"0,%s,==,$z,zf,:=,%d,$s,nf,:=,"
			"%s,%s,==,%d,$b,cf,%s,%s,^,!,&,|,"
			"%d,%s,%s,^,-1,^,%s,%s,^,&,>>,vf,:=,"
			"cf,%s,+,%s,+,%s,=,cf,:=",
			sum, bits - 1,
			REG64 (1), sum, bits, REG64 (1), sum,
			bits - 1, REG64 (2), REG64 (1), sum, REG64 (1),
			REG64 (2), REG64 (1), REG64 (0));
		break;
	}
	case ARM64_INS_SUBS:
		OPCALL_FLAGS ("-", 's');
		break;
	case ARM64_INS_ANDS:
		OPCALL_FLAGS ("&", 'l');
		break;
	case ARM64_INS_BICS:
	case ARM64_INS_NANDS:
		OPCALL_NEG_FLAGS ("&", 'l');
		break;
	case ARM64_INS_ORRS:
		OPCALL_FLAGS ("|", 'l');
		break;
	case ARM64_INS_EORS:
		OPCALL_FLAGS ("^", 'l');
		break;
	case ARM64_INS_ORNS:
		OPCALL_NEG_FLAGS ("|", 'l');
		break;
#endif
	case ARM64_INS_EOR:
		OPCALL ("^");
		break;
	case ARM64_INS_ORN:
		OPCALL_NEG ("|");
		break;
	case ARM64_INS_EON:
		OPCALL_NEG ("^");
		break;
	case ARM64_INS_LSR:
	{
		const char *r0 = REG64 (0);
		const char *r1 = REG64 (1);
		const int size = REGSIZE64 (0)*8;

		if (ISREG64(2)) {
			if (LSHIFT2_64 (2) || EXT64 (2)) {
				ARG64_APPEND (&op->esil, 2);
				r_strbuf_appendf (&op->esil, ",%d,%%,%s,>>,%s,=", size, r1, r0);
			} else {
				const char *r2 = REG64 (2);
				r_strbuf_setf (&op->esil, "%d,%s,%%,%s,>>,%s,=", size, r2, r1, r0);
			}
		} else {
			ut64 i2 = IMM64 (2);
			r_strbuf_setf (&op->esil, "%"PFMT64d",%s,>>,%s,=", i2 % (ut64)size, r1, r0);
		}
		//OPCALL (">>");
		break;
	}
	case ARM64_INS_LSL:
	{
		const char *r0 = REG64 (0);
		const char *r1 = REG64 (1);
		const int size = REGSIZE64 (0)*8;

		if (ISREG64 (2)) {
			if (LSHIFT2_64 (2) || EXT64 (2)) {
				ARG64_APPEND (&op->esil, 2);
				r_strbuf_appendf (&op->esil, ",%d,%%,%s,<<,%s,=", size, r1, r0);
			} else {
				const char *r2 = REG64 (2);
				r_strbuf_setf (&op->esil, "%d,%s,%%,%s,<<,%s,=", size, r2, r1, r0);
			}
		} else {
			ut64 i2 = IMM64 (2);
			r_strbuf_setf (&op->esil, "%"PFMT64d",%s,<<,%s,=", i2 % (ut64)size, r1, r0);
		}
		//OPCALL ("<<");
		break;
	}
	case ARM64_INS_ROR:
		OPCALL ("ROR");
		break;
	case ARM64_INS_NOP:
		r_strbuf_set (&op->esil, ",");
		break;
	case ARM64_INS_INS:
		// v5 reports the indexed ins forms as MOV, v4 and v6 keep the INS id
	case ARM64_INS_MOV:
	case ARM64_INS_FMOV:
	{
		cs_arm64_op dst = INSOP64 (0);
		cs_arm64_op src = INSOP64 (1);

		if (dst.vas && src.vas && dst.vector_index == -1 && src.vector_index == -1) {
			const char *sbank, *sname, *dbank, *dname;
			vector64_split_name (REG64 (1), &sbank, &sname);
			vector64_split_name (REG64 (0), &dbank, &dname);
			r_strbuf_setf (&op->esil, "%s%sh,%s%sh,=,%s%sl,%s%sl,=",
				sbank, sname, dbank, dname, sbank, sname, dbank, dname);
		} else {
			// lane insert; src and destination lanes come from each operand's
			// vector_index (e.g. ins v0.s[1], v1.s[2])
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_append (&op->esil, ",");
			VEC64_DST_APPEND (&op->esil, 0, -1);
			r_strbuf_append (&op->esil, ",=");
		}
		break;
	}
	case ARM64_INS_FCMP:
	case ARM64_INS_FCMPE:
	case ARM64_INS_FCCMP:
	case ARM64_INS_FCCMPE:
		// setf would wipe the cond guard emitted before the switch
		if (ISREG64 (1)) {
			// an unordered compare sets NZCV=0011, so vf feeds cf
			r_strbuf_appendf (&op->esil,
				"%d,%s,F2D,NAN,%d,%s,F2D,NAN,|,vf,:="
				",%d,%s,F2D,%d,%s,F2D,F==,zf,:="
				",%d,%s,F2D,%d,%s,F2D,F<,nf,:="
				",nf,!,vf,|,cf,:=",
				REGBITS64 (1), REG64 (1), REGBITS64 (1), REG64 (0),
				REGBITS64 (1), REG64 (1), REGBITS64 (1), REG64 (0),
				REGBITS64 (1), REG64 (1), REGBITS64 (1), REG64 (0)
			);
		} else {
			// operand 1 is an fp immediate, width comes from op 0
			r_strbuf_appendf (&op->esil,
				"%d,%s,F2D,NAN,vf,:="
				",0,I2D,%d,%s,F2D,F==,zf,:="
				",0,I2D,%d,%s,F2D,F<,nf,:="
				",nf,!,vf,|,cf,:=",
				REGBITS64 (0), REG64 (0),
				REGBITS64 (0), REG64 (0),
				REGBITS64 (0), REG64 (0)
			);
		}

		// an AL cond opens no ?{, so there is no else arm
		if (*postfix && (insn->id == ARM64_INS_FCCMP || insn->id == ARM64_INS_FCCMPE)) {
			r_strbuf_appendf (&op->esil, ",}{,pstate,1,28,1,<<,-,&,0x%"PFMT64x",|,pstate,:=", IMM64 (2) << 28);
		}
		break;
	case ARM64_INS_FCVT:
		r_strbuf_setf (&op->esil, "%d,%d,%s,F2D,D2F,%s,=",
			REGBITS64 (0), REGBITS64 (1), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_SCVTF:
	case ARM64_INS_UCVTF:
		r_strbuf_setf (&op->esil, "%d,", REGBITS64 (0));
		if (id == ARM64_INS_SCVTF) {
			ARG64_SIGN_APPEND (&op->esil, 1, REGBITS64 (1));
			r_strbuf_append (&op->esil, ",I2D");
		} else {
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_append (&op->esil, ",U2D");
		}
		if (OPCOUNT64 () > 2 && ISIMM64 (2)) {
			r_strbuf_appendf (&op->esil, ",0x%"PFMT64x",SWAP,F/", ((ut64)1023 + IMM64 (2)) << 52);
		}
		r_strbuf_append (&op->esil, ",D2F,");
		VEC64_DST_APPEND (&op->esil, 0, -1);
		r_strbuf_append (&op->esil, ",=");
		break;
	case ARM64_INS_FCVTAU:
	case ARM64_INS_FCVTAS:
	case ARM64_INS_FCVTMU:
	case ARM64_INS_FCVTMS:
	case ARM64_INS_FCVTNU:
	case ARM64_INS_FCVTNS:
	case ARM64_INS_FCVTPU:
	case ARM64_INS_FCVTPS:
	case ARM64_INS_FCVTZU:
	case ARM64_INS_FCVTZS: {
		// z truncates in D2xS; a, m, p and n round first (n rounds ties away, not to even)
		const bool usig = id == ARM64_INS_FCVTZU || id == ARM64_INS_FCVTAU || id == ARM64_INS_FCVTMU
			|| id == ARM64_INS_FCVTNU || id == ARM64_INS_FCVTPU;
		const char sign = usig? 'U': 'I';
		const char *rounder = (id == ARM64_INS_FCVTMS || id == ARM64_INS_FCVTMU)? ",FLOOR"
			: (id == ARM64_INS_FCVTPS || id == ARM64_INS_FCVTPU)? ",CEIL"
			: (id == ARM64_INS_FCVTZS || id == ARM64_INS_FCVTZU)? "": ",ROUND";
		r_strbuf_setf (&op->esil, "%d,", REGBITS64 (1));
		ARG64_APPEND (&op->esil, 1);
		r_strbuf_append (&op->esil, ",F2D");
		if (OPCOUNT64 () > 2 && ISIMM64 (2)) {
			r_strbuf_appendf (&op->esil, ",0x%"PFMT64x",F*", ((ut64)1023 + IMM64 (2)) << 52);
		}
		r_strbuf_appendf (&op->esil, "%s,%d,D2%cS,", rounder, REGBITS64 (0), sign);
		VEC64_DST_APPEND (&op->esil, 0, -1);
		r_strbuf_append (&op->esil, ",=");
		break;
	}
	case ARM64_INS_FRINTA:
	case ARM64_INS_FRINTI:
	case ARM64_INS_FRINTN:
	case ARM64_INS_FRINTX:
	case ARM64_INS_FRINTZ:
	case ARM64_INS_FRINTP:
	case ARM64_INS_FRINTM:
	{
		char* rounder = "ROUND";
		if (insn->id == ARM64_INS_FRINTM) {
			rounder = "FLOOR";
		} else if (insn->id == ARM64_INS_FRINTP) {
			rounder = "CEIL";
		}
		r_strbuf_setf (&op->esil, "%d,DUP,", REGBITS64 (1));
		ARG64_APPEND (&op->esil, 1);
		r_strbuf_appendf (&op->esil, ",F2D,%s,D2F,", rounder);
		VEC64_DST_APPEND (&op->esil, 0, -1);
		r_strbuf_append (&op->esil, ",=");
		break;
	}
	case ARM64_INS_FABS:
	case ARM64_INS_FNEG:
	{
		if (arm64_esil_sve_form (insn)) {
			arm64_emit_sve_unary (op, buf);
			break;
		}
		cs_arm64_op dst = INSOP64 (0);
		if (is_vector_op (&dst)) {
			arm64_esil_vec_unary (op, handle, insn);
		} else {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",%s,%s,%s,=",
				id == ARM64_INS_FABS? UT64_MAX >> (65 - REGBITS64 (1)): (ut64)1 << (REGBITS64 (1) - 1),
				REG64 (1), id == ARM64_INS_FABS? "&": "^", REG64 (0));
		}
		break;
	}
	case ARM64_INS_FSQRT:
		if (!is_vector_op (&INSOP64 (0))) {
			r_strbuf_setf (&op->esil, "%d,DUP,", REGBITS64 (1));
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_append (&op->esil, ",F2D,SQRT,D2F,");
			VEC64_DST_APPEND (&op->esil, 0, -1);
			r_strbuf_append (&op->esil, ",=");
		}
		break;
	case ARM64_INS_FMINNM: // the NaN operand loses, unlike fmin
	case ARM64_INS_FMIN:
		r_strbuf_setf (&op->esil, "%d,%s,F2D,%d,%s,F2D,F<,?{,%s,}{,%s,},%s,=",
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (1), REG64 (2), REG64 (0));
		break;
	case ARM64_INS_FMAXNM:
	case ARM64_INS_FMAX:
		r_strbuf_setf (&op->esil, "%d,%s,F2D,%d,%s,F2D,F<,!,?{,%s,}{,%s,},%s,=",
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (1), REG64 (2), REG64 (0));
		break;
	case ARM64_INS_FADD:
		FPOPCALL ("+");
		break;
	case ARM64_INS_FSUB:
		FPOPCALL ("-");
		break;
	case ARM64_INS_FMUL:
		FPOPCALL ("*");
		break;
	case ARM64_INS_FNMUL:
		FPOPCALL_NEGATE ("*");
		break;
	case ARM64_INS_FMADD:
		r_strbuf_setf (&op->esil, "%d,DUP,%s,F2D,%d,%s,F2D,%d,%s,F2D,F*+,D2F,%s,=",
			REGBITS64 (3), REG64 (3),
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_FNMADD:
		r_strbuf_setf (&op->esil, "%d,DUP,%s,F2D,-F,%d,%s,F2D,%d,%s,F2D,-F,F*+,D2F,%s,=",
			REGBITS64 (3), REG64 (3),
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_FMSUB:
		r_strbuf_setf (&op->esil, "%d,DUP,%s,F2D,%d,%s,F2D,%d,%s,F2D,-F,F*+,D2F,%s,=",
			REGBITS64 (3), REG64 (3),
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_FNMSUB:
		r_strbuf_setf (&op->esil, "%d,DUP,%s,F2D,-F,%d,%s,F2D,%d,%s,F2D,F*+,D2F,%s,=",
			REGBITS64 (3), REG64 (3),
			REGBITS64 (2), REG64 (2),
			REGBITS64 (1), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_FDIV:
		FPOPCALL ("/");
		break;
	case ARM64_INS_SDIV:
		r_strbuf_setf (&op->esil, "%s,!,?{,0,%s,=,}{,", REG64 (2), REG64 (0));
		OPCALL_SIGN ("~/", REGBITS64 (1));
		r_strbuf_append (&op->esil, ",}");
		break;
	case ARM64_INS_UDIV:
		/* TODO: support WZR XZR to specify 32, 64bit op */
		// arm64 does not have a div-by-zero exception, just quietly sets R0 to 0
		r_strbuf_setf (&op->esil, "%s,!,?{,0,%s,=,}{,", REG64 (2), REG64 (0));
		OPCALL("/");
		r_strbuf_append (&op->esil, ",}");
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_BRAA:
	case ARM64_INS_BRAAZ:
	case ARM64_INS_BRAB:
	case ARM64_INS_BRABZ:
#endif
	case ARM64_INS_BR:
		r_strbuf_setf (&op->esil, "%s,pc,:=", REG64 (0));
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_BC:
#endif
	case ARM64_INS_B:
		/* capstone precompute resulting address, using PC + IMM */
		r_strbuf_appendf (&op->esil, "%"PFMT64d",pc,:=", IMM64 (0));
		break;
	case ARM64_INS_BL:
		r_strbuf_setf (&op->esil, "pc,lr,:=,%"PFMT64d",pc,:=", IMM64 (0));
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_BLRAA:
	case ARM64_INS_BLRAAZ:
	case ARM64_INS_BLRAB:
	case ARM64_INS_BLRABZ:
#endif
	case ARM64_INS_BLR:
		r_strbuf_setf (&op->esil, "pc,lr,:=,%s,pc,:=", REG64 (0));
		break;
	case ARM64_INS_CLZ:
	{
		cs_arm64_op src = INSOP64 (1);
		if (arm64_esil_sve_form (insn)) {
			break;
		}
		if (is_vector_op (&src)) {
			arm64_esil_vec_unary (op, handle, insn);
		} else {
			r_strbuf_setf (&op->esil, "%d,%s,CLZ,%s,=",
				8 * REGSIZE64 (0), REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_CLS:
	{
		cs_arm64_op src = INSOP64 (1);
		if (arm64_esil_sve_form (insn)) {
			break;
		}
		if (is_vector_op (&src)) {
			arm64_esil_vec_unary (op, handle, insn);
		} else {
			// leading sign bits: CLZ of x ^ (x << 1), with bit 0 set to stop the count at size - 1
			r_strbuf_setf (&op->esil, "%d,1,%s,<<,%s,^,1,|,CLZ,%s,=",
				8 * REGSIZE64 (0), REG64 (1), REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_CNT:
	{
		cs_arm64_op src = INSOP64 (1);
		// scalar cnt is a base A64 instruction gated by FEAT_CSSC, which the
		// bundled capstone does not decode, so only the vector form lands here
		if (is_vector_op (&src)) {
			arm64_esil_vec_unary (op, handle, insn);
		}
		break;
	}
	case ARM64_INS_LDRH:
	case ARM64_INS_LDUR:
	case ARM64_INS_LDURB:
	case ARM64_INS_LDURH:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDRAA:
	case ARM64_INS_LDRAB:
#endif
	case ARM64_INS_LDR:
	case ARM64_INS_LDRB:
	case ARM64_INS_LDXR:
	case ARM64_INS_LDXRB:
	case ARM64_INS_LDXRH:
	case ARM64_INS_LDAXR:
	case ARM64_INS_LDAXRB:
	case ARM64_INS_LDAXRH:
	case ARM64_INS_LDAR:
	case ARM64_INS_LDARB:
	case ARM64_INS_LDARH:
	{
		const int size = op->ptrsize;
		if (ISMEM64 (1)) {
			if (HASMEMINDEX64 (1)) {
				if (LSHIFT2_64 (1) || EXT64 (1)) {
					ARG64_APPEND (&op->esil, 1);
					r_strbuf_appendf (&op->esil, ",%s,+,[%d],%s,=",
							MEMBASE64 (1), size, REG64 (0));
				} else {
					r_strbuf_appendf (&op->esil, "%s,%s,+,[%d],%s,=",
							MEMBASE64 (1), MEMINDEX64 (1), size, REG64 (0));
				}
			} else {
				if (LSHIFT2_64 (1)) {
					r_strbuf_appendf (&op->esil, "%s,%d,%"PFMT64d",%s,+",
							MEMBASE64 (1), LSHIFT2_64 (1), MEMDISP64 (1), DECODE_SHIFT64 (1));
				} else if ((int)MEMDISP64 (1) < 0) {
					r_strbuf_appendf (&op->esil, "%"PFMT64d",%s,-",
							-(st64)MEMDISP64 (1), MEMBASE64 (1));
				} else {
					r_strbuf_appendf (&op->esil, "%"PFMT64d",%s,+",
							MEMDISP64 (1), MEMBASE64 (1));
				}
				r_strbuf_append (&op->esil, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64 ()) {
					r_strbuf_appendf (&op->esil, ",tmp,%s,=", REG64 (1));
				}

				r_strbuf_appendf (&op->esil, ",[%d],%s,=", size, REG64 (0));

				if (ISPOSTINDEX64 ()) {
					if (ISREG64 (2)) { // not sure if register valued post indexing exists?
						r_strbuf_appendf (&op->esil, ",tmp,%s,+,%s,=", REG64 (2), REG64 (1));
					} else {
						r_strbuf_appendf (&op->esil, ",tmp,%"PFMT64d",+,%s,=", IMM64 (2), REG64 (1));
					}
				}
			}
		} else {
			if (ISREG64 (1)) {
				if (OPCOUNT64 () == 2) {
					r_strbuf_setf (&op->esil, "%s,[%d],%s,=",
						REG64 (1), size, REG64 (0));
				} else if (OPCOUNT64 () == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64 (2)) {
						r_strbuf_setf (&op->esil, "%s,%s,+,[%d],%s,=",
							REG64 (1), REG64 (2), size, REG64 (0));
					}
				}
			} else {
				r_strbuf_setf (&op->esil, "%"PFMT64d",[%d],%s,=",
					IMM64 (1), size, REG64 (0));
			}
		}
		break;
	}
	case ARM64_INS_LDRSB:
	case ARM64_INS_LDRSH:
	case ARM64_INS_LDRSW:
	case ARM64_INS_LDURSB:
	case ARM64_INS_LDURSH:
	case ARM64_INS_LDURSW:
	{
		// handle the sign extended instrs here
		int size = 0;
		switch (insn->id) {
		case ARM64_INS_LDRSB:
		case ARM64_INS_LDURSB:
			size = 1;
			break;
		case ARM64_INS_LDRSH:
		case ARM64_INS_LDURSH:
			size = 2;
			break;
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDURSW:
			size = 4;
			break;
		default:
			size = REGSIZE64 (0);
			break;
		}
		op->ptrsize = size;
		if (ISMEM64 (1)) {
			if (HASMEMINDEX64 (1)) {
				if (LSHIFT2_64 (1) || EXT64 (1)) {
					r_strbuf_appendf (&op->esil, "%d,%s,", size*8, MEMBASE64 (1));
					ARG64_APPEND (&op->esil, 1);
					r_strbuf_appendf (&op->esil, ",+,[%d],~,%s,=", size, REG64 (0));
				} else {
					r_strbuf_appendf (&op->esil, "%d,%s,%s,+,[%d],~,%s,=",
							size*8, MEMBASE64 (1), MEMINDEX64 (1), size, REG64 (0));
				}
			} else {
				if (LSHIFT2_64 (1)) {
					r_strbuf_appendf (&op->esil, "%d,%s,%d,%"PFMT64d",%s",
							size*8, MEMBASE64 (1), LSHIFT2_64 (1), MEMDISP64 (1), DECODE_SHIFT64 (1));
				} else if ((int)MEMDISP64 (1) < 0) {
					r_strbuf_appendf (&op->esil, "%d,%"PFMT64d",%s,-",
							size*8, -(st64)MEMDISP64 (1), MEMBASE64 (1));
				} else {
					r_strbuf_appendf (&op->esil, "%d,%"PFMT64d",%s,+",
							size*8, MEMDISP64 (1), MEMBASE64 (1));
				}

				r_strbuf_append (&op->esil, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64 ()) {
					r_strbuf_appendf (&op->esil, ",tmp,%s,=", REG64 (1));
				}

				r_strbuf_appendf (&op->esil, ",[%d],~,%s,=", size, REG64 (0));

				if (ISPOSTINDEX64 ()) {
					if (ISREG64 (2)) { // not sure if register valued post indexing exists?
						r_strbuf_appendf (&op->esil, ",tmp,%s,+,%s,=", REG64 (2), REG64 (1));
					} else {
						r_strbuf_appendf (&op->esil, ",tmp,%"PFMT64d",+,%s,=", IMM64 (2), REG64 (1));
					}
				}
			}
			op->refptr = 4;
		} else {
			if (ISREG64 (1)) {
				if (OPCOUNT64 () == 2) {
					r_strbuf_setf (&op->esil, "%d,%s,[%d],~,%s,=",
						size * 8, REG64 (1), size, REG64 (0));
				} else if (OPCOUNT64 () == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64 (2)) {
						r_strbuf_setf (&op->esil, "%d,%s,%s,+,[%d],~,%s,=",
							size * 8, REG64 (1), REG64 (2), size, REG64 (0));
					}
				}
			} else {
				r_strbuf_setf (&op->esil, "%d,%"PFMT64d",[%d],~,%s,=",
					size * 8, IMM64 (1), size, REG64 (0));
			}
		}
		break;
	}
	case ARM64_INS_CCMP:
	case ARM64_INS_CMP: // cmp w8, 0xd
		ARG64_APPEND (&op->esil, 1);
		COMMA (&op->esil);
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_appendf (&op->esil, ",==,$z,zf,:=,%d,$s,nf,:=,%d,$b,!,cf,:=,%d,",
			REGBITS64 (0) - 1, REGBITS64 (0), REGBITS64 (0) - 1);
		// $o after == is unsound for subtraction, V needs ((a^b)&(a^(a-b)))>>msb
		ARG64_APPEND (&op->esil, 1);
		COMMA (&op->esil);
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_append (&op->esil, ",^,");
		ARG64_APPEND (&op->esil, 1);
		COMMA (&op->esil);
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_append (&op->esil, ",-,");
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_append (&op->esil, ",^,&,>>,1,&,vf,:=");

		// an AL cond opens no ?{, so there is no else arm
		if (*postfix && insn->id == ARM64_INS_CCMP) {
			r_strbuf_appendf (&op->esil, ",}{,pstate,1,28,1,<<,-,&,28,%"PFMT64d",<<,|,pstate,:=", IMM64 (2));
		}
		break;
	case ARM64_INS_CMN:
	case ARM64_INS_CCMN:
		// negate the src operand so old/cur describe the addition
		ARG64_APPEND (&op->esil, 1);
		r_strbuf_append (&op->esil, ",-1,*");
		COMMA (&op->esil);
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_appendf (&op->esil, ",==,$z,zf,:=,%d,$s,nf,:=,%d,$c,cf,:=,%d,$o,vf,:=",
			REGBITS64 (0) - 1, REGBITS64 (0) - 1, REGBITS64 (0) - 1);

		// an AL cond opens no ?{, so there is no else arm
		if (*postfix && insn->id == ARM64_INS_CCMN) {
			r_strbuf_appendf (&op->esil, ",}{,pstate,1,28,1,<<,-,&,28,%"PFMT64d",<<,|,pstate,:=", IMM64 (2));
		}
		break;
	case ARM64_INS_TST: // tst w8, 0xd
		r_strbuf_append (&op->esil, "0,");
		ARG64_APPEND (&op->esil, 1);
		COMMA (&op->esil);
		ARG64_APPEND (&op->esil, 0);
		r_strbuf_appendf (&op->esil,
			",&,==" // (Wn & #imm) == 0
			// NZCV := result<datasize-1>:IsZeroBit(result):'00'
			",%d,$s,nf,:="
			",$z,zf,:="
			",0,cf,:="
			",0,vf,:=",
			REGBITS64 (0) - 1);
		break;
	case ARM64_INS_FCSEL:
	case ARM64_INS_CSEL: // csel Wd, Wn, Wm --> Wd := (cond) ? Wn : Wm
		arm64_esil_cond_select (op, postfix, REG64 (1), REG64 (2), REG64 (0));
		postfix = "";
		break;
	case ARM64_INS_CSET: // cset Wd --> Wd := (cond) ? 1 : 0
		arm64_esil_cond_select (op, postfix, "1", "0", REG64 (0));
		postfix = "";
		break;
	case ARM64_INS_CSETM: // csetm Wd --> Wd := (cond) ? -1 : 0
		arm64_esil_cond_select (op, postfix, REGBITS64 (0) == 32 ? "0xffffffff" : "-1", "0", REG64 (0));
		postfix = "";
		break;
	case ARM64_INS_CINC: // cinc Wd, Wn --> Wd := (cond) ? (Wn+1) : Wn
	case ARM64_INS_CINV: // cinv Wd, Wn --> Wd := (cond) ? NOT(Wn) : Wn
	case ARM64_INS_CNEG: // cneg Wd, Wn --> Wd := (cond) ? -Wn : Wn
		{
			char *alt = r_str_newf (arm64_esil_cond_alt (insn->id), REG64 (1));
			arm64_esil_cond_select (op, postfix, alt, REG64 (1), REG64 (0));
			free (alt);
		}
		postfix = "";
		break;
	case ARM64_INS_CSINC: // csinc Wd, Wn, Wm --> Wd := (cond) ? Wn : (Wm+1)
	case ARM64_INS_CSINV: // csinv Wd, Wn, Wm --> Wd := (cond) ? Wn : NOT(Wm)
	case ARM64_INS_CSNEG: // csneg Wd, Wn, Wm --> Wd := (cond) ? Wn : -Wm
		{
			char *alt = r_str_newf (arm64_esil_cond_alt (insn->id), REG64 (2));
			arm64_esil_cond_select (op, postfix, REG64 (1), alt, REG64 (0));
			free (alt);
		}
		postfix = "";
		break;
	case ARM64_INS_STXRB:
	case ARM64_INS_STXRH:
	case ARM64_INS_STXR:
	case ARM64_INS_STLXR:
	case ARM64_INS_STLXRH:
	case ARM64_INS_STLXRB:
	{
		int size = REGSIZE64 (1);
		switch (insn->id) {
			case ARM64_INS_STLXRB:
			case ARM64_INS_STXRB:
				size = 1;
				break;
			case ARM64_INS_STLXRH:
			case ARM64_INS_STXRH:
				size = 2;
				break;
			default:
				size = 8;
				break;
		}
		r_strbuf_setf (&op->esil, "0,%s,=,%s,%s,%"PFMT64d",+,=[%d]",
			REG64 (0), REG64 (1), MEMBASE64 (1), MEMDISP64 (1), size);
		break;
	}
	case ARM64_INS_STRB:
	case ARM64_INS_STRH:
	case ARM64_INS_STUR:
	case ARM64_INS_STURB:
	case ARM64_INS_STURH:
	case ARM64_INS_STR: // str x6, [x6,0xf90]
	{
		op->type = R_ANAL_OP_TYPE_STORE;
		int size = REGSIZE64 (0);
		if (insn->id == ARM64_INS_STRB || insn->id == ARM64_INS_STURB) {
			size = 1;
		} else if (insn->id == ARM64_INS_STRH || insn->id == ARM64_INS_STURH) {
			size = 2;
		}
		if (ISMEM64 (1)) {
			if (HASMEMINDEX64 (1)) {
				if (LSHIFT2_64 (1) || EXT64 (1)) {
					r_strbuf_appendf (&op->esil, "%s,%s,", REG64 (0), MEMBASE64 (1));
					ARG64_APPEND (&op->esil, 1);
					r_strbuf_appendf (&op->esil, ",+,=[%d]", size);
				} else {
					r_strbuf_appendf (&op->esil, "%s,%s,%s,+,=[%d]",
							REG64 (0), MEMBASE64 (1), MEMINDEX64 (1), size);
				}
			} else {
				if (LSHIFT2_64 (1)) {
					r_strbuf_appendf (&op->esil, "%s,%s,%d,%"PFMT64d",%s,+",
							REG64 (0), MEMBASE64 (1), LSHIFT2_64 (1), MEMDISP64 (1), DECODE_SHIFT64 (1));
				} else if ((int)MEMDISP64 (1) < 0) {
					r_strbuf_appendf (&op->esil, "%s,%"PFMT64d",%s,-",
							REG64 (0), -(st64)MEMDISP64 (1), MEMBASE64 (1));
				} else {
					r_strbuf_appendf (&op->esil, "%s,%"PFMT64d",%s,+",
							REG64 (0), MEMDISP64 (1), MEMBASE64 (1));
				}

				r_strbuf_append (&op->esil, ",DUP,tmp,=");

				// I assume the DUPs here previously were to handle preindexing
				// but it was never finished?
				if (ISPREINDEX64 ()) {
					r_strbuf_appendf (&op->esil, ",tmp,%s,=", REG64 (1));
				}

				r_strbuf_appendf (&op->esil, ",=[%d]", size);

				if (ISPOSTINDEX64 ()) {
					if (ISREG64 (2)) { // not sure if register valued post indexing exists?
						r_strbuf_appendf (&op->esil, ",tmp,%s,+,%s,=", REG64 (2), REG64 (1));
					} else {
						r_strbuf_appendf (&op->esil, ",tmp,%"PFMT64d",+,%s,=", IMM64 (2), REG64 (1));
					}
				}
			}
			op->refptr = 4;
			op->disp = MEMDISP64 (1);
		} else {
			if (ISREG64 (1)) {
				if (OPCOUNT64 () == 2) {
					r_strbuf_setf (&op->esil, "%s,%s,=[%d]",
						REG64 (0), REG64 (1), size);
				} else if (OPCOUNT64 () == 3) {
					/*
						This seems like a capstone bug:
						instructions like
							ldr x16, [x13, x9]
							ldrb w2, [x19, x23]
						are not detected as ARM64_OP_MEM type and
						fall in this case instead.
					*/
					if (ISREG64 (2)) {
						r_strbuf_setf (&op->esil, "%s,%s,%s,+,=[%d]",
							REG64 (0), REG64 (1), REG64 (2), size);
					}
				}
			} else {
				r_strbuf_setf (&op->esil, "%s,%"PFMT64d",=[%d]",
					REG64 (0), IMM64 (1), size);
			}
		}
		break;
	}
	case ARM64_INS_BIC:
		OPCALL_NEG ("&");
		break;
	case ARM64_INS_CBZ:
		r_strbuf_setf (&op->esil, "%s,!,?{,%"PFMT64d",pc,:=,}",
				REG64 (0), IMM64 (1));
		break;
	case ARM64_INS_CBNZ:
		r_strbuf_setf (&op->esil, "%s,?{,%"PFMT64d",pc,:=,}",
				REG64 (0), IMM64 (1));
		break;
	case ARM64_INS_TBZ:
		// tbnz x0, 4, label
		// if ((1<<4) & x0) goto label;
		r_strbuf_setf (&op->esil, "%" PFMT64d ",1,<<,%s,&,!,?{,%"PFMT64d",pc,:=,}",
				IMM64 (1), REG64 (0), IMM64 (2));
		break;
	case ARM64_INS_TBNZ:
		// tbnz x0, 4, label
		// if ((1<<4) & x0) goto label;
		r_strbuf_setf (&op->esil, "%" PFMT64d ",1,<<,%s,&,?{,%"PFMT64d",pc,:=,}",
				IMM64 (1), REG64 (0), IMM64 (2));
		break;
	case ARM64_INS_STNP:
	case ARM64_INS_STP: // stp x6, x7, [x6,0xf90]
	{
		int disp = (int)MEMDISP64 (2);
		op->disp = disp;
		char sign = (disp >= 0)?'+':'-';
		st64 abs = (disp >= 0)? MEMDISP64 (2): -(st64)MEMDISP64 (2);
		int size = REGSIZE64 (0);
		// Pre-index case
		if (ISPREINDEX64 ()) {
			// "stp x2, x3, [x8, 0x20]!
			// "32,x8,+=,x2,x8,=[8],x3,x8,8,+,=[8]",
			r_strbuf_setf (&op->esil,
					"%" PFMT64d ",%s,%c=,%s,%s,=[%d],%s,%s,%d,+,=[%d]",
					abs, MEMBASE64 (2), sign,
					REG64 (0), MEMBASE64 (2), size,
					REG64 (1), MEMBASE64 (2), size, size);
		// Post-index case
		} else if (ISPOSTINDEX64 ()) {
			int val = IMM64 (3);
			sign = (val >= 0)?'+':'-';
			abs = (val >= 0)? val: -val;
			// "stp x4, x5, [x8], 0x10"
			// "x4,x8,=[],x5,x8,8,+,=[],16,x8,+="
			r_strbuf_setf (&op->esil,
					"%s,%s,=[%d],%s,%s,%d,+,=[%d],%" PFMT64d ",%s,%c=",
					REG64 (0), MEMBASE64 (2), size,
					REG64 (1), MEMBASE64 (2), size, size,
					abs, MEMBASE64 (2), sign);
		// Everything else
		} else {
			r_strbuf_setf (&op->esil,
					"%s,%"PFMT64d",%s,%c,=[%d],"
					"%s,%"PFMT64d",%s,%c,%d,+,=[%d]",
					REG64 (0), abs, MEMBASE64 (2), sign, size,
					REG64 (1), abs, MEMBASE64 (2), sign, size, size);
		}
		break;
	}
	case ARM64_INS_LDP: // ldp x29, x30, [sp], 0x10
	case ARM64_INS_LDNP: // ldnp q0, q1, [x1] (relaxed non-temporal pair load)
	{
		const int disp = (int)MEMDISP64 (2);
		char sign = (disp >= 0)? '+': '-';
		ut64 abs = (ut64)((disp >= 0)? MEMDISP64 (2): (st64)(-disp));
		const int size = REGSIZE64 (0);
		// a writeback form is unpredictable when rt == rn, so it may write first
		if (ISPREINDEX64 ()) {
			// "ldp x0, x1, [x8, -0x10]!"
			// 16,x8,-=,x8,[8],x0,=,x8,8,+,[8],x1,=
			r_strbuf_setf (&op->esil,
					"%"PFMT64d",%s,%c=,"
					"%s,[%d],%s,=,"
					"%d,%s,+,[%d],%s,=",
					abs, MEMBASE64 (2), sign,
					MEMBASE64 (2), size, REG64 (0),
					size, MEMBASE64 (2), size, REG64 (1));
		} else if (ISPOSTINDEX64 ()) {
			int val = IMM64 (3);
			sign = (val >= 0)?'+':'-';
			abs = (val >= 0)? val: -val;
			// ldp x4, x5, [x8], -0x10
			// x8,[8],x4,=,x8,8,+,[8],x5,=,16,x8,+=
			r_strbuf_setf (&op->esil,
					"%s,[%d],%s,=,"
					"%s,%d,+,[%d],%s,=,"
					"%" PFMT64d ",%s,%c=",
					MEMBASE64 (2), size, REG64 (0),
					MEMBASE64 (2), size, size, REG64 (1),
					abs, MEMBASE64 (2), sign);
		} else {
			// both words are loaded first, so the base may be a destination
			r_strbuf_setf (&op->esil,
					"%"PFMT64d",%s,%c,[%d],"
					"%d,%"PFMT64d",%s,%c,+,[%d],"
					"%s,=,%s,=",
					abs, MEMBASE64 (2), sign, size,
					size, abs, MEMBASE64 (2), sign, size,
					REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_ADRP:
		r_strbuf_setf (&op->esil, "%"PFMT64d",%s,=", IMM64 (1), REG64 (0));
		break;
	case ARM64_INS_EXTR:
		// (rn:rm) >> lsb: the high half shifts left by regsize - lsb
		r_strbuf_setf (&op->esil, "%" PFMT64d ",%s,>>,%d,%s,<<,|,%s,=",
			IMM64 (3), REG64 (2), (int)(REGBITS64 (1) - IMM64 (3)), REG64 (1), REG64 (0));
		break;
	case ARM64_INS_LD1:
	case ARM64_INS_LD1R:
	case ARM64_INS_LD2:
	case ARM64_INS_LD2R:
	case ARM64_INS_LD3:
	case ARM64_INS_LD3R:
	case ARM64_INS_LD4:
	case ARM64_INS_LD4R:
	case ARM64_INS_ST1:
	case ARM64_INS_ST2:
	case ARM64_INS_ST3:
	case ARM64_INS_ST4:
		arm64_esil_vec_ldst (op, handle, insn, R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config));
		break;
	case ARM64_INS_RBIT:
		if (arm64_esil_sve_form (insn)) {
			break;
		}
		if (is_vector_op (&INSOP64 (1))) {
			arm64_esil_vec_unary (op, handle, insn);
			break;
		}
		// slightly shorter expression to reverse bits
		r_strbuf_setf (&op->esil, "0,tmp,=,0,DUP,DUP,DUP,%d,-,%s,>>,1,&,<<,tmp,+=,%d,-,?{,++,4,GOTO,},tmp,%s,=",
			REGBITS64 (1)-1, REG64 (1), REGBITS64 (1)-1, REG64 (0));
		break;
	case ARM64_INS_MVN:
	case ARM64_INS_MOVN:
	{
		cs_arm64_op dst = INSOP64 (0);
		cs_arm64_op src = INSOP64 (1);

		if (dst.vas && src.vas) {
			r_strbuf_setf (&op->esil, "%sh,-1,^,%sh,=,%sl,-1,^,%sl,=",
				REG64 (1), REG64 (0), REG64 (1), REG64 (0));
		} else {
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_append (&op->esil, ",-1,^,");
			VEC64_DST_APPEND (&op->esil, 0, -1);
			r_strbuf_append (&op->esil, ",=");
		}
		break;
	}
	case ARM64_INS_MOVK: // movk w8, 0x1290
	{
		ut64 shift = LSHIFT2_64 (1);
		if (shift < 0) {
			shift = 0;
		} else if (shift > 48) {
			shift = 48;
		}
		ut64 shifted_imm = IMM64 (1) << shift;
		ut64 mask = ~(0xffffULL << shift);

		r_strbuf_setf (&op->esil, "0x%"PFMT64x",%s,&,%"PFMT64u",|,%s,=",
			mask,
			REG64 (0),
			shifted_imm,
			REG64 (0));

		break;
	}
	case ARM64_INS_MOVZ:
		r_strbuf_setf (&op->esil, "%"PFMT64u",%s,=",
			SHIFTED_IMM64 (1, REGSIZE64 (0)*8),
			REG64 (0));
		break;
	/* ASR, SXTB, SXTH and SXTW are alias for SBFM */
	case ARM64_INS_ASR:
	{
		//OPCALL (">>>>");
		const char *r0 = REG64 (0);
		const char *r1 = REG64 (1);
		const int size = REGSIZE64 (0)*8;

		if (ISREG64 (2)) {
			if (LSHIFT2_64 (2)) {
				ARG64_APPEND (&op->esil, 2);
				r_strbuf_appendf (&op->esil, ",%d,%%,%s,ASR,%s,=", size, r1, r0);
			} else {
				const char *r2 = REG64 (2);
				r_strbuf_setf (&op->esil, "%d,%s,%%,%s,ASR,%s,=", size, r2, r1, r0);
			}
		} else {
			ut64 i2 = IMM64 (2);
			r_strbuf_setf (&op->esil, "%"PFMT64d",%s,ASR,%s,=", i2 % (ut64)size, r1, r0);
		}
		break;
	}
	case ARM64_INS_SXTB:
		if (arm64_reg_width(REGID64 (0)) == 32) {
			r_strbuf_setf (&op->esil, "0xffffffff,8,0xff,%s,&,~,&,%s,=",
				REG64 (1), REG64 (0));
		} else {
			r_strbuf_setf (&op->esil, "8,0xff,%s,&,~,%s,=",
				REG64 (1), REG64 (0));
		}
		break;
	case ARM64_INS_SXTH: /* halfword */
		if (arm64_reg_width(REGID64 (0)) == 32) {
			r_strbuf_setf (&op->esil, "0xffffffff,16,0xffff,%s,&,~,&,%s,=",
				REG64 (1), REG64 (0));
		} else {
			r_strbuf_setf (&op->esil, "16,0xffff,%s,&,~,%s,=",
				REG64 (1), REG64 (0));
		}
		break;
	case ARM64_INS_SXTW: /* word */
		r_strbuf_setf (&op->esil, "32,0xffffffff,%s,&,~,%s,=",
				REG64 (1), REG64 (0));
		break;
	case ARM64_INS_UXTB:
		r_strbuf_setf (&op->esil, "%s,0xff,&,%s,=", REG64 (1), REG64 (0));
		break;
	case ARM64_INS_UXTH:
		r_strbuf_setf (&op->esil, "%s,0xffff,&,%s,=", REG64 (1), REG64 (0));
		break;
	case ARM64_INS_MRS:
		{
			const char *sr = arm64_profile_sysreg (insn, 1);
			if (sr && !strcmp (sr, "nzcv")) {
				r_strbuf_setf (&op->esil, "pstate,0xf0000000,&,%s,=", REG64 (0));
			} else if (sr) {
				r_strbuf_setf (&op->esil, "%s,%s,=", sr, REG64 (0));
			}
		}
		break;
	case ARM64_INS_MSR:
		{
			const char *sr = arm64_profile_sysreg (insn, 0);
			if (sr && !strcmp (sr, "nzcv")) {
				r_strbuf_setf (&op->esil, "%s,0xf0000000,&,pstate,0x0fffffff,&,|,pstate,=", REG64 (1));
			} else if (sr) {
				r_strbuf_setf (&op->esil, "%s,%s,=", REG64 (1), sr);
			}
		}
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_RETAA:
	case ARM64_INS_RETAB:
	case ARM64_INS_ERETAA:
	case ARM64_INS_ERETAB:
#endif
	case ARM64_INS_RET:
		// ret xN returns to xN; a plain ret has no operand and returns to lr
		if (OPCOUNT64 () > 0 && ISREG64 (0)) {
			r_strbuf_setf (&op->esil, "%s,pc,:=", REG64 (0));
		} else {
			r_strbuf_set (&op->esil, "lr,pc,:=");
		}
		break;
	case ARM64_INS_ERET:
		r_strbuf_set (&op->esil, "lr,pc,:=");
		break;
	case ARM64_INS_BFXIL:
		if (OPCOUNT64 () >= 3 && ISIMM64 (3) && IMM64 (3) > 0) {
			const ut64 mask = r_num_bitmask (IMM64 (3));
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",%s,&,0x%"PFMT64x",%"PFMT64u",%s,>>,&,|,%s,=",
				~mask, REG64 (0), mask, IMM64 (2), REG64 (1), REG64 (0));
		}
		break;
	case ARM64_INS_BFI: // bfi w8, w8, 2, 1
	{
		if (OPCOUNT64 () >= 3 && ISIMM64 (3) && IMM64 (3) > 0) {
			size_t index = IMM64 (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			ut64 mask = bitmask_by_width[index];
			ut64 shift = IMM64 (2);
			ut64 notmask = ~(mask << shift);
			// notmask,dst,&,lsb,mask,src,&,<<,|,dst,=
			r_strbuf_setf (&op->esil, "%"PFMT64u",%s,&,%"PFMT64u",%"PFMT64u",%s,&,<<,|,%s,=",
				notmask, REG64 (0), shift, mask, REG64 (1), REG64 (0));
		}
		break;
	}
	case ARM64_INS_SBFIZ:
		if (IMM64 (3) > 0 && IMM64 (3) <= 64 - IMM64 (2)) {
			size_t index = IMM64 (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			r_strbuf_appendf (&op->esil, "%" PFMT64d ",%" PFMT64d ",%s,%"PFMT64u",&,~,<<,%s,=",
					IMM64 (2), IMM64 (3), REG64 (1), (ut64)bitmask_by_width[index], REG64 (0));
		}
		break;
	case ARM64_INS_UBFIZ:
		if (IMM64 (3) > 0 && IMM64 (3) <= 64 - IMM64 (2)) {
			size_t index = IMM64 (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			r_strbuf_appendf (&op->esil, "%" PFMT64d ",%s,%"PFMT64u",&,<<,%s,=",
					IMM64 (2), REG64 (1), (ut64)bitmask_by_width[index], REG64 (0));
		}
		break;
	case ARM64_INS_SBFX:
		if (IMM64 (3) > 0 && IMM64 (3) <= 64 - IMM64 (2)) {
			size_t index = IMM64 (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			r_strbuf_appendf (&op->esil, "%" PFMT64d ",%" PFMT64d ",%s,%" PFMT64d ",%"PFMT64u",<<,&,>>,~,%s,=",
				IMM64 (3), IMM64 (2), REG64 (1), IMM64 (2) , (ut64)bitmask_by_width[index], REG64 (0));
		}
		break;
	case ARM64_INS_UBFX:
		if (IMM64 (3) > 0 && IMM64 (3) <= 64 - IMM64 (2)) {
			size_t index = IMM64 (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			r_strbuf_appendf (&op->esil, "%" PFMT64d ",%s,%" PFMT64d ",%"PFMT64u",<<,&,>>,%s,=",
				IMM64 (2), REG64 (1), IMM64 (2) , (ut64)bitmask_by_width[index], REG64 (0));
		}
		break;
	case ARM64_INS_NEG:
		if (arm64_esil_sve_form (insn)) {
			arm64_emit_sve_unary (op, buf);
			break;
		}
		// fallthrough
	case ARM64_INS_NEGS:
		if (insn->id == ARM64_INS_NEGS) {
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_appendf (&op->esil, ",0,==,$z,zf,:=,%d,$s,nf,:=,%d,$b,!,cf,:=,%d,",
				REGBITS64 (0) - 1, REGBITS64 (0), REGBITS64 (0) - 1);
			// V = (b & -b) >> msb, only INT_MIN overflows on negation
			ARG64_APPEND (&op->esil, 1);
			COMMA (&op->esil);
			ARG64_APPEND (&op->esil, 1);
			r_strbuf_append (&op->esil, ",0,-,&,>>,vf,:=,");
		}
		ARG64_APPEND (&op->esil, 1);
		r_strbuf_appendf (&op->esil, ",0,-,%s,=", REG64 (0));
		break;
	case ARM64_INS_SVC:
		r_strbuf_setf (&op->esil, "%" PFMT64u ",$", IMM64 (0));
		break;
	}

	const PluginData *pd = as->data;
	const ut32 vector_writes = arm64_esil_zext_regs (op, pd->sve_vl > 128);
	arm64_esil_zext_vupper (op, handle, insn, vector_writes);
	r_strbuf_append (&op->esil, postfix);

	return 0;
}

#define MATH32(opchar) arm32math(as, op, addr, buf, len, handle, insn, pcdelta, str, opchar, 0)
#define MATH32_NEG(opchar) arm32math(as, op, addr, buf, len, handle, insn, pcdelta, str, opchar, 1)

// adc = rn + op2 + c, sbc = rn + ~op2 + c, rsc = op2 + ~rn + c
static void arm32carry(RArchSession *as, RAnalOp *op, csh *handle, cs_insn *insn, RStringShort str[32]) {
	const bool three = OPCOUNT () > 2;
	const char *rn = three? ARG (1): ARG (0);
	const char *op2 = three? ARG (2): ARG (1);
	const bool rev = insn->id == ARM_INS_RSC;
	const char *comp = (insn->id == ARM_INS_ADC)? "": ",0xffffffff,^";
	char sh[80];
	if (OPCOUNT () > 3) { // the modified-immediate form carries its own rotate
		snprintf (sh, sizeof (sh), "%s,%s,ROR", ARG (3), op2);
		op2 = sh;
	}
	r_strbuf_appendf (&op->esil, "cf,%s%s,+,%s,+,0xffffffff,&,%s,=",
		rev? rn: op2, comp, rev? op2: rn, ARG (0));
}

// capstone v5 lists cpsr as written by adc, sbc and rsc even without the s suffix
static bool arm32addsub_sets_flags(cs_insn *insn) {
	switch (insn->id) {
	case ARM_INS_ADC:
	case ARM_INS_SBC:
	case ARM_INS_RSC:
		return insn->mnemonic[3] == 's';
	case ARM_INS_ADD:
	case ARM_INS_SUB:
	case ARM_INS_RSB:
		return insn->detail->arm.update_flags;
	case ARM_INS_CMP:
	case ARM_INS_CMN:
		return true;
	default:
		return false;
	}
}

// NZCV of AddWithCarry (x, y, carry_in), computed before the destination is written because it can be
// one of the operands. The carry is left on the stack and popped into cf once the result is stored, as
// adc, sbc and rsc read the old cf.
static void arm32addsub_flags(RArchSession *as, RAnalOp *op, ut64 addr, csh *handle, cs_insn *insn,
	int pcdelta, RStringShort str[32]) {
	if (!arm32addsub_sets_flags (insn) || (ISREG (0) && REGID (0) == ARM_REG_PC)) {
		return;
	}
	const bool three = OPCOUNT () > 2;
	char rn[64], op2[64];
	if (ISREG (three? 1: 0) && REGID (three? 1: 0) == ARM_REG_PC) {
		snprintf (rn, sizeof (rn), "0x%"PFMT64x, addr + pcdelta);
	} else {
		r_str_ncpy (rn, three? ARG (1): ARG (0), sizeof (rn));
	}
	if (OPCOUNT () > 3) {
		snprintf (op2, sizeof (op2), "%s,%s,ROR", ARG (3), ARG (2));
	} else if (ISREG (three? 2: 1) && REGID (three? 2: 1) == ARM_REG_PC) {
		snprintf (op2, sizeof (op2), "0x%"PFMT64x, addr + pcdelta);
	} else {
		r_str_ncpy (op2, three? ARG (2): ARG (1), sizeof (op2));
	}
	const char *x = rn;
	const char *y = op2;
	const char *ny = "";
	const char *cin = "cf";
	switch (insn->id) {
	case ARM_INS_ADD:
	case ARM_INS_CMN:
		cin = "0";
		break;
	case ARM_INS_SUB:
	case ARM_INS_CMP:
		cin = "1";
		/* fallthrough */
	case ARM_INS_SBC:
		ny = ",0xffffffff,^";
		break;
	case ARM_INS_RSB:
		cin = "1";
		/* fallthrough */
	case ARM_INS_RSC:
		x = op2;
		y = rn;
		ny = ",0xffffffff,^";
		break;
	}
	// a register-specified shift can leave bits above bit 31
	char *ex = r_str_newf ("%s,0xffffffff,&", x);
	char *ey = r_str_newf ("%s,0xffffffff,&%s", y, ny);
	char *sum = r_str_newf ("%s,%s,+,%s,+", cin, ey, ex);
	r_strbuf_appendf (&op->esil,
		"31,%s,0xffffffff,&,>>,nf,:=,"
		"%s,0xffffffff,&,!,zf,:=,"
		"31,%s,%s,0xffffffff,&,^,%s,%s,0xffffffff,&,^,&,>>,vf,:=,"
		"32,%s,>>,",
		sum, sum, ex, sum, ey, sum, sum);
	free (ex);
	free (ey);
	free (sum);
}

static void arm32math(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len,
	csh *handle, cs_insn *insn, int pcdelta, RStringShort str[32], const char *opchar, int negate) {
	const char *dest = ARG(0);
	const char *op1;
	const char *op2;
	bool rotate_imm = OPCOUNT() > 3;
	if (OPCOUNT() > 2) {
		op1 = ARG(1);
		op2 = ARG(2);
	} else {
		op1 = dest;
		op2 = ARG(1);
	}
	// right operand
	if (rotate_imm) {
		r_strbuf_appendf (&op->esil, "%s,", ARG(3));
	}
	if (!strcmp (op2, "pc")) {
		r_strbuf_appendf (&op->esil, "0x%"PFMT64x, addr + pcdelta);
	} else {
		r_strbuf_append (&op->esil, op2);
	}
	if (rotate_imm) {
		r_strbuf_append (&op->esil, ",ROR");
	}
	if (negate) {
		r_strbuf_append (&op->esil, ",-1,^");
	}
	if (!strcmp (op1, "pc")) {
		// pc plus an immediate is an adr, which aligns pc
		const ut64 pc = (addr + pcdelta) & (ISIMM (OPCOUNT () - 1)? ~3ULL: UT64_MAX);
		r_strbuf_appendf (&op->esil, ",0x%"PFMT64x",%s,0xffffffff,&,%s,=", pc, opchar, dest);
	} else {
		if (ISSHIFTED(1)) {
			r_strbuf_appendf (&op->esil, ",0xffffffff,&,%s,=", dest);
		} else {
			r_strbuf_appendf (&op->esil, ",%s,%s,0xffffffff,&,%s,=", op1, opchar, dest);
		}
	}
}

// cf after shifting src by cnt[7:0], unchanged for a zero count
static void arm32_regshift_carry(RStrBuf *sb, int type, const char *cnt, const char *src) {
	const char *fmt;
	switch (type) {
	case ARM_SFT_LSL:
	case ARM_SFT_LSL_REG:
		fmt = "0xff,%s,&,!,!,?{,1,0xff,%s,&,32,-,%s,>>,&,cf,:=,},";
		break;
	case ARM_SFT_LSR:
	case ARM_SFT_LSR_REG:
		fmt = "0xff,%s,&,!,!,?{,1,1,0xff,%s,&,-,%s,>>,&,cf,:=,},";
		break;
	case ARM_SFT_ASR:
	case ARM_SFT_ASR_REG:
		fmt = "0xff,%s,&,!,!,?{,1,1,0xff,%s,&,-,%s,ASR,&,cf,:=,},";
		break;
	default:
		fmt = "0xff,%s,&,!,!,?{,1,0x1f,1,0xff,%s,&,-,&,%s,>>,&,cf,:=,},";
		break;
	}
	r_strbuf_appendf (sb, fmt, cnt, cnt, src);
}

// a register shift count is Rs[7:0] and saturates, unlike the esil shift ops
static bool arm32shiftreg(RArchSession *as, RAnalOp *op, csh *handle, cs_insn *insn, RStringShort str[32]) {
	const bool three = OPCOUNT () > 2;
	const int ci = three? 2: 1;
	// the two-operand form is thumb's, where the destination is also the source
	if (!ISREG (ci) || ISSHIFTED (ci)) {
		return false;
	}
	const char *src = three? ARG (1): ARG (0);
	const char *cnt = ARG (ci);
	const char *res;
	int type;
	switch (insn->id) {
	case ARM_INS_LSL:
		type = ARM_SFT_LSL;
		// a count of 32 or more shifts every bit out
		res = "0xff,%s,&,DUP,5,SWAP,>>,!,SWAP,0x1f,&,%s,<<,0xffffffff,&,*,%s,=";
		break;
	case ARM_INS_LSR:
		type = ARM_SFT_LSR;
		res = "0xff,%s,&,%s,>>,0xffffffff,&,%s,=";
		break;
	case ARM_INS_ASR:
		type = ARM_SFT_ASR;
		res = "0xff,%s,&,%s,ASR,%s,=";
		break;
	default:
		type = ARM_SFT_ROR;
		res = "0xff,%s,&,%s,ROR,0xffffffff,&,%s,=";
		break;
	}
	if (insn->detail->arm.update_flags) {
		arm32_regshift_carry (&op->esil, type, cnt, src);
	}
	r_strbuf_appendf (&op->esil, res, cnt, src, ARG (0));
	return true;
}

static bool arm32_logical(cs_insn *insn) {
	switch (insn->id) {
	case ARM_INS_AND:
	case ARM_INS_ORR:
	case ARM_INS_ORN:
	case ARM_INS_EOR:
	case ARM_INS_BIC:
	case ARM_INS_MVN:
	case ARM_INS_MOV:
#if CS_API_MAJOR > 4
	case ARM_INS_MOVS:
#endif
		return insn->detail->arm.update_flags;
	case ARM_INS_TST:
	case ARM_INS_TEQ:
		return true;
	}
	return false;
}

// sets cf to the shifter carry out, or leaves it on the stack for rrx, which reads the old cf
static bool arm32_shifter_carry(RArchSession *as, RAnalOp *op, csh *handle, cs_insn *insn, const ut8 *buf, int len, bool thumb) {
	int n = OPCOUNT () - 1;
	if (n >= 2 && ISIMM (n) && ISIMM (n - 1)) {
		n--;
	}
	if (ISIMM (n)) {
		ut32 imm = IMM (n);
		bool rotated = false;
		if (n + 1 < OPCOUNT ()) {
			const ut32 rot = IMM (n + 1) & 31;
			imm = rot? (imm >> rot) | (imm << (32 - rot)): imm;
			rotated = rot != 0;
		} else if (insn->size == 4 && len >= 4) {
			// only a rotated modified immediate sets the carry, a plain or replicated one leaves it
			const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config);
			if (thumb) {
				rotated = (r_read_ble16 (buf, be) & 0x400) || (r_read_ble16 (buf + 2, be) & 0x4000);
			} else {
				rotated = r_read_ble32 (buf, be) & 0xf00;
			}
		}
		if (rotated) {
			r_strbuf_appendf (&op->esil, "%u,cf,:=,", imm >> 31);
		}
		return false;
	}
	if (!ISREG (n) || SHIFTTYPE (n) == ARM_SFT_INVALID) {
		return false;
	}
	const char *rm = REG (n);
	const int amount = SHIFTVALUE (n);
	if (SHIFTTYPEREG (n)) {
		arm32_regshift_carry (&op->esil, SHIFTTYPE (n), r_str_getf (cs_reg_name (*handle, amount)), rm);
		return false;
	}
	if (SHIFTTYPE (n) == ARM_SFT_RRX) {
		r_strbuf_appendf (&op->esil, "1,%s,&,", rm);
		return true;
	}
	if (SHIFTTYPE (n) == ARM_SFT_LSL && !amount) {
		return false;
	}
	const int bit = (SHIFTTYPE (n) == ARM_SFT_LSL)? 32 - amount: amount - 1;
	r_strbuf_appendf (&op->esil, "1,%d,%s,>>,&,cf,:=,", bit, rm);
	return false;
}

static void arm32_lane(RStrBuf *sb, const char *reg, int width, int shift, bool sign) {
	if (sign) {
		r_strbuf_appendf (sb, "%d,0x%x,%d,%s,>>,&,~,", width, (1U << width) - 1, shift, reg);
	} else {
		r_strbuf_appendf (sb, "0x%x,%d,%s,>>,&,", (1U << width) - 1, shift, reg);
	}
}

// each lane sums or subtracts on its own and sets its GE bits, NZCV are untouched
static void arm32_parallel_addsub(RAnalOp *op, const char *rd, const char *rn, const char *rm, int width, bool sign, bool sub) {
	RStrBuf *sb = &op->esil;
	const int lanes = 32 / width;
	int i;
	// GE is computed first because rd may alias rn or rm
	for (i = 0; i < lanes; i++) {
		const ut32 ge = (width == 16)? 3U << (i * 2): 1U << i;
		if (sign || sub) {
			r_strbuf_append (sb, "63,");
		} else {
			r_strbuf_appendf (sb, "%d,", width);
		}
		arm32_lane (sb, rm, width, i * width, sign);
		arm32_lane (sb, rn, width, i * width, sign);
		// signed lanes and unsigned subtractions test the sign, unsigned additions the carry
		r_strbuf_appendf (sb, "%s,>>,%s,0x%x,*,%s", sub? "-": "+", (sign || sub)? "!": "!,!", ge, i? "|,": "");
	}
	for (i = 0; i < lanes; i++) {
		r_strbuf_appendf (sb, "%d,0x%x,", i * width, (1U << width) - 1);
		arm32_lane (sb, rm, width, i * width, sign);
		arm32_lane (sb, rn, width, i * width, sign);
		r_strbuf_appendf (sb, "%s,&,<<,%s", sub? "-": "+", i? "|,": "");
	}
	r_strbuf_appendf (sb, "%s,=,gef,:=", rd);
}

// the cpsr bits an msr writes; the execution state bits (IT, J and T) are never written
static ut32 arm32_msr_mask(int sysreg) {
	ut32 mask = 0;
#if CS_API_MAJOR < 6
	switch (sysreg) {
	case ARM_SYSREG_APSR:
	case ARM_SYSREG_APSR_NZCVQ:
		return 0xf8000000;
	case ARM_SYSREG_APSR_G:
		return 0x000f0000;
	case ARM_SYSREG_APSR_NZCVQG:
		return 0xf80f0000;
	}
	if (sysreg & ARM_SYSREG_CPSR_C) {
		mask |= 0xff;
	}
	if (sysreg & ARM_SYSREG_CPSR_X) {
		mask |= 0xff00;
	}
	if (sysreg & ARM_SYSREG_CPSR_S) {
		mask |= 0xff0000;
	}
	if (sysreg & ARM_SYSREG_CPSR_F) {
		mask |= 0xff000000;
	}
	if (sysreg >= ARM_SYSREG_APSR) {
		mask = 0;
	}
#endif
	return mask & ~0x0700fc20;
}

static void arm32_mem_index(RStrBuf *sb, csh *handle, cs_insn *insn, int n) {
	const char *idx = MEMINDEX (n);
	const int amount = SHIFTVALUE (n);
	switch (SHIFTTYPE (n)) {
	case ARM_SFT_LSL:
		r_strbuf_appendf (sb, "%d,%s,<<", amount, idx);
		break;
	case ARM_SFT_LSR:
		r_strbuf_appendf (sb, "%d,%s,>>", amount, idx);
		break;
	case ARM_SFT_ASR:
		r_strbuf_appendf (sb, "%d,%s,ASR", amount, idx);
		break;
	case ARM_SFT_ROR:
		r_strbuf_appendf (sb, "%d,%s,ROR", amount, idx);
		break;
	case ARM_SFT_RRX:
		r_strbuf_appendf (sb, "1,%s,>>,31,cf,<<,|", idx);
		break;
	default:
		r_strbuf_append (sb, idx);
		break;
	}
}

static bool arm32_postindexed(cs_insn *insn, int n) {
	return ISWRITEBACK32 () && OPCOUNT () > n + 1 && (ISIMM (n + 1) || ISREG (n + 1));
}

// pushes the address the memory operand n accesses, a pc base reads as Align (pc, 4)
static void arm32_mem_addr(RStrBuf *sb, csh *handle, cs_insn *insn, int n, ut64 addr, int pcdelta) {
	char base[32];
	if (REGBASE (n) == ARM_REG_PC) {
		snprintf (base, sizeof (base), "0x%"PFMT64x, (addr + pcdelta) & ~(ut64)3);
	} else {
		r_str_ncpy (base, MEMBASE (n), sizeof (base));
	}
	if (arm32_postindexed (insn, n)) {
		r_strbuf_append (sb, base);
		return;
	}
	if (HASMEMINDEX (n)) {
		arm32_mem_index (sb, handle, insn, n);
		r_strbuf_appendf (sb, ",%s,%c", base, ISMEMINDEXSUB (n)? '-': '+');
	} else {
		const int disp = MEMDISP (n);
		r_strbuf_appendf (sb, "%d,%s,%c", R_ABS (disp), base, disp < 0? '-': '+');
	}
	r_strbuf_append (sb, ",0xffffffff,&");
}

// moves the base of the memory operand n after a pre- or post-indexed access
static void arm32_mem_writeback(RArchSession *as, RStrBuf *sb, csh *handle, cs_insn *insn, RStringShort str[32], int n) {
	if (!ISWRITEBACK32 () || REGBASE (n) == ARM_REG_PC) {
		return;
	}
	const char *base = MEMBASE (n);
	r_strbuf_append (sb, ",");
	if (!arm32_postindexed (insn, n)) {
		arm32_mem_addr (sb, handle, insn, n, 0, 0);
	} else if (ISIMM (n + 1)) {
		// capstone gives either a negative immediate or a positive one flagged as subtracted
		const st64 imm = (int)INSOP (n + 1).imm;
		const bool sub = imm < 0 || (ISMEMINDEXSUB (n + 1) && imm > 0);
		r_strbuf_appendf (sb, "%"PFMT64d",%s,%c,0xffffffff,&", R_ABS (imm), base, sub? '-': '+');
	} else {
		r_strbuf_appendf (sb, "%s,%s,%c,0xffffffff,&", ARG (n + 1), base, ISMEMINDEXSUB (n + 1)? '-': '+');
	}
	r_strbuf_appendf (sb, ",%s,=", base);
}

// smulxy, smlaxy, smulwy and smlawy: halfword multiplies, the accumulating ones set q on overflow
static void arm32_halfmul(RAnalOp *op, csh *handle, cs_insn *insn) {
	const char *n_top, *m_top;
	bool wide = false;
	bool acc = false;
	switch (insn->id) {
	case ARM_INS_SMULBB: n_top = ""; m_top = ""; break;
	case ARM_INS_SMULBT: n_top = ""; m_top = "16,"; break;
	case ARM_INS_SMULTB: n_top = "16,"; m_top = ""; break;
	case ARM_INS_SMULTT: n_top = "16,"; m_top = "16,"; break;
	case ARM_INS_SMLABB: n_top = ""; m_top = ""; acc = true; break;
	case ARM_INS_SMLABT: n_top = ""; m_top = "16,"; acc = true; break;
	case ARM_INS_SMLATB: n_top = "16,"; m_top = ""; acc = true; break;
	case ARM_INS_SMLATT: n_top = "16,"; m_top = "16,"; acc = true; break;
	case ARM_INS_SMULWB: n_top = ""; m_top = ""; wide = true; break;
	case ARM_INS_SMULWT: n_top = ""; m_top = "16,"; wide = true; break;
	case ARM_INS_SMLAWB: n_top = ""; m_top = ""; wide = true; acc = true; break;
	default: n_top = ""; m_top = "16,"; wide = true; acc = true; break;
	}
	RStrBuf *val = r_strbuf_new ("");
	r_strbuf_appendf (val, "16,0xffff,%s%s%s,&,~,", m_top, REG (2), *m_top? ",>>": "");
	if (wide) {
		// the top 32 bits of the 48-bit product
		r_strbuf_appendf (val, "32,%s,~,*,16,SWAP,>>,0xffffffff,&,32,SWAP,~", REG (1));
	} else {
		r_strbuf_appendf (val, "16,0xffff,%s%s%s,&,~,*", n_top, REG (1), *n_top? ",>>": "");
	}
	if (acc) {
		r_strbuf_appendf (val, ",32,%s,~,+", REG (3));
	}
	const char *v = r_strbuf_get (val);
	if (acc) {
		r_strbuf_appendf (&op->esil, "32,0x80000000,%s,+,>>,?{,1,qf,:=,},", v);
	}
	r_strbuf_appendf (&op->esil, "%s,0xffffffff,&,%s,=", v, REG (0));
	r_strbuf_free (val);
}

static bool arm32_vfp_reg(cs_insn *insn, int n, int bits) {
	if (!ISREG (n)) {
		return false;
	}
	const int reg = REGID (n);
	return (bits == 32)? reg >= ARM_REG_S0 && reg <= ARM_REG_S31: reg >= ARM_REG_D0 && reg <= ARM_REG_D31;
}

// the width of a scalar vfp operation on s (f32) or d (f64) registers, 0 for neon vectors
static int arm32_vfp_bits(cs_insn *insn) {
	const int vd = insn->detail->arm.vector_data;
	const int bits = (vd == ARM_VECTORDATA_F32)? 32: (vd == ARM_VECTORDATA_F64)? 64: 0;
	int i;
	for (i = 0; bits && i < OPCOUNT (); i++) {
		if (ISREG (i) && !arm32_vfp_reg (insn, i, bits)) {
			return 0;
		}
	}
	return bits;
}

// scalar vcvt; float to integer saturates and rounds toward zero, or to nearest for vcvtr
static void arm32_vcvt(RAnalOp *op, csh *handle, cs_insn *insn) {
	int to = 0, from = 0; // float widths, 0 for the integer side
	bool sign = false;
	switch (insn->detail->arm.vector_data) {
	case ARM_VECTORDATA_F64F32: to = 64; from = 32; break;
	case ARM_VECTORDATA_F32F64: to = 32; from = 64; break;
	case ARM_VECTORDATA_F32S32: to = 32; sign = true; break;
	case ARM_VECTORDATA_F32U32: to = 32; break;
	case ARM_VECTORDATA_F64S32: to = 64; sign = true; break;
	case ARM_VECTORDATA_F64U32: to = 64; break;
	case ARM_VECTORDATA_S32F32: from = 32; sign = true; break;
	case ARM_VECTORDATA_U32F32: from = 32; break;
	case ARM_VECTORDATA_S32F64: from = 64; sign = true; break;
	case ARM_VECTORDATA_U32F64: from = 64; break;
	default:
		return;
	}
	if (!ISREG (0) || !ISREG (1) || !arm32_vfp_reg (insn, 0, to? to: 32) || !arm32_vfp_reg (insn, 1, from? from: 32)) {
		return;
	}
	// a third operand gives the fraction bits of a fixed point integer side
	const int fbits = (OPCOUNT () > 2 && ISIMM (2))? IMM (2): 0;
	const ut64 scale = ((ut64)1023 + fbits) << 52;
	RStrBuf *sb = &op->esil;
	if (to && from) {
		r_strbuf_appendf (sb, "%d,%d,%s,F2D,D2F,%s,=", to, from, REG (1), REG (0));
	} else if (to) {
		r_strbuf_appendf (sb, "%d,", to);
		if (sign) {
			r_strbuf_appendf (sb, "32,%s,~,I2D", REG (1));
		} else {
			r_strbuf_appendf (sb, "%s,U2D", REG (1));
		}
		if (fbits) {
			r_strbuf_appendf (sb, ",0x%"PFMT64x",SWAP,F/", scale);
		}
		r_strbuf_appendf (sb, ",D2F,%s,=", REG (0));
	} else {
		r_strbuf_appendf (sb, "%d,%s,F2D", from, REG (1));
		if (fbits) {
			r_strbuf_appendf (sb, ",0x%"PFMT64x",F*", scale);
		}
		if (insn->id == ARM_INS_VCVTR) {
			r_strbuf_append (sb, ",ROUND");
		}
		r_strbuf_appendf (sb, ",32,D2%cS,0xffffffff,&,%s,=", sign? 'I': 'U', REG (0));
	}
}

// scalar vfp multiply accumulates: vml* round the product first, vf* are fused
static void arm32_vfp_muladd(RAnalOp *op, csh *handle, cs_insn *insn) {
	const int bits = arm32_vfp_bits (insn);
	if (!bits || OPCOUNT () != 3) {
		return;
	}
	const char *d = REG (0);
	const char *n = REG (1);
	const char *m = REG (2);
	RStrBuf *sb = &op->esil;
	const int id = insn->id;
	if (id == ARM_INS_VFMA || id == ARM_INS_VFMS || id == ARM_INS_VFNMA || id == ARM_INS_VFNMS) {
		const bool negd = id == ARM_INS_VFNMA || id == ARM_INS_VFNMS;
		const bool negn = id == ARM_INS_VFMS || id == ARM_INS_VFNMA;
		r_strbuf_appendf (sb, "%d,DUP,%s,F2D%s,%d,%s,F2D,%d,%s,F2D%s,F*+,D2F,%s,=",
			bits, d, negd? ",-F": "", bits, m, bits, n, negn? ",-F": "", d);
		return;
	}
	r_strbuf_appendf (sb, "%d,%d,%s,F2D,%d,%s,F2D,F*", bits, bits, n, bits, m);
	if (bits == 32) {
		r_strbuf_append (sb, ",32,SWAP,D2F,32,SWAP,F2D");
	}
	if (id != ARM_INS_VNMUL) {
		const bool sub = id == ARM_INS_VMLS || id == ARM_INS_VNMLS;
		r_strbuf_appendf (sb, ",%d,%s,F2D,F%c", bits, d, sub? '-': '+');
	}
	if (id == ARM_INS_VNMLA || id == ARM_INS_VNMLS || id == ARM_INS_VNMUL) {
		r_strbuf_append (sb, ",-F");
	}
	r_strbuf_appendf (sb, ",D2F,%s,=", d);
}

static int arm_memref_size(RAnalOp *op, cs_insn *insn, int x, int bits);

static inline unsigned int arm32_insn_id(const cs_insn *insn) {
#if CS_API_MAJOR == 6
	if (insn->is_alias && insn->usesAliasDetails) {
		if (insn->id == ARM_INS_VSTMDB) {
			return ARM_INS_VPUSH;
		}
		if (insn->id == ARM_INS_VLDMIA) {
			return ARM_INS_VPOP;
		}
	}
#endif
	return insn->id;
}

static int analop_esil(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn, bool thumb) {
	int i;
	const char *postfix = NULL;
	RStringShort str[32] = {{0}};
	int pcdelta = (thumb? 4: 8);
	const char *ldext = "0xffffffff,&";
	int ldsz = 4;
	unsigned int width = 0;

	r_strbuf_init (&op->esil);
	r_strbuf_set (&op->esil, "");
	postfix = arm_prefix_cond (op, insn->detail->arm.cc);
	const bool carry_on_stack = arm32_logical (insn) && arm32_shifter_carry (as, op, handle, insn, buf, len, thumb);

	switch (arm32_insn_id (insn)) {
	case ARM_INS_VLDR:
	case ARM_INS_VSTR:
		if (OPCOUNT () == 2 && ISREG (0) && ISMEM (1) && REGSIZE32 (0) <= 8) {
			if (insn->id == ARM_INS_VSTR) {
				r_strbuf_appendf (&op->esil, "%s,", REG (0));
			}
			if (REGBASE (1) == ARM_REG_PC) {
				r_strbuf_appendf (&op->esil, "0x%" PFMT64x, (ut64)(ut32)((addr & ~3ULL) + pcdelta + MEMDISP (1)));
			} else {
				r_strbuf_appendf (&op->esil, "%d,%s,+,0xffffffff,&", MEMDISP (1), MEMBASE (1));
			}
			if (insn->id == ARM_INS_VLDR) {
				r_strbuf_appendf (&op->esil, ",[%u],%s,=", REGSIZE32 (0), REG (0));
			} else {
				r_strbuf_appendf (&op->esil, ",=[%u]", REGSIZE32 (0));
			}
		}
		break;
	case ARM_INS_VADD:
	case ARM_INS_VSUB:
	case ARM_INS_VMUL:
	case ARM_INS_VDIV:
		if (OPCOUNT () == 3 && ISREG (0) && ISREG (1) && ISREG (2) &&
				((REGID (0) >= ARM_REG_S0 && REGID (0) <= ARM_REG_S31 &&
				insn->detail->arm.vector_data == ARM_VECTORDATA_F32) ||
				(REGID (0) >= ARM_REG_D0 && REGID (0) <= ARM_REG_D31 &&
				insn->detail->arm.vector_data == ARM_VECTORDATA_F64)) &&
				REGSIZE32 (0) == REGSIZE32 (1) && REGSIZE32 (0) == REGSIZE32 (2)) {
			const char *math = insn->id == ARM_INS_VADD? "+": insn->id == ARM_INS_VSUB? "-": insn->id == ARM_INS_VMUL? "*": "/";
			r_strbuf_appendf (&op->esil, "%u,DUP,%s,F2D,%u,%s,F2D,F%s,D2F,%s,=",
				REGBITS32 (0), REG (2), REGBITS32 (0), REG (1), math, REG (0));
		}
		break;
	case ARM_INS_VCMP:
	case ARM_INS_VCMPE:
		if (OPCOUNT () == 2 && ISREG (0) && REGSIZE32 (0) <= 8 &&
				(ISREG (1) || (ISIMM (1) && !IMM (1)) ||
				(INSOP (1).type == ARM_OP_FP && INSOP (1).fp == 0.0))) {
			const unsigned int bits = REGBITS32 (0);
			const char *right = ISREG (1)? REG (1): "0";
			// Unordered is NZCV=0011; ordered results are less=1000, equal=0110, greater=0010.
			r_strbuf_appendf (&op->esil,
				"%u,%s,F2D,%u,%s,F2D,F==,%u,%s,F2D,%u,%s,F2D,F==,&,?{,"
				"%u,%s,F2D,%u,%s,F2D,F==,?{,0x60000000,}{,"
				"%u,%s,F2D,%u,%s,F2D,F<,?{,0x80000000,}{,0x20000000,},},"
				"}{,0x30000000,},0x0fffffff,fpscr,&,|,fpscr,:=",
				bits, REG (0), bits, REG (0), bits, right, bits, right,
				bits, right, bits, REG (0), bits, right, bits, REG (0));
		}
		break;
	case ARM_INS_VCVT:
	case ARM_INS_VCVTR:
		arm32_vcvt (op, handle, insn);
		break;
	case ARM_INS_VMLA:
	case ARM_INS_VMLS:
	case ARM_INS_VNMLA:
	case ARM_INS_VNMLS:
	case ARM_INS_VNMUL:
	case ARM_INS_VFMA:
	case ARM_INS_VFMS:
	case ARM_INS_VFNMA:
	case ARM_INS_VFNMS:
		arm32_vfp_muladd (op, handle, insn);
		break;
	case ARM_INS_VNEG:
	case ARM_INS_VABS:
	case ARM_INS_VSQRT: {
		const int bits = arm32_vfp_bits (insn);
		if (!bits || OPCOUNT () != 2) {
			break;
		}
		const ut64 sign = 1ULL << (bits - 1);
		if (insn->id == ARM_INS_VSQRT) {
			r_strbuf_appendf (&op->esil, "%d,DUP,%s,F2D,SQRT,D2F,%s,=", bits, REG (1), REG (0));
		} else if (insn->id == ARM_INS_VNEG) {
			r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,^,%s,=", sign, REG (1), REG (0));
		} else {
			r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,&,%s,=", sign - 1, REG (1), REG (0));
		}
		break;
	}
#if CS_API_MAJOR == 5
	case ARM_INS_FMSTAT:
#endif
	case ARM_INS_VMRS:
		if (!OPCOUNT () || REGID (0) == ARM_REG_APSR_NZCV) {
			r_strbuf_append (&op->esil, "31,fpscr,>>,1,&,nf,:=,30,fpscr,>>,1,&,zf,:=,29,fpscr,>>,1,&,cf,:=,28,fpscr,>>,1,&,vf,:=");
		} else if (OPCOUNT () == 2 && REGID (1) == ARM_REG_FPSCR) {
			r_strbuf_appendf (&op->esil, "fpscr,%s,=", REG (0));
		}
		break;
	case ARM_INS_VMSR:
		if (OPCOUNT () == 2 && REGID (0) == ARM_REG_FPSCR) {
			r_strbuf_appendf (&op->esil, "%s,fpscr,=", REG (1));
		}
		break;
	case ARM_INS_CLZ:
		r_strbuf_appendf (&op->esil, "32,%s,CLZ,%s,=", REG (1), REG (0));
		break;
	case ARM_INS_IT:
		r_strbuf_appendf (&op->esil, "0x%"PFMT64x",pc,:=", addr + 2);
		break;
	case ARM_INS_BKPT:
		r_strbuf_appendf (&op->esil, "%d,%d,TRAP", IMM (0), IMM (0));
		break;
	case ARM_INS_NOP:
		if (r_strbuf_is_empty (&op->esil)) {
			r_strbuf_set (&op->esil, ",");
		}
		break;
	case ARM_INS_BL:
	case ARM_INS_BLX:
	case ARM_INS_BX:
#if CS_API_MAJOR > 4
	case ARM_INS_BLXNS:
	case ARM_INS_BXNS:
#endif
	case ARM_INS_BXJ:
	case ARM_INS_B: {
		const bool direct = ISIMM (0) && insn->id != ARM_INS_BLX;
		// an immediate blx always changes mode and the ns variants never do
		int tag = ISIMM (0) && !thumb;
#if CS_API_MAJOR > 4
		tag |= insn->id == ARM_INS_BLXNS || insn->id == ARM_INS_BXNS;
#endif
		if (ISREG (0) && REGID (0) == ARM_REG_PC) {
			r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",", (ut64)((addr & ~3LL) + pcdelta));
		} else {
			// a register target is read before linking
			r_strbuf_appendf (&op->esil, direct? "%s,": "%s,%d,|,", ARG (0), tag);
		}
		const int type = op->type & ~R_ANAL_OP_TYPE_COND;
		if (type == R_ANAL_OP_TYPE_CALL || type == R_ANAL_OP_TYPE_RCALL) {
			r_strbuf_append (&op->esil, thumb? "pc,1,|,lr,:=,": "pc,lr,:=,");
		}
		r_strbuf_append (&op->esil, direct? "pc,:=": arm_bx (as));
		break;
	}
	case ARM_INS_UDF:
		r_strbuf_appendf (&op->esil, "%s,TRAP", ARG (0));
		break;
	case ARM_INS_SADD16:
	case ARM_INS_SADD8:
	case ARM_INS_SSUB16:
	case ARM_INS_SSUB8:
	case ARM_INS_UADD16:
	case ARM_INS_UADD8:
	case ARM_INS_USUB16:
	case ARM_INS_USUB8: {
		const int id = insn->id;
		const int width = (id == ARM_INS_SADD16 || id == ARM_INS_SSUB16 || id == ARM_INS_UADD16 || id == ARM_INS_USUB16)? 16: 8;
		const bool sign = id == ARM_INS_SADD16 || id == ARM_INS_SADD8 || id == ARM_INS_SSUB16 || id == ARM_INS_SSUB8;
		const bool sub = id == ARM_INS_SSUB16 || id == ARM_INS_SSUB8 || id == ARM_INS_USUB16 || id == ARM_INS_USUB8;
		const bool three = OPCOUNT () > 2;
		arm32_parallel_addsub (op, REG (0), three? REG (1): REG (0), REG (three? 2: 1), width, sign, sub);
		break;
	}
	case ARM_INS_ADDW:
	case ARM_INS_ADD:
		arm32addsub_flags (as, op, addr, handle, insn, pcdelta, str);
		MATH32 ("+");
		break;
	case ARM_INS_ADC:
	case ARM_INS_SBC:
	case ARM_INS_RSC:
		arm32addsub_flags (as, op, addr, handle, insn, pcdelta, str);
		arm32carry (as, op, handle, insn, str);
		break;
	case ARM_INS_SUBW:
	case ARM_INS_SUB:
		arm32addsub_flags (as, op, addr, handle, insn, pcdelta, str);
		MATH32 ("-");
		break;
	case ARM_INS_MUL:
		MATH32 ("*");
		break;
	case ARM_INS_SDIV:
		// a zero divisor yields zero when divide traps are disabled
		r_strbuf_appendf (&op->esil, "%s,!,?{,0,%s,=,}{,32,%s,~,32,%s,~,~/,0xffffffff,&,%s,=,}",
			ARG (2), REG (0), ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_UDIV:
		r_strbuf_appendf (&op->esil, "%s,!,?{,0,%s,=,}{,%s,%s,/,%s,=,}",
			ARG (2), REG (0), ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_AND:
		MATH32 ("&");
		break;
	case ARM_INS_ORR:
		MATH32 ("|");
		break;
	case ARM_INS_EOR:
		MATH32 ("^");
		break;
	case ARM_INS_ORN:
		MATH32_NEG ("|");
		break;
	case ARM_INS_LSR:
		if (arm32shiftreg (as, op, handle, insn, str)) {
			break;
		}
		if (insn->detail->arm.update_flags) {
			if (OPCOUNT () == 2 && ISSHIFTED (1)) {
				r_strbuf_appendf (&op->esil, "%s,1,%u,-,0x1,<<,&,!,!,cf,:=,", REG (1), LSHIFT2 (1));
			} else if (OPCOUNT () == 2) {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,<<,&,!,!,cf,:=,},", ARG (1), ARG (0), ARG (1));
			} else {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,<<,&,!,!,cf,:=,},", ARG (2), ARG (1), ARG (2));
			}
		}
		MATH32 (">>");
		break;
	case ARM_INS_LSL:
		if (arm32shiftreg (as, op, handle, insn, str)) {
			break;
		}
		if (insn->detail->arm.update_flags) {
			if (OPCOUNT () == 2 && ISSHIFTED (1)) {
				r_strbuf_appendf (&op->esil, "%s,%u,32,-,0x1,<<,&,!,!,cf,:=,", REG (1), LSHIFT2 (1));
			} else if (OPCOUNT () == 2) {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,32,-,%s,>>,1,&,cf,:=,},", ARG (1), ARG (1), ARG (0));
			} else {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,32,-,%s,>>,1,&,cf,:=,},", ARG (2), ARG (2), ARG (1));
			}
		}
		MATH32 ("<<");
		break;
	case ARM_INS_RRX:
		// the carry comes from the source, which the result may overwrite
		r_strbuf_appendf (&op->esil, "1,%s,>>,31,cf,<<,|,", REG (1));
		if (insn->detail->arm.update_flags) {
			r_strbuf_appendf (&op->esil, "1,%s,&,cf,:=,", REG (1));
		}
		r_strbuf_appendf (&op->esil, "%s,=", REG (0));
		break;
	case ARM_INS_ROR:
		if (arm32shiftreg (as, op, handle, insn, str)) {
			break;
		}
		if (insn->detail->arm.update_flags) {
			if (OPCOUNT () == 2 && ISSHIFTED (1)) {
				r_strbuf_appendf (&op->esil, "%s,1,%u,-,0x1,<<,&,!,!,cf,:=,", REG (1), LSHIFT2 (1));
			} else if (OPCOUNT () == 2) {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,LSL,&,!,!,cf,:=,},", ARG (1), ARG (0), ARG (1));
			} else {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,LSL,&,!,!,cf,:=,},", ARG (2), ARG (1), ARG (2));
			}
		}
		MATH32 ("ROR");
		break;
	case ARM_INS_SVC:
		r_strbuf_appendf (&op->esil, "%s,$", ARG (0));
		break;
	case ARM_INS_PUSH:
#if 0
PUSH { r4, r5, r6, r7, lr }
4,sp,-=,lr,sp,=[4],
4,sp,-=,r7,sp,=[4],
4,sp,-=,r6,sp,=[4],
4,sp,-=,r5,sp,=[4],
4,sp,-=,r4,sp,=[4]

20,sp,-=,r4,sp,=[4],r5,sp,4,+,=[4],r6,sp,8,+,=[4],r7,sp,12,+,=[4],lr,sp,16,+,=[4]
#endif
		r_strbuf_appendf (&op->esil, "%d,sp,-=,%s,sp,=[4]", insn->detail->arm.op_count * 4, REG (0));
		for (i = 1; i < insn->detail->arm.op_count; i++) {
			r_strbuf_appendf (&op->esil, ",%s,sp,%d,+,=[4]", REG (i), i * 4);
		}
		break;
	case ARM_INS_STMDA:
	case ARM_INS_STMDB:
	case ARM_INS_STM:
	case ARM_INS_STMIB: {
		int direction = (insn->id == ARM_INS_STMDA || insn->id == ARM_INS_STMDB ? -1 : 1);
		int offset = direction > 0 ? -1 : -insn->detail->arm.op_count;
		if (insn->id == ARM_INS_STMDA || insn->id == ARM_INS_STMIB) {
			offset++;
		}
		for (i = 1; i < insn->detail->arm.op_count; i++) {
			r_strbuf_appendf (&op->esil, "%s,%s,%d,+,=[4],",
				REG (i), ARG (0), (i + offset) * 4);
		}
		if (ISWRITEBACK32 ()) { //writeback, reg should be incremented
			r_strbuf_appendf (&op->esil, "%d,%s,+=,",
				direction * (insn->detail->arm.op_count - 1) * 4, ARG (0));
		}
		break;
	}
	case ARM_INS_VPUSH:
		width = 0;
		for (i = 0; i < OPCOUNT (); i++) {
			width += REGSIZE32 (i);
		}
		r_strbuf_appendf (&op->esil, "%u,sp,-=", width);
		width = 0;
		for (i = 0; i < OPCOUNT (); i++) {
			r_strbuf_appendf (&op->esil, ",%s,%u,sp,+,=[%u]", REG (i), width, REGSIZE32 (i));
			width += REGSIZE32 (i);
		}
		break;
	case ARM_INS_VPOP:
		width = 0;
		for (i = 0; i < OPCOUNT (); i++) {
			r_strbuf_appendf (&op->esil, "%u,sp,+,[%u],%s,=,", width, REGSIZE32 (i), REG (i));
			width += REGSIZE32 (i);
		}
		r_strbuf_appendf (&op->esil, "%u,sp,+=", width);
		break;
	case ARM_INS_VSTMIA:
		width = 0;
		for (i = 1; i < insn->detail->arm.op_count; i++) {
			r_strbuf_appendf (&op->esil, "%s,%d,%s,+,=[%d],",
				REG (i), width, ARG (0), REGSIZE32 (i));
			width += REGSIZE32 (i);
		}
		// increment if writeback
		if (ISWRITEBACK32 ()) {
			r_strbuf_appendf (&op->esil, "%d,%s,+=,", width, ARG (0));
		}
		break;
	case ARM_INS_VSTMDB:
		width = 0;
		for (i = insn->detail->arm.op_count - 1; i > 0; i--) {
			width += REGSIZE32 (i);
			r_strbuf_appendf (&op->esil, "%s,%d,%s,-,=[%d],",
				REG (i), width, ARG (0), REGSIZE32 (i));
		}
		// decrement writeback is mandatory for VSTMDB
		r_strbuf_appendf (&op->esil, "%d,%s,-=,", width, ARG (0));
		break;
	case ARM_INS_VLDMIA:
		width = 0;
		for (i = 1; i < insn->detail->arm.op_count; i++) {
			r_strbuf_appendf (&op->esil, "%d,%s,+,[%d],%s,=,",
				width, ARG (0), REGSIZE32 (i), REG (i));
			width += REGSIZE32 (i);
		}
		// increment if writeback
		if (ISWRITEBACK32 ()) {
			r_strbuf_appendf (&op->esil, "%d,%s,+=,", width, ARG (0));
		}
		break;
	case ARM_INS_VLDMDB:
		width = 0;
		for (i = insn->detail->arm.op_count - 1; i > 0; i--) {
			width += REGSIZE32 (i);
			r_strbuf_appendf (&op->esil, "%d,%s,-,[%d],%s,=,",
				width, ARG (0), REGSIZE32 (i), REG (i));
		}
		// decrement writeback is mandatory for VLDMDB
		r_strbuf_appendf (&op->esil, "%d,%s,-=,", width, ARG (0));
		break;
	case ARM_INS_ASR:
		if (arm32shiftreg (as, op, handle, insn, str)) {
			break;
		}
		// suffix 'S' forces conditional flag to be updated
		if (insn->detail->arm.update_flags) {
			if (OPCOUNT () == 2 && ISSHIFTED (1)) {
				r_strbuf_appendf (&op->esil, "%s,1,%u,-,0x1,<<,&,!,!,cf,:=,", REG (1), LSHIFT2 (1));
			} else if (OPCOUNT () == 2) {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,<<,&,!,!,cf,:=,},", ARG (1), ARG (0), ARG (1));
			} else if (OPCOUNT () == 3) {
				r_strbuf_appendf (&op->esil, "%s,!,!,?{,%s,1,%s,-,0x1,<<,&,!,!,cf,:=,},", ARG (2), ARG (1), ARG (2));
			}
		}
		if (OPCOUNT () == 2) {
			if (ISSHIFTED (1)) {
				r_strbuf_appendf (&op->esil, "%s,%s,=", ARG (1), ARG (0));
			} else {
				r_strbuf_appendf (&op->esil, "%s,%s,ASR,%s,=", ARG (1), ARG (0), ARG (0));
			}
		} else if (OPCOUNT () == 3) {
			r_strbuf_appendf (&op->esil, "%s,%s,ASR,%s,=", ARG (2), ARG (1), ARG (0));
		}
		break;
	case ARM_INS_POP: {
		// pc is loaded last and apart, through the interworking branch
		const int count = OPCOUNT () - (REGID (OPCOUNT () - 1) == ARM_REG_PC);
		for (i = count; i > 0; i--) {
			r_strbuf_appendf (&op->esil, "%s,", REG (i - 1));
		}
		r_strbuf_appendf (&op->esil, "%d,sp,[*],", count);
		if (count < OPCOUNT ()) {
			r_strbuf_appendf (&op->esil, "%d,sp,+,[4],%s,", 4 * count, arm_bx (as));
		}
		r_strbuf_appendf (&op->esil, "%d,sp,+=", 4 * OPCOUNT ());
		break;
	}
	case ARM_INS_LDMDA:
	case ARM_INS_LDMDB:
	case ARM_INS_LDM:
	case ARM_INS_LDMIB: {
		int direction = (insn->id == ARM_INS_LDMDA || insn->id == ARM_INS_LDMDB) ? -1 : 1;
		int offset = direction > 0 ? -1 : -insn->detail->arm.op_count;
		if (insn->id == ARM_INS_LDMDA || insn->id == ARM_INS_LDMIB) {
			offset++;
		}
		// every word is read before any register is written, as the base may be in the list
		for (i = 1; i < insn->detail->arm.op_count; i++) {
			r_strbuf_appendf (&op->esil, "%s,%d,+,[4],", ARG (0), (i + offset) * 4);
		}
		for (i = insn->detail->arm.op_count - 1; i > 0; i--) {
			r_strbuf_appendf (&op->esil, "%s,=,", REG (i));
		}
		if (ISWRITEBACK32 ()) {
			r_strbuf_appendf (&op->esil, "%d,%s,+=,",
				direction * (insn->detail->arm.op_count - 1) * 4, ARG (0));
		}
		if (!insn->detail->arm.usermode) {
			r_strbuf_replacef (&op->esil, ",pc,=", ",%s", arm_bx (as));
		}
		break;
	}
	case ARM_INS_CMP:
	case ARM_INS_CMN:
		arm32addsub_flags (as, op, addr, handle, insn, pcdelta, str);
		r_strbuf_append (&op->esil, "cf,:=");
		break;
	case ARM_INS_MOVT:
		// replace rd[31:16] with imm16, preserving rd[15:0]
		r_strbuf_appendf (&op->esil, "16,%s,<<,0xffff,%s,&,|,%s,=", ARG (1), REG (0), REG (0));
		break;
	case ARM_INS_ADR:
		r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,+,0xfffffffc,&,%s,=",
			addr + pcdelta, ARG (1), REG (0));
		break;
	case ARM_INS_VMOV:
#if CS_API_MAJOR == 5
	case ARM_INS_FCONSTS:
	case ARM_INS_FCONSTD:
#endif
		if (OPCOUNT () == 2 && INSOP (1).type == ARM_OP_FP) {
			const int bits = arm32_vfp_bits (insn);
			RNumFloat value;
			if (bits == 32) {
				value.f32 = (float)INSOP (1).fp;
				r_strbuf_appendf (&op->esil, "0x%x,%s,=", value.u32, REG (0));
			} else if (bits == 64) {
				value.f64 = INSOP (1).fp;
				r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,=", value.u64, REG (0));
			}
			break;
		}
		// fall through
	case ARM_INS_MOV:
#if CS_API_MAJOR > 4
	case ARM_INS_MOVS: // capstone's id for thumb's 16-bit movs rd, rm and t2 movs.w with a shift
#endif
	case ARM_INS_MOVW:
		// MATH32 ("=") left nothing for its mask, which aborted the esil before the flags
		if (ISREG (1) && REGID (1) == ARM_REG_PC) {
			r_strbuf_appendf (&op->esil, "0x%"PFMT64x",%s,=", addr + pcdelta, REG (0));
		} else {
			r_strbuf_appendf (&op->esil, "%s,%s,=", ARG (1), REG (0));
		}
		break;
	case ARM_INS_CBZ:
		r_strbuf_appendf (&op->esil, "%s,!,?{,%" PFMT32u ",pc,:=,}",
			REG (0), IMM (1));
		break;
	case ARM_INS_CBNZ:
		r_strbuf_appendf (&op->esil, "%s,?{,%" PFMT32u ",pc,:=,}",
			REG (0), IMM (1));
		break;
	case ARM_INS_STRT:
	case ARM_INS_STR:
	case ARM_INS_STRHT:
	case ARM_INS_STRH:
	case ARM_INS_STRBT:
	case ARM_INS_STRB: {
		const int id = insn->id;
		const int size = (id == ARM_INS_STRH || id == ARM_INS_STRHT)? 2: (id == ARM_INS_STRB || id == ARM_INS_STRBT)? 1: 4;
		if (REGID (0) == ARM_REG_PC) {
			r_strbuf_appendf (&op->esil, "0x%"PFMT64x",", addr + pcdelta);
		} else {
			r_strbuf_appendf (&op->esil, "%s,", REG (0));
		}
		arm32_mem_addr (&op->esil, handle, insn, 1, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",=[%d]", size);
		arm32_mem_writeback (as, &op->esil, handle, insn, str, 1);
		break;
	}
	case ARM_INS_STREX:
	case ARM_INS_STREXB:
	case ARM_INS_STREXH: {
		// there is no exclusive monitor to lose, so the store always succeeds
		const int size = insn->id == ARM_INS_STREXB? 1: insn->id == ARM_INS_STREXH? 2: 4;
		r_strbuf_appendf (&op->esil, "%s,", REG (1));
		arm32_mem_addr (&op->esil, handle, insn, 2, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",=[%d],0,%s,=", size, REG (0));
		break;
	}
	case ARM_INS_STREXD:
		r_strbuf_appendf (&op->esil, "%s,", REG (1));
		arm32_mem_addr (&op->esil, handle, insn, 3, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",=[4],%s,4,", REG (2));
		arm32_mem_addr (&op->esil, handle, insn, 3, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",+,0xffffffff,&,=[4],0,%s,=", REG (0));
		break;
	case ARM_INS_STRD:
		r_strbuf_appendf (&op->esil, "%s,", REG (0));
		arm32_mem_addr (&op->esil, handle, insn, 2, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",=[4],%s,4,", REG (1));
		arm32_mem_addr (&op->esil, handle, insn, 2, addr, pcdelta);
		r_strbuf_append (&op->esil, ",+,0xffffffff,&,=[4]");
		arm32_mem_writeback (as, &op->esil, handle, insn, str, 2);
		break;
	case ARM_INS_TST:
		r_strbuf_appendf (&op->esil, "0,%s,%s,&,==", ARG(1), ARG(0));
		break;
	case ARM_INS_TEQ:
		r_strbuf_appendf (&op->esil, "0,%s,%s,^,==", ARG (1), ARG (0));
		break;
	case ARM_INS_LDREXD:
		op->family = R_ANAL_OP_FAMILY_THREAD;
		// intentional fallthrough
	case ARM_INS_LDRD:
		if (REGBASE (2) == ARM_REG_PC && !HASMEMINDEX (2)) {
			op->refptr = 8;
			op->ptr = ((addr + pcdelta) & ~3ULL) + MEMDISP (2);
		}
		arm32_mem_addr (&op->esil, handle, insn, 2, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",DUP,[4],%s,=,4,+,[4],%s,=", REG (0), REG (1));
		arm32_mem_writeback (as, &op->esil, handle, insn, str, 2);
		break;
	case ARM_INS_SXTB:
	case ARM_INS_SXTH:
		r_strbuf_appendf (&op->esil, "%d,%s,~,%s,=",
			(insn->id == ARM_INS_SXTB)? 8: 16, ARG (1), REG (0));
		break;
	case ARM_INS_LDREX:
	case ARM_INS_LDREXB:
	case ARM_INS_LDREXH:
		op->family = R_ANAL_OP_FAMILY_THREAD;
		// intentional fallthrough
	case ARM_INS_LDRHT:
	case ARM_INS_LDRH:
	case ARM_INS_LDRT:
	case ARM_INS_LDRB:
	case ARM_INS_LDRBT:
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
	case ARM_INS_LDR:
		switch (insn->id) {
		case ARM_INS_LDRSH:
		case ARM_INS_LDRSHT:
			ldext = "16,SWAP,~";
			ldsz = 2;
			break;
		case ARM_INS_LDRHT:
		case ARM_INS_LDRH:
		case ARM_INS_LDREXH:
			ldext = "0xffff,&";
			ldsz = 2;
			break;
		case ARM_INS_LDRSB:
		case ARM_INS_LDRSBT:
			ldext = "8,SWAP,~";
			ldsz = 1;
			break;
		case ARM_INS_LDRB:
		case ARM_INS_LDRBT:
		case ARM_INS_LDREXB:
			ldext = "0xff,&";
			ldsz = 1;
			break;
		}
		if (REGBASE (1) == ARM_REG_PC && !HASMEMINDEX (1)) {
			op->refptr = arm_memref_size (op, insn, 1, 32);
			op->ptr = ((addr + pcdelta) & ~3ULL) + MEMDISP (1);
		}
		arm32_mem_addr (&op->esil, handle, insn, 1, addr, pcdelta);
		r_strbuf_appendf (&op->esil, ",[%d],%s,%s,=", ldsz, ldext, REG (0));
		arm32_mem_writeback (as, &op->esil, handle, insn, str, 1);
		if (insn->id == ARM_INS_LDR && REGID (0) == ARM_REG_PC) {
			r_strbuf_replacef (&op->esil, ",pc,=", ",%s", arm_bx (as));
		}
		break;
	case ARM_INS_SMULBB:
	case ARM_INS_SMULBT:
	case ARM_INS_SMULTB:
	case ARM_INS_SMULTT:
	case ARM_INS_SMLABB:
	case ARM_INS_SMLABT:
	case ARM_INS_SMLATB:
	case ARM_INS_SMLATT:
	case ARM_INS_SMULWB:
	case ARM_INS_SMULWT:
	case ARM_INS_SMLAWB:
	case ARM_INS_SMLAWT:
		arm32_halfmul (op, handle, insn);
		break;
	case ARM_INS_SSAT:
	case ARM_INS_USAT:
		if (OPCOUNT () >= 3 && ISIMM (1) && IMM (1) <= 32) {
			// out of range when the value biased by the lowest one does not fit in n bits; q records it
			const bool sign = insn->id == ARM_INS_SSAT;
			const ut32 n = IMM (1);
			const ut64 lo = sign? (UT64_MAX << (n - 1)): 0;
			const ut64 hi = sign? (1ULL << (n - 1)) - 1: (1ULL << n) - 1;
			char *val = r_str_newf ("32,0xffffffff,%s,&,~", ARG (2));
			r_strbuf_appendf (&op->esil, "%u,0x%"PFMT64x",%s,-,>>,?{,63,%s,>>,?{,0x%"PFMT64x",}{,0x%"PFMT64x",},%s,=,1,qf,:=,}{,%s,0xffffffff,&,%s,=,}",
				n, lo, val, val, lo & UT32_MAX, hi, REG (0), val, REG (0));
			free (val);
		}
		break;
	case ARM_INS_MRS:
		// the execution state bits (IT, J and T) read as zero
		if (OPCOUNT () == 2 && ISREG (1) && (REGID (1) == ARM_REG_APSR || REGID (1) == ARM_REG_CPSR)) {
			r_strbuf_appendf (&op->esil, "0xf8ff03df,cpsr,&,%s,=", REG (0));
		}
		break;
	case ARM_INS_MSR: {
		const ut32 mask = arm32_msr_mask (INSOP (0).reg);
		if (mask) {
			r_strbuf_appendf (&op->esil, "0x%x,%s,&,0x%x,cpsr,&,|,cpsr,=", mask, ARG (1), ~mask);
		}
		break;
	}
	case ARM_INS_RBIT:
		// swap adjacent bits, then pairs, nibbles, bytes and halfwords
		r_strbuf_appendf (&op->esil, "%s,DUP,1,SWAP,>>,0x55555555,&,SWAP,0x55555555,&,1,SWAP,<<,|,DUP,2,SWAP,>>,0x33333333,&,SWAP,0x33333333,&,2,SWAP,<<,|,DUP,4,SWAP,>>,0x0f0f0f0f,&,SWAP,0x0f0f0f0f,&,4,SWAP,<<,|,DUP,8,SWAP,>>,0x00ff00ff,&,SWAP,0x00ff00ff,&,8,SWAP,<<,|,DUP,16,SWAP,>>,SWAP,16,SWAP,<<,0xffffffff,&,|,%s,=", REG (1), REG (0));
		break;
	case ARM_INS_SBFX:
		if (IMM (3) > 0 && IMM (3) <= 32 - IMM (2)) {
			r_strbuf_appendf (&op->esil, "%d,%d,%s,%d,%"PFMT64u",<<,&,>>,~,%s,=",
				IMM (3), IMM (2), REG (1), IMM (2), bitmask_by_width[IMM (3) - 1], REG (0));
		}
		break;
	case ARM_INS_PKHBT:
		r_strbuf_appendf (&op->esil, "0xffff0000,%s,&,0xffff,%s,&,|,%s,=", ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_PKHTB:
		r_strbuf_appendf (&op->esil, "0xffff,%s,&,0xffff0000,%s,&,|,%s,=", ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_UBFX:
		if (IMM (3) > 0 && IMM (3) <= 32 - IMM (2)) {
			size_t index = IMM (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			r_strbuf_appendf (&op->esil, "%d,%s,%d,%"PFMT64u",<<,&,>>,%s,=",
				IMM(2), REG(1), IMM(2), bitmask_by_width[index], REG(0));
		}
		break;
	case ARM_INS_UXTB:
		r_strbuf_appendf (&op->esil, "%s,0xff,&,%s,=", ARG(1), REG(0));
		break;
	case ARM_INS_UXTH:
		r_strbuf_appendf (&op->esil, "%s,0xffff,&,%s,=", ARG (1), REG (0));
		break;
	case ARM_INS_UXTB16:
		r_strbuf_appendf (&op->esil, "%s,0x00ff00ff,&,%s,=", ARG (1), REG (0));
		break;
	case ARM_INS_SXTB16:
		// bytes 0 and 2 sign-extended into the two halfwords
		r_strbuf_appendf (&op->esil, "0xffff0000,16,8,0xff,16,%s,>>,&,~,<<,&,0xffff,8,0xff,%s,&,~,&,|,%s,=",
			ARG (1), ARG (1), REG (0));
		break;
	case ARM_INS_UXTAB:
	case ARM_INS_UXTAH:
		r_strbuf_appendf (&op->esil, "%s,%s,&,%s,+,%s,=",
			ARG (2), (insn->id == ARM_INS_UXTAB)? "0xff": "0xffff", ARG (1), REG (0));
		break;
	case ARM_INS_SXTAB:
	case ARM_INS_SXTAH:
		r_strbuf_appendf (&op->esil, "%s,%s,%s,&,~,%s,+,%s,=",
			(insn->id == ARM_INS_SXTAB)? "8": "16", (insn->id == ARM_INS_SXTAB)? "0xff": "0xffff",
			ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_UXTAB16:
		// each halfword of rn plus the byte below it in rm, without a carry between the halves
		r_strbuf_appendf (&op->esil, "0xffff0000,0xff0000,%s,&,0xffff0000,%s,&,+,&,0xffff,0xff,%s,&,%s,+,&,|,%s,=",
			ARG (2), ARG (1), ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_SXTAB16:
		r_strbuf_appendf (&op->esil, "0xffff0000,16,8,0xff,16,%s,>>,&,~,<<,0xffff0000,%s,&,+,&,"
			"0xffff,8,0xff,%s,&,~,%s,+,&,|,%s,=",
			ARG (2), ARG (1), ARG (2), ARG (1), REG (0));
		break;
	case ARM_INS_RSB:
		arm32addsub_flags (as, op, addr, handle, insn, pcdelta, str);
		if (OPCOUNT () == 2) {
			r_strbuf_appendf (&op->esil, "%s,%s,-=", ARG(0), ARG(1));
		} else if (OPCOUNT () == 3) {
			r_strbuf_appendf (&op->esil, "%s,%s,-,%s,=", ARG(1), ARG(2), ARG(0));
		}
		break;
	case ARM_INS_BIC:
		if (OPCOUNT () == 2) {
			r_strbuf_appendf (&op->esil, "%s,0xffffffff,^,%s,&=", ARG(1), ARG(0));
		} else {
			r_strbuf_appendf (&op->esil, "%s,0xffffffff,^,%s,&,%s,=", ARG(2), ARG(1), ARG(0));
		}
		break;
	case ARM_INS_SMMUL:
	case ARM_INS_SMMULR:
	case ARM_INS_SMMLA:
	case ARM_INS_SMMLAR:
	case ARM_INS_SMMLS:
	case ARM_INS_SMMLSR: {
		// the top word of the signed 64-bit product, accumulated into ra:0 and optionally rounded
		const int id = insn->id;
		const bool round = id == ARM_INS_SMMULR || id == ARM_INS_SMMLAR || id == ARM_INS_SMMLSR;
		r_strbuf_appendf (&op->esil, "32,32,%s,~,32,%s,~,*", REG (2), REG (1));
		if (id == ARM_INS_SMMLA || id == ARM_INS_SMMLAR) {
			r_strbuf_appendf (&op->esil, ",32,%s,<<,+", REG (3));
		} else if (id == ARM_INS_SMMLS || id == ARM_INS_SMMLSR) {
			r_strbuf_appendf (&op->esil, ",32,%s,<<,-", REG (3));
		}
		r_strbuf_appendf (&op->esil, "%s,>>,0xffffffff,&,%s,=", round? ",0x80000000,+": "", REG (0));
		break;
	}
	case ARM_INS_UMULL:
	case ARM_INS_SMULL:
	case ARM_INS_UMLAL:
	case ARM_INS_SMLAL:
	case ARM_INS_UMAAL:
		{
			// rdhi:rdlo = rn * rm, plus rdhi:rdlo (umlal, smlal) or plus rdhi and rdlo (umaal), as one 64-bit sum
			const bool sign = insn->id == ARM_INS_SMULL || insn->id == ARM_INS_SMLAL;
			const char *lo = REG (0);
			const char *hi = REG (1);
			if (sign) {
				r_strbuf_appendf (&op->esil, "32,32,%s,~,32,%s,~,*", REG (2), REG (3));
			} else {
				r_strbuf_appendf (&op->esil, "32,%s,%s,*", REG (2), REG (3));
			}
			if (insn->id == ARM_INS_UMLAL || insn->id == ARM_INS_SMLAL) {
				r_strbuf_appendf (&op->esil, ",32,%s,<<,%s,|,+", hi, lo);
			} else if (insn->id == ARM_INS_UMAAL) {
				r_strbuf_appendf (&op->esil, ",%s,+,%s,+", hi, lo);
			}
			r_strbuf_appendf (&op->esil, ",DUP,0xffffffff,&,%s,=,>>,%s,=", lo, hi);
			if (insn->detail->arm.update_flags && insn->id != ARM_INS_UMAAL) {
				// the shared nz update reads the last compared value: give it the sign of rdhi,
				// and make it zero only when all 64 bits are
				r_strbuf_appendf (&op->esil, ",0,%s,%s,!,!,|,==", hi, lo);
			}
		}
		break;
	case ARM_INS_MLS:
		r_strbuf_appendf (&op->esil, "%s,%s,*,%s,-,0xffffffff,&,%s,=",
			REG(1), REG(2), REG(3), REG(0));
		break;
	case ARM_INS_MLA:
		r_strbuf_appendf (&op->esil, "%s,%s,*,%s,+,0xffffffff,&,%s,=",
			REG(1), REG(2), REG(3), REG(0));
		break;
	case ARM_INS_MVN:
		r_strbuf_appendf (&op->esil, "-1,%s,^,0xffffffff,&,%s,=",
			ARG(1), REG(0));
		break;
	case ARM_INS_BFI:
	{
		if (OPCOUNT() >= 3 && ISIMM(3) && IMM(3) > 0 && IMM(3) < 64) {
			size_t index = IMM (3) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			ut64 mask = bitmask_by_width[index];
			ut64 shift = IMM(2);
			ut64 notmask = ~(mask << shift);
			// notmask,dst,&,lsb,mask,src,&,<<,|,dst,=
			r_strbuf_appendf (&op->esil, "%"PFMT64u",%s,&,%"PFMT64u",%"PFMT64u",%s,&,<<,|,0xffffffff,&,%s,=",
				notmask, REG(0), shift, mask, REG(1), REG(0));
		}
		break;
	}
	case ARM_INS_BFC:
	{
		if (OPCOUNT() >= 2 && ISIMM(2) && IMM(2) > 0 && IMM(2) < 64) {
			size_t index = IMM (2) - 1;
			if (index >= BITMASK_BY_WIDTH_COUNT) {
				index = 0;
			}
			ut64 mask = bitmask_by_width[IMM(2) - 1];
			ut64 shift = IMM(1);
			ut64 notmask = ~(mask << shift);
			// notmask,dst,&,dst,=
			r_strbuf_appendf (&op->esil, "%"PFMT64u",%s,&,0xffffffff,&,%s,=",
				notmask, REG(0), REG(0));
		}
		break;
	}
	case ARM_INS_REV:
	{
		const char *r0 = REG(0);
		const char *r1 = REG(1);
		// the whole source is read before the write, so rd == rn works
		r_strbuf_appendf (&op->esil,
			"24,0xff,%s,&,<<,"
			"16,0xff,8,%s,>>,&,<<,|,"
			"8,0xff,16,%s,>>,&,<<,|,"
			"0xff,24,%s,>>,&,|,%s,=",
			r1, r1, r1, r1, r0);
		break;
	}
	case ARM_INS_REV16:
	{
		const char *r0 = REG(0);
		const char *r1 = REG(1);
		r_strbuf_appendf (&op->esil,
			"8,0xff00ff00,%s,&,>>,"
			"8,0x00ff00ff,%s,&,<<,|,%s,=",
			r1, r1, r0);
		break;
	}
	case ARM_INS_REVSH:
	{
		const char *r0 = REG(0);
		const char *r1 = REG(1);
		r_strbuf_appendf (&op->esil,
			"16,8,0xff00,%s,&,>>,"
			"8,0x00ff,%s,&,<<,|,~,%s,=",
			r1, r1, r0);
		break;
	}
	case ARM_INS_TBB:
	case ARM_INS_TBH:
	{
		const bool halfword = insn->id == ARM_INS_TBH;
		r_strbuf_appendf (&op->esil, "%s,%s%s,+,0xffffffff,&,[%d],2,*,pc,+,pc,:=",
			MEMBASE (0), MEMINDEX (0), halfword? ",2,*": "", halfword? 2: 1);
		break;
	}
	default:
		break;
	}
	// Update flags if required...TODO different instructions update different flags, but this should fix
	// many errors
	if (insn->detail->arm.update_flags) {
		switch(insn->id) {
#if CS_API_MAJOR == 5
		case ARM_INS_FMSTAT:
#endif
		case ARM_INS_VMRS:
		case ARM_INS_VMSR:
		case ARM_INS_VCMP:
		case ARM_INS_VCMPE:
			break;
		case ARM_INS_SADD16:
		case ARM_INS_SADD8:
		case ARM_INS_SSUB16:
		case ARM_INS_SSUB8:
		case ARM_INS_UADD16:
		case ARM_INS_UADD8:
		case ARM_INS_USUB16:
		case ARM_INS_USUB8:
			// the parallel add/sub family writes GE, never NZCV
			break;
		case ARM_INS_CMP:
		case ARM_INS_CMN:
			// set by arm32addsub_flags
			break;
		case ARM_INS_ADD:
		case ARM_INS_RSB:
		case ARM_INS_RSC:
		case ARM_INS_SUB:
		case ARM_INS_SBC:
		case ARM_INS_ADC:
			// nzv were set by arm32addsub_flags, which left the carry on the stack
			if (arm32addsub_sets_flags (insn) && !(ISREG (0) && REGID (0) == ARM_REG_PC)) {
				r_strbuf_append (&op->esil, ",cf,:=");
			}
			break;
		default:
			r_strbuf_append (&op->esil, ",$z,zf,:=,31,$s,nf,:=");
			if (carry_on_stack) {
				r_strbuf_append (&op->esil, ",cf,:=");
			}
		}
	}

	r_strbuf_append (&op->esil, postfix);

	return 0;
}

static int cond_cs2r2(int cc) {
	if (cc == ARM_CC_AL || cc < 0) {
		cc = R_ANAL_CONDTYPE_AL;
	} else {
		switch (cc) {
		case ARM_CC_EQ: cc = R_ANAL_CONDTYPE_EQ; break;
		case ARM_CC_NE: cc = R_ANAL_CONDTYPE_NE; break;
		case ARM_CC_HS: cc = R_ANAL_CONDTYPE_HS; break;
		case ARM_CC_LO: cc = R_ANAL_CONDTYPE_LO; break;
		case ARM_CC_MI: cc = R_ANAL_CONDTYPE_MI; break;
		case ARM_CC_PL: cc = R_ANAL_CONDTYPE_PL; break;
		case ARM_CC_VS: cc = R_ANAL_CONDTYPE_VS; break;
		case ARM_CC_VC: cc = R_ANAL_CONDTYPE_VC; break;
		case ARM_CC_HI: cc = R_ANAL_CONDTYPE_HI; break;
		case ARM_CC_LS: cc = R_ANAL_CONDTYPE_LS; break;
		case ARM_CC_GE: cc = R_ANAL_CONDTYPE_GE; break;
		case ARM_CC_LT: cc = R_ANAL_CONDTYPE_LT; break;
		case ARM_CC_GT: cc = R_ANAL_CONDTYPE_GT; break;
		case ARM_CC_LE: cc = R_ANAL_CONDTYPE_LE; break;
		}
	}
	return cc;
}

static void anop64(csh handle, RAnalOp *op, cs_insn *insn) {
	ut64 addr = op->addr;

	/* grab family */
	if (cs_insn_group (handle, insn, ARM64_GRP_CRC )) {
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
#if CS_API_MAJOR < 6
	// XXX - Can't find ARM64 feature crypto in cs6 arm64
	} else if (cs_insn_group (handle, insn, ARM64_GRP_CRYPTO)) {
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
#endif
	} else if (cs_insn_group (handle, insn, ARM64_GRP_PRIVILEGE)) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	} else if (cs_insn_group (handle, insn, ARM64_GRP_NEON)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	} else if (cs_insn_group (handle, insn, ARM64_GRP_FPARMV8)) {
		op->family = R_ANAL_OP_FAMILY_FPU;
	} else {
		op->family = R_ANAL_OP_FAMILY_CPU;
	}

	op->cond = cond_cs2r2 (insn->detail->arm64.cc);
	if (op->cond == R_ANAL_CONDTYPE_NV) {
		op->type = R_ANAL_OP_TYPE_NOP;
		return;
	}

	switch (insn->detail->arm64.cc) {
	case ARM64_CC_GE:
	case ARM64_CC_GT:
	case ARM64_CC_LE:
	case ARM64_CC_LT:
		op->sign = true;
		break;
	default:
		break;
	}

	switch (insn->id) {
#if CS_API_MAJOR > 4
	case ARM64_INS_UDF:
		op->type = R_ANAL_OP_TYPE_ILL;
		break;
	case ARM64_INS_PACDA:
	case ARM64_INS_PACDB:
	case ARM64_INS_PACDZA:
	case ARM64_INS_PACDZB:
	case ARM64_INS_PACGA:
	case ARM64_INS_PACIA:
	case ARM64_INS_PACIA1716:
	case ARM64_INS_PACIASP:
	case ARM64_INS_PACIAZ:
	case ARM64_INS_PACIB:
	case ARM64_INS_PACIB1716:
	case ARM64_INS_PACIBSP:
	case ARM64_INS_PACIBZ:
	case ARM64_INS_PACIZA:
	case ARM64_INS_PACIZB:
	case ARM64_INS_AUTDA:
	case ARM64_INS_AUTDB:
	case ARM64_INS_AUTDZA:
	case ARM64_INS_AUTDZB:
	case ARM64_INS_AUTIA:
	case ARM64_INS_AUTIA1716:
	case ARM64_INS_AUTIASP:
	case ARM64_INS_AUTIAZ:
	case ARM64_INS_AUTIB:
	case ARM64_INS_AUTIB1716:
	case ARM64_INS_AUTIBSP:
	case ARM64_INS_AUTIBZ:
	case ARM64_INS_AUTIZA:
	case ARM64_INS_AUTIZB:
	case ARM64_INS_XPACD:
	case ARM64_INS_XPACI:
	case ARM64_INS_XPACLRI:
		op->type = R_ANAL_OP_TYPE_CMP;
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		break;
#endif
	case ARM64_INS_SVC:
		op->type = R_ANAL_OP_TYPE_SWI;
		op->val = IMM64(0);
		break;
	case ARM64_INS_ADRP:
	case ARM64_INS_ADR:
		op->type = R_ANAL_OP_TYPE_LEA;
		op->ptr = IMM64(1);
		break;
	case ARM64_INS_NOP:
		op->type = R_ANAL_OP_TYPE_NOP;
		op->cycles = 1;
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_SUBP:
	case ARM64_INS_SUBPS:
		op->cycles = 1;
		op->sign = true;
		op->type = insn->id == ARM64_INS_SUBPS && (arm64_reg)REGID64 (0) == ARM64_REG_XZR? R_ANAL_OP_TYPE_CMP: R_ANAL_OP_TYPE_SUB;
		break;
#if CS_API_MAJOR == 5
	case ARM64_INS_CMPP:
		op->type = R_ANAL_OP_TYPE_CMP;
		op->sign = true;
		break;
#endif
	case ARM64_INS_SUBG:
#endif
#if CS_API_MAJOR >= 6
	case ARM64_INS_SUBPT:
#endif
	case ARM64_INS_SUB:
		if (ISREG64(0) && (arm64_reg) REGID64(0) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			if (ISIMM64(2) && ISREG64(1) && (arm64_reg) REGID64(1) == ARM64_REG_SP) {
				//sub sp, sp, 0x10
				op->stackptr = SHIFTED_IMM64 (2, 64);
			}
			op->val = op->stackptr;
		}
		op->cycles = 1;
		/* fallthru */
	case ARM64_INS_MSUB:
#if CS_API_MAJOR >= 6
	case ARM64_INS_MSUBPT:
#endif
	case ARM64_INS_FSUB:
	case ARM64_INS_FMSUB:
	case ARM64_INS_FNMSUB:
	case ARM64_INS_SBC:
	case ARM64_INS_NGC:
	case ARM64_INS_NGCS:
#if CS_API_MAJOR > 4
	case ARM64_INS_SBCS:
	case ARM64_INS_SUBS:
#endif
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case ARM64_INS_FDIV:
	case ARM64_INS_SDIV:
	case ARM64_INS_UDIV:
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case ARM64_INS_MUL:
	case ARM64_INS_SMULL:
	case ARM64_INS_FMUL:
	case ARM64_INS_FNMUL:
	case ARM64_INS_UMULL:
		/* TODO: if next instruction is also a MUL, cycles are /=2 */
		/* also known as Register Indexing Addressing */
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_ADDG:
#endif
#if CS_API_MAJOR >= 6
	case ARM64_INS_ADDPT:
#endif
	case ARM64_INS_ADD:
		if (ISREG64 (0) && (arm64_reg) REGID64 (0) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			if (ISIMM64 (2) && ISREG64 (1) && (arm64_reg) REGID64 (1) == ARM64_REG_SP) {
				//add sp, sp, 0x10
				op->stackptr = -(st64)SHIFTED_IMM64 (2, 64);
			}
			// op->val = op->stackptr;
		} else if ((arm64_reg) REGID64 (0) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_RESET;
			op->stackptr = 0;
		} else {
			if (ISIMM64 (2)) {
				op->val = SHIFTED_IMM64 (2, 64);
			} else {
				op->val = 0;
			}
		}
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case ARM64_INS_ADC:
	case ARM64_INS_UMADDL:
	case ARM64_INS_SMADDL:
	case ARM64_INS_FADD:
	case ARM64_INS_FMADD:
	case ARM64_INS_FNMADD:
	case ARM64_INS_MADD:
#if CS_API_MAJOR >= 6
	case ARM64_INS_MADDPT:
#endif
#if CS_API_MAJOR > 4
	case ARM64_INS_ADDS:
	case ARM64_INS_ADCS:
#endif
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
#if CS_API_MAJOR >= 6
	case ARM64_INS_MADPT:
	case ARM64_INS_MLAPT:
		op->type = R_ANAL_OP_TYPE_ADD;
		op->family = R_ANAL_OP_FAMILY_VEC;
		break;
#endif
	case ARM64_INS_CSEL:
	case ARM64_INS_FCSEL:
	case ARM64_INS_CSET:
	case ARM64_INS_CINC:
		op->type = R_ANAL_OP_TYPE_CMOV;
		break;
#if 0
	case ARM64_INS_BTI:
		op->type = R_ANAL_OP_TYPE_NOP;
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		break;
#endif
	case ARM64_INS_MOV:
		if ((arm64_reg) REGID64(0) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_RESET;
			op->stackptr = 0;
		}
		op->cycles = 1;
		/* fallthru */
	case ARM64_INS_MOVI:
	case ARM64_INS_MOVK:
	case ARM64_INS_MOVN:
	case ARM64_INS_SMOV:
	case ARM64_INS_UMOV:
	case ARM64_INS_FMOV:
	case ARM64_INS_SBFX:
	case ARM64_INS_UBFX:
	case ARM64_INS_UBFM:
	case ARM64_INS_BFI:
	case ARM64_INS_SBFIZ:
	case ARM64_INS_UBFIZ:
	case ARM64_INS_BFXIL:
		op->type = R_ANAL_OP_TYPE_MOV;
		if (ISIMM64 (1)) {
			op->val = IMM64(1);
		}
		break;
	case ARM64_INS_MRS:
	case ARM64_INS_MSR:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case ARM64_INS_MOVZ:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->ptr = 0LL;
		op->ptrsize = 8;
		op->val = IMM64(1);
		break;
	case ARM64_INS_UXTB:
	case ARM64_INS_SXTB:
		op->type = R_ANAL_OP_TYPE_CAST;
		op->ptr = 0LL;
		op->ptrsize = 1;
		break;
	case ARM64_INS_UXTH:
	case ARM64_INS_SXTH:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->ptr = 0LL;
		op->ptrsize = 2;
		break;
	case ARM64_INS_UXTW:
	case ARM64_INS_SXTW:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->ptr = 0LL;
		op->ptrsize = 4;
		break;
	case ARM64_INS_BRK:
	case ARM64_INS_HLT:
		op->type = R_ANAL_OP_TYPE_TRAP;
		// hlt stops the process, not skips some cycles like in x86
		break;
	case ARM64_INS_DMB:
	case ARM64_INS_DSB:
	case ARM64_INS_ISB:
		op->family = R_ANAL_OP_FAMILY_THREAD;
		// intentional fallthrough
	case ARM64_INS_IC: // instruction cache invalidate
	case ARM64_INS_DC: // data cache invalidate
		op->type = R_ANAL_OP_TYPE_SYNC; // or cache
		break;
	//  XXX unimplemented instructions
	case ARM64_INS_CLZ:
	case ARM64_INS_CLS:
	case ARM64_INS_CNT:
	case ARM64_INS_DUP:
	case ARM64_INS_XTN:
	case ARM64_INS_XTN2:
	case ARM64_INS_REV:
	case ARM64_INS_REV64:
	case ARM64_INS_REV16:
	case ARM64_INS_REV32:
	case ARM64_INS_EXT:
	case ARM64_INS_INS:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case ARM64_INS_LSL:
		op->cycles = 1;
		/* fallthru */
	case ARM64_INS_SHL:
	case ARM64_INS_USHLL:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case ARM64_INS_LSR:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case ARM64_INS_ASR:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SAR;
		break;
	case ARM64_INS_NEG:
	case ARM64_INS_NEGS:
	case ARM64_INS_FNEG:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case ARM64_INS_FCVT:
	case ARM64_INS_FCVTAS:
	case ARM64_INS_FCVTAU:
	case ARM64_INS_FCVTMS:
	case ARM64_INS_FCVTMU:
	case ARM64_INS_FCVTNS:
	case ARM64_INS_FCVTNU:
	case ARM64_INS_FCVTPS:
	case ARM64_INS_FCVTPU:
	case ARM64_INS_FCVTZS:
	case ARM64_INS_FCVTZU:
	case ARM64_INS_SCVTF:
	case ARM64_INS_UCVTF:
		op->type = R_ANAL_OP_TYPE_CAST;
		break;
	case ARM64_INS_CMP:
		op->type = R_ANAL_OP_TYPE_CMP;
		if (ISIMM64 (1)) {
			op->val = SHIFTED_IMM64 (1, 64);
		}
		break;
	case ARM64_INS_FCMP:
	case ARM64_INS_FCMPE:
	case ARM64_INS_FCCMP:
	case ARM64_INS_FCCMPE:
	case ARM64_INS_CCMP:
	case ARM64_INS_CCMN:
	case ARM64_INS_CMN:
	case ARM64_INS_TST:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case ARM64_INS_ROR:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_ROR;
		break;
	case ARM64_INS_AND:
	case ARM64_INS_BIC:
#if CS_API_MAJOR > 4
	case ARM64_INS_ANDS:
	case ARM64_INS_BICS:
#endif
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case ARM64_INS_ORR:
		// orr rd, zr, imm moves imm whether or not it prints as mov
		if (OPCOUNT64 () == 3 && ISREG64 (1) && ISIMM64 (2) &&
				((arm64_reg)REGID64 (1) == ARM64_REG_WZR || (arm64_reg)REGID64 (1) == ARM64_REG_XZR)) {
			op->type = R_ANAL_OP_TYPE_MOV;
			op->val = IMM64 (2);
			break;
		}
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case ARM64_INS_ORN:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case ARM64_INS_EOR:
	case ARM64_INS_EON:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case ARM64_INS_STRB:
	case ARM64_INS_STURB:
	case ARM64_INS_STUR:
	case ARM64_INS_STR:
	case ARM64_INS_STP:
	case ARM64_INS_STNP:
	case ARM64_INS_STXR:
	case ARM64_INS_STXRH:
	case ARM64_INS_STLXR:
	case ARM64_INS_STLXRH:
	case ARM64_INS_STXRB:
		op->type = R_ANAL_OP_TYPE_STORE;
		if (ISPREINDEX64 () && (arm64_reg) REGBASE64 (2) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)MEMDISP64 (2);
		} else if (ISPOSTINDEX64 () && (arm64_reg) REGID64 (2) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)IMM64 (3);
		} else if (ISPREINDEX64 () && (arm64_reg) REGBASE64 (1) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)MEMDISP64 (1);
		} else if (ISPOSTINDEX64 () && (arm64_reg) REGID64 (1) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)IMM64 (2);
		}
		break;
	case ARM64_INS_ST1:
	case ARM64_INS_ST2:
	case ARM64_INS_ST3:
	case ARM64_INS_ST4:
		// the fixed post-index offset is derived by vec_ldst_wb when
		// Capstone leaves the operand out
		op->type = R_ANAL_OP_TYPE_STORE;
		arm64_vec_ldst_stack (op, insn);
		break;
	case ARM64_INS_LD1:
	case ARM64_INS_LD1R:
	case ARM64_INS_LD2:
	case ARM64_INS_LD2R:
	case ARM64_INS_LD3:
	case ARM64_INS_LD3R:
	case ARM64_INS_LD4:
	case ARM64_INS_LD4R:
		op->type = R_ANAL_OP_TYPE_LOAD;
		arm64_vec_ldst_stack (op, insn);
		break;
	case ARM64_INS_LDXR:
	case ARM64_INS_LDXRB:
	case ARM64_INS_LDXRH:
	case ARM64_INS_LDAXR:
	case ARM64_INS_LDAXRB:
	case ARM64_INS_LDAXRH:
	case ARM64_INS_LDAR:
	case ARM64_INS_LDARB:
	case ARM64_INS_LDARH:
		op->type = R_ANAL_OP_TYPE_LOAD;
		op->ptrsize = arm_memref_size (NULL, insn, 1, 64);
		op->refptr = op->ptrsize;
		break;
	case ARM64_INS_LDUR:
	case ARM64_INS_LDURB:
	case ARM64_INS_LDURH:
	case ARM64_INS_LDRSW:
	case ARM64_INS_LDRSB:
	case ARM64_INS_LDRSH:
#if CS_API_MAJOR > 4
	case ARM64_INS_LDRAA:
	case ARM64_INS_LDRAB:
#endif
	case ARM64_INS_LDR:
	case ARM64_INS_LDURSW:
	case ARM64_INS_LDP:
	case ARM64_INS_LDNP:
	case ARM64_INS_LDPSW:
	case ARM64_INS_LDRH:
	case ARM64_INS_LDRB: {
		int memop = (insn->id == ARM64_INS_LDP || insn->id == ARM64_INS_LDNP || insn->id == ARM64_INS_LDPSW)? 2: 1;
		op->type = R_ANAL_OP_TYPE_LOAD;
		switch (insn->id) {
#if CS_API_MAJOR > 4
		case ARM64_INS_LDRAA:
		case ARM64_INS_LDRAB:
			op->family = R_ANAL_OP_FAMILY_SECURITY;
			op->ptrsize = 8;
			break;
#endif
		case ARM64_INS_LDRB:
		case ARM64_INS_LDURB:
		case ARM64_INS_LDRSB:
			op->ptrsize = 1;
			break;
		case ARM64_INS_LDRH:
		case ARM64_INS_LDURH:
		case ARM64_INS_LDRSH:
			op->ptrsize = 2;
			break;
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDURSW:
		case ARM64_INS_LDPSW:
			op->ptrsize = 4;
			break;
		default:
			op->ptrsize = REGSIZE64 (0);
			break;
		}
		op->refptr = memop == 2? 8: R_MIN (op->ptrsize, 8);
		if (ISPREINDEX64 () && (arm64_reg) REGBASE64 (2) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)MEMDISP64 (2);
		} else if (ISPOSTINDEX64 () && (arm64_reg) REGID64 (2) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)IMM64 (3);
		} else if (ISPREINDEX64 () && (arm64_reg) REGBASE64 (1) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)MEMDISP64 (1);
		} else if (ISPOSTINDEX64 () && (arm64_reg) REGID64 (1) == ARM64_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)IMM64 (2);
		}
		if (REGID(0) == ARM_REG_PC) {
			op->type = R_ANAL_OP_TYPE_MJMP;
			if ((arm_cc)insn->detail->arm.cc != ARM_CC_AL) {
				op->type = R_ANAL_OP_TYPE_MCJMP;
			}
		} else {
			op->type = R_ANAL_OP_TYPE_LOAD;
		}
		switch (insn->id) {
		case ARM64_INS_LDPSW:
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDRSH:
		case ARM64_INS_LDRSB:
			op->sign = true;
			break;
		}
		if (ISMEM64 (1) && (arm64_reg) REGBASE64 (1) == ARM64_REG_X29) {
			op->stackop = R_ANAL_STACK_GET;
			op->stackptr = 0;
			op->ptr = MEMDISP64 (1);
		} else if (ISMEM64 (memop)) {
			op->disp = MEMDISP64 (memop);
		} else if (memop == 1 && ISIMM64 (1)) {
			op->ptr = IMM64 (1);
		}
		break;
	}
#if CS_API_MAJOR > 4
	case ARM64_INS_IRG:
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case ARM64_INS_BLRAA:
	case ARM64_INS_BLRAAZ:
	case ARM64_INS_BLRAB:
	case ARM64_INS_BLRABZ:
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		op->type = R_ANAL_OP_TYPE_RCALL;
		op->reg = cs_reg_name (handle, insn->detail->arm64.operands[0].reg);
		break;
	case ARM64_INS_BRAA:
	case ARM64_INS_BRAAZ:
	case ARM64_INS_BRAB:
	case ARM64_INS_BRABZ:
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		op->type = R_ANAL_OP_TYPE_RJMP;
		op->reg = cs_reg_name (handle, insn->detail->arm64.operands[0].reg);
		op->ireg = cs_reg_name (handle, insn->detail->arm64.operands[1].reg);
		break;
	case ARM64_INS_RETAA:
	case ARM64_INS_RETAB:
	case ARM64_INS_ERETAA:
	case ARM64_INS_ERETAB:
		op->family = R_ANAL_OP_FAMILY_SECURITY;
		op->type = R_ANAL_OP_TYPE_RET;
		break;
#endif
	case ARM64_INS_ERET:
		op->family = R_ANAL_OP_FAMILY_PRIV;
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case ARM64_INS_RET:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case ARM64_INS_BL: // bl 0x89480
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = IMM64(0);
		op->fail = addr + 4;
		break;
	case ARM64_INS_BLR: // blr x0
		op->type = R_ANAL_OP_TYPE_RCALL;
		op->fail = addr + 4;
		op->reg = cs_reg_name (handle, insn->detail->arm64.operands[0].reg);
		break;
	case ARM64_INS_CBZ:
	case ARM64_INS_CBNZ:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = IMM64(1);
		op->fail = addr + op->size;
		break;
	case ARM64_INS_TBZ:
	case ARM64_INS_TBNZ:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = IMM64(2);
		op->fail = addr + op->size;
		break;
	case ARM64_INS_BR:
		// op->type = R_ANAL_OP_TYPE_UJMP; // RJMP ?
		op->type = R_ANAL_OP_TYPE_RJMP;
		op->eob = true;
		op->reg = cs_reg_name (handle, insn->detail->arm64.operands[0].reg);
		break;
#if CS_API_MAJOR > 4
	case ARM64_INS_BC:
#endif
	case ARM64_INS_B:
		// BX LR == RET
		if ((arm64_reg) insn->detail->arm64.operands[0].reg == ARM64_REG_LR) {
			op->type = R_ANAL_OP_TYPE_RET;
		} else if (insn->detail->arm64.cc > ARM64_CC_INVALID && insn->detail->arm64.cc < ARM64_CC_AL) {
			op->type = R_ANAL_OP_TYPE_CJMP;
			op->jump = IMM64(0);
			op->fail = addr + op->size;
		} else {
			op->type = R_ANAL_OP_TYPE_JMP;
			op->jump = IMM64(0);
		}
		break;
	default:
		R_LOG_DEBUG ("ARM64 analysis: Op type %d at 0x%" PFMT64x " not handled", insn->id, op->addr);
		break;
	}
}

// a pre- or post-indexed access through sp moves the stack like a push or pop
static void sp_writeback32(RAnalOp *op, cs_insn *insn) {
	const int last = OPCOUNT () - 1;
	if (ISPREINDEX32 ()) {
		if (REGBASE (last) == ARM_REG_SP && insn->detail->arm.operands[last].mem.index == ARM_REG_INVALID) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)MEMDISP (last);
		}
	} else if (ISPOSTINDEX32 ()) {
		if (REGBASE (last - 1) == ARM_REG_SP && ISIMM (last)) {
			// capstone gives either a negative immediate or a positive one flagged as subtracted
			const st64 imm = (int)INSOP (last).imm;
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = (ISMEMINDEXSUB (last) && imm > 0)? imm: -imm;
		}
	}
}

// add, addw, sub and subw of pc and an immediate compute an address like adr, from the aligned pc
static void arm32_pcrel_ptr(RAnalOp *op, cs_insn *insn, int pcdelta) {
	const int id = insn->id;
	if (id != ARM_INS_ADD && id != ARM_INS_ADDW && id != ARM_INS_SUB && id != ARM_INS_SUBW) {
		return;
	}
	if (OPCOUNT () != 3 || !ISREG (1) || REGID (1) != ARM_REG_PC || !ISIMM (2) || REGID (0) == ARM_REG_PC) {
		return;
	}
	const ut64 pc = (op->addr + pcdelta) & ~3ULL;
	const bool sub = id == ARM_INS_SUB || id == ARM_INS_SUBW;
	op->ptr = (sub? pc - IMM (2): pc + IMM (2)) & UT32_MAX;
}

static void anop32(RArchSession *as, csh handle, RAnalOp *op, cs_insn *insn, bool thumb, const ut8 *buf, int len) {
	const ut64 addr = op->addr;
	const int pcdelta = thumb? 4: 8;
	int i;

	op->cond = cond_cs2r2 (insn->detail->arm.cc);
	if (op->cond == R_ANAL_CONDTYPE_NV) {
		op->type = R_ANAL_OP_TYPE_NOP;
		return;
	}
	op->cycles = 1;
	/* grab family */
	if (cs_insn_group (handle, insn, ARM_GRP_CRC)) {
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
#if CS_API_MAJOR < 6
	// XXX - I can't find crypto in cs6
	} else if (cs_insn_group (handle, insn, ARM_GRP_CRYPTO)) {
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
#endif
	} else if (cs_insn_group (handle, insn, ARM_GRP_PRIVILEGE)) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
#if CS_API_MAJOR < 6
	// XXX - I can't find virtualization in cs6
	} else if (cs_insn_group (handle, insn, ARM_GRP_VIRTUALIZATION)) {
		op->family = R_ANAL_OP_FAMILY_VIRT;
#endif
	} else if (cs_insn_group (handle, insn, ARM_GRP_NEON)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	} else if (cs_insn_group (handle, insn, ARM_GRP_FPARMV8)) {
		op->family = R_ANAL_OP_FAMILY_FPU;
#if CS_API_MAJOR < 6
	// XXX - I can't find thumb2dsp in cs6
	} else if (cs_insn_group (handle, insn, ARM_GRP_THUMB2DSP)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
#endif
	} else {
		op->family = R_ANAL_OP_FAMILY_CPU;
	}


	const unsigned int id = arm32_insn_id (insn);
	switch (id) {
#if 0

If PC is specified for Rn, the value used is the address of the instruction plus 4.

These instructions cause a PC-relative forward branch using a table of single byte offsets (TBB) or halfword offsets (TBH). Rn provides a pointer to the table, and Rm supplies an index into the table. The branch length is twice the value of the byte (TBB) or the halfword (TBH) returned from the table. The target of the branch table must be in the same execution state.

jmp $$ + 4 + ( [delta] * 2 )

#endif
	case ARM_INS_TBH: // half word table
		op->type = R_ANAL_OP_TYPE_UJMP;
		op->cycles = 2;
		op->ptrsize = 2;
		op->ireg = r_str_getf (cs_reg_name (handle, INSOP (0).mem.index));
		break;
	case ARM_INS_TBB: // byte jump table
		op->type = R_ANAL_OP_TYPE_UJMP;
		op->cycles = 2;
		op->ptrsize = 1;
		op->ireg = r_str_getf (cs_reg_name (handle, INSOP (0).mem.index));
		break;
	case ARM_INS_PLD:
		op->type = R_ANAL_OP_TYPE_LEA; // not really a lea, just a prefetch
		if (ISMEM (0)) {
			int regBase = REGBASE(0);
			int delta = MEMDISP(0);
			if (regBase == ARM_REG_PC) {
				op->ptr = ((addr + pcdelta) & ~3ULL) + delta;
			} else {
				// exotic pld
			}
		}
		break;
	case ARM_INS_VLDR:
	case ARM_INS_VSTR:
		op->type = insn->id == ARM_INS_VLDR? R_ANAL_OP_TYPE_LOAD: R_ANAL_OP_TYPE_STORE;
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->ptrsize = REGSIZE32 (0);
		if (ISMEM (1) && REGBASE (1) == ARM_REG_PC) {
			op->ptr = (ut32)((addr & ~3ULL) + (thumb? 4: 8) + MEMDISP (1));
			op->refptr = REGSIZE32 (0);
		}
		break;
	case ARM_INS_VADD:
	case ARM_INS_VSUB:
		op->type = insn->id == ARM_INS_VADD? R_ANAL_OP_TYPE_ADD: R_ANAL_OP_TYPE_SUB;
		if (op->family != R_ANAL_OP_FAMILY_VEC) {
			op->family = R_ANAL_OP_FAMILY_FPU;
		}
		break;
	case ARM_INS_VCVT:
	case ARM_INS_VCVTR:
		op->type = R_ANAL_OP_TYPE_CAST;
		if (op->family != R_ANAL_OP_FAMILY_VEC) {
			op->family = R_ANAL_OP_FAMILY_FPU;
		}
		break;
	case ARM_INS_VCMPE:
		op->type = R_ANAL_OP_TYPE_CMP;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
#if CS_API_MAJOR == 5
	case ARM_INS_FMSTAT:
#endif
	case ARM_INS_VMRS:
	case ARM_INS_VMSR:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case ARM_INS_MLA:
	case ARM_INS_MLS:
	case ARM_INS_SMMUL:
	case ARM_INS_SMMULR:
	case ARM_INS_SMMLA:
	case ARM_INS_SMMLAR:
	case ARM_INS_SMMLS:
	case ARM_INS_SMMLSR:
	case ARM_INS_SMULBB:
	case ARM_INS_SMULBT:
	case ARM_INS_SMULTB:
	case ARM_INS_SMULTT:
	case ARM_INS_SMLABB:
	case ARM_INS_SMLABT:
	case ARM_INS_SMLATB:
	case ARM_INS_SMLATT:
	case ARM_INS_SMULWB:
	case ARM_INS_SMULWT:
	case ARM_INS_SMLAWB:
	case ARM_INS_SMLAWT:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case ARM_INS_IT:
		op->val = strlen (insn->mnemonic) - 1; // number of predicated instructions
		op->cycles = 2;
		break;
	case ARM_INS_BKPT:
		op->type = R_ANAL_OP_TYPE_TRAP;
		op->cycles = 4;
		break;
	case ARM_INS_NOP:
		op->type = R_ANAL_OP_TYPE_NOP;
		op->cycles = 1;
		break;
	case ARM_INS_POP:
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -4LL * insn->detail->arm.op_count;
		// fallthrough
	case ARM_INS_FLDMDBX:
	case ARM_INS_FLDMIAX:
	case ARM_INS_LDMDA:
	case ARM_INS_LDMDB:
	case ARM_INS_LDMIB:
	case ARM_INS_LDM:
		op->type = R_ANAL_OP_TYPE_POP;
		op->cycles = 2;
		for (i = 0; i < insn->detail->arm.op_count; i++) {
			if (insn->detail->arm.operands[i].type == ARM_OP_REG &&
					insn->detail->arm.operands[i].reg == ARM_REG_PC) {
				op->disp = i * 4;
				if ((arm_cc)insn->detail->arm.cc == ARM_CC_AL) {
					op->type = R_ANAL_OP_TYPE_RET;
				} else {
					op->type = R_ANAL_OP_TYPE_CRET;
				}
				break;
			}
		}
		break;
	case ARM_INS_SUB:
		if (ISREG (0) && REGID (0) == ARM_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			if (ISIMM (1)) {
				//0x0000bf4e      95b0           sub sp, 0x54
				op->stackptr = IMM (1);
			} else if (ISIMM (2) && ISREG (1) && REGID (1) == ARM_REG_SP) {
				// 0x00008254    10d04de2     sub sp, sp, 0x10
				op->stackptr = IMM (2);
			}
			op->val = op->stackptr;
		} else {
			op->val = IMM64 (2);
		}
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case ARM_INS_SUBW:
	case ARM_INS_SSUB8:
	case ARM_INS_SSUB16:
	case ARM_INS_USUB8:
	case ARM_INS_USUB16:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case ARM_INS_ADD:
		if (ISREG (0) && REGID (0) == ARM_REG_SP) {
			op->stackop = R_ANAL_STACK_INC;
			if (ISIMM (1)) {
				//add sp, 0x54
				op->stackptr = -(st64)IMM (1);
			} else if (ISIMM (2) && ISREG (1) && REGID (1) == ARM_REG_SP) {
				//add sp, sp, 0x10
				op->stackptr = -(st64)IMM (2);
			}
			// op->val = op->stackptr;
		} else {
			ut64 v = IMM (2);
			if (v) {
				op->val = v;
			}
		}
		op->cycles = 1;
		// fallthru
	case ARM_INS_ADC:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_ADD;
		if (REGID (0) == ARM_REG_PC) {
			op->type = R_ANAL_OP_TYPE_RJMP;
			if (REGID (1) == ARM_REG_PC && (arm_cc)insn->detail->arm.cc != ARM_CC_AL) {
				op->type = R_ANAL_OP_TYPE_RCJMP;
				op->fail = addr+op->size;
				op->jump = ((addr & ~3LL) + (thumb? 4: 8) + MEMDISP(1)) & UT64_MAX;
				op->ptr = (addr & ~3LL) + (thumb? 4: 8) + MEMDISP(1);
				op->refptr = 4;
				op->reg = r_str_getf (cs_reg_name (handle, INSOP (2).reg));
				break;
			}
		}
		break;
	case ARM_INS_ADDW:
	case ARM_INS_SADD8:
	case ARM_INS_SADD16:
	case ARM_INS_UADD8:
	case ARM_INS_UADD16:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case ARM_INS_SDIV:
	case ARM_INS_UDIV:
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case ARM_INS_VDIV:
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case ARM_INS_MUL:
	case ARM_INS_SMULL:
	case ARM_INS_UMULL:
		/* TODO: if next instruction is also a MUL, cycles are /=2 */
		/* also known as Register Indexing Addressing */
		op->cycles = 4;
		/* fall-thru */
	case ARM_INS_VMUL:
		if (insn->id == ARM_INS_VMUL && op->family != R_ANAL_OP_FAMILY_VEC) {
			op->family = R_ANAL_OP_FAMILY_FPU;
		}
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case ARM_INS_TRAP:
		op->type = R_ANAL_OP_TYPE_TRAP;
		op->cycles = 2;
		break;
	case ARM_INS_MOV:
#if CS_API_MAJOR > 4
	case ARM_INS_MOVS:
#endif
		if (REGID(0) == ARM_REG_PC) {
			if (REGID(1) == ARM_REG_LR) {
				op->type = op->cond == R_ANAL_CONDTYPE_AL ? R_ANAL_OP_TYPE_RET : R_ANAL_OP_TYPE_CRET;
			} else {
				op->type = op->cond == R_ANAL_CONDTYPE_AL ? R_ANAL_OP_TYPE_RJMP : R_ANAL_OP_TYPE_RCJMP;
			}
		} else {
			op->type = op->cond == R_ANAL_CONDTYPE_AL ? R_ANAL_OP_TYPE_MOV : R_ANAL_OP_TYPE_CMOV;
		}
		if (ISIMM(1)) {
			op->val = IMM(1);
		}
		break;
	case ARM_INS_MOVT:
	case ARM_INS_MOVW:
	case ARM_INS_VMOVL:
	case ARM_INS_VMOVN:
	case ARM_INS_VQMOVUN:
	case ARM_INS_VQMOVN:
	case ARM_INS_SBFX:
	case ARM_INS_UBFX:
	case ARM_INS_BIC:
	case ARM_INS_BFI:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case ARM_INS_VMOV:
#if CS_API_MAJOR == 5
	case ARM_INS_FCONSTS:
	case ARM_INS_FCONSTD:
#endif
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->cycles = 2;
		break;
	case ARM_INS_UDF:
		op->type = R_ANAL_OP_TYPE_TRAP;
		op->cycles = 4;
		break;
	case ARM_INS_SVC:
		if ((arm_cc)insn->detail->arm.cc == ARM_CC_AL) {
			op->type = R_ANAL_OP_TYPE_SWI;
		} else {
			op->type = R_ANAL_OP_TYPE_CSWI;
		}
		op->val = IMM (0);
		break;
	case ARM_INS_ROR:
	case ARM_INS_RRX:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_ROR;
		break;
	case ARM_INS_AND:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case ARM_INS_ORR:
	case ARM_INS_ORN:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case ARM_INS_EOR:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case ARM_INS_CMP:
	case ARM_INS_CMN:
	case ARM_INS_TST:
	case ARM_INS_TEQ:
		if (ISIMM(1)) {
			op->val = IMM(1);
		}
		op->reg = r_str_getf (cs_reg_name (handle, INSOP (0).reg));
		/* fall-thru */
	case ARM_INS_VCMP:
		if (insn->id == ARM_INS_VCMP) {
			op->family = R_ANAL_OP_FAMILY_FPU;
		}
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case ARM_INS_LSL:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case ARM_INS_LSR:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case ARM_INS_ASR:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_SAR;
		break;
	case ARM_INS_PUSH:
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = 4LL * insn->detail->arm.op_count;
		op->type = R_ANAL_OP_TYPE_PUSH;
		break;
	case ARM_INS_VPUSH:
	case ARM_INS_VPOP: {
		st64 width = 0;
		for (i = 0; i < OPCOUNT (); i++) {
			width += REGSIZE32 (i);
		}
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = id == ARM_INS_VPUSH? width: -width;
		op->type = id == ARM_INS_VPUSH? R_ANAL_OP_TYPE_PUSH: R_ANAL_OP_TYPE_POP;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	}
	case ARM_INS_STM:
	case ARM_INS_STMDA:
	case ARM_INS_STMDB:
		op->type = R_ANAL_OP_TYPE_PUSH;
		break;
	case ARM_INS_STREX:
	case ARM_INS_STREXB:
	case ARM_INS_STREXD:
	case ARM_INS_STREXH:
		op->family = R_ANAL_OP_FAMILY_THREAD;
		/* fall-thru */
	case ARM_INS_STR:
	case ARM_INS_STRB:
	case ARM_INS_STRD:
	case ARM_INS_STRBT:
	case ARM_INS_STRH:
	case ARM_INS_STRHT:
	case ARM_INS_STRT:
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_STORE;
		if (ISMEM (1) && REGBASE (1) == ARM_REG_FP) {
			op->stackop = R_ANAL_STACK_SET;
			op->stackptr = 0;
			op->ptr = (ut64)-MEMDISP (1);
		} else {
			sp_writeback32 (op, insn);
		}
		break;
	case ARM_INS_SXTB:
	case ARM_INS_SXTH:
		op->cycles = 1;
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case ARM_INS_LDREX:
	case ARM_INS_LDREXB:
	case ARM_INS_LDREXD:
	case ARM_INS_LDREXH:
		op->family = R_ANAL_OP_FAMILY_THREAD;
		/* fall-thru */
	case ARM_INS_LDR:
	case ARM_INS_LDRD:
	case ARM_INS_LDRB:
	case ARM_INS_LDRBT:
	case ARM_INS_LDRH:
	case ARM_INS_LDRHT:
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
	case ARM_INS_LDRT:
		op->cycles = 4;
// 0x000082a8    28301be5     ldr r3, [fp, -0x28]
		if (REGID(0) == ARM_REG_PC) {
			op->type = R_ANAL_OP_TYPE_MJMP;
			if ((arm_cc)insn->detail->arm.cc != ARM_CC_AL) {
				//op->type = R_ANAL_OP_TYPE_MCJMP;
				op->type = R_ANAL_OP_TYPE_MCJMP;
			}
		} else {
			op->type = R_ANAL_OP_TYPE_LOAD;
		}
		switch (insn->id) {
		case ARM_INS_LDRB:
			op->ptrsize = 1;
			break;
		case ARM_INS_LDRH:
		case ARM_INS_LDRHT:
			op->ptrsize = 2;
			break;
		}
		if (ISMEM (1) && REGBASE (1) == ARM_REG_FP) {
			op->stackop = R_ANAL_STACK_GET;
			op->stackptr = 0;
			op->ptr = -MEMDISP (1);
		} else if (ISMEM (2) && REGBASE (2) == ARM_REG_PC) {
			op->ptr = (addr & ~3LL) + (thumb? 4: 8) + MEMDISP (2);
			op->refptr = arm_memref_size (op, insn, 2, 32);
		} else if (ISMEM (1) && REGBASE (1) == ARM_REG_PC) {
			op->ptr = (addr & ~3LL) + (thumb? 4: 8) + MEMDISP (1);
			op->refptr = arm_memref_size (op, insn, 1, 32);
			if (REGID(0) == ARM_REG_PC && (arm_cc)insn->detail->arm.cc != ARM_CC_AL) {
				//op->type = R_ANAL_OP_TYPE_MCJMP;
				op->type = R_ANAL_OP_TYPE_UCJMP;
				op->fail = addr+op->size;
				op->jump = ((addr & ~3LL) + (thumb? 4: 8) + MEMDISP (1)) & UT64_MAX;
				op->ireg = r_str_getf (cs_reg_name (handle, INSOP (1).mem.index));
				break;
			}
		} else {
			sp_writeback32 (op, insn);
			// Capstone can decode a single-register pop {pc} as ldr pc, [sp], #4.
			if (insn->id == ARM_INS_LDR && REGID (0) == ARM_REG_PC
					&& ISPOSTINDEX32 () && op->stackptr == -4) {
				op->type = op->cond == R_ANAL_CONDTYPE_AL? R_ANAL_OP_TYPE_RET: R_ANAL_OP_TYPE_CRET;
			}
		}
		break;
	case ARM_INS_MRS:
	case ARM_INS_MSR:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case ARM_INS_BLX:
#if CS_API_MAJOR > 4
	case ARM_INS_BLXNS:
#endif
		op->cycles = 4;
		if (ISREG(0)) {
			/* blx reg */
			op->type = R_ANAL_OP_TYPE_RCALL;
		} else {
			/* blx label */
			op->type = R_ANAL_OP_TYPE_CALL;
			op->jump = IMM(0) & UT32_MAX;
			op->fail = addr + op->size;
			op->hint.new_bits = as->config->bits == 32? 16 : 32;
			//switch instruction set always with blx label
			// r_anal_hint_set_bits (a, op->jump, a->config->bits == 32? 16 : 32);
		}
		break;
	case ARM_INS_BL:
		/* bl label */
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = IMM(0) & UT32_MAX;
		op->fail = addr + op->size;
		op->hint.new_bits = as->config->bits;
		break;
	case ARM_INS_CBZ:
	case ARM_INS_CBNZ:
		op->cycles = 4;
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = IMM (1) & UT32_MAX;
		op->fail = addr + op->size;
		if (op->jump == op->fail) {
			op->type = R_ANAL_OP_TYPE_JMP;
			op->fail = UT64_MAX;
		}
		break;
	case ARM_INS_B:
		/* b.cc label */
		op->cycles = 4;
		if ((arm_cc)insn->detail->arm.cc == ARM_CC_INVALID) {
			op->type = R_ANAL_OP_TYPE_ILL;
			op->fail = addr+op->size;
		} else if ((arm_cc)insn->detail->arm.cc == ARM_CC_AL) {
			op->type = R_ANAL_OP_TYPE_JMP;
			op->fail = UT64_MAX;
		} else {
			op->type = R_ANAL_OP_TYPE_CJMP;
			op->fail = addr+op->size;
		}
		op->jump = IMM(0) & UT32_MAX;
		// propagate bits to create correctly hints ranges
		op->hint.new_bits = as->config->bits;
		break;
	case ARM_INS_BX:
#if CS_API_MAJOR > 4
	case ARM_INS_BXNS:
#endif
	case ARM_INS_BXJ:
		/* bx reg */
		op->cycles = 4;
		switch (REGID(0)) {
		case ARM_REG_LR:
			op->type = op->cond == R_ANAL_CONDTYPE_AL? R_ANAL_OP_TYPE_RET: R_ANAL_OP_TYPE_CRET;
			break;
		case ARM_REG_IP:
			op->type = op->cond == R_ANAL_CONDTYPE_AL? R_ANAL_OP_TYPE_UJMP: R_ANAL_OP_TYPE_UCJMP;
			break;
		case ARM_REG_PC:
			// bx pc is well known without ESIL
			op->type = R_ANAL_OP_TYPE_UJMP;
			op->jump = (addr & ~3LL) + pcdelta;
			op->hint.new_bits = 32;
			break;
		default:
			op->type = op->cond == R_ANAL_CONDTYPE_AL? R_ANAL_OP_TYPE_UJMP: R_ANAL_OP_TYPE_UCJMP;
			op->eob = true;
			break;
		}
		break;
	case ARM_INS_ADR:
		op->cycles = 2;
		op->type = R_ANAL_OP_TYPE_LEA;
		op->ptr = (((addr + pcdelta) & ~3ULL) + IMM (1)) & UT32_MAX;
		op->refptr = 1;
		break;
	case ARM_INS_UXTAB:
	case ARM_INS_UXTAB16:
		op->type = R_ANAL_OP_TYPE_ADD;
		op->ptr = 0LL;
		op->ptrsize = 1;
		break;
	case ARM_INS_UXTAH:
		op->type = R_ANAL_OP_TYPE_ADD;
		op->ptr = 0LL;
		op->ptrsize = 2;
		break;
	case ARM_INS_UXTB:
	case ARM_INS_UXTB16:
		op->type = R_ANAL_OP_TYPE_CAST;
		op->ptr = 0LL;
		op->ptrsize = 1;
		break;
	case ARM_INS_UXTH:
		op->type = R_ANAL_OP_TYPE_CAST;
		op->ptr = 0LL;
		op->ptrsize = 2;
		break;
	default:
		R_LOG_DEBUG ("ARM analysis: Op type %d at 0x%" PFMT64x " not handled", insn->id, op->addr);
		break;
	}
	arm32_pcrel_ptr (op, insn, pcdelta);
}

#if 1
// TODO arch plugins should NOT set register values
static inline bool is_valid(arm_reg reg) {
	return reg != ARM_REG_INVALID;
}

// XXX this function is a disaster
static int parse_reg_name(const char **reg_base, const char **reg_delta, csh handle, cs_insn *insn, int reg_num) {
	cs_arm_op armop = INSOP (reg_num);
	switch (armop.type) {
	case ARM_OP_REG:
		*reg_base = cs_reg_name (handle, armop.reg);
		break;
	case ARM_OP_MEM:
		if (is_valid (armop.mem.base) && is_valid (armop.mem.index)) {
			*reg_base = cs_reg_name (handle, armop.mem.base);
			*reg_delta = cs_reg_name (handle, armop.mem.index);
		} else if (is_valid (armop.mem.base)) {
			*reg_base = cs_reg_name (handle, armop.mem.base);
		} else if (is_valid (armop.mem.index)) {
			*reg_base = cs_reg_name (handle, armop.mem.index);
		}
		break;
	default:
		break;
	}

	return 0;
}

static bool is_valid64(arm64_reg reg) {
	return reg != ARM64_REG_INVALID;
}

static int parse_reg64_name(const char** reg_base, const char **reg_delta, csh handle, cs_insn *insn, int reg_num) {
	cs_arm64_op armop = INSOP64 (reg_num);
	switch (armop.type) {
	case ARM64_OP_REG:
		*reg_base = cs_reg_name (handle, armop.reg);
		break;
	case ARM64_OP_MEM:
		if (is_valid64 (armop.mem.base) && is_valid64 (armop.mem.index)) {
			*reg_base = cs_reg_name (handle, armop.mem.base);
			*reg_delta = cs_reg_name (handle, armop.mem.index);
		} else if (is_valid64 (armop.mem.base)) {
			*reg_base = cs_reg_name (handle, armop.mem.base);
		} else if (is_valid64 (armop.mem.index)) {
			*reg_base = cs_reg_name (handle, armop.mem.index);
		}
		break;
	default:
		break;
	}
	if (*reg_base && **reg_base == 'w') {
		int reg_idx = atoi ((*reg_base) + 1); // XXX dont use atoi
		if (reg_idx >= 0 && reg_idx < R_ARRAY_SIZE (reg_list)) {
			*reg_base = reg_list [reg_idx];
		}
	}
	return 0;
}
#endif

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
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_MJMP:
	case R_ANAL_OP_TYPE_UCALL:
		op->direction = R_ANAL_OP_DIR_EXEC;
		break;
	default:
		break;
	}
}

#if 1
// TODO arch plugins should NOT set register values
static int arm_memref_size(RAnalOp *op, cs_insn *insn, int x, int bits) {
	if (op && op->ptrsize > 0) {
		return op->ptrsize;
	}
	if (bits == 64) {
		switch (insn->id) {
		case ARM64_INS_LDARB:
		case ARM64_INS_LDAXRB:
		case ARM64_INS_LDTRB:
		case ARM64_INS_LDTRSB:
		case ARM64_INS_LDURB:
		case ARM64_INS_LDURSB:
		case ARM64_INS_LDXRB:
		case ARM64_INS_LDRB:
		case ARM64_INS_LDRSB:
		case ARM64_INS_STLXRB:
		case ARM64_INS_STTRB:
		case ARM64_INS_STURB:
		case ARM64_INS_STXRB:
		case ARM64_INS_STRB:
			return 1;
		case ARM64_INS_LDARH:
		case ARM64_INS_LDAXRH:
		case ARM64_INS_LDTRH:
		case ARM64_INS_LDTRSH:
		case ARM64_INS_LDURH:
		case ARM64_INS_LDURSH:
		case ARM64_INS_LDXRH:
		case ARM64_INS_LDRH:
		case ARM64_INS_LDRSH:
		case ARM64_INS_STLXRH:
		case ARM64_INS_STTRH:
		case ARM64_INS_STURH:
		case ARM64_INS_STXRH:
		case ARM64_INS_STRH:
			return 2;
		case ARM64_INS_LDTRSW:
		case ARM64_INS_LDURSW:
		case ARM64_INS_LDRSW:
		case ARM64_INS_LDPSW:
			return 4;
		case ARM64_INS_STXR:
		case ARM64_INS_STLXR:
			return REGSIZE64 (1);
		default:
			return REGSIZE64 (x > 0 ? x - 1 : x);
		}
	}
	switch (insn->id) {
	case ARM_INS_LDRB:
	case ARM_INS_LDRBT:
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
	case ARM_INS_LDREXB:
	case ARM_INS_STRB:
	case ARM_INS_STRBT:
	case ARM_INS_STREXB:
		return 1;
	case ARM_INS_LDRH:
	case ARM_INS_LDRHT:
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
	case ARM_INS_LDREXH:
	case ARM_INS_STRH:
	case ARM_INS_STRHT:
	case ARM_INS_STREXH:
		return 2;
	case ARM_INS_LDRD:
	case ARM_INS_LDREXD:
	case ARM_INS_STRD:
	case ARM_INS_STREXD:
		return 8;
	default:
		return 4;
	}
}

static void set_src_dst(RAnalOp *op, RAnalValue *val, csh *handle, cs_insn *insn, int x, int bits) {
	if (!val) {
		return;
	}
	cs_arm_op armop = INSOP (x);
	cs_arm64_op arm64op = INSOP64 (x);
	if (bits == 64) {
		parse_reg64_name ((const char **)&val->reg, (const char **)&val->regdelta, *handle, insn, x);
	} else {
		parse_reg_name ((const char**)&val->reg, (const char**)&val->regdelta, *handle, insn, x);
	}
	if (bits == 64) {
		switch (arm64op.type) {
		case ARM64_OP_REG:
			val->type = R_ANAL_VAL_REG;
			break;
		case ARM64_OP_MEM:
			val->type = R_ANAL_VAL_MEM;
			val->memref = arm_memref_size (op, insn, x, bits);
			val->delta = arm64op.mem.disp;
			break;
		case ARM64_OP_IMM:
			val->type = R_ANAL_VAL_IMM;
			val->imm = shifted_imm64 (&arm64op, 64);
			break;
		default:
			break;
		}
	} else {
		switch (armop.type) {
		case ARM_OP_REG:
			val->type = R_ANAL_VAL_REG;
			break;
		case ARM_OP_MEM:
			val->type = R_ANAL_VAL_MEM;
			val->memref = arm_memref_size (op, insn, x, bits);
			val->mul = armop.mem.scale;
			val->delta = arm_mem_disp32 (&armop);
			break;
		case ARM_OP_IMM:
			val->type = R_ANAL_VAL_IMM;
			val->imm = armop.imm;
			break;
		default:
			break;
		}
	}
}
#endif

static void create_src_dst(RAnalOp *op) {
	R_UNUSED RArchValue *_ = NULL;
	_ = RVecRArchValue_emplace_back (&op->srcs);
	_ = RVecRArchValue_emplace_back (&op->srcs);
	_ = RVecRArchValue_emplace_back (&op->srcs);
	_ = RVecRArchValue_emplace_back (&op->dsts);
}

// The second slot is one element above the first. Paired loads also write a second register.
static void add_pair_slot(RAnalOp *op, csh *handle, cs_insn *insn) {
	RVecRArchValue *side;
	switch (insn->id) {
	case ARM64_INS_LDP:
	case ARM64_INS_LDNP:
	case ARM64_INS_LDPSW:
		side = &op->srcs;
		set_src_dst (op, RVecRArchValue_emplace_back (&op->dsts), handle, insn, 1, 64);
		break;
	case ARM64_INS_STP:
	case ARM64_INS_STNP:
		side = &op->dsts;
		break;
	default:
		return;
	}
	const RAnalValue *first = RVecRArchValue_at (side, 0);
	if (!first || !first->memref) {
		return;
	}
	RAnalValue second = *first;
	second.delta += second.memref;
	RVecRArchValue_push_back (side, &second);
}

static void op_fillval(RArchSession *as, RAnalOp *op, csh handle, cs_insn *insn, int bits) {
	create_src_dst (op);
	int i;
	int count = bits == 64 ? insn->detail->arm64.op_count : insn->detail->arm.op_count;
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_CJMP:
		// CBZ/CBNZ and TBZ/TBNZ read the tested register without writing it.
		if (count >= 2 && (bits == 64? ISREG64 (0): ISREG (0))) {
			set_src_dst (op, RVecRArchValue_at (&op->srcs, 0), &handle, insn, 0, bits);
		}
		break;
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_UCALL:
		// BR/BLR and their authenticated forms read the target and modifier registers.
		if (bits == 64) {
			for (i = 0; i < count && i < 2 && ISREG64 (i); i++) {
				set_src_dst (op, RVecRArchValue_at (&op->srcs, i), &handle, insn, i, bits);
			}
		}
		break;
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_CMOV:
	case R_ANAL_OP_TYPE_CMP:
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SAL:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_NOR:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_LOAD:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_ROR:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_CAST: {
		for (i = 1; i < count; i++) {
			if ((bits == 64? INSOP64 (i).access: INSOP (i).access) != CS_AC_WRITE) {
				break;
			}
		}
		// orr rd, zr, imm typed as mov: the immediate is the only source
		if (bits == 64 && insn->id == ARM64_INS_ORR && (op->type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_MOV) {
			i++;
		}
		int j;
		for (j = 0; j < 3 && i < count; j++, i++) {
			set_src_dst (op, RVecRArchValue_at (&op->srcs, j), &handle, insn, i, bits);
		}
		set_src_dst (op, RVecRArchValue_at (&op->dsts, 0), &handle, insn, 0, bits);
		// EOR with a shifted source still depends on the input even when both registers match.
		if (op->type == R_ANAL_OP_TYPE_XOR && count == 3) {
			RAnalValue *shift = RVecRArchValue_at (&op->srcs, 2);
			if (!shift) {
				break;
			}
			if (bits != 64 && SHIFTTYPEREG (2)) {
				shift->reg = cs_reg_name (handle, SHIFTVALUE (2));
			} else if (bits != 64 && SHIFTTYPE (2) == ARM_SFT_RRX) {
				shift->reg = "cf";
			} else if (bits == 64? ISSHIFTED64 (2): ISSHIFTED (2)) {
				shift->type = R_ANAL_VAL_IMM;
				shift->imm = bits == 64? LSHIFT2_64 (2): SHIFTVALUE (2);
			}
		}
#if CS_API_MAJOR >= 6
		if (bits == 64 && (insn->id == ARM64_INS_MADPT || insn->id == ARM64_INS_MLAPT)) {
			set_src_dst (op, RVecRArchValue_at (&op->srcs, 2), &handle, insn, 0, bits);
		}
#endif
		if (bits == 64) {
			add_pair_slot (op, &handle, insn);
		}
		break;
	}
	case R_ANAL_OP_TYPE_STORE:
		if (count > 2) {
			if (bits == 64) {
				cs_arm64_op arm64op = INSOP64 (count - 1);
				if ((arm64_op_type) arm64op.type == ARM64_OP_IMM) {
					count--;
				}
			} else {
				cs_arm_op armop = INSOP (count - 1);
				if (armop.type == ARM_OP_IMM) {
					count--;
				}
			}
		}
		// TODO arch plugins should NOT set register values
		{
			set_src_dst (op, RVecRArchValue_at (&op->dsts, 0), &handle, insn, --count, bits);
			if (bits == 64) {
				add_pair_slot (op, &handle, insn);
			}
			int j;
			for (j = 0; j < 3 && j < count; j++) {
				set_src_dst (op, RVecRArchValue_at (&op->srcs, j), &handle, insn, j, bits);
			}
		}
		break;
	default:
		break;
	}
	if ((bits == 64) && HASMEMINDEX64 (1)) {
		op->ireg = r_str_getf (cs_reg_name (handle, INSOP64 (1).mem.index));
	} else if (HASMEMINDEX (1)) {
		op->ireg = r_str_getf (cs_reg_name (handle, INSOP (1).mem.index));
		op->scale = INSOP (1).mem.scale;
	}
}

static void add_reg_access(RList *access, const char *name, int perm) {
	RAnalValue *value = r_arch_value_new_reg (name);
	value->type = R_ANAL_VAL_REG;
	value->access = perm;
	r_list_append (access, value);
}

static void access32(RAnalOp *op, csh handle, cs_insn *insn) {
	cs_regs reads, writes;
	ut8 read_count, write_count;
	if (cs_regs_access (handle, insn, reads, &read_count, writes, &write_count) != CS_ERR_OK) {
		return;
	}
	RList *access = r_list_newf ((RListFree)r_anal_value_free);
	if (!access) {
		return;
	}
	ut8 perms[ARM_REG_ENDING] = {0};
	int i;
	for (i = 0; i < read_count; i++) {
		if (reads[i] < ARM_REG_ENDING) {
			perms[reads[i]] |= R_PERM_R;
		}
	}
	for (i = 0; i < write_count; i++) {
		if (writes[i] < ARM_REG_ENDING) {
			perms[writes[i]] |= R_PERM_W;
		}
	}
	const cs_arm *arm = &insn->detail->arm;
	if (arm->update_flags) {
		perms[ARM_REG_CPSR] |= R_PERM_W;
	}
	for (i = 0; i < arm->op_count; i++) {
		const cs_arm_op *operand = &arm->operands[i];
		// Capstone omits register-controlled shifts from cs_regs_access().
		if (SHIFTTYPEREG (i) && operand->shift.value < ARM_REG_ENDING) {
			perms[operand->shift.value] |= R_PERM_R;
		}
	}
	// Some Capstone versions omit the explicit branch target read.
	switch (insn->id) {
	case ARM_INS_BX:
	case ARM_INS_BXJ:
	case ARM_INS_BLX:
#if CS_API_MAJOR > 4
	case ARM_INS_BXNS:
	case ARM_INS_BLXNS:
#endif
		if (arm->op_count && arm->operands[0].type == ARM_OP_REG
				&& arm->operands[0].reg > ARM_REG_INVALID && arm->operands[0].reg < ARM_REG_ENDING) {
			perms[arm->operands[0].reg] |= R_PERM_R;
		}
		break;
	default:
		break;
	}
	for (i = 1; i < ARM_REG_ENDING; i++) {
		if (perms[i]) {
			add_reg_access (access, cs_reg_name (handle, i), perms[i]);
		}
	}
	op->access = access;
	// IT records a condition; only its governed instructions read flags.
	if (insn->id == ARM_INS_IT) {
		return;
	}
	switch (arm->cc) {
	case ARM_CC_EQ:
	case ARM_CC_NE:
		add_reg_access (access, "zf", R_PERM_R);
		break;
	case ARM_CC_HS:
	case ARM_CC_LO:
		add_reg_access (access, "cf", R_PERM_R);
		break;
	case ARM_CC_MI:
	case ARM_CC_PL:
		add_reg_access (access, "nf", R_PERM_R);
		break;
	case ARM_CC_VS:
	case ARM_CC_VC:
		add_reg_access (access, "vf", R_PERM_R);
		break;
	case ARM_CC_HI:
	case ARM_CC_LS:
		add_reg_access (access, "cf", R_PERM_R);
		add_reg_access (access, "zf", R_PERM_R);
		break;
	case ARM_CC_GT:
	case ARM_CC_LE:
		add_reg_access (access, "zf", R_PERM_R);
		// fall through
	case ARM_CC_GE:
	case ARM_CC_LT:
		add_reg_access (access, "nf", R_PERM_R);
		add_reg_access (access, "vf", R_PERM_R);
		break;
	default:
		break;
	}
}

static inline bool is_valid_mnemonic(const char *m, bool arm64_mode) {
	return !r_str_startswith (m, "hint") && !(arm64_mode && r_str_startswith (m, "udf"));
}

// capstone applies its it state to the next decodes: nops drain it, replaying the it primes a slot
static void arm_it_feed(PluginData *pd, const ut8 *code, int count) {
	RArchCSInsn csi;
	int i;
	for (i = 0; i < count; i++) {
		r2cs_disasm_iter (pd->cs_handle, code, 2, 0, &csi);
	}
}

static void arm_it_before(PluginData *pd, ut64 addr) {
	const ut8 *nop = pd->code_bigendian? (const ut8 *)"\xbf\x00": (const ut8 *)"\x00\xbf";
	if (pd->it_pending > 0) {
		if (addr == pd->it_next) {
			return;
		}
		arm_it_feed (pd, nop, pd->it_pending);
		pd->it_pending = 0;
	}
	bool found;
	const ut64 slot = ht_uu_find (pd->ht_it, addr, &found);
	if (!found) {
		return;
	}
	const ut64 it = slot >> 3;
	const ut64 block = ht_uu_find (pd->ht_itblock, it, &found);
	if (!found) {
		return;
	}
	ut8 code[2];
	r_write_ble16 (code, block & 0xffff, pd->code_bigendian);
	arm_it_feed (pd, code, 1);
	arm_it_feed (pd, nop, (slot & 7) - 1);
	pd->it_addr = it;
	pd->it_count = block >> 16;
	pd->it_pending = pd->it_count - (slot & 7) + 1;
	pd->it_next = addr;
}

static void arm_it_after(PluginData *pd, ut64 addr, const ut8 *buf, int len, cs_insn *insn) {
	const ut8 *nop = pd->code_bigendian? (const ut8 *)"\xbf\x00": (const ut8 *)"\x00\xbf";
	if (!insn) {
		// a failed decode takes no slot, so the next address is unknown
		arm_it_feed (pd, nop, pd->it_pending);
		pd->it_pending = 0;
		return;
	}
	if (insn->id == ARM_INS_IT) {
		const int count = R_MIN (strlen (insn->mnemonic) - 1, 4);
		ht_uu_update (pd->ht_itblock, addr, ((ut64)count << 16) | r_read_ble16 (buf, pd->code_bigendian));
		pd->it_addr = addr;
		pd->it_count = count;
		pd->it_pending = count;
		pd->it_next = addr + insn->size;
		// map the slots right away when their bytes are at hand
		ut64 pos = addr + insn->size;
		int k;
		for (k = 1; k <= count && pos - addr + 2 <= len; k++) {
			ht_uu_update (pd->ht_it, pos, (addr << 3) | k);
			const ut16 hw = r_read_ble16 (buf + (pos - addr), pd->code_bigendian);
			pos += ((hw >> 11) >= 0x1d)? 4: 2;
		}
		return;
	}
	if (pd->it_pending > 0) {
		ht_uu_update (pd->ht_it, addr, (pd->it_addr << 3) | (pd->it_count - pd->it_pending + 1));
		pd->it_pending--;
		pd->it_next = addr + insn->size;
	}
}

static int analop(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask) {
	csh *cs_handle = cs_handle_for_session (as);
	const bool arm64_mode = as->config->bits == 64;
	op->size = (as->config->bits == 16)? 2: 4;
	op->addr = addr;
	if (!buf) {
		buf = op->bytes;
		len = op->size;
	}
#if CS_API_MAJOR < 6
	if (arm64_mode && len >= 4 && hack_decode_cpa (op, r_read_le32 (buf), mask)) {
		return op->size;
	}
#endif
	RArchCSInsn csi;
	PluginData *pd = as->data;
	const bool thumb_mode = as->config->bits == 16;
	if (thumb_mode) {
		arm_it_before (pd, addr);
	}
	bool ok = r2cs_disasm_iter (*cs_handle, buf, len, addr, &csi);
	cs_insn *insn = &csi.insn;
	if (thumb_mode) {
		arm_it_after (pd, addr, buf, len, ok? insn: NULL);
	}
	if (ok && is_valid_mnemonic (insn->mnemonic, arm64_mode)) {
		if (mask & R_ARCH_OP_MASK_DISASM) {
			free (op->mnemonic);
			op->mnemonic = r_str_newf ("%s%s%s",
					insn->mnemonic,
					insn->op_str[0]? " ": "",
					insn->op_str);
			r_str_replace_char (op->mnemonic, '#', '\x00');
		}
		// bool thumb = cs_insn_group (cs_handle, insn, ARM_GRP_THUMB);
		bool thumb = as->config->bits == 16;
		op->size = insn->size;
		op->id = insn->id;
		if (arm64_mode) {
			anop64 (*cs_handle, op, insn);
			if (mask & R_ARCH_OP_MASK_OPEX) {
				opex64 (&op->opex, *cs_handle, insn);
			}
			if (mask & R_ARCH_OP_MASK_ESIL) {
				analop64_esil (as, op, addr, buf, len, cs_handle, insn);
			}
		} else {
			anop32 (as, *cs_handle, op, insn, thumb, (ut8*)buf, len);
			if (mask & (R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_OPEX)) {
				access32 (op, *cs_handle, insn);
			}
			if (mask & R_ARCH_OP_MASK_OPEX) {
				opex (&op->opex, *cs_handle, insn);
			}
			if (mask & R_ARCH_OP_MASK_ESIL) {
				analop_esil (as, op, addr, buf, len, cs_handle, insn, thumb);
			}
		}
		set_opdir (op);
		if (mask & R_ARCH_OP_MASK_VAL) {
			op_fillval (as, op, *cs_handle, insn, as->config->bits);
		}
	} else {
		op->size = 4;
		op->type = R_ANAL_OP_TYPE_ILL;
		if (!buf || len < 4) {
			if (mask & R_ARCH_OP_MASK_DISASM) {
				free (op->mnemonic);
				op->mnemonic = strdup ("invalid");
			}
			return -1;
		}
		if (arm64_mode) {
			const ut32 insn = r_read_le32 (buf);
			if (hack_decode_tchange (op, insn, mask) || hack_decode_a64ext (op, insn, mask)) {
				return op->size;
			}
		}
		hacky_arm_anal (as, op, buf, len, mask);
		if (mask & R_ARCH_OP_MASK_DISASM) {
			if (hacky_arm_asm (as, op, buf, len) < 1) {
				free (op->mnemonic);
				op->mnemonic = strdup ("invalid");
			} else if (op->type == R_ANAL_OP_TYPE_ILL) {
				op->type = R_ANAL_OP_TYPE_UNK;	// this is because hacky_arm_anal and hacky_arm_asm work differently
			}
		}
	}
	return true;
}

static bool plugin_changed(RArchSession *as) {
	PluginData *pd = as->data;
	if (!pd || as->config->bits != pd->bits) {
		return true;
	}
	if (R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config) != pd->bigendian) {
		return true;
	}
	if (arm_code_is_be (as->config) != pd->code_bigendian) {
		return true;
	}
	return strcmp (r_str_get (pd->cpu), r_str_get (as->config->cpu)) != 0;
}

static bool init(RArchSession *as);
static bool fini(RArchSession *as);

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	if (plugin_changed (as)) {
		fini (as);
		if (!init (as)) {
			return false;
		}
	}
	csh *handle = cs_handle_for_session (as);
	PluginData *pd = as->data;
	if (pd && as->config->syntax != pd->last_syntax) {
		pd->last_syntax = as->config->syntax;
		int mode = (as->config->syntax == R_ARCH_SYNTAX_REGNUM)
				? CS_OPT_SYNTAX_NOREGNAME: CS_OPT_SYNTAX_DEFAULT;
		cs_option (*handle, CS_OPT_SYNTAX, mode);
	}
	return analop (as, op, op->addr, op->bytes, op->size, mask) >= 1;
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 1;
	case R_ARCH_INFO_DATA_ALIGN:
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_MAXOP_SIZE:
		break;
	case R_ARCH_INFO_MINOP_SIZE:
	case R_ARCH_INFO_CODE_ALIGN:
		if (as->config && as->config->bits == 16) {
			return 2;
		}
		break;
	}
	return 4; // XXX
}

#include "preludes.inc.c"

extern char *r_arm_cs_mnemonics(RArchSession *as, csh *cs_handle, int id, bool json);
extern char *r_arm64_cs_mnemonics(RArchSession *as, csh *cs_handle, int id, bool json);

static char *arm_mnemonics(RArchSession *as, int id, bool json) {
	csh *cs_handle = cs_handle_for_session (as);
	if (!cs_handle) {
		return NULL;
	}
	if (as->config->bits == 64) {
		return r_arm64_cs_mnemonics (as, cs_handle, id, json);
	}
	return r_arm_cs_mnemonics (as, cs_handle, id, json);
}

extern bool r_arm_arch_cs_init(RArchSession *as, csh *cs_handle);
extern bool r_arm64_arch_cs_init(RArchSession *as, csh *cs_handle);

static inline bool cs_init(RArchSession *as, csh *cs_handle) {
	if (as->config->bits == 64) {
		return r_arm64_arch_cs_init (as, cs_handle);
	}
	return r_arm_arch_cs_init (as, cs_handle);
}

static bool init(RArchSession* as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	if (as->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}
	as->data = R_NEW0 (PluginData);
	csh *cs_handle = cs_handle_for_session (as);
	if (!cs_init (as, cs_handle)) {
		R_LOG_ERROR ("Cannot initialize capstone");
		R_FREE (as->data);
		return false;
	}

	PluginData *pd = as->data;
	pd->bits = as->config->bits;
	pd->sve_vl = arm64_sve_vl (as->config->cpu);
	pd->bigendian = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config);
	pd->code_bigendian = arm_code_is_be (as->config);
	pd->cpu = as->config->cpu? strdup (as->config->cpu): NULL;
	pd->ht_it = ht_uu_new0 ();
	if (!pd->ht_it) {
		R_LOG_ERROR ("Cannot initialize 'ht_it'");
		cs_close (&(pd->cs_handle));
		R_FREE (as->data);
		return false;
	}

	pd->ht_itblock = ht_uu_new0 ();
	if (!pd->ht_itblock) {
		R_LOG_ERROR ("Cannot initialize 'ht_itblock'");
		ht_uu_free (pd->ht_it);
		cs_close (&(pd->cs_handle));
		R_FREE (as->data);
		return false;
	}
	return true;
}

static bool fini(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);

	PluginData *pd = (PluginData*) as->data;
	if (!pd) {
		return true;
	}
	ht_uu_free (pd->ht_itblock);
	ht_uu_free (pd->ht_it);
	free (pd->cpu);
	cs_close (&(pd->cs_handle));
	R_FREE (as->data);
	return true;
}

const RArchPlugin r_arch_plugin_arm_cs = {
	.meta = {
		.name = "arm",
		.desc = "Capstone ARM analyzer",
		.license = "Apache-2.0",
	},
	.arch = "arm",
	.endian = R_SYS_ENDIAN_LITTLE | R_SYS_ENDIAN_BIG,
	.bits = R_SYS_BITS_PACK3 (16, 32, 64),
	.cpus = "cortex,v8"
#if CS_API_MAJOR > 4
		",sve128,sve256,sve384,sve512,sve640,sve768,sve896,sve1024"
		",sve1152,sve1280,sve1408,sve1536,sve1664,sve1792,sve1920,sve2048"
#endif
	,
#if 0
	// made obsolete by "e anal.mask = true"
	.anal_mask = anal_mask,
#endif
	.preludes = anal_preludes,
	.decode = decode,
	.init = init,
	.fini = fini,
	.info = archinfo,
	.regs = regs,
	.esilcb = esilcb,
	.mnemonics = arm_mnemonics,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_arm_cs,
	.version = R2_VERSION
};
#endif
