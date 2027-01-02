/* radare2 - LGPL - Copyright 2013-2025 - pancake */

#include <r_arch.h>
#include <r_anal.h>
#include <r_lib.h>
#include <capstone/capstone.h>
#include <capstone/x86.h>
#include "addr_esil.inc.c"
#include "stack_esil.inc.c"

// clang-format off
#define r_anal_value_new() R_NEW0 (RAnalValue)
#define ARCH_HAVE_READ 1
#define GHOSTOPS 1

#if 0
CYCLES:
======
register access = 1
memory access = 2
jump = 3
call = 4
#endif

#define CYCLE_REG 0
#define CYCLE_MEM 1
#define CYCLE_JMP 2

#if CS_NEXT_VERSION > 0
#define HAVE_CSGRP_PRIVILEGE 1
#else
#define HAVE_CSGRP_PRIVILEGE 0
#endif

#if CS_API_MAJOR < 4
#error Old Capstone not supported
#endif

#define CSINC X86
#define CSINC_MODE \
	(R_SYS_BITS_CHECK (as->config->bits, 64)? CS_MODE_64: \
	R_SYS_BITS_CHECK (as->config->bits, 32)? CS_MODE_32: \
	R_SYS_BITS_CHECK (as->config->bits, 16)? CS_MODE_16: 0)
#include "../capstone.inc.c"
#include "getpc.inc.c"

typedef struct plugin_data_t {
	CapstonePluginData cpd;
	int omode; // XXX unused?
} PluginData;

static bool init(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	if (as->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}
	PluginData *pd = R_NEW0 (PluginData);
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

static csh cs_handle_for_session(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, 0);
	PluginData *pd = as->data;
	return r2cs_handle (as, &pd->cpd);
}

#define opexprintf(op, fmt, ...) r_strbuf_setf (&op->opex, fmt, ##__VA_ARGS__)
#define INSOP(n) insn->detail->x86.operands[n]
#define INSOPS insn->detail->x86.op_count
#define ISIMM(x) (insn->detail->x86.operands[(x)].type == X86_OP_IMM)
#define ISMEM(x) (insn->detail->x86.operands[x].type == X86_OP_MEM)

struct Getarg {
	csh handle;
	cs_insn *insn;
	int bits;
	// pending zero-extensions for the 32-bit registers this op writes
	char zext[32];
};

static int stack_slot_size(const cs_insn *insn, int bits) {
	if (bits == 64) {
		if (insn->id == X86_INS_RET || insn->id == X86_INS_RETFQ || insn->id == X86_INS_IRETQ) {
			return 8;
		}
		const bool is_far = insn->id == X86_INS_LCALL || insn->id == X86_INS_LJMP;
		if (is_far && (insn->detail->x86.rex & 8)) {
			return 8;
		}
		if (is_far || insn->id == X86_INS_RETF || insn->id == X86_INS_IRET || insn->id == X86_INS_IRETD) {
			bits = 32;
		}
	}
	if (insn->detail->x86.prefix[2] == X86_PREFIX_OPSIZE) {
		return bits == 16? 4: 2;
	}
	return bits / 8;
}

// Capstone 5 mixes up the ids and pointer sizes of the indirect far forms.
static void fix_far_mem(cs_insn *insn, int bits) {
	const cs_x86 *x = &insn->detail->x86;
	const int reg = (x->modrm >> 3) & 7;
	if (x->opcode[0] != 0xff || (reg != 3 && reg != 5) || !ISMEM (0)) {
		return;
	}
	insn->id = reg == 3? X86_INS_LCALL: X86_INS_LJMP;
	INSOP (0).size = stack_slot_size (insn, bits) + 2;
}

// TODO: get rid of this unnecessary wrapper
static void hidden_op(cs_insn *insn, cs_x86 *x, int mode) {
	unsigned int id = insn->id;
	switch (id) {
	case X86_INS_PUSHF:
	case X86_INS_POPF:
	case X86_INS_PUSHFD:
	case X86_INS_POPFD:
	case X86_INS_PUSHFQ:
	case X86_INS_POPFQ:
		x->op_count = 1;
		cs_x86_op *op = &x->operands[0];
		op->type = X86_OP_REG;
		op->reg = X86_REG_EFLAGS;
		op->size = stack_slot_size (insn, mode == CS_MODE_64? 64: mode == CS_MODE_16? 16: 32);
		if (id == X86_INS_PUSHF || id == X86_INS_PUSHFD || id == X86_INS_PUSHFQ) {
			op->access = 1;
		} else {
			op->access = 2;
		}
		break;
	case X86_INS_PUSHAW:
	case X86_INS_PUSHAL:
	case X86_INS_POPAW:
	case X86_INS_POPAL:
	default:
		break;
	}
}

static void opex(RArchSession *as, RStrBuf *buf, cs_insn *insn, int mode) {
	csh handle = cs_handle_for_session (as);

	int i;
	PJ *pj = pj_new ();
	pj_o (pj);
	cs_x86 *x = &insn->detail->x86;
	if (x->op_count == 0) {
		hidden_op (insn, x, mode);
	}
	pj_ka (pj, "operands");
	for (i = 0; i < x->op_count; i++) {
		cs_x86_op *op = x->operands + i;
		pj_o (pj);
		pj_ki (pj, "size", op->size);
		pj_ki (pj, "rw", op->access); // read, write, read|write
		switch (op->type) {
		case X86_OP_REG:
			pj_ks (pj, "type", "reg");
			pj_ks (pj, "value", r_str_get (cs_reg_name (handle, op->reg)));
			break;
		case X86_OP_IMM:
			pj_ks (pj, "type", "imm");
			pj_kN (pj, "value", op->imm);
			break;
		case X86_OP_MEM:
			pj_ks (pj, "type", "mem");
			if (op->mem.segment != X86_REG_INVALID) {
				pj_ks (pj, "segment", r_str_get (cs_reg_name (handle, op->mem.segment)));
			}
			if (op->mem.base != X86_REG_INVALID) {
				pj_ks (pj, "base", r_str_get (cs_reg_name (handle, op->mem.base)));
			}
			if (op->mem.index != X86_REG_INVALID) {
				pj_ks (pj, "index", r_str_get (cs_reg_name (handle, op->mem.index)));
			}
			pj_ki (pj, "scale", op->mem.scale);
			pj_kN (pj, "disp", op->mem.disp);
			break;
		default:
			pj_ks (pj, "type", "invalid");
			break;
		}
		pj_end (pj); /* o operand */
	}
	pj_end (pj); /* a operands */
	if (x->rex) {
		pj_kb (pj, "rex", true);
	}
	if (x->modrm) {
		pj_kb (pj, "modrm", true);
	}
	if (x->sib) {
		pj_ki (pj, "sib", x->sib);
	}
	if (x->disp) {
		pj_kN (pj, "disp", x->disp);
	}
	if (x->sib_index != X86_REG_INVALID) {
		pj_ki (pj, "sib_scale", x->sib_scale);
		pj_ks (pj, "sib_index", r_str_get (cs_reg_name (handle, x->sib_index)));
	}
	if (x->sib_base != X86_REG_INVALID) {
		pj_ks (pj, "sib_base", r_str_get (cs_reg_name (handle, x->sib_base)));
	}
	pj_end (pj);

	r_strbuf_init (buf);
	r_strbuf_append (buf, pj_string (pj));
	pj_free (pj);
}

static bool is_xmm_reg(cs_x86_op op) {
	return op.type == X86_OP_REG && op.reg >= X86_REG_XMM0 && op.reg <= X86_REG_XMM31;
}

static bool is_vector_reg(cs_x86_op op) {
	return op.type == X86_OP_REG && ((op.reg >= X86_REG_XMM0 && op.reg <= X86_REG_ZMM31)
		|| (op.reg >= X86_REG_MM0 && op.reg <= X86_REG_MM7));
}

/**
 * Translates operand N to esil
 *
 * @param  handle  csh
 * @param  insn    cs_insn
 * @param  n       Operand index
 * @param  set     if 1 it adds set (=) to the operand
 * @param  setoper Extra operation for the set (^, -, +, etc...)
 * @param  sel     Selector for output buffer in staic array
 * @return         Pointer to esil operand in static array
 */
/* x86 takes the shift count modulo 32 for operands up to 32 bits wide, and
 * modulo 64 for a 64-bit operand, before shifting anything. Without that,
 * `sar eax, cl` with cl = 0xff asks ESIL for a 255-bit shift instead of the
 * 31-bit one the processor performs. */
static char *shift_count(const char *src, ut32 bitsize) {
	return r_str_newf ("%s,0x%x,&", src, (bitsize > 32)? 0x3f: 0x1f);
}

// a rotate wraps at the operand width, and at one more for rcl/rcr because cf
// joins the rotation. only 8 and 16 bit operands can outrun their own modulus.
static char *wrap_count(const char *masked, ut32 bitsize, ut32 modulus) {
	return (bitsize < 32)? r_str_newf ("%d,%s,%%", modulus, masked): strdup (masked);
}

static inline bool get64from32(const char *s, char *out, size_t outsz) {
	if (*s == 'e') {
		snprintf (out, outsz, "r%s", s + 1);
		return true;
	}
	if (*s == 'r' && isdigit (s[1])) {
		if (s[2] == 'd' || (s[2] != 0 && isdigit(s[2]) && s[3] == 'd')) {
			snprintf (out, outsz, "r%d", atoi (s + 1));
			return true;
		}
	}
	return false;
}

// writing a 32-bit register zero-extends into its 64-bit half, which ESIL wont
static void zext_reg(struct Getarg *gop, const char *reg) {
	char r64[16], pair[24];
	if (!reg || gop->bits != 64 || !get64from32 (reg, r64, sizeof (r64))) {
		return;
	}
	snprintf (pair, sizeof (pair), ",%s,%s,=", reg, r64);
	const size_t len = strlen (gop->zext);
	// drop rather than truncate: a half-copied pair is a corrupt esil token
	if (!strstr (gop->zext, pair) && len + strlen (pair) < sizeof (gop->zext)) {
		r_str_ncpy (gop->zext + len, pair, sizeof (gop->zext) - len);
	}
}

static void zext_opnd(struct Getarg *gop, int n) {
	const cs_x86_op *op = &gop->insn->detail->x86.operands[n];
	if (op->type == X86_OP_REG) {
		zext_reg (gop, cs_reg_name (gop->handle, op->reg));
	}
}

// a scan that breaks out never reaches the tail, so it extends before scanning
static void zext_prefix(struct Getarg *gop, const char *reg, char *out, size_t sz) {
	char r64[16];
	*out = 0;
	if (gop->bits == 64 && reg && get64from32 (reg, r64, sizeof (r64))) {
		snprintf (out, sz, ",%s,%s,=", reg, r64);
	}
}

// the implicit operands of the one-operand mul, imul, div and idiv
static void muldiv_regs(int width, const char **quot, const char **rema) {
	*quot = (width == 1)? "al": (width == 2)? "ax": (width == 4)? "eax": "rax";
	*rema = (width == 1)? "ah": (width == 2)? "dx": (width == 4)? "edx": "rdx";
}

// the byte form divides ax alone, the wider ones the rema:quot pair
static char *muldiv_dividend(int width, const char *quot, const char *rema, bool sign) {
	char *num = (width == 1)
		? strdup ("ax")
		: r_str_newf ("%d,%s,<<,%s,+", width * 8, rema, quot);
	if (sign && width < 4) {
		// the dividend is signed at twice the operand width
		char *snum = r_str_newf ("%d,%s,~", width * 16, num);
		free (num);
		return snum;
	}
	return num;
}

// counts the set bits of a register in place, by the usual halving sums
static void popcnt_esil(RStrBuf *sb, const char *reg, int bits) {
	const int sh = 64 - bits;
	const ut64 m1 = 0x5555555555555555ULL >> sh;
	const ut64 m2 = 0x3333333333333333ULL >> sh;
	const ut64 m4 = 0x0f0f0f0f0f0f0f0fULL >> sh;
	const ut64 m8 = 0x0101010101010101ULL >> sh;
	r_strbuf_appendf (sb, ",1,%s,>>,0x%"PFMT64x",&,%s,-,%s,=", reg, m1, reg, reg);
	r_strbuf_appendf (sb, ",0x%"PFMT64x",%s,&,2,%s,>>,0x%"PFMT64x",&,+,%s,=",
		m2, reg, reg, m2, reg);
	r_strbuf_appendf (sb, ",4,%s,>>,%s,+,0x%"PFMT64x",&,%s,=", reg, reg, m4, reg);
	// the byte sums land in the top byte, which can carry out of bits
	r_strbuf_appendf (sb, ",%d,0x%"PFMT64x",%s,*,>>,0x7f,&,%s,=",
		bits - 8, m8, reg, reg);
}

// esil for the byte-reversed value of an expression of the given byte width
static char *byteswap_expr(const char *v, int bytes) {
	RStrBuf *sb = r_strbuf_new ("");
	int i;
	for (i = 0; i < bytes; i++) {
		const int shr = 8 * i;
		const int shl = 8 * (bytes - 1 - i);
		if (i) {
			r_strbuf_append (sb, ",");
		}
		if (shl) {
			r_strbuf_appendf (sb, "%d,", shl);
		}
		if (shr) {
			r_strbuf_appendf (sb, "%d,%s,>>,0xff,&", shr, v);
		} else {
			r_strbuf_appendf (sb, "0xff,%s,&", v);
		}
		r_strbuf_appendf (sb, "%s%s", shl? ",<<": "", i? ",|": "");
	}
	return r_strbuf_drain (sb);
}

// the flags an addition defines, shared by add and xadd
static char *add_flags(ut32 bitsize) {
	return r_str_newf ("%d,$o,of,:=,%d,$s,sf,:=,$z,zf,:=,%d,$c,cf,:=,$p,pf,:=,3,$c,af,:=",
		bitsize - 1, bitsize - 1, bitsize - 1);
}

static inline bool is_ip_relative(x86_reg base) {
	return base == X86_REG_RIP || base == X86_REG_EIP;
}

static inline ut64 ip_relative_addr(ut64 next, const cs_x86_op *op) {
	const ut64 target = next + op->mem.disp;
	return op->mem.base == X86_REG_EIP? (ut32)target: target;
}

static RStrBuf *memaddr_esil(struct Getarg *gop, const cs_x86_op *op) {
	cs_insn *insn = gop->insn;
	if (op->mem.base == X86_REG_EIP) {
		return r_strbuf_newf ("0x%" PFMT64x, ip_relative_addr (insn->address + insn->size, op));
	}
	const int addrsize = insn->detail->x86.addr_size;
	const int addr_bits = addrsize? addrsize * 8: gop->bits;
	const char *base = cs_reg_name (gop->handle, op->mem.base);
	const char *index = cs_reg_name (gop->handle, op->mem.index);
	const st64 disp = op->mem.disp;
	RStrBuf *sb = r_strbuf_new ("");
	if (!base && !index) {
		r_strbuf_setf (sb, "0x%" PFMT64x, (ut64)disp & r_num_bitmask (addr_bits));
	} else {
		if (disp) {
			const ut64 mag = disp < 0? 0ULL - (ut64)disp: (ut64)disp;
			r_strbuf_appendf (sb, "0x%" PFMT64x ",", mag);
		}
		if (index) {
			r_strbuf_append (sb, index);
			if (op->mem.scale > 1) {
				r_strbuf_appendf (sb, ",%d,*", op->mem.scale);
			}
		}
		if (base) {
			r_strbuf_appendf (sb, "%s%s", index? ",": "", base);
		}
		if (base && index) {
			r_strbuf_append (sb, ",+");
		}
		if (disp) {
			r_strbuf_append (sb, disp < 0? ",-": ",+");
		}
	}
	const char *segment = NULL;
	if (gop->bits == 16 && insn->id != X86_INS_LEA) {
		segment = cs_reg_name (gop->handle, op->mem.segment);
		if (!segment) {
			switch (op->mem.base) {
			case X86_REG_BP:
			case X86_REG_EBP:
			case X86_REG_ESP:
				segment = "ss";
				break;
			default:
				segment = "ds";
				break;
			}
		}
	}
	const bool offset_wrap = (base && index) || (disp && (base || index))
		|| (index && op->mem.scale > 1);
	x86_esil_finish_addr (sb, offset_wrap && (addr_bits == 16 || addr_bits != gop->bits)? addr_bits: 64, segment);
	return sb;
}

static char *getarg(struct Getarg* gop, int n, int set, char *setop, ut32 *bitsize) {
	const char *setarg = r_str_get (setop);
	cs_insn *insn = gop->insn;
	csh handle = gop->handle;

	if (bitsize) {
		// default blind bitsize which may be wrong
		*bitsize = 8;
	}
	if (!insn->detail || n < 0 || n >= INSOPS) {
		return NULL;
	}
	cs_x86_op op = INSOP (n);
	if (bitsize) {
		size_t bs = op.size * 8;
		*bitsize = bs? bs: 8;
	}
	switch (op.type) {
	case X86_OP_INVALID:
		return strdup ("invalid");
	case X86_OP_REG:
		{
			const char *rn = cs_reg_name (handle, op.reg);
			if (rn) {
				char stbuf[8];
				if (r_str_startswith (rn, "st(") && strlen (rn) == 5 && rn[4] == ')') {
					snprintf (stbuf, sizeof (stbuf), "st%c", rn[3]);
					rn = stbuf;
				}
				if (set == 1) {
					zext_reg (gop, rn);
					return r_str_newf ("%s,%s=", rn, setarg);
				}
				return strdup (rn);
			}
			return NULL;
		}
	case X86_OP_IMM:
		if (set == 1) {
			return r_str_newf ("%"PFMT64u",%s=[%d]", (ut64)op.imm, setarg, op.size);
		}
		return r_str_newf ("%"PFMT64u, (ut64)op.imm);
	case X86_OP_MEM: {
		RStrBuf *sb = memaddr_esil (gop, &op);
		if (set == 1) {
			r_strbuf_appendf (sb, ",%s=[%d]", setarg, op.size == 10? 8: op.size);
		} else if (set == 0) {
			r_strbuf_appendf (sb, ",[%d]", op.size == 10? 8: op.size);
		}
		return r_strbuf_drain (sb);
		}
	}
	return NULL;
}

typedef struct {
	const char *esil;
	int type;
	int element;
	int saturation;
} X86VectorOp;

static X86VectorOp vector_operation(unsigned int id) {
#define VECTOR_OP(name, type, esil, element, saturation) \
	case X86_INS_##name: case X86_INS_V##name: \
		return (X86VectorOp) { esil, R_ANAL_OP_TYPE_##type, element, saturation }
	switch (id) {
	VECTOR_OP (PADDB, ADD, "+", 1, 0);
	VECTOR_OP (PADDW, ADD, "+", 2, 0);
	VECTOR_OP (PADDD, ADD, "+", 4, 0);
	VECTOR_OP (PADDQ, ADD, "+", 8, 0);
	VECTOR_OP (PADDSB, ADD, "+", 1, -1);
	VECTOR_OP (PADDSW, ADD, "+", 2, -1);
	VECTOR_OP (PADDUSB, ADD, "+", 1, 1);
	VECTOR_OP (PADDUSW, ADD, "+", 2, 1);
	VECTOR_OP (PSUBB, SUB, "-", 1, 0);
	VECTOR_OP (PSUBW, SUB, "-", 2, 0);
	VECTOR_OP (PSUBD, SUB, "-", 4, 0);
	VECTOR_OP (PSUBQ, SUB, "-", 8, 0);
	VECTOR_OP (PSUBSB, SUB, "-", 1, -1);
	VECTOR_OP (PSUBSW, SUB, "-", 2, -1);
	VECTOR_OP (PSUBUSB, SUB, "-", 1, 1);
	VECTOR_OP (PSUBUSW, SUB, "-", 2, 1);
	case X86_INS_VPXORD:
	case X86_INS_VPXORQ:
	VECTOR_OP (PXOR, XOR, "^", 0, 0);
	VECTOR_OP (XORPS, XOR, "^", 0, 0);
	VECTOR_OP (XORPD, XOR, "^", 0, 0);
	case X86_INS_VPANDD:
	case X86_INS_VPANDQ:
	VECTOR_OP (PAND, AND, "&", 0, 0);
	VECTOR_OP (ANDPS, AND, "&", 0, 0);
	VECTOR_OP (ANDPD, AND, "&", 0, 0);
	case X86_INS_VPANDND:
	case X86_INS_VPANDNQ:
	VECTOR_OP (PANDN, AND, "-1,^,&", 0, 0);
	VECTOR_OP (ANDNPS, AND, "-1,^,&", 0, 0);
	VECTOR_OP (ANDNPD, AND, "-1,^,&", 0, 0);
	case X86_INS_VPORD:
	case X86_INS_VPORQ:
	VECTOR_OP (POR, OR, "|", 0, 0);
	VECTOR_OP (ORPS, OR, "|", 0, 0);
	VECTOR_OP (ORPD, OR, "|", 0, 0);
	default:
		return (X86VectorOp) {0};
	}
#undef VECTOR_OP
}

static char *getarg_vector_lane(struct Getarg *gop, int n, int offset, int bytes, bool write) {
	cs_insn *insn = gop->insn;
	char *arg = getarg (gop, n, 2, NULL, NULL);
	char *result;
	if (ISMEM (n)) {
		const char *wrap = gop->bits == 32 && insn->detail->x86.addr_size == 4? "0xffffffff,&,": "";
		result = r_str_newf ("%d,%s,%s+,%s[%d]", offset, arg, wrap, write? "=": "", bytes);
	} else if (bytes == 8) {
		result = r_str_newf ("%s[%d]%s", arg, offset / 8, write? ",=": "");
	} else {
		const int shift = (offset & 7) * 8;
		const ut64 mask = r_num_bitmask (bytes * 8);
		result = write
			? r_str_newf ("0x%"PFMT64x",&,%d,SWAP,<<,0x%"PFMT64x",%s[%d],&,|,%s[%d],=",
				mask, shift, ~(mask << shift), arg, offset / 8, arg, offset / 8)
			: r_str_newf ("%d,%s[%d],>>,0x%"PFMT64x",&", shift, arg, offset / 8, mask);
	}
	free (arg);
	return result;
}

static void vector_esil(RAnalOp *op, struct Getarg *gop, const X86VectorOp *binary) {
	cs_insn *insn = gop->insn;
	cs_x86 *x = &insn->detail->x86;
	const bool avx = x->opcode[0] == 0xc4 || x->opcode[0] == 0xc5 || x->opcode[0] == 0x62;
	const bool masked = INSOPS > 1 && INSOP (1).type == X86_OP_REG
		&& INSOP (1).reg >= X86_REG_K0 && INSOP (1).reg <= X86_REG_K7;
	const int source = INSOPS - 1;
	const int width = INSOP (0).size;
	if (INSOPS != 2 + (binary && avx) + masked || (width != 8 && width != 16 && width != 32 && width != 64)
			|| (!is_vector_reg (INSOP (0)) && (binary || !ISMEM (0)))
			|| (!is_vector_reg (INSOP (source)) && !ISMEM (source))) {
		return;
	}
	// EVEX.W remains reliable when Capstone loses the element width in 32-bit memory forms.
	const bool small_elements = insn->id == X86_INS_VMOVDQU8 || insn->id == X86_INS_VMOVDQU16;
	const int element = binary && binary->element? binary->element: (small_elements? 1: 4) << (x->opcode[2] >> 7);
	const bool broadcast = x->opcode[0] == 0x62 && (x->opcode[3] & 0x10) && ISMEM (source);
	if ((!broadcast && INSOP (source).size != width)
			|| (broadcast && (!binary || element < 4))
			|| (binary && (!is_vector_reg (INSOP (source - 1)) || INSOP (source - 1).size != width))) {
		return;
	}
	const char *mask = masked? cs_reg_name (gop->handle, INSOP (1).reg): NULL;
	const bool zero = masked && INSOP (1).avx_zero_opmask && !ISMEM (0);
	const int step = masked || broadcast || (binary && binary->element)? element: 8;
	int offset;
	for (offset = 0; offset < width; offset += step) {
		if (offset) {
			r_strbuf_append (&op->esil, ",");
		}
		if (masked) {
			r_strbuf_appendf (&op->esil, "%d,%s,>>,1,&,?{,", offset / step, mask);
		}
		char *src = getarg_vector_lane (gop, source, broadcast? 0: offset, step, false);
		char *dst = getarg_vector_lane (gop, 0, offset, step, true);
		if (binary) {
			char *first = getarg_vector_lane (gop, avx? source - 1: 0, offset, step, false);
			const int bits = element * 8;
			const int bias = binary->saturation < 0? 1 << (bits - 1): 0;
			if (bias) {
				r_strbuf_appendf (&op->esil, "%d,%s,~,%d,%s,~,", bits, src, bits, first);
			} else {
				r_strbuf_appendf (&op->esil, "%s,%s,", src, first);
			}
			r_strbuf_appendf (&op->esil, "%s,", binary->esil);
			if (binary->saturation) {
				// Bias signed results into the unsigned lane range before clamping.
				r_strbuf_appendf (&op->esil, "%d,+,DUP,63,SWAP,>>,?{,POP,0,}{,"
					"DUP,%d,SWAP,>>,?{,POP,0x%"PFMT64x",},},%d,SWAP,-,",
					bias, bits, r_num_bitmask (bits), bias);
			}
			free (first);
		} else {
			r_strbuf_appendf (&op->esil, "%s,", src);
		}
		r_strbuf_append (&op->esil, dst);
		if (zero) {
			r_strbuf_appendf (&op->esil, ",}{,0,%s", dst);
		}
		if (masked) {
			r_strbuf_append (&op->esil, ",}");
		}
		free (src);
		free (dst);
	}
	if (avx && !ISMEM (0)) {
		const char *name = cs_reg_name (gop->handle, INSOP (0).reg);
		for (offset = width / 8; offset < 8; offset++) {
			r_strbuf_appendf (&op->esil, ",0,zmm%s[%d],=", name + 3, offset);
		}
	}
}

static int cond_x862r2(int id) {
	switch (id) {
	case X86_INS_JE:
	case X86_INS_CMOVE:
	case X86_INS_SETE:
	case X86_INS_FCMOVE:
		return R_ANAL_CONDTYPE_EQ;
	case X86_INS_JNE:
	case X86_INS_CMOVNE:
	case X86_INS_SETNE:
	case X86_INS_FCMOVNE:
		return R_ANAL_CONDTYPE_NE;
	case X86_INS_JB:
	case X86_INS_CMOVB:
	case X86_INS_SETB:
	case X86_INS_FCMOVB:
		return R_ANAL_CONDTYPE_LO;
	case X86_INS_JBE:
	case X86_INS_CMOVBE:
	case X86_INS_SETBE:
	case X86_INS_FCMOVBE:
		return R_ANAL_CONDTYPE_LS;
	case X86_INS_JA:
	case X86_INS_CMOVA:
	case X86_INS_SETA:
	case X86_INS_FCMOVNBE:
		return R_ANAL_CONDTYPE_HI;
	case X86_INS_JAE:
	case X86_INS_CMOVAE:
	case X86_INS_SETAE:
	case X86_INS_FCMOVNB:
		return R_ANAL_CONDTYPE_HS;
	case X86_INS_JL:
	case X86_INS_CMOVL:
	case X86_INS_SETL:
		return R_ANAL_CONDTYPE_LT;
	case X86_INS_JLE:
	case X86_INS_CMOVLE:
	case X86_INS_SETLE:
		return R_ANAL_CONDTYPE_LE;
	case X86_INS_JG:
	case X86_INS_CMOVG:
	case X86_INS_SETG:
		return R_ANAL_CONDTYPE_GT;
	case X86_INS_JGE:
	case X86_INS_CMOVGE:
	case X86_INS_SETGE:
		return R_ANAL_CONDTYPE_GE;
	case X86_INS_JS:
	case X86_INS_CMOVS:
	case X86_INS_SETS:
		return R_ANAL_CONDTYPE_MI;
	case X86_INS_JNS:
	case X86_INS_CMOVNS:
	case X86_INS_SETNS:
		return R_ANAL_CONDTYPE_PL;
	case X86_INS_JO:
	case X86_INS_CMOVO:
	case X86_INS_SETO:
		return R_ANAL_CONDTYPE_VS;
	case X86_INS_JNO:
	case X86_INS_CMOVNO:
	case X86_INS_SETNO:
		return R_ANAL_CONDTYPE_VC;
	case X86_INS_JP:
	case X86_INS_CMOVP:
	case X86_INS_SETP:
	case X86_INS_FCMOVU:
		return R_ANAL_CONDTYPE_PE;
	case X86_INS_JNP:
	case X86_INS_CMOVNP:
	case X86_INS_SETNP:
	case X86_INS_FCMOVNU:
		return R_ANAL_CONDTYPE_PO;
	}
	return R_ANAL_CONDTYPE_AL;
}

#if ARCH_HAVE_READ
/* reg indices are based on Intel doc for 32-bit ModR/M byte */
static const char *reg32_to_name(ut8 reg) {
	const char * const names[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
	return reg < R_ARRAY_SIZE (names) ? names[reg] : "unk";
}
#endif

static void anop_esil(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh handle, cs_insn *insn, const X86VectorOp *binary) {
	RAnalValue *val = NULL;
	const int bits = as->config->bits;
	int rs = bits / 8;
	const char *pc = pc_reg (bits);
	const char *sp = sp_reg (bits);
	struct Getarg gop = {
		.handle = handle,
		.insn = insn,
		.bits = bits,
		.zext = {0}
	};
	if (binary->type) {
		vector_esil (op, &gop, binary);
		return;
	}
	char *src = NULL;
	char *src2 = NULL;
	char *dst = NULL;
	char *dst2 = NULL;
	char *dst_r = NULL;
	char *dst_w = NULL;
	char *arg0 = NULL;
	char *arg1 = NULL;
	char *arg2 = NULL;

	const int addr_size = insn->detail->x86.addr_size;
	const int addr_bits = addr_size? addr_size * 8: bits;
	const char *counter = addr_bits == 16? "cx": addr_bits == 32? "ecx": "rcx";

	bool repe = false;

	switch (insn->id) {
	case X86_INS_FNOP:
	case X86_INS_NOP:
	case X86_INS_PAUSE:
		esilprintf (op, ",");
		break;
	case X86_INS_HLT:
		break;
	case X86_INS_FBLD:
	case X86_INS_FBSTP:
	case X86_INS_FCOMPP:
	case X86_INS_FDECSTP:
	case X86_INS_FEMMS:
	case X86_INS_FFREE:
	case X86_INS_FICOM:
	case X86_INS_FICOMP:
	case X86_INS_FINCSTP:
	case X86_INS_FNCLEX:
	case X86_INS_FNSTCW:
	case X86_INS_FNSTSW:
	case X86_INS_FPATAN:
	case X86_INS_FPREM:
	case X86_INS_FPREM1:
	case X86_INS_FPTAN:
	case X86_INS_FFREEP:
	case X86_INS_FRNDINT:
	case X86_INS_FRSTOR:
	case X86_INS_FNSAVE:
	case X86_INS_FSETPM:
	case X86_INS_FSINCOS:
	case X86_INS_FNSTENV:
	case X86_INS_FXAM:
	case X86_INS_FXSAVE:
	case X86_INS_FXSAVE64:
	case X86_INS_FXTRACT:
	case X86_INS_FISTTP:
	case X86_INS_FSQRT:
	case X86_INS_FXCH:
		break;
	case X86_INS_FYL2X:
	case X86_INS_FYL2XP1:
		esilprintf (op,
			"st1,st0,%s,F*,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=",
			insn->id == X86_INS_FYL2XP1? "LOG2P1": "LOG2");
		break;
	case X86_INS_F2XM1:
		esilprintf (op, "st0,EXP2M1,st0,=");
		break;
	case X86_INS_FSCALE:
		esilprintf (op, "st1,st0,FSCALE,st0,=");
		break;
	case X86_INS_FTST:
	case X86_INS_FUCOMI:
	case X86_INS_FUCOMPP:
	case X86_INS_FUCOMP:
	case X86_INS_FUCOM:
		break;
	case X86_INS_FABS:
		break;
	case X86_INS_FLDCW:
	case X86_INS_FLDENV:
		break;
	case X86_INS_FLD:
		{
			ut32 bitsize;
			src = getarg (&gop, 0, 0, NULL, &bitsize);
			if (src) {
				esilprintf (op,
					"st6,st7,=,st5,st6,=,st4,st5,=,st3,st4,=,"
					"st2,st3,=,st1,st2,=,st0,st1,=,"
					"%u,%s,F2D,st0,=", bitsize, src);
			}
			free (src);
		}
		break;
	case X86_INS_FNINIT:
		// the default control word, everything else cleared; ftw is fxsave's abridged tag, 0 = all empty
		esilprintf (op, "0x37f,cwd,=,0,swd,=,0,ftw,=,0,fop,=,%s", (bits == 64)
			? "0,frip,=,0,frdp,="
			: "0,fip,=,0,fcs,=,0,foo,=,0,fos,=");
		break;
	case X86_INS_FLD1:
		esilprintf (op,
			"st6,st7,=,st5,st6,=,st4,st5,=,st3,st4,=,"
			"st2,st3,=,st1,st2,=,st0,st1,=,"
			"0x3ff0000000000000,st0,=");
		break;
	case X86_INS_FLDZ:
		esilprintf (op,
			"st6,st7,=,st5,st6,=,st4,st5,=,st3,st4,=,"
			"st2,st3,=,st1,st2,=,st0,st1,=,"
			"0x0,st0,=");
		break;
	case X86_INS_FLDL2E:
	case X86_INS_FLDL2T:
	case X86_INS_FLDLG2:
	case X86_INS_FLDLN2:
	case X86_INS_FLDPI:
		break;
	case X86_INS_FIST:
	case X86_INS_FISTP:
		break;
	case X86_INS_FST:
		{
			ut32 bitsize;
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (dst) {
				esilprintf (op, "%u,st0,D2F,%s", bitsize, dst);
			}
			free (dst);
		}
		break;
	case X86_INS_FSTP:
	case X86_INS_FSTPNCE:
		{
			ut32 bitsize;
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (dst) {
				esilprintf (op,
					"%u,st0,D2F,%s,"
					"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
					"st5,st4,=,st6,st5,=,st7,st6,=", bitsize, dst);
			}
			free (dst);
		}
		break;
	case X86_INS_FXRSTOR:
	case X86_INS_FXRSTOR64:
		break;
	case X86_INS_FDIV:
		{
			ut32 bitsize;
			if (INSOPS == 0) {
				esilprintf (op, "st1,st0,F/,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "%u,%s,F2D,st0,F/,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,F/,%s,=", src, dst, dst);
				}
				free (src);
				free (dst);
			} else {
				src = getarg (&gop, 0, 0, NULL, NULL);
				if (src) {
					esilprintf (op, "%s,st0,F/,st0,=", src);
				}
				free (src);
			}
		}
		break;
	case X86_INS_FDIVP:
		esilprintf (op,
			"st0,st1,F/,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=");
		break;
	case X86_INS_FDIVR:
		{
			ut32 bitsize;
			if (INSOPS == 0) {
				esilprintf (op, "st0,st1,SWAP,F/,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "st0,%u,%s,F2D,F/,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,SWAP,F/,%s,=", dst, src, dst);
				}
				free (src);
				free (dst);
			}
		}
		break;
	case X86_INS_FDIVRP:
		esilprintf (op,
			"st1,st0,F/,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=");
		break;
	case X86_INS_FIDIV:
	case X86_INS_FIDIVR:
		break;
	case X86_INS_FSUB:
		{
			ut32 bitsize;
			if (INSOPS == 0) {
				esilprintf (op, "st1,st0,F-,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "%u,%s,F2D,st0,F-,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,F-,%s,=", src, dst, dst);
				}
				free (src);
				free (dst);
			} else {
				src = getarg (&gop, 0, 0, NULL, NULL);
				if (src) {
					esilprintf (op, "%s,st0,F-,st0,=", src);
				}
				free (src);
			}
		}
		break;
	case X86_INS_FSUBP:
		esilprintf (op,
			"st0,st1,F-,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=");
		break;
	case X86_INS_FSUBR:
		{
			ut32 bitsize;
			if (INSOPS == 0) {
				esilprintf (op, "st0,st1,SWAP,F-,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "st0,%u,%s,F2D,F-,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,SWAP,F-,%s,=", dst, src, dst);
				}
				free (src);
				free (dst);
			}
		}
		break;
	case X86_INS_FSUBRP:
		esilprintf (op,
			"st1,st0,F-,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=");
		break;
	case X86_INS_FISUB:
	case X86_INS_FISUBR:
		break;
	case X86_INS_FMUL:
		{
			ut32 bitsize;
			if (INSOPS == 0) {
				esilprintf (op, "st1,st0,F*,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "%u,%s,F2D,st0,F*,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,F*,%s,=", src, dst, dst);
				}
				free (src);
				free (dst);
			} else {
				src = getarg (&gop, 0, 0, NULL, NULL);
				if (src) {
					esilprintf (op, "%s,st0,F*,st0,=", src);
				}
				free (src);
			}
		}
		break;
	case X86_INS_FMULP:
		esilprintf (op,
			"st0,st1,F*,st1,=,"
			"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
			"st5,st4,=,st6,st5,=,st7,st6,=");
		break;
	case X86_INS_FIMUL:
		break;
	case X86_INS_CLI:
		esilprintf (op, "0,if,:=");
		break;
	case X86_INS_STI:
		esilprintf (op, "1,if,:=");
		break;
	case X86_INS_CLC:
		esilprintf (op, "0,cf,:=");
		break;
	case X86_INS_CMC:
		esilprintf (op, "cf,!,cf,=");
		break;
	case X86_INS_STC:
		esilprintf (op, "1,cf,:=");
		break;
	case X86_INS_CLAC:
	case X86_INS_CLGI:
	case X86_INS_CLTS:
	case X86_INS_CLWB:
	case X86_INS_STAC:
	case X86_INS_STGI:
		break;
	// cmov
	case X86_INS_SETNE:
	case X86_INS_SETNO:
	case X86_INS_SETNP:
	case X86_INS_SETNS:
	case X86_INS_SETO:
	case X86_INS_SETP:
	case X86_INS_SETS:
	case X86_INS_SETL:
	case X86_INS_SETLE:
	case X86_INS_SETB:
	case X86_INS_SETG:
	case X86_INS_SETAE:
	case X86_INS_SETA:
	case X86_INS_SETBE:
	case X86_INS_SETE:
	case X86_INS_SETGE:
		{
			dst = getarg (&gop, 0, 1, NULL, NULL);
			switch (insn->id) {
			case X86_INS_SETE:  esilprintf (op, "zf,%s", dst); break;
			case X86_INS_SETNE: esilprintf (op, "zf,!,%s", dst); break;
			case X86_INS_SETO:  esilprintf (op, "of,%s", dst); break;
			case X86_INS_SETNO: esilprintf (op, "of,!,%s", dst); break;
			case X86_INS_SETP:  esilprintf (op, "pf,%s", dst); break;
			case X86_INS_SETNP: esilprintf (op, "pf,!,%s", dst); break;
			case X86_INS_SETS:  esilprintf (op, "sf,%s", dst); break;
			case X86_INS_SETNS: esilprintf (op, "sf,!,%s", dst); break;
			case X86_INS_SETB:  esilprintf (op, "cf,%s", dst); break;
			case X86_INS_SETAE: esilprintf (op, "cf,!,%s", dst); break;
			case X86_INS_SETL:  esilprintf (op, "sf,of,^,%s", dst); break;
			case X86_INS_SETLE: esilprintf (op, "zf,sf,of,^,|,%s", dst); break;
			case X86_INS_SETG:  esilprintf (op, "zf,!,sf,of,^,!,&,%s", dst); break;
			case X86_INS_SETGE: esilprintf (op, "sf,of,^,!,%s", dst); break;
			case X86_INS_SETA:  esilprintf (op, "cf,zf,|,!,%s", dst); break;
			case X86_INS_SETBE: esilprintf (op, "cf,zf,|,%s", dst); break;
			}
			R_FREE (dst);
		}
		break;
	// cmov
	case X86_INS_FCMOVBE:
	case X86_INS_FCMOVB:
	case X86_INS_FCMOVNBE:
	case X86_INS_FCMOVNB:
	case X86_INS_FCMOVE:
	case X86_INS_FCMOVNE:
	case X86_INS_FCMOVNU:
	case X86_INS_FCMOVU:
		break;
	case X86_INS_CMOVA:
	case X86_INS_CMOVAE:
	case X86_INS_CMOVB:
	case X86_INS_CMOVBE:
	case X86_INS_CMOVE:
	case X86_INS_CMOVG:
	case X86_INS_CMOVGE:
	case X86_INS_CMOVL:
	case X86_INS_CMOVLE:
	case X86_INS_CMOVNE:
	case X86_INS_CMOVNO:
	case X86_INS_CMOVNP:
	case X86_INS_CMOVNS:
	case X86_INS_CMOVO:
	case X86_INS_CMOVP:
	case X86_INS_CMOVS: {
		const char *conditional = NULL;
		src = getarg (&gop, 1, 0, NULL, NULL);
		dst = getarg (&gop, 0, 1, NULL, NULL);
		switch (insn->id) {
		case X86_INS_CMOVA:
			// mov if CF = 0 *AND* ZF = 0
			conditional = "cf,zf,|,!";
			break;
		case X86_INS_CMOVAE:
			// mov if CF = 0
			conditional = "cf,!";
			break;
		case X86_INS_CMOVB:
			// mov if CF = 1
			conditional = "cf";
			break;
		case X86_INS_CMOVBE:
			// mov if CF = 1 *OR* ZF = 1
			conditional = "cf,zf,|";
			break;
		case X86_INS_CMOVE:
			// mov if ZF = 1
			conditional = "zf";
			break;
		case X86_INS_CMOVG:
			// mov if ZF = 0 *AND* SF = OF
			conditional = "zf,!,sf,of,^,!,&";
			break;
		case X86_INS_CMOVGE:
			// mov if SF = OF
			conditional = "sf,of,^,!";
			break;
		case X86_INS_CMOVL:
			// mov if SF != OF
			conditional = "sf,of,^";
			break;
		case X86_INS_CMOVLE:
			// mov if ZF = 1 *OR* SF != OF
			conditional = "zf,sf,of,^,|";
			break;
		case X86_INS_CMOVNE:
			// mov if ZF = 0
			conditional = "zf,!";
			break;
		case X86_INS_CMOVNO:
			// mov if OF = 0
			conditional = "of,!";
			break;
		case X86_INS_CMOVNP:
			// mov if PF = 0
			conditional = "pf,!";
			break;
		case X86_INS_CMOVNS:
			// mov if SF = 0
			conditional = "sf,!";
			break;
		case X86_INS_CMOVO:
			// mov if OF = 1
			conditional = "of";
			break;
		case X86_INS_CMOVP:
			// mov if PF = 1
			conditional = "pf";
			break;
		case X86_INS_CMOVS:
			// mov if SF = 1
			conditional = "sf";
			break;
		}
		if (src && dst && conditional) {
			esilprintf (op, "%s,?{,%s,%s,}", conditional, src, dst);
		}
		R_FREE (src);
		R_FREE (dst);
	}
		break;
	case X86_INS_STOSB:
	case X86_INS_STOSW:
	case X86_INS_STOSD:
	case X86_INS_STOSQ:
		{
			const int width = INSOP (0).size;
			const char *rdst = cs_reg_name (handle, INSOP (0).mem.base);
			// at&t syntax does not list the accumulator as an operand
			const char *acc, *dummy;
			muldiv_regs (width, &acc, &dummy);
			esilprintf (op, "%s,%s,=[%d],df,?{,%d,%s,-=,},df,!,?{,%d,%s,+=,}",
				acc, rdst, width, width, rdst, width, rdst);
		}
		break;
	case X86_INS_XLATB:
		switch (addr_bits) {
		case 16:
			esilprintf (op, "0xffff,al,bx,+,&,[1],al,=");
			break;
		case 32:
			esilprintf (op, "0xffffffff,al,ebx,+,&,[1],al,=");
			break;
		default:
			esilprintf (op, "al,rbx,+,[1],al,=");
			break;
		}
		break;
	case X86_INS_LODSB:
	case X86_INS_LODSW:
	case X86_INS_LODSD:
	case X86_INS_LODSQ:
		{
			const int width = INSOP (1).size;
			const char *rsrc = cs_reg_name (handle, INSOP (1).mem.base);
			// a 32-bit load clears the upper half of rax
			const char *rdst = (bits == 64 && width == 4)? "rax": cs_reg_name (handle, INSOP (0).reg);
			esilprintf (op, "%s,[%d],%s,=,df,?{,%d,%s,-=,},df,!,?{,%d,%s,+=,}",
				rsrc, width, rdst, width, rsrc, width, rsrc);
		}
		break;
	case X86_INS_PEXTRB:
		r_strbuf_append (&op->esil, "TODO");
		break;
	// string mov
	// PS: MOVSD can correspond to one of the two instruction (yes, intel x86
	// has the same pneumonic for two different opcodes!). We can decide which
	// of the two it is based on the operands.
	// For more information, see:
	// https://mudongliang.github.io/x86/html/file_module_x86_id_203.html
	//               (vs)
	// https://mudongliang.github.io/x86/html/file_module_x86_id_204.html
	case X86_INS_MOVSD:
		// Handle "Move Scalar Double-Precision Floating-Point Value"
		if (is_xmm_reg (INSOP (0)) || is_xmm_reg (INSOP (1))) {
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "%s,%s", src, dst);
			}
			free (src);
			free (dst);
			break;
		}
	case X86_INS_MOVSB:
	case X86_INS_MOVSQ:
	case X86_INS_MOVSW:
		if (op->prefix & R_ANAL_OP_PREFIX_REP) {
			int width = INSOP(0).size;
			src = (char *)cs_reg_name (handle, INSOP(1).mem.base);
			dst = (char *)cs_reg_name (handle, INSOP(0).mem.base);
			r_strbuf_appendf (&op->esil,
					"%s,[%d],%s,=[%d],"\
					"df,?{,%d,%s,-=,%d,%s,-=,},"\
					"df,!,?{,%d,%s,+=,%d,%s,+=,}",
					src, width, dst, width,
					width, src, width, dst,
					width, src, width, dst);
		} else {
			int width = INSOP(0).size;
			src = (char *)cs_reg_name (handle, INSOP(1).mem.base);
			dst = (char *)cs_reg_name (handle, INSOP(0).mem.base);
			esilprintf (op, "%s,[%d],%s,=[%d],df,?{,%d,%s,-=,%d,%s,-=,},"\
					"df,!,?{,%d,%s,+=,%d,%s,+=,}",
					src, width, dst, width, width, src, width,
					dst, width, src, width, dst);
		}
		break;
	case X86_INS_VMOVDQU8:
	case X86_INS_VMOVDQU16:
	case X86_INS_VMOVDQA64:
	case X86_INS_VMOVDQU64:
	case X86_INS_VMOVAPD:
	case X86_INS_VMOVUPD:
	case X86_INS_VMOVDQA32:
	case X86_INS_VMOVDQU32:
	case X86_INS_VMOVDQA:
	case X86_INS_VMOVDQU:
	case X86_INS_VMOVAPS:
	case X86_INS_VMOVUPS:
	case X86_INS_MOVAPS:
	case X86_INS_MOVAPD:
	case X86_INS_MOVUPS:
	case X86_INS_MOVUPD:
	case X86_INS_MOVDQU:
	case X86_INS_MOVDQA:
		vector_esil (op, &gop, NULL);
		break;
	// mov
	case X86_INS_MOVSS:
	case X86_INS_MOV:
	case X86_INS_MOVZX:
	case X86_INS_MOVABS:
	case X86_INS_MOVHPD:
	case X86_INS_MOVHPS:
	case X86_INS_MOVLPD:
	case X86_INS_MOVLPS:
	case X86_INS_MOVSX:
	case X86_INS_MOVSXD:
	case X86_INS_MOVQ:
	case X86_INS_MOVDQ2Q:
		{
		switch (INSOP (0).type) {
		case X86_OP_MEM:
			if (op->prefix & R_ANAL_OP_PREFIX_REP) {
				int width = INSOP (0).size;
				const char *src = cs_reg_name (handle, INSOP (1).mem.base);
				const char *dst = cs_reg_name (handle, INSOP (0).mem.base);
				esilprintf (op, "%s,!,?{,BREAK,},%s,NUM,%s,NUM,"\
						"%s,[%d],%s,=[%d],df,?{,%d,%s,-=,%d,%s,-=,},"\
						"df,!,?{,%d,%s,+=,%d,%s,+=,},%s,--=,%s," \
						"?{,8,GOTO,}",
						counter, src, dst, src, width, dst,
						width, width, src, width, dst, width, src,
						width, dst, counter, counter);
			} else {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 1, NULL, NULL);
				esilprintf (op, "%s,%s", src, dst);
				free (src);
				free (dst);
			}
			break;
		case X86_OP_REG:
		default:
			if (INSOP (1).type == X86_OP_MEM) {
				// MOV REG, [PTR + IREG*SCALE]
				op->ireg = cs_reg_name (handle, INSOP (1).mem.index);
				op->disp = INSOP (1).mem.disp;
				op->scale = INSOP (1).mem.scale;
			}
			{
				int width = INSOP (1).size;

				src = getarg (&gop, 1, 0, NULL, NULL);
				// dst is name of register from instruction.
				dst = getarg (&gop, 0, 0, NULL, NULL);
				char dst64[16];
				const bool wide = bits == 64 && get64from32 (dst, dst64, sizeof (dst64));
				if (insn->id == X86_INS_MOVSX || insn->id == X86_INS_MOVSXD) {
					// the sign extension stops at the 32-bit destination
					zext_opnd (&gop, 0);
					esilprintf (op, "%d,%s,~,%s,=", width*8, src, dst);
				} else {
					// writing the 64-bit name zeroes the high half in one go
					esilprintf (op, "%s,%s,=", src, wide? dst64: dst);
				}
				free (src);
				free (dst);
			}
			break;
		}
		}
		break;
	case X86_INS_MOVD:
		if (is_xmm_reg (INSOP (0))) {
			if (!is_xmm_reg (INSOP (1))) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				esilprintf (op, "%s,%sl,=", src, dst);
				free (src);
				free (dst);
			}
		}
		if (is_xmm_reg (INSOP (1))) {
			if (!is_xmm_reg (INSOP (0))) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 1, NULL, NULL);
				esilprintf (op, "%sl,%s", src, dst);
				free (src);
				free (dst);
			}
		}
		break;
	case X86_INS_ROL:
	case X86_INS_ROR:
	case X86_INS_RCL:
	case X86_INS_RCR:
		{
			const bool thru_cf = insn->id == X86_INS_RCL || insn->id == X86_INS_RCR;
			ut32 bitsize;
			char *count = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, NULL, NULL);
			src = count? shift_count (count, bitsize): NULL;
			free (count);
			char *rot = src? wrap_count (src, bitsize, bitsize + thru_cf): NULL;
			if (src && rot && dst_r && dst_w) {
				// of exists only at a count of 1, and every term it needs is gone
				// once the destination is written, so it is emitted first
				char *ofx = NULL;
				switch (insn->id) {
				case X86_INS_ROL:
				case X86_INS_RCL:
					ofx = r_str_newf ("1,%s,-,!,?{,%d,%s,>>,1,&,%d,%s,>>,1,&,^,of,:=,},",
						src, bitsize - 2, dst_r, bitsize - 1, dst_r);
					break;
				case X86_INS_ROR:
					ofx = r_str_newf ("1,%s,-,!,?{,1,%s,&,%d,%s,>>,1,&,^,of,:=,},",
						src, dst_r, bitsize - 1, dst_r);
					break;
				default:
					ofx = r_str_newf ("1,%s,-,!,?{,cf,%d,%s,>>,1,&,^,of,:=,},",
						src, bitsize - 1, dst_r);
					break;
				}
				switch (insn->id) {
				case X86_INS_ROL:
					// esil ROL takes its width from a register operand, which a
					// memory destination does not give it, so the shifts are explicit
					esilprintf (op, "%s,?{,%s%s,%s,<<,%s,%d,-,%s,>>,|,%s,1,%s,&,cf,:=,}",
						src, ofx, rot, dst_r, rot, bitsize, dst_r, dst_w, dst_r);
					break;
				case X86_INS_ROR:
					esilprintf (op, "%s,?{,%s%s,%s,>>,%s,%d,-,%s,<<,|,%s,%d,%s,>>,1,&,cf,:=,}",
						src, ofx, rot, dst_r, rot, bitsize, dst_r, dst_w,
						bitsize - 1, dst_r);
					break;
				case X86_INS_RCL:
					// two shifts: a single `dst >> (bitsize + 1 - n)` clamps at 63
					esilprintf (op,
						"%s,?{,%s%s,%s,<<,1,%s,-,cf,<<,|,1,%s,%d,-,%s,>>,>>,|,"
						"1,%s,%d,-,%s,>>,&,cf,:=,%s,}",
						src, ofx, rot, dst_r, rot, rot, bitsize, dst_r,
						rot, bitsize, dst_r, dst_w);
					break;
				default:
					esilprintf (op,
						"%s,?{,%s%s,%s,>>,%s,%d,-,cf,<<,|,1,%s,%d,-,%s,<<,<<,|,"
						"1,1,%s,-,%s,>>,&,cf,:=,%s,}",
						src, ofx, rot, dst_r, rot, bitsize, rot, bitsize, dst_r,
						rot, dst_r, dst_w);
					break;
				}
				free (ofx);
			}
			free (rot);
			free (src);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_CPUID:
		// https://c9x.me/x86/html/file_module_x86_id_45.html
		// GenuineIntel
		esilprintf (op, "0xa,eax,=,0x756E6547,ebx,=,0x6C65746E,ecx,=,0x49656E69,edx,=");
		break;
	case X86_INS_SHLD:
		{
			ut32 bitsize;
			char *count = getarg (&gop, 2, 0, NULL, NULL);
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, NULL, NULL);
			src2 = count? shift_count (count, bitsize): NULL;
			free (count);
			if (src && src2 && dst_r && dst_w) {
				// the vacated low bits come from the top of the source operand.
				// of says the sign changed, so it needs the pre-write destination
				esilprintf (op,
					"%s,?{,1,%s,-,!,?{,%d,%s,>>,1,&,%d,%s,>>,1,&,^,of,:=,},"
					"1,%s,%d,-,%s,>>,&,cf,:=,"
					"%s,%s,<<,%s,%d,-,%s,>>,|,%s,"
					"$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,}",
					src2, src2, bitsize - 1, dst_r, bitsize - 2, dst_r,
					src2, bitsize, dst_r,
					src2, dst_r, src2, bitsize, src, dst_w,
					bitsize - 1);
			}
			free (src);
			free (src2);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_SHLX:
	case X86_INS_SARX:
	case X86_INS_SHRX:
		{
			ut32 bitsize;
			char *count = getarg (&gop, 2, 0, NULL, NULL);
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_w = getarg (&gop, 0, 1, NULL, &bitsize);
			src2 = count? shift_count (count, bitsize): NULL;
			free (count);
			if (src && src2 && dst_w) {
				// bmi2 shifts take the count from operand 3 and touch no flags
				r_strf_var (sar, 32, "%u,SWAP,~,ASR", bitsize);
				const char *shop = (insn->id == X86_INS_SHLX)? "<<":
					(insn->id == X86_INS_SARX)? sar: ">>";
				esilprintf (op, "%s,%s,%s,%s", src2, src, shop, dst_w);
			}
			free (src);
			free (src2);
			free (dst_w);
		}
		break;
	case X86_INS_SHL:
	case X86_INS_SAL:
		{
		ut32 bitsize;
		char *count = getarg (&gop, 1, 0, NULL, NULL);
		dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
		dst_w = getarg (&gop, 0, 1, NULL, NULL);
		src = shift_count (count, bitsize);
		free (count);
		// CF = last bit shifted out = (dst >> (width - count)) & 1 from the
		// pre-shift value; OF is defined only for 1-bit shifts as msb(result) ^ CF.
		// Read via dst_r, write via dst_w so memory destinations store the result.
		esilprintf (op,
			"%s,?{,"
			"%s,%d,-,%s,>>,1,&,cf,:=,"
			"%s,%s,<<,%s,"
			"$z,zf,:=,"
			"$p,pf,:=,"
			"%d,$s,sf,:=,"
			"%d,%s,>>,1,&,cf,^,of,:=,}",
			src,
			src, bitsize, dst_r,
			src, dst_r, dst_w,
			bitsize - 1,
			bitsize - 1, dst_r);
		free (src);
		free (dst_r);
		free (dst_w);
		}
		break;
	case X86_INS_SALC:
		esilprintf (op, "0xff,cf,*,al,=");
		break;
	case X86_INS_LAHF:
		// bit 1 is always set
		esilprintf (op, "0xd5,eflags,&,2,|,ah,=");
		break;
	case X86_INS_SAHF:
		esilprintf (op, "0xd5,ah,&,0xffffff2a,eflags,&,|,eflags,=");
		break;
	case X86_INS_SAR:
	case X86_INS_SHR:
		{
			ut32 bitsize;
			char *count = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, NULL);
			dst_w = getarg (&gop, 0, 1, NULL, &bitsize);
			src = count? shift_count (count, bitsize): NULL;
			free (count);
			if (src && dst_r && dst_w) {
				// x86 leaves the destination and all flags alone on a 0 count
				r_strf_var (sar, 32, "%u,SWAP,~,ASR", bitsize);
				const char *shop = (insn->id == X86_INS_SAR)? sar: ">>";
				// of exists only at count 1: sar clears it, shr keeps old msb
				char *ofx = (insn->id == X86_INS_SAR)? NULL:
					r_str_newf ("%d,%s,>>,1,&", bitsize - 1, dst_r);
				esilprintf (op, "%s,?{,1,%s,-,%s,>>,1,&,cf,:=,1,%s,-,!,?{,%s,of,:=,},"
					"%s,%s,%s,%s,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,}",
					src, src, dst_r, src, r_str_get_fail (ofx, "0"),
					src, dst_r, shop, dst_w, bitsize - 1);
				free (ofx);
			}
			free (src);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_SHRD:
		{
			ut32 bitsize;
			char *count = getarg (&gop, 2, 0, NULL, NULL);
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, NULL);
			dst_w = getarg (&gop, 0, 1, NULL, &bitsize);
			src2 = count? shift_count (count, bitsize): NULL;
			free (count);
			if (src && src2 && dst_r && dst_w) {
				// cf = last bit shifted out; of says the sign changed, and the new
				// sign is the low bit of the source, so both read pre-write values
				esilprintf (op,
					"%s,?{,1,%s,-,!,?{,%d,%s,>>,1,&,1,%s,&,^,of,:=,},"
					"1,1,%s,-,%s,>>,&,cf,:=,"
					"%s,%d,-,%s,<<,%s,%s,>>,|,1,%d,1,<<,-,&,%s,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,}",
					src2, src2, bitsize - 1, dst_r, src,
					src2, dst_r,
					src2, bitsize, src, src2, dst_r, bitsize, dst_w, bitsize-1);
			}
			free (src);
			free (src2);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_PSLLDQ:
		{
			ut32 shift;
			if (is_xmm_reg (INSOP(0))) {
				src = getarg (&gop, 0, 0, NULL, NULL);
				if (ISIMM (1)) {
					shift = INSOP (1).imm * 8;
					if (shift < 64) {
						esilprintf (op, "%d,%sh,<<,%d,64,-,%sl,>>,|,%sh,=,", shift, src, shift, src, src);
						r_strbuf_appendf (&op->esil, "%d,%sl,<<=", shift, src);
					} else {
						esilprintf (op, "64,%d,-,%sl,<<,%sh,=,", shift, src, src);
						r_strbuf_appendf (&op->esil, "0,%sl,=", src);
					}
				}
				free (src);
			}
		}
		break;
	case X86_INS_CBW:
		esilprintf (op, "al,ax,=,7,ax,>>,?{,0xff00,ax,|=,}");
		break;
	case X86_INS_CWDE:
		zext_reg (&gop, "eax");
		esilprintf (op, "ax,eax,=,15,eax,>>,?{,0xffff0000,eax,|=,}");
		break;
	case X86_INS_CWD:
		esilprintf (op, "0,dx,=,15,ax,>>,?{,0xffff,dx,=,}");
		break;
	case X86_INS_CDQ:
		zext_reg (&gop, "edx");
		esilprintf (op, "0,edx,=,31,eax,>>,?{,0xffffffff,edx,=,}");
		break;
	case X86_INS_CQO:
		esilprintf (op, "0,rdx,=,63,rax,>>,?{,-1,rdx,=,}");
		break;
	case X86_INS_CDQE:
		esilprintf (op, "eax,rax,=,31,rax,>>,?{,0xffffffff00000000,rax,|=,}");
		break;
	case X86_INS_AAA:
		// adjust on (al & 0xf) > 9 or af, then mask al, like the manual says
		esilprintf (op, "9,0x0f,al,&,>,af,|,DUP,af,:=,DUP,cf,:=,?{,0x106,ax,+=,},0x0f,al,&,al,=");
		break;
	case X86_INS_AAS:
		esilprintf (op, "9,0x0f,al,&,>,af,|,DUP,af,:=,DUP,cf,:=,?{,0x106,ax,-=,},0x0f,al,&,al,=");
		break;
	case X86_INS_DAA:
		// add 6 for the low digit and 0x60 for the high one. al alone is compared as signed
		esilprintf (op, "9,0x0f,al,&,>,af,|,af,:=,0x99,0xff,al,&,>,cf,|,cf,:=,6,af,*,0x60,cf,*,+,al,+=,"
			"$z,zf,:=,$p,pf,:=,7,$s,sf,:=");
		break;
	case X86_INS_DAS:
		// cf is also set when taking 6 from the low digit borrows
		esilprintf (op, "9,0x0f,al,&,>,af,|,af,:=,6,0xff,al,&,<,af,&,0x99,0xff,al,&,>,cf,|,cf,:=,"
			"6,af,*,0x60,cf,*,+,al,-=,$z,zf,:=,$p,pf,:=,7,$s,sf,:=,cf,|,cf,:=");
		break;
	case X86_INS_AAD:
		// al = (ah * 10 + al) & 0xff, ah = 0; szp from the byte result
		arg0 = "10,ah,*,al,+,0xff,&,al,=,0,ah,=";
		arg1 = "al,!,zf,:=,7,al,>>,sf,:=,4,al,>>,al,^,DUP,2,SWAP,>>,^,DUP,1,SWAP,>>,^,1,&,!,pf,:=";
		esilprintf (op, "%s,%s", arg0, arg1);
		break;
	case X86_INS_AAM:
		arg0 = "10,al,/,ah,=,10,al,%,al,=";
		arg1 = "al,!,zf,:=,7,al,>>,sf,:=,4,al,>>,al,^,DUP,2,SWAP,>>,^,DUP,1,SWAP,>>,^,1,&,!,pf,:=";
		esilprintf (op, "%s,%s", arg0, arg1);
		break;
	case X86_INS_CMPPD:
	case X86_INS_CMPPS:
	case X86_INS_CMPSW:
	case X86_INS_CMPSD:
	case X86_INS_CMPSQ:
	case X86_INS_CMPSB:
	case X86_INS_CMPSS:
	case X86_INS_SCASB:
	case X86_INS_SCASW:
	case X86_INS_SCASD:
	case X86_INS_SCASQ:
		repe = true;
	case X86_INS_CMP:
	case X86_INS_TEST:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 0, NULL, &bitsize);

			if (!bitsize || bitsize > 64) {
				break;
			}

			if (insn->id == X86_INS_TEST) {
				esilprintf (op, "0,%s,%s,&,==,$z,zf,:=,$p,pf,:=,%u,$s,sf,:=,0,cf,:=,0,of,:=",
					src, dst, bitsize - 1);
			} else if (insn->id == X86_INS_CMP) {
				esilprintf (op,
					"%s,%s,==,$z,zf,:=,%u,$b,cf,:=,$p,pf,:=,%u,$s,sf,:=,"\
					"%s,0x%"PFMT64x",-,!,%u,$o,^,of,:=,4,$b,af,:=",
					src, dst, bitsize, bitsize - 1, src, (ut64)(1ULL << (bitsize - 1)), bitsize - 1);
			} else {
				const char *rsrc = cs_reg_name (handle, INSOP (1).mem.base);
				const int width = INSOP (0).size;
				esilprintf (op,
					"%s,%s,==,$z,zf,:=,%u,$b,cf,:=,$p,pf,:=,%u,$s,sf,:=,%s,0x%"PFMT64x","\
					"-,!,%u,$o,^,of,:=,4,$b,af,:=,df,?{,%d,%s,-=,}{,%d,%s,+=,}",
					src, dst, bitsize, bitsize - 1, src, (ut64)(1ULL << (bitsize - 1)), bitsize - 1,
					width, rsrc, width, rsrc);
				if (INSOP (0).type == X86_OP_MEM) {
					const char *rdst = cs_reg_name (handle, INSOP (0).mem.base);
					r_strbuf_appendf (&op->esil, ",df,?{,%d,%s,-=,}{,%d,%s,+=,}", width, rdst, width, rdst);
				}
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_LEA:
		{
			src = getarg (&gop, 1, 2, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			esilprintf (op, "%s,%s", src, dst);
			free (src);
			free (dst);
		}
		break;
	case X86_INS_LES:
		if (bits == 16) {
			src = getarg (&gop, 1, 2, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			esilprintf (op, "%s,%s", src, dst);
			free (src);
			free (dst);
		}
		break;
	case X86_INS_LDS:
		if (bits == 16) {
			src = getarg (&gop, 1, 2, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			esilprintf (op, "%s,%s", src, dst);
			R_FREE (src);
			R_FREE (dst);
		}
		break;
	case X86_INS_PUSHAW:
	case X86_INS_PUSHAL:
		x86_push_pop_all_esil (op, bits, insn->id == X86_INS_PUSHAW? 16: 32, true);
		break;
	case X86_INS_POPAW:
	case X86_INS_POPAL:
		x86_push_pop_all_esil (op, bits, insn->id == X86_INS_POPAW? 16: 32, false);
		break;
	case X86_INS_ENTER:
		x86_enter_esil (op, bits, stack_slot_size (insn, bits) * 8, INSOP (0).imm & UT16_MAX, INSOP (1).imm & 0x1f);
		break;
	case X86_INS_PUSH:
		{
			dst = getarg (&gop, 0, 0, NULL, NULL);
			x86_push_esil (op, bits, stack_slot_size (insn, bits), r_str_get_fail (dst, "eax"));
			free (dst);
		}
		break;
	case X86_INS_PUSHF:
	case X86_INS_PUSHFD:
	case X86_INS_PUSHFQ:
	case X86_INS_POPF:
	case X86_INS_POPFD:
	case X86_INS_POPFQ:
		x86_push_pop_flags_esil (op, bits, stack_slot_size (insn, bits),
			insn->id == X86_INS_PUSHF || insn->id == X86_INS_PUSHFD || insn->id == X86_INS_PUSHFQ);
		break;
	case X86_INS_LEAVE:
		x86_leave_esil (op, bits, stack_slot_size (insn, bits) * 8);
		break;
	case X86_INS_POP:
		{
			const int size = stack_slot_size (insn, bits);
			switch (INSOP(0).type) {
			case X86_OP_MEM:
				{
					dst = getarg (&gop, 0, 1, NULL, NULL);
					// It is important that we calculate the address
					// of the destination operand AFTER we increased
					// the stack pointer.
					//
					// Quoting the Intel manual:
					//
					// If the ESP register is used as a base register
					// for addressing a destination operand in memory,
					// the POP instruction computes the effective address
					// of the operand after it increments the ESP register.
					esilprintf (op,
						"%s,[%d],%d,%s,+=,%s",
						stack_addr (bits), size, size, sp, dst);
					free (dst);
				}
				break;
			case X86_OP_REG:
#if ARCH_HAVE_READ
				// check if previous instruction was a call to here
				{
					// handle CALLPOP sequence: 'CALL $$ + 5; POP REG'
					ut8 buf[5] = {0};
					const ut8 data[] = { 0xe8, 0, 0, 0, 0 };
					RBin *bin = as->arch->binb.bin;
					if (bin && bin->iob.read_at (bin->iob.io, addr - 5, buf, sizeof (buf)) == sizeof (buf)) {
						if (!memcmp (buf, data, sizeof (buf))) {
							dst = getarg (&gop, 0, 0, NULL, NULL);
							esilprintf (op, "0x%"PFMT64x",%s,=", addr, dst);
							free (dst);
							break;
						}
					} else {
						R_LOG_DEBUG ("Missing read callback required for a POP");
					}
				}
				// dont break;
#endif
			default:
				{
					dst = getarg (&gop, 0, 0, NULL, NULL);
					esilprintf (op, "%s,[%d],%d,%s,+=,%s,=", stack_addr (bits), size, size, sp, dst);
					free (dst);
					break;
				}
			}
		}
		break;
	case X86_INS_RET:
	case X86_INS_RETF:
	case X86_INS_RETFQ:
		x86_ret_esil (op, bits, stack_slot_size (insn, bits), insn->id != X86_INS_RET);
		break;
	case X86_INS_IRET:
	case X86_INS_IRETD:
	case X86_INS_IRETQ:
		x86_iret_esil (op, bits, stack_slot_size (insn, bits));
		break;
	case X86_INS_SYSRET:
#if CS_API_MAJOR > 4
	case X86_INS_SYSRETQ:
#endif
		x86_sysret_esil (op, bits, (bits == 64 && (insn->detail->x86.rex & 8))? 8: 4);
		break;
	case X86_INS_INT3:
		esilprintf (op, "3,$");
		break;
	case X86_INS_INT1:
		esilprintf (op, "1,$");
		break;
	case X86_INS_INT:
		esilprintf (op, "%d,$",
			R_ABS((int)INSOP(0).imm));
		break;
	case X86_INS_SYSCALL:
		x86_syscall_esil (op, bits);
		break;
	case X86_INS_SYSENTER:
	case X86_INS_SYSEXIT:
		break;
	case X86_INS_INTO:
	case X86_INS_VMCALL:
	case X86_INS_VMMCALL:
		esilprintf (op, "%d,$", (int)INSOP(0).imm);
		break;
	case X86_INS_JL:
	case X86_INS_JLE:
	case X86_INS_JA:
	case X86_INS_JAE:
	case X86_INS_JB:
	case X86_INS_JBE:
	case X86_INS_JCXZ:
	case X86_INS_JECXZ:
	case X86_INS_JRCXZ:
	case X86_INS_JO:
	case X86_INS_JNO:
	case X86_INS_JS:
	case X86_INS_JNS:
	case X86_INS_JP:
	case X86_INS_JNP:
	case X86_INS_JE:
	case X86_INS_JNE:
	case X86_INS_JG:
	case X86_INS_JGE:
	case X86_INS_LOOP:
	case X86_INS_LOOPE:
	case X86_INS_LOOPNE:
		{
			dst = getarg (&gop, 0, 2, NULL, NULL);
			switch (insn->id) {
			case X86_INS_JL:
				esilprintf (op, "of,sf,^,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JLE:
				esilprintf (op, "of,sf,^,zf,|,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JA:
				esilprintf (op, "cf,zf,|,!,?{,%s,%s,=,}",dst, pc);
				break;
			case X86_INS_JAE:
				esilprintf (op, "cf,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JB:
				esilprintf (op, "cf,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JO:
				esilprintf (op, "of,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JNO:
				esilprintf (op, "of,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JE:
				esilprintf (op, "zf,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JGE:
				esilprintf (op, "of,!,sf,^,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JNE:
				esilprintf (op, "zf,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JG:
				esilprintf (op, "sf,of,!,^,zf,!,&,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JS:
				esilprintf (op, "sf,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JNS:
				esilprintf (op, "sf,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JP:
				esilprintf (op, "pf,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JNP:
				esilprintf (op, "pf,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JBE:
				esilprintf (op, "zf,cf,|,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JCXZ:
				esilprintf (op, "cx,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JECXZ:
				esilprintf (op, "ecx,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_JRCXZ:
				esilprintf (op, "rcx,!,?{,%s,%s,=,}", dst, pc);
				break;
			case X86_INS_LOOP:
				esilprintf (op, "1,%s,-=,%s,?{,%s,%s,=,}", counter, counter, dst, pc);
				break;
			case X86_INS_LOOPE:
				esilprintf (op, "1,%s,-=,%s,?{,zf,?{,%s,%s,=,},}",
					counter, counter, dst, pc);
				break;
			case X86_INS_LOOPNE:
				esilprintf (op, "1,%s,-=,%s,?{,zf,!,?{,%s,%s,=,},}",
					counter, counter, dst, pc);
				break;
			}
			free (dst);
		}
		break;
	case X86_INS_CALL:
		{
			arg0 = getarg (&gop, 0, 0, NULL, NULL);
			if (bits != 16) {
				ut8 thunk[X86_GETPC_THUNK_SIZE] = {0};
#if ARCH_HAVE_READ
				RBin *bin = as->arch->binb.bin;
				if (bin && bin->iob.read_at (bin->iob.io, (ut64)INSOP (0).imm, thunk, sizeof (thunk)) >= 4) {
					const int reg = x86_getpc_thunk_reg (thunk);
					if (reg >= 0) {
						esilprintf (op, "0x%"PFMT64x",%s,=", addr + op->size, reg32_to_name (reg));
						free (arg0);
						break;
					}
				} else {
					R_LOG_DEBUG ("Missing read callback for CALLPOP");
				}
			}
			if (bits == 32) {
				ut8 b[4] = {0};
				const ut64 at = addr + op->size;
				ut64 n = r_num_get (NULL, arg0);
				if (n == at) {
					RBin *bin = as->arch->binb.bin;
					if (bin && bin->iob.read_at && bin->iob.read_at (bin->iob.io, at, b, sizeof (b)) == sizeof (b)) {
						if (b[0] == 0x5b) { // pop ebx
							esilprintf (op, "0x%"PFMT64x",ebx,=", at);
							free (arg0);
							break;
						}
					} else {
						R_LOG_DEBUG ("Missing read callback for CALLPOP");
					}
				}
			}
#endif
			x86_call_esil (op, bits, bits == 16? stack_slot_size (insn, bits): rs, arg0);
			free (arg0);
		}
		break;
	case X86_INS_LCALL:
		if (INSOPS == 2 && ISIMM (0) && ISIMM (1)) {
			x86_far_call_esil (op, bits, stack_slot_size (insn, bits), INSOP (0).imm, INSOP (1).imm);
		} else {
			arg0 = getarg (&gop, 0, 2, NULL, NULL);
			x86_far_call_mem_esil (op, bits, stack_slot_size (insn, bits), arg0);
			free (arg0);
		}
		break;
	case X86_INS_LJMP:
		if (INSOPS == 2 && ISIMM (0) && ISIMM (1)) {
			x86_far_jmp_esil (op, bits, INSOP (0).imm, INSOP (1).imm);
			break;
		}
		if (ISMEM (0)) {
			arg0 = getarg (&gop, 0, 2, NULL, NULL);
			x86_far_jmp_mem_esil (op, bits, stack_slot_size (insn, bits), arg0);
			free (arg0);
			break;
		}
		// fallthrough
	case X86_INS_JMP:
		{
			src = getarg (&gop, 0, 0, NULL, NULL);
			esilprintf (op, "%s,%s,=", src, pc);
			free (src);
		}
		// TODO: what if UJMP?
		switch (INSOP(0).type) {
		case X86_OP_IMM:
			esilprintf (op, "0x%"PFMT64x",%s,=", (ut64)INSOP (0).imm, pc);
			break;
		case X86_OP_MEM:
			if (INSOP(0).mem.base == X86_REG_RIP) {
				/* nothing here */
			} else {
				cs_x86_op in = INSOP (0);
				if (in.mem.index == 0 && in.mem.base == 0 && in.mem.scale == 1) {
					if (in.mem.segment != X86_REG_INVALID) {
						esilprintf (
							op,
							"4,%s,<<,0x%"PFMT64x",+,[%d],%s,=",
							INSOP(0).mem.segment == X86_REG_ES ? "es"
							: INSOP(0).mem.segment == X86_REG_CS ? "cs"
							: INSOP(0).mem.segment == X86_REG_DS ? "ds"
							: INSOP(0).mem.segment == X86_REG_FS ? "fs"
							: INSOP(0).mem.segment == X86_REG_GS ? "gs"
							: INSOP(0).mem.segment == X86_REG_SS ? "ss"
							: "unknown_segment_register",
							(ut64)INSOP (0).mem.disp,
							rs, pc);
					} else {
						esilprintf (
							op,
							"0x%"PFMT64x",[%d],%s,=",
							(ut64)INSOP (0).mem.disp, rs, pc);
					}
				}
			}
			break;
		case X86_OP_REG:
#if 0
			{
				src = getarg (&gop, 0, 0, NULL, NULL);
				val = RVecRArchValue_emplace_back (&op->srcs);
				val->reg = r_reg_get (a->reg, src, R_REG_TYPE_GPR);
				free (src);
			}
#else
			val = RVecRArchValue_emplace_back (&op->srcs);
			val->reg = cs_reg_name (handle, INSOP (0).reg);
#endif
			break;
		//case X86_OP_FP:
		default: // other?
			break;
		}
		break;
	case X86_INS_IN:
	case X86_INS_INSW:
	case X86_INS_INSD:
	case X86_INS_INSB:
		if (ISIMM (1)) {
			op->val = INSOP (1).imm;
		}
		break;
	case X86_INS_OUT:
	case X86_INS_OUTSB:
	case X86_INS_OUTSD:
	case X86_INS_OUTSW:
		if (ISIMM (0)) {
			op->val = INSOP (0).imm;
		}
		break;
	case X86_INS_VZEROALL:
	case X86_INS_VZEROUPPER: {
		int reg, chunk;
		for (reg = 0; reg < (bits == 64? 16: 8); reg++) {
			for (chunk = insn->id == X86_INS_VZEROALL? 0: 2; chunk < 8; chunk++) {
				r_strbuf_appendf (&op->esil, "0,zmm%d[%d],=,", reg, chunk);
			}
		}
		break;
	}
	case X86_INS_KXORB:
	case X86_INS_KXORD:
	case X86_INS_KXORQ:
	case X86_INS_KXORW: {
		const int width = insn->id == X86_INS_KXORB? 8: insn->id == X86_INS_KXORW? 16: insn->id == X86_INS_KXORD? 32: 64;
		src = getarg (&gop, 1, 0, NULL, NULL);
		src2 = getarg (&gop, 2, 0, NULL, NULL);
		dst = getarg (&gop, 0, 1, NULL, NULL);
		esilprintf (op, "%s,%s,^,0x%"PFMT64x",&,%s", src, src2, r_num_bitmask (width), dst);
		free (src);
		free (src2);
		free (dst);
		break;
	}
	case X86_INS_XOR:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, "^", &bitsize);
			dst2 = getarg (&gop, 0, 0, NULL, NULL);
			char dst_reg64[16];
			const bool havedst = get64from32 (dst2, dst_reg64, sizeof (dst_reg64));
			if (bits == 64 && havedst) {
				// (64-bit ^ 32-bit) & 0xFFFF FFFF -> 64-bit, it's alright, higher bytes will be eliminated
				// (consider this is operation with 32-bit regs in 64-bit environment).
				esilprintf (op, "%s,%s,^,0xffffffff,&,%s,=,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,0,cf,:=,0,of,:=",
					src, dst_reg64, dst_reg64, bitsize - 1);
			} else {
				esilprintf (op, "%s,%s,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,0,cf,:=,0,of,:=",
					src, dst, bitsize - 1);
			}
			R_FREE (src);
			R_FREE (dst);
			R_FREE (dst2);
		}
		break;
	case X86_INS_BSF:
	case X86_INS_BSR:
		{
			// bsr scans from the top bit downwards, bsf from bit zero up
			const bool up = insn->id == X86_INS_BSF;
			const ut32 bits = INSOP (0).size * 8;
			const int start = up? 0: (int)bits - 1;
			const ut64 bit = up? 1: (ut64)1 << (bits - 1);
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 0, NULL, NULL);
			char pre[24];
			zext_prefix (&gop, dst, pre, sizeof (pre));
			// the source is staged first, so dst may be src or address it
			const ut32 head = r_str_char_count (src, ',')
				+ r_str_char_count (pre, ',') + 13;
			esilprintf (op, "%s,NUM,DUP,!,zf,:=,zf,?{,BREAK,}%s,"
					"%d,%s,:=,"
					"DUP,0x%"PFMT64x",&,!,?{,1,SWAP,%s,1,%s,%s,%d,GOTO,}",
					src, pre, start, dst, bit, up? ">>": "<<",
					dst, up? "+=": "-=", head);
			R_FREE (src);
			R_FREE (dst);
		}
		break;
	case X86_INS_BSWAP:
		{
			dst = getarg (&gop, 0, 0, NULL, NULL);
			zext_opnd (&gop, 0);
			char *sw = byteswap_expr (dst, (INSOP (0).size == 4)? 4: 8);
			esilprintf (op, "%s,%s,=", sw, dst);
			free (sw);
			R_FREE (dst);
		}
		break;
	case X86_INS_POPCNT:
	case X86_INS_LZCNT:
	case X86_INS_TZCNT:
		{
			const char *reg = (INSOP (0).type == X86_OP_REG)
				? cs_reg_name (handle, INSOP (0).reg): NULL;
			src = getarg (&gop, 1, 0, NULL, NULL);
			if (reg && src) {
				const int id = insn->id;
				const int bits = INSOP (0).size * 8;
				RStrBuf *sb = r_strbuf_new ("");
				zext_reg (&gop, reg);
				r_strbuf_appendf (sb, "%s,%s,=", src, reg);
				if (id != X86_INS_POPCNT) {
					r_strbuf_appendf (sb, ",%s,!,cf,:=", reg);
				}
				if (id == X86_INS_TZCNT) {
					// tzcnt = popcount(~x & (x - 1))
					r_strbuf_appendf (sb, ",0x%"PFMT64x",%s,^,1,%s,-,&,%s,=",
						UT64_MAX >> (64 - bits), reg, reg, reg);
				} else if (id == X86_INS_LZCNT) {
					int i;
					// smear: one bit per non-leading zero
					for (i = 1; i < bits; i *= 2) {
						r_strbuf_appendf (sb, ",%d,%s,>>,%s,|,%s,=", i, reg, reg, reg);
					}
				}
				popcnt_esil (sb, reg, bits);
				if (id == X86_INS_LZCNT) {
					r_strbuf_appendf (sb, ",%s,%d,-,%s,=", reg, bits, reg);
				} else if (id == X86_INS_POPCNT) {
					r_strbuf_append (sb, ",0,cf,:=,0,of,:=,0,sf,:=,0,af,:=,0,pf,:=");
				}
				r_strbuf_appendf (sb, ",%s,!,zf,:=", reg);
				esilprintf (op, "%s", r_strbuf_get (sb));
				r_strbuf_free (sb);
			}
			free (src);
		}
		break;
	case X86_INS_MOVBE:
		{
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				// swapping in place reads memory once
				const bool to_reg = INSOP (0).type == X86_OP_REG;
				const char *val = to_reg
					? cs_reg_name (handle, INSOP (0).reg): src;
				char *sw = byteswap_expr (val, INSOP (1).size);
				if (to_reg) {
					esilprintf (op, "%s,%s,%s,%s", src, dst, sw, dst);
				} else {
					esilprintf (op, "%s,%s", sw, dst);
				}
				free (sw);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_OR:
		// The OF and CF flags are cleared; the SF, ZF, and PF flags are
		// set according to the result. The state of the AF flag is
		// undefined.
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, "|", &bitsize);
			esilprintf (op, "%s,%s,%d,$s,sf,:=,$z,zf,:=,$p,pf,:=,0,of,:=,0,cf,:=",
					src, dst, bitsize - 1);
			free (src);
			free (dst);
		}
		break;
	case X86_INS_INC:
		// The CF flag is not affected. The OF, SF, ZF, AF, and PF flags
		// are set according to the result.
		{
			ut32 bitsize;
			src = getarg (&gop, 0, 1, "++", &bitsize);
			esilprintf (op, "%s,%d,$o,of,:=,%d,$s,sf,:=,$z,zf,:=,$p,pf,:=,3,$c,af,:=", src, bitsize - 1, bitsize - 1);
			free (src);
		}
		break;
	case X86_INS_DEC:
		// The CF flag is not affected. The OF, SF, ZF, AF, and PF flags
		// are set according to the result.
		{
			ut32 bitsize;
			src = getarg (&gop, 0, 1, "--", &bitsize);
			esilprintf (op, "%s,%d,$o,of,:=,%d,$s,sf,:=,$z,zf,:=,$p,pf,:=,4,$b,af,:=", src, bitsize - 1, bitsize - 1);
			free (src);
		}
		break;
	case X86_INS_SUB:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, "-", &bitsize);
			if (bitsize && bitsize <= 64) {
				// $b, not $c: the carry flag really represents a borrow here
				esilprintf (op, "%s,0x%"PFMT64x",-,!,%s,%s,%u,$o,^,of,:=,%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,%u,$b,cf,:=,4,$b,af,:=",
					src, (ut64)(1ULL << (bitsize - 1)), src, dst, bitsize - 1, bitsize - 1, bitsize);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_SBB:
		// dst = dst - (src + cf)
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, "-", NULL);
			if (src && dst_r && dst_w && bitsize && bitsize <= 64) {
				// borrows pushed before the write clobbers dst, popped after
				esilprintf (op, "%s,%s,==,%u,$b,cf,$z,&,|,"
					"0xf,%s,&,0xf,%s,&,==,4,$b,cf,$z,&,|,"
					"%s,0x%"PFMT64x",-,!,cf,!,&,"
					"cf,%s,+,%s,%u,$o,^,of,:=,"
					"%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,af,:=,cf,:=",
					src, dst_r, bitsize,
					src, dst_r,
					src, (ut64)1ULL << (bitsize - 1),
					src, dst_w, bitsize - 1,
					bitsize - 1);
			}
			free (src);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_LIDT:
		break;
	case X86_INS_SIDT:
		break;
	case X86_INS_RDRAND:
	case X86_INS_RDSEED:
	case X86_INS_RDMSR:
	case X86_INS_RDPMC:
	case X86_INS_RDTSC:
	case X86_INS_RDTSCP:
	case X86_INS_CRC32:
	case X86_INS_SHA1MSG1:
	case X86_INS_SHA1MSG2:
	case X86_INS_SHA1NEXTE:
	case X86_INS_SHA1RNDS4:
	case X86_INS_SHA256MSG1:
	case X86_INS_SHA256MSG2:
	case X86_INS_SHA256RNDS2:
	case X86_INS_AESDECLAST:
	case X86_INS_AESDEC:
	case X86_INS_AESENCLAST:
	case X86_INS_AESENC:
	case X86_INS_AESIMC:
	case X86_INS_AESKEYGENASSIST:
		// AES instructions
		break;
	case X86_INS_AND:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, "&", &bitsize);
			dst2 = getarg (&gop, 0, 0, NULL, NULL);
			char dst_reg64[16];
			const bool havedst = get64from32 (dst2, dst_reg64, sizeof (dst_reg64));
			if (bits == 64 && havedst) {
				// (64-bit & 32-bit) & 0xFFFF FFFF -> 64-bit, it's alright, higher bytes will be eliminated
				// (consider this is operation with 32-bit regs in 64-bit environment).
				esilprintf (op, "%s,%s,&,0xffffffff,&,%s,=,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,0,cf,:=,0,of,:=",
						src, dst_reg64, dst_reg64, bitsize - 1);
			} else {
				esilprintf (op, "%s,%s,$z,zf,:=,$p,pf,:=,%d,$s,sf,:=,0,cf,:=,0,of,:=", src, dst, bitsize - 1);
			}
			free (src);
			free (dst);
			free (dst2);
		}
		break;
	case X86_INS_ANDN:
		{
			ut32 bitsize;
			char *src1 = getarg (&gop, 1, 0, NULL, NULL);
			char *src2 = getarg (&gop, 2, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (src1 && src2 && dst && bitsize) {
				esilprintf (op, "%s,0x%"PFMT64x",%s,^,&,%s,$z,zf,:=,%u,$s,sf,:=,0,cf,:=,0,of,:=",
					src2, r_num_bitmask (bitsize), src1, dst, bitsize - 1);
			}
			free (src1);
			free (src2);
			free (dst);
		}
		break;
	case X86_INS_BLSI:
	case X86_INS_BLSMSK:
	case X86_INS_BLSR:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (src && dst && bitsize) {
				const bool isolate = insn->id == X86_INS_BLSI;
				const bool mask = insn->id == X86_INS_BLSMSK;
				esilprintf (op, "%s,!,%scf,:=,%s,%s,-,%s,%c,%s,%s,zf,:=,%u,$s,sf,:=,0,of,:=",
					src, isolate? "!,": "", isolate? src: "1", isolate? "0": src,
					src, mask? '^': '&', dst, mask? "0": "$z", bitsize - 1);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_BEXTR:
		src = getarg (&gop, 1, 0, NULL, NULL);
		src2 = getarg (&gop, 2, 0, NULL, NULL);
		dst = getarg (&gop, 0, 1, NULL, NULL);
		if (src && src2 && dst) {
			// a shift by 64 or more gives 0, so a long length keeps all bits
			esilprintf (op, "1,0xff,8,%s,>>,&,1,<<,-,0xff,%s,&,%s,>>,&,%s,$z,zf,:=,0,cf,:=,0,of,:=",
				src2, src2, src, dst);
		}
		free (src);
		free (src2);
		free (dst);
		break;
	case X86_INS_BZHI:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			char *index = getarg (&gop, 2, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (src && index && dst && (bitsize == 32 || bitsize == 64)) {
				const int sizebits = (bitsize == 64)? 6: 5;
				esilprintf (op, "%d,0xff,%s,&,>>,DUP,!,!,cf,:=,?{,%s,}{,1,0xff,%s,&,1,<<,-,%s,&,},%s,"
					"$z,zf,:=,%u,$s,sf,:=,0,of,:=",
					sizebits, index, src, index, src, dst, bitsize - 1);
			}
			free (src);
			free (index);
			free (dst);
		}
		break;
	case X86_INS_RORX:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (src && dst && (bitsize == 32 || bitsize == 64) && INSOPS > 2) {
				const ut64 count = INSOP (2).imm & (bitsize - 1);
				if (count) {
					esilprintf (op, "%"PFMT64u",%s,>>,%"PFMT64u",%s,<<,|,0x%"PFMT64x",&,%s",
						count, src, bitsize - count, src, r_num_bitmask (bitsize), dst);
				} else {
					esilprintf (op, "%s,%s", src, dst);
				}
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_ADCX:
	case X86_INS_ADOX:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, "+", NULL);
			if (src && dst_r && dst_w && bitsize && bitsize <= 64) {
				const char *flag = (insn->id == X86_INS_ADCX)? "cf": "of";
				const ut64 mask = r_num_bitmask (bitsize);
				esilprintf (op, "0x%"PFMT64x",%s,&,%s,0x%"PFMT64x",^,==,%u,$b,%s,$z,&,|,"
					"%s,%s,+,%s,%s,:=",
					mask, src, dst_r, mask, bitsize, flag, flag, src, dst_w, flag);
			}
			free (src);
			free (dst_r);
			free (dst_w);
		}
		break;
	case X86_INS_IDIV:
		{
			arg0 = getarg (&gop, 0, 0, NULL, NULL);
			arg1 = getarg (&gop, 1, 0, NULL, NULL);
			arg2 = getarg (&gop, 2, 0, NULL, NULL);
			// DONE handle signedness
			// IDIV does not change flags
			op->sign = true;
			if (!arg2 && !arg1) {
				// TODO: 64-bit idiv needs a 128-bit dividend
				if (arg0) {
					int width = INSOP(0).size;
					const char *r_quot, *r_rema;
					muldiv_regs (width, &r_quot, &r_rema);
					char *num = muldiv_dividend (width, r_quot, r_rema, true);
					zext_reg (&gop, r_quot);
					zext_reg (&gop, r_rema);
					esilprintf (op, "%d,%s,~,%s,~%%,%d,%s,~,%s,~/,%s,=,%s,=",
							width*8, arg0, num, width*8, arg0, num, r_quot, r_rema);
					free (num);
				}
			} else {
				// does this instruction even exist?
				int width = INSOP(0).size;
				esilprintf (op, "%d,%s,~,%d,%s,~,~/,%s,=", width*8, arg2, width*8, arg1, arg0);
			}
			free (arg0);
			free (arg1);
			free (arg2);
		}
		break;
	case X86_INS_DIV:
		{
			// DIV does not change flags and is unsigned
			// TODO: 64-bit div needs a 128-bit dividend, so rdx is ignored there
			int width = INSOP(0).size;
			dst = getarg (&gop, 0, 0, NULL, NULL);
			const char *r_quot, *r_rema;
			muldiv_regs (width, &r_quot, &r_rema);
			char *num = muldiv_dividend (width, r_quot, r_rema, false);
			zext_reg (&gop, r_quot);
			zext_reg (&gop, r_rema);
			esilprintf (op, "%s,%s,%%,%s,%s,/,%s,=,%s,=",
					dst, num, dst, num, r_quot, r_rema);
			free (num);
			free (dst);
		}
		break;
	case X86_INS_IMUL:
		{
			arg0 = getarg (&gop, 0, 0, NULL, NULL);
			arg1 = getarg (&gop, 1, 0, NULL, NULL);
			arg2 = getarg (&gop, 2, 0, NULL, NULL);
			op->sign = true;
			int width = INSOP(0).size;

			if (arg1) {
				char *multiplier = arg0;
				if (arg2) {
					multiplier = arg2;
				}
				zext_opnd (&gop, 0);
				if (width == 8) {
					// L* is unsigned: subtract the high-half fixup; the source is read once
					esilprintf (op, "%s,DUP,DUP,63,SWAP,>>,%s,*,SWAP,63,%s,>>,*,+,SWAP,%s,L*,%s,=,-,63,%s,>>,0,-,^,!,!,DUP,cf,:=,of,:=",
						arg1, multiplier, multiplier, multiplier, arg0, arg0);
				} else {
					esilprintf (op, "%d,%s,~,%d,%s,~,*,DUP,%s,=,%d,%s,~,-,!,!,DUP,cf,:=,of,:=",
						width*8, multiplier, width*8, arg1, arg0, width*8, arg0);
				}
			} else if (arg0) {
				const char *r_quot, *r_rema;
				muldiv_regs (width, &r_quot, &r_rema);
				zext_reg (&gop, r_quot);
				zext_reg (&gop, r_rema);
				if (width == 8) {
					// L* is unsigned, so fix the high half; the source is
					// staged in rema first, to read a memory one once
					esilprintf (op, "%s,%s,=,63,%s,>>,%s,*,63,%s,>>,%s,*,+,%s,%s,L*,%s,=,-,DUP,%s,=,63,%s,>>,0,-,^,!,!,DUP,cf,:=,of,:=",
							arg0, r_rema, r_quot, r_rema, r_rema, r_quot, r_rema, r_quot, r_quot, r_rema, r_quot);
				} else {
					esilprintf (op, "%d,%s,~,%d,%s,~,*,DUP,DUP,%s,=,%d,SWAP,>>,%s,=,%d,%s,~,-,!,!,DUP,cf,:=,of,:=",
							width*8, arg0, width*8, r_quot, r_quot, width*8, r_rema, width*8, r_quot);
				}
			}
			free (arg0);
			free (arg1);
			free (arg2);
		}
		break;
	case X86_INS_MUL:
		{
			src = getarg (&gop, 0, 0, NULL, NULL);
			if (src) {
				// mul multiplies al, not ax, at a byte width
				int width = INSOP(0).size;
				const char *r_quot, *r_rema;
				muldiv_regs (width, &r_quot, &r_rema);
				zext_reg (&gop, r_quot);
				zext_reg (&gop, r_rema);
				if (width == 8) {
					esilprintf (op, "%s,%s,L*,%s,=,DUP,%s,=,!,!,DUP,cf,:=,of,:=",
							src, r_quot, r_quot, r_rema);
				} else {
					esilprintf (op, "%s,%s,*,DUP,%s,=,%d,SWAP,>>,DUP,%s,=,!,!,DUP,cf,:=,of,:=",
							src, r_quot, r_quot, width*8, r_rema);
				}
				free (src);
			}
		}
		break;
	case X86_INS_MULX:
		{
			// Write the high half last when both destinations alias.
			ut32 bitsize;
			char *hi = getarg (&gop, 0, 1, NULL, &bitsize);
			char *lo = getarg (&gop, 1, 1, NULL, NULL);
			src = getarg (&gop, 2, 0, NULL, NULL);
			if (hi && lo && src) {
				if (bitsize == 64) {
					esilprintf (op, "%s,rdx,L*,%s,%s", src, lo, hi);
				} else if (bitsize == 32) {
					esilprintf (op, "%s,edx,*,DUP,0xffffffff,&,%s,32,SWAP,>>,%s", src, lo, hi);
				}
			}
			free (hi);
			free (lo);
			free (src);
		}
		break;

	case X86_INS_NEG:
		{
			ut32 bitsize;
			src = getarg (&gop, 0, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, &bitsize);
			if (bitsize && bitsize <= 64) {
				const ut64 mask = r_num_bitmask (bitsize);
				const ut64 intmin = 1ULL << (bitsize - 1);
				// only INT_MIN overflows on negation; pf comes from the parity term
				esilprintf (op, "%s,!,!,cf,:=,0xf,%s,&,!,!,af,:=,%s,0x%"PFMT64x",^,1,+,%s,$z,zf,:=,%s,0x%"PFMT64x",^,!,of,:=,%d,$s,sf,:=,$p,pf,:=",
					src, src, src, mask, dst, src, intmin, bitsize - 1);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_NOT:
		{
			dst = getarg (&gop, 0, 1, "^", NULL);
			esilprintf (op, "-1,%s", dst);
			R_FREE (dst);
		}
		break;
	case X86_INS_PACKSSDW:
	case X86_INS_PACKSSWB:
	case X86_INS_PACKUSWB:
		break;
	case X86_INS_XCHG:
		{
			dst = getarg (&gop, 0, 0, NULL, NULL);
			src = getarg (&gop, 1, 0, NULL, NULL);
			zext_opnd (&gop, 0);
			zext_opnd (&gop, 1);
			if (!strcmp (src, dst)) {
				esilprintf (op, ",");
			} else if (INSOP(0).type == X86_OP_MEM) {
				dst2 = getarg (&gop, 0, 1, NULL, NULL);
				// the address may use src, so write it last
				esilprintf (op, "%s,%s,%s,%s,=", dst, src, dst2, src);
				free (dst2);
			} else {
				esilprintf (op,
					"%s,%s,^,%s,=,"
					"%s,%s,^,%s,=,"
					"%s,%s,^,%s,=",
					dst, src, src,  // x = x ^ y
					src, dst, dst,  // y = y ^ x
					dst, src, src); // x = x ^ y
				//esilprintf (op, "%s,%s,%s,=,%s", src, dst, src, dst);
			}
			R_FREE (dst);
			R_FREE (src);
		}
		break;
	case X86_INS_CMPXCHG16B:
	case X86_INS_CMPXCHG8B:
		// Compare-exchange an implicit register pair against memory:
		//   if (mem == acc_hi:acc_lo) { zf = 1; mem = store_hi:store_lo; }
		//   else                      { zf = 0; acc_hi:acc_lo = mem; }
		// The opcode decides the size. 8B always exchanges 8 bytes as
		// two 4-byte halves in EDX:EAX and ECX:EBX; 16B (64-bit only)
		// exchanges 16 bytes as 8-byte halves in RDX:RAX and RCX:RBX.
		// Intel leaves OF/SF/AF/CF/PF undefined, so only zf modelled.
		{
			const bool is16 = insn->id == X86_INS_CMPXCHG16B;
			const bool pack = !is16 && bits == 64; // packed-parent reads
			const int hw = is16 ? 8 : 4; // half width in bytes, high offset too
			// the compared pair: rdx:rax or its low halves edx:eax
			const char *acc_lo = is16 ? "rax" : "eax";
			const char *acc_hi = is16 ? "rdx" : "edx";
			// the exchange source: rcx:rbx or its low halves ecx:ebx
			const char *store_lo = is16 ? "rbx" : "ebx";
			const char *store_hi = is16 ? "rcx" : "ecx";
			// where a failed compare loads the pair: 8B goes through
			// the 64-bit names, clearing their upper halves
			const char *load_lo = pack ? "rax" : acc_lo;
			const char *load_hi = pack ? "rdx" : acc_hi;
			// esil expression per accumulator half, masked when packed
			char cmp_lo[32], cmp_hi[32];
			if (pack) {
				snprintf (cmp_lo, sizeof (cmp_lo), "0xffffffff,%s,&", acc_lo);
				snprintf (cmp_hi, sizeof (cmp_hi), "0xffffffff,%s,&", acc_hi);
			} else {
				snprintf (cmp_lo, sizeof (cmp_lo), "%s", acc_lo);
				snprintf (cmp_hi, sizeof (cmp_hi), "%s", acc_hi);
			}
			dst = getarg (&gop, 0, 2, NULL, NULL); // address expr
			if (dst) {
				esilprintf (op,
					"%s,[%d],%s,%d,+,[%d]," // push mem lo, then hi
					"%s,[%d],%s,^,%s,%d,+,[%d],%s,^,|," // xor halves, or
					"0,==,$z,zf,:=," // zf = differences == 0
					"zf,?{,%s,%s,=[%d],%s,%s,%d,+,=[%d],}," // store pair
					"zf,!,?{,%s,=,%s,=,}", // pop into the accumulator
					dst, hw, dst, hw, hw,
					dst, hw, cmp_lo, dst, hw, hw, cmp_hi,
					store_lo, dst, hw, store_hi, dst, hw, hw,
					load_hi, load_lo);
				free (dst);
				// extensions are explicit above; no zext tail
				gop.zext[0] = 0;
			}
		}
		break;
	case X86_INS_CMPXCHG: /* compare acc with dst; equal: dst = src, else: acc = dst */
		{
			ut32 bitsize = 0;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst_r && dst_w && bitsize && bitsize <= 64) {
				const char *acc, *dummy;
				muldiv_regs (bitsize / 8, &acc, &dummy);
				// esil sub-register reads pack the parent and writes
				// leave its top stale: mask the reads, write through
				// the 64-bit name, and only touch the changed register
				const bool pack = bits == 64 && bitsize == 32;
				char *acc_cmp = pack
					? r_str_newf ("0xffffffff,%s,&", acc)
					: r_str_newf ("%s", acc);
				char *dst_cmp = pack
					? r_str_newf ("0xffffffff,%s,&", dst_r)
					: r_str_newf ("%s", dst_r);
				char *store = NULL; // success: dst = src
				char *reload = NULL; // failure: acc = dst
				if (pack && INSOP (0).type == X86_OP_REG) {
					char r64[16];
					const char *regname = cs_reg_name (handle, INSOP (0).reg);
					if (regname && get64from32 (regname, r64, sizeof (r64))) {
						store = r_str_newf ("0xffffffff,%s,&,%s,=", src, r64);
					}
				}
				if (!store) {
					store = r_str_newf ("%s,%s", src, dst_w);
				}
				if (pack) {
					reload = r_str_newf ("0xffffffff,%s,&,rax,=", dst_r);
				} else {
					reload = r_str_newf ("%s,%s,=", dst_r, acc);
				}
				// flags as if acc - dst was subtracted; the cmp tail
				// computes second minus first, so dst goes first
				if (acc_cmp && dst_cmp && store && reload) {
					esilprintf (op,
						"%s,%s,==,$z,zf,:=,%u,$b,cf,:=,$p,pf,:=,%u,$s,sf,:=,"
						"%s,0x%"PFMT64x",-,!,%u,$o,^,of,:=,4,$b,af,:=,"
						"zf,?{,%s,},zf,!,?{,%s,}",
						dst_cmp, acc_cmp, bitsize, bitsize - 1, dst_cmp,
						(ut64)(1ULL << (bitsize - 1)), bitsize - 1,
						store, reload);
				}
				free (acc_cmp);
				free (dst_cmp);
				free (store);
				free (reload);
				free (src);
				R_FREE (dst_r);
				R_FREE (dst_w);
				// no zext tail: it would clobber the branch not taken
				gop.zext[0] = 0;
			}
		}
		break;
	case X86_INS_XADD: /* xchg + add */
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 0, NULL, NULL);
			dst2 = getarg (&gop, 0, 1, NULL, &bitsize);
			zext_opnd (&gop, 1);
			char *fl = add_flags (bitsize);
			// the sum is staged, so xadd r,r doubles r instead of zeroing it
			if (INSOP (0).type == X86_OP_MEM) {
				// src may address dst, so the store goes before it
				esilprintf (op, "%s,DUP,%s,+,%s,%s,%s,=", dst, src, dst2, fl, src);
			} else {
				esilprintf (op, "%s,DUP,%s,+,SWAP,%s,=,%s,%s", dst, src, src, dst2, fl);
			}
			free (fl);
			free (src);
			free (dst);
			free (dst2);
		}
		break;
	case X86_INS_FADD:
#if CS_API_MAJOR > 4
	case X86_INS_PFADD:
#endif
		{
			ut32 bitsize;
			bool is_faddp = !strcmp (insn->mnemonic, "faddp");
			if (is_faddp) {
				if (INSOPS > 0) {
					dst = getarg (&gop, 0, 0, NULL, NULL);
					if (dst) {
						esilprintf (op,
							"st0,%s,F+,%s,=,"
							"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
							"st5,st4,=,st6,st5,=,st7,st6,=", dst, dst);
					}
					free (dst);
				} else {
					esilprintf (op,
						"st0,st1,F+,st1,=,"
						"st1,st0,=,st2,st1,=,st3,st2,=,st4,st3,=,"
						"st5,st4,=,st6,st5,=,st7,st6,=");
				}
			} else if (INSOPS == 0) {
				esilprintf (op, "st1,st0,F+,st0,=");
			} else if (INSOP(0).type == X86_OP_MEM) {
				src = getarg (&gop, 0, 0, NULL, &bitsize);
				if (src) {
					esilprintf (op, "%u,%s,F2D,st0,F+,st0,=", bitsize, src);
				}
				free (src);
			} else if (INSOPS > 1) {
				src = getarg (&gop, 1, 0, NULL, NULL);
				dst = getarg (&gop, 0, 0, NULL, NULL);
				if (src && dst) {
					esilprintf (op, "%s,%s,F+,%s,=", src, dst, dst);
				}
				free (src);
				free (dst);
			} else {
				src = getarg (&gop, 0, 0, NULL, NULL);
				if (src) {
					esilprintf (op, "%s,st0,F+,st0,=", src);
				}
				free (src);
			}
		}
		break;
	case X86_INS_ADDPS:
	case X86_INS_ADDSS:
	case X86_INS_ADDSUBPS:
	case X86_INS_SUBPS:
	case X86_INS_SUBSS:
	case X86_INS_MULPS:
	case X86_INS_MULSS:
	case X86_INS_DIVPS:
	case X86_INS_DIVSS:
		{
			char operator = '+';
			switch (insn->id) {
			case X86_INS_SUBSS:
			case X86_INS_SUBPS:
				operator = '-';
				break;
			case X86_INS_MULSS:
			case X86_INS_MULPS:
				operator = '*';
				break;
			case X86_INS_DIVSS:
			case X86_INS_DIVPS:
				operator = '/';
				break;
			case X86_INS_ADDSUBPS:
			case X86_INS_ADDSS:
			case X86_INS_ADDPS:
			default:
				operator = '+';
				break;
			}
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 0, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "32,32,%s,F2D,32,%s,F2D,F%c,D2F,%s,=",
					src, dst, operator, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_ADDSUBPD:
	case X86_INS_ADDSD:
	case X86_INS_ADDPD:
	case X86_INS_SUBSD:
	case X86_INS_SUBPD:
	case X86_INS_MULSD:
	case X86_INS_MULPD:
	case X86_INS_DIVSD:
	case X86_INS_DIVPD:
		{
			char operator = '+';
			switch (insn->id) {
				case X86_INS_SUBSD:
				case X86_INS_SUBPD:
					operator = '-';
					break;
				case X86_INS_MULSD:
				case X86_INS_MULPD:
					operator = '*';
					break;
				case X86_INS_DIVSD:
				case X86_INS_DIVPD:
					operator = '/';
					break;
				case X86_INS_ADDSUBPD:
				case X86_INS_ADDSD:
				case X86_INS_ADDPD:
				default:
					operator = '+';
					break;
			}
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 0, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "%s,%s,F%c,%s,=", src, dst, operator, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_RCPSS:
	case X86_INS_RCPPS:
		{
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "32,32,%s,F2D,1,I2D,F/,D2F,%s", src, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_SQRTSS:
	case X86_INS_SQRTPS:
		{
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "32,32,%s,F2D,SQRT,D2F,%s", src, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_RSQRTSS:
	case X86_INS_RSQRTPS:
		{
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "32,32,%s,F2D,SQRT,1,I2D,F/,D2F,%s", src, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_SQRTSD:
	case X86_INS_SQRTPD:
		{
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, NULL, NULL);
			if (src && dst) {
				esilprintf (op, "%s,SQRT,%s", src, dst);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_ADD:
		// The OF, SF, ZF, AF, CF, and PF flags are set according to the
		// result.
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst = getarg (&gop, 0, 1, "+", &bitsize);
			if (src && dst) {
				char *fl = add_flags (bitsize);
				esilprintf (op, "%s,%s,%s", src, dst, fl);
				free (fl);
			}
			free (src);
			free (dst);
		}
		break;
	case X86_INS_ADC:
		{
			ut32 bitsize;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, &bitsize);
			dst_w = getarg (&gop, 0, 1, "+", NULL);
			if (src && dst_r && dst_w && bitsize && bitsize <= 64) {
				const ut64 mask = r_num_bitmask (bitsize);
				const ut64 smax = r_num_bitmask (bitsize - 1);
				// cf/af are stacked before the write: src+cf can wrap and lose them
				esilprintf (op, "0x%"PFMT64x",%s,&,%s,0x%"PFMT64x",^,==,%u,$b,cf,$z,&,|,"
					"0xf,%s,&,0xf,%s,&,0xf,^,==,4,$b,cf,$z,&,|,"
					"%s,0x%"PFMT64x",-,!,cf,&,cf,%s,+,%s,%u,$o,^,of,:=,"
					"%u,$s,sf,:=,$z,zf,:=,$p,pf,:=,af,:=,cf,:=",
					mask, src, dst_r, mask, bitsize, src, dst_r,
					src, smax, src, dst_w, bitsize - 1, bitsize - 1);
			}
			free (src);
			free (dst_r);
			free (dst_w);
		}
		break;
		/* Direction flag */
	case X86_INS_CLD:
		esilprintf (op, "0,df,:=");
		break;
	case X86_INS_STD:
		esilprintf (op, "1,df,:=");
		break;
	case X86_INS_CVTSS2SI:
	case X86_INS_CVTSD2SI:
	case X86_INS_CVTSD2SS:
	case X86_INS_CVTSS2SD:
	case X86_INS_CVTSI2SS:
	case X86_INS_CVTSI2SD:
	case X86_INS_CVTPS2PI:
	case X86_INS_CVTPD2PI:
	case X86_INS_CVTPD2PS:
	case X86_INS_CVTPS2PD:
	case X86_INS_CVTPI2PS:
	case X86_INS_CVTPI2PD:
	{
		src = getarg (&gop, 1, 0, NULL, NULL);
		dst = getarg (&gop, 0, 1, NULL, NULL);

		switch (insn->id) {
		case X86_INS_CVTSS2SI:
		case X86_INS_CVTPS2PI:
			esilprintf (op, "32,%s,F2D,D2I,%s", src, dst);
			break;
		case X86_INS_CVTSD2SI:
		case X86_INS_CVTPD2PI:
			esilprintf (op, "%s,D2I,%s", src, dst);
			break;
		case X86_INS_CVTSD2SS:
		case X86_INS_CVTPD2PS:
			esilprintf (op, "32,%s,D2F,%s", src, dst);
			break;
		case X86_INS_CVTSS2SD:
		case X86_INS_CVTPS2PD:
			esilprintf (op, "32,%s,F2D,%s", src, dst);
			break;
		case X86_INS_CVTSI2SS:
		case X86_INS_CVTPI2PS:
			esilprintf (op, "32,%s,I2D,D2F,%s", src, dst);
			break;
		case X86_INS_CVTPI2PD:
		case X86_INS_CVTSI2SD:
		default:
			esilprintf (op, "%s,I2D,%s", src, dst);
			break;
		}
		free (src);
		free (dst);
		break;
	}
	case X86_INS_BT:
	case X86_INS_BTC:
	case X86_INS_BTR:
	case X86_INS_BTS:
		if (INSOP(0).type == X86_OP_MEM && INSOP(1).type == X86_OP_REG) {
			int width = INSOP(0).size;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 2 /* use the address without loading */, NULL, NULL);
			esilprintf (op, "0,cf,:=,%d,%s,%%,1,<<,%d,%s,/,%s,+,[%d],&,?{,1,cf,:=,}",
					width * 8, src, width * 8, src, dst_r, width);
			switch (insn->id) {
			case X86_INS_BTS:
			case X86_INS_BTC:
				r_strbuf_appendf (&op->esil, ",%d,%s,%%,1,<<,%d,%s,/,%s,+,%c=[%d]",
						width * 8, src, width * 8, src, dst_r,
						(insn->id == X86_INS_BTS)?'|':'^', width);
				break;
			case X86_INS_BTR:
				dst_w = getarg (&gop, 0, 1, "&", NULL);
				r_strbuf_appendf (&op->esil, ",%d,%s,%%,1,<<,-1,^,%d,%s,/,%s,+,&=[%d]",
						width * 8, src, width * 8, src, dst_r, width);
				free (dst_w);
				break;
			}
			free (src);
			free (dst_r);
		} else {
			int width = INSOP(0).size;
			src = getarg (&gop, 1, 0, NULL, NULL);
			dst_r = getarg (&gop, 0, 0, NULL, NULL);
			dst_w = NULL;
			esilprintf (op, "0,cf,:=,%d,%s,%%,1,<<,%s,&,?{,1,cf,:=,}",
					width * 8, src, dst_r);
			switch (insn->id) {
			case X86_INS_BTS:
			case X86_INS_BTC:
				dst_w = getarg (&gop, 0, 1, (insn->id == X86_INS_BTS)?"|":"^", NULL);
				r_strbuf_appendf (&op->esil, ",%d,%s,%%,1,<<,%s", width * 8, src, dst_w);
				free (dst_w);
				break;
			case X86_INS_BTR:
				dst_w = getarg (&gop, 0, 1, "&", NULL);
				r_strbuf_appendf (&op->esil, ",%d,%s,%%,1,<<,-1,^,%s", width * 8, src, dst_w);
				free (dst_w);
				break;
			}
			free (src);
			free (dst_r);
		}
		break;
	}

	// AMD K8 optimization lead some compilation to emit REPZ RET which should be treated as RET
	if (op->prefix & R_ANAL_OP_PREFIX_REP && op->type != R_ANAL_OP_TYPE_RET) {
		r_strbuf_prepend (&op->esil, ",!,?{,BREAK,},");
		r_strbuf_prepend (&op->esil, counter);
		if (repe) {
			r_strbuf_appendf (&op->esil, ",%s,--=,zf,!,?{,BREAK,},0,GOTO", counter);
		} else {
			r_strbuf_appendf (&op->esil, ",%s,--=,0,GOTO", counter);
		}
	}
	// Intel MPX changes the REPNE prefix to mean BND for jmps, etc
	// its barely used anymore so the best thing to do is ignore
	if (op->prefix & R_ANAL_OP_PREFIX_REPNE && (repe || op->type == R_ANAL_OP_TYPE_MOV || op->type == R_ANAL_OP_TYPE_STORE)) {
		r_strbuf_prepend (&op->esil, ",!,?{,BREAK,},");
		r_strbuf_prepend (&op->esil, counter);
		r_strbuf_appendf (&op->esil, ",%s,--=,zf,?{,BREAK,},0,GOTO", counter);
	}
	if (R_STR_ISNOTEMPTY (gop.zext) && r_strbuf_length (&op->esil) > 0) {
		// after the flag assignments, so this doesnt disturb the comparison state
		r_strbuf_append (&op->esil, gop.zext);
	}
}

static void set_operand(RAnalValue *val, csh handle, const cs_x86_op *operand) {
	if (!val) {
		return;
	}
	switch (operand->type) {
	case X86_OP_MEM:
		val->type = R_ANAL_VAL_MEM;
		val->mul = operand->mem.scale;
		val->delta = operand->mem.disp;
		val->memref = operand->size;
		val->seg = cs_reg_name (handle, operand->mem.segment);
		val->reg = cs_reg_name (handle, operand->mem.base);
		val->regdelta = cs_reg_name (handle, operand->mem.index);
		break;
	case X86_OP_REG:
		val->reg = cs_reg_name (handle, operand->reg);
		break;
	case X86_OP_IMM:
		val->type = R_ANAL_VAL_IMM;
		val->imm = operand->imm;
		break;
	default:
		break;
	}
}

static RList *reg_access(csh handle, cs_insn *insn, int mode) {
	// Implicit stack accesses use the stack address width even for 16-bit pushes.
	if (mode != CS_MODE_32) {
		const x86_reg sp = mode == CS_MODE_64? X86_REG_RSP: X86_REG_SP;
		cs_detail *detail = insn->detail;
		int i;
		for (i = 0; i < detail->regs_read_count; i++) {
			if (detail->regs_read[i] == X86_REG_ESP) {
				detail->regs_read[i] = sp;
			}
		}
		for (i = 0; i < detail->regs_write_count; i++) {
			if (detail->regs_write[i] == X86_REG_ESP) {
				detail->regs_write[i] = sp;
			}
		}
	}
	return r2cs_reg_access (handle, insn);
}

static void set_access_info(RArchSession *as, RAnalOp *op, csh handle, cs_insn *insn, int mode) {
	int i;
	int regsz = mode == CS_MODE_64? 8: mode == CS_MODE_16? 2: 4;
	const x86_reg sp = mode == CS_MODE_64? X86_REG_RSP: mode == CS_MODE_16? X86_REG_SP: X86_REG_ESP;
	const x86_reg pc = mode == CS_MODE_64? X86_REG_RIP: mode == CS_MODE_16? X86_REG_IP: X86_REG_EIP;
	if (mode != CS_MODE_64 && insn->detail->x86.prefix[2] == X86_PREFIX_OPSIZE) {
		regsz = regsz == 2? 4: 2;
	}
	RList *ret = reg_access (handle, insn, mode);
	if (!ret) {
		ret = r_list_newf ((RListFree)r_anal_value_free);
	}
	r_list_prepend (ret, newvalue (R_ANAL_VAL_REG, R_PERM_W, cs_reg_name (handle, pc), 0, 0));
	switch (insn->id) {
	case X86_INS_PUSH:
		{
			const int size = stack_slot_size (insn, as->config->bits);
			r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -size, size));
		}
		break;
	case X86_INS_PUSHAW:
		// AX, CX, DX, BX, SP, BP, SI, DI
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -16, 16));
		break;
	case X86_INS_PUSHAL:
		// EAX, ECX, EDX, EBX, EBP, ESP, EBP, ESI, EDI
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -32, 32));
		break;
	case X86_INS_PUSHF:
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -2, 2));
		break;
	case X86_INS_PUSHFD:
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -4, 4));
		break;
	case X86_INS_PUSHFQ:
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -8, 8));
		break;
	case X86_INS_RET:
	case X86_INS_RETF:
	case X86_INS_RETFQ:
		x86_ret_access (ret, as->config->bits, stack_slot_size (insn, as->config->bits), insn->id != X86_INS_RET);
		break;
	case X86_INS_IRET:
	case X86_INS_IRETD:
	case X86_INS_IRETQ:
		x86_iret_access (ret, as->config->bits, stack_slot_size (insn, as->config->bits));
		break;
	case X86_INS_CALL:
	case X86_INS_LCALL:
		if (insn->id == X86_INS_LCALL) {
			regsz = 2 * stack_slot_size (insn, as->config->bits); // far calls push both the code segment and return offset
		}
		r_list_append (ret, newvalue (R_ANAL_VAL_MEM, R_PERM_W, cs_reg_name (handle, sp), -regsz, regsz));
		break;
	default:
		break;
	}

	for (i = 0; i < INSOPS; i++) {
		const cs_x86_op *operand = &INSOP (i);
		if (operand->type != X86_OP_MEM) {
			continue;
		}
		RAnalValue *val = r_anal_value_new ();
		if (!val) {
			continue;
		}
		set_operand (val, handle, operand);
		val->access = ((operand->access & CS_AC_READ)? R_PERM_R: 0)
			| ((operand->access & CS_AC_WRITE)? R_PERM_W: 0);
		if (is_ip_relative (operand->mem.base)) {
			val->delta += insn->size;
		}
		r_list_append (ret, val);
	}
	op->access = ret;
}

static bool is_stackrel_memref(const cs_x86_op *operand) {
	const x86_reg base = operand->type == X86_OP_MEM? operand->mem.base: X86_REG_INVALID;
	return base == X86_REG_RSP || base == X86_REG_ESP || base == X86_REG_RBP || base == X86_REG_EBP;
}

// Capstone marks the memory operand of most x87 stores as read, so go by the instruction
static bool load_store_writes_mem(cs_insn *insn) {
	switch (insn->id) {
	case X86_INS_FST:
	case X86_INS_FSTP:
	case X86_INS_FIST:
	case X86_INS_FISTP:
	case X86_INS_FISTTP:
	case X86_INS_FBSTP:
	case X86_INS_FNSTCW:
	case X86_INS_FNSTSW:
	case X86_INS_FNSTENV:
	case X86_INS_FNSAVE:
	case X86_INS_FXSAVE:
	case X86_INS_FXSAVE64:
	case X86_INS_STOSB:
	case X86_INS_STOSW:
	case X86_INS_STOSD:
	case X86_INS_STOSQ:
	case X86_INS_SIDT:
		return true;
	default:
		return false;
	}
}

// the sign extensions name no operand: list the accumulator they read and the register they write
static bool fill_sign_extend_vals(RAnalOp *op, csh handle, cs_insn *insn) {
	x86_reg src, dst;
	switch (insn->id) {
	case X86_INS_CBW:
		src = X86_REG_AL;
		dst = X86_REG_AX;
		break;
	case X86_INS_CWDE:
		src = X86_REG_AX;
		dst = X86_REG_EAX;
		break;
	case X86_INS_CDQE:
		src = X86_REG_EAX;
		dst = X86_REG_RAX;
		break;
	case X86_INS_CWD:
		src = X86_REG_AX;
		dst = X86_REG_DX;
		break;
	case X86_INS_CDQ:
		src = X86_REG_EAX;
		dst = X86_REG_EDX;
		break;
	case X86_INS_CQO:
		src = X86_REG_RAX;
		dst = X86_REG_RDX;
		break;
	default:
		return false;
	}
	if (dst == X86_REG_DX || dst == X86_REG_EDX || dst == X86_REG_RDX) {
		// The high half is the accumulator shifted right by its width minus one.
		op->type2 = R_ANAL_OP_TYPE_SAR;
	}
	RAnalValue *val = RVecRArchValue_emplace_back (&op->srcs);
	val->type = R_ANAL_VAL_REG;
	val->reg = cs_reg_name (handle, src);
	val->access = R_PERM_R;
	val = RVecRArchValue_emplace_back (&op->dsts);
	val->type = R_ANAL_VAL_REG;
	val->reg = cs_reg_name (handle, dst);
	val->access = R_PERM_W;
	return true;
}

static void op_fillval(RArchSession *a, RAnalOp *op, csh handle, cs_insn *insn, int mode) {
	int i;
	set_access_info (a, op, handle, insn, mode);
	if (fill_sign_extend_vals (op, handle, insn) || !INSOPS) {
		return;
	}
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_CMP:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_CMOV:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SAL:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_ROR:
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_XCHG:
	case R_ANAL_OP_TYPE_POP:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_ACMP:
	case R_ANAL_OP_TYPE_CAST:
		for (i = 0; i < INSOPS && i < 4; i++) {
			RVecRArchValue *side = i? &op->srcs: &op->dsts;
			set_operand (RVecRArchValue_emplace_back (side), handle, &INSOP (i));
		}
		break;
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_MUL:
		// Record only stack operands for variable recovery.
		for (i = 0; i < INSOPS; i++) {
			if (is_stackrel_memref (&INSOP (i))) {
				set_operand (RVecRArchValue_emplace_back (&op->srcs), handle, &INSOP (i));
				break;
			}
		}
		break;
	case R_ANAL_OP_TYPE_UPUSH:
		if ((op->type & R_ANAL_OP_TYPE_REG) || is_stackrel_memref (&INSOP (0))) {
			set_operand (RVecRArchValue_emplace_back (&op->srcs), handle, &INSOP (0));
		}
		break;
	case R_ANAL_OP_TYPE_LOAD:
	case R_ANAL_OP_TYPE_STORE:
		if (is_stackrel_memref (&INSOP (0))) {
			RVecRArchValue *side = load_store_writes_mem (insn)? &op->dsts: &op->srcs;
			set_operand (RVecRArchValue_emplace_back (side), handle, &INSOP (0));
		}
		break;
	default:
		break;
	}
}

// Helper to find immediate operand regardless of position (handles AT&T operand order)
static int find_immop(cs_insn *insn) {
	int i;
	for (i = 0; i < INSOPS; i++) {
		if (INSOP (i).type == X86_OP_IMM) {
			return i;
		}
	}
	return -1;
}

static void disp2ptr(RAnalOp *op, cs_insn *insn, int opidx) {
	const st64 disp = INSOP (opidx).mem.disp;
	const st64 threshold = (INSOP (opidx).mem.base == X86_REG_INVALID)? 0x1000: 0x10000;
	if (disp >= threshold) {
		op->ptr = (ut64)disp;
		op->disp = UT64_MAX;
	}
}

static void op0_memimmhandle(RAnalOp *op, cs_insn *insn, ut64 addr, int regsz) {
	op->ptr = UT64_MAX;
	switch (INSOP (0).type) {
	case X86_OP_MEM:
		op->cycles = CYCLE_MEM;
		// keep the real displacement for rip math; op->disp uses UT64_MAX as the no-disp sentinel
		const st64 disp = INSOP (0).mem.disp;
		op->disp = disp? (ut64)disp: UT64_MAX;
		op->refptr = INSOP (0).size;
		if (is_ip_relative (INSOP (0).mem.base)) {
			op->ptr = ip_relative_addr (addr + insn->size, &INSOP (0));
		} else if (INSOP (0).mem.base == X86_REG_RBP || INSOP (0).mem.base == X86_REG_EBP) {
			op->type |= R_ANAL_OP_TYPE_REG;
			op->stackop = R_ANAL_STACK_SET;
			op->stackptr = regsz;
		} else if (INSOP (0).mem.segment == X86_REG_INVALID && INSOP (0).mem.base == X86_REG_INVALID
			   && INSOP (0).mem.index == X86_REG_INVALID && INSOP (0).mem.scale == 1) { // [<addr>]
			op->ptr = op->disp;
			if (op->ptr < 0x1000) {
				op->ptr = UT64_MAX;
			}
		} else {
			disp2ptr (op, insn, 0);
		}
		break;
	case X86_OP_REG:
		break;
	default:
		break;
	}
	// Set val from immediate operand if present (handles AT&T operand order)
	int immop = find_immop (insn);
	if (immop >= 0) {
		op->val = INSOP (immop).imm;
	}
}

// Helper to find register operand regardless of position (handles AT&T operand order)
static int find_regop(cs_insn *insn) {
	int i;
	for (i = 0; i < INSOPS; i++) {
		if (INSOP (i).type == X86_OP_REG) {
			return i;
		}
	}
	return -1;
}

static void op1_memimmhandle(RAnalOp *op, cs_insn *insn, ut64 addr, int regsz) {
	if (op->refptr < 1 || op->ptr == UT64_MAX) {
		switch (INSOP (1).type) {
		case X86_OP_MEM:
			op->disp = INSOP (1).mem.disp;
			op->refptr = INSOP (1).size;
			if (is_ip_relative (INSOP (1).mem.base)) {
				op->ptr = ip_relative_addr (addr + insn->size, &INSOP (1));
			} else if (INSOP (1).mem.base == X86_REG_RBP || INSOP (1).mem.base == X86_REG_EBP) {
				op->stackop = R_ANAL_STACK_GET;
				op->stackptr = regsz;
			} else if (INSOP (1).mem.segment == X86_REG_INVALID && INSOP (1).mem.base == X86_REG_INVALID
					&& INSOP (1).mem.index == X86_REG_INVALID && INSOP (1).mem.scale == 1) { // [<addr>]
				op->ptr = op->disp;
			} else {
				disp2ptr (op, insn, 1);
			}
			break;
		case X86_OP_IMM:
			if ((INSOP (1).imm > 10) &&
				(INSOP (0).reg != X86_REG_RSP) && (INSOP (0).reg != X86_REG_ESP)) {
				op->ptr = INSOP (1).imm;
			}
			break;
		default:
			break;
		}
	}
	// Handle AT&T mode: if ptr not set and there's an immediate operand, use it
	if (op->ptr == UT64_MAX) {
		int immop = find_immop (insn);
		int regop = find_regop (insn);
		if (immop >= 0 && INSOP (immop).imm > 10) {
			bool is_stack_reg = false;
			if (regop >= 0) {
				x86_reg reg = INSOP (regop).reg;
				is_stack_reg = (reg == X86_REG_RSP || reg == X86_REG_ESP);
			}
			if (!is_stack_reg) {
				op->ptr = INSOP (immop).imm;
			}
		}
	}
}

static void op_stackidx(RAnalOp *op, cs_insn *insn, bool minus) {
	if (INSOP (0).type == X86_OP_REG && INSOP (1).type == X86_OP_IMM) {
		if (INSOP (0).reg == X86_REG_RSP || INSOP (0).reg == X86_REG_ESP) {
			op->stackop = R_ANAL_STACK_INC;
			if (minus) {
				op->stackptr = -INSOP (1).imm;
			} else {
				op->stackptr = INSOP (1).imm;
			}
		}
	}
}

static void set_opdir(RAnalOp *op, cs_insn *insn) {
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_MOV:
		switch (INSOP (0).type) {
		case X86_OP_MEM:
			op->direction = R_ANAL_OP_DIR_WRITE;
			break;
		case X86_OP_REG:
			if (INSOPS > 1 && ISMEM (INSOPS - 1)) {
				op->direction = R_ANAL_OP_DIR_READ;
			}
			break;
		default:
			break;
		}
		break;
	case R_ANAL_OP_TYPE_LOAD:
	case R_ANAL_OP_TYPE_STORE:
		if (INSOPS > 0 && ISMEM (0)) {
			op->direction = load_store_writes_mem (insn)? R_ANAL_OP_DIR_WRITE: R_ANAL_OP_DIR_READ;
		}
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

static void inscmp(RAnalOp *op, ut64 addr, cs_insn *insn, int regsz) {
	switch (INSOP(0).type) {
	case X86_OP_MEM:
		op->disp = INSOP(0).mem.disp;
		op->refptr = INSOP(0).size;
		if (is_ip_relative (INSOP (0).mem.base)) {
			op->ptr = ip_relative_addr (addr + insn->size, &INSOP (0));
		} else if (INSOP(0).mem.base == X86_REG_RBP || INSOP(0).mem.base == X86_REG_EBP) {
			op->stackop = R_ANAL_STACK_SET;
			op->stackptr = regsz;
			op->type |= R_ANAL_OP_TYPE_REG;
		} else if (INSOP(0).mem.segment == X86_REG_INVALID && INSOP(0).mem.base == X86_REG_INVALID
				&& INSOP(0).mem.index == X86_REG_INVALID && INSOP(0).mem.scale == 1) { // [<addr>]
			op->ptr = op->disp;
		}
		if (INSOP(1).type == X86_OP_IMM) {
			op->val = INSOP(1).imm;
		}
		break;
	default:
		switch (INSOP(1).type) {
		case X86_OP_MEM:
			op->disp = INSOP(1).mem.disp;
			op->refptr = INSOP(1).size;
			if (is_ip_relative (INSOP (1).mem.base)) {
				op->ptr = ip_relative_addr (addr + insn->size, &INSOP (1));
			} else if (INSOP(1).mem.base == X86_REG_RBP || INSOP(1).mem.base == X86_REG_EBP) {
				op->type |= R_ANAL_OP_TYPE_REG;
				op->stackop = R_ANAL_STACK_SET;
				op->stackptr = regsz;
			} else if (INSOP(1).mem.segment == X86_REG_INVALID
					&& INSOP(1).mem.base == X86_REG_INVALID
					&& INSOP(1).mem.index == X86_REG_INVALID
					&& INSOP(1).mem.scale == 1) { // [<addr>]
				op->ptr = op->disp;
			}
			if (INSOP(0).type == X86_OP_IMM) {
				op->val = INSOP(0).imm;
			}
			break;
		case X86_OP_IMM:
			op->val = op->ptr = INSOP(1).imm;
			break;
		default:
			break;
		}
		break;
	}
}

static void anop(RArchSession *a, RAnalOp *op, ut64 addr, const ut8 *buf, int len, csh *handle, cs_insn *insn) {
	int bits = a->config->bits;
	struct Getarg gop = {
		.handle = *handle,
		.insn = insn,
		.bits = a->config->bits
	};
	int regsz = 4;
	switch (bits) {
	case 64: regsz = 8; break;
	case 16: regsz = 2; break;
	default: regsz = 4; break; // 32
	}
	switch (insn->id) {
	case X86_INS_FNOP:
		op->family = R_ANAL_OP_FAMILY_FPU;
		/* fallthru */
	case X86_INS_NOP:
	case X86_INS_PAUSE:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case X86_INS_HLT:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	case X86_INS_VPINSRQ:
	case X86_INS_VPINSRD:
	case X86_INS_VPINSRW:
	case X86_INS_VPINSRB:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case X86_INS_FBLD:
	case X86_INS_FBSTP:
	case X86_INS_FINCSTP:
	case X86_INS_FNSTCW:
	case X86_INS_FNSTSW:
	case X86_INS_FRSTOR:
	case X86_INS_FNSAVE:
	case X86_INS_FNSTENV:
	case X86_INS_FXSAVE:
	case X86_INS_FXSAVE64:
	case X86_INS_FISTTP:
		op->sign = insn->id == X86_INS_FISTTP;
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthu */
	case X86_INS_FCOMPP:
	case X86_INS_FDECSTP:
	case X86_INS_FEMMS:
	case X86_INS_FFREE:
	case X86_INS_FNCLEX:
	case X86_INS_FNINIT:
	case X86_INS_FPATAN:
	case X86_INS_FPREM:
	case X86_INS_FPREM1:
	case X86_INS_FPTAN:
	case X86_INS_FFREEP:
	case X86_INS_FRNDINT:
	case X86_INS_F2XM1:
	case X86_INS_FSCALE:
	case X86_INS_FSETPM:
	case X86_INS_FSINCOS:
	case X86_INS_FXAM:
	case X86_INS_FXTRACT:
	case X86_INS_FYL2X:
	case X86_INS_FYL2XP1:
	case X86_INS_FSQRT:
	case X86_INS_FXCH:
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case X86_INS_FTST:
	case X86_INS_FUCOMI:
	case X86_INS_FUCOMPP:
	case X86_INS_FUCOMP:
	case X86_INS_FUCOM:
	case X86_INS_FCOM:
	case X86_INS_FCOMP:
	case X86_INS_FICOM:
	case X86_INS_FICOMP:
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case X86_INS_BT:
	case X86_INS_BTC:
	case X86_INS_BTR:
	case X86_INS_BTS:
		op->type = R_ANAL_OP_TYPE_CMP;
		op->type2 = R_ANAL_OP_TYPE_ACMP;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_FABS:
		op->type = R_ANAL_OP_TYPE_ABS;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_FLDCW:
	case X86_INS_FLDENV:
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_FLDL2E:
	case X86_INS_FLDL2T:
	case X86_INS_FLDLG2:
	case X86_INS_FLDLN2:
	case X86_INS_FLDPI:
	case X86_INS_FLDZ:
	case X86_INS_FLD1:
	case X86_INS_FLD:
		op->type = R_ANAL_OP_TYPE_LOAD;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_FILD:
		op0_memimmhandle (op, insn, addr, regsz);
		op->type = R_ANAL_OP_TYPE_LOAD;
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->sign = true;
		break;
	case X86_INS_FIST:
	case X86_INS_FISTP:
	case X86_INS_FST:
	case X86_INS_FSTP:
	case X86_INS_FXRSTOR:
	case X86_INS_FXRSTOR64:
		op->sign = insn->id == X86_INS_FIST || insn->id == X86_INS_FISTP;
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_FSTPNCE:
		op->type = R_ANAL_OP_TYPE_STORE;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_FDIV:
	case X86_INS_FIDIV:
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_FDIVP:
	case X86_INS_FDIVR:
	case X86_INS_FIDIVR:
	case X86_INS_FDIVRP:
		op->type = R_ANAL_OP_TYPE_DIV;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_FSUBR:
	case X86_INS_FISUBR:
	case X86_INS_FSUB:
	case X86_INS_FISUB:
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_FSUBRP:
	case X86_INS_FSUBP:
		op->type = R_ANAL_OP_TYPE_SUB;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_FMUL:
	case X86_INS_FIMUL:
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_FMULP:
		op->type = R_ANAL_OP_TYPE_MUL;
		op->family = R_ANAL_OP_FAMILY_FPU;
		break;
	case X86_INS_CLI:
	case X86_INS_STI:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case X86_INS_CLC:
	case X86_INS_STC:
	case X86_INS_CLAC:
	case X86_INS_CLGI:
	case X86_INS_CLTS:
	case X86_INS_CLWB:
	case X86_INS_STAC:
	case X86_INS_STGI:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	// cmov
	case X86_INS_SETNE:
	case X86_INS_SETNO:
	case X86_INS_SETNP:
	case X86_INS_SETNS:
	case X86_INS_SETO:
	case X86_INS_SETP:
	case X86_INS_SETS:
	case X86_INS_SETL:
	case X86_INS_SETLE:
	case X86_INS_SETB:
	case X86_INS_SETG:
	case X86_INS_SETAE:
	case X86_INS_SETA:
	case X86_INS_SETBE:
	case X86_INS_SETE:
	case X86_INS_SETGE:
		op->type = R_ANAL_OP_TYPE_CMOV;
		op->family = 0;
		break;
	// cmov
	case X86_INS_FCMOVBE:
	case X86_INS_FCMOVB:
	case X86_INS_FCMOVNBE:
	case X86_INS_FCMOVNB:
	case X86_INS_FCMOVE:
	case X86_INS_FCMOVNE:
	case X86_INS_FCMOVNU:
	case X86_INS_FCMOVU:
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->type = R_ANAL_OP_TYPE_CMOV;
		break;
	case X86_INS_CMOVA:
	case X86_INS_CMOVAE:
	case X86_INS_CMOVB:
	case X86_INS_CMOVBE:
	case X86_INS_CMOVE:
	case X86_INS_CMOVG:
	case X86_INS_CMOVGE:
	case X86_INS_CMOVL:
	case X86_INS_CMOVLE:
	case X86_INS_CMOVNE:
	case X86_INS_CMOVNO:
	case X86_INS_CMOVNP:
	case X86_INS_CMOVNS:
	case X86_INS_CMOVO:
	case X86_INS_CMOVP:
	case X86_INS_CMOVS:
		// CMOVcc keeps the old destination when the condition is false.
		if (INSOPS > 0) {
			INSOP (0).access |= CS_AC_READ;
		}
		op->type = R_ANAL_OP_TYPE_CMOV;
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_STOSB:
	case X86_INS_STOSD:
	case X86_INS_STOSQ:
	case X86_INS_STOSW:
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case X86_INS_LODSB:
	case X86_INS_LODSD:
	case X86_INS_LODSQ:
	case X86_INS_LODSW:
		op->type = R_ANAL_OP_TYPE_LOAD;
		break;
	case X86_INS_PALIGNR:
	case X86_INS_VALIGND:
	case X86_INS_VALIGNQ:
	case X86_INS_VPALIGNR:
		op->type = R_ANAL_OP_TYPE_AND;
		op->family = R_ANAL_OP_FAMILY_CPU;
		break;
	case X86_INS_CPUID:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_CPU;
		break;
	case X86_INS_SFENCE:
	case X86_INS_LFENCE:
	case X86_INS_MFENCE:
		op->type = R_ANAL_OP_TYPE_NOP;
		op->family = R_ANAL_OP_FAMILY_THREAD;
		break;
	// mov
	case X86_INS_MOVNTQ:
	case X86_INS_MOVNTDQA:
	case X86_INS_MOVNTDQ:
	case X86_INS_MOVNTI:
	case X86_INS_MOVNTPD:
	case X86_INS_MOVNTPS:
	case X86_INS_MOVNTSD:
	case X86_INS_MOVNTSS:
	case X86_INS_VMOVNTDQA:
	case X86_INS_VMOVNTDQ:
	case X86_INS_VMOVNTPD:
	case X86_INS_VMOVNTPS:
	case X86_INS_VMOVQ:
	case X86_INS_VMOVDDUP:
	case X86_INS_VMOVD:
	case X86_INS_VMOVAPS:
	case X86_INS_VMOVAPD:
	case X86_INS_VMOVDQA32:
	case X86_INS_VMOVDQA64:
	case X86_INS_VMOVDQA:
	case X86_INS_VMOVDQU16:
	case X86_INS_VMOVDQU32:
	case X86_INS_VMOVDQU64:
	case X86_INS_VMOVDQU8:
	case X86_INS_VMOVDQU:
	case X86_INS_VMOVHLPS:
	case X86_INS_VMOVHPD:
	case X86_INS_VMOVHPS:
	case X86_INS_VMOVLHPS:
	case X86_INS_VMOVLPD:
	case X86_INS_VMOVLPS:
	case X86_INS_VMOVMSKPD:
	case X86_INS_VMOVMSKPS:
	case X86_INS_VMOVSD:
	case X86_INS_VMOVSHDUP:
	case X86_INS_VMOVSLDUP:
	case X86_INS_VMOVSS:
	case X86_INS_VMOVUPD:
	case X86_INS_VMOVUPS:
	case X86_INS_VLDDQU:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_VEC;
		switch (INSOP(1).type) {
		case X86_OP_MEM:
			op->ptr = addr + op->size + op->disp;
			break;
		case X86_OP_IMM:
			if (INSOP(1).imm > 10) {
				op->ptr = INSOP(1).imm;
			}
			break;
		default:
			break;
		}
		break;
	case X86_INS_PCMPEQB:
	case X86_INS_PCMPEQD:
	case X86_INS_PCMPEQW:
	case X86_INS_PCMPGTB:
	case X86_INS_PCMPGTD:
	case X86_INS_PCMPGTW:
	case X86_INS_PCMPEQQ:
	case X86_INS_PCMPESTRI:
	case X86_INS_PCMPESTRM:
	case X86_INS_PCMPGTQ:
	case X86_INS_PCMPISTRI:
	case X86_INS_PCMPISTRM:
	case X86_INS_VPCMPB:
	case X86_INS_VPCMPD:
	case X86_INS_VPCMPEQB:
	case X86_INS_VPCMPEQD:
	case X86_INS_VPCMPEQQ:
	case X86_INS_VPCMPEQW:
	case X86_INS_VPCMPESTRI:
	case X86_INS_VPCMPESTRM:
	case X86_INS_VPCMPGTB:
	case X86_INS_VPCMPGTD:
	case X86_INS_VPCMPGTQ:
	case X86_INS_VPCMPGTW:
	case X86_INS_VPCMPISTRI:
	case X86_INS_VPCMPISTRM:
	case X86_INS_VPCMPQ:
	case X86_INS_VPCMPUB:
	case X86_INS_VPCMPUD:
	case X86_INS_VPCMPUQ:
	case X86_INS_VPCMPUW:
	case X86_INS_VPCMPW:
		op->type = R_ANAL_OP_TYPE_CMP;
		op->family = R_ANAL_OP_FAMILY_VEC;
		break;
	case X86_INS_MOVSS:
	case X86_INS_MOV:
	case X86_INS_MOVAPS:
	case X86_INS_MOVAPD:
	case X86_INS_MOVZX:
	case X86_INS_MOVUPS:
	case X86_INS_MOVABS:
	case X86_INS_MOVHPD:
	case X86_INS_MOVHPS:
	case X86_INS_MOVLPD:
	case X86_INS_MOVLPS:
	case X86_INS_MOVBE:
	case X86_INS_MOVSB:
	case X86_INS_MOVSD:
	case X86_INS_MOVSQ:
	case X86_INS_MOVSX:
	case X86_INS_MOVSXD:
	case X86_INS_MOVSW:
	case X86_INS_MOVD:
	case X86_INS_MOVQ:
	case X86_INS_MOVDQU:
	case X86_INS_MOVDQA:
	case X86_INS_MOVDQ2Q:
	case X86_INS_MOVUPD:
	case X86_INS_MOVDDUP:
	case X86_INS_MOVSHDUP:
	case X86_INS_MOVSLDUP:
	case X86_INS_LDDQU:
		{
		op->type = R_ANAL_OP_TYPE_MOV;
		op->sign = insn->id == X86_INS_MOVSX || insn->id == X86_INS_MOVSXD;
		if (op->sign && INSOPS == 2 && INSOP (1).type == X86_OP_REG && INSOP (0).size == INSOP (1).size) {
			op->sign = false;
		}
		if (insn->id == X86_INS_MOVSS || (insn->id == X86_INS_MOVSD
			&& (is_xmm_reg (INSOP (0)) || is_xmm_reg (INSOP (1))))) {
			op->datatype = R_ANAL_DATATYPE_FLOAT;
		}
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		if (INSOP (1).type == X86_OP_MEM) {
			op->ireg = cs_reg_name (*handle, INSOP (1).mem.index);
			op->disp = INSOP (1).mem.disp;
			op->scale = INSOP (1).mem.scale;
		}
		}
		break;
	case X86_INS_CBW:
	case X86_INS_CWDE:
	case X86_INS_CDQE:
	case X86_INS_CWD:
	case X86_INS_CDQ:
	case X86_INS_CQO:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->sign = true;
		break;
	// comiss
	case X86_INS_COMISD:
	case X86_INS_COMISS:
	case X86_INS_UCOMISD:
	case X86_INS_UCOMISS:
	case X86_INS_VCOMISD:
	case X86_INS_VCOMISS:
	case X86_INS_VUCOMISD:
	case X86_INS_VUCOMISS:
		op->family = R_ANAL_OP_FAMILY_SIMD;
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case X86_INS_ROL:
	case X86_INS_RCL:
		// TODO: RCL Still does not work as intended
		//  - Set flags
		op->type = R_ANAL_OP_TYPE_ROL;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_ROR:
	case X86_INS_RCR:
		// TODO: RCR Still does not work as intended
		//  - Set flags
		op->type = R_ANAL_OP_TYPE_ROR;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SHL:
	case X86_INS_SHLD:
	case X86_INS_SHLX:
		// TODO: Set CF: Carry flag is the last bit shifted out due to
		// this operation. It is undefined for SHL and SHR where the
		// number of bits shifted is greater than the size of the
		// destination.
		op->type = R_ANAL_OP_TYPE_SHL;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SAR:
	case X86_INS_SARX:
		// TODO: Set CF. See case X86_INS_SHL for more details.
		op->type = R_ANAL_OP_TYPE_SAR;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SAL:
		// TODO: Set CF: See case X86_INS_SAL for more details.
		op->type = R_ANAL_OP_TYPE_SAL;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SALC:
		op->type = R_ANAL_OP_TYPE_SAL;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SHR:
	case X86_INS_SHRD:
	case X86_INS_SHRX:
		// TODO: Set CF: See case X86_INS_SAL for more details.
		op->type = R_ANAL_OP_TYPE_SHR;
		op0_memimmhandle (op, insn, addr, regsz);
		op->val = INSOP(1).imm;
		// XXX this should be op->imm
		//op->src[0] = r_anal_value_new ();
		//op->src[0]->imm = INSOP(1).imm;
		break;
	case X86_INS_CMP:
	case X86_INS_CMPPD:
	case X86_INS_CMPPS:
	case X86_INS_CMPSW:
	case X86_INS_CMPSD:
	case X86_INS_CMPSQ:
	case X86_INS_CMPSB:
	case X86_INS_CMPSS:
	case X86_INS_SCASB:
	case X86_INS_SCASW:
	case X86_INS_SCASD:
	case X86_INS_SCASQ:
		op->type = R_ANAL_OP_TYPE_CMP;
		inscmp (op, addr, insn, regsz);
		break;
	case X86_INS_TEST:
		op->type = R_ANAL_OP_TYPE_ACMP; // compare via and
		inscmp (op, addr, insn, regsz);
		break;
	case X86_INS_LES:
	case X86_INS_LDS:
		// 16-bit far-pointer load: treat like a MOV reg, [mem] for the var
		// detection path so the memref source gets propagated.
		op->type = R_ANAL_OP_TYPE_MOV;
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_LEA:
		op->type = R_ANAL_OP_TYPE_LEA;
		switch (INSOP(1).type) {
		case X86_OP_MEM:
			// op->type = R_ANAL_OP_TYPE_ULEA;
			op->disp = INSOP(1).mem.disp;
			op->refptr = INSOP(1).size;
			switch (INSOP(1).mem.base) {
			case X86_REG_EIP:
			case X86_REG_RIP:
				op->ptr = ip_relative_addr (addr + insn->size, &INSOP (1));
				break;
			case X86_REG_RBP:
			case X86_REG_EBP:
				op->stackop = R_ANAL_STACK_GET;
				op->stackptr = regsz;
				break;
			case X86_REG_RSP:
			case X86_REG_ESP:
				// lea esp, [esp + N] / [esp + reg] adjusts the stack
				// pointer. When the displacement is a plain immediate
				// the size of the adjustment is op->disp; track it so
				// fcn->stack stays in sync.
				if (INSOP (0).type == X86_OP_REG
						&& (INSOP (0).reg == X86_REG_RSP || INSOP (0).reg == X86_REG_ESP)
						&& INSOP (1).mem.index == X86_REG_INVALID) {
					op->stackop = R_ANAL_STACK_INC;
					op->stackptr = -(st64)INSOP (1).mem.disp;
				}
				break;
			default:
				disp2ptr (op, insn, 1);
				break;
			}
			break;
		case X86_OP_IMM:
			if (INSOP(1).imm > 10) {
				op->ptr = INSOP(1).imm;
			}
			break;
		default:
			break;
		}
		break;
	case X86_INS_PUSHAW:
	case X86_INS_PUSHAL:
		op->ptr = UT64_MAX;
		op->type = R_ANAL_OP_TYPE_UPUSH;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = insn->id == X86_INS_PUSHAW? 16: 32;
		break;
	case X86_INS_ENTER:
		{
			// pushes bp, the frame pointers of the nesting level and the new one
			const int level = INSOP (1).imm & 0x1f;
			op->type = R_ANAL_OP_TYPE_UPUSH;
			op->cycles = CYCLE_REG + CYCLE_MEM;
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = stack_slot_size (insn, bits) * (level + 1) + (INSOP (0).imm & UT16_MAX);
		}
		break;
	case X86_INS_PUSH:
	case X86_INS_PUSHF:
	case X86_INS_PUSHFD:
	case X86_INS_PUSHFQ:
		switch (INSOP(0).type) {
		case X86_OP_MEM:
			if (INSOP(0).mem.disp && !INSOP(0).mem.base && !INSOP(0).mem.index) {
				op->val = op->ptr = INSOP(0).mem.disp;
				op->type = R_ANAL_OP_TYPE_PUSH;
			} else {
				op->type = R_ANAL_OP_TYPE_UPUSH;
			}
			op->cycles = CYCLE_REG + CYCLE_MEM;
			break;
		case X86_OP_IMM:
			op->val = op->ptr = INSOP(0).imm;
			op->type = R_ANAL_OP_TYPE_PUSH;
			op->cycles = CYCLE_REG + CYCLE_MEM;
			break;
		case X86_OP_REG:
			op->type = R_ANAL_OP_TYPE_RPUSH;
			op->cycles = CYCLE_REG + CYCLE_MEM;
			break;
		default:
			op->type = R_ANAL_OP_TYPE_UPUSH;
			op->cycles = CYCLE_MEM + CYCLE_MEM;
			break;
		}
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = stack_slot_size (insn, bits);
		break;
	case X86_INS_LEAVE:
		op->type = R_ANAL_OP_TYPE_POP;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -stack_slot_size (insn, bits);
		break;
	case X86_INS_POP:
	case X86_INS_POPF:
	case X86_INS_POPFD:
	case X86_INS_POPFQ:
		op->type = R_ANAL_OP_TYPE_POP;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -stack_slot_size (insn, bits);
		break;
	case X86_INS_POPAW:
	case X86_INS_POPAL:
		op->type = R_ANAL_OP_TYPE_POP;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = insn->id == X86_INS_POPAW? -16: -32;
		break;
	case X86_INS_IRET:
	case X86_INS_IRETD:
	case X86_INS_IRETQ:
		x86_iret (op, bits, stack_slot_size (insn, bits));
		op->cycles = CYCLE_MEM + CYCLE_JMP;
		break;
	case X86_INS_SYSRET:
#if CS_API_MAJOR > 4
	case X86_INS_SYSRETQ:
#endif
		x86_sysret (op);
		op->cycles = CYCLE_JMP;
		break;
	case X86_INS_RET:
	case X86_INS_RETF:
	case X86_INS_RETFQ:
		x86_ret (op, stack_slot_size (insn, bits), insn->id != X86_INS_RET, INSOPS? INSOP (0).imm: 0);
		op->cycles = CYCLE_MEM + CYCLE_JMP;
		break;
	case X86_INS_UD0:
	case X86_INS_UD2:
#if CS_API_MAJOR == 4
	case X86_INS_UD2B:
#endif
	case X86_INS_INT3:
		op->type = R_ANAL_OP_TYPE_TRAP; // TRAP
		break;
	case X86_INS_INT1:
		op->type = R_ANAL_OP_TYPE_SWI;
		op->val = 1;
		break;
	case X86_INS_INT:
		op->type = R_ANAL_OP_TYPE_SWI;
		op->val = (int)INSOP(0).imm;
		if (a->config->bits == 16 && op->val == 0x20) {
			// TODO: Ccheck for >-config->os == "DOS"
			// "int 0x20" -> terminate program on DOS
			op->eob = true; // looks like eob is ignored if optype is not trap :?
			op->type = R_ANAL_OP_TYPE_TRAP;
		}
		break;
	case X86_INS_SYSCALL:
	case X86_INS_SYSENTER:
		op->type = R_ANAL_OP_TYPE_SWI;
		op->cycles = CYCLE_JMP;
		break;
	case X86_INS_SYSEXIT:
		op->type = R_ANAL_OP_TYPE_SWI;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case X86_INS_INTO:
		op->type = R_ANAL_OP_TYPE_SWI;
		// int4 if overflow bit is set , so this is an optional swi
		op->type |= R_ANAL_OP_TYPE_COND;
		break;
	case X86_INS_VMCALL:
	case X86_INS_VMMCALL:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	case X86_INS_JL:
	case X86_INS_JLE:
	case X86_INS_JA:
	case X86_INS_JAE:
	case X86_INS_JB:
	case X86_INS_JBE:
	case X86_INS_JCXZ:
	case X86_INS_JECXZ:
	case X86_INS_JRCXZ:
	case X86_INS_JO:
	case X86_INS_JNO:
	case X86_INS_JS:
	case X86_INS_JNS:
	case X86_INS_JP:
	case X86_INS_JNP:
	case X86_INS_JE:
	case X86_INS_JNE:
	case X86_INS_JG:
	case X86_INS_JGE:
	case X86_INS_LOOP:
	case X86_INS_LOOPE:
	case X86_INS_LOOPNE:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = INSOP(0).imm;
		op->fail = addr + op->size;
		op->cycles = CYCLE_JMP;
		switch (insn->id) {
		case X86_INS_JL:
		case X86_INS_JLE:
		case X86_INS_JS:
		case X86_INS_JG:
		case X86_INS_JGE:
			op->sign = true;
			break;
		}
		break;
	case X86_INS_CALL:
	case X86_INS_LCALL:
		op->cycles = CYCLE_JMP + CYCLE_MEM;
		switch (INSOP(0).type) {
		case X86_OP_IMM:
			op->type = R_ANAL_OP_TYPE_CALL;
			// TODO: what if UCALL?
			if (INSOP(1).type == X86_OP_IMM) {
				ut64 seg = INSOP(0).imm;
				ut64 off = INSOP(1).imm;
				op->ptr = INSOP (0).mem.disp;
				op->jump = (seg << a->config->seggrn) + off;
			} else {
				op->jump = INSOP(0).imm;
			}
			op->fail = addr + op->size;
			break;
		case X86_OP_MEM:
			op->type = R_ANAL_OP_TYPE_UCALL;
			op->jump = UT64_MAX;
			op->ptr = INSOP (0).mem.disp;
			op->disp = INSOP (0).mem.disp;
			op->reg = NULL;
			op->ireg = NULL;
			op->cycles += CYCLE_MEM;
			if (INSOP (0).mem.index == X86_REG_INVALID) {
				if (INSOP (0).mem.base != X86_REG_INVALID) {
					op->reg = cs_reg_name (*handle, INSOP (0).mem.base);
					op->type = R_ANAL_OP_TYPE_IRCALL;
				}
			} else {
				op->ireg = cs_reg_name (*handle, INSOP (0).mem.index);
				op->scale = INSOP(0).mem.scale;
			}
			if (is_ip_relative (INSOP (0).mem.base)) {
				op->ptr = ip_relative_addr (addr + insn->size, &INSOP (0));
				op->refptr = 8;
			}
			break;
		case X86_OP_REG:
			op->reg = cs_reg_name (*handle, INSOP (0).reg);
			op->type = R_ANAL_OP_TYPE_RCALL;
			op->ptr = UT64_MAX;
			op->cycles += CYCLE_REG;
			break;
		default:
			op->type = R_ANAL_OP_TYPE_UCALL;
			op->jump = UT64_MAX;
			break;
		}
		break;
	case X86_INS_JMP:
	case X86_INS_LJMP:
		// TODO: what if UJMP?
		switch (INSOP(0).type) {
		case X86_OP_IMM:
			if (INSOP(1).type == X86_OP_IMM) {
				ut64 seg = INSOP(0).imm;
				ut64 off = INSOP(1).imm;
				op->ptr = INSOP (0).mem.disp;
				op->jump = (seg << a->config->seggrn) + off;
			} else {
				op->jump = INSOP(0).imm;
			}
			op->type = R_ANAL_OP_TYPE_JMP;
			op->cycles = CYCLE_JMP;
			break;
		case X86_OP_MEM:
			// op->type = R_ANAL_OP_TYPE_UJMP;
			op->type = R_ANAL_OP_TYPE_MJMP;
			op->ptr = INSOP (0).mem.disp;
			op->disp = INSOP (0).mem.disp;
			op->reg = NULL;
			op->ireg = NULL;
			op->cycles = CYCLE_JMP + CYCLE_MEM;
			if (INSOP(0).mem.base != X86_REG_INVALID) {
				if (INSOP (0).mem.base != X86_REG_INVALID) {
					op->reg = cs_reg_name (*handle, INSOP (0).mem.base);
					op->type = R_ANAL_OP_TYPE_IRJMP;
				}
			}
			if (INSOP (0).mem.index == X86_REG_INVALID) {
				op->ireg = NULL;
			} else {
				op->type = R_ANAL_OP_TYPE_UJMP;
				op->ireg = cs_reg_name (*handle, INSOP (0).mem.index);
				op->scale = INSOP (0).mem.scale;
			}
			if (is_ip_relative (INSOP (0).mem.base)) {
				op->ptr = ip_relative_addr (addr + insn->size, &INSOP (0));
				op->refptr = 8;
			}
			break;
		case X86_OP_REG:
			{
			op->cycles = CYCLE_JMP + CYCLE_REG;
			op->reg = cs_reg_name (gop.handle, INSOP(0).reg);
			op->type = R_ANAL_OP_TYPE_RJMP;
			op->ptr = UT64_MAX;
			}
			break;
		//case X86_OP_FP:
		default: // other?
			op->type = R_ANAL_OP_TYPE_UJMP;
			op->ptr = UT64_MAX;
			break;
		}
		break;
	case X86_INS_IN:
	case X86_INS_INSW:
	case X86_INS_INSD:
	case X86_INS_INSB:
		op->type = R_ANAL_OP_TYPE_IO;
		op->type2 = 0;
		break;
	case X86_INS_OUT:
	case X86_INS_OUTSB:
	case X86_INS_OUTSD:
	case X86_INS_OUTSW:
		op->type = R_ANAL_OP_TYPE_IO;
		op->type2 = 1;
		break;
	case X86_INS_KXORB:
	case X86_INS_KXORD:
	case X86_INS_KXORQ:
	case X86_INS_KXORW:
		op->type = R_ANAL_OP_TYPE_XOR;
		op->family = R_ANAL_OP_FAMILY_VEC;
		if (INSOP(0).type == X86_OP_MEM) {
			op->direction = R_ANAL_OP_DIR_WRITE;
		} else if (INSOP (INSOPS - 1).type == X86_OP_MEM) {
			op->direction = R_ANAL_OP_DIR_READ;
		}
		break;
	case X86_INS_VZEROALL:
	case X86_INS_VZEROUPPER:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_VEC;
		break;
	case X86_INS_XOR:
		op->type = R_ANAL_OP_TYPE_XOR;
		if (INSOP(0).type == X86_OP_MEM) {
			op->direction = R_ANAL_OP_DIR_WRITE;
		} else if (INSOP(1).type == X86_OP_MEM) {
			op->direction = R_ANAL_OP_DIR_READ;
		}
		// TODO: Add stack indexing handling chang
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_OR:
		// The OF and CF flags are cleared; the SF, ZF, and PF flags are
		// set according to the result. The state of the AF flag is
		// undefined.
		op->type = R_ANAL_OP_TYPE_OR;
		// TODO: Add stack indexing handling chang
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_INC:
		// The CF flag is not affected. The OF, SF, ZF, AF, and PF flags
		// are set according to the result.
		op->type = R_ANAL_OP_TYPE_ADD;
		op0_memimmhandle (op, insn, addr, regsz);
		op->val = 1;
		break;
	case X86_INS_DEC:
		// The CF flag is not affected. The OF, SF, ZF, AF, and PF flags
		// are set according to the result.
		op->type = R_ANAL_OP_TYPE_SUB;
		op0_memimmhandle (op, insn, addr, regsz);
		op->val = 1;
		break;
	case X86_INS_NEG:
		op->type = R_ANAL_OP_TYPE_SUB;
		op->family = R_ANAL_OP_FAMILY_CPU;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_NOT:
		op->type = R_ANAL_OP_TYPE_NOT;
		op->family = R_ANAL_OP_FAMILY_CPU;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SUB:
		op->type = R_ANAL_OP_TYPE_SUB;
		op_stackidx (op, insn, false);
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_SBB:
		// dst = dst - (src + cf)
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case X86_INS_LIDT:
		op->type = R_ANAL_OP_TYPE_LOAD;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case X86_INS_SIDT:
		op->type = R_ANAL_OP_TYPE_STORE;
		op->family = R_ANAL_OP_FAMILY_PRIV;
		break;
	case X86_INS_RDRAND:
	case X86_INS_RDSEED:
	case X86_INS_RDMSR:
	case X86_INS_RDPMC:
	case X86_INS_RDTSC:
	case X86_INS_RDTSCP:
	case X86_INS_CRC32:
	case X86_INS_SHA1MSG1:
	case X86_INS_SHA1MSG2:
	case X86_INS_SHA1NEXTE:
	case X86_INS_SHA1RNDS4:
	case X86_INS_SHA256MSG1:
	case X86_INS_SHA256MSG2:
	case X86_INS_SHA256RNDS2:
	case X86_INS_AESDECLAST:
	case X86_INS_AESDEC:
	case X86_INS_AESENCLAST:
	case X86_INS_AESENC:
	case X86_INS_AESIMC:
	case X86_INS_AESKEYGENASSIST:
		// AES instructions
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
		op->type = R_ANAL_OP_TYPE_MOV; // XXX
		break;
	case X86_INS_ANDN:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case X86_INS_AND:
		op->type = R_ANAL_OP_TYPE_AND;
		// TODO: Add stack register change operation
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_IDIV:
		op->type = R_ANAL_OP_TYPE_DIV;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_DIV:
		op->type = R_ANAL_OP_TYPE_DIV;
		op0_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_IMUL:
		op->type = R_ANAL_OP_TYPE_MUL;
		op->sign = true;
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_MUL:
		op0_memimmhandle (op, insn, addr, regsz);
		/* fallthru */
	case X86_INS_AAM:
	case X86_INS_MULX:
	case X86_INS_MULPD:
	case X86_INS_MULPS:
	case X86_INS_MULSD:
	case X86_INS_MULSS:
	case X86_INS_VMULPD:
	case X86_INS_VMULPS:
	case X86_INS_VMULSD:
	case X86_INS_VMULSS:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case X86_INS_PACKSSDW:
	case X86_INS_PACKSSWB:
	case X86_INS_PACKUSWB:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_VEC;
		break;
	case X86_INS_XCHG:
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_CPU;
		break;
	case X86_INS_XADD: /* xchg + add */
		op->type = R_ANAL_OP_TYPE_ADD;
		op->family = R_ANAL_OP_FAMILY_CPU;
		break;
	case X86_INS_CMPXCHG: /* compare-exchange acc/dst */
	case X86_INS_CMPXCHG8B: /* compare-exchange rdx:rax / m64 */
	case X86_INS_CMPXCHG16B: /* compare-exchange rdx:rax / m128 */
		op->type = R_ANAL_OP_TYPE_MOV;
		op->family = R_ANAL_OP_FAMILY_CPU;
		break;
	case X86_INS_FADD:
	case X86_INS_FIADD:
#if CS_API_MAJOR == 4
	case X86_INS_FADDP:
#endif
		op->family = R_ANAL_OP_FAMILY_FPU;
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case X86_INS_ADDPS:
	case X86_INS_HADDPS:
	case X86_INS_HADDPD:
	case X86_INS_ADDSD:
	case X86_INS_ADDSS:
	case X86_INS_ADDSUBPD:
	case X86_INS_ADDSUBPS:
	case X86_INS_ADDPD:
		// The OF, SF, ZF, AF, CF, and PF flags are set according to the
		// result.
		op->type = R_ANAL_OP_TYPE_ADD;
		op_stackidx (op, insn, true);
		op->val = INSOP(1).imm;
		break;
	case X86_INS_ADD:
		// The OF, SF, ZF, AF, CF, and PF flags are set according to the
		// result.
		op->type = R_ANAL_OP_TYPE_ADD;
		op_stackidx (op, insn, true);
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
	case X86_INS_ADC:
		op->type = R_ANAL_OP_TYPE_ADD;
		op0_memimmhandle (op, insn, addr, regsz);
		op1_memimmhandle (op, insn, addr, regsz);
		break;
		/* Direction flag */
	case X86_INS_CLD:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case X86_INS_STD:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case X86_INS_VADDSS:
	case X86_INS_VADDSD:
	case X86_INS_VADDPS:
	case X86_INS_VADDPD:
	case X86_INS_VHADDPS:
	case X86_INS_VHADDPD:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case X86_INS_SUBSS:
	case X86_INS_SUBSD:
	case X86_INS_SUBPS:
	case X86_INS_SUBPD:
	case X86_INS_HSUBPS:
	case X86_INS_HSUBPD:
	case X86_INS_VSUBSS:
	case X86_INS_VSUBSD:
	case X86_INS_VSUBPS:
	case X86_INS_VSUBPD:
	case X86_INS_VHSUBPS:
	case X86_INS_VHSUBPD:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case X86_INS_DIVSS:
	case X86_INS_DIVSD:
	case X86_INS_DIVPS:
	case X86_INS_DIVPD:
	case X86_INS_VDIVSS:
	case X86_INS_VDIVSD:
	case X86_INS_VDIVPS:
	case X86_INS_VDIVPD:
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case X86_INS_MINSS:
	case X86_INS_MINSD:
	case X86_INS_MINPS:
	case X86_INS_MINPD:
	case X86_INS_MAXSS:
	case X86_INS_MAXSD:
	case X86_INS_MAXPS:
	case X86_INS_MAXPD:
	case X86_INS_VMINSS:
	case X86_INS_VMINSD:
	case X86_INS_VMINPS:
	case X86_INS_VMINPD:
	case X86_INS_VMAXSS:
	case X86_INS_VMAXSD:
	case X86_INS_VMAXPS:
	case X86_INS_VMAXPD:
		// dst keeps itself or takes src depending on their comparison
		op->type = R_ANAL_OP_TYPE_CMOV;
		break;
	case X86_INS_SQRTSS:
	case X86_INS_SQRTSD:
	case X86_INS_SQRTPS:
	case X86_INS_SQRTPD:
	case X86_INS_RSQRTSS:
	case X86_INS_RSQRTPS:
	case X86_INS_RCPSS:
	case X86_INS_RCPPS:
	case X86_INS_VSQRTSS:
	case X86_INS_VSQRTSD:
	case X86_INS_VSQRTPS:
	case X86_INS_VSQRTPD:
	case X86_INS_VRSQRTSS:
	case X86_INS_VRSQRTPS:
	case X86_INS_VRCPSS:
	case X86_INS_VRCPPS:
		// dst = f (src)
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case X86_INS_CVTDQ2PD:
	case X86_INS_CVTDQ2PS:
	case X86_INS_CVTPD2DQ:
	case X86_INS_CVTPD2PI:
	case X86_INS_CVTPD2PS:
	case X86_INS_CVTPI2PD:
	case X86_INS_CVTPI2PS:
	case X86_INS_CVTPS2DQ:
	case X86_INS_CVTPS2PD:
	case X86_INS_CVTPS2PI:
	case X86_INS_CVTSD2SI:
	case X86_INS_CVTSD2SS:
	case X86_INS_CVTSI2SD:
	case X86_INS_CVTSI2SS:
	case X86_INS_CVTSS2SD:
	case X86_INS_CVTSS2SI:
	case X86_INS_CVTTPD2DQ:
	case X86_INS_CVTTPD2PI:
	case X86_INS_CVTTPS2DQ:
	case X86_INS_CVTTPS2PI:
	case X86_INS_CVTTSD2SI:
	case X86_INS_CVTTSS2SI:
	case X86_INS_VCVTDQ2PD:
	case X86_INS_VCVTDQ2PS:
	case X86_INS_VCVTPD2DQ:
	case X86_INS_VCVTPD2PS:
	case X86_INS_VCVTPS2DQ:
	case X86_INS_VCVTPS2PD:
	case X86_INS_VCVTSD2SI:
	case X86_INS_VCVTSD2SS:
	case X86_INS_VCVTSI2SD:
	case X86_INS_VCVTSI2SS:
	case X86_INS_VCVTSS2SD:
	case X86_INS_VCVTSS2SI:
	case X86_INS_VCVTTPD2DQ:
	case X86_INS_VCVTTPS2DQ:
	case X86_INS_VCVTTSD2SI:
	case X86_INS_VCVTTSS2SI:
		op->type = R_ANAL_OP_TYPE_CAST;
		break;
	}
	if (cs_insn_group (*handle, insn, X86_GRP_MMX)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	}
	// TODO: add SSE* families?
	if (cs_insn_group (*handle, insn, X86_GRP_SSE1)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	}
	if (cs_insn_group (*handle, insn, X86_GRP_SSE2)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	}
	if (cs_insn_group (*handle, insn, X86_GRP_SSE3)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	}
}

static inline int cs_pfxlen(uint8_t *item) {
	return (item[0] != 0) + (item[1] != 0) + (item[2] != 0) + (item[3] != 0);
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	csh handle = cs_handle_for_session (as);
	if (handle == 0) {
		return false;
	}
	PluginData *pd = as->data;
	const int mode = pd->cpd.cs_mode;

#if GHOSTOPS
	if (op->size >= 2 && op->bytes[0] == 0x0f) {
		ut8 b1 = op->bytes[1];
		if (b1 == 0x1a || b1 == 0x1b) {
			op->type = R_ANAL_OP_TYPE_NOP;
			op->mnemonic = strdup ("nop2");
			op->size = 2;
			return true;
		}
	}
#endif

	op->cycles = 1; // aprox
	RArchCSInsn csi;
	const ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	const int len = op->size;
	bool ok = r2cs_disasm_iter (handle, buf, len, addr, &csi);
	cs_insn *insn = &csi.insn;
	// Capstone 5 expects two extra bytes for 66 REX.W RET, even at end of input.
	if (!ok && mode == CS_MODE_64 && len >= 5 && len <= 16 && (buf[len - 3] == 0xc2 || buf[len - 4] == 0xc2)) {
		ut8 padded[18] = {0};
		memcpy (padded, buf, len);
		ok = r2cs_disasm_iter (handle, padded, len + 2, addr, &csi) && insn->id == X86_INS_RET
			&& insn->detail->x86.encoding.imm_offset + 2 <= len;
	}
	if (ok) {
		fix_far_mem (insn, as->config->bits);
	}
	//XXX: capstone lcall seg:off workaround, remove when capstone will be fixed
	if (ok && mode == CS_MODE_16 && r_str_startswith (insn->mnemonic, "lcall")) {
		char *opstr = strdup (insn->op_str);
		opstr = r_str_replace (opstr, ", ", ":", 0);
		r_str_ncpy (insn->op_str, opstr, sizeof (insn->op_str));
		free (opstr);
	}
	if (!ok) {
		op->type = R_ANAL_OP_TYPE_ILL;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = strdup ("invalid");
		}
		op->size = 1;
	} else {
		cs_x86 *x = &insn->detail->x86;
		// Wrap the 16-bit IP within the current 64 KiB window.
		if (mode == CS_MODE_16 && x->op_count == 1 && x->operands[0].type == X86_OP_IMM
				&& x->encoding.imm_size != 4 && cs_insn_group (handle, insn, X86_GRP_BRANCH_RELATIVE)) {
			const ut64 target = (addr & ~0xffffULL) | (ut16)x->operands[0].imm;
			if (target != (ut64)x->operands[0].imm) {
				x->operands[0].imm = target;
				if (mask & R_ARCH_OP_MASK_DISASM) {
					const char *fmt = as->config->syntax == R_ARCH_SYNTAX_MASM? "0%"PFMT64x"h": "0x%"PFMT64x;
					snprintf (insn->op_str, sizeof (insn->op_str), fmt, target);
				}
			}
		}
		// Capstone's AT&T printer puts the EVEX mask before its destination.
		if (x->opcode[0] == 0x62 && INSOPS > 1 && INSOP (0).type == X86_OP_REG
				&& INSOP (0).reg >= X86_REG_K0 && INSOP (0).reg <= X86_REG_K7
				&& (is_vector_reg (INSOP (1)) || ISMEM (1))) {
			cs_x86_op mask = INSOP (0);
			INSOP (0) = INSOP (1);
			INSOP (1) = mask;
		}
		switch (insn->id) {
		case X86_INS_RET:
			if (mode == CS_MODE_32 && x->prefix[2] == X86_PREFIX_OPSIZE && !strcmp (insn->mnemonic, "ret")) {
				r_str_ncpy (insn->mnemonic, "retw", sizeof (insn->mnemonic));
			}
			if (x->encoding.imm_offset) {
				insn->size = x->encoding.imm_offset + 2;
			}
			break;
		case X86_INS_RETFQ:
			// Capstone sign-extends the unsigned byte count on RETFQ.
			if (INSOPS && INSOP (0).imm < 0) {
				const ut16 cleanup = INSOP (0).imm;
				INSOP (0).imm = cleanup;
				const char *fmt = as->config->syntax == R_ARCH_SYNTAX_MASM? "0%xh"
					: insn->op_str[0] == '$'? "$0x%x": "0x%x";
				snprintf (insn->op_str, sizeof (insn->op_str), fmt, cleanup);
			}
			break;
		case X86_INS_ROL:
		case X86_INS_ROR:
		case X86_INS_RCL:
		case X86_INS_RCR: {
			cs_x86 *x = &insn->detail->x86;
			int i;
			for (i = 0; i < x->op_count; i++) {
				if (x->operands[i].type == X86_OP_MEM) {
					// Capstone 5 marks rotate memory destinations as read-only.
					x->operands[i].access = CS_AC_READ | CS_AC_WRITE;
				}
			}
			break;
		}
		default:
			break;
		}
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = r_str_newf ("%s%s%s",
				insn->mnemonic,
				insn->op_str[0]?" ":"",
				insn->op_str);
			if (op->mnemonic) {
				if (as->config->syntax != R_ARCH_SYNTAX_MASM) {
					op->mnemonic = r_str_replace (op->mnemonic, "ptr ", "", true);
				}
				if (as->config->syntax == R_ARCH_SYNTAX_JZ) {
					if (r_str_startswith (op->mnemonic, "je ")) {
						op->mnemonic[1] = 'z';
					} else if (r_str_startswith (op->mnemonic, "jne ")) {
						op->mnemonic[2] = 'z';
					}
				}
			}
		}
		op->nopcode = cs_pfxlen (insn->detail->x86.prefix)
			+ cs_pfxlen (insn->detail->x86.opcode);
		op->size = insn->size;
		op->id = insn->id;
		op->family = R_ANAL_OP_FAMILY_CPU; // almost everything is CPU
		op->prefix = 0;
		op->cond = cond_x862r2 (insn->id);
		switch (insn->detail->x86.prefix[0]) {
		case X86_PREFIX_REPNE:
			op->prefix |= R_ANAL_OP_PREFIX_REPNE;
			break;
		case X86_PREFIX_REP:
			op->prefix |= R_ANAL_OP_PREFIX_REP;
			break;
		case X86_PREFIX_LOCK:
			op->prefix |= R_ANAL_OP_PREFIX_LOCK;
			op->family = R_ANAL_OP_FAMILY_THREAD; // XXX ?
			break;
		}
		anop (as, op, addr, buf, len, &handle, insn);
		const X86VectorOp binary = vector_operation (insn->id);
		if (binary.type) {
			op->type = binary.type;
			op->family = R_ANAL_OP_FAMILY_VEC;
			if (INSOP (INSOPS - 1).type == X86_OP_MEM) {
				op->direction = R_ANAL_OP_DIR_READ;
			}
		}
		set_opdir (op, insn);
		if (mask & R_ARCH_OP_MASK_ESIL) {
			anop_esil (as, op, addr, buf, len, handle, insn, &binary);
		}
		if (mask & R_ARCH_OP_MASK_OPEX) {
			opex (as, &op->opex, insn, mode);
		}
		if (mask & R_ARCH_OP_MASK_VAL) {
			op_fillval (as, op, handle, insn, mode);
		} else if (mask & R_ARCH_OP_MASK_OPEX) {
			op->access = reg_access (handle, insn, mode);
		}
	}
#if HAVE_CSGRP_PRIVILEGE
	if (cs_insn_group (handle, insn, X86_GRP_PRIVILEGE)) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	}
#endif
	return op->size > 0;
}

#if 0
static int x86_int_0x80(REsil *esil, int interrupt) {
	int syscall;
	ut64 eax, ebx, ecx, edx;
	if (!esil || (interrupt != 0x80))
		return false;
	r_esil_reg_read (esil, "eax", &eax, NULL);
	r_esil_reg_read (esil, "ebx", &ebx, NULL);
	r_esil_reg_read (esil, "ecx", &ecx, NULL);
	r_esil_reg_read (esil, "edx", &edx, NULL);
	syscall = (int) eax;
	switch (syscall) {
	case 3:
		{
			char *dst = calloc (1, (size_t)edx);
			(void)read ((ut32)ebx, dst, (size_t)edx);
			r_esil_mem_write (esil, ecx, (ut8 *)dst, (int)edx);
			free (dst);
			return true;
		}
	case 4:
		{
			char *src = malloc ((size_t)edx);
			r_esil_mem_read (esil, ecx, (ut8 *)src, (int)edx);
			write ((ut32)ebx, src, (size_t)edx);
			free (src);
			return true;
		}
	}
	R_LOG_ERROR ("syscall %d not implemented yet", syscall);
	return false;
}
#endif

#if 0
static int esil_x86_cs_intr(REsil *esil, int intr) {
	if (!esil) return false;
	R_LOG_DEBUG ("INTERRUPT 0x%02x HAPPENS", intr);
	return true;
}
#endif

#if 0
On 32 bit Windows GS is reserved for future use.
The FS segment points to the Thread information block.

In x64 mode the FS and GS segment registers have been swapped around.

In x86 mode FS:[0] points to the start of the TIB, in X64 its GS:[0].
The reason Win64 uses GS is that there the FS register is used in the 32 bit compatibility layer (confusingly called Wow64).
Because 32-bit apps use FS the bookkeeping for Win64 is simplified.
32 bit applications never cause GS to be altered and 64 bit applications never cause FS to be altered.

Note that the fact that GS is non-zero in Win64 and Wow64 can be used to detect if a 32-bit application is running in 64-bit Windows.
In a true 32 bit Windows GS is always zero.
#endif

#include "reg_profile.inc.c"

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_DATA_ADDR_BITS:
		return as->config->bits == 64? 64: 32;
	case R_ARCH_INFO_CODE_ALIGN:
	case R_ARCH_INFO_DATA_ALIGN:
		return 0;
	case R_ARCH_INFO_FUNC_ALIGN:
		if (R_SYS_BITS_CHECK (as->config->bits, 64)) {
			return 4;
		}
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 16;
	case R_ARCH_INFO_INVOP_SIZE:
		return 1;
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	}
	return 0;
}

static RList *anal_preludes(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->config, NULL);
	RList *l = NULL;
	switch (as->config->bits) {
	case 32:
		l = r_list_newf (free);
		r_list_append (l, strdup ("8bff558bec"));
		r_list_append (l, strdup ("5589e5"));
		r_list_append (l, strdup ("558bec"));
		r_list_append (l, strdup ("f30f1efb")); // endbr32
		r_list_append (l, strdup ("55575653")); // push ebp, edi, esi, ebx
		break;
	case 64:
		l = r_list_newf (free);
		r_list_append (l, strdup ("554889e5"));
		r_list_append (l, strdup ("55488bec"));
		r_list_append (l, strdup ("f30f1efa")); // endbr64
		// r_list_append (l, strdup ("4157415653")); // push r15,r14,rbx
		r_list_append (l, strdup ("5541574156")); // push rbp,r15,r14
		r_list_append (l, strdup ("415741564154")); // push r15,r14,r12
		r_list_append (l, strdup ("4157415641554154")); // push r15,r14,r13,r12
		r_list_append (l, strdup ("56534883"));
		break;
	default:
		// nothing to do on x86-16
		break;
	}
	return l;
}

static char *mnemonics(RArchSession *as, int id, bool json) {
	R_RETURN_VAL_IF_FAIL (as && as->data, NULL);
	CapstonePluginData *cpd = as->data;
	return r2cs_mnemonics (as, r2cs_handle (as, cpd), id, json);
}
#include <r_core.h>

static bool tls_begin(REsil *esil) {
	// R_LOG_DEBUG ("tls:begin");
	RCoreBind *coreb = &esil->anal->coreb;
	coreb->cmdf (coreb->core, "omb fs");
	return true;
}

static bool tls_end(REsil *esil) {
	// R_LOG_DEBUG ("tls:end");
	RCoreBind *coreb = &esil->anal->coreb;
	coreb->cmdf (coreb->core, "omb default");
	return true;
}

static bool esilcb(RArchSession *as R_UNUSED, REsil *esil, RArchEsilAction action) {
	// R_LOG_DEBUG ("x86.cs.esil.action %d", action);
	if (!esil) {
		R_LOG_ERROR ("Failed to find an esil instance");
		return false;
	}
	switch (action) {
	case R_ARCH_ESIL_ACTION_INIT:
		r_esil_set_op (esil, "TLS_BEGIN", tls_begin, 0, 0, R_ESIL_OP_TYPE_CUSTOM, NULL);
		r_esil_set_op (esil, "TLS_END", tls_end, 0, 0, R_ESIL_OP_TYPE_CUSTOM, NULL);
		// XXX. this depends on kernel
		// r_esil_set_interrupt (esil, 0x80, x86_int_0x80);
		/* disable by default */
//		r_esil_set_interrupt (esil, 0x80, NULL);	// this is stupid, don't do this
		break;
	case R_ARCH_ESIL_ACTION_FINI:
		break;
	default:
		return false;
	}
	return true;
}

const RArchPlugin r_arch_plugin_x86_cs = {
	.meta = {
		.name = "x86",
		.desc = "Capstone X86 analysis",
		.license = "Apache-2.0",
	},
	.arch = "x86",
	.bits = R_SYS_BITS_PACK3 (16, 32, 64),
	.addr_bits = R_SYS_BITS_PACK2 (32, 64),
	.decode = &decode,
	.preludes = anal_preludes,
	.init = init,
	.fini = fini,
	.info = archinfo,
	.regs = &get_reg_profile,
	.esilcb = esilcb,
	.mnemonics = mnemonics,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_x86_cs,
	.version = R2_VERSION
};
#endif
// clang-format on
