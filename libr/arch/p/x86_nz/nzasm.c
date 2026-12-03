/* Copyright (C) 2008-2025 - pancake, unlogic, emvivre */

#include <r_arch.h>

#define ENCODING_SHIFT 0
#define OPTYPE_SHIFT   6
#define REGMASK_SHIFT  16
#define OPSIZE_SHIFT   24

// How to encode the operand?
#define OT_REGMEM      (1 << (ENCODING_SHIFT + 0))
#define OT_SPECIAL     (1 << (ENCODING_SHIFT + 1))
#define OT_IMMEDIATE   (1 << (ENCODING_SHIFT + 2))
#define OT_JMPADDRESS  (1 << (ENCODING_SHIFT + 3))

// Register indices - by default, we allow all registers
#define OT_REGALL   (0xff << REGMASK_SHIFT)

// Memory or register operands: how is the operand written in assembly code?
#define OT_MEMORY      (1 << (OPTYPE_SHIFT + 0))
#define OT_CONSTANT    (1 << (OPTYPE_SHIFT + 1))
#define OT_GPREG      ((1 << (OPTYPE_SHIFT + 2)) | OT_REGALL)
#define OT_SEGMENTREG ((1 << (OPTYPE_SHIFT + 3)) | OT_REGALL)
#define OT_FPUREG     ((1 << (OPTYPE_SHIFT + 4)) | OT_REGALL)
#define OT_MMXREG     ((1 << (OPTYPE_SHIFT + 5)) | OT_REGALL)
#define OT_XMMREG     ((1 << (OPTYPE_SHIFT + 6)) | OT_REGALL)
#define OT_CONTROLREG ((1 << (OPTYPE_SHIFT + 7)) | OT_REGALL)
#define OT_DEBUGREG   ((1 << (OPTYPE_SHIFT + 8)) | OT_REGALL)
#define OT_SREG       ((1 << (OPTYPE_SHIFT + 9)) | OT_REGALL)
// more?

#define OT_REGTYPE    ((OT_GPREG | OT_SEGMENTREG | OT_FPUREG | OT_MMXREG | OT_XMMREG | OT_CONTROLREG | OT_DEBUGREG) & ~OT_REGALL)

// Register mask
#define OT_REG(num)  ((1 << (REGMASK_SHIFT + (num))) | OT_REGTYPE)

#define OT_UNKNOWN    (0 << OPSIZE_SHIFT)
#define OT_BYTE       (1 << OPSIZE_SHIFT)
#define OT_WORD       (2 << OPSIZE_SHIFT)
#define OT_DWORD      (4 << OPSIZE_SHIFT)
#define OT_QWORD      (8 << OPSIZE_SHIFT)
#define OT_OWORD     (16 << OPSIZE_SHIFT)
#define OT_TBYTE     (32 << OPSIZE_SHIFT)

#define ALL_SIZE     (OT_BYTE | OT_WORD | OT_DWORD | OT_QWORD | OT_OWORD)

// For register operands, we mostly don't care about the size.
// So let's just set all relevant flags.
#define OT_FPUSIZE  (OT_DWORD | OT_QWORD | OT_TBYTE)
#define OT_XMMSIZE  (OT_DWORD | OT_QWORD | OT_OWORD)

// Macros for encoding
#define OT_REGMEMOP(type)  (OT_##type##REG | OT_MEMORY | OT_REGMEM)
#define OT_REGONLYOP(type) (OT_##type##REG | OT_REGMEM)
#define OT_MEMONLYOP       (OT_MEMORY | OT_REGMEM)
#define OT_MEMIMMOP        (OT_MEMORY | OT_IMMEDIATE)
#define OT_REGSPECOP(type) (OT_##type##REG | OT_SPECIAL)
#define OT_IMMOP           (OT_CONSTANT | OT_IMMEDIATE)
#define OT_MEMADDROP       (OT_MEMORY | OT_IMMEDIATE)

// Some operations are encoded via opcode + spec field
#define SPECIAL_SPEC 0x00010000
#define SPECIAL_MASK 0x00000007

#define MAX_OPERANDS 3
#define MAX_REPOP_LENGTH 20

#define is_valid_registers(op)\
	if (is_debug_or_control (op->operands[0]) || is_debug_or_control (op->operands[1])) {\
		return -1; \
	}

const ut8 SEG_REG_PREFIXES[] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65 };

typedef enum tokentype_t {
	TT_EOF,
	TT_WORD,
	TT_NUMBER,
	TT_SPECIAL
} x86newTokenType;

typedef enum register_t {
	X86R_UNDEFINED = -1,
	X86R_EAX = 0, X86R_ECX, X86R_EDX, X86R_EBX, X86R_ESP, X86R_EBP, X86R_ESI, X86R_EDI, X86R_EIP,
	X86R_AX = 0, X86R_CX, X86R_DX, X86R_BX, X86R_SP, X86R_BP, X86R_SI, X86R_DI,
	X86R_AL = 0, X86R_CL, X86R_DL, X86R_BL, X86R_AH, X86R_CH, X86R_DH, X86R_BH,
	// r8 with any REX prefix, 0->3 is al->dl
	X86R_SPL = 4, X86R_BPL, X86R_SIL, X86R_DIL,
	X86R_RAX = 0, X86R_RCX, X86R_RDX, X86R_RBX, X86R_RSP, X86R_RBP, X86R_RSI, X86R_RDI, X86R_RIP,
	X86R_R8 = 0, X86R_R9, X86R_R10, X86R_R11, X86R_R12, X86R_R13, X86R_R14, X86R_R15,
	X86R_CS = 0, X86R_SS, X86R_DS, X86R_ES, X86R_FS, X86R_GS,	// Is this the right order?
	X86R_CR0 = 0, X86R_CR1, X86R_CR2, X86R_CR3, X86R_CR4, X86R_CR5, X86R_CR6, X86R_CR7,
	X86R_DR0 = 0, X86R_DR1, X86R_DR2, X86R_DR3, X86R_DR4, X86R_DR5, X86R_DR6, X86R_DR7
} Register;

typedef struct operand_t {
	ut32 type;
	st8 sign;
	struct {
		Register reg;
		bool extended;
		bool rex_prefixed;
	};
	union {
		struct {
			ut64 offset;
			st8 offset_sign;
			Register regs[2];
			int scale[2];
			bool regs_ext[2];
		};
		struct {
			ut64 immediate;
			bool is_good_flag;
		};
		struct {
			char rep_op[MAX_REPOP_LENGTH];
		};
	};
	bool explicit_size;
	ut32 dest_size;
	ut32 reg_size;
} Operand;

typedef struct r_x86nz_opcode_t {
	char *mnemonic;
	ut64 addr;
	ut32 op[3];
	size_t op_len;
	bool is_short;
	ut8 opcode[3];
	int operands_count;
	Operand operands[MAX_OPERANDS];
	bool has_bnd;
	bool has_notrack;
	bool has_lock;
} Opcode;

static bool immediate_out_of_range(int bits, ut64 immediate) {
	return bits == 32 && (immediate >> 32);
}

static inline bool is_debug_or_control(Operand op) {
	return (op.type & OT_REGTYPE) & (OT_CONTROLREG | OT_DEBUGREG);
}

static inline bool exactmatch(const char *reg, const char *token, size_t length) {
	return strlen (reg) == length && !r_str_ncasecmp (reg, token, length);
}

static ut8 getsib(const ut8 sib) {
	if (!sib) {
		return 0;
	}
	return (sib & 0x8) ? 3 : getsib ((sib << 1) | 1) - 1;
}

static int is_al_reg(const Operand *op) {
	if (op->type & OT_MEMORY) {
		return 0;
	}
	if (op->reg == X86R_AL && op->type & OT_BYTE && !op->extended) {
		return 1;
	}
	return 0;
}

static int oprep(RArchSession *a, ut8 *data, const Opcode *op);
static int op_reg_mem(int bits, ut8 *data, const Operand *reg, const Operand *mem, ut8 opcode);
static bool use_op_reg_mem(int bits, const Operand *mem);
static int encode_mem(ut8 *data, int reg, const Operand *mem, ut8 *rex);
static int op_rm_ext(int bits, ut8 *data, const Operand *rm, int ext, ut16 opcode8, ut16 opcode);
static int op_rm_near(int bits, ut8 *data, const Operand *rm, int ext, ut8 opcode);
static int op_alu_imm(int bits, ut8 *data, const Opcode *op, int ext);

// 0x66 selects the operand size the mode does not default to: dword in 16-bit mode, word otherwise
static bool opsize_prefix(int bits, ut32 size) {
	return bits == 16? size == OT_DWORD: size == OT_WORD;
}

// Minimal VEX.3 prefix emission for selected BMI2 GPR ops (SHLX/SHRX/SARX)
// Encodes: VEX.NDS.LZ.0F38.Wx with computed R', X', B', vvvv'
static int emit_vex3_prefix_bmi2(ut8 *data, int w, int pp, int vreg, const Operand *dst, const Operand *src) {
	int l = 0;
	// VEX 3-byte: C4, RXBmmmmm, WvvvvLpp
	data[l++] = 0xC4;
	// m-mmmm = 0x02 -> 0F 38 map
	const int mmmmm = 0x02;
	// R' X' B' are inverted bits, always 1 for this assembler
	ut8 vex2 = (1 << 7) | (1 << 6) | (1 << 5) | (mmmmm & 0x1f);
	data[l++] = vex2;
	// vvvv is first source (count register), encode 1's complement in bits 6..3
	int vvvv = vreg & 0x0f; // include high bit via extended flag in caller
	ut8 vex3 = ((w & 1) << 7) | (((~vvvv) & 0x0f) << 3) | (0 << 2) | (pp & 3);
	data[l++] = vex3;
	return l;
}

// Encode SHLX/SHRX/SARX (BMI2):
//   SHLX r32a, r/m32, r32b  => VEX.NDS.LZ.0F38.W0 F7 /r
//   SHRX r32a, r/m32, r32b  => VEX.NDS.LZ.0F38.W0 F7 /r (pp distinguishes)
//   SARX r32a, r/m32, r32b  => VEX.NDS.LZ.0F38.W0 F7 /r (pp distinguishes)
// Same for r64 with W1. We use VEX.pp to distinguish the variants:
//   SHLX: pp = 0 (none)
//   SARX: pp = 2 (F3)
//   SHRX: pp = 3 (F2)
static int opshiftx(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 3) {
		return -1;
	}
	// Validate operand classes
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	const Operand *cnt = &op->operands[2];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	if (!((src->type & OT_GPREG) || (src->type & OT_MEMORY))) {
		return -1;
	}
	if (!(cnt->type & OT_GPREG) || (cnt->type & OT_MEMORY)) {
		return -1;
	}

	// Size checks: only 32/64-bit are valid
	const bool is64 = (dst->type & OT_QWORD) || (src->type & OT_QWORD) || (cnt->type & OT_QWORD);
	if (!((dst->type & (OT_DWORD | OT_QWORD)) && (src->type & (OT_DWORD | OT_QWORD)) && (cnt->type & (OT_DWORD | OT_QWORD)))) {
		return -1;
	}

	int l = 0;
	int pp;
	if (!strcmp (op->mnemonic, "shlx")) {
		pp = 1; // 66 prefix (Capstone/R2 expect pp = 01 for SHLX)
	} else if (!strcmp (op->mnemonic, "sarx")) {
		pp = 2; // F3
	} else if (!strcmp (op->mnemonic, "shrx")) {
		pp = 3; // F2
	} else {
		return -1;
	}

	// Build VEX.3 prefix
	int vreg = (cnt->extended ? 8 : 0) | (cnt->reg & 7);
	l += emit_vex3_prefix_bmi2 (data + l, is64 ? 1 : 0, pp, vreg, dst, src);

	// Opcode byte (map is carried by VEX): F7
	data[l++] = 0xf7;

	// ModRM/SIB for (dst, src)
	int modrm = 0;
	if (src->type & OT_MEMORY) {
		// Only simple [base + disp] addressing here
		int base = src->regs[0];
		int disp = (int)(src->offset * src->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			// rip-relative unsupported here for VEX; use absolute disp32
			modrm = (0 << 6) | ((dst->reg & 7) << 3) | 5;
			data[l++] = (ut8)modrm;
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			if (disp >= -128 && disp <= 127) mod = 1; else mod = 2;
		}
		modrm = (mod << 6) | ((dst->reg & 7) << 3) | (base & 7);
		data[l++] = (ut8)modrm;
		if (base == X86R_ESP) {
			data[l++] = 0x24; // SIB for [esp]
		}
		if (mod) {
			data[l++] = (ut8)disp;
			if (mod == 2) {
				data[l++] = (ut8)(disp >> 8);
				data[l++] = (ut8)(disp >> 16);
				data[l++] = (ut8)(disp >> 24);
			}
		}
	} else {
		// register source
		modrm = 0xC0 | ((dst->reg & 7) << 3) | (src->reg & 7);
		data[l++] = (ut8)modrm;
	}
	return l;
}

// Encode ANDN/BEXTR (BMI1):
//   ANDN r32a, r32b, r/m32  => VEX.NDS.LZ.0F38.W0 F2 /r
//   BEXTR r32a, r/m32, r32b => VEX.NDS.LZ.0F38.W0 F7 /r
// Same for r64 with W1
static int opandn_bextr(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 3) {
		return -1;
	}
	// Validate operand classes
	const Operand *dst = &op->operands[0];
	const Operand *src1 = &op->operands[1];
	const Operand *src2 = &op->operands[2];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	if (!((src1->type & OT_GPREG) || (src1->type & OT_MEMORY))) {
		return -1;
	}
	if (!(src2->type & OT_GPREG) || (src2->type & OT_MEMORY)) {
		return -1;
	}

	// Size checks: only 32/64-bit are valid
	if (!((dst->type & (OT_DWORD | OT_QWORD)) && (src1->type & (OT_DWORD | OT_QWORD)) && (src2->type & (OT_DWORD | OT_QWORD)))) {
		return -1;
	}

	int l = 0;
	int pp = 0; // no prefix
	int opcode;
	const Operand *vvvv_op;
	const Operand *rm_op;
	if (!strcmp (op->mnemonic, "andn")) {
		opcode = 0xf2;
		vvvv_op = src1;
		rm_op = src2;
	} else if (!strcmp (op->mnemonic, "bextr")) {
		opcode = 0xf7;
		vvvv_op = src2;
		rm_op = src1;
	} else {
		return -1;
	}

	// Build VEX.3 prefix
	int vreg = (vvvv_op->extended ? 8 : 0) | (vvvv_op->reg & 7);
	l += emit_vex3_prefix_bmi2 (data + l, 0, pp, vreg, dst, rm_op);

	// Opcode byte (map is carried by VEX)
	data[l++] = opcode;

	// ModRM/SIB for (dst, rm_op)
	int modrm = 0;
	if (rm_op->type & OT_MEMORY) {
		// Only simple [base + disp] addressing here
		int base = rm_op->regs[0];
		int disp = (int)(rm_op->offset * rm_op->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			// rip-relative unsupported here for VEX; use absolute disp32
			modrm = (0 << 6) | ((dst->reg & 7) << 3) | 5;
			data[l++] = (ut8)modrm;
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			if (disp >= -128 && disp <= 127) mod = 1; else mod = 2;
		}
		int rm = base & 7;
		modrm = (mod << 6) | ((dst->reg & 7) << 3) | rm;
		data[l++] = (ut8)modrm;
		if (mod == 1) {
			data[l++] = (ut8)disp;
		} else if (mod == 2) {
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
		}
	} else {
		modrm = 0xC0 | ((dst->reg & 7) << 3) | (rm_op->reg & 7);
		data[l++] = (ut8)modrm;
	}
	return l;
}

// Encode BLSI/BLSMSK/BLSR (BMI1):
//   BLSI r32a, r/m32  => VEX.LZ.0F38.W0 F3 /3
//   BLSMSK r32a, r/m32 => VEX.LZ.0F38.W0 F3 /2
//   BLSR r32a, r/m32  => VEX.LZ.0F38.W0 F3 /1
// Same for r64 with W1
static int opblsi_blsmsk_blsr(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	// Validate operand classes
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	if (!((src->type & OT_GPREG) || (src->type & OT_MEMORY))) {
		return -1;
	}

	// Size checks: only 32/64-bit are valid
	if (!((dst->type & (OT_DWORD | OT_QWORD)) && (src->type & (OT_DWORD | OT_QWORD)))) {
		return -1;
	}

	int l = 0;
	int pp = 2; // F3 prefix
	int reg_code;
	if (!strcmp (op->mnemonic, "blsi")) {
		reg_code = 3;
	} else if (!strcmp (op->mnemonic, "blsmsk")) {
		reg_code = 2;
	} else if (!strcmp (op->mnemonic, "blsr")) {
		reg_code = 1;
	} else {
		return -1;
	}

	// Build VEX.3 prefix (LZ, so vvvv = 0)
	int vreg = 0; // LZ
	l += emit_vex3_prefix_bmi2 (data + l, 0, pp, vreg, dst, src);

	// Opcode byte (map is carried by VEX): F3
	data[l++] = 0xf3;

	// ModRM/SIB for (reg_code, src)
	int modrm = 0;
	if (src->type & OT_MEMORY) {
		// Only simple [base + disp] addressing here
		int base = src->regs[0];
		int disp = (int)(src->offset * src->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			// rip-relative unsupported here for VEX; use absolute disp32
			modrm = (0 << 6) | (reg_code << 3) | 5;
			data[l++] = (ut8)modrm;
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			if (disp >= -128 && disp <= 127) mod = 1; else mod = 2;
		}
		int rm = base & 7;
		modrm = (mod << 6) | (reg_code << 3) | rm;
		data[l++] = (ut8)modrm;
		if (mod == 1) {
			data[l++] = (ut8)disp;
		} else if (mod == 2) {
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
		}
	} else {
		modrm = 0xC0 | (reg_code << 3) | (src->reg & 7);
		data[l++] = (ut8)modrm;
	}
	return l;
}

// CRC32 r{32,64}, r/m{8,16,32,64}
static int opcrc32(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	// Determine src size
	bool is8 = (src->type & OT_BYTE);
	bool is16 = (src->type & OT_WORD);
	bool is32 = (src->type & OT_DWORD);
	bool is64 = (src->type & OT_QWORD);
	if (!(is8 || is16 || is32 || is64)) {
		return -1;
	}
	// Only 32/64-bit destination registers are valid
	bool dst64 = (dst->type & OT_QWORD) != 0;
	bool dst32 = (dst->type & OT_DWORD) != 0;
	if (!(dst32 || dst64)) {
		return -1;
	}
	int l = 0;
	// 16-bit source uses operand-size override 66
	if (is16) {
		data[l++] = 0x66;
	}
	// Mandatory F2 prefix
	data[l++] = 0xF2;
	// REX prefix as needed: W=1 for 64-bit dest (for r/m64 and r/m8 variants)
	ut8 rex = 0x40;
	bool need_rex = false;
	if (dst64) {
		rex |= 0x08; // W
		need_rex = true;
	}
	if (dst->extended) {
		rex |= 0x04; // R
		need_rex = true;
	}
	if ((src->type & OT_GPREG) && !(src->type & OT_MEMORY) && src->extended) {
		rex |= 0x01; // B for reg in r/m field
		need_rex = true;
	}
	if (need_rex) {
		data[l++] = rex;
	}
	// Opcode map and opcode
	data[l++] = 0x0f;
	data[l++] = 0x38;
	data[l++] = is8 ? 0xF0 : 0xF1;
	// ModRM/SIB
	if (src->type & OT_MEMORY) {
		int base = src->regs[0];
		int disp = (int)(src->offset * src->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			data[l++] = (ut8)((0 << 6) | ((dst->reg & 7) << 3) | 5);
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			mod = (disp >= -128 && disp <= 127) ? 1 : 2;
		}
		data[l++] = (ut8)((mod << 6) | ((dst->reg & 7) << 3) | (base & 7));
		if (base == X86R_ESP) {
			data[l++] = 0x24;
		}
		if (mod) {
			data[l++] = (ut8)disp;
			if (mod == 2) {
				data[l++] = (ut8)(disp >> 8);
				data[l++] = (ut8)(disp >> 16);
				data[l++] = (ut8)(disp >> 24);
			}
		}
	} else {
		data[l++] = (ut8)(0xC0 | ((dst->reg & 7) << 3) | (src->reg & 7));
	}
	return l;
}

// RDRAND r16/r32/r64: 66 0F C7 /6, 0F C7 /6, REX.W + 0F C7 /6
static int oprdrand(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 1) return -1;
	const Operand *dst = &op->operands[0];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) return -1;
	int l = 0;
	if (dst->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (dst->type & OT_QWORD) {
		ut8 rex = 0x48; // REX.W
		if (dst->extended) rex |= 0x01; // B for r/m field
		data[l++] = rex;
	} else if (dst->extended) {
		data[l++] = 0x41; // REX.B for r/m field extension
	}
	data[l++] = 0x0f;
	data[l++] = 0xC7;
	data[l++] = (ut8)(0xC0 | (6 << 3) | (dst->reg & 7));
	return l;
}

// RDSEED r16/r32/r64: 66 0F C7 /7, 0F C7 /7, REX.W + 0F C7 /7
static int oprdseed(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 1) return -1;
	const Operand *dst = &op->operands[0];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) return -1;
	int l = 0;
	if (dst->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (dst->type & OT_QWORD) {
		ut8 rex = 0x48; // REX.W
		if (dst->extended) rex |= 0x01; // B for r/m field
		data[l++] = rex;
	} else if (dst->extended) {
		data[l++] = 0x41; // REX.B
	}
	data[l++] = 0x0f;
	data[l++] = 0xC7;
	data[l++] = (ut8)(0xC0 | (7 << 3) | (dst->reg & 7));
	return l;
}

// [prefix] 0f opcode /r with a general purpose register and a register or memory
// operand in 64-bit mode (bsf, bsr, popcnt, lzcnt, tzcnt). prefix 0 for none.
static int op_0f_reg_rm64(ut8 *data, ut8 prefix, ut8 opcode, const Operand *reg, const Operand *rm) {
	if (!(reg->type & OT_GPREG & OT_REGTYPE) || (reg->type & (OT_MEMORY | OT_BYTE))) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = 0;
	int l = 0;
	int n;
	if (reg->type & OT_QWORD) {
		rex |= 8;
	}
	if (reg->extended) {
		rex |= 4;
	}
	if (rm->type & OT_MEMORY) {
		if (rm->explicit_size && !(rm->dest_size & reg->type & ALL_SIZE)) {
			return -1;
		}
		n = encode_mem (modrm, reg->reg, rm, &rex);
		if (rm->regs[0] != X86R_UNDEFINED && !(rm->reg_size & OT_QWORD)) {
			data[l++] = 0x67; // 32-bit address registers
		}
	} else {
		if (!(rm->type & OT_GPREG & OT_REGTYPE) || !(rm->type & reg->type & ALL_SIZE)) {
			return -1;
		}
		if (rm->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (reg->reg & 7) << 3 | (rm->reg & 7);
		n = 1;
	}
	if (n < 0) {
		return -1;
	}
	if (reg->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (prefix) {
		data[l++] = prefix;
	}
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = opcode;
	memcpy (data + l, modrm, n);
	return l + n;
}

// POPCNT reg, r/m
static int oppopcnt(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	if (a->config->bits == 64) {
		return op_0f_reg_rm64 (data, 0xf3, 0xb8, dst, src);
	}
	int l = 0;
	// operand-size prefix for 16-bit
	if (dst->type & OT_WORD) {
		data[l++] = 0x66;
	}
	// F3 prefix is mandatory
	data[l++] = 0xF3;
	data[l++] = 0x0f;
	data[l++] = 0xb8;
	if (src->type & OT_MEMORY) {
		int base = src->regs[0];
		int disp = (int)(src->offset * src->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			// disp32 only
			data[l++] = (ut8)(0x00 | (dst->reg << 3) | 5);
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			mod = (disp >= -128 && disp <= 127) ? 1 : 2;
		}
		data[l++] = (ut8)((mod << 6) | ((dst->reg & 7) << 3) | (base & 7));
		if (base == X86R_ESP) {
			data[l++] = 0x24;
		}
		if (mod) {
			data[l++] = (ut8)disp;
			if (mod == 2) {
				data[l++] = (ut8)(disp >> 8);
				data[l++] = (ut8)(disp >> 16);
				data[l++] = (ut8)(disp >> 24);
			}
		}
	} else {
		data[l++] = (ut8)(0xC0 | ((dst->reg & 7) << 3) | (src->reg & 7));
	}
	return l;
}

// LZCNT/TZCNT reg, r/m
static int opcntz(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (!(dst->type & OT_GPREG) || (dst->type & OT_MEMORY)) {
		return -1;
	}
	// select opcode byte from mnemonic
	ut8 opc = (!strcmp (op->mnemonic, "lzcnt")) ? 0xbd : 0xbc;
	if (a->config->bits == 64) {
		return op_0f_reg_rm64 (data, 0xf3, opc, dst, src);
	}
	int l = 0;
	if (dst->type & OT_WORD) {
		data[l++] = 0x66;
	}
	data[l++] = 0xF3; // required prefix
	data[l++] = 0x0f;
	data[l++] = opc;
	if (src->type & OT_MEMORY) {
		int base = src->regs[0];
		int disp = (int)(src->offset * src->offset_sign);
		int mod = 0;
		if (base == X86R_UNDEFINED) {
			data[l++] = (ut8)(0x00 | ((dst->reg & 7) << 3) | 5);
			data[l++] = (ut8)disp;
			data[l++] = (ut8)(disp >> 8);
			data[l++] = (ut8)(disp >> 16);
			data[l++] = (ut8)(disp >> 24);
			return l;
		}
		if (disp != 0) {
			mod = (disp >= -128 && disp <= 127) ? 1 : 2;
		}
		data[l++] = (ut8)((mod << 6) | ((dst->reg & 7) << 3) | (base & 7));
		if (base == X86R_ESP) {
			data[l++] = 0x24;
		}
		if (mod) {
			data[l++] = (ut8)disp;
			if (mod == 2) {
				data[l++] = (ut8)(disp >> 8);
				data[l++] = (ut8)(disp >> 16);
				data[l++] = (ut8)(disp >> 24);
			}
		}
	} else {
		data[l++] = (ut8)(0xC0 | ((dst->reg & 7) << 3) | (src->reg & 7));
	}
	return l;
}

static int process_16bit_group_1(RArchSession *a, ut8 *data, const Opcode *op, int op1) {
	is_valid_registers (op);
	return op_alu_imm (a->config->bits, data, op, op1 >> 3);
}

// add, or, adc, sbb, and, sub, xor and cmp with a register or memory operand and an immediate
// in 32 or 64-bit mode: 80 /ext ib, 83 /ext ib, 81 /ext iw/id, or 04/05 + (ext << 3) for al and eAX
static int op_alu_imm(int bits, ut8 *data, const Opcode *op, int ext) {
	const Operand *rm = &op->operands[0];
	ut32 size = rm->type & ALL_SIZE;
	if ((rm->type & OT_MEMORY) && rm->dest_size) {
		size = rm->dest_size & ALL_SIZE;
	}
	st64 imm = (st64)op->operands[1].immediate * op->operands[1].sign;
	const st64 min = (size == OT_BYTE)? ST8_MIN: (size == OT_WORD)? ST16_MIN: ST32_MIN;
	const st64 max = (size == OT_BYTE)? UT8_MAX: (size == OT_WORD)? UT16_MAX: (size == OT_DWORD)? UT32_MAX: ST32_MAX;
	if (op->operands_count != 2 || imm < min || imm > max) {
		return -1;
	}
	imm = (size == OT_BYTE)? (st8)imm: (size == OT_WORD)? (st16)imm: (size == OT_DWORD)? (st32)imm: imm;
	const bool imm8 = size == OT_BYTE || (imm >= ST8_MIN && imm <= ST8_MAX);
	int l = 0;
	if ((size == OT_BYTE || !imm8) && !(rm->type & OT_MEMORY) && rm->reg == X86R_EAX && !rm->extended
			&& (rm->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE)) {
		if (size == OT_BYTE) {
			data[l++] = 0x04 | ext << 3;
			data[l++] = (ut8)imm;
			return l;
		}
		if (opsize_prefix (bits, size)) {
			data[l++] = 0x66;
		} else if (size == OT_QWORD) {
			if (bits != 64) {
				return -1;
			}
			data[l++] = 0x48;
		}
		data[l++] = 0x05 | ext << 3;
	} else {
		l = op_rm_ext (bits, data, rm, ext, 0x80, imm8? 0x83: 0x81);
		if (l < 0) {
			return -1;
		}
	}
	if (imm8) {
		data[l++] = (ut8)imm;
	} else if (size == OT_WORD) {
		r_write_le16 (data + l, (ut16)imm);
		l += 2;
	} else {
		r_write_le32 (data + l, (ut32)imm);
		l += 4;
	}
	return l;
}

static int process_group_1(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (a->config->bits == 16 && (op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)) {
		const char *m = op->mnemonic;
		const int ext = !strcmp (m, "add")? 0: !strcmp (m, "or")? 1: !strcmp (m, "adc")? 2: !strcmp (m, "sbb")? 3
			: !strcmp (m, "and")? 4: !strcmp (m, "sub")? 5: !strcmp (m, "xor")? 6: !strcmp (m, "cmp")? 7: -1;
		if (ext >= 0) {
			return op_alu_imm (16, data, op, ext);
		}
	}
	int l = 0;
	int modrm = 0;
	int mod_byte = 0;
	int offset = 0;
	int mem_ref = 0;
	st32 immediate = 0;

	if (!op->operands[1].is_good_flag) {
		return -1;
	}
	if (!strcmp (op->mnemonic, "adc")) {
		modrm = 2;
	} else if (!strcmp (op->mnemonic, "add")) {
		modrm = 0;
	} else if (!strcmp (op->mnemonic, "or")) {
		modrm = 1;
	} else if (!strcmp (op->mnemonic, "and")) {
		modrm = 4;
	} else if (!strcmp (op->mnemonic, "xor")) {
		modrm = 6;
	} else if (!strcmp (op->mnemonic, "sbb")) {
		modrm = 3;
	} else if (!strcmp (op->mnemonic, "sub")) {
		modrm = 5;
	} else if (!strcmp (op->mnemonic, "cmp")) {
		modrm = 7;
	}
	if (a->config->bits != 16) {
		return op_alu_imm (a->config->bits, data, op, modrm);
	}
	immediate = op->operands[1].immediate * op->operands[1].sign;

	ut32 op0type = op->operands[0].type;
	if (op0type & OT_DWORD || op0type & OT_QWORD) {
		if ((st64)op->operands[1].immediate < 128) {
			data[l++] = 0x83;
		} else if (op->operands[0].reg != X86R_EAX || op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x81;
		}
	} else if (op0type & OT_BYTE) {
		if ((st64)op->operands[1].immediate > 255) {
			R_LOG_ERROR ("Immediate exceeds bounds");
			return -1;
		}
		if (op->operands[0].rex_prefixed) {
			data[l++] = 0x40;
		} else if (op->operands[0].extended) {
			data[l++] = 0x41;
		}
		data[l++] = 0x80;
	}
	if (op->operands[0].type & OT_MEMORY) {
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (op->operands[0].offset || op->operands[0].regs[0] == X86R_EBP) {
			mod_byte = 1;
		}
		if (offset < ST8_MIN || offset > ST8_MAX) {
			mod_byte = 2;
		}
		int reg0 = op->operands[0].regs[0];
		if (reg0 == -1) {
			mem_ref = 1;
			reg0 = 5;
			mod_byte = 0;
		}
		data[l++] = mod_byte << 6 | modrm << 3 | reg0;
		if (op->operands[0].regs[0] == X86R_ESP) {
			data[l++] = 0x24;
		}
		if (mod_byte || mem_ref) {
			data[l++] = offset;
			if (mod_byte == 2 || mem_ref) {
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
		}
	} else {
		if (op->operands[1].immediate > 127 && op->operands[0].reg == X86R_EAX) {
			data[l++] = 5 | modrm << 3 | op->operands[0].reg;
		} else {
			mod_byte = 3;
			data[l++] = mod_byte << 6 | modrm << 3 | op->operands[0].reg;
		}

	}

	data[l++] = immediate;
	if ((immediate > 127 || immediate < -128) && (op->operands[0].type & (OT_DWORD | OT_QWORD))) {
		data[l++] = immediate >> 8;
		data[l++] = immediate >> 16;
		data[l++] = immediate >> 24;
	}
	return l;
}

static int process_group_2(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int modrm = 0;
	int mod_byte = 0;
	int reg0 = 0;

	if (!strcmp (op->mnemonic, "rol")) {
		modrm = 0;
	} else if (!strcmp (op->mnemonic, "ror")) {
		modrm = 1;
	} else if (!strcmp (op->mnemonic, "rcl")) {
		modrm = 2;
	} else if (!strcmp (op->mnemonic, "rcr")) {
		modrm = 3;
	} else if (!strcmp (op->mnemonic, "shl")) {
		modrm = 4;
	} else if (!strcmp (op->mnemonic, "shr")) {
		modrm = 5;
	} else if (!strcmp (op->mnemonic, "sal")) {
		modrm = 4;
	} else if (!strcmp (op->mnemonic, "sar")) {
		modrm = 7;
	}

	st32 immediate = op->operands[1].immediate * op->operands[1].sign;
	if (immediate > 255 || immediate < -128) {
		R_LOG_ERROR ("Immediate exceeds bounds");
		return -1;
	}

	if (a->config->bits != 16) {
		const Operand *count = &op->operands[1];
		bool by_cl = false;
		if (op->operands_count == 1) {
			immediate = 1;
		} else if (op->operands_count != 2 || (count->type & OT_MEMORY)) {
			return -1;
		} else if ((count->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE)) {
			if (!(count->type & OT_BYTE) || count->reg != X86R_CL || count->extended) {
				return -1;
			}
			by_cl = true;
		} else if (!(count->type & OT_CONSTANT)) {
			return -1;
		}
		const ut8 opcode8 = by_cl? 0xd2: (immediate == 1)? 0xd0: 0xc0;
		l = op_rm_ext (a->config->bits, data, &op->operands[0], modrm, opcode8, opcode8 + 1);
		if (l < 0) {
			return -1;
		}
		if (!by_cl && immediate != 1) {
			data[l++] = immediate;
		}
		return l;
	}

	if (op->operands[0].type & (OT_DWORD | OT_QWORD)) {
		if (op->operands[1].type & (OT_GPREG | OT_BYTE)) {
			data[l++] = 0xd3;
		} else if (immediate == 1) {
			data[l++] = 0xd1;
		} else {
			data[l++] = 0xc1;
		}
	} else if (op->operands[0].type & OT_BYTE) {
		const Operand *o = &op->operands[0];
		if (o->regs[0] != -1 && o->regs[1] != -1) {
			data[l++] = 0xc0;
			data[l++] = 0x44;
			data[l++] = o->regs[0] | (o->regs[1]<<3);
			data[l++] = (ut8)((o->offset*o->offset_sign) & 0xff);
			data[l++] = immediate;
			return l;
		} else if (op->operands[1].type & (OT_GPREG | OT_WORD)) {
			data[l++] = 0xd2;
		} else if (immediate == 1) {
			data[l++] = 0xd0;
		} else {
			data[l++] = 0xc0;
		}
	}
	if (op->operands[0].type & OT_MEMORY) {
		reg0 = op->operands[0].regs[0];
		mod_byte = 0;
	} else {
		reg0 = op->operands[0].reg;
		mod_byte = 3;
	}
	data[l++] = mod_byte << 6 | modrm << 3 | reg0;
	if (immediate != 1 && !(op->operands[1].type & OT_GPREG)) {
		data[l++] = immediate;
	}
	return l;
}

static int process_1byte_op(RArchSession *a, ut8 *data, const Opcode *op, int op1) {
	is_valid_registers (op);
	int l = 0;
	int mod_byte = 0;
	int reg = 0;
	int rm = 0;
	int rex = 0;
	int mem_ref = 0;
	st32 offset = 0;
	int ebp_reg = 0;

	const int bits = a->config->bits;
	int i;
	for (i = 0; i < 2; i++) {
		const Operand *mem = &op->operands[i];
		const Operand *reg = &op->operands[1 - i];
		const bool absolute = mem->regs[0] == X86R_UNDEFINED && mem->regs[1] == X86R_UNDEFINED;
		if (mem->type & OT_MEMORY && !(mem->type & OT_REGTYPE & OT_SEGMENTREG)
				&& (absolute? bits != 16: use_op_reg_mem (bits, mem))
				&& reg->type & OT_REGTYPE & OT_GPREG && !(reg->type & OT_MEMORY)) {
			// op1 is r/m8, r8; +1 r/m, r; +2 r8, r/m8; +3 r, r/m
			return op_reg_mem (bits, data, reg, mem, op1 + i * 2 + ((reg->type & OT_BYTE)? 0: 1));
		}
	}
	if (!op->operands[1].is_good_flag) {
		return -1;
	}
	if (op->operands[0].rex_prefixed) {
		data[l++] = 0x40;
	}
	if (op->operands[0].reg == X86R_AL && op->operands[1].type & OT_CONSTANT) {
		if (bits != 16) {
			return op_alu_imm (bits, data, op, op1 >> 3);
		}
		data[l++] = op1 + 4;
		data[l++] = op->operands[1].immediate * op->operands[1].sign;
		return l;
	}

	if (bits == 64) {
		if (!(op->operands[0].type & op->operands[1].type)) {
			return -1;
		}
	}

	if (bits == 64 && ((op->operands[0].type & OT_QWORD) | (op->operands[1].type & OT_QWORD))) {
		if (op->operands[0].extended) {
				rex = 1;
		}
		if (op->operands[1].extended) {
			rex += 4;
		}
		data[l++] = 0x48 | rex;
	}

	if (op->operands[0].type & OT_MEMORY && op->operands[1].type & OT_REGALL) {
		if (bits == 64 && (op->operands[0].type & OT_DWORD)
				&& (op->operands[1].type & OT_DWORD)) {
			data[l++] = 0x67;
		}
		if (op->operands[0].type & OT_BYTE && op->operands[1].type & OT_BYTE) {
			data[l++] = op1;
		} else if (op->operands[0].type & (OT_DWORD | OT_QWORD)
				&& op->operands[1].type & (OT_DWORD | OT_QWORD)) {
			data[l++] = op1 + 0x1;
		} else {
			R_LOG_ERROR ("mismatched operand sizes");
			return -1;
		}
		reg = op->operands[1].reg;
		rm = op->operands[0].regs[0];
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (rm == -1) {
			rm = 5;
			mem_ref = 1;
		} else {
			if (offset) {
				mod_byte = 1;
				if (offset < ST8_MIN || offset > ST8_MAX) {
					mod_byte = 2;
				}
			} else if (op->operands[0].regs[1] != X86R_UNDEFINED) {
				rm = 4;
				offset = op->operands[0].regs[1] << 3;
			}
		}
	} else if (op->operands[0].type & OT_REGALL) {
		if (op->operands[1].type & OT_MEMORY) {
			if (op->operands[0].type & OT_BYTE && op->operands[1].type & OT_BYTE) {
				data[l++] = op1 + 0x2;
			} else if (op->operands[0].type & (OT_DWORD | OT_QWORD)
					&& op->operands[1].type & (OT_DWORD | OT_QWORD)) {
				data[l++] = op1 + 0x3;
			} else {
				R_LOG_ERROR ("mismatched operand sizes");
				return -1;
			}
			reg = op->operands[0].reg;
			rm = op->operands[1].regs[0];

			if (op->operands[1].scale[0] > 1) {
				if (op->operands[1].regs[1] != X86R_UNDEFINED) {
					data[l++] = op->operands[0].reg << 3 | 4;
					data[l++] = getsib (op->operands[1].scale[0]) << 6
							| op->operands[1].regs[0] << 3
							| op->operands[1].regs[1];
					return l;
				}
				data[l++] = op->operands[0].reg << 3 | 4; // 4 = SIB
				data[l++] = getsib (op->operands[1].scale[0]) << 6
						| op->operands[1].regs[0] << 3
						| 5;
				data[l++] = op->operands[1].offset * op->operands[1].offset_sign;
				data[l++] = 0;
				data[l++] = 0;
				data[l++] = 0;
				return l;
			}
			offset = op->operands[1].offset * op->operands[1].offset_sign;
			if (offset) {
				mod_byte = 1;
				if (offset < ST8_MIN || offset > ST8_MAX) {
					mod_byte = 2;
				}
			}
		} else if (op->operands[1].type & OT_REGALL) {
			// REX.R / REX.B for r8-r15 in 8, 16 and 32 bit forms (64 bit ones got REX.W above)
			const int rex_rb = (op->operands[1].extended ? 4 : 0) | (op->operands[0].extended ? 1 : 0);
			if (op->operands[0].type & OT_BYTE && op->operands[1].type & OT_BYTE) {
				if (op->operands[0].rex_prefixed) {
					data[l - 1] |= rex_rb;
				} else if (rex_rb || op->operands[1].rex_prefixed) {
					data[l++] = 0x40 | rex_rb;
				}
				data[l++] = op1;
			} else if (op->operands[0].type & (OT_WORD | OT_DWORD) && op->operands[1].type & (OT_WORD | OT_DWORD)) {
				if (opsize_prefix (bits, op->operands[0].type & ALL_SIZE)) {
					data[l++] = 0x66;
				}
				if (rex_rb) {
					data[l++] = 0x40 | rex_rb;
				}
				data[l++] = op1 + 0x1;
			}
			if (bits == 64) {
				if (op->operands[0].type & OT_QWORD &&
					op->operands[1].type & OT_QWORD) {
					data[l++] = op1 + 0x1;
				}
			}
			mod_byte = 3;
			reg = op->operands[1].reg;
			rm = op->operands[0].reg;
		}
	}
	if (op->operands[0].regs[0] == X86R_EBP || op->operands[1].regs[0] == X86R_EBP) {
		//reg += 8;
		ebp_reg = 1;
	}
	data[l++] = mod_byte << 6 | reg << 3 | rm;

	if (op->operands[0].regs[0] == X86R_ESP || op->operands[1].regs[0] == X86R_ESP) {
		data[l++] = 0x24;
	}
	if (offset || mem_ref || ebp_reg) {
	// if ((mod_byte > 0 && mod_byte < 3) || mem_ref) {
		data[l++] = offset;
		if (mod_byte == 2 || mem_ref) {
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
		}
	}
	return l;
}

static int opadc(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x10);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x10);
}

static int opadd(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x00);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x00);
}

static int opand(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x20);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x20);
}

static int opcmp(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x38);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x38);
}

static int opsub(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x28);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x28);
}

static int opor(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x08);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x08);
}

// r/m, reg: 0f opcode8 /r for bytes, 0f opcode8+1 /r otherwise (xadd, cmpxchg)
static int op_0f_rm_reg(RArchSession *a, ut8 *data, const Opcode *op, ut8 opcode8) {
	is_valid_registers (op);
	const int bits = a->config->bits;
	const Operand *rm = &op->operands[0];
	const Operand *reg = &op->operands[1];
	if (op->operands_count != 2 || !(reg->type & OT_GPREG & OT_REGTYPE) || (reg->type & OT_MEMORY)) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = 0;
	int l = 0;
	int n;
	if (reg->type & OT_QWORD) {
		rex |= 8;
	}
	if (reg->extended) {
		rex |= 4;
	}
	if (rm->type & OT_MEMORY) {
		// the parser leaves explicit_size unset when the address has no register
		const bool absolute = rm->regs[0] == X86R_UNDEFINED && rm->regs[1] == X86R_UNDEFINED;
		if ((rm->explicit_size || (absolute && rm->dest_size)) && !(rm->dest_size & reg->type & ALL_SIZE)) {
			return -1;
		}
		if (bits == 32 && absolute) {
			modrm[0] = (reg->reg & 7) << 3 | 5;
			r_write_le32 (modrm + 1, (ut32)(rm->offset * rm->offset_sign));
			n = 5;
		} else if (use_op_reg_mem (bits, rm)) {
			n = encode_mem (modrm, reg->reg, rm, &rex);
		} else {
			return -1;
		}
		if (bits == 64 && rm->regs[0] != X86R_UNDEFINED && !(rm->reg_size & OT_QWORD)) {
			data[l++] = 0x67; // 32-bit address registers
		}
	} else {
		if (!(rm->type & OT_GPREG & OT_REGTYPE) || !(rm->type & reg->type & ALL_SIZE)) {
			return -1;
		}
		if (rm->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (reg->reg & 7) << 3 | (rm->reg & 7);
		n = 1;
	}
	const bool rex_needed = rex || reg->rex_prefixed || rm->rex_prefixed;
	if (n < 0 || (bits != 64 && rex_needed)) {
		return -1;
	}
	if (rex_needed && (((reg->type & OT_BYTE) && reg->reg >= 4 && !reg->rex_prefixed && !reg->extended)
			|| (!(rm->type & OT_MEMORY) && (rm->type & OT_BYTE) && rm->reg >= 4 && !rm->rex_prefixed && !rm->extended))) {
		return -1; // ah, ch, dh and bh can't be encoded with a REX prefix
	}
	if (!(reg->type & OT_BYTE) && ((bits == 16) != !!(reg->type & OT_WORD))) {
		data[l++] = 0x66;
	}
	if (rex_needed) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = (reg->type & OT_BYTE)? opcode8: opcode8 + 1;
	memcpy (data + l, modrm, n);
	return l + n;
}

static int opxadd(RArchSession *a, ut8 *data, const Opcode *op) {
	return op_0f_rm_reg (a, data, op, 0xc0);
}

static int opcmpxchg(RArchSession *a, ut8 *data, const Opcode *op) {
	return op_0f_rm_reg (a, data, op, 0xb0);
}

static int opxor(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count < 2) {
		return -1;
	}
	if (op->operands[0].type == 0x80 && op->operands[0].reg == X86R_UNDEFINED) {
		return -1;
	}
	if (op->operands[1].type == 0x80 && op->operands[0].reg == X86R_UNDEFINED) {
		return -1;
	}
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x30);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x30);
}

static int opneg(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 3, 0xf6, 0xf7);
	}
	int l = 0;

	if ((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)) {
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
		} else if (op->operands[0].type & OT_QWORD)  {
			data[l++] = 0x48;
		}

		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			data[l++] = 0xf7;
		}
		data[l++] = 0xd8 | op->operands[0].reg;
		return l;
	}
	return -1;
}

static int endbr64(RArchSession *a, ut8 *data, const Opcode *op) {
	memcpy (data, "\xf3\x0f\x1e\xfa", 4);
	return 4;
}

static int endbr32(RArchSession *a, ut8 *data, const Opcode *op) {
	memcpy (data, "\xf3\x0f\x1e\xfb", 4);
	return 4;
}

static int opnot(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 2, 0xf6, 0xf7);
	}
	int l = 0;

	if (op->operands[0].reg == X86R_UNDEFINED)  {
		return -1;
	}

	int size = op->operands[0].type & ALL_SIZE;
	if (op->operands[0].explicit_size) {
		size = op->operands[0].dest_size;
	}
	//rex prefix
	int rex = 1 << 6;
	bool use_rex = false;
	if (size & OT_QWORD) {			//W field
		use_rex = true;
		rex |= 1 << 3;
	}
	if (op->operands[0].extended) {		//B field
		use_rex = true;
		rex |= 1;
	}

	if (use_rex) {
		data[l++] = rex;
	}
	data[l++] = 0xf7;
	data[l++] = 0xd0 | op->operands[0].reg;

	return l;
}

static int opsbb(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type & OT_CONSTANT) {
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& op->operands[0].type & OT_WORD) {
			return process_16bit_group_1 (a, data, op, 0x18);
		}
		if (!is_al_reg (&op->operands[0])) {
			return process_group_1 (a, data, op);
		}
	}
	return process_1byte_op (a, data, op, 0x18);
}

static int opbs(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	if (a->config->bits >= 32 && op->operands[1].type & OT_MEMORY && op->operands[1].reg_size & OT_WORD) {
		return -1;
	}
	if (!(op->operands[1].type & OT_MEMORY)
			&& !((op->operands[0].type & ALL_SIZE)
				== (op->operands[1].type & ALL_SIZE))) {
		return -1;
	}
	if (!(op->operands[0].type & OT_GPREG) || (op->operands[0].type & OT_MEMORY)) {
		return -1;
	}
	if (a->config->bits == 64) {
		return op_0f_reg_rm64 (data, strcmp (op->mnemonic, "tzcnt")? 0: 0xf3,
			strcmp (op->mnemonic, "bsr")? 0xbc: 0xbd, &op->operands[0], &op->operands[1]);
	}

	// Prefixes and operand/address size handling
	if (!strcmp (op->mnemonic, "tzcnt")) {
		data[l++] = 0xf3;
	}
	if (op->operands[0].type & OT_WORD) {
		data[l++] = 0x66;
	}

	// Opcode 0F BC (BSF/TZCNT) / 0F BD (BSR)
	data[l++] = 0x0f;
	if (!strcmp (op->mnemonic, "bsr")) {
		data[l++] = 0xbd;
	} else {
		data[l++] = 0xbc;
	}

	// Build ModRM/SIB depending on r/m (second operand)
	if (op->operands[1].type & OT_GPREG && !(op->operands[1].type & OT_MEMORY)) {
		// register source: mod=11, reg=dest, r/m=src
		data[l++] = 0xc0 | (op->operands[0].reg << 3) | (op->operands[1].reg & 7);
		return l;
	}

	// memory source
	int base = op->operands[1].regs[0];
	int index = op->operands[1].regs[1];
	int disp = (int)(op->operands[1].offset * op->operands[1].offset_sign);
	int mod = 0;
	int rm = 0;
	bool use_sib = false;
	ut8 sib = 0;

	if (base == X86R_UNDEFINED) {
		// disp32 only: rm = 101, mod = 00, followed by disp32
		rm = 5;
		mod = 0;
	} else {
		rm = base;
		if (disp != 0) {
			if (disp >= -128 && disp <= 127) {
				mod = 1;
			} else {
				mod = 2;
			}
		}
		if (index != X86R_UNDEFINED) {
			use_sib = true;
			int sc = getsib (op->operands[1].scale[1]);
			sib = (ut8)((sc << 6) | ((index & 7) << 3) | (rm & 7));
			rm = 4; // use SIB
		} else if (rm == X86R_ESP) {
			use_sib = true;
			sib = 0x24; // [esp] no index
			rm = 4;
		}
		// [ebp] alone is encoded as [ebp + disp8 = 0]
		if (rm == 5 && mod == 0 && !use_sib) {
			mod = 1;
			disp = 0;
		}
	}

	data[l++] = (ut8)((mod << 6) | ((op->operands[0].reg & 7) << 3) | (rm & 7));
	if (use_sib) {
		data[l++] = sib;
	}
	if (base == X86R_UNDEFINED) {
		// absolute disp32
		data[l++] = (ut8)disp;
		data[l++] = (ut8)(disp >> 8);
		data[l++] = (ut8)(disp >> 16);
		data[l++] = (ut8)(disp >> 24);
	} else if (mod == 1) {
		data[l++] = (ut8)disp;
	} else if (mod == 2) {
		data[l++] = (ut8)disp;
		data[l++] = (ut8)(disp >> 8);
		data[l++] = (ut8)(disp >> 16);
		data[l++] = (ut8)(disp >> 24);
	}

	return l;
}

static int opbswap(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	if (op->operands[0].type & OT_REGALL) {
		is_valid_registers (op);
		if (op->operands[0].reg == X86R_UNDEFINED) {
			return -1;
		}

		if (op->operands[0].type & OT_QWORD) {
			if (op->operands[0].extended) {
				data[l++] = 0x49;
			} else {
				data[l++] = 0x48;
			}
			data[l++] = 0x0f;
			data[l++] = 0xc8 + op->operands[0].reg;
		} else if (op->operands[0].type & OT_DWORD) {
			if (op->operands[0].extended) {
				data[l++] = 0x41;
			}
			data[l++] = 0x0f;
			data[l++] = 0xc8 + op->operands[0].reg;
		} else {
			return -1;
		}
	}
	return l;
}

static int opcall(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int immediate = 0;
	int offset = 0;
	int mod = 0;

	if ((op->operands[0].type & (OT_GPREG | OT_MEMORY)) && a->config->bits != 16) {
		return op_rm_near (a->config->bits, data, &op->operands[0], 2, 0xff);
	}
	if ((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)) {
		if (op->operands[0].reg == X86R_UNDEFINED) {
			return -1;
		}
		if (a->config->bits == 64 && op->operands[0].extended) {
			data[l++] = 0x41;
		}
		data[l++] = 0xff;
		mod = 3;
		data[l++] = mod << 6 | 2 << 3 | op->operands[0].reg;
	} else if (op->operands[0].type & OT_MEMORY) {
		// Memory-indirect CALL: handles [reg + disp], [disp32], and RIP-relative (x86-64)
		if (a->config->bits == 64 && op->operands[0].extended) {
			data[l++] = 0x41;
		}
		data[l++] = 0xff;
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (offset) {
			mod = 1;
			if (offset > 127 || offset < -128) {
				mod = 2;
			}
		}
		int reg0 = op->operands[0].regs[0];
		// Special case: RIP-relative in 64-bit: call [rip+disp32]
		if (reg0 == 8) { // X86R_RIP
			mod = 2;
			data[l++] = 0x15;
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
			return l;
		}
		// Absolute disp32 (no base register): call dword [0xNNNNNNNN]
		if (reg0 == X86R_UNDEFINED) {
			// Only valid/expected in 32-bit mode; reject on 64-bit
			if (a->config->bits == 64) {
				return -1;
			}
			mod = 0;
			data[l++] = (mod << 6) | (2 << 3) | 5; // rm=101b -> disp32
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
			return l;
		}
		// General [reg + disp] addressing
		data[l++] = (mod << 6) | (2 << 3) | reg0;
		// SIB needed for ESP/RSP base
		if (reg0 == X86R_ESP) {
			data[l++] = 0x24;
		}
		if (mod) {
			data[l++] = offset;
			if (mod == 2) {
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
		}
	} else {
		ut64 instr_offset = op->addr;
		data[l++] = 0xe8;
		immediate = op->operands[0].immediate * op->operands[0].sign;
		immediate -= instr_offset + 5;
		data[l++] = immediate;
		data[l++] = immediate >> 8;
		data[l++] = immediate >> 16;
		data[l++] = immediate >> 24;
	}
	return l;
}

static int opcmov(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int mod_byte = 0;
	int offset = 0;

	if (op->operands[0].type & OT_MEMORY || op->operands[1].type & OT_CONSTANT) {
		return -1;
	}

	if (op->operands[0].type & OT_WORD) {
		data[l++] = 0x66;
	}
	// REX.W for 64 bit operands, REX.R / REX.B for r8-r15 (the memory base has no extended flag)
	int rex = 0;
	if (a->config->bits == 64 && op->operands[0].type & OT_QWORD) {
		rex |= 8;
	}
	if (op->operands[0].extended) {
		rex |= 4;
	}
	if (!(op->operands[1].type & OT_MEMORY) && op->operands[1].extended) {
		rex |= 1;
	}
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	char *cmov = op->mnemonic + 4;
	if (!strcmp (cmov, "o")) {
		data[l++] = 0x40;
	} else if (!strcmp (cmov, "no")) {
		data [l++] = 0x41;
	} else if (!strcmp (cmov, "b")
			|| !strcmp (cmov, "c")
			|| !strcmp (cmov, "nae")) {
		data [l++] = 0x42;
	} else if (!strcmp (cmov, "ae")
			|| !strcmp (cmov, "nb")
			|| !strcmp (cmov, "nc")) {
		data [l++] = 0x43;
	} else if (!strcmp (cmov, "e")
			|| !strcmp (cmov, "z")) {
		data [l++] = 0x44;
	} else if (!strcmp (cmov, "ne")
			|| !strcmp (cmov, "nz")) {
		data [l++] = 0x45;
	} else if (!strcmp (cmov, "be")
			|| !strcmp (cmov, "na")) {
		data [l++] = 0x46;
	} else if (!strcmp (cmov, "a")
			|| !strcmp (cmov, "nbe")) {
		data [l++] = 0x47;
	} else if (!strcmp (cmov, "s")) {
		data [l++] = 0x48;
	} else if (!strcmp (cmov, "ns")) {
		data [l++] = 0x49;
	} else if (!strcmp (cmov, "p")
			|| !strcmp (cmov, "pe")) {
		data [l++] = 0x4a;
	} else if (!strcmp (cmov, "np")
			|| !strcmp (cmov, "po")) {
		data [l++] = 0x4b;
	} else if (!strcmp (cmov, "l")
			|| !strcmp (cmov, "nge")) {
		data [l++] = 0x4c;
	} else if (!strcmp (cmov, "ge")
			|| !strcmp (cmov, "nl")) {
		data [l++] = 0x4d;
	} else if (!strcmp (cmov, "le")
			|| !strcmp (cmov, "ng")) {
		data [l++] = 0x4e;
	} else if (!strcmp (cmov, "g")
			|| !strcmp (cmov, "nle")) {
		data [l++] = 0x4f;
	}

	const Operand *mem = &op->operands[1];
	const bool absolute = mem->regs[0] == X86R_UNDEFINED && mem->regs[1] == X86R_UNDEFINED;
	if ((mem->type & OT_MEMORY) && (use_op_reg_mem (a->config->bits, mem) || (a->config->bits == 32 && absolute))) {
		// op_reg_mem writes the prefixes, REX, ModRM, SIB and displacement around 0x0f, the condition goes after it
		const ut8 cc = data[l - 1];
		Operand m = *mem;
		if (m.scale[0] == 2 && m.regs[1] == X86R_UNDEFINED) {
			// [reg*2] as [reg+reg], without the disp32 a lone index needs
			m.scale[0] = m.scale[1] = 1;
			m.regs[1] = m.regs[0];
			m.regs_ext[1] = m.regs_ext[0];
		}
		ut8 enc[16];
		int n = op_reg_mem (a->config->bits, enc, &op->operands[0], &m, 0x0f);
		if (n < 0) {
			return -1;
		}
		int p = 0;
		while (enc[p] != 0x0f) {
			p++;
		}
		memcpy (data, enc, p + 1);
		data[p + 1] = cc;
		memcpy (data + p + 2, enc + p + 1, n - p - 1);
		return n + 1;
	}

	if (op->operands[0].type & OT_REGALL) {
		if (op->operands[1].type & OT_MEMORY) {
			if (op->operands[1].scale[0] > 1) {
				if (op->operands[1].regs[1] != X86R_UNDEFINED) {
					data[l++] = op->operands[0].reg << 3 | 4;
					data[l++] = getsib (op->operands[1].scale[0]) << 6
							| op->operands[1].regs[0] << 3
							| op->operands[1].regs[1];
					return l;
				}
				offset = op->operands[1].offset * op->operands[1].offset_sign;

				if (op->operands[1].scale[0] == 2 && offset) {
					data[l++] = 0x40 | op->operands[0].reg << 3 | 4; // 4 = SIB
				} else {
					data[l++] = op->operands[0].reg << 3 | 4; // 4 = SIB
				}


				if (op->operands[1].scale[0] == 2) {
					data[l++] = op->operands[1].regs[0] << 3 | op->operands[1].regs[0];

				} else {
					data[l++] = getsib (op->operands[1].scale[0]) << 6
							| op->operands[1].regs[0] << 3
							| 5;
				}

				if (offset) {
					data[l++] = offset;
					if (offset < ST8_MIN || offset > ST8_MAX) {
						data[l++] = offset >> 8;
						data[l++] = offset >> 16;
						data[l++] = offset >> 24;
					}
				}
				return l;
			}
			if (op->operands[1].regs[1] != X86R_UNDEFINED) {
				data[l++] = op->operands[0].reg << 3 | 4;
				data[l++] = op->operands[1].regs[1] << 3 | op->operands[1].regs[0];
				return l;
			}

			offset = op->operands[1].offset * op->operands[1].offset_sign;
			if (op->operands[1].offset || op->operands[1].regs[0] == X86R_EBP) {
				mod_byte = 1;
			}
			if (offset < ST8_MIN || offset > ST8_MAX) {
				mod_byte = 2;
			}

			data[l++] = mod_byte << 6 | op->operands[0].reg << 3 | op->operands[1].regs[0];

			if (mod_byte) {
				data[l++] = offset;
				if (mod_byte == 2) {
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			}
		} else {
			data[l++] = 0xc0 | op->operands[0].reg << 3 | op->operands[1].reg;
		}
	}

	return l;
}

// movsxd r64, r/m32 (REX.W 63 /r)
static int opmovsxd(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (a->config->bits != 64 || op->operands_count != 2 || (dst->type & OT_MEMORY)
			|| !(dst->type & OT_GPREG & OT_REGTYPE) || !(dst->type & (OT_DWORD | OT_QWORD))) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = (dst->type & OT_QWORD)? 8: 0;
	if (dst->extended) {
		rex |= 4;
	}
	int n;
	int l = 0;
	if (src->type & OT_MEMORY) {
		if (src->explicit_size && !(src->dest_size & OT_DWORD)) {
			return -1;
		}
		n = encode_mem (modrm, dst->reg, src, &rex);
		if (n < 0) {
			return -1;
		}
		if (src->regs[0] != X86R_UNDEFINED && !(src->reg_size & OT_QWORD)) {
			data[l++] = 0x67; // 32-bit address registers
		}
	} else {
		if (!(src->type & OT_GPREG & OT_REGTYPE) || !(src->type & OT_DWORD)) {
			return -1;
		}
		if (src->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (dst->reg & 7) << 3 | (src->reg & 7);
		n = 1;
	}
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x63;
	memcpy (data + l, modrm, n);
	return l + n;
}

static int opmovx(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int word = 0;
	char *movx = op->mnemonic + 3;

	// Allow reg, r/m8 and reg, r/m16 encodings
	if (!(op->operands[0].type & OT_REGTYPE)) {
		return -1;
	}
	if (!((op->operands[1].type & OT_MEMORY) || (op->operands[1].type & OT_REGTYPE))) {
		return -1;
	}
	if (op->operands[1].type & OT_WORD) {
		word = 1;
	}

	// Decide opcode first
	ut8 opc = 0;
	if (!strcmp (movx, "zx")) {
		opc = 0xb6 + word;
	} else if (!strcmp (movx, "sx")) {
		opc = 0xbe + word;
	}

	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	const int bits = a->config->bits;
	// r16/r32/r64 from an 8 or 16-bit register or memory operand
	if (op->operands_count != 2 || (dst->type & (OT_MEMORY | OT_BYTE)) || !(dst->type & OT_GPREG & OT_REGTYPE)) {
		return -1;
	}
	if (opc == 0xbe && (dst->type & OT_QWORD)
			&& ((src->type & OT_MEMORY)? (src->explicit_size && (src->dest_size & OT_DWORD)): (src->type & OT_DWORD))) {
		return opmovsxd (a, data, op); // movsx r64, r/m32 is movsxd
	}
	if (src->type & OT_MEMORY) {
		if (src->explicit_size && !(src->dest_size & (OT_BYTE | OT_WORD))) {
			return -1;
		}
	} else if (!(src->type & (OT_BYTE | OT_WORD))) {
		return -1;
	}
	if ((src->type & OT_MEMORY) && use_op_reg_mem (bits, src)) {
		// [base + index * scale + disp], RIP-relative and absolute operands
		ut8 modrm[16];
		ut8 rex = 0;
		if (dst->type & OT_QWORD) {
			rex |= 8;
		}
		if (dst->extended) {
			rex |= 4;
		}
		int n = encode_mem (modrm, dst->reg, src, &rex);
		if (n < 0 || (bits == 32 && rex)) {
			return -1;
		}
		if (bits == 64 && src->regs[0] != X86R_UNDEFINED && !(src->reg_size & OT_QWORD)) {
			data[l++] = 0x67; // 32-bit address registers
		}
		if (dst->type & OT_WORD) {
			data[l++] = 0x66;
		}
		if (rex) {
			data[l++] = 0x40 | rex;
		}
		data[l++] = 0x0f;
		data[l++] = opc;
		memcpy (data + l, modrm, n);
		return l + n;
	}

	// Build addressing info first
	bool mem = (op->operands[1].type & OT_MEMORY) != 0;
	int base = mem ? op->operands[1].regs[0] : 0;
	int off = mem ? (int)(op->operands[1].offset * op->operands[1].offset_sign) : 0;
	int mod = 0;
	int rm = 0;
	bool use_sib = false;
	ut8 sib = 0;

	if (mem) {
		rm = (base == X86R_UNDEFINED) ? 5 : (base & 7);
		if (base != X86R_UNDEFINED) {
			if (off != 0) {
				mod = (off >= -128 && off <= 127) ? 1 : 2;
			}
			if (mod == 0 && rm == 5) {
				mod = 1; off = 0; // [rbp]/[r13] needs disp8 = 0
			}
			if (rm == 4) {
				use_sib = true; sib = 0x24; rm = 4; // [rsp]
			}
		}
	} else {
		rm = op->operands[1].reg & 7;
		mod = 3;
	}

	// Compute REX after determining rm/base
	bool need_rex = false;
	ut8 rex = 0x40;
	if (a->config->bits == 64 && (op->operands[0].type & OT_QWORD)) {
		rex |= 0x08; // W
		need_rex = true;
	}
	if (op->operands[0].extended) {
		rex |= 0x04; // R
		need_rex = true;
	}
	if (!mem) {
		if ((op->operands[1].type & OT_GPREG) && op->operands[1].extended) {
			rex |= 0x01; // B for r/m reg
			need_rex = true;
		}
		if (src->rex_prefixed) {
			need_rex = true; // sil, dil, spl and bpl
		} else if (need_rex && (src->type & OT_BYTE) && src->reg >= 4 && !src->extended) {
			return -1; // ah, ch, dh and bh can't be encoded with a REX prefix
		}
	} else {
		// Do not set REX.B for memory base without explicit extended flag support.
		// Memory operands here do not carry per-base extended state, so keep B = 0.
	}

	// Emit bytes in normal order
	if (((dst->type & OT_WORD) != 0) != (bits == 16)) {
		data[l++] = 0x66; // operand size other than the mode's default
	}
	if (need_rex) {
		data[l++] = rex;
	}
	data[l++] = 0x0f;
	data[l++] = opc;

	if (mem) {
		data[l++] = (ut8)((mod << 6) | ((op->operands[0].reg & 7) << 3) | (rm & 7));
		if (use_sib) {
			data[l++] = sib;
		}
		if (base == X86R_UNDEFINED) {
			data[l++] = (ut8)off; data[l++] = (ut8)(off >> 8);
			data[l++] = (ut8)(off >> 16); data[l++] = (ut8)(off >> 24);
		} else if (mod == 1) {
			data[l++] = (ut8)off;
		} else if (mod == 2) {
			data[l++] = (ut8)off; data[l++] = (ut8)(off >> 8);
			data[l++] = (ut8)(off >> 16); data[l++] = (ut8)(off >> 24);
		}
	} else {
		// register source: mod=11
		data[l++] = 0xc0 | ((op->operands[0].reg & 7) << 3) | (op->operands[1].reg & 7);
	}

	return l;
}

static int opaam(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	data[l++] = strcmp (op->mnemonic, "aad")? 0xd4: 0xd5;
	if (op->operands_count == 0) {
		data[l++] = 0x0a;
		return l;
	}
	st64 immediate = op->operands[0].immediate * op->operands[0].sign;
	if (!(op->operands[0].type & OT_CONSTANT) || immediate > 255 || immediate < -128) {
		return -1;
	}
	data[l++] = immediate;
	return l;
}

static int opdec(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type) {
		R_LOG_ERROR ("Invalid operands");
		return -1;
	}
	is_valid_registers (op);
	if ((op->operands[0].type & OT_MEMORY) && a->config->bits != 16) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 1, 0xfe, 0xff);
	}
	int l = 0;
	int size = op->operands[0].type & ALL_SIZE;
	if (op->operands[0].explicit_size) {
		size = op->operands[0].dest_size;
	}

	if ((size & OT_WORD) && a->config->bits != 16) {
		data[l++] = 0x66;
	} else if ((size & OT_DWORD) && a->config->bits == 16) {
		data[l++] = 0x66;
	}

	//rex prefix
	int rex = 1 << 6;
	bool use_rex = false;
	if (size & OT_QWORD) {			//W field
		use_rex = true;
		rex |= 1 << 3;
	}
	if (op->operands[0].extended) {		//B field
		use_rex = true;
		rex |= 1;
	}
	if (op->operands[0].rex_prefixed) {	// need REX for sil/dil/spl/bpl
		use_rex = true;
	}

	//opcode selection
	int opcode;
	if (size & OT_BYTE) {
		opcode = 0xfe;
	} else {
		opcode = 0xff;
	}

	if (!(op->operands[0].type & OT_MEMORY)) {
		if (use_rex) {
			data[l++] = rex;
		}
		if (a->config->bits > 32 || size & OT_BYTE) {
			data[l++] = opcode;
		}
		if (a->config->bits <= 32 && size & (OT_DWORD | OT_WORD)) {
			data[l++] = 0x48 | op->operands[0].reg;
		} else {
			data[l++] = 0xc8 | op->operands[0].reg;
		}
		return l;
	}

	//modrm and SIB selection
	bool rip_rel = op->operands[0].regs[0] == X86R_RIP;
	int offset = op->operands[0].offset * op->operands[0].offset_sign;
	int modrm = 0;
	int mod;
	int reg = 0;
	int rm;
	bool use_sib = false;
	int sib = 0;
	//mod
	if (offset == 0) {
		mod = 0;
	} else if (offset < 128 && offset > -129) {
		mod = 1;
	} else {
		mod = 2;
	}

	if (op->operands[0].regs[0] & OT_WORD) {
		if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_SI) {
			rm = B0000;
		} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_DI) {
			rm = B0001;
		} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_SI) {
			rm = B0010;
		} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_DI) {
			rm = B0011;
		} else if (op->operands[0].regs[0] == X86R_SI && op->operands[0].regs[1] == -1) {
			rm = B0100;
		} else if (op->operands[0].regs[0] == X86R_DI && op->operands[0].regs[1] == -1) {
			rm = B0101;
		} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == -1) {
			rm = B0111;
		} else {
			//TODO allow for displacement only when parser is reworked
			return -1;
		}
		modrm = (mod << 6) | (reg << 3) | rm;
	} else {
		//rm
		if (op->operands[0].extended) {
			rm = op->operands[0].reg;
		} else {
			rm = op->operands[0].regs[0];
		}
		//[ebp] alone is illegal, so we need to fake a [ebp+0]
		if (rm == 5 && mod == 0) {
			mod = 1;
		}

		//sib
		int index = op->operands[0].regs[1];
		int scale = getsib(op->operands[0].scale[1]);
		if (index != -1) {
			use_sib = true;
			sib = (scale << 6) | (index << 3) | rm;
		} else if (rm == 4) {
			use_sib = true;
			sib = 0x24;
		}
		if (use_sib) {
			rm = B0100;
		}
		if (rip_rel) {
			modrm = (B0000 << 6) | (reg << 3) | B0101;
			sib = (scale << 6) | (B0100 << 3) | B0101;
		} else {
			modrm = (mod << 6) | (reg << 3) | rm;
		}
		modrm |= 1<<3;
	}

	if (use_rex) {
		data[l++] = rex;
	}
	data[l++] = opcode;
	data[l++] = modrm;
	if (use_sib) {
		data[l++] = sib;
	}
	//offset
	if (mod == 1) {
		data[l++] = offset;
	} else if (op->operands[0].regs[0] & OT_WORD && mod == 2) {
		data[l++] = offset;
		data[l++] = offset >> 8;
	} else if (mod == 2 || rip_rel) {
		data[l++] = offset;
		data[l++] = offset >> 8;
		data[l++] = offset >> 16;
		data[l++] = offset >> 24;
	}

	return l;
}

static int opidiv(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 7, 0xf6, 0xf7);
	}
	int l = 0;

	if (op->operands[0].type & OT_QWORD) {
		data[l++] = 0x48;
	}
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
		}
		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			data[l++] = 0xf7;
		}
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x38 | op->operands[0].regs[0];
		} else {
			data[l++] = 0xf8 | op->operands[0].reg;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opdiv(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 6, 0xf6, 0xf7);
	}
	int l = 0;

	if (op->operands[0].type & OT_QWORD) {
		data[l++] = 0x48;
	}
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
		}
		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			data[l++] = 0xf7;
		}
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x30 | op->operands[0].regs[0];
		} else {
			data[l++] = 0xf0 | op->operands[0].reg;
		}
		break;
	default:
		return -1;
	}
	return l;
}

// imul reg, r/m (0f af /r), imul reg, r/m, imm and imul reg, imm (6b /r ib or 69 /r iw/id)
static int op_imul_reg(int bits, ut8 *data, const Opcode *op) {
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	const Operand *imm = NULL;
	if (op->operands_count == 3) {
		imm = &op->operands[2];
	} else if (src->type & OT_CONSTANT) {
		imm = src;
		src = dst;
	}
	const ut32 size = dst->type & ALL_SIZE;
	if (!(dst->type & OT_REGTYPE & OT_GPREG) || (dst->type & OT_MEMORY) || dst->reg == X86R_RIP
			|| (size != OT_WORD && size != OT_DWORD && size != OT_QWORD)
			|| (imm && !(imm->type & OT_CONSTANT))) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = 0;
	int n;
	int l = 0;
	if (src->type & OT_MEMORY) {
		if (src->explicit_size && !(src->dest_size & size)) {
			return -1;
		}
		n = encode_mem (modrm, dst->reg, src, &rex);
		if (n < 0) {
			return -1;
		}
		if (bits == 64 && src->regs[0] != X86R_UNDEFINED && !(src->reg_size & OT_QWORD)) {
			data[l++] = 0x67; // 32-bit address registers
		}
	} else {
		if (!(src->type & OT_REGTYPE & OT_GPREG) || (src->type & ALL_SIZE) != size || src->reg == X86R_RIP) {
			return -1;
		}
		if (src->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (dst->reg & 7) << 3 | (src->reg & 7);
		n = 1;
	}
	if (dst->extended) {
		rex |= 4;
	}
	if (size == OT_QWORD) {
		rex |= 8;
	}
	if (size == OT_WORD) {
		data[l++] = 0x66;
	}
	if (rex || dst->rex_prefixed || src->rex_prefixed) {
		if (bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	if (!imm) {
		data[l++] = 0x0f;
		data[l++] = 0xaf;
		memcpy (data + l, modrm, n);
		return l + n;
	}
	st64 v = (st64)imm->immediate * imm->sign;
	const st64 min = (size == OT_WORD)? ST16_MIN: ST32_MIN;
	const st64 max = (size == OT_WORD)? UT16_MAX: (size == OT_DWORD)? UT32_MAX: ST32_MAX;
	if (v < min || v > max) {
		return -1;
	}
	v = (size == OT_WORD)? (st16)v: (st32)v;
	const bool imm8 = v >= ST8_MIN && v <= ST8_MAX;
	data[l++] = imm8? 0x6b: 0x69;
	memcpy (data + l, modrm, n);
	l += n;
	if (imm8) {
		data[l++] = (ut8)v;
	} else if (size == OT_WORD) {
		r_write_le16 (data + l, (ut16)v);
		l += 2;
	} else {
		r_write_le32 (data + l, (ut32)v);
		l += 4;
	}
	return l;
}

static int opimul(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 5, 0xf6, 0xf7);
	}
	if ((op->operands_count == 2 || op->operands_count == 3)
			&& (a->config->bits == 64 || (a->config->bits == 32 && (!(op->operands[1].type & OT_MEMORY) || use_op_reg_mem (32, &op->operands[1]))))) {
		return op_imul_reg (a->config->bits, data, op);
	}
	int l = 0;
	int offset = 0;
	st64 immediate = 0;

	if (op->operands[0].type & OT_QWORD) {
		data[l++] = 0x48;
	} else if (op->operands[0].type & OT_WORD) {
		data[l++] = 0x66;
	}
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			data[l++] = 0xf7;
		}
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x28 | op->operands[0].regs[0];
		} else {
			data[l++] = 0xe8 | op->operands[0].reg;
		}
		break;
	case 2:
		if ((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)) {
			if (op->operands[1].type & OT_CONSTANT) {
				if (op->operands[1].immediate == -1) {
					R_LOG_ERROR ("Immediate exceeds max");
					return -1;
				}
				immediate = op->operands[1].immediate * op->operands[1].sign;
				if (op->operands[0].type & OT_GPREG) {
					if (immediate >= 128) {
						data[l++] = 0x69;
					} else {
						data[l++] = 0x6b;
					}
					data[l++] = 0xc0 | op->operands[0].reg << 3 | op->operands[0].reg;
					data[l++] = immediate;
					if (immediate >= 128) {
						data[l++] = immediate >> 8;
						data[l++] = immediate >> 16;
						data[l++] = immediate >> 24;
					}
					if (a->config->bits == 64 && immediate > UT32_MAX) {
						data[l++] = immediate >> 32;
						data[l++] = immediate >> 40;
						data[l++] = immediate >> 48;
						data[l++] = immediate >> 56;
					}
				}
			} else if (op->operands[1].type & OT_MEMORY) {
				data[l++] = 0x0f;
				data[l++] = 0xaf;
				if (op->operands[1].regs[0] != X86R_UNDEFINED) {
					offset = op->operands[1].offset * op->operands[1].offset_sign;
					if (offset != 0) {
						if (offset >= 128 || offset <= -128) {
							data[l] = 0x80;
						} else {
							data[l] = 0x40;
						}
						data[l++] |= op->operands[0].reg << 3 | op->operands[1].regs[0];
						data[l++] = offset;
						if (offset >= 128 || offset <= -128) {
							data[l++] = offset >> 8;
							data[l++] = offset >> 16;
							data[l++] = offset >> 24;
						}
					} else {
						if (op->operands[1].regs[1] != X86R_UNDEFINED) {
							data[l++] = 0x04 | op->operands[0].reg << 3;
							data[l++] = op->operands[1].regs[1] << 3 | op->operands[1].regs[0];
						} else {
							data[l++] = op->operands[0].reg << 3 | op->operands[1].regs[0];
						}
					}
				} else {
					immediate = op->operands[1].immediate * op->operands[1].sign;
					data[l++] = op->operands[0].reg << 3 | 0x5;
					data[l++] = immediate;
					data[l++] = immediate >> 8;
					data[l++] = immediate >> 16;
					data[l++] = immediate >> 24;
				}
			} else if (op->operands[1].type & OT_GPREG) {
				data[l++] = 0x0f;
				data[l++] = 0xaf;
				data[l++] = 0xc0 | op->operands[0].reg << 3 | op->operands[1].reg;
			}
		}
		break;
	case 3:
		if (((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY))
				&& (op->operands[1].type & OT_GPREG || op->operands[1].type & OT_MEMORY)
				&& op->operands[2].type & OT_CONSTANT) {
			data[l++] = 0x6b;
			if (op->operands[1].type & OT_MEMORY) {
				if (op->operands[1].regs[1] != X86R_UNDEFINED) {
					data[l++] = 0x04 | op->operands[0].reg << 3;
					data[l++] = op->operands[1].regs[0] |  op->operands[1].regs[1] << 3;
				} else {
					offset = op->operands[1].offset * op->operands[1].offset_sign;
					if (offset != 0) {
						if (offset >= 128 || offset <= -128) {
							data[l] = 0x80;
						} else {
							data[l] = 0x40;
						}
						data[l++] |= op->operands[0].reg << 3;
						data[l++] = offset;
						if (offset >= 128 || offset <= -128) {
							data[l++] = offset >> 8;
							data[l++] = offset >> 16;
							data[l++] = offset >> 24;
						}
					} else {
						data[l++] = 0x00 | op->operands[0].reg << 3 | op->operands[1].regs[0];
					}
				}
			} else {
				data[l++] = 0xc0 | op->operands[0].reg << 3 | op->operands[1].reg;
			}
			immediate = op->operands[2].immediate * op->operands[2].sign;
			data[l++] = immediate;
			if (immediate >= 128 || immediate <= -128) {
				data[l++] = immediate >> 8;
				data[l++] = immediate >> 16;
				data[l++] = immediate >> 24;
			}
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opin(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	st32 immediate = 0;
	if (op->operands[1].reg == X86R_DX) {
		if (op->operands[0].reg == X86R_AL &&
			op->operands[0].type & OT_BYTE) {
			data[l++] = 0xec;
			return l;
		}
		if (op->operands[0].reg == X86R_AX &&
			op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
			data[l++] = 0xed;
			return l;
		}
		if (op->operands[0].reg == X86R_EAX &&
			op->operands[0].type & OT_DWORD) {
			data[l++] = 0xed;
			return l;
		}
	} else if (op->operands[1].type & OT_CONSTANT) {
		immediate = op->operands[1].immediate * op->operands[1].sign;
		if (immediate > 255 || immediate < -128) {
			return -1;
		}
		if (op->operands[0].reg == X86R_AL && op->operands[0].type & OT_BYTE) {
			data[l++] = 0xe4;
		} else if (op->operands[0].reg == X86R_AX && op->operands[0].type & OT_BYTE) {
			data[l++] = 0x66;
			data[l++] = 0xe5;
		} else if (op->operands[0].reg == X86R_EAX &&
			op->operands[0].type & OT_DWORD) {
			data[l++] = 0xe5;
		}
		data[l++] = immediate;
	}
	return l;
}

static int opclflush(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int offset = 0;
	int mod_byte = 0;

	if (op->operands[0].type & OT_MEMORY) {
		data[l++] = 0x0f;
		data[l++] = 0xae;
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (offset) {
			if (offset < ST8_MIN || offset > ST8_MAX) {
				mod_byte = 2;
			} else {
				mod_byte = 1;
			}
		}
		data[l++] = (mod_byte << 6) | (7 << 3) | op->operands[0].regs[0];
		if (mod_byte) {
			data[l++] = offset;
			if (mod_byte == 2) {
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
		}
	}
	return l;
}

static int opinc(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands[1].type) {
		R_LOG_ERROR ("Invalid operands");
		return -1;
	}
	is_valid_registers (op);
	if ((op->operands[0].type & OT_MEMORY) && a->config->bits != 16) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 0, 0xfe, 0xff);
	}
	int l = 0;
	int size = op->operands[0].type & ALL_SIZE;
	if (op->operands[0].explicit_size) {
		size = op->operands[0].dest_size;
	}

	if ((size & OT_WORD) && a->config->bits != 16) {
		data[l++] = 0x66;
	} else if ((size & OT_DWORD) && a->config->bits == 16) {
		data[l++] = 0x66;
	}

	//rex prefix
	int rex = 1 << 6;
	bool use_rex = false;
	if (size & OT_QWORD) {			//W field
		use_rex = true;
		rex |= 1 << 3;
	}
	if (op->operands[0].extended) {		//B field
		use_rex = true;
		rex |= 1;
	}
	if (op->operands[0].rex_prefixed) {	// need REX for sil/dil/spl/bpl
		use_rex = true;
	}

	//opcode selection
	int opcode;
	if (size & OT_BYTE) {
		opcode = 0xfe;
	} else {
		opcode = 0xff;
	}

	if (!(op->operands[0].type & OT_MEMORY)) {
		if (use_rex) {
			data[l++] = rex;
		}
		if (a->config->bits > 32 || size & OT_BYTE) {
			data[l++] = opcode;
		}
		if (a->config->bits <= 32 && size & (OT_DWORD | OT_WORD)) {
			data[l++] = 0x40 | op->operands[0].reg;
		} else {
			data[l++] = 0xc0 | op->operands[0].reg;
		}
		return l;
	}

	//modrm and SIB selection
	bool rip_rel = op->operands[0].regs[0] == X86R_RIP;
	int offset = op->operands[0].offset * op->operands[0].offset_sign;
	int modrm = 0;
	int mod;
	int reg = 0;
	int rm;
	bool use_sib = false;
	int sib = 0;
	//mod
	if (offset == 0) {
		mod = 0;
	} else if (offset < 128 && offset > -129) {
		mod = 1;
	} else {
		mod = 2;
	}

	if (op->operands[0].regs[0] & OT_WORD) {
		if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_SI) {
			rm = B0000;
		} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_DI) {
			rm = B0001;
		} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_SI) {
			rm = B0010;
		} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_DI) {
			rm = B0011;
		} else if (op->operands[0].regs[0] == X86R_SI && op->operands[0].regs[1] == -1) {
			rm = B0100;
		} else if (op->operands[0].regs[0] == X86R_DI && op->operands[0].regs[1] == -1) {
			rm = B0101;
		} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == -1) {
			rm = B0111;
		} else {
			//TODO allow for displacement only when parser is reworked
			return -1;
		}
		modrm = (mod << 6) | (reg << 3) | rm;
	} else {
		//rm
		if (op->operands[0].extended) {
			rm = op->operands[0].reg;
		} else {
			rm = op->operands[0].regs[0];
		}
		//[epb] alone is illegal, so we need to fake a [ebp+0]
		if (rm == 5 && mod == 0) {
			mod = 1;
		}

		//sib
		int index = op->operands[0].regs[1];
		int scale = getsib(op->operands[0].scale[1]);
		if (index != -1) {
			use_sib = true;
			sib = (scale << 6) | (index << 3) | rm;
		} else if (rm == 4) {
			use_sib = true;
			sib = 0x24;
		}
		if (use_sib) {
			rm = B0100;
		}
		if (rip_rel) {
			modrm = (B0000 << 6) | (reg << 3) | B0101;
			sib = (scale << 6) | (B0100 << 3) | B0101;
		} else {
			modrm = (mod << 6) | (reg << 3) | rm;
		}
	}

	if (use_rex) {
		data[l++] = rex;
	}
	data[l++] = opcode;
	data[l++] = modrm;
	if (use_sib) {
		data[l++] = sib;
	}
	//offset
	if (mod == 1) {
		data[l++] = offset;
	} else if (op->operands[0].regs[0] & OT_WORD && mod == 2) {
		data[l++] = offset;
		data[l++] = offset >> 8;
	} else if (mod == 2 || rip_rel) {
		data[l++] = offset;
		data[l++] = offset >> 8;
		data[l++] = offset >> 16;
		data[l++] = offset >> 24;
	}

	return l;
}

static int opint(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	if (op->operands[0].type & OT_CONSTANT) {
		st32 immediate = op->operands[0].immediate * op->operands[0].sign;
		if (immediate <= 255 && immediate >= -128) {
			data[l++] = 0xcd;
			data[l++] = immediate;
		}
	}
	return l;
}

// enter imm16, imm8 - Create stack frame
static int openter(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		R_LOG_ERROR ("Missing operands for the enter instruction");
		return -1;
	}
	if ((op->operands[0].type & OT_CONSTANT) && (op->operands[1].type & OT_CONSTANT)) {
		ut16 framesize = op->operands[0].immediate;
		ut8 nesting = op->operands[1].immediate;
		data[0] = 0xc8;
		data[1] = framesize & 0xff;
		data[2] = (framesize >> 8) & 0xff;
		data[3] = nesting;
		return 4;
	}
	return -1;
}

static int opjc(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	// before the rel32 range check: a memory operand's offset shares storage with the immediate
	if (!strcmp (op->mnemonic, "jmp") && (op->operands[0].type & (OT_GPREG | OT_MEMORY)) && a->config->bits != 16) {
		return op_rm_near (a->config->bits, data, &op->operands[0], 4, 0xff);
	}
	bool is_short = op->is_short;
	// st64 bigimm = op->operands[0].immediate * op->operands[0].sign;
	st64 immediate = op->operands[0].immediate * op->operands[0].sign;
	if (is_short && (immediate > ST8_MAX || immediate < ST8_MIN)) {
		return l;
	}
	immediate -= op->addr;
	if (immediate > ST32_MAX || immediate < -ST32_MAX) {
		return -1;
	}
	if (!strcmp (op->mnemonic, "jmp")) {
		if (op->operands[0].type & OT_GPREG) {
			data[l++] = 0xff;
			if (op->operands[0].type & OT_MEMORY) {
				if (op->operands[0].offset) {
					int offset = op->operands[0].offset * op->operands[0].offset_sign;
					if (offset >= 128 || offset <= -129) {
						data[l] = 0xa0;
					} else {
						data[l] = 0x60;
					}
					data[l++] |= op->operands[0].regs[0];
					if (op->operands[0].regs[0] == X86R_ESP) {
						data[l++] = 0x24;
					}
					data[l++] = offset;
					if (op->operands[0].offset >= 0x80) {
						data[l++] = offset >> 8;
						data[l++] = offset >> 16;
						data[l++] = offset >> 24;
					}
				} else {
					data[l++] = 0x20 | op->operands[0].regs[0];
				}
			} else {
				data[l++] = 0xe0 | op->operands[0].reg;
			}
		} else {
			if (-0x80 <= (immediate - 2) && (immediate - 2) <= 0x7f) {
				/* relative byte address */
				data[l++] = 0xeb;
				data[l++] = immediate - 2;
			} else {
				/* relative address */
				immediate -= 5;
				data[l++] = 0xe9;
				data[l++] = immediate;
				data[l++] = immediate >> 8;
				data[l++] = immediate >> 16;
				data[l++] = immediate >> 24;
			}
		}
		return l;
	}
	if (immediate <= 0x81 && immediate > -0x7f) {
		is_short = true;
	}
	if (a->config->bits == 16 && (immediate > 0x81 || immediate < -0x7e)) {
		data[l++] = 0x66;
		is_short = false;
		immediate --;
	}

	if (!is_short) {
		data[l++] = 0x0f;
	}

	if (!strcmp (op->mnemonic, "ja")
			|| !strcmp (op->mnemonic, "jnbe")) {
		data[l++] = 0x87;
	} else if (!strcmp (op->mnemonic, "jae")
			|| !strcmp (op->mnemonic, "jnb")
			|| !strcmp (op->mnemonic, "jnc")) {
		data[l++] = 0x83;
	} else if (!strcmp (op->mnemonic, "jecxz") || !strcmp (op->mnemonic, "jrcxz") || !strcmp (op->mnemonic, "jcxz")) {
		data[l++] = 0xf3;
	} else if (!strcmp (op->mnemonic, "jz")
			|| !strcmp (op->mnemonic, "je")) {
		data[l++] = 0x84;
	} else if (!strcmp (op->mnemonic, "jb")
			|| !strcmp (op->mnemonic, "jnae")
			|| !strcmp (op->mnemonic, "jc")) {
		data[l++] = 0x82;
	} else if (!strcmp (op->mnemonic, "jbe")
			|| !strcmp (op->mnemonic, "jna")) {
		data[l++] = 0x86;
	} else if (!strcmp (op->mnemonic, "jg")
			|| !strcmp (op->mnemonic, "jnle")) {
		data[l++] = 0x8f;
	} else if (!strcmp (op->mnemonic, "jge")
			|| !strcmp (op->mnemonic, "jnl")) {
		data[l++] = 0x8d;
	} else if (!strcmp (op->mnemonic, "jl")
			|| !strcmp (op->mnemonic, "jnge")) {
		data[l++] = 0x8c;
	} else if (!strcmp (op->mnemonic, "jle")
			|| !strcmp (op->mnemonic, "jng")) {
		data[l++] = 0x8e;
	} else if (!strcmp (op->mnemonic, "jne")
			|| !strcmp (op->mnemonic, "jnz")) {
		data[l++] = 0x85;
	} else if (!strcmp (op->mnemonic, "jno")) {
		data[l++] = 0x81;
	} else if (!strcmp (op->mnemonic, "jnp")
			|| !strcmp (op->mnemonic, "jpo")) {
		data[l++] = 0x8b;
	} else if (!strcmp (op->mnemonic, "jns")) {
		data[l++] = 0x89;
	} else if (!strcmp (op->mnemonic, "jo")) {
		data[l++] = 0x80;
	} else if (!strcmp (op->mnemonic, "jp")
			|| !strcmp (op->mnemonic, "jpe")) {
		data[l++] = 0x8a;
	} else if (!strcmp (op->mnemonic, "js")
			|| !strcmp (op->mnemonic, "jz")) {
		data[l++] = 0x88;
	}
	if (is_short) {
		data[l-1] -= 0x10;
	}

	immediate -= is_short? 2: 6;
	data[l++] = immediate;
	if (!is_short) {
		data[l++] = immediate >> 8;
		data[l++] = immediate >> 16;
		data[l++] = immediate >> 24;
	}
	return l;
}

// ModRM, SIB and displacement for a [base + index * scale + disp] operand in 32 or 64-bit mode
static int encode_mem(ut8 *data, int reg, const Operand *mem, ut8 *rex) {
	int l = 0;
	Register base = mem->regs[0];
	Register index = mem->regs[1];
	int scale = mem->scale[1];
	bool base_ext = mem->regs_ext[0];
	bool index_ext = mem->regs_ext[1];
	if (mem->scale[0] > 1) {
		// [index * scale + base] or [index * scale]
		if (index != X86R_UNDEFINED && mem->scale[1] > 1) {
			return -1;
		}
		index = mem->regs[0];
		index_ext = mem->regs_ext[0];
		base = mem->regs[1];
		base_ext = mem->regs_ext[1];
		scale = mem->scale[0];
	}
	if (index == X86R_ESP && !index_ext) {
		if (scale > 1 || base == X86R_UNDEFINED) {
			return -1;
		}
		// rsp can't be an index, but [rsp + reg] is [reg + rsp]
		index = base;
		index_ext = base_ext;
		base = X86R_ESP;
		base_ext = false;
	}
	if (scale == 0) {
		scale = 1;
	}
	if (scale != 1 && scale != 2 && scale != 4 && scale != 8) {
		return -1;
	}
	st64 disp = (st64)mem->offset * mem->offset_sign;
	if (index == X86R_RIP || (index == X86R_ESP && !index_ext)) {
		return -1;
	}
	if (base == X86R_RIP) {
		if (index != X86R_UNDEFINED) {
			return -1;
		}
		data[l++] = (reg & 7) << 3 | 5;
		r_write_le32 (data + l, (ut32)disp);
		return l + 4;
	}
	if (base_ext) {
		*rex |= 1;
	}
	if (index_ext) {
		*rex |= 2;
	}
	int mod = 2;
	if (base == X86R_UNDEFINED) {
		mod = 0;
	} else if (disp == 0 && (base & 7) != X86R_EBP) {
		mod = 0;
	} else if (disp >= -128 && disp <= 127) {
		mod = 1;
	}
	if (index == X86R_UNDEFINED && base != X86R_UNDEFINED && (base & 7) != X86R_ESP) {
		data[l++] = mod << 6 | (reg & 7) << 3 | (base & 7);
	} else {
		int sib_index = (index == X86R_UNDEFINED)? 4: (index & 7);
		int sib_base = (base == X86R_UNDEFINED)? 5: (base & 7);
		data[l++] = mod << 6 | (reg & 7) << 3 | 4;
		data[l++] = getsib (scale) << 6 | sib_index << 3 | sib_base;
	}
	if (mod == 1) {
		data[l++] = (ut8)disp;
	} else if (mod == 2 || base == X86R_UNDEFINED) {
		r_write_le32 (data + l, (ut32)disp);
		l += 4;
	}
	return l;
}

// Multi-byte NOP: 0f 1f /0 with a register or memory operand; a bare nop is 90
static int opnop(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count == 0) {
		data[0] = 0x90;
		return 1;
	}
	if (op->operands_count != 1 || !(op->operands[0].type & (OT_MEMORY | OT_GPREG))) {
		return -1;
	}
	const Operand *rm = &op->operands[0];
	ut8 modrm[16];
	ut8 rex = 0;
	int n;
	int l = 0;
	if (rm->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (rm->type & OT_MEMORY) {
		n = encode_mem (modrm, 0, rm, &rex);
		if (n < 0) {
			return -1;
		}
		if (rm->regs[0] != X86R_UNDEFINED && a->config->bits == 64 && !(rm->reg_size & OT_QWORD)) {
			data[l++] = 0x67;
		}
	} else {
		if (rm->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (rm->reg & 7);
		n = 1;
	}
	if (rex) {
		if (a->config->bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = 0x1f;
	memcpy (data + l, modrm, n);
	return l + n;
}

// 3DNow! PREFETCH: 0f 0d /0 with a memory operand
static int opprefetch3d(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 1 || !(op->operands[0].type & OT_MEMORY)) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = 0;
	int n = encode_mem (modrm, 0, &op->operands[0], &rex);
	if (n < 0) {
		return -1;
	}
	int l = 0;
	if (rex) {
		if (a->config->bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = 0x0d;
	memcpy (data + l, modrm, n);
	return l + n;
}

// MOVNTI store: 0f c3 /r with a memory destination and a general purpose source
static int opmovnti(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2 || !(op->operands[0].type & OT_MEMORY)
			|| !((op->operands[1].type & OT_GPREG & ~OT_REGALL) && !(op->operands[1].type & OT_MEMORY))) {
		return -1;
	}
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	if (dst->explicit_size && !(dst->dest_size & src->type & ALL_SIZE)) {
		return -1;
	}
	ut8 modrm[16];
	ut8 rex = 0;
	int l = 0;
	if (src->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (src->type & OT_QWORD) {
		rex |= 8;
	}
	if (src->extended) {
		rex |= 4;
	}
	int n = encode_mem (modrm, src->reg & 7, dst, &rex);
	if (n < 0) {
		return -1;
	}
	if (rex) {
		if (a->config->bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = 0xc3;
	memcpy (data + l, modrm, n);
	return l + n;
}

// opcode with a general purpose register and a memory operand in 32 or 64-bit mode
static int op_reg_mem(int bits, ut8 *data, const Operand *reg, const Operand *mem, ut8 opcode) {
	ut8 modrm[16];
	ut8 rex = 0;
	int l = 0;
	// the parser leaves explicit_size unset when the address has no register
	const bool absolute = mem->regs[0] == X86R_UNDEFINED && mem->regs[1] == X86R_UNDEFINED;
	const bool sized = mem->explicit_size || (absolute && mem->dest_size);
	if (opcode != 0x8d && sized && !(mem->dest_size & reg->type & ALL_SIZE)) {
		return -1;
	}
	if (reg->type & OT_QWORD) {
		rex |= 8;
	}
	if (reg->extended) {
		rex |= 4;
	}
	int n;
	if (absolute) {
		// [disp32]: no SIB byte in 32-bit mode, 64-bit mode needs one (without it the address is rip-relative)
		st64 disp = (st64)(mem->offset * mem->offset_sign);
		if (bits == 32? (disp < -(st64)UT32_MAX || disp > UT32_MAX): (disp < ST32_MIN || disp > ST32_MAX)) {
			return -1;
		}
		if (bits == 32) {
			modrm[0] = (reg->reg & 7) << 3 | 5;
			r_write_le32 (modrm + 1, (ut32)disp);
			n = 5;
		} else {
			n = encode_mem (modrm, reg->reg, mem, &rex);
		}
	} else {
		n = encode_mem (modrm, reg->reg, mem, &rex);
	}
	if (n < 0) {
		return -1;
	}
	if (bits == 32) {
		if (rex || reg->rex_prefixed) {
			return -1;
		}
	} else if (mem->regs[0] != X86R_UNDEFINED && !(mem->reg_size & OT_QWORD)) {
		data[l++] = 0x67; // 32-bit address registers
	}
	if (reg->type & OT_WORD) {
		data[l++] = 0x66;
	}
	if (rex || reg->rex_prefixed) {
		if ((reg->type & OT_BYTE) && reg->reg >= 4 && !reg->rex_prefixed && !reg->extended) {
			return -1; // ah, ch, dh and bh can't be encoded with a REX prefix
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = opcode;
	memcpy (data + l, modrm, n);
	return l + n;
}

// 64-bit mode, or 32-bit mode with 32-bit address registers other than eip
static bool use_op_reg_mem(int bits, const Operand *mem) {
	return bits == 64 || (bits == 32 && (mem->reg_size & OT_DWORD) && mem->regs[0] != X86R_RIP);
}

// opcode /ext with a general purpose register or memory operand in 32 or 64-bit mode,
// opcode8 for byte operands. A memory operand without a size takes the address size.
static int op_rm_ext(int bits, ut8 *data, const Operand *rm, int ext, ut16 opcode8, ut16 opcode) {
	ut8 modrm[16];
	ut8 rex = 0;
	int n = 1;
	int l = 0;
	ut32 size = rm->type & ALL_SIZE;
	if (bits != 16 && bits != 32 && bits != 64) {
		return -1;
	}
	if (bits == 16 && (rm->type & OT_MEMORY)) {
		return -1; // encode_mem only builds 32-bit addressing
	}
	if (rm->type & OT_MEMORY) {
		// a 32-bit address wraps around, a 64-bit one takes a sign-extended disp32
		const bool addr32 = bits == 32 || (rm->regs[0] != X86R_UNDEFINED && !(rm->reg_size & OT_QWORD));
		st64 disp = (st64)(rm->offset * rm->offset_sign);
		if (addr32? (disp < -(st64)UT32_MAX || disp > UT32_MAX): (disp < ST32_MIN || disp > ST32_MAX)) {
			return -1;
		}
		Operand mem = *rm;
		if (addr32) {
			disp = (st32)(ut32)disp;
			mem.offset = (disp < 0)? -disp: disp;
			mem.offset_sign = (disp < 0)? -1: 1;
		}
		if (rm->dest_size) {
			size = rm->dest_size & ALL_SIZE;
		}
		if (bits == 32 && rm->regs[0] == X86R_UNDEFINED && rm->regs[1] == X86R_UNDEFINED) {
			// [disp32] without a SIB byte, which 64-bit mode reads as rip-relative
			modrm[0] = ext << 3 | 5;
			r_write_le32 (modrm + 1, (ut32)disp);
			n = 5;
		} else {
			n = encode_mem (modrm, ext, &mem, &rex);
		}
		if (n < 0) {
			return -1;
		}
		if (rm->regs[0] != X86R_UNDEFINED) {
			if ((rm->reg_size & OT_REGTYPE) != (OT_GPREG & OT_REGTYPE)
					|| !(rm->reg_size & (bits == 64? (OT_DWORD | OT_QWORD): OT_DWORD))
					|| (bits == 32 && rm->regs[0] == X86R_RIP)) {
				return -1;
			}
			if (bits == 64 && !(rm->reg_size & OT_QWORD)) {
				data[l++] = 0x67;
			}
		}
	} else {
		if ((rm->type & OT_REGTYPE) != (OT_GPREG & OT_REGTYPE) || rm->reg == X86R_RIP) {
			return -1;
		}
		if (rm->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | ext << 3 | (rm->reg & 7);
	}
	if (size != OT_BYTE && size != OT_WORD && size != OT_DWORD && size != OT_QWORD) {
		return -1;
	}
	if (size == OT_QWORD && bits == 16) {
		return -1;
	}
	if (opsize_prefix (bits, size)) {
		data[l++] = 0x66;
	} else if (size == OT_QWORD) {
		rex |= 8;
	}
	if (rex || (!(rm->type & OT_MEMORY) && rm->rex_prefixed)) {
		if (bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	const ut16 code = (size == OT_BYTE)? opcode8: opcode;
	if (code > UT8_MAX) {
		data[l++] = code >> 8;
	}
	data[l++] = code;
	memcpy (data + l, modrm, n);
	return l + n;
}

static int opprefetch(RArchSession *a, ut8 *data, const Opcode *op) {
	const Operand *src = &op->operands[0];
	if (op->operands_count != 1 || !(src->type & OT_MEMORY)
			|| (src->dest_size && src->dest_size != OT_BYTE)) {
		return -1;
	}
	Operand mem = *src;
	mem.dest_size = OT_BYTE;
	const char *suffix = op->mnemonic + 8;
	const int hint = !r_str_casecmp (suffix, "nta")? 0: suffix[1] - '0' + 1;
	return op_rm_ext (a->config->bits, data, &mem, hint, 0x0f18, 0x0f18);
}

// push, pop, call and jmp with a register or memory operand: the stack width needs no REX.W
static int op_rm_near(int bits, ut8 *data, const Operand *rm, int ext, ut8 opcode) {
	const ut32 width = (bits == 64)? OT_QWORD: OT_DWORD;
	ut32 size = (rm->type & OT_MEMORY)? (rm->dest_size & ALL_SIZE): (rm->type & ALL_SIZE);
	if (!size && (rm->type & OT_MEMORY)) {
		size = width;
	}
	if (bits == 64 && size == OT_DWORD && !(rm->type & OT_MEMORY)) {
		size = width; // call eax has always meant call rax here
	}
	if (size != width && size != OT_WORD) {
		return -1;
	}
	Operand o = *rm;
	if (size == width) {
		o.type = (o.type & ~ALL_SIZE) | OT_DWORD;
		o.dest_size = OT_DWORD;
	}
	return op_rm_ext (bits, data, &o, ext, opcode, opcode);
}

// bt, bts, btr and btc: r/m with a bit index in a register (0F A3/AB/B3/BB /r) or an imm8 (0F BA /4-/7)
static int opbt(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	const int bits = a->config->bits;
	int ext = 4;
	ut8 opcode = 0xa3;
	if (!strcmp (op->mnemonic, "bts")) {
		ext = 5;
		opcode = 0xab;
	} else if (!strcmp (op->mnemonic, "btr")) {
		ext = 6;
		opcode = 0xb3;
	} else if (!strcmp (op->mnemonic, "btc")) {
		ext = 7;
		opcode = 0xbb;
	}
	if (src->type & OT_MEMORY) {
		return -1;
	}
	const bool imm = src->type & OT_CONSTANT;
	if (!imm && ((src->type & OT_REGTYPE) != (OT_GPREG & OT_REGTYPE)
			|| src->reg == X86R_RIP)) {
		return -1;
	}
	ut32 size = dst->type & ALL_SIZE;
	if (dst->type & OT_MEMORY) {
		size = dst->explicit_size? (dst->dest_size & ALL_SIZE): 0;
		if (!imm) {
			if (size && !(size & src->type)) {
				return -1;
			}
			size = src->type & ALL_SIZE;
		}
	} else if ((dst->type & OT_REGTYPE) != (OT_GPREG & OT_REGTYPE)
			|| dst->reg == X86R_RIP || (!imm && size != (src->type & ALL_SIZE))) {
		return -1;
	}
	if (size != OT_WORD && size != OT_DWORD && (size != OT_QWORD || bits != 64)) {
		return -1;
	}
	const st64 bit = (st64)src->immediate * src->sign;
	if (imm && (bit < 0 || bit > 255)) {
		return -1;
	}

	ut8 rex = (size == OT_QWORD)? 8: 0;
	const int reg = imm? ext: src->reg;
	if (!imm && src->extended) {
		rex |= 4;
	}
	ut8 modrm[16];
	int n = 1;
	int l = 0;
	if (dst->type & OT_MEMORY) {
		if (bits == 16) {
			return -1;
		}
		if (bits == 32 && dst->regs[0] == X86R_UNDEFINED && dst->regs[1] == X86R_UNDEFINED) {
			// [disp32] without a SIB byte, which 64-bit mode reads as rip-relative
			modrm[0] = (reg & 7) << 3 | 5;
			r_write_le32 (modrm + 1, (ut32)(dst->offset * dst->offset_sign));
			n = 5;
		} else {
			n = encode_mem (modrm, reg, dst, &rex);
		}
		if (n < 0) {
			return -1;
		}
		if (dst->regs[0] != X86R_UNDEFINED) {
			if ((dst->reg_size & OT_REGTYPE) != (OT_GPREG & OT_REGTYPE)
					|| !(dst->reg_size & (bits == 64? (OT_DWORD | OT_QWORD): OT_DWORD))
					|| (bits == 32 && dst->regs[0] == X86R_RIP)) {
				return -1;
			}
			if (bits == 64 && !(dst->reg_size & OT_QWORD)) {
				data[l++] = 0x67;
			}
		}
	} else {
		if (dst->extended) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (reg & 7) << 3 | (dst->reg & 7);
	}
	if (size == ((bits == 16)? OT_DWORD: OT_WORD)) {
		data[l++] = 0x66;
	}
	if (rex) {
		if (bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	data[l++] = imm? 0xba: opcode;
	memcpy (data + l, modrm, n);
	l += n;
	if (imm) {
		data[l++] = (ut8)bit;
	}
	return l;
}

static int oplea(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	int mod = 0;
	st32 offset = 0;
	int reg = 0;
	int rm = 0;
	if (use_op_reg_mem (a->config->bits, &op->operands[1]) && op->operands[0].type & OT_REGTYPE & OT_GPREG && op->operands[1].type & OT_MEMORY
			&& !(op->operands[1].type & OT_REGTYPE & OT_SEGMENTREG)
			&& (op->operands[1].regs[0] != X86R_UNDEFINED || op->operands[1].regs[1] != X86R_UNDEFINED)) {
		if (op->operands[0].type & OT_BYTE) {
			return -1;
		}
		return op_reg_mem (a->config->bits, data, &op->operands[0], &op->operands[1], 0x8d);
	}
	if (op->operands[0].type & OT_REGALL && op->operands[1].type & (OT_MEMORY | OT_CONSTANT)) {
		if (a->config->bits == 64) {
			data[l++] = 0x48;
		}
		data[l++] = 0x8d;
		if (op->operands[1].regs[0] == X86R_UNDEFINED) {
			// RIP-relative LEA
			ut64 offset = op->operands[1].offset - op->addr;
			if (data[0] == 0x48) {
				offset -= 7;
			}
			ut32 high = 0xff00 & offset;
			data[l++] = op->operands[0].reg << 3 | 5;
			data[l++] = offset;
			data[l++] = high >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
			return l;
		} else {
			reg = op->operands[0].reg;
			rm = op->operands[1].regs[0];

			offset = op->operands[1].offset * op->operands[1].offset_sign;
			if (op->operands[1].regs[0] == X86R_RIP) {
				// RIP-relative LEA (not caught above, so "offset" is already relative)
				data[l++] = reg << 3 | 5;
				data[l++] = offset;
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
				return l;
			}
			if (offset != 0 || op->operands[1].regs[0] == X86R_EBP) {
				mod = 1;
				if (offset >= 128 || offset < -128) {
					mod = 2;
				}
				data[l++] = mod << 6 | reg << 3 | rm;
				if (op->operands[1].regs[0] == X86R_ESP) {
					data[l++] = 0x24;
				}
				data[l++] = offset;
				if (mod == 2) {
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			} else {
				data[l++] = op->operands[0].reg << 3 | op->operands[1].regs[0];
				if (op->operands[1].regs[0] == X86R_ESP) {
					data[l++] = 0x24;
				}
			}

		}
	}
	return l;
}

static int oples(RArchSession *a, ut8* data, const Opcode *op) {
	int l = 0;
	int offset = 0;
	int mod = 0;

	if (op->operands[1].type & OT_MEMORY) {
		data[l++] = 0xc4;
		if (op->operands[1].type & OT_GPREG) {
			offset = op->operands[1].offset * op->operands[1].offset_sign;
			if (offset) {
				mod = 1;
				if (offset > 128 || offset < -128) {
					mod = 2;
				}
			}
			data[l++] = mod << 6 | op->operands[0].reg << 3 | op->operands[1].regs[0];
			if (mod) {
				data[l++] = offset;
				if (mod > 1) {
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			}
		} else {
			offset = op->operands[1].offset * op->operands[1].offset_sign;
			data[l++] = 0x05;
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
		}
	}
	return l;
}

// mov sreg, r/m16 is 8e /r, the other direction (8c) is handled in opmov
static int opmov_to_seg(const Opcode *op, ut8 *data) {
	const Operand *dst = &op->operands[0];
	const Operand *src = &op->operands[1];
	const int seg_cs = 1;
	if (dst->reg < 0 || dst->reg > 5 || dst->reg == seg_cs) {
		return -1;
	}
	ut8 tmp[16];
	ut8 rex = 0;
	int n;
	tmp[0] = 0x8e;
	if (src->type & OT_MEMORY) {
		if (src->explicit_size && !(src->type & OT_WORD)) {
			return -1;
		}
		n = encode_mem (tmp + 1, dst->reg, src, &rex);
		if (n < 0) {
			return -1;
		}
	} else if (src->type & OT_GPREG && !(src->type & (OT_BYTE | OT_QWORD))) {
		tmp[1] = 0xc0 | (dst->reg & 7) << 3 | (src->reg & 7);
		rex = src->extended? 1: 0;
		n = 1;
	} else {
		return -1;
	}
	int l = 0;
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	memcpy (data + l, tmp, n + 1);
	return l + n + 1;
}

// MOV between a control or debug register and a general purpose register
static int opmovcr(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count != 2) {
		return -1;
	}
	const Operand *o0 = &op->operands[0];
	const Operand *o1 = &op->operands[1];
	const bool first_cr = is_debug_or_control (*o0);
	const bool second_cr = is_debug_or_control (*o1);
	if (first_cr == second_cr) {
		return -1;
	}
	const Operand *cr = first_cr? o0: o1;
	const Operand *gp = first_cr? o1: o0;
	const int bits = a->config->bits;
	if (!(gp->type & OT_REGTYPE & OT_GPREG) || (gp->type & OT_MEMORY)
			|| (bits == 64 && !(gp->type & OT_QWORD)) || (bits != 64 && !(gp->type & OT_DWORD))) {
		return -1;
	}
	ut8 rex = 0;
	if (gp->extended) {
		rex |= 1;
	}
	if (cr->extended) {
		rex |= 4;
	}
	int l = 0;
	if (rex) {
		if (bits != 64) {
			return -1;
		}
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	if (first_cr) {
		data[l++] = (o0->type & OT_REGTYPE & OT_DEBUGREG)? 0x23: 0x22;
	} else {
		data[l++] = (o1->type & OT_REGTYPE & OT_DEBUGREG)? 0x21: 0x20;
	}
	data[l++] = 0xc0 | (cr->reg & 7) << 3 | (gp->reg & 7);
	return l;
}

static int opmov(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	st64 offset = 0;
	int mod = 0;
	int base = 0;
	int rex = 0;
	ut64 immediate = 0;
	const int bits = a->config->bits;
	if (op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG && !(op->operands[0].type & OT_MEMORY)
			&& !(op->operands[1].type & OT_REGTYPE & OT_SEGMENTREG)) {
		return opmov_to_seg (op, data);
	}
	if (is_debug_or_control (op->operands[0]) || is_debug_or_control (op->operands[1])) {
		return opmovcr (a, data, op);
	}
	if (op->operands[1].type & OT_CONSTANT) {
#if 0
		if (!op->operands[1].is_good_flag) {
			return -1;
		}
#endif
		if (op->operands[1].immediate == -1 && a->arch->num && a->arch->num->nc.errors > 0) {
			return -1;
		}
		if (immediate_out_of_range (bits, op->operands[1].immediate)) {
			return -1;
		}
		immediate = op->operands[1].immediate * op->operands[1].sign;
		if (op->operands[0].type & OT_GPREG && !(op->operands[0].type & OT_MEMORY)) {
			if ((op->operands[0].type & OT_DWORD)
					&& immediate > UT32_MAX
					&& immediate < 0xffffffff80000000ULL /* -0x80000000 */) {
				return -1;
			}
			bool imm32in64 = false;
			if (opsize_prefix (bits, op->operands[0].type & ALL_SIZE)) {
				data[l++] = 0x66;
			}
			if (bits == 64 && (op->operands[0].type & OT_QWORD)) {
				if (op->operands[0].extended) {
					data[l++] = 0x49;
				} else {
					data[l++] = 0x48;
				}
			} else if (op->operands[0].extended) {
				data[l++] = 0x41;
			}
			if (op->operands[0].type & OT_BYTE) {
				if (op->operands[0].rex_prefixed) {
					data[l++] = 0x40;
				}
				data[l++] = 0xb0 | op->operands[0].reg;
				data[l++] = immediate;
			} else {
				if (bits == 64 && (op->operands[0].type & OT_QWORD)
						&& (immediate <= ST32_MAX
							|| immediate >= 0xffffffff80000000ULL /* -0x80000000 */)) {
					data[l++] = 0xc7;
					data[l++] = 0xc0 | op->operands[0].reg;
					imm32in64 = true;
				} else {
					data[l++] = 0xb8 | op->operands[0].reg;
				}
				data[l++] = immediate;
				data[l++] = immediate >> 8;
				if (!(op->operands[0].type & OT_WORD)) {
					data[l++] = immediate >> 16;
					data[l++] = immediate >> 24;
				}
				if (bits == 64 && (((op->operands[0].type & OT_QWORD) && !imm32in64)
						|| (immediate > UT32_MAX
							&& immediate < 0xffffffff80000000ULL /* -0x80000000 */))) {
					data[l++] = immediate >> 32;
					data[l++] = immediate >> 40;
					data[l++] = immediate >> 48;
					data[l++] = immediate >> 56;
				}
			}
		} else if (op->operands[0].type & OT_MEMORY) {
			const Operand *dst = &op->operands[0];
			if (bits == 64 || (bits == 32 && (use_op_reg_mem (bits, dst) || dst->regs[0] == X86R_UNDEFINED))) {
				// c6 /0 ib, c7 /0 iw/id; a qword takes a sign-extended imm32
				const ut32 size = dst->dest_size? (dst->dest_size & ALL_SIZE): (dst->type & ALL_SIZE);
				// byte, word and dword immediates are truncated, like the old memory path
				const st64 imm = (st64)immediate;
				if (op->operands_count != 2 || (size == OT_DWORD && (imm < -(st64)UT32_MAX || imm > UT32_MAX))
						|| (size == OT_QWORD && (imm < ST32_MIN || imm > ST32_MAX))) {
					return -1;
				}
				l = op_rm_ext (bits, data, dst, 0, 0xc6, 0xc7);
				if (l < 0) {
					return -1;
				}
				if (size == OT_BYTE) {
					data[l++] = (ut8)imm;
				} else if (size == OT_WORD) {
					r_write_le16 (data + l, (ut16)imm);
					l += 2;
				} else {
					r_write_le32 (data + l, (ut32)imm);
					l += 4;
				}
				return l;
			}
			if (!op->operands[0].explicit_size) {
				if (op->operands[0].type & OT_GPREG) {
					((Opcode *)op)->operands[0].dest_size = op->operands[0].reg_size;
				} else {
					return -1;
				}
			}

			int dest_bits = 8 * ((op->operands[0].dest_size & ALL_SIZE) >> OPSIZE_SHIFT);
			int reg_bits = 8 * ((op->operands[0].reg_size & ALL_SIZE) >> OPSIZE_SHIFT);
			int offset = op->operands[0].offset * op->operands[0].offset_sign;

			//addr_size_override prefix
			bool use_aso = false;
			if (reg_bits < bits) {
				use_aso = true;
			}

			//op_size_override prefix
			bool use_oso = false;
			if (dest_bits == 16) {
				use_oso = true;
			}

			bool rip_rel = op->operands[0].regs[0] == X86R_RIP;

			//rex prefix
			int rex = 1 << 6;
			bool use_rex = false;
			if (dest_bits == 64) {			//W field
				use_rex = true;
				rex |= 1 << 3;
			}
			if (op->operands[0].extended) {		//B field
				use_rex = true;
				rex |= 1;
			}

			//opcode selection
			int opcode;
			if (dest_bits == 8) {
				opcode = 0xc6;
			} else {
				opcode = 0xc7;
			}

			//modrm and SIB selection
			int modrm = 0;
			int mod;
			int reg = 0;
			int rm;
			bool use_sib = false;
			int sib;
			//mod
			if (offset == 0) {
				mod = 0;
			} else if (offset < 128 && offset > -129) {
				mod = 1;
			} else {
				mod = 2;
			}

			if (reg_bits == 16) {
				if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_SI) {
					rm = B0000;
				} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == X86R_DI) {
					rm = B0001;
				} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_SI) {
					rm = B0010;
				} else if (op->operands[0].regs[0] == X86R_BP && op->operands[0].regs[1] == X86R_DI) {
					rm = B0011;
				} else if (op->operands[0].regs[0] == X86R_SI && op->operands[0].regs[1] == -1) {
					rm = B0100;
				} else if (op->operands[0].regs[0] == X86R_DI && op->operands[0].regs[1] == -1) {
					rm = B0101;
				} else if (op->operands[0].regs[0] == X86R_BX && op->operands[0].regs[1] == -1) {
					rm = B0111;
				} else {
					//TODO allow for displacement only when parser is reworked
					return -1;
				}
				modrm = (mod << 6) | (reg << 3) | rm;
			} else {
				//rm
				if (op->operands[0].extended) {
					rm = op->operands[0].reg;
				} else {
					rm = op->operands[0].regs[0];
				}
				//[ebp] alone is illegal, so we need to fake a [ebp+0]
				if (rm == 5 && mod == 0) {
					mod = 1;
				}

				//sib
				int index = op->operands[0].regs[1];
				int scale = getsib(op->operands[0].scale[1]);
				if (index != -1) {
					use_sib = true;
					sib = (scale << 6) | (index << 3) | rm;
				} else if (rm == 4) {
					use_sib = true;
					sib = 0x24;
				}
				if (use_sib) {
					rm = B0100;
				}
				if (rip_rel) {
					modrm = (B0000 << 6) | (reg << 3) | B0101;
					sib = (scale << 6) | (B0100 << 3) | B0101;
				} else {
					modrm = (mod << 6) | (reg << 3) | rm;
				}
			}

			//build the final result
			if (use_aso) {
				data[l++] = 0x67;
			}
			if (use_oso) {
				data[l++] = 0x66;
			}
			if (use_rex) {
				data[l++] = rex;
			}
			data[l++] = opcode;
			data[l++] = modrm;
			if (use_sib) {
				data[l++] = sib;
			}
			//offset
			if (mod == 1) {
				data[l++] = offset;
			} else if (reg_bits == 16 && mod == 2) {
				data[l++] = offset;
				data[l++] = offset >> 8;
			} else if (mod == 2 || rip_rel) {
				data[l++] = offset;
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
			//immediate
			int byte;
			for (byte = 0; byte < dest_bits && byte < 32; byte += 8) {
				data[l++] = (immediate >> byte);
			}
		}
	} else if (op->operands[1].type & OT_REGALL && !(op->operands[1].type & OT_MEMORY)) {
		if (op->operands[0].type & OT_CONSTANT) {
			return -1;
		}
		if (op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG
				&& op->operands[1].type & OT_REGTYPE & OT_SEGMENTREG) {
			return -1;
		}
		if (is_debug_or_control (op->operands[0]) &&
				!(op->operands[1].type & OT_REGTYPE & OT_GPREG)) {
			return -1;
		}
		if (is_debug_or_control (op->operands[1])
				&& !(op->operands[0].type & OT_REGTYPE & OT_GPREG)) {
			return -1;
		}
		const bool absolute = op->operands[0].regs[0] == X86R_UNDEFINED && op->operands[0].regs[1] == X86R_UNDEFINED;
		if (bits == 64 && absolute && op->operands[0].type & OT_MEMORY && !(op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG)
				&& op->operands[1].reg == X86R_EAX && !op->operands[1].extended && (op->operands[1].type & OT_REGTYPE & OT_GPREG)) {
			// the accumulator takes a 64-bit address, as the load does
			const ut64 addr = (ut64)(op->operands[0].offset * op->operands[0].offset_sign);
			if (op->operands[1].type & OT_QWORD) {
				data[l++] = 0x48;
			} else if (op->operands[1].type & OT_WORD) {
				data[l++] = 0x66;
			}
			data[l++] = (op->operands[1].type & OT_BYTE)? 0xa2: 0xa3;
			r_write_le64 (data + l, addr);
			return l + 8;
		}
		if (use_op_reg_mem (bits, &op->operands[0]) && op->operands[0].type & OT_MEMORY && !(op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG)
				&& (bits == 64 || !absolute)
				&& (op->operands[1].type & OT_REGTYPE & OT_GPREG)) {
			return op_reg_mem (bits, data, &op->operands[1], &op->operands[0],
				(op->operands[1].type & OT_BYTE)? 0x88: 0x89);
		}
		// Check reg sizes match
		if (op->operands[0].type & OT_REGTYPE && op->operands[1].type & OT_REGTYPE) {
			if (!((op->operands[0].type & ALL_SIZE) & (op->operands[1].type & ALL_SIZE))) {
				return -1;
			}
		}

		const Operand *dst = &op->operands[0];
		const Operand *src = &op->operands[1];
		if (bits == 64 && !(dst->type & OT_MEMORY)
				&& (dst->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE) && (src->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE)
				&& (dst->type & src->type & (OT_BYTE | OT_WORD))) {
			// 8 and 16-bit registers: 0x66 goes before REX, which r8-r15 and spl, bpl, sil and dil need
			const bool byte = dst->type & OT_BYTE;
			const int rexbits = (dst->extended? 1: 0) | (src->extended? 4: 0);
			if (!byte) {
				data[l++] = 0x66;
			}
			if (rexbits || (byte && (dst->rex_prefixed || src->rex_prefixed))) {
				if (byte && ((dst->reg >= 4 && !dst->rex_prefixed && !dst->extended)
						|| (src->reg >= 4 && !src->rex_prefixed && !src->extended))) {
					return -1; // ah, ch, dh and bh can't be encoded with a REX prefix
				}
				data[l++] = 0x40 | rexbits;
			}
			data[l++] = byte? 0x88: 0x89;
			data[l++] = 0xc0 | (src->reg & 7) << 3 | (dst->reg & 7);
			return l;
		}

		if (bits == 64) {
			if (op->operands[0].extended) {
				rex = 1;
			}
			if (op->operands[1].extended) {
				rex += 4;
			}
			if (op->operands[1].type & OT_QWORD) {
				if (!(op->operands[0].type & OT_QWORD)) {
					data[l++] = 0x67;
					data[l++] = 0x48;
				}
			}
			if (op->operands[1].type & OT_QWORD &&
				op->operands[0].type & OT_QWORD) {
				data[l++] = 0x48 | rex;
			}
			if (op->operands[1].type & OT_DWORD &&
				op->operands[0].type & OT_DWORD) {
				data[l++] = 0x40 | rex;
			}
		} else if (op->operands[0].extended && op->operands[1].extended) {
			data[l++] = 0x45;
		}
		if (bits == 16 && !(dst->type & OT_MEMORY) && (dst->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE)
				&& (src->type & OT_REGTYPE) == (OT_GPREG & OT_REGTYPE) && (dst->type & OT_DWORD)) {
			data[l++] = 0x66;
		}
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (op->operands[1].type & OT_REGTYPE & OT_SEGMENTREG) {
			data[l++] = 0x8c;
		} else if (is_debug_or_control (op->operands[0])) {
			data[l++] = 0x0f;
			if (op->operands[0].type & OT_REGTYPE & OT_DEBUGREG) {
				data[l++] = 0x23;
			} else {
				data[l++] = 0x22;
			}
		} else if (is_debug_or_control(op->operands[1])) {
			data[l++] = 0x0f;
			if (op->operands[1].type & OT_REGTYPE & OT_DEBUGREG) {
				data[l++] = 0x21;
			} else {
				data[l++] = 0x20;
			}
		} else {
			if (a->config->bits > 16 && op->operands[0].type & OT_WORD) {
				data[l++] = 0x66;
			}
			data[l++] = (op->operands[0].type & OT_BYTE) ? 0x88 : 0x89;
		}

		if (op->operands[0].scale[0] > 1) {
			data[l++] = op->operands[1].reg << 3 | 4;
			data[l++] = getsib (op->operands[0].scale[0]) << 6
					| op->operands[0].regs[0] << 3
					| 5;

			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;

			return l;
		}

		if (!(op->operands[0].type & OT_MEMORY)) {
			if (op->operands[0].reg == X86R_UNDEFINED ||
				op->operands[1].reg == X86R_UNDEFINED) {
				return -1;
			}
			mod = 0x3;
			data[l++] = (is_debug_or_control (op->operands[0]))
				? mod << 6 | op->operands[0].reg << 3 | op->operands[1].reg
				: mod << 6 | op->operands[1].reg << 3 | op->operands[0].reg;
		} else if (op->operands[0].regs[0] == X86R_UNDEFINED) {
			data[l++] = op->operands[1].reg << 3 | 0x5;
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
		} else {
			if (op->operands[0].type & OT_MEMORY) {
				if (op->operands[0].regs[1] != X86R_UNDEFINED) {
					data[l++] = op->operands[1].reg << 3 | 0x4;
					data[l++] = op->operands[0].regs[1] << 3 | op->operands[0].regs[0];
					return l;
				}
				if (bits == 64 && op->operands[0].regs[0] == X86R_RIP) {
					data[l++] = op->operands[1].reg << 3 | 0x5;
					r_write_le32 (data + l, (ut32)offset);
					l += 4;
					return l;
				}
				if (offset) {
					mod = (offset > 128 || offset < -129) ? 0x2 : 0x1;
				}
				if (op->operands[0].regs[0] == X86R_EBP) {
					mod = 0x2;
				}
				data[l++] = mod << 6 | op->operands[1].reg << 3 | op->operands[0].regs[0];
				if (op->operands[0].regs[0] == X86R_ESP) {
					data[l++] = 0x24;
				}
				if (offset) {
					data[l++] = offset;
				}
				if (mod == 2) {
					// warning C4293: '>>': shift count negative or too big, undefined behavior
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			}
		}
	} else if (op->operands[1].type & OT_MEMORY) {
		if (op->operands[0].type & OT_MEMORY) {
			return -1;
		}
		offset = op->operands[1].offset * op->operands[1].offset_sign;
		if (op->operands[0].reg == X86R_EAX && !op->operands[0].extended && op->operands[1].regs[0] == X86R_UNDEFINED) {
			if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0x48;
			} else if (op->operands[0].type & OT_WORD && bits != 16) {
				data[l++] = 0x66;
			}
			if (op->operands[0].type & OT_BYTE) {
				data[l++] = 0xa0;
			} else {
				data[l++] = 0xa1;
			}
			data[l++] = offset;
			data[l++] = offset >> 8;
			if (bits >= 32) {
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
				if (bits == 64) {
					data[l++] = offset >> 32;
					data[l++] = offset >> 40;
					data[l++] = offset >> 48;
					data[l++] = offset >> 56;
				}
			}
			return l;
		}

		if (op->operands[1].type & OT_REGTYPE & OT_SEGMENTREG) {
			if (op->operands[1].scale[0] == 0) {
				return -1;
			}
			data[l++] = SEG_REG_PREFIXES[op->operands[1].regs[0] % 6];
			data[l++] = 0x8b;
			data[l++] = (((ut32)op->operands[0].reg) << 3) | 0x5;
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
			return l;
		}

		if (use_op_reg_mem (bits, &op->operands[1]) && (bits == 64 || op->operands[1].regs[0] != X86R_UNDEFINED || op->operands[1].regs[1] != X86R_UNDEFINED)
				&& (op->operands[0].type & OT_REGTYPE & OT_GPREG)) {
			return op_reg_mem (bits, data, &op->operands[0], &op->operands[1],
				(op->operands[0].type & OT_BYTE)? 0x8a: 0x8b);
		}

		if (bits == 64) {
			if (op->operands[0].type & OT_QWORD) {
				if (!(op->operands[1].type & OT_QWORD)) {
					if (op->operands[1].regs[0] != -1) {
						data[l++] = 0x67;
					}
					data[l++] = 0x48;
				}
			} else if (op->operands[1].type & OT_DWORD) {
				data[l++] = 0x44;
			} else if (!(op->operands[1].type & OT_QWORD)) {
				data[l++] = 0x67;
			}
			if (op->operands[1].type & OT_QWORD &&
				op->operands[0].type & OT_QWORD) {
				if (op->operands[0].extended) {
					data[l++] = 0x4c; // r12, r13, ..
				} else {
					data[l++] = 0x48; // rax, rbx, ..
				}
			}
		}

		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
			data[l++] = op->operands[1].type & OT_BYTE ? 0x8a : 0x8b;
		} else {
			data[l++] = (op->operands[1].type & OT_BYTE ||
				op->operands[0].type & OT_BYTE) ?
				0x8a : 0x8b;
		}

		if (op->operands[1].regs[0] == X86R_UNDEFINED) {
			if (bits == 64) {
				data[l++] = op->operands[0].reg << 3 | 0x4;
				data[l++] = 0x25;
			} else {
				data[l++] = op->operands[0].reg << 3 | 0x5;
			}
			data[l++] = offset;
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
		} else {
			if (op->operands[1].scale[0] > 1) {
				data[l++] = op->operands[0].reg << 3 | 4;

				if (op->operands[1].scale[0] >= 2) {
					base = 5;
				}
				if (base) {
					data[l++] = getsib (op->operands[1].scale[0]) << 6 | op->operands[1].regs[0] << 3 | base;
				} else {
					data[l++] = getsib (op->operands[1].scale[0]) << 3 | op->operands[1].regs[0];
				}
				if (offset || base) {
					data[l++] = offset;
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
				return l;
			}
			if (op->operands[1].regs[1] != X86R_UNDEFINED) {
				data[l++] = op->operands[0].reg << 3 | 0x4;
				data[l++] = op->operands[1].regs[1] << 3 | op->operands[1].regs[0];
				return l;
			}

			if (offset || op->operands[1].regs[0] == X86R_EBP) {
				mod = 0x2;
				if (op->operands[1].offset > 127) {
					mod = 0x4;
				}
			}
			if (bits == 64 && offset && op->operands[0].type & OT_QWORD) {
				if (op->operands[1].regs[0] == X86R_RIP) {
					data[l++] = 0x5;
				} else {
					const ut8 pfx = (op->operands[1].offset > 127)? 0x80: 0x40;
					data[l++] = pfx | op->operands[0].reg << 3 | op->operands[1].regs[0];
				}
				if (op->operands[1].offset > 127) {
					mod = 0x1;
				}
			} else {
				if (op->operands[1].regs[0] == X86R_EIP && (op->operands[0].type & OT_DWORD)) {
					data[l++] = 0x0d;
				} else if (op->operands[1].regs[0] == X86R_RIP && (op->operands[0].type & OT_QWORD)) {
					data[l++] = 0x05;
				} else {
					data[l++] = mod << 5 | op->operands[0].reg << 3 | op->operands[1].regs[0];
				}
			}
			if (op->operands[1].regs[0] == X86R_ESP) {
				data[l++] = 0x24;
			}
			if (mod >= 0x2) {
				data[l++] = offset;
				if (op->operands[1].offset > 128 || op->operands[1].regs[0] == X86R_EIP) {
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			} else if (bits == 64 && (offset || op->operands[1].regs[0] == X86R_RIP)) {
				data[l++] = offset;
				if (op->operands[1].offset > 127 || op->operands[1].regs[0] == X86R_RIP) {
					data[l++] = offset >> 8;
					data[l++] = offset >> 16;
					data[l++] = offset >> 24;
				}
			}
		}
	}
	return l;
}

// Only for MOV r64, imm64
static int opmovabs(RArchSession *a, ut8 *data, const Opcode *op) {
	if (!(a->config->bits == 64 && (op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)
			&& (op->operands[0].type & OT_QWORD) && (op->operands[1].type & OT_CONSTANT))) {
		return -1;
	}
	int l = 0;
	int byte_shift;
	ut64 immediate;
	if (op->operands[0].extended) {
		data[l++] = 0x49;
	} else {
		data[l++] = 0x48;
	}
	data[l++] = 0xb8 | op->operands[0].reg;
	immediate = op->operands[1].immediate * op->operands[1].sign;
	for (byte_shift = 0; byte_shift < 8; byte_shift++) {
		data[l++] = immediate >> (byte_shift * 8);
	}
	return l;
}

static int opmul(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count == 1 && (a->config->bits != 16 || !(op->operands[0].type & OT_MEMORY))) {
		return op_rm_ext (a->config->bits, data, &op->operands[0], 4, 0xf6, 0xf7);
	}
	int l = 0;

	if (op->operands[0].type & OT_QWORD) {
		data[l++] = 0x48;
	}
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x66;
		}
		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			data[l++] = 0xf7;
		}
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x20 | op->operands[0].regs[0];
		} else {
			data[l++] = 0xe0 | op->operands[0].reg;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int oppop(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int offset = 0;
	int mod = 0;
	if ((op->operands[0].type & OT_GPREG) && !(op->operands[0].type & OT_MEMORY)) {
		if (op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG) {
			ut8 base;
			if (op->operands[0].reg & X86R_FS) {
				data[l++] = 0x0f;
				base = 0x81;
			} else {
				base = 0x7;
			}
			data[l++] = base + (8 * op->operands[0].reg);
		} else {
			if ((op->operands[0].type & OT_WORD) && a->config->bits != 16) {
				data[l++] = 0x66;
			}
			if (op->operands[0].extended && a->config->bits == 64) {
				data[l++] = 0x41;
			}
			ut8 base = 0x58;
			data[l++] = base + op->operands[0].reg;
		}
	} else if (op->operands[0].type & OT_MEMORY) {
		if (a->config->bits != 16) {
			return op_rm_near (a->config->bits, data, &op->operands[0], 0, 0x8f);
		}
		data[l++] = 0x8f;
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (offset != 0 || op->operands[0].regs[0] == X86R_EBP) {
			mod = 1;
			if (offset >= 128 || offset < -128) {
				mod = 2;
			}
			data[l++] = mod << 6 | op->operands[0].regs[0];
			if (op->operands[0].regs[0] == X86R_ESP) {
				data[l++] = 0x24;
			}
			data[l++] = offset;
			if (mod == 2) {
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
		} else {
			data[l++] = op->operands[0].regs[0];
			if (op->operands[0].regs[0] == X86R_ESP) {
				data[l++] = 0x24;
			}
		}

	}
	return l;
}

static int oppush(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int mod = 0;
	st32 immediate = 0;
	st32 offset = 0;
	if (op->operands[0].type & OT_GPREG
			&& !(op->operands[0].type & OT_MEMORY)) {
		if (op->operands[0].type & OT_REGTYPE & OT_SEGMENTREG) {
			ut8 base;
			if (op->operands[0].reg & X86R_FS) {
				data[l++] = 0x0f;
				base = 0x80;
			} else {
				base = 0x6;
			}
			data[l++] = base + (8 * op->operands[0].reg);
		} else {
			if ((op->operands[0].type & OT_WORD) && a->config->bits != 16) {
				data[l++] = 0x66;
			}
			if (op->operands[0].extended && a->config->bits == 64) {
				data[l++] = 0x41;
			}
			ut8 base = 0x50;
			if (op->operands[0].reg == X86R_RIP) {
				R_LOG_ERROR ("Invalid register");
				return -1;
			}
			data[l++] = base + op->operands[0].reg;
		}
	} else if (op->operands[0].type & OT_MEMORY) {
		if (a->config->bits != 16) {
			return op_rm_near (a->config->bits, data, &op->operands[0], 6, 0xff);
		}
		data[l++] = 0xff;
		offset = op->operands[0].offset * op->operands[0].offset_sign;
		if (offset != 0 || op->operands[0].regs[0] == X86R_EBP) {
			mod = 1;
			if (offset >= 128 || offset < -128) {
				mod = 2;
			}
			data[l++] = mod << 6 | 6 << 3 | op->operands[0].regs[0];
			if (op->operands[0].regs[0] == X86R_ESP) {
				data[l++] = 0x24;
			}
			data[l++] = offset;
			if (mod == 2) {
				data[l++] = offset >> 8;
				data[l++] = offset >> 16;
				data[l++] = offset >> 24;
			}
		} else {
			mod = 3;
			data[l++] = mod << 4 | op->operands[0].regs[0];
			if (op->operands[0].regs[0] == X86R_ESP) {
				data[l++] = 0x24;
			}
		}
	} else {
		if (immediate_out_of_range (a->config->bits, op->operands[0].immediate)) {
			return -1;
		}
		immediate = op->operands[0].immediate * op->operands[0].sign;
		if (immediate >= 128 || immediate < -128) {
			data[l++] = 0x68;
			data[l++] = immediate;
			data[l++] = immediate >> 8;
			data[l++] = immediate >> 16;
			data[l++] = immediate >> 24;
		} else {
			data[l++] = 0x6a;
			data[l++] = immediate;
		}
	}
	return l;
}

static int opout(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	st32 immediate = 0;
	if (op->operands[0].reg == X86R_DX) {
		if (op->operands[1].reg == X86R_AL && op->operands[1].type & OT_BYTE) {
			data[l++] = 0xee;
			return l;
		}
		if (op->operands[1].reg == X86R_AX && op->operands[1].type & OT_WORD) {
			data[l++] = 0x66;
			data[l++] = 0xef;
			return l;
		}
		if (op->operands[1].reg == X86R_EAX && op->operands[1].type & OT_DWORD) {
			data[l++] = 0xef;
			return l;
		}
	} else if (op->operands[0].type & OT_CONSTANT) {
		if (op->operands[0].immediate > 255) {
			return -1;
		}
		immediate = op->operands[0].immediate * op->operands[0].sign;
		if (immediate > 255 || immediate < -128) {
			return -1;
		}
		if (op->operands[1].reg == X86R_AL && op->operands[1].type & OT_BYTE) {
			data[l++] = 0xe6;
		} else if (op->operands[1].reg == X86R_AX && op->operands[1].type & OT_WORD) {
			data[l++] = 0x66;
			data[l++] = 0xe7;
		} else if (op->operands[1].reg == X86R_EAX && op->operands[1].type & OT_DWORD) {
			data[l++] = 0xe7;
		} else {
			return -1;
		}
		data[l++] = immediate;
	} else {
		return -1;
	}
	return l;
}

static int oploop(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	if (!strcmp (op->mnemonic, "loope") || !strcmp (op->mnemonic, "loopz")) {
		data[l++] = 0xe1;
	} else if (!strcmp (op->mnemonic, "loopne") || !strcmp (op->mnemonic, "loopnz")) {
		data[l++] = 0xe0;
	} else {
		data[l++] = 0xe2;
	}
	st8 delta = op->operands[0].immediate - op->addr - 2;
	data[l++] = (ut8)delta;
	return l;
}

static int opret(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	if (op->operands[0].type == OT_UNKNOWN) {
		data[l++] = 0xc3;
	} else if (op->operands[0].type & (OT_CONSTANT | OT_WORD)) {
		st32 immediate = op->operands[0].immediate * op->operands[0].sign;
		data[l++] = 0xc2;
		data[l++] = immediate;
		data[l++] = immediate >> 8;
	} else if (a->config->bits == 16) {
		data[l++] = 0xc3;
	}
	return l;
}

static int opretf(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	st32 immediate = 0;
	if (op->operands[0].type & OT_CONSTANT) {
		immediate = op->operands[0].immediate * op->operands[0].sign;
		data[l++] = 0xca;
		data[l++] = immediate;
		data[l++] = immediate >> 8;
	} else if (op->operands[0].type == OT_UNKNOWN) {
		data[l++] = 0xcb;
	}
	return l;
}

// movsq, cmpsq, stosq, lodsq and scasq: REX.W and the dword form's opcode, 64-bit mode only
static int opstrq(RArchSession *a, ut8 *data, const Opcode *op) {
	static const struct {
		const char *mnemonic;
		ut8 opcode;
	} ops[] = {
		{ "movsq", 0xa5 }, { "cmpsq", 0xa7 }, { "stosq", 0xab }, { "lodsq", 0xad }, { "scasq", 0xaf }
	};
	if (a->config->bits != 64 || op->operands_count) {
		return -1;
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (ops); i++) {
		if (!r_str_casecmp (op->mnemonic, ops[i].mnemonic)) {
			data[0] = 0x48;
			data[1] = ops[i].opcode;
			return 2;
		}
	}
	return -1;
}

static int opstos(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	if (!strcmp (op->mnemonic, "stosw")) {
		data[l++] = 0x66;
	}
	if (!strcmp (op->mnemonic, "stosb")) {
		data[l++] = 0xaa;
	} else if (!strcmp (op->mnemonic, "stosw")) {
		data[l++] = 0xab;
	} else if (!strcmp (op->mnemonic, "stosd")) {
		data[l++] = 0xab;
	}
	return l;
}

static int opset(RArchSession *a, ut8 *data, const Opcode *op) {
	if (!(op->operands[0].type & (OT_GPREG | OT_BYTE))) {return -1;}
	int l = 0;
	int mod = 0;
	int reg = op->operands[0].regs[0];

	data[l++] = 0x0f;
	if (!strcmp (op->mnemonic, "seto")) {
		data[l++] = 0x90;
	} else if (!strcmp (op->mnemonic, "setno")) {
		data[l++] = 0x91;
	} else if (!strcmp (op->mnemonic, "setb")
			|| !strcmp (op->mnemonic, "setnae")
			|| !strcmp (op->mnemonic, "setc")) {
		data[l++] = 0x92;
	} else if (!strcmp (op->mnemonic, "setnb")
			|| !strcmp (op->mnemonic, "setae")
			|| !strcmp (op->mnemonic, "setnc")) {
		data[l++] = 0x93;
	} else if (!strcmp (op->mnemonic, "setz")
			|| !strcmp (op->mnemonic, "sete")) {
		data[l++] = 0x94;
	} else if (!strcmp (op->mnemonic, "setnz")
			|| !strcmp (op->mnemonic, "setne")) {
		data[l++] = 0x95;
	} else if (!strcmp (op->mnemonic, "setbe")
			|| !strcmp (op->mnemonic, "setna")) {
		data[l++] = 0x96;
	} else if (!strcmp (op->mnemonic, "setnbe")
			|| !strcmp (op->mnemonic, "seta")) {
		data[l++] = 0x97;
	} else if (!strcmp (op->mnemonic, "sets")) {
		data[l++] = 0x98;
	} else if (!strcmp (op->mnemonic, "setns")) {
		data[l++] = 0x99;
	} else if (!strcmp (op->mnemonic, "setp")
			|| !strcmp (op->mnemonic, "setpe")) {
		data[l++] = 0x9a;
	} else if (!strcmp (op->mnemonic, "setnp")
			|| !strcmp (op->mnemonic, "setpo")) {
		data[l++] = 0x9b;
	} else if (!strcmp (op->mnemonic, "setl")
			|| !strcmp (op->mnemonic, "setnge")) {
		data[l++] = 0x9c;
	} else if (!strcmp (op->mnemonic, "setnl")
			|| !strcmp (op->mnemonic, "setge")) {
		data[l++] = 0x9d;
	} else if (!strcmp (op->mnemonic, "setle")
			|| !strcmp (op->mnemonic, "setng")) {
		data[l++] = 0x9e;
	} else if (!strcmp (op->mnemonic, "setnle")
			|| !strcmp (op->mnemonic, "setg")) {
		data[l++] = 0x9f;
	} else {
		return -1;
	}
	if (a->config->bits != 16) {
		// setcc always writes a byte
		Operand rm = op->operands[0];
		if (rm.type & OT_MEMORY) {
			if (rm.dest_size & ALL_SIZE & ~OT_BYTE) {
				return -1;
			}
			rm.dest_size = OT_BYTE;
		} else if (!(rm.type & OT_BYTE)) {
			return -1;
		}
		const ut16 code = 0x0f00 | data[1];
		return op_rm_ext (a->config->bits, data, &rm, 0, code, code);
	}
	if (!(op->operands[0].type & OT_MEMORY)) {
		mod = 3;
		reg = op->operands[0].reg;
	}
	data[l++] = mod << 6 | reg;
	return l;
}

// test and xchg with a register and a memory operand, in either order: op8 for bytes, op8 + 1 otherwise
static int op_reg_mem_either(int bits, ut8 *data, const Opcode *op, ut8 op8) {
	int i;
	for (i = 0; i < 2; i++) {
		const Operand *mem = &op->operands[i];
		const Operand *reg = &op->operands[1 - i];
		if (!(mem->type & OT_MEMORY) || (mem->type & OT_REGTYPE & OT_SEGMENTREG)
				|| !(reg->type & OT_REGTYPE & OT_GPREG) || (reg->type & OT_MEMORY)) {
			continue;
		}
		const ut8 opcode = op8 + ((reg->type & OT_BYTE)? 0: 1);
		if (mem->regs[0] == X86R_UNDEFINED && mem->regs[1] == X86R_UNDEFINED) {
			if (bits != 32) {
				// 64-bit mode needs the SIB form of a bare [disp32], which op_reg_mem writes
				return (bits == 64)? op_reg_mem (bits, data, reg, mem, opcode): 0;
			}
			if (mem->explicit_size && !(mem->dest_size & reg->type & ALL_SIZE)) {
				return -1;
			}
			int l = 0;
			if (reg->type & OT_WORD) {
				data[l++] = 0x66;
			}
			data[l++] = opcode;
			data[l++] = (reg->reg & 7) << 3 | 5;
			r_write_le32 (data + l, (ut32)(mem->offset * mem->offset_sign));
			return l + 4;
		}
		return use_op_reg_mem (bits, mem)? op_reg_mem (bits, data, reg, mem, opcode): 0;
	}
	return 0;
}

// test r/m, imm in 32 or 64-bit mode: f6 /0 ib, f7 /0 iw/id
static int optest_imm(int bits, ut8 *data, const Opcode *op) {
	const Operand *rm = &op->operands[0];
	ut32 size = rm->type & ALL_SIZE;
	if ((rm->type & OT_MEMORY) && rm->dest_size) {
		size = rm->dest_size & ALL_SIZE;
	}
	// byte, word and dword immediates are truncated, like mov
	const st64 imm = (st64)op->operands[1].immediate * op->operands[1].sign;
	if (op->operands_count != 2 || (size == OT_DWORD && (imm < -(st64)UT32_MAX || imm > UT32_MAX))
			|| (size == OT_QWORD && (imm < ST32_MIN || imm > ST32_MAX))) {
		return -1;
	}
	int l = op_rm_ext (bits, data, rm, 0, 0xf6, 0xf7);
	if (l < 0) {
		return -1;
	}
	if (size == OT_BYTE) {
		data[l++] = (ut8)imm;
	} else if (size == OT_WORD) {
		r_write_le16 (data + l, (ut16)imm);
		l += 2;
	} else {
		r_write_le32 (data + l, (ut32)imm);
		l += 4;
	}
	return l;
}

static int optest(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	if (!op->operands[0].type || !op->operands[1].type) {
		R_LOG_ERROR ("Invalid operands");
		return -1;
	}
	l = op_reg_mem_either (a->config->bits, data, op, 0x84);
	if (l) {
		return l;
	}
	const int bits = a->config->bits;
	const Operand *dst = &op->operands[0];
	if ((op->operands[1].type & OT_CONSTANT) && (bits == 64 || (bits == 16 && !(dst->type & OT_MEMORY)) || (bits == 32 && (!(dst->type & OT_MEMORY)
			|| use_op_reg_mem (bits, dst) || dst->regs[0] == X86R_UNDEFINED)))) {
		return optest_imm (bits, data, op);
	}
	const Operand *src = &op->operands[1];
	if ((dst->type & OT_REGTYPE & OT_GPREG) && (src->type & OT_REGTYPE & OT_GPREG)
			&& !((dst->type | src->type) & OT_MEMORY)) {
		// test r/m, reg: 84 /r for bytes, 85 /r otherwise
		if (op->operands_count != 2 || !(dst->type & src->type & ALL_SIZE)) {
			return -1;
		}
		ut8 rex = 0;
		if (dst->type & OT_QWORD) {
			rex |= 8;
		}
		if (src->extended) {
			rex |= 4;
		}
		if (dst->extended) {
			rex |= 1;
		}
		const bool rex_needed = rex || dst->rex_prefixed || src->rex_prefixed;
		if (rex_needed && (bits != 64 || ((dst->type & OT_BYTE)
				&& ((dst->reg >= 4 && !dst->rex_prefixed && !dst->extended)
				|| (src->reg >= 4 && !src->rex_prefixed && !src->extended))))) {
			return -1; // ah, ch, dh and bh can't be encoded with a REX prefix
		}
		if (!(dst->type & OT_BYTE) && ((bits == 16) != !!(dst->type & OT_WORD))) {
			data[l++] = 0x66;
		}
		if (rex_needed) {
			data[l++] = 0x40 | rex;
		}
		data[l++] = (dst->type & OT_BYTE)? 0x84: 0x85;
		data[l++] = 0xc0 | (src->reg & 7) << 3 | (dst->reg & 7);
		return l;
	}
	if (a->config->bits == 64) {
		if (op->operands[0].type & OT_MEMORY &&
			op->operands[0].reg_size & OT_DWORD) {
			data[l++] = 0x67;
		}
		if (op->operands[0].type & OT_QWORD) {
			if (op->operands[0].extended &&
				op->operands[1].extended) {
				data[l++] = 0x4d;
			} else {
				data[l++] = 0x48;
			}
		}
	}

	if (op->operands[1].type & OT_CONSTANT) {
		if (op->operands[0].type & OT_BYTE) {
			data[l++] = 0xf6;
		} else {
			if (op->operands[0].type & OT_WORD && a->config->bits != 16) {
				data[l++] = 0x66;
			}
			data[l++] = 0xf7;
		}
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x00 | op->operands[0].reg;
		} else {
			data[l++] = 0xc0 | op->operands[0].reg;
		}
		data[l++] = op->operands[1].immediate >> 0;
		if (op->operands[0].type & OT_BYTE) {
			return l;
		}
		data[l++] = op->operands[1].immediate >> 8;
		if (op->operands[0].type & OT_WORD) {
			return l;
		}
		data[l++] = op->operands[1].immediate >> 16;
		data[l++] = op->operands[1].immediate >> 24;
		return l;
	}
	if (op->operands[0].type & OT_BYTE ||
		op->operands[1].type & OT_BYTE) {
		data[l++] = 0x84;
	} else {
		data[l++] = 0x85;
	}
	if (op->operands[0].type & OT_MEMORY) {
		data[l++] = 0x00 | op->operands[1].reg << 3 | op->operands[0].regs[0];
	} else {
		if (op->operands[1].type & OT_MEMORY) {
			data[l++] = 0x00 | op->operands[0].reg << 3 | op->operands[1].regs[0];
		} else {
			data[l++] = 0xc0 | op->operands[1].reg << 3 | op->operands[0].reg;
		}
	}
	return l;
}

static int opxchg(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	int mod_byte = 0;
	int reg = 0;
	int rm = 0;
	st32 offset = 0;

	l = op_reg_mem_either (a->config->bits, data, op, 0x86);
	if (l) {
		return l;
	}
	if (op->operands[0].type & OT_MEMORY || op->operands[1].type & OT_MEMORY) {
		data[l++] = 0x87;
		if (op->operands[0].type & OT_MEMORY) {
			rm = op->operands[0].regs[0];
			offset = op->operands[0].offset * op->operands[0].offset_sign;
			reg = op->operands[1].reg;
		} else if (op->operands[1].type & OT_MEMORY) {
			rm = op->operands[1].regs[0];
			offset = op->operands[1].offset * op->operands[1].offset_sign;
			reg = op->operands[0].reg;
		}
		if (offset) {
			mod_byte = 1;
			if (offset < ST8_MIN || offset > ST8_MAX) {
				mod_byte = 2;
			}
		}
	} else {
		if (!((op->operands[0].type & ALL_SIZE)
			& (op->operands[1].type & ALL_SIZE))) { // unmatched operand sizes
			return -1;
		}
		if (a->config->bits == 64
				&& op->operands[0].reg == X86R_EAX
				&& !op->operands[0].extended
				&& op->operands[0].type & OT_DWORD
				&& op->operands[1].reg == X86R_EAX
				&& !op->operands[1].extended
				&& op->operands[1].type & OT_DWORD) {
			data[l++] = 0x87;
			data[l++] = 0xc0;
			return l;
		} else if (op->operands[0].reg == X86R_EAX
				&& !op->operands[0].extended
				&& !(op->operands[0].type & OT_BYTE)
				&& op->operands[1].type & OT_GPREG) {
			if (opsize_prefix (a->config->bits, op->operands[0].type & ALL_SIZE)) {
				data[l++] = 0x66;
			} else if (op->operands[0].type & OT_DWORD
					&& op->operands[1].extended) {
				data[l++] = 0x41;
			} else if (op->operands[0].type & OT_QWORD) {
				if (op->operands[1].extended) {
					data[l++] = 0x49;
				} else {
					data[l++] = 0x48;
				}
			}
			data[l++] = 0x90 + op->operands[1].reg;
			return l;
		} else if (op->operands[1].reg == X86R_EAX
				&& !op->operands[1].extended
				&& !(op->operands[1].type & OT_BYTE)
				&& op->operands[0].type & OT_GPREG) {
			if (opsize_prefix (a->config->bits, op->operands[1].type & ALL_SIZE)) {
				data[l++] = 0x66;
			} else if (op->operands[1].type & OT_DWORD
					&& op->operands[0].extended) {
				data[l++] = 0x41;
			} else if (op->operands[1].type & OT_QWORD) {
				if (op->operands[0].extended) {
					data[l++] = 0x49;
				} else {
					data[l++] = 0x48;
				}
			}
			data[l++] = 0x90 + op->operands[0].reg;
			return l;
		} else if (op->operands[0].type & OT_GPREG
				&& op->operands[1].type & OT_GPREG) {
			if (opsize_prefix (a->config->bits, op->operands[0].type & ALL_SIZE)) {
				data[l++] = 0x66;
			}
			ut8 rex = 0x40
					| op->operands[0].extended
					| op->operands[1].extended << 2
					| !!(op->operands[0].type & OT_QWORD) << 3;
			if (rex != 0x40) {
				data[l++] = rex;
			}
			if (op->operands[0].type & OT_BYTE) {
				data[l++] = 0x86;
			} else {
				data[l++] = 0x87;
			}
			mod_byte = 3;
			reg = op->operands[1].reg;
			rm = op->operands[0].reg;
		}
	}
	data[l++] = mod_byte << 6 | reg << 3 | rm;
	if (mod_byte > 0 && mod_byte < 3) {
		data[l++] = offset;
		if (mod_byte == 2) {
			data[l++] = offset >> 8;
			data[l++] = offset >> 16;
			data[l++] = offset >> 24;
		}
	}
	return l;
}

static int opcdqe(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	int l = 0;
	if (a->config->bits == 64) {
		data[l++] = 0x48;
	}
	data[l++] = 0x98;
	return l;
}

// the x87 memory forms only differ in the opcode and the modrm reg field
static int fpu_mem(ut8 *data, int ext, const Operand *mem) {
	ut8 rex = 0;
	int n = encode_mem (data, ext, mem, &rex);
	return rex? -1: n;
}

static int opfcmov(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	char* fcmov = op->mnemonic + strlen("fcmov");
	switch (op->operands_count) {
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL && op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			if (!strcmp (fcmov, "b")) {
				data[l++] = 0xda;
				data[l++] = 0xc0 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "e")) {
				data[l++] = 0xda;
				data[l++] = 0xc8 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "be")) {
				data[l++] = 0xda;
				data[l++] = 0xd0 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "u")) {
				data[l++] = 0xda;
				data[l++] = 0xd8 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "nb")) {
				data[l++] = 0xdb;
				data[l++] = 0xc0 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "ne")) {
				data[l++] = 0xdb;
				data[l++] = 0xc8 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "nbe")) {
				data[l++] = 0xdb;
				data[l++] = 0xd0 | op->operands[1].reg;
			} else if (!strcmp (fcmov, "nu")) {
				data[l++] = 0xdb;
				data[l++] = 0xd8 | op->operands[1].reg;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opffree(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL)  {
			data[l++] = 0xdd;
			data[l++] = 0xc0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfrstor(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0xdd;
			int mlen = fpu_mem (data + l, 4, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfxch(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xd9;
		data[l++] = 0xc9;
		break;
	case 1:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd9;
			data[l++] = 0xc8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfucom(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdd;
			data[l++] = 0xe0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	case 0:
		data[l++] = 0xdd;
		data[l++] = 0xe1;
		break;
	default:
		return -1;
	}
	return l;
}

static int opfucomp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdd;
			data[l++] = 0xe8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	case 0:
		data[l++] = 0xdd;
		data[l++] = 0xe9;
		break;
	default:
		return -1;
	}
	return l;
}

static int opfaddp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0) {
			data[l++] = 0xde;
			data[l++] = 0xc0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xc1;
		break;
	default:
		return -1;
	}
	return l;
}

static int opfiadd(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfadd(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xc0 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdc;
			data[l++] = 0xc0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opficom(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 2, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 2, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opficomp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 3, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 3, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfild(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xdb;
				int mlen = fpu_mem (data + l, 0, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

// x87 load, store and compare: fld, fst, fstp, fcom, fcomp, fcomi, fcomip, fucomi, fucomip
// {mnemonic, st(i) opcode, st(i) base, memory ext for dword, qword, tbyte (-1 when invalid), memory opcodes}
typedef struct {
	const char *name;
	ut8 reg_op;
	ut8 reg_base;
	int ext[3]; // dword, qword, tbyte
	ut8 mem_op[3];
} X87Mem;

static const X87Mem x87mem_table[] = {
	{ "fld", 0xd9, 0xc0, { 0, 0, 5 }, { 0xd9, 0xdd, 0xdb } },
	{ "fst", 0xdd, 0xd0, { 2, 2, -1 }, { 0xd9, 0xdd, 0 } },
	{ "fstp", 0xdd, 0xd8, { 3, 3, 7 }, { 0xd9, 0xdd, 0xdb } },
	{ "fcom", 0xd8, 0xd0, { 2, 2, -1 }, { 0xd8, 0xdc, 0 } },
	{ "fcomp", 0xd8, 0xd8, { 3, 3, -1 }, { 0xd8, 0xdc, 0 } },
	{ "fcomi", 0xdb, 0xf0, { -1, -1, -1 }, { 0, 0, 0 } },
	{ "fcomip", 0xdf, 0xf0, { -1, -1, -1 }, { 0, 0, 0 } },
	{ "fcompi", 0xdf, 0xf0, { -1, -1, -1 }, { 0, 0, 0 } },
	{ "fucomi", 0xdb, 0xe8, { -1, -1, -1 }, { 0, 0, 0 } },
	{ "fucomip", 0xdf, 0xe8, { -1, -1, -1 }, { 0, 0, 0 } },
	{ "fucompi", 0xdf, 0xe8, { -1, -1, -1 }, { 0, 0, 0 } },
};

static int opx87mem(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	const X87Mem *t = NULL;
	size_t i;
	for (i = 0; i < sizeof (x87mem_table) / sizeof (x87mem_table[0]); i++) {
		if (!strcmp (x87mem_table[i].name, op->mnemonic)) {
			t = &x87mem_table[i];
			break;
		}
	}
	if (!t) {
		return -1;
	}
	int l = 0;
	const bool is_cmp = !strcmp (t->name, "fcom") || !strcmp (t->name, "fcomp");
	const bool fpureg0 = op->operands[0].type & OT_FPUREG & ~OT_REGALL;
	if (op->operands_count == 0) {
		if (!is_cmp) {
			return -1;
		}
		data[l++] = t->reg_op;
		data[l++] = t->reg_base | 1;
		return l;
	}
	if (op->operands_count == 2 && t->mem_op[0] == 0 && fpureg0 && op->operands[0].reg == 0
			&& (op->operands[1].type & OT_FPUREG & ~OT_REGALL)) {
		// fcomi st0, sti
		data[l++] = t->reg_op;
		data[l++] = t->reg_base | op->operands[1].reg;
		return l;
	}
	if (op->operands_count != 1) {
		return -1;
	}
	const Operand *src = &op->operands[0];
	if (src->type & OT_MEMORY) {
		int k;
		if (src->type & OT_DWORD) {
			k = 0;
		} else if (src->type & OT_QWORD) {
			k = 1;
		} else if (src->type & OT_TBYTE) {
			k = 2;
		} else {
			return -1;
		}
		if (t->ext[k] < 0) {
			return -1;
		}
		ut8 modrm[16];
		ut8 rex = 0;
		int n = encode_mem (modrm, t->ext[k], src, &rex);
		if (n < 0) {
			return -1;
		}
		if (src->regs[0] != X86R_UNDEFINED && a->config->bits == 64 && !(src->reg_size & OT_QWORD)) {
			data[l++] = 0x67;
		}
		if (rex) {
			data[l++] = 0x40 | rex;
		}
		data[l++] = t->mem_op[k];
		memcpy (data + l, modrm, n);
		return l + n;
	}
	if (fpureg0) {
		data[l++] = t->reg_op;
		data[l++] = t->reg_base | src->reg;
		return l;
	}
	return -1;
}

static int opfldcw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 5, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfldenv(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 4, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfbld(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_TBYTE) {
			data[l++] = 0xdf;
			int mlen = fpu_mem (data + l, 4, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfbstp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_TBYTE) {
			data[l++] = 0xdf;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfxrstor(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0xae;
			int mlen = fpu_mem (data + l, 1, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfxsave(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0xae;
			int mlen = fpu_mem (data + l, 0, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfist(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 2, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xdb;
				int mlen = fpu_mem (data + l, 2, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfistp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 3, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xdb;
				int mlen = fpu_mem (data + l, 3, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 7, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfisttp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xdf;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xdb;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdd;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfstenv(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x9b;
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfnstenv(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfdiv(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 6, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 6, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xf0 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdc;
			data[l++] = 0xf8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfdivp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xf9;
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xde;
			data[l++] = 0xf8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfidiv(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 6, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 6, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfdivr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 7, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 7, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xf8 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
			       	&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdc;
			data[l++] = 0xf0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfdivrp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xf1;
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xde;
			data[l++] = 0xf0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfidivr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 7, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 7, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfmul(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xc8 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdc;
			data[l++] = 0xc8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfmulp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xc9;
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xde;
			data[l++] = 0xc8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfimul(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 1, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfsub(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 4, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 4, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[0].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xe0 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xdc;
			data[l++] = 0xe8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfsubp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xe9;
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].reg == 0
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xde;
			data[l++] = 0xe8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfisub(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 4, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 4, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfsubr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xd8;
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_QWORD) {
				data[l++] = 0xdc;
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL && op->operands[0].reg == 0
			&& op->operands[1].type & OT_FPUREG & ~OT_REGALL) {
			data[l++] = 0xd8;
			data[l++] = 0xe8 | op->operands[1].reg;
		} else if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
			&& op->operands[1].type & OT_FPUREG & ~OT_REGALL && op->operands[1].reg == 0) {
			data[l++] = 0xdc;
			data[l++] = 0xe0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfsubrp(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 0:
		data[l++] = 0xde;
		data[l++] = 0xe1;
		break;
	case 2:
		if (op->operands[0].type & OT_FPUREG & ~OT_REGALL
				&& op->operands[1].type & OT_FPUREG & ~OT_REGALL && op->operands[1].reg == 0) {
			data[l++] = 0xde;
			data[l++] = 0xe0 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfisubr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			if (op->operands[0].type & OT_DWORD) {
				data[l++] = 0xda;
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else if (op->operands[0].type & OT_WORD) {
				data[l++] = 0xde;
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfnstcw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 7, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfstcw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0x9b;
			data[l++] = 0xd9;
			int mlen = fpu_mem (data + l, 7, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfnstsw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0xdd;
			int mlen = fpu_mem (data + l, 7, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else if (op->operands[0].type & OT_GPREG
			&& op->operands[0].type & OT_WORD
			&& op->operands[0].reg == X86R_AX) {
			data[l++] = 0xdf;
			data[l++] = 0xe0;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfstsw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0x9b;
			data[l++] = 0xdd;
			int mlen = fpu_mem (data + l, 7, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else if (op->operands[0].type & OT_GPREG
				&& op->operands[0].type & OT_WORD
				&& op->operands[0].reg == X86R_AX) {
			data[l++] = 0x9b;
			data[l++] = 0xdf;
			data[l++] = 0xe0;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfnsave(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && (op->operands[0].type & OT_DWORD || !op->operands[0].explicit_size)) {
			data[l++] = 0xdd;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opfsave(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && (op->operands[0].type & OT_DWORD || !op->operands[0].explicit_size)) {
			data[l++] = 0x9b;
			data[l++] = 0xdd;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int oplldt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x0f;
			data[l++] = 0x00;
			if (op->operands[0].type & OT_MEMORY) {
				int mlen = fpu_mem (data + l, 2, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				data[l++] = 0xd0 | op->operands[0].reg;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int oplmsw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x0f;
			data[l++] = 0x01;
			if (op->operands[0].type & OT_MEMORY) {
				int mlen = fpu_mem (data + l, 6, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				data[l++] = 0xf0 | op->operands[0].reg;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int oplgdt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0x01;
			int mlen = fpu_mem (data + l, 2, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int oplidt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0x01;
			int mlen = fpu_mem (data + l, 3, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opsgdt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0x01;
			int mlen = fpu_mem (data + l, 0, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opstmxcsr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_DWORD) {
			data[l++] = 0x0f;
			data[l++] = 0xae;
			int mlen = fpu_mem (data + l, 3, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opstr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_WORD) {
			data[l++] = 0x0f;
			data[l++] = 0x00;
			int mlen = fpu_mem (data + l, 1, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else if (op->operands[0].type & OT_GPREG && op->operands[0].type & OT_DWORD) {
			data[l++] = 0x0f;
			data[l++] = 0x00;
			data[l++] = 0xc8 | op->operands[0].reg;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opsidt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY) {
			data[l++] = 0x0f;
			data[l++] = 0x01;
			int mlen = fpu_mem (data + l, 1, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opsldt(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (a->config->bits == 64) {
			data[l++] = 0x48;
		}
		data[l++] = 0x0f;
		data[l++] = 0x00;
		if (op->operands[0].type & OT_MEMORY) {
			int mlen = fpu_mem (data + l, 0, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			data[l++] = 0xc0 | op->operands[0].reg;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opsmsw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (a->config->bits == 64) {
			data[l++] = 0x48;
		}
		data[l++] = 0x0f;
		data[l++] = 0x01;
		if (op->operands[0].type & OT_MEMORY) {
			int mlen = fpu_mem (data + l, 4, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			data[l++] = 0xe0 | op->operands[0].reg;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opverr(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x0f;
			data[l++] = 0x00;
			if (op->operands[0].type & OT_MEMORY) {
				int mlen = fpu_mem (data + l, 4, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				data[l++] = 0xe0 | op->operands[0].reg;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opverw(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_WORD) {
			data[l++] = 0x0f;
			data[l++] = 0x00;
			if (op->operands[0].type & OT_MEMORY) {
				int mlen = fpu_mem (data + l, 5, &op->operands[0]);
				if (mlen < 0) {
					return -1;
				}
				l += mlen;
			} else {
				data[l++] = 0xe8 | op->operands[0].reg;
			}
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opvmclear(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_QWORD) {
			data[l++] = 0x66;
			data[l++] = 0x0f;
			data[l++] = 0xc7;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opvmon(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY && op->operands[0].type & OT_QWORD) {
			data[l++] = 0xf3;
			data[l++] = 0x0f;
			data[l++] = 0xc7;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opvmptrld(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY
			&& op->operands[0].type & OT_QWORD) {
			data[l++] = 0x0f;
			data[l++] = 0xc7;
			int mlen = fpu_mem (data + l, 6, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

static int opvmptrst(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	switch (op->operands_count) {
	case 1:
		if (op->operands[0].type & OT_MEMORY
			&& op->operands[0].type & OT_QWORD) {
			data[l++] = 0x0f;
			data[l++] = 0xc7;
			int mlen = fpu_mem (data + l, 7, &op->operands[0]);
			if (mlen < 0) {
				return -1;
			}
			l += mlen;
		} else {
			return -1;
		}
		break;
	default:
		return -1;
	}
	return l;
}

// x87 arithmetic with a single st(i) operand: fOP st(i) is st(0) = st(0) OP st(i)
// and fOPp st(i) is st(i) = st(i) OP st(0), as the disassembler prints them.
// Everything else is left to the per mnemonic handlers.
typedef int (*X87AsmFn)(RArchSession *a, ut8 *data, const Opcode *op);

typedef struct {
	const char *name;
	ut8 opcode;
	ut8 base;
	X87AsmFn fallback;
} X87Arith;

static int opffreep(RArchSession *a, ut8 *data, const Opcode *op) {
	if (op->operands_count == 1 && (op->operands[0].type & OT_FPUREG & ~OT_REGALL)) {
		data[0] = 0xdf;
		data[1] = 0xc0 | op->operands[0].reg;
		return 2;
	}
	return -1;
}

static int opx87arith(RArchSession *a, ut8 *data, const Opcode *op) {
	static const X87Arith table[] = {
		{ "fadd", 0xd8, 0xc0, opfadd },
		{ "fmul", 0xd8, 0xc8, opfmul },
		{ "fsub", 0xd8, 0xe0, opfsub },
		{ "fsubr", 0xd8, 0xe8, opfsubr },
		{ "fdiv", 0xd8, 0xf0, opfdiv },
		{ "fdivr", 0xd8, 0xf8, opfdivr },
		{ "faddp", 0xde, 0xc0, opfaddp },
		{ "fmulp", 0xde, 0xc8, opfmulp },
		{ "fsubrp", 0xde, 0xe0, opfsubrp },
		{ "fsubp", 0xde, 0xe8, opfsubp },
		{ "fdivrp", 0xde, 0xf0, opfdivrp },
		{ "fdivp", 0xde, 0xf8, opfdivp },
	};
	size_t i;
	for (i = 0; i < sizeof (table) / sizeof (table[0]); i++) {
		if (strcmp (table[i].name, op->mnemonic)) {
			continue;
		}
		if (op->operands_count == 1 && (op->operands[0].type & OT_FPUREG & ~OT_REGALL)) {
			data[0] = table[i].opcode;
			data[1] = table[i].base | op->operands[0].reg;
			return 2;
		}
		return table[i].fallback (a, data, op);
	}
	return -1;
}

// SSE and MMX instructions: one row per encoding, matched on the operand classes
typedef enum {
	SSE_X,  // xmm, xmm/m
	SSE_S,  // m, xmm (store form)
	SSE_R,  // xmm, xmm (reg only)
	SSE_P,  // mm, mm/m or xmm, xmm/m (66 prefix), packed integer
	SSE_XI, // xmm, xmm/m, imm8
	SSE_XA, // xmm, xmm/m with the imm8 predicate in ext (cmpeqps and friends)
	SSE_MI, // mm, mm/m, imm8
	SSE_PI, // mm, mm/m, imm8 or xmm, xmm/m, imm8 (66 prefix)
	SSE_SH, // mm or xmm, imm8 with the opcode extension in ext
	SSE_GX, // r32/r64, xmm/m (or mm/xmm for pmovmskb, see SSE_GP)
	SSE_GP, // r32, mm or xmm
	SSE_XG, // xmm, r/m32 or r/m64
	SSE_XV, // xmm, xmm/m, xmm0
	SSE_XM, // xmm, mm/m
	SSE_MX, // mm, xmm/m
	SSE_SM, // m, mm
	SSE_GXI, // r32, mm or xmm, imm8
	SSE_IG, // xmm, r/m32 (r/m64 for ext 1), imm8
	SSE_EI, // r/m32 (r/m64 for ext 1), xmm, imm8
} SseKind;

typedef struct {
	const char *name;
	SseKind kind;
	ut8 pfx;
	ut8 map; // 0 for 0f xx, 0x38 for 0f 38 xx and 0x3a for 0f 3a xx
	ut8 opc;
	ut8 ext;
} SseRow;

static const SseRow sse_rows[] = {
	{ "sqrtps", SSE_X, 0x00, 0x00, 0x51, 0 },
	{ "sqrtpd", SSE_X, 0x66, 0x00, 0x51, 0 },
	{ "sqrtss", SSE_X, 0xf3, 0x00, 0x51, 0 },
	{ "sqrtsd", SSE_X, 0xf2, 0x00, 0x51, 0 },
	{ "rsqrtps", SSE_X, 0x00, 0x00, 0x52, 0 },
	{ "rsqrtss", SSE_X, 0xf3, 0x00, 0x52, 0 },
	{ "rcpps", SSE_X, 0x00, 0x00, 0x53, 0 },
	{ "rcpss", SSE_X, 0xf3, 0x00, 0x53, 0 },
	{ "andps", SSE_X, 0x00, 0x00, 0x54, 0 },
	{ "andpd", SSE_X, 0x66, 0x00, 0x54, 0 },
	{ "andnps", SSE_X, 0x00, 0x00, 0x55, 0 },
	{ "andnpd", SSE_X, 0x66, 0x00, 0x55, 0 },
	{ "orps", SSE_X, 0x00, 0x00, 0x56, 0 },
	{ "orpd", SSE_X, 0x66, 0x00, 0x56, 0 },
	{ "xorps", SSE_X, 0x00, 0x00, 0x57, 0 },
	{ "xorpd", SSE_X, 0x66, 0x00, 0x57, 0 },
	{ "addps", SSE_X, 0x00, 0x00, 0x58, 0 },
	{ "addpd", SSE_X, 0x66, 0x00, 0x58, 0 },
	{ "addss", SSE_X, 0xf3, 0x00, 0x58, 0 },
	{ "addsd", SSE_X, 0xf2, 0x00, 0x58, 0 },
	{ "mulps", SSE_X, 0x00, 0x00, 0x59, 0 },
	{ "mulpd", SSE_X, 0x66, 0x00, 0x59, 0 },
	{ "mulss", SSE_X, 0xf3, 0x00, 0x59, 0 },
	{ "mulsd", SSE_X, 0xf2, 0x00, 0x59, 0 },
	{ "subps", SSE_X, 0x00, 0x00, 0x5c, 0 },
	{ "subpd", SSE_X, 0x66, 0x00, 0x5c, 0 },
	{ "subss", SSE_X, 0xf3, 0x00, 0x5c, 0 },
	{ "subsd", SSE_X, 0xf2, 0x00, 0x5c, 0 },
	{ "minps", SSE_X, 0x00, 0x00, 0x5d, 0 },
	{ "minpd", SSE_X, 0x66, 0x00, 0x5d, 0 },
	{ "minss", SSE_X, 0xf3, 0x00, 0x5d, 0 },
	{ "minsd", SSE_X, 0xf2, 0x00, 0x5d, 0 },
	{ "divps", SSE_X, 0x00, 0x00, 0x5e, 0 },
	{ "divpd", SSE_X, 0x66, 0x00, 0x5e, 0 },
	{ "divss", SSE_X, 0xf3, 0x00, 0x5e, 0 },
	{ "divsd", SSE_X, 0xf2, 0x00, 0x5e, 0 },
	{ "maxps", SSE_X, 0x00, 0x00, 0x5f, 0 },
	{ "maxpd", SSE_X, 0x66, 0x00, 0x5f, 0 },
	{ "maxss", SSE_X, 0xf3, 0x00, 0x5f, 0 },
	{ "maxsd", SSE_X, 0xf2, 0x00, 0x5f, 0 },
	{ "unpcklps", SSE_X, 0x00, 0x00, 0x14, 0 },
	{ "unpcklpd", SSE_X, 0x66, 0x00, 0x14, 0 },
	{ "unpckhps", SSE_X, 0x00, 0x00, 0x15, 0 },
	{ "unpckhpd", SSE_X, 0x66, 0x00, 0x15, 0 },
	{ "cvtps2pd", SSE_X, 0x00, 0x00, 0x5a, 0 },
	{ "cvtpd2ps", SSE_X, 0x66, 0x00, 0x5a, 0 },
	{ "cvtss2sd", SSE_X, 0xf3, 0x00, 0x5a, 0 },
	{ "cvtsd2ss", SSE_X, 0xf2, 0x00, 0x5a, 0 },
	{ "cvtdq2ps", SSE_X, 0x00, 0x00, 0x5b, 0 },
	{ "cvtps2dq", SSE_X, 0x66, 0x00, 0x5b, 0 },
	{ "cvttps2dq", SSE_X, 0xf3, 0x00, 0x5b, 0 },
	{ "cvttpd2dq", SSE_X, 0x66, 0x00, 0xe6, 0 },
	{ "cvtdq2pd", SSE_X, 0xf3, 0x00, 0xe6, 0 },
	{ "cvtpd2dq", SSE_X, 0xf2, 0x00, 0xe6, 0 },
	{ "ucomiss", SSE_X, 0x00, 0x00, 0x2e, 0 },
	{ "ucomisd", SSE_X, 0x66, 0x00, 0x2e, 0 },
	{ "comiss", SSE_X, 0x00, 0x00, 0x2f, 0 },
	{ "comisd", SSE_X, 0x66, 0x00, 0x2f, 0 },
	{ "movaps", SSE_X, 0x00, 0x00, 0x28, 0 },
	{ "movaps", SSE_S, 0x00, 0x00, 0x29, 0 },
	{ "movapd", SSE_X, 0x66, 0x00, 0x28, 0 },
	{ "movapd", SSE_S, 0x66, 0x00, 0x29, 0 },
	{ "movups", SSE_X, 0x00, 0x00, 0x10, 0 },
	{ "movups", SSE_S, 0x00, 0x00, 0x11, 0 },
	{ "movupd", SSE_X, 0x66, 0x00, 0x10, 0 },
	{ "movupd", SSE_S, 0x66, 0x00, 0x11, 0 },
	{ "movss", SSE_X, 0xf3, 0x00, 0x10, 0 },
	{ "movss", SSE_S, 0xf3, 0x00, 0x11, 0 },
	{ "movsd", SSE_X, 0xf2, 0x00, 0x10, 0 },
	{ "movsd", SSE_S, 0xf2, 0x00, 0x11, 0 },
	{ "movdqa", SSE_X, 0x66, 0x00, 0x6f, 0 },
	{ "movdqa", SSE_S, 0x66, 0x00, 0x7f, 0 },
	{ "movdqu", SSE_X, 0xf3, 0x00, 0x6f, 0 },
	{ "movdqu", SSE_S, 0xf3, 0x00, 0x7f, 0 },
	{ "movlps", SSE_X, 0x00, 0x00, 0x12, 0 },
	{ "movlps", SSE_S, 0x00, 0x00, 0x13, 0 },
	{ "movlpd", SSE_X, 0x66, 0x00, 0x12, 0 },
	{ "movlpd", SSE_S, 0x66, 0x00, 0x13, 0 },
	{ "movhps", SSE_X, 0x00, 0x00, 0x16, 0 },
	{ "movhps", SSE_S, 0x00, 0x00, 0x17, 0 },
	{ "movhpd", SSE_X, 0x66, 0x00, 0x16, 0 },
	{ "movhpd", SSE_S, 0x66, 0x00, 0x17, 0 },
	{ "movhlps", SSE_R, 0x00, 0x00, 0x12, 0 },
	{ "movlhps", SSE_R, 0x00, 0x00, 0x16, 0 },
	{ "movntps", SSE_S, 0x00, 0x00, 0x2b, 0 },
	{ "movntpd", SSE_S, 0x66, 0x00, 0x2b, 0 },
	{ "movntdq", SSE_S, 0x66, 0x00, 0xe7, 0 },
	{ "lddqu", SSE_X, 0xf2, 0x00, 0xf0, 0 },
	{ "movmskps", SSE_GX, 0x00, 0x00, 0x50, 0 },
	{ "movmskpd", SSE_GX, 0x66, 0x00, 0x50, 0 },
	{ "pmovmskb", SSE_GP, 0x00, 0x00, 0xd7, 0 },
	{ "punpcklbw", SSE_P, 0x00, 0x00, 0x60, 0 },
	{ "punpcklwd", SSE_P, 0x00, 0x00, 0x61, 0 },
	{ "punpckldq", SSE_P, 0x00, 0x00, 0x62, 0 },
	{ "packsswb", SSE_P, 0x00, 0x00, 0x63, 0 },
	{ "pcmpgtb", SSE_P, 0x00, 0x00, 0x64, 0 },
	{ "pcmpgtw", SSE_P, 0x00, 0x00, 0x65, 0 },
	{ "pcmpgtd", SSE_P, 0x00, 0x00, 0x66, 0 },
	{ "packuswb", SSE_P, 0x00, 0x00, 0x67, 0 },
	{ "punpckhbw", SSE_P, 0x00, 0x00, 0x68, 0 },
	{ "punpckhwd", SSE_P, 0x00, 0x00, 0x69, 0 },
	{ "punpckhdq", SSE_P, 0x00, 0x00, 0x6a, 0 },
	{ "packssdw", SSE_P, 0x00, 0x00, 0x6b, 0 },
	{ "pcmpeqb", SSE_P, 0x00, 0x00, 0x74, 0 },
	{ "pcmpeqw", SSE_P, 0x00, 0x00, 0x75, 0 },
	{ "pcmpeqd", SSE_P, 0x00, 0x00, 0x76, 0 },
	{ "psrlw", SSE_P, 0x00, 0x00, 0xd1, 0 },
	{ "psrld", SSE_P, 0x00, 0x00, 0xd2, 0 },
	{ "psrlq", SSE_P, 0x00, 0x00, 0xd3, 0 },
	{ "paddq", SSE_P, 0x00, 0x00, 0xd4, 0 },
	{ "pmullw", SSE_P, 0x00, 0x00, 0xd5, 0 },
	{ "psubusb", SSE_P, 0x00, 0x00, 0xd8, 0 },
	{ "psubusw", SSE_P, 0x00, 0x00, 0xd9, 0 },
	{ "pminub", SSE_P, 0x00, 0x00, 0xda, 0 },
	{ "pand", SSE_P, 0x00, 0x00, 0xdb, 0 },
	{ "paddusb", SSE_P, 0x00, 0x00, 0xdc, 0 },
	{ "paddusw", SSE_P, 0x00, 0x00, 0xdd, 0 },
	{ "pmaxub", SSE_P, 0x00, 0x00, 0xde, 0 },
	{ "pandn", SSE_P, 0x00, 0x00, 0xdf, 0 },
	{ "pavgb", SSE_P, 0x00, 0x00, 0xe0, 0 },
	{ "psraw", SSE_P, 0x00, 0x00, 0xe1, 0 },
	{ "psrad", SSE_P, 0x00, 0x00, 0xe2, 0 },
	{ "pavgw", SSE_P, 0x00, 0x00, 0xe3, 0 },
	{ "pmulhuw", SSE_P, 0x00, 0x00, 0xe4, 0 },
	{ "pmulhw", SSE_P, 0x00, 0x00, 0xe5, 0 },
	{ "psubsb", SSE_P, 0x00, 0x00, 0xe8, 0 },
	{ "psubsw", SSE_P, 0x00, 0x00, 0xe9, 0 },
	{ "pminsw", SSE_P, 0x00, 0x00, 0xea, 0 },
	{ "por", SSE_P, 0x00, 0x00, 0xeb, 0 },
	{ "paddsb", SSE_P, 0x00, 0x00, 0xec, 0 },
	{ "paddsw", SSE_P, 0x00, 0x00, 0xed, 0 },
	{ "pmaxsw", SSE_P, 0x00, 0x00, 0xee, 0 },
	{ "pxor", SSE_P, 0x00, 0x00, 0xef, 0 },
	{ "psllw", SSE_P, 0x00, 0x00, 0xf1, 0 },
	{ "pslld", SSE_P, 0x00, 0x00, 0xf2, 0 },
	{ "psllq", SSE_P, 0x00, 0x00, 0xf3, 0 },
	{ "pmuludq", SSE_P, 0x00, 0x00, 0xf4, 0 },
	{ "pmaddwd", SSE_P, 0x00, 0x00, 0xf5, 0 },
	{ "psadbw", SSE_P, 0x00, 0x00, 0xf6, 0 },
	{ "psubb", SSE_P, 0x00, 0x00, 0xf8, 0 },
	{ "psubw", SSE_P, 0x00, 0x00, 0xf9, 0 },
	{ "psubd", SSE_P, 0x00, 0x00, 0xfa, 0 },
	{ "psubq", SSE_P, 0x00, 0x00, 0xfb, 0 },
	{ "paddb", SSE_P, 0x00, 0x00, 0xfc, 0 },
	{ "paddw", SSE_P, 0x00, 0x00, 0xfd, 0 },
	{ "paddd", SSE_P, 0x00, 0x00, 0xfe, 0 },
	{ "punpcklqdq", SSE_X, 0x66, 0x00, 0x6c, 0 },
	{ "punpckhqdq", SSE_X, 0x66, 0x00, 0x6d, 0 },
	{ "pshufb", SSE_P, 0x00, 0x38, 0x00, 0 },
	{ "phaddw", SSE_P, 0x00, 0x38, 0x01, 0 },
	{ "phaddd", SSE_P, 0x00, 0x38, 0x02, 0 },
	{ "phaddsw", SSE_P, 0x00, 0x38, 0x03, 0 },
	{ "pmaddubsw", SSE_P, 0x00, 0x38, 0x04, 0 },
	{ "phsubw", SSE_P, 0x00, 0x38, 0x05, 0 },
	{ "phsubd", SSE_P, 0x00, 0x38, 0x06, 0 },
	{ "phsubsw", SSE_P, 0x00, 0x38, 0x07, 0 },
	{ "psignb", SSE_P, 0x00, 0x38, 0x08, 0 },
	{ "psignw", SSE_P, 0x00, 0x38, 0x09, 0 },
	{ "psignd", SSE_P, 0x00, 0x38, 0x0a, 0 },
	{ "pmulhrsw", SSE_P, 0x00, 0x38, 0x0b, 0 },
	{ "pabsb", SSE_P, 0x00, 0x38, 0x1c, 0 },
	{ "pabsw", SSE_P, 0x00, 0x38, 0x1d, 0 },
	{ "pabsd", SSE_P, 0x00, 0x38, 0x1e, 0 },
	{ "ptest", SSE_X, 0x66, 0x38, 0x17, 0 },
	{ "pmuldq", SSE_X, 0x66, 0x38, 0x28, 0 },
	{ "pcmpeqq", SSE_X, 0x66, 0x38, 0x29, 0 },
	{ "packusdw", SSE_X, 0x66, 0x38, 0x2b, 0 },
	{ "pcmpgtq", SSE_X, 0x66, 0x38, 0x37, 0 },
	{ "pminsb", SSE_X, 0x66, 0x38, 0x38, 0 },
	{ "pminsd", SSE_X, 0x66, 0x38, 0x39, 0 },
	{ "pminuw", SSE_X, 0x66, 0x38, 0x3a, 0 },
	{ "pminud", SSE_X, 0x66, 0x38, 0x3b, 0 },
	{ "pmaxsb", SSE_X, 0x66, 0x38, 0x3c, 0 },
	{ "pmaxsd", SSE_X, 0x66, 0x38, 0x3d, 0 },
	{ "pmaxuw", SSE_X, 0x66, 0x38, 0x3e, 0 },
	{ "pmaxud", SSE_X, 0x66, 0x38, 0x3f, 0 },
	{ "pmulld", SSE_X, 0x66, 0x38, 0x40, 0 },
	{ "phminposuw", SSE_X, 0x66, 0x38, 0x41, 0 },
	{ "pmovsxbw", SSE_X, 0x66, 0x38, 0x20, 0 },
	{ "pmovsxbd", SSE_X, 0x66, 0x38, 0x21, 0 },
	{ "pmovsxbq", SSE_X, 0x66, 0x38, 0x22, 0 },
	{ "pmovsxwd", SSE_X, 0x66, 0x38, 0x23, 0 },
	{ "pmovsxwq", SSE_X, 0x66, 0x38, 0x24, 0 },
	{ "pmovsxdq", SSE_X, 0x66, 0x38, 0x25, 0 },
	{ "pmovzxbw", SSE_X, 0x66, 0x38, 0x30, 0 },
	{ "pmovzxbd", SSE_X, 0x66, 0x38, 0x31, 0 },
	{ "pmovzxbq", SSE_X, 0x66, 0x38, 0x32, 0 },
	{ "pmovzxwd", SSE_X, 0x66, 0x38, 0x33, 0 },
	{ "pmovzxwq", SSE_X, 0x66, 0x38, 0x34, 0 },
	{ "pmovzxdq", SSE_X, 0x66, 0x38, 0x35, 0 },
	{ "pshufd", SSE_XI, 0x66, 0x00, 0x70, 0 },
	{ "pshufhw", SSE_XI, 0xf3, 0x00, 0x70, 0 },
	{ "pshuflw", SSE_XI, 0xf2, 0x00, 0x70, 0 },
	{ "pshufw", SSE_MI, 0x00, 0x00, 0x70, 0 },
	{ "shufps", SSE_XI, 0x00, 0x00, 0xc6, 0 },
	{ "shufpd", SSE_XI, 0x66, 0x00, 0xc6, 0 },
	{ "cmpps", SSE_XI, 0x00, 0x00, 0xc2, 0 },
	{ "cmppd", SSE_XI, 0x66, 0x00, 0xc2, 0 },
	{ "cmpss", SSE_XI, 0xf3, 0x00, 0xc2, 0 },
	{ "cmpsd", SSE_XI, 0xf2, 0x00, 0xc2, 0 },
	{ "cmpeqps", SSE_XA, 0x00, 0x00, 0xc2, 0 },
	{ "cmpltps", SSE_XA, 0x00, 0x00, 0xc2, 1 },
	{ "cmpleps", SSE_XA, 0x00, 0x00, 0xc2, 2 },
	{ "cmpunordps", SSE_XA, 0x00, 0x00, 0xc2, 3 },
	{ "cmpneqps", SSE_XA, 0x00, 0x00, 0xc2, 4 },
	{ "cmpnltps", SSE_XA, 0x00, 0x00, 0xc2, 5 },
	{ "cmpnleps", SSE_XA, 0x00, 0x00, 0xc2, 6 },
	{ "cmpordps", SSE_XA, 0x00, 0x00, 0xc2, 7 },
	{ "cmpeqpd", SSE_XA, 0x66, 0x00, 0xc2, 0 },
	{ "cmpltpd", SSE_XA, 0x66, 0x00, 0xc2, 1 },
	{ "cmplepd", SSE_XA, 0x66, 0x00, 0xc2, 2 },
	{ "cmpunordpd", SSE_XA, 0x66, 0x00, 0xc2, 3 },
	{ "cmpneqpd", SSE_XA, 0x66, 0x00, 0xc2, 4 },
	{ "cmpnltpd", SSE_XA, 0x66, 0x00, 0xc2, 5 },
	{ "cmpnlepd", SSE_XA, 0x66, 0x00, 0xc2, 6 },
	{ "cmpordpd", SSE_XA, 0x66, 0x00, 0xc2, 7 },
	{ "cmpeqss", SSE_XA, 0xf3, 0x00, 0xc2, 0 },
	{ "cmpltss", SSE_XA, 0xf3, 0x00, 0xc2, 1 },
	{ "cmpless", SSE_XA, 0xf3, 0x00, 0xc2, 2 },
	{ "cmpunordss", SSE_XA, 0xf3, 0x00, 0xc2, 3 },
	{ "cmpneqss", SSE_XA, 0xf3, 0x00, 0xc2, 4 },
	{ "cmpnltss", SSE_XA, 0xf3, 0x00, 0xc2, 5 },
	{ "cmpnless", SSE_XA, 0xf3, 0x00, 0xc2, 6 },
	{ "cmpordss", SSE_XA, 0xf3, 0x00, 0xc2, 7 },
	{ "cmpeqsd", SSE_XA, 0xf2, 0x00, 0xc2, 0 },
	{ "cmpltsd", SSE_XA, 0xf2, 0x00, 0xc2, 1 },
	{ "cmplesd", SSE_XA, 0xf2, 0x00, 0xc2, 2 },
	{ "cmpunordsd", SSE_XA, 0xf2, 0x00, 0xc2, 3 },
	{ "cmpneqsd", SSE_XA, 0xf2, 0x00, 0xc2, 4 },
	{ "cmpnltsd", SSE_XA, 0xf2, 0x00, 0xc2, 5 },
	{ "cmpnlesd", SSE_XA, 0xf2, 0x00, 0xc2, 6 },
	{ "cmpordsd", SSE_XA, 0xf2, 0x00, 0xc2, 7 },
	{ "palignr", SSE_PI, 0x00, 0x3a, 0x0f, 0 },
	{ "roundps", SSE_XI, 0x66, 0x3a, 0x08, 0 },
	{ "roundpd", SSE_XI, 0x66, 0x3a, 0x09, 0 },
	{ "roundss", SSE_XI, 0x66, 0x3a, 0x0a, 0 },
	{ "roundsd", SSE_XI, 0x66, 0x3a, 0x0b, 0 },
	{ "blendps", SSE_XI, 0x66, 0x3a, 0x0c, 0 },
	{ "blendpd", SSE_XI, 0x66, 0x3a, 0x0d, 0 },
	{ "pblendw", SSE_XI, 0x66, 0x3a, 0x0e, 0 },
	{ "psrlw", SSE_SH, 0x00, 0x00, 0x71, 2 },
	{ "psraw", SSE_SH, 0x00, 0x00, 0x71, 4 },
	{ "psllw", SSE_SH, 0x00, 0x00, 0x71, 6 },
	{ "psrld", SSE_SH, 0x00, 0x00, 0x72, 2 },
	{ "psrad", SSE_SH, 0x00, 0x00, 0x72, 4 },
	{ "pslld", SSE_SH, 0x00, 0x00, 0x72, 6 },
	{ "psrlq", SSE_SH, 0x00, 0x00, 0x73, 2 },
	{ "psllq", SSE_SH, 0x00, 0x00, 0x73, 6 },
	{ "psrldq", SSE_SH, 0x66, 0x00, 0x73, 3 },
	{ "pslldq", SSE_SH, 0x66, 0x00, 0x73, 7 },
	{ "cvtsi2ss", SSE_XG, 0xf3, 0x00, 0x2a, 0 },
	{ "cvtsi2sd", SSE_XG, 0xf2, 0x00, 0x2a, 0 },
	{ "cvttss2si", SSE_GX, 0xf3, 0x00, 0x2c, 0 },
	{ "cvtss2si", SSE_GX, 0xf3, 0x00, 0x2d, 0 },
	{ "cvttsd2si", SSE_GX, 0xf2, 0x00, 0x2c, 0 },
	{ "cvtsd2si", SSE_GX, 0xf2, 0x00, 0x2d, 0 },
	{ "haddps", SSE_X, 0xf2, 0x00, 0x7c, 0 },
	{ "hsubps", SSE_X, 0xf2, 0x00, 0x7d, 0 },
	{ "haddpd", SSE_X, 0x66, 0x00, 0x7c, 0 },
	{ "hsubpd", SSE_X, 0x66, 0x00, 0x7d, 0 },
	{ "addsubps", SSE_X, 0xf2, 0x00, 0xd0, 0 },
	{ "addsubpd", SSE_X, 0x66, 0x00, 0xd0, 0 },
	{ "movsldup", SSE_X, 0xf3, 0x00, 0x12, 0 },
	{ "movshdup", SSE_X, 0xf3, 0x00, 0x16, 0 },
	{ "movddup", SSE_X, 0xf2, 0x00, 0x12, 0 },
	{ "movntdqa", SSE_X, 0x66, 0x38, 0x2a, 0 },
	{ "aesenc", SSE_X, 0x66, 0x38, 0xdc, 0 },
	{ "aesenclast", SSE_X, 0x66, 0x38, 0xdd, 0 },
	{ "aesdec", SSE_X, 0x66, 0x38, 0xde, 0 },
	{ "aesdeclast", SSE_X, 0x66, 0x38, 0xdf, 0 },
	{ "aesimc", SSE_X, 0x66, 0x38, 0xdb, 0 },
	{ "sha1nexte", SSE_X, 0x00, 0x38, 0xc8, 0 },
	{ "sha1msg1", SSE_X, 0x00, 0x38, 0xc9, 0 },
	{ "sha1msg2", SSE_X, 0x00, 0x38, 0xca, 0 },
	{ "sha256msg1", SSE_X, 0x00, 0x38, 0xcc, 0 },
	{ "sha256msg2", SSE_X, 0x00, 0x38, 0xcd, 0 },
	{ "pclmulqdq", SSE_XI, 0x66, 0x3a, 0x44, 0 },
	{ "dpps", SSE_XI, 0x66, 0x3a, 0x40, 0 },
	{ "dppd", SSE_XI, 0x66, 0x3a, 0x41, 0 },
	{ "mpsadbw", SSE_XI, 0x66, 0x3a, 0x42, 0 },
	{ "pcmpestrm", SSE_XI, 0x66, 0x3a, 0x60, 0 },
	{ "pcmpestri", SSE_XI, 0x66, 0x3a, 0x61, 0 },
	{ "pcmpistrm", SSE_XI, 0x66, 0x3a, 0x62, 0 },
	{ "pcmpistri", SSE_XI, 0x66, 0x3a, 0x63, 0 },
	{ "insertps", SSE_XI, 0x66, 0x3a, 0x21, 0 },
	{ "sha1rnds4", SSE_XI, 0x00, 0x3a, 0xcc, 0 },
	{ "pblendvb", SSE_XV, 0x66, 0x38, 0x10, 0 },
	{ "blendvps", SSE_XV, 0x66, 0x38, 0x14, 0 },
	{ "blendvpd", SSE_XV, 0x66, 0x38, 0x15, 0 },
	{ "sha256rnds2", SSE_XV, 0x00, 0x38, 0xcb, 0 },
	{ "cvtpi2ps", SSE_XM, 0x00, 0x00, 0x2a, 0 },
	{ "cvtpi2pd", SSE_XM, 0x66, 0x00, 0x2a, 0 },
	{ "movq2dq", SSE_XM, 0xf3, 0x00, 0xd6, 0 },
	{ "cvtps2pi", SSE_MX, 0x00, 0x00, 0x2d, 0 },
	{ "cvttps2pi", SSE_MX, 0x00, 0x00, 0x2c, 0 },
	{ "cvtpd2pi", SSE_MX, 0x66, 0x00, 0x2d, 0 },
	{ "cvttpd2pi", SSE_MX, 0x66, 0x00, 0x2c, 0 },
	{ "movdq2q", SSE_MX, 0xf2, 0x00, 0xd6, 0 },
	{ "movntq", SSE_SM, 0x00, 0x00, 0xe7, 0 },
	{ "pextrw", SSE_GXI, 0x00, 0x00, 0xc5, 0 },
	{ "pextrw", SSE_EI, 0x66, 0x3a, 0x15, 0 },
	{ "gf2p8mulb", SSE_X, 0x66, 0x38, 0xcf, 0 },
	{ "pinsrw", SSE_IG, 0x00, 0x00, 0xc4, 0 },
	{ "pextrb", SSE_EI, 0x66, 0x3a, 0x14, 0 },
	{ "pextrd", SSE_EI, 0x66, 0x3a, 0x16, 0 },
	{ "extractps", SSE_EI, 0x66, 0x3a, 0x17, 0 },
	{ "pinsrb", SSE_IG, 0x66, 0x3a, 0x20, 0 },
	{ "pinsrd", SSE_IG, 0x66, 0x3a, 0x22, 0 },
	{ "pextrq", SSE_EI, 0x66, 0x3a, 0x16, 1 },
	{ "pinsrq", SSE_IG, 0x66, 0x3a, 0x22, 1 },
};

#define SSE_IS_XMM(o) (((o)->type & OT_XMMREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_MMX(o) (((o)->type & OT_MMXREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_GPR(o) (((o)->type & OT_GPREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_MEM(o) ((o)->type & OT_MEMORY)
#define SSE_IS_IMM(o) ((o)->type & OT_CONSTANT)

static int sse_regnum(const Operand *o) {
	return (o->reg & 7) | ((o->reg & 8) || o->extended? 8: 0);
}

// prefix, rex, 0f escape, opcode and modrm for reg and an xmm, mm or memory r/m
static int sse_emit(RArchSession *a, ut8 *data, const SseRow *r, int reg, const Operand *rm, bool rm_is_reg, bool wide) {
	ut8 modrm[16];
	ut8 rex = (reg & 8)? 4: 0;
	int n;
	int l = 0;
	if (wide) {
		rex |= 8;
	}
	if (rm_is_reg) {
		const int num = sse_regnum (rm);
		if (num & 8) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (reg & 7) << 3 | (num & 7);
		n = 1;
	} else {
		n = encode_mem (modrm, reg & 7, rm, &rex);
		if (n < 0) {
			return -1;
		}
		if (rm->regs[0] != X86R_UNDEFINED && a->config->bits == 64 && !(rm->reg_size & OT_QWORD)) {
			data[l++] = 0x67;
		}
	}
	if (rex && a->config->bits != 64) {
		return -1;
	}
	if (r->pfx) {
		data[l++] = r->pfx;
	}
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	if (r->map) {
		data[l++] = r->map;
	}
	data[l++] = r->opc;
	memcpy (data + l, modrm, n);
	return l + n;
}

static int opsse_row(RArchSession *a, ut8 *data, const Opcode *op, const SseRow *r) {
	const Operand *o0 = &op->operands[0];
	const Operand *o1 = &op->operands[1];
	const Operand *o2 = &op->operands[2];
	const int cnt = op->operands_count;
	SseRow row = *r;
	int l;
	switch (r->kind) {
	case SSE_X:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1))) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_R:
		if (cnt == 2 && SSE_IS_XMM (o0) && SSE_IS_XMM (o1)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, true, false);
		}
		break;
	case SSE_S:
		if (cnt == 2 && SSE_IS_MEM (o0) && SSE_IS_XMM (o1)) {
			return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
		}
		break;
	case SSE_P:
	case SSE_PI:
	case SSE_MI: {
		const int want = (r->kind == SSE_P)? 2: 3;
		if (cnt != want) {
			break;
		}
		if (want == 3 && !SSE_IS_IMM (o2)) {
			break;
		}
		if (SSE_IS_MMX (o0) && (SSE_IS_MMX (o1) || SSE_IS_MEM (o1))) {
			row.pfx = 0;
		} else if (r->kind != SSE_MI && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1))) {
			row.pfx = 0x66;
		} else {
			break;
		}
		l = sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		if (l > 0 && want == 3) {
			data[l++] = (ut8)o2->immediate;
		}
		return l;
	}
	case SSE_XA:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1))) {
			l = sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
			if (l > 0) {
				data[l++] = r->ext;
			}
			return l;
		}
		break;
	case SSE_XI:
		if (cnt == 3 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && SSE_IS_IMM (o2)) {
			l = sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
			if (l > 0) {
				data[l++] = (ut8)o2->immediate;
			}
			return l;
		}
		break;
	case SSE_SH:
		if (cnt == 2 && (SSE_IS_XMM (o0) || SSE_IS_MMX (o0)) && SSE_IS_IMM (o1)) {
			if (SSE_IS_XMM (o0) && !r->pfx) {
				row.pfx = 0x66;
			} else if (SSE_IS_MMX (o0)) {
				if (r->pfx) {
					break; // psrldq and pslldq have no mm form
				}
				row.pfx = 0;
			}
			l = sse_emit (a, data, &row, r->ext, o0, true, false);
			if (l > 0) {
				data[l++] = (ut8)o1->immediate;
			}
			return l;
		}
		break;
	case SSE_GX:
		if (cnt == 2 && SSE_IS_GPR (o0) && (SSE_IS_XMM (o1) || (SSE_IS_MEM (o1) && r->opc != 0x50))) {
			const bool wide = r->opc != 0x50 && (o0->type & OT_QWORD);
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), wide);
		}
		break;
	case SSE_GP:
		if (cnt == 2 && SSE_IS_GPR (o0) && (SSE_IS_XMM (o1) || SSE_IS_MMX (o1))) {
			row.pfx = SSE_IS_XMM (o1)? 0x66: 0;
			return sse_emit (a, data, &row, sse_regnum (o0), o1, true, false);
		}
		break;
	case SSE_XG:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_GPR (o1) || SSE_IS_MEM (o1))) {
			const bool wide = SSE_IS_GPR (o1)? (o1->type & OT_QWORD): (o1->type & OT_QWORD);
			return sse_emit (a, data, &row, sse_regnum (o0), o1, SSE_IS_GPR (o1), wide);
		}
		break;
	case SSE_XV:
		if (cnt == 3 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && SSE_IS_XMM (o2) && sse_regnum (o2) == 0) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_XM:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_MMX (o1) || SSE_IS_MEM (o1))) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_MX:
		if (cnt == 2 && SSE_IS_MMX (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1))) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_SM:
		if (cnt == 2 && SSE_IS_MEM (o0) && SSE_IS_MMX (o1)) {
			return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
		}
		break;
	case SSE_GXI:
		if (cnt == 3 && SSE_IS_GPR (o0) && (SSE_IS_XMM (o1) || SSE_IS_MMX (o1)) && SSE_IS_IMM (o2)) {
			row.pfx = SSE_IS_XMM (o1)? 0x66: 0;
			l = sse_emit (a, data, &row, sse_regnum (o0), o1, true, false);
			if (l > 0) {
				data[l++] = (ut8)o2->immediate;
			}
			return l;
		}
		break;
	case SSE_IG:
		if (cnt == 3 && SSE_IS_IMM (o2) && (SSE_IS_GPR (o1) || SSE_IS_MEM (o1))) {
			if (r->opc == 0xc4 && SSE_IS_MMX (o0)) {
				row.pfx = 0; // pinsrw mm, r32/m16, imm8
			} else if (r->opc == 0xc4) {
				row.pfx = 0x66;
			}
			if (SSE_IS_XMM (o0) || (r->opc == 0xc4 && SSE_IS_MMX (o0))) {
				l = sse_emit (a, data, &row, sse_regnum (o0), o1, SSE_IS_GPR (o1), r->ext);
				if (l > 0) {
					data[l++] = (ut8)o2->immediate;
				}
				return l;
			}
		}
		break;
	case SSE_EI:
		if (cnt == 3 && SSE_IS_XMM (o1) && SSE_IS_IMM (o2) && (SSE_IS_GPR (o0) || SSE_IS_MEM (o0))) {
			l = sse_emit (a, data, &row, sse_regnum (o1), o0, SSE_IS_GPR (o0), r->ext);
			if (l > 0) {
				data[l++] = (ut8)o2->immediate;
			}
			return l;
		}
		break;
	}
	return -1;
}

static int opsse(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (sse_rows); i++) {
		if (strcmp (sse_rows[i].name, op->mnemonic)) {
			continue;
		}
		int l = opsse_row (a, data, op, &sse_rows[i]);
		if (l > 0) {
			return l;
		}
	}
	return -1;
}


// movsd and cmpsd are string instructions too; with xmm operands they are the SSE forms
static bool sse_form(const Opcode *op) {
	int i;
	for (i = 0; i < op->operands_count; i++) {
		if (op->operands[i].type & OT_XMMREG & ~OT_REGALL) {
			return true;
		}
	}
	return false;
}

static int opmovsd(RArchSession *a, ut8 *data, const Opcode *op) {
	if (sse_form (op)) {
		return opsse (a, data, op);
	}
	data[0] = 0xa5;
	return 1;
}

static int opcmpsd(RArchSession *a, ut8 *data, const Opcode *op) {
	if (sse_form (op)) {
		return opsse (a, data, op);
	}
	data[0] = 0xa7;
	return 1;
}

// movd and movq between mm or xmm registers, general purpose registers and memory
static int opmovdq(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count != 2) {
		return -1;
	}
	const bool is_q = !strcmp (op->mnemonic, "movq");
	const Operand *o0 = &op->operands[0];
	const Operand *o1 = &op->operands[1];
	SseRow row = { op->mnemonic, SSE_X, 0, 0, 0, 0 };
	const bool x0 = SSE_IS_XMM (o0), x1 = SSE_IS_XMM (o1);
	const bool m0 = SSE_IS_MMX (o0), m1 = SSE_IS_MMX (o1);
	const bool g0 = SSE_IS_GPR (o0), g1 = SSE_IS_GPR (o1);
	const bool e0 = SSE_IS_MEM (o0), e1 = SSE_IS_MEM (o1);
	if ((x0 || m0) && (g1 || (e1 && !is_q) || (e1 && (x0 || m0) && false))) {
		// movd mm/xmm, r/m32 or movq mm/xmm, r64
		if (is_q && !(g1 && (o1->type & OT_QWORD))) {
			return -1;
		}
		row.pfx = x0? 0x66: 0;
		row.opc = 0x6e;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, g1, is_q);
	}
	if ((x1 || m1) && (g0 || (e0 && !is_q))) {
		if (is_q && !(g0 && (o0->type & OT_QWORD))) {
			return -1;
		}
		row.pfx = x1? 0x66: 0;
		row.opc = 0x7e;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, g0, is_q);
	}
	if (!is_q) {
		return -1;
	}
	if (m0 && (m1 || e1)) {
		row.opc = 0x6f;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, m1, false);
	}
	if (e0 && m1) {
		row.opc = 0x7f;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
	}
	if (x0 && (x1 || e1)) {
		row.pfx = 0xf3;
		row.opc = 0x7e;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, x1, false);
	}
	if (e0 && x1) {
		row.pfx = 0x66;
		row.opc = 0xd6;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
	}
	return -1;
}

typedef struct lookup_t {
	const char mnemonic[12];
	int only_x32;
	int (*opdo)(RArchSession*, ut8*, const Opcode*);
	ut64 opcode;
	int size;
} LookupTable;

static const LookupTable oplookup[] = {
	{ "aaa", 0, NULL, 0x37, 1},
	{ "aad", 0, opaam, 0},
	{ "aam", 0, opaam, 0},
	{ "aas", 0, NULL, 0x3f, 1},
	{ "adc", 0, &opadc, 0},
	{ "add", 0, &opadd, 0},
	{ "adx", 0, NULL, 0xd4, 1},
	{ "amx", 0, NULL, 0xd5, 1},
	{ "and", 0, &opand, 0},
	{ "andn", 0, &opandn_bextr, 0},
	{ "bextr", 0, &opandn_bextr, 0},
	{ "blsi", 0, &opblsi_blsmsk_blsr, 0},
	{ "blsmsk", 0, &opblsi_blsmsk_blsr, 0},
	{ "blsr", 0, &opblsi_blsmsk_blsr, 0},
	{ "bsf", 0, &opbs, 0},
	{ "bsr", 0, &opbs, 0},
	{ "tzcnt", 0, &opbs, 0},
	{ "bswap", 0, &opbswap, 0},
	{ "bt", 0, &opbt, 0},
	{ "btc", 0, &opbt, 0},
	{ "btr", 0, &opbt, 0},
	{ "bts", 0, &opbt, 0},
	{ "call", 0, &opcall, 0},
	{ "cbw", 0, NULL, 0x6698, 2},
	{ "cdq", 0, NULL, 0x99, 1},
	{ "cdqe", 0, &opcdqe, 0},
	{ "cwde", 0, NULL, 0x98, 1},
	{ "cqo", 0, NULL, 0x4899, 2},
	{ "clc", 0, NULL, 0xf8, 1},
	{ "cld", 0, NULL, 0xfc, 1},
	{ "clflush", 0, &opclflush, 0},
	{ "clgi", 0, NULL, 0x0f01dd, 3},
	{ "cli", 0, NULL, 0xfa, 1},
	{ "clts", 0, NULL, 0x0f06, 2},
	{ "cmc", 0, NULL, 0xf5, 1},
	{ "cmovo", 0, &opcmov, 0},
	{ "cmovno", 0, &opcmov, 0},
	{ "cmovb", 0, &opcmov, 0},
	{ "cmovc", 0, &opcmov, 0},
	{ "cmovnae", 0, &opcmov, 0},
	{ "cmovae", 0, &opcmov, 0},
	{ "cmovnb", 0, &opcmov, 0},
	{ "cmovnc", 0, &opcmov, 0},
	{ "cmove", 0, &opcmov, 0},
	{ "cmovz", 0, &opcmov, 0},
	{ "cmovne", 0, &opcmov, 0},
	{ "cmovnz", 0, &opcmov, 0},
	{ "cmovbe", 0, &opcmov, 0},
	{ "cmovna", 0, &opcmov, 0},
	{ "cmova", 0, &opcmov, 0},
	{ "cmovnbe", 0, &opcmov, 0},
	{ "cmovne", 0, &opcmov, 0},
	{ "cmovnz", 0, &opcmov, 0},
	{ "cmovs", 0, &opcmov, 0},
	{ "cmovns", 0, &opcmov, 0},
	{ "cmovp", 0, &opcmov, 0},
	{ "cmovpe", 0, &opcmov, 0},
	{ "cmovnp", 0, &opcmov, 0},
	{ "cmovpo", 0, &opcmov, 0},
	{ "cmovl", 0, &opcmov, 0},
	{ "cmovnge", 0, &opcmov, 0},
	{ "cmovge", 0, &opcmov, 0},
	{ "cmovnl", 0, &opcmov, 0},
	{ "cmovle", 0, &opcmov, 0},
	{ "cmovng", 0, &opcmov, 0},
	{ "cmovg", 0, &opcmov, 0},
	{ "cmovnle", 0, &opcmov, 0},
	{ "cmp", 0, &opcmp, 0},
	{ "cmpsb", 0, NULL, 0xa6, 1},
	{ "cmpsd", 0, &opcmpsd, 0},
	{ "cmpsq", 0, &opstrq, 0},
	{ "cmpsw", 0, NULL, 0x66a7, 2},
	{ "cmpxchg", 0, &opcmpxchg, 0},
	{ "cpuid", 0, NULL, 0x0fa2, 2},
	{ "crc32", 0, &opcrc32, 0},
	{ "cwd", 0, NULL, 0x6699, 2},
	{ "cwde", 0, NULL, 0x98, 1},
	{ "daa", 0, NULL, 0x27, 1},
	{ "das", 0, NULL, 0x2f, 1},
	{ "dec", 0, &opdec, 0},
	{ "div", 0, &opdiv, 0},
	{ "emms", 0, NULL, 0x0f77, 2},
	{ "endbr32", 0, endbr32, 0},
	{ "endbr64", 0, endbr64, 0},
	{ "enter", 0, &openter, 0},
	{ "f2xm1", 0, NULL, 0xd9f0, 2},
	{ "fabs", 0, NULL, 0xd9e1, 2},
	{ "fadd", 0, &opx87arith, 0},
	{ "faddp", 0, &opx87arith, 0},
	{ "fbld", 0, &opfbld, 0},
	{ "fbstp", 0, &opfbstp, 0},
	{ "fchs", 0, NULL, 0xd9e0, 2},
	{ "fclex", 0, NULL, 0x9bdbe2, 3},
	{ "fcmovb", 0, &opfcmov, 0},
	{ "fcmove", 0, &opfcmov, 0},
	{ "fcmovbe", 0, &opfcmov, 0},
	{ "fcmovu", 0, &opfcmov, 0},
	{ "fcmovnb", 0, &opfcmov, 0},
	{ "fcmovne", 0, &opfcmov, 0},
	{ "fcmovnbe", 0, &opfcmov, 0},
	{ "fcmovnu", 0, &opfcmov, 0},
	{ "fcos", 0, NULL, 0xd9ff, 2},
	{ "fdecstp", 0, NULL, 0xd9f6, 2},
	{ "fdiv", 0, &opx87arith, 0},
	{ "fdivp", 0, &opx87arith, 0},
	{ "fdivr", 0, &opx87arith, 0},
	{ "fdivrp", 0, &opx87arith, 0},
	{ "femms", 0, NULL, 0x0f0e, 2},
	{ "ffree", 0, &opffree, 0},
	{ "ffreep", 0, &opffreep, 0},
	{ "fiadd", 0, &opfiadd, 0},
	{ "ficom", 0, &opficom, 0},
	{ "ficomp", 0, &opficomp, 0},
	{ "fidiv", 0, &opfidiv, 0},
	{ "fidivr", 0, &opfidivr, 0},
	{ "fild", 0, &opfild, 0},
	{ "fimul", 0, &opfimul, 0},
	{ "fincstp", 0, NULL, 0xd9f7, 2},
	{ "finit", 0, NULL, 0x9bdbe3, 3},
	{ "fist", 0, &opfist, 0},
	{ "fistp", 0, &opfistp, 0},
	{ "fisttp", 0, &opfisttp, 0},
	{ "fisub", 0, &opfisub, 0},
	{ "fisubr", 0, &opfisubr, 0},
	{ "fld", 0, &opx87mem, 0},
	{ "fst", 0, &opx87mem, 0},
	{ "fstp", 0, &opx87mem, 0},
	{ "fcom", 0, &opx87mem, 0},
	{ "fcomp", 0, &opx87mem, 0},
	{ "fcomi", 0, &opx87mem, 0},
	{ "fcomip", 0, &opx87mem, 0},
	{ "fcompi", 0, &opx87mem, 0},
	{ "fucomi", 0, &opx87mem, 0},
	{ "fucomip", 0, &opx87mem, 0},
	{ "fucompi", 0, &opx87mem, 0},
	{ "fld1", 0, NULL, 0xd9e8, 2},
	{ "fldcw", 0, &opfldcw, 0},
	{ "fldenv", 0, &opfldenv, 0},
	{ "fldl2t", 0, NULL, 0xd9e9, 2},
	{ "fldl2e", 0, NULL, 0xd9ea, 2},
	{ "fldlg2", 0, NULL, 0xd9ec, 2},
	{ "fldln2", 0, NULL, 0xd9ed, 2},
	{ "fldpi", 0, NULL, 0xd9eb, 2},
	{ "fldz", 0, NULL, 0xd9ee, 2},
	{ "fmul", 0, &opx87arith, 0},
	{ "fmulp", 0, &opx87arith, 0},
	{ "fnclex", 0, NULL, 0xdbe2, 2},
	{ "fninit", 0, NULL, 0xdbe3, 2},
	{ "fndisi", 0, NULL, 0xdbe1, 2},
	{ "fneni", 0, NULL, 0xdbe0, 2},
	{ "fsetpm", 0, NULL, 0xdbe4, 2},
	{ "addpd", 0, &opsse, 0},
	{ "addps", 0, &opsse, 0},
	{ "addsd", 0, &opsse, 0},
	{ "addss", 0, &opsse, 0},
	{ "addsubpd", 0, &opsse, 0},
	{ "addsubps", 0, &opsse, 0},
	{ "aesdec", 0, &opsse, 0},
	{ "aesdeclast", 0, &opsse, 0},
	{ "aesenc", 0, &opsse, 0},
	{ "aesenclast", 0, &opsse, 0},
	{ "aesimc", 0, &opsse, 0},
	{ "andnpd", 0, &opsse, 0},
	{ "andnps", 0, &opsse, 0},
	{ "andpd", 0, &opsse, 0},
	{ "andps", 0, &opsse, 0},
	{ "blendpd", 0, &opsse, 0},
	{ "blendps", 0, &opsse, 0},
	{ "blendvpd", 0, &opsse, 0},
	{ "blendvps", 0, &opsse, 0},
	{ "cmpeqps", 0, &opsse, 0},
	{ "cmpltps", 0, &opsse, 0},
	{ "cmpleps", 0, &opsse, 0},
	{ "cmpunordps", 0, &opsse, 0},
	{ "cmpneqps", 0, &opsse, 0},
	{ "cmpnltps", 0, &opsse, 0},
	{ "cmpnleps", 0, &opsse, 0},
	{ "cmpordps", 0, &opsse, 0},
	{ "cmpeqpd", 0, &opsse, 0},
	{ "cmpltpd", 0, &opsse, 0},
	{ "cmplepd", 0, &opsse, 0},
	{ "cmpunordpd", 0, &opsse, 0},
	{ "cmpneqpd", 0, &opsse, 0},
	{ "cmpnltpd", 0, &opsse, 0},
	{ "cmpnlepd", 0, &opsse, 0},
	{ "cmpordpd", 0, &opsse, 0},
	{ "cmpeqss", 0, &opsse, 0},
	{ "cmpltss", 0, &opsse, 0},
	{ "cmpless", 0, &opsse, 0},
	{ "cmpunordss", 0, &opsse, 0},
	{ "cmpneqss", 0, &opsse, 0},
	{ "cmpnltss", 0, &opsse, 0},
	{ "cmpnless", 0, &opsse, 0},
	{ "cmpordss", 0, &opsse, 0},
	{ "cmpeqsd", 0, &opsse, 0},
	{ "cmpltsd", 0, &opsse, 0},
	{ "cmplesd", 0, &opsse, 0},
	{ "cmpunordsd", 0, &opsse, 0},
	{ "cmpneqsd", 0, &opsse, 0},
	{ "cmpnltsd", 0, &opsse, 0},
	{ "cmpnlesd", 0, &opsse, 0},
	{ "cmpordsd", 0, &opsse, 0},
	{ "cmppd", 0, &opsse, 0},
	{ "cmpps", 0, &opsse, 0},
	{ "cmpss", 0, &opsse, 0},
	{ "comisd", 0, &opsse, 0},
	{ "comiss", 0, &opsse, 0},
	{ "cvtdq2pd", 0, &opsse, 0},
	{ "cvtdq2ps", 0, &opsse, 0},
	{ "cvtpd2dq", 0, &opsse, 0},
	{ "cvtpd2pi", 0, &opsse, 0},
	{ "cvtpd2ps", 0, &opsse, 0},
	{ "cvtpi2pd", 0, &opsse, 0},
	{ "cvtpi2ps", 0, &opsse, 0},
	{ "cvtps2dq", 0, &opsse, 0},
	{ "cvtps2pd", 0, &opsse, 0},
	{ "cvtps2pi", 0, &opsse, 0},
	{ "cvtsd2si", 0, &opsse, 0},
	{ "cvtsd2ss", 0, &opsse, 0},
	{ "cvtsi2sd", 0, &opsse, 0},
	{ "cvtsi2ss", 0, &opsse, 0},
	{ "cvtss2sd", 0, &opsse, 0},
	{ "cvtss2si", 0, &opsse, 0},
	{ "cvttpd2dq", 0, &opsse, 0},
	{ "cvttpd2pi", 0, &opsse, 0},
	{ "cvttps2dq", 0, &opsse, 0},
	{ "cvttps2pi", 0, &opsse, 0},
	{ "cvttsd2si", 0, &opsse, 0},
	{ "cvttss2si", 0, &opsse, 0},
	{ "divpd", 0, &opsse, 0},
	{ "divps", 0, &opsse, 0},
	{ "divsd", 0, &opsse, 0},
	{ "divss", 0, &opsse, 0},
	{ "dppd", 0, &opsse, 0},
	{ "dpps", 0, &opsse, 0},
	{ "extractps", 0, &opsse, 0},
	{ "gf2p8mulb", 0, &opsse, 0},
	{ "haddpd", 0, &opsse, 0},
	{ "haddps", 0, &opsse, 0},
	{ "hsubpd", 0, &opsse, 0},
	{ "hsubps", 0, &opsse, 0},
	{ "insertps", 0, &opsse, 0},
	{ "lddqu", 0, &opsse, 0},
	{ "maxpd", 0, &opsse, 0},
	{ "maxps", 0, &opsse, 0},
	{ "maxsd", 0, &opsse, 0},
	{ "maxss", 0, &opsse, 0},
	{ "minpd", 0, &opsse, 0},
	{ "minps", 0, &opsse, 0},
	{ "minsd", 0, &opsse, 0},
	{ "minss", 0, &opsse, 0},
	{ "movapd", 0, &opsse, 0},
	{ "movaps", 0, &opsse, 0},
	{ "movddup", 0, &opsse, 0},
	{ "movdq2q", 0, &opsse, 0},
	{ "movdqa", 0, &opsse, 0},
	{ "movdqu", 0, &opsse, 0},
	{ "movhlps", 0, &opsse, 0},
	{ "movhpd", 0, &opsse, 0},
	{ "movhps", 0, &opsse, 0},
	{ "movlhps", 0, &opsse, 0},
	{ "movlpd", 0, &opsse, 0},
	{ "movlps", 0, &opsse, 0},
	{ "movmskpd", 0, &opsse, 0},
	{ "movmskps", 0, &opsse, 0},
	{ "movntdq", 0, &opsse, 0},
	{ "movntdqa", 0, &opsse, 0},
	{ "movntpd", 0, &opsse, 0},
	{ "movntps", 0, &opsse, 0},
	{ "movntq", 0, &opsse, 0},
	{ "movq2dq", 0, &opsse, 0},
	{ "movshdup", 0, &opsse, 0},
	{ "movsldup", 0, &opsse, 0},
	{ "movss", 0, &opsse, 0},
	{ "movupd", 0, &opsse, 0},
	{ "movups", 0, &opsse, 0},
	{ "mpsadbw", 0, &opsse, 0},
	{ "mulpd", 0, &opsse, 0},
	{ "mulps", 0, &opsse, 0},
	{ "mulsd", 0, &opsse, 0},
	{ "mulss", 0, &opsse, 0},
	{ "orpd", 0, &opsse, 0},
	{ "orps", 0, &opsse, 0},
	{ "pabsb", 0, &opsse, 0},
	{ "pabsd", 0, &opsse, 0},
	{ "pabsw", 0, &opsse, 0},
	{ "packssdw", 0, &opsse, 0},
	{ "packsswb", 0, &opsse, 0},
	{ "packusdw", 0, &opsse, 0},
	{ "packuswb", 0, &opsse, 0},
	{ "paddb", 0, &opsse, 0},
	{ "paddd", 0, &opsse, 0},
	{ "paddq", 0, &opsse, 0},
	{ "paddsb", 0, &opsse, 0},
	{ "paddsw", 0, &opsse, 0},
	{ "paddusb", 0, &opsse, 0},
	{ "paddusw", 0, &opsse, 0},
	{ "paddw", 0, &opsse, 0},
	{ "palignr", 0, &opsse, 0},
	{ "pand", 0, &opsse, 0},
	{ "pandn", 0, &opsse, 0},
	{ "pavgb", 0, &opsse, 0},
	{ "pavgw", 0, &opsse, 0},
	{ "pblendvb", 0, &opsse, 0},
	{ "pblendw", 0, &opsse, 0},
	{ "pclmulqdq", 0, &opsse, 0},
	{ "pcmpeqb", 0, &opsse, 0},
	{ "pcmpeqd", 0, &opsse, 0},
	{ "pcmpeqq", 0, &opsse, 0},
	{ "pcmpeqw", 0, &opsse, 0},
	{ "pcmpestri", 0, &opsse, 0},
	{ "pcmpestrm", 0, &opsse, 0},
	{ "pcmpgtb", 0, &opsse, 0},
	{ "pcmpgtd", 0, &opsse, 0},
	{ "pcmpgtq", 0, &opsse, 0},
	{ "pcmpgtw", 0, &opsse, 0},
	{ "pcmpistri", 0, &opsse, 0},
	{ "pcmpistrm", 0, &opsse, 0},
	{ "pextrb", 0, &opsse, 0},
	{ "pextrd", 0, &opsse, 0},
	{ "pextrq", 0, &opsse, 0},
	{ "pextrw", 0, &opsse, 0},
	{ "phaddd", 0, &opsse, 0},
	{ "phaddsw", 0, &opsse, 0},
	{ "phaddw", 0, &opsse, 0},
	{ "phminposuw", 0, &opsse, 0},
	{ "phsubd", 0, &opsse, 0},
	{ "phsubsw", 0, &opsse, 0},
	{ "phsubw", 0, &opsse, 0},
	{ "pinsrb", 0, &opsse, 0},
	{ "pinsrd", 0, &opsse, 0},
	{ "pinsrq", 0, &opsse, 0},
	{ "pinsrw", 0, &opsse, 0},
	{ "pmaddubsw", 0, &opsse, 0},
	{ "pmaddwd", 0, &opsse, 0},
	{ "pmaxsb", 0, &opsse, 0},
	{ "pmaxsd", 0, &opsse, 0},
	{ "pmaxsw", 0, &opsse, 0},
	{ "pmaxub", 0, &opsse, 0},
	{ "pmaxud", 0, &opsse, 0},
	{ "pmaxuw", 0, &opsse, 0},
	{ "pminsb", 0, &opsse, 0},
	{ "pminsd", 0, &opsse, 0},
	{ "pminsw", 0, &opsse, 0},
	{ "pminub", 0, &opsse, 0},
	{ "pminud", 0, &opsse, 0},
	{ "pminuw", 0, &opsse, 0},
	{ "pmovmskb", 0, &opsse, 0},
	{ "pmovsxbd", 0, &opsse, 0},
	{ "pmovsxbq", 0, &opsse, 0},
	{ "pmovsxbw", 0, &opsse, 0},
	{ "pmovsxdq", 0, &opsse, 0},
	{ "pmovsxwd", 0, &opsse, 0},
	{ "pmovsxwq", 0, &opsse, 0},
	{ "pmovzxbd", 0, &opsse, 0},
	{ "pmovzxbq", 0, &opsse, 0},
	{ "pmovzxbw", 0, &opsse, 0},
	{ "pmovzxdq", 0, &opsse, 0},
	{ "pmovzxwd", 0, &opsse, 0},
	{ "pmovzxwq", 0, &opsse, 0},
	{ "pmuldq", 0, &opsse, 0},
	{ "pmulhrsw", 0, &opsse, 0},
	{ "pmulhuw", 0, &opsse, 0},
	{ "pmulhw", 0, &opsse, 0},
	{ "pmulld", 0, &opsse, 0},
	{ "pmullw", 0, &opsse, 0},
	{ "pmuludq", 0, &opsse, 0},
	{ "por", 0, &opsse, 0},
	{ "psadbw", 0, &opsse, 0},
	{ "pshufb", 0, &opsse, 0},
	{ "pshufd", 0, &opsse, 0},
	{ "pshufhw", 0, &opsse, 0},
	{ "pshuflw", 0, &opsse, 0},
	{ "pshufw", 0, &opsse, 0},
	{ "psignb", 0, &opsse, 0},
	{ "psignd", 0, &opsse, 0},
	{ "psignw", 0, &opsse, 0},
	{ "pslld", 0, &opsse, 0},
	{ "pslldq", 0, &opsse, 0},
	{ "psllq", 0, &opsse, 0},
	{ "psllw", 0, &opsse, 0},
	{ "psrad", 0, &opsse, 0},
	{ "psraw", 0, &opsse, 0},
	{ "psrld", 0, &opsse, 0},
	{ "psrldq", 0, &opsse, 0},
	{ "psrlq", 0, &opsse, 0},
	{ "psrlw", 0, &opsse, 0},
	{ "psubb", 0, &opsse, 0},
	{ "psubd", 0, &opsse, 0},
	{ "psubq", 0, &opsse, 0},
	{ "psubsb", 0, &opsse, 0},
	{ "psubsw", 0, &opsse, 0},
	{ "psubusb", 0, &opsse, 0},
	{ "psubusw", 0, &opsse, 0},
	{ "psubw", 0, &opsse, 0},
	{ "ptest", 0, &opsse, 0},
	{ "punpckhbw", 0, &opsse, 0},
	{ "punpckhdq", 0, &opsse, 0},
	{ "punpckhqdq", 0, &opsse, 0},
	{ "punpckhwd", 0, &opsse, 0},
	{ "punpcklbw", 0, &opsse, 0},
	{ "punpckldq", 0, &opsse, 0},
	{ "punpcklqdq", 0, &opsse, 0},
	{ "punpcklwd", 0, &opsse, 0},
	{ "pxor", 0, &opsse, 0},
	{ "rcpps", 0, &opsse, 0},
	{ "rcpss", 0, &opsse, 0},
	{ "roundpd", 0, &opsse, 0},
	{ "roundps", 0, &opsse, 0},
	{ "roundsd", 0, &opsse, 0},
	{ "roundss", 0, &opsse, 0},
	{ "rsqrtps", 0, &opsse, 0},
	{ "rsqrtss", 0, &opsse, 0},
	{ "sha1msg1", 0, &opsse, 0},
	{ "sha1msg2", 0, &opsse, 0},
	{ "sha1nexte", 0, &opsse, 0},
	{ "sha1rnds4", 0, &opsse, 0},
	{ "sha256msg1", 0, &opsse, 0},
	{ "sha256msg2", 0, &opsse, 0},
	{ "sha256rnds2", 0, &opsse, 0},
	{ "shufpd", 0, &opsse, 0},
	{ "shufps", 0, &opsse, 0},
	{ "sqrtpd", 0, &opsse, 0},
	{ "sqrtps", 0, &opsse, 0},
	{ "sqrtsd", 0, &opsse, 0},
	{ "sqrtss", 0, &opsse, 0},
	{ "subpd", 0, &opsse, 0},
	{ "subps", 0, &opsse, 0},
	{ "subsd", 0, &opsse, 0},
	{ "subss", 0, &opsse, 0},
	{ "ucomisd", 0, &opsse, 0},
	{ "ucomiss", 0, &opsse, 0},
	{ "unpckhpd", 0, &opsse, 0},
	{ "unpckhps", 0, &opsse, 0},
	{ "unpcklpd", 0, &opsse, 0},
	{ "unpcklps", 0, &opsse, 0},
	{ "xorpd", 0, &opsse, 0},
	{ "xorps", 0, &opsse, 0},
	{ "movd", 0, &opmovdq, 0},
	{ "movq", 0, &opmovdq, 0},
	{ "fcompp", 0, NULL, 0xded9, 2},
	{ "fnop", 0, NULL, 0xd9d0, 2},
	{ "fnsave", 0, &opfnsave, 0},
	{ "fnstcw", 0, &opfnstcw, 0},
	{ "fnstenv", 0, &opfnstenv, 0},
	{ "fnstsw", 0, &opfnstsw, 0},
	{ "fpatan", 0, NULL, 0xd9f3, 2},
	{ "fprem", 0, NULL, 0xd9f8, 2},
	{ "fprem1", 0, NULL, 0xd9f5, 2},
	{ "fptan", 0, NULL, 0xd9f2, 2},
	{ "frndint", 0, NULL, 0xd9fc, 2},
	{ "frstor", 0, &opfrstor, 0},
	{ "fsave", 0, &opfsave, 0},
	{ "fscale", 0, NULL, 0xd9fd, 2},
	{ "fsin", 0, NULL, 0xd9fe, 2},
	{ "fsincos", 0, NULL, 0xd9fb, 2},
	{ "fsqrt", 0, NULL, 0xd9fa, 2},
	{ "fstcw", 0, &opfstcw, 0},
	{ "fstenv", 0, &opfstenv, 0},
	{ "fstsw", 0, &opfstsw, 0},
	{ "fsub", 0, &opx87arith, 0},
	{ "fsubp", 0, &opx87arith, 0},
	{ "fsubr", 0, &opx87arith, 0},
	{ "fsubrp", 0, &opx87arith, 0},
	{ "ftst", 0, NULL, 0xd9e4, 2},
	{ "fucom", 0, &opfucom, 0},
	{ "fucomp", 0, &opfucomp, 0},
	{ "fucompp", 0, NULL, 0xdae9, 2},
	{ "fwait", 0, NULL, 0x9b, 1},
	{ "fxam", 0, NULL, 0xd9e5, 2},
	{ "fxch", 0, &opfxch, 0},
	{ "fxrstor", 0, &opfxrstor, 0},
	{ "fxsave", 0, &opfxsave, 0},
	{ "fxtract", 0, NULL, 0xd9f4, 2},
	{ "fyl2x", 0, NULL, 0xd9f1, 2},
	{ "fyl2xp1", 0, NULL, 0xd9f9, 2},
	{ "getsec", 0, NULL, 0x0f37, 2},
	{ "hlt", 0, NULL, 0xf4, 1},
	{ "idiv", 0, &opidiv, 0},
	{ "imul", 0, &opimul, 0},
	{ "in", 0, &opin, 0},
	{ "inc", 0, &opinc, 0},
	{ "ins", 0, NULL, 0x6d, 1},
	{ "insb", 0, NULL, 0x6c, 1},
	{ "insd", 0, NULL, 0x6d, 1},
	{ "insw", 0, NULL, 0x666d, 2},
	{ "int", 0, &opint, 0},
	{ "int1", 0, NULL, 0xf1, 1},
	{ "int3", 0, NULL, 0xcc, 1},
	{ "into", 0, NULL, 0xce, 1},
	{ "invd", 0, NULL, 0x0f08, 2},
	{ "iret", 0, NULL, 0x66cf, 2},
	{ "iretd", 0, NULL, 0xcf, 1},
	{ "ja", 0, &opjc, 0},
	{ "jae", 0, &opjc, 0},
	{ "jb", 0, &opjc, 0},
	{ "jbe", 0, &opjc, 0},
	{ "jc", 0, &opjc, 0},
	{ "je", 0, &opjc, 0},
	{ "jg", 0, &opjc, 0},
	{ "jge", 0, &opjc, 0},
	{ "jl", 0, &opjc, 0},
	{ "jle", 0, &opjc, 0},
	{ "jmp", 0, &opjc, 0},
	{ "jna", 0, &opjc, 0},
	{ "jnae", 0, &opjc, 0},
	{ "jnb", 0, &opjc, 0},
	{ "jnbe", 0, &opjc, 0},
	{ "jnc", 0, &opjc, 0},
	{ "jne", 0, &opjc, 0},
	{ "jng", 0, &opjc, 0},
	{ "jnge", 0, &opjc, 0},
	{ "jnl", 0, &opjc, 0},
	{ "jnle", 0, &opjc, 0},
	{ "jno", 0, &opjc, 0},
	{ "jnp", 0, &opjc, 0},
	{ "jns", 0, &opjc, 0},
	{ "jnz", 0, &opjc, 0},
	{ "jo", 0, &opjc, 0},
	{ "jp", 0, &opjc, 0},
	{ "jpe", 0, &opjc, 0},
	{ "jpo", 0, &opjc, 0},
	{ "js", 0, &opjc, 0},
	{ "jz", 0, &opjc, 0},
	{ "jcxz", 0, &opjc, 0},
	{ "jecxz", 0, &opjc, 0},
	{ "jrcxz", 0, &opjc, 0},
	{ "lahf", 0, NULL, 0x9f, 1},
	{ "lea", 0, &oplea, 0},
	{ "leave", 0, NULL, 0xc9, 1},
	{ "les", 0, &oples, 0},
	{ "lfence", 0, NULL, 0x0faee8, 3},
	{ "lgdt", 0, &oplgdt, 0},
	{ "lidt", 0, &oplidt, 0},
	{ "lldt", 0, &oplldt, 0},
	{ "lmsw", 0, &oplmsw, 0},
	{ "lodsb", 0, NULL, 0xac, 1},
	{ "lodsd", 0, NULL, 0xad, 1},
	{ "lodsq", 0, &opstrq, 0},
	{ "lodsw", 0, NULL, 0x66ad, 2},
	{ "loop", 0, &oploop, 0},
	{ "loope", 0, &oploop, 0},
	{ "loopne", 0, &oploop, 0},
	{ "loopnz", 0, &oploop, 0},
	{ "loopz", 0, &oploop, 0},
	{ "mfence", 0, NULL, 0x0faef0, 3},
	{ "monitor", 0, NULL, 0x0f01c8, 3},
	{ "mov", 0, &opmov, 0},
	{ "movsb", 0, NULL, 0xa4, 1},
	{ "movsd", 0, &opmovsd, 0},
	{ "movsq", 0, &opstrq, 0},
	{ "movsw", 0, NULL, 0x66a5, 2},
	{ "movzx", 0, &opmovx, 0},
	{ "movsx", 0, &opmovx, 0},
	{ "movsxd", 0, &opmovsxd, 0},
	{ "movnti", 0, &opmovnti, 0},
	{ "movabs", 0, &opmovabs, 0},
	{ "mul", 0, &opmul, 0},
	{ "mwait", 0, NULL, 0x0f01c9, 3},
	{ "neg", 0, &opneg, 0},
	{ "nop", 0, &opnop, 0},
	{ "nop2", 0, NULL, 0x0f1a, 2},
	{ "not", 0, &opnot, 0},
	{ "or", 0, &opor, 0},
	{ "out", 0, &opout, 0},
	{ "outsb", 0, NULL, 0x6e, 1},
	{ "outs", 0, NULL, 0x6f, 1},
	{ "outsd", 0, NULL, 0x6f, 1},
	{ "outsw", 0, NULL, 0x666f, 2},
	{ "pause", 0, NULL, 0xf390, 2},
	{ "pop", 0, &oppop, 0},
	{ "popa", 1, NULL, 0x61, 1},
	{ "popad", 1, NULL, 0x61, 1},
	{ "popal", 1, NULL, 0x61, 1},
	{ "popaw", 1, NULL, 0x6661, 2},
	{ "popfd", 1, NULL, 0x9d, 1},
	{ "prefetch", 0, &opprefetch3d, 0},
	{ "prefetchnta", 0, &opprefetch, 0},
	{ "prefetcht0", 0, &opprefetch, 0},
	{ "prefetcht1", 0, &opprefetch, 0},
	{ "prefetcht2", 0, &opprefetch, 0},
	{ "push", 0, &oppush, 0},
	{ "pusha", 1, NULL, 0x60, 1},
	{ "pushad", 1, NULL, 0x60, 1},
	{ "pushal", 1, NULL, 0x60, 1},
	{ "pushf", 0, NULL, 0x669c, 2},
	{ "popf", 0, NULL, 0x669d, 2},
	{ "pushfq", 0, NULL, 0x9c, 1},
	{ "popfq", 0, NULL, 0x9d, 1},
	{ "pushfd", 0, NULL, 0x9c, 1},
	{ "rcl", 0, &process_group_2, 0},
	{ "rcr", 0, &process_group_2, 0},
	{ "rep", 0, &oprep, 0},
	{ "repe", 0, &oprep, 0},
	{ "repne", 0, &oprep, 0},
	{ "repz", 0, &oprep, 0},
	{ "repnz", 0, &oprep, 0},
	{ "rdmsr", 0, NULL, 0x0f32, 2},
	{ "rdpmc", 0, NULL, 0x0f33, 2},
	{ "rdtsc", 0, NULL, 0x0f31, 2},
	{ "rdtscp", 0, NULL, 0x0f01f9, 3},
	{ "rdrand", 0, &oprdrand, 0},
	{ "rdseed", 0, &oprdseed, 0},
	{ "ret", 0, &opret, 0},
	{ "retf", 0, &opretf, 0},
	{ "retw", 0, NULL, 0x66c3, 2},
	{ "rol", 0, &process_group_2, 0},
	{ "ror", 0, &process_group_2, 0},
	{ "rsm", 0, NULL, 0x0faa, 2},
	{ "sahf", 0, NULL, 0x9e, 1},
	{ "sal", 0, &process_group_2, 0},
	{ "salc", 0, NULL, 0xd6, 1},
	{ "sar", 0, &process_group_2, 0},
	{ "sbb", 0, &opsbb, 0},
	{ "scasb", 0, NULL, 0xae, 1},
	{ "scasd", 0, NULL, 0xaf, 1},
	{ "scasq", 0, &opstrq, 0},
	{ "scasw", 0, NULL, 0x66af, 2},
	{ "seto", 0, &opset, 0},
	{ "setno", 0, &opset, 0},
	{ "setb", 0, &opset, 0},
	{ "setnae", 0, &opset, 0},
	{ "setc", 0, &opset, 0},
	{ "setnb", 0, &opset, 0},
	{ "setae", 0, &opset, 0},
	{ "setnc", 0, &opset, 0},
	{ "setz", 0, &opset, 0},
	{ "sete", 0, &opset, 0},
	{ "setnz", 0, &opset, 0},
	{ "setne", 0, &opset, 0},
	{ "setbe", 0, &opset, 0},
	{ "setna", 0, &opset, 0},
	{ "setnbe", 0, &opset, 0},
	{ "seta", 0, &opset, 0},
	{ "sets", 0, &opset, 0},
	{ "setns", 0, &opset, 0},
	{ "setp", 0, &opset, 0},
	{ "setpe", 0, &opset, 0},
	{ "setnp", 0, &opset, 0},
	{ "setpo", 0, &opset, 0},
	{ "setl", 0, &opset, 0},
	{ "setnge", 0, &opset, 0},
	{ "setnl", 0, &opset, 0},
	{ "setge", 0, &opset, 0},
	{ "setle", 0, &opset, 0},
	{ "setng", 0, &opset, 0},
	{ "setnle", 0, &opset, 0},
	{ "setg", 0, &opset, 0},
	{ "sfence", 0, NULL, 0x0faef8, 3},
	{ "sgdt", 0, &opsgdt, 0},
	{ "shl", 0, &process_group_2, 0},
	{ "shr", 0, &process_group_2, 0},
	{ "shlx", 0, &opshiftx, 0},
	{ "shrx", 0, &opshiftx, 0},
	{ "sarx", 0, &opshiftx, 0},
	{ "lzcnt", 0, &opcntz, 0},
	{ "tzcnt", 0, &opcntz, 0},
	{ "popcnt", 0, &oppopcnt, 0},
	{ "sidt", 0, &opsidt, 0},
	{ "sldt", 0, &opsldt, 0},
	{ "smsw", 0, &opsmsw, 0},
	{ "stc", 0, NULL, 0xf9, 1},
	{ "std", 0, NULL, 0xfd, 1},
	{ "stgi", 0, NULL, 0x0f01dc, 3},
	{ "sti", 0, NULL, 0xfb, 1},
	{ "stmxcsr", 0, &opstmxcsr, 0},
	{ "stosb", 0, &opstos, 0},
	{ "stosd", 0, &opstos, 0},
	{ "stosq", 0, &opstrq, 0},
	{ "stosw", 0, &opstos, 0},
	{ "str", 0, &opstr, 0},
	{ "sub", 0, &opsub, 0},
	{ "swapgs", 0, NULL, 0x0f1ff8, 3},
	{ "syscall", 0, NULL, 0x0f05, 2},
	{ "sysenter", 0, NULL, 0x0f34, 2},
	{ "sysexit", 0, NULL, 0x0f35, 2},
	{ "sysret", 0, NULL, 0x0f07, 2},
	{ "ud2", 0, NULL, 0x0f0b, 2},
	{ "verr", 0, &opverr, 0},
	{ "verw", 0, &opverw, 0},
	{ "vmcall", 0, NULL, 0x0f01c1, 3},
	{ "vmclear", 0, &opvmclear, 0},
	{ "vmlaunch", 0, NULL, 0x0f01c2, 3},
	{ "vmload", 0, NULL, 0x0f01da, 3},
	{ "vmmcall", 0, NULL, 0x0f01d9, 3},
	{ "vmptrld", 0, &opvmptrld, 0},
	{ "vmptrst", 0, &opvmptrst, 0},
	{ "vmresume", 0, NULL, 0x0f01c3, 3},
	{ "vmrun", 0, NULL, 0x0f01d8, 3},
	{ "vmsave", 0, NULL, 0x0f01db, 3},
	{ "vmxoff", 0, NULL, 0x0f01c4, 3},
	{ "vmxon", 0, &opvmon, 0},
	{ "vzeroall", 0, NULL, 0xc5fc77, 3},
	{ "vzeroupper", 0, NULL, 0xc5f877, 3},
	{ "wait", 0, NULL, 0x9b, 1},
	{ "wbinvd", 0, NULL, 0x0f09, 2},
	{ "wrmsr", 0, NULL, 0x0f30, 2},
	{ "xadd", 0, &opxadd, 0},
	{ "xchg", 0, &opxchg, 0},
	{ "xgetbv", 0, NULL, 0x0f01d0, 3},
	{ "xlatb", 0, NULL, 0xd7, 1},
	{ "xor", 0, &opxor, 0},
	{ "xsetbv", 0, NULL, 0x0f01d1, 3},
	{ "test", 0, &optest, 0},
	{ "null", 0, NULL, 0, 0}
};

static x86newTokenType getToken(const char *str, size_t *begin, size_t *end) {
	if (*begin > strlen (str)) {
		return TT_EOF;
	}
	// Skip whitespace
	while (str[*begin] && isspace ((ut8)str[*begin])) {
		(*begin)++;
	}

	if (!str[*begin]) { // null byte
		*end = *begin;
		return TT_EOF;
	}
	if (isalpha ((ut8)str[*begin])) { // word token
		*end = *begin;
		while (end && str[*end] && isalnum ((ut8)str[*end])) {
			(*end)++;
		}
		return TT_WORD;
	}
	if (isdigit ((ut8)str[*begin])) { // number token
		*end = *begin;
		while (end && isalnum ((ut8)str[*end])) { // accept alphanumeric characters, because hex.
			(*end)++;
		}
		return TT_NUMBER;
	} else { // special character: [, ], +, *, ...
		*end = *begin + 1;
		return TT_SPECIAL;
	}
}

static bool is_xmm_register(const char *token) {
	// check xmm0..xmm15
	if (!r_str_ncasecmp ("xmm", token, 3)) {
		int n = atoi (token + 3);
		return (n >= 0 && n <= 15);
	}
	return false;
}

static bool is_mm_register(const char *token) {
	if (!r_str_ncasecmp ("mm", token, 2)) {
		const bool parn = token[2] == '(';
		if (parn) {
			token++;
		}
		if (isdigit ((ut8)token[2]) && !isdigit((ut8)token[3])) {
			int n = token[2];
			if (n >= '0' && n <= '7') {
				if (parn) {
					if (token[3] != ')') {
						return false;
					}
				}
				return true;
			}
		}
	}
	return false;
}

static bool is_st_register(const char *token) {
	if (!r_str_ncasecmp ("st", token, 2)) {
		const bool parn = token[2] == '(';
		if (parn) {
			token++;
		}
		if (isdigit ((ut8)token[2]) && !isdigit((ut8)token[3])) {
			int n = token[2];
			if (n >= '0' && n <= '7') {
				if (parn) {
					if (token[3] != ')') {
						return false;
					}
				}
				return true;
			}
		}
	}
	return false;
}

static ut64 getnum(RArchSession *a, const char *s, bool *berr) {
	*berr = false;
	if (!s) {
		return 0;
	}
	if (*s == '$') {
		s++;
	}
	s = r_str_trim_head_ro (s);
	// ut64 res = r_num_math (a->arch->num, s);
	const char *err = NULL;
	ut64 res = r_num_math_err (a->arch->num, s, &err);
	if (err) {
		*berr = true;
		return UT64_MAX;
	}
#if 0
	if (res == 0 && *s != '0') {
		return UT64_MAX;
	}
#endif
	return res;
}

/**
 * Get the register at position pos in str. Increase pos afterwards.
 */
static Register parseReg(RArchSession *a, const char *str, size_t *pos, ut32 *type, bool *extended, bool *rex_prefixed) {
	int i;
	// Must be the same order as in enum register_t
	const char *const regs[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", NULL };
	const char *const regsext[] = { "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d", NULL };
	const char *const regs8[] = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", NULL };
	// const char *const regs8withREX[] = { "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", NULL };
	const char *const regs8ext[] = { "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b", NULL };
	const char *const regs16[] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", NULL };
	const char *const regs16ext[] = { "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w", NULL };
	const char *const regs64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "rip", NULL };
	const char *const regs64ext[] = { "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", NULL };
	const char *const sregs[] = { "es", "cs", "ss", "ds", "fs", "gs", NULL };
	// const char *const cregs[] = { "cr0", "cr1", "cr2","cr3", "cr4", "cr5", "cr6", "cr7", NULL };
	// const char *const dregs[] = { "dr0", "dr1", "dr2","dr3", "dr4", "dr5", "dr6", "dr7", NULL };

	// Get token (especially the length)
	size_t nextpos, length;
	const char *token;
	getToken (str, pos, &nextpos);
	token = str + *pos;
	length = nextpos - *pos;
	*pos = nextpos;

	// General purpose registers
	if (length == 3 && token[0] == 'e') {
		for (i = 0; regs[i]; i++) {
			if (exactmatch (regs[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_DWORD;
				return i;
			}
		}
	}
	// General purpose registers: spl, bpl, sil, dil
	if (length == 3 && token[2] == 'l') {
		*rex_prefixed = true;
		if (token[0] == 's' && token[1] == 'p') {
			*type = (OT_GPREG & OT_REG (X86R_SPL)) | OT_BYTE;
			return X86R_SPL;
		} else if (token[0] == 'b' && token[1] == 'p') {
			*type = (OT_GPREG & OT_REG (X86R_BPL)) | OT_BYTE;
			return X86R_BPL;
		} else if (token[0] == 's' && token[1] == 'i') {
			*type = (OT_GPREG & OT_REG (X86R_SIL)) | OT_BYTE;
			return X86R_SIL;
		} else if (token[0] == 'd' && token[1] == 'i') {
			*type = (OT_GPREG & OT_REG (X86R_DIL)) | OT_BYTE;
			return X86R_DIL;
		} else {
			return X86R_UNDEFINED;
		}
	}
	// Control registers
	if (length == 3 && token[0] == 'c' && token[1] == 'r') {
		i = token[2] - '0';
		if (i < 0 || i > 8) {
			return X86R_UNDEFINED;
		}
		if (i == 8) { // cr8 needs a REX prefix, so it only exists in 64-bit mode
			if (a->config->bits != 64) {
				return X86R_UNDEFINED;
			}
			*extended = true;
			i = 0;
		}
		*type = (OT_CONTROLREG & OT_REG (i)) | OT_DWORD;
		return i;
	}
	// Debug registers
	if (length == 3 && token[0] == 'd' && token[1] == 'r') {
		i = token[2] - '0';
		if (i < 0 || i > 7) {
			return X86R_UNDEFINED;
		}
		*type = (OT_DEBUGREG & OT_REG (i)) | OT_DWORD;
		return i;
	}
	if (length == 2) {
		if (token[1] == 'l' || token[1] == 'h') {
			for (i = 0; regs8[i]; i++) {
				if (exactmatch (regs8[i], token, length)) {
					*type = (OT_GPREG & OT_REG (i)) | OT_BYTE;
					return i;
				}
			}
		}
		for (i = 0; regs16[i]; i++) {
			if (exactmatch (regs16[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_WORD;
				return i;
			}
		}
		// This isn't working properly yet
		for (i = 0; sregs[i]; i++) {
			if (exactmatch (sregs[i], token, length)) {
				*type = (OT_SEGMENTREG & OT_REG (i)) | OT_WORD;
				return i;
			}
		}
	}
	if (token[0] == 'r') {
		for (i = 0; regs64[i]; i++) {
			if (exactmatch (regs64[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_QWORD;
				a->config->bits = 64;
				return i;
			}
		}
		for (i = 0; regs64ext[i]; i++) {
			if (exactmatch (regs64ext[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_QWORD;
				a->config->bits = 64;
				*extended = true;
				return i;
			}
		}
		for (i = 0; regsext[i]; i++) {
			if (exactmatch (regsext[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_DWORD;
				if (a->config->bits < 32) {
					a->config->bits = 32;
				}
				*extended = true;
				return i;
			}
		}
		for (i = 0; regs16ext[i]; i++) {
			if (exactmatch (regs16ext[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_WORD;
				*extended = true;
				return i;
			}
		}
		for (i = 0; regs8ext[i]; i++) {
			if (exactmatch (regs8ext[i], token, length)) {
				*type = (OT_GPREG & OT_REG (i)) | OT_BYTE;
				*extended = true;
				return i;
			}
		}
	}
	// Extended registers
	if (is_st_register (token)) {
		*type = (OT_FPUREG & ~OT_REGALL);
		*pos = 2;
	}
	if (is_mm_register (token)) {
		*type = (OT_MMXREG & ~OT_REGALL);
		*pos = 2;
	}
	if (is_xmm_register (token)) {
		*type = (OT_XMMREG & ~OT_REGALL);
		*pos = 3;
	}
	// Now read number, possibly with parentheses
	if (*type & (OT_FPUREG | OT_MMXREG | OT_XMMREG) & ~OT_REGALL) {
		Register reg = X86R_UNDEFINED;
		// pass by '(',if there is one
		if (getToken (token, pos, &nextpos) == TT_SPECIAL && token[*pos] == '(') {
			*pos = nextpos;
		}
		// read number
		// const int maxreg = (a->config->bits == 64) ? 15 : 7;
		if (getToken (token, pos, &nextpos) != TT_NUMBER) {
			R_LOG_ERROR ("Expected register number '%s'", str + *pos);
			return X86R_UNDEFINED;
		}
		bool berr = false;
		reg = getnum (a, token + *pos, &berr);
		if (berr) {
			return X86R_UNDEFINED;
		}
		// st and mm go up to 7, xmm up to 15
		if ((reg > 15) || ((*type & (OT_FPUREG | OT_MMXREG) & ~OT_REGALL) && reg > 7))   {
			R_LOG_ERROR ("Too large register index!");
			return X86R_UNDEFINED;
		}
		*pos = nextpos;

		// pass by ')'
		if (getToken (token, pos, &nextpos) == TT_SPECIAL && token[*pos] == ')') {
			*pos = nextpos;
		}
		*type |= (OT_REG (reg) & ~OT_REGTYPE);
		return reg;
	}
	return X86R_UNDEFINED;
}

static void parse_segment_offset(RArchSession *a, const char *str, size_t *pos, Operand *op, int reg_index) {
	int nextpos = *pos;
	if ((size_t)reg_index >= R_ARRAY_SIZE (op->regs)) {
		// too many registers before the segment override
		op->type = 0; // Make the result invalid
		return;
	}
	const char *c = strchr (str + nextpos, ':');
	if (c) {
		nextpos ++; // Skip the ':'
		c = strchr (str + nextpos, '[');
		if (c) {nextpos ++;} // Skip the '['

		// Assign registers to match behaviour of OT_MEMORY type
		op->regs[reg_index] = op->reg;
		op->type |= OT_MEMORY;
		op->offset_sign = 1;
		const char *p = strchr (str + nextpos, '-');
		if (p) {
			op->offset_sign = -1;
			nextpos ++;
		}
		bool berr;
		op->scale[reg_index] = getnum (a, str + nextpos, &berr);
		if (berr) {
			return;
		}
		op->offset = op->scale[reg_index];
	}
}

// Parse operand, should return bool. but its returning nextpos
static int parseOperand(RArchSession *a, const char *str, Operand *op, bool isrepop) {
	size_t pos, nextpos = 0;
	x86newTokenType last_type;
	int size_token = 1;
	bool explicit_size = false;
	int reg_index = 0;
	// Reset type
	op->type = 0;
	// Consume tokens denoting the operand size
	while (size_token) {
		pos = nextpos;
		last_type = getToken (str, &pos, &nextpos);

		// Token may indicate size: then skip
		if (!r_str_ncasecmp (str + pos, "ptr", 3)) {
			continue;
		}
		if (!r_str_ncasecmp (str + pos, "byte", 4)) {
			op->type |= OT_MEMORY | OT_BYTE | OT_GPREG;
			op->dest_size = OT_BYTE;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "word", 4)) {
			op->type |= OT_MEMORY | OT_WORD | OT_GPREG;
			op->dest_size = OT_WORD;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "dword", 5)) {
			op->type |= OT_MEMORY | OT_DWORD | OT_GPREG;
			op->dest_size = OT_DWORD;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "qword", 5)) {
			op->type |= OT_MEMORY | OT_QWORD | OT_GPREG;
			op->dest_size = OT_QWORD;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "oword", 5)) {
			op->type |= OT_MEMORY | OT_OWORD | OT_GPREG;
			op->dest_size = OT_OWORD;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "xmmword", 7)) {
			op->type |= OT_MEMORY | OT_OWORD | OT_XMMREG;
			op->dest_size = OT_OWORD;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "xword", 5)) {
			op->type |= OT_MEMORY | OT_TBYTE | OT_GPREG;
			op->dest_size = OT_TBYTE;
			explicit_size = true;
		} else if (!r_str_ncasecmp (str + pos, "tbyte", 5)) {
			op->type |= OT_MEMORY | OT_TBYTE | OT_GPREG;
			op->dest_size = OT_TBYTE;
			explicit_size = true;
		} else { // the current token doesn't denote a size
			size_token = 0;
		}
	}

	// Next token: register, immediate, or '['
	if (str[pos] == '[') {
		// Don't care about size, if none is given.
		if (!op->type) {
			op->type = OT_MEMORY;
		}
		// At the moment, we only accept plain linear combinations:
		// part := address | [factor *] register
		// address := part {+ part}*
		op->offset = op->scale[0] = op->scale[1] = 0;
		op->regs_ext[0] = op->regs_ext[1] = false;

		ut64 temp = 1;
		bool have_num = false;
		Register reg = X86R_UNDEFINED;
		bool reg_ext = false;
		bool first_reg = true;
		ut32 addr_size = 0;
		while (str[pos] != ']') {
			if (pos > nextpos) {
				break;
			}
			pos = nextpos;
			if (!str[pos]) {
				break;
			}
			last_type = getToken (str, &pos, &nextpos);

			if (last_type == TT_SPECIAL) {
				if (str[pos] == '+' || str[pos] == '-' || str[pos] == ']') {
					if (reg != X86R_UNDEFINED) {
						if (reg_index < 2) {
							op->regs[reg_index] = reg;
							op->scale[reg_index] = temp;
							op->regs_ext[reg_index] = reg_ext;
						}
						reg_index++;
					} else if (have_num) {
						op->offset += temp;
						if (reg_index < 2) {
							op->regs[reg_index] = X86R_UNDEFINED;
						}
					}
					temp = 1;
					have_num = false;
					reg = X86R_UNDEFINED;
				} else if (str[pos] == '*') {
					// go to ], + or - to get scale

					// Something to do here?
					// Seems we are just ignoring '*' or assuming it implicitly.
				}
			} else if (last_type == TT_WORD) {
				ut32 reg_type = 0;

				// We can't multiply registers
				if (reg != X86R_UNDEFINED) {
					op->type = 0;	// Make the result invalid
				}

				// Reset nextpos: parseReg wants to parse from the beginning
				nextpos = pos;
				reg_ext = false;
				reg = parseReg (a, str, &nextpos, &reg_type, &reg_ext, &op->rex_prefixed);
				op->extended |= reg_ext;

				if (first_reg) {
					op->reg = reg;
					first_reg = false;
				}
				if (reg_type & OT_REGTYPE & OT_SEGMENTREG) {
					op->reg = reg;
					op->type = reg_type;
					parse_segment_offset (a, str, &nextpos, op, reg_index);
					return nextpos;
				}

				// Still going to need to know the size if not specified
				if (!explicit_size) {
					op->type |= reg_type;
				}
				op->reg_size = reg_type;
				op->explicit_size = explicit_size;

				// Addressing only via general purpose registers
				if (!(reg_type & OT_GPREG)) {
					op->type = 0;	// Make the result invalid
				}
				// Base and index must have the same width
				if (addr_size && (reg_type & ALL_SIZE) != addr_size) {
					op->type = 0;
				}
				addr_size = reg_type & ALL_SIZE;
			} else {
				// a '-' after the ']' belongs to the next operand
				const char *minus = strchr (str, '-');
				const char *closeB = strchr (str, ']');
				op->offset_sign = (minus && closeB && minus < closeB)? -1: 1;
				// If there's a scale, we don't want to parse out the
				// scale with the offset (scale + offset) otherwise the scale
				// will be the sum of the two. This splits the numbers
				char *tmp = malloc (strlen (str + pos) + 1);
				if (!tmp) {
					return -1;
				}
				strcpy (tmp, str + pos);
				char *save_ptr = NULL;
				r_str_tok_r (tmp, "+-", &save_ptr);
				char *bracket = strchr (tmp, ']');
				if (bracket) {
					*bracket = 0;
				}
				bool berr;
				st64 read = getnum (a, tmp, &berr);
				if (berr) {
					free (tmp);
					return -1;
				}
				if (bracket) {
					*bracket = ']';
				}
				free (tmp);
				temp *= read;
				have_num = true;
			}
		}
	} else if (last_type == TT_WORD) { // register
#if 0
		nextpos = pos;
		RFlagItem *flag;

		if (isrepop) {
			op->is_good_flag = false;
			strncpy (op->rep_op, str, MAX_REPOP_LENGTH - 1);
			op->rep_op[MAX_REPOP_LENGTH - 1] = '\0';
			return nextpos;
		}

		op->reg = parseReg (a, str, &nextpos, &op->type);

		if (op->type & OT_REGTYPE & OT_SEGMENTREG) {
			parse_segment_offset (a, str, &nextpos, op, reg_index);
			return nextpos;
		}
		if (op->reg == X86R_UNDEFINED) {
			op->is_good_flag = false;
			if (a->num && a->num->value == 0) {
				return nextpos;
			}
			op->type = OT_CONSTANT;
			RCore *core = a->num? (RCore *)(a->num->userptr): NULL;
			if (core && (flag = r_flag_get (core->flags, str))) {
				op->is_good_flag = true;
			}

			const char *p = strchr (str, '-');
			if (p) {
				op->sign = -1;
				str = p;
			}
			op->immediate = getnum (a, str);
		} else if (op->reg < X86R_UNDEFINED) {
			strncpy (op->rep_op, str, MAX_REPOP_LENGTH - 1);
			op->rep_op[MAX_REPOP_LENGTH - 1] = '\0';
		}
#else
		nextpos = pos;

		if (isrepop) {
			op->is_good_flag = false;
			strncpy (op->rep_op, str, MAX_REPOP_LENGTH - 1);
			op->rep_op[MAX_REPOP_LENGTH - 1] = '\0';
			return nextpos;
		}

		op->reg = parseReg (a, str, &nextpos, &op->type, &op->extended, &op->rex_prefixed);

		if (op->type & OT_REGTYPE & OT_SEGMENTREG) {
			parse_segment_offset (a, str, &nextpos, op, reg_index);
			return nextpos;
		}
		if (op->reg == X86R_UNDEFINED) {
			op->is_good_flag = false;
#if 1
			RNum *num = R_UNWRAP3 (a, arch, num);
			if (num && (num->value == 0 || num->value == UT64_MAX)) {
				return nextpos;
			}
#endif
			op->type = OT_CONSTANT;
#if 0
			RCore *core = a->num? (RCore *)(a->num->userptr): NULL;
			if (core && (flag = r_flag_get (core->flags, str))) {
				op->is_good_flag = true;
			}
#endif
			const char *p = strchr (str, '-');
			if (p) {
				op->sign = -1;
				str = p;
			}
			bool berr;
			op->immediate = getnum (a, str, &berr);
			if (berr) {
				return -1;
			}
		} else if (op->reg < X86R_UNDEFINED) {
			strncpy (op->rep_op, str, MAX_REPOP_LENGTH - 1);
			op->rep_op[MAX_REPOP_LENGTH - 1] = '\0';
		}
#endif
	} else { // immediate
		// We don't know the size, so let's just set no size flag.
		op->type = OT_CONSTANT;
		op->sign = 1;
		const char *p = strchr (str, '-');
		if (p) {
			op->sign = -1;
			str = ++p;
		}
		bool berr;
		ut64 n = getnum (a, str, &berr);
		if (berr) {
			return -1;
		}
		op->immediate = n;
	}
	return nextpos;
}

static int parseOpcode(RArchSession *a, const char *op, Opcode *out) {
	out->has_bnd = false;
	out->has_notrack = false;
	out->has_lock = false;
	bool isrepop = false;
	if (r_str_startswith (op, "lock ")) {
		out->has_lock = true;
		op += 5;
	}
	if (r_str_startswith (op, "notrack ")) {
		out->has_notrack = true;
		op += 8;
	}
	if (r_str_startswith (op, "bnd ")) {
		out->has_bnd = true;
		op += 4;
	}
	const char *args = strchr (op, ' ');
	out->mnemonic = args? r_str_ndup (op, args - op): strdup (op);
	out->operands[0].type = out->operands[1].type = out->operands[2].type = 0;
	out->operands[0].extended = out->operands[1].extended = out->operands[2].extended = false;
	out->operands[0].rex_prefixed = out->operands[1].rex_prefixed = out->operands[2].rex_prefixed = false;
	out->operands[0].reg = out->operands[0].regs[0] = out->operands[0].regs[1] = X86R_UNDEFINED;
	out->operands[1].reg = out->operands[1].regs[0] = out->operands[1].regs[1] = X86R_UNDEFINED;
	out->operands[2].reg = out->operands[2].regs[0] = out->operands[2].regs[1] = X86R_UNDEFINED;
	out->operands[0].immediate = out->operands[1].immediate = out->operands[2].immediate = 0;
	out->operands[0].sign = out->operands[1].sign = out->operands[2].sign = 1;
	out->operands[0].is_good_flag = out->operands[1].is_good_flag = out->operands[2].is_good_flag = true;
	out->is_short = false;
	out->operands_count = 0;
	if (args) {
		args++;
	} else {
		return 1;
	}
	if (!r_str_ncasecmp (args, "short", 5)) {
		out->is_short = true;
		args += 5;
	}
	if (!strncmp (out->mnemonic, "rep", 3)) {
		isrepop = true;
	}
	if (parseOperand (a, args, &(out->operands[0]), isrepop) == -1) {
		goto err;
	}
	out->operands_count = 1;
	while (out->operands_count < MAX_OPERANDS) {
		args = strchr (args, ',');
		if (!args) {
			break;
		}
		args++;
		if (parseOperand (a, args, &(out->operands[out->operands_count]), isrepop) == -1) {
			goto err;
		}
		out->operands_count++;
	}
	return 0;
err:
	R_FREE (out->mnemonic);
	return -1;
}

// instructions that accept a lock prefix, always with a memory destination
static bool is_lockable(const Opcode *op) {
	static const char *const lockable[] = {
		"add", "adc", "and", "btc", "btr", "bts", "dec", "inc", "neg",
		"not", "or", "sbb", "sub", "xadd", "xchg", "xor", "cmpxchg", NULL
	};
	if (!(op->operands[0].type & OT_MEMORY)) {
		return false;
	}
	int i;
	for (i = 0; lockable[i]; i++) {
		if (!r_str_casecmp (op->mnemonic, lockable[i])) {
			return true;
		}
	}
	return false;
}

// put the lock prefix after any 0x66 / 0x67 prefix the encoder wrote, like GNU as
static int insert_lock_prefix(ut8 *data, int len) {
	int k = 0;
	while (k < len && (data[k] == 0x66 || data[k] == 0x67)) {
		k++;
	}
	memmove (data + k + 1, data + k, len - k);
	data[k] = 0xf0;
	return len + 1;
}

static int oprep(RArchSession *a, ut8 *data, const Opcode *op) {
	int l = 0;
	const LookupTable *lt_ptr;
	int retval;

	if (!strcmp (op->mnemonic, "rep")
			|| !strcmp (op->mnemonic, "repe")
			|| !strcmp (op->mnemonic, "repz")) {
		data[l++] = 0xf3;
	} else if (!strcmp (op->mnemonic, "repne")
			|| !strcmp (op->mnemonic, "repnz")) {
		data[l++] = 0xf2;
	}
	Opcode instr = {0};
	if (parseOpcode (a, op->operands[0].rep_op, &instr) == -1) {
		return -1;
	}

	for (lt_ptr = oplookup; strcmp (lt_ptr->mnemonic, "null"); lt_ptr++) {
		if (!r_str_casecmp (instr.mnemonic, lt_ptr->mnemonic)) {
			if (lt_ptr->opcode > 0) {
				if (lt_ptr->only_x32 && a->config->bits == 64) {
					free (instr.mnemonic);
					return -1;
				}
				ut64 opcode = lt_ptr->opcode;
				int i = lt_ptr->size - 1;
				for (; i >= 0; i--) {
					data[i + l] = opcode & 0xff;
					opcode >>= 8;
				}
				free (instr.mnemonic);
				return l + lt_ptr->size;
			} else {
				if (lt_ptr->opdo) {
					data += l;
					if (instr.has_bnd) {
						data[l] = 0xf2;
						data++;
					}
					retval = lt_ptr->opdo (a, data, &instr);
					// if op supports bnd then the first byte will
					// be 0xf2.
					if (instr.has_bnd) {
						retval++;
					}
					free (instr.mnemonic);
					return l + retval;
				}
				break;
			}
		}
	}
	free (instr.mnemonic);
	return -1;
}

// Remove the segment overrides in front of memory operands, as in
// "qword ptr fs:[0x28]" or "[fs:0x28]", and return the prefix byte to emit, so
// the operand is encoded like any other memory operand. es: on a string
// instruction's destination can't be overridden, so another override wins.
static int take_segment_override(char *op) {
	static const char *const sregs[] = { "es", "cs", "ss", "ds", "fs", "gs" };
	int prefix = 0;
	char *p = op;
	while (*p) {
		int i = 0;
		const char *q = NULL;
		if (p == op || strchr (" ,[", p[-1])) {
			for (i = 0; i < 6; i++) {
				if (!r_str_ncasecmp (p, sregs[i], 2)) {
					q = r_str_trim_head_ro (p + 2);
					break;
				}
			}
		}
		if (q && *q == ':' && (*r_str_trim_head_ro (q + 1) == '[' || (p > op && p[-1] == '['))) {
			if (!prefix || prefix == SEG_REG_PREFIXES[0]) {
				prefix = SEG_REG_PREFIXES[i];
			}
			q = r_str_trim_head_ro (q + 1);
			memmove (p, q, strlen (q) + 1);
			continue;
		}
		p++;
	}
	return prefix;
}

// GNU as leaves out a prefix naming the segment the address already uses.
// The es:[edi] of a string instruction is fixed, so its es: is not a prefix.
static bool is_default_segment(const Opcode *instr, int prefix) {
	static const char *const es_ops[] = {
		"movsb", "movsw", "movsd", "movsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
		"scasb", "scasw", "scasd", "scasq", "stosb", "stosw", "stosd", "stosq",
		"insb", "insw", "insd", NULL
	};
	int i;
	if (prefix == 0x26) {
		// rep, repe and repne keep the string instruction in rep_op
		const char *mn = r_str_startswith (instr->mnemonic, "rep")? instr->operands[0].rep_op: instr->mnemonic;
		for (i = 0; es_ops[i]; i++) {
			size_t len = strlen (es_ops[i]);
			if (!r_str_ncasecmp (mn, es_ops[i], len) && (!mn[len] || mn[len] == ' ')) {
				return true;
			}
		}
	}
	for (i = 0; i < instr->operands_count; i++) {
		const Operand *o = &instr->operands[i];
		if (o->type & OT_MEMORY) {
			bool stack = !o->extended && (o->regs[0] == X86R_EBP || o->regs[0] == X86R_ESP);
			return prefix == (stack? 0x36: 0x3e);
		}
	}
	return false;
}

R_API int x86nz_assemble(RArchSession *a, RAnalOp *ao, const char *str) {
	ut8 __data[32] = {0};
	ut8 *data = __data;
	const LookupTable *lt_ptr;
	int retval = -1;
	Opcode instr = {0};
	instr.addr = ao->addr;

	// XXX remove fixed size buffers!
	char op[128];
	r_str_ncpy (op, str, sizeof (op) - 1);
	const int seg = take_segment_override (op);
	if (parseOpcode (a, op, &instr) == -1) {
		return -1;
	}
	for (lt_ptr = oplookup; strcmp (lt_ptr->mnemonic, "null"); lt_ptr++) {
		if (!r_str_casecmp (instr.mnemonic, lt_ptr->mnemonic)) {
			if (instr.has_lock && !is_lockable (&instr)) {
				break;
			}
			if (lt_ptr->opcode > 0) {
				if (!lt_ptr->only_x32 || a->config->bits != 64) {
					int pl = 0;
					if (instr.has_bnd) {
						__data[pl++] = 0xf2;
						instr.has_bnd = false;
					}
					if (instr.has_notrack && a->config->bits == 64) {
						__data[pl++] = 0x3e;
						instr.has_notrack = false;
					}
					ut64 opcode = lt_ptr->opcode;
					int i = lt_ptr->size - 1;
					for (; i >= 0; i--) {
						__data[pl + i] = opcode & 0xff;
						opcode >>= 8;
					}
					retval = pl + lt_ptr->size;
					ao->size = retval;
				}
			} else {
				if (lt_ptr->opdo) {
					int pl = 0;
					if (instr.has_bnd) {
						__data[pl++] = 0xf2;
						instr.has_bnd = false;
					}
					if (instr.has_notrack && a->config->bits == 64) {
						__data[pl++] = 0x3e;
						instr.has_notrack = false;
					}
					data = __data + pl;
					instr.addr += pl;
					retval = lt_ptr->opdo (a, data, &instr);
					if (retval > 0 && instr.has_lock) {
						retval = insert_lock_prefix (data, retval);
					}
					retval = (retval > 0)? retval + pl: -1;
				}
			}
			break;
		}
	}
	if (retval > 0 && seg && !is_default_segment (&instr, seg)) {
		memmove (__data + 1, __data, retval);
		__data[0] = seg;
		retval++;
	}
	if (retval > 0) {
		r_anal_op_set_bytes (ao, ao->addr, __data, retval);
	}
	free (instr.mnemonic);
	ao->size = retval;
	return retval;
}
