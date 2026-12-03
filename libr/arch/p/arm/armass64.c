/* radare - LGPL - Copyright 2015-2025 - pancake */

#include "r_types_base.h"
#include "r_util/r_log.h"
#include "r_util/r_str.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <math.h>

/* Set to 0 to build without AdvSIMD vector and scalar FP/SIMD support */
#ifndef R_ARM64_ASM_VECTOR
#define R_ARM64_ASM_VECTOR 1
#endif
#include <r_util.h>

typedef enum optype_t {
	ARM_NOTYPE = -1,
	ARM_GPR = 1,
	ARM_CONSTANT = 2,
	ARM_FP = 4,
	ARM_MEM_OPT = 8,
	ARM_SHIFT = 16,
	ARM_EXTEND = 32
} OpType;

typedef enum regtype_t {
	ARM_UNDEFINED = -1,
	ARM_REG64 = 1,
	ARM_REG32 = 2,
	ARM_SP = 4,
	ARM_PC = 8,
	ARM_SIMD = 16,
	ARM_REG128 = 32,
	ARM_REG8 = 64,
	ARM_REG16 = 128
} RegType;

typedef enum shifttype_t {
	ARM_LSL = 0,
	ARM_LSR = 1,
	ARM_ASR = 2,
	ARM_ROR = 3,
	ARM_UXTB,
	ARM_UXTH,
	ARM_UXTW,
	ARM_UXTX,
	ARM_SXTB,
	ARM_SXTH,
	ARM_SXTW,
	ARM_SXTX,
	ARM_MSL
} ShiftType;

typedef enum logicalop_t {
	ARM_AND = 0,
	ARM_ORR = 1,
	ARM_EOR = 2,
	ARM_ANDS = 3
} LogicalOp;

typedef struct operand_t {
	OpType type;
	union {
		struct {
			int reg;
			RegType reg_type;
			ut16 sp_val;
		};
		struct {
			ut64 immediate;
			bool sign;
			bool preindex;
			bool immediate_valid;
		};
		struct {
			ut64 shift_amount;
			ShiftType shift;
			bool amount_present;
		};
		struct {
			ut32 mem_option;
		};
	};
} Operand;

#define MAX_OPERANDS 7

typedef struct Opcode_t {
	ut64 addr;
	char *mnemonic;
	ut32 op[3];
	size_t op_len;
	ut8 opcode[3];
	bool writeback;
	int operands_count;
	Operand operands[MAX_OPERANDS];
} ArmOp;

#define check_cond(cond) if (!(cond)) { return data; }

static int get_mem_option(char *token) {
	// values 4, 8, 12, are unused. XXX to adjust
	const char *options[] = {
		"sy", "st", "ld", "xxx", "ish", "ishst",
		"ishld", "xxx", "nsh", "nshst", "nshld",
		"xxx", "osh", "oshst", "oshld", NULL
	};
	int i = 0;
	while (options[i]) {
		if (!r_str_casecmp (token, options[i])) {
			return 15 - i;
		}
		i++;
	}
	return -1;
}

static int get_prfop(char *token) {
	// prefetch operations for prfm, encoded in the Rt field
	const char *prfops[] = {
		"pldl1keep", "pldl1strm", "pldl2keep", "pldl2strm",
		"pldl3keep", "pldl3strm", "xxx", "xxx",
		"plil1keep", "plil1strm", "plil2keep", "plil2strm",
		"plil3keep", "plil3strm", "xxx", "xxx",
		"pstl1keep", "pstl1strm", "pstl2keep", "pstl2strm",
		"pstl3keep", "pstl3strm", NULL
	};
	int i = 0;
	while (prfops[i]) {
		if (!r_str_casecmp (token, prfops[i])) {
			return i;
		}
		i++;
	}
	return -1;
}

static int countLeadingZeros(ut64 x) {
	int count = 64;
	while (x) {
		x >>= 1;
		--count;
	}
	return count;
}

static int countTrailingZeros(ut64 x) {
	int count = 0;
	while (x && !(x & 1)) {
		count++;
		x >>= 1;
	}
	return count;
}

R_UNUSED static bool has64reg(const char *str) {
	const char *w = strchr (str, 'x');
	return (w && isdigit (w[1]));
}

static int countLeadingOnes(ut64 x) {
	return countLeadingZeros (~x);
}

static int countTrailingOnes(ut64 x) {
	return countTrailingZeros (~x);
}

static bool isMask(ut64 value) {
	return value && ((value + 1) & value) == 0;
}

static bool isShiftedMask(ut64 value) {
	return value && isMask ((value - 1) | value);
}

// https://llvm.org/doxygen/AArch64AddressingModes_8h_source.html
static ut32 encodeBitMasksWithSize(ut64 imm, ut32 reg_size) {
	if (imm == 0 || imm == UT64_MAX || (reg_size != 64 && (imm >> reg_size != 0 || imm == (~0ULL >> (64 - reg_size))))) {
		return UT32_MAX;
	}
	// get element size
	ut32 size = reg_size;
	do {
		size >>= 1;
		ut64 mask = (1ull << size) - 1;
		if ((imm & mask) != ((imm >> size) & mask)) {
			size <<= 1;
			break;
		}
	} while (size > 2);
	// determine rot to make element be 0^m 1^n
	ut32 cto, i;
	ut64 mask = UT64_MAX >> (64 - size);
	imm &= mask;

	if (isShiftedMask (imm)) {
		i = countTrailingZeros (imm);
		cto = countTrailingOnes (imm >> i);
	} else {
		imm |= ~mask;
		if (!isShiftedMask (~imm)) {
			return UT32_MAX;
		}

		ut32 clo = countLeadingOnes (imm);
		i = 64 - clo;
		cto = clo + countTrailingOnes (imm) - (64 - size);
	}

	// Encode in Immr the number of RORs it would take to get *from* 0^m 1^n
	// to our target value, where I is the number of RORs to go the opposite
	// direction
	ut32 immr = (size - i) & (size - 1);
	// If size has a 1 in the n'th bit, create a value that has zeroes in
	// bits [0, n] and ones above that.
	ut64 nimms = ~(size - 1) << 1;
	// Or the cto value into the low bits, which must be below the Nth bit
	// bit mentioned above.
	nimms |= (cto - 1);
	// Extract and toggle seventh bit to make N field.
	ut32 n = ((nimms >> 6) & 1) ^ 1;
	ut32 encoding = (n << 12) | (immr << 6) | (nimms & 0x3f);
	return encoding;
}

static inline ut32 encode1reg(ArmOp *op) {
	int r = op->operands[0].reg;
	if (r < 0 || r > 128) {
		R_LOG_ERROR ("Invalid register to encode");
		return 0;
	}
	return (r << 24);
}

static inline ut32 encode2regs(ArmOp *op) {
	ut32 a0 = (ut32) op->operands[1].reg & UT32_MAX;
	return ((a0 & 0x7) << 29) | ((a0 & 0x18) << 13) | encode1reg (op);
}

static inline ut32 encode3regs(ArmOp *op) {
	ut32 data = 0;
	int r2 = op->operands[2].reg & 0x1f;
	data |= encode2regs (op);
	data |= (r2 << 8);
	return data;
}

static inline ut32 encodeUimm4(ArmOp *op) {
	int ui4 = op->operands[3].immediate;
	R_LOG_DEBUG ("uimm4: %d", ui4);

	ut32 data = ui4;
	return data << 18;
}

static inline ut32 encodeUimm6(ArmOp *op) {
	int ui6 = op->operands[2].immediate;
	R_LOG_DEBUG ("uimm6: %d", ui6);
	ut32 data;

	if (!(ui6 % 16)) {
		data = ui6 / 16;
	} else {
		return 0;
	}

	R_LOG_DEBUG ("Encoded uimm6: %d", data);
	return data << 8;
}

static inline ut32 encodeImm9(ut32 n) {
	return (n & 0x1f0) << 4 | (n & 0xf) << 20;
}

static ut32 mov(ArmOp *op) {
	ut32 k = 0;
	ut32 data = UT32_MAX;
	check_cond (op->operands_count >= 2);
	check_cond (op->operands[0].type == ARM_GPR);
	int bits = (op->operands[0].reg_type & ARM_REG64)? 64: 32;
	if (bits == 64) {
		k = 0x0080;
	}
	k |= encode1reg (op);
	if (!strcmp (op->mnemonic, "mov")) {
		check_cond (op->operands_count == 2);
		if (op->operands[1].type == ARM_GPR) {
			check_cond (bits == ((op->operands[1].reg_type & ARM_REG64) ? 64 : 32));
			if (op->operands[0].reg_type & ARM_SP || op->operands[1].reg_type & ARM_SP) { // alias of add
				k |= 0x0011;
				data = k | encode2regs (op);
				return data;
			}
			k |= 0xe003002a; // alias of orr
			data = k | op->operands[1].reg << 8;
			return data;
		}
		check_cond (op->operands[1].type & ARM_CONSTANT);
		ut64 imm = op->operands[1].immediate;
		ut64 imm_inverse = ~imm;
		if (bits == 32) {
			check_cond (imm <= 0xffffffff || imm_inverse <= 0xffffffff);
			imm &= 0xffffffff;
			imm_inverse &= 0xffffffff;
		}
		int shift;
		ut64 mask = 0xffff;
		for (shift = 0; shift < bits; shift += 16, mask <<= 16) {
			if (imm == (imm & mask)) { // movz
				data = k | 0x00008052;
				imm >>= shift;
				data |= (imm & 7) << 29 | (imm & 0x7f8) << 13 | (imm & 0xf800) >> 3;
				data |= shift << 9;
				return data;
			}
		}
		mask = 0xffff;
		for (shift = 0; shift < bits; shift += 16, mask <<= 16) {
			if (imm_inverse == (imm_inverse & mask)) { // movn
				data = k | 0x00008012;
				imm_inverse >>= shift;
				data |= (imm_inverse & 7) << 29 | (imm_inverse & 0x7f8) << 13 | (imm_inverse & 0xf800) >> 3;
				data |= shift << 9;
				return data;
			}
		}
		ut32 bitmask = encodeBitMasksWithSize (op->operands[1].immediate, bits); // orr
		check_cond (bitmask != UT32_MAX);
		data = k | 0xe0030032;
		data |= (bitmask & 0x3f) << 18 | (bitmask & 0x1fc0) << 2;
		return data;
	}
	if (!strcmp (op->mnemonic, "movz")) {
		k |= 0x8052;
	} else if (!strcmp (op->mnemonic, "movk")) {
		k |= 0x8072;
	} else if (!strcmp (op->mnemonic, "movn")) {
		k |= 0x8012;
	} else {
		return data;
	}
	check_cond (op->operands[1].type == ARM_CONSTANT);
	ut64 imm = op->operands[1].immediate;
	check_cond (imm <= 0xffff);
	int shift = 0;
	if (op->operands_count >= 3) {
		check_cond (op->operands_count == 3);
		check_cond (op->operands[2].type == ARM_SHIFT);
		check_cond (op->operands[2].shift == ARM_LSL);
		shift = op->operands[2].shift_amount;
		check_cond (!(shift & 0xf));
		check_cond (shift < bits);
	}
	data = k;
	data |= (imm & 7) << 29; // arg(1)
	data |= (imm & 0x7f8) << 13; // arg(1)
	data |= (imm & 0xf800) >> 3; // arg(1)
	data |= shift << 9; // arg(2)
	return data;
}

static ut32 branch_offset(ArmOp *op, int operand, int bits) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == operand + 1);
	check_cond (op->operands[operand].type == ARM_CONSTANT);
	check_cond (op->operands[operand].immediate_valid);
	st64 delta = op->operands[operand].immediate - op->addr;
	st64 limit = (st64)1 << (bits + 1);
	check_cond (!(delta & 3));
	check_cond (-limit <= delta && delta < limit);
	return (delta / 4) & ((1U << bits) - 1);
}

static ut32 cb(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[0].reg_type == ARM_REG64 || op->operands[0].reg_type == ARM_REG32);
	check_cond (!strcmp (op->mnemonic, "cbz") || !strcmp (op->mnemonic, "cbnz"));
	ut32 imm = branch_offset (op, 1, 19);
	check_cond (imm != UT32_MAX);
	ut32 base = !strcmp (op->mnemonic, "cbnz")? 0x35000000: 0x34000000;
	if (op->operands[0].reg_type == ARM_REG64) {
		base |= 0x80000000;
	}
	return r_swap_ut32 (base | imm << 5 | op->operands[0].reg);
}

static ut32 cl(ArmOp *op) {
	ut32 data = UT32_MAX;
	int k = 0;

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	if (r_str_startswith (op->mnemonic, "cls")) {
		if (op->operands[0].reg_type & ARM_REG64) {
			k = 0x0014c0da;
		} else if (op->operands[0].reg_type & ARM_REG32) {
			k = 0x0014c05a;
		} else {
			return UT32_MAX;
		}
	} else if (r_str_startswith (op->mnemonic, "clz")) {
		if (op->operands[0].reg_type & ARM_REG64) {
			k = 0x0010c0da;
		} else if (op->operands[0].reg_type & ARM_REG32) {
			k = 0x0010c05a;
		} else {
			return UT32_MAX;
		}
	} else {
		return UT32_MAX;
	}
	data = k | op->operands[0].reg << 24;
	data |= (op->operands[1].reg & 0x7) << 29 | (op->operands[1].reg & 0x18) << 13;
	return data;
}

static ut32 r_n_math(ArmOp *op, ut32 data_64, ut32 data_32, bool is64) {
	ut32 data = UT32_MAX;
	int k = 0;
	if (is64) {
		k = data_64;
	} else {
		k = data_32;
	}
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);
	check_cond (op->operands[2].type == ARM_GPR);

	data = k | op->operands[0].reg << 24;
	data |= (op->operands[1].reg & 0x7) << 29;
	data |= (op->operands[1].reg & 0x18) << 13;
	data |= op->operands[2].reg << 8;
	return data;
}

static bool is_valid_shift(ArmOp *op) {
	// Unused slots stay zero; parsed but unrecognized operands become ARM_NOTYPE.
	if (op->operands_count != 3 || op->operands[3].type != 0
			|| op->operands[0].type != ARM_GPR || op->operands[1].type != ARM_GPR) {
		return false;
	}
	RegType reg_type = op->operands[0].reg_type;
	if ((reg_type != ARM_REG32 && reg_type != ARM_REG64) || op->operands[1].reg_type != reg_type) {
		return false;
	}
	if (op->operands[2].type == ARM_CONSTANT) {
		return op->operands[2].immediate_valid && op->operands[2].immediate < (reg_type == ARM_REG64? 64: 32);
	}
	return op->operands[2].type == ARM_GPR && op->operands[2].reg_type == reg_type;
}

static ut32 asr(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (is_valid_shift (op));
	int k = 0;
	bool check1 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].reg_type & ARM_REG64;
	bool check2 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].reg_type & ARM_REG32;
	bool check3 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].type & ARM_CONSTANT;
	bool check4 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].type & ARM_CONSTANT;

	if (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR && op->operands[2].type == ARM_GPR) {
		if (check1) {
			k = 0x0028c09a;
		} else if (check2) {
			k = 0x0028c01a;
		}
		data = k | op->operands[0].reg << 24;
		data |= (op->operands[1].reg & 0x7) << 29;
		data |= (op->operands[1].reg & 0x18) << 13;
		data |= op->operands[2].reg << 8;
		return data;
	} else if (op->operands[2].type & ARM_CONSTANT) {
		if (check3) {
			k = 0x00fc4093;
		} else if (check4) {
			k = 0x007c0013;
		}
		data = k | op->operands[0].reg << 24;
		data |= (op->operands[1].reg & 0x7) << 29;
		data |= (op->operands[1].reg & 0x18) << 13;
		data |= op->operands[2].immediate << 8;
		return data;
	}
	return data;
}

static ut32 logical_shift(ArmOp *op, bool left) {
	if (!is_valid_shift (op)) {
		return UT32_MAX;
	}
	const bool w64 = op->operands[0].reg_type == ARM_REG64;
	if (op->operands[2].type == ARM_GPR) {
		return r_n_math (op, left? 0x0020c09a: 0x0024c09a, left? 0x0020c01a: 0x0024c01a, w64);
	}
	// Immediate LSL and LSR are UBFM aliases.
	const ut64 width = w64? 64: 32;
	const ut64 n = op->operands[2].immediate;
	const ut64 immr = left? (width - n) & (width - 1): n;
	const ut64 imms = left? width - n - 1: width - 1;
	const ut32 base = w64? 0xd3400000: 0x53000000;
	const ut32 data = base | ((ut32)immr << 16) | ((ut32)imms << 10)
		| (op->operands[1].reg & 0x1f) << 5 | (op->operands[0].reg & 0x1f);
	return r_swap_ut32 (data);
}

static ut32 ror(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (is_valid_shift (op));
	int k = 0;
	bool check1 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].reg_type & ARM_REG64;
	bool check2 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].reg_type & ARM_REG32;
	bool check3 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].type & ARM_CONSTANT;
	bool check4 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].type & ARM_CONSTANT;

	if (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR && op->operands[2].type == ARM_GPR) {
		if (check1) {
			k = 0x002cc09a;
		} else if (check2) {
			k = 0x002cc01a;
		}
		data = k | op->operands[0].reg << 24;
		data |= (op->operands[1].reg & 0x7) << 29;
		data |= (op->operands[1].reg & 0x18) << 13;
		data |= op->operands[2].reg << 8;
		return data;
	} else if (op->operands[2].type & ARM_CONSTANT) {
		if (check3) {
			k = 0x0000c093;
		} else if (check4) {
			k = 0x00008013;
		}
		data = k | op->operands[0].reg << 24;
		data |= (op->operands[1].reg & 0x7) << 29;
		data |= (op->operands[1].reg & 0x18) << 13;
		data |= (op->operands[1].reg & 0x1f) << 8;
		data |= op->operands[2].immediate << 18;
		return data;
	}
	return data;
}

static ut32 ngc(ArmOp *op) {
	ut32 data = UT32_MAX;
	int k = 0;

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	if (r_str_startswith (op->mnemonic, "ngc")) {
		if (op->operands[0].reg_type & ARM_REG64) {
			k = 0xe00300da;
		} else if (op->operands[0].reg_type & ARM_REG32) {
			k = 0xe003005a;
		} else {
			return UT32_MAX;
		}
	}
	data = k | op->operands[0].reg << 24;
	data |= op->operands[1].reg << 8;
	return data;
}

static ut32 rev(ArmOp *op) {
	ut32 data = UT32_MAX;
	int k = 0;
	const bool reg64 = op->operands[0].reg_type & ARM_REG64;
	const bool reg32 = op->operands[0].reg_type & ARM_REG32;

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	if (!strcmp (op->mnemonic, "rev")) {
		if (reg64) {
			k = 0x000cc0da;
		} else if (reg32) {
			k = 0x0008c05a;
		} else {
			return UT32_MAX;
		}
	} else if (!strcmp (op->mnemonic, "rev16")) {
		if (reg64) {
			k = 0x0004c0da;
		} else if (reg32) {
			k = 0x0004c05a;
		} else {
			return UT32_MAX;
		}
	} else if (!strcmp (op->mnemonic, "rev32")) {
		if (reg64) {
			k = 0x0008c0da;
		} else {
			return UT32_MAX;
		}
	} else {
		return UT32_MAX;
	}
	data = k | op->operands[0].reg << 24;
	data |= (op->operands[1].reg & 0x7) << 29;
	data |= (op->operands[1].reg & 0x18) << 13;
	return data;
}

static ut32 rbit(ArmOp *op) {
	ut32 data = UT32_MAX;

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	int k = 0;
	if (r_str_startswith (op->mnemonic, "rbit")) {
		if (op->operands[0].reg_type & ARM_REG64) {
			k = 0x0000c0da;
		} else if (op->operands[0].reg_type & ARM_REG32) {
			k = 0x0000c05a;
		} else {
			return UT32_MAX;
		}
	}
	data = k | op->operands[0].reg << 24;
	data |= (op->operands[1].reg & 0x7) << 29;
	data |= (op->operands[1].reg & 0x18) << 13;
	return data;
}

static ut32 op_mvn(ArmOp *op) {
	ut32 data = UT32_MAX;

	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	int sf, sh = 0, imm6 = 0;
	if (op->operands[0].reg_type & ARM_REG64) {
		sf = 1;
	} else if (op->operands[0].reg_type & ARM_REG32) {
		sf = 0;
	} else {
		return UT32_MAX;
	}
	check_cond ((op->operands[1].reg_type & (ARM_REG32 | ARM_REG64)) ==
		(op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)));
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_SHIFT);
		switch (op->operands[2].shift) {
		case ARM_LSL: sh = 0; break;
		case ARM_LSR: sh = 1; break;
		case ARM_ASR: sh = 2; break;
		default: return UT32_MAX;
		}
		imm6 = op->operands[2].shift_amount;
		check_cond (imm6 >= 0 && imm6 < (sf? 64: 32));
	}
	// orn xd, xzr, xm{, shift #imm}
	data = 0x2a2003e0 | (sf << 31) | (sh << 22);
	data |= (op->operands[1].reg & 0x1f) << 16 | (imm6 << 10);
	data |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (data);
}

// Condition code named by the last operand ("eq" .. "nv", "cs" and "cc"), or -1
static int cond_code(const char *str) {
	static const char *names[] = { "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv" };
	const char *last = strrchr (str, ',');
	if (!last) {
		return -1;
	}
	last = r_str_trim_head_ro (last + 1);
	if (!strcmp (last, "cs")) {
		return 2;
	}
	if (!strcmp (last, "cc")) {
		return 3;
	}
	int i;
	for (i = 0; i < 16; i++) {
		if (!strcmp (last, names[i])) {
			return i;
		}
	}
	return -1;
}

static ut32 ccmn(ArmOp *op, const char *str) {
	ut32 data = UT32_MAX;
	int k = 0;
	int cond = cond_code (str);
	bool check1 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].type & ARM_CONSTANT;
	bool check2 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].type & ARM_CONSTANT;
	bool check3 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].type & ARM_CONSTANT && op->operands[2].type & ARM_CONSTANT;
	bool check4 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].type & ARM_CONSTANT && op->operands[2].type & ARM_CONSTANT;

	check_cond (cond >= 0);
	check_cond (op->operands[2].immediate < 16);
	if (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR) {
		if (check1) {
			k = 0x000040ba;
		} else if (check2) {
			k = 0x0000403a;
		} else {
			return data;
		}
	} else if (op->operands[1].type & ARM_CONSTANT) {
		check_cond (op->operands[1].immediate < 32);
		if (check3) {
			k = 0x000840BA;
		} else if (check4) {
			k = 0x0008403A;
		} else {
			return data;
		}
	} else {
		return data;
	}
	if (r_str_startswith (op->mnemonic, "ccmp")) {
		k |= 0x40;
	}
	data = k | cond << 20;
	data |= (op->operands[0].reg & 0x7) << 29;
	data |= (op->operands[0].reg & 0x18) << 13;
	data |= (op->operands[1].reg & 0x1f) << 8;
	data |= (op->operands[2].immediate & 0xf) << 24;
	return data;
}

// csinc, csinv and csneg: conditional select increment, invert and negate
static ut32 csop(ArmOp *op, const char *str, ut32 k32, ut32 k64) {
	ut32 data = UT32_MAX;
	int cond = cond_code (str);
	check_cond (cond >= 0);
	// the condition token can end up parsed as a constant fourth operand
	check_cond (op->operands_count == 3 || (op->operands_count == 4 && op->operands[3].type != ARM_GPR));
	const bool is64 = op->operands[0].reg_type & ARM_REG64;
	check_cond (op->operands[0].reg_type == op->operands[1].reg_type
		&& op->operands[1].reg_type == op->operands[2].reg_type);
	ut32 k = (is64? k64: k32) | (ut32)cond << 20;
	return r_n_math (op, is64? k: 0, is64? 0: k, is64);
}

// cinc, cinv and cneg are csinc, csinv and csneg with both sources equal and the condition inverted
static ut32 csalias(ArmOp *op, const char *str, ut32 k32, ut32 k64) {
	ut32 data = UT32_MAX;
	int cond = cond_code (str);
	check_cond (cond >= 0);
	// the condition token can end up parsed as a constant third operand
	check_cond (op->operands_count == 2 || (op->operands_count == 3 && op->operands[2].type != ARM_GPR));
	check_cond (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR);
	check_cond (op->operands[0].reg_type == op->operands[1].reg_type);
	op->operands[2] = op->operands[1];
	op->operands_count = 3;
	const bool is64 = op->operands[0].reg_type & ARM_REG64;
	ut32 k = (is64? k64: k32) | (ut32)(cond ^ 1) << 20;
	return r_n_math (op, is64? k: 0, is64? 0: k, is64);
}

// extr with two sources, or the ror alias with a single source
static ut32 extr(ArmOp *op) {
	ut32 data = UT32_MAX;
	const bool alias = r_str_startswith (op->mnemonic, "ror");
	check_cond (op->operands_count == (alias? 3: 4));
	check_cond (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR);
	const bool is64 = op->operands[0].reg_type & ARM_REG64;
	check_cond (is64 || op->operands[0].reg_type & ARM_REG32);
	const Operand *rm = alias? &op->operands[1]: &op->operands[2];
	const Operand *imm = alias? &op->operands[2]: &op->operands[3];
	check_cond (rm->type == ARM_GPR && rm->reg_type == op->operands[0].reg_type);
	check_cond (op->operands[1].reg_type == op->operands[0].reg_type);
	check_cond (imm->type == ARM_CONSTANT && imm->immediate < (is64? 64: 32));
	ut32 insn = is64? 0x93c00000: 0x13800000;
	insn |= (rm->reg & 0x1f) << 16;
	insn |= (imm->immediate & 0x3f) << 10;
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

static ut32 csel(ArmOp *op, const char *str) {
	ut32 data_32 = 0;
	ut32 data_64 = 0;
	bool is64 = false;
	int cond = cond_code (str);
	bool check1 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG64 && op->operands[2].reg_type & ARM_REG64;
	bool check2 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32 && op->operands[2].reg_type & ARM_REG32;

	if (cond < 0) {
		return UT32_MAX;
	}
	if (check1) {
		is64 = true;
		data_64 = 0x0000809a | cond << 20;
	} else if (check2) {
		data_32 = 0x0000801a | cond << 20;
	} else {
		return UT32_MAX;
	}
	return r_n_math (op, data_64, data_32, is64);
}

static ut32 cset(ArmOp *op, const char *str) {
	ut32 data = UT32_MAX;
	int k = 0;
	bool reg_64 = op->operands[0].reg_type & ARM_REG64;
	bool reg_32 = op->operands[0].reg_type & ARM_REG32;
	int cond = cond_code (str);

	check_cond (op->operands[0].type == ARM_GPR);
	// cset is csinc with the inverted condition, which al and nv don't have
	check_cond (cond >= 0 && cond < 14);
	if (reg_64) {
		k = 0xe0079f9a;
	} else if (reg_32) {
		k = 0xe0079f1a;
	} else {
		return data;
	}
	data = k | (cond ^ 1) << 20;
	data |= (op->operands[0].reg & 0x1f) << 24;
	return data;
}

// csetm is csinv with the inverted condition and both sources as xzr
static ut32 csetm(ArmOp *op, const char *str) {
	ut32 data = UT32_MAX;
	const bool reg_64 = op->operands[0].reg_type & ARM_REG64;
	const bool reg_32 = op->operands[0].reg_type & ARM_REG32;
	const int cond = cond_code (str);

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (cond >= 0 && cond < 14);
	if (reg_64) {
		data = 0xda9f0000;
	} else if (reg_32) {
		data = 0x5a9f0000;
	} else {
		return UT32_MAX;
	}
	data |= (ut32)(cond ^ 1) << 12;
	data |= 31 << 5; // rn
	data |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (data);
}

static ut32 sxt(ArmOp *op) {
	ut32 data = UT32_MAX;
	int k = 0;
	bool r64_32 = op->operands[0].reg_type & ARM_REG64 && op->operands[1].reg_type & ARM_REG32;
	bool reg_32 = op->operands[0].reg_type & ARM_REG32 && op->operands[1].reg_type & ARM_REG32;

	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);

	if (r_str_startswith (op->mnemonic, "sxtb")) {
		if (r64_32) {
			k = 0x001c4093;
		} else if (reg_32) {
			k = 0x001c0013;
		} else {
			return UT32_MAX;
		}
	} else if (r_str_startswith (op->mnemonic, "sxth")) {
		if (r64_32) {
			k = 0x003c4093;
		} else if (reg_32) {
			k = 0x003c0013;
		} else {
			return UT32_MAX;
		}
	} else if (r_str_startswith (op->mnemonic, "sxtw")) {
		if (r64_32) {
			k = 0x007c4093;
		} else {
			return UT32_MAX;
		}
	} else if (r_str_startswith (op->mnemonic, "uxtb")) {
		// ubfm wd, wn, 0, 7; uxtb and uxth only have the 32-bit form
		if (!reg_32) {
			return UT32_MAX;
		}
		k = 0x001c0053;
	} else if (r_str_startswith (op->mnemonic, "uxth")) {
		if (!reg_32) {
			return UT32_MAX;
		}
		k = 0x003c0053;
	} else {
		return data;
	}
	data = k | op->operands[0].reg << 24;
	data |= (op->operands[1].reg & 0x7) << 29;
	data |= (op->operands[1].reg & 0x18) << 13;
	return data;
}

static ut32 tb(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[0].reg_type == ARM_REG64 || op->operands[0].reg_type == ARM_REG32);
	check_cond (!strcmp (op->mnemonic, "tbz") || !strcmp (op->mnemonic, "tbnz"));
	check_cond (op->operands[1].type == ARM_CONSTANT && op->operands[1].immediate_valid);
	ut64 bit = op->operands[1].immediate;
	check_cond (bit < (op->operands[0].reg_type == ARM_REG64? 64: 32));
	ut32 imm = branch_offset (op, 2, 14);
	check_cond (imm != UT32_MAX);
	ut32 base = !strcmp (op->mnemonic, "tbnz")? 0x37000000: 0x36000000;
	return r_swap_ut32 (base | (bit >> 5) << 31 | (bit & 31) << 19 | imm << 5 | op->operands[0].reg);
}

static ut32 math(ArmOp *op, ut32 data, bool is64) {
	if (is64) {
		data |= 0x80;
	}
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);
	check_cond (op->operands[2].type == ARM_GPR);
	return data | encode3regs (op);
}

static ut32 math3src(ArmOp *op, ut32 base) {
	ut32 data = UT32_MAX;
	// smaddl, smsubl, umaddl, umsubl and their aliases take w sources and write an x register
	const size_t mlen = strlen (op->mnemonic);
	const bool longform = mlen > 0 && op->mnemonic[mlen - 1] == 'l';
	const bool is64 = op->operands[0].reg_type & ARM_REG64;
	const bool is32 = op->operands[0].reg_type & ARM_REG32;
	// the aliases mul, mneg, smull, smnegl, umull and umnegl leave out Ra, it is xzr
	const bool alias = op->operands_count == 3;
	if (alias) {
		static const char *const names[] = { "mneg", "smull", "smnegl", "umull", "umnegl", "smulh", "umulh", NULL };
		int i;
		for (i = 0; names[i] && strcmp (op->mnemonic, names[i]); i++) {
		}
		check_cond (names[i]);
	}
	check_cond (op->operands_count >= 3);
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);
	check_cond (op->operands[2].type == ARM_GPR);
	if (!alias) {
		check_cond (op->operands[3].type == ARM_GPR);
	}
	if (longform) {
		check_cond (is64);
		check_cond (op->operands[1].reg_type & ARM_REG32);
		check_cond (op->operands[2].reg_type & ARM_REG32);
		if (!alias) {
			check_cond (op->operands[3].reg_type & ARM_REG64);
		}
	} else if (is64) {
		check_cond (op->operands[1].reg_type & ARM_REG64);
		check_cond (op->operands[2].reg_type & ARM_REG64);
		if (!alias) {
			check_cond (op->operands[3].reg_type & ARM_REG64);
		}
	} else if (is32) {
		check_cond (op->operands[1].reg_type & ARM_REG32);
		check_cond (op->operands[2].reg_type & ARM_REG32);
		if (!alias) {
			check_cond (op->operands[3].reg_type & ARM_REG32);
		}
	} else {
		return data;
	}
	data = base;
	if (is64) {
		data |= 0x80000000;  // sf=1 for 64-bit (bit 31)
	}
	const ut32 ra = alias? 31: op->operands[3].reg & 0x1f;
	data |= (op->operands[2].reg & 0x1f) << 16;  // Rm at bits 20-16
	data |= ra << 10;  // Ra at bits 14-10
	data |= (op->operands[1].reg & 0x1f) << 5;   // Rn at bits 9-5
	data |= op->operands[0].reg & 0x1f;          // Rd at bits 4-0
	// Output needs to be swapped to Little Endian for correct byte stream
	return r_swap_ut32 (data);
}

static ut32 addsub(ArmOp *op, bool sub, bool setflags);

// cmp is subs with xzr or wzr as the destination
static ut32 cmp(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count >= 2 && op->operands_count < MAX_OPERANDS && op->operands[0].type == ARM_GPR);
	memmove (&op->operands[1], &op->operands[0], sizeof (Operand) * op->operands_count);
	op->operands[0].reg = 31;
	op->operands[0].reg_type &= ~ARM_SP;
	op->operands_count++;
	return addsub (op, true, true);
}

static ut32 cmn(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count >= 2 && op->operands_count < MAX_OPERANDS && op->operands[0].type == ARM_GPR);
	memmove (&op->operands[1], &op->operands[0], sizeof (Operand) * op->operands_count);
	op->operands[0].reg = 31;
	op->operands[0].reg_type &= ~ARM_SP;
	op->operands_count++;
	return addsub (op, false, true);
}

static ut32 regsluop(ArmOp *op, int k) {
	ut32 data = UT32_MAX;

	if (!(op->operands[0].type & ARM_GPR) || op->operands[1].reg_type & ARM_REG32) {
		return data;
	}
	// size (log2 of the access width) and opc come from the suffix: b, h, sb, sh, sw
	const char *sfx = op->mnemonic + 4;
	const bool w = op->operands[0].reg_type & ARM_REG32;
	int opc = (k & 0x4000)? 1: 0;
	int size;
	if (!*sfx) {
		size = w? 2: 3;
	} else if (!strcmp (sfx, "b") || !strcmp (sfx, "h")) {
		if (!w) {
			return data;
		}
		size = *sfx == 'b'? 0: 1;
	} else if (opc && (!strcmp (sfx, "sb") || !strcmp (sfx, "sh") || !strcmp (sfx, "sw"))) {
		size = sfx[1] == 'b'? 0: sfx[1] == 'h'? 1: 2;
		if (size == 2 && w) {
			return data;
		}
		opc = w? 3: 2;
	} else {
		return data;
	}
	k = size << 6 | 0x38 | opc << 14;
	if (op->operands[2].type & ARM_GPR) {
		return data;
	}

	int n = op->operands[2].immediate;
	if (n > 0xff || n < -0x100) {
		return data;
	}

	data = k | encode2regs (op);

	if (n < 0) {
		n *= -1;
		data |= (0xf & (0xf - (n - 1))) << 20;

		if (countTrailingZeros (n) > 3) {
			data |= (0x1f - ((n >> 4) - 1)) << 8;
		} else {
			data |= (0x1f - (n >> 4)) << 8;
		}
	} else {
		data |= (0xf & (n & 63)) << 20;
		if (countTrailingZeros (n) < 4) {
			data |= (n >> 4) << 8;
		} else {
			data |= (0xff & n) << 4;
		}
		data |= (n >> 8) << 8;
	}

	return data;
}

// Register Load/store ops
static ut32 reglsop(ArmOp *op, int k) {
	ut32 data = UT32_MAX;

	if (!(op->operands[0].type & ARM_GPR) || op->operands[1].reg_type & ARM_REG32) {
		return data;
	}
	if (op->operands[0].reg_type & ARM_REG32) {
		k -= 0x40;
	}
	if (op->operands[2].type & ARM_GPR) {
		if (op->operands_count > 3 && (op->operands[3].type == ARM_EXTEND || op->operands[3].type == ARM_SHIFT)) {
			return UT32_MAX; // lsop already rejected this explicit modifier; do not drop it
		}
		k += 0x00682000;
		data = k | encode2regs (op);
		data |= op->operands[2].reg << 8;
	} else {
		int n = op->operands[2].immediate;
		if (n > 0x100 || n < -0x100) {
			return UT32_MAX;
		}

		if (n == 0 || (n > 0 && countTrailingZeros (n) >= 4)) {
			k++;
		}
		data = k | encode2regs (op);

		if (n < 0) {
			n *= -1;
			data |= (0xf & (0xf - (n - 1))) << 20;
			if (countTrailingZeros (n) > 3) {
				data |= (0x1f - ((n >> 4) - 1)) << 8;
			} else {
				data |= (0x1f - (n >> 4)) << 8;
			}
		} else {
			if (op->operands[0].reg_type & ARM_REG32) {
				if (countTrailingZeros (n) < 2) {
					data |= (0xf & (n & 63)) << 20;
					data |= (n >> 4) << 8;
				} else {
					data++;
					data |= (0xff & n) << 16;
				}
				data |= (n >> 8) << 8;
			} else {
				data |= (0xf & (n & 63)) << 20;
				if (countTrailingZeros (n) < 4) {
					data |= (n >> 4) << 8;
				} else {
					data |= (0xff & n) << 15;
				}
				data |= (n >> 8) << 23;
			}
		}
	}
	return data;
}

// load/store ops
static ut32 lsop(ArmOp *op, int k, ut64 addr) {
	ut32 data = UT32_MAX;
	int op_count = op->operands_count;
	bool ldr_literal = !strcmp (op->mnemonic, "ldr") && op->operands[0].type & ARM_GPR && op->operands[1].type & ARM_CONSTANT;
	if (ldr_literal) {
		k = (op->operands[0].reg_type & ARM_REG64)? 0x00000058: 0x00000018;
	}
	if (k == 0x00000098 || ldr_literal) { // ldrsw, ldr (literal)
		if (op->operands[0].type & ARM_GPR && op->operands[1].type & ARM_CONSTANT) {
			st64 offset = op->operands[1].immediate - addr;
			check_cond (ldr_literal || op->operands[0].reg_type & ARM_REG64);
			check_cond (!(offset & 0x3));
			check_cond (-0x100000 <= offset && offset < 0x100000);
			offset >>= 2;
			data = k | (offset & 0x7f800) >> 3 | (offset & 0x7f8) << 13 | (offset & 0x7) << 29 | encode1reg (op);
			return data;
		}
		k = 0x000080b8;
	}
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);
	check_cond (op->operands[1].reg_type & ARM_REG64);
	k |= encode2regs (op);
	bool uwu = false;
	if (!strcmp (op->mnemonic, "ldrb") || !strcmp (op->mnemonic, "ldrh") || !strcmp (op->mnemonic, "strb") || !strcmp (op->mnemonic, "strh")) {
		check_cond (op->operands[0].reg_type & ARM_REG32);
	} else if (!strcmp (op->mnemonic, "ldrsw")) {
		check_cond (op->operands[0].reg_type & ARM_REG64);
		uwu = true;
	} else if (!strcmp (op->mnemonic, "str") || !strcmp (op->mnemonic, "ldr")) {
		if (op->operands[0].reg_type & ARM_REG32) {
			k = (k & 0xffffff00) | ((k & 0xff) & ~0x40);
		}
	} else { // ldrsh, ldrsb
		if (op->operands[0].reg_type & ARM_REG32) {
			k |= 0x00004000;
		}
	}
	char width = op->mnemonic[strlen (op->mnemonic) - 1];
	if (op->operands[2].type & ARM_GPR) {
		k |= 0x00482000;
		if (op->operands[3].type == ARM_EXTEND) {
			switch (op->operands[3].shift) {
			case ARM_SXTW:
				k |= 0x00800000;
			// fall through
			case ARM_UXTW:
				check_cond (op->operands[2].reg_type & ARM_REG32);
				break;
			case ARM_SXTX:
				k |= 0x00a00000;
				check_cond (op->operands[2].reg_type & ARM_REG64);
				break;
			default:
				return data;
			}
		} else if (op->operands[3].type == ARM_SHIFT) {
			check_cond (op->operands[3].shift == ARM_LSL);
			check_cond (op->operands[2].reg_type & ARM_REG64);
			k |= 0x00200000;
		}
		if (op->operands[3].type == ARM_EXTEND || op->operands[3].type == ARM_SHIFT) {
			if (width == 'b') {
				check_cond (op->operands[3].shift_amount == 0);
				if (op->operands[3].amount_present) {
					k |= 0x00100000;
				}
			} else if (width == 'h') {
				switch (op->operands[3].shift_amount) {
				case 1:
					k |= 0x00100000;
				// fall through
				case 0:
					break;
				default:
					return data;
				}
			} else {
				// scale is the log2 of the access width: ldrsw keeps its word suffix,
				// plain ldr and str use the size of the register operand
				const ut32 scale = width == 'w' || !(op->operands[0].reg_type & ARM_REG64)? 2: 3;
				if (op->operands[3].shift_amount == scale) {
					k |= 0x00100000;
				} else if (op->operands[3].shift_amount != 0) {
					return data;
				}
			}
		} else { // lsl 0 by default
			check_cond (op->operands[2].reg_type & ARM_REG64);
			k |= 0x00200000;
		}
		data = k | op->operands[2].reg << 8;
		return data;
	}
	check_cond (op_count == 2 || op->operands[2].type == ARM_CONSTANT);
	check_cond (!op->writeback || op->operands[2].preindex);
	int n = op_count == 2? 0: op->operands[2].immediate;
	if (!op->writeback && (op_count == 2 || op->operands[2].preindex)) { // unsigned offset
		check_cond (n >= 0);
		if (width == 'b') {
			check_cond (n <= 0xfff);
		} else if (width == 'h') {
			check_cond (n <= 0x1ffe && !(n & 1));
			n >>= 1;
		} else { // w
			int scale = (op->operands[0].reg_type & ARM_REG64) ? 3 : 2;
			if (uwu || scale == 2) {
				check_cond (n <= 0x3ffc && !(n & 3));
				n >>= 2;
			} else {
				check_cond (n <= 0x7ff8 && !(n & 7));
				n >>= 3;
			}
		}
		data = k | (n & 0x3f) << 18 | (n & 0xfc0) << 2 | 1;
		return data;
	}
	check_cond (-0x100 <= n && n < 0x100);
	if (op->operands[2].preindex) {
		k |= 0x00080000;
	}
	data = k | encodeImm9 (n) | 0x00040000;
	return data;
}

// SIMD and FP scalar ldr and str of b, h, s, d and q registers with an unsigned scaled
// immediate or a register offset with an optional extend and shift
static ut32 fpsop(ArmOp *op, bool load) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count >= 2 && op->operands_count <= 4);
	check_cond (op->operands[0].type == ARM_FP);
	check_cond ((op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64))
		|| (op->operands[1].type == ARM_CONSTANT && op->operands_count == 2));
	int scale; // log2 of the access size
	ut32 opc; // bits 23:22, the load bit included
	const RegType rt = op->operands[0].reg_type;
	if (rt & ARM_REG8) {
		scale = 0;
		opc = 0;
	} else if (rt & ARM_REG16) {
		scale = 1;
		opc = 0;
	} else if (rt & ARM_REG128) {
		scale = 4;
		opc = 2;
	} else if (rt & ARM_REG32) {
		scale = 2;
		opc = 0;
	} else if (rt & ARM_REG64) {
		scale = 3;
		opc = 0;
	} else {
		return data;
	}
	if (load) {
		opc |= 1;
	}
	if (load && op->operands_count == 2 && op->operands[1].type == ARM_CONSTANT) {
		// PC-relative literal; only the s, d and q registers have one
		ut32 lopc;
		if (scale == 2) {
			lopc = 0;
		} else if (scale == 3) {
			lopc = 1;
		} else if (scale == 4) {
			lopc = 2;
		} else {
			return data;
		}
		ut32 imm = branch_offset (op, 1, 19);
		check_cond (imm != UT32_MAX);
		return r_swap_ut32 (0x1c000000 | (lopc << 30) | (imm << 5) | (op->operands[0].reg & 0x1f));
	}
	if (r_str_startswith (op->mnemonic, "ldur") || r_str_startswith (op->mnemonic, "stur")) {
		// unscaled signed immediate; no post-index or writeback forms exist
		check_cond (op->operands_count == 2 || op->operands_count == 3);
		check_cond (!op->writeback);
		st64 n = 0;
		if (op->operands_count == 3) {
			check_cond (op->operands[2].type == ARM_CONSTANT && op->operands[2].preindex);
			n = (st64)op->operands[2].immediate;
			check_cond (n >= -256 && n <= 255);
		}
		ut32 uinsn = (scale == 4? 0: (ut32)scale << 30) | (opc & 3) << 22;
		uinsn |= 0x3c000000 | ((ut32)n & 0x1ff) << 12;
		uinsn |= (op->operands[1].reg & 0x1f) << 5;
		uinsn |= op->operands[0].reg & 0x1f;
		return r_swap_ut32 (uinsn);
	}
	ut32 insn = (scale == 4? 0: (ut32)scale << 30) | (opc & 3) << 22;
	if (op->operands_count == 2 || (op->operands_count == 3 && op->operands[2].type == ARM_CONSTANT)) {
		const bool post = op->operands_count == 3 && !op->operands[2].preindex;
		if (op->writeback || post) {
			// pre/post-indexed with an unscaled signed immediate
			st64 sn = op->operands_count == 2? 0: (st64)op->operands[2].immediate;
			check_cond (sn >= -256 && sn <= 255);
			insn |= 0x3c000000 | (post? 0x400: 0xc00) | ((ut32)sn & 0x1ff) << 12;
			insn |= (op->operands[1].reg & 0x1f) << 5;
			insn |= op->operands[0].reg & 0x1f;
			return r_swap_ut32 (insn);
		}
		// unsigned scaled immediate
		ut64 n = op->operands_count == 2? 0: op->operands[2].immediate;
		check_cond ((n & ((1 << scale) - 1)) == 0);
		n >>= scale;
		check_cond (n <= 0xfff);
		insn |= 0x3d000000 | (n << 10);
	} else {
		// register offset with an optional extend and shift
		check_cond (op->operands[2].type == ARM_GPR);
		ut32 option = 3; // uxtx
		bool shifted = false;
		if (op->operands_count == 4) {
			if (op->operands[3].type == ARM_EXTEND) {
				switch (op->operands[3].shift) {
				case ARM_UXTW:
					option = 2;
					break;
				case ARM_LSL:
					option = 3;
					break;
				case ARM_SXTW:
					option = 6;
					break;
				case ARM_SXTX:
					option = 7;
					break;
				default:
					return data;
				}
			} else {
				check_cond (op->operands[3].type == ARM_SHIFT && op->operands[3].shift == ARM_LSL);
				option = 3;
			}
			check_cond (op->operands[3].shift_amount == 0 || op->operands[3].shift_amount == (ut32)scale);
			shifted = op->operands[3].shift_amount != 0;
			if (option == 2 || option == 6) {
				check_cond (op->operands[2].reg_type & ARM_REG32);
			} else {
				check_cond (op->operands[2].reg_type & ARM_REG64);
			}
		} else {
			check_cond (op->operands[2].reg_type & ARM_REG64);
		}
		insn |= 0x3c200800 | (op->operands[2].reg & 0x1f) << 16 | option << 13 | (shifted? 1 << 12: 0);
	}
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// stlur and ldlur with an optional b or h suffix and an unscaled signed immediate
static ut32 lur(ArmOp *op, bool load) {
	ut32 data = UT32_MAX;
	check_cond (!op->writeback);
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	ut32 size, opc;
	const size_t base = r_str_startswith (op->mnemonic, "ldapur")? 6: 5;
	const size_t len = strlen (op->mnemonic);
	check_cond (len >= base && len <= base + 2);
	if (len == base) {
		size = (op->operands[0].reg_type & ARM_REG64)? 3: 2;
		opc = load? 1: 0;
	} else if (len == base + 1 && op->mnemonic[base] == 'b') {
		check_cond (op->operands[0].reg_type & ARM_REG32);
		size = 0;
		opc = load? 1: 0;
	} else if (len == base + 1 && op->mnemonic[base] == 'h') {
		check_cond (op->operands[0].reg_type & ARM_REG32);
		size = 1;
		opc = load? 1: 0;
	} else if (load && base == 6 && len == base + 2 && op->mnemonic[base] == 's') {
		// sign-extending ldapursb, ldapursh and ldapursw
		const bool to64 = op->operands[0].reg_type & ARM_REG64;
		switch (op->mnemonic[base + 1]) {
		case 'b': size = 0; opc = to64? 2: 3; break;
		case 'h': size = 1; opc = to64? 2: 3; break;
		case 'w': check_cond (to64); size = 2; opc = 2; break;
		default: return data;
		}
	} else {
		return data;
	}
	ut32 insn = 0x19000000 | size << 30 | opc << 22;
	st64 imm = 0;
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_CONSTANT);
		imm = (st64)op->operands[2].immediate;
		check_cond (imm >= -256 && imm <= 255);
	}
	insn |= ((ut32)imm & 0x1ff) << 12;
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// ldapr, ldaprb and ldaprh: load-acquire RCpc register with no offset
static ut32 ldapr_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (!op->writeback);
	check_cond (op->operands_count == 2);
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	ut32 size;
	if (!strcmp (op->mnemonic, "ldaprb")) {
		check_cond (op->operands[0].reg_type & ARM_REG32);
		size = 0;
	} else if (!strcmp (op->mnemonic, "ldaprh")) {
		check_cond (op->operands[0].reg_type & ARM_REG32);
		size = 1;
	} else {
		check_cond (!strcmp (op->mnemonic, "ldapr"));
		size = (op->operands[0].reg_type & ARM_REG64)? 3: 2;
	}
	ut32 insn = 0x38bfc000 | size << 30;
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// prfm with a prefetch operation name or immediate and an unsigned scaled immediate
// or a register offset with an optional extend and shift
static ut32 prfm(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2 || op->operands_count == 3 || op->operands_count == 4);
	ut32 prfop;
	if (op->operands[0].type == ARM_MEM_OPT) {
		prfop = op->operands[0].mem_option;
	} else if (op->operands[0].type == ARM_CONSTANT) {
		check_cond (op->operands[0].immediate <= 31);
		prfop = op->operands[0].immediate;
	} else {
		return data;
	}
	if (op->operands_count == 2 && op->operands[1].type == ARM_CONSTANT) {
		// PC-relative literal
		ut32 imm = branch_offset (op, 1, 19);
		check_cond (imm != UT32_MAX);
		return r_swap_ut32 (0xd8000000 | imm << 5 | prfop);
	}
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	ut32 insn;
	if (op->operands_count == 2 || op->operands[2].type == ARM_CONSTANT) {
		// immediate offset: prfm is the unsigned scaled form, prfum the unscaled one;
		// neither has pre- or post-index variants
		check_cond (!op->writeback);
		bool unscaled = !strcmp (op->mnemonic, "prfum");
		st64 n = 0;
		if (op->operands_count == 3) {
			check_cond (op->operands[2].preindex);
			n = (st64)op->operands[2].immediate;
		}
		if (unscaled) {
			check_cond (n >= -256 && n <= 255);
			insn = 0xf8800000 | ((n & 0x1ff) << 12);
		} else {
			check_cond ((n & 7) == 0 && n >= 0);
			n >>= 3;
			check_cond (n <= 0xfff);
			insn = 0xf9800000 | (n << 10);
		}
	} else {
		// register offset with an optional extend and shift
		check_cond (op->operands_count == 3 || op->operands_count == 4);
		check_cond (!strcmp (op->mnemonic, "prfm"));
		check_cond (op->operands[2].type == ARM_GPR);
		ut32 option = 3; // uxtx
		bool shifted = false;
		if (op->operands_count == 4) {
			check_cond (op->operands[3].type == ARM_EXTEND ||
				(op->operands[3].type == ARM_SHIFT && op->operands[3].shift == ARM_LSL));
			switch (op->operands[3].shift) {
			case ARM_UXTW:
				option = 2;
				break;
			case ARM_LSL:
				option = 3;
				break;
			case ARM_SXTW:
				option = 6;
				break;
			case ARM_SXTX:
				option = 7;
				break;
			default:
				return data;
			}
			check_cond (op->operands[3].shift_amount == 0 || op->operands[3].shift_amount == 3);
			shifted = op->operands[3].shift_amount != 0;
			if (option == 2 || option == 6) {
				check_cond (op->operands[2].reg_type & ARM_REG32);
			} else {
				check_cond (op->operands[2].reg_type & ARM_REG64);
			}
		} else {
			check_cond (op->operands[2].reg_type & ARM_REG64);
		}
		insn = 0xf8a00800 | (op->operands[2].reg & 0x1f) << 16 | option << 13 | (shifted? 1 << 12: 0);
	}
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= prfop;
	return r_swap_ut32 (insn);
}

// ldtr/ldtrh/ldtrb/ldtrsw/ldtrsh/ldtrsb and sttr/sttrh/sttrb: unprivileged
// unscaled load/store, [xn{, #simm9}]
static ut32 ldtr_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct { const char *name; int sz; int opc; bool is64; } forms[] = {
		{ "sttrb", 0, 0, false }, { "ldtrb", 0, 1, false }, { "ldtrsb", 0, 2, true }, { "ldtrsb", 0, 3, false },
		{ "sttrh", 1, 0, false }, { "ldtrh", 1, 1, false }, { "ldtrsh", 1, 2, true }, { "ldtrsh", 1, 3, false },
		{ "sttr", 2, 0, false }, { "ldtr", 2, 1, false }, { "ldtrsw", 2, 2, true },
		{ "sttr", 3, 0, true }, { "ldtr", 3, 1, true },
		{ NULL, 0, 0, false }
	};
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	bool is64 = op->operands[0].reg_type & ARM_REG64;
	int i;
	for (i = 0; forms[i].name && (strcmp (op->mnemonic, forms[i].name) || forms[i].is64 != is64); i++) {
	}
	check_cond (forms[i].name);
	// plain and sign-extending-to-32 loads may not overwrite their own base register
	if ((forms[i].opc == 1 || forms[i].opc == 3) && op->operands[0].reg == op->operands[1].reg && op->operands[1].reg != 31) {
		return UT32_MAX;
	}
	st64 imm = 0;
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_CONSTANT);
		check_cond (op->operands[2].preindex);
		check_cond (!op->writeback);
		imm = (st64)op->operands[2].immediate;
	}
	check_cond (imm >= -256 && imm <= 255);
	ut32 insn = 0x38000800 | ((ut32)forms[i].sz << 30) | ((ut32)forms[i].opc << 22) | (((ut32)imm & 0x1ff) << 12);
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// MOPS (FEAT_MOPS): cpyfp/cpyfm/cpyfe/cpyp/cpym/cpye [xd]!, [xs]!, xn! and
// setp/setm/sete/setgp/setgm/setge [xd]!, xn!, xm
static ut32 mops_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct { const char *name; int bit26; int opcode; } fams[] = {
		{ "cpyfp", 0, 0 }, { "cpyfm", 0, 1 }, { "cpyfe", 0, 2 },
		{ "cpyp", 1, 0 }, { "cpym", 1, 1 }, { "cpye", 1, 2 },
		{ "setp", 0, 0 }, { "setm", 0, 1 }, { "sete", 0, 2 },
		{ "setgp", 1, 0 }, { "setgm", 1, 1 }, { "setge", 1, 2 },
		{ NULL, 0, 0 }
	};
	static const struct { const char *sfx; int op1; int op2; } csfx[] = {
		{ "", 0, 0 }, { "wn", 0, 1 }, { "rn", 0, 2 }, { "n", 0, 3 },
		{ "wt", 1, 0 }, { "wtwn", 1, 1 }, { "wtrn", 1, 2 }, { "wtn", 1, 3 },
		{ "rt", 2, 0 }, { "rtwn", 2, 1 }, { "rtrn", 2, 2 }, { "rtn", 2, 3 },
		{ "t", 3, 0 }, { "twn", 3, 1 }, { "trn", 3, 2 }, { "tn", 3, 3 },
		{ NULL, 0, 0 }
	};
	static const struct { const char *sfx; int op1; int op2; } ssfx[] = {
		{ "", 0, 0 }, { "t", 1, 0 }, { "n", 0, 1 }, { "tn", 1, 1 },
		{ NULL, 0, 0 }
	};
	bool isset = r_str_startswith (op->mnemonic, "set");
	int i, j;
	for (i = 0; fams[i].name && !r_str_startswith (op->mnemonic, fams[i].name); i++) {
	}
	check_cond (fams[i].name);
	if (isset != (fams[i].name[0] == 's')) {
		return UT32_MAX;
	}
	const char *sfx = op->mnemonic + strlen (fams[i].name);
	if (isset) {
		for (j = 0; ssfx[j].sfx && strcmp (sfx, ssfx[j].sfx); j++) {
		}
	} else {
		for (j = 0; csfx[j].sfx && strcmp (sfx, csfx[j].sfx); j++) {
		}
	}
	const int op1 = isset? ssfx[j].op1: csfx[j].op1;
	const int op2 = isset? ssfx[j].op2: csfx[j].op2;
	check_cond (isset? ssfx[j].sfx: csfx[j].sfx);
	check_cond (op->writeback);
	check_cond (op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG64));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	check_cond (op->operands[2].type == ARM_GPR && (op->operands[2].reg_type & ARM_REG64));
	// GPR64common destinations do not include sp or zr
	check_cond (op->operands[0].reg < 31);
	if (!isset) {
		check_cond (op->operands[1].reg < 31);
		// Xd, Xs and Xn must be pairwise distinct
		check_cond (op->operands[0].reg != op->operands[1].reg &&
			op->operands[0].reg != op->operands[2].reg &&
			op->operands[1].reg != op->operands[2].reg);
		ut32 insn = 0x19000400 | ((ut32)fams[i].bit26 << 26) | ((ut32)fams[i].opcode << 22);
		insn |= (op->operands[1].reg & 0x1f) << 16; // Rs
		insn |= (op2 << 14) | (op1 << 12);
		insn |= (op->operands[2].reg & 0x1f) << 5; // Rn
		insn |= op->operands[0].reg & 0x1f; // Rd
		return r_swap_ut32 (insn);
	}
	// Xd, Xn and Xm must be pairwise distinct
	check_cond (op->operands[0].reg != op->operands[1].reg &&
		op->operands[0].reg != op->operands[2].reg &&
		op->operands[1].reg != op->operands[2].reg);
	ut32 insn = 0x19c00400 | ((ut32)fams[i].bit26 << 26) | ((ut32)fams[i].opcode << 14);
	insn |= (op->operands[2].reg & 0x1f) << 16; // Rm
	insn |= (op2 << 13) | (op1 << 12);
	insn |= (op->operands[1].reg & 0x1f) << 5; // Rn
	insn |= op->operands[0].reg & 0x1f; // Rd
	return r_swap_ut32 (insn);
}

// swp family (LSE atomics): swp[a][l][b|h] ws/rs, wt/rt, [xn]
static ut32 swp_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct { const char *name; int acq; int rel; int sz; } forms[] = {
		{ "swp", 0, 0, -1 }, { "swpa", 1, 0, -1 }, { "swpl", 0, 1, -1 }, { "swpal", 1, 1, -1 },
		{ "swpb", 0, 0, 0 }, { "swpab", 1, 0, 0 }, { "swplb", 0, 1, 0 }, { "swpalb", 1, 1, 0 },
		{ "swph", 0, 0, 1 }, { "swpah", 1, 0, 1 }, { "swplh", 0, 1, 1 }, { "swpalh", 1, 1, 1 },
		{ NULL, 0, 0, 0 }
	};
	int i;
	for (i = 0; forms[i].name && strcmp (op->mnemonic, forms[i].name); i++) {
	}
	check_cond (forms[i].name);
	check_cond (op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR);
	check_cond (op->operands[2].type == ARM_GPR && (op->operands[2].reg_type & ARM_REG64));
	int sz = forms[i].sz;
	if (sz == -1) {
		// plain swp: size from the data registers
		check_cond ((op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) &&
			(op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) == (op->operands[1].reg_type & (ARM_REG32 | ARM_REG64)));
		sz = (op->operands[0].reg_type & ARM_REG64)? 3: 2;
	} else {
		check_cond ((op->operands[0].reg_type & ARM_REG32) && (op->operands[1].reg_type & ARM_REG32));
	}
	ut32 insn = 0x38208000 | ((ut32)sz << 30) | ((ut32)forms[i].acq << 23) | ((ut32)forms[i].rel << 22);
	insn |= (op->operands[0].reg & 0x1f) << 16; // Rs
	insn |= (op->operands[2].reg & 0x1f) << 5; // Rn
	insn |= op->operands[1].reg & 0x1f; // Rt
	return r_swap_ut32 (insn);
}

// LSE atomic memory operations: ld<op>[a][l][b|h] rs, rt, [xn] and the
// st<op>[l][b|h] rs, [xn] store aliases (ld<op> with Rt = xzr, no acquire)
static ut32 lse_atomic_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (!op->writeback);
	static const char *opnames[] = { "add", "clr", "eor", "set", "smax", "smin", "umax", "umin" };
	const bool store = r_str_startswith (op->mnemonic, "st");
	const char *base = op->mnemonic + 2;
	size_t len = strlen (base);
	int sz = -1; // -1: plain, size from the data registers
	if (len > 0 && base[len - 1] == 'b') {
		sz = 0;
		len--;
	} else if (len > 0 && base[len - 1] == 'h') {
		sz = 1;
		len--;
	}
	ut32 acq = 0, rel = 0;
	if (len >= 2 && base[len - 2] == 'a' && base[len - 1] == 'l') {
		acq = 1;
		rel = 1;
		len -= 2;
	} else if (len >= 1 && base[len - 1] == 'l') {
		rel = 1;
		len--;
	} else if (len >= 1 && base[len - 1] == 'a') {
		acq = 1;
		len--;
	}
	ut32 opc;
	for (opc = 0; opc < 8; opc++) {
		if (strlen (opnames[opc]) == len && !strncmp (base, opnames[opc], len)) {
			break;
		}
	}
	check_cond (opc < 8);
	// the st<op> aliases exist only without acquire semantics
	check_cond (!store || !acq);
	ut32 rs, rt, rn;
	if (store) {
		check_cond (op->operands_count == 2);
		check_cond (op->operands[0].type == ARM_GPR);
		check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
		rs = op->operands[0].reg;
		rt = 31;
		rn = op->operands[1].reg;
	} else {
		check_cond (op->operands_count == 3);
		check_cond (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR);
		check_cond (op->operands[2].type == ARM_GPR && (op->operands[2].reg_type & ARM_REG64));
		check_cond ((op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) &&
			(op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) == (op->operands[1].reg_type & (ARM_REG32 | ARM_REG64)));
		rs = op->operands[0].reg;
		rt = op->operands[1].reg;
		rn = op->operands[2].reg;
	}
	if (sz == -1) {
		sz = (op->operands[0].reg_type & ARM_REG64)? 3: 2;
	} else {
		check_cond (op->operands[0].reg_type & ARM_REG32);
	}
	ut32 insn = 0x38200000 | ((ut32)sz << 30) | (acq << 23) | (rel << 22) | (opc << 12);
	insn |= (rs & 0x1f) << 16;
	insn |= (rn & 0x1f) << 5;
	insn |= rt & 0x1f;
	return r_swap_ut32 (insn);
}

// LSE compare-and-swap pair: casp[a][l] rs, rs+1, rt, rt+1, [xn]
static ut32 casp_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (!op->writeback);
	check_cond (op->operands_count == 5);
	int i;
	for (i = 0; i < 4; i++) {
		check_cond (op->operands[i].type == ARM_GPR);
	}
	check_cond (op->operands[4].type == ARM_GPR && (op->operands[4].reg_type & ARM_REG64));
	ut32 acq = 0, rel = 0;
	const char *base = op->mnemonic + 4; // skip casp
	if (!strcmp (base, "al")) {
		acq = 1;
		rel = 1;
	} else if (!strcmp (base, "a")) {
		acq = 1;
	} else if (!strcmp (base, "l")) {
		rel = 1;
	} else {
		check_cond (!base[0]);
	}
	const bool is64 = op->operands[0].reg_type & ARM_REG64;
	for (i = 1; i < 4; i++) {
		check_cond (!!(op->operands[i].reg_type & ARM_REG64) == is64);
	}
	// both pairs must start at an even register and hold consecutive registers
	check_cond (!(op->operands[0].reg & 1) && !(op->operands[2].reg & 1));
	check_cond (op->operands[1].reg == ((op->operands[0].reg + 1) & 0x1f));
	check_cond (op->operands[3].reg == ((op->operands[2].reg + 1) & 0x1f));
	ut32 insn = 0x08207c00 | ((ut32)is64 << 30) | (acq << 22) | (rel << 15);
	insn |= (op->operands[0].reg & 0x1f) << 16; // Rs
	insn |= (op->operands[4].reg & 0x1f) << 5; // Rn
	insn |= op->operands[2].reg & 0x1f; // Rt
	return r_swap_ut32 (insn);
}

// LSE compare-and-swap: cas[a][l][b|h] rs, rt, [xn]
static ut32 cas_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (!op->writeback);
	check_cond (op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && op->operands[1].type == ARM_GPR);
	check_cond (op->operands[2].type == ARM_GPR && (op->operands[2].reg_type & ARM_REG64));
	const char *base = op->mnemonic + 3; // skip cas
	size_t len = strlen (base);
	int sz = -1;
	if (len > 0 && base[len - 1] == 'b') {
		sz = 0;
		len--;
	} else if (len > 0 && base[len - 1] == 'h') {
		sz = 1;
		len--;
	}
	ut32 acq = 0, rel = 0;
	if (len == 2 && base[0] == 'a' && base[1] == 'l') {
		acq = 1;
		rel = 1;
		len = 0;
	} else if (len == 1 && base[0] == 'a') {
		acq = 1;
		len = 0;
	} else if (len == 1 && base[0] == 'l') {
		rel = 1;
		len = 0;
	}
	check_cond (len == 0);
	check_cond ((op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) &&
		(op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)) == (op->operands[1].reg_type & (ARM_REG32 | ARM_REG64)));
	if (sz == -1) {
		sz = (op->operands[0].reg_type & ARM_REG64)? 3: 2;
	} else {
		check_cond (op->operands[0].reg_type & ARM_REG32);
		check_cond (op->operands[1].reg_type & ARM_REG32);
	}
	ut32 insn = 0x08a07c00 | ((ut32)sz << 30) | (acq << 22);
	insn |= (op->operands[0].reg & 0x1f) << 16; // Rs
	insn |= rel << 15;
	insn |= (op->operands[2].reg & 0x1f) << 5; // Rn
	insn |= op->operands[1].reg & 0x1f; // Rt
	return r_swap_ut32 (insn);
}

// fcvt[anpzm][su] wd/xd, hn/sn/dn, optionally with #fbits: convert float to integer.
// Only the zero-rounding fcvtzs/fcvtzu forms take the fixed-point #fbits operand.
static ut32 fcvtint_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct { const char *name; int rmode; int opc; } forms[] = {
		{ "fcvtns", 0, 0 }, { "fcvtnu", 0, 1 }, { "fcvtps", 1, 0 }, { "fcvtpu", 1, 1 },
		{ "fcvtms", 2, 0 }, { "fcvtmu", 2, 1 }, { "fcvtzs", 3, 0 }, { "fcvtzu", 3, 1 },
		{ "fcvtas", 0, 4 }, { "fcvtau", 0, 5 }, { NULL, 0, 0 }
	};
	int i;
	for (i = 0; forms[i].name && strcmp (op->mnemonic, forms[i].name); i++) {
	}
	check_cond (forms[i].name);
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & (ARM_REG32 | ARM_REG64)));
	check_cond (op->operands[1].type == ARM_FP);
	int sf = (op->operands[0].reg_type & ARM_REG64)? 1: 0;
	int ftype = (op->operands[1].reg_type & ARM_REG32)? 0: (op->operands[1].reg_type & ARM_REG64)? 1: (op->operands[1].reg_type & ARM_REG16)? 3: -1;
	check_cond (ftype >= 0);
	ut32 insn = 0x1e000000 | ((ut32)sf << 31) | ((ut32)ftype << 22) | ((ut32)forms[i].rmode << 19) | ((ut32)forms[i].opc << 16);
	if (op->operands_count == 3) {
		// fixed-point form: scale = 64 - fbits
		check_cond (forms[i].rmode == 3);
		check_cond (op->operands[2].type == ARM_CONSTANT);
		st64 fbits = (st64)op->operands[2].immediate;
		check_cond (fbits >= 1 && fbits <= (sf? 64: 32));
		insn |= (ut32)(64 - fbits) << 10;
	} else {
		insn |= 1 << 21;
	}
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// ext vd.8b/.16b, vn, vm, #index: SIMD bitwise extract
static ut32 ext_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 4);
	int i;
	for (i = 0; i < 3; i++) {
		check_cond (op->operands[i].type == ARM_FP && (op->operands[i].reg_type & ARM_SIMD));
		check_cond (!(op->operands[i].sp_val & 0xC000)); // not an element or index form
		check_cond ((op->operands[i].sp_val & 3) == 0); // byte elements only
		check_cond (op->operands[i].sp_val == op->operands[0].sp_val);
	}
	check_cond (op->operands[3].type == ARM_CONSTANT);
	ut32 q = (op->operands[0].sp_val >> 3) & 1;
	st64 imm = (st64)op->operands[3].immediate;
	check_cond (imm >= 0 && imm < (q? 16: 8));
	ut32 insn = 0x2e000000 | (q << 30) | ((ut32)imm << 11);
	insn |= (op->operands[2].reg & 0x1f) << 16;
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// scvtf and ucvtf fd, wn/xn, #fbits: scalar convert to fixed-point from integer
static ut32 fcvtfix_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_FP && (op->operands[0].reg_type & (ARM_REG16 | ARM_REG32 | ARM_REG64)));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & (ARM_REG32 | ARM_REG64)));
	int sf = (op->operands[1].reg_type & ARM_REG64)? 1: 0;
	int ftype = (op->operands[0].reg_type & ARM_REG64)? 1: (op->operands[0].reg_type & ARM_REG16)? 3: 0;
	int u = op->mnemonic[0] == 'u'? 1: 0;
	ut32 insn;
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_CONSTANT);
		st64 fbits = (st64)op->operands[2].immediate;
		check_cond (fbits >= 1 && fbits <= (sf? 64: 32));
		ut32 scale = 64 - fbits;
		insn = 0x1e020000 | ((ut32)sf << 31) | ((ut32)ftype << 22) | ((ut32)u << 16);
		insn |= scale << 10;
	} else {
		insn = 0x1e200000 | ((ut32)sf << 31) | ((ut32)ftype << 22) | ((ut32)(2 + u) << 16);
	}
	insn |= (op->operands[1].reg & 0x1f) << 5 | (op->operands[0].reg & 0x1f);
	return r_swap_ut32 (insn);
}

// stgp xt1, xt2, [xn{, #imm}], [xn, #imm]! or [xn], #imm: store allocation tag and pair
static ut32 stgp(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 3 || op->operands_count == 4);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG64));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	check_cond (op->operands[2].type == ARM_GPR && (op->operands[2].reg_type & ARM_REG64));
	ut32 insn = 0x68000000;
	st64 imm = 0;
	bool post = false;
	if (op->operands_count == 4) {
		check_cond (op->operands[3].type == ARM_CONSTANT);
		imm = (st64)op->operands[3].immediate;
		post = !op->operands[3].preindex;
	}
	check_cond (!post || !op->writeback);
	check_cond (imm % 16 == 0);
	imm /= 16;
	check_cond (imm >= -64 && imm <= 63);
	insn |= post? 0x00800000: op->writeback? 0x01800000: 0x01000000;
	insn |= ((ut32)imm & 0x7f) << 15;
	insn |= (op->operands[1].reg & 0x1f) << 10;
	insn |= (op->operands[2].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// stxp, stlxp, ldxp and ldaxp: exclusive and acquire/release load/store pair
static ut32 exclp(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct {
		const char *name;
		ut32 code;
		bool status; // stxp and stlxp have a status register first
	} forms[] = {
		{ "stxp", 0xc8200000, true },
		{ "stlxp", 0xc8208000, true },
		{ "ldxp", 0xc87f0000, false },
		{ "ldaxp", 0xc87f8000, false },
		{ NULL, 0, false }
	};
	int i;
	for (i = 0; forms[i].name && strcmp (op->mnemonic, forms[i].name); i++) {
	}
	check_cond (forms[i].name);
	const int base = forms[i].status? 3: 2;
	check_cond (op->operands_count == base + 1);
	check_cond (op->operands[base - 2].type == ARM_GPR && op->operands[base - 2].type == op->operands[base - 1].type);
	check_cond (op->operands[base - 2].reg_type == op->operands[base - 1].reg_type);
	check_cond (op->operands[base].type == ARM_GPR && (op->operands[base].reg_type & ARM_REG64));
	ut32 code = forms[i].code;
	if (op->operands[base - 2].reg_type & ARM_REG32) {
		code -= 0x40000000;
	} else {
		check_cond (op->operands[base - 2].reg_type & ARM_REG64);
	}
	if (forms[i].status) {
		check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG32));
		code |= (op->operands[0].reg & 0x1f) << 16;
	}
	code |= (op->operands[base - 1].reg & 0x1f) << 10;
	code |= (op->operands[base].reg & 0x1f) << 5;
	code |= op->operands[base - 2].reg & 0x1f;
	return r_swap_ut32 (code);
}

// Load/store exclusive and acquire/release: ldxr, ldaxr, ldar, stxr, stlxr, stlr with an optional b or h suffix
static ut32 excl(ArmOp *op) {
	ut32 data = UT32_MAX;
	static const struct {
		const char *name;
		ut32 code;
		bool status; // stxr and stlxr have a status register first
	} forms[] = {
		{ "ldxr", 0x085f7c00, false },
		{ "ldaxr", 0x085ffc00, false },
		{ "ldar", 0x08dffc00, false },
		{ "stxr", 0x08007c00, true },
		{ "stlxr", 0x0800fc00, true },
		{ "stlr", 0x089ffc00, false },
		{ NULL, 0, false }
	};
	const char *m = op->mnemonic;
	const size_t len = strlen (m);
	char sfx = 0;
	int i;
	for (i = 0; forms[i].name; i++) {
		const size_t n = strlen (forms[i].name);
		if (!strncmp (m, forms[i].name, n)) {
			if (len == n) {
				break;
			}
			if (len == n + 1 && (m[n] == 'b' || m[n] == 'h')) {
				sfx = m[n];
				break;
			}
		}
	}
	if (!forms[i].name) {
		return UT32_MAX;
	}
	const int base = forms[i].status? 2: 1;
	check_cond (op->operands_count == base + 1);
	check_cond (op->operands[base - 1].type == ARM_GPR);
	check_cond (op->operands[base].type == ARM_GPR);
	check_cond (op->operands[base].reg_type & ARM_REG64);
	ut32 code = forms[i].code;
	const ut32 rt = op->operands[base - 1].reg & 0x1f;
	if (sfx) {
		check_cond (op->operands[base - 1].reg_type & ARM_REG32);
		code |= sfx == 'h'? 0x40000000: 0;
	} else if (op->operands[base - 1].reg_type & ARM_REG64) {
		code |= 0xc0000000;
	} else {
		check_cond (op->operands[base - 1].reg_type & ARM_REG32);
		code |= 0x80000000;
	}
	if (forms[i].status) {
		check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG32));
		code |= (op->operands[0].reg & 0x1f) << 16;
	}
	code |= (op->operands[base].reg & 0x1f) << 5;
	code |= rt;
	return r_swap_ut32 (code);
}

static ut32 branch(ArmOp *op, int k) {
	ut32 data = UT32_MAX;
	if (k == 0x14 || k == 0x94) {
		ut32 imm = branch_offset (op, 0, 26);
		check_cond (imm != UT32_MAX);
		return r_swap_ut32 ((ut32)k << 24 | imm);
	}
	check_cond (op->operands_count == 1);
	check_cond (op->operands[0].type == ARM_GPR && op->operands[0].reg_type == ARM_REG64);
	check_cond (op->operands[0].reg < 31);
	return k | r_swap_ut32 (op->operands[0].reg << 5);
}

static ut32 bdot(ArmOp *op, int k) {
	ut32 data = UT32_MAX;
	ut32 imm = branch_offset (op, 0, 19);
	check_cond (imm != UT32_MAX);
	return k | r_swap_ut32 (imm << 5);
}

static ut32 mem_barrier(ArmOp *op, ut64 addr, int k) {
	ut32 data = UT32_MAX;
	data = k;
	if (r_str_startswith (op->mnemonic, "isb")) {
		if (op->operands[0].mem_option == 15 || op->operands[0].type == ARM_NOTYPE) {
			return data;
		} else {
			return UT32_MAX;
		}
	}
	if (op->operands[0].type == ARM_MEM_OPT) {
		data |= op->operands[0].mem_option << 16;
	} else if (op->operands_count == 1 && op->operands[0].type == ARM_CONSTANT) {
		data |= (op->operands[0].immediate << 16);
	}
	return data;
}

#include "armass64_const.h"

static ut32 msr(ArmOp *op, int w) {
	ut32 data = UT32_MAX;
	ut32 seq_data = UT32_MAX;
	int is_immediate = 0;
	int i;
	ut32 r, b;
	/* handle swapped args */
	if (w) {
		if (op->operands[0].type != ARM_GPR || !(op->operands[0].reg_type & ARM_REG64)) {
			return data;
		}
		if (op->operands[1].reg_type != (ARM_REG64 | ARM_SP)) {
			if (op->operands[1].type == ARM_CONSTANT) {
				for (i = 0; msr_const[i].name; i++) {
					if (op->operands[1].immediate == msr_const[i].val) {
						op->operands[1].sp_val = msr_const[i].val;
						op->operands[1].reg = op->operands[1].immediate;
						break;
					}
				}
			} else {
				return data;
			}
		}
		r = op->operands[0].reg;
		b = op->operands[1].sp_val;
	} else {
		if (op->operands[0].reg_type != (ARM_REG64 | ARM_SP)) {
			if (op->operands[0].type == ARM_CONSTANT) {
				for (i = 0; msr_const[i].name; i++) {
					if (op->operands[0].immediate == msr_const[i].val) {
						op->operands[0].sp_val = msr_const[i].val;
						op->operands[0].reg = op->operands[0].immediate;
						break;
					}
				}
			} else {
				return data;
			}
		}
		r = op->operands[1].reg;
		if (op->operands[1].sp_val == 0xfffe) {
			is_immediate = 1;
			r = op->operands[1].immediate;
		} else if (op->operands[1].type != ARM_GPR || !(op->operands[1].reg_type & ARM_REG64)) {
			return data;
		}
		b = op->operands[0].sp_val;
	}
	data = 0x00000000;

	if (is_immediate) {
		// only msr has immediate mode
		data = 0xd500401f;
		if (b == 0xc210) { // op0 is SPSel
			b = 0x05; // set to immediate mode encoding
		}

		data |= (b & 0xf0) << 12; // op1
		data |= (b & 0x0f) << 5; // op2
		data |= (r & 0xf) << 8; // CRm(#imm)

	} else {
		if (w) {
			/* mrs */
			data |= 0xd5200000;
		} else {
			data |= 0xd5000000;
		}
		data |= b << 5;
		data |= r;
	}
	seq_data = 0x00000000;
	seq_data |= (data & 0xff) << 8 * 3;
	seq_data |= (data & 0xff00) << 8 * 1;
	seq_data |= (data & 0xff0000) >> 8 * 1;
	seq_data |= (data & 0xff000000) >> 8 * 3;
	/*
	if (op->operands[1].reg_type == ARM_REG64) {
			data |= op->operands[1].reg << 24;
		}
	*/
	return seq_data;
}

static ut32 logical(ArmOp *op, bool invert, LogicalOp opc) {
	ut32 data = UT32_MAX;
	RegType reg_type = op->operands[0].reg_type;

	OpType op2_type = op->operands[2].type;
	if (op2_type == ARM_CONSTANT) {
		// and/orr/eor immediate accept sp as the destination, never as the source;
		// for ands register 31 is xzr (the tst alias), so sp is rejected
		if (opc == ARM_ANDS && (reg_type & ARM_SP)) {
			return data;
		}
		reg_type &= ~ARM_SP;
		if ((op->operands[1].reg_type & ARM_SP) || reg_type != op->operands[1].reg_type) {
			return data;
		}
		if (invert) {
			/* there aren't inverted immediates in arm64 */
			return UT32_MAX;
		}
		if (reg_type & ARM_REG64) {
			data = 0x92000000;
		} else if (reg_type & ARM_REG32) {
			data = 0x12000000;
		} else {
			return UT32_MAX;
		}

		bool is64bit = reg_type & ARM_REG64;

		data |= op->operands[0].reg;
		data |= op->operands[1].reg << 5;
		data |= (opc & 3) << 29;

		ut64 imm_orig = op->operands[2].immediate;
		if (!is64bit) {
			imm_orig &= 0xffffffff;
		}
		ut32 imm = encodeBitMasksWithSize (invert? ~imm_orig: imm_orig, is64bit? 64: 32);
		if (imm == UT32_MAX) {
			return UT32_MAX;
		}
		data |= (imm & 0x1fff) << 10;
	} else if (op2_type == ARM_GPR) {
		// the shifted-register forms read xzr/wzr for register 31; sp is not a
		// valid operand, and all three registers must have the same width
		if ((op->operands[0].reg_type | op->operands[1].reg_type | op->operands[2].reg_type) & ARM_SP) {
			return data;
		}
		if (reg_type != op->operands[1].reg_type || reg_type != op->operands[2].reg_type) {
			return data;
		}
		if (reg_type & ARM_REG64) {
			data = 0x8a000000;
		} else if (reg_type & ARM_REG32) {
			data = 0x0a000000;
		} else {
			return UT32_MAX;
		}

		data |= op->operands[0].reg;
		data |= op->operands[1].reg << 5;
		data |= op->operands[2].reg << 16;
		data |= (opc & 3) << 29;

		if (op->operands_count == 4) {
			Operand shift_op = op->operands[3];
			if (shift_op.type == ARM_SHIFT) {
				data |= (shift_op.shift_amount & 0x3f) << 10;
				data |= (shift_op.shift & 0x3) << 22;
			}
		}

		if (invert) {
			data |= 1 << 21;
		}
	} else {
		return UT32_MAX;
	}

	return r_read_be32 (&data);
}

static ut32 adrp(ArmOp *op, ut64 addr) {
	ut32 data = 0x90000000;
	if (op->operands[0].type != ARM_GPR) {
		R_LOG_ERROR ("Invalid syntax for adrp, use: adrp x0, addr");
		return UT32_MAX;
	}
	if (op->operands[1].type != ARM_CONSTANT) {
		R_LOG_ERROR ("Invalid syntax for adrp, use: adrp x0, addr");
		return UT32_MAX;
	}
#if 0
	data |= encode1reg (op);
	// XXX what about negative values?
	ut64 imm = op->operands[1].immediate;
	if (imm > addr) {
		imm -= addr;
	}
	ut64 at = imm / 4096;
#if 0
	31   30 29   28 ... 24   23..5  4..0
	---+-------+-----------+-------+----
	op | immlo | 1 0 0 0 0 | immhi | Rd
	op = 0 (adr) || 1 (adrp)
#endif
	ut32 immlo = (at & 3) << 29;
	ut32 immhi = (at >> 2) << 5;
	data |= (immlo >> 24) & 0xff;
	data |= ((immhi >> 8) & 0xff00) | ((immhi << 8) & 0xff0000) | ((immhi << 24) & 0xe0000000);
	return data;
#else
	data |= op->operands[0].reg & 0x1f;
	ut64 imm = op->operands[1].immediate & ~0xfff;
	imm -= addr & ~0xfff;
	imm >>= 12;
	data |= (imm & 3) << 29;
	data |= ((imm >> 2) & 0x7ffff) << 5;
	// eprintf ("BITMASK19 %llx\n", r_num_bitmask (19));
	return r_swap_ut32 (data);
#endif
}

static ut32 adr(ArmOp *op, int addr) {
	ut32 data = UT32_MAX;
	ut64 at = 0LL;

	if (op->operands[1].type & ARM_CONSTANT) {
		// XXX what about negative values?
		at = op->operands[1].immediate - addr;
	}
	data = 0x00000010;
	data |= encode1reg (op);
	ut32 immlo = (at & 3) << 29;
	ut32 immhi = (at >> 2) << 5;
	data |= (immlo >> 24) & 0xff;
	data |= ((immhi >> 8) & 0xff00) | ((immhi << 8) & 0xff0000) | ((immhi << 24) & 0xe0000000);
	return data;
}

// stp/ldp rt, rt2, [rn{, #imm}] or [rn, #imm]! or [rn], #imm with w, x, s, d or q pairs
static ut32 stp(ArmOp *op, bool load, bool np) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 3 || op->operands_count == 4);
	const bool fp = op->operands[0].type == ARM_FP;
	check_cond ((fp || op->operands[0].type == ARM_GPR) && op->operands[1].type == op->operands[0].type);
	check_cond (op->operands[0].reg_type == op->operands[1].reg_type && !(op->operands[0].reg_type & ARM_SP));
	check_cond (op->operands[2].type == ARM_GPR && op->operands[2].reg_type & ARM_REG64);
	check_cond (!load || op->operands[0].reg != op->operands[1].reg);
	const bool ldpsw = load && !strcmp (op->mnemonic, "ldpsw");
	int size;
	ut32 insn;
	if (ldpsw) {
		check_cond (!fp && op->operands[0].reg_type & ARM_REG64);
		size = 4;
		insn = 0x68000000;
	} else if (fp) {
		// FP pairs only exist for the s, d and q registers
		check_cond (op->operands[0].reg_type & (ARM_REG32 | ARM_REG64 | ARM_REG128));
		size = (op->operands[0].reg_type & ARM_REG128)? 16: (op->operands[0].reg_type & ARM_REG64)? 8: 4;
		insn = (size == 16)? 0xac000000: (size == 8)? 0x6c000000: 0x2c000000;
	} else {
		size = (op->operands[0].reg_type & ARM_REG64)? 8: 4;
		insn = (size == 8)? 0xa8000000: 0x28000000;
	}
	st64 imm = 0;
	bool post = false;
	if (op->operands_count == 4) {
		check_cond (op->operands[3].type == ARM_CONSTANT);
		imm = (st64)op->operands[3].immediate;
		post = !op->operands[3].preindex;
	}
	check_cond (!post || !op->writeback);
	check_cond (!np || (!post && !op->writeback));
	check_cond (imm % size == 0);
	imm /= size;
	check_cond (imm >= -64 && imm <= 63);
	insn |= post? 0x00800000: op->writeback? 0x01800000: np? 0: 0x01000000;
	if (load) {
		insn |= 0x00400000;
	}
	insn |= ((ut32)imm & 0x7f) << 15;
	insn |= (op->operands[1].reg & 0x1f) << 10;
	insn |= (op->operands[2].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// sys and sysl: generic system instruction with numeric op1, CRn, CRm and op2 fields
static ut32 sys_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 5);
	const bool load = !strcmp (op->mnemonic, "sysl");
	const Operand *rt = load? &op->operands[0]: &op->operands[4];
	const Operand *f = load? &op->operands[1]: &op->operands[0];
	check_cond (rt->type == ARM_GPR && rt->reg_type & ARM_REG64);
	int i;
	for (i = 0; i < 4; i++) {
		check_cond (f[i].type == ARM_CONSTANT);
	}
	check_cond (f[0].immediate < 8 && f[1].immediate < 16);
	check_cond (f[2].immediate < 16 && f[3].immediate < 8);
	data = (load? 0xd5280000: 0xd5080000) | (f[0].immediate & 7) << 16 | (f[1].immediate & 0xf) << 12
		| (f[2].immediate & 0xf) << 8 | (f[3].immediate & 7) << 5 | (rt->reg & 0x1f);
	return r_swap_ut32 (data);
}

// tcancel: cancel the current transaction (TME) with a mandatory imm16
static ut32 tcancel_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 1);
	check_cond (op->operands[0].type == ARM_CONSTANT && op->operands[0].immediate <= 0xffff);
	data = 0xd4600000 | op->operands[0].immediate << 5;
	return r_swap_ut32 (data);
}

// crc32b/h/w/x and crc32cb/ch/cw/cx: three-register CRC checksum
static ut32 crc32_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 3);
	const Operand *rd = &op->operands[0];
	const Operand *rn = &op->operands[1];
	const Operand *rm = &op->operands[2];
	check_cond (rd->type == ARM_GPR && rn->type == ARM_GPR && rm->type == ARM_GPR);
	check_cond (rd->reg_type & ARM_REG32 && rn->reg_type & ARM_REG32);
	const char *m = op->mnemonic;
	ut32 c = 0;
	if (r_str_startswith (m, "crc32c")) {
		c = 1;
		m += 6;
	} else if (r_str_startswith (m, "crc32")) {
		m += 5;
	} else {
		return data;
	}
	ut32 sf = 0, sz = 0;
	switch (m[0]) {
	case 'b': sz = 0; break;
	case 'h': sz = 1; break;
	case 'w': sz = 2; break;
	case 'x': sf = 1; sz = 3; break;
	default: return data;
	}
	check_cond (!m[1]);
	if (sf) {
		check_cond (rm->reg_type & ARM_REG64);
	} else {
		check_cond (rm->reg_type & ARM_REG32);
	}
	data = sf << 31 | 0xd6 << 21 | (rm->reg & 0x1f) << 16 | 0x2 << 13 | c << 12 | sz << 10 | (rn->reg & 0x1f) << 5 | (rd->reg & 0x1f);
	return r_swap_ut32 (data);
}

// dcps1, dcps2 and dcps3: debug switch to exception level, optional imm16 (defaults to 0)
static ut32 dcps_op(ArmOp *op) {
	ut32 data = UT32_MAX;
	const char *m = op->mnemonic;
	check_cond (strlen (m) == 5);
	ut32 ll;
	switch (m[4]) {
	case '1': ll = 1; break;
	case '2': ll = 2; break;
	case '3': ll = 3; break;
	default: return data;
	}
	ut64 imm = 0;
	if (op->operands_count == 1) {
		check_cond (op->operands[0].type == ARM_CONSTANT && op->operands[0].immediate <= 0xffff);
		imm = op->operands[0].immediate;
	} else {
		check_cond (op->operands_count == 0);
	}
	data = 0xd4000000 | 0x5 << 21 | imm << 5 | ll;
	return r_swap_ut32 (data);
}

static ut32 exception(ArmOp *op, ut32 k) {
	ut32 data = UT32_MAX;

	if (op->operands[0].type == ARM_CONSTANT && op->operands[0].immediate <= 0xffff) {
		ut32 n = op->operands[0].immediate;
		// imm16 sits in bits 20:5 of the (byte swapped) instruction word
		data = k;
		data += (n & 7) << 29;
		data += ((n >> 3) & 0xff) << 16;
		data += ((n >> 11) & 0x1f) << 8;
	}
	return data;
}

// add, adds, sub and subs with an immediate, a shifted register or an extended register
static ut32 addsub(ArmOp *op, bool sub, bool setflags) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count >= 3 && op->operands_count <= 4);
	const Operand *rd = &op->operands[0];
	const Operand *rn = &op->operands[1];
	const Operand *rm = &op->operands[2];
	const Operand *mod = (op->operands_count == 4)? &op->operands[3]: NULL;
	check_cond (rd->type == ARM_GPR && rn->type == ARM_GPR);
	const bool sf = rd->reg_type & ARM_REG64;
	check_cond (sf == !!(rn->reg_type & ARM_REG64));
	const bool rd_sp = rd->reg_type & ARM_SP;
	const bool rn_sp = rn->reg_type & ARM_SP;
	ut32 insn = sf? 0x80000000: 0;
	if (rm->type == ARM_CONSTANT || (rm->type == ARM_GPR && (rd_sp || rn_sp || (mod && mod->type == ARM_EXTEND)))) {
		// register 31 is sp here, except for a flag setting rd which is xzr
		check_cond (rn->reg != 31 || rn_sp);
		check_cond (rd->reg != 31 || rd_sp != setflags);
	} else {
		check_cond (!rd_sp && !rn_sp);
	}
	if (rm->type == ARM_CONSTANT) {
		ut64 imm = rm->immediate;
		bool shift12 = false;
		if (mod) {
			check_cond (mod->type == ARM_SHIFT && mod->shift == ARM_LSL && (mod->shift_amount == 0 || mod->shift_amount == 12));
			shift12 = mod->shift_amount == 12;
		}
		if (imm >> 63) {
			sub = !sub;
			imm = 0 - imm;
		}
		if (!shift12 && imm > 0xfff && !(imm & 0xfff)) {
			shift12 = true;
			imm >>= 12;
		}
		check_cond (imm <= 0xfff);
		insn |= 0x11000000 | ((ut32)imm << 10);
		if (shift12) {
			insn |= 0x00400000;
		}
	} else if (rm->type == ARM_GPR && (rd_sp || rn_sp || (mod && mod->type == ARM_EXTEND))) {
		// extended register, lsl is uxtx or uxtw when sp is used
		int option = sf? 3: 2;
		ut64 amount = 0;
		if (mod && mod->type == ARM_EXTEND) {
			option = mod->shift - ARM_UXTB;
			amount = mod->shift_amount;
		} else if (mod) {
			check_cond (mod->type == ARM_SHIFT && mod->shift == ARM_LSL);
			amount = mod->shift_amount;
		}
		check_cond (amount <= 4 && !(rm->reg_type & ARM_SP));
		// rm is an x register only for uxtx and sxtx in the 64-bit form
		const bool rm64 = sf && (option & 3) == 3;
		check_cond (rm64 == !!(rm->reg_type & ARM_REG64));
		insn |= 0x0b200000 | ((rm->reg & 0x1f) << 16) | (option << 13) | ((ut32)amount << 10);
	} else if (rm->type == ARM_GPR) {
		int shift = ARM_LSL;
		ut64 amount = 0;
		if (mod) {
			check_cond (mod->type == ARM_SHIFT && mod->shift != ARM_ROR);
			shift = mod->shift;
			amount = mod->shift_amount;
		}
		check_cond (sf == !!(rm->reg_type & ARM_REG64) && !(rm->reg_type & ARM_SP) && amount < (sf? 64: 32));
		insn |= 0x0b000000 | (shift << 22) | ((rm->reg & 0x1f) << 16) | ((ut32)amount << 10);
	} else {
		return data;
	}
	if (sub) {
		insn |= 0x40000000;
	}
	if (setflags) {
		insn |= 0x20000000;
	}
	insn |= ((rn->reg & 0x1f) << 5) | (rd->reg & 0x1f);
	return r_swap_ut32 (insn);
}

static ut32 neg(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[1].type == ARM_GPR);
	memmove (&op->operands[2], &op->operands[1], sizeof (Operand) * (op->operands_count - 1));
	op->operands[1].reg = 31;
	op->operands[1].reg_type &= ~ARM_SP;
	op->operands_count++;
	return addsub (op, true, !strcmp (op->mnemonic, "negs"));
}

static ut32 bitfield(ArmOp *op, int k) {
	ut32 data = UT32_MAX;
	// bfc Rd, #lsb, #width is bfm Rd, zr, #((bits - lsb) & (bits - 1)), #(width - 1)
	if (!strcmp (op->mnemonic, "bfc")) {
		check_cond (op->operands_count == 3);
		check_cond (op->operands[0].type == ARM_GPR);
		check_cond (!(op->operands[0].reg_type & ARM_SP));
		check_cond (op->operands[1].type == ARM_CONSTANT);
		check_cond (op->operands[2].type == ARM_CONSTANT);
		int bits = (op->operands[0].reg_type & ARM_REG64)? 64: 32;
		ut64 lsb = op->operands[1].immediate;
		ut64 width = op->operands[2].immediate;
		check_cond (lsb < (ut64)bits);
		check_cond (width > 0 && width <= (ut64)bits - lsb);
		op->operands[3].type = ARM_CONSTANT;
		op->operands[3].immediate = width - 1;
		op->operands[3].immediate_valid = true;
		op->operands[2].type = ARM_CONSTANT;
		op->operands[2].immediate = (bits - lsb) & (bits - 1);
		op->operands[2].immediate_valid = true;
		op->operands[1] = op->operands[0];
		op->operands[1].reg = 31;
		op->operands_count = 4;
	}
	check_cond (op->operands_count == 4);
	check_cond (op->operands[0].type == ARM_GPR);
	check_cond (op->operands[1].type == ARM_GPR);
	check_cond (op->operands[0].reg_type == op->operands[1].reg_type);
	check_cond (!(op->operands[0].reg_type & ARM_SP));
	check_cond (op->operands[2].type == ARM_CONSTANT);
	check_cond (op->operands[3].type == ARM_CONSTANT);
	int bits = (op->operands[0].reg_type & ARM_REG64)? 64: 32;
	// unalias
	if (!strcmp (op->mnemonic, "sbfx") || !strcmp (op->mnemonic, "ubfx") || !strcmp (op->mnemonic, "bfxil")) {
		check_cond (op->operands[2].immediate < bits);
		check_cond (op->operands[3].immediate > 0);
		check_cond (op->operands[3].immediate <= bits - op->operands[2].immediate);
		op->operands[3].immediate += op->operands[2].immediate - 1;
	} else if (!strcmp (op->mnemonic, "sbfiz") || !strcmp (op->mnemonic, "ubfiz")) {
		check_cond (op->operands[2].immediate < bits);
		int temp = bits - op->operands[2].immediate;
		check_cond (op->operands[3].immediate <= temp);
		op->operands[2].immediate = temp & (bits - 1);
		op->operands[3].immediate--;
	} else if (!strcmp (op->mnemonic, "bfi")) {
		check_cond (op->operands[2].immediate < bits);
		check_cond (op->operands[3].immediate > 0);
		check_cond (op->operands[3].immediate <= bits - op->operands[2].immediate);
		op->operands[2].immediate = (bits - op->operands[2].immediate) & (bits - 1);
		op->operands[3].immediate--;
	}
	check_cond (op->operands[2].immediate < bits);
	check_cond (op->operands[3].immediate < bits);
	if (bits == 64) {
		k |= 0x00004080;
	}
	k |= op->operands[2].immediate << 8 | op->operands[3].immediate << 18;
	data = k | encode2regs (op);
	return data;
}

static void parse_constant(Operand *operand, const char *token, ut64 addr) {
	const char *err = NULL;
	token = r_str_trim_head_ro (token);
	if (!strcmp (token, ".")) {
		operand->immediate = addr;
		operand->immediate_valid = true;
		return;
	}
	operand->immediate = r_num_math_err (NULL, token, &err);
	operand->immediate_valid = *token && !err;
}

static bool parseOperands(char *str, ArmOp *op) {
	char *t = strdup (str);
	if (!t) {
		return false;
	}
	int operand = 0;
	char *token = t;
	// int imm_count = 0;
	int mem_opt = 0;
	int list_start = -1;
	int list_end_idx = -2; /* -2: current token does not close a brace list; -1: closes, no [i]; else the index */
	int msr_op_index = 0;
	size_t index_bound = strcspn (t, "]");

	while (token) {
		char *next = strchr (token, ',');
		if (next) {
			// Change the ',' in token to null byte
			// essentialy split the token by commas
			*next++ = '\0';
		}
		while (token[0] == ' ') {
			token++;
		}
		if (operand >= MAX_OPERANDS) {
			R_LOG_ERROR ("Too many operands");
			free (t);
			return false;
		}
		op->operands[operand].type = ARM_NOTYPE;
		op->operands[operand].reg_type = ARM_UNDEFINED;

		// parse MSR (immediate) operand 1
		if (strcmp (op->mnemonic, "msr") == 0 && operand == 1) {

			// operand 1 must be a immediate
			if (token[0] == '#' || (token[0] >= '0' && token[0] <= '9')) {
				// immediate operand found.
				op->operands[operand].sp_val = 0xfffe; // not regiter, but a immediate
				const char *arg = (token[0] == '#')? token + 1: token;
				op->operands[operand].immediate = r_num_math (NULL, arg);
				operand++;
				token = next;
				continue;
			}
		}

		// parse system registers
		if ((strcmp (op->mnemonic, "mrs") == 0 && operand == 1) || (strcmp (op->mnemonic, "msr") == 0 && operand == 0)) {
			for (msr_op_index = 0; msr_const[msr_op_index].name; msr_op_index++) {
				if (strcasecmp (token, msr_const[msr_op_index].name) == 0) {
					op->operands_count++;
					op->operands[operand].type = ARM_CONSTANT;
					op->operands[operand].immediate = msr_const[msr_op_index].val;
					// imm_count++;
					break;
				}
			}
			if (msr_const[msr_op_index].name) {
				operand++;
				token = next;
				continue;
			}
			// unnamed system registers use the s<op0>_<op1>_c<n>_c<m>_<op2> pattern
			unsigned int op0, op1, crn, crm, op2;
			char s, c1, c2;
			int n = 0;
			if (sscanf (token, "%c%u_%u_%c%u_%c%u_%u%n", &s, &op0, &op1, &c1, &crn, &c2, &crm, &op2, &n) == 8
				&& n > 0 && !token[n]
				&& (s == 's' || s == 'S') && (c1 == 'c' || c1 == 'C') && (c2 == 'c' || c2 == 'C')
				&& op0 < 4 && op1 < 8 && crn < 16 && crm < 16 && op2 < 8) {
				op->operands_count++;
				op->operands[operand].type = ARM_CONSTANT;
				op->operands[operand].immediate = (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2;
				op->operands[operand].sp_val = op->operands[operand].immediate;
				operand++;
				token = next;
				continue;
			}
		}

		// parse sys/sysl CR operands (c<n>)
		if (strcmp (op->mnemonic, "sys") == 0 || strcmp (op->mnemonic, "sysl") == 0) {
			unsigned int cr;
			char c0;
			int n = 0;
			if (sscanf (token, "%c%u%n", &c0, &cr, &n) == 2 && n > 0 && !token[n]
				&& (c0 == 'c' || c0 == 'C') && cr < 16) {
				op->operands_count++;
				op->operands[operand].type = ARM_CONSTANT;
				op->operands[operand].immediate = cr;
				operand++;
				token = next;
				continue;
			}
		}

		while (token[0] == ' ' || token[0] == '[' || token[0] == ']') {
			token++;
		}
		list_end_idx = -2;
		if (token[0] == '{') {
			token++;
			list_start = operand;
		}
		{
			char *cb = strchr (token, '}');
			if (cb) {
				*cb = '\0';
				list_end_idx = cb[1] == '['? r_num_math (NULL, cb + 2): -1;
			}
		}

		// SIMD and FP scalar registers b0-b31, h0-h31, s0-s31, d0-d31 and q0-q31
		if ((token[0] == 'b' || token[0] == 'h' || token[0] == 's' || token[0] == 'd' || token[0] == 'q') && isdigit ((ut8)token[1])) {
			if (operand >= MAX_OPERANDS) {
				free (t);
				return false;
			}
			op->operands_count++;
			op->operands[operand].type = ARM_FP;
			op->operands[operand].reg_type = (token[0] == 'b')? ARM_REG8: (token[0] == 'h')? ARM_REG16: (token[0] == 's')? ARM_REG32: (token[0] == 'd')? ARM_REG64: ARM_REG128;
			op->operands[operand].reg = r_num_math (NULL, token + 1);
			if (op->operands[operand].reg > 31) {
				free (t);
				return false;
			}
			operand++;
			token = next;
			continue;
		}

		if (r_str_startswith (token, "lsl")) {
			op->operands[operand].type = ARM_SHIFT;
			op->operands[operand].shift = ARM_LSL;
		} else if (r_str_startswith (token, "lsr")) {
			op->operands[operand].type = ARM_SHIFT;
			op->operands[operand].shift = ARM_LSR;
		} else if (r_str_startswith (token, "asr")) {
			op->operands[operand].type = ARM_SHIFT;
			op->operands[operand].shift = ARM_ASR;
		} else if (r_str_startswith (token, "ror")) {
			op->operands[operand].type = ARM_SHIFT;
			op->operands[operand].shift = ARM_ROR;
		} else if (r_str_startswith (token, "msl")) {
			op->operands[operand].type = ARM_SHIFT;
			op->operands[operand].shift = ARM_MSL;
		} else if (r_str_startswith (token, "uxtb")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_UXTB;
		} else if (r_str_startswith (token, "uxth")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_UXTH;
		} else if (r_str_startswith (token, "uxtw")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_UXTW;
		} else if (r_str_startswith (token, "uxtx")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_UXTX;
		} else if (r_str_startswith (token, "sxtb")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_SXTB;
		} else if (r_str_startswith (token, "sxth")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_SXTH;
		} else if (r_str_startswith (token, "sxtw")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_SXTW;
		} else if (r_str_startswith (token, "sxtx")) {
			op->operands[operand].type = ARM_EXTEND;
			op->operands[operand].shift = ARM_SXTX;
		}
		if (op->operands[operand].type == ARM_SHIFT) {
			op->operands_count++;
			token += 3;
			while (*token && *token == ' ') {
				token++;
			}
			if (*token == '#') {
				token++;
			}
			if (!*token || !isdigit ((unsigned char)*token)) {
				free (t);
				return false;
			}
			op->operands[operand].shift_amount = r_num_math (NULL, token);
			op->operands[operand].amount_present = true;
			if (op->operands[operand].shift_amount > 63) {
				free (t);
				return false;
			}
			operand++;
			token = next;
			continue;
		}
		if (op->operands[operand].type == ARM_EXTEND) {
			op->operands_count++;
			token += 4;
			while (*token && *token == ' ') {
				token++;
			}
			bool present = false;
			if (*token == '#') {
				present = true;
				++token;
			}
			if (!*token || !isdigit ((unsigned char)*token)) {
				if (present) {
					free (t);
					return false;
				}
				op->operands[operand].shift_amount = 0;
				op->operands[operand].amount_present = false;
			} else {
				op->operands[operand].shift_amount = r_num_math (NULL, token);
				op->operands[operand].amount_present = true;
			}
			operand++;
			token = next;
			continue;
		}

		switch (token[0]) {
		case 'x':
		case 'w':
			token[strcspn (token, "]!")] = '\0';
			r_str_trim_tail (token);
			op->operands_count++;
			op->operands[operand].type = ARM_GPR;
			op->operands[operand].reg_type = token[0] == 'x'? ARM_REG64: ARM_REG32;
			if (!strcmp (token + 1, "zr")) {
				op->operands[operand].reg = 31;
			} else if (token[0] == 'w' && !strcmp (token + 1, "sp")) {
				op->operands[operand].reg = 31;
				op->operands[operand].reg_type |= ARM_SP;
			} else {
				const char *err = NULL;
				ut64 reg = r_num_math_err (NULL, token + 1, &err);
				if (!token[1] || err || reg > 31) {
					free (t);
					return false;
				}
				op->operands[operand].reg = reg;
			}
			break;
		case 'v': {
			op->operands_count++;
			op->operands[operand].type = ARM_FP;
			op->operands[operand].reg = -1;
			char *dot = strchr (token, '.');
			if (dot) {
				*dot = '\0';
				op->operands[operand].reg_type = ARM_SIMD;
				char *br = strchr (dot + 1, '[');
				if (br) {
					/* element form: v3.h[2], optionally with a lane-count prefix (v2.4b[1]) */
					*br = '\0';
					const char *tsp = dot + 1;
					int cnt = 0;
					while (isdigit ((ut8)*tsp)) {
						cnt = cnt * 10 + (*tsp++ - '0');
					}
					int ts = tsp[0] == 'b'? 0: tsp[0] == 'h'? 1: tsp[0] == 's'? 2: tsp[0] == 'd'? 3: -1;
					if (ts == -1 || tsp[1] || cnt > 15) {
						free (t);
						return false;
					}
					int idx = r_num_math (NULL, br + 1);
					if (idx < 0 || idx >= (16 >> ts)) {
						free (t);
						return false;
					}
					op->operands[operand].sp_val = 0x8000 | (cnt << 8) | (idx << 2) | ts;
				} else if (!isdigit ((ut8)dot[1])) {
					/* bare element-size marker inside a brace list: {v0.b}[3] */
					int ts = dot[1] == 'b'? 0: dot[1] == 'h'? 1: dot[1] == 's'? 2: dot[1] == 'd'? 3: -1;
					if (ts == -1 || dot[2]) {
						free (t);
						return false;
					}
					op->operands[operand].sp_val = 0x4000 | ts;
				} else {
					/* arrangement form: v0.8b .. v0.2d */
					char *end = NULL;
					long lanes = strtol (dot + 1, &end, 10);
					int sz = -1;
					if (end && end > dot + 1 && !end[1]) {
						sz = end[0] == 'b'? 0: end[0] == 'h'? 1: end[0] == 's'? 2: end[0] == 'd'? 3: -1;
					}
					long bits = sz == -1? 0: lanes << (3 + sz);
					if (bits == 32 && (!strncmp (op->mnemonic, "fmlal", 5) || !strncmp (op->mnemonic, "fmlsl", 5))) {
						/* fp16-long V64 sources are printed .2h (32-bit); mark them apart */
						op->operands[operand].sp_val = 0x2000 | sz;
						op->operands[operand].reg = r_num_math (NULL, token + 1);
						if (op->operands[operand].reg < 0 || op->operands[operand].reg > 31) {
							free (t);
							return false;
						}
						break;
					}
					if (bits != 64 && bits != 128) {
						free (t);
						return false;
					}
					op->operands[operand].sp_val = ((bits == 128) << 3) | sz;
				}
			}
			op->operands[operand].reg = r_num_math (NULL, token + 1);
			if (op->operands[operand].reg < 0 || op->operands[operand].reg > 31) {
				free (t);
				return false;
			}
			break;
		}
		case 's':
		case 'S':
			if (token[1] == 'P' || token[1] == 'p') {
				int i;
				for (i = 0; msr_const[i].name; i++) {
					if (!r_str_ncasecmp (token, msr_const[i].name, strlen (msr_const[i].name))) {
						op->operands[operand].sp_val = msr_const[i].val;
						break;
					}
				}
				op->operands_count++;
				op->operands[operand].type = ARM_GPR;
				op->operands[operand].reg_type = ARM_SP | ARM_REG64;
				op->operands[operand].reg = 31;
				break;
			}
			mem_opt = get_mem_option (token);
			if (mem_opt != -1) {
				op->operands_count++;
				op->operands[operand].type = ARM_MEM_OPT;
				op->operands[operand].mem_option = mem_opt;
			}
			break;
		case 'L':
		case 'l':
		case 'I':
		case 'i':
		case 'N':
		case 'n':
		case 'O':
		case 'o':
		case 'p':
		case 'P':
			mem_opt = get_mem_option (token);
			if (mem_opt == -1) {
				mem_opt = get_prfop (token);
			}
			if (mem_opt != -1) {
				op->operands_count++;
				op->operands[operand].type = ARM_MEM_OPT;
				op->operands[operand].mem_option = mem_opt;
			}
			break;
		case '#':
			if (token[1] == '-') {
				op->operands[operand].sign = -1;
			}
			op->operands_count++;
			op->operands[operand].type = ARM_CONSTANT;
			parse_constant (&op->operands[operand], token + 1, op->addr);
			op->operands[operand].preindex = token - t < index_bound;
			// imm_count++;
			break;
		case '-':
			op->operands[operand].sign = -1;
			// falthru
		default:
			op->operands_count++;
			op->operands[operand].type = ARM_CONSTANT;
			parse_constant (&op->operands[operand], token, op->addr);
			op->operands[operand].preindex = token - t < index_bound;
			// imm_count++;
			break;
		}
		if (list_end_idx != -2 && list_start >= 0) {
			int j;
			for (j = list_start; j <= operand; j++) {
				if (op->operands[j].type == ARM_FP && (op->operands[j].reg_type & ARM_SIMD) && (op->operands[j].sp_val & 0x4000)) {
					int ts = op->operands[j].sp_val & 3;
					if (list_end_idx < 0 || list_end_idx >= (16 >> ts)) {
						free (t);
						return false;
					}
					op->operands[j].sp_val = 0x8000 | (list_end_idx << 2) | ts;
				}
			}
			list_start = -1;
		}
		token = next;

		operand++;
		if (operand > MAX_OPERANDS) {
			free (t);
			return false;
		}
	}
	free (t);
	return true;
}

static bool parseOpcode(const char *str, ArmOp *op) {
	char *in = strdup (str);
	char *space = strchr (in, ' ');
	if (!space) {
		op->operands[0].type = ARM_NOTYPE;
		op->mnemonic = in;
		return true;
	}
	space[0] = '\0';
	op->mnemonic = in;
	space++;
	op->writeback = strstr (space, "]!");
	return parseOperands (space, op);
}

static ut32 hint(const char *str) {
	if (r_str_startswith (str, "hint ")) {
		const char *arg = r_str_trim_head_ro (str + 5);
		if (*arg == '#') {
			arg = r_str_trim_head_ro (arg + 1);
		}
		char *end;
		ut64 imm = strtoull (arg, &end, r_str_startswith (arg, "0x") || r_str_startswith (arg, "0X")? 16: 10);
		if (arg == end || *arg == '-' || *r_str_trim_head_ro (end) || imm > 127) {
			return UT32_MAX;
		}
		return r_swap_ut32 (0xd503201f | (imm << 5));
	}
	static const char *const names[] = {
		[0] = "nop",
		[1] = "yield",
		[2] = "wfe",
		[3] = "wfi",
		[4] = "sev",
		[5] = "sevl",
		[6] = "dgh",
		[7] = "xpaclri",
		[8] = "pacia1716",
		[10] = "pacib1716",
		[12] = "autia1716",
		[14] = "autib1716",
		[16] = "esb",
		[17] = "psb csync",
		[18] = "tsb csync",
		[19] = "gcsb dsync",
		[20] = "csdb",
		[22] = "clrbhb",
		[24] = "paciaz",
		[25] = "paciasp",
		[26] = "pacibz",
		[27] = "pacibsp",
		[28] = "autiaz",
		[29] = "autiasp",
		[30] = "autibz",
		[31] = "autibsp",
		[32] = "bti",
		[34] = "bti c",
		[36] = "bti j",
		[38] = "bti jc",
		[39] = "pacm",
		[40] = "chkfeat x16",
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		if (names[i] && !strcmp (str, names[i])) {
			return r_swap_ut32 (0xd503201f | (i << 5));
		}
	}
	return UT32_MAX;
}

static bool is_valid_mte(ArmOp *op) {
	if (op->operands[0].type != ARM_GPR || op->operands[1].type != ARM_GPR) {
		R_LOG_ERROR ("Invalid operand types");
		return false; // invalid operand types
	}

	if (!(op->operands[0].reg_type && ARM_REG64)) {
		R_LOG_DEBUG ("Only available on arm64 registers");
		return false; // instruction only available on arm64
	}

	return true; // is valid mte instruction
}

static ut32 irg(ArmOp *op) {
	if (!is_valid_mte (op)) {
		return UT32_MAX; // invalid operand types
	}
	// sf = 0b10
	// s = 0b011010110;
	int data = 0x0000c09a;
	// opcode is 6 bit field
	data |= (4 & 63) << 18;
	// this instruction always has at least two registers
	data |= encode2regs (op);
	// if there is an optional third register, encode it
	if (op->operands[2].type == ARM_GPR) {
		data |= op->operands[2].reg << 8;
	} else {
		// otherwise, use the zero register by default
		data |= 31 << 8;
	}

	return data;
}

static ut32 addg(ArmOp *op) {
	ut32 data = UT32_MAX;

	// check for instruction and register constraints
	if (!is_valid_mte (op)) {
		return UT32_MAX; // instruction only available on arm64
	}
	check_cond (!strcmp (op->mnemonic, "addg")); // addgg is a different (unsupported) instruction

	data = 0x008091;

	data |= encodeUimm6 (op);
	data |= encodeUimm4 (op);
	data |= encode2regs (op);

	return data;
}

static ut32 subg(ArmOp *op) {
	ut32 data = UT32_MAX;

	// check for instruction and register constraints
	if (!is_valid_mte (op)) {
		return UT32_MAX; // instruction only available on arm64
	}
	check_cond (!strcmp (op->mnemonic, "subg")); // subgg is a different (unsupported) instruction

	data = 0x0080d1;

	data |= encodeUimm6 (op);
	data |= encodeUimm4 (op);
	data |= encode2regs (op);

	return data;
}

// TODO this does not encode correctly, but for now it is unimportant so I am skipping it
static ut32 subp(ArmOp *op) {
	ut32 data = UT32_MAX;

	if (!is_valid_mte (op)) {
		return data;
	}
	check_cond (op->operands_count == 3);
	check_cond (op->operands[2].type == ARM_GPR);
	check_cond (r_str_startswith (op->mnemonic, "subp") && !r_str_startswith (op->mnemonic, "subpt"));

	return r_swap_ut32 (0x9ac00000 | ((op->operands[2].reg & 0x1f) << 16) |
		((op->operands[1].reg & 0x1f) << 5) | (op->operands[0].reg & 0x1f));
}

// ldraa and ldrab (FEAT_PAuth): authenticated pointer loads,
// [xn, #simm10*8] and [xn, #simm10*8]!
static ut32 ldra(ArmOp *op) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG64));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	st64 imm = 0;
	bool wb = false;
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_CONSTANT);
		check_cond (op->operands[2].preindex);
		imm = (st64)op->operands[2].immediate;
		wb = op->writeback;
	}
	check_cond (imm % 8 == 0 && imm >= -4096 && imm <= 4088);
	ut32 imm10 = ((ut32)(imm / 8)) & 0x3ff;
	ut32 insn = 0xf8200400 | ((imm10 & 0x200) << 13) | ((imm10 & 0x1ff) << 12);
	if (op->mnemonic[4] == 'b') {
		insn |= 1 << 23;
	}
	if (wb) {
		insn |= 1 << 11;
	}
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// stg, stzg, st2g and stz2g (store allocation tags) and ldg (load allocation tags):
// [xn, #imm], [xn, #imm]! and [xn], #imm with the immediate scaled by 16
static ut32 mte_ls(ArmOp *op, ut32 base, bool load) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2 || op->operands_count == 3);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG64));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	st64 imm = 0;
	bool post = false;
	if (op->operands_count == 3) {
		check_cond (op->operands[2].type == ARM_CONSTANT);
		imm = (st64)op->operands[2].immediate;
		post = !op->operands[2].preindex;
	}
	if (load) {
		// ldg only has the signed offset form
		check_cond (!post && !op->writeback);
	} else {
		check_cond (!post || !op->writeback);
	}
	check_cond (imm % 16 == 0);
	imm /= 16;
	check_cond (imm >= -256 && imm <= 255);
	ut32 insn = base;
	if (!load) {
		insn |= post? 0x400: op->writeback? 0xc00: 0x800;
	}
	insn |= ((ut32)imm & 0x1ff) << 12;
	insn |= (op->operands[1].reg & 0x1f) << 5;
	insn |= op->operands[0].reg & 0x1f;
	return r_swap_ut32 (insn);
}

// stgm, stzgm and ldgm: [xn] with no offset
static ut32 mte_vec(ArmOp *op, ut32 base) {
	ut32 data = UT32_MAX;
	check_cond (op->operands_count == 2);
	check_cond (op->operands[0].type == ARM_GPR && (op->operands[0].reg_type & ARM_REG64));
	check_cond (op->operands[1].type == ARM_GPR && (op->operands[1].reg_type & ARM_REG64));
	return r_swap_ut32 (base | ((op->operands[1].reg & 0x1f) << 5) | (op->operands[0].reg & 0x1f));
}

static ut32 gmi(ArmOp *op) {
	ut32 data = UT32_MAX;

	if (!is_valid_mte (op)) {
		return data;
	}

	data = 0x00c09a;
	data |= (5 & 63) << 18;
	data |= encode3regs (op);

	return data;
}

/*
 * Alias for SUBPS and always the prefered disass
 */
static ut32 cmpp(ArmOp *op) {
	ut32 data = UT32_MAX;

	if (!is_valid_mte (op)) {
		R_LOG_ERROR ("Invalid MTE instruction");
	}
	// subps xd, xn, xm (3 operands) or its alias cmpp xn, xm (2 operands);
	// neither takes a shift
	if (r_str_startswith (op->mnemonic, "cmpp")) {
		check_cond (op->operands_count == 2);
		// alias of subps xzr, xn, xm
		return r_swap_ut32 (0xbac00000 | ((op->operands[1].reg & 0x1f) << 16) |
			((op->operands[0].reg & 0x1f) << 5) | 31);
	}
	check_cond (op->operands_count == 3);
	check_cond (op->operands[2].type == ARM_GPR);

	return r_swap_ut32 (0xbac00000 | ((op->operands[2].reg & 0x1f) << 16) |
		((op->operands[1].reg & 0x1f) << 5) | (op->operands[0].reg & 0x1f));
}


#if R_ARM64_ASM_VECTOR
#include "./armass64_vector.inc.c"
#endif

bool arm64ass (const char *str, ut64 addr, ut32 *op) {
	ArmOp ops = { .addr = addr };
	if (!parseOpcode (str, &ops)) {
		free (ops.mnemonic);
		return false;
	}
#if R_ARM64_ASM_VECTOR
	if (ops.operands_count && ops.operands[0].type == ARM_FP && (ops.operands[0].reg_type & ARM_SIMD)) {
		*op = vsimd (&ops, str);
		if (*op == UT32_MAX && r_str_startswith (str, "ext ")) {
			*op = ext_op (&ops);
		}
		free (ops.mnemonic);
		return *op != UT32_MAX;
	}
#endif
#if R_ARM64_ASM_VECTOR
	if (ops.operands_count && ops.operands[0].type == ARM_FP) {
		*op = fscalar (&ops, str);
		if (*op == UT32_MAX) {
			*op = sadv (&ops);
		}
		if (*op != UT32_MAX) {
			free (ops.mnemonic);
			return true;
		}
	}
#endif
	/* TODO: write tests for this and move out the regsize logic into the mov */
	if (r_str_startswith (str, "mov")) {
		*op = mov (&ops);
	} else if (r_str_startswith (str, "cb")) {
		*op = cb (&ops);
	} else if (r_str_startswith (str, "cmp") && !r_str_startswith (str, "cmpp")) {
		*op = cmp (&ops);
	} else if (r_str_startswith (str, "cmn ")) {
		*op = cmn (&ops);
	} else if (r_str_startswith (str, "mul ")) {
		*op = r_n_math (&ops, 0x007c009b, 0x007c001b, has64reg (str));
	} else if (r_str_startswith (str, "udiv")) {
		*op = r_n_math (&ops, 0x0008c09a, 0x0008c01a, has64reg (str));
	} else if (r_str_startswith (str, "sdiv")) {
		*op = r_n_math (&ops, 0x000cc09a, 0x000cc01a, has64reg (str));
	} else if (r_str_startswith (str, "lsl ")) {
		*op = logical_shift (&ops, true);
	} else if (r_str_startswith (str, "lsr ")) {
		*op = logical_shift (&ops, false);
	} else if (r_str_startswith (str, "adc ")) {
		*op = r_n_math (&ops, 0x0000009a, 0x0000001a, has64reg (str));
	} else if (r_str_startswith (str, "adcs")) {
		*op = r_n_math (&ops, 0x000000ba, 0x0000003a, has64reg (str));
	} else if (r_str_startswith (str, "sbc ")) {
		*op = r_n_math (&ops, 0x000000da, 0x0000005a, has64reg (str));
	} else if (r_str_startswith (str, "asr ")) {
		*op = asr (&ops);
	} else if (r_str_startswith (str, "ror ")) {
		*op = ror (&ops);
	} else if (r_str_startswith (str, "adds")) {
		*op = addsub (&ops, false, true);
	} else if (r_str_startswith (str, "ngc ")) {
		*op = ngc (&ops);
	} else if (r_str_startswith (str, "rev")) {
		*op = rev (&ops);
#if R_ARM64_ASM_VECTOR
	} else if (R_STR_STARTSWITH_ANY (str, "abs ", "neg v", "neg d", "cls v", "clz v", "cnt v", "not v", "mvn v", "rbit v", "urecpe ", "ursqrte ", "suqadd ", "usqadd ", "frecpe ", "frsqrte ", "fcvtas ", "fcvtau ", "fcvtms ", "fcvtmu ", "fcvtns ", "fcvtnu ", "fcvtps ", "fcvtpu ", "fcvtzs ", "fcvtzu ", "scvtf ", "ucvtf ") && (*op = v2misc_op (&ops)) != UT32_MAX) {
#endif
	} else if (r_str_startswith (str, "mvn")) {
		*op = op_mvn (&ops);
	} else if (r_str_startswith (str, "rbit")) {
		*op = rbit (&ops);
	} else if (r_str_startswith (str, "tst ")) {
		// tst is ands with the zero register as destination
		ops.operands[3] = ops.operands[2];
		ops.operands[2] = ops.operands[1];
		ops.operands[1] = ops.operands[0];
		ops.operands_count++;
		ops.operands[0].type = ARM_GPR;
		ops.operands[0].reg = 31;
		ops.operands[0].reg_type = ops.operands[1].reg_type & (ARM_REG32 | ARM_REG64);
		ops.operands[0].sp_val = 0;
		*op = logical (&ops, false, ARM_ANDS);
	} else if (r_str_startswith (str, "cls")) {
		*op = cl (&ops);
	} else if (r_str_startswith (str, "clz")) {
		*op = cl (&ops);
	} else if (r_str_startswith (str, "ccmp")) {
		*op = ccmn (&ops, str);
	} else if (r_str_startswith (str, "ccmn")) {
		*op = ccmn (&ops, str);
	} else if (r_str_startswith (str, "csel")) {
		*op = csel (&ops, str);
	} else if (r_str_startswith (str, "csinc")) {
		*op = csop (&ops, str, 0x0004801a, 0x0004809a);
	} else if (r_str_startswith (str, "csinv")) {
		*op = csop (&ops, str, 0x0000805a, 0x000080da);
	} else if (r_str_startswith (str, "csneg")) {
		*op = csop (&ops, str, 0x0004805a, 0x000480da);
	} else if (r_str_startswith (str, "cinc")) {
		*op = csalias (&ops, str, 0x0004801a, 0x0004809a);
	} else if (r_str_startswith (str, "cinv")) {
		*op = csalias (&ops, str, 0x0000805a, 0x000080da);
	} else if (r_str_startswith (str, "cneg")) {
		*op = csalias (&ops, str, 0x0004805a, 0x000480da);
	} else if (r_str_startswith (str, "extr ") || r_str_startswith (str, "ror ")) {
		*op = extr (&ops);
	} else if (r_str_startswith (str, "csetm")) {
		*op = csetm (&ops, str);
	} else if (r_str_startswith (str, "cset")) {
		*op = cset (&ops, str);
	} else if (R_STR_STARTSWITH_ANY (str, "sxt", "uxtb", "uxth")) {
		*op = sxt (&ops);
	} else if (r_str_startswith (str, "tb")) {
		*op = tb (&ops);
	} else if (r_str_startswith (str, "stlxp") || r_str_startswith (str, "stxp")
			|| r_str_startswith (str, "ldaxp") || r_str_startswith (str, "ldxp")) {
		*op = exclp (&ops);
	} else if (r_str_startswith (str, "ldxr") || r_str_startswith (str, "ldaxr") || r_str_startswith (str, "ldar")
			|| r_str_startswith (str, "stxr") || r_str_startswith (str, "stlxr") || r_str_startswith (str, "stlr")) {
		*op = excl (&ops);
	} else if (r_str_startswith (str, "ldrb")) {
		*op = lsop (&ops, 0x00004038, -1);
	} else if (r_str_startswith (str, "ldrh")) {
		*op = lsop (&ops, 0x00004078, -1);
	} else if (r_str_startswith (str, "ldrsh")) {
		*op = lsop (&ops, 0x00008078, -1);
	} else if (r_str_startswith (str, "ldraa") || r_str_startswith (str, "ldrab")) {
		*op = ldra (&ops);
	} else if (r_str_startswith (str, "ldrsw")) {
		*op = lsop (&ops, 0x00000098, addr);
	} else if (r_str_startswith (str, "ldrsb")) {
		*op = lsop (&ops, 0x00008038, -1);
	} else if (r_str_startswith (str, "strb")) {
		*op = lsop (&ops, 0x00000038, -1);
	} else if (r_str_startswith (str, "strh")) {
		*op = lsop (&ops, 0x00000078, -1);
	} else if (r_str_startswith (str, "ldr")) {
		*op = lsop (&ops, 0x000040f8, addr);
		if (*op == UT32_MAX && !(ops.operands[1].type & ARM_CONSTANT)) {
			*op = reglsop (&ops, 0x000040f8);
		}
		if (*op == UT32_MAX) {
			*op = fpsop (&ops, true);
		}
	} else if (r_str_startswith (str, "stlur")) {
		*op = lur (&ops, false);
	} else if (r_str_startswith (str, "ldapr")) {
		*op = ldapr_op (&ops);
	} else if (r_str_startswith (str, "ldlur") || r_str_startswith (str, "ldapur")) {
		// ldapur, ldapurb and ldapurh are the official names of the ldlur forms
		*op = lur (&ops, true);
	} else if (r_str_startswith (str, "prfum") || r_str_startswith (str, "prfm")) {
		*op = prfm (&ops);
	} else if (r_str_startswith (str, "stur")) {
		*op = regsluop (&ops, 0x000000f8);
		if (*op == UT32_MAX) {
			*op = fpsop (&ops, false);
		}
	} else if (r_str_startswith (str, "ldur")) {
		*op = regsluop (&ops, 0x000040f8);
		if (*op == UT32_MAX) {
			*op = fpsop (&ops, true);
		}
	} else if (r_str_startswith (str, "str")) {
		*op = UT32_MAX;
		*op = lsop (&ops, 0x000000f8, -1);
		if (*op == UT32_MAX) {
			*op = reglsop (&ops, 0x000000f8);
		}
		if (*op == UT32_MAX) {
			*op = fpsop (&ops, false);
		}
	} else if (r_str_startswith (str, "stnp")) {
		*op = stp (&ops, false, true);
	} else if (r_str_startswith (str, "ldnp")) {
		*op = stp (&ops, true, true);
	} else if (r_str_startswith (str, "stp")) {
		*op = stp (&ops, false, false);
	} else if (r_str_startswith (str, "ldp")) {
		*op = stp (&ops, true, false);
	} else if (r_str_startswith (str, "sub") && !r_str_startswith (str, "subg") && !r_str_startswith (str, "subp")) { // w, skip this for mte versions of sub, e.g. subg, subp ins
		*op = addsub (&ops, true, r_str_startswith (str, "subs"));
	} else if (r_str_startswith (str, "madd ")) {
		*op = math3src (&ops, 0x1b000000);
	} else if (r_str_startswith (str, "msub ")) {
		*op = math3src (&ops, 0x1b008000);
	} else if (r_str_startswith (str, "mneg ")) {
		*op = math3src (&ops, 0x1b008000); // alias of msub with Ra=xzr
	} else if (r_str_startswith (str, "smulh ")) {
		*op = math3src (&ops, 0x1b400000);
	} else if (r_str_startswith (str, "umulh ")) {
		*op = math3src (&ops, 0x1bc00000);
	} else if (r_str_startswith (str, "smaddl ")) {
		*op = math3src (&ops, 0x1b200000);
	} else if (r_str_startswith (str, "smsubl ")) {
		*op = math3src (&ops, 0x1b208000);
	} else if (r_str_startswith (str, "smnegl ")) {
		*op = math3src (&ops, 0x1b208000); // alias of smsubl with Ra=xzr
	} else if (r_str_startswith (str, "smull ")) {
		*op = math3src (&ops, 0x1b200000); // alias of smaddl with Ra=xzr
	} else if (r_str_startswith (str, "umaddl ")) {
		*op = math3src (&ops, 0x1ba00000);
	} else if (r_str_startswith (str, "umsubl ")) {
		*op = math3src (&ops, 0x1ba08000);
	} else if (r_str_startswith (str, "umnegl ")) {
		*op = math3src (&ops, 0x1ba08000); // alias of umsubl with Ra=xzr
	} else if (r_str_startswith (str, "umull ")) {
		*op = math3src (&ops, 0x1ba00000); // alias of umaddl with Ra=xzr
	} else if (r_str_startswith (str, "add x") || r_str_startswith (str, "add sp") || r_str_startswith (str, "add wsp")) {
		*op = addsub (&ops, false, false);
	} else if (r_str_startswith (str, "udiv w") || r_str_startswith (str, "div w")) {
		*op = math (&ops, 0x8c09a, false);
	} else if (r_str_startswith (str, "udiv x") || r_str_startswith (str, "div x")) {
		*op = math (&ops, 0x8c09a, true);
	} else if (r_str_startswith (str, "adc x")) {
		*op = math (&ops, 0x9a, true);
	} else if (r_str_startswith (str, "mul w")) {
		*op = math (&ops, 0x007c001b, false);
	} else if (r_str_startswith (str, "mul x")) {
		*op = math (&ops, 0x007c001b, true);
	} else if (r_str_startswith (str, "add w")) {
		*op = addsub (&ops, false, false);
#if 0
	} else if (r_str_startswith (str, "eor x")) {
		*op = math (&ops, 0x4a, true);
	} else if (r_str_startswith (str, "eor w")) {
		*op = math (&ops, 0x4a, false);
	} else if (r_str_startswith (str, "and x")) {
		*op = math (&ops, 0xa, true);
	} else if (r_str_startswith (str, "and w")) {
		*op = math (&ops, 0xa, false);
#endif
	} else if (r_str_startswith (str, "adr x")) { // w
		*op = adr (&ops, addr);
	} else if (r_str_startswith (str, "adrp ")) {
		*op = adrp (&ops, addr);
	} else if (r_str_startswith (str, "neg")) {
		*op = neg (&ops);
	} else if (!strcmp (str, "isb")) {
		*op = 0xdf3f03d5;
	} else if ((*op = hint (str)) != UT32_MAX) {
		free (ops.mnemonic);
		return true;
	}
	// mte
	// cmpp is an alias for subps
	else if (r_str_startswith (str, "cmpp") || r_str_startswith (str, "subps")) {
		*op = cmpp (&ops);
	} else if (r_str_startswith (str, "irg")) {
		*op = irg (&ops);
	} else if (r_str_startswith (str, "addg")) {
		*op = addg (&ops);
	} else if (r_str_startswith (str, "subg")) {
		*op = subg (&ops);
		/*
		 * do this check first otherwise i2 will follow the stg branch and not stgm as they start the same
		 * you could also merge these into one function and just check for the presence of the 'm', but this is quicker for now :p
		 */
	} else if (r_str_startswith (str, "stgm")) {
		*op = mte_vec (&ops, 0xd9a00000);
	} else if (r_str_startswith (str, "stzgm")) {
		*op = mte_vec (&ops, 0xd9200000);
	} else if (r_str_startswith (str, "stgp")) {
		*op = stgp (&ops);
	} else if (r_str_startswith (str, "swp")) {
		*op = swp_op (&ops);
	} else if (r_str_startswith (str, "ldadd") || r_str_startswith (str, "ldclr")
			|| r_str_startswith (str, "ldeor") || r_str_startswith (str, "ldset")
			|| r_str_startswith (str, "ldsmax") || r_str_startswith (str, "ldsmin")
			|| r_str_startswith (str, "ldumax") || r_str_startswith (str, "ldumin")
			|| r_str_startswith (str, "stadd") || r_str_startswith (str, "stclr")
			|| r_str_startswith (str, "steor") || r_str_startswith (str, "stset")
			|| r_str_startswith (str, "stsmax") || r_str_startswith (str, "stsmin")
			|| r_str_startswith (str, "stumax") || r_str_startswith (str, "stumin")) {
		*op = lse_atomic_op (&ops);
	} else if (r_str_startswith (str, "casp")) {
		*op = casp_op (&ops);
	} else if (r_str_startswith (str, "cas")) {
		*op = cas_op (&ops);
	} else if (r_str_startswith (str, "fcvtzs ") || r_str_startswith (str, "fcvtzu ")
			|| r_str_startswith (str, "fcvtns ") || r_str_startswith (str, "fcvtnu ")
			|| r_str_startswith (str, "fcvtps ") || r_str_startswith (str, "fcvtpu ")
			|| r_str_startswith (str, "fcvtms ") || r_str_startswith (str, "fcvtmu ")
			|| r_str_startswith (str, "fcvtas ") || r_str_startswith (str, "fcvtau ")) {
		*op = fcvtint_op (&ops);
	} else if (r_str_startswith (str, "ldtr") || r_str_startswith (str, "sttr")) {
		*op = ldtr_op (&ops);
	} else if (r_str_startswith (str, "cpy") || r_str_startswith (str, "set")) {
		*op = mops_op (&ops);
	} else if (r_str_startswith (str, "scvtf ") || r_str_startswith (str, "ucvtf ")) {
		*op = fcvtfix_op (&ops);
	} else if (r_str_startswith (str, "stz2g")) {
		*op = mte_ls (&ops, 0xd9e00000, false);
	} else if (r_str_startswith (str, "st2g")) {
		*op = mte_ls (&ops, 0xd9a00000, false);
	} else if (r_str_startswith (str, "stzg")) {
		*op = mte_ls (&ops, 0xd9600000, false);
	} else if (r_str_startswith (str, "stg")) {
		*op = mte_ls (&ops, 0xd9200000, false);
	} else if (r_str_startswith (str, "gmi")) {
		*op = gmi (&ops);
	} else if (r_str_startswith (str, "subp")) {
		*op = subp (&ops);
	} else if (r_str_startswith (str, "ldgm")) {
		*op = mte_vec (&ops, 0xd9e00000);
	} else if (r_str_startswith (str, "ldg")) {
		*op = mte_ls (&ops, 0xd9600000, true);
	} else if (!strcmp (str, "retab")) {
		*op = 0xff0f5fd6;
	} else if (!strcmp (str, "ret")) {
		*op = 0xc0035fd6;
	} else if (r_str_startswith (str, "msr ")) {
		*op = msr (&ops, 0);
	} else if (r_str_startswith (str, "mrs ")) {
		*op = msr (&ops, 1);
	} else if (r_str_startswith (str, "ands ")) {
		*op = logical (&ops, false, ARM_ANDS);
	} else if (r_str_startswith (str, "and ")) {
		*op = logical (&ops, false, ARM_AND);
	} else if (r_str_startswith (str, "bics ")) {
		*op = logical (&ops, true, ARM_ANDS);
	} else if (r_str_startswith (str, "bic ")) {
		*op = logical (&ops, true, ARM_AND);
	} else if (r_str_startswith (str, "eon ")) {
		*op = logical (&ops, true, ARM_EOR);
	} else if (r_str_startswith (str, "eor ")) {
		*op = logical (&ops, false, ARM_EOR);
	} else if (r_str_startswith (str, "orn ")) {
		*op = logical (&ops, true, ARM_ORR);
	} else if (r_str_startswith (str, "orr ")) {
		*op = logical (&ops, false, ARM_ORR);
#if R_ARM64_ASM_VECTOR
	} else if (R_STR_STARTSWITH_ANY (str, "sqxtn ", "uqxtn ", "sqxtun ", "fcvtxn ") && (*op = vnarrow_op (&ops)) != UT32_MAX) {
#endif
	} else if (r_str_startswith (str, "sys ") || r_str_startswith (str, "sysl ")) {
		*op = sys_op (&ops);
	} else if (r_str_startswith (str, "tcancel ")) {
		*op = tcancel_op (&ops);
	} else if (r_str_startswith (str, "crc32")) {
		*op = crc32_op (&ops);
	} else if (r_str_startswith (str, "dcps")) {
		*op = dcps_op (&ops);
	} else if (r_str_startswith (str, "svc ")) { // system level exception
		*op = exception (&ops, 0x010000d4);
	} else if (r_str_startswith (str, "hvc ")) { // hypervisor level exception
		*op = exception (&ops, 0x020000d4);
	} else if (r_str_startswith (str, "smc ")) { // secure monitor exception
		*op = exception (&ops, 0x030000d4);
	} else if (r_str_startswith (str, "brk ")) { // breakpoint
		*op = exception (&ops, 0x000020d4);
	} else if (r_str_startswith (str, "hlt ")) { // halt
		*op = exception (&ops, 0x000040d4);
	} else if (r_str_startswith (str, "b ")) {
		*op = branch (&ops, 0x14);
	} else if (r_str_startswith (str, "b.eq ") || r_str_startswith (str, "beq ")) {
		*op = bdot (&ops, 0x00000054);
	} else if (r_str_startswith (str, "b.ne ") || r_str_startswith (str, "bne ")) {
		*op = bdot (&ops, 0x01000054);
	} else if (R_STR_STARTSWITH_ANY (str, "b.hs ", "bhs ", "b.cs ", "bcs ")) {
		*op = bdot (&ops, 0x02000054);
	} else if (R_STR_STARTSWITH_ANY (str, "b.lo ", "blo ", "b.cc ", "bcc ")) {
		*op = bdot (&ops, 0x03000054);
	} else if (r_str_startswith (str, "b.mi ") || r_str_startswith (str, "bmi ")) {
		*op = bdot (&ops, 0x04000054);
	} else if (r_str_startswith (str, "b.pl ") || r_str_startswith (str, "bpl ")) {
		*op = bdot (&ops, 0x05000054);
	} else if (r_str_startswith (str, "b.vs ") || r_str_startswith (str, "bvs ")) {
		*op = bdot (&ops, 0x06000054);
	} else if (r_str_startswith (str, "b.vc ") || r_str_startswith (str, "bvc ")) {
		*op = bdot (&ops, 0x07000054);
	} else if (r_str_startswith (str, "b.hi ") || r_str_startswith (str, "bhi ")) {
		*op = bdot (&ops, 0x08000054);
	} else if (r_str_startswith (str, "b.ls ") || r_str_startswith (str, "bls ")) {
		*op = bdot (&ops, 0x09000054);
	} else if (r_str_startswith (str, "b.al ")) {
		*op = bdot (&ops, 0x0e000054);
	} else if (r_str_startswith (str, "b.nv ")) {
		*op = bdot (&ops, 0x0f000054);
	} else if (r_str_startswith (str, "bc.eq ")) {
		*op = bdot (&ops, 0x10000054);
	} else if (r_str_startswith (str, "bc.ne ")) {
		*op = bdot (&ops, 0x11000054);
	} else if (R_STR_STARTSWITH_ANY (str, "bc.hs ", "bc.cs ")) {
		*op = bdot (&ops, 0x12000054);
	} else if (R_STR_STARTSWITH_ANY (str, "bc.lo ", "bc.cc ")) {
		*op = bdot (&ops, 0x13000054);
	} else if (r_str_startswith (str, "bc.mi ")) {
		*op = bdot (&ops, 0x14000054);
	} else if (r_str_startswith (str, "bc.pl ")) {
		*op = bdot (&ops, 0x15000054);
	} else if (r_str_startswith (str, "bc.vs ")) {
		*op = bdot (&ops, 0x16000054);
	} else if (r_str_startswith (str, "bc.vc ")) {
		*op = bdot (&ops, 0x17000054);
	} else if (r_str_startswith (str, "bc.hi ")) {
		*op = bdot (&ops, 0x18000054);
	} else if (r_str_startswith (str, "bc.ls ")) {
		*op = bdot (&ops, 0x19000054);
	} else if (r_str_startswith (str, "bc.ge ")) {
		*op = bdot (&ops, 0x1a000054);
	} else if (r_str_startswith (str, "bc.lt ")) {
		*op = bdot (&ops, 0x1b000054);
	} else if (r_str_startswith (str, "bc.gt ")) {
		*op = bdot (&ops, 0x1c000054);
	} else if (r_str_startswith (str, "bc.le ")) {
		*op = bdot (&ops, 0x1d000054);
	} else if (r_str_startswith (str, "bc.al ")) {
		*op = bdot (&ops, 0x1e000054);
	} else if (r_str_startswith (str, "bc.nv ")) {
		*op = bdot (&ops, 0x1f000054);
	} else if (r_str_startswith (str, "b.ge ") || r_str_startswith (str, "bge ")) {
		*op = bdot (&ops, 0x0a000054);
	} else if (r_str_startswith (str, "b.le ") || r_str_startswith (str, "ble ")) {
		*op = bdot (&ops, 0x0d000054);
	} else if (r_str_startswith (str, "b.gt ") || r_str_startswith (str, "bgt ")) {
		*op = bdot (&ops, 0x0c000054);
	} else if (r_str_startswith (str, "b.lt ") || r_str_startswith (str, "blt ")) {
		*op = bdot (&ops, 0x0b000054);
	} else if (r_str_startswith (str, "bl ")) {
		*op = branch (&ops, 0x94);
	} else if (r_str_startswith (str, "br x")) {
		*op = branch (&ops, 0x1fd6);
	} else if (r_str_startswith (str, "blr x")) {
		*op = branch (&ops, 0x3fd6);
	} else if (r_str_startswith (str, "dmb ")) {
		*op = mem_barrier (&ops, addr, 0xbf3003d5);
	} else if (r_str_startswith (str, "dsb ")) {
		*op = mem_barrier (&ops, addr, 0x9f3003d5);
	} else if (r_str_startswith (str, "isb")) {
		*op = mem_barrier (&ops, addr, 0xdf3f03d5);
	} else if (R_STR_STARTSWITH_ANY (str, "sbfiz ", "sbfm ", "sbfx ")) {
		*op = bitfield (&ops, 0x00000013);
	} else if (R_STR_STARTSWITH_ANY (str, "ubfiz ", "ubfm ", "ubfx ")) {
		*op = bitfield (&ops, 0x00000053);
	} else if (R_STR_STARTSWITH_ANY (str, "bfi ", "bfxil ", "bfm ", "bfc ")) {
		*op = bitfield (&ops, 0x00000033);
	} else {
		*op = UT32_MAX;
	}
	free (ops.mnemonic);
	return *op != UT32_MAX;
}
