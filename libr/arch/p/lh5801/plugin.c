/* radare2, Sharp LH5801 assembler and disassembler.
 * (C) Copyright 2014-2015 jn, published under the LGPLv3 */

#include "./lh5801.c"
#include <r_arch.h>

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	if (!op || op->size < 1) {
		return false;
	}
	struct lh5801_insn insn = {0};
	const int consumed = lh5801_decode (&insn, op->bytes, op->size);
	if (consumed < 1) {
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = strdup ("invalid");
		}
		op->size = 1;
		return false;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		const int buf_len = 128;
		char *buf_asm = calloc (buf_len, 1);
		if (buf_asm) {
			lh5801_print_insn (buf_asm, buf_len, &insn);
			op->mnemonic = buf_asm;
		}
	}
	op->size = consumed;
	//op->payload = lh5801_insn_descs[insn.type].format & 3;
	// ^ MAYBE?
	return op->size > 0;
}

static bool operand_matches(const char *operand, const char *expected) {
	const size_t length = strlen (expected);
	return !r_str_ncasecmp (operand, expected, length) && !*r_str_trim_head_ro (operand + length);
}

static bool parse_immediate(const char *operand, ut16 max, ut16 *value) {
	const char *token_end = operand + strcspn (operand, " \t\r\n");
	if (token_end == operand || !isxdigit ((ut8) *operand) || *r_str_trim_head_ro (token_end)) {
		return false;
	}
	const bool hex = token_end[-1] == 'h' || token_end[-1] == 'H';
	char *end;
	const unsigned long number = strtoul (operand, &end, hex? 16: 0);
	if (end == operand || end != token_end - hex || number > max) {
		return false;
	}
	*value = number;
	return true;
}

static bool encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	const char *text = r_str_trim_head_ro (r_str_get (op->mnemonic));
	const size_t mnemonic_length = strcspn (text, " \t\r\n");
	if (mnemonic_length != 3) {
		return false;
	}
	const char *operand = r_str_trim_head_ro (text + mnemonic_length);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (lh5801_insn_descs); i++) {
		const struct lh5801_insn_desc *desc = &lh5801_insn_descs[i];
		if (r_str_ncasecmp (text, lh5801_insn_class_descs[desc->iclass].mnem, mnemonic_length)) {
			continue;
		}
		ut8 opcode = desc->opcode;
		ut16 immediate = 0;
		bool fd = (desc->format & LH5801_IFMT_FD_MASK) == LH5801_IFMT_FD_YES;
		switch (desc->format & ~LH5801_IFMT_FD_MASK) {
		case LH5801_IFMT_IMM0:
			if (*operand) {
				continue;
			}
			break;
		case LH5801_IFMT_AREG:
			if (!operand_matches (operand, "a")) {
				continue;
			}
			break;
		case LH5801_IFMT_XREG | LH5801_IFMT_RMEM:
			fd = *operand == '#';
			if (!operand_matches (operand + fd, "(x)")) {
				continue;
			}
			break;
		case LH5801_IFMT_IMM1:
			if (!parse_immediate (operand, UT8_MAX, &immediate)) {
				continue;
			}
			break;
		case LH5801_IFMT_IMM2 | LH5801_IFMT_SREG: {
			if (*operand != 's' && *operand != 'S') {
				continue;
			}
			const char *comma = r_str_trim_head_ro (operand + 1);
			if (*comma != ',' || !parse_immediate (r_str_trim_head_ro (comma + 1), UT16_MAX, &immediate)) {
				continue;
			}
			break;
		}
		case LH5801_IFMT_VEJ:
			if (!parse_immediate (operand, UT8_MAX, &immediate) || !lh5801_is_vej (immediate)) {
				continue;
			}
			opcode = immediate;
			break;
		default:
			continue;
		}
		ut8 bytes[4];
		int size = 0;
		if (fd) {
			bytes[size++] = 0xfd;
		}
		bytes[size++] = opcode;
		const int immediate_size = LH5801_IFMT_IMMS (desc->format);
		if (immediate_size == 2) {
			bytes[size++] = immediate >> 8;
		}
		if (immediate_size) {
			bytes[size++] = immediate;
		}
		return r_anal_op_set_bytes (op, op->addr, bytes, size);
	}
	return false;
}

static int info(RArchSession *as, ut32 q) {
	return 0;
}

static char* regs(RArchSession *as) {
	const char *reg =
		"=PC	PC\n"
		"=A0	A\n"
		"=A1	UH\n"
		"=A2	UL\n"
		"=A3	XH\n"
		"=A4	XL\n"
		"=A5	YH\n"
		"=A6	YL\n"

		"gpr	PC	.16	0	0\n"
		"gpr	A	.8	2	0\n"
		"flg	F	.8	3	0\n"
		"flg	H	.1	4.4	0\n"
		"flg	V	.1	4.5	0\n"
		"flg	Z	.1	4.6	0\n"
		"flg	C	.1	4.8	0\n"
		"gpr	U	.16	4	0\n"
		"gpr	UH	.8	4	0\n"
		"gpr	UL	.8	5	0\n"
		"gpr	X	.16	6	0\n"
		"gpr	XH	.8	6	0\n"
		"gpr	XL	.8	7	0\n"
		"gpr	Y	.16	8	0\n"
		"gpr	YH	.8	8	0\n"
		"gpr	YL	.8	9	0\n";

	return strdup (reg);
}

const RArchPlugin r_arch_plugin_lh5801 = {
	.meta = {
		.name = "lh5801",
		.author = "jn",
		.license = "LGPL-3.0-only",
		.desc = "SHARP LH5801 microprocessor",
	},
	.arch = "LH5801",
	.bits = R_SYS_BITS_PACK1 (8),
	.endian = R_SYS_ENDIAN_NONE,
	.decode = &decode,
	.encode = &encode,
	.info = info,
	.regs = regs,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_lh5801,
	.version = R2_VERSION
};
#endif
