/* radare - LGPL3 - Copyright 2021-2026 - condret, slowhand99, pancake */

#include <r_util.h>

enum {
	JDH8_MW,
	JDH8_LW,
	JDH8_SW,
	JDH8_PUSH,
	JDH8_POP,
	JDH8_LDA,
	JDH8_JNZ,
	JDH8_INB,
	JDH8_OUTB,
};

static const char jdh8_regs[] = "abcdlhzf";
static const char *const jdh8_mnemonics[] = {
	"mw", "lw", "sw", "push", "pop", "lda", "jnz", "inb",
	"outb", "add", "adc", "and", "or", "nor", "cmp", "sbb",
};

static int jdh8_instruction_size(ut8 byte) {
	const bool reg = byte & 8;
	switch (byte >> 4) {
	case JDH8_LW:
	case JDH8_SW:
		return reg? 1: 3;
	case JDH8_POP:
		return 1;
	case JDH8_PUSH:
	case JDH8_JNZ:
		return reg? 1: 2;
	case JDH8_LDA:
		return 3;
	default:
		return 2;
	}
}

static char jdh8_reg(ut8 byte) {
	return toupper ((ut8)jdh8_regs[byte & 7]);
}

static char *jdh8_disassemble(const ut8 *buf) {
	const ut8 opcode = buf[0] >> 4;
	const bool reg = buf[0] & 8;
	const char dst = jdh8_reg (buf[0]);
	const char *name = jdh8_mnemonics[opcode];
	switch (opcode) {
	case JDH8_LW:
		return reg? r_str_newf ("lw %c, [HL]", dst)
			: r_str_newf ("lw %c, [0x%04x]", dst, r_read_at_le16 (buf, 1));
	case JDH8_SW:
		return reg? r_str_newf ("sw [HL], %c", dst)
			: r_str_newf ("sw [0x%04x], %c", r_read_at_le16 (buf, 1), dst);
	case JDH8_POP:
		return r_str_newf ("pop %c", dst);
	case JDH8_PUSH:
	case JDH8_JNZ:
		return reg? r_str_newf ("%s %c", name, dst): r_str_newf ("%s 0x%02x", name, buf[1]);
	case JDH8_LDA:
		return r_str_newf ("lda 0x%03x", r_read_at_le16 (buf, 1));
	case JDH8_OUTB:
		return reg? r_str_newf ("outb %c, %c", jdh8_reg (buf[1]), dst)
			: r_str_newf ("outb 0x%02x, %c", buf[1], dst);
	default:
		return reg? r_str_newf ("%s %c, %c", name, dst, jdh8_reg (buf[1]))
			: r_str_newf ("%s %c, 0x%02x", name, dst, buf[1]);
	}
}
