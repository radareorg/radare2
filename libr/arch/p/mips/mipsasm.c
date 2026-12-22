/* radare - LGPL - Copyright 2012-2026 - pancake, hakarrr, GeneralTony007 */

#include <r_util.h>

static const char *const regs[] = {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
	"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra",
	NULL
};

enum {
	NONE, RS, RT, RD, BASE, ZERO, RD_RT, FP_S, FP_T, FP_D, HWREG, CC, FP_CC,
	SHAMT, HINT, SEL, STYPE, CODE10, BREAK_HI, CODE20, EXT_SIZE, INS_SIZE,
	IMM, UIMM, BRANCH, JUMP
};

typedef struct {
	const char *name;
	ut32 word;
	ut8 fields[4];
} MipsOpcode;

#define FP_PAIR(name, fun, ...) \
	{ name ".s", 0x46000000 | fun, { __VA_ARGS__ } }, \
	{ name ".d", 0x46200000 | fun, { __VA_ARGS__ } }

#define FP_COMPARE(name, fun) \
	FP_PAIR ("c." name, fun, FP_S, FP_T), \
	FP_PAIR ("c." name, fun, FP_CC, FP_S, FP_T)

#define COP_BRANCH(name, word) \
	{ name, word, { BRANCH } }, \
	{ name, word, { CC, BRANCH } }

#define OPTIONAL_THIRD(name, word, a, b, opt) \
	{ name, word, { a, b } }, \
	{ name, word, { a, b, opt } }

static const MipsOpcode ops[] = {
	{ "nop", 0x00000000, { NONE } },
	{ "ssnop", 0x00000040, { NONE } },
	{ "ehb", 0x000000c0, { NONE } },
	{ "eret", 0x42000018, { NONE } },
	{ "deret", 0x4200001f, { NONE } },
	{ "lui", 0x3c000000, { RT, UIMM } },
	{ "sw", 0xac000000, { RT, BASE, IMM } },
	{ "sh", 0xa4000000, { RT, BASE, IMM } },
	{ "sb", 0xa0000000, { RT, BASE, IMM } },
	{ "lw", 0x8c000000, { RT, BASE, IMM } },
	{ "lh", 0x84000000, { RT, BASE, IMM } },
	{ "lb", 0x80000000, { RT, BASE, IMM } },
	{ "lbu", 0x90000000, { RT, BASE, IMM } },
	{ "lhu", 0x94000000, { RT, BASE, IMM } },
	{ "lwl", 0x88000000, { RT, BASE, IMM } },
	{ "lwr", 0x98000000, { RT, BASE, IMM } },
	{ "swl", 0xa8000000, { RT, BASE, IMM } },
	{ "swr", 0xb8000000, { RT, BASE, IMM } },
	{ "ll", 0xc0000000, { RT, BASE, IMM } },
	{ "sc", 0xe0000000, { RT, BASE, IMM } },
	{ "lwc1", 0xc4000000, { FP_T, BASE, IMM } },
	{ "lwc2", 0xc8000000, { RT, BASE, IMM } },
	{ "ldc1", 0xd4000000, { FP_T, BASE, IMM } },
	{ "ldc2", 0xd8000000, { RT, BASE, IMM } },
	{ "swc1", 0xe4000000, { FP_T, BASE, IMM } },
	{ "swc2", 0xe8000000, { RT, BASE, IMM } },
	{ "sdc1", 0xf4000000, { FP_T, BASE, IMM } },
	{ "sdc2", 0xf8000000, { RT, BASE, IMM } },
	{ "pref", 0xcc000000, { HINT, BASE, IMM } },
	{ "cache", 0xbc000000, { HINT, BASE, IMM } },

	{ "slti", 0x28000000, { RT, RS, IMM } },
	{ "sltiu", 0x2c000000, { RT, RS, IMM } },
	{ "ori", 0x34000000, { RT, RS, UIMM } },
	{ "andi", 0x30000000, { RT, RS, UIMM } },
	{ "xori", 0x38000000, { RT, RS, UIMM } },
	{ "addi", 0x20000000, { RT, RS, IMM } },
	{ "addiu", 0x24000000, { RT, RS, IMM } },

	{ "b", 0x10000000, { BRANCH } },
	{ "bnez", 0x14000000, { RS, BRANCH } },
	{ "beqz", 0x10000000, { RS, BRANCH } },
	{ "bal", 0x04110000, { BRANCH } },
	{ "bne", 0x14000000, { RS, RT, BRANCH } },
	{ "beq", 0x10000000, { RS, RT, BRANCH } },
	{ "beql", 0x50000000, { RS, RT, BRANCH } },
	{ "bnel", 0x54000000, { RS, RT, BRANCH } },
	{ "blezl", 0x58000000, { RS, BRANCH } },
	{ "bgtzl", 0x5c000000, { RS, BRANCH } },
	{ "tgei", 0x04080000, { RS, UIMM } },
	{ "tgeiu", 0x04090000, { RS, UIMM } },
	{ "tlti", 0x040a0000, { RS, UIMM } },
	{ "tltiu", 0x040b0000, { RS, UIMM } },
	{ "teqi", 0x040c0000, { RS, UIMM } },
	{ "tnei", 0x040e0000, { RS, UIMM } },
	{ "bltzl", 0x04020000, { RS, BRANCH } },
	{ "bgezl", 0x04030000, { RS, BRANCH } },
	{ "bltzall", 0x04120000, { RS, BRANCH } },
	{ "bgezall", 0x04130000, { RS, BRANCH } },
	{ "bgez", 0x04010000, { RS, BRANCH } },
	{ "bgezal", 0x04110000, { RS, BRANCH } },
	{ "bltzal", 0x04100000, { RS, BRANCH } },
	{ "bgtz", 0x1c000000, { RS, BRANCH } },
	{ "blez", 0x18000000, { RS, BRANCH } },
	{ "bltz", 0x04000000, { RS, BRANCH } },

	{ "syscall", 0x0000000c, { NONE } },
	{ "syscall", 0x0000000c, { CODE20 } },
	{ "break", 0x0000000d, { NONE } },
	{ "break", 0x0000000d, { BREAK_HI } },
	{ "break", 0x0000000d, { BREAK_HI, CODE10 } },
	{ "sdbbp", 0x7000003f, { NONE } },
	{ "sdbbp", 0x7000003f, { CODE20 } },
	{ "nor", 0x00000027, { RD, RS, RT } },
	{ "or", 0x00000025, { RD, RS, RT } },
	{ "xor", 0x00000026, { RD, RS, RT } },
	{ "and", 0x00000024, { RD, RS, RT } },
	{ "sll", 0x00000000, { RD, RT, SHAMT } },
	{ "sllv", 0x00000004, { RD, RT, RS } },
	{ "slt", 0x0000002a, { RD, RS, RT } },
	{ "sltu", 0x0000002b, { RD, RS, RT } },
	{ "sra", 0x00000003, { RD, RT, SHAMT } },
	{ "srl", 0x00000002, { RD, RT, SHAMT } },
	{ "srlv", 0x00000006, { RD, RT, RS } },
	{ "srav", 0x00000007, { RD, RT, RS } },
	{ "add", 0x00000020, { RD, RS, RT } },
	{ "move", 0x00000021, { RD, RS } },
	{ "addu", 0x00000021, { RD, RS, RT } },
	{ "sub", 0x00000022, { RD, RS, RT } },
	{ "subu", 0x00000023, { RD, RS, RT } },
	{ "mult", 0x00000018, { RS, RT } },
	{ "multu", 0x00000019, { RS, RT } },
	{ "div", 0x0000001a, { RS, RT } },
	{ "div", 0x0000001a, { ZERO, RS, RT } },
	{ "divu", 0x0000001b, { RS, RT } },
	{ "divu", 0x0000001b, { ZERO, RS, RT } },
	{ "mfhi", 0x00000010, { RD } },
	{ "mflo", 0x00000012, { RD } },
	{ "mthi", 0x00000011, { RS } },
	{ "mtlo", 0x00000013, { RS } },
	{ "jalr", 0x0000f809, { RS } },
	{ "jalr", 0x00000009, { RD, RS } },
	{ "jr", 0x00000008, { RS } },
	{ "jal", 0x0c000000, { JUMP } },
	{ "jalx", 0x74000000, { JUMP } },
	{ "j", 0x08000000, { JUMP } },

	{ "rotr", 0x00200002, { RD, RT, SHAMT } },
	{ "rotrv", 0x00000046, { RD, RT, RS } },
	{ "mul", 0x70000002, { RD, RS, RT } },
	{ "madd", 0x70000000, { RS, RT } },
	{ "maddu", 0x70000001, { RS, RT } },
	{ "msub", 0x70000004, { RS, RT } },
	{ "msubu", 0x70000005, { RS, RT } },
	{ "clz", 0x70000020, { RD_RT, RS } },
	{ "clo", 0x70000021, { RD_RT, RS } },
	{ "ext", 0x7c000000, { RT, RS, SHAMT, EXT_SIZE } },
	{ "ins", 0x7c000004, { RT, RS, SHAMT, INS_SIZE } },
	{ "wsbh", 0x7c0000a0, { RD, RT } },
	{ "seb", 0x7c000420, { RD, RT } },
	{ "seh", 0x7c000620, { RD, RT } },
	{ "rdhwr", 0x7c00003b, { RT, HWREG } },
	{ "movf", 0x00000001, { RD, RS, CC } },
	{ "movt", 0x00010001, { RD, RS, CC } },
	{ "movz", 0x0000000a, { RD, RS, RT } },
	{ "movn", 0x0000000b, { RD, RS, RT } },
	{ "sync", 0x0000000f, { NONE } },
	{ "sync", 0x0000000f, { STYPE } },
	OPTIONAL_THIRD ("tge", 0x00000030, RS, RT, CODE10),
	OPTIONAL_THIRD ("tgeu", 0x00000031, RS, RT, CODE10),
	OPTIONAL_THIRD ("tlt", 0x00000032, RS, RT, CODE10),
	OPTIONAL_THIRD ("tltu", 0x00000033, RS, RT, CODE10),
	OPTIONAL_THIRD ("teq", 0x00000034, RS, RT, CODE10),
	OPTIONAL_THIRD ("tne", 0x00000036, RS, RT, CODE10),

	OPTIONAL_THIRD ("mfc0", 0x40000000, RT, RD, SEL),
	OPTIONAL_THIRD ("mtc0", 0x40800000, RT, RD, SEL),
	OPTIONAL_THIRD ("mfhc0", 0x40400000, RT, RD, SEL),
	OPTIONAL_THIRD ("mthc0", 0x40c00000, RT, RD, SEL),
	{ "mfhc1", 0x44600000, { RT, FP_S } },
	{ "mthc1", 0x44e00000, { RT, FP_S } },
	{ "mfc1", 0x44000000, { RT, FP_S } },
	{ "cfc1", 0x44400000, { RT, FP_S } },
	{ "mtc1", 0x44800000, { RT, FP_S } },
	{ "ctc1", 0x44c00000, { RT, FP_S } },

	COP_BRANCH ("bc0f", 0x41000000),
	COP_BRANCH ("bc0t", 0x41010000),
	COP_BRANCH ("bc0fl", 0x41020000),
	COP_BRANCH ("bc0tl", 0x41030000),
	COP_BRANCH ("bc1f", 0x45000000),
	COP_BRANCH ("bc1t", 0x45010000),
	COP_BRANCH ("bc1fl", 0x45020000),
	COP_BRANCH ("bc1tl", 0x45030000),
	COP_BRANCH ("bc2f", 0x49000000),
	COP_BRANCH ("bc2t", 0x49010000),
	COP_BRANCH ("bc2fl", 0x49020000),
	COP_BRANCH ("bc2tl", 0x49030000),

	FP_PAIR ("add", 0, FP_D, FP_S, FP_T),
	FP_PAIR ("sub", 1, FP_D, FP_S, FP_T),
	FP_PAIR ("mul", 2, FP_D, FP_S, FP_T),
	FP_PAIR ("div", 3, FP_D, FP_S, FP_T),
	FP_PAIR ("sqrt", 4, FP_D, FP_S),
	FP_PAIR ("abs", 5, FP_D, FP_S),
	FP_PAIR ("mov", 6, FP_D, FP_S),
	FP_PAIR ("neg", 7, FP_D, FP_S),
	FP_PAIR ("round.w", 12, FP_D, FP_S),
	FP_PAIR ("trunc.w", 13, FP_D, FP_S),
	FP_PAIR ("ceil.w", 14, FP_D, FP_S),
	FP_PAIR ("floor.w", 15, FP_D, FP_S),
	{ "cvt.d.s", 0x46000021, { FP_D, FP_S } },
	{ "cvt.w.s", 0x46000024, { FP_D, FP_S } },
	{ "cvt.s.d", 0x46200020, { FP_D, FP_S } },
	{ "cvt.w.d", 0x46200024, { FP_D, FP_S } },
	{ "cvt.s.w", 0x46800020, { FP_D, FP_S } },
	{ "cvt.d.w", 0x46800021, { FP_D, FP_S } },
	FP_COMPARE ("f", 48),
	FP_COMPARE ("un", 49),
	FP_COMPARE ("eq", 50),
	FP_COMPARE ("ueq", 51),
	FP_COMPARE ("olt", 52),
	FP_COMPARE ("ult", 53),
	FP_COMPARE ("ole", 54),
	FP_COMPARE ("ule", 55),
	FP_COMPARE ("sf", 56),
	FP_COMPARE ("ngle", 57),
	FP_COMPARE ("seq", 58),
	FP_COMPARE ("ngl", 59),
	FP_COMPARE ("lt", 60),
	FP_COMPARE ("nge", 61),
	FP_COMPARE ("le", 62),
	FP_COMPARE ("ngt", 63),
	{ NULL }
};

static const MipsOpcode mips64_ops[] = {
	{ "lwu", 0x9c000000, { RT, BASE, IMM } },
	{ "ld", 0xdc000000, { RT, BASE, IMM } },
	{ "sd", 0xfc000000, { RT, BASE, IMM } },
	{ "ldl", 0x68000000, { RT, BASE, IMM } },
	{ "ldr", 0x6c000000, { RT, BASE, IMM } },
	{ "sdl", 0xb0000000, { RT, BASE, IMM } },
	{ "sdr", 0xb4000000, { RT, BASE, IMM } },
	{ "lld", 0xd0000000, { RT, BASE, IMM } },
	{ "scd", 0xf0000000, { RT, BASE, IMM } },

	{ "daddi", 0x60000000, { RT, RS, IMM } },
	{ "daddiu", 0x64000000, { RT, RS, IMM } },

	{ "dadd", 0x0000002c, { RD, RS, RT } },
	{ "daddu", 0x0000002d, { RD, RS, RT } },
	{ "dsub", 0x0000002e, { RD, RS, RT } },
	{ "dsubu", 0x0000002f, { RD, RS, RT } },
	{ "dsll", 0x00000038, { RD, RT, SHAMT } },
	{ "dsrl", 0x0000003a, { RD, RT, SHAMT } },
	{ "dsra", 0x0000003b, { RD, RT, SHAMT } },
	{ "dsll32", 0x0000003c, { RD, RT, SHAMT } },
	{ "dsrl32", 0x0000003e, { RD, RT, SHAMT } },
	{ "dsra32", 0x0000003f, { RD, RT, SHAMT } },
	{ "dsllv", 0x00000014, { RD, RT, RS } },
	{ "dsrlv", 0x00000016, { RD, RT, RS } },
	{ "dsrav", 0x00000017, { RD, RT, RS } },
	{ "dmult", 0x0000001c, { RS, RT } },
	{ "dmultu", 0x0000001d, { RS, RT } },
	{ "ddiv", 0x0000001e, { RS, RT } },
	{ "ddiv", 0x0000001e, { ZERO, RS, RT } },
	{ "ddivu", 0x0000001f, { RS, RT } },
	{ "ddivu", 0x0000001f, { ZERO, RS, RT } },
	{ "dmfc1", 0x44200000, { RT, FP_S } },
	{ "dmtc1", 0x44a00000, { RT, FP_S } },
	{ NULL }
};

static bool getnum(const char *p, ut64 *value) {
	if (!*p || *p == '-' || *p == '+') {
		return false;
	}
	const size_t len = strlen (p);
	const char suffix = p[len - 1];
	if (r_str_startswith (p, "0b") && suffix != 'h') {
		const size_t bits = len - 2 - r_str_char_count (p + 2, '_');
		if (!bits || bits > 64 || p[2 + strspn (p + 2, "01_")]) {
			return false;
		}
	} else if (*p == '0' && (p[1] == 'o' || p[1] == 't')) {
		const char *digits = p[1] == 'o'? "01234567": "012";
		if (!p[2] || p[2 + strspn (p + 2, digits)]) {
			return false;
		}
	} else if (r_str_startswith (p, "1u")) {
		if (!r_str_cmp_list ("8,16,32,64", p + 2, ',')) {
			return false;
		}
	} else if (isdigit ((ut8)*p)) {
		// The decimal fallback in r_num_get_err can stop at trailing characters.
		const char *tail = p + strspn (p, "0123456789");
		if (*tail && !(*p == '0' && strchr ("xX_", p[1]))
				&& !strchr (p, ':') && !strchr ("hobtKkMmGg", suffix)) {
			return false;
		}
	}
	const char *error = NULL;
	*value = r_num_get_err (NULL, p, &error);
	return !error;
}

static bool getreg(const char *arg, int field, ut64 *value) {
	const char *p = r_str_skip_prefix (arg, "$");
	if (field == CC || field == FP_CC) {
		p = r_str_skip_prefix (p, *p == 'f'? "fcc": "cc");
	} else if (field >= FP_S && field <= FP_D) {
		p = r_str_skip_prefix (p, "f");
	} else if (field != HWREG && !isdigit ((ut8)*p)) {
		if (!strcmp (p, "fp")) {
			*value = 30;
			return true;
		}
		int i;
		for (i = 0; regs[i]; i++) {
			if (!strcmp (p, regs[i])) {
				*value = i;
				return true;
			}
		}
		return false;
	}
	return isdigit ((ut8)*p) && getnum (p, value);
}

static bool encode_target(ut32 *word, int field, ut64 value, bool negative, ut64 pc, int bits) {
	const ut64 mask = bits == 64? UT64_MAX: UT32_MAX;
	if (value > (negative? (mask >> 1) + 1: mask) || (value & 3)) {
		return false;
	}
	const ut64 target = negative? (-value & mask): value;
	const ut64 next = (pc + 4) & mask;
	if (field == JUMP) {
		if ((target >> 28) != (next >> 28)) {
			return false;
		}
		*word |= (target & 0x0fffffff) >> 2;
	} else {
		// Branch offsets are signed word counts from the delay slot.
		const st64 delta = bits == 64? (st64)(target - next): (st32)(target - next);
		if (delta % 4 || delta < ST16_MIN * 4 || delta > ST16_MAX * 4) {
			return false;
		}
		*word |= (ut16)(delta / 4);
	}
	return true;
}

static bool encode_operand(ut32 *word, int field, const char *arg, ut64 pc, int bits) {
	static const struct {
		ut8 shift;
		ut8 width;
	} fields[] = {
		[RS] = { 21, 5 }, [RT] = { 16, 5 }, [RD] = { 11, 5 }, [BASE] = { 21, 5 },
		[ZERO] = { 0, 0 }, [FP_S] = { 11, 5 }, [FP_T] = { 16, 5 }, [FP_D] = { 6, 5 },
		[SHAMT] = { 6, 5 }, [HINT] = { 16, 5 }, [SEL] = { 0, 3 },
		[STYPE] = { 6, 5 }, [CODE10] = { 6, 10 }, [BREAK_HI] = { 16, 10 },
		[CODE20] = { 6, 20 }, [RD_RT] = { 11, 5 }, [HWREG] = { 11, 5 },
		[EXT_SIZE] = { 11, 5 }, [INS_SIZE] = { 11, 5 },
		[CC] = { 18, 3 }, [FP_CC] = { 8, 3 }
	};
	ut64 value;
	if (field >= RS && field <= FP_CC) {
		if (!getreg (arg, field, &value)) {
			return false;
		}
	} else {
		const bool negative = *arg == '-';
		if (!getnum (arg + negative, &value)) {
			return false;
		}
		if (field == BRANCH || field == JUMP) {
			return encode_target (word, field, value, negative, pc, bits);
		}
		if (field == IMM || field == UIMM) {
			const ut64 max = field == IMM? ST16_MAX: UT16_MAX;
			if (value > (negative? 0x8000: max)) {
				return false;
			}
			*word |= (ut16)(negative? -value: value);
			return true;
		}
		if (negative && (field != SHAMT || value)) {
			return false;
		}
	}
	if (field == EXT_SIZE || field == INS_SIZE) {
		const ut32 pos = (*word >> 6) & 31;
		if (!value || value > 32 - pos) {
			return false;
		}
		// INS stores the last bit index, EXT stores the width minus one.
		value = (value - 1) + (field == INS_SIZE? pos: 0);
	}
	if (value >= (1ULL << fields[field].width)) {
		return false;
	}
	if (field == RD_RT) {
		*word |= (ut32)value << 16;
	}
	*word |= (ut32)value << fields[field].shift;
	return true;
}

static const MipsOpcode *find_opcode(const MipsOpcode *op, const char *name, int count) {
	for (; op->name; op++) {
		if (*op->name != *name || strcmp (op->name + 1, name + 1)) {
			continue;
		}
		if ((count && !op->fields[count - 1]) || (count < R_ARRAY_SIZE (op->fields) && op->fields[count])) {
			continue;
		}
		return op;
	}
	return NULL;
}

static bool assemble(char *text, ut64 pc, ut32 *word, int bits) {
	const char *whitespace = " \t\r\n\v\f";
	const char *name = r_str_tok_r (text, whitespace, &text);
	if (!name) {
		return false;
	}
	char *base = strchr (text, '(');
	if (base) {
		*base++ = 0;
		char *end = strchr (base, ')');
		if (!end || *r_str_trim_head_ro (end + 1)) {
			return false;
		}
		*end = 0;
		base = r_str_trim_nc (base);
	}
	const char *args[4];
	int count = 0;
	text += strspn (text, whitespace);
	while (*text) {
		if (*text == ',' || count == R_ARRAY_SIZE (args)) {
			return false;
		}
		args[count++] = text;
		char *end = text + strcspn (text, " \t\r\n\v\f,");
		text = end + strspn (end, whitespace);
		if (*text == ',') {
			text++;
			text += strspn (text, whitespace);
			if (!*text && (!base || count != 1)) {
				return false;
			}
		}
		*end = 0;
	}
	if (base) {
		if (count < 1 || count > 2 || !*base) {
			return false;
		}
		args[2] = count == 2? args[1]: "0";
		args[1] = base;
		count = 3;
	}
	const MipsOpcode *op = find_opcode (ops, name, count);
	if (!op && bits == 64) {
		op = find_opcode (mips64_ops, name, count);
	}
	if (!op || (base && op->fields[1] != BASE)) {
		return false;
	}
	*word = op->word;
	int i;
	for (i = 0; i < count; i++) {
		if (!encode_operand (word, op->fields[i], args[i], pc, bits)) {
			return false;
		}
	}
	return true;
}

R_IPI bool mips_assemble(const char *str, ut64 pc, ut32 *word, int bits) {
	char local[128];
	const size_t len = strlen (str) + 1;
	char *text = len <= sizeof (local)? memcpy (local, str, len): strdup (str);
	bool ok = text && assemble (text, pc, word, bits);
	if (text != local) {
		free (text);
	}
	return ok;
}
