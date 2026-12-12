/* radare - Copyright 2012-2022 - pancake */

#include <r_util.h>

static const char *const regs[33] = {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
	"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra",
	NULL
};

typedef struct {
	const char *name;
	char type;
	st8 args;
	st8 n;
	ut8 x;
} MipsOpcode;

static const MipsOpcode ops[] = {
	{ "nop", 'N', 0, 0, 0 },
	{ "lui", 'I', 2, 15, 0 },
	{ "sw", 'I', 3, 43, 0 },
	{ "sh", 'I', 3, 41, 0 },
	{ "sb", 'I', 3, 40, 0 },
	{ "lw", 'I', 3, 35, 0 },
	{ "lh", 'I', 3, 33, 0 },
	{ "lb", 'I', 3, 32, 0 },
	{ "lbu", 'I', 3, 36, 0 },
	{ "lhu", 'I', 3, 37, 0 },
	{ "lwl", 'I', 3, 34, 0 },
	{ "lwr", 'I', 3, 38, 0 },
	{ "swl", 'I', 3, 42, 0 },
	{ "swr", 'I', 3, 46, 0 },
	{ "ll", 'I', 3, 48, 0 },
	{ "sc", 'I', 3, 56, 0 },
	{ "lwc1", 'I', 3, 49, 0 },
	{ "lwc2", 'I', 3, 50, 0 },
	{ "ldc1", 'I', 3, 53, 0 },
	{ "ldc2", 'I', 3, 54, 0 },
	{ "swc1", 'I', 3, 57, 0 },
	{ "swc2", 'I', 3, 58, 0 },
	{ "sdc1", 'I', 3, 61, 0 },
	{ "sdc2", 'I', 3, 62, 0 },
	{ "pref", 'I', 3, 51, 0 },
	{ "cache", 'I', 3, 47, 0 },
	{ "slti", 'I', 3, 10, 0 },
	{ "sltiu", 'I', 3, 11, 0 },
	{ "ori", 'I', 3, 13, 0 },
	{ "andi", 'I', 3, 12, 0 },
	{ "xori", 'I', 3, 14, 0 },
	{ "addi", 'I', 3, 8, 0 },
	{ "addiu", 'I', 3, 9, 0 },
	{ "b", 'B', -1, 4, 0 },
	{ "bnez", 'B', 2, 5, 0 },
	{ "beqz", 'B', 2, 4, 0 },
	{ "bal", 'B', -1, -1, 17 },
	{ "bne", 'B', 3, 5, 0 },
	{ "beq", 'B', 3, 4, 0 },
	{ "beql", 'B', 3, 20, 0 },
	{ "bnel", 'B', 3, 21, 0 },
	{ "blezl", 'B', -2, 22, 0 },
	{ "bgtzl", 'B', -2, 23, 0 },
	{ "tgei", 'I', -2, -1, 8 },
	{ "tgeiu", 'I', -2, -1, 9 },
	{ "tlti", 'I', -2, -1, 10 },
	{ "tltiu", 'I', -2, -1, 11 },
	{ "teqi", 'I', -2, -1, 12 },
	{ "tnei", 'I', -2, -1, 14 },
	{ "bltzl", 'B', -2, -1, 2 },
	{ "bgezl", 'B', -2, -1, 3 },
	{ "bltzall", 'B', -2, -1, 18 },
	{ "bgezall", 'B', -2, -1, 19 },
	{ "bgez", 'B', -2, -1, 1 },
	{ "bgezal", 'B', -2, -1, 17 },
	{ "bltzal", 'B', -2, -1, 16 },
	{ "bgtz", 'B', -2, 7, 0 },
	{ "blez", 'B', -2, 6, 0 },
	{ "bltz", 'B', -2, 1, 0 },
	{ "syscall", 'R', 0, 12, 0 },
	{ "break", 'R', 0, 13, 0 },
	{ "nor", 'R', 3, 39, 0 },
	{ "or", 'R', 3, 37, 0 },
	{ "xor", 'R', 3, 38, 0 },
	{ "and", 'R', 3, 36, 0 },
	{ "sll", 'R', -3, 0, 0 },
	{ "sllv", 'R', -3, -4, 0 },
	{ "slt", 'R', 3, 42, 0 },
	{ "sltu", 'R', 3, 43, 0 },
	{ "sra", 'R', -3, 3, 0 },
	{ "srl", 'R', -3, 2, 0 },
	{ "srlv", 'R', -3, -6, 0 },
	{ "srav", 'R', -3, -7, 0 },
	{ "add", 'R', 3, 32, 0 },
	{ "move", 'R', -2, 33, 0 },
	{ "addu", 'R', 3, 33, 0 },
	{ "sub", 'R', 3, 34, 0 },
	{ "subu", 'R', 3, 35, 0 },
	{ "mult", 'R', 2, 24, 0 },
	{ "multu", 'R', 2, 25, 0 },
	{ "div", 'R', 2, 26, 0 },
	{ "divu", 'R', 2, 27, 0 },
	{ "mfhi", 'R', -1, 16, 0 },
	{ "mflo", 'R', -1, 18, 0 },
	{ "mthi", 'R', 1, 17, 0 },
	{ "mtlo", 'R', 1, 19, 0 },
	{ "jalr", 'R', -2, 9, 0 },
	{ "jr", 'R', 1, 8, 0 },
	{ "jal", 'J', 1, 3, 0 },
	{ "jalx", 'J', 1, 29, 0 },
	{ "j", 'J', 1, 2, 0 },

	{ "lwu", 'I', 3, 39, 0 },
	{ "ld", 'I', 3, 55, 0 },
	{ "sd", 'I', 3, 63, 0 },
	{ "ldl", 'I', 3, 26, 0 },
	{ "ldr", 'I', 3, 27, 0 },
	{ "sdl", 'I', 3, 44, 0 },
	{ "sdr", 'I', 3, 45, 0 },
	{ "lld", 'I', 3, 52, 0 },
	{ "scd", 'I', 3, 60, 0 },
	{ "daddi", 'I', 3, 24, 0 },
	{ "daddiu", 'I', 3, 25, 0 },
	{ "movz", 'R', 3, 10, 0 },
	{ "movn", 'R', 3, 11, 0 },
	{ "sync", 'R', 0, 15, 0 },
	{ "dadd", 'R', 3, 44, 0 },
	{ "daddu", 'R', 3, 45, 0 },
	{ "dsub", 'R', 3, 46, 0 },
	{ "dsubu", 'R', 3, 47, 0 },
	{ "dsll", 'R', -3, 56, 0 },
	{ "dsrl", 'R', -3, 58, 0 },
	{ "dsra", 'R', -3, 59, 0 },
	{ "dsll32", 'R', -3, 60, 0 },
	{ "dsrl32", 'R', -3, 62, 0 },
	{ "dsra32", 'R', -3, 63, 0 },
	{ "dsllv", 'R', -3, -20, 0 },
	{ "dsrlv", 'R', -3, -22, 0 },
	{ "dsrav", 'R', -3, -23, 0 },
	{ "dmult", 'R', 2, 28, 0 },
	{ "dmultu", 'R', 2, 29, 0 },
	{ "ddiv", 'D', 2, 30, 0 },
	{ "ddivu", 'D', 2, 31, 0 },
	{ "tge", 'R', 2, 48, 0 },
	{ "tgeu", 'R', 2, 49, 0 },
	{ "tlt", 'R', 2, 50, 0 },
	{ "tltu", 'R', 2, 51, 0 },
	{ "teq", 'R', 2, 52, 0 },
	{ "tne", 'R', 2, 54, 0 },
	{ "mfc0", 'M', 2, 16, 0 },
	{ "mtc0", 'M', 2, 16, 4 },
	{ "mfc1", 'M', 2, 17, 0 },
	{ "dmfc1", 'M', 2, 17, 1 },
	{ "cfc1", 'M', 2, 17, 2 },
	{ "mtc1", 'M', 2, 17, 4 },
	{ "dmtc1", 'M', 2, 17, 5 },
	{ "ctc1", 'M', 2, 17, 6 },
	{ "add.s", 'F', 3, 0, 16 },
	{ "add.d", 'F', 3, 0, 17 },
	{ "sub.s", 'F', 3, 1, 16 },
	{ "sub.d", 'F', 3, 1, 17 },
	{ "mul.s", 'F', 3, 2, 16 },
	{ "mul.d", 'F', 3, 2, 17 },
	{ "div.s", 'F', 3, 3, 16 },
	{ "div.d", 'F', 3, 3, 17 },
	{ "sqrt.s", 'F', 2, 4, 16 },
	{ "sqrt.d", 'F', 2, 4, 17 },
	{ "abs.s", 'F', 2, 5, 16 },
	{ "abs.d", 'F', 2, 5, 17 },
	{ "mov.s", 'F', 2, 6, 16 },
	{ "mov.d", 'F', 2, 6, 17 },
	{ "neg.s", 'F', 2, 7, 16 },
	{ "neg.d", 'F', 2, 7, 17 },
	{ "trunc.w.s", 'F', 2, 13, 16 },
	{ "trunc.w.d", 'F', 2, 13, 17 },
	{ "cvt.d.s", 'F', 2, 33, 16 },
	{ "cvt.w.s", 'F', 2, 36, 16 },
	{ "cvt.s.d", 'F', 2, 32, 17 },
	{ "cvt.w.d", 'F', 2, 36, 17 },
	{ "cvt.s.w", 'F', 2, 32, 20 },
	{ "cvt.d.w", 'F', 2, 33, 20 },
	{ NULL }
};

// every field of the encoded word has a fixed width, so check the value against
// it before it is shifted into place
static bool mips_field(ut64 v, int bits) {
	return v <= ((1ULL << bits) - 1);
}

static int mips_r(ut8 *b, int op, int rs, int rt, int rd, int sa, int fun) {
	if (!mips_field (op, 6) || !mips_field (rs, 5) || !mips_field (rt, 5)
			|| !mips_field (rd, 5) || !mips_field (sa, 5) || !mips_field (fun, 6)) {
		return -1;
	}
	r_write_le32 (b, ((ut32)op << 26) | (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | fun);
	return 4;
}

static int mips_i(ut8 *b, int op, int rs, int rt, ut64 imm64, int is_branch, ut64 pc, int bits) {
	ut16 imm = (ut16)imm64;
	if (!mips_field (op, 6) || !mips_field (rs, 5) || !mips_field (rt, 5)) {
		return -1;
	}
	// the immediate is a 16-bit field, signed or unsigned depending on the opcode
	if (!is_branch && ((st64)imm64 < -32768 || (st64)imm64 > 65535)) {
		return -1;
	}
	if (is_branch) {
		// the offset counts instructions from the one after the branch, keep the full width target
		const ut64 mask = bits == 64? UT64_MAX: 0xffffffffULL;
		if (imm64 & ~mask) {
			return -1;
		}
		const st64 delta = (st64)((imm64 - (pc + 4)) & mask);
		const st64 sdelta = bits == 64? delta: (st64)(st32)delta;
		if (sdelta % 4 || sdelta < -0x20000 || sdelta > 0x1fffc) {
			// misaligned or out of range
			return -1;
		}
		imm = (ut16)(sdelta / 4);
	}
	r_write_le32 (b, ((ut32)op << 26) | (rs << 21) | (rt << 16) | imm);
	return 4;
}

static int mips_j(ut8 *b, int op, ut64 target, ut64 pc, int bits) {
	// the target is a word address inside the 256MB region of the delay slot
	const ut64 mask = bits == 64? UT64_MAX: 0xffffffffULL;
	if (!mips_field (op, 6) || (target & ~mask) || (target & 3) || (target & ~0x0fffffffULL) != (((pc + 4) & mask) & ~0x0fffffffULL)) {
		return -1;
	}
	r_write_le32 (b, ((ut32)op << 26) | ((ut32)(target & 0x0fffffff) >> 2));
	return 4;
}

static bool getnum(const char *p, ut64 *value) {
	if (!*p || *p == '-' || *p == '+') {
		return false;
	}
	const char suffix = p[strlen (p) - 1];
	if (*p == '0' && p[1] && p[2]) {
		const char *digits = NULL;
		switch (p[1]) {
		case 'b': digits = suffix == 'h'? NULL: "01_"; break;
		case 't': digits = "012"; break;
		case 'o': digits = "01234567"; break;
		}
		if (digits && p[2 + strspn (p + 2, digits)]) {
			return false;
		}
	}
	const char *error = NULL;
	const ut64 number = r_num_get_err (NULL, p, &error);
	if (error) {
		return false;
	}
	if (isdigit ((ut8)*p)) {
		// The decimal fallback in r_num_get_err can stop at trailing characters.
		const char *tail = p + strspn (p, "0123456789");
		if (*tail && !(*p == '0' && strchr ("xXbot_", p[1]))
				&& !r_str_startswith (p, "1u") && !strchr (p, ':')
				&& !strchr ("hobtKkMmGg", suffix)) {
			return false;
		}
	}
	*value = number;
	return true;
}

static bool getval(const char *p, ut64 signed_mask, ut64 *value) {
	if (R_STR_ISEMPTY (p)) {
		R_LOG_ERROR ("Missing argument");
		return false;
	}
	// the "$" prefix on register names and numbers is optional
	if (*p == '$' && p[1]) {
		p++;
	}
	if (!isdigit ((ut8)*p) && *p != '-') {
		int n;
		for (n = 0; regs[n]; n++) {
			if (!strcmp (p, regs[n])) {
				*value = n;
				return true;
			}
		}
		if (!strcmp (p, "fp")) {
			*value = 30;
			return true;
		}
		if (*p == 'f' && isdigit ((ut8)p[1]) && getnum (p + 1, value) && *value < 32) {
			return true;
		}
	}
	const bool negative = *p == '-';
	const ut64 negative_limit = signed_mask? (signed_mask >> 1) + 1: 0;
	ut64 magnitude;
	if (!getnum (p + negative, &magnitude) || (negative && magnitude > negative_limit)) {
		R_LOG_ERROR ("Invalid operand (%s)", p);
		return false;
	}
	*value = negative? (-magnitude & signed_mask): magnitude;
	return true;
}

static int getreg(const char *p) {
	ut64 value;
	return getval (p, 0, &value) && value < 32? (int)value: -1;
}

R_IPI int mips_assemble(const char *str, ut64 pc, ut8 *out, int bits) {
	char local[128];
	const size_t len = strlen (str) + 1;
	char *text = len <= sizeof (local)? local: malloc (len);
	if (!text) {
		return -1;
	}
	memcpy (text, str, len);
	*out = 0;
	const char *delimiters = " \t\r\n\v\f,";
	int size = -1;
	char *save;
	const char *mnemonic = r_str_tok_r (text, delimiters, &save);
	if (!mnemonic) {
		goto beach;
	}
	const MipsOpcode *op = ops;
	while (op->name && (*op->name != *mnemonic || strcmp (op->name + 1, mnemonic + 1))) {
		op++;
	}
	if (!op->name) {
		goto beach;
	}
	// Load, store, cache and prefetch opcodes start at LDL (26).
	char *base = op->type == 'I' && op->n >= 26? strchr (save, '('): NULL;
	if (base) {
		*base = 0;
		base++;
		char *close = strchr (base, ')');
		if (!close || *r_str_trim_head_ro (close + 1)) {
			goto beach;
		}
		*close = 0;
	}
	const char *operands[3];
	int count = 0;
	while (count < 3 && (operands[count] = r_str_tok_r (NULL, delimiters, &save))) {
		count++;
	}
	if (count == 3 && r_str_tok_r (NULL, delimiters, &save)) {
		goto beach;
	}
	if (base) {
		const char *whitespace = " \t\r\n\v\f";
		const char *reg = r_str_tok_r (base, whitespace, &save);
		if (!reg || r_str_tok_r (NULL, whitespace, &save) || count < 1 || count > 2) {
			goto beach;
		}
		operands[2] = count == 2? operands[1]: "0";
		operands[1] = reg;
		count = 3;
	}
	const bool implicit_ra = op->type == 'R' && op->n == 9 && !strchr (str, ',');
	const bool optional_third = op->type == 'D' || (op->type == 'M' && op->n == 16);
	if (count != abs (op->args) - implicit_ra && !(count == 3 && optional_third)) {
		goto beach;
	}
	if (implicit_ra) {
		operands[1] = operands[0];
		operands[0] = "ra";
	}
	switch (op->type) {
	case 'D':
	case 'R': {
		int rs = 0, rt = 0, rd = 0, sa = 0;
		switch (op->args) {
		case 3:
			rs = getreg (operands[1]);
			rt = getreg (operands[2]);
			rd = getreg (operands[0]);
			break;
		case -3:
			if (op->n < 0) {
				rs = getreg (operands[2]);
			} else {
				sa = getreg (operands[2]);
			}
			rt = getreg (operands[1]);
			rd = getreg (operands[0]);
			break;
		case 2:
			// Capstone prints ddiv and ddivu with a leading zero.
			if (count == 3 && getreg (operands[0]) != 0) {
				goto beach;
			}
			rs = getreg (operands[count - 2]);
			rt = getreg (operands[count - 1]);
			break;
		case 1:
			rs = getreg (operands[0]);
			break;
		case -2:
			rs = getreg (operands[1]);
			rd = getreg (operands[0]);
			break;
		case -1:
			rd = getreg (operands[0]);
			break;
		}
		size = mips_r (out, 0, rs, rt, rd, sa, abs (op->n));
		break;
	}
	case 'M': {
		ut64 select = 0;
		if (count == 2 || (getnum (operands[2], &select) && select <= 7)) {
			size = mips_r (out, op->n, op->x, getreg (operands[0]), getreg (operands[1]), 0, (int)select);
		}
		break;
	}
	case 'F': {
		int ft = count == 3? getreg (operands[2]): 0;
		size = mips_r (out, 17, op->x, ft, getreg (operands[1]), getreg (operands[0]), op->n);
		break;
	}
	case 'I':
	case 'B': {
		const bool is_branch = op->type == 'B';
		const int opcode = abs (op->n);
		int rs = 0, rt = op->x;
		switch (op->args) {
		case 3:
			rs = getreg (operands[is_branch? 0: 1]);
			rt = getreg (operands[is_branch? 1: 0]);
			break;
		case -2:
		case 2:
			if (is_branch || op->args < 0) {
				rs = getreg (operands[0]);
			} else {
				rt = getreg (operands[0]);
			}
			break;
		}
		const char *arg = operands[count - 1];
		ut64 imm;
		if (!getval (arg, is_branch && bits != 64? UT32_MAX: UT64_MAX, &imm)) {
			break;
		}
		// Logical immediates and the disassembler's trap operands can use all 16 bits.
		const ut64 max = opcode == 1 || (opcode >= 12 && opcode <= 15)? UT16_MAX: ST16_MAX;
		if (is_branch || imm <= max || (*arg == '-' && imm >= (ut64)ST16_MIN)) {
			size = mips_i (out, opcode, rs, rt, imm, is_branch, pc, bits);
		}
		break;
	}
	case 'J': {
		ut64 target;
		if (getval (operands[0], bits == 64? UT64_MAX: UT32_MAX, &target)) {
			size = mips_j (out, op->n, target, pc, bits);
		}
		break;
	}
	case 'N':
		memset (out, 0, 4);
		size = 4;
		break;
	}
beach:
	if (text != local) {
		free (text);
	}
	return size;
}
