/* radare - Copyright 2021-2026 - pancake */

#include <r_util.h>

static bool riscv_number(const char *arg, ut64 *value) {
	if (*arg == '\'') {
		if (!arg[1] || arg[2] != '\'' || arg[3]) {
			return false;
		}
	} else if (!isdigit ((ut8)*arg)) {
		return false;
	} else if (r_str_startswith (arg, "0b")) {
		const char *bits = arg + 2;
		const size_t n = strlen (bits) - r_str_char_count (bits, '_');
		if (!n || n > 64 || bits[strspn (bits, "01_")]) {
			return false;
		}
	} else if (*arg == '0' && (arg[1] == 'o' || arg[1] == 't')) {
		const char *digits = arg[1] == 'o'? "01234567": "012";
		if (!arg[2] || arg[2 + strspn (arg + 2, digits)]) {
			return false;
		}
	} else {
		// r_num_get_err can stop at a decimal prefix.
		const char *tail = arg + strspn (arg, "0123456789");
		if (*tail && !(*arg == '0' && strchr ("xX_", arg[1]))
				&& !strchr ("hobtKkMmGg", arg[strlen (arg) - 1])) {
			return false;
		}
	}
	const char *error = NULL;
	*value = r_num_get_err (NULL, arg, &error);
	return !error;
}

static int riscv_gpr(char *arg) {
	if (isdigit ((ut8)*arg)) {
		ut64 n;
		return riscv_number (arg, &n) && n < NGPR? (int)n: -1;
	}
	r_str_case (arg, false);
	int i;
	for (i = 0; i < NGPR; i++) {
		if (!strcmp (arg, riscv_gpr_names_abi[i]) || !strcmp (arg, riscv_gpr_names_numeric[i])) {
			return i;
		}
	}
	return -1;
}

static bool riscv_operand(ut32 *word, char field, char *arg, ut64 pc, int xlen) {
	if (field == 'd' || field == 's' || field == 't') {
		const int reg = riscv_gpr (arg);
		if (reg < 0) {
			return false;
		}
		const int shift = field == 'd'? OP_SH_RD: field == 's'? OP_SH_RS1: OP_SH_RS2;
		*word |= reg << shift;
		return true;
	}
	const bool negative = *arg == '-';
	ut64 value;
	if (!riscv_number (negative? arg + 1: arg, &value)) {
		return false;
	}
	const st64 imm = negative? -value: value;
	switch (field) {
	case 'u':
		if (imm < 0 || imm >= RISCV_BIGIMM_REACH) {
			return false;
		}
		*word |= (ut32)imm << RISCV_IMM_BITS;
		break;
	case '<':
	case '>':
		if (imm < 0 || imm >= (field == '<'? 32: xlen)) {
			return false;
		}
		*word |= (ut32)imm << OP_SH_SHAMT;
		break;
	case 'o':
	case 'j':
	case 'q':
		if (imm < -RISCV_IMM_REACH / 2 || imm >= RISCV_IMM_REACH / 2) {
			return false;
		}
		*word |= field == 'q'? ENCODE_STYPE_IMM ((ut32)imm): ENCODE_ITYPE_IMM ((ut32)imm);
		break;
	case 'a':
	case 'p': {
		const st64 offset = (ut64)imm - pc;
		const st64 limit = field == 'a'? RISCV_JUMP_REACH / 2: RISCV_BRANCH_REACH / 2;
		if ((offset & 1) || offset < -limit || offset >= limit) {
			return false;
		}
		*word |= field == 'a'? ENCODE_UJTYPE_IMM ((ut32)offset): ENCODE_SBTYPE_IMM ((ut32)offset);
		break;
	}
	default:
		return false;
	}
	return true;
}

static bool riscv_operands(ut32 *word, const char *fmt, char *args, ut64 pc, int xlen) {
	for (; *fmt; fmt++) {
		char *p = args;
		while (IS_WHITECHAR (*p)) {
			p++;
		}
		if (*fmt == ',' || *fmt == '(' || *fmt == ')') {
			if (*p == *fmt) {
				args = p + 1;
			} else if (*fmt != ',' || p == args) {
				return false;
			}
			continue;
		}
		if ((*fmt == 'o' || *fmt == 'q') && *p == '(') {
			continue;
		}
		args = p + strcspn (p, " \t\n\r\v\f,()");
		if (args == p) {
			return false;
		}
		const char end = *args;
		*args = 0;
		const bool ok = riscv_operand (word, *fmt, p, pc, xlen);
		*args = end;
		if (!ok) {
			return false;
		}
	}
	return !*r_str_trim_head_ro (args);
}

static int riscv_assemble(char *line, ut64 pc, int xlen, ut8 *out) {
	char *args = NULL;
	char *name = r_str_tok_r (line, " \t\n\r\v\f", &args);
	if (!name) {
		return -1;
	}
	r_str_case (name, false);
	if (R_STR_CMP_ANY (name, "c.nop", "jinf") && !*r_str_trim_head_ro (args)) {
		r_write_le16 (out, !strcmp (name, "jinf")? MATCH_C_J: MATCH_C_NOP);
		return 2;
	}
	const bool indirect = strchr (args, '(') != NULL;
	int i;
	for (i = 0; i < NUMOPCODES; i++) {
		const struct riscv_opcode *op = &riscv_opcodes[i];
		if (*name != *op->name || op->pinfo == INSN_MACRO || strcmp (name, op->name)) {
			continue;
		}
		const char *subset = xlen == 64? r_str_skip_prefix (op->subset, "64"): op->subset;
		if (!R_STR_CMP_ANY (subset, "I", "M")) {
			continue;
		}
		const char *fmt = op->args;
		// Two bare jalr operands denote rd, rs1, even for numeric registers.
		if (!strcmp (fmt, "s,j")) {
			continue;
		}
		// Also accept the flat rd/rs2, rs1, offset form.
		if (!indirect) {
			if (!strcmp (fmt, "d,o(s)")) {
				fmt = "d,s,j";
			} else if (!strcmp (fmt, "t,q(s)")) {
				fmt = "t,s,q";
			}
		}
		ut32 word = op->match;
		if (riscv_operands (&word, fmt, args, pc, xlen)) {
			r_write_le32 (out, word);
			return 4;
		}
		// Do not reinterpret a bad register as an immediate alias.
		if (!strcmp (fmt, "d,s,t")) {
			break;
		}
	}
	return -1;
}
