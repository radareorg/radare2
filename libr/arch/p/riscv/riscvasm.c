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

static int riscv_reg(char *arg, bool fp) {
	if (!fp && isdigit ((ut8)*arg)) {
		ut64 n;
		return riscv_number (arg, &n) && n < NGPR? (int)n: -1;
	}
	const char *const *abi = fp? riscv_fpr_names_abi: riscv_gpr_names_abi;
	const char *const *numeric = fp? riscv_fpr_names_numeric: riscv_gpr_names_numeric;
	r_str_case (arg, false);
	if (!fp && !strcmp (arg, "fp")) {
		return 8;
	}
	int i;
	for (i = 0; i < NGPR; i++) {
		if (!strcmp (arg, abi[i]) || !strcmp (arg, numeric[i])) {
			return i;
		}
	}
	return -1;
}

static int riscv_csr(const char *arg) {
	static const struct {
		const char *name;
		ut16 number;
	} csrs[] = {
#define DECLARE_CSR(name, num) { #name, num },
#include "riscv-opc.h"
#undef DECLARE_CSR
		{ "satp", CSR_SPTBR }, { "stval", CSR_SBADADDR }, { "mtval", CSR_MBADADDR },
		{ "dscratch0", CSR_DSCRATCH }, { "mcountinhibit", CSR_MUCOUNTEREN },
		{ "mcounteren", 0x306 }, { "scounteren", 0x106 },
		{ "ustatus", 0x000 }, { "uie", 0x004 }, { "utvec", 0x005 }, { "uscratch", 0x040 },
		{ "uepc", 0x041 }, { "ucause", 0x042 }, { "utval", 0x043 }, { "uip", 0x044 },
		{ "sedeleg", 0x102 }, { "sideleg", 0x103 }, { "senvcfg", 0x10a }, { "vsstatus", 0x200 },
		{ "vsie", 0x204 }, { "vstvec", 0x205 }, { "vsscratch", 0x240 }, { "vsepc", 0x241 },
		{ "vscause", 0x242 }, { "vstval", 0x243 }, { "vsip", 0x244 }, { "vsatp", 0x280 },
		{ "hstatus", 0x600 }, { "hedeleg", 0x602 }, { "hideleg", 0x603 }, { "hie", 0x604 },
		{ "htimedelta", 0x605 }, { "hcounteren", 0x606 }, { "hgeie", 0x607 }, { "henvcfg", 0x60a },
		{ "htval", 0x643 }, { "hip", 0x644 }, { "hvip", 0x645 }, { "htinst", 0x64a },
		{ "hgatp", 0x680 }, { "hgeip", 0xe12 }, { "mstatush", 0x310 }, { "mtinst", 0x34a },
		{ "mtval2", 0x34b }, { "tcontrol", 0x7a5 }, { "mcontext", 0x7a8 }, { "scontext", 0x7a9 },
		{ "dscratch1", 0x7b3 }
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (csrs); i++) {
		if (!r_str_casecmp (arg, csrs[i].name)) {
			return csrs[i].number;
		}
	}
	return -1;
}

static int riscv_named_value(const char *arg, const char *const *names, size_t count) {
	size_t i;
	for (i = 0; i < count; i++) {
		if (names[i] && !r_str_casecmp (arg, names[i])) {
			return i;
		}
	}
	return -1;
}

static bool riscv_immediate(char field, const char *arg, ut64 *value) {
	if (isdigit ((ut8)*arg) || *arg == '\'') {
		return riscv_number (arg, value);
	}
	int n;
	switch (field) {
	case 'm':
		n = riscv_named_value (arg, riscv_rm, R_ARRAY_SIZE (riscv_rm));
		break;
	case 'E':
		n = riscv_csr (arg);
		break;
	case 'P':
	case 'Q':
		n = riscv_named_value (arg, riscv_pred_succ, R_ARRAY_SIZE (riscv_pred_succ));
		break;
	default:
		return false;
	}
	*value = n;
	return n >= 0;
}

static bool riscv_insert(ut32 *word, ut64 value, ut32 mask, int shift) {
	if (value > mask) {
		return false;
	}
	*word |= (ut32)value << shift;
	return true;
}

static bool riscv_operand(ut32 *word, char field, char *arg, ut64 pc, int xlen) {
	const bool fp = strchr ("DSTRU", field) != NULL;
	if (fp || strchr ("dst", field)) {
		const int reg = riscv_reg (arg, fp);
		if (reg < 0) {
			return false;
		}
		switch (field) {
		case 'd':
		case 'D':
			*word |= reg << OP_SH_RD;
			break;
		case 'U':
			*word |= reg << OP_SH_RS2;
			// fall through
		case 's':
		case 'S':
			*word |= reg << OP_SH_RS1;
			break;
		case 't':
		case 'T':
			*word |= reg << OP_SH_RS2;
			break;
		case 'R':
			*word |= (ut32)reg << OP_SH_RS3;
			break;
		}
		return true;
	}
	const bool negative = *arg == '-';
	ut64 value;
	if (!riscv_immediate (field, negative? arg + 1: arg, &value)) {
		return false;
	}
	const st64 imm = negative? -value: value;
	switch (field) {
	case '0':
		return !imm;
	case 'm':
		return !negative && value <= OP_MASK_RM && riscv_rm[value]
			&& riscv_insert (word, value, OP_MASK_RM, OP_SH_RM);
	case 'E':
		return !negative && riscv_insert (word, value, OP_MASK_CSR, OP_SH_CSR);
	case 'Z':
		return !negative && riscv_insert (word, value, OP_MASK_RS1, OP_SH_RS1);
	case 'P':
	case 'Q':
		return !negative && riscv_insert (word, value, OP_MASK_PRED, field == 'P'? OP_SH_PRED: OP_SH_SUCC);
	case 'u':
		return !negative && riscv_insert (word, value, RISCV_BIGIMM_REACH - 1, RISCV_IMM_BITS);
	case '<':
	case '>':
		return !negative && riscv_insert (word, value, field == '<'? 31: xlen - 1, OP_SH_SHAMT);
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

static bool riscv_c_operand(ut32 *word, char field, char *arg, ut64 pc, int xlen) {
	if (strchr ("cUwVTstD", field)) {
		const int reg = riscv_reg (arg, field == 'D' || field == 'T');
		if (reg < 0) {
			return false;
		}
		switch (field) {
		case 'c':
			return reg == X_SP;
		case 'U':
			return (ut32)reg == EXTRACT_OPERAND (RD, *word);
		case 'w':
			return (ut32)reg == EXTRACT_OPERAND (CRS1S, *word) + 8;
		case 'V':
		case 'T':
			*word |= reg << OP_SH_CRS2;
			return true;
		case 's':
			return riscv_insert (word, reg - 8, OP_MASK_CRS1S, OP_SH_CRS1S);
		default:
			return riscv_insert (word, reg - 8, OP_MASK_CRS2S, OP_SH_CRS2S);
		}
	}
	const bool negative = *arg == '-';
	ut64 imm;
	if (!riscv_number (negative? arg + 1: arg, &imm)) {
		return false;
	}
	if (negative) {
		imm = -imm;
	}
	if (field == 'a' || field == 'p') {
		imm -= pc;
	}
	if (!imm && (field == 'K' || field == 'L' || field == 'u')) {
		return false;
	}
#define RVC_FIELD(c, type) \
	case c: \
		if (!VALID_RVC_##type##_IMM (imm)) { \
			return false; \
		} \
		*word |= ENCODE_RVC_##type##_IMM (imm); \
		return true

	switch (field) {
	RVC_FIELD ('a', J);
	RVC_FIELD ('p', B);
	RVC_FIELD ('K', ADDI4SPN);
	RVC_FIELD ('L', ADDI16SP);
	RVC_FIELD ('k', LW);
	RVC_FIELD ('l', LD);
	RVC_FIELD ('m', LWSP);
	RVC_FIELD ('n', LDSP);
	RVC_FIELD ('M', SWSP);
	RVC_FIELD ('N', SDSP);
#undef RVC_FIELD
	case 'u':
		// Accept the sign-extended 20-bit LUI field as well as a signed literal.
		if (imm >= RISCV_BIGIMM_REACH - RISCV_RVC_IMM_REACH / 2 && imm < RISCV_BIGIMM_REACH) {
			imm -= RISCV_BIGIMM_REACH;
		}
		// fall through
	case 'j':
	case '>':
		if (field == '>'? imm >= (ut64)xlen: !VALID_RVC_IMM (imm)) {
			return false;
		}
		*word |= ENCODE_RVC_IMM (imm);
		return true;
	}
	return false;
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
		const bool compressed = *fmt == 'C';
		if (compressed) {
			fmt++;
		}
		if (fmt[1] == '(' && *p == '(') {
			continue;
		}
		args = p + strcspn (p, " \t\n\r\v\f,()");
		if (args == p) {
			return false;
		}
		// The repeated destination or c.addi16sp's sp may be implicit.
		if (compressed && fmt[1] == ',' && (*fmt == 'U' || *fmt == 'w' || !strcmp (fmt, "c,CL"))
				&& !*r_str_trim_head_ro (args)) {
			fmt += 3;
		}
		const char end = *args;
		*args = 0;
		const bool ok = compressed? riscv_c_operand (word, *fmt, p, pc, xlen)
			: riscv_operand (word, *fmt, p, pc, xlen);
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
	if (!strcmp (name, "jinf") && !*r_str_trim_head_ro (args)) {
		r_write_le16 (out, MATCH_C_J);
		return 2;
	}
	const bool compressed = r_str_startswith (name, "c.");
	const bool indirect = strchr (args, '(') != NULL;
	int i;
	for (i = 0; i < NUMOPCODES; i++) {
		const struct riscv_opcode *op = &riscv_opcodes[i];
		if (*name != *op->name || op->pinfo == INSN_MACRO || strcmp (name, op->name)) {
			continue;
		}
		const char *subset = r_str_skip_prefix (op->subset, xlen == 64? "64": "32");
		if (isdigit ((ut8)*subset) || (*subset == 'C') != compressed) {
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
			if (compressed) {
				if (!op->match_func (op, word)) {
					return -1;
				}
				r_write_le16 (out, word);
				return 2;
			}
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
