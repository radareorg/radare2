/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include "gnu/sh-opc.h"

extern sh_opcode_info sh_table[];

typedef struct {
	sh_arg_type kind;
	int reg;
	ut64 number;
	bool negative;
} ShOperand;

typedef struct {
	int rn, rm, rb;
	ShOperand imm;
} ShFields;

static bool sh_parse_number(const char *text, ShOperand *operand) {
	if (*text == '#') {
		text++;
	}
	operand->negative = *text == '-';
	if (operand->negative || *text == '+') {
		text++;
	}
	if (!isdigit ((ut8)*text)) {
		return false;
	}
	char *end;
	errno = 0;
	operand->number = strtoull (text, &end, 0);
	return !*end && errno != ERANGE && (!operand->negative || operand->number <= (UT64_MAX / 2 + 1));
}

static int sh_reg_index(const char *digits, char **end) {
	if (!isdigit ((ut8)*digits)) {
		return -1;
	}
	unsigned long reg = strtoul (digits, end, 10);
	return reg < 16? (int)reg: -1;
}

static bool sh_parse_address(char *text, ShOperand *operand) {
	char *end;
	if (*text != '(') {
		const bool predec = *text == '-';
		text += predec;
		if (*text != 'r') {
			return false;
		}
		operand->reg = sh_reg_index (text + 1, &end);
		if (operand->reg < 0) {
			return false;
		}
		operand->kind = predec? A_DEC_N: A_IND_N;
		if (!predec && !strcmp (end, "+")) {
			operand->kind = A_INC_N;
			return true;
		}
		return !*end;
	}
	char *index = text + 1;
	char *comma = strchr (index, ',');
	char *close = comma? strchr (comma + 1, ')'): NULL;
	if (!close || close[1]) {
		return false;
	}
	*comma = *close = 0;
	char *base = comma + 1;
	r_str_trim (index);
	r_str_trim (base);
	const bool indexed = !strcmp (index, "r0");
	if (!strcmp (base, "gbr")) {
		operand->kind = indexed? A_R0_GBR: A_DISP_GBR;
	} else if (!strcmp (base, "pc")) {
		operand->kind = A_DISP_PC;
		return sh_parse_number (index, operand);
	} else {
		if (*base != 'r') {
			return false;
		}
		operand->reg = sh_reg_index (base + 1, &end);
		if (operand->reg < 0 || *end) {
			return false;
		}
		operand->kind = indexed? A_IND_R0_REG_N: A_DISP_REG_N;
	}
	return indexed || sh_parse_number (index, operand);
}

static bool sh_parse_operand(char *text, ShOperand *operand) {
	static const struct {
		const char *prefix;
		sh_arg_type kind;
		int alignment;
	} regs[] = {
		{ "r", A_REG_N, 1 },
		{ "fr", F_REG_N, 1 },
		{ "dr", D_REG_N, 2 },
		{ "xd", X_REG_N, 2 },
		{ "fv", V_REG_N, 4 },
	};
	static const struct {
		const char *name;
		sh_arg_type kind;
	} special[] = {
		{ "sr", A_SR }, { "gbr", A_GBR }, { "vbr", A_VBR },
		{ "ssr", A_SSR }, { "spc", A_SPC }, { "sgr", A_SGR },
		{ "dbr", A_DBR }, { "mach", A_MACH }, { "macl", A_MACL },
		{ "pr", A_PR }, { "fpul", FPUL_N }, { "fpscr", FPSCR_N },
		{ "xmtrx", XMTRX_M4 },
	};
	operand->reg = -1;
	if (*text == '@') {
		return sh_parse_address (text + 1, operand);
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (regs); i++) {
		if (!r_str_startswith (text, regs[i].prefix)) {
			continue;
		}
		char *end;
		const int reg = sh_reg_index (text + strlen (regs[i].prefix), &end);
		if (reg < 0 || reg % regs[i].alignment) {
			return false;
		}
		operand->kind = regs[i].kind;
		operand->reg = reg / (regs[i].kind == V_REG_N? 4: 1);
		if (operand->kind == A_REG_N && reg < 8 && !strcmp (end, "_bank")) {
			operand->kind = A_REG_B;
			return true;
		}
		return !*end;
	}
	for (i = 0; i < R_ARRAY_SIZE (special); i++) {
		if (!strcmp (text, special[i].name)) {
			operand->kind = special[i].kind;
			return true;
		}
	}
	operand->kind = A_IMM;
	return sh_parse_number (text, operand);
}

static int sh_parse_operands(char *text, ShOperand *operands, int capacity) {
	int count = 0;
	do {
		if (count == capacity) {
			return -1;
		}
		r_str_trim_head (text);
		char *end = text;
		if (r_str_startswith (text, "@(")) {
			end = strchr (text, ')');
			if (!end) {
				return -1;
			}
		}
		char *comma = strchr (end, ',');
		if (comma) {
			*comma = 0;
		}
		r_str_trim (text);
		if (!sh_parse_operand (text, &operands[count])) {
			return -1;
		}
		count++;
		text = comma? comma + 1: NULL;
	} while (text);
	return count;
}

static bool sh_match_arg(sh_arg_type arg, const ShOperand *operand, ShFields *fields) {
	static const sh_arg_type source_kinds[FPSCR_M + 1] = {
		[A_DEC_M] = A_DEC_N, [A_DISP_REG_M] = A_DISP_REG_N,
		[A_INC_M] = A_INC_N, [A_IND_M] = A_IND_N,
		[A_IND_R0_REG_M] = A_IND_R0_REG_N, [A_REG_M] = A_REG_N,
		[F_REG_M] = F_REG_N, [D_REG_M] = D_REG_N,
		[DX_REG_M] = DX_REG_N, [V_REG_M] = V_REG_N,
		[FPUL_M] = FPUL_N, [FPSCR_M] = FPSCR_N,
	};
	const sh_arg_type source = source_kinds[arg];
	const sh_arg_type kind = source? source: arg;
	const sh_arg_type actual = operand->kind;
	switch (kind) {
	case A_R0:
		return actual == A_REG_N && !operand->reg;
	case F_FR0:
		return actual == F_REG_N && !operand->reg;
	case A_BDISP8:
	case A_BDISP12:
		if (actual != A_IMM) {
			return false;
		}
		fields->imm = *operand;
		return true;
	case DX_REG_N:
		if (actual != D_REG_N && actual != X_REG_N) {
			return false;
		}
		break;
	case FD_REG_N:
		if (actual != D_REG_N && actual != F_REG_N) {
			return false;
		}
		break;
	default:
		if (kind != actual) {
			return false;
		}
		break;
	}
	if (kind == A_REG_B) {
		fields->rb = operand->reg;
	} else if (operand->reg >= 0) {
		const int reg = operand->reg | (actual == X_REG_N);
		if (source) {
			fields->rm = reg;
		} else {
			fields->rn = reg;
		}
	}
	if (kind == A_IMM || kind == A_DISP_REG_N || kind == A_DISP_GBR || kind == A_DISP_PC) {
		fields->imm = *operand;
	}
	return true;
}

static bool sh_encode_number(sh_nibble_type type, int bits, const ShOperand *imm, ut64 addr, ut16 *value) {
	const ut64 limit = (ut64)1 << bits;
	const ut64 number = imm->number;
	if (type == BRANCH_8 || type == BRANCH_12) {
		const ut64 target = imm->negative? 0 - number: number;
		ut64 delta = target - addr - 4;
		// 32-bit branch addresses wrap across zero.
		if (number <= (imm->negative? 0x80000000U: UT32_MAX)) {
			delta = (ut32)delta;
			if (delta & 0x80000000U) {
				delta |= ~(ut64)UT32_MAX;
			}
		}
		if ((delta & 1) || (delta >= limit && delta < 0 - limit)) {
			return false;
		}
		*value = (delta >> 1) & (limit - 1);
		return true;
	}
	int shift;
	switch (type) {
	case IMM_4BY2:
	case IMM_8BY2:
	case PCRELIMM_8BY2:
		shift = 1;
		break;
	case IMM_4BY4:
	case IMM_8BY4:
	case PCRELIMM_8BY4:
		shift = 2;
		break;
	default:
		shift = 0;
		break;
	}
	if (imm->negative && number) {
		if (imm->kind != A_IMM || bits != 8 || shift || number > 128) {
			return false;
		}
		*value = limit - number;
		return true;
	}
	if ((number & ((1 << shift) - 1)) || (number >> shift) >= limit) {
		return false;
	}
	*value = number >> shift;
	return true;
}

static bool sh_encode_entry(const sh_opcode_info *entry, const ShFields *fields, ut64 addr, ut16 *word) {
	ut16 result = 0;
	int i;
	for (i = 0; i < 4; i++) {
		unsigned int nibble = entry->nibbles[i];
		switch (nibble) {
		case REG_N_D:
			if (fields->rn & 1) {
				return false;
			}
			// fall through
		case REG_N:
			nibble = fields->rn;
			break;
		case REG_M:
			nibble = fields->rm;
			break;
		case REG_B:
			nibble = 8 | fields->rb;
			break;
		case REG_NM:
			nibble = (fields->rn << 2) | fields->rm;
			break;
		case REG_N_B01:
			nibble = (fields->rn << 2) | 1;
			break;
		default:
			if (nibble > HEX_F) {
				// Immediate and branch fields fill the remaining nibbles.
				const int bits = (4 - i) * 4;
				ut16 value;
				if (!sh_encode_number (nibble, bits, &fields->imm, addr, &value)) {
					return false;
				}
				*word = (result << bits) | value;
				return true;
			}
			break;
		}
		result = (result << 4) | nibble;
	}
	*word = result;
	return true;
}

static bool sh_assemble(char *text, ut64 addr, ut16 *word) {
	r_str_trim (text);
	r_str_case (text, false);
	ShOperand operands[4] = {0};
	char *args = strpbrk (text, " \t");
	int count = 0;
	if (args) {
		*args++ = 0;
		count = sh_parse_operands (args, operands, R_ARRAY_SIZE (operands));
		if (count < 0) {
			return false;
		}
	}
	const sh_opcode_info *entry;
	for (entry = sh_table; entry->name; entry++) {
		if (strcmp (text, entry->name)) {
			continue;
		}
		ShFields fields = {0};
		int i;
		for (i = 0; i < count; i++) {
			if (!sh_match_arg (entry->arg[i], &operands[i], &fields)) {
				break;
			}
		}
		if (i == count && (i == R_ARRAY_SIZE (entry->arg) || entry->arg[i] == A_END)
				&& sh_encode_entry (entry, &fields, addr, word)) {
			return true;
		}
	}
	return false;
}
