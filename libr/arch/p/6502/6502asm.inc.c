/* radare - LGPL - Copyright 2026 - pancake */

static AddrMode6502 operand_mode(const char *operand, ut16 *value, bool *wide) {
	if (!*operand) {
		return AM_IMP;
	}
	if (!r_str_casecmp (operand, "a")) {
		return AM_ACC;
	}
	const bool immediate = *operand == '#';
	const bool indirect = *operand == '(';
	if (immediate || indirect) {
		operand = r_str_trim_head_ro (operand + 1);
	}
	int base = 10;
	if (*operand == '$' || r_str_startswith (operand, "0x") || r_str_startswith (operand, "0X")) {
		base = 16;
		operand += *operand == '$'? 1: 2;
	} else if (*operand == '%') {
		base = 2;
		operand++;
	}
	if (!isxdigit ((ut8)*operand)
			|| (base == 16 && *operand == '0' && tolower ((ut8)operand[1]) == 'x')) {
		return AM_NONE;
	}
	char *end;
	const unsigned long number = strtoul (operand, &end, base);
	if (end == operand || number > UT16_MAX) {
		return AM_NONE;
	}
	*value = number;
	// Four-digit hex operands can explicitly select absolute addressing.
	*wide = base == 16 && end - operand >= 4;
	const char *suffix = r_str_trim_head_ro (end);
	if (immediate) {
		return !*suffix && number <= UT8_MAX? AM_IMM: AM_NONE;
	}
	const bool postindexed = indirect && *suffix == ')';
	if (postindexed) {
		suffix = r_str_trim_head_ro (suffix + 1);
	}
	if (!*suffix) {
		return indirect? (postindexed? AM_IND: AM_NONE): AM_ABS;
	}
	if (*suffix != ',') {
		return AM_NONE;
	}
	suffix = r_str_trim_head_ro (suffix + 1);
	const int index = tolower ((ut8)*suffix);
	if (index != 'x' && index != 'y') {
		return AM_NONE;
	}
	suffix = r_str_trim_head_ro (suffix + 1);
	if (!indirect) {
		return !*suffix? (index == 'x'? AM_ABSX: AM_ABSY): AM_NONE;
	}
	if (number > UT8_MAX) {
		return AM_NONE;
	}
	if (postindexed) {
		return index == 'y' && !*suffix? AM_INDY: AM_NONE;
	}
	return index == 'x' && *suffix == ')' && !*r_str_trim_head_ro (suffix + 1)? AM_INDX: AM_NONE;
}

static bool encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	const char *mnemonic = r_str_trim_head_ro (op->mnemonic);
	const size_t length = strcspn (mnemonic, " \t\r\n");
	if (length != 3) {
		return false;
	}
	ut16 value = 0;
	bool wide = false;
	const AddrMode6502 mode = operand_mode (r_str_trim_head_ro (mnemonic + length), &value, &wide);
	if (mode == AM_NONE) {
		return false;
	}
	AddrMode6502 alternate = AM_NONE;
	if (mode == AM_IMP) {
		alternate = AM_ACC;
	} else if (mode >= AM_ABS && mode <= AM_ABSY && value <= UT8_MAX && !wide) {
		alternate = mode - AM_ABS + AM_ZP;
	}
	int best = -1;
	int best_score = 0;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (opcodes); i++) {
		const Opcode6502 *insn = &opcodes[i];
		if (insn->mode != mode && insn->mode != alternate && !(mode == AM_ABS && insn->mode == AM_REL)) {
			continue;
		}
		if (r_str_ncasecmp (insn->mnemonic, mnemonic, length)) {
			continue;
		}
		const int score = addressing[insn->mode].size + (insn->unofficial? 3: 0);
		if (best < 0 || score < best_score) {
			best = i;
			best_score = score;
		}
	}
	if (best < 0) {
		return false;
	}
	const AddrMode6502 selected = opcodes[best].mode;
	if (selected == AM_REL) {
		const st16 offset = (ut16)(value - op->addr - 2);
		if (!(mask & R_ARCH_ENCODE_MASK_SIZING) && !R_BETWEEN (ST8_MIN, offset, ST8_MAX)) {
			return false;
		}
		value = (ut8)offset;
	}
	ut8 bytes[3] = { best };
	r_write_le16 (bytes + 1, value);
	return r_anal_op_set_bytes (op, op->addr, bytes, addressing[selected].size);
}
