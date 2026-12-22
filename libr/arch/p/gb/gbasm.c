/* radare - LGPL - Copyright 2012-2023 - condret, pancake */

#include <r_util.h>

static const char *const conditions[] = { "nz", "z", "nc", "c" };

#define GB_INDEX(table, name) gb_index (table, R_ARRAY_SIZE (table), name)

static int gb_index(const char *const *table, size_t count, const char *name) {
	size_t i;
	for (i = 0; i < count; i++) {
		if (!r_str_casecmp (name, table[i])) {
			return i;
		}
	}
	return -1;
}

static size_t gb_number_length(const char *p) {
	const char *hex_digits = "0123456789abcdefABCDEF";
	const size_t len = strspn (p, "0123456789");
	if (!isalpha ((ut8)p[len])) {
		return len;
	}
	const size_t hex_len = len + strspn (p + len, hex_digits);
	if (hex_len && p[hex_len] == 'h') {
		return hex_len + 1;
	}
	if (len == 1 && *p == '0') {
		const char *digits = NULL;
		switch (p[1]) {
		case 'x':
		case 'X': {
			const size_t end = 2 + strspn (p + 2, "0123456789abcdefABCDEF_");
			return end > 2? end + (tolower ((ut8)p[end]) == 'u'): 0;
		}
		case 'b': case 'B': digits = "01"; break;
		case 'o': case 'O': digits = "01234567"; break;
		case 't': digits = "012"; break;
		}
		if (digits) {
			const size_t prefixed_len = strspn (p + 2, digits);
			return prefixed_len? prefixed_len + 2: 0;
		}
	}
	return len && strchr ("botKkMmGg", p[len])? len + 1: len;
}

static bool gb_parse_number(const char *operand, ut64 max, ut64 *value) {
	// RNum accepts partial expressions, so validate the complete operand first.
	operand = r_str_trim_head_ro (operand);
	if (*operand == '+') {
		operand++;
	}
	const char *p = operand;
	int depth = 0;
	bool need_number = true;
	bool literal = true;
	bool negative = false;
	while (*(p = r_str_trim_head_ro (p))) {
		if (need_number) {
			if (*p == '(') {
				if (++depth > 32) {
					return false;
				}
				p++;
				continue;
			}
			if (*p == '-' || *p == '~' || *p == '!') {
				literal = literal && *p == '-' && !negative;
				negative = true;
				p++;
				continue;
			}
			const size_t len = gb_number_length (p);
			if (!len) {
				return false;
			}
			p += len;
			need_number = false;
		} else if (*p == ')' && depth) {
			depth--;
			p++;
		} else if (r_num_is_op (*p) || *p == '<' || *p == '>') {
			literal = false;
			char op = *p++;
			if (*p == op && (op == '<' || op == '>' || op == '&' || op == '|' || op == '^')) {
				p++;
				if (*p == op && (op == '<' || op == '>')) {
					p++;
				}
			}
			need_number = true;
		} else {
			return false;
		}
	}
	if (need_number || depth) {
		return false;
	}
	RNum num = {0};
	const char *error = NULL;
	*value = r_num_math_err (&num, operand, &error);
	if (error || num.dbz) {
		return false;
	}
	// Check a lone literal's magnitude before interpreting wrapped RNum results.
	const ut64 negative_limit = (max >> 1) + 1;
	if (literal) {
		return negative? -*value <= negative_limit: *value <= max;
	}
	return *value <= max || *value >= -negative_limit;
}

static int gb_parse_jump(ut8 *buf, const char *operand, const char *target, ut8 opcode, ut8 conditional) {
	const bool relative = opcode == 0x18;
	if (target) {
		const int cc = GB_INDEX (conditions, operand);
		if (cc < 0) {
			return 0;
		}
		opcode = conditional + (cc << 3);
	} else if (opcode == 0xc3 && (!r_str_casecmp (operand, "hl") || !r_str_casecmp (operand, "[hl]"))) {
		buf[0] = 0xe9;
		return 1;
	}
	ut64 number;
	if (!gb_parse_number (target? target: operand, relative? UT8_MAX: UT16_MAX, &number)) {
		return 0;
	}
	buf[0] = opcode;
	if (relative) {
		buf[1] = number;
		return 2;
	}
	r_write_le16 (buf + 1, number);
	return 3;
}

static int gb_parse_cb(ut8 *buf, const char *mnemonic, const char *dst, const char *src) {
	static const char *const bit_ops[] = { "bit", "res", "set" };
	int opcode;
	if (src) {
		const int op = GB_INDEX (bit_ops, mnemonic);
		ut64 bit;
		if (op < 0 || !gb_parse_number (dst, 7, &bit) || bit > 7) {
			return 0;
		}
		opcode = ((op + 1) << 6) | (bit << 3);
	} else {
		// The first eight CB instructions take a single register.
		const int op = gb_index (cb_ops, 8, mnemonic);
		if (op < 0) {
			return 0;
		}
		opcode = op << 3;
	}
	const int reg = GB_INDEX (cb_regs, src? src: dst);
	if (reg < 0) {
		return 0;
	}
	buf[0] = 0xcb;
	buf[1] = opcode | reg;
	return 2;
}

static int gb_parse_alu(ut8 *buf, int op, const char *dst, const char *src) {
	ut64 number;
	if (src && op == 0 && !r_str_casecmp (dst, "hl")) {
		const int pair = GB_INDEX (regs_16, src);
		if (pair < 0) {
			return 0;
		}
		buf[0] = 0x09 | (pair << 4);
		return 1;
	}
	if (src && op == 0 && !r_str_casecmp (dst, "sp")) {
		if (!gb_parse_number (src, UT8_MAX, &number)) {
			return 0;
		}
		buf[0] = 0xe8;
		buf[1] = number;
		return 2;
	}
	if (src && r_str_casecmp (dst, "a")) {
		return 0;
	}
	const char *operand = src? src: dst;
	const int reg = GB_INDEX (cb_regs, operand);
	if (reg >= 0) {
		buf[0] = 0x80 | (op << 3) | reg;
		return 1;
	}
	if (!gb_parse_number (operand, UT8_MAX, &number)) {
		return 0;
	}
	buf[0] = 0xc6 | (op << 3);
	buf[1] = number;
	return 2;
}

static int gb_parse_ld(ut8 *buf, char *dst, char *src, char suffix) {
	static const struct {
		const char *name;
		ut8 store;
		ut8 load;
	} mem_ops[] = {
		{ "bc", 0x02, 0x0a }, { "de", 0x12, 0x1a },
		{ "hl+", 0x22, 0x2a }, { "hl-", 0x32, 0x3a }, { "c", 0xe2, 0xf2 }
	};
	if (!src) {
		return 0;
	}
	r_str_case (dst, false);
	r_str_case (src, false);
	ut64 number;
	if (!suffix) {
		const int dst_reg = GB_INDEX (cb_regs, dst);
		const int src_reg = GB_INDEX (cb_regs, src);
		if (dst_reg >= 0 && src_reg >= 0) {
			if (dst_reg == 6 && src_reg == 6) {
				return 0;
			}
			buf[0] = 0x40 | (dst_reg << 3) | src_reg;
			return 1;
		}
		if (dst_reg >= 0 && gb_parse_number (src, UT8_MAX, &number)) {
			buf[0] = 0x06 | (dst_reg << 3);
			buf[1] = number;
			return 2;
		}
		if (!strcmp (dst, "sp") && !strcmp (src, "hl")) {
			buf[0] = 0xf9;
			return 1;
		}
		if (!strcmp (dst, "hl") && r_str_startswith (src, "sp")) {
			const char *offset = r_str_trim_head_ro (src + 2);
			if (*offset == '+' && gb_parse_number (offset + 1, UT8_MAX, &number)) {
				buf[0] = 0xf8;
				buf[1] = number;
				return 2;
			}
			return 0;
		}
		const int pair = GB_INDEX (regs_16, dst);
		if (pair >= 0 && gb_parse_number (src, UT16_MAX, &number)) {
			buf[0] = 0x01 | (pair << 4);
			r_write_le16 (buf + 1, number);
			return 3;
		}
	}
	bool load = !strcmp (dst, "a");
	bool accumulator = load || !strcmp (src, "a");
	char *mem = load? src: dst;
	if ((!accumulator && (suffix || strcmp (src, "sp")))
			|| *mem != '[' || !r_str_endswith (mem, "]")) {
		return 0;
	}
	mem[strlen (mem) - 1] = 0;
	mem++;
	char *offset = strrchr (mem, '+');
	if (suffix == 'i' || suffix == 'd') {
		if (strcmp (mem, "hl")) {
			return 0;
		}
		mem = suffix == 'i'? "hl+": "hl-";
	} else if (offset && !strcmp (r_str_trim_head_ro (offset + 1), "c")) {
		*offset = 0;
		if (!gb_parse_number (mem, UT16_MAX, &number) || number != 0xff00) {
			return 0;
		}
		mem = "c";
	}
	const bool high = suffix == 'h';
	int i;
	for (i = 0; i < R_ARRAY_SIZE (mem_ops); i++) {
		if (!strcmp (mem, mem_ops[i].name)) {
			if (!accumulator || (high && strcmp (mem, "c"))) {
				return 0;
			}
			buf[0] = load? mem_ops[i].load: mem_ops[i].store;
			return 1;
		}
	}
	if (*mem == 'r') {
		for (i = 0; i < R_ARRAY_SIZE (gb_io_regs); i++) {
			if (gb_io_regs[i] && !r_str_casecmp (mem, gb_io_regs[i])) {
				number = 0xff00 + i;
				break;
			}
		}
		if (i == R_ARRAY_SIZE (gb_io_regs)) {
			return 0;
		}
	} else if (!gb_parse_number (mem, UT16_MAX, &number)) {
		return 0;
	}
	if (high) {
		if (number > 0xff && (number < 0xff00 || number > 0xffff)) {
			return 0;
		}
		buf[0] = load? 0xf0: 0xe0;
		buf[1] = number;
		return 2;
	}
	buf[0] = load? 0xfa: accumulator? 0xea: 0x08;
	r_write_le16 (buf + 1, number);
	return 3;
}

static const struct {
	const char *mnemonic;
	ut8 opcode;
} implied_opcodes[] = {
	{ "ccf", 0x3f },
	{ "cpl", 0x2f },
	{ "daa", 0x27 },
	{ "di", 0xf3 },
	{ "ei", 0xfb },
	{ "halt", 0x76 },
	{ "nop", 0x00 },
	{ "ret", 0xc9 },
	{ "reti", 0xd9 },
	{ "rla", 0x17 },
	{ "rlca", 0x07 },
	{ "rra", 0x1f },
	{ "rrca", 0x0f },
	{ "scf", 0x37 },
};

static int gb_parse_instruction(ut8 *buf, const char *mnemonic, char *dst, char *src) {
	static const char *const alu_ops[] = { "add", "adc", "sub", "sbc", "and", "xor", "or", "cp" };
	if (!*dst) {
		if (!strcmp (mnemonic, "stop")) {
			buf[0] = 0x10;
			buf[1] = 0;
			return 2;
		}
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (implied_opcodes); i++) {
			if (!strcmp (mnemonic, implied_opcodes[i].mnemonic)) {
				buf[0] = implied_opcodes[i].opcode;
				return 1;
			}
		}
		return 0;
	}
	if (!strcmp (mnemonic, "ld") || !strcmp (mnemonic, "ldh")
			|| !strcmp (mnemonic, "ldi") || !strcmp (mnemonic, "ldd")) {
		return gb_parse_ld (buf, dst, src, mnemonic[2]);
	}
	if (!strcmp (mnemonic, "jp")) {
		return gb_parse_jump (buf, dst, src, 0xc3, 0xc2);
	}
	if (!strcmp (mnemonic, "jr")) {
		return gb_parse_jump (buf, dst, src, 0x18, 0x20);
	}
	if (!strcmp (mnemonic, "call")) {
		return gb_parse_jump (buf, dst, src, 0xcd, 0xc4);
	}
	const int op = GB_INDEX (alu_ops, mnemonic);
	if (op >= 0) {
		return gb_parse_alu (buf, op, dst, src);
	}
	if (src) {
		return gb_parse_cb (buf, mnemonic, dst, src);
	}
	const bool inc = !strcmp (mnemonic, "inc");
	if (inc || !strcmp (mnemonic, "dec")) {
		const int reg = GB_INDEX (cb_regs, dst);
		if (reg >= 0) {
			buf[0] = (inc? 0x04: 0x05) | (reg << 3);
			return 1;
		}
		const int pair = GB_INDEX (regs_16, dst);
		if (pair < 0) {
			return 0;
		}
		buf[0] = (inc? 0x03: 0x0b) | (pair << 4);
		return 1;
	}
	const bool push = !strcmp (mnemonic, "push");
	if (push || !strcmp (mnemonic, "pop")) {
		const int pair = GB_INDEX (regs_16_alt, dst);
		if (pair < 0) {
			return 0;
		}
		buf[0] = (push? 0xc5: 0xc1) | (pair << 4);
		return 1;
	}
	if (!strcmp (mnemonic, "ret")) {
		const int cc = GB_INDEX (conditions, dst);
		if (cc < 0) {
			return 0;
		}
		buf[0] = 0xc0 | (cc << 3);
		return 1;
	}
	if (!strcmp (mnemonic, "rst")) {
		ut64 number;
		if (!gb_parse_number (dst, 0x38, &number) || number > 0x38 || (number & 7)) {
			return 0;
		}
		buf[0] = 0xc7 | number;
		return 1;
	}
	return gb_parse_cb (buf, mnemonic, dst, NULL);
}

static int gb_assemble(ut8 *buf, const char *text) {
	if (!text) {
		return 0;
	}
	char *mnemonic = r_str_trim_dup (text);
	if (!mnemonic) {
		return 0;
	}
	mnemonic = r_str_replace (mnemonic, "$", "0x", true);
	if (!mnemonic) {
		return 0;
	}
	char *dst = mnemonic + strcspn (mnemonic, " \t");
	if (*dst) {
		*dst++ = 0;
	}
	r_str_case (mnemonic, false);
	// Keep spaces inside expressions, but trim around commas and inside brackets.
	const char *p = r_str_trim_head_ro (dst);
	char *out = dst;
	while (*p) {
		*out++ = *p++;
		if (IS_WHITESPACE (*p)) {
			p = r_str_trim_head_ro (p);
			if (*p && *p != ',' && *p != ']' && out[-1] != '[' && out[-1] != ',') {
				*out++ = ' ';
			}
		}
	}
	*out = 0;
	char *src = strchr (dst, ',');
	if (src) {
		*src++ = 0;
		if (!*dst || !*src || strchr (src, ',')) {
			free (mnemonic);
			return 0;
		}
	}
	const int len = gb_parse_instruction (buf, mnemonic, dst, src);
	free (mnemonic);
	return len;
}
