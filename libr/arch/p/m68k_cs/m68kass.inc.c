/* radare2 - MIT - Copyright 2024-2026 - pancake, hakarrr, GeneralTony007 */

#include <r_arch.h>

// MOVE can encode two indexed operands with long base and outer displacements.
#define M68K_MAX_OP_SIZE 22
#define M68K_MAX_LINE 256

enum {
	EA_NONE = 1, EA_DN = 2, EA_AN = 4, EA_IND = 8, EA_POST = 16, EA_PRE = 32,
	EA_DISP = 64, EA_INDEX = 128, EA_ABS = 256, EA_PC = 512, EA_IMM = 1024,
	EA_SR = 2048, EA_CCR = 4096, EA_USP = 8192, EA_LIST = 16384,
	EA_CONTROL = EA_IND | EA_DISP | EA_INDEX | EA_ABS | EA_PC,
	EA_MEMORY = EA_IND | EA_POST | EA_PRE | EA_DISP | EA_INDEX | EA_ABS,
	EA_ALTER = EA_DN | EA_MEMORY,
	EA_DATA = EA_ALTER | EA_PC | EA_IMM,
	EA_ALL = EA_DATA | EA_AN,
	EA_SHIFT = EA_DN | EA_IMM | EA_MEMORY
};

typedef struct {
	int kind;
	int bits; // Six-bit mode and register field
	st64 value;
	ut8 ext[10]; // Full index word plus two long displacements
	int len;
} M68kOperand;

static bool take(const char **p, char c) {
	if (**p != c) {
		return false;
	}
	*p = r_str_trim_head_ro (*p + 1);
	return true;
}

static bool parse_literal(const char **p, st64 *value) {
	const char *s = *p;
	int base = 0;
	if (*s == '0' && (s[1] == 'b' || s[1] == 'o')) {
		base = s[1] == 'b'? 2: 8;
		s += 2;
	}
	if (!isdigit ((ut8)*s)) {
		return false;
	}
	char *end;
	st64 n = strtoll (s, &end, base);
	if (s == end || n > UT32_MAX) {
		return false;
	}
	*p = r_str_trim_head_ro (end);
	*value = n;
	return true;
}

static bool parse_number(const char **p, st64 *value) {
	const char *start = *p;
	if (*start == '+' && isdigit ((ut8)start[1])) {
		start++;
	}
	const char *s = start;
	int depth = 0;
	st64 n;
	const char *literal;
	// RNum accepts partial expressions. Stop at addressing syntax such as (a0) or .w.
	for (;;) {
		if (*s == '-' || *s == '~') {
			s = r_str_trim_head_ro (s + 1);
		}
		if (take (&s, '(')) {
			if (++depth > 32) {
				return false;
			}
			continue;
		}
		literal = s;
		if (!parse_literal (&s, &n)) {
			return false;
		}
		while (depth && take (&s, ')')) {
			depth--;
		}
		if (r_str_startswith (s, "<<") || r_str_startswith (s, ">>")) {
			s += 2;
		} else if (*s && strchr ("+-*/&^|", *s) && *s != s[1]) {
			s++;
		} else {
			break;
		}
		s = r_str_trim_head_ro (s);
	}
	if (depth) {
		return false;
	}
	if (literal != start) {
		char buf[M68K_MAX_LINE];
		size_t len = s - start;
		memcpy (buf, start, len);
		buf[len] = 0;
		RNum num = {0};
		const char *error = NULL;
		n = (st64)r_num_math_err (&num, buf, &error);
		if (error || num.dbz || n < ST32_MIN || n > UT32_MAX) {
			return false;
		}
	}
	*p = s;
	*value = n;
	return true;
}

// D0-D7 and A0-A7 have the same numbering in index words and MOVEM masks.
static int parse_reg(const char **p) {
	const char *s = *p;
	int reg;
	if (r_str_startswith (s, "sp")) {
		reg = 15;
	} else if ((*s == 'd' || *s == 'a') && s[1] >= '0' && s[1] <= '7') {
		reg = (*s == 'a'? 8: 0) + s[1] - '0';
	} else {
		return -1;
	}
	*p = r_str_trim_head_ro (s + 2);
	return reg;
}

static int parse_reglist(const char **p, int reg) {
	int mask = 0;
	for (;;) {
		int last = take (p, '-')? parse_reg (p): reg;
		if (last < reg) {
			return 0;
		}
		for (; reg <= last; reg++) {
			mask |= 1 << reg;
		}
		if (!take (p, '/')) {
			return mask;
		}
		reg = parse_reg (p);
		if (reg < 0) {
			return 0;
		}
	}
}

static int parse_index(const char **p, bool suppressed) {
	int reg = parse_reg (p);
	if (reg < 0 || (suppressed && **p != '.' && **p != '*')) {
		return -1;
	}
	int bits = reg << 12;
	if (take (p, '.')) {
		if (take (p, 'l')) {
			bits |= 0x800;
		} else if (!take (p, 'w')) {
			return -1;
		}
	}
	if (take (p, '*')) {
		st64 scale;
		if (!parse_number (p, &scale) || scale < 1 || scale > 8 || (scale & (scale - 1))) {
			return -1;
		}
		while (scale > 1) {
			bits += 0x200;
			scale >>= 1;
		}
	}
	return bits;
}

static void put_value(M68kOperand *op, st64 value, bool wide) {
	if (wide) {
		r_write_be32 (op->ext + op->len, value);
		op->len += 4;
	} else {
		r_write_be16 (op->ext + op->len, value);
		op->len += 2;
	}
}

// Full extension displacement codes are 1 (null), 2 (word) and 3 (long).
static int put_disp(M68kOperand *op, st64 disp, bool relative) {
	if (!disp) {
		return 1;
	}
	// Raw extension words may be unsigned, but a computed PC offset must fit signed.
	bool wide = disp < ST16_MIN || disp > (relative? ST16_MAX: UT16_MAX);
	put_value (op, disp, wide);
	return wide? 3: 2;
}

static int parse_memory(const char **p, M68kOperand *op, ut32 pc, bool has_disp) {
	st64 disp = op->value;
	bool indirect = take (p, '[');
	if (indirect) {
		if (has_disp) {
			return 0;
		}
		has_disp = parse_number (p, &disp);
		if (has_disp && **p != ']' && (!take (p, ',') || **p == ']')) {
			return 0;
		}
	}
	bool is_pc = r_str_startswith (*p, "pc");
	int base = -1;
	if (is_pc) {
		*p = r_str_trim_head_ro (*p + 2);
		if (has_disp) {
			disp = (st32)((ut32)disp - pc);
		}
	} else {
		const char *after = *p;
		int reg = parse_reg (&after);
		if (reg >= 8 && *after != '.' && *after != '*') {
			base = reg & 7;
			*p = after;
		}
	}
	bool suppressed = !is_pc && base < 0;
	int index = -1;
	if (take (p, ',') || (suppressed && **p != ']')) {
		index = parse_index (p, suppressed);
		if (index < 0) {
			return 0;
		}
	}
	bool post = false;
	st64 outer = 0;
	if (indirect) {
		if (!take (p, ']')) {
			return 0;
		}
		if (take (p, ',') && !parse_number (p, &outer)) {
			if (index >= 0) {
				return 0;
			}
			index = parse_index (p, false);
			if (index < 0 || (take (p, ',') && !parse_number (p, &outer))) {
				return 0;
			}
			post = true;
		}
	}
	if (!take (p, ')')) {
		return 0;
	}
	if (!indirect && index < 0) {
		if (!has_disp && !is_pc) {
			bool inc = take (p, '+');
			op->bits = (inc? 0x18: 0x10) | base;
			return inc? EA_POST: EA_IND;
		}
		if ((st32)disp != (st16)disp) {
			return 0;
		}
		op->bits = is_pc? 0x3a: 0x28 | base;
		put_value (op, disp, false);
		return is_pc? EA_PC: EA_DISP;
	}
	op->bits = is_pc? 0x3b: 0x30 | (suppressed? 0: base);
	if (!indirect && !suppressed && (st32)disp == (st8)disp) {
		put_value (op, index | (ut8)disp, false);
	} else {
		int word = 0x100 | (suppressed? 0x80: 0) | (index < 0? 0x40: index);
		op->len = 2;
		word |= put_disp (op, disp, is_pc) << 4;
		if (indirect) {
			word |= (post? 4: 0) | put_disp (op, outer, false);
		}
		r_write_be16 (op->ext, word);
	}
	return is_pc? EA_PC: EA_INDEX;
}

static int parse_operand(const char **p, M68kOperand *op, ut32 pc, bool movem) {
	int reg = parse_reg (p);
	if (reg >= 0) {
		if (movem) {
			op->value = parse_reglist (p, reg);
			return op->value? EA_LIST: 0;
		}
		op->bits = reg;
		return reg < 8? EA_DN: EA_AN;
	}
	if (r_str_startswith (*p, "sr")) {
		*p = r_str_trim_head_ro (*p + 2);
		return EA_SR;
	}
	if (r_str_startswith (*p, "ccr") || r_str_startswith (*p, "usp")) {
		int kind = **p == 'c'? EA_CCR: EA_USP;
		*p = r_str_trim_head_ro (*p + 3);
		return kind;
	}
	if (r_str_startswith (*p, "-(")) {
		const char *after = r_str_trim_head_ro (*p + 2);
		reg = parse_reg (&after);
		if (reg >= 8 && take (&after, ')')) {
			*p = after;
			op->bits = 0x20 | (reg & 7);
			return EA_PRE;
		}
	}
	bool immediate = take (p, '#');
	bool number = parse_number (p, &op->value);
	if (!immediate && take (p, '(')) {
		return parse_memory (p, op, pc, number);
	}
	if (!number) {
		return 0;
	}
	if (!immediate && take (p, '.')) {
		bool wide = take (p, 'l');
		if (!wide && (!take (p, 'w') || op->value < ST16_MIN || op->value > UT16_MAX)) {
			return 0;
		}
		op->bits = wide? 0x39: 0x38;
		put_value (op, op->value, wide);
		return EA_ABS;
	}
	op->bits = 0x3c;
	return EA_IMM;
}

typedef enum {
	F_FIXED, F_READ, F_WRITE, F_UNARY, F_ALU, F_ADDR, F_IMM, F_QUICK,
	F_MOVE, F_MOVEQ, F_MOVEM, F_MOVEP, F_BIT, F_PAIR, F_EXG, F_EXT,
	F_SHIFT, F_BRANCH, F_DBCC, F_LINK, F_TRAP, F_LITERAL
} M68kFormat;

typedef struct {
	const char *name;
	ut16 opcode;
	const char *sizes; // First suffix is the default
	int src;
	int dst;
	M68kFormat format;
} M68kForm;

static const M68kForm forms[] = {
	{ "nop",   0x4e71, "", EA_NONE, EA_NONE, F_FIXED },
	{ "reset", 0x4e70, "", EA_NONE, EA_NONE, F_FIXED },
	{ "rts",   0x4e75, "", EA_NONE, EA_NONE, F_FIXED },
	{ "rte",   0x4e73, "", EA_NONE, EA_NONE, F_FIXED },
	{ "rtr",   0x4e77, "", EA_NONE, EA_NONE, F_FIXED },
	{ "trapv", 0x4e76, "", EA_NONE, EA_NONE, F_FIXED },
	{ "illegal", 0x4afc, "", EA_NONE, EA_NONE, F_FIXED },
	{ "trap",  0x4e40, "", EA_IMM, EA_NONE, F_TRAP },
	{ "stop",  0x4e72, "", EA_IMM, EA_NONE, F_LITERAL },
	{ "link",  0x4e50, "w", EA_AN, EA_IMM, F_LINK },
	{ "unlk",  0x4e58, "", EA_AN, EA_NONE, F_FIXED },
	{ "swap",  0x4840, "w", EA_DN, EA_NONE, F_FIXED },
	{ "ext",   0x4880, "wl", EA_DN, EA_NONE, F_EXT },
	{ "exg",   0xc140, "l", EA_DN | EA_AN, EA_DN | EA_AN, F_EXG },
	{ "move",  0x4e60, "l", EA_AN, EA_USP, F_FIXED },
	{ "move",  0x4e68, "l", EA_USP, EA_AN, F_FIXED },
	{ "move",  0x46c0, "w", EA_DATA, EA_SR, F_READ },
	{ "move",  0x44c0, "w", EA_DATA, EA_CCR, F_READ },
	{ "move",  0x40c0, "w", EA_SR, EA_ALTER, F_WRITE },
	{ "move",  0x42c0, "w", EA_CCR, EA_ALTER, F_WRITE },
	{ "move",  0, "wbl", EA_ALL, EA_ALTER | EA_AN, F_MOVE },
	{ "movea", 0, "wl", EA_ALL, EA_AN, F_MOVE },
	{ "moveq", 0x7000, "l", EA_IMM, EA_DN, F_MOVEQ },
	{ "movem", 0x4880, "wl", EA_LIST, EA_MEMORY & ~EA_POST, F_MOVEM },
	{ "movem", 0x4c80, "wl", EA_CONTROL | EA_POST, EA_LIST, F_MOVEM },
	{ "movep", 0x0108, "wl", EA_DISP, EA_DN, F_MOVEP },
	{ "movep", 0x0188, "wl", EA_DN, EA_DISP, F_MOVEP },
	{ "add",   0xd000, "wbl", EA_ALL, EA_DN, F_ALU },
	{ "sub",   0x9000, "wbl", EA_ALL, EA_DN, F_ALU },
	{ "cmp",   0xb000, "wbl", EA_ALL, EA_DN, F_ALU },
	{ "and",   0xc000, "wbl", EA_DATA, EA_DN, F_ALU },
	{ "or",    0x8000, "wbl", EA_DATA, EA_DN, F_ALU },
	{ "add",   0xd100, "wbl", EA_DN, EA_MEMORY, F_ALU },
	{ "sub",   0x9100, "wbl", EA_DN, EA_MEMORY, F_ALU },
	{ "and",   0xc100, "wbl", EA_DN, EA_MEMORY, F_ALU },
	{ "or",    0x8100, "wbl", EA_DN, EA_MEMORY, F_ALU },
	{ "eor",   0xb100, "wbl", EA_DN, EA_ALTER, F_ALU },
	{ "adda",  0xd0c0, "wl", EA_ALL, EA_AN, F_ADDR },
	{ "suba",  0x90c0, "wl", EA_ALL, EA_AN, F_ADDR },
	{ "cmpa",  0xb0c0, "wl", EA_ALL, EA_AN, F_ADDR },
	{ "ori",   0x003c, "b", EA_IMM, EA_CCR, F_LITERAL },
	{ "andi",  0x023c, "b", EA_IMM, EA_CCR, F_LITERAL },
	{ "eori",  0x0a3c, "b", EA_IMM, EA_CCR, F_LITERAL },
	{ "ori",   0x007c, "w", EA_IMM, EA_SR, F_LITERAL },
	{ "andi",  0x027c, "w", EA_IMM, EA_SR, F_LITERAL },
	{ "eori",  0x0a7c, "w", EA_IMM, EA_SR, F_LITERAL },
	{ "ori",   0x0000, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "andi",  0x0200, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "subi",  0x0400, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "addi",  0x0600, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "eori",  0x0a00, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "cmpi",  0x0c00, "wbl", EA_IMM, EA_ALTER, F_IMM },
	{ "addq",  0x5000, "wbl", EA_IMM, EA_ALTER | EA_AN, F_QUICK },
	{ "subq",  0x5100, "wbl", EA_IMM, EA_ALTER | EA_AN, F_QUICK },
	{ "negx",  0x4000, "wbl", EA_ALTER, EA_NONE, F_UNARY },
	{ "clr",   0x4200, "wbl", EA_ALTER, EA_NONE, F_UNARY },
	{ "neg",   0x4400, "wbl", EA_ALTER, EA_NONE, F_UNARY },
	{ "not",   0x4600, "wbl", EA_ALTER, EA_NONE, F_UNARY },
	{ "tst",   0x4a00, "wbl", EA_ALTER, EA_NONE, F_UNARY },
	{ "nbcd",  0x4800, "b", EA_ALTER, EA_NONE, F_READ },
	{ "tas",   0x4ac0, "b", EA_ALTER, EA_NONE, F_READ },
	{ "jmp",   0x4ec0, "", EA_CONTROL, EA_NONE, F_READ },
	{ "jsr",   0x4e80, "", EA_CONTROL, EA_NONE, F_READ },
	{ "pea",   0x4840, "l", EA_CONTROL, EA_NONE, F_READ },
	{ "lea",   0x41c0, "l", EA_CONTROL, EA_AN, F_READ },
	{ "chk",   0x4180, "w", EA_DATA, EA_DN, F_READ },
	{ "mulu",  0xc0c0, "w", EA_DATA, EA_DN, F_READ },
	{ "muls",  0xc1c0, "w", EA_DATA, EA_DN, F_READ },
	{ "divu",  0x80c0, "w", EA_DATA, EA_DN, F_READ },
	{ "divs",  0x81c0, "w", EA_DATA, EA_DN, F_READ },
	{ "btst",  0x0100, "b", EA_DN, EA_IMM, F_WRITE },
	{ "btst",  0x0000, "bl", EA_DN | EA_IMM, EA_ALTER | EA_PC, F_BIT },
	{ "bchg",  0x0040, "bl", EA_DN | EA_IMM, EA_ALTER, F_BIT },
	{ "bclr",  0x0080, "bl", EA_DN | EA_IMM, EA_ALTER, F_BIT },
	{ "bset",  0x00c0, "bl", EA_DN | EA_IMM, EA_ALTER, F_BIT },
	{ "addx",  0xd100, "wbl", EA_DN | EA_PRE, EA_DN | EA_PRE, F_PAIR },
	{ "subx",  0x9100, "wbl", EA_DN | EA_PRE, EA_DN | EA_PRE, F_PAIR },
	{ "abcd",  0xc100, "b", EA_DN | EA_PRE, EA_DN | EA_PRE, F_PAIR },
	{ "sbcd",  0x8100, "b", EA_DN | EA_PRE, EA_DN | EA_PRE, F_PAIR },
	{ "cmpm",  0xb108, "wbl", EA_POST, EA_POST, F_PAIR },
	{ "asr",   0xe000, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "asl",   0xe100, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "lsr",   0xe008, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "lsl",   0xe108, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "roxr",  0xe010, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "roxl",  0xe110, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "ror",   0xe018, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "rol",   0xe118, "wbl", EA_SHIFT, EA_DN | EA_NONE, F_SHIFT },
	{ "bsr",   0x6100, "wbls", EA_IMM, EA_NONE, F_BRANCH },
	{ "bra",   0x6000, "wbls", EA_IMM, EA_NONE, F_BRANCH },
	{ "dbt",   0x50c8, "w", EA_DN, EA_IMM, F_DBCC },
	{ "st",    0x50c0, "b", EA_ALTER, EA_NONE, F_READ }
};

static int condition(const char *name) {
	static const char *const names[] = {
		"t", "f", "hi", "ls", "cc", "cs", "ne", "eq",
		"vc", "vs", "pl", "mi", "ge", "lt", "gt", "le"
	};
	if (!strcmp (name, "hs")) {
		return 4;
	}
	if (!strcmp (name, "lo")) {
		return 5;
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		if (!strcmp (name, names[i])) {
			return i;
		}
	}
	return -1;
}

static bool fits_short_branch(st32 disp) {
	return disp >= ST8_MIN && disp <= ST8_MAX && disp != 0 && disp != -1;
}

static int branch_opcode(int opcode, M68kOperand *target, ut32 pc, char suffix) {
	st32 disp = (ut32)target->value - pc;
	if (suffix == 'b' || suffix == 's') {
		return fits_short_branch (disp)? opcode | (ut8)disp: -1;
	}
	if (suffix != 'l' && (st16)disp != disp) {
		return -1;
	}
	put_value (target, disp, suffix == 'l');
	return opcode | (suffix == 'l'? 0xff: 0);
}

static int encode_form(const M68kForm *form, int opcode, char suffix, ut32 pc, M68kOperand *a, M68kOperand *b) {
	char size = suffix? suffix: *form->sizes;
	int sc = size == 'b'? 0: size == 'l'? 2: 1;
	int x = a->bits & 7;
	int y = b->bits & 7;
	int read = (y << 9) | a->bits;
	int write = (x << 9) | b->bits;
	if (!sc && (a->kind == EA_AN || b->kind == EA_AN)) {
		return -1;
	}
	switch (form->format) {
	case F_BRANCH:
		return branch_opcode (opcode, a, pc, suffix);
	case F_DBCC:
		return branch_opcode (opcode | x, b, pc, 'w');
	case F_FIXED:
		return opcode | x | y;
	case F_EXT:
		return opcode | (sc == 2? 0x40: 0) | x;
	case F_EXG:
		if (a->kind == b->kind) {
			return opcode | (x << 9) | b->bits;
		}
		return 0xc188 | (a->kind == EA_DN? (x << 9) | y: (y << 9) | x);
	case F_TRAP:
		return a->value >= 0 && a->value <= 15? opcode | a->value: -1;
	case F_MOVEQ:
		return a->value >= ST8_MIN && a->value <= UT8_MAX? opcode | (y << 9) | (ut8)a->value: -1;
	case F_SHIFT:
		if (b->kind == EA_NONE) {
			if (sc != 1 || !(a->kind & EA_MEMORY)) {
				return -1;
			}
			return 0xe0c0 | (opcode & 0x100) | ((opcode & 0x18) << 6) | a->bits;
		}
		if (a->kind == EA_DN) {
			return opcode | 0x20 | (sc << 6) | write;
		}
		// fallthrough
	case F_QUICK:
		if (a->kind != EA_IMM || a->value < 1 || a->value > 8) {
			return -1;
		}
		return opcode | ((a->value & 7) << 9) | (sc << 6) | b->bits;
	case F_BIT:
		if (a->kind == EA_DN) {
			return opcode | 0x100 | write;
		}
		if (a->value < 0 || a->value > UT8_MAX) {
			return -1;
		}
		put_value (a, a->value, false);
		return opcode | 0x800 | b->bits;
	case F_PAIR:
		if (a->kind != b->kind) {
			return -1;
		}
		return opcode | (y << 9) | (sc << 6) | (a->kind == EA_PRE? 8: 0) | x;
	case F_MOVEP:
		return opcode | (sc == 2? 0x40: 0) | (a->kind == EA_DN? (x << 9) | y: (y << 9) | x);
	case F_MOVEM:
		{
			ut16 mask = a->value;
			if (b->kind == EA_PRE) {
				mask = 0;
				int i;
				for (i = 0; i < 16; i++) {
					mask = (mask << 1) | ((a->value >> i) & 1);
				}
			}
			put_value (a, mask, false);
			return opcode | (sc == 2? 0x40: 0) | b->bits;
		}
	case F_LINK:
		opcode |= x;
		break;
	case F_LITERAL:
		break;
	case F_MOVE:
		opcode = (sc == 0? 0x1000: sc == 1? 0x3000: 0x2000) | read | ((b->bits >> 3) << 6);
		break;
	case F_UNARY:
		return opcode | (sc << 6) | a->bits;
	case F_ALU:
		opcode |= (sc << 6) | (opcode & 0x100? write: read);
		break;
	case F_ADDR:
		opcode |= (sc == 2? 0x100: 0) | read;
		break;
	case F_READ:
		opcode |= read;
		break;
	case F_WRITE:
		opcode |= write;
		break;
	case F_IMM:
		opcode |= (sc << 6) | b->bits;
		break;
	}
	M68kOperand *imm = b->kind == EA_IMM? b: a;
	if (imm->kind == EA_IMM) {
		st64 n = imm->value;
		if ((!sc && (n < ST8_MIN || n > UT8_MAX)) || (sc == 1 && (n < ST16_MIN || n > UT16_MAX))) {
			return -1;
		}
		put_value (imm, sc? n: (ut8)n, sc == 2);
	}
	return opcode;
}

static bool encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	R_RETURN_VAL_IF_FAIL (s && op && op->mnemonic, false);
	char line[M68K_MAX_LINE];
	size_t length = r_str_nlen (op->mnemonic, sizeof (line));
	if (length == sizeof (line)) {
		return false;
	}
	memcpy (line, op->mnemonic, length + 1);
	r_str_trim (line);
	r_str_case (line, false);
	char *args = strpbrk (line, " \t");
	if (args) {
		*args++ = 0;
	}
	char suffix = 0;
	char *dot = strchr (line, '.');
	if (dot) {
		*dot++ = 0;
		if (!*dot || dot[1]) {
			return false;
		}
		suffix = *dot;
	}
	const bool sizing = mask & R_ARCH_ENCODE_MASK_SIZING;
	const char *name = line;
	int cc = 0;
	if (r_str_startswith (name, "db")) {
		cc = !strcmp (name, "dbra")? 1: condition (name + 2);
		if (cc < 0) {
			return false;
		}
		if (sizing) {
			op->size = 4;
			return true;
		}
		name = "dbt";
	} else if (*name == 'b' || *name == 's') {
		int cond = condition (name + 1);
		if (*name == 'b' && cond >= 2) {
			cc = cond;
			name = "bra";
		} else if (*name == 's' && cond >= 0) {
			cc = cond;
			name = "st";
		}
	}
	M68kOperand a = { .kind = EA_NONE };
	M68kOperand b = { .kind = EA_NONE };
	const ut32 pc = op->addr + 2;
	if (args) {
		bool movem = !strcmp (name, "movem");
		const char *p = r_str_trim_head_ro (args);
		a.kind = parse_operand (&p, &a, pc + (movem? 2: 0), movem);
		if (*name == 'b' && (!strcmp (name, "bra") || !strcmp (name, "bsr"))) {
			if (!suffix) {
				st32 disp = (ut32)a.value - pc;
				// Shortening a branch to the next label would give it a reserved zero displacement.
				bool adjacent = op->hint.size == 4 && disp == 2;
				suffix = !a.kind || (fits_short_branch (disp) && !adjacent)? 'b': 'w';
			}
			if (sizing) {
				op->size = suffix == 'l'? 6: suffix == 'w'? 4: 2;
				return true;
			}
		}
		if (take (&p, ',')) {
			ut32 next = pc + (movem || a.kind == EA_IMM? 2: a.len);
			b.kind = parse_operand (&p, &b, next, movem);
		}
		if (*p || !a.kind || !b.kind) {
			return false;
		}
	}
	const M68kForm *f;
	for (f = forms; f < forms + R_ARRAY_SIZE (forms); f++) {
		if (!(a.kind & f->src) || !(b.kind & f->dst) || strcmp (name, f->name) || (suffix && !strchr (f->sizes, suffix))) {
			continue;
		}
		// MOVEM always writes the register mask before the memory extension.
		M68kOperand *first = b.kind == EA_LIST? &b: &a;
		M68kOperand *second = b.kind == EA_LIST? &a: &b;
		int opcode = encode_form (f, f->opcode | (cc << 8), suffix, pc, first, second);
		ut8 buf[M68K_MAX_OP_SIZE];
		size_t len = 2 + first->len + second->len;
		if (opcode < 0 || len > sizeof (buf)) {
			return false;
		}
		r_write_be16 (buf, opcode);
		memcpy (buf + 2, first->ext, first->len);
		memcpy (buf + 2 + first->len, second->ext, second->len);
		return r_anal_op_set_bytes (op, op->addr, buf, len);
	}
	return false;
}
