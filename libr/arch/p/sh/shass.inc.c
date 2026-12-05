/* radare2 - LGPL - Copyright 2026 - hakarrr */
/* SH-1/SH-2/SH-4 assembler.
 * Encodes the exact syntax printed by the bundled GNU-derived disassembler
 * (gnu/sh-dis.c) by matching operands against the same sh_table used for
 * decoding, so both directions can never disagree about the ISA. */

#include <errno.h>
#include "gnu/sh-opc.h"

static bool SH_IS_DIGIT(char c) {
	return c >= 48 && c <= 57;
}

extern sh_opcode_info sh_table[]; /* defined in gnu/sh-dis.c */

typedef enum {
	SH_OP_INVALID = 0,
	SH_OP_NUM,	/* 0x12, -4, 42: immediate, displacement or branch target */
	SH_OP_REG,	/* r0 .. r15 */
	SH_OP_BANK,	/* r0_bank .. r7_bank */
	SH_OP_IND,	/* @rN */
	SH_OP_INC,	/* @rN+ */
	SH_OP_DEC,	/* @-rN */
	SH_OP_IND_R0,	/* @(r0,rN) */
	SH_OP_R0_GBR,	/* @(r0,gbr) */
	SH_OP_DISP_REG,	/* @(disp,rN) */
	SH_OP_DISP_GBR,	/* @(disp,gbr) */
	SH_OP_DISP_PC,	/* @(disp,pc) */
	SH_OP_SR,
	SH_OP_GBR,
	SH_OP_VBR,
	SH_OP_SSR,
	SH_OP_SPC,
	SH_OP_SGR,
	SH_OP_DBR,
	SH_OP_MACH,
	SH_OP_MACL,
	SH_OP_PR,
	SH_OP_FPUL,
	SH_OP_FPSCR,
	SH_OP_XMTRX,
	SH_OP_FREG,	/* fr0 .. fr15 */
	SH_OP_DREG,	/* dr0 .. dr14 (even) */
	SH_OP_XDREG,	/* xd0 .. xd14 (even) */
	SH_OP_FVREG	/* fv0, fv4, fv8, fv12 */
} ShOperandKind;

typedef struct {
	ShOperandKind kind;
	st64 num;	/* SH_OP_NUM value, displacement for SH_OP_DISP_* */
	int reg;	/* register index for the register-bearing kinds */
} ShOperand;

static bool sh_parse_number(const char *s, st64 *num) {
	/* standard SH syntax writes immediates as #imm */
	if (s && *s == '#') {
		s++;
	}
	if (R_STR_ISEMPTY (s)) {
		return false;
	}
	errno = 0;
	/* 64-bit hex (branch targets) wraps around: parse as unsigned */
	const char *p = s;
	bool neg = false;
	if (*p == '-') {
		neg = true;
		p++;
	}
	char *end = NULL;
	if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		ut64 v = strtoull (p, &end, 16);
		if (end == p || (end && *end) || errno == ERANGE) {
			return false;
		}
		*num = neg? -(st64)v: (st64)v;
		return true;
	}
	st64 v = (st64)strtoll (s, &end, 0);
	if (end == s || (end && *end) || errno == ERANGE) {
		return false;
	}
	*num = v;
	return true;
}

/* parse "r0" .. "r15" (not fr/dr/xd/fv), returns register index or -1 */
static int sh_parse_reg(const char *s) {
	if (s[0] != 'r' || !SH_IS_DIGIT (s[1])) {
		return -1;
	}
	char *end = NULL;
	long v = strtol (s + 1, &end, 10);
	if (end == s + 1 || v < 0 || v > 15) {
		return -1;
	}
	return end && !*end? (int)v: -1;
}

static bool sh_parse_paren(const char *s, ShOperand *op) {
	/* s points past "@(" ; forms: r0,rN | r0,gbr | num,rN | num,gbr | num,pc */
	const char *comma = strchr (s, ',');
	const char *close = strrchr (s, ')');
	if (!comma || !close || close < comma || close[1]) {
		return false;
	}
	char first[16], second[16];
	size_t l1 = comma - s;
	size_t l2 = close - comma - 1;
	if (l1 < 1 || l1 >= sizeof (first) || l2 < 1 || l2 >= sizeof (second)) {
		return false;
	}
	memcpy (first, s, l1);
	first[l1] = 0;
	memcpy (second, comma + 1, l2);
	second[l2] = 0;
	r_str_trim (first);
	r_str_trim (second);
	bool second_gbr = !strcmp (second, "gbr");
	bool second_pc = !strcmp (second, "pc");
	if (second_gbr) {
		if (!strcmp (first, "r0")) {
			op->kind = SH_OP_R0_GBR;
			return true;
		}
		if (sh_parse_number (first, &op->num)) {
			op->kind = SH_OP_DISP_GBR;
			return true;
		}
		return false;
	}
	if (second_pc) {
		if (sh_parse_number (first, &op->num)) {
			op->kind = SH_OP_DISP_PC;
			return true;
		}
		return false;
	}
	int reg = sh_parse_reg (second);
	if (reg < 0) {
		return false;
	}
	if (!strcmp (first, "r0")) {
		op->kind = SH_OP_IND_R0;
		op->reg = reg;
		return true;
	}
	if (sh_parse_number (first, &op->num)) {
		op->kind = SH_OP_DISP_REG;
		op->reg = reg;
		return true;
	}
	return false;
}

static const struct {
	const char *name;
	ShOperandKind kind;
} sh_sregs[] = {
	{ "sr", SH_OP_SR },
	{ "gbr", SH_OP_GBR },
	{ "vbr", SH_OP_VBR },
	{ "ssr", SH_OP_SSR },
	{ "spc", SH_OP_SPC },
	{ "sgr", SH_OP_SGR },
	{ "dbr", SH_OP_DBR },
	{ "mach", SH_OP_MACH },
	{ "macl", SH_OP_MACL },
	{ "pr", SH_OP_PR },
	{ "fpul", SH_OP_FPUL },
	{ "fpscr", SH_OP_FPSCR },
	{ "xmtrx", SH_OP_XMTRX },
	{ NULL, SH_OP_INVALID }
};

static bool sh_parse_operand(const char *s, ShOperand *op) {
	op->kind = SH_OP_INVALID;
	op->num = 0;
	op->reg = -1;
	if (R_STR_ISEMPTY (s)) {
		return false;
	}
	if (*s == '@') {
		s++;
		if (*s == '(') {
			return sh_parse_paren (s + 1, op);
		}
		bool dec = false;
		if (*s == '-') {
			dec = true;
			s++;
		}
		if (s[0] != 'r' || !SH_IS_DIGIT (s[1])) {
			return false;
		}
		char *end = NULL;
		long v = strtol (s + 1, &end, 10);
		if (end == s + 1 || v < 0 || v > 15) {
			return false;
		}
		if (dec) {
			if (*end) {
				return false;
			}
			op->kind = SH_OP_DEC;
			op->reg = (int)v;
			return true;
		}
		if (*end == '+' && !end[1]) {
			op->kind = SH_OP_INC;
			op->reg = (int)v;
			return true;
		}
		if (*end) {
			return false;
		}
		op->kind = SH_OP_IND;
		op->reg = (int)v;
		return true;
	}
	if (!strncmp (s, "fr", 2)) {
		int reg = sh_parse_reg (s + 1); /* reuse: "r" + digits */
		if (reg >= 0) {
			op->kind = SH_OP_FREG;
			op->reg = reg;
			return true;
		}
		return false;
	}
	if (!strncmp (s, "dr", 2)) {
		int reg = sh_parse_reg (s + 1);
		if (reg >= 0 && !(reg & 1)) {
			op->kind = SH_OP_DREG;
			op->reg = reg;
			return true;
		}
		return false;
	}
	if (!strncmp (s, "xd", 2) && SH_IS_DIGIT (s[2])) {
		char *end = NULL;
		long v = strtol (s + 2, &end, 10);
		if (end != s + 2 && (!end || !*end) && v >= 0 && v <= 14 && !(v & 1)) {
			op->kind = SH_OP_XDREG;
			op->reg = (int)v | 1;
			return true;
		}
		return false;
	}
	if (!strncmp (s, "fv", 2) && SH_IS_DIGIT (s[2])) {
		char *end = NULL;
		long v = strtol (s + 2, &end, 10);
		if (end != s + 2 && (!end || !*end) && v >= 0 && v <= 12 && !(v & 3)) {
			op->kind = SH_OP_FVREG;
			op->reg = (int)v >> 2;
			return true;
		}
		return false;
	}
	size_t i;
	for (i = 0; sh_sregs[i].name; i++) {
		if (!strcmp (s, sh_sregs[i].name)) {
			op->kind = sh_sregs[i].kind;
			return true;
		}
	}
	if (s[0] == 'r' && SH_IS_DIGIT (s[1])) {
		char *bank = strstr (s, "_bank");
		if (bank && !bank[5]) {
			char *end = NULL;
			long v = strtol (s + 1, &end, 10);
			if (end == bank && v >= 0 && v <= 7) {
				op->kind = SH_OP_BANK;
				op->reg = (int)v;
				return true;
			}
			return false;
		}
		int reg = sh_parse_reg (s);
		if (reg >= 0) {
			op->kind = SH_OP_REG;
			op->reg = reg;
			return true;
		}
		return false;
	}
	if (sh_parse_number (s, &op->num)) {
		op->kind = SH_OP_NUM;
		return true;
	}
	return false;
}

/* split operand list on top-level commas, trim spaces, parse each operand */
static int sh_parse_operands(char *ops, ShOperand *out, int maxout) {
	int n = 0;
	char *p = ops;
	while (*p) {
		if (n >= maxout) {
			return -1;
		}
		while (*p == ' ') {
			p++;
		}
		if (!*p) {
			break;
		}
		int depth = 0;
		char *q = p;
		while (*q && (depth > 0 || *q != ',')) {
			if (*q == '(') {
				depth++;
			} else if (*q == ')') {
				depth--;
			}
			q++;
		}
		char *end = q;
		while (end > p && end[-1] == ' ') {
			end--;
		}
		bool more = *q == ',';
		*end = 0;
		if (!sh_parse_operand (p, &out[n])) {
			return -1;
		}
		n++;
		p = more? q + 1: q;
		if (more) {
			/* a trailing comma leaves an operand missing */
			char *rest = p;
			while (*rest == ' ') {
				rest++;
			}
			if (!*rest) {
				return -1;
			}
		}
	}
	return n;
}

static bool sh_arg_is_reg_n(sh_arg_type a) {
	switch (a) {
	case A_REG_N:
	case A_DEC_N:
	case A_INC_N:
	case A_IND_N:
	case A_DISP_REG_N:
	case A_IND_R0_REG_N:
	case F_REG_N:
	case D_REG_N:
	case DX_REG_N:
	case V_REG_N:
	case FD_REG_N:
		return true;
	default:
		return false;
	}
}

static bool sh_arg_is_reg_m(sh_arg_type a) {
	switch (a) {
	case A_REG_M:
	case A_DEC_M:
	case A_INC_M:
	case A_IND_M:
	case A_DISP_REG_M:
	case A_IND_R0_REG_M:
	case F_REG_M:
	case D_REG_M:
	case DX_REG_M:
	case V_REG_M:
		return true;
	default:
		return false;
	}
}

/* match one parsed operand against one table argument; fill extracted fields */
static bool sh_arg_match(sh_arg_type a, const ShOperand *o, int *rn, int *rm, int *rb, st64 *imm) {
	switch (a) {
	case A_R0:
		return o->kind == SH_OP_REG && o->reg == 0;
	case A_REG_B:
		if (o->kind == SH_OP_BANK) {
			*rb = o->reg;
			return true;
		}
		return false;
	case A_SR:
		return o->kind == SH_OP_SR;
	case A_GBR:
		return o->kind == SH_OP_GBR;
	case A_VBR:
		return o->kind == SH_OP_VBR;
	case A_SSR:
		return o->kind == SH_OP_SSR;
	case A_SPC:
		return o->kind == SH_OP_SPC;
	case A_SGR:
		return o->kind == SH_OP_SGR;
	case A_DBR:
		return o->kind == SH_OP_DBR;
	case A_MACH:
		return o->kind == SH_OP_MACH;
	case A_MACL:
		return o->kind == SH_OP_MACL;
	case A_PR:
		return o->kind == SH_OP_PR;
	case FPUL_N:
	case FPUL_M:
		return o->kind == SH_OP_FPUL;
	case FPSCR_N:
	case FPSCR_M:
		return o->kind == SH_OP_FPSCR;
	case XMTRX_M4:
		return o->kind == SH_OP_XMTRX;
	case F_FR0:
		return o->kind == SH_OP_FREG && o->reg == 0;
	case A_IMM:
		if (o->kind == SH_OP_NUM) {
			*imm = o->num;
			return true;
		}
		return false;
	case A_BDISP12:
	case A_BDISP8:
		if (o->kind == SH_OP_NUM) {
			*imm = o->num;
			return true;
		}
		return false;
	case A_DISP_GBR:
		if (o->kind == SH_OP_DISP_GBR) {
			*imm = o->num;
			return true;
		}
		return false;
	case A_DISP_PC:
		if (o->kind == SH_OP_DISP_PC) {
			*imm = o->num;
			return true;
		}
		return false;
	case A_R0_GBR:
		return o->kind == SH_OP_R0_GBR;
	default:
		break;
	}
	/* register-bearing arguments */
	if (sh_arg_is_reg_n (a) || sh_arg_is_reg_m (a)) {
		bool ok = false;
		switch (a) {
		case A_REG_N:
		case A_REG_M:
			ok = o->kind == SH_OP_REG;
			break;
		case A_DEC_N:
		case A_DEC_M:
			ok = o->kind == SH_OP_DEC;
			break;
		case A_INC_N:
		case A_INC_M:
			ok = o->kind == SH_OP_INC;
			break;
		case A_IND_N:
		case A_IND_M:
			ok = o->kind == SH_OP_IND;
			break;
		case A_DISP_REG_N:
		case A_DISP_REG_M:
			if (o->kind == SH_OP_DISP_REG) {
				*imm = o->num;
				ok = true;
			}
			break;
		case A_IND_R0_REG_N:
		case A_IND_R0_REG_M:
			ok = o->kind == SH_OP_IND_R0;
			break;
		case F_REG_N:
		case F_REG_M:
			ok = o->kind == SH_OP_FREG;
			break;
		case FD_REG_N:
			/* fabs, fneg, fsqrt, float and ftrc take frN or drN (even) */
			ok = o->kind == SH_OP_FREG || o->kind == SH_OP_DREG;
			break;
		case D_REG_N:
		case D_REG_M:
			ok = o->kind == SH_OP_DREG;
			break;
		case DX_REG_N:
		case DX_REG_M:
			ok = o->kind == SH_OP_DREG || o->kind == SH_OP_XDREG;
			break;
		case V_REG_N:
		case V_REG_M:
			ok = o->kind == SH_OP_FVREG;
			break;
		default:
			return false;
		}
		if (!ok) {
			return false;
		}
		if (sh_arg_is_reg_n (a)) {
			*rn = o->reg;
		} else {
			*rm = o->reg;
		}
		return true;
	}
	return false;
}

/* Displacements are unsigned fields: a negative value never fits. Only
 * 8 bit immediates (mov #-1, r0) also accept the sign-extended form. */
static bool sh_imm_fits(st64 imm, int shift, int bits, bool is_signed) {
	if (imm & ((1 << shift) - 1)) {
		return false;
	}
	st64 v = imm >> shift;
	if (v >= 0 && v < (1LL << bits)) {
		return true;
	}
	return is_signed && shift == 0 && bits == 8 && v >= -128 && v < 0;
}

static bool sh_branch_disp(st64 target, ut64 addr, int bits, ut32 *out) {
	st64 d = target - (st64)addr - 4;
	if (d & 1) {
		return false;
	}
	d >>= 1;
	if (d < -(1LL << (bits - 1)) || d > (1LL << (bits - 1)) - 1) {
		return false;
	}
	*out = (ut32)(d & ((1 << bits) - 1));
	return true;
}

/* place the extracted fields into the 4 nibbles of one table entry */
static bool sh_encode_entry(const sh_opcode_info *e, int rn, int rm, int rb,
		st64 imm, bool imm_signed, ut64 addr, ut16 *word) {
	ut8 nib[4] = {0};
	int n;
	for (n = 0; n < 4; n++) {
		int t = e->nibbles[n];
		if (t < 16) {
			nib[n] = t;
			continue;
		}
		switch (t) {
		case REG_N:
		case REG_N_D:
			if (rn < 0) {
				return false;
			}
			if (t == REG_N_D && (rn & 1)) {
				return false;
			}
			nib[n] = rn & 0xf;
			break;
		case REG_M:
			if (rm < 0) {
				return false;
			}
			nib[n] = rm & 0xf;
			break;
		case REG_B:
			if (rb < 0) {
				return false;
			}
			nib[n] = 0x8 | (rb & 7);
			break;
		case REG_NM:
			if (rn < 0 || rm < 0 || rn > 3 || rm > 3) {
				return false;
			}
			nib[n] = ((rn & 3) << 2) | (rm & 3);
			break;
		case REG_N_B01:
			if (rn < 0 || rn > 3) {
				return false;
			}
			nib[n] = ((rn & 3) << 2) | 1;
			break;
		case IMM_4:
		case DISP_4:
			if (!sh_imm_fits (imm, 0, 4, false)) {
				return false;
			}
			nib[n] = imm & 0xf;
			break;
		case IMM_4BY2:
			if (!sh_imm_fits (imm, 1, 4, false)) {
				return false;
			}
			nib[n] = (imm >> 1) & 0xf;
			break;
		case IMM_4BY4:
			if (!sh_imm_fits (imm, 2, 4, false)) {
				return false;
			}
			nib[n] = (imm >> 2) & 0xf;
			break;
		case IMM_8:
		case DISP_8:
			if (!sh_imm_fits (imm, 0, 8, imm_signed)) {
				return false;
			}
			nib[n] = (imm >> 4) & 0xf;
			nib[n + 1] = imm & 0xf;
			n++;
			break;
		case IMM_8BY2:
		case PCRELIMM_8BY2:
			if (!sh_imm_fits (imm, 1, 8, false)) {
				return false;
			}
			nib[n] = (imm >> 5) & 0xf;
			nib[n + 1] = (imm >> 1) & 0xf;
			n++;
			break;
		case IMM_8BY4:
		case PCRELIMM_8BY4:
			if (!sh_imm_fits (imm, 2, 8, false)) {
				return false;
			}
			nib[n] = (imm >> 6) & 0xf;
			nib[n + 1] = (imm >> 2) & 0xf;
			n++;
			break;
		case BRANCH_8: {
			ut32 v;
			if (!sh_branch_disp (imm, addr, 8, &v)) {
				return false;
			}
			nib[n] = (v >> 4) & 0xf;
			nib[n + 1] = v & 0xf;
			n++;
			break;
		}
		case BRANCH_12: {
			ut32 v;
			if (!sh_branch_disp (imm, addr, 12, &v)) {
				return false;
			}
			nib[n] = (v >> 8) & 0xf;
			nib[n + 1] = (v >> 4) & 0xf;
			nib[n + 2] = v & 0xf;
			n += 2;
			break;
		}
		default:
			return false;
		}
	}
	*word = ((ut16)nib[0] << 12) | ((ut16)nib[1] << 8) | ((ut16)nib[2] << 4) | nib[3];
	return true;
}

/* assemble one SH instruction; returns 2 and fills word on success, -1 on error */
static int shass(const char *str, ut64 addr, ut16 *word) {
	if (R_STR_ISEMPTY (str)) {
		return -1;
	}
	char buf[128];
	r_str_ncpy (buf, str, sizeof (buf));
	char *lc = buf;
	while (*lc) {
		*lc = tolower ((unsigned char)*lc);
		lc++;
	}
	char *sp = strchr (buf, ' ');
	char *name = buf;
	char *ops = NULL;
	if (sp) {
		*sp = 0;
		ops = sp + 1;
		while (*ops == ' ') {
			ops++;
		}
	}
	ShOperand args[4] = {0};
	int nargs = 0;
	if (ops && *ops) {
		nargs = sh_parse_operands (ops, args, 4);
		if (nargs < 0) {
			return -1;
		}
	}
	const sh_opcode_info *e;
	for (e = sh_table; e->name; e++) {
		if (strcmp (name, e->name)) {
			continue;
		}
		int want = 0;
		while (want < 4 && e->arg[want] != A_END) {
			want++;
		}
		if (want != nargs) {
			continue;
		}
		int rn = -1, rm = -1, rb = -1;
		st64 imm = 0;
		bool ok = true;
		bool imm_signed = false;
		int i;
		for (i = 0; i < nargs; i++) {
			/* only a real immediate operand may be negative; the
			 * disp fields of @(disp,...) share the nibble type */
			imm_signed |= e->arg[i] == A_IMM;
			if (!sh_arg_match (e->arg[i], &args[i], &rn, &rm, &rb, &imm)) {
				ok = false;
				break;
			}
		}
		if (!ok) {
			continue;
		}
		if (sh_encode_entry (e, rn, rm, rb, imm, imm_signed, addr, word)) {
			return 2;
		}
	}
	return -1;
}
