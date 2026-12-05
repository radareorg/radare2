/* radare2 - LGPL - Copyright 2026 - hakarrr */
/* S390 (ESA/390 + z/Architecture) assembler for the s390.gnu plugin.
 * Parses the syntax printed by the disassembler and encodes against the
 * binutils opcode and operand tables of this plugin, so the decoder and the
 * encoder always agree on mnemonics, operand order and fields. */

#include "../../include/opcode/s390.h"

extern const struct s390_opcode s390_opcodes[];
extern const int s390_num_opcodes;
extern const struct s390_operand s390_operands[];

enum {
	S3_NONE = 0,
	S3_GPR,
	S3_FPR,
	S3_VR,
	S3_AR,
	S3_CR,
	S3_NUM,
	S3_MEM
};

typedef struct {
	int kind;
	st64 num;	/* S3_NUM value or S3_MEM displacement */
	int reg;	/* register index for the register kinds */
	bool paren;	/* S3_MEM: had a parenthesized part */
	int s1k;	/* slot kinds inside the parens: S3_NONE/S3_GPR/S3_NUM */
	int s2k;
	st64 s1;
	st64 s2;
	bool s1used;
	bool s2used;
} S3Operand;

static bool s3_is_digit(char c) {
	return c >= '0' && c <= '9';
}

static bool s3_parse_number(const char *s, st64 *num) {
	if (R_STR_ISEMPTY (s)) {
		return false;
	}
	char *end = NULL;
	st64 v = (st64)strtoll (s, &end, 0);
	if (end == s || (end && *end)) {
		return false;
	}
	*num = v;
	return true;
}

/* parse r0..r15 / f0..f15 / v0..v31 / a0..a15 / c0..c15, whole string */
static int s3_parse_reg(const char *s, int *kind) {
	char p = s[0];
	int want = S3_GPR;
	int max = 15;
	switch (p) {
	case 'r': want = S3_GPR; break;
	case 'f': want = S3_FPR; break;
	case 'v': want = S3_VR; max = 31; break;
	case 'a': want = S3_AR; break;
	case 'c': want = S3_CR; break;
	default: return -1;
	}
	if (!s3_is_digit (s[1])) {
		return -1;
	}
	char *end = NULL;
	long v = strtol (s + 1, &end, 10);
	if (end == s + 1 || (end && *end) || v < 0 || v > max) {
		return -1;
	}
	*kind = want;
	return (int)v;
}

static bool s3_parse_operand(const char *s, S3Operand *op) {
	memset (op, 0, sizeof (*op));
	op->kind = S3_NONE;
	if (R_STR_ISEMPTY (s)) {
		return false;
	}
	int rk = S3_GPR;
	int reg = s3_parse_reg (s, &rk);
	if (reg >= 0) {
		op->kind = rk;
		op->reg = reg;
		return true;
	}
	/* memory: NUM with optional (slot[, slot]) */
	const char *par = strchr (s, '(');
	char head[32];
	if (par) {
		size_t l = par - s;
		if (l < 1 || l >= sizeof (head)) {
			return false;
		}
		memcpy (head, s, l);
		head[l] = 0;
		const char *close = strrchr (par, ')');
		if (!close || close[1] || close == par + 1) {
			return false;
		}
		char inner[48];
		size_t il = close - par - 1;
		if (il < 1 || il >= sizeof (inner)) {
			return false;
		}
		memcpy (inner, par + 1, il);
		inner[il] = 0;
		char *comma = strchr (inner, ',');
		char *a = inner;
		char *b = NULL;
		if (comma) {
			*comma = 0;
			b = comma + 1;
			while (*b == ' ') {
				b++;
			}
			char *ta = a + strlen (a);
			while (ta > a && ta[-1] == ' ') {
				*--ta = 0;
			}
		}
		int k = S3_GPR;
		int r = s3_parse_reg (a, &k);
		if (r >= 0) {
			op->s1k = k;
			op->s1 = r;
		} else if (s3_parse_number (a, &op->s1)) {
			op->s1k = S3_NUM;
		} else {
			return false;
		}
		if (b && *b) {
			r = s3_parse_reg (b, &k);
			if (r >= 0) {
				op->s2k = k;
				op->s2 = r;
			} else if (s3_parse_number (b, &op->s2)) {
				op->s2k = S3_NUM;
			} else {
				return false;
			}
		}
		op->paren = true;
		s = head;
	}
	if (!s3_parse_number (s, &op->num)) {
		return false;
	}
	op->kind = par? S3_MEM: S3_NUM;
	return true;
}

static int s3_parse_operands(char *ops, S3Operand *out, int maxout) {
	int n = 0;
	char *p = ops;
	while (*p && n < maxout) {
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
		if (more) {
			const char *rest = q + 1;
			while (*rest == ' ') {
				rest++;
			}
			if (!*rest) {
				return -1; // trailing comma
			}
		}
		if (!s3_parse_operand (p, &out[n])) {
			return -1;
		}
		n++;
		p = more? q + 1: q;
	}
	return n;
}

static bool s3_next_reg_slot(S3Operand *m, int *reg) {
	if (m->s1k == S3_GPR && !m->s1used) {
		m->s1used = true;
		*reg = (int)m->s1;
		return true;
	}
	if (m->s2k == S3_GPR && !m->s2used) {
		m->s2used = true;
		*reg = (int)m->s2;
		return true;
	}
	return false;
}

static bool s3_next_num_slot(S3Operand *m, st64 *num) {
	if (m->s1k == S3_NUM && !m->s1used) {
		m->s1used = true;
		*num = m->s1;
		return true;
	}
	if (m->s2k == S3_NUM && !m->s2used) {
		m->s2used = true;
		*num = m->s2;
		return true;
	}
	return false;
}

static void s3_putbits(ut8 *w, int shift, int bits, ut64 v) {
	int i;
	for (i = 0; i < bits; i++) {
		if ((v >> (bits - 1 - i)) & 1) {
			int p = shift + i;
			w[p >> 3] |= 0x80 >> (p & 7);
		}
	}
}

/* write a vector register field; v16-v31 put the high bit in the RXB nibble */
static void s3_place_vr(ut8 *w, int shift, int bits, ut64 v) {
	if (v > 15) {
		/* the RXB nibble sits at bits 36-39, one bit per vector field */
		int rxb = -1;
		switch (shift) {
		case 8: rxb = 36; break;
		case 12: rxb = 37; break;
		case 16: rxb = 38; break;
		case 32: rxb = 39; break;
		}
		if (rxb >= 0) {
			s3_putbits (w, rxb, 1, 1);
			v &= 15;
		}
	}
	s3_putbits (w, shift, bits, v);
}

/* store an operand value, splitting the 20-bit long displacement */
static void s3_place(ut8 *w, const struct s390_operand *od, ut64 v) {
	if (od->flags & S390_OPERAND_VR) {
		s3_place_vr (w, od->shift, od->bits, v);
		if (od->flags & S390_OPERAND_CP16) {
			/* the operand is also encoded a second time at bit 16 (vnot) */
			s3_place_vr (w, 16, od->bits, v);
		}
		return;
	}
	if (od->bits == 20 && od->shift == 20) {
		s3_putbits (w, 20, 12, v & 0xfff);
		s3_putbits (w, 32, 8, (v >> 12) & 0xff);
		return;
	}
	s3_putbits (w, od->shift, od->bits, v);
}

static bool s3_fits_unsigned(st64 v, int bits) {
	return v >= 0 && v < (1LL << bits);
}

/* strict two's complement range, no zero-extended alias */
static bool s3_fits_signed_strict(st64 v, int bits) {
	return v >= -(1LL << (bits - 1)) && v <= (1LL << (bits - 1)) - 1;
}

static bool s3_fits_signed(st64 v, int bits) {
	if (v >= -(1LL << (bits - 1)) && v <= (1LL << (bits - 1)) - 1) {
		return true;
	}
	/* also accept the zero-extended alias of a negative value */
	return v >= 0 && v < (1LL << bits) && (v & (1LL << (bits - 1)));
}

/* Capstone prints the general register operand of these decimal floating
 * point instructions with an f name; accept that text as the disassembler
 * writes it. Nothing else takes an f register in a general register slot. */
static bool s3_fpr_text_for_gpr(const char *name) {
	return !strcmp (name, "rrdtr") || !strcmp (name, "rrxtr") || !strcmp (name, "iedtr");
}

/* assign base/index register slots when a memory group closes. basel and
 * indexl are operand list positions, or -1 when the group has no such field */
static bool s3_close_mem(ut8 *w, const struct s390_opcode *e, int basel, int indexl,
		S3Operand *cur) {
	const bool has_base = basel >= 0;
	const bool has_index = indexl >= 0;
	const bool vidx = has_index && (s390_operands[e->operands[indexl]].flags & S390_OPERAND_VR);
	/* slot 1 can be an index (GPR, or VR for a vector index) or the lone base */
	const int idxkind = vidx? S3_VR: S3_GPR;
	if (has_index && has_base) {
		bool s1_idx = cur->s1k == idxkind && !cur->s1used;
		bool s1_gpr = cur->s1k == S3_GPR && !cur->s1used;
		bool s2_gpr = cur->s2k == S3_GPR && !cur->s2used;
		if (s1_idx && s2_gpr) {
			/* index, base */
			s3_place (w, &s390_operands[e->operands[indexl]], (ut64)cur->s1);
			cur->s1used = true;
			s3_place (w, &s390_operands[e->operands[basel]], (ut64)cur->s2);
			cur->s2used = true;
		} else if (vidx && s1_idx) {
			/* one vector register: it is the index, the base stays r0 */
			s3_place (w, &s390_operands[e->operands[indexl]], (ut64)cur->s1);
			cur->s1used = true;
		} else if (!vidx && s1_gpr) {
			/* one GPR in the text: it is the base, the index is 0 */
			s3_place (w, &s390_operands[e->operands[basel]], (ut64)cur->s1);
			cur->s1used = true;
		} else if (s2_gpr) {
			s3_place (w, &s390_operands[e->operands[basel]], (ut64)cur->s2);
			cur->s2used = true;
		}
	} else if (has_base) {
		bool s1_gpr = cur->s1k == S3_GPR && !cur->s1used;
		bool s2_gpr = cur->s2k == S3_GPR && !cur->s2used;
		if (s1_gpr) {
			s3_place (w, &s390_operands[e->operands[basel]], (ut64)cur->s1);
			cur->s1used = true;
		} else if (s2_gpr) {
			s3_place (w, &s390_operands[e->operands[basel]], (ut64)cur->s2);
			cur->s2used = true;
		}
	}
	/* any unconsumed slot left is a syntax mismatch */
	if ((cur->s1k != S3_NONE && !cur->s1used) ||
		(cur->s2k != S3_NONE && !cur->s2used)) {
		return false;
	}
	return true;
}

/* like s3_try_entry but with explicit group handling */
static bool s3_match_entry(const struct s390_opcode *e, S3Operand *ops, int nops,
		ut64 addr, ut8 *out) {
	S3Operand tmp[8];
	memcpy (tmp, ops, sizeof (S3Operand) * nops);
	ut8 w[8] = {0};
	memcpy (w, e->opcode, 6);
	int pi = 0;
	bool in_mem = false;
	int basel = -1, indexl = -1;
	S3Operand *cur = NULL;
	int li;
	for (li = 0; li < 6 && e->operands[li]; li++) {
		const struct s390_operand *od = &s390_operands[e->operands[li]];
		unsigned long f = od->flags;
		if (f & S390_OPERAND_DISP) {
			if (in_mem && !s3_close_mem (w, e, basel, indexl, cur)) {
				return false;
			}
			in_mem = true;
			basel = indexl = -1;
			if (pi >= nops) {
				return false;
			}
			cur = &tmp[pi++];
			if (cur->kind == S3_NUM) {
				cur->kind = S3_MEM; /* bare displacement, no parens */
			}
			if (cur->kind != S3_MEM) {
				return false;
			}
			st64 d = cur->num;
			if (od->flags & S390_OPERAND_SIGNED) {
				if (!s3_fits_signed (d, od->bits)) {
					return false;
				}
			} else if (!s3_fits_unsigned (d, od->bits)) {
				return false;
			}
			s3_place (w, od, (ut64)(d & ((1LL << od->bits) - 1)));
			continue;
		}
		if (f & (S390_OPERAND_BASE | S390_OPERAND_INDEX | S390_OPERAND_LENGTH)) {
			if (!in_mem) {
				return false;
			}
			if (f & S390_OPERAND_BASE) {
				basel = li;
			} else if (f & S390_OPERAND_INDEX) {
				indexl = li;
			} else {
				st64 len;
				if (!s3_next_num_slot (cur, &len)) {
					return false;
				}
				if (len < 1 || len > (1LL << od->bits)) {
					return false;
				}
				s3_place (w, od, (ut64)(len - 1));
			}
			continue;
		}
		unsigned long regclass = f & (S390_OPERAND_GPR | S390_OPERAND_FPR |
			S390_OPERAND_AR | S390_OPERAND_CR | S390_OPERAND_VR);
		if (regclass && in_mem && cur && li + 1 < 6 && e->operands[li + 1] &&
			(s390_operands[e->operands[li + 1]].flags & S390_OPERAND_BASE)) {
			/* register printed inside the parens (mvck family) */
			int reg;
			if (s3_next_reg_slot (cur, &reg)) {
				s3_place (w, od, (ut64)reg);
				continue;
			}
		}
		if (in_mem) {
			if (!s3_close_mem (w, e, basel, indexl, cur)) {
				return false;
			}
			in_mem = false;
		}
		if (pi >= nops) {
			return false;
		}
		S3Operand *o = &tmp[pi++];
		if (regclass) {
			int want = S3_GPR;
			if (f & S390_OPERAND_FPR) {
				want = S3_FPR;
			} else if (f & S390_OPERAND_VR) {
				want = S3_VR;
			} else if (f & S390_OPERAND_AR) {
				want = S3_AR;
			} else if (f & S390_OPERAND_CR) {
				want = S3_CR;
			}
			bool kind_ok = o->kind == want || (want == S3_GPR && o->kind == S3_FPR &&
				s3_fpr_text_for_gpr (e->name));
			if (!kind_ok || o->reg >= ((f & S390_OPERAND_VR) ? 32 : (1 << od->bits))) {
				return false;
			}
			s3_place (w, od, (ut64)o->reg);
			continue;
		}
		/* immediate or pc-relative */
		if (o->kind != S3_NUM) {
			return false;
		}
		st64 v = o->num;
		if (f & S390_OPERAND_PCREL) {
			st64 d = v - (st64)addr;
			if (d & 1) {
				return false;
			}
			v = d >> 1;
			if (!s3_fits_signed_strict (v, od->bits)) {
				return false;
			}
		} else if (f & S390_OPERAND_SIGNED) {
			if (!s3_fits_signed (v, od->bits)) {
				return false;
			}
		} else if (!s3_fits_unsigned (v, od->bits)) {
			return false;
		}
		s3_place (w, od, (ut64)(v & ((1LL << od->bits) - 1)));
	}
	if (in_mem && !s3_close_mem (w, e, basel, indexl, cur)) {
		return false;
	}
	if (pi != nops) {
		return false;
	}
	memcpy (out, w, 6);
	return true;
}

/* assemble one s390 instruction; returns 2, 4 or 6 and fills out, or -1 */
static int s390ass(const char *str, ut64 addr, ut8 *out) {
	if (R_STR_ISEMPTY (str)) {
		return -1;
	}
	char buf[160];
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
	S3Operand args[8];
	int nargs = 0;
	if (ops && *ops) {
		nargs = s3_parse_operands (ops, args, 8);
		if (nargs < 0) {
			return -1;
		}
	}
	int i;
	for (i = 0; i < s390_num_opcodes; i++) {
		const struct s390_opcode *e = &s390_opcodes[i];
		if (strcmp (name, e->name)) {
			continue;
		}
		if (s3_match_entry (e, args, nargs, addr, out)) {
			return e->oplen;
		}
	}
	return -1;
}
