/* radare - GPL - Copyright 2016-2026 - pancake */

#define R_LOG_ORIGIN "arch.stm8"

#include <r_arch.h>
#include "gmtdisas/asm.c"

// cc bits: V 0x80, H 0x10, N 4, Z 2, C 1
static const char *stm8_jump_cond(const char *mn) {
	static const struct {
		const char *name;
		const char *cond;
	} conds[] = {
		{ "jrugt", "3,cc,&,!" }, { "jrule", "3,cc,&" },
		{ "jrnc", "1,cc,&,!" }, { "jrc", "1,cc,&" },
		{ "jrne", "2,cc,&,!" }, { "jreq", "2,cc,&" },
		{ "jrnv", "0x80,cc,&,!" }, { "jrv", "0x80,cc,&" },
		{ "jrpl", "4,cc,&,!" }, { "jrmi", "4,cc,&" },
		{ "jrsgt", "5,cc,>>,cc,^,4,&,2,cc,&,|,!" },
		{ "jrsle", "5,cc,>>,cc,^,4,&,2,cc,&,|" },
		{ "jrsge", "5,cc,>>,cc,^,4,&,!" },
		{ "jrslt", "5,cc,>>,cc,^,4,&" },
		{ "jrnh", "0x10,cc,&,!" }, { "jrh", "0x10,cc,&" },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (conds); i++) {
		const size_t n = strlen (conds[i].name);
		if (!strncmp (mn, conds[i].name, n) && mn[n] == ' ') {
			return conds[i].cond;
		}
	}
	return NULL;
}


typedef struct {
	char rd[96];   // expression that reads the byte operand
	char addr[64]; // address expression, empty for registers and immediates
	bool ok;
} Stm8Operand;

static bool stm8_is_num(const char *s) {
	return s[0] == '0' && s[1] == 'x' && s[2] && strspn (s + 2, "0123456789abcdefABCDEF") == strlen (s + 2);
}

// byte operands only: a, an immediate, [addr], [x], [y], [x + off], [sp + off]
static void stm8_operand(Stm8Operand *o, const char *s) {
	memset (o, 0, sizeof (*o));
	if (!strcmp (s, "a")) {
		strcpy (o->rd, "a");
		o->ok = true;
	} else if (stm8_is_num (s)) {
		snprintf (o->rd, sizeof (o->rd), "%s", s);
		o->ok = true;
	} else if (*s == '[' && s[strlen (s) - 1] == ']') {
		char in[48];
		snprintf (in, sizeof (in), "%.*s", (int)strlen (s) - 2, s + 1);
		char reg[8], num[24];
		if (stm8_is_num (in)) {
			snprintf (o->addr, sizeof (o->addr), "%s", in);
			o->ok = true;
		} else if (!strcmp (in, "x") || !strcmp (in, "y")) {
			snprintf (o->addr, sizeof (o->addr), "%s", in);
			o->ok = true;
		} else if (sscanf (in, "%7s + %23s", reg, num) == 2 && stm8_is_num (num)
				&& (!strcmp (reg, "x") || !strcmp (reg, "y") || !strcmp (reg, "sp"))) {
			snprintf (o->addr, sizeof (o->addr), "%s,%s,+", num, reg);
			o->ok = true;
		}
		if (o->ok) {
			snprintf (o->rd, sizeof (o->rd), "%s,[1]", o->addr);
		}
	}
}

// push one flag, bit is the cc position and e an expression that leaves 0 or 1
static void stm8_flag(RStrBuf *sb, int bit, const char *e) {
	r_strbuf_appendf (sb, "%d,%s,<<,", bit, e);
}

// ESIL of the byte ALU opcodes, R is the result expression. Flags are all
// computed from the old operands, then merged into cc once
static bool stm8_alu_esil(RStrBuf *sb, const char *mn) {
	char op[8] = {0}, a1[64] = {0}, a2[64] = {0};
	const char *sp = strchr (mn, ' ');
	if (!sp || sp - mn >= (int)sizeof (op)) {
		return false;
	}
	memcpy (op, mn, sp - mn);
	const int nops = sscanf (sp + 1, "%63[^,], %63[^\n]", a1, a2);
	Stm8Operand d, m;
	char R[192], e[768];
	const char *store = NULL;
	int mask = 0;
	bool wr = true;
	stm8_operand (&d, a1);
	if (nops < 1 || !d.ok) {
		return false;
	}
	RStrBuf *fl = r_strbuf_new ("");
	int nflags = 0;
#define FLAG(bit, ex) do { stm8_flag (fl, bit, ex); nflags++; } while (0)
#define NZ() do { \
		snprintf (e, sizeof (e), "7,%s,>>,1,&", R); FLAG (2, e); \
		snprintf (e, sizeof (e), "0xff,%s,&,!", R); FLAG (1, e); mask |= 6; } while (0)
	if (nops == 2) {
		stm8_operand (&m, a2);
		if (!m.ok) {
			goto fail;
		}
		const bool dst_a = !strcmp (a1, "a");
		if (!strcmp (op, "ld")) {
			if (dst_a) {
				snprintf (R, sizeof (R), "%s", m.rd);
				store = "a";
			} else if (!strcmp (a2, "a") && *d.addr) {
				snprintf (R, sizeof (R), "a");
				store = d.addr;
			} else {
				goto fail;
			}
			NZ ();
		} else if (!dst_a) {
			goto fail;
		} else if (!strcmp (op, "and") || !strcmp (op, "or") || !strcmp (op, "xor") || !strcmp (op, "bcp")) {
			const char *c = !strcmp (op, "and") || !strcmp (op, "bcp")? "&": !strcmp (op, "or")? "|": "^";
			snprintf (R, sizeof (R), "%s,a,%s", m.rd, c);
			wr = strcmp (op, "bcp") != 0;
			store = "a";
			NZ ();
		} else if (!strcmp (op, "add") || !strcmp (op, "adc")) {
			const bool c = op[2] == 'c';
			snprintf (R, sizeof (R), c? "1,cc,&,%s,+,a,+": "%s,a,+", m.rd);
			store = "a";
			snprintf (e, sizeof (e), "8,%s,>>,1,&", R);
			FLAG (0, e);
			snprintf (e, sizeof (e), c? "4,1,cc,&,0xf,%s,&,+,0xf,a,&,+,>>,1,&": "4,0xf,%s,&,0xf,a,&,+,>>,1,&", m.rd);
			FLAG (4, e);
			snprintf (e, sizeof (e), "7,%s,%s,^,a,%s,^,&,>>,1,&", m.rd, R, R);
			FLAG (7, e);
			mask |= 0x91;
			NZ ();
		} else if (!strcmp (op, "sub") || !strcmp (op, "sbc") || !strcmp (op, "cp")) {
			const bool c = op[1] == 'b';
			snprintf (R, sizeof (R), c? "1,cc,&,%s,+,a,-": "%s,a,-", m.rd);
			wr = strcmp (op, "cp") != 0;
			store = "a";
			snprintf (e, sizeof (e), "8,%s,>>,1,&", R);
			FLAG (0, e);
			snprintf (e, sizeof (e), "7,%s,a,^,%s,a,^,&,>>,1,&", m.rd, R);
			FLAG (7, e);
			mask |= 0x81;
			NZ ();
		} else {
			goto fail;
		}
	} else {
		const char *O = d.rd;
		store = *d.addr? d.addr: "a";
		if (!strcmp (op, "inc")) {
			snprintf (R, sizeof (R), "1,%s,+", O);
			snprintf (e, sizeof (e), "0x80,0xff,%s,&,^,!", R);
			FLAG (7, e);
			mask |= 0x80;
			NZ ();
		} else if (!strcmp (op, "dec")) {
			snprintf (R, sizeof (R), "1,%s,-", O);
			snprintf (e, sizeof (e), "0x7f,0xff,%s,&,^,!", R);
			FLAG (7, e);
			mask |= 0x80;
			NZ ();
		} else if (!strcmp (op, "neg")) {
			snprintf (R, sizeof (R), "%s,0,-", O);
			snprintf (e, sizeof (e), "0x80,0xff,%s,&,^,!", R);
			FLAG (7, e);
			snprintf (e, sizeof (e), "%s,!,!", O);
			FLAG (0, e);
			mask |= 0x81;
			NZ ();
		} else if (!strcmp (op, "tnz")) {
			snprintf (R, sizeof (R), "%s", O);
			wr = false;
			NZ ();
		} else if (!strcmp (op, "clr")) {
			if (*d.addr) {
				r_strbuf_appendf (sb, "0,%s,=[1],", d.addr);
			} else {
				r_strbuf_append (sb, "0,a,=,");
			}
			r_strbuf_append (sb, "0xf9,cc,&=,2,cc,|=");
			r_strbuf_free (fl);
			return true;
		} else {
			goto fail;
		}
	}
	if (wr) {
		r_strbuf_appendf (sb, "%s,", R);
	}
	r_strbuf_append (sb, r_strbuf_get (fl));
	{
		int i;
		for (i = 1; i < nflags; i++) {
			r_strbuf_append (sb, "|,");
		}
	}
	r_strbuf_appendf (sb, "0x%02x,cc,&=,cc,|=", 0xff ^ mask);
	if (wr) {
		if (!strcmp (store, "a")) {
			r_strbuf_append (sb, ",a,=");
		} else {
			r_strbuf_appendf (sb, ",%s,=[1]", store);
		}
	}
	r_strbuf_free (fl);
	return true;
fail:
	r_strbuf_free (fl);
	return false;
}

static bool stm8_op(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	int len = 0;
	ut64 jump = UT64_MAX;
	op->type = R_ANAL_OP_TYPE_ILL;
	// op->type = R_ANAL_OP_TYPE_NOP;
	op->mnemonic = stm8_disasm (op->addr, op->bytes, op->size, &op->type, &jump, &len);
	if (op->mnemonic) {
		const char *ox = strstr (op->mnemonic, " 0x");
		if (ox) {
			ut64 v = r_num_get (NULL, ox);
			if (v && v != UT64_MAX && v != op->jump) {
				op->val = v;
			}
		}
		ox = strstr (op->mnemonic, "[0x");
		if (ox) {
			ut64 v = r_num_get (NULL, ox + 1);
			if (v != UT64_MAX) {
				// we need to use op->ptr.. but disable icod refs for stm8 only
				op->ptr = v;
				if (op->type == R_ANAL_OP_TYPE_LOAD || op->type == R_ANAL_OP_TYPE_CJMP || r_str_startswith (op->mnemonic, "cp ") || r_str_startswith (op->mnemonic, "cpw ") || r_str_startswith (op->mnemonic, "tnz ") || r_str_startswith (op->mnemonic, "tnzw ") || r_str_startswith (op->mnemonic, "bcp ")) {
					op->direction = R_ANAL_OP_DIR_READ;
				} else if (op->type == R_ANAL_OP_TYPE_STORE || r_str_startswith (op->mnemonic, "clr ") || r_str_startswith (op->mnemonic, "mov ")) {
					op->direction = R_ANAL_OP_DIR_WRITE;
				} else {
					op->direction = R_ANAL_OP_DIR_RW;
				}
			}
		}
	}
	if (jump != UT64_MAX && (op->type == R_ANAL_OP_TYPE_JMP || op->type == R_ANAL_OP_TYPE_CJMP || op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_SWI)) {
		op->jump = jump;
		op->fail = UT64_MAX;
		switch (op->type) {
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_CALL:
			op->fail = op->addr + len; // not for non-conditional
			break;
		}
	}
	if (len == 1 && op->bytes[0] == 0x80) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		if ((len == 1 && op->bytes[0] == 0x42)
				|| (len == 2 && op->bytes[0] == 0x90 && op->bytes[1] == 0x42)) {
			const char *index = len == 1? "x": "y";
			r_strbuf_setf (&op->esil, "a,0xff,%s,&,*,%s,=,0xee,cc,&,cc,:=", index, index);
		} else if (len == 1 && op->bytes[0] == 0x80) {
			r_strbuf_set (&op->esil, "1,sp,+,0xffff,&,[1],cc,:=,2,sp,+,0xffff,&,[1],a,="
				",8,3,sp,+,0xffff,&,[1],<<,4,sp,+,0xffff,&,[1],|,x,="
				",8,5,sp,+,0xffff,&,[1],<<,6,sp,+,0xffff,&,[1],|,y,="
				",16,7,sp,+,0xffff,&,[1],<<,8,8,sp,+,0xffff,&,[1],<<,|,9,sp,+,0xffff,&,[1],|,pc,:=,9,sp,+,sp,=");
		} else if (len == 1 && op->bytes[0] == 0x9b) {
			r_strbuf_set (&op->esil, "0x28,cc,|,cc,:=");
		} else if (len == 1 && op->bytes[0] == 0x9a) {
			r_strbuf_set (&op->esil, "0xf7,cc,&,0x20,|,cc,:=");
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_CJMP) {
			const char *cond = stm8_jump_cond (op->mnemonic);
			if (cond) {
				r_strbuf_setf (&op->esil, "%s,?{,0x%"PFMT64x",pc,:=,}", cond, jump);
			}
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_JMP
				&& (r_str_startswith (op->mnemonic, "jra ") || (r_str_startswith (op->mnemonic, "jp ") && op->mnemonic[3] != '['))) {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",pc,:=", jump);
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_CALL
				&& ((r_str_startswith (op->mnemonic, "call ") && op->mnemonic[5] != '[') || r_str_startswith (op->mnemonic, "callr "))) {
			// the return address is pushed low byte first, the stack grows down
			r_strbuf_setf (&op->esil, "pc,sp,=[1],8,pc,>>,1,sp,-,=[1],2,sp,-,sp,:=,0x%"PFMT64x",pc,:=", jump);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "push a") || !strcmp (op->mnemonic, "push cc"))) {
			r_strbuf_setf (&op->esil, "%s,sp,=[1],1,sp,-,sp,:=", op->mnemonic + 5);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "pop a") || !strcmp (op->mnemonic, "pop cc"))) {
			r_strbuf_setf (&op->esil, "1,sp,+,sp,:=,sp,[1],%s,=", op->mnemonic + 4);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "pushw x") || !strcmp (op->mnemonic, "pushw y"))) {
			const char r = op->mnemonic[6];
			r_strbuf_setf (&op->esil, "%cl,sp,=[1],%ch,1,sp,-,=[1],2,sp,-,sp,:=", r, r);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "popw x") || !strcmp (op->mnemonic, "popw y"))) {
			r_strbuf_setf (&op->esil, "2,sp,+,[1],8,1,sp,+,[1],<<,|,%c,=,2,sp,+,sp,:=", op->mnemonic[5]);
		} else if (len == 1 && op->bytes[0] == 0x81) {
			r_strbuf_set (&op->esil, "2,sp,+,[1],8,1,sp,+,[1],<<,|,pc,:=,2,sp,+,sp,:=");
		} else if (op->mnemonic) {
			RStrBuf *sb = r_strbuf_new ("");
			if (stm8_alu_esil (sb, op->mnemonic)) {
				r_strbuf_set (&op->esil, r_strbuf_get (sb));
			}
			r_strbuf_free (sb);
		}
	}
	op->size = len;
	return op->size;
}

static char *regs(RArchSession *as) {
	const char *const p =
	"=PC	pc\n"
	"=SP	sp\n"
	"=SN	x\n"
	"=A0	x\n"
	"=A1	y\n"
	"=A2	a\n"
	"=R0	a\n"
	"gpr	pc	.24	0	0\n"
	"gpr	sp	.16	8	0\n"
	"gpr	x	.16	16	0\n"
	"gpr	y	.16	18	0\n"
	"gpr	a	.8	20	0\n"
	"gpr	xh	.8	17	0\n"
	"gpr	xl	.8	16	0\n"
	"gpr	yh	.8	19	0\n"
	"gpr	yl	.8	18	0\n"
	"gpr	cc	.8	21	0\n"
	;
	return strdup (p);
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 5;
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	}
	return 1; /* :D */
}

const RArchPlugin r_arch_plugin_stm8 = {
	.meta = {
		.name = "stm8",
		.desc = "STMicroelectronics 8-bit microcontroller unit",
		.author = "pancake",
		.license = "GPL-3.0-only",
	},
	.arch = "stm8",
	.endian = R_SYS_ENDIAN_LITTLE,
	.bits = R_SYS_BITS_PACK2 (8, 16),
	.info = archinfo,
	.decode = &stm8_op,
	.regs = &regs,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_stm8,
	.version = R2_VERSION
};
#endif
