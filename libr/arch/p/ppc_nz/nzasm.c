/* radare - LGPL - Copyright 2026 - radare2 contributors */
/* PowerPC handmade assembler. 32-bit instructions; endianness from RArchSession config. */

#include <r_util.h>

/* ---------- Operand parsing ---------- */

static void skip_ws(const char **sp) {
	while (**sp == ' ' || **sp == '\t') {
		(*sp)++;
	}
}

static bool eat_char(const char **sp, char c) {
	skip_ws (sp);
	if (**sp != c) {
		return false;
	}
	(*sp)++;
	return true;
}

static bool eat_comma(const char **sp) {
	return eat_char (sp, ',');
}

/* Parse the decimal register number at s, 0..31. Returns the number or -1. */
static int parse_regnum(const char **sp, const char *s) {
	if (!isdigit ((ut8)*s)) {
		return -1;
	}
	char *end = NULL;
	const ut64 n = strtoull (s, &end, 10);
	if (n > 31) {
		return -1;
	}
	*sp = end;
	return (int)n;
}

/* Parse a GPR: "r0".."r31" or bare "0".."31". Returns register number or -1. */
static int parse_reg(const char **sp) {
	skip_ws (sp);
	const char *s = *sp;
	if (*s == 'r' || *s == 'R') {
		s++;
	}
	return parse_regnum (sp, s);
}

/* Parse an FPR: "f0".."f31". Returns register number or -1. */
static int parse_freg(const char **sp) {
	skip_ws (sp);
	const char *s = *sp;
	if (*s != 'f' && *s != 'F') {
		return -1;
	}
	s++;
	return parse_regnum (sp, s);
}

/* Parse a condition register field: "cr0".."cr7". Returns 0..7 or -1. */
static int parse_crf(const char **sp) {
	skip_ws (sp);
	const char *s = *sp;
	if ((s[0] != 'c' && s[0] != 'C') || (s[1] != 'r' && s[1] != 'R') || s[2] < '0' || s[2] > '7' || isalnum ((ut8)s[3])) {
		return -1;
	}
	*sp = s + 3;
	return s[2] - '0';
}

/* Parse a signed immediate: decimal, "0x..." hex, optional leading "-". */
static bool parse_imm(const char **sp, st64 *out) {
	skip_ws (sp);
	const char *s = *sp;
	if (!*s) {
		return false;
	}
	char *end = NULL;
	st64 v = strtoll (s, &end, 0);
	if (!end || end == s) {
		return false;
	}
	*out = v;
	*sp = end;
	return true;
}

/* Parse a D(rA) displacement form. Sets *disp_out and *ra_out. */
static bool parse_disp(const char **sp, st64 *disp_out, int *ra_out) {
	st64 d;
	if (!parse_imm (sp, &d) || !eat_char (sp, '(')) {
		return false;
	}
	int ra = parse_reg (sp);
	if (ra < 0 || !eat_char (sp, ')')) {
		return false;
	}
	*disp_out = d;
	*ra_out = ra;
	return true;
}

/* ---------- Instruction-form encoders ---------- */

/* D-form: |opcd 6|RT 5|RA 5|D 16|
 * SIMM/UIMM is the low 16 bits. Caller masks if needed. */
static ut32 enc_d(int op, int rt, int ra, int simm) {
	return (((ut32)op & 0x3f) << 26) |
		((rt & 0x1f) << 21) |
		((ra & 0x1f) << 16) |
		(simm & 0xffff);
}

/* DS-form: |opcd 6|RT 5|RA 5|DS 14|XO 2|
 * DS field is the upper 14 bits of a 16-bit displacement; low 2 bits must
 * be zero. xo selects the variant (0=ld/std, 1=ldu/stdu, 2=lwa). */
static ut32 enc_ds(int op, int rt, int ra, int ds, int xo) {
	return (((ut32)op & 0x3f) << 26) |
		((rt & 0x1f) << 21) |
		((ra & 0x1f) << 16) |
		((ds & 0xfffc)) |
		(xo & 3);
}

/* X-form: |opcd 6|RT 5|RA 5|RB 5|XO 10|Rc 1| */
static ut32 enc_x(int op, int rt, int ra, int rb, int xo, int rc) {
	return (((ut32)op & 0x3f) << 26) |
		((rt & 0x1f) << 21) |
		((ra & 0x1f) << 16) |
		((rb & 0x1f) << 11) |
		((xo & 0x3ff) << 1) |
		(rc & 1);
}

/* XO-form: |opcd 6|RT 5|RA 5|RB 5|OE 1|XO 9|Rc 1| */
static ut32 enc_xo(int op, int rt, int ra, int rb, int oe, int xo, int rc) {
	return (((ut32)op & 0x3f) << 26) |
		((rt & 0x1f) << 21) |
		((ra & 0x1f) << 16) |
		((rb & 0x1f) << 11) |
		((oe & 1) << 10) |
		((xo & 0x1ff) << 1) |
		(rc & 1);
}

/* B-form: |opcd 6|BO 5|BI 5|BD 14|AA 1|LK 1|
 * BD is signed 14-bit byte displacement (low 2 bits zero, range +/- 32 KiB). */
static ut32 enc_b(int op, int bo, int bi, int bd, int aa, int lk) {
	return (((ut32)op & 0x3f) << 26) |
		((bo & 0x1f) << 21) |
		((bi & 0x1f) << 16) |
		(bd & 0xfffc) |
		((aa & 1) << 1) |
		(lk & 1);
}

/* I-form: |opcd 6|LI 24|AA 1|LK 1|
 * LI is signed 24-bit byte displacement (low 2 bits zero, range +/- 32 MiB). */
static ut32 enc_i(int op, int li, int aa, int lk) {
	return (((ut32)op & 0x3f) << 26) |
		(li & 0x3fffffc) |
		((aa & 1) << 1) |
		(lk & 1);
}

/* XL-form: |opcd 6|BO 5|BI 5|---5|XO 10|LK 1|
 * Used for blr, bctr, bctrl. */
static ut32 enc_xl(int op, int bo, int bi, int xo, int lk) {
	return (((ut32)op & 0x3f) << 26) |
		((bo & 0x1f) << 21) |
		((bi & 0x1f) << 16) |
		((xo & 0x3ff) << 1) |
		(lk & 1);
}

/* XFX-form for mtspr/mfspr: |opcd 6|RT 5|spr 10|XO 10|Rc 1|
 * The SPR field is split: bits 11-15 hold the low 5 bits of SPR,
 * bits 16-20 hold the high 5 bits. */
static ut32 enc_xfx(int op, int rt, int spr, int xo) {
	int spr_lo = spr & 0x1f;
	int spr_hi = (spr >> 5) & 0x1f;
	int spr_field = (spr_lo << 5) | spr_hi;
	return (((ut32)op & 0x3f) << 26) |
		((rt & 0x1f) << 21) |
		((spr_field & 0x3ff) << 11) |
		((xo & 0x3ff) << 1);
}

/* ---------- Output emission ---------- */

static int emit_word(RArchSession *s, RAnalOp *op, ut32 word) {
	ut8 *buf = malloc (4);
	if (!buf) {
		return -1;
	}
	if (R_ARCH_CONFIG_IS_BIG_ENDIAN (s->config)) {
		r_write_be32 (buf, word);
	} else {
		r_write_le32 (buf, word);
	}
	free (op->bytes);
	op->bytes = buf;
	return 4;
}

/* The whole operand string must be consumed: trailing operands are an error. */
static int emit_word_end(RArchSession *s, RAnalOp *op, const char *p, ut32 word) {
	skip_ws (&p);
	if (*p) {
		return -1;
	}
	return emit_word (s, op, word);
}

/* ---------- Branch displacement helpers ---------- */

/* Compute a signed branch displacement from absolute target to op->addr,
 * verify it fits in `bits` and is 4-byte aligned. Returns true on success. */
static bool branch_disp(RAnalOp *op, st64 target, int bits, st64 *out) {
	st64 disp = target - (st64)op->addr;
	if (disp & 3) {
		return false;
	}
	st64 lim = 1LL << (bits - 1);
	if (disp >= lim || disp < -lim) {
		return false;
	}
	*out = disp;
	return true;
}

// ---------- Per-mnemonic handlers ----------
// Each handler receives a session, an op, and the argument-string suffix
// (just past the mnemonic + whitespace). Returns 4 on success, <=0 on error.

typedef int (*ppc_handler)(RArchSession *s, RAnalOp *op, const char *args);

#define REQ_REG(name) \
	int name = parse_reg (&p); \
	if (name < 0) { return -1; }

#define REQ_COMMA() \
	if (!eat_comma (&p)) { return -1; }

#define REQ_IMM(name) \
	st64 name; \
	if (!parse_imm (&p, &name)) { return -1; }

#define REQ_DISP(d_name, ra_name) \
	st64 d_name; int ra_name; \
	if (!parse_disp (&p, &d_name, &ra_name)) { return -1; }

/* Parse "rX, rY, rZ" into three register numbers. */
static bool parse_3reg(const char **p, int *r1, int *r2, int *r3) {
	*r1 = parse_reg (p);
	if (*r1 < 0 || !eat_comma (p)) {
		return false;
	}
	*r2 = parse_reg (p);
	if (*r2 < 0 || !eat_comma (p)) {
		return false;
	}
	*r3 = parse_reg (p);
	return *r3 >= 0;
}

/* Register rules of the load/store forms, from the Power ISA:
 * - update loads need RA != 0 and RA != RT, update stores need RA != 0
 * - lmw needs RA outside the range RT..31 to load, RA = 0 counts as register 0
 * - floating point update forms need RA != 0, RT is a different bank */
typedef enum {
	LS_PLAIN,
	LS_UPDATE_LOAD,
	LS_UPDATE_STORE,
	LS_MULTIPLE_LOAD
} LSKind;

static bool ls_regs_ok(LSKind kind, int rt, int ra, bool same_bank) {
	switch (kind) {
	case LS_UPDATE_LOAD:
		return ra != 0 && !(same_bank && ra == rt);
	case LS_UPDATE_STORE:
		return ra != 0;
	case LS_MULTIPLE_LOAD:
		return ra < rt;
	default:
		return true;
	}
}

/* Shared D-form load/store body. SIMM is signed-16 (-0x8000..0x7fff). */
static int dform_ls(RArchSession *s, RAnalOp *op, const char *args, int opcd, LSKind kind) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_DISP (d, ra);
	if (d < -0x8000 || d > 0x7fff || !ls_regs_ok (kind, rt, ra, true)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, rt, ra, (int)d));
}

/* D-form load/store with a floating point register as the data operand. */
static int dform_fls(RArchSession *s, RAnalOp *op, const char *args, int opcd, bool update) {
	const char *p = args;
	int frt = parse_freg (&p);
	if (frt < 0) {
		return -1;
	}
	REQ_COMMA ();
	REQ_DISP (d, ra);
	if (d < -0x8000 || d > 0x7fff || !ls_regs_ok (update? LS_UPDATE_STORE: LS_PLAIN, frt, ra, false)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, frt, ra, (int)d));
}

/* RT, RA, SIMM with a signed 16-bit immediate. */
static int dform_simm(RArchSession *s, RAnalOp *op, const char *args, int opcd) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_IMM (simm);
	if (simm < -0x8000 || simm > 0x7fff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, rt, ra, (int)simm));
}

/* RA, RS, UIMM with an unsigned 16-bit immediate; the destination is RA. */
static int dform_uimm(RArchSession *s, RAnalOp *op, const char *args, int opcd) {
	const char *p = args;
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_REG (rs);
	REQ_COMMA ();
	REQ_IMM (uimm);
	if (uimm < 0 || uimm > 0xffff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, rs, ra, (int)uimm));
}

/* M-form rotate: |opcd 6|RS 5|RA 5|SH/RB 5|MB 5|ME 5|Rc 1|
 * The destination is RA; by_reg selects RB (rlwnm) over an immediate SH. */
static int mform_rot(RArchSession *s, RAnalOp *op, const char *args, int opcd, bool by_reg, int rc) {
	const char *p = args;
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_REG (rs);
	REQ_COMMA ();
	st64 sh;
	if (by_reg) {
		sh = parse_reg (&p);
		if (sh < 0) {
			return -1;
		}
	} else if (!parse_imm (&p, &sh) || sh < 0 || sh > 31) {
		return -1;
	}
	REQ_COMMA ();
	REQ_IMM (mb);
	REQ_COMMA ();
	REQ_IMM (me);
	if (mb < 0 || mb > 31 || me < 0 || me > 31) {
		return -1;
	}
	return emit_word_end (s, op, p, ((ut32)opcd << 26) | ((rs & 0x1f) << 21) | ((ra & 0x1f) << 16) |
		(((int)sh & 0x1f) << 11) | (((int)mb & 0x1f) << 6) | (((int)me & 0x1f) << 1) | (rc & 1));
}

/* twi/tdi TO, RA, SIMM: the TO mask goes in the RT slot. */
static int trap_imm(RArchSession *s, RAnalOp *op, const char *args, int opcd) {
	const char *p = args;
	REQ_IMM (to);
	REQ_COMMA ();
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_IMM (simm);
	if (to < 0 || to > 31 || simm < -0x8000 || simm > 0x7fff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, (int)to, ra, (int)simm));
}

/* Shared DS-form load/store body. 64-bit only; displacement must be 4-aligned. */
static int dsform_ls(RArchSession *s, RAnalOp *op, const char *args, int opcd, int xo, LSKind kind) {
	if (s->config->bits != 64) {
		return -1;
	}
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_DISP (d, ra);
	if ((d & 3) || d < -0x8000 || d > 0x7fff || !ls_regs_ok (kind, rt, ra, true)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_ds (opcd, rt, ra, (int)d, xo));
}

/* Fixed-encoding instructions. */
static int h_nop(RArchSession *s, RAnalOp *op, const char *args)  { return emit_word_end (s, op, args, 0x60000000); }
static int h_sc(RArchSession *s, RAnalOp *op, const char *args)   { return emit_word_end (s, op, args, 0x44000002); }
static int h_trap(RArchSession *s, RAnalOp *op, const char *args) { return emit_word_end (s, op, args, 0x7fe00008); }

/* SIMM is signed-16; range -0x8000..0x7fff. */
static int h_li(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_IMM (simm);
	if (simm < -0x8000 || simm > 0x7fff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (14, rt, 0, (int)simm));
}

/* lis rT, SIMM -> addis rT, 0, SIMM. ISA defines SIMM as signed-16, but
 * the conventional idiom `lis rT, 0xFF00` uses the unsigned range; accept
 * 0..0xffff in addition to the signed range. */
static int h_lis(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_IMM (simm);
	if (simm < -0x8000 || simm > 0xffff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (15, rt, 0, (int)simm));
}

static int h_addi(RArchSession *s, RAnalOp *op, const char *args) { return dform_simm (s, op, args, 14); }

/* addis rT, rA, SIMM. Accepts the wider 0..0xffff range for the same
 * convention reason as h_lis. */
static int h_addis(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_IMM (simm);
	if (simm < -0x8000 || simm > 0xffff) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (15, rt, ra, (int)simm));
}

/* ori dest is the first operand but lands in the RA slot, not RT. */
static int h_ori(RArchSession *s, RAnalOp *op, const char *args) { return dform_uimm (s, op, args, 24); }

static int h_lwz(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 32, LS_PLAIN); }
static int h_stw(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 36, LS_PLAIN); }
static int h_stwu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 37, LS_UPDATE_STORE); }
static int h_lbz(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 34, LS_PLAIN); }
static int h_stb(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 38, LS_PLAIN); }

static int h_lwzu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 33, LS_UPDATE_LOAD); }
static int h_lbzu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 35, LS_UPDATE_LOAD); }
static int h_stbu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 39, LS_UPDATE_STORE); }
static int h_lhz(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 40, LS_PLAIN); }
static int h_lhzu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 41, LS_UPDATE_LOAD); }
static int h_lha(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 42, LS_PLAIN); }
static int h_lhau(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 43, LS_UPDATE_LOAD); }
static int h_sth(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 44, LS_PLAIN); }
static int h_sthu(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 45, LS_UPDATE_STORE); }
static int h_lmw(RArchSession *s, RAnalOp *op, const char *args)  { return dform_ls (s, op, args, 46, LS_MULTIPLE_LOAD); }
static int h_stmw(RArchSession *s, RAnalOp *op, const char *args) { return dform_ls (s, op, args, 47, LS_PLAIN); }
static int h_lfs(RArchSession *s, RAnalOp *op, const char *args)   { return dform_fls (s, op, args, 48, false); }
static int h_lfsu(RArchSession *s, RAnalOp *op, const char *args)  { return dform_fls (s, op, args, 49, true); }
static int h_lfd(RArchSession *s, RAnalOp *op, const char *args)   { return dform_fls (s, op, args, 50, false); }
static int h_lfdu(RArchSession *s, RAnalOp *op, const char *args)  { return dform_fls (s, op, args, 51, true); }
static int h_stfs(RArchSession *s, RAnalOp *op, const char *args)  { return dform_fls (s, op, args, 52, false); }
static int h_stfsu(RArchSession *s, RAnalOp *op, const char *args) { return dform_fls (s, op, args, 53, true); }
static int h_stfd(RArchSession *s, RAnalOp *op, const char *args)  { return dform_fls (s, op, args, 54, false); }
static int h_stfdu(RArchSession *s, RAnalOp *op, const char *args) { return dform_fls (s, op, args, 55, true); }
static int h_mulli(RArchSession *s, RAnalOp *op, const char *args)  { return dform_simm (s, op, args, 7); }
static int h_subfic(RArchSession *s, RAnalOp *op, const char *args) { return dform_simm (s, op, args, 8); }
static int h_addic(RArchSession *s, RAnalOp *op, const char *args)  { return dform_simm (s, op, args, 12); }
static int h_addic_(RArchSession *s, RAnalOp *op, const char *args) { return dform_simm (s, op, args, 13); }
static int h_oris(RArchSession *s, RAnalOp *op, const char *args)   { return dform_uimm (s, op, args, 25); }
static int h_xori(RArchSession *s, RAnalOp *op, const char *args)   { return dform_uimm (s, op, args, 26); }
static int h_xoris(RArchSession *s, RAnalOp *op, const char *args)  { return dform_uimm (s, op, args, 27); }
static int h_andi_(RArchSession *s, RAnalOp *op, const char *args)  { return dform_uimm (s, op, args, 28); }
static int h_andis_(RArchSession *s, RAnalOp *op, const char *args) { return dform_uimm (s, op, args, 29); }

static int h_rlwinm(RArchSession *s, RAnalOp *op, const char *args)  { return mform_rot (s, op, args, 21, false, 0); }
static int h_rlwinm_(RArchSession *s, RAnalOp *op, const char *args) { return mform_rot (s, op, args, 21, false, 1); }
static int h_rlwimi(RArchSession *s, RAnalOp *op, const char *args)  { return mform_rot (s, op, args, 20, false, 0); }
static int h_rlwimi_(RArchSession *s, RAnalOp *op, const char *args) { return mform_rot (s, op, args, 20, false, 1); }
static int h_rlwnm(RArchSession *s, RAnalOp *op, const char *args)   { return mform_rot (s, op, args, 23, true, 0); }
static int h_rlwnm_(RArchSession *s, RAnalOp *op, const char *args)  { return mform_rot (s, op, args, 23, true, 1); }

static int h_twi(RArchSession *s, RAnalOp *op, const char *args) { return trap_imm (s, op, args, 3); }
static int h_tdi(RArchSession *s, RAnalOp *op, const char *args) { return trap_imm (s, op, args, 2); }

/* DS-form loads/stores are 64-bit only and require a 4-aligned displacement. */
static int h_ld(RArchSession *s, RAnalOp *op, const char *args)   { return dsform_ls (s, op, args, 58, 0, LS_PLAIN); }
static int h_std(RArchSession *s, RAnalOp *op, const char *args)  { return dsform_ls (s, op, args, 62, 0, LS_PLAIN); }
static int h_stdu(RArchSession *s, RAnalOp *op, const char *args) { return dsform_ls (s, op, args, 62, 1, LS_UPDATE_STORE); }
static int h_ldu(RArchSession *s, RAnalOp *op, const char *args)  { return dsform_ls (s, op, args, 58, 1, LS_UPDATE_LOAD); }

// cmpw / cmpd: register-register compare. L=0 → 32-bit (cmpw), L=1 → 64-bit
// (cmpd). The L bit is the low bit of the 5-bit RT slot. Accepts the 3-op
// `crf, rA, rB` form and the 2-op `rA, rB` form (implicit crf=0).
static int cmp_x(RArchSession *s, RAnalOp *op, const char *args, int l, int xo) {
	const char *p = args;
	int crf = parse_crf (&p);
	int first = crf >= 0? crf: parse_reg (&p);
	if (first < 0 || !eat_comma (&p)) {
		return -1;
	}
	int second = parse_reg (&p);
	if (second < 0) {
		return -1;
	}
	const char *probe = p;
	if (eat_comma (&probe)) {
		int third = parse_reg (&probe);
		if (third < 0 || first > 7) {
			return -1;
		}
		return emit_word_end (s, op, probe, enc_x (31, first * 4 + l, second, third, xo, 0));
	}
	if (crf >= 0) { // the two operand form has no place for an explicit field
		return -1;
	}
	return emit_word_end (s, op, p, enc_x (31, l, first, second, xo, 0));
}

/* cmpwi / cmpdi: register-immediate compare. Same L-bit and crf semantics as cmp_x. */
static int cmp_i(RArchSession *s, RAnalOp *op, const char *args, int l, int opcd, bool logical) {
	const char *p = args;
	int crf = parse_crf (&p);
	int first = crf >= 0? crf: parse_reg (&p);
	if (first < 0) {
		return -1;
	}
	const char *save = p;
	if (!eat_comma (&p)) {
		return -1;
	}
	int maybe_ra = parse_reg (&p);
	if (maybe_ra >= 0) {
		const char *probe = p;
		if (eat_comma (&probe)) {
			if (first > 7) {
				return -1;
			}
			p = probe;
			REQ_IMM (simm);
			if (simm < (logical? 0: -0x8000) || simm > (logical? 0xffff: 0x7fff)) {
				return -1;
			}
			return emit_word_end (s, op, p, enc_d (opcd, first * 4 + l, maybe_ra, (int)simm));
		}
	}
	if (crf >= 0) { // the two operand form has no place for an explicit field
		return -1;
	}
	p = save;
	if (!eat_comma (&p)) {
		return -1;
	}
	REQ_IMM (simm);
	if (simm < (logical? 0: -0x8000) || simm > (logical? 0xffff: 0x7fff)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_d (opcd, l, first, (int)simm));
}

static int h_cmpw(RArchSession *s, RAnalOp *op, const char *args)  { return cmp_x (s, op, args, 0, 0); }
static int h_cmpd(RArchSession *s, RAnalOp *op, const char *args)  { return cmp_x (s, op, args, 1, 0); }
static int h_cmplw(RArchSession *s, RAnalOp *op, const char *args) { return cmp_x (s, op, args, 0, 32); }
static int h_cmpld(RArchSession *s, RAnalOp *op, const char *args) { return cmp_x (s, op, args, 1, 32); }
static int h_cmpwi(RArchSession *s, RAnalOp *op, const char *args) { return cmp_i (s, op, args, 0, 11, false); }
static int h_cmpdi(RArchSession *s, RAnalOp *op, const char *args) { return cmp_i (s, op, args, 1, 11, false); }
static int h_cmplwi(RArchSession *s, RAnalOp *op, const char *args) { return cmp_i (s, op, args, 0, 10, true); }
static int h_cmpldi(RArchSession *s, RAnalOp *op, const char *args) { return cmp_i (s, op, args, 1, 10, true); }

/* PPC bitwise ops: destination is first operand but encodes into RA slot (not RT). */
static int x_logical(RArchSession *s, RAnalOp *op, const char *args, int xo) {
	const char *p = args;
	int ra, rs, rb;
	if (!parse_3reg (&p, &ra, &rs, &rb)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_x (31, rs, ra, rb, xo, 0));
}

static int h_and(RArchSession *s, RAnalOp *op, const char *args) { return x_logical (s, op, args, 28); }
static int h_or(RArchSession *s, RAnalOp *op, const char *args)  { return x_logical (s, op, args, 444); }
static int h_xor(RArchSession *s, RAnalOp *op, const char *args) { return x_logical (s, op, args, 316); }

/* `mr rA, rS` is the conventional alias for `or rA, rS, rS`. */
static int h_mr(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	REQ_REG (ra);
	REQ_COMMA ();
	REQ_REG (rs);
	return emit_word_end (s, op, p, enc_x (31, rs, ra, rs, 444, 0));
}

/* Shared XO-form arithmetic body: `op rT, rA, rB`. */
static int xo_3reg(RArchSession *s, RAnalOp *op, const char *args, int xo) {
	const char *p = args;
	int rt, ra, rb;
	if (!parse_3reg (&p, &rt, &ra, &rb)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_xo (31, rt, ra, rb, 0, xo, 0));
}

static int h_add(RArchSession *s, RAnalOp *op, const char *args)   { return xo_3reg (s, op, args, 266); }
/* subf computes rB - rA, not rA - rB. */
static int h_subf(RArchSession *s, RAnalOp *op, const char *args)  { return xo_3reg (s, op, args, 40); }
static int h_mullw(RArchSession *s, RAnalOp *op, const char *args) { return xo_3reg (s, op, args, 235); }
static int h_divw(RArchSession *s, RAnalOp *op, const char *args)  { return xo_3reg (s, op, args, 491); }
/* mulld / divd are the 64-bit variants of mullw / divw. */
static int h_mulld(RArchSession *s, RAnalOp *op, const char *args) { return xo_3reg (s, op, args, 233); }
static int h_divd(RArchSession *s, RAnalOp *op, const char *args)  { return xo_3reg (s, op, args, 489); }

/* `sub rT, rA, rB` is the alias for `subf rT, rB, rA` (operands swapped
 * so the more conventional reading rT = rA - rB holds). */
static int h_sub(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	int rt, ra, rb;
	if (!parse_3reg (&p, &rt, &ra, &rb)) {
		return -1;
	}
	return emit_word_end (s, op, p, enc_xo (31, rt, rb, ra, 0, 40, 0));
}

static int h_neg(RArchSession *s, RAnalOp *op, const char *args) {
	const char *p = args;
	REQ_REG (rt);
	REQ_COMMA ();
	REQ_REG (ra);
	return emit_word_end (s, op, p, enc_xo (31, rt, ra, 0, 0, 104, 0));
}

/* Branch helpers — compute relative displacement from op->addr to target. */
static int do_b_form(RArchSession *s, RAnalOp *op, int bo, int bi, st64 target) {
	st64 disp;
	if (!branch_disp (op, target, 16, &disp)) {
		return -1;
	}
	return emit_word (s, op, enc_b (16, bo, bi, (int)disp, 0, 0));
}

static int do_i_form(RArchSession *s, RAnalOp *op, st64 target, int lk) {
	st64 disp;
	if (!branch_disp (op, target, 26, &disp)) {
		return -1;
	}
	return emit_word (s, op, enc_i (18, (int)disp, 0, lk));
}

/* Conditional branches. BI selects which cr0 bit; BO selects taken/not. */
#define BO_TRUE 12
#define BO_FALSE 4
#define BI_LT 0
#define BI_GT 1
#define BI_EQ 2

static int do_cbranch(RArchSession *s, RAnalOp *op, const char *args, int bo, int bi) {
	const char *p = args;
	REQ_IMM (tgt);
	skip_ws (&p);
	if (*p) {
		return -1;
	}
	return do_b_form (s, op, bo, bi, tgt);
}

static int h_beq(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_TRUE,  BI_EQ); }
static int h_bne(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_FALSE, BI_EQ); }
static int h_bgt(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_TRUE,  BI_GT); }
static int h_blt(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_TRUE,  BI_LT); }
static int h_bge(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_FALSE, BI_LT); }
static int h_ble(RArchSession *s, RAnalOp *op, const char *args) { return do_cbranch (s, op, args, BO_FALSE, BI_GT); }

// Unconditional branches. lk=0 → b, lk=1 → bl
static int h_ubranch(RArchSession *s, RAnalOp *op, const char *args, int lk) {
	const char *p = args;
	REQ_IMM (tgt);
	skip_ws (&p);
	if (*p) {
		return -1;
	}
	return do_i_form (s, op, tgt, lk);
}

static int h_b(RArchSession *s, RAnalOp *op, const char *args)  { return h_ubranch (s, op, args, 0); }
static int h_bl(RArchSession *s, RAnalOp *op, const char *args) { return h_ubranch (s, op, args, 1); }

/* XL-form (LR/CTR-relative) branches. */
static int h_blr(RArchSession *s, RAnalOp *op, const char *args)   { return emit_word_end (s, op, args, enc_xl (19, 20, 0, 16, 0)); }
static int h_bctr(RArchSession *s, RAnalOp *op, const char *args)  { return emit_word_end (s, op, args, enc_xl (19, 20, 0, 528, 0)); }
static int h_bctrl(RArchSession *s, RAnalOp *op, const char *args) { return emit_word_end (s, op, args, enc_xl (19, 20, 0, 528, 1)); }

/* SPR moves. spr=8 is LR, spr=9 is CTR. xo=467 → mtspr, xo=339 → mfspr. */
static int spr_move(RArchSession *s, RAnalOp *op, const char *args, int spr, int xo) {
	const char *p = args;
	REQ_REG (r);
	return emit_word_end (s, op, p, enc_xfx (31, r, spr, xo));
}

static int h_mtctr(RArchSession *s, RAnalOp *op, const char *args) { return spr_move (s, op, args, 9, 467); }
static int h_mtlr(RArchSession *s, RAnalOp *op, const char *args)  { return spr_move (s, op, args, 8, 467); }
static int h_mfctr(RArchSession *s, RAnalOp *op, const char *args) { return spr_move (s, op, args, 9, 339); }
static int h_mflr(RArchSession *s, RAnalOp *op, const char *args)  { return spr_move (s, op, args, 8, 339); }

/* ---------- Mnemonic dispatch ---------- */

static const struct {
	const char *name;
	ppc_handler fn;
} mnemonic_table[] = {
	{ "nop",   h_nop },
	{ "sc",    h_sc },
	{ "trap",  h_trap },
	{ "li",    h_li },
	{ "lis",   h_lis },
	{ "addi",  h_addi },
	{ "addis", h_addis },
	{ "rlwinm",  h_rlwinm },
	{ "rlwinm.", h_rlwinm_ },
	{ "rlwimi",  h_rlwimi },
	{ "rlwimi.", h_rlwimi_ },
	{ "rlwnm",   h_rlwnm },
	{ "rlwnm.",  h_rlwnm_ },
	{ "twi",    h_twi },
	{ "tdi",    h_tdi },
	{ "ori",   h_ori },
	{ "lwz",   h_lwz },
	{ "stw",   h_stw },
	{ "stwu",  h_stwu },
	{ "lbz",   h_lbz },
	{ "stb",   h_stb },
	{ "lwzu", h_lwzu },
	{ "lbzu", h_lbzu },
	{ "stbu", h_stbu },
	{ "lhz", h_lhz },
	{ "lhzu", h_lhzu },
	{ "lha", h_lha },
	{ "lhau", h_lhau },
	{ "sth", h_sth },
	{ "sthu", h_sthu },
	{ "lmw", h_lmw },
	{ "stmw", h_stmw },
	{ "lfs", h_lfs },
	{ "lfsu", h_lfsu },
	{ "lfd", h_lfd },
	{ "lfdu", h_lfdu },
	{ "stfs", h_stfs },
	{ "stfsu", h_stfsu },
	{ "stfd", h_stfd },
	{ "stfdu", h_stfdu },
	{ "mulli", h_mulli },
	{ "subfic", h_subfic },
	{ "addic", h_addic },
	{ "oris", h_oris },
	{ "xori", h_xori },
	{ "xoris", h_xoris },
	{ "addic.", h_addic_ },
	{ "andi.", h_andi_ },
	{ "andis.", h_andis_ },
	{ "ld",    h_ld },
	{ "std",   h_std },
	{ "stdu",  h_stdu },
	{ "ldu",   h_ldu },
	{ "cmpwi", h_cmpwi },
	{ "cmpw",  h_cmpw },
	{ "cmpdi", h_cmpdi },
	{ "cmpd",  h_cmpd },
	{ "cmplwi", h_cmplwi },
	{ "cmplw",  h_cmplw },
	{ "cmpldi", h_cmpldi },
	{ "cmpld",  h_cmpld },
	{ "and",   h_and },
	{ "or",    h_or },
	{ "xor",   h_xor },
	{ "mr",    h_mr },
	{ "add",   h_add },
	{ "subf",  h_subf },
	{ "sub",   h_sub },
	{ "mullw", h_mullw },
	{ "divw",  h_divw },
	{ "mulld", h_mulld },
	{ "divd",  h_divd },
	{ "neg",   h_neg },
	{ "beq",   h_beq },
	{ "bne",   h_bne },
	{ "bgt",   h_bgt },
	{ "blt",   h_blt },
	{ "bge",   h_bge },
	{ "ble",   h_ble },
	{ "b",     h_b },
	{ "bl",    h_bl },
	{ "blr",   h_blr },
	{ "bctr",  h_bctr },
	{ "bctrl", h_bctrl },
	{ "mtctr", h_mtctr },
	{ "mtlr",  h_mtlr },
	{ "mfctr", h_mfctr },
	{ "mflr",  h_mflr },
	{ NULL,    NULL }
};

R_API int ppc_nz_assemble(RArchSession *s, RAnalOp *op, const char *str) {
	R_RETURN_VAL_IF_FAIL (s && s->config && op && str, -1);
	const char *p = str;
	skip_ws (&p);
	if (!*p) {
		return -1;
	}
	/* Read mnemonic (up to first whitespace or end of string). */
	const char *m_start = p;
	while (*p && !isspace ((ut8)*p)) {
		p++;
	}
	size_t m_len = p - m_start;
	if (m_len == 0 || m_len > 15) {
		return -1;
	}
	char mnem[16];
	memcpy (mnem, m_start, m_len);
	mnem[m_len] = '\0';
	int i;
	for (i = 0; mnemonic_table[i].name; i++) {
		if (!r_str_casecmp (mnemonic_table[i].name, mnem)) {
			return mnemonic_table[i].fn (s, op, p);
		}
	}
	return -1;
}
