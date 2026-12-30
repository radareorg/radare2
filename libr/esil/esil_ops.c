/* radare - LGPL - Copyright 2024-2026 - pancake, condret */

#include <r_esil.h>
#include <r_anal.h>
#include <r_util/r_bits.h>

#include <math.h>
#include <limits.h>

#define OP(v, w, x, y, z) r_esil_set_op (esil, v, w, x, y, z, NULL)
#define OP2(v, w, x, y, z, i) r_esil_set_op (esil, v, w, x, y, z, i)
#define OPD(v, w, x, y, z) r_esil_define (esil, v, w, x, y, z)
#define	OT_UNK	R_ESIL_OP_TYPE_UNKNOWN
#define	OT_CTR	R_ESIL_OP_TYPE_CONTROL_FLOW
#define	OT_MATH	R_ESIL_OP_TYPE_MATH
#define	OT_REGW	R_ESIL_OP_TYPE_REG_WRITE
#define	OT_MEMW	R_ESIL_OP_TYPE_MEM_WRITE
#define	OT_MEMR	R_ESIL_OP_TYPE_MEM_READ
#define	OT_FLAG R_ESIL_OP_TYPE_FLAG
#define	OT_TRAP R_ESIL_OP_TYPE_TRAP

R_IPI bool alignCheck(REsil *esil, ut64 addr);

static bool r_esil_fire_trap(REsil *esil, int trap_type, int trap_code) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	if (esil->cmd && R_STR_ISNOTEMPTY (esil->cmd_trap)) {
		if (esil->cmd (esil, esil->cmd_trap, trap_type, trap_code)) {
			return true;
		}
	}
#if 0
	REsilTrapCB icb;
	icb = (REsilTrapCB)sdb_ptr_get (esil->traps, i, 0);
	return icb (esil, trap_type, trap_code);
#endif
	return false;
}

R_IPI bool isregornum(REsil *esil, RStrs str, ut64 *num) {
	if (r_strs_empty (str)) {
		return false;
	}
	// Fast path: digit prefix means it's a number literal (pushnum output is
	// always "0x..."). Avoids a wasted HT probe for the common case.
	const unsigned char c0 = (unsigned char)str.a[0];
	if (isdigit (c0)) {
		*num = r_strs_tonum (str, 0, NULL);
		return true;
	}
	if (c0 == '-' && r_strs_len (str) > 1 && isdigit ((unsigned char)str.a[1])) {
		bool error;
		const RStrs magnitude = { str.a + 1, str.b };
		*num = 0 - r_strs_tonum (magnitude, 0, &error);
		return !error;
	}
	return r_esil_reg_read (esil, str.a, num, NULL);
}

/* pop Register or Number */
static bool popRN(REsil *esil, ut64 *n) {
	const RStrs s = r_esil_pop (esil);
	return isregornum (esil, s, n);
}

static bool esil_is_big_endian(REsil *esil) {
	RArchConfig *cfg = R_UNWRAP3 (esil, anal, config);
	return cfg && R_ARCH_CONFIG_IS_BIG_ENDIAN (cfg);
}

static ut64 esil_read_ble(const ut8 *buf, int bits, bool be) {
	switch (bits) {
	case 8:
		return buf[0];
	case 16:
		return r_read_ble16 (buf, be);
	case 24:
		return r_read_ble24 (buf, be);
	case 32:
		return r_read_ble32 (buf, be);
	case 64:
		return r_read_ble64 (buf, be);
	default:
		break;
	}
	ut64 n = 0;
	int i;
	const int bytes = R_MIN (8, bits / 8);
	if (be) {
		for (i = 0; i < bytes; i++) {
			n = (n << 8) | buf[i];
		}
	} else {
		for (i = bytes - 1; i >= 0; i--) {
			n = (n << 8) | buf[i];
		}
	}
	return n;
}

static ut8 esil_internal_sizeof_reg(REsil *esil, const char *r) {
	if (!esil->reg_if.reg_size || !r) {
		return 0;
	}
	ut32 reg_size = esil->reg_if.reg_size (esil->reg_if.reg, r);
	if (reg_size > 255) {
		return 0;
	}
	return (ut8)reg_size;
}

static ut32 esil_internal_packed_size_reg(REsil *esil, const char *r) {
	if (!r || !esil->reg_if.reg_packed_size) {
		return 0;
	}
	return esil->reg_if.reg_packed_size (esil->reg_if.reg, r);
}

// width,value,CLZ: leading zeros of value in the low width bits (width if 0)
static bool esil_clz(REsil *esil) {
	ut64 val, width;
	const RStrs p_val = r_esil_pop (esil);
	if (r_strs_empty (p_val) || !r_esil_get_parm (esil, p_val, &val)) {
		return false;
	}
	const RStrs p_width = r_esil_pop (esil);
	if (r_strs_empty (p_width) || !r_esil_get_parm (esil, p_width, &width)) {
		return false;
	}
	if (width > 64) {
		R_LOG_WARN ("CLZ width %"PFMT64u" clamped to 64", width);
		width = 64;
	}
	val &= r_num_bitmask (width);
	const ut64 res = val? (ut64)r_bits_clz64 (val) - (64 - width): width;
	return r_esil_pushnum (esil, res);
}

static bool esil_popcount(REsil *esil) {
	ut64 val;
	const RStrs p_val = r_esil_pop (esil);
	if (r_strs_empty (p_val) || !r_esil_get_parm (esil, p_val, &val)) {
		return false;
	}
	return r_esil_pushnum (esil, r_bits_popcount64 (val));
}

static ut64 sext(ut64 v, ut64 bits) {
	if (bits == 0) {
		return 0;
	}
	if (bits > 63) {
		return v;
	}
	const ut64 m = 1ULL << (bits - 1);
	return ((v & r_num_bitmask (bits)) ^ m) - m;
}

// Sign-extend n-bit value to 64 bits. Example: "ae 8,0x81,~" -> 0xffffffffffffff81.
static bool esil_signext(REsil *esil) {
	ut64 src, dst;

	const RStrs p_src = r_esil_pop (esil);
	if (r_strs_empty (p_src)) {
		return false;
	}
	if (!r_esil_get_parm (esil, p_src, &src)) {
		R_LOG_DEBUG ("esil_signext: empty stack");
		return false;
	}

	const RStrs p_dst = r_esil_pop (esil);
	if (r_strs_empty (p_dst)) {
		return false;
	}
	if (!r_esil_get_parm (esil, p_dst, &dst)) {
		R_LOG_DEBUG ("esil_signext: empty stack");
		return false;
	}

	return r_esil_pushnum (esil, sext (src, dst));
}

static bool esil_zf(REsil *esil) {
	return r_esil_pushnum (esil, !(esil->cur & r_num_genmask (esil->lastsz - 1)));
}

// checks if there was a carry from bit x (x,$c)
static bool esil_cf(REsil *esil) {
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src)) {
		return false;
	}
	if (r_esil_get_parm_type (esil, src) != R_ESIL_PARM_NUM) {
		// Only NUM accepted — "al,$c" would be awful. - condret
		return false;
	}
	// already classified as NUM — parse directly
	const ut64 bit = r_strs_tonum (src, 0, NULL);
	// Carry from bit <src> (range 0..63, mod 64).
	const ut64 mask = r_num_genmask (bit & 0x3f);
	return r_esil_pushnum (esil, (esil->cur & mask) < (esil->old & mask));
}

// checks if there was a borrow from bit x (x,$b)
static bool esil_bf(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src)) {
		return false;
	}
	if (r_esil_get_parm_type (esil, src) != R_ESIL_PARM_NUM) {
		return false;
	}
	const ut64 bit = r_strs_tonum (src, 0, NULL);
	// Borrow from bit <src> (range 1..64; no bit 0 — bit -1 doesn't exist). Implements (bit-1) mod 64.
	const ut64 mask = r_num_genmask ((bit + 0x3f) & 0x3f);
	return r_esil_pushnum (esil, (esil->old & mask) < (esil->cur & mask));
}

static bool esil_pf(REsil *esil) {
	// Set if the number of set bits in the least significant _byte_ is a multiple of 2.
	//   - Taken from: https://graphics.stanford.edu/~seander/bithacks.html#ParityWith64Bits
	const ut64 c1 = 0x0101010101010101ULL;
	const ut64 c2 = 0x8040201008040201ULL;
	const ut64 c3 = 0x1FF;
	// Take only the least significant byte.
	ut64 lsb = esil->cur & 0xff;
	return r_esil_pushnum (esil, !((((lsb * c1) & c2) % c3) & 1));
}

// Overflow from bit x: (x,$o) == (x,$c,x-1,$c,^).
static bool esil_of(REsil *esil) {
	const RStrs p_bit = r_esil_pop (esil);

	if (r_strs_empty (p_bit)) {
		return false;
	}

	if (r_esil_get_parm_type (esil, p_bit) != R_ESIL_PARM_NUM) {
		return false;
	}
	const ut64 bit = r_strs_tonum (p_bit, 0, NULL);

	const ut64 m[2] = {r_num_genmask (bit & 0x3f), r_num_genmask ((bit + 0x3f) & 0x3f)};
	const ut64 result = ((esil->cur & m[0]) < (esil->old & m[0])) ^ ((esil->cur & m[1]) < (esil->old & m[1]));
	ut64 res = r_esil_pushnum (esil, result);
	return res;
}

//checks sign bit at x (x,$s)
static bool esil_sf(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);

	const RStrs p_size = r_esil_pop (esil);
	if (r_strs_empty (p_size)) {
		R_LOG_WARN ("$sf cannot pop sign bit value (for example: 31,$s,s,:=)");
		return false;
	}

	if (r_esil_get_parm_type (esil, p_size) != R_ESIL_PARM_NUM) {
		return false;
	}
	const ut64 size = r_strs_tonum (p_size, 0, NULL);
	ut64 num;

	if (size > 63) {
		num = 0;
	} else {
		num = (esil->cur >> size) & 1;
	}
	return r_esil_pushnum (esil, num);
}

static bool esil_ds(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	return r_esil_pushnum (esil, esil->delay);
}

static bool esil_jt(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	return r_esil_pushnum (esil, esil->jump_target);
}

static bool esil_js(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	return r_esil_pushnum (esil, esil->jump_target_set);
}

static bool esil_weak_eq(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil && esil->anal, false);
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (dst) || r_strs_empty (src)) {
		return false;
	}
	if (r_esil_get_parm_type (esil, dst) != R_ESIL_PARM_REG) {
		return false;
	}
	ut64 src_num;
	if (r_esil_get_parm (esil, src, &src_num)) {
		(void)r_esil_reg_write (esil, dst.a, src_num);
		return true;
	}
	return false;
}

static bool esil_eq(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	bool ret = false;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || r_strs_empty (dst)) {
		R_LOG_DEBUG ("esil_eq cant pop two values from stack at 0x%08"PFMT64x, esil->addr);
		return false;
	}
	const ut32 regsize = esil_internal_sizeof_reg (esil, dst.a);
	if (regsize == 128 && esil->stackptr > 0) {
		const RStrs src2 = r_esil_pop (esil);
		const ut64 n0 = r_strs_tonum (src, 0, NULL);
		const ut64 n1 = r_strs_tonum (src2, 0, NULL);
		ret = r_esil_reg_write (esil, dst.a, n1);
		char *dst2 = r_str_newf ("%sh", dst.a);
		ret = r_esil_reg_write (esil, dst2, n0);
		free (dst2);
	} else if (regsize > 64 && esil_internal_packed_size_reg (esil, dst.a) > 0) {
		const RStrs src2 = r_esil_pop (esil);
		char *newreg = r_str_newf ("%sl", dst.a);
		if (r_esil_get_parm (esil, src2, &num2)) {
			ret = r_esil_reg_write (esil, newreg, num2);
		} else {
			const ut64 n0 = r_strs_tonum (src, 0, NULL);
			ret = r_esil_reg_write (esil, dst.a, n0);
		}
		free (newreg);
	} else if (r_esil_reg_read_silent (esil, dst.a, &num, NULL)) {
		if (r_esil_get_parm (esil, src, &num2)) {
			ret = r_esil_reg_update (esil, dst.a, num, num2);
			esil->cur = num2;
			esil->old = num;
			esil->lastsz = regsize;
		} else {
			R_LOG_DEBUG ("esil_eq: invalid src");
		}
	} else {
		R_LOG_DEBUG ("esil_eq: invalid parameters");
	}
	return ret;
}

static bool esil_neg(REsil *esil) {
	bool ret = false;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src)) {
		ut64 num;
		if (r_esil_get_parm (esil, src, &num)) {
			r_esil_pushnum (esil, !num);
			ret = true;
		} else {
			if (isregornum (esil, src, &num)) {
				ret = true;
				r_esil_pushnum (esil, !num);
			} else {
				R_LOG_WARN ("0x%08"PFMT64x" esil_neg: unknown reg %s", esil->addr, src.a);
			}
		}
	} else {
		R_LOG_DEBUG ("esil_neg: empty stack");
	}
	return ret;
}

static bool esil_nop(REsil *esil) {
	return true;
}

#if 0
static int esil_interrupt_linux_i386(REsil *esil) { 		//move this into a plugin
	ut32 sn, ret = false;
	const RStrs usn = r_esil_pop (esil);
	if (!r_strs_empty (usn)) {
		sn = (ut32) r_strs_tonum (usn, 0, NULL);
	} else sn = 0x80;

	if (sn == 3) {
		// trap
		r_esil_set_trap (esil, R_ANAL_TRAP_BREAKPOINT, 3);
		return -1;
	}

	if (sn != 0x80) {
		R_LOG_WARN ("Unhandled interrupt 0x%x at 0x%08"PFMT64x, sn, esil->pc);
		r_esil_set_trap (esil, R_ANAL_TRAP_UNHANDLED, sn);
		return -1;
	}
#undef r
#define r(x) r_reg_getv (esil->anal->reg, "##x##")
#undef rs
#define rs(x, y) r_reg_setv (esil->anal->reg, "##x##", y)
	switch (r(eax)) {
	case 1:
		printf ("exit(%d)\n", (int)r(ebx));
		rs(eax, -1);
		// never return. stop execution somehow, throw an exception
		break;
	case 3:
		ret = r(edx);
		printf ("ret:%d = read(fd:%"PFMT64d", ptr:0x%08"PFMT64x", len:%"PFMT64d")\n",
			(int)ret, r(ebx), r(ecx), r(edx));
		rs(eax, ret);
		break;
	case 4:
		ret = r(edx);
		printf ("ret:%d = write(fd:%"PFMT64d", ptr:0x%08"PFMT64x", len:%"PFMT64d")\n",
			(int)ret, r(ebx), r(ecx), r(edx));
		rs(eax, ret);
		break;
	case 5:
		ret = -1;
		printf ("fd:%d = open(file:0x%08"PFMT64x", mode:%"PFMT64d", perm:%"PFMT64d")\n",
			(int)ret, r(ebx), r(ecx), r(edx));
		rs(eax, ret);
		break;
	}
#undef r
#undef rs
	return 0;
}
#endif

static bool esil_trap(REsil *esil) {
	ut64 s, d;
	if (popRN (esil, &s) && popRN (esil, &d)) {
		r_esil_set_trap (esil, s, d);
		return r_esil_fire_trap (esil, (int)s, (int)d);
	}
	R_LOG_DEBUG ("esil_trap: missing parameters in stack");
	if (esil->cmd_trap) {
		esil->cmd (esil, esil->cmd_trap, esil->addr, R_ANAL_TRAP_INVALID);
	}
	return false;
}

static bool esil_bits(REsil *esil) {
	ut64 s;
	if (popRN (esil, &s)) {
		return r_esil_set_bits (esil, (int)s);
	}
	R_LOG_DEBUG ("esil_bits: missing parameters in stack");
	return false;
}

static bool esil_interrupt(REsil *esil) {
	ut64 interrupt;
	if (popRN (esil, &interrupt)) {
		return r_esil_fire_interrupt (esil, (ut32)interrupt);
	}
	return false;
}

static bool esil_syscall(REsil *esil) {
	ut64 sc;
	if (popRN (esil, &sc)) {
		return r_esil_do_syscall (esil, (ut32)sc);
	}
	return false;
}

static bool esil_cmd(REsil *esil) {
	const RStrs str = r_esil_pop (esil);
	if (!r_strs_empty (str)) {
		if (esil->anal && esil->anal->coreb.setArchBits) {
			esil->anal->coreb.cmd (esil->anal->coreb.core, str.a);
		}
	}
	return false;
}

// Comparison functions below push a SIGNED-compare result; for unsigned, test flags.

static int signed_compare_gt(ut64 a, ut64 b, ut64 size) {
	int result;
	switch (size) {
	case 1:  result = (a & 1) > (b & 1);
		break;
	case 8:  result = (st8) a > (st8) b;
		break;
	case 16: result = (st16) a > (st16) b;
		break;
	case 32: result = (st32) a > (st32) b;
		break;
	case 64:
	default: result = (st64) a > (st64) b;
		break;
	}
	return result;
}

static void pushnums(REsil *esil, const char *src, ut64 num2, const char *dst, ut64 num) {
	R_RETURN_IF_FAIL (esil);
	esil->old = num;
	esil->cur = num - num2;
	if (esil_internal_sizeof_reg (esil, dst)) {
		esil->lastsz = esil_internal_sizeof_reg (esil, dst);
		return;
	}
	if (esil_internal_sizeof_reg (esil, src)) {
		esil->lastsz = esil_internal_sizeof_reg (esil, src);
		return;
	}
	// default size is set to 64 as internally operands are ut64
	esil->lastsz = 64;
}

// This function also sets internal vars which is used in flag calculations.
static bool esil_cmp(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	ut64 num, num2;
	bool ret = false;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ret = true;
			pushnums (esil, src.a, num2, dst.a, num);
		}
	}
	return ret;
}

static bool esil_regalias(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	const RStrs alias = r_esil_pop (esil);
	const RStrs name = r_esil_pop (esil);
	if (r_strs_empty (name) || r_strs_empty (alias)) {
		return false;
	}
	char *name_str = r_strs_tostring (name);
	char *alias_str = r_strs_tostring (alias);
	bool ret = false;
	if (name_str && alias_str) {
		const int kind = r_reg_alias_fromstring (alias_str);
		ret = kind >= 0 && r_esil_reg_alias (esil, kind, name_str);
	}
	free (name_str);
	free (alias_str);
	return ret;
}

#if 0
x86 documentation:
CF - carry flag -- Set on high-order bit carry or borrow; cleared otherwise
	num>>63
PF - parity flag
	(num&0xff)
	Set if low-order eight bits of result contain an even number of "1" bits; cleared otherwise
ZF - zero flags
	Set if result is zero; cleared otherwise
	zf = num?0:1;
SF - sign flag
	Set equal to high-order bit of result (0 if positive 1 if negative)
	sf = ((st64)num)<0)?1:0;
OF - overflow flag
	if (a>0&&b>0 && (a+b)<0)
	Set if result is too large a positive number or too small a negative number (excluding sign bit) to fit in destination operand; cleared otherwise

JBE: CF = 1 || ZF = 1

#endif

// Flag words map string chars to CPU flags, e.g. "zco,?=" updates zf/cf/of
// and "zf,z,=?" copies r_reg[zf] into esil[zf].
#if 0
#define FLG(x) R_ESIL_FLAG_##x
#define cpuflag(x, y)\
if (esil) {\
	if (y) { \
		R_BIT_SET (&esil->flags, FLG (x));\
	} else { \
		R_BIT_UNSET (&esil->flags, FLG (x));\
	} \
}
static int esil_ifset(REsil *esil) {
	const RStrs src = r_esil_pop (esil);
	const char *s;
	for (s = src.a; s < src.b; s++) {
		switch (*s) {
		case 'z':
			r_esil_reg_write (esil, "zf", R_BIT_CHK(&esil->flags, FLG(ZERO)));
			break;
		case 'c':
			r_esil_reg_write (esil, "cf", R_BIT_CHK(&esil->flags, FLG(CARRY)));
			break;
		case 'o':
			r_esil_reg_write (esil, "of", R_BIT_CHK(&esil->flags, FLG(OVERFLOW)));
			break;
		case 'p':
			r_esil_reg_write (esil, "pf", R_BIT_CHK(&esil->flags, FLG(PARITY)));
			break;
		}
	}
	return 0;
}
#endif

static bool esil_if (REsil *esil) {
	ut64 num = 0LL;
	if (esil->skip) {
		esil->skip++;
		return true;
	}
	bool ret = false;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num)) {
		// condition not matching, skipping until
		if (!num) {
			esil->skip++;
		}
		ret = true;
	}
	return ret;
}

static bool esil_lsl(REsil *esil) {
	bool ret = false;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			r_esil_pushnum (esil, (num2 > 63)? 0: num << num2);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_lsl: empty stack");
		}
	}
	return ret;
}

static bool esil_lsr(REsil *esil) {
	bool ret = false;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			r_esil_pushnum (esil, (num2 > 63)? 0: num >> num2);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_lsr: empty stack");
		}
	}
	return ret;
}

static bool esil_asr(REsil *esil) {
	bool ret = false;
	int regsize = 0;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm_size (esil, dst, &num, &regsize)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			// a literal is 32 bits wide under asm.bits=32, else 64
			const bool narrow = regsize > 0 && regsize < 64 &&
				(regsize == 32 || r_esil_get_parm_type (esil, dst) == R_ESIL_PARM_REG);
			if (narrow) {
				num = sext (num, regsize);
			}
			const ut64 fill = ((st64)num < 0)? UT64_MAX: 0;
			const ut64 res = (num2 > 63)? fill: (num >> num2) | (fill & ~(UT64_MAX >> num2));
			r_esil_pushnum (esil, res);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_asr: empty stack");
		}
	}
	return ret;
}

static bool esil_ror(REsil *esil) {
	bool ret = false;
	int regsize;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm_size (esil, dst, &num, &regsize)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ut64 mask = (regsize - 1);
			num2 &= mask;
			ut64 res = (num >> num2) | (num << ((-(st64)num2) & mask));
			r_esil_pushnum (esil, res);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_ror: empty stack");
		}
	}
	return ret;
}

static bool esil_rol(REsil *esil) {
	bool ret = false;
	int regsize;
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm_size (esil, dst, &num, &regsize)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ut64 mask = (regsize - 1);
			num2 &= mask;
			ut64 res = (num << num2) | (num >> ((-(st64)num2) & mask));
			r_esil_pushnum (esil, res);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_rol: empty stack");
		}
	}
	return ret;
}

static bool esil_and(REsil *esil) {
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, dst, &num) && r_esil_get_parm (esil, src, &num2)) {
		return r_esil_pushnum (esil, num & num2);
	}
	R_LOG_DEBUG ("esil_and: empty stack");
	return false;
}

static bool esil_xor(REsil *esil) {
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, dst, &num) && r_esil_get_parm (esil, src, &num2)) {
		return r_esil_pushnum (esil, num ^ num2);
	}
	R_LOG_DEBUG ("esil_xor: empty stack");
	return false;
}

static bool esil_or(REsil *esil) {
	ut64 num, num2;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, dst, &num) && r_esil_get_parm (esil, src, &num2)) {
		return r_esil_pushnum (esil, num | num2);
	}
	R_LOG_DEBUG ("esil_or: empty stack");
	return false;
}

static bool esil_break(REsil *esil) {
	esil->parse_stop = 1;
	return 1;
}

static bool esil_clear(REsil *esil) {
	while (!r_strs_empty (r_esil_pop (esil))) {
	}
	return 1;
}

static bool esil_todo(REsil *esil) {
	esil->parse_stop = 2;
	return 1;
}

static bool esil_goto(REsil *esil) {
	ut64 num = 0;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num)) {
		esil->parse_goto = num;
	}
	return 1;
}

static bool esil_pop(REsil *esil) {
	(void)r_esil_pop (esil);
	return 1;
}

static bool esil_mod(REsil *esil) {
	bool ret = false;
	ut64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &d)) {
			if (s == 0) {
				R_LOG_DEBUG ("0x%08"PFMT64x" esil_mod: Division by zero!", esil->addr);
				r_esil_set_trap (esil, R_ANAL_TRAP_DIVBYZERO, 0);
				r_esil_pushnum (esil, 0);
			} else {
				r_esil_pushnum (esil, d % s);
			}
			ret = true;
		}
	} else {
		R_LOG_DEBUG ("esil_mod: invalid parameters");
	}
	return ret;
}

static bool esil_signed_mod(REsil *esil) {
	bool ret = false;
	st64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, (ut64 *)&s)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, (ut64 *)&d)) {
			if (s == 0) {
				R_LOG_DEBUG ("0x%08"PFMT64x" esil_mod: Division by zero!", esil->addr);
				r_esil_set_trap (esil, R_ANAL_TRAP_DIVBYZERO, 0);
				r_esil_pushnum (esil, 0);
			} else if (d == ST64_MIN && s == -1) {
				// the remainder of the wrapped division is 0; C overflows
				r_esil_pushnum (esil, 0);
			} else {
				r_esil_pushnum (esil, d % s);
			}
			ret = true;
		}
	} else {
		R_LOG_DEBUG ("esil_smod: invalid parameters");
	}
	return ret;
}

static bool esil_div(REsil *esil) {
	bool ret = false;
	ut64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &d)) {
			if (s == 0) {
				R_LOG_DEBUG ("esil_div: Division by zero!");
				r_esil_set_trap (esil, R_ANAL_TRAP_DIVBYZERO, 0);
				r_esil_pushnum (esil, 0);
			} else {
				r_esil_pushnum (esil, d / s);
			}
			ret = true;
		}
	} else {
		R_LOG_DEBUG ("esil_div: invalid parameters");
	}
	return ret;
}

static bool esil_signed_div(REsil *esil) {
	bool ret = false;
	st64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, (ut64 *)&s)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, (ut64 *)&d)) {
			if (s == 0) {
				R_LOG_DEBUG ("esil_div: Division by zero!");
				r_esil_set_trap (esil, R_ANAL_TRAP_DIVBYZERO, 0);
				r_esil_pushnum (esil, 0);
			} else if (d == ST64_MIN && s == -1) {
				// wraps to ST64_MIN, as arm64 sdiv does; C overflows
				r_esil_pushnum (esil, (ut64)ST64_MIN);
			} else {
				r_esil_pushnum (esil, d / s);
			}
			ret = true;
		}
	} else {
		R_LOG_DEBUG ("esil_div: invalid parameters");
	}
	return ret;
}

// 128 bit multiplication result
static void mult64to128(ut64 op1, ut64 op2, ut64 *hi, ut64 *lo) {
	ut64 u1 = (op1 & 0xffffffff);
	ut64 v1 = (op2 & 0xffffffff);
	ut64 t = (u1 * v1);
	ut64 w3 = (t & 0xffffffff);
	ut64 k = (t >> 32);

	op1 >>= 32;
	t = (op1 * v1) + k;
	k = (t & 0xffffffff);
	ut64 w1 = (t >> 32);

	op2 >>= 32;
	t = (u1 * op2) + k;
	k = (t >> 32);

	*hi = (op1 * op2) + w1 + k;
	*lo = (t << 32) + w3;
}

static bool esil_long_mul(REsil *esil) {
	bool ret = false;
	ut64 s, d;
	ut64 hi, lo;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &d)) {
			mult64to128(s, d, &hi, &lo);
			r_esil_pushnum (esil, hi);
			r_esil_pushnum (esil, lo);
			ret = true;
		} else {
			R_LOG_DEBUG ("esil_long_mul: empty stack");
		}
	} else {
		R_LOG_DEBUG ("esil_long_mul: invalid parameters");
	}
	return ret;
}

// 128 by 64 bit division, the quotient is truncated to its low 64 bits
static void div128by64(ut64 hi, ut64 lo, ut64 div, ut64 *quot, ut64 *rem) {
	if (!hi) {
		*quot = lo / div;
		*rem = lo % div;
		return;
	}
	ut64 r = hi % div;
	ut64 q = 0;
	int i;
	for (i = 63; i >= 0; i--) {
		const bool carry = r >> 63;
		r = (r << 1) | ((lo >> i) & 1);
		q <<= 1;
		if (carry || r >= div) {
			r -= div;
			q |= 1;
		}
	}
	*quot = q;
	*rem = r;
}

static bool esil_long_div_common(REsil *esil, bool sign) {
	ut64 div, hi, lo;
	const RStrs s_lo = r_esil_pop (esil);
	const RStrs s_hi = r_esil_pop (esil);
	const RStrs s_div = r_esil_pop (esil);
	if (r_strs_empty (s_div) || !r_esil_get_parm (esil, s_div, &div)
			|| r_strs_empty (s_hi) || !r_esil_get_parm (esil, s_hi, &hi)
			|| r_strs_empty (s_lo) || !r_esil_get_parm (esil, s_lo, &lo)) {
		R_LOG_DEBUG ("esil_long_div: invalid parameters");
		return false;
	}
	if (div == 0) {
		R_LOG_DEBUG ("esil_long_div: Division by zero!");
		r_esil_set_trap (esil, R_ANAL_TRAP_DIVBYZERO, 0);
		return false;
	}
	const bool neg_dividend = sign && (hi >> 63);
	const bool neg_divisor = sign && (div >> 63);
	if (neg_dividend) {
		lo = ~lo + 1;
		hi = ~hi + (lo == 0);
	}
	if (neg_divisor) {
		div = ~div + 1;
	}
	ut64 quot, rem;
	div128by64 (hi, lo, div, &quot, &rem);
	if (neg_dividend != neg_divisor) {
		quot = ~quot + 1;
	}
	if (neg_dividend) {
		rem = ~rem + 1;
	}
	r_esil_pushnum (esil, rem);
	r_esil_pushnum (esil, quot);
	return true;
}

static bool esil_long_div(REsil *esil) {
	return esil_long_div_common (esil, false);
}

static bool esil_long_sdiv(REsil *esil) {
	return esil_long_div_common (esil, true);
}

static bool esil_mul(REsil *esil) {
	ut64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, src, &s) && r_esil_get_parm (esil, dst, &d)) {
		return r_esil_pushnum (esil, d * s);
	}
	R_LOG_DEBUG ("esil_mul: invalid parameters");
	return false;
}

static bool esil_add(REsil *esil) {
	ut64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, src, &s) && r_esil_get_parm (esil, dst, &d)) {
		return r_esil_pushnum (esil, s + d);
	}
	R_LOG_DEBUG ("esil_add: invalid parameters");
	return false;
}

static bool esil_sub(REsil *esil) {
	ut64 s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (r_esil_get_parm (esil, src, &s) && r_esil_get_parm (esil, dst, &d)) {
		return r_esil_pushnum (esil, d - s);
	}
	R_LOG_DEBUG ("esil_sub: invalid parameters");
	return false;
}

/* POKE */
static bool esil_poke_n(REsil *esil, int bits) {
	ut64 bitmask = r_num_genmask (bits - 1);
	ut64 num, addr;
	ut8 b[8] = {0};
	ut64 n;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	int bytes = R_MIN (sizeof (b), bits / 8);
	if (bits % 8) {
		return false;
	}
	bool ret = false;
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num)) {
		if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &addr)) {
			if (bits == 128) {
				const bool be = esil_is_big_endian (esil);
				char reg[32];
				r_str_ncpy (reg, src.a, sizeof (reg) - 2);
				size_t last = strlen (reg);
				reg[last + 1] = 0;
				reg[last] = 'l';
				ut64 low = 0;
				(void)r_esil_reg_read_silent (esil, reg, &low, NULL);
				reg[last] = 'h';
				ut64 high = 0;
				(void)r_esil_reg_read_silent (esil, reg, &high, NULL);
				ut8 buf[16];
				r_write_ble64 (buf, be? high: low, be);
				r_write_ble64 (buf + 8, be? low: high, be);
				ret = r_esil_mem_write (esil, addr, buf, sizeof (buf));
			} else {
				// this is a internal peek performed before a poke
				// we disable hooks to avoid run hooks on internal peeks
				void * oldhook = (void*)esil->cb.hook_mem_read;
				esil->cb.hook_mem_read = NULL;
				const REsilTrap oldtrap = r_esil_get_trap (esil);
				r_esil_mem_read (esil, addr, b, bytes);
				r_esil_restore_trap (esil, &oldtrap);
				esil->cb.hook_mem_read = oldhook;
				const bool be = esil_is_big_endian (esil);
				n = esil_read_ble (b, bits, be);
				esil->old = n;
				esil->cur = num;
				esil->lastsz = bits;
				num = num & bitmask;
				r_write_ble (b, num, be, bits);
				ret = r_esil_mem_write (esil, addr, b, bytes);
			}
		}
	}
	return ret;
}

static bool esil_poke1(REsil *esil) {
	return esil_poke_n (esil, 8);
}

static bool esil_poke2(REsil *esil) {
	return esil_poke_n (esil, 16);
}

static bool esil_poke4(REsil *esil) {
	return esil_poke_n (esil, 32);
}

static bool esil_poke8(REsil *esil) {
	return esil_poke_n (esil, 64);
}

static bool esil_poke3(REsil *esil) {
	return esil_poke_n (esil, 24);
}

static bool esil_poke16(REsil *esil) {
	return esil_poke_n (esil, 128);
}

static bool esil_poke_some(REsil *esil) {
	int i, regsize;
	ut64 ptr, regs = 0, tmp;
	const RStrs dst = r_esil_pop (esil);

	if (!r_strs_empty (dst) && r_esil_get_parm_size (esil, dst, &tmp, &regsize)) {
		isregornum (esil, dst, &ptr);
		const RStrs count = r_esil_pop (esil);
		if (!r_strs_empty (count)) {
			isregornum (esil, count, &regs);
			if (regs > 0) {
				ut8 b[8] = {0};
				ut64 num64;
				for (i = 0; i < regs; i++) {
					const RStrs foo = r_esil_pop (esil);
					if (r_strs_empty (foo)) {
						return true;
					}
					r_esil_get_parm_size (esil, foo, &tmp, &regsize);
					isregornum (esil, foo, &num64);
					const int size_bytes = regsize / 8;
					if (size_bytes < 1 || size_bytes > (int)sizeof (b)) {
						R_LOG_DEBUG ("Invalid register size in poke");
						return false;
					}
					r_write_ble (b, num64, esil_is_big_endian (esil), regsize);
					if (!r_esil_mem_write (esil, ptr, b, size_bytes)) {
						return false;
					}
					ptr += size_bytes;
				}
			}
			return true;
		}
	}
	return false;
}

/* PEEK */

static bool esil_peek_n(REsil *esil, int bits) {
	if (bits & 7) {
		return false;
	}
	bool be = esil_is_big_endian (esil);
	bool ret = false;
	ut64 addr;
	ut32 bytes = bits / 8;
	const RStrs dst = r_esil_pop (esil);
	if (r_strs_empty (dst)) {
		R_LOG_ERROR ("ESIL failed at 0x%08"PFMT64x": Won't peek the memory unless the users tells that", esil->addr);
		return false;
	}
	//eprintf ("GONA PEEK %d dst:%s\n", bits, dst);
	if (isregornum (esil, dst, &addr)) {
		if (bits == 128) {
			ut8 a[sizeof (ut64) * 2] = {0};
			ret = r_esil_mem_read (esil, addr, a, bytes);
			const ut8 *lo = be? a + 8: a;
			const ut8 *hi = be? a: a + 8;
			r_esil_pushnum (esil, r_read_ble64 (lo, be));
			r_esil_pushnum (esil, r_read_ble64 (hi, be));
			return ret;
		}
		const ut64 bitmask = r_num_genmask (bits - 1);
		ut8 a[sizeof (ut64)] = {0};
		ret = !!r_esil_mem_read (esil, addr, a, bytes);
		ut64 b = esil_read_ble (a, bits, be);
		r_esil_pushnum (esil, b & bitmask);
		esil->lastsz = bits;
	}
	return ret;
}

static bool esil_peek1(REsil *esil) {
	return esil_peek_n (esil, 8);
}

static bool esil_peek2(REsil *esil) {
	return esil_peek_n (esil, 16);
}

static bool esil_peek3(REsil *esil) {
	return esil_peek_n (esil, 24);
}

static bool esil_peek4(REsil *esil) {
	return esil_peek_n (esil, 32);
}

static bool esil_peek8(REsil *esil) {
	return esil_peek_n (esil, 64);
}

static bool esil_peek16(REsil *esil) {
	// packed only
	return esil_peek_n (esil, 128);
}

static bool esil_peek_some(REsil *esil) {
	int i;
	ut64 ptr, regs;
	// pop ptr
	const RStrs dst = r_esil_pop (esil);
	if (!r_strs_empty (dst)) {
		// reg
		isregornum (esil, dst, &ptr);
		const RStrs count = r_esil_pop (esil);
		if (!r_strs_empty (count)) {
			isregornum (esil, count, &regs);
			if (regs > 0) {
				ut8 a[8] = {0};
				for (i = 0; i < regs; i++) {
					const RStrs foo = r_esil_pop (esil);
					if (r_strs_empty (foo)) {
						R_LOG_DEBUG ("Cannot pop in peek");
						return false;
					}
					// the destination is written, look up only its size
					const ut32 regsize = esil_internal_sizeof_reg (esil, foo.a);
					const int size_bytes = regsize / 8;
					if (size_bytes < 1 || size_bytes > (int)sizeof (a)) {
						R_LOG_DEBUG ("Invalid register size in peek");
						return false;
					}
					bool oks = r_esil_mem_read (esil, ptr, a, size_bytes);
					if (!oks) {
						R_LOG_DEBUG ("Cannot peek from 0x%08" PFMT64x, ptr);
						return false;
					}
					const ut64 num = esil_read_ble (a, regsize, esil_is_big_endian (esil));
					r_esil_reg_write (esil, foo.a, num);
					ptr += size_bytes;
				}
			}
			return true;
		}
	}
	return false;
}

/* get value of register or memory reference and push the value */
static bool esil_num(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	ut64 dup;
	const RStrs dup_me = r_esil_pop (esil);
	if (r_strs_empty (dup_me)) {
		return false;
	}
	if (!r_esil_get_parm (esil, dup_me, &dup)) {
		return false;
	}
	return r_esil_pushnum (esil, dup);
}

/* duplicate the last element in the stack */
static bool esil_dup(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	const int sp = esil->stackptr;
	if (!esil->stack || sp < 1 || sp > esil->stacksize - 1) {
		R_LOG_WARN ("Nothing to dup");
		return false;
	}
	const RStrs top = esil->stack[sp - 1];
	if (r_strs_empty (top)) {
		R_LOG_WARN ("Nothing to dup");
		return false;
	}
	return r_esil_push (esil, top);
}

static bool esil_swap(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	const int sp = esil->stackptr;
	if (!esil->stack || sp < 2) {
		return false;
	}
	if (r_strs_empty (esil->stack[sp - 1]) || r_strs_empty (esil->stack[sp - 2])) {
		return false;
	}
	// swap slot metadata — strings stay in the arena
	const RStrs tmp = esil->stack[sp - 1];
	esil->stack[sp - 1] = esil->stack[sp - 2];
	esil->stack[sp - 2] = tmp;
	return true;
}

/* rotate the third element to the top: [x,y,z] -> [y,z,x] */
static bool esil_rot(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	const int sp = esil->stackptr;
	if (!esil->stack || sp < 3) {
		return false;
	}
	// rotate slot metadata -- strings stay in the arena
	const RStrs tmp = esil->stack[sp - 3];
	esil->stack[sp - 3] = esil->stack[sp - 2];
	esil->stack[sp - 2] = esil->stack[sp - 1];
	esil->stack[sp - 1] = tmp;
	return true;
}

static bool esil_smaller(REsil *esil) { // 'dst < src' => 'src,dst,<'
	ut64 num, num2;
	bool ret = false;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ret = true;
			pushnums (esil, src.a, num2, dst.a, num);
			r_esil_pushnum (esil, (num != num2)
					& !signed_compare_gt (num, num2, esil->lastsz));
		}
	}
	return ret;
}

static bool esil_bigger(REsil *esil) { // 'dst > src' => 'src,dst,>'
	ut64 num, num2;
	bool ret = false;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ret = true;
			pushnums (esil, src.a, num2, dst.a, num);
			r_esil_pushnum (esil, signed_compare_gt (num, num2, esil->lastsz));
		}
	}
	return ret;
}

static bool esil_smaller_equal(REsil *esil) { // 'dst <= src' => 'src,dst,<='
	ut64 num, num2;
	bool ret = false;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			ret = true;
			pushnums (esil, src.a, num2, dst.a, num);
			r_esil_pushnum (esil, !signed_compare_gt (num, num2, esil->lastsz));
		}
	}
	return ret;
}

static bool esil_bigger_equal(REsil *esil) { // 'dst >= src' => 'src,dst,>='
	ut64 num, num2;
	bool ret = false;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (dst) && r_esil_get_parm (esil, dst, &num)) {
		if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &num2)) {
			pushnums (esil, src.a, num2, dst.a, num);
			ret = true;
			r_esil_pushnum (esil, (num == num2)
					| signed_compare_gt (num, num2, esil->lastsz));
		}
	}
	return ret;
}

static bool esil_set_jump_target(REsil *esil) {
	bool ret = false;
	ut64 s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		esil->jump_target = s;
		esil->jump_target_set = 1;
		ret = true;
	} else {
		R_LOG_DEBUG ("esil_set_jump_target: empty stack");
	}
	return ret;
}

static bool esil_set_jump_target_set(REsil *esil) {
	bool ret = false;
	ut64 s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		esil->jump_target_set = s;
		ret = true;
	} else {
		R_LOG_DEBUG ("esil_set_jump_target_set: empty stack");
	}
	return ret;
}

static bool esil_set_delay_slot(REsil *esil) {
	bool ret = false;
	ut64 s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src) && r_esil_get_parm (esil, src, &s)) {
		esil->delay = s;
		ret = true;
	} else {
		R_LOG_DEBUG ("esil_set_delay_slot: empty stack");
	}
	return ret;
}

static int esil_get_parm_float_strs(REsil *esil, RStrs s, double *num) {
	return r_esil_get_parm (esil, s, (ut64 *)num);
}

static bool esil_pushnum_float(REsil *esil, double num) {
	RNumFloat n;
	n.f64 = num;
	return r_esil_pushnum (esil, n.u64);
}

static bool esil_is_nan(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			ret = r_esil_pushnum (esil, isnan (s));
		} else {
			R_LOG_DEBUG ("esil_is_nan: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_is_nan: fail to get argument from stack");
	}
	return ret;
}

static bool esil_int_to_double(REsil *esil, int sign) {
	bool ret = false;
	RNumFloat s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src)) {
		if (r_esil_get_parm (esil, src, &s.u64)) {
			ret = (sign)
				? esil_pushnum_float (esil, (double)(s.s64) * 1.0)
				: esil_pushnum_float (esil, (double)(s.u64) * 1.0);
		} else {
			R_LOG_DEBUG ("esil_int_to_float: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_int_to_float: fail to get argument from stack");
	}
	return ret;
}

static bool esil_signed_to_double(REsil *esil) {
	return esil_int_to_double(esil, 1);
}

static bool esil_unsigned_to_double(REsil *esil) {
	return esil_int_to_double (esil, 0);
}

static bool esil_double_to_integer(REsil *esil, bool sign, bool saturate) {
	ut64 bits = 64;
	if (saturate && (!popRN (esil, &bits) || !bits || bits > 64)) {
		return false;
	}
	double value;
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || !esil_get_parm_float_strs (esil, src, &value)) {
		R_LOG_DEBUG ("esil_double_to_integer: invalid parameter");
		return false;
	}
	const ut64 max = (UT64_MAX >> (64 - bits)) >> sign;
	const double upper = (double)max + 1.0;
	const double lower = sign? -upper: 0.0;
	ut64 result = 0;
	if (value >= lower && value < upper) {
		result = sign? (ut64)(st64)value: (ut64)value;
	} else if (saturate && value >= upper) {
		result = max;
	} else if (saturate && sign && value < lower) {
		result = 0 - max - 1;
	}
	return r_esil_pushnum (esil, result);
}

static bool esil_double_to_int(REsil *esil) {
	return esil_double_to_integer (esil, true, false);
}

static bool esil_double_to_unsigned(REsil *esil) {
	return esil_double_to_integer (esil, false, false);
}

static bool esil_double_to_int_saturate(REsil *esil) {
	return esil_double_to_integer (esil, true, true);
}

static bool esil_double_to_unsigned_saturate(REsil *esil) {
	return esil_double_to_integer (esil, false, true);
}

static bool esil_double_to_float(REsil *esil) {
	bool ret = false;
	RNumFloat d;
	RNumFloat f;
	ut64 s = 0;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (r_esil_get_parm (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d.f64)) {
		if (s == 32) {
			f.f32 = (float)d.f64;
			ret = r_esil_pushnum (esil, f.u32);
		} else if (s == 16) {
			RCFloatValue fval;
			r_cfloat_value_from_double (&fval, d.f64, &R_CFLOAT_PROFILE_BINARY16);
			ret = r_esil_pushnum (esil, fval.words[0]);
		} else if (isnan (d.f64) || isinf (d.f64)) {
			ret = r_esil_pushnum (esil, d.u64);
		} else if (s == 64) {
			ret = r_esil_pushnum (esil, d.u64);
		} else if (s == 80 || s == 96 || s == 128 || s == 256) {
			RCFloatProfile profile;
			if (r_cfloat_profile_from_bits (s, &profile)) {
				profile.big_endian = false;
				RCFloatValue fval;
				r_cfloat_value_from_double (&fval, d.f64, &profile);
				ret = r_esil_pushnum (esil, fval.words[0]);
			} else {
				ret = r_esil_pushnum (esil, d.u64);
			}
		} else {
			ret = r_esil_pushnum (esil, d.u64);
		}
	} else {
		R_LOG_DEBUG ("esil_float_to_float: invalid parameters");
	}

	return ret;
}

static bool esil_float_to_double(REsil *esil) {
	bool ret = false;
	RNumFloat d = {0};
	ut64 s = 0;
	ut64 raw = 0;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (r_esil_get_parm (esil, src, &s) && r_esil_get_parm (esil, dst, &raw)) {
		d.u64 = raw;
		if (s == 32) {
			RNumFloat f = {0};
			f.u32 = (ut32)raw;
			ret = esil_pushnum_float (esil, (double)f.f32);
		} else if (s == 64) {
			ret = esil_pushnum_float (esil, d.f64);
		} else if (s == 16 || s == 80 || s == 96 || s == 128 || s == 256) {
			RCFloatProfile profile;
			if (r_cfloat_profile_from_bits (s, &profile)) {
				profile.big_endian = false;
				RCFloatValue fval = {{0}};
				fval.words[0] = d.u64;
				double result = r_cfloat_value_to_double (&fval, &profile);
				ret = esil_pushnum_float (esil, result);
			} else {
				ret = esil_pushnum_float (esil, d.f64);
			}
		} else {
			ret = esil_pushnum_float (esil, d.f64);
		}
	} else {
		R_LOG_DEBUG ("esil_float_to_float: invalid parameters");
	}
	return ret;
}

static bool esil_float_cmp(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		ret = r_esil_pushnum (esil, s == d);
	} else {
		R_LOG_DEBUG ("esil_float_cmp: invalid parameters");
	}
	return ret;
}

static bool esil_float_negcmp(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		// NaN must compare unequal here, unlike F< / F<=
		ret = r_esil_pushnum (esil, s != d);
	} else {
		R_LOG_DEBUG ("esil_float_negcmp: invalid parameters");
	}
	return ret;
}

static bool esil_float_less(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s) || isnan (d)) {
			ret = r_esil_pushnum (esil, 0);
		} else {
			ret = r_esil_pushnum (esil, d < s);
		}
	} else {
		R_LOG_DEBUG ("esil_float_less: invalid parameters");
	}
	return ret;
}

static bool esil_float_lesseq(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s) || isnan (d)) {
			ret = r_esil_pushnum (esil, 0);
		} else {
			ret = r_esil_pushnum (esil, d <= s);
		}
	} else {
		R_LOG_DEBUG ("esil_float_lesseq: invalid parameters");
	}
	return ret;
}

static bool esil_float_add(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s)) {
			ret = esil_pushnum_float (esil, s);
		} else if (isnan (d)) {
			ret = esil_pushnum_float (esil, d);
		} else {
			ret = esil_pushnum_float (esil, s + d);
		}
	} else {
		R_LOG_DEBUG ("esil_float_add: invalid parameters");
	}
	return ret;
}

static bool esil_float_sub(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s)) {
			ret = esil_pushnum_float (esil, s);
		} else if (isnan (d)) {
			ret = esil_pushnum_float (esil, d);
		} else {
			ret = esil_pushnum_float (esil, d - s);
		}
	} else {
		R_LOG_DEBUG ("esil_float_sub: invalid parameters");
	}
	return ret;
}

static bool esil_float_mul(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s)) {
			ret = esil_pushnum_float (esil, s);
		} else if (isnan (d)) {
			ret = esil_pushnum_float (esil, d);
		} else {
			ret = esil_pushnum_float (esil, s * d);
		}
	} else {
		R_LOG_DEBUG ("esil_float_mul: invalid parameters");
	}
	return ret;
}

static bool esil_float_muladd(REsil *esil) {
	bool ret = false;
	double m, n, a;
	const RStrs ms = r_esil_pop (esil);
	const RStrs ns = r_esil_pop (esil);
	const RStrs as = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, ms, &m) && esil_get_parm_float_strs (esil, ns, &n) && esil_get_parm_float_strs (esil, as, &a)) {
		if (isnan (a)) {
			ret = esil_pushnum_float (esil, a);
		} else if (isnan (m)) {
			ret = esil_pushnum_float (esil, m);
		} else if (isnan (n)) {
			ret = esil_pushnum_float (esil, n);
		} else {
			ret = esil_pushnum_float (esil, fma (m, n, a));
		}
	} else {
		R_LOG_DEBUG ("esil_float_muladd: invalid parameters");
	}
	return ret;
}

static bool esil_float_div(REsil *esil) {
	bool ret = false;
	double s, d;
	const RStrs dst = r_esil_pop (esil);
	const RStrs src = r_esil_pop (esil);

	if (esil_get_parm_float_strs (esil, src, &s) && esil_get_parm_float_strs (esil, dst, &d)) {
		if (isnan (s)) {
			ret = esil_pushnum_float (esil, s);
		} else if (isnan (d)) {
			ret = esil_pushnum_float (esil, d);
		} else {
			ret = esil_pushnum_float (esil, d / s);
		}
	} else {
		R_LOG_DEBUG ("esil_float_div: invalid parameters");
	}
	return ret;
}

static bool esil_float_neg(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);
	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			ret = esil_pushnum_float (esil, -s);
		} else {
			R_LOG_DEBUG ("esil_float_neg: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_float_neg: fail to get element from stack");
	}
	return ret;
}

static bool esil_float_ceil(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);

	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			if (isnan (s)) {
				ret = esil_pushnum_float (esil, s);
			} else {
				ret = esil_pushnum_float (esil, ceil(s));
			}
		} else {
			R_LOG_DEBUG ("esil_float_ceil: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_float_ceil: fail to get element from stack");
	}
	return ret;
}

static bool esil_float_floor(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);

	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			if (isnan (s)) {
				ret = esil_pushnum_float (esil, s);
			} else {
				ret = esil_pushnum_float (esil, floor(s));
			}
		} else {
			R_LOG_DEBUG ("esil_float_floor: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_float_floor: fail to get element from stack");
	}

	return ret;
}

static bool esil_float_round(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);

	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			if (isnan (s)) {
				ret = esil_pushnum_float (esil, s);
			} else {
				ret = esil_pushnum_float (esil, round(s));
			}
		} else {
			R_LOG_DEBUG ("esil_float_round: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_float_round: fail to get element from stack");
	}
	return ret;
}

static bool esil_float_log2(REsil *esil) {
	double value;
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || !esil_get_parm_float_strs (esil, src, &value)) {
		R_LOG_DEBUG ("esil_float_log2: invalid parameter");
		return false;
	}
	return esil_pushnum_float (esil, log2 (value));
}

static bool esil_float_exp2(REsil *esil) {
	double value;
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || !esil_get_parm_float_strs (esil, src, &value)) {
		R_LOG_DEBUG ("esil_float_exp2: invalid parameter");
		return false;
	}
	return esil_pushnum_float (esil, exp2 (value));
}

static bool esil_float_log2p1(REsil *esil) {
	double value;
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || !esil_get_parm_float_strs (esil, src, &value)) {
		R_LOG_DEBUG ("esil_float_log2p1: invalid parameter");
		return false;
	}
	return esil_pushnum_float (esil, fabs (value) < 0.5? log1p (value) / 0.6931471805599453: log2 (1 + value));
}

static bool esil_float_exp2m1(REsil *esil) {
	double value;
	const RStrs src = r_esil_pop (esil);
	if (r_strs_empty (src) || !esil_get_parm_float_strs (esil, src, &value)) {
		R_LOG_DEBUG ("esil_float_exp2m1: invalid parameter");
		return false;
	}
	return esil_pushnum_float (esil, fabs (value) < 0.5? expm1 (value * 0.6931471805599453): exp2 (value) - 1);
}

static bool esil_float_scale(REsil *esil) {
	double value, scale;
	const RStrs src = r_esil_pop (esil);
	const RStrs exponent = r_esil_pop (esil);
	if (r_strs_empty (src) || r_strs_empty (exponent)
			|| !esil_get_parm_float_strs (esil, src, &value) || !esil_get_parm_float_strs (esil, exponent, &scale)) {
		R_LOG_DEBUG ("esil_float_scale: invalid parameters");
		return false;
	}
	if (!isfinite (scale)) {
		return esil_pushnum_float (esil, value * exp2 (scale));
	}
	int shift = scale >= INT_MAX? INT_MAX: scale <= INT_MIN? INT_MIN: (int)scale;
	return esil_pushnum_float (esil, scalbn (value, shift));
}

static bool esil_float_sqrt(REsil *esil) {
	bool ret = false;
	double s;
	const RStrs src = r_esil_pop (esil);

	if (!r_strs_empty (src)) {
		if (esil_get_parm_float_strs (esil, src, &s)) {
			if (isnan (s)) {
				ret = esil_pushnum_float (esil, s);
			} else {
				ret = esil_pushnum_float (esil, sqrt (s));
			}
		} else {
			R_LOG_DEBUG ("esil_float_sqrt: invalid parameters");
		}
	} else {
		R_LOG_DEBUG ("esil_float_sqrt: fail to get element from stack");
	}
	return ret;
}

R_API bool r_esil_setup_ops(REsil *esil) {
	R_RETURN_VAL_IF_FAIL (esil, false);
	bool ret = OP ("$", esil_interrupt, 0, 1, OT_UNK); // hm, type seems a bit wrong
	ret &= OP ("#!", esil_cmd, 0, 1, OT_UNK); // hm, type seems a bit wrong
	ret &= OP ("()", esil_syscall, 0, 1, OT_UNK);
	ret &= OP ("$z", esil_zf, 1, 0, OT_UNK); // add OT_FLAG
	ret &= OP ("$c", esil_cf, 1, 1, OT_UNK);
	ret &= OP ("$b", esil_bf, 1, 1, OT_UNK);
	ret &= OP ("$p", esil_pf, 1, 0, OT_UNK);
	ret &= OP ("$s", esil_sf, 1, 1, OT_UNK);
	ret &= OP ("$o", esil_of, 1, 1, OT_UNK);
	ret &= OP ("$ds", esil_ds, 1, 0, OT_UNK);
	ret &= OP ("$jt", esil_jt, 1, 0, OT_UNK);
	ret &= OP ("$js", esil_js, 1, 0, OT_UNK);
	ret &= OP ("r=", esil_regalias, 1, 0, OT_UNK); // r0,PC,r= changes PC alias to r0
	ret &= OP ("~", esil_signext, 1, 2, OT_MATH);
	ret &= OPD ("~=", "DUP,ROT,SWAP,~,SWAP,=", 0, 2, OT_MATH);
	ret &= OP ("==", esil_cmp, 0, 2, OT_MATH);
	ret &= OP ("<", esil_smaller, 1, 2, OT_MATH);
	ret &= OP (">", esil_bigger, 1, 2, OT_MATH);
	ret &= OP ("<=", esil_smaller_equal, 1, 2, OT_MATH);
	ret &= OP (">=", esil_bigger_equal, 1, 2, OT_MATH);
	ret &= OP ("?{", esil_if, 0, 1, OT_CTR);
	ret &= OP ("}", esil_nop, 0, 0, OT_CTR);
	ret &= OP ("}{", esil_nop, 0, 0, OT_CTR);
	ret &= OP ("<<", esil_lsl, 1, 2, OT_MATH);
	ret &= OP ("LSL", esil_lsl, 1, 2, OT_MATH);
	ret &= OPD ("<<=", "DUP,ROT,SWAP,<<,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP (">>", esil_lsr, 1, 2, OT_MATH);
	ret &= OP ("LSR", esil_lsr, 1, 2, OT_MATH);
	ret &= OPD (">>=", "DUP,ROT,SWAP,>>,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("ASR", esil_asr, 1, 2, OT_MATH);
	ret &= OP ("ROR", esil_ror, 1, 2, OT_MATH);
	ret &= OP ("ROL", esil_rol, 1, 2, OT_MATH);
#if 1 // ESIL_NATIVE_BITOPS
	ret &= OP2 ("CLZ", esil_clz, 1, 2, OT_MATH, "w,x,CLZ: leading zeros of x in its low w bits, w if x is 0");
	ret &= OP2 ("POPCNT", esil_popcount, 1, 1, OT_MATH, "x,POPCNT: number of set bits in x");
#else
	// plain esil fallbacks for engines without the native ops (w in 1..64)
	ret &= OPD ("CLZ", "SWAP,DUP,64,-,ROT,<<,0,SWAP,DUP,32,SWAP,>>,!,?{,SWAP,32,+,SWAP,32,SWAP,<<,},DUP,48,SWAP,>>,!,?{,SWAP,16,+,SWAP,16,SWAP,<<,},DUP,56,SWAP,>>,!,?{,SWAP,8,+,SWAP,8,SWAP,<<,},DUP,60,SWAP,>>,!,?{,SWAP,4,+,SWAP,4,SWAP,<<,},DUP,62,SWAP,>>,!,?{,SWAP,2,+,SWAP,2,SWAP,<<,},DUP,63,SWAP,>>,!,?{,SWAP,1,+,SWAP,1,SWAP,<<,},!,?{,POP,}{,SWAP,POP,}", 1, 2, OT_MATH);
	ret &= OPD ("POPCNT", "DUP,1,SWAP,>>,0x5555555555555555,&,SWAP,-,DUP,0x3333333333333333,&,SWAP,2,SWAP,>>,0x3333333333333333,&,+,DUP,4,SWAP,>>,+,0x0f0f0f0f0f0f0f0f,&,0x0101010101010101,*,56,SWAP,>>", 1, 1, OT_MATH);
#endif
	ret &= OP ("&", esil_and, 1, 2, OT_MATH);
	ret &= OPD ("&=", "DUP,ROT,SWAP,&,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("|", esil_or, 1, 2, OT_MATH);
	ret &= OPD ("|=", "DUP,ROT,SWAP,|,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("!", esil_neg, 1, 1, OT_MATH);
	ret &= OPD ("!=", "DUP,!,SWAP,=", 0, 1, OT_MATH | OT_REGW);
	ret &= OP ("=", esil_eq, 0, 2, OT_REGW);
	ret &= OP (":=", esil_weak_eq, 0, 2, OT_REGW);
	ret &= OP ("L*", esil_long_mul, 2, 2, OT_MATH);
	ret &= OP ("L/", esil_long_div, 2, 3, OT_MATH);
	ret &= OP ("~L/", esil_long_sdiv, 2, 3, OT_MATH);
	ret &= OP ("*", esil_mul, 1, 2, OT_MATH);
	ret &= OPD ("*=", "DUP,ROT,SWAP,*,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("^", esil_xor, 1, 2, OT_MATH);
	ret &= OPD ("^=", "DUP,ROT,SWAP,^,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("+", esil_add, 1, 2, OT_MATH);
	ret &= OPD ("+=", "DUP,ROT,SWAP,+,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OPD ("++", "1,+", 1, 1, OT_MATH);
	ret &= OPD ("++=", "1,SWAP,+=", 0, 1, OT_MATH | OT_REGW);
	ret &= OP ("-", esil_sub, 1, 2, OT_MATH);
	ret &= OPD ("-=", "DUP,ROT,SWAP,-,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OPD ("--", "1,SWAP,-", 1, 1, OT_MATH);
	ret &= OPD ("--=", "1,SWAP,-=", 0, 1, OT_MATH | OT_REGW);
	ret &= OP ("/", esil_div, 1, 2, OT_MATH);
	ret &= OP ("~/", esil_signed_div, 1, 2, OT_MATH);
	ret &= OPD ("/=", "DUP,ROT,SWAP,/,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("%", esil_mod, 1, 2, OT_MATH);
	ret &= OP ("~%", esil_signed_mod, 1, 2, OT_MATH);
	ret &= OPD ("%=", "DUP,ROT,SWAP,%,SWAP,=", 0, 2, OT_MATH | OT_REGW);
	ret &= OP ("=[1]", esil_poke1, 0, 2, OT_MEMW);
	ret &= OP ("=[2]", esil_poke2, 0, 2, OT_MEMW);
	ret &= OP ("=[4]", esil_poke4, 0, 2, OT_MEMW);
	ret &= OP ("=[8]", esil_poke8, 0, 2, OT_MEMW);
	ret &= OP ("=[16]", esil_poke16, 0, 2, OT_MEMW);
	ret &= OP ("=[3]", esil_poke3, 0, 2, OT_MEMW);
	ret &= OPD ("|=[1]", "DUP,ROT,SWAP,[1],|,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("|=[2]", "DUP,ROT,SWAP,[2],|,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("|=[4]", "DUP,ROT,SWAP,[4],|,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("|=[8]", "DUP,ROT,SWAP,[8],|,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("^=[1]", "DUP,ROT,SWAP,[1],^,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("^=[2]", "DUP,ROT,SWAP,[2],^,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("^=[4]", "DUP,ROT,SWAP,[4],^,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("^=[8]", "DUP,ROT,SWAP,[8],^,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("&=[1]", "DUP,ROT,SWAP,[1],&,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("&=[2]", "DUP,ROT,SWAP,[2],&,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("&=[4]", "DUP,ROT,SWAP,[4],&,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("&=[8]", "DUP,ROT,SWAP,[8],&,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("+=[1]", "DUP,ROT,SWAP,[1],+,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("+=[2]", "DUP,ROT,SWAP,[2],+,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("+=[4]", "DUP,ROT,SWAP,[4],+,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("+=[8]", "DUP,ROT,SWAP,[8],+,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("-=[1]", "DUP,ROT,SWAP,[1],-,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("-=[2]", "DUP,ROT,SWAP,[2],-,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("-=[4]", "DUP,ROT,SWAP,[4],-,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("-=[8]", "DUP,ROT,SWAP,[8],-,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("%=[1]", "DUP,ROT,SWAP,[1],%,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("%=[2]", "DUP,ROT,SWAP,[2],%,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("%=[4]", "DUP,ROT,SWAP,[4],%,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("%=[8]", "DUP,ROT,SWAP,[8],%,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("/=[1]", "DUP,ROT,SWAP,[1],/,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("/=[2]", "DUP,ROT,SWAP,[2],/,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("/=[4]", "DUP,ROT,SWAP,[4],/,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("/=[8]", "DUP,ROT,SWAP,[8],/,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("*=[1]", "DUP,ROT,SWAP,[1],*,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("*=[2]", "DUP,ROT,SWAP,[2],*,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("*=[4]", "DUP,ROT,SWAP,[4],*,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("*=[8]", "DUP,ROT,SWAP,[8],*,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("++=[1]", "DUP,[1],++,SWAP,=[1]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("++=[2]", "DUP,[2],++,SWAP,=[2]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("++=[4]", "DUP,[4],++,SWAP,=[4]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("++=[8]", "DUP,[8],++,SWAP,=[8]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("--=[1]", "DUP,[1],--,SWAP,=[1]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("--=[2]", "DUP,[2],--,SWAP,=[2]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("--=[4]", "DUP,[4],--,SWAP,=[4]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("--=[8]", "DUP,[8],--,SWAP,=[8]", 0, 1, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("<<=[1]", "DUP,ROT,SWAP,[1],<<,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("<<=[2]", "DUP,ROT,SWAP,[2],<<,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("<<=[4]", "DUP,ROT,SWAP,[4],<<,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD ("<<=[8]", "DUP,ROT,SWAP,[8],<<,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD (">>=[1]", "DUP,ROT,SWAP,[1],>>,SWAP,=[1]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD (">>=[2]", "DUP,ROT,SWAP,[2],>>,SWAP,=[2]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD (">>=[4]", "DUP,ROT,SWAP,[4],>>,SWAP,=[4]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OPD (">>=[8]", "DUP,ROT,SWAP,[8],>>,SWAP,=[8]", 0, 2, OT_MATH | OT_MEMR | OT_MEMW);
	ret &= OP ("[*]", esil_peek_some, 0, 0, OT_MEMR);
	ret &= OP ("=[*]", esil_poke_some, 0, 0, OT_MEMW);
	ret &= OP2 ("[1]", esil_peek1, 1, 1, OT_MEMR, "read 1 byte from address taken from stack push the byte value");
	ret &= OP ("[2]", esil_peek2, 1, 1, OT_MEMR);
	ret &= OP ("[3]", esil_peek3, 1, 1, OT_MEMR);
	ret &= OP ("[4]", esil_peek4, 1, 1, OT_MEMR);
	ret &= OP ("[8]", esil_peek8, 1, 1, OT_MEMR);
	ret &= OP ("[16]", esil_peek16, 1, 1, OT_MEMR);
	ret &= OP ("STACK", r_esil_dumpstack, 0, 0, OT_UNK);
	ret &= OP ("POP", esil_pop, 0, 1, OT_UNK);
	ret &= OP ("TODO", esil_todo, 0, 0, OT_UNK);
	ret &= OP ("GOTO", esil_goto, 0, 1, OT_CTR);
	ret &= OP ("BREAK", esil_break, 0, 0, OT_CTR);
	ret &= OP ("CLEAR", esil_clear, 0, 0, OT_UNK);
	ret &= OP ("DUP", esil_dup, 2, 1, OT_UNK);
	ret &= OP ("NUM", esil_num, 1, 1, OT_UNK);
	ret &= OP ("SWAP", esil_swap, 2, 2, OT_UNK);
	ret &= OP ("ROT", esil_rot, 3, 3, OT_UNK);
	ret &= OP ("TRAP", esil_trap, 0, 2, OT_UNK); // syscall?
	ret &= OP ("BITS", esil_bits, 1, 0, OT_UNK);
	ret &= OP ("SETJT", esil_set_jump_target, 0, 1, OT_UNK);
	ret &= OP ("SETJTS", esil_set_jump_target_set, 0, 1, OT_UNK);
	ret &= OP ("SETD", esil_set_delay_slot, 0, 1, OT_UNK);

	/* we all float down here */
	ret &= OP2 ("NAN", esil_is_nan, 1, 1, OT_MATH, "check if not a number, returns 1|0");
	// XXX I2D and S2D do the same, kill one
	ret &= OP ("I2D", esil_signed_to_double, 1, 1, OT_MATH);
	// OP ("S2D", esil_signed_to_double, 1, 1, OT_MATH); R_DEPRECATE
	ret &= OP ("U2D", esil_unsigned_to_double, 1, 1, OT_MATH);
	ret &= OP ("D2I", esil_double_to_int, 1, 1, OT_MATH);
	ret &= OP2 ("D2U", esil_double_to_unsigned, 1, 1, OT_MATH, "double to unsigned integer, truncating toward zero");
	ret &= OP2 ("D2IS", esil_double_to_int_saturate, 1, 2, OT_MATH, "double to signed integer, saturating to the given bit width");
	ret &= OP2 ("D2US", esil_double_to_unsigned_saturate, 1, 2, OT_MATH, "double to unsigned integer, saturating to the given bit width");
	ret &= OP ("D2F", esil_double_to_float, 1, 2, OT_MATH);
	ret &= OP ("F2D", esil_float_to_double, 1, 2, OT_MATH);
	ret &= OP ("F==", esil_float_cmp, 1, 2, OT_MATH);
	ret &= OP ("F!=", esil_float_negcmp, 1, 2, OT_MATH);
	ret &= OP ("F<", esil_float_less, 1, 2, OT_MATH);
	ret &= OP ("F<=", esil_float_lesseq, 1, 2, OT_MATH);
	ret &= OP ("F+", esil_float_add, 1, 2, OT_MATH);
	ret &= OP ("F-", esil_float_sub, 1, 2, OT_MATH);
	ret &= OP ("F*", esil_float_mul, 1, 2, OT_MATH);
	ret &= OP ("F*+", esil_float_muladd, 1, 3, OT_MATH);
	ret &= OP ("F/", esil_float_div, 1, 2, OT_MATH);
	ret &= OP ("-F", esil_float_neg, 1, 1, OT_MATH);
	ret &= OP ("CEIL", esil_float_ceil, 1, 1, OT_MATH);
	ret &= OP ("FLOOR", esil_float_floor, 1, 1, OT_MATH);
	ret &= OP ("ROUND", esil_float_round, 1, 1, OT_MATH);
	ret &= OP2 ("LOG2", esil_float_log2, 1, 1, OT_MATH, "base-2 logarithm of a double");
	ret &= OP2 ("EXP2", esil_float_exp2, 1, 1, OT_MATH, "2 raised to a double power");
	ret &= OP2 ("LOG2P1", esil_float_log2p1, 1, 1, OT_MATH, "base-2 logarithm of one plus a double");
	ret &= OP2 ("EXP2M1", esil_float_exp2m1, 1, 1, OT_MATH, "2 raised to a double power minus one");
	ret &= OP2 ("FSCALE", esil_float_scale, 1, 2, OT_MATH, "scale a double by a power of two, truncating the exponent toward zero");
	return ret & OP ("SQRT", esil_float_sqrt, 1, 1, OT_MATH);
}

typedef struct {
	RStrBuf *sb;
	PJ *pj;
} OpsData;

static const struct { const char *name; ut32 bit; } optype_names[] = {
	{ "math", R_ESIL_OP_TYPE_MATH },
	{ "memr", R_ESIL_OP_TYPE_MEM_READ },
	{ "memw", R_ESIL_OP_TYPE_MEM_WRITE },
	{ "regw", R_ESIL_OP_TYPE_REG_WRITE },
	{ "control", R_ESIL_OP_TYPE_CONTROL_FLOW },
	{ "unknown", R_ESIL_OP_TYPE_UNKNOWN },
	{ "custom", R_ESIL_OP_TYPE_CUSTOM },
	{ "flag", R_ESIL_OP_TYPE_FLAG },
	{ "trap", R_ESIL_OP_TYPE_TRAP },
	{ "crypto", R_ESIL_OP_TYPE_CRYPTO },
};

static void optype_label(RStrBuf *sb, ut32 type) {
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (optype_names); i++) {
		if (type & optype_names[i].bit) {
			if (r_strbuf_length (sb)) {
				r_strbuf_append (sb, "+");
			}
			r_strbuf_append (sb, optype_names[i].name);
		}
	}
}

static void opsforeach_one(OpsData *opsdata, const char *key, const REsilOp *eop) {
	RStrBuf sb;
	r_strbuf_init (&sb);
	optype_label (&sb, eop->type);
	const char *type = r_strbuf_get (&sb);
	const char *desc = eop->body? eop->body: r_str_get (eop->info);
	if (opsdata->sb) {
		r_strbuf_appendf (opsdata->sb, ": %s (%d -- %d) \\ %s", key, eop->pop, eop->push, desc);
		if (*type) {
			r_strbuf_appendf (opsdata->sb, " (%s)", type);
		}
		r_strbuf_append (opsdata->sb, "\n");
	} else if (opsdata->pj) {
		PJ *pj = opsdata->pj;
		pj_o (pj);
		pj_ks (pj, "name", key);
		pj_kn (pj, "inputs", eop->pop);
		pj_kn (pj, "outputs", eop->push);
		if (eop->info) {
			pj_ks (pj, "info", eop->info);
		}
		if (*type) {
			pj_ks (pj, "type", type);
		}
		if (eop->body) {
			pj_ks (pj, "body", eop->body);
		}
		pj_kb (pj, "native", eop->code != NULL);
		pj_end (pj);
	}
	r_strbuf_fini (&sb);
}

// HtPP callback — key is a pointer to an RStrs inside the REsilOp value
static bool opsforeach_cb(void *user, const void *k, const void *v) {
	opsforeach_one ((OpsData *)user, ((const RStrs *)k)->a, (const REsilOp *)v);
	return true;
}

R_API char *r_esil_opstr(REsil *esil, int mode) {
	OpsData opsdata = { 0 };
	if (mode == 'j') {
		opsdata.pj = pj_new ();
		pj_a (opsdata.pj);
	} else {
		opsdata.sb = r_strbuf_new ("");
	}
	ht_pp_foreach (esil->ops, opsforeach_cb, &opsdata);
	if (mode == 'j') {
		pj_end (opsdata.pj);
		return pj_drain (opsdata.pj);
	}
	return r_strbuf_drain (opsdata.sb);
}
