/* radare - LGPL - Copyright 2015-2026 - pancake, condret, riq, qnix */

typedef enum {
	AM_NONE,
	AM_IMP,
	AM_ACC,
	AM_IMM,
	AM_ZP,
	AM_ZPX,
	AM_ZPY,
	AM_ABS,
	AM_ABSX,
	AM_ABSY,
	AM_IND,
	AM_INDX,
	AM_INDY,
	AM_REL,
} AddrMode6502;

typedef struct {
	char mnemonic[4];
	ut8 mode;
	bool unofficial;
} Opcode6502;

#define OP(name, mode) { #name, AM_##mode, false }
#define UNDOC(name, mode) { #name, AM_##mode, true }

static const Opcode6502 opcodes[256] = {
	OP (brk, IMP), OP (ora, INDX), UNDOC (hlt, IMP), UNDOC (slo, INDX), // 0x00
	UNDOC (nop, ZP), OP (ora, ZP), OP (asl, ZP), UNDOC (slo, ZP),
	OP (php, IMP), OP (ora, IMM), OP (asl, ACC), UNDOC (anc, IMM),
	UNDOC (nop, ABS), OP (ora, ABS), OP (asl, ABS), UNDOC (slo, ABS),

	OP (bpl, REL), OP (ora, INDY), UNDOC (hlt, IMP), UNDOC (slo, INDY), // 0x10
	UNDOC (nop, ZPX), OP (ora, ZPX), OP (asl, ZPX), UNDOC (slo, ZPX),
	OP (clc, IMP), OP (ora, ABSY), UNDOC (nop, IMP), UNDOC (slo, ABSY),
	UNDOC (nop, ABSX), OP (ora, ABSX), OP (asl, ABSX), UNDOC (slo, ABSX),

	OP (jsr, ABS), OP (and, INDX), UNDOC (hlt, IMP), UNDOC (rla, INDX), // 0x20
	OP (bit, ZP), OP (and, ZP), OP (rol, ZP), UNDOC (rla, ZP),
	OP (plp, IMP), OP (and, IMM), OP (rol, ACC), UNDOC (anc, IMM),
	OP (bit, ABS), OP (and, ABS), OP (rol, ABS), UNDOC (rla, ABS),

	OP (bmi, REL), OP (and, INDY), UNDOC (hlt, IMP), UNDOC (rla, INDY), // 0x30
	UNDOC (nop, ZPX), OP (and, ZPX), OP (rol, ZPX), UNDOC (rla, ZPX),
	OP (sec, IMP), OP (and, ABSY), UNDOC (nop, IMP), UNDOC (rla, ABSY),
	UNDOC (nop, ABSX), OP (and, ABSX), OP (rol, ABSX), UNDOC (rla, ABSX),

	OP (rti, IMP), OP (eor, INDX), UNDOC (hlt, IMP), UNDOC (sre, INDX), // 0x40
	UNDOC (nop, ZP), OP (eor, ZP), OP (lsr, ZP), UNDOC (sre, ZP),
	OP (pha, IMP), OP (eor, IMM), OP (lsr, ACC), UNDOC (asr, IMM),
	OP (jmp, ABS), OP (eor, ABS), OP (lsr, ABS), UNDOC (sre, ABS),

	OP (bvc, REL), OP (eor, INDY), UNDOC (hlt, IMP), UNDOC (sre, INDY), // 0x50
	UNDOC (nop, ZPX), OP (eor, ZPX), OP (lsr, ZPX), UNDOC (sre, ZPX),
	OP (cli, IMP), OP (eor, ABSY), UNDOC (nop, IMP), UNDOC (sre, ABSY),
	UNDOC (nop, ABSX), OP (eor, ABSX), OP (lsr, ABSX), UNDOC (sre, ABSX),

	OP (rts, IMP), OP (adc, INDX), UNDOC (hlt, IMP), UNDOC (rra, INDX), // 0x60
	UNDOC (nop, ZP), OP (adc, ZP), OP (ror, ZP), UNDOC (rra, ZP),
	OP (pla, IMP), OP (adc, IMM), OP (ror, ACC), UNDOC (arr, IMM),
	OP (jmp, IND), OP (adc, ABS), OP (ror, ABS), UNDOC (rra, ABS),

	OP (bvs, REL), OP (adc, INDY), UNDOC (hlt, IMP), UNDOC (rra, INDY), // 0x70
	UNDOC (nop, ZPX), OP (adc, ZPX), OP (ror, ZPX), UNDOC (rra, ZPX),
	OP (sei, IMP), OP (adc, ABSY), UNDOC (nop, IMP), UNDOC (rra, ABSY),
	UNDOC (nop, ABSX), OP (adc, ABSX), OP (ror, ABSX), UNDOC (rra, ABSX),

	UNDOC (nop, IMM), OP (sta, INDX), UNDOC (nop, IMM), UNDOC (sax, INDX), // 0x80
	OP (sty, ZP), OP (sta, ZP), OP (stx, ZP), UNDOC (sax, ZP),
	OP (dey, IMP), UNDOC (nop, IMM), OP (txa, IMP), UNDOC (ane, IMM),
	OP (sty, ABS), OP (sta, ABS), OP (stx, ABS), UNDOC (sax, ABS),

	OP (bcc, REL), OP (sta, INDY), UNDOC (hlt, IMP), UNDOC (sha, INDY), // 0x90
	OP (sty, ZPX), OP (sta, ZPX), OP (stx, ZPY), UNDOC (sax, ZPY),
	OP (tya, IMP), OP (sta, ABSY), OP (txs, IMP), UNDOC (shs, ABSY),
	UNDOC (shy, ABSX), OP (sta, ABSX), UNDOC (shx, ABSY), UNDOC (sha, ABSY),

	OP (ldy, IMM), OP (lda, INDX), OP (ldx, IMM), UNDOC (lax, INDX), // 0xa0
	OP (ldy, ZP), OP (lda, ZP), OP (ldx, ZP), UNDOC (lax, ZP),
	OP (tay, IMP), OP (lda, IMM), OP (tax, IMP), UNDOC (lxa, IMM),
	OP (ldy, ABS), OP (lda, ABS), OP (ldx, ABS), UNDOC (lax, ABS),

	OP (bcs, REL), OP (lda, INDY), UNDOC (hlt, IMP), UNDOC (lax, INDY), // 0xb0
	OP (ldy, ZPX), OP (lda, ZPX), OP (ldx, ZPY), UNDOC (lax, ZPY),
	OP (clv, IMP), OP (lda, ABSY), OP (tsx, IMP), UNDOC (lae, ABSY),
	OP (ldy, ABSX), OP (lda, ABSX), OP (ldx, ABSY), UNDOC (lax, ABSY),

	OP (cpy, IMM), OP (cmp, INDX), UNDOC (nop, IMM), UNDOC (dcp, INDX), // 0xc0
	OP (cpy, ZP), OP (cmp, ZP), OP (dec, ZP), UNDOC (dcp, ZP),
	OP (iny, IMP), OP (cmp, IMM), OP (dex, IMP), UNDOC (sbx, IMM),
	OP (cpy, ABS), OP (cmp, ABS), OP (dec, ABS), UNDOC (dcp, ABS),

	OP (bne, REL), OP (cmp, INDY), UNDOC (hlt, IMP), UNDOC (dcp, INDY), // 0xd0
	UNDOC (nop, ZPX), OP (cmp, ZPX), OP (dec, ZPX), UNDOC (dcp, ZPX),
	OP (cld, IMP), OP (cmp, ABSY), UNDOC (nop, IMP), UNDOC (dcp, ABSY),
	UNDOC (nop, ABSX), OP (cmp, ABSX), OP (dec, ABSX), UNDOC (dcp, ABSX),

	OP (cpx, IMM), OP (sbc, INDX), UNDOC (nop, IMM), UNDOC (isb, INDX), // 0xe0
	OP (cpx, ZP), OP (sbc, ZP), OP (inc, ZP), UNDOC (isb, ZP),
	OP (inx, IMP), OP (sbc, IMM), OP (nop, IMP), UNDOC (sbc, IMM),
	OP (cpx, ABS), OP (sbc, ABS), OP (inc, ABS), UNDOC (isb, ABS),

	OP (beq, REL), OP (sbc, INDY), UNDOC (hlt, IMP), UNDOC (isb, INDY), // 0xf0
	UNDOC (nop, ZPX), OP (sbc, ZPX), OP (inc, ZPX), UNDOC (isb, ZPX),
	OP (sed, IMP), OP (sbc, ABSY), UNDOC (nop, IMP), UNDOC (isb, ABSY),
	UNDOC (nop, ABSX), OP (sbc, ABSX), OP (inc, ABSX), UNDOC (isb, ABSX),
};

#undef OP
#undef UNDOC

static const struct {
	const char *format;
	ut8 size;
} addressing[] = {
	[AM_IMP] = { "%s", 1 },
	[AM_ACC] = { "%s a", 1 },
	[AM_IMM] = { "%s #0x%02x", 2 },
	[AM_ZP] = { "%s 0x%02x", 2 },
	[AM_ZPX] = { "%s 0x%02x,x", 2 },
	[AM_ZPY] = { "%s 0x%02x,y", 2 },
	[AM_ABS] = { "%s 0x%04x", 3 },
	[AM_ABSX] = { "%s 0x%04x,x", 3 },
	[AM_ABSY] = { "%s 0x%04x,y", 3 },
	[AM_IND] = { "%s (0x%04x)", 3 },
	[AM_INDX] = { "%s (0x%02x,x)", 2 },
	[AM_INDY] = { "%s (0x%02x),y", 2 },
	[AM_REL] = { "%s 0x%06x", 2 },
};

static ut16 branch_target(ut64 pc, ut8 offset) {
	return (ut16)(pc + 2 + (st8)offset);
}

static char *disassemble(const Opcode6502 *insn, ut64 pc, const ut8 *bytes) {
	const char *format = addressing[insn->mode].format;
	switch (addressing[insn->mode].size) {
	case 1:
		return r_str_newf (format, insn->mnemonic);
	case 2:
		return r_str_newf (format, insn->mnemonic, insn->mode == AM_REL? branch_target (pc, bytes[1]): bytes[1]);
	default:
		return r_str_newf (format, insn->mnemonic, r_read_le16 (bytes + 1));
	}
}
