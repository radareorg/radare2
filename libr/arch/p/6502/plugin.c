/* radare - LGPL - Copyright 2019-2022 - condret, riq, pancake */

/* 6502 info taken from https://unusedino.de/ec64/technical/aay/c64/bchrt651.htm
 *
 * Mnemonics logic based on:
 *	https://homepage.ntlworld.com/cyborgsystems/CS_Main/6502/6502.htm
 *	(archive)
 *	1 https://web.archive.org/web/20160406122905/https://homepage.ntlworld.com/cyborgsystems/CS_Main/6502/6502.htm
 *	2 https://github.com/csBlueChip/6502_Programming_Guide
 * and:
 *	https://vice-emu.sourceforge.net/
 */

#include <string.h>
#include <r_types.h>
#include <r_lib.h>
#include <r_asm.h>
#include <r_anal.h>
#include "./6502dis.inc.c"
#include "./6502asm.inc.c"

#define ZP_WORD "DUP,[1],SWAP,1,+,0xff,&,[1],8,SWAP,<<,|"
#define PUSH_BYTE "sp,0x100,+,=[1],sp,--="
#define POP_BYTE "sp,++=,sp,0x100,+,[1]"
#define PUSH_PC "DUP,8,SWAP,>>," PUSH_BYTE ",0xff,&," PUSH_BYTE
#define POP_PC POP_BYTE ",8," POP_BYTE ",<<,|"

enum {
	VECTOR_NMI = 0xfffa,
	VECTOR_RESET = 0xfffc,
	VECTOR_IRQ = 0xfffe,
};

enum {
	_6502_FLAGS_C = (1 << 0),
	_6502_FLAGS_B = (1 << 1),
	_6502_FLAGS_Z = (1 << 2),
	_6502_FLAGS_N = (1 << 3),

	_6502_FLAGS_NZ = (_6502_FLAGS_Z | _6502_FLAGS_N),
	_6502_FLAGS_CNZ = (_6502_FLAGS_C | _6502_FLAGS_Z | _6502_FLAGS_N),
	_6502_FLAGS_BNZ = (_6502_FLAGS_B | _6502_FLAGS_Z | _6502_FLAGS_N),
};

static void _6502_anal_update_flags(RAnalOp *op, int flags) {
	/* FIXME: 9,$b instead of 8,$b to prevent the bug triggered by: A = 0 - 0xff - 1 */
	if (flags & _6502_FLAGS_B) {
		r_strbuf_append (&op->esil, ",9,$b,C,:=");
	}
	if (flags & _6502_FLAGS_C) {
		r_strbuf_append (&op->esil, ",7,$c,C,:=");
	}
	if (flags & _6502_FLAGS_Z) {
		r_strbuf_append (&op->esil, ",$z,Z,:=");
	}
	if (flags & _6502_FLAGS_N) {
		r_strbuf_append (&op->esil, ",7,$s,N,:=");
	}
}

static bool esil_bcd(REsil *esil) {
	ut64 subtract, operand, accumulator, carry;
	if (!r_esil_get_parm (esil, r_esil_pop (esil), &subtract)
			|| !r_esil_get_parm (esil, r_esil_pop (esil), &operand)
			|| !r_esil_reg_read (esil, "a", &accumulator, NULL)
			|| !r_esil_reg_read (esil, "C", &carry, NULL)) {
		return false;
	}
	const ut8 a = accumulator;
	const ut8 value = operand;
	int binary, intermediate, result;
	bool carry_out, overflow;
	if (subtract) {
		const int borrow = !carry;
		binary = a - value - borrow;
		int low = (a & 0xf) - (value & 0xf) - borrow;
		if (low < 0) {
			low = ((low - 6) & 0xf) - 0x10;
		}
		const int decimal = (a & 0xf0) - (value & 0xf0) + low;
		result = decimal < 0? decimal - 0x60: decimal;
		intermediate = binary;
		carry_out = binary >= 0;
		overflow = ((a ^ value) & (a ^ binary) & 0x80) != 0;
	} else {
		binary = a + value + !!carry;
		int low = (a & 0xf) + (value & 0xf) + !!carry;
		if (low > 9) {
			low = ((low + 6) & 0xf) + 0x10;
		}
		// NMOS N and V use the result before the high digit adjustment.
		intermediate = (a & 0xf0) + (value & 0xf0) + low;
		result = intermediate >= 0xa0? intermediate + 0x60: intermediate;
		carry_out = result > UT8_MAX;
		overflow = (~(a ^ value) & (a ^ intermediate) & 0x80) != 0;
	}
	return r_esil_reg_write (esil, "a", (ut8)result)
		&& r_esil_reg_write (esil, "C", carry_out)
		&& r_esil_reg_write (esil, "Z", !(ut8)binary)
		&& r_esil_reg_write (esil, "V", overflow)
		&& r_esil_reg_write (esil, "N", (intermediate & 0x80) != 0);
}

static bool esil_has_decimal(RArchSession *as) {
	const char *cpu = r_str_get (as->config->cpu);
	return r_str_casecmp (cpu, "2a03") && r_str_casecmp (cpu, "2a07");
}

static bool esil_arr(REsil *esil) {
	ut64 decimal, operand, accumulator, carry;
	if (!r_esil_get_parm (esil, r_esil_pop (esil), &decimal)
			|| !r_esil_get_parm (esil, r_esil_pop (esil), &operand)
			|| !r_esil_reg_read (esil, "a", &accumulator, NULL)
			|| !r_esil_reg_read (esil, "C", &carry, NULL)) {
		return false;
	}
	const ut8 masked = accumulator & operand;
	const ut8 rotated = (masked >> 1) | (carry << 7);
	ut8 result = rotated;
	bool carry_out = (rotated & 0x40) != 0;
	if (decimal) {
		// ARR corrects digits using the value before rotation.
		if ((masked & 0xf) + (masked & 1) > 5) {
			result = (rotated & 0xf0) | ((rotated + 6) & 0xf);
		}
		carry_out = (masked & 0xf0) + (masked & 0x10) > 0x50;
		if (carry_out) {
			result += 0x60;
		}
	}
	return r_esil_reg_write (esil, "a", result)
		&& r_esil_reg_write (esil, "C", carry_out)
		&& r_esil_reg_write (esil, "Z", !rotated)
		&& r_esil_reg_write (esil, "V", ((rotated ^ masked) & 0x40) != 0)
		&& r_esil_reg_write (esil, "N", (rotated & 0x80) != 0);
}

static bool esil_jam(REsil *esil) {
	ut64 pc;
	if (!r_esil_reg_read (esil, "pc", &pc, NULL)
			|| !r_esil_reg_write (esil, "pc", (ut16)(pc - 1))
			|| !r_esil_reg_write (esil, "jam", 1)) {
		return false;
	}
	r_esil_set_trap (esil, R_ANAL_TRAP_HALT, 0);
	return true;
}

static void esil_adc_sbc(RArchSession *as, RAnalOp *op, bool subtract) {
	const bool decimal = esil_has_decimal (as);
	if (decimal) {
		r_strbuf_appendf (&op->esil, ",D,?{,%d,BCD6502,}{", subtract);
	}
	if (subtract) {
		r_strbuf_append (&op->esil, ",DUP,DUP,a,^,SWAP,C,!,+,a,-,a,^,&,0x80,&,!,!,V,=,C,!,+,a,-=");
		_6502_anal_update_flags (op, _6502_FLAGS_BNZ);
		r_strbuf_append (&op->esil, ",a,a,=,$z,Z,:=,C,!=");
	} else {
		r_strbuf_append (&op->esil, ",DUP,DUP,a,^,0x80,^,SWAP,a,+,C,+,a,^,&,0x80,&,!,!,V,=,a,+=,7,$c,C,a,+=,7,$c,|,C,:=");
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		r_strbuf_append (&op->esil, ",a,a,=,$z,Z,:=");
	}
	if (decimal) {
		r_strbuf_append (&op->esil, ",}");
	}
}

/* ORA, AND, EOR, ADC, STA, LDA, CMP and SBC share this pattern */
static void _6502_anal_esil_get_addr_pattern1(RAnalOp *op, const ut8* data, int len, char* addrbuf, int addrsize) {
	if (len < 1) {
		return;
	}
	switch (opcodes[data[0]].mode) {
	case AM_IMM:
		op->cycles = 2;
		snprintf (addrbuf, addrsize,"0x%02x", (len > 1)? data[1]: 0);
		break;
	case AM_ZP:
		op->cycles = 3;
		snprintf (addrbuf, addrsize,"0x%02x", (len > 1)? data[1]: 0);
		break;
	case AM_ZPX:
	case AM_ZPY:
		op->cycles = 4;
		snprintf (addrbuf, addrsize, "%c,0x%02x,+,0xff,&",
			opcodes[data[0]].mode == AM_ZPX? 'x': 'y', (len > 1)? data[1]: 0);
		break;
	case AM_ABS:
		op->cycles = 4;
		snprintf (addrbuf, addrsize,"0x%04x", (len > 2) ? (data[1] | data[2] << 8): 0);
		break;
	case AM_ABSX:
		// FIXME: Add 1 if page boundary is crossed.
		op->cycles = 4;
		snprintf (addrbuf, addrsize,"x,0x%04x,+,0xffff,&", (len > 2) ? data[1] | data[2] << 8: 0);
		break;
	case AM_ABSY:
		// FIXME: Add 1 if page boundary is crossed.
		op->cycles = 4;
		snprintf (addrbuf, addrsize,"y,0x%04x,+,0xffff,&", (len > 2)? data[1] | data[2] << 8: 0);
		break;
	case AM_INDX:
		op->cycles = 6;
		snprintf (addrbuf, addrsize,"x,0x%02x,+,0xff,&," ZP_WORD, (len > 1)? data[1]: 0);
		break;
	case AM_INDY:
		// FIXME: Add 1 if page boundary is crossed.
		op->cycles = 5;
		snprintf (addrbuf, addrsize,"y,0x%02x," ZP_WORD ",+,0xffff,&", (len > 1) ? data[1]: 0);
		break;
	}
}

/* ASL, ROL, LSR, ROR, STX, LDX, DEC and INC share this pattern */
static void _6502_anal_esil_get_addr_pattern2(RAnalOp *op, const ut8* data, int len, char* addrbuf, int addrsize, char reg) {
	// turn off bits 5, 6 and 7
	if (len < 1) {
		return;
	}
	switch (data[0] & 0x1f) { // 0x1f = b00111111
	case 0x02: // op #$ff
		op->cycles = 2;
		snprintf (addrbuf, addrsize, "0x%02x", (len>1)? data[1]: 0);
		break;
	case 0x0a: //op a
		op->cycles = 2;
		snprintf (addrbuf, addrsize, "a");
		break;
	case 0x06: // op $ff
		op->cycles = 5;
		snprintf (addrbuf, addrsize, "0x%02x", (len>1)?data[1]:0);
		break;
	case 0x16: // op $ff,x
		op->cycles = 6;
		snprintf (addrbuf, addrsize, "%c,0x%02x,+,0xff,&", reg, (len >1)? data[1]:0);
		break;
	case 0x0e: // op $ffff
		op->cycles = 6;
		snprintf (addrbuf, addrsize, "0x%04x", (len>2)? data[1] | data[2] << 8: 0);
		break;
	case 0x1e: // op $ffff,x
		op->cycles = 7;
		snprintf (addrbuf, addrsize, "%c,0x%04x,+,0xffff,&", reg, (len>2)? data[1] | data[2] << 8: 0);
		break;
	}
}

/* BIT, JMP, JMP(), STY, LDY, CPY, and CPX share this pattern */
static void _6502_anal_esil_get_addr_pattern3(RAnalOp *op, const ut8* data, int len, char* addrbuf, int addrsize, char reg) {
	// turn off bits 5, 6 and 7
	if (len < 1) {
		return;
	}
	switch (data[0] & 0x1f) { // 0x1f = b00111111
	case 0x00: // op #$ff
		op->cycles = 2;
		snprintf (addrbuf, addrsize, "0x%02x", (len > 1) ? data[1]: 0);
		break;
	case 0x08: //op a
		op->cycles = 2;
		snprintf (addrbuf, addrsize, "a");
		break;
	case 0x04: // op $ff
		op->cycles = 5;
		snprintf (addrbuf, addrsize, "0x%02x", (len > 1)? data[1]: 0);
		break;
	case 0x14: // op $ff,x
		op->cycles = 6;
		snprintf (addrbuf, addrsize, "%c,0x%02x,+,0xff,&", reg, (len>1)? data[1]:0);
		break;
	case 0x0c: // op $ffff
		op->cycles = 6;
		snprintf (addrbuf, addrsize, "0x%04x", (len>2)? data[1] | data[2] << 8: 0);
		break;
	case 0x1c: // op $ffff,x
		op->cycles = 7;
		snprintf (addrbuf, addrsize, "%c,0x%04x,+,0xffff,&", reg, (len>2)? data[1] | data[2] << 8: 0);
		break;
	}
}

static void register_access(RAnalOp *op, const char *name, int perm, RArchDecodeMask mask) {
	const RArchValue value = { .type = R_ANAL_VAL_REG, .access = perm, .reg = name };
	if (mask & R_ARCH_OP_MASK_VAL) {
		RVecRArchValue_push_back (perm == R_PERM_R? &op->srcs: &op->dsts, &value);
	}
	if (mask & R_ARCH_OP_MASK_OPEX) {
		if (!op->access) {
			op->access = r_list_newf (free);
		}
		RArchValue *entry = R_NEW (RArchValue);
		*entry = value;
		if (!r_list_append (op->access, entry)) {
			free (entry);
		}
	}
}

static void esil_branch(RAnalOp *op, ut8 opcode, RArchDecodeMask mask) {
	static const struct {
		const char *flag;
		RAnalCondType cond;
	} branches[] = {
		{ "N", R_ANAL_CONDTYPE_PL }, { "N", R_ANAL_CONDTYPE_MI },
		{ "V", R_ANAL_CONDTYPE_VC }, { "V", R_ANAL_CONDTYPE_VS },
		{ "C", R_ANAL_CONDTYPE_LO }, { "C", R_ANAL_CONDTYPE_HS },
		{ "Z", R_ANAL_CONDTYPE_NE }, { "Z", R_ANAL_CONDTYPE_EQ },
	};
	const int index = opcode >> 5;
	const char *flag = branches[index].flag;
	op->cond = branches[index].cond;
	register_access (op, flag, R_PERM_R, mask);
	r_strbuf_setf (&op->esil, "%s%s,?{,0x%04x,pc,=,}", flag, (opcode & 0x20)? "": ",!", (ut32)op->jump);
}

// inc register
static void _6502_anal_esil_inc_reg(RAnalOp *op, ut8 data0, char* sign) {
	char* reg = NULL;

	switch(data0) {
	case 0xe8: // inx
	case 0xca: // dex
		reg = "x";
		break;
	case 0xc8: // iny
	case 0x88: // dey
		reg = "y";
		break;
	}
	r_strbuf_setf (&op->esil, "%s,%s%s=", reg, sign, sign);
	_6502_anal_update_flags (op, _6502_FLAGS_NZ);
}

static void _6502_anal_esil_mov(RAnalOp *op, ut8 data0) {
	const char* src = "unk";
	const char* dst = "unk";
	switch(data0) {
	case 0xaa: // tax
		src="a";
		dst="x";
		break;
	case 0x8a: // txa
		src="x";
		dst="a";
		break;
	case 0xa8: // tay
		src="a";
		dst="y";
		break;
	case 0x98: // tya
		src="y";
		dst="a";
		break;
	case 0x9a: // txs
		src="x";
		dst="sp";
		break;
	case 0xba: // tsx
		src="sp";
		dst="x";
		break;
	default:
		// FIXME: should not happen
		break;
	}
	r_strbuf_setf (&op->esil, "%s,%s,=",src,dst);

	// don't update NZ on txs
	if (data0 != 0x9a) {
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
	}
}

static void _6502_anal_esil_push(RAnalOp *op, ut8 opcode) {
	const char *value = opcode == 0x08? "flags,0x30,|": "a";
	r_strbuf_setf (&op->esil, "%s," PUSH_BYTE, value);
}

static void _6502_anal_esil_pop(RAnalOp *op, ut8 opcode) {
	if (opcode == 0x28) {
		r_strbuf_set (&op->esil, POP_BYTE ",0xcf,&,flags,=");
	} else {
		r_strbuf_set (&op->esil, POP_BYTE ",a,=");
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
	}
}

static void esil_set_flag(RAnalOp *op, ut8 opcode, RArchDecodeMask mask) {
	const char *flag;
	switch (opcode) {
	case 0x78: // sei
	case 0x58: // cli
		flag = "I";
		break;
	case 0x38: // sec
	case 0x18: // clc
		flag = "C";
		break;
	case 0xf8: // sed
	case 0xd8: // cld
		flag = "D";
		break;
	case 0xb8: // clv
		flag = "V";
		break;
	default:
		return;
	}
	const int enabled = opcode == 0x78 || opcode == 0x38 || opcode == 0xf8;
	op->reg = flag;
	op->val = enabled;
	register_access (op, flag, R_PERM_W, mask);
	if (mask & R_ARCH_OP_MASK_VAL) {
		const RArchValue value = { .type = R_ANAL_VAL_IMM, .access = R_PERM_R, .imm = enabled };
		RVecRArchValue_push_back (&op->srcs, &value);
	}
	r_strbuf_setf (&op->esil, "%d,%s,=", enabled, flag);
}

static bool esil_unofficial_rmw(RArchSession *as, RAnalOp *op, ut8 opcode, const char *addr) {
	static const struct {
		ut32 type;
		const char *modify;
		const char *combine;
	} operations[8] = {
		[0] = { R_ANAL_OP_TYPE_OR, "DUP,0x80,&,!,!,C,=,1,SWAP,<<,0xff,&", ",a,|=" }, // SLO
		[1] = { R_ANAL_OP_TYPE_AND, "C,NUM,SWAP,DUP,0x80,&,!,!,C,=,1,SWAP,<<,|,0xff,&", ",a,&=" }, // RLA
		[2] = { R_ANAL_OP_TYPE_XOR, "DUP,1,&,C,=,1,SWAP,>>", ",a,^=" }, // SRE
		[3] = { R_ANAL_OP_TYPE_ADD, "7,C,<<,SWAP,DUP,1,&,C,=,1,SWAP,>>,|", NULL }, // RRA
		[6] = { R_ANAL_OP_TYPE_CMP, "1,SWAP,-,0xff,&", ",a,==" }, // DCP
		[7] = { R_ANAL_OP_TYPE_SUB, "1,+,0xff,&", NULL }, // ISB
	};
	const int group = opcode >> 5;
	if (!operations[group].modify) {
		return false;
	}
	static const ut8 cycles[] = {
		[AM_ZP] = 5, [AM_ZPX] = 6, [AM_ABS] = 6, [AM_ABSX] = 7,
		[AM_ABSY] = 7, [AM_INDX] = 8, [AM_INDY] = 8,
	};
	op->type = operations[group].type;
	op->cycles = cycles[opcodes[opcode].mode];
	op->direction = R_ANAL_OP_DIR_RW;
	// Retain the modified byte for the accumulator operation.
	r_strbuf_setf (&op->esil, "%s,DUP,[1],%s,DUP,ROT,=[1]", addr, operations[group].modify);
	if (!operations[group].combine) {
		esil_adc_sbc (as, op, op->type == R_ANAL_OP_TYPE_SUB);
	} else {
		r_strbuf_append (&op->esil, operations[group].combine);
		if (op->type == R_ANAL_OP_TYPE_CMP) {
			_6502_anal_update_flags (op, _6502_FLAGS_BNZ);
			r_strbuf_append (&op->esil, ",C,!,C,=");
		} else {
			_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		}
	}
	return true;
}

static void esil_unofficial(RArchSession *as, RAnalOp *op, const ut8 *data) {
	const Opcode6502 *insn = &opcodes[data[0]];
	if (!strcmp (insn->mnemonic, "nop")) {
		static const ut8 cycles[] = {
			[AM_IMP] = 2, [AM_IMM] = 2, [AM_ZP] = 3,
			[AM_ZPX] = 4, [AM_ABS] = 4, [AM_ABSX] = 4,
		};
		op->type = R_ANAL_OP_TYPE_NOP;
		op->cycles = cycles[insn->mode];
		return;
	}
	if (!strcmp (insn->mnemonic, "hlt")) {
		op->type = R_ANAL_OP_TYPE_TRAP;
		op->eob = true;
		r_strbuf_set (&op->esil, "JAM6502");
		return;
	}
	char addr[64] = { 0 };
	_6502_anal_esil_get_addr_pattern1 (op, data, op->size, addr, sizeof (addr));
	const ut8 opcode = data[0];
	if ((opcode & 3) == 3 && insn->mode != AM_IMM && esil_unofficial_rmw (as, op, opcode, addr)) {
		return;
	}
	switch (opcode) {
	case 0xa3: case 0xa7: case 0xaf: case 0xb3: case 0xb7: case 0xbf: // LAX
	case 0xbb: // LAE
		op->type = R_ANAL_OP_TYPE_LOAD;
		r_strbuf_setf (&op->esil, "%s,[1]%s,DUP,x,=,a,=", addr, opcode == 0xbb? ",sp,&,DUP,sp,=": "");
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	case 0x83: case 0x87: case 0x8f: case 0x97: // SAX
		op->type = R_ANAL_OP_TYPE_STORE;
		r_strbuf_setf (&op->esil, "a,x,&,%s,=[1]", addr);
		break;
	case 0x0b: case 0x2b: // ANC
		op->type = R_ANAL_OP_TYPE_AND;
		r_strbuf_setf (&op->esil, "%s,a,&=", addr);
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		r_strbuf_append (&op->esil, ",7,a,>>,C,=");
		break;
	case 0x4b: // ASR
		op->type = R_ANAL_OP_TYPE_SHR;
		r_strbuf_setf (&op->esil, "%s,a,&=,1,a,&,C,=,1,a,>>=", addr);
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	case 0x6b: // ARR
		op->type = R_ANAL_OP_TYPE_ROR;
		r_strbuf_setf (&op->esil, "%s,%s,ARR6502", addr, esil_has_decimal (as)? "D": "0");
		break;
	case 0xcb: // SBX
		op->type = R_ANAL_OP_TYPE_SUB;
		r_strbuf_setf (&op->esil, "a,x,&,%s,SWAP,-,DUP,0x100,&,!,C,=,x,=", addr);
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	default:
		op->type = R_ANAL_OP_TYPE_ILL;
		op->cycles = 0;
		break;
	}
}

static void memory_operand(RAnalOp *op, AddrMode6502 mode, RArchDecodeMask mask) {
	static const char *const modes[] = {
		[AM_ZP] = "zp", [AM_ZPX] = "zpx", [AM_ZPY] = "zpy",
		[AM_ABS] = "abs", [AM_ABSX] = "absx", [AM_ABSY] = "absy",
		[AM_INDX] = "indx", [AM_INDY] = "indy",
	};
	if (mode >= R_ARRAY_SIZE (modes) || !modes[mode] || op->type == R_ANAL_OP_TYPE_ILL
			|| op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_JMP) {
		return;
	}
	if (!op->direction) {
		switch (op->type) {
		case R_ANAL_OP_TYPE_STORE:
			op->direction = R_ANAL_OP_DIR_WRITE;
			break;
		case R_ANAL_OP_TYPE_SHL:
		case R_ANAL_OP_TYPE_SHR:
		case R_ANAL_OP_TYPE_ROL:
		case R_ANAL_OP_TYPE_ROR:
			op->direction = R_ANAL_OP_DIR_RW;
			break;
		default:
			op->direction = R_ANAL_OP_DIR_READ;
			break;
		}
	}
	const ut16 base = op->size == 3? r_read_le16 (op->bytes + 1): op->bytes[1];
	if (mode == AM_ZP || mode == AM_ABS) {
		op->ptr = base;
		op->refptr = 1;
	}
	const bool indirect = mode == AM_INDX || mode == AM_INDY;
	const char *index = NULL;
	if (mode == AM_ZPX || mode == AM_ABSX || mode == AM_INDX) {
		index = "x";
	} else if (mode == AM_ZPY || mode == AM_ABSY || mode == AM_INDY) {
		index = "y";
	}
	if (mask & R_ARCH_OP_MASK_VAL) {
		// Indirect addressing reads a pointer before accessing the effective address.
		const RAnalOpDirection direction = indirect? R_ANAL_OP_DIR_READ: op->direction;
		const int access = ((direction & R_ANAL_OP_DIR_READ)? R_PERM_R: 0)
			| ((direction & R_ANAL_OP_DIR_WRITE)? R_PERM_W: 0);
		const RArchValue mem = {
			.type = R_ANAL_VAL_MEM,
			.access = access,
			.memref = indirect? 2: 1,
			.base = base,
			.regdelta = mode == AM_INDY? NULL: index,
		};
		if (access & R_PERM_R) {
			RVecRArchValue_push_back (&op->srcs, &mem);
		}
		if (access & R_PERM_W) {
			RVecRArchValue_push_back (&op->dsts, &mem);
		}
	}
	if (mask & R_ARCH_OP_MASK_OPEX) {
		PJ *pj = pj_new ();
		pj_o (pj);
		pj_ka (pj, "operands");
		pj_o (pj);
		pj_ks (pj, "type", "mem");
		pj_ks (pj, "mode", modes[mode]);
		pj_kn (pj, "disp", base);
		pj_ki (pj, "size", 1);
		pj_ki (pj, "rw", op->direction);
		if (index) {
			pj_ks (pj, "index", index);
		}
		pj_end (pj);
		pj_end (pj);
		pj_end (pj);
		r_strbuf_set (&op->opex, pj_string (pj));
		pj_free (pj);
	}
}

static void control_pointer(RArchSession *as, RAnalOp *op, ut16 low, ut16 high, RArchDecodeMask mask) {
	const bool contiguous = high == low + 1;
	op->eob = true;
	op->ptr = low;
	op->refptr = contiguous? 2: 1;
	op->direction = R_ANAL_OP_DIR_READ;
	if (mask & R_ARCH_OP_MASK_VAL) {
		RArchValue mem = {
			.type = R_ANAL_VAL_MEM,
			.access = R_PERM_R,
			.memref = op->refptr,
			.base = low,
		};
		RVecRArchValue_push_back (&op->srcs, &mem);
		if (!contiguous) {
			mem.base = high;
			RVecRArchValue_push_back (&op->srcs, &mem);
		}
	}
	RBin *bin = as->arch? as->arch->binb.bin: NULL;
	const RIOBind *iob = bin? &bin->iob: NULL;
	if (!iob || !iob->get_region_at || !iob->read_at || !iob->is_valid_offset) {
		return;
	}
	const bool indirect = op->type == R_ANAL_OP_TYPE_UJMP;
	const ut16 addresses[] = { low, high };
	ut8 target[2];
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (addresses); i++) {
		RIORegion region;
		// Writable indirect pointers can be set by the running program.
		if (!iob->get_region_at (iob->io, &region, addresses[i]) || !(region.perm & R_PERM_R)
				|| (indirect && (region.perm & R_PERM_W))
				|| iob->read_at (iob->io, addresses[i], target + i, 1) != 1) {
			return;
		}
	}
	const ut16 jump = r_read_le16 (target);
	if (iob->is_valid_offset (iob->io, jump, R_PERM_X)) {
		op->jump = jump;
		if (indirect) {
			op->type = R_ANAL_OP_TYPE_JMP;
		}
	}
}

static bool _6502_op(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	ut64 addr = op->addr;
	ut8 *data = op->bytes;
	int len = op->size;
	char addrbuf[64];
	const int buffsize = sizeof (addrbuf);
	if (len < 1) {
		return false;
	}

	const Opcode6502 *insn = &opcodes[data[0]];
	op->size = addressing[insn->mode].size;
	op->id = data[0];
	if (len < op->size) {
		op->type = R_ANAL_OP_TYPE_ILL;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = strdup ("invalid");
		}
		return false;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = disassemble (insn, addr, data);
	}
	r_strbuf_init (&op->esil);
	if (insn->unofficial && data[0] != 0xeb) {
		esil_unofficial (as, op, data);
		memory_operand (op, insn->mode, mask);
		return true;
	}

	switch (data[0]) {
	case 0x00: // brk
		op->cycles = 7;
		op->type = R_ANAL_OP_TYPE_SWI;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = 3;
		control_pointer (as, op, VECTOR_IRQ, VECTOR_IRQ + 1, mask);
		// The stacked PC skips the padding byte following BRK.
		r_strbuf_set (&op->esil, "pc,1,+," PUSH_PC ",flags,0x30,|," PUSH_BYTE ",1,I,=,0xfffe,[2],pc,=");
		break;

	// FLAGS
	case 0x78: // sei
	case 0x58: // cli
	case 0x38: // sec
	case 0x18: // clc
	case 0xf8: // sed
	case 0xd8: // cld
	case 0xb8: // clv
		op->cycles = 2;
		op->type = R_ANAL_OP_TYPE_MOV;
		esil_set_flag (op, data[0], mask);
		break;
	// BIT
	case 0x24: // bit $ff
	case 0x2c: // bit $ffff
		op->type = R_ANAL_OP_TYPE_ACMP;
		register_access (op, "a", R_PERM_R, mask);
		register_access (op, "N", R_PERM_W, mask);
		register_access (op, "V", R_PERM_W, mask);
		register_access (op, "Z", R_PERM_W, mask);
		_6502_anal_esil_get_addr_pattern3 (op, data, len, addrbuf, buffsize, 0);
		r_strbuf_setf (&op->esil, "%s,[1],DUP,0x80,&,!,!,N,=,DUP,0x40,&,!,!,V,=,a,&,!,Z,=", addrbuf);
		break;
	// ADC
	case 0x69: // adc #$ff
	case 0x65: // adc $ff
	case 0x75: // adc $ff,x
	case 0x6d: // adc $ffff
	case 0x7d: // adc $ffff,x
	case 0x79: // adc $ffff,y
	case 0x61: // adc ($ff,x)
	case 0x71: // adc ($ff,y)
		op->type = R_ANAL_OP_TYPE_ADD;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		r_strbuf_setf (&op->esil, "%s%s", addrbuf, insn->mode == AM_IMM? "": ",[1]");
		esil_adc_sbc (as, op, false);
		break;
	// SBC
	case 0xe9: // sbc #$ff
	case 0xeb: // sbc #$ff (unofficial alias)
	case 0xe5: // sbc $ff
	case 0xf5: // sbc $ff,x
	case 0xed: // sbc $ffff
	case 0xfd: // sbc $ffff,x
	case 0xf9: // sbc $ffff,y
	case 0xe1: // sbc ($ff,x)
	case 0xf1: // sbc ($ff,y)
		op->type = R_ANAL_OP_TYPE_SUB;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		r_strbuf_setf (&op->esil, "%s%s", addrbuf, insn->mode == AM_IMM? "": ",[1]");
		esil_adc_sbc (as, op, true);
		break;
	// ORA
	case 0x09: // ora #$ff
	case 0x05: // ora $ff
	case 0x15: // ora $ff,x
	case 0x0d: // ora $ffff
	case 0x1d: // ora $ffff,x
	case 0x19: // ora $ffff,y
	case 0x01: // ora ($ff,x)
	case 0x11: // ora ($ff),y
		op->type = R_ANAL_OP_TYPE_OR;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		if (data[0] == 0x09) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,a,|=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],a,|=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// AND
	case 0x29: // and #$ff
	case 0x25: // and $ff
	case 0x35: // and $ff,x
	case 0x2d: // and $ffff
	case 0x3d: // and $ffff,x
	case 0x39: // and $ffff,y
	case 0x21: // and ($ff,x)
	case 0x31: // and ($ff),y
		op->type = R_ANAL_OP_TYPE_AND;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		if (data[0] == 0x29) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,a,&=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],a,&=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// EOR
	case 0x49: // eor #$ff
	case 0x45: // eor $ff
	case 0x55: // eor $ff,x
	case 0x4d: // eor $ffff
	case 0x5d: // eor $ffff,x
	case 0x59: // eor $ffff,y
	case 0x41: // eor ($ff,x)
	case 0x51: // eor ($ff),y
		op->type = R_ANAL_OP_TYPE_XOR;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		if (data[0] == 0x49) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,a,^=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],a,^=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// ASL
	case 0x0a: // asl a
	case 0x06: // asl $ff
	case 0x16: // asl $ff,x
	case 0x0e: // asl $ffff
	case 0x1e: // asl $ffff,x
		op->type = R_ANAL_OP_TYPE_SHL;
		if (data[0] == 0x0a) {
			r_strbuf_set (&op->esil, "1,a,<<=,7,$c,C,:=,a,a,=");
		} else  {
			_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
			r_strbuf_setf (&op->esil, "1,%s,[1],<<,%s,=[1],7,$c,C,:=", addrbuf, addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// LSR
	case 0x4a: // lsr a
	case 0x46: // lsr $ff
	case 0x56: // lsr $ff,x
	case 0x4e: // lsr $ffff
	case 0x5e: // lsr $ffff,x
		op->type = R_ANAL_OP_TYPE_SHR;
		if (data[0] == 0x4a) {
			r_strbuf_set (&op->esil, "1,a,&,C,=,1,a,>>=");
		} else {
			_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
			r_strbuf_setf (&op->esil, "1,%s,[1],&,C,=,1,%s,[1],>>,%s,=[1]", addrbuf, addrbuf, addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// ROL
	case 0x2a: // rol a
	case 0x26: // rol $ff
	case 0x36: // rol $ff,x
	case 0x2e: // rol $ffff
	case 0x3e: // rol $ffff,x
		op->type = R_ANAL_OP_TYPE_ROL;
		if (data[0] == 0x2a) {
			r_strbuf_set (&op->esil, "1,a,<<,C,|,a,=,7,$c,C,:=,a,a,=");
		} else {
			_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
			r_strbuf_setf (&op->esil, "1,%s,[1],<<,C,|,%s,=[1],7,$c,C,:=", addrbuf, addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// ROR
	case 0x6a: // ror a
	case 0x66: // ror $ff
	case 0x76: // ror $ff,x
	case 0x6e: // ror $ffff
	case 0x7e: // ror $ffff,x
		// uses N as temporary to hold C value. but in fact,
		// it is not temporary since in all ROR ops, N will have the value of C
		op->type = R_ANAL_OP_TYPE_ROR;
		if (data[0] == 0x6a) {
			r_strbuf_set (&op->esil, "C,N,=,1,a,&,C,=,1,a,>>,7,N,<<,|,a,=");
		} else {
			_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
			r_strbuf_setf (&op->esil, "C,N,=,1,%s,[1],&,C,=,1,%s,[1],>>,7,N,<<,|,%s,=[1]", addrbuf, addrbuf, addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// INC
	case 0xe6: // inc $ff
	case 0xf6: // inc $ff,x
	case 0xee: // inc $ffff
	case 0xfe: // inc $ffff,x
		op->type = R_ANAL_OP_TYPE_STORE;
		op->direction = R_ANAL_OP_DIR_RW;
		_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
		r_strbuf_setf (&op->esil, "%s,++=[1]", addrbuf);
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// DEC
	case 0xc6: // dec $ff
	case 0xd6: // dec $ff,x
	case 0xce: // dec $ffff
	case 0xde: // dec $ffff,x
		op->type = R_ANAL_OP_TYPE_STORE;
		op->direction = R_ANAL_OP_DIR_RW;
		_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'x');
		r_strbuf_setf (&op->esil, "%s,--=[1]", addrbuf);
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// INX, INY
	case 0xe8: // inx
	case 0xc8: // iny
		op->cycles = 2;
		op->type = R_ANAL_OP_TYPE_STORE;
		_6502_anal_esil_inc_reg (op, data[0], "+");
		break;
	// DEX, DEY
	case 0xca: // dex
	case 0x88: // dey
		op->cycles = 2;
		op->type = R_ANAL_OP_TYPE_STORE;
		_6502_anal_esil_inc_reg (op, data[0], "-");
		break;
	// CMP
	case 0xc9: // cmp #$ff
	case 0xc5: // cmp $ff
	case 0xd5: // cmp $ff,x
	case 0xcd: // cmp $ffff
	case 0xdd: // cmp $ffff,x
	case 0xd9: // cmp $ffff,y
	case 0xc1: // cmp ($ff,x)
	case 0xd1: // cmp ($ff),y
		op->type = R_ANAL_OP_TYPE_CMP;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		if (data[0] == 0xc9) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,a,==", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],a,==", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_BNZ);
		// invert C, since C=1 when A-M >= 0
		r_strbuf_append (&op->esil, ",C,!,C,=");
		break;
	// CPX
	case 0xe0: // cpx #$ff
	case 0xe4: // cpx $ff
	case 0xec: // cpx $ffff
		op->type = R_ANAL_OP_TYPE_CMP;
		_6502_anal_esil_get_addr_pattern3 (op, data, len, addrbuf, buffsize, 0);
		if (data[0] == 0xe0) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,x,==", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],x,==", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_BNZ);
		// invert C, since C=1 when A-M >= 0
		r_strbuf_append (&op->esil, ",C,!,C,=");
		break;
	// CPY
	case 0xc0: // cpy #$ff
	case 0xc4: // cpy $ff
	case 0xcc: // cpy $ffff
		op->type = R_ANAL_OP_TYPE_CMP;
		_6502_anal_esil_get_addr_pattern3 (op, data, len, addrbuf, buffsize, 0);
		if (data[0] == 0xc0) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,y,==", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],y,==", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_BNZ);
		// invert C, since C=1 when A-M >= 0
		r_strbuf_append (&op->esil, ",C,!,C,=");
		break;
	// BRANCHES
	case 0x10: // bpl $ffff
	case 0x30: // bmi $ffff
	case 0x50: // bvc $ffff
	case 0x70: // bvs $ffff
	case 0x90: // bcc $ffff
	case 0xb0: // bcs $ffff
	case 0xd0: // bne $ffff
	case 0xf0: // beq $ffff
		// FIXME: Add 1 if branch occurs to same page.
		// FIXME: Add 2 if branch occurs to different page
		op->cycles = 2;
		op->failcycles = 3;
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = branch_target (addr, data[1]);
		op->fail = (ut16)(addr + op->size);
		esil_branch (op, data[0], mask);
		break;
	// JSR
	case 0x20: // jsr $ffff
		op->cycles = 6;
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = r_read_le16 (data + 1);
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = 2;
		r_strbuf_setf (&op->esil, "1,pc,-," PUSH_PC ",0x%04" PFMT64x ",pc,=", op->jump);
		break;
	// JMP
	case 0x4c: // jmp $ffff
		op->cycles = 3;
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = r_read_le16 (data + 1);
		r_strbuf_setf (&op->esil, "0x%04" PFMT64x ",pc,=", op->jump);
		break;
	case 0x6c: { // jmp ($ffff)
		op->cycles = 5;
		op->type = R_ANAL_OP_TYPE_UJMP;
		const ut16 pointer = r_read_le16 (data + 1);
		const ut16 high = (pointer & 0xff00) | ((pointer + 1) & 0xff);
		control_pointer (as, op, pointer, high, mask);
		r_strbuf_setf (&op->esil, "0x%04x,[1],8,0x%04x,[1],<<,|,pc,=", pointer, high);
		break;
	}
	// RTS
	case 0x60: // rts
		op->eob = true;
		op->type = R_ANAL_OP_TYPE_RET;
		op->cycles = 6;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -2;
		r_strbuf_set (&op->esil, POP_PC ",1,+,pc,=");
		break;
	// RTI
	case 0x40: // rti
		op->eob = true;
		op->type = R_ANAL_OP_TYPE_RET;
		op->cycles = 6;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -3;
		r_strbuf_set (&op->esil, POP_BYTE ",0xcf,&,flags,=," POP_PC ",pc,=");
		break;
	// NOP
	case 0xea: // nop
		op->type = R_ANAL_OP_TYPE_NOP;
		op->cycles = 2;
		break;
	// LDA
	case 0xa9: // lda #$ff
	case 0xa5: // lda $ff
	case 0xb5: // lda $ff,x
	case 0xad: // lda $ffff
	case 0xbd: // lda $ffff,x
	case 0xb9: // lda $ffff,y
	case 0xa1: // lda ($ff,x)
	case 0xb1: // lda ($ff),y
		op->type = R_ANAL_OP_TYPE_LOAD;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		if (data[0] == 0xa9) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,a,=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],a,=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// LDX
	case 0xa2: // ldx #$ff
	case 0xa6: // ldx $ff
	case 0xb6: // ldx $ff,y
	case 0xae: // ldx $ffff
	case 0xbe: // ldx $ffff,y
		op->type = R_ANAL_OP_TYPE_LOAD;
		_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'y');
		if (data[0] == 0xa2) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,x,=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],x,=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// LDY
	case 0xa0: // ldy #$ff
	case 0xa4: // ldy $ff
	case 0xb4: // ldy $ff,x
	case 0xac: // ldy $ffff
	case 0xbc: // ldy $ffff,x
		op->type = R_ANAL_OP_TYPE_LOAD;
		_6502_anal_esil_get_addr_pattern3 (op, data, len, addrbuf, buffsize, 'x');
		if (data[0] == 0xa0) { // immediate mode
			r_strbuf_setf (&op->esil, "%s,y,=", addrbuf);
		} else {
			r_strbuf_setf (&op->esil, "%s,[1],y,=", addrbuf);
		}
		_6502_anal_update_flags (op, _6502_FLAGS_NZ);
		break;
	// STA
	case 0x85: // sta $ff
	case 0x95: // sta $ff,x
	case 0x8d: // sta $ffff
	case 0x9d: // sta $ffff,x
	case 0x99: // sta $ffff,y
	case 0x81: // sta ($ff,x)
	case 0x91: // sta ($ff),y
		op->type = R_ANAL_OP_TYPE_STORE;
		_6502_anal_esil_get_addr_pattern1 (op, data, len, addrbuf, buffsize);
		r_strbuf_setf (&op->esil, "a,%s,=[1]", addrbuf);
		break;
	// STX
	case 0x86: // stx $ff
	case 0x96: // stx $ff,y
	case 0x8e: // stx $ffff
		op->type = R_ANAL_OP_TYPE_STORE;
		_6502_anal_esil_get_addr_pattern2 (op, data, len, addrbuf, buffsize, 'y');
		r_strbuf_setf (&op->esil, "x,%s,=[1]", addrbuf);
		break;
	// STY
	case 0x84: // sty $ff
	case 0x94: // sty $ff,x
	case 0x8c: // sty $ffff
		op->type = R_ANAL_OP_TYPE_STORE;
		_6502_anal_esil_get_addr_pattern3 (op, data, len, addrbuf, buffsize, 'x');
		r_strbuf_setf (&op->esil, "y,%s,=[1]", addrbuf);
		break;
	// PHP/PHA
	case 0x08: // php
	case 0x48: // pha
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->cycles = 3;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = 1;
		_6502_anal_esil_push (op, data[0]);
		break;
	// PLP,PLA
	case 0x28: // plp
	case 0x68: // plp
		op->type = R_ANAL_OP_TYPE_POP;
		op->cycles = 4;
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -1;
		_6502_anal_esil_pop (op, data[0]);
		break;
	// TAX,TYA,...
	case 0xaa: // tax
	case 0x8a: // txa
	case 0xa8: // tay
	case 0x98: // tya
		op->type = R_ANAL_OP_TYPE_MOV;
		op->cycles = 2;
		_6502_anal_esil_mov (op, data[0]);
		break;
	case 0x9a: // txs
		op->type = R_ANAL_OP_TYPE_MOV;
		op->cycles = 2;
		op->stackop = R_ANAL_STACK_SET;
		// FIXME: should I get register X a place it here?
		// op->stackptr = get_register_x();
		_6502_anal_esil_mov (op, data[0]);
		break;
	case 0xba: // tsx
		op->type = R_ANAL_OP_TYPE_MOV;
		op->cycles = 2;
		op->stackop = R_ANAL_STACK_GET;
		_6502_anal_esil_mov (op, data[0]);
		break;
	}
	memory_operand (op, insn->mode, mask);
	return true;
}

static char *regs(RArchSession *as) {
	const char *const p =
		"=PC	pc\n"
		"=SP	sp\n"
		"=SN	a\n"
		"=A0	y\n"
		"=A1	y\n"
		"gpr	a	.8	0	0\n"
		"gpr	x	.8	1	0\n"
		"gpr	y	.8	2	0\n"

		"gpr	flags	.8	3	0\n"
		"gpr	C	.1	.24	0\n"
		"gpr	Z	.1	.25	0\n"
		"gpr	I	.1	.26	0\n"
		"gpr	D	.1	.27	0\n"
		// bit 4 (.28) is NOT a real flag.
		// "gpr	B	.1	.28	0\n"
		// bit 5 (.29) is not used
		"gpr	V	.1	.30	0\n"
		"gpr	N	.1	.31	0\n"
		"gpr	sp	.8	4	0\n"
		"gpr	pc	.16	5	0\n"
		"gpr	jam	.1	.56	0\n";
	return strdup (p);
}

static bool esil_interrupt(REsil *esil, ut32 vector, void *user) {
	ut64 flags, sp, jam;
	if (!r_esil_reg_read (esil, "flags", &flags, NULL)
			|| !r_esil_reg_read (esil, "jam", &jam, NULL)) {
		return false;
	}
	if ((jam && vector != VECTOR_RESET) || (vector == VECTOR_IRQ && (flags & 4))) {
		return true;
	}
	ut8 target[2];
	if (!r_esil_mem_read (esil, vector, target, sizeof (target))
			|| !r_esil_reg_read (esil, "sp", &sp, NULL)) {
		return false;
	}
	ut8 offset = sp;
	if (vector == VECTOR_RESET) {
		offset -= 3;
		if (!r_esil_reg_write (esil, "sp", offset) || !r_esil_reg_write (esil, "jam", 0)) {
			return false;
		}
	} else {
		ut64 pc;
		if (!r_esil_reg_read (esil, "pc", &pc, NULL)) {
			return false;
		}
		// Interrupts push bit 5 set and the software break bit clear.
		const ut8 frame[] = { pc >> 8, pc, (flags & 0xcf) | 0x20 };
		size_t i;
		for (i = 0; i < sizeof (frame); i++) {
			if (!r_esil_mem_write (esil, 0x100 + offset, frame + i, 1)) {
				return false;
			}
			offset--;
			if (!r_esil_reg_write (esil, "sp", offset)) {
				return false;
			}
		}
	}
	return r_esil_reg_write (esil, "I", 1)
		&& r_esil_reg_write (esil, "pc", r_read_le16 (target));
}

static void esil_unregister(REsil *esil) {
	r_esil_del_op (esil, "BCD6502");
	r_esil_del_op (esil, "ARR6502");
	r_esil_del_op (esil, "JAM6502");
	r_esil_del_interrupt (esil, VECTOR_NMI);
	r_esil_del_interrupt (esil, VECTOR_RESET);
	r_esil_del_interrupt (esil, VECTOR_IRQ);
}

static bool esil_cb(RArchSession *as, REsil *esil, RArchEsilAction action) {
	switch (action) {
	case R_ARCH_ESIL_ACTION_INIT:
		if (r_esil_set_op (esil, "BCD6502", esil_bcd, 0, 2,
				R_ESIL_OP_TYPE_MATH | R_ESIL_OP_TYPE_REG_WRITE, "NMOS decimal ADC/SBC")
				&& r_esil_set_op (esil, "ARR6502", esil_arr, 0, 2,
					R_ESIL_OP_TYPE_MATH | R_ESIL_OP_TYPE_REG_WRITE, "6502 AND then rotate right")
				&& r_esil_set_op (esil, "JAM6502", esil_jam, 0, 0,
					R_ESIL_OP_TYPE_CONTROL_FLOW | R_ESIL_OP_TYPE_REG_WRITE, "Halt the 6502 until reset")
				&& r_esil_set_interrupt (esil, VECTOR_NMI, esil_interrupt, NULL)
				&& r_esil_set_interrupt (esil, VECTOR_RESET, esil_interrupt, NULL)
				&& r_esil_set_interrupt (esil, VECTOR_IRQ, esil_interrupt, NULL)) {
			return true;
		}
		esil_unregister (esil);
		return false;
	case R_ARCH_ESIL_ACTION_RESET:
		return esil_interrupt (esil, VECTOR_RESET, NULL);
	case R_ARCH_ESIL_ACTION_FINI:
		esil_unregister (esil);
		return true;
	default:
		return false;
	}
}

static int archinfo(RArchSession *a, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 3;
	case R_ARCH_INFO_INVOP_SIZE:
		return 1;
	case R_ARCH_INFO_CODE_ALIGN:
		return 1;
	case R_ARCH_INFO_DATA_ALIGN:
		return 1;
	case R_ARCH_INFO_ASM_RELAX:
		return R_ARCH_INFO_ASM_RELAX;
	case R_ARCH_INFO_ISVM:
		return 0;
	}
	return 0;
}

const RArchPlugin r_arch_plugin_6502 = {
	.meta = {
		.name = "6502",
		.author = "condret,riq,pancake",
		.desc = "Assembler and disassembler for the 6502 microprocessor family (NES, C64, ..)",
		.license = "LGPL-3.0-only",
	},
	.arch = "6502",
	.cpus = "6502,6510,2a03,2a07",
	.bits = R_SYS_BITS_PACK1 (8),
	.endian = R_SYS_ENDIAN_LITTLE,
	.encode = encode,
	.decode = &_6502_op,
	.regs = regs,
	.info = archinfo,
	.esilcb = esil_cb,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_6502,
	.version = R2_VERSION
};
#endif
