/* radare - LGPL - Copyright 2012-2025 pancake, Fedor Sakharov, Bhootravi */

#include <r_arch.h>
#include "./h8300_disas.h"

#define emit(frag) r_strbuf_appendf (&op->esil, frag)
#define emitf(...) r_strbuf_appendf (&op->esil, __VA_ARGS__)
//setting the appropriate flags, NOTE: semicolon included
#define setZ r_strbuf_append (&op->esil, ",$z,Z,:=") //zero flag
#define setN_B r_strbuf_append (&op->esil, ",7,$s,N,:=") //negative flag for byte op
#define setN_W r_strbuf_append (&op->esil, ",15,$s,N,:=") //negative flag for word op
#define setV_B r_strbuf_append (&op->esil, ",7,$o,V,:=") //overflow flag for byte op
#define setV_W r_strbuf_append (&op->esil, ",15,$o,V,:=") //overflow flag for word op
#define setVb_B r_strbuf_append (&op->esil, ",8,$b,7,$b,^,V,:=") //overflow flag for byte subtraction
#define setVb_W r_strbuf_append (&op->esil, ",16,$b,15,$b,^,V,:=") //overflow flag for word subtraction
#define setV0 r_strbuf_append (&op->esil, ",0,V,:=") //operations that clear the overflow flag
#define setC_B r_strbuf_append (&op->esil, ",7,$c,C,:=") //carry flag for byte op
#define setC_W r_strbuf_append (&op->esil, ",15,$c,C,:=") //carryflag for word op
#define setCb_B r_strbuf_append (&op->esil, ",8,$b,C,:=") //borrow flag for byte
#define setCb_W r_strbuf_append (&op->esil, ",16,$b,C,:=") //borrow flag for word
#define setH_B r_strbuf_append (&op->esil, ",3,$c,H,:=") //half carry(byte)-bcd
#define setH_W r_strbuf_append (&op->esil, ",11,$c,H,:=") //half carry(word)-bcd
#define setHb_B r_strbuf_append (&op->esil, ",4,$b,H,:=") //half borrow(byte)-bcd
#define setHb_W r_strbuf_append (&op->esil, ",12,$b,H,:=") //halfborrow(word)-bcd

//get reg. from opcodes
#define rs() ((buf[1] & 0x70) >> 4) //upper nibble used as source generally
#define rsB() rs (), ((buf[1] & 0x80)? 'l': 'h') //msb of nibble used for l/h
#define rd() (buf[1] & 0x07) //lower nibble used as dest generally
//a for compact instrs. (some instrs. have rd in 1st byte, others in 2nd byte)
#define rdB(a) (buf[(a)] & 0x07), ((buf[(a)] & 0x8)? 'l': 'h')
//work around for z flag
//internally r=0xff on incr. stored as 0x100, which doesn't raise the z flag
//NOTE - use the mask and setZ at last, mask will affect other flags
#define mask() r_strbuf_appendf (&op->esil, ",0xffff,r%u,&=",rd());
#define maskB(a) r_strbuf_appendf (&op->esil, ",0xff,r%u%c,&=",rdB(a));

//immediate values are always 2nd byte
#define imm buf[1]
/*
 * Reference Manual:
 *
https://www.classes.cs.uchicago.edu/archive/2006/winter/23000-1/docs/h8300.pdf
 */

static void emit_addsubx(RAnalOp *op, const ut8 *buf, bool immediate, bool subtract) {
	RStrBuf src_buf;
	const char *src = immediate
		? r_strbuf_initf (&src_buf, "0x%02x", imm)
		: r_strbuf_initf (&src_buf, "r%u%c", rsB());
	RStrBuf dst_buf;
	const char *dst = r_strbuf_initf (&dst_buf, "r%u%c", rdB(immediate? 0: 1));

	// Bit 8 of the wide result is the carry or borrow out.
	// XOR with the operands gives the carry or borrow into each bit.
	r_strbuf_appendf (&op->esil, "C,%s,+,%s,%c"
		",DUP,0x100,&,!,!,C,:="
		",DUP,%s,^,%s,^,DUP,0x10,&,!,!,H,:="
		",0x80,&,!,!,C,^,V,:="
		",0xff,&,%s,=",
		src, dst, subtract? '-': '+', src, dst, dst);
	r_strbuf_fini (&src_buf);
	r_strbuf_fini (&dst_buf);
	setN_B;
	if (subtract) {
		// SUBX only clears Z, so a sequence can test the whole result.
		r_strbuf_append (&op->esil, ",$z,Z,&,Z,:=");
	} else {
		setZ;
	}
}

static int analop_esil(RAnalOp *op, ut64 addr, const ut8 *buf) {
	int ret = -1;
	ut8 opcode = buf[0];
	if (!op) {
		return 2;
	}
	r_strbuf_init (&op->esil);
	r_strbuf_set (&op->esil, "");
	switch (opcode >> 4) {
	case H8300_CMP_4BIT:
		//acc. to manual this is how it's done, could use == in esil
		r_strbuf_appendf (&op->esil, "0x%02x,r%u%c,==", imm, rdB(0));
		//setZ
		setVb_B;
		setN_B;
		setHb_B;
		setCb_B;
		setZ;
		return 0;
	case H8300_OR_4BIT:
		r_strbuf_appendf (&op->esil, "0x%02x,r%u%c,|=", imm, rdB(0));
		//setZ
		setV0;
		setN_B;
		maskB(0);
		setZ;
		return 0;
	case H8300_XOR_4BIT:
		r_strbuf_appendf (&op->esil, "0x%02x,r%u%c,^=", imm, rdB(0));
		//setZ
		setN_B;
		setV0;
		maskB(0);
		setZ;
		return 0;
	case H8300_AND_4BIT:
		r_strbuf_appendf (&op->esil, "0x%02x,r%u%c,&=", imm, rdB(0));
		//setZ
		setN_B;
		setV0;
		maskB(0);
		setZ;
		return 0;
	case H8300_ADD_4BIT:
		r_strbuf_appendf (&op->esil, "0x%02x,r%u%c,+=", imm, rdB(0));
		//setZ
		setV_B;
		setN_B;
		setH_B;
		setC_B;
		maskB(0);
		setZ;
		return 0;
	case H8300_ADDX_4BIT:
	case H8300_SUBX_4BIT:
		emit_addsubx (op, buf, true, (opcode >> 4) == H8300_SUBX_4BIT);
		return 0;
	case H8300_MOV_4BIT_2: /*TODO*/
	case H8300_MOV_4BIT_3: /*TODO*/
	case H8300_MOV_4BIT: /*TODO*/
		return 0;
	default:
		break;
	};

	switch (opcode) {
	case H8300_NOP:
		r_strbuf_set (&op->esil, ",");
		return 0;
	case H8300_SLEEP: /* TODO */
		return 0;
	case H8300_STC:
		r_strbuf_appendf (&op->esil, "ccr,r%u%c,=", rdB(1));
		return 0;
	case H8300_LDC:
		r_strbuf_appendf (&op->esil, "r%u%c,ccr,=", rdB(1));
		return 0;
	case H8300_ORC:
		r_strbuf_appendf (&op->esil, "0x%02x,ccr,|=", imm);
		return 0;
	case H8300_XORC:
		r_strbuf_appendf (&op->esil, "0x%02x,ccr,^=", imm);
		return 0;
	case H8300_ANDC:
		r_strbuf_appendf (&op->esil, "0x%02x,ccr,&=", imm);
		return 0;
	case H8300_LDC_2:
		r_strbuf_appendf (&op->esil, "0x%02x,ccr,=", imm);
		return 0;
	case H8300_ADDB_DIRECT:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,+=", rsB(), rdB(1));
		setH_B;
		setV_B;
		setC_B ;
		setN_B;
		//setZ;
		maskB(1);
		setZ;
		return 0;
	case H8300_ADDW_DIRECT:
		r_strbuf_appendf (&op->esil, "r%u,r%u,+=", rs(), rd());
		setH_W;
		setV_W;
		setC_W;
		setN_W;
		mask();
		setZ;
		return 0;
	case H8300_INC:
		r_strbuf_appendf (&op->esil, "1,r%u%c,+=", rdB(1));
		//setZ
		setV_B;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_ADDS:
		r_strbuf_appendf (&op->esil, "%d,r%u,+=",
			((buf[1] & 0xf0) == 0x80) ? 2 : 1, rd());
		return 0;
	case H8300_MOV_1:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,=", rsB(), rdB(1));
		setV0;
		setN_B;
		setZ;
		return 0;
	case H8300_MOV_2:
		r_strbuf_appendf (&op->esil, "r%u,r%u,=", rs(), rd());
		setV0;
		setN_W;
		setZ;
		return 0;
	case H8300_ADDX:
	case H8300_SUBX:
		emit_addsubx (op, buf, false, opcode == H8300_SUBX);
		return 0;
	case H8300_DAA: /*TODO*/
		return 0;
	case H8300_SHL: /*TODO*/
		return 0;
	case H8300_SHR: /*TODO*/
		return 0;
	case H8300_ROTL: /*TODO*/
		return 0;
	case H8300_ROTR: /*TODO*/
		return 0;
	case H8300_OR:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,|=", rsB(), rdB(1));
		//setZ
		setV0;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_XOR:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,^=", rsB(), rdB(1));
		//setZ
		setV0;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_AND:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,&=", rsB(), rdB(1));
		//setZ
		setV0;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_NOT_NEG:
		if ((buf[1] & 0xf0) == 0x80) { // NEG
			r_strbuf_appendf (&op->esil, "r%u%c,0,==", rdB(1));
			setHb_B;
			setVb_B;
			setCb_B;
			setN_B;
			setZ;
			r_strbuf_appendf (&op->esil, ",r%u%c,0,-,0xff,&,r%u%c,:=", rdB(1), rdB(1));
		} else if ((buf[1] & 0xf0) == 0x00) { // NOT
			r_strbuf_appendf (&op->esil, "0xff,r%u%c,^=", rdB(1));
			setV0;
			setN_B;
			setZ;
		}
		return 0;
	case H8300_SUB_1:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,-=", rsB(), rdB(1));
		//setZ
		setHb_B;
		setVb_B;
		setCb_B;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_SUBW:
		r_strbuf_appendf (&op->esil, "r%u,r%u,-=", rs(), rd());
		setHb_W;
		setVb_W;
		setCb_W;
		setN_W;
		mask();
		setZ;
		return 0;
	case H8300_DEC:
		r_strbuf_appendf (&op->esil, "1,r%u%c,-=", rdB(1));
		//setZ
		setVb_B;
		setN_B;
		maskB(1);
		setZ;
		return 0;
	case H8300_SUBS:
		r_strbuf_appendf (&op->esil, "%d,r%u,-=",
			( (buf[1] & 0xf0) == 0x80) ? 2 : 1, rd());
		return 0;
	case H8300_CMP_1:
		r_strbuf_appendf (&op->esil, "r%u%c,r%u%c,==", rsB(), rdB(1));
		//setZ
		setHb_B;
		setVb_B;
		setCb_B;
		setN_B;
		setZ;
		return 0;
	case H8300_CMP_2:
		r_strbuf_appendf (&op->esil, "r%u,r%u,==", rs(), rd());
		//setZ
		setHb_W;
		setVb_W;
		setCb_W;
		setN_W;
		setZ;
		return 0;
	case H8300_DAS: /*TODO*/
		return 0;
	case H8300_BRA:
		r_strbuf_setf (&op->esil, "0x%04x,pc,:=", (ut16)op->jump);
		return 0;
	case H8300_BRN:
		return 0;
	case H8300_BHI:
	case H8300_BLS:
	case H8300_BCC:
	case H8300_BCS:
	case H8300_BNE:
	case H8300_BEQ:
	case H8300_BVC:
	case H8300_BVS:
	case H8300_BPL:
	case H8300_BMI:
	case H8300_BGE:
	case H8300_BLT:
	case H8300_BGT:
	case H8300_BLE: {
		static const char *const conditions[] = {
			[H8300_BHI - H8300_BRA] = "C,Z,|,!",
			[H8300_BLS - H8300_BRA] = "C,Z,|",
			[H8300_BCC - H8300_BRA] = "C,!",
			[H8300_BCS - H8300_BRA] = "C",
			[H8300_BNE - H8300_BRA] = "Z,!",
			[H8300_BEQ - H8300_BRA] = "Z",
			[H8300_BVC - H8300_BRA] = "V,!",
			[H8300_BVS - H8300_BRA] = "V",
			[H8300_BPL - H8300_BRA] = "N,!",
			[H8300_BMI - H8300_BRA] = "N",
			[H8300_BGE - H8300_BRA] = "N,V,^,!",
			[H8300_BLT - H8300_BRA] = "N,V,^",
			[H8300_BGT - H8300_BRA] = "Z,N,V,^,|,!",
			[H8300_BLE - H8300_BRA] = "Z,N,V,^,|",
		};
		r_strbuf_setf (&op->esil, "%s,?{,0x%04x,pc,:=,}", conditions[opcode - H8300_BRA], (ut16)op->jump);
		return 0;
	}
	case H8300_MULXU:
		//Refer to pg. 100 of the manual linked at the beginning
		r_strbuf_appendf (&op->esil, "r%u%c,r%ul,*,r%u,=",
				rsB(), rd(), rd());
		return 0;
	case H8300_DIVXU: /*TODO*/ return 0;
	case H8300_RTS:
		r_strbuf_set (&op->esil, "1,r7,+,[1],8,r7,[1],<<,|,2,r7,+=,pc,:=");
		return 0;
	case H8300_RTE:
		return 0;
	case H8300_BSR:
	case H8300_JMP_1:
	case H8300_JMP_2:
	case H8300_JMP_3:
	case H8300_JSR_1:
	case H8300_JSR_2:
	case H8300_JSR_3:
		if (op->jump != UT64_MAX) {
			r_strbuf_setf (&op->esil, "0x%04x", (ut16)op->jump);
		} else if (opcode == H8300_JMP_1 || opcode == H8300_JSR_1) {
			r_strbuf_setf (&op->esil, "0xffff,r%u,&", rs ());
		} else {
			r_strbuf_setf (&op->esil, "0x%02x,[1],8,0x%02x,[1],<<,|", buf[1] + 1, buf[1]);
		}
		if (op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_UCALL) {
			const ut16 next = addr + op->size;
			r_strbuf_appendf (&op->esil, ",2,r7,-=,0x%02x,r7,=[1],0x%02x,1,r7,+,=[1]", next >> 8, next & 0xff);
		}
		r_strbuf_append (&op->esil, ",pc,:=");
		return 0;
	case H8300_BSET_1: /*TODO*/
		//set rs&0x7th bit of rd. expr.- rd|= 1<<(rs&0x07)
		r_strbuf_appendf (&op->esil, "0x7,r%u%c,&,1,<<,r%u%c,|=", rsB(), rdB(1));
		return 0;
	case H8300_BNOT_1: /*TODO*/
		//invert rs&0x7th bit of rd. expr.- rd^= 1<<(rs&0x07)
		r_strbuf_appendf (&op->esil,"0x07,r%u%c,&,1,<<,r%u%c,^=", rsB(), rdB(1));
		return 0;
	case H8300_BCLR_R2R8: /*TODO*/
		//clear rs&0x7th bit of rd. expr.- rd&= !(1<<(rs&0x07))
		r_strbuf_appendf (&op->esil, "0x7,r%u%c,&,1,<<,!,r%u%c,&=", rsB(), rdB(1));
		return 0;
	case H8300_BTST_R2R8: /*TODO*/
		//¬ (<Bit No.> of <EAd>) → Z, extract bit value and shift it back
		r_strbuf_appendf (&op->esil, "0x7,r%u%c,&,0x7,r%u%c,&,1,<<,r%u%c,&,>>,!,Z,=",
				rsB(), rsB(), rdB(1));
		return 0;
	case H8300_BST_BIST: /*TODO*/
		if (!(buf[1] & 0x80)) { //BST
			r_strbuf_appendf (&op->esil,"%d,C,<<,r%u%c,|=",rs(),rdB(1));
		} else { //BIST
			r_strbuf_appendf (&op->esil, "%d,C,!,<<,r%u%c,|=", rs (), rdB (1));
		}
		return 0;
	case H8300_MOV_R82IND16: /*TODO*/ return 0;
	case H8300_MOV_IND162R16: /*TODO*/ return 0;
	case H8300_MOV_R82ABS16: /*TODO*/ return 0;
	case H8300_MOV_ABS162R16: /*TODO*/ return 0;
	case H8300_MOV_R82RDEC16: /*TODO*/ return 0;
	case H8300_MOV_INDINC162R16: /*TODO*/ return 0;
	case H8300_MOV_R82DISPR16: /*TODO*/ return 0;
	case H8300_MOV_DISP162R16: /*TODO*/
		return 0;
	case H8300_BSET_2: /*TODO*/
		//set imm bit of rd. expr.- rd|= (1<<imm)
		r_strbuf_appendf (&op->esil, "%d,1,<<,r%u%c,|=", rs(), rdB(1));
		return 0;
	case H8300_BNOT_2: /*TODO*/
		//inv. imm bit of rd. expr.- rd^= (1<<imm)
		r_strbuf_appendf (&op->esil,"%d,1,<<,r%u%c,^=",rs(),rdB(1));
		return 0;
	case H8300_BCLR_IMM2R8:
		//clear imm bit of rd. expr.- rd&= !(1<<imm)
		r_strbuf_appendf (&op->esil, "%d,1,<<,!,r%u%c,&=", rs(), rdB(1));
		return 0;
	case H8300_BTST: /*TODO*/
		//see BTST above
		r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,!,Z,=",
				rs(), rs(), rdB(1));
		return 0;
	case H8300_BOR_BIOR: /*TODO*/
		if (!(buf[1] & 0x80)) { //BOR
			//C|=(rd&(1<<imm))>>imm
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,C,|=",
					rs(), rs(), rdB(1));
		} else { //BIOR
			//C|=!(rd&(1<<imm))>>imm
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,!,C,|=",
				rs (), rs (), rdB (1));
		}
		return 0;
	case H8300_BXOR_BIXOR: /*TODO*/
		if (!(buf[1] & 0x80)) { //BXOR
			//C^=(rd&(1<<imm))>>imm
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,C,^=",
					rs(), rs(), rdB(1));
		} else { //BIXOR
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,!,C,^=",
				rs (), rs (), rdB (1));
		}
		return 0;
	case H8300_BAND_BIAND:
		/*TODO check functionality*/
		//C&=(rd&(1<<imm))>>imm
		if (!(buf[1] & 0x80)) { //BAND
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,C,&=",
					rs(), rs(), rdB(1));
		} else { //BIAND
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,!,C,&=",
				rs (), rs (), rdB (1));
		}
		return 0;
	case H8300_BILD_IMM2R8:
		/*TODO*/
		if (!(buf[1] & 0x80)) { //BLD
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,C,=",
					rs(), rs(), rdB(1));
		} else { //BILD
			r_strbuf_appendf (&op->esil, "%d,%d,1,<<,r%u%c,&,>>,!,C,=",
				rs (), rs (), rdB (1));
		}
		return 0;
	case H8300_MOV_IMM162R16: /*TODO*/ return 0;
	case H8300_EEPMOV: /*TODO*/ return 0;
	case H8300_BIAND_IMM2IND16: /*TODO*/ return 0;
	case H8300_BCLR_R2IND16: /*TODO*/ return 0;
	case H8300_BIAND_IMM2ABS8: /*TODO*/ return 0;
	case H8300_BCLR_R2ABS8: /*TODO*/ return 0;
	default:
		break;
	};

	return ret;
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	const int len = op->size;
	if (!buf || len < 2) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	ut8 padded[4] = {0};
	if (len < sizeof (padded)) {
		memcpy (padded, buf, len);
	}
	struct h8300_cmd cmd;
	const int size = h8300_decode_command (len < sizeof (padded)? padded: buf, &cmd, addr);
	if (size <= 0 || size > len) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	op->size = size;
	const ut8 opcode = buf[0];
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = r_str_newf ("%s %s", cmd.instr, cmd.operands);
	}

	switch (opcode >> 4) {
	case H8300_MOV_4BIT_2:
	case H8300_MOV_4BIT_3:
	case H8300_MOV_4BIT:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case H8300_CMP_4BIT:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case H8300_XOR_4BIT:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case H8300_AND_4BIT:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case H8300_ADD_4BIT:
	case H8300_ADDX_4BIT:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case H8300_SUBX_4BIT:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	default:
		op->type = R_ANAL_OP_TYPE_UNK;
		break;
	};

	if (op->type != R_ANAL_OP_TYPE_UNK) {
		if (mask & R_ARCH_OP_MASK_ESIL) {
			analop_esil (op, addr, buf);
		}
		return true;
	}
	switch (opcode) {
	case H8300_MOV_R82IND16:
	case H8300_MOV_IND162R16:
	case H8300_MOV_R82ABS16:
	case H8300_MOV_ABS162R16:
	case H8300_MOV_R82RDEC16:
	case H8300_MOV_INDINC162R16:
	case H8300_MOV_R82DISPR16:
	case H8300_MOV_DISP162R16:
	case H8300_MOV_IMM162R16:
	case H8300_MOV_1:
	case H8300_MOV_2:
	case H8300_EEPMOV:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case H8300_RTS:
	case H8300_RTE:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case H8300_CMP_1:
	case H8300_CMP_2:
	case H8300_BTST_R2R8:
	case H8300_BTST:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case H8300_SHL:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case H8300_SHR:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case H8300_XOR:
	case H8300_XORC:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case H8300_MULXU:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case H8300_ANDC:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case H8300_ADDB_DIRECT:
	case H8300_ADDW_DIRECT:
	case H8300_ADDS:
	case H8300_ADDX:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case H8300_SUB_1:
	case H8300_SUBW:
	case H8300_SUBS:
	case H8300_SUBX:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case H8300_NOP:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case H8300_BSR:
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = (ut16)(addr + size + (st8)buf[1]);
		break;
	case H8300_JSR_2:
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = r_read_be16 (buf + 2);
		break;
	case H8300_JSR_1:
	case H8300_JSR_3:
		op->type = R_ANAL_OP_TYPE_UCALL;
		break;
	case H8300_JMP_2:
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = r_read_be16 (buf + 2);
		break;
	case H8300_JMP_1:
	case H8300_JMP_3:
		op->type = R_ANAL_OP_TYPE_UJMP;
		break;
	case H8300_BRA:
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = (ut16)(addr + 2 + (st8)buf[1]);
		break;
	case H8300_BRN:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case H8300_BHI:
	case H8300_BLS:
	case H8300_BCC:
	case H8300_BCS:
	case H8300_BNE:
	case H8300_BEQ:
	case H8300_BVC:
	case H8300_BVS:
	case H8300_BPL:
	case H8300_BMI:
	case H8300_BGE:
	case H8300_BLT:
	case H8300_BGT:
	case H8300_BLE:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = (ut16)(addr + 2 + (st8)buf[1]);
		op->fail = (ut16)(addr + 2);
		break;
	default:
		op->type = R_ANAL_OP_TYPE_UNK;
		break;
	};
	if (mask & R_ARCH_OP_MASK_ESIL) {
		analop_esil (op, addr, buf);
	}
	return true;
}

static char* regs(RArchSession *as) {
	const char * const p =
		"=PC	pc\n"
		"=SP	r7\n"
		"=A0	r0\n"
		"gpr	r0	.16	0	0\n"
		"gpr	r0h	.8	0	0\n"
		"gpr	r0l	.8	1	0\n"
		"gpr	r1	.16	2	0\n"
		"gpr	r1h	.8	2	0\n"
		"gpr	r1l	.8	3	0\n"
		"gpr	r2	.16	4	0\n"
		"gpr	r2h	.8	4	0\n"
		"gpr	r2l	.8	5	0\n"
		"gpr	r3	.16	6	0\n"
		"gpr	r3h	.8	6	0\n"
		"gpr	r3l	.8	7	0\n"
		"gpr	r4	.16	8	0\n"
		"gpr	r4h	.8	8	0\n"
		"gpr	r4l	.8	9	0\n"
		"gpr	r5	.16	10	0\n"
		"gpr	r5h	.8	10	0\n"
		"gpr	r5l	.8	11	0\n"
		"gpr	r6	.16	12	0\n"
		"gpr	r6h	.8	12	0\n"
		"gpr	r6l	.8	13	0\n"
		"gpr	r7	.16	14	0\n"
		"gpr	r7h	.8	14	0\n"
		"gpr	r7l	.8	15	0\n"
		"gpr	pc	.16	16	0\n"
		"gpr	ccr	.8	18	0\n"
		"gpr	I	.1	.151	0\n"
		"gpr	U1	.1	.150	0\n"
		"gpr	H	.1	.149	0\n"
		"gpr	U2	.1	.148	0\n"
		"gpr	N	.1	.147	0\n"
		"gpr	Z	.1	.146	0\n"
		"gpr	V	.1	.145	0\n"
		"gpr	C	.1	.144	0\n";
	return strdup (p);
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_CODE_ALIGN:
	case R_ARCH_INFO_DATA_ALIGN:
		return 2;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 4;
	case R_ARCH_INFO_INVOP_SIZE:
		return 2;
	case R_ARCH_INFO_MINOP_SIZE:
		return 2;
	}
	return 2;
}

static bool encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	char *text = r_str_trim_dup (op->mnemonic);
	if (!text) {
		return false;
	}
	r_str_case (text, false);
	ut8 bytes[2];
	const bool encoded = h8300_encode_branch (text, bytes, op->addr);
	free (text);
	return encoded && r_anal_op_set_bytes (op, op->addr, bytes, sizeof (bytes));
}

const RArchPlugin r_arch_plugin_h8300 = {
	.meta = {
		.name = "h8300",
		.author = "pancake,Fedor Sakharov,Bhootravi",
		.desc = "H8300 High Speed 8/16-bit",
		.license = "LGPL-3.0-only",
	},
	.arch = "h8300",
	.bits = R_SYS_BITS_PACK2 (8, 16),
	.endian = R_SYS_ENDIAN_BIG,
	.decode = decode,
	.encode = encode,
	.regs = regs,
	.info = archinfo,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_h8300,
	.version = R2_VERSION
};
#endif
