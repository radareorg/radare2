/* radare - GPL - Copyright 2016-2026 - pancake */

#define R_LOG_ORIGIN "arch.stm8"

#include <r_arch.h>
#include "gmtdisas/asm.c"

#define STM8_MNEMONIC(a, b, c, d) ((a) | ((b) << 8) | ((c) << 16) | ((d) << 24))
enum {
	STM8_LD = STM8_MNEMONIC ('l', 'd', 0, 0),
	STM8_ADD = STM8_MNEMONIC ('a', 'd', 'd', 0),
	STM8_ADC = STM8_MNEMONIC ('a', 'd', 'c', 0),
	STM8_SUB = STM8_MNEMONIC ('s', 'u', 'b', 0),
	STM8_SBC = STM8_MNEMONIC ('s', 'b', 'c', 0),
	STM8_CP = STM8_MNEMONIC ('c', 'p', 0, 0),
	STM8_BCP = STM8_MNEMONIC ('b', 'c', 'p', 0),
	STM8_AND = STM8_MNEMONIC ('a', 'n', 'd', 0),
	STM8_OR = STM8_MNEMONIC ('o', 'r', 0, 0),
	STM8_XOR = STM8_MNEMONIC ('x', 'o', 'r', 0),
	STM8_INC = STM8_MNEMONIC ('i', 'n', 'c', 0),
	STM8_DEC = STM8_MNEMONIC ('d', 'e', 'c', 0),
	STM8_NEG = STM8_MNEMONIC ('n', 'e', 'g', 0),
	STM8_TNZ = STM8_MNEMONIC ('t', 'n', 'z', 0),
	STM8_CLR = STM8_MNEMONIC ('c', 'l', 'r', 0),
	STM8_CPW = STM8_MNEMONIC ('c', 'p', 'w', 0),
	STM8_TNZW = STM8_MNEMONIC ('t', 'n', 'z', 'w'),
	STM8_MOV = STM8_MNEMONIC ('m', 'o', 'v', 0),
};
#undef STM8_MNEMONIC

static bool stm8_esil_address(RStrBuf *sb, ut32 mode, const ut8 *args) {
	if (mode >= R_ARRAY_SIZE (stm8_memory_operands)) {
		return false;
	}
	const Stm8MemoryOperand *mem = &stm8_memory_operands[mode];
	const char *index = mem->index;
	if (!mem->width) {
		return index && r_strbuf_append (sb, index);
	}
	const unsigned addr = stm8_operand_value (args + mem->offset, mem->width);
	if (mem->indirect) {
		r_strbuf_appendf (sb, "8,0x%x,[1],<<,0x%x,[1],|", addr, addr + 1);
	} else {
		r_strbuf_appendf (sb, "0x%x", addr);
	}
	if (index) {
		r_strbuf_appendf (sb, ",%s,+", index);
	}
	return true;
}

static bool stm8_esil_read_byte(RStrBuf *sb, ut32 mode, const ut8 *args) {
	if (mode == STM8_REG_A) {
		return r_strbuf_append (sb, "a");
	}
	if (mode == STM8_IMM_BYTE_2) {
		return r_strbuf_appendf (sb, "0x%x", args[0]);
	}
	return stm8_esil_address (sb, mode, args) && r_strbuf_append (sb, ",[1]");
}

static void stm8_alu_esil(RStrBuf *sb, const instruction *ins, const ut8 *args, ut32 mnemonic) {
	const bool write = mnemonic != STM8_CP && mnemonic != STM8_BCP && mnemonic != STM8_TNZ;
	const bool store = write && ins->des != STM8_REG_A;
	unsigned flags = 6;
	switch (mnemonic) {
	case STM8_LD:
		if (store && !stm8_esil_address (sb, ins->des, args)) {
			return;
		}
		if (store) {
			r_strbuf_append (sb, ",");
		}
		if (!stm8_esil_read_byte (sb, ins->src, args)) {
			r_strbuf_set (sb, "");
			return;
		}
		r_strbuf_append (sb, ",0");
		break;
	case STM8_AND:
	case STM8_BCP:
	case STM8_OR:
	case STM8_XOR:
		if (!stm8_esil_read_byte (sb, ins->src, args)) {
			return;
		}
		r_strbuf_appendf (sb, ",a,%c,0", mnemonic == STM8_OR? '|': mnemonic == STM8_XOR? '^': '&');
		break;
	case STM8_ADD:
	case STM8_ADC:
	case STM8_SUB:
	case STM8_SBC:
	case STM8_CP: {
		if (!stm8_esil_read_byte (sb, ins->src, args)) {
			return;
		}
		const bool add = mnemonic == STM8_ADD || mnemonic == STM8_ADC;
		flags |= add? 0x91: 0x81;
		// A xor operand xor result gives the carry or borrow into each bit.
		r_strbuf_append (sb, ",DUP,a,^,SWAP");
		if (mnemonic == STM8_ADC || mnemonic == STM8_SBC) {
			r_strbuf_append (sb, ",1,cc,&,+");
		}
		r_strbuf_appendf (sb, ",a,%c,DUP,ROT,^,0x%x,&", add? '+': '-', add? 0x90: 0x80);
		// XOR the carry out of bit 7 into V, then put that carry in C.
		r_strbuf_append (sb, ",SWAP,DUP,1,SWAP,>>,0x80,&,ROT,^,SWAP,DUP,8,SWAP,>>,1,&,ROT,|");
		break;
	}
	case STM8_INC:
	case STM8_DEC:
	case STM8_NEG:
	case STM8_TNZ:
	case STM8_CLR:
		if (store) {
			if (!stm8_esil_address (sb, ins->des, args)) {
				return;
			}
			r_strbuf_append (sb, mnemonic == STM8_CLR? ",0": ",DUP,[1]");
		} else if (mnemonic == STM8_CLR) {
			r_strbuf_append (sb, "0");
		} else if (!stm8_esil_read_byte (sb, ins->des, args)) {
			return;
		}
		if (mnemonic == STM8_INC || mnemonic == STM8_DEC) {
			flags |= 0x80;
			const bool inc = mnemonic == STM8_INC;
			r_strbuf_appendf (sb, ",1,SWAP,%c,DUP,0xff,&,0x%x,^,!,7,SWAP,<<", inc? '+': '-', inc? 0x80: 0x7f);
		} else if (mnemonic == STM8_NEG) {
			flags |= 0x81;
			r_strbuf_append (sb, ",0,-,DUP,!,!,SWAP,DUP,0xff,&,0x80,^,!,7,SWAP,<<,ROT,|");
		} else {
			r_strbuf_append (sb, ",0");
		}
		break;
	default:
		return;
	}
	// The stack holds the result and the extra flags. Merge N and Z into CC.
	r_strbuf_appendf (sb, ",SWAP,0xff,&,DUP,!,1,SWAP,<<,SWAP,DUP,5,SWAP,>>,4,&,ROT,|,ROT,|,0x%x,cc,&,|,cc,:=", 0xff ^ flags);
	r_strbuf_append (sb, store? ",SWAP,=[1]": write? ",a,=": ",POP");
}

#define STM8_POP_HI "1,sp,+,0xffff,&,[1]"
#define STM8_POP_WORD "8," STM8_POP_HI ",<<,2,sp,+,0xffff,&,[1],|"
#define STM8_PUSH_HIGH "1,sp,-,0xffff,&,=[1]"

static void stm8_esil(RAnalOp *op, const instruction *ins, const ut8 *args, ut16 opcode, ut32 mnemonic) {
	static const char *const conds[] = {
		"3,cc,&,!", "3,cc,&", "1,cc,&,!", "1,cc,&", "2,cc,&,!", "2,cc,&",
		"0x80,cc,&,!", "0x80,cc,&", "4,cc,&,!", "4,cc,&",
		"5,cc,>>,cc,^,4,&,2,cc,&,|,!", "5,cc,>>,cc,^,4,&,2,cc,&,|",
		"5,cc,>>,cc,^,4,&,!", "5,cc,>>,cc,^,4,&",
	};
	RStrBuf *sb = &op->esil;
	if (opcode >= 0x22 && opcode <= 0x2f) {
		r_strbuf_setf (sb, "%s,?{,0x%" PFMT64x ",pc,:=,}", conds[opcode - 0x22], op->jump);
		return;
	}
	switch (opcode) {
	case 0x9028: // jrnh
	case 0x9029: // jrh
		r_strbuf_setf (sb, "0x10,cc,&,%s?{,0x%" PFMT64x ",pc,:=,}", opcode == 0x9028? "!,": "", op->jump);
		break;
	case 0x20: // jra
	case 0xcc: // jp longmem
		r_strbuf_setf (sb, "0x%" PFMT64x ",pc,:=", op->jump);
		break;
	case 0xad: // callr
	case 0xcd: // call longmem
		r_strbuf_setf (sb, "pc,sp,=[1],8,pc,>>," STM8_PUSH_HIGH ",2,sp,-,sp,:=,0x%" PFMT64x ",pc,:=", op->jump);
		break;
	case 0x81: // ret
		r_strbuf_set (sb, STM8_POP_WORD ",0xff0000,pc,&,|,pc,:=,2,sp,+,sp,:=");
		break;
	case 0x88: // push
	case 0x8a:
		r_strbuf_setf (sb, "%s,sp,=[1],1,sp,-,sp,:=", opcode == 0x88? "a": "cc");
		break;
	case 0x84: // pop
	case 0x86:
		r_strbuf_setf (sb, "1,sp,+,sp,:=,sp,[1],%s,=", opcode == 0x84? "a": "cc");
		break;
	case 0x89: // pushw
	case 0x9089: {
		const char reg = opcode == 0x89? 'x': 'y';
		r_strbuf_setf (sb, "%cl,sp,=[1],%ch," STM8_PUSH_HIGH ",2,sp,-,sp,:=", reg, reg);
		break;
	}
	case 0x85: // popw
	case 0x9085:
		r_strbuf_setf (sb, STM8_POP_WORD ",%c,=,2,sp,+,sp,:=", opcode == 0x85? 'x': 'y');
		break;
	case 0x42:
	case 0x9042: {
		const char reg = opcode == 0x42? 'x': 'y';
		r_strbuf_setf (sb, "a,0xff,%c,&,*,%c,=,0xee,cc,&,cc,:=", reg, reg);
		break;
	}
	case 0x80:
		r_strbuf_set (sb, STM8_POP_HI ",cc,:=,2,sp,+,0xffff,&,[1],a,="
			",8,3,sp,+,0xffff,&,[1],<<,4,sp,+,0xffff,&,[1],|,x,="
			",8,5,sp,+,0xffff,&,[1],<<,6,sp,+,0xffff,&,[1],|,y,="
			",16,7,sp,+,0xffff,&,[1],<<,8,8,sp,+,0xffff,&,[1],<<,|,9,sp,+,0xffff,&,[1],|,pc,:=,9,sp,+,sp,=");
		break;
	case 0x9b:
		r_strbuf_set (sb, "0x28,cc,|,cc,:=");
		break;
	case 0x9a:
		r_strbuf_set (sb, "0xf7,cc,&,0x20,|,cc,:=");
		break;
	default:
		r_strbuf_set (sb, "");
		stm8_alu_esil (sb, ins, args, mnemonic);
		break;
	}
}

#undef STM8_POP_HI
#undef STM8_POP_WORD
#undef STM8_PUSH_HIGH

static bool stm8_op(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const ut8 *args = op->bytes;
	ut16 opcode;
	const instruction *ins = stm8_instruction (&args, op->size, &opcode);
	if (!ins) {
		op->type = R_ANAL_OP_TYPE_ILL;
		op->size = 0;
		return false;
	}
	const int len = ins->size;
	const ut64 next = (op->addr + len) & 0xffffff;
	Stm8References refs = { UT64_MAX, UT64_MAX, UT64_MAX };
	const ut32 mnemonic = r_read_le32 (ins->text);
	op->type = ins->type? ins->type: R_ANAL_OP_TYPE_ILL;
	op->mnemonic = stm8_disasm (ins, args, opcode, next, &refs);
	if (refs.val && refs.val != UT64_MAX && refs.val != op->jump) {
		op->val = refs.val;
	}
	if (refs.ptr != UT64_MAX) {
		op->ptr = refs.ptr;
		if (op->type == R_ANAL_OP_TYPE_LOAD || op->type == R_ANAL_OP_TYPE_CJMP
				|| mnemonic == STM8_CP || mnemonic == STM8_CPW || mnemonic == STM8_TNZ || mnemonic == STM8_TNZW || mnemonic == STM8_BCP) {
			op->direction = R_ANAL_OP_DIR_READ;
		} else if (op->type == R_ANAL_OP_TYPE_STORE || mnemonic == STM8_CLR || mnemonic == STM8_MOV) {
			op->direction = R_ANAL_OP_DIR_WRITE;
		} else {
			op->direction = R_ANAL_OP_DIR_RW;
		}
	}
	ut64 jump = refs.jump;
	if (opcode == 0xcc || opcode == 0xcd) {
		jump |= next & 0xff0000;
	}
	if (jump != UT64_MAX && (op->type == R_ANAL_OP_TYPE_JMP || op->type == R_ANAL_OP_TYPE_CJMP || op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_SWI)) {
		op->jump = jump;
		op->fail = op->type == R_ANAL_OP_TYPE_CJMP || op->type == R_ANAL_OP_TYPE_CALL? next: UT64_MAX;
	}
	if (opcode == 0x80) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		stm8_esil (op, ins, args, opcode, mnemonic);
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
