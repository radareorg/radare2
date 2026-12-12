/* radare2 - LGPL - Copyright 2023-2026 - pancake, hakarrr */

#include <r_anal.h>
#include "sm5xx.h"

// ESIL maps the SM500 data address space above the 11-bit program space.
#define SM500_RAM_ADDR "0x800,bl,4,bm,<<,|,+"
#define SM500_RAM_READ "0xf," SM500_RAM_ADDR ",[1],&"
#define SM500_INCB "1,bl,+=,8,bl,^,!,skip,=,"
#define SM500_DECB "1,bl,-=,0xf,bl,^,!,skip,=,"

static void sm500_esil(RAnalOp *op, ut8 opcode) {
	RStrBuf *esil = &op->esil;
	const ut64 next = sm5xx_increment_pc (op->addr, 6);
	const ut64 successor = op->size == 2? sm5xx_increment_pc (next, 6): next;
	r_strbuf_setf (esil, "0x%" PFMT64x ",pc,=,skip,?{,0,skip,=,0,lastop,=,BREAK,},", successor);

	if (opcode >= 0xc0) {
		const ut64 subroutine_target = (op->addr & ~(ut64)0xff) | ((opcode & 0x30) << 2) | (opcode & 0xf);
		// In a subroutine TRS jumps without overwriting the saved return address.
		r_strbuf_appendf (esil, "sub,?{,0x%" PFMT64x ",pc,=,}{,"
			"0x70,0xf0,lastop,&,^,!,?{,%u,0x3c0,sp,&,10,cb,<<,|,|,pc,=,}{,%u,pc,=,},"
			"0x%" PFMT64x ",sp,=,1,sub,=,},", subroutine_target, opcode & 0x3f, opcode & 0x3f, next);
	} else if (opcode >= 0x80) {
		r_strbuf_appendf (esil, "sub,?{,0x%" PFMT64x ",pc,=,}{,%u,0x3c0,sp,&,10,cb,<<,|,|,pc,=,},",
			(op->addr & ~(ut64)0x3f) | (opcode & 0x3f), opcode & 0x3f);
	} else if (opcode >= 0x70) {
		r_strbuf_appendf (esil, "%u,0x43f,sp,&,|,sp,=,", (opcode & 0xf) << 6);
	} else if ((opcode & 0xf4) == 0x14) {
		r_strbuf_appendf (esil, SM500_RAM_READ ",acc," SM500_RAM_ADDR ",=[1],acc,=,%u,bm,^=,", opcode & 3);
		r_strbuf_append (esil, (opcode & 8)? SM500_DECB: SM500_INCB);
	} else {
		switch (opcode) {
		case 0x00:
			break;
		case 0x09:
			r_strbuf_append (esil, SM500_RAM_READ ",acc,+,c,+,DUP,0xf,&,acc,=,4,SWAP,>>,DUP,c,=,skip,=,");
			break;
		case 0x0a:
			r_strbuf_append (esil, "0xf,acc,^=,");
			break;
		case 0x50:
			r_strbuf_append (esil, "alpha,skip,=,");
			break;
		case 0x51:
			r_strbuf_append (esil, "beta,skip,=,");
			break;
		case 0x52:
			r_strbuf_append (esil, "c,!,skip,=,");
			break;
		case 0x53:
			r_strbuf_append (esil, SM500_RAM_READ ",acc,^,!,skip,=,");
			break;
		case 0x54:
		case 0x55:
		case 0x56:
		case 0x57:
			r_strbuf_appendf (esil, "%u," SM500_RAM_READ ",&,!,!,skip,=,", 1U << (opcode & 3));
			break;
		case 0x58:
			r_strbuf_append (esil, "gamma,!,skip,=,0,gamma,=,");
			break;
		case 0x5a:
			r_strbuf_append (esil, "acc,!,skip,=,");
			break;
		case 0x5b:
			r_strbuf_append (esil, "acc,bl,^,!,skip,=,");
			break;
		case 0x5e:
			r_strbuf_appendf (esil, "0x%" PFMT64x ",[1],!,?{,0,%d,TRAP,}{,0,%d,TRAP,},",
				next, R_ANAL_TRAP_HALT, R_ANAL_TRAP_TODO);
			break;
		case 0x5f:
			r_strbuf_appendf (esil, "0x%" PFMT64x ",[1],DUP,0xf,&,bl,=,4,SWAP,>>,3,&,bm,=,", next);
			break;
		case 0x64:
			r_strbuf_append (esil, SM500_INCB);
			break;
		case 0x66:
		case 0x67:
			r_strbuf_appendf (esil, "%u,c,=,", opcode & 1);
			break;
		case 0x6c:
			r_strbuf_append (esil, SM500_DECB);
			break;
		case 0x6d:
			r_strbuf_append (esil, "1,cb,^=,");
			break;
		case 0x6e:
		case 0x6f:
			r_strbuf_appendf (esil, "sp,pc,=,0,sub,=,%u,skip,=,", opcode & 1);
			break;
		default:
			if (opcode >= 0x20 && opcode <= 0x2f) {
				r_strbuf_appendf (esil, "0x20,0xf0,lastop,&,^,?{,%u,acc,=,},", opcode & 0xf);
			} else if (opcode >= 0x31 && opcode <= 0x3f) {
				r_strbuf_appendf (esil, "%u,acc,+,", opcode & 0xf);
				if (opcode != 0x3a) {
					r_strbuf_append (esil, "DUP,0x10,&,!,!,skip,=,");
				}
				r_strbuf_append (esil, "0xf,&,acc,=,");
			} else {
				r_strbuf_appendf (esil, "%u,%d,TRAP,", opcode, R_ANAL_TRAP_TODO);
			}
			break;
		}
	}
	r_strbuf_appendf (esil, "%u,lastop,=", opcode);
}

static bool decode(RArchSession *a, RAnalOp *op, RArchDecodeMask mask) {
	if (!op->bytes || op->size < 1) {
		return false;
	}
	const ut8 opcode = op->bytes[0];
	RStrBuf *sb = r_strbuf_new ("");
	int type = 0;
	const int size = sm5xx_disassemble (CPU_SM500, sb, 0, op->bytes, &type);
	op->mnemonic = r_strbuf_drain (sb);
	switch (type) {
	case STEP_COND:
		op->type = R_ANAL_OP_TYPE_CJMP;
		break;
	case STEP_OVER:
		op->type = R_ANAL_OP_TYPE_UCALL;
		break;
	case STEP_OUT:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	default:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	}
	if (!opcode) {
		op->type = R_ANAL_OP_TYPE_NOP;
	} else if (opcode >= 0x80 && opcode < 0xc0) {
		op->type = R_ANAL_OP_TYPE_UJMP;
	} else if ((opcode & 0xf4) == 0x14 || (opcode >= 0x31 && opcode <= 0x3f && opcode != 0x3a)) {
		op->type = R_ANAL_OP_TYPE_CJMP;
	}
	op->size = size;
	if (mask & R_ARCH_OP_MASK_ESIL) {
		sm500_esil (op, opcode);
	}
	return true;
}

static char *regs(RArchSession *as) {
	const char *const p =
		"=PC	pc\n"
		"=SP	sp\n"
		"=A0	bl\n"
		"=A1	bm\n"
		"gpr	acc	.4	0	0\n"
		"gpr	bl	.4	1	0\n"
		"gpr	bm	.4	2	0\n"
		"gpr	bmask	.4	3	0\n"
		"gpr	w	.4	4	0\n"
		"gpr	r	.4	5	0\n"
		"gpr	lastop	.8	6	0\n"
		"gpr	c	.1	.56	0\n"
		"gpr	skip	.1	.57	0\n"
		"gpr	cb	.1	.58	0\n"
		"gpr	sub	.1	.59	0\n"
		"gpr	alpha	.1	.60	0\n"
		"gpr	beta	.1	.61	0\n"
		"gpr	gamma	.1	.62	0\n"
		"gpr	sp	.64	8	0\n"
		"gpr	pc	.64	16	0\n";
	return strdup (p);
}

static int archinfo(RArchSession *a, ut32 q) {
	if (q == R_ARCH_INFO_MAXOP_SIZE) {
		return 2;
	}
	return q == R_ARCH_INFO_WODST? 0: 1;
}

const RArchPlugin r_arch_plugin_sm5xx = {
	.meta = {
		.name = "sm5xx",
		.author = "pancake",
		.desc = "Sharp SM 5XX MCUs",
		.license = "BSD-3-Clause",
	},
	.bits = R_SYS_BITS_PACK1 (4),
	.regs = regs,
	.arch = "sm5xx",
	.cpus = "5a,500,510,511,530,590",
	.info = archinfo,
	.decode = &decode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_sm5xx,
	.version = R2_VERSION
};
#endif
