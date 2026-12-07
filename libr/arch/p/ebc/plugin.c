/* radare - LGPL - Copyright 2012-2021 - pancake, fedor.sakharov */

#include <r_arch.h>
#include "./ebc_disas.h"

static void ebc_anal_branch(RAnalOp *op, ut8 opcode, int bits) {
	const ut8 *buf = op->bytes;
	const bool call = opcode == EBC_CALL;
	const bool short_jump = opcode == EBC_JMP8;
	const bool conditional = !call && TEST_BIT (buf[short_jump? 0: 1], 7);
	const bool wide = op->size == 10;
	const ut64 next = op->addr + op->size;
	ut64 target = UT64_MAX;
	if (short_jump) {
		target = next + (st8)buf[1] * 2;
	} else if (wide || !(buf[1] & (EBC_OPERAND1_MASK | EBC_OPERAND1_INDIRECT))) {
		ut64 value = 0;
		if (wide) {
			value = r_read_le64 (buf + 2);
		} else if (op->size == 6) {
			value = (st32)r_read_le32 (buf + 2);
		}
		const bool relative = !(wide && call) && TEST_BIT (buf[1], 4);
		target = relative? next + value: value;
	}
	if (target == UT64_MAX) {
		op->type = call? R_ANAL_OP_TYPE_UCALL: conditional? R_ANAL_OP_TYPE_UCJMP: R_ANAL_OP_TYPE_UJMP;
		return;
	}
	op->jump = bits == 32? (ut32)target: target;
	if (conditional) {
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->fail = bits == 32? (ut32)next: next;
	} else {
		op->type = call? R_ANAL_OP_TYPE_CALL: R_ANAL_OP_TYPE_JMP;
	}
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const ut8 *buf = op->bytes;
	ebc_command_t cmd;
	const int size = ebc_decode_command (buf, op->size, &cmd);
	if (size < 0) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	op->size = size;
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = cmd.operands[0]
			? r_str_newf ("%s %s", cmd.instr, cmd.operands)
			: strdup (cmd.instr);
	}

	const ut8 opcode = buf[0] & EBC_OPCODE_MASK;
	switch (opcode) {
	case EBC_JMP8:
	case EBC_JMP:
	case EBC_CALL:
		ebc_anal_branch (op, opcode, as->config->bits);
		break;
	case EBC_MOVBW:
	case EBC_MOVWW:
	case EBC_MOVDW:
	case EBC_MOVQW:
	case EBC_MOVBD:
	case EBC_MOVWD:
	case EBC_MOVDD:
	case EBC_MOVQD:
	case EBC_MOVSNW:
	case EBC_MOVSND:
	case EBC_MOVQQ:
	case EBC_MOVNW:
	case EBC_MOVND:
	case EBC_MOVI:
	case EBC_MOVIN:
	case EBC_MOVREL:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case EBC_RET:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case EBC_CMPEQ:
	case EBC_CMPLTE:
	case EBC_CMPGTE:
	case EBC_CMPULTE:
	case EBC_CMPUGTE:
	case EBC_CMPIEQ:
	case EBC_CMPILTE:
	case EBC_CMPIGTE:
	case EBC_CMPIULTE:
	case EBC_CMPIUGTE:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case EBC_SHR:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case EBC_SHL:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case EBC_OR:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case EBC_XOR:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case EBC_MUL:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case EBC_PUSH:
		op->type = R_ANAL_OP_TYPE_PUSH;
		break;
	case EBC_POP:
		op->type = R_ANAL_OP_TYPE_POP;
		break;
	case EBC_AND:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case EBC_ADD:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case EBC_SUB:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case EBC_NEG:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case EBC_BREAK:
		op->type = R_ANAL_OP_TYPE_SWI;
		break;
	default:
		op->type = R_ANAL_OP_TYPE_UNK;
		break;
	}
	return true;
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return EBC_MAX_INSN_SIZE;
	case R_ARCH_INFO_CODE_ALIGN:
	case R_ARCH_INFO_MINOP_SIZE:
	case R_ARCH_INFO_INVOP_SIZE:
		return 2;
	}
	return 1;
}

const RArchPlugin r_arch_plugin_ebc = {
	.meta = {
		.name = "ebc",
		.desc = "EFI Bytecode Virtual Machine",
		.license = "LGPL-3.0-only",
		.author = "Fedor Sakharov",
	},
	.info = archinfo,
	.arch = "ebc",
	.bits = R_SYS_BITS_PACK2 (32, 64),
	.decode = &decode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_ebc,
	.version = R2_VERSION
};
#endif
