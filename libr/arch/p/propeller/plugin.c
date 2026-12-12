/* radare - LGPL - Copyright 2012-2023 - pancake */
/* 2014 - Fedor Sakharov <fedor.sakharov@gmail.com> */

#include <r_arch.h>

#include "./propeller_disas.h"

static bool propeller_op(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	if (!op->bytes || op->size < PROP_INSN_SIZE) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	struct propeller_cmd cmd;
	op->size = PROP_INSN_SIZE;
	if (!propeller_decode_command (op->bytes, &cmd)) {
		op->type = R_ANAL_OP_TYPE_ILL;
		return true;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		if (*cmd.prefix) {
			op->mnemonic = r_str_newf ("%s %s %s", cmd.prefix, cmd.instr, cmd.operands);
		} else if (*cmd.operands) {
			op->mnemonic = r_str_newf ("%s %s", cmd.instr, cmd.operands);
		} else {
			op->mnemonic = strdup (cmd.instr);
		}
	}
	if (cmd.condition == PROP_IF_NEVER) {
		op->type = R_ANAL_OP_TYPE_NOP;
		return true;
	}
	const bool writes = cmd.modifiers & PROP_WRITE_RESULT;
	switch (cmd.opcode) {
	case PROP_RDBYTE:
	case PROP_RDWORD:
	case PROP_RDLONG:
		op->type = writes? R_ANAL_OP_TYPE_LOAD: R_ANAL_OP_TYPE_STORE;
		break;
	case PROP_TEST:
	case PROP_TESTN:
		op->type = writes? R_ANAL_OP_TYPE_AND: R_ANAL_OP_TYPE_CMP;
		break;
	case PROP_CMPS:
	case PROP_CMPSUB:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case PROP_ADD:
	case PROP_ADDX:
	case PROP_ADDABS:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case PROP_OR:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case PROP_RCL:
	case PROP_ROL:
		op->type = R_ANAL_OP_TYPE_ROL;
		break;
	case PROP_RCR:
	case PROP_ROR:
		op->type = R_ANAL_OP_TYPE_ROR;
		break;
	case PROP_SHL:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case PROP_SHR:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case PROP_XOR:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case PROP_ABS:
	case PROP_MINS:
	case PROP_MIN:
	case PROP_MAX:
	case PROP_MAXS:
	case PROP_MOV:
	case PROP_MOVD:
	case PROP_MOVI:
	case PROP_MOVS:
	case PROP_WAITVID:
	case PROP_MUXC:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case PROP_SUB:
	case PROP_SUBX:
		op->type = writes? R_ANAL_OP_TYPE_SUB: R_ANAL_OP_TYPE_CMP;
		break;
	case PROP_NEG:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case PROP_JMP:
	case PROP_TJZ:
	case PROP_TJNZ:
	case PROP_DJNZ: {
		const bool jump = cmd.opcode == PROP_JMP;
		const bool link = jump && writes;
		const bool conditional = !jump || cmd.condition != PROP_IF_ALWAYS;
		if (cmd.modifiers & PROP_IMMEDIATE) {
			op->type = link
				? (conditional? R_ANAL_OP_TYPE_CCALL: R_ANAL_OP_TYPE_CALL)
				: (conditional? R_ANAL_OP_TYPE_CJMP: R_ANAL_OP_TYPE_JMP);
			op->jump = cmd.src * PROP_INSN_SIZE;
			if (conditional) {
				op->fail = (op->addr + PROP_INSN_SIZE) & (PROP_COG_WORD_MASK * PROP_INSN_SIZE);
			}
		} else {
			op->type = link
				? (conditional? R_ANAL_OP_TYPE_UCCALL: R_ANAL_OP_TYPE_UCALL)
				: (conditional? R_ANAL_OP_TYPE_UCJMP: R_ANAL_OP_TYPE_UJMP);
		}
		break;
	}
	default:
		op->type = R_ANAL_OP_TYPE_UNK;
		break;
	}
	return true;
}

static int propeller_info(RArchSession *as, ut32 query) {
	switch (query) {
	case R_ARCH_INFO_CODE_ALIGN:
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_MINOP_SIZE:
	case R_ARCH_INFO_MAXOP_SIZE:
		return PROP_INSN_SIZE;
	}
	return -1;
}

static bool propeller_encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	char *text = r_str_trim_dup (op->mnemonic);
	if (!text) {
		return false;
	}
	r_str_case (text, false);
	ut8 bytes[PROP_INSN_SIZE];
	const bool encoded = propeller_encode_command (text, bytes);
	free (text);
	return encoded && r_anal_op_set_bytes (op, op->addr, bytes, sizeof (bytes));
}

const RArchPlugin r_arch_plugin_propeller = {
	.meta = {
		.name = "propeller",
		.author = "Fedor Sakharov,pancake",
		.desc = "Parallax propeller multi-core processor parallel computer",
		.license = "LGPL-3.0-only",
	},
	.arch = "propeller",
	.bits = 32,
	.endian = R_SYS_ENDIAN_BIG,
	.info = propeller_info,
	.decode = propeller_op,
	.encode = propeller_encode,
};
