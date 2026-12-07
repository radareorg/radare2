/* radare - MIT - Copyright 2012-2023 - pancake, murphy */

// This file is based on the Z80 analyser and modified for
// the Intel 8080 disassembler by Alexander Demin, 2012.

#include "i8080.h"
#include "optable.h"

static void format_arg(RStrBuf *sb, const struct arg_t *arg, ut8 opcode, ut16 data) {
	switch (arg->type) {
	case 1:
		r_strbuf_appendf (sb, "0x%02x", data & 0xff);
		break;
	case 2:
		r_strbuf_appendf (sb, "0x%04x", data);
		break;
	case 3:
		r_strbuf_append (sb, arg->fmt[(opcode >> arg->shift) & arg->mask]);
		break;
	}
}

bool i8080_decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const ut8 *buf = op->bytes;
	if (!buf || op->size < 1) {
		return false;
	}
	const ut8 instr = buf[0];
	const i8080_opcode_t *opcode = &i8080_opcodes[instr];
	if (opcode->size > op->size) {
		if (mask & R_ARCH_OP_MASK_DISASM) {
			free (op->mnemonic);
			op->mnemonic = strdup ("truncated");
		}
		op->size = -2;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	op->size = opcode->size;
	op->type = opcode->type;
	const ut16 data = op->size == 3? r_read_at_le16 (buf, 1): op->size == 2? buf[1]: 0;
	switch (op->type) {
	case R_ANAL_OP_TYPE_CALL:
		op->jump = (instr & 0xc7) == 0xc7? instr & 0x38: data;
		break;
	case R_ANAL_OP_TYPE_JMP:
		op->jump = data;
		break;
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_CCALL:
		op->jump = data;
		op->fail = (ut16)(op->addr + op->size);
		break;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		RStrBuf *sb = r_strbuf_new (opcode->name);
		if (opcode->arg1.type) {
			r_strbuf_append (sb, " ");
			format_arg (sb, &opcode->arg1, instr, data);
		}
		if (opcode->arg2.type) {
			r_strbuf_append (sb, ", ");
			format_arg (sb, &opcode->arg2, instr, data);
		}
		free (op->mnemonic);
		op->mnemonic = r_strbuf_drain (sb);
	}
	return true;
}
