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

static void control_esil(RAnalOp *op, ut8 instr) {
	static const char *const conditions[] = {
		"zf,!", "zf", "cf,!", "cf", "pf,!", "pf", "sf,!", "sf",
	};
	const bool conditional = op->type == R_ANAL_OP_TYPE_CJMP
		|| op->type == R_ANAL_OP_TYPE_CCALL || op->type == R_ANAL_OP_TYPE_CRET;
	if (conditional) {
		r_strbuf_setf (&op->esil, "%s,?{,", conditions[(instr >> 3) & 7]);
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_CCALL:
		// Push the high byte first so SP wraps for each byte independently.
		r_strbuf_append (&op->esil, "8,pc,>>,1,sp,-=,sp,=[1],0xff,pc,&,1,sp,-=,sp,=[1],");
		// fall through
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CJMP:
		r_strbuf_appendf (&op->esil, "0x%04"PFMT64x",pc,:=", op->jump);
		break;
	case R_ANAL_OP_TYPE_RET:
	case R_ANAL_OP_TYPE_CRET:
		r_strbuf_append (&op->esil, "sp,[1],1,sp,+=,8,sp,[1],<<,|,pc,:=,1,sp,+=");
		break;
	case R_ANAL_OP_TYPE_RJMP:
		r_strbuf_set (&op->esil, "hl,pc,:=");
		break;
	case R_ANAL_OP_TYPE_TRAP:
		r_strbuf_setf (&op->esil, "0,%d,TRAP", R_ANAL_TRAP_HALT);
		break;
	default:
		return;
	}
	if (conditional) {
		r_strbuf_append (&op->esil, ",}");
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
	case R_ANAL_OP_TYPE_RJMP:
		op->reg = "hl";
		break;
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		control_esil (op, instr);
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

static bool assemble_arg(const struct arg_t *arg, const char *text, ut8 opcode, ut16 *data) {
	if (!arg->type || !text) {
		return !arg->type && !text;
	}
	const ut8 field = (opcode >> arg->shift) & arg->mask;
	if (arg->type == 3 && arg->fmt != rst) {
		return !r_str_casecmp (text, arg->fmt[field]);
	}
	if (!isdigit ((ut8)*text)) {
		return false;
	}
	const char *error = NULL;
	const ut64 value = r_num_get_err (NULL, text, &error);
	if (error) {
		return false;
	}
	if (arg->type == 3) {
		return value == field;
	}
	if (value > (arg->type == 1? UT8_MAX: UT16_MAX)) {
		return false;
	}
	*data = value;
	return true;
}

bool i8080_encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	char *mnemonic = r_str_trim_dup (op->mnemonic);
	if (!mnemonic) {
		return false;
	}
	char *first = strpbrk (mnemonic, " \t");
	char *second = NULL;
	if (first) {
		*first++ = 0;
		second = strchr (first, ',');
		if (second) {
			*second++ = 0;
			second = r_str_trim_nc (second);
		}
		first = r_str_trim_nc (first);
	}
	bool result = false;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (i8080_opcodes); i++) {
		const i8080_opcode_t *opcode = &i8080_opcodes[i];
		if (!strcmp (opcode->name, "invalid") || r_str_casecmp (opcode->name, mnemonic)) {
			continue;
		}
		ut16 data = 0;
		if (assemble_arg (&opcode->arg1, first, i, &data) && assemble_arg (&opcode->arg2, second, i, &data)) {
			ut8 bytes[3] = { i };
			r_write_at_le16 (bytes, data, 1);
			result = r_anal_op_set_bytes (op, op->addr, bytes, opcode->size);
			break;
		}
	}
	free (mnemonic);
	return result;
}
