/* radare - LGPL - Copyright 2021-2023 - pancake */

#include <r_arch.h>
#include "../../include/disas-asm.h"

static int pdp11_buffer_read_memory(bfd_vma memaddr, bfd_byte *myaddr, ut32 length, struct disassemble_info *info) {
	const bfd_vma delta = memaddr - info->buffer_vma;
	if (delta > info->buffer_length || length > info->buffer_length - delta) {
		return -1;
	}
	const ut8 *bytes = info->buffer;
	memcpy (myaddr, bytes + delta, length);
	return 0;
}

static int symbol_at_address(bfd_vma addr, struct disassemble_info *info) {
	return 0;
}

static void memory_error_func(int status, bfd_vma memaddr, struct disassemble_info *info) {
	//--
}

DECLARE_GENERIC_PRINT_ADDRESS_FUNC_NOGLOBALS()
DECLARE_GENERIC_FPRINTF_FUNC_NOGLOBALS()

static void pdp11_print_address(bfd_vma address, struct disassemble_info *info) {
	generic_print_address_func ((ut16)address, info);
}

static void pdp11_analyze_control_flow(RAnalOp *op) {
	const ut16 word = r_read_le16 (op->bytes);
	const ut8 opcode = word >> 8;
	const ut16 next = (ut16)(op->addr + op->size);
	const bool call = (word & 0xfe00) == 0x0800;
	if (call || (word & 0xffc0) == 0x0040) {
		const ut8 dst = word & 0x3f;
		const ut8 mode = dst >> 3;
		if (op->size == 4 && (dst == 0x1f || dst == 0x37)) { // absolute or PC-relative
			const ut16 ext = r_read_le16 (op->bytes + 2);
			op->type = call? R_ANAL_OP_TYPE_CALL: R_ANAL_OP_TYPE_JMP;
			op->jump = dst == 0x1f? ext: (ut16)(next + ext);
		} else if (dst == 0x0f) { // (pc)
			op->type = call? R_ANAL_OP_TYPE_CALL: R_ANAL_OP_TYPE_JMP;
			op->jump = next;
		} else if (mode == 0) {
			op->type = R_ANAL_OP_TYPE_ILL;
		} else if (mode == 1) { // register deferred
			op->type = call? R_ANAL_OP_TYPE_RCALL: R_ANAL_OP_TYPE_RJMP;
		} else {
			op->type = call? R_ANAL_OP_TYPE_UCALL: R_ANAL_OP_TYPE_UJMP;
		}
	} else if ((word & 0xfff8) == 0x0080 || (word & 0xffc0) == 0x0d00 || word == 0x0002 || word == 0x0006) { // rts, mark, rti, rtt
		op->type = R_ANAL_OP_TYPE_RET;
	} else if ((word & 0xfe00) == 0x7e00) { // sob counts backward in words
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = (ut16)(next - 2 * (word & 0x3f));
		op->fail = next;
	} else if ((opcode >= 0x01 && opcode <= 0x07) || (opcode >= 0x80 && opcode <= 0x87)) {
		op->jump = (ut16)(next + 2 * (st8)(word & 0xff));
		if (opcode == 0x01) { // br
			op->type = R_ANAL_OP_TYPE_JMP;
		} else {
			op->type = R_ANAL_OP_TYPE_CJMP;
			op->fail = next;
		}
	}
}

static bool pdp11_op(RArchSession *a, RAnalOp *op, RArchDecodeMask mask) {
	if (op->size < 2 || !op->bytes) {
		op->size = -1;
		return false;
	}
	struct disassemble_info disasm_obj = {0};
	RStrBuf *sb = NULL;
	if (mask & R_ARCH_OP_MASK_DISASM) {
		sb = r_strbuf_new (NULL);
	}

	/* prepare disassembler */
	disasm_obj.buffer = op->bytes;
	disasm_obj.buffer_length = op->size;
	disasm_obj.buffer_vma = op->addr;
	disasm_obj.read_memory_func = &pdp11_buffer_read_memory;
	disasm_obj.symbol_at_address_func = &symbol_at_address;
	disasm_obj.memory_error_func = &memory_error_func;
	disasm_obj.print_address_func = &pdp11_print_address;
	disasm_obj.endian = !R_ARCH_CONFIG_IS_BIG_ENDIAN (a->config);
	disasm_obj.fprintf_func = &generic_fprintf_func;
	disasm_obj.stream = sb;
	op->size = print_insn_pdp11 ((bfd_vma)op->addr, &disasm_obj);
	if (op->size < 1) {
		r_strbuf_free (sb);
		return false;
	}
	if (sb) {
		free (op->mnemonic);
		op->mnemonic = r_strbuf_drain (sb);
		r_str_replace_ch (op->mnemonic, '\t', ' ', true);
		const char *text = op->mnemonic;
		if (strstr (text, ".word")) {
			op->type = R_ANAL_OP_TYPE_ILL;
		} else if (r_str_startswith (text, "mov")) {
			op->type = R_ANAL_OP_TYPE_MOV;
		} else if (r_str_startswith (text, "cmp")) {
			op->type = R_ANAL_OP_TYPE_CMP;
		} else if (r_str_startswith (text, "ld")) {
			op->type = R_ANAL_OP_TYPE_LOAD;
		}
	}
	pdp11_analyze_control_flow (op);
	return true;
}

static int info(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_MINOP_SIZE:
		return 2;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 6;
	case R_ARCH_INFO_INVOP_SIZE:
		return 2;
	case R_ARCH_INFO_CODE_ALIGN:
		return 1;
	case R_ARCH_INFO_DATA_ALIGN:
		return 1;
	}
	return 0;
}

static char *regs(RArchSession *as) {
	const char *const p =
		"=PC    r7\n"
		"=SP    r30\n"
		"=BP    r5\n"
		"=A0    r1\n"
		"=A1    r2\n"
		"=A2    r3\n"
		"=A3    r4\n"
		"=SN    r1\n"
		"=R0    r1\n"
		"=R1    r2\n"
		"gpr	r0	.16	0	0\n"
		"gpr	r1	.16	2	0\n"
		"gpr	r2	.16	4	0\n"
		"gpr	r3	.16	6	0\n"
		"gpr	r4	.16	8	0\n"
		"gpr	r5	.16	10	0\n"
		"gpr	r6	.16	12	0\n"
		"gpr	r7	.16	14	0\n"
		;
	return strdup (p);
}

const RArchPlugin r_arch_plugin_pdp11 = {
	.meta = {
		.name = "pdp11",
		.author = "pancake",
		.license = "GPL-3.0-only",
		.desc = "DEC PDP-11 16 bit micro-computer",
	},
	.arch = "pdp11",
	.bits = R_SYS_BITS_PACK1 (16),
	.endian = R_SYS_ENDIAN_LITTLE,
	.info = info,
	.regs = regs,
	.decode = &pdp11_op
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_pdp11,
	.version = R2_VERSION
};
#endif
