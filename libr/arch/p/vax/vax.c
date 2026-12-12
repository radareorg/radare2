/* radare - GPL - Copyright 2015-2026 - pancake, condret, hakarrr */

#include <r_arch.h>
#include "../../include/disas-asm.h"
#include "vax.h"

// XXX: this is just a PoC
// XXX: do not hardcode size/type here, use proper decoding table
// http://hotkosc.ru:8080/method-vax.doc

static int vax_buffer_read_memory(bfd_vma memaddr, bfd_byte *myaddr, ut32 length, struct disassemble_info *info) {
	const bfd_vma offset = memaddr - info->buffer_vma;
	if (offset > info->buffer_length || length > info->buffer_length - offset) {
		return -1;
	}
	memcpy (myaddr, info->buffer + offset, length);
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

static ut64 address_target(const ut8 *operand, int size, ut64 next) {
	switch (*operand) {
	case 0x9f:
		return size == 5? r_read_le32 (operand + 1): UT64_MAX;
	case 0xaf:
		return size == 2? next + (st8)operand[1]: UT64_MAX;
	case 0xcf:
		return size == 3? next + (st16)r_read_le16 (operand + 1): UT64_MAX;
	case 0xef:
		return size == 5? next + (st32)r_read_le32 (operand + 1): UT64_MAX;
	}
	return UT64_MAX;
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const int len = op->size;
	const ut8 *buf = op->bytes;
	const ut64 addr = op->addr;
	if (!buf || len < 1) {
		return false;
	}
	RStrBuf *sb = (mask & R_ARCH_OP_MASK_DISASM)? r_strbuf_new (NULL): NULL;
	int last_operand = 0;
	struct disassemble_info disasm_obj = {
		.application_data = &last_operand,
		.buffer = (ut8 *)buf,
		.buffer_length = R_MIN (len, VAX_MAX_INSN_SIZE),
		.buffer_vma = addr,
		.read_memory_func = vax_buffer_read_memory,
		.symbol_at_address_func = symbol_at_address,
		.memory_error_func = memory_error_func,
		.print_address_func = generic_print_address_func,
		.endian = BFD_ENDIAN_LITTLE,
		.fprintf_func = generic_fprintf_func,
		.stream = sb,
	};
	op->size = print_insn_vax ((bfd_vma)addr, &disasm_obj);
	if (sb) {
		op->mnemonic = r_strbuf_drain (sb);
	}
	if (op->size < 1 || op->size > len) {
		return false;
	}

	const ut64 next = addr + op->size;
	const bool relative = disasm_obj.insn_type == dis_condbranch;
	op->type = relative? R_ANAL_OP_TYPE_CJMP: R_ANAL_OP_TYPE_UNK;
	if (relative) {
		op->jump = disasm_obj.target;
	}
	switch (buf[0]) {
	case 0x04: // ret
	case 0x05: // rsb
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case 0x2e:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case 0x78:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case 0xc0:
	case 0xc1:
	case 0xd8:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case 0xd7:
		op->type = R_ANAL_OP_TYPE_SUB; // dec
		break;
	case 0x00:
	case 0x01:
		// op->type = R_ANAL_OP_TYPE_TRAP; // HALT
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case 0xac:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case 0x10: // bsbb
	case 0x30: // bsbw
		op->type = R_ANAL_OP_TYPE_CALL;
		break;
	case 0x11: // brb
	case 0x31: // brw
		op->type = R_ANAL_OP_TYPE_JMP;
		break;
	case 0x16: // jsb
	case 0x17: // jmp
	case 0xfa: // callg
	case 0xfb: // calls
		if (last_operand > 0 && last_operand < op->size) {
			op->jump = address_target (buf + last_operand, op->size - last_operand, next);
		}
		if (buf[0] == 0x17) {
			op->type = op->jump == UT64_MAX? R_ANAL_OP_TYPE_UJMP: R_ANAL_OP_TYPE_JMP;
		} else if (op->jump == UT64_MAX) {
			op->type = R_ANAL_OP_TYPE_UCALL;
		} else {
			op->type = R_ANAL_OP_TYPE_CALL;
			if (buf[0] >= 0xfa) {
				op->jump += 2; // The procedure entry mask precedes the first instruction.
			}
		}
		break;
	case 0xd0: // mcoml
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case 0xd4: //
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case 0xc2: // subl2 r0, r7
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case 0xca: // bicl
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case 0xc6:
	case 0xc7:
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case 0x94: // movb
	case 0x7d: // movb
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case 0x90:
	case 0x9e:
	case 0xde:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case 0xdd:
	case 0x9f:
	case 0xdf:
		op->type = R_ANAL_OP_TYPE_PUSH;
		break;
	case 0xd1:
	case 0xd5:
	case 0x91:
	case 0x51:
	case 0x73:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case 0x95: // tstb
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case 0xd6:
	case 0x61:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case 0x40:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case 0x9a:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case 0x83:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case 0x62:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	}
	if (op->type == R_ANAL_OP_TYPE_CJMP && op->jump != UT64_MAX) {
		op->fail = next;
	}
	return true;
}

// TODO: add the V vector instructions
static char *get_reg_profile(RArchSession *as) {
	const char *p =
		"=PC	r15\n"
		"=SP	r14\n"
		"=BP	r13\n"
		"=R0	r0\n"
		"=SN	r0\n" // XXX
		// stack
		"=A0	r1\n"
		"=A1	r2\n"
		"=A2	r3\n"
		"=A3	r4\n"

		"gpr	r0	.32	0	0\n"
		"gpr	r1	.32	4	0\n"
		"gpr	r2	.32	8	0\n"
		"gpr	r3	.32	12	0\n"
		"gpr	r4	.32	16	0\n"
		"gpr	r5	.32	24	0\n"
		"gpr	r6	.32	28	0\n"
		"gpr	r7	.32	32	0\n"
		"gpr	r8	.32	36	0\n"
		"gpr	r9	.32	40	0\n"
		"gpr	r10	.32	44	0\n"
		"gpr	r11	.32	48	0\n"
		"gpr	r12	.32	52	0\n"
		"gpr	ap	.32	52	0\n"
		"gpr	r13	.32	56	0\n"
		"gpr	fp	.32	56	0\n"
		"gpr	r14	.32	60	0\n"
		"gpr	sp	.32	60	0\n"
		"gpr	r15	.32	64	0\n"
		"gpr	pc	.32	64	0\n"
		"gpr	ps	.32	68	0\n"
	;
	return strdup (p);
	// return r_reg_set_profile_string (anal->reg, p);
}

static int archinfo(RArchSession *as, ut32 q) {
	if (q == R_ARCH_INFO_WODST) {
		return 0;
	}
	if (q == R_ARCH_INFO_DATA_ALIGN) {
		return 1;
	}
	if (q == R_ARCH_INFO_CODE_ALIGN) {
		return 1;
	}
	if (q == R_ARCH_INFO_MAXOP_SIZE) {
		return VAX_MAX_INSN_SIZE;
	}
	if (q == R_ARCH_INFO_MINOP_SIZE) {
		return 1;
	}
	return 1;
}

const RArchPlugin r_arch_plugin_vax = {
	.meta = {
		.name = "vax",
		.author = "pancake,condret",
		.desc = "VAX code analysis plugin",
		.license = "GPL-3.0-only",
	},
	.arch = "vax",
	.bits = R_SYS_BITS_PACK1 (32),
	.endian = R_SYS_ENDIAN_LITTLE,
	.regs = get_reg_profile,
	.info = &archinfo,
	.decode = &decode
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_vax,
	.version = R2_VERSION
};
#endif
