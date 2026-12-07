/* radare2 - MIT - Copyright 2024 - pancake */

#include <r_arch.h>
#include "uxndisass.inc.c"

static bool uxn_decode(RArchSession *a, RAnalOp *op, RArchDecodeMask mask) {
	char text[32];

	int len = uxn_disassemble (op->bytes, op->size, text, sizeof (text));
	if (len > 0) {
		op->type = R_ANAL_OP_TYPE_MOV;
		op->size = len;
		op->mnemonic = strdup (text);
		const ut8 b = op->bytes[0];
		const ut64 addr = op->addr;
		switch (b) {
		case 0x20: // jci: conditional jump to a relative immediate
			op->type = R_ANAL_OP_TYPE_CJMP;
			if (len == 3) {
				op->jump = addr + 3 + r_read_be16 (op->bytes + 1);
				op->fail = addr + 3;
			}
			break;
		case 0x40: // jmi: unconditional jump to a relative immediate
			op->type = R_ANAL_OP_TYPE_JMP;
			if (len == 3) {
				op->jump = addr + 3 + r_read_be16 (op->bytes + 1);
			}
			break;
		case 0x60: // jsi: call to a relative immediate
			op->type = R_ANAL_OP_TYPE_CALL;
			if (len == 3) {
				op->jump = addr + 3 + r_read_be16 (op->bytes + 1);
				op->fail = addr + 3;
			}
			break;
		default:
			switch (b & 0x1f) {
			case 0x0c: // jmp: target comes from the stack
				op->type = R_ANAL_OP_TYPE_UJMP;
				break;
			case 0x0d: // jcn: conditional jump, target comes from the stack
				op->type = R_ANAL_OP_TYPE_UCJMP;
				op->fail = addr + len;
				break;
			case 0x0e: // jsr: call, target comes from the stack
				op->type = R_ANAL_OP_TYPE_UCALL;
				op->fail = addr + len;
				break;
			}
			break;
		}
	} else {
		op->size = 1;
	}
	return true;
}

static int archinfo(RArchSession *a, ut32 q) {
	return q == R_ARCH_INFO_WODST? 0: 1;
}

const RArchPlugin r_arch_plugin_uxn = {
	.meta = {
		.name = "uxn",
		.author = "pancake",
		.desc = "The portable 8-bit virtual Varvara computer",
		.license = "MIT",
	},
	.bits = 32,
	.arch = "uxn",
	.info = archinfo,
	.decode = &uxn_decode,
	// .encode = &uxn_encode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_uxn,
	.version = R2_VERSION
};
#endif
