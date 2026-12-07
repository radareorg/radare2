/* radare - LGPL-3.0-only - Copyright 2021-2024 - condret, slowhand99 */

#include <r_anal.h>
#include "./jdh8dis.c"

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	int dlen = 0;
	char *o = jdh8Disass (op->bytes, op->size, &dlen);
	const bool is_valid = o && strcmp (o, "invalid");
	if (R_STR_ISNOTEMPTY (o)) {
		free (op->mnemonic);
		op->mnemonic = o;
		o = NULL;
	}
	op->size = R_MAX (0, dlen);
	free (o);
	if (is_valid && op->size > 0) {
		const ut8 b = op->bytes[0];
		switch ((b & 0xf0) >> 4) {
		case 0: // mw
			op->type = R_ANAL_OP_TYPE_MOV;
			break;
		case 1: // lw
		case 5: // lda
			op->type = R_ANAL_OP_TYPE_LOAD;
			break;
		case 2: // sw
			op->type = R_ANAL_OP_TYPE_STORE;
			break;
		case 3:
			op->type = R_ANAL_OP_TYPE_PUSH;
			break;
		case 4:
			op->type = R_ANAL_OP_TYPE_POP;
			break;
		case 6: // jnz
			if (b & 8) {
				op->type = R_ANAL_OP_TYPE_RCJMP;
			} else {
				op->type = R_ANAL_OP_TYPE_CJMP;
				op->jump = op->bytes[1];
				op->fail = op->addr + op->size;
			}
			break;
		case 7: // inb
		case 8: // outb
			op->type = R_ANAL_OP_TYPE_IO;
			break;
		case 9: // add
		case 10: // adc
			op->type = R_ANAL_OP_TYPE_ADD;
			break;
		case 11:
			op->type = R_ANAL_OP_TYPE_AND;
			break;
		case 12:
			op->type = R_ANAL_OP_TYPE_OR;
			break;
		case 13:
			op->type = R_ANAL_OP_TYPE_NOR;
			break;
		case 14:
			op->type = R_ANAL_OP_TYPE_CMP;
			break;
		case 15: // sbb
			op->type = R_ANAL_OP_TYPE_SUB;
			break;
		}
	}
	return is_valid;
}

const RArchPlugin r_arch_plugin_jdh8 = {
	.meta = {
		.name = "jdh8",
		.author = "slowhand99,condret",
		.desc = "JDK-8 toy",
		.license = "LGPL-3.0-only",
	},
	.arch = "jdh8",
	.bits = R_SYS_BITS_PACK1 (16),
	.endian = R_SYS_ENDIAN_LITTLE,
	.decode = &decode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_jdh8,
	.version = R2_VERSION
};
#endif
