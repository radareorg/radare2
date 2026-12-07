/* radare - LGPL-3.0-only - Copyright 2021-2024 - condret, slowhand99 */

#include <r_anal.h>
#include "./jdh8dis.c"

static const char *const jdh8_regs[] = { "a", "b", "c", "d", "l", "h", "z", "f" };

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	static const ut32 types[] = {
		R_ANAL_OP_TYPE_MOV, R_ANAL_OP_TYPE_LOAD, R_ANAL_OP_TYPE_STORE, R_ANAL_OP_TYPE_PUSH,
		R_ANAL_OP_TYPE_POP, R_ANAL_OP_TYPE_MOV, R_ANAL_OP_TYPE_RCJMP, R_ANAL_OP_TYPE_IO,
		R_ANAL_OP_TYPE_IO, R_ANAL_OP_TYPE_ADD, R_ANAL_OP_TYPE_ADD, R_ANAL_OP_TYPE_AND,
		R_ANAL_OP_TYPE_OR, R_ANAL_OP_TYPE_NOR, R_ANAL_OP_TYPE_CMP, R_ANAL_OP_TYPE_SUB,
	};
	const ut8 *bytes = op->bytes;
	const int size = bytes && op->size > 0? jdh_get_ins_len (bytes[0]): 0;
	if (!size || size > op->size) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	const ut8 opcode = bytes[0] >> 4;
	op->size = size;
	op->type = types[opcode];
	if (mask & R_ARCH_OP_MASK_DISASM) {
		free (op->mnemonic);
		op->mnemonic = jdh8_disassemble (bytes, size);
	}
	if (opcode == 5) { // lda
		op->val = r_read_at_le16 (bytes, 1);
		if (mask & R_ARCH_OP_MASK_ESIL) {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",hl,:=", op->val);
		}
	} else if (opcode == 6) { // jnz
		op->reg = "hl";
		if (bytes[0] & 8) {
			op->cond = R_ANAL_CONDTYPE_NE;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				r_strbuf_setf (&op->esil, "%s,?{,hl,pc,:=,}", jdh8_regs[bytes[0] & 7]);
			}
		} else if (bytes[1]) {
			op->type = R_ANAL_OP_TYPE_RJMP;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				r_strbuf_set (&op->esil, "hl,pc,:=");
			}
		} else {
			op->type = R_ANAL_OP_TYPE_NOP;
			op->reg = NULL;
		}
	}
	return true;
}

static char *regs(RArchSession *s) {
	return strdup (
		"=PC\tpc\n"
		"=SP\tsp\n"
		"gpr\ta\t.8\t0\t0\n"
		"gpr\tb\t.8\t1\t0\n"
		"gpr\tc\t.8\t2\t0\n"
		"gpr\td\t.8\t3\t0\n"
		"gpr\thl\t.16\t4\t0\n"
		"gpr\tl\t.8\t4\t0\n"
		"gpr\th\t.8\t5\t0\n"
		"gpr\tz\t.8\t6\t0\n"
		"gpr\tf\t.8\t7\t0\n"
		"gpr\tpc\t.16\t8\t0\n"
		"gpr\tsp\t.16\t10\t0\n");
}

static int info(RArchSession *s, ut32 query) {
	return query == R_ARCH_INFO_MAXOP_SIZE? 3: -1;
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
	.regs = &regs,
	.info = &info,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_jdh8,
	.version = R2_VERSION
};
#endif
