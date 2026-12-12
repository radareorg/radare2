/* radare - LGPL-3.0-only - Copyright 2021-2024 - condret, slowhand99 */

#include <r_anal.h>
#include "./jdh8dis.c"

static void jdh8_analyze_memory(RAnalOp *op, const ut8 *bytes, bool esil) {
	const bool indirect = bytes[0] & 8;
	if (!indirect) {
		op->ptr = r_read_at_le16 (bytes, 1);
		op->refptr = 1;
	}
	if (esil) {
		char absolute[7];
		const char *base = "hl";
		if (!indirect) {
			snprintf (absolute, sizeof (absolute), "0x%04x", (unsigned)op->ptr);
			base = absolute;
		}
		const char reg = jdh8_regs[bytes[0] & 7];
		if (op->type == R_ANAL_OP_TYPE_LOAD) {
			r_strbuf_setf (&op->esil, "%s,[1],%c,:=", base, reg);
		} else {
			r_strbuf_setf (&op->esil, "%c,%s,=[1]", reg, base);
		}
	}
}

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	static const ut32 types[] = {
		R_ANAL_OP_TYPE_MOV, R_ANAL_OP_TYPE_LOAD, R_ANAL_OP_TYPE_STORE, R_ANAL_OP_TYPE_PUSH,
		R_ANAL_OP_TYPE_POP, R_ANAL_OP_TYPE_MOV, R_ANAL_OP_TYPE_RCJMP, R_ANAL_OP_TYPE_IO,
		R_ANAL_OP_TYPE_IO, R_ANAL_OP_TYPE_ADD, R_ANAL_OP_TYPE_ADD, R_ANAL_OP_TYPE_AND,
		R_ANAL_OP_TYPE_OR, R_ANAL_OP_TYPE_NOR, R_ANAL_OP_TYPE_CMP, R_ANAL_OP_TYPE_SUB,
	};
	const ut8 *bytes = op->bytes;
	const int size = bytes && op->size > 0? jdh8_instruction_size (bytes[0]): 0;
	if (!size || size > op->size) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	const ut8 opcode = bytes[0] >> 4;
	const bool esil = mask & R_ARCH_OP_MASK_ESIL;
	const bool reg = bytes[0] & 8;
	const char dst = jdh8_regs[bytes[0] & 7];
	op->size = size;
	op->type = types[opcode];
	if (mask & R_ARCH_OP_MASK_DISASM) {
		free (op->mnemonic);
		op->mnemonic = jdh8_disassemble (bytes);
	}
	switch (opcode) {
	case JDH8_MW:
		if (esil) {
			if (reg) {
				r_strbuf_setf (&op->esil, "%c,%c,:=", jdh8_regs[bytes[1] & 7], dst);
			} else {
				r_strbuf_setf (&op->esil, "0x%x,%c,:=", bytes[1], dst);
			}
		}
		break;
	case JDH8_LW:
	case JDH8_SW:
		jdh8_analyze_memory (op, bytes, esil);
		break;
	case JDH8_PUSH:
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = 1;
		if (esil) {
			if (reg) {
				r_strbuf_setf (&op->esil, "%c,sp,=[1],1,sp,-=", dst);
			} else {
				r_strbuf_setf (&op->esil, "0x%x,sp,=[1],1,sp,-=", bytes[1]);
			}
		}
		break;
	case JDH8_POP:
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -1;
		if (esil) {
			r_strbuf_setf (&op->esil, "1,sp,+=,sp,[1],%c,:=", dst);
		}
		break;
	case JDH8_LDA:
		op->val = r_read_at_le16 (bytes, 1);
		if (esil) {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",hl,:=", op->val);
		}
		break;
	case JDH8_JNZ:
		op->reg = "hl";
		if (reg) {
			op->cond = R_ANAL_CONDTYPE_NE;
			if (esil) {
				r_strbuf_setf (&op->esil, "%c,?{,hl,pc,:=,}", dst);
			}
		} else if (bytes[1]) {
			op->type = R_ANAL_OP_TYPE_RJMP;
			if (esil) {
				r_strbuf_set (&op->esil, "hl,pc,:=");
			}
		} else {
			op->type = R_ANAL_OP_TYPE_NOP;
			op->reg = NULL;
		}
		break;
	}
	return true;
}

static int jdh8_register_id(const char *arg) {
	if (!arg || !*arg || arg[1]) {
		return -1;
	}
	const char *reg = strchr (jdh8_regs, tolower ((ut8)arg[0]));
	return reg? reg - jdh8_regs: -1;
}

static int jdh8_unsigned_operand(const char *arg, ut16 max) {
	if (!arg || !isdigit ((ut8)*arg)) {
		return -1;
	}
	const char *error = NULL;
	const ut64 value = r_num_get_err (NULL, arg, &error);
	return !error && value <= max? (int)value: -1;
}

static char *jdh8_address_operand(char *arg) {
	const size_t len = strlen (arg);
	if (len >= 2 && arg[0] == '[' && arg[len - 1] == ']') {
		arg[len - 1] = 0;
		return r_str_trim_nc (arg + 1);
	}
	return arg;
}

static bool jdh8_encode_operands(int opcode, char *left, char *right, ut8 *bytes) {
	if (opcode == JDH8_LDA) {
		const int addr = right? -1: jdh8_unsigned_operand (jdh8_address_operand (left), UT16_MAX);
		if (addr < 0) {
			return false;
		}
		r_write_at_le16 (bytes, addr, 1);
		return true;
	}
	if (opcode == JDH8_LW || opcode == JDH8_SW) {
		const bool store = opcode == JDH8_SW;
		const int reg = jdh8_register_id (store && right? right: left);
		if (reg < 0) {
			return false;
		}
		bytes[0] |= reg;
		const char *mem = right? jdh8_address_operand (store? left: right): "hl";
		if (!r_str_casecmp (mem, "hl")) {
			bytes[0] |= 8;
			return true;
		}
		const int addr = jdh8_unsigned_operand (mem, UT16_MAX);
		if (addr < 0) {
			return false;
		}
		r_write_at_le16 (bytes, addr, 1);
		return true;
	}
	if (opcode == JDH8_POP || opcode == JDH8_PUSH || opcode == JDH8_JNZ) {
		if (right) {
			return false;
		}
		const int reg = jdh8_register_id (left);
		if (reg >= 0) {
			bytes[0] |= 8 | reg;
			return true;
		}
		const int value = opcode == JDH8_POP? -1: jdh8_unsigned_operand (left, UT8_MAX);
		if (value < 0) {
			return false;
		}
		bytes[1] = value;
		return true;
	}
	const bool output = opcode == JDH8_OUTB;
	const int reg = jdh8_register_id (output? right: left);
	if (reg < 0 || !right) {
		return false;
	}
	bytes[0] |= reg;
	const char *operand = output? left: right;
	const int source = jdh8_register_id (operand);
	if (source >= 0) {
		bytes[0] |= 8;
		bytes[1] = source;
		return true;
	}
	const int value = jdh8_unsigned_operand (operand, UT8_MAX);
	if (value < 0) {
		return false;
	}
	bytes[1] = value;
	return true;
}

static bool encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	char *text = r_str_trim_dup (op->mnemonic);
	if (!text) {
		return false;
	}
	char *left = strpbrk (text, " \t");
	if (!left) {
		free (text);
		return false;
	}
	*left++ = 0;
	char *right = strchr (left, ',');
	if (right) {
		*right++ = 0;
		right = r_str_trim_nc (right);
	}
	left = r_str_trim_nc (left);
	int opcode;
	for (opcode = 0; opcode < R_ARRAY_SIZE (jdh8_mnemonics); opcode++) {
		if (!r_str_casecmp (text, jdh8_mnemonics[opcode])) {
			break;
		}
	}
	ut8 bytes[3] = {0};
	bytes[0] = opcode << 4;
	const bool valid = opcode < R_ARRAY_SIZE (jdh8_mnemonics)
		&& jdh8_encode_operands (opcode, left, right, bytes);
	free (text);
	return valid && r_anal_op_set_bytes (op, op->addr, bytes, jdh8_instruction_size (bytes[0]));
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
	.encode = &encode,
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
