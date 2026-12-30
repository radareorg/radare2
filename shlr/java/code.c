/* radare - LGPL - Copyright 2007-2026 - pancake */

#include <r_anal.h>
#include <r_java/class.h>
#include <r_java/code.h>
#include <r_java/ops.h>

#ifndef R_API
#define R_API
#endif

typedef struct current_table_switch_t {
	ut64 addr;
	int def_jmp;
	int min_val;
	int max_val;
	int sz;
} CurrentTableSwitch;

static CurrentTableSwitch enter_switch_op(ut64 addr, const ut8 *bytes, int len) {
	CurrentTableSwitch sw = { 0 };
	const int padding = (4 - ((addr + 1) & 3)) & 3;
	const int header = 1 + padding;
	sw.sz = 1;
	if (len >= header + 8) {
		sw.addr = addr;
		sw.def_jmp = (st32)UINT (bytes, header);
		if (bytes[0] == 0xaa && len >= header + 12) {
			sw.min_val = (st32)UINT (bytes, header + 4);
			sw.max_val = (st32)UINT (bytes, header + 8);
			const st64 cases = (st64)sw.max_val - sw.min_val + 1;
			if (cases > 0 && cases <= (len - header - 12) / 4) {
				sw.sz = header + 12 + cases * 4;
			}
		} else if (bytes[0] == 0xab) {
			const st32 pairs = (st32)UINT (bytes, header + 4);
			if (pairs >= 0 && pairs <= (len - header - 8) / 8) {
				sw.sz = header + 8 + pairs * 8;
			}
		}
	}
	return sw;
}

static inline bool isRelative(ut32 type, ut8 byte) {
	const ut32 jmp = (ut32)R_ANAL_JAVA_CODEOP_JMP;
	return (type & jmp) == jmp || byte == 0xa8;
}

R_API int java_print_opcode(RBinJavaObj *obj, ut64 addr, int idx, const ut8 *bytes, int len, char *output, int outlen) {
	if (idx < 0 || idx >= JAVA_OPS_COUNT) {
		return -1;
	}
	char *arg = NULL;
	ut32 val_one = 0;
	ut32 val_two = 0;
	ut8 op_byte = JAVA_OPS[idx].byte;
	switch (op_byte) {
	case 0x10: // "bipush"
		if (len > 1) {
			snprintf(output, outlen, "%s %d", JAVA_OPS[idx].name, (st8)bytes[1]);
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0x11:
		if (len > 2) {
			snprintf (output, outlen, "%s %d", JAVA_OPS[idx].name, (st16)USHORT (bytes, 1));
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0x15: // "iload"
	case 0x16: // "lload"
	case 0x17: // "fload"
	case 0x18: // "dload"
	case 0x19: // "aload"
	case 0x37: // "lstore"
	case 0x38: // "fstore"
	case 0x39: // "dstore"
	case 0x3a: // "astore"
	case 0xbc: // "newarray"
	case 0xa9: // ret <var-num>
		if (len > 1) {
			snprintf (output, outlen, "%s %d", JAVA_OPS[idx].name, bytes[1]);
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return 0;
	case 0x12: // ldc
		if (len > 1) {
			arg = obj? r_bin_java_resolve_without_space (obj, bytes[1]): NULL;
			if (arg) {
				snprintf (output, outlen, "%s %s", JAVA_OPS[idx].name, arg);
				free (arg);
			} else {
				snprintf (output, outlen, "%s #%u", JAVA_OPS[idx].name, (unsigned)bytes[1]);
			}
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0x13:
	case 0x14:
		if (len > 2) {
			arg = obj? r_bin_java_resolve_without_space (obj, USHORT (bytes, 1)): NULL;
			if (arg) {
				snprintf (output, outlen, "%s %s", JAVA_OPS[idx].name, arg);
				free (arg);
			} else {
				snprintf (output, outlen, "%s #%d", JAVA_OPS[idx].name, USHORT (bytes, 1));
			}
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0x84: // iinc
		if (len > 2) {
			val_one = (ut32)bytes[1];
			val_two = (ut32)bytes[2];
			snprintf (output, outlen, "%s %d %d", JAVA_OPS[idx].name, val_one, val_two);
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0x99: // ifeq
	case 0x9a: // ifne
	case 0x9b: // iflt
	case 0x9c: // ifge
	case 0x9d: // ifgt
	case 0x9e: // ifle
	case 0x9f: // if_icmpeq
	case 0xa0: // if_icmpne
	case 0xa1: // if_icmplt
	case 0xa2: // if_icmpge
	case 0xa3: // if_icmpgt
	case 0xa4: // if_icmple
	case 0xa5: // if_acmpne
	case 0xa6: // if_acmpne
	case 0xa7: // goto
	case 0xa8: // jsr
	case 0xc6: // ifnull
	case 0xc7: // ifnonnull
		if (len > 2) {
			const short delta = USHORT (bytes, 1);
			snprintf (output, outlen, "%s 0x%04" PFMT64x, JAVA_OPS[idx].name, addr + delta);
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0xc8: // goto_w
	case 0xc9: // jsr_w
		if (len > 4) {
			const st32 delta = (st32)UINT (bytes, 1);
			snprintf (output, outlen, "%s 0x%04" PFMT64x, JAVA_OPS[idx].name, addr + (st64)delta);
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0xab: // tableswitch
	case 0xaa: // tableswitch
	{
		CurrentTableSwitch sw = enter_switch_op (addr, bytes, len);
		snprintf (output, outlen, "%s default: 0x%04" PFMT64x, JAVA_OPS[idx].name, (ut64) (sw.def_jmp + sw.addr));
		return sw.sz;
	}
	case 0xb6: // invokevirtual
	case 0xb7: // invokespecial
	case 0xb8: // invokestatic
	case 0xb9: // invokeinterface
	case 0xba: // invokedynamic
		if (len > 2) {
			arg = obj? r_bin_java_resolve_without_space (obj, USHORT (bytes, 1)): NULL;
			if (arg) {
				snprintf (output, outlen, "%s %s", JAVA_OPS[idx].name, arg);
				free (arg);
			} else {
				snprintf (output, outlen, "%s #%d", JAVA_OPS[idx].name, USHORT (bytes, 1));
			}
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0xbb: // new
	case 0xbd: // anewarray
	case 0xc0: // checkcast
	case 0xc1: // instance of
		if (len > 2) {
			arg = obj? r_bin_java_resolve_without_space (obj, USHORT (bytes, 1)): NULL;
			if (arg) {
				snprintf (output, outlen, "%s %s", JAVA_OPS[idx].name, arg);
				free (arg);
			} else {
				snprintf (output, outlen, "%s #%d", JAVA_OPS[idx].name, USHORT (bytes, 1));
			}
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0xb2: // getstatic
	case 0xb3: // putstatic
	case 0xb4: // getfield
	case 0xb5: // putfield
		if (len > 2) {
			arg = obj? r_bin_java_resolve_with_space (obj, USHORT (bytes, 1)): NULL;
			if (arg) {
				snprintf (output, outlen, "%s %s", JAVA_OPS[idx].name, arg);
				free (arg);
			} else {
				snprintf (output, outlen, "%s #%d", JAVA_OPS[idx].name, USHORT (bytes, 1));
			}
			output[outlen - 1] = 0;
			return JAVA_OPS[idx].size;
		}
		return -1;
	case 0xc5: // multianewarray
		if (len < 4) {
			return -1;
		}
		snprintf (output, outlen, "%s #%u %u", JAVA_OPS[idx].name,
			(unsigned)r_read_be16 (bytes + 1), (unsigned)bytes[3]);
		return JAVA_OPS[idx].size;
	}

	/* process arguments */
	if (JAVA_OPS[idx].size > len) {
		snprintf (output, outlen, "truncated");
		return -1;
	}
	switch (JAVA_OPS[idx].size) {
	case 1:
		snprintf (output, outlen, "%s", JAVA_OPS[idx].name);
		break;
	case 2:
		snprintf (output, outlen, "%s %d", JAVA_OPS[idx].name, bytes[1]);
		break;
	case 3:
		snprintf (output, outlen, "%s 0x%04x 0x%04x", JAVA_OPS[idx].name, bytes[0], bytes[1]);
		break;
	case 5:
		snprintf (output, outlen, "%s %d", JAVA_OPS[idx].name, bytes[1]);
		break;
	}
	return JAVA_OPS[idx].size;
}

R_API int r_java_disasm(RBinJavaObj *obj, ut64 addr, const ut8 *bytes, int len, char *output, int outlen) {
	R_RETURN_VAL_IF_FAIL (bytes && output && outlen > 0, -1);
	if (len > 0) {
		return java_print_opcode (obj, addr, bytes[0], bytes, len, output, outlen);
	}
	return -1;
}

static int parse_java_args(char *rest, ut64 *args, int capacity) {
	int count = 0;
	char *arg;
	while ((arg = r_str_tok_r (NULL, " \t\r\n", &rest))) {
		if (*arg == '#') {
			arg++;
		}
		if (count == capacity || !*arg || strchr (arg, ',')) {
			return -1;
		}
		RNum num = { 0 };
		const char *error = NULL;
		const ut64 value = r_num_math_err (&num, arg, &error);
		if (error || num.dbz) {
			return -1;
		}
		args[count++] = value;
	}
	return count;
}

static inline bool java_arg_fits(st64 v, int bits) {
	return v >= -(1LL << (bits - 1)) && v < (1LL << bits);
}

static bool java_encode_operands(const struct java_op *op, ut64 addr, ut8 *bytes, const ut64 *args, int count) {
	const st64 first = (st64)args[0];
	const st64 second = (st64)args[1];
	if (isRelative (op->op_type, op->byte)) {
		const st64 delta = (st64)(args[0] - addr);
		if (count != 1) {
			return false;
		}
		if (op->size == 3 && R_BETWEEN (ST16_MIN, delta, ST16_MAX)) {
			r_write_be16 (bytes + 1, (ut16)delta);
			return true;
		}
		if (op->size == 5 && R_BETWEEN (ST32_MIN, delta, ST32_MAX)) {
			r_write_be32 (bytes + 1, (ut32)delta);
			return true;
		}
		return false;
	}
	switch (op->size) {
	case 1:
		return count == 0;
	case 2:
		if (count != 1 || !java_arg_fits (first, 8)) {
			return false;
		}
		bytes[1] = (ut8)first;
		return true;
	case 3:
		if (op->byte == 0x84) { // iinc
			if (count != 2 || !java_arg_fits (first, 8) || !java_arg_fits (second, 8)) {
				return false;
			}
			bytes[1] = (ut8)first;
			bytes[2] = (ut8)second;
			return true;
		}
		if (count != 1 || !java_arg_fits (first, 16)) {
			return false;
		}
		r_write_be16 (bytes + 1, (ut16)first);
		return true;
	case 4: // multianewarray
		if (count != 2 || !java_arg_fits (first, 16) || !java_arg_fits (second, 8)) {
			return false;
		}
		r_write_be16 (bytes + 1, (ut16)first);
		bytes[3] = (ut8)second;
		return true;
	case 5: {
		if (count != 4) {
			return false;
		}
		ut8 encoded[4];
		int i;
		for (i = 0; i < count; i++) {
			if (!java_arg_fits ((st64)args[i], 8)) {
				return false;
			}
			encoded[i] = (ut8)args[i];
		}
		memcpy (bytes + 1, encoded, sizeof (encoded));
		return true;
	}
	default:
		return false;
	}
}

R_API int r_java_assemble(ut64 addr, ut8 *bytes, const char *string) {
	R_RETURN_VAL_IF_FAIL (bytes && string, 0);
	char *input = strdup (string);
	if (!input) {
		return 0;
	}
	char *rest;
	const char *name = r_str_tok_r (input, " \t\r\n", &rest);
	int size = 0;
	if (name) {
		const struct java_op *op;
		for (op = JAVA_OPS; op->name; op++) {
			if (!strcmp (name, op->name)) {
				ut64 args[4] = { 0 };
				const int count = parse_java_args (rest, args, R_ARRAY_SIZE (args));
				if (count >= 0 && java_encode_operands (op, addr, bytes, args, count)) {
					bytes[0] = op->byte;
					size = op->size;
				}
				break;
			}
		}
	}
	free (input);
	return size;
}
