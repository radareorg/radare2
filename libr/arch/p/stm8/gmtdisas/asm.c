// GPL - Evolved from https://github.com/volbus/gmtdisas

#include <r_util.h>
#include "ins.inc.c"

static const instruction *stm8_instruction(const ut8 **args, int size, ut16 *opcode) {
	if (size < 1 || !*args) {
		return NULL;
	}
	const ut8 *bytes = *args;
	const ut8 first = bytes[0];
	const bool prefixed = first == 0x72 || first == 0x90 || first == 0x91 || first == 0x92;
	if (prefixed && size < 2) {
		return NULL;
	}
	const ut8 code = bytes[prefixed];
	const instruction *ins;
	switch (first) {
	case 0x72:
		ins = &ins_table_72[code];
		break;
	case 0x90:
		ins = &ins_table_90[code];
		break;
	case 0x91:
		if (code < 0x60 || code > 0xdf) {
			return NULL;
		}
		ins = &ins_table_91_0x60[code - 0x60];
		break;
	case 0x92:
		if (code < 0x30 || code > 0xdf) {
			return NULL;
		}
		ins = &ins_table_92_0x30[code - 0x30];
		break;
	default:
		ins = &ins_table[code];
		break;
	}
	if (!ins->size || ins->size > size) {
		return NULL;
	}
	*opcode = prefixed? ((ut16)first << 8) | code: code;
	*args += 1 + prefixed;
	return ins;
}

typedef struct {
	const char *index;
	ut8 width;
	ut8 offset;
	bool indirect;
} Stm8MemoryOperand;

static const Stm8MemoryOperand stm8_memory_operands[] = {
	[STM8_PTR_X] = { "x" }, [STM8_PTR_Y] = { "y" },
	[SHORTMEM_2] = { NULL, 1 }, [SHORTMEM_3] = { NULL, 1, 1 },
	[LONGMEM_23] = { NULL, 2 }, [LONGMEM_34] = { NULL, 2, 1 }, [LONGMEM_45] = { NULL, 2, 2 },
	[EXTMEM_234] = { NULL, 3 },
	[SHORTOFF_X_2] = { "x", 1 }, [LONGOFF_X_23] = { "x", 2 }, [EXTOFF_X_234] = { "x", 3 },
	[SHORTOFF_Y_2] = { "y", 1 }, [LONGOFF_Y_23] = { "y", 2 }, [EXTOFF_Y_234] = { "y", 3 },
	[SHORTOFF_SP_2] = { "sp", 1 },
	[SHORTPTR_2] = { NULL, 1, 0, true }, [LONGPTR_23] = { NULL, 2, 0, true },
	[SHORTPTR_OFF_X_2] = { "x", 1, 0, true }, [LONGPTR_OFF_X_23] = { "x", 2, 0, true },
	[SHORTPTR_OFF_Y_2] = { "y", 1, 0, true }, [LONGPTR_OFF_Y_23] = { "y", 2, 0, true },
};

static unsigned stm8_operand_value(const ut8 *args, ut8 width) {
	return width == 3? r_read_be24 (args): width == 2? r_read_be16 (args): args[0];
}

typedef struct {
	ut64 jump;
	ut64 ptr;
	ut64 val;
} Stm8References;

static void stm8_disasm_number(RStrBuf *sb, Stm8References *refs, unsigned value, int digits, bool deref) {
	r_strbuf_appendf (sb, deref? "[0x%0*x]": "0x%0*x", digits, value);
	ut64 *ref = deref? &refs->ptr: &refs->val;
	if (*ref == UT64_MAX) {
		*ref = value;
	}
}

static void stm8_disasm_operand(RStrBuf *sb, ut32 operand, const ut8 *args, ut16 opcode, ut64 next, Stm8References *refs, bool source) {
	static const char *const regs[] = { NULL, "a", "xl", "yl", "xh", "yh", "cc", "x", "y", "sp" };
	if (!operand) {
		return;
	}
	const ut32 mode = operand & ~NODEREF;
	const bool noderef = operand & NODEREF;
	r_strbuf_append (sb, source? ", ": " ");
	if (mode < R_ARRAY_SIZE (regs)) {
		r_strbuf_append (sb, regs[mode]);
		return;
	}
	switch (mode) {
	case STM8_IMM_BYTE_2:
		stm8_disasm_number (sb, refs, args[0], 2, false);
		return;
	case STM8_IMM_WORD_23:
		stm8_disasm_number (sb, refs, r_read_be16 (args), 4, false);
		return;
	case SHORTOFF_2:
	case SHORTOFF_4:
		refs->jump = (next + (st8)args[mode == SHORTOFF_4? 2: 0]) & 0xffffff;
		stm8_disasm_number (sb, refs, refs->jump, 8, !source && !(noderef && mode == SHORTOFF_2));
		return;
	case LONGMEM_BIT_123:
		stm8_disasm_number (sb, refs, r_read_be16 (args), 4, !source);
		r_strbuf_appendf (sb, ", %d", (opcode & 0xf) >> 1);
		return;
	}
	const Stm8MemoryOperand *mem = &stm8_memory_operands[mode];
	if (!mem->width) {
		r_strbuf_appendf (sb, "[%s]", mem->index);
		return;
	}
	const unsigned value = stm8_operand_value (args + mem->offset, mem->width);
	const int digits = 2 * mem->width;
	if (mem->index) {
		if (mem->indirect) {
			r_strbuf_appendf (sb, "[(0x%0*x) + %s]", digits, value, mem->index);
		} else {
			r_strbuf_appendf (sb, "[%s + 0x%0*x]", mem->index, digits, value);
			if (refs->val == UT64_MAX) {
				refs->val = value;
			}
		}
	} else {
		const bool direct = noderef && (mode == SHORTMEM_2 || mode == SHORTMEM_3 || mode == LONGMEM_23 || mode == SHORTPTR_2);
		stm8_disasm_number (sb, refs, value, digits, !direct);
		if ((!source && mode == LONGMEM_23) || (mode == EXTMEM_234 && (opcode == 0x82 || opcode == 0x8d || opcode == 0xac))) {
			refs->jump = value;
		}
	}
}

static char *stm8_disasm(const instruction *ins, const ut8 *args, ut16 opcode, ut64 next, Stm8References *refs) {
	RStrBuf sb = {0};
	r_strbuf_set (&sb, ins->text);
	stm8_disasm_operand (&sb, ins->des, args, opcode, next, refs, false);
	stm8_disasm_operand (&sb, ins->src, args, opcode, next, refs, true);
	return r_strbuf_drain_nofree (&sb);
}
