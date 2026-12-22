/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include "../../include/opcode/s390.h"

static inline char register_prefix(unsigned long flags) {
	if (flags & S390_OPERAND_GPR) {
		return 'r';
	}
	if (flags & S390_OPERAND_FPR) {
		return 'f';
	}
	if (flags & S390_OPERAND_VR) {
		return 'v';
	}
	if (flags & S390_OPERAND_AR) {
		return 'a';
	}
	return (flags & S390_OPERAND_CR)? 'c': 0;
}

static const char *parse_field(const char *text, const struct s390_operand *field, const char *name, ut64 addr, ut64 *result) {
	const unsigned long flags = field->flags;
	const char prefix = register_prefix (flags);
	const st64 limit = 1LL << field->bits;
	char *end;
	st64 value;
	errno = 0;
	if (prefix) {
		if (*text == '%') {
			text++;
		}
		const char reg = tolower ((ut8)*text);
		// Capstone prints the GPR of these decimal instructions as an FPR.
		const bool fpr_alias = prefix == 'r' && reg == 'f' && R_STR_CMP_ANY (name, "iedtr", "rrdtr", "rrxtr");
		if (reg != prefix && !fpr_alias) {
			return NULL;
		}
		text++;
		if (!isdigit ((ut8)*text)) {
			return NULL;
		}
		value = strtoll (text, &end, 10);
		if (value >= (prefix == 'v'? 32: 16)) {
			return NULL;
		}
	} else if (flags & S390_OPERAND_PCREL) {
		const ut64 target = *text == '-'? (ut64)strtoll (text, &end, 0): strtoull (text, &end, 0);
		const st64 delta = (st64)(target - addr);
		if ((delta & 1) || delta < -limit || delta >= limit) {
			return NULL;
		}
		value = delta / 2;
	} else {
		value = strtoll (text, &end, 0);
		if (flags & S390_OPERAND_LENGTH) {
			if (value < 1) {
				return NULL;
			}
			value--;
		}
		// Also accept the unsigned bit pattern for a signed field.
		const st64 min = (flags & S390_OPERAND_SIGNED)? -limit / 2: 0;
		if (value < min || value >= limit) {
			return NULL;
		}
	}
	if (end == text || errno == ERANGE) {
		return NULL;
	}
	*result = value;
	return r_str_trim_head_ro (end);
}

static inline void put_vector(ut8 *buf, int shift, ut64 reg) {
	r_mem_set_bits (buf, shift, 4, reg, true);
	if (reg >= 16) {
		// RXB holds one high bit per vector field, in operand position order.
		const int slot = shift == 32? 3: shift / 4 - 2;
		buf[4] |= 8 >> slot;
	}
}

static void put_field(ut8 *buf, const struct s390_operand *field, ut64 value) {
	if (field->flags & S390_OPERAND_VR) {
		put_vector (buf, field->shift, value);
		if (field->flags & S390_OPERAND_CP16) {
			put_vector (buf, 16, value);
		}
	} else if (field->bits == 20) {
		// Long displacements store the low 12 bits before the high byte.
		r_mem_set_bits (buf, field->shift, 12, value, true);
		buf[4] = value >> 12;
	} else {
		r_mem_set_bits (buf, field->shift, field->bits, value, true);
	}
}

static bool encode_operands(const struct s390_opcode *opcode, const char *text, ut64 addr, ut8 *buf) {
	char separator = 0;
	const ut8 *id;
	for (id = opcode->operands; *id; id++) {
		const struct s390_operand *field = &s390_operands[*id];
		if (separator == '(' && *text != '(') {
			// A bare displacement omits the index and base, never a length.
			if (field->flags & S390_OPERAND_INDEX) {
				id++;
			}
			if (!(s390_operands[*id].flags & S390_OPERAND_BASE)) {
				return false;
			}
			separator = ',';
			continue;
		}
		if (!*text) {
			if (opcode->flags & S390_INSTR_FLAG_OPTPARM2) {
				return !id[1] || !id[2];
			}
			// The optional address of nop spans the displacement, index and base.
			if (field->flags & S390_OPERAND_DISP) {
				while (s390_operands[id[1]].flags & (S390_OPERAND_INDEX | S390_OPERAND_BASE)) {
					id++;
				}
			}
			return (opcode->flags & S390_INSTR_FLAG_OPTPARM) && !id[1];
		}
		if (separator) {
			if (*text != separator) {
				return false;
			}
			text = r_str_trim_head_ro (text + 1);
		}
		ut64 value;
		text = parse_field (text, field, opcode->name, addr, &value);
		if (!text) {
			return false;
		}
		bool end_address = field->flags & S390_OPERAND_BASE;
		if (separator == '(' && *text == ')' && !end_address) {
			// A lone GPR in d(x,b) is the base. A lone vector is the index.
			id++;
			end_address = true;
			if ((field->flags & S390_OPERAND_INDEX) && (field->flags & S390_OPERAND_GPR)) {
				field = &s390_operands[*id];
			}
		}
		put_field (buf, field, value);
		if (end_address) {
			if (*text != ')') {
				return false;
			}
			text = r_str_trim_head_ro (text + 1);
		}
		separator = (field->flags & S390_OPERAND_DISP)? '(': ',';
	}
	return !*text;
}

static bool encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	if (R_STR_ISEMPTY (op->mnemonic)) {
		return false;
	}
	const char *name = r_str_trim_head_ro (op->mnemonic);
	const size_t len = strcspn (name, " \t");
	const char *args = r_str_trim_head_ro (name + len);
	const char first = tolower ((ut8)*name);
	int i;
	for (i = 0; i < s390_num_opcodes; i++) {
		const struct s390_opcode *opcode = &s390_opcodes[i];
		if (opcode->name[0] != first || r_str_ncasecmp (name, opcode->name, len) || opcode->name[len]) {
			continue;
		}
		ut8 buf[sizeof (opcode->opcode)] = {0};
		if (!encode_operands (opcode, args, op->addr, buf)) {
			continue;
		}
		int j;
		for (j = 0; j < opcode->oplen; j++) {
			buf[j] |= opcode->opcode[j];
		}
		return r_anal_op_set_bytes (op, op->addr, buf, opcode->oplen);
	}
	return false;
}
