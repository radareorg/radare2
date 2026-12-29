/* radare - LGPL - Copyright 2026 */

#include <r_anal_priv.h>

// Linear mixed Boolean-arithmetic (MBA) signatures for straight-line register slices.
#define MBA_INPUTS 3
#define MBA_ROWS (1 << MBA_INPUTS)

typedef enum {
	MBA_UNDEFINED,
	MBA_LITERAL,
	MBA_CONSTANT,
	MBA_BOOLEAN,
	MBA_MASKED,
	MBA_LINEAR
} MbaKind;

typedef struct {
	ut64 row[MBA_ROWS];
	MbaKind kind;
	int ops; // Saturate at two: only replace a slice with fewer operations.
} MbaValue;

typedef struct {
	const RRegItem *item;
	MbaValue value;
} MbaReg;

typedef struct {
	const RRegSet *gprs;
	MbaReg regs[8];
	int nregs;
	const char *inputs[MBA_INPUTS];
	int ninputs;
	int bits;
	ut64 mask;
} MbaState;

// A row assigns each input either zero or all ones.
static MbaValue mba_input(int index, ut64 mask) {
	MbaValue value = { .kind = MBA_BOOLEAN };
	int i;
	for (i = 0; i < MBA_ROWS; i++) {
		value.row[i] = (i & (1 << index))? mask: 0;
	}
	return value;
}

static MbaValue mba_literal(ut64 number) {
	MbaValue value = { .kind = MBA_LITERAL };
	int i;
	for (i = 0; i < MBA_ROWS; i++) {
		value.row[i] = number;
	}
	return value;
}

// In a linear MBA, input column s at bit b contributes -row[s] * 2^b modulo the word size.
static bool mba_binary(MbaValue *src, const MbaValue *dst, char op, ut64 mask) {
	// ESIL pops the destination first. Only a literal shift count is width-independent.
	if (op == '<') {
		if (src->kind != MBA_LITERAL || src->row[0] >= 64) {
			return false;
		}
		*src = mba_literal (1ULL << src->row[0]);
		op = '*';
	}
	const bool bitwise = op == '&' || op == '|' || op == '^';
	if (bitwise) {
		// Carries couple columns; a bitwise operation cannot inspect a linear sum.
		if (src->kind == MBA_LINEAR || dst->kind == MBA_LINEAR) {
			return false;
		}
	} else {
		// Nonuniform masks are exact only while every column stays independent.
		if (src->kind == MBA_MASKED || dst->kind == MBA_MASKED) {
			return false;
		}
		if (op == '*' && src->kind > MBA_CONSTANT && dst->kind > MBA_CONSTANT) {
			return false;
		}
	}
	bool constant = true;
	bool uniform = true;
	int i;
	for (i = 0; i < MBA_ROWS; i++) {
		const ut64 a = src->row[i];
		const ut64 b = dst->row[i];
		ut64 result;
		switch (op) {
		case '&': result = b & a; break;
		case '|': result = b | a; break;
		case '^': result = b ^ a; break;
		case '+': result = b + a; break;
		case '-': result = b - a; break;
		case '*': result = b * a; break;
		default: return false;
		}
		src->row[i] = result & mask;
		constant &= src->row[i] == src->row[0];
		uniform &= !src->row[i] || src->row[i] == mask;
	}
	src->ops = (src->ops || dst->ops)? 2: 1;
	src->kind = constant? MBA_CONSTANT: uniform? MBA_BOOLEAN: bitwise? MBA_MASKED: MBA_LINEAR;
	return true;
}

static MbaReg *mba_reg(MbaState *state, RStrs name) {
	int i;
	for (i = 0; i < state->nregs; i++) {
		if (r_strs_equals_str (name, state->regs[i].item->name)) {
			return &state->regs[i];
		}
	}
	char key[16];
	const size_t len = r_strs_len (name);
	if (!len || len >= sizeof (key) || state->nregs == R_ARRAY_SIZE (state->regs)
			|| !islower ((ut8)*name.a)) {
		return NULL;
	}
	const RStrs ident = r_strs_take_ident (&name);
	if (!r_strs_empty (name)) {
		return NULL;
	}
	memcpy (key, ident.a, len);
	key[len] = 0;
	// Look up fixed names only: probing a virtual bank would change the live profile.
	const RRegItem *ri = ht_pp_find (state->gprs->ht_regs, key, NULL);
	if (!ri || ri->type != R_REG_TYPE_GPR || ri->arena != R_REG_TYPE_GPR
			|| ri->ro || ri->is_float || ri->offset < 0 || ri->offset % 8
			|| (ri->size != 32 && ri->size != 64) || (state->bits && ri->size != state->bits)
			|| ri->offset / 8 > state->gprs->arena->size - ri->size / 8) {
		return NULL;
	}
	for (i = 0; i < state->nregs; i++) {
		if (abs (state->regs[i].item->offset - ri->offset) < ri->size) {
			return NULL;
		}
	}
	state->bits = ri->size;
	state->mask = r_num_bitmask (ri->size);
	MbaReg *slot = &state->regs[state->nregs++];
	slot->item = ri;
	return slot;
}

static char mba_match(const MbaValue *value, const MbaValue *x, const MbaValue *y, ut64 mask) {
	const char *op;
	for (op = "&|^+-"; *op; op++) {
		MbaValue candidate = *x;
		if (mba_binary (&candidate, y, *op, mask) && candidate.kind == value->kind
				&& !memcmp (value->row, candidate.row, sizeof (candidate.row))) {
			return *op;
		}
	}
	return 0;
}

static RStrBuf *mba_result(const MbaState *state, const MbaReg *target) {
	const MbaValue *value = &target->value;
	const ut64 mask = state->mask;
	const char *reg = target->item->name;
	if (value->kind == MBA_CONSTANT) {
		return r_strbuf_newf ("0x%"PFMT64x",%s,=", value->row[0], reg);
	}
	// Try copies and single operations, checking every row including unused inputs.
	int i, j;
	for (i = 0; i < state->ninputs; i++) {
		const MbaValue x = mba_input (i, mask);
		if (!memcmp (value->row, x.row, sizeof (x.row))) {
			return r_strbuf_newf ("%s,%s,=", state->inputs[i], reg);
		}
		for (j = 0; j < state->ninputs; j++) {
			const MbaValue y = mba_input (j, mask);
			const char op = mba_match (value, &x, &y, mask);
			if (op) {
				return r_strbuf_newf ("%s,%s,%c,%s,=", state->inputs[i], state->inputs[j], op, reg);
			}
		}
		// At x=0 the result is the immediate, except for AND where x must be all ones.
		const ut64 k = value->kind == MBA_MASKED && !value->row[0]? value->row[1 << i]: value->row[0];
		const MbaValue literal = mba_literal (k);
		const char op = mba_match (value, &x, &literal, mask);
		if (op) {
			return r_strbuf_newf ("%s,0x%"PFMT64x",%c,%s,=", state->inputs[i], k, op, reg);
		}
	}
	return NULL;
}

R_IPI RStrBuf *r_anal_esil_mba_filter(RReg *regs, const char *expr, const char *reg) {
	MbaState state = { .gprs = r_reg_regset_get (regs, R_REG_TYPE_GPR) };
	if (!state.gprs || !state.gprs->ht_regs) {
		return NULL;
	}
	MbaReg *target = mba_reg (&state, r_strs_from (reg));
	if (!target) {
		return NULL;
	}
	MbaValue stack[8];
	int depth = 0;
	RStrs input = r_strs_from (expr);
	while (!r_strs_empty (input)) {
		RStrs token;
		r_strs_split (input, ',', &token, &input);
		if (r_strs_empty (token)) {
			return NULL;
		}
		const char ch = *token.a;
		if ((r_strs_len (token) == 1 && strchr ("&|^+-*", ch)) || r_strs_equals_str (token, "<<")) {
			if (depth < 2 || !mba_binary (&stack[depth - 2], &stack[depth - 1], ch, state.mask)) {
				return NULL;
			}
			depth--;
			continue;
		}
		if (depth == R_ARRAY_SIZE (stack)) {
			return NULL;
		}
		if (isdigit ((ut8)ch)) {
			bool error;
			const int base = r_strs_startswith (token, "0x")? 16: 10;
			const ut64 literal = r_strs_tonum (token, base, &error);
			if (error || literal > state.mask || strchr ("uUlL", r_strs_lastch (token))) {
				return NULL;
			}
			stack[depth++] = mba_literal (literal);
			continue;
		}
		MbaReg *slot = mba_reg (&state, token);
		if (!slot) {
			return NULL;
		}
		if (r_strs_equals_str (input, "=") || r_strs_startswith (input, "=,")) {
			// No pending register references may span a write.
			if (depth != 1) {
				return NULL;
			}
			slot->value = stack[--depth];
			if (slot->value.kind == MBA_LITERAL) {
				slot->value.kind = MBA_CONSTANT;
			}
			r_strs_split (input, ',', &token, &input);
			continue;
		}
		if (slot->value.kind == MBA_UNDEFINED) {
			if (state.ninputs == MBA_INPUTS) {
				return NULL;
			}
			slot->value = mba_input (state.ninputs, state.mask);
			state.inputs[state.ninputs++] = slot->item->name;
		}
		stack[depth++] = slot->value;
	}
	return !depth && target->value.ops > 1? mba_result (&state, target): NULL;
}
