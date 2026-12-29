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
} MbaValue;

#define MBA_NODES 256

typedef struct {
	const RRegItem *item;
	ut16 value;
	bool known;
	bool written;
} MbaReg;

typedef struct {
	union {
		ut64 literal;
		const char *input;
	};
	ut16 a, b;
	char op;
} MbaNode;

typedef struct {
	const RRegSet *gprs;
	MbaReg regs[48];
	MbaNode nodes[MBA_NODES];
	int nregs;
	ut16 nnodes;
	const char *inputs[MBA_INPUTS];
	int ninputs;
	int bits;
	ut64 mask;
	bool incomplete;
	bool low_alias;
	bool zero_extend;
} MbaState;

// A row assigns each input either zero or all ones.
static MbaValue mba_input(int index, ut64 mask, int rows) {
	MbaValue value = { .kind = MBA_BOOLEAN };
	int i;
	for (i = 0; i < rows; i++) {
		value.row[i] = (i & (1 << index))? mask: 0;
	}
	return value;
}

static MbaValue mba_literal(ut64 number, int rows) {
	MbaValue value = { .kind = MBA_LITERAL };
	int i;
	for (i = 0; i < rows; i++) {
		value.row[i] = number;
	}
	return value;
}

// In a linear MBA, input column s at bit b contributes -row[s] * 2^b modulo the word size.
static bool mba_binary(MbaValue *src, const MbaValue *dst, char op, ut64 mask, int rows) {
	// ESIL pops the destination first. Only a literal shift count is width-independent.
	if (op == '<') {
		if (src->kind != MBA_LITERAL || src->row[0] >= 64) {
			return false;
		}
		*src = mba_literal (1ULL << src->row[0], rows);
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
	for (i = 0; i < rows; i++) {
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
	src->kind = constant? MBA_CONSTANT: uniform? MBA_BOOLEAN: bitwise? MBA_MASKED: MBA_LINEAR;
	return true;
}

// Only fixed register profile names are accepted. Do not materialize virtual banks.
// When observing the low 32 bits, a wide write/read at the same offset represents
// the same word. Other overlapping writes invalidate the tracked value.
static MbaReg *mba_reg(MbaState *state, RStrs name) {
	int i;
	for (i = 0; i < state->nregs; i++) {
		if (r_strs_equals_str (name, state->regs[i].item->name)) {
			return &state->regs[i];
		}
	}
	char key[16];
	size_t len = r_strs_len (name);
	if (!len || len >= sizeof (key) || state->nregs == R_ARRAY_SIZE (state->regs)
			|| !islower ((ut8)*name.a)) {
		return NULL;
	}
	RStrs ident = r_strs_take_ident (&name);
	if (!r_strs_empty (name)) {
		return NULL;
	}
	memcpy (key, ident.a, len);
	key[len] = 0;
	const RRegItem *ri = ht_pp_find (state->gprs->ht_regs, key, NULL);
	if (!ri || ri->arena != R_REG_TYPE_GPR || ri->ro || ri->is_float
			|| ri->offset < 0 || ri->size < 1 || (ut64)ri->offset + ri->size > (ut64)state->gprs->arena->size * 8) {
		return NULL;
	}
	// Alias low words without conflating narrower flags or partial-register writes.
	if (state->low_alias && state->bits == 32 && ri->type == R_REG_TYPE_GPR
			&& (ri->size == 32 || ri->size == 64) && ri->offset % 8 == 0) {
		for (i = 0; i < state->nregs; i++) {
			const RRegItem *other = state->regs[i].item;
			if (other->type == R_REG_TYPE_GPR && (other->size == 32 || other->size == 64)
					&& other->offset == ri->offset) {
				return &state->regs[i];
			}
		}
	}
	MbaReg *slot = &state->regs[state->nregs++];
	slot->item = ri;
	return slot;
}

static bool mba_word(const MbaState *state, const RRegItem *ri) {
	return ri->type == R_REG_TYPE_GPR && ri->offset % 8 == 0
		&& (ri->size == state->bits || (state->low_alias && state->bits == 32 && ri->size == 64));
}

static bool mba_overlap(const RRegItem *a, const RRegItem *b) {
	return (ut64)a->offset < (ut64)b->offset + b->size
		&& (ut64)b->offset < (ut64)a->offset + a->size;
}

// Zero is opaque, not a constant. Unsupported values may be discarded only if
// the requested register's dependency slice does not reach them.
static ut16 mba_node(MbaState *state, MbaNode node) {
	if (state->nnodes == R_ARRAY_SIZE (state->nodes)) {
		state->incomplete = true;
		return 0;
	}
	state->nodes[state->nnodes] = node;
	return state->nnodes++;
}

static ut16 mba_read(MbaState *state, MbaReg *reg) {
	if (!reg) {
		return 0;
	}
	if (reg->known) {
		return reg->value;
	}
	reg->known = true;
	if (!mba_word (state, reg->item)) {
		return 0;
	}
	int i;
	for (i = 0; i < state->nregs; i++) {
		const MbaReg *other = &state->regs[i];
		if (other != reg && other->written && mba_overlap (other->item, reg->item)) {
			return 0;
		}
	}
	reg->value = mba_node (state, (MbaNode){ .op = 'i', .input = reg->item->name });
	return reg->value;
}

static void mba_write(MbaState *state, MbaReg *reg, ut16 value) {
	int i;
	for (i = 0; i < state->nregs; i++) {
		MbaReg *other = &state->regs[i];
		if (other != reg && mba_overlap (other->item, reg->item)) {
			other->known = true;
			other->value = 0;
		}
	}
	reg->written = reg->known = true;
	reg->value = mba_word (state, reg->item)? value: 0;
}

static ut16 mba_op(MbaState *state, char op, ut16 a, ut16 b) {
	return a && b? mba_node (state, (MbaNode){ .op = op, .a = a, .b = b }): 0;
}

static char mba_match(const MbaValue *value, const MbaValue *x, const MbaValue *y, ut64 mask, int rows) {
	const char *op;
	for (op = "&|^+-"; *op; op++) {
		MbaValue candidate = *x;
		if (mba_binary (&candidate, y, *op, mask, rows) && candidate.kind == value->kind
				&& !memcmp (value->row, candidate.row, rows * sizeof (candidate.row[0]))) {
			return *op;
		}
	}
	return 0;
}

// Build positive and negative terms separately. In ESIL the destination
// operand is popped first, so a negative sum is emitted before the positive.
static bool mba_affine_term(RStrBuf *sum, const char *reg, ut64 coefficient) {
	const bool have = r_strbuf_length (sum) != 0;
	if (have && !r_strbuf_append (sum, ",")) {
		return false;
	}
	if (reg) {
		if (!r_strbuf_append (sum, reg) || (coefficient != 1
				&& !r_strbuf_appendf (sum, ",0x%"PFMT64x",*", coefficient))) {
			return false;
		}
	} else if (!r_strbuf_appendf (sum, "0x%"PFMT64x, coefficient)) {
		return false;
	}
	return !have || r_strbuf_append (sum, ",+");
}

// Recover an affine form by matching its complete signature, not sampled words.
static RStrBuf *mba_affine(const MbaState *state, const MbaValue *value, const char *reg, int original_ops) {
	if (value->kind == MBA_MASKED) {
		return NULL;
	}
	ut64 coef[MBA_INPUTS] = {0};
	const ut64 c = value->row[0], mask = state->mask;
	const ut64 midpoint = mask >> 1;
	int i, j, terms = !!c, ops = 0;
	bool positive = c && c <= midpoint;
	for (i = 0; i < state->ninputs; i++) {
		coef[i] = (c - value->row[1 << i]) & mask;
		if (coef[i]) {
			terms++;
			ops += coef[i] != 1 && coef[i] != mask;
			positive |= coef[i] <= midpoint;
		}
	}
	ops += R_MAX (terms - 1, 0) + (terms && !positive);
	if (ops >= original_ops) {
		return NULL;
	}
	for (i = 0; i < (1 << state->ninputs); i++) {
		ut64 row = c;
		for (j = 0; j < state->ninputs; j++) {
			if (i & (1 << j)) {
				row -= coef[j];
			}
		}
		if ((row & mask) != value->row[i]) {
			return NULL;
		}
	}
	RStrBuf pos = {0}, neg = {0};
	bool ok = true;
	for (i = 0; ok && i < state->ninputs; i++) {
		const ut64 k = coef[i];
		if (k) {
			ok = k > midpoint
				? mba_affine_term (&neg, state->inputs[i], (0 - k) & mask)
				: mba_affine_term (&pos, state->inputs[i], k);
		}
	}
	if (ok && c) {
		ok = c > midpoint? mba_affine_term (&neg, NULL, (0 - c) & mask): mba_affine_term (&pos, NULL, c);
	}
	RStrBuf *result = NULL;
	if (ok) {
		const char *p = r_strbuf_length (&pos)? r_strbuf_get (&pos): "0x0";
		result = r_strbuf_length (&neg)
			? r_strbuf_newf ("%s,%s,-,%s,=", r_strbuf_get (&neg), p, reg)
			: r_strbuf_newf ("%s,%s,=", p, reg);
	}
	r_strbuf_fini (&pos);
	r_strbuf_fini (&neg);
	return result;
}

static RStrBuf *mba_result(const MbaState *state, const MbaValue *value, const char *reg, int original_ops) {
	const ut64 mask = state->mask;
	if (original_ops < 2) {
		return NULL;
	}
	if (value->kind == MBA_CONSTANT || value->kind == MBA_LITERAL) {
		return r_strbuf_newf ("0x%"PFMT64x",%s,=", value->row[0], reg);
	}
	// Any one-operation arithmetic result is affine. Avoid quadratic pair matching.
	if (value->kind == MBA_LINEAR) {
		return mba_affine (state, value, reg, original_ops);
	}
	int i, j;
	for (i = 0; i < state->ninputs; i++) {
		const int rows = 1 << state->ninputs;
		const MbaValue x = mba_input (i, mask, rows);
		if (!memcmp (value->row, x.row, rows * sizeof (x.row[0]))) {
			return r_strbuf_newf ("%s,%s,=", state->inputs[i], reg);
		}
		for (j = 0; j < state->ninputs; j++) {
			const MbaValue y = mba_input (j, mask, rows);
			const char op = mba_match (value, &x, &y, mask, rows);
			if (op) {
				return r_strbuf_newf ("%s,%s,%c,%s,=", state->inputs[i], state->inputs[j], op, reg);
			}
		}
		const ut64 k = value->kind == MBA_MASKED && !value->row[0]? value->row[1 << i]: value->row[0];
		const MbaValue literal = mba_literal (k, rows);
		const char op = mba_match (value, &x, &literal, mask, rows);
		if (op) {
			return r_strbuf_newf ("%s,0x%"PFMT64x",%c,%s,=", state->inputs[i], k, op, reg);
		}
	}
	return mba_affine (state, value, reg, original_ops);
}

// Lower the calculation to 32 bits only when the final full-width assignment
// explicitly copies the low alias into the requested wide register.
static bool mba_final_low_alias(MbaState *state, const RRegItem *target, const char *expr, const char *reg) {
	if (target->size != 64 || !state->low_alias) {
		return false;
	}
	const size_t n = strlen (expr), rn = strlen (reg);
	if (n <= rn + 4 || expr[n - 1] != '=' || expr[n - 2] != ',' || expr[n - rn - 3] != ','
			|| memcmp (expr + n - rn - 2, reg, rn)) {
		return false;
	}
	const char *end = expr + n - rn - 3, *start = end;
	while (start > expr && start[-1] != ',') {
		start--;
	}
	char key[16];
	size_t len = end - start;
	if (!len || len >= sizeof (key)) {
		return false;
	}
	memcpy (key, start, len);
	key[len] = 0;
	const RRegItem *low = ht_pp_find (state->gprs->ht_regs, key, NULL);
	return low && low->type == R_REG_TYPE_GPR && low->arena == target->arena
		&& low->size == 32 && low->offset == target->offset;
}


// Definitions precede their consumers. Mark just the target's dependency cone,
// then evaluate signatures in definition order; dead inputs consume no rows.
static RStrBuf *mba_slice(MbaState *state, ut16 root, const char *reg) {
	if (!root) {
		return NULL;
	}
	bool live[MBA_NODES] = {0};
	int i, ops = 0, inputs = 0;
	live[root] = true;
	for (i = root; i > 0; i--) {
		if (live[i]) {
			const MbaNode *n = &state->nodes[i];
			if (n->op == 'i' && ++inputs > MBA_INPUTS) {
				return NULL;
			}
			if (n->a) {
				live[n->a] = true;
				live[n->b] = true;
				ops++;
			}
		}
	}
	if (ops < 2) {
		return NULL;
	}
	const int rows = 1 << inputs;
	MbaValue values[MBA_NODES];
	for (i = 1; i <= root; i++) {
		if (!live[i]) {
			continue;
		}
		const MbaNode *n = &state->nodes[i];
		if (n->op == 'i') {
			if (state->ninputs == MBA_INPUTS) {
				return NULL;
			}
			values[i] = mba_input (state->ninputs, state->mask, rows);
			state->inputs[state->ninputs++] = n->input;
		} else if (n->op == 'n') {
			values[i] = mba_literal (n->literal & state->mask, rows);
		} else {
			values[i] = values[n->a];
			if (n->op == '<') {
				// Count must be a literal and must not be truncated to the target word.
				if (state->nodes[n->a].op != 'n' || state->nodes[n->a].literal >= 64) {
					return NULL;
				}
				values[i] = mba_literal (state->nodes[n->a].literal, rows);
			}
			if (!mba_binary (&values[i], &values[n->b], n->op, state->mask, rows)) {
				return NULL;
			}
		}
	}
	const MbaValue *result = &values[root];
	if (!state->zero_extend || result->kind == MBA_CONSTANT || result->kind == MBA_LITERAL) {
		return mba_result (state, result, reg, ops);
	}
	// Charge the explicit zero-extension mask against the operation budget.
	RStrBuf *out = mba_result (state, result, reg, ops - 1);
	if (!out) {
		return NULL;
	}
	const char *expr = r_strbuf_get (out);
	const size_t n = strlen (expr), suffix = strlen (reg) + 3;
	RStrBuf *wide = NULL;
	if (n > suffix && n - suffix <= INT_MAX) {
		wide = r_strbuf_newf ("%.*s,0xffffffff,&,%s,=", (int)(n - suffix), expr, reg);
	}
	r_strbuf_free (out);
	return wide;
}

typedef struct {
	MbaReg *reg;
	ut16 value;
} MbaOperand;

static ut16 operand_value(MbaState *state, MbaOperand op) {
	return op.reg? mba_read (state, op.reg): op.value;
}

R_IPI RStrBuf *r_anal_esil_mba_filter(RReg *regs, const char *expr, const char *reg) {
	// Control flow is outside this straight-line slice. Scalar memory values
	// below remain opaque: only normal-completion register results independent
	// of all loads can be simplified; no memory effects or faults are claimed.
	if (strchr (expr, '{')) {
		return NULL;
	}
	MbaState state = { .gprs = r_reg_regset_get (regs, R_REG_TYPE_GPR), .nnodes = 1,
		.low_alias = (regs->endian & R_SYS_ENDIAN_BIG) != R_SYS_ENDIAN_BIG };
	if (!state.gprs || !state.gprs->ht_regs || !state.gprs->arena) {
		return NULL;
	}
	MbaReg *target = mba_reg (&state, r_strs_from (reg));
	if (!target || (target->item->size != 32 && target->item->size != 64)
		|| target->item->type != R_REG_TYPE_GPR || target->item->offset % 8) {
		return NULL;
	}
	state.zero_extend = mba_final_low_alias (&state, target->item, expr, reg);
	state.bits = state.zero_extend? 32: target->item->size;
	state.mask = r_num_bitmask (state.bits);
	MbaOperand stack[32];
	int depth = 0;
	RStrs input = r_strs_from (expr);
	while (!r_strs_empty (input) && !state.incomplete) {
		RStrs token;
		r_strs_split (input, ',', &token, &input);
		if (r_strs_empty (token)) {
			return NULL;
		}
		const char ch = *token.a;
		size_t len = r_strs_len (token);
		bool supported = (len == 1 && strchr ("&|^+-*", ch)) || r_strs_equals_str (token, "<<");
		bool compound = len == 2 && token.a[1] == '=' && strchr ("&|^+-*", ch);
		if (supported || compound || r_strs_equals_str (token, "=") || r_strs_equals_str (token, ":=")) {
			if (depth < 2) {
				return NULL;
			}
			MbaOperand b = stack[--depth], a = stack[--depth];
			ut16 n = operand_value (&state, a);
			if (supported || compound) {
				n = mba_op (&state, ch, n, operand_value (&state, b));
			}
			if (supported) {
				stack[depth++] = (MbaOperand){ .value = n };
			} else {
				if (!b.reg) {
					return NULL;
				}
				mba_write (&state, b.reg, n);
			}
			continue;
		}
		// These existing ESIL operators affect only the stack and hidden flag
		// state. Their values are opaque, never used as an assumed constant.
		if (len == 2 && ch == '$' && strchr ("zpcbos", token.a[1])) {
			int pop = !strchr ("zp", token.a[1]);
			if (depth < pop || depth - pop == R_ARRAY_SIZE (stack)) {
				return NULL;
			}
			depth -= pop;
			stack[depth++] = (MbaOperand){0};
			continue;
		}
		if (r_strs_equals_str (token, "!")) {
			if (!depth) {
				return NULL;
			}
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (r_strs_equals_str (token, "==")) {
			if (depth < 2) {
				return NULL;
			}
			depth -= 2;
			continue;
		}
		// Existing scalar ESIL peek/poke stack effects. Never reuse or equate
		// two loads, even at the same address; memory aliasing is not analyzed.
		if (len == 3 && ch == '[' && token.a[2] == ']' && strchr ("12348", token.a[1])) {
			if (!depth) {
				return NULL;
			}
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (len == 4 && ch == '=' && token.a[1] == '[' && token.a[3] == ']'
				&& strchr ("12348", token.a[2])) {
			if (depth < 2) {
				return NULL;
			}
			depth -= 2;
			continue;
		}
		// Unknown pure results may be dropped from the target slice. No control,
		// memory or potentially trapping division/modulo operation is ignored.
		if (r_strs_equals_str (token, ">>") || r_strs_equals_str (token, "LSR")
				|| r_strs_equals_str (token, "ASR") || r_strs_equals_str (token, "ROR")
				|| r_strs_equals_str (token, "ROL") || r_strs_equals_str (token, "<")
				|| r_strs_equals_str (token, ">") || r_strs_equals_str (token, "<=")
				|| r_strs_equals_str (token, ">=")) {
			if (depth < 2) {
				return NULL;
			}
			depth--;
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (r_strs_equals_str (token, "NUM")) {
			if (!depth) {
				return NULL;
			}
			stack[depth - 1] = (MbaOperand){ .value = operand_value (&state, stack[depth - 1]) };
			continue;
		}
		if (r_strs_equals_str (token, "SWAP") || r_strs_equals_str (token, "ROT")) {
			int n = *token.a == 'S'? 2: 3;
			if (depth < n) {
				return NULL;
			}
			const MbaOperand first = stack[depth - n];
			int j;
			for (j = depth - n; j < depth - 1; j++) {
				stack[j] = stack[j + 1];
			}
			stack[depth - 1] = first;
			continue;
		}
		if (r_strs_equals_str (token, "POP")) {
			if (!depth) {
				return NULL;
			}
			depth--;
			continue;
		}
		if (r_strs_equals_str (token, "DUP")) {
			if (!depth || depth == R_ARRAY_SIZE (stack)) {
				return NULL;
			}
			stack[depth] = stack[depth - 1];
			depth++;
			continue;
		}
		if (depth == R_ARRAY_SIZE (stack)) {
			return NULL;
		}
		if (isdigit ((ut8)ch) || r_strs_equals_str (token, "-1")) {
			bool negative = ch == '-';
			RStrs magnitude = token;
			magnitude.a += negative;
			bool error;
			const int base = r_strs_startswith (magnitude, "0x")? 16: 10;
			ut64 literal = r_strs_tonum (magnitude, base, &error);
			if (error || strchr ("uUlL", r_strs_lastch (token))) {
				return NULL;
			}
			stack[depth++] = (MbaOperand){ .value = mba_node (&state, (MbaNode){
				.op = 'n', .literal = negative? 0 - literal: literal }) };
			continue;
		}
		MbaReg *slot = mba_reg (&state, token);
		if (!slot) {
			return NULL;
		}
		stack[depth++] = (MbaOperand){ .reg = slot };
	}
	return !state.incomplete && !depth && target->written? mba_slice (&state, target->value, reg): NULL;
}
