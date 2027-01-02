/* radare - LGPL - Copyright 2026 */

#include <r_anal_priv.h>

#define MBA_NODES 256
#define MBA_TERMS 256
#define MBA_CUT 16
#define MBA_PACKED_INPUTS 6
#define MBA_PACKED_MIN_OPS 8
#define MBA_PRODUCTS 4096
#define MBA_STACK 32
#define MBA_STEPS 512
#define MBA_BRANCH_BITS 3
#define MBA_PATHS (1 << MBA_BRANCH_BITS)

typedef struct {
	const RRegItem *item;
	ut16 value, initial;
	ut8 word, length;
	bool written;
} MbaReg;

typedef struct {
	union {
		ut64 literal;
		const char *input;
	};
	ut16 a, b, next;
	ut8 cost;
	char op;
} MbaNode;

// The fallback projects the operand stack, retaining the original token order.
// Register names are resolved at consumption, not when pushed onto the stack.
typedef enum {
	MBA_VALUE, MBA_UNARY, MBA_BINARY, MBA_STORE, MBA_LOAD, MBA_ASSIGN,
	MBA_FLAG, MBA_CMP, MBA_IF, MBA_ELSE, MBA_END, MBA_POP, MBA_DUP, MBA_SWAP, MBA_ROT, MBA_LONG
} MbaEffect;

typedef struct {
	RStrs token;
	ut64 reads;
	ut8 effect, dst, preserved;
	bool keep;
} MbaStep;

typedef struct {
	const RRegSet *gprs;
	MbaReg regs[48];
	MbaStep *trace;
	int nsteps;
	bool complete, partial; // A parsed path can still omit a live arm.
	MbaNode nodes[MBA_NODES];
	ut16 literals[32];
	int nregs;
	ut16 nnodes;
	ut16 roots[MBA_PATHS], ends[MBA_PATHS];
	ut16 predicates[MBA_PATHS][MBA_BRANCH_BITS];
	ut8 false_arms[MBA_PATHS];
	const char *guards[MBA_BRANCH_BITS];
	ut8 npaths, nguards, decisions;
	int bits;
	int budget;
	ut64 mask;
	bool guarded;
	bool incomplete;
	bool low_alias;
	bool zero_extend;
	bool stack_order;
	bool project;
	bool memory;
	bool opaque;
	bool *try_dfg;
	ut8 writes[MBA_NODES];
} MbaState;

// Only fixed register profile names are accepted. Do not materialize virtual banks.
// When observing the low 32 bits, a wide write/read at the same offset represents
// the same word. Other overlapping writes invalidate the tracked value.
static MbaReg *mba_reg(MbaState *state, RStrs name) {
	char key[16];
	const size_t len = r_strs_len (name);
	if (!len || len >= sizeof (key) || !islower ((ut8)*name.a)) {
		return NULL;
	}
	int i;
	for (i = 0; i < state->nregs; i++) {
		MbaReg *r = &state->regs[i];
		if (len == r->length && *name.a == *r->item->name && !memcmp (name.a, r->item->name, len)) {
			return r;
		}
	}
	if (state->nregs == R_ARRAY_SIZE (state->regs)) {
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
			|| ri->offset < 0 || ri->size < 1 || ri->size > 64 || (ut64)ri->offset + ri->size > (ut64)state->gprs->arena->size * 8) {
		return NULL;
	}
	// Share symbolic low words, but keep the original widths for liveness.
	int word = state->nregs;
	if (state->low_alias && state->bits == 32 && ri->type == R_REG_TYPE_GPR
			&& (ri->size == 32 || ri->size == 64) && ri->offset % 8 == 0) {
		for (i = 0; i < state->nregs; i++) {
			const RRegItem *other = state->regs[i].item;
			if (other->type == R_REG_TYPE_GPR && (other->size == 32 || other->size == 64)
					&& other->offset == ri->offset) {
				word = state->regs[i].word;
				break;
			}
		}
	}
	MbaReg *slot = &state->regs[state->nregs++];
	slot->item = ri;
	slot->word = word;
	slot->length = len;
	return slot;
}

static bool mba_word(const MbaState *state, const RRegItem *ri) {
	return ri->type == R_REG_TYPE_GPR && ri->offset % 8 == 0
		&& (ri->size == state->bits || (state->low_alias
			&& (ri->size == 8 || ri->size == 16 || ri->size == 32 || ri->size == 64)));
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

static ut16 mba_literal(MbaState *state, ut64 value) {
	ut16 *id = &state->literals[value % R_ARRAY_SIZE (state->literals)];
	if (!*id || state->nodes[*id].literal != value) {
		*id = mba_node (state, (MbaNode){ .op = 'n', .literal = value });
	}
	return *id;
}

static ut16 mba_op(MbaState *state, char op, ut16 a, ut16 b);

enum {
	MBA_TEMPORARY = 1,
	MBA_IMPLICIT = 2
};

// An implicit truncation is not an operation paid for by the input program.
static ut16 mba_narrow(MbaState *state, ut16 value, int width) {
	ut16 id = mba_op (state, '&', value, mba_literal (state, r_num_bitmask (width)));
	state->writes[id] |= MBA_IMPLICIT;
	return id;
}

static ut16 mba_read(MbaState *state, MbaReg *reg) {
	if (!reg) {
		return 0;
	}
	if (reg->value || !mba_word (state, reg->item)) {
		return reg->value;
	}
	bool modified = reg->written;
	int i;
	for (i = 0; i < state->nregs; i++) {
		const MbaReg *other = &state->regs[i];
		if (other != reg && other->written && mba_overlap (other->item, reg->item)) {
			// Only a containing definition at the same little-endian offset
			// can supply the complete narrow value after a write.
			if (state->low_alias && other->value && other->item->offset == reg->item->offset
					&& other->item->size >= reg->item->size) {
				reg->value = mba_narrow (state, other->value, reg->item->size);
				return reg->value;
			}
			modified = true;
		}
	}
	if (modified) {
		return 0;
	}
	// Tie low reads to a known full-width input (e.g. eax ^ rax).
	MbaReg *input = reg;
	if (state->low_alias && reg->item->size < state->bits) {
		for (i = 0; i < state->nregs; i++) {
			const RRegItem *ri = state->regs[i].item;
			if (ri->type == R_REG_TYPE_GPR && ri->offset == reg->item->offset && ri->size == state->bits) {
				input = &state->regs[i];
				break;
			}
		}
	}
	if (!input->initial) {
		input->initial = mba_node (state, (MbaNode){ .op = 'i', .input = input->item->name });
	}
	reg->value = input == reg? input->initial: mba_narrow (state, input->initial, reg->item->size);
	return reg->value;
}

static void mba_write(MbaState *state, MbaReg *reg, ut16 value, bool materialized) {
	int i;
	for (i = 0; i < state->nregs; i++) {
		MbaReg *other = &state->regs[i];
		if (other != reg && mba_overlap (other->item, reg->item)) {
			other->value = 0;
		}
	}
	reg->written = true;
	if (!mba_word (state, reg->item)) {
		value = 0;
	} else if (value && reg->item->size < state->bits) {
		value = mba_narrow (state, value, reg->item->size);
	}
	reg->value = value;
	if (materialized) {
		state->writes[value] |= MBA_TEMPORARY;
	}
}

static bool mba_eval(char op, ut64 a, ut64 b, ut64 *result) {
	switch (op) {
	case '+': *result = b + a; break;
	case '-': *result = b - a; break;
	case '*': *result = b * a; break;
	case '&': *result = b & a; break;
	case '|': *result = b | a; break;
	case '^': *result = b ^ a; break;
	case '<': *result = a < 64? b << a: 0; break;
	case '>': *result = a < 64? b >> a: 0; break;
	default: return false;
	}
	return true;
}

static ut16 mba_op(MbaState *state, char op, ut16 a, ut16 b) {
	if (!a || !b) {
		return 0;
	}
	MbaNode n = { .op = op, .a = a, .b = b };
	// Keep the edges of folded constants for the cost model.
	const MbaNode *lhs = &state->nodes[a], *rhs = &state->nodes[b];
	if ((op == '<' || op == '>') && lhs->op == 'n' && lhs->literal >= 64) {
		// ESIL saturates logical shifts; it does not mask the shift count.
		if (state->bits != 64) {
			return 0;
		}
		n.op = 'n';
	} else if (lhs->op == 'n' && rhs->op == 'n') {
		if (!mba_eval (op, lhs->literal, rhs->literal, &n.literal)) {
			return 0;
		}
		n.op = 'n';
	} else {
		const int cost = 1 + state->nodes[a].cost + state->nodes[b].cost;
		n.cost = R_MIN (cost, UT8_MAX);
	}
	return mba_node (state, n);
}

// A term is coefficient * (mask & atom[i] & atom[j] & ...), modulo 2^bits.
// Atoms are entire words. In particular a carry-producing subexpression
// becomes a single atom before a Boolean operation inspects its bits.
typedef struct {
	ut64 factors;
	ut64 mask;
	ut64 coefficient;
} MbaTerm;

typedef struct {
	ut64 constant;
	ut16 first, count;
	ut16 best;
	ut8 xor_def;
	bool columns;
} MbaForm;

typedef struct {
	MbaNode nodes[MBA_NODES];
	ut16 heads[MBA_NODES];
	ut16 atoms[64];
	ut8 index[MBA_NODES];
	MbaTerm *terms;
	ut64 mask;
	ut16 nnodes, natoms;
	int budget;
	bool failed;
} MbaAlgebra;

// Intern by structural equality. Hashes only select the chain to search.
static ut16 mba_intern(MbaAlgebra *alg, char op, ut16 a, ut16 b, ut64 literal) {
	const bool literal_a = alg->nodes[a].op == 'n';
	const bool literal_b = alg->nodes[b].op == 'n';
	if (op != '-' && op != '<' && op != '>' && (literal_a == literal_b? a > b: literal_a)) {
		const ut16 tmp = a;
		a = b;
		b = tmp;
	}
	const ut8 slot = op * 31 + a * 17 + b + literal + (literal >> 32);
	ut16 i;
	for (i = alg->heads[slot]; i; i = alg->nodes[i].next) {
		const MbaNode *n = &alg->nodes[i];
		if (n->op == op && n->a == a && n->b == b && n->literal == literal) {
			return i;
		}
	}
	if (alg->nnodes == MBA_NODES) {
		alg->failed = true;
		return 0;
	}
	i = alg->nnodes++;
	const int cost = a? 1 + alg->nodes[a].cost + alg->nodes[b].cost: 0;
	alg->nodes[i] = (MbaNode){ .op = op, .a = a, .b = b, .literal = literal,
		.next = alg->heads[slot], .cost = R_MIN (cost, UT8_MAX) };
	alg->heads[slot] = i;
	return i;
}

static ut16 mba_number(MbaAlgebra *alg, ut64 value) {
	return mba_intern (alg, 'n', 0, 0, value & alg->mask);
}

static ut64 mba_atom(MbaAlgebra *alg, ut16 id) {
	if (!alg->index[id]) {
		if (alg->natoms == R_ARRAY_SIZE (alg->atoms)) {
			alg->failed = true;
			return 0;
		}
		alg->atoms[alg->natoms++] = id;
		alg->index[id] = alg->natoms;
	}
	return 1ULL << (alg->index[id] - 1);
}

static void mba_accumulate(MbaAlgebra *alg, MbaForm *sum, MbaTerm t) {
	t.coefficient &= alg->mask;
	if (!t.coefficient || !t.mask || alg->failed) {
		return;
	}
	MbaTerm *terms = alg->terms + sum->first;
	int i;
	for (i = 0; i < sum->count; i++) {
		if (terms[i].factors == t.factors && terms[i].mask == t.mask) {
			terms[i].coefficient = (terms[i].coefficient + t.coefficient) & alg->mask;
			if (!terms[i].coefficient) {
				sum->count--;
				terms[i] = terms[sum->count];
			}
			return;
		}
	}
	if (sum->first + sum->count == MBA_TERMS) {
		alg->failed = true;
		return;
	}
	terms[sum->count++] = t;
}

static void mba_add_form(MbaAlgebra *alg, MbaForm *sum, const MbaForm *src, ut64 scale) {
	sum->constant = (sum->constant + scale * src->constant) & alg->mask;
	int i;
	for (i = 0; i < src->count; i++) {
		MbaTerm t = alg->terms[src->first + i];
		t.coefficient *= scale;
		mba_accumulate (alg, sum, t);
	}
}

static ut16 mba_word_term(MbaAlgebra *alg, MbaTerm term) {
	ut64 bits = term.factors;
	ut16 id = 0;
	while (bits) {
		const ut16 next = alg->atoms[r_bits_ctz64 (bits)];
		id = id? mba_intern (alg, '&', id, next, 0): next;
		bits &= bits - 1;
	}
	if (term.mask != alg->mask) {
		id = mba_intern (alg, '&', id, mba_number (alg, term.mask), 0);
	}
	return id;
}

static MbaTerm mba_column(MbaAlgebra *alg, const MbaForm *p, int i) {
	if (!p->columns) {
		return (MbaTerm){ mba_atom (alg, p->best), alg->mask, 1 };
	}
	return i < p->count? alg->terms[p->first + i]: (MbaTerm){ 0, p->constant, 1 };
}

// Column product distributes only over forms proved bit-local. Union of
// factors is idempotent here; it is NOT idempotent in a word product.
static void mba_intersect(MbaAlgebra *alg, MbaForm *p, const MbaForm *a, const MbaForm *b, ut64 scale) {
	const int na = a->columns? a->count + !!a->constant: 1;
	const int nb = b->columns? b->count + !!b->constant: 1;
	alg->budget -= na * nb;
	if (alg->budget < 0) {
		alg->failed = true;
		return;
	}
	int i, j;
	for (i = 0; i < na; i++) {
		const MbaTerm x = mba_column (alg, a, i);
		for (j = 0; j < nb; j++) {
			const MbaTerm y = mba_column (alg, b, j);
			MbaTerm t = { x.factors | y.factors, x.mask & y.mask, x.coefficient * y.coefficient * scale };
			if (!t.factors) {
				p->constant = (p->constant + t.mask * scale) & alg->mask;
				continue;
			}
			// Choose one polarity per complementary mask: x&m = x - (x&~m).
			if (t.mask != alg->mask && t.mask > (alg->mask >> 1)) {
				mba_accumulate (alg, p, (MbaTerm){ t.factors, alg->mask, t.coefficient });
				t.mask ^= alg->mask;
				t.coefficient = 0 - t.coefficient;
			}
			mba_accumulate (alg, p, t);
		}
	}
}

// Ordinary multiplication is convolution over whole words, including squares.
static void mba_product(MbaAlgebra *alg, MbaForm *p, const MbaForm *a, const MbaForm *b) {
	mba_add_form (alg, p, a, b->constant);
	mba_add_form (alg, p, b, a->constant);
	p->constant = (a->constant * b->constant) & alg->mask;
	alg->budget -= a->count * b->count;
	if (alg->budget < 0) {
		alg->failed = true;
		return;
	}
	int i, j;
	for (i = 0; i < a->count && b->count && !alg->failed; i++) {
		MbaTerm x = alg->terms[a->first + i];
		const ut16 u = mba_word_term (alg, x);
		for (j = 0; j < b->count; j++) {
			MbaTerm y = alg->terms[b->first + j];
			const ut16 id = mba_intern (alg, '*', u, mba_word_term (alg, y), 0);
			mba_accumulate (alg, p, (MbaTerm){ mba_atom (alg, id), alg->mask, x.coefficient * y.coefficient });
		}
	}
}

// When all nonconstant terms have the same intersection, the two endpoints
// determine every column, but only for a proved bit-local form.
static ut16 mba_boolean_mask(MbaAlgebra *alg, const MbaForm *p) {
	const MbaTerm *terms = alg->terms + p->first;
	const ut64 zero = p->constant;
	ut64 ones = zero;
	int i;
	for (i = 0; i < p->count; i++) {
		if (terms[i].factors != terms[0].factors) {
			return 0;
		}
		ones += terms[i].mask * terms[i].coefficient;
	}
	ones &= alg->mask;
	if (zero == ones) {
		return mba_number (alg, zero);
	}
	const ut16 x = mba_word_term (alg, (MbaTerm){ terms[0].factors, alg->mask, 1 });
	if (!zero) {
		return ones == alg->mask? x: mba_intern (alg, '&', x, mba_number (alg, ones), 0);
	}
	if (ones == alg->mask || (ones ^ zero) == alg->mask) {
		return mba_intern (alg, ones == alg->mask? '|': '^', x, mba_number (alg, zero), 0);
	}
	return 0;
}

// Invert the column expansion a+b-k*(a&b) for k=1 or 2.
static ut16 mba_boolean_pair(MbaAlgebra *alg, const MbaForm *p) {
	if (p->count != 3) {
		return 0;
	}
	const MbaTerm *terms = alg->terms + p->first;
	int i;
	for (i = 0; i < 3; i++) {
		const MbaTerm t = terms[i];
		const MbaTerm a = terms[(i + 1) % 3], b = terms[(i + 2) % 3];
		const ut64 k = a.coefficient;
		if (k == b.coefficient && t.factors == (a.factors | b.factors) && t.mask == (a.mask & b.mask)) {
			const ut64 neg = (0 - t.coefficient) & alg->mask;
			if (neg != k && neg != ((2 * k) & alg->mask)) {
				continue;
			}
			const ut16 x = mba_word_term (alg, a);
			ut16 id = mba_intern (alg, neg == k? '|': '^', x, mba_word_term (alg, b), 0);
			if (k != 1) {
				id = mba_intern (alg, '*', id, mba_number (alg, k), 0);
			}
			return p->constant? mba_intern (alg, '+', id, mba_number (alg, p->constant), 0): id;
		}
	}
	return 0;
}

// Compare the original operation on reduced children against the expanded
// form. Charge repeated uses in the emitted tree, not just distinct nodes.
static ut16 mba_extract(MbaAlgebra *alg, const MbaForm *p, ut16 best) {
	if (!p->count) {
		return mba_number (alg, p->constant);
	}
	const MbaTerm t = alg->terms[p->first];
	if (p->count == 1 && !p->constant && t.coefficient == 1 && t.mask == alg->mask
			&& !(t.factors & (t.factors - 1))) {
		return alg->atoms[r_bits_ctz64 (t.factors)];
	}
	if (alg->nodes[best].cost == 1 && p->columns) {
		return best;
	}
	if (p->count == 1 && p->constant > (alg->mask >> 1) && t.coefficient == p->constant) {
		const ut16 x = mba_word_term (alg, t);
		ut16 id = mba_intern (alg, '^', x, mba_number (alg, alg->mask), 0);
		if (p->constant != alg->mask) {
			id = mba_intern (alg, '*', id, mba_number (alg, 0 - p->constant), 0);
		}
		if (alg->nodes[id].cost < alg->nodes[best].cost) {
			return id;
		}
	}
	const ut16 masked = p->columns? mba_boolean_mask (alg, p): 0;
	if (masked && alg->nodes[masked].cost < alg->nodes[best].cost) {
		best = masked;
	}
	const ut16 pair = mba_boolean_pair (alg, p);
	if (pair && alg->nodes[pair].cost < alg->nodes[best].cost) {
		best = pair;
	}
	if (p->count + !!p->constant > alg->nodes[best].cost + 1) {
		return best;
	}
	// Factor a common scale without division in the modular ring.
	ut64 scale = t.coefficient;
	int i;
	if (p->constant || p->count < 2 || scale == alg->mask) {
		scale = 1;
	}
	for (i = 1; scale != 1 && i < p->count; i++) {
		if (alg->terms[p->first + i].coefficient != scale) {
			scale = 1;
		}
	}
	ut16 sums[2] = {0};
	for (i = 0; i < p->count + !!p->constant; i++) {
		const bool number = i == p->count;
		const MbaTerm *t = number? NULL: &alg->terms[p->first + i];
		const ut64 coefficient = scale != 1? 1: number? p->constant: t->coefficient;
		const bool negative = coefficient > (alg->mask >> 1);
		const ut64 k = negative? (0 - coefficient) & alg->mask: coefficient;
		ut16 id = number? mba_number (alg, k): mba_word_term (alg, *t);
		if (!number && k != 1) {
			id = mba_intern (alg, '*', id, mba_number (alg, k), 0);
		}
		ut16 sum = sums[negative];
		sums[negative] = sum? mba_intern (alg, '+', sum, id, 0): id;
	}
	ut16 id = sums[0]? sums[0]: mba_number (alg, 0);
	if (sums[1]) {
		id = mba_intern (alg, '-', sums[1], id, 0);
	}
	if (scale != 1) {
		id = mba_intern (alg, '*', id, mba_number (alg, scale), 0);
	}
	return alg->nodes[id].cost <= alg->nodes[best].cost? id: best;
}

static bool mba_emit(const MbaNode *nodes, ut16 id, RStrBuf *out, int depth) {
	const MbaNode *n = &nodes[id];
	if (n->op == 'n') {
		if (n->literal == UT64_MAX) {
			return r_strbuf_append (out, "-1");
		}
		return r_strbuf_appendf (out, "0x%"PFMT64x, n->literal);
	}
	if (n->op == 'i') {
		return r_strbuf_append (out, n->input);
	}
	// Use the ESIL alias rather than a command redirection when replayed via ae.
	const char suffix[] = { ',', n->op, '<' };
	return depth < MBA_STACK && mba_emit (nodes, n->a, out, depth + 1)
		&& r_strbuf_append (out, ",") && mba_emit (nodes, n->b, out, depth + 1)
		&& (n->op == '>'? r_strbuf_append (out, ",LSR"): r_strbuf_append_n (out, suffix, n->op == '<'? 3: 2));
}

// Reuse a prior form before paying for a column product. In particular,
// long XOR chains need not expand into exponentially many intersections.
static const MbaForm *mba_reuse(const MbaState *state, const MbaForm *forms, char op, const MbaForm *a, const MbaForm *b, ut64 need) {
	if (op == '&' && (a->best == b->best || (!b->count && !(~b->constant & need)))) {
		return a;
	}
	if ((op == '|' && a->best == b->best) || ((op == '|' || op == '^') && !b->count && !(b->constant & need))) {
		return a;
	}
	if (op == '^' && a->xor_def) {
		const MbaNode *n = &state->nodes[a->xor_def];
		if (forms[n->a].best == b->best) {
			return &forms[n->b];
		}
		if (forms[n->b].best == b->best) {
			return &forms[n->a];
		}
	}
	return NULL;
}

// For large uniform linear cones, transpose the evaluation. Propagate
// arithmetic weights backwards once, then evaluate all Boolean columns
// in parallel. A bit set in the truth table denotes the word -1.
static ut16 mba_packed(MbaAlgebra *alg, const MbaState *state, const bool *live, ut16 root, int inputs) {
	ut64 weight[MBA_NODES] = {0};
	bool column[MBA_NODES] = {0};
	weight[root] = 1;
	int i, j;
	for (i = root; i > 0; i--) {
		if (!live[i]) {
			continue;
		}
		const MbaNode *n = &state->nodes[i];
		if (n->op == 'i') {
			continue;
		}
		if (n->op == 'n') {
			const ut64 value = n->literal & alg->mask;
			if (column[i] && value && value != alg->mask) {
				return 0;
			}
			continue;
		}
		if (n->op == '&' || n->op == '|' || n->op == '^') {
			column[n->a] = column[n->b] = true;
			continue;
		}
		if (column[i]) {
			return 0;
		}
		const MbaNode *a = &state->nodes[n->a], *b = &state->nodes[n->b];
		if (n->op == '+' || n->op == '-') {
			weight[n->a] += n->op == '+'? weight[i]: 0 - weight[i];
			weight[n->b] += weight[i];
		} else if (n->op == '*' && a->op == 'n') {
			weight[n->b] += weight[i] * a->literal;
		} else if (n->op == '*' && b->op == 'n') {
			weight[n->a] += weight[i] * b->literal;
		} else if (n->op == '<' && a->op == 'n' && !a->a && a->literal < 64) {
			weight[n->b] += weight[i] << a->literal;
		} else {
			return 0;
		}
	}
	ut64 truth[MBA_NODES], coeff[1 << MBA_PACKED_INPUTS] = {0};
	const int rows = 1 << inputs;
	MbaForm p = {0};
	for (i = 1; i <= root; i++) {
		if (!live[i]) {
			continue;
		}
		const MbaNode *n = &state->nodes[i];
		ut64 bits = 0;
		switch (n->op) {
		case 'i': {
			const int stride = 1 << alg->natoms;
			for (j = stride; j < rows; j += 2 * stride) {
				bits |= ((1ULL << stride) - 1) << j;
			}
			alg->atoms[alg->natoms++] = alg->nnodes;
			alg->nodes[alg->nnodes++] = *n;
			break;
		}
		case 'n':
			p.constant += weight[i] * n->literal;
			truth[i] = (n->literal & alg->mask)? UT64_MAX: 0;
			continue;
		case '&': bits = truth[n->a] & truth[n->b]; break;
		case '|': bits = truth[n->a] | truth[n->b]; break;
		case '^': bits = truth[n->a] ^ truth[n->b]; break;
		default: continue;
		}
		truth[i] = bits;
		if (weight[i]) {
			for (j = 0; j < rows; j++) {
				if (bits & (1ULL << j)) {
					coeff[j] -= weight[i];
				}
			}
		}
	}
	// Subset Möbius inversion yields the same AND basis as sparse products.
	for (i = 1; i < rows; i *= 2) {
		for (j = 0; j < rows; j++) {
			if (j & i) {
				coeff[j] -= coeff[j ^ i];
			}
		}
	}
	p.constant = (p.constant + coeff[0]) & alg->mask;
	for (i = 1; i < rows; i++) {
		mba_accumulate (alg, &p, (MbaTerm){ i, alg->mask, 0 - coeff[i] });
	}
	return mba_extract (alg, &p, 0);
}

// A consumer may observe just a few bits. At joins take the union, not
// the intersection: DUP and temporaries can feed differently masked uses.
static void mba_demand(const MbaState *state, ut64 *need, ut16 root) {
	need[root] = state->mask;
	int i;
	for (i = root; i > 0; i--) {
		const MbaNode *n = &state->nodes[i];
		const ut64 bits = need[i];
		if (!bits || !n->a || n->op == 'n') {
			continue;
		}
		const MbaNode *a = &state->nodes[n->a], *b = &state->nodes[n->b];
		ut64 x = bits, y = bits;
		switch (n->op) {
		case '&':
		case '|':
			if (a->op == 'n') {
				y &= n->op == '&'? a->literal: ~a->literal;
			}
			if (b->op == 'n') {
				x &= n->op == '&'? b->literal: ~b->literal;
			}
			break;
		case '+':
		case '-':
		case '*':
			// Carries and borrows depend on the entire lower prefix.
			x = y = UT64_MAX >> r_bits_clz64 (bits);
			if (n->op == '*') {
				if (a->op == 'n' && a->literal) {
					y >>= r_bits_ctz64 (a->literal);
				}
				if (b->op == 'n' && b->literal) {
					x >>= r_bits_ctz64 (b->literal);
				}
			}
			break;
		case '<':
		case '>':
			x = y = state->mask;
			if (a->op == 'n' && a->literal < 64) {
				y = n->op == '<'? bits >> a->literal: bits << a->literal;
			}
			break;
		}
		need[n->a] |= x;
		need[n->b] |= y;
	}
}

// Collect individual input bits, not words. No statistical acceptance.
static int mba_support(const MbaState *state, const ut64 *need, ut16 root, ut8 *input, ut64 *toggle) {
	int i, n = 0;
	for (i = 1; i <= root; i++) {
		if (state->nodes[i].op != 'i') {
			continue;
		}
		ut64 bits = need[i];
		while (bits) {
			if (n == MBA_PACKED_INPUTS) {
				return -1;
			}
			input[n] = i;
			toggle[n++] = bits & (0 - bits);
			bits &= bits - 1;
		}
	}
	return n;
}

static bool mba_eval_needed(const MbaState *state, const ut64 *need, ut16 root, ut64 *values) {
	int i;
	for (i = 1; i <= root; i++) {
		if (!need[i]) {
			continue;
		}
		const MbaNode *op = &state->nodes[i];
		if (op->op == 'n') {
			values[i] = op->literal;
		} else if (op->op != 'i' && !mba_eval (op->op, values[op->a], values[op->b], &values[i])) {
			return false;
		}
	}
	return true;
}

// Small cones can depend on just a handful of individual input bits,
// including carry-dependent bits. Enumerate their complete Cartesian product.
static bool mba_residue(const MbaState *state, const ut64 *need, ut16 root, int *budget, ut64 *value) {
	ut8 input[MBA_PACKED_INPUTS];
	ut64 toggle[MBA_PACKED_INPUTS];
	const int n = mba_support (state, need, root, input, toggle);
	if (n < 0) {
		return false;
	}
	const int rows = 1 << n;
	if (root * rows > *budget) {
		return false;
	}
	*budget -= root * rows;
	ut64 values[MBA_NODES] = {0};
	ut64 constant = 0;
	int row;
	for (row = 0; row < rows; row++) {
		if (row) {
			// Consecutive Gray codes differ at the least significant set bit of row.
			const int flip = r_bits_ctz32 (row);
			values[input[flip]] ^= toggle[flip];
		}
		if (!mba_eval_needed (state, need, root, values)) {
			return false;
		}
		const ut64 result = values[root] & state->mask;
		if (row && result != constant) {
			return false;
		}
		constant = result;
	}
	*value = constant;
	return true;
}

// A result need not hold outside its own path. For a small complete bit
// support, test assignments satisfying each path's guards. Opaque guards
// impose no restriction, so this remains a conservative proof.
static bool mba_guarded_choice(const MbaState *state, int ops, ut64 *value, ut16 *id) {
	if (state->npaths < 2 || state->bits != 64 || state->memory) {
		return false;
	}
	ut64 need[MBA_NODES] = {0};
	const ut16 end = state->ends[state->npaths - 1] - 1;
	int p, g;
	for (p = 0; p < state->npaths; p++) {
		mba_demand (state, need, state->roots[p]);
		for (g = 0; g < state->nguards; g++) {
			if (state->predicates[p][g]) {
				mba_demand (state, need, state->predicates[p][g]);
			}
		}
	}
	ut8 input[MBA_PACKED_INPUTS];
	ut64 toggle[MBA_PACKED_INPUTS];
	const int n = mba_support (state, need, end, input, toggle);
	if (n < 0 || (end + state->npaths * state->nguards) * (1 << n) > MBA_PRODUCTS) {
		return false;
	}
	ut64 values[MBA_NODES] = {0};
	bool constant = true;
	unsigned candidates = (1U << state->npaths) - 1;
	for (int row = 0; row < (1 << n); row++) {
		if (row) {
			const int flip = r_bits_ctz32 (row);
			values[input[flip]] ^= toggle[flip];
		}
		if (!mba_eval_needed (state, need, end, values)) {
			return false;
		}
		bool covered = false;
		ut64 expected = 0;
		for (p = 0; p < state->npaths; p++) {
			for (g = 0; g < state->nguards; g++) {
				const ut16 test = state->predicates[p][g];
				if (test && ((!values[test]) != !!(state->false_arms[p] & (1U << g)))) {
					break;
				}
			}
			if (g != state->nguards) {
				continue;
			}
			const ut64 result = values[state->roots[p]];
			if (covered && result != expected) {
				return false;
			}
			expected = result;
			covered = true;
		}
		if (!covered) {
			return false;
		}
		if (!row) {
			*value = expected;
		} else {
			constant &= expected == *value;
		}
		for (p = 0; p < state->npaths; p++) {
			if (values[state->roots[p]] != expected) {
				candidates &= ~(1U << p);
			}
		}
		if (!constant && !candidates) {
			return false;
		}
	}
	*id = 0;
	if (constant) {
		return true;
	}
	// A cheap existing path expression may be valid for all inputs, even
	// though the other arm is equal only under its own condition.
	for (p = 0; p < state->npaths; p++) {
		const ut16 node = state->roots[p];
		if ((candidates & (1U << p)) && state->nodes[node].cost <= ops
				&& (!*id || state->nodes[node].cost < state->nodes[*id].cost)) {
			*id = node;
		}
	}
	return *id != 0;
}

// Guard equalities are local to one replay. Congruence over pure word
// operations preserves them without enumerating all bits of the inputs.
static ut16 mba_guard_find(ut16 *parent, ut16 id) {
	while (parent[id] != id) {
		parent[id] = parent[parent[id]];
		id = parent[id];
	}
	return id;
}

static bool mba_guard_union(ut16 *parent, ut16 a, ut16 b) {
	a = mba_guard_find (parent, a);
	b = mba_guard_find (parent, b);
	if (a == b) {
		return false;
	}
	parent[R_MAX (a, b)] = R_MIN (a, b);
	return true;
}

static bool mba_path_congruent(const MbaState *state, int path, ut16 reference) {
	if (state->roots[path] == reference) {
		return true;
	}
	const ut16 end = state->ends[state->npaths - 1];
	const ut16 zero = end; // A separate zero class; node 0 is opaque.
	ut16 parent[MBA_NODES + 1];
	int i;
	for (i = 0; i <= end; i++) {
		parent[i] = i;
	}
	bool constrained = false;
	for (i = 0; i < state->nguards; i++) {
		const ut16 test = state->predicates[path][i];
		if (!test) {
			continue;
		}
		if (state->false_arms[path] & (1U << i)) {
			mba_guard_union (parent, test, zero);
			constrained = true;
		} else {
			// A nonzero result masked to one bit equals that bit.
			const MbaNode *n = &state->nodes[test];
			if (n->op == '&') {
				const ut16 mask = state->nodes[n->a].op == 'n'? n->a: n->b;
				const MbaNode *m = &state->nodes[mask];
				if (m->op == 'n' && m->literal && !(m->literal & (m->literal - 1))) {
					mba_guard_union (parent, test, mask);
					constrained = true;
				}
			}
		}
	}
	if (!constrained) {
		return false;
	}
	// Bounded fixed point: a late equality can change an earlier class.
	// Keys encode exact operand classes; the hash is only a lookup aid.
	for (int pass = 0; pass < MBA_BRANCH_BITS + 1; pass++) {
		ut16 slots[MBA_NODES * 2] = {0};
		ut32 keys[MBA_NODES * 2];
		bool changed = false;
		for (i = 1; i < end; i++) {
			const MbaNode *n = &state->nodes[i];
			if (n->op == 'i') {
				continue;
			}
			if (n->op == 'n' && !n->literal) {
				changed |= mba_guard_union (parent, i, zero);
				continue;
			}
			ut16 a = 0, b = 0;
			if (n->op != 'n') {
				const ut16 z = mba_guard_find (parent, zero);
				a = mba_guard_find (parent, n->a);
				b = mba_guard_find (parent, n->b);
				if (mba_guard_find (parent, i) == z) {
					if (n->op == '-' || n->op == '^') {
						changed |= mba_guard_union (parent, a, b);
					} else if (n->op == '|') {
						changed |= mba_guard_union (parent, a, zero);
						changed |= mba_guard_union (parent, b, zero);
					}
				}
				if ((a == b && (n->op == '-' || n->op == '^'))
						|| ((a == z || b == z) && (n->op == '&' || n->op == '*'))) {
					changed |= mba_guard_union (parent, i, zero);
					continue;
				}
				if ((a == z && strchr ("+-^|<>", n->op)) || (a == b && strchr ("&|", n->op))) {
					changed |= mba_guard_union (parent, i, b);
					continue;
				}
				if (b == z && strchr ("+^|", n->op)) {
					changed |= mba_guard_union (parent, i, a);
					continue;
				}
				if (strchr ("+*&|^", n->op) && a > b) {
					const ut16 tmp = a;
					a = b;
					b = tmp;
				}
			}
			const ut64 literal = n->op == 'n'? n->literal: 0;
			const ut32 key = ((ut32)(ut8)n->op << 18) | ((ut32)a << 9) | b;
			unsigned slot = (n->op * 31U + a * 17U + b * 7U + literal + (literal >> 32)) % R_ARRAY_SIZE (slots);
			while (slots[slot]) {
				if (keys[slot] == key && (n->op != 'n' || state->nodes[slots[slot]].literal == literal)) {
					changed |= mba_guard_union (parent, i, slots[slot]);
					break;
				}
				slot = (slot + 1) % R_ARRAY_SIZE (slots);
			}
			if (!slots[slot]) {
				slots[slot] = i;
				keys[slot] = key;
			}
		}
		if (mba_guard_find (parent, state->roots[path]) == mba_guard_find (parent, reference)) {
			return true;
		}
		if (!changed) {
			break;
		}
	}
	return false;
}

static ut16 mba_guarded_congruence(const MbaState *state, int ops) {
	if (state->npaths < 2 || state->bits != 64 || state->memory) {
		return 0;
	}
	// Try the cheapest reference and one alternative. This caps the
	// congruence work even when the slice explores eight paths.
	ut16 refs[2] = {0};
	for (int p = 0; p < state->npaths; p++) {
		const ut16 root = state->roots[p];
		if (root == refs[0] || root == refs[1] || state->nodes[root].cost > ops) {
			continue;
		}
		if (!refs[0] || state->nodes[root].cost < state->nodes[refs[0]].cost) {
			refs[1] = refs[0];
			refs[0] = root;
		} else if (!refs[1] || state->nodes[root].cost < state->nodes[refs[1]].cost) {
			refs[1] = root;
		}
	}
	for (int i = 0; i < 2 && refs[i]; i++) {
		int p;
		for (p = 0; p < state->npaths; p++) {
			if (!mba_path_congruent (state, p, refs[i])) {
				break;
			}
		}
		if (p == state->npaths) {
			return refs[i];
		}
	}
	return 0;
}

static ut16 mba_sparse(MbaAlgebra *alg, const MbaState *state, const bool *live, ut16 root, bool join) {
	MbaForm forms[MBA_NODES];
	forms[0] = (MbaForm){0};
	ut64 need[MBA_NODES] = {0};
	mba_demand (state, need, root);
	bool unrestricted = false;
	int i, used = 0;
	for (i = 1; i <= root; i++) {
		if (!live[i]) {
			continue;
		}
		const MbaNode *n = &state->nodes[i];
		MbaForm p = { .first = used };
		if (!need[i]) {
			p.best = mba_number (alg, 0);
			p.columns = true;
		} else if (n->op == 'i') {
			if (alg->nnodes == MBA_NODES) {
				return 0;
			}
			unrestricted |= need[i] == alg->mask;
			p.best = alg->nnodes++;
			alg->nodes[p.best] = *n;
			p.columns = true;
			mba_accumulate (alg, &p, (MbaTerm){ mba_atom (alg, p.best), alg->mask, 1 });
		} else if (n->op == 'n') {
			p.constant = n->literal & alg->mask;
			if (!(p.constant & need[i])) {
				p.constant = 0;
			}
			p.best = mba_number (alg, p.constant);
			p.columns = true;
		} else {
			const MbaForm *a = &forms[n->a], *b = &forms[n->b];
			char op = n->op;
			// The bottom bit is a Boolean ring even for nonlinear products.
			if (need[i] == 1) {
				if (op == '*') {
					op = '&';
				} else if (op == '+' || op == '-') {
					op = '^';
				}
			}
			const MbaForm *reuse = mba_reuse (state, forms, op, a, b, need[i]);
			if (!reuse) {
				reuse = mba_reuse (state, forms, op, b, a, need[i]);
			}
			if (reuse) {
				forms[i] = *reuse;
				continue;
			}
			const ut16 raw = mba_intern (alg, op, a->best, b->best, 0);
			switch (op) {
			case '<':
			case '>': {
				const MbaNode *shift = &state->nodes[n->a];
				if (shift->op == 'n' && op == '<') {
					mba_add_form (alg, &p, b, 1ULL << a->constant);
				} else if (shift->op == 'n' && !b->count) {
					p.constant = b->constant >> a->constant;
				} else {
					// Variable counts and shifts across carries stay exact, opaque atoms.
					mba_accumulate (alg, &p, (MbaTerm){ mba_atom (alg, raw), alg->mask, 1 });
					p.columns = true;
				}
				break;
			}
			case '*':
				mba_product (alg, &p, a, b);
				break;
			case '+':
			case '-':
				mba_add_form (alg, &p, a, op == '+'? 1: UT64_MAX);
				mba_add_form (alg, &p, b, 1);
				break;
			case '&':
				mba_intersect (alg, &p, a, b, 1);
				p.columns = true;
				break;
			case '|':
			case '^':
				p.xor_def = op == '^'? i: 0;
				if (a->best == b->best) {
					break;
				}
				mba_add_form (alg, &p, a, 1);
				mba_add_form (alg, &p, b, 1);
				mba_intersect (alg, &p, a, b, op == '|'? UT64_MAX: UT64_MAX - 1);
				p.columns = a->columns && b->columns;
				break;
			default:
				return 0;
			}
			if (alg->failed) {
				return 0;
			}
			// At a join, canonicalize the offset modulo the observed carry prefix.
			// Keep bit-local expansions intact: their coefficients also encode columns.
			if (join && (op == '+' || op == '-' || op == '*')) {
				p.constant &= UT64_MAX >> r_bits_clz64 (need[i]);
			}
			p.columns |= !p.count;
			p.best = mba_extract (alg, &p, raw);
			// Stop distributing a dense subexpression. Its exact word is
			// still a valid independent factor in the enclosing expression.
			if (p.count > MBA_CUT) {
				p.constant = p.count = 0;
				p.columns = true;
				mba_accumulate (alg, &p, (MbaTerm){ mba_atom (alg, p.best), alg->mask, 1 });
			}
		}
		if (alg->failed) {
			return 0;
		}
		used += p.count;
		forms[i] = p;
	}
	ut16 best = forms[root].best;
	ut64 residue;
	if (!unrestricted && forms[root].count && mba_residue (state, need, root, &alg->budget, &residue)) {
		best = mba_number (alg, residue);
	}
	if (join) {
		// The synthetic root is the OR of pairwise differences. It is
		// zero iff all feasible (and conservatively extra) paths agree.
		ut16 candidate = forms[state->roots[0]].best;
		bool same = true;
		for (i = 1; i < state->npaths; i++) {
			const ut16 next = forms[state->roots[i]].best;
			same &= next == candidate;
			if (alg->nodes[next].cost < alg->nodes[candidate].cost) {
				candidate = next;
			}
		}
		if (!same && (alg->nodes[best].op != 'n' || alg->nodes[best].literal)) {
			return 0;
		}
		best = candidate;
	}
	return best;
}

static RStrBuf *mba_solve(const MbaState *state, const bool *live, ut16 root, int inputs, int ops, bool temporary, const char *reg, bool join) {
	MbaTerm terms[MBA_TERMS];
	MbaAlgebra alg = { .terms = terms, .mask = state->mask, .nnodes = 1, .budget = state->budget };
	alg.nodes[0].cost = UT8_MAX;
	ut16 id = 0;
	// Only one machine word of truth bits. Larger supports use sparse cuts.
	if (!join && inputs <= MBA_PACKED_INPUTS && ops >= MBA_PACKED_MIN_OPS) {
		id = mba_packed (&alg, state, live, root, inputs);
	}
	if (!id && !alg.failed) {
		id = mba_sparse (&alg, state, live, root, join);
	}
	if (!id || alg.failed) {
		return NULL;
	}
	const bool extend = state->zero_extend && alg.nodes[id].op != 'n';
	// A removed guard pays for at most one terminal zero extension.
	const int cost = alg.nodes[id].cost + (extend && !state->guarded);
	if (cost > ops || (cost == ops && !temporary && !state->guarded)) {
		return NULL;
	}
	// A raw constant can still have high bits before a terminal low-word copy.
	// Otherwise avoid trading shifts for multiplies to inline temporaries.
	const bool direct = !join && cost == ops && !state->zero_extend && state->nodes[root].cost == ops;
	RStrBuf *out = r_strbuf_new (NULL);
	if (out && mba_emit (direct? state->nodes: alg.nodes, direct? root: id, out, 0)
			&& (!extend || r_strbuf_append (out, ",0xffffffff,&"))
			&& r_strbuf_append (out, ",") && r_strbuf_append (out, reg) && r_strbuf_append (out, ",=")) {
		return out;
	}
	r_strbuf_free (out);
	return NULL;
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
// then evaluate forms in definition order; dead inputs consume no terms.
static RStrBuf *mba_slice(MbaState *state, ut16 root, const char *reg) {
	if (!root) {
		return NULL;
	}
	bool live[MBA_NODES] = {0};
	int i, ops = 0, inputs = 0;
	int path_ops[MBA_PATHS] = {0};
	int path = state->npaths - 1;
	bool temporary = false;
	live[root] = true;
	for (i = root; i > 0; i--) {
		if (live[i]) {
			const MbaNode *n = &state->nodes[i];
			inputs += n->op == 'i';
			if (n->a) {
				live[n->a] = true;
				live[n->b] = true;
				temporary |= i != root && (state->writes[i] & MBA_TEMPORARY);
				while (path > 0 && i < state->ends[path - 1]) {
					path--;
				}
				if (i < state->ends[state->npaths - 1] && !(state->writes[i] & MBA_IMPLICIT)) {
					path_ops[path]++;
				}
			}
		}
	}
	// Only leaf nodes are shared. Do not charge the proof or sum both arms.
	for (i = 0; i < state->npaths; i++) {
		ops = R_MAX (ops, path_ops[i]);
	}
	RStrBuf *out = NULL;
	if (ops >= 2 || state->guarded) {
		out = mba_solve (state, live, root, inputs, ops, temporary && !state->stack_order, reg, state->npaths > 1);
	}
	if (state->npaths > 1 && !out) {
		ut64 constant = 0;
		ut16 id = 0;
		if (mba_guarded_choice (state, ops, &constant, &id)) {
			if (!id) {
				return r_strbuf_newf ("0x%" PFMT64x ",%s,=", constant, reg);
			}
		} else {
			id = mba_guarded_congruence (state, ops);
		}
		if (id) {
			// The path is now known to be valid for every input. Normalize
			// only that expression, not the synthetic proof root.
			bool chosen[MBA_NODES] = {0};
			chosen[id] = true;
			int nin = 0;
			for (i = id; i > 0; i--) {
				if (chosen[i]) {
					const MbaNode *n = &state->nodes[i];
					nin += n->op == 'i';
					if (n->a) {
						chosen[n->a] = chosen[n->b] = true;
					}
				}
			}
			out = mba_solve (state, chosen, id, nin, ops, true, reg, false);
			if (out) {
				return out;
			}
			out = r_strbuf_new (NULL);
			if (out && mba_emit (state->nodes, id, out, 0)
					&& r_strbuf_append (out, ",") && r_strbuf_append (out, reg)
					&& r_strbuf_append (out, ",=")) {
				return out;
			}
			r_strbuf_free (out);
			return NULL;
		}
	}
	return out;
}

typedef struct {
	MbaReg *reg;
	ut64 alternatives;
	ut16 value;
	bool constant;
} MbaOperand;

static ut64 mba_source(const MbaState *state, MbaOperand op) {
	return op.reg? 1ULL << (op.reg - state->regs): op.alternatives;
}

static ut16 operand_value(MbaState *state, MbaOperand op) {
	return op.reg? mba_read (state, &state->regs[op.reg->word]): op.value;
}

// Only a full-width expression can prove that the entire ESIL guard is zero.
static bool mba_guard(MbaState *state, MbaOperand guard, ut64 *value) {
	if (guard.constant) {
		*value = state->nodes[guard.value].literal;
		return true;
	}
	// An unresolved register is a free input. Do not consult the current arena.
	const ut16 id = guard.reg? state->regs[guard.reg->word].value: guard.value;
	if (!id || state->bits != 64 || state->budget < id) {
		return false;
	}
	state->budget -= id;
	ut64 need[MBA_NODES] = {0};
	mba_demand (state, need, id);
	if (mba_residue (state, need, id, &state->budget, value)) {
		return true;
	}
	if (!state->nodes[id].a || state->budget < id) {
		return false;
	}
	// A full-width uniform identity (e.g. x ^ x) can prove a guard
	// without enumerating any of the input word's 64 individual bits.
	bool live[MBA_NODES] = {0};
	live[id] = true;
	for (int i = id; i > 0; i--) {
		if (live[i] && state->nodes[i].a) {
			live[state->nodes[i].a] = true;
			live[state->nodes[i].b] = true;
		}
	}
	MbaTerm terms[MBA_TERMS];
	const int budget = state->budget - id;
	MbaAlgebra alg = { .terms = terms, .mask = state->mask, .nnodes = 1, .budget = budget };
	alg.nodes[0].cost = UT8_MAX;
	const ut16 best = mba_sparse (&alg, state, live, id, false);
	state->budget -= id + budget - R_MAX (0, alg.budget);
	if (best && !alg.failed && alg.nodes[best].op == 'n') {
		*value = alg.nodes[best].literal;
		return true;
	}
	return false;
}

typedef struct {
	ut64 sources;
	bool skip;
	bool seen_else;
	bool conditional;
	ut8 outputs;
} MbaScope;

// A skipped arm changes nesting but not the operand stack. Each unknown
// branch site has one bit of the bounded replay mask.
static ut16 mba_path(MbaState *state, MbaReg *target, const char *expr, unsigned choices) {
	MbaOperand stack[MBA_STACK];
	int depth = 0, level = 0;
	MbaScope scopes[MBA_STACK + 1] = {0};
	RStrs input = r_strs_from (expr);

	while (!r_strs_empty (input) && !state->incomplete) {
		RStrs token;
		r_strs_split (input, ',', &token, &input);
		if (r_strs_empty (token)) {
			return 0;
		}
		const char ch = *token.a;
		size_t len = r_strs_len (token);
		if (ch == '?' && r_strs_equals_str (token, "?{")) {
			if (level == MBA_STACK) {
				return 0;
			}
			state->guarded = true;
			if (state->project) {
				if (depth != 1 || state->nsteps == MBA_STEPS) {
					return 0;
				}
				const ut64 reads = mba_source (state, stack[--depth]);
				state->trace[state->nsteps++] = (MbaStep){ .effect = MBA_IF, .token = token, .reads = reads };
				scopes[++level] = (MbaScope){0};
				continue;
			}
			bool skip = scopes[level].skip;
			bool conditional = false;
			if (!skip) {
				if (!depth) {
					return 0;
				}
				ut64 value;
				const MbaOperand guard = stack[--depth];
				if (state->nsteps == MBA_STEPS) {
					return 0;
				}
				MbaStep *step = &state->trace[state->nsteps++];
				if (mba_guard (state, guard, &value)) {
					// A later constant may depend on a particular earlier arm.
					state->partial |= state->nguards != 0;
					*step = (MbaStep){ .effect = MBA_POP };
					skip = !value;
				} else {
					conditional = true;
					state->partial |= depth != 0;
					*step = (MbaStep){ .effect = MBA_IF, .token = token, .reads = mba_source (state, guard) };
					int branch;
					for (branch = 0; branch < state->nguards; branch++) {
						if (state->guards[branch] == token.a) {
							break;
						}
					}
					if (branch == MBA_BRANCH_BITS) {
						return 0;
					}
					if (branch == state->nguards) {
						state->guards[state->nguards++] = token.a;
					}
					state->decisions |= 1U << branch;
					if (state->bits == 64) {
						state->predicates[state->npaths][branch] = operand_value (state, guard);
					}
					skip = choices & (1U << branch);
				}
			}
			scopes[++level] = (MbaScope){ .skip = skip, .conditional = conditional };
			continue;
		}
		if (ch == '}') {
			if (!level) {
				return 0;
			}
			if (state->project) {
				MbaScope *scope = &scopes[level];
				if (state->nsteps == MBA_STEPS || depth > 1) {
					return 0;
				}
				if (len == 1 && depth == scope->outputs) {
					// A stack select may defer either register read until after the join.
					if (depth) {
						const ut64 sources = scope->sources | mba_source (state, stack[0]);
						stack[0] = (MbaOperand){ .alternatives = sources };
					}
					state->trace[state->nsteps++] = (MbaStep){ .effect = MBA_END, .token = token };
					level--;
				} else if (!scope->seen_else && r_strs_equals_str (token, "}{")) {
					scope->seen_else = true;
					scope->outputs = depth;
					scope->sources = depth? mba_source (state, stack[0]): 0;
					depth = 0;
					state->trace[state->nsteps++] = (MbaStep){ .effect = MBA_ELSE, .token = token };
				} else {
					return 0;
				}
				continue;
			}
			if (len == 1) {
				if (scopes[level].conditional) {
					if (state->nsteps == MBA_STEPS) {
						return 0;
					}
					state->partial |= depth != 0;
					state->trace[state->nsteps++] = (MbaStep){ .effect = MBA_END, .token = token };
				}
				level--;
			} else if (r_strs_equals_str (token, "}{") && !scopes[level].seen_else) {
				state->partial |= scopes[level].conditional;
				scopes[level].seen_else = true;
				scopes[level].skip = scopes[level - 1].skip || !scopes[level].skip;
			} else {
				return 0;
			}
			continue;
		}
		if (scopes[level].skip) {
			continue;
		}
		if (state->nsteps == MBA_STEPS) {
			return 0;
		}
		MbaStep *step = &state->trace[state->nsteps++];
		*step = (MbaStep){ .token = token };
		if (islower ((ut8)ch)) {
			MbaReg *slot = mba_reg (state, token);
			if (!slot || depth == MBA_STACK) {
				return 0;
			}
			stack[depth++] = (MbaOperand){ .reg = slot };
			continue;
		}
		if (isdigit ((ut8)ch) || (ch == '-' && r_strs_equals_str (token, "-1"))) {
			bool negative = ch == '-';
			RStrs magnitude = token;
			magnitude.a += negative;
			bool error;
			const int base = r_strs_startswith (magnitude, "0x")? 16: 10;
			ut64 literal = r_strs_tonum (magnitude, base, &error);
			if (depth == MBA_STACK || error || strchr ("uUlL", r_strs_lastch (token))) {
				return 0;
			}
			ut16 id = state->project? 0: mba_literal (state, negative? 0 - literal: literal);
			stack[depth++] = (MbaOperand){ .value = id, .constant = id != 0 };
			continue;
		}
		const bool wide_mul = ch == 'L' && r_strs_equals_str (token, "L*");
		const bool right = (ch == '>' && r_strs_equals_str (token, ">>")) || (ch == 'L' && r_strs_equals_str (token, "LSR"));
		// A low-word projection cannot account for bits shifted down from the high word.
		const bool supported = wide_mul || (right && state->bits == 64)
			|| (len == 1 && strchr ("&|^+-*", ch)) || r_strs_equals_str (token, "<<");
		bool compound = len == 2 && token.a[1] == '=' && strchr ("&|^+-*", ch);
		if (supported || compound || r_strs_equals_str (token, "=") || r_strs_equals_str (token, ":=")) {
			if (depth < 2) {
				return 0;
			}
			MbaOperand b = stack[--depth], a = stack[--depth];
			step->effect = wide_mul? MBA_LONG: supported? MBA_BINARY: MBA_ASSIGN;
			step->reads = mba_source (state, a);
			ut16 n = state->project? 0: operand_value (state, a);
			if (supported || compound) {
				step->reads |= mba_source (state, b);
				// A projected register value is not an exact ESIL shift count.
				if (state->project || (ch == '<' && state->bits == 32 && !a.constant)) {
					n = 0;
				} else {
					n = mba_op (state, wide_mul? '*': right? '>': ch, n, operand_value (state, b));
				}
				if (wide_mul) {
					state->stack_order = true;
					// L* pushes high then low. Only the low word is a modular product.
					stack[depth++] = (MbaOperand){0};
				}
			}
			if (supported) {
				const bool constant = a.constant && b.constant && n && state->nodes[n].op == 'n';
				stack[depth++] = (MbaOperand){ .value = n, .constant = constant };
			} else {
				if (!b.reg) {
					return 0;
				}
				step->dst = b.reg - state->regs;
				// Copying a low alias into its parent changes only the high bits.
				if (!compound && a.reg && state->low_alias && a.reg->item->offset == b.reg->item->offset
						&& a.reg->item->size < b.reg->item->size
						&& mba_word (state, a.reg->item) && mba_word (state, b.reg->item)) {
					step->preserved = a.reg->item->size;
				}
				if (!state->project) {
					mba_write (state, &state->regs[b.reg->word], n, !compound && !a.reg);
				}
			}
			continue;
		}
		// These existing ESIL operators affect only the stack and hidden flag
		// state. Their values are opaque, never used as an assumed constant.
		if (len == 2 && ch == '$' && strchr ("zpcbos", token.a[1])) {
			step->effect = MBA_FLAG;
			int pop = !strchr ("zp", token.a[1]);
			if (depth < pop || depth - pop == R_ARRAY_SIZE (stack)) {
				return 0;
			}
			if (pop) {
				step->reads = mba_source (state, stack[--depth]);
			}
			stack[depth++] = (MbaOperand){0};
			continue;
		}
		if (r_strs_equals_str (token, "!")) {
			if (!depth) {
				return 0;
			}
			MbaOperand *top = &stack[depth - 1];
			step->effect = MBA_UNARY;
			step->reads = mba_source (state, *top);
			ut64 value;
			if (!state->project && mba_guard (state, *top, &value)) {
				*top = (MbaOperand){ .value = mba_literal (state, !value), .constant = true };
			} else {
				*top = (MbaOperand){0};
			}
			continue;
		}
		if (r_strs_equals_str (token, "==")) {
			if (depth < 2) {
				return 0;
			}
			step->effect = MBA_CMP;
			depth -= 2;
			step->reads = mba_source (state, stack[depth]) | mba_source (state, stack[depth + 1]);
			continue;
		}
		if (state->project && level && (ch == '[' || ch == '=')) {
			// Do not merge memory effects across alternative arms.
			return 0;
		}
		// Existing scalar ESIL peek/poke stack effects. Never reuse or equate
		// two loads, even at the same address; memory aliasing is not analyzed.
		if (len == 3 && ch == '[' && token.a[2] == ']' && strchr ("12348", token.a[1])) {
			state->memory = true;
			step->effect = MBA_LOAD;
			if (!depth) {
				return 0;
			}
			step->reads = mba_source (state, stack[depth - 1]);
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (len == 4 && ch == '=' && token.a[1] == '[' && token.a[3] == ']'
				&& strchr ("12348", token.a[2])) {
			state->memory = true;
			step->effect = MBA_STORE;
			if (depth < 2) {
				return 0;
			}
			depth -= 2;
			step->reads = mba_source (state, stack[depth]) | mba_source (state, stack[depth + 1]);
			continue;
		}
		// Unknown pure results may be dropped from the target slice. No control,
		// memory or potentially trapping division/modulo operation is ignored.
		if (right || r_strs_equals_str (token, "~") || r_strs_equals_str (token, "ASR")
				|| r_strs_equals_str (token, "ROR") || r_strs_equals_str (token, "CLZ")
				|| ((ch == '%' || ch == '/') && len == 1 && !state->nguards && depth >= 2 && stack[depth - 2].constant
					&& state->nodes[stack[depth - 2].value].literal
					&& (ch != '/' || !state->nodes[stack[depth - 2].value].a))
				|| r_strs_equals_str (token, "ROL") || r_strs_equals_str (token, "<")
				|| r_strs_equals_str (token, ">") || r_strs_equals_str (token, "<=")
				|| r_strs_equals_str (token, ">=")) {
			if (depth < 2) {
				return 0;
			}
			state->opaque |= ch == '/';
			step->effect = MBA_BINARY;
			step->reads = mba_source (state, stack[depth - 1]) | mba_source (state, stack[depth - 2]);
			depth--;
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (r_strs_equals_str (token, "NUM")) {
			if (!depth) {
				return 0;
			}
			MbaOperand *top = &stack[depth - 1];
			step->effect = MBA_UNARY;
			step->reads = mba_source (state, *top);
			top->value = state->project? 0: operand_value (state, *top);
			top->reg = NULL;
			top->alternatives = 0;
			continue;
		}
		if (r_strs_equals_str (token, "SWAP") || r_strs_equals_str (token, "ROT")) {
			state->stack_order = true;
			int n = *token.a == 'S'? 2: 3;
			step->effect = n == 2? MBA_SWAP: MBA_ROT;
			if (depth < n) {
				return 0;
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
				return 0;
			}
			step->effect = MBA_POP;
			depth--;
			continue;
		}
		if (r_strs_equals_str (token, "DUP")) {
			if (!depth || depth == R_ARRAY_SIZE (stack)) {
				return 0;
			}
			step->effect = MBA_DUP;
			stack[depth] = stack[depth - 1];
			depth++;
			continue;
		}
		return 0;
	}
	state->complete = !state->incomplete && !depth && !level;
	if (state->project || !state->complete || (!target->written && !state->guarded)) {
		return 0;
	}
	return mba_read (state, target);
}

// A partial overwrite contributes to a wider read without killing the old value.
static bool mba_needed(const MbaState *state, ut64 *live, const MbaStep *step) {
	const RRegItem *dst = state->regs[step->dst].item;
	bool needed = false;
	ut64 regs = *live;
	while (regs) {
		const int j = r_bits_ctz64 (regs);
		const RRegItem *src = state->regs[j].item;
		regs &= regs - 1;
		if (mba_overlap (src, dst) && (ut64)src->offset + src->size > (ut64)dst->offset + step->preserved) {
			needed = true;
			if (dst->offset <= src->offset && (ut64)dst->offset + dst->size >= (ut64)src->offset + src->size) {
				*live &= ~(1ULL << j);
			}
		}
	}
	return needed;
}

// Bit zero denotes the top stack slot. Project each instruction onto its live
// outputs, then demand exactly the operands of the surviving instruction.
static RStrBuf *mba_fallback(MbaState *state, const char *expr) {
	// A replay may omit a live arm. Trace both arms once, without assuming
	// that a value or a predicate on one path holds on the other.
	if (state->partial || (state->nguards && state->npaths)) {
		state->nsteps = 0;
		state->complete = false;
		state->project = true;
		mba_path (state, state->regs, expr, 0);
	}
	if (!state->complete) {
		return r_strbuf_new (expr);
	}
	typedef struct {
		ut64 regs;
		bool flags, memory;
	} Demand;
	struct {
		MbaStep *end, *other;
		Demand demand;
		ut32 stack;
	} joins[MBA_BRANCH_BITS];
	int level = 0;
	Demand live = { .regs = 1 }; // The requested register is always slot zero.
	ut32 stack = 0;
	int i;
	for (i = state->nsteps - 1; i >= 0; i--) {
		MbaStep *step = &state->trace[i];
		const bool top = stack & 1;
		const unsigned pair = stack & 3;
		switch (step->effect) {
		case MBA_VALUE:
			step->keep = top;
			stack >>= 1;
			break;
		case MBA_END:
			if (level == MBA_BRANCH_BITS || stack > 1) {
				return r_strbuf_new (expr);
			}
			joins[level].end = step;
			joins[level].other = NULL;
			joins[level].demand = live;
			joins[level++].stack = stack;
			break;
		case MBA_ELSE: {
			if (!level || stack) {
				return r_strbuf_new (expr);
			}
			// Analyze each arm from the same outgoing demand.
			const int j = level - 1;
			joins[j].other = step;
			stack = joins[j].stack;
			const Demand other = live;
			live = joins[j].demand;
			joins[j].demand = other;
			break;
		}
		case MBA_IF:
			if (!level || stack) {
				return r_strbuf_new (expr);
			}
			level--;
			live.regs |= joins[level].demand.regs;
			live.flags |= joins[level].demand.flags;
			live.memory |= joins[level].demand.memory;
			step->keep = joins[level].end->keep;
			if (joins[level].other) {
				joins[level].other->keep = step->keep;
			}
			stack = step->keep;
			break;
		case MBA_POP:
			stack <<= 1;
			break;
		case MBA_CMP:
			step->keep = live.flags;
			stack = (stack << 2) | (live.flags? 3: 0);
			live.flags = false;
			break;
		case MBA_FLAG:
			step->keep = top;
			live.flags |= top;
			if (strchr ("zp", step->token.a[1])) {
				stack >>= 1;
			}
			break;
		case MBA_DUP:
			step->keep = pair == 3;
			stack = ((stack >> 2) << 1) | !!pair;
			break;
		case MBA_SWAP:
			step->keep = pair == 3;
			stack = (stack & ~3U) | (pair >> 1) | (top << 1);
			break;
		case MBA_ROT:
			step->keep = top && (stack & 6);
			if (step->keep && (stack & 7) != 7) {
				step->token = r_strs_from ("SWAP");
			}
			stack = (stack & ~7U) | ((stack & 6) >> 1) | (top << 2);
			break;
		case MBA_LONG:
			step->keep = pair != 0;
			if (pair == 1) {
				step->token = r_strs_from ("*");
			} else if (pair == 2) {
				step->token = r_strs_from ("L*,POP");
			}
			stack = (stack & ~3U) | (pair? 3: 0);
			break;
		case MBA_ASSIGN:
			step->keep = mba_needed (state, &live.regs, step);
			if (live.flags && *step->token.a != ':') {
				// Strong writes supply old, cur and lastsz. Weak writes do not.
				live.regs |= 1ULL << step->dst;
				step->keep = true;
				live.flags = false;
			}
			stack = (stack << 2) | (step->keep? 3: 0);
			break;
		case MBA_STORE:
			if (live.flags) {
				return r_strbuf_new (expr);
			}
			step->keep = live.memory;
			stack = (stack << 2) | (live.memory? 3: 0);
			break;
		case MBA_BINARY:
			if (live.flags && (*step->token.a == '<' || *step->token.a == '>')) {
				return r_strbuf_new (expr);
			}
			stack = ((stack >> 1) << 2) | (top? 3: 0);
			step->keep = top;
			break;
		case MBA_LOAD:
			if (live.flags) {
				return r_strbuf_new (expr);
			}
			live.memory |= top;
			step->keep = top;
			break;
		case MBA_UNARY:
			step->keep = top;
			break;
		}
		if (step->keep) {
			live.regs |= step->reads;
			if (level) {
				joins[level - 1].end->keep = true;
			}
		}
	}
	if (level || stack) {
		return r_strbuf_new (expr);
	}
	RStrBuf *out = r_strbuf_new (NULL);
	for (i = 0; i < state->nsteps; i++) {
		const MbaStep *step = &state->trace[i];
		if (step->keep && ((r_strbuf_length (out) && !r_strbuf_append (out, ","))
				|| !r_strbuf_append_n (out, step->token.a, r_strs_len (step->token)))) {
			r_strbuf_free (out);
			return r_strbuf_new (expr);
		}
	}
	if (out && state->try_dfg && state->opaque && !state->guarded && !state->memory) {
		*state->try_dfg = true;
	}
	return out;
}

R_IPI RStrBuf *r_anal_esil_mba_filter(RReg *regs, const char *expr, const char *reg, bool *try_dfg) {
	MbaStep trace[MBA_STEPS];
	MbaState state = { .trace = trace, .gprs = r_reg_regset_get (regs, R_REG_TYPE_GPR), .nnodes = 1, .budget = MBA_PRODUCTS,
		.low_alias = regs->endian == R_SYS_ENDIAN_LITTLE, .try_dfg = try_dfg };
	if (!state.gprs || !state.gprs->ht_regs || !state.gprs->arena) {
		return NULL;
	}
	MbaReg *target = mba_reg (&state, r_strs_from (reg));
	if (!target || target->item->type != R_REG_TYPE_GPR || target->item->offset % 8) {
		return NULL;
	}
	// The interpreter also splits at semicolons, including inside skipped arms.
	if (strchr (expr, ';')) {
		return r_strbuf_new (expr);
	}
	state.zero_extend = mba_final_low_alias (&state, target->item, expr, reg);
	state.bits = state.zero_extend || target->item->size == 32? 32: 64;
	state.mask = r_num_bitmask (state.bits);
	// Replay only masks not covered by previously visited branch sites.
	// Constant branches and nested skipped arms do not consume a choice.
	unsigned covered = 0;
	bool written = false;
	while (covered != (1U << MBA_PATHS) - 1) {
		const unsigned choices = r_bits_ctz32 (~covered);
		state.decisions = 0;
		state.complete = false;
		state.nsteps = 0;
		state.budget = MBA_PRODUCTS;
		int i;
		for (i = 0; i < state.nregs; i++) {
			MbaReg *r = &state.regs[i];
			r->written = false;
			r->value = 0;
		}
		const ut16 value = mba_path (&state, target, expr, choices);
		if (!value || target->item->size < 32 || (state.nguards && state.memory)) {
			return mba_fallback (&state, expr);
		}
		written |= target->written;
		state.roots[state.npaths] = value;
		state.false_arms[state.npaths] = choices;
		state.ends[state.npaths++] = state.nnodes;
		if (!state.nguards) {
			break;
		}
		const unsigned mask = state.decisions;
		for (i = 0; i < MBA_PATHS; i++) {
			if ((i & mask) == (choices & mask)) {
				covered |= 1U << i;
			}
		}
		// Every replay must cover at least its own assignment.
		if (!(covered & (1U << choices))) {
			return r_strbuf_new (expr);
		}
	}
	if (!written) {
		return mba_fallback (&state, expr);
	}
	ut16 root = state.roots[0];
	// Compare after the shared suffix. OR combines exact word equalities
	// without cancellation between path differences.
	for (int i = 1; i < state.npaths; i++) {
		const ut16 diff = mba_node (&state, (MbaNode){ .op = '-', .a = state.roots[0], .b = state.roots[i] });
		root = i == 1? diff: mba_node (&state, (MbaNode){ .op = '|', .a = root, .b = diff });
		if (!root || !diff) {
			return r_strbuf_new (expr);
		}
	}
	RStrBuf *result = mba_slice (&state, root, reg);
	return result? result: mba_fallback (&state, expr);
}
