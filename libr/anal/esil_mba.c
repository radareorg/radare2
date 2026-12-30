/* radare - LGPL - Copyright 2026 */

#include <r_anal_priv.h>

#define MBA_NODES 256
#define MBA_TERMS 256
#define MBA_CUT 16
#define MBA_PACKED_INPUTS 6
#define MBA_PACKED_MIN_OPS 8
#define MBA_PRODUCTS 4096
#define MBA_STACK 32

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
	ut16 a, b, next;
	ut8 cost;
	char op;
} MbaNode;

typedef struct {
	const RRegSet *gprs;
	MbaReg regs[48];
	MbaNode nodes[MBA_NODES];
	ut16 literals[32];
	int nregs;
	ut16 nnodes;
	int bits;
	ut64 mask;
	bool incomplete;
	bool low_alias;
	bool zero_extend;
	bool stack_order;
	bool memory;
	ut8 writes[MBA_NODES];
} MbaState;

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
			|| ri->offset < 0 || ri->size < 1 || ri->size > 64 || (ut64)ri->offset + ri->size > (ut64)state->gprs->arena->size * 8) {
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

static ut16 mba_literal(MbaState *state, ut64 value) {
	ut16 *id = &state->literals[value % R_ARRAY_SIZE (state->literals)];
	if (!*id || state->nodes[*id].literal != value) {
		*id = mba_node (state, (MbaNode){ .op = 'n', .literal = value });
	}
	return *id;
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

enum {
	MBA_ASSIGNED = 1,
	MBA_TEMPORARY = 2
};

static void mba_write(MbaState *state, MbaReg *reg, ut16 value, bool materialized) {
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
	state->writes[reg->value] |= materialized? MBA_TEMPORARY: MBA_ASSIGNED;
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
	// Keep the edges for the cost model. Computed constants, unlike
	// literal shift counts, are only known modulo the observed width.
	if (state->nodes[a].op == 'n' && state->nodes[b].op == 'n' && op != '<' && op != '>') {
		if (!mba_eval (op, state->nodes[a].literal, state->nodes[b].literal, &n.literal)) {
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

// Small cones can depend on just a handful of individual input bits,
// including carry-dependent bits. Enumerate their complete Cartesian product.
static ut16 mba_residue(MbaAlgebra *alg, const MbaState *state, const ut64 *need, ut16 root) {
	ut8 input[MBA_PACKED_INPUTS];
	ut64 toggle[MBA_PACKED_INPUTS];
	int i, n = 0;
	for (i = 1; i <= root; i++) {
		if (state->nodes[i].op != 'i') {
			continue;
		}
		ut64 bits = need[i];
		while (bits) {
			if (n == MBA_PACKED_INPUTS) {
				return 0;
			}
			input[n] = i;
			toggle[n++] = bits & (0 - bits);
			bits &= bits - 1;
		}
	}
	const int rows = 1 << n;
	if (!n || root * rows > alg->budget) {
		return 0;
	}
	ut64 values[MBA_NODES] = {0};
	ut64 constant = 0;
	int row;
	for (row = 0; row < rows; row++) {
		if (row) {
			// Consecutive Gray codes differ at the least significant set bit of row.
			const int flip = r_bits_ctz32 (row);
			values[input[flip]] ^= toggle[flip];
		}
		for (i = 1; i <= root; i++) {
			if (!need[i]) {
				continue;
			}
			const MbaNode *op = &state->nodes[i];
			if (op->op == 'n') {
				values[i] = op->literal;
			} else if (op->op != 'i' && !mba_eval (op->op, values[op->a], values[op->b], &values[i])) {
				return 0;
			}
		}
		const ut64 result = values[root] & state->mask;
		if (row && result != constant) {
			return 0;
		}
		constant = result;
	}
	return mba_number (alg, constant);
}

static ut16 mba_sparse(MbaAlgebra *alg, const MbaState *state, const bool *live, ut16 root) {
	MbaForm forms[MBA_NODES];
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
				if (shift->op != 'n' || (shift->a && state->bits != 64) || shift->literal >= 64) {
					return 0;
				}
				if (op == '<') {
					mba_add_form (alg, &p, b, 1ULL << a->constant);
				} else if (!b->count) {
					p.constant = b->constant >> a->constant;
				} else {
					// A logical shift can expose high bits, never distribute it across a carry.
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
	if (!unrestricted && forms[root].count) {
		const ut16 residue = mba_residue (alg, state, need, root);
		if (residue) {
			return residue;
		}
	}
	return forms[root].best;
}

static RStrBuf *mba_solve(const MbaState *state, const bool *live, ut16 root, int inputs, int ops, bool temporary, const char *reg) {
	MbaTerm terms[MBA_TERMS];
	MbaAlgebra alg = { .terms = terms, .mask = state->mask, .nnodes = 1, .budget = MBA_PRODUCTS };
	alg.nodes[0].cost = UT8_MAX;
	ut16 id = 0;
	// Only one machine word of truth bits. Larger supports use sparse cuts.
	if (inputs <= MBA_PACKED_INPUTS && ops >= MBA_PACKED_MIN_OPS) {
		id = mba_packed (&alg, state, live, root, inputs);
	}
	if (!id && !alg.failed) {
		id = mba_sparse (&alg, state, live, root);
	}
	if (!id || alg.failed) {
		return NULL;
	}
	const bool extend = state->zero_extend && alg.nodes[id].op != 'n';
	// A tie in tree operations pays off only if it removes a live assignment.
	const int cost = alg.nodes[id].cost + extend;
	if (cost > ops || (cost == ops && !temporary)) {
		return NULL;
	}
	// Do not trade shifts for multiplies just to inline single-use temporaries.
	const bool direct = cost == ops && !extend && state->nodes[root].cost == ops;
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
static RStrBuf *mba_slice(MbaState *state, ut16 root, const char *reg, const char *expr) {
	if (!root) {
		return NULL;
	}
	bool live[MBA_NODES] = {0};
	int i, ops = 0, inputs = 0;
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
				ops++;
			}
		}
	}
	RStrBuf *out = ops >= 2? mba_solve (state, live, root, inputs, ops, temporary && !state->stack_order, reg): NULL;
	if (out || !state->stack_order || state->memory) {
		return out;
	}
	// The graph cannot reproduce arbitrary stack permutations. If every
	// assigned value is live, retain the original register-only slice.
	for (i = 0; i < state->nnodes; i++) {
		if (state->writes[i] && !live[i]) {
			return NULL;
		}
	}
	return r_strbuf_new (expr);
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
	MbaOperand stack[MBA_STACK];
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
		const bool wide_mul = r_strs_equals_str (token, "L*");
		const bool right = r_strs_equals_str (token, ">>") || r_strs_equals_str (token, "LSR");
		// A low-word projection cannot account for bits shifted down from the high word.
		const bool supported = wide_mul || (right && state.bits == 64)
			|| (len == 1 && strchr ("&|^+-*", ch)) || r_strs_equals_str (token, "<<");
		bool compound = len == 2 && token.a[1] == '=' && strchr ("&|^+-*", ch);
		if (supported || compound || r_strs_equals_str (token, "=") || r_strs_equals_str (token, ":=")) {
			if (depth < 2) {
				return NULL;
			}
			MbaOperand b = stack[--depth], a = stack[--depth];
			ut16 n = operand_value (&state, a);
			if (supported || compound) {
				n = mba_op (&state, wide_mul? '*': right? '>': ch, n, operand_value (&state, b));
				if (wide_mul) {
					state.stack_order = true;
					// L* pushes high then low. Only the low word is a modular product.
					stack[depth++] = (MbaOperand){0};
				}
			}
			if (supported) {
				stack[depth++] = (MbaOperand){ .value = n };
			} else {
				if (!b.reg) {
					return NULL;
				}
				mba_write (&state, b.reg, n, !compound && !a.reg);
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
			state.memory = true;
			if (!depth) {
				return NULL;
			}
			stack[depth - 1] = (MbaOperand){0};
			continue;
		}
		if (len == 4 && ch == '=' && token.a[1] == '[' && token.a[3] == ']'
				&& strchr ("12348", token.a[2])) {
			state.memory = true;
			if (depth < 2) {
				return NULL;
			}
			depth -= 2;
			continue;
		}
		// Unknown pure results may be dropped from the target slice. No control,
		// memory or potentially trapping division/modulo operation is ignored.
		if (right || r_strs_equals_str (token, "ASR") || r_strs_equals_str (token, "ROR")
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
			state.stack_order = true;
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
			stack[depth++] = (MbaOperand){ .value = mba_literal (&state, negative? 0 - literal: literal) };
			continue;
		}
		MbaReg *slot = mba_reg (&state, token);
		if (!slot) {
			return NULL;
		}
		stack[depth++] = (MbaOperand){ .reg = slot };
	}
	return !state.incomplete && !depth && target->written? mba_slice (&state, target->value, reg, expr): NULL;
}
