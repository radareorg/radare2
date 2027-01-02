/* radare - LGPL - Copyright 2027 */

#define R_LOG_ORIGIN "core.esil.factor"
#include <r_core_priv.h>
#include <errno.h>

// R2R db/esil/factor

#define MAX_REGS 16
#define MAX_INPUTS 6
#define MAX_TERMS 4096
#define MAX_EXPR_BYTES 65536
#define MAX_STACK_DEPTH 64
#define MAX_NODES (1U << 18)
#define INITIAL_NODES 1024U
#define TERM_BUCKETS 512
#define MAX_WORK (1U << 24)

typedef struct {
	ut32 low, high, next;
	ut16 var, support;
} Decision;

typedef struct {
	ut32 op, a, b, result;
} Memo;

typedef struct {
	ut32 bit[64];
} Word;

typedef struct {
	char op;
	ut8 depth;
	ut16 link, support;
	bool normalized;
	int left, right, need;
	ut64 literal, possible;
	ut8 rank[64];
	Word value;
} Term;

R_VEC_TYPE (RVecFactorTerm, Term);

typedef struct {
	RRegItem *item;
	int input, current;
	bool written;
} Binding;

typedef struct {
	RCore *core;
	const char *error;
	int nregs, tokens;
	bool have_word;
	Binding regs[MAX_REGS];
	RVecFactorTerm terms;
	ut16 term_heads[TERM_BUCKETS];
	ut32 count, capacity, work;
	Decision *nodes;
	ut32 *buckets;
	Memo *cache;
} Factor;

static bool exhausted(Factor *f) {
	if (f->error) {
		return true;
	}
	if (++f->work >= MAX_WORK) {
		f->error = "ESIL factor work limit reached";
	} else if (!(f->work & 0x1fff) && r_cons_is_breaked (f->core->cons)) {
		f->error = "Interrupted";
	}
	return f->error != NULL;
}

static ut32 index_hash(ut32 op, ut32 a, ut32 b) {
	ut32 hash = op * 0x9e3779b1U + a * 0x85ebca6bU + b * 0xc2b2ae35U;
	return hash ^ (hash >> 16);
}

// Each edge encodes a node index and an inversion bit. Index 0 is false.
static inline const Decision *node(const Factor *f, ut32 edge) {
	return &f->nodes[edge >> 1];
}

// Stop the optional bit-level search once a complete word proof is cheaper.
static const char prefer_word[] = "Word proof available";

static bool grow_graph(Factor *f) {
	if (f->have_word && f->capacity >= 4096) {
		f->error = prefer_word;
		return false;
	}
	ut32 capacity = f->capacity? f->capacity * 4: INITIAL_NODES;
	size_t bytes;
	if (capacity > MAX_NODES || r_mul_overflow_size_t (capacity, sizeof (Decision), &bytes)) {
		f->error = "ESIL factor node limit reached";
		return false;
	}
	Decision *nodes = realloc (f->nodes, bytes);
	if (!nodes) {
		f->error = "Cannot grow ESIL factor graph";
		return false;
	}
	f->nodes = nodes;
	free (f->buckets);
	free (f->cache);
	f->buckets = calloc (capacity, sizeof (ut32));
	f->cache = calloc (capacity / 2, sizeof (Memo));
	if (!f->buckets || !f->cache) {
		f->error = "Cannot allocate ESIL factor tables";
		return false;
	}
	f->capacity = capacity;
	ut32 i;
	for (i = 1; i < f->count; i++) {
		Decision *d = &nodes[i];
		ut32 bucket = index_hash (d->var, d->low, d->high) & (capacity - 1);
		d->next = f->buckets[bucket];
		f->buckets[bucket] = i;
	}
	return true;
}

// A regular low edge gives both polarities of a function the same unique node.
static ut32 decision(Factor *f, ut16 var, ut32 low, ut32 high) {
	if (low == high || f->error) {
		return low;
	}
	ut32 flip = low & 1;
	low ^= flip;
	high ^= flip;
	ut32 hash = index_hash (var, low, high);
	ut32 id = f->buckets[hash & (f->capacity - 1)];
	while (id) {
		const Decision *d = &f->nodes[id];
		if (d->var == var && d->low == low && d->high == high) {
			return (id << 1) | flip;
		}
		if (exhausted (f)) {
			return 0;
		}
		id = d->next;
	}
	if (f->count == f->capacity && !grow_graph (f)) {
		return 0;
	}
	ut32 *head = &f->buckets[hash & (f->capacity - 1)];
	id = f->count++;
	ut16 support = node (f, low)->support | node (f, high)->support | (1U << (var % MAX_REGS));
	f->nodes[id] = (Decision){ low, high, *head, var, support };
	*head = id;
	return (id << 1) | flip;
}

static ut32 combine(Factor *f, char op, ut32 a, ut32 b) {
	if (exhausted (f)) {
		return 0;
	}
	if (a > b) {
		ut32 tmp = a;
		a = b;
		b = tmp;
	}
	if (a < 2) {
		if (op == '^') {
			return a ^ b;
		}
		if (op == '&') {
			return a? b: 0;
		}
		return a? 1: b;
	}
	if ((a ^ b) < 2) {
		if (op == '^') {
			return a ^ b;
		}
		return a == b? a: op == '|';
	}
	ut32 flip = 0;
	if (op == '^') {
		flip = (a ^ b) & 1;
		a &= ~1U;
		b &= ~1U;
	} else if (op == '|') {
		op = '&';
		a ^= 1;
		b ^= 1;
		flip = 1;
	}
	ut32 hash = index_hash (op, a, b);
	const Memo *m = &f->cache[hash & (f->capacity / 2 - 1)];
	if (m->op == (ut32)op && m->a == a && m->b == b) {
		return m->result ^ flip;
	}
	// Recursive calls can move the node array and replace the cache.
	const Decision x = *node (f, a), y = *node (f, b);
	ut16 var = R_MIN (x.var, y.var);
	ut32 low = combine (f, op, x.var == var? x.low ^ (a & 1): a, y.var == var? y.low ^ (b & 1): b);
	ut32 high = combine (f, op, x.var == var? x.high ^ (a & 1): a, y.var == var? y.high ^ (b & 1): b);
	ut32 result = decision (f, var, low, high);
	if (!f->error) {
		f->cache[hash & (f->capacity / 2 - 1)] = (Memo){ op, a, b, result };
	}
	return result ^ flip;
}

static Word literal(ut64 n) {
	Word w;
	int i;
	for (i = 0; i < 64; i++) {
		w.bit[i] = (n >> i) & 1;
	}
	return w;
}

static ut32 column(Factor *f, char op, ut32 x, ut32 y, ut32 *carry) {
	if (op != '+' && op != '-') {
		return combine (f, op, x, y);
	}
	if (op == '-') {
		y ^= 1;
	}
	ut32 parity = combine (f, '^', x, y);
	ut32 sum = combine (f, '^', parity, *carry);
	ut32 generate = combine (f, '&', x, y);
	ut32 propagate = combine (f, '&', parity, *carry);
	*carry = combine (f, '|', generate, propagate);
	return sum;
}

static Word binary(Factor *f, char op, const Word *a, const Word *b, int bits) {
	Word out = {0};
	ut32 carry = op == '-';
	int i;
	for (i = 0; i < bits && !f->error; i++) {
		out.bit[i] = column (f, op, a->bit[i], b->bit[i], &carry);
	}
	return out;
}

static Word product(Factor *f, const Word *a, const Word *b, int bits) {
	Word out = {0};
	int i, j;
	for (i = 0; i < bits && !f->error; i++) {
		if (!b->bit[i]) {
			continue;
		}
		ut32 carry = 0;
		for (j = i; j < bits; j++) {
			ut32 bit = combine (f, '&', a->bit[j - i], b->bit[i]);
			out.bit[j] = column (f, '+', out.bit[j], bit, &carry);
		}
	}
	return out;
}

// Recode runs of set bits as the difference of two shifts, modulo the width.
static Word scaled(Factor *f, const Word *a, ut64 k, int bits) {
	Word out = {0};
	k &= r_num_bitmask (bits);
	while (k && !f->error) {
		int shift = r_bits_ctz64 (k);
		bool sub = ((k >> shift) & 7) == 7;
		ut64 unit = (ut64)1 << shift;
		k = sub? k + unit: k - unit;
		ut32 carry = sub;
		int i;
		for (i = shift; i < bits; i++) {
			out.bit[i] = column (f, sub? '-': '+', out.bit[i], a->bit[i - shift], &carry);
		}
	}
	return out;
}

// Eliminate other inputs by OR (existential), AND (universal) or fixing them to zero.
static ut32 project(Factor *f, ut32 id, ut16 keep, char join) {
	const Decision d = *node (f, id);
	keep &= d.support;
	if (keep == d.support || exhausted (f)) {
		return id;
	}
	// A nonconstant bit takes both values when all its inputs are eliminated.
	if (!keep) {
		return join? join == '|': id & 1;
	}
	ut32 flip = id & 1;
	id ^= flip;
	if (flip && join) {
		join = join == '|'? '&': '|';
	}
	ut32 key = 256 + join;
	ut32 hash = index_hash (key, id, keep);
	const Memo *m = &f->cache[hash & (f->capacity / 2 - 1)];
	if (m->op == key && m->a == id && m->b == keep) {
		return m->result ^ flip;
	}
	bool kept = keep & (1U << (d.var % MAX_REGS));
	ut32 result = project (f, d.low, keep, join);
	if (kept || join) {
		ut32 high = project (f, d.high, keep, join);
		result = kept? decision (f, d.var, result, high): combine (f, join, result, high);
	}
	if (!f->error) {
		f->cache[hash & (f->capacity / 2 - 1)] = (Memo){ key, id, keep, result };
	}
	return result ^ flip;
}

static int source_bit(const Decision *d) {
	return 63 - (d->var / MAX_REGS) % 64;
}

static ut16 support_of(Factor *f, const Word *w) {
	ut16 support = 0;
	int i;
	for (i = 0; i < 64; i++) {
		support |= node (f, w->bit[i])->support;
	}
	return support;
}

static ut64 at_input(Factor *f, const Word *w, ut64 input) {
	ut64 n = 0;
	int i;
	for (i = 0; i < 64; i++) {
		ut32 id = w->bit[i];
		while (input && id > 1) {
			const Decision *d = node (f, id);
			bool high = (input >> source_bit (d)) & 1;
			id = (id & 1) ^ (high? d->high: d->low);
		}
		n |= (ut64)(id & 1) << i;
	}
	return n;
}

static char *with_offset(char *expr, char op, ut64 n) {
	if (!expr || !n) {
		return expr;
	}
	char *result = op == '+' && -n <= UT32_MAX
		? r_str_newf ("0x%"PFMT64x",%s,-", -n, expr)
		: r_str_newf ("%s,0x%"PFMT64x",%c", expr, n, op);
	free (expr);
	return result;
}

// Group independent bit wires by displacement, even when they form a permutation.
static char *factor_wires(Factor *f, const Word *w, RRegItem *reg, ut64 base, int bits) {
	ut64 masks[127] = {0};
	int i;
	for (i = 0; i < 64; i++) {
		if (w->bit[i] > 1) {
			const Decision *d = node (f, w->bit[i]);
			if (d->low > 1 || d->high > 1) {
				return NULL;
			}
			int source = source_bit (d);
			masks[63 + i - source] |= (ut64)1 << i;
		}
	}
	RStrBuf buf;
	r_strbuf_init (&buf);
	for (i = 0; i < R_ARRAY_SIZE (masks); i++) {
		if (!masks[i]) {
			continue;
		}
		bool more = r_strbuf_length (&buf) > 0;
		int shift = i - 63;
		ut64 all = r_num_bitmask (reg->size);
		all = shift < 0? all >> -shift: all << shift;
		all &= r_num_bitmask (bits);
		if ((more && !r_strbuf_append (&buf, ","))
				|| (shift && !r_strbuf_appendf (&buf, "%d,", R_ABS (shift)))
				|| !r_strbuf_append (&buf, reg->name)
				|| (shift && !r_strbuf_append (&buf, shift < 0? ",>>": ",<<"))
				|| (masks[i] != all && !r_strbuf_appendf (&buf, ",0x%"PFMT64x",&", masks[i]))
				|| (more && !r_strbuf_append (&buf, ",|"))) {
			r_strbuf_fini (&buf);
			return NULL;
		}
	}
	return with_offset (r_strbuf_drain_nofree (&buf), '^', base);
}

// A chain with one common rejecting terminal describes a masked equality.
static char *factor_test(Factor *f, const Word *w, RRegItem *reg) {
	ut64 scale = 0, mask = 0, value = 0;
	ut32 id = 0;
	int i;
	for (i = 0; i < 64; i++) {
		if (w->bit[i]) {
			if (id && w->bit[i] != id) {
				return NULL;
			}
			id = w->bit[i];
			scale |= (ut64)1 << i;
		}
	}
	const Decision *first = node (f, id);
	ut32 reject = (first->low < 2? first->low: first->high) ^ (id & 1);
	if (reject > 1) {
		return NULL;
	}
	while (id > 1) {
		const Decision *d = node (f, id);
		ut64 bit = (ut64)1 << source_bit (d);
		mask |= bit;
		ut32 low = d->low ^ (id & 1);
		ut32 high = d->high ^ (id & 1);
		if (low == reject) {
			value |= bit;
			id = high;
		} else if (high == reject) {
			id = low;
		} else {
			return NULL;
		}
	}
	char *expr = mask == r_num_bitmask (reg->size)? strdup (reg->name): r_str_newf ("%s,0x%"PFMT64x",&", reg->name, mask);
	expr = with_offset (expr, '^', value);
	char *test = r_str_newf ("%s,%s", expr, reject? "!,!": "!");
	free (expr);
	return with_offset (test, '*', scale == 1? 0: scale);
}

static char *factor_leaf(Factor *f, const Word *w, Binding *reg, ut64 base, int bits) {
	char *expr = factor_wires (f, w, reg->item, base, bits);
	if (expr) {
		return expr;
	}
	expr = factor_test (f, w, reg->item);
	if (expr) {
		return expr;
	}
	// The intercept and slope determine a candidate, never its validity.
	ut64 slope = (at_input (f, w, 1) - base) & r_num_bitmask (bits);
	if (!slope) {
		return NULL;
	}
	bool negative = (slope >> (bits - 1)) != 0;
	ut64 magnitude = negative? (-slope & r_num_bitmask (bits)): slope;
	Word offset = literal (base);
	Word test = scaled (f, &RVecFactorTerm_at (&f->terms, reg->input)->value, magnitude, bits);
	test = binary (f, negative? '-': '+', &offset, &test, bits);
	if (memcmp (&test, w, sizeof (test))) {
		return NULL;
	}
	const char *name = reg->item->name;
	expr = magnitude == 1? strdup (name): r_str_newf ("%s,0x%"PFMT64x",*", name, magnitude);
	if (negative) {
		char *result = r_str_newf ("%s,0x%"PFMT64x",-", expr, base);
		free (expr);
		return result;
	}
	return with_offset (expr, '+', base);
}

// Refute a cut at the first mismatching column, before building higher carries.
static bool split(Factor *f, const Word *w, int bits, ut16 left, char op, ut64 base, Word *a, Word *b) {
	char join = op == '&'? '|': op == '|'? '&': 0;
	ut32 carry = 0, borrow = 1;
	int i;
	for (i = 0; i < bits; i++) {
		a->bit[i] = project (f, w->bit[i], left, join);
		ut32 y = project (f, w->bit[i], ~left, join);
		if (!join && base) {
			y = column (f, op == '+'? '-': '^', y, (base >> i) & 1, &borrow);
		}
		b->bit[i] = y;
		if (column (f, op, a->bit[i], y, &carry) != w->bit[i] || f->error) {
			return false;
		}
	}
	return true;
}

static char *factor_word(Factor *f, const Word *w, int bits) {
	if (exhausted (f)) {
		return NULL;
	}
	ut16 support = support_of (f, w);
	ut64 base = at_input (f, w, 0);
	if (!support) {
		return r_str_newf ("0x%"PFMT64x, base);
	}
	if (!(support & (support - 1))) {
		return factor_leaf (f, w, &f->regs[r_bits_ctz32 (support)], base, bits);
	}
	// A nonzero intercept can be attached to either side of a cut.
	ut16 first = 1U << r_bits_ctz32 (support);
	ut16 left;
	for (left = (support - 1) & support; left && !f->error; left = (left - 1) & support) {
		const char *p = left & first? "^&|+": base? "^+": "";
		for (; *p && !f->error; p++) {
			Word a = {0}, b = {0};
			if (!split (f, w, bits, left, *p, base, &a, &b)) {
				continue;
			}
			char *x = factor_word (f, &a, bits);
			if (!x) {
				continue;
			}
			char *y = factor_word (f, &b, bits);
			char *expr = y? r_str_newf ("%s,%s,%c", x, y, *p): NULL;
			free (x);
			free (y);
			if (expr) {
				return expr;
			}
		}
	}
	// Removing an outer offset preserves support but makes the intercept zero.
	if (base && !f->error) {
		Word bias = literal (base);
		Word body = binary (f, '^', w, &bias, bits);
		char *expr = factor_word (f, &body, bits);
		if (expr) {
			return with_offset (expr, '^', base);
		}
		body = binary (f, '-', w, &bias, bits);
		return with_offset (factor_word (f, &body, bits), '+', base);
	}
	return NULL;
}

static char *synthesize(Factor *f, const Word *w) {
	char *expr = factor_word (f, w, 64);
	if (!expr && !f->error) {
		int bits = 64;
		while (bits > 0 && !w->bit[bits - 1]) {
			bits--;
		}
		if (bits && bits < 64) {
			expr = with_offset (factor_word (f, w, bits), '&', r_num_bitmask (bits));
		}
	}
	return expr;
}

// Overestimate the bits that can be set. Carries can only travel upwards.
static ut64 possible_bits(const Term *terms, char op, int left, int right, ut64 n) {
	ut64 x = terms[left].possible, y = terms[right].possible;
	switch (op) {
	case 'n': return n;
	case '!': return 1;
	case '&': return x & y;
	case '^':
	case '|': return x | y;
	case '<': return y < 64? x << y: 0;
	case '>': return y < 64? x >> y: 0;
	case '+':
	case '-': return (x | y) | -(x | y);
	case '*':
		// Multiply the lowest possible set bits; overflow means a zero product.
		return -((x & -x) * (y & -y));
	}
	return UT64_MAX;
}

// Number terms in evaluation order so liveness and bit demand need just one reverse pass.
static int intern(Factor *f, char op, int left, int right, ut64 n) {
	if (f->error) {
		return 0;
	}
	if (left > right && strchr ("+*&|^", op)) {
		int tmp = left;
		left = right;
		right = tmp;
	}
	ut32 hash = index_hash (op, left, right) ^ (ut32)n ^ (ut32)(n >> 32);
	ut16 *slot = &f->term_heads[hash % TERM_BUCKETS];
	ut16 match = op == '?'? 0: *slot;
	while (match && !exhausted (f)) {
		const Term *prev = RVecFactorTerm_at (&f->terms, match);
		if (prev->op == op && prev->left == left && prev->right == right && prev->literal == n) {
			return match;
		}
		match = prev->link;
	}
	size_t id = RVecFactorTerm_length (&f->terms);
	if (id == MAX_TERMS) {
		f->error = "Too many ESIL terms";
		return 0;
	}
	Term *t = RVecFactorTerm_emplace_back (&f->terms);
	if (!t) {
		f->error = "Cannot allocate ESIL terms";
		return 0;
	}
	t->op = op;
	t->left = left;
	t->right = right;
	t->literal = n;
	const Term *terms = R_VEC_START_ITER (&f->terms);
	t->normalized = terms[left].normalized || terms[right].normalized;
	t->possible = possible_bits (terms, op, left, right, n);
	t->link = *slot;
	*slot = id;
	return id;
}

static int unscale(Factor *f, const Term *terms, int id, ut64 *scale) {
	const Term *t = &terms[id];
	while ((t->op == '*' || t->op == '<') && !exhausted (f)) {
		const Term *k = &terms[t->right];
		if (k->op == 'n') {
			if (t->op == '*') {
				*scale *= k->literal;
			} else {
				*scale = k->literal < 64? *scale << k->literal: 0;
			}
			id = t->left;
		} else if (t->op == '*' && terms[t->left].op == 'n') {
			*scale *= terms[t->left].literal;
			id = t->right;
		} else {
			break;
		}
		t = &terms[id];
	}
	return id;
}

// Sparse polynomials modulo 2^64; opaque words need not be independent.
#define MAX_DEGREE 4
typedef struct {
	ut64 coeff;
	ut32 factor[MAX_DEGREE];
	ut16 pending[MAX_DEGREE];
	int degree, count;
} Product;

typedef struct {
	Product terms[24];
	int length, steps;
	bool lift;
} Polynomial;

static bool expand_product(const Term *terms, Polynomial *poly, Product p) {
	while (p.count && p.coeff) {
		if (++poly->steps > 128) {
			return false;
		}
		ut32 id = p.pending[--p.count];
		const Term *t = &terms[id];
		switch (t->op) {
		case 'n':
			p.coeff *= t->literal;
			continue;
		case '+':
		case '-':
			p.pending[p.count++] = t->left;
			if (!expand_product (terms, poly, p)) {
				return false;
			}
			p.pending[p.count - 1] = t->right;
			if (t->op == '-') {
				p.coeff = -p.coeff;
			}
			continue;
		case '<': {
			ut64 shift = terms[t->right].literal;
			p.coeff = shift < 64? p.coeff << shift: 0;
			p.pending[p.count++] = t->left;
			continue;
		}
		case '*':
			if (p.count + p.degree + 2 > MAX_DEGREE) {
				return false;
			}
			p.pending[p.count++] = t->left;
			p.pending[p.count++] = t->right;
			continue;
		case '^':
		case '|':
			if (!poly->lift || terms[t->left].op == 'n' || terms[t->right].op == 'n') {
				break;
			}
			// x|y = x+y-(x&y), x^y = x+y-2*(x&y), also under multiplication.
			p.pending[p.count++] = t->left;
			if (!expand_product (terms, poly, p)) {
				return false;
			}
			p.pending[p.count - 1] = t->right;
			if (!expand_product (terms, poly, p)) {
				return false;
			}
			p.count--;
			p.coeff *= t->op == '^'? -2: -1;
			// fall through
		case '&':
			if (terms[t->left].op == 'n' || terms[t->right].op == 'n') {
				break;
			}
			id = ((ut32)t->left << 16) | t->right;
			break;
		default:
			break;
		}
		int i = p.degree++;
		while (i && p.factor[i - 1] > id) {
			p.factor[i] = p.factor[i - 1];
			i--;
		}
		p.factor[i] = id;
	}
	if (!p.coeff) {
		return true;
	}
	int i;
	for (i = 0; i < poly->length; i++) {
		Product *q = &poly->terms[i];
		if (!memcmp (q->factor, p.factor, sizeof (p.factor))) {
			q->coeff += p.coeff;
			if (!q->coeff) {
				*q = poly->terms[--poly->length];
			}
			return true;
		}
	}
	if (poly->length == R_ARRAY_SIZE (poly->terms)) {
		return false;
	}
	poly->terms[poly->length++] = p;
	return true;
}

// Term ids fit in 16 bits. A pair denotes an intersection not yet interned.
static int atom(Factor *f, ut32 id) {
	return id >> 16? intern (f, '&', id >> 16, id & UT16_MAX, 0): id;
}

// Recode k*(x&y) as k*(x+y-(x|y)), or twice that intersection using XOR.
static int rebase(Factor *f, Polynomial *poly) {
	Product *p = poly->terms;
	int i, j, edges = 0;
	ut64 scale = 0;
	for (i = 0; i < poly->length; i++) {
		if (p[i].degree != 1) {
			return 0;
		}
		if (p[i].factor[0] >> 16) {
			edges++;
			if (!scale || p[i].coeff * 2 == scale) {
				scale = p[i].coeff;
			}
		}
	}
	if (edges < 2) {
		return 0;
	}
	for (i = 0; i < poly->length; i++) {
		ut32 pair = p[i].factor[0];
		if (!(pair >> 16)) {
			continue;
		}
		if (p[i].coeff != scale && p[i].coeff != 2 * scale) {
			return 0;
		}
		int found = 0;
		for (j = 0; j < poly->length; j++) {
			ut32 id = p[j].factor[0];
			if (id == (pair >> 16) || id == (pair & UT16_MAX)) {
				p[j].coeff += scale;
				found++;
			}
		}
		if (found != 2) {
			return 0;
		}
	}
	// Accept only when the gate sum leaves at most one vertex as an offset.
	int residual = 0;
	for (i = 0; i < poly->length; i++) {
		ut32 id = p[i].factor[0];
		if (!(id >> 16) && p[i].coeff) {
			if (residual || p[i].coeff != scale) {
				return 0;
			}
			residual = id;
		}
	}
	int sum = 0;
	for (i = 0; i < poly->length; i++) {
		ut32 pair = p[i].factor[0];
		if (pair >> 16) {
			char op = p[i].coeff == scale? '|': '^';
			int gate = intern (f, op, pair >> 16, pair & UT16_MAX, 0);
			sum = sum? intern (f, '+', sum, gate, 0): gate;
		}
	}
	if (residual) {
		sum = intern (f, '-', residual, sum, 0);
	} else {
		scale = -scale;
	}
	if (scale == 1) {
		return sum;
	}
	int k = intern (f, 'n', 0, 0, scale);
	return intern (f, '*', sum, k, 0);
}

// Commit only a complete reduction. A failed expansion leaves the DAG intact.
static int reduce_sum(Factor *f, const Term *terms, char op, int left, int right, bool lift) {
	Polynomial poly = { .lift = lift };
	Product p = { .coeff = 1, .pending = { left }, .count = 1 };
	if (!expand_product (terms, &poly, p)) {
		return 0;
	}
	p.pending[0] = right;
	p.coeff = op == '+'? 1: UT64_MAX;
	if (!expand_product (terms, &poly, p)) {
		return 0;
	}
	if (!poly.length) {
		return intern (f, 'n', 0, 0, 0);
	}
	Product *a = poly.terms, *b = a + 1;
	if (poly.length == 1) {
		if (!a->degree) {
			return intern (f, 'n', 0, 0, a->coeff);
		}
		int i, id = atom (f, a->factor[0]);
		for (i = 1; i < a->degree; i++) {
			id = intern (f, '*', id, atom (f, a->factor[i]), 0);
		}
		if (a->coeff != 1) {
			int scale = intern (f, 'n', 0, 0, a->coeff);
			id = intern (f, '*', id, scale, 0);
		}
		return id;
	}
	if (lift && poly.length >= 4) {
		int id = rebase (f, &poly);
		if (id) {
			RVecFactorTerm_at (&f->terms, id)->normalized = true;
		}
		return id;
	}
	if (poly.length == 2 && a->degree == 2 && b->degree == 2 && a->coeff == 1 && b->coeff == 1) {
		int i, j;
		for (i = 0; i < 2; i++) {
			for (j = 0; j < 2; j++) {
				if (a->factor[i] == b->factor[j]) {
					int x = atom (f, a->factor[1 - i]);
					int y = atom (f, b->factor[1 - j]);
					int sum = intern (f, '+', x, y, 0);
					return intern (f, '*', atom (f, a->factor[i]), sum, 0);
				}
			}
		}
	}
	return 0;
}

// If a product equals an odd word, all its factors are odd.
static int fold_test(Factor *f, const Term *terms, char op, int test, int x) {
	const Term *cmp = &terms[op == '!'? test: terms[test].left];
	if (cmp->op != '^' && cmp->op != '-') {
		return 0;
	}
	int k = terms[cmp->left].op == 'n'? cmp->left: cmp->right;
	if (terms[k].op != 'n') {
		return 0;
	}
	ut64 n = terms[k].literal;
	const Term *p = &terms[k == cmp->left? cmp->right: cmp->left];
	if (op == '!') {
		return (n & ~p->possible)? intern (f, 'n', 0, 0, 0): 0;
	}
	if (!(n & 1) || p->op != '*' || (p->left != x && p->right != x)) {
		return 0;
	}
	if (op == '^') {
		// Toggling a known set bit is a subtraction, even under an outer sum.
		int id = intern (f, '-', x, test, 0);
		if (id) {
			RVecFactorTerm_at (&f->terms, id)->normalized = true;
		}
		return id;
	}
	return op == '&'? test: x;
}

static ut64 constant_op(char op, ut64 x, ut64 y) {
	switch (op) {
	case '+': return x + y;
	case '-': return x - y;
	case '*': return x * y;
	case '&': return x & y;
	case '|': return x | y;
	case '^': return x ^ y;
	case '!': return !x;
	case '<': return y < 64? x << y: 0;
	case '>': return y < 64? x >> y: 0;
	}
	R_WARN_IF_REACHED ();
	return 0;
}

static int fold_term(Factor *f, char op, int left, int right, ut64 n) {
	if (!left || f->error) {
		return intern (f, op, left, right, n);
	}
	const Term *terms = R_VEC_START_ITER (&f->terms);
	const Term *l = &terms[left], *r = &terms[right];
	if (op == '&' && !(l->possible & r->possible)) {
		return intern (f, 'n', 0, 0, 0);
	}
	if (left == right && (op == '&' || op == '|')) {
		return left;
	}
	if (l->op == 'n' && (r->op == 'n' || op == '!')) {
		n = constant_op (op, l->literal, r->literal);
		return intern (f, 'n', 0, 0, n);
	}
	if (l->op == 'n' || r->op == 'n') {
		int k = l->op == 'n'? left: right;
		int other = k == left? right: left;
		ut64 v = terms[k].literal;
		const Term *inner = &terms[other];
		if (op == '&' && !(inner->possible & ~v)) {
			return other;
		}
		if (inner->op == op && strchr ("^&|+", op)) {
			int prev = terms[inner->left].op == 'n'? inner->left: inner->right;
			if (terms[prev].op == 'n') {
				other = prev == inner->left? inner->right: inner->left;
				v = constant_op (op, v, terms[prev].literal);
				if (v == (op == '&'? UT64_MAX: 0)) {
					return other;
				}
				k = intern (f, 'n', 0, 0, v);
				if ((op == '&' && !v) || (op == '|' && v == UT64_MAX)) {
					return k;
				}
				return intern (f, op, other, k, 0);
			}
		}
		if ((!v && strchr ("+^|", op)) || (v == 1 && op == '*')
				|| (!v && k == right && strchr ("-<>", op))) {
			return other;
		}
		if ((!v && op == '*') || (v == UT64_MAX && op == '|')) {
			return k;
		}
		if ((op == '<' || op == '>') && v >= 64) {
			return intern (f, 'n', 0, 0, 0);
		}
		if (op == '*') {
			int base = unscale (f, terms, other, &v);
			if (other != base) {
				if (v == 1) {
					return base;
				}
				k = intern (f, 'n', 0, 0, v);
				return v? intern (f, '*', base, k, 0): k;
			}
		}
	}
	if (op == '!' || ((l->op == '!' || r->op == '!') && strchr ("^&|", op))) {
		bool first = op == '!' || l->op == '!';
		int folded = fold_test (f, terms, op, first? left: right, first? right: left);
		if (folded || f->error) {
			return folded;
		}
	}
	if (op == '^' && left == right) {
		return intern (f, 'n', 0, 0, 0);
	}
	if (op != '+' && op != '-') {
		return intern (f, op, left, right, n);
	}
	return 0;
}

// A symmetric gate on two words is a weighted sum of its 01 and 11 columns.
static int term(Factor *f, char op, int left, int right, ut64 n) {
	int folded = fold_term (f, op, left, right, n);
	if (folded || f->error || !left) {
		return folded;
	}
	const Term *terms = R_VEC_START_ITER (&f->terms);
	ut64 x = 1, y = op == '+'? 1: UT64_MAX;
	int a = unscale (f, terms, left, &x);
	int b = unscale (f, terms, right, &y);
	ut64 scale = x + y;
	if (a != b) {
		const Term *u = &terms[a], *v = &terms[b];
		if (u->left != v->left || u->right != v->right || !strchr ("&|^", u->op) || !strchr ("&|^", v->op)) {
			if (strchr ("+-*", terms[left].op) || strchr ("+-*", terms[right].op)) {
				int reduced = reduce_sum (f, terms, op, left, right, false);
				if (!reduced && !f->error) {
					reduced = reduce_sum (f, terms, op, left, right, true);
				}
				if (reduced) {
					return reduced;
				}
			}
			return intern (f, op, left, right, n);
		}
		ut64 one = (u->op == '&'? 0: x) + (v->op == '&'? 0: y);
		ut64 both = (u->op == '^'? 0: x) + (v->op == '^'? 0: y);
		char gate;
		if (!one || !both) {
			gate = one? '^': '&';
		} else if (one == both) {
			gate = '|';
		} else if (one * 2 == both) {
			gate = '+';
		} else if (both * 2 == one || one * 3 == both) {
			// (2,1) = OR + XOR; (1,3) = ADD + AND.
			bool parity = both * 2 == one;
			int l = u->left, r = u->right;
			int p = intern (f, parity? '|': '+', l, r, 0);
			int q = intern (f, parity? '^': '&', l, r, 0);
			a = intern (f, '+', p, q, 0);
			scale = parity? both: one;
			gate = 0;
		} else if (x != 1 && (x == y || x == -y)) {
			gate = x == y? '+': '-';
			int sum = intern (f, gate, a, b, 0);
			int k = intern (f, 'n', 0, 0, x);
			return intern (f, '*', sum, k, 0);
		} else {
			return intern (f, op, left, right, n);
		}
		if (gate) {
			a = intern (f, gate, u->left, u->right, 0);
			scale = one? one: both;
		}
	}
	if (!scale) {
		return intern (f, 'n', 0, 0, 0);
	}
	if (scale == 1) {
		return a;
	}
	int k = intern (f, 'n', 0, 0, scale);
	return intern (f, '*', a, k, 0);
}

static int binding(Factor *f, const char *name) {
	int i;
	for (i = 0; i < f->nregs; i++) {
		if (!strcmp (name, f->regs[i].item->name)) {
			return i;
		}
	}
	const char *p;
	for (p = name; *p; p++) {
		if (!isalnum ((ut8)*p) && *p != '_') {
			return -1;
		}
	}
	if (i == MAX_REGS || !isalpha ((ut8)*name) || p - name > 64) {
		return -1;
	}
	RReg *regs = f->core->anal->reg;
	RRegItem *r = r_reg_get (regs, name, -1);
	if (!r) {
		return -1;
	}
	const char *pc = r_reg_alias_getname (regs, R_REG_ALIAS_PC);
	if (r->ro || r->offset < 0 || r->size < 1 || r->size > 64 || strcmp (name, r->name)
			|| (pc && !strcmp (name, pc)) || (r->type != R_REG_TYPE_GPR && r->type != R_REG_TYPE_FLG)) {
		r_unref (r);
		return -1;
	}
	for (i = 0; i < f->nregs; i++) {
		const RRegItem *other = f->regs[i].item;
		if (r->arena == other->arena && (st64)r->offset < (st64)other->offset + other->size
				&& (st64)other->offset < (st64)r->offset + r->size) {
			r_unref (r);
			return -1;
		}
	}
	int id = term (f, 'r', 0, 0, i);
	if (id) {
		RVecFactorTerm_at (&f->terms, id)->possible = r_num_bitmask (r->size);
	}
	f->regs[i] = (Binding){ r, id, id, false };
	f->nregs++;
	return i;
}

// Negative stack entries are references: ESIL reads a register at pop, not push.
static int resolve(Factor *f, int ref) {
	return ref < 0? f->regs[-ref - 1].current: ref;
}

static int parse_esil(Factor *f, const char *expr, bool instruction) {
	int stack[MAX_STACK_DEPTH], sp = 0;
	if (R_STR_ISEMPTY (expr) || strlen (expr) > MAX_EXPR_BYTES) {
		return 0;
	}
	char *copy = strdup (expr);
	int i, count = r_str_split (copy, ',');
	f->tokens += count;
	char *s = copy;
	for (i = 0; i < count && !f->error; i++, s += strlen (s) + 1) {
		char op = *s;
		if (!op) {
			break;
		}
		bool assign = !strcmp (s, "=") || !strcmp (s, ":=");
		bool update = strchr ("+-*&|^", op) && !strcmp (s + 1, "=");
		bool shift = !strcmp (s, "<<") || !strcmp (s, ">>");
		if (assign || update || shift || (!s[1] && strchr ("+-*&|^", op))) {
			if (sp < 2) {
				break;
			}
			int dst = stack[--sp];
			int source = resolve (f, stack[--sp]);
			int value = source;
			if (shift && RVecFactorTerm_at (&f->terms, source)->op != 'n') {
				break;
			}
			if (!assign) {
				value = term (f, op, resolve (f, dst), source, 0);
			}
			if (assign || update) {
				if (!instruction || dst >= 0) {
					break;
				}
				if (assign) {
					f->tokens -= 2;
				}
				Binding *reg = &f->regs[-dst - 1];
				if (reg->item->size < 64) {
					int mask = term (f, 'n', 0, 0, r_num_bitmask (reg->item->size));
					value = term (f, '&', value, mask, 0);
				}
				reg->current = value;
				reg->written = true;
			} else {
				stack[sp++] = value;
			}
		} else if (!strcmp (s, "ROR") && sp >= 2 && f->core->anal->config->bits == 64) {
			int dst = stack[--sp];
			const Term *amount = RVecFactorTerm_at (&f->terms, resolve (f, stack[sp - 1]));
			if (amount->op != 'n' || (dst < 0 && f->regs[-dst - 1].item->size != 64)) {
				break;
			}
			int shift = amount->literal & 63;
			int a = resolve (f, dst);
			int lo = term (f, 'n', 0, 0, shift);
			int hi = term (f, 'n', 0, 0, 64 - shift);
			int right = term (f, '>', a, lo, 0);
			int left = term (f, '<', a, hi, 0);
			stack[sp - 1] = term (f, '|', left, right, 0);
		} else if (!strcmp (s, "!")) {
			if (!sp) {
				break;
			}
			stack[sp - 1] = term (f, '!', resolve (f, stack[sp - 1]), 0, 0);
		} else if (sp == R_ARRAY_SIZE (stack)) {
			break;
		} else if (isdigit ((ut8)op) || (op == '-' && isdigit ((ut8)s[1]))) {
			char *end;
			errno = 0;
			ut64 value = strtoull (s, &end, r_str_startswith (s, "0x")? 16: 10);
			if (*end || errno == ERANGE) {
				break;
			}
			stack[sp++] = term (f, 'n', 0, 0, value);
		} else if (instruction && op == '$' && s[1] && !s[2] && strchr ("zpcsbo", s[1])) {
			// Status computations may be dead, but must never become guessed inputs.
			if (strchr ("csbo", s[1])) {
				if (!sp) {
					break;
				}
				sp--;
			}
			stack[sp++] = term (f, '?', 0, 0, 0);
		} else {
			int reg = binding (f, s);
			if (reg < 0) {
				break;
			}
			stack[sp++] = -reg - 1;
		}
	}
	bool ok = i == count && !f->error;
	free (copy);
	if (instruction) {
		return ok && !sp;
	}
	return ok && sp == 1? resolve (f, stack[0]): 0;
}

// Rank an input bit by the lowest output column it can reach, across all uses.
static void demand(Term *t, int bit, ut8 rank) {
	if (rank && bit >= 0 && bit < 64) {
		t->rank[bit] = R_MAX (t->rank[bit], rank);
		t->need = R_MAX (t->need, bit + 1);
	}
}

static bool mark_inputs(Factor *f, Term *terms, int root) {
	int i, j, inputs = 0;
	for (i = 0; i < 64; i++) {
		demand (&terms[root], i, 64 - i);
	}
	for (i = root; i > 0; i--) {
		Term *t = &terms[i];
		if (!t->need || t->op == 'n') {
			continue;
		}
		if (t->op == 'r') {
			if (++inputs > MAX_INPUTS) {
				f->error = "Too many ESIL inputs";
				return false;
			}
			continue;
		}
		if (t->op == '?') {
			return false;
		}
		Term *a = &terms[t->left], *b = &terms[t->right];
		if (t->op == '<' || t->op == '>') {
			if (b->op != 'n') {
				return false;
			}
			if (b->literal < 64) {
				int shift = b->literal;
				for (j = 0; j < t->need; j++) {
					demand (a, t->op == '<'? j - shift: j + shift, t->rank[j]);
				}
			}
		} else if (t->op == '!') {
			for (j = 0; j < 64; j++) {
				demand (a, j, t->rank[0]);
			}
		} else {
			const Term *mask = a->op == 'n'? a: b;
			ut64 live = t->op == '&' && mask->op == 'n'? mask->literal: UT64_MAX;
			bool carries = t->op == '+' || t->op == '-' || t->op == '*';
			ut8 rank = 0;
			for (j = t->need - 1; j >= 0; j--) {
				rank = carries? R_MAX (rank, t->rank[j]): t->rank[j];
				if ((live >> j) & 1) {
					demand (a, j, rank);
					demand (b, j, rank);
				}
			}
		}
	}
	return true;
}

// Only combine deferred operands when a later operation mixes their inputs.
static void materialize(Factor *f, Term *terms, Term *t) {
	if (!t->depth || f->error) {
		return;
	}
	Term *a = &terms[t->left], *b = &terms[t->right];
	materialize (f, terms, a);
	materialize (f, terms, b);
	t->value = binary (f, t->op, &a->value, &b->value, t->need);
	t->depth = 0;
	t->support = support_of (f, &t->value);
}

// A permutation of complete output columns need not itself have a word cut.
static char *factor_rotation(Factor *f, const Term *terms, const Term *t) {
	if (t->need != 64 || f->core->anal->config->bits != 64 || r_bits_popcount32 (t->support) < 2) {
		return NULL;
	}
	const ut32 *bits = t->value.bit;
	const Term *src;
	for (src = t - 1; src > terms && !f->error; src--) {
		if (src->depth || src->need != 64 || src->support != t->support || !memcmp (&src->value, &t->value, sizeof (Word))) {
			continue;
		}
		const ut32 *v = src->value.bit;
		int k;
		for (k = 1; k < 64 && !exhausted (f); k++) {
			if (v[k] == bits[0] && !memcmp (bits, v + k, (64 - k) * sizeof (ut32))
					&& !memcmp (bits + 64 - k, v, k * sizeof (ut32))) {
				char *body = synthesize (f, &src->value);
				if (body) {
					char *expr = r_str_newf ("%d,%s,ROR", k, body);
					free (body);
					return expr;
				}
				break;
			}
		}
	}
	return NULL;
}

static char *factor_terms(Factor *f, Term *terms, Term *t) {
	if (!t->depth) {
		if (t->need && t->need < 64) {
			Word w = t->value;
			memset (w.bit + t->need, 0, (64 - t->need) * sizeof (ut32));
			return factor_word (f, &w, t->need);
		}
		char *expr = factor_rotation (f, terms, t);
		return expr? expr: synthesize (f, &t->value);
	}
	Term *a = &terms[t->left], *b = &terms[t->right];
	if (!a->support) {
		Term *tmp = a;
		a = b;
		b = tmp;
	}
	if (!b->support) {
		ut64 k = at_input (f, &b->value, 0);
		while (a->depth && a->op == t->op) {
			const Term *left = &terms[a->left], *right = &terms[a->right];
			if (left->support && right->support) {
				break;
			}
			ut64 c = at_input (f, left->support? &right->value: &left->value, 0);
			k = constant_op (t->op, k, c);
			a = &terms[left->support? a->left: a->right];
		}
		ut64 mask = r_num_bitmask (t->need);
		k &= mask;
		if ((t->op == '&' && !k) || (t->op == '|' && k == mask)) {
			return r_str_newf ("0x%"PFMT64x, k);
		}
		if (t->op == '&' && k == mask && a->need >= t->need) {
			return factor_terms (f, terms, a);
		}
		return with_offset (factor_terms (f, terms, a), t->op, k);
	}
	char *x = factor_terms (f, terms, a);
	if (!x) {
		return NULL;
	}
	char *y = factor_terms (f, terms, b);
	char *expr = y? r_str_newf ("%s,%s,%c", x, y, t->op): NULL;
	free (x);
	free (y);
	return expr;
}

// AND and OR can erase an entire operand, even if both vary independently.
static bool keeps_both(const Term *x, const Term *y, char op, int bits) {
	if ((op != '&' && op != '|') || x->depth || y->depth) {
		return true;
	}
	bool left = false, right = false;
	ut32 absorbing = op == '|';
	int i;
	for (i = 0; i < bits; i++) {
		ut32 a = x->value.bit[i], b = y->value.bit[i];
		left |= a > 1 && b != absorbing;
		right |= b > 1 && a != absorbing;
		if (left && right) {
			return true;
		}
	}
	return false;
}

// Count distinct cofactors of the top product bit at a cut below the upper halves.
static bool product_exceeds_graph(Factor *f, const Word *a, const Word *b, int bits) {
	if (bits < 20 || (support_of (f, a) & support_of (f, b))) {
		return false;
	}
	int half = (bits + 1) / 2;
	int i, j;
	ut16 last = 0;
	const Word *inputs[] = { a, b };
	for (i = 0; i < 2; i++) {
		for (j = 0; j < bits; j++) {
			ut32 edge = inputs[i]->bit[j];
			if (!edge) {
				continue;
			}
			const Decision *d = node (f, edge);
			if (edge == 1 || d->low || d->high != 1 || source_bit (d) != j) {
				return false;
			}
			if (j >= half) {
				last = R_MAX (last, d->var);
			}
		}
	}
	// One low bit reads its high partner. All cofactors agree at zero, so none are complements.
	ut32 residuals = 1;
	for (i = 0; i < 2; i++) {
		for (j = half; j < bits; j++) {
			ut32 probe = inputs[1 - i]->bit[bits - 1 - j];
			if (inputs[i]->bit[j] && probe && node (f, probe)->var > last) {
				residuals *= 2;
				if (residuals > MAX_NODES) {
					return true;
				}
			}
		}
	}
	return false;
}

static void evaluate(Factor *f, Term *terms, int root) {
	int i, j;
	for (i = 1; i <= root && !f->error; i++) {
		Term *t = &terms[i];
		if (!t->need) {
			continue;
		}
		Term *x = &terms[t->left], *y = &terms[t->right];
		int depth = R_MAX (x->depth, y->depth);
		// Disjoint operands already give a proved cut. Do not build their cross product.
		if ((depth || (x->support && y->support)) && depth < 2 * MAX_INPUTS
				&& !(x->support & y->support) && strchr ("^&|+", t->op)
				&& keeps_both (x, y, t->op, t->need)) {
			t->support = x->support | y->support;
			t->depth = depth + 1;
			continue;
		}
		materialize (f, terms, x);
		materialize (f, terms, y);
		Word *a = &x->value, *b = &y->value;
		switch (t->op) {
		case 'r':
			// Test high bits first so all outputs share the same lower carry functions.
			for (j = 0; j < f->regs[t->literal].item->size; j++) {
				ut16 rank = t->rank[j]? t->rank[j] - 1: 0;
				ut16 var = (rank * 64 + 63 - j) * MAX_REGS + t->literal;
				t->value.bit[j] = decision (f, var, 0, 1);
			}
			break;
		case 'n':
			t->value = literal (t->literal);
			break;
		case '<':
		case '>': {
			ut64 n = y->literal;
			if (n < 64) {
				int shift = n;
				for (j = 0; j < 64 - shift; j++) {
					t->value.bit[t->op == '<'? j + shift: j] = a->bit[t->op == '<'? j: j + shift];
				}
			}
			break;
		}
		case '!': {
			ut32 any = 0;
			for (j = 0; j < 64; j++) {
				any = combine (f, '|', any, a->bit[j]);
			}
			t->value.bit[0] = any ^ 1;
			break;
		}
		case '*':
			if (x->op == 'n') {
				t->value = scaled (f, b, x->literal, t->need);
			} else if (y->op == 'n') {
				t->value = scaled (f, a, y->literal, t->need);
			} else if (product_exceeds_graph (f, a, b, t->need)) {
				f->error = f->have_word? prefer_word: "ESIL factor node limit reached";
				return;
			} else {
				t->value = product (f, a, b, t->need);
			}
			break;
		default:
			t->value = binary (f, t->op, a, b, t->need);
			break;
		}
		t->support = support_of (f, &t->value);
	}
}

// ESIL rotates a bare register at its own width, a temporary at the configured width.
static const Term *rotation(Factor *f, const Term *terms, const Term *t) {
	if (!strchr ("+^|", t->op) || f->core->anal->config->bits != 64) {
		return NULL;
	}
	const Term *a = &terms[t->left], *b = &terms[t->right];
	const Term *lo = a->op == '>'? a: b;
	const Term *hi = lo == a? b: a;
	if (lo->op != '>' || hi->op != '<' || lo->left != hi->left) {
		return NULL;
	}
	ut64 n = terms[lo->right].literal;
	const Term *src = &terms[lo->left];
	if (!n || n >= 64 || terms[hi->right].literal != 64 - n
			|| (src->op == 'r' && f->regs[src->literal].item->size != 64)) {
		return NULL;
	}
	return lo;
}

// A read-once tree supplies a partition at every gate, even for products.
static bool independent(Factor *f, const Term *terms, int id, ut16 *seen, int depth) {
	const Term *t = &terms[id];
	if (depth > MAX_INPUTS * 2) {
		return false;
	}
	if (t->op == 'r') {
		ut16 bit = 1U << t->literal;
		if (*seen & bit) {
			return false;
		}
		*seen |= bit;
		return true;
	}
	const Term *lo = rotation (f, terms, t);
	if (lo) {
		return independent (f, terms, lo->left, seen, depth + 1);
	}
	if (!strchr ("+^*&|<>", t->op)) {
		return false;
	}
	const Term *a = &terms[t->left], *b = &terms[t->right];
	if (a->op == 'n' || b->op == 'n') {
		int other = a->op == 'n'? t->right: t->left;
		ut64 k = a->op == 'n'? a->literal: b->literal;
		bool leaf = terms[other].op == 'r' && f->regs[terms[other].literal].item->size == 64
			&& (t->op == '&' || (k < 64 && strchr ("*<>", t->op)));
		bool bias = t->op == '^' && terms[other].op != '^';
		return (leaf || bias) && independent (f, terms, other, seen, depth + 1);
	}
	if ((t->op == '&' || t->op == '|') && a->op != 'r' && b->op != 'r') {
		return false;
	}
	return independent (f, terms, t->left, seen, depth + 1)
		&& independent (f, terms, t->right, seen, depth + 1);
}

// Bound the serialized tree even if the input DAG has exponential fanout.
static bool emit_term(Factor *f, const Term *terms, int id, int *budget, RStrBuf *buf) {
	if (--*budget < 0) {
		return false;
	}
	const Term *t = &terms[id];
	switch (t->op) {
	case 'n':
		return r_strbuf_appendf (buf, "0x%"PFMT64x, t->literal);
	case 'r':
		return r_strbuf_append (buf, f->regs[t->literal].item->name);
	case '!':
		return emit_term (f, terms, t->left, budget, buf) && r_strbuf_append (buf, ",!");
	case '?':
		return false;
	}
	const Term *lo = rotation (f, terms, t);
	if (lo) {
		(*budget)--;
		return r_strbuf_appendf (buf, "%"PFMT64u",", terms[lo->right].literal)
			&& emit_term (f, terms, lo->left, budget, buf) && r_strbuf_append (buf, ",ROR");
	}
	if (t->op == '>' || t->op == '<') {
		(*budget)--;
		return r_strbuf_appendf (buf, "%"PFMT64u",", terms[t->right].literal)
			&& emit_term (f, terms, t->left, budget, buf)
			&& r_strbuf_append (buf, t->op == '>'? ",>>": ",<<");
	}
	if (t->op == '+') {
		int k = terms[t->left].op == 'n'? t->left: t->right;
		if (terms[k].op == 'n' && -terms[k].literal <= UT32_MAX) {
			(*budget)--;
			return r_strbuf_appendf (buf, "0x%"PFMT64x",", -terms[k].literal)
				&& emit_term (f, terms, k == t->left? t->right: t->left, budget, buf)
				&& r_strbuf_append (buf, ",-");
		}
	}
	bool reverse = t->op == '-' || terms[t->left].op == 'n';
	if (!emit_term (f, terms, reverse? t->right: t->left, budget, buf)
			|| !r_strbuf_append (buf, ",")
			|| !emit_term (f, terms, reverse? t->left: t->right, budget, buf)) {
		return false;
	}
	return r_strbuf_appendf (buf, ",%c", t->op);
}

static char *emit_word(Factor *f, const Term *terms, int root, int limit) {
	if (f->tokens < 2) {
		return NULL;
	}
	int budget = R_MIN (limit, MAX_STACK_DEPTH);
	RStrBuf buf;
	r_strbuf_init (&buf);
	if (!emit_term (f, terms, root, &budget, &buf)) {
		r_strbuf_fini (&buf);
		return NULL;
	}
	return r_strbuf_drain_nofree (&buf);
}

static char *solve_bits(Factor *f, Term *terms, int root) {
	if (!grow_graph (f)) {
		return NULL;
	}
	f->nodes[0] = (Decision){0};
	f->count = 1;
	evaluate (f, terms, root);
	if (f->error) {
		return NULL;
	}
	char *expr = factor_terms (f, terms, &terms[root]);
	if (!expr && !f->error && terms[root].depth) {
		materialize (f, terms, &terms[root]);
		expr = synthesize (f, &terms[root].value);
	}
	return expr;
}

static char *solve(Factor *f, int root) {
	Term *terms = R_VEC_START_ITER (&f->terms);
	if (terms[root].op == 'n') {
		return r_str_newf ("0x%"PFMT64x, terms[root].literal);
	}
	if (terms[root].op == 'r') {
		return strdup (f->regs[terms[root].literal].item->name);
	}
	// Decoder temporaries and dead status writes do not count as live inputs.
	ut16 seen = 0;
	bool cut = strchr ("+^&|", terms[root].op) && independent (f, terms, root, &seen, 0)
		&& (seen & (seen - 1)) && r_bits_popcount32 (seen) <= MAX_INPUTS;
	if (cut || (terms[root].normalized && f->nregs <= MAX_INPUTS)) {
		char *result = emit_word (f, terms, root, f->tokens);
		if (result) {
			return result;
		}
	}
	if (!mark_inputs (f, terms, root)) {
		return NULL;
	}
	char *proof = emit_word (f, terms, root, terms[root].normalized? f->tokens: f->tokens - 1);
	f->have_word = proof != NULL;
	char *expr = solve_bits (f, terms, root);
	if (f->error == prefer_word) {
		f->error = NULL;
		R_FREE (expr);
	}
	if (proof && !f->error && (!expr || strlen (proof) < strlen (expr))) {
		free (expr);
		return proof;
	}
	free (proof);
	if (!expr && !f->error) {
		f->error = "No exact ESIL factorization found";
	}
	return expr;
}

static bool straight_line(RAnalOp *op) {
	if (op->eob || op->delay || (op->type & (R_ARCH_OP_MOD_COND | R_ARCH_OP_MOD_REP))) {
		return false;
	}
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_NOT:
		return true;
	}
	return false;
}

// A fresh Thumb decoder has no IT history. Reject possible entries into an IT block.
static bool thumb_predicated(RCore *core, RArchConfig *cfg) {
	if (cfg->bits != 16 || strcmp (cfg->arch, "arm")) {
		return false;
	}
	bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (cfg) && !(cfg->abi && strstr (cfg->abi, "be8"));
	int distance;
	for (distance = 2; distance <= 14 && core->addr >= distance; distance += 2) {
		ut8 buf[2];
		if (r_io_nread_at (core->io, core->addr - distance, buf, 2) != 2) {
			break;
		}
		ut16 hw = r_read_ble16 (buf, be);
		// IT has 4 - ctz(mask) slots, each at most four bytes long.
		if ((hw >> 8) == 0xbf && (hw & 15) && distance <= 2 + 4 * (3 - r_bits_ctz32 (hw & 15))) {
			return true;
		}
	}
	return false;
}

static bool same_mode(Factor *f, RArchConfig *cfg, ut64 addr) {
	int bits = 0;
	const char *arch = NULL;
	r_core_arch_bits_at (f->core, addr, &bits, &arch);
	if ((bits && bits != cfg->bits) || (arch && !r_str_eq (arch, cfg->arch))) {
		f->error = "Instruction mode differs from the active decoder";
		return false;
	}
	return true;
}

static int decode_sequence(Factor *f, RArchSession *session, int count, const char *target) {
	RCore *core = f->core;
	RArchConfig *cfg = session->config;
	if (thumb_predicated (core, cfg)) {
		return 0;
	}
	ut8 buf[64];
	int max = r_arch_session_info (session, R_ARCH_INFO_MAXOP_SIZE);
	max = R_DIM (max, 1, (int)sizeof (buf));
	ut64 addr = core->addr;
	int i;
	for (i = 0; i < count; i++) {
		if ((cfg->codealign > 1 && addr % cfg->codealign) || !same_mode (f, cfg, addr)) {
			return 0;
		}
		int size = addr > UT64_MAX - max? (int)(UT64_MAX - addr) + 1: max;
		int len = r_io_nread_at (core->io, addr, buf, size);
		if (len < 1 || len > size || r_cons_is_breaked (core->cons)) {
			return 0;
		}
		RAnalOp op;
		r_anal_op_init (&op);
		r_anal_op_set_bytes (&op, addr, buf, len);
		bool ok = op.bytes && r_arch_session_decode (session, &op, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_ESIL)
			&& op.size > 0 && op.size <= len && straight_line (&op);
		int j;
		for (j = 1; ok && j < op.size; j++) {
			ok = same_mode (f, cfg, addr + j);
		}
		ok = ok && parse_esil (f, r_strbuf_get (&op.esil), true);
		size = op.size;
		r_anal_op_fini (&op);
		if (!ok || (i + 1 < count && addr > UT64_MAX - size)) {
			return 0;
		}
		addr += size;
	}
	for (i = 0; i < f->nregs; i++) {
		const Binding *r = &f->regs[i];
		if (r->written && !strcmp (target, r->item->name)) {
			return r->current;
		}
	}
	return 0;
}

// Even a failed decode can mutate plugin state (e.g. pending Thumb IT slots).
static int decode_private(Factor *f, int count, const char *target) {
	RArch arch = *f->core->anal->arch;
	RArchSession *live = arch.session;
	if (!live || !live->config || !live->plugin) {
		return 0;
	}
	arch.cfg = r_arch_config_clone (live->config);
	arch.session = r_arch_session (&arch, arch.cfg, live->plugin);
	int root = arch.session? decode_sequence (f, arch.session, count, target): 0;
	r_unref (arch.session);
	r_unref (arch.cfg);
	return root;
}

R_IPI char *r_core_esil_factor(RCore *core, int count, const char *arg) {
	Factor *f = calloc (1, sizeof (Factor));
	if (!f) {
		R_LOG_ERROR ("Cannot allocate ESIL factor graph");
		return NULL;
	}
	f->core = core;
	RVecFactorTerm_init (&f->terms);
	term (f, '?', 0, 0, 0);
	r_cons_break_push (core->cons, NULL, NULL);
	int root = count? decode_private (f, count, arg): parse_esil (f, arg, false);
	char *expr = root? solve (f, root): NULL;
	r_cons_break_pop (core->cons);
	if (!expr || f->error) {
		R_LOG_ERROR ("%s", f->error? f->error: "Invalid or unsupported ESIL input");
		R_FREE (expr);
	}
	int i;
	for (i = 0; i < f->nregs; i++) {
		r_unref (f->regs[i].item);
	}
	RVecFactorTerm_fini (&f->terms);
	free (f->nodes);
	free (f->buckets);
	free (f->cache);
	free (f);
	return expr;
}
