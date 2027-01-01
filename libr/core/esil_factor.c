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
#define CACHE_SIZE (1U << 17)
#define MAX_WORK (1U << 24)

typedef struct {
	ut32 low, high, next, var;
	ut16 support;
} Decision;

typedef struct {
	ut32 op, a, b, result;
} Memo;

typedef struct {
	ut32 bit[64];
} Word;

typedef struct {
	char op;
	int left, right, need;
	ut64 literal;
	ut8 rank[64];
	Word value;
} Term;

typedef struct {
	RRegItem *item;
	int input, current;
	bool written;
} Binding;

typedef struct {
	RCore *core;
	const char *error;
	int nregs, nterms;
	Binding regs[MAX_REGS];
	Term terms[MAX_TERMS];
	ut32 count, work;
	Decision nodes[MAX_NODES];
	ut32 buckets[MAX_NODES];
	Memo cache[CACHE_SIZE];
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

// Nodes 0 and 1 are the constants. Interning makes equality of roots exact.
static ut32 decision(Factor *f, ut32 var, ut32 low, ut32 high) {
	if (low == high || f->error) {
		return low;
	}
	ut32 *head = &f->buckets[index_hash (var, low, high) % MAX_NODES];
	ut32 id;
	for (id = *head; id; id = f->nodes[id].next) {
		const Decision *d = &f->nodes[id];
		if (d->var == var && d->low == low && d->high == high) {
			return id;
		}
		if (exhausted (f)) {
			return 0;
		}
	}
	if (f->count == MAX_NODES) {
		f->error = "ESIL factor node limit reached";
		return 0;
	}
	id = f->count++;
	ut16 support = f->nodes[low].support | f->nodes[high].support | (1U << (var % MAX_REGS));
	f->nodes[id] = (Decision){ low, high, *head, var, support };
	*head = id;
	return id;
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
	if (a == b) {
		return op == '^'? 0: a;
	}
	if (!a) {
		return op == '&'? 0: b;
	}
	if (a == 1 && op != '^') {
		return op == '&'? b: 1;
	}
	Memo *m = &f->cache[index_hash (op, a, b) % CACHE_SIZE];
	if (m->op == (ut32)op && m->a == a && m->b == b) {
		return m->result;
	}
	const Decision *x = &f->nodes[a], *y = &f->nodes[b];
	ut32 var = R_MIN (x->var, y->var);
	ut32 low = combine (f, op, x->var == var? x->low: a, y->var == var? y->low: b);
	ut32 high = combine (f, op, x->var == var? x->high: a, y->var == var? y->high: b);
	ut32 result = decision (f, var, low, high);
	*m = (Memo){ op, a, b, result };
	return result;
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
		y = combine (f, '^', y, 1);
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
		if (b->bit[i]) {
			Word row = {0};
			for (j = i; j < bits; j++) {
				row.bit[j] = combine (f, '&', a->bit[j - i], b->bit[i]);
			}
			out = binary (f, '+', &out, &row, bits);
		}
	}
	return out;
}

// Eliminate other inputs by OR (existential), AND (universal) or fixing them to zero.
static ut32 project(Factor *f, ut32 id, ut16 keep, char join) {
	const Decision *d = &f->nodes[id];
	if (!(d->support & ~keep) || exhausted (f)) {
		return id;
	}
	ut32 key = 256 + join;
	Memo *m = &f->cache[index_hash (key, id, keep) % CACHE_SIZE];
	if (m->op == key && m->a == id && m->b == keep) {
		return m->result;
	}
	bool kept = keep & (1U << (d->var % MAX_REGS));
	ut32 result = project (f, d->low, keep, join);
	if (kept || join) {
		ut32 high = project (f, d->high, keep, join);
		result = kept? decision (f, d->var, result, high): combine (f, join, result, high);
	}
	*m = (Memo){ key, id, keep, result };
	return result;
}

static int source_bit(const Decision *d) {
	return 63 - (d->var / MAX_REGS) % 64;
}

static ut64 at_input(Factor *f, const Word *w, ut64 input) {
	ut64 n = 0;
	int i;
	for (i = 0; i < 64; i++) {
		ut32 id = w->bit[i];
		while (id > 1) {
			const Decision *d = &f->nodes[id];
			id = (input >> source_bit (d)) & 1? d->high: d->low;
		}
		n |= (ut64)id << i;
	}
	return n;
}

static char *with_offset(char *expr, char op, ut64 n) {
	if (!expr || !n) {
		return expr;
	}
	char *result = r_str_newf ("%s,0x%"PFMT64x",%c", expr, n, op);
	free (expr);
	return result;
}

// Group independent bit wires by displacement, even when they form a permutation.
static char *factor_wires(Factor *f, const Word *w, RRegItem *reg, ut64 base) {
	ut64 masks[127] = {0};
	int i;
	for (i = 0; i < 64; i++) {
		if (w->bit[i] > 1) {
			const Decision *d = &f->nodes[w->bit[i]];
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

// The intercept and slope determine a candidate, never its validity.
static char *factor_leaf(Factor *f, const Word *w, Binding *reg, ut64 base, int bits) {
	char *expr = factor_wires (f, w, reg->item, base);
	if (expr) {
		return expr;
	}
	ut64 slope = (at_input (f, w, 1) - base) & r_num_bitmask (bits);
	if (!slope) {
		return NULL;
	}
	bool negative = (slope >> (bits - 1)) != 0;
	ut64 magnitude = negative? (-slope & r_num_bitmask (bits)): slope;
	Word scale = literal (magnitude);
	Word offset = literal (base);
	Word test = product (f, &f->terms[reg->input].value, &scale, bits);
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
	ut16 support = 0;
	int i;
	for (i = 0; i < 64; i++) {
		support |= f->nodes[w->bit[i]].support;
	}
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

// Number terms in evaluation order so liveness and bit demand need just one reverse pass.
static int term(Factor *f, char op, int left, int right, ut64 n) {
	if (f->nterms == MAX_TERMS) {
		f->error = "Too many ESIL terms";
		return 0;
	}
	int id = f->nterms++;
	Term *t = &f->terms[id];
	t->op = op;
	t->left = left;
	t->right = right;
	t->literal = n;
	return id;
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
			if (!assign) {
				value = term (f, op, resolve (f, dst), source, 0);
			}
			if (assign || update) {
				if (!instruction || dst >= 0) {
					break;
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

static bool mark_inputs(Factor *f, int root) {
	int i, j, inputs = 0;
	for (i = 0; i < 64; i++) {
		demand (&f->terms[root], i, 64 - i);
	}
	for (i = root; i > 0; i--) {
		Term *t = &f->terms[i];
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
		Term *a = &f->terms[t->left], *b = &f->terms[t->right];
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

static bool evaluate(Factor *f, int root) {
	if (!mark_inputs (f, root)) {
		return false;
	}
	int i, j;
	for (i = 1; i <= root && !f->error; i++) {
		Term *t = &f->terms[i];
		if (!t->need) {
			continue;
		}
		Word *a = &f->terms[t->left].value, *b = &f->terms[t->right].value;
		switch (t->op) {
		case 'r':
			// Test high bits first so all outputs share the same lower carry functions.
			for (j = 0; j < f->regs[t->literal].item->size; j++) {
				ut32 var = (t->rank[j] * 64 + 63 - j) * MAX_REGS + t->literal;
				t->value.bit[j] = decision (f, var, 0, 1);
			}
			break;
		case 'n':
			t->value = literal (t->literal);
			break;
		case '<':
		case '>': {
			ut64 n = f->terms[t->right].literal;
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
			t->value.bit[0] = combine (f, '^', any, 1);
			break;
		}
		case '*':
			t->value = f->terms[t->left].op == 'n'
				? product (f, b, a, t->need): product (f, a, b, t->need);
			break;
		default:
			t->value = binary (f, t->op, a, b, t->need);
			break;
		}
	}
	return !f->error;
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
	f->nterms = 1;
	f->count = 2;
	f->nodes[0].var = f->nodes[1].var = UT32_MAX;
	r_cons_break_push (core->cons, NULL, NULL);
	int root = count? decode_private (f, count, arg): parse_esil (f, arg, false);
	char *expr = NULL;
	if (root && evaluate (f, root)) {
		expr = synthesize (f, &f->terms[root].value);
		if (!expr && !f->error) {
			f->error = "No exact ESIL factorization found";
		}
	}
	r_cons_break_pop (core->cons);
	if (!expr || f->error) {
		R_LOG_ERROR ("%s", f->error? f->error: "Invalid or unsupported ESIL input");
		R_FREE (expr);
	}
	int i;
	for (i = 0; i < f->nregs; i++) {
		r_unref (f->regs[i].item);
	}
	free (f);
	return expr;
}
