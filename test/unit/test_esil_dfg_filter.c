#include <r_anal.h>
#include <r_reg.h>
#include <r_io.h>
#include <r_esil.h>
#include <r_util.h>
#include "minunit.h"

bool test_filter_regs(void) {
	RAnal *anal = r_anal_new ();
	r_anal_use (anal, "x86");
	r_anal_set_bits (anal, 32);
	r_anal_set_reg_profile (anal, NULL);
	RIO *io = r_io_new ();
	r_io_bind (io, &anal->iob);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	opt.addrsize = 1;
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;

	// create expected results
	r_esil_parse (esil, "0x9090,ax,:=,0xff,ah,:=");
	const ut64 ax = r_reg_getv (anal->reg, "ax");
	const ut64 ah = r_reg_getv (anal->reg, "ah");
	const ut64 al = r_reg_getv (anal->reg, "al");
	r_reg_setv (anal->reg, "eax", 0);

	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, "0x9090,ax,:=,0xff,ah,:=", false, false);

	// filter for ax register
	RStrBuf *filtered_expr = r_anal_esil_dfg_filter (dfg, "ax");
	r_esil_parse (esil, r_strbuf_get (filtered_expr));
	const ut64 filtered_ax = r_reg_getv (anal->reg, "ax");
	r_strbuf_free (filtered_expr);
	r_reg_setv (anal->reg, "eax", 0);

	// filter for ah register
	filtered_expr = r_anal_esil_dfg_filter (dfg, "ah");
	r_esil_parse (esil, r_strbuf_get (filtered_expr));
	const ut64 filtered_ah = r_reg_getv (anal->reg, "ah");
	r_strbuf_free (filtered_expr);
	r_reg_setv (anal->reg, "eax", 0);

	// filter for al register
	filtered_expr = r_anal_esil_dfg_filter (dfg, "al");
	r_esil_parse (esil, r_strbuf_get (filtered_expr));
	const ut64 filtered_al = r_reg_getv (anal->reg, "al");
	r_strbuf_free (filtered_expr);

	r_anal_esil_dfg_free (dfg);
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);

	mu_assert ("filtering for ax failed", ax == filtered_ax);
	mu_assert ("filtering for ah failed", ah == filtered_ah);
	mu_assert ("filtering for al failed", al == filtered_al);
	mu_end;
}

bool test_lemon_const_folder(void) {
	RAnal *anal = r_anal_new ();
	r_anal_use (anal, "x86");
	r_anal_set_bits (anal, 32);
	r_anal_set_reg_profile (anal, NULL);

	RIO *io = r_io_new ();
	r_io_bind (io, &anal->iob);

	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, "4,!,3,ebx,:=,!,1,+,eax,:=", false, false);
	r_anal_esil_dfg_fold_const (anal, dfg);
	RStrBuf *filtered = r_anal_esil_dfg_filter (dfg, "eax");
	const bool cmp_result = !strcmp (r_strbuf_get(filtered), "0x2,eax,:=");
	r_strbuf_free (filtered);
	r_anal_esil_dfg_free (dfg);
	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (cmp_result, "esil dfg const folding is broken");
	mu_end;
}

static RAnal *dfg_anal_new(RIO **io) {
	RAnal *anal = r_anal_new ();
	r_anal_use (anal, "x86");
	r_anal_set_bits (anal, 32);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	*io = r_io_new ();
	r_io_bind (*io, &anal->iob);
	return anal;
}

static bool dfg_reg_is(RAnalEsilDFG *dfg, const char *reg, const char *expected) {
	RStrBuf *filtered = r_anal_esil_dfg_filter (dfg, reg);
	const bool ok = filtered && !strcmp (r_strbuf_get (filtered), expected);
	r_strbuf_free (filtered);
	return ok;
}

static bool test_dfg_fold_batch(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	const char *expr = "2,3,+,DUP,*,eax,=,6,7,+,ebx,=,2,3,+,DUP,POP,1,+,ecx,=,edi,1,+,edx,=";
	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, expr, false, false);
	mu_assert_notnull (dfg, "build graph");
	ut32 nodes = dfg->flow->n_nodes;
	ut32 edges = dfg->flow->n_edges;
	int i;
	for (i = 0; i < 2; i++) {
		r_anal_esil_dfg_fold_const (anal, dfg);
		if (!i) {
			mu_assert_true (dfg->flow->n_nodes < nodes, "constant inputs were pruned");
			mu_assert_true (dfg->flow->n_edges < edges, "constant edges were pruned");
			nodes = dfg->flow->n_nodes;
			edges = dfg->flow->n_edges;
		}
		mu_assert_eq (dfg->flow->n_nodes, nodes, "stable node count");
		mu_assert_eq (dfg->flow->n_edges, edges, "stable edge count");
		mu_assert_eq (r_list_length (dfg->flow->nodes), nodes, "node list matches count");
		mu_assert_true (dfg_reg_is (dfg, "eax", "0x19,eax,="), "nested DUP");
		mu_assert_true (dfg_reg_is (dfg, "ebx", "0xd,ebx,="), "independent sum");
		mu_assert_true (dfg_reg_is (dfg, "ecx", "0x6,ecx,="), "popped DUP");
		mu_assert_true (dfg_reg_is (dfg, "edx", "edi,1,+,edx,="), "symbolic input");
	}
	// Deletion leaves holes in graph indices. New results can follow them.
	mu_assert_notnull (r_anal_esil_dfg_expr (anal, dfg, "5,6,+,eax,=", false, false), "extend folded graph");
	r_anal_esil_dfg_fold_const (anal, dfg);
	mu_assert_true (dfg_reg_is (dfg, "eax", "0xb,eax,="), "fold appended result");
	mu_assert_true (dfg_reg_is (dfg, "ebx", "0xd,ebx,="), "keep earlier result");
	r_anal_esil_dfg_free (dfg);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool test_dfg_fold_live_inputs(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	const char *expr = "1,2,+,eax,=,3,4,+,ebx,=,eax,ebx,+,ecx,=";
	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, expr, false, false);
	mu_assert_notnull (dfg, "build register graph");
	r_anal_esil_dfg_fold_const (anal, dfg);
	mu_assert_true (dfg_reg_is (dfg, "eax", "0x3,eax,="), "keep first register");
	mu_assert_true (dfg_reg_is (dfg, "ebx", "0x7,ebx,="), "keep second register");
	mu_assert_true (dfg_reg_is (dfg, "ecx", "0x3,eax,=,0x7,ebx,=,eax,ebx,+,ecx,="), "keep register dependencies");
	r_anal_esil_dfg_free (dfg);

	dfg = r_anal_esil_dfg_expr (anal, NULL, "1,2,+,DUP,4,*,eax,=,3,+,ebx,=", false, false);
	mu_assert_notnull (dfg, "build shared graph");
	r_anal_esil_dfg_fold_const (anal, dfg);
	mu_assert_true (dfg_reg_is (dfg, "eax", "0x3,4,*,eax,="), "first DUP consumer");
	mu_assert_true (dfg_reg_is (dfg, "ebx", "0x3,3,+,ebx,="), "second DUP consumer");
	r_anal_esil_dfg_free (dfg);

	dfg = r_anal_esil_dfg_expr (anal, NULL, "5,eax,=,1,2,+,3,*,4,eax,+,+,ebx,=", false, false);
	mu_assert_notnull (dfg, "build mixed graph");
	r_anal_esil_dfg_fold_const (anal, dfg);
	mu_assert_true (dfg_reg_is (dfg, "ebx", "5,eax,=,0x9,4,eax,+,+,ebx,="), "fold beside a register input");
	r_anal_esil_dfg_free (dfg);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool test_dfg_fold_operand_names(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	RStrBuf expr = {0};
	RStrBuf want = {0};
	r_strbuf_set (&expr, "1,2,+,edi");
	r_strbuf_set (&want, "edi");
	int i;
	// Cover sums whose result name is a prefix of the other operand name.
	for (i = 0; i < 40; i++) {
		r_strbuf_append (&expr, ",1,+");
		r_strbuf_append (&want, ",1,+");
		char *input = r_str_newf ("%s,SWAP,-,ecx,=", r_strbuf_get (&expr));
		char *expected = r_str_newf ("%s,0x3,-,ecx,=", r_strbuf_get (&want));
		RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, input, false, false);
		mu_assert_notnull (dfg, "build swapped graph");
		r_anal_esil_dfg_fold_const (anal, dfg);
		mu_assert_true (dfg_reg_is (dfg, "ecx", expected), "replace only the folded operand");
		r_anal_esil_dfg_free (dfg);
		free (input);
		free (expected);
	}
	r_strbuf_fini (&expr);
	r_strbuf_fini (&want);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool filter_is(RAnal *anal, const char *expr, const char *reg, const char *expected) {
	RStrBuf *filtered = r_anal_esil_dfg_filter_expr (anal, expr, reg, false, false);
	const bool ok = filtered && !strcmp (r_strbuf_get (filtered), expected);
	if (!ok) {
		eprintf ("%s [%s] => '%s', expected '%s'\n", expr, reg,
			filtered? r_strbuf_get (filtered): "(null)", expected);
	}
	r_strbuf_free (filtered);
	return ok;
}

static bool test_dfg_mba(void) {
	static const struct {
		const char *expr;
		const char *expected;
	} cases[] = {
		{ "eax,ebx,^,2,eax,ebx,&,*,+,ecx,=", "eax,ebx,+,ecx,=" },
		{ "eax,ebx,|,eax,ebx,&,+,ecx,=", "eax,ebx,+,ecx,=" },
		{ "eax,0xffffffff,^,ebx,&,2,*,eax,ebx,^,-,ecx,=", "ebx,eax,-,ecx,=" },
		{ "2,eax,ebx,&,*,eax,ebx,+,-,ecx,=", "eax,ebx,^,ecx,=" },
		{ "eax,ebx,^,edx,^,ebx,^,ecx,=", "eax,edx,^,ecx,=" },
		{ "eax,ebx,^,eax,=,eax,ebx,^,ecx,=", "eax,ecx,=" },
		{ "eax,0xff,&,eax,0xffffff00,&,|,ecx,=", "eax,ecx,=" },
		{ "eax,0x55,^,0xaa,^,ecx,=", "eax,0xff,^,ecx,=" },
		{ "eax,0x3f,&,0x1f,&,ecx,=", "eax,0x1f,&,ecx,=" },
		{ "eax,ebx,&,eax,ebx,+,-,ecx,=", "eax,ebx,|,ecx,=" },
		{ "eax,ebx,^,ebx,^,0xffffffff,+,2,+,ecx,=", "eax,0x1,+,ecx,=" },
		{ "eax,ebx,|,eax,ebx,&,+,eax,ebx,+,-,0x1234,+,ecx,=", "0x1234,ecx,=" },
		// Unrelated definitions and the hidden flag state must not consume input rows.
		{ "eax,ebx,^,edx,=,edi,esi,+,edi,=,eax,ebx,&,edi,=,1,edi,<<,edx,+,ecx,=", "eax,ebx,+,ecx,=" },
		{ "eax,ebx,^,edx,=,$z,zf,:=,eax,ebx,&,edi,=,1,edi,<<,edx,+,ecx,=", "eax,ebx,+,ecx,=" },
		{ "8,eax,<<,edx,=,eax,edx,-,ecx,=", "eax,0xff,*,ecx,=" },
		{ "1,2,^,3,+,ecx,=", "0x6,ecx,=" },
		{ "eax,NUM,1,eax,=,ebx,^,ebx,^,ecx,=", "eax,ecx,=" },
		{ "eax,1,eax,=,ebx,^,ebx,^,ecx,=", "0x1,ecx,=" },
		{ "eax,ebx,edx,ROT,POP,^,ebx,^,ecx,=", "edx,ecx,=" },
		{ "eax,ebx,^,edx,=,1,esi,>>,edi,=,eax,ebx,&,edi,=,1,edi,<<,edx,+,ecx,=", "eax,ebx,+,ecx,=" },
		// Mask partitions and scaled Boolean reconstruction.
		{ "eax,0xff,&,eax,0xffffff00,&,+,ecx,=", "eax,ecx,=" },
		{ "eax,0x55,^,eax,0x55,&,2,*,+,ecx,=", "eax,0x55,+,ecx,=" },
		{ "eax,ebx,|,eax,ebx,&,+,eax,ebx,&,2,*,SWAP,-,7,*,0x1234,+,ecx,=", "eax,ebx,^,0x7,*,0x1234,+,ecx,=" },
		// Keep a carry-dependent sum or product intact when crossing columns.
		{ "eax,ebx,+,edx,^,eax,ebx,+,edx,&,2,*,+,ecx,=", "eax,ebx,+,edx,+,ecx,=" },
		{ "eax,eax,*,DUP,ebx,^,SWAP,ebx,&,2,*,+,ecx,=", "eax,eax,*,ebx,+,ecx,=" },
		{ "eax,eax,*,eax,+,0,^,ecx,=", "eax,eax,eax,*,+,ecx,=" },
		{ "eax,ebx,^,edx,^,edi,^,edi,^,edx,^,ebx,^,ecx,=", "eax,ecx,=" },
		// Project through arithmetic without dropping lower carry inputs.
		{ "eax,ebx,+,edx,=,edx,0x100,+,0xff,&,ecx,=", "eax,ebx,+,0xff,&,ecx,=" },
		{ "eax,eax,1,+,*,1,&,ecx,=", "0x0,ecx,=" },
		{ "eax,eax,*,2,&,ecx,=", "0x0,ecx,=" },
		{ "eax,eax,*,ebx,ebx,*,*,2,&,ecx,=", "0x0,ecx,=" },
		{ "eax,eax,1,+,*,eax,2,+,*,eax,3,+,*,7,&,ecx,=", "0x0,ecx,=" },
		// Disjoint consumers of a temporary need the union of both masks.
		{ "eax,ebx,+,edx,=,edx,0xff,&,edx,0xff00,&,|,ecx,=", "eax,ebx,+,0xffff,&,ecx,=" },
		{ "eax,ebx,&,edx,=,edx,edi,+,ecx,=", "eax,ebx,&,edi,+,ecx,=" },
		// An unobserved XOR replaced by zero is no longer an XOR definition.
		{ "0x6536,eax,^,0xffffffff,0xffffffff,^,&,DUP,eax,eax,-,^,SWAP,eax,eax,-,&,2,*,+,ecx,=", "0x0,ecx,=" },
		// Convolution with repeated factors, including the low word of L*.
		{ "eax,ebx,+,edx,*,eax,edx,*,-,ecx,=", "ebx,edx,*,0x0,-,ecx,=" },
		{ "eax,ebx,L*,SWAP,POP,eax,ebx,*,-,ecx,=", "0x0,ecx,=" },
		{ "eax,ebx,&,eax,ebx,|,*,eax,-1,^,ebx,&,ebx,-1,^,eax,&,*,+,ecx,=", "eax,ebx,*,ecx,=" },
	};
	static const ut32 values[] = { 0, 1, 2, 0x7fffffff, 0x80000000, 0x55aa330f, UT32_MAX };
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	size_t i, j, k;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		const char *expr = cases[i].expr;
		RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "ecx", false, false);
		mu_assert_notnull (out, expr);
		mu_assert_streq (r_strbuf_get (out), cases[i].expected, expr);
		for (j = 0; j < R_ARRAY_SIZE (values); j++) {
			for (k = 0; k < R_ARRAY_SIZE (values); k++) {
				r_reg_setv (anal->reg, "eax", values[j]);
				r_reg_setv (anal->reg, "ebx", values[k]);
				r_reg_setv (anal->reg, "edx", 0x12345678);
				r_reg_setv (anal->reg, "edi", values[j] ^ values[k]);
				mu_assert_true (r_esil_parse (esil, expr), expr);
				const ut64 expected = r_reg_getv (anal->reg, "ecx");
				r_reg_setv (anal->reg, "eax", values[j]);
				r_reg_setv (anal->reg, "ebx", values[k]);
				r_reg_setv (anal->reg, "edx", 0x12345678);
				r_reg_setv (anal->reg, "edi", values[j] ^ values[k]);
				r_reg_setv (anal->reg, "ecx", ~expected);
				mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), expr);
				mu_assert_eq (r_reg_getv (anal->reg, "ecx"), expected, expr);
			}
		}
		r_strbuf_free (out);
	}
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool test_dfg_mba_support(void) {
	static const char *cases[] = {
		// All 64 columns of a six-input cone. A shared sum has two consumers.
		"x1,x2,|,x1,x2,&,+,x3,x4,|,x3,x4,&,+,+,x5,x6,|,x5,x6,&,+,+,DUP,+,x0,=",
		// Larger support uses sparse intersections, not a larger truth table.
		"x1,x2,|,x1,x2,&,+,x3,x4,|,x3,x4,&,+,+,x5,x6,|,x5,x6,&,+,+,x7,x8,|,x7,x8,&,+,+,x0,=",
		"x1,x2,^,x3,^,x4,^,x5,^,x6,^,x7,^,x8,^,x9,^,x10,^,x10,^,x9,^,x8,^,x7,^,x6,^,x5,^,x4,^,x3,^,x2,^,x0,=",
	};
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	r_anal_use (anal, "arm");
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	int i, j, k;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, cases[i], "x0", false, false);
		mu_assert_notnull (out, cases[i]);
		mu_assert_true (r_strbuf_length (out) < strlen (cases[i]), cases[i]);
		for (j = 0; j < 64; j++) {
			for (k = 1; k <= 10; k++) {
				char name[16];
				snprintf (name, sizeof (name), "x%d", k);
				ut64 value = k <= 6? (j & (1 << (k - 1))? UT64_MAX: 0): (ut64)k * 0x123456789abcdefULL + j;
				r_reg_setv (anal->reg, name, value);
			}
			mu_assert_true (r_esil_parse (esil, cases[i]), cases[i]);
			const ut64 expected = r_reg_getv (anal->reg, "x0");
			r_reg_setv (anal->reg, "x0", ~expected);
			mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), cases[i]);
			mu_assert_eq (r_reg_getv (anal->reg, "x0"), expected, cases[i]);
		}
		r_strbuf_free (out);
	}
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool test_dfg_mba_guarded(void) {
	static const struct {
		const char *expr;
		const char *expected;
	} cases[] = {
		// Both unknown branches agree after the common suffix.
		{ "x5,?{,x1,x2,^,x1,x2,&,2,*,+,x3,=,}{,x1,x2,+,x3,=,},x6,?{,x3,0,^,x0,=,}{,x3,0,+,x0,=,}", "x1,x2,+,x0,=" },
		{ "x5,?{,x6,?{,x1,x2,^,x1,x2,&,2,*,+,x3,=,}{,x1,x2,+,x3,=,},}{,x2,x1,+,x3,=,},x3,0,^,x0,=", "x1,x2,+,x0,=" },
		// A differing path is not disposable, even when its computation is cheap.
		{ "x5,?{,x1,1,+,x0,=,}{,x1,2,+,x0,=,},x6,?{,x0,0,^,x0,=,}", NULL },
		// Prove a whole-word opaque guard without enumerating all input bits.
		{ "x1,x1,^,?{,x2,x3,^,x0,=,}{,x2,x3,^,x3,^,x0,=,}", "x2,x0,=" },
		// Independent predicates constrain the result only on their own paths.
		{ "1,x1,&,?{,1,x1,&,x0,=,}{,1,x0,=,}", "0x1,x0,=" },
		{ "1,x1,&,?{,0,x0,=,}{,1,x1,&,x0,=,}", "0x0,x0,=" },
		{ "1,x1,&,?{,1,x1,&,x0,=,}{,0,x0,=,}", "0x1,x1,&,x0,=" },
		{ "1,x1,&,?{,0,x0,=,}{,1,x0,=,}", NULL },
		{ "1,x1,&,?{,1,x1,&,x3,=,}{,1,x3,=,},1,x2,&,?{,1,x2,&,x4,=,}{,1,x4,=,},x3,x4,+,x0,=", "0x2,x0,=" },
		// Preserve both outcomes when the guard's bit support is too large.
		{ "0x7f,x1,&,?{,1,x1,&,x0,=,}{,0x80,x0,=,}", NULL },
		// Full-word equalities on a false subtraction/XOR guard admit
		// congruence through arithmetic, even when bit support is unbounded.
		{ "x1,x2,-,?{,x1,0,^,x0,=,}{,x2,0,^,x0,=,}", "x1,x0,=" },
		{ "x1,x2,^,?{,x1,x3,+,x0,=,}{,x2,x3,+,x0,=,}", "x1,x3,+,x0,=" },
		{ "x1,x2,-,?{,x1,x3,*,x0,=,}{,x2,x3,*,x0,=,}", "x1,x3,*,x0,=" },
		{ "x1,x2,-,?{,x1,0,^,x0,=,}{,x2,1,^,x0,=,}", NULL },
		{ "x1,x2,&,?{,x1,0,^,x0,=,}{,x2,0,^,x0,=,}", NULL },
		// A nonzero one-bit mask is exactly that bit, not an arbitrary mask.
		{ "1,x1,&,?{,1,x1,&,x3,+,x0,=,}{,1,x3,+,x0,=,}", "x3,0x1,+,x0,=" },
		{ "3,x1,&,?{,3,x1,&,x3,+,x0,=,}{,3,x3,+,x0,=,}", NULL },
	};
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	r_anal_use (anal, "arm");
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	for (size_t i = 0; i < R_ARRAY_SIZE (cases); i++) {
		const char *expr = cases[i].expr;
		RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "x0", false, false);
		mu_assert_notnull (out, expr);
		mu_assert_streq (r_strbuf_get (out), cases[i].expected? cases[i].expected: expr, expr);
		for (int row = 0; row < 64; row++) {
			ut64 init[7], expected = 0;
			for (int pass = 0; pass < 2; pass++) {
				for (int j = 0; j < R_ARRAY_SIZE (init); j++) {
					char name[16];
					snprintf (name, sizeof (name), "x%d", j);
					if (!pass) {
						init[j] = (row & (1 << (j % 6)))? (ut64)(j + 1) * 0x123456789abcdefULL: 0;
					}
					r_reg_setv (anal->reg, name, init[j]);
				}
				mu_assert_true (r_esil_parse (esil, pass? r_strbuf_get (out): expr), expr);
				mu_assert_eq (esil->stackptr, 0, expr);
				if (!pass) {
					expected = r_reg_getv (anal->reg, "x0");
				} else {
					mu_assert_eq (r_reg_getv (anal->reg, "x0"), expected, expr);
				}
			}
		}
		r_strbuf_free (out);
	}
	// A congruent path may be deeper than the expression emitter accepts.
	RStrBuf *deep = r_strbuf_new ("x1,x2,-,?{,x1,x3,=,}{,x2,x3,=,},x3");
	int j;
	for (j = 0; j < 20; j++) {
		r_strbuf_append (deep, ",x4,+,x5,^");
	}
	r_strbuf_append (deep, ",x0,=");
	char *expr = r_str_newf ("%s,3,x6,=", r_strbuf_get (deep));
	const bool projected = filter_is (anal, expr, "x0", r_strbuf_get (deep));
	free (expr);
	r_strbuf_free (deep);
	mu_assert_true (projected, "fall back to both arms after the emitter depth limit");
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

// The target is the low 32-bit word: ESIL explicitly mirrors W writes into X.
static bool test_dfg_mba_low_word(void) {
	RAnal *anal = r_anal_new ();
	r_anal_use (anal, "arm");
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	RIO *io = r_io_new ();
	r_io_bind (io, &anal->iob);
	const char *expr = "w1,-1,^,w2,=,w2,x2,=,0x3,w3,=,w3,x3,=,w2,w3,-,w3,=,w3,x3,=";
	RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "w3", false, false);
	mu_assert_notnull (out, expr);
	mu_assert_streq (r_strbuf_get (out), "w1,0x4,+,w3,=", expr);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	const ut64 inputs[] = {0, 1, 0xffffffff, 0x1122334455667788ULL, UT64_MAX};
	int i;
	for (i = 0; i < R_ARRAY_SIZE (inputs); i++) {
		r_reg_setv (anal->reg, "x1", inputs[i]);
		mu_assert_true (r_esil_parse (esil, expr), expr);
		const ut64 expected = r_reg_getv (anal->reg, "w3");
		r_reg_setv (anal->reg, "x1", inputs[i]);
		r_reg_setv (anal->reg, "w3", ~expected);
		mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), expr);
		mu_assert_eq (r_reg_getv (anal->reg, "w3"), expected, expr);
	}
	r_strbuf_free (out);
	// The logical shift observes high bits before the final assignment.
	mu_assert_true (filter_is (anal, "63,x1,>>,x2,^,x2,^,x0,=", "x0", "0x3f,x1,LSR,x0,="), "high bit");
	mu_assert_true (filter_is (anal, "3,0x3f,&,x1,LSR,x2,^,x2,^,x0,=", "x0", "0x3,x1,LSR,x0,="), "full shift count");
	mu_assert_true (filter_is (anal, "63,x1,x1,1,+,*,<<,x0,=", "x0", "0x0,x0,="), "even product");
	// A non-profitable rewrite must not lose SWAP on the graph path.
	const char *swapped = "w1,w8,|,DUP,w7,^,SWAP,w7,&,2,*,+,w0,=,w0,x0,=";
	mu_assert_true (filter_is (anal, swapped, "x0", swapped), "preserve both consumers across a final copy");
	const char *spill = "x2,0x5,^,x3,0x1,^,|,DUP,x3,^,SWAP,x3,&,2,*,+,NUM,1,x21,=,x21,+,1,SWAP,-,x0,=";
	mu_assert_true (filter_is (anal, spill, "x0", spill), "keep stack order across a live temporary");
	const char *high = "x1,x2,L*,POP,x0,=";
	mu_assert_true (filter_is (anal, high, "x0", high), "the high product is not the low product");
	// The exact terminating W->X assignment proves the high bits are zero.
	const char *wide = "w1,w2,^,w3,=,w3,x3,=,w1,w2,&,w4,=,w4,x4,=,1,w4,<<,w3,+,w0,=,w0,x0,=";
	out = r_anal_esil_dfg_filter_expr (anal, wide, "x0", false, false);
	mu_assert_notnull (out, wide);
	mu_assert_streq (r_strbuf_get (out), "w1,w2,+,0xffffffff,&,x0,=", wide);
	for (i = 0; i < R_ARRAY_SIZE (inputs); i++) {
		r_reg_setv (anal->reg, "x1", inputs[i]);
		r_reg_setv (anal->reg, "x2", ~inputs[i]);
		mu_assert_true (r_esil_parse (esil, wide), wide);
		const ut64 expected = r_reg_getv (anal->reg, "x0");
		r_reg_setv (anal->reg, "x0", UT64_MAX);
		mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), wide);
		mu_assert_eq (r_reg_getv (anal->reg, "x0"), expected, wide);
	}
	r_strbuf_free (out);
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

// A real x86 sequence (mov ecx,eax; xor eax,eax; sub eax,ecx) ends
// in an explicit zero-extension into RAX and has unrelated flag writes.
static bool test_dfg_mba_wide_x86(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	const char *expr = "eax,rcx,=,eax,rax,^,0xffffffff,&,rax,=,$z,zf,:=,$p,pf,:=,31,$s,sf,:=,0,cf,:=,0,of,:=,eax,rax,=,ecx,0x80000000,-,!,ecx,eax,-=,31,$o,^,of,:=,31,$s,sf,:=,$z,zf,:=,$p,pf,:=,32,$b,cf,:=,4,$b,af,:=,eax,rax,=";
	RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "rax", false, false);
	mu_assert_notnull (out, expr);
	mu_assert_streq (r_strbuf_get (out), "rax,0x0,-,0xffffffff,&,rax,=", expr);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	const ut64 inputs[] = {0, 1, 0x1122334480000000ULL, UT64_MAX};
	int i;
	for (i = 0; i < R_ARRAY_SIZE (inputs); i++) {
		r_reg_setv (anal->reg, "rax", inputs[i]);
		mu_assert_true (r_esil_parse (esil, expr), expr);
		const ut64 expected = r_reg_getv (anal->reg, "rax");
		r_reg_setv (anal->reg, "rax", inputs[i]);
		mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), expr);
		mu_assert_eq (r_reg_getv (anal->reg, "rax"), expected, expr);
	}
	r_strbuf_free (out);
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

// An irrelevant scalar load/store may disappear from a register-only slice,
// but an opaque load reaching the target must remain in the slice.
static bool test_dfg_mba_memory(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	mu_assert_notnull (r_io_open (io, "malloc://4096", R_PERM_RW, 0), "mapped memory");
	const char *expr = "0x100,[4],edx,=,eax,0x104,=[4],eax,ebx,^,edx,=,eax,ebx,&,edi,=,1,edi,<<,edx,+,ecx,=";
	RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "ecx", false, false);
	mu_assert_notnull (out, expr);
	mu_assert_streq (r_strbuf_get (out), "eax,ebx,+,ecx,=", expr);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	int i;
	for (i = 0; i < 4; i++) {
		ut8 bytes[4] = { i, i * 13, i * 31, i * 71 };
		r_io_write_at (io, 0x100, bytes, sizeof (bytes));
		r_reg_setv (anal->reg, "eax", 0x80000000U + i);
		r_reg_setv (anal->reg, "ebx", 0x7fffffffU + i);
		mu_assert_true (r_esil_parse (esil, expr), expr);
		const ut64 expected = r_reg_getv (anal->reg, "ecx");
		r_reg_setv (anal->reg, "ecx", ~expected);
		mu_assert_true (r_esil_parse (esil, r_strbuf_get (out)), expr);
		mu_assert_eq (r_reg_getv (anal->reg, "ecx"), expected, expr);
	}
	r_strbuf_free (out);
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

static bool test_dfg_mba_fallback(void) {
	static const char *cases[] = {
		// These vanish at 0 and -1 but not on every input.
		"eax,eax,*,eax,+,ecx,=",
		"eax,1,+,eax,&,ecx,=",
		"eax,1,&,eax,+,ecx,=",
		"1,eax,>>,ebx,^,ebx,^,ecx,=",
		// Bit two of a square, and bit one of a sum of squares, need not vanish.
		"eax,eax,*,4,&,ecx,=",
		"eax,eax,*,ebx,ebx,*,+,2,&,ecx,=",
		// Inlining the temporary here would duplicate a live addition.
		"eax,ebx,+,edx,=,edx,edx,*,ecx,=",
		// Shift counts must not be truncated to the target width.
		"1,0x100000000,+,eax,<<,ebx,^,ebx,^,ecx,=",
		// Overlapping writes and memory dependencies must be preserved.
		"eax,ebx,^,ebx,^,ecx,=,1,cl,=",
		"eax,[4],ebx,^,ebx,^,ecx,=",
	};
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		mu_assert_true (filter_is (anal, cases[i], "ecx", cases[i]), cases[i]);
	}
	mu_assert_true (filter_is (anal, "eax,ebx,^,ebx,^,ecx,=", "eax", ""), "unwritten register");
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

// The raw graph still describes its visited arm. Executable slices must
// preserve the other arm too, including when analysis stops at BREAK/GOTO.
static bool graph_and_slice(RAnal *anal, const char *expr, const char *graph_expr) {
	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, expr, false, false);
	bool ok = dfg && dfg_reg_is (dfg, "eax", graph_expr);
	r_anal_esil_dfg_free (dfg);
	return ok && filter_is (anal, expr, "eax", expr);
}

static bool test_dfg_live_stack(void) {
	static const struct {
		const char *expr;
		const char *expected;
	} cases[] = {
		// The raw -1 is not the zero-extended value of the final low copy.
		{ "1,?{,-1,eax,=,},0,rbx,^=,eax,rax,=", "0xffffffff,rax,=" },
		{ "rbx,rax,=,0x100000001,eax,=,eax,rcx,^,rcx,^,rax,=", "0x1,rax,=" },
		{ "1,rax,=,2,al,=,3,ah,=,9,rcx,=", "1,rax,=,2,al,=,3,ah,=" },
		{ "rbx,rax,=,1,ah,=,rax,rcx,^,rcx,^,rax,=", NULL },
		{ "rbx,rcx,L*,rdx,=,rax,=", "rbx,rcx,L*,POP,rax,=" },
		{ "rbx,rcx,L*,rax,=,rdx,=", "rbx,rcx,*,rax,=" },
		{ "rbx,rcx,L*,rax,=,rdx,=,rdx,rax,+=", NULL },
		{ "rbx,rcx,rdx,ROT,SWAP,rsi,=,-,rax,=", "rbx,rcx,SWAP,-,rax,=" },
		{ "rcx,rbx,>>,rdi,^,rdi,^,rax,=", "rcx,rbx,LSR,rax,=" },
		{ "64,rbx,>>,rdi,^,rdi,^,rax,=", "0x0,rax,=" },
		{ "7,rbx,=,rbx,NUM,1,rbx,=,rbx,-,rax,=", NULL },
		{ "7,rbx,=,rbx,1,rbx,=,rbx,-,rax,=", "rbx,1,rbx,=,rbx,-,rax,=" },
		{ "7,rbx,=,0,rbx,==,$z,rax,=", NULL },
		// A select can leave a register name on the stack. Only NUM freezes its value.
		{ "9,rbx,=,7,rdx,=,rcx,?{,rbx,}{,rdx,},3,rbx,=,rax,=,5,rsi,=", "7,rdx,=,rcx,?{,rbx,}{,rdx,},3,rbx,=,rax,=" },
		{ "9,rbx,=,7,rdx,=,rcx,?{,rbx,}{,rdx,},NUM,3,rbx,=,rax,=,5,rsi,=", "9,rbx,=,7,rdx,=,rcx,?{,rbx,}{,rdx,},NUM,rax,=" },
		{ "rdx,?{,rcx,?{,1,}{,2,},}{,rbx,},rax,=,3,rdx,=", "rdx,?{,rcx,?{,1,}{,2,},}{,rbx,},rax,=" },
		{ "rcx,?{,rax,}{,rbx,},3,SWAP,=,9,rdi,=", NULL },
		// Flags can come from either arm, from before the guard, or from a dead register write.
		{ "rcx,?{,0,rdx,==,}{,0,rbx,==,},$z,?{,rbx,}{,rdx,},rax,=,5,rsi,=", "rcx,?{,0,rdx,==,}{,0,rbx,==,},$z,?{,rbx,}{,rdx,},rax,=" },
		{ "0,rbx,==,rcx,?{,0,rdx,==,},$z,rax,=,9,rdx,=", "0,rbx,==,rcx,?{,0,rdx,==,},$z,rax,=" },
		{ "-1,rbx,=,0,rbx,=,1,rdx,:=,63,$c,rax,=,2,rdi,=", "-1,rbx,=,0,rbx,=,63,$c,rax,=" },
		{ "-1,rbx,=,ebx,rbx,=,63,$c,rax,=,9,rdi,=", "-1,rbx,=,ebx,rbx,=,63,$c,rax,=" },
		{ "0,rax,=,rcx,?{,0x1234,ax,=,}{,0x56,ah,=,},7,rdi,=", "0,rax,=,rcx,?{,0x1234,ax,=,}{,0x56,ah,=,}" },
		{ "rcx,?{,1,ax,=,},2,ah,=", NULL },
		{ "7,rax,=,cl,?{,1,al,=,},9,rbx,=", "7,rax,=,cl,?{,1,al,=,}" },
		{ "0,?{,1,rax,=,},2,rbx,=", "" },
		{ "1,rax,=,rcx,?{,2,rax,=,},rcx,?{,3,rax,=,},rcx,?{,4,rax,=,},rcx,?{,5,rax,=,}", NULL },
	};
	static const ut64 values[] = { 0, 1, 31, 32, 63, 64, 65, UT32_MAX, 1ULL << 32, 1ULL << 63, UT64_MAX };
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	REsilOptions opt = r_esil_options (anal->reg, &anal->iob);
	REsil *esil = r_esil_new (&opt);
	esil->anal = anal;
	size_t i, j;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		const char *expr = cases[i].expr;
		RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, expr, "rax", false, false);
		mu_assert_notnull (out, expr);
		const char *slice = r_strbuf_get (out);
		mu_assert_streq (slice, cases[i].expected? cases[i].expected: expr, expr);
		for (j = 0; j < R_ARRAY_SIZE (values); j++) {
			ut64 expected = 0;
			int pass;
			for (pass = 0; pass < 2; pass++) {
				r_reg_arena_zero (anal->reg);
				r_reg_setv (anal->reg, "rax", 0x123456789abcdef0ULL);
				r_reg_setv (anal->reg, "rbx", 0xfedcba9876543210ULL);
				r_reg_setv (anal->reg, "rcx", values[j]);
				r_reg_setv (anal->reg, "rdx", ~values[j]);
				esil->old = esil->cur = 0;
				esil->lastsz = 64;
				const char *program = pass? slice: expr;
				mu_assert_true (!*program || r_esil_parse (esil, program), expr);
				mu_assert_eq (esil->stackptr, 0, expr);
				if (pass) {
					mu_assert_eq (r_reg_getv (anal->reg, "rax"), expected, expr);
				} else {
					expected = r_reg_getv (anal->reg, "rax");
				}
			}
		}
		r_strbuf_free (out);
	}
	mu_assert_true (filter_is (anal, "7,rax,=,cl,?{,rbx,[8],rax,=,rdx,?{,1,rax,+=,},},9,rdi,=", "rax",
		"7,rax,=,cl,?{,rbx,[8],rax,=,rdx,?{,1,rax,+=,},}"), "nested load and skipped path");
	const char *arms = "7,rax,=,cl,?{,rbx,[8],rax,=,}{,2,rax,=,},9,rdi,=";
	mu_assert_true (filter_is (anal, arms, "rax", arms), "opaque alternative arm");
	mu_assert_true (filter_is (anal, "1,rbx,=[8],rcx,[8],rax,=", "rax", "1,rbx,=[8],rcx,[8],rax,="), "possible memory alias");
	mu_assert_true (filter_is (anal, "0,rbx,/,rax,=", "rax", "0,rbx,/,rax,="), "unsupported division");
	r_esil_free (esil);
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

// the guarded body of a conditional must reach the graph, dropping a
// predicated write loses the dependency entirely
bool test_dfg_conditional(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);

	const bool body = graph_and_slice (anal, "zf,?{,1,eax,+=,}", "1,eax,+=");
	const bool assign = graph_and_slice (anal, "zf,?{,3,eax,=,}", "3,eax,=");
	// "}{" toggles esil->skip, so only the first branch is taken
	const bool taken = graph_and_slice (anal, "zf,?{,1,eax,=,}{,2,eax,=,}", "1,eax,=");

	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (body, "conditional body was dropped");
	mu_assert_true (assign, "conditional assignment was dropped");
	mu_assert_true (taken, "conditional followed the branch not taken");
	mu_end;
}

// comparisons must build nodes instead of folding operands to a concrete
// boolean, and must feed the flag ops through old/cur
bool test_dfg_compare(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);

	const bool cmp = filter_is (anal, "ebx,eax,<,ecx,=", "ecx", "ebx,eax,<,ecx,=");
	const bool keep = filter_is (anal, "ebx,eax,==,7,ecx,=", "ecx", "7,ecx,=");
	RStrBuf *zf = r_anal_esil_dfg_filter_expr (anal, "ebx,eax,==,$z,zf,=", "zf", false, false);
	const bool flag = zf && r_strbuf_length (zf) > 0;
	r_strbuf_free (zf);

	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (cmp, "comparison was folded to a constant");
	mu_assert_true (keep, "comparison truncated the expression");
	mu_assert_true (flag, "comparison did not feed the zero flag");
	mu_end;
}

// BREAK and GOTO must not truncate or unroll the graph
bool test_dfg_control_flow(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);

	const bool brk = graph_and_slice (anal, "ecx,!,?{,BREAK,},7,eax,=", "7,eax,=");
	const bool jmp = graph_and_slice (anal, "eax,--=,zf,!,?{,0,GOTO,}", "eax,--=");

	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (brk, "BREAK truncated the graph");
	mu_assert_true (jmp, "GOTO broke the graph");
	mu_end;
}

// read-modify-write ops on a register operand must update the register
bool test_dfg_reg_rmw(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);

	const bool shr = filter_is (anal, "3,eax,>>=", "eax", "3,eax,>>=");
	const bool shl = filter_is (anal, "3,eax,<<=", "eax", "3,eax,<<=");
	const bool neg = filter_is (anal, "eax,!=", "eax", "eax,!=");

	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (shr, ">>= did not write the register");
	mu_assert_true (shl, "<<= did not write the register");
	mu_assert_true (neg, "!= did not write the register");
	mu_end;
}

// POP discards a value, so it must not contribute anything to the graph
bool test_dfg_pop(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);

	const bool before = filter_is (anal, "ebx,POP,3,eax,=", "eax", "3,eax,=");
	const bool after = filter_is (anal, "3,eax,=,ebx,POP", "eax", "3,eax,=");

	RAnalEsilDFG *plain = r_anal_esil_dfg_expr (anal, NULL, "3,eax,=", false, false);
	RAnalEsilDFG *popped = r_anal_esil_dfg_expr (anal, NULL, "3,eax,=,ebx,POP", false, false);
	const bool same = r_list_length (r_graph_get_nodes (plain->flow))
		== r_list_length (r_graph_get_nodes (popped->flow));
	r_anal_esil_dfg_free (plain);
	r_anal_esil_dfg_free (popped);

	r_anal_free (anal);
	r_io_free (io);

	mu_assert_true (before, "POP cut the expression short");
	mu_assert_true (after, "POP changed the filtered expression");
	mu_assert_true (same, "POP added nodes for a discarded value");
	mu_end;
}

static bool test_dfg_mba_review_compatibility(void) {
	RIO *io;
	RAnal *anal = dfg_anal_new (&io);
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	r_reg_set_endian (anal->reg, R_SYS_ENDIAN_LITTLE);
	mu_assert_true (filter_is (anal, "7,rcx,=,3,rbx,/,rax,=", "rax", "3,rbx,/,rax,="), "nontrapping division reaches compatible DFG");
	const char *zero = "7,rcx,=,0,rbx,/,rax,=";
	const char *unknown = "7,rcx,=,rdx,rbx,/,rax,=";
	mu_assert_true (filter_is (anal, zero, "rax", zero), "zero divisor preserves input");
	mu_assert_true (filter_is (anal, unknown, "rax", unknown), "unknown divisor preserves input");
	mu_assert_true (filter_is (anal, "7,edx,=,1,eax,>>,ecx,=", "ecx", "1,eax,>>,ecx,="), "32-bit right shift projection");
	mu_assert_true (filter_is (anal, "7,rdx,=,1,rax,ASR,rcx,=", "rcx", "1,rax,ASR,rcx,="), "opaque arithmetic shift projection");
	r_anal_use (anal, "arm");
	r_anal_set_bits (anal, 64);
	r_anal_set_reg_profile (anal, NULL);
	const char *alias = "w1,w0,=,w0,w0,+=,w0,x0,=";
	const int endians[] = { R_SYS_ENDIAN_BIG, R_SYS_ENDIAN_NONE, R_SYS_ENDIAN_MIDDLE, R_SYS_ENDIAN_BI };
	for (size_t i = 0; i < R_ARRAY_SIZE (endians); i++) {
		r_reg_set_endian (anal->reg, endians[i]);
		mu_assert_true (filter_is (anal, alias, "x0", alias), "no low-word assumption for non-little endian");
	}
	r_anal_free (anal);
	r_io_free (io);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_filter_regs);
	mu_run_test (test_lemon_const_folder);
	mu_run_test (test_dfg_fold_batch);
	mu_run_test (test_dfg_fold_live_inputs);
	mu_run_test (test_dfg_fold_operand_names);
	mu_run_test (test_dfg_mba);
	mu_run_test (test_dfg_mba_support);
	mu_run_test (test_dfg_mba_guarded);
	mu_run_test (test_dfg_mba_low_word);
	mu_run_test (test_dfg_mba_memory);
	mu_run_test (test_dfg_mba_wide_x86);
	mu_run_test (test_dfg_mba_fallback);
	mu_run_test (test_dfg_mba_review_compatibility);
	mu_run_test (test_dfg_live_stack);
	mu_run_test (test_dfg_conditional);
	mu_run_test (test_dfg_compare);
	mu_run_test (test_dfg_control_flow);
	mu_run_test (test_dfg_reg_rmw);
	mu_run_test (test_dfg_pop);
	return tests_passed != tests_run;
}
