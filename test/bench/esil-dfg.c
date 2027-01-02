#include <r_anal.h>
#include <r_io.h>
#include <r_util.h>

static bool bench_fold(RAnal *anal, int count, const char *name, const char *input, const char *expected) {
	RStrBuf expr = {0}, want = {0};
	int i;
	for (i = 0; i < count; i++) {
		if ((i && (!r_strbuf_append (&expr, ",") || !r_strbuf_append (&want, ",")))
				|| !r_strbuf_append (&expr, input) || !r_strbuf_append (&want, expected)) {
			break;
		}
	}
	const ut64 start = r_time_now_mono ();
	RAnalEsilDFG *dfg = r_anal_esil_dfg_expr (anal, NULL, r_strbuf_get (&expr), false, false);
	const ut64 built = r_time_now_mono ();
	bool ok = false;
	if (dfg && i == count) {
		const ut32 before = dfg->flow->n_nodes;
		r_anal_esil_dfg_fold_const (anal, dfg);
		const ut64 folded = r_time_now_mono ();
		RStrBuf *out = r_anal_esil_dfg_filter (dfg, "eax");
		const ut64 end = r_time_now_mono ();
		ok = out && !strcmp (r_strbuf_get (out), r_strbuf_get (&want));
		if (ok) {
			printf ("%s,%d,%u,%u,%"PFMT64u",%"PFMT64u",%"PFMT64u"\n",
				name, count, before, dfg->flow->n_nodes, built - start, folded - built, end - start);
		}
		r_strbuf_free (out);
	}
	r_anal_esil_dfg_free (dfg);
	r_strbuf_fini (&expr);
	r_strbuf_fini (&want);
	return ok;
}

static bool bench_filter(RAnal *anal, int count, const char *input, const char *expected) {
	const ut64 start = r_time_now_mono ();
	int i;
	for (i = 0; i < count; i++) {
		RStrBuf *out = r_anal_esil_dfg_filter_expr (anal, input, "eax", false, false);
		const bool ok = out && !strcmp (r_strbuf_get (out), expected);
		r_strbuf_free (out);
		if (!ok) {
			return false;
		}
	}
	const ut64 elapsed = r_time_now_mono () - start;
	puts ("count,input_bytes,output_bytes,filter_us");
	printf ("%d,%zu,%zu,%"PFMT64u"\n", count, strlen (input), strlen (expected), elapsed);
	return true;
}

int main(int argc, char **argv) {
	static const struct {
		const char *name;
		const char *input;
		const char *expected;
	} cases[] = {
		{ "sum", "1,2,+,eax,+=", "0x3,eax,+=" },
		{ "nested", "2,3,+,DUP,*,eax,+=", "0x19,eax,+=" },
		{ "symbolic", "edi,2,+,eax,+=", "edi,2,+,eax,+=" },
	};
	const long n = argc > 1? strtol (argv[1], NULL, 10): 1000;
	if (n < 1 || n > 100000) {
		return 1;
	}
	RAnal *anal = r_anal_new ();
	r_anal_use (anal, "x86");
	r_anal_set_bits (anal, 32);
	r_anal_set_reg_profile (anal, NULL);
	RIO *io = r_io_new ();
	r_io_bind (io, &anal->iob);
	bool ok = false;
	if (argc == 5 && !strcmp (argv[2], "filter")) {
		ok = bench_filter (anal, n, argv[3], argv[4]);
	} else {
		puts ("case,count,nodes_before,nodes_after,build_us,fold_us,build_fold_filter_us");
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
			if (argc > 2 && strcmp (argv[2], cases[i].name)) {
				continue;
			}
			ok = bench_fold (anal, n, cases[i].name, cases[i].input, cases[i].expected);
			if (!ok) {
				break;
			}
		}
	}
	r_anal_free (anal);
	r_io_free (io);
	return ok? 0: 1;
}
