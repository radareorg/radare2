/* radare - LGPL - Copyright 2026 - pancake */

#include <r_anal.h>
#include "minunit.h"

static bool test_sparc_gnu_jmpl_values(void) {
	RAnal *anal = r_anal_new ();
	if (!r_arch_find (anal->arch, "sparc.gnu")) {
		r_anal_free (anal);
		mu_end;
	}
	anal->config->endian = R_SYS_ENDIAN_BIG;
	mu_assert_true (r_anal_use (anal, "sparc.gnu"), "select GNU SPARC");
	mu_assert_true (r_anal_set_bits (anal, 32), "select 32-bit SPARC");
	const struct {
		ut32 insn;
		const char *base;
		const char *index;
		st64 disp;
	} cases[] = {
		{ 0x9fc07ffc, "g1", NULL, -4 },
		{ 0x81c20009, "o0", "o1", 0 },
		{ 0x81c00001, "g1", NULL, 0 },
		{ 0x81c7e008, "i7", NULL, 8 },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		ut8 buf[4];
		r_write_be32 (buf, cases[i].insn);
		RAnalOp op = {0};
		mu_assert_eq (r_anal_op (anal, &op, 0, buf, sizeof (buf), R_ARCH_OP_MASK_VAL), 4, "decode jmpl target");
		mu_assert_eq (op.jump, UT64_MAX, "register target is unresolved");
		mu_assert_eq (op.fail, UT64_MAX, "no fall-through edge for an unresolved target");
		mu_assert_eq (RVecRArchValue_length (&op.dsts), 1, "one target operand");
		const RArchValue *dst = RVecRArchValue_at (&op.dsts, 0);
		mu_assert_streq (r_str_get (dst->reg), cases[i].base, "target base register");
		mu_assert_streq (r_str_get (dst->regdelta), r_str_get (cases[i].index), "target index register");
		mu_assert_eq (dst->delta, cases[i].disp, "target displacement");
		r_anal_op_fini (&op);
	}
	r_anal_free (anal);
	mu_end;
}

int main(void) {
	mu_run_test (test_sparc_gnu_jmpl_values);
	return tests_passed != tests_run;
}
