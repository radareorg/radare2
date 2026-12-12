/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include <r_asm.h>
#include <r_anal.h>
#include "minunit.h"

static bool setup(RAsm **out_asm, RAnal **out_anal) {
	RAsm *a = r_asm_new ();
	RAnal *anal = r_anal_new ();
	r_unref (anal->config);
	a->num = r_num_new (NULL, NULL, NULL);
	anal->config = r_ref_ptr (a->config);
	r_anal_bind (anal, &a->analb);
	// the encoder lives in the GPL s390.gnu plugin: without it there is nothing to test
	bool ok = r_asm_use (a, "s390.gnu") && a->ecur && a->ecur->plugin && a->ecur->plugin->encode;
	r_asm_set_bits (a, 64);
	*out_asm = a;
	*out_anal = anal;
	return ok;
}

static void teardown(RAsm *a, RAnal *anal) {
	r_num_free (a->num);
	a->num = NULL;
	r_asm_free (a);
	r_anal_free (anal);
}

// encode keeping the text as is, returns the size or -1
static int encode(RAsm *a, const char *text, ut64 addr, ut8 *out) {
	RAnalOp op = {0};
	r_anal_op_set_mnemonic (&op, addr, text);
	bool ok = a->ecur && r_arch_session_encode (a->ecur, &op, 0);
	int size = -1;
	if (ok && op.bytes && op.size > 0 && op.size <= 6) {
		memcpy (out, op.bytes, op.size);
		size = op.size;
	}
	r_anal_op_fini (&op);
	return size;
}

static bool check(RAsm *a, const char *text, ut64 addr, const char *hex) {
	ut8 got[8] = {0};
	ut8 want[8] = {0};
	int size = encode (a, text, addr, got);
	int wsize = hex? r_hex_str2bin (hex, want): -1;
	if (size != wsize) {
		return false;
	}
	return size < 0 || !memcmp (got, want, size);
}

// vnot copies its operand to bit 16 and both RXB bits follow for v16-v31
static bool test_vnot_copy(void) {
	RAsm *a;
	RAnal *anal;
	if (!setup (&a, &anal)) {
		teardown (a, anal);
		mu_end;
	}
	mu_assert_true (check (a, "vnot v3, v3", 0, "e7333000006b"), "vnot v3, v3");
	mu_assert_true (check (a, "vno v3, v3, v3", 0, "e7333000006b"), "vno v3, v3, v3");
	mu_assert_true (check (a, "vnot v20, v21", 0, "e74550000e6b"), "vnot v20, v21");
	mu_assert_true (check (a, "vno v20, v21, v21", 0, "e74550000e6b"), "vno v20, v21, v21");
	teardown (a, anal);
	mu_end;
}

// relative branches take a strict signed halfword count: 16 bit, even, at both ends
static bool test_branch_range(void) {
	RAsm *a;
	RAnal *anal;
	if (!setup (&a, &anal)) {
		teardown (a, anal);
		mu_end;
	}
	mu_assert_true (check (a, "j 65534", 0, "a7f47fff"), "j max");
	mu_assert_true (check (a, "j -65536", 0, "a7f48000"), "j min");
	mu_assert_true (check (a, "j 65536", 0, NULL), "j max + 2 rejected");
	mu_assert_true (check (a, "j -65538", 0, NULL), "j min - 2 rejected");
	mu_assert_true (check (a, "j 65535", 0, NULL), "odd target rejected");
	mu_assert_true (check (a, "j -65535", 0, NULL), "odd negative target rejected");
	// relative to the instruction address
	mu_assert_true (check (a, "j 0x10002", 0x10000, "a7f40001"), "j at 0x10000");
	mu_assert_true (check (a, "j 0x20000", 0x10000, NULL), "j at 0x10000 out of range");
	teardown (a, anal);
	mu_end;
}

// the vector index and the base register are separate classes
static bool test_vector_index_base(void) {
	RAsm *a;
	RAnal *anal;
	if (!setup (&a, &anal)) {
		teardown (a, anal);
		mu_end;
	}
	mu_assert_true (check (a, "vgef v3, 291(v20), 5", 0, "e73401235413"), "vgef v20 index only");
	mu_assert_true (check (a, "vgef v3, 291(v20,r0), 5", 0, "e73401235413"), "vgef explicit r0 base");
	mu_assert_true (check (a, "vgef v3, 291(v20,r5), 5", 0, "e73451235413"), "vgef v20 index r5 base");
	// a GPR in the vector index slot, or a vector as base, is rejected
	mu_assert_true (check (a, "vgef v3, 291(r4,r7), 5", 0, NULL), "vgef gpr index rejected");
	mu_assert_true (check (a, "vgef v3, 291(v4,v7), 5", 0, NULL), "vgef vector base rejected");
	mu_assert_true (check (a, "vgef v3, 291(r5), 5", 0, NULL), "vgef lone gpr rejected");
	// operands without an index field still take a lone base
	mu_assert_true (check (a, "vesrag v3, v3, 291(r7)", 0, "e7337123303a"), "base only");
	teardown (a, anal);
	mu_end;
}

static bool test_operand_syntax(void) {
	RAsm *a;
	RAnal *anal;
	if (!setup (&a, &anal)) {
		teardown (a, anal);
		mu_end;
	}
	mu_assert_true (check (a, "lr r1, r2", 0, "1812"), "lr");
	mu_assert_true (check (a, "lr r1, r2,", 0, NULL), "trailing comma rejected");
	mu_assert_true (check (a, "lr r1,, r2", 0, NULL), "empty operand rejected");
	// float conversions: a floating point register is not a general register
	mu_assert_true (check (a, "cdgbr f3, r4", 0, "b3a50034"), "cdgbr f, r");
	mu_assert_true (check (a, "cdgbr f3, f4", 0, NULL), "cdgbr f, f rejected");
	mu_assert_true (check (a, "iedtr f15, f9, f15", 0, "b3f690ff"), "iedtr keeps the Capstone text");
	teardown (a, anal);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_vnot_copy);
	mu_run_test (test_branch_range);
	mu_run_test (test_vector_index_base);
	mu_run_test (test_operand_syntax);
	return tests_passed != tests_run;
}
