#include <r_anal.h>
#include "minunit.h"

static bool test_riscv_capstone_values(void) {
	RAnal *anal = r_anal_new ();
	if (!r_arch_find (anal->arch, "riscv.cs")) {
		r_anal_free (anal);
		mu_end;
	}
	mu_assert_true (r_anal_use (anal, "riscv.cs"), "select RISC-V Capstone");
	mu_assert_true (r_anal_set_bits (anal, 64), "select RV64");

	const ut8 load[] = { 0x03, 0x35, 0x81, 0x00 }; // ld a0, 8(sp)
	RAnalOp load_op = {0};
	mu_assert_eq (r_anal_op (anal, &load_op, 0, load, sizeof (load), R_ARCH_OP_MASK_VAL), 4, "decode load");
	mu_assert_eq (load_op.type, R_ANAL_OP_TYPE_LOAD, "load type");
	RArchValue *load_src = RVecRArchValue_at (&load_op.srcs, 0);
	RArchValue *load_dst = RVecRArchValue_at (&load_op.dsts, 0);
	mu_assert_notnull (load_src, "load source");
	mu_assert_notnull (load_dst, "load destination");
	mu_assert_eq (load_src->type, R_ANAL_VAL_MEM, "load reads memory");
	mu_assert_eq (load_src->memref, 8, "doubleword width");
	mu_assert_eq (load_src->delta, 8, "load displacement");
	mu_assert_streq (load_dst->reg, "a0", "load writes a0");

	const ut8 store[] = { 0x88, 0xe5 }; // c.sd a0, 8(a1)
	RAnalOp op = {0};
	mu_assert_eq (r_anal_op (anal, &op, 4, store, sizeof (store), R_ARCH_OP_MASK_VAL), 2, "decode compressed store");
	mu_assert_eq (op.type, R_ANAL_OP_TYPE_STORE, "store type");
	RArchValue *src = RVecRArchValue_at (&op.srcs, 0);
	RArchValue *dst = RVecRArchValue_at (&op.dsts, 0);
	mu_assert_notnull (src, "store source");
	mu_assert_notnull (dst, "store destination");
	mu_assert_streq (src->reg, "a0", "store reads a0");
	mu_assert_eq (dst->type, R_ANAL_VAL_MEM, "store writes memory");
	mu_assert_streq (dst->reg, "a1", "store base register");
	mu_assert_eq (dst->delta, 8, "store displacement");
	mu_assert_streq (load_src->reg, "sp", "earlier decode retains its base register");
	r_anal_op_fini (&op);
	r_anal_op_fini (&load_op);

	const ut8 slti[] = { 0x13, 0xa5, 0xb5, 0xff }; // slti a0, a1, -5
	mu_assert_eq (r_anal_op (anal, &op, 6, slti, sizeof (slti), R_ARCH_OP_MASK_VAL), 4, "decode slti");
	src = RVecRArchValue_at (&op.srcs, 1);
	mu_assert_notnull (src, "second source");
	mu_assert_eq (src->type, R_ANAL_VAL_IMM, "immediate type");
	mu_assert_eq (src->imm, -5, "signed immediate");
	r_anal_op_fini (&op);
	mu_assert_eq (r_anal_op (anal, &op, 6, slti, sizeof (slti), R_ARCH_OP_MASK_BASIC), 4, "decode without values");
	mu_assert_true (RVecRArchValue_empty (&op.srcs), "operand values are opt-in");
	r_anal_op_fini (&op);

	const ut8 move[] = { 0x2e, 0x85 }; // c.mv a0, a1
	mu_assert_eq (r_anal_op (anal, &op, 10, move, sizeof (move), R_ARCH_OP_MASK_VAL), 2, "decode compressed move");
	mu_assert_eq (RVecRArchValue_length (&op.srcs), 1, "move has a single source");
	mu_assert_streq_free (r_anal_op_tostring (anal, &op), "a0 = a1", "format move operands");
	r_anal_op_fini (&op);
	r_anal_free (anal);
	mu_end;
}

int main(void) {
	mu_run_test (test_riscv_capstone_values);
	return tests_passed != tests_run;
}
