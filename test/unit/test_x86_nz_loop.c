/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include <r_asm.h>
#include <r_anal.h>
#include "minunit.h"

static void make_x86_asm(RAsm **out_asm, RAnal **out_anal) {
	RAsm *a = r_asm_new ();
	RAnal *anal = r_anal_new ();
	r_unref (anal->config);
	a->num = r_num_new (NULL, NULL, NULL);
	anal->config = r_ref_ptr (a->config);
	r_anal_bind (anal, &a->analb);
	r_asm_use (a, "x86");
	r_asm_set_bits (a, 64);
	*out_asm = a;
	*out_anal = anal;
}

static void free_x86_asm(RAsm *a, RAnal *anal) {
	r_num_free (a->num);
	a->num = NULL;
	r_asm_free (a);
	r_anal_free (anal);
}

static ut8 encode_byte0(RAsm *a, const char *mnemonic, ut64 addr, int *size) {
	RAnalOp op = {0};
	r_anal_op_set_mnemonic (&op, addr, mnemonic);
	// encode directly, keeping the caller's casing: r_asm_assemble lowercases
	// the mnemonic first, so only this path reaches oploop with "LOOPE"
	bool ok = a->ecur && r_arch_session_encode (a->ecur, &op, 0);
	ut8 b0 = (ok && op.bytes && op.size == 2)? op.bytes[0]: 0;
	*size = ok? op.size: -1;
	r_anal_op_fini (&op);
	return b0;
}

// Regression for the review on radare2#27665: through r_arch_encode,
// "LOOPE 0x5f" and "LOOPNE 0x5f" assembled to e2 (plain loop), losing ZF.
static bool test_loop_mnemonic_case(void) {
	RAsm *a;
	RAnal *anal;
	make_x86_asm (&a, &anal);

	const struct {
		const char *mnemonic;
		ut8 opcode;
	} cases[] = {
		{ "loope 0x5f", 0xe1 },
		{ "LOOPE 0x5f", 0xe1 },
		{ "LoopE 0x5f", 0xe1 },
		{ "loopz 0x5f", 0xe1 },
		{ "LOOPZ 0x5f", 0xe1 },
		{ "loopne 0x5f", 0xe0 },
		{ "LOOPNE 0x5f", 0xe0 },
		{ "LoopNz 0x5f", 0xe0 },
		{ "loop 0x5f", 0xe2 },
		{ "LOOP 0x5f", 0xe2 },
	};
	int i;
	for (i = 0; i < (int)(sizeof (cases) / sizeof (cases[0])); i++) {
		int size = -1;
		ut8 b0 = encode_byte0 (a, cases[i].mnemonic, 0, &size);
		char *msg = r_str_newf ("%s -> 0x%02x5d", cases[i].mnemonic, cases[i].opcode);
		mu_assert_eq (size, 2, msg);
		mu_assert_eq (b0, cases[i].opcode, msg);
		free (msg);
	}

	free_x86_asm (a, anal);
	mu_end;
}

// The handler must require one immediate target in rel8 range instead of
// silently truncating or accepting registers, memory and extra operands.
static bool test_loop_operands_validated(void) {
	RAsm *a;
	RAnal *anal;
	make_x86_asm (&a, &anal);

	const char *bad[] = {
		"loope",           // no operand
		"loope rax",       // register operand
		"loope [rax]",     // memory operand
		"loope 0x5f, 1",   // extra operand
		"loope 0x1000",    // target out of rel8 range at addr 0
		NULL
	};
	int i;
	for (i = 0; bad[i]; i++) {
		int size = -1;
		encode_byte0 (a, bad[i], 0, &size);
		mu_assert_eq (size, -1, bad[i]);
	}

	// in-range negative displacement still assembles
	int size = -1;
	ut8 b0 = encode_byte0 (a, "loope 0", 2, &size); // delta = 0 - 2 - 2 = -4
	mu_assert_eq (size, 2, "loope 0 at addr 2");
	mu_assert_eq (b0, 0xe1, "loope 0 at addr 2");

	free_x86_asm (a, anal);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_loop_mnemonic_case);
	mu_run_test (test_loop_operands_validated);
	return tests_passed != tests_run;
}
