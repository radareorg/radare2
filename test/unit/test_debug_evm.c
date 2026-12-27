#include <r_debug.h>
#include "../../libr/debug/bp_index.h"
#include "../../libr/debug/p/debug_evm.h"
#include "minunit.h"

static bool test_breakpoint_index(void) {
	RDebugBpIndex index;
	RDebugBpIndex_init (&index);
	mu_assert_false (bp_index_find (&index, 0, NULL), "empty index");
	mu_assert_true (bp_index_update (&index, UT64_MAX, true), "insert maximum");
	mu_assert_true (bp_index_update (&index, 0, true), "insert zero");
	size_t i;
	for (i = 128; i > 0; i--) {
		mu_assert_true (bp_index_update (&index, i, true), "insert in reverse order");
	}
	mu_assert_true (bp_index_update (&index, 64, true), "duplicate succeeds");
	mu_assert_eq (RDebugBpIndex_length (&index), 130, "unique addresses");
	mu_assert_true (bp_index_update (&index, 64, false), "remove middle");
	mu_assert_false (bp_index_update (&index, 64, false), "missing address");
	for (i = 0; i <= 128; i++) {
		mu_assert_eq (bp_index_find (&index, i, NULL), i != 64, "membership after removal");
	}
	mu_assert_true (bp_index_find (&index, UT64_MAX, NULL), "maximum survives");
	RDebugBpIndex_fini (&index);
	mu_end;
}

static bool test_evm_continue(void) {
	RIOEvmOp ops[] = { { .pc = 30 }, { .pc = 40 }, { .pc = 10 }, { .pc = 30 }, { .pc = 20 } };
	RIOEvm evm = { .ops = ops, .ops_size = R_ARRAY_SIZE (ops) };
	RIOPlugin plugin = { .meta.name = "evm" };
	RIODesc desc = { .plugin = &plugin, .data = &evm };
	RIO io = { .desc = &desc };
	RDebug *dbg = r_debug_new (true);
	dbg->iob.io = &io;
#ifdef TEST_LOAD_EVM
	mu_assert_true (r_debug_plugin_add (dbg, &r_debug_plugin_evm), "register EVM backend");
#endif
	mu_assert_true (r_debug_use (dbg, "evm"), "select debugger");
	RDebugPlugin *backend = dbg->current->plugin;
	mu_assert_streq (backend->meta.name, "evm", "EVM backend");
	mu_assert_true (backend->attach (dbg, 0), "attach trace");
	RBreakpointItem b = { 0 };
	for (b.addr = 10; b.addr <= 30; b.addr += 10) {
		mu_assert_true (dbg->bp->breakpoint (dbg->bp, &b, true), "set breakpoint");
	}
	mu_assert_true (backend->cont (dbg, 0, 0, 0), "resume from 30");
	mu_assert_eq (evm.curr_op, 2, "stop at 10");
	b.addr = 30;
	mu_assert_true (dbg->bp->breakpoint (dbg->bp, &b, false), "remove last breakpoint");
	mu_assert_true (backend->cont (dbg, 0, 0, 0), "resume from 10");
	mu_assert_eq (evm.curr_op, 4, "skip removed 30 and stop at 20");
	mu_assert_true (backend->detach (dbg, 0), "detach trace");
	mu_assert_true (backend->attach (dbg, 0), "reattach trace");
	evm.curr_op = 0;
	mu_assert_true (backend->cont (dbg, 0, 0, 0), "continue without breakpoints");
	mu_assert_eq (evm.curr_op, 0, "detached breakpoints cleared");
	r_debug_free (dbg);
	mu_end;
}

int main(void) {
	mu_run_test (test_breakpoint_index);
	mu_run_test (test_evm_continue);
	return tests_passed != tests_run;
}
