#include <r_debug.h>
#include "minunit.h"

#define R2_PLUGIN_INCORE 1
#define r_debug_plugin_evm test_debug_plugin_evm
#include "../../libr/debug/p/debug_evm.c"

static bool test_remove_last_breakpoint(void) {
	ut64 addrs[] = { 10, 20, 30 };
	RIOEvm evm = { .ops_size = 1 };
	RIOEvmState state = { .breakpoints = addrs, .breakpoints_length = 3 };
	RBreakpointItem bp = { .addr = 30 };
	rio = &evm;
	rios = &state;
	bool removed = r_debug_evm_breakpoint (NULL, &bp, false);
	rio = NULL;
	rios = NULL;
	mu_assert_true (removed, "remove last breakpoint");
	mu_assert_eq (state.breakpoints_length, 2, "two breakpoints remain");
	mu_assert_eq (addrs[0], 10, "first address");
	mu_assert_eq (addrs[1], 20, "second address");
	mu_end;
}

static bool test_insert_wide_breakpoints(void) {
	ut64 addrs[2] = { UT64_MAX, 0 };
	RIOEvm evm = { .ops_size = 1 };
	RIOEvmState state = { .breakpoints = addrs, .breakpoints_length = 1, .breakpoints_capacity = 2 };
	RBreakpointItem bp = { .addr = 0 };
	rio = &evm;
	rios = &state;
	bool added = r_debug_evm_breakpoint (NULL, &bp, true);
	rio = NULL;
	rios = NULL;
	mu_assert_true (added, "insert address zero");
	mu_assert_eq (addrs[0], 0, "smallest address first");
	mu_assert_eq (addrs[1], UT64_MAX, "largest address last");
	mu_end;
}

int main(void) {
	mu_run_test (test_insert_wide_breakpoints);
	mu_run_test (test_remove_last_breakpoint);
	return tests_passed != tests_run;
}
