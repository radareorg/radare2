/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include <r_core.h>
#include "minunit.h"

static RCore *setup(ut8 orig) {
	RCore *core = r_core_new ();
	r_io_open_nomap (core->io, "malloc://64", R_PERM_RW, 0);
	r_config_set_b (core->config, "io.va", false);
	r_config_set_b (core->config, "dbg.bpinmaps", false);
	r_bp_use (core->dbg->bp, "x86", 64);
	r_io_write_at (core->io, 4, &orig, 1);
	return core;
}

static ut8 byte_at(RCore *core, ut64 addr) {
	ut8 b = 0;
	r_io_read_at (core->io, addr, &b, 1);
	return b;
}

static bool test_patch_before_continue(void) {
	RCore *core = setup (0x11);
	RBreakpoint *bp = core->dbg->bp;
	mu_assert_notnull (r_bp_add_sw (bp, 4, 1, R_BP_PROT_EXEC), "add sw breakpoint");
	const ut8 nop = 0x90;
	r_io_write_at (core->io, 4, &nop, 1);
	r_bp_restore (bp, true);
	mu_assert_eq (byte_at (core, 4), 0xcc, "breakpoint installed");
	r_bp_restore (bp, true);
	r_bp_restore (bp, false);
	mu_assert_eq (byte_at (core, 4), 0x90, "patch survives install and removal");
	r_core_free (core);
	mu_end;
}

static bool test_clear_keeps_uninstalled_patch(void) {
	RCore *core = setup (0x11);
	RBreakpoint *bp = core->dbg->bp;
	RBreakpointItem *b = r_bp_add_sw (bp, 4, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "add sw breakpoint");
	b->enabled = false;
	const ut8 nop = 0x90;
	r_io_write_at (core->io, 4, &nop, 1);
	r_bp_restore (bp, true);
	mu_assert_eq (byte_at (core, 4), 0x90, "disabled breakpoint not installed");
	r_bp_restore (bp, false);
	mu_assert_eq (byte_at (core, 4), 0x90, "clearing an uninstalled breakpoint keeps the patch");
	r_core_free (core);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_patch_before_continue);
	mu_run_test (test_clear_keeps_uninstalled_patch);
	return tests_passed != tests_run;
}
