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

static bool test_index_grows(void) {
	RBreakpoint *bp = r_bp_new ();
	const int count = 40;
	int i;
	for (i = 0; i < count; i++) {
		RBreakpointItem *b = r_bp_item_new (bp);
		mu_assert_notnull (b, "new item");
		mu_assert_ptreq (r_bp_get_index (bp, i), b, "item stored in its slot");
	}
	mu_assert_eq (bp->bps_idx_count, 48, "index grows in steps of 16");
	for (i = count; i < bp->bps_idx_count; i++) {
		mu_assert_null (r_bp_get_index (bp, i), "new slots are empty");
	}
	for (i = 0; i < count; i++) {
		free (bp->bps_idx[i]);
	}
	r_bp_free (bp);
	mu_end;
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

static bool test_patch_matching_breakpoint_bytes(void) {
	RCore *core = setup (0x11);
	RBreakpoint *bp = core->dbg->bp;
	RBreakpointItem *b = r_bp_add_sw (bp, 4, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "add sw breakpoint");
	const ut8 patch[] = { 0x90, 0xcc };
	mu_assert_true (r_core_write_at (core, 3, patch, sizeof (patch)), "write across breakpoint");
	mu_assert_eq (b->obytes[0], 0xcc, "update saved bytes at write time");
	r_bp_restore (bp, true);
	r_bp_restore (bp, false);
	mu_assert_eq (byte_at (core, 4), 0xcc, "patch survives breakpoint restore");
	r_core_free (core);
	mu_end;
}

static bool test_partial_patch_updates_saved_bytes(void) {
	RCore *core = setup (0x11);
	RBreakpoint *bp = core->dbg->bp;
	mu_assert_true (r_bp_use (bp, "mips", 32), "select a four-byte breakpoint");
	RBreakpointItem *first = r_bp_add_sw (bp, 4, 4, R_BP_PROT_EXEC);
	RBreakpointItem *second = r_bp_add_sw (bp, 8, 4, R_BP_PROT_EXEC);
	mu_assert_notnull (first, "add first breakpoint");
	mu_assert_notnull (second, "add second breakpoint");
	second->enabled = false;
	const ut8 mask[] = { 0xf0, 0x0f, 0xff };
	const ut8 patch[] = { 0xaa, 0xbb, 0xcc, 0xdd };
	mu_assert_true (r_io_set_write_mask (core->io, mask, sizeof (mask)), "set write mask");
	mu_assert_true (r_core_write_at (core, 6, patch, sizeof (patch)), "patch parts of both breakpoints");
	const ut8 first_saved[] = { 0x11, 0, 0xa0, 0x0b };
	const ut8 second_saved[] = { 0xcc, 0xd0, 0, 0 };
	mu_assert_memeq (first->obytes, first_saved, sizeof (first_saved), "save masked bytes at the end of the first breakpoint");
	mu_assert_memeq (second->obytes, second_saved, sizeof (second_saved), "save masked bytes at the start of the disabled breakpoint");
	r_core_free (core);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_index_grows);
	mu_run_test (test_patch_before_continue);
	mu_run_test (test_clear_keeps_uninstalled_patch);
	mu_run_test (test_patch_matching_breakpoint_bytes);
	mu_run_test (test_partial_patch_updates_saved_bytes);
	return tests_passed != tests_run;
}
