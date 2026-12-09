/* radare2 - LGPL - Copyright 2026 - hakarrr */

#include <r_bp.h>
#include "minunit.h"

#define MEM_BASE 0x1000
#define MEM_SIZE 64

static ut8 mem[MEM_SIZE];

static int fake_read(RIO *io, ut64 addr, ut8 *buf, int len) {
	(void)io;
	if (len < 0 || addr < MEM_BASE || addr + len > MEM_BASE + MEM_SIZE) {
		return -1;
	}
	memcpy (buf, mem + (addr - MEM_BASE), len);
	return len;
}

static bool fake_write(RIO *io, ut64 addr, const ut8 *buf, int len) {
	(void)io;
	if (len < 0 || addr < MEM_BASE || addr + len > MEM_BASE + MEM_SIZE) {
		return false;
	}
	memcpy (mem + (addr - MEM_BASE), buf, len);
	return true;
}

static RBreakpoint *bp_new(void) {
	memset (mem, 0, sizeof (mem));
	RBreakpoint *bp = r_bp_new ();
	bp->iob.read_at = fake_read;
	bp->iob.write_at = fake_write;
	return bp;
}

/* A write over a one byte breakpoint replaces the byte it saved, so the
 * restore writes the patch instead of the byte it replaced. */
static bool test_sync_single_byte(void) {
	RBreakpoint *bp = bp_new ();
	mem[4] = 0x8b;
	RBreakpointItem *b = r_bp_add_sw (bp, MEM_BASE + 4, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "breakpoint added");
	mu_assert_eq (b->obytes[0], 0x8b, "saved the original byte");

	const ut8 patch = 0x90;
	mu_assert_true (r_bp_sync_obytes (bp, MEM_BASE + 4, &patch, 1), "write is synced");
	mu_assert_eq (b->obytes[0], 0x90, "saved byte follows the write");

	mem[4] = 0xcc; /* the trap the breakpoint leaves in memory */
	r_bp_restore_one (bp, b, false);
	mu_assert_eq (mem[4], 0x90, "restore keeps the patch");

	r_bp_free (bp);
	mu_end;
}

/* A write whose last byte lands on the breakpoint address updates it. */
static bool test_sync_partial_write(void) {
	RBreakpoint *bp = bp_new ();
	mem[4] = 0x8b;
	RBreakpointItem *b = r_bp_add_sw (bp, MEM_BASE + 4, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "breakpoint added");

	const ut8 patch[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
	mu_assert_true (r_bp_sync_obytes (bp, MEM_BASE + 1, patch, 4), "write is synced");
	mu_assert_eq (b->obytes[0], 0xdd, "saved byte comes from the covered offset");

	const ut8 before[4] = { 0x01, 0x02, 0x03, 0x04 };
	mu_assert_false (r_bp_sync_obytes (bp, MEM_BASE, before, 4), "a write that stops before the breakpoint is not synced");
	mu_assert_eq (b->obytes[0], 0xdd, "saved byte is unchanged");

	r_bp_free (bp);
	mu_end;
}

/* A write inside a multi byte breakpoint only replaces the covered bytes. */
static bool test_sync_multi_byte_breakpoint(void) {
	RBreakpoint *bp = bp_new ();
	mem[8] = 0x11;
	mem[9] = 0x22;
	mem[10] = 0x33;
	mem[11] = 0x44;
	RBreakpointItem *b = r_bp_add_sw (bp, MEM_BASE + 8, 4, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "breakpoint added");

	const ut8 patch[2] = { 0x99, 0x88 };
	mu_assert_true (r_bp_sync_obytes (bp, MEM_BASE + 9, patch, 2), "write is synced");
	mu_assert_eq (b->obytes[0], 0x11, "byte before the write is kept");
	mu_assert_eq (b->obytes[1], 0x99, "first written byte is saved");
	mu_assert_eq (b->obytes[2], 0x88, "second written byte is saved");
	mu_assert_eq (b->obytes[3], 0x44, "byte after the write is kept");

	r_bp_free (bp);
	mu_end;
}

/* One write can cover several breakpoints. */
static bool test_sync_several_breakpoints(void) {
	RBreakpoint *bp = bp_new ();
	RBreakpointItem *b1 = r_bp_add_sw (bp, MEM_BASE + 0x20, 1, R_BP_PROT_EXEC);
	RBreakpointItem *b2 = r_bp_add_sw (bp, MEM_BASE + 0x22, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b1, "first breakpoint added");
	mu_assert_notnull (b2, "second breakpoint added");

	const ut8 patch[4] = { 0x01, 0x02, 0x03, 0x04 };
	mu_assert_true (r_bp_sync_obytes (bp, MEM_BASE + 0x20, patch, 4), "write is synced");
	mu_assert_eq (b1->obytes[0], 0x01, "first breakpoint updated");
	mu_assert_eq (b2->obytes[0], 0x03, "second breakpoint updated");

	r_bp_free (bp);
	mu_end;
}

/* Writes elsewhere, disabled breakpoints and hardware breakpoints keep the
 * bytes they hold. */
static bool test_sync_leaves_others_alone(void) {
	RBreakpoint *bp = bp_new ();
	mem[4] = 0x8b;
	RBreakpointItem *b = r_bp_add_sw (bp, MEM_BASE + 4, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (b, "breakpoint added");
	RBreakpointItem *hw = r_bp_add_hw (bp, MEM_BASE + 0x10, 1, R_BP_PROT_EXEC);
	mu_assert_notnull (hw, "hardware breakpoint added");

	const ut8 patch = 0x90;
	mu_assert_false (r_bp_sync_obytes (bp, MEM_BASE + 0x30, &patch, 1), "no breakpoint in range");
	mu_assert_false (r_bp_sync_obytes (bp, MEM_BASE + 0x10, &patch, 1), "hardware breakpoint has no saved bytes");
	mu_assert_null (hw->obytes, "hardware breakpoint still has no saved bytes");

	b->enabled = false;
	mu_assert_false (r_bp_sync_obytes (bp, MEM_BASE + 4, &patch, 1), "disabled breakpoint is skipped");
	mu_assert_eq (b->obytes[0], 0x8b, "disabled breakpoint keeps its bytes");

	r_bp_free (bp);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_sync_single_byte);
	mu_run_test (test_sync_partial_write);
	mu_run_test (test_sync_multi_byte_breakpoint);
	mu_run_test (test_sync_several_breakpoints);
	mu_run_test (test_sync_leaves_others_alone);
	return tests_passed != tests_run;
}
