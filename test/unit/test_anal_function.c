#include <r_anal.h>
#include <r_core.h>
#include "minunit.h"
#include <string.h>

#include "test_anal_block_invars.inl"

bool ht_up_count(void *user, const ut64 k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

bool ht_pp_count(void *user, const void *k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

typedef struct {
	int count;
	ut64 block_addr;
	ut64 switch_addr;
	ut64 default_addr;
	ut64 first_case_addr;
	ut64 first_case_value;
} SwitchForeachCtx;

static bool count_switches_cb(RAnalFunction *fcn, RAnalBlock *block, RAnalSwitchOp *op, void *user) {
	SwitchForeachCtx *ctx = user;
	mu_assert_notnull (fcn, "switch callback function");
	mu_assert_notnull (block, "switch callback block");
	mu_assert_notnull (op, "switch callback switch");
	ctx->count++;
	ctx->block_addr = block->addr;
	ctx->switch_addr = op->addr;
	ctx->default_addr = op->def_val;
	RAnalCaseOp *caseop = r_list_first (op->cases);
	mu_assert_notnull (caseop, "switch callback first case");
	ctx->first_case_addr = caseop->jump;
	ctx->first_case_value = caseop->value;
	return true;
}

static bool function_check_invariants(RAnal *anal) {
	if (!block_check_invariants (anal)) {
		return false;
	}

	RListIter *it;
	RAnalFunction *fcn;
	r_list_foreach (anal->fcns, it, fcn) {
		mu_assert_true (r_anal_function_is_registered (fcn), "listed function is registered");
		mu_assert_ptreq (ht_up_find (anal->ht_addr_fun, fcn->addr, NULL), fcn, "function in addr ht");
		mu_assert_ptreq (ht_pp_find (anal->ht_name_fun, fcn->name, NULL), fcn, "function in name ht");
	}

	size_t addr_count = 0;
	ht_up_foreach (anal->ht_addr_fun, ht_up_count, &addr_count);
	mu_assert_eq (addr_count, r_list_length (anal->fcns), "function addr ht count");

	size_t name_count = 0;
	ht_pp_foreach (anal->ht_name_fun, ht_pp_count, &name_count);
	mu_assert_eq (name_count, r_list_length (anal->fcns), "function name ht count");

	return true;
}

#define check_invariants function_check_invariants
#define check_leaks block_check_leaks

#define assert_invariants(anal) do { if (!check_invariants (anal)) { return false; } } while (0)
#define assert_leaks(anal) do { if (!check_leaks (anal)) { return false; } } while (0)

bool test_r_anal_function_relocate(void) {
	RAnal *anal = r_anal_new ();
	assert_invariants (anal);

	RAnalFunction *fa = r_anal_create_function (anal, "do_something", 0x1337, 0, NULL);
	assert_invariants (anal);
	RAnalFunction *fb = r_anal_create_function (anal, "do_something_else", 0xdeadbeef, 0, NULL);
	assert_invariants (anal);
	r_anal_create_function (anal, "do_something_different", 0xc0ffee, 0, NULL);
	assert_invariants (anal);

	bool success = r_anal_function_relocate (fa, fb->addr);
	assert_invariants (anal);
	mu_assert_false (success, "failed relocate");
	mu_assert_eq (fa->addr, 0x1337, "failed relocate addr");

	success = r_anal_function_relocate (fa, 0x1234);
	assert_invariants (anal);
	mu_assert_true (success, "successful relocate");
	mu_assert_eq (fa->addr, 0x1234, "successful relocate addr");

	RAnalFunction *pending = r_anal_function_new (anal);
	pending->addr = fa->addr;
	mu_assert_false (r_anal_function_is_registered (pending), "pending function sharing an address is unregistered");
	mu_assert_false (r_anal_function_relocate (pending, fb->addr), "pending relocation rejects occupied address");
	mu_assert_true (r_anal_function_relocate (pending, 0x5678), "relocate pending function");
	mu_assert_null (r_anal_get_function_at (anal, pending->addr), "relocating does not register a pending function");
	mu_assert_ptreq (r_anal_get_function_at (anal, fa->addr), fa, "pending relocation keeps registered function");
	assert_invariants (anal);
	r_anal_function_free (pending);

	assert_leaks (anal);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_filtered_name_collision(void) {
	RAnal *anal = r_anal_new ();
	RAnalFunction *original = r_anal_create_function (anal, "a_b", 0, 0, NULL);
	RAnalFunction *filtered = r_anal_create_function (anal, "a;b", 0x10, 0, NULL);
	mu_assert_notnull (filtered, "filtering preserves a distinct function");
	mu_assert_streq (filtered->name, "a_b_10", "filtered name gains an address suffix");
	mu_assert_ptreq (r_anal_get_function_byname (anal, "a_b"), original, "original name stays indexed");
	mu_assert_ptreq (r_anal_get_function_byname (anal, "a_b_10"), filtered, "unique name is indexed");
	mu_assert_ptreq (r_anal_get_function_at (anal, 0x10), filtered, "unique function is indexed by address");
	mu_assert_null (r_anal_create_function (anal, "a_b", 0x20, 0, NULL), "explicit duplicate names still fail");
	mu_assert_null (r_anal_create_function (anal, "a|b", 0x10, 0, NULL), "filtered names cannot duplicate an address");
	assert_invariants (anal);

	RAnalFunction *suffix = r_anal_create_function (anal, "a_b_20", 0x30, 0, NULL);
	mu_assert_null (r_anal_create_function (anal, "a`b", 0x20, 0, NULL), "occupied suffix fails without replacing a function");
	mu_assert_ptreq (r_anal_get_function_byname (anal, suffix->name), suffix, "occupied suffix stays indexed");
	mu_assert_null (r_anal_get_function_at (anal, 0x20), "failed fallback leaves no address entry");
	assert_invariants (anal);
	r_anal_free (anal);
	mu_end;
}

static int function_renamed_cb(RAnal *anal, void *user, RAnalFunction *fcn, const char *oldname) {
	int *count = user;
	mu_assert_streq (oldname, "original", "callback receives old name");
	mu_assert_streq (fcn->name, "renamed", "callback sees new name");
	mu_assert_null (r_anal_get_function_byname (anal, oldname), "old name removed before callback");
	mu_assert_ptreq (r_anal_get_function_byname (anal, fcn->name), fcn, "new name indexed before callback");
	(*count)++;
	return 0;
}

bool test_r_anal_freeze_functions(void) {
	RAnal *anal = r_anal_new ();
	RAnalFunction *kept = r_anal_create_function (anal, "kept", 0x100, 0, NULL);
	RAnalFunction *gone = r_anal_create_function (anal, "gone", 0x200, 0, NULL);
	RFreeze *fcns = r_anal_freeze_functions (anal);
	mu_assert_eq (fcns->count, 2, "frozen view has every function");
	r_anal_function_delete (anal, gone);
	mu_assert_null (r_anal_get_function_at (anal, 0x200), "deleted function is unregistered");
	mu_assert_null (r_anal_get_function_byname (anal, "gone"), "deleted function name is unregistered");
	RAnalFunction *fcn;
	size_t i, registered = 0;
	r_freeze_foreach (fcns, i, fcn) {
		if (r_anal_function_is_registered (fcn)) {
			registered++;
		} else {
			mu_assert_streq (fcn->name, "gone", "deleted function stays readable");
		}
	}
	mu_assert_eq (registered, 1, "only the kept function is registered");
	mu_assert_true (r_anal_function_rename (gone, "renamed"), "renaming a deleted function is harmless");
	mu_assert_null (r_anal_get_function_byname (anal, "renamed"), "deleted function is not registered again");
	r_freeze_release (fcns);
	mu_assert_ptreq (r_anal_get_function_at (anal, 0x100), kept, "kept function survives release");
	assert_invariants (anal);
	mu_assert_notnull (r_anal_function_set_var (kept, -8, R_ANAL_VAR_KIND_BPV,
		"int", 4, false, "local"), "function owns a variable");
	fcns = r_anal_freeze_functions (anal);
	mu_assert_notnull (fcns, "snapshot can retain a function");
	r_anal_purge (anal);
	mu_assert_false (r_anal_function_is_registered (kept), "purge detaches the frozen function");
	RAnalFunction *replacement = r_anal_create_function (anal, "replacement", 0x100, 0, NULL);
	mu_assert_notnull (replacement, "purged entrypoint is available");
	mu_assert_false (r_anal_function_is_registered (kept), "reused address does not revive the old function");
	assert_invariants (anal);
	(void)r_ref (replacement);
	r_anal_free (anal);
	mu_assert_false (r_anal_function_is_registered (replacement), "teardown detaches the retained function");
	r_anal_function_free (replacement);
	mu_assert_streq (kept->name, "kept", "snapshot keeps function storage after owner teardown");
	r_freeze_release (fcns);
	mu_end;
}

static int add_nested_function_cb(RAnal *anal, void *user, RAnalFunction *fcn) {
	RAnalFunction **nested = user;
	if (!strcmp (fcn->name, "outer")) {
		*nested = r_anal_create_function (anal, "nested", fcn->addr, R_ANAL_FCN_TYPE_FCN, NULL);
	}
	return 0;
}

bool test_r_anal_function_nested_add(void) {
	RAnal *anal = r_anal_new ();
	RAnalFunction *nested = NULL;
	anal->user = &nested;
	anal->cb.on_fcn_new = add_nested_function_cb;
	RAnalFunction *outer = r_anal_create_function (anal, "outer", 0x100, R_ANAL_FCN_TYPE_FCN, NULL);
	mu_assert_null (outer, "address claimed by nested registration");
	mu_assert_notnull (nested, "nested registration succeeds");
	mu_assert_null (r_anal_get_function_byname (anal, "outer"), "failed registration rolls back the name index");
	mu_assert_ptreq (r_anal_get_function_at (anal, 0x100), nested, "nested function is indexed");
	assert_invariants (anal);
	r_anal_free (anal);
	mu_end;
}

typedef struct {
	RAnal *anal;
	const char *name;
	bool removed;
	bool observed;
} FunctionEventTest;

static void remove_event_function(REvent *ev, int type, void *user, void *data) {
	FunctionEventTest *test = user;
	REventFunction *event = data;
	r_event_unhook (ev, type, remove_event_function);
	test->removed = r_anal_function_delete (test->anal, event->fcn);
}

static void observe_event_function(REvent *ev, int type, void *user, void *data) {
	FunctionEventTest *test = user;
	REventFunction *event = data;
	RAnalFunction *fcn = event->fcn;
	test->observed = !strcmp (fcn->name, test->name)
		&& !r_anal_function_is_registered (fcn);
}

bool test_r_anal_function_event_lifetime(void) {
	RAnal *anal = r_anal_new ();
	anal->ev = r_event_new (NULL);
	RAnalFunction *rename = r_anal_create_function (anal, "original", 0x200, 0, NULL);
	FunctionEventTest added = { .anal = anal, .name = "pending" };
	FunctionEventTest renamed = { .anal = anal, .name = "renamed" };
	r_event_hook (anal->ev, R_EVENT_FUNCTION_ADDED, remove_event_function, &added);
	r_event_hook (anal->ev, R_EVENT_FUNCTION_ADDED, observe_event_function, &added);
	r_event_hook (anal->ev, R_EVENT_FUNCTION_RENAMED, remove_event_function, &renamed);
	r_event_hook (anal->ev, R_EVENT_FUNCTION_RENAMED, observe_event_function, &renamed);
	RAnalFunction *pending = r_anal_function_new (anal);
	pending->addr = 0x100;
	pending->name = strdup (added.name);
	mu_assert_false (r_anal_add_function (anal, pending), "removed registration reports failure");
	mu_assert_true (added.removed && added.observed, "add listeners retain the detached function");
	mu_assert_false (r_anal_function_is_registered (pending), "listener removal clears registration");
	mu_assert_eq (r_ref_count (pending), 1, "caller owns failed add");
	r_anal_function_free (pending);
	mu_assert_true (r_anal_function_rename (rename, renamed.name), "rename applied before notification");
	mu_assert_true (renamed.removed && renamed.observed, "rename listeners retain the detached function");
	assert_invariants (anal);
	r_event_free (anal->ev);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_rename(void) {
	RAnal *anal = r_anal_new ();
	RAnalFunction *fcn = r_anal_create_function (anal, "original", 0x100, 0, NULL);
	RAnalFunction *other = r_anal_create_function (anal, "occupied", 0x200, 0, NULL);
	int count = 0;
	anal->user = &count;
	anal->cb.on_fcn_rename = function_renamed_cb;
	mu_assert_false (r_anal_function_rename (fcn, other->name), "duplicate rename fails");
	mu_assert_streq (fcn->name, "original", "failed rename keeps name");
	mu_assert_true (r_anal_function_rename (fcn, "renamed"), "rename succeeds");
	mu_assert_true (r_anal_function_rename (fcn, fcn->name), "renaming to own name succeeds");
	mu_assert_eq (count, 1, "callback runs once for a changed name");
	assert_invariants (anal);

	RAnalFunction *pending = r_anal_function_new (anal);
	pending->addr = 0x300;
	pending->name = strdup (other->name);
	mu_assert_true (r_anal_function_rename_unique (pending, "occupied"), "unique rename adds address suffix");
	mu_assert_streq (pending->name, "occupied_300", "unique name");
	mu_assert_ptreq (r_anal_get_function_byname (anal, "occupied"), other, "pending rename preserves other index entry");
	mu_assert_null (r_anal_get_function_byname (anal, pending->name), "pending rename does not register function");
	mu_assert_eq (count, 1, "pending rename does not notify core");
	assert_invariants (anal);
	mu_assert_true (r_anal_add_function (anal, pending), "register renamed function");
	mu_assert_true (r_anal_function_rename_unique (pending, "occupied"), "unique rename is idempotent");
	assert_invariants (anal);

	RAnalFunction *collision = r_anal_create_function (anal, "occupied_100", 0x400, 0, NULL);
	mu_assert_false (r_anal_function_rename_unique (fcn, "occupied"), "occupied fallback also fails");
	mu_assert_streq (fcn->name, "renamed", "failed fallback preserves name");
	mu_assert_ptreq (r_anal_get_function_byname (anal, collision->name), collision, "fallback preserves other function");
	mu_assert_eq (count, 1, "failed fallback does not notify");
	mu_assert_true (r_anal_function_delete (anal, pending), "delete renamed function");
	mu_assert_null (r_anal_get_function_byname (anal, "occupied_300"), "delete removes new name");
	assert_invariants (anal);
	r_anal_free (anal);
	mu_end;
}

bool test_r_core_function_rename(void) {
	RCore *core = r_core_new ();
	RAnalFunction *fcn = r_anal_create_function (core->anal, "original", 0x100, 0, NULL);
	RFlagItem *flag = r_flag_get (core->flags, fcn->name);
	r_flag_item_set_comment (core->flags, flag, "keep this comment");
	mu_assert_true (r_anal_function_rename (fcn, "renamed"), "rename through analysis API");
	mu_assert_ptreq (r_flag_get (core->flags, "renamed"), flag, "rename preserves flag identity");
	mu_assert_null (r_flag_get (core->flags, "original"), "old flag name removed");
	mu_assert_streq (r_flag_get_meta (core->flags, flag->id)->comment, "keep this comment", "rename preserves metadata");
	RAnalFunction *other = r_anal_create_function (core->anal, "occupied", 0x200, 0, NULL);
	mu_assert_false (r_anal_function_rename (fcn, other->name), "reject duplicate name");
	mu_assert_ptreq (r_flag_get (core->flags, "renamed"), flag, "failed rename preserves flag");
	r_flag_unset (core->flags, flag);
	RFlagItem *symbol = r_flag_set_inspace (core->flags, R_FLAGS_FS_SYMBOLS, "renamed", fcn->addr, 32);
	mu_assert_true (r_anal_function_rename (fcn, "from_symbol"), "rename function sharing symbol name");
	mu_assert_ptreq (r_flag_get (core->flags, "renamed"), symbol, "rename preserves binary symbol");
	flag = r_flag_get (core->flags, fcn->name);
	mu_assert_notnull (flag, "rename creates a function flag");
	mu_assert_streq (flag->space->name, R_FLAGS_FS_FUNCTIONS, "new flag belongs to functions space");
	r_flag_unset (core->flags, flag);
	mu_assert_true (r_anal_function_rename (fcn, "missing_flag"), "rename with missing flag");
	mu_assert_notnull (r_flag_get (core->flags, fcn->name), "missing flag recreated");
	r_core_free (core);
	mu_end;
}

bool test_r_anal_function_block_order(void) {
	RAnal *anal = r_anal_new ();
	anal->opt.jmpmid = false;
	RAnalFunction *f = r_anal_create_function (anal, "ordered", 0x100, 0, NULL);
	RAnalFunction *other = r_anal_create_function (anal, "other", 0x400, 0, NULL);
	RAnalBlock *low = r_anal_create_block (anal, 0x100, 0x100);
	RAnalBlock *mid = r_anal_create_block (anal, 0x180, 0x10);
	RAnalBlock *high = r_anal_create_block (anal, 0x300, 0x10);
	RAnalBlock *foreign = r_anal_create_block (anal, 0x400, 0x10);
	r_anal_function_add_block (f, high);
	r_anal_function_add_block (f, low);
	r_anal_function_add_block (f, mid);
	r_anal_function_add_block (other, low);
	r_anal_function_add_block (other, foreign);
	r_unref (low);
	r_unref (mid);
	r_unref (high);
	r_unref (foreign);
	assert_invariants (anal);
	mu_assert_false (f->bbs_sorted, "out-of-order bulk insertion invalidates order");
	mu_assert_ptreq (r_anal_function_bbget_at (anal, f, 0x180), mid, "unsorted member lookup");
	mu_assert_null (r_anal_function_bbget_at (anal, f, 0x400), "unsorted lookup rejects foreign block");
	mu_assert_ptreq (r_anal_function_bbget_in (anal, f, 0x185), low, "unsorted overlapping lookup");
	mu_assert_false (f->bbs_sorted, "lookups do not sort during construction");
	mu_assert_ptreq (*RVecAnalBlockPtr_at (&f->bbs, 0), high, "lookups preserve insertion order");
	r_anal_function_sort_blocks (f);
	mu_assert_ptreq (*RVecAnalBlockPtr_at (&f->bbs, 0), low, "prepare address order");
	mu_assert_ptreq (r_anal_function_bbget_at (anal, f, 0x180), mid, "exact member lookup");
	mu_assert_null (r_anal_function_bbget_at (anal, f, 0x400), "foreign block is not a member");
	mu_assert_null (r_anal_function_bbget_at (anal, f, 0x181), "exact lookup rejects interior");
	mu_assert_ptreq (r_anal_function_bbget_in (anal, f, 0x185), low, "overlap picks first address");
	mu_assert_null (r_anal_function_bbget_in (anal, f, 0x50), "before function");
	mu_assert_null (r_anal_function_bbget_in (anal, f, 0x310), "after function");
	mu_assert_eq (r_anal_function_min_addr (f), 0x100, "cache original minimum");
	mu_assert_true (r_anal_block_relocate (mid, 0x80, 0x10), "relocate below minimum");
	mu_assert_eq (r_anal_function_min_addr (f), 0x80, "update minimum");
	mu_assert_false (f->bbs_sorted, "relocation defers sorting");
	mu_assert_ptreq (r_anal_function_bbget_at (anal, f, 0x80), mid, "lookup relocated block before sorting");
	mu_assert_true (r_anal_block_relocate (low, 0x500, 0x100), "relocate shared block");
	mu_assert_false (other->bbs_sorted, "relocation invalidates every owner");
	r_anal_function_sort_blocks (f);
	r_anal_function_sort_blocks (other);
	mu_assert_ptreq (*RVecAnalBlockPtr_last (&f->bbs), low, "first owner reordered");
	mu_assert_ptreq (*RVecAnalBlockPtr_last (&other->bbs), low, "second owner reordered");
	RAnalBlock **blocks = R_VEC_START_ITER (&f->bbs);
	blocks[0] = low;
	blocks[2] = mid;
	f->bbs_sorted = false;
	mu_assert_ptreq (r_anal_function_bbget_at (anal, f, 0x80), mid, "lookup after explicit sort");
	mu_assert_false (f->bbs_sorted, "lookup preserves explicit order");
	r_anal_function_remove_block (f, foreign);
	mu_assert_eq (r_ref_count (foreign), 1, "removing a nonmember keeps its reference");
	r_anal_function_remove_block (f, high);
	mu_assert_false (f->bbs_sorted, "removal defers sorting");
	mu_assert_null (r_anal_function_bbget_at (anal, f, 0x300), "removed block is absent");
	r_anal_function_sort_blocks (f);
	mu_assert_ptreq (*RVecAnalBlockPtr_at (&f->bbs, 0), mid, "ordered read restores address order");
	r_anal_function_remove_block (f, low);
	mu_assert_true (f->bbs_sorted, "sorted removal preserves order");
	assert_invariants (anal);
	assert_leaks (anal);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_labels(void) {
	RAnal *anal = r_anal_new ();

	RAnalFunction *f = r_anal_create_function (anal, "do_something", 0x1337, 0, NULL);

	mu_assert_null (f->labels, "labels start absent");
	mu_assert_null (f->label_addrs, "label addresses start absent");
	mu_assert_eq (r_anal_function_get_label (f, "missing"), UT64_MAX, "empty label lookup");
	mu_assert_null (r_anal_function_get_label_at (f, 0x1339), "empty address lookup");
	mu_assert_false (r_anal_function_delete_label (f, "missing"), "empty label deletion");
	mu_assert_false (r_anal_function_delete_label_at (f, 0x1339), "empty address deletion");

	bool s = r_anal_function_set_label (f, "smartfriend", 0x1339);
	mu_assert_true (s, "set label");
	s = r_anal_function_set_label (f, "stray", 0x133c);
	mu_assert_true (s, "set label");
	s = r_anal_function_set_label (f, "the", 0x1340);
	mu_assert_true (s, "set label");
	s = r_anal_function_set_label (f, "stray", 0x1234);
	mu_assert_false (s, "set label (existing name)");
	s = r_anal_function_set_label (f, "henlo", 0x133c);
	mu_assert_false (s, "set label (existing addr)");

	ut64 addr = r_anal_function_get_label (f, "smartfriend");
	mu_assert_eq (addr, 0x1339, "get label");
	addr = r_anal_function_get_label (f, "stray");
	mu_assert_eq (addr, 0x133c, "get label");
	addr = r_anal_function_get_label (f, "skies");
	mu_assert_eq (addr, UT64_MAX, "get label (unknown)");

	const char *name = r_anal_function_get_label_at (f, 0x1339);
	mu_assert_streq (name, "smartfriend", "get label at");
	name = r_anal_function_get_label_at (f, 0x133c);
	mu_assert_streq (name, "stray", "get label at");
	name = r_anal_function_get_label_at (f, 0x1234);
	mu_assert_null (name, "get label at (unknown)");

	r_anal_function_delete_label (f, "stray");
	addr = r_anal_function_get_label (f, "stray");
	mu_assert_eq (addr, UT64_MAX, "get label (deleted)");
	name = r_anal_function_get_label_at (f, 0x133c);
	mu_assert_null (name, "get label at (deleted)");
	addr = r_anal_function_get_label (f, "smartfriend");
	mu_assert_eq (addr, 0x1339, "get label (unaffected by delete)");
	name = r_anal_function_get_label_at (f, 0x1339);
	mu_assert_streq (name, "smartfriend", "get label at (unaffected by delete)");

	r_anal_function_delete_label_at (f, 0x1340);
	addr = r_anal_function_get_label (f, "the");
	mu_assert_eq (addr, UT64_MAX, "get label (deleted)");
	name = r_anal_function_get_label_at (f, 0x340);
	mu_assert_null (name, "get label at (deleted)");
	addr = r_anal_function_get_label (f, "smartfriend");
	mu_assert_eq (addr, 0x1339, "get label (unaffected by delete)");
	name = r_anal_function_get_label_at (f, 0x1339);
	mu_assert_streq (name, "smartfriend", "get label at (unaffected by delete)");

	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_str_to_fcn_returns_status(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	RAnalFunction *f = r_anal_create_function (anal, "sigtest", 0x1000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for signature test");

	bool ok = r_anal_str_to_fcn (anal, f, "int sigtest (int arg0);");
	mu_assert_true (ok, "valid signature must return success");

	char *typed_name = r_type_func_name (anal->sdb_types, f->name);
	mu_assert_notnull (typed_name, "valid signature must create a type entry");

	const char *ret = r_type_func_ret (anal->sdb_types, typed_name);
	int argc;
	mu_assert_true (r_type_func_args_count (anal->sdb_types, typed_name, &argc), "valid prototype count");
	char *arg0 = r_type_func_args_type (anal->sdb_types, typed_name, 0);
	mu_assert_true (ret && (!strcmp (ret, "int") || !strcmp (ret, "int32_t")),
		"valid signature should set integer return type");
	mu_assert_eq (argc, 1, "valid signature should set one argument");
	mu_assert_true (arg0 && (!strcmp (arg0, "int") || !strcmp (arg0, "int32_t")),
		"valid signature should keep first argument type");
	free (arg0);

	ok = r_anal_str_to_fcn (anal, f, "int sigtest (");
	mu_assert_false (ok, "invalid signature must return failure");

	ret = r_type_func_ret (anal->sdb_types, typed_name);
	mu_assert_true (r_type_func_args_count (anal->sdb_types, typed_name, &argc), "existing prototype count");
	arg0 = r_type_func_args_type (anal->sdb_types, typed_name, 0);
	mu_assert_true (ret && (!strcmp (ret, "int") || !strcmp (ret, "int32_t")),
		"invalid signature must not clobber existing return type");
	mu_assert_eq (argc, 1, "invalid signature must not clobber existing argc");
	mu_assert_true (arg0 && (!strcmp (arg0, "int") || !strcmp (arg0, "int32_t")),
		"invalid signature must not clobber existing argument type");
	free (arg0);
	free (typed_name);
	r_anal_free (anal);
	mu_end;
}

bool test_r_core_anal_fcn_prefers_exact_start_match(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");
	RAnal *anal = core->anal;
	r_config_set_b (core->config, "anal.esil", false);

	RAnalFunction *outer = r_anal_create_function (anal, "outer", 0x100, R_ANAL_FCN_TYPE_FCN, NULL);
	RAnalFunction *target = r_anal_create_function (anal, "target", 0x120, R_ANAL_FCN_TYPE_LOC, NULL);
	mu_assert_notnull (outer, "Couldn't create outer function");
	mu_assert_notnull (target, "Couldn't create target function");

	RAnalBlock *outer_bb = r_anal_create_block (anal, 0x100, 0x30);
	RAnalBlock *target_bb = r_anal_create_block (anal, 0x120, 0x10);
	mu_assert_notnull (outer_bb, "Couldn't create outer block");
	mu_assert_notnull (target_bb, "Couldn't create target block");
	r_anal_function_add_block (outer, outer_bb);
	r_anal_function_add_block (target, target_bb);
	r_unref (outer_bb);
	r_unref (target_bb);

	bool ret = r_core_anal_fcn (core, 0x120, 0x104, R_ANAL_REF_TYPE_CALL, 1);
	mu_assert_false (ret, "Exact-start function should short-circuit analysis");
	mu_assert_eq (r_anal_xrefs_count (anal), 0, "Exact-start match should not synthesize a new xref");

	r_core_free (core);
	mu_end;
}

bool test_r_core_anal_fcn_variadic_marker_requires_unclobbered_al(void) {
	const ut64 addr = 0x1000;
	const ut8 bytes[] = {
		0x0f, 0xb6, 0x07, // movzx eax, byte [rdi]
		0x84, 0xc0, // test al, al
		0xc3, // ret
		0x84, 0xc0, // test al, al
		0x74, 0x01, // je +1
		0xc3, // ret
		0xc3, // ret
	};
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");
	core->io->va = true;
	mu_assert_notnull (r_io_open_at (core->io, "malloc://12",
		R_PERM_RWX, 0, addr), "open variadic marker test map");
	mu_assert_true (r_io_write_at (core->io, addr, bytes, sizeof (bytes)),
		"write variadic marker test bytes");
	r_config_set (core->config, "asm.arch", "x86");
	r_config_set_i (core->config, "asm.bits", 64);
	r_config_set_b (core->config, "anal.esil", false);

	mu_assert_true (r_anal_cc_set (core->anal, "void amd64 (rdi, rsi, rdx, rcx, r8, r9, stack)"),
		"must seed amd64 calling convention");
	r_anal_set_cc_default (core->anal, "amd64");

	mu_assert_true (r_core_anal_fcn (core, addr, UT64_MAX,
		R_ANAL_REF_TYPE_NULL, 1), "analyze clobbered marker function");
	RAnalFunction *clobbered = r_anal_get_function_at (core->anal, addr);
	mu_assert_notnull (clobbered, "analysis creates clobbered marker function");
	mu_assert_streq (clobbered->callconv, "amd64", "clobbered marker uses amd64 calling convention");
	mu_assert_false (clobbered->attrs & R_ANAL_FCN_ATTR_VARIADIC,
		"writing eax invalidates the incoming al variadic marker");

	const ut64 preserved_addr = addr + 6;
	mu_assert_true (r_core_anal_fcn (core, preserved_addr, UT64_MAX,
		R_ANAL_REF_TYPE_NULL, 1), "analyze preserved marker function");
	RAnalFunction *preserved = r_anal_get_function_at (core->anal, preserved_addr);
	mu_assert_notnull (preserved, "analysis creates preserved marker function");
	mu_assert_streq (preserved->callconv, "amd64", "preserved marker uses amd64 calling convention");
	mu_assert_true (preserved->attrs & R_ANAL_FCN_ATTR_VARIADIC,
		"an unclobbered test of al remains a variadic marker");

	r_core_free (core);
	mu_end;
}

bool test_r_anal_function_get_signature(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	mu_assert_true (r_anal_cc_set (anal, "void amd64 (rdi, rsi, rdx, rcx, r8, r9, stack)"),
		"must seed amd64 calling convention");
	RAnalFunction *f = r_anal_create_function (anal, "sigread", 0x2000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for typed cache test");
	bool ok = r_anal_str_to_fcn (anal, f, "int sigread (int arg0, char *arg1);");
	mu_assert_true (ok, "valid signature must apply before cache refresh");

	char *typed_name = r_type_func_name (anal->sdb_types, f->name);
	mu_assert_notnull (typed_name, "typed function name");
	char *typed_cc = r_str_newf ("func.%s.cc=amd64\n", typed_name);
	mu_assert_notnull (typed_cc, "persisted callconv key");
	r_anal_save_parsed_type (anal, typed_cc);

	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "typed signature must be readable");
	mu_assert_streq (f->name, "sigread", "typed function name");
	mu_assert_streq (signature->ret_type, "int", "typed return type");
	mu_assert_streq (signature->callconv, "amd64", "typed callconv");
	mu_assert_eq ((int)r_list_length (signature->params), 2, "typed param count");
	RAnalFunctionParam *arg0 = r_list_get_n (signature->params, 0);
	RAnalFunctionParam *arg1 = r_list_get_n (signature->params, 1);
	mu_assert_notnull (arg0, "first typed param");
	mu_assert_notnull (arg1, "second typed param");
	mu_assert_streq (arg0->type, "int", "first typed param type");
	mu_assert_streq (arg1->type, "char *", "second typed param type");
	mu_assert_notnull (signature->signature, "typed signature string");

	free (typed_cc);
	free (typed_name);
	r_anal_function_signature_free (signature);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_prefers_exact_type_link(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	bool ok = r_anal_import_c_decls (anal,
		"int fallback_signature (int fallback);"
		"char linked_signature (char linked);"
		"void renamed_signature (void);", NULL);
	mu_assert_true (ok, "seed linked and fallback signatures");

	RAnalFunction *f = r_anal_create_function (anal, "fallback_signature", 0x2800, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for exact type link test");
	mu_assert_true (r_type_set_link (anal->sdb_types, "linked_signature", f->addr),
		"exact function type link must be set");

	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "exact linked signature must be readable");
	mu_assert_streq (signature->ret_type, "char", "exact link must take precedence over function name");
	mu_assert_eq ((int)r_list_length (signature->params), 1, "exact linked signature param count");
	r_anal_function_signature_free (signature);
	RAnalFunctionParam updated_param = { .name = "changed", .type = "short" };
	RList *updated_params = r_list_new ();
	mu_assert_notnull (updated_params, "Couldn't create updated linked param list");
	r_list_append (updated_params, &updated_param);
	RAnalFunctionSignature updated = {
		.ret_type = "short",
		.params = updated_params,
	};
	mu_assert_true (r_anal_function_set_signature (anal, f, &updated),
		"updating a linked signature must succeed");
	r_list_free (updated_params);
	mu_assert_streq (r_type_func_ret (anal->sdb_types, "linked_signature"), "short",
		"updating a linked function must update the linked type");

	mu_assert_true (r_anal_function_rename (f, "renamed_signature"), "function rename must succeed");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "exact linked signature must survive function rename");
	mu_assert_streq (signature->ret_type, "short", "renaming must not change exact linked signature");
	r_anal_function_signature_free (signature);

	mu_assert_true (r_type_unlink (anal->sdb_types, f->addr), "exact function type link must be removed");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "name-based signature must remain available after unlink");
	mu_assert_streq (signature->ret_type, "void", "unlink must restore name-based lookup");
	r_anal_function_signature_free (signature);

	sdb_set (anal->sdb_types, "not_a_function", "type", 0);
	mu_assert_true (r_type_set_link (anal->sdb_types, "not_a_function", f->addr),
		"non-function type link must be set for rejection test");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "non-function link must fall back to name-based signature");
	mu_assert_streq (signature->ret_type, "void", "non-function address link must be ignored");
	r_anal_function_signature_free (signature);

	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_set_signature_uses_canonical_type_name(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	bool ok = r_anal_import_c_decls (anal, "int scanf (const char *fmt);", NULL);
	mu_assert_true (ok, "seed canonical scanf signature");

	RAnalFunction *f = r_anal_create_function (anal, "sym.imp.__isoc99_scanf", 0x3000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for typed apply test");
	RAnalFunction *alias = r_anal_create_function (anal, "scanf", 0x3001, 0, NULL);
	mu_assert_notnull (alias, "Couldn't create alias function for typed apply test");
	RAnalFunctionSignature *signature = r_anal_function_get_signature (alias);
	mu_assert_notnull (signature, "alias typed signature must warm");
	r_anal_function_signature_free (signature);

	RAnalFunctionParam params_data[] = {
		{ .name = "format", .type = "const char *" },
		{ .name = "value", .type = "int *" },
	};
	RList *params = r_list_new ();
	mu_assert_notnull (params, "Couldn't create typed apply param list");
	r_list_append (params, &params_data[0]);
	r_list_append (params, &params_data[1]);

	RAnalFunctionSignature input = {
		.ret_type = "int",
		.callconv = "amd64",
		.params = params,
		.noreturn = false,
	};
	ok = r_anal_function_set_signature (anal, f, &input);
	mu_assert_true (ok, "typed signature apply must succeed");
	r_list_free (params);

	char *typed_name = r_type_func_name (anal->sdb_types, f->name);
	mu_assert_notnull (typed_name, "canonical typed name");
	mu_assert_streq (typed_name, "scanf", "apply must reuse canonical type name");
	int argc;
	mu_assert_true (r_type_func_args_count (anal->sdb_types, typed_name, &argc), "typed apply count succeeds");
	mu_assert_eq (argc, 2, "typed apply param count");
	mu_assert_null (sdb_const_get (anal->sdb_types, f->name, 0), "apply must not create duplicate import-scoped signature");

	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "typed signature read");
	mu_assert_streq (signature->ret_type, "int", "typed apply return type");
	mu_assert_streq (signature->callconv, "amd64", "typed apply callconv");
	mu_assert_eq ((int)r_list_length (signature->params), 2, "typed apply context param count");
	RAnalFunctionParam *arg0 = r_list_get_n (signature->params, 0);
	RAnalFunctionParam *arg1 = r_list_get_n (signature->params, 1);
	mu_assert_notnull (arg0, "first typed param");
	mu_assert_notnull (arg1, "second typed param");
	mu_assert_streq (arg0->name, "format", "first typed param name");
	mu_assert_streq (arg0->type, "const char *", "first typed param type");
	mu_assert_streq (arg1->name, "value", "second typed param name");
	mu_assert_streq (arg1->type, "int *", "second typed param type");
	mu_assert_streq (signature->signature, "int sym.imp.__isoc99_scanf (const char *format, int *value);",
		"declaration must carry the function's own name, not the type db key");
	r_anal_function_signature_free (signature);
	mu_assert_streq (f->callconv, "amd64", "typed apply must sync live callconv");

	input.ret_type = "void";
	input.callconv = "cdecl";
	input.params = NULL;
	input.noreturn = true;
	ok = r_anal_function_set_signature (anal, f, &input);
	mu_assert_true (ok, "typed signature overwrite must succeed");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "typed overwrite signature read");
	mu_assert_streq (signature->ret_type, "void", "typed overwrite return type");
	mu_assert_streq (signature->callconv, "cdecl", "typed overwrite callconv");
	mu_assert_true (f->attrs & R_ANAL_FCN_ATTR_NORETURN, "typed overwrite noreturn");
	mu_assert_eq ((int)r_list_length (signature->params), 0, "typed overwrite clears params");
	r_anal_function_signature_free (signature);

	mu_assert_true (r_type_func_args_count (anal->sdb_types, typed_name, &argc), "typed overwrite count succeeds");
	mu_assert_eq (argc, 0, "typed overwrite argc");
	signature = r_anal_function_get_signature (alias);
	mu_assert_notnull (signature, "alias signature must refresh after overwrite");
	mu_assert_streq (signature->ret_type, "void", "alias return type must refresh after overwrite");
	mu_assert_streq (signature->callconv, "cdecl", "alias callconv must refresh after overwrite");
	mu_assert_eq ((int)r_list_length (signature->params), 0, "alias params must refresh after overwrite");
	r_anal_function_signature_free (signature);
	r_anal_function_set_attr (alias, R_ANAL_FCN_ATTR_NORETURN, true);
	input.noreturn = false;
	mu_assert_true (r_anal_function_set_signature (anal, f, &input), "clear a previous noreturn signature");
	mu_assert_false (f->attrs & R_ANAL_FCN_ATTR_NORETURN, "returning signature clears the live attribute");
	signature = r_anal_function_get_signature (alias);
	mu_assert_notnull (signature, "read the returning signature");
	mu_assert_false (signature->noreturn, "explicit false overrides the previous noreturn attribute");
	r_anal_function_signature_free (signature);
	mu_assert_false (r_anal_noreturn_at (anal, alias->addr), "explicit false overrides an alias's stale attribute");
	mu_assert_true (r_anal_noreturn_add (anal, NULL, f->addr), "mark the function noreturn by address");
	mu_assert_true (r_anal_noreturn_add (anal, f->name, f->addr), "repeat the address mark without changing the prototype");
	mu_assert_true (r_anal_noreturn_at (anal, f->addr), "address mark overrides an explicit false prototype");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "read the address-marked signature");
	mu_assert_true (signature->noreturn, "address override takes precedence over an explicit false prototype");
	r_anal_function_signature_free (signature);
	signature = r_anal_function_get_signature (alias);
	mu_assert_notnull (signature, "read the unmarked alias signature");
	mu_assert_false (signature->noreturn, "address override does not affect an alias sharing the prototype");
	r_anal_function_signature_free (signature);
	mu_assert_true (r_anal_noreturn_drop (anal, "0x3000"), "drop the address mark");
	mu_assert_false (f->attrs & R_ANAL_FCN_ATTR_NORETURN, "drop clears the address mark even without basic blocks");
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "read the signature after dropping the address override");
	mu_assert_false (signature->noreturn, "dropping the address override restores the explicit false prototype");
	r_anal_function_signature_free (signature);
	r_anal_noreturn_drop (anal, typed_name);
	mu_assert_false (r_anal_noreturn_at (anal, alias->addr), "dropping the name must not revive the alias's stale noreturn attribute");
	free (typed_name);

	r_anal_free (anal);
	mu_end;
}

static bool test_r_anal_noreturn_at_import_flag(void) {
	RCore *core = r_core_new ();
	RAnal *anal = core->anal;
	mu_assert_true (r_anal_import_c_decls (anal, "void fatal_error(void);", NULL), "declare the import");
	mu_assert_true (r_anal_noreturn_add (anal, "fatal_error", UT64_MAX), "mark the prototype by name");
	RFlagItem *flag = r_flag_set_inspace (core->flags, R_FLAGS_FS_IMPORTS, "vendor.fatal_error", 0x3000, 0);
	mu_assert_notnull (flag, "set an import flag");
	mu_assert_true (r_anal_noreturn_at (anal, 0x3000), "resolve a flag before a function exists");
	mu_assert_notnull (r_flag_item_set_realname (core->flags, flag, "fatal_error(void)"), "set the import display name");
	RAnalFunction *stub = r_anal_create_function (anal, "stub", 0x3000, 0, NULL);
	mu_assert_notnull (stub, "create a differently named function");
	mu_assert_true (r_anal_noreturn_at (anal, 0x3000), "the function flag must not hide the import");
	RAnalFunctionSignature *signature = r_anal_function_get_signature (stub);
	mu_assert_notnull (signature, "read the import signature");
	mu_assert_true (signature->noreturn, "the display name preserves the import prototype");
	r_anal_function_signature_free (signature);
	RAnalFunction *alias = r_anal_create_function (anal, "sym.fatal_error", 0x3100, 0, NULL);
	mu_assert_notnull (alias, "create a second function sharing the prototype");
	mu_assert_true (r_anal_noreturn_at (anal, alias->addr), "the alias shares the import prototype");
	mu_assert_false (r_anal_noreturn_at_addr (anal, 0x3000), "name lookup must not create an address mark");
	mu_assert_true (r_anal_noreturn_drop (anal, "vendor.fatal_error"), "drop the decorated import name");
	mu_assert_false (r_anal_noreturn_at (anal, 0x3000), "the dropped prototype no longer marks the stub");

	mu_assert_true (r_anal_noreturn_add (anal, NULL, alias->addr), "mark the alias independently");
	RAnalFunctionSignature input = { .ret_type = "void", .noreturn = true };
	const char *drops[] = { "fatal_error", "*" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (drops); i++) {
		mu_assert_true (r_anal_function_set_signature (anal, stub, &input), "apply the noreturn prototype");
		mu_assert_true (stub->attrs & R_ANAL_FCN_ATTR_NORETURN, "typed apply sets the live attribute");
		mu_assert_true (r_anal_noreturn_drop (anal, drops[i]), "drop the noreturn prototype");
		mu_assert_false (stub->attrs & R_ANAL_FCN_ATTR_NORETURN, "drop clears the stub attribute");
		mu_assert_false (r_anal_noreturn_at (anal, stub->addr), "the stub now returns");
		signature = r_anal_function_get_signature (stub);
		mu_assert_notnull (signature, "read the stub signature after dropping the mark");
		mu_assert_false (signature->noreturn, "the signature no longer reports noreturn");
		r_anal_function_signature_free (signature);
		mu_assert_eq (r_anal_noreturn_at_addr (anal, alias->addr), i == 0, "only the wildcard clears the address mark");
		mu_assert_eq ((alias->attrs & R_ANAL_FCN_ATTR_NORETURN) != 0, i == 0, "the alias keeps its address attribute until wildcard drop");
	}
	r_core_free (core);
	mu_end;
}

bool test_r_anal_function_get_signature_string_resolves_import_flag_prototype(void) {
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "Couldn't create new RCore");
	RAnal *anal = core->anal;
	bool ok = r_anal_import_c_decls (anal, "int scanf (const char *fmt);", NULL);
	mu_assert_true (ok, "seed canonical scanf signature");

	RAnalFunction *f = r_anal_create_function (anal, "fcn.00003000", 0x3000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for import flag test");
	mu_assert_notnull (
		r_flag_set_inspace (core->flags, R_FLAGS_FS_IMPORTS, "sym.imp.__isoc99_scanf", f->addr, 0),
		"Couldn't create import flag for function"
	);

	char *sig = r_anal_function_get_signature_string (f);
	mu_assert_notnull (sig, "import flag signature");
	// the prototype is resolved through the import flag, but the declaration
	// names the function so that an unedited afs! cannot rename it
	mu_assert_streq (sig, "int fcn.00003000 (const char *fmt);", "import flag must resolve canonical prototype");
	free (sig);
	r_core_free (core);
	mu_end;
}

bool test_r_anal_function_get_signature_uses_basename_for_dbg_prefixed_function(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	bool ok = r_anal_import_c_decls (anal, "char * alloc_and_copy (char *src, size_t len);", NULL);
	mu_assert_true (ok, "seed canonical alloc_and_copy signature");

	RAnalFunction *f = r_anal_create_function (anal, "dbg.alloc_and_copy", 0x3100, 0, NULL);
	mu_assert_notnull (f, "Couldn't create dbg-prefixed function");

	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "dbg-prefixed function must resolve canonical basename signature");
	mu_assert_streq (signature->ret_type, "char *", "dbg-prefixed return type");
	mu_assert_eq ((int)r_list_length (signature->params), 2, "dbg-prefixed param count");
	RAnalFunctionParam *arg0 = r_list_get_n (signature->params, 0);
	RAnalFunctionParam *arg1 = r_list_get_n (signature->params, 1);
	mu_assert_notnull (arg0, "first dbg-prefixed param");
	mu_assert_notnull (arg1, "second dbg-prefixed param");
	mu_assert_streq (arg0->name, "src", "first dbg-prefixed param name");
	mu_assert_streq (arg0->type, "char *", "first dbg-prefixed param type");
	mu_assert_streq (arg1->name, "len", "second dbg-prefixed param name");
	mu_assert_streq (arg1->type, "size_t", "second dbg-prefixed param type");
	r_anal_function_signature_free (signature);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_string_falls_back_to_vars(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	RAnalFunction *f = r_anal_create_function (anal, "foo", 0x4000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for var fallback test");
	mu_assert_notnull (
		r_anal_function_set_var (f, 8, R_ANAL_VAR_KIND_BPV, "int32_t", 4, true, "arg_ch"),
		"Couldn't add second arg var");
	mu_assert_notnull (
		r_anal_function_set_var (f, 4, R_ANAL_VAR_KIND_BPV, "int32_t", 4, true, "arg_8h"),
		"Couldn't add first arg var");

	char *sig = r_anal_function_get_signature_string (f);
	mu_assert_notnull (sig, "var fallback signature");
	mu_assert_streq (sig, "void foo (int32_t arg_8h, int32_t arg_ch);", "signature must fall back to sorted arg vars");
	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "var fallback signature read");
	mu_assert_eq ((int)r_list_length (signature->params), 2, "var fallback param count");
	r_anal_function_signature_free (signature);
	free (sig);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_string_hides_variadic_placeholder(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	RAnalFunction *f = r_anal_create_function (anal, "foo.bar", 0x5000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for variadic signature test");

	bool ok = r_anal_str_to_fcn (anal, f, "char foo.bar (int a, ...);");
	mu_assert_true (ok, "variadic signature must parse");

	char *sig = r_anal_function_get_signature_string (f);
	mu_assert_notnull (sig, "variadic signature string");
	mu_assert_streq (sig, "char foo.bar (int a, ...);", "variadic placeholder name must stay hidden");
	free (sig);
	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_falls_back_to_valid_callconv(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	r_anal_cc_reset (anal);
	mu_assert_true (r_anal_cc_set (anal, "void amd64 (rdi, rsi, rdx, rcx, r8, r9, stack)"),
		"must seed amd64 calling convention");
	r_anal_set_cc_default (anal, "amd64");

	RAnalFunction *f = r_anal_create_function (anal, "sigcc", 0x6000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for callconv fallback test");
	bool ok = r_anal_str_to_fcn (anal, f, "void sigcc (size_t sz);");
	mu_assert_true (ok, "signature must parse");

	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "typed signature must be readable");
	mu_assert_streq (signature->callconv, "amd64", "invalid persisted cc must fall back to a valid live cc");
	r_anal_function_signature_free (signature);
	r_anal_free (anal);
	mu_end;
}

static const char *test_bin_get_cc(RBin *bin, ut64 vaddr) {
	return vaddr == 0x2000? "amd64": NULL;
}

bool test_r_anal_function_callconv_resolves_when_assigned(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	mu_assert_true (r_anal_cc_set (anal, "void amd64 (rdi, rsi, rdx, rcx, r8, r9, stack)"),
		"must seed amd64 calling convention");
	mu_assert_true (r_anal_cc_set (anal, "void reg (rdi)"), "must seed the reg fallback");
	r_anal_set_cc_default (anal, "dyncc");
	anal->binb.get_cc = test_bin_get_cc;

	RAnalFunction *known = r_anal_create_function (anal, "known", 0x2000, 0, NULL);
	mu_assert_notnull (known, "Couldn't create function with a per-function convention");
	mu_assert_streq (r_anal_function_cc (known), "amd64",
		"a dyncc default resolves when the function is created");
	mu_assert_streq (r_anal_function_cc (known), "amd64", "reading the convention again returns the same");

	RAnalFunction *unknown = r_anal_create_function (anal, "unknown", 0x3000, 0, NULL);
	mu_assert_notnull (unknown, "Couldn't create function without a per-function convention");
	mu_assert_streq (r_anal_function_cc (unknown), "reg", "no per-function convention falls back to reg");

	mu_assert_true (r_anal_function_set_callconv (anal, unknown, "amd64"), "an explicit convention is accepted");
	mu_assert_streq (r_anal_function_cc (unknown), "amd64", "an explicit convention is kept");
	mu_assert_true (r_anal_function_set_callconv (anal, known, "dyncc"), "reassigning dyncc is accepted");
	mu_assert_streq (r_anal_function_cc (known), "amd64", "reassigning dyncc resolves it again");

	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_reports_origin_and_only_reads(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	bool ok = r_anal_import_c_decls (anal,
		"int by_name (int a);"
		"char by_link (char c);", NULL);
	mu_assert_true (ok, "seed name and link prototypes");

	RAnalFunction *f = r_anal_create_function (anal, "by_name", 0x2800, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for origin test");
	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "name-based signature must be readable");
	mu_assert_eq (signature->origin, R_ANAL_FUNCTION_SIGNATURE_ORIGIN_NAME, "a prototype found by name");
	r_anal_function_signature_free (signature);

	mu_assert_true (r_type_set_link (anal->sdb_types, "by_link", f->addr), "link a prototype to the address");
	ut32 attrs = f->attrs;
	const char *callconv = f->callconv;
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "address-linked signature must be readable");
	mu_assert_eq (signature->origin, R_ANAL_FUNCTION_SIGNATURE_ORIGIN_ADDRESS, "a prototype linked to the address");
	mu_assert_streq (signature->ret_type, "char", "the linked prototype wins");
	r_anal_function_signature_free (signature);
	signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "the signature reads again");
	r_anal_function_signature_free (signature);
	mu_assert_eq (f->attrs, attrs, "reading a signature leaves function attributes alone");
	mu_assert_ptreq (f->callconv, callconv, "reading a signature leaves the convention alone");

	RAnalFunction *vars = r_anal_create_function (anal, "from_vars", 0x4000, 0, NULL);
	mu_assert_notnull (vars, "Couldn't create function for variable origin");
	mu_assert_notnull (
		r_anal_function_set_var (vars, 8, R_ANAL_VAR_KIND_BPV, "int32_t", 4, true, "arg_8h"),
		"Couldn't add arg var");
	signature = r_anal_function_get_signature (vars);
	mu_assert_notnull (signature, "variable-built signature must be readable");
	mu_assert_eq (signature->origin, R_ANAL_FUNCTION_SIGNATURE_ORIGIN_VARIABLES, "no prototype; built from variables");
	r_anal_function_signature_free (signature);

	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_get_signature_origin_of_a_zero_argument_prototype(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	// the struct tag takes the shared kind key; the prototype is still there
	bool ok = r_anal_import_c_decls (anal,
		"int foo (void);"
		"struct foo { int x; };", NULL);
	mu_assert_true (ok, "seed a prototype whose name a struct also uses");

	RAnalFunction *f = r_anal_create_function (anal, "foo", 0x5000, 0, NULL);
	mu_assert_notnull (f, "Couldn't create function for the zero-argument test");
	RAnalFunctionSignature *signature = r_anal_function_get_signature (f);
	mu_assert_notnull (signature, "zero-argument signature must be readable");
	mu_assert_eq (signature->origin, R_ANAL_FUNCTION_SIGNATURE_ORIGIN_NAME,
		"no arguments does not mean no prototype");
	mu_assert_streq (signature->ret_type, "int", "the prototype's return type is read");
	r_anal_function_signature_free (signature);

	r_anal_free (anal);
	mu_end;
}

bool test_r_anal_function_callconv_store_keeps_an_undefined_name(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	RAnalFunction *fcn = r_anal_create_function (anal, "restored", 0x6000, 0, NULL);
	mu_assert_notnull (fcn, "Couldn't create function for the store test");

	// a project restores a name whose definition it did not save
	mu_assert_true (r_anal_function_store_callconv (anal, fcn, "savedcc"),
		"storing a convention the target does not define succeeds");
	mu_assert_streq (r_anal_function_cc (fcn), "savedcc", "the stored name is kept");
	mu_assert_false (r_anal_function_set_callconv (anal, fcn, "savedcc"),
		"the validating setter still refuses an undefined convention");
	mu_assert_streq (r_anal_function_cc (fcn), "savedcc", "a refused assignment changes nothing");
	mu_assert_true (r_anal_function_store_callconv (anal, fcn, NULL), "an empty name clears the convention");
	mu_assert_null (r_anal_function_cc (fcn), "the convention is cleared");

	r_anal_free (anal);
	mu_end;
}

typedef struct {
	size_t count;
	ut64 owner_addr;
	ut64 switch_addr;
} SwitchOwnershipProbe;

static bool switch_ownership_probe(RAnalFunction *fcn, RAnalBlock *block,
		RAnalSwitchOp *switch_op, void *user) {
	(void)fcn;
	SwitchOwnershipProbe *probe = user;
	probe->count++;
	probe->owner_addr = block->addr;
	probe->switch_addr = switch_op->jump_addr;
	return true;
}

// the walk reaches the indirect jump twice; the second arrival must not publish the switch on the start block
bool test_switch_owner(void) {
	const ut64 addr = 0x1000;
	const char *hex =
		"554889e54883fe040f82990000004889f148c1e9024883f901750431c0eb644883e1fe31c066662e0f1f8400000000004469"
		"0407512d9ecc41c1c00f4569c09335871b4131d041c1c00d438d148081c2646b54e64469440704512d9ecc41c1c00f4569c0"
		"9335871b4131d041c1c00d438d148081c2646b54e64883c0084883c1fe75ad40f6c604741e690407512d9eccc1c00f69c093"
		"35871b31d0c1c00d8d148081c2646b54e64889f04883e0fc4189f04183e00331c94c8d0d5e0000004f6304814d01c841ffe0"
		"0fb64c0702c1e110440fb644070141c1e0084409c10fb6040731c869c0512d9eccc1c00f69c09335871b31c231d689f0c1e8"
		"1031f069c06bcaeb8589c1c1e90d31c169c935aeb2c289c8c1e81031c85dc30f1f00d8ffffffc1ffffffb4ffffffacffffff";
	size_t bytes_size = 0;
	ut8 *bytes = r_hex_str2bin_dup (hex, &bytes_size);
	mu_assert_notnull (bytes, "decode overlapping-switch fixture");
	mu_assert_eq (bytes_size, 300, "fixture contains function and jump table");
	RCore *core = r_core_new ();
	mu_assert_notnull (core, "create overlapping-switch analysis core");
	core->io->va = true;
	mu_assert_notnull (r_io_open_at (core->io, "malloc://300",
		R_PERM_RWX, 0, addr), "open overlapping-switch analysis map");
	mu_assert_true (r_io_write_at (core->io, addr, bytes, bytes_size),
		"write overlapping-switch fixture");
	free (bytes);
	r_config_set (core->config, "asm.arch", "x86");
	r_config_set_i (core->config, "asm.bits", 64);
	r_config_set_b (core->config, "anal.jmptbl", true);
	r_config_set_b (core->config, "anal.esil", false);
	(void)r_core_anal_fcn (core, addr, UT64_MAX, R_ANAL_REF_TYPE_NULL, 256);
	RAnalFunction *fcn = r_anal_get_function_at (core->anal, addr);
	mu_assert_notnull (fcn, "analysis creates overlapping-switch function");
	SwitchOwnershipProbe ownership = {0};
	mu_assert_true (r_anal_function_switches_foreach (
		fcn, switch_ownership_probe, &ownership), "enumerate switch owners");
	mu_assert_eq (ownership.count, 1, "one block owns the discovered switch");
	mu_assert_eq (ownership.owner_addr, addr + 167,
		"the indirect-jump block owns the discovered switch");
	mu_assert_eq (ownership.switch_addr, addr + 197,
		"switch ownership names the indirect jump");
	r_core_free (core);
	mu_end;
}

bool test_r_anal_function_switches_foreach(void) {
	RAnal *anal = r_anal_new ();
	mu_assert_notnull (anal, "Couldn't create new RAnal");
	RAnalFunction *fcn = r_anal_create_function (anal, "switchy", 0x1000, R_ANAL_FCN_TYPE_FCN, NULL);
	mu_assert_notnull (fcn, "Couldn't create function for switch iteration test");
	RAnalBlock *switch_bb = r_anal_create_block (anal, 0x1000, 0x10);
	RAnalBlock *fallthrough_bb = r_anal_create_block (anal, 0x1010, 0x10);
	mu_assert_notnull (switch_bb, "Couldn't create switch block");
	mu_assert_notnull (fallthrough_bb, "Couldn't create fallthrough block");
	r_anal_function_add_block (fcn, switch_bb);
	r_anal_function_add_block (fcn, fallthrough_bb);
	r_anal_block_add_switch_case (switch_bb, 0x1008, 0, 0x1020);
	r_anal_block_add_switch_case (switch_bb, 0x1008, 1, 0x1030);
	switch_bb->switch_op->def_val = 0x1040;
	switch_bb->switch_op->amount = 2;
	SwitchForeachCtx ctx = {0};
	mu_assert_true (r_anal_function_switches_foreach (fcn, count_switches_cb, &ctx), "switch iteration must succeed");
	mu_assert_eq (ctx.count, 1, "switch iteration count");
	mu_assert_eq (ctx.block_addr, 0x1000, "switch iteration block addr");
	mu_assert_eq (ctx.switch_addr, 0x1008, "switch iteration switch addr");
	mu_assert_eq (ctx.default_addr, 0x1040, "switch iteration default addr");
	mu_assert_eq (ctx.first_case_addr, 0x1020, "switch iteration first case addr");
	mu_assert_eq (ctx.first_case_value, 0, "switch iteration first case value");
	r_unref (switch_bb);
	r_unref (fallthrough_bb);
	r_anal_free (anal);
	mu_end;
}

static bool test_r_anal_function_attrs_string(void) {
	const ut32 nt = R_ANAL_FCN_ATTR_NORETURN | R_ANAL_FCN_ATTR_THUNK;
	mu_assert_streq_free (r_anal_function_attrs_tostring (nt, false), "NT", "letters follow bit order");
	mu_assert_streq_free (r_anal_function_attrs_tostring (nt, true), "noreturn,thunk", "verbose names");
	mu_assert_streq_free (r_anal_function_attrs_tostring (0, false), "", "no attributes");
	ut32 attrs = 0;
	mu_assert_true (r_anal_function_attrs_fromstring ("TN", &attrs), "letters parse");
	mu_assert_eq (attrs, nt, "letters map to bits");
	mu_assert_true (r_anal_function_attrs_fromstring ("thunk, noreturn", &attrs), "names parse");
	mu_assert_eq (attrs, nt, "names map to bits");
	mu_assert_true (r_anal_function_attrs_fromstring ("inline L", &attrs), "names and letters mix");
	mu_assert_eq (attrs, R_ANAL_FCN_ATTR_INLINE | R_ANAL_FCN_ATTR_LIBRARY, "mixed input maps to bits");
	mu_assert_false (r_anal_function_attrs_fromstring ("thunk,bogus", &attrs), "unknown name fails");
	mu_assert_eq (attrs, R_ANAL_FCN_ATTR_THUNK, "known names still parse");
	mu_assert_false (r_anal_function_attrs_fromstring ("NZ", &attrs), "unknown letter fails");
	const ut32 rm = R_ANAL_FCN_ATTR_RECURSIVE | R_ANAL_FCN_ATTR_METHOD;
	mu_assert_true (r_anal_function_attrs_fromstring ("method,recursive", &attrs), "recursive and method names parse");
	mu_assert_eq (attrs, rm, "recursive and method map to bits");
	mu_assert_streq_free (r_anal_function_attrs_tostring (rm, false), "RM", "new letters follow bit order");
	mu_assert_streq_free (r_anal_function_attrs_tostring (rm, true), "recursive,method", "new verbose names");
	mu_end;
}

static bool test_r_anal_function_method_attr(void) {
	RAnal *anal = r_anal_new ();
	RAnalFunction *fcn = r_anal_create_function (anal, "method", 0x1000, R_ANAL_FCN_TYPE_FCN, NULL);
	const char *conventions[] = { "dyncc:rdi:rax!T0", "dyncc:rdi,rsi:rax!T1", "dyncc::rax!Tx20" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (conventions); i++) {
		mu_assert_true (r_anal_function_set_callconv (anal, fcn, conventions[i]), "set receiver convention");
		mu_assert_true (fcn->attrs & R_ANAL_FCN_ATTR_METHOD, "receiver role marks method regardless of position");
	}
	mu_assert_true (r_anal_function_set_callconv (anal, fcn, "dyncc:rdi:rax"), "set convention without receiver");
	mu_assert_false (fcn->attrs & R_ANAL_FCN_ATTR_METHOD, "removing receiver clears method");
	r_anal_cc_set (anal, "rax member (rdi);");
	r_anal_cc_set_self (anal, "member", "rdi");
	mu_assert_true (r_anal_function_set_callconv (anal, fcn, "member"), "set static receiver convention");
	mu_assert_true (fcn->attrs & R_ANAL_FCN_ATTR_METHOD, "static self role marks method");
	mu_assert_true (r_anal_function_store_callconv (anal, fcn, NULL), "clear convention");
	mu_assert_false (fcn->attrs & R_ANAL_FCN_ATTR_METHOD, "clearing convention clears method");
	r_anal_free (anal);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_r_anal_function_relocate);
	mu_run_test (test_r_anal_function_filtered_name_collision);
	mu_run_test (test_r_anal_function_rename);
	mu_run_test (test_r_anal_freeze_functions);
	mu_run_test (test_r_anal_function_nested_add);
	mu_run_test (test_r_anal_function_event_lifetime);
	mu_run_test (test_r_core_function_rename);
	mu_run_test (test_r_anal_function_labels);
	mu_run_test (test_r_anal_function_block_order);
	mu_run_test (test_r_anal_str_to_fcn_returns_status);
	mu_run_test (test_r_core_anal_fcn_prefers_exact_start_match);
	mu_run_test (test_r_core_anal_fcn_variadic_marker_requires_unclobbered_al);
	mu_run_test (test_r_anal_function_get_signature);
	mu_run_test (test_r_anal_function_get_signature_prefers_exact_type_link);
	mu_run_test (test_r_anal_function_set_signature_uses_canonical_type_name);
	mu_run_test (test_r_anal_noreturn_at_import_flag);
	mu_run_test (test_r_anal_function_get_signature_string_resolves_import_flag_prototype);
	mu_run_test (test_r_anal_function_get_signature_uses_basename_for_dbg_prefixed_function);
	mu_run_test (test_r_anal_function_get_signature_string_falls_back_to_vars);
	mu_run_test (test_r_anal_function_get_signature_string_hides_variadic_placeholder);
	mu_run_test (test_r_anal_function_get_signature_falls_back_to_valid_callconv);
	mu_run_test (test_r_anal_function_callconv_resolves_when_assigned);
	mu_run_test (test_r_anal_function_get_signature_reports_origin_and_only_reads);
	mu_run_test (test_r_anal_function_get_signature_origin_of_a_zero_argument_prototype);
	mu_run_test (test_r_anal_function_callconv_store_keeps_an_undefined_name);
	mu_run_test (test_r_anal_function_switches_foreach);
	mu_run_test (test_switch_owner);
	mu_run_test (test_r_anal_function_attrs_string);
	mu_run_test (test_r_anal_function_method_attr);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
