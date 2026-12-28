#include <r_core.h>
#include "minunit.h"

static RCore *rtti_test_core_open(bool msvc) {
	RCore *core = r_core_new ();
	if (!r_core_file_open (core, "malloc://4096", R_PERM_RWX, 0)
		|| !r_core_bin_load (core, "malloc://4096", 0)) {
		r_core_free (core);
		return NULL;
	}
	r_config_set (core->config, "asm.arch", "x86");
	r_config_set_i (core->config, "asm.bits", 32);
	r_config_set_b (core->config, "cfg.bigendian", false);
	r_config_set (core->config, "anal.cxxabi", msvc? "msvc": "itanium");
	RVecRBinSection *sections = r_bin_get_sections_vec (core->bin);
	RVecRBinSection_clear (sections);
	const char *names[] = { ".text", ".rdata", ".data" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		RBinSection *section = RVecRBinSection_emplace_back (sections);
		section->name = strdup (names[i]);
		section->vaddr = section->paddr = 0x100 * (i + 1);
		section->vsize = section->size = 0x100;
		section->perm = i? R_PERM_R: R_PERM_RX;
		section->is_data = i != 0;
	}
	return core;
}

static RCore *rtti_test_core_new(bool msvc) {
	RCore *core = rtti_test_core_open (msvc);
	if (!core) {
		return NULL;
	}
	ut8 data[0x400] = {0};
	size_t i;
	ut32 invalid_rtti = msvc? UT32_MAX: 0x380;
	for (i = 0; i < 5; i++) {
		ut32 vtable = 0x208 + i * 0x10;
		r_write_le32 (data + vtable - 4, i % 2? 0x300: invalid_rtti);
		r_write_le32 (data + vtable, 0x180);
		data[0x100 + i * 5] = 0xb8;
		r_write_le32 (data + 0x101 + i * 5, vtable);
		r_anal_xrefs_set (core->anal, 0x100 + i * 5, vtable, R_ANAL_REF_TYPE_DATA);
	}
	if (msvc) {
		r_write_le32 (data + 0x30c, 0x340);
		r_write_le32 (data + 0x310, 0x360);
		memcpy (data + 0x348, ".?AVA@@", sizeof (".?AVA@@"));
	} else {
		r_write_le32 (data + 0x304, 0x340);
		memcpy (data + 0x340, "1A", sizeof ("1A"));
	}
	if (!r_io_write_at (core->io, 0, data, sizeof (data))) {
		r_core_free (core);
		return NULL;
	}
	r_cons_reset (core->cons);
	r_cons_print (core->cons, "existing output");
	return core;
}

static bool test_rtti_returns_output(void) {
	int abi;
	for (abi = 0; abi < 2; abi++) {
		RCore *core = rtti_test_core_new (abi != 0);
		mu_assert_notnull (core, "create RTTI memory image");
		RCoreBind core_bind = core->anal->coreb;
		core->anal->coreb = (RCoreBind){0};
		core->anal->print = NULL;
		RVTableContext context;
		r_anal_vtable_begin (core->anal, &context);
		RList *vtables = r_anal_vtable_search (&context);
		mu_assert_eq (r_list_length (vtables), 5, "find valid and invalid RTTI candidates");
		r_list_free (vtables);
		char *text = r_anal_rtti_print_all (core->anal, 0);
		mu_assert_notnull (text, "return text");
		mu_assert_notnull (strstr (text, abi? "name: .?AVA@@": "Type Name: A"), "return valid RTTI text");
		char *single = r_anal_rtti_print_at_vtable (core->anal, 0x218, 0);
		mu_assert_notnull (single, "return single RTTI text without a core binding");
		mu_assert_true (*single && strstr (text, single), "single RTTI matches the full listing");
		free (single);
		mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "existing output", "text leaves console untouched");
		free (text);

		char *json = r_anal_rtti_print_all (core->anal, 'j');
		mu_assert_notnull (json, "return JSON");
		RJson *parsed = r_json_parsedup (json);
		mu_assert_notnull (parsed, "valid JSON with invalid RTTI before, between and after valid entries");
		mu_assert_eq (parsed->type, R_JSON_ARRAY, "JSON array");
		mu_assert_eq (parsed->children.count, 2, "both valid entries retained");
		mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "existing output", "JSON leaves console untouched");
		r_json_free (parsed);
		free (json);
		json = r_anal_rtti_print_at_vtable (core->anal, 0x218, 'j');
		parsed = r_json_parsedup (json);
		mu_assert_notnull (parsed, "return single RTTI JSON without a core binding");
		mu_assert_eq (parsed->children.count, 1, "single RTTI array");
		r_json_free (parsed);
		free (json);
		mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "existing output", "single RTTI leaves console untouched");
		core->anal->coreb = core_bind;
		core->anal->print = core->print;
		r_cons_reset (core->cons);
		r_core_free (core);
	}
	mu_end;
}

static bool test_rtti_empty_output(void) {
	int abi;
	for (abi = 0; abi < 2; abi++) {
		RCore *core = rtti_test_core_new (abi != 0);
		mu_assert_notnull (core, "create RTTI memory image");
		ut8 invalid_rtti[4];
		r_write_le32 (invalid_rtti, abi? UT32_MAX: 0x380);
		r_io_write_at (core->io, 0x214, invalid_rtti, sizeof (invalid_rtti));
		r_io_write_at (core->io, 0x234, invalid_rtti, sizeof (invalid_rtti));
		char *json = r_anal_rtti_print_all (core->anal, 'j');
		mu_assert_streq (json, "[]\n", "empty JSON array when every RTTI is invalid");
		free (json);
		RVecRBinSection_clear (r_bin_get_sections_vec (core->bin));
		char *text = r_anal_rtti_print_all (core->anal, 0);
		mu_assert_streq (text, "", "empty text without vtables");
		free (text);
		json = r_anal_rtti_print_all (core->anal, 'j');
		mu_assert_streq (json, "[]\n", "empty JSON array without vtables");
		free (json);
		mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "existing output", "empty output leaves console untouched");
		r_cons_reset (core->cons);
		r_core_free (core);
	}
	mu_end;
}

static bool rtti_test_is_breaked(RCons *cons) {
	return cons->context->breaked;
}

static bool test_rtti_interrupted(void) {
	RCore *core = rtti_test_core_new (false);
	mu_assert_notnull (core, "create RTTI memory image");
	// Console break polling is disabled with --with-checks-level=0.
	core->print->consb.is_breaked = rtti_test_is_breaked;
	r_cons_context_break (core->cons->context);
	char *json = r_anal_rtti_print_all (core->anal, 'j');
	mu_assert_streq (json, "[]\n", "interrupted search returns a complete JSON array");
	mu_assert_streq (r_cons_get_buffer (core->cons, NULL), "existing output", "interrupted search leaves console untouched");
	free (json);
	r_cons_break_clear (core->cons);
	r_cons_reset (core->cons);
	r_core_free (core);
	mu_end;
}

static void rtti_put_td(ut8 *data, ut32 addr, const char *name) {
	memcpy (data + addr + 8, name, strlen (name) + 1);
}

static void rtti_put_bcd(ut8 *data, ut32 addr, ut32 td, st32 mdisp, st32 pdisp, st32 vdisp) {
	r_write_le32 (data + addr, td);
	r_write_le32 (data + addr + 8, (ut32)mdisp);
	r_write_le32 (data + addr + 12, (ut32)pdisp);
	r_write_le32 (data + addr + 16, (ut32)vdisp);
}

// a complete object locator with its class hierarchy and a base class array of three descriptors
static void rtti_put_class(ut8 *data, ut32 vtable, ut32 col, ut32 td, ut32 chd, ut32 bca, const ut32 bcds[3]) {
	r_write_le32 (data + vtable - 4, col);
	r_write_le32 (data + vtable, 0x180);
	r_write_le32 (data + col + 12, td);
	r_write_le32 (data + col + 16, chd);
	r_write_le32 (data + chd + 4, 3);
	r_write_le32 (data + chd + 8, 3);
	r_write_le32 (data + chd + 12, bca);
	size_t i;
	for (i = 0; i < 3; i++) {
		r_write_le32 (data + bca + i * 4, bcds[i]);
	}
}

static RAnalBaseClass *rtti_test_find_base(RVecAnalBaseClass *bases, const char *name) {
	RAnalBaseClass *base;
	R_VEC_FOREACH (bases, base) {
		if (!strcmp (base->class_name, name)) {
			return base;
		}
	}
	return NULL;
}

static bool test_rtti_msvc_virtual_bases(void) {
	int reuse;
	for (reuse = 0; reuse < 2; reuse++) {
		RCore *core = rtti_test_core_open (true);
		mu_assert_notnull (core, "create RTTI memory image");
		// struct D : A, virtual B {}; with its vbptr at 8, E reaches C at +0x10 and through a vbtable
		ut8 data[0x800] = {0};
		rtti_put_td (data, 0x400, ".?AUD@@");
		rtti_put_td (data, 0x420, ".?AUA@@");
		rtti_put_td (data, 0x440, ".?AUB@@");
		rtti_put_td (data, 0x460, ".?AUE@@");
		rtti_put_td (data, 0x480, ".?AUC@@");
		const ut32 d_bcds[3] = { 0x600, 0x618, 0x630 };
		rtti_put_class (data, 0x208, 0x500, 0x400, 0x540, 0x560, d_bcds);
		rtti_put_bcd (data, 0x600, 0x400, 0, -1, 0);
		rtti_put_bcd (data, 0x618, 0x420, 0, -1, 0);
		rtti_put_bcd (data, 0x630, 0x440, 0, 8, 4);
		// the vbtable path to C comes first, the fixed one at +0x10 has to win anyway
		const ut32 e_bcds[3] = { 0x648, 0x660, 0x678 };
		rtti_put_class (data, 0x218, 0x520, 0x460, 0x550, 0x570, e_bcds);
		rtti_put_bcd (data, 0x648, 0x460, 0, -1, 0);
		rtti_put_bcd (data, 0x660, 0x480, 0, 4, 8);
		rtti_put_bcd (data, 0x678, 0x480, 0x10, -1, 0);
		const ut32 vtables[2] = { 0x208, 0x218 };
		size_t i;
		for (i = 0; i < 2; i++) {
			const ut32 code = 0x100 + i * 5;
			data[code] = 0xb8;
			r_write_le32 (data + code + 1, vtables[i]);
			r_anal_xrefs_set (core->anal, code, vtables[i], R_ANAL_REF_TYPE_DATA);
		}
		mu_assert_true (r_io_write_at (core->io, 0, data, sizeof (data)), "write RTTI memory image");
		char *b_id = NULL;
		if (reuse) {
			// an older project knows D and its vtable, but holds B as a fixed base
			r_anal_class_create (core->anal, "B");
			r_anal_class_create (core->anal, "D");
			RAnalVTable vtable = { .addr = 0x208, .size = 4 };
			r_anal_class_vtable_set (core->anal, "D", &vtable);
			r_anal_class_vtable_fini (&vtable);
			RAnalBaseClass old = { .class_name = strdup ("B") };
			mu_assert_eq (r_anal_class_base_set (core->anal, "D", &old), R_ANAL_CLASS_ERR_SUCCESS, "add the fixed base of an older project");
			b_id = old.id;
			old.id = NULL;
			r_anal_class_base_fini (&old);
		}

		r_anal_rtti_recover_all (core->anal);

		mu_assert_false (r_anal_class_exists (core->anal, "D.1"), "reuse the class of the older project");
		RVecAnalBaseClass *bases = r_anal_class_base_get_all (core->anal, "D");
		mu_assert_notnull (bases, "bases of D");
		mu_assert_eq (RVecAnalBaseClass_length (bases), 2, "D has A and B");
		RAnalBaseClass *base = rtti_test_find_base (bases, "A");
		mu_assert_notnull (base, "A is a base of D");
		mu_assert_false (base->is_virtual, "A has a fixed offset");
		base = rtti_test_find_base (bases, "B");
		mu_assert_notnull (base, "B is a base of D");
		mu_assert_true (base->is_virtual, "B is a virtual base");
		mu_assert_eq (base->vbptr_offset, 8, "the vbptr offset is pdisp");
		mu_assert_eq (base->vbtable_offset, 4, "the vbtable offset is vdisp");
		mu_assert_eq (base->offset, 0, "the offset inside B is mdisp");
		if (reuse) {
			mu_assert_streq (base->id, b_id, "the base of the older project is updated in place");
		}
		RVecAnalBaseClass_free (bases);
		free (b_id);

		bases = r_anal_class_base_get_all (core->anal, "E");
		mu_assert_notnull (bases, "bases of E");
		mu_assert_eq (RVecAnalBaseClass_length (bases), 1, "C is added once");
		base = rtti_test_find_base (bases, "C");
		mu_assert_notnull (base, "C is a base of E");
		mu_assert_false (base->is_virtual, "the fixed path to C wins");
		mu_assert_eq (base->offset, 0x10, "C keeps its fixed offset");
		RVecAnalBaseClass_free (bases);
		r_core_free (core);
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_rtti_returns_output);
	mu_run_test (test_rtti_empty_output);
	mu_run_test (test_rtti_interrupted);
	mu_run_test (test_rtti_msvc_virtual_bases);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
