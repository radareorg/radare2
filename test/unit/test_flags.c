#include <r_flag.h>
#include "minunit.h"

bool test_r_flag_get_set(void) {
	RFlag *flags;
	RFlagItem *fi;

	flags = r_flag_new ();
	mu_assert_notnull (flags, "r_flag_new () failed");

	r_flag_set (flags, "foo", 1024, 50);
	fi = r_flag_get_in (flags, 1024);
	mu_assert_notnull (fi, "cannot find 'foo' flag at 1024");

	r_flag_set (flags, "foo", 300LL, 0);
	fi = r_flag_get_in (flags, 0);
	mu_assert_null (fi, "found a flag at 0 while there is none");
	fi = r_flag_get_in (flags, 300LL);
	mu_assert_notnull (fi, "cannot find 'foo' flag at 300LL");

	fi = r_flag_get (flags, "foo");
	mu_assert_notnull (fi, "cannot find 'foo' flag");

	flags->mask = 0xff;
	flags->base = 0x100;
	mu_assert_ptreq (r_flag_set_next (flags, "foo", 0x22c, 2), fi, "reuse masked address plus base");
	mu_assert_eq (fi->size, 2, "update size");
	RFlagItem *second = r_flag_set_next (flags, "foo", 0x20, 1);
	mu_assert_streq (second->name, "foo.0", "different address");
	RFlagItem *third = r_flag_set_next (flags, "foo", 0x30, 1);
	mu_assert_streq (third->name, "foo.1", "next suffix");
	r_flag_unset (flags, second);
	mu_assert_ptreq (r_flag_set_next (flags, "foo", 0x130, 3), third, "reuse after gap");
	mu_assert_eq (third->size, 3, "update suffixed flag");
	second = r_flag_set_next (flags, "foo", 0x40, 1);
	mu_assert_streq (second->name, "foo.0", "fill gap");
	mu_assert_true (r_flag_rename (flags, second, "foo.00"), "free suffix by renaming");
	mu_assert_streq (r_flag_set_next (flags, "foo", 0x40, 1)->name, "foo.0", "ignore leading zero");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_by_spaces(void) {
	RFlag *flags;
	RFlagItem *fi;

	flags = r_flag_new ();
	r_flag_space_set (flags, "sp1");
	r_flag_set (flags, "foo1", 1024, 50);
	r_flag_set (flags, "foo2", 1024, 0);
	r_flag_space_set (flags, "sp2");
	r_flag_set (flags, "foo3", 1024, 50);
	r_flag_set (flags, "foo4", 1024, 0);
	r_flag_space_set (flags, "sp3");
	r_flag_set (flags, "foo5", 1024, 50);
	r_flag_set (flags, "foo6", 1024, 0);
	r_flag_space_set (flags, "sp4");
	r_flag_set (flags, "foo7", 1024, 50);

	fi = r_flag_get_by_spaces (flags, false, 1024, "sp2", "sp4", NULL);
	mu_assert_notnull (fi, "should be retrieved");
	mu_assert_streq (fi->name, "foo3", "first defined in sp2 should be get");

	fi = r_flag_get_by_spaces (flags, false, 1024, NULL);
	mu_assert_notnull (fi, "something should be retrieved");
	mu_assert_streq (fi->name, "foo1", "a random one should be get (the first)");

	fi = r_flag_get_by_spaces (flags, false, 1024, "sp5", "sp8", "sp1", "sp3", "sp10", NULL);
	mu_assert_notnull (fi, "something should be retrieved");
	mu_assert_streq (fi->name, "foo1", "first defined in sp1 should be get");

	// asking for spaces that hold no flag at this address must not fall
	// back to whatever else is flagged there
	fi = r_flag_get_by_spaces (flags, false, 1024, "sp5", "sp8", NULL);
	mu_assert_null (fi, "no flag in the requested spaces");

	r_flag_space_set (flags, "sp1");
	r_flag_set (flags, "bar1", 2048, 0);
	fi = r_flag_get_by_spaces (flags, false, 2048, "sp2", NULL);
	mu_assert_null (fi, "a lone flag in another space must not be returned");
	fi = r_flag_get_by_spaces (flags, false, 2048, "sp1", NULL);
	mu_assert_notnull (fi, "lone flag in the requested space should be retrieved");
	mu_assert_streq (fi->name, "bar1", "lone flag in sp1 should be get");
	fi = r_flag_get_by_spaces (flags, false, 2048, NULL);
	mu_assert_notnull (fi, "any flag is fine when no space is requested");
	mu_assert_streq (fi->name, "bar1", "lone flag should be get without spaces");

	// a flag without space only wins when explicitly asked for
	r_flag_space_set (flags, NULL);
	r_flag_set (flags, "nospace", 4096, 0);
	r_flag_space_set (flags, "sp1");
	r_flag_set (flags, "insp1", 4096, 0);
	fi = r_flag_get_by_spaces (flags, false, 4096, "sp1", NULL);
	mu_assert_notnull (fi, "flag in sp1 should be retrieved");
	mu_assert_streq (fi->name, "insp1", "sp1 wins over a flag without space");
	fi = r_flag_get_by_spaces (flags, true, 4096, "sp1", NULL);
	mu_assert_notnull (fi, "flag without space should be retrieved");
	mu_assert_streq (fi->name, "nospace", "prionospace prefers the flag without space");
	fi = r_flag_get_by_spaces (flags, false, 4096, "sp2", NULL);
	mu_assert_null (fi, "neither flag lives in sp2");
	fi = r_flag_get_by_spaces (flags, true, 4096, "nosuchspace", NULL);
	mu_assert_notnull (fi, "flag without space should be retrieved");
	mu_assert_streq (fi->name, "nospace", "prionospace works even for unknown spaces");

	// same again with the flag without space defined after the other one
	r_flag_set (flags, "insp1b", 8192, 0);
	r_flag_space_set (flags, NULL);
	r_flag_set (flags, "nospaceb", 8192, 0);
	fi = r_flag_get_by_spaces (flags, true, 8192, "nosuchspace", NULL);
	mu_assert_notnull (fi, "flag without space should be retrieved");
	mu_assert_streq (fi->name, "nospaceb", "prionospace keeps looking past unknown spaces");
	fi = r_flag_get_by_spaces (flags, true, 8192, "sp1", NULL);
	mu_assert_notnull (fi, "flag without space should be retrieved");
	mu_assert_streq (fi->name, "nospaceb", "prionospace wins over a flag in sp1 defined earlier");
	fi = r_flag_get_by_spaces (flags, false, 8192, "sp1", NULL);
	mu_assert_notnull (fi, "flag in sp1 should be retrieved");
	mu_assert_streq (fi->name, "insp1b", "sp1 flag is found without prionospace");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_get_at(void) {
	RFlag *flag = r_flag_new ();

	r_flag_space_set (flag, "sp1");
	RFlagItem *foo = r_flag_set (flag, "foo", 1024, 0);

	RFlagItem *fi;
	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_ptreq (fi, foo, "flag at exact");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "no flag at -1");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "no flag at +1");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_ptreq (fi, foo, "flag at exact");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "no flag at -1");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_ptreq (fi, foo, "flag at +1");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_ptreq (fi, foo, "flag at +more");

	r_flag_space_set (flag, "sp2");

	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "space mask");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_null (fi, "space mask");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_null (fi, "space mask");

	RFlagItem *oof = r_flag_set (flag, "oof", 1234, 0);

	fi = r_flag_get_at (flag, 1234, false);
	mu_assert_ptreq (fi, oof, "other space");

	r_flag_space_set (flag, "sp1");

	fi = r_flag_get_at (flag, 1024, false);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1023, false);
	mu_assert_null (fi, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1025, false);
	mu_assert_null (fi, "non-interference of spaces");

	fi = r_flag_get_at (flag, 1024, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1023, true);
	mu_assert_null (fi, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1025, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 1234, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");
	fi = r_flag_get_at (flag, 2048, true);
	mu_assert_ptreq (fi, foo, "non-interference of spaces");

	RFlagItem *method = r_flag_set (flag, "method.one", 1024, 1);
	mu_assert_eq (r_flag_count (flag, NULL), 3, "count all flags across spaces and shared addresses");
	mu_assert_ptreq (r_flag_get_at (flag, 1024, false), method, "prefer method at exact address");
	mu_assert_ptreq (r_flag_get_at (flag, 1234, true), foo, "first flag at preceding visible address");
	mu_assert_true (r_flag_unset (flag, method), "remove method");
	mu_assert_true (r_flag_unset (flag, foo), "empty the shared address");
	RFlagItem *zero = r_flag_set (flag, "sym.zero", 0, 1);
	mu_assert_ptreq (r_flag_get_at (flag, 1234, true), zero, "reuse the slot at address zero");
	mu_assert_null (r_flag_get_vec (flag, 1024), "old address is gone");
	mu_assert_eq (r_flag_count (flag, "sym.*"), 1, "glob still filters flags");
	r_flag_free (flag);
	mu_end;
}

bool test_r_flag_rename_unset_all(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_notnull (flags, "r_flag_new () failed");

	RFlagItem *fi = r_flag_set (flags, "foo", 1024, 4);
	mu_assert_notnull (fi, "cannot set foo flag");
	r_flag_item_set_rawname (flags, fi, "oo");
	r_flag_item_set_realname (flags, fi, "real.foo");
	mu_assert_streq (fi->realname, "real.foo", "realname set");
	mu_assert_true (r_flag_rename (flags, fi, "bar"), "rename foo to bar");
	mu_assert_null (r_flag_get (flags, "foo"), "old flag name must be gone");
	mu_assert_ptreq (r_flag_get (flags, "bar"), fi, "new flag name must resolve");
	mu_assert_streq (fi->realname, "bar", "rename resets realname");
	mu_assert_streq (fi->rawname, "oo", "rename preserves raw name");
	r_flag_item_set_realname (flags, fi, "display");
	r_flag_item_set_rawname (flags, fi, "display");
	r_flag_item_set_realname (flags, fi, NULL);
	mu_assert_streq (fi->rawname, "display", "raw name survives clearing real name");

	r_flag_unset_all (flags);
	mu_assert_eq (r_flag_count (flags, NULL), 0, "unset all clears flags");
	fi = r_flag_set (flags, "baz", 2048, 8);
	mu_assert_notnull (fi, "cannot set flag after unset all");
	mu_assert_ptreq (r_flag_get (flags, "baz"), fi, "flag set after unset all resolves");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_metadata_lifetime(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_notnull (flags, "r_flag_new () failed");

	RFlagItem *fi = r_flag_set (flags, "with_metadata", 1024, 4);
	mu_assert_notnull (fi, "cannot set flag");
	mu_assert_streq (r_flag_item_set_type (flags, fi, "function"),
		"function", "flag type set");
	mu_assert_streq (r_flag_item_set_alias (flags, fi, "entry0 + 4"),
		"entry0 + 4", "flag alias set");

	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_color_at(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_null (r_flag_color_at (flags, 0x10), "no colored flags");
	RFlagItem *outer = r_flag_set (flags, "outer", 0x10, 8);
	RFlagItem *inner = r_flag_set (flags, "inner", 0x12, 2);
	RFlagItem *plain = r_flag_set (flags, "plain", 0x10, 1);
	r_flag_item_set_color (flags, outer, "red");
	r_flag_item_set_color (flags, inner, "blue");
	r_flag_item_set_comment (flags, plain, "no color");
	mu_assert_streq (r_flag_color_at (flags, 0x10), "red", "outer covers start");
	mu_assert_streq (r_flag_color_at (flags, 0x13), "blue", "innermost range wins");
	mu_assert_null (r_flag_color_at (flags, 0x18), "end is exclusive");
	inner->size = 8;
	mu_assert_streq (r_flag_color_at (flags, 0x13), "red", "follows direct resizes");
	r_flag_item_set_color (flags, outer, "");
	mu_assert_streq (r_flag_color_at (flags, 0x13), "blue", "cleared color is skipped");
	r_flag_space_set (flags, "other");
	mu_assert_null (r_flag_color_at (flags, 0x13), "other flagspaces are ignored");
	r_flag_space_set (flags, NULL);
	r_flag_unset (flags, inner);
	mu_assert_null (r_flag_color_at (flags, 0x13), "unset flags are dropped");
	r_flag_item_set_color (flags, outer, "green");
	r_flag_unset_all (flags);
	mu_assert_null (r_flag_color_at (flags, 0x10), "unset_all drops colored flags");
	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_utf8(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_false (flags->utf8, "ASCII names by default");
	RFlagItem *ascii = r_flag_set (flags, "sym.名字", 0, 1);
	mu_assert_notnull (ascii, "create filtered flag");
	mu_assert_streq (ascii->name, "sym.", "filter UTF-8 by default");
	mu_assert_ptreq (r_flag_set_next (flags, "sym.名字", 0, 1), ascii, "reuse filtered name");
	mu_assert_streq (r_flag_set_next (flags, "sym.名字", 1, 1)->name, "sym..0", "filtered collision");
	flags->utf8 = true;
	RFlagItem *crab = r_flag_set (flags, "🦀", 0x10, 1);
	RFlagItem *rocket = r_flag_set (flags, "🚀", 0x20, 1);
	mu_assert_notnull (crab, "create emoji flag");
	mu_assert_notnull (rocket, "create distinct emoji flag");
	mu_assert_streq (crab->name, "🦀", "preserve first name");
	mu_assert_streq (rocket->name, "🚀", "preserve second name");
	mu_assert_ptreq (r_flag_get (flags, "🦀"), crab, "lookup first name");
	mu_assert_ptreq (r_flag_get (flags, "🚀"), rocket, "lookup second name");
	mu_assert_true (r_flag_rename (flags, crab, "👩‍💻"), "rename to joined emoji");
	mu_assert_ptreq (r_flag_get (flags, "👩‍💻"), crab, "lookup joined emoji");
	flags->utf8 = false;
	mu_assert_ptreq (r_flag_get (flags, "👩‍💻"), crab, "toggle preserves existing names");
	mu_assert_true (r_flag_rename (flags, rocket, "rocket.火箭"), "rename with UTF-8 disabled");
	mu_assert_streq (rocket->name, "rocket.", "rename respects ASCII mode");
	r_flag_free (flags);
	mu_end;
}

bool test_r_flag_hash_reserve(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_notnull (flags, "new flag table");
	char names[256][128];
	const size_t lengths[] = {3, 8, 31, 32, 33, 127};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		size_t len = lengths[i % R_ARRAY_SIZE (lengths)];
		memset (names[i], 'a', len);
		snprintf (names[i] + len - 2, 3, "%02x", (unsigned int)i);
		mu_assert_notnull (r_flag_set (flags, names[i], 0x1000 + i * 16, 16), "insert flag");
	}
	r_flag_reserve (flags, 2048);
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		RFlagItem *item = r_flag_get (flags, names[i]);
		mu_assert_notnull (item, "flag survives reserve");
		mu_assert_eq (item->addr, 0x1000 + i * 16, "flag address survives reserve");
	}
	const char *long_name = "sym.long.flag.name.crossing.the.hash.threshold";
	RFlagItem *item = r_flag_get (flags, names[0]);
	mu_assert_true (r_flag_rename (flags, item, long_name), "rename short flag to long");
	mu_assert_ptreq (r_flag_get (flags, long_name), item, "find renamed long flag");
	mu_assert_null (r_flag_get (flags, names[0]), "old short name is gone");
	mu_assert_true (r_flag_rename (flags, item, "short"), "rename long flag to short");
	mu_assert_ptreq (r_flag_get (flags, "short"), item, "find renamed short flag");
	mu_assert_true (r_flag_unset_name (flags, "short"), "unset renamed flag");
	mu_assert_null (r_flag_get (flags, "short"), "renamed flag is gone");
	r_flag_free (flags);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_r_flag_get_set);
	mu_run_test (test_r_flag_hash_reserve);
	mu_run_test (test_r_flag_by_spaces);
	mu_run_test (test_r_flag_get_at);
	mu_run_test (test_r_flag_rename_unset_all);
	mu_run_test (test_r_flag_metadata_lifetime);
	mu_run_test (test_r_flag_utf8);
	mu_run_test (test_r_flag_color_at);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
