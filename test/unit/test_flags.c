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

	// the alias is evaluated on every lookup, so it must stay short
	char *long_alias = r_str_repeat ("1+", 4096);
	mu_assert_null (r_flag_item_set_alias (flags, fi, long_alias), "overlong flag alias refused");
	free (long_alias);
	mu_assert_streq (r_flag_item_set_alias (flags, fi, NULL),
		"entry0 + 4", "flag alias kept");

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

static bool collect_span(ut64 from, ut64 last, const char *color, void *user) {
	RStrBuf *sb = user;
	r_strbuf_appendf (sb, "%s0x%" PFMT64x "-0x%" PFMT64x ":%s", r_strbuf_length (sb)? ",": "", from, last, color);
	return true;
}

static char *color_spans_str(RFlag *flags, ut64 from, ut64 last) {
	RStrBuf *sb = r_strbuf_new ("");
	r_flag_color_spans (flags, from, last, collect_span, sb);
	return r_strbuf_drain (sb);
}

static bool stop_after_first(ut64 from, ut64 last, const char *color, void *user) {
	int *calls = user;
	(*calls)++;
	return false;
}

bool test_r_flag_color_spans(void) {
	RFlag *flags = r_flag_new ();
	mu_assert_streq_free (color_spans_str (flags, 0, UT64_MAX), "", "no colored flags");
	RFlagItem *outer = r_flag_set (flags, "outer", 0x10, 0x10);
	RFlagItem *inner = r_flag_set (flags, "inner", 0x14, 4);
	RFlagItem *zero = r_flag_set (flags, "zero", 0x18, 0);
	RFlagItem *plain = r_flag_set (flags, "plain", 0x10, 8);
	r_flag_item_set_color (flags, outer, "red");
	r_flag_item_set_color (flags, inner, "blue");
	r_flag_item_set_color (flags, zero, "green");
	r_flag_item_set_comment (flags, plain, "no color");
	mu_assert_streq_free (color_spans_str (flags, 0, 0x40), "0x10-0x13:red,0x14-0x17:blue,0x18-0x1f:red", "innermost flag per span");
	mu_assert_streq_free (color_spans_str (flags, 0x16, 0x19), "0x16-0x17:blue,0x18-0x19:red", "spans are clipped to the range");
	mu_assert_streq_free (color_spans_str (flags, 0x1f, 0x30), "0x1f-0x1f:red", "a range can start on the last address of a flag");
	mu_assert_streq_free (color_spans_str (flags, 0x20, 0x30), "", "flags before the range do not count");
	mu_assert_streq_free (color_spans_str (flags, 0, 0xf), "", "flags after the range do not count");
	mu_assert_streq_free (color_spans_str (flags, 0x14, 0x13), "", "empty range");
	int calls = 0;
	r_flag_color_spans (flags, 0, 0x40, stop_after_first, &calls);
	mu_assert_eq (calls, 1, "the callback can stop the walk");

	r_flag_space_set (flags, "other");
	mu_assert_streq_free (color_spans_str (flags, 0, 0x40), "", "other flagspaces are ignored");
	r_flag_space_set (flags, NULL);

	RFlagItem *a = r_flag_set (flags, "a", 0x40, 4);
	RFlagItem *b = r_flag_set (flags, "b", 0x44, 4);
	r_flag_item_set_color (flags, a, "red");
	r_flag_item_set_color (flags, b, "blue");
	mu_assert_streq_free (color_spans_str (flags, 0x40, 0x47), "0x40-0x43:red,0x44-0x47:blue", "adjacent flags");

	RFlagItem *c = r_flag_set (flags, "c", 0x60, 0x10);
	RFlagItem *d = r_flag_set (flags, "d", 0x68, 0x10);
	r_flag_item_set_color (flags, c, "red");
	r_flag_item_set_color (flags, d, "blue");
	mu_assert_streq_free (color_spans_str (flags, 0x60, 0x80), "0x60-0x6f:red,0x70-0x77:blue", "the first flag wins between equal sizes");

	RFlagItem *top = r_flag_set (flags, "top", UT64_MAX - 3, 100);
	r_flag_item_set_color (flags, top, "red");
	mu_assert_streq_free (color_spans_str (flags, UT64_MAX - 7, UT64_MAX), "0xfffffffffffffffc-0xffffffffffffffff:red", "flags up to the last address");
	r_flag_unset (flags, top);

	r_flag_free (flags);

	// with a mask the spans are in flag address space, up to the mask
	flags = r_flag_new ();
	flags->mask = 0xffff;
	RFlagItem *masked = r_flag_set (flags, "masked", 0x1000, 8);
	r_flag_item_set_color (flags, masked, "red");
	mu_assert_streq_free (color_spans_str (flags, 0x1001, 0x1000), "", "empty range stays empty with a mask");
	mu_assert_streq_free (color_spans_str (flags, 0x11000, 0x1100f), "0x1000-0x1007:red", "masked spans are in flag space");
	mu_assert_streq_free (color_spans_str (flags, 0x800, 0x900), "", "flags above the dump cannot be reached through the mask");
	r_flag_free (flags);
	mu_end;
}

typedef struct {
	ut64 from;
	ut64 last;
	char color[16];
} SpanRec;

typedef struct {
	SpanRec items[0x100];
	size_t count;
} SpanRecs;

static bool record_span(ut64 from, ut64 last, const char *color, void *user) {
	SpanRecs *recs = user;
	if (recs->count < R_ARRAY_SIZE (recs->items)) {
		SpanRec *rec = &recs->items[recs->count++];
		rec->from = from;
		rec->last = last;
		r_str_ncpy (rec->color, color, sizeof (rec->color));
	}
	return true;
}

static ut32 next_random(ut32 *seed) {
	*seed = *seed * 1103515245u + 12345u;
	return *seed >> 8;
}

static const char *span_color_at(const SpanRecs *recs, ut64 addr) {
	size_t s;
	for (s = 0; s < recs->count; s++) {
		if (addr >= recs->items[s].from && addr <= recs->items[s].last) {
			return recs->items[s].color;
		}
	}
	return NULL;
}

// looking up addr & mask in the spans gives the color of r_flag_color_at(addr), for any mix of flags and masks
bool test_r_flag_color_spans_match_color_at(void) {
	const ut64 masks[] = { 0, 0, 0, 0xff, 0xffff, 0xf5, UT64_MAX };
	ut32 seed = 0x2f6e2b1;
	size_t round;
	for (round = 0; round < 700; round++) {
		RFlag *flags = r_flag_new ();
		flags->mask = masks[round % R_ARRAY_SIZE (masks)];
		const ut64 mask = (flags->mask && flags->mask != UT64_MAX)? flags->mask: UT64_MAX;
		RFlagItem *items[12];
		const size_t count = 1 + next_random (&seed) % R_ARRAY_SIZE (items);
		size_t i;
		for (i = 0; i < count; i++) {
			char name[16];
			snprintf (name, sizeof (name), "f%u", (unsigned int)i);
			ut64 addr = next_random (&seed) % 0x100;
			switch (next_random (&seed) % 16) {
			case 0:
				addr = UT64_MAX - next_random (&seed) % 8;
				break;
			case 1:
			case 2:
				addr = 0xffc0 + next_random (&seed) % 0x40;
				break;
			}
			items[i] = r_flag_set (flags, name, addr, next_random (&seed) % 0x30);
			mu_assert_notnull (items[i], "flag created");
		}
		// colors come and go, so RFlag.colored is not in the order of creation
		for (i = 0; i < count * 2; i++) {
			char color[16];
			snprintf (color, sizeof (color), "c%u", (unsigned int)i);
			r_flag_item_set_color (flags, items[next_random (&seed) % count], next_random (&seed) % 4? color: "");
		}
		ut64 from = next_random (&seed) % 0x100;
		switch (next_random (&seed) % 8) {
		case 0:
			from = UT64_MAX - next_random (&seed) % 0x20;
			break;
		case 1:
		case 2:
			// across 0xffff, where a 0xffff mask wraps the dump back to 0
			from = 0xffc0 + next_random (&seed) % 0x40;
			break;
		}
		const ut64 size = next_random (&seed) % 0x80;
		const ut64 last = (size > UT64_MAX - from)? UT64_MAX: from + size;
		SpanRecs recs = { 0 };
		r_flag_color_spans (flags, from, last, record_span, &recs);
		mu_assert_true (recs.count < R_ARRAY_SIZE (recs.items), "all spans recorded");
		size_t s;
		for (s = 0; s < recs.count; s++) {
			const SpanRec *rec = &recs.items[s];
			mu_assert_true (rec->from <= rec->last, "span not empty");
			mu_assert_true (!s || rec->from > recs.items[s - 1].last, "spans are ordered and disjoint");
			mu_assert_true (rec->last <= R_MIN (last, mask), "span inside the reachable range");
			mu_assert_true (mask != UT64_MAX || rec->from >= from, "unmasked spans start inside the range");
		}
		ut64 delta;
		for (delta = 0; delta <= last - from; delta++) {
			const ut64 addr = from + delta;
			const char *want = r_flag_color_at (flags, addr);
			const char *got = span_color_at (&recs, addr & mask);
			mu_assert_true ((!want && !got) || (want && got && !strcmp (want, got)), "span lookup matches r_flag_color_at");
		}
		r_flag_free (flags);
	}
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
	mu_run_test (test_r_flag_color_spans);
	mu_run_test (test_r_flag_color_spans_match_color_at);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
