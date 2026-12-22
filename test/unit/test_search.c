#include <r_search.h>
#include "minunit.h"

typedef struct {
	int reads;
	int begins;
	int ends;
	bool cancel_after_read;
	bool fail_read;
	bool fail_begin;
} SearchBreakState;

static bool begin_search(void *user) {
	SearchBreakState *state = user;
	state->begins++;
	return !state->fail_begin;
}

static bool check_search(void *user) {
	SearchBreakState *state = user;
	return state->cancel_after_read && state->reads > 0;
}

static void end_search(void *user) {
	SearchBreakState *state = user;
	state->ends++;
}

static int read_search_data(RIO *io, ut64 addr, ut8 *buf, int len) {
	SearchBreakState *state = io->coreb.core;
	state->reads++;
	if (state->fail_read) {
		return -1;
	}
	memset (buf, 'a', len);
	return len;
}

static bool test_search_maps_with_break(void) {
	SearchBreakState state = { .cancel_after_read = true };
	const RBreakBind brk = { .user = &state, .begin = begin_search, .check = check_search, .end = end_search };
	RIO io = { .coreb.core = &state };
	RSearch *search = r_search_new (R_SEARCH_REGEXP);
	mu_assert_notnull (search, "create search");
	search->iob.io = &io;
	search->iob.read_at = read_search_data;
	mu_assert_true (r_search_kw_add (search, r_search_keyword_new_regexp ("/z/", NULL)), "add regexp");
	RIOMap first = { .itv = { .addr = 0, .size = 0x2000 } };
	RIOMap second = { .itv = { .addr = 0x4000, .size = 0x1000 } };
	RList *maps = r_list_new ();
	mu_assert_notnull (maps, "create map list");
	r_list_append (maps, &second);
	r_list_append (maps, &first);

	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), 0, "cancel a standalone search");
	mu_assert_eq (state.reads, 1, "cancel before the next read");
	mu_assert_eq (state.begins, 1, "one scope for the full search");
	mu_assert_eq (state.ends, 1, "close the cancelled scope");

	state = (SearchBreakState) { .fail_read = true };
	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), -1, "propagate a read error");
	mu_assert_eq (state.ends, 1, "close the scope on error");

	state = (SearchBreakState) { .fail_begin = true };
	mu_assert_eq (r_search_maps_with_break (search, maps, &brk), -1, "propagate a scope setup error");
	mu_assert_eq (state.ends, 0, "a failed begin opens no scope");
	mu_assert_eq (state.reads, 0, "no reads after scope setup fails");

	state = (SearchBreakState) {0};
	mu_assert_eq (r_search_maps_with_break (search, maps, NULL), 0, "search without a binding");
	mu_assert ("read beyond the first chunk", state.reads > 1);
	r_list_free (maps);
	r_search_free (search);
	mu_end;
}

typedef struct {
	ut64 addr;
	int count;
} RegexpHits;

static int regexp_hit_cb(RSearchKeyword *kw, void *user, ut64 addr) {
	RegexpHits *hits = user;
	if (!hits->count) {
		hits->addr = addr;
	}
	hits->count++;
	return 1;
}

static RSearch *regexp_search(const char *regexp, RegexpHits *hits) {
	RSearch *rs = r_search_new (R_SEARCH_REGEXP);
	r_search_kw_add (rs, r_search_keyword_new_regexp (regexp, NULL));
	r_search_set_callback (rs, regexp_hit_cb, hits);
	r_search_begin (rs);
	return rs;
}

static bool test_regexp_update_across_blocks(void) {
	const ut8 data[] = "\x00\x01password=hunter2\x00\x02";
	const int len = sizeof (data) - 1;
	int cut;
	for (cut = 1; cut < len; cut++) {
		RegexpHits hits = {0};
		RSearch *rs = regexp_search ("/password=[a-z0-9]+/", &hits);
		r_search_update (rs, 0x100, data, cut);
		r_search_update (rs, 0x100 + cut, data + cut, len - cut);
		r_search_free (rs);
		mu_assert_eq (hits.count, 1, "one hit wherever the data is cut");
		mu_assert_eq (hits.addr, 0x102, "hit address");
	}
	mu_end;
}

static bool test_regexp_update_byte_by_byte(void) {
	const ut8 data[] = "ab abc abcd";
	const int len = sizeof (data) - 1;
	RegexpHits hits = {0};
	RSearch *rs = regexp_search ("/abc+d?/", &hits);
	int i;
	for (i = 0; i < len; i++) {
		r_search_update (rs, i, data + i, 1);
	}
	r_search_free (rs);
	mu_assert_eq (hits.count, 2, "growing hits are reported once");
	mu_assert_eq (hits.addr, 3, "first hit address");
	mu_end;
}

static bool test_regexp_update_gap(void) {
	RegexpHits hits = {0};
	RSearch *rs = regexp_search ("/password/", &hits);
	r_search_update (rs, 0x100, (const ut8 *)"pass", 4);
	r_search_update (rs, 0x200, (const ut8 *)"word", 4);
	mu_assert_eq (hits.count, 0, "blocks that are not contiguous are not joined");
	r_search_update (rs, 0x204, (const ut8 *)"pass", 4);
	r_search_begin (rs);
	r_search_update (rs, 0x208, (const ut8 *)"word", 4);
	mu_assert_eq (hits.count, 0, "r_search_begin starts a new stream");
	r_search_free (rs);
	mu_end;
}

int main(void) {
	mu_run_test (test_search_maps_with_break);
	mu_run_test (test_regexp_update_across_blocks);
	mu_run_test (test_regexp_update_byte_by_byte);
	mu_run_test (test_regexp_update_gap);
	return tests_passed != tests_run;
}
