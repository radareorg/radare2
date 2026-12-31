#include <math.h>
#include <r_types.h>
#include <r_util/pj.h>
#include "minunit.h"

bool test_pj_reset(void) {
	PJ *j = pj_new ();
	pj_o (j);
	pj_ks (j, "test", "object");
	pj_end (j);
	mu_assert_streq (pj_string (j), "{\"test\":\"object\"}", "before reset");
	pj_reset (j);
	mu_assert_streq (pj_string (j), "", "empty after reset");
	pj_a (j);
	pj_s (j, "test");
	pj_s (j, "array");
	pj_end (j);
	mu_assert_streq (pj_string (j), "[\"test\",\"array\"]", "reuse after reset");
	pj_free (j);
	mu_end;
}

bool test_pj_nonfinite(void) {
	PJ *j = pj_new ();
	pj_o (j);
	pj_kf (j, "nan", NAN);
	pj_kf (j, "inf", INFINITY);
	pj_kd (j, "ninf", -INFINITY);
	pj_kf (j, "f", 2.5f);
	pj_kd (j, "d", 3.5);
	pj_end (j);
	mu_assert_streq (pj_string (j),
		"{\"nan\":\"NaN\",\"inf\":\"Infinity\",\"ninf\":\"-Infinity\",\"f\":2.500000,\"d\":3.500}",
		"nonfinite and finite numbers");
	pj_free (j);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_pj_reset);
	mu_run_test (test_pj_nonfinite);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
