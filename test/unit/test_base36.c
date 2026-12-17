#include <r_util.h>
#include <r_util/r_base36.h>
#include "minunit.h"

bool test_b36_tonum_valid(void) {
	mu_assert_eq (b36_tonum ("0_0"), 0, "single digit 0");
	mu_assert_eq (b36_tonum ("0_9"), 9, "single digit 9");
	mu_assert_eq (b36_tonum ("0_a"), 10, "single digit a");
	mu_assert_eq (b36_tonum ("0_z"), 35, "single digit z");
	mu_assert_eq (b36_tonum ("0_A"), 10, "uppercase A");
	mu_assert_eq (b36_tonum ("0_Z"), 35, "uppercase Z");
	mu_assert_eq (b36_tonum ("0_01"), 1, "leading zeros add no weight");
	mu_assert_eq (b36_tonum ("0_10"), 36, "the first digit is the most significant");
	mu_assert_eq (b36_tonum ("0_2s"), 100, "0_2s is 2 * 36 + 28");
	mu_end;
}

bool test_b36_tonum_invalid_byte(void) {
	// a 0xff byte used to index index36[255], one int past the table
	mu_assert_eq (b36_tonum ("0_\xff"), 0, "0xff byte stops parsing");
	mu_assert_eq (b36_tonum ("0_a\xff"), 10, "0xff byte stops after a valid digit");
	mu_assert_eq (b36_tonum ("0_\x80\x81"), 0, "high bytes are not digits");
	mu_end;
}

bool test_b36_tonum_long_input(void) {
	mu_assert_eq (b36_tonum ("0_3w5e11264sgse"), UT64_MAX - 1, "values just below the maximum parse exactly");
	mu_assert_eq (b36_tonum ("0_3w5e11264sgsg"), UT64_MAX, "one past the maximum saturates");
	const char *d64 = "0_1111111111111111111111111111111111111111111111111111111111111111";
	mu_assert_eq (b36_tonum (d64), UT64_MAX, "too many digits saturate instead of wrapping");
	mu_end;
}

bool test_b36_round_trip(void) {
	char buf[16];
	b36_fromnum (buf, 0);
	mu_assert_streq (buf, "0_0", "zero prints one digit");
	b36_fromnum (buf, 3656158440062975ULL);
	mu_assert_streq (buf, "0_zzzzzzzzzz", "36^10 - 1 prints every digit");
	b36_fromnum (buf, UT64_MAX);
	mu_assert_streq (buf, "0_3w5e11264sgsf", "the maximum value fills the buffer");
	mu_assert_eq (b36_tonum (buf), UT64_MAX, "the maximum value round-trips");
	ut64 power = 1;
	int k;
	for (k = 1; k <= 12; k++) {
		power *= 36;
		b36_fromnum (buf, power - 1);
		mu_assert_eq (b36_tonum (buf), power - 1, "a value below the power of 36 round-trips");
		b36_fromnum (buf, power);
		mu_assert_eq (b36_tonum (buf), power, "a power of 36 round-trips");
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_b36_tonum_valid);
	mu_run_test (test_b36_tonum_invalid_byte);
	mu_run_test (test_b36_tonum_long_input);
	mu_run_test (test_b36_round_trip);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
