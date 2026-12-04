#include <r_util.h>
#include "minunit.h"

bool test_utf16be_encode_astral(void) {
	ut8 b[4] = {0};
	// U+1F600 is D83D DE00
	mu_assert_eq (r_utf16be_encode (b, 0x1f600), 4, "be astral length");
	const ut8 want[4] = { 0xd8, 0x3d, 0xde, 0x00 };
	mu_assert_memeq (b, want, 4, "be astral bytes");
	RRune ch = 0;
	mu_assert_eq (r_utf16be_decode (b, 4, &ch), 4, "be astral decode length");
	mu_assert_eq (ch, 0x1f600, "be astral decode");
	mu_end;
}

bool test_utf16le_encode_astral(void) {
	ut8 b[4] = {0};
	mu_assert_eq (r_utf16le_encode (b, 0x1f600), 4, "le astral length");
	const ut8 want[4] = { 0x3d, 0xd8, 0x00, 0xde };
	mu_assert_memeq (b, want, 4, "le astral bytes");
	RRune ch = 0;
	mu_assert_eq (r_utf16le_decode (b, 4, &ch), 4, "le astral decode length");
	mu_assert_eq (ch, 0x1f600, "le astral decode");
	mu_end;
}

bool test_utf16_roundtrip(void) {
	RRune cs[] = { 0x20ac, 0xffff, 0x10000, 0x1f600, 0x10ffff };
	size_t i;
	for (i = 0; i < sizeof (cs) / sizeof (cs[0]); i++) {
		ut8 b[4];
		RRune ch = 0;
		int n = r_utf16be_encode (b, cs[i]);
		int m = r_utf16be_decode (b, n, &ch);
		mu_assert_eq (m, n, "be roundtrip length");
		mu_assert_eq (ch, cs[i], "be roundtrip");
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_utf16be_encode_astral);
	mu_run_test (test_utf16le_encode_astral);
	mu_run_test (test_utf16_roundtrip);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
