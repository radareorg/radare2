#include <r_util.h>
#include <r_util/r_base32.h>
#include "minunit.h"

static const char *vectors[][2] = {
	{ "", "" },
	{ "f", "MY======" },
	{ "fo", "MZXQ====" },
	{ "foo", "MZXW6===" },
	{ "foob", "MZXW6YQ=" },
	{ "fooba", "MZXW6YTB" },
	{ "foobar", "MZXW6YTBOI======" },
};

bool test_r_base32_encode(void) {
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (vectors); i++) {
		size_t olen = 0;
		char *enc = r_base32_encode ((const ut8 *)vectors[i][0], strlen (vectors[i][0]), &olen);
		mu_assert_notnull (enc, "encode returns a string");
		mu_assert_streq (enc, vectors[i][1], "rfc4648 vector");
		mu_assert_eq (olen, strlen (vectors[i][1]), "encoded length");
		free (enc);
	}
	mu_end;
}

bool test_r_base32_decode(void) {
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (vectors); i++) {
		size_t olen = 0;
		ut8 *dec = r_base32_decode (vectors[i][1], strlen (vectors[i][1]), &olen);
		mu_assert_notnull (dec, "decode accepts padded input");
		mu_assert_eq (olen, strlen (vectors[i][0]), "decoded length");
		mu_assert_memeq (dec, (const ut8 *)vectors[i][0], olen, "decoded bytes");
		free (dec);
	}
	size_t olen = 0;
	ut8 *dec = r_base32_decode ("mzxw6ytb", 8, &olen);
	mu_assert_notnull (dec, "lowercase is accepted");
	mu_assert_eq (olen, 5, "lowercase length");
	free (dec);
	mu_end;
}

bool test_r_base32_decode_invalid(void) {
	size_t olen = 0;
	mu_assert_null (r_base32_decode ("MZXW6YT", 7, &olen), "length not a multiple of 8");
	mu_assert_null (r_base32_decode ("MZXW6Y1B", 8, &olen), "character outside the alphabet");
	mu_assert_null (r_base32_decode ("M=======", 8, &olen), "one data character is not a whole byte");
	mu_assert_null (r_base32_decode ("MZ==XW6Y", 8, &olen), "padding before data");
	mu_assert_null (r_base32_decode ("MZXQ====MZXQ====", 16, &olen), "padding in the middle");
	mu_end;
}

bool test_r_base32_roundtrip(void) {
	ut8 buf[64];
	size_t len;
	size_t i;
	for (i = 0; i < sizeof (buf); i++) {
		buf[i] = (ut8)(i * 37 + 11);
	}
	for (len = 0; len <= sizeof (buf); len++) {
		size_t elen = 0;
		char *enc = r_base32_encode (buf, len, &elen);
		mu_assert_notnull (enc, "encode");
		size_t dlen = 0;
		ut8 *dec = r_base32_decode (enc, elen, &dlen);
		if (len > 0) {
			mu_assert_notnull (dec, "decode");
		}
		mu_assert_eq (dlen, len, "roundtrip length");
		mu_assert_memeq (dec, buf, len, "roundtrip bytes");
		free (enc);
		free (dec);
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_r_base32_encode);
	mu_run_test (test_r_base32_decode);
	mu_run_test (test_r_base32_decode_invalid);
	mu_run_test (test_r_base32_roundtrip);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
