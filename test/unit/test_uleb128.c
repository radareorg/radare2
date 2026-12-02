#include <r_util.h>
#include <r_io.h>
#include <stdlib.h>
#include "minunit.h"

bool test_uleb128_small(void) {
	int len;
	ut8 *data = r_uleb128_encode (0xbeef, &len);
	mu_assert_eq (len, 3, "uleb128 encoded should be 3 bytes");
	mu_assert_memeq (data, (ut8 *)"\xef\xfd\x02", 3, "right bytes");

	ut64 val;
	r_uleb128 (data, len, &val, NULL);
	mu_assert_eq (val, 0xbeef, "uleb128 decoded");

	r_uleb128_decode (data, &len, &val);
	mu_assert_eq (val, 0xbeef, "uleb128 decoded");
	free (data);

	RBuffer *b = r_buf_new_with_bytes ((ut8 *)"\xef\xfd\x02", 3);
	int r = r_buf_uleb128 (b, &val);
	mu_assert_eq (r, 3, "buf_uleb128 decode worked");
	mu_assert_eq (val, 0xbeef, "buf_uleb128 right val");
	r_unref (b);
	mu_end;
}

bool test_sleb128_small(void) {
	st64 val;
	const ut8 *encoded = (const ut8 *)"\xd3\xc2\x7c";
	const ut8 *data = encoded;
	val = r_sleb128 (&data, data + 3);
	mu_assert_eq (val, -0xdead, "sleb128 decoded");
	st32 val32;
	mu_assert_eq (read_i32_leb128 (encoded, encoded + 3, &val32), 3,
		"signed i32 leb128 consumed all bytes");
	mu_assert_eq (val32, -0xdead, "signed i32 leb128 decoded");
	mu_assert_eq (read_i64_leb128 (encoded, encoded + 3, &val), 3,
		"signed i64 leb128 consumed all bytes");
	mu_assert_eq (val, -0xdead, "signed i64 leb128 decoded");
	const ut8 minus_three = 0x7d;
	mu_assert_eq (read_i64_leb128 (&minus_three, &minus_three + 1, &val), 1,
		"single-byte signed leb128 consumed one byte");
	mu_assert_eq (val, -3, "single-byte signed leb128 decoded");

	RBuffer *b = r_buf_new_with_bytes ((ut8 *)"\xd3\xc2\x7c", 3);
	int r = r_buf_sleb128 (b, &val);
	mu_assert_eq (r, 3, "buf_sleb128 decode worked");
	mu_assert_eq (val, -0xdead, "buf_sleb128 right val");
	r_unref (b);

	mu_end;
}

bool test_uleb128_big(void) {
	int len;
	ut8 *data = r_uleb128_encode (9019283812387, &len);
	mu_assert_eq (len, 7, "uleb128 encoded should be 7 bytes");
	mu_assert_memeq (data, (ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7, "right bytes");

	ut64 val;
	r_uleb128 (data, len, &val, NULL);
	mu_assert_eq (val, 9019283812387, "uleb128 decoded");

	r_uleb128_decode (data, &len, &val);
	mu_assert_eq (val, 9019283812387, "uleb128 decoded");
	free (data);

	RBuffer *b = r_buf_new_with_bytes ((ut8 *)"\xa3\xe0\xd4\xb9\xbf\x86\x02", 7);
	int r = r_buf_uleb128 (b, &val);
	mu_assert_eq (r, 7, "buf_uleb128 decode worked");
	mu_assert_eq (val, 9019283812387, "buf_uleb128 right val");
	r_unref (b);
	mu_end;
}

bool test_sleb128_big(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d";
	val = r_sleb128 (&data, data + 7);
	mu_assert_eq (val, -9019283812387, "sleb128 decoded");

	RBuffer *b = r_buf_new_with_bytes ((ut8 *)"\xdd\x9f\xab\xc6\xc0\xf9\x7d", 7);
	int r = r_buf_sleb128 (b, &val);
	mu_assert_eq (r, 7, "buf_sleb128 decode worked");
	mu_assert_eq (val, -9019283812387, "buf_sleb128 right val");
	r_unref (b);

	mu_end;
}

bool test_leb128_correctness(void) {
	st64 val;
	const ut8 *data = (ut8 *)"\xc5\x00";
	const ut8 *buf = r_leb128 (data, 2, &val);
	mu_assert_eq (val, 69, "leb128 decoded");
	mu_assert_ptreq (buf, data + 2, "leb128 decoded");
	mu_end;
}

bool test_leb128_wide_negative(void) {
	// values whose encodings use 9 or 10 bytes
	const struct {
		const char *enc;
		int len;
		st64 val;
	} cases[] = {
		{ "\x80\x80\x80\x80\x80\x80\x80\x80\x40", 9, -0x4000000000000000LL },
		{ "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x7f", 10, (st64)0x8000000000000000ULL },
		{ "\xfb\xff\xff\xff\xff\xff\xff\xff\xbf\x7f", 10, -0x4000000000000005LL },
	};
	size_t i;
	for (i = 0; i < sizeof (cases) / sizeof (cases[0]); i++) {
		const ut8 *enc = (const ut8 *)cases[i].enc;
		st64 val = 0;
		const ut8 *end = r_leb128 (enc, cases[i].len, &val);
		mu_assert_eq (end - enc, cases[i].len, "r_leb128 consumed length");
		mu_assert_eq (val, cases[i].val, "r_leb128 value");
		const ut8 *p = enc;
		val = r_sleb128 (&p, enc + cases[i].len);
		mu_assert_eq (p - enc, cases[i].len, "r_sleb128 consumed length");
		mu_assert_eq (val, cases[i].val, "r_sleb128 value");
	}
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_uleb128_small);
	mu_run_test (test_sleb128_small);
	mu_run_test (test_uleb128_big);
	mu_run_test (test_sleb128_big);
	mu_run_test (test_leb128_wide_negative);
	mu_run_test (test_leb128_correctness);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
