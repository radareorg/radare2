#include <r_util.h>
#include "minunit.h"

bool test_r_hex_from_code(void) {
	const char *s;
	char *r;
	s = "char *s = \"ABCD\";";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"AB\" \"CD\";";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\x41\x42\x43\x44\"";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\x41\x42\" /* test */ \"\x43\x44\";";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\n\r\033\"";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "0a0d1b", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41, 0x42, 0x43, 0x44};";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41,\n0x42,\n0x43,\n0x44};";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = { 0x41 , \n 0x42, \n 0x43 , \n 0x44 } ;";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41, /* test */0x42, 0x43,/*test*/ 0x44};";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "buf = \"\x41\x42\x43\x44\"";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "buf = [0x41, 0x42, 0x43, 0x44]";
	r = r_hex_from_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);

	mu_end;
}

bool test_r_hex_from_c(void) {
	const char *s;
	char *r;
	s = "char *s = \"ABCD\";";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"AB\" \"CD\";";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\x41\x42\x43\x44\"";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\x41\x42\" /* test */ \"\x43\x44\";";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\n\r\033\"";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "0a0d1b", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41, 0x42, 0x43, 0x44};";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41,\n0x42,\n0x43,\n0x44};";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = { 0x41 , \n 0x42, \n 0x43 , \n 0x44 } ;";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "uint8_t buffer[3] = {0x41, /* test */0x42, 0x43,/*test*/ 0x44};";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "char *s = \"\\xAF\";";
	r = r_hex_from_c (s);
	mu_assert_streq (r, "af", s);
	free (r);
	const char high_bit[] = { '"', (char)0xff, '"', '\0' };
	r = r_hex_from_c (high_bit);
	mu_assert_streq (r, "ff", "raw high-bit byte");
	free (r);
	s = "char *s = \"a\\\"b\";";
	r = r_hex_from_c (s);
	mu_assert_nullable_streq (r, "612262", s);
	free (r);
	s = "char *s = \"\\\"\" \"AB\";";
	r = r_hex_from_c (s);
	mu_assert_nullable_streq (r, "224142", s);
	free (r);
	s = "char *s = \"\\x";
	r = r_hex_from_c (s);
	mu_assert_null (r, "truncated hex escape");

	mu_end;
}

bool test_r_hex_from_py(void) {
	const char *s;
	char *r;
	s = "s = \"ABCD\";";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "s = \"\x41\x42\x43\x44\"";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "s = \"\n\r\"";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "0a0d", s);
	free (r);
	s = "buffer = [0x41, 0x42, 0x43, 0x44]";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "buffer = [0x41,\n0x42,\n0x43,\n0x44]";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "buffer = [ 0x41 , \n 0x42, \n 0x43 , \n 0x44 ]";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "s = \"\\xAF\"";
	r = r_hex_from_py (s);
	mu_assert_streq (r, "af", s);
	free (r);
	s = "s = 'a\\'b'";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "612762", s);
	free (r);
	s = "s = \"\"\"a\"b\"\"\"";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "612262", s);
	free (r);
	s = "s = '''a'b'''";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "612762", s);
	free (r);
	s = "s = (\"a\" # \"x\"\n'b') # \"c\"";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "6162", s);
	free (r);
	s = "s = \"a\"\n\"b\"";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "61", s);
	free (r);
	s = "s = b\"a\" b\"b\"; t = \"c\"";
	r = r_hex_from_py (s);
	mu_assert_nullable_streq (r, "6162", s);
	free (r);

	mu_end;
}

bool test_r_hex_from_js(void) {
	const char *s;
	char *r;
	s = "var s = \"QUJD\";";
	r = r_hex_from_js (s);
	mu_assert_nullable_streq (r, "414243", s);
	free (r);
	s = "var s = 'QUJD';";
	r = r_hex_from_js (s);
	mu_assert_nullable_streq (r, "414243", s);
	free (r);

	mu_end;
}

bool test_r_hex_no_code(void) {
	const char *s;
	char *r;
	s = "\"ABCD\"";
	r = r_hex_no_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "\"AB\" \"CD\"";
	r = r_hex_no_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "\"AB\"\n\"CD\"\n";
	r = r_hex_no_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "\"\x41\x42\x43\x44\"";
	r = r_hex_no_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "\"\x41\x42\"  \"\x43\x44\";";
	r = r_hex_no_code (s);
	mu_assert_streq (r, "41424344", s);
	free (r);
	s = "\"a\\\"b\" \"c\"";
	r = r_hex_no_code (s);
	mu_assert_nullable_streq (r, "61226263", s);
	free (r);
	s = "\"ab\" \"c\\q\"";
	r = r_hex_no_code (s);
	mu_assert_null (r, "invalid escape in the second string");

	mu_end;
}

bool test_r_hex_from_code_array(void) {
	const char *tests[][2] = {
		{ "int a[] = {1, /* a, b */ 2, // c, d\n 3};", "010203" },
		{ "int a[] = {1 /* a, b */, 2 // c\n};", "0102" },
		{ "int a[] = {1,2}; f (3,4); }", "0102" },
		{ "int a[] = {1,\r\n2,};", "0102" },
		{ "int a[] = {0x10/2, 1+2, 0x40 | 1};", "080341" },
		{ "int a[] = {};", "" },
		{ "int a[] = {1,2", NULL },
		{ "a = [1, # a, b\n 2 # c\n]", "0102" },
		{ "a = [1,2]; f([3,4])", "0102" },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (tests); i++) {
		char *r = r_hex_from_code (tests[i][0]);
		mu_assert_nullable_streq (r, tests[i][1], tests[i][0]);
		free (r);
	}

	mu_end;
}

bool test_r_hex_from_code_strings(void) {
	const char *tests[][2] = {
		{ "char *s = /* \"x\" */\"A\" /* \"x\" */ \"B\" // \"x\"\n\"C\";", "414243" },
		{ "char *s = \"A\" \\\n\"B\"", "4142" },
		{ "char *a = \"x\", *b = \"y\";", "78" },
		{ "char *s = \"A\" \"\\q\";", NULL },
		{ "int a[] = /* c */{1,2};", "0102" },
		{ "s = # (\"x\"\n'a'\n'b'", "61" },
		{ "s = 'a' # c\n'b'", "61" },
		{ "s = ('a' # c\r\n # d\n b'b')", "6162" },
		{ "s = 'a' '\\q'", NULL },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (tests); i++) {
		char *r = r_hex_from_code (tests[i][0]);
		mu_assert_nullable_streq (r, tests[i][1], tests[i][0]);
		free (r);
	}

	mu_end;
}

bool test_r_hex_from_code_escapes(void) {
	const char *tests[][2] = {
		{ "char *s = \"\\a\\b\\t\\n\\v\\f\\r\";", "0708090a0b0c0d" },
		{ "char *s = \"\\\\\\?\\'\\\"\\e\";", "5c3f27221b" },
		{ "char *s = \"a\\\\\" \"b\";", "615c62" },
		{ "char *s = \"\\0\\08\\101\\1014\\377\";", "000038414134ff" },
		{ "char *s = \"\\400\";", NULL },
		{ "char *s = \"\\8\";", NULL },
		{ "s = '\\a\\b\\t\\n\\v\\f\\r'", "0708090a0b0c0d" },
		{ "s = '\\\\\\'\\\"'", "5c2722" },
		{ "s = '\\0\\101\\377'", "0041ff" },
		{ "s = 'a\\\\' 'b'", "615c62" },
		{ "s = '\\?'", NULL },
		{ "s = '\\400'", NULL },
		{ "\"\\t\\\\\" \"\\0\"", "095c00" },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (tests); i++) {
		char *r = r_hex_from_code (tests[i][0]);
		mu_assert_nullable_streq (r, tests[i][1], tests[i][0]);
		free (r);
	}

	mu_end;
}

bool test_r_hex_from_code_truncated(void) {
	// heap copies so reads past the terminator are caught by asan
	char *s = strdup ("\"ab");
	char *r = r_hex_from_code (s);
	mu_assert_streq (r, "6162", "unterminated string without assignment");
	free (r);
	free (s);
	s = strdup ("");
	r = r_hex_no_code (s);
	mu_assert_null (r, "empty input");
	free (s);
	s = strdup ("char a=\"ab");
	r = r_hex_from_code (s);
	mu_assert_streq (r, "6162", "unterminated c string");
	free (r);
	free (s);
	s = strdup ("int a=/* */");
	r = r_hex_from_code (s);
	mu_assert_streq (r, "", "c comment at end of input");
	free (r);
	free (s);
	s = strdup ("a=#");
	r = r_hex_from_code (s);
	mu_assert_streq (r, "", "python comment at end of input");
	free (r);
	free (s);
	s = strdup ("a=# x\n");
	r = r_hex_from_code (s);
	mu_assert_streq (r, "", "python comment ending the input");
	free (r);
	free (s);
	s = strdup ("char a=\"a\\");
	r = r_hex_from_code (s);
	mu_assert_null (r, "backslash at end of input");
	free (s);
	s = strdup ("char a=\"\\1");
	r = r_hex_from_code (s);
	mu_assert_nullable_streq (r, "01", "octal escape at end of input");
	free (r);
	free (s);

	mu_end;
}

bool test_str2bin_alloc (void) {
	R_ALIGNED(8) ut8 *buf = NULL;
	int len;

	// bad strings
	len = r_hex_str2bin_until_new ("4", &buf);
	mu_assert_eq (len, 0, "r_hex_str2bin_until_new invalid str 1");
	mu_assert_null (buf, "r_hex_str2bin_until_new invalid str 1");

	len = r_hex_str2bin_until_new ("444:", &buf);
	mu_assert_eq (len, 0, "r_hex_str2bin_until_new invalid str 2");
	mu_assert_null (buf, "r_hex_str2bin_until_new invalid str 2");

	len = r_hex_str2bin_until_new (" 4444", &buf);
	mu_assert_eq (len, 0, "r_hex_str2bin_until_new invalid str 3");
	mu_assert_null (buf, "r_hex_str2bin_until_new invalid str 3");

	len = r_hex_str2bin_until_new ("", &buf);
	mu_assert_eq (len, 0, "r_hex_str2bin_until_new invalid str 4");
	mu_assert_null (buf, "r_hex_str2bin_until_new invalid str 4");

	// test with pre-initialized pointer
	ut8 *buf2 = NULL;
	len = r_hex_str2bin_until_new ("44", &buf2);
	mu_assert_eq (len, 1, "r_hex_str2bin_until_new simple 1-byte");
	free (buf2);

	// valid input
	buf = NULL;
	len = r_hex_str2bin_until_new ("4142", &buf);
	mu_assert_eq (len, 2, "r_hex_str2bin_until_new simple example");
	mu_assert_notnull (buf, "r_hex_str2bin_until_new simple example");
	mu_assert_memeq (buf, (ut8 *)"\x41\x42", len, "r_hex_str2bin_until_new simple example");
	free (buf);

	buf = NULL;
	len = r_hex_str2bin_until_new ("414243:NOT_HEX", &buf);
	mu_assert_eq (len, 3, "r_hex_str2bin_until_new \"414243:NOT_HEX\" returns 3 bytes");
	mu_assert_notnull (buf, "r_hex_str2bin_until_new \"414243:NOT_HEX\" returns 3 bytes");
	mu_assert_memeq (buf, (ut8 *)"\x41\x42\x43", len, "r_hex_str2bin_until_new \"414243:NOT_HEX\" returns 3 bytes");
	free (buf);

	mu_end;
}

bool test_str2bin_dup(void) {
	size_t len = 0;

	// Test simple hexpairs
	ut8 *result1 = r_hex_str2bin_dup ("4ff2bafc", &len);
	mu_assert_notnull (result1, "Should parse hex string");
	mu_assert_eq (len, 4, "Should have 4 bytes");
	mu_assert_eq (result1[0], 0x4f, "First byte should be 0x4f");
	mu_assert_eq (result1[1], 0xf2, "Second byte should be 0xf2");
	mu_assert_eq (result1[2], 0xba, "Third byte should be 0xba");
	mu_assert_eq (result1[3], 0xfc, "Fourth byte should be 0xfc");
	free (result1);

	// Test hexpairs with spaces (r_hex_str2bin handles whitespace)
	ut8 *result2 = r_hex_str2bin_dup ("ff fe fd fc", &len);
	mu_assert_notnull (result2, "Should parse hex with spaces");
	mu_assert_eq (len, 4, "Should have 4 bytes");
	mu_assert_eq (result2[0], 0xff, "First byte should be 0xff");
	mu_assert_eq (result2[1], 0xfe, "Second byte should be 0xfe");
	free (result2);

	// Test NULL len parameter
	ut8 *result3 = r_hex_str2bin_dup ("aabb", NULL);
	mu_assert_notnull (result3, "Should work with NULL len");
	free (result3);

	// Test empty string
	ut8 *result4 = r_hex_str2bin_dup ("", &len);
	mu_assert_null (result4, "Should return NULL for empty string");

	// Test invalid hex
	ut8 *result5 = r_hex_str2bin_dup ("xyz", &len);
	mu_assert_null (result5, "Should return NULL for invalid hex");

	mu_end;
}

bool test_bin2str_empty(void) {
	char out[1];
	int len = r_hex_bin2str (NULL, 0, out);
	mu_assert_eq (len, 0, "empty bin2str returns 0");
	mu_assert_streq (out, "", "empty bin2str output");

	char *s = r_hex_bin2strdup (NULL, 0);
	mu_assert_notnull (s, "empty bin2strdup returns string");
	mu_assert_streq (s, "", "empty bin2strdup output");
	free (s);

	const ut8 data[] = { 0x00, 0xab, 0xff };
	s = r_hex_bin2strdup (data, sizeof (data));
	mu_assert_streq (s, "00abff", "bin2strdup output");
	free (s);

	mu_end;
}

bool all_tests(void) {
	mu_run_test (test_r_hex_from_c);
	mu_run_test (test_r_hex_from_py);
	mu_run_test (test_r_hex_from_js);
	mu_run_test (test_r_hex_from_code);
	mu_run_test (test_r_hex_no_code);
	mu_run_test (test_r_hex_from_code_array);
	mu_run_test (test_r_hex_from_code_strings);
	mu_run_test (test_r_hex_from_code_escapes);
	mu_run_test (test_r_hex_from_code_truncated);
	mu_run_test (test_str2bin_alloc);
	mu_run_test (test_str2bin_dup);
	mu_run_test (test_bin2str_empty);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
