#include <r_util.h>
#include "minunit.h"

// long-form length-of-length that claims more length octets than the buffer
// holds: with a 3 byte buffer and two length octets the parser used to read
// buffer[3], one past the end.
bool test_asn1_longform_length_oob(void) {
	ut8 *buf = malloc (3);
	buf[0] = 0x30; // SEQUENCE
	buf[1] = 0x82; // long form, two length octets
	buf[2] = 0x00;
	RASN1Object *o = r_asn1_object_parse (buf, buf, 3, 0);
	mu_assert_null (o, "long-form length with more octets than the buffer holds must be rejected");
	r_asn1_object_free (o);
	free (buf);
	mu_end;
}

// bitstring whose declared content starts exactly at the end of the buffer:
// the unused-bits byte (sector[0]) used to be read one past the end.
bool test_asn1_bitstring_sector_oob(void) {
	ut8 *buf = malloc (3);
	buf[0] = 0x23; // BITSTRING
	buf[1] = 0x81; // long form, one length octet
	buf[2] = 0x01; // length 1, so the content byte lands past the buffer
	RASN1Object *o = r_asn1_object_parse (buf, buf, 3, 0);
	mu_assert_notnull (o, "truncated bitstring should still parse without reading past the buffer");
	r_asn1_object_free (o);
	free (buf);
	mu_end;
}

bool test_asn1_bitstring_tostring(void) {
	const int modes[] = { 0, 't', 'j', 'q' };
	ut32 length;
	for (length = 0; length <= 1; length++) {
		ut8 *buf = malloc (3 + length);
		mu_assert_notnull (buf, "allocate bitstring");
		buf[0] = TAG_BITSTRING;
		buf[1] = 1 + length;
		buf[2] = 0;
		if (length) {
			buf[3] = 0xff;
		}
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (modes); i++) {
			RAsn1 *asn1 = r_asn1_new (buf, 3 + length, modes[i]);
			mu_assert_notnull (asn1, "parse bitstring");
			char *first = r_asn1_tostring (asn1);
			mu_assert_notnull (first, "print bitstring");
			mu_assert_eq (asn1->root->length, length, "printing must preserve the content length");
			char *second = r_asn1_tostring (asn1);
			mu_assert_streq (second, first, "repeated printing must preserve the output");
			mu_assert_eq (asn1->root->length, length, "repeated printing must preserve the content length");
			free (first);
			free (second);
			r_asn1_free (asn1);
		}
		free (buf);
	}
	mu_end;
}

bool test_asn1_empty_boolean_tostring(void) {
	const int modes[] = { 0, 't', 'j', 'q' };
	ut8 *buf = malloc (3);
	buf[0] = TAG_BOOLEAN;
	buf[1] = 0x81;
	buf[2] = 0;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (modes); i++) {
		RAsn1 *asn1 = r_asn1_new (buf, 3, modes[i]);
		mu_assert_notnull (asn1, "parse empty boolean");
		char *output = r_asn1_tostring (asn1);
		mu_assert_notnull (output, "print empty boolean");
		mu_assert_null (strstr (output, "true"), "empty boolean has no true value");
		mu_assert_null (strstr (output, "false"), "empty boolean has no false value");
		free (output);
		r_asn1_free (asn1);
	}
	free (buf);
	mu_end;
}

// the unused-bit count of a bitstring is attacker controlled: when it matches
// the bits the remaining octets carry the computed output size reached zero and
// the terminator was written one byte before the allocation.
bool test_asn1_stringify_bits_size_underflow(void) {
	const ut8 buf[] = { 1 };
	RASN1String *s = r_asn1_stringify_bits (buf, sizeof (buf));
	mu_assert_null (s, "a bitstring claiming more unused bits than it carries must be rejected");
	r_asn1_string_free (s);
	mu_end;
}

// a valid bitstring keeps every meaningful bit: the padded byte 0x80 with
// seven unused bits carries a single set bit, and a full byte carries eight.
bool test_asn1_stringify_bits_padded(void) {
	const ut8 onebit[] = { 7, 0x80 };
	RASN1String *s = r_asn1_stringify_bits (onebit, sizeof (onebit));
	mu_assert_notnull (s, "stringify a padded bitstring");
	mu_assert_streq (s->string, "1", "the only meaningful bit must be printed");
	r_asn1_string_free (s);

	const ut8 unpadded[] = { 0, 0x80 };
	s = r_asn1_stringify_bits (unpadded, sizeof (unpadded));
	mu_assert_notnull (s, "stringify an unpadded bitstring");
	mu_assert_streq (s->string, "00000001", "every bit of the content octet must be printed");
	r_asn1_string_free (s);

	const ut8 empty[] = { 0 };
	s = r_asn1_stringify_bits (empty, sizeof (empty));
	mu_assert_notnull (s, "stringify an empty bitstring");
	mu_assert_streq (s->string, "", "an empty bitstring has no bits");
	r_asn1_string_free (s);
	mu_end;
}

// the hexdump writer emits a row separator at an index one past the last byte
// the loop guard allows, so a 1040 byte octetstring wrote past the allocation,
// and the size it allocated was 64 bytes per row where a row needs 65.
bool test_asn1_stringify_bytes_row_overflow(void) {
	const ut32 length = 1040;
	ut8 *buf = calloc (1, length);
	mu_assert_notnull (buf, "allocate octetstring content");
	RASN1String *s = r_asn1_stringify_bytes (buf, length);
	mu_assert_notnull (s, "stringify octetstring");
	mu_assert_eq (s->string[s->length - 1], 0, "the output must be terminated inside the allocation");
	r_asn1_string_free (s);
	free (buf);
	mu_end;
}

// 257 bytes fill sixteen rows and start a seventeenth, which the old size did
// not budget for, so the last byte never reached the dump.
bool test_asn1_stringify_bytes_last_byte(void) {
	const ut32 length = 257;
	ut8 *buf = malloc (length);
	mu_assert_notnull (buf, "allocate octetstring content");
	memset (buf, 'A', length);
	buf[length - 1] = 'Z';
	RASN1String *s = r_asn1_stringify_bytes (buf, length);
	mu_assert_notnull (s, "stringify octetstring");
	mu_assert_notnull (strchr (s->string, 'Z'), "the last byte must show up in the dump");
	mu_assert_eq (s->string[s->length - 1], 0, "the output must be terminated inside the allocation");
	r_asn1_string_free (s);
	free (buf);
	mu_end;
}

// the first two arcs of an oid share one subidentifier, and the first of them
// stops at 2, so 0x78 is 2.40 and not 3.0.
bool test_asn1_stringify_oid_first_arc(void) {
	const ut8 buf[] = { 0x78 };
	RASN1String *s = r_asn1_stringify_oid (buf, sizeof (buf));
	mu_assert_notnull (s, "stringify oid");
	mu_assert_streq (s->string, "2.40", "the first arc must be capped at 2");
	r_asn1_string_free (s);
	mu_end;
}

// only a universal tag 3 carries a leading unused-bits octet: taking one off a
// context-specific field discarded a byte of its content.
bool test_asn1_context_tag3_keeps_content(void) {
	ut8 *buf = malloc (4);
	buf[0] = 0x83; // context-specific, primitive, tag 3
	buf[1] = 0x02;
	buf[2] = 0xaa;
	buf[3] = 0xbb;
	RASN1Object *o = r_asn1_object_parse (buf, buf, 4, 0);
	mu_assert_notnull (o, "parse context-specific field");
	mu_assert_eq (o->length, 2, "a context-specific field keeps all of its content");
	mu_assert_eq (o->bitlength, 16, "its bit length follows the content length");
	r_asn1_object_free (o);
	free (buf);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_asn1_longform_length_oob);
	mu_run_test (test_asn1_bitstring_sector_oob);
	mu_run_test (test_asn1_bitstring_tostring);
	mu_run_test (test_asn1_empty_boolean_tostring);
	mu_run_test (test_asn1_stringify_bits_size_underflow);
	mu_run_test (test_asn1_stringify_bits_padded);
	mu_run_test (test_asn1_stringify_bytes_row_overflow);
	mu_run_test (test_asn1_stringify_bytes_last_byte);
	mu_run_test (test_asn1_stringify_oid_first_arc);
	mu_run_test (test_asn1_context_tag3_keeps_content);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
