#include <r_core.h>
#include "minunit.h"

static RStrBuf format_output;

static int capture_format_output(RCons *cons, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	r_strbuf_vappendf (&format_output, fmt, ap);
	va_end (ap);
	return 0;
}

bool test_r_print_bytes(void) {
	const ut8 buf[] = { 0x00, 0x12, 0xab };
	mu_assert_streq_free (r_print_bytes (NULL, buf, sizeof (buf), "%02x", ' '), "00 12 ab", "space separated bytes");
	mu_assert_streq_free (r_print_bytes (NULL, buf, sizeof (buf), "0x%02x", ','), "0x00,0x12,0xab", "comma separated bytes");
	mu_end;
}

bool test_r_print_bytes_single(void) {
	const ut8 buf[] = { 0xff };
	mu_assert_streq_free (r_print_bytes (NULL, buf, sizeof (buf), "%02x", ' '), "ff", "single byte without trailing separator");
	mu_end;
}

bool test_r_print_hexdump_strbuf(void) {
	const ut8 buf[] = { 0x00, 0x12, 0xab, 0xff };
	RPrint *print = r_print_new ();
	print->cols = sizeof (buf);
	print->flags &= ~R_PRINT_FLAGS_COLOR;
	RStrBuf sb;
	r_strbuf_init (&sb);
	r_print_hexdump_strbuf (print, &sb, 0x1000, buf, sizeof (buf), 16, 1, 1);
	const char *output = r_strbuf_get (&sb);
	mu_assert_notnull (strstr (output, "0x00001000"), "missing hexdump address");
	mu_assert_notnull (strstr (output, "0012 abff"), "missing hexdump bytes");
	r_strbuf_fini (&sb);
	r_print_free (print);
	mu_end;
}

bool test_r_print_hexdump_strbuf_mask(void) {
	RCore *core = r_core_new ();
	r_config_set_i (core->config, "scr.color", 1);
	RFlagItem *flag = r_flag_set (core->flags, "low", 0x1000, 4);
	r_flag_item_set_color (core->flags, flag, "magenta");
	const ut8 buf[4] = { 0 };
	RStrBuf sb;
	r_strbuf_init (&sb);
	r_config_set_i (core->config, "io.mask", 0xffff);
	r_print_hexdump_strbuf (core->print, &sb, 0x11000, buf, sizeof (buf), 32, 4, 1);
	mu_assert_notnull (strstr (r_strbuf_get (&sb), Color_MAGENTA "0x00000000"), "first dump uses the current mask");
	r_strbuf_set (&sb, "");
	r_config_set_i (core->config, "io.mask", 0x1ffff);
	r_print_hexdump_strbuf (core->print, &sb, 0x11000, buf, sizeof (buf), 32, 4, 1);
	mu_assert_null (strstr (r_strbuf_get (&sb), Color_MAGENTA "0x00000000"), "next dump ignores the previous mask");
	r_strbuf_fini (&sb);
	r_core_free (core);
	mu_end;
}

bool test_r_print_rowoff(void) {
	RPrint *print = r_print_new ();
	r_print_set_rowoff (print, 0, 0, true);
	r_print_set_rowoff (print, 1, 3, true);
	r_print_set_rowoff (print, 1, 9, false);
	r_print_set_rowoff (print, 40, 77, true);
	mu_assert_eq (r_print_rowoff (print, 0), 0, "first row");
	mu_assert_eq (r_print_rowoff (print, 1), 3, "second row kept after growing");
	mu_assert_eq (r_print_rowoff (print, 40), 77, "row past the default capacity");
	int capacity = print->row_offsets_sz;
	mu_assert_true (capacity > 40, "capacity covers the last row");
	r_print_set_rowoff (print, -1, 5, true);
	r_print_set_rowoff (print, 0x40000000, 5, true);
	r_print_set_rowoff (print, INT_MAX, 5, true);
	mu_assert_eq (print->row_offsets_sz, capacity, "out of range rows do not grow the table");
	mu_assert_eq (r_print_rowoff (print, 0x40000000), UT32_MAX, "out of range row is not stored");
	mu_assert_eq (r_print_rowoff (print, INT_MAX), UT32_MAX, "last index is not stored");
	mu_assert_eq (r_print_rowoff (print, 1), 3, "rows survive ignored indexes");
	r_print_free (print);
	mu_end;
}

bool test_r_print_format_without_console(void) {
	const ut8 buf[] = { 0x2a };
	RPrint *print = r_print_new ();
	RCons cons = { 0 };
	print->consb.cb_printf = capture_format_output;
	r_strbuf_init (&format_output);
	int i;
	for (i = 0; i < 2; i++) {
		print->consb.cons = i? &cons: NULL;
		r_print_format (print, 0x1000, buf, sizeof (buf), "b field", R_PRINT_MUSTSEE, NULL, NULL);
		mu_assert_streq (r_strbuf_get (&format_output), " field : 0x00001000 = 0x2a\n", "plain format without a console context");
		r_strbuf_set (&format_output, "");
		r_print_format (print, 0x1000, buf, sizeof (buf), "b field", R_PRINT_JSON, NULL, NULL);
		mu_assert_streq (r_strbuf_get (&format_output), "[{\"name\":\"field\",\"type\":\"b\",\"offset\":4096,\"value\":42}]\n", "JSON format without a console context");
		r_strbuf_set (&format_output, "");
		char field[] = "field";
		r_print_format (print, 0x1000, buf, sizeof (buf), "b field", R_PRINT_MUSTSET, "5", field);
		mu_assert_streq (r_strbuf_get (&format_output), "wx 05 @ 0x00001000\n", "set without a core prints the command");
		r_strbuf_set (&format_output, "");
	}
	r_strbuf_fini (&format_output);
	r_print_free (print);
	mu_end;
}

bool test_r_print_format_read_at(void) {
	RPrint *print = r_print_new ();
	print->config = r_arch_config_new ();
	print->config->bits = 32;
	print->config->endian = R_SYS_ENDIAN_LITTLE;
	print->consb.cb_printf = capture_format_output;
	r_strbuf_init (&format_output);
	mu_assert_eq (r_print_format (print, 0x1000, NULL, 4, "x", R_PRINT_MUSTSEE, NULL, NULL), 0, "missing IO binding");
	RIO *io = r_io_new ();
	io->va = true;
	r_io_bind (io, &print->iob);
	mu_assert_notnull (r_io_open_at (io, "hex://051000002a414200", R_PERM_R, 0, 0x1000), "map input and string");
	mu_assert_eq (r_print_format (print, 0x1005, NULL, 4, "x", R_PRINT_MUSTSEE, NULL, NULL), 0, "reject short read");
	mu_assert_streq (r_strbuf_get (&format_output), "", "unavailable input produces no output");
	mu_assert_eq (r_print_format (print, 0x1000, NULL, 4, "s", R_PRINT_MUSTSEE, NULL, NULL), 4, "exact pointer width");
	mu_assert_streq (r_strbuf_get (&format_output), "0x00001000 = 0x00001000 -> 0x00001005 \"AB\"\n", "read string through pointer");
	r_strbuf_set (&format_output, "");
	mu_assert_eq (r_print_format (print, 0x1000, NULL, 7, "*b[3]b", R_PRINT_JSON, NULL, NULL), 7, "pointer followed by array");
	mu_assert_streq (r_strbuf_get (&format_output), "[{\"type\":\"b\",\"ptr\":true,\"offset\":4096,\"value\":65},{\"type\":\"b\",\"offset\":4100,\"values\":[42,65,66]}]\n", "restore input before parsing the next field");
	r_strbuf_set (&format_output, "");
	const ut8 pointers[] = { 5, 0x10, 0, 0, 0, 0x11, 0, 0, 42 };
	mu_assert_eq (r_print_format (print, 0x1000, pointers, sizeof (pointers), "*q*qb", R_PRINT_JSON, NULL, NULL), 9, "advance past unreadable targets");
	mu_assert_streq (r_strbuf_get (&format_output), "[{\"type\":\"q\",\"ptr\":true,\"offset\":4096,\"readerror\":true},{\"type\":\"q\",\"ptr\":true,\"offset\":4100,\"readerror\":true},{\"type\":\"b\",\"offset\":4104,\"value\":42}]\n", "short and unmapped targets preserve field offsets");
	r_strbuf_set (&format_output, "");
	mu_assert_notnull (r_io_open_at (io, "hex://082000002a4142006162636465666700", R_PERM_R, 0, 0x2000), "map a 32-bit pointer to eight bytes");
	mu_assert_eq (r_print_format (print, 0x2000, NULL, 4, "*q", R_PRINT_MUSTSEE, NULL, NULL), 4, "consume the pointer width");
	mu_assert_streq (r_strbuf_get (&format_output), "(*0x2008)0x00002000 = (qword)0x0067666564636261\n", "read the full qword");
	r_strbuf_set (&format_output, "");
	mu_assert_eq (r_print_format (print, 0x2000, NULL, 4, "*z", R_PRINT_JSON, NULL, NULL), 4, "consume the string pointer");
	mu_assert_streq (r_strbuf_get (&format_output), "[{\"type\":\"z\",\"ptr\":true,\"offset\":8192,\"value\":\"abcdefg\"}]\n", "read beyond the pointer width");
	r_strbuf_set (&format_output, "");
	r_print_format (print, 0x1003, NULL, 5, "bT", R_PRINT_MUSTSEE, NULL, NULL);
	mu_assert_streq (r_strbuf_get (&format_output), "0x00001003 = 0x00\n0x00001004 = 2a 41 42 00  ... (*AB.)\n", "preview the remaining bytes");
	r_strbuf_set (&format_output, "");
	const ut8 buf[] = { 0, 42, 65, 66, 0 };
	r_print_format (print, 0x1003, buf, sizeof (buf), "bT", R_PRINT_JSON, NULL, NULL);
	mu_assert_streq (r_strbuf_get (&format_output), "[{\"type\":\"b\",\"offset\":4099,\"value\":0},{\"type\":\"T\",\"offset\":4100,\"values\":[42,65,66,0]}]\n", "JSON preview starts at the field offset");
	r_strbuf_set (&format_output, "");
	r_print_format (print, 0x1003, buf, sizeof (buf), "b[4]X", R_PRINT_STRUCT, NULL, NULL);
	mu_assert_notnull (strstr (r_strbuf_get (&format_output), "[ 42, 65, 66, 0 ]"), "struct preview respects array bounds");
	r_strbuf_fini (&format_output);
	r_print_free (print);
	r_io_free (io);
	mu_end;
}

bool all_tests(void) {
	mu_run_test (test_r_print_bytes);
	mu_run_test (test_r_print_bytes_single);
	mu_run_test (test_r_print_hexdump_strbuf);
	mu_run_test (test_r_print_hexdump_strbuf_mask);
	mu_run_test (test_r_print_format_without_console);
	mu_run_test (test_r_print_format_read_at);
	mu_run_test (test_r_print_rowoff);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
