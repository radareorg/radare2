/* radare2 - LGPL - Copyright 2026 - Ismail Ramzi */

#include <r_bin.h>
#include "minunit.h"

#define XCOFF64_HDR_SIZE 24
#define XCOFF64_OPT_HDR_SIZE 0x78
#define XCOFF64_SYM_SIZE 18

#define IMAGE_SIZE 256
#define SYMTAB_OFF 216
#define NAMETAB_OFF (SYMTAB_OFF + XCOFF64_SYM_SIZE)

#define TEXT_START 0x10000000ULL
#define DATA_START 0x20000000ULL
#define ENTRY_VADDR 0x10000100ULL
#define TEXT_SIZE 0x1000ULL
#define TEXT_SCNPTR 0x100ULL

// minimal AIX PowerPC64 object: headers, one section, one named symbol
static RBuffer *xcoff64_image(void) {
	ut8 *bytes = calloc (1, IMAGE_SIZE);
	if (!bytes) {
		return NULL;
	}
	r_write_be16 (bytes, 0x1f7); // f_magic, XCOFF64_FILE_MACHINE_U64
	r_write_be16 (bytes + 2, 1); // f_nscns
	r_write_be64 (bytes + 8, SYMTAB_OFF); // f_symptr
	r_write_be16 (bytes + 16, XCOFF64_OPT_HDR_SIZE); // f_opthdr
	r_write_be32 (bytes + 20, 1); // f_nsyms

	ut8 *opt = bytes + XCOFF64_HDR_SIZE;
	r_write_be16 (opt, 0x10b); // magic
	r_write_be16 (opt + 2, 1); // vstamp
	r_write_be64 (opt + 8, TEXT_START);
	r_write_be64 (opt + 16, DATA_START);
	r_write_be16 (opt + 32, 1); // o_snentry
	r_write_be16 (opt + 34, 1); // o_sntext
	r_write_be64 (opt + 56, TEXT_SIZE); // tsize
	r_write_be64 (opt + 80, ENTRY_VADDR); // entry

	ut8 *scn = bytes + XCOFF64_HDR_SIZE + XCOFF64_OPT_HDR_SIZE;
	memcpy (scn, ".text", 5);
	r_write_be64 (scn + 8, TEXT_START); // s_paddr
	r_write_be64 (scn + 16, TEXT_START); // s_vaddr
	r_write_be64 (scn + 24, TEXT_SIZE); // s_size
	r_write_be64 (scn + 32, TEXT_SCNPTR); // s_scnptr
	r_write_be32 (scn + 64, 0x20); // s_flags, XCOFF_SCN_TYPE_TEXT

	ut8 *sym = bytes + SYMTAB_OFF;
	r_write_be64 (sym, ENTRY_VADDR); // n_value
	r_write_be32 (sym + 8, 0); // n_offset into the name table
	r_write_be16 (sym + 12, 1); // n_scnum
	sym[16] = 101; // n_sclass, COFF_SYM_CLASS_FUNCTION
	memcpy (bytes + NAMETAB_OFF, "main", 4);

	RBuffer *buf = r_buf_new_with_bytes (bytes, IMAGE_SIZE);
	free (bytes);
	return buf;
}

static RBin *xcoff64_open(RIO *io, RBuffer *buf) {
	RBin *bin = r_bin_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "synthetic.o";
	opt.pluginname = "xcoff64";
	if (!r_bin_open_buf (bin, buf, &opt)) {
		r_bin_free (bin);
		return NULL;
	}
	return bin;
}

// the auxiliary header field format has to cover the struct exactly
static bool test_xcoff64_opt_hdr(void) {
	RBuffer *buf = xcoff64_image ();
	mu_assert_notnull (buf, "image buffer");
	RIO *io = r_io_new ();
	RBin *bin = xcoff64_open (io, buf);
	mu_assert_notnull (bin, "load XCOFF64 object");

	RBinInfo *info = r_bin_get_info (bin);
	mu_assert_notnull (info, "binary info");
	mu_assert_streq (info->arch, "ppc", "architecture");
	mu_assert_eq (info->bits, 64, "word size");
	mu_assert_true (info->big_endian, "byte order");

	const RList *entries = r_bin_get_entries (bin);
	mu_assert_eq (r_list_length (entries), 1, "entry count");
	RBinAddr *entry = r_list_first (entries);
	mu_assert_eq (entry->vaddr, ENTRY_VADDR, "entry virtual address");
	mu_assert_eq (entry->paddr, TEXT_SCNPTR, "entry physical address");

	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	mu_assert_eq (RVecRBinSection_length (sections), 1, "section count");
	RBinSection *text = RVecRBinSection_at (sections, 0);
	mu_assert_streq (text->name, ".text", "section name");
	mu_assert_eq (text->vaddr, TEXT_START, "section virtual address");
	mu_assert_eq (text->paddr, TEXT_SCNPTR, "section physical address");
	mu_assert_eq (text->size, TEXT_SIZE, "section size");

	RVecRBinSymbol *symbols = r_bin_get_symbols_vec (bin);
	mu_assert_eq (RVecRBinSymbol_length (symbols), 1, "symbol count");
	RBinSymbol *sym = RVecRBinSymbol_at (symbols, 0);
	mu_assert_streq (r_bin_name_tostring (sym->name), "main", "symbol name");

	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

// an auxiliary header of an unknown size is not parsed at all
static bool test_xcoff64_bad_opt_hdr_size(void) {
	RBuffer *buf = xcoff64_image ();
	mu_assert_notnull (buf, "image buffer");
	r_buf_write_at (buf, 16, (const ut8 *)"\x00\x70", 2); // f_opthdr
	RIO *io = r_io_new ();
	RBin *bin = xcoff64_open (io, buf);
	if (bin) {
		const RList *entries = r_bin_get_entries (bin);
		RBinAddr *entry = r_list_first (entries);
		mu_assert_eq (entry? entry->vaddr: 0, 0, "no entry from an unread header");
		r_bin_free (bin);
	}
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

int main(int argc, char **argv) {
	mu_run_test (test_xcoff64_opt_hdr);
	mu_run_test (test_xcoff64_bad_opt_hdr_size);
	return tests_passed != tests_run;
}
