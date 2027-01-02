#include <r_util.h>
#include <r_userconf.h>
#include "minunit.h"
#include <r_bin.h>
#include <r_muta.h>
#include "../../libr/bin/format/mach0/coresymbolication.h"
#include "../../libr/bin/format/pe/pe.h"

//TODO test r_str_chop_path

static bool test_swift_resume_roles(void) {
	mu_assert_eq (r_bin_demangle_swift_roles ("_$s4Demo5StoreC4loadyyYaKF"), R_BIN_SWIFT_ROLE_SELF, "async method entry");
	mu_assert_eq (r_bin_demangle_swift_roles ("_$s4Demo5StoreC4loadyyYaKFTQ0_"), 0, "await resume");
	mu_assert_eq (r_bin_demangle_swift_roles ("$s4Demo5StoreC4loadyyYaKFTY12_Tm"), 0, "merged suspend resume");
	mu_assert_eq (r_bin_demangle_swift_roles ("$s4Demo5StoreC4loadyyYaKFTY_"), 0, "zero index");
	mu_assert_eq (r_bin_demangle_swift_roles ("$s4Demo5StoreC4loadyyYaKFTQ0_TA"), R_BIN_SWIFT_ROLE_ANY, "partial apply forwarder");
	mu_assert_eq (r_bin_demangle_swift_roles ("$s4Demo5StoreC4loadyyYaKFTQx_"), R_BIN_SWIFT_ROLE_ANY, "invalid index");
	mu_end;
}

static bool test_swift_nominal_typerefs(void) {
	const ut8 registrar[] = "11Observation0A9RegistrarVMn";
	const ut8 result[] = "6Speech0A11TranscriberC6ResultV";
	mu_assert_streq_free (r_bin_demangle_swift_typeref (registrar, sizeof (registrar) - 3, 0, NULL, NULL), "Observation.ObservationRegistrar", "descriptor without Mn suffix");
	mu_assert_streq_free (r_bin_demangle_swift_typeref (result, sizeof (result) - 1, 0, NULL, NULL), "Speech.SpeechTranscriber.Result", "substituted parent name");
	mu_end;
}

static bool test_swift_concurrency_typerefs(void) {
	const ut8 task[] = "ScTyyts5NeverOGSg";
	const ut8 throwing[] = "ScTy10Foundation3URLVs5Error_pGSg";
	const ut8 continuation[] = "ScCySis5NeverOG";
	const ut8 actor[] = "SbyYbScMYcc";
	const ut8 truncated[] = "Sc";
	mu_assert_streq_free (r_bin_demangle_swift_typeref (task, sizeof (task) - 1, 0, NULL, NULL), "Swift.Task<(), Swift.Never>?", "optional task and its failure type");
	mu_assert_streq_free (r_bin_demangle_swift_typeref (throwing, sizeof (throwing) - 1, 0, NULL, NULL), "Swift.Task<Foundation.URL, Swift.Error>?", "existential failure type keeps the enclosing task");
	mu_assert_streq_free (r_bin_demangle_swift_typeref (continuation, sizeof (continuation) - 1, 0, NULL, NULL), "Swift.CheckedContinuation<Swift.Int, Swift.Never>", "continuation type arguments");
	mu_assert_streq_free (r_bin_demangle_swift_typeref (actor, sizeof (actor) - 1, 0, NULL, NULL), "@Swift.MainActor () -> Swift.Bool", "the actor qualifies the function");
	mu_assert_null (r_bin_demangle_swift_typeref (truncated, sizeof (truncated) - 1, 0, NULL, NULL), "missing concurrency substitution");
	mu_end;
}

static RVecRBinReloc *test_plugin_relocs(RBinFile *bf) {
	return bf->bo->bin_obj;
}

static bool test_r_bin_reloc_order(void) {
	const struct {
		ut64 addresses[6];
		ut64 order[6];
	} cases[] = {
		{ { 1, 2, 2, 3, 4, 5 }, { 0, 1, 2, 3, 4, 5 } },
		{ { 1, 3, 3, 2, 3, 4 }, { 0, 3, 1, 2, 4, 5 } },
		{ { 2, 3, 4, 5, 6, 1 }, { 5, 0, 1, 2, 3, 4 } },
		{ { 3, 1, 4, 2, 3, 1 }, { 1, 5, 3, 0, 4, 2 } },
	};
	RBin bin = { .filter_rules = R_BIN_REQ_RELOCS };
	RBinPlugin plugin = { .relocs = test_plugin_relocs };
	RBinFile bf = { .rbin = &bin };
	size_t i, j;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		RVecRBinReloc *relocs = RVecRBinReloc_new ();
		RBinObject bo = { .plugin = &plugin, .bin_obj = relocs };
		for (j = 0; j < R_ARRAY_SIZE (cases[i].addresses); j++) {
			RBinReloc *r = RVecRBinReloc_emplace_back (relocs);
			r->vaddr = cases[i].addresses[j];
			r->paddr = j;
		}
		mu_assert_true (r_bin_object_set_items (&bf, &bo), "load plugin relocations");
		mu_assert_eq (RVecRBinReloc_length (bo.relocs), R_ARRAY_SIZE (cases[i].order), "relocation count");
		for (j = 0; j < R_ARRAY_SIZE (cases[i].order); j++) {
			mu_assert_eq (RVecRBinReloc_at (bo.relocs, j)->paddr, cases[i].order[j], "stable relocation order");
		}
		RVecRBinReloc_free (bo.relocs);
	}
	mu_end;
}

bool test_r_bin_symbol_physical_fallback(void) {
	RBinInfo info = {0};
	RBinObject object = {0};
	RBinFile file = {0};
	RBinSymbol symbol = {0};
	object.info = &info;
	file.bo = &object;
	symbol.vaddr = UT64_MAX;
	symbol.paddr = 0xf8;
	mu_assert_eq (r_bin_file_get_symbol_vaddr (&file, &symbol), 0xf8, "physical-only symbol keeps its file offset");
	symbol.paddr = UT64_MAX;
	object.baddr = 0x1000;
	object.baddr_shift = 0x1000 - 0x08000000;
	info.has_va = true;
	mu_assert_eq (r_bin_file_get_symbol_vaddr (&file, &symbol), UT64_MAX, "unplaced symbol stays addressless under a load bias");
	mu_end;
}

bool test_r_bin(void) {
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	bool res = r_bin_open (bin, "bins/elf/ioli/crackme0x00", &opt);
	mu_assert ("crackme0x00 binary could not be opened", res);

	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	// XXX this is wrong, because its returning the sections and the segments, we need another api here
	mu_assert_eq (RVecRBinSection_length (sections), 39, "r_bin_get_sections_vec");

	r_bin_free (bin);
	r_io_free (io);
	mu_end;
}

bool test_r_bin_plan9_symbol_names(void) {
	const ut8 symbols[] =
		"\x00\x00\x00\x01" "f" "old.c\0"
		"\x00\x00\x00\x01" "f" "test.c\0"
		"\x00\x00\x00\x00" "f" "ignored\0"
		"\x00\x00\x00\x01" "z" "\0\x00\x01\x00\x00"
		"\x00\x00\x00\x00" "z" "\0\x00\x00"
		"\x00\x00\x00\x07" "a" "skipped\0"
		"\x00\x00\x10\x20" "T" "text\0"
		"\x00\x00\x20\x00" "D" "data\0";
	ut8 bytes[32 + sizeof (symbols) - 1] = {0};
	r_write_be32 (bytes, 0x1eb);
	r_write_be32 (bytes + 20, 0x1020);
	memcpy (bytes + 32, symbols, sizeof (symbols) - 1);
	int i;
	for (i = 0; i < 3; i++) {
		size_t size = sizeof (bytes) - (i == 2? 1: 0);
		r_write_be32 (bytes + 16, size - 32);
		r_write_be32 (bytes + 28, i == 1? 1: 0);
		RBuffer *buf = r_buf_new_with_bytes (bytes, size);
		mu_assert_notnull (buf, "Plan 9 symbol buffer");
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		RBinFileOptions opt = {0};
		r_bin_file_options_init (&opt, -1, 0, 0, 0);
		opt.filename = "symbols.p9";
		opt.pluginname = "p9";
		mu_assert_true (r_bin_open_buf (bin, buf, &opt), "Plan 9 symbols could not be opened");
		RVecRBinSymbol *bin_symbols = r_bin_get_symbols_vec (bin);
		mu_assert_notnull (bin_symbols, "Plan 9 symbols");
		mu_assert_eq (RVecRBinSymbol_length (bin_symbols), i == 2? 1: 2, "Plan 9 symbol count");
		RBinSymbol *symbol = RVecRBinSymbol_at (bin_symbols, 0);
		mu_assert_streq (symbol->name->oname, "text", "Plan 9 text symbol name survives cleanup");
		mu_assert_eq (symbol->vaddr, 0x1020, "Plan 9 text symbol address");
		if (i != 2) {
			symbol = RVecRBinSymbol_at (bin_symbols, 1);
			mu_assert_streq (symbol->name->oname, "data", "Plan 9 data symbol name survives cleanup");
			mu_assert_eq (symbol->vaddr, 0x2000, "Plan 9 data symbol address");
		}
		r_bin_free (bin);
		r_io_free (io);
		r_unref (buf);
	}
	mu_end;
}

enum { P9_ROOT = 1, P9_A_C, P9_B_H, P9_C_H };

typedef struct {
	ut32 line; // global line where the entry starts
	ut8 file; // P9_A_C, P9_B_H, P9_C_H, or 0 to end the included file
} Plan9Hist;

// Plan 9 386 a.out with one source history attached to its text symbol at
// 0x1020, followed by a pc/line table starting at that address
static RBuffer *plan9_history_binary(const Plan9Hist *hist, size_t count, const ut8 *pcline, ut32 pcsz) {
	const char *names[] = { "/", "a.c", "b.h", "c.h" };
	// header, names of up to 9 bytes, entries of up to 12, the text symbol
	ut8 *bytes = calloc (1, 32 + R_ARRAY_SIZE (names) * 9 + count * 12 + 10 + pcsz);
	if (!bytes) {
		return NULL;
	}
	ut8 *p = bytes + 32;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (names); i++) {
		r_write_be32 (p, i + 1);
		p[4] = 'f';
		memcpy (p + 5, names[i], strlen (names[i]));
		p += 5 + strlen (names[i]) + 1;
	}
	for (i = 0; i < count; i++) {
		// a zero byte, then the name indexes of "/" and the file up to a zero
		r_write_be32 (p, hist[i].line);
		p[4] = 'z';
		if (hist[i].file) {
			r_write_be16 (p + 6, P9_ROOT);
			r_write_be16 (p + 8, hist[i].file);
		}
		p += hist[i].file? 12: 8;
	}
	r_write_be32 (p, 0x1020);
	memcpy (p + 4, "Tmain", 5);
	p += 10;
	const ut32 syms = p - bytes - 32;
	memcpy (p, pcline, pcsz);
	p += pcsz;
	r_write_be32 (bytes, 0x1eb);
	r_write_be32 (bytes + 16, syms);
	r_write_be32 (bytes + 20, 0x1020);
	r_write_be32 (bytes + 28, pcsz);
	RBuffer *buf = r_buf_new_with_bytes (bytes, p - bytes);
	free (bytes);
	return buf;
}

static RBin *plan9_open(RBuffer *buf, RIO *io) {
	RBin *bin = r_bin_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "history.p9";
	opt.pluginname = "p9";
	if (!r_bin_open_buf (bin, buf, &opt)) {
		r_bin_free (bin);
		return NULL;
	}
	return bin;
}

static char *plan9_addrline(RBin *bin, ut64 addr) {
	const RBinAddrline *al = r_bin_addrline_get (bin, addr);
	return al? r_str_newf ("%s:%u", r_bin_addrline_str (bin, al->file), al->line): strdup ("<none>");
}

bool test_r_bin_plan9_history_lines(void) {
	const Plan9Hist hist[] = {
		{ 1, P9_A_C },
		{ 3, P9_B_H },
		{ 5, P9_C_H },
		{ 8, 0 },
		{ 10, 0 },
		{ 20, 0 },
	};
	// lines 1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 20 and 21
	const ut8 pcline[] = { 1, 1, 1, 1, 1, 1, 2, 1, 1, 2, 8, 1 };
	const char *expected[] = {
		"/a.c:1", "/a.c:2", "/a.c:3", "/b.h:2", "/b.h:3", "/c.h:2",
		"/c.h:4", "/b.h:4", "/b.h:5", "/a.c:5", "/a.c:13", "<none>",
	};
	RBuffer *buf = plan9_history_binary (hist, R_ARRAY_SIZE (hist), pcline, sizeof (pcline));
	mu_assert_notnull (buf, "Plan 9 history buffer");
	RIO *io = r_io_new ();
	RBin *bin = plan9_open (buf, io);
	mu_assert_notnull (bin, "Plan 9 history binary could not be opened");
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (expected); i++) {
		mu_assert_streq_free (plan9_addrline (bin, 0x1020 + i), expected[i], "source history file and line");
	}
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_plan9_history_end(void) {
	// eight entries fill the first allocation of the history vector, and the
	// last include never ends, so the walk runs into the end of the vector
	const Plan9Hist hist[] = {
		{ 1, P9_A_C },
		{ 2, P9_B_H },
		{ 3, 0 },
		{ 4, P9_C_H },
		{ 5, 0 },
		{ 6, P9_B_H },
		{ 7, 0 },
		{ 8, P9_C_H },
	};
	// line 100 at 0x1020, past every entry of the history
	const ut8 pcline[] = { 0, 0, 0, 0, 100 };
	RBuffer *buf = plan9_history_binary (hist, R_ARRAY_SIZE (hist), pcline, sizeof (pcline));
	mu_assert_notnull (buf, "Plan 9 history buffer");
	RIO *io = r_io_new ();
	RBin *bin = plan9_open (buf, io);
	mu_assert_notnull (bin, "Plan 9 history binary could not be opened");
	mu_assert_streq_free (plan9_addrline (bin, 0x1020), "<unknown>:93", "line past the end of the history");
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_plan9_history_depth(void) {
	// includes nested deeper than the stack could recurse, none of them ended
	const size_t count = 1 << 18;
	Plan9Hist *hist = R_NEWS0 (Plan9Hist, count);
	mu_assert_notnull (hist, "Plan 9 history entries");
	hist[0].line = 1;
	hist[0].file = P9_A_C;
	size_t i;
	for (i = 1; i < count; i++) {
		hist[i].line = i + 1;
		hist[i].file = (i & 1)? P9_B_H: P9_C_H;
	}
	// line 3 at 0x1020, then line count + 100 at 0x1021
	ut8 pcline[6] = { 3, 0 };
	r_write_be32 (pcline + 2, count + 97);
	RBuffer *buf = plan9_history_binary (hist, count, pcline, sizeof (pcline));
	free (hist);
	mu_assert_notnull (buf, "Plan 9 history buffer");
	RIO *io = r_io_new ();
	RBin *bin = plan9_open (buf, io);
	mu_assert_notnull (bin, "Plan 9 history binary could not be opened");
	mu_assert_streq_free (plan9_addrline (bin, 0x1020), "/b.h:2", "line in the first include");
	mu_assert_streq_free (plan9_addrline (bin, 0x1021), "<unknown>:101", "line past the deepest include");
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_mach0_chained_fixups(void) {
	const char *path = "bins/mach0/hello-macos-arm64-chained";
	int i;
	for (i = 0; i < 2; i++) {
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		mu_assert_null (io->desc, "Mach-O load starts without a selected I/O descriptor");
		RBinFileOptions opt = {0};
		r_bin_file_options_init (&opt, -1, 0, 0, 0);
		opt.filename = path;
		RBuffer *buf = NULL;
		bool opened;
		if (i) {
			buf = r_buf_new_file (path, O_RDONLY, 0);
			mu_assert_notnull (buf, "Mach-O input buffer");
			opened = r_bin_open_buf (bin, buf, &opt);
		} else {
			opened = r_bin_open (bin, path, &opt);
		}
		mu_assert_true (opened, "Mach-O with chained fixups could not be opened");
		RBinFile *bf = r_bin_cur (bin);
		mu_assert_notnull (bf, "Mach-O binfile");
		mu_assert_notnull (bf->buf, "Mach-O load retains its buffer");
		ut8 bytes[8];
		mu_assert_eq (r_buf_read_at (bf->buf, 0, bytes, 4), 4, "Read Mach-O header");
		mu_assert_eq (r_read_le32 (bytes), 0xfeedfacf, "Mach-O header is intact");
		mu_assert_eq (r_buf_read_at (bf->buf, 0x8158, bytes, sizeof (bytes)), sizeof (bytes), "Read chained rebase");
		mu_assert_eq (r_read_le64 (bytes), 0x100003bfcULL, "Chained rebase resolves its target");
		mu_assert_eq (r_buf_read_at (bf->buf, 0x80f8, bytes, sizeof (bytes)), sizeof (bytes), "Read chained bind");
		mu_assert_eq (r_read_le64 (bytes), 0, "Chained bind is cleared in the rebased buffer");
		if (buf) {
			mu_assert_eq (r_buf_read_at (buf, 0x8158, bytes, sizeof (bytes)), sizeof (bytes), "Read original chained pointer");
			mu_assert_eq (r_read_le64 (bytes), 0x0010000000003bfcULL, "Rebasing preserves the input buffer");
		}
		r_bin_free (bin);
		r_io_free (io);
		r_unref (buf);
	}
	mu_end;
}

static bool bin_is_jni(const char *path) {
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	bool is_jni = r_bin_open (bin, path, &opt)
		&& bin->cur && bin->cur->bo && bin->cur->bo->info
		&& R_VPACK_HAS (bin->cur->bo->langs, R_BIN_LANG_JNI)
		&& bin->cur->bo->info->lang
		&& !strcmp (bin->cur->bo->info->lang, "jni");
	r_bin_free (bin);
	r_io_free (io);
	return is_jni;
}

bool test_r_bin_jni_language(void) {
	mu_assert_true (bin_is_jni ("bins/elf/analysis/libsimplejni.so"),
		"JNI_OnLoad identifies a JNI binary");
	mu_assert_true (bin_is_jni ("bins/elf/jni/jniO2-arm64"),
		"Java_ exports identify a JNI binary");
	mu_end;
}

bool test_r_bin_languages(void) {
	RBinInfo info = { .rclass = "mach0" };
	RBinObject bo = { .info = &info };
	RBinFile bf = { .bo = &bo };
	RVecRBinImport_init (&bo.imports_vec);
	RBinSymbol c_symbol = { .attr.lang = R_BIN_LANG_C };
	RBinSymbol rust_symbol = { .attr.lang = R_BIN_LANG_RUST };
	r_bin_file_add_language (&bf, c_symbol.attr.lang);
	char *demangled = r_bin_demangle (&bf, NULL, "_RNvNtCs1234_7mycrate3foo3bar", 0, false);
	mu_assert_notnull (demangled, "valid Rust symbol is demangled");
	free (demangled);

	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_C), "binary contains C");
	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_RUST), "binary contains Rust");
	mu_assert_eq (c_symbol.attr.lang, R_BIN_LANG_C, "C symbol has one language");
	mu_assert_eq (rust_symbol.attr.lang, R_BIN_LANG_RUST, "Rust symbol has one language");
	bo.langs = r_bin_load_languages (&bf);
	mu_assert_streq (info.lang, "rust", "primary language is independent of pack order");

	RBinImport objc_import = { .name = r_bin_name_new ("objc_msgSend") };
	RVecRBinImport_push_back (&bo.imports_vec, &objc_import);
	bo.langs = r_bin_load_languages (&bf);
	mu_assert_streq (info.lang, "objc", "Objective-C is the primary binary language");
	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_OBJC), "binary contains Objective-C");
	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_C), "binary retains C symbol language");
	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_RUST), "binary retains Rust symbol language");

	info.lang = "swift";
	r_bin_file_add_language (&bf, R_BIN_LANG_SWIFT);
	bo.langs = r_bin_load_languages (&bf);
	mu_assert_streq (info.lang, "swift", "Objective-C membership does not override Swift primary");
	mu_assert_true (R_VPACK_HAS (bo.langs, R_BIN_LANG_OBJC), "mixed Swift binary retains Objective-C");

	RVecRBinImport_fini (&bo.imports_vec);
	mu_end;
}

bool test_r_bin_function_kind_attributes(void) {
	char *attrs = r_bin_attr_tostring (R_BIN_ATTR_ASYNC | R_BIN_ATTR_GENERATOR | R_BIN_ATTR_DESTRUCTOR, false);
	mu_assert_streq (attrs, "async generator destructor", "function kind attributes");
	free (attrs);
	mu_end;
}

static RBuffer *pebble_resource_pack(ut32 table_size) {
	size_t content_start = 12 + table_size * 16;
	const ut8 content[] = "ICONfont-data";
	size_t size = content_start + sizeof (content) - 1;
	ut8 *bytes = calloc (1, size);
	if (!bytes) {
		return NULL;
	}
	r_write_le32 (bytes, 2);
	r_write_le32 (bytes + 4, 0x11223344);
	r_write_le32 (bytes + 8, 0);
	r_write_le32 (bytes + 12, 1);
	r_write_le32 (bytes + 16, 0);
	r_write_le32 (bytes + 20, 4);
	r_write_le32 (bytes + 24, 0xaabbccdd);
	r_write_le32 (bytes + 28, 2);
	r_write_le32 (bytes + 32, 4);
	r_write_le32 (bytes + 36, sizeof (content) - 5);
	r_write_le32 (bytes + 40, 0x55667788);
	memcpy (bytes + content_start, content, sizeof (content) - 1);
	RBuffer *buf = r_buf_new_with_bytes (bytes, size);
	free (bytes);
	return buf;
}

bool test_r_bin_pebble_resources(void) {
	RBuffer *buf = pebble_resource_pack (256);
	mu_assert_notnull (buf, "Pebble resource pack allocation");
	RBin *bin = r_bin_new ();
	RBinFile probe = {0};
	probe.file = "app_resources.pbpack";
	RBinPlugin *plugin = r_bin_get_binplugin_by_buffer (bin, &probe, buf);
	mu_assert_true (plugin && !strcmp (plugin->meta.name, "pebble"), "Pebble application resource pack detection");
	RBuffer *system_buf = pebble_resource_pack (512);
	mu_assert_notnull (system_buf, "Pebble system resource pack allocation");
	probe.file = "system_resources.pbpack";
	plugin = r_bin_get_binplugin_by_buffer (bin, &probe, system_buf);
	mu_assert_true (plugin && !strcmp (plugin->meta.name, "pebble"), "Pebble system resource pack detection");
	r_unref (system_buf);
	RBuffer *invalid_buf = pebble_resource_pack (256);
	mu_assert_notnull (invalid_buf, "Invalid Pebble resource pack allocation");
	ut8 invalid_offset[4];
	r_write_le32 (invalid_offset, UT32_MAX);
	r_buf_write_at (invalid_buf, 16, invalid_offset, sizeof (invalid_offset));
	probe.file = "invalid.pbpack";
	plugin = r_bin_get_binplugin_by_buffer (bin, &probe, invalid_buf);
	mu_assert_false (plugin && !strcmp (plugin->meta.name, "pebble"), "Reject out-of-bounds Pebble resource");
	r_unref (invalid_buf);
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "app_resources.pbpack";
	bool opened = r_bin_open_buf (bin, buf, &opt);
	mu_assert_true (opened, "Pebble resource pack could not be opened");

	RBinFile *bf = r_bin_cur (bin);
	mu_assert_notnull (bf, "Pebble resource pack binfile");
	RVecRBinResource *resources = r_bin_file_get_resources (bf);
	mu_assert_notnull (resources, "Pebble resources");
	mu_assert_eq (RVecRBinResource_length (resources), 2, "Pebble resource count");
	RBinResource *resource = RVecRBinResource_at (resources, 0);
	mu_assert_streq (resource->name, "1", "Pebble resource id name");
	mu_assert_streq (resource->type, "RESOURCE", "Pebble resource type");
	mu_assert_eq (resource->paddr, 4108, "Pebble resource physical address");
	mu_assert_eq (resource->size, 4, "Pebble resource size");

	RBuffer *data = r_bin_file_get_resource_data (bf, resource, false);
	mu_assert_notnull (data, "Pebble resource data");
	ut8 bytes[4];
	mu_assert_eq (r_buf_read_at (data, 0, bytes, sizeof (bytes)), sizeof (bytes), "Read Pebble resource data");
	mu_assert_memeq (bytes, (const ut8 *)"ICON", sizeof (bytes), "Pebble resource contents");
	r_unref (data);

	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	mu_assert_eq (RVecRBinSection_length (sections), 3, "Pebble resource pack sections");
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_pe_version_resource_ownership(void) {
	size_t size;
	ut8 *bytes = (ut8 *)r_file_slurp ("bins/pe/version_std.exe", &size);
	mu_assert_notnull (bytes, "Read PE version fixture");
	mu_assert_true (size >= 0x218, "PE resource directory entry fits");
	// Redirect the VERSION directory to repeated references to the existing data entry.
	r_write_le32 (bytes + 0x214, 0x80000000 | (size - 0x200));
	RBuffer *buf = r_buf_new_with_bytes (bytes, size);
	free (bytes);
	mu_assert_notnull (buf, "PE version resource buffer");
	ut8 directory[16 + 64 * 8] = {0};
	r_write_le16 (directory + 14, 64);
	int i;
	for (i = 0; i < 64; i++) {
		r_write_le32 (directory + 16 + i * 8, i);
		r_write_le32 (directory + 20 + i * 8, 0x48);
	}
	mu_assert_true (r_buf_append_bytes (buf, directory, sizeof (directory)), "Append VERSION directory");
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "versions.exe";
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "Open repeated VERSION resources");
	RBinFile *bf = r_bin_cur (bin);
	mu_assert_notnull (bf, "PE binfile");
	RVecRBinResource *resources = r_bin_file_get_resources (bf);
	mu_assert_notnull (resources, "PE resources");
	mu_assert_eq (RVecRBinResource_length (resources), 64, "All VERSION resources parsed");
	Sdb *info = sdb_ns (bf->sdb, "info", false);
	Sdb *versions = sdb_ns (info, "vs_version_info", false);
	mu_assert_notnull (versions, "VERSION namespace");
	Sdb *version = sdb_ns (versions, "VS_VERSIONINFO0", false);
	Sdb *fixed = sdb_ns (version, "fixed_file_info", false);
	mu_assert_eq (sdb_num_get (fixed, "Signature", 0), 0xfeef04bd, "VERSION contents preserved");
	int refs = versions->refs;
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_assert_eq (refs, 1, "VERSION tree owned only by its parent namespace");
	mu_end;
}

static RBuffer *le_resource_binary(bool is_le) {
	const ut32 object_table = 0xb0;
	const ut32 page_table = object_table + 48;
	const ut32 resource_table = page_table + (is_le? 8: 16);
	const ut32 resident_table = resource_table + 28;
	const ut32 data_pages = 0x200;
	ut8 *bytes = calloc (1, 0x300);
	if (!bytes) {
		return NULL;
	}
	memcpy (bytes, is_le? "LE": "LX", 2);
	r_write_le16 (bytes + 8, 2);
	r_write_le16 (bytes + 10, 1);
	r_write_le32 (bytes + 0x14, 1);
	r_write_le32 (bytes + 0x28, 0x100);
	r_write_le32 (bytes + 0x2c, is_le? 0x100: 0);
	r_write_le32 (bytes + 0x40, object_table);
	r_write_le32 (bytes + 0x44, 2);
	r_write_le32 (bytes + 0x48, page_table);
	r_write_le32 (bytes + 0x50, resource_table);
	r_write_le32 (bytes + 0x54, 2);
	r_write_le32 (bytes + 0x58, resident_table);
	r_write_le32 (bytes + 0x80, data_pages);
	r_write_le32 (bytes + object_table, 0x100);
	r_write_le32 (bytes + object_table + 8, 1);
	r_write_le32 (bytes + object_table + 12, 1);
	r_write_le32 (bytes + object_table + 16, 1);
	r_write_le32 (bytes + object_table + 24, 0x100);
	r_write_le32 (bytes + object_table + 28, 0x1000);
	r_write_le32 (bytes + object_table + 32, 9);
	r_write_le32 (bytes + object_table + 36, 2);
	r_write_le32 (bytes + object_table + 40, 1);
	if (is_le) {
		bytes[page_table + 3] = 3;
		bytes[page_table + 6] = 1;
	} else {
		r_write_le16 (bytes + page_table + 6, 3);
		r_write_le16 (bytes + page_table + 12, 0x100);
	}
	r_write_le16 (bytes + resource_table, 2);
	r_write_le16 (bytes + resource_table + 2, 7);
	r_write_le32 (bytes + resource_table + 4, 4);
	r_write_le16 (bytes + resource_table + 8, 2);
	r_write_le32 (bytes + resource_table + 10, 0x20);
	r_write_le16 (bytes + resource_table + 14, 5);
	r_write_le16 (bytes + resource_table + 16, 3);
	r_write_le32 (bytes + resource_table + 18, 6);
	r_write_le16 (bytes + resource_table + 22, 2);
	r_write_le32 (bytes + resource_table + 24, 0x30);
	memcpy (bytes + data_pages + 0x20, "ICON", 4);
	memcpy (bytes + data_pages + 0x30, "hello", 6);
	RBuffer *buf = r_buf_new_with_bytes (bytes, 0x300);
	free (bytes);
	return buf;
}

bool test_r_bin_le_resources(void) {
	int i;
	for (i = 0; i < 2; i++) {
		RBuffer *buf = le_resource_binary (i == 0);
		mu_assert_notnull (buf, "LE/LX allocation");
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		RBinFileOptions opt = {0};
		r_bin_file_options_init (&opt, -1, 0, 0, 0);
		opt.filename = i == 0? "resources.le": "resources.lx";
		mu_assert_true (r_bin_open_buf (bin, buf, &opt), "LE/LX resource binary open");
		RBinFile *bf = r_bin_cur (bin);
		mu_assert_notnull (bf, "LE/LX resource binfile");
		RVecRBinResource *resources = r_bin_file_get_resources (bf);
		mu_assert_notnull (resources, "LE/LX resources");
		mu_assert_eq (RVecRBinResource_length (resources), 2, "LE/LX resource count");
		RBinResource *resource = RVecRBinResource_at (resources, 0);
		mu_assert_streq (resource->name, "7", "LE/LX resource name ID");
		mu_assert_streq (resource->type, "BITMAP", "LE/LX resource type");
		mu_assert_eq (resource->id, 7, "LE/LX resource ID");
		mu_assert_eq (resource->type_id, 2, "LE/LX resource type ID");
		mu_assert_eq (resource->paddr, 0x220, "LE/LX resource physical address");
		mu_assert_eq (resource->vaddr, 0x1020, "LE/LX resource virtual address");
		mu_assert_eq (resource->size, 4, "LE/LX resource size");
		RBuffer *data = r_bin_file_get_resource_data (bf, resource, false);
		mu_assert_notnull (data, "LE/LX resource data");
		ut8 bytes[4];
		mu_assert_eq (r_buf_read_at (data, 0, bytes, sizeof (bytes)), sizeof (bytes), "Read LE/LX resource data");
		mu_assert_memeq (bytes, (const ut8 *)"ICON", sizeof (bytes), "LE/LX resource contents");
		r_unref (data);
		r_bin_free (bin);
		r_io_free (io);
		r_unref (buf);
	}
	mu_end;
}

static RBuffer *decode_resource(const ut8 *data, size_t size, const char *encoding, bool decode) {
	RBinFile bf = { .buf = r_buf_new_with_bytes (data, size) };
	if (!bf.buf) {
		return NULL;
	}
	RBinResource resource = { .encoding = (char *)encoding, .size = size };
	RBuffer *decoded = r_bin_file_get_resource_data (&bf, &resource, decode);
	r_unref (bf.buf);
	return decoded;
}

static RBuffer *external_resource_data(RBinFile *bf, const RBinResource *resource) {
	(void)bf;
	return resource->index? NULL
		: r_buf_new_with_bytes ((const ut8 *)"SIDE", 4);
}

bool test_r_bin_external_resource_data(void) {
	RBinPlugin plugin = {
		.get_resource_data = external_resource_data,
	};
	RBinObject bo = {
		.plugin = &plugin,
	};
	RBinFile bf = {
		.bo = &bo,
		.buf = r_buf_new_with_bytes ((const ut8 *)"MAIN", 4),
	};
	RBinResource resource = {
		.size = 4,
	};
	RBuffer *data = r_bin_file_get_resource_data (&bf, &resource, false);
	mu_assert_notnull (data, "External resource data");
	ut8 bytes[4];
	mu_assert_eq (r_buf_read_at (data, 0, bytes, sizeof (bytes)),
		sizeof (bytes), "Read external resource data");
	mu_assert_memeq (bytes, (const ut8 *)"SIDE", sizeof (bytes),
		"External resolver must override the main file");
	r_unref (data);
	resource.index = 1;
	data = r_bin_file_get_resource_data (&bf, &resource, false);
	mu_assert_null (data, "External resolver failure must not fall back");
	r_unref (bf.buf);
	mu_end;
}

bool test_r_bin_resource_decoding(void) {
	const char base64[] = "aGVsbG8";
	const char data_uri[] = "data:image/png;charset=utf-8;base64,iVBORw0KGgo=";
	const char plain_uri[] = "data:text/plain,hello";
	const char escaped_uri[] = "data:text/plain,hello%20world%00x";
	const ut8 hello[] = "hello";
	const ut8 png[] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };
	const ut8 escaped[] = { 'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd', 0, 'x' };
	const ut8 lz4[] = { 0x50, 'h', 'e', 'l', 'l', 'o' };
#if WANT_ZIP
	const ut8 gzip[] = {
		0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07,
		0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00,
		0x00
	};
#endif
	const ut8 utf16[][10] = {
		{ 0xff, 0xfe, 'r', 0, '2', 0, 0x3c, 0xd8, 0xb8, 0xdf },
		{ 0xfe, 0xff, 0, 'r', 0, '2', 0xd8, 0x3c, 0xdf, 0xb8 }
	};
	const ut8 utf8[] = "r2\xf0\x9f\x8e\xb8";
	typedef struct {
		const ut8 *data;
		size_t size;
		const char *encoding;
		bool decode;
		const ut8 *expected;
		size_t expected_size;
	} ResourceDecodeTest;
	const ResourceDecodeTest tests[] = {
		{ (const ut8 *)base64, sizeof (base64) - 1, "base64", false, (const ut8 *)base64, sizeof (base64) - 1 },
		{ (const ut8 *)base64, sizeof (base64) - 1, "base64", true, hello, sizeof (hello) - 1 },
		{ (const ut8 *)data_uri, sizeof (data_uri) - 1, "data-uri", true, png, sizeof (png) },
		{ (const ut8 *)plain_uri, sizeof (plain_uri) - 1, "data-uri", true, hello, sizeof (hello) - 1 },
		{ (const ut8 *)escaped_uri, sizeof (escaped_uri) - 1, "data-uri", true, escaped, sizeof (escaped) },
		{ lz4, sizeof (lz4), "lz4", true, hello, sizeof (hello) - 1 },
#if WANT_ZIP
		{ gzip, sizeof (gzip), "gzip", true, hello, sizeof (hello) - 1 },
#endif
		{ utf16[0], sizeof (utf16[0]), "utf16le", true, utf8, sizeof (utf8) - 1 },
		{ utf16[1], sizeof (utf16[1]), "utf16", true, utf8, sizeof (utf8) - 1 },
	};
	ut8 bytes[16];
	int i;
	for (i = 0; i < R_ARRAY_SIZE (tests); i++) {
		const ResourceDecodeTest *test = &tests[i];
		RBuffer *data = decode_resource (test->data, test->size, test->encoding, test->decode);
		mu_assert_notnull (data, "Resource decoding");
		mu_assert_eq (r_buf_size (data), test->expected_size, "Decoded resource size");
		mu_assert_eq (r_buf_read_at (data, 0, bytes, test->expected_size), test->expected_size, "Read decoded resource");
		mu_assert_memeq (bytes, test->expected, test->expected_size, "Decoded resource contents");
		r_unref (data);
	}
	mu_end;
}

static ut8 *extract_test_resource(bool raw, size_t *size) {
	const char encoded[] = "aGVsbG8";
	RBin bin = { 0 };
	bin.options.resraw = raw;
	RBinObject bo = { .resources_loaded = true };
	RVecRBinResource_init (&bo.resources_vec);
	RBinFile bf = {
		.rbin = &bin,
		.bo = &bo,
		.buf = r_buf_new_with_bytes ((const ut8 *)encoded, sizeof (encoded) - 1),
	};
	RBinResource *resource = RVecRBinResource_emplace_back (&bo.resources_vec);
	resource->name = strdup ("test");
	resource->type = strdup ("DATA");
	resource->encoding = strdup ("base64");
	resource->size = sizeof (encoded) - 1;
	resource->id = UT64_MAX;
	resource->type_id = UT32_MAX;
	resource->named = true;
	char *dir = r_file_temp (raw? "r2-bin-resource-raw": "r2-bin-resource-decoded");
	ut8 *result = NULL;
	if (dir && r_bin_file_extract_resources (&bf, dir)) {
		char *file = r_str_newf ("%s%sresource_DATA_named_0.bin", dir, R_SYS_DIR);
		result = (ut8 *)r_file_slurp (file, size);
		free (file);
	}
	if (dir) {
		r_file_rm_rf (dir);
	}
	free (dir);
	r_unref (bf.buf);
	RVecRBinResource_fini (&bo.resources_vec);
	return result;
}

bool test_r_bin_resource_raw_extraction(void) {
	size_t size = 0;
	ut8 *data = extract_test_resource (false, &size);
	mu_assert_notnull (data, "Decoded resource extraction");
	mu_assert_eq (size, 5, "Decoded resource extraction size");
	mu_assert_memeq (data, (const ut8 *)"hello", size, "Decoded resource extraction contents");
	free (data);

	data = extract_test_resource (true, &size);
	mu_assert_notnull (data, "Raw resource extraction");
	mu_assert_eq (size, 7, "Raw resource extraction size");
	mu_assert_memeq (data, (const ut8 *)"aGVsbG8", size, "Raw resource extraction contents");
	free (data);
	mu_end;
}

bool test_r_bin_cmd(void) {
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	mu_assert_true (r_bin_open (bin, "bins/pcap/udp6.pcap", &opt), "PCAP could not be opened");

	char *res = r_bin_cmd (bin, "s");
	mu_assert_notnull (res, "PCAP stream command was not handled");
	mu_assert ("PCAP stream command output is missing", strstr (res, "pkts=3") && strstr (res, "pkts=4"));
	free (res);
	res = r_bin_cmd (bin, "sa");
	mu_assert_notnull (res, "PCAP stream payload command was not handled");
	mu_assert_streq (res, "query?again", "PCAP stream payload output is missing");
	free (res);
	res = r_bin_cmd (bin, "s 1");
	mu_assert_notnull (res, "PCAP stream selection was not handled");
	mu_assert ("PCAP stream selection output is missing", strstr (res, "* 1 tcp"));
	free (res);
	mu_assert_null (r_bin_cmd (bin, "invalid"), "Invalid PCAP command was handled");

	r_bin_free (bin);
	r_io_free (io);
	mu_end;
}

// ELF32 ET_DYN using PN_XNUM: e_phnum is 0xffff and the real program header
// count is taken from shdr[0].sh_info, so phdr[] holds a single entry
static RBuffer *elf_pn_xnum_shared_object(void) {
	const ut32 phoff = 0x34;
	const ut32 stroff = phoff + 32;
	const ut32 shoff = 0x68;
	const ut32 textoff = 0x1000;
	const ut32 textsize = 0x10;
	const char shstrtab[] = "\0.text\0.shstrtab";
	const size_t size = textoff + textsize;
	ut8 *bytes = calloc (1, size);
	if (!bytes) {
		return NULL;
	}
	memcpy (bytes, "\x7f" "ELF\x01\x01\x01", 7);
	r_write_le16 (bytes + 16, 3); // ET_DYN
	r_write_le16 (bytes + 18, 40); // EM_ARM
	r_write_le32 (bytes + 20, 1);
	r_write_le32 (bytes + 28, phoff);
	r_write_le32 (bytes + 32, shoff);
	r_write_le16 (bytes + 40, 52);
	r_write_le16 (bytes + 42, 32);
	r_write_le16 (bytes + 44, 0xffff); // PN_XNUM
	r_write_le16 (bytes + 46, 40);
	r_write_le16 (bytes + 48, 3);
	r_write_le16 (bytes + 50, 2);

	r_write_le32 (bytes + phoff, 1); // PT_LOAD
	r_write_le32 (bytes + phoff + 4, textoff);
	r_write_le32 (bytes + phoff + 8, textoff);
	r_write_le32 (bytes + phoff + 12, textoff);
	r_write_le32 (bytes + phoff + 16, textsize);
	r_write_le32 (bytes + phoff + 20, textsize);
	r_write_le32 (bytes + phoff + 24, 5);
	r_write_le32 (bytes + phoff + 28, 0x1000);

	memcpy (bytes + stroff, shstrtab, sizeof (shstrtab));

	r_write_le32 (bytes + shoff + 28, 1); // shdr[0].sh_info holds the phdr count
	r_write_le32 (bytes + shoff + 40, 1); // .text, resolves the entrypoint
	r_write_le32 (bytes + shoff + 44, 1);
	r_write_le32 (bytes + shoff + 48, 6);
	r_write_le32 (bytes + shoff + 52, textoff);
	r_write_le32 (bytes + shoff + 56, textoff);
	r_write_le32 (bytes + shoff + 60, textsize);
	r_write_le32 (bytes + shoff + 80, 7); // .shstrtab
	r_write_le32 (bytes + shoff + 84, 3);
	r_write_le32 (bytes + shoff + 96, stroff);
	r_write_le32 (bytes + shoff + 100, sizeof (shstrtab));

	RBuffer *buf = r_buf_new_with_bytes (bytes, size);
	free (bytes);
	return buf;
}

bool test_r_bin_elf_pn_xnum_phdr(void) {
	RBuffer *buf = elf_pn_xnum_shared_object ();
	mu_assert_notnull (buf, "PN_XNUM ELF allocation");
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "pn_xnum.so";
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "PN_XNUM ELF could not be opened");

	// looking up the entrypoint scans the program headers for PT_INTERP, which
	// must stay inside the array sized from shdr[0].sh_info and not e_phnum
	const RList *entries = r_bin_get_entries (bin);
	mu_assert_notnull (entries, "PN_XNUM ELF entries");
	mu_assert_eq (r_list_length (entries), 1, "PN_XNUM ELF entry count");

	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}


static const RBufferMethods *string_buffer_methods;
static int string_buffer_reads;
static ut64 string_buffer_read_limit;

static st64 string_buffer_read(RBuffer *buf, ut8 *bytes, ut64 size) {
	string_buffer_reads++;
	return string_buffer_methods->read (buf, bytes, R_MIN (size, string_buffer_read_limit));
}

static RIODescInfo string_debug_desc_info(RIODesc *desc) {
	RIODescInfo info = r_io_desc_info (desc);
	info.isdbg = true;
	return info;
}

bool test_r_bin_debugger_buffer_layout(void) {
	const char *files[] = { "malloc://16", "bins/elf/ioli/crackme0x00" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (files); i++) {
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		bin->iob.desc_info = string_debug_desc_info;
		RIODesc *desc = r_io_open (io, files[i], R_PERM_R, 0);
		mu_assert_notnull (desc, "debugger test descriptor");
		RBinFileOptions options;
		r_bin_file_options_init (&options, desc->fd, UT64_MAX, 0, 0);
		options.pluginname = "null";
		options.inmem = i != 0;
		mu_assert_true (r_bin_open_io (bin, &options), "load debugger binary information");
		RBinFile *bf = r_bin_cur (bin);
		mu_assert_notnull (bf, "debugger binary file");
		mu_assert_eq (bf->inmem, i == 0, "only process-backed buffers use memory layout");
		r_bin_free (bin);
		r_io_free (io);
	}
	mu_end;
}

bool test_r_bin_string_pointers(void) {
	const struct {
		const char *name;
		ut64 pointer, vaddr, native_base, vsize;
		st64 shift;
		int bits;
		bool big_endian, inmem, segment, loaded, overlap;
		ut8 offset, size, read_limit;
		const char *expected;
	} cases[] = {
		{ .name = "native little-endian pointer" },
		{ .name = "rebased disk pointer", .shift = 0x40000000 },
		{ .name = "disk pointer with negative load bias", .shift = -0x100000000 },
		{ .name = "relocated live pointer", .pointer = 0x150414141, .inmem = true, .shift = 0x10000000, .vaddr = 0x140414000 },
		{ .name = "live pointer with negative load bias", .inmem = true, .shift = -0x10000000, .native_base = 0x150000000, .vaddr = 0x150414000 },
		{ .name = "big-endian pointer suffix", .big_endian = true, .pointer = 0x0000014041414243 },
		{ .name = "canonical big-endian live pointer", .big_endian = true, .inmem = true,
			.pointer = 0xffff804041414243ULL, .vaddr = 0x141414000,
			.shift = (st64)(0xffff804040000000ULL - 0x140000000ULL) },
		{ .name = "low-address 64bit string", .pointer = 0x41414241, .expected = "ABAA" },
		{ .name = "low-address big-endian string", .big_endian = true, .pointer = 0x41414243, .expected = "AABC" },
		{ .name = "32bit string", .bits = 32, .expected = "AAA@" },
		{ .name = "unaligned string", .offset = 1, .expected = "AAA@" },
		{ .name = "truncated little-endian slot", .size = 7, .expected = "AAA@" },
		{ .name = "truncated big-endian slot", .big_endian = true, .pointer = 0x0000014041414243, .size = 7, .expected = "@AAB" },
		{ .name = "complete big-endian slot at buffer end", .big_endian = true, .pointer = 0x0000014041414243, .size = 8 },
		{ .name = "short backend read", .read_limit = 5, .expected = "AAA@" },
		{ .name = "pointer at exclusive range end", .vaddr = 0x140413141, .expected = "AAA@" },
		{ .name = "overflowing address range", .vsize = UT64_MAX, .expected = "AAA@" },
		{ .name = "loadable segment pointer", .segment = true, .loaded = true, .inmem = true },
		{ .name = "unmapped segment string", .segment = true, .expected = "AAA@" },
		{ .name = "overlapping pointer ranges", .overlap = true },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		ut8 bytes[16] = {0};
		const ut64 pointer = cases[i].pointer? cases[i].pointer: 0x140414141;
		r_write_ble64 (bytes + cases[i].offset, pointer, cases[i].big_endian);
		const ut64 size = cases[i].size? cases[i].size: sizeof (bytes);
		RBuffer *buf = r_buf_new_with_bytes (bytes, size);
		RBufferMethods methods = *buf->methods;
		string_buffer_methods = buf->methods;
		string_buffer_reads = 0;
		string_buffer_read_limit = cases[i].read_limit? cases[i].read_limit: UT64_MAX;
		methods.read = string_buffer_read;
		buf->methods = &methods;
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		RBinInfo info = { .bits = cases[i].bits? cases[i].bits: 64, .big_endian = cases[i].big_endian, .has_va = true };
		const ut64 native_base = cases[i].native_base? cases[i].native_base: 0x140000000;
		RBinObject object = { .info = &info, .baddr = native_base + (ut64)cases[i].shift, .baddr_shift = cases[i].shift };
		RVecRBinSection_init (&object.sections_vec);
		RBinSection *section = RVecRBinSection_emplace_back (&object.sections_vec);
		*section = (RBinSection) {0};
		section->vaddr = cases[i].vaddr? cases[i].vaddr: pointer & ~0xfffULL;
		section->vsize = cases[i].vsize? cases[i].vsize: 0x1000;
		section->size = size;
		section->is_segment = cases[i].segment;
		section->add = cases[i].loaded;
		if (cases[i].overlap) {
			RBinSection copy = *section;
			section = RVecRBinSection_emplace_back (&object.sections_vec);
			*section = copy;
			section->vaddr -= 0x1000;
			section->vsize += 0x2000;
		}
		RBinFile file = { .rbin = bin, .bo = &object, .buf = buf, .size = size, .inmem = cases[i].inmem };
		RVecRBinString *strings = r_bin_raw_strings (&file, 4);
		mu_assert_notnull (strings, cases[i].name);
		mu_assert_eq (RVecRBinString_length (strings), cases[i].expected? 1: 0, cases[i].name);
		if (cases[i].expected) {
			mu_assert_streq (RVecRBinString_at (strings, 0)->string, cases[i].expected, cases[i].name);
		}
		mu_assert_eq (string_buffer_reads, 1, "pointer filtering reuses the scan snapshot");
		RVecRBinString_free (strings);
		RVecRBinSection_fini (&object.sections_vec);
		buf->methods = string_buffer_methods;
		r_unref (buf);
		r_bin_free (bin);
		r_io_free (io);
	}
	mu_end;
}

bool test_r_bin_string_debase64(void) {
	const ut8 data[] = "YUdWc2JHOGg=\0aGVsbG8Ad29ybGQ=\0AHcAaQBkAGUAIQ==\0QUJD\0base64:aGVsbG9=\0WWY9PQ==";
	RBuffer *buf = r_buf_new_with_bytes (data, sizeof (data));
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = { .pluginname = "null", .rawstr = 1 };
	bin->options.debase64 = true;
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "open Base64 strings");
	RVecRBinString *strings = r_bin_get_strings (bin);
	mu_assert_notnull (strings, "loaded strings");
	mu_assert_eq (RVecRBinString_length (strings), 6, "string count");
	RBinString *str = RVecRBinString_at (strings, 0);
	mu_assert_streq (str->string, "hello!", "nested text");
	mu_assert_eq (str->type, R_STRING_TYPE_BASE64, "decoded type");
	mu_assert_eq (str->length, 12, "encoded length");
	mu_assert_eq (str->size, 13, "original span");
	str = RVecRBinString_at (strings, 1);
	mu_assert_streq (str->string, "aGVsbG8Ad29ybGQ=", "embedded NUL is not a text terminator");
	mu_assert_eq (str->type, R_STRING_TYPE_ASCII, "keep original type");
	mu_assert_streq (RVecRBinString_at (strings, 2)->string, "wide!", "wide ASCII");
	mu_assert_streq (RVecRBinString_at (strings, 3)->string, "QUJD", "short strings stay encoded in the object");
	str = RVecRBinString_at (strings, 4);
	mu_assert_streq (str->string, "base64:aGVsbG9=", "discarded padding bits must be zero");
	mu_assert_eq (str->type, R_STRING_TYPE_ASCII, "keep invalid input as ASCII");
	str = RVecRBinString_at (strings, 5);
	mu_assert_streq (str->string, "Yf==", "stop at the invalid inner layer");
	mu_assert_eq (str->type, R_STRING_TYPE_BASE64, "keep the valid outer layer");
	bin->options.debase64 = false;
	strings = r_bin_reset_strings (bin);
	mu_assert_notnull (strings, "reset strings");
	mu_assert_eq (RVecRBinString_length (strings), 6, "reset string count");
	mu_assert_streq (RVecRBinString_at (strings, 0)->string, "YUdWc2JHOGg=", "original bytes after reset");
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

static bool test_r_bin_long_base64(void) {
	char *encoded = r_str_repeat ("SGkh", 2048);
	RBuffer *buf = r_buf_new_with_bytes ((const ut8 *)encoded, 8193);
	mu_assert_true (r_buf_append_bytes (buf, (const ut8 *)"after!", 6), "append unterminated string");
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RBinFileOptions opt = { .pluginname = "null", .rawstr = 1 };
	bin->options.debase64 = true;
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "open long Base64");
	RVecRBinString *strings = r_bin_get_strings (bin);
	mu_assert_eq (RVecRBinString_length (strings), 2, "one long string and its neighbor");
	RBinString *str = RVecRBinString_at (strings, 0);
	mu_assert_eq (str->size, 8193, "include terminator in source span");
	mu_assert_eq (str->length, 8192, "encoded length");
	mu_assert_eq (str->type, R_STRING_TYPE_BASE64, "long text type");
	char *expected = r_str_repeat ("Hi!", 2048);
	mu_assert_streq (str->string, expected, "full plaintext");
	free (expected);
	mu_assert_eq (RVecRBinString_at (strings, 1)->paddr, 8193, "next string offset");
	RVecRBinString *raw = r_bin_raw_strings (r_bin_cur (bin), 4);
	mu_assert_streq (RVecRBinString_at (raw, 0)->string, encoded, "raw scan keeps encoded bytes");
	RVecRBinString_free (raw);
	bin->options.maxstrlen = 4096;
	strings = r_bin_reset_strings (bin);
	mu_assert_eq (RVecRBinString_length (strings), 3, "respect explicit limit");
	bin->options.maxstrlen = 0;
	bin->options.debase64 = false;
	strings = r_bin_reset_strings (bin);
	mu_assert_eq (RVecRBinString_length (strings), 3, "disabled scanner retains default chunks");
	bin->options.debase64 = true;
	mu_assert_eq (r_buf_write_at (buf, 8191, (const ut8 *)"!", 1), 1, "invalidate final quartet");
	strings = r_bin_reset_strings (bin);
	mu_assert_eq (RVecRBinString_length (strings), 3, "never join invalid tails");
	mu_assert_eq (r_buf_write_at (buf, 4096, (const ut8 *)"", 1), 1, "terminate at the scan boundary");
	strings = r_bin_reset_strings (bin);
	mu_assert_eq (RVecRBinString_length (strings), 3, "string count at the scan boundary");
	mu_assert_eq (RVecRBinString_at (strings, 0)->size, 4097, "include the terminator after 4096 bytes");
	mu_assert_eq (RVecRBinString_at (strings, 1)->paddr, 4097, "next string follows the terminator");
	free (encoded);
	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

static bool test_r_bin_ascii_run_boundaries(void) {
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	ut8 bytes[32];
	RBuffer *buf = r_buf_new_with_pointers (bytes, sizeof (bytes), false);
	RBinFile file = { .rbin = bin, .buf = buf, .size = sizeof (bytes) };
	int i;
	for (i = 8; i < 16; i++) {
		memset (bytes, 'A', sizeof (bytes));
		bytes[i] = 0x7f;
		bytes[i + 9] = '\\';
		RVecRBinString *strings = r_bin_raw_strings (&file, 4);
		mu_assert_eq (RVecRBinString_length (strings), 2, "DEL terminates a printable run");
		RBinString *first = RVecRBinString_at (strings, 0);
		mu_assert_eq (first->length, i, "stop at DEL in any byte");
		RBinString *second = RVecRBinString_at (strings, 1);
		mu_assert_eq (second->paddr, i + 1, "unaligned start");
		mu_assert_eq (second->size, sizeof (bytes) - i - 1, "unterminated final run");
		mu_assert_true (r_str_startswith (second->string, "AAAAAAAA\\\\"), "escape backslash");
		RVecRBinString_free (strings);
	}
	r_unref (buf);
	r_bin_free (bin);
	r_io_free (io);
	mu_end;
}

bool test_r_bin_string_charset(void) {
	const ut8 bytes[] = { 0xc8, 0xc5, 0xd3, 0xd3, 0xd6, 0, 0, 0 };
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RMuta *muta = r_muta_new ();
	r_muta_bind (muta, &bin->mb);
	RBuffer *buf = r_buf_new_with_bytes (bytes, sizeof (bytes));
	RBufferMethods methods = *buf->methods;
	string_buffer_methods = buf->methods;
	string_buffer_reads = 0;
	string_buffer_read_limit = UT64_MAX;
	methods.read = string_buffer_read;
	buf->methods = &methods;
	RBinInfo info = { .bits = 64, .charset = "ebcdic37" };
	RBinObject object = { .info = &info };
	RVecRBinSection_init (&object.sections_vec);
	RBinSection *section = RVecRBinSection_emplace_back (&object.sections_vec);
	*section = (RBinSection) {0};
	section->vaddr = 0x4f4c4c4500;
	section->vsize = 0x100;
	section->size = sizeof (bytes);
	RBinFile file = { .rbin = bin, .bo = &object, .buf = buf, .size = sizeof (bytes) };
	char *old_charset = r_sys_getenv ("RABIN2_CHARSET");
	r_sys_setenv ("RABIN2_CHARSET", NULL);
	RVecRBinString *strings = r_bin_raw_strings (&file, 4);
	r_sys_setenv ("RABIN2_CHARSET", old_charset);
	free (old_charset);
	mu_assert_notnull (strings, "plugin charset strings");
	mu_assert_eq (RVecRBinString_length (strings), 1, "plugin charset string count");
	mu_assert_streq (RVecRBinString_at (strings, 0)->string, "HELLO", "plugin charset used without core settings");
	mu_assert_eq (string_buffer_reads, 1, "charset pointer filtering reuses raw scan bytes");
	RVecRBinString_free (strings);
	sdb_set (bin->sdb, "bin.charset", "ascii", 0);
	strings = r_bin_raw_strings (&file, 4);
	mu_assert_notnull (strings, "explicit charset strings");
	mu_assert_eq (RVecRBinString_length (strings), 1, "explicit charset string count");
	mu_assert ("explicit charset overrides plugin default", strcmp (RVecRBinString_at (strings, 0)->string, "HELLO"));
	RVecRBinString_free (strings);
	RVecRBinSection_fini (&object.sections_vec);
	buf->methods = string_buffer_methods;
	r_unref (buf);
	r_bin_free (bin);
	r_muta_free (muta);
	r_io_free (io);
	mu_end;
}

static bool string_cfg_getb(void *core, const char *key) {
	return false;
}

static ut64 string_cfg_geti(void *core, const char *key) {
	return 0;
}

static RBinInfo *string_plugin_info(RBinFile *bf) {
	return NULL;
}

static bool test_r_bin_strings_empty_sections(void) {
	const ut8 bytes[] = "\0\0\0\0HELLO\0\0\0\0\0";
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	// core settings turn an empty range ending at 0 into a whole buffer scan
	io->coreb.cfgGetB = string_cfg_getb;
	io->coreb.cfgGetI = string_cfg_geti;
	RBuffer *buf = r_buf_new_with_bytes (bytes, sizeof (bytes));
	RBinPlugin plugin = { .info = string_plugin_info };
	RBinInfo info = { .bits = 32 };
	RBinObject object = { .info = &info, .plugin = &plugin };
	RVecRBinSection_init (&object.sections_vec);
	int i;
	for (i = 0; i < 4; i++) {
		RBinSection *section = RVecRBinSection_emplace_back (&object.sections_vec);
		*section = (RBinSection) { .is_data = true };
	}
	RBinSection *data = RVecRBinSection_at (&object.sections_vec, 3);
	data->paddr = data->vaddr = 4;
	data->size = data->vsize = sizeof (bytes) - 4;
	RBinFile file = { .rbin = bin, .bo = &object, .buf = buf, .size = sizeof (bytes), .strmode = R_MODE_SIMPLE };
	RStrBuf *sb = r_strbuf_new ("");
	r_bin_dump_strings (&file, 4, 0, sb);
	mu_assert_streq (r_strbuf_get (sb), "HELLO\n", "empty sections do not rescan the file");
	r_strbuf_set (sb, "");
	file.size = 0;
	r_bin_dump_strings (&file, 4, 1, sb);
	mu_assert_streq (r_strbuf_get (sb), "HELLO\n", "raw scan falls back to the buffer size");
	r_strbuf_free (sb);
	RVecRBinSection_fini (&object.sections_vec);
	r_unref (buf);
	r_bin_free (bin);
	r_io_free (io);
	mu_end;
}

bool test_r_bin_te_bounds(void) {
	ut8 te[80] = {0};
	r_write_le16 (te, 0x5a56); // "VZ" signature
	r_write_le16 (te + 2, 0x014c); // Machine
	te[4] = 1; // NumberOfSections = 1
	r_write_le16 (te + 6, 0xffff); // StrippedSize: delta larger than the section addresses
	r_write_le32 (te + 8, 0x1000); // AddressOfEntryPoint
	// Section header at offset 40
	memcpy (te + 40, "_TEXT_RE", 8); // 8-byte non-null-terminated name
	r_write_le32 (te + 48, 0x01020304); // VirtualSize
	r_write_le32 (te + 52, 0x1000); // VirtualAddress
	r_write_le32 (te + 56, 0x01020304); // SizeOfRawData
	r_write_le32 (te + 60, 0x50); // PointerToRawData
	r_write_le32 (te + 76, 0x60000020); // Characteristics

	RBuffer *buf = r_buf_new_with_bytes (te, sizeof (te));
	mu_assert_notnull (buf, "TE buffer creation");

	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	bool res = r_bin_open_buf (bin, buf, &opt);
	mu_assert_true (res, "TE binary opened successfully");

	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	mu_assert_notnull (sections, "sections vector retrieved");
	mu_assert_eq (RVecRBinSection_length (sections), 1, "exactly 1 section parsed");

	RBinSection *s = RVecRBinSection_at (sections, 0);
	mu_assert_notnull (s, "section 0 retrieved");
	mu_assert_streq (s->name, "_TEXT_RE", "section name preserved without over-read");
	mu_assert_eq (s->paddr, 0x50, "paddr bounded without underflow");

	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

static bool test_r_bin_create_linked_elf(void) {
	ut8 code[] = {0xc3};
	ut8 data[8] = {0};
	RBinCreateOptions create = {
		.pluginname = "elf64", .arch = "x86", .bits = 64,
		.code = code, .codelen = sizeof (code), .data = data, .datalen = sizeof (data),
	};
	RBinLinkImport slot = { .name = "example_value", .offset = 4096 };
	RList *libs = r_list_new ();
	RList *imports = r_list_new ();
	r_list_append (libs, "libexample.so.1");
	r_list_append (imports, &slot);
	RBuffer *buf = r_bin_create_linked (&create, libs, imports);
	mu_assert_notnull (buf, "create an ELF with an unqualified import");
	r_list_free (imports);
	r_list_free (libs);
	RBin *bin = r_bin_new ();
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "open generated ELF");
	mu_assert_streq (r_list_first (r_bin_get_libs (bin)), "libexample.so.1", "ELF dependency");
	RVecRBinReloc *relocs = r_bin_get_relocs (bin);
	mu_assert_eq (RVecRBinReloc_length (relocs), 1, "ELF relocation count");
	const RBinReloc *reloc = RVecRBinReloc_at (relocs, 0);
	mu_assert_notnull (reloc->import, "ELF relocated import");
	mu_assert_streq (reloc->import->name->oname, "example_value", "ELF import name");
	mu_assert_eq (reloc->paddr, 8192, "ELF relocation points into writable data");
	r_bin_free (bin);
	r_unref (buf);
	mu_end;
}

static bool test_r_bin_create_linked_mach(void) {
	ut8 code[] = {0xc0, 0x03, 0x5f, 0xd6};
	ut8 data[16] = {0};
	RBinCreateOptions create = {
		.pluginname = "mach064", .arch = "arm", .bits = 64,
		.code = code, .codelen = sizeof (code), .data = data, .datalen = sizeof (data),
	};
	RBinLinkImport slot = { .name = "_puts", .offset = 16384 };
	RBinLinkImport qualified = { .name = "_example", .library = "/usr/lib/libexample.dylib", .offset = 16392 };
	RList *libs = r_list_new ();
	RList *imports = r_list_new ();
	r_list_append (libs, qualified.library);
	r_list_append (imports, &slot);
	r_list_append (imports, &qualified);
	RBuffer *buf = r_bin_create_linked (&create, libs, imports);
	mu_assert_notnull (buf, "create a Mach-O with pointer imports");
	r_list_free (imports);
	r_list_free (libs);
	RBin *bin = r_bin_new ();
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "open generated Mach-O");
	mu_assert_streq (r_list_last (r_bin_get_libs (bin)), qualified.library, "declared Mach-O dependency");
	mu_assert_eq (RVecRBinImport_length (r_bin_get_imports_vec (bin)), 2, "Mach-O import count");
	RVecRBinReloc *relocs = r_bin_get_relocs (bin);
	mu_assert_eq (RVecRBinReloc_length (relocs), 2, "Mach-O bind count");
	mu_assert_eq (RVecRBinReloc_at (relocs, 0)->paddr, 32768, "Mach-O first bind slot");
	mu_assert_eq (RVecRBinReloc_at (relocs, 1)->paddr, 32776, "Mach-O second bind slot");
	r_bin_free (bin);
	r_unref (buf);
	mu_end;
}

static bool test_r_bin_create_linked_pe(void) {
	ut8 code[] = {0xc3};
	ut8 data[32] = {0};
	RBinCreateOptions create = {
		.pluginname = "pe64", .arch = "x86", .bits = 64,
		.code = code, .codelen = sizeof (code), .data = data, .datalen = sizeof (data),
	};
	RBinLinkImport slot = { .name = "GetTickCount", .offset = 4096 };
	RBinLinkImport second = { .name = "GetCurrentProcessId", .offset = 4112 };
	RList *libs = r_list_new ();
	RList *imports = r_list_new ();
	r_list_append (libs, "bins/pe/dhcpssvc.dll");
	r_list_append (libs, "bins/pe/kernel32.dll");
	r_list_append (imports, &slot);
	r_list_append (imports, &second);
	RBuffer *buf = r_bin_create_linked (&create, libs, imports);
	mu_assert_notnull (buf, "resolve PE pointer imports from multiple DLLs");
	mu_assert_eq (r_buf_read_le16_at (buf, 0x98 + 68), 3, "PE console subsystem");
	r_list_free (imports);
	r_list_free (libs);
	RBin *bin = r_bin_new ();
	bin->filter_rules = R_BIN_REQ_IMPORTS | R_BIN_REQ_LIBS;
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "open generated PE");
	RList *dependencies = r_bin_get_libs (bin);
	mu_assert_eq (r_list_length (dependencies), 2, "two PE dependencies");
	mu_assert_streq (r_list_first (dependencies), "dhcpssvc.dll", "PE dependency order");
	RVecRBinImport *entries = r_bin_get_imports_vec (bin);
	mu_assert_eq (RVecRBinImport_length (entries), 2, "two PE imports");
	mu_assert_streq (RVecRBinImport_at (entries, 0)->libname, "kernel32.dll", "PE import provider");
	mu_assert_streq (RVecRBinImport_at (entries, 0)->name->oname, slot.name, "first PE import name");
	mu_assert_streq (RVecRBinImport_at (entries, 1)->name->oname, second.name, "second PE import name");
	r_bin_free (bin);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_mach064_create_arm64(void) {
	const ut8 code[] = { 0xc0, 0x03, 0x5f, 0xd6 }; // ret
	const ut8 data[] = { 0xca, 0xfe, 0xba, 0xbe };
	RBinArchOptions arch;
	r_bin_arch_options_init (&arch, "arm", 64);
	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);
	RMuta *muta = r_muta_new ();
	r_muta_bind (muta, &bin->mb);

	RBuffer *buf = r_bin_create (bin, "mach064", code, sizeof (code), data, sizeof (data), &arch);
	mu_assert_notnull (buf, "Created ARM64 executable");
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, -1, 0, 0, 0);
	opt.filename = "arm64.macho";
	mu_assert_true (r_bin_open_buf (bin, buf, &opt), "Open generated Mach-O");
	RBinInfo *info = r_bin_get_info (bin);
	mu_assert_notnull (info, "Mach-O info");
	mu_assert_streq (info->arch, "arm", "Mach-O architecture");
	mu_assert_eq (info->bits, 64, "Mach-O bitness");
	const RList *entries = r_bin_get_entries (bin);
	const RBinAddr *entry = r_list_first (entries);
	mu_assert_notnull (entry, "Mach-O entrypoint");
	mu_assert_eq (r_buf_read_le32_at (buf, entry->paddr), r_read_le32 (code), "Entrypoint points to input code");
	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	mu_assert_notnull (sections, "Mach-O sections");
	const RBinSection *section;
	bool found_data = false;
	R_VEC_FOREACH (sections, section) {
		if (!section->is_segment && r_str_endswith (section->name, ".__data")) {
			mu_assert_eq (r_buf_read_le32_at (buf, section->paddr), r_read_le32 (data), "Mach-O data bytes");
			found_data = true;
		}
	}
	mu_assert_true (found_data, "Mach-O data section");
	RStrBuf *report = r_strbuf_new ("");
	mu_assert_eq (r_bin_wr_checksum (bin, report, false), 0, "All ad-hoc signature page hashes match");

	r_strbuf_free (report);
	r_bin_free (bin);
	r_io_free (io);
	r_muta_free (muta);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_mach0_full_segname(void) {
	ut8 macho[256] = {0};
	r_write_le32 (macho, 0xfeedfacf);
	r_write_le32 (macho + 4, 0x01000007); // x86_64
	r_write_le32 (macho + 8, 3);
	r_write_le32 (macho + 12, 2); // MH_EXECUTE
	r_write_le32 (macho + 16, 1); // ncmds
	r_write_le32 (macho + 20, 152); // sizeofcmds
	ut8 *seg = macho + 32;
	r_write_le32 (seg, 0x19); // LC_SEGMENT_64
	r_write_le32 (seg + 4, 152);
	memcpy (seg + 8, "__SIXTEENCHARSEG", 16); // segname without null terminator
	r_write_le64 (seg + 24, 0x4141414141414141ULL); // vmaddr right after segname
	r_write_le64 (seg + 32, 0x1000); // vmsize
	r_write_le64 (seg + 48, sizeof (macho)); // filesize
	r_write_le32 (seg + 56, 7); // maxprot
	r_write_le32 (seg + 60, 5); // initprot
	r_write_le32 (seg + 64, 1); // nsects
	ut8 *sect = seg + 72;
	memcpy (sect, "__text", 6);
	memcpy (sect + 16, "__SIXTEENCHARSEG", 16);
	r_write_le64 (sect + 32, 0x4141414141414141ULL); // addr
	r_write_le64 (sect + 40, 0x10); // size
	r_write_le32 (sect + 48, 184); // offset

	RBuffer *buf = r_buf_new_with_bytes (macho, sizeof (macho));
	mu_assert_notnull (buf, "mach0 buffer creation");

	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	bool res = r_bin_open_buf (bin, buf, &opt);
	mu_assert_true (res, "mach0 binary opened successfully");

	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	mu_assert_notnull (sections, "sections vector retrieved");
	bool found = false;
	RBinSection *s;
	R_VEC_FOREACH (sections, s) {
		if (!s->is_segment) {
			mu_assert_streq (s->name, "0.__SIXTEENCHARSEG.__text", "segment name bounded to 16 bytes");
			found = true;
		}
	}
	mu_assert_true (found, "section parsed");

	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_pe_characteristics_offset(void) {
	const char *plugins[] = { "pe", "pe64" };
	int i;
	for (i = 0; i < R_ARRAY_SIZE (plugins); i++) {
		RBin *bin = r_bin_new ();
		RIO *io = r_io_new ();
		r_io_bind (io, &bin->iob);
		RBinArchOptions arch = { .arch = "x86", .bits = i? 64: 32 };
		RBuffer *buf = r_bin_create (bin, plugins[i], NULL, 0, NULL, 0, &arch);
		mu_assert_notnull (buf, "PE header buffer");
		const ut8 flags[] = { 0x40, 0x01 };
		r_buf_write_at (buf, 0xde, flags, sizeof (flags));
		RBinFileOptions opt = {0};
		opt.filename = "characteristics.exe";
		mu_assert_true (r_bin_open_buf (bin, buf, &opt), "Open PE header");
		RBinInfo *info = r_bin_get_info (bin);
		mu_assert_notnull (info, "PE info");
		mu_assert_true (info->has_nx && info->has_pi, "Read NX and ASLR from optional header");
		RBinFile *bf = r_bin_cur (bin);
		RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
		const ut8 offset[] = { 0xc0, 0xff, 0xff, 0xff };
		r_buf_write_at (bf->buf, 0x3c, offset, sizeof (offset));
		r_buf_write_at (bf->buf, 0x1e, flags, sizeof (flags));
		info = plugin->info (bf);
		mu_assert_notnull (info, "Refresh PE info after editing e_lfanew");
		mu_assert_false (info->has_nx || info->has_pi, "Wrapped offset must not read DOS header flags");
		r_bin_info_free (info);
		r_bin_free (bin);
		r_io_free (io);
		r_unref (buf);
	}
	mu_end;
}

static bool test_r_bin_pe_certificate_entries(void) {
	const struct {
		ut32 table_size;
		ut32 second_length;
		ut32 expected_count;
	} cases[] = {
		{ 32, 10, 2 },
		{ 24, 8, 2 },
		{ 32, 0, 1 },
		{ 32, 7, 1 },
		{ 20, 10, 1 },
	};
	RBuffer *buf = r_buf_new_from_file ("bins/pe/signature.exe");
	mu_assert_notnull (buf, "PE fixture buffer");
	ut64 optional = r_buf_read_le32_at (buf, 0x3c) + 24;
	ut64 directory = optional + offsetof (Pe32_image_optional_header, DataDirectory)
		+ PE_IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof (Pe32_image_data_directory);
	ut32 cert_offset = r_buf_read_le32_at (buf, directory);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		ut8 table[32] = {0};
		r_write_le32 (table, 9);
		r_write_le16 (table + 4, PE_WIN_CERT_REVISION_1_0);
		r_write_le16 (table + 6, PE_WIN_CERT_TYPE_X509);
		table[8] = 0x41;
		r_write_le32 (table + 16, cases[i].second_length);
		r_write_le16 (table + 20, PE_WIN_CERT_REVISION_2_0);
		r_write_le16 (table + 22, PE_WIN_CERT_TYPE_X509);
		table[24] = 0x42;
		table[25] = 0x43;
		ut8 table_size[4];
		r_write_le32 (table_size, cases[i].table_size);
		mu_assert_eq (r_buf_write_at (buf, directory + 4, table_size, sizeof (table_size)), sizeof (table_size), "set certificate table size");
		mu_assert_eq (r_buf_write_at (buf, cert_offset, table, sizeof (table)), sizeof (table), "write certificate entries");

		RBin *bin = r_bin_new ();
		RBinFileOptions opt = {0};
		r_bin_file_options_init (&opt, -1, 0, 0, 0);
		opt.filename = "certificates.exe";
		opt.pluginname = "pe";
		mu_assert_true (r_bin_open_buf (bin, buf, &opt), "load PE with certificate table");
		RBinPEObj *pe = r_bin_cur (bin)->bo->bin_obj;
		Pe_image_security_directory *security = pe->security_directory;
		mu_assert_notnull (security, "parsed certificate table");
		mu_assert_eq (security->length, cases[i].expected_count, "accepted certificate count");
		Pe_certificate *first = security->certificates[0];
		mu_assert_eq (first->dwLength, 9, "first certificate keeps its unaligned length");
		mu_assert_eq (first->bCertificate[0], 0x41, "first certificate payload");
		if (security->length == 2) {
			Pe_certificate *second = security->certificates[1];
			mu_assert_eq (second->dwLength, cases[i].second_length, "second certificate keeps its length");
			mu_assert_eq (second->wRevision, PE_WIN_CERT_REVISION_2_0, "second certificate starts after padding");
			if (cases[i].second_length > 8) {
				mu_assert_eq (second->bCertificate[0], 0x42, "second certificate payload starts after its header");
				mu_assert_eq (second->bCertificate[1], 0x43, "second certificate payload ends at its declared length");
			} else {
				mu_assert_null (second->bCertificate, "header-only certificate has no payload");
			}
		}
		r_bin_free (bin);
	}
	r_unref (buf);
	mu_end;
}

bool test_r_bin_pe_lfanew_checks(void) {
	RBin *bin = r_bin_new ();
	r_libstore_load (bin->libstore);
	RBinPlugin *pe = r_libstore_find_name (bin->libstore, "pe");
	RBinPlugin *pe64 = r_libstore_find_name (bin->libstore, "pe64");
	RBinPlugin *mz = r_libstore_find_name (bin->libstore, "mz");
	mu_assert_notnull (pe, "PE32 plugin");
	mu_assert_notnull (pe64, "PE64 plugin");
	mu_assert_notnull (mz, "MZ plugin");
	ut8 dos[0x40] = {0};
	memcpy (dos, "MZ", 2);
	r_write_le16 (dos + 8, 4);
	r_write_le16 (dos + 0x14, 0x10);
	RBuffer *buf = r_buf_new_empty (0x10200);
	mu_assert_notnull (buf, "Large DOS stub buffer");
	RBinFile bf = { .buf = buf };
	int i;
	for (i = 0; i < 2; i++) {
		ut8 header[26] = {0};
		memcpy (header, "PE", 2);
		r_write_le16 (header + 24, i? 0x20b: 0x10b);
		r_write_le32 (dos + 0x3c, 0x10080);
		r_buf_write_at (buf, 0, dos, sizeof (dos));
		r_buf_write_at (buf, 0x10080, header, sizeof (header));
		mu_assert_eq (pe->check (&bf, buf), !i, "PE32 uses the full offset and optional magic");
		mu_assert_eq (pe64->check (&bf, buf), !!i, "PE64 uses the full offset and optional magic");
		mu_assert_false (mz->check (&bf, buf), "Large-header PE is not plain DOS MZ");
		r_buf_write_at (buf, 0x80, header, sizeof (header));
		r_write_le32 (dos + 0x3c, 0x20080);
		r_buf_write_at (buf, 0, dos, sizeof (dos));
		mu_assert_false (pe->check (&bf, buf), "PE32 ignores low-16-bit decoy");
		mu_assert_false (pe64->check (&bf, buf), "PE64 ignores low-16-bit decoy");
		mu_assert_true (mz->check (&bf, buf), "DOS MZ survives unrelated low-offset PE bytes");
	}
	r_write_le32 (dos + 0x3c, UT32_MAX);
	r_buf_write_at (buf, 0, dos, sizeof (dos));
	mu_assert_false (pe->check (&bf, buf), "PE32 rejects maximal offset without wrapping");
	mu_assert_false (pe64->check (&bf, buf), "PE64 rejects maximal offset without wrapping");
	for (i = 0x3e; i < 0x40; i++) {
		r_buf_resize (buf, i);
		mu_assert_false (pe->check (&bf, buf), "PE32 rejects truncated e_lfanew");
		mu_assert_false (pe64->check (&bf, buf), "PE64 rejects truncated e_lfanew");
	}
	r_unref (buf);
	r_bin_free (bin);
	mu_end;
}

bool test_r_bin_te_truncated(void) {
	const ut8 te[] = { 'V', 'Z', 0x4c, 0x01, 0xff };
	RBuffer *buf = r_buf_new_with_bytes (te, sizeof (te));
	mu_assert_notnull (buf, "TE buffer creation");

	RBin *bin = r_bin_new ();
	RIO *io = r_io_new ();
	r_io_bind (io, &bin->iob);

	RBinFileOptions opt = {0};
	r_bin_open_buf (bin, buf, &opt);
	RBinPlugin *plugin = r_bin_file_cur_plugin (r_bin_cur (bin));
	mu_assert_true (!plugin || strcmp (plugin->meta.name, "te"), "truncated header is not loaded as TE");

	r_bin_free (bin);
	r_io_free (io);
	r_unref (buf);
	mu_end;
}

bool test_r_bin_mach0_coresym_bounds(void) {
	// 1. pa2va empty element and 64-bit address wraparound
	RCoreSymCacheElement elem_empty = {0};
	RCoreSymCacheElementHdr hdr_empty = {0};
	elem_empty.hdr = &hdr_empty;
	mu_assert_eq (r_coresym_cache_element_pa2va (&elem_empty, 0x1234), 0x1234, "pa2va with empty element returns pa");
	RCoreSymCacheElement elem_wrap = {0};
	RCoreSymCacheElementHdr hdr_wrap = {0};
	RCoreSymCacheElementSegment seg_wrap = {0};
	hdr_wrap.n_segments = 1;
	seg_wrap.paddr = 0xffffffffffffff00ULL;
	seg_wrap.size = 0x100;
	seg_wrap.vaddr = 0x1000;
	elem_wrap.hdr = &hdr_wrap;
	elem_wrap.segments = &seg_wrap;
	mu_assert_eq (r_coresym_cache_element_pa2va (&elem_wrap, 0xffffffffffffff00ULL), 0x1000, "pa2va translates segment start without overflow");
	mu_assert_eq (r_coresym_cache_element_pa2va (&elem_wrap, 0xffffffffffffffffULL), 0x10ff, "pa2va translates last byte without overflow");
	mu_assert_eq (r_coresym_cache_element_pa2va (&elem_wrap, 0x0ULL), 0x0ULL, "pa2va rejects exclusive upper bound after wraparound");

	// 2. Reject table offsets exceeding buffer size and preserve caller file_name on error
	ut8 malformed[0x80] = {0};
	r_write_le32 (malformed, 1); // version = 1
	r_write_le32 (malformed + 4, sizeof (malformed)); // size = 0x80
	r_write_le32 (malformed + 8, 0); // n_segments = 0
	r_write_le32 (malformed + 12, 0); // n_sections = 0
	r_write_le32 (malformed + 16, 100); // n_symbols = 100 (100 * 24 = 2400 > 0x80)
	RBuffer *buf_bad = r_buf_new_with_bytes (malformed, sizeof (malformed));
	mu_assert_notnull (buf_bad, "malformed buffer creation");
	char *caller_fn = strdup ("test_lib.dylib");
	mu_assert_notnull (caller_fn, "caller file_name allocation");
	RCoreSymCacheElement *elem_bad = r_coresym_cache_element_new (NULL, buf_bad, 0, 64, caller_fn);
	mu_assert_null (elem_bad, "oversized table offsets rejected cleanly");
	free (caller_fn); // Caller retains ownership on failure; must not double free
	r_unref (buf_bad);

	// 3. 16-char segment name and inclusive lower bound pa2va translation
	ut8 cs[0x58 + 64] = {0};
	r_write_le32 (cs, 1); // version = 1
	r_write_le32 (cs + 4, sizeof (cs)); // size = 0x98
	r_write_le32 (cs + 8, 2); // n_segments = 2
	// Segment 0: __PAGEZERO (size = 0x2000)
	r_write_le64 (cs + 0x58, 0);
	r_write_le64 (cs + 0x58 + 8, 0x2000);
	memcpy (cs + 0x58 + 16, "__PAGEZERO\0\0\0\0\0\0", 16);
	// Segment 1: 16-char name without null terminator (paddr = 0x1000, size = 0x1000)
	r_write_le64 (cs + 0x58 + 32, 0x1000);
	r_write_le64 (cs + 0x58 + 40, 0x1000);
	memcpy (cs + 0x58 + 48, "1234567890ABCDEF", 16);

	RBuffer *buf_good = r_buf_new_with_bytes (cs, sizeof (cs));
	mu_assert_notnull (buf_good, "valid coresym buffer creation");
	char *caller_fn_good = strdup ("valid_lib.dylib");
	mu_assert_notnull (caller_fn_good, "valid caller file_name allocation");
	RCoreSymCacheElement *elem_good = r_coresym_cache_element_new (NULL, buf_good, 0, 64, caller_fn_good);
	mu_assert_notnull (elem_good, "valid coresym element parsed");
	mu_assert_streq (elem_good->file_name, "valid_lib.dylib", "element takes ownership of file_name on success");
	mu_assert_streq (elem_good->segments[1].name, "1234567890ABCDEF", "16-char segment name preserved without truncation");
	// pa = 0x1000 hits seg[1]->paddr inclusive lower bound; vaddr shifted by page_zero_size to 0x3000
	mu_assert_eq (r_coresym_cache_element_pa2va (elem_good, 0x1000), 0x3000, "lower bound paddr correctly translated");
	r_coresym_cache_element_free (elem_good);
	r_unref (buf_good);

	mu_end;
}

bool all_tests(void) {
	mu_run_test (test_swift_resume_roles);
	mu_run_test (test_swift_nominal_typerefs);
	mu_run_test (test_swift_concurrency_typerefs);
	mu_run_test (test_r_bin_reloc_order);
	mu_run_test (test_r_bin_symbol_physical_fallback);
	mu_run_test (test_r_bin_debugger_buffer_layout);
	mu_run_test (test_r_bin_string_pointers);
	mu_run_test (test_r_bin_string_debase64);
	mu_run_test (test_r_bin_long_base64);
	mu_run_test (test_r_bin_ascii_run_boundaries);
	mu_run_test (test_r_bin_string_charset);
	mu_run_test (test_r_bin_strings_empty_sections);
	mu_run_test(test_r_bin);
	mu_run_test(test_r_bin_plan9_symbol_names);
	mu_run_test(test_r_bin_plan9_history_lines);
	mu_run_test(test_r_bin_plan9_history_end);
	mu_run_test(test_r_bin_plan9_history_depth);
	mu_run_test(test_r_bin_mach0_chained_fixups);
	mu_run_test(test_r_bin_jni_language);
	mu_run_test(test_r_bin_languages);
	mu_run_test(test_r_bin_function_kind_attributes);
	mu_run_test(test_r_bin_pebble_resources);
	mu_run_test(test_r_bin_pe_version_resource_ownership);
	mu_run_test(test_r_bin_le_resources);
	mu_run_test(test_r_bin_external_resource_data);
	mu_run_test(test_r_bin_resource_decoding);
	mu_run_test(test_r_bin_resource_raw_extraction);
	mu_run_test(test_r_bin_cmd);
	mu_run_test(test_r_bin_elf_pn_xnum_phdr);
	mu_run_test(test_r_bin_te_bounds);
	mu_run_test(test_r_bin_te_truncated);
	mu_run_test (test_r_bin_pe_characteristics_offset);
	mu_run_test (test_r_bin_pe_certificate_entries);
	mu_run_test (test_r_bin_pe_lfanew_checks);
	mu_run_test (test_r_bin_mach064_create_arm64);
	mu_run_test (test_r_bin_create_linked_elf);
	mu_run_test (test_r_bin_create_linked_mach);
	mu_run_test (test_r_bin_create_linked_pe);
	mu_run_test(test_r_bin_mach0_full_segname);
	mu_run_test(test_r_bin_mach0_coresym_bounds);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
