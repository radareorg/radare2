/* radare - LGPL - Copyright 2009-2026 - pancake */

#include <r_core.h>
#include "../../libr/bin/format/pdb/pdb_downloader.h"

typedef struct rabin2_state_t {
	char *stdin_buf;
} Rabin2State;

typedef struct {
	const char *name;
	const char *desc;
} Rabin2Env;

static Rabin2Env env[] = {
	{ "R2_NOPLUGINS", "                      # same as r2 -N. Dont load shared plugins" },
	{ "RABIN2_ARGS", "                      # ignore cli and use these program arguments" },
	{ "RABIN2_CHARSET", "e bin.charset         # set default charset for -z strings" },
	// TODO { "RABIN2_MACHO_CODESIGN",	"" },
	{ "RABIN2_STRALIGN", "e bin.str.align       # only accept aligned strings (default=0)" },
	{ "RABIN2_DEBASE64", "e bin.str.debase64    # try to debase64 all strings" },
	{ "RABIN2_DEMANGLE", "e bin.demangle        # dont demangle symbols if value is 0" },
	{ "RABIN2_DEMANGLE_CMD", "e bin.demangle.cmd    # try to purge false positives" },
	{ "RABIN2_DEMANGLE_TRYLIB", "e bin.demangle.trylib # load Swift libs to demangle (default: false)" },
	{ "RABIN2_FILTER", "e bin.filter          # set to false to not rename duplicated symbols/sections" },
	//	{ "RABIN2_DEMAN_PFXLIB",		"e bin.demangle.pfxlib # prefix symbols with library name" },
	//	{ "RABIN2_DEMAN_NAT",			"e bin.demangle.native # load Swift libs to demangle (default: true)" },
	{ "RABIN2_LANG", "e bin.lang            # assume lang for demangling" },
	{ "RABIN2_MACHO_NOFUNCSTARTS", "                      # if set it will ignore the FUNCSTART information" },
	{ "RABIN2_MACHO_NOSWIFT", "                      # avoid parsing the swift metadata" },
	{ "RABIN2_MACHO_SKIPFIXUPS", "                      # do not parse the mach-o chained fixups" },
	{ "RABIN2_MAXSTRBUF", "e bin.str.maxbuf      # specify maximum buffer size" },
	{ "RABIN2_PDBSERVER", "e pdb.server          # use alternative PDB server" },
	{ "RABIN2_PREFIX", "e bin.prefix          # prefix symbols/sections/relocs with a specific string" },
	{ "RABIN2_RESRAW", "e bin.resraw          # extract resources without decoding their contents" },
	{ "RABIN2_STRFILTER", "e bin.str.filter      # r2 -qc 'e bin.str.filter=?"
			"?' malloc://512" },
	{ "RABIN2_STRPURGE", "e bin.str.purge       # try to purge false positives" },
	//	{ "RABIN2_STR_FILTER",			"e bin.str.filter      # r2 -qc 'e bin.str.filter=?" "?' malloc://512" },
	//	{ "RABIN2_STR_PURGE",			"e bin.str.purge       # try to purge false positives" },"
	{ "RABIN2_SYMSTORE", "e pdb.symstore        # path to downstream symbol store" },
	{ "RABIN2_VERBOSE", "e bin.verbose         # show debugging messages from the parser" },
};

static void rabin_show_env(RCons *cons, bool show_desc);
static void rabin_core_fini(RCore *core, RCons *core_cons);

static int rabin_show_help(RCons *cons, int line) {
	r_cons_printf (cons, "Usage: rabin2 [-AcdeEghHiIjJlLMqrRsSuvVxzZ] [-@ at] [-a arch] [-b bits] [-B addr]\n"
	"              [-C F:C:D] [-f str] [-m addr] [-n str] [-N m:M] [-P[-P] pdb]\n"
	"              [-o str] [-O help] [-k query] [-D lang mangledsymbol] file\n");
	if (line != 1) {
		r_cons_printf (cons,
			" -@ [addr]       show section, symbol or import at addr\n"
			" -A              list sub-binaries and their arch-bits pairs\n"
			" -a [arch]       set arch (x86, arm, .. or <arch>_<bits>)\n"
			" -b [bits]       set bits (32, 64 ...)\n"
			" -B [addr]       override base address (pie bins)\n"
			" -c              list classes\n"
			" -cc             list classes in header format\n"
			" -C [fmt:C:D]    create [elf,mach0,pe] with Code and Data hexpairs (see -a)\n"
			" -d              show debug/dwarf information\n"
			" -D lang name    demangle symbol name (-D all for bin.demangle=true)\n"
			" -e              program entrypoint\n"
			" -ee             constructor/destructor entrypoints\n"
			" -E              globally exportable symbols\n"
			" -f [str]        select sub-bin by name or @file_offset\n"
			" -F [binfmt]     force to use that bin plugin (ignore header check)\n"
			" -g              same as -SMZIHVResizcld -SS -SSS -ee (show all info)\n"
			" -G [addr]       load address . address to header\n"
			" -h              this help message\n"
			" -H              header fields\n"
			" -i              imports (symbols imported from libraries)\n"
			" -I              binary info\n"
			" -j              output in json\n"
			" -J ([var])      display variable\n"
			" -k [sdb-query]  run sdb query. for example: '*'\n"
			" -K [algo]       calculate checksums (md5, sha1, ..)\n"
			" -l              linked libraries\n"
			" -L [plugin]     list supported bin plugins or plugin details\n"
			" -m [addr]       show source line at addr\n"
			" -M              main (show address of main symbol)\n"
			" -n [str]        show section, symbol or import named str\n"
			" -N [min:max]    force min:max number of chars per string (see -z and -zz)\n"
			" -o [str]        output file or extraction directory for write operations\n"
			" -O [str]        write/extract operations (-O help)\n"
			" -p              show always physical addresses\n"
			" -P              show debug/pdb information\n"
			" -PP             download pdb file for binary\n"
			" -q              be quiet, just show fewer data\n"
			" -qq             show less info (no addr/size for -z for ex.)\n"
			" -Q              show load address used by dlopen (non-aslr libs)\n"
			" -r              radare output\n"
			" -R              relocations\n"
			" -s              symbols\n"
			" -S              sections\n"
			" -SS             segments\n"
			" -SSS            sections mapping to segments\n"
			" -t              display file hashes\n"
			" -T              display file signature\n"
			" -u              resources\n"
			" -v              display version and quit\n"
			" -V              show binary version information\n"
			" -w              display try/catch blocks\n"
			" -x              extract sub-binaries (-xS sections, -xSS segments, -xu resources)\n"
			" -X [fmt] [f] .. package in fat or zip the given files and bins contained in file\n"
			" -y              show types (structs, enums, function signatures)\n"
			" -z              strings (from data section)\n"
			" -zz             strings (from raw bins [e bin.str.raw=1])\n"
			" -zzz            dump raw strings to stdout (for huge files)\n"
			" -Z              guess size of binary program\n");
	}
	if (line == 2) {
		r_cons_printf (cons, "Environment:\n");
		rabin_show_env (cons, true);
	}
	return 1;
}

static char *stdin_gets(Rabin2State *state) {
#define STDIN_BUF_SIZE 96096
	memset (state->stdin_buf, 0, STDIN_BUF_SIZE);
	if (!fgets (state->stdin_buf, STDIN_BUF_SIZE, stdin)) {
		return NULL;
	}
	if (feof (stdin)) {
		return NULL;
	}
	return strdup (state->stdin_buf);
}

static void __sdb_prompt(RCons *cons, Rabin2State *state, Sdb *sdb) {
	char *line;
	for (; (line = stdin_gets (state));) {
		char *out = sdb_querys (sdb, NULL, 0, line);
		if (out) {
			r_cons_print (cons, out);
			free (out);
		}
		free (line);
	}
}

static bool isBinopHelp(const char *op) {
	if (!op) {
		return false;
	}
	if (!strcmp (op, "help")) {
		return true;
	}
	if (!strcmp (op, "?")) {
		return true;
	}
	if (!strcmp (op, "h")) {
		return true;
	}
	return false;
}

static bool extract_binobj(RCons *cons, const RBinFile *bf, RBinXtrData *data, int idx, const char *output) {
	const ut64 bin_size = data? data->size: 0;
	const char *xtr_type = "";
	const char *arch = "unknown";
	int bits = 0;
	const char *libname = NULL;
	const char *filename = bf? bf->file: NULL;
	bool res = false;

	if (!bf || !data || !filename) {
		return false;
	}
	if (data->metadata) {
		arch = data->metadata->arch;
		bits = data->metadata->bits;
		libname = data->metadata->libname;
		xtr_type = data->metadata->xtr_type;
	}
	if (xtr_type && !strcmp (xtr_type, "fat") && bin_size == bf->size && bin_size) {
		R_LOG_ERROR ("This is not a fat bin");
		return false;
	}
	ut8 *bytes = bin_size && bin_size <= INT_MAX? malloc (bin_size): NULL;
	if (!bytes) {
		R_LOG_ERROR ("Cannot allocate extraction buffer");
		return false;
	}
	if (r_buf_read_at (data->buf, 0, bytes, bin_size) != (st64)bin_size) {
		R_LOG_ERROR ("Couldn't read xtrdata");
		free (bytes);
		return false;
	}
	if (!arch) {
		arch = "unknown";
	}
	const char *basename = r_file_basename (filename);
	char *outpath = data->file && output? strdup (output): r_str_newf ("%s.fat", basename);
	if (!outpath || !r_sys_mkdirp (outpath)) {
		free (outpath);
		free (bytes);
		R_LOG_ERROR ("creating dir structure");
		return false;
	}

	char *outfile = data->file? r_str_newf ("%s/%s", outpath, data->file)
		: libname? r_str_newf ("%s/%s.%s.%s_%i.%d", outpath, basename, arch, libname, bits, idx)
		: r_str_newf ("%s/%s.%s_%i.%d", outpath, basename, arch, bits, idx);

	if (!outfile || !r_file_dump (outfile, bytes, bin_size, 0)) {
		R_LOG_ERROR ("extract failed %s", outfile);
		res = false;
	} else {
		r_cons_printf (cons, "%s created (%" PFMT64d ")\n", outfile, bin_size);
		res = true;
	}

	free (outfile);
	free (outpath);
	free (bytes);
	return res;
}

static int rabin_extract(RCons *cons, RBin *bin, int all, const char *output) {
	RBinXtrData *data = NULL;
	int res = false;
	RBinFile *bf = r_bin_cur (bin);

	if (!bf) {
		return res;
	}
	int idx = 0;
	RListIter *iter;
	r_list_foreach (bf->xtr_data, iter, data) {
		if (all || (bf->bo && data->offset == bf->bo->boffset)) {
			res = extract_binobj (cons, bf, data, idx, output);
			if (!all || !res) {
				break;
			}
		}
		idx++;
	}
	return res;
}

// Architecture and bit width can be identical for several Mach-O subtypes.
static RBinXtrData *subbin_at(RBinFile *bf, const char *at) {
	if (!bf || *at < '0' || *at > '9') {
		return NULL;
	}
	char *end;
	errno = 0;
	ut64 offset = strtoull (at, &end, 0);
	if (errno || *end) {
		return NULL;
	}
	RListIter *iter;
	RBinXtrData *data, *match = NULL;
	r_list_foreach (bf->xtr_data, iter, data) {
		if (data->offset == offset) {
			if (match) {
				return NULL;
			}
			match = data;
		}
	}
	return match;
}

static bool rabin_extract_resources(RBin *bin, const char *output) {
	RBinFile *bf = r_bin_cur (bin);
	return bf && r_bin_file_extract_resources (bf, output);
}

static int rabin_dump_symbols(RCons *cons, RBin *bin, int len) {
	RVecRBinSymbol *symbols = r_bin_get_symbols_vec (bin);
	if (!symbols) {
		return false;
	}

	RBinSymbol *symbol;
	int olen = len;
	R_VEC_FOREACH (symbols, symbol) {
		if (symbol->paddr == UT64_MAX) {
			continue;
		}
		if (symbol->attr.size && (olen > symbol->attr.size || !olen)) {
			len = symbol->attr.size;
		} else if (!symbol->attr.size && !olen) {
			len = 32;
		} else {
			len = olen;
		}
		ut8 *buf = calloc (1, len);
		if (!buf) {
			return false;
		}
		char *ret = malloc ((len * 2) + 1);
		if (!ret) {
			free (buf);
			return false;
		}
		if (r_buf_read_at (bin->cur->buf, symbol->paddr, buf, len) == len) {
			r_hex_bin2str (buf, len, ret);
			const char *name = r_bin_name_tostring (symbol->name);
			r_cons_printf (cons, "%s %s\n", name, ret);
		} else {
			R_LOG_ERROR ("Cannot read from buffer");
		}
		free (buf);
		free (ret);
	}
	return true;
}

static bool __dumpSections(RCons *cons, RBin *bin, const char *scnname, const char *output, const char *file, bool raw) {
	RBinSection *section;
	RVecRBinSection *sections = r_bin_get_sections_vec (bin);
	if (!sections || RVecRBinSection_empty (sections)) {
		R_LOG_WARN ("No sections to dump");
		return false;
	}

	R_VEC_FOREACH (sections, section) {
		if (!r_str_glob (section->name, scnname)) {
			continue;
		}
		const size_t ss = section->size;
		if ((ss * 2) + 1 < ss) {
			return false;
		}
		ut8 *buf = malloc (ss);
		char *ret = malloc (ss * 2 + 1);
		if (R_UNLIKELY (!buf || !ret)) {
			free (buf);
			free (ret);
			return false;
		}
		if (section->paddr > r_buf_size (bin->cur->buf) ||
			section->paddr + ss > r_buf_size (bin->cur->buf)) {
			free (buf);
			free (ret);
			return false;
		}
		int r = r_buf_read_at (bin->cur->buf, section->paddr, buf, ss);
		if (r < 1) {
			free (buf);
			free (ret);
			return false;
		}
		// it does mean the user specified an output file
		if (strcmp (output, file)) {
			r_file_dump (output, buf, ss, 0);
		} else {
			if (raw) {
				if (!r_cons_write (cons, buf, ss)) {
					R_LOG_WARN ("write truncated");
				}
			} else {
				r_hex_bin2str (buf, ss, ret);
				r_cons_printf (cons, "%s\n", ret);
			}
		}
		free (buf);
		free (ret);
		break;
	}
	return true;
}

// check the checksums of the binary found at offset inside data, returns the mismatches or -1
static int rabin_checksum_slice(RBin *bin, RStrBuf *report, ut8 *data, ut64 offset, ut64 size, bool fix) {
	RBuffer *slice = r_buf_new_with_bytes (data + offset, size);
	if (!slice) {
		return -1;
	}
	RBinFile *cur = r_bin_cur (bin);
	int mismatches = -1;
	RBinFileOptions opt;
	r_bin_file_options_init (&opt, -1, 0, 0, false);
	if (r_bin_open_buf (bin, slice, &opt)) {
		mismatches = r_bin_wr_checksum (bin, report, fix);
		if (mismatches > 0 && fix) {
			r_buf_read_at (slice, 0, data + offset, size);
		}
		r_bin_file_delete (bin, r_bin_cur (bin)->id);
		r_bin_file_set_cur_binfile (bin, cur);
	}
	r_unref (slice);
	return mismatches;
}

static bool rabin_checksums(RCons *cons, RBin *bin, bool fix, bool all_archs, const char *output, const char *file) {
	RBinFile *bf = r_bin_cur (bin);
	size_t file_size = 0;
	ut8 *data = (ut8 *)r_file_slurp (file, &file_size);
	if (!bf || !data) {
		R_LOG_ERROR ("Cannot read '%s'", file);
		free (data);
		return false;
	}
	const ut64 selected = bf->bo? bf->bo->boffset: 0;
	RStrBuf *report = r_strbuf_new ("");
	int mismatches = -1;
	if (r_list_empty (bf->xtr_data)) {
		mismatches = rabin_checksum_slice (bin, report, data, 0, file_size, fix);
	} else {
		RListIter *iter;
		RBinXtrData *xtr;
		r_list_foreach (bf->xtr_data, iter, xtr) {
			RBinXtrMetadata *meta = xtr->metadata;
			const bool is_fat = meta && meta->xtr_type && !strcmp (meta->xtr_type, "fatmacho");
			if (!is_fat || xtr->offset > file_size || xtr->size > file_size - xtr->offset) {
				R_LOG_ERROR ("Only fat Mach-O containers are supported");
				mismatches = -1;
				break;
			}
			if (!all_archs && xtr->offset != selected) {
				continue;
			}
			r_strbuf_appendf (report, "slice 0x%08" PFMT64x " %s_%d\n", xtr->offset, r_str_get (meta->arch), meta->bits);
			const int bad = rabin_checksum_slice (bin, report, data, xtr->offset, xtr->size, fix);
			if (bad >= 0) {
				mismatches = R_MAX (mismatches, 0) + bad;
			}
		}
	}
	r_cons_print (cons, r_strbuf_get (report));
	r_cons_flush (cons);
	r_strbuf_free (report);
	bool rc = !mismatches;
	if (mismatches < 0) {
		R_LOG_ERROR ("No checksums to verify in this file");
	} else if (mismatches > 0 && fix) {
		rc = r_file_dump (output, data, file_size, 0);
	}
	free (data);
	return rc;
}

static int rabin_do_operation(RCons *cons, RBin *bin, const char *op, int rad, const char *output, const char *file, bool all_archs) {
	char *arg = NULL, *ptr = NULL, *ptr2 = NULL;
	bool rc = true;

	/* Implement alloca with fixed-size buffer? */
	if (! (arg = strdup (op))) {
		return false;
	}
	if ((ptr = strchr (arg, '/'))) {
		*ptr++ = 0;
		if ((ptr2 = strchr (ptr, '/'))) {
			ptr2[0] = '\0';
			ptr2++;
		}
	}
	if (!output) {
		output = file;
	}
	RBinFile *bf = r_bin_cur (bin);
	if (bf) {
		if (!bf->buf) {
			R_LOG_ERROR ("Missing data buffer");
			goto error;
		}
		RBuffer *nb = r_buf_new_with_buf (bf->buf);
		r_unref (bf->buf);
		bf->buf = nb;
	}

	switch (arg[0]) {
	case 'e':
		rc = r_bin_wr_entry (bin, r_num_math (NULL, ptr));
		if (rc) {
			rc = r_bin_wr_output (bin, output);
		}
		break;
	case 'd':
		if (!ptr) {
			goto _rabin_do_operation_error;
		}
		switch (*ptr) {
		case 's':
			{
				ut64 a = ptr2? r_num_math (NULL, ptr2): 0;
				if (!rabin_dump_symbols (cons, bin, a)) {
					goto error;
				}
			}
			break;
		case 'S':
			if (!ptr2) {
				goto _rabin_do_operation_error;
			}
			if (!__dumpSections (cons, bin, ptr2, output, file, rad)) {
				goto error;
			}
			break;
		default:
			goto _rabin_do_operation_error;
		}
		break;
	case 'a':
		if (!ptr) {
			goto _rabin_do_operation_error;
		}
		switch (*ptr) {
		case 'l':
			if (!ptr2 || !*ptr2 || !r_bin_wr_addlib (bin, ptr2)) {
				R_LOG_ERROR ("Cannot add library (unsupported format or layout, or invalid name)");
				goto error;
			}
			rc = r_bin_wr_output (bin, output);
			break;
		default:
			goto _rabin_do_operation_error;
		}
		break;
	case 'w':
		if (!ptr || !ptr2 || !*ptr2) {
			goto _rabin_do_operation_error;
		}
		if (!strcmp (ptr, "weak")) {
			rc = r_bin_wr_lib_weak (bin, ptr2, true);
		} else if (!strcmp (ptr, "strong")) {
			rc = r_bin_wr_lib_weak (bin, ptr2, false);
		} else if (!strcmp (ptr, "symweak")) {
			rc = r_bin_wr_symbol_weak (bin, ptr2, true);
		} else if (!strcmp (ptr, "symstrong")) {
			rc = r_bin_wr_symbol_weak (bin, ptr2, false);
		} else {
			goto _rabin_do_operation_error;
		}
		if (rc) {
			rc = r_bin_wr_output (bin, output);
		} else {
			R_LOG_ERROR ("Cannot change weak binding (unsupported, missing, or ambiguous name)");
		}
		break;
	case 'R':
		r_bin_wr_rpath_del (bin);
		rc = r_bin_wr_output (bin, output);
		break;
	case 'c':
		if (ptr && strcmp (ptr, "fix")) {
			goto _rabin_do_operation_error;
		}
		rc = rabin_checksums (cons, bin, ptr != NULL, all_archs, output, file);
		if (!rc) {
			goto error;
		}
		break;
	case 'C':
		{
			RBinFile *cur = r_bin_cur (bin);
			RBinPlugin *plg = r_bin_file_cur_plugin (cur);
		if (!plg && cur) {
				// are we in xtr?
				if (cur->xtr_data) {
					// load the first one
					RBinXtrData *xtr_data = r_list_get_n (cur->xtr_data, 0);
				if (xtr_data && !xtr_data->loaded && !r_bin_file_object_new_from_xtr_data (bin, cur, UT64_MAX, r_bin_get_laddr (bin), xtr_data)) {
						break;
					}
				}
				plg = r_bin_file_cur_plugin (cur);
				if (!plg) {
					break;
				}
			}
		if (plg && plg->signature) {
				char *sign = plg->signature (cur, rad == R_MODE_JSON);
				if (sign) {
					r_cons_println (cons, sign);
					r_cons_flush (cons);
					free (sign);
				}
			}
		}
		break;
	case 'y':
		{
			char *types = r_bin_get_types (bin);
			if (types) {
				r_cons_println (cons, types);
				r_cons_flush (cons);
				free (types);
			}
		}
		break;
	case 'r':
		if (!ptr || !ptr2 || !*ptr2) {
			goto _rabin_do_operation_error;
		}
		rc = r_bin_wr_scn_resize (bin, ptr, r_num_math (NULL, ptr2)) != UT64_MAX && r_bin_wr_output (bin, output);
		break;
	case 'p':
	case 'P':
		{
			if (!ptr || !ptr2 || !*ptr2) {
				goto _rabin_do_operation_error;
			}
			int perms = (int)r_num_math (NULL, ptr2);
			if (perms < 1) {
				perms = r_str_rwx (ptr2);
				if (perms < 0) {
					R_LOG_ERROR ("Invalid permissions string (%s)", ptr2);
					goto error;
				}
			}
			if (arg[0] == 'P') {
				rc = r_bin_wr_seg_perms (bin, ptr, perms);
				if (!rc) {
					R_LOG_ERROR ("Cannot patch segment '%s' permissions (unsupported or not found)", ptr);
				}
			} else {
				rc = r_bin_wr_scn_perms (bin, ptr, perms);
				if (!rc) {
					R_LOG_ERROR ("Cannot patch section '%s' permissions (unsupported or not found)", ptr);
				}
			}
			if (rc) {
				rc = r_bin_wr_output (bin, output);
			}
		}
		break;
	default:
	_rabin_do_operation_error:
		R_LOG_ERROR ("Unknown operation. use -O help");
		goto error;
	}
	if (!rc && arg[0] != 'w') {
		R_LOG_ERROR ("Cannot perform operation");
	}
	free (arg);
	return rc;
error:
	free (arg);
	return false;
}

static bool rabin_show_srcline(RCons *cons, RBin *bin, ut64 at) {
	char *srcline;
	if (at != UT64_MAX && (srcline = r_bin_addrline_tostring (bin, at, 1))) {
		r_cons_printf (cons, "%s\n", srcline);
		free (srcline);
		return true;
	}
	return false;
}

/* bin callback */
static bool __lib_bin_cb(RLibPlugin *pl, void *user, void *data) {
	struct r_bin_plugin_t *hand = (struct r_bin_plugin_t *)data;
	RBin *bin = user;
	// printf (" * Added (dis)assembly plugin\n");
	r_bin_plugin_add (bin, hand);
	return true;
}

static bool __lib_bin_dt(RLibPlugin *pl, void *p, void *u) {
	return true;
}

/* binxtr callback */
static bool __lib_bin_xtr_cb(RLibPlugin *pl, void *user, void *data) {
	struct r_bin_xtr_plugin_t *hand = (struct r_bin_xtr_plugin_t *)data;
	RBin *bin = user;
	// printf (" * Added (dis)assembly plugin\n");
	r_bin_xtr_add (bin, hand);
	return true;
}

static bool __lib_bin_xtr_dt(RLibPlugin *pl, void *p, void *u) {
	return true;
}

/* binldr callback */
static bool __lib_bin_ldr_cb(RLibPlugin *pl, void *user, void *data) {
	struct r_bin_ldr_plugin_t *hand = (struct r_bin_ldr_plugin_t *)data;
	RBin *bin = user;
	// printf (" * Added (dis)assembly plugin\n");
	r_bin_ldr_add (bin, hand);
	return true;
}

static bool __lib_bin_ldr_dt(RLibPlugin *pl, void *p, void *u) {
	return true;
}

static bool __lib_bin_demangle_cb(RLibPlugin *pl, void *user, void *data) {
	RBinDemanglePlugin *plugin = data;
	return r_bin_demangle_plugin_add (user, plugin);
}

static bool __lib_bin_demangle_dt(RLibPlugin *pl, void *user, void *data) {
	return true;
}

static char *__demangleAs(RBin *bin, RBinLanguage type, const char *file) {
	const char *name = NULL;
	switch (type) {
	case R_BIN_LANG_CXX: name = "cxx"; break;
	case R_BIN_LANG_IBMXL: name = "ibmxl"; break;
	case R_BIN_LANG_JAVA: name = "java"; break;
	case R_BIN_LANG_OBJC: name = "objc"; break;
	case R_BIN_LANG_SWIFT: name = "swift"; break;
	case R_BIN_LANG_MSVC: name = "msvc"; break;
	case R_BIN_LANG_RUST: name = "rust"; break;
	case R_BIN_LANG_DLANG: name = "dlang"; break;
	default:
		R_LOG_ERROR ("Unsupported demangler");
		return NULL;
	}
	return r_bin_demangle_plugin (bin, name, file);
}

static void list_plugins(RCore *core, const char *plugin_name, PJ *pj, int rad) {
	int format = (rad == R_MODE_JSON)? 'j': rad? 'q'
						: 0;
	if (R_STR_ISNOTEMPTY (plugin_name)) {
		r_core_list_bin_plugin (core, plugin_name, pj, format);
	} else {
		r_core_list_bin (core, pj, format);
	}
}

static void rabin_env_print(RCons *cons, const char *name) {
	char *value = r_sys_getenv (name);
	r_cons_printf (cons, "%s\n", R_STR_ISNOTEMPTY (value)? value: "");
	free (value);
}

static void rabin_show_env(RCons *cons, bool show_desc) {
	int id = 0;
	for (id = 0; id < (sizeof (env) / sizeof (env[0])); id++) {
		if (show_desc) {
			r_cons_printf (cons, "%s\t%s\n", env[id].name, env[id].desc);
		} else {
			r_cons_printf (cons, "%s=", env[id].name);
			rabin_env_print (cons, env[id].name);
		}
	}
}

static void rabin_core_fini(RCore *core, RCons *core_cons) {
	core->cons = core_cons;
	r_core_fini (core);
}

static int rabin2_main(RCons *cons, int argc, const char **argv) {
	Rabin2State state = { 0 };
	const char *name = NULL;
	const char *file = NULL;
	const char *output = NULL;
	int rad = 0;
	ut64 laddr = UT64_MAX;
	ut64 baddr = UT64_MAX;
	const char *do_demangle = NULL;
	const char *query = NULL;
	int c, bits = 0;
	char *create = NULL;
	bool va = true;
	ut64 action = R_BIN_REQ_UNK;
	char *tmp;
	const char *arch_name = NULL;
	const char *arch = NULL;
	const char *forcebin = NULL;
	const char *chksum = NULL;
	const char *op = NULL;
	RCoreBinFilter filter;
	int xtr_idx = 0; // load all files if extraction is necessary.
	int rawstr = 0;
	int fd = -1;
	int retval = 0;
	RCore core = { 0 };
	ut64 at = UT64_MAX;

	r_core_init (&core);
	RBin *bin = core.bin;
	RCons *core_cons = core.cons;
	core.cons = cons;

	state.stdin_buf = malloc (STDIN_BUF_SIZE);
	if (!state.stdin_buf) {
		rabin_core_fini (&core, core_cons);
		return 1;
	}

	// Honor R2_COLOR environment variable
	ut64 color_val = r_sys_getenv_asut64 ("R2_COLOR");
	if (color_val != UT64_MAX) {
		r_config_set_i (core.config, "scr.color", (int)color_val);
	}

	const bool load_plugins = !r_sys_getenv_asbool ("R2_NOPLUGINS");
	if (load_plugins) {
		RLib *l = r_lib_new (NULL, NULL);
		l->cb_internal = (RLibInternalLoadCallback)r_libstore_load;
		l->cb_internal_user = bin->libstore;
		r_lib_add_handler (l, R_LIB_TYPE_BIN, "bin plugins",
			&__lib_bin_cb, &__lib_bin_dt, bin);
		r_lib_add_handler (l, R_LIB_TYPE_BIN_XTR, "bin xtr plugins",
			&__lib_bin_xtr_cb, &__lib_bin_xtr_dt, bin);
		r_lib_add_handler (l, R_LIB_TYPE_BIN_LDR, "bin ldr plugins",
			&__lib_bin_ldr_cb, &__lib_bin_ldr_dt, bin);
		r_lib_add_handler (l, R_LIB_TYPE_BIN_DEMANGLE, "bin demangler plugins",
			&__lib_bin_demangle_cb, &__lib_bin_demangle_dt, bin);
		r_lib_load_default_paths (l, R_LIB_LOAD_DEFAULT);
		r_lib_free (l);
	} else {
		r_libstore_load (bin->libstore);
	}
	if ((tmp = r_sys_getenv ("RABIN2_DEMANGLE_CMD"))) {
		// r_config_set (core.config, "cmd.demangle", tmp);
		r_config_set (core.config, "bin.demangle.usecmd", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_CHARSET"))) {
		r_config_set (core.config, "bin.charset", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_LANG"))) {
		r_config_set (core.config, "bin.lang", tmp);
		free (tmp);
	}
	if (r_sys_getenv_asbool ("RABIN2_VERBOSE")) {
		r_config_set_b (core.config, "bin.verbose", true);
	}
	r_config_set_b (core.config, "bin.demangle.trylib", r_sys_getenv_asbool ("RABIN2_DEMANGLE_TRYLIB"));
	r_config_set_b (core.config, "bin.demangle", r_sys_getenv_asbool ("RABIN2_DEMANGLE"));
	if ((tmp = r_sys_getenv ("RABIN2_MAXSTRBUF"))) {
		r_config_set (core.config, "bin.str.maxbuf", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_STRFILTER"))) {
		r_config_set (core.config, "bin.str.filter", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_STRPURGE"))) {
		r_config_set (core.config, "bin.str.purge", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_DEBASE64"))) {
		r_config_set (core.config, "bin.str.debase64", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_STRALIGN"))) {
		r_config_set (core.config, "bin.str.align", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_PDBSERVER"))) {
		r_config_set (core.config, "pdb.server", tmp);
		free (tmp);
	}
	if ((tmp = r_sys_getenv ("RABIN2_FILTER"))) {
		r_config_set (core.config, "bin.filter", tmp);
		free (tmp);
	}
	r_config_set_b (core.config, "bin.resraw", r_sys_getenv_asbool ("RABIN2_RESRAW"));

#define is_active(x) (action &(x))
#define set_action(x) \
	{ \
		action |= (x); \
	}
#define unset_action(x) action &= ~x
	RGetopt opt;
	int help = 0;
	r_getopt_init (&opt, argc, argv, "DjJ:gAf:F:a:B:G:b:cC:k:K:dD:Mm:n:N:@:isSVIHeEulRwO:o:pPqQrTtvLhxXzZy");
	if (argc == 2 && !strcmp (argv[1], "-J")) {
		rabin_show_env (cons, false);
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 0;
	}
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'g':
			set_action (R_BIN_REQ_CLASSES);
			set_action (R_BIN_REQ_IMPORTS);
			set_action (R_BIN_REQ_SYMBOLS);
			set_action (R_BIN_REQ_SECTIONS);
			set_action (R_BIN_REQ_SEGMENTS);
			set_action (R_BIN_REQ_SECTIONS_MAPPING);
			set_action (R_BIN_REQ_STRINGS);
			set_action (R_BIN_REQ_SIZE);
			set_action (R_BIN_REQ_INFO);
			set_action (R_BIN_REQ_FIELDS);
			set_action (R_BIN_REQ_ADDRLINE);
			set_action (R_BIN_REQ_ENTRIES);
			set_action (R_BIN_REQ_INITFINI);
			set_action (R_BIN_REQ_MAIN);
			set_action (R_BIN_REQ_LIBS);
			set_action (R_BIN_REQ_RELOCS);
			set_action (R_BIN_REQ_VERSIONINFO);
			break;
		case 'V': set_action (R_BIN_REQ_VERSIONINFO); break;
		case 'T': set_action (R_BIN_REQ_SIGNATURE); break;
		case 't': set_action (R_BIN_REQ_HASHES); break;
		case 'w': set_action (R_BIN_REQ_TRYCATCH); break;
		case 'q':
			rad = ((rad & R_MODE_SIMPLE || (rad & R_MODE_SIMPLEST))? R_MODE_SIMPLEST: R_MODE_SIMPLE);
			break;
		case 'j': rad = R_MODE_JSON; break;
		case 'A': set_action (R_BIN_REQ_LISTARCHS); break;
		case 'a': arch = opt.arg; break;
		case 'C':
			set_action (R_BIN_REQ_CREATE);
			create = strdup (opt.arg);
			break;
		case 'k': query = opt.arg; break;
		case 'K': chksum = opt.arg; break;
		case 'c':
			if (is_active (R_BIN_REQ_CLASSES)) {
				rad = R_MODE_CLASSDUMP;
			} else {
				set_action (R_BIN_REQ_CLASSES);
			}
			break;
		case 'f': arch_name = opt.arg; break;
		case 'F': forcebin = opt.arg; break;
		case 'b': bits = r_num_math (NULL, opt.arg); break;
		case 'm':
			at = r_num_math (NULL, opt.arg);
			set_action (R_BIN_REQ_SRCLINE);
			break;
		case 'i':
			set_action (R_BIN_REQ_IMPORTS);
			break;
		case 's':
			set_action (R_BIN_REQ_SYMBOLS);
			break;
		case 'S':
			if (is_active (R_BIN_REQ_SEGMENTS)) {
				action &= ~R_BIN_REQ_SEGMENTS;
				action |= R_BIN_REQ_SECTIONS_MAPPING;
			} else if (is_active (R_BIN_REQ_SECTIONS)) {
				action &= ~R_BIN_REQ_SECTIONS;
				action |= R_BIN_REQ_SEGMENTS;
			} else {
				set_action (R_BIN_REQ_SECTIONS);
			}
			break;
		case 'z':
			if (is_active (R_BIN_REQ_STRINGS)) {
				if (rawstr) {
					/* rawstr mode 2 means that we are not going */
					/* to store them just dump'm all to stdout */
					rawstr = 2;
				} else {
					rawstr = 1;
				}
			} else {
				set_action (R_BIN_REQ_STRINGS);
			}
			break;
		case 'Z': set_action (R_BIN_REQ_SIZE); break;
		case 'I': set_action (R_BIN_REQ_INFO); break;
		case 'J':
			rabin_env_print (cons, opt.arg);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 0;
		case 'H':
			set_action (R_BIN_REQ_FIELDS);
			break;
		case 'd':
			set_action (R_BIN_REQ_ADDRLINE);
			break;
		case 'P':
			if (is_active (R_BIN_REQ_PDB)) {
				set_action (R_BIN_REQ_PDB_DWNLD);
				unset_action (R_BIN_REQ_PDB);
			} else {
				set_action (R_BIN_REQ_PDB);
			}
			break;
		case 'D':
			if (argv[opt.ind] && argv[opt.ind + 1] &&
				(!argv[opt.ind + 1][0] || !strcmp (argv[opt.ind + 1], "all"))) {
				r_config_set (core.config, "bin.lang", argv[opt.ind]);
				r_config_set_b (core.config, "bin.demangle", true);
				opt.ind += 2;
			} else {
				do_demangle = argv[opt.ind];
			}
			break;
		case 'e':
			if (action & R_BIN_REQ_ENTRIES) {
				action &= ~R_BIN_REQ_ENTRIES;
				action |= R_BIN_REQ_INITFINI;
			} else {
				set_action (R_BIN_REQ_ENTRIES);
			}
			break;
		case 'E': set_action (R_BIN_REQ_EXPORTS); break;
		case 'u': set_action (R_BIN_REQ_RESOURCES); break;
		case 'Q': set_action (R_BIN_REQ_DLOPEN); break;
		case 'M': set_action (R_BIN_REQ_MAIN); break;
		case 'l': set_action (R_BIN_REQ_LIBS); break;
		case 'R': set_action (R_BIN_REQ_RELOCS); break;
		case 'x': set_action (R_BIN_REQ_EXTRACT); break;
		case 'X': set_action (R_BIN_REQ_PACKAGE); break;
		case 'y': set_action (R_BIN_REQ_TYPES); break;
		case 'O':
			op = opt.arg;
			set_action (R_BIN_REQ_OPERATION);
			if (isBinopHelp (op)) {
				r_cons_printf (cons, "Usage: iO [expression]:\n"
				" e/0x8048000       change entrypoint\n"
				" d/s/1024          dump symbols\n"
				" d/S/.text         dump section\n"
				" r/.data/1024      resize section\n"
				" R                 remove RPATH\n"
				" a/l/LIBRARY      add ELF DT_NEEDED or Mach-O LC_LOAD_DYLIB\n"
				" w/weak//usr/lib/libfoo.dylib    make Mach-O dylib load weak\n"
				" w/strong//usr/lib/libfoo.dylib  make Mach-O dylib load required\n"
				" w/symweak/NAME    make an ELF or Mach-O import weak\n"
				" w/symstrong/NAME  restore a required ELF or Mach-O import\n"
				" p/.data/rwx       change section permissions\n"
				" P/LOAD0/rwx       change segment permissions (elf: LOAD0, GNU_STACK, PHDR, ...; mach-o: __TEXT, __DATA, ...)\n"
				" c                 verify checksums and code signature hashes (dex, elf, pe, mach-o, snes, smd, sms)\n"
				" c/fix             rewrite the checksums that do not match\n"
				" C                 show LDID entitlements\n");
				rabin_core_fini (&core, core_cons);
				free (state.stdin_buf);
				return 0;
			}
			if (opt.ind == argc) {
				R_LOG_ERROR ("Missing filename");
				rabin_core_fini (&core, core_cons);
				free (state.stdin_buf);
				return 1;
			}
			break;
		case 'o': output = opt.arg; break;
		case 'p': va = false; break;
		case 'r': rad = true; break;
		case 'v':
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return r_main_version_print (cons, "rabin2", 0);
		case 'L':
			set_action (R_BIN_REQ_LISTPLUGINS);
			break;
		case 'G':
			laddr = r_num_math (NULL, opt.arg);
			if (laddr == UT64_MAX) {
				va = false;
			}
			break;
		case 'B':
			{
				const char *err = NULL;
				// baddr = r_num_math_err (core.num, opt.arg, &err);
				baddr = r_num_math_err (NULL, opt.arg, &err);
				if (err) {
					R_LOG_ERROR ("%s in base address (-B): '%s'", err, opt.arg);
					return 1;
				}
			}
			break;
		case '@':
			at = r_num_math (NULL, opt.arg);
			if (at == 0LL && *opt.arg != '0') {
				at = UT64_MAX;
			}
			break;
		case 'n':
			name = opt.arg;
			break;
		case 'N':
			{
				const char *colon = strchr (opt.arg, ':');
				r_config_set (core.config, "bin.str.min", opt.arg);
				if (colon) {
					r_config_set (core.config, "bin.str.max", colon + 1);
				}
			}
			break;
		case 'h':
			help++;
			break;
		default:
			action |= R_BIN_REQ_HELP;
			break;
		}
	}
	if (help) {
		rabin_core_fini (&core, core_cons);
		free (create);
		free (state.stdin_buf);
		return rabin_show_help (cons, help > 1? 2: 0);
	}
	core.io->va = va;

	PJ *pj = NULL;
	if (rad == R_MODE_JSON) {
		pj = r_core_pj_new (&core);
	}

	if (is_active (R_BIN_REQ_LISTPLUGINS)) {
		const char *plugin_name = NULL;
		if (opt.ind < argc) {
			plugin_name = argv[opt.ind];
		}
		list_plugins (&core, plugin_name, pj, rad);
		if (rad == R_MODE_JSON) {
			r_cons_println (cons, pj_string (pj));
			pj_free (pj);
		}
		r_cons_flush (cons);
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 0;
	}

	if (do_demangle) {
		char *res = NULL;
		RBinLanguage type = R_BIN_LANG_NONE;
		if (!*do_demangle || !strcmp (do_demangle, "?") || !strcmp (do_demangle, "help")) {
			char *s = r_bin_demangle_list (core.bin);
			r_cons_print (cons, s);
			free (s);
			r_cons_flush (cons);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 0;
		}
		if ((argc - opt.ind) < 2) {
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return rabin_show_help (cons, 0);
		}
		file = argv[opt.ind + 1];
		type = r_bin_demangle_type (do_demangle);
		bin->options.demangle_trylib = type == R_BIN_LANG_SWIFT && r_config_get_b (core.config, "bin.demangle.trylib");
		if (!strcmp (file, "-")) {
			for (;;) {
				char *s = stdin_gets (&state);
				if (R_STR_ISEMPTY (s)) {
					free (s);
					break;
				}
				res = __demangleAs (bin, type, s);
				if (!res) {
					R_LOG_ERROR ("Unknown lang to demangle. Use: cxx, ibmxl, msvc, dlang, rust, pascal, java, objc, swift");
					rabin_core_fini (&core, core_cons);
					free (state.stdin_buf);
					return 1;
				}
				if (R_STR_ISNOTEMPTY (res)) {
					r_cons_printf (cons, "%s\n", res);
				} else if (*s) {
					r_cons_printf (cons, "%s\n", s);
				}
				R_FREE (res);
				free (s);
			}
			free (stdin_gets (&state));
		} else {
			res = __demangleAs (bin, type, file);
			if (R_STR_ISNOTEMPTY (res)) {
				r_cons_printf (cons, "%s\n", res);
				free (res);
				rabin_core_fini (&core, core_cons);
				free (state.stdin_buf);
				return 0;
			}
			r_cons_printf (cons, "%s\n", file);
		}
		free (res);
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 1;
	}
	file = (char *)argv[opt.ind];

	if (file && !*file) {
		R_LOG_ERROR ("Cannot open empty path");
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 1;
	}

	if (!query) {
		if (action & R_BIN_REQ_HELP || action == R_BIN_REQ_UNK || !file) {
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return rabin_show_help (cons, 0);
		}
	}
	char arch_buf[32];
	const char *arch_bits = arch? strchr (arch, '_'): NULL;
	if (arch_bits) {
		r_str_ncpy (arch_buf, arch, R_MIN (sizeof (arch_buf), arch_bits - arch + 1));
		arch = arch_buf;
		bits = r_num_math (NULL, arch_bits + 1);
	}
	if (action & R_BIN_REQ_CREATE) {
		// TODO: move in a function outside
		RBuffer *b;
		int datalen, codelen;
		ut8 *data = NULL, *code = NULL;
		char *p2, *p = strchr (create, ':');
		if (!p) {
			R_LOG_ERROR ("Invalid format for -C flag. Use 'format:code:data (in hexpairs)");
			free (create);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
		*p++ = 0;
		p2 = strchr (p, ':');
		if (p2) {
			// has data
			*p2++ = 0;
			data = malloc (strlen (p2) + 1);
			datalen = r_hex_str2bin (p2, data);
			if (datalen < 0) {
				datalen = -datalen;
			}
		} else {
			data = NULL;
			datalen = 0;
		}
		code = malloc (strlen (p) + 1);
		if (!code) {
			free (create);
			free (data);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
		codelen = r_hex_str2bin (p, code);
		RBinArchOptions opts;
		r_bin_arch_options_init (&opts, arch, bits);
		b = r_bin_create (bin, create, code, codelen, data, datalen, &opts);
		if (b) {
			ut64 tmpsz;
			const ut8 *tmp = r_buf_data (b, &tmpsz);
			if (r_file_dump (file, tmp, tmpsz, 0)) {
				R_LOG_INFO ("Dumped %" PFMT64d " bytes in '%s'", tmpsz, file);
				(void)r_file_chmod (file, "+x", 0);
			} else {
				R_LOG_ERROR ("Cannot dump bytes into a.out");
			}
			r_unref (b);
		} else {
			R_LOG_ERROR ("Cannot create binary for this format '%s'", create);
		}
		free (create);
		free (code);
		free (data);
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 0;
	}
	if (rawstr == 2) {
		unset_action (R_BIN_REQ_STRINGS);
	}
	r_config_set_i (core.config, "bin.str.raw", rawstr);

	if (!file) {
		R_LOG_ERROR ("Missing file");
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 1;
	}

	if (R_STR_ISNOTEMPTY (file) && action & R_BIN_REQ_DLOPEN) {
#if R2__UNIX__ && HAVE_FORK
		int child = r_sandbox_check (R_SANDBOX_GRAIN_EXEC)? r_sys_fork (): -1;
		if (child == -1) {
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
		if (child > 0) {
			int status;
			int waited;
			do {
				waited = waitpid (child, &status, 0);
			} while (waited == -1 && errno == EINTR);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return waited == child && WIFEXITED (status)? WEXITSTATUS (status): 1;
		}
#endif
		void *addr = r_lib_dl_open (file, false);
		int rc = addr? 0: 1;
		if (addr) {
			R_LOG_INFO ("%s is loaded at 0x%" PFMT64x, file, (ut64) (size_t) (addr));
			r_lib_dl_close (addr);
		} else {
			R_LOG_ERROR ("Cannot open the '%s' library", file);
		}
#if R2__UNIX__ && HAVE_FORK
		r_sys_exit (rc, true);
#endif
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return rc;
	}
	if (action & R_BIN_REQ_PACKAGE) {
		RList *files = r_list_newf (NULL);
		const char *format = argv[opt.ind];
		const char *file = argv[opt.ind + 1];
		int i, rc = 0;

		if (opt.ind + 3 > argc) {
			R_LOG_ERROR ("Usage: rabin2 -X [fat|zip] foo.zip a b c");
			free (state.stdin_buf);
			rabin_core_fini (&core, core_cons);
			return 1;
		}

		R_LOG_INFO ("FMT %s", format);
		R_LOG_INFO ("PKG %s", file);
		for (i = opt.ind + 2; i < argc; i++) {
			R_LOG_INFO ("ADD %s", argv[i]);
			r_list_append (files, (void *)argv[i]);
		}
		RBuffer *buf = r_bin_package (core.bin, format, file, files);
		/* TODO: return bool or something to catch errors\n") */
		if (buf) {
			bool ret = r_buf_dump (buf, file);
			r_unref (buf);
			if (!ret) {
				rc = 1;
			}
		}
		rabin_core_fini (&core, core_cons);
		r_list_free (files);
		free (state.stdin_buf);
		return rc;
	}

	if (R_STR_ISNOTEMPTY (file)) {
		if (r_core_file_open (&core, file, R_PERM_R, 0)) {
			fd = r_io_fd_get_current (core.io);
			if (fd == -1) {
				R_LOG_ERROR ("Cannot open file '%s'", file);
				rabin_core_fini (&core, core_cons);
				free (state.stdin_buf);
				return 1;
			}
		} else {
			R_LOG_ERROR ("Cannot open file '%s'", file);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
	}
	bin->options.minstrlen = r_config_get_i (core.config, "bin.str.min");
	bin->options.maxstrbuf = r_config_get_i (core.config, "bin.str.maxbuf");

	r_bin_force_plugin (bin, forcebin);
	r_bin_load_filter (bin, action);

	RBinFileOptions bo;
	r_bin_file_options_init (&bo, fd, baddr, laddr, rawstr);
	bo.xtr_idx = xtr_idx;

	if (!r_bin_open (bin, file, &bo)) {
		// if this return false means that we did not return a valid bin object
		// but we have yet the chance that this file is a fat binary
		if (!bin->cur || !bin->cur->xtr_data) {
			R_LOG_ERROR ("Cannot open file");
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
	}
	RBinXtrData *selected = NULL;
	if (arch_name && *arch_name == '@') {
		selected = subbin_at (bin->cur, arch_name + 1);
		if (!selected || arch || bits || !r_bin_file_object_new_from_xtr_data (bin, bin->cur, baddr, laddr, selected)) {
			R_LOG_ERROR ("Cannot select sub-bin %s", arch_name);
			rabin_core_fini (&core, core_cons);
			free (state.stdin_buf);
			return 1;
		}
	} else {
		(void)r_core_bin_update_arch_bits (&core);
	}

	if (baddr != UT64_MAX) {
		r_bin_set_baddr (bin, baddr);
	}
	if (rawstr == 2) {
		RBinFile *bf = r_bin_cur (core.bin);
		if (bf) {
			bf->strmode = rad;
			RStrBuf output = {0};
			r_bin_dump_strings (bf, bin->options.minstrlen, bf->rawstr, &output);
			r_cons_write (cons, r_strbuf_get (&output), r_strbuf_length (&output));
			r_strbuf_fini (&output);
		}
	}
	if (query) {
		if (rad) {
			r_core_bin_export_info (&core, R_MODE_RADARE);
			r_cons_flush (cons);
		} else {
			if (!strcmp (query, "-")) {
				__sdb_prompt (cons, &state, bin->cur->sdb);
			} else {
				char *query_out = sdb_querys (bin->cur->sdb, NULL, 0, query);
				if (query_out) {
					r_cons_print (cons, query_out);
					free (query_out);
				}
			}
		}
		rabin_core_fini (&core, core_cons);
		free (state.stdin_buf);
		return 0;
	}
#define run_action(n, x, y) \
	{ \
		if (action &(x)) { \
			if (pj) { \
				pj_k (pj, n); \
			} \
			if (!r_core_bin_info (&core, y, pj, rad, va, &filter, chksum)) { \
				R_LOG_ERROR ("Missing bin header %s", n); \
			}; \
		} \
	}
	core.bin = bin;
	filter.addr = at;
	filter.name = name;
	core.cons->context->is_interactive = false;

	if (pj) {
		pj_o (pj);
		if (selected) {
			pj_ko (pj, "subbin");
			pj_kn (pj, "offset", selected->offset);
			pj_kn (pj, "size", selected->size);
			pj_end (pj);
		}
	}
	// List fatmach0 sub-binaries, etc
	if (action & R_BIN_REQ_LISTARCHS || (!selected && (arch || bits || arch_name) && !r_bin_select (bin, arch, bits, arch_name))) {
		int arch_mode = (rad == R_MODE_SIMPLEST || rad == R_MODE_SIMPLE)? 'q'
			: (rad == R_MODE_JSON)? 'j': 1;
		char *output = r_bin_list_archs (bin, pj, NULL, arch_mode);
		r_cons_print (cons, output);
		free (output);
	}
	if (action & R_BIN_REQ_PDB_DWNLD) {
		SPDBOptions pdbopts;
		pdbopts.user_agent = (char *)r_config_get (core.config, "pdb.useragent");
		pdbopts.symbol_server = (char *)r_config_get (core.config, "pdb.server");
		pdbopts.extract = r_config_get_i (core.config, "pdb.extract");

		if ((tmp = r_sys_getenv ("RABIN2_SYMSTORE"))) {
			r_config_set (core.config, "pdb.symstore", tmp);
			R_FREE (tmp);
		}
		pdbopts.symbol_store_path = (char *)r_config_get (core.config, "pdb.symstore");
		if (pj) {
			pj_k (pj, "pdb");
		}
		r_bin_pdb_download (&core, pj, &pdbopts);
	}

	if ((tmp = r_sys_getenv ("RABIN2_PREFIX"))) {
		r_config_set (core.config, "bin.prefix", tmp);
		free (tmp);
	}

	if (!(action & R_BIN_REQ_EXTRACT)) {
		run_action ("sections", R_BIN_REQ_SECTIONS, R_CORE_BIN_ACC_SECTIONS);
		run_action ("segments", R_BIN_REQ_SEGMENTS, R_CORE_BIN_ACC_SEGMENTS);
	}
	run_action ("entries", R_BIN_REQ_ENTRIES, R_CORE_BIN_ACC_ENTRIES);
	run_action ("initfini", R_BIN_REQ_INITFINI, R_CORE_BIN_ACC_INITFINI);
	run_action ("main", R_BIN_REQ_MAIN, R_CORE_BIN_ACC_MAIN);
	if ((action & R_BIN_REQ_IMPORTS) && rad == R_MODE_JSON) {
		r_core_bin_info (&core, R_CORE_BIN_ACC_INFO, NULL, R_MODE_SET, va, NULL, NULL);
	}
	run_action ("imports", R_BIN_REQ_IMPORTS, R_CORE_BIN_ACC_IMPORTS);
	run_action ("classes", R_BIN_REQ_CLASSES, R_CORE_BIN_ACC_CLASSES);
	run_action ("symbols", R_BIN_REQ_SYMBOLS, R_CORE_BIN_ACC_SYMBOLS);
	run_action ("exports", R_BIN_REQ_EXPORTS, R_CORE_BIN_ACC_EXPORTS);
	if (!(action & R_BIN_REQ_EXTRACT)) {
		run_action ("resources", R_BIN_REQ_RESOURCES, R_CORE_BIN_ACC_RESOURCES);
	}
	run_action ("strings", R_BIN_REQ_STRINGS, R_CORE_BIN_ACC_STRINGS);
	run_action ("info", R_BIN_REQ_INFO, R_CORE_BIN_ACC_INFO);
	run_action ("fields", R_BIN_REQ_FIELDS, R_CORE_BIN_ACC_FIELDS);
	run_action ("header", R_BIN_REQ_HEADER, R_CORE_BIN_ACC_HEADER);
	run_action ("libs", R_BIN_REQ_LIBS, R_CORE_BIN_ACC_LIBS);
	run_action ("relocs", R_BIN_REQ_RELOCS, R_CORE_BIN_ACC_RELOCS);
	run_action ("addrline", R_BIN_REQ_ADDRLINE, R_CORE_BIN_ACC_ADDRLINE);
	run_action ("pdb", R_BIN_REQ_PDB, R_CORE_BIN_ACC_PDB);
	// run_action ("pdb", R_BIN_REQ_PDB_DWNLD, R_CORE_BIN_ACC_PDB);
	run_action ("size", R_BIN_REQ_SIZE, R_CORE_BIN_ACC_SIZE);
	run_action ("versioninfo", R_BIN_REQ_VERSIONINFO, R_CORE_BIN_ACC_VERSIONINFO);
	run_action ("signature", R_BIN_REQ_SIGNATURE, R_CORE_BIN_ACC_SIGNATURE);
	run_action ("trycatch", R_BIN_REQ_TRYCATCH, R_CORE_BIN_ACC_TRYCATCH);
	run_action ("types", R_BIN_REQ_TYPES, R_CORE_BIN_ACC_TYPES);
	run_action ("hashes", R_BIN_REQ_HASHES, R_CORE_BIN_ACC_HASHES);
	run_action ("sections mapping", R_BIN_REQ_SECTIONS_MAPPING, R_CORE_BIN_ACC_SECTIONS_MAPPING);
	if (action & R_BIN_REQ_SRCLINE) {
		rabin_show_srcline (cons, bin, at);
	}
	if (action & R_BIN_REQ_EXTRACT) {
		const bool extract_sections = action & R_BIN_REQ_SECTIONS;
		const bool extract_segments = action & R_BIN_REQ_SEGMENTS;
		const bool extract_resources = action & R_BIN_REQ_RESOURCES;
		RBinFile *bf = r_bin_cur (bin);
		if (extract_sections && (!bf || !r_bin_file_extract_sections (bf, output, false))) {
			retval = 1;
		}
		if (extract_segments && (!bf || !r_bin_file_extract_sections (bf, output, true))) {
			retval = 1;
		}
		if (extract_resources && !rabin_extract_resources (bin, output)) {
			retval = 1;
		}
		if (!extract_sections && !extract_segments && !extract_resources) {
			if (bf && bf->xtr_data) {
				if (!rabin_extract (cons, bin, (!arch && !arch_name && !bits), output)) {
					retval = 1;
				}
			} else {
				R_LOG_ERROR ("Cannot extract bins from '%s'. No supported plugins found!", bin->file);
				retval = 1;
			}
		}
	}
	if (op && action & R_BIN_REQ_OPERATION) {
		if (!rabin_do_operation (cons, bin, op, rad, output, file, !arch && !arch_name && !bits)) {
			retval = 1;
		}
	}
	if (pj) {
		pj_end (pj);
		r_cons_println (cons, pj_string (pj));
	}

	pj_free (pj);
	r_cons_flush (cons);
	rabin_core_fini (&core, core_cons);
	free (state.stdin_buf);

	return retval;
}
R_API int r_main_rabin2(int argc, const char **argv) {
	bool own_cons;
	RCons *cons = r_main_cons_init (&own_cons);
	bool interactive = r_cons_is_interactive (cons);
	int ret = rabin2_main (cons, argc, argv);
	cons->context->is_interactive = interactive;
	return r_main_cons_fini (cons, own_cons, ret);
}

