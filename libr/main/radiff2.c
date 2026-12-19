/* radare - LGPL - Copyright 2009-2026 - pancake */

#define R_LOG_ORIGIN "radiff2"

#include <r_core.h>
#include <r_main.h>

R_VEC_TYPE (RVecRBinStringPtr, RBinString *);

typedef enum {
	ROF_HEXDUMP, // MODE_COLS
	ROF_HEXII, // MODE_COLSII
} RadiffOutputFormat;

enum {
	MODE_DIFF,
	MODE_DIFF_STRS,
	MODE_DIFF_IMPORTS,
	MODE_DIFF_SYMBOLS,
	MODE_DIFF_SECTIONS,
	MODE_DIFF_CLASSES,
	MODE_DIFF_METHODS,
	MODE_DIFF_FIELDS,
	MODE_DIST_MYERS,
	MODE_DIST_LEVENSHTEIN,
	MODE_CODE,
	MODE_GRAPH,
	MODE_COLS,
	MODE_COLSII,
	MODE_XPATCH,
};

enum {
	GRAPH_DEFAULT_MODE,
	GRAPH_SDB_MODE,
	GRAPH_JSON_MODE,
	GRAPH_JSON_DIS_MODE,
	GRAPH_JSON_PAIR_MODE,
	GRAPH_TINY_MODE,
	GRAPH_INTERACTIVE_MODE,
	GRAPH_DOT_MODE,
	GRAPH_MERMAID_MODE,
	GRAPH_STAR_MODE,
	GRAPH_GML_MODE
};

typedef struct {
	RCore *core;
	const ut8 *buf;
	ut64 size;
	ut64 offset;
	ut64 cursor;
} RadiffDisasm;

typedef struct {
	ut64 gdiff_start;
	bool zignatures;
	const char *file;
	const char *file2;
	ut32 count;
	bool showcount;
	bool useva;
	int delta;
	bool json_started;
	int diffmode;
	bool diffops;
	int mode;
	int gmode;
	bool disasm;
	bool pdc;
	RadiffDisasm disasm_a;
	RadiffDisasm disasm_b;
	RDiffOp disasm_pending;
	bool quiet;
	bool hex_detail;
	RCore *core;
	const char *arch;
	RList *runcmd;
	int bits;
	int analysis_level;
	int threshold;
	bool verbose;
	RList *evals;
	PJ *pj;
	ut64 baddr;
	bool thready;
	RCons *cons;
	bool own_cons;
	ut64 offset_a;
	ut64 offset_b;
	ut64 length_a;
	ut64 length_b;
	const ut8 *bufa_end;
	const ut8 *bufb_end;
} RadiffOptions;

static RCore *opencore(RadiffOptions *ro, const char *f) {
	RListIter *iter;
	const ut64 baddr = UT64_MAX;
	const char *e;
	RCore *c = r_core_new ();
	if (!c) {
		return NULL;
	}
	r_core_loadlibs (c, R_LIB_LOAD_ALL, NULL);
	r_config_set_b (c->config, "io.va", ro->useva);
	r_config_set_b (c->config, "scr.interactive", false);
	r_list_foreach (ro->evals, iter, e) {
		char *res = r_config_eval (c->config, e, 0, NULL);
		if (res) {
			r_cons_print (c->cons, res);
			free (res);
		}
	}
	if (ro->arch) {
		r_config_set (c->config, "asm.arch", ro->arch);
	}
	if (ro->bits) {
		r_config_set_i (c->config, "asm.bits", ro->bits);
	}
	if (f) {
		RIODesc *rfile = NULL;
#if R2__WINDOWS__
		char *winf = r_acp_to_utf8 (f);
		rfile = r_core_file_open (c, winf, 0, 0);
		free (winf);
#else
		rfile = r_core_file_open (c, f, 0, 0);
#endif

		if (!rfile) {
			r_core_free (c);
			return NULL;
		}
		if (!r_core_bin_load (c, NULL, baddr)) {
			r_core_free (c);
			return NULL;
		}
		(void)r_core_bin_update_arch_bits (c);

		// force PA mode when working with raw bins
		RVecRBinSection *sections = r_bin_get_sections_vec (c->bin);
		if (r_bin_cur (c->bin) && (!sections || RVecRBinSection_empty (sections))) {
			r_config_set_i (c->config, "io.va", false);
		}
		if (ro->analysis_level) {
			const char *cmd = "aac";
			switch (ro->analysis_level) {
			case 1: cmd = "aa"; break;
			case 2: cmd = "aaa"; break;
			case 3: cmd = "aaaa"; break;
			case 4: cmd = "aaaaa"; break;
			}
			r_core_cmd0 (c, cmd);
		}
		if (ro->runcmd) {
			const char *cmd;
			RListIter *iter;
			r_list_foreach (ro->runcmd, iter, cmd) {
				r_core_cmd0 (c, cmd);
			}
		}
		// generate zignaturez?
		if (ro->zignatures) {
			r_core_cmd0 (c, "zg");
		}
		r_cons_flush (c->cons);
	}
	// TODO: must enable io.va here if wanted .. r_config_set_i (c->config, "io.va", va);
	return c;
}

// text from the change up to the next NUL, without reading past the buffer
static char *diff_context(const ut8 *buf, int len, const ut8 *end) {
	const int max = (end && buf < end)? (int)R_MIN (end - buf, ST32_MAX): len;
	char *s = r_str_ndup ((const char *)buf, max);
	char *e = s? r_str_escape (s): NULL;
	free (s);
	return e;
}

static int cb_xpatch(RDiff *d, void *user, RDiffOp *op) {
	int i;
	RadiffOptions *ro = (RadiffOptions *)user;
	r_cons_printf (ro->cons, "@@ u8,u8,%%2x -0x%08" PFMT64x ",%d, +0x%08" PFMT64x ",%d @@\n",
		op->a_off + ro->baddr, op->a_len,
		op->b_off + ro->baddr, op->b_len);
	r_cons_print (ro->cons, "- '");
	for (i = 0; i < op->a_len; i++) {
		r_cons_printf (ro->cons, "%02x", op->a_buf[i]);
	}
	r_cons_print (ro->cons, "'\n+ '");
	for (i = 0; i < op->b_len; i++) {
		r_cons_printf (ro->cons, "%02x", op->b_buf[i]);
	}
	r_cons_print (ro->cons, "'\n");
	return 1;
}

static ut64 disasm_address(RadiffOptions *ro, RadiffDisasm *dis, ut64 off) {
	ut64 paddr = dis->offset + off;
	RBinObject *obj = r_bin_cur_object (dis->core->bin);
	RBinSection *section = obj? r_bin_get_section_at (obj, paddr, false): NULL;
	if (ro->useva && section) {
		return r_bin_get_vaddr (dis->core->bin, paddr,
			section->vaddr + paddr - section->paddr) + ro->baddr;
	}
	return paddr + ro->baddr;
}

static void disasm_range(RadiffOptions *ro, RadiffDisasm *dis, ut64 *off, ut32 *len) {
	if (!*len || *off >= dis->size) {
		return;
	}
	ut64 end = *off + R_MIN ((ut64)*len, dis->size - *off);
	ut64 start = 0;
	ut64 paddr = dis->offset + *off;
	RBinObject *obj = r_bin_cur_object (dis->core->bin);
	RBinSection *section = obj? r_bin_get_section_at (obj, paddr, false): NULL;
	if (section && section->paddr > dis->offset) {
		start = section->paddr - dis->offset;
	}
	// Symbols provide instruction boundaries without analyzing the whole file.
	ut64 addr = disasm_address (ro, dis, *off);
	r_flag_space_push (dis->core->flags, R_FLAGS_FS_SYMBOLS);
	RFlagItem *flag = r_flag_get_at (dis->core->flags, addr - ro->baddr, true);
	if (flag) {
		ut64 flag_addr = flag->addr + ro->baddr;
		if (flag_addr <= addr && addr - flag_addr <= *off - start) {
			start = *off - (addr - flag_addr);
		}
	}
	r_flag_space_pop (dis->core->flags);
	if (dis->cursor >= start && dis->cursor <= *off) {
		start = dis->cursor;
	}
	ut64 cursor = start;
	while (cursor < end) {
		RAnalOp insn;
		r_asm_set_pc (dis->core->rasm, addr + cursor - *off);
		int size = r_asm_disassemble (dis->core->rasm, &insn,
			dis->buf + cursor, R_MIN (dis->size - cursor, ST32_MAX));
		r_anal_op_fini (&insn);
		size = R_MIN (R_MAX (size, 1), dis->size - cursor);
		if (cursor <= *off) {
			start = cursor;
		}
		dis->cursor = cursor;
		cursor += size;
	}
	*off = start;
	*len = cursor - start;
}

static void disasm_print(RadiffOptions *ro, RadiffDisasm *dis, ut64 off, ut32 len, bool added) {
	const char *prefix = added? "+": "-";
	const char *color = ro->quiet? "": added? Color_GREEN: Color_RED;
	ut64 end = off + len;
	ut64 addr = disasm_address (ro, dis, off);
	r_cons_printf (ro->cons, "%s%s%s 0x%08" PFMT64x "  ", prefix, prefix, prefix,
		dis->offset + off + ro->baddr);
	ut64 i;
	for (i = off; i < end; i++) {
		r_cons_printf (ro->cons, "%02x", dis->buf[i]);
	}
	r_cons_newline (ro->cons);
	while (off < end) {
		RAnalOp insn;
		r_asm_set_pc (dis->core->rasm, addr);
		int size = r_asm_disassemble (dis->core->rasm, &insn,
			dis->buf + off, R_MIN (end - off, ST32_MAX));
		r_cons_printf (ro->cons, "%s%s 0x%08" PFMT64x "  %s%s\n", color,
			prefix, addr, r_str_get (insn.mnemonic), ro->quiet? "": Color_RESET);
		r_anal_op_fini (&insn);
		size = R_MIN (R_MAX (size, 1), end - off);
		off += size;
		addr += size;
	}
}

static void disasm_flush(RadiffOptions *ro) {
	RDiffOp *op = &ro->disasm_pending;
	if (op->a_buf) {
		disasm_print (ro, &ro->disasm_a, op->a_off, op->a_len, false);
		disasm_print (ro, &ro->disasm_b, op->b_off, op->b_len, true);
		op->a_buf = NULL;
	}
}

static void disasm_diff(RadiffOptions *ro, RDiffOp *op) {
	if (!ro->disasm_a.core) {
		ro->disasm_a.core = opencore (ro, ro->file);
	}
	if (!ro->disasm_b.core) {
		ro->disasm_b.core = opencore (ro, ro->file2);
	}
	if (!ro->disasm_a.core || !ro->disasm_b.core) {
		return;
	}
	RDiffOp expanded = *op;
	// the disassembler works on buffer offsets
	expanded.a_off -= ro->disasm_a.offset;
	expanded.b_off -= ro->disasm_b.offset;
	disasm_range (ro, &ro->disasm_a, &expanded.a_off, &expanded.a_len);
	disasm_range (ro, &ro->disasm_b, &expanded.b_off, &expanded.b_len);
	RDiffOp *pending = &ro->disasm_pending;
	if (pending->a_buf && expanded.a_off <= pending->a_off + pending->a_len
			&& expanded.b_off <= pending->b_off + pending->b_len) {
		pending->a_len = R_MAX (pending->a_off + pending->a_len,
			expanded.a_off + expanded.a_len) - pending->a_off;
		pending->b_len = R_MAX (pending->b_off + pending->b_len,
			expanded.b_off + expanded.b_len) - pending->b_off;
	} else {
		disasm_flush (ro);
		*pending = expanded;
	}
}

static int cb(RDiff *d, void *user, RDiffOp *op) {
	int i;
	RadiffOptions *ro = (RadiffOptions *)user;
	if (ro->showcount) {
		ro->count++;
		return 1;
	}
	switch (ro->diffmode) {
	case 'U': // 'U' in theory never handled here
	case 'u':
		if (op->a_len > 0) {
			if (!ro->quiet) {
				printf (Color_RED);
			}
			printf ("-0x%08" PFMT64x ":", op->a_off + ro->baddr);
			for (i = 0; i < op->a_len; i++) {
				printf ("%02x ", op->a_buf[i]);
			}
			if (!ro->quiet) {
				char *p = diff_context (op->a_buf, op->a_len, ro->bufa_end);
				printf (" \"%s\"", r_str_get (p));
				free (p);
				printf (Color_RESET);
			}
			printf ("\n");
		}
		if (op->b_len > 0) {
			if (!ro->quiet) {
				printf (Color_GREEN);
			}
			printf ("+0x%08" PFMT64x ":", op->b_off + ro->baddr);
			for (i = 0; i < op->b_len; i++) {
				printf ("%02x ", op->b_buf[i]);
			}
			if (!ro->quiet) {
				char *p = diff_context (op->b_buf, op->b_len, ro->bufb_end);
				printf (" \"%s\"", r_str_get (p));
				free (p);
				printf (Color_RESET);
			}
			printf ("\n");
		}
		return 1;
	case 'r':
		if (ro->disasm) {
			R_LOG_WARN ("r2cmds (-r) + disasm (-D) is not yet implemented");
		}
		// address in A after the bytes inserted or removed so far
		const ut64 addr = op->a_off + ro->delta + ro->baddr;
		if (op->a_len != op->b_len) {
			if (op->a_len > 0) {
				printf ("r-%d @ 0x%08" PFMT64x "\n", op->a_len, addr);
			}
			if (op->b_len > 0) {
				printf ("r+%d @ 0x%08" PFMT64x "\n", op->b_len, addr);
			}
			ro->delta += (int)op->b_len - (int)op->a_len;
		}
		if (op->b_len > 0) {
			printf ("wx ");
			for (i = 0; i < op->b_len; i++) {
				printf ("%02x", op->b_buf[i]);
			}
			printf (" @ 0x%08" PFMT64x "\n", addr);
		}
		return 1;
	case 'j':
		// TODO PJ
		if (ro->disasm) {
			R_LOG_WARN ("JSON (-j) + disasm (-D) not yet implemented");
		}
		{
			PJ *pj = ro->pj;
			pj_o (pj);
			pj_kn (pj, "addr", op->a_off + ro->baddr);
			char *hex_from = r_hex_bin2strdup (op->a_buf, op->a_len);
			pj_ks (pj, "from", hex_from);
			char *hex_to = r_hex_bin2strdup (op->b_buf, op->b_len);
			pj_ks (pj, "to", hex_to);
			pj_end (pj);
		}
		return 1;
	case 0:
	default:
		if (ro->disasm) {
			disasm_diff (ro, op);
			return 1;
		}
		printf ("0x%08" PFMT64x " ", op->a_off + ro->baddr);
		for (i = 0; i < op->a_len; i++) {
			printf ("%02x", op->a_buf[i]);
		}
		printf (" => ");
		for (i = 0; i < op->b_len; i++) {
			printf ("%02x", op->b_buf[i]);
		}
		printf (" 0x%08" PFMT64x "\n", op->b_off + ro->baddr);
		return 1;
	}
	return 0;
}

void print_bytes(const void *p, size_t len, bool big_endian) {
	size_t i;
	for (i = 0; i < len; i++) {
		ut8 ch = ((ut8 *)p)[big_endian? (len - i - 1): i];
		if (write (1, &ch, 1) != 1) {
			break;
		}
	}
}

#include "radiff2_gdiff.inc.c"

static int bcb(RDiff *d, void *user, RDiffOp *op) {
	RadiffOptions *ro = user;
	ut16 USLen = 0;
	int ILen = 0;

	gdiff_copy (ro->gdiff_start, op->a_off);

	// we append data
	if (op->b_len <= 246) {
		ut8 data = op->b_len;
		R_UNUSED_RESULT (write (1, &data, 1));
	} else if (op->b_len <= USHRT_MAX) {
		USLen = (ut16)op->b_len;
		ut8 data = 247;
		R_UNUSED_RESULT (write (1, &data, 1));
		print_bytes (&USLen, sizeof (USLen), true);
	} else if (op->b_len <= INT_MAX) {
		ut8 data = 248;
		R_UNUSED_RESULT (write (1, &data, 1));
		ILen = (int)op->b_len;
		print_bytes (&ILen, sizeof (ILen), true);
	} else {
		// split into multiple DATA, because op->b_len is greater than INT_MAX
		int times = op->b_len / INT_MAX;
		int max = INT_MAX;
		size_t i;
		for (i = 0; i < times; i++) {
			ut8 data = 248;
			if (write (1, &data, 1) != 1) {
				break;
			}
			print_bytes (&max, sizeof (max), true);
			print_bytes (op->b_buf, max, false);
			op->b_buf += max;
		}
		op->b_len = op->b_len % max;

		// print the remaining size
		int remain_size = op->b_len;
		print_bytes (&remain_size, sizeof (remain_size), true);
	}
	print_bytes (op->b_buf, op->b_len, false);
	ro->gdiff_start = op->a_off + op->a_len;
	return 0;
}

static int show_help(int v) {
	printf ("Usage: radiff2 [-options] [-A[A]] [-B #] [-g sym] [-m graph_mode][-t %%] [file] [file]\n");
	if (v) {
		printf (
			"  -a [arch]  specify architecture plugin to use (x86, arm, ..)\n"
			"  -A [-A]    run aaa or aaaa after loading each binary (see -C)\n"
			"  -b [bits]  specify register size for arch (16 (thumb), 32, 64, ..)\n"
			"  -B [baddr] define the base address to add the offsets when listing\n"
			"  -c [cmd]   run given command on every RCore instance\n"
			"  -C         graphdiff code (columns: off-A, match-ratio, off-B) (see -A)\n"
			"  -d         use delta diffing\n"
			"  -D         show disasm instead of hexpairs\n"
			"  -e [k=v]   set eval config var value for all RCore instances\n"
			"  -f [help]  select output format (see '-f help' for details)\n"
			"  -g [arg]   graph diff of [sym] or functions in [off1,off2]\n"
			"  -i [help]  compare bin information (symbols, strings, classes, ..)\n"
			"  -j         output in json format (see -f json)\n"
			"  -l [addr]  specify final offset (length) for diffing, same format as -o\n"
			"  -m [mode]  choose the graph output mode (aditsjJ)\n"
			"  -n         count of changes\n"
			"  -o [addr]  specify initial offset for diffing, can use A:B format\n"
			"  -O         code diffing with opcode bytes only\n"
			"  -p         use physical addressing (io.va=false) (only for radiff2 -AC)\n"
			"  -q         quiet mode (disable colors, reduce output)\n"
			"  -r         output in radare commands\n"
			"  -s         compute edit distance (no substitution, Eugene W. Myers O(ND) diff algorithm)\n"
			"  -ss        compute Levenshtein edit distance (substitution is allowed, O(N^2))\n"
			"  -S [name]  sort code diff (name, namelen, addr, size, type, dist) (only for -C or -g)\n"
			"  -t [0-100] set threshold for code diff (default is 70%%)\n"
			"  -T         analyze files in threads (EXPERIMENTAL, 30%% faster and crashy)\n"
			"  -x         show two column hexdump diffing (-xj reports equal/changed ranges)\n"
			"  -X         use xpatch format for the diffing output\n"
			"  -u         unified output (---+++)\n"
			"  -U         unified output using system 'diff'\n"
			"  -v         show version information\n"
			"  -V         be verbose (current only for -s)\n");
	}
	return 1;
}

#define DUMP_CONTEXT 2
static void dump_cols(RadiffOptions *ro, ut8 *a, int as, ut8 *b, int bs, int w) {
	ut32 sz = R_MIN (as, bs);
	ut32 i, j;
	int ctx = DUMP_CONTEXT;
	int pad = 0;
	if (!a || !b || as < 0 || bs < 0) {
		return;
	}
	switch (w) {
	case 8:
		r_cons_printf (ro->cons, "  offset     0 1 2 3 4 5 6 7 01234567    0 1 2 3 4 5 6 7 01234567\n");
		break;
	case 16:
		r_cons_printf (ro->cons, "  offset     "
					"0 1 2 3 4 5 6 7 8 9 A B C D E F 0123456789ABCDEF    "
					"0 1 2 3 4 5 6 7 8 9 A B C D E F 0123456789ABCDEF\n");
		break;
	default:
		R_LOG_ERROR ("Invalid column width");
		return;
	}
	r_cons_break_push (ro->cons, NULL, NULL);
	for (i = 0; i < sz; i += w) {
		if (r_cons_is_breaked (ro->cons)) {
			break;
		}
		if (i + w >= sz) {
			pad = w - sz + i;
			w = sz - i;
		}
		bool eq = !memcmp (a + i, b + i, w);
		if (eq) {
			ctx--;
			if (ctx == -1) {
				r_cons_printf (ro->cons, "...\n");
				continue;
			}
			if (ctx < 0) {
				ctx = -1;
				continue;
			}
		} else {
			ctx = DUMP_CONTEXT;
		}
		r_cons_printf (ro->cons, eq? Color_GREEN: Color_RED);
		r_cons_printf (ro->cons, "0x%08x%c ", i, eq? ' ': '!');
		r_cons_printf (ro->cons, Color_RESET);
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			r_cons_printf (ro->cons, "%02x", a[i + j]);
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, "  ");
		}
		r_cons_printf (ro->cons, " ");
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			r_cons_printf (ro->cons, "%c", IS_PRINTABLE (a[i + j])? a[i + j]: '.');
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, " ");
		}
		r_cons_printf (ro->cons, "   ");
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			r_cons_printf (ro->cons, "%02x", b[i + j]);
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, "  ");
		}
		r_cons_printf (ro->cons, " ");
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			r_cons_printf (ro->cons, "%c", IS_PRINTABLE (b[i + j])? b[i + j]: '.');
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		r_cons_printf (ro->cons, "\n");
		r_cons_flush (ro->cons);
	}
	r_cons_break_end (ro->cons);
	r_cons_printf (ro->cons, "\n" Color_RESET);
	r_cons_flush (ro->cons);
	if (as != bs) {
		r_cons_printf (ro->cons, "...\n");
	}
}

static void dump_cols_hexii(RadiffOptions *ro, ut8 *a, int as, ut8 *b, int bs, int w) {
	bool spacy = false;
	ut32 sz = R_MIN (as, bs);
	ut32 i, j;
	int ctx = DUMP_CONTEXT;
	int pad = 0;
	if (!a || !b || as < 0 || bs < 0) {
		return;
	}
	r_cons_break_push (ro->cons, NULL, NULL);
	for (i = 0; i < sz; i += w) {
		if (r_cons_is_breaked (ro->cons)) {
			break;
		}
		if (i + w >= sz) {
			pad = w - sz + i;
			w = sz - i;
		}
		bool eq = !memcmp (a + i, b + i, w);
		if (eq) {
			ctx--;
			if (ctx == -1) {
				r_cons_printf (ro->cons, "...\n");
				continue;
			}
			if (ctx < 0) {
				ctx = -1;
				continue;
			}
		} else {
			ctx = DUMP_CONTEXT;
		}
		r_cons_printf (ro->cons, eq? Color_GREEN: Color_RED);
		r_cons_printf (ro->cons, "0x%08x%c ", i, eq? ' ': '!');
		r_cons_printf (ro->cons, Color_RESET);
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			ut8 ch = a[i + j];
			if (spacy) {
				r_cons_print (ro->cons, " ");
			}
			if (ch == 0x00) {
				r_cons_print (ro->cons, "  ");
			} else if (ch == 0xff) {
				r_cons_print (ro->cons, "##");
			} else if (IS_PRINTABLE (ch)) {
				r_cons_printf (ro->cons, ".%c", ch);
			} else {
				r_cons_printf (ro->cons, "%02x", ch);
			}
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, "  ");
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, " ");
		}
		r_cons_printf (ro->cons, "   ");
		for (j = 0; j < w; j++) {
			bool eq2 = a[i + j] == b[i + j];
			if (!eq) {
				r_cons_printf (ro->cons, eq2? Color_GREEN: Color_RED);
			}
			ut8 ch = b[i + j];
			if (spacy) {
				r_cons_print (ro->cons, " ");
			}
			if (ch == 0x00) {
				r_cons_print (ro->cons, "  ");
			} else if (ch == 0xff) {
				r_cons_print (ro->cons, "##");
			} else if (IS_PRINTABLE (ch)) {
				r_cons_printf (ro->cons, ".%c", ch);
			} else {
				r_cons_printf (ro->cons, "%02x", ch);
			}
			if (!eq) {
				r_cons_printf (ro->cons, Color_RESET);
			}
		}
		for (j = 0; j < pad; j++) {
			r_cons_printf (ro->cons, "  ");
		}
		r_cons_printf (ro->cons, "\n");
		r_cons_flush (ro->cons);
	}
	r_cons_break_end (ro->cons);
	r_cons_printf (ro->cons, "\n" Color_RESET);
	r_cons_flush (ro->cons);
	if (as != bs) {
		r_cons_printf (ro->cons, "...\n");
	}
}

static char *handle_sha256(RadiffOptions *ro, const ut8 *block, int len) {
	char *res = NULL;
	if (ro->core && ro->core->bin && ro->core->bin->mb.hash) {
		int outlen = 0;
		ut8 *digest = ro->core->bin->mb.hash (&ro->core->bin->mb, "sha256", block, len, &outlen);
		if (digest && outlen >= R_HASH_SIZE_SHA256) {
			res = r_hex_bin2strdup (digest, R_HASH_SIZE_SHA256);
		}
		free (digest);
	}
	return res;
}

static ut8 *slurp(RadiffOptions *ro, const char *file, size_t *sz) {
	if (!strstr (file, "://")) {
		return (ut8 *)r_file_slurp (file, sz);
	}
	ut8 *data = NULL;
	ut64 size;
	if (!ro->core) {
		ro->core = opencore (ro, ro->file);
		if (!ro->core) {
			R_LOG_ERROR ("opencore failed");
			return NULL;
		}
	}
	RIO *io = ro->core->io;
	int fd = r_io_fd_open (io, file, R_PERM_R, 0);
	if (fd < 1) {
		return NULL;
	}
	size = r_io_fd_size (io, fd);
	if (size > 0 && size < ST32_MAX) {
		data = calloc (1, size);
		if (r_io_fd_read_at (io, fd, 0, data, size)) {
			if (sz) {
				*sz = size;
			}
		} else {
			R_LOG_ERROR ("slurp: read error");
			R_FREE (data);
		}
	} else {
		R_LOG_ERROR ("slurp: Invalid file size");
	}
	r_io_fd_close (io, fd);
	return data;
}

static int import_cmp(const RBinImport *a, const RBinImport *b) {
	const char *aname = r_bin_name_tostring (a->name);
	const char *bname = r_bin_name_tostring (b->name);
	return strcmp (aname, bname);
}

static ut8 *get_sections(RCore *c, int *len) {
	if (!c || !len) {
		return NULL;
	}

	RBinSection *sec;
	RVecRBinSection *sections = r_bin_get_sections_vec (c->bin);
	RList *reslist = r_list_newf (free);
	if (sections) {
		R_VEC_FOREACH (sections, sec) {
			r_list_append (reslist, strdup (sec->name));
		}
	}
	r_list_sort (reslist, (RListComparator)strcmp);
	char *buf = r_str_list_join (reslist, "\n");
	*len = strlen (buf);
	r_list_free (reslist);
	return (ut8 *)buf;
}

static ut8 *get_classes(RCore *c, int *len) {
	RListIter *iter;

	if (!c || !len) {
		return NULL;
	}

	RBinClass *klass;
	const RList *list = r_bin_get_classes (c->bin);
	RList *reslist = r_list_newf (free);
	r_list_foreach (list, iter, klass) {
		const char *kname = r_bin_name_tostring (klass->name);
		r_list_append (reslist, strdup (kname));
	}
	r_list_sort (reslist, (RListComparator)strcmp);
	char *buf = r_str_list_join (reslist, "\n");
	*len = strlen (buf);
	r_list_free (reslist);
	return (ut8 *)buf;
}

static ut8 *get_fields(RCore *c, int *len) {
	R_RETURN_VAL_IF_FAIL (c, NULL);
	const int pref = r_config_get_b (c->config, "asm.demangle")? 'd': 0;

	if (!len) {
		// uh?
		return NULL;
	}

	RBinClass *klass;
	const RList *list = r_bin_get_classes (c->bin);
	RList *reslist = r_list_newf (free);
	RListIter *iter;
	r_list_foreach (list, iter, klass) {
		const char *kname = r_bin_name_tostring (klass->name);
		RBinField *field;
		R_VEC_FOREACH (&klass->fields, field) {
			const char *fname = r_bin_name_tostring2 (field->name, pref);
			r_list_append (reslist, r_str_newf ("%s.%s", kname, fname));
		}
	}
	r_list_sort (reslist, (RListComparator)strcmp);
	char *buf = r_str_list_join (reslist, "\n");
	*len = strlen (buf);
	r_list_free (reslist);
	return (ut8 *)buf;
}

static ut8 *get_methods(RCore *c, int *len) {
	RListIter *iter;

	if (!c || !len) {
		return NULL;
	}

	RBinClass *klass;
	RBinSymbol *sym;
	const RList *list = r_bin_get_classes (c->bin);
	RList *reslist = r_list_newf (free);
	r_list_foreach (list, iter, klass) {
		const char *kname = r_bin_name_tostring (klass->name);
		R_VEC_FOREACH (&klass->methods, sym) {
			const char *name = r_bin_name_tostring (sym->name);
			r_list_append (reslist, r_str_newf ("%s.%s", kname, name));
		}
	}
	r_list_sort (reslist, (RListComparator)strcmp);
	char *buf = r_str_list_join (reslist, "\n");
	*len = strlen (buf);
	r_list_free (reslist);
	return (ut8 *)buf;
}

static ut8 *get_symbols(RCore *c, int *len) {
	if (!c || !len) {
		return NULL;
	}
	RBinSymbol *sym;
	RVecRBinSymbol *vec = r_bin_get_symbols_vec (c->bin);
	RList *reslist = r_list_newf (free);
	R_VEC_FOREACH (vec, sym) {
		const char *name = r_bin_name_tostring (sym->name);
		r_list_append (reslist, strdup (name));
	}
	char *buf = r_str_list_join (reslist, "\n");
	*len = strlen (buf);
	r_list_free (reslist);
	return (ut8 *)buf;
}

static ut8 *get_imports(RCore *c, int *len) {
	RListIter *iter;
	RBinImport *str, *old = NULL;

	if (!c || !len) {
		return NULL;
	}

	RList *list = NULL;
	RVecRBinImport *imports_vec = r_bin_get_imports_vec (c->bin);
	if (imports_vec) {
		list = r_list_newf ((RListFree)r_bin_import_free);
		RBinImport *imp;
		R_VEC_FOREACH (imports_vec, imp) {
			r_list_append (list, r_bin_import_clone (imp));
		}
		r_list_sort (list, (RListComparator)import_cmp);
	}

	*len = 0;

	RStrBuf *sb = r_strbuf_new ("");
	r_list_foreach (list, iter, str) {
		if (old && !import_cmp (old, str)) {
			continue;
		}
		const char *symname = r_bin_name_tostring (str->name);
		r_strbuf_appendf (sb, "%s\n", symname);
		old = str;
	}

	*len = r_strbuf_length (sb);
	r_list_free (list);
	return (ut8 *)r_strbuf_drain (sb);
}

static int bs_cmp(const RBinString *a, const RBinString *b) {
	int diff = a->length - b->length;
	return diff == 0? strncmp (a->string, b->string, a->length): diff;
}

static int bs_ptr_cmp(RBinString *const *a, RBinString *const *b) {
	return bs_cmp (*a, *b);
}

static ut8 *get_strings(RCore *c, int *len) {
	RVecRBinString *strings = r_bin_get_strings (c->bin);
	RVecRBinStringPtr list;
	RVecRBinStringPtr_init (&list);
	if (strings && !RVecRBinStringPtr_reserve (&list, RVecRBinString_length (strings))) {
		return NULL;
	}
	RBinString *str;
	if (strings) {
		R_VEC_FOREACH (strings, str) {
			RVecRBinStringPtr_push_back (&list, &str);
		}
	}
	RBinString *old = NULL;
	RVecRBinStringPtr_sort (&list, bs_ptr_cmp);

	// length counts characters, not the bytes in string
	RStrBuf *sb = r_strbuf_new ("");
	RBinString **it;
	R_VEC_FOREACH (&list, it) {
		str = *it;
		if (old && bs_cmp (old, str) == 0) {
			continue;
		}
		r_strbuf_append (sb, str->string);
		r_strbuf_append (sb, "\n");
		old = str;
	}
	*len = r_strbuf_length (sb);
	RVecRBinStringPtr_fini (&list);
	return (ut8 *)r_strbuf_drain (sb);
}

static char *get_graph_commands(RCore *c, ut64 off) {
	RConsContext *ctx = c->cons->context;
	bool tmp_html = ctx->is_html;
	ctx->is_html = false;
	r_cons_push (c->cons);
	r_core_anal_graph (c, off, R_CORE_ANAL_GRAPHBODY | R_CORE_ANAL_GRAPHDIFF | R_CORE_ANAL_STAR);
	char *retstr = r_cons_drain (c->cons, NULL);
	r_cons_pop (c->cons);
	r_cons_echo (c->cons, NULL);
	ctx->is_html = tmp_html;
	return retstr? retstr: strdup ("");
}

static void __generate_graph(RCore *c, ut64 off) {
	R_RETURN_IF_FAIL (c);
	char *ptr = get_graph_commands (c, off);
	char *str = ptr;
	r_cons_break_push (c->cons, NULL, NULL);
	if (str) {
		for (;;) {
			if (r_cons_is_breaked (c->cons)) {
				break;
			}
			char *eol = strchr (ptr, '\n');
			if (eol) {
				*eol = '\0';
			}
			if (*ptr) {
				char *p = strdup (ptr);
				if (!p) {
					free (str);
					return;
				}
				r_core_cmd0 (c, p);
				free (p);
			}
			if (!eol) {
				break;
			}
			ptr = eol + 1;
		}
		free (str);
	}
	r_cons_break_pop (c->cons);
}

static void __print_diff_graph(RCore *c, ut64 off, int gmode) {
	int opts = R_CORE_ANAL_GRAPHBODY | R_CORE_ANAL_GRAPHDIFF;
	int use_utf8 = r_config_get_i (c->config, "scr.utf8");
	r_agraph_reset (c->graph);
	switch (gmode) {
	case GRAPH_DOT_MODE:
		r_core_anal_graph (c, off, opts);
		break;
	case GRAPH_MERMAID_MODE:
		r_core_agraph_print (c, use_utf8, "m");
		break;
	case GRAPH_STAR_MODE:
		r_core_anal_graph (c, off, opts | R_CORE_ANAL_STAR);
		break;
	case GRAPH_TINY_MODE:
		__generate_graph (c, off);
		r_core_agraph_print (c, use_utf8, "t");
		break;
	case GRAPH_INTERACTIVE_MODE:
		__generate_graph (c, off);
		r_core_agraph_print (c, use_utf8, "v");
		r_cons_reset_colors (c->cons);
		break;
	case GRAPH_SDB_MODE:
		__generate_graph (c, off);
		r_core_agraph_print (c, use_utf8, "k");
		break;
	case GRAPH_GML_MODE:
		__generate_graph (c, off);
		r_core_agraph_print (c, use_utf8, "g");
		break;
	case GRAPH_JSON_MODE:
		r_core_anal_graph (c, off, opts | R_CORE_ANAL_JSON);
		break;
	case GRAPH_JSON_DIS_MODE:
		r_core_anal_graph (c, off, opts | R_CORE_ANAL_JSON | R_CORE_ANAL_JSON_FORMAT_DISASM);
		break;
	case GRAPH_DEFAULT_MODE:
	default:
		__generate_graph (c, off);
		r_core_agraph_print (c, use_utf8, "");
		r_cons_reset_colors (c->cons);
		break;
	}
}

static char *capture_diff_graph(RCore *core, ut64 addr) {
	r_cons_push (core->cons);
	r_core_seek (core, addr, true);
	r_core_anal_graph (core, addr, R_CORE_ANAL_GRAPHBODY | R_CORE_ANAL_GRAPHDIFF | R_CORE_ANAL_JSON);
	char *graph = r_cons_drain (core->cons, NULL);
	r_cons_pop (core->cons);
	return graph;
}

static bool print_graph_pair(RCore *first, RCore *second, const char *addresses) {
	char *left = strdup (addresses);
	if (!left) {
		return false;
	}
	char *right = strchr (left, ',');
	if (right) {
		*right++ = 0;
	}
	RCore *cores[] = { first, second };
	const char *expressions[] = { left, right? right: left };
	RAnalFunction *functions[2];
	int i;
	for (i = 0; i < 2; i++) {
		RCore *core = cores[i];
		ut64 addr = r_num_math (core->num, expressions[i]);
		if (core->num->nc.errors) {
			R_LOG_ERROR ("Unknown function address '%s'", expressions[i]);
			free (left);
			return false;
		}
		RAnalFunction *fcn = r_anal_get_function_at (core->anal, addr);
		if (!fcn) {
			r_core_cmdf (core, "af @ 0x%" PFMT64x, addr);
			fcn = r_anal_get_function_at (core->anal, addr);
		}
		if (!fcn) {
			R_LOG_ERROR ("No function at 0x%" PFMT64x, addr);
			free (left);
			return false;
		}
		functions[i] = fcn;
		RAnalBlock **block;
		R_VEC_FOREACH (&fcn->bbs, block) {
			r_anal_diff_fingerprint_bb (core->anal, *block);
		}
	}
	free (left);
	if (!r_anal_diff_bb (first->anal, functions[0], functions[1])) {
		return false;
	}
	char *a = capture_diff_graph (first, functions[0]->addr);
	char *b = capture_diff_graph (second, functions[1]->addr);
	const bool ok = R_STR_ISNOTEMPTY (a) && R_STR_ISNOTEMPTY (b);
	if (ok) {
		printf ("{\"left\":%s,\"right\":%s}\n", a, b);
	}
	free (a);
	free (b);
	return ok;
}

static void radiff_options_init(RadiffOptions *ro) {
	memset (ro, 0, sizeof (RadiffOptions));
	ro->threshold = -1;
	ro->useva = true;
	ro->evals = r_list_newf (NULL);
	ro->mode = MODE_DIFF;
	ro->gmode = GRAPH_DEFAULT_MODE;
	ro->cons = r_main_cons_init (&ro->own_cons);
	ro->offset_a = 0;
	ro->offset_b = 0;
	ro->length_a = UT64_MAX;
	ro->length_b = UT64_MAX;
}

static void radiff_options_fini(RadiffOptions *ro) {
	r_list_free (ro->runcmd);
	r_list_free (ro->evals);
	r_core_free (ro->disasm_a.core);
	r_core_free (ro->disasm_b.core);
	r_core_free (ro->core);
	r_main_cons_fini (ro->cons, ro->own_cons, 0);
}

static void fileobj(RadiffOptions *ro, const char *ro_file, const ut8 *buf, size_t sz) {
	PJ *pj = ro->pj;
	pj_o (pj);
	pj_ks (pj, "filename", ro_file);
	pj_kn (pj, "size", sz);
	char *hasha = handle_sha256 (ro, buf, (int)sz);
	if (hasha) {
		pj_ks (pj, "sha256", hasha);
		free (hasha);
	}
	pj_end (pj);
}

static inline bool singlechar(const char *arg) {
	return (arg[0] && !arg[1]);
}

static const char idhelp[] =
	"Usage: radiff2 -i [what]\n"
	"Available whats:\n"
	" c code\n"
	" d data\n"
	"Binary Information:\n"
	" c classes\n"
	" f fields\n"
	" i imports\n"
	" m methods\n"
	" s symbols\n"
	" S sections\n"
	" z strings\n"
	" Z zignatures\n";

static bool select_input_data(RadiffOptions *ro, const char *arg) {
	char ch0 = *arg;
	if (!singlechar (arg)) {
		if (!strcmp (arg, "symbols")) {
			ch0 = 's';
		} else if (!strcmp (arg, "imports")) {
			ch0 = 'i';
		} else if (!strcmp (arg, "classes")) {
			ch0 = 'c';
		} else if (!strcmp (arg, "fields")) {
			ch0 = 'f';
		} else if (!strcmp (arg, "methods")) {
			ch0 = 'm';
		} else if (!strcmp (arg, "code")) {
			ch0 = 'k';
		} else if (!strcmp (arg, "data")) {
			ch0 = 'd';
		} else if (!strcmp (arg, "strings")) {
			ch0 = 'z';
		} else if (!strcmp (arg, "sections")) {
			ch0 = 'S';
		} else if (!strcmp (arg, "help")) {
			ch0 = 'h';
		} else if (!strcmp (arg, "zignatures")) {
			ch0 = 'Z';
		} else {
			return false;
		}
	}
	switch (ch0) {
	case '?':
	case 'h':
		printf ("%s\n", idhelp);
		return false;
	case 'c':
		ro->mode = MODE_DIFF_CLASSES;
		break;
	case 'd':
		// diff code instead of bin
		//	ro->mode = MODE_CODE;
		//	ro->diffmode = 'U';
		break;
	case 'f':
		ro->mode = MODE_DIFF_FIELDS;
		break;
	case 'k':
		// diff code instead of bin
		ro->mode = MODE_CODE;
		ro->diffmode = 'U';
		break;
	case 'i':
		ro->mode = MODE_DIFF_IMPORTS;
		break;
	case 's':
		ro->mode = MODE_DIFF_SYMBOLS;
		break;
	case 'S':
		ro->mode = MODE_DIFF_SECTIONS;
		break;
	case 'm':
		ro->mode = MODE_DIFF_METHODS;
		break;
	case 'z':
		ro->mode = MODE_DIFF_STRS;
		break;
	case 'Z':
		ro->zignatures = true;
		break;
	default:
		return false;
	}
	return true;
}

static const char gfhelp[] =
	"Usage: radiff2 -m [graphtype]\n"
	"Available types:\n"
	"  <blank/a>  ascii art\n"
	"  s          r2 commands\n"
	"  d          graphviz dot\n"
	"  g          graph Modelling Language (gml)\n"
	"  j          json\n"
	"  J          json with disasm\n"
	"  p          paired function graphs with block matches in json\n"
	"  k          sdb key-value\n"
	"  t          tiny ascii art\n"
	"  i          interactive ascii art\n";

static bool select_graph_type(RadiffOptions *ro, const char *arg) {
	char ch0 = *arg;
	if (!singlechar (arg)) {
		if (!strcmp (arg, "sdb")) {
			ch0 = 'k';
		} else if (!strcmp (arg, "tui")) {
			ch0 = 'i';
		} else if (!strcmp (arg, "json")) {
			ch0 = 'j';
		} else if (!strcmp (arg, "r2")) {
			ch0 = 'r';
		} else if (!strcmp (arg, "dot")) {
			ch0 = 'd';
		} else if (!strcmp (arg, "tiny")) {
			ch0 = 't';
		} else if (!strcmp (arg, "jsondis")) {
			ch0 = 'J';
		} else if (!strcmp (arg, "mermaid")) {
			ch0 = 'm';
		} else if (!strcmp (arg, "gml")) {
			ch0 = 'g';
		} else if (!strcmp (arg, "help")) {
			ch0 = '?';
		} else {
			return false;
		}
	}
	switch (ch0) {
	case '?':
	case 'h':
		printf ("%s\n", gfhelp);
		return false;
	case 'i': ro->gmode = GRAPH_INTERACTIVE_MODE; break;
	case 'k': ro->gmode = GRAPH_SDB_MODE; break;
	case 'j': ro->gmode = GRAPH_JSON_MODE; break;
	case 'J': ro->gmode = GRAPH_JSON_DIS_MODE; break;
	case 'p': ro->gmode = GRAPH_JSON_PAIR_MODE; break;
	case 't': ro->gmode = GRAPH_TINY_MODE; break;
	case 'd': ro->gmode = GRAPH_DOT_MODE; break;
	case 'r': ro->gmode = GRAPH_STAR_MODE; break;
	case 'm': ro->gmode = GRAPH_MERMAID_MODE; break;
	case 'g': ro->gmode = GRAPH_GML_MODE; break;
	case 'a': ro->gmode = GRAPH_DEFAULT_MODE; break;
	default:
		return false;
	}
	return true;
}
static const char ofhelp[] =
	"Usage: radiff2 -f [format]\n"
	"Available formats:\n"
	" 1 bdiff        generic binary diff format\n"
	" j json         json format\n"
	" r radare       output as radare2 script\n"
	" u unified      unified diffing format\n"
	" U gdiff        use system's diff program instead\n"
	" x hex          two column hexdump-style\n"
	" X hexii        simplified hexdump (hexII format)\n"
	"   hexjson      JSON hexdump rows (select up to 64 KiB with -l)\n";

static bool select_output_format(RadiffOptions *ro, const char *arg) {
	if (!strcmp (arg, "hexjson")) {
		ro->mode = MODE_COLS;
		ro->diffmode = 'j';
		ro->hex_detail = true;
		return true;
	}
	char ch0 = *arg;
	if (!singlechar (arg)) {
		if (!strcmp (arg, "hexii")) {
			ch0 = 'X';
		} else if (r_str_startswith (arg, "hex")) {
			ch0 = 'x';
		} else if (!strcmp (arg, "r2") || !strcmp (arg, "radare")) {
			ch0 = 'r';
		} else if (!strcmp (arg, "unified")) {
			ch0 = 'u';
		} else if (!strcmp (arg, "json")) {
			ch0 = 'j';
		} else if (!strcmp (arg, "gdiff")) {
			ch0 = 'U';
		} else if (!strcmp (arg, "bdiff")) {
			ch0 = '1';
		} else if (!strcmp (arg, "help")) {
			ch0 = '?';
		} else {
			return false;
		}
	}
	switch (ch0) {
	case '?':
	case 'h':
		printf ("%s\n", ofhelp);
		return false;
	case 'j':
		ro->diffmode = 'j';
		ro->pj = pj_new ();
		break;
	case 'u':
		ro->diffmode = 'u';
		break;
	case 'U':
		ro->diffmode = 'U';
		break;
	case 'x':
		ro->mode = MODE_COLS;
		break;
	case 'r':
		ro->diffmode = 'r';
		break;
	case '1':
		ro->diffmode = 'B';
		break;
	case 'X':
		ro->mode = MODE_COLSII;
		break;
	default:
		return false;
	}
	return true;
}

typedef struct {
	RCore **core;
	const char *file;
	RadiffOptions *ro;
} ThreadData;

static RThreadFunctionRet thready_core(RThread *th) {
	ThreadData *td = (ThreadData *)th->user;
	*td->core = NULL;
	*td->core = opencore (td->ro, td->file);
	return false;
}

static void parse_num_pair(const char *arg, ut64 *a, ut64 *b) {
	const char *colon = strchr (arg, ':');
	char *first = colon? r_str_ndup (arg, colon - arg): NULL;
	*a = r_num_math (NULL, first? first: arg);
	*b = colon? r_num_math (NULL, colon + 1): *a;
	free (first);
}

#define HEXDIFF_READ_SIZE (64 * 1024)
#define HEXDIFF_BLOCK_SIZE 4096
#define HEXDIFF_ROW_SIZE 16

typedef enum {
	HEXDIFF_EQUAL, HEXDIFF_CHANGED, HEXDIFF_LEFT, HEXDIFF_RIGHT
} HexDiffStatus;

static const char *hex_diff_status(HexDiffStatus status) {
	static const char *names[] = { "equal", "changed", "left-only", "right-only" };
	return names[status];
}

static ut64 hex_diff_size(RIODesc *desc, ut64 start, ut64 length) {
	const ut64 total = r_io_desc_size (desc);
	if (total == UT64_MAX) {
		return UT64_MAX;
	}
	return start < total? R_MIN (total - start, length): 0;
}

static void hex_diff_range(ut64 offset, ut64 size, HexDiffStatus status) {
	printf ("%s{\"offset\":%" PFMT64u ",\"size\":%" PFMT64u ",\"status\":\"%s\"}",
		offset? ",": "", offset, size, hex_diff_status (status));
}

static void hex_diff_row(ut64 offset, const ut8 *a, int as, const ut8 *b, int bs) {
	char left[2 * HEXDIFF_ROW_SIZE + 1] = { 0 };
	char right[2 * HEXDIFF_ROW_SIZE + 1] = { 0 };
	if (as) {
		r_hex_bin2str (a, as, left);
	}
	if (bs) {
		r_hex_bin2str (b, bs, right);
	}
	printf ("%s{\"offset\":%" PFMT64u ",\"left\":\"%s\",\"right\":\"%s\"}",
		offset? ",": "", offset, left, right);
}

static bool print_hex_diff(RadiffOptions *ro) {
	RIO *io = r_io_new ();
	if (!io) {
		return false;
	}
	RIODesc *a = r_io_open_nomap (io, ro->file, R_PERM_R, 0);
	RIODesc *b = r_io_open_nomap (io, ro->file2, R_PERM_R, 0);
	bool ok = false;
	ut8 *left = NULL, *right = NULL;
	if (!a || !b) {
		R_LOG_ERROR ("Cannot open inputs for hex comparison");
		goto beach;
	}
	const ut64 as = hex_diff_size (a, ro->offset_a, ro->length_a);
	const ut64 bs = hex_diff_size (b, ro->offset_b, ro->length_b);
	if (as == UT64_MAX || bs == UT64_MAX) {
		R_LOG_ERROR ("Hex comparison requires inputs of known size");
		goto beach;
	}
	const ut64 max_size = R_MAX (as, bs);
	if (ro->hex_detail && max_size > HEXDIFF_READ_SIZE) {
		R_LOG_ERROR ("Select up to 64 KiB with -l when using hexjson");
		goto beach;
	}
	left = malloc (HEXDIFF_READ_SIZE);
	right = malloc (HEXDIFF_READ_SIZE);
	if (!left || !right) {
		goto beach;
	}
	printf ("{\"offset_a\":%" PFMT64u ",\"offset_b\":%" PFMT64u
		",\"size_a\":%" PFMT64u ",\"size_b\":%" PFMT64u ",\"%s\":[",
		ro->offset_a, ro->offset_b, as, bs, ro->hex_detail? "rows": "ranges");
	const int width = ro->hex_detail? HEXDIFF_ROW_SIZE: HEXDIFF_BLOCK_SIZE;
	ut64 base = 0, range_start = 0;
	HexDiffStatus pending = HEXDIFF_EQUAL;
	r_cons_break_push (ro->cons, NULL, NULL);
	while (base < max_size && !r_cons_is_breaked (ro->cons)) {
		const int alen = base < as? R_MIN (as - base, HEXDIFF_READ_SIZE): 0;
		const int blen = base < bs? R_MIN (bs - base, HEXDIFF_READ_SIZE): 0;
		if ((alen && r_io_desc_read_at (a, ro->offset_a + base, left, alen) != alen)
				|| (blen && r_io_desc_read_at (b, ro->offset_b + base, right, blen) != blen)) {
			R_LOG_ERROR ("Short read in hex comparison at relative offset 0x%" PFMT64x, base);
			break;
		}
		const int span = R_MAX (alen, blen);
		int pos = 0;
		while (pos < span) {
			const int na = R_MIN (width, R_MAX (0, alen - pos));
			const int nb = R_MIN (width, R_MAX (0, blen - pos));
			if (ro->hex_detail) {
				hex_diff_row (base + pos, left + pos, na, right + pos, nb);
				pos += R_MAX (na, nb);
				continue;
			}
			const int common = R_MIN (na, nb);
			const HexDiffStatus status = common
				? (memcmp (left + pos, right + pos, common)? HEXDIFF_CHANGED: HEXDIFF_EQUAL)
				: (na? HEXDIFF_LEFT: HEXDIFF_RIGHT);
			if (status != pending) {
				if (base + pos > range_start) {
					hex_diff_range (range_start, base + pos - range_start, pending);
				}
				range_start = base + pos;
				pending = status;
			}
			pos += common? common: R_MAX (na, nb);
		}
		base += span;
	}
	if (!ro->hex_detail && base > range_start) {
		hex_diff_range (range_start, base - range_start, pending);
	}
	printf ("]}\n");
	r_cons_break_pop (ro->cons);
	ok = base == max_size;
beach:
	free (left);
	free (right);
	r_io_free (io);
	return ok;
}

R_API int r_main_radiff2(int argc, const char **argv) {
	RadiffOptions ro;
	const char *columnSort = NULL;
	const char *addr = NULL;
	RCore *c = NULL, *c2 = NULL;
	ut8 *bufa = NULL, *bufb = NULL;
	int o, delta = 0;
	ut64 sza = 0, szb = 0;
	double sim = 0.0;
	RDiff *d;
	RGetopt opt;

	radiff_options_init (&ro);

	r_getopt_init (&opt, argc, argv, "Aa:b:B:c:CdDe:f:g:hi:jl:m:no:Oprst:TXxuUqvV");
	while ((o = r_getopt_next (&opt)) != -1) {
		switch (o) {
		case 'a':
			ro.arch = opt.arg;
			break;
		case 'A':
			ro.analysis_level++;
			break;
		case 'b':
			ro.bits = atoi (opt.arg);
			break;
		case 'B':
			ro.baddr = r_num_math (NULL, opt.arg);
			break;
		case 'c':
			if (!ro.runcmd) {
				ro.runcmd = r_list_newf (NULL);
			}
			r_list_append (ro.runcmd, (void *)opt.arg);
			break;
		case 'C':
			ro.mode = MODE_CODE;
			ro.diffmode = 'U';
			break;
		case 'd':
			delta = 1;
			break;
		case 'D':
			if (ro.disasm) {
				ro.pdc = true;
				ro.disasm = true;
				ro.mode = MODE_CODE;
			} else {
				ro.disasm = true;
			}
			break;
		case 'e':
			r_list_append (ro.evals, (void *)opt.arg);
			break;
		case 'f':
			if (!select_output_format (&ro, opt.arg)) {
				R_LOG_ERROR ("Invalid output format selected");
				return 1;
			}
			break;
		case 'g':
			ro.mode = MODE_GRAPH;
			// ro.pdc = true;
			addr = opt.arg;
			break;
		case 'h':
			return show_help (1);
		case 'i':
			if (!select_input_data (&ro, opt.arg)) {
				R_LOG_ERROR ("Invalid input data selected (see -i help)");
				return 1;
			}
			break;
		case 'j':
			ro.diffmode = 'j';
			ro.pj = pj_new ();
			break;
		case 'm':
			if (!select_graph_type (&ro, opt.arg)) {
				R_LOG_ERROR ("Invalid input data selected (see -i help)");
				return 1;
			}
			break;
		case 'l':
			parse_num_pair (opt.arg, &ro.length_a, &ro.length_b);
			break;
		case 'n':
			ro.showcount = true;
			break;
		case 'o':
			parse_num_pair (opt.arg, &ro.offset_a, &ro.offset_b);
			break;
		case 'O': // move to options
			ro.diffops = true;
			break;
		case 'p':
			ro.useva = false;
			break;
		case 'r':
			ro.diffmode = 'r';
			break;
		case 's':
			// TODO: maybe use -a to select algorithm?
			ro.mode = (ro.mode == MODE_DIST_MYERS)
				? MODE_DIST_LEVENSHTEIN
				: MODE_DIST_MYERS;
			break;
		case 'S':
			columnSort = opt.arg;
			break;
		case 't':
			ro.threshold = atoi (opt.arg);
			// printf ("%s\n", opt.arg);
			break;
		case 'T':
			ro.thready = HAVE_TH_LOCAL;
			if (ro.thready) {
				R_LOG_WARN ("Threading support is experimental and known to be crashy");
			} else {
				R_LOG_WARN ("No thread-local storage, analyzing files sequentially");
			}
			break;
		case 'x':
			ro.mode = MODE_COLS;
			break;
		case 'X':
			ro.mode = MODE_XPATCH;
			break;
		case 'u':
			ro.diffmode = 'u';
			break;
		case 'U':
			ro.diffmode = 'U';
			break;
		case 'q':
			ro.quiet = true;
			break;
		case 'v':
			return r_main_version_print (NULL, "radiff2", 0);
		case 'V':
			ro.verbose = true;
			break;
		default:
			return show_help (0);
		}
	}

	if (argc < 3 || opt.ind + 2 > argc) {
		return show_help (0);
	}
	ro.file = (opt.ind < argc)? argv[opt.ind]: NULL;
	ro.file2 = (opt.ind + 1 < argc)? argv[opt.ind + 1]: NULL;

	if (R_STR_ISEMPTY (ro.file) || R_STR_ISEMPTY (ro.file2)) {
		R_LOG_ERROR ("Cannot open empty path");
		return 1;
	}

	if (ro.mode == MODE_COLS && ro.diffmode == 'j') {
		const bool ok = print_hex_diff (&ro);
		pj_free (ro.pj);
		radiff_options_fini (&ro);
		return ok? 0: 1;
	}

	ut8 *bufa_orig = NULL;
	ut8 *bufb_orig = NULL;
	switch (ro.mode) {
	case MODE_GRAPH:
	case MODE_CODE:
	case MODE_DIFF_STRS:
	case MODE_DIFF_METHODS:
	case MODE_DIFF_CLASSES:
	case MODE_DIFF_FIELDS:
	case MODE_DIFF_SYMBOLS:
	case MODE_DIFF_IMPORTS:
		if (ro.thready) {
			// spawn 1st thread
			ThreadData t0d = { .core = &c, .file = ro.file, .ro = &ro };
			RThread *t0 = r_th_new (thready_core, &t0d, false);
			r_th_start (t0);
			// spawn 2nd thread
			ThreadData t1d = { .core = &c2, .file = ro.file2, .ro = &ro };
			RThread *t1 = r_th_new (thready_core, &t1d, false);
			r_th_start (t1);
			// sync
			r_th_wait (t0);
			r_th_wait (t1);
		} else {
			c = opencore (&ro, ro.file);
			if (!c) {
				R_LOG_ERROR ("Cannot open '%s'", r_str_getf (ro.file));
				return 1;
			}
			c2 = opencore (&ro, ro.file2);
			if (!c2) {
				R_LOG_ERROR ("Cannot open '%s'", r_str_getf (ro.file2));
				return 1;
			}
		}
		if (!c || !c2) {
			return 1;
		}
		c->c2 = c2;
		c2->c2 = c;
		r_core_parse_radare2rc (c);
		if (ro.arch) {
			r_config_set (c->config, "asm.arch", ro.arch);
			r_config_set (c2->config, "asm.arch", ro.arch);
		}
		if (ro.bits) {
			r_config_set_i (c->config, "asm.bits", ro.bits);
			r_config_set_i (c2->config, "asm.bits", ro.bits);
		}
		if (columnSort) {
			r_config_set (c->config, "diff.sort", columnSort);
			r_config_set (c2->config, "diff.sort", columnSort);
		}
		r_anal_diff_setup_i (c->anal, ro.diffops, ro.threshold, ro.threshold);
		r_anal_diff_setup_i (c2->anal, ro.diffops, ro.threshold, ro.threshold);
		if (ro.mode == MODE_GRAPH && ro.gmode == GRAPH_JSON_PAIR_MODE) {
			const bool ok = print_graph_pair (c, c2, r_str_get_fail (addr, "entry0"));
			r_core_free (c);
			r_core_free (c2);
			pj_free (ro.pj);
			radiff_options_fini (&ro);
			return ok? 0: 1;
		}
		if (addr) {
			bool err = false;
			if (r_num_math (c->num, addr) == 0) {
				err = true;
			} else if (r_num_math (c2->num, addr) == 0) {
				err = true;
			}
			if (err) {
				R_LOG_ERROR ("Unknown symbol name '%s'", addr);
				return -1;
			}
		} else {
			if (r_num_math (c->num, "main")) {
				addr = "main";
			} else if (r_num_math (c->num, "entry0")) {
				addr = "entry0";
			} else {
				R_LOG_WARN ("Cannot find entrypoint");
			}
		}
		if (ro.pdc) {
			const char *r2cmd = "pdc";
			/* should be in mode not in bool pdc */
			r_config_set_i (c->config, "scr.color", 0);
			r_config_set_i (c2->config, "scr.color", 0);

			ut64 addra = r_num_math (c->num, addr);
			bufa_orig = bufa = (ut8 *)r_core_cmd_strf (c, "af;%s @ 0x%08" PFMT64x, r2cmd, addra);
			sza = (ut64)strlen ((const char *)bufa);

			ut64 addrb = r_num_math (c2->num, addr);
			bufb_orig = bufb = (ut8 *)r_core_cmd_strf (c2, "af;%s @ 0x%08" PFMT64x, r2cmd, addrb);
			szb = (ut64)strlen ((const char *)bufb);
			ro.mode = MODE_DIFF;
		} else if (ro.mode == MODE_GRAPH) {
			int depth = r_config_get_i (c->config, "anal.depth");
			if (depth < 1) {
				depth = 64;
			}
			char *words = strdup (r_str_get_fail (addr, "0"));
			char *second = strchr (words, ',');
			if (second) {
				*second++ = 0;
				ut64 off = r_num_math (c->num, words);
				// define the same function at each offset
				r_core_anal_fcn (c, off, UT64_MAX, R_ANAL_REF_TYPE_NULL, depth);
				r_core_anal_fcn (c2, r_num_math (c2->num, second),
					UT64_MAX, R_ANAL_REF_TYPE_NULL, depth);
				r_core_gdiff (c, c2);
				__print_diff_graph (c, off, ro.gmode);
			} else {
				r_core_anal_fcn (c, r_num_math (c->num, words),
					UT64_MAX, R_ANAL_REF_TYPE_NULL, depth);
				r_core_anal_fcn (c2, r_num_math (c2->num, words),
					UT64_MAX, R_ANAL_REF_TYPE_NULL, depth);
				r_core_gdiff (c, c2);
				__print_diff_graph (c, r_num_math (c->num, addr), ro.gmode);
			}
			free (words);
		} else if (ro.mode == MODE_CODE) {
			if (ro.zignatures) {
				r_core_cmd0 (c, "z~?");
				r_core_cmd0 (c2, "z~?");
				r_core_zdiff (c, c2);
			} else {
				r_core_gdiff (c, c2);
				if (ro.diffmode == 'j') {
					r_core_diff_show_json (c, c2);
				} else {
					r_core_diff_show (c, c2);
				}
			}
		} else if (ro.mode == MODE_DIFF_FIELDS) {
			int sz;
			bufa_orig = bufa = get_fields (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_fields (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_METHODS) {
			int sz;
			bufa_orig = bufa = get_methods (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_methods (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_CLASSES) {
			int sz;
			bufa_orig = bufa = get_classes (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_classes (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_SECTIONS) {
			int sz;
			bufa_orig = bufa = get_sections (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_sections (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_SYMBOLS) {
			int sz;
			bufa_orig = bufa = get_symbols (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_symbols (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_IMPORTS) {
			int sz;
			bufa_orig = bufa = get_imports (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_imports (c2, &sz);
			szb = sz;
		} else if (ro.mode == MODE_DIFF_STRS) {
			int sz;
			bufa_orig = bufa = get_strings (c, &sz);
			sza = sz;
			bufb_orig = bufb = get_strings (c2, &sz);
			szb = sz;
		}
		// r_cons_printf (c2->cons, "PENE\n");
		if (ro.mode == MODE_CODE || ro.mode == MODE_GRAPH) {
			r_cons_flush (c->cons);
			r_cons_flush (c2->cons);
			r_cons_flush (ro.cons);
		}
		r_core_free (c);
		r_core_free (c2);
		if (ro.mode == MODE_CODE || ro.mode == MODE_GRAPH) {
			return 0;
		}
		break;
	default:
		{
			size_t fsz = 0;
			bufa_orig = bufa = slurp (&ro, ro.file, &fsz);
			sza = fsz;
			if (!bufa) {
				R_LOG_ERROR ("Cannot open %s", r_str_getf (ro.file));
				return 1;
			}
			bufb_orig = bufb = slurp (&ro, ro.file2, &fsz);
			szb = fsz;
			if (!bufb) {
				R_LOG_ERROR ("Cannot open: %s", r_str_getf (ro.file2));
				free (bufa);
				return 1;
			}
			// Apply offsets and lengths
			if (ro.offset_a > 0) {
				if (ro.offset_a >= sza) {
					R_LOG_ERROR ("First file offset out of bounds");
					free (bufa);
					free (bufb);
					return 1;
				}
				bufa += ro.offset_a;
				sza -= ro.offset_a;
			}
			if (ro.offset_b > 0) {
				if (ro.offset_b >= szb) {
					R_LOG_ERROR ("Second file offset out of bounds");
					free (bufa_orig);
					free (bufb_orig);
					return 1;
				}
				bufb += ro.offset_b;
				szb -= ro.offset_b;
			}
		if (ro.length_a != UT64_MAX && ro.length_a < sza) {
				sza = ro.length_a;
			}
		if (ro.length_b != UT64_MAX && ro.length_b < szb) {
				szb = ro.length_b;
			}
			if (sza != szb) {
				R_LOG_INFO ("File size differs %" PFMT64u " vs %" PFMT64u, (ut64)sza, (ut64)szb);
			}
			break;
		}
	}

	switch (ro.mode) {
	case MODE_XPATCH:
		d = r_diff_new_from (ro.offset_a, ro.offset_b);
		r_diff_set_delta (d, delta);
		r_cons_printf (ro.cons, "--- %s\n", ro.file);
		r_cons_printf (ro.cons, "+++ %s\n", ro.file2);
		r_diff_set_callback (d, &cb_xpatch, &ro);
		r_diff_buffers (d, bufa, (ut32)sza, bufb, (ut32)szb);
		r_cons_flush (ro.cons);
		break;
	case MODE_COLSII:
		if (!c && !r_list_empty (ro.evals)) {
			c = opencore (&ro, NULL);  // keep separate core instance
		}
		dump_cols_hexii (&ro, bufa, (int)sza, bufb, (int)szb, (r_cons_get_size (ro.cons, NULL) > 112)? 16: 8);
		break;
	case MODE_COLS:
		if (!c && !r_list_empty (ro.evals)) {
			c = opencore (&ro, NULL);  // keep separate core instance
		}
		dump_cols (&ro, bufa, (int)sza, bufb, (int)szb, (r_cons_get_size (ro.cons, NULL) > 112)? 16: 8);
		break;
	case MODE_DIFF:
	case MODE_DIFF_STRS:
	case MODE_DIFF_FIELDS:
	case MODE_DIFF_SYMBOLS:
	case MODE_DIFF_METHODS:
	case MODE_DIFF_CLASSES:
	case MODE_DIFF_IMPORTS:
		// only the raw byte diff works on the -o slices
		d = (ro.mode == MODE_DIFF)? r_diff_new_from (ro.offset_a, ro.offset_b): r_diff_new ();
		r_diff_set_delta (d, delta);
		if (ro.diffmode == 'j') {
			pj_o (ro.pj);
			pj_ka (ro.pj, "files");
			if (!ro.core) {
				ro.core = opencore (&ro, ro.file);
			}
			fileobj (&ro, ro.file, bufa, sza);
			fileobj (&ro, ro.file2, bufb, szb);
			pj_end (ro.pj);
			pj_ka (ro.pj, "changes");
		}
		if (ro.diffmode == 'B') {
			R_UNUSED_RESULT (write (1, "\xd1\xff\xd1\xff\x04", 5));
		}
		if (ro.diffmode == 'U') {
			r_diff_set_labels (d, ro.file, ro.file2);
			char *res = r_diff_buffers_unified (d, bufa, (int)sza, bufb, (int)szb);
			if (res) {
				printf ("%s", res);
				free (res);
			}
		} else if (ro.diffmode == 'B') {
			r_diff_set_callback (d, &bcb, &ro);
			r_diff_buffers (d, bufa, (ut32)sza, bufb, (ut32)szb);
			R_UNUSED_RESULT (write (1, "\x00", 1));
		} else {
			r_diff_set_callback (d, &cb, &ro);
			// r_diff_buffers (d, bufa, (ut32)sza, bufb, (ut32)szb);
			if (ro.pdc) {
				char *res = r_diff_buffers_unified (d, bufa, (ut32)sza, bufb, (ut32)szb);
				r_cons_printf (ro.cons, "%s\n", res);
				free (res);
			} else {
				ro.disasm_a.buf = bufa;
				ro.disasm_a.size = sza;
				ro.disasm_a.offset = d->off_a;
				ro.disasm_b.buf = bufb;
				ro.disasm_b.size = szb;
				ro.disasm_b.offset = d->off_b;
				ro.bufa_end = bufa + sza;
				ro.bufb_end = bufb + szb;
				r_diff_buffers (d, bufa, (ut32)sza, bufb, (ut32)szb);
				disasm_flush (&ro);
				r_cons_flush (ro.cons);
			}
		}
		if (ro.diffmode == 'j') {
			pj_end (ro.pj);
		}
		r_diff_free (d);
		break;
	case MODE_DIST_MYERS:
	case MODE_DIST_LEVENSHTEIN:
		{
			RDiff *d = r_diff_new ();
			if (d) {
				d->verbose = ro.verbose;
				if (ro.mode == MODE_DIST_MYERS) {
					d->type = 'm';
				} else {
					d->type = 'l';
				}
				r_diff_buffers_distance (d, bufa, (ut32)sza, bufb, (ut32)szb, &ro.count, &sim);
				r_diff_free (d);
			}
		}
		printf ("similarity: %.3f\n", sim);
		printf ("distance: %d\n", ro.count);
		break;
	}

	if (ro.diffmode == 'j' && ro.showcount) {
		pj_kd (ro.pj, "count", ro.count);
	} else if (ro.showcount && ro.diffmode != 'j') {
		printf ("%d\n", ro.count);
	}
	if (ro.pj) {
		pj_end (ro.pj);
		char *s = pj_drain (ro.pj);
		printf ("%s\n", s);
		free (s);
		ro.pj = NULL;
	}
	free (bufa_orig);
	free (bufb_orig);
	radiff_options_fini (&ro);

	return 0;
}
