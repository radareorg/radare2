/* radare - LGPL - Copyright 2009-2026 - pancake, nibble, maijin */

#define R_LOG_ORIGIN "rasm2"

#include <r_asm.h>
#include <r_cons.h>
#include <r_main.h>

typedef struct {
	bool oneliner;
	bool coutput;
	bool quiet;
	bool envhelp;
	bool json;
	bool use_spp;
	bool isbig;
	bool rad;
	bool bin;
	const char *kernel;
	const char *cpu;
	int bits;
} RAsmOptions;

typedef struct {
	RCons *cons;
	RLib *l;
	RAsm *a;
	RAnal *anal;
	RAsmOptions opt;
	const char *file;
	RStrBuf include_dirs;
} RAsmState;

typedef struct {
	const char *name;
	const char *desc;
} RAsmEnv;

static RAsmEnv env[] = {
	{ "R2_NOPLUGINS", "do not load shared plugins (speedup loading)" },
	{ "R2_LOG_LEVEL", "change the log level" },
	{ "R2_DEBUG", "if defined, show error messages and crash signal" },
	{ "R2_DEBUG_ASSERT", "lldb -- r2 to get proper backtrace of the runtime assert" },
	{ "RASM2_ARCH", "same as rasm2 -a" },
	{ "RASM2_BITS", "same as rasm2 -b" }
};

static void rasm_load_plugins(RAsmState *as);
static void rasm_load_internal_cb(void *user);
static void rasm_show_env(RCons *cons, bool show_desc);

static void rasm_set_archbits(RAsmState *as) {
	const char *arch = as->a->config->arch;
	r_asm_use (as->a, arch);
	r_anal_use (as->anal, arch);
	const int sysbits = R_SYS_BITS_CHECK (R_SYS_BITS, 64)? 64: 32;
	r_asm_set_bits (as->a, sysbits);
	r_anal_set_bits (as->anal, sysbits);
	as->opt.bits = sysbits;
}

static RAsmState *rasm_new(RCons *cons) {
	RAsmState *as = R_NEW0 (RAsmState);
	as->cons = cons;
	as->l = r_lib_new (NULL, NULL);
	as->a = r_asm_new ();
	as->anal = r_anal_new ();
	r_unref (as->anal->config);
	as->a->num = r_num_new (NULL, NULL, NULL);
	as->anal->config = r_ref_ptr (as->a->config);
	r_anal_bind (as->anal, &as->a->analb);
	const bool load_plugins = !r_sys_getenv_asbool ("R2_NOPLUGINS");
	if (load_plugins) {
		rasm_load_plugins (as);
	} else {
		rasm_load_internal_cb (as);
	}
	rasm_set_archbits (as);
	return as;
}

static void rasm_free(RAsmState *as) {
	if (as) {
		if (as->a) {
			r_num_free (as->a->num);
			as->a->num = NULL;
			r_asm_free (as->a);
		}
		// r_arch_free (as->anal->arch);
		r_anal_free (as->anal);
		// r_unref (as->a->config);
		r_lib_free (as->l);
		r_strbuf_fini (&as->include_dirs);
		free (as);
	}
}

static char *stackop2str(int type) {
	switch (type) {
	case R_ANAL_STACK_NULL: return strdup ("null");
	case R_ANAL_STACK_NOP: return strdup ("nop");
	// case R_ANAL_STACK_INCSTACK: return strdup ("incstack");
	case R_ANAL_STACK_GET: return strdup ("get");
	case R_ANAL_STACK_SET: return strdup ("set");
	}
	return strdup ("unknown");
}

static int showanal(RAsmState *as, RAnalOp *op, ut64 offset, ut8 *buf, int len, PJ *pj) {
	int ret = r_anal_op (as->anal, op, offset, buf, len, R_ARCH_OP_MASK_ESIL);
	if (ret < 1) {
		return ret;
	}
	char *stackop = stackop2str (op->stackop);
	const char *optype = r_anal_optype_tostring (op->type);
	char *bytes = r_hex_bin2strdup (buf, ret);
	if (as->opt.json) {
		pj_o (pj);
		pj_kn (pj, "opcode", offset);
		pj_ks (pj, "bytes", bytes);
		pj_ks (pj, "type", optype);
		if (op->jump != UT64_MAX) {
			pj_kn (pj, "jump", op->jump);
		}
		if (op->fail != UT64_MAX) {
			pj_kn (pj, "fail", op->fail);
		}
		if (op->val != UT64_MAX) {
			pj_kn (pj, "val", op->val);
		}
		if (op->ptr != UT64_MAX) {
			pj_kn (pj, "ptr", op->ptr);
		}
		pj_ks (pj, "stackop", stackop);
		pj_ks (pj, "esil", r_strbuf_get (&op->esil));
		pj_kn (pj, "stackptr", op->stackptr);
		pj_end (pj);
	} else {
		RStrBuf *sb = r_strbuf_new (NULL);
		r_strbuf_appendf (sb, "offset:   0x%08" PFMT64x "\n"
			"bytes:    %s\ntype:     %s\n", offset, bytes, optype);
		if (op->jump != UT64_MAX) {
			r_strbuf_appendf (sb, "jump:     0x%08" PFMT64x "\n", op->jump);
		}
		if (op->fail != UT64_MAX) {
			r_strbuf_appendf (sb, "fail:     0x%08" PFMT64x "\n", op->fail);
		}
		if (op->val != UT64_MAX) {
			r_strbuf_appendf (sb, "value:    0x%08" PFMT64x "\n", op->val);
		}
		r_strbuf_appendf (sb, "stackop:  %s\nesil:     %s\n"
			"stackptr: %" PFMT64d "\n\n", stackop, r_strbuf_get (&op->esil), op->stackptr);
		r_cons_print (as->cons, r_strbuf_get (sb));
		r_strbuf_free (sb);
	}
	free (stackop);
	free (bytes);
	return ret;
}

// TODO: add israw/len
static int show_analinfo(RAsmState *as, const char *arg, ut64 offset) {
	ut8 *buf = (ut8 *)strdup ((const char *)arg);
	int ret, len = r_hex_str2bin ((char *)buf, buf);
	PJ *pj = NULL;
	RAnalOp aop = { 0 };
	if (as->opt.json) {
		pj = pj_new ();
		pj_a (pj);
	}
	for (ret = 0; ret < len;) {
		aop.size = 0;
		if (r_anal_op (as->anal, &aop, offset, buf + ret, len - ret, R_ARCH_OP_MASK_BASIC) < 1) {
			R_LOG_ERROR ("instruction analysis failed at 0x%08" PFMT64x, offset);
			break;
		}
		if (aop.size < 1) {
			if (as->opt.json) {
				char *bytes = r_hex_bin2strdup (buf, ret);
				pj_o (pj);
				pj_ks (pj, "bytes", bytes);
				pj_ks (pj, "type", "Invalid");
				pj_end (pj);
				free (bytes);
			} else {
				R_LOG_ERROR ("Invalid");
			}
			r_anal_op_fini (&aop);
			break;
		}
		showanal (as, &aop, offset, buf + ret, len - ret, pj);
		ret += aop.size;
		r_anal_op_fini (&aop);
	}
	if (as->opt.json) {
		pj_end (pj);
		r_cons_printf (as->cons, "%s\n", pj_string (pj));
	}
	pj_free (pj);
	free (buf);
	return ret;
}

static int sizetsort(const void *a, const void *b) {
	size_t sa = (size_t)a;
	size_t sb = (size_t)b;
	return sa - sb;
}

static void rarch2_list(RAsmState *as, const char *arch) {
	RStrBuf *sb = r_strbuf_new (NULL);
	int i;
	RArchPlugin *h;
	RListIter *iter, *iter2;
	PJ *pj = NULL;
	if (as->opt.json) {
		pj = pj_new ();
		pj_a (pj);
	}
	RList *plugins = R_UNWRAP5 (as, anal, arch, libstore, plugins);
	r_list_foreach (plugins, iter, h) {
		if (arch && strcmp (arch, h->meta.name)) {
			continue;
		}
		char featbuf[5];
		const char *feat = "____";
		if (h->encode) {
			feat = h->decode? "ade_": "a___";
		} else {
			feat = "_de_";
		}
		// Check for parse plugin
		bool has_parse = false;
		RListIter *iter_parse;
		RAsmPluginSession *aps;
		r_list_foreach (as->a->libstore->plugins, iter_parse, aps) {
			if (r_str_startswith (h->meta.name, aps->plugin->meta.name)) {
				has_parse = true;
				break;
			}
		}
		if (has_parse) {
			snprintf (featbuf, sizeof (featbuf), "%c%c%c%c",
				feat[0], feat[1], feat[2], 'p');
			feat = featbuf;
		}
		ut64 bits = h->bits;
		RList *bitslist = r_list_newf (NULL);
		for (i = 0; i < 8; i++) {
			ut8 bit = (bits & 0xFF); // TODO: use the macros
			if (!bit) {
				break;
			}
			r_list_append (bitslist, (void *) (size_t)bit);
			bits >>= 8; // TODO: use the macros
		}
		r_list_sort (bitslist, sizetsort);
		char *bitstr = r_num_list_join (bitslist, " ");
		if (as->opt.quiet) {
			r_strbuf_appendf (sb, "%s\n", h->meta.name);
		} else if (as->opt.json) {
			pj_o (pj);
			r_lib_meta_pj (pj, &h->meta);
			pj_k (pj, "bits");
			pj_a (pj);
			void *k;
			r_list_foreach (bitslist, iter2, k) {
				pj_i (pj, (int) (size_t)k);
			}
			pj_end (pj);
			pj_ks (pj, "features", feat);
			pj_end (pj);
		} else if (arch) {
			r_strbuf_appendf (sb, "name: %s\nbits: %s\ndesc: %s\nfeat: %s\n",
				h->meta.name, bitstr, h->meta.desc, feat);
			if (h->meta.author) {
				r_strbuf_appendf (sb, "auth: %s\n", h->meta.author);
			}
			if (h->meta.license) {
				r_strbuf_appendf (sb, "lice: %s\n", h->meta.license);
			}
			if (h->meta.version) {
				r_strbuf_appendf (sb, "vers: %s\n", h->meta.version);
			}
		} else {
			r_strbuf_appendf (sb, "%s %-11s %-11s %s\n", feat, bitstr, h->meta.name, h->meta.desc);
		}
		r_list_free (bitslist);
		free (bitstr);
		if (arch) {
			break;
		}
	}
	if (as->opt.json) {
		pj_end (pj);
		r_strbuf_appendf (sb, "%s\n", pj_string (pj));
	}
	pj_free (pj);
	r_cons_print (as->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
}

static void rasm2_list_parse_plugins(RAsmState *as, const char *arch) {
	RStrBuf *sb = r_strbuf_new (NULL);
	RListIter *iter;
	RAsmPluginSession *aps;
	PJ *pj = NULL;
	if (as->opt.json) {
		pj = pj_new ();
		pj_a (pj);
	}
	r_list_foreach (as->a->libstore->plugins, iter, aps) {
		if (arch && strcmp (arch, aps->plugin->meta.name)) {
			continue;
		}
		if (as->opt.quiet) {
			r_strbuf_appendf (sb, "%s\n", aps->plugin->meta.name);
		} else if (as->opt.json) {
			pj_o (pj);
			r_lib_meta_pj (pj, &aps->plugin->meta);
			pj_end (pj);
		} else if (arch) {
			r_strbuf_appendf (sb, "name: %s\ndesc: %s\n", aps->plugin->meta.name, aps->plugin->meta.desc);
			if (aps->plugin->meta.author) {
				r_strbuf_appendf (sb, "auth: %s\n", aps->plugin->meta.author);
			}
			if (aps->plugin->meta.license) {
				r_strbuf_appendf (sb, "lice: %s\n", aps->plugin->meta.license);
			}
			if (aps->plugin->meta.version) {
				r_strbuf_appendf (sb, "vers: %s\n", aps->plugin->meta.version);
			}
		} else {
			r_strbuf_appendf (sb, "%-20s %s\n", aps->plugin->meta.name, aps->plugin->meta.desc);
		}
		if (arch) {
			break;
		}
	}
	if (as->opt.json) {
		pj_end (pj);
		r_strbuf_appendf (sb, "%s\n", pj_string (pj));
	}
	pj_free (pj);
	r_cons_print (as->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
}

static int rasm_show_help(RCons *cons, int v) {
	if (v < 2) {
		r_cons_printf (cons, "Usage: rasm2 [-ACdDehHLBvwW] [-a arch] [-b bits] [-s addr] [-S syntax]\n"
		"   [-f file] [-o file] [-F fil:ter] [-I dir] [-i skip] [-l len] 'code'|hex|0101b|-\n"
		"       rasm2 -x file.asm [args...]\n");
	}
	if (v != 1) {
		r_cons_printf (cons, " -a [arch]    set architecture to assemble/disassemble (see -L)\n"
		" -A           show Analysis information from given hexpairs\n"
		" -b [bits]    set cpu register size (8, 16, 32, 64) (RASM2_BITS)\n"
		" -B           binary input/output (-l is mandatory for binary input)\n"
		" -c [cpu]     select specific CPU (depends on arch)\n"
		" -C           output in C format\n"
		" -d, -D       disassemble from hexpair bytes (-D show hexpairs)\n"
		" -e           use big endian instead of little endian\n"
		" -E           display ESIL expression (same input as in -d)\n"
		" -f [file]    read data from file\n"
		" -F [parser]  specify which parse filter use (see -LL)\n" // TODO: rename to -p
		" -h, -hh      show this help, -hh for long\n"
		" -H ([var])   display variable\n"
		" -i [len]     ignore/skip N bytes of the input buffer\n"
		" -I [dir]     add include directory for -p (repeatable, after source directory)\n"
		" -j           output in json format\n"
		" -k [kernel]  select operating system (linux, windows, darwin, android, ios, ..)\n"
		" -l [len]     input/Output length\n"
		" -L ([name])  list RArch plugins: (a=asm, d=disasm, e=esil, p=parse)\n"
		" -LL ([name]) list RAsm parse plugins\n"
		" -N           same as r2 -N (or R2_NOPLUGINS) (not load any plugin)\n" // -n?
		" -o [file]    output file name (rasm2 -Bf a.asm -o a)\n"
		" -p           run SPP over input for assembly\n" // TODO - must be done by default
		" -q           quiet mode\n"
		" -r           output in radare commands\n"
		" -s,-@ [addr] define initial start/seek address (default 0)\n"
		" -S [syntax]  select syntax (intel, att)\n"
		" -v           show version information\n"
		" -w           what's this instruction for? describe opcode\n"
		" -W           use hex dwords instead of hex pairs when assembling\n"
		" -x file.asm  build and run a native assembly file, passing trailing arguments\n"
		" If '-l' value is greater than output length, output is padded with nops\n"
		" If the last argument is '-' reads from stdin\n");
	}
	if (v == 2) {
		r_cons_printf (cons, "Environment:\n");
		rasm_show_env (cons, true);
		r_cons_printf (cons, "Preprocessor directives:\n");
		char *directives = r_asm_list_directives ();
		if (directives) {
			r_cons_print (cons, directives);
			free (directives);
		}
		r_cons_printf (cons, "Assembler directives:\n");
		r_cons_printf (cons, ".intel_syntax\n"
		".att_syntax     sets e asm.syntax=att to use AT&T syntax parser\n"
		".endian [0,1]   default endian is system endian, 0=little, 1=big\n"
		".big_endian     call e cfg.bigendian=true, same as .endian 1\n"
		".lil_endian     call e cfg.bigendian=false, same as .endian 0\n"
		".asciz \"msg\" zero byte terminated string\n"
		".asciiz         same as .asciz\n"
		".string         encoded string followed by one raw zero byte\n"
		".ascii          encoded string without a terminator\n"
		".charset \"name\" select string encoder (raw, pokered, ebcdic37, base64); unknown names fail\n"
		".align n[,fill] pad with fill (or .fillvalue) up to a multiple of n\n"
		".arm            set asm.bits=32 when asm.arch=arm\n"
		".thumb          set asm.bits=16 when asm.arch=arm\n"
		".arch [mips]    specify asm.arch\n"
		".bits [32|64]   specify 8,16,32,64 e asm.bits\n"
		".fill n[,sz[,v]] emit n elements of sz bytes; no v pads with .fillvalue\n"
		".fillvalue byte default padding byte for .align and .fill (0 by default)\n"
		".kernel [ios]   set asm.os=linux,windows,macos,...\n"
		".cpu [name]     set asm.cpu=?\n"
		".os [os]        same as .kernel\n"
		".hex 102030     set bytes in linear hexpair string, no endian applied\n"
		".int16 n[,n]    comma-separated int16 values honoring endian\n"
		".int32 [num]    same for 32bit\n"
		".int64 [num]    same for 64bit\n"
		".size           n/a\n"
		".section        n/a\n"
		".byte 1 + 2,3  comma-separated byte expressions (0-255)\n"
		".glob           n/a\n"
		".equ K=V        define K to be replaced with V in the lines below\n"
		".org addr       set the PC without emitting padding (may move backwards)\n"
		".org addr,fill  pad to the target PC with a byte (0-255); forward only\n"
		".text           tell the linker where the code starts\n"
		".data           tell the linker where the data starts\n"
		".incbin foo.bin include binary file\n");
	}
	return 0;
}

static int bin_len(const char *s) {
	int len = 0;
	while (*s) {
		if (*s == '_') {
			s++;
		} else {
			if (*s != '0' && *s != '1') {
				break;
			}
			len++;
			s++;
		}
	}
	return len? len: -1;
}

static int is_binary(const char *s) {
	if (r_str_startswith (s, "Bx")) {
		return bin_len (s + 2);
	}
	if (r_str_startswith (s, "0b") && (bin_len (s + 2) % 8) == 0) {
		return bin_len (s + 2);
	}
	int len = 0;
	while (*s) {
		if (*s == '_') {
			s++;
			continue;
		}
		if (*s != '0' && *s != '1') {
			if (*s == 'b' && !s[1] && (len % 8) == 0) {
				return len;
			}
			return 0;
		}
		s++;
		len++;
	}
	return 0;
}

static int binstr_to_bytes(const char *s, ut8 *buf, int len) {
	int bit_count = 0;
	int byte_count = 0;
	ut8 byte = 0;
	for (; *s; s++) {
		if (*s == '_' || IS_WHITESPACE (*s)) {
			continue;
		}
		if (*s == 'b' && !s[1]) {
			break;
		}
		if (*s != '0' && *s != '1') {
			return -1;
		}
		byte = (byte << 1) | (*s - '0');
		bit_count++;
		if (bit_count == 8) {
			if (byte_count >= len) {
				return -1;
			}
			buf[byte_count++] = byte;
			bit_count = 0;
			byte = 0;
		}
	}
	return bit_count? -1: byte_count;
}

static ut64 pcpos(const char *buf) {
	ut64 pos = 0;
	int pair = 0;
	while (*buf) {
		const char ch = *buf;
		if (IS_HEXCHAR (ch)) {
			pair++;
			if (pair == 2) {
				pos++;
				pair = 0;
			}
		} else if (ch == '<') {
			return pos;
		} else if (IS_WHITESPACE (ch)) {
			// ignore
		} else {
			// invalid hexpair string
			return UT64_MAX;
		}
		buf++;
	}
	return UT64_MAX;
}

static int rasm_disasm(RAsmState *as, ut64 addr, const char *buf, int len, int bits, int hex) {
	if (len < 1) {
		R_LOG_ERROR ("Invalid length");
		return 0;
	}
	ut8 *data = NULL;
	int ret = 0;
	st64 clen = 0;
	if (bits == 1) {
		len /= 8;
	}
	ut8 bbuf[8] = { 0 };
	int blen = is_binary (buf);
	if (blen > 0) {
		if (r_str_startswith (buf, "Bx")) {
			buf += 2;
		} else if (r_str_startswith (buf, "0b")) {
			buf += 2;
		}
		const int byte_len = binstr_to_bytes (buf, bbuf, sizeof (bbuf));
		if (byte_len < 1) {
			R_LOG_ERROR ("Invalid binary string");
			return 0;
		}
		buf = (const char *)&bbuf;
		as->opt.bin = true;
		hex = false;
		len = byte_len;
	}
	ut64 pcaddr = UT64_MAX;
	if (as->opt.bin) {
		clen = len; // XXX
		data = (ut8 *)buf;
	} else {
		pcaddr = pcpos (buf);
		char *nbuf = (char *)buf;
		if (pcaddr != UT64_MAX) {
			nbuf = strdup (buf);
			r_str_replace_char (nbuf, '<', ' ');
			r_str_replace_char (nbuf, '>', ' ');
		}
		clen = r_hex_str2bin (nbuf, NULL);
		if (clen > 0) {
			data = malloc (clen);
			if (data) {
				r_hex_str2bin (nbuf, data);
				len = clen;
			}
		}
		if (nbuf != buf) {
			free (nbuf);
		}
		if (clen < 1) {
			R_LOG_WARN ("Invalid hexpair string");
			ret = 0;
			goto beach;
		}
	}

	if (!len || clen <= len) {
		len = clen;
	}

	if (hex == 2 && len > 0) {
		RAnalOp aop = { 0 };
		while (ret < len) {
			if (ret == pcaddr) {
				r_cons_printf (as->cons, "=PC:\n");
			}
			aop.size = 0;
			if (r_anal_op (as->anal, &aop, addr, data + ret, len - ret, R_ARCH_OP_MASK_ESIL) > 0) {
				r_cons_printf (as->cons, "%s\n", R_STRBUF_SAFEGET (&aop.esil));
			} else {
				r_cons_printf (as->cons, "invalid\n");
			}
			if (aop.size < 1) {
				r_cons_printf (as->cons, "invalid\n");
				break;
			}
			ret += aop.size;
			r_anal_op_fini (&aop);
		}
	} else if (hex) {
		r_asm_set_pc (as->a, addr);
		while ((len - ret) > 0) {
			RAnalOp op;
			int dr = r_asm_disassemble (as->a, &op, data + ret, len - ret);
			if (dr == -1 || op.size < 1) {
				op.size = 1;
				r_anal_op_set_mnemonic (&op, 0, "invalid");
			}
			if (!op.mnemonic) {
				r_anal_op_set_mnemonic (&op, 0, "unaligned");
			}
			if (ret == pcaddr) {
				r_cons_printf (as->cons, "=PC:\n");
			}
			char *op_hex = r_hex_bin2strdup (op.bytes, op.size);
			r_cons_printf (as->cons, "0x%08" PFMT64x "  %2d %24s  %s\n",
				as->a->pc, op.size, op_hex, op.mnemonic);
			free (op_hex);
			ret += op.size;
			r_asm_set_pc (as->a, addr + ret);
			r_anal_op_fini (&op);
		}
	} else {
		if (addr == 0 && pcaddr != UT64_MAX) {
			R_LOG_WARN ("The provided hexpair contains PC information, display it with -D instead of -d");
			addr = pcaddr;
		}
		r_asm_set_pc (as->a, addr);
		RAsmCode *acode = r_asm_mdisassemble (as->a, data, len);
		if (acode) {
			if (as->opt.oneliner) {
				r_str_replace_char (acode->assembly, '\n', ';');
				r_cons_printf (as->cons, "%s\n", acode->assembly);
			} else if (acode->assembly[0]) {
				r_cons_printf (as->cons, "%s", acode->assembly);
			} else {
				r_cons_printf (as->cons, "empty\n");
			}
			ret = acode->len;
			r_asm_code_free (acode);
		}
	}
beach:
	if (data && data != (ut8 *)buf) {
		free (data);
	}
	return ret;
}

static void print_buf(RAsmState *as, char *str) {
	int i;
	if (as->opt.coutput) {
		r_cons_printf (as->cons, "\"");
		for (i = 1; *str; str += 2, i += 2) {
			if (! (i % 41)) {
				r_cons_printf (as->cons, "\" \\\n\"");
				i = 1;
			}
			r_cons_printf (as->cons, "\\x%c%c", *str, str[1]);
		}
		r_cons_printf (as->cons, "\"\n");
	} else {
		r_cons_printf (as->cons, "%s\n", str);
	}
}

static bool print_label(void *user, const void *k, const void *v) {
	r_cons_printf (user, "f label.%s = %s\n", (const char *)k, (const char *)v);
	return true;
}

static RAsmCode *rasm_assemble(RAsmState *as, const char *buf) {
	if (!as->a->use_spp || (!as->file && !r_strbuf_length (&as->include_dirs))) {
		return r_asm_assemble (as->a, buf);
	}
	char *source = as->file? r_file_abspath (as->file): NULL;
	if (as->file && !source) {
		return NULL;
	}
	char *dir = source? r_file_dirname (source): r_sys_getdir ();
	free (source);
	if (!dir) {
		return NULL;
	}
	RStrBuf dirs = {0};
	bool ok = r_strbuf_set (&dirs, *dir? dir: R_SYS_DIR);
	free (dir);
	if (r_strbuf_length (&as->include_dirs)) {
		ok &= r_strbuf_appendf (&dirs, R_SYS_ENVSEP "%s", r_strbuf_get (&as->include_dirs));
	}
	char *saved_incdir = r_sys_getenv ("SPP_INCDIR");
	if (R_STR_ISNOTEMPTY (saved_incdir)) {
		ok &= r_strbuf_appendf (&dirs, R_SYS_ENVSEP "%s", saved_incdir);
	}
	RAsmCode *code = NULL;
	if (ok && !r_sys_setenv ("SPP_INCDIR", r_strbuf_get (&dirs))) {
		code = r_asm_assemble (as->a, buf);
		if (r_sys_setenv ("SPP_INCDIR", saved_incdir)) {
			R_LOG_ERROR ("Cannot restore include directories");
			r_asm_code_free (code);
			code = NULL;
		}
	} else {
		R_LOG_ERROR ("Cannot set include directories");
	}
	free (saved_incdir);
	r_strbuf_fini (&dirs);
	return code;
}

static bool rasm_asm(RAsmState *as, const char *buf, ut64 offset, ut64 len, int bits, bool hexwords) {
	int i, j, ret = 0;

	r_asm_set_pc (as->a, offset);
	as->a->use_spp = as->opt.use_spp;

	RAsmCode *acode = rasm_assemble (as, buf);
	if (!acode) {
		return false;
	}
	if (acode->len > 0) {
		ret = acode->len;
		if (as->opt.bin) {
			if (!r_cons_write (as->cons, acode->bytes, acode->len)) {
				R_LOG_ERROR ("Failed to write buffer");
				r_asm_code_free (acode);
				return false;
			}
		} else {
			int b = acode->len;
			if (bits == 1) {
				int bytes = (b / 8) + 1;
				for (i = 0; i < bytes; i++) {
					for (j = 0; j < 8 && b--; j++) {
						r_cons_printf (as->cons, "%c", (acode->bytes[i] &(1 << j))? '1': '0');
					}
				}
				r_cons_printf (as->cons, "\n");
			} else {
				if (hexwords) {
					const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->a->config);
					size_t i = 0;
					for (i = 0; i < acode->len; i += sizeof (ut32)) {
						// zero-pad the last word instead of reading past the code
						ut8 word[sizeof (ut32)] = {0};
						memcpy (word, acode->bytes + i, R_MIN (sizeof (ut32), acode->len - i));
						if (i > 0) {
							r_cons_printf (as->cons, (i / 4) % 8? " ": "\n");
						}
						r_cons_printf (as->cons, "0x%08x", r_read_ble32 (word, be));
					}
					r_cons_printf (as->cons, "\n");
				} else {
					char *str = r_asm_code_get_hex (acode);
					if (str) {
						print_buf (as, str);
						free (str);
					}
				}
			}
		}
	}
	r_asm_code_free (acode);
	return (ret > 0);
}

/* anal callback */
static bool __lib_anal_cb(RLibPlugin *pl, void *user, void *data) {
	RAnalPlugin *hand = (RAnalPlugin *)data;
	RAsmState *as = (RAsmState *)user;
	r_anal_plugin_add (as->anal, hand);
	return true;
}

/* arch callback */
static bool __lib_arch_cb(RLibPlugin *pl, void *user, void *data) {
	RArchPlugin *hand = (RArchPlugin *)data;
	RAsmState *as = (RAsmState *)user;
	r_arch_plugin_add (as->anal->arch, hand);
	return true;
}

static int print_assembly_output(RAsmState *as, const char *buf, ut64 offset, ut64 len, bool hexwords, const char *arch) {
	int bits = as->opt.bits;
	if (as->opt.rad) {
		r_cons_printf (as->cons, "e asm.arch=%s\n", arch? arch: R_SYS_ARCH);
		r_cons_printf (as->cons, "e asm.bits=%d\n", bits? bits: (int)R_SYS_BITS);
		if (offset) {
			r_cons_printf (as->cons, "s 0x%" PFMT64x "\n", offset);
		}
		r_cons_printf (as->cons, "wx ");
	}
	// int ret = rasm_asm (as, (char *)buf, offset, len, as->a->config->bits, hexwords);
	int ret = rasm_asm (as, (char *)buf, offset, len, bits, hexwords);
	if (as->opt.rad) {
		r_cons_printf (as->cons, "f entry = $$\n");
		r_cons_printf (as->cons, "f label.main = $$ + 1\n");
		if (as->a->flags) {
			ht_pp_foreach (as->a->flags, print_label, as->cons);
		}
	}
	return ret;
}

static void rasm_load_internal_cb(void *user) {
	RAsmState *as = (RAsmState *)user;
	r_libstore_load (as->a->libstore);
	r_libstore_load (as->anal->libstore);
	r_libstore_load (as->anal->arch->libstore);
}

static void rasm_load_plugins(RAsmState *as) {
	// r_lib_add_handler (as->l, R_LIB_TYPE_ASM, "(dis)assembly plugins", &__lib_asm_cb, NULL, as);
	as->l->cb_internal = rasm_load_internal_cb;
	as->l->cb_internal_user = as;
	r_lib_add_handler (as->l, R_LIB_TYPE_ANAL, "analysis/emulation plugins", &__lib_anal_cb, NULL, as);
	r_lib_add_handler (as->l, R_LIB_TYPE_ARCH, "architecture plugins", &__lib_arch_cb, NULL, as);
	r_lib_load_default_paths (as->l, R_LIB_LOAD_DEFAULT);
}

static char *io_slurp(const char *file, size_t *len) {
	ut8 *ret = NULL;
	RIO *io = r_io_new ();
	if (io) {
		RIODesc *des = r_io_open_nomap (io, file, R_PERM_R, 0);
		if (des) {
			ut64 size = r_io_desc_size (des);
			ret = (ut8 *)malloc (size + 1);
			if (size >= ST32_MAX || !ret || !r_io_read (io, ret, size)) {
				R_FREE (ret);
			} else {
				*len = size;
				ret[size] = '\0';
			}
			r_io_desc_free (des);
		}
		r_io_free (io);
	}
	return (char *)ret;
}

static void rasm_env_print(RCons *cons, const char *name) {
	char *value = r_sys_getenv (name);
	r_cons_printf (cons, "%s\n", R_STR_ISNOTEMPTY (value)? value: "");
	free (value);
}

static void rasm_show_env(RCons *cons, bool show_desc) {
	int id = 0;
	for (id = 0; id < (sizeof (env) / sizeof (env[0])); id++) {
		if (show_desc) {
			r_cons_printf (cons, "%s\t%s\n", env[id].name, env[id].desc);
		} else {
			r_cons_printf (cons, "%s=", env[id].name);
			rasm_env_print (cons, env[id].name);
		}
	}
}

R_API int r_main_rasm2(int argc, const char *argv[]) {
	bool own_cons;
	RCons *cons = r_main_cons_init (&own_cons);
	const char *arch = R_SYS_ARCH;
	const char *filters = NULL;
	const char *file = NULL;
	bool list_plugins = false;
	bool list_asm_plugins = false;
	bool hexwords = false;
	ut64 offset = 0;
	int fd = -1, dis = 0, ret = 0, c, whatsop = 0;
	bool file_context = false;
	int bits = R_SYS_BITS_CHECK (R_SYS_BITS, 64)? 64: 32;
	int help = 0;
	ut64 len = 0, idx = 0, skip = 0;
	bool analinfo = false;

	if (argc < 2) {
		return r_main_cons_fini (cons, own_cons, rasm_show_help (cons, 1));
	}

	char *log_level = r_sys_getenv ("R2_LOG_LEVEL");
	if (R_STR_ISNOTEMPTY (log_level)) {
		r_log_set_level (atoi (log_level));
	}

	R_FREE (log_level);
	RAsmState *as = rasm_new (cons);
	if (!as) {
		return r_main_cons_fini (cons, own_cons, 1);
	}
	char *env_arch = r_sys_getenv ("RASM2_ARCH");
	char *env_bits = r_sys_getenv ("RASM2_BITS");
	// TODO set addrbytes
	char *r2arch = r_sys_getenv ("R2_ARCH");
	if (r2arch) {
		arch = r2arch;
	}

	char *r2bits = r_sys_getenv ("R2_BITS");
	if (r2bits) {
		bits = r_num_math (NULL, r2bits);
		free (r2bits);
	}

	RGetopt opt;
	r_getopt_init (&opt, argc, argv, "a:Ab:Bc:CdDeEf:F:hH:i:I:jk:l:L@:o:S:pqrs:vwWx");
	if (argc == 2 && !strcmp (argv[1], "-H")) {
		rasm_show_env (cons, false);
		goto beach;
	}
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'a':
			arch = opt.arg;
			break;
		case 'A':
			analinfo = true;
			break;
		case 'b':
			bits = r_num_math (NULL, opt.arg);
			break;
		case 'B':
			as->opt.bin = true;
			break;
		case 'c':
			as->opt.cpu = opt.arg;
			break;
		case 'C':
			as->opt.coutput = true;
			break;
		case 'd':
			if (!dis) {
				dis = 1;
			}
			break;
		case 'D':
			if (!dis) {
				dis = 2;
			}
			break;
		case 'e':
			as->opt.isbig = true;
			break;
		case 'E':
			dis = 3;
			break;
		case 'f':
			file = opt.arg;
			break;
		case 'F':
			filters = opt.arg;
			break;
		case 'h':
			help++;
			break;
		case 'H':
			as->opt.envhelp = true;
			break;
		case 'i':
			skip = r_num_math (NULL, opt.arg);
			break;
		case 'I':
			if (!r_strbuf_appendf (&as->include_dirs, "%s%s",
					r_strbuf_length (&as->include_dirs)? R_SYS_ENVSEP: "", opt.arg)) {
				ret = 1;
				goto beach;
			}
			break;
		case 'j':
			as->opt.json = true;
			break;
		case 'k':
			as->opt.kernel = opt.arg;
			break;
		case 'l':
			len = r_num_math (NULL, opt.arg);
			break;
		case 'L':
			if (list_plugins) {
				list_asm_plugins = true;
			}
			list_plugins = true;
			break;
		case '@':
		case 's':
			offset = r_num_math (NULL, opt.arg);
			break;
		case 'o':
			if (fd != -1) {
				close (fd);
			}
			fd = r_sandbox_open (opt.arg, O_TRUNC | O_RDWR | O_CREAT | O_BINARY, 0644);
			if (fd == -1) {
				R_LOG_ERROR ("Cannot open output file '%s'", opt.arg);
				ret = 1;
				goto beach;
			}
			if (!file_context) {
				r_cons_push (cons);
				file_context = true;
			}
			break;
		case 'p':
			as->opt.use_spp = true;
			break;
		case 'q':
			as->opt.quiet = true;
			break;
		case 'r':
			as->opt.rad = true;
			break;
		case 'S':
			if (*opt.arg == '?') {
				r_cons_printf (cons, "att\nintel\nmasm\njz\nregnum\n");
				goto beach;
			} else {
				int syntax = r_asm_syntax_from_string (opt.arg);
				if (syntax == -1) {
					ret = 1;
					goto beach;
				}
				r_arch_config_set_syntax (as->a->config, syntax);
			}
			break;
		case 'v':
			ret = r_main_version_print (cons, "rasm2", as->opt.quiet? 'q': 0);
			goto beach;
		case 'w':
			whatsop = true;
			break;
		case 'W':
			hexwords = true;
			break;
		case 'x':
			R_LOG_ERROR ("Use the standalone 'rasm2 -x file.asm' command to run an assembly file");
			ret = 1;
			goto beach;
		default:
			ret = rasm_show_help (cons, 0);
			goto beach;
		}
	}

	if (help > 0) {
		ret = rasm_show_help (cons, help > 1? 2: 0);
		goto beach;
	}
	if (list_plugins) {
		if (list_asm_plugins) {
			rasm2_list_parse_plugins (as, opt.argv[opt.ind]);
		} else {
			rarch2_list (as, opt.argv[opt.ind]);
		}
		goto beach;
	}

	if (as->opt.envhelp) {
		rasm_env_print (cons, opt.arg);
		goto beach;
	}
	if (arch) {
		if (!r_asm_use (as->a, arch)) {
			R_LOG_ERROR ("Unknown asm plugin '%s'", arch);
			ret = 1;
			goto beach;
		}
		r_anal_use (as->anal, arch);
	} else if (env_arch) {
		if (!r_asm_use (as->a, env_arch)) {
			R_LOG_ERROR ("Unknown asm plugin '%s'", env_arch);
			ret = 0;
			goto beach;
		}
		r_anal_use (as->anal, env_arch);
	} else if (r_asm_use (as->a, R_SYS_ARCH)) {
		r_anal_use (as->anal, R_SYS_ARCH);
	} else {
		R_LOG_ERROR ("Cannot find " R_SYS_ARCH " plugin. Run `rasm2 -L` to find them out");
		ret = 0;
		goto beach;
	}
	bits = R_STR_ISNOTEMPTY (env_bits)? atoi (env_bits): bits;
	r_asm_set_bits (as->a, bits);
	r_anal_set_bits (as->anal, bits);
	as->opt.bits = bits;
	as->a->syscall = r_syscall_new ();
	char *asmcpu = NULL;
	if (R_STR_ISNOTEMPTY (as->opt.cpu)) {
		RArchPlugin *ap = R_UNWRAP3 (as->anal->arch, session, plugin);
		asmcpu = ap? r_arch_plugin_cpucheck (ap, as->opt.cpu): strdup (as->opt.cpu);
		if (asmcpu) {
			r_arch_config_set_cpu (as->a->config, asmcpu);
		} else {
			R_LOG_WARN ("Invalid CPU '%s'. See -a, -b and asm.cpu values", as->opt.cpu);
		}
	}
	r_syscall_setup (as->a->syscall, arch, bits, asmcpu, as->opt.kernel);
	free (asmcpu);
	{
		bool canbebig = r_asm_set_big_endian (as->a, as->opt.isbig);
		if (as->opt.isbig && !canbebig) {
			R_LOG_WARN ("This architecture can't swap to big endian");
		} else {
			r_arch_set_endian (as->anal->arch, as->opt.isbig? R_SYS_ENDIAN_BIG: R_SYS_ENDIAN_LITTLE);
		}
	}
	if (whatsop) {
		const char *s = r_asm_describe (as->a, opt.argv[opt.ind]);
		ret = 1;
		if (s) {
			r_cons_printf (cons, "%s\n", s);
			ret = 0;
		}
		goto beach;
	}
	if (filters) {
		r_asm_use_parser (as->a, filters);
		as->a->pseudo = true;
	}

	if (file) {
		char *content;
		size_t length = 0;
		const int bits = as->a->config->bits;
		if (!strcmp (file, "-")) {
			int sz = 0;
			ut8 *buf = (ut8 *)r_stdin_slurp (&sz);
			if (!buf || sz < 1) {
				R_LOG_INFO ("Nothing to do");
				free (buf);
				goto beach;
			}
			len = (ut64)sz;
			if (dis) {
				if (skip && len > skip) {
					if (as->opt.bin) {
						memmove (buf, buf + skip, len - skip);
						len -= skip;
					}
				}
				ret = rasm_disasm (as, offset, (char *)buf, len, bits, dis - 1);
			} else if (analinfo) {
				ret = show_analinfo (as, (const char *)buf, offset);
			} else {
				ret = print_assembly_output (as, (char *)buf, offset, len, hexwords, arch);
			}
			ret = !ret;
			free (buf);
		} else {
			content = r_file_slurp (file, &length);
			if (!content) {
				content = (char *)io_slurp (file, &length);
			}
			if (content) {
				as->file = file;
				if (length > ST32_MAX) {
					R_LOG_ERROR ("File %s is too big", file);
					ret = 1;
				} else {
					if (len && len > 0 && len < length) {
						length = len;
					}
					content[length] = '\0';
					if (skip && length > skip) {
						if (as->opt.bin) {
							memmove (content, content + skip, length - skip);
							length -= skip;
						}
					}
					if (dis) {
						ret = rasm_disasm (as, offset, content,
							length, bits, dis - 1);
					} else if (analinfo) {
						ret = show_analinfo (as, (const char *)content, offset);
					} else {
						ret = print_assembly_output (as, content, offset, length, hexwords, arch);
					}
					ret = !ret;
				}
				free (content);
			} else {
				R_LOG_ERROR ("Cannot open file %s", file);
				ret = 1;
			}
		}
	} else if (opt.argv[opt.ind]) {
		if (!strcmp (opt.argv[opt.ind], "-")) {
			int length;
			do {
				char buf[1024]; // TODO: use (implement) r_stdin_line () or so
				length = read (0, buf, sizeof (buf) - 1);
				if (length < 1) {
					break;
				}
				if (len > 0 && len < length) {
					length = len;
				}
				buf[length] = 0;
				if ((!as->opt.bin || !dis) && feof (stdin)) {
					break;
				}
				if (skip && length > skip) {
					if (as->opt.bin) {
						memmove (buf, buf + skip, length - skip + 1);
						length -= skip;
					}
				}
				if (!as->opt.bin || !dis) {
					length = r_str_ntrim ((char *)buf, length);
				}
				if (dis) {
					ret = rasm_disasm (as, offset, (char *)buf, length, bits, dis - 1);
				} else if (analinfo) {
					ret = show_analinfo (as, (const char *)buf, offset);
				} else {
					ret = rasm_asm (as, (const char *)buf, offset, length, bits, hexwords);
				}
				idx += ret;
				offset += ret;
				if (!ret) {
					goto beach;
				}
			} while (!len || idx < length);
			ret = idx;
			goto beach;
		}
		if (dis) {
			char *usrstr = strdup (opt.argv[opt.ind]);
			if (dis == 3) {
				const int hexlen = r_hex_str_is_valid (usrstr);
				if (hexlen <= 0 || hexlen % 2) {
					// assemble and get the string back
					as->a->use_spp = as->opt.use_spp;
					RAsmCode *acode = rasm_assemble (as, usrstr);
					if (!acode) {
						free (usrstr);
						ret = 1;
						goto beach;
					}
					bool good = false;
					if (acode->len > 0) {
						char *str = r_asm_code_get_hex (acode);
						if (str) {
							free (usrstr);
							usrstr = str;
							good = true;
						}
					}
					r_asm_code_free (acode);
					if (!good) {
						R_LOG_ERROR ("moops");
					}
				}
			}
			len = strlen (usrstr);
			if (skip > 0) {
				skip *= 2;
				if (skip < len) {
					memmove (usrstr, usrstr + skip, len - skip);
					len -= skip;
					usrstr[len] = 0;
				} else {
					R_LOG_ERROR ("Invalid skip value");
					free (usrstr);
					len = 0;
					goto beach;
				}
			}
			if (r_str_startswith (usrstr, "0x")) {
				memmove (usrstr, usrstr + 2, strlen (usrstr + 2) + 1);
			}
			if (as->opt.rad) {
				as->opt.oneliner = true;
				r_cons_printf (cons, "'e asm.arch=%s\n", arch? arch: R_SYS_ARCH);
				r_cons_printf (cons, "'e asm.bits=%d\n", bits);
				r_cons_printf (cons, "'wa ");
			}
			ret = rasm_disasm (as, offset, (char *)usrstr, len,
				as->a->config->bits, dis - 1);
			free (usrstr);
		} else if (analinfo) {
			ret = show_analinfo (as, (const char *)opt.argv[opt.ind], offset);
		} else {
			ret = print_assembly_output (as, opt.argv[opt.ind], offset, len, hexwords, arch);
		}
		if (!ret) {
			R_LOG_DEBUG ("assembly failed");
		}
		ret = !ret;
	}
beach:
	rasm_free (as);

	free (r2arch);
	free (env_arch);
	free (env_bits);
	if (file_context) {
		size_t size;
		char *output = r_cons_drain (cons, &size);
		if (fd != -1 && size && write (fd, output, size) != size) {
			R_LOG_ERROR ("Failed to write output file");
			ret = 1;
		}
		free (output);
		r_cons_pop (cons);
	}
	if (fd != -1) {
		close (fd);
	}
	return r_main_cons_fini (cons, own_cons, ret);
}
