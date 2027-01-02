/* radare - LGPL - Copyright 2009-2026 - pancake, nibble */

#define R_LOG_ORIGIN "core.anal"

#include <r_core_priv.h>
#include <r_anal_priv.h>
#include <r_hash.h>
#include "cbin.h"
#include "refsearch.h"
#include "../anal/signature_priv.h"
#include <r_vec.h>
#include <sdb/ht_uu.h>

HEAPTYPE (ut64);
typedef struct {
	int regs[R_ANAL_CC_REGSET_SIZE];
} AnalRegState;
R_VEC_TYPE (RVecRegState, AnalRegState);
R_VEC_TYPE(RVecUT64, ut64);

// used to speedup strcmp with rconfig.get in loops
enum {
	R2_ARCH_THUMB,
	R2_ARCH_ARM32,
	R2_ARCH_ARM64,
	R2_ARCH_MIPS
};

static void loganal(ut64 from, ut64 to, int depth) {
	eprintf (R_CONS_CLEAR_LINE "0x%08"PFMT64x" > 0x%08"PFMT64x" %d\r", from, to, depth);
}

static int cmpsize(const void *a, const void *b) {
	ut64 as = r_anal_function_linear_size ((RAnalFunction *) a);
	ut64 bs = r_anal_function_linear_size ((RAnalFunction *) b);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpfcncc(const void *_a, const void *_b) {
	RAnalFunction *a = (RAnalFunction *)_a;
	RAnalFunction *b = (RAnalFunction *)_b;
	ut64 as = r_anal_function_complexity (a);
	ut64 bs = r_anal_function_complexity (b);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpedges(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	int as, bs;
	r_anal_function_count_edges (a, &as);
	r_anal_function_count_edges (b, &bs);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpframe(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	int as = a->maxstack;
	int bs = b->maxstack;
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpxrefs(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	int as = r_anal_function_count_xrefs ((RAnalFunction *)a, R_ANAL_REF_TYPE_ANY);
	int bs = r_anal_function_count_xrefs ((RAnalFunction *)b, R_ANAL_REF_TYPE_ANY);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpcalls(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	int as = r_anal_function_count_refs ((RAnalFunction *)a, R_ANAL_REF_TYPE_CALL);
	int bs = r_anal_function_count_refs ((RAnalFunction *)b, R_ANAL_REF_TYPE_CALL);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpname(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	int as = strcmp (a->name, b->name);
	int bs = strcmp (b->name, a->name);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpnbbs(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	ut64 as = (int)RVecAnalBlockPtr_length (&a->bbs);
	ut64 bs = (int)RVecAnalBlockPtr_length (&b->bbs);
	return (as > bs)? 1: (as < bs)? -1: 0;
}

static int cmpaddr(const void *_a, const void *_b) {
	const RAnalFunction *a = _a, *b = _b;
	return (a->addr > b->addr)? 1: (a->addr < b->addr)? -1: 0;
}

static int cmp_ut64(const ut64 *a, const ut64 *b) {
	return (*a > *b)? 1: (*a < *b)? -1: 0;
}

static int cmp_ut64_find(const ut64 *a, const void *_b) {
	const ut64 *b = (const ut64 *)_b;
	return cmp_ut64 (a, b);
}

static bool vec_ut64_insert_sorted(RVecUT64 *vec, ut64 addr) {
	size_t index = RVecUT64_lower_bound (vec, &addr, cmp_ut64);
	ut64 *slot = RVecUT64_emplace_back (vec);
	ut64 *dst = R_VEC_START_ITER (vec) + index;
	memmove (dst + 1, dst, (slot - dst) * sizeof (ut64));
	*dst = addr;
	return true;
}

static void init_addr2klass(RCore *core, RBinObject *bo) {
	if (bo->addr2klassmethod) {
		return;
	}
	RList *klasses = bo->classes;
	RListIter *iter;
	RBinClass *klass;
	RBinSymbol *method;
	// this is slow. must be optimized, but at least its cached
	bo->addr2klassmethod = ht_up_new0 ();
	r_list_foreach (klasses, iter, klass) {
		R_VEC_FOREACH (&klass->methods, method) {
			ht_up_insert (bo->addr2klassmethod, method->vaddr, method);
		}
	}
}

static char *get_function_name(RCore *core, const char *fcnpfx, ut64 addr) {
	RBinFile *bf = r_bin_cur (core->bin);
	if (bf && bf->bo) {
		init_addr2klass (core, bf->bo);
		RBinSymbol *sym = ht_up_find (bf->bo->addr2klassmethod, addr, NULL);
		if (sym && sym->classname && sym->name) {
			const char *sym_name = r_bin_name_tostring (sym->name);
			return r_str_newf ("method.%s.%s", sym->classname, sym_name);
		}
	}
	RFlagItem *flag = r_core_flag_get_by_spaces (core->flags, false, addr);
	if (flag) {
		return strdup (flag->name);
	}
	if (R_STR_ISEMPTY (fcnpfx)) {
		return r_str_newf ("fcn_%08"PFMT64x, addr);
	}
	return r_str_newf ("%s.%08"PFMT64x, fcnpfx, addr);
}

// R2R db/formats/pe/sectiondata
// XXX: copypaste from anal/data.c
#define MINLEN 1
static int is_string(const ut8 *buf, int size, int *len) {
	int i, fakeLen = 0;
	if (size < 1) {
		return 0;
	}
	if (!len) {
		len = &fakeLen;
	}
	if (size > 3 && buf[0] && !buf[1] && buf[2] && !buf[3]) {
		int wlen = 0;
		int i;
		for (i = 0; i + 1 < size; i += 2) {
			if (!buf[i] && !buf[i + 1]) {
				break;
			}
			wlen++;
		}
		*len = R_MAX (wlen, 1);
		return 2; // is wide
	}
	for (i = 0; i < size; i++) {
		if (!buf[i] && i > MINLEN) {
			*len = i;
			return 1;
		}
		if (buf[i] == 10 || buf[i] == 13 || buf[i] == 9) {
			continue;
		}
		if (buf[i] < 32 || buf[i] > 127) {
			// not ascii text
			return 0;
		}
		if (!IS_PRINTABLE (buf[i])) {
			*len = i;
			return 0;
		}
	}
	*len = i;
	return 1;
}

#define STRSZ 128
static bool is_cfstring_or_pstring(RCore *core, char *str, int size, int *len) {
	ut64 v0 = r_read_at_le64 (str, 0);
	ut64 v1 = r_read_at_le64 (str, 8);
	const ut64 v2 = r_read_at_le64 (str, 16);
	if (!v0) {
		v0 = v2;
		v1 = 0;
	}
	if (v1 < 0x1000 && v2) {
		if (r_io_read_at (core->io, v2, (ut8*)str, size) < 1) {
			return false;
		}
		str[size] = 0;
		return is_string ((ut8*)str, size, len);
	}
	return false;
}

static bool is_string_at(RCore *core, ut64 addr, char *str, int *olen) {
	if (olen) {
		*olen = 0;
	}
	if (!r_io_is_valid_offset (core->io, addr, 0)) {
		return false;
	}
	int len = 0;
	const int size = STRSZ - 1;

	r_io_read_at (core->io, addr, (ut8*)str, size);
	str[size] = 0;
	if (!is_string ((ut8*)str, size, &len)) {
		if (!is_cfstring_or_pstring (core, str, size, &len)) {
			return false;
		}
	}
	if (olen) {
		*olen = len;
	}
	return true;
}

/* returns the R_ANAL_ADDR_TYPE_* of the address 'addr' */
R_API ut64 r_core_anal_address(RCore *core, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (core, UT64_MAX);
	ut64 types = 0;
	if (core->dbg && core->dbg->reg) {
		RRegSet *rs = r_reg_regset_get (core->dbg->reg, R_REG_TYPE_GPR);
		if (rs) {
			RRegItem *r;
			RListIter *iter;
			r_list_foreach (rs->regs, iter, r) {
				if (r->type == R_REG_TYPE_GPR) {
					ut64 val = r_reg_getv (core->dbg->reg, r->name);
					if (addr == val) {
						types |= R_ANAL_ADDR_TYPE_REG;
						break;
					}
				}
			}
		}
	}
	if (r_flag_get_in (core->flags, addr)) {
		types |= R_ANAL_ADDR_TYPE_FLAG;
	}
	if (r_anal_get_fcn_in (core->anal, addr, 0)) {
		types |= R_ANAL_ADDR_TYPE_FUNC;
	}
	// check registers
	if (core->bin && core->dbg && r_config_get_b (core->config, "cfg.debug")) {
		RDebugMap *map;
		RListIter *iter;
		// use 'dm'
		// XXX: this line makes r2 debugging MUCH slower
		// r_debug_map_sync (core->dbg);
		r_list_foreach (core->dbg->maps, iter, map) {
			if (addr >= map->addr && addr < map->addr_end) {
				if (map->name && map->name[0] == '/') {
					if (core->io && core->io->desc &&
						core->io->desc->name &&
						!strcmp (map->name,
							 core->io->desc->name)) {
						types |= R_ANAL_ADDR_TYPE_PROGRAM;
					} else {
						types |= R_ANAL_ADDR_TYPE_LIBRARY;
					}
				}
				const int sperm = map->perm;
				if (sperm & R_PERM_X) {
					types |= R_ANAL_ADDR_TYPE_EXEC;
				}
				if (sperm & R_PERM_R) {
					types |= R_ANAL_ADDR_TYPE_READ;
				}
				if (sperm & R_PERM_W) {
					types |= R_ANAL_ADDR_TYPE_WRITE;
				}
				// find function
				if (map->name && strstr (map->name, "heap")) {
					types |= R_ANAL_ADDR_TYPE_HEAP;
				}
				if (map->name && strstr (map->name, "stack")) {
					types |= R_ANAL_ADDR_TYPE_STACK;
				}
				break;
			}
		}
	} else {
		int _perm = -1;
		// sections
		RIOBank *bank = r_io_bank_get (core->io, core->io->bank);
		if (bank) {
			RIOMapRef *mapref;
			RListIter *iter;
			r_list_foreach (bank->maprefs, iter, mapref) {
				RIOMap *s = r_io_map_get (core->io, mapref->id);
				if (addr >= s->itv.addr && addr < (s->itv.addr + s->itv.size)) {
					const int sperm = s->sperm;
					// sections overlap, so we want to get the one with lower perms
					_perm = (_perm != -1) ? R_MIN (_perm, sperm) : sperm;
					// TODO: we should identify which maps come from the program or other
					//types |= R_ANAL_ADDR_TYPE_PROGRAM;
					// find function those sections should be created by hand or esil init
					if (s->name && strstr (s->name, "heap")) {
						types |= R_ANAL_ADDR_TYPE_HEAP;
					}
					if (s->name && strstr (s->name, "stack")) {
						types |= R_ANAL_ADDR_TYPE_STACK;
					}
				}
			}
		}
		if (_perm != -1) {
			if (_perm & R_PERM_X) {
				types |= R_ANAL_ADDR_TYPE_EXEC;
			}
			if (_perm & R_PERM_R) {
				types |= R_ANAL_ADDR_TYPE_READ;
			}
			if (_perm & R_PERM_W) {
				types |= R_ANAL_ADDR_TYPE_WRITE;
			}
		}
	}

	// check if it's ascii
	if (addr != 0) {
		int not_ascii = 0;
		int i, failed_sequence, dir, on;
		for (i = 0; i < 8; i++) {
			ut8 n = (addr >> (i * 8)) & 0xff;
			if (n && !IS_PRINTABLE (n)) {
				not_ascii = 1;
			}
		}
		if (!not_ascii) {
			types |= R_ANAL_ADDR_TYPE_ASCII;
		}
		failed_sequence = 0;
		dir = on = -1;
		for (i = 0; i < 8; i++) {
			ut8 n = (addr >> (i * 8)) & 0xff;
			if (on != -1) {
				if (dir == -1) {
					dir = (n > on)? 1: -1;
				}
				if (n == on + dir) {
					// ok
				} else {
					failed_sequence = 1;
					break;
				}
			}
			on = n;
		}
		if (!failed_sequence) {
			types |= R_ANAL_ADDR_TYPE_SEQUENCE;
		}
	}
	return types;
}

// Delegate to the autoname analysis plugin (a:autoname)
R_API char *r_core_anal_fcn_autoname(RCore *core, RAnalFunction *fcn, int mode) {
	R_RETURN_VAL_IF_FAIL (core && fcn, NULL);
	char *cmd = r_str_newf ("autoname fcn 0x%08"PFMT64x" %c", fcn->addr, mode ? mode : '0');
	char *res = r_anal_cmd (core->anal, cmd);
	free (cmd);
	if (R_STR_ISNOTEMPTY (res)) {
		r_str_trim (res);
		if (*res) {
			return res;
		}
	}
	free (res);
	return NULL;
}

R_API void r_core_anal_autoname_all_fcns(RCore *core) {
	free (r_anal_cmd (core->anal, "autoname all"));
}

// Go function application, MIT, Copyright 2026 - AsherDLL.
static bool go_comment_contains_line(const char *comment, const char *line) {
	R_RETURN_VAL_IF_FAIL (line, false);
	if (R_STR_ISEMPTY (comment) || R_STR_ISEMPTY (line)) {
		return false;
	}
	const char *p = strstr (comment, line);
	while (p) {
		const bool start_ok = (p == comment) || p[-1] == '\n';
		const char after = p[strlen (line)];
		const bool end_ok = !after || after == '\n';
		if (start_ok && end_ok) {
			return true;
		}
		p = strstr (p + 1, line);
	}
	return false;
}

static void go_append_unique_comment(RAnal *anal, ut64 addr, const char *line) {
	R_RETURN_IF_FAIL (anal && R_STR_ISNOTEMPTY (line));
	const char *comment = r_meta_get_string (anal, R_META_TYPE_COMMENT, addr);
	if (go_comment_contains_line (comment, line)) {
		return;
	}
	char *next = comment && *comment? r_str_newf ("%s\n%s", comment, line): strdup (line);
	if (!next) {
		return;
	}
	r_meta_set_string (anal, R_META_TYPE_COMMENT, addr, next);
	free (next);
}

static char *go_unique_name_for_addr(RAnal *anal, const char *base, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal && R_STR_ISNOTEMPTY (base), NULL);
	RAnalFunction *f = r_anal_get_function_at (anal, addr);
	if (f && !strcmp (f->name, base)) {
		return strdup (base);
	}
	return r_str_newf ("%s.%"PFMT64x, base, addr);
}

static char *go_function_name_for_apply(RAnal *anal, ut64 addr, const char *safe_name) {
	R_RETURN_VAL_IF_FAIL (anal && R_STR_ISNOTEMPTY (safe_name), NULL);
	RAnalFunction *f = r_anal_get_function_at (anal, addr);
	if (!f) {
		return strdup (safe_name);
	}
	if (!strcmp (f->name, safe_name)) {
		return strdup (safe_name);
	}
	(void)r_ref (f);
	if (r_anal_function_rename (f, safe_name)) {
		char *name = r_anal_function_is_registered (f)? strdup (f->name): NULL;
		r_unref (f);
		return name;
	}
	char *alt = go_unique_name_for_addr (anal, safe_name, addr);
	if (alt && r_anal_function_rename (f, alt)) {
		char *name = r_anal_function_is_registered (f)? strdup (f->name): NULL;
		r_unref (f);
		free (alt);
		return name;
	}
	r_unref (f);
	free (alt);
	return NULL;
}

static char *go_create_function_name(RAnal *anal, ut64 addr, const char *safe_name) {
	R_RETURN_VAL_IF_FAIL (anal && R_STR_ISNOTEMPTY (safe_name), NULL);
	RAnalFunction *f = r_anal_create_function (anal, safe_name, addr, R_ANAL_FCN_TYPE_FCN, NULL);
	if (f) {
		return strdup (safe_name);
	}
	char *alt = go_unique_name_for_addr (anal, safe_name, addr);
	if (!alt) {
		return NULL;
	}
	f = r_anal_create_function (anal, alt, addr, R_ANAL_FCN_TYPE_FCN, NULL);
	if (f) {
		return alt;
	}
	free (alt);
	return NULL;
}

R_IPI char *r_core_anal_golang_apply(RCore *core) {
	RAnal *anal = core->anal;
	RBinFile *bf = r_bin_cur (core->bin);
	RVecRBinSymbol *symbols = bf? r_bin_file_get_symbols_vec (bf): NULL;
	if (!symbols) {
		return strdup ("");
	}
	HtUU *applied_addrs = ht_uu_new0 ();
	int applied = 0;
	int skipped = 0;
	RBinSymbol *sym;
	R_VEC_FOREACH (symbols, sym) {
		if (sym->attr.lang != R_BIN_LANG_GO || sym->is_imported
				|| !sym->type || strcmp (sym->type, R_BIN_TYPE_FUNC_STR)) {
			continue;
		}
		const ut64 addr = core->io->va? r_bin_file_get_symbol_vaddr (bf, sym): sym->paddr;
		const char *name = r_bin_name_tostring2 (sym->name, 'd');
		if (!addr || addr == UT64_MAX || R_STR_ISEMPTY (name)) {
			skipped++;
			continue;
		}
		if (applied_addrs && ht_uu_find (applied_addrs, addr, NULL)) {
			continue;
		}
		char *safe_name = r_name_filter_dup (name);
		if (!safe_name) {
			safe_name = r_str_newf ("go.%"PFMT64x, addr);
		}
		char *applied_name = NULL;
		if (safe_name) {
			applied_name = r_anal_get_function_at (anal, addr)
				? go_function_name_for_apply (anal, addr, safe_name)
				: go_create_function_name (anal, addr, safe_name);
			free (safe_name);
		}
		if (!applied_name) {
			skipped++;
			continue;
		}
		if (r_flag_space_push (core->flags, "go")) {
			char *flag_name = r_str_newf ("go.%s", applied_name);
			if (flag_name) {
				r_flag_set (core->flags, flag_name, addr, 1);
				free (flag_name);
			}
			r_flag_space_pop (core->flags);
		}
		if (strcmp (applied_name, name)) {
			char *orig = r_str_newf ("orig: %s", name);
			if (orig) {
				go_append_unique_comment (anal, addr, orig);
				free (orig);
			}
		}
		const RBinAddrline *line = r_bin_addrline_get (core->bin, sym->vaddr);
		const char *file = line? r_bin_addrline_str (core->bin, line->file): NULL;
		if (R_STR_ISNOTEMPTY (file)) {
			char *src = line->line? r_str_newf ("src: %s:%u", file, line->line): r_str_newf ("src: %s", file);
			if (src) {
				go_append_unique_comment (anal, addr, src);
				free (src);
			}
		}
		free (applied_name);
		if (applied_addrs) {
			ht_uu_insert (applied_addrs, addr, 1);
		}
		applied++;
	}
	ht_uu_free (applied_addrs);
	return r_str_newf ("[+] Applied %d function names to radare2 (%d skipped)", applied, skipped);
}

R_API void r_core_anal_autoname_all_golang_fcns(RCore *core) {
	R_RETURN_IF_FAIL (core);
	free (r_core_anal_golang_apply (core));
}

static bool check_string_at(RCore *core, ut64 addr) {
	// TODO: improve with data analysis instead
	const RVecFlagItemPtr *flags = r_flag_get_vec (core->flags, addr);
	RFlagItem **iter;
	RFlagItem *fi;
	r_flag_item_vec_foreach (flags, iter, fi) {
		if (r_str_startswith (fi->name, "str.")) {
			return true;
		}
	}
	// fallback with data analysis
	if (!flags || RVecFlagItemPtr_empty (flags)) {
		const char *r = r_anal_data_kind (core->anal,
			core->addr, core->block, core->blocksize);
		if (strstr (r, "text")) {
			return true;
		}
	}
	return false;
}

static void r_anal_set_stringrefs(RCore *core, RAnalFunction *fcn) {
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (refs) {
		RAnalRef *ref;
		R_VEC_FOREACH (refs, ref) {
			const ut32 rt = R_ANAL_REF_TYPE_MASK (ref->type);
			if (rt == R_ANAL_REF_TYPE_DATA && check_string_at (core, ref->addr)) {
				// const int type = core_type_by_addr (core, ref->addr);
				r_anal_xrefs_setf (core->anal, fcn, ref->at, ref->addr, R_ANAL_REF_TYPE_STRN | R_ANAL_REF_TYPE_READ);
			}
		}
		RVecAnalRef_free (refs);
	}
}

static bool r_anal_try_get_fcn(RCore *core, RAnalRef *ref, int fcndepth, int refdepth) {
	if (!refdepth) {
		return false;
	}
	RIOMap *map = r_io_map_get_at (core->io, ref->addr);
	if (!map) {
		return false;
	}

	if (map->sperm & R_PERM_X) {
		ut8 buf[64];
		r_io_read_at (core->io, ref->addr, buf, sizeof (buf));
		bool looksLikeAFunction = r_anal_check_fcn (core->anal, buf, sizeof (buf), ref->addr, r_io_map_begin (map), r_io_map_end (map));
		if (looksLikeAFunction) {
			if (core->anal->limit) {
				if (ref->addr < core->anal->limit->from) {
					return 1;
				}
				if (ref->addr > core->anal->limit->to) {
					return 1;
				}
			}
			r_core_anal_fcn (core, ref->addr, ref->at, ref->type, fcndepth - 1);
		}
	} else {
		ut64 offs = 0;
		ut64 sz = core->anal->config->bits >> 3;
		RAnalRef ref1;
		ref1.type = R_ANAL_REF_TYPE_DATA;
		ref1.at = ref->addr;
		ref1.addr = 0;
		ut32 i32;
		ut16 i16;
		ut8 i8;
		ut64 offe = offs + 1024;
		for (offs = 0; offs < offe; offs += sz, ref1.at += sz) {
			ut8 bo[8];
			r_io_read_at (core->io, ref->addr + offs, bo, R_MIN (sizeof (bo), sz));
			const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config);
			switch (sz) {
			case 1:
				i8 = r_read_ble8 (bo);
				ref1.addr = (ut64)i8;
				break;
			case 2:
				i16 = r_read_ble16 (bo, be);
				ref1.addr = (ut64)i16;
				break;
			case 4:
				i32 = r_read_ble32 (bo, be);
				ref1.addr = (ut64)i32;
				break;
			case 8:
				ref1.addr = r_read_ble64 (bo, be);
				break;
			}
			r_anal_try_get_fcn (core, &ref1, fcndepth, refdepth - 1);
		}
	}
	return 1;
}

static void r_anal_analyze_fcn_refs(RCore *core, RAnalFunction *fcn, int depth) {
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (!refs) {
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		if (ref->addr == UT64_MAX) {
			continue;
		}
		int rt = R_ANAL_REF_TYPE_MASK (ref->type);
		switch (rt) {
		case R_ANAL_REF_TYPE_DATA:
			if (core->anal->opt.followdatarefs) {
				r_anal_try_get_fcn (core, ref, depth, 2);
			}
			break;
		case R_ANAL_REF_TYPE_ICOD:
			// check if its used as data or code.. or at least check what's in the destination
			{
				const RAnalRefType t = r_anal_data_type (core->anal, ref->addr);
				if (t == R_ANAL_REF_TYPE_ERROR) {
					R_LOG_WARN ("Invalid ICOD reference from 0x%08"PFMT64x" to 0x%08"PFMT64x, ref->at, ref->addr);
					ut64 baddr = r_config_get_i (core->config, "bin.baddr");
					if (baddr == 0) {
						R_LOG_WARN ("Try running the analysis with -B 0x800000");
					}

				} else switch (R_ANAL_REF_TYPE_MASK (t)) {
				case R_ANAL_REF_TYPE_ICOD:
				case R_ANAL_REF_TYPE_CODE:
					r_core_anal_fcn (core, ref->addr, ref->at, ref->type, depth - 1);
					break;
				case R_ANAL_REF_TYPE_DATA:
					// TODO: maybe check if the contents of dst is a pointer to code
				default:
					break;
				}
			}
			break;
		case R_ANAL_REF_TYPE_CODE:
		case R_ANAL_REF_TYPE_CALL:
			r_core_anal_fcn (core, ref->addr, ref->at, ref->type, depth - 1);
			break;
		}
	}

	RVecAnalRef_free (refs);
}

static void function_rename(RAnalFunction *fcn) {
	if (r_str_startswith (fcn->name, "loc.")) {
		char *name = r_str_newf ("fcn.%s", fcn->name + 4);
		(void)r_ref (fcn);
		if (r_anal_function_rename (fcn, name) && r_anal_function_is_registered (fcn)) {
			fcn->type = R_ANAL_FCN_TYPE_FCN;
		}
		r_unref (fcn);
		free (name);
	}
}

static void autoname_tail_jmp_stub(RCore *core, RAnalFunction *fcn) {
	if (!r_str_startswith (fcn->name, "fcn.") || r_anal_function_linear_size (fcn) > 64
			|| r_anal_function_count_refs (fcn, R_ANAL_REF_TYPE_CALL) > 0) {
		return;
	}
	RAnalBlock **iter;
	RAnalBlock *bb;
	const char *impname = NULL;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->ninstr < 1) {
			continue;
		}
		ut64 last = r_anal_bb_opaddr_i (bb, bb->ninstr - 1);
		RAnalOp *op = r_core_anal_op (core, last, R_ARCH_OP_MASK_BASIC);
		if (!op) {
			continue;
		}
		if ((op->type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_JMP) {
			RFlagItem *flg = r_flag_get_in (core->flags, op->jump);
			if (flg && (r_str_startswith (flg->name, "sym.imp.") || r_str_startswith (flg->name, "loc.imp."))) {
				impname = flg->name + strlen ("sym.imp.");
			}
		}
		r_anal_op_free (op);
		if (impname) {
			break;
		}
	}
	if (impname) {
		char *newname = r_str_newf ("sub.%s", impname);
		r_anal_function_rename_unique (fcn, newname);
		free (newname);
	}
}

static const char *trampoline_target_name(RCore *core, ut64 addr) {
	RAnalFunction *target = r_anal_get_function_at (core->anal, addr);
	if (target && target->name && !r_str_startswith (target->name, "fcn.")) {
		return target->name;
	}
	RFlagItem *f = r_core_flag_get_by_spaces (core->flags, false, addr);
	if (f && f->name && !r_str_startswith (f->name, "sect") && !r_str_startswith (f->name, "fcn.")) {
		return f->name;
	}
	return NULL;
}

#define THUNK_MAXINSTR 4

static bool is_thunk_jump(RAnalFunction *fcn, RAnalOp *op) {
	switch (op->type) {
	case R_ANAL_OP_TYPE_JMP:
		return op->jump != UT64_MAX && !r_anal_function_contains (fcn, op->jump);
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_IJMP:
	case R_ANAL_OP_TYPE_IRJMP:
	case R_ANAL_OP_TYPE_MJMP:
		return true;
	}
	return false;
}

// a thunk only materializes its target before an unconditional jump out:
// plt and macho stubs, ppc/arm glue and msvc incremental linking jumps
static bool is_thunk(RCore *core, RAnalFunction *fcn) {
	if (RVecAnalBlockPtr_length (&fcn->bbs) != 1) {
		return false;
	}
	RAnalBlock *bb = *RVecAnalBlockPtr_at (&fcn->bbs, 0);
	if (bb->ninstr < 1 || bb->ninstr > THUNK_MAXINSTR + 1) {
		return false;
	}
	int setup = 0;
	bool thunk = false;
	int i;
	for (i = 0; i < bb->ninstr; i++) {
		RAnalOp *op = r_core_anal_op (core, r_anal_bb_opaddr_i (bb, i), R_ARCH_OP_MASK_BASIC);
		if (!op) {
			return false;
		}
		const ut32 type = op->type;
		if (i == bb->ninstr - 1) {
			// a direct jump with setup before it is a tail call, not a thunk
			thunk = is_thunk_jump (fcn, op) && (type != R_ANAL_OP_TYPE_JMP || !setup);
		} else if (type != R_ANAL_OP_TYPE_NOP && type != R_ANAL_OP_TYPE_NULL) { // endbr64 decodes as null
			setup++;
			if (setup >= THUNK_MAXINSTR || (type != R_ANAL_OP_TYPE_LEA && type != R_ANAL_OP_TYPE_ADD
					&& type != R_ANAL_OP_TYPE_LOAD && type != R_ANAL_OP_TYPE_MOV)) {
				r_anal_op_free (op);
				return false;
			}
		}
		r_anal_op_free (op);
	}
	return thunk;
}

static void autoname_imp_trampoline(RCore *core, RAnalFunction *fcn) {
	if (RVecAnalBlockPtr_length (&fcn->bbs) == 1 && (*RVecAnalBlockPtr_at (&fcn->bbs, 0))->ninstr == 1) {
		// TODO seems wasteful, maybe we should add a function to only retrieve the first?
		RVecAnalRef *refs = r_anal_function_get_refs (fcn);
		bool renamed = false;
		if (refs && RVecAnalRef_length (refs) == 1) {
			RAnalRef *ref = RVecAnalRef_at (refs, 0);
			int rt = R_ANAL_REF_TYPE_MASK (ref->type);
			if (rt != R_ANAL_REF_TYPE_CALL) { /* Some fcns don't return */
				RFlagItem *flg = r_flag_get_in (core->flags, ref->addr);
				if (flg && r_str_startswith (flg->name, "sym.imp.")) {
					char *newname = r_str_newf ("sub.%s", flg->name + 8);
					r_anal_function_rename_unique (fcn, newname);
					free (newname);
					renamed = true;
				}
			}
		}
		RVecAnalRef_free (refs);
		if (!renamed) {
			// a lone jmp, like the incremental linking thunks of MSVC, is named after its target
			RAnalOp *op = r_core_anal_op (core, fcn->addr, R_ARCH_OP_MASK_BASIC);
			if (op && op->type == R_ANAL_OP_TYPE_JMP && op->jump != UT64_MAX) {
				const char *target = trampoline_target_name (core, op->jump);
				if (target) {
					char *newname = r_str_newf ("j.%s", target);
					r_anal_function_rename_unique (fcn, newname);
					free (newname);
				}
			}
			r_anal_op_free (op);
		}
		return;
	}
	autoname_tail_jmp_stub (core, fcn);
}

static bool set_fcn_name_from_flag(RCore *core, RAnalFunction *fcn, RFlagItem *f, const char *fcnpfx) {
	bool nameChanged = false;
	if (f && f->name) {
		if (r_str_startswith (fcn->name, "sym.func.") && !r_str_startswith (f->name, "sect")) {
			char *s = r_core_cmd_strf (core, "fd@0x%08"PFMT64x, fcn->addr);
			r_str_trim (s);
			if (R_STR_ISNOTEMPTY (s) && !r_str_startswith (s, "sym.func.") && !strstr (s, "sect")) {
				r_anal_function_rename (fcn, s);
				nameChanged = true;
			}
			free (s);
		} else if (r_str_startswith (fcn->name, "loc.") || r_str_startswith (fcn->name, "fcn.")) {
			r_anal_function_rename (fcn, f->name);
			nameChanged = true;
		} else if (!r_str_startswith (f->name, "sect")) {
			r_anal_function_rename (fcn, f->name);
			nameChanged = true;
		}
	}
	return nameChanged;
}

static bool is_entry_flag(RFlagItem *f) {
	return f->space && !strcmp (f->space->name, R_FLAGS_FS_SYMBOLS) && r_str_startswith (f->name, "entry.");
}

static void warn_nonexec_map(RCore *core, ut64 at) {
	RIORegion region;
	if (r_io_get_region_at (core->io, &region, at) && !(region.sperm & R_PERM_X)) {
		R_LOG_HINT ("Analysis skipped on non-executable map at 0x%08"PFMT64x, at);
		R_LOG_HINT ("Fix perms with 'ompg +x' or ignore them with 'e anal.in=io.maps'");
	}
}

static void stack_adjust(RAnalFunction *fcn, RAnalOp *op) {
	if (op->stackop == R_ANAL_STACK_INC) {
		if (fcn->stack != INT_MAX) {
			fcn->stack += op->stackptr;
		}
	} else if (op->stackop == R_ANAL_STACK_RESET) {
		fcn->stack = 0;
	}
	r_anal_function_syncstack (fcn, op);
}

typedef struct {
	RAnalFunction *fcn; // NULL accepts a block of any function
	RAnalBlock *bb;
} BlockIn;

static bool block_in_cb(RAnalBlock *bb, void *user) {
	BlockIn *in = user;
	if (in->fcn && !r_list_contains (bb->fcns, in->fcn)) {
		return true;
	}
	in->bb = bb;
	return false;
}

// the block holding addr, at any instruction offset
static RAnalBlock *block_in(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	BlockIn in = { fcn, NULL };
	r_anal_blocks_foreach_in (anal, addr, block_in_cb, &in);
	return in.bb;
}

// leaves fcn->stack at the depth of the try range's last instruction
static void trycatch_depth(RAnal *anal, RAnalFunction *fcn, ut64 to) {
	RAnalBlock *bb = block_in (anal, fcn, to - 1);
	if (!bb) {
		R_LOG_DEBUG ("No block of the function holds the try range ending at 0x%08"PFMT64x, to);
		return;
	}
	const int len = r_anal_bb_opaddr_at (bb, to - 1) - bb->addr;
	ut8 *buf = malloc (R_MAX (len, 1));
	if (!buf || anal->iob.read_at (anal->iob.io, bb->addr, buf, len) < 1) {
		free (buf);
		return;
	}
	fcn->stack = bb->parent_stackptr;
	int pos = 0;
	while (pos < len) {
		RAnalOp op;
		if (r_anal_op (anal, &op, bb->addr + pos, buf + pos, len - pos, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_VAL) < 1) {
			r_anal_op_fini (&op);
			break;
		}
		stack_adjust (fcn, &op);
		pos += op.size;
		r_anal_op_fini (&op);
	}
	free (buf);
}

static bool trycatch_found_cb(const RBinTrycatch *tc, void *user) {
	return false;
}

// Analyze exception handlers in their owning function without adding CFG edges.
static void anal_trycatch(RAnalFunction *fcn, const RBinTrycatch *tc) {
	RAnal *anal = fcn->anal;
	const ut64 handler = tc->handler;
	if (tc->kind == R_BIN_TRYCATCH_FINALLY || handler == fcn->addr || block_in (anal, NULL, handler)) {
		return;
	}
	const int saved = fcn->stack;
	trycatch_depth (anal, fcn, tc->to);
	if (r_anal_function_bb (anal, fcn, handler) == R_ANAL_RET_ERROR) {
		R_LOG_DEBUG ("Cannot analyze exception handler at 0x%08"PFMT64x, handler);
	}
	fcn->stack = saved;
}

static bool collect_trycatch(const RBinTrycatch *tc, void *user) {
	RBinTrycatch *copy = RVecRBinTrycatch_emplace_back (user);
	if (!copy) {
		return false;
	}
	*copy = *tc;
	copy->type = NULL;
	return true;
}

static void core_anal_fcn_trycatch(RCore *core, RAnalFunction *fcn) {
	if (!core->anal->opt.trycatch) {
		return;
	}
	RBinFile *bf = r_bin_cur (core->bin);
	if (bf) {
		RVecRBinTrycatch regions;
		RVecRBinTrycatch_init (&regions);
		if (r_bin_trycatch_foreach (bf, fcn->addr, collect_trycatch, &regions)) {
			const RBinTrycatch *tc;
			R_VEC_FOREACH (&regions, tc) {
				anal_trycatch (fcn, tc);
			}
		}
		RVecRBinTrycatch_fini (&regions);
	}
}

static bool add_analyzed_function(RCore *core, RAnalFunction *fcn) {
	// Distinct C++ constructor and destructor variants can demangle to the same method.
	if (r_str_startswith (fcn->name, "method.")) {
		RAnalFunction *other = r_anal_get_function_byname (core->anal, fcn->name);
		if (other && other->addr != fcn->addr) {
			r_anal_function_rename_unique (fcn, fcn->name);
		}
	}
	core_anal_fcn_trycatch (core, fcn);
	R_MASK_SET (fcn->attrs, R_ANAL_FCN_ATTR_THUNK, is_thunk (core, fcn));
	return r_anal_add_function (core->anal, fcn);
}

static bool __core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {
	const bool verbose = r_config_get_b (core->config, "scr.interactive") && r_config_get_b (core->config, "scr.prompt");
	if (depth < 0) {
//		printf ("Too deep for 0x%08"PFMT64x"\n", at);
//		r_sys_backtrace ();
		return false;
	}
	const char *sarch = r_config_get (core->config, "asm.arch");
	const bool is_x86 = (sarch && r_str_startswith (sarch, "x86"));
	bool has_next = r_config_get_b (core->config, "anal.hasnext");
	RVecUT64 next;
	RVecUT64_init (&next);
	int fcnlen = 0;
	RAnalFunction *fcn = r_anal_function_new (core->anal);
	bool registered = false;
	R_WARN_IF_FAIL (fcn);
	const char *fcnpfx = r_anal_fcn_prefix_at (core->anal, at);
	const char *cc = r_anal_cc_default (core->anal);
	if (!cc) {
		const bool isvm = r_arch_info (core->anal->arch, R_ARCH_INFO_ISVM) == R_ARCH_INFO_ISVM;
		if (!isvm && r_anal_cc_once (core->anal)) {
			R_LOG_WARN ("select the calling convention with `e anal.cc=?`");
		}
		cc = "reg";
	}

	RAnalHint *hint = r_anal_hint_get (core->anal, at);
	if (hint && hint->bits == 16) {
		// expand 16bit for function
		fcn->bits = 16;
	} else {
		fcn->bits = core->anal->config->bits;
	}
	fcn->addr = at;
	// the address is set, so a bare dyncc resolves against it before analysis
	// reads the convention
	r_anal_function_store_callconv (core->anal, fcn, cc);
	fcn->name = get_function_name (core, fcnpfx, at);
	RIORegion region;
	if (!r_io_get_region_at (core->io, &region, at + r_anal_function_linear_size (fcn))) {
		goto error;
	}
	do {
		RFlagItem *f;
		ut64 delta = r_anal_function_linear_size (fcn);
		if (!r_itv_contain (region.itv, at + delta)) {
			if (!r_io_get_region_at (core->io, &region, at + delta)) {
				goto error;
			}
		}
		if (!core->anal->opt.noncode
			&& (region.sperm & R_PERM_RX) != R_PERM_RX) {
			if (from == UT64_MAX && delta == 0) {
				warn_nonexec_map (core, at);
			}
			goto error;
		}
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		fcnlen = r_anal_function (core->anal, fcn, at + delta, reftype);
		if (core->anal->opt.searchstringrefs) {
			r_anal_set_stringrefs (core, fcn);
		}
		if (fcnlen == 0) {
			R_LOG_DEBUG ("Analyzed function size is 0 at 0x%08"PFMT64x, at + delta);
			goto error;
		}
		if (fcnlen < 0) {
			switch (fcnlen) {
			case R_ANAL_RET_ERROR:
			case R_ANAL_RET_NEW:
			case R_ANAL_RET_DUP:
			case R_ANAL_RET_END:
				break;
			default:
				R_LOG_DEBUG ("Oops. Negative fcnsize at 0x%08"PFMT64x" (%d)", at, fcnlen);
				continue;
			}
		}
		f = r_core_flag_get_by_spaces (core->flags, false, fcn->addr);
		bool renamed = set_fcn_name_from_flag (core, fcn, f, fcnpfx);

		if (fcnlen == R_ANAL_RET_ERROR ||
			(fcnlen == R_ANAL_RET_END && !r_anal_function_realsize (fcn))) { /* Error analyzing function */
			if (core->anal->opt.followbrokenfcnsrefs) {
				r_anal_analyze_fcn_refs (core, fcn, depth);
			}
			goto error;
		}
		if (fcnlen == R_ANAL_RET_END) { /* Function analysis complete */
			if (!renamed) {
				f = r_core_flag_get_by_spaces (core->flags, false, fcn->addr);
				if (f && f->name && !r_str_startswith (f->name, "sect")) { /* Check if it's already flagged */
					char *new_name = strdup (f->name);
					RVecRBinSymbol *syms = r_bin_get_symbols_vec (core->bin);
					if (syms && is_entry_flag (f)) {
						ut64 baddr = r_config_get_i (core->config, "bin.baddr");
						RBinSymbol *sym;
						R_VEC_FOREACH (syms, sym) {
							if (sym->type && (sym->paddr + baddr) == fcn->addr && !strcmp (sym->type, R_BIN_TYPE_FUNC_STR)) {
								free (new_name);
								const char *sym_name = r_bin_name_tostring2 (sym->name, 'f');
								new_name = r_str_newf ("sym.%s", sym_name);
								break;
							}
						}
					}
					free (fcn->name);
					fcn->name = new_name;
				} else {
					R_FREE (fcn->name);
					const char *myfcnpfx = r_anal_functiontype_tostring (fcn->type);
					if (R_STR_ISEMPTY (myfcnpfx) || !strcmp (myfcnpfx, "fcn")) {
						myfcnpfx = r_anal_fcn_prefix_at (core->anal, fcn->addr);
					}
					fcn->name = r_str_newf ("%s.%08"PFMT64x, myfcnpfx, fcn->addr);
					autoname_imp_trampoline (core, fcn);
					/* Add flag */
					r_flag_space_push (core->flags, R_FLAGS_FS_FUNCTIONS);
					r_flag_set (core->flags, fcn->name, fcn->addr, r_anal_function_linear_size (fcn));
					r_flag_space_pop (core->flags);
				}
			}

			/* New function: Add initial xref */
			if (from != UT64_MAX) {
				RAnalRefType ref_type = reftype == UT64_MAX ? R_ANAL_REF_TYPE_CODE : reftype;
				r_anal_xrefs_set (core->anal, from, fcn->addr, ref_type | R_ANAL_REF_TYPE_EXEC);
			}
			if (!add_analyzed_function (core, fcn)) {
				r_anal_function_free (fcn);
				fcn = NULL;
				break;
			}
			(void)r_ref (fcn);
			registered = true;
			if (has_next) {
				ut64 addr = r_anal_function_max_addr (fcn);
				RIOMap *map = r_io_map_get_at (core->io, addr);
				// only get next if found on an executable section
				if (!map || (map && map->sperm & R_PERM_X)) {
					if (!RVecUT64_find_sorted (&next, &addr, cmp_ut64_find)) {
						ut64 at = r_anal_function_max_addr (fcn);
						while (true) {
							ut64 size;
							RAnalMetaItem *mi = r_meta_get_at (core->anal, at, R_META_TYPE_ANY, &size);
							if (!mi) {
								break;
							}
							at += size;
						}
						// TODO: ensure next address is function after padding (nop or trap or wat)
						r_cons_clear_line (core->cons, true, true);
						if (verbose) {
							loganal (fcn->addr, at, 10000 - depth);
						}
						vec_ut64_insert_sorted (&next, at);
					}
				}
			}
			r_anal_analyze_fcn_refs (core, fcn, depth);
		}
	} while (fcnlen != R_ANAL_RET_END);

	r_list_free (core->anal->leaddrs);
	core->anal->leaddrs = NULL;
	if (has_next) {
		ut64 *iter;
		R_VEC_FOREACH (&next, iter) {
			if (!*iter || r_anal_get_fcn_in (core->anal, *iter, 0)) {
				continue;
			}
			r_core_anal_fcn (core, *iter, from, 0, depth - 1);
		}
	}
	if (fcn && is_x86 && (!registered || r_anal_function_is_registered (fcn))) {
		r_anal_function_check_bp_use (fcn);
		if (!fcn->bp_frame) {
			r_anal_function_delete_vars_by_kind (fcn, R_ANAL_VAR_KIND_BPV);
		}
	}
	r_unref (fcn);
	RVecUT64_fini (&next);
	r_anal_hint_free (hint);
	return true;

error:
	r_list_free (core->anal->leaddrs);
	core->anal->leaddrs = NULL;
	// ugly hack to free fcn
	if (fcn) {
		if (!r_anal_function_realsize (fcn) || fcn->addr == UT64_MAX) {
			r_anal_function_free (fcn);
			fcn = NULL;
		} else {
			// TODO: mark this function as not properly analyzed
			if (!fcn->name) {
				// XXX dupped code.
				fcn->name = r_str_newf (
					"%s.%08" PFMT64x,
					r_anal_functiontype_tostring (fcn->type),
					at);
				/* Add flag */
				r_flag_space_push (core->flags, R_FLAGS_FS_FUNCTIONS);
				r_flag_set (core->flags, fcn->name, at, r_anal_function_linear_size (fcn));
				r_flag_space_pop (core->flags);
			}
			if (!add_analyzed_function (core, fcn)) {
				r_anal_function_free (fcn);
				fcn = NULL;
			} else {
				(void)r_ref (fcn);
			}
		}
		if (fcn && has_next) {
			ut64 newaddr = r_anal_function_max_addr (fcn);
			RIOMap *map = r_io_map_get_at (core->io, newaddr);
			if (!map || (map && (map->sperm & R_PERM_X))) {
				vec_ut64_insert_sorted (&next, newaddr);
				ut64 *iter;
				R_VEC_FOREACH (&next, iter) {
					ut64 addr = *iter;
					if (addr && addr != UT64_MAX) {
						r_core_anal_fcn (core, addr, addr, 0, depth - 1);
					}
				}
			}
		}
	}
	if (fcn && is_x86 && r_anal_function_is_registered (fcn)) {
		r_anal_function_check_bp_use (fcn);
		if (!fcn->bp_frame) {
			r_anal_function_delete_vars_by_kind (fcn, R_ANAL_VAR_KIND_BPV);
		}
	}
	r_unref (fcn);
	RVecUT64_fini (&next);
	r_anal_hint_free (hint);
	return false;
}

static char *get_title(ut64 addr) {
	return r_str_newf ("0x%"PFMT64x, addr);
}

R_API RAnalOp* r_core_anal_op(RCore *core, ut64 addr, int mask) {
	R_RETURN_VAL_IF_FAIL (core, NULL);
	if (addr == UT64_MAX) {
		return NULL;
	}
	ut8 buf[32];
	RAnalOp *op = R_NEW0 (RAnalOp);
	int maxopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE);
	if (maxopsz > sizeof (buf)) {
		maxopsz = sizeof (buf);
	}
	if (r_io_read_at (core->io, addr, buf, maxopsz)) {
		if (r_anal_op (core->anal, op, addr, buf, maxopsz, mask) > 0) {
			return op;
		}
	}
	r_anal_op_free (op);
	return NULL;
}

// Node for tree-sorting anal hints or collecting hint records at a single addr
typedef struct {
	RBNode rb;
	ut64 addr;
	enum {
		HINT_NODE_ADDR,
		HINT_NODE_ARCH,
		HINT_NODE_BITS
	} type;
	union {
		const RVecAnalAddrHintRecord *addr_hints;
		const char *arch;
		int bits;
	};
} HintNode;

// emit `'@addr'<fmt>` for a hint with numeric/safe args. the `'` prefix
// disables `;|@~$` parsing for the rest of the line.
static void hint_addr(RCore *core, ut64 addr, const char *fmt, ...) {
	va_list ap;
	va_start (ap, fmt);
	r_cons_printf (core->cons, "'@0x%"PFMT64x"'", addr);
	r_cons_printf_list (core->cons, fmt, ap);
	r_cons_print (core->cons, "\n");
	va_end (ap);
}

// emit `'@addr'cmd val` after collapsing whitespace in val. the `'` prefix
// disables `;|@~$` parsing for the rest of the line, so we only need to strip
// newlines/tabs. we avoid r_str_sanitize_r2 here because esil/opcode strings
// legitimately contain `|`, `&`, `$`, `<`, `>` which would otherwise be mangled.
static void hint_addr_str(RCore *core, ut64 addr, const char *cmd, const char *val) {
	char *s = strdup (val);
	r_str_sanitize_space (s);
	r_cons_printf (core->cons, "'@0x%"PFMT64x"'%s %s\n", addr, cmd, s);
	free (s);
}

static void print_hint_h_format(RCore *core, HintNode *node) {
	switch (node->type) {
	case HINT_NODE_ADDR: {
		const RAnalAddrHintRecord *record;
		R_VEC_FOREACH (node->addr_hints, record) {
			switch (record->type) {
			case R_ANAL_ADDR_HINT_TYPE_IMMBASE:
				r_cons_printf (core->cons, " immbase=%d", record->immbase);
				break;
			case R_ANAL_ADDR_HINT_TYPE_JUMP:
				r_cons_printf (core->cons, " jump=0x%08"PFMT64x, record->jump);
				break;
			case R_ANAL_ADDR_HINT_TYPE_FAIL:
				r_cons_printf (core->cons, " fail=0x%08"PFMT64x, record->fail);
				break;
			case R_ANAL_ADDR_HINT_TYPE_STACKFRAME:
				r_cons_printf (core->cons, " stackframe=0x%"PFMT64x, record->stackframe);
				break;
			case R_ANAL_ADDR_HINT_TYPE_PTR:
				r_cons_printf (core->cons, " ptr=0x%"PFMT64x, record->ptr);
				break;
			case R_ANAL_ADDR_HINT_TYPE_NWORD:
				r_cons_printf (core->cons, " nword=%d", record->nword);
				break;
			case R_ANAL_ADDR_HINT_TYPE_RET:
				r_cons_printf (core->cons, " ret=0x%08"PFMT64x, record->retval);
				break;
			case R_ANAL_ADDR_HINT_TYPE_NEW_BITS:
				r_cons_printf (core->cons, " newbits=%d", record->newbits);
				break;
			case R_ANAL_ADDR_HINT_TYPE_SIZE:
				r_cons_printf (core->cons, " size=%"PFMT64u, record->size);
				break;
			case R_ANAL_ADDR_HINT_TYPE_SYNTAX:
				r_cons_printf (core->cons, " syntax='%s'", record->syntax);
				break;
			case R_ANAL_ADDR_HINT_TYPE_OPTYPE: {
				const char *type = r_anal_optype_tostring (record->optype);
				if (type) {
					r_cons_printf (core->cons, " type='%s'", type);
				}
				break;
			}
			case R_ANAL_ADDR_HINT_TYPE_OPCODE:
				r_cons_printf (core->cons, " opcode='%s'", record->opcode);
				break;
			case R_ANAL_ADDR_HINT_TYPE_TYPE_OFFSET:
				r_cons_printf (core->cons, " offset='%s'", record->type_offset);
				break;
			case R_ANAL_ADDR_HINT_TYPE_ESIL:
				r_cons_printf (core->cons, " esil='%s'", record->esil);
				break;
			case R_ANAL_ADDR_HINT_TYPE_HIGH:
				r_cons_printf (core->cons, " high=true");
				break;
			case R_ANAL_ADDR_HINT_TYPE_VAL:
				r_cons_printf (core->cons, " val=0x%08"PFMT64x, record->val);
				break;
			case R_ANAL_ADDR_HINT_TYPE_ENUM:
				r_cons_printf (core->cons, " enum='%s'", record->enum_name);
				break;
			case R_ANAL_ADDR_HINT_TYPE_REGUSE:
				r_cons_printf (core->cons, " reguse='%s'", record->reguse);
				break;
			default:
				break;
			}
		}
		break;
	}
	case HINT_NODE_ARCH:
		if (node->arch) {
			r_cons_printf (core->cons, " arch='%s'", node->arch);
		} else {
			r_cons_print (core->cons, " arch=RESET");
		}
		break;
	case HINT_NODE_BITS:
		if (node->bits) {
			r_cons_printf (core->cons, " bits=%d", node->bits);
		} else {
			r_cons_print (core->cons, " bits=RESET");
		}
		break;
	}
}

// if mode == 'j', pj must be an existing PJ!
static void hint_node_print(RCore *core, HintNode *node, int mode, PJ *pj) {
	switch (mode) {
	case '*':
		switch (node->type) {
		case HINT_NODE_ADDR: {
			const RAnalAddrHintRecord *record;
			R_VEC_FOREACH (node->addr_hints, record) {
				switch (record->type) {
				case R_ANAL_ADDR_HINT_TYPE_IMMBASE:
					hint_addr (core, node->addr, "ahi %d", record->immbase);
					break;
				case R_ANAL_ADDR_HINT_TYPE_JUMP:
					hint_addr (core, node->addr, "ahc 0x%"PFMT64x, record->jump);
					break;
				case R_ANAL_ADDR_HINT_TYPE_FAIL:
					hint_addr (core, node->addr, "ahf 0x%"PFMT64x, record->fail);
					break;
				case R_ANAL_ADDR_HINT_TYPE_STACKFRAME:
					hint_addr (core, node->addr, "ahF 0x%"PFMT64x, record->stackframe);
					break;
				case R_ANAL_ADDR_HINT_TYPE_PTR:
					hint_addr (core, node->addr, "ahp 0x%"PFMT64x, record->ptr);
					break;
				case R_ANAL_ADDR_HINT_TYPE_NWORD:
					// no command for this
					break;
				case R_ANAL_ADDR_HINT_TYPE_RET:
					hint_addr (core, node->addr, "ahr 0x%"PFMT64x, record->retval);
					break;
				case R_ANAL_ADDR_HINT_TYPE_NEW_BITS:
					// no command for this
					break;
				case R_ANAL_ADDR_HINT_TYPE_SIZE:
					hint_addr (core, node->addr, "ahs 0x%"PFMT64x, record->size);
					break;
				case R_ANAL_ADDR_HINT_TYPE_SYNTAX:
					hint_addr_str (core, node->addr, "ahS", record->syntax);
					break;
				case R_ANAL_ADDR_HINT_TYPE_OPTYPE: {
					const char *type = r_anal_optype_tostring (record->optype);
					if (type) {
						hint_addr (core, node->addr, "aho %s", type);
					}
					break;
				}
				case R_ANAL_ADDR_HINT_TYPE_OPCODE:
					hint_addr_str (core, node->addr, "ahd", record->opcode);
					break;
				case R_ANAL_ADDR_HINT_TYPE_TYPE_OFFSET:
					hint_addr_str (core, node->addr, "aht", record->type_offset);
					break;
				case R_ANAL_ADDR_HINT_TYPE_ESIL:
					hint_addr_str (core, node->addr, "ahe", record->esil);
					break;
				case R_ANAL_ADDR_HINT_TYPE_HIGH:
					hint_addr (core, node->addr, "ahh");
					break;
				case R_ANAL_ADDR_HINT_TYPE_VAL:
					// no command for this
					break;
				case R_ANAL_ADDR_HINT_TYPE_ENUM:
					hint_addr_str (core, node->addr, "ahie", record->enum_name);
					break;
				case R_ANAL_ADDR_HINT_TYPE_REGUSE:
					hint_addr_str (core, node->addr, "ahR", record->reguse);
					break;
				default:
					break;
				}
			}
			break;
		}
		case HINT_NODE_ARCH:
			hint_addr_str (core, node->addr, "aha", r_str_get_fail (node->arch, "0"));
			break;
		case HINT_NODE_BITS:
			hint_addr (core, node->addr, "ahb %d", node->bits);
			break;
		}
		break;
	case 'j':
		switch (node->type) {
		case HINT_NODE_ADDR: {
			const RAnalAddrHintRecord *record;
			R_VEC_FOREACH (node->addr_hints, record) {
				switch (record->type) {
				case R_ANAL_ADDR_HINT_TYPE_IMMBASE:
					pj_ki (pj, "immbase", record->immbase);
					break;
				case R_ANAL_ADDR_HINT_TYPE_JUMP:
					pj_kn (pj, "jump", record->jump);
					break;
				case R_ANAL_ADDR_HINT_TYPE_FAIL:
					pj_kn (pj, "fail", record->fail);
					break;
				case R_ANAL_ADDR_HINT_TYPE_STACKFRAME:
					pj_kn (pj, "stackframe", record->stackframe);
					break;
				case R_ANAL_ADDR_HINT_TYPE_PTR:
					pj_kn (pj, "ptr", record->ptr);
					break;
				case R_ANAL_ADDR_HINT_TYPE_NWORD:
					pj_ki (pj, "nword", record->nword);
					break;
				case R_ANAL_ADDR_HINT_TYPE_RET:
					pj_kn (pj, "ret", record->retval);
					break;
				case R_ANAL_ADDR_HINT_TYPE_NEW_BITS:
					pj_ki (pj, "newbits", record->newbits);
					break;
				case R_ANAL_ADDR_HINT_TYPE_SIZE:
					pj_kn (pj, "size", record->size);
					break;
				case R_ANAL_ADDR_HINT_TYPE_SYNTAX:
					pj_ks (pj, "syntax", record->syntax);
					break;
				case R_ANAL_ADDR_HINT_TYPE_OPTYPE: {
					const char *type = r_anal_optype_tostring (record->optype);
					if (type) {
						pj_ks (pj, "type", type);
					}
					break;
				}
				case R_ANAL_ADDR_HINT_TYPE_OPCODE:
					pj_ks (pj, "opcode", record->opcode);
					break;
				case R_ANAL_ADDR_HINT_TYPE_TYPE_OFFSET:
					pj_ks (pj, "offset", record->type_offset);
					break;
				case R_ANAL_ADDR_HINT_TYPE_ESIL:
					pj_ks (pj, "esil", record->esil);
					break;
				case R_ANAL_ADDR_HINT_TYPE_HIGH:
					pj_kb (pj, "high", true);
					break;
				case R_ANAL_ADDR_HINT_TYPE_VAL:
					pj_kn (pj, "val", record->val);
					break;
				case R_ANAL_ADDR_HINT_TYPE_ENUM:
					pj_ks (pj, "enum", record->enum_name);
					break;
				case R_ANAL_ADDR_HINT_TYPE_REGUSE:
					pj_ks (pj, "reguse", record->reguse);
					break;
				default:
					break;
				}
			}
			break;
		}
		case HINT_NODE_ARCH:
			if (node->arch) {
				pj_ks (pj, "arch", node->arch);
			} else {
				pj_knull (pj, "arch");
			}
			break;
		case HINT_NODE_BITS:
			pj_ki (pj, "bits", node->bits);
			break;
		}
		break;
	default:
		print_hint_h_format (core, node);
		break;
	}
}

static void hint_node_free(RBNode *node, void *user) {
	free (container_of (node, HintNode, rb));
}

static int hint_node_cmp(const void *incoming, const RBNode *in_tree, void *user) {
	ut64 ia = *(ut64 *)incoming;
	ut64 ta = container_of (in_tree, const HintNode, rb)->addr;
	if (ia < ta) {
		return -1;
	}
	if (ia > ta) {
		return 1;
	}
	return 0;
}

static bool print_addr_hint_cb(ut64 addr, const RVecAnalAddrHintRecord *records, void *user) {
	HintNode *node = R_NEW0 (HintNode);
	node->addr = addr;
	node->type = HINT_NODE_ADDR;
	node->addr_hints = records;
	r_rbtree_insert (user, &addr, &node->rb, hint_node_cmp, NULL);
	return true;
}

static bool print_arch_hint_cb(ut64 addr, const char * R_NULLABLE arch, void *user) {
	HintNode *node = R_NEW0 (HintNode);
	node->addr = addr;
	node->type = HINT_NODE_ARCH;
	node->arch = arch;
	r_rbtree_insert (user, &addr, &node->rb, hint_node_cmp, NULL);
	return true;
}

static bool print_bits_hint_cb(ut64 addr, int bits, void *user) {
	HintNode *node = R_NEW0 (HintNode);
	node->addr = addr;
	node->type = HINT_NODE_BITS;
	node->bits = bits;
	r_rbtree_insert (user, &addr, &node->rb, hint_node_cmp, NULL);
	return true;
}

static void print_hint_tree(RCore *core, RBTree tree, int mode) {
#define END_ADDR if (mode == 'j') { pj_end (pj); } else if (mode != '*') { r_cons_newline (core->cons); }
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = pj_new ();
		pj_a (pj);
	}
	RBIter it;
	HintNode *node;
	ut64 last_addr = 0;
	bool in_addr = false;
	r_rbtree_foreach (tree, it, node, HintNode, rb) {
		if (!in_addr || last_addr != node->addr) {
			if (in_addr) {
				END_ADDR
			}
			in_addr = true;
			last_addr = node->addr;
			if (pj) {
				pj_o (pj);
				pj_kn (pj, "addr", node->addr);
			} else if (mode != '*') {
				r_cons_printf (core->cons, " 0x%08"PFMT64x" =>", node->addr);
			}
		}
		hint_node_print (core, node, mode, pj);
	}
	if (in_addr) {
		END_ADDR
	}
	if (pj) {
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
	}
#undef END_ADDR
}

R_API void r_core_anal_hint_list(RCore *core, int mode) {
	RAnal *a = core->anal;
	RBTree tree = NULL;
	// Collect all hints in the tree to sort them
	r_anal_arch_hints_foreach (a, print_arch_hint_cb, &tree);
	r_anal_bits_hints_foreach (a, print_bits_hint_cb, &tree);
	r_anal_addr_hints_foreach (a, print_addr_hint_cb, &tree);
	print_hint_tree (core, tree, mode);
	r_rbtree_free (tree, hint_node_free, NULL);
}

R_API void r_core_anal_hint_print(RCore *core, ut64 addr, int mode) {
	RBTree tree = NULL;
	RAnal *a = core->anal;
	ut64 hint_addr = UT64_MAX;
	const char *arch = r_anal_hint_arch_at (a, addr, &hint_addr);
	if (hint_addr != UT64_MAX) {
		print_arch_hint_cb (hint_addr, arch, &tree);
	}
	int bits = r_anal_hint_bits_at (a, addr, &hint_addr);
	if (hint_addr != UT64_MAX) {
		print_bits_hint_cb (hint_addr, bits, &tree);
	}
	const RVecAnalAddrHintRecord *addr_hints = r_anal_addr_hints_at (a, addr);
	if (addr_hints) {
		print_addr_hint_cb (addr, addr_hints, &tree);
	}
	print_hint_tree (core, tree, mode);
	r_rbtree_free (tree, hint_node_free, NULL);
}

static char *core_graph_block_body(RCore *core, RAnalBlock *bb, HtUP *decompiled) {
	if (!r_config_get_b (core->config, "graph.body")) {
		return strdup ("");
	}
	const char *cmd = r_config_get (core->config, "cmd.bbgraph");
	if (r_str_eq (cmd, "pdcb")) {
		RStrBuf *body = decompiled? ht_up_find (decompiled, bb->addr, NULL): NULL;
		return strdup (body? r_strbuf_get (body): "");
	}
	return r_core_cmd_str_at (core, bb->addr, R_STR_ISEMPTY (cmd)? "pdb": cmd);
}

static char *core_anal_graph_label(RCore *core, RAnalBlock *bb, int opts, HtUP *decompiled) {
	const bool is_html = core->cons->context->is_html;
	const bool is_json = opts & R_CORE_ANAL_JSON;
	char *cmdstr = NULL, *filestr = NULL, *str = NULL;
	int oline = 0;
	ut64 at;

	if (opts & R_CORE_ANAL_GRAPHLINES) {
		RStrBuf *sb = r_strbuf_new ("");
		const ut64 bb_end = bb->addr + bb->size;
		for (at = bb->addr; at < bb_end; at += 2) {
			const RBinAddrline *al = r_bin_addrline_get (core->bin, at);
			const char *al_file = al ? r_bin_addrline_str (core->bin, al->file) : NULL;
			if (al && al->line && al->line != oline && al_file && strcmp (al_file, "??")) {
				filestr = r_file_slurp_line (al_file, al->line, 0);
				if (filestr) {
					r_strbuf_append (sb, filestr);
					if (is_json) {
						r_strbuf_append (sb, "\\n");
					} else if (is_html) {
						r_strbuf_append (sb, "<br />");
					} else {
						r_strbuf_append (sb, "\\l");
					}
					free (filestr);
				}
				oline = al->line;
			}
		}
		cmdstr = r_strbuf_drain (sb);
	} else if (!(opts & R_CORE_ANAL_GRAPHDIFF) && R_STR_ISNOTEMPTY (r_config_get (core->config, "cmd.bbgraph"))) {
		cmdstr = core_graph_block_body (core, bb, decompiled);
	} else if (opts & R_CORE_ANAL_STAR) {
		str = r_core_cmd_strf (core, "'@0x%08"PFMT64x"'pdb %"PFMT64u, bb->addr, bb->size);
	} else if (opts & R_CORE_ANAL_GRAPHBODY) {
		const int graph_bb_maxsize = r_config_get_i (core->config, "graph.bb.maxsize");
		ut64 bbsize = bb->size;
		const bool truncated = graph_bb_maxsize > 0 && bbsize > (ut64)graph_bb_maxsize;
		if (truncated) {
			bbsize = graph_bb_maxsize;
		}
		const int scrColor = r_config_get_i (core->config, "scr.color");
		const bool scrUtf8 = r_config_get_b (core->config, "scr.utf8");
		r_config_set_i (core->config, "scr.color", COLOR_MODE_DISABLED);
		r_config_set_b (core->config, "scr.utf8", false);
		cmdstr = r_core_cmd_strf (core, "'@0x%08"PFMT64x"'pD %"PFMT64u, bb->addr, bbsize);
		if (truncated && cmdstr) {
			char *tmp = r_str_newf ("%s\n...", cmdstr);
			free (cmdstr);
			cmdstr = tmp;
		}
		r_config_set_i (core->config, "scr.color", scrColor);
		r_config_set_b (core->config, "scr.utf8", scrUtf8);
	}
	if (cmdstr) {
		str = r_str_escape_dot (cmdstr);
		free (cmdstr);
	}
	return str;
}

static char *palColorFor(RCons *cons, const char *k) {
	RColor rcolor = r_cons_pal_get (cons, k);
	return r_cons_rgb_tostring (rcolor.r, rcolor.g, rcolor.b);
}

static void core_anal_color_curr_node(RCore *core, RAnalBlock *bbi) {
	bool color_current = r_config_get_b (core->config, "graph.gv.current");
	bool current = r_anal_block_contains (bbi, core->addr);
	if (current && color_current) {
		char *pal_curr = palColorFor (core->cons, "graph.current");
		r_cons_printf (core->cons, "\t\"0x%08"PFMT64x"\" ", bbi->addr);
		r_cons_printf (core->cons, "\t[fillcolor=%s style=filled shape=box];\n", pal_curr);
		free (pal_curr);
	}
}

static int core_anal_graph_construct_edges(RCore *core, RAnalFunction *fcn, int opts, PJ *pj, Sdb *DB) {
	RAnalBlock *bbi;
	RAnalBlock **iter;
	const bool is_keva = opts & R_CORE_ANAL_KEYVALUE;
	const bool is_star = opts & R_CORE_ANAL_STAR;
	const bool is_json = opts & R_CORE_ANAL_JSON;
	const bool is_html = core->cons->context->is_html;
	RCons *cons = core->cons;
	char *pal_jump = palColorFor (cons, "graph.true");
	char *pal_fail = palColorFor (cons, "graph.false");
	char *pal_trfa = palColorFor (cons, "graph.trufae");
	int nodes = 0;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bbi = *iter;
		if (bbi->jump != UT64_MAX) {
			nodes++;
			if (is_keva) {
				char val[128];
				if (bbi->fail != UT64_MAX) {
					snprintf (val, sizeof (val), "0x%08"PFMT64x, bbi->jump);
				} else {
					snprintf (val, sizeof (val), "0x%08"PFMT64x ",0x%08"PFMT64x,
							bbi->jump, bbi->fail);
				}
				// bb.<addr>.to=<jump>,<fail>
				sdb_setf (DB, val, 0, "bb.0x%08"PFMT64x".to", bbi->addr);
			} else if (is_html) {
				r_cons_printf (core->cons, "<div class=\"connector _0x%08"PFMT64x" _0x%08"PFMT64x"\">\n"
						"  <img class=\"connector-end\" src=\"img/arrow.gif\" /></div>\n",
						bbi->addr, bbi->jump);
			} else if (!is_json && !is_keva) {
				if (is_star) {
					char *from = get_title (bbi->addr);
					char *to = get_title (bbi->jump);
					r_cons_printf (core->cons, "age %s %s\n", from, to);
					free (from);
					free (to);
				} else {
					const char* edge_color = bbi->fail != -1 ? pal_jump : pal_trfa;
					if (sdb_const_getf (core->sdb, NULL, "agraph.edge.0x%" PFMT64x "_0x%" PFMT64x ".highlight", bbi->addr, bbi->jump)) {
						edge_color = "cyan";
					}
					r_cons_printf (core->cons, "        \"0x%08"PFMT64x"\" -> \"0x%08"PFMT64x"\" "
							"[color=\"%s\"];\n", bbi->addr, bbi->jump, edge_color);
					core_anal_color_curr_node (core, bbi);
				}
			}
		}
		if (bbi->fail != UT64_MAX) {
			nodes++;
			if (is_html) {
				r_cons_printf (core->cons, "<div class=\"connector _0x%08"PFMT64x" _0x%08"PFMT64x"\">\n"
						"  <img class=\"connector-end\" src=\"img/arrow.gif\"/></div>\n",
						bbi->addr, bbi->fail);
			} else if (!is_keva && !is_json) {
				if (is_star) {
					char *from = get_title (bbi->addr);
					char *to = get_title (bbi->fail);
					r_cons_printf (core->cons, "age %s %s\n", from, to);
					free (from);
					free (to);
				} else {
					r_cons_printf (core->cons, "        \"0x%08"PFMT64x"\" -> \"0x%08"PFMT64x"\" "
									"[color=\"%s\"];\n", bbi->addr, bbi->fail, pal_fail);
					core_anal_color_curr_node (core, bbi);
				}
			}
		}
		if (bbi->switch_op) {
			RAnalCaseOp *caseop;
			RListIter *iter;

			if (bbi->fail != UT64_MAX) {
				if (is_html) {
					r_cons_printf (core->cons, "<div class=\"connector _0x%08"PFMT64x" _0x%08"PFMT64x"\">\n"
							"  <img class=\"connector-end\" src=\"img/arrow.gif\"/></div>\n",
							bbi->addr, bbi->fail);
				} else if (!is_keva && !is_json) {
					if (is_star) {
						char *from = get_title (bbi->addr);
						char *to = get_title (bbi->fail);
						r_cons_printf (core->cons, "age %s %s\n", from, to);
						free (from);
						free (to);
					} else {
						r_cons_printf (core->cons, "        \"0x%08"PFMT64x"\" -> \"0x%08"PFMT64x"\" "
								"[color=\"%s\"];\n", bbi->addr, bbi->fail, pal_fail);
						core_anal_color_curr_node (core, bbi);
					}
				}
			}
			r_list_foreach (bbi->switch_op->cases, iter, caseop) {
				nodes++;
				if (is_keva) {
					char key[128];
					sdb_num_setf (DB, caseop->jump, 0,
						"bb.0x%08"PFMT64x".switch.%"PFMT64d, bbi->addr, caseop->value);
					snprintf (key, sizeof (key),
							"bb.0x%08"PFMT64x".switch", bbi->addr);
							sdb_array_add_num (DB, key, caseop->value, 0);
				} else if (is_html) {
					r_cons_printf (core->cons, "<div class=\"connector _0x%08" PFMT64x " _0x%08" PFMT64x "\">\n"
							"  <img class=\"connector-end\" src=\"img/arrow.gif\"/></div>\n",
							bbi->addr, caseop->jump);
				} else if (!is_json) {
					if (is_star) {
						char *from = get_title (bbi->addr);
						char *to = get_title (caseop->jump);
						r_cons_printf (core->cons, "age %s %s\n", from ,to);
						free (from);
						free (to);
					} else {
						r_cons_printf (core->cons, "        \"0x%08" PFMT64x "\" -> \"0x%08" PFMT64x "\" "
								"[color=\"%s\"];\n",
								bbi->addr, caseop->jump, pal_trfa);
						core_anal_color_curr_node (core, bbi);
					}
				}
			}
		}
	}
	free (pal_jump);
	free (pal_fail);
	free (pal_trfa);
	return nodes;
}

static int core_anal_graph_construct_nodes(RCore *core, RAnalFunction *fcn, int opts, PJ *pj, Sdb *DB) {
	RAnalBlock *bbi;
	int is_keva = opts & R_CORE_ANAL_KEYVALUE;
	int is_star = opts & R_CORE_ANAL_STAR;
	int is_json = opts & R_CORE_ANAL_JSON;
	int is_html = core->cons->context->is_html;
	int left = 300;
	int top = 0;

	RCons *cons = core->cons;
	int is_json_format_disasm = opts & R_CORE_ANAL_JSON_FORMAT_DISASM;
	char *pal_curr = palColorFor (cons, "graph.current");
	char *pal_traced = palColorFor (cons, "graph.traced");
	char *pal_box4 = palColorFor (cons, "graph.box4");
	// node labels run commands that can change graph.font
	char *font = strdup (r_config_get (core->config, "graph.font"));
	bool color_current = r_config_get_i (core->config, "graph.gv.current");
	char *str;
	int nodes = 0;
	const bool custom = !(opts & (R_CORE_ANAL_GRAPHDIFF | R_CORE_ANAL_GRAPHLINES))
		&& !is_keva && R_STR_ISNOTEMPTY (r_config_get (core->config, "cmd.bbgraph"));
	HtUP *decompiled = custom && r_config_get_b (core->config, "graph.body")
		&& r_str_eq (r_config_get (core->config, "cmd.bbgraph"), "pdcb")? r_core_pdc_blocks (core, fcn): NULL;
	// cmd.bbgraph can delete blocks or the function itself
	const ut64 fcn_addr = fcn->addr;
	char *fcn_name = strdup (fcn->name);
	size_t i;
	RFreeze *blocks = r_anal_function_freeze_blocks (fcn);
	r_freeze_foreach (blocks, i, bbi) {
		if (r_anal_get_function_at (core->anal, fcn_addr) != fcn) {
			break;
		}
		if (is_keva) {
			sdb_array_push_num (DB, "bbs", bbi->addr, 0);
			sdb_num_setf (DB, bbi->size, 0, "bb.0x%08"PFMT64x".size", bbi->addr); // bb.<addr>.size=<num>
		} else if (is_json) {
			RDebugTracepointItem *t = r_debug_trace_get (core->dbg, bbi->addr);
			pj_o (pj);
			pj_kn (pj, "addr", bbi->addr);
			pj_kn (pj, "size", bbi->size);
			if (opts & R_CORE_ANAL_GRAPHDIFF) {
				const RAnalDiff *diff = bbi->diff;
				if (diff && diff->addr != UT64_MAX) {
					pj_ks (pj, "diff", diff->dist == 1? "equal": "changed");
					pj_kn (pj, "diff_addr", diff->addr);
				} else {
					pj_ks (pj, "diff", "unmatched");
				}
			}
			if (custom) {
				char *body = core_graph_block_body (core, bbi, decompiled);
				pj_ks (pj, "body", r_str_get (body));
				free (body);
			}
			if (bbi->jump != UT64_MAX) {
				pj_kn (pj, "jump", bbi->jump);
			}
			if (bbi->fail != -1) {
				pj_kn (pj, "fail", bbi->fail);
			}
			if (bbi->switch_op) {
				RAnalSwitchOp *op = bbi->switch_op;
				pj_k (pj, "switchop");
				pj_o (pj);
				pj_kn (pj, "addr", op->addr);
				pj_kn (pj, "defval", op->def_val);
				pj_kn (pj, "maxval", op->max_val);
				pj_kn (pj, "minval", op->min_val);
				if (op->daddr && op->daddr != UT64_MAX) {
					pj_kn (pj, "daddr", op->daddr);
				}
				if (op->baddr) {
					pj_kn (pj, "baddr", op->baddr);
				}
				if (op->dsize > 0) {
					pj_ki (pj, "dsize", op->dsize);
				}
				if (op->amount > 0) {
					pj_ki (pj, "amount", op->amount);
				}
				pj_k (pj, "cases");
				pj_a (pj);
				RAnalCaseOp *case_op;
				RListIter *case_iter;
				r_list_foreach (op->cases, case_iter, case_op) {
					pj_o (pj);
					pj_kn (pj, "addr", case_op->addr);
					pj_kn (pj, "value", case_op->value);
					pj_kn (pj, "jump", case_op->jump);
					pj_end (pj);
				}
				pj_end (pj);
				pj_end (pj);
			}
			if (t) {
				pj_k (pj, "trace");
				pj_o (pj);
				pj_ki (pj, "count", t->count);
				pj_ki (pj, "times", t->times);
				pj_end (pj);
			}
			if (bbi->color.r || bbi->color.g || bbi->color.b) {
				char *s = r_cons_rgb_tostring (bbi->color.r, bbi->color.g, bbi->color.b);
				pj_ks (pj, "color", s);
				free (s);
			}
			pj_k (pj, "ops");
			pj_a (pj);
			ut8 *buf = malloc (bbi->size);
			if (buf) {
				r_io_read_at (core->io, bbi->addr, buf, bbi->size);
				if (is_json_format_disasm) {
					r_core_print_disasm (core, bbi->addr, buf, bbi->size, bbi->size, 0, NULL, true, true, pj, NULL);
				} else {
					r_core_print_disasm_json_ipi (core, bbi->addr, buf, bbi->size, 0, pj, NULL, opts & R_CORE_ANAL_JSON_DETAIL);
				}
				free (buf);
			} else {
				R_LOG_ERROR ("cannot allocate %"PFMT64u" byte(s)", bbi->size);
			}
			pj_end (pj);
			pj_end (pj);
			continue;
		}
		if ((str = core_anal_graph_label (core, bbi, opts, decompiled))) {
			if (opts & R_CORE_ANAL_GRAPHDIFF) {
				const bool ismatch = (bbi->diff && bbi->diff->type == R_ANAL_DIFF_TYPE_MATCH);
				const bool isunmatch = (bbi->diff && bbi->diff->type == R_ANAL_DIFF_TYPE_UNMATCH);
				const char *difftype = bbi->diff? ismatch? "lightgray": isunmatch? "yellow": "red": "";
				const char *diffname = bbi->diff? ismatch? "match": isunmatch? "unmatch": "new": "unknown";
				if (is_keva) {
					sdb_set (DB, "diff", diffname, 0);
					sdb_set (DB, "label", str, 0);
				} else if (!is_json) {
					nodes++;
					RConfigHold *hc = r_config_hold_new (core->config);
					r_config_hold (hc, "scr.color", "scr.utf8", "asm.addr", "asm.lines",
							"asm.cmt.right", "asm.lines.fcn", "asm.bytes", NULL);
					RDiff *d = r_diff_new ();
					r_config_set_i (core->config, "scr.utf8", 0);
					r_config_set_i (core->config, "asm.addr", 0);
					r_config_set_i (core->config, "asm.lines", 0);
					r_config_set_i (core->config, "asm.cmt.right", 0);
					r_config_set_i (core->config, "asm.lines.fcn", 0);
					r_config_set_i (core->config, "asm.bytes", 0);
					if (!is_star) {
						r_config_set_i (core->config, "scr.color", 0);	// disable color for dot
					}

					if (bbi->diff && bbi->diff->type != R_ANAL_DIFF_TYPE_MATCH && core->c2) {
						RCore *c = core->c2;
						RConfig *oc = c->config;
						char *str = r_core_cmd_strf (core, "pdb @ 0x%08"PFMT64x, bbi->addr);
						c->config = core->config;
						// XXX. the bbi->addr doesnt needs to be in the same address in core2
						char *str2 = r_core_cmd_strf (c, "pdb @ 0x%08"PFMT64x, bbi->diff->addr);
						char *diffstr = r_diff_buffers_tostring (d,
								(const ut8*)str, strlen (str),
								(const ut8*)str2, strlen (str2));

						if (diffstr) {
							char *nl = strchr (diffstr, '\n');
							if (nl) {
								nl = strchr (nl + 1, '\n');
								if (nl) {
									nl = strchr (nl + 1, '\n');
									if (nl) {
										r_str_cpy (diffstr, nl + 1);
									}
								}
							}
						}

						if (is_star) {
							char *title = get_title (bbi->addr);
							char *body_b64 = r_base64_encode_dyn ((const ut8*)diffstr, -1);
							if (!title  || !body_b64) {
								free (body_b64);
								free (title);
								r_diff_free (d);
								nodes = false;
								goto beach;
							}
							body_b64 = r_str_prepend (body_b64, "base64:");
							r_cons_printf (core->cons, "agn %s %s %s\n", title, body_b64, difftype);
							free (body_b64);
							free (title);
						} else {
							diffstr = r_str_replace (diffstr, "\n", "\\l", 1);
							diffstr = r_str_replace (diffstr, "\"", "'", 1);
							r_cons_printf (core->cons, " \"0x%08"PFMT64x"\" [fillcolor=\"%s\","
							"color=\"black\", fontname=\"%s\","
							" label=\"%s\", URL=\"%s/0x%08"PFMT64x"\"]\n",
							bbi->addr, difftype, font, diffstr, fcn_name,
							bbi->addr);
						}
						free (diffstr);
						c->config = oc;
					} else {
						if (is_star) {
							char *title = get_title (bbi->addr);
							char *body_b64 = r_base64_encode_dyn ((const ut8*)str, -1);
							if (!title  || !body_b64) {
								free (body_b64);
								free (title);
								r_diff_free (d);
								nodes = false;
								goto beach;
							}
							body_b64 = r_str_prepend (body_b64, "base64:");
							r_cons_printf (core->cons, "agn %s %s %s\n", title, body_b64, difftype);
							free (body_b64);
							free (title);
						} else {
							r_cons_printf (core->cons, " \"0x%08"PFMT64x"\" [fillcolor=\"%s\","
									"color=\"black\", fontname=\"%s\","
									" label=\"%s\", URL=\"%s/0x%08"PFMT64x"\"]\n",
									bbi->addr, difftype, font, str, fcn_name, bbi->addr);
						}
					}
					r_diff_free (d);
					r_config_set_i (core->config, "scr.color", 1);
					r_config_hold_free (hc);
				}
			} else {
				if (is_html) {
					nodes++;
					r_cons_printf (core->cons, "<p class=\"block draggable\" style=\""
							"top: %dpx; left: %dpx; width: 400px;\" id=\""
							"_0x%08"PFMT64x"\">\n%s</p>\n",
							top, left, bbi->addr, str);
					left = left? 0: 600;
					if (!left) {
						top += 250;
					}
				} else if (!is_json && !is_keva) {
					bool current = r_anal_block_contains (bbi, core->addr);
					const char *label_color = bbi->traced
							? pal_traced
							: (current && color_current)
							? pal_curr
							: pal_box4;
					char *fill_color;
					if ((current && color_current) || label_color == pal_traced) {
						fill_color = r_str_newf ("fillcolor=\"%s\", ", pal_traced);
					} else {
						fill_color = r_str_newf ("fontcolor=\"%s\", ", label_color);
					}
					nodes++;
					if (is_star) {
						char *title = get_title (bbi->addr);
						char *body_b64 = r_base64_encode_dyn ((const ut8*)str, -1);
						int color = (bbi && bbi->diff) ? bbi->diff->type : 0;
						if (!title || !body_b64) {
								free (body_b64);
								free (title);
								nodes = false;
								goto beach;
						}
						body_b64 = r_str_prepend (body_b64, "base64:");
						r_cons_printf (core->cons, "agn %s %s %d\n", title, body_b64, color);
						free (body_b64);
						free (title);
					} else {
						if (R_STR_ISEMPTY (str)) {
							r_cons_printf (core->cons, "\t\"0x%08"PFMT64x"\" ["
								"URL=\"%s/0x%08"PFMT64x"\", "
								"%sfontname=\"%s\"]\n",
								bbi->addr, fcn_name, bbi->addr,
								fill_color, font);
						} else {
							r_cons_printf (core->cons, "\t\"0x%08"PFMT64x"\" ["
								"URL=\"%s/0x%08"PFMT64x"\", "
								"%sfontname=\"%s\", "
								"label=\"%s\"]\n",
								bbi->addr, fcn_name, bbi->addr,
								fill_color, font, str);
						}
					}
					free (fill_color);
				}
			}
			free (str);
		}
	}
beach:
	r_freeze_release (blocks);
	free (fcn_name);
	free (font);
	ht_up_free (decompiled);
	return nodes;
}

typedef struct {
	int opts;
	bool is_json;
	bool is_html;
	bool is_star;
	bool is_keva;
	char *pal_jump;
	char *pal_fail;
	char *pal_trfa;
	char *pal_curr;
	char *pal_traced;
	char *pal_box4;
} GraphOptions;

static int core_anal_graph_nodes(RCore *core, RAnalFunction *fcn, GraphOptions *go, PJ *pj) {
	int nodes = 0;
	Sdb *DB = NULL;
	if (!fcn) {
		nodes = -1;
		goto fin;
	}

	if (go->is_keva) {
		char ns[64];
		DB = sdb_ns (core->anal->sdb, "graph", 1);
		snprintf (ns, sizeof (ns), "fcn.0x%08"PFMT64x, fcn->addr);
		DB = sdb_ns (DB, ns, 1);
	}

	if (go->is_keva) {
		char *ename = sdb_encode ((const ut8*)fcn->name, -1);
		sdb_set (DB, "name", fcn->name, 0);
		sdb_set (DB, "ename", ename, 0);
		free (ename);
		sdb_num_set (DB, "size", r_anal_function_linear_size (fcn), 0);
		if (fcn->maxstack > 0) {
			sdb_num_set (DB, "stack", fcn->maxstack, 0);
		}
		sdb_set (DB, "pos", "0,0", 0); // needs to run layout
		sdb_set (DB, "type", r_anal_functiontype_tostring (fcn->type), 0);
	} else if (go->is_json) {
		// TODO: show vars, refs and xrefs
		char *fcn_name_escaped = r_str_escape_json (fcn->name, -1);
		pj_o (pj);
		pj_ks (pj, "name", r_str_getf (fcn_name_escaped));
		free (fcn_name_escaped);
		pj_kn (pj, "addr", fcn->addr);
		pj_ki (pj, "ninstr", fcn->ninstr);
		pj_ki (pj, "nargs", r_anal_var_count_args (fcn));
		pj_ki (pj, "nlocals", r_anal_var_count_locals (fcn));
		pj_kn (pj, "size", r_anal_function_linear_size (fcn));
		pj_ki (pj, "stack", fcn->maxstack);
		pj_ks (pj, "type", r_anal_functiontype_tostring (fcn->type));
		pj_k (pj, "blocks");
		pj_a (pj);
	}
	const ut64 fcn_addr = fcn->addr;
	nodes += core_anal_graph_construct_nodes (core, fcn, go->opts, pj, DB);
	if (r_anal_get_function_at (core->anal, fcn_addr) == fcn) {
		nodes += core_anal_graph_construct_edges (core, fcn, go->opts, pj, DB);
	}
	if (go->is_json) {
		pj_end (pj);
		pj_end (pj);
	}
fin:
	return nodes;
}

/* seek basic block that contains address addr or just addr if there's no such
 * basic block */
R_API bool r_core_anal_bb_seek(RCore *core, ut64 addr) {
	ut64 bbaddr = r_anal_get_bbaddr (core->anal, addr);
	if (bbaddr != UT64_MAX) {
		r_core_seek (core, bbaddr, false);
		return true;
	}
	return false;
}

// XXX wtf is this function seems to be broken
R_API int r_core_anal_esil_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {
	while (1) {
		// TODO: Implement the proper logic for doing esil analysis
		RAnalOp *op = r_core_anal_op (core, at, R_ARCH_OP_MASK_ESIL);
		if (!op) {
			break;
		}
		const char *esil = R_STRBUF_SAFEGET (&op->esil);
		eprintf ("0x%08"PFMT64x" %d %s\n", at, op->size, esil);
		// at += op->size;
		// esilIsRet()
		// esilIsCall()
		// esilIsJmp()
		r_anal_op_free (op);
		break;
	}
	return 0;
}

static bool is_skippable_addr(RCore *core, ut64 addr) {
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, addr, 0);
	if (!fcn) {
		return false;
	}
	if (fcn->addr == addr) {
		return true;
	}
	const RVecFlagItemPtr *flags = r_flag_get_vec (core->flags, addr);
	RFlagItem **iter;
	RFlagItem *flag;
	r_flag_item_vec_foreach (flags, iter, flag) {
		if (flag->space && !strcmp (flag->space->name, R_FLAGS_FS_SYMBOLS)) {
			return false;
		}
	}
	return true;
}

static RAnalFunction *anal_fcn_find_existing(RAnal *anal, ut64 at, ut64 from, int reftype) {
	RAnalFunction *fcn = NULL;
	RList *fcns = r_anal_get_functions_in (anal, at);
	if (fcns) {
		const int rt = R_ANAL_REF_TYPE_MASK (reftype);
		RAnalFunction *first = NULL;
		RAnalFunction *containing_from = NULL;
		RAnalFunction *iter_fcn;
		RListIter *iter;
		r_list_foreach (fcns, iter, iter_fcn) {
			if (!first) {
				first = iter_fcn;
			}
			if (iter_fcn->addr == at) {
				fcn = iter_fcn;
				break;
			}
			if (rt == R_ANAL_REF_TYPE_CALL && from != UT64_MAX
				&& r_anal_function_contains (iter_fcn, from) && !containing_from) {
				containing_from = iter_fcn;
			}
		}
		if (!fcn) {
			fcn = containing_from ? containing_from : first;
		}
		r_list_free (fcns);
	}
	return fcn;
}

// XXX: This function takes sometimes forever
/* analyze a RAnalFunction at the address 'at'.
 * If the function has been already analyzed, it adds a
 * reference to that fcn */
R_API bool r_core_anal_fcn(RCore *core, ut64 at, ut64 from, int reftype, int depth) {
	if (depth < 0) {
		R_LOG_DEBUG ("Early deepness at 0x%08"PFMT64x, at);
		return false;
	}
	if (from == UT64_MAX && is_skippable_addr (core, at)) {
		R_LOG_DEBUG ("Message: Invalid address for function 0x%08"PFMT64x, at);
		return false;
	}

	const bool use_esil = r_config_get_b (core->config, "anal.esil");

	r_core_seek_arch_bits (core, at);
	// signatures are read during analysis; the type databases load once here
	r_anal_types_prepare (core->anal);
	if (!core->anal->arch->session) {
		R_LOG_DEBUG ("Cannot analyze 0x%08"PFMT64x" without an architecture session", at);
		return false;
	}

	if (core->io->va && !r_io_is_valid_offset (core->io, at, !core->anal->opt.noncode)) {
		if (from == UT64_MAX) {
			warn_nonexec_map (core, at);
		}
		return false;
	}
	if (use_esil) {
		return r_core_anal_esil_fcn (core, at, from, reftype, depth);
	}

	if ((from != UT64_MAX && !at) || at == UT64_MAX) {
		R_LOG_DEBUG ("Unknown address from memref call 0x%08"PFMT64x, from);
		return false;
	}
	if (r_cons_is_breaked (core->cons)) {
		return false;
	}
	RAnalFunction *fcn = anal_fcn_find_existing (core->anal, at, from, reftype);
	if (fcn) {
		if (fcn->addr == at) {
			// if the function was already analyzed as a "loc.",
			// convert it to function and rename it to "fcn.",
			// because we found a call to this address
			const int rt = R_ANAL_REF_TYPE_MASK (reftype);
			if (rt == R_ANAL_REF_TYPE_CALL && fcn->type == R_ANAL_FCN_TYPE_LOC) {
				function_rename (fcn);
			}
			return 0;  // already analyzed function
		}
		if (r_anal_function_contains (fcn, from)) { // inner function
			if (r_anal_xrefs_has_xrefs_at (core->anal, from)) {
				return true;
			}
			// we should analyze and add code ref otherwise aaa != aac
			if (from != UT64_MAX) {
				RAnalRefType ref_type = reftype == UT64_MAX ? R_ANAL_REF_TYPE_CODE : reftype;
				r_anal_xrefs_set (core->anal, from, at, ref_type | R_ANAL_REF_TYPE_EXEC);
			}
			return true;
		}
	}
	if (fcn) {
		(void)r_ref (fcn);
	}
	const bool analyzed = __core_anal_fcn (core, at, from, reftype, depth - 1);
	if (analyzed && fcn && r_anal_function_is_registered (fcn) && at > fcn->addr) {
		r_anal_function_resize (fcn, at - fcn->addr);
	}
	r_unref (fcn);
	return analyzed;
}

/* if addr is 0, remove all functions
 * otherwise remove the function addr falls into */
R_API int r_core_anal_fcn_clean(RCore *core, ut64 addr) {
	if (!addr) {
		r_list_purge (core->anal->fcns);
		return true;
	}
	RFreeze *fcns = r_anal_freeze_functions (core->anal);
	if (!fcns) {
		return false;
	}
	RAnalFunction *fcn;
	size_t i;
	r_freeze_foreach (fcns, i, fcn) {
		if (r_anal_function_is_registered (fcn) && r_anal_function_contains (fcn, addr)) {
			r_anal_function_delete (core->anal, fcn);
		}
	}
	r_freeze_release (fcns);
	return true;
}

R_API int r_core_print_bb_custom(RCore *core, RAnalFunction *fcn) {
	RAnalBlock *bb;
	RAnalBlock **iter;
	if (!fcn) {
		return false;
	}
	const ut64 fcn_addr = fcn->addr;

	RConfigHold *hc = r_config_hold_new (core->config);
	r_config_hold (hc, "scr.color", "scr.utf8", "asm.marks", "asm.addr", "asm.lines",
	  "asm.cmt.right", "asm.cmt.col", "asm.lines.fcn", "asm.bytes", NULL);
	/*r_config_set_i (core->config, "scr.color", 0);*/
	r_config_set_i (core->config, "scr.utf8", 0);
	r_config_set_i (core->config, "asm.marks", 0);
	r_config_set_i (core->config, "asm.addr", 0);
	r_config_set_i (core->config, "asm.lines", 0);
	r_config_set_i (core->config, "asm.cmt.right", 0);
	r_config_set_i (core->config, "asm.cmt.col", 0);
	r_config_set_i (core->config, "asm.lines.fcn", 0);
	r_config_set_i (core->config, "asm.bytes", 0);

	HtUP *decompiled = r_config_get_b (core->config, "graph.body")
		&& r_str_eq (r_config_get (core->config, "cmd.bbgraph"), "pdcb")? r_core_pdc_blocks (core, fcn): NULL;
	// cmd.bbgraph can delete blocks or the function itself
	size_t i;
	RFreeze *blocks = r_anal_function_freeze_blocks (fcn);
	r_freeze_foreach (blocks, i, bb) {
		if (bb->addr == UT64_MAX) {
			continue;
		}
		char *title = get_title (bb->addr);
		char *body = core_graph_block_body (core, bb, decompiled);
		char *body_b64 = body? r_base64_encode_dyn ((const ut8 *)body, -1): NULL;
		if (!title || !body || !body_b64 || r_anal_get_function_at (core->anal, fcn_addr) != fcn) {
			free (body_b64);
			free (body);
			free (title);
			r_freeze_release (blocks);
			r_config_hold_restore (hc);
			r_config_hold_free (hc);
			ht_up_free (decompiled);
			return false;
		}
		body_b64 = r_str_prepend (body_b64, "base64:");
		r_cons_printf (core->cons, "agn %s %s\n", title, body_b64);
		free (body);
		free (body_b64);
		free (title);
	}
	r_freeze_release (blocks);

	r_config_hold_restore (hc);
	r_config_hold_free (hc);
	ht_up_free (decompiled);

	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->addr == UT64_MAX) {
			continue;
		}
		char *u = get_title (bb->addr), *v = NULL;
		if (bb->jump != UT64_MAX) {
			v = get_title (bb->jump);
			r_cons_printf (core->cons, "age %s %s\n", u, v);
			free (v);
		}
		if (bb->fail != UT64_MAX) {
			v = get_title (bb->fail);
			r_cons_printf (core->cons, "age %s %s\n", u, v);
			free (v);
		}
		if (bb->switch_op) {
			RListIter *it;
			RAnalCaseOp *cop;
			r_list_foreach (bb->switch_op->cases, it, cop) {
				v = get_title (cop->jump);
				r_cons_printf (core->cons, "age %s %s\n", u, v);
				free (v);
			}
		}
		free (u);
	}
	return true;
}

static void anal_graph_refs(RCore *core, ut64 addr, bool datarefs) {
	RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, addr, -1);
	if (!fcn) {
		R_LOG_ERROR ("Not in a function. Use 'df' to define it");
		return;
	}
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (!refs) {
		return;
	}
	char *me = r_str_arg_escape (fcn->name);
	if (!me) {
		RVecAnalRef_free (refs);
		return;
	}
	bool found = !datarefs;
	if (found) {
		r_cons_printf (core->cons, "'agn %s\n", me);
	}
	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		if (ref->addr == UT64_MAX) {
			continue;
		}
		if (datarefs) {
			RBinObject *obj = r_bin_cur_object (core->bin);
			RBinSection *binsec = r_bin_get_section_at (obj, ref->addr, true);
			if (!binsec || !binsec->is_data) {
				continue;
			}
		}
		if (!found) {
			r_cons_printf (core->cons, "'agn %s\n", me);
			found = true;
		}
		RFlagItem *item = r_flag_get_in (core->flags, ref->addr);
		r_strf_buffer (32);
		char *dst = r_str_arg_escape (item? item->name: r_strf ("0x%08"PFMT64x, ref->addr));
		if (dst) {
			r_cons_printf (core->cons, "'agn %s\n'age %s %s\n", dst, me, dst);
			free (dst);
		}
	}
	free (me);
	RVecAnalRef_free (refs);
}

R_API void r_core_anal_datarefs(RCore *core, ut64 addr) {
	anal_graph_refs (core, addr, true);
}

R_API void r_core_anal_coderefs(RCore *core, ut64 addr) {
	anal_graph_refs (core, addr, false);
}

static void add_single_addr_xrefs(RCore *core, ut64 addr, RGraph *graph) {
	R_RETURN_IF_FAIL (graph);
	if (addr == UT64_MAX) {
		return;
	}
	RFlagItem *f = r_flag_get_at (core->flags, addr, false);
	char *me = (f && f->addr == addr)
		? strdup (f->name)
		: r_str_newf ("0x%" PFMT64x, addr);

	RGraphNode *curr_node = r_graph_add_node_info (graph, me, NULL, addr);
	R_FREE (me);
	if (!curr_node) {
		return;
	}

	RVecAnalRef *list = r_anal_xrefs_get (core->anal, addr);
	if (!list) {
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (list, ref) {
		if (ref->addr == UT64_MAX) {
			continue;
		}
		RFlagItem *item = r_flag_get_in (core->flags, ref->addr);
		char *src = item? strdup (item->name): r_str_newf ("0x%08" PFMT64x, ref->addr);
		RGraphNode *reference_from = r_graph_add_node_info (graph, src, NULL, ref->addr);
		free (src);
		r_graph_add_edge (graph, reference_from, curr_node);
	}
	RVecAnalRef_free (list);
}

R_API RGraph *r_core_anal_importxrefs(RCore *core) {
	RBinInfo *info = r_bin_get_info (core->bin);
	RBinObject *obj = r_bin_cur_object (core->bin);
	bool lit = info? info->has_lit: false;
	bool va = core->io->va || r_config_get_b (core->config, "cfg.debug");

	if (!obj) {
		return NULL;
	}
	RGraph *graph = r_graph_new ();
	if (!graph) {
		return NULL;
	}
	RVecRBinImport *imports = r_bin_get_imports_vec (core->bin);
	if (imports) {
		RBinImport *imp;
		R_VEC_FOREACH (imports, imp) {
			const char *imp_name = r_bin_name_tostring (imp->name);
			ut64 addr = lit ? r_core_bin_impaddr (core->bin, va, imp_name): 0;
			if (addr) {
				add_single_addr_xrefs (core, addr, graph);
			} else {
				r_graph_add_node_info (graph, imp_name, NULL, 0);
			}
		}
	}
	return graph;
}

R_API RGraph *r_core_anal_codexrefs(RCore *core, ut64 addr) {
	RGraph *graph = r_graph_new ();
	if (!graph) {
		return NULL;
	}
	add_single_addr_xrefs (core, addr, graph);
	return graph;
}

static int RAnalRef_cmp(const RAnalRef* ref1, const RAnalRef* ref2) {
	return ref1->addr != ref2->addr;
}

R_API void r_core_anal_callgraph(RCore *core, ut64 addr, int fmt) {
	const char *font = r_config_get (core->config, "graph.font");
	int is_html = core->cons->context->is_html;
	bool refgraph = r_config_get_i (core->config, "graph.refs");
	RListIter *iter, *iter2;
	int usenames = r_config_get_i (core->config, "graph.json.usenames");
	RAnalFunction *fcni;
	RAnalRef *fcnr;
	PJ *pj = NULL;

	ut64 from = r_config_get_i (core->config, "graph.from");
	ut64 to = r_config_get_i (core->config, "graph.to");

	switch (fmt) {
	case R_GRAPH_FORMAT_JSON:
		pj = pj_new ();
		pj_a (pj);
		break;
	case R_GRAPH_FORMAT_GML:
	case R_GRAPH_FORMAT_GMLFCN:
		r_cons_printf (core->cons, "graph\n[\n"
				"hierarchic  1\n"
				"label  \"\"\n"
				"directed  1\n");
		break;
	case R_GRAPH_FORMAT_DOT:
		if (!is_html) {
			const char *gv_edge = r_config_get (core->config, "graph.gv.edge");
			char *gv_node = strdup (r_config_get (core->config, "graph.gv.node"));
			const char *gv_grph = r_config_get (core->config, "graph.gv.graph");
			const char *gv_spline = r_config_get (core->config, "graph.gv.spline");
			if (R_STR_ISEMPTY (gv_edge)) {
				gv_edge = "arrowhead=\"normal\" style=bold weight=2";
			}
			if (R_STR_ISEMPTY (gv_node)) {
				const char *font = r_config_get (core->config, "graph.font");
				free (gv_node);
				gv_node = r_str_newf ("penwidth=4 fillcolor=white style=filled fontname=\"%s Bold\" fontsize=14 shape=box", font);
			}
			if (R_STR_ISEMPTY (gv_grph)) {
				gv_grph = "bgcolor=azure";
			}
			if (R_STR_ISEMPTY (gv_spline)) {
				// ortho for bbgraph and curved for callgraph
				gv_spline = "splines=\"curved\"";
			}
			r_cons_printf (core->cons, "digraph code {\n"
					"rankdir=LR;\n"
					"outputorder=edgesfirst;\n"
					"graph [%s fontname=\"%s\" %s];\n"
					"node [%s];\n"
					"edge [%s];\n", gv_grph, font, gv_spline,
					gv_node, gv_edge);
			free (gv_node);
		}
		break;
	}
	ut64 base = UT64_MAX;
	int iteration = 0;
repeat:
	r_list_foreach (core->anal->fcns, iter, fcni) {
		if (base == UT64_MAX) {
			base = fcni->addr;
		}
		if (from != UT64_MAX && fcni->addr < from) {
			continue;
		}
		if (to != UT64_MAX && fcni->addr > to) {
			continue;
		}
		if (addr != UT64_MAX && addr != fcni->addr) {
			continue;
		}
		RList *calls = r_list_new ();
		RVecAnalRef *refs = r_anal_function_get_refs (fcni);
		if (refs) {
			// TODO: maybe fcni->calls instead ?
			R_VEC_FOREACH (refs, fcnr) {
				int rt = R_ANAL_REF_TYPE_MASK (fcnr->type);
				// TODO: tail calll jumps are also calls
				// XXX: reduce complexity, this is O(n^3) because find is another loop, and we are already 2 loops deep
				//	maybe replace calls with a vec, and remove duplicates one time at the end?
				if (rt == R_ANAL_REF_TYPE_CALL && r_list_find (calls, fcnr, (RListComparator)RAnalRef_cmp) == NULL) {
					r_list_append (calls, fcnr);
				}
			}
		}
		if (r_list_empty (calls)) {
			RVecAnalRef_free (refs);
			r_list_free (calls);
			continue;
		}
		switch (fmt) {
		case R_GRAPH_FORMAT_NO:
			r_cons_printf (core->cons, "0x%08"PFMT64x"\n", fcni->addr);
			break;
		case R_GRAPH_FORMAT_GML:
		case R_GRAPH_FORMAT_GMLFCN: {
			RFlagItem *flag = r_flag_get_at (core->flags, fcni->addr, false);
			if (iteration == 0) {
				char *msg = flag? strdup (flag->name): r_str_newf ("0x%08"PFMT64x, fcni->addr);
				r_cons_printf (core->cons, "  node [\n"
						"  id  %"PFMT64d"\n"
						"    label  \"%s\"\n"
						"  ]\n", fcni->addr - base, msg);
				free (msg);
			}
			break;
		}
		case R_GRAPH_FORMAT_JSON:
			pj_o (pj);
			if (usenames) {
				pj_ks (pj, "name", fcni->name);
			} else {
				char fcni_addr[20];
				snprintf (fcni_addr, sizeof (fcni_addr) - 1, "0x%08" PFMT64x, fcni->addr);
				pj_ks (pj, "name", fcni_addr);
			}
			pj_kn (pj, "size", r_anal_function_linear_size (fcni));
			pj_ka (pj, "imports");
			break;
		case R_GRAPH_FORMAT_DOT:
			r_cons_printf (core->cons, "  \"0x%08"PFMT64x"\" "
					"[label=\"%s\""
					" URL=\"%s/0x%08"PFMT64x"\"];\n",
					fcni->addr, fcni->name,
					fcni->name, fcni->addr);
		}
		r_list_foreach (calls, iter2, fcnr) {
			// TODO: display only code or data refs?
			RFlagItem *flag = r_flag_get_at (core->flags, fcnr->addr, false);
			char *fcnr_name = (flag && flag->name) ? flag->name : r_str_newf ("unk.0x%"PFMT64x, fcnr->addr);
			switch (fmt) {
			case R_GRAPH_FORMAT_GMLFCN:
				if (iteration == 0) {
					r_cons_printf (core->cons, "  node [\n"
							"    id  %"PFMT64d"\n"
							"    label  \"%s\"\n"
							"  ]\n", fcnr->addr - base, fcnr_name);
					r_cons_printf (core->cons, "  edge [\n"
							"    source  %"PFMT64d"\n"
							"    target  %"PFMT64d"\n"
							"  ]\n", fcni->addr-base, fcnr->addr-base);
				}
			case R_GRAPH_FORMAT_GML:
				if (iteration != 0) {
					r_cons_printf (core->cons, "  edge [\n"
							"    source  %"PFMT64d"\n"
							"    target  %"PFMT64d"\n"
							"  ]\n", fcni->addr-base, fcnr->addr-base); //, "#000000"
				}
				break;
			case R_GRAPH_FORMAT_DOT:
				r_cons_printf (core->cons, "  \"0x%08"PFMT64x"\" -> \"0x%08"PFMT64x"\" "
						"[color=\"%s\" URL=\"%s/0x%08"PFMT64x"\"];\n",
						//"[label=\"%s\" color=\"%s\" URL=\"%s/0x%08"PFMT64x"\"];\n",
						fcni->addr, fcnr->addr, //, fcnr_name,
						"#61afef",
						fcnr_name, fcnr->addr);
				r_cons_printf (core->cons, "  \"0x%08"PFMT64x"\" "
						"[label=\"%s\""
						" URL=\"%s/0x%08"PFMT64x"\"];\n",
						fcnr->addr, fcnr_name,
						fcnr_name, fcnr->addr);
				break;
			case R_GRAPH_FORMAT_JSON:
				if (usenames) {
					pj_s (pj, fcnr_name);
				} else {
					char fcnr_addr[20];
					snprintf (fcnr_addr, sizeof (fcnr_addr) - 1, "0x%08" PFMT64x, fcnr->addr);
					pj_s (pj, fcnr_addr);
				}
				break;
			default:
				if (refgraph || R_ANAL_REF_TYPE_MASK (fcnr->type) == R_ANAL_REF_TYPE_CALL) {
					// TODO: avoid recreating nodes unnecessarily
					char *from = r_str_arg_escape (fcni->name);
					char *to = r_str_arg_escape (fcnr_name);
					if (from && to) {
						r_cons_printf (core->cons, "'agn %s\n'agn %s\n'age %s %s\n", from, to, from, to);
					}
					free (from);
					free (to);
				} else {
					r_cons_printf (core->cons, "# - 0x%08"PFMT64x" (%c)\n", fcnr->addr, fcnr->type);
				}
			}
			if (!(flag && flag->name)) {
				free (fcnr_name);
			}
		}
		RVecAnalRef_free (refs);
		r_list_free (calls);
		if (fmt == R_GRAPH_FORMAT_JSON) {
			pj_end (pj);
			pj_end (pj);
		}
	}
	if (iteration == 0 && fmt == R_GRAPH_FORMAT_GML) {
		iteration++;
		goto repeat;
	}
	if (iteration == 0 && fmt == R_GRAPH_FORMAT_GMLFCN) {
		iteration++;
	}
	switch (fmt) {
	case R_GRAPH_FORMAT_GML:
	case R_GRAPH_FORMAT_GMLFCN:
		r_cons_printf (core->cons, "]\n");
		break;
	case R_GRAPH_FORMAT_JSON:
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
		break;
	case R_GRAPH_FORMAT_DOT:
		r_cons_printf (core->cons, "}\n");
		break;
	}
}

static void fcn_list_bbs(RCore *core, RAnalFunction *fcn) {
	RAnalBlock *bbi;
	RAnalBlock **iter;

	R_VEC_FOREACH (&fcn->bbs, iter) {
		bbi = *iter;
		r_cons_printf (core->cons, "afb+ 0x%08" PFMT64x " 0x%08" PFMT64x " %" PFMT64u " ",
				   fcn->addr, bbi->addr, bbi->size);
		r_cons_printf (core->cons, "0x%08"PFMT64x" ", bbi->jump);
		r_cons_printf (core->cons, "0x%08"PFMT64x, bbi->fail);
		if (bbi->diff) {
			if (bbi->diff->type == R_ANAL_DIFF_TYPE_MATCH) {
				r_cons_printf (core->cons, " m");
			} else if (bbi->diff->type == R_ANAL_DIFF_TYPE_UNMATCH) {
				r_cons_printf (core->cons, " u");
			} else {
				r_cons_printf (core->cons, " n");
			}
		}
		r_cons_printf (core->cons, "\n");
	}
}

R_API ut64 r_core_anal_fcn_list_size(RCore *core) {
	RAnalFunction *fcn;
	RListIter *iter;
	ut64 total = 0;

	r_list_foreach (core->anal->fcns, iter, fcn) {
		total += r_anal_function_realsize (fcn);
	}
	r_cons_printf (core->cons, "%"PFMT64u"\n", total);
	return total;
}


R_API char *r_core_anal_fcn_name(RCore *core, RAnalFunction *fcn) {
	bool demangle = r_config_get_b (core->config, "bin.demangle");
	const char *lang = demangle ? r_config_get (core->config, "bin.lang") : NULL;
	bool keep_lib = r_config_get_b (core->config, "bin.demangle.pfxlib");
	char *name = strdup (r_str_get (fcn->name));
	if (demangle) {
		char *tmp = r_bin_demangle (core->bin->cur, lang, name, fcn->addr, keep_lib);
		if (tmp) {
			free (name);
			name = tmp;
		}
	}
	return name;
}

static char *fcn_attrs_tostring(RAnalFunction *fcn) {
	r_anal_function_islineal (fcn);
	r_anal_function_count_refs (fcn, R_ANAL_REF_TYPE_CALL);
	return r_anal_function_attrs_tostring (function_effective_attrs (fcn), false);
}

#define FCN_LIST_VERBOSE_ENTRY "%s0x%0*"PFMT64x" %4"PFMT64d" %5d %5d %5d %4d 0x%0*"PFMT64x" %5"PFMT64d" 0x%0*"PFMT64x" %5"PFMT64u" %4d %6d %4"PFMT64u" %5d %-5s %s%s%s%s\n"

static int fcn_print_verbose(RCore *core, RAnalFunction *fcn, bool use_color) {
	char *name = r_core_anal_fcn_name (core, fcn);
	char *attrs = fcn_attrs_tostring (fcn);
	int ebbs = 0;
	int addrwidth = 8;
	const char *color = "";
	const char *color_end = "";
	if (use_color) {
		color_end = Color_RESET;
		if (strstr (name, "sym.imp.")) {
			color = Color_YELLOW;
		} else if (strstr (name, "rsym.")) {
			color = Color_GREEN;
		} else if (strstr (name, "sym.")) {
			color = Color_GREEN;
		} else if (strstr (name, "sub.")) {
			color = Color_MAGENTA;
		}
	}

	if (core->anal->config->bits == 64) {
		addrwidth = 16;
	}

	r_cons_printf (core->cons, FCN_LIST_VERBOSE_ENTRY, color,
			addrwidth, fcn->addr,
			r_anal_function_realsize (fcn),
			(int)RVecAnalBlockPtr_length (&fcn->bbs),
			r_anal_function_count_edges (fcn, &ebbs),
			r_anal_function_complexity (fcn),
			r_anal_function_cost (fcn),
			addrwidth, r_anal_function_min_addr (fcn),
			r_anal_function_linear_size (fcn),
			addrwidth, r_anal_function_max_addr (fcn),
			r_anal_function_count_refs (fcn, R_ANAL_REF_TYPE_CALL),
			r_anal_var_count_locals (fcn),
			r_anal_var_count_args (fcn),
			r_anal_function_count_xrefs (fcn, R_ANAL_REF_TYPE_ANY),
			fcn->maxstack,
			*attrs? attrs: "-",
			fcn->pin? fcn->pin: "",
			fcn->pin? " ": "",
			name,
			color_end);
	free (attrs);
	free (name);
	return 0;
}

static int fcn_list_verbose(RCore *core, RList *fcns, const char *sortby) {
	// TODO: use the r_table api no need to dup the work here its already implemented in `fcn_list_table`
	bool use_color = r_config_get_i (core->config, "scr.color");
	int headeraddr_width = 10;
	char *headeraddr = "==========";

	if (core->anal->config->bits == 64) {
		headeraddr_width = 18;
		headeraddr = "==================";
	}

	if (sortby) {
		if (!strcmp (sortby, "size")) {
			r_list_sort (fcns, cmpsize);
		} else if (!strcmp (sortby, "addr")) {
			r_list_sort (fcns, cmpaddr);
		} else if (!strcmp (sortby, "cc")) {
			r_list_sort (fcns, cmpfcncc);
		} else if (!strcmp (sortby, "edges")) {
			r_list_sort (fcns, cmpedges);
		} else if (!strcmp (sortby, "calls")) {
			r_list_sort (fcns, cmpcalls);
		} else if (strstr (sortby, "name")) {
			r_list_sort (fcns, cmpname);
		} else if (strstr (sortby, "frame")) {
			r_list_sort (fcns, cmpframe);
		} else if (strstr (sortby, "ref")) {
			r_list_sort (fcns, cmpxrefs);
		} else if (!strcmp (sortby, "nbbs")) {
			r_list_sort (fcns, cmpnbbs);
		}
	}

	// TODO: add ninstr and islineal?
	r_cons_printf (core->cons, "%-*s %4s %5s %5s %5s %4s %*s range %-*s %s %s %s %s %s %s %s\n",
			headeraddr_width, "address", "size", "nbbs", "edges", "cc", "cost",
			headeraddr_width, "min bound", headeraddr_width, "max bound", "calls",
			"locals", "args", "xref", "frame", "attrs", "name");
	r_cons_printf (core->cons, "%s ===== ===== ===== ===== ==== %s ===== %s ===== ====== ==== ==== ===== ===== ====\n",
			headeraddr, headeraddr, headeraddr);
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (fcns, iter, fcn) {
		fcn_print_verbose (core, fcn, use_color);
	}

	return 0;
}

static void fcn_print(RCore *core, RAnalFunction *fcn, bool quiet) {
	if (quiet) {
		r_cons_printf (core->cons, "0x%08"PFMT64x"\n", fcn->addr);
	} else {
		const bool use_colors = core->print->flags & R_PRINT_FLAGS_COLOR;
		char *name = r_core_anal_fcn_name (core, fcn);
		ut64 realsize = r_anal_function_realsize (fcn);
		const char *pin = fcn->pin? fcn->pin: "";
		const char *pinsep = fcn->pin? " ": "";
		if (use_colors) {
			RAnalBlock *firstBlock = r_anal_function_bbget_at (core->anal, fcn, fcn->addr);
			char *color = firstBlock? r_cons_rgb_str (core->cons, NULL, 0, &firstBlock->color): strdup ("");
			r_cons_printf (core->cons, "%s0x%08"PFMT64x" %4d %6"PFMT64d" %s%s%s%s\n",
					color, fcn->addr, (int)RVecAnalBlockPtr_length (&fcn->bbs),
					realsize, pin, pinsep, name, Color_RESET);
			free (color);
		} else {
			r_cons_printf (core->cons, "0x%08"PFMT64x" %4d %6"PFMT64d" %s%s%s\n",
					fcn->addr, (int)RVecAnalBlockPtr_length (&fcn->bbs), realsize, pin, pinsep, name);
		}
		free (name);
	}
}

static int fcn_list_default(RCore *core, RList *fcns, bool quiet, bool dorefs) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (fcns, iter, fcn) {
		fcn_print (core, fcn, quiet);
	}
	return 0;
}

static inline int is_call_ref(const RAnalRef *ref, const void *user) {
	const RAnalRefType rt = R_ANAL_REF_TYPE_MASK (ref->type);
	return rt == R_ANAL_REF_TYPE_CALL;
}

// for a given function returns an RVecAnalRef of all functions that were called in it
R_API RVecAnalRef *r_core_anal_fcn_get_calls(RCore *core, RAnalFunction *fcn) {
	// get all references from this function
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	RAnalRef *ref;

	RVecAnalRef *call_refs = RVecAnalRef_new ();
	R_VEC_FOREACH (refs, ref) {
		if (is_call_ref (ref, NULL)) {
			RVecAnalRef_push_back (call_refs, ref);
		}
	}

	RVecAnalRef_free (refs);
	return call_refs;
#if 0
	// R2_590 fix vec algorithms: partition / erase_back?
	// sanity check
	if (refs && !RVecAnalRef_empty (refs)) {
		// remove all references that aren't of type call
		RAnalRef *first_non_call_ref = RVecAnalRef_partition (refs, NULL, is_call_ref);
		RVecAnalRef_erase_back (refs, first_non_call_ref);
		RVecAnalRef_sort (refs, compare_ref);
		// RVecAnalRef_shrink_to_fit (refs);
	}
	return refs;
#endif
}

static int RAnalRef_compare_by_at(const RAnalRef *ref1, const RAnalRef *ref2) {
	if (ref1->at < ref2->at) {
		return -1;
	}
	if (ref1->at > ref2->at) {
		return 1;
	}
	return 0;
}

static int RAnalRef_compare_by_addr(const RAnalRef *ref1, const RAnalRef *ref2) {
	if (ref1->addr < ref2->addr) {
		return -1;
	}
	if (ref1->addr > ref2->addr) {
		return 1;
	}
	return 0;
}

static double midbbins(RAnalFunction *fcn) {
	if (RVecAnalBlockPtr_empty (&fcn->bbs)) {
		return 0.0;
	}
	int bbins = 0;
	RAnalBlock *bb;
	RAnalBlock **iter;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		bbins += bb->ninstr;
	}
	return ((double)bbins) / (int)RVecAnalBlockPtr_length (&fcn->bbs);
}

static int maxbbins(RAnalFunction *fcn) {
	int bbins = 0;
	RAnalBlock *bb;
	RAnalBlock **iter;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->ninstr > bbins) {
			bbins = bb->ninstr;
		}
	}
	return bbins;
}

static int atoisort(const void *a, const void *b) {
	int _a = atoi (a);
	int _b = atoi (b);
	return _b - _a;
}

// Lists function names and their calls (uniqified)
static int fcn_print_makestyle(RCore *core, RList *fcns, char mode, bool unique, bool recursive, bool here) {
	RListIter *fcniter;
	RAnalFunction *fcn;
	PJ *pj = NULL;

	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	} else if (mode == 'c') {
		unique = true;
	}

	ut64 cur_fcn_addr = core->addr;
	if (here) {
		RList *fcns = r_anal_get_functions_in (core->anal, cur_fcn_addr);
		if (fcns && r_list_length (fcns) > 0) {
			RListIter *iter;
			RAnalFunction *fcn;
			r_list_foreach (fcns, iter, fcn) {
				cur_fcn_addr = fcn->addr;
				break;
			}
		}
		r_list_free (fcns);
	}

	// Iterate over all functions
	r_list_foreach (fcns, fcniter, fcn) {
		// Get all refs for a function
		RVecAnalRef *refs = r_core_anal_fcn_get_calls (core, fcn);
		if (refs) {
			// Sort the list by ref->at
			RVecAnalRef_sort (refs, RAnalRef_compare_by_at);
		}

		// don't enter for functions with 0 refs
		if (refs && !RVecAnalRef_empty (refs)) {
			RAnalRef *refi;
			if (recursive) {
				bool found = false;
				ut64 at = fcn->addr;
				R_VEC_FOREACH (refs, refi) {
					if (at == refi->addr) {
						found = true;
						break;
					}
				}
				if (found) {
					if (pj) {
						pj_o (pj);
						pj_ks (pj, "name", fcn->name);
						pj_kn (pj, "addr", at);
						pj_end (pj);
					} else if (mode == 'q') {
						r_cons_printf (core->cons, "0x%08"PFMT64x"\n", at);
					} else {
						r_cons_printf (core->cons, "%s\n", fcn->name);
					}
				}
				continue;
			}
			if (here) {
				if (fcn->addr != cur_fcn_addr) {
					continue;
				}
			}
			if (pj) { // begin json output of function
				pj_o (pj);
				pj_ks (pj, "name", fcn->name);
				pj_kn (pj, "addr", fcn->addr);
				pj_k (pj, "calls");
				pj_a (pj);
			} else if (!here) {
				r_cons_printf (core->cons, "%s", fcn->name);
			}

			if (!pj && (!mode || !here)) {
				r_cons_printf (core->cons, ":\n");
			} else if (mode == 'q') {
				r_cons_printf (core->cons, " -> ");
			}
			// Iterate over all refs from a function
			Sdb *uniq = unique ? sdb_new0 (): NULL;
			R_VEC_FOREACH (refs, refi) {
				RFlagItem *f = r_flag_get_in (core->flags, refi->addr);
				char *dst = f? strdup (f->name): r_str_newf ("0x%08"PFMT64x, refi->addr);
				if (unique) {
					if (sdb_num_inc (uniq, dst, 1, 0) > 1) {
						continue;
					}
				}
				if (pj) { // Append calee json item
					pj_o (pj);
					pj_ks (pj, "name", dst);
					pj_kn (pj, "addr", refi->addr);
					pj_end (pj); // close referenced item
				} else if (mode == 'c') {
					// print later
				} else if (mode == 'q') {
					r_cons_printf (core->cons, "%s ", dst);
				} else {
					r_cons_printf (core->cons, "    %s\n", dst);
				}
				free (dst);
			}
			if (mode == 'c') {
				RList *sortbycount = r_list_newf (free);
				SdbList *list = sdb_foreach_list (uniq, true);
				SdbListIter *iter;
				SdbKv *kv;
				ls_foreach (list, iter, kv) {
					const int count = (int)r_num_get (NULL, kv->base.value);
					char *row = r_str_newf ("  %d %s", count, (const char *)kv->base.key);
					r_list_append (sortbycount, row);
				}
				r_list_sort (sortbycount, atoisort);
				char *s = r_str_list_join (sortbycount, "\n");
				r_cons_println (core->cons, s);
				free (s);
				r_list_free (sortbycount);
			}
			sdb_free (uniq);
			if (pj) {
				pj_end (pj); // close list of calls
				pj_end (pj); // close function item
			} else {
				r_cons_newline (core->cons);
			}
		}
		RVecAnalRef_free (refs);
	}

	if (mode == 'j') {
		pj_end (pj); // close json output
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
	}
	if (pj) {
		pj_free (pj);
	}
	return 0;
}

static char *filename(RCore *core, ut64 addr) {
#if 0
	RBinAddrline *line = r_bin_dbgitem_at (core->bin, addr);
	if (line) {
	}
#endif
	char *fn = r_core_cmd_strf (core, "CLf 0x%08"PFMT64x, addr);
	// ignore return code
	r_core_return_code (core, 0);
	if (fn) {
		r_str_trim (fn);
		r_str_after (fn, '\n');
		if (*fn) {
			return fn;
		}
		free (fn);
	}
	return NULL;
}

static int fcn_json_refs(PJ *pj, const char *key, RVecAnalRef *refs, RAnalFunction *source, bool *recursive) {
	const bool incoming = !source;
	int degree = 0;
	pj_ka (pj, key);
	if (refs) {
		RAnalRef *ref;
		R_VEC_FOREACH (refs, ref) {
			const int type = R_ANAL_REF_TYPE_MASK (ref->type);
			if (type == R_ANAL_REF_TYPE_CALL || (incoming && type == R_ANAL_REF_TYPE_CODE)) {
				degree++;
				if (source && ref->addr == source->addr) {
					*recursive = true;
				}
			}
			pj_o (pj);
			pj_kn (pj, "from", incoming? ref->addr: ref->at);
			pj_kn (pj, "to", incoming? ref->at: ref->addr);
			pj_ks (pj, "type", r_anal_ref_type_tostring (ref->type));
			pj_end (pj);
		}
		RVecAnalRef_free (refs);
	}
	pj_end (pj);
	return degree;
}

static int fcn_print_json(RCore *core, RAnalFunction *fcn, bool dorefs, bool detail, PJ *pj) {
	if (!pj) {
		return -1;
	}
	int ebbs = 0;
	pj_o (pj);
	pj_kn (pj, "addr", fcn->addr);
	char *name = r_core_anal_fcn_name (core, fcn);
	if (name) {
		pj_ks (pj, "name", name);
	}
	if (fcn->module) {
		pj_ks (pj, "module", fcn->module);
	}
	if (fcn->object) {
		pj_ks (pj, "object", fcn->object);
	}
	if (fcn->origin) {
		pj_ks (pj, "origin", r_anal_function_origin_name (fcn->origin));
	}
	if (fcn->pin) {
		pj_ks (pj, "pin", fcn->pin);
	}
	pj_kn (pj, "size", r_anal_function_linear_size (fcn));
	r_anal_function_purity (fcn);
	r_anal_function_islineal (fcn);
	pj_kn (pj, "realsz", r_anal_function_realsize (fcn));
	pj_ki (pj, "stackframe", fcn->maxstack);
	{
		const char *fcncc = r_anal_function_cc (fcn);
		if (fcncc) {
			pj_ks (pj, "calltype", fcncc); // calling conventions
		}
	}
	{
		RFlagItem *fi = r_flag_get_in (core->flags, fcn->addr);
		if (fi) {
			const RFlagItemMeta *fim = r_flag_get_meta (core->flags, fi->id);
			if (fim && fim->color) {
				pj_ks (pj, "color", fim->color);
			}
		}
	}
	pj_ki (pj, "cost", r_anal_function_cost (fcn)); // execution cost
	pj_ki (pj, "cc", r_anal_function_complexity (fcn)); // cyclic cost
	pj_ki (pj, "bits", fcn->bits);
	char *fn = filename (core, fcn->addr);
	if (fn) {
		pj_ks (pj, "file", fn);
		free (fn);
	}
	Sdb *dwarf = sdb_ns (core->anal->sdb, "dwarf", 0);
	Sdb *rust = dwarf? sdb_ns (dwarf, "rust", 0): NULL;
	if (rust) {
		const char *access = sdb_const_getf (rust, NULL, "0x%" PFMT64x ".access", fcn->addr);
		const char *external = sdb_const_getf (rust, NULL, "0x%" PFMT64x ".external", fcn->addr);
		const bool nocall = sdb_num_getf (rust, NULL, "0x%" PFMT64x ".nocall", fcn->addr);
		if (access || external || nocall) {
			pj_ko (pj, "rust");
			if (access) {
				pj_ks (pj, "access", access);
			}
			if (external) {
				pj_kb (pj, "external", *external == '1');
			}
			if (nocall) {
				pj_kb (pj, "nocall", true);
			}
			pj_end (pj);
		}
	}
	pj_ks (pj, "type", r_anal_functiontype_tostring (fcn->type));
	pj_ki (pj, "nbbs", (int)RVecAnalBlockPtr_length (&fcn->bbs));
	pj_ki (pj, "tracecov", r_anal_function_coverage(fcn));
	pj_ki (pj, "ninstrs", r_anal_function_instrcount (fcn));
	pj_ki (pj, "edges", r_anal_function_count_edges (fcn, &ebbs));
	pj_ki (pj, "ebbs", ebbs);
	{
		char *sig = r_core_cmd_strf (core, "afcf @ 0x%"PFMT64x, fcn->addr);
		if (sig) {
			r_str_trim (sig);
			pj_ks (pj, "signature", sig);
			free (sig);
		}
	}
	pj_kn (pj, "minaddr", r_anal_function_min_addr (fcn));
	pj_kn (pj, "maxaddr", r_anal_function_max_addr (fcn));
	{
		int _maxbbins = maxbbins (fcn);
		double _midbbins = midbbins (fcn);
		double _ratbbins = _midbbins? (_maxbbins / _midbbins): 0;
		pj_kn (pj, "maxbbins", _maxbbins);
		pj_kd (pj, "midbbins", _midbbins);
		pj_kd (pj, "ratbbins", _ratbbins);
	}
	int outdegree = 0;
	int indegree = 0;
	bool recursive = false;
	if (detail) {
		pj_ko (pj, "refs");
		outdegree = fcn_json_refs (pj, "out", r_anal_function_get_refs (fcn), fcn, &recursive);
		indegree = fcn_json_refs (pj, "in", r_anal_function_get_xrefs (fcn), NULL, NULL);
		pj_end (pj);
		pj_ko (pj, "vars");
		pj_k (pj, "reg");
		r_anal_var_list_show (core->anal, fcn, R_ANAL_VAR_KIND_REG, 'j', pj);
		pj_k (pj, "sp");
		r_anal_var_list_show (core->anal, fcn, R_ANAL_VAR_KIND_SPV, 'j', pj);
		pj_k (pj, "bp");
		r_anal_var_list_show (core->anal, fcn, R_ANAL_VAR_KIND_BPV, 'j', pj);
		pj_end (pj);
	} else if (dorefs) {
		fcn->attrs &= ~R_ANAL_FCN_ATTR_RECURSIVE;
		RVecAnalRef *refs = r_anal_function_get_refs (fcn);
		if (refs && !RVecAnalRef_empty (refs)) {
			RAnalRef *refi;
			pj_k (pj, "callrefs");
			pj_a (pj);
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CALL) {
					outdegree++;
					if (refi->addr == fcn->addr) {
						fcn->attrs |= R_ANAL_FCN_ATTR_RECURSIVE;
					}
				}
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					pj_o (pj);
					pj_kn (pj, "addr", refi->addr);
					pj_ks (pj, "type", r_anal_ref_type_tostring (refi->type));
					pj_kn (pj, "at", refi->at);
					pj_end (pj);
				}
			}
			pj_end (pj);

			pj_k (pj, "datarefs");
			pj_a (pj);
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_DATA) {
					pj_n (pj, refi->addr);
				}
			}
			pj_end (pj);
		}
		RVecAnalRef_free (refs);

		RVecAnalRef *xrefs = r_anal_function_get_xrefs (fcn);
		if (xrefs && !RVecAnalRef_empty (xrefs)) {
			RAnalRef *refi;
			pj_k (pj, "codexrefs");
			pj_a (pj);
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL || rt == R_ANAL_REF_TYPE_ICOD) {
					indegree++;
					pj_o (pj);
					pj_kn (pj, "addr", refi->addr);
					pj_ks (pj, "type", r_anal_ref_type_tostring (refi->type));
					pj_kn (pj, "at", refi->at);
					pj_end (pj);
				}
			}
			pj_end (pj);

			pj_k (pj, "dataxrefs");
			pj_a (pj);
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_DATA) {
					pj_n (pj, refi->addr);
				}
			}
			pj_end (pj);
		}
		RVecAnalRef_free (xrefs);

		xrefs = r_anal_function_get_all_xrefs (fcn);
		if (xrefs && !RVecAnalRef_empty (xrefs)) {
			pj_k (pj, "allxrefs");
			pj_a (pj);
			RAnalRef *refi;
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					indegree++;
					pj_o (pj);
					pj_kn (pj, "addr", refi->addr);
					pj_ks (pj, "type", r_anal_ref_type_tostring (refi->type));
					pj_kn (pj, "at", refi->at);
					pj_end (pj);
				}
			}

			pj_end (pj);
		}
		RVecAnalRef_free (xrefs);
	} else {
		outdegree = r_anal_function_count_refs (fcn, R_ANAL_REF_TYPE_CALL);

		RVecAnalRef *xrefs = r_anal_function_get_xrefs (fcn);
		if (xrefs) {
			RAnalRef *refi;
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					indegree++;
				}
			}
		}
		RVecAnalRef_free (xrefs);
	}

	ut32 attrs = function_effective_attrs (fcn);
	if (detail) {
		R_MASK_SET (attrs, R_ANAL_FCN_ATTR_RECURSIVE, recursive);
		pj_ka (pj, "attr");
		const RAnalFcnAttrInfo *ai;
		size_t i;
		for (i = 0; (ai = r_anal_function_attr_info (i)); i++) {
			if (attrs & ai->bit) {
				pj_s (pj, ai->name);
			}
		}
		pj_end (pj);
	} else {
		char *letters = r_anal_function_attrs_tostring (attrs, false);
		pj_ks (pj, "attrs", letters);
		free (letters);
	}
	pj_ki (pj, "indegree", indegree);
	pj_ki (pj, "outdegree", outdegree);

	if (fcn->type == R_ANAL_FCN_TYPE_FCN || fcn->type == R_ANAL_FCN_TYPE_SYM) {
		pj_ki (pj, "nlocals", r_anal_var_count_locals (fcn));
		pj_ki (pj, "nargs", r_anal_var_count_args (fcn));
#if 0
		// we have afvj for this no need to dupe in afij
		pj_k (pj, "bpvars");
		r_anal_var_list_show (core->anal, fcn, 'b', 'j', pj);
		pj_k (pj, "spvars");
		r_anal_var_list_show (core->anal, fcn, 's', 'j', pj);
		pj_k (pj, "regvars");
		r_anal_var_list_show (core->anal, fcn, 'r', 'j', pj);
#endif

		pj_ks (pj, "difftype", fcn->diff->type == R_ANAL_DIFF_TYPE_MATCH?"match":
				fcn->diff->type == R_ANAL_DIFF_TYPE_UNMATCH?"unmatch":"new");
		if (fcn->diff->addr != -1) {
			pj_kn (pj, "diffaddr", fcn->diff->addr);
		}
		if (fcn->diff->name) {
			pj_ks (pj, "diffname", fcn->diff->name);
		}
	}
	{
		// embed the trycatch regions owned by this function (same json as "iwj.")
		RBinFile *bf = r_bin_cur (core->bin);
		// the callback stops at the first region, so a false result means the function has some
		if (bf && !r_bin_trycatch_foreach (bf, fcn->addr, trycatch_found_cb, NULL)) {
			pj_k (pj, "trycatch");
			bin_trycatch_json (pj, bf, fcn->addr);
		}
	}
	pj_end (pj);
	free (name);
	return 0;
}

static int fcn_list_json(RCore *core, RList *fcns, bool quiet, bool dorefs) {
	RListIter *iter;
	RAnalFunction *fcn;
	PJ *pj = r_core_pj_new (core);
	pj_a (pj);
	r_list_foreach (fcns, iter, fcn) {
		if (quiet) {
			pj_n (pj, fcn->addr);
		} else {
			fcn_print_json (core, fcn, dorefs, false, pj);
		}
	}
	pj_end (pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
	return 0;
}

static int fcn_list_verbose_json(RCore *core, RList *fcns) {
	return fcn_list_json (core, fcns, false, true);
}

static int fcn_print_detail(RCore *core, RAnalFunction *fcn) {
	RCons *cons = core->cons;
	const char *defaultCC = r_anal_cc_default (core->anal);
	char *name = r_core_anal_fcn_name (core, fcn);
	char *paren = strchr (name, '(');
	if (paren) {
		*paren = '\0';
	}
	char *fname = r_name_filter_dup (name);
	r_cons_printf (cons, "'f %s %"PFMT64u" 0x%08"PFMT64x"\n", fname, r_anal_function_linear_size (fcn), fcn->addr);
	free (fname);
	char *sanitized_name = r_str_sanitize_r2 (name);
	if (sanitized_name) {
		r_cons_printf (cons, "'af+ 0x%08"PFMT64x" %s %c %c\n",
				fcn->addr, sanitized_name, //r_anal_function_size (fcn), name,
				fcn->type == R_ANAL_FCN_TYPE_LOC?'l':
				fcn->type == R_ANAL_FCN_TYPE_SYM?'s':
				fcn->type == R_ANAL_FCN_TYPE_IMP?'i':'f',
				fcn->diff->type == R_ANAL_DIFF_TYPE_MATCH?'m':
				fcn->diff->type == R_ANAL_DIFF_TYPE_UNMATCH?'u':'n');
		free (sanitized_name);
	}
	// FIXME: this command prints something annoying. Does it have important side-effects?
	fcn_list_bbs (core, fcn);
	if (fcn->bits != 0) {
		r_cons_printf (cons, "'@0x%08"PFMT64x"'afB %d\n", fcn->addr, fcn->bits);
	}
	if (fcn->callconv || defaultCC) {
		char *cc = r_str_sanitize_r2 (fcn->callconv? fcn->callconv: defaultCC);
		if (cc) {
			r_cons_printf (cons, "s 0x%"PFMT64x"\n", fcn->addr);
			r_cons_printf (cons, "'afc %s\n", cc);
			r_cons_println (cons, "s-");
			free (cc);
		}
	}
	if (fcn->folded) {
		r_cons_printf (cons, "afF @ 0x%08"PFMT64x"\n", fcn->addr);
	}
	char *attrs = r_anal_function_attrs_tostring (fcn->attrs & ~R_ANAL_FCN_ATTR_COMPUTED, false);
	if (*attrs) {
		r_cons_printf (cons, "'0x%08"PFMT64x"'afia+ %s\n", fcn->addr, attrs);
	}
	free (attrs);
	// afS goes first, the afv[bs] offsets that follow are relative to the frame size
	r_cons_printf (cons, "'0x%"PFMT64x"'afS %d\n", fcn->addr, fcn->maxstack);
	r_core_cmdf (core, "afvb* @ 0x%"PFMT64x, fcn->addr);
	r_core_cmdf (core, "afvr* @ 0x%"PFMT64x, fcn->addr);
	r_core_cmdf (core, "afvs* @ 0x%"PFMT64x, fcn->addr);
	/* Show references */
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (refs) {
		RAnalRef *refi;
		R_VEC_FOREACH (refs, refi) {
			const int t = R_ANAL_REF_TYPE_MASK (refi->type);
			if (t == R_ANAL_REF_TYPE_CALL) {
				r_cons_printf (cons, "'axC 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			} else if (t == R_ANAL_REF_TYPE_DATA) {
				r_cons_printf (cons, "'axd 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			} else if (t == R_ANAL_REF_TYPE_ICOD) {
				r_cons_printf (cons, "'axi 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			} else if (t == R_ANAL_REF_TYPE_CODE) {
				r_cons_printf (cons, "'axc 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			} else if (t == R_ANAL_REF_TYPE_STRN) {
				r_cons_printf (cons, "'axs 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			} else {
				r_cons_printf (cons, "'ax 0x%"PFMT64x" 0x%"PFMT64x"\n", refi->addr, refi->at);
			}
		}
	}
	RVecAnalRef_free (refs);
	if (fcn->origin) {
		r_cons_printf (cons, "'0x%"PFMT64x"'afio %s\n", fcn->addr, r_anal_function_origin_name (fcn->origin));
	}
	if (fcn->module || fcn->object) {
		const char *fields[] = { fcn->module, fcn->object };
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (fields); i++) {
			if (fields[i]) {
				char *encoded = r_base64_encode_dyn ((const ut8 *)fields[i], -1);
				if (encoded) {
					r_cons_printf (cons, "'0x%"PFMT64x"'afi%c base64:%s\n", fcn->addr, i? 'c': 'm', encoded);
					free (encoded);
				}
			}
		}
	}
	if (fcn->pin) {
		r_cons_printf (cons, "'0x%"PFMT64x"'aflp %s\n", fcn->addr, fcn->pin);
	}
	free (name);
	return 0;
}

R_VEC_TYPE(RVecDebugTracepoint, RDebugTracepointItem);

static bool is_fcn_traced(RCore *core, RDebugTrace *traced, RAnalFunction *fcn) {
	int tag = traced->tag;
	RDebugTracepointItem *trace;
	R_VEC_FOREACH (traced->traces, trace) {
		if (!trace->tag || (tag & trace->tag)) {
			if (r_anal_function_contains (fcn, trace->addr)) {
				r_cons_printf (core->cons, "\ntraced: %d\n", trace->times);
				return true;
			}
		}
	}
	return false;
}

static int fcn_print_legacy(RCore *core, RAnalFunction *fcn, bool dorefs) {
	int ebbs = 0;
	char *name = r_core_anal_fcn_name (core, fcn);
	RCons *cons = core->cons;
	r_cons_printf (cons, "#\naddr: 0x%08"PFMT64x"\nname: %s\nsize: %"PFMT64u,
			fcn->addr, name, r_anal_function_linear_size (fcn));
	free (name);
	r_anal_function_count_refs (fcn, R_ANAL_REF_TYPE_CALL);
	r_cons_printf (cons, "\nis-pure: %s", r_str_bool (r_anal_function_purity (fcn)));
	r_cons_printf (cons, "\nrealsz: %" PFMT64d, r_anal_function_realsize (fcn));
	r_cons_printf (cons, "\nstackframe: %d", fcn->maxstack);
	{
		const char *fcncc = r_anal_function_cc (fcn);
		if (fcncc) {
			r_cons_printf (cons, "\ncallconv: %s", fcncc);
		}
	}
	char *fn = filename (core, fcn->addr);
	if (fn) {
		r_cons_printf (cons, "\nfile: %s", fn);
		free (fn);
	}
	r_cons_printf (cons, "\ncyclic-cost: %d", r_anal_function_cost (fcn));
	r_cons_printf (cons, "\ncyclomatic-complexity: %d", r_anal_function_complexity (fcn));
	r_cons_printf (cons, "\nbits: %d", fcn->bits);
	r_cons_printf (cons, "\ntype: %s", r_anal_functiontype_tostring (fcn->type));
	if (fcn->type == R_ANAL_FCN_TYPE_FCN || fcn->type == R_ANAL_FCN_TYPE_SYM) {
		r_cons_printf (cons, " [%s]",
				fcn->diff->type == R_ANAL_DIFF_TYPE_MATCH?"MATCH":
				fcn->diff->type == R_ANAL_DIFF_TYPE_UNMATCH?"UNMATCH":"NEW");
	}
	r_cons_printf (cons, "\nnum-bbs: %d", (int)RVecAnalBlockPtr_length (&fcn->bbs));
	r_cons_printf (cons, "\nnum-instrs: %d", r_anal_function_instrcount (fcn));
	r_cons_printf (cons, "\nedges: %d", r_anal_function_count_edges (fcn, &ebbs));
	r_cons_printf (cons, "\nminaddr: 0x%08" PFMT64x, r_anal_function_min_addr (fcn));
	r_cons_printf (cons, "\nmaxaddr: 0x%08" PFMT64x, r_anal_function_max_addr (fcn));
	r_cons_printf (cons, "\nis-lineal: %s" , r_str_bool (r_anal_function_islineal (fcn)));
	r_cons_printf (cons, "\nend-bbs: %d", ebbs);
	const int coverage = r_anal_function_coverage (fcn);
	if (coverage > 0) {
		r_cons_printf (cons, "\ntrace-coverage: %d", coverage);
	}
	int outdegree = 0;
	int indegree = 0;

	RAnalRef *refi;
	if (dorefs) {
		r_cons_printf (cons, "\ncall-refs:");
		RVecAnalRef *refs = r_anal_function_get_refs (fcn);
		if (refs) {
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CALL) {
					outdegree++;
				}
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					r_cons_printf (cons, " 0x%08"PFMT64x" %c", refi->addr,
							rt == R_ANAL_REF_TYPE_CALL?'C':'J');
				}
			}
			r_cons_printf (cons, "\ndata-refs:");
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				// global or local?
				if (rt == R_ANAL_REF_TYPE_DATA) {
					r_cons_printf (cons, " 0x%08"PFMT64x, refi->addr);
				}
			}
		}
		RVecAnalRef_free (refs);

		RVecAnalRef *xrefs = r_anal_function_get_xrefs (fcn);
		if (xrefs && !RVecAnalRef_empty (xrefs)) {
			r_cons_printf (cons, "\ncode-xrefs:");
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				// TODO: just check for the exec perm
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL || rt == R_ANAL_REF_TYPE_ICOD) {
					indegree++;
					r_cons_printf (cons, " 0x%08"PFMT64x" %c", refi->addr,
							rt == R_ANAL_REF_TYPE_CALL? 'C': 'J');
				}
			}
		}
		RVecAnalRef_free (xrefs);

		xrefs = r_anal_function_get_all_xrefs (fcn);
		r_cons_printf (cons, "\nall-code-xrefs:");
		if (xrefs && !RVecAnalRef_empty (xrefs)) {
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				// TODO: just check for the exec perm
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					r_cons_printf (cons, " 0x%08"PFMT64x" %c", refi->addr,
							rt == R_ANAL_REF_TYPE_CALL?'C':'J');
				}
			}
			r_cons_printf (cons, "\ndata-xrefs:");
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_DATA) {
					r_cons_printf (cons, " 0x%08"PFMT64x, refi->addr);
				}
			}
		}
		RVecAnalRef_free (xrefs);
	} else {
		RVecAnalRef *xrefs = r_anal_function_get_xrefs (fcn);
		if (xrefs) {
			R_VEC_FOREACH (xrefs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CODE || rt == R_ANAL_REF_TYPE_CALL) {
					indegree++;
				}
			}
		}
		RVecAnalRef_free (xrefs);

		RVecAnalRef *refs = r_anal_function_get_refs (fcn);
		if (refs) {
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CALL) {
					outdegree++;
				}
			}
		}
		RVecAnalRef_free (refs);
	}
	int a = maxbbins (fcn);
	double b = midbbins (fcn);
	r_cons_printf (cons, "\nmaxbbins: %d", a);
	r_cons_printf (cons, "\nmidbbins: %.02f", b);
	double ratbins = b? ((double)a / b): 0;
	r_cons_printf (cons, "\nratbbins: %.02f", ratbins);
	if (fcn->module) {
		r_cons_printf (cons, "\nmodule: %s", fcn->module);
	}
	if (fcn->object) {
		r_cons_printf (cons, "\nobject: %s", fcn->object);
	}
	if (fcn->origin) {
		r_cons_printf (cons, "\norigin: %s", r_anal_function_origin_name (fcn->origin));
	}
	r_cons_printf (cons, "\nnoreturn: %s", r_str_bool (function_noreturn (fcn, NULL)));
	r_cons_printf (cons, "\nrecursive: %s", r_str_bool (fcn->attrs & R_ANAL_FCN_ATTR_RECURSIVE));
	r_cons_printf (cons, "\nin-degree: %d", indegree);
	r_cons_printf (cons, "\nout-degree: %d", outdegree);

	const int args_count = r_anal_var_count_args (fcn);
	const int var_count = r_anal_var_count_locals (fcn);
	r_cons_printf (cons, "\nlocals: %d\nargs: %d\n", var_count, args_count);
#if 0
	// we have `afv` for this, no need to show this info here too
	r_anal_var_list_show (core->anal, fcn, 'b', 0, NULL);
	r_anal_var_list_show (core->anal, fcn, 's', 0, NULL);
	r_anal_var_list_show (core->anal, fcn, 'r', 0, NULL);
#endif
	if (fcn->diff->addr != UT64_MAX) {
		if (fcn->type == R_ANAL_FCN_TYPE_FCN || fcn->type == R_ANAL_FCN_TYPE_SYM) {
			r_cons_printf (cons, "diff: %s",
					fcn->diff->type == R_ANAL_DIFF_TYPE_MATCH?"match":
					fcn->diff->type == R_ANAL_DIFF_TYPE_UNMATCH?"unmatch":"new");
			r_cons_printf (cons, "addr: 0x%"PFMT64x, fcn->diff->addr);
			if (fcn->diff->name) {
				r_cons_printf (cons, "function: %s", fcn->diff->name);
			}
		}
	}

	// traced
	if (core->dbg->trace->enabled) {
		is_fcn_traced (core, core->dbg->trace, fcn);
	}
	return 0;
}

static int fcn_list_names(RCore *core, RList *fcns) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (fcns, iter, fcn) {
		r_cons_printf (core->cons, "'@0x%08"PFMT64x"'afn %s\n", fcn->addr, fcn->name);
	}
	r_cons_newline (core->cons);
	return 0;
}

static int fcn_list_detail(RCore *core, RList *fcns) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (fcns, iter, fcn) {
		fcn_print_detail (core, fcn);
	}
	r_cons_newline (core->cons);
	return 0;
}

static int fcn_list_table(RCore *core, const char *q, int fmt) {
	char xref[128], axref[128], refs[128], ccstr[128], castr[128];
	RAnalFunction *fcn;
	RListIter *iter;
	RTable *t = r_core_table_new (core, "fcns");
	RTableColumnType *typeString = r_table_type ("string");
	RTableColumnType *typeNumber = r_table_type ("number");
#if 0
	RTableColumnType *typeFloat = r_table_type ("float");
#endif
	r_table_add_column (t, typeNumber, "addr", 0);
	r_table_add_column (t, typeNumber, "size", 0);
	r_table_add_column (t, typeString, "name", 0);
	r_table_add_column (t, typeString, "attrs", 0);
	r_table_add_column (t, typeNumber, "nbbs", 0);
	r_table_add_column (t, typeNumber, "nins", 0);
	r_table_add_column (t, typeNumber, "refs", 0);
	r_table_add_column (t, typeNumber, "xref", 0);
	r_table_add_column (t, typeNumber, "axref", 0);
	r_table_add_column (t, typeNumber, "calls", 0);
#if 0
	r_table_add_column (t, typeFloat, "maxbi", 0);
	r_table_add_column (t, typeFloat, "midbi", 0);
	r_table_add_column (t, typeFloat, "ratbi", 0);
#endif
	r_table_add_column (t, typeNumber, "cc", 0);
	r_table_add_column (t, typeNumber, "file", 0);
	r_list_foreach (core->anal->fcns, iter, fcn) {
		r_strf_var (fcnAddr, 32, "0x%08"PFMT64x, fcn->addr);
		r_strf_var (fcnSize, 32, "%"PFMT64u, r_anal_function_linear_size (fcn)); // r_anal_function_size (fcn));
		r_strf_var (nbbs, 32, "%d", (int)RVecAnalBlockPtr_length (&fcn->bbs));
		r_strf_var (nins, 32, "%d", r_anal_function_instrcount (fcn));
		char *attrs = fcn_attrs_tostring (fcn);

		// TODO: feels wasteful, maybe we should have functions that return just the amount?
		RVecAnalRef *xrefs = r_anal_function_get_refs (fcn);
		snprintf (refs, sizeof (refs), "%zu", xrefs ? RVecAnalRef_length (xrefs) : 0);
		RVecAnalRef_free (xrefs);

		xrefs = r_anal_function_get_xrefs (fcn);
		snprintf (xref, sizeof (xref), "%zu", xrefs ? RVecAnalRef_length (xrefs) : 0);
		RVecAnalRef_free (xrefs);

		xrefs = r_anal_function_get_all_xrefs (fcn);
		snprintf (axref, sizeof (axref), "%zu", xrefs ? RVecAnalRef_length (xrefs) : 0);
		RVecAnalRef_free (xrefs);
		RVecAnalRef *calls = r_core_anal_fcn_get_calls (core, fcn);
		if (calls) {
			RVecAnalRef_sort (calls, RAnalRef_compare_by_addr);
			RVecAnalRef_uniq (calls, RAnalRef_compare_by_addr);
			snprintf (castr, sizeof (castr), "%zu", calls ? RVecAnalRef_length (calls) : 0);
			RVecAnalRef_free (calls);
		} else {
			snprintf (castr, sizeof (castr), "%d", 0);
		}
		snprintf (ccstr, sizeof (ccstr), "%d", r_anal_function_complexity (fcn));
		char *file = filename (core, fcn->addr);
		if (!file) {
			file = strdup ("");
		}
#if 0
		double _maxbbins = maxbbins (fcn);
		double _midbbins = midbbins (fcn);
		double _ratbbins = _maxbbins / _midbbins;
		r_table_add_row (t, fcnAddr, fcnSize, fcn->name, attrs, nbbs,
				nins, refs, xref, axref, castr,
				_maxbbins, _midbbins, _ratbbins,
				ccstr, file, NULL);
#else
		r_table_add_row (t, fcnAddr, fcnSize, fcn->name, attrs, nbbs,
				nins, refs, xref, axref, castr,
				ccstr, file, NULL);
#endif
		free (attrs);
		free (file);
	}
	if (r_table_query (t, q)) {
		char *s = (fmt == 'j')
			? r_table_tojson (t)
			: r_table_tostring (t);
		r_cons_printf (core->cons, "%s\n", s);
		free (s);
	}
	r_table_free (t);
	return 0;
}

static int fcn_list_legacy(RCore *core, RList *fcns, bool dorefs) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (fcns, iter, fcn) {
		fcn_print_legacy (core, fcn, dorefs);
	}
	r_cons_newline (core->cons);
	return 0;
}

static RCoreHelpMessage help_msg_aflm = {
	"Usage:", "aflm", "[q.j] List functions in makefile style (func -> calls)",
	"aflm", "", "list functions and what they call in makefile-like format",
	"aflm.", "", "only print the summary for the current function (see pds)",
	"aflmc", "", "like aflmu (uniq) but counting",
	"aflmq", "", "list functions with its calls in quiet mode",
	"aflmj", "", "same as above but in json format",
	"aflmu", "[jq.]", "same as aflm, but listing calls once (uniq filter)",
	"aflmr", "[jq.]", "list all recursive functions (functions calling themselves)",
	NULL
};

static int fcn_info_json(RCore *core, const char *input) {
	ut64 addr = core->addr;
	RAnalFunction *fcn = NULL;
	const char *error = NULL;
	const char *arg = input? r_str_trim_head_ro (input): "";
	if (*arg) {
		fcn = r_anal_get_function_byname (core->anal, arg);
		if (!fcn) {
			addr = r_num_math_err (core->num, arg, &error);
		}
	}
	if (!error && !fcn) {
		fcn = r_anal_get_function_at (core->anal, addr);
		if (!fcn) {
			fcn = r_anal_get_fcn_in (core->anal, addr, R_ANAL_FCN_TYPE_NULL);
		}
	}
	if (!fcn) {
		r_cons_println (core->cons, "null");
		return 0;
	}
	PJ *pj = r_core_pj_new (core);
	if (!pj) {
		return -1;
	}
	fcn_print_json (core, fcn, false, true, pj);
	r_cons_println (core->cons, pj_string (pj));
	pj_free (pj);
	return 0;
}

R_API int r_core_anal_fcn_list(RCore *core, const char *input, const char *rad) {
	char temp[SDB_NUM_BUFSZ];
	bool dorefs = (*rad == 'x'); // "afix"
	if (dorefs) {
		rad++;
	}
	if (rad[0] == '?' || (*rad && rad[1] == '?')) {
		r_cons_cmd_help (core->cons, help_msg_aflm);
		return 0;
	}
	R_RETURN_VAL_IF_FAIL (core && core->anal, 0);
	if (*rad == 'J') {
		return fcn_info_json (core, input);
	}
	if (r_list_empty (core->anal->fcns)) {
		if (*rad == 'j') {
			r_cons_println (core->cons, "[]");
		}
		return 0;
	}
	if (*rad == '.') {
		RList *fcns = r_anal_get_functions_in (core->anal, core->addr);
		if (!fcns || r_list_empty (fcns)) {
			R_LOG_ERROR ("No functions at current address");
			r_list_free (fcns);
			return -1;
		}
		fcn_list_default (core, fcns, false, dorefs);
		r_list_free (fcns);
		return 0;
	}

	// metadata is now computed lazily

	const char *name = input;
	ut64 addr = core->addr;
	if (R_STR_ISNOTEMPTY (input)) {
		name = input + 1;
		addr = r_num_math (core->num, name);
	}

	RList *fcns = r_list_newf (NULL);
	if (!fcns) {
		return -1;
	}
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (core->anal->fcns, iter, fcn) {
		if (!input || r_anal_function_contains (fcn, addr) || (!strcmp (name, fcn->name))) {
			r_list_append (fcns, fcn);
		}
	}

	// Use afls[asn] to sort by address, size or name, dont sort it here .. r_list_sort (fcns, &cmpfcn);
	switch (rad[0]) {
	case '+':
		r_core_anal_fcn_list_size (core);
		break;
	case '=': { // afl=
		r_list_sort (fcns, cmpaddr);
		RList *flist = r_list_newf ((RListFree) r_listinfo_free);
		if (!flist) {
			r_list_free (fcns);
			return -1;
		}
		ls_foreach (fcns, iter, fcn) {
			RInterval inter = {r_anal_function_min_addr (fcn), r_anal_function_linear_size (fcn) };
			char *fcn_name = r_core_anal_fcn_name (core, fcn);
			char *bitstr = sdb_itoa (fcn->bits, 10, temp, sizeof (temp));
			RListInfo *info = r_listinfo_new (fcn_name, inter, inter, -1, bitstr);
			free (fcn_name);
			if (!info) {
				break;
			}
			RFlagItem *fi = r_flag_get_in (core->flags, fcn->addr);
			if (fi) {
				const RFlagItemMeta *fim = r_flag_get_meta (core->flags, fi->id);
				if (fim && fim->color) {
					info->color = r_cons_pal_parse (core->cons, fim->color, NULL);
				}
			}
			r_list_append (flist, info);
		}
		RTable *table = r_core_table_new (core, "functions");
		r_table_visual_list (table, flist, core->addr, core->blocksize,
			r_cons_get_size (core->cons, NULL), r_config_get_i (core->config, "scr.color"));
		char *s = r_table_tostring (table);
		r_cons_printf (core->cons, "\n%s\n", s);
		free (s);
		r_table_free (table);
		r_list_free (flist);
		break;
		}
	case ',': // "afl," "afl,j"
	case 't': // "aflt" "afltj"
		if (rad[1] == 'j') {
			fcn_list_table (core, r_str_trim_head_ro (rad + 2), 'j');
		} else {
			fcn_list_table (core, r_str_trim_head_ro (rad + 1), rad[1]);
		}
		break;
	case 'l': // "afll" "afllj"
		if (rad[1] == 'j') {
			fcn_list_verbose_json (core, fcns);
		} else {
			const char *sp = strchr (rad, ' ');
			fcn_list_verbose (core, fcns, sp? sp + 1: NULL);
		}
		break;
	case 'q':
		if (rad[1] == 'j') {
			fcn_list_json (core, fcns, true, dorefs);
		} else {
			fcn_list_default (core, fcns, true, dorefs);
		}
		break;
	case 'j':
		fcn_list_json (core, fcns, false, dorefs);
		break;
	case '*':
		fcn_list_detail (core, fcns);
		break;
	case 'n':
		fcn_list_names (core, fcns);
		break;
	case 'm': // "aflm"
		{
			bool uniq = false;
			bool here = false;
			bool recursive = false;
			char mode = 0;
			int i;
			for (i = 0; i < 2; i++) {
				if (!rad[1 + i]) {
					break;
				}
				switch (rad[1 + i]) {
				case 'u': uniq = true; break;
				case '.': here = true; break;
				case 'r': recursive = true; break;
				case 'c':
				case 'j':
				case 'q':
					  mode = rad[1 + i];
					  break;
				}
			}
			fcn_print_makestyle (core, fcns, mode, uniq, recursive, here);
			break;
		}
	case 1:
		fcn_list_legacy (core, fcns, dorefs);
		break;
	default:
		fcn_list_default (core, fcns, false, dorefs);
		break;
	}
	r_list_free (fcns);
	return 0;
}

static RList *recurse(RCore *core, RAnalBlock *from, RAnalBlock *dest);

static RList *recurse_bb(RCore *core, ut64 addr, RAnalBlock *dest) {
	RAnalBlock *bb = r_anal_bb_from_offset (core->anal, addr);
	if (bb == dest) {
		R_LOG_ERROR ("path found!");
		return NULL;
	}
	return recurse (core, bb, dest);
}

static RList *recurse(RCore *core, RAnalBlock *from, RAnalBlock *dest) {
	recurse_bb (core, from->jump, dest);
	recurse_bb (core, from->fail, dest);
	return NULL;
}

typedef struct {
	int count;
	RVecRegState reg_set;
	bool argonly;
	RAnalFunction *fcn;
	RCore *core;
	ut8 *buf;
	size_t buf_size;
	HtUU *clobbers;
	RRegItem *arg_regs[R_ANAL_CC_MAXARG * 2];
	ut64 clobber_budget;
	ut64 unknown_clobbers;
	// argclob answers per callee calling convention, the caller one is fixed
	char *argclob_cc[4];
	ut64 argclob_mask[4];
	int argclob_count;
} BlockRecurseCtx;

// Reuse decoded block summaries; hash bytes once per callee, never decode them here.
static ut64 callee_regmask(BlockRecurseCtx *ctx, ut64 addr, int depth) {
	RAnal *anal = ctx->core->anal;
	bool found = false;
	ut64 mask = ctx->clobbers? ht_uu_find (ctx->clobbers, addr, &found): UT64_MAX;
	if (found || !ctx->clobbers) {
		return mask;
	}
	ht_uu_insert (ctx->clobbers, addr, UT64_MAX);
	RAnalFunction *fcn = r_anal_get_function_at (anal, addr);
	if (!fcn || depth > 8 || RVecAnalBlockPtr_empty (&fcn->bbs)
			|| (fcn->bits && fcn->bits != anal->config->bits)
			|| !fcn->callconv || strcmp (fcn->callconv, ctx->fcn->callconv)) {
		return UT64_MAX;
	}
	mask = ctx->unknown_clobbers;
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		RAnalRegUsage *usage = r_anal_block_reg_usage (bb, NULL);
		if (!usage || usage->unknown || usage->addr != bb->addr || usage->size != bb->size
				|| !bb->size || bb->size > ctx->clobber_budget || r_cons_is_breaked (ctx->core->cons)
				|| (bb->fail != UT64_MAX && !r_anal_function_contains (fcn, bb->fail))
				|| (bb->jump == UT64_MAX && bb->fail == UT64_MAX
					&& usage->last_type != R_ANAL_OP_TYPE_RET && usage->last_type != R_ANAL_OP_TYPE_JMP)) {
			return UT64_MAX;
		}
		ctx->clobber_budget -= bb->size;
		ut8 *buf = malloc (bb->size);
		if (!buf) {
			return UT64_MAX;
		}
		bool valid = r_io_read_at (ctx->core->io, bb->addr, buf, bb->size)
			&& r_hash_xxhash (buf, bb->size) == usage->hash;
		free (buf);
		if (!valid) {
			return UT64_MAX;
		}
		size_t index;
		for (index = r_bitmap_find_next_set (usage->writes, 0); index != SIZE_MAX;
				index = r_bitmap_find_next_set (usage->writes, index + 1)) {
			RRegItem *reg = r_reg_index_get (anal->reg, index);
			int i;
			for (i = 0; i < R_ARRAY_SIZE (ctx->arg_regs); i++) {
				RRegItem *arg = ctx->arg_regs[i];
				if (!arg || !reg || arg->offset < 0 || reg->offset < 0
						|| (arg->arena == reg->arena && arg->offset < reg->offset + reg->size
							&& reg->offset < arg->offset + arg->size)) {
					mask |= 1ULL << i;
				}
			}
		}
		RAnalRef *call;
		R_VEC_FOREACH (&usage->calls, call) {
			if (call->type == R_ANAL_REF_TYPE_CALL || !r_anal_function_contains (fcn, call->addr)) {
				mask |= callee_regmask (ctx, call->addr, depth + 1);
			}
		}
	}
	ht_uu_update (ctx->clobbers, addr, mask);
	return mask;
}

static ut64 argclob_mask(BlockRecurseCtx *ctx, const char *fcncc, const char *cc) {
	int i;
	for (i = 0; i < ctx->argclob_count; i++) {
		const char *cached = ctx->argclob_cc[i];
		if (cached == cc || (cached && cc && !strcmp (cached, cc))) {
			return ctx->argclob_mask[i];
		}
	}
	RAnal *anal = ctx->core->anal;
	const int max_count = r_anal_cc_max_arg (anal, fcncc);
	ut64 mask = 0;
	for (i = 0; i < R_ARRAY_SIZE (ctx->arg_regs); i++) {
		if ((i < max_count || i >= R_ANAL_CC_MAXARG) && r_anal_cc_argclob (anal, fcncc, i, cc)) {
			mask |= 1ULL << i;
		}
	}
	if (ctx->argclob_count < R_ARRAY_SIZE (ctx->argclob_cc)) {
		ctx->argclob_cc[ctx->argclob_count] = cc? strdup (cc): NULL;
		ctx->argclob_mask[ctx->argclob_count] = mask;
		ctx->argclob_count++;
	}
	return mask;
}

static void apply_call_regsets(BlockRecurseCtx *ctx, RAnalOp *op, int *reg_set) {
	RAnal *anal = ctx->core->anal;
	const char *fcncc = r_anal_function_cc (ctx->fcn);
	if (!fcncc) {
		return;
	}
	const char *cc = r_anal_call_convention (anal, op);
	const int type = op->type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND;
	ut64 mask = type == R_ANAL_OP_TYPE_CALL? callee_regmask (ctx, op->jump, 0): UT64_MAX;
	mask &= argclob_mask (ctx, fcncc, cc);
	int i;
	for (i = 0; i < R_ARRAY_SIZE (ctx->arg_regs); i++) {
		if (mask & (1ULL << i)) {
			reg_set[i < R_ANAL_CC_MAXARG? i: R_ANAL_CC_FPSLOT_BASE + i - R_ANAL_CC_MAXARG] = 2;
		}
	}
}

static void walk_rarg_op(BlockRecurseCtx *ctx, RAnalOp *op, int *reg_set) {
	r_anal_extract_rarg (ctx->core->anal, op, ctx->fcn, reg_set, &ctx->count);
	int optype = op->type & R_ANAL_OP_TYPE_MASK;
	if (optype == R_ANAL_OP_TYPE_CALL || optype == R_ANAL_OP_TYPE_CCALL
			|| optype == R_ANAL_OP_TYPE_UCALL || optype == R_ANAL_OP_TYPE_UCCALL) {
		int pop = ctx->fcn->stack == INT_MAX? 0: r_anal_call_stack_pop (ctx->core->anal, op);
		if (pop > 0) {
			ctx->fcn->stack -= pop;
			if (op->stackop == R_ANAL_STACK_INC && op->stackptr > 0) {
				ctx->fcn->stack -= op->stackptr;
			}
		}
		apply_call_regsets (ctx, op, reg_set);
	}
}

static bool anal_block_on_exit(RAnalBlock *bb, BlockRecurseCtx *ctx) {
	size_t length = RVecRegState_length (&ctx->reg_set);
	if (length < 2) {
		RVecRegState_clear (&ctx->reg_set);
		return false;
	}
	AnalRegState *parent = RVecRegState_at (&ctx->reg_set, length - 2);
	AnalRegState *current = RVecRegState_last (&ctx->reg_set);
	size_t i;
	for (i = 0; i < R_ANAL_CC_REGSET_SIZE; i++) {
		if (!(parent->regs[i] & 3) && (current->regs[i] & 3) == 1) {
			parent->regs[i] |= 1;
		}
	}
	RVecRegState_pop_back (&ctx->reg_set);
	return true;
}

static bool anal_block_cb(RAnalBlock *bb, BlockRecurseCtx *ctx) {
	if (r_cons_is_breaked (ctx->core->cons)) {
		return false;
	}
	if (bb->size < 1 || bb->size > ctx->core->anal->opt.bb_max_size) {
		return true;
	}
	if (bb->size > ctx->buf_size) {
		ut8 *tmp = realloc (ctx->buf, bb->size);
		if (!tmp) {
			return false;
		}
		ctx->buf = tmp;
		ctx->buf_size = bb->size;
	}
	ut8 *buf = ctx->buf;
	if (!r_io_read_at (ctx->core->io, bb->addr, buf, bb->size)) {
		return false;
	}
	// Skip huge zero-filled blocks.
	const ut8 zeros[8] = { 0 };
	if (bb->size > 1024 && !memcmp (buf, zeros, sizeof (zeros))) {
		return false;
	}
	RAnalRegUsage *usage = r_anal_block_reg_usage (bb, NULL);
	ut32 hash = r_hash_xxhash (buf, bb->size);
	bool record_usage = !usage || usage->addr != bb->addr || usage->size != bb->size || usage->hash != hash;
	AnalRegState *parent = RVecRegState_last (&ctx->reg_set);
	if (!parent) {
		return false;
	}
	AnalRegState state = *parent;
	AnalRegState *current = RVecRegState_emplace_back (&ctx->reg_set);
	if (!current) {
		return false;
	}
	*current = state;
	int *reg_set = current->regs;
	RCore *core = ctx->core;
	RAnalFunction *fcn = ctx->fcn;
	fcn->stack = bb->parent_stackptr;
	const int mask = R_ARCH_OP_MASK_ESIL | R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_HINT;
	ut64 pos = 0;
	RAnalOp delayed;
	int delayed_slots = 0;
	int i;
	for (i = 0; i < bb->ninstr && pos < bb->size && !r_cons_is_breaked (core->cons); i++) {
		RAnalOp op;
		int size = r_anal_op (core->anal, &op, bb->addr + pos, buf + pos, bb->size - pos, mask);
		if (size < 1 || size > bb->size - pos) {
			r_anal_op_fini (&op);
			break;
		}
		if (record_usage) {
			usage = r_anal_block_reg_usage (bb, &op);
		}
		if (!ctx->argonly) {
			stack_adjust (fcn, &op);
			r_anal_extract_vars (core->anal, fcn, &op);
		}
		if (delayed_slots > 0) {
			walk_rarg_op (ctx, &op, reg_set);
			r_anal_op_fini (&op);
			if (--delayed_slots == 0) {
				walk_rarg_op (ctx, &delayed, reg_set);
				r_anal_op_fini (&delayed);
			}
		} else if (op.delay > 0) {
			delayed = op;
			delayed_slots = op.delay;
		} else {
			walk_rarg_op (ctx, &op, reg_set);
			r_anal_op_fini (&op);
		}
		pos += size;
	}
	const bool delay_pending = delayed_slots > 0;
	ut64 slot_pos = pos;
	while (delayed_slots > 0 && slot_pos < bb->size) {
		// delay slot bytes the block holds but does not count as its own instructions
		RAnalOp op;
		int size = r_anal_op (core->anal, &op, bb->addr + slot_pos, buf + slot_pos, bb->size - slot_pos, mask);
		if (size < 1 || size > bb->size - slot_pos) {
			r_anal_op_fini (&op);
			break;
		}
		walk_rarg_op (ctx, &op, reg_set);
		r_anal_op_fini (&op);
		slot_pos += size;
		delayed_slots--;
	}
	if (delay_pending) {
		walk_rarg_op (ctx, &delayed, reg_set);
		r_anal_op_fini (&delayed);
	}
	usage = r_anal_block_reg_usage (bb, NULL);
	if (usage && record_usage && pos == bb->size) {
		usage->hash = hash;
	}
	return true;
}

// the walk follows a tail jump into the blocks of its target: their arg accesses are the
// args the function hands over, but their locals belong to the target frame
static void drop_tail_target_locals(RCore *core, RAnalFunction *fcn) {
	size_t i = RVecAnalVarPtr_length (&fcn->vars);
	while (i > 0) {
		RAnalVar *var = *RVecAnalVarPtr_at (&fcn->vars, --i);
		if (var->isarg || RVecAnalVarAccess_empty (&var->accesses)) {
			continue;
		}
		bool own = false;
		RAnalVarAccess *acc;
		R_VEC_FOREACH (&var->accesses, acc) {
			if (r_anal_function_contains (fcn, fcn->addr + acc->offset)) {
				own = true;
				break;
			}
		}
		if (!own) {
			r_anal_var_delete (core->anal, var);
		}
	}
}

R_API void r_core_recover_vars(RCore *core, RAnalFunction *fcn, bool argonly) {
	R_RETURN_IF_FAIL (core && core->anal && fcn);

	// Try plugin-based variable recovery first
	if (r_anal_function_recover_vars_plugin (core->anal, fcn)) {
		r_anal_function_rename_default_args (fcn);
		return;
	}

	if (core->anal->opt.bb_max_size < 1) {
		return;
	}
	BlockRecurseCtx ctx = { .argonly = argonly, .fcn = fcn, .core = core };
	r_anal_reg_usage_check_profile (core->anal);
	ctx.clobbers = ht_uu_new0 ();
	ctx.clobber_budget = core->anal->opt.bb_max_size;
	int i;
	for (i = 0; fcn->callconv && i < R_ARRAY_SIZE (ctx.arg_regs); i++) {
		const char *loc = r_anal_cc_argloc (core->anal, fcn->callconv, i, 0, 0);
		ctx.arg_regs[i] = loc? r_reg_get (core->anal->reg, loc, -1): NULL;
		if (!ctx.arg_regs[i]) {
			ctx.unknown_clobbers |= 1ULL << i;
		}
	}
	AnalRegState state = { 0 };
	RVecRegState_push_back (&ctx.reg_set, &state);
	int saved_stack = fcn->stack;
	RAnalBlock *first_bb = r_anal_get_block_at (fcn->anal, fcn->addr);
	r_anal_block_recurse_depth_first (first_bb, (RAnalBlockCb)anal_block_cb,
		(RAnalBlockCb)anal_block_on_exit, &ctx);
	RVecRegState_fini (&ctx.reg_set);
	free (ctx.buf);
	ht_uu_free (ctx.clobbers);
	for (i = 0; i < ctx.argclob_count; i++) {
		free (ctx.argclob_cc[i]);
	}
	for (i = 0; i < R_ARRAY_SIZE (ctx.arg_regs); i++) {
		r_unref (ctx.arg_regs[i]);
	}
	fcn->stack = saved_stack;
	drop_tail_target_locals (core, fcn);
	r_anal_function_rename_default_args (fcn);
}

static bool anal_path_exists(RCore *core, ut64 from, ut64 to, RList *bbs, int depth, HtUP *state, HtUP *avoid) {
	R_RETURN_VAL_IF_FAIL (bbs, false);
	RAnalBlock *bb = r_anal_bb_from_offset (core->anal, from);

	if (depth < 0) {
		R_LOG_ERROR ("going too deep");
		return false;
	}

	if (!bb) {
		return false;
	}

	ht_up_update (state, from, bb);

	// try to find the target in the current function
	if (r_anal_block_contains (bb, to) ||
		((!ht_up_find (avoid, bb->jump, NULL) &&
			!ht_up_find (state, bb->jump, NULL) &&
			anal_path_exists (core, bb->jump, to, bbs, depth - 1, state, avoid))) ||
		((!ht_up_find (avoid, bb->fail, NULL) &&
			!ht_up_find (state, bb->fail, NULL) &&
			anal_path_exists (core, bb->fail, to, bbs, depth - 1, state, avoid)))) {
		r_list_prepend (bbs, bb);
		return true;
	}

	// find our current function
	RAnalFunction *cur_fcn = r_anal_get_fcn_in (core->anal, from, 0);

	// get call refs from current basic block and find a path from them
	if (cur_fcn) {
		RVecAnalRef *refs = r_anal_function_get_refs (cur_fcn);
		if (refs) {
			RAnalRef *refi;
			R_VEC_FOREACH (refs, refi) {
				int rt = R_ANAL_REF_TYPE_MASK (refi->type);
				if (rt == R_ANAL_REF_TYPE_CALL) {
					if (r_anal_block_contains (bb, refi->at)) {
						if ((refi->at != refi->addr) && !ht_up_find (state, refi->addr, NULL) && anal_path_exists (core, refi->addr, to, bbs, depth - 1, state, avoid)) {
							r_list_prepend (bbs, bb);
							RVecAnalRef_free (refs);
							return true;
						}
					}
				}
			}
		}
		RVecAnalRef_free (refs);
	}

	return false;
}

static RList *anal_graph_to(RCore *core, ut64 addr, int depth, HtUP *avoid, HtUP *tried) {
	RAnalFunction *cur_fcn = r_anal_get_fcn_in (core->anal, core->addr, 0);
	RList *list = r_list_new ();
	HtUP *state = ht_up_new0 ();

	if (!list || !state || !cur_fcn || depth < 0) {
		r_list_free (list);
		ht_up_free (state);
		return NULL;
	}


	// forward search
	if (anal_path_exists (core, core->addr, addr, list, depth - 1, state, avoid)) {
		ht_up_free (state);
		return list;
	}

	// backward search
	RVecAnalRef *xrefs = r_anal_xrefs_get (core->anal, cur_fcn->addr);
	if (xrefs) {
		RAnalRef *xref;
		R_VEC_FOREACH (xrefs, xref) {
			int rt = R_ANAL_REF_TYPE_MASK (xref->type);
			// walk every call site only once, the callgraph may contain cycles
			if (rt == R_ANAL_REF_TYPE_CALL && ht_up_insert (tried, xref->addr, NULL)) {
				ut64 offset = core->addr;
				core->addr = xref->addr;
				r_list_free (list);
				list = anal_graph_to (core, addr, depth - 1, avoid, tried);
				core->addr = offset;
				if (list && r_list_length (list)) {
					RVecAnalRef_free (xrefs);
					ht_up_free (state);
					return list;
				}
			}
		}
	}

	RVecAnalRef_free (xrefs);
	ht_up_free (state);
	r_list_free (list);
	return NULL;
}

R_API RList* r_core_anal_graph_to(RCore *core, ut64 addr, int n) {
	int depth = r_config_get_i (core->config, "anal.graph_depth");
	RList *path, *paths = r_list_new ();
	HtUP *avoid = ht_up_new0 ();
	while (n) {
		HtUP *tried = ht_up_new0 ();
		path = anal_graph_to (core, addr, depth, avoid, tried);
		ht_up_free (tried);
		if (path) {
			r_list_append (paths, path);
			if (r_list_length (path) >= 2) {
				RAnalBlock *last = r_list_get_n (path, r_list_length (path) - 2);
				ht_up_update (avoid, last->addr, last);
				n--;
				continue;
			}
		}
		// no more path found
		break;
	}
	ht_up_free (avoid);
	return paths;
}

R_API bool r_core_anal_graph(RCore *core, ut64 addr, int opts) {
	ut64 from = r_config_get_i (core->config, "graph.from");
	ut64 to = r_config_get_i (core->config, "graph.to");
	const char *font = r_config_get (core->config, "graph.font");
	int is_json_format_disasm = opts & R_CORE_ANAL_JSON_FORMAT_DISASM;

	GraphOptions go = {0};
	go.opts = opts;
	RCons *cons = core->cons;
	go.is_json = opts & R_CORE_ANAL_JSON;
	go.is_keva = opts & R_CORE_ANAL_KEYVALUE;
	go.is_html = core->cons->context->is_html;
	go.is_star = opts & R_CORE_ANAL_STAR;
	go.pal_jump = palColorFor (cons, "graph.true");
	go.pal_fail = palColorFor (cons, "graph.false");
	go.pal_trfa = palColorFor (cons, "graph.trufae");
	go.pal_curr = palColorFor (cons, "graph.current");
	go.pal_traced = palColorFor (cons, "graph.traced");
	go.pal_box4 = palColorFor (cons, "graph.box4");

	RAnalFunction *fcni;
	RListIter *iter;
	int nodes = 0;
	PJ *pj = NULL;

	if (!addr) {
		addr = core->addr;
	}
	if (r_list_empty (core->anal->fcns)) {
		return false;
	}
	RConfigHold *hc = r_config_hold_new (core->config);
	if (!hc) {
		return false;
	}

	r_config_hold (hc, "asm.lines", "asm.bytes", "asm.dwarf", NULL);
	//opts |= R_CORE_ANAL_GRAPHBODY;
	r_config_set_i (core->config, "asm.lines", 0);
	r_config_set_i (core->config, "asm.dwarf", 0);
	if (!is_json_format_disasm) {
		r_config_hold (hc, "asm.bytes", NULL);
		r_config_set_i (core->config, "asm.bytes", 0);
	}
	if (!go.is_html && !go.is_json && !go.is_keva && !go.is_star) {
		const char *gv_edge = r_config_get (core->config, "graph.gv.edge");
		const char *gv_node = r_config_get (core->config, "graph.gv.node");
		const char *gv_spline = r_config_get (core->config, "graph.gv.spline");
		const char *gv_grph = r_config_get (core->config, "graph.gv.graph");
		if (R_STR_ISEMPTY (gv_edge)) {
			gv_edge = "arrowhead=\"normal\"";
		}
		if (R_STR_ISEMPTY (gv_node)) {
			gv_node = "fillcolor=white style=filled shape=box";
		}
		if (R_STR_ISEMPTY (gv_spline)) {
			gv_spline = "splines=\"ortho\"";
		}
		if (R_STR_ISEMPTY (gv_grph)) {
			gv_grph = "bgcolor=azure";
		}
		r_cons_printf (core->cons, "digraph code {\n"
			"\tgraph [fontsize=8 fontname=\"%s\" %s %s];\n"
			"\tnode [%s];\n"
			"\tedge [%s];\n", font, gv_grph, gv_spline, gv_node, gv_edge);
	}
	if (go.is_json) {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	// collect addresses first, cmd.bbgraph can delete functions
	RVecUT64 fcn_addrs;
	RVecUT64_init (&fcn_addrs);
	r_list_foreach (core->anal->fcns, iter, fcni) {
		if (fcni->type & (R_ANAL_FCN_TYPE_SYM | R_ANAL_FCN_TYPE_FCN |
						  R_ANAL_FCN_TYPE_LOC | R_ANAL_FCN_TYPE_INT) &&
			(addr == UT64_MAX || r_anal_get_fcn_in (core->anal, addr, 0) == fcni)) {
			if (addr == UT64_MAX && (from != UT64_MAX && to != UT64_MAX)) {
				if (fcni->addr < from || fcni->addr > to) {
					continue;
				}
			}
			ut64 *slot = RVecUT64_emplace_back (&fcn_addrs);
			if (slot) {
				*slot = fcni->addr;
			}
			if (addr != UT64_MAX) {
				break;
			}
		}
	}
	ut64 *fcn_addr;
	R_VEC_FOREACH (&fcn_addrs, fcn_addr) {
		fcni = r_anal_get_function_at (core->anal, *fcn_addr);
		if (fcni) {
			r_anal_function_sort_blocks (fcni);
			nodes += core_anal_graph_nodes (core, fcni, &go, pj);
		}
	}
	RVecUT64_fini (&fcn_addrs);
	if (!nodes) {
		if (!go.is_html && !go.is_json && !go.is_keva) {
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, addr, 0);
			if (go.is_star) {
				char *name = get_title (fcn ? fcn->addr: addr);
				r_cons_printf (core->cons, "agn %s;", name);
			} else {
				r_cons_printf (core->cons, "\t\"0x%08"PFMT64x"\";\n", fcn? fcn->addr: addr);
			}
		}
	}
	if (!go.is_keva && !go.is_html && !go.is_json && !go.is_star && !is_json_format_disasm) {
		r_cons_printf (core->cons, "}\n");
	}
	if (go.is_json) {
		pj_end (pj);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	}
	r_config_hold_restore (hc);
	r_config_hold_free (hc);
	// free GraphOptions
	free (go.pal_jump);
	free (go.pal_fail);
	free (go.pal_trfa);
	free (go.pal_curr);
	free (go.pal_traced);
	free (go.pal_box4);
	return true;
}

static bool core_anal_followptr(RCore *core, RAnal *anal, RefSearch *listing, int type, ut64 at, ut64 ptr, ut64 ref, int depth) {
	// anal.followptr
	// SLOW Operation try to reduce as much as possible
	if (listing? ptr == UT64_MAX: !ptr) {
		return false;
	}
	if (listing? refsearch_matches (listing, ptr): ref == UT64_MAX || ptr == ref) {
		if (listing) {
			return refsearch_emit_match (listing, at, ptr, type);
		}
		r_anal_xrefs_set (anal, at, ptr, type);
		return true;
	}
	if (depth < 0 || (listing && refsearch_stopped (listing))) {
		return false;
	}
	const ut32 wordsize = (int)(anal->config->bits / 8);
	ut64 dataptr;
	if (!r_io_read_i (core->io, ptr, &dataptr, wordsize, false)) {
		// R_LOG_ERROR ("core_anal_followptr: Cannot read word at destination");
		return false;
	}
	return core_anal_followptr (core, anal, listing, type, at, dataptr, ref, depth - 1);
}

static bool opiscall(RCore *core, RAnalOp *aop, ut64 addr, const ut8* buf, int len, int arch) {
	switch (arch) {
	case R2_ARCH_ARM64:
		aop->size = 4;
		// addr should be aligned by 4 in aarch64
		if (addr % 4) {
			char diff = addr % 4;
			addr = addr - diff;
			buf = buf - diff;
		}
		// if is not bl do not analyze. the top byte also holds the two high
		// bits of imm26, so it is 0x94-0x97 (backward or beyond +64MB)
		if ((buf[3] & 0xfc) == 0x94 && r_anal_op (core->anal, aop, addr, buf, len, R_ARCH_OP_MASK_BASIC)) {
			ut32 ot = aop->type;
			int os = aop->size;
			r_anal_op_fini (aop);
			aop->type = ot;
			aop->size = os;
			switch (ot & R_ANAL_OP_TYPE_MASK) {
			case R_ANAL_OP_TYPE_CALL:
			case R_ANAL_OP_TYPE_CCALL:
				return true;
			}
		}
		break;
	default:
		aop->size = 1;
		if (r_anal_op (core->anal, aop, addr, buf, len, R_ARCH_OP_MASK_BASIC)) {
			switch (aop->type & R_ANAL_OP_TYPE_MASK) {
			case R_ANAL_OP_TYPE_CALL:
			case R_ANAL_OP_TYPE_CCALL:
				r_anal_op_fini (aop);
				return true;
			}
		}
		r_anal_op_fini (aop);
		break;
	}
	return false;
}

static RAnalRefType search_op_type(const RAnalOp *op, bool listing) {
	switch (op->type) {
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CJMP:
		return listing? R_ANAL_REF_TYPE_CODE: R_ANAL_REF_TYPE_CALL;
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_CCALL:
	case R_ANAL_OP_TYPE_UCALL:
	case R_ANAL_OP_TYPE_ICALL:
	case R_ANAL_OP_TYPE_RCALL:
	case R_ANAL_OP_TYPE_IRCALL:
	case R_ANAL_OP_TYPE_UCCALL:
		return R_ANAL_REF_TYPE_CALL;
	case R_ANAL_OP_TYPE_UCJMP:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_IJMP:
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_IRJMP:
	case R_ANAL_OP_TYPE_MJMP:
		return R_ANAL_REF_TYPE_JUMP;
	default:
		return R_ANAL_REF_TYPE_DATA;
	}
}

static bool search_op_refs(RCore *core, RAnal *anal, RefSearch *listing, const RAnalOp *op, RAnalRefType type, ut64 at, ut64 ref, int depth) {
	if (type == R_ANAL_REF_TYPE_DATA) {
		return op->ptr != UT64_MAX && core_anal_followptr (core, anal, listing, type, at, op->ptr, ref, depth);
	}
	const bool indirect = op->type != R_ANAL_OP_TYPE_JMP && op->type != R_ANAL_OP_TYPE_CJMP
		&& op->type != R_ANAL_OP_TYPE_CALL && op->type != R_ANAL_OP_TYPE_CCALL;
	if (indirect && (!listing || !listing->seen) && op->ptr != UT64_MAX
			&& core_anal_followptr (core, anal, listing, type, at, op->ptr, ref, 1)) {
		return true;
	}
	if (listing) {
		return refsearch_emit (listing, at, op->jump, type);
	}
	return op->jump != UT64_MAX && core_anal_followptr (core, anal, NULL, type, at, op->jump, ref, 0);
}

// TODO(maskray) RAddrInterval API
#define OPSZ 8
static int core_anal_search(RCore *core, ut64 from, ut64 to, ut64 ref, int mode, RVecRefSearchAddr *call_targets) {
	if (!ref) {
		R_LOG_ERROR ("Null reference search is not supported");
		return -1;
	}
	ut8 *buf = (ut8 *)malloc (core->blocksize);
	if (!buf) {
		return -1;
	}
	int ptrdepth = r_config_get_i (core->config, "anal.ptrdepth");
	int i, count = 0;
	RAnalOp op = {0};
	ut64 at;
	char bckwrds, do_bckwrd_srch;
	int arch = -1;
	if (core->rasm->config->bits == 64) {
		// speedup search
		if (core->rasm->config) {
			if (r_str_startswith (core->rasm->config->arch, "arm")) {
				arch = R2_ARCH_ARM64;
			}
		}
	}
	// TODO: get current section range here or gtfo
	// ???
	// XXX must read bytes correctly
	do_bckwrd_srch = bckwrds = core->search->bckwrds;
	// backwards scans decode out of address order, so only forward scans are one stateful window
	const bool stateful = !bckwrds && core->anal->opt.stateful;
	const ut32 opmask = R_ARCH_OP_MASK_BASIC
		| (stateful? R_ARCH_OP_MASK_STATEFUL: 0);
	if (stateful && core->anal->arch->session) {
		r_arch_session_reset (core->anal->arch->session);
	}
	r_cons_break_push (core->cons, NULL, NULL);
	if (core->blocksize > OPSZ) {
		if (bckwrds) {
			if (from + core->blocksize > to) {
				at = from;
				do_bckwrd_srch = false;
			} else {
				at = to - core->blocksize;
			}
		} else {
			at = from;
		}
		while ((!bckwrds && at < to) || bckwrds) {
			R_LOG_DEBUG ("[0x%08"PFMT64x"-0x%08"PFMT64x"]", at, to);
			if (r_cons_is_breaked (core->cons)) {
				break;
			}
			size_t left = R_MIN (to - at, core->blocksize);
			// TODO: this can be probably enhanced
			if (!r_io_read_at (core->io, at, buf, left)) {
				R_LOG_ERROR ("Failed to read %" PFMTSZu " bytes at 0x%08" PFMT64x, left, at);
				break;
			}
			if (left < core->blocksize) {
				memset (buf + left, 0, core->blocksize - left);
			}
			for (i = bckwrds ? (core->blocksize - OPSZ - 1) : 0;
				 (!bckwrds && i < core->blocksize - OPSZ) ||
				 (bckwrds && i > 0); bckwrds ? i-- : i++) {
				// TODO: honor anal.align
				if (r_cons_is_breaked (core->cons)) {
					break;
				}
				switch (mode) {
				case 'c':
					if (!opiscall (core, &op, at + i, buf + i, core->blocksize - i, arch)) {
						continue;
					}
					break;
				case 'r':
				case 'w':
				case 'x':
					r_anal_op_fini (&op);
					r_anal_op (core->anal, &op, at + i, buf + i, core->blocksize - i, opmask);
					const int mask = (mode == 'r') ? 1 : mode == 'w' ? 2: mode == 'x' ? 4: 0;
					if (op.direction == mask) {
						i += op.size;
					}
					r_anal_op_fini (&op);
					continue;
				case 'a':
				default:
					r_anal_op_fini (&op);
					if (!r_anal_op (core->anal, &op, at + i, buf + i, core->blocksize - i, opmask)) {
						r_anal_op_fini (&op);
						continue;
					}
				}
				const RAnalRefType type = search_op_type (&op, false);
				if (call_targets) {
					const size_t index = RVecRefSearchAddr_lower_bound (call_targets, &op.jump, refsearch_addr_cmp);
					const ut64 *target = RVecRefSearchAddr_at (call_targets, index);
					if (target && *target == op.jump) {
						count += r_anal_xrefs_set (core->anal, at + i, op.jump, type);
					}
				} else {
					count += search_op_refs (core, core->anal, NULL, &op, type, at + i, ref, ptrdepth);
				}
				if (op.size < 1) {
					op.size = 1;
				}
				i += op.size - 1;
				r_anal_op_fini (&op);
			}
			if (bckwrds) {
				if (!do_bckwrd_srch) {
					break;
				}
				if (at > from + core->blocksize - OPSZ) {
					at -= core->blocksize;
				} else {
					do_bckwrd_srch = false;
					at = from;
				}
			} else {
				at += core->blocksize - OPSZ;
			}
		}
	} else {
		R_LOG_ERROR ("block size too small");
	}
	r_cons_break_pop (core->cons);
	free (buf);
	r_anal_op_fini (&op);
	return count;
}

R_API int r_core_anal_search(RCore *core, ut64 from, ut64 to, ut64 ref, int mode) {
	R_RETURN_VAL_IF_FAIL (core, -1);
	return core_anal_search (core, from, to, ref, mode, NULL);
}

R_IPI int r_core_anal_search_calls(RCore *core, ut64 from, ut64 to, RVecRefSearchAddr *targets) {
	return core_anal_search (core, from, to, UT64_MAX, 'c', targets);
}

typedef struct {
	RAnal anal;
	RArch arch;
	const char *arch_name;
	int maxop;
} RefSearchDecoder;

static bool refsearch_decoder_init(RefSearchDecoder *decoder, RCore *core, bool registers) {
	// Borrow analysis data and give the listing its own decoder session.
	RAnal *live = core->anal;
	decoder->anal = *live;
	decoder->arch = *live->arch;
	decoder->arch_name = live->config->arch;
	decoder->anal.arch = &decoder->arch;
	decoder->anal.config = decoder->arch.cfg = r_arch_config_clone (live->config);
	decoder->anal.coreb.archBits = NULL;
	decoder->anal.coreb.setArchBits = NULL;
	decoder->anal.reg = registers? r_reg_clone (live->reg): NULL;
	decoder->arch.session = live->arch->session
		? r_arch_session (&decoder->arch, decoder->arch.cfg, live->arch->session->plugin): NULL;
	decoder->maxop = r_arch_info (&decoder->arch, R_ARCH_INFO_MAXOP_SIZE);
	return decoder->arch.session && (!registers || decoder->anal.reg);
}

static void refsearch_decoder_fini(RefSearchDecoder *decoder) {
	r_unref (decoder->arch.session);
	r_unref (decoder->arch.cfg);
	r_reg_free (decoder->anal.reg);
}

static int refsearch_decoder_at(RefSearchDecoder *decoder, RCore *core, ut64 addr, REsil *esil) {
	if (core->fixedarch && core->fixedbits) {
		return 0;
	}
	int bits = core->anal->config->bits;
	const char *arch = core->anal->config->arch;
	r_core_arch_bits_at (core, addr, &bits, &arch);
	RArchConfig *cfg = decoder->arch.cfg;
	const bool new_arch = strcmp (arch, decoder->arch_name);
	if (new_arch || bits != cfg->bits) {
		if (esil) {
			r_arch_esilcb (&decoder->arch, esil, R_ARCH_ESIL_ACTION_FINI);
		}
		r_arch_config_set_bits (cfg, bits);
		if (new_arch) {
			r_arch_config_use (cfg, arch);
			const RArchSession *live = core->anal->arch->session;
			const char *plugin = !strcmp (arch, core->anal->config->arch)? live->plugin->meta.name: arch;
			r_arch_use (&decoder->arch, cfg, plugin);
		}
		if (!decoder->arch.session) {
			return -1;
		}
		decoder->arch_name = arch;
		r_arch_config_use (cfg, decoder->arch.session->plugin->arch);
		cfg->codealign = r_arch_info (&decoder->arch, R_ARCH_INFO_CODE_ALIGN);
		decoder->maxop = r_arch_info (&decoder->arch, R_ARCH_INFO_MAXOP_SIZE);
		if (esil) {
			r_anal_set_reg_profile (&decoder->anal, NULL);
			r_arch_esilcb (&decoder->arch, esil, R_ARCH_ESIL_ACTION_INIT);
			esil->addrmask = core_esil_addr_mask (core->config, &decoder->arch);
		}
		return 1;
	}
	return 0;
}

static bool refsearch_arm64_calls(const RefSearchDecoder *decoder) {
	const RArchConfig *cfg = decoder->arch.cfg;
	return cfg->bits == 64 && cfg->codealign == 4 && !R_ARCH_CONFIG_IS_BIG_ENDIAN (cfg)
		&& !strcmp (decoder->arch.session->plugin->meta.name, "arm");
}

static inline bool refsearch_arm64_call(RefSearch *search, ut64 at, const ut8 *buf) {
	const ut32 word = r_read_le32 (buf);
	if ((word & 0xfc000000) == 0x94000000) {
		refsearch_emit (search, at, refsearch_arm64_branch_target (word, at), R_ANAL_REF_TYPE_CALL);
	}
	// Let the decoder handle register branches, including authenticated calls.
	return (word & 0xfe000000) != 0xd6000000;
}

R_IPI void r_core_ref_search(RCore *core, RefSearch *search, ut64 from, ut64 to, int mode) {
	RefSearchDecoder decoder;
	if (!refsearch_decoder_init (&decoder, core, false)) {
		refsearch_decoder_fini (&decoder);
		search->failed = true;
		return;
	}
	const int direction = mode == 'r'? R_ANAL_OP_DIR_READ: mode == 'w'? R_ANAL_OP_DIR_WRITE
		: mode == 'x'? R_ANAL_OP_DIR_EXEC: 0;
	const bool backwards = core->search->bckwrds;
	const int depth = r_config_get_i (core->config, "anal.ptrdepth");
	const RAnalOpMask mask = R_ARCH_OP_MASK_BASIC
		| (!backwards && decoder.anal.opt.stateful? R_ARCH_OP_MASK_STATEFUL: 0);
	bool arm64_calls = mode == 'c' && refsearch_arm64_calls (&decoder);
	ut64 at = backwards? to - 1: from;
	ut64 start = at, end = at;
	int capacity = 0;
	ut8 *buf = NULL;
	while (at >= from && at < to && !refsearch_stopped (search) && !r_cons_is_breaked (core->cons)) {
		const int changed = refsearch_decoder_at (&decoder, core, at, NULL);
		if (changed < 0) {
			search->failed = true;
			break;
		}
		if (changed && mode == 'c') {
			arm64_calls = refsearch_arm64_calls (&decoder);
		}
		const int need = R_MIN ((ut64)decoder.maxop, to - at);
		if (at < start || at >= end || end - at < need) {
			const int size = R_MAX (core->blocksize, need);
			if (size > capacity) {
				ut8 *next = realloc (buf, size);
				if (!next) {
					search->failed = true;
					break;
				}
				buf = next;
				capacity = size;
			}
			start = backwards? at - R_MIN (at - from, (ut64)(size - need)): at;
			end = start + R_MIN ((ut64)size, to - start);
			if (!r_io_read_at (core->io, start, buf, end - start)) {
				R_LOG_ERROR ("Failed to read bytes at 0x%08"PFMT64x, start);
				search->failed = true;
				break;
			}
		}
		const ut8 *bytes = buf + (at - start);
		int step = 4;
		if (!arm64_calls || need < 4 || (at & 3) || !refsearch_arm64_call (search, at, bytes)) {
			RAnalOp op = {0};
			const int ret = r_anal_op (&decoder.anal, &op, at, bytes, need, mask);
			if (ret > 0 && ret <= need && (!direction || (op.direction & direction)
					|| (direction == R_ANAL_OP_DIR_EXEC && op.jump != UT64_MAX))) {
				RAnalRefType type = search_op_type (&op, true);
				if (mode != 'c' || type == R_ANAL_REF_TYPE_CALL) {
					search_op_refs (core, &decoder.anal, search, &op, type, at, UT64_MAX, depth);
				}
			}
			step = R_MAX (op.size, 1);
			r_anal_op_fini (&op);
		}
		if (backwards) {
			if (at == from) {
				break;
			}
			at--;
		} else {
			at += R_MIN ((ut64)step, to - at);
		}
	}
	free (buf);
	refsearch_decoder_fini (&decoder);
}

// R2R db/anal/globals
static void anal_global_access(RCore *core, const RAnalOp *op, ut64 addr, int size, ut64 value) {
	if (addr < 0x100 || (size != 1 && size != 2 && size != 4 && size != 8) || op->tlocal) {
		return;
	}
	// Dalvik field references point to metadata, not native variable storage.
	if (!strcmp (core->anal->config->arch, "dalvik")) {
		return;
	}
	RIOMap *map = r_io_map_get_at (core->io, addr);
	if (!map || !(map->sperm & R_PERM_R) || (map->sperm & R_PERM_X)
		|| (map->name && (r_str_startswith (map->name, "mem.")
			|| r_str_startswith (map->name, "stack") || r_str_startswith (map->name, "heap")
			|| !strcmp (map->name, ".got.r2")))
		|| (ut64)size > map->itv.size - (addr - map->itv.addr)) {
		return;
	}
	if (r_flag_get_by_spaces (core->flags, false, addr, "imports", NULL)) {
		return;
	}
	if (r_flag_get_by_spaces (core->flags, false, addr, "relocs", NULL)) {
		RVecRBinReloc *relocs = r_bin_get_relocs (core->bin);
		RBinReloc *reloc = relocs? r_bin_reloc_at (relocs, addr, 1): NULL;
		if (!reloc || reloc->import || reloc->is_ifunc || (reloc->symbol && reloc->symbol->is_imported)) {
			return;
		}
	}
	RAnal *anal = core->anal;
	RFlagItem *global = r_anal_global_get (anal, addr);
	if (!global) {
		r_flag_space_push (core->flags, "globals");
		RFlagItem *container = r_flag_get_at (core->flags, addr, true);
		r_flag_space_pop (core->flags);
		if (container && addr - container->addr < container->size) {
			return;
		}
	}
	r_strf_var (key, 64, "global.inferred.0x%" PFMT64x, addr);
	const char *inferred = sdb_const_get (anal->sdb, key, NULL);
	const char *current = global? r_anal_global_get_type (anal, addr): NULL;
	if (current && (!inferred || strcmp (current, inferred))) {
		return;
	}
	const char *layout = sdb_const_getf (anal->sdb, NULL, "global.layout.0x%" PFMT64x, addr);
	if (current && (sdb_const_getf (anal->sdb, NULL, "global.semantic.0x%" PFMT64x, addr)
		|| (layout && !strcmp (current, layout)))) {
		return;
	}
	if (global && !current && global->size && global->size != size) {
		return;
	}
	if (value == UT64_MAX && size == anal->config->bits / 8 && (op->direction & R_ANAL_OP_DIR_READ)) {
		if (!r_io_read_i (core->io, addr, &value, size, R_ARCH_CONFIG_IS_BIG_ENDIAN (anal->config))) {
			value = UT64_MAX;
		}
	}
	r_strf_var (integer_type, 16, "%s%d_t", op->sign? "int": "uint", size * 8);
	const char *type = integer_type;
	if (((op->family == R_ANAL_OP_FAMILY_FPU && !op->sign) || op->datatype == R_ANAL_DATATYPE_FLOAT)
		&& (size == 4 || size == 8)) {
		type = size == 4? "float": "double";
	} else if (size == anal->config->bits / 8 && value >= 0x100 && value != UT64_MAX
		&& r_io_is_valid_offset (core->io, value, R_PERM_R)) {
		type = "void *";
	}
	if (current && (global->size > size || (global->size == size
		&& (!strcmp (current, type) || (type == integer_type
			&& (!op->sign || !r_str_startswith (current, "uint"))))))) {
		return;
	}
	char *name = global? strdup (global->name): r_str_newf ("global.0x%" PFMT64x, addr);
	if (name && (global? r_anal_global_retype (anal, addr, type)
			: r_anal_global_add (anal, addr - anal->flb.f->base, type, name))) {
		sdb_set (anal->sdb, key, type, 0);
	}
	free (name);
}

static bool add_string_ref(RCore *core, ut64 xref_from, ut64 xref_to) {
	const int reftype = R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_READ;
	int len = 0;
	char str[STRSZ] = {0};
	if (xref_to == UT64_MAX || !xref_to || r_anal_get_fcn_in (core->anal, xref_to, 0)) {
		return false;
	}
	if (!xref_from || xref_from == UT64_MAX) {
		xref_from = core->anal->esil->addr;
	}
	if (is_string_at (core, xref_to, str, &len) && str[0] && len > 0) {
		r_anal_xrefs_set (core->anal, xref_from, xref_to, reftype);
		char *str_flagname = r_name_filter_dup (str);
		if (R_STR_ISNOTEMPTY (str_flagname)) {
			RFlagItem *flag = r_core_flag_get_by_spaces (core->flags, false, xref_to);
			if (!flag || !r_str_startswith (flag->name, "str.")) {
				r_flag_space_push (core->flags, R_FLAGS_FS_STRINGS);
				char *strf = r_str_newf ("str.%s", str_flagname);
				r_flag_set (core->flags, strf, xref_to, len);
				free (strf);
				r_flag_space_pop (core->flags);
			}
		}
		free (str_flagname);
		RAnalMetaItem *mi = r_meta_get_at (core->anal, xref_to, R_META_TYPE_ANY, NULL);
		if (!mi || mi->type != R_META_TYPE_STRING) {
			r_meta_set (core->anal, R_META_TYPE_STRING, xref_to, len, str);
		}
		return true;
	}
	return false;
}

typedef struct {
	RCore *core;
	PJ *pj;
	int rad;
	bool cfg_debug;
	bool cfg_anal_strings;
} XrefSearchCtx;

// R2R db/anal/mach0
static bool found_xref(const XrefSearchCtx *ctx, ut64 at, ut64 xref_to, RAnalRefType type) {
	RCore *core = ctx->core;
	// Validate the reference. If virtual addressing is enabled, we
	// allow only references to virtual addresses in order to reduce
	// the number of false positives. In debugger mode, the reference
	// must point to a mapped memory region.
	int rt = R_ANAL_REF_TYPE_MASK (type);
	if (rt == R_ANAL_REF_TYPE_NULL) {
		return false;
	}
	if (ctx->cfg_debug) {
		if (!r_debug_map_get (core->dbg, xref_to)) {
			return false;
		}
	} else if (core->io->va) {
		if (!r_io_is_valid_offset (core->io, xref_to, 0)) {
			return false;
		}
	}
	// A linear scan can land inside a string without visiting its first byte.
	if ((rt == R_ANAL_REF_TYPE_CALL || rt == R_ANAL_REF_TYPE_CODE) && r_meta_get_in (core->anal, at, R_META_TYPE_STRING)) {
		return false;
	}
	if (!ctx->rad) {
		if (ctx->cfg_anal_strings && R_ANAL_REF_TYPE_MASK (type) == R_ANAL_REF_TYPE_DATA) {
			add_string_ref (core, at, xref_to);
		} else if (ctx->cfg_anal_strings && R_ANAL_REF_TYPE_MASK (type) == R_ANAL_REF_TYPE_ICOD) {
			add_string_ref (core, at, xref_to);
		} else if (ctx->cfg_anal_strings && R_ANAL_REF_TYPE_MASK (type) == R_ANAL_REF_TYPE_STRN) {
			add_string_ref (core, at, xref_to);
		} else if (xref_to) {
			r_anal_xrefs_set (core->anal, at, xref_to, type);
		}
	} else if (ctx->rad == 'j') {
		r_strf_var (key, 32, "0x%"PFMT64x, xref_to);
		r_strf_var (value, 32, "0x%"PFMT64x, at);
		pj_ks (ctx->pj, key, value);
	} else {
		int len = 0;
		// Display in radare commands format
		char *cmd;
		switch (type) {
		case R_ANAL_REF_TYPE_ICOD: cmd = "axi"; break;
		case R_ANAL_REF_TYPE_CODE: cmd = "axc"; break;
		case R_ANAL_REF_TYPE_CALL: cmd = "axC"; break;
		case R_ANAL_REF_TYPE_DATA: cmd = "axd"; break;
		default: cmd = "ax"; break;
		}
		r_cons_printf (core->cons, "%s 0x%08"PFMT64x" 0x%08"PFMT64x"\n", cmd, xref_to, at);
		if (ctx->cfg_anal_strings && R_ANAL_REF_TYPE_MASK (type) == R_ANAL_REF_TYPE_DATA) {
			char str_flagname[STRSZ] = {0};
			if (is_string_at (core, xref_to, str_flagname, &len)) {
				ut64 str_addr = xref_to;
				r_name_filter (str_flagname, -1);
				r_cons_printf (core->cons, "'f str.%s=0x%"PFMT64x"\n", str_flagname, str_addr);
				r_cons_printf (core->cons, "Cs %d @ 0x%"PFMT64x"\n", len, str_addr);
			}
		}
	}
	return true;
}

static ut64 r_anal_perm_to_reftype(int perm) {
	// XXX we have apis in anal/xrefs.c but nothing like this
	ut64 refType = 0;
	if (perm & 1) refType |= R_ANAL_REF_TYPE_READ;
	if (perm & 2) refType |= R_ANAL_REF_TYPE_WRITE;
	if (perm & 4) refType |= R_ANAL_REF_TYPE_EXEC;
	return refType;
}

R_API int r_core_anal_search_xrefs(RCore *core, ut64 from, ut64 to, PJ *pj, int rad) {
	const bool anal_jmp_ref = r_config_get_b (core->config, "anal.jmp.ref");
	bool cfg_anal_strings = r_config_get_b (core->config, "anal.strings");
	ut64 at;
	int count = 0;
	int bsz = 4 * 4096;
	RAnalOp op = {0};

	if (from == to) {
		return -1;
	}
	if (from > to) {
		R_LOG_ERROR ("Invalid range (0x%"PFMT64x " >= 0x%"PFMT64x")", from, to);
		return -1;
	}

	const bool search_badpages = r_config_get_b (core->config, "search.badpages");
	XrefSearchCtx ctx = { core, pj, rad, r_config_get_b (core->config, "cfg.debug"), cfg_anal_strings };
	if (core->blocksize <= OPSZ) {
		R_LOG_ERROR ("block size too small");
		return -1;
	}
	ut8 *buf = malloc (bsz);
	if (!buf) {
		R_LOG_ERROR ("cannot allocate a block");
		return -1;
	}
	ut8 *block = malloc (bsz);
	if (!block) {
		R_LOG_ERROR ("cannot allocate a temp block");
		free (buf);
		return -1;
	}
	r_cons_break_push (core->cons, NULL, NULL);
	at = from;
	st64 asm_sub_varmin = r_config_get_i (core->config, "asm.sub.varmin");
	int maxopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MAXOP_SIZE);
	int minopsz = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
	int codealign = r_arch_info (core->anal->arch, R_ARCH_INFO_CODE_ALIGN);
	if (maxopsz < 1) {
		maxopsz = 4;
	}
	if (minopsz < 1) {
		minopsz = 1;
	}
	if (bsz < maxopsz) {
		// wtf
		R_LOG_ERROR ("Something is really wrong deep inside");
		free (block);
		free (buf);
		return -1;
	}
	RIORegion region;
	if (!r_io_get_region_at (core->io, &region, at)
		|| !(region.sperm & R_PERM_X)) {
		goto beach;
	}
	const bool stateful = core->anal->opt.stateful;
	const ut32 opmask = R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT
		| (stateful? R_ARCH_OP_MASK_STATEFUL: 0);
	if (stateful && core->anal->arch->session) {
		// the whole sweep is one linear decode window
		r_arch_session_reset (core->anal->arch->session);
	}
	bool in_fill = true;
	while (at < to && !r_cons_is_breaked (core->cons)) {
		ut64 i = 0;
		if (!r_itv_contain (region.itv, at)) {
			if (!r_io_get_region_at (core->io, &region, at)
				|| !(region.sperm & R_PERM_X)) {
				break;
			}
		}
		ut64 left = to - at;
		if (bsz > left) {
			bsz = left;
		}
		if (!r_io_read_at (core->io, at, buf, bsz)) {
			// TODO: use pread to stop early, io.read never fails
			break;
		}
		if (search_badpages) {
			const ut8 fill = buf[0];
			if (fill == 0xff || !fill) {
				memset (block, fill, bsz);
				if (!memcmp (buf, block, bsz)) {
					if (!in_fill && bsz != left) {
						R_LOG_DEBUG ("skipping %d bytes filled with 0x%02x at 0x%08"PFMT64x, bsz, fill, at);
					}
					in_fill = true;
					at += bsz;
					continue;
				}
			}
			in_fill = false;
		}
		(void) r_anal_op (core->anal, &op, at, buf, bsz, opmask);
		const ut64 scan_end = bsz == left? bsz: bsz - maxopsz;
		while (i < scan_end && !r_cons_is_breaked (core->cons)) {
			r_anal_op_fini (&op);
			// check if meta tells its code
			{
				ut64 size;
				RAnalMetaItem *mi = r_meta_get_at (core->anal, at + i, R_META_TYPE_ANY, &size);
				if (mi) {
					switch (mi->type) {
					case R_META_TYPE_FORMAT:
					case R_META_TYPE_DATA:
					case R_META_TYPE_STRING:
						// Metadata may span blocks. Stop at the end of the search range.
						i += R_MIN (R_MAX (size, 1), left - i);
						continue;
					default:
						break;
					}
				}
			}
			int ret = r_anal_op (core->anal, &op, at + i, buf + i, bsz - i, opmask);
			if (ret < 1) {
				R_LOG_DEBUG ("aar invalid op 0x%"PFMT64x" %d", at + i, codealign);
				i += minopsz;
				if (codealign > 1) {
					int d = (at + i) % codealign;
					if (d) {
						i += d;
					}
				}
				r_anal_op_fini (&op);
				continue;
			}
			i += ret;
			if (i > bsz) {
				// at += minopsz;
				break;
			}
			// find references
			if ((st64)op.val > asm_sub_varmin && op.val != UT64_MAX && op.val != UT32_MAX) {
				if (found_xref (&ctx, op.addr, op.val, R_ANAL_REF_TYPE_DATA)) {
					count++;
				}
			}
			// find references
			if ((op.ptr || (op.refptr > 0 && op.direction)) && op.ptr != UT64_MAX && op.ptr != UT32_MAX) {
#if 1
				const int type = core_type_by_addr (core, op.ptr);
				/// XXX R2_600. we need op.ptrdir . because op.ptr can be op[0] or op[1]
				const ut64 perm = (type == R_ANAL_REF_TYPE_STRN)? R_ANAL_OP_DIR_READ: (op.direction &= (~R_ANAL_OP_DIR_REF));
				const int reftype = type | r_anal_perm_to_reftype (perm);
#else
				const ut64 perm = op.direction &= (~R_ANAL_OP_DIR_REF);
				const int reftype = R_ANAL_REF_TYPE_DATA | r_anal_perm_to_reftype (perm);
#endif
				if (found_xref (&ctx, op.addr, op.ptr, reftype)) {
					count++;
					if (!ctx.rad && op.refptr > 0 && !(op.direction & R_ANAL_OP_DIR_EXEC)
						&& (op.type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND) != R_ANAL_OP_TYPE_LEA) {
						anal_global_access (core, &op, op.ptr, op.refptr, UT64_MAX);
					}
				}
			} else {
				// check for using reg+disp, which shouldnt be valid if op.ptr is set
				if (op.addr > 512 && op.disp > 512 && op.disp && op.disp != UT64_MAX) {
#if 0
					// TODO: experiment with this fix
					// R2R db/anal/x86_32
					const int type = core_type_by_addr (core, op.disp);
					const ut64 perm = op.direction &= (~R_ANAL_OP_DIR_REF);
					const int reftype = type | r_anal_perm_to_reftype (perm);
#else
					const int reftype = R_ANAL_REF_TYPE_DATA;
#endif
					if (found_xref (&ctx, op.addr, op.disp, reftype)) {
						count++;
					}
				}
			}
			switch (op.type) {
			case R_ANAL_OP_TYPE_JMP:
				if (anal_jmp_ref) {
					if (found_xref (&ctx, op.addr, op.jump, R_ANAL_REF_TYPE_CODE)) {
						count++;
					}
				}
				break;
			case R_ANAL_OP_TYPE_CJMP:
				if (found_xref (&ctx, op.addr, op.jump, R_ANAL_REF_TYPE_CODE)) {
					count++;
				}
				break;
			case R_ANAL_OP_TYPE_CALL:
			case R_ANAL_OP_TYPE_CCALL:
				if (found_xref (&ctx, op.addr, op.jump, R_ANAL_REF_TYPE_CALL)) {
					count++;
				}
				break;
			case R_ANAL_OP_TYPE_UJMP:
			case R_ANAL_OP_TYPE_IJMP:
			case R_ANAL_OP_TYPE_RJMP:
			case R_ANAL_OP_TYPE_IRJMP:
			case R_ANAL_OP_TYPE_MJMP:
			case R_ANAL_OP_TYPE_UCJMP:
				count++;
				if (found_xref (&ctx, op.addr, op.ptr, R_ANAL_REF_TYPE_CODE)) {
					count++;
				}
				break;
			case R_ANAL_OP_TYPE_UCALL:
			case R_ANAL_OP_TYPE_ICALL:
			case R_ANAL_OP_TYPE_RCALL:
			case R_ANAL_OP_TYPE_IRCALL:
			case R_ANAL_OP_TYPE_UCCALL:
				if (found_xref (&ctx, op.addr, op.ptr, R_ANAL_REF_TYPE_CALL)) {
					count++;
				}
				break;
			default:
				break;
			}
		}
		r_anal_op_fini (&op);
		if (!i || i >= left) {
			break;
		}
		at += i;
	}
beach:
	r_cons_break_pop (core->cons);
	free (buf);
	free (block);
	return count;
}

R_API int r_core_anal_data(RCore *core, ut64 addr, int count, int depth, int wordsize) {
	RAnalData *d;
	ut64 dstaddr = 0LL;
	ut8 *buf = core->block;
	int len = core->blocksize;
	int word = wordsize ? wordsize: core->rasm->config->bits / 8;
	char *str;
	int i, j;

	count = R_MIN (count, len);
	buf = malloc (len + 1);
	if (!buf) {
		return false;
	}
	memset (buf, 0xff, len);
	r_io_read_at (core->io, addr, buf, len);
	buf[len - 1] = 0;

	RConsPrintablePalette *pal = r_config_get_i (core->config, "scr.color")? &core->cons->context->pal: NULL;
	for (i = j = 0; j < count; j++) {
		if (i >= len) {
			r_io_read_at (core->io, addr + i, buf, len);
			buf[len] = 0;
			addr += i;
			i = 0;
			continue;
		}
		/* r_anal_data requires null-terminated buffer according to coverity */
		/* but it should not.. so this must be fixed in anal/data.c instead of */
		/* null terminating here */
		d = r_anal_data (core->anal, addr + i, buf + i, len - i, wordsize);
		if (d) {
			str = r_anal_data_tostring (d, pal);
			if (str) {
				r_cons_println (core->cons, str);
				free (str);
			}
			switch (d->type) {
			case R_ANAL_DATA_TYPE_POINTER:
				r_cons_printf (core->cons, "`- ");
				dstaddr = r_mem_get_num (buf + i, word);
				if (depth > 0) {
					r_core_anal_data (core, dstaddr, 1, depth - 1, wordsize);
				}
				i += word;
				break;
			case R_ANAL_DATA_TYPE_STRING:
				buf[len - 1] = 0;
				i += strlen ((const char*)buf + i) + 1;
				break;
			default:
				i += (d->len > 3)? d->len: word;
				break;
			}
		} else {
			i += word;
		}
		r_anal_data_free (d);
	}
	free (buf);
	return true;
}

struct block_flags_stat_t {
	ut64 step;
	ut64 from;
	RCoreAnalStats *as;
	RFlag *f;
};

static bool block_flags_stat(RFlagItem *fi, void *user) {
	struct block_flags_stat_t *u = (struct block_flags_stat_t *)user;
	int piece = (fi->addr - u->from) / u->step;
	u->as->block[piece].flags++;
	// cheap: only look up color for this piece if we don't already have one
	if (!u->as->block[piece].color && u->f) {
		const RFlagItemMeta *fim = r_flag_get_meta (u->f, fi->id);
		if (fim && fim->color) {
			u->as->block[piece].color = fim->color;
		}
	}
	return true;
}

/* core analysis stats */
/* stats --- colorful bar */
R_API RCoreAnalStats* r_core_anal_get_stats(RCore *core, ut64 from, ut64 to, ut64 step) {
	RAnalFunction *F;
	RAnalBlock  *B;
	RBinSymbol *S;
	RListIter *iter;
	RAnalBlock **iter2;
	int piece, blocks;
	ut64 at;

	if (from >= to || from == UT64_MAX || to == UT64_MAX) {
		return NULL;
	}
	if (step < 1) {
		step = 1;
	}
	const ut64 nblocks = (to - from) / step;
	if (nblocks >= ST32_MAX / sizeof (RCoreAnalStatsItem)) {
		R_LOG_ERROR ("Too many blocks");
		return NULL;
	}
	blocks = (int)nblocks;
	RCoreAnalStats *as = R_NEW0 (RCoreAnalStats);
	as->block = R_NEWS0 (RCoreAnalStatsItem, 1 + blocks);
	if (!as->block) {
		free (as);
		return NULL;
	}
	// count pieces because at += step wraps when the range ends near UT64_MAX
	for (piece = 0, at = from; piece <= blocks && at < to; piece++, at += step) {
		RIOMap *map = r_io_map_get_at (core->io, at);
		as->block[piece].perm = map
			? map->perm
			: (!core->io->va && core->io->desc ? core->io->desc->perm: 0);
	}
	// iter all flags
	struct block_flags_stat_t u = { .step = step, .from = from, .as = as, .f = core->flags };
	r_flag_foreach_range (core->flags, from, to + 1, block_flags_stat, &u);
	// iter all functions
	r_list_foreach (core->anal->fcns, iter, F) {
		if (F->addr < from || F->addr > to) {
			continue;
		}
		piece = (F->addr - from) / step;
		as->block[piece].functions++;
		ut64 fend = F->addr + r_anal_function_linear_size (F) - 1;
		ut64 last_piece = R_MIN ((fend - from) / step, blocks - 1);
		for (; piece <= last_piece; piece++) {
			as->block[piece].in_functions++;
		}
		// iter all basic blocks
		R_VEC_FOREACH (&F->bbs, iter2) {
			B = *iter2;
			if (B->addr < from || B->addr > to) {
				continue;
			}
			piece = (B->addr - from) / step;
			as->block[piece].blocks++;
		}
	}
	// iter all symbols
	RVecRBinSymbol *syms = r_bin_get_symbols_vec (core->bin);
	if (syms) R_VEC_FOREACH (syms, S) {
		if (S->vaddr < from || S->vaddr > to) {
			continue;
		}
		piece = (S->vaddr - from) / step;
		as->block[piece].symbols++;
	}
	RVecIntervalNodePtr *metas = to > from ? r_meta_get_all_intersect (core->anal, from, to - from, R_META_TYPE_ANY) : NULL;
	if (metas) {
		RIntervalNode **it;
		R_VEC_FOREACH (metas, it) {
			RIntervalNode *node = *it;
			RAnalMetaItem *mi = node->data;
			if (node->start < from || node->end > to) {
				continue;
			}
			piece = (node->start - from) / step;
			switch (mi->type) {
			case R_META_TYPE_STRING:
				as->block[piece].strings++;
				break;
			case R_META_TYPE_COMMENT:
				as->block[piece].comments++;
				break;
			default:
				break;
			}
		}
		RVecIntervalNodePtr_free (metas);
	}
	return as;
}

R_API void r_core_anal_stats_free(RCoreAnalStats *s) {
	if (s) {
		free (s->block);
		free (s);
	}
}

R_API RList* r_core_anal_cycles(RCore *core, int ccl) {
	R_RETURN_VAL_IF_FAIL (core, NULL);
	RCons *cons = core->cons;
	const bool verbose = r_config_get_b (core->config, "scr.interactive") && r_config_get_b (core->config, "scr.prompt");
	ut64 addr = core->addr;
	int depth = 0;
	RAnalOp *op = NULL;
	RAnalCycleFrame *prev = NULL;
	RAnalCycleHook *ch;
	RList *hooks = r_list_new ();
	RAnalCycleFrame *cf = r_anal_cycle_frame_new ();
	r_cons_break_push (core->cons, NULL, NULL);
	while (cf && !r_cons_is_breaked (cons)) {
		if ((op = r_core_anal_op (core, addr, R_ARCH_OP_MASK_BASIC)) && (op->cycles) && (ccl > 0)) {
			if (verbose) {
				r_cons_clear_line (cons, true, true);
			}
			addr += op->size;
			switch (op->type) {
			case R_ANAL_OP_TYPE_JMP:
				addr = op->jump;
				ccl -= op->cycles;
				if (verbose) {
					loganal (op->addr, addr, depth);
				}
				break;
			case R_ANAL_OP_TYPE_UJMP:
			case R_ANAL_OP_TYPE_MJMP:
			case R_ANAL_OP_TYPE_UCALL:
			case R_ANAL_OP_TYPE_ICALL:
			case R_ANAL_OP_TYPE_RCALL:
			case R_ANAL_OP_TYPE_IRCALL:
				ch = R_NEW0 (RAnalCycleHook);
				ch->addr = op->addr;
				if (verbose) {
					eprintf ("0x%08"PFMT64x" > ?\r", op->addr);
				}
				ch->cycles = ccl;
				r_list_append (hooks, ch);
				ch = NULL;
				while (!ch && cf) {
					ch = r_list_pop (cf->hooks);
					if (ch) {
						addr = ch->addr;
						ccl = ch->cycles;
						free (ch);
					} else {
						r_anal_cycle_frame_free (cf);
						cf = prev;
						if (cf) {
							prev = cf->prev;
						}
					}
				}
				break;
			case R_ANAL_OP_TYPE_CJMP:
				ch = R_NEW0 (RAnalCycleHook);
				ch->addr = addr;
				ch->cycles = ccl - op->failcycles;
				r_list_push (cf->hooks, ch);
				ch = NULL;
				addr = op->jump;
				ccl -= op->cycles;
				if (verbose) {
					loganal (op->addr, addr, depth);
				}
				break;
			case R_ANAL_OP_TYPE_UCJMP:
			case R_ANAL_OP_TYPE_UCCALL:
				ch = R_NEW0 (RAnalCycleHook);
				ch->addr = op->addr;
				ch->cycles = ccl;
				r_list_append (hooks, ch);
				ch = NULL;
				ccl -= op->failcycles;
				if (verbose) {
					eprintf ("0x%08"PFMT64x" > ?\r", op->addr);
				}
				break;
			case R_ANAL_OP_TYPE_CCALL:
				ch = R_NEW0 (RAnalCycleHook);
				ch->addr = addr;
				ch->cycles = ccl - op->failcycles;
				r_list_push (cf->hooks, ch);
				ch = NULL;
			case R_ANAL_OP_TYPE_CALL:
				if (op->addr != op->jump) { //no selfies
					cf->naddr = addr;
					prev = cf;
					cf = r_anal_cycle_frame_new ();
					cf->prev = prev;
				}
				ccl -= op->cycles;
				addr = op->jump;
				if (verbose) {
					loganal (op->addr, addr, depth - 1);
				}
				break;
			case R_ANAL_OP_TYPE_RET:
				ch = R_NEW0 (RAnalCycleHook);
				if (prev) {
					ch->addr = prev->naddr;
					ccl -= op->cycles;
					ch->cycles = ccl;
					r_list_push (prev->hooks, ch);
					if (verbose) {
						eprintf ("0x%08"PFMT64x" < 0x%08"PFMT64x"\r", prev->naddr, op->addr);
					}
				} else {
					ch->addr = op->addr;
					ch->cycles = ccl;
					r_list_append (hooks, ch);
					if (verbose) {
						eprintf ("? < 0x%08"PFMT64x"\r", op->addr);
					}
				}
				ch = NULL;
				while (!ch && cf) {
					ch = r_list_pop (cf->hooks);
					if (ch) {
						addr = ch->addr;
						ccl = ch->cycles;
						free (ch);
					} else {
						r_anal_cycle_frame_free (cf);
						cf = prev;
						if (cf) {
							prev = cf->prev;
						}
					}
				}
				break;
			case R_ANAL_OP_TYPE_CRET:
				ch = R_NEW0 (RAnalCycleHook);
				if (prev) {
					ch->addr = prev->naddr;
					ch->cycles = ccl - op->cycles;
					r_list_push (prev->hooks, ch);
					if (verbose) {
						eprintf ("0x%08"PFMT64x" < 0x%08"PFMT64x"\r", prev->naddr, op->addr);
					}
				} else {
					ch->addr = op->addr;
					ch->cycles = ccl - op->cycles;
					r_list_append (hooks, ch);
					if (verbose) {
						eprintf ("? < 0x%08"PFMT64x"\r", op->addr);
					}
				}
				ccl -= op->failcycles;
				break;
			default:
				ccl -= op->cycles;
				if (verbose) {
					eprintf ("0x%08"PFMT64x"\r", op->addr);
				}
				break;
			}
		} else {
			ch = R_NEW0 (RAnalCycleHook);
			ch->addr = addr;
			ch->cycles = ccl;
			r_list_append (hooks, ch);
			ch = NULL;
			while (!ch && cf) {
				ch = r_list_pop (cf->hooks);
				if (ch) {
					addr = ch->addr;
					ccl = ch->cycles;
					free (ch);
				} else {
					r_anal_cycle_frame_free (cf);
					cf = prev;
					if (cf) {
						prev = cf->prev;
					}
				}
			}
		}
		r_anal_op_free (op);
	}
	if (r_cons_is_breaked (cons)) {
		while (cf) {
			ch = r_list_pop (cf->hooks);
			while (ch) {
				free (ch);
				ch = r_list_pop (cf->hooks);
			}
			prev = cf->prev;
			r_anal_cycle_frame_free (cf);
			cf = prev;
		}
	}
	r_cons_break_pop (cons);
	return hooks;
}

struct r_merge_ctx_t {
	RAnal *anal;
	RAnalFunction *cur;
	RAnalFunction *merge;
	RList touch;
};

/* Tests if functions are touching */
bool fcn_merge_touch_cb(ut64 addr, struct r_merge_ctx_t *ctx) {
	RAnalBlock *bb = r_anal_get_block_at(ctx->anal, addr);
	if (!bb) {
		return true;
	}

	RListIter *iter;
	RAnalFunction *fcn;
	bool found = false;
	r_list_foreach(bb->fcns, iter, fcn) {
		// Ignore if already part of current function
		if (ctx->cur == fcn) {
			return true;
		}
		// Function we're trying to merge into
		if (ctx->merge == fcn) {
			found = true;
		}
	}

	// Add it to the touch list
	if (found) {
		r_list_append (&ctx->touch, bb);
	}
	return true;
}

/* Adds BB to function */
bool fcn_merge_add_cb(RAnalBlock *block, RAnalFunction *fcn) {
	r_anal_function_add_block (fcn, block);
	return true;
}

/* Join function at addr2 into function at addr */
// addr use to be core->addr
R_API void r_core_anal_fcn_merge(RCore *core, ut64 addr, ut64 addr2) {
	RListIter *iter_merge;
	RAnalBlock *bb;
	RAnalFunction *f1 = r_anal_get_function_at (core->anal, addr);
	RAnalFunction *f2 = r_anal_get_function_at (core->anal, addr2);
	if (!f1 || !f2) {
		R_LOG_ERROR ("Cannot find function");
		return;
	}
	if (f1 == f2) {
		R_LOG_ERROR ("Cannot merge the same function");
		return;
	}

	// Join f2 BBs into f1
	// fcn_merge_add_cb appends to the vector being walked and may realloc it, so walk by index
	R_VEC_FOREACH_I (&f1->bbs, i) {
		bb = *RVecAnalBlockPtr_at (&f1->bbs, i);
		struct r_merge_ctx_t merge = {
			.anal = core->anal,
			.cur = f1,
			.merge = f2
		};
		r_list_init (&merge.touch);

		// Go over each possible path ie jump, fail, ...
		r_anal_block_successor_addrs_foreach(bb, (RAnalAddrCb)&fcn_merge_touch_cb, &merge);

		// Loop over each touching BB
		r_list_foreach ((&merge.touch), iter_merge, bb) {
			r_anal_block_recurse(bb, (RAnalBlockCb)&fcn_merge_add_cb, f1);
		}

		// Free the contents of the list
		r_list_purge (&merge.touch);
	}

	// Join f1 BBs into f2
	// fcn_merge_add_cb appends to the vector being walked and may realloc it, so walk by index
	R_VEC_FOREACH_I (&f2->bbs, i) {
		bb = *RVecAnalBlockPtr_at (&f2->bbs, i);
		struct r_merge_ctx_t merge = {
			.anal = core->anal,
			.cur = f2,
			.merge = f1
		};
		r_list_init (&merge.touch);

		// Go over each possible path ie jump, fail, ...
		r_anal_block_successor_addrs_foreach(bb, (RAnalAddrCb)&fcn_merge_touch_cb, &merge);

		// Loop over each touching BB
		r_list_foreach ((&merge.touch), iter_merge, bb) {
			r_anal_block_recurse(bb, (RAnalBlockCb)&fcn_merge_add_cb, f2);
		}

		// Free the contents of the list
		r_list_purge (&merge.touch);
	}

	R_LOG_INFO ("Merge 0x%08"PFMT64x" into 0x%08"PFMT64x, addr, addr2);
}

static ut64 reloc_sym_vaddr(RCore *core, RBinSymbol *sym) {
	return sym->paddr == UT64_MAX? sym->vaddr
		: r_bin_get_vaddr (core->bin, sym->paddr, sym->vaddr);
}

#include "canal_esil.inc.c"

static bool isValidAddress(RCore *core, ut64 addr) {
	// check if address is mapped
	RIOMap* map = r_io_map_get_at (core->io, addr);
	if (!map) {
		return false;
	}
	st64 fdsz = (st64)r_io_fd_size (core->io, map->fd);
	if (fdsz > 0 && map->delta > fdsz) {
		return false;
	}
	// check if associated file is opened
	RIODesc *desc = r_io_desc_get (core->io, map->fd);
	if (!desc) {
		return false;
	}
	// check if current map->fd is null://
	if (r_str_startswith (desc->name, "null://")) {
		return false;
	}
	return true;
}

static bool stringAt(RCore *core, ut64 addr) {
	ut8 buf[32];
	r_io_read_at (core->io, addr - 1, buf, sizeof (buf));
	// check if previous byte is a null byte, all strings, except pascal ones should be like this
	if (buf[0] != 0) {
		return false;
	}
	return is_string (buf + 1, 31, NULL);
}

R_IPI int r_core_search_value_in_range(RCore *core, bool relative, RInterval search_itv, ut64 vmin,
					 ut64 vmax, int vsize, inRangeCb cb, void *cb_user) {
	int i, align = core->search->align, hitctr = 0;
	bool vinfun = r_config_get_b (core->config, "anal.vinfun");
	bool vinfunr = r_config_get_b (core->config, "anal.vinfunrange");
	bool analStrings = r_config_get_b (core->config, "anal.strings");
	// bool be = r_config_get_b (core->config, "cfg.bigendian");
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->anal->config);
	if (relative) {
		align = 4;
	}
	ut8 buf[4096];
	ut64 v64, value = 0, size;
	ut64 from = search_itv.addr, to = r_itv_end (search_itv);
	ut32 v32;
	ut16 v16;
	if (from >= to) {
		R_LOG_ERROR ("from must be lower than to");
		return -1;
	}
	bool maybeThumb = false;
	const bool is_arm = !strcmp (core->anal->config->arch, "arm");
	const int bits = core->anal->config->bits;
	if (align && is_arm && bits != 64) {
		maybeThumb = true;
	}

	if (vmin >= vmax) {
		R_LOG_ERROR ("vmin must be lower than vmax");
		return -1;
	}
	if (to == UT64_MAX) {
		R_LOG_ERROR ("Invalid destination boundary");
		return -1;
	}
	if (!r_io_is_valid_offset (core->io, from, 0)) {
		return -1;
	}
	r_cons_break_push (core->cons, NULL, NULL);
	RVecRIORegion *regions = NULL;
	size_t region_idx = 0;
	while (from < to) {
		size = R_MIN (to - from, sizeof (buf));
		memset (buf, 0xff, sizeof (buf)); // probably unnecessary
		if (r_cons_is_breaked (core->cons)) {
			goto beach;
		}
		bool res = r_io_read_at (core->io, from, buf, size);
		if (!res || !memcmp (buf, "\xff\xff\xff\xff", 4) || !memcmp (buf, "\x00\x00\x00\x00", 4)) {
			if (!isValidAddress (core, from)) {
				ut64 next = from;
				if (!r_io_map_locate (core->io, &next, 1, 0)) {
					from += sizeof (buf);
				} else {
					if (next > from) {
						from = next;
					} else {
						// nothing mapped at from, jump to the next mapped region
						if (!regions && core->io->va) {
							regions = r_io_bank_get_regions (core->io, core->io->bank, search_itv);
						}
						if (regions) {
							RIORegion *region = RVecRIORegion_at (regions, region_idx);
							while (region && region->itv.addr <= from) {
								region = RVecRIORegion_at (regions, ++region_idx);
							}
							from = region? region->itv.addr: to;
						} else {
							from ++;
						}
					}
				}
				continue;
			}
		}
		if (vsize > size) {
			break;
		}
		for (i = 0; i <= (size - vsize); i++) {
			ut8 *v = (buf + i);
			ut64 addr = from + i;
			if (r_cons_is_breaked (core->cons)) {
				goto beach;
			}
			if (align && (addr) % align) {
				continue;
			}
			int match = false;
			int left = size - i;
			if (vsize > left) {
				break;
			}
			if (relative) {
				st32 sw = (st32)r_read_le32 (buf + i);
				if (sw) {
#if 0
					v16 = addr + sw;
					v32 = addr + sw;
					v64 = addr + sw;
#endif
					value = addr + sw;
					match = r_io_is_valid_offset (core->io, value, false);
				}
			} else {
				switch (vsize) {
				case 1: value = *v; match = (value >= vmin && value <= vmax); break;
				case 2: v16 = r_read_ble16 (v, be); match = (v16 >= vmin && v16 <= vmax); value = v16; break;
				case 4: v32 = r_read_ble32 (v, be); match = (v32 >= vmin && v32 <= vmax); value = v32; break;
				case 8: v64 = r_read_ble64 (v, be); match = (v64 >= vmin && v64 <= vmax); value = v64; break;
				default: R_LOG_ERROR ("Unknown vsize %d", vsize); hitctr = -1; goto beach;
				}
			}
			if (match && !vinfun) {
				if (vinfunr) {
					if (r_anal_get_fcn_in_bounds (core->anal, addr, R_ANAL_FCN_TYPE_NULL)) {
						match = false;
					}
				} else {
					if (r_anal_get_fcn_in (core->anal, addr, R_ANAL_FCN_TYPE_NULL)) {
						match = false;
					}
				}
			}
			if (match && value) {
				bool isValidMatch = true;
				if (!relative) {
					if (align && (value % align)) {
						// ignored .. unless we are analyzing arm/thumb and lower bit is 1
						isValidMatch = false;
						if (maybeThumb && (value & 1)) {
							isValidMatch = true;
						}
					}
				}
				if (isValidMatch) {
					cb (core, addr, value, vsize, cb_user);
					if (analStrings && stringAt (core, addr)) {
						add_string_ref (core, addr, value);
					}
					hitctr++;
				}
			}
		}
		if (size == to - from) {
			break;
		}
		if (size > vsize + 1) {
			from += size - vsize + 1;
		} else {
			from += 1;
		}
	}
beach:
	RVecRIORegion_free (regions);
	r_cons_break_pop (core->cons);
	return hitctr;
}

typedef struct {
	dict visited;
	RList *path;
	RCore *core;
	ut64 from;
	RAnalBlock *fromBB;
	ut64 to;
	RAnalBlock *toBB;
	RAnalBlock *cur;
	bool followCalls;
	int followDepth;
	int maxDepth;
	int count; // max number of results
	bool interrupted;
} RCoreAnalPaths;

static bool printAnalPaths(RCoreAnalPaths *p, PJ *pj) {
	RCons *cons = p->core->cons;
	RListIter *iter;
	RAnalBlock *path;
	if (pj) {
		pj_a (pj);
	} else {
		r_cons_printf (cons, "pdb @@=");
	}
	r_list_foreach (p->path, iter, path) {
		if (pj) {
			pj_n (pj, path->addr);
		} else {
			r_cons_printf (cons, " 0x%08"PFMT64x, path->addr);
		}
	}
	if (pj) {
		pj_end (pj);
	} else {
		r_cons_newline (cons);
	}
	return (p->count < 1 || --p->count > 0);
}

static void analPaths(RCoreAnalPaths *p, PJ *pj, int depth);

static void analPathFollow(RCoreAnalPaths *p, ut64 addr, PJ *pj, int depth) {
	if (!r_io_is_valid_offset (p->core->io, addr, false)) {
		dict_set (&p->visited, addr, 1, NULL);
		return;
	}
	dict_set (&p->visited, addr, 1, NULL);
	if (depth > p->maxDepth) {
		R_LOG_DEBUG ("Max depth reached %d", p->followDepth);
		return;
	}
	int count = dict_get (&p->visited, addr);
	if (addr != UT64_MAX && count < 3) {
		p->cur = r_anal_bb_from_offset (p->core->anal, addr);
		if (p->cur) {
			analPaths (p, pj, depth + 1);
			dict_set (&p->visited, p->cur->addr, 1, NULL);
		}
		dict_set (&p->visited, addr, count + 1, NULL);
	}
}

static void analPaths(RCoreAnalPaths *p, PJ *pj, int depth) {
	if (p->interrupted) {
		return;
	}
	if (depth > p->maxDepth) {
		return;
	}
	RAnalBlock *cur = p->cur;
	if (!cur) {
		// eprintf ("eof\n");
		return;
	}
	/* handle ^C */
	if (r_cons_is_breaked (p->core->cons)) {
		return;
	}
	dict_set (&p->visited, cur->addr, 1, NULL);
	r_list_append (p->path, cur);
	if (p->toBB && cur->addr == p->toBB->addr) {
		// one path is enough
		if (!printAnalPaths (p, pj)) {
			p->interrupted = true;
			return;
		}
	} else {
		// if (p->cur == cur && p->followCalls) {
		if (p->followCalls) {
			int i;
			for (i = 0; i < cur->op_pos_size; i++) {
				ut64 addr = cur->addr + cur->op_pos[i];
				RAnalOp *op = r_core_anal_op (p->core, addr, R_ARCH_OP_MASK_BASIC);
				if (op) {
					if (op->ptr != UT64_MAX) {
						analPathFollow (p, op->ptr, pj, depth + 1);
					}
					if (op->val != UT64_MAX) {
						analPathFollow (p, op->val, pj, depth + 1);
					}
					if (op->jump != UT64_MAX) {
						analPathFollow (p, op->jump, pj, depth + 1);
					}
				}
				r_anal_op_free (op);
			}
		}
		ut64 j = cur->jump;
		if (j != UT64_MAX) {
			analPathFollow (p, j, pj, depth + 1);
		}
		ut64 f = cur->fail;
		if (f != UT64_MAX) {
			analPathFollow (p, f, pj, depth + 1);
		}
	}
	p->cur = r_list_pop (p->path);
	dict_del (&p->visited, cur->addr);
}

R_API void r_core_anal_paths(RCore *core, ut64 from, ut64 to, bool followCalls, int followDepth, bool is_json) {
	R_RETURN_IF_FAIL (core);
	RAnalBlock *b0 = r_anal_bb_from_offset (core->anal, from);
	RAnalBlock *b1 = r_anal_bb_from_offset (core->anal, to);
	PJ *pj = NULL;
	if (!b0) {
		R_LOG_ERROR ("Cannot find basic block for 0x%08"PFMT64x, from);
		return;
	}
	if (!b1) {
		R_LOG_ERROR ("Cannot find basic block for 0x%08"PFMT64x, to);
		return;
	}
	RCoreAnalPaths rcap = {{0}};
	dict_init (&rcap.visited, 32, free);
	rcap.path = r_list_new ();
	rcap.core = core;
	rcap.from = from;
	rcap.fromBB = b0;
	rcap.to = to;
	rcap.toBB = b1;
	rcap.cur = b0;
	rcap.count = 1; //r_config_get_i (core->config, "search.maxhits"); // XXX infinite loops ahead
	rcap.maxDepth = r_config_get_i (core->config, "anal.depth") / 10; /// XXX infinite loops ahead
	rcap.followCalls = followCalls;
	rcap.followDepth = followDepth;

	// Initialize a PJ object for json mode
	if (is_json) {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}

	analPaths (&rcap, pj, 0);

	if (is_json) {
		pj_end (pj);
		r_cons_printf (core->cons, "%s", pj_string (pj));
	}

	if (pj) {
		pj_free (pj);
	}

	dict_fini (&rcap.visited);
	r_list_free (rcap.path);
}

static bool __cb(RFlagItem *fi, void *user) {
	r_list_append (user, r_str_newf ("0x%08"PFMT64x, fi->addr));
	return true;
}

static int __addrs_cmp(void *_a, void *_b) {
	ut64 a = r_num_get (NULL, _a);
	ut64 b = r_num_get (NULL, _b);
	if (a > b) {
		return 1;
	}
	if (a < b) {
		return -1;
	}
	return 0;
}

R_API void r_core_anal_inflags(RCore *core, const char * R_NULLABLE glob) {
	R_RETURN_IF_FAIL (core);
	RList *addrs = r_list_newf (free);
	RListIter *iter;
	char *anal_in = strdup (r_config_get (core->config, "anal.in"));
	r_config_set (core->config, "anal.in", "block");
	bool simple = (!glob || *glob != 'a');
	glob = r_str_trim_head_ro (glob);
	char *addr;
	r_flag_foreach_glob (core->flags, glob, __cb, addrs);
	// should be sorted already
	r_list_sort (addrs, (RListComparator)__addrs_cmp);
	r_list_foreach (addrs, iter, addr) {
		if (!iter->n || r_cons_is_breaked (core->cons)) {
			break;
		}
		char *addr2 = iter->n->data;
		if (!addr || !addr2) {
			break;
		}
		const ut64 a0 = r_num_get (NULL, addr);
		const ut64 a1 = r_num_get (NULL, addr2);
		if (a0 == a1) {
			// ignore
			continue;
		}
		if (a0 > a1) {
			R_LOG_WARN ("unsorted flag list 0x%"PFMT64x" 0x%"PFMT64x, a0, a1);
			continue;
		}
		st64 sz = a1 - a0;
		if (sz < 1 || sz > core->anal->opt.bb_max_size) {
			R_LOG_WARN ("invalid flag range from 0x%08"PFMT64x" to 0x%08"PFMT64x, a0, a1);
			continue;
		}
		if (simple) {
			RFlagItem *fi = r_flag_get_at (core->flags, a0, 0);
			char *fcn_name = strdup (fi? fi->name: addr);
			r_name_filter (fcn_name, -1);
			r_core_cmdf (core, "'af+ 0x%08"PFMT64x" fcn.%s", a0, fcn_name);
			r_core_cmdf (core, "afb+ 0x%08"PFMT64x" 0x%08"PFMT64x" %d", a0, a0, (int)sz);
			free (fcn_name);
		} else {
			int newbs = a1 - a0;
			int oldbs = core->blocksize;
			r_core_block_size (core, newbs);
			r_core_call_at (core, a0, "aab");
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, a0, 0);
			if (fcn) {
				eprintf ("0x%08"PFMT64x"  af %"PFMT64d" # %s\n", a0, sz, fcn->name);
			} else {
				r_core_call_at (core, a0, "af");
				fcn = r_anal_get_fcn_in (core->anal, a0, 0);
				eprintf ("%s  %s %.4"PFMT64d"   # %s\n", addr, "aab", sz, fcn?fcn->name: "");
			}
			r_core_block_size (core, oldbs);
		}
	}
	r_list_free (addrs);
	r_config_set (core->config, "anal.in", anal_in);
	free (anal_in);
}

static bool indirect_exit_is_internal(RAnalFunction *fcn, RAnalBlock *bb) {
	if (bb->jump != UT64_MAX) {
		return r_anal_function_contains (fcn, bb->jump);
	}
	RAnalSwitchOp *sw = bb->switch_op;
	if (!sw || !sw->amount || sw->amount != r_list_length (sw->cases)) {
		return false;
	}
	if (sw->def_val != UT64_MAX && !r_anal_function_contains (fcn, sw->def_val)) {
		return false;
	}
	RListIter *iter;
	RAnalCaseOp *kase;
	r_list_foreach (sw->cases, iter, kase) {
		if (!r_anal_function_contains (fcn, kase->jump)) {
			return false;
		}
	}
	return true;
}

static bool analyze_noreturn_function(RCore *core, RAnalFunction *f) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&f->bbs, iter) {
		bb = *iter;
		ut64 opaddr = r_anal_bb_opaddr_i (bb, bb->ninstr - 1);
		if (opaddr == UT64_MAX) {
			return false;
		}

		// get last opcode
		RAnalOp *op = r_core_op_anal (core, opaddr, R_ARCH_OP_MASK_HINT);
		if (!op) {
			R_LOG_ERROR ("Cannot analyze opcode at 0x%08" PFMT64x, opaddr);
			return false;
		}

		switch (op->type & R_ANAL_OP_TYPE_MASK) {
		case R_ANAL_OP_TYPE_ILL:
		case R_ANAL_OP_TYPE_RET:
		case R_ANAL_OP_TYPE_CRET:
			r_anal_op_free (op);
			return false;
		case R_ANAL_OP_TYPE_UJMP:
		case R_ANAL_OP_TYPE_UCJMP:
			// MASK removes REG/IND, so this also covers RJMP/IJMP/IRJMP.
			// An indirect exit can reach a return outside the recovered CFG.
			// A complete internal switch still permits noreturn propagation.
			if (!indirect_exit_is_internal (f, bb)) {
				r_anal_op_free (op);
				return false;
			}
			break;
		case R_ANAL_OP_TYPE_JMP:
			if (!r_anal_function_contains (f, op->jump)) {
				r_anal_op_free (op);
				return false;
			}
			break;
		}
		r_anal_op_free (op);
	}
	return true;
}

R_API void r_core_anal_propagate_noreturn(RCore *core, ut64 addr) {
	// ".aflx*@@=`afl,noret/eq/1,addr/cols/,:quiet`");
	RList *todo = r_list_newf (free);
	if (!todo) {
		return;
	}

	RBitset *done = r_bitset_new ();

	RAnalFunction *request_fcn = NULL;
	if (addr != UT64_MAX) {
		request_fcn = r_anal_get_function_at (core->anal, addr);
		if (!request_fcn) {
			r_list_free (todo);
			r_bitset_free (done);
			return;
		}
	}

	// find known noreturn functions to propagate
	RListIter *iter;
	RAnalFunction *f;
	r_list_foreach (core->anal->fcns, iter, f) {
		if (function_noreturn (f, NULL)) {
			ut64 *n = ut64_new (f->addr);
			r_list_append (todo, n);
		}
	}

	while (!r_list_empty (todo)) {
		ut64 *paddr = (ut64*)r_list_pop (todo);
		ut64 noret_addr = *paddr;
		free (paddr);
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		RVecAnalRef *xrefs = r_anal_xrefs_get (core->anal, noret_addr);
		if (xrefs) {
			RAnalRef *xref;
			R_VEC_FOREACH (xrefs, xref) {
				if (r_cons_is_breaked (core->cons)) {
					break;
				}
				if (R_ANAL_REF_TYPE_MASK (xref->type) != R_ANAL_REF_TYPE_CALL) {
					continue;
				}
				RAnalOp *xrefop = r_core_op_anal (core, xref->addr, R_ARCH_OP_MASK_ALL);
				if (!xrefop) {
					R_LOG_ERROR ("Cannot analyze opcode at 0x%08" PFMT64x, xref->addr);
					continue;
				}
				if (xrefop->type & R_ANAL_OP_TYPE_COND) {
					r_anal_op_free (xrefop);
					continue;
				}
				ut64 call_addr = xref->addr;
				ut64 chop_addr = call_addr + xrefop->size;
				int delay = xrefop->delay;
				r_anal_op_free (xrefop);
				// Delay slots execute before a noreturn call transfers control.
				while (delay > 0) {
					RAnalOp *slot = r_core_op_anal (core, chop_addr, R_ARCH_OP_MASK_BASIC);
					if (!slot || slot->size < 1 || slot->type == R_ANAL_OP_TYPE_ILL
							|| r_add_overflow (chop_addr, (ut64)slot->size, &chop_addr)) {
						r_anal_op_free (slot);
						break;
					}
					r_anal_op_free (slot);
					delay--;
				}
				if (delay > 0) {
					continue;
				}

				// Find the block that has an instruction at exactly the xref addr
				RList *blocks = r_anal_get_blocks_in (core->anal, call_addr);

				if (!blocks) {
					continue;
				}
				RAnalBlock *block = NULL;
				RListIter *bit;
				RAnalBlock *block_cur;
				r_list_foreach (blocks, bit, block_cur) {
					if (r_anal_block_op_starts_at (block_cur, call_addr)) {
						block = block_cur;
						break;
					}
				}
				if (block) {
					block = r_ref (block);
				}
				r_list_free (blocks);
				if (!block) {
					continue;
				}
				RList *block_fcns = r_list_clone (block->fcns, NULL);
				if (request_fcn) {
					// specific function requested, check if it contains the bb
					if (!r_list_contains (block->fcns, request_fcn)) {
						r_unref (block);
						r_list_free (block_fcns);
						continue;
					}
				} else {
					block = r_anal_block_chop_noreturn (block, chop_addr);
				}

				RListIter *fit;
				r_list_foreach (block_fcns, fit, f) {
					// A prior aaft may have cached arguments from the chopped path.
					if (!request_fcn && sdb_const_getf (core->anal->sdb_types, NULL, "func.%s.args", f->name)) {
						r_core_anal_update_args (core, f);
					}
					if (f->addr && !r_bitset_test (done, f->addr) && analyze_noreturn_function (core, f)) {
						f->attrs |= R_ANAL_FCN_ATTR_NORETURN;
						r_anal_noreturn_add (core->anal, NULL, f->addr);
						ut64 *n = malloc (sizeof (ut64));
						*n = f->addr;
						r_list_append (todo, n);
						r_bitset_set (done, *n);
					}
				}

				r_unref (block);
				r_list_free (block_fcns);
			}
		}
		RVecAnalRef_free (xrefs);
	}
	r_list_free (todo);
	r_bitset_free (done);
}

// a -fPIC object calls its own globals through the plt; flag those stubs so
// calls read sym.plt.<target> instead of an anonymous fcn address
static void plt_stub_flag(RCore *core, ut64 entry, ut64 size, ut64 slot) {
	const int ptrsz = R_MAX (4, core->anal->config->bits / 8);
	RBinReloc *rel = r_core_getreloc (core, slot, ptrsz);
	if (!rel || rel->import || !rel->symbol) {
		return;
	}
	RBinSymbol *target = rel->symbol;
	if (!target->vaddr || target->vaddr == UT64_MAX) {
		return;
	}
	const ut64 taddr = reloc_sym_vaddr (core, target);
	if (taddr == entry) {
		return;
	}
	// STT_GNU_IFUNC is the only type r2 maps to LOOS
	if (!target->type || (strcmp (target->type, R_BIN_TYPE_FUNC_STR)
			&& strcmp (target->type, R_BIN_TYPE_LOOS_STR))) {
		return;
	}
	const char *tname = r_bin_name_tostring2 (target->name, 'o');
	if (R_STR_ISEMPTY (tname)) {
		return;
	}
	char *fname = r_str_newf ("sym.plt.%s", tname);
	r_name_filter (fname, -1);
	if (!r_flag_get (core->flags, fname)) {
		r_flag_set (core->flags, fname, entry, size);
	}
	free (fname);
}

// decode entries, tracking the last lea/load to derive each got slot
static void plt_stub_scan_section(RCore *core, RBinSection *sec) {
	if (sec->vsize < 8 || sec->vsize > 0x100000) {
		return;
	}
	const ut64 sec_vaddr = r_bin_get_vaddr (core->bin, sec->paddr, sec->vaddr);
	const int len = (int)sec->vsize;
	const ut64 sec_end = sec_vaddr + len;
	ut8 *buf = malloc (len);
	if (!buf || !r_io_read_at (core->io, sec_vaddr, buf, len)) {
		free (buf);
		return;
	}
	const int minop = R_MAX (1, r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE));
	ut64 entry = sec_vaddr;
	ut64 lea_ptr = UT64_MAX;
	ut64 load_disp = UT64_MAX;
	// a dereferencing op yields the slot itself, lea/adrp only give its base
	bool lea_is_load = false;
	int i = 0;
	while (i < len) {
		const ut64 at = sec_vaddr + i;
		RAnalOp op;
		int oplen = r_anal_op (core->anal, &op, at, buf + i, len - i, R_ARCH_OP_MASK_BASIC);
		const int type = op.type & R_ANAL_OP_TYPE_MASK & ~R_ANAL_OP_TYPE_COND;
		const bool indirect = type == R_ANAL_OP_TYPE_UJMP
			|| (type == R_ANAL_OP_TYPE_JMP && (op.type & R_ANAL_OP_TYPE_MEM));
		bool ends = true;
		ut64 slot = UT64_MAX;
		if (oplen < 1) {
			oplen = minop;
		} else if (indirect) {
			// x86 encodes the slot in one op; arm64-alikes split it lea/load/branch
			slot = (op.ptr > 0)? (ut64)op.ptr: UT64_MAX;
			if (slot == UT64_MAX && lea_ptr != UT64_MAX && load_disp != UT64_MAX) {
				slot = lea_ptr + load_disp;
			}
		} else {
			switch (type) {
			case R_ANAL_OP_TYPE_LEA:
			case R_ANAL_OP_TYPE_MOV:
				if (op.ptr > 0 && op.direction != R_ANAL_OP_DIR_WRITE) {
					lea_ptr = (ut64)op.ptr;
					lea_is_load = op.direction == R_ANAL_OP_DIR_READ;
				}
				ends = false;
				break;
			case R_ANAL_OP_TYPE_LOAD:
				if (op.ptr > 0) {
					// riscv-style loads resolve the slot in the op itself
					lea_ptr = (ut64)op.ptr;
					load_disp = 0;
				} else {
					load_disp = op.disp;
				}
				ends = false;
				break;
			case R_ANAL_OP_TYPE_JMP:
			case R_ANAL_OP_TYPE_CALL:
				// retpoline stubs reach an in-section thunk unconditionally
				if (lea_ptr != UT64_MAX && !(op.type & R_ANAL_OP_TYPE_COND)
						&& op.jump >= sec_vaddr && op.jump < sec_end) {
					if (load_disp != UT64_MAX) {
						slot = lea_ptr + load_disp;
					} else if (lea_is_load) {
						slot = lea_ptr;
					}
				}
				break;
			case R_ANAL_OP_TYPE_UCALL:
			case R_ANAL_OP_TYPE_RET:
			case R_ANAL_OP_TYPE_TRAP:
			case R_ANAL_OP_TYPE_SWI:
			case R_ANAL_OP_TYPE_ILL:
			case R_ANAL_OP_TYPE_UNK:
			case R_ANAL_OP_TYPE_NOP: // trailing padding belongs to no entry
				break;
			default:
				ends = false;
				break;
			}
		}
		if (slot != UT64_MAX) {
			plt_stub_flag (core, entry, at + oplen - entry, slot);
		}
		r_anal_op_fini (&op);
		i += oplen;
		if (ends) {
			entry = sec_vaddr + i;
			lea_ptr = UT64_MAX;
			load_disp = UT64_MAX;
			lea_is_load = false;
		}
	}
	free (buf);
}

R_API void r_core_anal_plt_stubs(RCore *core) {
	R_RETURN_IF_FAIL (core);
	RVecRBinSection *sections = r_bin_get_sections_vec (core->bin);
	if (!sections) {
		return;
	}
	r_flag_space_push (core->flags, R_FLAGS_FS_SYMBOLS);
	RBinSection *sec;
	R_VEC_FOREACH (sections, sec) {
		if (sec->name && strstr (sec->name, "plt") && (sec->perm & R_PERM_X)) {
			plt_stub_scan_section (core, sec);
		}
	}
	r_flag_space_pop (core->flags);
}

R_API char *r_core_anal_get_comments(RCore *core, ut64 addr) {
	if (core) {
		const char *type = r_meta_get_string (core->anal, R_META_TYPE_VARTYPE, addr);
		const char *cmt = r_meta_get_string (core->anal, R_META_TYPE_COMMENT, addr);
		if (type && cmt) {
			return r_str_newf ("%s %s", type, cmt);
		}
		if (type) {
			return strdup (type);
		}
		if (cmt) {
			return strdup (cmt);
		}
	}
	return NULL;
}
