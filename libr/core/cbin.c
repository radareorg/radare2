/* radare - LGPL - Copyright 2011-2026 - pancake */

#include "r_io.h"
#include "r_types.h"
#undef R_LOG_ORIGIN
#define R_LOG_ORIGIN "core.bin"
#include <r_core.h>
#include <r_anal_priv.h>
#include <sdb/ht_su.h>
#include "cbin.h"
#include "../bin/i/private.h"
#include "../bin/i/read_cache.h"

#define is_in_range(at, from, sz) ((at) >= (from) && (at) < ((from) + (sz)))

#define VA_FALSE 0
#define VA_TRUE 1
#define VA_NOREBASE 2
#define R_MAX_FLAG_DUPES 256
#define LOAD_BSS_MALLOC 0

#define IS_MODE_SET(mode) ((mode) & R_MODE_SET)
#define IS_MODE_SIMPLE(mode) ((mode) & R_MODE_SIMPLE)
#define IS_MODE_SIMPLEST(mode) ((mode) & R_MODE_SIMPLEST)
#define IS_MODE_JSON(mode) ((mode) & R_MODE_JSON)
#define IS_MODE_RAD(mode) ((mode) & R_MODE_RADARE)
#define IS_MODE_EQUAL(mode) ((mode) & R_MODE_EQUAL)
#define IS_MODE_NORMAL(mode) (! (mode))
#define IS_MODE_CLASSDUMP(mode) ((mode) & R_MODE_CLASSDUMP)

static void pair(RCore *core, const char *key, const char *val) {
	if (R_STR_ISNOTEMPTY (val)) {
		r_cons_printf (core->cons, "%-9s%s\n", key, val);
	}
}

static char *sdb_key_name(RCore *core, const char *key, const char *suffix, bool sanitize) {
	const char *end = strstr (key, suffix);
	if (!end) {
		return NULL;
	}
	char *name = r_str_ndup (key, end - key);
	if (name && sanitize) {
		r_flag_name_filter (core->flags, name);
	}
	return name;
}

static bool is_single_line(const char *s) {
	return !strpbrk (s, "\r\n");
}

static void pair_bool(RCore *core, PJ *pj, const char *key, bool val) {
	if (pj) {
		pj_kb (pj, key, val);
	} else {
		pair (core, key, r_str_bool (val));
	}
}

static char *csv_supers(RList *supers) {
	RBinName *bn;
	RListIter *iter;
	RStrBuf *sb = r_strbuf_new ("");
	r_list_foreach (supers, iter, bn) {
		if (!r_strbuf_is_empty (sb)) {
			r_strbuf_append (sb, ", ");
		}
		r_strbuf_append (sb, r_bin_name_tostring (bn));
	}
	return r_strbuf_drain (sb);
}

static void pair_int(RCore *core, PJ *pj, const char *key, int val) {
	if (pj) {
		pj_ki (pj, key, val);
	} else {
		char decnum[64];
		snprintf (decnum, sizeof (decnum), "%d", val);
		pair (core, key, decnum);
	}
}

static void pair_ut64(RCore *core, PJ *pj, const char *key, ut64 val) {
	if (pj) {
		pj_kn (pj, key, val);
	} else {
		char decnum[64];
		snprintf (decnum, sizeof (decnum), "%" PFMT64d, val);
		pair (core, key, decnum);
	}
}

static void pair_ut64x(RCore *core, PJ *pj, const char *key, ut64 val) {
	if (pj) {
		pair_ut64 (core, pj, key, val);
	} else {
		r_strf_var (sval, 32, "0x%" PFMT64x, val);
		pair (core, key, sval);
	}
}

static void pair_str(RCore *core, PJ *pj, const char *key, const char *val) {
	if (pj) {
		pj_ks (pj, key, val? val: "");
	} else {
		pair (core, key, val);
	}
}

static ut64 rva(RBin *bin, ut64 paddr, ut64 vaddr, int va) {
	if (va == VA_TRUE && paddr != UT64_MAX) {
		return r_bin_get_vaddr (bin, paddr, vaddr);
	}
	return (va == VA_NOREBASE)? vaddr: paddr;
}

static ut64 compute_addr(RBin *bin, ut64 paddr, ut64 vaddr, int va) {
	if (paddr == UT64_MAX && va == VA_TRUE && bin->cur && bin->cur->bo) {
		return r_bin_file_get_vaddr (bin->cur, paddr, vaddr);
	}
	return paddr == UT64_MAX? vaddr: rva (bin, paddr, vaddr, va);
}

R_API bool r_core_bin_set_by_fd(RCore *core, ut64 bin_fd) {
	if (r_bin_file_set_cur_by_fd (core->bin, bin_fd)) {
		r_core_bin_set_cur (core, r_bin_cur (core->bin));
		return true;
	}
	return false;
}

R_API void r_core_bin_export_info(RCore *core, int mode) {
	SdbList *ls = NULL;
	RBinFile *bf = r_bin_cur (core->bin);
	if (!bf) {
		return;
	}
	Sdb *db = sdb_ns (bf->sdb, "info", 0);
	if (!db) {
		return;
	}
	SdbListIter *iter;
	SdbKv *kv;
	if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "fs format\n");
	} else if (IS_MODE_SET (mode)) {
		r_flag_space_push (core->flags, "format");
	}
	if (!r_config_get_b (core->config, "bin.types")) {
		goto leave;
	}

	// iterate over all keys
	ls = sdb_foreach_list (db, false);
	ls_foreach (ls, iter, kv) {
		char *k = sdbkv_key (kv);
		char *v = sdbkv_value (kv);
		char *flagname = sdb_key_name (core, k, ".offset", IS_MODE_RAD (mode));
		if (flagname) {
			if (IS_MODE_RAD (mode)) {
				if (is_single_line (v)) {
					r_cons_printf (core->cons, "'@%s'f %s\n", v, flagname);
				}
			} else if (IS_MODE_SET (mode)) {
				ut64 nv = r_num_math (core->num, v);
				r_flag_set (core->flags, flagname, nv, 0);
			}
		}
		free (flagname);
		if (r_str_endswith (k, ".cparse")) {
			if (IS_MODE_RAD (mode)) {
				if (is_single_line (v)) {
					r_cons_printf (core->cons, "'td %s\n", v);
				}
			} else if (IS_MODE_SET (mode)) {
				char *code = r_str_newf ("%s;", v);
				char *errmsg = NULL;
				r_anal_import_c_decls (core->anal, code, &errmsg);
				free (code);
				if (errmsg) {
					R_LOG_ERROR ("%s", errmsg);
					free (errmsg);
				}
			}
		}
	}
	ls_foreach (ls, iter, kv) {
		char *k = sdbkv_key (kv);
		char *v = sdbkv_value (kv);
		char *flagname = sdb_key_name (core, k, ".format", IS_MODE_RAD (mode));
		if (flagname) {
			if (IS_MODE_RAD (mode)) {
				if (is_single_line (v)) {
					r_cons_printf (core->cons, "'pf.%s %s\n", flagname, v);
				}
			} else if (IS_MODE_SET (mode)) {
				sdb_set (core->print->formats, flagname, v, 0);
			}
		}
		free (flagname);
	}
	ls_foreach (ls, iter, kv) {
		char *k = sdbkv_key (kv);
		char *v = sdbkv_value (kv);
		char *flagname = sdb_key_name (core, k, ".format", false);
		if (flagname) {
			int fmtsize = r_print_format_struct_size (core->print, v, 0, 0);
			const char *off = sdb_const_getf (db, NULL, "%s.offset", flagname);
			if (fmtsize < 1) {
				free (flagname);
				continue;
			}
			fmtsize += 4;
			if (off) {
				if (IS_MODE_RAD (mode)) {
					if (is_single_line (off) && is_single_line (v)) {
						r_cons_printf (core->cons, "'@%s'Cf %d %s\n", off, fmtsize, v);
					}
				} else if (IS_MODE_SET (mode)) {
					ut64 addr = r_num_get (NULL, off);
					ut8 *buf = malloc (fmtsize);
					if (buf) {
						r_io_read_at (core->io, addr, buf, fmtsize);
						int res = r_print_format (core->print, addr, buf,
							fmtsize, v, 0, NULL, NULL);
						free (buf);
						if (res < 0) {
							R_LOG_WARN ("Cannot register invalid format (%s)", v);
						}
					}
				}
			}
		}
		free (flagname);
		flagname = sdb_key_name (core, k, ".size", IS_MODE_RAD (mode));
		if (flagname) {
			if (IS_MODE_RAD (mode)) {
				if (is_single_line (v)) {
					r_cons_printf (core->cons, "'fl %s %s\n", flagname, v);
				}
			} else if (IS_MODE_SET (mode)) {
				RFlagItem *fi = r_flag_get (core->flags, flagname);
				if (fi) {
					fi->size = r_num_math (core->num, v);
				} else {
					R_LOG_ERROR ("Cannot find flag named '%s'", flagname);
				}
			}
		}
		free (flagname);
	}
leave:
	ls_free (ls);
	if (IS_MODE_SET (mode)) {
		r_flag_space_pop (core->flags);
	}
}

R_API bool r_core_bin_load_structs(RCore *core, const char *file) {
	R_RETURN_VAL_IF_FAIL (core && core->io, false);
	if (!file) {
		int fd = r_io_fd_get_current (core->io);
		RIODesc *desc = r_io_desc_get (core->io, fd);
		if (!desc || !desc->name) {
			return false;
		}
		file = desc->name;
	}
	if (strchr (file, '\'') || strchr (file, '\"')) { // TODO: escape "?
		R_LOG_ERROR ("Invalid char found in filename");
		return false;
	}
	RBinFileOptions opt = { 0 };
	r_bin_open (core->bin, file, &opt);
	RBinFile *bf = r_bin_cur (core->bin);
	if (bf) {
		r_core_bin_export_info (core, R_MODE_SET);
		r_bin_file_delete (core->bin, bf->id);
		return true;
	}
	R_LOG_ERROR ("Cannot open bin '%s'", file);
	return false;
}

R_API bool r_core_bin_set_by_name(RCore *core, const char *name) {
	if (r_bin_file_set_cur_by_name (core->bin, name)) {
		r_core_bin_set_cur (core, r_bin_cur (core->bin));
		return true;
	}
	return false;
}

R_API bool r_core_bin_set_env(RCore *core, RBinFile *binfile) {
	R_RETURN_VAL_IF_FAIL (core, false);

	RBinObject *binobj = binfile? binfile->bo: NULL;
	RBinInfo *info = binobj? binobj->info: NULL;
	if (info) {
		int va = info->has_va;
		const char *arch = info->arch;
		ut16 bits = info->bits;
		ut64 baseaddr = r_bin_get_baddr (core->bin);
		if (baseaddr == UT64_MAX) {
			baseaddr = 0;
		}
		RConfig *config = core->config;
		r_config_set_i (core->config, "bin.baddr", baseaddr);
		sdb_num_add (core->sdb, "orig_baddr", baseaddr, 0);
		core->dbg->bp->baddr = baseaddr;
		r_config_set_i (core->config, "asm.bits", bits);
		if (arch) {
			r_config_set (config, "asm.arch", arch);
			if (!strcmp (arch, "arm")) {
				r_config_set_b (config, "anal.nopskip", false);
			}
			r_config_set (config, "anal.arch", arch);
			const char *cpu = R_STR_ISNOTEMPTY (info->cpu)? info->cpu: arch;
			r_config_set (config, "asm.cpu", cpu);
			r_asm_use (core->rasm, arch);
		}
		// set cur before running info so r_bin_patch_relocs has a valid bf
		r_bin_file_set_cur_binfile (core->bin, binfile);
		ut64 action = R_CORE_BIN_ACC_ALL;
		if (!core->bin->options.setflags) {
			action &= ~(R_CORE_BIN_ACC_IMPORTS | R_CORE_BIN_ACC_SYMBOLS | R_CORE_BIN_ACC_EXPORTS | R_CORE_BIN_ACC_CLASSES);
		}
		r_core_bin_info (core, action, NULL, R_MODE_SET, va, NULL, NULL);
		return true;
	}
	return false;
}

R_API bool r_core_bin_set_cur(RCore *core, RBinFile *binfile) {
	R_RETURN_VAL_IF_FAIL (core && binfile, false);
	ut32 fd = UT32_MAX;
	if (!core->bin) {
		return false;
	}
	if (!binfile && core->io->desc) {
		fd = core->io->desc->fd;
	}
	// Find first available binfile
	if (fd == UT32_MAX) {
		return false;
	}
	binfile = r_bin_file_find_by_fd (core->bin, fd);
	if (!binfile) {
		return false;
	}
	r_bin_file_set_cur_binfile (core->bin, binfile);
	return true;
}

static void _print_strings(RCore *core, RVecRBinString *list, PJ *pj, int mode, int va, ut64 skip, ut64 count, int type_filter) {
	RTable *table = r_core_table_new (core, "strings");
	if (!table) {
		return;
	}
	R_CRITICAL_ENTER (core);
	const bool realstr = IS_MODE_SET (mode) && r_config_get_b (core->config, "bin.str.real");
	bool b64str = r_config_get_i (core->config, "bin.str.debase64");
	int minstr = r_config_get_i (core->config, "bin.str.min");
	int maxstr = r_config_get_i (core->config, "bin.str.max");
	RBin *bin = core->bin;
	RBinObject *obj = r_bin_cur_object (bin);
	RBinString *it, *string;

	bin->options.minstrlen = minstr;
	bin->options.maxstrlen = maxstr;
	ut64 printed = 0;

	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "fs strings");
	} else if (IS_MODE_SET (mode) && r_config_get_i (core->config, "bin.strings")) {
		r_flag_space_set (core->flags, R_FLAGS_FS_STRINGS);
		r_cons_break_push (core->cons, NULL, NULL);
	} else if (IS_MODE_NORMAL (mode)) {
		r_table_set_columnsf (table, "nXXnnsss", "nth", "paddr", "vaddr", "len", "size", "section", "type", "string");
	}
	RBinString b64 = { 0 };
	if (list) {
	R_VEC_FOREACH (list, it) {
		// string may point to the decoded b64 copy, never use it as the cursor
		string = it;
		ut64 paddr = string->paddr;
		ut64 vaddr = rva (core->bin, paddr, string->vaddr, va);
		if (!r_bin_string_filter (bin, string->string, vaddr)) {
			continue;
		}
		if (string->length < minstr) {
			continue;
		}
		if (maxstr && string->length > maxstr) {
			continue;
		}
		if (type_filter && string->type != type_filter) {
			continue;
		}
#if FALSE_POSITIVES
		{
			int *block_list = r_utf_block_list ((const ut8 *)string->string, -1, NULL);
			if (block_list) {
				if (block_list[0] == 0 && block_list[1] == -1) {
					/* Don't show block list if
					just Basic Latin (0x00 - 0x7F) */
					// nothing
				} else {
					continue;
				}
			}
		}
#endif
		if (b64str) {
			ut8 *s = r_base64_decode_dyn (string->string, -1, NULL, true);
			if (R_STR_ISNOTEMPTY (s) && IS_PRINTABLE (*s)) {
				// TODO: add more checks
				free (b64.string);
				memcpy (&b64, string, sizeof (b64));
				b64.string = (char *)s;
				b64.size = strlen (b64.string);
				string = &b64;
			} else {
				free (s);
			}
		}
		if (IS_MODE_SET (mode)) {
			if (r_cons_is_breaked (core->cons)) {
				break;
			}
			if (string->size > 0) {
				r_meta_set (core->anal, R_META_TYPE_STRING, vaddr, string->size, string->string);
			}
			char *str = (core->bin->prefix)
				? r_str_newf ("%s.str.%s", core->bin->prefix, string->string)
				: r_str_newf ("str.%s", string->string);
			r_flag_name_filter (core->flags, str);
			RFlagItem *fi = r_flag_set (core->flags, str, vaddr, string->size);
			if (fi) {
				r_flag_item_set_rawname (core->flags, fi, string->string);
				if (realstr) {
					char *es = r_str_escape (string->string);
					char *s = r_str_newf ("\"%s\"", es);
					r_flag_item_set_realname (core->flags, fi, s);
					free (s);
					free (es);
				}
			}
			free (str);
			continue;
		}
		if (skip > 0) {
			skip--;
			continue;
		}
		if (count > 0 && printed >= count) {
			break;
		}
		printed++;
		RBinSection *section = obj? r_bin_get_section_at (obj, paddr, 0): NULL;
		const char *section_name = section? section->name: "";
		const char *type_string = r_bin_string_type (string->type);
		if (IS_MODE_SIMPLE (mode) && !IS_MODE_JSON (mode)) {
			r_cons_printf (core->cons, "0x%" PFMT64x " %d %d %s\n", vaddr,
				string->size, string->length, string->string);
		} else if (IS_MODE_SIMPLEST (mode)) {
			r_cons_println (core->cons, string->string);
		} else if (IS_MODE_JSON (mode) && IS_MODE_SIMPLE (mode)) {
			pj_o (pj);
			pj_kn (pj, "vaddr", vaddr);
			pj_ks (pj, "string", string->string);
			pj_end (pj);
		} else if (IS_MODE_JSON (mode)) {
			int *block_list;
			pj_o (pj);
			pj_kn (pj, "vaddr", vaddr);
			pj_kn (pj, "paddr", paddr);
			pj_kn (pj, "ordinal", string->ordinal);
			pj_kn (pj, "size", string->size);
			pj_kn (pj, "length", string->length);
			pj_ks (pj, "section", section_name);
			pj_ks (pj, "type", type_string);
			pj_ks (pj, "string", string->string);

			switch (string->type) {
			case R_STRING_TYPE_UTF8:
			case R_STRING_TYPE_WIDE:
			case R_STRING_TYPE_WIDE32:
				block_list = r_utf_block_list ((const ut8 *)string->string, -1, NULL);
				if (block_list) {
					if (block_list[0] == 0 && block_list[1] == -1) {
						/* Don't include block list if
						just Basic Latin (0x00 - 0x7F) */
					} else {
						int *block_ptr = block_list;
						pj_k (pj, "blocks");
						pj_a (pj);
						for (; *block_ptr != -1; block_ptr++) {
							const char *utfName = r_utf_block_name (*block_ptr);
							pj_s (pj, r_str_get (utfName));
						}
						pj_end (pj);
					}
					R_FREE (block_list);
				}
				break;
			}
			pj_end (pj);
		} else if (IS_MODE_RAD (mode)) {
			char *str = (core->bin->prefix)
				? r_str_newf ("%s.str.%s", core->bin->prefix, string->string)
				: r_str_newf ("str.%s", string->string);
			r_flag_name_filter (core->flags, str);
			r_cons_printf (core->cons, "'f %s %u 0x%08" PFMT64x "\n"
						"'@0x%08" PFMT64x "'Cs %u\n",
				str, string->size, vaddr,
				vaddr, string->size);
			free (str);
		} else {
			int *block_list;
			char *str = string->string;
			char *no_dbl_bslash_str = NULL;
			if (!core->print->esc_bslash) {
				char *ptr;
				for (ptr = str; *ptr; ptr++) {
					if (*ptr != '\\') {
						continue;
					}
					if (*(ptr + 1) == '\\') {
						if (!no_dbl_bslash_str) {
							no_dbl_bslash_str = strdup (str);
							if (!no_dbl_bslash_str) {
								break;
							}
							ptr = no_dbl_bslash_str + (ptr - str);
						}
						memmove (ptr + 1, ptr + 2, strlen (ptr + 2) + 1);
					}
				}
				if (no_dbl_bslash_str) {
					str = no_dbl_bslash_str;
				}
			}

			char *blocks = NULL;
			RStrBuf *buf = r_strbuf_new (str);
			switch (string->type) {
			case R_STRING_TYPE_UTF8:
			case R_STRING_TYPE_WIDE:
			case R_STRING_TYPE_WIDE32:
				block_list = r_utf_block_list ((const ut8 *)string->string, -1, NULL);
				if (block_list) {
					if (block_list[0] == 0 && block_list[1] == -1) {
						/* Don't show block list if
						just Basic Latin (0x00 - 0x7F) */
						free (block_list);
						break;
					}
					int *block_ptr = block_list;
					RStrBuf *sb = r_strbuf_new ("");
					// a bit noisy and useless for listing here imho
					for (; *block_ptr != -1; block_ptr++) {
						if (block_ptr != block_list) {
							r_strbuf_append (sb, ",");
						}
						const char *name = r_utf_block_name (*block_ptr);
						if (name) {
							r_strbuf_append (sb, name);
						}
					}
					free (block_list);
					blocks = r_strbuf_drain (sb);
				}
				break;
			}
			char *bufstr = r_strbuf_drain (buf);
			r_table_add_rowf (table, "nXXddsss", (ut64)string->ordinal, paddr, vaddr,
				(int)string->length, (int)string->size, section_name,
				type_string, bufstr);
			free (blocks);
			free (bufstr);
			free (no_dbl_bslash_str);
		}
	}
	}
	R_FREE (b64.string);
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	} else if (IS_MODE_SET (mode)) {
		r_cons_break_pop (core->cons);
	} else if (IS_MODE_NORMAL (mode)) {
		bool show_table = true;
		if (core->table_query) {
			show_table = r_table_query (table, core->table_query);
		}
		if (show_table) {
			char *s = r_table_tostring (table);
			if (s) {
				r_cons_print (core->cons, s);
				free (s);
			}
		}
	}
	r_table_free (table);
	R_CRITICAL_LEAVE (core);
}

R_IPI bool bin_raw_strings(RCore *core, PJ *pj, int mode, int va, ut64 skip, ut64 count, int type_filter) {
	RBinFile *bf = r_bin_cur (core->bin);
	bool new_bf = false;
	if (bf && bf->file && strstr (bf->file, "malloc://")) {
		// sync bf->buf to search string on it
		ut8 *tmp = R_NEWS (ut8, bf->size);
		if (!tmp) {
			return false;
		}
		r_io_read_at (core->io, 0, tmp, bf->size);
		r_buf_write_at (bf->buf, 0, tmp, bf->size);
		free (tmp);
	}
	if (!core->io->desc) {
		R_LOG_ERROR ("Core doesnt have any file");
		if (IS_MODE_JSON (mode)) {
			pj_a (pj);
			pj_end (pj);
			return true;
		}
		return false;
	}
	if (!bf) {
		bf = R_NEW0 (RBinFile);
		RIODesc *desc = core->io->desc;
		if (!desc) {
			free (bf);
			return false;
		}
		bf->file = strdup (desc->name);
		bf->size = r_io_desc_size (desc);
		if (bf->size == UT64_MAX) {
			free (bf->file);
			free (bf);
			return false;
		}
		bf->buf = r_buf_new_with_io (&core->bin->iob, core->io->desc->fd);
		bf->bo = NULL;
		bf->rbin = core->bin;
		new_bf = true;
		va = false;
	}
	RVecRBinString *strings = r_bin_raw_strings (bf, 0);
	_print_strings (core, strings, pj, mode, va, skip, count, type_filter);
	RVecRBinString_free (strings);
	if (new_bf) {
		r_unref (bf->buf);
		bf->buf = NULL;
		bf->id = -1;
		r_bin_file_free (bf);
	}
	return true;
}

R_IPI bool bin_strings(RCore *core, PJ *pj, int mode, int va, ut64 skip, ut64 count, int type_filter) {
	RBinFile *binfile = r_bin_cur (core->bin);
	RBinPlugin *plugin = r_bin_file_cur_plugin (binfile);
	int rawstr = r_config_get_i (core->config, "bin.str.raw");
	if (!binfile || !plugin) {
		return false;
	}
	if (!r_config_get_i (core->config, "bin.strings")) {
		return false;
	}
	if (plugin->info && plugin->meta.name) {
		if (!strcmp (plugin->meta.name, "null") && !rawstr) {
			if (IS_MODE_JSON (mode)) {
				pj_a (pj);
				pj_end (pj);
				return true;
			}
			return false;
		}
	}
	RVecRBinString *list = r_bin_get_strings (core->bin);
	if (list) {
		_print_strings (core, list, pj, mode, va, skip, count, type_filter);
		return true;
	}
	return false;
}

static const char *get_compile_time(Sdb *binFileSdb) {
	Sdb *info_ns = sdb_ns (binFileSdb, "info", false);
	const char *timeDateStamp_string = sdb_const_get (info_ns,
		"image_file_header.TimeDateStamp_string", 0);
	return timeDateStamp_string;
}

static bool is_executable(RBinObject *bo) {
	RBinSection *sec;
	R_RETURN_VAL_IF_FAIL (bo, false);
	if (bo->info && bo->info->arch) {
		return true;
	}
	R_VEC_FOREACH (&bo->sections_vec, sec) {
		if (sec->perm & R_PERM_X) {
			return true;
		}
	}
	return false;
}

static void sdb_concat_by_path(Sdb *s, const char *path) {
	Sdb *db = sdb_new (0, path, 0);
	if (db) {
		sdb_merge (s, db);
		sdb_close (db);
		sdb_free (db);
	}
}

static void set_default_cc(RCore *core) {
	// we can safely assume that ISVM archs have get_cc and the default for them must be dyncc
	if (r_arch_info (core->anal->arch, R_ARCH_INFO_ISVM) == R_ARCH_INFO_ISVM) {
		r_anal_set_cc_default (core->anal, "dyncc");
#if 0
		RBinFile *bf = r_bin_cur (core->bin);
		RBinPlugin *bp = bf? r_bin_file_cur_plugin (bf): NULL;
		if (bp && bp->get_cc && !r_anal_cc_default (core->anal)) {
			r_anal_set_cc_default (core->anal, "dyncc");
		}
#endif
	} else {
		// same as "tcc `arcc`"
		char *s = r_reg_profile_to_cc (core->anal->reg);
		if (s) {
			if (!r_anal_cc_set (core->anal, s)) {
				R_LOG_WARN ("Invalid CC from reg profile");
			} else if (!r_anal_cc_default (core->anal)) {
				r_anal_set_cc_default (core->anal, "reg");
			}
			free (s);
		} else {
			R_LOG_WARN ("Cannot derive CC from reg profile");
		}
	}
}

R_API void r_core_anal_type_init(RCore *core) {
	R_RETURN_IF_FAIL (core && core->anal);
	const char *dir_prefix = r_config_get (core->config, "dir.prefix");
	const char *os = r_config_get (core->config, "asm.os");
	RBinInfo *info;
	if (!os) {
		os = "";
	}
	info = r_bin_get_info (core->bin);
	r_anal_types_reload (core->anal, dir_prefix, os, info? info->subsystem: NULL);
}

R_API void r_core_anal_cc_init(RCore *core) {
	R_RETURN_IF_FAIL (core);
	char *anal_arch = strdup (r_config_get (core->config, "anal.arch"));
	if (anal_arch && !strcmp (anal_arch, "r2ghidra")) {
		free (anal_arch);
		anal_arch = strdup (r_config_get (core->config, "asm.cpu"));
	}
	if (!anal_arch) {
		return;
	}
	RCorePriv *priv = core->priv;
	const int bits = core->anal->config->bits;
	r_str_after (anal_arch, '.');
	if (priv->old_bits != -1) {
		if (priv->old_bits == bits) {
			if (!strcmp (priv->old_arch, anal_arch)) {
				free (anal_arch);
				return;
			}
		}
	}
	priv->old_bits = bits;
	free (priv->old_arch);
	priv->old_arch = strdup (anal_arch);
#if HAVE_GPERF
	char *k = r_str_newf ("cc_%s_%d", anal_arch, bits);
	SdbGperf *gp = r_anal_get_gperf_cc (k);
	free (k);
	r_anal_cc_reset (core->anal);
	if (gp) {
		Sdb *gd = sdb_new0 ();
		sdb_open_gperf (gd, gp);
		sdb_merge (core->anal->sdb_cc, gd);
		sdb_close (gd);
		sdb_free (gd);
	}
	set_default_cc (core);
#else
	const char *dir_prefix = r_config_get (core->config, "dir.prefix");
	char *dbpath = r_str_newf (R_JOIN_3_PATHS ("%s", R2_SDB_FCNSIGN, "cc-%s-%d.sdb"),
		dir_prefix, anal_arch, bits);
	char *fcnsigndir = r_xdg_datadir ("fcnsign");
	char *dbhomepath = r_str_newf ("%s/cc-%s-%d.sdb", fcnsigndir, anal_arch, bits);
	free (fcnsigndir);
	Sdb *cc = core->anal->sdb_cc;
	// Avoid sdb reloading
	if (cc->path && (!strcmp (cc->path, dbpath) || !strcmp (cc->path, dbhomepath))) {
		free (anal_arch);
		free (dbpath);
		free (dbhomepath);
		return;
	}
	r_anal_cc_reset (core->anal);
	set_default_cc (core);
	R_FREE (cc->path);
	if (r_file_exists (dbhomepath)) {
		sdb_concat_by_path (cc, dbhomepath);
		cc->path = strdup (dbhomepath);
	}
	if (r_file_exists (dbpath)) {
		sdb_concat_by_path (cc, dbpath);
		cc->path = strdup (dbpath);
	}
	if (anal_arch && sdb_isempty (core->anal->sdb_cc)) {
		R_LOG_WARN ("Missing calling conventions for '%s' %d. Deriving it from the regprofile", anal_arch, bits);
	}
	free (dbpath);
	free (dbhomepath);
#endif
	free (anal_arch);
}

typedef struct {
	RList *libraries;
	RStrBuf *types;
} TypeLibraryMatch;

static bool match_library_types(void *user, const char *key, const char *value) {
	TypeLibraryMatch *match = user;
	if (!r_str_startswith (key, "library.") || R_STR_ISEMPTY (value)) {
		return true;
	}
	RListIter *iter;
	const char *lib;
	r_list_foreach (match->libraries, iter, lib) {
		const char *name = r_file_basename (lib);
		if (r_str_startswith (name, "lib")) {
			name += 3;
		}
		if (r_str_glob (name, key + 8)) {
			if (r_strbuf_length (match->types) && !r_strbuf_append (match->types, ",")) {
				return false;
			}
			return r_strbuf_append (match->types, value);
		}
	}
	return true;
}

static void set_library_types(RCore *core, RBinObject *obj) {
	r_core_anal_type_init (core);
	RAnalPriv *priv = R_ANAL_PRIV (core->anal);
	RStrBuf *types = r_strbuf_new ("");
	if (!types) {
		return;
	}
	TypeLibraryMatch match = { obj? obj->libs: NULL, types };
	if (!priv->types_index || !sdb_foreach (priv->types_index, match_library_types, &match)) {
		r_strbuf_free (types);
		return;
	}
	char *names = r_strbuf_drain (types);
	if (!names) {
		return;
	}
	if (!strcmp (priv->types_libraries? priv->types_libraries: "", names)) {
		free (names);
		return;
	}
	free (priv->types_libraries);
	priv->types_libraries = names;
	priv->types_dirty = true;
}

static bool bin_hash_matches(RCore *core, RBinFile *bf, const RBinHash *h) {
	RMutaBind *mb = &core->bin->mb;
	ut8 *data = mb->hash? R_NEWS (ut8, h->to): NULL;
	if (!data) {
		return false;
	}
	bool matches = false;
	if (r_buf_read_at (bf->buf, h->from, data, h->to) == h->to) {
		int digest_len = 0;
		ut8 *digest = mb->hash (mb, h->type, data, h->to, &digest_len);
		matches = digest && digest_len == h->len && !memcmp (digest, h->buf, h->len);
		free (digest);
	}
	free (data);
	return matches;
}

static bool bin_info(RCore *core, PJ *pj, int mode, ut64 laddr) {
	int i, j, v;
	char str[32];
	RBinInfo *info = r_bin_get_info (core->bin);
	RBinFile *bf = r_bin_cur (core->bin);
	if (IS_MODE_SET (mode)) {
		set_library_types (core, bf? bf->bo: NULL);
	}
	if (!bf) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	RBinObject *obj = bf->bo;

	if (!info || !obj) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_end (pj);
			return true;
		}
		return false;
	}
	bool havecode = is_executable (obj) | (!!obj->entries);
	const char *compiled = get_compile_time (bf->sdb);
	const bool isvm = r_arch_info (core->anal->arch, R_ARCH_INFO_ISVM) == R_ARCH_INFO_ISVM;
	int bits = info->bits;
	if (bits < 1) {
		bits = r_config_get_i (core->config, "asm.bits");
		if (bits < 1) {
			bits = R_SYS_BITS;
		}
	}

	if (IS_MODE_SET (mode)) {
		r_config_set (core->config, "file.type", info->rclass);
		r_config_set (core->config, "cfg.bigendian",
			info->big_endian? "true": "false");
		if (isvm) {
			r_config_set_i (core->config, "asm.sub.varmin", 16);
		}
		if (!info->rclass || strcmp (info->rclass, "fs")) {
			if (info->lang && info->lang[0] != '?') {
				r_config_set (core->config, "bin.lang", info->lang);
			}
			r_config_set (core->config, "asm.os", info->os);
			if (info->rclass && !strcmp (info->rclass, "pe")) {
				r_config_set (core->config, "anal.cxxabi", "msvc");
			} else {
				r_config_set (core->config, "anal.cxxabi", "itanium");
			}
			if (R_STR_ISNOTEMPTY (info->abi)) {
				r_config_set (core->config, "asm.abi", info->abi);
			}
			// we can take the eabi from bin.features from arm (f.ex eabi4 eabi5)
			if (info->arch) {
				r_config_set (core->config, "asm.arch", info->arch);
				r_config_set (core->config, "anal.arch", info->arch);
				snprintf (str, sizeof (str), "%i", bits);
				r_config_set (core->config, "asm.bits", str);
			}
			// r_config_set (core->config, "arch.decoder", info->arch);
			if (R_STR_ISNOTEMPTY (info->charset)) {
				r_config_set (core->config, "cfg.charset", info->charset);
			}
			r_config_set (core->config, "asm.dwarf",
				(R_BIN_DBG_STRIPPED & info->dbg_info)? "false": "true");
			if (R_STR_ISNOTEMPTY (info->cpu)) {
				r_config_set (core->config, "asm.cpu", info->cpu);
			}
		}
		r_core_anal_type_init (core);
		r_core_anal_cc_init (core);
		if (info->default_cc && r_anal_cc_exist (core->anal, info->default_cc)) {
			r_config_set (core->config, "anal.cc", info->default_cc);
		}
	} else if (IS_MODE_SIMPLE (mode)) {
		r_cons_printf (core->cons, "arch %s\n", info->arch);
		if (R_STR_ISNOTEMPTY (info->cpu)) {
			r_cons_printf (core->cons, "cpu %s\n", info->cpu);
		}
		if (R_STR_ISNOTEMPTY (info->charset)) {
			r_cons_printf (core->cons, "charset %s\n", info->charset);
		}
		r_cons_printf (core->cons, "bits %d\n", bits);
		r_cons_printf (core->cons, "os %s\n", info->os);
		r_cons_printf (core->cons, "endian %s\n", info->big_endian? "big": "little");
	} else if (IS_MODE_RAD (mode)) {
		if (isvm) {
			r_cons_printf (core->cons, "'e asm.sub.varmin=16\n");
		}
		if (info->type && !strcmp (info->type, "fs")) {
			r_cons_printf (core->cons, "e file.type=fs\n");
			r_cons_printf (core->cons, "'m /root %s 0\n", info->arch);
		} else {
			r_cons_printf (core->cons, "e cfg.bigendian=%s\n"
						"e asm.bits=%i\n"
						"e asm.dwarf=%s\n",
				r_str_bool (info->big_endian),
				bits,
				r_str_bool (R_BIN_DBG_STRIPPED & info->dbg_info));
			int v = r_arch_info (core->anal->arch, R_ARCH_INFO_CODE_ALIGN);
			r_cons_printf (core->cons, "e arch.codealign=%d\n", (v > 0)? v: 0);
			if (R_STR_ISNOTEMPTY (info->lang) && info->lang[0] != '?') {
				r_cons_printf (core->cons, "'e bin.lang=%s\n", info->lang);
			}
			if (R_STR_ISNOTEMPTY (info->charset)) {
				r_cons_printf (core->cons, "'e cfg.charset=%s\n", info->charset);
			}
			if (R_STR_ISNOTEMPTY (info->rclass)) {
				r_cons_printf (core->cons, "'e file.type=%s\n", info->rclass);
			}
			if (info->os) {
				r_cons_printf (core->cons, "'e asm.os=%s\n", info->os);
			}
			if (info->arch) {
				r_cons_printf (core->cons, "'e asm.arch=%s\n", info->arch);
			}
			if (R_STR_ISNOTEMPTY (info->cpu)) {
				r_cons_printf (core->cons, "'e asm.cpu=%s\n", info->cpu);
			}
			if (R_STR_ISNOTEMPTY (info->abi)) {
				r_cons_printf (core->cons, "'e asm.abi=%s\n", info->abi);
			}
			if (R_STR_ISNOTEMPTY (info->default_cc)) {
				r_cons_printf (core->cons, "'e anal.cc=%s\n", info->default_cc);
			}
		}
	} else {
		// XXX: if type is 'fs' show something different?
		char *tmp_buf;
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
		}
		pair_str (core, pj, "arch", info->arch);
		if (R_STR_ISNOTEMPTY (info->cpu)) {
			pair_str (core, pj, "cpu", info->cpu);
		}
		ut64 baddr = r_bin_get_baddr (core->bin);
		if (baddr != UT64_MAX) {
			pair_ut64x (core, pj, "baddr", baddr);
		}
		pair_ut64 (core, pj, "binsz", r_bin_get_size (core->bin));
		pair_str (core, pj, "bintype", info->rclass);
		if (R_STR_ISNOTEMPTY (info->charset)) {
			pair_str (core, pj, "charset", info->charset);
		}
		pair_int (core, pj, "bits", bits);
		pair_bool (core, pj, "canary", info->has_canary);
		if (info->has_nobtcfi) {
			pair_bool (core, pj, "nobtcfi", info->has_nobtcfi);
		}
		if (info->dbglink) {
			pair_str (core, pj, "dbglink", info->dbglink);
		}
		pair_bool (core, pj, "injprot", info->has_libinjprot);
		if (info->has_retguard != -1) {
			pair_bool (core, pj, "retguard", info->has_retguard);
		}
		pair_str (core, pj, "class", info->bclass);
		if (info->actual_checksum) {
			/* computed checksum */
			pair_str (core, pj, "cmp.csum", info->actual_checksum);
			// a zero header checksum means the linker did not set it
			const ut64 claimed = info->claimed_checksum? r_num_get (NULL, info->claimed_checksum): 0;
			if (claimed) {
				pair_bool (core, pj, "csum.ok", claimed == r_num_get (NULL, info->actual_checksum));
			}
		}
		pair_str (core, pj, "compiled", compiled);
		pair_str (core, pj, "compiler", info->compiler);
		if (R_STR_ISNOTEMPTY (info->flags)) {
			pair_str (core, pj, "flags", info->flags);
		}
		if (R_STR_ISNOTEMPTY (info->abi)) {
			pair_str (core, pj, "abi", info->abi);
		}
		pair_bool (core, pj, "crypto", info->has_crypto);
		pair_str (core, pj, "dbg_file", info->debug_file_name);
		pair_str (core, pj, "endian", info->big_endian? "big": "little");
		if (info->rclass && !strcmp (info->rclass, "mdmp")) {
			tmp_buf = sdb_get (bf->sdb, "mdmp.flags", 0);
			if (tmp_buf) {
				pair_str (core, pj, "flags", tmp_buf);
				free (tmp_buf);
			}
		}
		pair_bool (core, pj, "havecode", havecode);
		if (havecode) {
			if (info->claimed_checksum) {
				/* checksum specified in header */
				pair_str (core, pj, "hdr.csum", info->claimed_checksum);
			}
			pair_str (core, pj, "guid", info->guid);
			pair_str (core, pj, "intrp", info->intrp);
			pair_ut64x (core, pj, "laddr", laddr);
			if (info->lang && *info->lang != '?') {
				pair_str (core, pj, "lang", info->lang);
			}
			pair_bool (core, pj, "linenum", R_BIN_DBG_LINENUMS & info->dbg_info);
			pair_bool (core, pj, "lsyms", R_BIN_DBG_SYMS & info->dbg_info);
			pair_str (core, pj, "machine", info->machine);
			pair_bool (core, pj, "nx", info->has_nx);
			pair_str (core, pj, "os", info->os);
			if (info->rclass && !strcmp (info->rclass, "pe")) {
				pair_bool (core, pj, "overlay", info->pe_overlay);
			}
			pair_str (core, pj, "cc", info->default_cc);
			pair_bool (core, pj, "pic", info->has_pi);
			pair_bool (core, pj, "relocs", R_BIN_DBG_RELOCS & info->dbg_info);
			Sdb *sdb_info = sdb_ns (obj->kv, "info", false);
			if (sdb_info) {
				tmp_buf = sdb_get (sdb_info, "elf.relro", 0);
				if (R_STR_ISNOTEMPTY (tmp_buf)) {
					pair_str (core, pj, "relro", tmp_buf);
				}
				free (tmp_buf);
			}
			pair_str (core, pj, "rpath", info->rpath);
			if (info->rclass && !strcmp (info->rclass, "pe")) {
				// this should be moved if added to mach0 (or others)
				pair_bool (core, pj, "signed", info->signature);
			}
			pair_bool (core, pj, "sanitize", info->has_sanitizers);
			// ELF states static linking in its program headers, other formats fall back to an empty lib list
			const bool is_elf = info->rclass && !strcmp (info->rclass, "elf");
			const bool is_static = (info->dbg_info & R_BIN_DBG_STATIC) || (!is_elf && r_list_empty (obj->libs));
			pair_bool (core, pj, "static", is_static);
			if (info->rclass && !strcmp (info->rclass, "mdmp")) {
				v = sdb_num_get (bf->sdb, "mdmp.streams", 0);
				if (v != -1) {
					pair_int (core, pj, "streams", v);
				}
			}
			pair_bool (core, pj, "stripped", R_BIN_DBG_STRIPPED & info->dbg_info);
			pair_bool (core, pj, "uncaps", R_BIN_DBG_UNCAPS & info->dbg_info);
			pair_str (core, pj, "subsys", info->subsystem);
			pair_bool (core, pj, "va", info->has_va);
		}
		if (IS_MODE_JSON (mode)) {
			pj_ko (pj, "checksums");
		}
		for (i = 0; info->sum[i].type; i++) {
			RBinHash *h = &info->sum[i];
			const bool valid = bin_hash_matches (core, bf, h);
			if (IS_MODE_JSON (mode)) {
				pj_ko (pj, h->type);
				char *buf = malloc (2 * h->len + 1);
				if (!buf) {
					return false;
				}
				for (j = 0; j < h->len; j++) {
					snprintf (buf + 2 * j, 3, "%02x", h->buf[j]);
				}
				pj_ks (pj, "hex", buf);
				pj_kb (pj, "valid", valid);
				free (buf);
				pj_end (pj);
			} else {
				r_cons_printf (core->cons, "%s  %" PFMT64u "-%" PFMT64u "c  ", h->type, h->from, h->to + h->from);
				for (j = 0; j < h->len; j++) {
					r_cons_printf (core->cons, "%02x", h->buf[j]);
				}
				r_cons_println (core->cons, valid? "": "  mismatch");
			}
		}
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
			pj_end (pj);
		}
	}
	const char *dir_prefix = r_config_get (core->config, "dir.prefix");
	char *spath = r_str_newf ("%s/" R2_SDB_FCNSIGN "/spec.sdb", dir_prefix);
	if (r_file_exists (spath)) {
		sdb_concat_by_path (core->anal->sdb_fmts, spath);
	}
	free (spath);
	return true;
}

typedef struct {
	size_t *line_starts;
	char *content;
	size_t line_count;
} FileLines;

static void file_lines_free(FileLines *file) {
	if (!file) {
		return;
	}
	free (file->line_starts);
	free (file->content);
	free (file);
}

FileLines *read_file_lines(const char *path) {
	FileLines *result = R_NEW0 (FileLines);
	result->content = r_file_slurp (path, NULL);
	if (result->content) {
		result->line_starts = r_str_split_lines (result->content, &result->line_count);
	}
	if (!result->content || !result->line_starts) {
		R_FREE (result);
	}
	return result;
}

static void file_lines_free_kv(HtPPKv *kv) {
	free (kv->key);
	file_lines_free (kv->value);
}

#define BIN_DWARF_STARTUP_LINE_LIMIT (16 * 1024 * 1024)

static bool bin_addrline_is_large_dwarf(RBinFile *bf, const char **section_name, ut64 *section_size) {
	// compressed line tables count with their inflated size
	const ut64 size = (bf && bf->bo)? r_bin_dwarf_line_size (bf, section_name): 0;
	if (section_size) {
		*section_size = size;
	}
	return size > BIN_DWARF_STARTUP_LINE_LIMIT;
}

static void bin_addrline_warn_large_dwarf(RBinFile *bf, bool skipped) {
	const char *section_name = NULL;
	ut64 section_size = 0;
	if (!bin_addrline_is_large_dwarf (bf, &section_name, &section_size)) {
		return;
	}
	const char *name = r_str_get (section_name);
	ut64 mb = section_size / (1024 * 1024);
	if (skipped) {
		R_LOG_WARN ("Skipping automatic DWARF addrline load for large %s section (%" PFMT64u "MB). "
			"Use `idx` to list source files or `id` to dump debug info explicitly, or "
			"`e bin.dbginfo=false` to disable it; `id` can produce several GB of output", name, mb);
	} else {
		R_LOG_WARN ("Loading large DWARF %s section (%" PFMT64u "MB). "
			"The `id` command can produce several GB of output; consider `idx` for source files "
			"or `e bin.dbginfo=false` when debug info is not needed", name, mb);
	}
}

static bool bin_addrline_is_script_mode(int mode) {
	return mode == '*' || (mode & R_MODE_RADARE);
}

typedef struct {
	bool enabled;
	bool flush;
	bool last;
	bool pageable;
	int maxpage;
} BinConsStreamState;

static void bin_cons_stream_begin(RCore *core, BinConsStreamState *state) {
	if (!core || !core->cons || !core->cons->context || !state) {
		return;
	}
	RConsContext *ctx = core->cons->context;
	state->enabled = true;
	state->flush = ctx->flush;
	state->last = ctx->lastEnabled;
	state->pageable = ctx->pageable;
	state->maxpage = core->cons->maxpage;
	r_cons_flush (core->cons);
	ctx->flush = true;
	ctx->lastEnabled = false;
	ctx->pageable = false;
	core->cons->maxpage = 0;
}

static void bin_cons_stream_end(RCore *core, BinConsStreamState *state) {
	if (!state || !state->enabled || !core || !core->cons || !core->cons->context) {
		return;
	}
	r_cons_flush (core->cons);
	RConsContext *ctx = core->cons->context;
	ctx->flush = state->flush;
	ctx->lastEnabled = state->last;
	ctx->pageable = state->pageable;
	core->cons->maxpage = state->maxpage;
	state->enabled = false;
}

static void bin_addrline_break_begin(RCore *core, bool *state) {
	if (!state || *state || !core || !core->cons) {
		return;
	}
	r_cons_break_push (core->cons, NULL, NULL);
	*state = true;
}

static void bin_addrline_break_end(RCore *core, bool *state) {
	if (!state || !*state || !core || !core->cons) {
		return;
	}
	r_cons_break_pop (core->cons);
	*state = false;
}

static void bin_dwarf_process_info(RCore *core, RBinFile *bf, RVecDwarfAbbrevDecl *da) {
	RBinDwarfDebugInfo *info = r_bin_dwarf_parse_info (bf, da);
	if (!info) {
		return;
	}
	HtUP *loc_table = r_bin_dwarf_parse_loc (bf, core->anal->config->bits / 8);
	RBinDwarfLocLists *loclists = r_bin_dwarf_loclists_new (bf);
	RAnalDwarfContext ctx = {
		.info = info,
		.loc = loc_table,
		.loclists = loclists,
		.loclist_foreach = r_bin_dwarf_loclists_foreach
	};
	r_anal_dwarf_process_info (core->anal, &ctx);
	r_bin_dwarf_free_loc (loc_table);
	r_bin_dwarf_loclists_free (loclists);
	r_bin_dwarf_free_debug_info (info);
}

static void bin_dwarf_print_string(RCore *core, char *text) {
	if (text) {
		r_cons_print (core->cons, text);
	}
	free (text);
}

static bool bin_addrline_maybe(RCore *core, PJ *pj, int mode, bool allow_large) {
	RBinAddrline *row;
	RListIter *iter;
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	}
	if (!r_config_get_b (core->config, "bin.dbginfo")) {
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		return false;
	}
	RBinFile *bf = r_bin_cur (core->bin);
	RBinPlugin *plugin = r_bin_file_cur_plugin (bf);
	if (!bf) {
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		return false;
	}
	RList *list = NULL;
	RList *ownlist = NULL;
	BinConsStreamState stream_state = { 0 };
	bool parser_break_pushed = false;
	if (plugin && plugin->lines) {
		// list is not cloned to improve speed. avoid use after free
		list = plugin->lines (bf);
	} else if (core->bin) {
		bool large_dwarf = bin_addrline_is_large_dwarf (bf, NULL, NULL);
		if (!allow_large && mode == R_MODE_SET && large_dwarf) {
			bin_addrline_warn_large_dwarf (bf, true);
			return true;
		}
		if (large_dwarf && bin_addrline_is_script_mode (mode)) {
			const char *section_name = NULL;
			ut64 section_size = 0;
			bin_addrline_is_large_dwarf (bf, &section_name, &section_size);
			R_LOG_WARN ("Skipping DWARF addrline script for large %s section (%" PFMT64u "MB). "
				"`id*` would emit a very large command stream; use `idx` for source files "
				"or `id` when a full debug dump is really needed",
				r_str_get (section_name), section_size / (1024 * 1024));
			if (IS_MODE_JSON (mode)) {
				pj_end (pj);
			}
			return true;
		}
		if (allow_large || mode == R_MODE_PRINT) {
			bin_addrline_warn_large_dwarf (bf, false);
		}
		if (mode == R_MODE_PRINT && large_dwarf) {
			bin_cons_stream_begin (core, &stream_state);
			bin_addrline_break_begin (core, &parser_break_pushed);
		}
		RVecDwarfAbbrevDecl *da = r_bin_dwarf_parse_abbrev (bf);
		if (da) {
			if (mode == R_MODE_PRINT) {
				if (!r_cons_is_breaked (core->cons)) {
					bin_dwarf_print_string (core, r_bin_dwarf_print_abbrev (da));
				}
				if (!r_cons_is_breaked (core->cons)) {
					bin_dwarf_print_string (core, r_bin_dwarf_print_info (bf, da));
				}
				if (!r_cons_is_breaked (core->cons)) {
					bin_dwarf_print_string (core, r_bin_dwarf_print_loc_stream (bf, core->anal->config->bits / 8));
				}
				if (!r_cons_is_breaked (core->cons)) {
					bin_dwarf_print_string (core, r_bin_dwarf_print_loclists_stream (bf));
				}
				if (!r_cons_is_breaked (core->cons)) {
					bin_dwarf_print_string (core, r_bin_dwarf_print_aranges (bf));
				}
			} else {
				if (mode == R_MODE_SET) {
					// The full info walk records compilation directories as it parses each CU.
					bin_dwarf_process_info (core, bf, da);
				} else {
					r_bin_dwarf_parse_comp_dirs (bf, da);
				}
			}
			r_bin_dwarf_free_debug_abbrev (da);
		}
		if (!r_cons_is_breaked (core->cons)) {
			char *text = NULL;
			bool want_text = mode == R_MODE_PRINT || bin_addrline_is_script_mode (mode);
			list = ownlist = r_bin_dwarf_parse_line (bf, mode, want_text? &text: NULL);
			bin_dwarf_print_string (core, text);
		}
		bin_addrline_break_end (core, &parser_break_pushed);
		bin_cons_stream_end (core, &stream_state);
	}
	if (!list) {
		bin_addrline_break_end (core, &parser_break_pushed);
		bin_cons_stream_end (core, &stream_state);
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		return false;
	}
	if (mode == R_MODE_SET) {
		r_list_free (ownlist);
		return true;
	}

	r_cons_break_push (core->cons, NULL, NULL);
	/* cache file:line contents */
	HtPP *file_lines = ht_pp_new (NULL, file_lines_free_kv, NULL);

	SetP *set = set_p_new ();
	// XXX this leaks like there's no stopper
	r_list_foreach (list, iter, row) {
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		if (mode) {
			// TODO: use 'Cl' instead of CC
			const char *path = r_bin_addrline_str (core->bin, row->file);
			if (!path) {
				continue;
			}
			FileLines *current_lines = ht_pp_find (file_lines, path, NULL);
			if (!current_lines) {
				if (!set_p_contains (set, (void *)path)) {
					set_p_add (set, (void *)path);
					current_lines = read_file_lines (path);
					if (!ht_pp_insert (file_lines, path, current_lines)) {
						file_lines_free (current_lines);
						current_lines = NULL;
					}
				}
			}
			char *line = NULL;

			if (current_lines) {
				int nl = row->line - 1;
				if (nl >= 0 && nl < current_lines->line_count) {
					line = strdup (current_lines->content + current_lines->line_starts[nl]);
				}
			}
			if (line) {
				r_str_filter (line, strlen (line));
				line = r_str_replace (line, "\"", "\\\"", 1);
				line = r_str_replace (line, "\\\\", "\\", 1);
			}
			bool chopPath = !r_config_get_i (core->config, "dir.dwarf.abspath");
			char *file = strdup (path);
			if (chopPath) {
				const char *slash = r_str_lchr (file, '/');
				if (slash) {
					memmove (file, slash + 1, strlen (slash));
				}
			}
			// TODO: implement internal : if ((mode & R_MODE_SET))
			if ((mode & R_MODE_SIMPLE)) {
				r_cons_printf (core->cons, "0x%08" PFMT64x " %s:%d\n",
					row->addr, file, (int)row->line);
			} else if ((mode & R_MODE_SET)) {
				// TODO: use CL here.. but its not necessary.. so better not do anything imho
				// r_core_cmdf (core, "CL %s:%d 0x%08"PFMT64x, file, (int)row->line, row->address);
#if 0
				char *cmt = r_str_newf ("%s:%d %s", file, (int)row->line, r_str_get (line));
				r_meta_set_string (core->anal, R_META_TYPE_COMMENT, row->address, cmt);
				free (cmt);
#endif
			} else if (IS_MODE_JSON (mode)) {
				pj_a (pj);

				pj_o (pj);
				pj_ks (pj, "name", "CC");
				pj_ks (pj, "file", file);
				pj_ki (pj, "line_num", (int)row->line);
				pj_kn (pj, "addr", row->addr);
				pj_end (pj);

				pj_o (pj);
				pj_ks (pj, "name", "CL");
				pj_ks (pj, "file", file);
				pj_ki (pj, "line_num", (int)row->line);
				if (line && *line) {
					pj_ks (pj, "line", line);
				}
				pj_kn (pj, "addr", row->addr);
				pj_end (pj);

				pj_end (pj);
			} else {
				r_str_sanitize (file);
				if (line) {
					r_str_sanitize (line);
				}
				r_cons_printf (core->cons, "'@0x%08" PFMT64x "'CL %s:%d\n",
					row->addr, file, (int)row->line);
				r_cons_printf (core->cons, "'@0x%08" PFMT64x "'CC %s:%d %s\n",
					row->addr, file, row->line, r_str_get (line));
			}
			free (file);
			free (line);
		} else {
			const char *path = r_bin_addrline_str (core->bin, row->file);
			r_cons_printf (core->cons, "0x%08" PFMT64x "\t%s\t%d\n",
				row->addr, r_str_get (path), row->line);
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
	set_p_free (set);
	r_cons_break_pop (core->cons);
	ht_pp_free (file_lines);
	r_list_free (ownlist);
	return true;
}

static bool bin_addrline(RCore *core, PJ *pj, int mode) {
	return bin_addrline_maybe (core, pj, mode, false);
}

R_IPI bool bin_pdb_info(RCore *core, const char *file, PJ *pj, int mode, bool require_match) {
	R_RETURN_VAL_IF_FAIL (core && file, false);

	bool jsonmode = (mode & R_MODE_JSON) && pj;
	ut64 baddr = r_config_get_i (core->config, "bin.baddr");
	if (!baddr && core->bin->cur && core->bin->cur->bo && core->bin->cur->bo->baddr) {
		baddr = core->bin->cur->bo->baddr;
	}
	if (baddr == UT64_MAX) {
		R_LOG_WARN ("Cannot find base address, flags will probably be misplaced");
		baddr = 0;
	}
	RBinPdb pdb = { 0 };

	if (!r_bin_pdb_parser (&pdb, file)) {
		if (jsonmode && !require_match) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	if (!pdb.pdb_parse (&pdb)) {
		R_LOG_ERROR ("pdb was not parsed");
		pdb.finish_pdb_parse (&pdb);
		if (jsonmode && !require_match) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	RBinInfo *info = r_bin_get_info (core->bin);
	char *pdb_guid = r_bin_pdb_guid (&pdb);
	bool matches = info && pdb_guid && info->guid && !r_str_casecmp (info->guid, pdb_guid);
	if (info && pdb_guid && info->guid && !matches) {
		R_LOG_WARN ("%s does not belong to this binary (PDB GUID+age %s, binary %s)", file, pdb_guid, info->guid);
	}
	free (pdb_guid);
	if (require_match && !matches) {
		pdb.finish_pdb_parse (&pdb);
		return false;
	}

	int fmt_mode = 'd'; // default
	if (jsonmode) {
		fmt_mode = 'j';
	} else if (mode == R_MODE_SET) {
		fmt_mode = 's';
		r_core_cmd0 (core, ".iP*");
		return true;
	} else if (mode == '*' || mode == 1 || mode == R_MODE_RADARE) {
		fmt_mode = 'r';
	}

	if (jsonmode) {
		pj_o (pj);
	}
	char *types = pdb.print_types (&pdb, pj, fmt_mode);
	if (types) {
		r_cons_print (core->cons, types);
		free (types);
	}
	char *gvars = pdb.print_gvars (&pdb, baddr, pj, fmt_mode);
	if (gvars) {
		r_cons_print (core->cons, gvars);
		free (gvars);
	}
	// Save compound types into SDB
	r_parse_pdb_types (core->anal, &pdb);
	char *decls = r_bin_get_types (core->bin);
	if (decls) {
		char *errmsg = NULL;
		if (!r_anal_import_c_decls (core->anal, decls, &errmsg) && errmsg) {
			R_LOG_DEBUG ("PDB decl import failed: %s", errmsg);
		}
		free (errmsg);
		free (decls);
	}
	pdb.finish_pdb_parse (&pdb);
	if (jsonmode) {
		pj_end (pj);
	}

	return true;
}

R_API bool r_core_pdb_info(RCore *core, const char *file, PJ *pj, int mode) {
	return bin_pdb_info (core, file, pj, mode, false);
}

static RList *bin_source_files(RCore *core) {
	RBinFile *binfile = core->bin->cur;
	if (!binfile) {
		return NULL;
	}
	if (binfile->addrline.used) {
		return r_bin_addrline_files (core->bin);
	}
	RBinPlugin *plugin = r_bin_file_cur_plugin (binfile);
	if (plugin && plugin->lines) {
		(void)bin_addrline_maybe (core, NULL, R_MODE_SET, true);
		return r_bin_addrline_files (core->bin);
	}
	if (!r_config_get_b (core->config, "bin.dbginfo")) {
		return NULL;
	}
	RList *files = NULL;
	RVecDwarfAbbrevDecl *da = r_bin_dwarf_parse_abbrev (binfile);
	if (da) {
		files = r_bin_dwarf_parse_comp_unit_files (binfile, da);
		r_bin_dwarf_free_debug_abbrev (da);
	}
	if (files && !r_list_empty (files)) {
		return files;
	}
	r_list_free (files);
	return r_bin_dwarf_parse_line_files (binfile);
}

static bool bin_source(RCore *core, PJ *pj, int mode) {
	switch (mode) {
	case R_MODE_JSON:
		pj_a (pj);
		{
			const char *file;
			RListIter *iter;
			RList *files = bin_source_files (core);
			r_list_foreach (files, iter, file) {
				pj_s (pj, file);
			}
			r_list_free (files);
		}
		pj_end (pj);
		break;
	case '*':
	case 1:
	case R_MODE_SET:
		// do nothing here
		return true;
	default:
		{
			RList *files = bin_source_files (core);
			if (files) {
				char *s = r_str_list_join (files, "\n");
				r_cons_println (core->cons, s);
				free (s);
				r_list_free (files);
			}
		}
		break;
	}
	return true;
}

static ut64 a2b(RBin *bin, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (bin, UT64_MAX);
	RBinObject *o = r_bin_cur_object (bin);
	if (o) {
		return o->baddr_shift + addr;
	}
	return addr;
}

static bool bin_main(RCore *core, PJ *pj, int mode, int va) {
	RBinAddr *binmain = r_bin_get_sym (core->bin, R_BIN_SYM_MAIN);
	if (!binmain) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	ut64 addr = va? a2b (core->bin, binmain->vaddr): binmain->paddr;
	bool isthumb = (binmain->bits == 16);
	if (IS_MODE_SET (mode)) {
		r_flag_space_set (core->flags, R_FLAGS_FS_SYMBOLS);
		r_flag_set (core->flags, "main", addr, core->blocksize);
		if (isthumb) {
			r_core_call_at (core, addr, "ahb 16");
		}
	} else if (IS_MODE_SIMPLE (mode)) {
		r_cons_printf (core->cons, "%" PFMT64d, addr);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "'fs symbols\n");
		r_cons_printf (core->cons, "'@0x%08" PFMT64x "'f main\n", addr);
		if (isthumb) {
			r_cons_printf (core->cons, "'@0x%08" PFMT64x "'ahb 16\n", addr);
		}
	} else if (IS_MODE_JSON (mode)) {
		pj_o (pj);
		pj_kn (pj, "vaddr", addr);
		pj_kn (pj, "paddr", binmain->paddr);
		pj_end (pj);
	} else {
		r_cons_printf (core->cons,
			"vaddr=0x%08" PFMT64x " paddr=0x%08" PFMT64x "\n",
			addr, binmain->paddr);
	}
	return true;
}

static inline bool is_initfini(RBinAddr *entry) {
	switch (entry->type) {
	case R_BIN_ENTRY_TYPE_INIT:
	case R_BIN_ENTRY_TYPE_FINI:
	case R_BIN_ENTRY_TYPE_PREINIT:
		return true;
	default:
		return false;
	}
}

static bool bin_entry(RCore *core, PJ *pj, int mode, ut64 laddr, int va, bool inifin) {
	char str[32];
	const RList *entries = r_bin_get_entries (core->bin);
	RListIter *iter;
	RBinAddr *entry = NULL;
	int i = 0, init_i = 0, fini_i = 0, preinit_i = 0;
	ut64 baddr = r_bin_get_baddr (core->bin);

	if (IS_MODE_RAD (mode)) {
		if (r_list_empty (entries)) {
			return true;
		}
		r_cons_println (core->cons, "'fs+symbols");
	} else if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	}
	RTable *table = NULL;
	r_list_foreach (entries, iter, entry) {
		ut64 paddr = entry->paddr;
		ut64 hpaddr = UT64_MAX;
		ut64 hvaddr = UT64_MAX;
		if (mode != R_MODE_SET) {
			if (inifin) {
				if (entry->type == R_BIN_ENTRY_TYPE_PROGRAM) {
					continue;
				}
			} else {
				if (entry->type != R_BIN_ENTRY_TYPE_PROGRAM) {
					continue;
				}
			}
		}
		if (entry->hpaddr) {
			hpaddr = entry->hpaddr;
			if (entry->hvaddr) {
				hvaddr = rva (core->bin, hpaddr, entry->hvaddr, va);
			}
		}
		ut64 at = compute_addr (core->bin, paddr, entry->vaddr, va);
		const char *type = r_bin_entry_type_string (entry->type);
		if (!type) {
			type = "unknown";
		}
		const char *hpaddr_key = (entry->type == R_BIN_ENTRY_TYPE_PROGRAM)
			? "haddr"
			: "hpaddr";

		if (IS_MODE_SET (mode)) {
			r_flag_space_set (core->flags, R_FLAGS_FS_SYMBOLS);
			if (entry->type == R_BIN_ENTRY_TYPE_INIT) {
				snprintf (str, sizeof (str), "entry.init%i", init_i);
			} else if (entry->type == R_BIN_ENTRY_TYPE_FINI) {
				snprintf (str, sizeof (str), "entry.fini%i", fini_i);
			} else if (entry->type == R_BIN_ENTRY_TYPE_PREINIT) {
				snprintf (str, sizeof (str), "entry.preinit%i", preinit_i);
			} else {
				snprintf (str, sizeof (str), "entry%i", i);
			}
			r_flag_set (core->flags, str, at, 1);
			if (is_initfini (entry) && hvaddr != UT64_MAX) {
				r_meta_set (core->anal, R_META_TYPE_DATA, hvaddr, entry->bits / 8, NULL);
			}
		} else if (IS_MODE_SIMPLE (mode)) {
			r_cons_printf (core->cons, "0x%08" PFMT64x "\n", at);
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_kn (pj, "paddr", paddr);
			pj_kn (pj, "vaddr", at);
			pj_kn (pj, "baddr", baddr);
			pj_kn (pj, "laddr", laddr);
			if (hvaddr != UT64_MAX) {
				pj_kn (pj, "hvaddr", hvaddr);
			}
			pj_kn (pj, hpaddr_key, hpaddr);
			if (R_STR_ISNOTEMPTY (type)) {
				pj_ks (pj, "type", type);
			}
			pj_end (pj);
		} else if (IS_MODE_RAD (mode)) {
			char *name = NULL;
			if (entry->type == R_BIN_ENTRY_TYPE_INIT) {
				name = r_str_newf ("entry.init%i", init_i);
			} else if (entry->type == R_BIN_ENTRY_TYPE_FINI) {
				name = r_str_newf ("entry.fini%i", fini_i);
			} else if (entry->type == R_BIN_ENTRY_TYPE_PREINIT) {
				name = r_str_newf ("entry.preinit%i", preinit_i);
			} else {
				name = r_str_newf ("entry%i", i);
			}
			char *n = r_name_filter_quoted_shell (name);
			r_cons_printf (core->cons, "'f %s 1 0x%08" PFMT64x "\n", n, at);
			r_cons_printf (core->cons, "'f %s_%s 1 0x%08" PFMT64x "\n", n, hpaddr_key, hpaddr);
			r_cons_printf (core->cons, "'s %s\n", n);
			free (n);
			free (name);
		} else if (IS_MODE_EQUAL (mode)) {
			r_cons_printf (core->cons, "paddr=0x%08" PFMT64x " vaddr=0x%08" PFMT64x, paddr, at);
			r_cons_printf (core->cons, " %s=", hpaddr_key);
			if (hpaddr == UT64_MAX) {
				r_cons_printf (core->cons, "%" PFMT64d, hpaddr);
			} else {
				r_cons_printf (core->cons, "0x%08" PFMT64x, hpaddr);
			}
			if (is_initfini (entry) && hvaddr != UT64_MAX) {
				r_cons_printf (core->cons, " vhaddr=0x%08" PFMT64x, hvaddr);
			} else if (entry->type == R_BIN_ENTRY_TYPE_PROGRAM && hvaddr != UT64_MAX) {
				r_cons_printf (core->cons, " vhaddr=0x%08" PFMT64x, hvaddr);
			}
			r_cons_printf (core->cons, " type=%s\n", type);
		} else {
			if (!table) {
				table = r_core_table_new (core, "entrypoints");
				r_table_set_columnsf (table, "XXXXs", "paddr", "vaddr", "phaddr", "vhaddr", "type");
			}
			ut64 vaddr = at;
			r_table_add_rowf (table, "XXXXs", paddr, vaddr, hpaddr, hvaddr, type);
		}
		if (entry->type == R_BIN_ENTRY_TYPE_INIT) {
			init_i++;
		} else if (entry->type == R_BIN_ENTRY_TYPE_FINI) {
			fini_i++;
		} else if (entry->type == R_BIN_ENTRY_TYPE_PREINIT) {
			preinit_i++;
		} else {
			i++;
		}
	}
	if (table) {
		if (core->table_query) {
			r_table_query (table, core->table_query);
		}
		char *s = r_table_tostring (table);
		r_cons_print (core->cons, s);
		free (s);
		r_table_free (table);
	} else if (IS_MODE_SET (mode)) {
		if (entry) {
			ut64 at = compute_addr (core->bin, entry->paddr, entry->vaddr, va);
			r_core_seek (core, at, false);
		}
	} else if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "'fs-");
	} else if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
	return true;
}

static const char *bin_reloc_type_name(RBinReloc *reloc) {
#define CASE(T) \
	case R_BIN_RELOC_ ## T: return reloc->additive? "ADD_" #T: "SET_" #T
	switch (reloc->type) {
		CASE (1);
		CASE (2);
		CASE (4);
		CASE (8);
		CASE (16);
		CASE (24);
		CASE (32);
		CASE (48);
		CASE (64);
	}
	return "UNKNOWN";
#undef CASE
}

static ut8 bin_reloc_size(RBinReloc *reloc) {
#define CASE(T) \
	case R_BIN_RELOC_ ## T: return (T) / 8
	switch (reloc->type) {
		CASE (1);
		CASE (2);
		CASE (4);
		CASE (8);
		CASE (16);
		CASE (24);
		CASE (32);
		CASE (48);
		CASE (64);
	}
	return 0;
#undef CASE
}

// name can be optionally used to explicitly set the used base name (for example for demangling), otherwise the import name will be used.
// builds "<pfx><libname_><name>" in a single allocation, NULL if the reloc has no name
static char *construct_reloc_name(RBinReloc *R_NONNULL reloc, const char *R_NULLABLE name, const char *pfx) {
	char ifunc[32];
	if (!name) {
		if (reloc->import) {
			name = r_bin_name_tostring (reloc->import->name);
		} else if (reloc->symbol) {
			name = r_bin_name_tostring (reloc->symbol->name);
		}
		if (R_STR_ISEMPTY (name)) {
			if (reloc->is_ifunc) {
				// addend is the function pointer for the resolving ifunc
				snprintf (ifunc, sizeof (ifunc), "ifunc_%" PFMT64x, reloc->addend);
				name = ifunc;
			} else {
				// TODO implement constant relocs.
				return NULL;
			}
		}
	}
	// (optional) libname_
	const char *lib = NULL;
	if (reloc->import && reloc->import->libname) {
		lib = reloc->import->libname;
	} else if (reloc->symbol && reloc->symbol->libname) {
		lib = reloc->symbol->libname;
	}
	const size_t plen = strlen (pfx);
	const size_t llen = lib? strlen (lib): 0;
	const size_t nlen = strlen (name);
	char *res = malloc (plen + llen + 1 + nlen + 1);
	if (!res) {
		return NULL;
	}
	char *p = res;
	memcpy (p, pfx, plen);
	p += plen;
	if (lib) {
		memcpy (p, lib, llen);
		p += llen;
		*p++ = '_';
	}
	memcpy (p, name, nlen + 1);
	return res;
}

typedef struct {
	RCore *core;
	bool bin_demangle;
	bool keep_lib;
	const char *lang;
	bool is_sandbox;
	bool reloc_xrefs;
	bool is_pe;
	bool is_hunk;
	bool is32;
	char *flagpfx; // "[bin.prefix.]reloc."
	size_t flagpfx_len;
	int cdsz; // size of the data meta added for each reloc, 0 to skip
	RIOMap *map; // map of the previous reloc, relocs are sorted so most hit it
	ut64 meta_end; // end of the last data meta added, to skip overlapping ones
	RBinReadCache *cache;
	HtPP *swift_names;
	st32 *plan; // per reloc: -1 no flag, 0 plain name, k > 0 suffix k - 1; NULL when no reloc is a slot
} RelocInfo;

static void free_reloc_name(HtPPKv *kv) {
	free (kv->key);
	free (kv->value);
}

static void ri_fini(RelocInfo *ri) {
	ht_pp_free (ri->swift_names);
	free (ri->cache);
	free (ri->flagpfx);
	free (ri->plan);
}

static void ri_init(RCore *core, RelocInfo *ri, bool cache_names) {
	ri->core = core;
	ri->flagpfx = core->bin->prefix? r_str_newf ("%s.reloc.", core->bin->prefix): strdup ("reloc.");
	ri->flagpfx_len = strlen (ri->flagpfx);
	RBinObject *bo = core->bin->cur? core->bin->cur->bo: NULL;
	const int bits = bo && bo->info? bo->info->bits: 0;
	ri->cdsz = (bits == 64)? 8: (bits == 32 || bits == 16)? 4: 0;
	ri->meta_end = UT64_MAX;
	ri->bin_demangle = r_config_get_b (core->config, "bin.demangle");
	ri->keep_lib = r_config_get_b (core->config, "bin.demangle.pfxlib");
	ri->reloc_xrefs = r_config_get_b (core->config, "bin.relocs.xrefs");
	ri->lang = r_config_get (core->config, "bin.lang");
	const RBinInfo *info = r_bin_get_info (core->bin);
	const char *rclass = info? info->rclass: NULL;
	ri->is32 = r_config_get_i (core->config, "asm.bits") <= 32;
	ri->is_pe = rclass && r_str_startswith (rclass, "pe");
	ri->is_hunk = rclass && !strcmp (rclass, "hunk");
	if (cache_names && rclass && !strcmp (rclass, "mach0")) {
		if (core->io->va && !core->io->mask) {
			ri->cache = calloc (1, sizeof (RBinReadCache));
		}
		if (ri->bin_demangle && ri->lang && !strcmp (ri->lang, "swift")) {
			ri->swift_names = ht_pp_new (NULL, free_reloc_name, NULL);
		}
	}
}

static char *demangle_reloc(RelocInfo *ri, const char *name, ut64 addr) {
	// Swift imports are independent of the bind address.
	const bool cache = ri->swift_names && r_str_startswith (name, "reloc.$s");
	if (cache) {
		bool found;
		const char *cached = ht_pp_find (ri->swift_names, name, &found);
		if (found) {
			return cached? strdup (cached): NULL;
		}
	}
	char *res = r_bin_demangle (ri->core->bin->cur, ri->lang, name, addr, ri->keep_lib);
	if (cache && ht_pp_insert (ri->swift_names, name, res)) {
		return res? strdup (res): NULL;
	}
	return res;
}

static int read_reloc_target(void *io, ut64 addr, ut8 *buf, int len) {
	return r_io_read_at (io, addr, buf, len)? len: 0;
}

static void set_bin_relocs(RelocInfo *ri, RBinReloc *reloc, ut64 addr, st32 plan, Sdb **db, char **sdb_module) {
	RCore *core = ri->core;

	const char *name = reloc->import? r_bin_name_tostring (reloc->import->name): NULL;
	if (ri->is_pe && name && reloc->import->libname && r_str_startswith (name, "Ordinal_")) {
		char *module = strdup (reloc->import->libname);
		r_str_case (module, false);

		// strip trailing ".dll"
		size_t module_len = strlen (module);
		if (module_len > 4 && !strcmp (module + module_len - 4, ".dll")) {
			module[module_len - 4] = '\0';
		}

		const char *import = name + strlen ("Ordinal_");
		if (import) {
			int ordinal = atoi (import);
			if (!*sdb_module || strcmp (module, *sdb_module)) {
				sdb_free (*db);
				*db = NULL;
				free (*sdb_module);
				*sdb_module = strdup (module);
				*db = open_ordinalsdb (core->bin->sdbdir, module);
			}
			if (*db) {
				// ordinal-1 because we enumerate starting at 0
				const char *symname = sdb_const_getf (*db, NULL, "%d", ordinal - 1);
				if (symname) {
					char *prefixed = core->bin->prefix? r_str_newf ("%s.%s", core->bin->prefix, symname): NULL;
					r_bin_name_demangled (reloc->import->name, prefixed? prefixed: symname);
					free (prefixed);
				}
			}
		}
		r_anal_hint_set_size (core->anal, addr, 4);
		r_meta_set (core->anal, R_META_TYPE_DATA, addr, 4, NULL);
		free (module);
	}

	// "[prefix.]reloc.[lib_]name" built in one go, r_flag_set filters the name itself
	char *flagname = construct_reloc_name (reloc, NULL, ri->flagpfx);
	if (!flagname) {
		char name[32] = { 0 };
		const ut64 target = a2b (core->bin, reloc->addend);
		r_bin_cached_read_at (ri->cache, read_reloc_target, core->io, target, (ut8 *)name, sizeof (name));
		name[sizeof (name) - 1] = 0;
		if (name[0] && name[1] && isalpha (name[0]) && isalpha (name[1])) {
			r_flag_name_filter (core->flags, name);
			R_LOG_DEBUG ("Naming fixup reloc with string %s", name);
			flagname = r_str_newf ("%sfixup.%s", ri->flagpfx, name);
			if (ri->reloc_xrefs && !ri->is_hunk) {
				r_anal_xrefs_set (core->anal, addr, target, R_ANAL_REF_TYPE_DATA);
			}
		} else {
			return;
		}
	}
	if (reloc->laddr) {
		// the "[lib_]name" part of the flag, skipping the "[prefix.]reloc." prefix
		char *internal_reloc = r_str_newf ("rsym.%s", flagname + ri->flagpfx_len);
		(void)r_flag_set (core->flags, internal_reloc, reloc->laddr, bin_reloc_size (reloc));
		free (internal_reloc);
	}
	char *demname = NULL;
	if (ri->bin_demangle) {
		demname = demangle_reloc (ri, flagname, addr);
		if (demname) {
			free (flagname);
			flagname = r_str_newf ("%s%s", ri->flagpfx, demname);
		}
	}
	if (addr == UT64_MAX) {
		R_LOG_DEBUG ("Cannot resolve reloc %s", demname);
	} else if (plan >= 0) {
		const ut8 size = bin_reloc_size (reloc);
		RFlagItem *fi;
		if (plan > 0) {
			// next to the name that owns the last slot; set_next skips a name taken at another address
			char *sfxname = r_str_newf ("%s.%d", flagname, plan - 1);
			fi = r_flag_set_next (core->flags, sfxname, addr, size);
			free (sfxname);
		} else {
			fi = r_flag_set (core->flags, flagname, addr, size);
		}
		if (fi && demname) {
			r_flag_item_set_realname (core->flags, fi, core->bin->prefix? flagname: demname);
		}
	}

	free (demname);
	free (flagname);
}

/* Define new data at relocation address if it's not in an executable section */
static void add_metadata(RelocInfo *ri, RBinReloc *reloc, ut64 addr, int mode) {
	RCore *core = ri->core;
	const int cdsz = ri->cdsz;
	if (cdsz == 0) {
		return;
	}
	if (!ri->map || !r_io_map_contain (ri->map, addr)) {
		ri->map = r_io_map_get_at (core->io, addr);
	}
	if (!ri->map || ri->map->sperm & R_PERM_X) {
		return;
	}
	if (IS_MODE_SET (mode)) {
		// relocs are sorted by vaddr: skip the ones inside the previous data meta
		if (ri->meta_end != UT64_MAX && addr < ri->meta_end && addr >= ri->meta_end - cdsz) {
			return;
		}
		r_meta_set (core->anal, R_META_TYPE_DATA, addr, cdsz, NULL);
		if (ri->is_hunk && ri->reloc_xrefs && core->io->va) {
			ut64 target = (ut32)a2b (core->bin, reloc->addend);
			if (r_io_is_valid_offset (core->io, target, R_PERM_R)) {
				r_anal_xrefs_set (core->anal, addr, target, R_ANAL_REF_TYPE_DATA);
			}
		}
		ri->meta_end = addr + cdsz;
	} else if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "'@0x%08" PFMT64x "'Cd %d\n", addr, cdsz);
	}
}

static inline bool is_section_symbol(RBinSymbol *s) {
	/* workaround for some bin plugs (e.g. ELF) */
	return (s && s->type && !strcmp (s->type, R_BIN_TYPE_SECTION_STR));
}

static inline bool is_special_symbol(RBinSymbol *s) {
	return s && s->type && !strcmp (s->type, R_BIN_TYPE_SPECIAL_SYM_STR);
}

static inline bool is_section_reloc(RBinReloc *core) {
	return is_section_symbol (core->symbol);
}

static inline bool is_file_symbol(RBinSymbol *s) {
	/* workaround for some bin plugs (e.g. ELF) */
	return (s && s->type && !strcmp (s->type, R_BIN_TYPE_FILE_STR));
}

static inline bool is_file_reloc(RBinReloc *core) {
	return is_file_symbol (core->symbol);
}

static bool has_dbg_desc(RIO *io) {
	RIODesc *desc;
	for (desc = r_io_desc_get_lowest (io); desc; desc = r_io_desc_get_next (io, desc)) {
		if (r_io_desc_info (desc).isdbg) {
			return true;
		}
	}
	return false;
}

static ut64 symbol_addr(RBin *bin, RBinSymbol *symbol, int va) {
	if (va == VA_TRUE && bin->cur) {
		return r_bin_file_get_symbol_vaddr (bin->cur, symbol);
	}
	return compute_addr (bin, symbol->paddr, symbol->vaddr, va);
}

// A name with a GOT or PLT slot keeps `reloc.<name>` on its last slot, as it always did, and
// any lower slot of it gets a numeric suffix. The data words that merely hold the symbol get
// no flag (their rows and metadata stay). Names without a slot keep the one flag per name
// they always had. `f` and `ir*` read the same plan, so replaying the script gives the same flags.
static void reloc_plan_init(RelocInfo *ri, RVecRBinReloc *relocs, int va) {
	RBinReloc *reloc;
	bool any = false;
	R_VEC_FOREACH (relocs, reloc) {
		if (reloc->is_slot) {
			any = true;
			break;
		}
	}
	if (!any) {
		return;
	}
	ri->plan = R_NEWS0 (st32, RVecRBinReloc_length (relocs));
	HtSU *count = ht_su_new0 (); // name -> distinct slot addresses seen
	HtSU *last = ht_su_new0 (); // name -> address of the last one
	if (!ri->plan || !count || !last) {
		R_FREE (ri->plan);
		ht_su_free (count);
		ht_su_free (last);
		return;
	}
	// relocs are sorted by vaddr: walking backwards, the first slot of a name is its highest one
	RBinReloc *first = R_VEC_START_ITER (relocs);
	size_t i = RVecRBinReloc_length (relocs);
	while (i-- > 0) {
		reloc = first + i;
		char *key = reloc->is_slot? construct_reloc_name (reloc, NULL, ""): NULL;
		if (key) {
			const ut64 addr = rva (ri->core->bin, reloc->paddr, reloc->vaddr, va);
			bool found = false;
			const ut64 n = ht_su_find (count, key, &found);
			if (!found) {
				ht_su_insert (count, key, 1);
				ht_su_insert (last, key, addr);
			} else if (ht_su_find (last, key, NULL) == addr) {
				ri->plan[i] = n - 1; // rows sharing a slot share its name
			} else {
				ri->plan[i] = n;
				ht_su_update (count, key, n + 1);
				ht_su_update (last, key, addr);
			}
			free (key);
		}
	}
	i = 0;
	R_VEC_FOREACH (relocs, reloc) {
		char *key = reloc->is_slot? NULL: construct_reloc_name (reloc, NULL, "");
		if (key) {
			bool found = false;
			ht_su_find (count, key, &found);
			if (found) {
				ri->plan[i] = -1;
			}
			free (key);
		}
		i++;
	}
	ht_su_free (count);
	ht_su_free (last);
}

static bool bin_relocs(RCore *core, PJ *pj, int mode, int va) {
	bool bin_demangle = r_config_get_b (core->config, "bin.demangle");
	bool keep_lib = r_config_get_i (core->config, "bin.demangle.pfxlib");
	const char *lang = r_config_get (core->config, "bin.lang");
	RTable *table = r_core_table_new (core, "relocs");
	R_RETURN_VAL_IF_FAIL (table, false);
	Sdb *db = NULL;
	char *sdb_module = NULL;

	R_TIME_PROFILE_BEGIN;
	RBinFile *bf = core->bin->cur;
	const bool dbg_target = bf && r_io_desc_info (r_io_desc_get (core->io, bf->fd)).isdbg;

	va = VA_TRUE; // XXX relocs always vaddr?
	// this has been created for reloc object files
	RVecRBinReloc *relocs = dbg_target? NULL: r_bin_get_relocs (core->bin);
	const bool apply_relocs = r_config_get_b (core->config, "bin.relocs.apply");
	const bool bc = r_config_get_b (core->config, "bin.cache");
	// slots and io.cache would hide the process or keep writes from it
	const bool dbg = has_dbg_desc (core->io);
	if (dbg) {
		R_LOG_DEBUG ("Relocs are not patched in debugger mode");
	} else if (apply_relocs) {
		// TODO: remove the bin.cache crap
		if (bc) {
			if (! (core->io->cachemode & R_PERM_W)) {
				r_config_set_b (core->config, "io.cache", true);
			}
			core->bin->iob.overlay_write_at = r_io_cache_write_at;
		}
		relocs = r_bin_patch_relocs (bf);
		if (bc) {
			core->bin->iob.overlay_write_at = r_io_vwrite_to_overlay_at;
		} else {
			r_io_drain_overlay (core->io);
		}
	} else if (bc) {
		if (! (core->io->cachemode & R_PERM_W)) {
			r_config_set_b (core->config, "io.cache", true);
		}
		core->bin->iob.overlay_write_at = r_io_write_at;
		relocs = r_bin_patch_relocs (bf);
	} else if (relocs) {
		R_LOG_HINT ("Relocs not applied, some references may not resolve: use -e bin.relocs.apply=true");
	}
	if (!relocs) {
		if (pj) {
			pj_a (pj);
			pj_end (pj);
		}
		r_table_free (table);
		return false;
	}

	if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "fs relocs");
	} else if (IS_MODE_NORMAL (mode)) {
		r_table_set_columnsf (table, "XXsns", "vaddr", "paddr", "type", "ntype", "name");
	} else if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	} else if (IS_MODE_SET (mode)) {
		r_flag_space_set (core->flags, R_FLAGS_FS_RELOCS);
	}

	RBinReloc *reloc;
	const char *last_name = NULL;
	ut64 last_addr = UT64_MAX;
	RelocInfo ri = { 0 };
	ri_init (core, &ri, IS_MODE_SET (mode) && !dbg && RVecRBinReloc_length (relocs) >= 4096);
	reloc_plan_init (&ri, relocs, va);
	R_VEC_FOREACH (relocs, reloc) {
		ut64 addr = rva (core->bin, reloc->paddr, reloc->vaddr, va);
		const st32 plan = ri.plan? ri.plan[reloc - R_VEC_START_ITER (relocs)]: 0;
		if (IS_MODE_SET (mode) && (is_section_reloc (reloc) || is_file_reloc (reloc))) {
			/*
			 * Skip section reloc because they will have their own flag.
			 * Skip also file reloc because not useful for now.
			 */
		} else if (reloc->to_slot && (IS_MODE_SET (mode) || IS_MODE_RAD (mode))) {
			// the slot's own row names the import and types the slot
		} else if (IS_MODE_SET (mode)) {
			set_bin_relocs (&ri, reloc, addr, plan, &db, &sdb_module);
			add_metadata (&ri, reloc, addr, mode);
		} else if (IS_MODE_SIMPLEST (mode)) {
			if (reloc->import) {
				r_cons_printf (core->cons, "0x%08" PFMT64x "\n", addr);
			}
		} else if (IS_MODE_SIMPLE (mode)) {
			if (reloc->import) {
				const char *name = r_bin_name_tostring (reloc->import->name);
				r_cons_printf (core->cons, "0x%08" PFMT64x "  %s\n", addr, name);
			}
		} else if (IS_MODE_RAD (mode)) {
			const char *rname = reloc->import
				? r_bin_name_tostring (reloc->import->name)
				: (reloc->symbol? r_bin_name_tostring (reloc->symbol->name): NULL);
			if (rname && last_name && addr == last_addr && !strcmp (rname, last_name)) {
				// relocs sharing a slot would repeat the same flag and meta
				continue;
			}
			char *name = rname? strdup (rname): NULL;
			if (name) {
				last_name = rname;
				last_addr = addr;
				if (bin_demangle) {
					char *mn = r_bin_demangle (core->bin->cur, NULL, name, addr, keep_lib);
					if (mn) {
						free (name);
						name = mn;
					}
				}
				int reloc_size = 4;
				// char *n = r_name_filter_quoted_shell (name);
				{
					char *n = strdup (name);
					r_flag_name_filter (core->flags, n);
					if (plan >= 0) {
						char *sfx = plan > 0? r_str_newf (".%d", plan - 1): NULL;
						r_cons_printf (core->cons, "'f %s%s%s%s %d 0x%08" PFMT64x "\n",
							r_str_get_fail (core->bin->prefix, "reloc."),
							core->bin->prefix? ".": "", n, r_str_get (sfx), reloc_size, addr);
						free (sfx);
					}
					add_metadata (&ri, reloc, addr, mode);
					free (n);
					free (name);
				}
#if 0
				if (reloc->symbol && reloc->symbol->vaddr != addr) {
					// ut64 saddr = reloc->symbol->vaddr;
					ut64 saddr = rva (core->bin, reloc->symbol->paddr, reloc->symbol->vaddr, va);
					r_cons_printf (core->cons, "'f %s%s%s %d 0x%08"PFMT64x"\n",
						r_str_get_fail (core->bin->prefix, "rsym."),
						core->bin->prefix? ".": "", n, reloc_size, saddr);
				}
#endif
			} else if (!dbg) {
				ut64 v = reloc->symbol? symbol_addr (core->bin, reloc->symbol, va): reloc->addend;
				ut64 a = addr;
				r_cons_printf (core->cons, "'@0x%" PFMT64x "'wv8 0x%" PFMT64x "\n", a, v);
			}
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			char *mn = NULL;
			char *relname = NULL;

			if (reloc->import) {
				const char *iname = r_bin_name_tostring (reloc->import->name);
				mn = r_bin_demangle (core->bin->cur, lang, iname, addr, keep_lib);
				relname = strdup (iname);
			} else if (reloc->symbol) {
				const char *sname = r_bin_name_tostring (reloc->symbol->name);
				mn = r_bin_demangle (core->bin->cur, lang, sname, addr, keep_lib);
				relname = strdup (sname);
			}

			// check if name is available
			if (R_STR_ISNOTEMPTY (relname)) {
				pj_ks (pj, "name", relname);
			}
			if (R_STR_ISNOTEMPTY (mn)) {
				pj_ks (pj, "demname", mn);
			}
			pj_ks (pj, "type", bin_reloc_type_name (reloc));
			pj_kn (pj, "ntype", reloc->ntype);
			pj_kn (pj, "vaddr", addr);
			pj_kn (pj, "paddr", reloc->paddr);
			if (reloc->addend) {
				pj_kN (pj, "addend", reloc->addend);
			}
			// an unplaced symbol (a common one before the link) has no address to state
			if (reloc->symbol && reloc->symbol->vaddr != UT64_MAX) {
				pj_kn (pj, "sym_va", symbol_addr (core->bin, reloc->symbol, va));
			}
			pj_kb (pj, "is_ifunc", reloc->is_ifunc);
			// end reloc item
			pj_end (pj);
			free (mn);
			free (relname);
		} else if (IS_MODE_NORMAL (mode)) {
			if (addr == UT64_MAX) {
				R_LOG_DEBUG ("Cannot resolve address for %s", bin_reloc_type_name (reloc));
				continue;
			}
			char *name = reloc->import
				? strdup (r_bin_name_tostring (reloc->import->name))
				: reloc->symbol
				? strdup (r_bin_name_tostring (reloc->symbol->name))
				: NULL;
			if (bin_demangle) {
				char *mn = r_bin_demangle (core->bin->cur, NULL, name, addr, keep_lib);
				if (R_STR_ISNOTEMPTY (mn)) {
					free (name);
					name = mn;
				}
			}
			char *reloc_name = construct_reloc_name (reloc, name, "");
			RStrBuf *buf = r_strbuf_new (reloc_name);
			free (reloc_name);
			R_FREE (name);
			if (reloc->addend) {
				if ((reloc->import || reloc->symbol) && !r_strbuf_is_empty (buf) && reloc->addend > 0) {
					r_strbuf_append (buf, " +");
				}
				if (reloc->addend < 0) {
					r_strbuf_appendf (buf, " - 0x%08" PFMT64x, -reloc->addend);
				} else {
					r_strbuf_appendf (buf, " 0x%08" PFMT64x, reloc->addend);
				}
			}
			if (reloc->is_ifunc) {
				r_strbuf_append (buf, " (ifunc)");
			}
			char *res = r_strbuf_drain (buf);
			r_table_add_rowf (table, "XXsns", addr, reloc->paddr,
				bin_reloc_type_name (reloc), reloc->ntype, res);
			free (res);
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
	if (IS_MODE_NORMAL (mode)) {
		bool show_table = true;
		if (core->table_query) {
			show_table = r_table_query (table, core->table_query);
		}
		if (show_table) {
			char *s = r_table_tostring (table);
			if (s) {
				r_cons_print (core->cons, s);
				free (s);
			}
		}
	}
	r_table_free (table);
	R_FREE (sdb_module);
	sdb_free (db);
	ri_fini (&ri);

	R_TIME_PROFILE_END;
	return true;
}

static bool import_cache_fill(RBinObject *obj, RVecRBinSymbol *symbols) {
	R_RETURN_VAL_IF_FAIL (obj && symbols, false);
	if (obj->import_symbols && obj->import_symbols != symbols) {
		r_bin_object_import_cache_cleanup (obj);
	}
	if (obj->import_name_ht && obj->import_addr_ht) {
		return true;
	}
	if (obj->import_name_ht || obj->import_addr_ht) {
		r_bin_object_import_cache_cleanup (obj);
	}
	obj->import_name_ht = ht_pp_new0 ();
	obj->import_addr_ht = ht_up_new0 ();
	if (!obj->import_name_ht || !obj->import_addr_ht) {
		r_bin_object_import_cache_cleanup (obj);
		return false;
	}
	RBinSymbol *symbol;
	R_VEC_FOREACH (symbols, symbol) {
		if (!symbol->name || !symbol->is_imported) {
			continue;
		}
		const char *sname = r_bin_name_tostring (symbol->name);
		if (R_STR_ISNOTEMPTY (sname)) {
			ht_pp_insert (obj->import_name_ht, sname, symbol);
		}
		if (symbol->vaddr != UT64_MAX) {
			ht_up_insert (obj->import_addr_ht, symbol->vaddr, symbol);
		}
	}
	obj->import_symbols = symbols;
	return true;
}

static RBinSymbol *get_import(RBin *bin, RVecRBinSymbol *symbols, const char *name, ut64 addr) {
	RBinObject *obj = r_bin_cur_object (bin);
	if (!obj || !import_cache_fill (obj, symbols)) {
		return NULL;
	}
	if (name) {
		return ht_pp_find (obj->import_name_ht, name, NULL);
	}
	return ht_up_find (obj->import_addr_ht, addr, NULL);
}

/* XXX: This is a hack to get PLT references in rabin2 -i */
R_API ut64 r_core_bin_impaddr(RBin *bin, int va, const char *name) {
	R_RETURN_VAL_IF_FAIL (bin, UT64_MAX);
	ut64 addr = UT64_MAX;
	if (R_STR_ISEMPTY (name)) {
		return addr;
	}
	RVecRBinSymbol *symbols = r_bin_get_symbols_vec (bin);
	if (!symbols) {
		return addr;
	}
	RBinSymbol *s = get_import (bin, symbols, name, 0LL);
	// maybe ut64_MAX to indicate import not found?
	if (s) {
		if (va) {
			if (s->paddr == UT64_MAX) {
				addr = s->vaddr;
			} else {
				addr = r_bin_get_vaddr (bin, s->paddr, s->vaddr);
			}
		} else {
			addr = s->paddr;
		}
	}
	return addr;
}

static bool import_has_signature(RCore *core, RBinImport *import, const char *name) {
	if (import->type && strcmp (import->type, R_BIN_TYPE_FUNC_STR)) {
		return false;
	}
	Sdb *types = core->anal->sdb_types;
	if (r_type_func_prototype_exist (types, name)) {
		return true;
	}
	char *fname = r_str_newf ("sym.imp.%s", name);
	if (!fname) {
		return false;
	}
	char *key = r_type_func_name (types, fname);
	bool found = key != NULL;
	free (fname);
	free (key);
	return found;
}

static bool bin_imports(RCore *core, PJ *pj, int mode, int va, const char *name) {
	RBinInfo *info = r_bin_get_info (core->bin);
	bool bin_demangle = r_config_get_b (core->config, "bin.demangle");
	bool keep_lib = r_config_get_b (core->config, "bin.demangle.pfxlib");
	RTable *table = r_core_table_new (core, "imports");
	R_RETURN_VAL_IF_FAIL (table, false);
	// TODO: Use the heap, symbols can be very large
	r_strf_buffer (128);
	bool lit = info? info->has_lit: false;

	if (!info) {
		if (IS_MODE_JSON (mode)) {
			pj_a (pj);
			pj_end (pj);
		}
		r_table_free (table);
		return false;
	}
	r_bin_object_import_cache_cleanup (r_bin_cur_object (core->bin));
	RVecRBinImport *imports_vec = r_bin_get_imports_vec (core->bin);
	int cdsz = info? (info->bits == 64? 8: info->bits == 32? 4
					: info->bits == 16? 4
							: 0)
			: 0;
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "fs imports");
	} else if (IS_MODE_NORMAL (mode)) {
		if (core->table_query) {
			r_table_set_columnsf (table, "nXssssb", "nth", "vaddr", "bind", "type", "lib", "name", "sig");
		} else {
			r_table_set_columnsf (table, "nXssss", "nth", "vaddr", "bind", "type", "lib", "name");
		}
	}
	if (imports_vec) {
		RBinImport *import;
		R_VEC_FOREACH (imports_vec, import) {
			const char *iname = r_bin_name_tostring (import->name);
			if (name && strcmp (iname, name)) {
				continue;
			}
			char *symname = strdup (iname);
			char *libname = import->libname? strdup (import->libname): NULL;
			ut64 addr = lit? r_core_bin_impaddr (core->bin, va, symname): 0;
			if (bin_demangle) {
				char *dname = r_bin_demangle (core->bin->cur, NULL, symname, addr, keep_lib);
				if (dname) {
					free (symname);
					symname = r_str_newf ("sym.imp.%s", dname);
					free (dname);
				}
			}
			if (core->bin->prefix) {
				char *prname = r_str_newf ("%s.%s", core->bin->prefix, symname);
				free (symname);
				symname = prname;
			}
			if (IS_MODE_SET (mode)) {
				// TODO (eddyb) symbols that are imports.
				// Add a dword/qword for PE imports
				if (libname && strstr (libname, ".dll") && cdsz) {
					r_meta_set (core->anal, R_META_TYPE_DATA, addr, cdsz, NULL);
				}
			} else if (IS_MODE_SIMPLE (mode)) {
				r_cons_printf (core->cons, "%s%s%s\n", r_str_get (libname), libname? " ": "", symname);
			} else if (IS_MODE_SIMPLEST (mode)) {
				r_cons_println (core->cons, symname);
			} else if (IS_MODE_JSON (mode)) {
				pj_o (pj);
				pj_ki (pj, "ordinal", import->ordinal);
				if (import->bind) {
					pj_ks (pj, "bind", import->bind);
				}
				if (import->type) {
					pj_ks (pj, "type", import->type);
				}
				pj_kb (pj, "sig", import_has_signature (core, import, iname));
				if (import->classname && import->classname[0]) {
					pj_ks (pj, "classname", import->classname);
					pj_ks (pj, "descriptor", import->descriptor);
				}
				pj_ks (pj, "name", symname);
				const char *rawname = r_bin_name_tostring2 (import->name, 'o');
				if (rawname && strcmp (rawname, symname)) {
					pj_ks (pj, "rawname", rawname);
				}
				if (libname) {
					pj_ks (pj, "libname", libname);
				}
				if (addr && addr != UT64_MAX) {
					pj_kn (pj, "plt", addr);
				}
				pj_end (pj);
			} else if (IS_MODE_RAD (mode)) {
				// TODO (eddyb) symbols that are imports.
			} else {
				const char *bind = r_str_get_fail (import->bind, "NONE");
				const char *type = r_str_get_fail (import->type, "NONE");
				const char *rowname = (import->classname && import->classname[0])
					? r_strf ("%s.%s", import->classname, symname)
					: symname;
				if (core->table_query) {
					r_table_add_rowf (table, "nXssssb", (ut64)import->ordinal, addr, bind, type, r_str_get (libname),
						rowname, import_has_signature (core, import, iname));
				} else {
					r_table_add_rowf (table, "nXssss", (ut64)import->ordinal, addr, bind, type, r_str_get (libname),
						rowname);
				}

				if (import->descriptor && import->descriptor[0]) {
					// Uh?
					r_cons_printf (core->cons, " descriptor=%s", import->descriptor);
				}
				if (!IS_MODE_NORMAL (mode)) {
					r_cons_newline (core->cons);
				}
			}
			R_FREE (symname);
			R_FREE (libname);
		}
	}

	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	} else if (IS_MODE_NORMAL (mode)) {
		bool show_table = true;
		if (core->table_query) {
			show_table = r_table_query (table, core->table_query);
		}
		if (show_table) {
			char *s = r_table_tostring (table);
			r_cons_print (core->cons, s);
			free (s);
		}
	}

	r_table_free (table);
	return true;
}

static const char *symbol_flag_prefix(RBinSymbol *sym) {
	if (sym) {
		// workaround for ELF
		if (sym->type) {
			if (!strcmp (sym->type, R_BIN_TYPE_NOTYPE_STR)) {
				return sym->is_imported? "loc.imp": "loc";
			}
			if (!strcmp (sym->type, R_BIN_TYPE_OBJECT_STR)) {
				return sym->is_imported? "obj.imp": "obj";
			}
		}
		return sym->is_imported? "sym.imp": "sym";
	}
	return "sym";
}

static char *construct_symbol_flagname(RCore *core, const char *pfx, const char *libname, const char *symname) {
	char *s = r_str_newf ("%s.%s%s%s", pfx, r_str_get (libname), libname? "_": "", symname);
	if (s) {
		r_flag_name_filter (core->flags, s);
	}
	return s;
}

/* Return a unique flag name derived from `basename`. If a flag with that
 * name exists at the requested address, reuse it; otherwise append * a numeric
 * suffix to the *base* name. */
static bool rawname_matches(const char *raw, const char *name) {
	if (!raw || !name) {
		return false;
	}
	if (!strcmp (raw, name)) {
		return true;
	}
	if (r_str_startswith (raw, "imp.")) {
		return !strcmp (raw + 4, name);
	}
	if (r_str_startswith (raw, "sym.")) {
		return !strcmp (raw + 4, name);
	}
	return false;
}

static char *unique_symflag_for_addr(RCore *core, const char *pfx, const char *lib,
	const char *basename, ut64 vaddr, const char *mangled) {
	char *base = construct_symbol_flagname (core, pfx, lib, basename);
	if (!base) {
		return NULL;
	}
	const RVecFlagItemPtr *lst = r_flag_get_vec (core->flags, vaddr);
	if (lst) {
		RFlagItem *match = NULL;
		RFlagItem *firstsym = NULL;
		RFlagItem **it;
		RFlagItem *f_at;
		r_flag_item_vec_foreach (lst, it, f_at) {
			if (!f_at || !f_at->name || !r_str_startswith (f_at->name, "sym.")) {
				continue;
			}
			if (!firstsym) {
				firstsym = f_at;
			}
			if (mangled && rawname_matches (f_at->rawname, mangled)) {
				match = f_at;
				break;
			}
		}
		if (match || firstsym) {
			RFlagItem *reuse = match? match: firstsym;
			if (match) {
				const char *prefix = (core->bin && core->bin->prefix)? core->bin->prefix: NULL;
				char *prefixed_base = NULL;
				const char *target_name = base;
				if (prefix && *prefix && reuse->name && r_str_startswith (reuse->name, prefix)) {
					size_t plen = strlen (prefix);
					if (reuse->name[plen] == '.') {
						prefixed_base = r_str_newf ("%s.%s", prefix, base);
						if (!prefixed_base) {
							char *res = strdup (reuse->name);
							free (base);
							return res;
						}
						target_name = prefixed_base;
					}
				}
				if (reuse->name && strcmp (reuse->name, target_name)) {
					if (!r_flag_rename (core->flags, reuse, target_name)) {
						R_FREE (prefixed_base);
						char *res = strdup (reuse->name);
						free (base);
						return res;
					}
				}
				R_FREE (prefixed_base);
				char *res = strdup (base);
				free (base);
				return res;
			}
			char *res = reuse->name? strdup (reuse->name): NULL;
			free (base);
			return res;
		}
	}
	RFlagItem *fi = r_flag_get (core->flags, base);
	if (!fi || fi->addr == vaddr) {
		return base;
	}
	int i;
	for (i = 1; i < R_MAX_FLAG_DUPES; i++) {
		char *cand = r_str_newf ("%s__%d", base, i);
		RFlagItem *ffi = r_flag_get (core->flags, cand);
		if (!ffi) {
			free (base);
			return cand;
		}
		if (ffi->addr == vaddr) {
			free (base);
			return cand;
		}
		free (cand);
	}
	// too many dupes, the address keeps the name unique
	char *res = r_str_newf ("%s__0x%" PFMT64x, base, vaddr);
	free (base);
	return res;
}

typedef struct {
	const char *pfx; // prefix for flags
	char *name; // raw symbol name
	char *libname; // name of the lib this symbol is specific to, if any
	char *nameflag; // flag name for symbol
	char *demname; // demangled raw symbol name
	char *demflag; // flag name for demangled symbol
	char *classname; // classname
	char *classflag; // flag for classname
	char *methname; // methods [class]::[method]
	char *methflag; // methods flag sym.[class].[method]
} SymName;

// mach0 names LC_FUNCTION_STARTS entries func.<addr>; thumb entries keep the low bit in the name
static inline bool is_func_start(const RBinSymbol *symbol, const char *name) {
	if (!r_str_startswith (name, "func.")) {
		return false;
	}
	char *end = NULL;
	const ut64 named_addr = strtoull (name + strlen ("func."), &end, 16);
	return !*end && (named_addr & ~1ULL) == (symbol->vaddr & ~1ULL);
}

static void set_symbol_flag(RCore *core, RBinSymbol *symbol, const SymName *sn, ut64 addr, const char *display_name, int mode) {
	const char *fn = sn->nameflag;
	if (R_STR_ISEMPTY (fn)) {
		return;
	}
	if (IS_MODE_RAD (mode) && r_str_startswith (fn, "sym.") && r_flag_exist_at (core->flags, "sym.", 4, addr)) {
		return;
	}
	if (addr == UT64_MAX) {
		R_LOG_DEBUG ("Cannot resolve symbol address %s", display_name);
		return;
	}
	char *prefixed = core->bin->prefix? r_str_newf ("%s.%s", core->bin->prefix, fn): NULL;
	const char *fnp = core->bin->prefix? prefixed: fn;
	if (!fnp) {
		return;
	}
	RFlagItem *fi = r_flag_get (core->flags, fnp);
	if (fi) {
		fi->size = symbol->attr.size;
	} else {
		fi = r_flag_set (core->flags, fnp, addr, symbol->attr.size);
	}
	if (fi) {
		r_flag_item_set_realname (core->flags, fi, display_name);
		if (!fi->rawname || !is_func_start (symbol, sn->name)) {
			r_flag_item_set_rawname (core->flags, fi, sn->name);
		}
		if (sn->demname) {
			fi->demangled = true;
		}
		if (!symbol->is_imported && symbol->type && !strcmp (symbol->type, R_BIN_TYPE_OBJECT_STR)
			&& !r_anal_global_get (core->anal, addr)) {
			const char *name = r_str_startswith (fn, "obj.")? fn + 4: fn;
			char *global_name = core->bin->prefix
				? r_str_newf ("%s.global.%s", core->bin->prefix, name)
				: r_str_newf ("global.%s", name);
			if (global_name && r_anal_global_add (core->anal, addr - core->flags->base, NULL, global_name)) {
				RFlagItem *global = r_anal_global_get (core->anal, addr);
				global->size = symbol->attr.size;
				r_flag_item_set_realname (core->flags, global, display_name);
				r_flag_item_set_rawname (core->flags, global, sn->name);
			}
			free (global_name);
		}
	} else {
		R_LOG_WARN ("Can't find flag (%s)", fn);
	}
	free (prefixed);
}

// swift demangling is costly and the mach0 loader already stored the result
static char *symbol_demangle(RCore *core, RBinSymbol *sym, const char *lang, const char *name, bool keep_lib) {
	const RBinName *bn = sym->name;
	if (!keep_lib && !sym->is_imported && lang && !strcmp (lang, "swift")
			&& bn->name && bn->oname && !strcmp (name, bn->oname) && strcmp (bn->name, bn->oname)) {
		return strdup (bn->name);
	}
	return r_bin_demangle (core->bin->cur, lang, name, sym->vaddr, keep_lib);
}

// TODO: this allow_mutation is hacky and must disappear
static void snInit(RCore *core, SymName *sn, RBinSymbol *sym, const char *lang, bool bin_demangle, bool keep_lib, int mode) {
	const bool allow_mutation = IS_MODE_SET (mode);
	bin_demangle &= !!lang;
	if (!core || !sym || !sym->name) {
		return;
	}
	const char *sym_name = r_bin_name_tostring2 (sym->name, 'o');
	if (!sym_name) {
		sym_name = r_bin_name_tostring (sym->name);
	}
	const bool has_stored_objc_name = R_STR_ISNOTEMPTY (sym->name->name)
		&& lang && r_str_startswith (lang, "objc");

	sn->name = r_str_newf ("%s%s", sym->is_imported? "imp.": "", sym_name);
	sn->libname = sym->libname? strdup (sym->libname): NULL;
	sn->demname = NULL;
	if (bin_demangle && sym->paddr && !has_stored_objc_name) {
		sn->demname = symbol_demangle (core, sym, lang, sn->name, keep_lib);
	}
	if (!allow_mutation && !IS_MODE_JSON (mode)) {
		return;
	}
	const char *pfx = symbol_flag_prefix (sym);
	sn->demflag = sn->demname? construct_symbol_flagname (core, pfx, sym->libname, sn->demname): NULL;
	const char *symname = sym_name;
	char *resymname = NULL;
	if (sym->dup_count > 0) {
		resymname = r_str_newf ("%s_%d", sym_name, sym->dup_count);
		symname = resymname;
	}
	if (bin_demangle) {
		const char *mangled = r_bin_name_tostring2 (sym->name, 'o');
		char *demflagbase = NULL;
		if (!has_stored_objc_name
				&& symname && (symname[0] == '_' || symname[0] == '$')) {
			demflagbase = symbol_demangle (core, sym, lang, symname, keep_lib);
			if (demflagbase && R_STR_ISEMPTY (demflagbase)) {
				R_FREE (demflagbase);
			}
		}
		const char *basename = demflagbase? demflagbase: symname;
		if (allow_mutation) {
			sn->nameflag = unique_symflag_for_addr (core, pfx, sym->libname, basename, sym->vaddr, mangled);
			if (!sn->nameflag && basename != symname) {
				sn->nameflag = unique_symflag_for_addr (core, pfx, sym->libname, symname, sym->vaddr, mangled);
			}
		} else {
			sn->nameflag = construct_symbol_flagname (core, pfx, sym->libname, basename);
			if (!sn->nameflag && basename != symname) {
				sn->nameflag = construct_symbol_flagname (core, pfx, sym->libname, symname);
			}
		}
		free (demflagbase);
		if (!sn->nameflag) {
			sn->nameflag = construct_symbol_flagname (core, pfx, sym->libname, symname);
		}
	} else {
		sn->nameflag = construct_symbol_flagname (core, pfx, sym->libname, symname);
	}
	free (resymname);
	if (R_STR_ISNOTEMPTY (sym->classname)) {
		sn->classname = strdup (sym->classname);
		sn->classflag = r_str_newf ("sym.%s.%s", sn->classname, sn->name);
		r_flag_name_filter (core->flags, sn->classflag);
		sn->methname = r_str_newf ("%s::%s", sn->classname, sym_name);
		sn->methflag = r_str_newf ("sym.%s.%s", sn->classname, sym_name);
		r_flag_name_filter (core->flags, sn->methflag);
	} else {
		sn->classname = NULL;
		sn->classflag = NULL;
		sn->methname = NULL;
		sn->methflag = NULL;
	}
}

static void snFini(SymName *sn) {
	R_FREE (sn->name);
	R_FREE (sn->libname);
	R_FREE (sn->nameflag);
	R_FREE (sn->demname);
	R_FREE (sn->demflag);
	R_FREE (sn->classname);
	R_FREE (sn->classflag);
	R_FREE (sn->methname);
	R_FREE (sn->methflag);
}

static bool its_an_export(RBinSymbol *s) {
	/* workaround for some bin plugs */
	if (s->is_imported) {
		return false;
	}
	return (s->bind && !strcmp (s->bind, R_BIN_BIND_GLOBAL_STR));
}

static void handle_arm_special_symbol(RCore *core, RBinSymbol *symbol, int va) {
	ut64 addr = symbol_addr (core->bin, symbol, va);
	const char *oname = r_bin_name_tostring2 (symbol->name, 'o');
	// handle $a, $t, $d, $x and their numbered variants ($a.0, $t.1, etc)
	if (oname[0] == '$' && oname[1] && (!oname[2] || oname[2] == '.')) {
		switch (oname[1]) {
		case 'a':
			r_anal_hint_set_bits (core->anal, addr, 32);
			return;
		case 'x':
			r_anal_hint_set_bits (core->anal, addr, 64);
			return;
		case 't':
			r_anal_hint_set_bits (core->anal, addr, 16);
			return;
		case 'd':
			// TODO: we could add data meta type at addr, but sometimes $d
			// is in the middle of the code and it would make the code less
			// readable.
			return;
		default:
			break;
		}
	}
	if (core->bin->options.verbose) {
		R_LOG_WARN ("Special symbol %s not handled", oname);
	}
}

static void handle_arm_hint(RCore *core, RBinInfo *info, ut64 addr, ut64 paddr, int bits) {
	if (info->bits > 32) { // we look at 16 or 32 bit only
		return;
	}

	int force_bits = 0;
	// an entry with no file offset states its mode through bits alone
	const bool odd = paddr != UT64_MAX && (paddr & 1);
	if (odd || bits == 16) {
		force_bits = 16;
	} else if (info->bits == 16 && bits == 32) {
		force_bits = 32;
	} else if (!odd && bits == 32) {
		force_bits = 32;
	}
	if (force_bits) {
		r_anal_hint_set_bits (core->anal, addr, force_bits);
	}
}

static void handle_arm_symbol(RCore *core, RBinSymbol *symbol, RBinInfo *info, int va) {
	ut64 addr = symbol_addr (core->bin, symbol, va);
	handle_arm_hint (core, info, addr, symbol->paddr, symbol->bits);
}

static void handle_arm_entry(RCore *core, RBinAddr *entry, RBinInfo *info, int va) {
	ut64 addr = compute_addr (core->bin, entry->paddr, entry->vaddr, va);
	handle_arm_hint (core, info, addr, entry->paddr, entry->bits);
}

static void set_symbol_arch(RCore *core, RBinInfo *info, RBinSymbol *symbol) {
	ut64 addr = symbol->vaddr;
	const char *arch = NULL;
	if (symbol->attr.lang == R_BIN_LANG_CIL) {
		arch = "cil";
	} else if (symbol->is_imported && info->machine) {
		if (strstr (info->machine, "386") || strstr (info->machine, "AMD64")) {
			arch = "x86";
		}
	}
	if (arch) {
		r_anal_hint_set_arch (core->anal, addr, arch);
	}
}

static bool bin_symbols(RCore *core, PJ *pj, int mode, ut64 laddr, int va, ut64 at, const char *name, bool exponly, const char *args) {
	RBinInfo *info = r_bin_get_info (core->bin);
	const RList *entries = r_bin_get_entries (core->bin);
	RBinAddr *entry;
	RListIter *iter;
	bool firstexp = true;
	bool printHere = (args && *args == '.');
	bool none = true;
	bool is_dotnet = info && info->lang && !strcmp (info->lang, "cil");

	int lastfs = 's';
	RTable *table = r_core_table_new (core, "symbols");
	bool bin_demangle = r_config_get_b (core->config, "bin.demangle");
	const bool keep_lib = r_config_get_b (core->config, "bin.demangle.pfxlib");
	if (IS_MODE_JSON (mode)) {
		if (!printHere) {
			pj_a (pj);
		}
	}
	if (!info) {
		if (IS_MODE_JSON (mode)) {
			if (printHere) {
				pj_o (pj);
			}
			pj_end (pj);
		}
		r_table_free (table);
		return false;
	}

	bool is_arm = info && info->arch && r_str_startswith (info->arch, "arm");
	const char *lang = bin_demangle? r_config_get (core->config, "bin.lang"): NULL;

	RVecRBinSymbol *symbols = r_bin_get_symbols_vec (core->bin);
	r_spaces_push (&core->anal->meta_spaces, "bin");

	if (IS_MODE_SET (mode)) {
		r_flag_space_set (core->flags, R_FLAGS_FS_SYMBOLS);
	} else if (at == UT64_MAX && exponly) {
		if (IS_MODE_RAD (mode)) {
			r_cons_printf (core->cons, "'fs exports\n");
		}
	} else if (at == UT64_MAX && !exponly) {
		if (IS_MODE_RAD (mode)) {
			r_cons_printf (core->cons, "'fs symbols\n");
		}
	}
	if (IS_MODE_NORMAL (mode)) {
		r_table_set_columnsf (table, "dXXssdsss", "nth", "paddr", "vaddr", "bind", "type", "size", "lib", "name", "demangled");
	}

	RBinSymbol *symbol;
	r_cons_break_push (core->cons, NULL, NULL);
	R_VEC_FOREACH (symbols, symbol) {
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		const char *rawname = r_bin_name_tostring2 (symbol->name, 'o');
		const char *name = r_bin_name_tostring (symbol->name);
		if (!name) {
			continue;
		}
		if (rawname == name) {
			rawname = NULL;
		}
		if (exponly && !its_an_export (symbol)) {
			continue;
		}
		ut64 addr = symbol_addr (core->bin, symbol, va);
		ut32 len = symbol->attr.size? symbol->attr.size: 1;
		if (at != UT64_MAX) {
			if (symbol->attr.size) {
				if (!is_in_range (at, addr, symbol->attr.size)) {
					continue;
				}
			} else {
				if (addr != at) {
					continue;
				}
			}
		}
		if (printHere) {
			// const ut64 addr = va? symbol->vaddr: symbol->paddr;
			if (!is_in_range (core->addr, addr, len)) {
				continue;
			}
		}
		SymName sn = { 0 };
		snInit (core, &sn, symbol, lang, bin_demangle, keep_lib, mode);
		char *r_symbol_name = IS_MODE_SET (mode) || IS_MODE_NORMAL (mode)
			? NULL: r_str_escape_utf8 (sn.name, false, true);

		if (IS_MODE_SET (mode) && (is_section_symbol (symbol) || is_file_symbol (symbol))) {
			/*
			 * Skip section symbols because they will have their own flag.
			 * Skip also file symbols because not useful for now.
			 */
		} else if (IS_MODE_SET (mode) && is_special_symbol (symbol)) {
			if (is_arm) {
				handle_arm_special_symbol (core, symbol, va);
			}
		} else if (IS_MODE_SET (mode)) {
			// TODO: provide separate API in RBinPlugin to let plugins handle anal hints/metadata
			if (is_arm) {
				handle_arm_symbol (core, symbol, info, va);
			}
			if (symbol->is_imported) {
				r_flag_space_set (core->flags, R_FLAGS_FS_IMPORTS);
			}
			/* If that's a Classed symbol (method or so) */
			if (sn.classname) {
				RFlagItem *fi = r_flag_get (core->flags, sn.methflag);
				if (core->bin->prefix) {
					char *prname = r_str_newf ("%s.%s", core->bin->prefix, sn.methflag);
					free (sn.methflag);
					sn.methflag = prname;
					r_flag_name_filter (core->flags, sn.methflag);
				}
				if (fi) {
					/* Prefer demangled method name when available */
					char *meth_realname = NULL;
					if (sn.demname && sn.classname) {
						meth_realname = r_str_newf ("%s::%s", sn.classname, sn.demname);
					}
					r_flag_item_set_realname (core->flags, fi, meth_realname? meth_realname: sn.methname);
					free (meth_realname);
					if ((fi->addr - core->flags->base) == addr) {
						r_flag_unset (core->flags, fi);
						/* r_flag_unset frees the RFlagItem, avoid using fi afterwards */
						fi = NULL;
					} else if (core->bin->prefix) {
						fi = r_flag_get (core->flags, sn.methflag);
					}
				} else {
					fi = r_flag_set (core->flags, sn.methflag, addr, symbol->attr.size);
				}
				if (fi) {
					r_flag_item_set_rawname (core->flags, fi, sn.name);
				}
			}
			set_symbol_flag (core, symbol, &sn, addr, sn.demname? sn.demname: name, mode);
			if (is_dotnet) {
				set_symbol_arch (core, info, symbol);
			}
			if (sn.demname) {
				ut64 size = symbol->attr.size > 0? symbol->attr.size: 1;
				r_meta_set (core->anal, R_META_TYPE_COMMENT, addr, size, sn.demname);
			}
			if (symbol->is_imported) {
				r_flag_space_set (core->flags, R_FLAGS_FS_SYMBOLS);
			}
		} else if (IS_MODE_JSON (mode)) {
			none = false;
			pj_o (pj);
			pj_ks (pj, "name", r_symbol_name);
			if (sn.demname) {
				pj_ks (pj, "demname", sn.demname);
			}
			pj_ks (pj, "flagname", (bin_demangle && sn.demflag)? sn.demflag: sn.nameflag);
			/* Prefer demangled real name when available */
			pj_ks (pj, "realname", (bin_demangle && sn.demname)? sn.demname: r_symbol_name);
			if (rawname) {
				pj_ks (pj, "rawname", rawname);
			}
			if (symbol->classname) {
				pj_ks (pj, "classname", symbol->classname);
			}
			pj_ki (pj, "ordinal", symbol->ordinal);
			if (symbol->bind) {
				pj_ks (pj, "bind", symbol->bind);
			}
			pj_kn (pj, "size", (ut64)symbol->attr.size);
			if (symbol->hsize) {
				pj_kn (pj, "hsize", symbol->hsize);
			}
			const char *safetyName = r_bin_import_tags (core->bin, name);
			if (safetyName) {
				pj_ks (pj, "unsafe", safetyName);
			}
			if (symbol->type) {
				pj_ks (pj, "type", symbol->type);
			}
			if (symbol->attr.flags) {
				char *flags = r_core_bin_attr_tostring (core, symbol->attr.flags, mode);
				pj_k (pj, "flags");
				pj_j (pj, flags);
				free (flags);
			}
			if (symbol->arg_count || symbol->cc_arg_count || symbol->ret_count || symbol->arg_prefix) {
				pj_ki (pj, "arg_first", symbol->arg_first);
				pj_ki (pj, "arg_count", symbol->arg_count);
				pj_ki (pj, "cc_arg_count", symbol->cc_arg_count);
				pj_ki (pj, "ret_count", symbol->ret_count);
				if (symbol->arg_prefix) {
					pj_ks (pj, "arg_prefix", symbol->arg_prefix);
				}
			}
			pj_kn (pj, "vaddr", addr);
			pj_kn (pj, "paddr", symbol->paddr);
			pj_kb (pj, "is_imported", symbol->is_imported);
			pj_end (pj);
		} else if (IS_MODE_SIMPLE (mode)) {
			const char *n = sn.demname? sn.demname: r_symbol_name;
			r_cons_printf (core->cons, "0x%08" PFMT64x " %d %s%s%s\n", addr, (int)symbol->attr.size,
				r_str_get (sn.libname), sn.libname? " ": "", n);
		} else if (IS_MODE_SIMPLEST (mode)) {
			const char *n = sn.demname? sn.demname: r_symbol_name;
			r_cons_printf (core->cons, "%s\n", n);
		} else if (IS_MODE_RAD (mode)) {
			/* Skip special symbols because we do not flag them and
			 * they shouldn't be printed in the rad format either */
			if (is_special_symbol (symbol)) {
				goto next;
			}
			RBinFile *binfile;
			RBinPlugin *plugin;
			const char *n = sn.demname? sn.demname: r_symbol_name;
			if (!n) {
				goto next;
			}
			if (symbol->is_imported) {
				if (lastfs != 'i') {
					r_cons_printf (core->cons, "fs imports\n");
				}
				lastfs = 'i';
			} else {
				if (lastfs != 's') {
					const char *fs = exponly? "exports": "symbols";
					r_cons_printf (core->cons, "fs %s\n", fs);
				}
				lastfs = 's';
			}
			// no flag for an unnamed symbol, nor for one without an address
			if ((core->bin->prefix || *n) && addr != UT64_MAX) {
				char *flagname = construct_symbol_flagname (core, "sym", sn.libname, n);
				if (!flagname) {
					goto next;
				}
				r_cons_printf (core->cons, "'f %s%s%s %u 0x%08" PFMT64x "\n",
					r_str_get (core->bin->prefix), core->bin->prefix? ".": "",
					flagname, symbol->attr.size, addr);
				free (flagname);
			}
			binfile = r_bin_cur (core->bin);
			plugin = r_bin_file_cur_plugin (binfile);
			if (plugin && plugin->meta.name) {
				if (r_str_startswith (plugin->meta.name, "pe")) {
					char *module = strdup (r_symbol_name);
					char *p = strstr (module, ".dll_");
					if (p && symbol->is_imported) {
						char *symname = r_name_filter_shell (p + 5);
						char *m = r_name_filter_shell (module);
						*p = 0;
						if (core->bin->prefix) {
							r_cons_printf (core->cons, "'k bin/pe/%s/%d=%s.%s\n",
								module, symbol->ordinal, core->bin->prefix, symname);
						} else {
							r_cons_printf (core->cons, "'k bin/pe/%s/%d=%s\n",
								module, symbol->ordinal, symname);
						}
						free (symname);
						free (m);
					}
					free (module);
				}
			}
		} else {
			const char *bind = r_str_get_fail (symbol->bind, "NONE");
			const char *type = r_str_get_fail (symbol->type, "NONE");
			const char *n = r_str_getf (sn.demname? sn.demname: sn.name);
			const char *nn = (sn.name && strcmp (n, sn.name))? n: "";
			// const char *fwd = r_str_getf (symbol->forwarder);
			r_table_add_rowf (table, "dXXssdsss",
				symbol->ordinal,
				symbol->paddr,
				addr,
				bind,
				type,
				symbol->attr.size,
				r_str_get (symbol->libname),
				sn.name, nn);
		}
	next:
		snFini (&sn);
		free (r_symbol_name);
		if (exponly && firstexp) {
			firstexp = false;
		}
		if (printHere) {
			break;
		}
	}
	r_cons_break_pop (core->cons);
	if (IS_MODE_NORMAL (mode)) {
		if (core->table_query) {
			if (!r_table_query (table, core->table_query)) {
				r_table_free (table);
				return false;
			}
		}
		char *s = r_table_tostring (table);
		r_cons_print (core->cons, s);
		free (s);
	}

	// handle thumb and arm for entry point since they are not present in symbols
	if (is_arm) {
		r_list_foreach (entries, iter, entry) {
			if (IS_MODE_SET (mode)) {
				handle_arm_entry (core, entry, info, va);
			}
		}
	} else if (is_dotnet && info->machine) {
		const char *native_arch = NULL;
		if (strstr (info->machine, "386") || strstr (info->machine, "AMD64")) {
			native_arch = "x86";
		}
		if (native_arch) {
			r_list_foreach (entries, iter, entry) {
				bool is_cil_entry = false;
				RBinSymbol *sym;
				R_VEC_FOREACH (symbols, sym) {
					if (sym->vaddr == entry->vaddr && sym->attr.lang == R_BIN_LANG_CIL) {
						is_cil_entry = true;
						break;
					}
				}
				if (!is_cil_entry) {
					r_anal_hint_set_arch (core->anal, entry->vaddr, native_arch);
				}
			}
		}
	}
	if (IS_MODE_JSON (mode)) {
		if (!printHere) {
			pj_end (pj);
		} else if (none) {
			pj_o (pj);
			pj_end (pj);
		}
	}
	r_spaces_pop (&core->anal->meta_spaces);
	r_table_free (table);
	return true;
}

static bool is_valid_hash_algo(RMuta *muta, const char *name) {
	return r_muta_algo_supports (muta, name, R_MUTA_TYPE_HASH);
}

static char *compute_hash_string(RMutaBind *mb, const char *algo, const ut8 *data, int len) {
	int outlen = 0;
	ut8 *digest = mb->hash (mb, algo, data, len, &outlen);
	if (!digest || outlen < 1) {
		free (digest);
		return NULL;
	}
	// check if this algo produces text output (e.g., entropy, ssdeep)
	if (mb->text_output && mb->text_output (mb, algo)) {
		char *str = r_str_ndup ((const char *)digest, outlen);
		free (digest);
		return str;
	}
	char *hex = malloc ((outlen * 2) + 1);
	if (!hex) {
		free (digest);
		return NULL;
	}
	r_hex_bin2str (digest, outlen, hex);
	free (digest);
	return hex;
}

static char *build_hash_string(RCore *core, PJ *pj, int mode, const char *chksum, ut8 *data, ut32 datalen) {
	char *aux = NULL, *ret = NULL;
	RList *hashlist = r_str_split_duplist (chksum, ",", true);
	RListIter *iter;
	const char *hashname;
	r_list_foreach (hashlist, iter, hashname) {
		char *chkstr = compute_hash_string (&core->bin->mb, hashname, data, datalen);
		if (!chkstr) {
			continue;
		}
		if (IS_MODE_SIMPLE (mode) || IS_MODE_NORMAL (mode)) {
			aux = r_str_newf (iter->n? "%s ": "%s", chkstr);
		} else if (IS_MODE_JSON (mode)) {
			pj_ks (pj, hashname, chkstr);
		} else {
			aux = r_str_newf ("%s=%s ", hashname, chkstr);
		}
		ret = r_str_append (ret, aux);
		free (chkstr);
		free (aux);
	}
	r_list_free (hashlist);
	return ret;
}

static char *section_hashstr(RCore *core, PJ *pj, int mode, const char *hashtypes, RBinSection *section, int plimit) {
	int datalen = section->size;
	if (!hashtypes || datalen <= 0) {
		return NULL;
	}
	if (datalen >= plimit) {
		R_LOG_DEBUG ("Section at 0x%08" PFMT64x " larger than bin.hashlimit %d", section->paddr, plimit);
		return NULL;
	}
	ut8 *data = malloc (datalen);
	if (!data) {
		return NULL;
	}
	char *hashstr = NULL;
	if (r_io_pread_at (core->io, section->paddr, data, datalen) == datalen) {
		hashstr = build_hash_string (core, pj, mode, hashtypes, data, datalen);
	} else {
		R_LOG_DEBUG ("Cannot read section at 0x%08" PFMT64x, section->paddr);
	}
	free (data);
	return hashstr;
}

static char *filter_hash_string(RMuta *muta, const char *chksum) {
	if (!chksum) {
		return NULL;
	}
	char *ret = NULL;
	bool isFirst = true;
	RList *hashlist = r_str_split_duplist (chksum, ",", true);
	RListIter *iter;
	char *hashname;
	r_list_foreach (hashlist, iter, hashname) {
		if (is_valid_hash_algo (muta, hashname)) {
			char *aux = r_str_newf (isFirst? "%s": ", %s", hashname);
			ret = r_str_append (ret, aux);
			free (aux);
			if (isFirst) {
				isFirst = false;
			}
		}
	}
	r_list_free (hashlist);
	return ret;
}

typedef struct {
	const char *uri;
	int perm;
	RIODesc *desc;
} FindFile;

static bool findFile(void *user, void *data, ut32 id) {
	FindFile *res = (FindFile *)user;
	RIODesc *desc = (RIODesc *)data;
	if (desc->perm && res->perm && !strcmp (desc->uri, res->uri)) {
		res->desc = desc;
		return false;
	}
	return true;
}

static RIODesc *findReusableFile(RIO *io, const char *uri, int perm) {
	FindFile arg = {
		.uri = uri,
		.perm = perm,
		.desc = NULL,
	};
	r_id_storage_foreach (&io->files, findFile, &arg);
	return arg.desc;
}

static bool io_create_mem_map(RIO *io, RBinSection *sec, ut64 at, ut64 gap) {
	R_RETURN_VAL_IF_FAIL (io && sec, false);

	bool reused = false;
	char *uri = r_str_newf ("null://%" PFMT64u, gap);
	RIODesc *desc = findReusableFile (io, uri, sec->perm);
	if (desc) {
		RIOMap *map = r_io_map_get_at (io, at);
		if (!map) {
			r_io_map_add (io, desc->fd, desc->perm, 0LL, at, gap);
		}
		reused = true;
	}
	if (!desc) {
		desc = r_io_open_at (io, uri, sec->perm, 0664, at);
	}
	free (uri);
	if (!desc) {
		return false;
	}
	// this works, because new maps are always born on the top
	RIOMap *map = r_io_map_get_at (io, at);
	// check if the mapping failed
	if (!map) {
		if (!reused) {
			r_io_desc_close (desc);
		}
		return false;
	}
	// let the section refere to the map as a memory-map
	char *map_name = r_str_newf ("mmap.%s", sec->name);
	r_io_map_set_name (map, map_name);
	free (map_name);
	return true;
}

static void add_section(RCore *core, RBinSection *sec, ut64 addr, int fd) {
	if (sec->backing_fd > 0) {
		RIOMap *map = r_io_map_add (core->io, sec->backing_fd, R_PERM_RWX, 0LL, addr, sec->vsize);
		if (map) {
			char *map_name = r_str_newf ("unpack.%s", sec->name);
			r_io_map_set_name (map, map_name);
			free (map_name);
		} else {
			R_LOG_ERROR ("map failed!");
		}
		return;
	}

	ut64 tmp;
	if (!r_io_desc_get (core->io, fd) || r_add_overflow_ut64 (sec->size, sec->paddr, &tmp) ||
		r_add_overflow_ut64 (sec->size, addr, &tmp) || !sec->vsize) {
		return;
	}

	ut64 size = sec->vsize;
	const ut64 fdsize = r_io_fd_size (core->io, fd);
	const ut64 psize = (sec->paddr < fdsize)? R_MIN (sec->size, fdsize - sec->paddr): 0LL;
	// if there is some part of the section that needs to be zeroed by the loader
	// we add a null map that takes care of it
	if (sec->vsize > psize) {
		int oldfd = r_io_fd_get_current (core->io);
		size = psize;
		if (!io_create_mem_map (core->io, sec, addr + psize, sec->vsize - psize) || !size) {
			return;
		}
		if (oldfd != r_io_fd_get_current (core->io)) {
			r_io_use_fd (core->io, oldfd);
		}
	}
	// then we map the part of the section that comes from the physical file
	char *map_name = r_str_newf ("fmap.%s", sec->name);
	if (!map_name) {
		return;
	}
	r_name_filter (map_name, -1);
	// unless a reload (ooi) finds the same map already there
	RIOMap *cur = r_io_map_get_at (core->io, addr);
	if (cur && cur->fd == fd && cur->delta == sec->paddr && r_io_map_begin (cur) == addr
			&& r_io_map_size (cur) == size && cur->name && !strcmp (cur->name, map_name)) {
		free (map_name);
		return;
	}
	int perm = sec->perm;
	// workaround to force exec bit in text section
	if (sec->name && strstr (sec->name, "text")) {
		perm |= R_PERM_X;
	}
	RIOMap *map = r_io_map_add (core->io, fd, perm, sec->paddr, addr, size);
	if (map) {
		r_io_map_set_name (map, map_name);
	}
	free (map_name);
}

struct io_bin_section_info_t {
	RBinSection *sec;
	ut64 addr;
	int fd;
};

/* Map Sections to Segments https://github.com/radareorg/radare2/issues/14647 */
static bool bin_map_sections_to_segments(RCore *core, PJ *pj, int mode) {
	RBin *bin = core->bin;
	RListIter *iter, *iter2;
	RBinSection *section = NULL, *segment = NULL;
	RList *sections = r_list_new ();
	RList *segments = r_list_new ();
	RVecRBinSection *tmp = r_bin_get_sections_vec (bin);
	RTable *table = r_core_table_new (core, "segments");
	RTableColumnType *typeString = r_table_type ("string");

	r_table_add_column (table, typeString, "Segment", 0);
	r_table_add_column (table, typeString, "Section", 0);

	if (tmp) {
		R_VEC_FOREACH (tmp, section) {
			RList *list = section->is_segment? segments: sections;
			r_list_append (list, section);
		}
	}

	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
		pj_o (pj);
	}

	r_list_foreach (segments, iter, segment) {
		RInterval segment_itv = (RInterval){ segment->vaddr, segment->size };
		char *tmp2 = strdup ("");
		r_list_foreach (sections, iter2, section) {
			RInterval section_itv = (RInterval){ section->vaddr, section->size };
			if (r_itv_begin (section_itv) >= r_itv_begin (segment_itv) && r_itv_end (section_itv) <= r_itv_end (segment_itv) && section->name[0]) {
				tmp2 = r_str_appendf (tmp2, "%s ", section->name);
			}
		}
		r_table_add_row (table, segment->name, tmp2, 0);
		if (IS_MODE_JSON (mode)) {
			pj_ks (pj, segment->name, tmp2);
		}
		free (tmp2);
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
		pj_end (pj);
	}
	if (IS_MODE_NORMAL (mode)) {
		r_cons_printf (core->cons, "Section to Segment mapping:\n");
		char *s = r_table_tostring (table);
		r_cons_print (core->cons, s);
		free (s);
	}
	r_list_free (segments);
	r_list_free (sections);
	r_table_free (table);
	return true;
}

static bool bin_sections(RCore *core, PJ *pj, int mode, ut64 laddr, int va, ut64 at, const char *name, const char *chksum, bool print_segments) {
	char *str = NULL;
	RBinSection *section;
	RBinInfo *info = NULL;
	RTable *table = r_core_table_new (core, "sections");
	int i = 0;
	int fd = -1;
	bool printHere = false;
	RVecRBinSection *sections = r_bin_get_sections_vec (core->bin);
#if LOAD_BSS_MALLOC
	const bool inDebugger = r_config_get_b (core->config, "cfg.debug");
#endif
	HtPP *dup_chk_ht = ht_pp_new0 ();
	bool ret = false;
	const char *type = print_segments? "segment": "section";
	bool segments_only = true;
	RList *io_section_info = NULL;
	ut64 bin_hashlimit = r_config_get_i (core->config, "bin.hashlimit");
	if (core->bin->cur == NULL) {
		if (pj) {
			pj_a (pj);
			pj_end (pj);
		}
		ht_pp_free (dup_chk_ht);
		r_table_free (table);
		return false;
	}
	r_io_use_fd (core->io, core->bin->cur->fd);
	ut64 filesize = (core->io->desc)? r_io_fd_size (core->io, core->io->desc->fd): 0;

	if (!dup_chk_ht) {
		r_table_free (table);
		return false;
	}
	if (!sections) {
		ht_pp_free (dup_chk_ht);
		r_table_free (table);
		return false;
	}

	if (chksum && *chksum == '.') {
		if (at == UT64_MAX) {
			at = core->addr;
		}
		printHere = true;
		chksum++;
	}
	char *hashtypes = filter_hash_string (core->muta, chksum);
	if (IS_MODE_EQUAL (mode)) {
		int cols = r_cons_get_size (core->cons, NULL);
		RList *list = r_list_newf ((RListFree)r_listinfo_free);
		if (!list) {
			free (hashtypes);
			ht_pp_free (dup_chk_ht);
			r_table_free (table);
			return false;
		}
		RBinSection *s;
		R_VEC_FOREACH (sections, s) {
			char humansz[8];
			if (print_segments != s->is_segment) {
				continue;
			}
			RInterval pitv = (RInterval){ s->paddr, s->size };
			RInterval vitv = (RInterval){ s->vaddr, s->vsize };
			r_num_units (humansz, sizeof (humansz), s->size);
			RListInfo *info = r_listinfo_new (s->name, pitv, vitv, s->perm, humansz);
			r_list_append (list, info);
		}
		RTable *table = r_core_table_new (core, "sections");
		r_table_visual_list (table, list, core->addr, -1, cols, core->io->va);
		bool show_table = true;
		if (core->table_query) {
			show_table = r_table_query (table, core->table_query);
		}
		if (show_table) {
			char *s = r_table_tostring (table);
			r_cons_print (core->cons, s);
			free (s);
		}
		r_table_free (table);
		r_list_free (list);
		goto out;
	}
	if (IS_MODE_JSON (mode)) {
		if (!printHere) {
			pj_a (pj);
		}
	} else if (IS_MODE_RAD (mode) && at == UT64_MAX) {
		r_cons_printf (core->cons, "fs %ss\n", type);
	} else if (IS_MODE_NORMAL (mode) && printHere) {
		r_cons_printf (core->cons, "Current section\n");
	} else if (IS_MODE_SET (mode)) {
		if (core && core->io->desc) {
			fd = core->io->desc->fd;
		}
		r_flag_space_set (core->flags, print_segments? R_FLAGS_FS_SEGMENTS: R_FLAGS_FS_SECTIONS);
	}
	if (IS_MODE_NORMAL (mode)) {
		if (hashtypes) {
			r_table_set_columnsf (table, "dXxXxsxsss",
				"nth", "paddr", "size", "vaddr", "vsize", "perm", "flags", hashtypes, "type", "name");
		} else {
			r_table_set_columnsf (table, "dXxXxsxss",
				"nth", "paddr", "size", "vaddr", "vsize", "perm", "flags", "type", "name");
		}
		// r_table_align (table, 0, R_TABLE_ALIGN_CENTER);
		r_table_align (table, 2, R_TABLE_ALIGN_RIGHT);
		r_table_align (table, 4, R_TABLE_ALIGN_RIGHT);
	}
	if (IS_MODE_SET (mode)) {
		R_VEC_FOREACH (sections, section) {
			if (!section->is_segment) {
				segments_only = false;
				break;
			}
		}
		io_section_info = r_list_newf ((RListFree)free);
	}
	int plimit = filesize? R_MIN (filesize, bin_hashlimit): bin_hashlimit;
	const bool use_color = r_config_get_i (core->config, "scr.color") > 0;
	R_VEC_FOREACH (sections, section) {
		const char *perms = r_str_srwx_i (section->perm);
		int va_sect = va;

		if (va && ! (section->perm & R_PERM_R)) {
			va_sect = VA_NOREBASE;
		}
		ut64 addr = rva (core->bin, section->paddr, section->vaddr, va_sect);
		ut64 size = va? section->vsize: section->size;
		if (name && strcmp (section->name, name)) {
			continue;
		}
#if 0
		if (printHere && ! (addr <= r->offset && r->offset < (addr + size))) {
			continue;
		}
#endif
		if (at != UT64_MAX && (!size || !is_in_range (at, addr, size))) {
			continue;
		}

		if (section->is_segment != print_segments) {
			continue;
		}
		const char *arch = NULL;
		int bits = 0;
		if (section->arch || section->bits) {
			arch = section->arch;
			bits = section->bits;
		}
		if (info) {
			if (!arch) {
				arch = info->arch;
			}
			if (!bits) {
				bits = info->bits;
			}
		}
		if (!arch) {
			arch = r_config_get (core->config, "asm.arch");
		}
		if (!bits) {
			bits = R_SYS_BITS;
		}
		if (IS_MODE_RAD (mode)) {
			char *fname = r_str_newf ("%s.%s", type, section->name);
			r_flag_name_filter (core->flags, fname);
			r_cons_printf (core->cons, "'f %s 1 0x%08" PFMT64x "\n", fname, section->vaddr);
			free (fname);
		} else if (IS_MODE_SET (mode)) {
#if LOAD_BSS_MALLOC
			if (!strcmp (section->name, ".bss")) {
				// check if there's already a file opened there
				int loaded = 0;
				RListIter *iter;
				RIOMap *m;
				r_list_foreach (core->io->maps, iter, m) {
					if (m->from == addr) {
						loaded = 1;
					}
				}
				if (!loaded && !inDebugger) {
					r_core_cmdf (core, "on malloc://%d 0x%" PFMT64x, section->vsize, addr);
				}
			}
#endif
			if (core->bin->prefix) {
				str = r_str_newf ("%s.%s.%s", core->bin->prefix, type, name);
			} else {
				str = r_str_newf ("%s.%s", type, section->name);
			}
			r_flag_name_filter (core->flags, str);

			r_flag_set (core->flags, str, addr, size);
			R_FREE (str);

			if (!section->is_segment || segments_only) {
				char *pfx = core->bin->prefix;
				str = r_str_newf ("[%02d] %s %s size %" PFMT64d " named %s%s%s",
					i, perms, type, size,
					r_str_get (pfx), pfx? ".": "", section->name);
				r_meta_set (core->anal, R_META_TYPE_COMMENT, addr, 1, str);
				R_FREE (str);
			}
			if (section->add) {
				bool found;
				str = r_str_newf ("%" PFMT64x ".%" PFMT64x ".%" PFMT64x ".%" PFMT64x
						".%" PFMT32u ".%s.%" PFMT32u ".%d",
					section->paddr, addr, section->size,
					section->vsize, section->perm, section->name,
					core->bin->cur->id, fd);
				ht_pp_find (dup_chk_ht, str, &found);
				if (!found) {
					// can't directly add maps because they
					// need to be reversed, otherwise for
					// the way IO works maps would be shown
					// in reverse order
					struct io_bin_section_info_t *ibs = R_NEW (struct io_bin_section_info_t);
					ibs->sec = section;
					ibs->addr = addr;
					ibs->fd = fd;
					r_list_append (io_section_info, ibs);
					ht_pp_insert (dup_chk_ht, str, NULL);
				}
				R_FREE (str);
			}
		} else if (IS_MODE_SIMPLEST (mode)) {
			r_cons_printf (core->cons, "%s\n", section->name);
		} else if (IS_MODE_SIMPLE (mode)) {
			char *hashstr = section_hashstr (core, pj, mode, hashtypes, section, plimit);
			char disp_perms[64];
			r_cons_perm (core->cons, section->perm, use_color, true, disp_perms, sizeof (disp_perms));
			r_cons_printf (core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " %s %s%s%s\n",
				addr, addr + section->size, disp_perms,
				r_str_get (hashstr), hashstr? " ": "", section->name);
			free (hashstr);
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "name", section->name);
			pj_kN (pj, "size", section->size);
			pj_kN (pj, "vsize", section->vsize);
			if (R_STR_ISNOTEMPTY (section->type)) {
				pj_ks (pj, "type", section->type);
			}
			pj_ks (pj, "perm", perms);
			pj_kN (pj, "flags", section->flags);
			free (section_hashstr (core, pj, mode, hashtypes, section, plimit));
			pj_kn (pj, "paddr", section->paddr);
			pj_kn (pj, "vaddr", addr);
			pj_end (pj);
		} else {
			char *hashstr = section_hashstr (core, pj, mode, hashtypes, section, plimit);
			r_strf_buffer (128);
			const char *section_name = core->bin->prefix
				? r_strf ("%s.%s", core->bin->prefix, section->name)
				: section->name;
			const char *stype = R_STR_ISEMPTY (section->type)
				? (print_segments? "MAP": "----")
				: section->type;
			char disp_perms[64];
			r_cons_perm (core->cons, section->perm, use_color, true, disp_perms, sizeof (disp_perms));
			if (hashtypes) {
				r_table_add_rowf (table, "dXxXxsxsss", i,
					(ut64)section->paddr, (ut64)section->size,
					(ut64)addr, (ut64)section->vsize,
					disp_perms, (ut64)section->flags, r_str_get (hashstr), stype, section_name);
			} else {
				r_table_add_rowf (table, "dXxXxsxss", i,
					(ut64)section->paddr, (ut64)section->size,
					(ut64)addr, (ut64)section->vsize,
					disp_perms, (ut64)section->flags, stype, section_name);
			}
			free (hashstr);
		}
		i++;
		if (printHere) {
			break;
		}
	}
	if (IS_MODE_SET (mode) && !r_io_desc_info (core->io->desc).isdbg) {
		RListIter *it;
		struct io_bin_section_info_t *ibs;
		r_list_foreach_prev (io_section_info, it, ibs) {
			add_section (core, ibs->sec, ibs->addr, ibs->fd);
		}
	}
	r_list_free (io_section_info);
	io_section_info = NULL;
	if (IS_MODE_JSON (mode) && !printHere) {
		pj_end (pj);
	}
	// run the formats now
	if (!print_segments && r_config_get_b (core->config, "bin.meta")) {
		// every word becomes a metadata item, so bound the total of all the formats too
		ut64 budget = 1024 * 1024 * 8;
		R_VEC_FOREACH (sections, section) {
			if (R_STR_ISNOTEMPTY (section->format)) {
				// This is damn slow if section vsize is HUGE
				if (section->vsize < 1024 * 1024 * 2 && section->vsize <= budget) {
					budget -= section->vsize;
					R_LOG_DEBUG ("(section %s) %s @ 0x%" PFMT64x, section->name, section->format, section->vaddr);
					r_core_call_at (core, section->vaddr, section->format);
				} else {
					R_LOG_DEBUG ("Skipping the format of section %s, too large", section->name);
				}
			}
		}
	}

	ret = true;
out:
	if (IS_MODE_NORMAL (mode)) {
		bool show_table = true;
		if (core->table_query) {
			show_table = r_table_query (table, core->table_query);
		}
		if (show_table) {
			char *s = r_table_tostring (table);
			r_cons_print (core->cons, s);
			free (s);
		}
	}
	free (hashtypes);
	r_table_free (table);
	ht_pp_free (dup_chk_ht);
	r_list_free (io_section_info);
	return ret;
}

static bool bin_fields(RCore *core, PJ *pj, int mode, int va) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	RListIter *iter;
	RBinField *field;
	RBin *bin = core->bin;
	RBinObject *o = r_bin_cur_object (bin);
	if (!o) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	RList *fields = o->fields;
	if (!fields) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_end (pj);
		}
		return false;
	}
	if (IS_MODE_JSON (mode)) {
		// load header types
		r_core_bin_export_info (core, R_MODE_SET);
		pj_a (pj);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "'fs+header");
	}
	RBinFile *bf = r_bin_cur (bin);
	const int bfd = bf? bf->fd: -1;
	const ut64 boffset = o->boffset;
	const bool debug = r_config_get_b (core->config, "cfg.debug");
	r_list_foreach (fields, iter, field) {
		const bool haveComment = R_STR_ISNOTEMPTY (field->comment);
		ut64 v = field->value;
		if (v == UT64_MAX) {
			v = 0;
		}
		ut64 addr = rva (bin, field->paddr, field->vaddr, va);

		const char *cmt = field->comment;
		if (IS_MODE_RAD (mode)) {
			const char *fname = r_bin_name_tostring2 (field->name, 'f');
			r_cons_printf (core->cons, "'f header.%s 1 0x%08" PFMT64x "\n", fname, addr);
			if (field->value != 0 && field->value != UT64_MAX) {
				r_cons_printf (core->cons, "'f header.%s.value 1 0x%08" PFMT64x "\n", fname, field->value);
			}
			if (R_STR_ISNOTEMPTY (cmt)) {
				char *e = sdb_encode ((const ut8 *)cmt, -1);
				r_cons_printf (core->cons, "'@0x%" PFMT64x "'CCu base64:%s\n", addr, e);
				free (e);
				if (R_STR_ISNOTEMPTY (field->format)) {
					char *f = r_name_filter_shell (field->format);
					r_cons_printf (core->cons, "'@0x%" PFMT64x "'Cf %u %s\n", addr, field->attr.size, f);
					free (f);
				}
			}
			if (field->attr.size > 0) {
				if (field->attr.size == 8) {
					r_cons_printf (core->cons, "'@0x%" PFMT64x "'Cd8\n", addr);
				} else if (field->attr.size == 4) {
					r_cons_printf (core->cons, "'@0x%" PFMT64x "'Cd4\n", addr);
				}
			}
			if (!field->format_named && R_STR_ISNOTEMPTY (field->format)) {
				r_cons_printf (core->cons, "'pf.%s %s\n", fname, field->format);
			}
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "name", r_bin_name_tostring2 (field->name, pref));
			pj_kN (pj, "vaddr", field->vaddr);
			pj_kN (pj, "paddr", field->paddr);
			if (field->attr.size > 0) {
				pj_kN (pj, "size", field->attr.size);
			}
			if (v) {
				pj_kN (pj, "value", v);
			}
			if (R_STR_ISNOTEMPTY (cmt)) {
				// TODO: filter comment before json
				pj_ks (pj, "comment", cmt);
			}
			if (R_STR_ISNOTEMPTY (field->format)) {
				// TODO: filter comment before json
				pj_ks (pj, "format", field->format);
			}
			char *o = NULL;
			if (R_STR_ISNOTEMPTY (field->format)) {
				const char dot = field->format_named? '.': ' ';
				const ut64 paddr = field->paddr + boffset;
				// a debugged process is not laid out like the file, keep its addresses
				bool at_vaddr = field->paddr == UT64_MAX || debug;
				if (!at_vaddr && core->io->va) {
					// ELF and PE give header fields their file offset as vaddr: read there
					// only if that address maps this bin's file at the field's offset
					RIOMap *map = r_io_map_get_at (core->io, field->vaddr);
					at_vaddr = map && map->fd == bfd
						&& field->vaddr - r_io_map_from (map) + map->delta == paddr;
				}
				if (at_vaddr) {
					o = r_core_cmd_strf (core, "pfj%c%s@0x%" PFMT64x,
						dot, field->format, field->vaddr);
				} else if (bf && core->io->desc && core->io->desc->fd != bfd) {
					o = r_core_cmd_strf (core, "pfj%c%s@0x%" PFMT64x "@e:io.va=false@o:%d",
						dot, field->format, paddr, bfd);
				} else {
					o = r_core_cmd_strf (core, "pfj%c%s@0x%" PFMT64x "@e:io.va=false",
						dot, field->format, paddr);
				}
			}
			if (R_STR_ISNOTEMPTY (o)) {
				r_str_trim_tail (o);
				pj_k (pj, "pf");
				pj_j (pj, o); // XXX  if json is invalid this may fuck the things
			}
			free (o);
			pj_end (pj);
		} else if (IS_MODE_NORMAL (mode)) {
			r_cons_printf (core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " 0x%08" PFMT64x " %s%s%s",
				field->vaddr, field->paddr, v, r_bin_name_tostring2 (field->name, pref),
				haveComment? "; ": "",
				haveComment? cmt: "");
			r_cons_newline (core->cons);
		} else if (IS_MODE_SET (mode)) {
			// nothing
		} else {
			// quiet
			r_cons_printf (core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " %s\n",
				field->vaddr, v, r_bin_name_tostring2 (field->name, pref));
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_println (core->cons, "'fs-");
	}

	return true;
}

R_IPI void bin_trycatch_flag(RCore *core, const RBinTrycatch *tc, size_t index, bool set) {
	const char *suffixes[] = { "from", "to", r_bin_trycatch_kind_tostring (tc->kind) };
	const ut64 addresses[] = { tc->from, tc->to, tc->handler };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (suffixes); i++) {
		r_strf_var (name, 128, "try.%"PFMT64u".%"PFMT64x".%s", (ut64)index, tc->source, suffixes[i]);
		if (set) {
			r_flag_set (core->flags, name, addresses[i], 1);
		} else {
			r_flag_unset_name (core->flags, name);
		}
	}
}

typedef struct {
	PJ *pj;
	size_t idx;
} TrycatchJson;

static bool bin_trycatch_json_item(const RBinTrycatch *tc, void *user) {
	TrycatchJson *tj = user;
	PJ *pj = tj->pj;
	const char *kind = r_bin_trycatch_kind_tostring (tc->kind);
	pj_o (pj);
	pj_kn (pj, "index", tj->idx++);
	pj_kn (pj, "source", tc->source);
	pj_kn (pj, "from", tc->from);
	pj_kn (pj, "to", tc->to);
	pj_kn (pj, "handler", tc->handler);
	pj_kn (pj, "filter", tc->filter);
	if (tc->kind != R_BIN_TRYCATCH_UNSPECIFIED) {
		pj_ks (pj, "kind", kind);
		if (tc->kind != R_BIN_TRYCATCH_CLEANUP && tc->kind != R_BIN_TRYCATCH_FINALLY) {
			pj_kN (pj, "typeFilter", tc->type_filter);
		}
		if (tc->type) {
			pj_ks (pj, "type", tc->type);
		}
		if (tc->catch_all) {
			pj_kb (pj, "catchAll", true);
		}
	}
	pj_end (pj);
	return true;
}

// Serialize the regions of a source function as a JSON array in pj.
// source = UT64_MAX selects all the regions. Returns the number of entries.
// This is the single JSON representation used by "iwj" and the trycatch
// array embedded in function json (afij).
R_IPI int bin_trycatch_json(PJ *pj, RBinFile *bf, ut64 source) {
	R_RETURN_VAL_IF_FAIL (pj, 0);
	TrycatchJson tj = { pj, 0 };
	pj_a (pj);
	if (bf && source != UT64_MAX) {
		r_bin_trycatch_foreach (bf, source, bin_trycatch_json_item, &tj);
	} else if (bf) {
		const RVecRBinTrycatch *tcs = r_bin_file_get_trycatch (bf);
		const RBinTrycatch *tc;
		if (tcs) {
			R_VEC_FOREACH (tcs, tc) {
				bin_trycatch_json_item (tc, &tj);
			}
		}
	}
	pj_end (pj);
	return tj.idx;
}

static bool bin_trycatch(RCore *core, PJ *pj, int mode, ut64 source) {
	RBinFile *bf = r_bin_cur (core->bin);
	const RBinTrycatch *tc;
	const RVecRBinTrycatch *trycatch = bf? r_bin_file_get_trycatch (bf): NULL;
	RVecRBinTrycatch empty = { 0 };
	if (!trycatch) {
		trycatch = &empty;
	}
	if (IS_MODE_JSON (mode)) {
		bin_trycatch_json (pj, bf, source);
		return true;
	}
	size_t idx = 0;
	if (IS_MODE_SET (mode)) {
		r_flag_space_push (core->flags, R_FLAGS_FS_TRYCATCH);
	}
	R_VEC_FOREACH (trycatch, tc) {
		if (source != UT64_MAX && tc->source != source) {
			continue;
		}
		const char *kind = r_bin_trycatch_kind_tostring (tc->kind);
		if (IS_MODE_SET (mode)) {
			bin_trycatch_flag (core, tc, idx, true);
		} else if (IS_MODE_RAD (mode)) {
			r_cons_printf (core->cons, "f try.%"PFMT64u".%"PFMT64x".from=0x%08"PFMT64x"\n", (ut64)idx, tc->source, tc->from);
			r_cons_printf (core->cons, "f try.%"PFMT64u".%"PFMT64x".to=0x%08"PFMT64x"\n", (ut64)idx, tc->source, tc->to);
			r_cons_printf (core->cons, "f try.%"PFMT64u".%"PFMT64x".%s=0x%08"PFMT64x"\n", (ut64)idx, tc->source, kind, tc->handler);
		} else if (IS_MODE_SIMPLE (mode) || IS_MODE_SIMPLEST (mode)) {
			r_cons_printf (core->cons, "0x%08" PFMT64x " 0x%08" PFMT64x " 0x%08" PFMT64x "\n", tc->from, tc->to, tc->handler);
		} else {
			r_cons_printf (core->cons, "%"PFMT64u" 0x%08"PFMT64x"-0x%08"PFMT64x" %s", (ut64)idx, tc->from, tc->to, kind);
			if (tc->type) {
				r_cons_printf (core->cons, " (%s)", tc->type);
			} else if (tc->catch_all) {
				r_cons_print (core->cons, " (...)");
			}
			r_cons_printf (core->cons, " -> 0x%08" PFMT64x " (source 0x%08" PFMT64x, tc->handler, tc->source);
			if (tc->filter) {
				r_cons_printf (core->cons, ", filter 0x%08" PFMT64x, tc->filter);
			}
			r_cons_print (core->cons, ")\n");
		}
		idx++;
	}
	if (IS_MODE_SET (mode)) {
		r_flag_space_pop (core->flags);
	}
	return true;
}

#include "cbin_objc.inc.c"

static void classdump_c(RCore *core, RBinClass *c) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	r_cons_printf (core->cons, "typedef struct {\n");
	RBinField *f;
	bool is_objc = false;
	R_VEC_FOREACH (&c->fields, f) {
		if (f->name) {
			const char *fn = r_bin_name_tostring2 (f->name, pref);
			const char *ft = f->type? r_bin_name_tostring2 (f->type, pref): NULL;
			char *n = objc_name_toc (fn);
			char *t = ft? objc_type_toc (ft): NULL;
			if (f->attr.offset < 32 && !t) {
				free (n);
				continue;
			}
			if (R_STR_ISEMPTY (t)) {
				free (t);
				t = strdup ("void*");
			}
			if (!is_objc && !strcmp (n, "isa")) {
				is_objc = true;
			}
			r_str_replace_char (n, ':', '_');
			r_str_replace_char (n, '.', '_');
			r_cons_printf (core->cons, "    %s %s; // 0x%x\n", t, n, f->attr.offset);
			free (t);
			free (n);
		}
	}
	const char *klass_name = r_bin_name_tostring2 (c->name, pref);
	if (is_objc) {
		r_cons_printf (core->cons, "} objc_class_%s;\n", klass_name);
	} else {
		r_cons_printf (core->cons, "} class_%s;\n", klass_name);
	}
}

static void classdump_cxx(RCore *core, RBinClass *c) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	const char *klass_name = r_bin_name_tostring2 (c->name, pref);
	r_cons_printf (core->cons, "class %s {\n", klass_name);
	RBinField *f;
	bool is_objc = false;
	R_VEC_FOREACH (&c->fields, f) {
		if (f->name) {
			const char *fn = r_bin_name_tostring2 (f->name, pref);
			const char *ft = r_bin_name_tostring2 (f->type, pref);
			char *n = objc_name_toc (fn);
			char *t = ft? objc_type_toc (ft): NULL;
			if (f->attr.offset < 32 && !t) {
				free (n);
				continue;
			}
			if (R_STR_ISEMPTY (t)) {
				free (t);
				t = strdup ("void*");
			}
			if (!is_objc && !strcmp (n, "isa")) {
				is_objc = true;
			}
			r_str_replace_char (n, ':', '_');
			r_str_replace_char (n, '.', '_');
			r_cons_printf (core->cons, "    %s %s; // 0x%x\n", t, n, f->attr.offset);
			free (t);
			free (n);
		}
	}
	r_cons_println (core->cons, "};\n");
}

static void classdump_swift(RCore *core, RBinClass *c) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	RBinField *f;
	RListIter *iter;
	RBinSymbol *sym;
	const char *cname = r_bin_name_tostring2 (c->name, pref);
	char *pn = strdup (cname);
	char *cn = (char *)r_str_rchr (pn, NULL, '/');
	if (cn) {
		*cn++ = 0;
		r_str_replace_char (pn, '/', '.');
	}
	char *klassname = cn? cn: pn;
	if (cn) {
		r_cons_printf (core->cons, "// namespace %s\n\n", pn);
	}
	if (c->attr.lang == R_BIN_LANG_OBJC) {
		r_cons_printf (core->cons, "@objc\n");
	}
	const char *kw = (c->attr.flags & R_BIN_ATTR_INTERFACE)? "protocol"
		: (c->attr.flags & R_BIN_ATTR_ENUM)? "enum"
		: (c->attr.flags & R_BIN_ATTR_STRUCT)? "struct": "class";
	r_cons_printf (core->cons, "%s %s ", kw, klassname);
	if (!r_list_empty (c->super)) {
		RBinName *bn;
		r_list_foreach (c->super, iter, bn) {
			r_cons_printf (core->cons, ": %s", r_bin_name_tostring2 (bn, 'd')); // TODO pref));
		}
		r_cons_printf (core->cons, " ");
	}
	r_cons_printf (core->cons, "{\n");
	free (pn);
	R_VEC_FOREACH (&c->fields, f) {
		if (!f->name) {
			continue;
		}
		const char *fname = r_bin_name_tostring2 (f->name, pref);
		const char *ftype = r_bin_name_tostring2 (f->type, pref);
		if (f->attr.flags & R_BIN_ATTR_ENUM) {
			if (R_STR_ISNOTEMPTY (ftype)) {
				const char *indirect = (f->attr.flags & R_BIN_ATTR_INDIRECT)? "indirect ": "";
				r_cons_printf (core->cons, (*ftype == '(')? "  %scase %s%s\n": "  %scase %s(%s)\n", indirect, fname, ftype);
			} else {
				r_cons_printf (core->cons, "  case %s\n", fname);
			}
			continue;
		}
		if (f->attr.flags & R_BIN_ATTR_ABSTRACT) {
			r_cons_printf (core->cons, "  associatedtype %s\n", fname);
			continue;
		}
		const char *var = (c->attr.lang == R_BIN_LANG_SWIFT)
			? ((f->attr.flags & R_BIN_ATTR_CONST)? "let": "var")
			: r_bin_field_kindstr (f);
		if (R_STR_ISNOTEMPTY (ftype)) {
			r_cons_printf (core->cons, "  %s %s : %s\n", var, fname, ftype);
		} else {
			r_cons_printf (core->cons, "  %s %s\n", var, fname);
		}
	}
	R_VEC_FOREACH (&c->methods, sym) {
		const char *mn = r_bin_name_tostring2 (sym->name, pref);
		const char *ms = strstr (mn, "method.");
		if (ms) {
			mn = ms + strlen ("method.");
		}
		const char *stat = (sym->attr.flags & R_BIN_ATTR_STATIC)? "static ": "";
		if (sym->attr.flags & R_BIN_ATTR_GETTER) {
			r_cons_printf (core->cons, "  %svar %s { get }  // 0x%08" PFMT64x "\n", stat, mn, sym->vaddr);
			continue;
		}
		if (sym->attr.flags & R_BIN_ATTR_SETTER) {
			r_cons_printf (core->cons, "  %svar %s { set }  // 0x%08" PFMT64x "\n", stat, mn, sym->vaddr);
			continue;
		}
		if (sym->attr.flags & R_BIN_ATTR_CONSTRUCTOR) {
			if (!strcmp (mn, "init")) {
				r_cons_printf (core->cons, "  init()  // 0x%08" PFMT64x "\n", sym->vaddr);
			} else {
				r_cons_printf (core->cons, "  init %s  // 0x%08" PFMT64x "\n", mn, sym->vaddr);
			}
			continue;
		}
		r_cons_printf (core->cons, "  %sfunc %s", stat, mn? mn: "method");
		if (!strchr (mn, '(')) {
			r_cons_printf (core->cons, "()");
		}
		if (sym->attr.flags & R_BIN_ATTR_ASYNC) {
			r_cons_printf (core->cons, " async");
		}
		r_cons_printf (core->cons, " {}  // 0x%08" PFMT64x "\n", sym->vaddr);
	}
	r_cons_printf (core->cons, "}\n");
}

static const char *classdump_dart_method_name(const char *name) {
	const char *mn = strstr (name, "method.");
	if (mn) {
		return mn + strlen ("method.");
	}
	mn = strstr (name, "dart.method.");
	if (mn) {
		return mn + strlen ("dart.method.");
	}
	mn = strstr (name, "getter.");
	if (mn) {
		return mn + strlen ("getter.");
	}
	mn = strstr (name, "dart.getter.");
	if (mn) {
		return mn + strlen ("dart.getter.");
	}
	mn = strstr (name, "setter.");
	if (mn) {
		return mn + strlen ("setter.");
	}
	mn = strstr (name, "dart.setter.");
	if (mn) {
		return mn + strlen ("dart.setter.");
	}
	return name;
}

static void classdump_dart(RCore *core, RBinClass *c) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	const char *cname = r_bin_name_tostring2 (c->name, pref);
	char *pn = strdup (cname);
	char *cn = (char *)r_str_rchr (pn, NULL, '/');
	if (cn) {
		*cn++ = 0;
		r_str_replace_char (pn, '/', '.');
		r_cons_printf (core->cons, "// library %s\n\n", pn);
	}
	char *klassname = cn? cn: pn;
	r_cons_printf (core->cons, "class %s", klassname);
	if (!r_list_empty (c->super)) {
		RBinName *bn;
		RListIter *iter;
		bool is_first = true;
		bool has_interface = false;
		r_list_foreach (c->super, iter, bn) {
			const char *super = r_bin_name_tostring2 (bn, pref);
			if (is_first) {
				r_cons_printf (core->cons, " extends %s", super);
				is_first = false;
			} else {
				r_cons_printf (core->cons, "%s %s", has_interface? ",": " implements", super);
				has_interface = true;
			}
		}
	}
	r_cons_printf (core->cons, " {\n");
	free (pn);
	RBinField *f;
	R_VEC_FOREACH (&c->fields, f) {
		if (!f->name) {
			continue;
		}
		const char *fname = r_bin_name_tostring2 (f->name, pref);
		const char *ftype = f->type? r_bin_name_tostring2 (f->type, pref): NULL;
		if (R_STR_ISEMPTY (fname)) {
			continue;
		}
		r_cons_printf (core->cons, "  %s %s;\n", R_STR_ISNOTEMPTY (ftype)? ftype: "dynamic", fname);
	}
	RBinSymbol *sym;
	R_VEC_FOREACH (&c->methods, sym) {
		const char *mn = r_bin_name_tostring2 (sym->name, pref);
		if (R_STR_ISEMPTY (mn)) {
			mn = "method";
		}
		mn = classdump_dart_method_name (mn);
		if (sym->attr.flags & R_BIN_ATTR_GETTER) {
			r_cons_printf (core->cons, "  dynamic get %s; // 0x%08" PFMT64x "\n", mn, sym->vaddr);
		} else if (sym->attr.flags & R_BIN_ATTR_SETTER) {
			r_cons_printf (core->cons, "  set %s(dynamic value); // 0x%08" PFMT64x "\n", mn, sym->vaddr);
		} else {
			r_cons_printf (core->cons, "  dynamic %s", mn);
			if (!strchr (mn, '(')) {
				r_cons_printf (core->cons, "()");
			}
			r_cons_printf (core->cons, " {} // 0x%08" PFMT64x "\n", sym->vaddr);
		}
	}
	r_cons_printf (core->cons, "}\n");
}

static const char *classdump_cil_method_name(const char *name) {
	const char *mn = strstr (name, "method.");
	if (mn) {
		return mn + strlen ("method.");
	}
	mn = strstr (name, "cil.method.");
	if (mn) {
		return mn + strlen ("cil.method.");
	}
	return name;
}

static const char *classdump_cil_visibility(ut64 attr) {
	if (attr & R_BIN_ATTR_PRIVATE) {
		return "private ";
	}
	if (attr & R_BIN_ATTR_PROTECTED) {
		return "protected ";
	}
	if (attr & R_BIN_ATTR_INTERNAL) {
		return "internal ";
	}
	return "public ";
}

static char *classdump_cil_name(const char *name) {
	char *out = strdup (name);
	r_str_replace_char (out, '/', '.');
	size_t len = strlen (out);
	while (len > 0 && out[len - 1] == '.') {
		out[--len] = 0;
	}
	return out;
}

static void classdump_cil(RCore *core, RBinClass *c) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	const char *cname = r_bin_name_tostring2 (c->name, pref);
	char *fullname = classdump_cil_name (cname);
	char *klassname = fullname;
	char *ns = (char *)r_str_rchr (fullname, NULL, '.');
	if (ns && ns[1]) {
		*ns++ = 0;
		r_cons_printf (core->cons, "namespace %s {\n", fullname);
		klassname = ns;
	}
	r_cons_printf (core->cons, "%sclass %s", classdump_cil_visibility (c->attr.flags), klassname);
	if (!r_list_empty (c->super)) {
		RBinName *bn;
		RListIter *iter;
		bool is_first = true;
		r_list_foreach (c->super, iter, bn) {
			const char *super = r_bin_name_tostring2 (bn, pref);
			r_cons_printf (core->cons, "%s %s", is_first? " :": ",", super);
			is_first = false;
		}
	}
	r_cons_printf (core->cons, " {\n");
	RBinField *f;
	R_VEC_FOREACH (&c->fields, f) {
		if (!f->name) {
			continue;
		}
		const char *fname = r_bin_name_tostring2 (f->name, pref);
		const char *ftype = f->type? r_bin_name_tostring2 (f->type, pref): NULL;
		if (R_STR_ISEMPTY (fname)) {
			continue;
		}
		r_cons_printf (core->cons, "\t%s%s %s;\n",
			classdump_cil_visibility (f->attr.flags), R_STR_ISNOTEMPTY (ftype)? ftype: "dynamic", fname);
	}
	RBinSymbol *sym;
	R_VEC_FOREACH (&c->methods, sym) {
		const char *mn = r_bin_name_tostring2 (sym->name, pref);
		if (R_STR_ISEMPTY (mn)) {
			mn = "method";
		}
		mn = classdump_cil_method_name (mn);
		const char *visibility = classdump_cil_visibility (sym->attr.flags);
		const char *modifier = (sym->attr.flags & (R_BIN_ATTR_STATIC | R_BIN_ATTR_CLASS))? "static ": "";
		if (sym->attr.flags & R_BIN_ATTR_GETTER) {
			r_cons_printf (core->cons, "\t%s%s dynamic %s { get; } // 0x%08" PFMT64x "\n",
				visibility, modifier, mn, sym->vaddr);
		} else if (sym->attr.flags & R_BIN_ATTR_SETTER) {
			r_cons_printf (core->cons, "\t%s%s dynamic %s { set; } // 0x%08" PFMT64x "\n",
				visibility, modifier, mn, sym->vaddr);
		} else if (!strcmp (mn, "ctor") || !strcmp (mn, ".ctor")) {
			r_cons_printf (core->cons, "\t%s%s%s(); // 0x%08" PFMT64x "\n",
				visibility, modifier, klassname, sym->vaddr);
		} else {
			r_cons_printf (core->cons, "\t%s%sdynamic %s", visibility, modifier, mn);
			if (!strchr (mn, '(')) {
				r_cons_printf (core->cons, "()");
			}
			r_cons_printf (core->cons, " {} // 0x%08" PFMT64x "\n", sym->vaddr);
		}
	}
	r_cons_printf (core->cons, "}\n");
	if (ns) {
		r_cons_printf (core->cons, "}\n");
	}
	free (fullname);
}

static void classdump_java(RCore *core, RBinClass *c) {
	RBinField *f;
	RBinSymbol *sym;
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	const char *cname = r_bin_name_tostring2 (c->name, pref);
	char *pn = strdup (cname);
	char *cn = (char *)r_str_rchr (pn, NULL, '/');
	if (cn) {
		*cn = 0;
		cn++;
		r_str_replace_char (pn, '/', '.');
	} else {
		char *dot = (char *)r_str_rchr (pn, NULL, '.');
		cn = dot? dot + 1: pn;
	}
	r_cons_printf (core->cons, "package %s;\n\n", pn);
	r_cons_printf (core->cons, "public class %s {\n", cn);
	free (pn);
	R_VEC_FOREACH (&c->fields, f) {
		if (f->name && f->attr.kind == R_BIN_FIELD_KIND_VARIABLE) {
			const char *fname = r_bin_name_tostring2 (f->name, pref);
			const char *tp = r_bin_name_tostring2 (f->type, pref);
			r_cons_printf (core->cons, "  public %s %s\n", R_STR_ISNOTEMPTY (tp)? tp: "Object", fname);
		}
	}
	R_VEC_FOREACH (&c->methods, sym) {
		const char *mn = r_bin_name_tostring2 (sym->name, pref);
		const char *ms = strstr (mn, "method.");
		if (ms) {
			mn = ms + strlen ("method.");
		}
		r_cons_printf (core->cons, "  public %s ();\n", mn);
	}
	r_cons_printf (core->cons, "}\n\n");
}

static bool is_swift(RBinFile *bf) {
	return R_VPACK_HAS (bf->bo->langs, R_BIN_LANG_SWIFT);
}

static bool is_dart(RBinFile *bf) {
	if (R_VPACK_HAS (bf->bo->langs, R_BIN_LANG_DART)) {
		return true;
	}
	if (bf->bo->info && bf->bo->info->lang && !strcmp (bf->bo->info->lang, "dart")) {
		return true;
	}
	return false;
}

static bool is_cil(RBinFile *bf) {
	if (R_VPACK_HAS (bf->bo->langs, R_BIN_LANG_CIL)) {
		return true;
	}
	if (bf->bo->info && bf->bo->info->lang && !strcmp (bf->bo->info->lang, "cil")) {
		return true;
	}
	return false;
}

static bool is_javaish(RBinFile *bf) {
	if (R_VPACK_HAS (bf->bo->langs, R_BIN_LANG_JAVA)) {
		return true;
	}
	if (bf->bo->info && bf->bo->info->lang && strstr (bf->bo->info->lang, "dalvik")) {
		return true;
	}
	return false;
}

static bool bin_classes(RCore *core, PJ *pj, int mode) {
	const int pref = r_config_get_b (core->config, "asm.demangle")? 'd': 0;
	RListIter *iter;
	RBinSymbol *sym;
	RBinClass *c;
	RBinField *f;
	RList *cs = r_bin_get_classes (core->bin);
	RBinInfo *info = r_bin_get_info (core->bin);
	const bool va = info && info->has_va;
	const bool names_only = r_config_get_b (core->config, "bin.classes.namesonly");
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	} else if (IS_MODE_SET (mode)) {
		r_flag_space_set (core->flags, R_FLAGS_FS_CLASSES);
	} else if (IS_MODE_RAD (mode) && !IS_MODE_CLASSDUMP (mode)) {
		r_cons_println (core->cons, "fs classes");
	}
	if (!cs || r_list_empty (cs)) {
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
			return true;
		}
		return false;
	}
#if 0
	// XXX: support for classes is broken and needs more love
	/* Don’t emit class flags when demangling is disabled; keeps “mangled-only” views clean */
	if (!r_config_get_b (core->config, "bin.demangle")) {
		return true; /* still fill JSON if needed, but skip flags/pretty names */
	}
#endif
	const bool bin_filter = r_config_get_b (core->config, "bin.filter");
	r_list_foreach (cs, iter, c) {
		const char *cname = r_bin_name_tostring2 (c->name, pref);
		const char *rname = r_bin_name_tostring2 (c->name, 'o');
		if (!c || R_STR_ISEMPTY (cname)) {
			continue;
		}
		const ut64 caddr = c->addr;
		char *name = strdup (cname);
		r_flag_name_filter (core->flags, name);
		ut64 at_min = UT64_MAX;
		ut64 at_max = 0LL;

		if (!names_only && !IS_MODE_SET (mode)) {
			R_VEC_FOREACH (&c->methods, sym) {
				ut64 maddr = (va || sym->paddr == UT64_MAX)? sym->vaddr: sym->paddr;
				if (maddr) {
					if (maddr < at_min) {
						at_min = maddr;
					}
					if (maddr + sym->attr.size > at_max) {
						at_max = maddr + sym->attr.size;
					}
				}
			}
		}
		if (at_min == UT64_MAX) {
			at_min = caddr;
			at_max = caddr; // XXX + size?
		}

		if (IS_MODE_SET (mode)) {
			char *classname = r_str_newf ("class.%s", name);
			r_flag_set (core->flags, classname, caddr, 1);
			if (!names_only) {
				R_VEC_FOREACH (&c->methods, sym) {
					ut64 maddr = (va || sym->paddr == UT64_MAX)? sym->vaddr: sym->paddr;
					if (r_flag_get_at (core->flags, maddr, false)) {
						continue;
					}
					const char *sym_name = r_bin_name_tostring (sym->name);
					char *mflags = r_bin_attr_tostring (sym->attr.flags, false);
					r_str_replace_char (mflags, ' ', '.');
					char *method = r_str_newf ("method%s%s.%s.%s",
						R_STR_ISEMPTY (mflags)? "": ".", mflags, cname, sym_name);
					free (mflags);
					r_flag_name_filter (core->flags, method);
					RFlagItem *fi = r_flag_set (core->flags, method, maddr, 1);
					if (fi) {
						const char *rawname = r_bin_name_tostring2 (sym->name, 'o');
						if (rawname) {
							r_flag_item_set_rawname (core->flags, fi, rawname);
						}
					}
					free (method);
				}
				R_VEC_FOREACH (&c->fields, f) {
					const char *fname = r_bin_name_tostring2 (f->name, pref);
					const char *kind = r_bin_field_kindstr (f);
					// XXX remove 'field' and just use kind?
					char *fn = r_str_newf ("field.%s.%s.%s", classname, kind, fname);
					ut64 at = (va || f->paddr == UT64_MAX)? f->vaddr: f->paddr;
					r_flag_set (core->flags, fn, at, 1);
					free (fn);
				}
			}
			free (classname);
		} else if (IS_MODE_SIMPLEST (mode)) {
			r_cons_printf (core->cons, "%s\n", cname);
		} else if (IS_MODE_SIMPLE (mode)) {
			char *supers = csv_supers (c->super);
			r_cons_printf (core->cons, "0x%08" PFMT64x " [0x%08" PFMT64x " - 0x%08" PFMT64x "] %s %s%s%s\n",
				caddr, at_min, at_max, r_bin_lang_tostring (c->attr.lang), cname, *supers? " ": "", supers);
			free (supers);
		} else if (IS_MODE_CLASSDUMP (mode)) {
			if (c) {
				if (names_only) {
					r_cons_printf (core->cons, "class %s\n", cname);
				} else {
					const char *vlang = r_config_get (core->config, "bin.lang");
					r_str_var (lang, 16, vlang);
					if (*lang) {
						if (!strcmp (lang, "java") || !strcmp (lang, "kotlin")) {
							classdump_java (core, c);
						} else if (!strcmp (lang, "dart")) {
							classdump_dart (core, c);
						} else if (R_STR_CMP_ANY (lang, "cil", "dotnet", "csharp", "c#")) {
							classdump_cil (core, c);
						} else if (!strcmp (lang, "swift")) {
							classdump_swift (core, c);
						} else if (!strcmp (lang, "cxx") || !strcmp (lang, "c++")) {
							classdump_cxx (core, c);
						} else if (!strcmp (lang, "c")) {
							classdump_c (core, c);
						} else if (r_str_startswith (lang, "objc")) {
							classdump_objc (core, c);
						} else {
							classdump_c (core, c);
						}
					} else {
						RBinFile *bf = r_bin_cur (core->bin);
						if (bf && bf->bo) {
							if (IS_MODE_RAD (mode)) {
								classdump_c (core, c);
							} else if (mode == 'O') {
								classdump_objc (core, c);
							} else if (is_javaish (bf) || mode == 'J') {
								classdump_java (core, c);
							} else if (is_dart (bf)) {
								classdump_dart (core, c);
							} else if (is_cil (bf)) {
								classdump_cil (core, c);
							} else if (is_swift (bf) || mode == 'S') {
								classdump_swift (core, c);
							} else {
								classdump_objc (core, c);
							}
						} else {
							classdump_c (core, c);
						}
					}
				}
			}
		} else if (IS_MODE_RAD (mode)) {
			char *cn = r_str_sanitize_r2 (cname);
			if (!cn) {
				free (name);
				continue;
			}
			r_cons_printf (core->cons, "'f class.%s = 0x%" PFMT64x "\n", name, at_min);
			if (c->super) {
				RListIter *iter;
				RBinName *bn;
				r_list_foreach (c->super, iter, bn) {
					char *fsk = strdup (r_bin_name_tostring2 (bn, pref));
					r_flag_name_filter (core->flags, fsk);
					r_cons_printf (core->cons, "'f super.%s.%s = %d\n", name, fsk, c->index);
					free (fsk);
				}
			}
			if (!names_only) {
				R_VEC_FOREACH (&c->methods, sym) {
				char *mflags = r_bin_attr_tostring (sym->attr.flags, false);
				r_str_replace_char (mflags, ' ', '.');
				const char *sn = r_bin_name_tostring (sym->name);
				const char *predot = R_STR_ISNOTEMPTY (mflags)? ".": "";
				ut64 maddr = (va || sym->paddr == UT64_MAX)? sym->vaddr: sym->paddr;
				char *flagname = r_str_newf ("method.%s%s%s.%s", cname, predot, mflags, sn);
				if (flagname) {
					r_flag_name_filter (core->flags, flagname);
					r_cons_printf (core->cons, "'f %s = 0x%" PFMT64x "\n", flagname, maddr);
					free (flagname);
				}
				R_FREE (mflags);
				}
			}
			if (!names_only) {
				R_VEC_FOREACH (&c->fields, f) {
				const char *kind = r_bin_field_kindstr (f);
				const char *fname = r_bin_name_tostring2 (f->name, pref);
				char *fn = r_str_newf ("field.%s.%s.%s", cname, kind, fname);
				r_flag_name_filter (core->flags, fn);
				ut64 at = (va || f->paddr == UT64_MAX)? f->vaddr: f->paddr;
				r_cons_printf (core->cons, "'f %s = 0x%08" PFMT64x "\n", fn, at);
				free (fn);
				}
			}

			// C struct
			if (!names_only) {
				r_cons_printf (core->cons, "'td struct %s {", cn);
				if (RVecRBinField_empty (&c->fields)) {
					// XXX workaround because we cant register empty structs yet
					// XXX https://github.com/radareorg/radare2/issues/16342
					r_cons_printf (core->cons, " char empty[0];");
				} else {
					R_VEC_FOREACH (&c->fields, f) {
						const char *fn = r_bin_name_tostring (f->name);
						const char *tn = f->type? r_bin_name_tostring (f->type): NULL;
						char *n = objc_name_toc (fn);
						char *t = objc_type_toc (tn);
						if (!n) {
							free (t);
							continue;
						}
						if (R_STR_ISEMPTY (t)) {
							free (t);
							t = strdup ("void* ");
						}
						if (t) {
							r_str_sanitize (t);
							r_str_sanitize (n);
							r_cons_printf (core->cons, " %s %s;", t, n);
						}
						free (t);
						free (n);
					}
				}
				r_cons_printf (core->cons, "};\n");
			}
			free (cn);
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "classname", cname);
			if (rname && rname != cname && strcmp (cname, rname)) {
				pj_ks (pj, "rawclassname", rname);
			}
			if (c->attr.size > 0) {
				pj_kN (pj, "instance_size", c->attr.size);
			}
			pj_kn (pj, "addr", caddr);
			const char *lang = r_bin_lang_tostring (c->attr.lang);
			if (lang && *lang != '?') {
				pj_ks (pj, "lang", lang);
			}
			if (R_STR_ISNOTEMPTY (c->attr.ns)) {
				pj_ks (pj, "ns", c->attr.ns);
			}
			const ut64 class_flags = c->attr.flags & ~(R_BIN_ATTR_FIXED_VADDR | R_BIN_ATTR_REBASED_VADDR);
			if (class_flags) {
				char *cflags = r_core_bin_attr_tostring (core, class_flags, mode);
				pj_k (pj, "attr");
				pj_j (pj, cflags);
				free (cflags);
			}
			pj_ki (pj, "index", c->index);
			if (c->super) {
				if (c->visibility_str) {
					pj_ks (pj, "visibility", c->visibility_str);
				}
				RListIter *iter;
				pj_ka (pj, "super");
				RBinName *bn;
				r_list_foreach (c->super, iter, bn) {
					// TODO: switch the bit we must have the rawname, flag name and display names available, just use better namings
#if 0
					pj_o (pj);
					if (bn->name) {
						pj_ks (pj, "name", bn->name);
					}
					if (bn->oname) {
						pj_ks (pj, "rawname", bn->oname);
					}
					pj_end (pj);
#else
					pj_s (pj, r_bin_name_tostring (bn));
#endif
				}
				pj_end (pj);

				pj_ka (pj, "rawsuper");
				r_list_foreach (c->super, iter, bn) {
					pj_s (pj, bn->oname);
				}
				pj_end (pj);
			}
			if (!names_only && !RVecRBinSymbol_empty (&c->methods)) {
				pj_ka (pj, "methods");
				R_VEC_FOREACH (&c->methods, sym) {
					pj_o (pj);
					const char *rname = r_bin_name_tostring2 (sym->name, 'o');
					const char *sname = r_bin_name_tostring2 (sym->name, 'd');
					if (sname == rname || !strcmp (sname, rname)) {
						rname = NULL;
					}
					pj_ks (pj, "name", sname);
					ut64 maddr = (va || sym->paddr == UT64_MAX)? sym->vaddr: sym->paddr;
					RFlagItem *fi = r_flag_get_at (core->flags, maddr, false);
					if (fi) {
						pj_ks (pj, "flag", fi->realname? fi->realname: fi->name);
					}
					if (bin_filter) {
#if 0
							// XXX SUPER SLOW and probably unnecessary
							char *s = r_core_cmd_strf (core, "isqq.@0x%08"PFMT64x"@e:bin.demangle=%d", sym->vaddr, r_config_get_b (core->config, "bin.demangle"));
							r_str_trim (s);
							if (R_STR_ISNOTEMPTY (s)) {
								pj_ks (pj, "realname", s);
							}
							free (s);
#endif
					}
					const ut64 attr = sym->attr.flags & ~(R_BIN_ATTR_FIXED_VADDR | R_BIN_ATTR_REBASED_VADDR);
					if (attr) {
						char *mflags = r_core_bin_attr_tostring (core, attr, mode);
						pj_k (pj, "flags");
						pj_j (pj, mflags);
						free (mflags);
					}
					if (rname) {
						pj_ks (pj, "rawname", rname);
					}
					const char *lang = r_bin_lang_tostring (sym->attr.lang);
					if (lang && *lang != '?') {
						pj_ks (pj, "lang", lang);
					}
					if (sym->attr.lang == R_BIN_LANG_SWIFT && sym->attr.offset) {
						const int slot = sym->attr.offset;
						if (slot < 0) {
							pj_ki (pj, "swiftRelativeSlot", ~slot);
						} else {
							pj_ki (pj, "swiftSlot", slot);
						}
						if (sym->attr.ns) {
							pj_ks (pj, "swiftOverride", sym->attr.ns);
						}
					}
					pj_kN (pj, "addr", maddr);
					pj_end (pj);
				}
				pj_end (pj);
			}
			if (!names_only && !RVecRBinField_empty (&c->fields)) {
				pj_ka (pj, "fields");
				R_VEC_FOREACH (&c->fields, f) {
					pj_o (pj);
					pj_ks (pj, "name", r_bin_name_tostring2 (f->name, pref));
					pj_ks (pj, "kind", r_bin_field_kindstr (f));
					const char *type = f->type? r_bin_name_tostring2 (f->type, pref): NULL;
					if (R_STR_ISNOTEMPTY (type)) {
						pj_ks (pj, "type", type);
					}
					const char *lang = r_bin_lang_tostring (f->attr.lang);
					if (lang && *lang != '?') {
						pj_ks (pj, "lang", lang);
					}
					const ut64 attr = f->attr.flags & ~(R_BIN_ATTR_FIELD_OFFSET | R_BIN_ATTR_FIXED_VADDR | R_BIN_ATTR_REBASED_VADDR);
					if (attr) {
						char *mflags = r_core_bin_attr_tostring (core, attr, mode);
						pj_k (pj, "attr");
						pj_j (pj, mflags);
						free (mflags);
					}
					if (f->attr.offset || (f->attr.flags & R_BIN_ATTR_FIELD_OFFSET)) {
						pj_kn (pj, "offset", f->attr.offset);
					}
					if (f->attr.size > 0) {
						pj_ki (pj, "size", f->attr.size);
					}
					ut64 faddr = (va || f->paddr == UT64_MAX)? f->vaddr: f->paddr;
					pj_kN (pj, "addr", faddr);
					pj_end (pj);
				}
				pj_end (pj);
			}
			pj_end (pj);
		} else {
			int m = 0;
			const char *cl = r_bin_lang_tostring (c->attr.lang);
			r_cons_printf (core->cons, "0x%08" PFMT64x " [0x%08" PFMT64x " - 0x%08" PFMT64x "] %6" PFMT64d " %s class %d %s",
				caddr, at_min, at_max, (at_max - at_min), cl, c->index, cname);
			if (r_list_empty (c->super)) {
				r_cons_newline (core->cons);
			} else {
				char *csv = csv_supers (c->super);
				if (r_str_startswith (csv, "_T")) {
					R_LOG_WARN ("undemangled symbol, maybe good to fix in rbin instead of core");
					char *dsuper = r_bin_demangle (core->bin->cur, csv, csv, 0, false);
					r_cons_printf (core->cons, " :: %s\n", dsuper);
					free (dsuper);
				} else {
					r_cons_printf (core->cons, " :: %s\n", csv);
				}
				free (csv);
			}
			if (!names_only) {
				R_VEC_FOREACH (&c->methods, sym) {
				char *mflags = r_core_bin_attr_tostring (core, sym->attr.flags, mode);
				const char *ls = r_bin_lang_tostring (sym->attr.lang);
				const char *sname = r_bin_name_tostring2 (sym->name, pref);
				ut64 maddr = (va || sym->paddr == UT64_MAX)? sym->vaddr: sym->paddr;
				r_cons_printf (core->cons, "0x%08" PFMT64x " %s %8s %3d %s %s\n",
					maddr, ls? ls: "?", "method", m, mflags, sname);
				R_FREE (mflags);
				m++;
				}
			}
			m = 0;
			const char *ls = r_bin_lang_tostring (c->attr.lang);
			if (!names_only) {
				R_VEC_FOREACH (&c->fields, f) {
				char *mflags = r_core_bin_attr_tostring (core, f->attr.flags, mode);
				const char *ks = r_bin_field_kindstr (f);
				ut64 faddr = (va || f->paddr == UT64_MAX)? f->vaddr: f->paddr;
				r_cons_printf (core->cons, "0x%08" PFMT64x " %s %8s %3d %s %s\n",
					faddr, ls, ks, m, mflags, r_bin_name_tostring2 (f->name, pref));
				m++;
				free (mflags);
				}
			}
		}
		free (name);
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}

	return true;
}

static bool bin_size(RCore *core, PJ *pj, int mode) {
	ut64 size = r_bin_get_size (core->bin);
	if (IS_MODE_SIMPLE (mode)) {
		r_cons_printf (core->cons, "%" PFMT64u "\n", size);
	} else if (IS_MODE_JSON (mode)) {
		pj_n (pj, size);
	} else if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "'f bin_size = %" PFMT64u "\n", size);
	} else if (IS_MODE_SET (mode)) {
		r_core_cmdf (core, "'f bin_size = %" PFMT64u, size);
	} else {
		r_cons_printf (core->cons, "%" PFMT64u "\n", size);
	}
	return true;
}

static bool bin_libs(RCore *core, PJ *pj, int mode) {
	RListIter *iter;
	char *lib;

	RList *libs = r_bin_get_libs (core->bin);
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	} else if (!libs) {
		return false;
	}
	r_list_foreach (libs, iter, lib) {
		if (IS_MODE_SET (mode)) {
			// Nothing to set.
			// TODO: load libraries with iomaps?
		} else if (IS_MODE_RAD (mode)) {
			char *arg = r_str_r2arg (lib);
			r_cons_printf (core->cons, "'CCa entry0 %s\n", arg);
			free (arg);
		} else if (IS_MODE_JSON (mode)) {
			pj_s (pj, lib);
		} else {
			// simple and normal print mode
			r_cons_println (core->cons, lib);
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
	return true;
}

static void bin_mem_print(RCore *core, PJ *pj, RList *mems, int perms, int depth, int mode) {
	if (!mems) {
		return;
	}
	if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "f oldfd=`oqq`\n");
	}
	RBinMem *mem;
	RListIter *iter;
	r_list_foreach (mems, iter, mem) {
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "name", mem->name);
			pj_ki (pj, "size", mem->size);
			pj_kn (pj, "address", mem->addr);
			pj_ks (pj, "flags", r_str_srwx_i (mem->perms & perms));
			pj_end (pj);
		} else if (IS_MODE_SIMPLE (mode)) {
			// r_cons_printf (core->cons, "%s\n", mem->name);
			r_cons_printf (core->cons, "0x%08" PFMT64x "\n", mem->addr);
		} else if (IS_MODE_RAD (mode)) {
			r_cons_printf (core->cons, "of malloc://%d\n", mem->size);
			r_cons_printf (core->cons, "om . 0x%08" PFMT64x " 0x%04x 0 %s %s\n",
				mem->addr, mem->size, r_str_srwx_i (mem->perms & perms),
				mem->name);
		} else if (IS_MODE_SET (mode)) {
			bin_mem_print (core, pj, mem->mirrors, mem->perms & perms, depth + 1, mode);
		} else {
			r_cons_printf (core->cons, "0x%08" PFMT64x " +0x%04x %s %s\n",
				mem->addr, mem->size, r_str_srwx_i (mem->perms & perms),
				mem->name);
		}
		if (mem->mirrors) {
			bin_mem_print (core, pj, mem->mirrors, mem->perms & perms, depth + 1, mode);
		}
	}
	if (IS_MODE_RAD (mode)) {
		r_cons_printf (core->cons, "o=oldfd;f-oldfd\n");
	}
}

static bool bin_mem(RCore *core, PJ *pj, int mode) {
	RList *mem = r_bin_get_mem (core->bin);
	if (!mem) {
		if (IS_MODE_JSON (mode)) {
			pj_a (pj);
			pj_end (pj);
			return true;
		}
		return false;
	}
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
		bin_mem_print (core, pj, mem, 7, 0, R_MODE_JSON);
		pj_end (pj);
	} else if (IS_MODE_SIMPLE (mode)) {
		bin_mem_print (core, pj, mem, 7, 0, R_MODE_SIMPLE);
	} else if (IS_MODE_RAD (mode)) {
		bin_mem_print (core, pj, mem, 7, 0, R_MODE_RADARE);
	} else if (IS_MODE_SET (mode)) {
		bin_mem_print (core, NULL, mem, 7, 0, mode);
	} else {
		bin_mem_print (core, pj, mem, 7, 0, 0);
	}
	return true;
}

static void bin_pe_versioninfo(RCore *core, PJ *pj, int mode) {
	Sdb *sdb = NULL;
	int num_version = 0;
	int num_stringtable = 0;
	int num_string = 0;
	const char *format_version = "bin/cur/info/vs_version_info/VS_VERSIONINFO%d";
	const char *format_stringtable = "%s/string_file_info/stringtable%d";
	const char *format_string = "%s/string%d";
	if (!IS_MODE_JSON (mode)) {
		r_cons_printf (core->cons, "=== VS_VERSIONINFO ===\n\n");
	} else {
		pj_o (pj);
	}

	// Display .NET version information if available
	ut64 dotnet_clr_major = sdb_num_get (core->sdb, "bin/cur/info/dotnet.clr_major", 0);
	ut64 dotnet_clr_minor = sdb_num_get (core->sdb, "bin/cur/info/dotnet.clr_minor", 0);
	if (dotnet_clr_major > 0 || dotnet_clr_minor > 0) {
		if (IS_MODE_JSON (mode)) {
			pj_ko (pj, "DotNetVersion");
		} else {
			r_cons_printf (core->cons, "# .NET Runtime Version\n\n");
		}

		if (IS_MODE_JSON (mode)) {
			char *clr_version = r_str_newf ("%" PFMT64u ".%" PFMT64u, dotnet_clr_major, dotnet_clr_minor);
			pj_ks (pj, "CLRVersion", clr_version);
			free (clr_version);
		} else {
			r_cons_printf (core->cons, "  CLRVersion: %" PFMT64u ".%" PFMT64u "\n", dotnet_clr_major, dotnet_clr_minor);
		}

		ut64 dotnet_asm_major = sdb_num_get (core->sdb, "bin/cur/info/dotnet.assembly_major", 0);
		ut64 dotnet_asm_minor = sdb_num_get (core->sdb, "bin/cur/info/dotnet.assembly_minor", 0);
		ut64 dotnet_asm_build = sdb_num_get (core->sdb, "bin/cur/info/dotnet.assembly_build", 0);
		ut64 dotnet_asm_revision = sdb_num_get (core->sdb, "bin/cur/info/dotnet.assembly_revision", 0);

		if (dotnet_asm_major > 0 || dotnet_asm_minor > 0 || dotnet_asm_build > 0 || dotnet_asm_revision > 0) {
			char *version_str = r_str_newf ("%" PFMT64u ".%" PFMT64u ".%" PFMT64u ".%" PFMT64u,
				dotnet_asm_major, dotnet_asm_minor, dotnet_asm_build, dotnet_asm_revision);
			if (IS_MODE_JSON (mode)) {
				pj_ks (pj, "AssemblyVersion", version_str);
			} else {
				r_cons_printf (core->cons, "  AssemblyVersion: %s\n", version_str);
			}
			free (version_str);
		}

		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		} else {
			r_cons_newline (core->cons);
		}
	}
	do {
		char *path_version = r_str_newf (format_version, num_version);
		sdb = sdb_ns_path (core->sdb, path_version, 0);
		if (!sdb) {
			free (path_version);
			break;
		}
		if (IS_MODE_JSON (mode)) {
			pj_ko (pj, "VS_FIXEDFILEINFO");
		} else {
			r_cons_printf (core->cons, "# VS_FIXEDFILEINFO\n\n");
		}
		char *path_fixedfileinfo = r_str_newf ("%s/fixed_file_info", path_version);
		sdb = sdb_ns_path (core->sdb, path_fixedfileinfo, 0);
		free (path_fixedfileinfo);
		if (!sdb) {
			if (IS_MODE_JSON (mode)) {
				pj_end (pj);
			}
			free (path_version);
			break;
		}
		ut32 file_version_ms = sdb_num_get (sdb, "FileVersionMS", 0);
		ut32 file_version_ls = sdb_num_get (sdb, "FileVersionLS", 0);
		char *file_version = r_str_newf ("%u.%u.%u.%u", file_version_ms >> 16, file_version_ms & 0xFFFF,
			file_version_ls >> 16, file_version_ls & 0xFFFF);
		ut32 product_version_ms = sdb_num_get (sdb, "ProductVersionMS", 0);
		ut32 product_version_ls = sdb_num_get (sdb, "ProductVersionLS", 0);
		char *product_version = r_str_newf ("%u.%u.%u.%u", product_version_ms >> 16, product_version_ms & 0xFFFF,
			product_version_ls >> 16, product_version_ls & 0xFFFF);
		if (IS_MODE_JSON (mode)) {
			pj_kn (pj, "Signature", sdb_num_get (sdb, "Signature", 0));
			pj_kn (pj, "StrucVersion", sdb_num_get (sdb, "StrucVersion", 0));
			pj_ks (pj, "FileVersion", file_version);
			pj_ks (pj, "ProductVersion", product_version);
			pj_kn (pj, "FileFlagsMask", sdb_num_get (sdb, "FileFlagsMask", 0));
			pj_kn (pj, "FileFlags", sdb_num_get (sdb, "FileFlags", 0));
			pj_kn (pj, "FileOS", sdb_num_get (sdb, "FileOS", 0));
			pj_kn (pj, "FileType", sdb_num_get (sdb, "FileType", 0));
			pj_kn (pj, "FileSubType", sdb_num_get (sdb, "FileSubType", 0));
			pj_end (pj);
		} else {
			r_cons_printf (core->cons, "  Signature: 0x%" PFMT64x "\n", sdb_num_get (sdb, "Signature", 0));
			r_cons_printf (core->cons, "  StrucVersion: 0x%" PFMT64x "\n", sdb_num_get (sdb, "StrucVersion", 0));
			r_cons_printf (core->cons, "  FileVersion: %s\n", file_version);
			r_cons_printf (core->cons, "  ProductVersion: %s\n", product_version);
			r_cons_printf (core->cons, "  FileFlagsMask: 0x%" PFMT64x "\n", sdb_num_get (sdb, "FileFlagsMask", 0));
			r_cons_printf (core->cons, "  FileFlags: 0x%" PFMT64x "\n", sdb_num_get (sdb, "FileFlags", 0));
			r_cons_printf (core->cons, "  FileOS: 0x%" PFMT64x "\n", sdb_num_get (sdb, "FileOS", 0));
			r_cons_printf (core->cons, "  FileType: 0x%" PFMT64x "\n", sdb_num_get (sdb, "FileType", 0));
			r_cons_printf (core->cons, "  FileSubType: 0x%" PFMT64x "\n", sdb_num_get (sdb, "FileSubType", 0));
			r_cons_newline (core->cons);
		}
		free (file_version);
		free (product_version);
#if 0
		r_cons_printf (core->cons, "  FileDate: %d.%d.%d.%d\n",
			sdb_num_get (sdb, "FileDateMS", 0) >> 16,
			sdb_num_get (sdb, "FileDateMS", 0) & 0xFFFF,
			sdb_num_get (sdb, "FileDateLS", 0) >> 16,
			sdb_num_get (sdb, "FileDateLS", 0) & 0xFFFF);
#endif
		if (IS_MODE_JSON (mode)) {
			pj_ko (pj, "StringTable");
		} else {
			r_cons_printf (core->cons, "# StringTable\n\n");
		}
		for (num_stringtable = 0; sdb; num_stringtable++) {
			char *path_stringtable = r_str_newf (format_stringtable, path_version, num_stringtable);
			sdb = sdb_ns_path (core->sdb, path_stringtable, 0);
			for (num_string = 0; sdb; num_string++) {
				char *path_string = r_str_newf (format_string, path_stringtable, num_string);
				sdb = sdb_ns_path (core->sdb, path_string, 0);
				if (sdb) {
					int lenkey = 0;
					int lenval = 0;
					ut8 *key_utf16 = sdb_decode (sdb_const_get (sdb, "key", 0), &lenkey);
					ut8 *val_utf16 = sdb_decode (sdb_const_get (sdb, "value", 0), &lenval);
					ut8 *key_utf8 = calloc (lenkey * 2, 1);
					ut8 *val_utf8 = calloc (lenval * 2, 1);
					if (r_str_utf16_to_utf8 (key_utf8, lenkey * 2, key_utf16, lenkey, false) < 0 || r_str_utf16_to_utf8 (val_utf8, lenval * 2, val_utf16, lenval, false) < 0) {
						R_LOG_WARN ("Cannot decode utf16 to utf8");
					} else if (IS_MODE_JSON (mode)) {
						pj_ks (pj, (char *)key_utf8, (char *)val_utf8);
					} else {
						r_cons_printf (core->cons, "  %s: %s\n", (char *)key_utf8, (char *)val_utf8);
					}
					free (key_utf8);
					free (val_utf8);
					free (key_utf16);
					free (val_utf16);
				}
				free (path_string);
			}
			free (path_stringtable);
		}
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		num_version++;
		free (path_version);
	} while (sdb);
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
}

static void bin_elf_versioninfo(RCore *core, PJ *pj, int mode) {
	const char *format = "bin/cur/info/versioninfo/%s%d";
	int num_versym;
	int num_verneed = 0;
	int num_version = 0;
	Sdb *sdb = NULL;
	const char *oValue = NULL;
	if (IS_MODE_JSON (mode)) {
		pj_o (pj);
		pj_ka (pj, "versym");
	}
	for (num_versym = 0;; num_versym++) {
		r_strf_var (versym_path, 128, format, "versym", num_versym);
		if (! (sdb = sdb_ns_path (core->sdb, versym_path, 0))) {
			break;
		}
		const ut64 addr = sdb_num_get (sdb, "addr", 0);
		const ut64 offset = sdb_num_get (sdb, "offset", 0);
		const ut64 link = sdb_num_get (sdb, "link", 0);
		const ut64 num_entries = sdb_num_get (sdb, "num_entries", 0);
		const char *const section_name = sdb_const_get (sdb, "section_name", 0);
		const char *const link_section_name = sdb_const_get (sdb, "link_section_name", 0);

		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "section_name", section_name);
			pj_kn (pj, "address", addr);
			pj_kn (pj, "offset", offset);
			pj_kn (pj, "link", link);
			pj_ks (pj, "link_section_name", link_section_name);
			pj_ka (pj, "entries");
		} else {
			r_cons_printf (core->cons, "Version symbols section '%s' contains %" PFMT64u " entries:\n", section_name, num_entries);
			r_cons_printf (core->cons, " Addr: 0x%08" PFMT64x "  Offset: 0x%08" PFMT64x "  Link: %x (%s)\n",
				(ut64)addr, (ut64)offset, (ut32)link, link_section_name);
		}
		int i;
		for (i = 0; i < num_entries; i++) {
			const char *const value = sdb_const_getf (sdb, NULL, "entry%d", i);
			if (value) {
				if (oValue && !strcmp (value, oValue)) {
					continue;
				}
				if (IS_MODE_JSON (mode)) {
					pj_o (pj);
					pj_kn (pj, "idx", (ut64)i);
					pj_ks (pj, "value", value);
					pj_end (pj);
				} else {
					r_cons_printf (core->cons, "  0x%08" PFMT64x ": ", (ut64)i);
					r_cons_printf (core->cons, "%s\n", value);
				}
				oValue = value;
			}
		}
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
			pj_end (pj);
		} else {
			r_cons_printf (core->cons, "\n\n");
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
		pj_ka (pj, "verneed");
	}

	do {
		char *verneed_path = r_str_newf (format, "verneed", num_verneed++);
		if (! (sdb = sdb_ns_path (core->sdb, verneed_path, 0))) {
			free (verneed_path);
			break;
		}
		const char *const section_name = sdb_const_get (sdb, "section_name", 0);
		const ut64 address = sdb_num_get (sdb, "addr", 0);
		const ut64 offset = sdb_num_get (sdb, "offset", 0);
		const ut64 link = sdb_num_get (sdb, "link", 0);
		const char *const link_section_name = sdb_const_get (sdb, "link_section_name", 0);
		if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "section_name", section_name);
			pj_kn (pj, "address", address);
			pj_kn (pj, "offset", offset);
			pj_kn (pj, "link", link);
			pj_ks (pj, "link_section_name", link_section_name);
			pj_ka (pj, "entries");
		} else {
			r_cons_printf (core->cons, "Version need section '%s' contains %d entries:\n",
				section_name, (int)sdb_num_get (sdb, "num_entries", 0));
			r_cons_printf (core->cons, " Addr: 0x%08" PFMT64x, address);
			r_cons_printf (core->cons, "  Offset: 0x%08" PFMT64x "  Link to section: %" PFMT64d " (%s)\n",
				offset, link, link_section_name);
		}
		for (num_version = 0;; num_version++) {
			const char *filename = NULL;
			int num_vernaux = 0;

			r_strf_var (path_version, 64, "%s/version%d", verneed_path, num_version);
			if (! (sdb = sdb_ns_path (core->sdb, path_version, 0))) {
				break;
			}
			if (IS_MODE_JSON (mode)) {
				pj_o (pj);
				pj_kn (pj, "idx", sdb_num_get (sdb, "idx", 0));
				pj_ki (pj, "vn_version", (int)sdb_num_get (sdb, "vn_version", 0));
			} else {
				r_cons_printf (core->cons, "  0x%08" PFMT64x ": Version: %d",
					sdb_num_get (sdb, "idx", 0), (int)sdb_num_get (sdb, "vn_version", 0));
			}

			if ((filename = sdb_const_get (sdb, "file_name", 0))) {
				if (IS_MODE_JSON (mode)) {
					pj_ks (pj, "file_name", filename);
				} else {
					r_cons_printf (core->cons, "  File: %s", filename);
				}
			}
			const int cnt = (int)sdb_num_get (sdb, "cnt", 0);
			if (IS_MODE_JSON (mode)) {
				pj_ki (pj, "cnt", cnt);
			} else {
				r_cons_printf (core->cons, "  Cnt: %d\n", cnt);
			}
			if (IS_MODE_JSON (mode)) {
				pj_ka (pj, "vernaux");
			}
			do {
				char *path_vernaux = r_str_newf ("%s/vernaux%d", path_version, num_vernaux++);
				sdb = sdb_ns_path (core->sdb, path_vernaux, 0);
				free (path_vernaux);
				if (!sdb) {
					break;
				}
				const ut64 idx = sdb_num_get (sdb, "idx", 0);
				const char *const name = sdb_const_get (sdb, "name", 0);
				const char *const flags = sdb_const_get (sdb, "flags", 0);
				const int version = (int)sdb_num_get (sdb, "version", 0);
				if (IS_MODE_JSON (mode)) {
					pj_o (pj);
					pj_kn (pj, "idx", idx);
					pj_ks (pj, "name", name);
					pj_ks (pj, "flags", flags);
					pj_ki (pj, "version", version);
					pj_end (pj);
				} else {
					r_cons_printf (core->cons, "  0x%08" PFMT64x ":   Name: %s", idx, name);
					r_cons_printf (core->cons, "  Flags: %s Version: %d\n", flags, version);
				}
			} while (sdb);
			if (IS_MODE_JSON (mode)) {
				pj_end (pj);
				pj_end (pj);
			}
		}
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
			pj_end (pj);
		}
		free (verneed_path);
	} while (sdb);
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
		pj_end (pj);
	}
}

static void bin_mach0_versioninfo(RCore *core) {
	/* TODO */
}

static bool bin_resources(RCore *core, PJ *pj, int mode, int va) {
	RBinFile *bf = r_bin_cur (core->bin);
	RVecRBinResource *resources = bf? r_bin_file_get_resources (bf): NULL;
	bool loaded = resources != NULL;
	const bool table_mode = IS_MODE_NORMAL (mode) && core->table_query;
	RTable *table = table_mode? r_core_table_new (core, "resources"): NULL;
	if (table) {
		r_table_set_columnsf (table, "dXXnss", "nth", "paddr", "vaddr", "size", "type", "name");
	}
	RVecRBinResource empty = {0};
	if (!resources) {
		resources = &empty;
	}
	bool has_resources = !RVecRBinResource_empty (resources);
	if (IS_MODE_SET (mode) && has_resources) {
		r_flag_space_set (core->flags, R_FLAGS_FS_RESOURCES);
	} else if (IS_MODE_RAD (mode) && has_resources) {
		r_cons_printf (core->cons, "fs resources\n");
	} else if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	}
	RBinResource *resource;
	R_VEC_FOREACH (resources, resource) {
		ut64 addr = va? resource->vaddr: resource->paddr;
		const char *name = R_STR_ISNOTEMPTY (resource->name)? resource->name: "-";
		const char *type = R_STR_ISNOTEMPTY (resource->type)? resource->type: "-";
		const char *encoding = R_STR_ISNOTEMPTY (resource->encoding)? resource->encoding: NULL;
		if (IS_MODE_SET (mode)) {
			r_strf_var (flagname, 32, "resource.%u", resource->index);
			r_flag_set (core->flags, flagname, addr, resource->size);
		} else if (IS_MODE_RAD (mode)) {
			r_cons_printf (core->cons, "f resource.%u %" PFMT64u " 0x%08" PFMT64x "\n",
				resource->index, resource->size, addr);
		} else if (IS_MODE_SIMPLEST (mode)) {
			r_cons_println (core->cons, name);
		} else if (IS_MODE_SIMPLE (mode)) {
			r_cons_printf (core->cons, "0x%08" PFMT64x " %" PFMT64u " %s %s\n",
				addr, resource->size, type, name);
		} else if (IS_MODE_JSON (mode)) {
			pj_o (pj);
			pj_ks (pj, "name", r_str_get (resource->name));
			pj_ki (pj, "index", resource->index);
			if (R_STR_ISNOTEMPTY (resource->type)) {
				pj_ks (pj, "type", resource->type);
			} else {
				pj_knull (pj, "type");
			}
			if (encoding) {
				pj_ks (pj, "encoding", encoding);
			}
			pj_kn (pj, "vaddr", resource->vaddr);
			pj_kn (pj, "paddr", resource->paddr);
			pj_kn (pj, "size", resource->size);
			if (resource->id == UT64_MAX) {
				pj_knull (pj, "id");
			} else {
				pj_kn (pj, "id", resource->id);
			}
			if (resource->type_id == UT32_MAX) {
				pj_knull (pj, "type_id");
			} else {
				pj_kn (pj, "type_id", resource->type_id);
			}
			if (resource->language && *resource->language != '?') {
				pj_ks (pj, "lang", resource->language);
			} else {
				pj_knull (pj, "lang");
			}
			pj_kn (pj, "language_id", resource->language_id);
			pj_kn (pj, "codepage", resource->codepage);
			pj_kb (pj, "named", resource->named);
			if (R_STR_ISNOTEMPTY (resource->timestamp)) {
				pj_ks (pj, "timestamp", resource->timestamp);
			} else {
				pj_knull (pj, "timestamp");
			}
			if (R_STR_ISNOTEMPTY (resource->origin)) {
				pj_ks (pj, "origin", resource->origin);
			}
			pj_end (pj);
		} else if (table) {
			r_table_add_rowf (table, "dXXnss", resource->index, resource->paddr,
				resource->vaddr, resource->size, type, name);
		} else {
			char humansz[8];
			r_num_units (humansz, sizeof (humansz), resource->size);
			r_cons_printf (core->cons, "Resource %u\n", resource->index);
			r_cons_printf (core->cons, "  name: %s\n", name);
			if (resource->id == UT64_MAX) {
				r_cons_println (core->cons, "  id: -");
			} else {
				r_cons_printf (core->cons, "  id: %" PFMT64u "\n", resource->id);
			}
			r_cons_printf (core->cons, "  named: %s\n", r_str_bool (resource->named));
			r_cons_printf (core->cons, "  timestamp: %s\n",
				R_STR_ISNOTEMPTY (resource->timestamp)? resource->timestamp: "-");
			if (R_STR_ISNOTEMPTY (resource->origin)) {
				r_cons_printf (core->cons, "  origin: %s\n", resource->origin);
			}
			r_cons_printf (core->cons, "  vaddr: 0x%08" PFMT64x "\n", resource->vaddr);
			r_cons_printf (core->cons, "  paddr: 0x%08" PFMT64x "\n", resource->paddr);
			r_cons_printf (core->cons, "  size: %s\n", humansz);
			r_cons_printf (core->cons, "  type: %s\n", type);
			if (encoding) {
				r_cons_printf (core->cons, "  encoding: %s\n", encoding);
			}
			if (resource->type_id == UT32_MAX) {
				r_cons_println (core->cons, "  type_id: -");
			} else {
				r_cons_printf (core->cons, "  type_id: %" PFMT32u "\n", resource->type_id);
			}
			r_cons_printf (core->cons, "  language: %s\n",
				R_STR_ISNOTEMPTY (resource->language)? resource->language: "-");
			r_cons_printf (core->cons, "  language_id: %" PFMT32u "\n", resource->language_id);
			r_cons_printf (core->cons, "  codepage: %" PFMT32u "\n", resource->codepage);
		}
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	} else if (IS_MODE_RAD (mode) && has_resources) {
		r_cons_println (core->cons, "fs *");
	} else if (table) {
		if (r_table_query (table, core->table_query)) {
			char *s = r_table_tostring (table);
			r_cons_print (core->cons, s);
			free (s);
		}
	}
	r_table_free (table);
	return loaded;
}

static void bin_mdmp_versioninfo(RCore *core, PJ *pj, int mode) {
	RBinFile *bf = r_bin_cur (core->bin);
	if (!bf || !bf->sdb) {
		return;
	}
	const char *os_version = sdb_const_get (bf->sdb, "mdmp.os_version", 0);
	if (!os_version) {
		return;
	}
	if (IS_MODE_JSON (mode)) {
		pj_o (pj);
		pj_ks (pj, "os_version", os_version);
		ut64 major = sdb_num_get (bf->sdb, "mdmp.os_major", 0);
		ut64 minor = sdb_num_get (bf->sdb, "mdmp.os_minor", 0);
		ut64 build = sdb_num_get (bf->sdb, "mdmp.os_build", 0);
		ut64 revision = sdb_num_get (bf->sdb, "mdmp.os_revision", 0);
		pj_kn (pj, "major", major);
		pj_kn (pj, "minor", minor);
		pj_kn (pj, "build", build);
		if (revision > 0) {
			pj_kn (pj, "revision", revision);
		}
		const char *product_type = sdb_const_get (bf->sdb, "mdmp.os_product_type", 0);
		if (product_type) {
			pj_ks (pj, "product_type", product_type);
		}
		pj_end (pj);
	} else {
		r_cons_printf (core->cons, "  %s\n", os_version);
		ut64 major = sdb_num_get (bf->sdb, "mdmp.os_major", 0);
		ut64 minor = sdb_num_get (bf->sdb, "mdmp.os_minor", 0);
		ut64 build = sdb_num_get (bf->sdb, "mdmp.os_build", 0);
		ut64 revision = sdb_num_get (bf->sdb, "mdmp.os_revision", 0);
		r_cons_printf (core->cons, "  Major: %" PFMT64u "\n", major);
		r_cons_printf (core->cons, "  Minor: %" PFMT64u "\n", minor);
		r_cons_printf (core->cons, "  Build: %" PFMT64u "\n", build);
		if (revision > 0) {
			r_cons_printf (core->cons, "  Revision: %" PFMT64u "\n", revision);
		}
		const char *product_type = sdb_const_get (bf->sdb, "mdmp.os_product_type", 0);
		if (product_type) {
			r_cons_printf (core->cons, "  Product Type: %s\n", product_type);
		}
	}
}

static bool bin_versioninfo(RCore *core, PJ *pj, int mode) {
	if (IS_MODE_RAD (mode)) {
		// no r2 commands can import this information
		return true;
	}
	if (IS_MODE_JSON (mode)) {
		pj_a (pj);
	}
	const RBinInfo *info = r_bin_get_info (core->bin);
	if (!info || !info->rclass) {
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		return false;
	}
	const char *rclass = info->rclass;
	if (r_str_startswith (rclass, "pe")) {
		bin_pe_versioninfo (core, pj, mode);
	} else if (r_str_startswith (rclass, "elf")) {
		bin_elf_versioninfo (core, pj, mode);
	} else if (r_str_startswith (rclass, "mach0")) {
		bin_mach0_versioninfo (core); // TODO
	} else if (!strcmp (rclass, "mdmp")) {
		bin_mdmp_versioninfo (core, pj, mode);
	} else {
		if (IS_MODE_JSON (mode)) {
			pj_end (pj);
		}
		return false;
	}
	if (IS_MODE_JSON (mode)) {
		pj_end (pj);
	}
	return true;
}

// Keep the entitlement payload separate from the primary CodeDirectory.
static bool bin_mach0_signing(RBinFile *bf, PJ *pj) {
	Sdb *db = bf? sdb_ns (bf->sdb, "info", false): NULL;
	const char *kind = db? sdb_const_get (db, "mach0.signing", 0): NULL;
	if (!kind) {
		return false;
	}
	pj_ks (pj, "signing", kind);
	const char *uuid = sdb_const_get (db, "uuid.0", 0);
	if (uuid) {
		pj_ks (pj, "uuid", uuid);
	}
	ut64 size = sdb_num_get (db, "mach0.cd.size", 0);
	if (!size) {
		return true;
	}
	ut64 offset = sdb_num_get (db, "mach0.cd.offset", 0);
	int type = sdb_num_get (db, "mach0.cd.hash_type", 0);
	const char *algo = type == 1? "sha1": (type == 2 || type == 3)? "sha256": type == 4? "sha384": NULL;
	pj_ko (pj, "code_directory");
	pj_kn (pj, "offset", offset);
	pj_kn (pj, "size", size);
	pj_ki (pj, "hash_type", type);
	pj_kn (pj, "flags", sdb_num_get (db, "mach0.cd.flags", 0));
	pj_kb (pj, "hardened_runtime", sdb_bool_get (db, "mach0.cd.runtime", 0));
	const char *id = sdb_const_get (db, "mach0.cd.identifier", 0);
	if (id) {
		pj_ks (pj, "identifier", id);
	}
	const char *team = sdb_const_get (db, "mach0.cd.team", 0);
	if (team) {
		pj_ks (pj, "team_identifier", team);
	}
	if (algo && size <= INT_MAX && bf->buf && offset <= r_buf_size (bf->buf) && size <= r_buf_size (bf->buf) - offset) {
		ut8 *data = malloc (size);
		if (data && r_buf_read_at (bf->buf, offset, data, size) == size) {
			RHash *hash = r_hash_new (true, r_hash_name_to_bits (algo));
			char *digest = hash? r_hash_tostring (hash, algo, data, size): NULL;
			if (digest && strlen (digest) >= 40) {
				pj_ks (pj, "hash_algorithm", algo);
				pj_ks (pj, "full_hash", digest);
				digest[40] = 0;
				pj_ks (pj, "cdhash", digest);
			}
			free (digest);
			r_hash_free (hash);
		}
		free (data);
	}
	pj_end (pj);
	return true;
}

static bool bin_signature(RCore *core, PJ *pj, int mode) {
	bool have_signature = false;
	RBinFile *cur = r_bin_cur (core->bin);
	RBinPlugin *plg = r_bin_file_cur_plugin (cur);
	if (IS_MODE_JSON (mode)) {
		pj_o (pj);
	}
	if (plg && plg->signature) {
		char *signature = plg->signature (cur, IS_MODE_JSON (mode));
		if (signature) {
			have_signature = true;
			if (IS_MODE_JSON (mode)) {
				pj_k (pj, "signature");
				pj_j (pj, signature);
			} else {
				r_cons_println (core->cons, signature);
			}
			free (signature);
		}
	}
	if (IS_MODE_JSON (mode)) {
		have_signature |= bin_mach0_signing (cur, pj);
		pj_end (pj);
	}
	return have_signature;
}

static bool bin_types(RCore *core, PJ *pj, int mode) {
	char *types = r_bin_get_types (core->bin);
	if (types) {
		if (IS_MODE_JSON (mode)) {
			pj_k (pj, "types");
			pj_j (pj, types);
		} else {
			r_cons_println (core->cons, types);
		}
		free (types);
		return true;
	}
	return false;
}

R_API bool r_core_bin_info(RCore *core, ut64 action, PJ *pj, int mode, int va, RCoreBinFilter *filter, const char *chksum) {
	R_RETURN_VAL_IF_FAIL (core, false);
	const char *name = (filter && filter->name)? filter->name: NULL;
	bool ret = true;
	ut64 at = UT64_MAX, loadaddr = r_bin_get_laddr (core->bin);
	if (filter && filter->addr) {
		at = filter->addr;
	}
	// use our internal values for va
	va = va? VA_TRUE: VA_FALSE;
	if (IS_MODE_SET (mode) && core->flags) {
		ut64 expected = 0;
		if (action & R_CORE_BIN_ACC_STRINGS) {
			RVecRBinString *strings = r_bin_get_strings (core->bin);
			expected += strings? RVecRBinString_length (strings): 0;
		}
		if (action & (R_CORE_BIN_ACC_SYMBOLS | R_CORE_BIN_ACC_EXPORTS)) {
			RVecRBinSymbol *symbols = r_bin_get_symbols_vec (core->bin);
			expected += symbols? RVecRBinSymbol_length (symbols): 0;
		}
		if (action & R_CORE_BIN_ACC_IMPORTS) {
			RVecRBinImport *imports = r_bin_get_imports_vec (core->bin);
			expected += imports? RVecRBinImport_length (imports): 0;
		}
		if (action & R_CORE_BIN_ACC_CLASSES) {
			RListIter *citer;
			RBinClass *c;
			RList *cs = r_bin_get_classes (core->bin);
			if (cs) {
				r_list_foreach (cs, citer, c) {
					expected += 1 + RVecRBinSymbol_length (&c->methods)
						+ RVecRBinField_length (&c->fields);
				}
			}
		}
		if ((action & R_CORE_BIN_ACC_TRYCATCH) && at == UT64_MAX) {
			RBinFile *bf = r_bin_cur (core->bin);
			const RVecRBinTrycatch *regions = bf? r_bin_file_get_trycatch (bf): NULL;
			if (regions) {
				expected += 3ULL * RVecRBinTrycatch_length (regions);
			}
		}
		if (expected > 0) {
			r_flag_reserve (core->flags, expected);
		}
	}
	if ((action & R_CORE_BIN_ACC_RAW_STRINGS)) {
		ret &= bin_raw_strings (core, pj, mode, va, 0, 0, 0);
	} else if ((action & R_CORE_BIN_ACC_STRINGS)) {
		ret &= bin_strings (core, pj, mode, va, 0, 0, 0);
	}
	if ((action & R_CORE_BIN_ACC_INFO)) {
		ret &= bin_info (core, pj, mode, loadaddr);
	}
	if ((action & R_CORE_BIN_ACC_MAIN)) {
		ret &= bin_main (core, pj, mode, va);
	}
	if ((action & R_CORE_BIN_ACC_ADDRLINE)) {
		ret &= bin_addrline (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_PDB)) {
		ret &= r_core_pdb_info (core, core->bin->file, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_SOURCE)) {
		ret &= bin_source (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_ENTRIES)) {
		ret &= bin_entry (core, pj, mode, loadaddr, va, false);
	}
	if ((action & R_CORE_BIN_ACC_INITFINI)) {
		ret &= bin_entry (core, pj, mode, loadaddr, va, true);
	}
	if ((action & R_CORE_BIN_ACC_SECTIONS)) {
		ret &= bin_sections (core, pj, mode, loadaddr, va, at, name, chksum, false);
	}
	if ((action & R_CORE_BIN_ACC_SEGMENTS)) {
		ret &= bin_sections (core, pj, mode, loadaddr, va, at, name, chksum, true);
	}
	if ((action & R_CORE_BIN_ACC_SECTIONS_MAPPING)) {
		ret &= bin_map_sections_to_segments (core, pj, mode);
	}
	if (r_config_get_b (core->config, "bin.relocs")) {
		if ((action & R_CORE_BIN_ACC_RELOCS)) {
			ret &= bin_relocs (core, pj, mode, va);
		}
	}
	if ((action & R_CORE_BIN_ACC_LIBS)) {
		ret &= bin_libs (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_IMPORTS)) { // 5s
		ret &= bin_imports (core, pj, mode, va, name);
	}
	if ((action & R_CORE_BIN_ACC_EXPORTS)) {
		ret &= bin_symbols (core, pj, mode, loadaddr, va, at, name, true, chksum);
	}
	if ((action & R_CORE_BIN_ACC_SYMBOLS)) { // 6s
		ret &= bin_symbols (core, pj, mode, loadaddr, va, at, name, false, chksum);
	}
	if ((action & R_CORE_BIN_ACC_CLASSES)) { // 6s
		ret &= bin_classes (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_TRYCATCH)) {
		ret &= bin_trycatch (core, pj, mode, at);
	}
	if ((action & R_CORE_BIN_ACC_SIZE)) {
		ret &= bin_size (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_MEM)) {
		ret &= bin_mem (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_VERSIONINFO)) {
		ret &= bin_versioninfo (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_RESOURCES)) {
		ret &= bin_resources (core, pj, mode, va);
	}
	if ((action & R_CORE_BIN_ACC_SIGNATURE)) {
		ret &= bin_signature (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_TYPES)) {
		ret &= bin_types (core, pj, mode);
	}
	if ((action & R_CORE_BIN_ACC_FIELDS)) {
		if (IS_MODE_SIMPLE (mode)) {
			// ret &= bin_fields (core, NULL, mode, va);
			ret &= bin_fields (core, NULL, mode, va);
			// ret &= bin_header (core, mode);
		} else if (IS_MODE_NORMAL (mode)) {
			// ret &= bin_header (core, mode);
			ret &= bin_fields (core, NULL, mode, va);
		} else {
			if ((action & R_CORE_BIN_ACC_HEADER) || action & R_CORE_BIN_ACC_FIELDS) {
				ret &= bin_fields (core, pj, mode, va);
			}
		}
	}
	// Arena is persistent and will be freed when RBin is freed
	return ret;
}

R_API bool r_core_bin_set_arch_bits(RCore *core, const char *name, const char *_arch, RSysBits bits) {
	int fd = r_io_fd_get_current (core->io);
	RIODesc *desc = r_io_desc_get (core->io, fd);
	if (!name) {
		if (!desc || !desc->name) {
			return false;
		}
		name = desc->name;
	}
	char *arch = _arch? strdup (_arch): NULL;
	if (arch) {
		char *dot = strchr (arch, '.');
		if (dot) {
			*dot = 0;
		}
	}
	/* Check if the arch name is a valid name */
	if (! (arch && r_arch_find (core->anal->arch, arch))) {
		free (arch);
		return false;
	}
	if (!strcmp (arch, "null")) {
		free (arch);
		arch = strdup (R_SYS_ARCH);
	}
	RBinFile *previous = r_bin_cur (core->bin);
	if (!r_bin_use_arch (core->bin, arch, bits, name)) {
		free (arch);
		return false;
	}
	RBinFile *binfile = r_bin_cur (core->bin);
	R_FREE (arch);
	// how bin.xtr plugins can inform
	// if the binbuffer is bigger than the io allocated space, that means that rbin have
	// an uncompressed buffer for us. that's hacky and need a proper way to report that
	// io subsystem manipulation from the rbin side
	RBinFile *curfile = r_bin_cur (core->bin);
	if (curfile && curfile->buf && r_buf_size (curfile->buf) > r_io_size (core->io)) {
		if (binfile && binfile->curxtr && binfile->curxtr->loadbuf) {
			RIODesc *d = r_io_open_buffer (core->io, curfile->buf, R_PERM_RWX, 0);
			if (d) {
				r_io_desc_close (desc);
				curfile = r_bin_cur (core->bin);
			}
		}
	}
	// set env if the binfile changed, we are dealing with xtr, or xtr_data
	// is present (e.g. native fat Mach-O without xtr plugin)
	if (previous != binfile || binfile->curxtr || !r_list_empty (binfile->xtr_data)) {
		r_core_bin_set_cur (core, binfile);
		return r_core_bin_set_env (core, binfile);
	}
	return true;
}

R_API bool r_core_bin_update_arch_bits(RCore *core) {
	int bits = 0;
	if (!core) {
		return 0;
	}
	const char *arch = NULL;
	if (core->anal->arch && core->anal->arch->session) {
		RArchConfig *cfg = core->anal->arch->session->config;
		if (cfg) {
			bits = cfg->bits;
			arch = cfg->arch;
		}
	}
	RBinFile *binfile = r_bin_cur (core->bin);
	const char *name = binfile? binfile->file: NULL;
	if (core->anal && binfile && binfile->curxtr) {
		r_anal_hint_clear (core->anal, R_ANAL_ADDR_HINT_TYPE_ALL);
	}
	return r_core_bin_set_arch_bits (core, name, arch, bits);
}

R_API bool r_core_bin_raise(RCore *core, ut32 bfid) {
	if (!r_bin_select_bfid (core->bin, bfid)) {
		return false;
	}
	RBinFile *bf = r_bin_cur (core->bin);
	if (bf) {
		r_io_use_fd (core->io, bf->fd);
	}
	// it should be 0 to use r_io_use_fd in r_core_block_read
	core->switch_file_view = 0;
	return bf && r_core_bin_set_env (core, bf) && r_core_block_read (core);
}

R_API bool r_core_bin_delete(RCore *core, ut32 bf_id) {
	if (bf_id == UT32_MAX) {
		return false;
	}
	r_bin_file_delete (core->bin, bf_id);
	RBinFile *bf = r_bin_file_at (core->bin, core->addr);
	if (bf) {
		r_io_use_fd (core->io, bf->fd);
		r_core_bin_set_env (core, bf);
	}
	core->switch_file_view = 0;
	r_core_block_read (core);
	return true;
}

static const char *bin_file_arch_bits(RCore *core, RBinInfo *info, int *bits) {
	const char *arch = info? info->arch: NULL;
	if (info && info->bits) {
		*bits = info->bits;
	} else if (R_STR_ISEMPTY (arch)) {
		RBinInfo *cur_info = r_bin_get_info (core->bin);
		if (cur_info && cur_info != info && R_STR_ISNOTEMPTY (cur_info->arch)) {
			arch = cur_info->arch;
			*bits = cur_info->bits? cur_info->bits: r_config_get_i (core->config, "asm.bits");
		} else {
			*bits = r_config_get_i (core->config, "asm.bits");
		}
	} else {
		*bits = r_config_get_i (core->config, "asm.bits");
	}
	if (R_STR_ISNOTEMPTY (arch)) {
		return arch;
	}
	arch = r_config_get (core->config, "asm.arch");
	return R_STR_ISNOTEMPTY (arch)? arch: "unknown";
}

static bool r_core_bin_file_print(RCore *core, RBinFile *bf, PJ *pj, int mode) {
	R_RETURN_VAL_IF_FAIL (core && bf, false);
	if (!bf->bo) {
		return false;
	}
	const char *name = bf? bf->file: NULL;
	(void)r_bin_get_info (core->bin); // XXX is this necssary for proper iniitialization
	ut32 bin_sz = bf? bf->size: 0;
	// TODO: handle mode to print in json and r2 commands

	switch (mode) {
	case '*':
		{
			char *arg = r_str_r2arg (r_str_get (name));
			r_cons_printf (core->cons, "oba 0x%08" PFMT64x " %s # %d\n", bf->bo->boffset, arg, bf->id);
			free (arg);
			break;
		}
	case 'q':
		r_cons_printf (core->cons, "%d\n", bf->id);
		break;
	case 'j':
		{
			pj_o (pj);
			pj_ks (pj, "name", r_str_get (name));
			pj_ki (pj, "iofd", bf->fd);
			pj_ki (pj, "bfid", bf->id);
			pj_ki (pj, "size", bin_sz);
			pj_kN (pj, "addr", bf->bo->baddr);
			pj_ko (pj, "obj");
			RBinObject *obj = bf->bo;
			RBinInfo *info = obj->info;
			int bits = 0;
			const char *arch = bin_file_arch_bits (core, info, &bits);
			pj_ks (pj, "arch", arch);
			pj_ki (pj, "bits", bits);
			pj_kN (pj, "binoffset", obj->boffset);
			pj_kN (pj, "objsize", obj->obj_size);
			pj_end (pj);
			pj_end (pj);
			break;
		}
	default:
		{
			RBinInfo *info = bf->bo->info;
			int bits = 0;
			const char *arch = bin_file_arch_bits (core, info, &bits);
			const char *curstr = (core->allbins || bf == r_bin_cur (core->bin))? "*": "-";
			r_cons_printf (core->cons, "%s %d %d %s-%d ba:0x%08" PFMT64x " sz:%" PFMT64d "%s%s\n",
				curstr, bf->id, bf->fd, arch, bits, bf->bo->baddr, bf->bo->size,
				R_STR_ISNOTEMPTY (name)? " ": "", R_STR_ISNOTEMPTY (name)? name: "");
		}
		break;
	}
	return true;
}

R_API bool r_core_bin_list(RCore *core, int mode) {
	R_RETURN_VAL_IF_FAIL (core && core->bin, false);
	// list all binfiles and there objects and there archs
	RListIter *iter;
	RBinFile *binfile = NULL;
	RBin *bin = core->bin;
	const RList *binfiles = bin->binfiles;
	if (!binfiles) {
		return false;
	}
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	r_list_foreach (binfiles, iter, binfile) {
		r_core_bin_file_print (core, binfile, pj, mode);
	}
	if (mode == 'j') {
		pj_end (pj);
		r_cons_print (core->cons, pj_string (pj));
		pj_free (pj);
	}
	return true;
}

R_API char *r_core_bin_attr_tostring(RCore *core, ut64 flags, int mode) {
	RStrBuf *buf = r_strbuf_new (""); // rename to 'sb'
	if (IS_MODE_SET (mode) || IS_MODE_RAD (mode)) {
		if (flags) {
			char *flag_string = r_bin_attr_tostring (flags, true);
			if (flag_string) {
				r_strbuf_append (buf, flag_string);
			}
			free (flag_string);
		}
	} else if (IS_MODE_JSON (mode)) {
		if (flags) {
			PJ *pj = r_core_pj_new (core);
			pj_a (pj);
			char *flag_string = r_bin_attr_tostring (flags, false);
			if (flag_string) {
				pj_s (pj, flag_string);
			} else {
				// r_strf_var (numstr, 32, "0x%08"PFMT64x, flag);
				pj_n (pj, flags);
			}
			pj_end (pj);
			r_strbuf_append (buf, pj_string (pj));
			pj_free (pj);
			free (flag_string);
		} else {
			r_strbuf_append (buf, "[]");
		}
	} else {
		int len = 4;
		if (flags) {
			// const char *flag_string = r_bin_get_meth_flag_string (flag, true);
			char *flag_string = r_bin_attr_tostring (flags, true);
			if (flag_string) {
				r_strbuf_append (buf, flag_string);
				len -= strlen (flag_string);
				if (len < 1) {
					len = 1;
				}
				free (flag_string);
			}
		}
		for (; len > 0; len--) {
			r_strbuf_append (buf, " ");
		}
	}
	return r_strbuf_drain (buf);
}

R_API bool r_core_bin_rebase(RCore *core, ut64 baddr) {
	R_RETURN_VAL_IF_FAIL (core && core->bin, false);
	if (core->bin->cur && baddr != UT64_MAX) {
		RBinFile *bf = core->bin->cur;
		bf->bo->baddr = baddr;
		bf->bo->loadaddr = baddr;
		r_bin_object_set_items (bf, bf->bo);
		return true;
	}
	return false;
}
