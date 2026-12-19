/* radare - LGPL - Copyright 2014-2025 - Fedor Sakharov */

#include <r_bin.h>
#include <sdb/ht_uu.h>

#include "../i/private.h"
#include "coff/coff.h"

static Sdb* get_sdb(RBinFile *bf) {
	struct r_bin_coff_obj *bin = (struct r_bin_coff_obj *) R_UNWRAP3 (bf, bo, bin_obj);
	return bin? bin->kv: NULL;
}

static bool r_coff_is_stripped(struct r_bin_coff_obj *obj) {
	ut16 flags = obj->type == COFF_TYPE_BIGOBJ? obj->bigobj_hdr.f_flags: obj->hdr.f_flags;
	return !!(flags & (COFF_FLAGS_TI_F_RELFLG | COFF_FLAGS_TI_F_LNNO | COFF_FLAGS_TI_F_LSYMS));
}

static bool load(RBinFile *bf, RBuffer *buf, ut64 loadaddr) {
	bf->bo->bin_obj = r_bin_coff_new_buf (buf, bf->rbin->options.verbose);
	return bf->bo->bin_obj != NULL;
}

static void destroy(RBinFile *bf) {
	r_bin_coff_free ((struct r_bin_coff_obj *)bf->bo->bin_obj);
}

static RBinAddr *binsym(RBinFile *bf, int sym) {
	return NULL;
}

#define DTYPE_IS_FUNCTION(type)	(COFF_SYM_GET_DTYPE (type) == COFF_SYM_DTYPE_FUNCTION)

typedef struct coff_sym_table_t {
	void *symbols;
	ut32 count;
	size_t size;
	size_t numaux_offset;
} CoffSymTable;

static CoffSymTable coff_sym_table(struct r_bin_coff_obj *bin) {
	CoffSymTable table = {0};
	if (bin->type == COFF_TYPE_BIGOBJ) {
		table.symbols = bin->bigobj_symbols;
		table.count = bin->bigobj_hdr.f_nsyms;
		table.size = sizeof (struct coff_bigobj_symbol);
		table.numaux_offset = offsetof (struct coff_bigobj_symbol, n_numaux);
	} else {
		table.symbols = bin->symbols;
		table.count = bin->hdr.f_nsyms;
		table.size = sizeof (struct coff_symbol);
		table.numaux_offset = offsetof (struct coff_symbol, n_numaux);
	}
	return table;
}

static ut8 coff_sym_numaux(const CoffSymTable *table, ut32 idx) {
	return *((ut8 *)table->symbols + (size_t)idx * table->size + table->numaux_offset);
}

static bool coff_keep_name(RBinFile *bf, RBinName *name) {
	return bf->rbin->options.load_unnamed || !r_bin_name_is_unnamed (r_bin_name_tostring (name));
}

static bool coff_import_to_vec(RBinFile *bf, RVecRBinImport *ret, RBinImport *imp, int *ord) {
	if (!coff_keep_name (bf, imp->name)) {
		return false;
	}
	RBinImport *slot = RVecRBinImport_emplace_back (ret);
	*slot = *imp;
	slot->ordinal = (*ord)++;
	memset (imp, 0, sizeof (*imp));
	return true;
}

static RBinSymbol *coff_symbol_at(RBinObject *bo, struct r_bin_coff_obj *bin, ut32 raw_idx) {
	if (!bo || !bin->sym_idx || raw_idx >= bin->sym_idx_count) {
		return NULL;
	}
	ut32 idx = bin->sym_idx[raw_idx];
	return idx? RVecRBinSymbol_at (&bo->symbols_vec, idx - 1): NULL;
}

static bool _fill_bin_symbol(RBin *rbin, struct r_bin_coff_obj *bin, ut32 idx, RBinSymbol **sym) {
	RBinSymbol *ptr = *sym;
	// struct coff_symbol *s = NULL;
	void *s = NULL;
	struct coff_scn_hdr *sc_hdr = NULL;
	ut32 f_nscns = 0;
	ut32 n_scnum = 0;
	ut32 n_value = 0;
	ut16 n_type = 0;
	ut8 n_sclass = 0;
	char *n_name;

	CoffSymTable table = coff_sym_table (bin);
	if (!table.symbols || idx >= table.count) {
		return false;
	}

	if (bin->type == COFF_TYPE_BIGOBJ) {
		f_nscns = bin->bigobj_hdr.f_nscns;
		n_scnum = bin->bigobj_symbols[idx].n_scnum;
		n_value = bin->bigobj_symbols[idx].n_value;
		n_type = bin->bigobj_symbols[idx].n_type;
		n_sclass = bin->bigobj_symbols[idx].n_sclass;
		n_name = bin->bigobj_symbols[idx].n_name;
		s = &bin->bigobj_symbols[idx];
	} else {
		f_nscns = bin->hdr.f_nscns;
		n_scnum = bin->symbols[idx].n_scnum;
		n_value = bin->symbols[idx].n_value;
		n_type = bin->symbols[idx].n_type;
		n_sclass = bin->symbols[idx].n_sclass;
		n_name = bin->symbols[idx].n_name;
		s = &bin->symbols[idx];
	}

	char *coffname = r_coff_symbol_name (bin, s);
	if (!coffname) {
		return false;
	}
	const bool is_main = !strcmp (coffname, "main");
	ptr->name = r_bin_name_new (coffname);
	ptr->forwarder = "NONE";
	ptr->bind = R_BIN_BIND_LOCAL_STR;
	ptr->is_imported = false;
	ptr->attr.size = 4;
	if (n_scnum < f_nscns + 1 && n_scnum > 0 && bin->scn_hdrs) {
		//first index is 0 that is why -1
		sc_hdr = &bin->scn_hdrs[n_scnum - 1];
		ptr->paddr = sc_hdr->s_scnptr + n_value;
		if (bin->scn_va) {
			ptr->vaddr = bin->scn_va[n_scnum - 1] + n_value;
		}
	}

	switch (n_sclass) {
	case COFF_SYM_CLASS_FUNCTION:
		ptr->type = R_BIN_TYPE_FUNC_STR;
		break;
	case COFF_SYM_CLASS_FILE:
		ptr->type = R_BIN_TYPE_FILE_STR;
		break;
	case COFF_SYM_CLASS_SECTION:
		ptr->type = R_BIN_TYPE_SECTION_STR;
		break;
	case COFF_SYM_CLASS_EXTERNAL:
		if (n_scnum == COFF_SYM_SCNUM_UNDEF && n_value != 0
			&& bin->type != COFF_TYPE_XCOFF) {
			// A common symbol: n_value is its size in bytes, not an
			// address. XCOFF is excluded: its undefined externals may
			// carry an address in n_value (e.g. AIX shared libraries).
			ptr->bind = R_BIN_BIND_GLOBAL_STR;
			ptr->type = R_BIN_TYPE_OBJECT_STR;
			ptr->attr.size = n_value;
		} else {
			if (n_scnum == COFF_SYM_SCNUM_UNDEF) {
				ptr->is_imported = true;
				ptr->paddr = ptr->vaddr = UT64_MAX;
				ptr->bind = "NONE";
			} else {
				ptr->bind = R_BIN_BIND_GLOBAL_STR;
			}
			ptr->type = (DTYPE_IS_FUNCTION (n_type) || is_main)
				? R_BIN_TYPE_FUNC_STR
				: R_BIN_TYPE_UNKNOWN_STR;
		}
		break;
	case COFF_SYM_CLASS_STATIC:
		if (n_scnum == COFF_SYM_SCNUM_ABS) {
			ptr->type = "ABS";
			ptr->paddr = ptr->vaddr = UT64_MAX;
			r_bin_name_free (ptr->name);
			char *absname = r_str_newf ("%s-0x%08x", coffname, n_value);
			ptr->name = r_bin_name_new_from (absname);
			if (!ptr->name) {
				ptr->name = r_bin_name_new (coffname);
			}
		} else if (sc_hdr && !memcmp (sc_hdr->s_name, n_name, 8)) {
			ptr->type = R_BIN_TYPE_SECTION_STR;
		} else {
			ptr->type = DTYPE_IS_FUNCTION (n_type)
				? R_BIN_TYPE_FUNC_STR
				: R_BIN_TYPE_UNKNOWN_STR;
		}
		break;
	default:
		{
		r_strf_var (ivar, 32, "%i", n_sclass);
		ptr->type = r_str_constpool_get (&rbin->constpool, ivar);
		}
		break;
		}
	ptr->ordinal = 0;
	free (coffname);
	return true;
}

static bool is_imported_symbol(struct r_bin_coff_obj *bin, ut32 idx) {
	if (!bin) {
		return false;
	}
	CoffSymTable table = coff_sym_table (bin);
	if (!table.symbols || idx >= table.count) {
		return false;
	}
	if (bin->type == COFF_TYPE_XCOFF) {
		// XCOFF undefined externals may carry an address in n_value;
		// they are still imports, not common symbols.
		return true;
	}
	if (bin->type == COFF_TYPE_BIGOBJ) {
		ut32 n_scnum = bin->bigobj_symbols[idx].n_scnum;
		ut32 n_value = bin->bigobj_symbols[idx].n_value;
		ut32 n_sclass = bin->bigobj_symbols[idx].n_sclass;
		return n_scnum == COFF_SYM_SCNUM_UNDEF && n_value == 0
			&& n_sclass == COFF_SYM_CLASS_EXTERNAL;
	} else {
		ut32 n_scnum = bin->symbols[idx].n_scnum;
		ut32 n_value = bin->symbols[idx].n_value;
		ut32 n_sclass = bin->symbols[idx].n_sclass;
		return n_scnum == COFF_SYM_SCNUM_UNDEF && n_value == 0
			&& n_sclass == COFF_SYM_CLASS_EXTERNAL;
	}
}

static bool _fill_bin_import(struct r_bin_coff_obj *bin, ut32 idx, RBinImport *ptr) {
	void *s = NULL;
	ut16 n_type = 0;
	if (!is_imported_symbol (bin, idx)) {
		return false;
	}
	if (bin->type == COFF_TYPE_BIGOBJ) {
		s = &bin->bigobj_symbols[idx];
		n_type = bin->bigobj_symbols[idx].n_type;
	} else {
		s = &bin->symbols[idx];
		n_type = bin->symbols[idx].n_type;
	}
	char *coffname = r_coff_symbol_name (bin, s);
	if (!coffname) {
		return false;
	}
	ptr->name = r_bin_name_new_from (coffname);
	ptr->bind = "NONE";
	ptr->type = DTYPE_IS_FUNCTION (n_type)
		? R_BIN_TYPE_FUNC_STR
		: R_BIN_TYPE_UNKNOWN_STR;
	return true;
}

static RBinImport *coff_import_new(struct r_bin_coff_obj *bin, ut32 idx) {
	RBinImport tmp = {0};
	if (!_fill_bin_import (bin, idx, &tmp)) {
		return NULL;
	}
	RBinImport *imp = R_NEW0 (RBinImport);
	*imp = tmp;
	return imp;
}

static bool xcoff_is_imported_symbol(struct xcoff32_ldsym *s) {
	return XCOFF_LDSYM_FLAGS (s->l_smtype) == XCOFF_LDSYM_FLAG_IMPORT;
}

static bool _xcoff_fill_bin_import(struct r_bin_coff_obj *bin, ut32 idx, RBinImport *ptr) {
	if (idx >= bin->x_ldhdr.l_nsyms) {
		return false;
	}
	struct xcoff32_ldsym *s = &bin->x_ldsyms[idx];
	if (!xcoff_is_imported_symbol (s)) {
		return false;
	}
	char *sn = r_str_ndup (s->l_name, 8);
	if (R_STR_ISNOTEMPTY (sn)) {
		ptr->name = r_bin_name_new_from (sn);
		sn = NULL;
	}
	free (sn);
	if (!ptr->name) {
		return false;
	}
	switch (s->l_smclas) {
	case XCOFF_LDSYM_CLASS_FUNCTION:
		ptr->type = R_BIN_TYPE_FUNC_STR;
		break;
	default:
		ptr->type = R_BIN_TYPE_UNKNOWN_STR;
		break;
	}
	return true;
}

static RList *entries(RBinFile *bf) {
	struct r_bin_coff_obj *obj = (struct r_bin_coff_obj*)bf->bo->bin_obj;
	RList *ret;
	if (!(ret = r_list_newf (free))) {
		return NULL;
	}
	RBinAddr *ptr = r_coff_get_entry (obj);
	if (ptr) {
		r_list_append (ret, ptr);
	}
	return ret;
}

// XXX the string must be heap allocated because these are bitfields
static const char *coff_section_type_tostring(int i) {
	if (i & COFF_STYP_TEXT) {
		return "TEXT";
	}
	if (i & COFF_STYP_DATA) {
		return "DATA";
	}
	if (i & COFF_STYP_DATA) {
		return "BSS";
	}
	return "MAP";
#if 0
	eprintf ("---> %x\n", i);
	if (i & COFF_FLAGS_TI_F_EXEC) {
		return "EXEC";
	}
	if (i & COFF_FLAGS_TI_F_RELFLG) {
		return "RELFLG";
	}
	if (i & COFF_FLAGS_TI_F_LNNO) {
		return "LNNO";
	}
	if (i & COFF_FLAGS_TI_F_LSYMS) {
		return "LSYMS";
	}
	if (i & COFF_FLAGS_TI_F_BIG) {
		return "BIG";
	}
	if (i & COFF_FLAGS_TI_F_LITTLE) {
		return "LITTLE";
	}
#endif
	return "MAP";
}

static const char *xcoff_section_type_tostring(int i) {
	switch (i & 0xFFFF) {
	case XCOFF_SCN_TYPE_DWARF:
		return "DWARF";
	case XCOFF_SCN_TYPE_TEXT:
		return "TEXT";
	case XCOFF_SCN_TYPE_DATA:
		return "DATA";
	case XCOFF_SCN_TYPE_BSS:
		return "BSS";
	case XCOFF_SCN_TYPE_EXCEPT:
		return "EXCEPT";
	case XCOFF_SCN_TYPE_LOADER:
		return "LOADER";
	}
	return NULL;
}

// XXX: This should probably be generic
static void truncate_section(RBinSection *ptr, const struct r_bin_coff_obj *obj) {
	// The section size might exceed the binary size, which causes
	// DoS problems via unbounded memory allocations.  Thus, truncate
	// section size.
	ut64 file_start = (ut64)ptr->paddr;
	ut64 file_end = file_start + (ut64)ptr->size;
	// file_end in [0,2^33) as both arguments in [0,2^32), thus no overflow.
	if (R_UNLIKELY (file_start > obj->size)) {
		R_LOG_WARN ("File range of section \"%s\" is fully out of bounds (%#" PRIx64 "..%#" PRIx64 "), but file size is %#" PRIx64 ")",
			    ptr->name, file_start, file_end, (ut64)obj->size);
		ptr->size = 0;
	} else if (R_UNLIKELY (file_end > obj->size)) {
		R_LOG_WARN ("File range of section \"%s\" is partially out of bounds (%#" PRIx64 "..%#" PRIx64 "), but file size is %#" PRIx64 ")",
			    ptr->name, file_start, file_end, (ut64)obj->size);
		ptr->size = obj->size - file_start;
	}
}

static void coff_section(RBinSection *ptr, const struct r_bin_coff_obj *obj, size_t i) {
	if (strstr (ptr->name, "data")) {
		ptr->is_data = true;
	}
	ptr->size = obj->scn_hdrs[i].s_size;
	ptr->vsize = obj->scn_hdrs[i].s_size;
	ptr->paddr = obj->scn_hdrs[i].s_scnptr;
	ptr->type = coff_section_type_tostring (obj->scn_hdrs[i].s_flags);
	if (obj->scn_va) {
		ptr->vaddr = obj->scn_va[i];
	}
	ptr->add = ptr->paddr || !(obj->scn_hdrs[i].s_flags & COFF_STYP_BSS);
	ptr->perm = 0;
	if (obj->scn_hdrs[i].s_flags & COFF_SCN_MEM_READ) {
		ptr->perm |= R_PERM_R;
	}
	if (obj->scn_hdrs[i].s_flags & COFF_SCN_MEM_WRITE) {
		ptr->perm |= R_PERM_W;
	}
	if (obj->scn_hdrs[i].s_flags & COFF_SCN_MEM_EXECUTE) {
		ptr->perm |= R_PERM_X;
	}
}

static void xcoff_section(RBinSection *ptr, const struct r_bin_coff_obj *obj, size_t i) {
	ptr->size = obj->scn_hdrs[i].s_size;
	ptr->vsize = obj->scn_hdrs[i].s_size;
	ptr->paddr = obj->scn_hdrs[i].s_scnptr;
	ptr->vaddr = obj->scn_hdrs[i].s_vaddr;
	ptr->type = xcoff_section_type_tostring (obj->scn_hdrs[i].s_flags & 0xFFFF);
	ptr->add = true;
	switch (obj->scn_hdrs[i].s_flags & 0xFFFF) {
	case XCOFF_SCN_TYPE_TEXT:
		ptr->perm = R_PERM_R | R_PERM_X;
		break;
	case XCOFF_SCN_TYPE_DATA:
	case XCOFF_SCN_TYPE_BSS:
		ptr->perm = R_PERM_R | R_PERM_W;
		break;
	}
}

static bool sections_vec(RBinFile *bf) {
	char *tmp = NULL;
	size_t i;
	RBinSection *ptr = NULL;
	struct r_bin_coff_obj *obj = (struct r_bin_coff_obj*)bf->bo->bin_obj;

	RVecRBinSection_clear (&bf->bo->sections_vec);
	ut32 f_nscns = obj->type == COFF_TYPE_BIGOBJ? obj->bigobj_hdr.f_nscns: obj->hdr.f_nscns;
	if (f_nscns < 1) {
		// return NULL;
		f_nscns &= 0xffff;
	}
	if (obj && obj->scn_hdrs) {
		for (i = 0; i < f_nscns; i++) {
			tmp = r_coff_symbol_name (obj, &obj->scn_hdrs[i]);
			if (!tmp) {
				// causes UAF and losses the whole section list if one is wrong
				// r_list_free (ret);
				continue;
			}
			//IO does not like sections with the same name append idx
			//since it will update it
			ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
			ptr->name = r_str_newf ("%s-%u", tmp, (unsigned int)i);
			free (tmp);
			if (obj->type == COFF_TYPE_XCOFF) {
				xcoff_section (ptr, obj, i);
			} else {
				coff_section (ptr, obj, i);
			}
			truncate_section (ptr, obj);
		}
	}
	return true;
}

static bool symbols_vec(RBinFile *bf) {
	struct r_bin_coff_obj *obj = (struct r_bin_coff_obj*)bf->bo->bin_obj;
	RVecRBinSymbol *ret = &bf->bo->symbols_vec;
	CoffSymTable table = coff_sym_table (obj);
	if (!table.symbols) {
		return true;
	}
	R_FREE (obj->sym_idx);
	obj->sym_idx_count = table.count;
	if (table.count) {
		obj->sym_idx = R_NEWS0 (ut32, table.count);
		if (!obj->sym_idx) {
			obj->sym_idx_count = 0;
			return false;
		}
	}
	RVecRBinSymbol_reserve (ret, table.count);
	ut32 i;
	for (i = 0; i < table.count; i++) {
		RBinSymbol tmp = {0};
		RBinSymbol *p = &tmp;
		if (_fill_bin_symbol (bf->rbin, obj, i, &p)) {
			if (coff_keep_name (bf, tmp.name)) {
				RBinSymbol *slot = RVecRBinSymbol_emplace_back (ret);
				*slot = tmp;
				obj->sym_idx[i] = (ut32)RVecRBinSymbol_length (ret);
			} else {
				r_bin_symbol_fini (&tmp);
			}
		}
		i += coff_sym_numaux (&table, i);
	}
	return true;
}

static bool imports_vec(RBinFile *bf) {
	struct r_bin_coff_obj *obj = (struct r_bin_coff_obj*)bf->bo->bin_obj;
	RVecRBinImport *ret = &bf->bo->imports_vec;
	int ord = 0;
	if (obj->x_ldsyms) {
		RVecRBinImport_reserve (ret, obj->x_ldhdr.l_nsyms);
		ut32 i;
		for (i = 0; i < obj->x_ldhdr.l_nsyms; i++) {
			RBinImport tmp = {0};
			if (_xcoff_fill_bin_import (obj, i, &tmp)) {
				coff_import_to_vec (bf, ret, &tmp, &ord);
				r_bin_import_fini (&tmp);
			}
		}
		return true;
	}
	CoffSymTable table = coff_sym_table (obj);
	if (table.symbols) {
		RVecRBinImport_reserve (ret, table.count);
		ut32 i;
		for (i = 0; i < table.count; i++) {
			RBinImport tmp = {0};
			if (_fill_bin_import (obj, i, &tmp)) {
				coff_import_to_vec (bf, ret, &tmp, &ord);
				r_bin_import_fini (&tmp);
			}
			i += coff_sym_numaux (&table, i);
		}
	}
	return true;
}

static RList *libs(RBinFile *bf) {
	return NULL;
}

static ut32 _read_le32(RBin *rbin, ut64 addr) {
	ut8 data[4] = {0};
	if (rbin->iob.read_at (rbin->iob.io, addr, data, sizeof (data)) != sizeof (data)) {
		return UT32_MAX;
	}
	return r_read_le32 (data);
}

static ut16 _read_le16(RBin *rbin, ut64 addr) {
	ut8 data[2] = {0};
	if (rbin->iob.read_at (rbin->iob.io, addr, data, sizeof (data)) != sizeof (data)) {
		return UT16_MAX;
	}
	return r_read_le16 (data);
}

#define BYTES_PER_IMP_RELOC 8

static RVecRBinReloc *_relocs_list(RBin *rbin, struct r_bin_coff_obj *co, bool patch, ut64 imp_map) {
	if (!rbin || !co || !co->scn_hdrs) {
		return NULL;
	}
	int j, i = 0;
	ut32 f_nscns = (co->type == COFF_TYPE_BIGOBJ)
		? co->bigobj_hdr.f_nscns: co->hdr.f_nscns;
	const bool patch_imports = patch && (imp_map != UT64_MAX);
	HtUU *imp_vaddr_ht = patch_imports? ht_uu_new0 (): NULL;
	if (patch_imports && !imp_vaddr_ht) {
		return NULL;
	}
	RBinObject *bo = r_bin_cur_object (rbin);
	if (!bo) {
		ht_uu_free (imp_vaddr_ht);
		return NULL;
	}
	RVecRBinReloc *list_rel = RVecRBinReloc_new ();
	HtUU *slot_rows = patch? ht_uu_new0 (): NULL;
	if (!list_rel || (patch && !slot_rows)) {
		RVecRBinReloc_free (list_rel);
		ht_uu_free (slot_rows);
		ht_uu_free (imp_vaddr_ht);
		return NULL;
	}
	// relocation tables never overlap, so together they cannot exceed the file size
	ut64 left = co->size;
	for (i = 0; i < f_nscns; i++) {
		if (!co->scn_hdrs[i].s_nreloc) {
			continue;
		}
		ut64 relptr = co->scn_hdrs[i].s_relptr;
		ut64 size = (ut64)co->scn_hdrs[i].s_nreloc * sizeof (struct coff_reloc);
		if (relptr > co->size || size > co->size - relptr) {
			break;
		}
		if (size > left) {
			R_LOG_WARN ("Ignoring overlapping relocation tables from section %d", i);
			break;
		}
		left -= size;
		for (j = 0; j < co->scn_hdrs[i].s_nreloc; j++) {
			const ut64 at = relptr + (ut64)j * sizeof (struct coff_reloc);
			struct coff_reloc rel = {
				.r_vaddr = r_buf_read_ble32_at (co->b, at, co->endian),
				.r_symndx = r_buf_read_ble32_at (co->b, at + 4, co->endian),
				.r_type = r_buf_read_ble16_at (co->b, at + 8, co->endian),
			};
			RBinSymbol *symbol = coff_symbol_at (bo, co, rel.r_symndx);
			if (!symbol) {
				continue;
			}
			RBinReloc *reloc = RVecRBinReloc_emplace_back (list_rel);
			if (!reloc) {
				break;
			}
			reloc->symbol = symbol;
			reloc->paddr = co->scn_hdrs[i].s_scnptr + rel.r_vaddr;
			if (co->scn_va) {
				reloc->vaddr = co->scn_va[i] + rel.r_vaddr;
			}
			reloc->type = rel.r_type;

			ut64 sym_vaddr = symbol->vaddr;
			if (symbol->is_imported) {
				RBinImport *imp = coff_import_new (co, rel.r_symndx);
				if (imp) {
					reloc->import = imp;
					if (patch_imports) {
						bool found;
						sym_vaddr = ht_uu_find (imp_vaddr_ht, (ut64)rel.r_symndx, &found);
						if (!found) {
							sym_vaddr = imp_map;
							imp_map += BYTES_PER_IMP_RELOC;
							ht_uu_insert (imp_vaddr_ht, (ut64)rel.r_symndx, sym_vaddr);
							symbol->vaddr = sym_vaddr;
						}
					}
				}
			}

			reloc->ntype = rel.r_type;
			if (sym_vaddr) {
				int plen = 0;
				ut8 patch_buf[8];
				ut16 magic = co->type == COFF_TYPE_BIGOBJ? co->bigobj_hdr.f_magic: co->hdr.f_magic;
				switch (magic) {
				case COFF_FILE_MACHINE_I386:
					switch (rel.r_type) {
					case COFF_REL_I386_DIR32:
						reloc->type = R_BIN_RELOC_32;
						r_write_le32 (patch_buf, (ut32)sym_vaddr);
						plen = 4;
						break;
					case COFF_REL_I386_REL32:
						reloc->type = R_BIN_RELOC_32;
						reloc->additive = 1;
						ut64 data = _read_le32 (rbin, reloc->vaddr);
						if (data == UT32_MAX) {
							break;
						}
						reloc->addend = data;
						data += sym_vaddr - reloc->vaddr - 4;
						r_write_le32 (patch_buf, (st32)data);
						plen = 4;
						break;
					}
					break;
				case COFF_FILE_MACHINE_AMD64:
					switch (rel.r_type) {
					case COFF_REL_AMD64_REL32:
						reloc->type = R_BIN_RELOC_32;
						reloc->additive = 1;
						ut64 data = _read_le32 (rbin, reloc->vaddr);
						if (data == UT32_MAX) {
							break;
						}
						reloc->addend = data;
						data += sym_vaddr - reloc->vaddr - 4;
						r_write_le32 (patch_buf, (st32)data);
						plen = 4;
						break;
					}
					break;
				case COFF_FILE_MACHINE_ARMNT:
					switch (rel.r_type) {
					case COFF_REL_ARM_BRANCH24T:
					case COFF_REL_ARM_BLX23T:
						reloc->type = R_BIN_RELOC_32;
						ut16 hiword = _read_le16 (rbin, reloc->vaddr);
						if (hiword == UT16_MAX) {
							break;
						}
						ut16 loword = _read_le16 (rbin, reloc->vaddr + 2);
						if (loword == UT16_MAX) {
							break;
						}
						ut64 dst = sym_vaddr - reloc->vaddr - 4;
						if (dst & 1) {
							break;
						}
						loword |= (ut16)(dst >> 1) & 0x7ff;
						hiword |= (ut16)(dst >> 12) & 0x7ff;
						r_write_le16 (patch_buf, hiword);
						r_write_le16 (patch_buf + 2, loword);
						plen = 4;
						break;
					}
					break;
				case COFF_FILE_MACHINE_ARM64:
					switch (rel.r_type) {
					case COFF_REL_ARM64_BRANCH26:
						reloc->type = R_BIN_RELOC_32;
						ut32 data = _read_le32 (rbin, reloc->vaddr);
						if (data == UT32_MAX) {
							break;
						}
						ut64 dst = sym_vaddr - reloc->vaddr;
						data |= (ut32)((dst >> 2) & 0x3ffffffULL);
						r_write_le32 (patch_buf, data);
						plen = 4;
						break;
					}
					break;
				}
				if (patch && plen) {
					rbin->iob.overlay_write_at (rbin->iob.io, reloc->vaddr, patch_buf, plen);
					if (symbol->is_imported && (co->scn_hdrs[i].s_flags & COFF_SCN_MEM_EXECUTE)) {
						reloc->to_slot = true;
						if (ht_uu_insert (slot_rows, sym_vaddr, 1)) {
							r_bin_reloc_slot_row (list_rel, reloc, sym_vaddr, false);
						}
					}
				}
			}
		}
	}
	ht_uu_free (imp_vaddr_ht);
	ht_uu_free (slot_rows);
	return list_rel;
}

static RVecRBinReloc *relocs(RBinFile *bf) {
	struct r_bin_coff_obj *bin = (struct r_bin_coff_obj*)bf->bo->bin_obj;
	return _relocs_list (bf->rbin, bin, false, UT64_MAX);
}

static RVecRBinReloc *patch_relocs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->rbin && bf->rbin->iob.io && bf->rbin->iob.io->desc, NULL);
	RBin *b = bf->rbin;
	RBinObject *bo = r_bin_cur_object (b);
	RIO *io = bf->rbin->iob.io;
	if (!bo || !bo->bin_obj) {
		return NULL;
	}
	struct r_bin_coff_obj *bin = (struct r_bin_coff_obj*)bo->bin_obj;
	if (bin->hdr.f_flags & COFF_FLAGS_TI_F_EXEC) {
		return NULL;
	}

	size_t nimports = 0;
	CoffSymTable table = coff_sym_table (bin);
	if (table.symbols) {
		ut32 i;
		for (i = 0; i < table.count; i++) {
			if (is_imported_symbol (bin, i)) {
				nimports++;
			}
			i += coff_sym_numaux (&table, i);
		}
	}
	ut64 m_vaddr = UT64_MAX;
	if (nimports) {
		ut64 offset = 0;
		RIOBank *bank = b->iob.bank_get (io, io->bank);
		RListIter *iter;
		RIOMapRef *mapref;
		r_list_foreach (bank->maprefs, iter, mapref) {
			RIOMap *map = b->iob.map_get (io, mapref->id);
			if (r_io_map_end (map) > offset) {
				offset = r_io_map_end (map);
			}
		}
		m_vaddr = R_ROUND (offset, 16);
		ut64 size = nimports * BYTES_PER_IMP_RELOC;
		char *muri = r_str_newf ("malloc://%" PFMT64u, size);
		RIODesc *desc = b->iob.open_at (io, muri, R_PERM_R, 0664, m_vaddr);
		free (muri);
		if (!desc) {
			return NULL;
		}

		RIOMap *map = b->iob.map_get_at (io, m_vaddr);
		if (!map) {
			return NULL;
		}
		map->name = strdup (".imports.r2");
	}

	return _relocs_list (b, bin, true, m_vaddr);
}

static RBinInfo *info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	struct r_bin_coff_obj *obj = (struct r_bin_coff_obj*)bf->bo->bin_obj;

	ret->file = bf->file? strdup (bf->file): NULL;
	/* XXX also set bclass or class to xcoff? */
	ret->rclass = strdup ("coff");
	ret->bclass = strdup ("coff");
	ut16 magic = obj->type == COFF_TYPE_BIGOBJ? obj->bigobj_hdr.f_magic: obj->hdr.f_magic;
	ut16 flags = obj->type == COFF_TYPE_BIGOBJ? obj->bigobj_hdr.f_flags: obj->hdr.f_flags;
	switch (magic) {
	case COFF_FILE_MACHINE_ALPHA:
	case COFF_FILE_MACHINE_POWERPC:
	case COFF_FILE_MACHINE_R4000:
		ret->type = strdup ("COFF (Object file)");
		break;
	case XCOFF32_FILE_MACHINE_U800WR:
	case XCOFF32_FILE_MACHINE_U800RO:
	case XCOFF32_FILE_MACHINE_U800TOC:
	case XCOFF32_FILE_MACHINE_U802WR:
	case XCOFF32_FILE_MACHINE_U802RO:
		ret->type = strdup ("XCOFF32");
		break;
	case XCOFF32_FILE_MACHINE_U802TOC:
		ret->type = strdup ("XCOFF32 (Executable file, RO text, TOC)");
		break;
	case XCOFF64_FILE_MACHINE_U803TOC:
	case XCOFF64_FILE_MACHINE_U803XTOC:
	case XCOFF64_FILE_MACHINE_U64:
		ret->type = strdup ("XCOFF64");
		break;
	default:
		ret->type = strdup ("COFF (Executable file)");
		break;
	}
	ret->os = strdup ("any");
	ret->subsystem = strdup ("any");
	ret->big_endian = obj->endian;
	ret->has_va = true;
	ret->dbg_info = 0;
	ret->has_lit = true;

	if (r_coff_is_stripped (obj)) {
		ret->dbg_info |= R_BIN_DBG_STRIPPED;
	} else {
		if (!(flags & COFF_FLAGS_TI_F_RELFLG)) {
			ret->dbg_info |= R_BIN_DBG_RELOCS;
		}
		if (!(flags & COFF_FLAGS_TI_F_LNNO)) {
			ret->dbg_info |= R_BIN_DBG_LINENUMS;
		}
		if (!(flags & COFF_FLAGS_TI_F_EXEC)) {
			ret->dbg_info |= R_BIN_DBG_SYMS;
		}
	}

	switch (magic) {
	case COFF_FILE_MACHINE_R4000:
 	case COFF_FILE_MACHINE_MIPS16:
 	case COFF_FILE_MACHINE_MIPSFPU:
 	case COFF_FILE_MACHINE_MIPSFPU16:
 		ret->machine = strdup ("mips");
 		ret->arch = strdup ("mips");
 		ret->bits = 32;
		ret->default_cc = strdup ("o32"); // these words are NT, and NT mips is o32
 		break;
	case COFF_FILE_MACHINE_I386:
		ret->machine = strdup ("i386");
		ret->arch = strdup ("x86");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_ARM64:
		ret->machine = strdup ("aarch64");
		ret->arch = strdup ("arm");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_THUMB:
 		ret->machine = strdup ("arm");
 		ret->arch = strdup ("arm");
 		ret->bits = 16;
 		break;
	case COFF_FILE_MACHINE_ARM:
		ret->machine = strdup ("ARM");
		ret->arch = strdup ("arm");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_AMD64:
		ret->machine = strdup ("AMD64");
		ret->arch = strdup ("x86");
		ret->bits = 64;
		ret->default_cc = strdup ("ms"); // x86-64 coff is windows or uefi
		break;
	case COFF_FILE_MACHINE_H8300:
		ret->machine = strdup ("H8300");
		ret->arch = strdup ("h8300");
		ret->bits = 16;
		break;
	case COFF_FILE_MACHINE_AMD29K:
		ret->cpu = strdup ("29000");
		ret->machine = strdup ("amd29k");
		ret->arch = strdup ("amd29k");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_ARMNT:
		ret->machine = strdup ("arm");
		ret->arch = strdup ("arm");
		ret->bits = 32;
		break;
	case COFF_FILE_MACHINE_SH3:
 	case COFF_FILE_MACHINE_SH3DSP:
 	case COFF_FILE_MACHINE_SH4:
 	case COFF_FILE_MACHINE_SH5:
 		ret->machine = strdup ("sh");
 		ret->arch = strdup ("sh");
 		ret->bits = 32;
 		break;
	case COFF_FILE_TI_COFF:
		switch (obj->target_id) {
		case COFF_FILE_MACHINE_TMS320C54:
			ret->machine = strdup ("c54x");
			ret->arch = strdup ("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_MACHINE_TMS320C55:
			ret->machine = strdup ("c55x");
			ret->arch = strdup ("tms320");
			ret->bits = 32;
			break;
		case COFF_FILE_MACHINE_TMS320C55PLUS:
			ret->machine = strdup ("c55x+");
			ret->arch = strdup ("tms320");
			ret->bits = 32;
			break;
		}
		break;
	case COFF_FILE_MACHINE_ALPHA:
		ret->machine = strdup ("alpha");
		ret->arch = strdup ("alpha");
		ret->bits = 64;
		break;
	case COFF_FILE_MACHINE_POWERPC:
		ret->machine = strdup ("RS/6000");
		ret->cpu = strdup ("ppc");
		ret->arch = strdup ("ppc");
		ret->bits = 32;
		break;
	case XCOFF32_FILE_MACHINE_U800WR:
	case XCOFF32_FILE_MACHINE_U800RO:
	case XCOFF32_FILE_MACHINE_U800TOC:
	case XCOFF32_FILE_MACHINE_U802WR:
	case XCOFF32_FILE_MACHINE_U802RO:
	case XCOFF32_FILE_MACHINE_U802TOC:
		ret->machine = strdup ("RS/6000");
		ret->cpu = strdup ("ppc");
		ret->arch = strdup ("ppc");
		ret->bits = 32;
		free (ret->os);
		ret->os = strdup ("AIX");
		break;
	default:
		ret->machine = strdup ("unknown");
	}

	return ret;
}

static bool check_coff_bigobj(RBinFile *bf, RBuffer *buf) {
	ut8 tmp[56];
	int r = r_buf_read_at (buf, 0, tmp, sizeof (tmp));

	if (r >= 56) {
		ut16 sig1 = r_read_le16 (tmp);

		if (sig1 != COFF_FILE_MACHINE_UNKNOWN) {
			return false;
		}

		ut16 sig2 = r_read_le16 (&tmp[2]);
		if (sig2 != 0xffff) {
			return false;
		}

		ut16 version = r_read_le16 (&tmp[4]);
		if (version != 2) {
			return false;
		}

		if (!r_coff_supported_arch (&tmp[6])) {
			return false;
		}

		// Finally, check the magic number
		if (memcmp (coff_bigobj_magic, &tmp[12], 16) != 0) {
			return false;
		}

		return true;
	}

	return false;
}

static bool check_coff(RBinFile *bf, RBuffer *buf) {
	return r_coff_check (buf);
}

static bool check(RBinFile *bf, RBuffer *buf) {
	return check_coff (bf, buf) || check_coff_bigobj (bf, buf);
}

RBinPlugin r_bin_plugin_coff = {
	.meta = {
		.name = "coff",
		.author = "Fedor Sakharov",
		.desc = "Common Object File Format",
		.license = "LGPL-3.0-only",
	},
	.weak_guess = true,
	.get_sdb = &get_sdb,
	.load = &load,
	.destroy = &destroy,
	.check = &check,
	.binsym = &binsym,
	.entries = &entries,
	.sections_vec = &sections_vec,
	.symbols_vec = &symbols_vec,
	.imports_vec = &imports_vec,
	.info = &info,
	.libs = &libs,
	.relocs = &relocs,
	.patch_relocs = &patch_relocs
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_coff,
	.version = R2_VERSION
};
#endif
