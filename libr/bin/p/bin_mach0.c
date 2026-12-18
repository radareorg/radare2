/* radare - LGPL - Copyright 2009-2026 - pancake */

#include <r_core.h>
#include "../i/private.h"
#include "../format/go/go.h"
#include "mach0/mach0.h"
#include "objc/mach0_classes.h"
#include <sdb/ht_uu.h>

R_VEC_TYPE (RVecExtReloc, struct reloc_t *);

typedef struct {
	ut8 *chunk;
	ut64 off;
	ut64 size;
	ut64 chunk_addr;
	ut64 chunk_size;
	ut64 chunk_capacity;
	bool chunk_dirty;
	bool chunk_valid;
	bool failed;
	struct MACH0_(obj_t) *obj;
} RFixupRebaseContext;

extern RBinWrite r_bin_write_mach0;

static bool rebase_buffer_callback2(void * context, RFixupEventDetails * event_details);
static RBinInfo *info(RBinFile *bf);
static RBuffer *rebase_buffer(struct MACH0_(obj_t) *obj);

#define IS_PTR_AUTH(x) ((x & (1ULL << 63)) != 0)
#define IS_PTR_BIND(x) ((x & (1ULL << 62)) != 0)

static Sdb *get_sdb(RBinFile *bf) {
	struct MACH0_(obj_t) *mo = (struct MACH0_(obj_t) *) R_UNWRAP3 (bf, bo, bin_obj);
	return mo? mo->kv: NULL;
}

static char *entitlements(RBinFile *bf, bool json) {
	struct MACH0_(obj_t) *mo = R_UNWRAP3 (bf, bo, bin_obj);
	if (!mo) {
		return NULL;
	}
	const char *xml = (const char *)mo->signature;
	char *der = NULL;
	if (mo->signature_der && mo->signature_der_size) {
		RAsn1 *a = r_asn1_new (mo->signature_der, (int)mo->signature_der_size, json? 'j': 0);
		if (a) {
			der = r_asn1_tostring (a);
			r_asn1_free (a);
		}
	}
	if (!xml && !der) {
		return NULL;
	}
	char *res = NULL;
	if (json) {
		PJ *pj = pj_new ();
		if (xml && der) {
			pj_o (pj);
			pj_ks (pj, "plist", xml);
			pj_k (pj, "der");
			pj_j (pj, der);
			pj_end (pj);
		} else if (xml) {
			pj_s (pj, xml);
		} else {
			pj_o (pj);
			pj_k (pj, "der");
			pj_j (pj, der);
			pj_end (pj);
		}
		res = pj_drain (pj);
	} else if (xml && der) {
		res = r_str_newf ("%s\n;; DER entitlements (slot 7, magic 0xfade7172)\n%s", xml, der);
	} else if (xml) {
		res = strdup (xml);
	} else {
		res = r_str_newf (";; DER entitlements (slot 7, magic 0xfade7172)\n%s", der);
	}
	free (der);
	return res;
}

// TODO: remove laddr, just pass RBinFileOptions which should be inside rbinfile
static bool load(RBinFile *bf, RBuffer *buf, ut64 laddr) {
	R_RETURN_VAL_IF_FAIL (bf && buf, false);
	struct MACH0_(opts_t) opts;
	MACH0_(opts_set_default) (&opts, bf);
	opts.parse_start_symbols = true;

	struct MACH0_(obj_t) *mo = MACH0_(new_buf) (bf, buf, &opts);
	if (mo) {
		bf->bo->bin_obj = mo;
		if (MACH0_(has_fixup_chains) (mo)) {
			RBuffer *nb = rebase_buffer (mo);
			if (nb != bf->buf) {
				r_unref (bf->buf);
			}
			bf->buf = nb;
		}
		sdb_ns_set (bf->sdb, "info", mo->kv);
		return true;
	}
	return false;
}

static void destroy(RBinFile *bf) {
	MACH0_(mach0_free) (bf->bo->bin_obj);
}

static ut64 baddr(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, UT64_MAX);
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	return MACH0_(get_baddr)(mo);
}

static RBinAddr *newEntry(RBinFile *bf, ut64 hpaddr, ut64 vaddr, int type, int bits) {
	RBinAddr *ptr = R_NEW0 (RBinAddr);
	ptr->paddr = UT64_MAX;
	ptr->vaddr = vaddr;
	ptr->hpaddr = hpaddr;
	ptr->bits = bits;
	ptr->type = type;
	// realign due to thumb
	if (bits == 16 && ptr->vaddr & 1) {
		// TODO add hint about thumb entrypoint
		ptr->vaddr--;
	}
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	int i;
	for (i = 0; i < mo->nsegs; i++) {
		const struct MACH0_(segment_command) *seg = &mo->segs[i];
		if (seg->initprot && ptr->vaddr >= seg->vmaddr
				&& ptr->vaddr - seg->vmaddr < seg->filesize) {
			ptr->paddr = bf->bo->boffset + seg->fileoff + (ptr->vaddr - seg->vmaddr);
			break;
		}
	}
	return ptr;
}

static void process_constructors(RBinFile *bf, RList *ret, int bits, int limit) {
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	int section_index;
	for (section_index = 0; section_index < mo->nsects; section_index++) {
		if (limit_reached (ret, limit)) {
			break;
		}
		const struct MACH0_(section) *sec = &mo->sects[section_index];
		char name[sizeof (sec->sectname) + 1] = {0};
		memcpy (name, sec->sectname, sizeof (sec->sectname));
		int type = -1;
		if (strstr (name, "_mod_fini_func")) {
			type = R_BIN_ENTRY_TYPE_FINI;
		} else if (strstr (name, "_mod_init_func")) {
			type = R_BIN_ENTRY_TYPE_INIT;
		}
		if (type != -1) {
			if (sec->flags == S_ZEROFILL || sec->size == 0 || sec->size > ST32_MAX) {
				continue;
			}
			const ut64 bufsz = r_buf_size (bf->buf);
			if (sec->offset > bufsz || sec->size > bufsz - sec->offset) {
				continue;
			}
			int ss = sec->size;
			ut8 *buf = calloc (ss, 1);
			if (!buf) {
				continue;
			}
			ut64 paddr = (ut64)sec->offset + bf->bo->boffset;
			st64 nread = r_buf_read_at (bf->buf, sec->offset, buf, ss);
			if (nread != ss) {
				char *qualified_name = MACH0_(section_name) (mo, section_index, NULL);
				R_LOG_ERROR ("process_constructors: cannot process section %s", qualified_name? qualified_name: name);
				free (qualified_name);
				free (buf);
				continue;
			}
			int i;
			if (bits == 32) {
				for (i = 0; i + 3 < ss; i += 4) {
					if (limit_reached (ret, limit)) {
						break;
					}
					ut32 addr32 = r_read_le32 (buf + i);
					RBinAddr *ba = newEntry (bf, paddr + i, (ut64)addr32, type, bits);
					r_list_append (ret, ba);
				}
			} else {
				for (i = 0; i + 7 < ss; i += 8) {
					if (limit_reached (ret, limit)) {
						break;
					}
					ut64 addr64 = r_read_le64 (buf + i);
					RBinAddr *ba = newEntry (bf, paddr + i, addr64, type, bits);
					r_list_append (ret, ba);
				}
			}
			free (buf);
		}
	}
}

static RList *entries(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);

	RBinObject *bo = bf->bo;
	struct MACH0_(obj_t) *mo = bo->bin_obj;
	struct addr_t *entry = NULL;
	int limit = bf->rbin->options.limit;

	RList *ret = r_list_newf (free);
	if (!ret) {
		return NULL;
	}

	int bits = MACH0_(get_bits) (mo);
	if (!(entry = MACH0_(get_entrypoint) (mo))) {
		return ret;
	}
	RBinAddr *ptr = R_NEW0 (RBinAddr);
	ptr->paddr = entry->offset + bo->boffset;
	ptr->vaddr = entry->addr;
	ptr->hpaddr = entry->haddr? entry->haddr + bo->boffset: 0;
	ptr->hvaddr = entry->hvaddr;
	ptr->bits = bits;
	//realign due to thumb
	if (bits == 16) {
		if (ptr->vaddr & 1) {
			ptr->paddr--;
			ptr->vaddr--;
		}
	}
	r_list_append (ret, ptr);

	if (!limit_reached (ret, limit)) {
		process_constructors (bf, ret, bits, limit);
	}
	// constructors
	free (entry);
	return ret;
}

static bool symbols_vec(RBinFile *bf) {
	struct MACH0_(obj_t) *mo = R_UNWRAP3 (bf, bo, bin_obj);
	if (R_LIKELY (mo)) {
		bool ok = MACH0_(load_symbols) (mo);
		if (!RVecRBinSection_empty (&bf->bo->sections_vec) || MACH0_(load_sections_vec) (bf)) {
			RBinGoLoader ld = {
				.bf = bf,
				.sections = &bf->bo->sections_vec,
				.big_endian = mo->big_endian,
			};
			if (r_bin_go_load_symbols (&ld, &bf->bo->symbols_vec)) {
				ok = true;
			}
		}
		return ok && !RVecRBinSymbol_empty (&bf->bo->symbols_vec);
	}
	return false;
}

static RBinImport *import_from_name(RBin *rbin, const char *orig_name, HtPP *imports_by_name) {
	if (!imports_by_name) {
		return NULL;
	}
	bool found = false;
	RBinImport *ptr = ht_pp_find (imports_by_name, orig_name, &found);
	if (found) {
		return ptr;
	}

	ptr = R_NEW0 (RBinImport);

	MACH0_(fill_import) (rbin, orig_name, ptr);
	ht_pp_insert (imports_by_name, orig_name, ptr);

	return ptr;
}

static bool imports_vec(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, false);
	RBinObject *bo = bf->bo;
	if (!RVecRBinImport_empty (&bo->imports_vec)) {
		return true;
	}
	struct MACH0_(obj_t) *mo = bo->bin_obj;
	RVecRBinImport *imports = MACH0_(load_imports) (bf, mo);
	if (!imports) {
		return false;
	}
	// Transfer ownership: swap vectors and reset source
	bo->imports_vec = mo->imports_cache;
	RVecRBinImport_init (&mo->imports_cache);
	mo->imports_loaded = false;
	return true;
}

// the load-time rows: every non-external reloc, then the chained fixups
static void append_load_relocs(RBinFile *bf, RBinObject *bo, const RSkipList *relocs, RVecRBinReloc *ret) {
	struct MACH0_(obj_t) *mo = bo->bin_obj;
	RVecRBinImport *imports = mo->imports_loaded
		? &mo->imports_cache
		: &bo->imports_vec;
	RSkipListNode *it;
	struct reloc_t *reloc;
	r_skiplist_foreach (relocs, it, reloc) {
		if (reloc->external) {
			continue;
		}
		RBinReloc *ptr = RVecRBinReloc_emplace_back (ret);
		ptr->type = reloc->type;
		ptr->ntype = reloc->ntype;
		RBinImport *imp = NULL;
		if (reloc->name[0]) {
			imp = import_from_name (bf->rbin, (char*) reloc->name, mo->imports_by_name);
		} else if (reloc->ord >= 0) {
			imp = RVecRBinImport_at (imports, reloc->ord);
		}
		if (imp) {
			ptr->import = r_bin_import_clone (imp);
		}
		ptr->addend = reloc->addend;
		ptr->vaddr = reloc->addr;
		ptr->paddr = reloc->offset;
	}
	RBinReloc *r;
	R_VEC_FOREACH (&mo->reloc_fixups, r) {
		ut64 vaddr;
		if (!MACH0_(paddr_to_vaddr) (mo, r->paddr, &vaddr)) {
			continue;
		}
		RBinReloc *ptr = RVecRBinReloc_emplace_back (ret);
		ptr->type = r->type;
		ptr->ntype = r->ntype;
		ptr->vaddr = vaddr;
		ptr->paddr = r->paddr;
		ptr->addend = r->vaddr;
	}
}

static RVecRBinReloc *relocs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	const RSkipList *relocs = MACH0_(load_relocs) (mo);
	if (!relocs) {
		return NULL;
	}
	RVecRBinReloc *ret = RVecRBinReloc_new ();
	append_load_relocs (bf, bf->bo, relocs, ret);
	return ret;
}

static RList *libs(RBinFile *bf) {
	RBinObject *obj = bf ? bf->bo : NULL;
	if (!obj) {
		return NULL;
	}
	const int limit = bf->rbin->options.limit;
	const RVecMach0Lib *libs = MACH0_(load_libs) (obj->bin_obj);
	if (!libs) {
		return NULL;
	}

	RList *result = r_list_new ();
	if (!result) {
		return NULL;
	}
	char **it;
	R_VEC_FOREACH (libs, it) {
		if (limit_reached (result, limit)) {
			break;
		}
		r_list_append (result, *it);
	}
	return result;
}

static RBinInfo *info(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	RBinInfo *ret = R_NEW0 (RBinInfo);
	if (bf->file) {
		ret->file = strdup (bf->file);
	}
	ret->bclass = MACH0_(get_class) (mo);
	ret->has_canary = mo->has_canary;
	ret->has_retguard = -1;
	ret->has_sanitizers = mo->has_sanitizers;
	ret->has_libinjprot = mo->has_libinjprot;
	ret->dbg_info = mo->dbg_info;
	ret->lang = mo->lang;
	struct dyld_info_command *di = mo->dyld_info;
	if (di) {
		ut64 allbinds = 0;
		if ((int)di->bind_size > 0) {
			allbinds += di->bind_size;
		}
		if ((int)di->lazy_bind_size > 0) {
			allbinds += di->lazy_bind_size;
		}
		if ((int)di->weak_bind_size > 0) {
			allbinds += di->weak_bind_size;
		}
		if (allbinds > 0) {
			ret->dbg_info |= R_BIN_DBG_RELOCS;
		}
	}
	const char *intrp = MACH0_(get_intrp) (mo);
	ret->intrp = intrp? strdup (intrp): NULL;
	ret->compiler = strdup ("clang");
	ret->rclass = strdup ("mach0");
	ret->os = strdup (MACH0_(get_os) (mo));
	ret->subsystem = strdup ("darwin");
	ret->arch = strdup (MACH0_(get_cputype) (mo));
	ret->machine = MACH0_(get_cpusubtype) (mo);
	ret->has_lit = true;
	ret->type = MACH0_(get_filetype) (mo);
	ret->big_endian = MACH0_(is_big_endian) (mo);
	ret->has_crypto = mo->has_crypto;
	ret->bits = MACH0_(get_bits) (mo);
	ret->has_va = true;
	ret->has_pi = MACH0_(is_pie) (mo);
	ret->has_nx = MACH0_(has_nx) (mo);
	if (!RVecRBinSection_empty (&bf->bo->sections_vec) || MACH0_(load_sections_vec) (bf)) {
		RBinGoLoader ld = {
			.bf = bf,
			.sections = &bf->bo->sections_vec,
		};
		r_bin_go_load_buildinfo (&ld, ret);
	}
	return ret;
}

static bool _patch_reloc(struct MACH0_(obj_t) *mo, RIOBind *iob, struct reloc_t *reloc, ut64 symbol_at) {
	ut64 pc = reloc->addr;
	ut64 ins_len = 0;

	switch (mo->hdr.cputype) {
	case CPU_TYPE_X86_64:
		switch (reloc->type) {
		case X86_64_RELOC_UNSIGNED:
			break;
		case X86_64_RELOC_BRANCH:
			pc--;
			ins_len = 5;
			break;
		default:
			R_LOG_WARN ("unsupported reloc type for X86_64 (%d), please file a bug", reloc->type);
			return false;
		}
		break;
	case CPU_TYPE_ARM64:
	case CPU_TYPE_ARM64_32:
		pc = reloc->addr & ~3;
		ins_len = 4;
		break;
	case CPU_TYPE_ARM:
		break;
	default:
		R_LOG_WARN ("unsupported architecture for patching relocs, please file a bug. %s",
				MACH0_(get_cputype_from_hdr)(&mo->hdr));
		return false;
	}

	ut64 val = reloc->pc_relative ? symbol_at - pc - ins_len : symbol_at;

	ut8 buf[8];
	r_write_ble (buf, val, false, reloc->size * 8);
	if (reloc->size < 1) {
		R_LOG_WARN ("invalid reloc size %d at 0x%08"PFMT64x, reloc->size, reloc->addr);
		return false;
	}
	if (!iob->overlay_write_at (iob->io, reloc->addr, buf, reloc->size)) {
		R_LOG_WARN ("cannot write reloc at 0x%"PFMT64x, reloc->addr);
		return false;
	}
	return true;
}

static void write_fixups(RIOBind *iob, ut64 addr, const ut8 *buf, int size) {
	if (size && !iob->overlay_write_at (iob->io, addr, buf, size)) {
		R_LOG_ERROR ("write error at 0x%"PFMT64x, addr);
	}
}

static void patch_fixups(struct MACH0_(obj_t) *mo, RIOBind *iob) {
	RVecRBinReloc *fixups = &mo->reloc_fixups;
	size_t count = RVecRBinReloc_length (fixups);
	if (mo->limit > 0 && count > (size_t)mo->limit) {
		R_LOG_WARN ("mo.limit for relocs");
		count = mo->limit;
	}
	RIO *io = iob->io;
	const bool batch = io->va && !io->mask && iob->read_at == r_io_nread_at
		&& iob->overlay_write_at == r_io_vwrite_to_overlay_at;
	ut8 page[4096];
	ut64 base = 0;
	int size = 0, start = 0, end = 0;
	size_t i;
	for (i = 0; i < count; i++) {
		const RBinReloc *r = RVecRBinReloc_at (fixups, i);
		ut64 addr;
		if (!MACH0_(paddr_to_vaddr) (mo, r->paddr, &addr)) {
			continue;
		}
		const int width = r->type / 8;
		ut64 offset = addr - base;
		const bool refill = !batch || addr < base || offset < end
			|| size < width || offset > size - width;
		// Only overlay changed, adjacent pointers. Gaps must stay file-backed.
		if (refill || offset != end) {
			write_fixups (iob, base + start, page + start, end - start);
			start = end = 0;
		}
		if (refill) {
			base = addr;
			offset = 0;
			const int len = batch && addr <= UT64_MAX - sizeof (page)? sizeof (page): width;
			size = iob->read_at (io, addr, page, len);
			if (size < width && len > width) {
				size = iob->read_at (io, addr, page, width);
			}
			if (size < width) {
				continue;
			}
		}
		ut8 buf[8];
		r_write_ble (buf, r->vaddr, false, r->type);
		if (memcmp (buf, page + offset, width)) {
			if (start == end) {
				start = offset;
			}
			memcpy (page + offset, buf, width);
			end = offset + width;
		}
	}
	write_fixups (iob, base + start, page + start, end - start);
}

static RVecRBinReloc *patch_relocs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->rbin, NULL);

	RVecRBinReloc *ret = NULL;
	RIOMap *g = NULL;
	HtUU *relocs_by_sym = NULL;
	RIODesc *gotr2desc = NULL;

	RBin *b = bf->rbin;
	RIOBind *iob = &b->iob;
	RIO *io = iob->io;
	if (!io || !io->desc) {
		return NULL;
	}
	const int curfd = io->desc->fd;

	RBinObject *obj = r_bin_cur_object (b);
	if (!obj || !obj->bin_obj) {
		return NULL;
	}
	struct MACH0_(obj_t) *mo = obj->bin_obj;

	const RSkipList *all_relocs = MACH0_(load_relocs)(mo);
	if (!all_relocs) {
		return NULL;
	}
	RVecExtReloc ext_relocs;
	RVecExtReloc_init (&ext_relocs);
	RSkipListNode *it;
	struct reloc_t *reloc;
	r_skiplist_foreach (all_relocs, it, reloc) {
		if (!reloc->external) {
			continue;
		}
		RVecExtReloc_push_back (&ext_relocs, &reloc);
	}
	patch_fixups (mo, iob);
	ut64 num_ext_relocs = RVecExtReloc_length (&ext_relocs);
	if (!num_ext_relocs) {
		goto beach;
	}

	const bool is64 = mo->hdr.magic == MH_MAGIC_64 || mo->hdr.magic == MH_CIGAM_64;
	const int cdsz = is64 ? 8 : 4;

	ut64 offset = 0;
	RIOBank *bank = iob->bank_get (io, io->bank);
	if (!bank) {
		goto beach;
	}
	RListIter *iter;
	RIOMapRef *mapref;
	r_list_foreach (bank->maprefs, iter, mapref) {
		RIOMap *map = iob->map_get (io, mapref->id);
		if (r_io_map_from (map) > offset) {
			offset = r_io_map_from (map);
			g = map;
		}
	}
	if (!g) {
		R_LOG_WARN ("no maps for these territories");
		goto beach;
	}
	ut64 n_vaddr = g->itv.addr + g->itv.size;
	ut64 size = num_ext_relocs * cdsz;
	char *muri = r_str_newf ("malloc://%" PFMT64u, size);
	gotr2desc = iob->open_at (io, muri, R_PERM_R, 0664, n_vaddr);
	free (muri);
	if (!gotr2desc) {
		goto beach;
	}

	RIOMap *gotr2map = iob->map_get_at (io, n_vaddr);
	if (!gotr2map) {
		R_LOG_WARN ("no maps for 0x%"PFMT64x, n_vaddr);
		goto beach;
	}
	gotr2map->name = strdup (".got.r2");

	if (!(ret = RVecRBinReloc_new ())) {
		goto beach;
	}
	if (!(relocs_by_sym = ht_uu_new0 ())) {
		goto beach;
	}
	ut64 vaddr = n_vaddr;
	struct reloc_t **ext_reloc_iter;
	R_VEC_FOREACH (&ext_relocs, ext_reloc_iter) {
		reloc = *ext_reloc_iter;
		bool found = false;
		ut64 sym_addr = ht_uu_find (relocs_by_sym, reloc->ord, &found);
		const bool own_slot = !found || !sym_addr;
		if (own_slot) {
			sym_addr = vaddr;
		}
		// every reloc of a symbol patches to its slot, which is listed once, and
		// a failed patch leaves the slot unclaimed for the next reloc of it
		if (!_patch_reloc (mo, iob, reloc, sym_addr) || !own_slot) {
			continue;
		}
		ht_uu_insert (relocs_by_sym, reloc->ord, sym_addr);
		vaddr += cdsz;
		RBinImport *imp = import_from_name (b, (char*) reloc->name, mo->imports_by_name);
		if (R_LIKELY (imp)) {
			RBinReloc *ptr = RVecRBinReloc_emplace_back (ret);
			ptr->type = reloc->type;
			ptr->ntype = reloc->ntype;
			ptr->vaddr = sym_addr;
			ptr->import = r_bin_import_clone (imp);
		}
	}
	if (RVecRBinReloc_empty (ret)) {
		goto beach;
	}
	// this vector replaces the whole table, so it carries the load-time rows
	append_load_relocs (bf, obj, all_relocs, ret);
	ht_uu_free (relocs_by_sym);
	RVecExtReloc_fini (&ext_relocs);
	// io owns gotr2desc from here: its map serves the patched slots
	return ret;

beach:
	RVecExtReloc_fini (&ext_relocs);
	if (gotr2desc) {
		// open_at selected and mapped it, so close it and reselect the file
		iob->fd_close (io, gotr2desc->fd);
		iob->desc_use (io, curfd);
	}
	RVecRBinReloc_free (ret);
	ht_uu_free (relocs_by_sym);
	return NULL;
}

#define MACH0_SWIZZLE_DEFAULT_PAGE_SIZE 0x1000

static ut64 swizzle_max_fixup_page_size(struct MACH0_(obj_t) *obj) {
	ut64 chunk_capacity = MACH0_SWIZZLE_DEFAULT_PAGE_SIZE;
	if (!obj->chained_starts) {
		return chunk_capacity;
	}
	int i;
	int count = R_MIN (obj->nsegs, obj->segs_count);
	for (i = 0; i < count; i++) {
		struct r_dyld_chained_starts_in_segment *starts = obj->chained_starts[i];
		if (!starts || !starts->page_start || !starts->page_count) {
			continue;
		}
		ut64 page_size = starts->page_size? starts->page_size: MACH0_SWIZZLE_DEFAULT_PAGE_SIZE;
		chunk_capacity = R_MAX (chunk_capacity, page_size);
	}
	return chunk_capacity;
}

static bool flush_rebase_buffer_chunk(RFixupRebaseContext *ctx) {
	if (ctx->chunk_valid && ctx->chunk_dirty) {
		if (r_buf_write_at (ctx->obj->b, ctx->chunk_addr, ctx->chunk, ctx->chunk_size) < 1) {
			ctx->failed = true;
			return false;
		}
		ctx->chunk_dirty = false;
	}
	return true;
}

static ut8 *rebase_buffer_chunk_ptr(RFixupRebaseContext *ctx, ut64 in_buf, ut32 len) {
	if (len < 1 || in_buf >= ctx->size || len > ctx->size - in_buf) {
		ctx->failed = true;
		return NULL;
	}
	ut64 chunk_off = in_buf % ctx->chunk_capacity;
	ut64 chunk_addr = in_buf - chunk_off;
	if (len > ctx->chunk_capacity - chunk_off) {
		R_LOG_WARN ("chained fixup at 0x%"PFMT64x" straddles swizzle chunk boundary", in_buf);
		chunk_addr = in_buf;
		chunk_off = 0;
	}
	if (!ctx->chunk_valid || ctx->chunk_addr != chunk_addr) {
		if (!flush_rebase_buffer_chunk (ctx)) {
			return NULL;
		}
		if (!ctx->chunk) {
			ctx->chunk = malloc (ctx->chunk_capacity);
			if (!ctx->chunk) {
				ctx->failed = true;
				return NULL;
			}
		}
		ctx->chunk_addr = chunk_addr;
		ctx->chunk_size = R_MIN (ctx->chunk_capacity, ctx->size - chunk_addr);
		if (r_buf_read_at (ctx->obj->b, chunk_addr, ctx->chunk, ctx->chunk_size) != ctx->chunk_size) {
			ctx->failed = true;
			return NULL;
		}
		ctx->chunk_valid = true;
	}
	return ctx->chunk + chunk_off;
}

static RBuffer *rebase_buffer(struct MACH0_(obj_t) *obj) {
	R_RETURN_VAL_IF_FAIL (obj && obj->b, NULL);
	RFixupRebaseContext ctx = {0};
	RBuffer *nb = r_buf_new_with_cache (obj->b, false);
	if (!nb) {
		return obj->b;
	}
	RBuffer *ob = obj->b;
	obj->b = nb;
	ut64 count = r_buf_size (obj->b);
	ut64 off = 0;
	ctx.obj = obj;
	ctx.off = off;
	ctx.size = count;
	ctx.chunk_capacity = swizzle_max_fixup_page_size (obj);
	MACH0_(iterate_chained_fixups) (obj, off, off + count,
		R_FIXUP_EVENT_MASK_ALL, &rebase_buffer_callback2, &ctx);
	flush_rebase_buffer_chunk (&ctx);
	free (ctx.chunk);
	if (ctx.failed) {
		obj->b = ob;
		r_unref (nb);
		return ob;
	}
	obj->b = ob;
	return nb;
}

static void add_fixup(RVecRBinReloc *fixups, ut64 addr, ut64 value, ut32 psz) {
	if (!fixups) {
		return;
	}
	RBinReloc *r = RVecRBinReloc_emplace_back (fixups);
	r->type = psz == 4? R_BIN_RELOC_32: R_BIN_RELOC_64;
	r->vaddr = value;
	r->paddr = addr;
}

static bool rebase_buffer_callback2(void *context, RFixupEventDetails * event_details) {
	RFixupRebaseContext *ctx = context;
	struct MACH0_(obj_t) *obj = ctx->obj;
	const ut32 psz = event_details->ptr_size;
	ut64 in_buf = event_details->offset - ctx->off;
	if (psz != 4 && psz != 8) {
		R_LOG_WARN ("rebase_buffer_callback2: invalid ptr_size %u, skipping", psz);
		return false;
	}
	RVecRBinReloc *rflist = &obj->reloc_fixups;
	switch (event_details->type) {
	case R_FIXUP_EVENT_BIND:
	case R_FIXUP_EVENT_BIND_AUTH:
		{
			ut8 *data = rebase_buffer_chunk_ptr (ctx, in_buf, psz);
			if (!data) {
				return false;
			}
			memset (data, 0, psz);
			ctx->chunk_dirty = true;
			add_fixup (rflist, in_buf, 0, psz);
		}
		break;
	case R_FIXUP_EVENT_REBASE:
	case R_FIXUP_EVENT_REBASE_AUTH:
		{
			ut8 *data = rebase_buffer_chunk_ptr (ctx, in_buf, psz);
			if (!data) {
				return false;
			}
			ut64 v = event_details->ptr_value;
			add_fixup (rflist, in_buf, v, psz);
			r_write_ble (data, v, false, psz * 8);
			ctx->chunk_dirty = true;
		}
		break;
	default:
		R_LOG_ERROR ("Unexpected event while rebasing buffer");
		return false;
	}

	return true;
}

static RList *classes(RBinFile *bf) {
	// 8s / 16s
	return MACH0_(parse_classes) (bf, NULL);
}

static bool load_resources(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, false);
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	ut32 index = 0;
	int i;
	for (i = 0; i < mo->nsects; i++) {
		const struct MACH0_(section) *section = &mo->sects[i];
		if (!section->size || section->flags == S_ZEROFILL) {
			continue;
		}
		char raw_name[sizeof (section->sectname) + 1] = {0};
		memcpy (raw_name, section->sectname, sizeof (section->sectname));
		const char *type = NULL;
		const char *qualified_prefix = NULL;
		if (r_str_startswith (raw_name, "__info_plist")) {
			type = "plist";
			qualified_prefix = ".__TEXT.__info_plist";
		} else if (r_str_startswith (raw_name, "__launchd_plist")) {
			type = "launchd_plist";
			qualified_prefix = ".__TEXT.__launchd_plist";
		} else if (r_str_startswith (raw_name, "__entitlements")) {
			type = "entitlements";
			qualified_prefix = ".__TEXT.__entitlements";
		}
		if (!type) {
			continue;
		}
		char *name = MACH0_(section_name) (mo, i, NULL);
		if (!name) {
			return false;
		}
		if (!strstr (name, qualified_prefix)) {
			free (name);
			continue;
		}
		RBinResource *resource = RVecRBinResource_emplace_back (&bf->bo->resources_vec);
		if (!resource) {
			free (name);
			return false;
		}
		resource->name = name;
		resource->type = strdup (type);
		resource->paddr = (ut64)section->offset + bf->bo->boffset + bf->bo->loadaddr;
		resource->vaddr = section->addr;
		resource->size = section->size;
		resource->id = UT64_MAX;
		resource->index = index++;
		resource->type_id = UT32_MAX;
		resource->language_id = UT32_MAX;
		resource->named = true;
	}
	if (mo->cs_present && mo->cs_size) {
		RBinResource *resource = RVecRBinResource_emplace_back (&bf->bo->resources_vec);
		if (!resource) {
			return false;
		}
		resource->name = strdup ("CodeSignature");
		resource->type = strdup ("signature");
		resource->paddr = mo->cs_paddr + bf->bo->boffset + bf->bo->loadaddr;
		resource->vaddr = resource->paddr;
		resource->size = mo->cs_size;
		resource->id = UT64_MAX;
		resource->index = index++;
		resource->type_id = UT32_MAX;
		resource->language_id = UT32_MAX;
		resource->named = true;
		if (mo->cert_size) {
			resource = RVecRBinResource_emplace_back (&bf->bo->resources_vec);
			if (!resource) {
				return false;
			}
			resource->name = strdup ("Certificate");
			resource->type = strdup ("certificate");
			resource->paddr = mo->cert_paddr + bf->bo->boffset + bf->bo->loadaddr;
			resource->vaddr = resource->paddr;
			resource->size = mo->cert_size;
			resource->id = UT64_MAX;
			resource->index = index++;
			resource->type_id = UT32_MAX;
			resource->language_id = UT32_MAX;
			resource->named = true;
		}
	}
	return true;
}

static RBinAddr *binsym(RBinFile *bf, int sym) {
	if (sym != R_BIN_SYM_MAIN) {
		return NULL;
	}
	struct MACH0_(obj_t) *mo = R_UNWRAP3 (bf, bo, bin_obj);
	ut64 offset;
	ut64 addr = MACH0_(get_main) (mo, &offset);
	if (addr == UT64_MAX || !addr) {
		return NULL;
	}
	RBinAddr *ret = R_NEW0 (RBinAddr);
	ret->vaddr = addr;
	ret->paddr = (offset != UT64_MAX)? offset + bf->bo->boffset: UT64_MAX;
	return ret;
}

#if !R_BIN_MACH064

static bool check(RBinFile *bf, RBuffer *b) {
	if (r_buf_size (b) >= 4) {
		ut8 buf[4] = {0};
		if (r_buf_read_at (b, 0, buf, 4)) {
			if (!memcmp (buf, "\xce\xfa\xed\xfe", 4) ||
				!memcmp (buf, "\xfe\xed\xfa\xce", 4)) {
				return true;
			}
		}
	}
	return false;
}

static RBuffer *create(RBin *bin, const ut8 *code, int clen, const ut8 *data, int dlen, RBinArchOptions *opt) {
	const bool use_pagezero = true;
	const bool use_main = true;
	const bool use_dylinker = true;
	const bool use_libsystem = true;
	const bool use_linkedit = true;
	ut32 filesize, codeva, datava;
	ut32 ncmds, cmdsize, magiclen;
	ut32 p_codefsz = 0, p_codeva = 0, p_codesz = 0, p_codepa = 0;
	ut32 p_datafsz = 0, p_datava = 0, p_datasz = 0, p_datapa = 0;
	ut32 p_cmdsize = 0, p_entry = 0, p_tmp = 0;
	ut32 baddr = 0x1000;

	R_RETURN_VAL_IF_FAIL (bin && opt, NULL);

	bool is_arm = strstr (opt->arch, "arm");
	RBuffer *buf = r_buf_new ();
#ifndef R_BIN_MACH064
	if (opt->bits == 64) {
		R_LOG_TODO ("Please use mach064 instead of mach0");
		free (buf);
		return NULL;
	}
#endif

#define B(x,y) r_buf_append_bytes(buf,(const ut8*)(x),y)
#define D(x) r_buf_append_ut32(buf,x)
#define Z(x) r_buf_append_nbytes(buf,x)
#define W(x,y,z) r_buf_write_at(buf,x,(const ut8*)(y),z)
#define WZ(x,y) p_tmp=r_buf_size (buf);Z(x);W(p_tmp,y,strlen(y))

	/* MACH0 HEADER */
	B ("\xce\xfa\xed\xfe", 4); // header
// 64bit header	B ("\xce\xfa\xed\xfe", 4); // header
	if (is_arm) {
		D (12); // cpu type (arm)
		D (3); // subtype (all?)
	} else {
		/* x86-32 */
		D (7); // cpu type (x86)
// D(0x1000007); // x86-64
		D (3); // subtype (i386-all)
	}
	D (2); // filetype (executable)

	if (data && dlen > 0) {
		ncmds = 3;
		cmdsize = 0;
	} else {
		ncmds = 2;
		cmdsize = 0;
	}
	if (use_pagezero) {
		ncmds++;
	}
	if (use_dylinker) {
		ncmds++;
		if (use_linkedit) {
			ncmds += 3;
		}
		if (use_libsystem) {
			ncmds++;
		}
	}

	/* COMMANDS */
	D (ncmds); // ncmds
	p_cmdsize = r_buf_size (buf);
	D (-1); // cmdsize
	D (0); // flags
	// D (0x01200085); // alternative flags found in some a.out..
	magiclen = r_buf_size (buf);

	if (use_pagezero) {
		/* PAGEZERO */
		D (1);   // cmd.LC_SEGMENT
		D (56); // sizeof (cmd)
		WZ (16, "__PAGEZERO");
		D (0); // vmaddr
		D (0x00001000); // vmsize XXX
		D (0); // fileoff
		D (0); // filesize
		D (0); // maxprot
		D (0); // initprot
		D (0); // nsects
		D (0); // flags
	}

	/* TEXT SEGMENT */
	D (1);   // cmd.LC_SEGMENT
	D (124); // sizeof (cmd)
	WZ (16, "__TEXT");
	D (baddr); // vmaddr
	D (0x1000); // vmsize XXX
	D (0); // fileoff
	p_codefsz = r_buf_size (buf);
	D (-1); // filesize
	D (7); // maxprot
	D (5); // initprot
	D (1); // nsects
	D (0); // flags
	WZ (16, "__text");
	WZ (16, "__TEXT");
	p_codeva = r_buf_size (buf); // virtual address
	D (-1);
	p_codesz = r_buf_size (buf); // size of code (end-start)
	D (-1);
	p_codepa = r_buf_size (buf); // code - baddr
	D (-1); //_start-0x1000);
	D (0); // align // should be 2 for 64bit
	D (0); // reloff
	D (0); // nrelocs
	D (0); // flags
	D (0); // reserved
	D (0); // ??

	if (data && dlen > 0) {
		/* DATA SEGMENT */
		D (1); // cmd.LC_SEGMENT
		D (124); // sizeof (cmd)
		p_tmp = r_buf_size (buf);
		Z (16);
		W (p_tmp, "__TEXT", 6); // segment name
		D (0x2000); // vmaddr
		D (0x1000); // vmsize
		D (0); // fileoff
		p_datafsz = r_buf_size (buf);
		D (-1); // filesize
		D (6); // maxprot
		D (6); // initprot
		D (1); // nsects
		D (0); // flags

		WZ (16, "__data");
		WZ (16, "__DATA");

		p_datava = r_buf_size (buf);
		D (-1);
		p_datasz = r_buf_size (buf);
		D (-1);
		p_datapa = r_buf_size (buf);
		D (-1); //_start-0x1000);
		D (2); // align
		D (0); // reloff
		D (0); // nrelocs
		D (0); // flags
		D (0); // reserved
		D (0);
	}

	if (use_dylinker) {
		if (use_linkedit) {
			/* LINKEDIT */
			D (1);   // cmd.LC_SEGMENT
			D (56); // sizeof (cmd)
			WZ (16, "__LINKEDIT");
			D (0x3000); // vmaddr
			D (0x00001000); // vmsize XXX
			D (0x1000); // fileoff
			D (0); // filesize
			D (7); // maxprot
			D (1); // initprot
			D (0); // nsects
			D (0); // flags

			/* LC_SYMTAB */
			D (2); // cmd.LC_SYMTAB
			D (24); // sizeof (cmd)
			D (0x1000); // symtab offset
			D (0); // symtab size
			D (0x1000); // strtab offset
			D (0); // strtab size

			/* LC_DYSYMTAB */
			D (0xb); // cmd.LC_DYSYMTAB
			D (80); // sizeof (cmd)
			Z (18 * sizeof (ut32)); // empty
		}

		const char *dyld = "/usr/lib/dyld";
		const int dyld_len = strlen (dyld) + 1;
		D(0xe); /* LC_DYLINKER */
		D((4 * 3) + dyld_len);
		D(dyld_len - 2);
		WZ(dyld_len, dyld); // path

		if (use_libsystem) {
			/* add libSystem at least ... */
			const char *lib = "/usr/lib/libSystem.B.dylib";
			const int lib_len = strlen (lib) + 1;
			D (0xc); /* LC_LOAD_DYLIB */
			D (24 + lib_len); // cmdsize
			D (24); // offset where the lib string start
			D (0x2);
			D (0x1);
			D (0x1);
			WZ (lib_len, lib);
		}
	}

	if (use_main) {
		/* LC_MAIN */
		D (0x80000028);   // cmd.LC_MAIN
		D (24); // sizeof (cmd)
		D (baddr); // entryoff
		D (0); // stacksize
		D (0); // ???
		D (0); // ???
	} else {
		/* THREAD STATE */
		D (5); // LC_UNIXTHREAD
		D (80); // sizeof (cmd)
		if (is_arm) {
			/* arm */
			D (1); // i386-thread-state
			D (17); // thread-state-count
			p_entry = r_buf_size (buf) + (16 * sizeof (ut32));
			Z (17 * sizeof (ut32));
			// mach0-arm has one byte more
		} else {
			/* x86-32 */
			D (1); // i386-thread-state
			D (16); // thread-state-count
			p_entry = r_buf_size (buf) + (10 * sizeof (ut32));
			Z (16 * sizeof (ut32));
		}
	}

	/* padding to make mach_loader checks happy */
	/* binaries must be at least of 4KB :( not tiny anymore */
	WZ (4096 - r_buf_size (buf), "");

	cmdsize = r_buf_size (buf) - magiclen;
	codeva = r_buf_size (buf) + baddr;
	datava = r_buf_size (buf) + clen + baddr;
	if (p_entry != 0) {
		W (p_entry, &codeva, 4); // set PC
	}

	/* fill header variables */
	W (p_cmdsize, &cmdsize, 4);
	filesize = magiclen + cmdsize + clen + dlen;
	// TEXT SEGMENT should span the whole file //
	W (p_codefsz, &filesize, 4);
	W (p_codefsz - 8, &filesize, 4); // vmsize = filesize
	W (p_codeva, &codeva, 4);
	// clen = 4096;
	W (p_codesz, &clen, 4);
	p_tmp = codeva - baddr;
	W (p_codepa, &p_tmp, 4);

	B (code, clen);

	if (data && dlen > 0) {
		/* append data */
		W (p_datafsz, &filesize, 4);
		W (p_datava, &datava, 4);
		W (p_datasz, &dlen, 4);
		p_tmp = datava - baddr;
		W (p_datapa, &p_tmp, 4);
		B (data, dlen);
	}

	return buf;
}

static ut64 size(RBinFile *bf) {
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	ut64 off = 0;
	ut64 len = 0;
	int i;
	for (i = 0; i < mo->nsegs; i++) {
		const struct MACH0_(segment_command) *seg = &mo->segs[i];
		ut64 paddr = (ut64)seg->fileoff + bf->bo->boffset;
		if (seg->initprot && paddr > off) {
			off = paddr;
			len = seg->filesize;
		}
	}
	for (i = 0; i < mo->nsects; i++) {
		const struct MACH0_(section) *sect = &mo->sects[i];
		ut64 paddr = (ut64)sect->offset + bf->bo->boffset;
		if (paddr > off) {
			off = paddr;
			len = sect->flags == S_ZEROFILL? 0: sect->size;
		}
	}
	return off + len;
}

#endif

// walk the compact unwind LSDA index and parse each referenced exception region
static RVecRBinTrycatch *trycatch(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	RVecRBinTrycatch *result = &mo->trycatch;
	if (mo->trycatch_loaded) {
		return result;
	}
	mo->trycatch_loaded = true;
	RBinSection *section = NULL, *s;
	R_VEC_FOREACH (&bf->bo->sections_vec, s) {
		if (s->name && r_str_endswith (s->name, ".__unwind_info")) {
			section = s;
			break;
		}
	}
	if (!section || section->size < 28 || section->size > ST32_MAX) {
		return result;
	}
	// the section size comes from the header, make sure the file holds it before allocating
	const ut64 offset = r_bin_file_get_buffer_offset (bf, section->paddr);
	const ut64 bufsz = r_buf_size (bf->buf);
	if (offset > bufsz || section->size > bufsz - offset) {
		return result;
	}
	ut8 *bytes = malloc (section->size);
	if (!bytes || r_buf_read_at (bf->buf, offset, bytes, section->size) != section->size) {
		free (bytes);
		return result;
	}
	const bool be = mo->big_endian;
	ut32 version = r_read_ble32 (bytes, be);
	ut32 index_offset = r_read_ble32 (bytes + 20, be);
	ut32 index_count = r_read_ble32 (bytes + 24, be);
	if (version != 1 || index_count < 2 || index_count > section->size / 12
			|| index_offset > section->size - (index_count * 12)) {
		free (bytes);
		return result;
	}
	RBinLsdaParser *lp = r_bin_dwarf_lsda_new (bf, result);
	if (!lp) {
		free (bytes);
		return result;
	}
	const ut64 base = baddr (bf);
	// the index entries slice one sorted descriptor array, never walk back over it
	ut32 walked = 0;
	ut32 i;
	for (i = 0; i + 1 < index_count; i++) {
		const ut8 *index = bytes + index_offset + (i * 12);
		ut32 lsda_offset = r_read_ble32 (index + 8, be);
		ut32 next_lsda_offset = r_read_ble32 (index + 20, be);
		if (lsda_offset < walked || lsda_offset > next_lsda_offset || next_lsda_offset > section->size
				|| (next_lsda_offset - lsda_offset) % 8) {
			continue;
		}
		walked = next_lsda_offset;
		ut32 at;
		for (at = lsda_offset; at < next_lsda_offset; at += 8) {
			ut32 function_offset = r_read_ble32 (bytes + at, be);
			ut32 lsda = r_read_ble32 (bytes + at + 4, be);
			r_bin_dwarf_parse_lsda (lp, base + function_offset, base + lsda);
		}
	}
	r_bin_dwarf_lsda_free (lp);
	free (bytes);
	RVecRBinTrycatch_shrink_to_fit (result);
	return result;
}

static char *mach0_cmd(RBinFile *bf, const char *cmd) {
	struct MACH0_(obj_t) *mo = R_UNWRAP3 (bf, bo, bin_obj);
	if (!mo || !cmd) {
		return NULL;
	}
	if (!*cmd || *cmd == '?') {
		return strdup ("Usage: i:f[j]  # mach0 commands\n"
			"| i:f   list LC_FUNCTION_STARTS addresses (even with bin.unnamed=false)\n"
			"| i:fj  same, as a json array\n");
	}
	const bool json = !strcmp (cmd, "fj");
	if (!json && strcmp (cmd, "f")) {
		return NULL;
	}
	PJ *pj = json? pj_new (): NULL;
	RStrBuf *sb = json? NULL: r_strbuf_new ("");
	if (pj) {
		pj_a (pj);
	}
	ut64 addr = mo->baddr;
	const ut8 *p = mo->func_start;
	const ut8 *end = p? p + mo->func_size: NULL;
	while (p && p < end && *p) {
		ut64 delta = 0;
		const char *error = NULL;
		p = r_uleb128 (p, end - p, &delta, &error);
		if (error) {
			break;
		}
		addr += delta;
		if (pj) {
			pj_n (pj, addr);
		} else {
			r_strbuf_appendf (sb, "0x%08" PFMT64x "\n", addr);
		}
	}
	if (pj) {
		pj_end (pj);
		r_strbuf_free (sb);
		return pj_drain (pj);
	}
	return r_strbuf_drain (sb);
}

#if !R_BIN_MACH064

RBinPlugin r_bin_plugin_mach0 = {
	.meta = {
		.name = "mach0",
		.desc = "32bit Mach Objects",
		.author = "pancake",
		.license = "LGPL-3.0-only",
	},
	.get_sdb = &get_sdb,
	.load = &load,
	.destroy = &destroy,
	.check = &check,
	.baddr = &baddr,
	.binsym = &binsym,
	.entries = &entries,
	.signature = &entitlements,
	.load_resources = &load_resources,
	.sections_vec = &MACH0_(load_sections_vec),
	.symbols_vec = &symbols_vec,
	.imports_vec = &imports_vec,
	.size = &size,
	.info = &info,
	.header = MACH0_(mach_headerfields),
	.fields = MACH0_(mach_fields),
	.libs = &libs,
	.relocs = &relocs,
	.patch_relocs = &patch_relocs,
	.create = &create,
	.classes = &classes,
	.trycatch = &trycatch,
	.cmd = &mach0_cmd,
	.write = &r_bin_write_mach0,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_mach0,
	.version = R2_VERSION
};
#endif
#endif
