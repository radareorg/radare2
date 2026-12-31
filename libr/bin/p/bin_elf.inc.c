/* radare - LGPL - Copyright 2009-2025 - nibble, pancake, luctielen */

#define R_LOG_ORIGIN "bin.elf"

#include <r_lib.h>
#include <r_bin.h>
#include "../i/private.h"
#include "../format/go/go.h"
#include "elf/elf.h"
#include <sdb/ht_uu.h>

// Tag_CPU_arch and Tag_CPU_arch_profile, 0 where the attributes do not tell
typedef struct {
	ut64 arch;
	ut64 profile;
} ArmCpuAttrs;

static ArmCpuAttrs arm_cpu_attrs(ELFOBJ *eo);
static RBinInfo* info(RBinFile *bf);

static RList *maps(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo, NULL);
	return Elf_(get_maps)(bf->bo->bin_obj);
}

static char* regstate(RBinFile *bf) {
	ELFOBJ *eo = bf->bo->bin_obj;
	switch (eo->ehdr.e_machine) {
	case EM_ARM:
	case EM_AARCH64:
	case EM_386:
	case EM_X86_64:
		{
			int len = 0;
			ut8 *regs = Elf_(grab_regstate) (eo, &len);
			char *hexregs = (regs && len > 0) ? r_hex_bin2strdup (regs, len) : NULL;
			free (regs);
			return hexregs;
		}
	}
	char *machine = Elf_(get_machine_name) (eo);
	R_LOG_ERROR ("Cannot retrieve regstate on unsupported arch %s", machine);
	free (machine);
	return NULL;
}

static Sdb* get_sdb(RBinFile *bf) {
	ELFOBJ *eo = R_UNWRAP3 (bf, bo, bin_obj);
	return eo? eo->kv: NULL;
}

static bool load(RBinFile *bf, RBuffer *buf, ut64 loadaddr) {
	ELFOBJ *res = Elf_(new_buf) (buf, bf->user_baddr, bf->rbin->options.verbose, bf->inmem);
	if (res) {
		bf->inmem = res->inmem; // so a reload keeps the layout it settled on
	//	sdb_ns_set (sdb, "info", res->kv);
		res->limit = bf->rbin->options.limit;
		res->load_unnamed = bf->rbin->options.load_unnamed;
		if (res->ehdr.e_machine == EM_ARM) {
			const ArmCpuAttrs attrs = arm_cpu_attrs (res);
			res->arm_m_profile = attrs.profile == 'M';
			res->arm_arch = attrs.arch;
		}
		bf->bo->bin_obj = res;
		return true;
	}
	return false;
}

static void destroy(RBinFile *bf) {
	Elf_(free) ((ELFOBJ*)bf->bo->bin_obj);
}

static ut64 baddr(RBinFile *bf) {
	return Elf_(get_baddr) (bf->bo->bin_obj);
}

static RBinAddr* binsym(RBinFile *bf, int sym) {
	ELFOBJ* eo = bf->bo->bin_obj;
	RBinAddr *ret = NULL;
	ut64 addr = 0LL; // must be ut64_max

	switch (sym) {
	case R_BIN_SYM_ENTRY:
		addr = Elf_(get_entry_offset) (eo);
		break;
	case R_BIN_SYM_MAIN:
		addr = Elf_(get_main_offset) (eo);
		break;
	case R_BIN_SYM_INIT:
		addr = Elf_(get_init_offset) (eo);
		break;
	case R_BIN_SYM_FINI:
		addr = Elf_(get_fini_offset) (eo);
		break;
	}
	if (addr && addr != UT64_MAX && (ret = R_NEW0 (RBinAddr))) {
		bool is_arm = eo->ehdr.e_machine == EM_ARM;
		ret->paddr = addr;
		ret->vaddr = Elf_(p2v) (eo, addr);
		if (is_arm) {
			if (addr & 1) {
				ret->bits = 16;
				ret->vaddr--;
				ret->paddr--;
			}
		}
	}
	return ret;
}

static bool sections_vec(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo, false);
	ELFOBJ *eo = bf->bo->bin_obj;
	const RVecRBinSection *sections = eo? Elf_(load_sections) (bf, eo): NULL;
	if (!sections) {
		return false;
	}
	RVecRBinSection *dst_sections = &bf->bo->sections_vec;
	RVecRBinSection_clear (dst_sections);
	if (!RVecRBinSection_reserve (dst_sections, RVecRBinSection_length (sections))) {
		return false;
	}
	RBinSection *section;
	R_VEC_FOREACH (sections, section) {
		RBinSection *dst = RVecRBinSection_emplace_back (dst_sections);
		*dst = *section;
		dst->name = section->name? strdup (section->name): NULL;
		dst->format = section->format? strdup (section->format): NULL;
	}
	return true;
}

static inline bool reloc_uses_section_symtab(ELFOBJ *eo, const RBinElfReloc *rel) {
	return eo->section_symbols_by_ord && rel->uses_section_symtab;
}

static inline RBinSymbol *reloc_symbol(ELFOBJ *eo, const RBinElfReloc *rel) {
	const bool section = reloc_uses_section_symtab (eo, rel);
	RBinSymbol **symbols = section? eo->section_symbols_by_ord: eo->symbols_by_ord;
	const size_t size = section? eo->section_symbols_by_ord_size: eo->symbols_by_ord_size;
	return rel->sym && rel->sym < size? symbols[rel->sym]: NULL;
}

static inline bool reloc_is_import(ELFOBJ *eo, const RBinElfReloc *rel) {
	return !reloc_uses_section_symtab (eo, rel) && rel->sym && rel->sym < eo->imports_by_ord_size && eo->imports_by_ord[rel->sym];
}

// a common symbol has no address until link time, so it gets a slot too
static inline const RBinElfSpecialSym *special_sym(ELFOBJ *eo, const RBinElfReloc *rel) {
	HtUP *special = reloc_uses_section_symtab (eo, rel)? eo->section_special_by_ord: eo->special_by_ord;
	return special? ht_up_find (special, rel->sym, NULL): NULL;
}

static inline bool reloc_has_slot(ELFOBJ *eo, const RBinElfReloc *rel, const RBinElfSpecialSym *ss) {
	return reloc_is_import (eo, rel) || (ss && ss->common);
}

// a tls symbol's value is an offset in the thread block, not an address
static inline bool reloc_sym_is_tls(ELFOBJ *eo, const RBinElfReloc *rel) {
	const RBinSymbol *sym = reloc_symbol (eo, rel);
	const char *type = sym? sym->type: reloc_is_import (eo, rel)? eo->imports_by_ord[rel->sym]->type: NULL;
	return type && !strcmp (type, R_BIN_TYPE_TLS_STR);
}

// arches whose _patch_reloc points a code site at its slot
static inline bool patch_redirects_code(ut16 e_machine) {
	switch (e_machine) {
	case EM_ARM:
	case EM_AARCH64:
	case EM_PPC64:
	case EM_386:
	case EM_X86_64:
	case EM_BPF:
	case EM_SBPF:
		return true;
	}
	return false;
}

#ifndef R_BIN_CGC
#include "../format/swift/swift.h"

// glue for the shared swift5 metadata walker in format/swift/swift.c

typedef struct {
	RBinFile *bf;
	ELFOBJ *eo;
	HtUP *relocs_ht; // rva -> RBinElfReloc*
} SwiftElfCtx;

static int swift_elf_read_at(void *user, ut64 va, ut8 *buf, int len) {
	SwiftElfCtx *ctx = user;
	const ut64 pa = Elf_(v2p) (ctx->eo, va);
	if (pa == UT64_MAX) {
		return 0;
	}
	return r_buf_read_at (ctx->bf->buf, pa, buf, len);
}

static char *swift_elf_slot(void *user, ut64 va, ut64 *target) {
	SwiftElfCtx *ctx = user;
	ELFOBJ *eo = ctx->eo;
	RBinElfReloc *rel = ctx->relocs_ht? ht_up_find (ctx->relocs_ht, va, NULL): NULL;
	if (rel) {
		if (rel->sym > 0) {
			if (reloc_is_import (eo, rel)) {
				return strdup (r_bin_name_tostring2 (eo->imports_by_ord[rel->sym]->name, 'o'));
			}
			RBinSymbol *sym = reloc_symbol (eo, rel);
			if (sym) {
				return strdup (r_bin_name_tostring2 (sym->name, 'o'));
			}
		}
		if (rel->laddr) {
			*target = rel->laddr + rel->addend;
		} else if (rel->addend > 0) {
			*target = rel->addend;
		}
		return NULL;
	}
	ut8 b[sizeof (Elf_(Addr))] = {0};
	if (swift_elf_read_at (user, va, b, sizeof (b)) == (int)sizeof (b)) {
		const ut64 v = r_read_ble (b, eo->endian, 8 * sizeof (Elf_(Addr)));
		if (v) {
			*target = v;
		}
	}
	return NULL;
}

static RList *swift_classes(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	ELFOBJ *eo = bf->bo->bin_obj;
	const RVecRBinSection *sections = Elf_(load_sections) (bf, eo);
	if (!sections) {
		return NULL;
	}
	ut64 types_va = 0, protos_va = 0;
	ut64 types_size = 0, protos_size = 0;
	RBinSection *s;
	R_VEC_FOREACH (sections, s) {
		if (!s->name) {
			continue;
		}
		// sh_size is the walker's loop bound, only trust what the file backs
		if (!eo->inmem && (s->paddr > eo->size || s->size > eo->size - s->paddr)) {
			continue;
		}
		if (strstr (s->name, "swift5_type_metadata")) {
			types_va = s->vaddr;
			types_size = s->size;
		} else if (strstr (s->name, "swift5_protocols")) {
			protos_va = s->vaddr;
			protos_size = s->size;
		}
	}
	if (!types_va || !types_size) {
		return NULL;
	}
	SwiftElfCtx ctx = { .bf = bf, .eo = eo, .relocs_ht = ht_up_new0 () };
	Elf_(load_imports_vec) (eo); // fill imports_by_ord for reloc symbol names
	const RVecRBinElfReloc *relocs = Elf_(load_relocs) (eo);
	if (relocs) {
		RBinElfReloc *r;
		R_VEC_FOREACH (relocs, r) {
			ht_up_insert (ctx.relocs_ht, r->rva, r);
		}
	}
	RList *ret = r_list_newf ((RListFree)r_bin_class_free);
	RBinSwiftLoader ld = {
		.bf = bf,
		.user = &ctx,
		.read_at = swift_elf_read_at,
		.slot = swift_elf_slot,
		.symbols = Elf_(load_symbols_vec) (bf, eo),
	};
	const int limit = bf->rbin? bf->rbin->options.limit: 0;
	r_bin_swift_load_classes (&ld, ret, types_va, types_size, protos_va, protos_size, limit);
	ht_up_free (ctx.relocs_ht);
	if (r_list_empty (ret)) {
		r_list_free (ret);
		return NULL;
	}
	return ret;
}
#endif

#ifndef R_BIN_CGC
static bool load_resources(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, false);
	return Elf_(load_gresources) (bf, bf->bo->bin_obj, &bf->bo->resources_vec);
}
#endif

static RBinAddr* newEntry(RBinFile *bf, ut64 hpaddr, ut64 hvaddr, ut64 vaddr, int type, int bits) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);

	RBinAddr *ptr = R_NEW0 (RBinAddr);
	ELFOBJ *eo = bf->bo->bin_obj;
	ut64 paddr = Elf_(v2p) (eo, vaddr);
	ptr->paddr = (paddr != UT64_MAX) ? paddr : 0;
	ptr->vaddr = vaddr;
	ptr->hpaddr = hpaddr;
	ptr->hvaddr = hvaddr;
	ptr->bits = bits;
	ptr->type = type;
	// realign due to thumb
	if (bits == 16 && ptr->vaddr & 1) {
		if (ptr->paddr > 0) {
			ptr->paddr--;
		}
		ptr->vaddr--;
	}
	return ptr;
}

static void process_constructors(RBinFile *bf, RList *ret, int bits) {
	const RVecRBinSection *secs = Elf_(load_sections) (bf, bf->bo->bin_obj);
	if (!secs) {
		return;
	}
	const bool be = Elf_(is_big_endian) (bf->bo->bin_obj);
	RBinSection *sec;
	R_VEC_FOREACH (secs, sec) {
		if (sec->size > ALLOC_SIZE_LIMIT) {
			continue;
		}

		const char *sec_name = sec->name;
		int type = -1;
		if (*sec_name == '.') {
			if (!strcmp (sec_name, ".fini_array")) {
				type = R_BIN_ENTRY_TYPE_FINI;
			} else if (!strcmp (sec_name, ".init_array")) {
				type = R_BIN_ENTRY_TYPE_INIT;
			} else if (!strcmp (sec_name, ".preinit_array")) {
				type = R_BIN_ENTRY_TYPE_PREINIT;
			}
		}
		if (type == -1) {
			continue;
		}
		ut8 *buf = calloc (sec->size, 1);
		if (!buf) {
			continue;
		}

		st64 size = r_buf_read_at (bf->buf, sec->paddr, buf, sec->size);
		if (size <= 0) {
			free (buf);
			continue;
		}
		if (size < sec->size) {
			R_LOG_WARN ("unexpected section size");
		}
		const ut64 len = R_MIN ((ut64)size, sec->size);
		const ut64 ptrsize = bits == 32? 4: 8;
		const ut64 ptrmax = ptrsize == 4? UT32_MAX: UT64_MAX;
		ut64 i;
		for (i = 0; i + ptrsize <= len; i += ptrsize) {
			ut64 addr = ptrsize == 4? r_read_ble32 (buf + i, be): r_read_ble64 (buf + i, be);
			if (addr && addr != ptrmax) {
				r_list_append (ret, newEntry (bf, sec->paddr + i, sec->vaddr + i, addr, type, bits));
			}
		}
		free (buf);
	}
}

static bool is_library_without_entrypoint(ELFOBJ *eo) {
	if (!eo || eo->ehdr.e_type != ET_DYN || eo->ehdr.e_entry || !eo->phdr) {
		return false;
	}
	size_t i;
	for (i = 0; i < eo->phnum; i++) {
		if (eo->phdr[i].p_type == PT_INTERP) {
			return false;
		}
	}
	return true;
}

// a debuginfo file keeps e_entry over a NOBITS .text that its segment loads without file bytes
static bool is_in_load_memory(ELFOBJ *eo, ut64 vaddr) {
	size_t i;
	for (i = 0; eo->phdr && i < eo->phnum; i++) {
		const Elf_(Phdr) *p = &eo->phdr[i];
		if (p->p_type == PT_LOAD && vaddr >= p->p_vaddr && vaddr - p->p_vaddr < p->p_memsz) {
			return true;
		}
	}
	return false;
}

static RList* entries(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);

	RList *ret = r_list_newf ((RListFree)free);
	if (!ret) {
		return NULL;
	}

	ELFOBJ* eo = bf->bo->bin_obj;
	ut64 paddr = Elf_(get_entry_offset) (eo);
	const ut64 e_entry = Elf_(get_entry_vaddr) (eo);
	const bool unbacked = paddr == UT64_MAX && e_entry && Elf_(is_executable) (eo)
		&& is_in_load_memory (eo, e_entry);
	if (paddr != UT64_MAX || unbacked) {
		RBinAddr *ptr = R_NEW0 (RBinAddr);

		ptr->paddr = paddr;
		ptr->vaddr = unbacked? e_entry: Elf_(p2v) (eo, ptr->paddr);
		ptr->hpaddr = 0x18;  // e_entry offset in ELF header
		ptr->hvaddr = UT64_MAX; // 0x18 + baddr (bf);

		if (ptr->vaddr != (ut64)eo->ehdr.e_entry && Elf_(is_executable) (eo) &&
				!is_library_without_entrypoint (eo)) {
			R_LOG_ERROR ("Cannot determine entrypoint, using 0x%08" PFMT64x, ptr->vaddr);
		}

		ptr->hvaddr = Elf_(p2v) (eo, ptr->hpaddr);

		if (eo->ehdr.e_machine == EM_ARM) {
			int bin_bits = Elf_(get_bits) (eo);
			if (bin_bits != 64) {
				ptr->bits = eo->arm_m_profile? 16: 32;
				if (ptr->vaddr & 1) {
					ptr->vaddr--;
					ptr->bits = 16;
				}
				if (ptr->paddr != UT64_MAX && (ptr->paddr & 1)) {
					ptr->paddr--;
					ptr->bits = 16;
				}
			}
		}
		r_list_append (ret, ptr);
	}

	// add entrypoint for jni libraries
	// NOTE: this is slow, we shouldnt find for java constructors here
	// a stripped binary has no symbols, but its constructors are still entries
	RVecRBinElfSymbol *symbols = Elf_(load_symbols) (eo)? eo->g_symbols_vec: NULL;
	if (symbols) {
		RBinElfSymbol *symbol;
		R_VEC_FOREACH (symbols, symbol) {
			// why?
			if (!r_str_startswith (symbol->name, "Java")) {
				continue;
			}
			if (!r_str_endswith (symbol->name, "_init")) {
				continue;
			}
			RBinAddr *ptr = R_NEW0 (RBinAddr);
			ptr->paddr = symbol->offset;
			ptr->vaddr = Elf_(p2v) (eo, ptr->paddr);
			ptr->hpaddr = UT64_MAX;
			ptr->type = R_BIN_ENTRY_TYPE_INIT;
			r_list_append (ret, ptr);
			break;
		}
	}

	const int bin_bits = Elf_(get_bits) (eo);
	process_constructors (bf, ret, bin_bits < 32 ? 32: bin_bits);
	RListIter *iter, *iter2;
	RBinAddr *init, *entry;
	r_list_foreach (eo->inits, iter, init) {
		bool is_new_symbol = true;
		// Array entries retain the Thumb bit cleared from direct hooks.
		const bool thumb = init->bits == 16 && eo->ehdr.e_machine == EM_ARM;
		r_list_foreach (ret, iter2, entry) {
			if (init->type == entry->type && (init->paddr == entry->paddr
					|| (thumb && entry->vaddr == (init->vaddr | 1)))) {
				is_new_symbol = false;
				break;
			}
		}
		if (is_new_symbol) {
			r_list_append (ret, r_mem_dup (init, sizeof (RBinAddr)));
		}
	}
	return ret;
}

static ut64 go_elf_v2p(void *user, ut64 va) {
	return Elf_(v2p) ((ELFOBJ *)user, va);
}

// fill bf->bo->symbols_vec (RBinSymbol) with the processed contents of eo->g_symbols_vec (RBinElfSymbol)
static bool symbols_vec(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, false);
	if (!RVecRBinSymbol_empty (&bf->bo->symbols_vec)) {
		return true;
	}
	ELFOBJ *eo = bf->bo->bin_obj;
	RVecRBinSymbol *symbols = Elf_(load_symbols_vec) (bf, eo);
	if (symbols) {
		// Transfer ownership: swap vectors and reset source
		bf->bo->symbols_vec = eo->symbols_cache;
		RVecRBinSymbol_init (&eo->symbols_cache);
		eo->symbols_cached = false;

		// Also add PLT entries from imports
		RVecRBinSymbol *plt_symbols = Elf_(load_plt_symbols_vec) (bf, eo);
		if (plt_symbols && !RVecRBinSymbol_empty (plt_symbols)) {
			RBinSymbol *sym;
			R_VEC_FOREACH (plt_symbols, sym) {
				RVecRBinSymbol_push_back (&bf->bo->symbols_vec, sym);
			}
			free (eo->plt_symbols_cache._start);
			RVecRBinSymbol_init (&eo->plt_symbols_cache);
			eo->plt_symbols_cached = false;
		}
	}
	const RVecRBinSection *sections = Elf_(load_sections) (bf, eo);
	if (sections) {
		RBinGoLoader ld = {
			.bf = bf,
			.sections = sections,
			.user = eo,
			.big_endian = eo->endian,
			.v2p = go_elf_v2p,
		};
		r_bin_go_load_symbols (&ld, &bf->bo->symbols_vec);
	}
	return symbols != NULL || !RVecRBinSymbol_empty (&bf->bo->symbols_vec);
}

static bool imports_vec(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo, false);
	if (!RVecRBinImport_empty (&bf->bo->imports_vec)) {
		return true;
	}
	ELFOBJ *eo = bf->bo->bin_obj;
	if (!Elf_(load_imports_vec) (eo)) {
		return false;
	}
	// Transfer ownership: swap vectors and reset source
	bf->bo->imports_vec = eo->imports_cache;
	RVecRBinImport_init (&eo->imports_cache);
	eo->imports_cached = false;
	return true;
}

static RList* libs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);

	RList *ret = r_list_newf (free);
	if (!ret) {
		return NULL;
	}

	// No leak, libs is automatically freed when r_bin_elf_free is called
	const RVecRBinElfLib *libs = Elf_(load_libs) (bf->bo->bin_obj);
	if (libs) {
		RBinElfLib *lib;
		R_VEC_FOREACH (libs, lib) {
			r_list_append (ret, strdup (lib->name));
		}
	}
	return ret;
}

// the relocations that create a GOT or PLT cell, as opposed to the data words that hold a symbol
static bool reloc_is_slot_type(ut16 machine, ut32 type) {
	switch (machine) {
	case EM_386:
		return type == R_386_GLOB_DAT || type == R_386_JMP_SLOT;
	case EM_X86_64:
		return type == R_X86_64_GLOB_DAT || type == R_X86_64_JUMP_SLOT;
	case EM_ARM:
		return type == R_ARM_GLOB_DAT || type == R_ARM_JUMP_SLOT;
	case EM_AARCH64:
		return type == R_AARCH64_GLOB_DAT || type == R_AARCH64_JUMP_SLOT;
	case EM_PPC:
	case EM_PPC64:
		return type == R_PPC_GLOB_DAT || type == R_PPC_JMP_SLOT;
	case EM_S390:
		return type == R_390_GLOB_DAT || type == R_390_JMP_SLOT;
	case EM_SPARC:
	case EM_SPARC32PLUS:
	case EM_SPARCV9:
		return type == R_SPARC_GLOB_DAT || type == R_SPARC_JMP_SLOT;
	case EM_MIPS:
		return type == R_MIPS_GLOB_DAT || type == R_MIPS_JUMP_SLOT;
	case EM_RISCV:
		return type == R_RISCV_JUMP_SLOT;
	case EM_VAX:
		// R_VAX_GLOB_DAT and R_VAX_JMP_SLOT, the numbers come from the psABI
		return type == 20 || type == 21;
	}
	return false;
}

// appends the converted reloc to `out` and returns it, or NULL if unsupported
static RBinReloc *reloc_convert(ELFOBJ* eo, RBinElfReloc *rel, ut64 got_addr, RVecRBinReloc *out) {
	R_RETURN_VAL_IF_FAIL (eo && rel, NULL);
	ut64 B = eo->baddr;
	ut64 P = rel->rva; // rva has taken baddr into account

	RBinReloc *r = RVecRBinReloc_emplace_back (out);
	r->ntype = rel->type;
	r->addend = rel->addend;
	r->vaddr = rel->rva;
	r->paddr = rel->offset;
	r->laddr = rel->laddr;
	r->is_slot = reloc_is_slot_type (eo->ehdr.e_machine, rel->type);

	// Special handling for CREL relocations
	if (rel->mode == DT_CREL) {
		if (eo->ehdr.e_machine == EM_X86_64 || eo->ehdr.e_machine == EM_AARCH64) {
			r->type = R_BIN_RELOC_64;
		} else if (eo->ehdr.e_machine == EM_386 || eo->ehdr.e_machine == EM_ARM) {
			r->type = R_BIN_RELOC_32;
		} else {
			r->type = R_BIN_RELOC_64;
		}
		r->additive = !rel->implicit_addend;
	}
	if (reloc_is_import (eo, rel)) {
		r->import = r_bin_import_clone (eo->imports_by_ord[rel->sym]);
	} else if (reloc_symbol (eo, rel)) {
		r->symbol = reloc_symbol (eo, rel);
	}

	ut64 sym_vaddr = r->symbol ? r->symbol->vaddr : (rel->sym ? rel->rva : 0);

	#define SET(T) r->type = R_BIN_RELOC_ ## T; r->additive = 0; return r
	#define SETA(T) do { r->type = R_BIN_RELOC_ ## T; r->additive = !rel->implicit_addend; return r; } while (0)
	#define SETP() do { if (sizeof (Elf_(Addr)) == 4) { SET (32); } SET (64); } while (0)
	#define SETAP() do { if (sizeof (Elf_(Addr)) == 4) { SETA (32); } SETA (64); } while (0)
	#define ADD(T, A) do { st32 _tmp; if (!r_add_overflow_st32 (r->addend, A, &_tmp)) { r->addend = _tmp; } SETA (T); } while (0)

	// Early return if it's a CREL relocation - it was already set up in the initialization above
	if (rel->mode == DT_CREL) {
		if (r->symbol || r->import) {
			return r;
		}
		// Default CREL handling based on machine type
		switch (eo->ehdr.e_machine) {
		case EM_X86_64:
		case EM_AARCH64:
			ADD(64, 0);
		case EM_386:
		case EM_ARM:
			ADD(32, 0);
		default:
			ADD(64, 0);
		}
	}

	switch (eo->ehdr.e_machine) {
	case EM_CUDA:
		/* CUDA's standard ELF relocation is a 64-bit absolute reference. */
		if (rel->type == 2) {
			ADD (64, 0);
		}
		break;
	case EM_S390:
		r->type = (sizeof (Elf_(Addr)) == 4)? R_BIN_RELOC_32: R_BIN_RELOC_64;
		switch (rel->type) {
		case R_390_GLOB_DAT: // globals
		case R_390_JMP_SLOT:
			r->additive = 0;
			return r;
		case R_390_32: SETA (32);
		case R_390_64: SETA (64);
		case R_390_RELATIVE:
			r->additive = !rel->implicit_addend;
			return r;
		default:
			R_LOG_WARN ("Unsupported reloc type %d for s390", rel->type);
			break;
		}
		break;
	case EM_386: switch (rel->type) {
		case R_386_NONE:     break; // malloc then free. meh. then again, there's no real world use for _NONE.
		case R_386_32:       ADD(32, 0); break;
		case R_386_PC32:     ADD(32,-(st64)P); break;
		case R_386_GLOB_DAT: SET(32); break;
		case R_386_JMP_SLOT: SET(32); break;
		case R_386_RELATIVE: SETA(32); break;
		case R_386_GOTOFF:   ADD(32, -(st64)got_addr); break;
		case R_386_GOTPC:    ADD(32, got_addr - P); break;
		case R_386_16:       ADD(16, 0); break;
		case R_386_PC16:     ADD(16,-(st64)P); break;
		case R_386_8:        ADD(8,  0); break;
		case R_386_PC8:      ADD(8, -(st64)P); break;
		case R_386_COPY:     ADD(32, 0); break; // XXX: copy symbol at runtime
		// tls slots hold an offset or a module id, filled in at load time
		case R_386_TLS_TPOFF:    ADD(32, 0); break;
		case R_386_TLS_TPOFF32:  ADD(32, 0); break;
		case R_386_TLS_DTPMOD32: ADD(32, 0); break;
		case R_386_TLS_DTPOFF32: ADD(32, 0); break;
		case R_386_IRELATIVE:
			r->is_ifunc = true;
			SET (32);
			break;
		default:
			R_LOG_WARN ("Unsupported reloc type %d for x86-32", rel->type);
			break;
		}
		break;
	case EM_X86_64: switch (rel->type) {
		case R_X86_64_NONE:      break; // malloc then free. meh. then again, there's no real world use for _NONE.
		case R_X86_64_64:        ADD(64, 0); break;
		case R_X86_64_PLT32:     ADD(32,-(st64)P /* +L */); break;
		case R_X86_64_GOT32:     ADD(32, got_addr); break;
		case R_X86_64_PC32:      ADD(32,-(st64)P); break;
		case R_X86_64_GLOB_DAT:  r->vaddr -= rel->sto; SETP (); break;
		case R_X86_64_JUMP_SLOT: r->vaddr -= rel->sto; SETP (); break;
		case R_X86_64_RELATIVE:  SETAP (); break;
		case R_X86_64_32:        ADD(32, 0); break;
		case R_X86_64_32S:       ADD(32, 0); break;
		case R_X86_64_16:        ADD(16, 0); break;
		case R_X86_64_PC16:      ADD(16,-(st64)P); break;
		case R_X86_64_8:         ADD(8,  0); break;
		case R_X86_64_PC8:       ADD(8, -(st64)P); break;
		case R_X86_64_GOTPCREL:  ADD(64, got_addr - P); break;
		// the relaxed forms write a 32-bit pc-relative offset to the got slot
		case R_X86_64_GOTPCRELX:
		case R_X86_64_REX_GOTPCRELX: ADD(32, got_addr - P); break;
		case R_X86_64_COPY:      ADD(64, 0); break; // XXX: copy symbol at runtime
		case R_X86_64_IRELATIVE: r->is_ifunc = true; SETP (); break;
		case R_X86_64_TPOFF64:   ADD(64, 0); break;
		case R_X86_64_DTPMOD64:  ADD(64, 0); break; // id of module containing symbol (keep it as zero)
		case R_X86_64_DTPOFF64:  ADD(64, 0); break; // offset inside module's tls
		// case 1027: // this is aarc64_relative, if this appears here we are mixing x64 and arm64 reloc types
		default:
			R_LOG_WARN ("Unsupported reloc type %d for x64", rel->type);
			break;
		}
		break;
	case EM_ARM:
		switch (rel->type) {
		case R_ARM_NONE:             break;
		case R_ARM_ABS32:            ADD(32, 0); break;
		case R_ARM_REL32:            ADD(32,-(st64)P); break;
		case R_ARM_ABS16:            ADD(16, 0); break;
		case R_ARM_ABS8:             ADD(8,  0); break;
		case R_ARM_SBREL32:          ADD(32, -(st64)B); break;
		case R_ARM_GLOB_DAT:         ADD(32, 0); break;
		case R_ARM_JUMP_SLOT:        ADD(32, 0); break;
		case R_ARM_COPY:             ADD(32, 0); break; // copy symbol at runtime
		case R_ARM_RELATIVE:         SETA(32); break;
		case R_ARM_GOTOFF:           ADD(32,-(st64)got_addr); break;
		case R_ARM_GOTPC:            ADD(32, got_addr - P); break;
		case R_ARM_CALL:             ADD(24, -(st64)P); break;
		case R_ARM_JUMP24:           ADD(24, -(st64)P); break;
		case R_ARM_THM_JUMP24:       ADD(24, -(st64)P); break;
		case R_ARM_PREL31:           ADD(32, -(st64)P); break;
		case R_ARM_MOVW_PREL_NC:     ADD(16, -(st64)P); break;
		case R_ARM_MOVT_PREL:        ADD(32, -(st64)P); break;
		case R_ARM_THM_MOVW_PREL_NC: ADD(16, -(st64)P); break;
		case R_ARM_REL32_NOI:        ADD(32, -(st64)P); break;
		case R_ARM_ABS32_NOI:        ADD(32, 0); break;
		case R_ARM_ALU_PC_G0_NC:     ADD(32, -(st64)P); break;
		case R_ARM_ALU_PC_G0:        ADD(32, -(st64)P); break;
		case R_ARM_ALU_PC_G1_NC:     ADD(32, -(st64)P); break;
		case R_ARM_ALU_PC_G1:        ADD(32, -(st64)P); break;
		case R_ARM_ALU_PC_G2:        ADD(32, -(st64)P); break;
		case R_ARM_LDR_PC_G1:        ADD(32, -(st64)P); break;
		case R_ARM_LDR_PC_G2:        ADD(32, -(st64)P); break;
		case R_ARM_LDRS_PC_G0:       ADD(32, -(st64)P); break;
		case R_ARM_LDRS_PC_G1:       ADD(32, -(st64)P); break;
		case R_ARM_LDRS_PC_G2:       ADD(32, -(st64)P); break;
		case R_ARM_LDC_PC_G0:        ADD(32, -(st64)P); break;
		case R_ARM_LDC_PC_G1:        ADD(32, -(st64)P); break;
		case R_ARM_LDC_PC_G2:        ADD(32, -(st64)P); break;
		default: ADD(32, got_addr); break; // reg relocations
		}
		break;
	case EM_RISCV:
		switch (rel->type) {
		case R_RISCV_NONE: break;
		case R_RISCV_64: ADD(64, 0); break;
		case R_RISCV_JUMP_SLOT: ADD(64, 0); break;
		case R_RISCV_RELATIVE: SETA(64); break;
		default: ADD(64, got_addr); break; // reg relocations
		}
		break;
	case EM_AARCH64: switch (rel->type) {
		case R_AARCH64_NONE: break;
		case R_AARCH64_GLOB_DAT: SETP (); break;
		case R_AARCH64_JUMP_SLOT: SETP (); break;
		case R_AARCH64_COPY: ADD (64, 0); break; // copy symbol at runtime
		case R_AARCH64_RELATIVE: SETAP (); break;
		case R_AARCH64_IRELATIVE: r->is_ifunc = true; SETP (); break;
		// data references
		case R_AARCH64_PREL16: ADD (16, 0); break;
		case R_AARCH64_PREL32: ADD (32, 0); break;
		case R_AARCH64_PREL64:
			r->addend = (st64) sym_vaddr + rel->addend - rel->rva;
			SET (64);
		case R_AARCH64_ABS64: ADD (64, 0); break;
		case R_AARCH64_ABS32: ADD (32, 0); break;
		case R_AARCH64_ABS16: ADD (16, 0); break;
		// instructions
		case R_AARCH64_ADR_PREL_PG_HI21:
		case R_AARCH64_ADR_PREL_PG_HI21_NC:
		case R_AARCH64_ADD_ABS_LO12_NC:
		case R_AARCH64_LDST8_ABS_LO12_NC:
		case R_AARCH64_LDST16_ABS_LO12_NC:
		case R_AARCH64_LDST32_ABS_LO12_NC:
		case R_AARCH64_LDST64_ABS_LO12_NC:
		case R_AARCH64_LDST128_ABS_LO12_NC:
		case R_AARCH64_ADR_PREL_LO21:
		case R_AARCH64_LD_PREL_LO19:
		case R_AARCH64_GOT_LD_PREL19:
		case R_AARCH64_ADR_GOT_PAGE:
		case R_AARCH64_LD64_GOT_LO12_NC:
		case R_AARCH64_TSTBR14:
		case R_AARCH64_CONDBR19:
		// a type patched here but unconverted aliases onto the next import slot
		case R_AARCH64_JUMP26:
		case R_AARCH64_CALL26:
			ADD (32, 0);
			break;
		case R_AARCH64_MOVW_UABS_G0:
		case R_AARCH64_MOVW_UABS_G0_NC:
			r->addend = sym_vaddr & 0xFFFF;
			SET (16);
		case R_AARCH64_MOVW_UABS_G1:
		case R_AARCH64_MOVW_UABS_G1_NC:
			r->addend = (sym_vaddr >> 16) & 0xFFFF;
			SET (16);
		case R_AARCH64_MOVW_UABS_G2:
		case R_AARCH64_MOVW_UABS_G2_NC:
			r->addend = (sym_vaddr >> 32) & 0xFFFF;
			SET (16);
		case R_AARCH64_MOVW_UABS_G3:
			r->addend = (sym_vaddr >> 48) & 0xFFFF;
			SET (16);
#if 0
		case R_AARCH64_TLS_TPREL64:
			r->type = R_BIN_RELOC_TLS;
			SET(64);
			break;
#endif
#if 0
/* Instructions. */
#define R_AARCH64_MOVW_SABS_G0		270
#define R_AARCH64_MOVW_SABS_G1		271
#define R_AARCH64_MOVW_SABS_G2		272

#define R_AARCH64_LD_PREL_LO19		273
#define R_AARCH64_ADR_PREL_LO21		274
#define R_AARCH64_ADR_PREL_PG_HI21	275
#define R_AARCH64_ADR_PREL_PG_HI21_NC	276
#define R_AARCH64_ADD_ABS_LO12_NC	277
#define R_AARCH64_LDST8_ABS_LO12_NC	278

#define R_AARCH64_TSTBR14		279
#define R_AARCH64_CONDBR19		280
#define R_AARCH64_JUMP26		282
#define R_AARCH64_CALL26		283
#define R_AARCH64_LDST16_ABS_LO12_NC	284
#define R_AARCH64_LDST32_ABS_LO12_NC	285
#define R_AARCH64_LDST64_ABS_LO12_NC	286
#define R_AARCH64_LDST128_ABS_LO12_NC	299

#define R_AARCH64_MOVW_PREL_G0		287
#define R_AARCH64_MOVW_PREL_G0_NC	288
#define R_AARCH64_MOVW_PREL_G1		289
#define R_AARCH64_MOVW_PREL_G1_NC	290
#define R_AARCH64_MOVW_PREL_G2		291
#define R_AARCH64_MOVW_PREL_G2_NC	292
#define R_AARCH64_MOVW_PREL_G3		293
#endif
		default:
			R_LOG_DEBUG ("Unsupported reloc type %d for aarch64", rel->type);
			break; // reg relocations
		}
		break;
	case EM_PPC: switch (rel->type) {
		case R_PPC_NONE:        break;
		case R_PPC_GLOB_DAT:    ADD (32, 0); break;
		case R_PPC_JMP_SLOT:    ADD (32, 0); break;
		case R_PPC_COPY: ADD(32, 0); break; // copy symbol at runtime
		case R_PPC_REL24: ADD(24, -(st64)P); break;
		case R_PPC_REL14: ADD(16, -(st64)P); break;
		case R_PPC_REL32: ADD(32, -(st64)P); break;
		case R_PPC_RELATIVE: SETA(32); break;
		case R_PPC_PLT32: ADD(32, -(st64)P); break;
		case R_PPC_ADDR16: ADD(16, 0); break;
		case R_PPC_ADDR32: ADD(32, 0); break;
		case R_PPC_ADDR16_LO: ADD(16, 0); break;  // XXX extract lower 16 bits of (target - vaddr - addend)
		case R_PPC_ADDR16_HI: ADD(16, 0); break;  // XXX extract upper 16 bits of (target - vaddr - addend)
		case R_PPC_ADDR16_HA: ADD(16, 0); break;  // XXX extract high adjusted 16 bits of (target - vaddr - addend)
		case R_PPC_DTPMOD32: ADD(32, 0); break;
		case R_PPC_DTPREL32: ADD(32, 0); break;
		case R_PPC_TPREL32: ADD(32, 0); break;
		default:
			R_LOG_DEBUG ("unimplemented ELF/PPC reloc type %d", rel->type);
		}
		break;
	case EM_PPC64:
		switch (rel->type) {
		case R_PPC64_GLOB_DAT:
		case R_PPC64_JMP_SLOT:  // PLT slot; vaddr = r_offset
		case R_PPC64_ADDR64:
			SET (64);
		case R_PPC64_RELATIVE:  // A + load bias
			SETA (64);
		case R_PPC64_ADDR32:
			ADD (32, 0);
		case R_PPC64_REL32:
			ADD (32, -(st64)P);
		case R_PPC64_REL24:
			ADD (24, -(st64)P);
		case R_PPC64_REL14:
		case R_PPC64_REL16_HA:
		case R_PPC64_REL16_LO:
			ADD (16, -(st64)P);
		case R_PPC64_TOC:       // points to .TOC. (no symbol)
		case R_PPC64_TOC16:
		case R_PPC64_TOC16_LO:
		case R_PPC64_TOC16_HI:
		case R_PPC64_TOC16_HA:
		case R_PPC64_TOC16_DS:
		case R_PPC64_TOC16_LO_DS:
			ADD (16, 0);
		default:
			R_LOG_DEBUG ("Unimplemented ELF/PPC64 reloc type %d", rel->type);
			break;
		}
		break;
	case EM_LOONGARCH:
		// 3 and 5 :: switch (rel->type)
		ADD (32, 0);
		break;
	case EM_MIPS:
		ADD (32, 0);
		break;
	case EM_SPARC:
	case EM_SPARCV9:
	case EM_SPARC32PLUS:
		ADD (32, 0);
		break;
	case EM_BPF:
	case EM_SBPF:
		switch (rel->type) {
		case R_BPF_64_64: // 64-bit immediate for lddw instruction
			r->type = R_BIN_RELOC_64;
			r->vaddr = P;
			return r;
		case R_BPF_64_RELATIVE: // PC relative 64-bit address
			r->type = R_BIN_RELOC_64;
			r->vaddr = P;
			return r;
		case R_BPF_64_32: // 32-bit function/syscall ID for call instruction
			r->type = R_BIN_RELOC_32;
			// The immediate value will be a function ID or syscall ID, not an address
			r->vaddr = P;
			return r;
		default:
			R_LOG_DEBUG ("Unimplemented BPF reloc type %d", rel->type);
			break;
		}
		break;
	case EM_VAX:
		// no R_VAX_* constants in the tree yet, the numbers come from the psABI
		switch (rel->type) {
		case 19: // R_VAX_COPY
			ADD (32, 0);
			break;
		case 20: // R_VAX_GLOB_DAT
		case 21: // R_VAX_JMP_SLOT
			SET (32);
			break;
		default:
			R_LOG_WARN ("Unsupported reloc type %d for vax", rel->type);
			break;
		}
		break;
	case EM_NDS32:
		switch (rel->type) {
		case R_NDS32_NONE:           break;
		case R_NDS32_16_RELA:        ADD(16, 0); break;
		case R_NDS32_32_RELA:        ADD(32, 0); break;
		case R_NDS32_20_RELA:        ADD(32, 0); break;
		case R_NDS32_9_PCREL_RELA:   ADD(16, -(st64)P); break;
		case R_NDS32_15_PCREL_RELA:  ADD(16, -(st64)P); break;
		case R_NDS32_17_PCREL_RELA:  ADD(32, -(st64)P); break;
		case R_NDS32_25_PCREL_RELA:  ADD(32, -(st64)P); break;
		case R_NDS32_HI20_RELA:      ADD(32, 0); break;
		case R_NDS32_LO12S3_RELA:    ADD(32, 0); break;
		case R_NDS32_LO12S2_RELA:    ADD(32, 0); break;
		case R_NDS32_LO12S1_RELA:    ADD(32, 0); break;
		case R_NDS32_LO12S0_RELA:    ADD(32, 0); break;
		case R_NDS32_SDA15S3_RELA:   ADD(32, 0); break;
		case R_NDS32_SDA15S2_RELA:   ADD(32, 0); break;
		case R_NDS32_SDA15S1_RELA:   ADD(32, 0); break;
		case R_NDS32_SDA15S0_RELA:   ADD(32, 0); break;
		case R_NDS32_15_RELA:        ADD(16, 0); break;
		case R_NDS32_GOT20:          ADD(32, got_addr); break;
		case R_NDS32_25_PLTREL:      ADD(32, -(st64)P); break;
		case R_NDS32_COPY:           ADD(32, 0); break;
		case R_NDS32_GLOB_DAT:       SET(32); break;
		case R_NDS32_JMP_SLOT:       SET(32); break;
		case R_NDS32_RELATIVE:       SETA(32); break;
		case R_NDS32_GOTOFF:         ADD(32, -(st64)got_addr); break;
		case R_NDS32_GOTPC20:        ADD(32, got_addr - P); break;
		case R_NDS32_GOT_HI20:       ADD(32, got_addr); break;
		case R_NDS32_GOT_LO12:       ADD(32, got_addr); break;
		case R_NDS32_GOTPC_HI20:     ADD(32, got_addr - P); break;
		case R_NDS32_GOTPC_LO12:     ADD(32, got_addr - P); break;
		case R_NDS32_GOTOFF_HI20:    ADD(32, -(st64)got_addr); break;
		case R_NDS32_GOTOFF_LO12:    ADD(32, -(st64)got_addr); break;
		case R_NDS32_INSN16:         break; // linker relaxation hint
		case R_NDS32_LABEL:          break; // linker relaxation hint
		case R_NDS32_LONGCALL1:      break; // linker relaxation hint
		case R_NDS32_LONGCALL2:      break; // linker relaxation hint
		case R_NDS32_LONGCALL3:      break; // linker relaxation hint
		case R_NDS32_LONGJUMP1:      break; // linker relaxation hint
		case R_NDS32_LONGJUMP2:      break; // linker relaxation hint
		case R_NDS32_LONGJUMP3:      break; // linker relaxation hint
		case R_NDS32_LOADSTORE:      break; // linker relaxation hint
		case R_NDS32_PLTREL_HI20:    ADD(32, -(st64)P); break;
		case R_NDS32_PLTREL_LO12:    ADD(32, -(st64)P); break;
		case R_NDS32_PLT_GOTREL_HI20: ADD(32, got_addr); break;
		case R_NDS32_PLT_GOTREL_LO12: ADD(32, got_addr); break;
		default: ADD(32, 0); break;
		}
		break;
	default:
		R_LOG_ERROR ("Unimplemented ELF reloc type %d for arch %d",
			rel->type, eo->ehdr.e_machine);
		break;
	}
#undef SET
#undef SETA
#undef SETP
#undef SETAP
#undef ADD
	RVecRBinReloc_pop_back (out);
	return NULL;
}

// Helper macro for left bit rotation
#define rotl32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

// Murmur3 32-bit hash function for sBPF syscalls
static ut32 murmur3_32(const char* data, ut32 len, ut32 seed) {
	const ut32 c1 = 0xcc9e2d51U;
	const ut32 c2 = 0x1b873593U;
	const ut32 r1 = 15;
	const ut32 r2 = 13;
	const ut32 m = 5;
	const ut32 n = 0xe6546b64U;

	ut32 hash = seed;
	const ut8* bytes = (const ut8*)data;

	// Process 4-byte chunks
	ut32 chunks = len / 4;
	ut32 i;
	for (i = 0; i < chunks; i++) {
		ut32 k = bytes[i*4] | (bytes[i*4+1] << 8) | (bytes[i*4+2] << 16) | (bytes[i*4+3] << 24);
		k *= c1;
		k = rotl32(k, r1);
		k *= c2;
		hash ^= k;
		hash = rotl32(hash, r2);
		hash = hash * m + n;
	}

	// Process remaining bytes
	ut32 tail = 0;
	switch (len & 3) {
	case 3: tail ^= bytes[chunks * 4 + 2] << 16; /* fallthrough */
	case 2: tail ^= bytes[chunks * 4 + 1] << 8;  /* fallthrough */
	case 1: tail ^= bytes[chunks * 4];
		tail *= c1;
		tail = rotl32(tail, r1);
		tail *= c2;
		hash ^= tail;
	}
	// Finalization
	hash ^= len;
	hash ^= hash >> 16;
	hash *= 0x85ebca6bU;
	hash ^= hash >> 13;
	hash *= 0xc2b2ae35U;
	hash ^= hash >> 16;
	return hash;
}

static RVecRBinReloc *relocs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	ELFOBJ *eo = bf->bo->bin_obj;
	RVecRBinReloc *ret = RVecRBinReloc_new ();
	if (!ret) {
		return NULL;
	}

	ut64 got_addr = Elf_(get_section_addr) (eo, ".got");
	if (got_addr == UT64_MAX) {
		got_addr = Elf_(get_section_addr) (eo, ".got.plt");
	}
	if (got_addr == UT64_MAX && eo->ehdr.e_type == ET_REL) {
		got_addr = Elf_(get_section_addr) (eo, ".got.r2");
	}

	const RVecRBinElfReloc *relocs = Elf_(load_relocs) (eo);
	if (!relocs) {
		return ret;
	}

	HtUP *reloc_ht = ht_up_new0 ();
	if (!reloc_ht) {
		return ret;
	}

	RVecRBinReloc_reserve (ret, RVecRBinElfReloc_length (relocs));
	RBinElfReloc *reloc;
	R_VEC_FOREACH (relocs, reloc) {
		bool already_inserted = false;
		ht_up_find (reloc_ht, reloc->rva, &already_inserted);
		if (already_inserted) {
			continue;
		}
		RBinReloc *ptr = reloc_convert (eo, reloc, got_addr, ret);
		if (ptr) {
			ht_up_insert (reloc_ht, reloc->rva, NULL);
			if (ptr->paddr == UT64_MAX) {
				RVecRBinReloc_pop_back (ret);
			}
		} else if (reloc->rva != reloc->offset) {
			ht_up_insert (reloc_ht, reloc->rva, NULL);
			R_LOG_DEBUG ("Suspicious reloc patching at 0x%"PFMT64x" for 0x%08"PFMT64x" via 0x%"PFMT64x,
				got_addr, reloc->rva, reloc->offset);
		} else if (reloc->rva && got_addr != UT64_MAX) {
			R_LOG_WARN ("reloc conversion failed for 0x%"PFMT64x, got_addr);
		} else {
			R_LOG_DEBUG ("wrong reloc conversion failed for 0x%"PFMT64x, got_addr);
		}
	}
	ht_up_free (reloc_ht);
	return ret;
}

// a64 instruction words are little endian on disk even on be targets
static void aarch64_patch_insn(RIOBind *iob, ut64 at, ut32 mask, ut32 val) {
	ut8 buf[4] = {0};
	// without the original opcode bits a patch would fabricate an instruction
	if (iob->read_at (iob->io, at, buf, sizeof (buf)) != sizeof (buf)) {
		return;
	}
	r_write_le32 (buf, (r_read_le32 (buf) & ~mask) | (val & mask));
	iob->overlay_write_at (iob->io, at, buf, sizeof (buf));
}

static bool disp_fits(st64 x, int bits) {
	return x >= -(1LL << (bits - 1)) && x < (1LL << (bits - 1));
}

// lld's overflow rule: 32 is unsigned, 8 and 16 take either sign
static inline bool x86_64_fits(int type, ut64 v, int word) {
	const int bits = word * 8;
	switch (type) {
	case R_X86_64_32:
		return v < (1ULL << bits);
	case R_X86_64_8:
	case R_X86_64_16:
		return v < (1ULL << bits) || disp_fits ((st64)v, bits);
	case R_X86_64_32S:
	case R_X86_64_PC8:
	case R_X86_64_PC16:
	case R_X86_64_PC32:
	case R_X86_64_PLT32:
		return disp_fits ((st64)v, bits);
	}
	return true;
}

// thumb2 movw/movt scatter their imm16 into imm4:i:imm3:imm8
static ut32 thumb_mov_imm(ut32 hi, ut32 lo) {
	return ((hi & 0xf) << 12) | (((hi >> 10) & 1) << 11) | (((lo >> 12) & 7) << 8) | (lo & 0xff);
}

static void thumb_mov_set_imm(ut32 *hi, ut32 *lo, ut32 v) {
	*hi = (*hi & 0xfbf0) | ((v >> 12) & 0xf) | (((v >> 11) & 1) << 10);
	*lo = (*lo & 0x8f00) | (((v >> 8) & 7) << 12) | (v & 0xff);
}

// adr and adrp scatter their 21 bit immediate into the immlo:immhi fields
static void aarch64_patch_adr(RIOBind *iob, ut64 at, st64 imm) {
	aarch64_patch_insn (iob, at, (0x3 << 29) | (0x7ffff << 5),
		((ut32)(imm & 3) << 29) | ((ut32)(imm >> 2) << 5));
}

static bool aarch64_got_reloc(int type) {
	return type == R_AARCH64_ADR_GOT_PAGE || type == R_AARCH64_LD64_GOT_LO12_NC
		|| type == R_AARCH64_GOT_LD_PREL19;
}

static void aarch64_patch_branch(RIOBind *iob, RBinElfReloc *rel, ut64 at, st64 disp, int nbits, int shift) {
	// a truncated branch invents a call target, worse than leaving it
	if ((disp & 3) || !disp_fits (disp, nbits + 2)) {
		R_LOG_DEBUG ("unencodable aarch64 reloc %d at 0x%"PFMT64x, rel->type, rel->rva);
		return;
	}
	aarch64_patch_insn (iob, at, ((1U << nbits) - 1) << shift, (ut32)(disp >> 2) << shift);
}

// where the loader put a bin-space address: its owner either moved by
// baddr_shift or did not, and the maps of the file's own fd say which
static ut64 elf_io_addr(RBinFile *bf, ELFOBJ *eo, ut64 v) {
	RBinObject *o = bf->bo;
	const st64 shift = o->baddr_shift;
	if (!shift || !o->info || !o->info->has_va) {
		return v;
	}
	const ut64 moved = v + shift;
	const ut64 off = Elf_(v2p) (eo, v);
	if (off == UT64_MAX) {
		return moved;
	}
	RBin *b = bf->rbin;
	RIO *io = b->iob.io;
	RIOBank *bank = b->iob.bank_get (io, io->bank);
	if (!bank) {
		return moved;
	}
	RListIter *iter;
	RIOMapRef *mapref;
	ut64 agreed = UT64_MAX;
	bool any = false, disagree = false, unmoved = false;
	r_list_foreach (bank->maprefs, iter, mapref) {
		RIOMap *map = b->iob.map_get (io, mapref->id);
		if (!map || map->fd != bf->fd || off < map->delta
				|| off >= map->delta + r_io_map_size (map)) {
			continue;
		}
		const ut64 at = r_io_map_from (map) + (off - map->delta);
		if (at == moved) {
			return moved;
		}
		if (at == v) {
			unmoved = true;
		} else if (!any) {
			agreed = at;
			any = true;
		} else if (at != agreed) {
			disagree = true;
		}
	}
	if (unmoved) {
		return v;
	}
	return (any && !disagree)? agreed: moved;
}

// the defined symbol of the given state a reloc targets at io address L
static const RBinSymbol *arm_reloc_sym(ELFOBJ *eo, const RBinElfReloc *rel, ut64 L, int bits) {
	if (!L || L == UT64_MAX || !rel->sym || reloc_is_import (eo, rel)) {
		return NULL;
	}
	const RBinSymbol *sym = reloc_symbol (eo, rel);
	return (sym && sym->bits == bits && sym->type)? sym: NULL;
}

// AAELF's T: the reloc targets a defined thumb function
static inline bool arm_reloc_thumb_bit(ELFOBJ *eo, const RBinElfReloc *rel, ut64 L) {
	const RBinSymbol *sym = arm_reloc_sym (eo, rel, L, 16);
	return sym && (!strcmp (sym->type, R_BIN_TYPE_FUNC_STR) || !strcmp (sym->type, R_BIN_TYPE_LOPROC_STR));
}

// a defined arm-state function: thumb reaches it only by blx or a veneer
static inline bool arm_reloc_arm_func(ELFOBJ *eo, const RBinElfReloc *rel, ut64 L) {
	const RBinSymbol *sym = arm_reloc_sym (eo, rel, L, 32);
	return sym && !strcmp (sym->type, R_BIN_TYPE_FUNC_STR);
}

// BE8 keeps data big-endian but stores instructions little-endian
static inline bool arm_insn_endian(ELFOBJ *bo) {
	return bo->endian && !(bo->ehdr.e_flags & EF_ARM_BE8);
}

// a rel site keeps its addend in place: the word, or the encoded immediate
static st64 arm_rel_addend(ELFOBJ *bo, const RBinElfReloc *rel, const ut8 *buf) {
	if (rel->mode != DT_REL) {
		return rel->addend;
	}
	const bool ie = arm_insn_endian (bo);
	const ut32 insn = r_read_ble32 (buf, ie);
	const ut32 hi = r_read_ble16 (buf, ie);
	const ut32 lo = r_read_ble16 (buf + 2, ie);
	switch (rel->type) {
	case R_ARM_CALL:
	case R_ARM_JUMP24:
	case R_ARM_PC24: {
		st32 imm = (st32)((insn & 0x00ffffff) << 2);
		if (imm & 0x02000000) {
			imm |= ~0x03ffffff;
		}
		return imm;
	}
	case R_ARM_THM_PC22:
	case R_ARM_THM_JUMP24: {
		const ut32 sb = (hi >> 10) & 1;
		// i1/i2 are stored inverted against the sign
		const ut32 i1 = ((lo >> 13) & 1) ^ sb ^ 1;
		const ut32 i2 = ((lo >> 11) & 1) ^ sb ^ 1;
		st32 imm = (sb << 24) | (i1 << 23) | (i2 << 22)
			| ((hi & 0x3ff) << 12) | ((lo & 0x7ff) << 1);
		if (sb) {
			imm |= ~0x01ffffff;
		}
		return imm;
	}
	case R_ARM_THM_JUMP19: {
		// j1/j2 are not inverted here, unlike b.w T4
		st32 imm = (((hi >> 10) & 1) << 20) | (((lo >> 11) & 1) << 19)
			| (((lo >> 13) & 1) << 18) | ((hi & 0x3f) << 12) | ((lo & 0x7ff) << 1);
		if (imm & 0x100000) {
			imm |= ~0x1fffff;
		}
		return imm;
	}
	case R_ARM_THM_PC11:
		return ((st32)((hi & 0x7ff) << 21)) >> 20;
	case R_ARM_THM_PC9:
		return ((st32)((hi & 0xff) << 24)) >> 23;
	case R_ARM_THM_MOVW_ABS_NC:
	case R_ARM_THM_MOVT_ABS:
		return (st16)thumb_mov_imm (hi, lo);
	case R_ARM_MOVW_ABS_NC:
	case R_ARM_MOVW_PREL_NC:
	case R_ARM_MOVT_ABS:
	case R_ARM_MOVT_PREL:
		return (st16)(((insn >> 4) & 0xf000) | (insn & 0x0fff));
	}
	return (st32)r_read_ble32 (buf, bo->endian);
}

static bool arm_attr_uleb(const ut8 *buf, ut32 end, ut32 *off, ut64 *v) {
	if (*off >= end) {
		return false;
	}
	const char *err = NULL;
	*off = r_uleb128 (buf + *off, end - *off, v, &err) - buf;
	return !err;
}

static bool arm_attr_str(const ut8 *buf, ut32 end, ut32 *off) {
	const ut8 *nul = memchr (buf + *off, 0, end - *off);
	if (!nul) {
		return false;
	}
	*off = (ut32)(nul - buf) + 1;
	return true;
}

// file-scope attributes in [off, end); a later tag overrides an earlier one
static bool arm_file_cpu_attrs(const ut8 *buf, ut32 off, ut32 end, ArmCpuAttrs *attrs) {
	while (off < end) {
		ut64 tag, val;
		if (!arm_attr_uleb (buf, end, &off, &tag)) {
			return false;
		}
		// as binutils: 4, 5 and odd tags past 32 hold a string
		const bool str_only = tag == 4 || tag == 5 || (tag > 32 && (tag & 1));
		if (!str_only) {
			if (!arm_attr_uleb (buf, end, &off, &val)) {
				return false;
			}
			if (tag == 6) {
				attrs->arch = val;
			} else if (tag == 7) {
				attrs->profile = val;
			}
		}
		if ((str_only || tag == 32) && !arm_attr_str (buf, end, &off)) {
			return false;
		}
	}
	return true;
}

static bool arm_aeabi_cpu_attrs(const ut8 *buf, ut32 off, ut32 end, bool be, ArmCpuAttrs *attrs) {
	while (off < end) {
		if (end - off < 5) {
			return false;
		}
		const ut8 scope = buf[off];
		const ut32 size = r_read_ble32 (buf + off + 1, be);
		if (size < 5 || size > end - off) {
			return false;
		}
		if (scope == 1 && !arm_file_cpu_attrs (buf, off + 5, off + size, attrs)) {
			return false;
		}
		off += size;
	}
	return true;
}

// the last file-scope attributes in buf, all 0 if malformed
static ArmCpuAttrs arm_attrs_cpu(const ut8 *buf, ut32 end, bool be) {
	const ArmCpuAttrs none = {0};
	ArmCpuAttrs attrs = {0};
	ut32 off = 1;
	while (off < end) {
		if (end - off < 4) {
			return none;
		}
		const ut32 len = r_read_ble32 (buf + off, be);
		if (len < 4 || len > end - off) {
			return none;
		}
		const ut32 sub_end = off + len;
		const ut32 name = off + 4;
		ut32 at = name;
		if (!arm_attr_str (buf, sub_end, &at)) {
			return none;
		}
		if (!strcmp ((const char *)buf + name, "aeabi") && !arm_aeabi_cpu_attrs (buf, at, sub_end, be, &attrs)) {
			return none;
		}
		off = sub_end;
	}
	return attrs;
}

// a Tag_CPU_arch of 0 is pre-v4, the default when the attributes do not tell
static ArmCpuAttrs arm_cpu_attrs(ELFOBJ *eo) {
	const ArmCpuAttrs none = {0};
	const Elf_(Shdr) *sh = NULL;
	ut32 i;
	for (i = 0; eo->shdr && i < eo->ehdr.e_shnum; i++) {
		if (eo->shdr[i].sh_type == SHT_ARM_ATTRIBUTES) {
			sh = &eo->shdr[i];
			break;
		}
	}
	const ut64 bsize = r_buf_size (eo->b);
	if (!sh || sh->sh_offset > bsize || sh->sh_size > bsize - sh->sh_offset || sh->sh_size < 1 || sh->sh_size > ST32_MAX) {
		return none;
	}
	const ut32 end = sh->sh_size;
	ut8 *buf = malloc (end);
	const bool ok = buf && r_buf_read_at (eo->b, sh->sh_offset, buf, end) == end && buf[0] == 'A';
	const ArmCpuAttrs attrs = ok? arm_attrs_cpu (buf, end, eo->endian): none;
	free (buf);
	return attrs;
}

static void _patch_reloc(RBinFile *bf, ELFOBJ *bo, ut16 e_machine, RIOBind *iob, RBinElfReloc *rel, ut64 P, ut64 S, ut64 bias, ut64 L, ut64 toc, ut64 arm_arch) {
	ut64 V = 0;
	ut64 A = rel->addend;
	ut8 buf[8] = {0};
	switch (e_machine) {
	case EM_S390: {
		const int ws = sizeof (Elf_(Addr));
		switch (rel->type) {
		case R_390_GLOB_DAT:
			V = S;
			break;
		case R_390_RELATIVE:
			V = A + bias;
			break;
		default:
			return;
		}
		r_write_ble (buf, V, bo->endian, 8 * ws);
		iob->overlay_write_at (iob->io, P, buf, ws);
		break;
	}
	case EM_ARM:
	{
		const int read_size = (rel->type == R_ARM_THM_PC11 || rel->type == R_ARM_THM_PC9)? 2: 4;
		if (iob->read_at (iob->io, P, buf, read_size) != read_size) {
			return;
		}
		const st64 addend = arm_rel_addend (bo, rel, buf);
		const bool ie = arm_insn_endian (bo);
		const ut32 word = r_read_ble32 (buf, bo->endian);
		ut32 insn = r_read_ble32 (buf, ie);
		ut32 hi = r_read_ble16 (buf, ie);
		ut32 lo = r_read_ble16 (buf + 2, ie);
		const ut32 T = arm_reloc_thumb_bit (bo, rel, L);
		switch (rel->type) {
		case R_ARM_RELATIVE:
			V = addend + bias;
			r_write_ble32 (buf, V, bo->endian);
			break;
		case R_ARM_ABS32:
		case R_ARM_TARGET1:
		case R_ARM_GLOB_DAT:
			// symbol-less rel word: S is 0, the word is the value
			if (!rel->sym && rel->mode == DT_REL) {
				r_write_ble32 (buf, word, bo->endian);
				break;
			}
			V = (S + addend) | T;
			r_write_ble32 (buf, V, bo->endian);
			break;
		case R_ARM_REL32:
			V = ((S + addend) | T) - P;
			r_write_ble32 (buf, V, bo->endian);
			break;
		case R_ARM_JUMP_SLOT:
			// a lazy slot holds the plt0 address, not an addend
			r_write_ble32 (buf, S | T, bo->endian);
			break;
		case R_ARM_CALL:
		case R_ARM_JUMP24:
		case R_ARM_PC24: {
			const bool is_blx = (insn >> 25) == 0x7d;
			if (T) {
				// only an unconditional call may become blx, from v5T on
				if (rel->type != R_ARM_CALL || arm_arch < 3 || (!is_blx && (insn >> 28) != 0xe)) {
					return;
				}
			} else if (is_blx && arm_reloc_arm_func (bo, rel, L)) {
				insn = 0xeb000000;
			}
			st64 target = (S & ~1ULL) + addend - P;
			if (T) {
				if (target & 1) {
					return;
				}
				insn = 0xfa000000 | (((target >> 1) & 1) << 24);
			} else if (target & 3) {
				return;
			}
			ut32 imm24 = (ut32)((st64)target >> 2);
			insn &= 0xff000000;
			insn |= imm24 & 0x00ffffff;
			r_write_ble32 (buf, insn, ie);
			break;
		}
		case R_ARM_THM_PC22:
		case R_ARM_THM_JUMP24: {
			// ld turns a blx to a thumb function into a bl
			if (T) {
				lo |= 0x1000;
			} else if (arm_reloc_arm_func (bo, rel, L)) {
				// Tag_CPU_arch 3 is v5T, the first with blx
				if (rel->type == R_ARM_THM_JUMP24 || ((lo & 0x1000) && arm_arch < 3)) {
					return;
				}
				lo &= ~0x1000;
			}
			st64 target = (S & ~1ULL) + addend - P;
			// blx takes Align (P + 4, 4) as its base
			if (!(lo & 0x1000)) {
				target += P & 2;
			}
			// blx switches to arm state, so it needs 4 alignment
			const st64 amask = (lo & 0x1000)? 1: 3;
			// v6T2 (8) and v7 (10) on: +-16MB bl, older +-4MB
			const int bits = (arm_arch == 8 || arm_arch >= 10)? 25: 23;
			if ((target & amask) || !disp_fits (target, bits)) {
				return;
			}
			const ut32 sb = (target >> 24) & 1;
			hi = (hi & 0xf800) | (sb << 10) | ((target >> 12) & 0x3ff);
			lo = (lo & 0xd000) | ((((target >> 23) & 1) ^ sb ^ 1) << 13)
				| ((((target >> 22) & 1) ^ sb ^ 1) << 11) | ((target >> 1) & 0x7ff);
			r_write_ble16 (buf, hi, ie);
			r_write_ble16 (buf + 2, lo, ie);
			break;
		}
		case R_ARM_THM_JUMP19: {
			if (arm_reloc_arm_func (bo, rel, L)) {
				return;
			}
			const st64 target = S + addend - P;
			// the conditional b.w reaches only +-1MB
			if (!disp_fits (target, 21)) {
				return;
			}
			hi = (hi & 0xfbc0) | (((target >> 20) & 1) << 10) | ((target >> 12) & 0x3f);
			lo = (lo & 0xd000) | (((target >> 18) & 1) << 13)
				| (((target >> 19) & 1) << 11) | ((target >> 1) & 0x7ff);
			r_write_ble16 (buf, hi, ie);
			r_write_ble16 (buf + 2, lo, ie);
			break;
		}
		case R_ARM_THM_PC11:
		case R_ARM_THM_PC9: {
			if (arm_reloc_arm_func (bo, rel, L)) {
				return;
			}
			const st64 target = (S & ~1ULL) + addend - P;
			const int imm_bits = rel->type == R_ARM_THM_PC9? 8: 11;
			const ut16 imm_mask = (1 << imm_bits) - 1;
			if ((target & 1) || !disp_fits (target, imm_bits + 1)) {
				return;
			}
			hi = (hi & ~imm_mask) | ((target >> 1) & imm_mask);
			r_write_ble16 (buf, hi, ie);
			// a 16-bit branch only owns its halfword
			iob->overlay_write_at (iob->io, P, buf, 2);
			return;
		}
		case R_ARM_THM_MOVW_ABS_NC:
		case R_ARM_THM_MOVT_ABS: {
			const ut64 val = (S + addend) | T;
			thumb_mov_set_imm (&hi, &lo, (rel->type == R_ARM_THM_MOVT_ABS)? val >> 16: val);
			r_write_ble16 (buf, hi, ie);
			r_write_ble16 (buf + 2, lo, ie);
			break;
		}
		case R_ARM_MOVW_ABS_NC:
		case R_ARM_MOVW_PREL_NC: {
			ut64 val = (S + addend) | T;
			if (rel->type == R_ARM_MOVW_PREL_NC) {
				val -= P;
			}
			ut32 imm16 = val & 0xffff;
			insn &= 0xfff0f000;
			insn |= ((imm16 & 0xf000) << 4) | (imm16 & 0x0fff);
			r_write_ble32 (buf, insn, ie);
			break;
		}
		case R_ARM_MOVT_ABS:
		case R_ARM_MOVT_PREL: {
			ut64 val = S + addend;
			if (rel->type == R_ARM_MOVT_PREL) {
				val -= P;
			}
			ut32 imm16 = (val >> 16) & 0xffff;
			insn &= 0xfff0f000;
			insn |= ((imm16 & 0xf000) << 4) | (imm16 & 0x0fff);
			r_write_ble32 (buf, insn, ie);
			break;
		}
		case R_ARM_ABS8:
		case R_ARM_ABS16:
		case R_ARM_ABS32_NOI:
		case R_ARM_COPY:
		case R_ARM_IRELATIVE:
		case R_ARM_TLS_DESC:
		case R_ARM_TLS_DTPMOD32:
		case R_ARM_TLS_DTPOFF32:
		case R_ARM_TLS_TPOFF32:
			if (!rel->sym && rel->mode == DT_REL) {
				r_write_ble32 (buf, word, bo->endian);
			} else {
				V = S + addend;
				r_write_ble32 (buf, V, bo->endian);
			}
			break;
		case R_ARM_NONE:
		case R_ARM_V4BX:
			return;
		default:
			R_LOG_DEBUG ("Unsupported ARM relocation type %d at 0x%"PFMT64x" left unpatched", rel->type, rel->rva);
			return;
		}
		iob->overlay_write_at (iob->io, P, buf, 4);
		}
		break;
	case EM_AARCH64: {
		int word = 0;
		// only a slotted symbol has a GOT entry; S is its .got.r2 slot or a common's pointer to it
		if (aarch64_got_reloc (rel->type)) {
			if (!reloc_has_slot (bo, rel, special_sym (bo, rel))) {
				R_LOG_DEBUG ("unpatched aarch64 got reloc %d at 0x%"PFMT64x, rel->type, rel->rva);
				break;
			}
			A = 0; // the addend selects the entry, it is no offset from it
		}
		switch (rel->type) {
		case R_AARCH64_ADR_GOT_PAGE:
		case R_AARCH64_ADR_PREL_PG_HI21:
		case R_AARCH64_ADR_PREL_PG_HI21_NC: {
			// a crafted addend or address must wrap, not overflow a signed value
			const st64 imm = (st64)(((S + A) & ~(ut64)0xfff) - (P & ~(ut64)0xfff)) >> 12;
			// the _NC variant is defined to wrap, so only the checked ones are refused
			if (rel->type != R_AARCH64_ADR_PREL_PG_HI21_NC && !disp_fits (imm, 21)) {
				R_LOG_DEBUG ("unencodable aarch64 reloc %d at 0x%"PFMT64x, rel->type, rel->rva);
				break;
			}
			aarch64_patch_adr (iob, P, imm);
			break;
		}
		case R_AARCH64_ADD_ABS_LO12_NC:
		case R_AARCH64_LDST8_ABS_LO12_NC:
		case R_AARCH64_LDST16_ABS_LO12_NC:
		case R_AARCH64_LDST32_ABS_LO12_NC:
		case R_AARCH64_LDST64_ABS_LO12_NC:
		case R_AARCH64_LD64_GOT_LO12_NC:
		case R_AARCH64_LDST128_ABS_LO12_NC: {
			int shift = 0;
			switch (rel->type) {
			case R_AARCH64_LDST16_ABS_LO12_NC:
				shift = 1;
				break;
			case R_AARCH64_LDST32_ABS_LO12_NC:
				shift = 2;
				break;
			case R_AARCH64_LDST64_ABS_LO12_NC:
			case R_AARCH64_LD64_GOT_LO12_NC:
				shift = 3;
				break;
			case R_AARCH64_LDST128_ABS_LO12_NC:
				shift = 4;
				break;
			}
			// the field is bits 11:shift of S + A, not bits shift+11:shift
			aarch64_patch_insn (iob, P, 0xfff << 10,
				(ut32)(((S + A) & 0xfff) >> shift) << 10);
			break;
		}
		case R_AARCH64_JUMP26:
		case R_AARCH64_CALL26:
			aarch64_patch_branch (iob, rel, P, (st64)((S + A) - P), 26, 0);
			break;
		case R_AARCH64_CONDBR19:
		case R_AARCH64_LD_PREL_LO19:
		case R_AARCH64_GOT_LD_PREL19:
			aarch64_patch_branch (iob, rel, P, (st64)((S + A) - P), 19, 5);
			break;
		case R_AARCH64_TSTBR14:
			aarch64_patch_branch (iob, rel, P, (st64)((S + A) - P), 14, 5);
			break;
		case R_AARCH64_ADR_PREL_LO21: {
			const st64 disp = (st64)((S + A) - P);
			if (disp_fits (disp, 21)) {
				aarch64_patch_adr (iob, P, disp);
			} else {
				R_LOG_DEBUG ("unencodable aarch64 reloc %d at 0x%"PFMT64x, rel->type, rel->rva);
			}
			break;
		}
		case R_AARCH64_MOVW_UABS_G0:
		case R_AARCH64_MOVW_UABS_G0_NC:
		case R_AARCH64_MOVW_UABS_G1:
		case R_AARCH64_MOVW_UABS_G1_NC:
		case R_AARCH64_MOVW_UABS_G2:
		case R_AARCH64_MOVW_UABS_G2_NC:
		case R_AARCH64_MOVW_UABS_G3: {
			// hw already selects the group, only imm16 may be rewritten
			const int g = (rel->type - R_AARCH64_MOVW_UABS_G0) / 2;
			aarch64_patch_insn (iob, P, 0xffff << 5,
				(ut32)(((S + A) >> (g * 16)) & 0xffff) << 5);
			break;
		}
		case R_AARCH64_ABS16:
			word = 2;
			V = S + A;
			break;
		case R_AARCH64_ABS32:
			word = 4;
			V = S + A;
			break;
		case R_AARCH64_PREL16:
			word = 2;
			V = S + A - P;
			break;
		case R_AARCH64_PREL32:
			word = 4;
			V = S + A - P;
			break;
		case R_AARCH64_PREL64:
			word = 8;
			V = S + A - P;
			break;
		case R_AARCH64_RELATIVE:
		case R_AARCH64_IRELATIVE:
			word = sizeof (Elf_(Addr));
			V = A + bias;
			break;
		case R_AARCH64_GLOB_DAT:
		case R_AARCH64_JUMP_SLOT:
			word = sizeof (Elf_(Addr));
			V = S + A;
			break;
		case R_AARCH64_ABS64:
			word = 8;
			V = S + A;
			break;
		default:
			R_LOG_DEBUG ("unpatched aarch64 reloc type %d at 0x%"PFMT64x, rel->type, rel->rva);
			break;
		}
		if (word) {
			r_write_ble (buf, V, bo->endian, word * 8);
			iob->overlay_write_at (iob->io, P, buf, word);
		}
		}
		break;
	case EM_PPC64: {
		int low = 0, word = 0, ds = 0;
		switch (rel->type) {
		case R_PPC64_REL16_HA:
			word = 2;
			V = (S + A - P + 0x8000) >> 16;
			break;
		case R_PPC64_REL16_LO:
			word = 2;
			V = (S + A - P) & 0xffff;
			break;
		case R_PPC64_REL14:
			low = 14;
			V = (st64)(S + A - P) >> 2;
			break;
		case R_PPC64_REL24:
			low = 24;
			V = (st64)(S + A - P) >> 2;
			break;
		case R_PPC64_REL32:
			word = 4;
			V = S + A - P;
			break;
		case R_PPC64_JMP_SLOT: { // 21 — write the PLT stub vaddr to the GOT slot, S when no stub is known
			ut64 stub = Elf_(ppc64_get_plt_stub_for_slot) (bo, rel->rva);
			word = 8;
			V = (stub != UT64_MAX)? elf_io_addr (bf, bo, stub): S;
			break;
		}
		case R_PPC64_ADDR64: // 38 — S + A (absolute 64-bit)
			word = 8;
			V = S + A;
			break;
		case R_PPC64_RELATIVE: // 22 — A + load bias
			word = 8;
			V = A + bias;
			break;
		case R_PPC64_TOC16_HA:
			if (toc != UT64_MAX) {
				word = 2;
				V = (S + A - toc + 0x8000) >> 16;
			}
			break;
		case R_PPC64_TOC16_HI:
			if (toc != UT64_MAX) {
				word = 2;
				V = (S + A - toc) >> 16;
			}
			break;
		case R_PPC64_TOC16:
		case R_PPC64_TOC16_LO:
			if (toc != UT64_MAX) {
				word = 2;
				V = (S + A - toc) & 0xffff;
			}
			break;
		case R_PPC64_TOC16_DS:
		case R_PPC64_TOC16_LO_DS:
			if (toc != UT64_MAX) {
				ds = 2;
				V = (S + A - toc) & 0xfffc;
			}
			break;
		default:
			R_LOG_DEBUG ("unpatched PPC64 reloc type %d at 0x%"PFMT64x, rel->type, rel->rva);
			break;
		}
		if (low) {
			switch (low) {
			case 14:
				V &= (1 << 14) - 1;
				if (iob->read_at (iob->io, P, buf, 4) != 4) {
					return;
				}
				r_write_ble32 (buf, (r_read_ble32 (buf, bo->endian) & ~((1<<16) - (1<<2))) | V << 2, bo->endian);
				iob->overlay_write_at (iob->io, P, buf, 4);
				break;
			case 24:
				V &= (1 << 24) - 1;
				if (iob->read_at (iob->io, P, buf, 4) != 4) {
					return;
				}
				r_write_ble32 (buf, (r_read_ble32 (buf, bo->endian) & ~((1<<26) - (1<<2))) | V << 2, bo->endian);
				iob->overlay_write_at (iob->io, P, buf, 4);
				break;
			}
		} else if (word) {
			switch (word) {
			case 2:
				r_write_ble16 (buf, V, bo->endian);
				iob->overlay_write_at (iob->io, P, buf, 2);
				break;
			case 4:
				r_write_ble32 (buf, V, bo->endian);
				iob->overlay_write_at (iob->io, P, buf, 4);
				break;
			case 8:
				r_write_ble64 (buf, V, bo->endian);
				iob->overlay_write_at (iob->io, P, buf, 8);
				break;
			}
		} else if (ds) {
			if (iob->read_at (iob->io, P, buf, 2) != 2) {
				return;
			}
			ut16 cur = r_read_ble16 (buf, bo->endian);
			r_write_ble16 (buf, (cur & 3) | (V & 0xfffc), bo->endian);
			iob->overlay_write_at (iob->io, P, buf, 2);
		}
		break;
	}
	case EM_386:
		// i386 rel carries no explicit addend: the slot's own word is it
		if (iob->read_at (iob->io, P, buf, 4) != 4) {
			return;
		}
		if (rel->implicit_addend) {
			A = r_read_ble32 (buf, bo->endian);
		}
		switch (rel->type) {
		case R_386_32:
			V = S + A;
			break;
		case R_386_PC32:
			V = S + A - P;
			break;
		case R_386_GLOB_DAT:
		case R_386_JMP_SLOT:
			V = S;
			break;
		case R_386_RELATIVE:
			V = A + bias;
			break;
		default:
			return;
		}
		r_write_ble32 (buf, V, bo->endian);
		iob->overlay_write_at (iob->io, P, buf, 4);
		break;
	case EM_PPC: {
		// R_PPC_RELATIVE addend: RELA field, else the in-place REL word
		ut64 pA = A;
		if (rel->implicit_addend) {
			if (iob->read_at (iob->io, P, buf, 4) != 4) {
				return;
			}
			pA = r_read_ble32 (buf, bo->endian);
		}
		switch (rel->type) {
		case R_PPC_ADDR32:
			V = S + pA;
			break;
		case R_PPC_RELATIVE:
			V = pA + bias;
			break;
		case R_PPC_DTPMOD32:
		case R_PPC_DTPREL32:
			return; // tls slots are the runtime linker's to fill
		default:
			return; // GLOB_DAT/JMP_SLOT need weak/plt rules first
		}
		r_write_ble32 (buf, V, bo->endian);
		iob->overlay_write_at (iob->io, P, buf, 4);
		}
		break;
	case EM_X86_64: {
		int word = 0;
		switch (rel->type) {
		case R_X86_64_DTPMOD64:
			word = 0;
			// do nothing
			break;
		case R_X86_64_DTPOFF64:
			word = 8;
			V = S + A;
			break;
		case R_X86_64_TPOFF64:
			word = 8;
			V = S + A;
			break;
		case R_X86_64_8:
			word = 1;
			V = S + A;
			break;
		case R_X86_64_16:
			word = 2;
			V = S + A;
			break;
		case R_X86_64_32:
		case R_X86_64_32S:
			word = 4;
			V = S + A;
			break;
		case R_X86_64_64:
			word = 8;
			V = S + A;
			break;
		case R_X86_64_GLOB_DAT:
		case R_X86_64_JUMP_SLOT:
			word = sizeof (Elf_(Addr));
			V = S;
			break;
		case R_X86_64_PC8:
			word = 1;
			V = S + A - P;
			break;
		case R_X86_64_PC16:
			word = 2;
			V = S + A - P;
			break;
		case R_X86_64_PC32:
			word = 4;
			V = S + A - P;
			break;
		case R_X86_64_PC64:
			word = 8;
			V = S + A - P;
			break;
		case R_X86_64_PLT32:
			word = 4;
			V = L + A - P;
			break;
		case R_X86_64_RELATIVE:
			word = sizeof (Elf_(Addr));
			V = A + bias;
			break;
		default:
			//eprintf ("relocation %d not handle at this time\n", rel->type);
			break;
		}
		// ld refuses a value the field cannot hold
		if (!x86_64_fits (rel->type, V, word)) {
			R_LOG_WARN ("Reloc type %d at 0x%"PFMT64x" overflows with 0x%"PFMT64x" for x64, left unpatched", rel->type, P, V);
			break;
		}
		switch (word) {
		case 0:
			break;
		case 1:
			buf[0] = V;
			iob->overlay_write_at (iob->io, P, buf, 1);
			break;
		case 2:
			r_write_le16 (buf, V);
			iob->overlay_write_at (iob->io, P, buf, 2);
			break;
		case 4:
			r_write_le32 (buf, V);
			iob->overlay_write_at (iob->io, P, buf, 4);
			break;
		case 8:
			r_write_le64 (buf, V);
			iob->overlay_write_at (iob->io, P, buf, 8);
			break;
		}
		break;
	}
	case EM_RISCV: {
		// data words only; code relocs would need instruction encoding
		switch (rel->type) {
		case R_RISCV_64:
		case R_RISCV_JUMP_SLOT:
			V = S + A;
			break;
		case R_RISCV_RELATIVE:
			V = A + bias;
			break;
		default:
			return;
		}
		const int word = sizeof (Elf_(Addr));
		r_write_ble (buf, V, bo->endian, word * 8);
		iob->overlay_write_at (iob->io, P, buf, word);
		break;
	}
	case EM_BPF: // CHECK: some older solana programs have set an ehdr.e_machine of EM_BPF
	case EM_SBPF: {
		const ut64 B = (bo->user_baddr != UT64_MAX)? bo->user_baddr: bo->baddr;
		switch (rel->type) {
		case R_BPF_64_64: { // 64-bit immediate for lddw instructions
			// Read the current value from the immediate fields (addend)
			// offset+4 = imm_lo, offset+8 = second instruction, offset+12 = imm_hi
			ut32 vals[3];
			ut64 addend = 0;
			if (r_buf_fread_n_at (bo->b, rel->offset + 4, (ut8 *)vals, sizeof (vals), "iii", 1) == 12) {
				addend = ((ut64)vals[2] << 32) | vals[0];
			}
			// V = symbol value + addend
			V = S + addend;
			// Normalize address: if V < base_addr, add base_addr
			if (V < B) {
				V += B;
			}
			// Write as split 32-bit values to immediate fields (rva+4 and rva+12)
			r_write_le32 (buf, (ut32)(V & UT32_MAX));
			iob->overlay_write_at (iob->io, P + 4, buf, 4);
			r_write_le32 (buf, (ut32)(V >> 32));
			iob->overlay_write_at (iob->io, P + 12, buf, 4);
			break;
		}

		case R_BPF_64_RELATIVE: { // PC relative 64-bit address
			// Get addend - try explicit addend first, then implicit from file
			ut64 addend = rel->addend;
			// rel->offset is already a physical address (paddr), not a virtual address
			ut64 paddr = rel->offset;
			// Check if relocation is in .text section (check using paddr)
			bool is_text = false;
			ut64 text_start = Elf_(get_section_offset)(bo, ".text");
			ut64 text_size = Elf_(get_section_size)(bo, ".text");
			if (text_start != UT64_MAX && text_size != UT64_MAX) {
				ut64 text_end = text_start + text_size;
				is_text = (paddr >= text_start && paddr < text_end);
			}

			if (is_text) {
				// In .text: behave like R_BPF_64_64 but ignore symbol and handle addend
				// For lddw instruction, addend is split across two immediate fields
				if (addend == 0 && paddr != UT64_MAX) {
					// Read from the immediate fields - use physical offset
					// paddr+4 = imm_lo, paddr+8 = second instruction, paddr+12 = imm_hi
					ut32 vals[3];
					if (r_buf_fread_n_at (bo->b, paddr + 4, (ut8 *)vals, sizeof (vals), "iii", 1) == 12) {
						addend = ((ut64)vals[2] << 32) | vals[0];
					}
				}
				// Apply relocation: B + addend
				ut64 result = B + addend;
				// Get the virtual address where this relocation should be written
				ut64 write_vaddr = P;
				// Write to both immediate fields (lddw instruction)
				r_write_le32 (buf, (ut32)(result & UT32_MAX));
				iob->overlay_write_at (iob->io, write_vaddr + 4, buf, 4);
				r_write_le32 (buf, (ut32)(result >> 32));
				iob->overlay_write_at (iob->io, write_vaddr + 12, buf, 4);
			} else {
				// Outside .text: Read 32-bit value, add base, write 64-bit result
				// Read raw bytes and convert to little-endian 32-bit
				ut8 raw_bytes[4];
				r_buf_read_at (bo->b, paddr + 4, raw_bytes, 4);
				ut32 refd_addr_32 = r_read_le32 (raw_bytes);
				ut64 result = (ut64)refd_addr_32 + B;

				R_LOG_DEBUG ("sBPF data reloc at 0x%"PFMT64x": read 0x%x from offset+4, result=0x%"PFMT64x,
					rel->rva + B, refd_addr_32, result);

				// Write full 64-bit value at rel->rva
				ut64 write_vaddr = P;
				r_write_le64 (buf, result);
				iob->overlay_write_at (iob->io, write_vaddr, buf, 8);
			}
			break;
		}
		case R_BPF_64_32: { // 32-bit function/syscall ID for call instruction
			if (e_machine == EM_BPF && bo->ehdr.e_type == ET_REL) {
				if (r_buf_read_at (bo->b, rel->offset + 4, buf, 4) != 4) {
					break;
				}
				st64 addend = ((st64)(st32)r_read_ble32 (buf, bo->endian) + 1) * 8;
				st64 offset = ((st64)(S - P) + addend) / 8 - 1;
				r_write_ble32 (buf, offset, bo->endian);
				iob->overlay_write_at (iob->io, P + 4, buf, 4);
				break;
			}
			const char *sym_name = NULL;
			ut64 sym_addr = 0;
			if (rel->sym) {
				// Check imports first
				if (reloc_is_import (bo, rel)) {
					RBinImport *import = bo->imports_by_ord[rel->sym];
					if (import && import->name) {
						sym_name = r_bin_name_tostring (import->name);
					}
				}
				// Then check symbols
				else if (reloc_symbol (bo, rel)) {
					RBinSymbol *symbol = reloc_symbol (bo, rel);
					if (symbol && symbol->name) {
						sym_name = r_bin_name_tostring (symbol->name);
						sym_addr = symbol->vaddr;
					}
				}
			}
			// Check if this is a known Solana syscall
			if (sym_name && (r_str_startswith (sym_name, "sol_") || !strcmp (sym_name, "abort"))) {
				// This is a syscall - compute hash
				ut32 hash_value = murmur3_32 (sym_name, strlen (sym_name), 0);
				R_LOG_DEBUG ("sBPF R_BPF_64_32: syscall '%s' -> hash 0x%08x", sym_name, hash_value);
				r_write_le32 (buf, hash_value);
				iob->overlay_write_at (iob->io, P + 4, buf, 4);
			} else if (sym_addr > 0) {
				// This is a regular function call - compute PC-relative offset
				st64 current_pc = rel->rva / 8;  // Current instruction in units
				st64 target_pc = sym_addr / 8;   // Target instruction in units
				st32 offset = (st32)(target_pc - current_pc - 1); // PC-relative offset
				R_LOG_DEBUG ("sBPF R_BPF_64_32: function '%s' at 0x%"PFMT64x" -> offset %d (0x%x)",
					sym_name, sym_addr, offset, offset);
				r_write_le32 (buf, offset);
				iob->overlay_write_at (iob->io, P + 4, buf, 4);
			} else {
				R_LOG_WARN ("sBPF R_BPF_64_32: symbol '%s' has no address", sym_name);
				r_write_le32 (buf, 0);
				iob->overlay_write_at (iob->io, P + 4, buf, 4);
			}
			break;
		}
		default:
			R_LOG_DEBUG ("Unhandled sBPF relocation type %d", rel->type);
			break;
		}
		break;
	}
	}
}

// parse the exception regions referenced by the eh_frame FDEs
static RVecRBinTrycatch *trycatch(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && bf->bo->bin_obj, NULL);
	ELFOBJ *eo = bf->bo->bin_obj;
	if (!eo->trycatch_loaded) {
		eo->trycatch_loaded = true;
		r_bin_dwarf_parse_eh_frame (bf, &eo->trycatch);
		RVecRBinTrycatch_shrink_to_fit (&eo->trycatch);
	}
	return &eo->trycatch;
}

// a fuzzed file must not inflate .got.r2; corpus addends stay below 0x500
#define GOTR2_ADDEND_MAX 0x1000
#define GOTR2_GROWTH_MAX (1 << 20)

// kinds whose addend is an offset from S; pc biases and got entries are not
static bool addend_is_offset(ut16 machine, int type) {
	switch (machine) {
	case EM_X86_64:
		return type == R_X86_64_64 || type == R_X86_64_32 || type == R_X86_64_32S;
	case EM_386:
		return type == R_386_32;
	case EM_PPC:
		return type == R_PPC_ADDR32;
	case EM_PPC64:
		return type == R_PPC64_ADDR64;
	case EM_RISCV:
		return type == R_RISCV_64;
	case EM_ARM:
		switch (type) {
		case R_ARM_ABS32:
		case R_ARM_TARGET1:
		case R_ARM_REL32:
		case R_ARM_MOVW_ABS_NC:
		case R_ARM_THM_MOVW_ABS_NC:
		case R_ARM_MOVT_ABS:
		case R_ARM_THM_MOVT_ABS:
			return true;
		}
		break;
	case EM_AARCH64:
		switch (type) {
		case R_AARCH64_ABS64:
		case R_AARCH64_ABS32:
		case R_AARCH64_PREL64:
		case R_AARCH64_PREL32:
		case R_AARCH64_PREL16:
		case R_AARCH64_ADR_PREL_PG_HI21:
		case R_AARCH64_ADR_PREL_PG_HI21_NC:
		case R_AARCH64_ADD_ABS_LO12_NC:
		case R_AARCH64_LDST8_ABS_LO12_NC:
		case R_AARCH64_LDST16_ABS_LO12_NC:
		case R_AARCH64_LDST32_ABS_LO12_NC:
		case R_AARCH64_LDST64_ABS_LO12_NC:
		case R_AARCH64_CALL26:
		case R_AARCH64_JUMP26:
			return true;
		}
		break;
	}
	return false;
}

static bool offset_addend(RBinFile *bf, ELFOBJ *eo, RIOBind *iob, const RBinElfReloc *rel, st64 *a) {
	const ut16 m = eo->ehdr.e_machine;
	if (!addend_is_offset (m, rel->type)) {
		return false;
	}
	*a = rel->addend;
	if (rel->implicit_addend && (m == EM_ARM || m == EM_386 || m == EM_PPC)) {
		ut8 buf[4];
		if (iob->read_at (iob->io, elf_io_addr (bf, eo, rel->rva), buf, 4) != 4) {
			return false;
		}
		*a = (m == EM_ARM)? arm_rel_addend (eo, rel, buf): (st32)r_read_ble32 (buf, eo->endian);
	}
	return true;
}

enum { SLOT_CRAMPED = 1, SLOT_WARNED = 2, SLOT_LISTED = 4, SLOT_NAMED = 8, SLOT_NOSPACE = 16, SLOT_PENDING = 32, SLOT_GOTPTR = 64 };

typedef struct {
	RIOBind *iob;
	HtUU *storage_by_sym;
	bool be;
	int size;
} GotEntryWriter;

// a GOT entry holds the address of the common storage it points to
static bool write_got_entry(void *user, const ut64 sym, const ut64 entry) {
	GotEntryWriter *w = user;
	ut8 buf[8];
	r_write_ble (buf, ht_uu_find (w->storage_by_sym, sym, NULL), w->be, w->size * 8);
	w->iob->overlay_write_at (w->iob->io, entry, buf, w->size);
	return true;
}

static inline bool common_got_reloc(ELFOBJ *eo, const RBinElfReloc *rel, const RBinElfSpecialSym *ss) {
	return ss && ss->common && eo->ehdr.e_machine == EM_AARCH64 && aarch64_got_reloc (rel->type);
}

static inline bool offset_fits(st64 a, const RBinElfSpecialSym *ss) {
	return (a > -GOTR2_ADDEND_MAX && a < GOTR2_ADDEND_MAX)
		|| (ss && ss->common && a >= 0 && (ut64)a < ss->size);
}

static bool place_slot(ut64 at, ut64 size, ut64 align, ut64 lead, ut64 limit, ut64 room, ut64 *slot, ut64 *end) {
	if (size > GOTR2_GROWTH_MAX || align > GOTR2_GROWTH_MAX
			|| r_add_overflow (at, lead, slot) || r_add_overflow (*slot, align - 1, slot)) {
		return false;
	}
	*slot -= *slot % align;
	return !r_add_overflow (*slot, size, end) && *end <= limit && *end - at <= room;
}

// the slot area a previous load mapped, which a reload (ooi) reuses
static bool is_got_r2(RIOMap *map) {
	return map && map->name && !strcmp (map->name, ".got.r2");
}

static ut64 slot_limit(RBin *b, RIOBank *bank, ut64 base) {
	ut64 limit = UT64_MAX;
	RListIter *iter;
	RIOMapRef *mapref;
	r_list_foreach (bank->maprefs, iter, mapref) {
		RIOMap *map = b->iob.map_get (b->iob.io, mapref->id);
		if (map && !is_got_r2 (map) && r_io_map_from (map) >= base) {
			limit = R_MIN (limit, r_io_map_from (map));
		}
	}
	return limit;
}

static RVecRBinReloc *patch_relocs(RBinFile *bf) {
	R_RETURN_VAL_IF_FAIL (bf && bf->rbin, NULL);
	RBinReloc *ptr = NULL;
	RBin *b = bf->rbin;
	RIO *io = b->iob.io;
	if (!io || !io->desc) {
		return NULL;
	}
	RBinObject *obj = r_bin_cur_object (b);
	if (!obj) {
	   	return NULL;
	}
	ELFOBJ *eo = obj->bin_obj;
	// a slot holds a pointer; bits is the thumb-biased decode width on arm
	const size_t cdsz = sizeof (Elf_(Addr));
	// PPC64 ELFv1 executables (ET_EXEC) have JMP_SLOT/ADDR64 relocs that need
	// patching at analysis time just like shared libs — the dynamic linker fills these
	// at runtime but r2 must do it statically.
	bool is_ppc64v1_exec = (eo->ehdr.e_machine == EM_PPC64 && eo->endian &&
		eo->ehdr.e_type == ET_EXEC);
	if (eo->ehdr.e_type != ET_REL && eo->ehdr.e_type != ET_DYN && !is_ppc64v1_exec) {
		return NULL;
	}
	if (!eo->g_reloc_num) {
		return NULL;
	}
	RIOBank *bank = b->iob.bank_get (io, io->bank);
	RListIter *iter;
	RIOMapRef *mapref;
	RIOMap *g = NULL;
	ut64 offset = 0;
	r_list_foreach (bank->maprefs, iter, mapref) {
		RIOMap *map = b->iob.map_get (io, mapref->id);
		// a reload (ooi) must not stack a new slot area past the old one
		if (is_got_r2 (map)) {
			continue;
		}
		if (r_io_map_from (map) > offset) {
			offset = r_io_map_from (map);
			g = map;
		}
	}
	if (!g) {
		return NULL;
	}
	ut64 n_vaddr = g->itv.addr + g->itv.size;
	// the loader put the slot area below its NOBITS block; 0 without shdr
	if (eo->ehdr.e_type == ET_REL && eo->etrel_slots) {
		n_vaddr = elf_io_addr (bf, eo, eo->baddr + eo->etrel_slots);
	}
	// branch and lo12 relocs cannot encode a misaligned import slot address
	const ut64 slot_align = (eo->ehdr.e_type == ET_REL && (eo->ehdr.e_machine == EM_PPC64
			|| eo->ehdr.e_machine == EM_PPC || eo->ehdr.e_machine == EM_AARCH64
			|| eo->ehdr.e_machine == EM_ARM || eo->ehdr.e_machine == EM_BPF))? cdsz: 1;
	if (r_add_overflow (n_vaddr, slot_align - 1, &n_vaddr)) {
		return NULL;
	}
	n_vaddr -= n_vaddr % slot_align;
	const RVecRBinElfReloc *relocs = Elf_(load_relocs) (eo);
	if (!relocs) {
		return NULL;
	}
	RVecRBinReloc *ret = RVecRBinReloc_new ();
	if (!ret) {
		return NULL;
	}
	HtUU *relocs_by_sym = ht_uu_new0 ();
	// a slot's room must be known before its first reloc patches it
	HtUU *lead_by_sym = ht_uu_new0 ();
	HtUU *tail_by_sym = ht_uu_new0 ();
	HtUU *slot_flags = ht_uu_new0 ();
	HtUU *listed_slots = ht_uu_new0 ();
	HtUU *got_by_sym = ht_uu_new0 ();
	if (!relocs_by_sym || !lead_by_sym || !tail_by_sym || !slot_flags || !listed_slots || !got_by_sym) {
		ht_uu_free (got_by_sym);
		ht_uu_free (relocs_by_sym);
		ht_uu_free (lead_by_sym);
		ht_uu_free (tail_by_sym);
		ht_uu_free (slot_flags);
		ht_uu_free (listed_slots);
		RVecRBinReloc_free (ret);
		return NULL;
	}
	RBinElfReloc *reloc;
	ut64 pending = 0;
	R_VEC_FOREACH (relocs, reloc) {
		if (reloc->laddr) {
			ht_uu_update (slot_flags, reloc->sym, ht_uu_find (slot_flags, reloc->sym, NULL) | SLOT_NAMED);
		}
		const RBinElfSpecialSym *ss = special_sym (eo, reloc);
		const ut64 seen = ht_uu_find (slot_flags, reloc->sym, NULL);
		ut64 pend = seen;
		if (reloc->sym && !(pend & SLOT_PENDING) && reloc_has_slot (eo, reloc, ss) && !reloc_sym_is_tls (eo, reloc)) {
			pend |= SLOT_PENDING;
			pending++;
		}
		if (!(pend & SLOT_GOTPTR) && common_got_reloc (eo, reloc, ss)) {
			pend |= SLOT_GOTPTR;
			pending++;
		}
		if (pend != seen) {
			ht_uu_update (slot_flags, reloc->sym, pend);
		}
		st64 a;
		if (!reloc_has_slot (eo, reloc, ss) || !offset_addend (bf, eo, &b->iob, reloc, &a) || !offset_fits (a, ss)) {
			continue;
		}
		HtUU *side = (a < 0)? lead_by_sym: tail_by_sym;
		const ut64 mag = R_ABS (a);
		if (mag > ht_uu_find (side, reloc->sym, NULL)) {
			ht_uu_update (side, reloc->sym, mag);
		}
	}
	const ut64 limit = slot_limit (b, bank, n_vaddr);
	// addend padding leaves room for one pointer per pending slot; all extra bytes share this budget
	ut64 budget = GOTR2_GROWTH_MAX;
	ut64 vaddr = n_vaddr;
	ut64 toc_base = UT64_MAX;
	const ut64 arm_arch = eo->arm_arch;
	if (eo->ehdr.e_machine == EM_PPC64) {
		ut64 t = Elf_(get_section_addr) (eo, ".toc");
		if (t == UT64_MAX) {
			t = Elf_(get_section_addr) (eo, ".got");
		}
		if (t != UT64_MAX) {
			toc_base = elf_io_addr (bf, eo, t) + 0x8000;
		}
	}
	const ut64 bias = elf_io_addr (bf, eo, eo->baddr) - eo->baddr;
	const st64 shift = bf->bo->baddr_shift;
	R_VEC_FOREACH (relocs, reloc) {
		ut64 plt_entry_addr = vaddr;
		ut64 sym_addr = UT64_MAX;
		const RBinElfSpecialSym *ss = special_sym (eo, reloc);
		const bool common = ss && ss->common;
		const bool has_slot = reloc_has_slot (eo, reloc, ss);
		bool is_abs = false;

		if (has_slot) {
			bool found;
			sym_addr = ht_uu_find (relocs_by_sym, reloc->sym, &found);
			if (found) {
				plt_entry_addr = sym_addr;
			}
		} else if (reloc_symbol (eo, reloc)) {
			is_abs = ss && !ss->common;
			RBinSymbol *sym = reloc_symbol (eo, reloc);
			sym_addr = is_abs? ss->value: sym->vaddr;
			if (!is_abs && !reloc_sym_is_tls (eo, reloc) && sym_addr && sym_addr != UT64_MAX) {
				sym_addr = elf_io_addr (bf, eo, sym_addr);
			}
			plt_entry_addr = sym_addr;
		}
		const bool resolved = is_abs || (sym_addr && sym_addr != UT64_MAX);
		const bool addressable = !resolved && reloc->sym && !reloc_sym_is_tls (eo, reloc);
		const ut64 old_flags = ht_uu_find (slot_flags, reloc->sym, NULL);
		ut64 flags = old_flags;
		bool takes_slot = addressable && eo->ehdr.e_machine != EM_SBPF && !(flags & SLOT_NOSPACE);
		const ut64 slot_size = (common && ss->size)? ss->size: cdsz;
		ut64 slot = vaddr;
		ut64 misaligned = 0;
		if (takes_slot) {
			const ut64 align = common? R_MAX (slot_align, ss->value): slot_align;
			const ut64 lead = R_ROUND (ht_uu_find (lead_by_sym, reloc->sym, NULL), cdsz);
			const ut64 tail = R_ROUND (ht_uu_find (tail_by_sym, reloc->sym, NULL), cdsz);
			const ut64 size = tail? R_MAX (slot_size, tail + cdsz): slot_size;
			pending -= pending > 0;
			const ut64 reserve = pending * cdsz;
			const ut64 padded_limit = (limit > reserve)? limit - reserve: 0;
			ut64 end;
			if (!place_slot (vaddr, size, align, lead, padded_limit, budget + cdsz, &slot, &end)) {
				flags |= SLOT_CRAMPED;
				if (!place_slot (vaddr, slot_size, align, 0, limit, budget + cdsz, &slot, &end)) {
					flags |= SLOT_NOSPACE;
					takes_slot = false;
					ut64 unaligned_slot, unaligned_end;
					if (align > 1 && place_slot (vaddr, slot_size, 1, 0, limit, budget + cdsz, &unaligned_slot, &unaligned_end)) {
						misaligned = align;
					}
				}
			}
			if (takes_slot) {
				budget -= (end - vaddr) - R_MIN (end - vaddr, cdsz);
				vaddr = end;
				ht_uu_insert (relocs_by_sym, reloc->sym, slot);
				plt_entry_addr = slot;
			}
		}
		const bool common_got = common_got_reloc (eo, reloc, ss);
		bool got_found = false;
		ut64 got_entry = common_got? ht_uu_find (got_by_sym, reloc->sym, &got_found): 0;
		if (common_got && !got_found && ht_uu_find (relocs_by_sym, reloc->sym, NULL)) {
			pending -= pending > 0;
			ut64 end;
			got_found = place_slot (vaddr, cdsz, cdsz, 0, limit, budget + cdsz, &got_entry, &end);
			if (got_found) {
				budget -= (end - vaddr) - cdsz;
				vaddr = end;
				ht_uu_insert (got_by_sym, reloc->sym, got_entry);
			}
		}
		st64 a = 0;
		const bool offset = has_slot && offset_addend (bf, eo, &b->iob, reloc, &a) && a;
		const bool skip = (flags & SLOT_NOSPACE) || (common_got && !got_found) || (offset && (!offset_fits (a, ss)
			|| ((flags & SLOT_CRAMPED) && (a < 0 || (ut64)a + cdsz > slot_size))));
		if (skip && !(flags & SLOT_WARNED)) {
			RBinImport *imp = reloc_is_import (eo, reloc)? eo->imports_by_ord[reloc->sym]: NULL;
			RBinSymbol *sym = !imp? reloc_symbol (eo, reloc): NULL;
			RBinName *name = imp? imp->name: sym? sym->name: NULL;
			if (misaligned) {
				R_LOG_WARN ("No .got.r2 room for %s (align 0x%"PFMT64x"), relocs left unpatched",
					name? r_bin_name_tostring (name): "?", misaligned);
			} else if (flags & SLOT_NOSPACE) {
				R_LOG_WARN ("No .got.r2 room for %s (%"PFMT64u" bytes), relocs left unpatched",
					name? r_bin_name_tostring (name): "?", slot_size);
			} else {
				R_LOG_WARN ("No .got.r2 room for %s%+"PFMT64d" at 0x%"PFMT64x", reloc left unpatched",
					name? r_bin_name_tostring (name): "?", a, reloc->rva);
			}
			flags |= SLOT_WARNED;
		}
		if (flags != old_flags) {
			ht_uu_update (slot_flags, reloc->sym, flags);
		}
		// symbol-less relocs have S = 0 (gABI); a tls value is no address
		const ut64 raddr = common_got? got_entry: resolved? sym_addr: addressable? slot: 0;
		if (!skip) {
			_patch_reloc (bf, eo, eo->ehdr.e_machine, &b->iob, reloc,
				elf_io_addr (bf, eo, reloc->rva), raddr, bias, common_got? got_entry: plt_entry_addr, toc_base, arm_arch);
		}
		RBinSymbol *csym = (takes_slot && common)? reloc_symbol (eo, reloc): NULL;
		if (csym) {
			csym->vaddr = slot - shift;
			csym->paddr = Elf_(v2p) (eo, csym->vaddr);
		}
		ptr = reloc_convert (eo, reloc, n_vaddr - shift, ret);
		if (!ptr) {
			continue;
		}
		// pd looks a reloc up at the printed address, so the site keeps its row
		const bool redirects = has_slot && !skip && (resolved || takes_slot)
			&& (patch_redirects_code (eo->ehdr.e_machine) || reloc_is_import (eo, reloc));
		RBinSection *s = redirects? r_bin_get_section_at (bf->bo, ptr->vaddr + shift, true): NULL;
		const ut64 slot_addr = resolved? sym_addr: slot;
		if (s && (s->perm & R_PERM_X)) {
			ptr->to_slot = true;
			if (!(flags & SLOT_LISTED)) {
				ht_uu_update (slot_flags, reloc->sym, flags | SLOT_LISTED);
				r_bin_reloc_slot_row (ret, ptr, slot_addr - shift, true);
				ht_uu_insert (listed_slots, slot_addr, 1);
			}
		} else if (redirects && reloc_is_import (eo, reloc) && !(flags & SLOT_NAMED)) {
			// the core names laddr rsym.<import>, as for arm32 plt
			ptr->laddr = slot_addr;
			ht_uu_update (slot_flags, reloc->sym, flags | SLOT_NAMED);
		}
	}
	// a slot row already names its slot, even one listed after a data site
	RBinReloc *row;
	R_VEC_FOREACH (ret, row) {
		if (row->laddr && ht_uu_find (listed_slots, row->laddr, NULL)) {
			row->laddr = 0;
		}
	}
	ht_uu_free (listed_slots);
	ht_uu_free (lead_by_sym);
	ht_uu_free (tail_by_sym);
	ht_uu_free (slot_flags);
	if (vaddr > n_vaddr) {
		RIOMap *old = b->iob.map_get_at (io, n_vaddr);
		const bool reuse = is_got_r2 (old) && r_io_map_from (old) == n_vaddr && r_io_map_size (old) == vaddr - n_vaddr;
		char *muri = reuse? NULL: r_str_newf ("malloc://%" PFMT64u, vaddr - n_vaddr);
		if (reuse || (muri && b->iob.open_at (io, muri, R_PERM_R, 0664, n_vaddr))) {
			RIOMap *gotr2map = reuse? NULL: b->iob.map_get_at (io, n_vaddr);
			if (gotr2map) {
				gotr2map->name = strdup (".got.r2");
			}
			GotEntryWriter w = { &b->iob, relocs_by_sym, eo->endian, (int)cdsz };
			ht_uu_foreach (got_by_sym, write_got_entry, &w);
		}
		free (muri);
	}
	ht_uu_free (relocs_by_sym);
	ht_uu_free (got_by_sym);
	return ret;
}

static void lookup_symbols(RBinFile *bf, RBinInfo *ret) {
	if (!symbols_vec (bf)) {
		return;
	}
	RVecRBinSymbol* symbols = &bf->bo->symbols_vec;
	RBinSymbol *symbol;
	bool is_rust = false;
	bool is_dart = false;
	if (symbols) {
		R_VEC_FOREACH (symbols, symbol) {
			if (ret->has_canary && is_rust) {
				break;
			}
			const char *oname = r_bin_name_tostring2 (symbol->name, 'o');
			if (!strcmp (oname, "_NSConcreteGlobalBlock")) {
				ret->lang = (ret->lang && !strcmp (ret->lang, "c++"))? "c++ blocks ext.": "c blocks ext.";
			}
			if (!ret->has_canary) {
				if (strstr (oname, "__stack_chk") || strstr (oname, "__stack_smash_handler")) {
					ret->has_canary = true;
				}
			}
			if (!is_rust && !strcmp (oname, "__rust_oom")) {
				is_rust = true;
				ret->lang = "rust";
			} else if (!is_dart && !strcmp (oname, "_kDartVmSnapshotInstructions")) {
				is_dart = true;
				ret->lang = "dart";
			}
		}
		// symbols->free = r_bin_symbol_free;
		// r_list_free (symbols);
	}
}

static void lookup_sections(RBinFile *bf, RBinInfo *ret) {
	RBinSection *section;
	bool is_go = false;
	ret->has_retguard = -1;
	const RVecRBinSection *sections = Elf_(load_sections) (bf, bf->bo->bin_obj);
	if (!sections) {
		return;
	}
	R_VEC_FOREACH (sections, section) {
		if (is_go && ret->has_retguard != -1) {
			break;
		}
		if (strstr (section->name, "note.go.buildid") ||
		    strstr (section->name, ".gopclntab") ||
		    strstr (section->name, ".go.buildinfo") ||
		    strstr (section->name, ".go_export")) {
			ret->lang = "go";
			is_go = true;
		}
		if (!strcmp (section->name, ".gnu_debuglink")) {
			char buf[128] = {0};
			ut64 addr = section->paddr;
			ut64 size = sizeof (buf) - 1;
			if (r_buf_read_at (bf->buf, addr, (ut8*)buf, size) == size) {
				// R_LOG_INFO ("SideloadDwarf with this command: obf %s", buf);
				if (IS_PRINTABLE (buf[0])) {
					ret->dbglink = r_str_ndup (buf, sizeof (buf));
				}
			}
		}
		# define R_BIN_RANDOMDATA_RETGUARD_SZ 48
		if (!strcmp (section->name, ".openbsd.randomdata")) {
			// The retguard cookie adds 8 per return function inst.
			ret->has_retguard = (section->size >= R_BIN_RANDOMDATA_RETGUARD_SZ);
		}
	}
	RBinGoLoader ld = {
		.bf = bf,
		.sections = sections,
		.user = bf->bo->bin_obj,
		.v2p = go_elf_v2p,
	};
	r_bin_go_load_buildinfo (&ld, ret);
}

static bool has_sanitizers(RBinFile *bf) {
	ELFOBJ *eo = bf->bo->bin_obj;
	RVecRBinImport *imports = Elf_(load_imports_vec) (eo);
	if (!imports) {
		return false;
	}
	// runtime entry points imported by -fsanitize= instrumented code
	RBinImport *imp;
	R_VEC_FOREACH (imports, imp) {
		const char *iname = r_bin_name_tostring2 (imp->name, 'o');
		if (iname[0] != '_' || iname[1] != '_') {
			continue;
		}
		const char *name = iname + 2;
		if (R_STR_STARTSWITH_ANY (name, "sanitizer_", "asan_", "hwasan_", "ubsan_", "tsan_", "msan_")) {
			return true;
		}
	}
	return false;
}

static RBinInfo* info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	ret->file = bf->file
		? strdup (bf->file)
		: NULL;
	void *obj = bf->bo->bin_obj;
	char *str = Elf_(get_rpath)(obj);
	if (str) {
		ret->rpath = strdup (str);
		free (str);
	} else {
		ret->rpath = strdup ("NONE");
	}
	str = Elf_(get_file_type) (obj);
	if (!str) {
		free (ret->rpath);
		free (ret);
		return NULL;
	}
	ret->type = str;
	ret->has_pi = (strstr (str, "DYN"))? 1: 0;
	ret->has_lit = true;
	ret->has_sanitizers = has_sanitizers (bf);
	if (!(str = Elf_(get_elf_class) (obj))) {
		free (ret->rpath);
		free (ret);
		return NULL;
	}
	ret->bclass = str;
	if (!(str = Elf_(get_osabi_name) (obj))) {
		free (ret->rpath);
		free (ret->type);
		free (ret);
		return NULL;
	}
	ret->os = str;
	if (!(str = Elf_(get_osabi_name) (obj))) {
		free (ret->rpath);
		free (ret->type);
		free (ret);
		return NULL;
	}
	ret->subsystem = str;
	if (!(str = Elf_(get_machine_name) (obj))) {
		free (ret->rpath);
		free (ret->type);
		free (ret->os);
		free (ret);
		return NULL;
	}
	ret->machine = str;
	if (!(str = Elf_(get_arch) (obj))) {
		free (ret->subsystem);
		free (ret->rpath);
		free (ret->type);
		free (ret->os);
		free (ret);
		return NULL;
	}
	ret->arch = str;
	ret->cpu = Elf_(get_cpu) (obj);
	// Tag_CPU_arch_profile 'M' is a microcontroller, whose system registers capstone decodes in its M-class mode
	if (!ret->cpu && ((ELFOBJ *)obj)->arm_m_profile) {
		ret->cpu = strdup ("cortex");
	}

	ut32 elf_flags = ((ELFOBJ *)obj)->ehdr.e_flags;
	if (elf_flags) {
		ret->flags = r_str_newf ("0x%x", elf_flags);
	}
	ret->abi = Elf_(get_abi) (obj);
	const char *abi = ret->abi;
	if (abi) {
		// the abi picks a cc so switching binaries in one session updates anal.cc
		if (!strcmp (abi, "elfv1")) {
			ret->default_cc = strdup ("ppc-64");
		} else if (!strcmp (abi, "elfv2") || !strcmp (abi, "o32") || !strcmp (abi, "n32")) {
			ret->default_cc = strdup (abi);
		}
	}
	ret->rclass = strdup ("elf");
	ret->bits = Elf_(get_bits) (obj);
	if (!strcmp (ret->arch, "avr")) {
		ret->bits = 16;
	}
	ret->big_endian = Elf_(is_big_endian) (obj);
	ret->has_va = Elf_(has_va) (obj);
	ret->has_nx = Elf_(has_nx) (obj);
	ret->has_nobtcfi = Elf_(has_nobtcfi) (obj);
	ret->intrp = Elf_(intrp) (obj);
	ret->compiler = Elf_(compiler) (obj);
	ret->dbg_info = 0;
	bool have_lines = false;
	bool have_syms = false;
	bool have_uncaps = false;
	if (Elf_(get_stripped) (obj, &have_lines, &have_syms, &have_uncaps)) {
		ret->dbg_info |= R_BIN_DBG_STRIPPED;
	} else {
		if (have_lines) {
			ret->dbg_info |= R_BIN_DBG_LINENUMS;
		}
		if (have_syms) {
			ret->dbg_info |= R_BIN_DBG_SYMS;
			ret->dbg_info |= R_BIN_DBG_RELOCS; // maybe not
		}
	}
	if (have_uncaps) {
		ret->dbg_info |= R_BIN_DBG_UNCAPS;
	}
	if (Elf_(is_static) (obj)) {
		ret->dbg_info |= R_BIN_DBG_STATIC;
		ret->has_libinjprot = true;
	} else if (!((ELFOBJ *)obj)->phdr) {
		// without program headers nothing is linked at load time
		ret->dbg_info |= R_BIN_DBG_STATIC;
	}
	lookup_sections (bf, ret);
	lookup_symbols (bf, ret);
	return ret;
}

static RList* fields(RBinFile *bf) {
	RList *ret = r_list_newf ((RListFree)free);
	if (!ret) {
		return NULL;
	}
	ELFOBJ *eo = bf->bo->bin_obj;
	const bool be = eo->endian;
	#define ROW(nam, siz, val, fmt, cmt) \
		r_list_append (ret, r_bin_field_new (addr, addr, val, siz, nam, cmt, fmt, false));
	if (r_buf_size (bf->buf) < sizeof (Elf_ (Ehdr))) {
		return ret;
	}
	ut64 addr = 0;
	ROW ("ELF", 4, r_buf_read_le32_at (bf->buf, addr), "x", NULL);
	addr += 0x10;
	ROW ("Type", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("Machine", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("Version", 4, r_buf_read_ble32_at (bf->buf, addr, be), "x", NULL);
	addr += 0x4;

	if (r_buf_read8_at (bf->buf, 0x04) == 1) {
		ROW ("EntryPoint", 4, r_buf_read_ble32_at (bf->buf, addr, be), "x", NULL);
		addr += 0x4;
		ROW ("PhOff", 4, r_buf_read_ble32_at (bf->buf, addr, be), "x", NULL);
		addr += 0x4;
		ut32 shoff = r_buf_read_ble32_at (bf->buf, addr, be);
		ROW ("ShOff", 4, shoff, "x", NULL);
		addr += 0x4;
	} else {
		ROW ("EntryPoint", 8, r_buf_read_ble64_at (bf->buf, addr, be), "q", NULL);
		addr += 0x8;
		ut64 phoff = r_buf_read_ble64_at (bf->buf, addr, be);
		ROW ("PhOff", 8, phoff, "q", NULL);
		addr += 0x8;
		ut64 shoff = r_buf_read_ble64_at (bf->buf, addr, be);
		ROW ("ShOff", 8, shoff, "q", NULL);
		addr += 0x8;
	}

	ROW ("Flags", 4, r_buf_read_ble32_at (bf->buf, addr, be), "x", NULL);
	addr += 0x4;
	ROW ("EhSize", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("PhentSize", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("PhNum", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("ShentSize", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("ShNum", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);
	addr += 0x2;
	ROW ("ShrStrndx", 2, r_buf_read_ble16_at (bf->buf, addr, be), "w", NULL);

	return ret;
}

static ut64 size(RBinFile *bf) {
	const RVecRBinSection *sections = Elf_(load_sections) (bf, bf->bo->bin_obj);
	ut64 off = 0;
	ut64 len = 0;
	RBinSection *section;
	if (sections) {
		R_VEC_FOREACH (sections, section) {
			if (section->paddr > off) {
				off = section->paddr;
				len = section->size;
			}
		}
	}
	return off + len;
}
