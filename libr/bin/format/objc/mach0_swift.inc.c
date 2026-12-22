// mach-o glue for the shared swift5 metadata walker in format/swift/swift.c:
// virtual address reads go through the mach0 segment mapping and indirect
// symbolic references are resolved against the mach-o relocs/binds

#include "../swift/swift.h"

typedef struct {
	RBinFile *bf;
	const RSkipList *relocs;
} SwiftMachoCtx;

static int swift_mo_read_at(void *user, ut64 va, ut8 *buf, int len) {
	SwiftMachoCtx *ctx = user;
	ut32 offset, left;
	const mach0_ut pa = va2pa (ctx->bf, va, &offset, &left);
	if (!pa) {
		return 0;
	}
	if (left > 0 && len > left) {
		len = left;
	}
	return read_class_at (ctx->bf, pa, buf, len);
}

static char *swift_mo_slot(void *user, ut64 va, ut64 *target) {
	SwiftMachoCtx *ctx = user;
	if (ctx->relocs) {
		struct reloc_t rr = { .addr = va };
		RSkipListNode *node = r_skiplist_find ((RSkipList *)ctx->relocs, &rr);
		if (node) {
			struct reloc_t *rel = node->data;
			if (rel->name[0]) {
				return strdup (rel->name);
			}
			if (rel->ord >= 0 && (rel->ntype == S_NON_LAZY_SYMBOL_POINTERS || rel->ntype == S_LAZY_SYMBOL_POINTERS)) {
				// Indirect symbol table entries carry an import ordinal instead of a name.
				struct MACH0_(obj_t) *mo = ctx->bf->bo->bin_obj;
				RVecRBinImport *imports = mo->imports_loaded? &mo->imports_cache: &ctx->bf->bo->imports_vec;
				RBinImport *imp = RVecRBinImport_at (imports, rel->ord);
				if (imp && imp->ordinal == (ut32)rel->ord && imp->name) {
					const char *name = r_bin_name_tostring2 (imp->name, 'o');
					if (R_STR_ISNOTEMPTY (name)) {
						return strdup (name);
					}
				}
			}
			if (rel->addend > 0) {
				*target = rel->addend;
				return NULL;
			}
		}
	}
	ut8 b[sizeof (mach0_ut)] = {0};
	if (swift_mo_read_at (user, va, b, sizeof (b)) == sizeof (b)) {
		ut64 v = r_read_ble (b, false, 8 * sizeof (mach0_ut));
		if (v >> 48) {
			// strip chained-fixup/PAC bits, keeping the 36bit target offset
			v &= 0xFFFFFFFFFULL;
		}
		v &= ~1ULL;
		if (v) {
			*target = v;
		}
	}
	return NULL;
}

static void parse_swift_classes(RBinFile *bf, RList *ret, MetaSections *ms, const RSkipList *relocs, int limit) {
	RVecRBinSymbol *symbols = NULL;
	if (!class_names_only (bf) && MACH0_(load_symbols) (bf->bo->bin_obj)) {
		symbols = &bf->bo->symbols_vec;
	}
	SwiftMachoCtx ctx = { .bf = bf, .relocs = relocs };
	struct MACH0_(obj_t) *mo = bf->bo->bin_obj;
	RBinSwiftLoader ld = {
		.kv = mo->kv,
		.bf = bf,
		.user = &ctx,
		.read_at = swift_mo_read_at,
		.slot = swift_mo_slot,
		.symbols = symbols,
		.data_va = ms->swift_data.vaddr,
		.data_size = ms->swift_data.have? ms->swift_data.size: 0,
		.captures_va = ms->captures.vaddr,
		.captures_size = ms->captures.have? ms->captures.size: 0,
		.associated_va = ms->associated.vaddr,
		.associated_size = ms->associated.have? ms->associated.size: 0,
		.reflstr_va = ms->reflstr.vaddr,
		.reflstr_size = ms->reflstr.have? ms->reflstr.size: 0,
		.typeref_va = ms->typeref.vaddr,
		.typeref_size = ms->typeref.have? ms->typeref.size: 0,
		.arm64 = mo->hdr.cputype == CPU_TYPE_ARM64 && !mo->big_endian,
		.text_va = ms->swift_text.vaddr,
		.text_size = ms->swift_text.have? ms->swift_text.size: 0,
		.auth_va = ms->swift_auth.vaddr,
		.auth_size = ms->swift_auth.have? ms->swift_auth.size: 0,
		.conformances_va = ms->conformances.vaddr,
		.conformances_size = ms->conformances.have? ms->conformances.size: 0,
		.const_va = ms->swift_const.vaddr,
		.const_size = ms->swift_const.have? ms->swift_const.size: 0,
	};
	r_bin_swift_load_classes (&ld, ret, ms->types.vaddr, ms->types.size,
		ms->protos.have? ms->protos.vaddr: 0, ms->protos.have? ms->protos.size: 0, limit);
}
