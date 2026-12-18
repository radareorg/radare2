#ifndef R2_BIN_SWIFT_H
#define R2_BIN_SWIFT_H

#include <r_bin.h>
#include <sdb/ht_uu.h>

// container-independent loader for the swift5_* type metadata sections.
// the owning bin plugin provides virtual address reads and pointer-slot
// resolution (relocs/binds); everything else is common swift ABI logic
typedef struct r_bin_swift_loader_t {
	RBinFile *bf;
	Sdb *kv; // optional loader metadata namespace
	void *user;
	// read len bytes at a virtual address, returns the amount read
	int (*read_at)(void *user, ut64 va, ut8 *buf, int len);
	// resolve a pointer-sized slot: return an owned symbol name (external
	// descriptor) or fill *target with the pointed descriptor address
	char *(*slot)(void *user, ut64 va, ut64 *target);
	// symbols used to name vtable methods and attach members to types
	RVecRBinSymbol *symbols;
	// Swizzled, read-only metadata in a 64-bit image, when available
	ut64 const_va;
	ut64 const_size;
	ut64 auth_va, auth_size;
	ut64 data_va, data_size;
	ut64 text_va, text_size;
	bool arm64;
	ut64 conformances_va, conformances_size;
	ut64 captures_va, captures_size;
	ut64 typeref_va, typeref_size;
	ut64 associated_va, associated_size;
	ut64 reflstr_va, reflstr_size;
	// internal state
	HtUP *symbols_ht;
	HtPP *mangled_ht;
	// type context descriptor vaddr -> type metadata vaddr, used to read the
	// static field-offset vector for fixed-layout structs
	HtUU *meta_by_desc;
	// bytes of descriptors, member lists and mangled names walked so far
	ut64 walked_size;
	int depth;
} RBinSwiftLoader;

R_IPI void r_bin_swift_load_classes(RBinSwiftLoader *ld, RList *out, ut64 types_va, ut64 types_size, ut64 protos_va, ut64 protos_size, int limit);

#endif
