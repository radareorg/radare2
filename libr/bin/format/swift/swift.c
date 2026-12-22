/* radare - LGPL - Copyright 2026 - pancake */

// Swift5 type metadata walker, shared between bin plugins (mach-o, elf).
// Layouts come from swift/include/swift/ABI/Metadata.h and
// docs/ABI/TypeMetadata.rst in the swift sources

#define R_LOG_ORIGIN "bin.swift"

#include "swift.h"
#include "../../i/private.h"

#define MAX_SWIFT_MEMBERS 256
#define MAX_SWIFT_DEPTH 12 // nested contexts below the outermost one

enum {
	SWIFT_CDK_MODULE = 0,
	SWIFT_CDK_EXTENSION = 1,
	SWIFT_CDK_ANONYMOUS = 2,
	SWIFT_CDK_PROTOCOL = 3,
	SWIFT_CDK_CLASS = 16,
	SWIFT_CDK_STRUCT = 17,
	SWIFT_CDK_ENUM = 18
};

// TypeContextDescriptorFlags (upper 16 bits of the flags word)
#define SWIFT_TCD_METAINIT(x) ((x) & 3)
#define SWIFT_TCD_CLASS_HAS_RESILIENT_SUPER (1 << 13)
#define SWIFT_TCD_CLASS_HAS_OVERRIDE_TABLE (1 << 14)
#define SWIFT_TCD_CLASS_HAS_VTABLE (1 << 15)

// MethodDescriptorFlags
#define SWIFT_MDF_KIND(x) ((x) & 0x0f) // 0 method, 1 init, 2 getter, 3 setter, 4 modify, 5 read
#define SWIFT_MDF_INSTANCE 0x10
#define SWIFT_MDF_DYNAMIC 0x20
#define SWIFT_MDF_ASYNC 0x40

typedef struct {
	bool valid;
	int kind; // SWIFT_CDK_*
	ut32 flags;
	ut64 addr; // vaddr of the type context descriptor
	ut64 name_addr;
	ut64 super_addr; // mangled superclass typename (classes only)
	ut64 fields; // FieldDescriptor vaddr
	ut64 vtable; // vaddr of the vtable header (classes only)
	ut64 overrides; // vaddr of the override table header
} SwiftType;

static bool swift_names_only(RBinFile *bf) {
	return bf && bf->rbin && bf->rbin->options.classes_names_only;
}

// false when va is not backed by the file, which reads as zero otherwise
static bool swift_read_s32(RBinSwiftLoader *ld, ut64 va, st32 *v) {
	ut8 b[4] = {0};
	const int n = ld->read_at (ld->user, va, b, sizeof (b));
	*v = (st32)r_read_le32 (b);
	return n == sizeof (b);
}

static st32 swift_s32(RBinSwiftLoader *ld, ut64 va) {
	st32 v;
	swift_read_s32 (ld, va, &v);
	return v;
}

static char *swift_str(RBinSwiftLoader *ld, ut64 va) {
	char buf[256];
	const int n = ld->read_at (ld->user, va, (ut8 *)buf, sizeof (buf) - 1);
	if (n < 1) {
		return NULL;
	}
	buf[n] = 0;
	return (*buf && (ut8)*buf != 0xff)? strdup (buf): NULL;
}

// everything fits in the file, but it can be shared, overlap or loop, so bound what walking it adds up to
static bool swift_account(RBinSwiftLoader *ld, ut64 size) {
	// parents are charged on every visit, so allow some slack over the file size
	const ut64 max = 4 * ld->bf->size;
	if (ld->walked_size == UT64_MAX) {
		return false;
	}
	if (size > max || ld->walked_size > max - size) {
		R_LOG_WARN ("The swift metadata adds up to more than 4 times the file size, ignoring the rest");
		ld->walked_size = UT64_MAX;
		return false;
	}
	ld->walked_size += size;
	return true;
}

// fully qualified dotted name of a context descriptor ("CryptoKit.P256.Signing")
static char *swift_context_qualname(RBinSwiftLoader *ld, ut64 va);

// resolve an indirect symbolic reference: va holds a pointer (or bind) to a descriptor
static char *swift_indirect_qualname(RBinSwiftLoader *ld, ut64 va) {
	ut64 target = 0;
	char *name = ld->slot (ld->user, va, &target);
	if (name) {
		const char *rn = name;
		while (*rn == '_') {
			rn++;
		}
		if (r_str_startswith (rn, "$s")) {
			size_t l = strlen (rn + 2);
			if (l > 2 && !strcmp (rn + l, "Mn")) {
				l -= 2; // drop the "nominal type descriptor" suffix
			}
			char *res = r_bin_demangle_swift_typeref ((const ut8 *)rn + 2, l, 0, NULL, NULL);
			if (res) {
				free (name);
				return res;
			}
		}
		if (rn != name) {
			char *res = strdup (rn);
			free (name);
			return res;
		}
		return name;
	}
	return target? swift_context_qualname (ld, target): NULL;
}

static char *swift_symref_resolve(void *user, ut64 addr, bool indirect) {
	RBinSwiftLoader *ld = user;
	return indirect? swift_indirect_qualname (ld, addr): swift_context_qualname (ld, addr);
}

static char *swift_context_qualname(RBinSwiftLoader *ld, ut64 va) {
	if (ld->depth > MAX_SWIFT_DEPTH || !swift_account (ld, 12)) {
		return NULL;
	}
	const ut32 flags = (ut32)swift_s32 (ld, va);
	const int kind = flags & 0x1f;
	char *name = NULL;
	if (kind == SWIFT_CDK_MODULE || kind == SWIFT_CDK_PROTOCOL || kind >= SWIFT_CDK_CLASS) {
		const st32 nrel = swift_s32 (ld, va + 8);
		if (nrel) {
			name = swift_str (ld, va + 8 + nrel);
		}
	}
	if (kind == SWIFT_CDK_MODULE) {
		return name;
	}
	const st32 prel = swift_s32 (ld, va + 4);
	if (prel) {
		const ut64 pva = va + 4 + (prel & ~1);
		char *pn;
		ld->depth++;
		if (prel & 1) {
			pn = swift_indirect_qualname (ld, pva);
		} else {
			pn = swift_context_qualname (ld, pva);
		}
		ld->depth--;
		if (pn && name) {
			char *res = r_str_newf ("%s.%s", pn, name);
			free (pn);
			free (name);
			return res;
		}
		if (pn) {
			return pn; // anonymous/extension context in between
		}
	}
	return name;
}

// mangled context chain ("9CryptoKit4P256O7SigningO9PublicKeyV") used to
// attribute symbols to types; returns NULL for non-nominal contexts
static char *swift_context_mangled(RBinSwiftLoader *ld, ut64 va) {
	if (ld->depth > MAX_SWIFT_DEPTH || !swift_account (ld, 12)) {
		return NULL;
	}
	const ut32 flags = (ut32)swift_s32 (ld, va);
	const int kind = flags & 0x1f;
	char kindchar = 0;
	switch (kind) {
	case SWIFT_CDK_CLASS: kindchar = 'C'; break;
	case SWIFT_CDK_STRUCT: kindchar = 'V'; break;
	case SWIFT_CDK_ENUM: kindchar = 'O'; break;
	case SWIFT_CDK_MODULE: break;
	default:
		return NULL;
	}
	const st32 nrel = swift_s32 (ld, va + 8);
	char *name = nrel? swift_str (ld, va + 8 + nrel): NULL;
	if (R_STR_ISEMPTY (name)) {
		free (name);
		return NULL;
	}
	char *res = NULL;
	if (kind == SWIFT_CDK_MODULE) {
		res = r_str_newf ("%d%s", (int)strlen (name), name);
	} else {
		const st32 prel = swift_s32 (ld, va + 4);
		ut64 pva = prel? va + 4 + (prel & ~1): 0;
		if (pva && (prel & 1)) {
			ut64 target = 0;
			free (ld->slot (ld->user, pva, &target));
			pva = target;
		}
		if (pva) {
			ld->depth++;
			char *pn = swift_context_mangled (ld, pva);
			ld->depth--;
			if (pn) {
				res = r_str_newf ("%s%d%s%c", pn, (int)strlen (name), name, kindchar);
				free (pn);
			}
		}
	}
	free (name);
	return res;
}

// read a (possibly symbolic) mangled type name at va and return its demangled form
static char *swift_read_typeref_at(RBinSwiftLoader *ld, ut64 va, ut64 left, const char **storage) {
	ut8 buf[256] = {0};
	const int n = ld->read_at (ld->user, va, buf, R_MIN (left, sizeof (buf) - 1));
	if (n < 2) {
		return NULL;
	}
	int i = 0;
	while (i < n && buf[i]) {
		if (buf[i] <= 0x17) {
			i += 5;
		} else if (buf[i] <= 0x1f) {
			i += 9;
		} else {
			i++;
		}
	}
	if (left != UT64_MAX && i >= n) {
		return NULL;
	}
	if (storage) {
		// A single symbolic context with optional weak storage, direct or boxed.
		if (i > 5 && (buf[0] == 1 || buf[0] == 2)) {
			if (i == 9 && !memcmp (buf + 5, "SgXw", 4)) {
				*storage = "weak";
			} else if (i == 13 && !memcmp (buf + 5, "SgXwz_Xx", 8)) {
				*storage = "weak_box";
			}
		}
	}
	i = R_MIN (i, n);
	if (i < 1 || !swift_account (ld, i)) {
		return NULL;
	}
	return r_bin_demangle_swift_typeref (buf, i, va, swift_symref_resolve, ld);
}

static char *swift_read_typeref(RBinSwiftLoader *ld, ut64 va) {
	return swift_read_typeref_at (ld, va, UT64_MAX, NULL);
}

static SwiftType swift_parse_type_entry(RBinSwiftLoader *ld, ut64 typeaddr) {
	SwiftType st = {0};
	const ut32 flags = (ut32)swift_s32 (ld, typeaddr);
	const int kind = flags & 0x1f;
	if (kind != SWIFT_CDK_CLASS && kind != SWIFT_CDK_STRUCT && kind != SWIFT_CDK_ENUM) {
		return st;
	}
#define NCD(x) (typeaddr + ((x) * 4) + swift_s32 (ld, typeaddr + ((x) * 4)))
	st.valid = true;
	st.kind = kind;
	st.flags = flags;
	st.addr = typeaddr;
	st.name_addr = NCD (2);
	st.fields = swift_s32 (ld, typeaddr + 16)? NCD (4): UT64_MAX;
	if (kind == SWIFT_CDK_CLASS) {
		if (swift_s32 (ld, typeaddr + 20)) {
			st.super_addr = NCD (5);
		}
		const ut32 tcd = flags >> 16;
		if ((tcd & (SWIFT_TCD_CLASS_HAS_VTABLE | SWIFT_TCD_CLASS_HAS_OVERRIDE_TABLE)) && !(tcd & (1 << 3))) {
			ut64 p = typeaddr + 11 * 4;
			if (flags & (1 << 7)) { // generic: skip the generic context header
				const ut32 nparams = (ut32)swift_s32 (ld, p + 8) & 0xffff;
				const ut32 nreqs = ((ut32)swift_s32 (ld, p + 8)) >> 16;
				if (!nparams || nparams > MAX_SWIFT_MEMBERS || nreqs > MAX_SWIFT_MEMBERS || swift_s32 (ld, p + 12) & 0xffff0000) {
					return st;
				}
				p += 16 + ((nparams + 3) & ~3) + nreqs * 12;
			}
			if (tcd & SWIFT_TCD_CLASS_HAS_RESILIENT_SUPER) {
				p += 4;
			}
			switch (SWIFT_TCD_METAINIT (tcd)) {
			case 1: p += 12; break; // singleton metadata initialization
			case 2: p += 4; break; // foreign metadata initialization
			}
			if (tcd & SWIFT_TCD_CLASS_HAS_VTABLE) {
				st.vtable = p;
				const ut32 count = (ut32)swift_s32 (ld, p + 4);
				if (count > MAX_SWIFT_MEMBERS) {
					return st;
				}
				p += 8 + count * 8;
			}
			if (tcd & SWIFT_TCD_CLASS_HAS_OVERRIDE_TABLE) {
				st.overrides = p;
			}
		}
	}
	return st;
}

static void swift_note_metadata(RBinSwiftLoader *ld, ut64 desc, ut64 meta) {
	bool found = false;
	ut64 prior = ht_uu_find (ld->meta_by_desc, desc, &found);
	// A second candidate invalidates the association regardless of order.
	ht_uu_update (ld->meta_by_desc, desc, found && prior != meta? 0: meta);
}

static void swift_build_metadata_map(RBinSwiftLoader *ld) {
	if (swift_names_only (ld->bf)) {
		return;
	}
	ld->meta_by_desc = ht_uu_new0 ();
	if (!ld->meta_by_desc) {
		return;
	}
	// The Mach-O loader has already applied ordinary and authenticated rebases.
	// A struct metadata record starts with kind 0x200 and its descriptor pointer.
	ut64 va = ld->const_va;
	ut64 left = ld->const_size;
	if (!(va & 7) && left <= UT64_MAX - va) {
		while (left >= 16) {
			ut8 buf[4096];
			const int len = R_MIN (left, sizeof (buf));
			if (ld->read_at (ld->user, va, buf, len) != len) {
				break;
			}
			int i;
			for (i = 0; i <= len - 16; i += 8) {
				if (r_read_le64 (buf + i) == 0x200) {
					const ut64 desc = r_read_le64 (buf + i + 8);
					if (desc && !(desc & 3)) {
						swift_note_metadata (ld, desc, va + i);
					}
				}
			}
			va += i;
			left -= i;
		}
	}
	if (!ld->symbols || !ld->slot) {
		return;
	}
	RBinSymbol *sym;
	R_VEC_FOREACH (ld->symbols, sym) {
		const char *sn = r_bin_name_tostring2 (sym->name, 'o');
		while (*sn == '_') {
			sn++;
		}
		if (!r_str_startswith (sn, "$s")) {
			continue;
		}
		// type metadata symbols end in "N" (nominal type metadata), but not
		// "Mn" (descriptor), "Ma" (access fn) or the "M*"/"W*" helpers.
		const size_t l = strlen (sn);
		if (l < 3 || sn[l - 1] != 'N' || sn[l - 2] == 'M' || sym->vaddr > UT64_MAX - 15) {
			continue;
		}
		// second word of the metadata points to its context descriptor
		ut64 desc = 0;
		char *nm = ld->slot (ld->user, sym->vaddr + 8, &desc);
		free (nm);
		if (desc) {
			swift_note_metadata (ld, desc, sym->vaddr);
		}
	}
}

// Read the entire static offset vector before publishing even the first offset.
static ut8 *swift_struct_offsets(RBinSwiftLoader *ld, ut64 desc, ut32 count) {
	if (!ld->meta_by_desc || !count || desc > UT64_MAX - 27) {
		return NULL;
	}
	const ut64 meta = ht_uu_find (ld->meta_by_desc, desc, NULL);
	st32 flags, nfields, fovo;
	if (!meta || !swift_read_s32 (ld, desc, &flags)
			|| (flags & (1 << 7)) || SWIFT_TCD_METAINIT ((ut32)flags >> 16)
			|| !swift_read_s32 (ld, desc + 20, &nfields) || (ut32)nfields != count
			|| !swift_read_s32 (ld, desc + 24, &fovo) || fovo < 2) {
		return NULL;
	}
	const ut64 delta = (ut64)fovo * 8;
	const int len = count * 4; // swift_parse_fields bounds count to 2048
	if (meta > UT64_MAX - delta - len) {
		return NULL;
	}
	if (ld->const_size && meta >= ld->const_va && meta - ld->const_va < ld->const_size
			&& delta + len > ld->const_size - (meta - ld->const_va)) {
		return NULL;
	}
	ut8 *offsets = malloc (len);
	if (!offsets || ld->read_at (ld->user, meta + delta, offsets, len) != len) {
		free (offsets);
		return NULL;
	}
	ut32 i, last = 0;
	for (i = 0; i < count; i++) {
		const ut32 off = r_read_le32 (offsets + i * 4);
		if ((!i && off) || off > ST32_MAX || off < last) {
			free (offsets);
			return NULL;
		}
		last = off;
	}
	return offsets;
}

static void swift_parse_fields(RBinSwiftLoader *ld, RBinClass *klass, ut64 fd, ut64 desc, bool is_struct, bool is_enum) {
	const ut32 nfields = (ut32)swift_s32 (ld, fd + 12);
	const ut32 recsize = ((ut32)swift_s32 (ld, fd + 8)) >> 16;
	if (recsize != 12 || nfields > 2048) {
		R_LOG_DEBUG ("Unexpected swift field descriptor at 0x%08"PFMT64x, fd);
		return;
	}
	if (!swift_account (ld, (ut64)nfields * 12)) {
		return;
	}
	ut8 *offsets = is_struct? swift_struct_offsets (ld, desc, nfields): NULL;
	ut32 i;
	for (i = 0; i < nfields; i++) {
		const ut64 rec = fd + 16 + (i * 12);
		const ut32 rflags = (ut32)swift_s32 (ld, rec);
		const st32 trel = swift_s32 (ld, rec + 4);
		const st32 nrel = swift_s32 (ld, rec + 8);
		char *field_name = nrel? swift_str (ld, rec + 8 + nrel): NULL;
		if (R_STR_ISEMPTY (field_name)) {
			free (field_name);
			break;
		}
		RBinField *field = RVecRBinField_emplace_back (&klass->fields);
		if (!field) {
			free (field_name);
			break;
		}
		memset (field, 0, sizeof (RBinField));
		if (trel) {
			char *ftype = swift_read_typeref (ld, rec + 4 + trel);
			if (ftype) {
				field->type = r_bin_name_new (ftype);
				free (ftype);
			}
		}
		field->name = r_bin_name_new (field_name);
		char *fname = r_name_filter_dup (field_name);
		if (fname) {
			r_bin_name_filtered (field->name, fname);
			free (fname);
		}
		free (field_name);
		field->vaddr = rec;
		field->attr.kind = R_BIN_FIELD_KIND_PROPERTY;
		if (offsets) {
			field->attr.offset = r_read_le32 (offsets + i * 4);
			field->attr.flags |= R_BIN_ATTR_FIELD_OFFSET;
		}
		if (is_enum) {
			field->attr.flags |= R_BIN_ATTR_ENUM;
			if ((rflags & 1) && trel) {
				field->attr.flags |= R_BIN_ATTR_INDIRECT;
			}
		} else if (!(rflags & 2)) {
			field->attr.flags |= R_BIN_ATTR_CONST; // let, not var
		}
	}
	free (offsets);
}

static bool swift_resilient_super(SwiftType st) {
	return (st.flags >> 16) & SWIFT_TCD_CLASS_HAS_RESILIENT_SUPER;
}

// Positive offsets are fixed metadata slots. Complement relative slots so
// the first immediate member stays distinct from an unknown offset (zero).
static int swift_vtable_slot(RBinSwiftLoader *ld, SwiftType st, ut32 index) {
	if (!st.vtable) {
		return 0;
	}
	const bool relative = swift_resilient_super (st);
	if (relative && (!st.super_addr || !swift_s32 (ld, st.addr + 24))) {
		return 0;
	}
	const st32 base = swift_s32 (ld, st.vtable);
	const st32 words = swift_s32 (ld, st.addr + (relative? 32: 28));
	const ut32 count = (ut32)swift_s32 (ld, st.vtable + 4);
	if (base < 0 || (!relative && !base) || words <= base || count > MAX_SWIFT_MEMBERS || count > (ut32)(words - base) || index >= count) {
		return 0;
	}
	const int slot = base + index;
	return relative? ~slot: slot;
}

static ut64 swift_relative_address(ut64 at, st32 rel) {
	if (!rel || (rel < 0? at < (ut64)-(st64)rel: at > UT64_MAX - rel)) {
		return 0;
	}
	return at + rel;
}

static ut64 swift_relative_target(RBinSwiftLoader *ld, ut64 at, st32 rel, bool indirect) {
	ut64 target = swift_relative_address (at, rel);
	if (!target) {
		return 0;
	}
	if (indirect) {
		ut64 value = 0;
		char *name = ld->slot (ld->user, target, &value);
		free (name);
		target = value;
	}
	return (target & 3)? 0: target;
}

// An async method's relative implementation field can point to a function
// pointer descriptor. Only follow it when the async entry list agrees.
static ut64 swift_async_implementation(RBinSwiftLoader *ld, ut64 desc) {
	st32 rel, size;
	if (!ld->kv || (desc & 3) || desc > UT64_MAX - 8 || !swift_read_s32 (ld, desc, &rel)
			|| !swift_read_s32 (ld, desc + 4, &size) || size < 16 || (size & 7)) {
		return 0;
	}
	const ut64 entry = swift_relative_target (ld, desc, rel, false);
	const char *role = entry? sdb_const_getf (ld->kv, 0, "swift.async.0x%" PFMT64x ".role", entry): NULL;
	if (!role || strcmp (role, "entry")) {
		return 0;
	}
	sdb_num_setf (ld->kv, entry, 0, "swift.descriptor.0x%" PFMT64x ".entry", desc);
	sdb_num_setf (ld->kv, size, 0, "swift.descriptor.0x%" PFMT64x ".context_size", desc);
	return entry;
}

static bool swift_range(ut64 start, ut64 size, ut64 addr, ut64 len) {
	return addr >= start && len <= size && addr - start <= size - len && addr <= UT64_MAX - len;
}

// A yield-once property accessor returns the continuation in x0 and the
// projected field in x1. Accept an adjacent, independently listed function
// only when the address materialized in x0 points at that exact boundary.
static ut64 swift_yield_resume(RBinSwiftLoader *ld, ut64 entry) {
	if (!ld->arm64 || !ld->symbols_ht || !swift_range (ld->text_va, ld->text_size, entry, 24)) {
		return 0;
	}
	ut8 buf[96];
	const int len = R_MIN (sizeof (buf), ld->text_size - (entry - ld->text_va));
	if (ld->read_at (ld->user, entry, buf, len) != len) {
		return 0;
	}
	int i;
	for (i = 0; i + 24 <= len; i += 4) {
		const ut32 op = r_read_le32 (buf + i);
		if ((op & 0xfc000000) == 0x14000000 || (op & 0xfe000000) == 0xd6000000
				|| (op & 0xff000000) == 0x54000000 || (op & 0x7c000000) == 0x34000000) {
			break;
		}
		const ut64 pc = entry + i;
		const ut64 resume = pc + 20;
		// ADRP x0, page; ADD x0, x0, lo12; ADD x1, x20, field; LDP fp, lr; RET.
		const ut32 adrp = (pc >> 12) == (resume >> 12)? 0x90000000: 0xb0000000;
		if (op == adrp && r_read_le32 (buf + i + 4) == (0x91000000 | ((resume & 0xfff) << 10))
				&& (r_read_le32 (buf + i + 8) & 0xffc003ff) == 0x91000281
				&& (r_read_le32 (buf + i + 12) & 0xffc07fff) == 0xa8c07bfd
				&& r_read_le32 (buf + i + 16) == 0xd65f03c0
				&& ht_up_find (ld->symbols_ht, resume, NULL)
				&& !sdb_const_getf (ld->kv, 0, "swift.async.0x%" PFMT64x ".role", resume)) {
			return resume;
		}
	}
	return 0;
}

static void swift_add_method(RBinSwiftLoader *ld, RBinClass *klass, const char *prefix, ut32 index,
		ut32 mflags, ut64 record, ut64 method_addr, int slot, const char *owner) {
	if (mflags & SWIFT_MDF_ASYNC) {
		const ut64 entry = swift_async_implementation (ld, method_addr);
		if (entry) {
			method_addr = entry;
		}
	} else if (ld->kv && (SWIFT_MDF_KIND (mflags) == 4 || SWIFT_MDF_KIND (mflags) == 5)
			&& swift_range (ld->text_va, ld->text_size, method_addr, 4)) {
		const char *kind = SWIFT_MDF_KIND (mflags) == 4? "modify": "read";
		sdb_setf (ld->kv, kind, 0, "swift.coroutine.0x%" PFMT64x ".kind", record);
		sdb_num_setf (ld->kv, method_addr, 0, "swift.coroutine.0x%" PFMT64x ".entry", record);
		const ut64 resume = swift_yield_resume (ld, method_addr);
		if (resume) {
			sdb_num_setf (ld->kv, resume, 0, "swift.coroutine.0x%" PFMT64x ".resume", record);
		}
	}
	RBinSymbol *bs = ld->symbols_ht? ht_up_find (ld->symbols_ht, method_addr, NULL): NULL;
	RBinSymbol *sym;
	if (bs) {
		const char *rawname = r_bin_name_tostring2 (bs->name, 'o');
		sym = r_bin_symbol_new (rawname, method_addr, method_addr);
		const char *rn = rawname;
		while (*rn == '_') {
			rn++;
		}
		char *dname = NULL;
		ut64 mattr = 0;
		if (prefix && r_str_startswith (rn, "$s") && r_str_startswith (rn + 2, prefix)) {
			dname = r_bin_demangle_swift_member (prefix, rn + 2 + strlen (prefix), &mattr);
			sym->attr.flags |= mattr;
		}
		if (!dname) {
			dname = r_bin_demangle (ld->bf, "swift", rawname, 0, false);
		}
		if (dname) {
			r_bin_name_demangled (sym->name, dname);
			free (dname);
		}
	} else {
		static const char *kindnames[] = { "method", "init", "getter", "setter", "modify", "read" };
		char *mname = r_str_newf ("%s.%d", kindnames[SWIFT_MDF_KIND (mflags)], index);
		sym = r_bin_symbol_new (mname, method_addr, method_addr);
		free (mname);
	}
	switch (SWIFT_MDF_KIND (mflags)) {
	case 1: sym->attr.flags |= R_BIN_ATTR_CONSTRUCTOR; break;
	case 2: sym->attr.flags |= R_BIN_ATTR_GETTER; break;
	case 3: sym->attr.flags |= R_BIN_ATTR_SETTER; break;
	}
	if (!(mflags & SWIFT_MDF_INSTANCE)) {
		sym->attr.flags |= R_BIN_ATTR_STATIC;
	}
	if (mflags & SWIFT_MDF_ASYNC) {
		sym->attr.flags |= R_BIN_ATTR_ASYNC;
	}
	if (slot) {
		// Store Swift word slots separately to keep existing method flags stable.
		sym->attr.offset = slot;
		sym->attr.ns = owner? strdup (owner): NULL;
	}
	sym->attr.lang = R_BIN_LANG_SWIFT;
	RVecRBinSymbol_push_back (&klass->methods, sym);
	free (sym);
}

static void swift_parse_vtable(RBinSwiftLoader *ld, RBinClass *klass, SwiftType st, const char *prefix) {
	const ut64 vt = st.vtable;
	const ut32 vtsize = (ut32)swift_s32 (ld, vt + 4);
	if (vtsize > MAX_SWIFT_MEMBERS || !swift_account (ld, (ut64)vtsize * 8)) {
		return;
	}
	ut32 i;
	for (i = 0; i < vtsize; i++) {
		const ut64 mdesc = vt + 8 + (i * 8);
		const ut32 mflags = (ut32)swift_s32 (ld, mdesc);
		const st32 irel = swift_s32 (ld, mdesc + 4);
		if (irel && SWIFT_MDF_KIND (mflags) <= 5) {
			swift_add_method (ld, klass, prefix, i, mflags, mdesc, mdesc + 4 + irel, swift_vtable_slot (ld, st, i), NULL);
		}
	}
}

// An override references the declaring class and a particular method
// descriptor. The implementation address alone can name several slots.
static ut64 swift_descriptor_ref(RBinSwiftLoader *ld, ut64 at) {
	const st32 rel = swift_s32 (ld, at);
	return swift_relative_target (ld, at, rel & ~1, rel & 1);
}

static bool swift_has_ancestor(RBinSwiftLoader *ld, SwiftType st, ut64 base) {
	int depth;
	for (depth = 0; depth < MAX_SWIFT_DEPTH && st.super_addr; depth++) {
		ut8 kind;
		if (ld->read_at (ld->user, st.super_addr, &kind, 1) != 1 || (kind != 1 && kind != 2)) {
			break;
		}
		const ut64 at = st.super_addr + 1;
		const ut64 parent = swift_relative_target (ld, at, swift_s32 (ld, at), kind == 2);
		if (!parent || parent == st.addr) {
			break;
		}
		if (parent == base) {
			return true;
		}
		st = swift_parse_type_entry (ld, parent);
	}
	return false;
}

static void swift_parse_overrides(RBinSwiftLoader *ld, RBinClass *klass, SwiftType st, const char *prefix) {
	const ut32 count = (ut32)swift_s32 (ld, st.overrides);
	if (count > MAX_SWIFT_MEMBERS || !swift_account (ld, (ut64)count * 12)) {
		return;
	}
	ut32 i;
	for (i = 0; i < count; i++) {
		const ut64 rec = st.overrides + 4 + i * 12;
		const ut64 base = swift_descriptor_ref (ld, rec);
		const ut64 method = swift_descriptor_ref (ld, rec + 4);
		const st32 impl = swift_s32 (ld, rec + 8);
		if (!base || !method || !impl || !swift_has_ancestor (ld, st, base)) {
			continue;
		}
		const SwiftType parent = swift_parse_type_entry (ld, base);
		const ut64 first = parent.vtable + 8;
		if (!parent.vtable || method < first || (method - first) % 8 || method - first >= MAX_SWIFT_MEMBERS * 8) {
			continue;
		}
		const ut32 index = (method - first) / 8;
		const int slot = swift_vtable_slot (ld, parent, index);
		st32 flags;
		if (!slot || (!swift_resilient_super (st) && (slot < 0 || slot >= swift_s32 (ld, st.addr + 28)))
				|| !swift_read_s32 (ld, method, &flags) || SWIFT_MDF_KIND (flags) > 5) {
			continue;
		}
		char *owner = swift_context_qualname (ld, base);
		if (R_STR_ISNOTEMPTY (owner)) {
			swift_add_method (ld, klass, prefix, index, flags, rec, rec + 8 + impl, slot, owner);
		}
		free (owner);
	}
}

// The generic context follows the fixed nominal descriptor. Parameter bytes
// are rounded up to a word before the 12-byte requirement records.
static void swift_generic_context(RBinSwiftLoader *ld, SwiftType st) {
	const int fixed = st.kind == SWIFT_CDK_CLASS? 44: 28;
	if (!ld->kv || !(st.flags & 0x80) || st.addr > UT64_MAX - fixed - 16) {
		return;
	}
	const ut64 start = st.addr + fixed;
	ut8 header[16];
	if (ld->read_at (ld->user, start, header, sizeof (header)) != sizeof (header)) {
		return;
	}
	const ut32 params = r_read_le16 (header + 8);
	const ut32 reqs = r_read_le16 (header + 10);
	const ut32 keys = r_read_le16 (header + 12);
	const ut32 flags = r_read_le16 (header + 14);
	if (!params || params > MAX_SWIFT_MEMBERS || reqs > MAX_SWIFT_MEMBERS) {
		return;
	}
	const ut32 padded = (params + 3) & ~3;
	const int len = padded + 12 * reqs;
	ut8 buf[MAX_SWIFT_MEMBERS * 13];
	if (start + 16 > UT64_MAX - len || !swift_account (ld, 16 + len)
			|| ld->read_at (ld->user, start + 16, buf, len) != len) {
		return;
	}
	sdb_num_setf (ld->kv, params, 0, "swift.generic.0x%" PFMT64x ".parameters", st.addr);
	sdb_num_setf (ld->kv, reqs, 0, "swift.generic.0x%" PFMT64x ".requirements", st.addr);
	sdb_num_setf (ld->kv, keys, 0, "swift.generic.0x%" PFMT64x ".key_arguments", st.addr);
	sdb_num_setf (ld->kv, flags, 0, "swift.generic.0x%" PFMT64x ".flags", st.addr);
	ut32 i;
	for (i = 0; i < params; i++) {
		sdb_num_setf (ld->kv, buf[i], 0, "swift.generic.0x%" PFMT64x ".parameter.%u.flags", st.addr, i);
	}
	for (i = 0; i < reqs; i++) {
		const ut32 off = padded + i * 12;
		const ut64 rec = start + 16 + off;
		const ut32 kind = r_read_le32 (buf + off);
		sdb_num_setf (ld->kv, rec, 0, "swift.generic.0x%" PFMT64x ".requirement.%u.record", st.addr, i);
		sdb_num_setf (ld->kv, kind, 0, "swift.generic.0x%" PFMT64x ".requirement.%u.flags", st.addr, i);
		// Only protocol requirements carry a relative protocol descriptor here.
		if (!(kind & 0x1f) && !(r_read_le32 (buf + off + 8) & 2)) {
			const ut64 pd = swift_descriptor_ref (ld, rec + 8);
			if (pd && (swift_s32 (ld, pd) & 0x1f) == SWIFT_CDK_PROTOCOL) {
				sdb_num_setf (ld->kv, pd, 0, "swift.generic.0x%" PFMT64x ".requirement.%u.protocol", st.addr, i);
			}
		}
	}
}

static void swift_parse_type(RBinSwiftLoader *ld, RList *list, SwiftType st) {
	RBinFile *bf = ld->bf;
	char *qname = swift_context_qualname (ld, st.addr);
	char *otypename = qname? qname: swift_str (ld, st.name_addr);
	if (R_STR_ISEMPTY (otypename)) {
		R_LOG_DEBUG ("swift-type-parse missing name");
		free (otypename);
		return;
	}
	RBinClass *klass = r_bin_class_new (otypename, NULL, false);
	char *typename = r_name_filter_dup (otypename);
	if (typename) {
		r_bin_name_filtered (klass->name, typename);
		free (typename);
	}
	klass->origin = R_BIN_CLASS_ORIGIN_BIN;
	switch (st.kind) {
	case SWIFT_CDK_ENUM:
		klass->attr.flags |= R_BIN_ATTR_ENUM;
		break;
	case SWIFT_CDK_STRUCT:
		klass->attr.flags |= R_BIN_ATTR_STRUCT;
		break;
	}
	if (st.super_addr) {
		char *sname = swift_read_typeref (ld, st.super_addr);
		if (R_STR_ISNOTEMPTY (sname)) {
			klass->super = r_list_newf ((void *)r_bin_name_free);
			r_list_append (klass->super, r_bin_name_new (sname));
		}
		free (sname);
	}
	klass->addr = st.addr;
	klass->attr.lang = R_BIN_LANG_SWIFT;
	klass->index = r_list_length (bf->bo->classes) + r_list_length (list);
	r_list_append (list, klass);
	char *mangled = ld->mangled_ht? swift_context_mangled (ld, st.addr): NULL;
	if (mangled && ld->mangled_ht) {
		ht_pp_insert (ld->mangled_ht, mangled, klass);
	}
	if (!swift_names_only (bf)) {
		if (ld->kv && st.addr <= UT64_MAX - 16) {
			const ut64 accessor = swift_relative_target (ld, st.addr + 12, swift_s32 (ld, st.addr + 12), false);
			if (accessor && swift_range (ld->text_va, ld->text_size, accessor, 4)) {
				sdb_num_setf (ld->kv, accessor, 0, "swift.type.0x%" PFMT64x ".accessor", st.addr);
			}
		}
		swift_generic_context (ld, st);
		if (st.fields != UT64_MAX) {
			swift_parse_fields (ld, klass, st.fields, st.addr,
				st.kind == SWIFT_CDK_STRUCT, st.kind == SWIFT_CDK_ENUM);
		}
		if (st.vtable) {
			swift_parse_vtable (ld, klass, st, mangled);
		}
		if (st.overrides && st.super_addr) {
			swift_parse_overrides (ld, klass, st, mangled);
		}
	}
	free (mangled);
	free (otypename);
}

// Signature constraints precede the witness requirements. Slot zero is the
// conformance, and associated types and base protocols also consume slots.
static void swift_protocol_requirements(RBinSwiftLoader *ld, ut64 pd) {
	if (!ld->kv || swift_names_only (ld->bf) || pd > UT64_MAX - 24) {
		return;
	}
	st32 signature, count;
	if (!swift_read_s32 (ld, pd + 12, &signature) || !swift_read_s32 (ld, pd + 16, &count)
			|| signature < 0 || signature > MAX_SWIFT_MEMBERS || count < 0 || count > MAX_SWIFT_MEMBERS) {
		return;
	}
	const int len = signature * 12 + count * 8;
	ut8 buf[MAX_SWIFT_MEMBERS * 20];
	if (len && ((ut64)len > UT64_MAX - (pd + 24) || !swift_account (ld, len)
			|| ld->read_at (ld->user, pd + 24, buf, len) != len)) {
		return;
	}
	sdb_num_setf (ld->kv, signature, 0, "swift.protocol.0x%" PFMT64x ".constraints", pd);
	sdb_num_setf (ld->kv, count, 0, "swift.protocol.0x%" PFMT64x ".requirements", pd);
	const char *kinds[] = { "base", "method", "init", "getter", "setter", "read", "modify", "associated_type", "associated_conformance" };
	int i;
	for (i = 0; i < count; i++) {
		const ut32 flags = r_read_le32 (buf + signature * 12 + i * 8);
		const ut32 kind = flags & 15;
		const char *name = kind < R_ARRAY_SIZE (kinds) && !(flags & 0xffc0)? kinds[kind]: "unknown";
		sdb_setf (ld->kv, name, 0, "swift.protocol.0x%" PFMT64x ".slot.%d.kind", pd, i + 1);
		sdb_num_setf (ld->kv, flags, 0, "swift.protocol.0x%" PFMT64x ".slot.%d.flags", pd, i + 1);
	}
}

static void swift_parse_protocols(RBinSwiftLoader *ld, RList *list, ut64 va, ut64 size, int limit) {
	RBinFile *bf = ld->bf;
	RBitset *seen = r_bitset_new ();
	ut32 i;
	for (i = 0; i < size / 4; i++) {
		if (limit > 0 && r_list_length (list) >= limit) {
			break;
		}
		const ut64 entry = va + (i * 4);
		st32 rel;
		if (!swift_read_s32 (ld, entry, &rel)) {
			break; // the section declares more entries than the file holds
		}
		if (!rel) {
			continue;
		}
		const ut64 pd = swift_relative_target (ld, entry, rel, false);
		if (!pd || pd > UT64_MAX - 24 || (swift_s32 (ld, pd) & 0x1f) != SWIFT_CDK_PROTOCOL) {
			continue;
		}
		if (!r_bitset_set (seen, pd)) {
			R_LOG_DEBUG ("Repeated protocol descriptor 0x%08"PFMT64x" in swift5_protos", pd);
			continue;
		}
		char *qname = swift_context_qualname (ld, pd);
		if (R_STR_ISEMPTY (qname)) {
			free (qname);
			continue;
		}
		RBinClass *klass = r_bin_class_new (qname, NULL, false);
		klass->attr.flags |= R_BIN_ATTR_INTERFACE;
		klass->attr.lang = R_BIN_LANG_SWIFT;
		klass->origin = R_BIN_CLASS_ORIGIN_BIN;
		klass->addr = pd;
		swift_protocol_requirements (ld, pd);
		const st32 atrel = swift_s32 (ld, pd + 20);
		char *assoc = atrel? swift_str (ld, pd + 20 + atrel): NULL;
		if (R_STR_ISNOTEMPTY (assoc) && swift_account (ld, strlen (assoc))) {
			RList *names = r_str_split_list (assoc, " ", 0);
			RListIter *iter;
			const char *an;
			r_list_foreach (names, iter, an) {
				RBinField *field = RVecRBinField_emplace_back (&klass->fields);
				if (field) {
					memset (field, 0, sizeof (RBinField));
					field->name = r_bin_name_new (an);
					field->attr.kind = R_BIN_FIELD_KIND_PROPERTY;
					field->attr.flags = R_BIN_ATTR_ABSTRACT;
					field->vaddr = pd;
				}
			}
			r_list_free (names);
		}
		free (assoc);
		klass->index = r_list_length (bf->bo->classes) + r_list_length (list);
		r_list_append (list, klass);
		free (qname);
	}
	r_bitset_free (seen);
}

static char *swift_associated_ref(RBinSwiftLoader *ld, ut64 at, const ut8 *word) {
	const ut64 ref = swift_relative_address (at, (st32)r_read_le32 (word));
	if (!ref || !swift_range (ld->typeref_va, ld->typeref_size, ref, 1)) {
		return NULL;
	}
	return swift_read_typeref_at (ld, ref, ld->typeref_size - (ref - ld->typeref_va), NULL);
}

// Preserve each associated type substitution under its own descriptor. A
// protocol may have many conforming types and repeat the same member name.
static void swift_parse_associated(RBinSwiftLoader *ld, int limit) {
	if (!ld->kv || swift_names_only (ld->bf) || ld->associated_size > UT64_MAX - ld->associated_va) {
		return;
	}
	ut64 at = ld->associated_va;
	const ut64 end = at + ld->associated_size;
	int records = 0;
	while (end - at >= 16 && (limit <= 0 || records < limit)) {
		ut8 header[16];
		if (ld->read_at (ld->user, at, header, sizeof (header)) != sizeof (header)) {
			break;
		}
		const ut32 count = r_read_le32 (header + 8);
		if (count > MAX_SWIFT_MEMBERS || r_read_le32 (header + 12) != 8) {
			break;
		}
		ut8 buf[MAX_SWIFT_MEMBERS * 8];
		const int len = count * 8;
		if ((ut64)len > end - at - 16 || !swift_account (ld, 16 + len)
				|| (len && ld->read_at (ld->user, at + 16, buf, len) != len)) {
			break;
		}
		char *owner = swift_associated_ref (ld, at, header);
		char *protocol = swift_associated_ref (ld, at + 4, header + 4);
		if (R_STR_ISNOTEMPTY (owner) && R_STR_ISNOTEMPTY (protocol)) {
			sdb_setf (ld->kv, owner, 0, "swift.associated.0x%" PFMT64x ".type", at);
			sdb_setf (ld->kv, protocol, 0, "swift.associated.0x%" PFMT64x ".protocol", at);
			sdb_num_setf (ld->kv, count, 0, "swift.associated.0x%" PFMT64x ".count", at);
			ut32 i;
			for (i = 0; i < count; i++) {
				const ut64 rec = at + 16 + i * 8;
				const ut64 name = swift_relative_address (rec, (st32)r_read_le32 (buf + i * 8));
				if (!name || !swift_range (ld->reflstr_va, ld->reflstr_size, name, 1)) {
					continue;
				}
				char member[256];
				const int size = R_MIN (sizeof (member), ld->reflstr_size - (name - ld->reflstr_va));
				const int got = ld->read_at (ld->user, name, (ut8 *)member, size);
				if (got < 2 || !*member || !memchr (member, 0, got)) {
					continue;
				}
				char *type = swift_associated_ref (ld, rec + 4, buf + i * 8 + 4);
				if (R_STR_ISNOTEMPTY (type)) {
					sdb_setf (ld->kv, member, 0, "swift.associated.0x%" PFMT64x ".member.%u.name", at, i);
					sdb_setf (ld->kv, type, 0, "swift.associated.0x%" PFMT64x ".member.%u.type", at, i);
				}
				free (type);
			}
		}
		free (owner);
		free (protocol);
		at += 16 + len;
		records++;
	}
}

// Capture types are followed by pairs of metadata type and source references.
// The binding count describes the heap context, not more trailing records.
static void swift_parse_captures(RBinSwiftLoader *ld, int limit) {
	if (!ld->kv || swift_names_only (ld->bf) || ld->captures_size > UT64_MAX - ld->captures_va) {
		return;
	}
	ut64 at = ld->captures_va;
	const ut64 end = at + ld->captures_size;
	int records = 0;
	while (end - at >= 12 && (limit <= 0 || records < limit)) {
		ut8 header[12];
		if (ld->read_at (ld->user, at, header, sizeof (header)) != sizeof (header)) {
			break;
		}
		const ut32 count = r_read_le32 (header);
		const ut32 sources = r_read_le32 (header + 4);
		const ut32 bindings = r_read_le32 (header + 8);
		if (count > MAX_SWIFT_MEMBERS || sources > MAX_SWIFT_MEMBERS || bindings > MAX_SWIFT_MEMBERS) {
			break;
		}
		const int len = count * 4 + sources * 8;
		ut8 buf[MAX_SWIFT_MEMBERS * 12];
		if ((ut64)len > end - at - 12 || !swift_account (ld, 12 + len)
				|| (len && ld->read_at (ld->user, at + 12, buf, len) != len)) {
			break;
		}
		sdb_num_setf (ld->kv, count, 0, "swift.capture.0x%" PFMT64x ".count", at);
		sdb_num_setf (ld->kv, sources, 0, "swift.capture.0x%" PFMT64x ".sources", at);
		sdb_num_setf (ld->kv, bindings, 0, "swift.capture.0x%" PFMT64x ".bindings", at);
		ut32 i;
		for (i = 0; i < count + sources * 2; i++) {
			const st32 delta = (st32)r_read_le32 (buf + i * 4);
			const ut64 ref = swift_relative_address (at + 12 + i * 4, delta);
			if (!ref || !swift_range (ld->typeref_va, ld->typeref_size, ref, 1)) {
				continue;
			}
			if (i < count) {
				sdb_num_setf (ld->kv, ref, 0, "swift.capture.0x%" PFMT64x ".field.%u.typeref", at, i);
				const char *storage = NULL;
				const ut64 left = ld->typeref_size - (ref - ld->typeref_va);
				char *type = swift_read_typeref_at (ld, ref, left, &storage);
				if (storage) {
					sdb_setf (ld->kv, storage, 0, "swift.capture.0x%" PFMT64x ".field.%u.storage", at, i);
				}
				if (type) {
					sdb_setf (ld->kv, type, 0, "swift.capture.0x%" PFMT64x ".field.%u.type", at, i);
					free (type);
				}
			} else {
				const ut32 index = i - count;
				sdb_num_setf (ld->kv, ref, 0, "swift.capture.0x%" PFMT64x ".source.%u.%s",
					at, index / 2, (index & 1)? "expression": "typeref");
			}
		}
		at += 12 + len;
		records++;
	}
}

// Read only complete local witness tables. The Mach-O buffer has already
// applied chained rebases, including authenticated pointers.
static void swift_parse_conformances(RBinSwiftLoader *ld, RBitset *types, int limit) {
	if (!ld->kv || swift_names_only (ld->bf) || !ld->text_size || (ld->conformances_size & 3)
			|| ld->conformances_size > UT64_MAX - ld->conformances_va) {
		return;
	}
	ut64 n = ld->conformances_size / 4;
	if (limit > 0) {
		n = R_MIN (n, (ut64)limit);
	}
	ut64 i;
	for (i = 0; i < n; i++) {
		const ut64 at = ld->conformances_va + i * 4;
		st32 rel, flags;
		if (!swift_read_s32 (ld, at, &rel) || !swift_account (ld, 16)) {
			break;
		}
		const ut64 cd = swift_relative_target (ld, at, rel, false);
		// Conditional, resilient and generic patterns need their trailing records.
		if (!cd || cd > UT64_MAX - 16 || !swift_read_s32 (ld, cd + 12, &flags) || (flags & ~8)) {
			continue;
		}
		const ut64 pd = swift_descriptor_ref (ld, cd);
		const ut64 td = swift_relative_target (ld, cd + 4, swift_s32 (ld, cd + 4), flags & 8);
		const ut64 table = swift_relative_target (ld, cd + 8, swift_s32 (ld, cd + 8), false);
		if (!pd || !td || !table || (table & 7) || !r_bitset_test (types, td)) {
			continue;
		}
		const ut64 count = sdb_num_getf (ld->kv, NULL, "swift.protocol.0x%" PFMT64x ".requirements", pd);
		if (!count || count > MAX_SWIFT_MEMBERS) {
			continue;
		}
		const int len = (count + 1) * 8;
		ut8 buf[(MAX_SWIFT_MEMBERS + 1) * 8];
		if ((!swift_range (ld->const_va, ld->const_size, table, len)
				&& !swift_range (ld->auth_va, ld->auth_size, table, len)
				&& !swift_range (ld->data_va, ld->data_size, table, len))
				|| !swift_account (ld, len) || ld->read_at (ld->user, table, buf, len) != len
				|| r_read_le64 (buf) != cd) {
			continue;
		}
		sdb_num_setf (ld->kv, pd, 0, "swift.conformance.0x%" PFMT64x ".protocol", cd);
		sdb_num_setf (ld->kv, td, 0, "swift.conformance.0x%" PFMT64x ".type", cd);
		sdb_num_setf (ld->kv, table, 0, "swift.conformance.0x%" PFMT64x ".table", cd);
		ut32 slot;
		for (slot = 1; slot <= count; slot++) {
			const ut32 req = sdb_num_getf (ld->kv, NULL, "swift.protocol.0x%" PFMT64x ".slot.%u.flags", pd, slot);
			const ut32 kind = req & 15;
			if (!kind || kind > 6 || (req & 0xffc0)) {
				continue;
			}
			ut64 impl = r_read_le64 (buf + slot * 8);
			if (req & 0x20) {
				impl = swift_async_implementation (ld, impl);
			}
			if (impl && !(impl & 3) && swift_range (ld->text_va, ld->text_size, impl, 4)) {
				sdb_num_setf (ld->kv, impl, 0, "swift.conformance.0x%" PFMT64x ".slot.%u", cd, slot);
			}
		}
	}
}

// attribute exported swift symbols ($s<context><member>...) to their types
static void swift_attach_symbols(RBinSwiftLoader *ld) {
	RBinSymbol *bs;
	R_VEC_FOREACH (ld->symbols, bs) {
		const char *rn = r_bin_name_tostring2 (bs->name, 'o');
		while (*rn == '_') {
			rn++;
		}
		if (!r_str_startswith (rn, "$s")) {
			continue;
		}
		const char *p = rn + 2;
		RBinClass *klass = NULL;
		const char *rest = NULL;
		const char *q = p;
		const char *end = p + strlen (p);
		bool in_module = true;
		// swift_context_mangled () never builds keys with more contexts than this
		int depth;
		for (depth = 0; depth <= MAX_SWIFT_DEPTH && isdigit (*q) && *q != '0'; depth++) {
			const int n = atoi (q);
			q = r_str_trim_head_digits (q);
			if (n < 1 || n > end - q) {
				break;
			}
			q += n;
			if (*q && strchr ("CVO", *q)) {
				q++;
				char *prefix = r_str_ndup (p, q - p);
				RBinClass *k = ht_pp_find (ld->mangled_ht, prefix, NULL);
				free (prefix);
				if (k) {
					klass = k;
					rest = q;
				}
			} else if (!in_module) {
				break; // only the module segment comes without a kind marker
			}
			in_module = false;
		}
		if (!klass || !rest || !*rest) {
			continue;
		}
		ut64 attr = 0;
		char *prefix = r_str_ndup (p, rest - p);
		char *mname = r_bin_demangle_swift_member (prefix, rest, &attr);
		free (prefix);
		if (!mname) {
			continue;
		}
		// skip if this address is already covered by a vtable method
		bool dupe = false;
		RBinSymbol *ms;
		R_VEC_FOREACH (&klass->methods, ms) {
			if (ms->vaddr == bs->vaddr) {
				dupe = true;
				break;
			}
		}
		if (dupe) {
			free (mname);
			continue;
		}
		RBinSymbol *sym = r_bin_symbol_new (rn, bs->paddr, bs->vaddr);
		r_bin_name_demangled (sym->name, mname);
		sym->attr.flags = attr;
		sym->attr.lang = R_BIN_LANG_SWIFT;
		RVecRBinSymbol_push_back (&klass->methods, sym);
		free (sym);
		free (mname);
	}
}

R_IPI void r_bin_swift_load_classes(RBinSwiftLoader *ld, RList *out, ut64 types_va, ut64 types_size, ut64 protos_va, ut64 protos_size, int limit) {
	R_RETURN_IF_FAIL (ld && ld->bf && ld->read_at && ld->slot && out);
	r_bin_file_add_language (ld->bf, R_BIN_LANG_SWIFT);
	if (ld->symbols && !RVecRBinSymbol_empty (ld->symbols) && !swift_names_only (ld->bf)) {
		const size_t count = RVecRBinSymbol_length (ld->symbols);
		ld->symbols_ht = count < UT32_MAX? ht_up_new_size (count + 1, NULL, NULL, NULL): NULL;
		if (!ld->symbols_ht) {
			ld->symbols_ht = ht_up_new0 ();
		}
	}
	if (ld->symbols_ht) {
		bool has_swift_symbols = false;
		RBinSymbol *sym;
		R_VEC_FOREACH (ld->symbols, sym) {
			const char *sn = r_bin_name_tostring2 (sym->name, 'o');
			while (*sn == '_') {
				sn++;
			}
			if (*sn == '$') {
				if (sn[1] != 's') {
					continue; // aarch64 mapping symbols ($x/$d)
				}
				has_swift_symbols = true;
			}
			RBinSymbol *prev = ht_up_find (ld->symbols_ht, sym->vaddr, NULL);
			if (prev) {
				// prefer mangled swift symbols over aliases at the same address
				const char *pn = r_bin_name_tostring2 (prev->name, 'o');
				while (*pn == '_') {
					pn++;
				}
				if (r_str_startswith (pn, "$s") || !r_str_startswith (sn, "$s")) {
					continue;
				}
			}
			ht_up_update (ld->symbols_ht, sym->vaddr, sym);
		}
		if (has_swift_symbols) {
			// Cap the initial capacity until the type descriptors are validated.
			ut64 types = R_MIN (types_size / 4, UT16_MAX);
			if (limit > 0) {
				types = R_MIN (types, limit);
			}
			ld->mangled_ht = r_bin_class_index_new (types);
		}
	}
	ld->walked_size = 0;
	swift_build_metadata_map (ld);
	RBitset *seen = r_bitset_new ();
	ut32 i;
	for (i = 0; i < types_size / 4; i++) {
		if (limit > 0 && r_list_length (out) >= limit) {
			R_LOG_WARN ("swift class limit reached");
			break;
		}
		const ut64 entry = types_va + (i * 4);
		st32 word;
		if (!swift_read_s32 (ld, entry, &word)) {
			break; // the section declares more entries than the file holds
		}
		// Only direct and indirect type descriptors belong in swift5_types.
		if (word & 2) {
			continue;
		}
		const ut64 desc = swift_relative_target (ld, entry, word & ~3, word & 1);
		if (!desc) {
			continue;
		}
		SwiftType st = swift_parse_type_entry (ld, desc);
		if (!st.valid) {
			continue;
		}
		if (!r_bitset_set (seen, st.addr)) {
			R_LOG_DEBUG ("Repeated type descriptor 0x%08"PFMT64x" in swift5_types", st.addr);
			continue;
		}
		swift_parse_type (ld, out, st);
	}
	if (protos_size > 0) {
		swift_parse_protocols (ld, out, protos_va, protos_size, limit);
		swift_parse_conformances (ld, seen, limit);
	}
	r_bitset_free (seen);
	swift_parse_captures (ld, limit);
	swift_parse_associated (ld, limit);
	if (ld->mangled_ht) {
		swift_attach_symbols (ld);
	}
	ht_up_free (ld->symbols_ht);
	ht_pp_free (ld->mangled_ht);
	ht_uu_free (ld->meta_by_desc);
	ld->symbols_ht = NULL;
	ld->mangled_ht = NULL;
	ld->meta_by_desc = NULL;
}
