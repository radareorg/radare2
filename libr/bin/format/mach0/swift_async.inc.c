/* radare - LGPL - Copyright 2026 */

#include <sdb/ht_uu.h>

typedef struct {
	struct MACH0_(obj_t) *mo;
	const struct MACH0_(section) *text;
	ut64 boffset;
	RBuffer *buf;
	const struct MACH0_(section) *constants;
	HtUU *roles;
	ut64 allocator;
} SwiftAsyncImage;

static bool swift_relative(ut64 pc, st32 delta, ut64 *target) {
	if (delta < 0) {
		const ut64 distance = -(st64)delta;
		if (pc < distance) {
			return false;
		}
		*target = pc - distance;
	} else if (!delta || !UT64_ADD (target, pc, delta)) {
		return false;
	}
	return true;
}

static bool swift_text_target(const struct MACH0_(section) *code, ut64 pc, st32 delta, ut64 *target) {
	return swift_relative (pc, delta, target) && !(*target & 3) && *target >= code->addr && fits_in (code->size, *target - code->addr, 4);
}

static const char *swift_async_role(ut64 roles) {
	switch (roles) {
	case 1: return "entry";
	case 2: return "await_resume";
	case 4: return "suspend_resume";
	default: return "shared";
	}
}

static void swift_async_name(SwiftAsyncImage *image, ut64 addr, ut64 roles, RBinSymbol *sym) {
	const char *role = swift_async_role (roles);
	sdb_setf (image->mo->kv, role, 0, "swift.async.0x%" PFMT64x ".role", addr);
	if (sym) {
		r_bin_name_free (sym->name);
		sym->name = r_bin_name_new_from (r_str_newf ("swift.async.%s.%08" PFMT64x, role, addr));
	}
}

static bool swift_async_missing(void *user, const ut64 addr, const ut64 roles) {
	SwiftAsyncImage *image = user;
	struct MACH0_(obj_t) *mo = image->mo;
	ut64 paddr;
	RBinSymbol *sym = NULL;
	const size_t n = RVecRBinSymbol_length (mo->symbols_vec);
	if (mo->options.load_unnamed && !exceeds_bin_limit (mo->limit, n + 1)
			&& UT64_ADD (&paddr, image->boffset, image->text->offset + (addr - image->text->addr))) {
		sym = RVecRBinSymbol_emplace_back (mo->symbols_vec);
		memset (sym, 0, sizeof (RBinSymbol));
		sym->vaddr = addr;
		sym->paddr = paddr;
		sym->bits = 64;
		sym->type = R_BIN_TYPE_FUNC_STR;
		sym->bind = R_BIN_BIND_LOCAL_STR;
		sym->forwarder = "NONE";
		sym->ordinal = n;
	}
	swift_async_name (image, addr, roles, sym);
	return true;
}

static bool swift_async_page_ref(const ut8 *buf, ut64 pc, bool load, ut64 *addr) {
	const ut32 adrp = r_read_le32 (buf);
	const ut32 op = r_read_le32 (buf + 4);
	const ut32 reg = adrp & 31;
	// ADRP plus LDR W0, [Xn, #size] or ADD Xn, Xn, #resume.
	const ut32 use = load? 0xb9400000: 0x91000000 | reg;
	ut64 page;
	return reg != 31 && (adrp & 0x9f000000) == 0x90000000
		&& (op & 0xffc003ff) == (use | (reg << 5))
		&& arm64_adrp_page (adrp, pc, &page)
		&& UT64_ADD (addr, page, ((op >> 10) & 0xfff) << (load? 2: 0));
}

static bool swift_async_call(SwiftAsyncImage *image, const ut8 *buf, int len, ut64 caller, ut64 pc) {
	ut64 field, resume, entry, allocator;
	const ut32 bl = r_read_le32 (buf + 8);
	const ut32 reg = r_read_le32 (buf + 16) & 31;
	// The size must feed swift_task_alloc. The new frame must link to the current
	// context and a listed await continuation before it becomes x22.
	if ((bl & 0xfc000000) != 0x94000000 || !swift_relative (pc + 8, (st32)(bl << 6) >> 4, &allocator)
			|| allocator != image->allocator || !swift_async_page_ref (buf, pc, true, &field)
			|| (r_read_le32 (buf + 12) & 0xffc003ff) != 0xf90002c0
			|| !swift_async_page_ref (buf + 16, pc + 16, false, &resume)
			|| !reg || reg == 22 || ht_uu_find (image->roles, resume, NULL) != 2
			|| r_read_le32 (buf + 24) != (0xa9000016 | (reg << 10))
			|| r_read_le32 (buf + 28) != 0xaa0003f6) {
		return false;
	}
	const struct MACH0_(section) *s = image->constants;
	const ut64 desc = field - 4;
	ut8 pair[8];
	if (field < 4 || desc < s->addr || !fits_in (s->size, desc - s->addr, sizeof (pair))
			|| r_buf_read_at (image->buf, s->offset + (desc - s->addr), pair, sizeof (pair)) != sizeof (pair)) {
		return false;
	}
	const ut32 size = r_read_le32 (pair + 4);
	if (size < 16 || (size & 7) || !swift_text_target (image->text, desc, (st32)r_read_le32 (pair), &entry)
			|| ht_uu_find (image->roles, entry, NULL) != 1) {
		return false;
	}
	// Permit argument moves and the frame epilogue, then require a direct tail
	// branch to the exact entry encoded by the descriptor.
	int i;
	for (i = 32; i + 4 <= len && i <= 64; i += 4) {
		const ut32 op = r_read_le32 (buf + i);
		if ((op & 0xffe0fff8) == 0xaa0003e0 || (op & 0xffc07fff) == 0xa9407bfd
				|| op == 0x9243fbbd || (op & 0xffc003ff) == 0x910003ff) {
			continue;
		}
		ut64 target;
		if ((op & 0xfc000000) != 0x14000000 || !swift_text_target (image->text, pc + i, (st32)(op << 6) >> 4, &target)
				|| target != entry) {
			return false;
		}
		Sdb *kv = image->mo->kv;
		sdb_num_setf (kv, entry, 0, "swift.descriptor.0x%" PFMT64x ".entry", desc);
		sdb_num_setf (kv, size, 0, "swift.descriptor.0x%" PFMT64x ".context_size", desc);
		sdb_num_setf (kv, desc, 0, "swift.async.0x%" PFMT64x ".descriptor", caller);
		sdb_num_setf (kv, resume, 0, "swift.async.0x%" PFMT64x ".resume", caller);
		sdb_num_setf (kv, pc + i, 0, "swift.async.0x%" PFMT64x ".tail", caller);
		return true;
	}
	return false;
}

static bool swift_async_edges(void *user, const ut64 addr, const ut64 roles) {
	SwiftAsyncImage *image = user;
	const ut64 offset = addr - image->text->addr;
	ut8 buf[256];
	int len = R_MIN (sizeof (buf), image->text->size - offset);
	if ((roles != 1 && roles != 2 && roles != 4) || len < 36
			|| r_buf_read_at (image->buf, image->text->offset + offset, buf, len) != len) {
		return true;
	}
	int i;
	for (i = 4; i + 4 <= len; i += 4) {
		if (ht_uu_find (image->roles, addr + i, NULL)) {
			len = i;
			break;
		}
	}
	for (i = 0; i + 36 <= len; i += 4) {
		const ut32 op = r_read_le32 (buf + i);
		if ((op & 0xfc000000) == 0x14000000 || (op & 0xfe000000) == 0xd6000000
				|| (op & 0xff000000) == 0x54000000 || (op & 0x7c000000) == 0x34000000) {
			break;
		}
		if ((op & 0x9f000000) == 0x90000000 && swift_async_call (image, buf + i, len - i, addr, addr + i)) {
			break;
		}
	}
	return true;
}

static void swift_image_info(SwiftAsyncImage *image, const struct MACH0_(section) *s) {
	ut8 buf[8];
	if (s->size != sizeof (buf) || r_buf_read_at (image->buf, s->offset, buf, sizeof (buf)) != sizeof (buf) || r_read_le32 (buf)) {
		return;
	}
	const ut32 flags = r_read_le32 (buf + 4);
	const ut32 abi = (flags >> 8) & 0xff;
	if (abi) {
		Sdb *kv = image->mo->kv;
		sdb_num_set (kv, "swift.image.objc_imageinfo", s->addr, 0);
		sdb_num_set (kv, "swift.image.flags", flags, 0);
		sdb_num_set (kv, "swift.image.abi", abi, 0);
		// The ABI byte is independent of the optional compiler version hint.
		if (flags >> 24) {
			char hint[16];
			snprintf (hint, sizeof (hint), "%u.%u", flags >> 24, (flags >> 16) & 0xff);
			sdb_set (kv, "swift.image.compiler_hint", hint, 0);
		}
	}
}

static void swift_entry_point(SwiftAsyncImage *image, const struct MACH0_(section) *s) {
	ut8 buf[8];
	ut64 entry;
	if (s->size != sizeof (buf) || r_buf_read_at (image->buf, s->offset, buf, sizeof (buf)) != sizeof (buf)
			|| !swift_text_target (image->text, s->addr, (st32)r_read_le32 (buf), &entry)) {
		return;
	}
	Sdb *kv = image->mo->kv;
	const ut32 flags = r_read_le32 (buf + 4);
	sdb_num_set (kv, "swift.entry.record", s->addr, 0);
	sdb_num_set (kv, "swift.entry.vaddr", entry, 0);
	sdb_num_set (kv, "swift.entry.flags", flags, 0);
	sdb_set (kv, "swift.entry.kind", flags == 1? "@main": flags == 0? "top_level": "unknown", 0);
}

// R2R db/formats/mach0/swift_async
static void parse_swift_functions(RBinFile *bf, struct MACH0_(obj_t) *mo, size_t first_unnamed) {
	if (mo->hdr.cputype != CPU_TYPE_ARM64 || mo->big_endian || !bf || !bf->buf || !bf->bo || bf->bo->bin_obj != mo) {
		return;
	}
	const struct MACH0_(section) *entry = NULL;
	const char *names[] = { "__swift_as_entry", "__swift_as_ret", "__swift_as_cont" };
	const struct MACH0_(section) *lists[R_ARRAY_SIZE (names)] = { 0 };
	SwiftAsyncImage image = { .mo = mo, .boffset = bf->bo->boffset, .buf = bf->buf };
	int i;
	size_t j;
	for (i = 0; i < mo->nsects; i++) {
		const struct MACH0_(section) *s = &mo->sects[i];
		if ((s->addr & 3)
				|| !fits_in (mo->size, s->offset, s->size) || !fits_in (UT64_MAX, s->addr, s->size)) {
			continue;
		}
		if (strncmp (s->segname, "__TEXT", sizeof (s->segname))) {
			if (!strncmp (s->sectname, "__objc_imageinfo", sizeof (s->sectname))
					&& (!strncmp (s->segname, "__DATA", sizeof (s->segname))
					|| !strncmp (s->segname, "__DATA_CONST", sizeof (s->segname)))) {
				swift_image_info (&image, s);
			}
			continue;
		}
		if (!strncmp (s->sectname, "__swift5_entry", sizeof (s->sectname))) {
			entry = s;
		} else if (!strncmp (s->sectname, "__text", sizeof (s->sectname))
				&& (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))) {
			image.text = s;
		} else if (!strncmp (s->sectname, "__const", sizeof (s->sectname))) {
			image.constants = s;
		}
		for (j = 0; j < R_ARRAY_SIZE (names); j++) {
			if (!strncmp (s->sectname, names[j], sizeof (s->sectname)) && !(s->size & 3)) {
				lists[j] = s;
			}
		}
	}
	if (!image.text) {
		return;
	}
	if (entry) {
		swift_entry_point (&image, entry);
	}
	if (!lists[0] && !lists[1] && !lists[2]) {
		return;
	}
	HtUU *roles = ht_uu_new0 ();
	if (!roles) {
		return;
	}
	// Each signed displacement is relative to its own word, including in coalesced lists.
	ut64 count = 0;
	for (j = 0; j < R_ARRAY_SIZE (lists); j++) {
		const struct MACH0_(section) *s = lists[j];
		ut64 off;
		ut8 buf[4096];
		for (off = 0; s && off < s->size; off += sizeof (buf)) {
			const int len = R_MIN (s->size - off, sizeof (buf));
			if (count >= 0x100000 || exceeds_bin_limit (mo->limit, count + 1)
					|| r_buf_read_at (bf->buf, s->offset + off, buf, len) != len) {
				break;
			}
			int k;
			for (k = 0; k < len && count < 0x100000 && !exceeds_bin_limit (mo->limit, count + 1); k += 4, count++) {
				ut64 addr;
				if (swift_text_target (image.text, s->addr + off + k, (st32)r_read_le32 (buf + k), &addr)) {
					ut64 mask = ht_uu_find (roles, addr, NULL);
					ht_uu_update (roles, addr, mask | (1 << j));
				}
			}
		}
	}
	if (image.constants && lists[0] && lists[1]) {
		image.roles = roles;
		for (j = 0; j < first_unnamed; j++) {
			RBinSymbol *sym = RVecRBinSymbol_at (mo->symbols_vec, j);
			const char *name = sym->is_imported? r_bin_name_tostring2 (sym->name, 'o'): NULL;
			if (name && !strcmp (name, "swift_task_alloc")) {
				image.allocator = sym->vaddr;
				ht_uu_foreach (roles, swift_async_edges, &image);
				break;
			}
		}
	}
	// Linker symbols precede LC_FUNCTION_STARTS. Only rename generated placeholders.
	const size_t n = RVecRBinSymbol_length (mo->symbols_vec);
	for (j = 0; j < n; j++) {
		RBinSymbol *sym = RVecRBinSymbol_at (mo->symbols_vec, j);
		ut64 mask = ht_uu_find (roles, sym->vaddr, NULL);
		if (mask) {
			swift_async_name (&image, sym->vaddr, mask, j < first_unnamed? NULL: sym);
			ht_uu_delete (roles, sym->vaddr);
		}
	}
	ht_uu_foreach (roles, swift_async_missing, &image);
	ht_uu_free (roles);
}
