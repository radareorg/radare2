/* radare - LGPL - Copyright 2026 */

#include <sdb/ht_uu.h>

typedef struct {
	struct MACH0_(obj_t) *mo;
	const struct MACH0_(section) *text;
	ut64 boffset;
} SwiftAsyncImage;

static bool swift_text_target(const struct MACH0_(section) *code, ut64 pc, st32 delta, ut64 *target) {
	if (delta < 0) {
		const ut64 distance = -(st64)delta;
		if (pc < distance) {
			return false;
		}
		*target = pc - distance;
	} else if (!delta || !UT64_ADD (target, pc, delta)) {
		return false;
	}
	return !(*target & 3) && *target >= code->addr && fits_in (code->size, *target - code->addr, 4);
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

// R2R db/formats/mach0/swift_async
static void parse_swift_async(RBinFile *bf, struct MACH0_(obj_t) *mo, size_t first_unnamed) {
	if (mo->hdr.cputype != CPU_TYPE_ARM64 || mo->big_endian || !bf || !bf->buf || !bf->bo || bf->bo->bin_obj != mo) {
		return;
	}
	const char *names[] = { "__swift_as_entry", "__swift_as_ret", "__swift_as_cont" };
	const struct MACH0_(section) *lists[R_ARRAY_SIZE (names)] = { 0 };
	SwiftAsyncImage image = { mo, NULL, bf->bo->boffset };
	int i;
	size_t j;
	for (i = 0; i < mo->nsects; i++) {
		const struct MACH0_(section) *s = &mo->sects[i];
		if (strncmp (s->segname, "__TEXT", sizeof (s->segname)) || (s->addr & 3)
				|| !fits_in (mo->size, s->offset, s->size) || !fits_in (UT64_MAX, s->addr, s->size)) {
			continue;
		}
		if (!strncmp (s->sectname, "__text", sizeof (s->sectname))
				&& (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))) {
			image.text = s;
		}
		for (j = 0; j < R_ARRAY_SIZE (names); j++) {
			if (!strncmp (s->sectname, names[j], sizeof (s->sectname)) && !(s->size & 3)) {
				lists[j] = s;
			}
		}
	}
	if (!image.text || (!lists[0] && !lists[1] && !lists[2])) {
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
