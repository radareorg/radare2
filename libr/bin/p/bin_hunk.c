/* radare - MIT - 2021-2026 - pancake */

#include <r_bin.h>
#include "../i/private.h"

#if 0
https://es.wikipedia.org/wiki/Amiga_Hunk
https://amiga-dev.wikidot.com/file-format:hunk
https://retro-commodore.eu/files/downloads/amigamanuals-xiik.net/eBooks/AmigaDOS%20Technical%20Reference%20Manual%20-%20eBook-ENG.pdf
#endif

enum {
	HUNK_NAME = 0x3e8,
	HUNK_CODE = 0x3e9,
	HUNK_DATA = 0x3ea,
	HUNK_BSS = 0x3eb,
	HUNK_RELOC32 = 0x3ec,
	HUNK_SYMBOL = 0x3f0,
	HUNK_DEBUG = 0x3f1,
	HUNK_END = 0x3f2,
	HUNK_HEADER = 0x3f3,
	HUNK_DREL32 = 0x3f7,
	HUNK_RELOC32SHORT = 0x3fc,
};

typedef struct {
	RBuffer *buf;
	ut64 offset;
	ut64 size;
} HunkReader;

typedef struct {
	ut32 type;
	ut64 paddr;
	ut64 vaddr;
	ut64 size;
	ut64 vsize;
} Hunk;

typedef struct {
	ut32 type;
	ut32 target;
	ut32 paddr;
	ut32 vaddr;
	ut32 value;
} HunkFixup;

R_VEC_TYPE (RVecHunk, Hunk);
R_VEC_TYPE (RVecHunkFixup, HunkFixup);

typedef struct {
	ut32 first;
	ut64 header_size;
	RVecHunk hunks;
	RVecHunkFixup fixups;
} HunkFile;

static bool check(RBinFile *bf, RBuffer *buf) {
	return r_buf_size (buf) >= 24 && r_buf_read_be32_at (buf, 0) == HUNK_HEADER;
}

static bool read_number(HunkReader *r, ut32 width, ut32 *value) {
	ut8 bytes[4];
	if (width > r->size - r->offset || r_buf_read_at (r->buf, r->offset, bytes, width) != width) {
		return false;
	}
	*value = width == 2? r_read_be16 (bytes): r_read_be32 (bytes);
	r->offset += width;
	return true;
}

static bool skip_words(HunkReader *r, ut32 words) {
	ut64 bytes = (ut64)words * 4;
	if (bytes > r->size - r->offset) {
		return false;
	}
	r->offset += bytes;
	return true;
}

static bool skip_names(HunkReader *r, bool symbols) {
	ut32 words;
	while (read_number (r, 4, &words)) {
		if (!words) {
			return true;
		}
		if (!skip_words (r, words) || (symbols && !skip_words (r, 1))) {
			return false;
		}
	}
	return false;
}

static bool read_header(HunkReader *r, HunkFile *file) {
	ut32 slots, last;
	if (!skip_names (r, false) || !read_number (r, 4, &slots)
			|| !read_number (r, 4, &file->first) || !read_number (r, 4, &last)
			|| file->first > last || last >= slots) {
		return false;
	}
	ut32 count = last - file->first + 1;
	// Each hunk needs a size entry, a type, a length and HUNK_END.
	if (count > (r->size - r->offset) / 16 || !RVecHunk_reserve (&file->hunks, count)) {
		return false;
	}
	ut32 i;
	for (i = 0; i < count; i++) {
		ut32 words;
		if (!read_number (r, 4, &words) || ((words & 0xc0000000) == 0xc0000000 && !skip_words (r, 1))) {
			return false;
		}
		Hunk *hunk = RVecHunk_emplace_back (&file->hunks);
		hunk->vsize = (words & 0x3fffffff) * 4;
	}
	file->header_size = r->offset;
	return true;
}

static bool read_fixups(HunkReader *r, HunkFile *file, const Hunk *hunk, ut32 type) {
	// AmigaOS 2.x used HUNK_DREL32 for the compact relocation format.
	const ut32 width = type == HUNK_RELOC32? 4: 2;
	ut32 count, target;
	while (read_number (r, width, &count)) {
		if (!count) {
			ut32 padding;
			return !(r->offset & 2) || read_number (r, 2, &padding);
		}
		if (!read_number (r, width, &target) || target < file->first
				|| target - file->first >= RVecHunk_length (&file->hunks)
				|| count > (r->size - r->offset) / width) {
			return false;
		}
		ut32 i;
		for (i = 0; i < count; i++) {
			ut32 offset;
			if (!read_number (r, width, &offset) || (offset & 1)
					|| offset > hunk->size || hunk->size - offset < 4) {
				return false;
			}
			ut8 bytes[4];
			if (r_buf_read_at (r->buf, hunk->paddr + offset, bytes, sizeof (bytes)) != sizeof (bytes)) {
				return false;
			}
			HunkFixup *fixup = RVecHunkFixup_emplace_back (&file->fixups);
			if (!fixup) {
				return false;
			}
			fixup->type = type;
			fixup->target = target - file->first;
			fixup->paddr = hunk->paddr + offset;
			fixup->vaddr = hunk->vaddr + offset;
			fixup->value = r_read_be32 (bytes);
		}
	}
	return false;
}

static bool read_hunk(HunkReader *r, HunkFile *file, Hunk *hunk, ut64 next) {
	ut32 type, words;
	while (read_number (r, 4, &type)) {
		type &= 0x1fffffff;
		switch (type) {
		case HUNK_CODE:
		case HUNK_DATA:
		case HUNK_BSS:
			if (hunk->type || !read_number (r, 4, &words) || words > hunk->vsize / 4) {
				return false;
			}
			hunk->type = type;
			hunk->paddr = r->offset;
			// Keep file offsets as addresses unless an earlier allocation extends past them.
			hunk->vaddr = R_MAX (next, hunk->paddr);
			if (hunk->vaddr > UT32_MAX || hunk->vsize > UT32_MAX - hunk->vaddr) {
				return false;
			}
			if (type != HUNK_BSS) {
				hunk->size = (ut64)words * 4;
				if (!skip_words (r, words)) {
					return false;
				}
			}
			break;
		case HUNK_NAME:
		case HUNK_DEBUG:
			if (!read_number (r, 4, &words) || !skip_words (r, words)) {
				return false;
			}
			break;
		case HUNK_SYMBOL:
			if (!skip_names (r, true)) {
				return false;
			}
			break;
		case HUNK_RELOC32:
		case HUNK_DREL32:
		case HUNK_RELOC32SHORT:
			if (!hunk->type || !read_fixups (r, file, hunk, type)) {
				return false;
			}
			break;
		case HUNK_END:
			return hunk->type != 0;
		default:
			return false;
		}
	}
	return false;
}

static void hunk_free(HunkFile *file) {
	RVecHunkFixup_fini (&file->fixups);
	RVecHunk_fini (&file->hunks);
	free (file);
}

static bool load(RBinFile *bf, RBuffer *buf, ut64 loadaddr) {
	if (!check (bf, buf)) {
		return false;
	}
	HunkReader reader = { buf, 4, r_buf_size (buf) };
	HunkFile *file = R_NEW0 (HunkFile);
	RVecHunk_init (&file->hunks);
	RVecHunkFixup_init (&file->fixups);
	if (!read_header (&reader, file)) {
		hunk_free (file);
		return false;
	}
	ut64 next = 0;
	Hunk *hunk;
	R_VEC_FOREACH (&file->hunks, hunk) {
		if (!read_hunk (&reader, file, hunk, next)) {
			hunk_free (file);
			return false;
		}
		next = hunk->vaddr + hunk->vsize;
	}
	bf->bo->bin_obj = file;
	return true;
}

static void destroy(RBinFile *bf) {
	hunk_free (bf->bo->bin_obj);
}

static ut64 baddr(RBinFile *bf) {
	return 0;
}

static RBinInfo *info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	ret->file = strdup (bf->file);
	ret->type = strdup ("Hunk (Executable file)");
	ret->rclass = strdup ("hunk");
	HunkFile *file = bf->bo->bin_obj;
	if (!RVecHunkFixup_empty (&file->fixups)) {
		ret->dbg_info |= R_BIN_DBG_RELOCS;
	}
	ret->machine = strdup ("Amiga");
	ret->os = strdup ("AmigaOS");
	ret->arch = strdup ("m68k");
	ret->bits = 32;
	ret->has_va = 1;
	ret->big_endian = true;
	return ret;
}

static bool sections_vec(RBinFile *bf) {
	HunkFile *file = bf->bo->bin_obj;
	RVecRBinSection *sections = &bf->bo->sections_vec;
	if (!RVecRBinSection_reserve (sections, RVecHunk_length (&file->hunks) + 1)) {
		return false;
	}
	RBinSection *header = RVecRBinSection_emplace_back (sections);
	header->name = strdup ("HUNK_HEADER");
	header->size = header->vsize = file->header_size;
	header->perm = R_PERM_R;
	header->add = true;
	ut32 index = file->first;
	Hunk *hunk;
	R_VEC_FOREACH (&file->hunks, hunk) {
		RBinSection *section = RVecRBinSection_emplace_back (sections);
		const char *kind = hunk->type == HUNK_CODE? "CODE": hunk->type == HUNK_DATA? "DATA": "BSS";
		section->name = r_str_newf ("HUNK_%s.%u", kind, index++);
		section->paddr = hunk->paddr;
		section->vaddr = hunk->vaddr;
		section->size = hunk->size;
		section->vsize = hunk->vsize;
		section->perm = hunk->type == HUNK_CODE? R_PERM_RX: R_PERM_RW;
		section->is_data = hunk->type == HUNK_DATA;
		section->has_strings = hunk->type == HUNK_CODE && hunk->size;
		section->add = true;
	}
	return true;
}

static RList *entries(RBinFile *bf) {
	RList *ret = r_list_newf (free);
	if (!ret) {
		return NULL;
	}
	HunkFile *file = bf->bo->bin_obj;
	Hunk *hunk;
	R_VEC_FOREACH (&file->hunks, hunk) {
		if (hunk->type == HUNK_CODE && hunk->size) {
			RBinAddr *entry = R_NEW0 (RBinAddr);
			entry->paddr = hunk->paddr;
			entry->vaddr = hunk->vaddr;
			r_list_append (ret, entry);
			break;
		}
	}
	return ret;
}

#ifdef R2_PLUGIN_INCORE
static int string_addr_cmp(const RBinString *a, const RBinString *b) {
	return (a->vaddr > b->vaddr) - (a->vaddr < b->vaddr);
}

static RVecRBinString *strings(RBinFile *bf) {
	RVecRBinString *ret = r_bin_file_get_strings (bf, bf->rbin->options.minstrlen, bf->rawstr, NULL);
	if (!ret || bf->rawstr || RVecRBinString_empty (ret)) {
		return ret;
	}
	HunkFile *file = bf->bo->bin_obj;
	HunkFixup *fixup;
	R_VEC_FOREACH (&file->fixups, fixup) {
		const Hunk *target = RVecHunk_at (&file->hunks, fixup->target);
		if (target->type != HUNK_CODE || fixup->value < 2 || fixup->value >= target->size || (fixup->value & 1)) {
			continue;
		}
		// RTS is printable as "Nu". Keep it out of an immediately following referenced string.
		RBinString key = { .vaddr = target->vaddr + fixup->value - 2 };
		size_t index = RVecRBinString_lower_bound (ret, &key, string_addr_cmp);
		RBinString *s = RVecRBinString_at (ret, index);
		if (s && s->vaddr == key.vaddr && s->type == R_STRING_TYPE_ASCII
				&& s->length > 2 && r_str_startswith (s->string, "Nu")) {
			memmove (s->string, s->string + 2, strlen (s->string + 2) + 1);
			s->vaddr += 2;
			s->paddr += 2;
			s->length -= 2;
			s->size -= 2;
		}
	}
	return ret;
}
#endif

static RVecRBinReloc *relocs(RBinFile *bf) {
	HunkFile *file = bf->bo->bin_obj;
	if (RVecHunkFixup_empty (&file->fixups)) {
		return NULL;
	}
	RVecRBinReloc *ret = RVecRBinReloc_new ();
	if (!ret || !RVecRBinReloc_reserve (ret, RVecHunkFixup_length (&file->fixups))) {
		RVecRBinReloc_free (ret);
		return NULL;
	}
	HunkFixup *fixup;
	R_VEC_FOREACH (&file->fixups, fixup) {
		const Hunk *target = RVecHunk_at (&file->hunks, fixup->target);
		RBinReloc *reloc = RVecRBinReloc_emplace_back (ret);
		reloc->type = R_BIN_RELOC_32;
		reloc->ntype = fixup->type;
		reloc->paddr = fixup->paddr;
		reloc->vaddr = fixup->vaddr;
		reloc->addend = (ut32)(target->vaddr + fixup->value);
	}
	return ret;
}

static RVecRBinReloc *patch_relocs(RBinFile *bf) {
	RIOBind *io = &bf->rbin->iob;
	if (!io->io || !io->overlay_write_at) {
		return NULL;
	}
	RVecRBinReloc *ret = relocs (bf);
	if (!ret) {
		return NULL;
	}
	RBinReloc *reloc;
	R_VEC_FOREACH (ret, reloc) {
		ut64 addr = r_bin_file_get_vaddr (bf, reloc->paddr, reloc->vaddr);
		ut8 bytes[4];
		r_write_be32 (bytes, reloc->addend + bf->bo->baddr_shift);
		reloc->unwritten = !io->overlay_write_at (io->io, addr, bytes, sizeof (bytes));
	}
	return ret;
}

RBinPlugin r_bin_plugin_hunk = {
	.meta = {
		.name = "hunk",
		.version = "1.0",
		.author = "pancake",
		.desc = "AmigaOS Hunk Executable",
		.license = "MIT",
	},
	.load = &load,
	.destroy = &destroy,
	.baddr = &baddr,
	.relocs = &relocs,
	.patch_relocs = &patch_relocs,
	.check = &check,
	.entries = &entries,
	.sections_vec = &sections_vec,
#ifdef R2_PLUGIN_INCORE
	.strings = &strings,
#endif
	.info = &info,
	// Code hunks also contain strings, but short printable runs are often instructions.
	.minstrlen = 8,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_hunk,
	.version = R2_VERSION
};
#endif
