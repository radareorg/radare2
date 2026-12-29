/* radare - LGPL - 2015-2025 - a0rtega */

#include <r_bin.h>
#include "../format/nin/nds.h"
#include "../i/private.h"

static bool check(RBinFile *bf, RBuffer *b) {
	ut8 ninlogohead[6];
	if (r_buf_read_at (b, 0xc0, ninlogohead, sizeof (ninlogohead)) == 6) {
		/* begin of nintendo logo =    \x24\xff\xae\x51\x69\x9a */
		if (!memcmp (ninlogohead, "\x24\xff\xae\x51\x69\x9a", 6)) {
			return true;
		}
		/* begin of Homebrew magic */
		if (!memcmp (ninlogohead, "\xC8\x60\x4F\xE2\x01\x70", 6)) {
			return true;
		}
	}
	return false;
}

static bool load(RBinFile *bf, RBuffer *b, ut64 loadaddr) {
	struct nds_hdr *lh = R_NEW0 (struct nds_hdr);
	if (r_buf_read_at (b, 0, (ut8 *)lh, sizeof (*lh)) == sizeof (*lh)) {
		bf->bo->bin_obj = lh;
		return true;
	}
	free (lh);
	bf->bo->bin_obj = NULL;
	return false;
}

static void destroy(RBinFile *bf) {
	free (bf->bo->bin_obj);
}

static ut64 baddr(RBinFile *bf) {
	struct nds_hdr *lh = (void *)bf->bo->bin_obj;
	if (!lh) {
		return 0;
	}
	return (ut64)lh->arm9_ram_address;
}

static ut64 entry_paddr(RBinFile *bf, ut64 vaddr, ut64 paddr, ut64 base, ut64 size) {
	const ut64 file_size = r_bin_section_size (bf, paddr, size);
	return vaddr >= base && vaddr - base < file_size? paddr + (vaddr - base): UT64_MAX;
}

static bool sections_vec(RBinFile *bf) {
	RVecRBinSection_clear (&bf->bo->sections_vec);
	struct nds_hdr *lh = (void *)bf->bo->bin_obj;
	if (!lh) {
		return true;
	}
	RBinSection *ptr9 = RVecRBinSection_emplace_back (&bf->bo->sections_vec);

	ptr9->name = strdup ("arm9");
	ptr9->size = r_bin_section_size (bf, lh->arm9_rom_offset, lh->arm9_size);
	ptr9->vsize = r_bin_section_vsize32 (lh->arm9_ram_address, lh->arm9_size);
	ptr9->paddr = lh->arm9_rom_offset;
	ptr9->vaddr = lh->arm9_ram_address;
	ptr9->perm = r_str_rwx ("rwx");
	ptr9->add = true;

	RBinSection *ptr7 = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
	ptr7->name = strdup ("arm7");
	ptr7->size = r_bin_section_size (bf, lh->arm7_rom_offset, lh->arm7_size);
	ptr7->vsize = r_bin_section_vsize32 (lh->arm7_ram_address, lh->arm7_size);
	ptr7->paddr = lh->arm7_rom_offset;
	ptr7->vaddr = lh->arm7_ram_address;
	ptr7->perm = r_str_rwx ("rwx");
	ptr7->add = true;

	return true;
}

static RList *entries(RBinFile *bf) {
	RList *ret = r_list_new ();
	struct nds_hdr *lh = (void *)bf->bo->bin_obj;
	if (bf && bf->buf && lh) {
		ret->free = free;

		/* ARM9 entry point */
		RBinAddr *ptr9 = R_NEW0 (RBinAddr);
		ptr9->vaddr = lh->arm9_entry_address;
		ptr9->paddr = entry_paddr (bf, ptr9->vaddr, lh->arm9_rom_offset, lh->arm9_ram_address, lh->arm9_size);
		r_list_append (ret, ptr9);

		/* ARM7 entry point */
		RBinAddr *ptr7 = R_NEW0 (RBinAddr);
		ptr7->vaddr = lh->arm7_entry_address;
		ptr7->paddr = entry_paddr (bf, ptr7->vaddr, lh->arm7_rom_offset, lh->arm7_ram_address, lh->arm7_size);
		r_list_append (ret, ptr7);
	}
	return ret;
}

static RBinInfo *info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	struct nds_hdr *lh = (void *)bf->bo->bin_obj;
	char *filepath = lh
		? r_str_newf ("%.12s - %.4s", (const char *)lh->title, (const char *)lh->gamecode)
		: strdup (" - ");
	ret->file = filepath;
	ret->type = strdup ("ROM");
	ret->machine = strdup ("Nintendo DS");
	ret->os = strdup ("nds");
	ret->arch = strdup ("arm");
	ret->has_va = true;
	ret->bits = 32;
	return ret;
}

RBinPlugin r_bin_plugin_ninds = {
	.meta = {
		.name = "ninds",
		.author = "a0rtega",
		.desc = "Nintendo DS ROM loader",
		.license = "LGPL-3.0-only",
	},
	.load = &load,
	.destroy = &destroy,
	.check = &check,
	.baddr = &baddr,
	.entries = &entries,
	.sections_vec = &sections_vec,
	.info = &info,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_ninds,
	.version = R2_VERSION
};
#endif
