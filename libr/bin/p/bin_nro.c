/* radare2 - LGPL - Copyright 2017-2019 - pancake */

// TODO: Support NRR and MODF
#include <r_types.h>
#include <r_util.h>
#include <r_lib.h>
#include <r_bin.h>
#include "nxo/nxo.h"

#define NRO_OFF(x) (sizeof (NXOStart) + r_offsetof (NROHeader, x))
#define NRO_OFFSET_MODMEMOFF r_offsetof (NXOStart, mod_memoffset)

// starting at 0x10 (16th byte)
typedef struct {
	ut32 magic;  // NRO0
	ut32 unknown; // 4
	ut32 size; // 8
	ut32 unknown2; // 12
	ut32 text_memoffset; // 16
	ut32 text_size; // 20
	ut32 ro_memoffset; // 24
	ut32 ro_size; // 28
	ut32 data_memoffset; // 32
	ut32 data_size; // 36
	ut32 bss_size; // 40
	ut32 unknown3;
} NROHeader;

static ut64 baddr(RBinFile *bf) {
	return bf? r_buf_read_le32_at (bf->buf, NRO_OFFSET_MODMEMOFF): 0;
}

static bool check(RBinFile *bf, RBuffer *b) {
	ut8 magic[4];
	if (r_buf_read_at (b, NRO_OFF (magic), magic, sizeof (magic)) == 4) {
		return fileType (magic);
	}
	return false;
}

static bool load(RBinFile *bf, RBuffer *b, ut64 loadaddr) {
	// XX bf->buf vs b :D this load_b
	RBinNXOObj *bin = R_NEW0 (RBinNXOObj);
	ut64 ba = baddr (bf);
	RVecRBinSymbol_init (&bin->methods_list);
	RVecRBinImport_init (&bin->imports_list);
	bin->classes_list = r_list_newf ((RListFree)free);
	ut32 mod0 = r_buf_read_le32_at (b, NRO_OFFSET_MODMEMOFF);
	parseMod (b, bin, mod0, ba);
	bf->bo->bin_obj = bin;
	return true;
}

static void destroy(RBinFile *bf) {
	RBinNXOObj *bin = bf->bo->bin_obj;
	if (bin) {
		RVecRBinSymbol_fini (&bin->methods_list);
		RVecRBinImport_fini (&bin->imports_list);
		r_list_free (bin->classes_list);
		free (bin->strings);
		free (bin);
	}
}

static RList *entries(RBinFile *bf) {
	RList *ret = r_list_new ();
	ret->free = free;
	RBinAddr *ptr = R_NEW0 (RBinAddr);
	ptr->paddr = 0x80;
	ptr->vaddr = ptr->paddr + baddr (bf);
	r_list_append (ret, ptr);
	return ret;
}

static Sdb *get_sdb(RBinFile *bf) {
	Sdb *kv = sdb_new0 ();
	sdb_num_set (kv, "nro_start.offset", 0, 0);
	sdb_num_set (kv, "nro_start.size", 16, 0);
	sdb_set (kv, "nro_start.format", "xxq unused mod_memoffset padding", 0);
	sdb_num_set (kv, "nro_header.offset", 16, 0);
	sdb_num_set (kv, "nro_header.size", 0x70, 0);
	sdb_set (kv, "nro_header.format", "xxxxxxxxxxxx magic unk size unk2 text_offset text_size ro_offset ro_size data_offset data_size bss_size unk3", 0);
	sdb_ns_set (bf->sdb, "info", kv);
	return kv;
}

static bool sections_vec(RBinFile *bf) {
	RBuffer *b = bf->buf;
	if (!bf->bo->info) {
		return false;
	}
	RVecRBinSection_clear (&bf->bo->sections_vec);

	ut64 ba = baddr (bf);

	RBinSection *ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
	ptr->name = strdup ("header");
	ptr->size = 0x80;
	ptr->vsize = 0x80;
	ptr->paddr = 0;
	ptr->vaddr = 0;
	ptr->perm = R_PERM_R;
	ptr->add = false;

	const ut64 bufsz = r_buf_size (bf->buf);

	ut32 mod0 = r_buf_read_le32_at (bf->buf, NRO_OFFSET_MODMEMOFF);
	if (mod0 && mod0 + 8ULL < bufsz) {
		ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
		const ut64 mod0sz = R_MIN (r_buf_read_le32_at (bf->buf, mod0 + 4), bufsz - mod0);
		ptr->name = strdup ("mod0");
		ptr->size = mod0sz;
		ptr->vsize = mod0sz;
		ptr->paddr = mod0;
		ptr->vaddr = mod0 + ba;
		ptr->perm = R_PERM_R; // rw-
		ptr->add = false;
	} else {
		R_LOG_ERROR ("Invalid MOD0 address");
	}

	ut32 sig0 = r_buf_read_le32_at (bf->buf, 0x18);
	if (sig0 && sig0 + 8ULL < bufsz) {
		ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
		const ut64 sig0sz = R_MIN (r_buf_read_le32_at (bf->buf, sig0 + 4), bufsz - sig0);
		ptr->name = strdup ("sig0");
		ptr->size = sig0sz;
		ptr->vsize = sig0sz;
		ptr->paddr = sig0;
		ptr->vaddr = sig0 + ba;
		ptr->perm = R_PERM_R; // r--
		ptr->add = true;
	} else {
		R_LOG_ERROR ("Invalid SIG0 address");
	}

	// add text segment
	ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
	ptr->name = strdup ("text");
	ptr->vsize = r_buf_read_le32_at (b, NRO_OFF (text_size));
	ptr->size = ptr->vsize;
	ptr->paddr = r_buf_read_le32_at (b, NRO_OFF (text_memoffset));
	ptr->vaddr = ptr->paddr + ba;
	ptr->perm = R_PERM_RX; // r-x
	ptr->add = true;

	// add ro segment
	ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
	ptr->name = strdup ("ro");
	ptr->vsize = r_buf_read_le32_at (b, NRO_OFF (ro_size));
	ptr->size = ptr->vsize;
	ptr->paddr = r_buf_read_le32_at (b, NRO_OFF (ro_memoffset));
	ptr->vaddr = ptr->paddr + ba;
	ptr->perm = R_PERM_R; // r-x
	ptr->add = true;

	// add data segment
	ptr = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
	ptr->name = strdup ("data");
	ptr->vsize = r_buf_read_le32_at (b, NRO_OFF (data_size));
	ptr->size = ptr->vsize;
	ptr->paddr = r_buf_read_le32_at (b, NRO_OFF (data_memoffset));
	ptr->vaddr = ptr->paddr + ba;
	ptr->perm = R_PERM_RW;
	ptr->add = true;

	RBinSection *s;
	R_VEC_FOREACH (&bf->bo->sections_vec, s) {
		s->paddr = R_MIN (s->paddr, bufsz);
		s->size = R_MIN (s->size, bufsz - s->paddr);
	}
	R_LOG_INFO ("Base Address 0x%08"PFMT64x, ba);
	R_LOG_INFO ("BSS Size 0x%08"PFMT64x, (ut64)
			r_buf_read_le32_at (bf->buf, NRO_OFF (bss_size)));
	return true;
}

static bool symbols_vec(RBinFile *bf) {
	if (!bf || !bf->bo || !bf->bo->bin_obj) {
		return false;
	}
	RBinNXOObj *bin = (RBinNXOObj*) bf->bo->bin_obj;
	RVecRBinSymbol_swap (&bf->bo->symbols_vec, &bin->methods_list);
	return true;
}

static bool imports_vec(RBinFile *bf) {
	if (!bf || !bf->bo || !bf->bo->bin_obj) {
		return false;
	}
	RBinNXOObj *bin = (RBinNXOObj*) bf->bo->bin_obj;
	RVecRBinImport_swap (&bf->bo->imports_vec, &bin->imports_list);
	return true;
}

static RBinInfo *info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	ut8 magic[4];
	r_buf_read_at (bf->buf, NRO_OFF (magic), magic, sizeof (magic));
	const char *ft = fileType (magic);
	if (!ft) {
		ft = "nro";
	}
	ret->file = strdup (bf->file);
	ret->rclass = strdup (ft);
	ret->os = strdup ("switch");
	ret->arch = strdup ("arm");
	ret->machine = strdup ("Nintendo Switch");
	ret->subsystem = strdup (ft);
	if (!strncmp (ft, "nrr", 3)) {
		ret->bclass = strdup ("program");
		ret->type = strdup ("EXEC (executable file)");
	} else if (!strncmp (ft, "nro", 3)) {
		ret->bclass = strdup ("object");
		ret->type = strdup ("OBJECT (executable code)");
	} else { // mod
		ret->bclass = strdup ("library");
		ret->type = strdup ("MOD (executable library)");
	}
	ret->bits = 64;
	ret->has_va = true;
	ret->has_lit = true;
	ret->big_endian = false;
	return ret;
}

#if !R_BIN_NRO

RBinPlugin r_bin_plugin_nro = {
	.meta = {
		.name = "nro",
		.author = "pancake",
		.desc = "Nintendo Switch NRO0 ROMs",
		.license = "MIT",
	},
	.load = &load,
	.destroy = &destroy,
	.check = &check,
	.baddr = &baddr,
	.entries = &entries,
	.sections_vec = &sections_vec,
	.get_sdb = &get_sdb,
	.symbols_vec = &symbols_vec,
	.imports_vec = &imports_vec,
	.info = &info,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_nro,
	.version = R2_VERSION
};
#endif
#endif
