/* radare - LGPL - Copyright 2015-2024 - ampotos, pancake */

#include <r_bin.h>
#include "omf/omf.h"

static bool load(RBinFile *bf, RBuffer *b, ut64 loadaddr) {
	R_RETURN_VAL_IF_FAIL (bf && b, false);
	ut64 size;
	const ut8 *buf = r_buf_data (b, &size);
	R_RETURN_VAL_IF_FAIL (buf, false);
	bf->bo->bin_obj = r_bin_internal_omf_load (buf, size);
	return bf->bo->bin_obj != NULL;
}

static void destroy(RBinFile *bf) {
	r_bin_free_all_omf_obj (bf->bo->bin_obj);
	bf->bo->bin_obj = NULL;
}

static bool check(RBinFile *bf, RBuffer *b) {
	ut8 header[4];
	if (r_buf_read_at (b, 0, header, sizeof (header)) != sizeof (header)) {
		return false;
	}
	if (header[0] != OMF_THEADR && header[0] != OMF_LHEADR) {
		return false;
	}
	const ut16 rec_size = r_read_le16 (header + 1);
	const ut8 str_size = header[3];
	const ut32 size = (ut32)rec_size + 3;
	if (str_size + 2 > rec_size || r_buf_size (b) < size) {
		return false;
	}
	ut8 *record = R_NEWS (ut8, size);
	if (!record) {
		return false;
	}
	memcpy (record, header, sizeof (header));
	ut8 *name = record + sizeof (header);
	const ut32 remaining = size - sizeof (header);
	if (r_buf_read_at (b, sizeof (header), name, remaining) != remaining) {
		free (record);
		return false;
	}
	ut32 i = 0;
	while (i < str_size && name[i] <= 0x7f) {
		i++;
	}
	const bool valid = i == str_size && r_bin_checksum_omf_ok (record, size);
	free (record);
	return valid;
}

static ut64 baddr(RBinFile *bf) {
	return OMF_BASE_ADDR;
}

static RList *entries(RBinFile *bf) {
	RList *ret;
	RBinAddr *addr;

	if (!(ret = r_list_newf (free))) {
		return NULL;
	}
	addr = R_NEW0 (RBinAddr);
	if (!r_bin_omf_get_entry (bf->bo->bin_obj, addr)) {
		R_FREE (addr);
	} else {
		r_list_append (ret, addr);
	}
	return ret;
}

static bool append_omf_sections(RBinFile *bf, OMF_segment *section, r_bin_omf_obj *obj) {
	OMF_data *data = section->data;
	ut32 ct_name = 1;
	const char *name = NULL;
	if (section->name_idx && section->name_idx <= obj->nb_name) {
		name = obj->names[section->name_idx - 1];
	}

	while (data) {
		RBinSection *new = RVecRBinSection_emplace_back (&bf->bo->sections_vec);
		if (!new) {
			return false;
		}
		new->name = r_str_newf ("%s_%" PFMT32u, R_STR_ISEMPTY (name)? "no_name": name, ct_name++);
		if (!new->name) {
			return false;
		}
		new->size = data->size;
		new->vsize = data->size;
		new->paddr = data->paddr;
		new->vaddr = section->vaddr + data->offset + OMF_BASE_ADDR;
		new->perm = R_PERM_RWX;
		new->add = true;
		data = data->next;
	}
	return true;
}

static bool sections_vec(RBinFile *bf) {
	ut32 ct_omf_sect = 0;

	if (!bf || !bf->bo || !bf->bo->bin_obj) {
		return false;
	}
	r_bin_omf_obj *obj = bf->bo->bin_obj;

	RVecRBinSection_clear (&bf->bo->sections_vec);
	while (ct_omf_sect < obj->nb_section) {
		if (!append_omf_sections (bf, obj->sections[ct_omf_sect++], obj)) {
			RVecRBinSection_clear (&bf->bo->sections_vec);
			return false;
		}
	}
	return true;
}

static bool symbols_vec(RBinFile *bf) {
	if (!bf || !bf->bo || !bf->bo->bin_obj) {
		return false;
	}
	r_bin_omf_obj *obj = bf->bo->bin_obj;
	RVecRBinSymbol *ret = &bf->bo->symbols_vec;
	RVecRBinSymbol_clear (ret);

	ut32 ct_sym;
	for (ct_sym = 0; ct_sym < obj->nb_symbol; ct_sym++) {
		RBinSymbol *sym = RVecRBinSymbol_emplace_back (ret);
		if (!sym) {
			RVecRBinSymbol_clear (ret);
			return false;
		}
		OMF_symbol *sym_omf = obj->symbols[ct_sym];
		sym->name = r_bin_name_new (sym_omf->name);
		sym->forwarder = "NONE";
		sym->paddr = r_bin_omf_get_paddr_sym (obj, sym_omf);
		sym->vaddr = r_bin_omf_get_vaddr_sym (obj, sym_omf);
		sym->ordinal = ct_sym + 1;
	}
	return true;
}

static RBinInfo *info(RBinFile *bf) {
	RBinInfo *ret = R_NEW0 (RBinInfo);
	ret->file = strdup (bf->file);
	ret->bclass = strdup ("OMF");
	ret->rclass = strdup ("omf");
	// the "E" is here to made rva return the same value for 16 bit en 32 bits files
	ret->type = strdup ("E OMF (Relocatable Object Module Format)");
	ret->os = strdup ("any");
	ret->machine = strdup ("i386");
	ret->arch = strdup ("x86");
	ret->big_endian = false;
	ret->has_va = true;
	ret->has_lit = true;
	ret->bits = r_bin_omf_get_bits (bf->bo->bin_obj);
	ret->dbg_info = 0;
	ret->has_nx = false;
	return ret;
}

static ut64 get_vaddr(RBinFile *bf, ut64 baddr, ut64 paddr, ut64 vaddr) {
	return vaddr;
}

RBinPlugin r_bin_plugin_omf = {
	.meta = {
		.name = "omf",
		.desc = "Object Module Format for 80x86",
		.author = "ampotos",
		.license = "LGPL-3.0-only",
	},
	.weak_guess = true,
	.load = &load,
	.destroy = &destroy,
	.check = &check,
	.baddr = &baddr,
	.entries = &entries,
	.sections_vec = &sections_vec,
	.symbols_vec = &symbols_vec,
	.info = &info,
	.get_vaddr = &get_vaddr,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_BIN,
	.data = &r_bin_plugin_omf,
	.version = R2_VERSION
};
#endif
