/* radare2 - LGPL - Copyright 2009-2026 - pancake, nibble, dso */

#include <r_bin.h>
#include "i/private.h"

static bool is_hex_number(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return false;
	}
	if (r_str_startswith (name, "0x")) {
		name += 2;
	}
	size_t len = strlen (name);
	if (len < 4 || len > 16) {
		return false;
	}
	while (*name) {
		if (!isxdigit (*name)) {
			return false;
		}
		name++;
	}
	return true;
}

static bool has_hex_suffix(const char *name, const char *prefix) {
	return r_str_startswith (name, prefix) && is_hex_number (name + strlen (prefix));
}

static bool has_number_suffix(const char *name, const char *prefix) {
	return r_str_startswith (name, prefix) && r_str_isnumber (name + strlen (prefix));
}

R_IPI bool r_bin_name_is_unnamed(const char *name) {
	if (R_STR_ISEMPTY (name)) {
		return true;
	}
	if (R_STR_CMP_ANY (name, "???", "unknown", "<unknown>", "<null>")) {
		return true;
	}
	if (r_str_isnumber (name)) {
		return true;
	}
	if (has_number_suffix (name, "sym_") || has_number_suffix (name, "UnnamedClass")
			|| has_number_suffix (name, "fcn.") || has_number_suffix (name, "global.")
			|| has_number_suffix (name, "unk_local")) {
		return true;
	}
	if (has_hex_suffix (name, "func.") || has_hex_suffix (name, "fcn.")
			|| has_hex_suffix (name, "sub.") || has_hex_suffix (name, "loc.")
			|| has_hex_suffix (name, "x86.")) {
		return true;
	}
	if (r_str_startswith (name, "UnknownModule")) {
		const char *p = name + strlen ("UnknownModule");
		p = r_str_trim_head_digits (p);
		return *p == '_' && is_hex_number (p + 1);
	}
	return false;
}

R_IPI RBinSymbol *r_bin_class_add_method(RBinFile *bf, const char *classname, const char *name, int nargs) {
	R_RETURN_VAL_IF_FAIL (bf && bf->bo && classname && name, NULL);
	if (bf->rbin && !bf->rbin->options.load_unnamed
			&& (r_bin_name_is_unnamed (classname) || r_bin_name_is_unnamed (name))) {
		return NULL;
	}
	RBinClass *c = r_bin_file_add_class (bf, classname, NULL, 0);
	if (!c || (bf->rbin && bf->rbin->options.classes_names_only)) {
		return NULL;
	}
	RBinSymbol *sym = RVecRBinSymbol_emplace_back (&c->methods);
	if (!sym) {
		return NULL;
	}
	sym->name = r_bin_name_new (name);
	sym->classname = strdup (classname);
	return sym;
}

R_IPI RBinSymbol *r_bin_object_get_symbol_at(RBinObject *o, ut64 addr) {
	if (!o) {
		return NULL;
	}
	if (!o->symbol_addr_ht) {
		o->symbol_addr_ht = ht_up_new0 ();
		if (!o->symbol_addr_ht) {
			return NULL;
		}
		RBinSymbol *sym;
		R_VEC_FOREACH (&o->symbols_vec, sym) {
			if (sym->vaddr && sym->vaddr != UT64_MAX) {
				ht_up_insert (o->symbol_addr_ht, sym->vaddr, sym);
			}
		}
	}
	return ht_up_find (o->symbol_addr_ht, addr, NULL);
}
