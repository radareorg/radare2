/* radare - LGPL - Copyright 2026 - pancake */

typedef struct {
	char *module;
	char *object;
} SymbolOwner;

static void go_symbol_owner(SymbolOwner *owner, const char *name) {
	// Ignore dots in the package path and slashes in generic arguments.
	const char *end = strpbrk (name, "([");
	const char *base = name;
	const char *p;
	for (p = name; *p && p != end; p++) {
		if (*p == '/') {
			base = p + 1;
		}
	}
	const char *dot = strchr (base, '.');
	if (!dot || dot == base || !dot[1] || (end && dot > end) || r_str_startswith (name, "go:")) {
		return;
	}
	owner->module = r_str_ndup (name, dot - name);
	if (r_str_startswith (dot, ".(*")) {
		const char *close = strstr (dot + 3, ").");
		if (close && close > dot + 3 && close[2]) {
			owner->object = r_str_ndup (dot + 3, close - (dot + 3));
		}
	}
}

static void swift_symbol_owner(SymbolOwner *owner, const char *name) {
	const char *p = name + 2;
	const char *end = p + strlen (p);
	RStrBuf type;
	r_strbuf_init (&type);
	while (p < end && *p >= '1' && *p <= '9') {
		char *part;
		unsigned long len = strtoul (p, &part, 10);
		if (!len || len >= (size_t)(end - part)) {
			break;
		}
		p = part + len;
		if (!owner->module) {
			owner->module = r_str_ndup (part, len);
		} else if (strchr ("CVO", *p)) {
			if (r_strbuf_length (&type)) {
				r_strbuf_append (&type, ".");
			}
			r_strbuf_append_n (&type, part, len);
			p++;
		} else {
			break;
		}
	}
	if (r_strbuf_length (&type)) {
		owner->object = strdup (r_strbuf_get (&type));
	}
	r_strbuf_fini (&type);
}

static bool legacy_rust_name(const char *name) {
	const size_t len = strlen (name);
	return len > 20 && r_str_startswith (name, "_ZN") && !strncmp (name + len - 20, "17h", 3)
		&& strspn (name + len - 17, "0123456789abcdef") == 16 && name[len - 1] == 'E';
}

static SymbolOwner symbol_owner(RBinSymbol *sym) {
	SymbolOwner owner = { 0 };
	const char *name = r_bin_name_tostring2 (sym->name, 'd');
	const char *raw = r_bin_name_tostring2 (sym->name, 'o');
	if (R_STR_ISEMPTY (raw) || R_STR_ISEMPTY (name)) {
		return owner;
	}
	if (raw[0] == '_' && (raw[1] == '$' || raw[1] == '_')) {
		raw++;
	}
	if (sym->attr.lang == R_BIN_LANG_GO) {
		go_symbol_owner (&owner, name);
	} else if (r_str_startswith (raw, "$s")) {
		swift_symbol_owner (&owner, raw);
	} else if (sym->attr.lang == R_BIN_LANG_RUST || legacy_rust_name (raw)) {
		// Rust paths do not distinguish a submodule from an inherent impl.
		char *demangled = !strstr (name, "::")? r_bin_demangle_rust (NULL, raw, sym->vaddr): NULL;
		if (demangled) {
			name = demangled;
		}
		const char *sep = strstr (name, "::");
		if (sep && sep > name && strcspn (name, "<> ()[]") >= (size_t)(sep - name)) {
			owner.module = r_str_ndup (name, sep - name);
		}
		free (demangled);
	} else if (R_STR_ISNOTEMPTY (sym->classname) &&
		(sym->attr.lang == R_BIN_LANG_CXX || sym->attr.lang == R_BIN_LANG_MSVC || r_str_startswith (raw, "_Z"))) {
		owner.object = strdup (sym->classname);
	}
	return owner;
}

static void analyze_symbol_owners(RCore *core) {
	RBinFile *bf = r_bin_cur (core->bin);
	RVecRBinSymbol *symbols = bf? r_bin_file_get_symbols_vec (bf): NULL;
	if (!symbols || r_list_empty (core->anal->fcns)) {
		return;
	}
	HtUU *seen = ht_uu_new0 ();
	RBinSymbol *sym;
	R_VEC_FOREACH (symbols, sym) {
		if (sym->is_imported || !sym->type || strcmp (sym->type, R_BIN_TYPE_FUNC_STR)) {
			continue;
		}
		const ut64 addr = core->io->va? r_bin_file_get_symbol_vaddr (bf, sym): sym->paddr;
		RAnalFunction *f = addr != UT64_MAX? r_anal_get_function_at (core->anal, addr): NULL;
		if (!f) {
			continue;
		}
		const bool alias = ht_uu_find (seen, addr, NULL);
		if (!alias && (f->module || f->object)) {
			continue;
		}
		SymbolOwner owner = symbol_owner (sym);
		if (!owner.module && !owner.object) {
			continue;
		}
		if (!alias) {
			r_anal_function_set_owner (f, owner.module, owner.object);
			ht_uu_insert (seen, addr, 1);
		} else if (strcmp (r_str_get (f->module), r_str_get (owner.module))) {
			r_anal_function_set_owner (f, NULL, NULL);
		} else if (strcmp (r_str_get (f->object), r_str_get (owner.object))) {
			f->object = NULL;
		}
		free (owner.module);
		free (owner.object);
	}
	ht_uu_free (seen);
}
