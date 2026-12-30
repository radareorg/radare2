#ifndef R_ANAL_SIGNATURE_PRIVATE_H
#define R_ANAL_SIGNATURE_PRIVATE_H

#include <r_core.h>

static inline const char *function_signature_address_type_name(Sdb *types, ut64 addr) {
	const char *name = sdb_const_getf (types, NULL, "link.%08" PFMT64x, addr);
	if (name && r_type_kind (types, name) == R_TYPE_FUNCTION) {
		return name;
	}
	name = sdb_const_getf (types, NULL, "fcnlink.%08" PFMT64x, addr);
	return name && r_type_kind (types, name) == R_TYPE_FUNCTION? name: NULL;
}

// Keep an undecorated function's own rows separate from a fuzzy match such as __foo -> foo.
static inline char *function_signature_name_key(Sdb *types, const char *name, bool keep_recovered) {
	if (keep_recovered && !strchr (name, '.') && sdb_const_getf (types, NULL, "func.%s.args", name)) {
		return strdup (name);
	}
	return r_type_func_key (types, name);
}

static inline const char *noreturn_value(Sdb *types, const char *name) {
	return sdb_const_getf (types, NULL, "func.%s.noreturn", name);
}

// A resolved prototype without a noreturn row still shadows other names.
static inline bool noreturn_by_name(Sdb *types, const char *name, bool keep_recovered, const char **value) {
	*value = noreturn_value (types, name);
	if (*value) {
		return true;
	}
	char *key = function_signature_name_key (types, name, keep_recovered);
	if (!key) {
		return false;
	}
	if (strcmp (key, name)) {
		*value = noreturn_value (types, key);
	}
	free (key);
	return true;
}

static inline bool noreturn_by_flag(Sdb *types, const RFlagItem *flag, bool keep_recovered, const char **value) {
	const char *name = flag->realname? flag->realname: flag->name;
	if (noreturn_by_name (types, name, keep_recovered, value)) {
		return true;
	}
	if (r_str_startswith (name, "reloc.")) {
		return noreturn_by_name (types, name + 6, false, value);
	}
	// A demangled signature may have an unrelated alias as its flag name.
	const char *args = flag->realname? strchr (name, '('): NULL;
	if (args && args != name && r_str_endswith (args, ")")) {
		char *key = r_name_filter_dup (name);
		bool resolved = key && noreturn_by_name (types, key, false, value);
		free (key);
		return resolved;
	}
	return false;
}

static inline const char *noreturn_by_target(RAnal *anal, ut64 addr, const RAnalFunction *fcn) {
	Sdb *types = anal->sdb_types;
	const char *linked = function_signature_address_type_name (types, addr);
	if (linked) {
		return noreturn_value (types, linked);
	}
	RFlag *flags = anal->flb.f;
	RFlagItem *flag = flags? r_flag_get_by_spaces (flags, false, addr, R_FLAGS_FS_IMPORTS, R_FLAGS_FS_FUNCTIONS, NULL): NULL;
	const bool is_import = flag && !strcmp (flag->space->name, R_FLAGS_FS_IMPORTS);
	if (!flag) {
		if (anal->flag_get) {
			flag = anal->flag_get (flags, false, addr);
		} else if (flags) {
			flag = r_flag_get_by_spaces (flags, false, addr, NULL);
		}
	}
	const char *value = NULL;
	// An import's prototype takes precedence over its display name.
	if (is_import && flag->realname && !r_str_eq (flag->name, flag->realname)
			&& noreturn_by_name (types, flag->name, false, &value)) {
		return value;
	}
	const bool same_name = flag && fcn && r_str_eq (fcn->name, flag->name);
	if (flag && noreturn_by_flag (types, flag, same_name && !is_import, &value)) {
		return value;
	}
	if (fcn && !same_name) {
		noreturn_by_name (types, fcn->name, true, &value);
	}
	return value;
}

// NULL leaves the target unresolved and allows anal.noret.refs to follow it.
static inline const char *noreturn_lookup(RAnal *anal, ut64 addr, const RAnalFunction *fcn, const char *type_name) {
	if (r_anal_noreturn_at_addr (anal, addr)) {
		return "true";
	}
	if (!fcn) {
		fcn = r_anal_get_function_at (anal, addr);
	}
	const char *value = type_name? noreturn_value (anal->sdb_types, type_name): noreturn_by_target (anal, addr, fcn);
	return !value && fcn && (fcn->attrs & R_ANAL_FCN_ATTR_NORETURN)? "true": value;
}

static inline bool function_noreturn(const RAnalFunction *fcn, const char *type_name) {
	RAnal *anal = fcn->anal;
	if (anal->opt.recursive_noreturn) {
		return r_anal_noreturn_at (anal, fcn->addr);
	}
	return r_str_is_true (noreturn_lookup (anal, fcn->addr, fcn, type_name));
}

static inline ut32 function_effective_attrs(const RAnalFunction *fcn) {
	ut32 attrs = fcn->attrs;
	R_MASK_SET (attrs, R_ANAL_FCN_ATTR_NORETURN, function_noreturn (fcn, NULL));
	return attrs;
}

R_IPI void r_anal_noreturn_clear_attrs(RAnal *anal, const char *type_name);

#endif
