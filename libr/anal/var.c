/* radare - LGPL - Copyright 2010-2025 - pancake, oddcoder */

#define R_LOG_ORIGIN "anal.var"

#include <r_core.h>
#include <r_anal_priv.h>

#define ACCESS_CMP(x, y) ((st64)((ut64)(x) - ((RAnalVarAccess *)y)->offset))

static int anal_var_access_compare(const RAnalVarAccess *a, const RAnalVarAccess *b) {
	const st64 diff = a->offset - b->offset;
	if (diff < 0) {
		return -1;
	}
	if (diff > 0) {
		return 1;
	}
	return 0;
}
// XXX this helper function is crap and shouldnt be used
#define STR_EQUAL(s1, s2) (s1 && s2 && !strcmp (s1, s2))

#define ANAL_VAR_PTR_AT(vec, idx) RVecAnalVarPtr_at ((vec), (idx))

static inline void anal_var_ptr_remove_at(RVecAnalVarPtr *vec, ut64 idx) {
	R_RETURN_IF_FAIL (vec);
	ut64 len = RVecAnalVarPtr_length (vec);
	if (idx >= len) {
		return;
	}
	RAnalVar **start = R_VEC_START_ITER (vec);
	RAnalVar **pos = start + idx;
	RAnalVar **end = R_VEC_END_ITER (vec);
	if (pos + 1 < end) {
		memmove (pos, pos + 1, (size_t)(end - pos - 1) * sizeof (*pos));
	}
	vec->_end--;
}

static inline void anal_var_ptr_remove(RVecAnalVarPtr *vec, RAnalVar *var) {
	RAnalVar **it;
	ut64 idx = 0;
	R_VEC_FOREACH (vec, it) {
		if (*it == var) {
			anal_var_ptr_remove_at (vec, idx);
			return;
		}
		idx++;
	}
}

static inline bool anal_var_ptr_contains(RVecAnalVarPtr *vec, RAnalVar *var) {
	RAnalVar **it;
	R_VEC_FOREACH (vec, it) {
		if (*it == var) {
			return true;
		}
	}
	return false;
}

static void inst_vars_kv_free(HtUPKv *kv) {
	RVecAnalVarPtr *vec = kv->value;
	RVecAnalVarPtr_free (vec);
}

static RVecAnalVarPtr *anal_var_ptr_clone(RVecAnalVarPtr *src) {
	RVecAnalVarPtr *dst = RVecAnalVarPtr_new ();
	if (!dst) {
		return NULL;
	}
	const ut64 len = RVecAnalVarPtr_length (src);
	if (!RVecAnalVarPtr_reserve (dst, len)) {
		RVecAnalVarPtr_free (dst);
		return NULL;
	}
	RAnalVar **it;
	R_VEC_FOREACH (src, it) {
		RAnalVar *v = *it;
		RVecAnalVarPtr_push_back (dst, &v);
	}
	return dst;
}


R_API char *r_anal_var_display(RAnal *anal, RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (anal && var, NULL);
	const char *type = var->type;
	if (r_str_startswith (var->type, "signed ")) {
		type = var->type + 7;
	}
	char *fmt = r_type_format (anal->sdb_types, type);
	RRegItem *ri;
	if (!fmt) {
		R_LOG_ERROR ("type:%s doesn't exist", var->type);
		return NULL;
	}
	if (!r_str_is_r2safe (fmt)) {
		free (fmt);
		return NULL;
	}
	bool usePxr = !strcmp (var->type, "int"); // hacky but useful
	char *result = NULL;
	switch (var->kind) {
	case R_ANAL_VAR_KIND_REG:
		ri = r_reg_index_get (anal->reg, var->delta);
		if (ri) {
			if (usePxr) {
				result = r_str_newf ("pxr $w @r:%s", ri->name);
			} else {
				result = r_str_newf ("pf r (%s)", ri->name);
			}
		} else {
			R_LOG_ERROR ("register '%s' not found", var->type);
		}
		break;
	case R_ANAL_VAR_KIND_BPV:
		{
			const st32 real_delta = var->delta + var->fcn->bp_off;
			const ut32 udelta = R_ABS (real_delta);
			const char sign = real_delta >= 0 ? '+' : '-';
			const char *bpreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
			if (usePxr) {
				result = r_str_newf ("pxr $w @%s%c0x%x", bpreg, sign, udelta);
			} else {
				result = r_str_newf ("pf %s @%s%c0x%x", fmt, bpreg, sign, udelta);
			}
		}
		break;
	case R_ANAL_VAR_KIND_SPV:
		{
			ut32 udelta = R_ABS (var->delta + var->fcn->maxstack);
			const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
			if (usePxr) {
				result = r_str_newf ("pxr $w @%s+0x%x", spreg, udelta);
			} else {
				result = r_str_newf ("pf %s @ %s+0x%x", fmt, spreg, udelta);
			}
		}
		break;
	}
	free (fmt);
	return result;
}

static const char * const int_type(int size) {
	switch (size) {
	case 1: return "int8_t";
	case 2: return "int16_t";
	case 4: return "int32_t";
	case 8: return "int64_t";
	default: return NULL;
	}
}

static int inferred_var_size(int access_size, int default_size) {
	return int_type (access_size) ? access_size : default_size;
}

R_API bool r_anal_function_rebase_vars(RAnal *a, RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (a && fcn, false);
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		// Resync delta in case the registers list changed
		// XXX imho this is wrong. as it needs to be reordered by the calling convention not by register index
		if (var->isarg && var->kind == 'r') {
			RRegItem *ri = r_reg_get (a->reg, var->regname, -1);
			if (ri) {
				if (var->delta != ri->index) {
					var->delta = ri->index;
				}
				r_unref (ri);
			}
		}
	}
	return true;
}

// Element size (bytes) and count of an array type like "char[4]"/"int[9][9]".
// False if it is not a sized array (unknown element type or missing [N]).
static bool array_type_info(RAnal *anal, const char *type, int *esize, int *count) {
	const char *br = type? strchr (type, '['): NULL;
	if (!br) {
		return false;
	}
	char *base = r_str_ndup (type, br - type);
	if (!base) {
		return false;
	}
	r_str_trim (base);
	const ut64 bits = r_anal_type_bitsize (anal, base);
	free (base);
	if (bits < 8) {
		return false;
	}
	ut64 n = 1;
	const char *p;
	for (p = br; p; p = strchr (p + 1, '[')) {
		const int dim = atoi (p + 1);
		if (dim <= 0) {
			return false;
		}
		n *= (ut64)dim;
	}
	*esize = bits / 8;
	*count = (int)n;
	return true;
}

// Bytes a stack variable covers when its type is an aggregate; 0 for anything else
static int aggregate_extent(RAnal *anal, const RAnalVar *var) {
	if (R_STR_ISEMPTY (var->type)) {
		return 0;
	}
	int esize, count;
	if (array_type_info (anal, var->type, &esize, &count)) {
		return esize * count;
	}
	char *resolved = r_type_resolve_typedef (anal->sdb_types, var->type);
	const RTypeKind kind = r_type_kind (anal->sdb_types, resolved? resolved: var->type);
	free (resolved);
	if (kind != R_TYPE_STRUCT && kind != R_TYPE_UNION) {
		return 0;
	}
	return (int)(r_anal_type_bitsize (anal, var->type) / 8);
}

// An aggregate owns its whole extent: drop the stack vars recovery had named inside it
// their accesses are not moved over: disassembly derives name[i] and name.field from the operand
static void shadow_interior_vars(RAnal *anal, RAnalVar *var) {
	if (var->kind != R_ANAL_VAR_KIND_SPV && var->kind != R_ANAL_VAR_KIND_BPV) {
		return;
	}
	const int extent = aggregate_extent (anal, var);
	if (extent < 2) {
		return;
	}
	RVecAnalVarPtr *vars = anal_var_ptr_clone (&var->fcn->vars);
	if (!vars) {
		return;
	}
	RAnalVar **it;
	R_VEC_FOREACH (vars, it) {
		RAnalVar *other = *it;
		if (other != var && other->kind == var->kind && other->delta > var->delta && other->delta < var->delta + extent) {
			r_anal_var_delete (anal, other);
		}
	}
	RVecAnalVarPtr_free (vars);
}

static inline bool valid_var_kind(char kind) {
	switch (kind) {
	case R_ANAL_VAR_KIND_BPV: // base pointer var/args
	case R_ANAL_VAR_KIND_SPV: // stack pointer var/args
	case R_ANAL_VAR_KIND_REG: // registers args
		return true;
	default:
		return false;
	}
}

static bool var_at_roleloc(RAnal *anal, const RAnalVar *var, const char *role) {
	const char *loc = r_anal_cc_roleloc (anal, var->fcn->callconv, role);
	return loc && var->regname && r_anal_cc_location_uses (anal, loc, var->regname);
}

// context and error registers are not positional, but dyncc counts its roles
R_API bool r_anal_var_is_abi_role(const RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (var && var->fcn, false);
	const char *cc = var->fcn->callconv;
	if (var->kind != R_ANAL_VAR_KIND_REG || !cc || r_str_startswith (cc, "dyncc:")) {
		return false;
	}
	RAnal *anal = var->fcn->anal;
	return var_at_roleloc (anal, var, "self") || var_at_roleloc (anal, var, "error");
}

R_API RAnalVar *r_anal_function_set_var(RAnalFunction *fcn, int delta, char kind, const char * R_NULLABLE type, int size, bool isarg, const char * R_NONNULL name) {
	R_RETURN_VAL_IF_FAIL (fcn && name, NULL);
	R_LOG_DEBUG ("fcn.setvar 0x%"PFMT64x" delta=%d kind=%c type=%s size=%d isarg=%d name=%s", fcn->addr, delta, kind, type, size, isarg, name);
	RAnalVar *existing = r_anal_function_get_var_byname (fcn, name);
	if (existing && (existing->kind != kind || existing->delta != delta)) {
		// var name already exists at a different kind+delta
		return NULL;
	}
	RRegItem *reg = NULL;
	if (!kind) {
		kind = R_ANAL_VAR_KIND_BPV;
	}
	if (!type) {
		type = int_type (size);
		if (!type) {
			type = int_type (fcn->anal->config->bits);
		}
		if (!type) {
			type = "int32_t";
		}
	}
	if (!valid_var_kind (kind)) {
		R_LOG_ERROR ("Invalid var kind '%c'", kind);
		return NULL;
	}
	if (kind == R_ANAL_VAR_KIND_REG) {
		reg = r_reg_index_get (fcn->anal->reg, R_ABS (delta));
		if (!reg) {
			R_LOG_DEBUG ("No register at index %d", delta);
			return NULL;
		}
	}
	RAnalVar *var = r_anal_function_get_var (fcn, kind, delta);
	if (!var) {
		var = R_NEW0 (RAnalVar);
		RVecAnalVarPtr_push_back (&fcn->vars, &var);
		var->fcn = fcn;
		RVecAnalVarAccess_init (&var->accesses);
		RVecAnalVarConstraint_init (&var->constraints);
		var->argnum = -1;
	} else {
		free (var->name);
		free (var->regname);
		free (var->type);
	}
	R_DIRTY_SET (fcn->anal);
	var->name = strdup (name);
	var->regname = reg? strdup (reg->name): NULL; // TODO: no strdup here? pool? or not keep regname at all?
	var->type = strdup (type);
	var->kind = kind;
	var->isarg = isarg;
	var->inferred = false;
	var->delta = delta;
	shadow_interior_vars (fcn->anal, var);
	return var;
}

R_API bool r_anal_function_set_var_prot(RAnalFunction *fcn, RList *l) {
	R_RETURN_VAL_IF_FAIL (fcn && l, false);
	RListIter *iter;
	RAnalVarProt *vp;
	r_list_foreach (l, iter, vp) {
		if (!r_anal_function_set_var (fcn, vp->delta, vp->kind, vp->type, -1, vp->isarg, vp->name)) {
			return false;
		}
	}
	R_DIRTY_SET (fcn->anal);
	return true;
}

R_API void r_anal_var_set_type(RAnal *anal, RAnalVar *var, const char * const type) {
	R_RETURN_IF_FAIL (anal && var && type);
	char *nt = strdup (type);
	if (nt) {
		free (var->type);
		var->type = nt;
		var->inferred = false;
		R_LOG_DEBUG ("set type %s for %s", var->type, var->name);
		shadow_interior_vars (anal, var);
		{
			REventVariable event = { .fcn = var->fcn, .var = var, .type = var->type };
			r_event_send (anal->ev, R_EVENT_VARIABLE_TYPE_CHANGED, &event);
		}
	}
}

static void var_free_storage(RAnalVar *var) {
	RVecAnalVarConstraint_fini (&var->constraints);
	free (var->name);
	free (var->regname);
	free (var->type);
	free (var->comment);
	free (var);
}

static void var_free(RAnalVar *var) {
	if (R_LIKELY (var)) {
		r_anal_var_clear_accesses (var);
		var_free_storage (var);
	}
}

R_IPI void r_anal_function_vars_fini(RAnalFunction *fcn) {
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var) {
			RVecAnalVarAccess_fini (&var->accesses);
			var_free_storage (var);
		}
	}
	RVecAnalVarPtr_fini (&fcn->vars);
}

static void r_anal_var_proto_free(RAnalVarProt *vp) {
	if (vp) {
		free (vp->name);
		free (vp->type);
		free (vp);
	}
}

R_API bool r_anal_var_delete(RAnal *anal, RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (var, false);
	RAnalFunction *fcn = var->fcn;
	int i;
	bool found = false;
	const ut64 vlen = RVecAnalVarPtr_length (&fcn->vars);
	for (i = (int)vlen - 1; i >= 0; i--) {
		RAnalVar **vptr = ANAL_VAR_PTR_AT (&fcn->vars, i);
		RAnalVar *v = vptr? *vptr: NULL;
		if (v == var) {
			anal_var_ptr_remove_at (&fcn->vars, i);
			found = true;
		}
	}
	if (found) {
		r_meta_update_var_name (anal, var, NULL);
		REventVariable event = { .fcn = fcn, .var = var };
		r_event_send (anal->ev, R_EVENT_VARIABLE_DELETED, &event);
		var_free (var);
		return true;
	}
	return false;
}

R_API void r_anal_function_delete_vars_by_kind(RAnalFunction *fcn, RAnalVarKind kind) {
	R_RETURN_IF_FAIL (fcn);
	size_t i;
	for (i = 0; i < RVecAnalVarPtr_length (&fcn->vars);) {
		RAnalVar **varptr = ANAL_VAR_PTR_AT (&fcn->vars, i);
		RAnalVar *var = varptr? *varptr: NULL;
		if (var && var->kind == kind) {
			anal_var_ptr_remove_at (&fcn->vars, i);
			var_free (var);
			continue;
		}
		i++;
	}
}

R_API void r_anal_function_delete_all_vars(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn);
	if (RVecAnalVarPtr_length (&fcn->vars) > 0) {
		RAnalVar **it;
		R_VEC_FOREACH (&fcn->vars, it) {
			var_free (*it);
		}
	}
	RVecAnalVarPtr_clear (&fcn->vars);
}

R_API void r_anal_function_delete_unused_vars(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn);
	RAnalVar **v;
	RVecAnalVarPtr *vars_clone = anal_var_ptr_clone (&fcn->vars);
	if (!vars_clone) {
		return;
	}
	R_VEC_FOREACH (vars_clone, v) {
		RAnalVar *var = *v;
		if (var && RVecAnalVarAccess_empty (&var->accesses)) {
			r_anal_function_delete_var (fcn, var);
		}
	}
	RVecAnalVarPtr_free (vars_clone);
}

R_API void r_anal_function_delete_var(RAnalFunction *fcn, RAnalVar *var) {
	R_RETURN_IF_FAIL (fcn && var);
	int i;
	bool found = false;
	const ut64 vlen = RVecAnalVarPtr_length (&fcn->vars);
	for (i = (int)vlen - 1; i >= 0; i--) {
		RAnalVar **vptr = ANAL_VAR_PTR_AT (&fcn->vars, i);
		if (vptr && *vptr == var) {
			anal_var_ptr_remove_at (&fcn->vars, i);
			found = true;
		}
	}
	if (found) {
		var_free (var);
	}
}

R_API RList *r_anal_var_deserialize(const char *ser) {
	R_RETURN_VAL_IF_FAIL (ser, NULL);
	RList *ret = r_list_newf ((RListFree)r_anal_var_proto_free);
	while (*ser) {
		RAnalVarProt *v = R_NEW0 (RAnalVarProt);
		r_list_append (ret, v);
		if (!v) {
			goto bad_serial;
		}

		// isarg
		switch (*ser) {
		case 't':
			v->isarg = true;
			break;
		case 'f':
			v->isarg = false;
			break;
		default:
			goto bad_serial;
		}
		ser++;

		// kind
		if (!valid_var_kind (*ser)) {
			goto bad_serial;
		}
		v->kind = *ser++;

		// delta
		char *nxt;
		v->delta = strtol (ser, &nxt, 10);
		if ((!v->delta && nxt == ser) || *nxt != ':') {
			goto bad_serial;
		}
		nxt++;
		ser = nxt;

		// name
		int i;
		for (i = 0; *nxt != ':'; i++) {
			if (*nxt == ',' || !*nxt) {
				goto bad_serial;
			}
			nxt++;
		}
		v->name = R_STR_NDUP (ser, i);
		if (!v->name) {
			goto bad_serial;
		}
		nxt++;
		ser = nxt;

		// type (may be empty, e.g. the "..." vararg argument)
		for (i = 0; *nxt && *nxt != ','; i++) {
			nxt++;
		}
		v->type = i > 0 ? r_str_ndup (ser, i) : strdup ("");
		if (!v->type) {
			goto bad_serial;
		}
		ser = nxt;
		if (*ser == ',') {
			ser++;
		}
		while (*ser == ' ') {
			ser++;
		}
	}
	return ret;
bad_serial:
	r_list_free (ret);
	return NULL;
}

static inline void sanitize_var_serial(char *name, bool colon) {
	R_RETURN_IF_FAIL (name);
	for (; *name; name++) {
		switch (*name) {
		case ':':
			if (colon) {
				break;
			}
		case '`':
		case '$':
		case '{':
		case '}':
		case '~':
		case '|':
		case '#':
		case '@':
		case '&':
		case '<':
		case '>':
		case ',':
			*name = '_';
			continue;
		}
	}
}

static inline bool serialize_single_var(RAnalVarProt *vp, RStrBuf *sb) {
	R_RETURN_VAL_IF_FAIL (vp && sb, false);
	// shouldn't have special chars in them anyways, so replace in place
	sanitize_var_serial (vp->name, false);
	sanitize_var_serial (vp->type, true);
	const char b = vp->isarg? 't': 'f';
	if (!valid_var_kind (vp->kind)) {
		return false;
	}
	return r_strbuf_appendf (sb, "%c%c%d:%s:%s", b, vp->kind, vp->delta, vp->name, vp->type);
}

R_API char *r_anal_var_prot_serialize(RList *l, bool spaces) {
	R_RETURN_VAL_IF_FAIL (l, NULL);
	if (l->length == 0) {
		return NULL;
	}

	RStrBuf *sb = r_strbuf_new ("");
	if (!sb) {
		return NULL;
	}
	r_strbuf_reserve (sb, r_list_length (l) * 0x10);

	const char * const sep = spaces? ", ": ",";
	size_t len = strlen (sep);
	RAnalVarProt *v;
	RAnalVarProt *top = (RAnalVarProt *)r_list_last (l);
	RListIter *iter;
	r_list_foreach (l, iter, v) {
		if (!serialize_single_var (v, sb) || (v != top && !r_strbuf_append_n (sb, sep, len))) {
			r_strbuf_free (sb);
			return NULL;
		}
	}
	return r_strbuf_drain (sb);
}

R_API RList *r_anal_var_get_prots(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	RList *ret = r_list_newf ((RListFree)r_anal_var_proto_free);
	if (ret) {
		RAnalVar **p;
		R_VEC_FOREACH (&fcn->vars, p) {
			RAnalVar *var = *p;
			RAnalVarProt *vp = R_NEW0 (RAnalVarProt);
			vp->isarg = var->isarg;
			vp->name = strdup (var->name);
			vp->type = strdup (var->type);
			vp->kind = var->kind;
			vp->delta = var->delta;
			r_list_append (ret, vp);
		}
	}
	return ret;
}

R_API R_UNOWNED RAnalVar *r_anal_function_get_var_byname(RAnalFunction *fcn, const char *name) {
	R_RETURN_VAL_IF_FAIL (fcn && name, NULL);
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (!strcmp (var->name, name)) {
			return var;
		}
	}
	return NULL;
}

R_API RAnalVar *r_anal_function_get_var(RAnalFunction *fcn, char kind, int delta) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var->kind == kind && var->delta == delta) {
			return var;
		}
	}
	return NULL;
}

static st64 var_frame_base(RAnal *anal, RAnalFunction *fcn, int kind) {
	if (kind == R_ANAL_VAR_KIND_BPV) {
		return fcn->bp_off;
	}
	if (kind == R_ANAL_VAR_KIND_SPV && !anal->opt.var_newstack) {
		return fcn->maxstack;
	}
	return 0;
}

R_API st64 r_anal_var_frame_delta(RAnal *anal, RAnalFunction *fcn, int kind, st64 delta) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, delta);
	return delta + var_frame_base (anal, fcn, kind);
}

R_API st64 r_anal_var_raw_delta(RAnal *anal, RAnalFunction *fcn, int kind, st64 delta) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, delta);
	return delta - var_frame_base (anal, fcn, kind);
}

R_API ut64 r_anal_var_addr(RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (var, UT64_MAX);
	RAnal *anal = var->fcn->anal;
	int alias = -1;
	switch (var->kind) {
	case R_ANAL_VAR_KIND_BPV:
		alias = R_REG_ALIAS_BP;
		break;
	case R_ANAL_VAR_KIND_SPV:
		alias = R_REG_ALIAS_SP;
		break;
	default: // R_ANAL_VAR_KIND_REG
		break;
	}
	if (alias != -1) {
		const char *regname = r_reg_alias_getname (anal->reg, alias);
		ut64 regval = r_reg_getv (anal->reg, regname);
		if (regval != UT64_MAX) {
			st64 delta = var->delta;
			if (var->kind == R_ANAL_VAR_KIND_BPV) {
				delta += var->fcn->bp_off;
			}
			return regval + delta;
		}
		return UT64_MAX;
	}
	return 0;
}

R_API st64 r_anal_function_get_var_stackptr_at(RAnalFunction *fcn, st64 delta, ut64 addr) {
	st64 offset = addr - fcn->addr;
	RVecAnalVarPtr *inst_accesses = ht_up_find (fcn->inst_vars, offset, NULL);
	if (!inst_accesses) {
		return ST64_MAX;
	}
	RAnalVar *var = NULL;
	RAnalVar **it;
	R_VEC_FOREACH (inst_accesses, it) {
		RAnalVar *v = *it;
		int esize, count;
		if (v->delta == delta || (v->kind != R_ANAL_VAR_KIND_REG && delta > v->delta
			&& array_type_info (fcn->anal, v->type, &esize, &count)
			&& delta - v->delta < (st64)esize * count)) {
			var = v;
			break;
		}
	}
	if (!var) {
		return ST64_MAX;
	}
	size_t index;
	RAnalVarAccess needle = { .offset = offset };
	index = RVecAnalVarAccess_lower_bound (&var->accesses, &needle, anal_var_access_compare);
	RAnalVarAccess *acc = NULL;
	if (index < RVecAnalVarAccess_length (&var->accesses)) {
		acc = RVecAnalVarAccess_at (&var->accesses, index);
	}
	if (!acc || acc->offset != offset) {
		return ST64_MAX;
	}
	// An array access records its base displacement at this instruction, including SP adjustments.
	return acc->stackptr + delta - var->delta;
}

R_API const char *r_anal_function_get_var_reg_at(RAnalFunction *fcn, st64 delta, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	st64 offset = addr - fcn->addr;
	RVecAnalVarPtr *inst_accesses = ht_up_find (fcn->inst_vars, offset, NULL);
	if (!inst_accesses) {
		return NULL;
	}
	RAnalVar *var = NULL;
	RAnalVar **it;
	R_VEC_FOREACH (inst_accesses, it) {
		RAnalVar *v = *it;
		if (v->delta == delta) {
			var = v;
			break;
		}
	}
	if (!var) {
		return NULL;
	}
	size_t index;
	RAnalVarAccess needle = { .offset = offset };
	index = RVecAnalVarAccess_lower_bound (&var->accesses, &needle, anal_var_access_compare);
	RAnalVarAccess *acc = NULL;
	if (index < RVecAnalVarAccess_length (&var->accesses)) {
		acc = RVecAnalVarAccess_at (&var->accesses, index);
	}
	if (!acc || acc->offset != offset) {
		return NULL;
	}
	return acc->reg;
}

R_API bool r_anal_var_check_name(const char *name) {
	return R_STR_ISNOTEMPTY (name)
		&& !isdigit ((unsigned char)*name)
		&& strcspn (name, "., =/") == strlen (name);
}

R_API bool r_anal_var_rename(RAnal *anal, RAnalVar *var, const char *new_name) {
	R_RETURN_VAL_IF_FAIL (anal && var, false);
	if (!r_anal_var_check_name (new_name)) {
		return false;
	}
	RAnalVar *v1 = r_anal_function_get_var_byname (var->fcn, new_name);
	if (v1) {
		R_LOG_DEBUG ("variable or arg with name `%s` already exist", new_name);
		return false;
	}
	char *nn = strdup (new_name);
	if (!nn) {
		return false;
	}
	r_meta_update_var_name (anal, var, new_name);
	free (var->name);
	var->name = nn;
	var->inferred = false;
	{
		REventVariable event = { .fcn = var->fcn, .var = var, .name = nn };
		r_event_send (anal->ev, R_EVENT_VARIABLE_NAME_CHANGED, &event);
	}
	return true;
}

static int cc_reg_index(RAnal *anal, const char *callconv, const char *regname) {
	if (!callconv || !regname) {
		return -1;
	}
	int i;
	for (i = 0; i < R_ANAL_CC_MAXARG; i++) {
		const char *reg_arg = r_anal_cc_argloc (anal, callconv, i, 0, 0);
		if (reg_arg && r_anal_cc_location_uses (anal, reg_arg, regname)) {
			return i;
		}
		reg_arg = r_anal_cc_argloc (anal, callconv, R_ANAL_CC_MAXARG + i, 0, 0);
		if (reg_arg && r_anal_cc_location_uses (anal, reg_arg, regname)) {
			return R_ANAL_CC_MAXARG + i;
		}
	}
	return -1;
}

R_API int r_anal_var_get_argnum(RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (var, -1);
	if (var->argnum >= 0) {
		return var->argnum;
	}
	RAnal *anal = var->fcn->anal;
	if (!var->isarg || var->kind != R_ANAL_VAR_KIND_REG) { // TODO: support bp and sp too
		return -1;
	}
	if (!var->regname) {
		return -1;
	}
	RRegItem *ri = r_reg_get (anal->reg, var->regname, -1);
	if (!ri) {
		return -1;
	}
	char *ri_name = strdup (ri->name);
	r_unref (ri);
	const char *fcncc = r_anal_function_cc (var->fcn);
	char *callconv = fcncc ? strdup (fcncc): NULL;
	const int idx = cc_reg_index (anal, callconv, ri_name);
	free (callconv);
	free (ri_name);
	return idx;
}

R_API R_UNOWNED RVecAnalVarPtr *r_anal_function_get_vars_used_at(RAnalFunction *fcn, ut64 op_addr) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	return ht_up_find (fcn->inst_vars, op_addr - fcn->addr, NULL);
}

R_API R_DEPRECATE RAnalVar *r_anal_get_used_function_var(RAnal *anal, ut64 addr) {
	RList *fcns = r_anal_get_functions_in (anal, addr);
	if (!fcns) {
		return NULL;
	}
	RAnalVar *var = NULL;
	RListIter *it;
	RAnalFunction *fcn;
	r_list_foreach (fcns, it, fcn) {
		RVecAnalVarPtr *used_vars = r_anal_function_get_vars_used_at (fcn, addr);
		if (used_vars && !RVecAnalVarPtr_empty (used_vars)) {
			RAnalVar **first = RVecAnalVarPtr_at (used_vars, 0);
			var = first? *first: NULL;
			if (R_STR_ISEMPTY (var->name)) {
				var = NULL;
			}
			break;
		}
	}
	r_list_free (fcns);
	return var;
}

R_API RAnalVar *r_anal_var_get_dst_var(RAnalVar *var) {
	R_RETURN_VAL_IF_FAIL (var, NULL);
	RAnalVarAccess *acc;
	R_VEC_FOREACH (&var->accesses, acc) {
		if (!(acc->type & R_PERM_R)) {
			continue;
		}
		ut64 addr = var->fcn->addr + acc->offset;
		RVecAnalVarPtr *used_vars = r_anal_function_get_vars_used_at (var->fcn, addr);
		RAnalVar **it;
		R_VEC_FOREACH (used_vars, it) {
			RAnalVar *used_var = *it;
			if (used_var == var) {
				continue;
			}
			RAnalVarAccess *other_acc = r_anal_var_get_access_at (used_var, addr);
			if (other_acc && other_acc->type & R_PERM_W) {
				return used_var;
			}
		}
	}
	return NULL;
}

R_API bool r_anal_var_set_access(RAnal *anal, RAnalVar *var, const char *reg, ut64 access_addr, int access_type, st64 stackptr) {
	R_RETURN_VAL_IF_FAIL (var, false);
	st64 offset = access_addr - var->fcn->addr;

	// accesses are stored ordered by offset, use binary search to get the matching existing or the index to insert a new one
	size_t index;
	RAnalVarAccess needle = { .offset = offset };
	index = RVecAnalVarAccess_lower_bound (&var->accesses, &needle, anal_var_access_compare);
	RAnalVarAccess *acc = NULL;
	const ut64 acc_len = RVecAnalVarAccess_length (&var->accesses);
	if (index < acc_len) {
		acc = RVecAnalVarAccess_at (&var->accesses, index);
	}
	if (!acc || acc->offset != offset) {
		RAnalVarAccess *new_slot = RVecAnalVarAccess_emplace_back (&var->accesses);
		if (index < acc_len) {
			RAnalVarAccess *dst = RVecAnalVarAccess_at (&var->accesses, index);
			if (!dst) {
				return false;
			}
			memmove (dst + 1, dst, (acc_len - index) * sizeof (RAnalVarAccess));
			acc = dst;
		} else {
			acc = new_slot;
		}
		acc->offset = offset;
		acc->type = 0;
	}

	acc->type |= (ut8)access_type;
	acc->stackptr = stackptr;
	acc->reg = r_str_constpool_get (&var->fcn->anal->constpool, reg);

	// add the inverse reference from the instruction to the var
	if (!var->fcn->inst_vars) {
		var->fcn->inst_vars = ht_up_new (NULL, inst_vars_kv_free, NULL);
	}
	RVecAnalVarPtr *inst_accesses = ht_up_find (var->fcn->inst_vars, (ut64)offset, NULL);
	if (!inst_accesses) {
		inst_accesses = RVecAnalVarPtr_new ();
		if (!inst_accesses) {
			return false;
		}
		ht_up_insert (var->fcn->inst_vars, (ut64)offset, inst_accesses);
	}
	if (!anal_var_ptr_contains (inst_accesses, var)) {
		RVecAnalVarPtr_push_back (inst_accesses, &var);
	}
	return true;
}

R_API void r_anal_var_remove_access_at(RAnalVar *var, ut64 address) {
	R_RETURN_IF_FAIL (var);
	st64 offset = address - var->fcn->addr;
	size_t index;
	RAnalVarAccess needle = { .offset = offset };
	index = RVecAnalVarAccess_lower_bound (&var->accesses, &needle, anal_var_access_compare);
	if (index >= RVecAnalVarAccess_length (&var->accesses)) {
		return;
	}
	RAnalVarAccess *acc = RVecAnalVarAccess_at (&var->accesses, index);
	if (acc->offset == offset) {
		RVecAnalVarAccess_remove (&var->accesses, index);
		RVecAnalVarPtr *inst_accesses = ht_up_find (var->fcn->inst_vars, (ut64)offset, NULL);
		anal_var_ptr_remove (inst_accesses, var);
	}
	R_DIRTY_SET (var->fcn->anal);
}

R_API void r_anal_var_clear_accesses(RAnalVar *var) {
	R_RETURN_IF_FAIL (var);
	RAnalFunction *fcn = var->fcn;
	if (fcn->inst_vars) {
		// remove all inverse references to the var's accesses
		RAnalVarAccess *acc;
		R_VEC_FOREACH (&var->accesses, acc) {
			RVecAnalVarPtr *inst_accesses = ht_up_find (fcn->inst_vars, (ut64)acc->offset, NULL);
			if (!inst_accesses) {
				continue;
			}
			anal_var_ptr_remove (inst_accesses, var);
		}
	}
	RVecAnalVarAccess_fini (&var->accesses);
	R_DIRTY_SET (var->fcn->anal);
}

R_API RAnalVarAccess *r_anal_var_get_access_at(RAnalVar *var, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (var, NULL);
	st64 offset = addr - var->fcn->addr;
	size_t index;
	RAnalVarAccess needle = { .offset = offset };
	index = RVecAnalVarAccess_lower_bound (&var->accesses, &needle, anal_var_access_compare);
	if (index >= RVecAnalVarAccess_length (&var->accesses)) {
		return NULL;
	}
	RAnalVarAccess *acc = RVecAnalVarAccess_at (&var->accesses, index);
	if (acc->offset == offset) {
		return acc;
	}
	return NULL;
}

R_API void r_anal_var_add_constraint(RAnalVar *var, R_UNOWNED RAnalVarConstraint *constraint) {
	RVecAnalVarConstraint_push_back (&var->constraints, constraint);
}

R_API char *r_anal_var_get_constraints_readable(RAnalVar *var) {
	size_t n = (size_t)RVecAnalVarConstraint_length (&var->constraints);
	if (!n) {
		return NULL;
	}
	bool low = false, high = false;
	RStrBuf sb;
	r_strbuf_init (&sb);
	size_t i;
	for (i = 0; i < n; i += 1) {
		RAnalVarConstraint *constr = RVecAnalVarConstraint_at (&var->constraints, i);
		switch (constr->cond) {
		case R_ANAL_CONDTYPE_LE:
		case R_ANAL_CONDTYPE_LS:
			if (high) {
				r_strbuf_append (&sb, " && ");
			}
			r_strbuf_appendf (&sb, "<= 0x%"PFMT64x, constr->val);
			low = true;
			break;
		case R_ANAL_CONDTYPE_LT:
		case R_ANAL_CONDTYPE_LO:
			if (high) {
				r_strbuf_append (&sb, " && ");
			}
			r_strbuf_appendf (&sb, "< 0x%"PFMT64x, constr->val);
			low = true;
			break;
		case R_ANAL_CONDTYPE_GE:
		case R_ANAL_CONDTYPE_HS:
			r_strbuf_appendf (&sb, ">= 0x%"PFMT64x, constr->val);
			high = true;
			break;
		case R_ANAL_CONDTYPE_GT:
		case R_ANAL_CONDTYPE_HI:
			r_strbuf_appendf (&sb, "> 0x%"PFMT64x, constr->val);
			high = true;
			break;
		default:
			break;
		}
		if (low && high && i != n - 1) {
			r_strbuf_append (&sb, " || ");
			low = false;
			high = false;
		}
	}
	return r_strbuf_drain_nofree (&sb);
}

R_API int r_anal_var_count(RAnal *a, RAnalFunction *fcn, int kind, int type) {
	R_RETURN_VAL_IF_FAIL (fcn && a && type >= 0 && type <= 1, -1);
	// type { local: 0, arg: 1 };
	int count[2] = {
		0
	};
	if (kind < 1) {
		kind = R_ANAL_VAR_KIND_BPV; // by default show vars
	}
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var->kind != kind) {
			continue;
		}
		if (kind == R_ANAL_VAR_KIND_REG) {
			count[1]++;
			continue;
		}
		count[var->isarg]++;
	}
	return count[type];
}

R_API int r_anal_var_count_all(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	return (int)RVecAnalVarPtr_length (&fcn->vars);
}

R_API int r_anal_var_count_args(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0); // No function implies no variables, but probably mistake
	int args = 0;
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var->isarg) {
			args++;
		}
	}
	return args;
}

R_API int r_anal_var_count_locals(RAnalFunction *fcn) {
	// if it's not an arg then it's local
	const int args = r_anal_var_count_args (fcn);
	return r_anal_var_count_all (fcn) - args;
}

static bool var_add_structure_fields_to_list(RAnal *a, RAnalVar *av, RList *list) {
	Sdb *TDB = a->sdb_types;
	const char *type_kind = sdb_const_get (TDB, av->type, 0);
	if (type_kind && !strcmp (type_kind, "struct")) {
		char *field_name, *new_name;
		int field_n;
		char *type_key = r_str_newf ("%s.%s", type_kind, av->type);
		for (field_n = 0; (field_name = sdb_array_get (TDB, type_key, field_n, NULL)); field_n++) {
			char *field_key = r_str_newf ("%s.%s", type_key, field_name);
			ut64 field_offset = 0;
			free (r_type_get_member (TDB, field_key, &field_offset, NULL));
			new_name = r_str_newf ("%s.%s", av->name, field_name);
			RAnalVarField *field = R_NEW0 (RAnalVarField);
			field->name = new_name;
			field->delta = av->delta + field_offset;
			field->field = true;
			r_list_append (list, field);
			free (field_key);
			free (field_name);
		}
		free (type_key);
		return true;
	}
	int esize, count;
	if (av->type && array_type_info (a, av->type, &esize, &count) && count >= 2 && count <= 256) {
		int i;
		for (i = 0; i < count; i++) {
			RAnalVarField *field = R_NEW0 (RAnalVarField);
			field->name = i? r_str_newf ("%s[%d]", av->name, i): strdup (av->name);
			field->delta = av->delta + i * esize;
			field->field = true;
			r_list_append (list, field);
		}
		return true;
	}
	return false;
}

static const char *get_regname(RAnal *anal, RAnalValue *value, int *gpr_bits) {
	const char *name = value? value->reg: NULL;
	RRegItem *ri = name? r_reg_get (anal->reg, name, R_REG_TYPE_GPR): NULL;
	const int width = ri && ri->type == R_REG_TYPE_GPR? ri->size: 0;
	if (gpr_bits) {
		*gpr_bits = width;
	}
	const int bits = anal->config->bits;
	if (width && width < bits) {
		RRegItem *parent = r_reg_get_at (anal->reg, R_REG_TYPE_GPR, bits, BITS2BYTES (ri->offset));
		if (parent) {
			name = parent->name;
		}
	}
	r_unref (ri);
	return name;
}

R_API R_OWNED char *r_anal_function_autoname_var(RAnalFunction *fcn, char kind, const char *pfx, int ptr) {
	const ut32 uptr = R_ABS (ptr);
	char *varname = r_str_newf ("%s_%xh", pfx, uptr);
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (!strcmp (varname, var->name)) {
			if (var->kind != kind) {
				const char *k = kind == R_ANAL_VAR_KIND_SPV ? "sp" : "bp";
				free (varname);
				varname = r_str_newf ("%s_%s_%xh", pfx, k, uptr);
				return varname;
			}
			// lowest free _<n> suffix in one pass: N variables take at most N suffixes
			const size_t len = strlen (varname);
			RBitmap *taken = r_bitmap_new (RVecAnalVarPtr_length (&fcn->vars) + 3);
			if (!taken) {
				return varname;
			}
			R_VEC_FOREACH (&fcn->vars, it) {
				const char *name = (*it)->name;
				if (strncmp (name, varname, len) || name[len] != '_') {
					continue;
				}
				const char *suffix = name + len + 1;
				if (!isdigit ((ut8)*suffix) || *suffix == '0') {
					continue;
				}
				char *end;
				const unsigned long n = strtoul (suffix, &end, 10);
				if (!*end) {
					r_bitmap_set (taken, n);
				}
			}
			size_t i = 2;
			while (r_bitmap_test (taken, i)) {
				i++;
			}
			r_bitmap_free (taken);
			free (varname);
			return r_str_newf ("%s_%xh_%u", pfx, uptr, (unsigned int)i);
		}
	}
	return varname;
}

// Whether an access ever stored to this variable, which is what fixes its extent.
static bool var_is_written(const RAnalVar *var) {
	RAnalVarAccess *acc;
	R_VEC_FOREACH ((RVecAnalVarAccess *)&var->accesses, acc) {
		if (acc->type & R_PERM_W) {
			return true;
		}
	}
	return false;
}

static RAnalVar *get_stack_var(RAnal *anal, RAnalFunction *fcn, int delta, int access_size, int var_size, bool fuzzy, bool addr_taken) {
	RAnalVar **it;
	RAnalVar *enclosing = NULL;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		bool is_stack = var->kind == R_ANAL_VAR_KIND_SPV || var->kind == R_ANAL_VAR_KIND_BPV;
		if (is_stack && var->delta == delta) {
			return var;
		}
		if (enclosing || !is_stack || delta <= var->delta) {
			continue;
		}
		// an exact match later in the list still wins over an enclosing variable
		if (fuzzy && access_size > 0 && access_size < var_size) {
			// a typed variable ends where its type does, not a word later; an array may span words
			const int array = (var->type && strchr (var->type, '['))? aggregate_extent (anal, var): 0;
			if (array > 0) {
				if (delta < var->delta + array) {
					enclosing = var;
				}
			} else if (delta < var->delta + var_size) {
				const int typed = R_STR_ISNOTEMPTY (var->type)? (int)(r_anal_type_bitsize (anal, var->type) / 8): 0;
				const int extent = typed > 0? R_MIN (typed, var_size): var_size;
				if (delta < var->delta + extent) {
					enclosing = var;
				}
			}
		}
		// An address taken inside a variable the function stores to belongs to
		// that variable: the store fixed the extent, and lea establishes none.
		if (!enclosing && addr_taken && R_STR_ISNOTEMPTY (var->type) && var_is_written (var)) {
			const int extent = (int)(r_anal_type_bitsize (anal, var->type) / 8);
			if (extent > 0 && delta < var->delta + extent) {
				enclosing = var;
			}
		}
	}
	return enclosing;
}

// Bytes of the intN_t recovery gave an inferred scalar, 0 for user edits and other types
static int inferred_width(RAnal *anal, const RAnalVar *var) {
	if (!var->inferred) {
		return 0;
	}
	const int width = (int)(r_anal_type_bitsize (anal, var->type) / 8);
	const char *t = int_type (width);
	return (t && !strcmp (var->type, t))? width: 0;
}

// A wider access at a variable's own offset outgrows the type its first access inferred.
// Inferred variables inside the wider extent fold into it, so the result does not depend on access order.
static void widen_inferred_var(RAnal *anal, RAnalVar *var, int access_size) {
	const char *wide = int_type (access_size);
	if (!wide || !var->inferred) {
		return;
	}
	const int width = inferred_width (anal, var);
	if (width < 1 || width >= access_size) {
		return;
	}
	RAnalFunction *fcn = var->fcn;
	bool merge = false;
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		const RAnalVar *in = *it;
		if (in == var || in->kind != var->kind || in->delta <= var->delta || in->delta >= var->delta + access_size) {
			continue;
		}
		const int in_width = in->isarg == var->isarg? inferred_width (anal, in): 0;
		if (in_width < 1 || in->delta + in_width > var->delta + access_size) {
			return;
		}
		merge = true;
	}
	// walking down, a deletion only shifts the entries already visited
	size_t i = merge? RVecAnalVarPtr_length (&fcn->vars): 0;
	while (i > 0) {
		RAnalVar *in = *RVecAnalVarPtr_at (&fcn->vars, --i);
		if (in != var && in->kind == var->kind && in->delta > var->delta && in->delta < var->delta + access_size) {
			RAnalVarAccess *acc;
			R_VEC_FOREACH (&in->accesses, acc) {
				r_anal_var_set_access (anal, var, acc->reg, fcn->addr + acc->offset, acc->type, acc->stackptr);
			}
			r_anal_var_delete (anal, in);
		}
	}
	r_anal_var_set_type (anal, var, wide);
	var->inferred = true;
}

static bool var_is_write_only(const RAnalVar *var) {
	RAnalVarAccess *acc;
	R_VEC_FOREACH ((RVecAnalVarAccess *)&var->accesses, acc) {
		if (acc->type != R_PERM_W) {
			return false;
		}
	}
	return !RVecAnalVarAccess_empty (&var->accesses);
}

// Taking the address of a stored inferred scalar makes it a buffer base: the inferred slots of its
// width stored right above it and never read directly are reachable only through that address.
static void fold_stored_run(RAnal *anal, RAnalVar *base) {
	const int width = inferred_width (anal, base);
	RAnalFunction *fcn = base->fcn;
	const size_t nvars = RVecAnalVarPtr_length (&fcn->vars);
	if (width < 1 || nvars < 2 || !var_is_written (base)) {
		return;
	}
	// slot k holds the candidate at base + (k + 1) * width; a run cannot outnumber the vars
	RAnalVar **slots = R_NEWS0 (RAnalVar *, nvars);
	if (!slots) {
		return;
	}
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *in = *it;
		const st64 off = (st64)in->delta - base->delta - width;
		if (in->kind == base->kind && in->isarg == base->isarg && off >= 0 && !(off % width) && off / width < (st64)nvars) {
			slots[off / width] = in;
		}
	}
	size_t n = 0;
	while (n < nvars && slots[n] && inferred_width (anal, slots[n]) == width && var_is_write_only (slots[n])) {
		n++;
	}
	if (n > 0) {
		size_t k;
		for (k = 0; k < n; k++) {
			const st64 interior = (st64)(k + 1) * width;
			RAnalVarAccess *acc;
			R_VEC_FOREACH (&slots[k]->accesses, acc) {
				r_anal_var_set_access (anal, base, acc->reg, fcn->addr + acc->offset, acc->type, acc->stackptr - interior);
			}
		}
		char *type = r_str_newf ("%s[%d]", int_type (width), (int)n + 1);
		if (type) {
			// the array type shadows the folded slots
			r_anal_var_set_type (anal, base, type);
			base->inferred = true;
			free (type);
		}
	}
	free (slots);
}

// True on RISC-style ISAs (ARM/MIPS/PPC/...) whose return address lives in a
// link/return register. On those, sp+0 is a regular stack slot and "ADD dst,
// sp, #imm" is encoded as plain reg+imm srcs. On x86 the return address is
// pushed and stack offsets are encoded via memrefs that fill val->delta.
static bool ra_in_reg(RAnal *anal) {
	return r_reg_alias_getname (anal->reg, R_REG_ALIAS_LR)
		|| r_reg_alias_getname (anal->reg, R_REG_ALIAS_RA);
}

// Register aliases share the same arena, offset and size (e.g. arm64 fp/x29).
R_IPI bool r_anal_reg_same(RAnal *anal, const char *a, const char *b) {
	if (!a || !b) {
		return false;
	}
	if (!strcmp (a, b)) {
		return true;
	}
	RRegItem *ra = r_reg_get (anal->reg, a, -1);
	RRegItem *rb = r_reg_get (anal->reg, b, -1);
	const bool same = ra && rb && ra->arena == rb->arena
		&& ra->offset == rb->offset && ra->size == rb->size;
	r_unref (ra);
	r_unref (rb);
	return same;
}

static bool extract_arg_from_value(RAnal *anal, RAnalValue *val, const char *reg, const char *sign, R_OUT st64 *ptr, R_OUT int *access_size) {
	if (!val || !val->reg || !r_anal_reg_same (anal, reg, val->reg)) {
		return false;
	}
	st64 delta = val->delta;
	const bool zero_ok = val->memref && ra_in_reg (anal);
	if (((delta > 0 || (delta == 0 && zero_ok)) && *sign == '+') || (delta < 0 && *sign == '-')) {
		*ptr = R_ABS (delta);
		*access_size = val->memref > 0 ? val->memref : 0;
		return true;
	}
	return false;
}

static bool op_dst_is_stack_reg(RAnal *anal, RAnalOp *op) {
	RAnalValue *val = RVecRArchValue_at (&op->dsts, 0);
	if (!val || !val->reg) {
		return false;
	}
	const char *sp = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
	const char *bp = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
	return r_anal_reg_same (anal, bp, val->reg) || r_anal_reg_same (anal, sp, val->reg);
}

static bool extract_arg_from_immop(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, const char *reg, const char *sign, R_OUT st64 *ptr) {
	if (!ra_in_reg (anal)) {
		return false;
	}
	const ut32 ot = op->type & R_ANAL_OP_TYPE_MASK;
	if (ot != R_ANAL_OP_TYPE_ADD && ot != R_ANAL_OP_TYPE_SUB && ot != R_ANAL_OP_TYPE_LEA) {
		return false;
	}
	// =BP is a guess on ABIs with no architectural frame pointer (ppc r31), so it only homes locals once proven
	const char *sp = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
	if (!r_anal_reg_same (anal, reg, sp) && !fcn->bp_from_sp) {
		return false;
	}
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	RAnalValue *base = RVecRArchValue_at (&op->srcs, 0);
	RAnalValue *imm = RVecRArchValue_at (&op->srcs, 1);
	if (op_dst_is_stack_reg (anal, op) && dst && r_anal_reg_same (anal, dst->reg, reg)) {
		return false;
	}
	if (!base || !imm || !r_anal_reg_same (anal, reg, base->reg) || imm->reg) {
		return false;
	}
	st64 delta = (ot == R_ANAL_OP_TYPE_SUB) ? -imm->imm : imm->imm;
	// `add reg, sp, 0` materializes the address of the deepest stack slot;
	// record it as an sp+0 access so users see it referenced from the right var.
	if ((delta >= 0 && *sign == '+') || (delta < 0 && *sign == '-')) {
		*ptr = R_ABS (delta);
		return true;
	}
	return false;
}

static bool op_is_stack_frame_setup(RAnal *anal, RAnalOp *op, const char *reg) {
	const ut32 ot = op->type & R_ANAL_OP_TYPE_MASK;
	if (ot != R_ANAL_OP_TYPE_MOV && ot != R_ANAL_OP_TYPE_ADD
		&& ot != R_ANAL_OP_TYPE_SUB && ot != R_ANAL_OP_TYPE_LEA) {
		return false; // restoring BP from a stack slot (lwz r31,N(r1)) is not a frame setup
	}
	if (!op_dst_is_stack_reg (anal, op)) {
		return false;
	}
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	RAnalValue *base = RVecRArchValue_at (&op->srcs, 0);
	return dst && dst->reg && !r_anal_reg_same (anal, dst->reg, reg)
		&& base && !base->memref && r_anal_reg_same (anal, base->reg, reg);
}

// the ppc PLT/call stubs save the TOC pointer (std/ld r2, N(r1)) into the caller linkage area, which is not an incoming stack arg
static bool op_is_ppc_toc_save(RAnal *anal, RAnalOp *op) {
	const ut32 ot = op->type & R_ANAL_OP_TYPE_MASK;
	if (ot != R_ANAL_OP_TYPE_STORE && ot != R_ANAL_OP_TYPE_LOAD) {
		return false;
	}
	if (strcmp (anal->config->arch, "ppc")) {
		return false;
	}
	RAnalValue *toc = RVecRArchValue_at (ot == R_ANAL_OP_TYPE_STORE? &op->srcs: &op->dsts, 0);
	return toc && toc->reg && !strcmp (toc->reg, "r2");
}

static void extract_arg_at(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, const char *reg, const char *sign, char type, st64 ptr, int access_size, bool exact, bool addr_of);

// the slots one operand side touches through reg; a paired access has two
static int stack_slots(RAnal *anal, RVecRArchValue *values, const char *reg, const char *sign, st64 *ptrs, int *sizes) {
	int n = 0;
	RAnalValue *val;
	R_VEC_FOREACH (values, val) {
		if (n < 2 && extract_arg_from_value (anal, val, reg, sign, &ptrs[n], &sizes[n]) && (!n || ptrs[n] != ptrs[0])) {
			n++;
		}
	}
	return n;
}

static void extract_arg(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, const char *reg, const char *sign, char type) {
	st64 ptrs[2] = {0};
	int sizes[2] = {0};
	RAnalValue *val;

	R_RETURN_IF_FAIL (anal && fcn && op && reg);

	if (!fcn->bp_from_sp) {
		// the prologue copies SP into BP before any use of it, so seeing it here settles the question
		const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
		if (spreg && op_is_stack_frame_setup (anal, op, spreg)) {
			fcn->bp_from_sp = true;
		}
	}

	if (op_is_ppc_toc_save (anal, op)) {
		return;
	}

	int slots = stack_slots (anal, &op->srcs, reg, sign, ptrs, sizes);
	if (!slots) {
		slots = stack_slots (anal, &op->dsts, reg, sign, ptrs, sizes);
	}
	bool have_ptr = slots > 0;
	bool addr_of = false;
	st64 ptr = ptrs[0];
	int access_size = sizes[0];

	if (!have_ptr && extract_arg_from_immop (anal, fcn, op, reg, sign, &ptr)) {
		have_ptr = true;
		addr_of = true;
		// `add fp, sp, #N` is a frame pointer setup, so it gets no var for the saved-LR/FP slot
		if (op_is_stack_frame_setup (anal, op, reg)) {
			return;
		}
	}
	if (!have_ptr) {
		val = RVecRArchValue_at (&op->dsts, 0);
		if (op_dst_is_stack_reg (anal, op)) {
			if (!op->stackop && val) {
				R_LOG_DEBUG ("Analysis didn't fill op->stackop for instruction that alters stack at 0x%" PFMT64x, op->addr);
			}
			return;
		}
		if (((op->stackop == R_ANAL_STACK_SET) || (op->stackop == R_ANAL_STACK_GET))
				&& ((op->reg && !strcmp (op->reg, reg)) || (op->ireg && !strcmp (op->ireg, reg)))) {
			if (op->ptr % 4) {
				return;
			}
			ptr = R_ABS (op->ptr);
			access_size = op->refptr > 0 ? op->refptr : 0;
			have_ptr = true;
		} else {
			return;
		}
	}

	if (op->stackop == R_ANAL_STACK_INC && !strcmp (anal->config->arch, "arm")) {
		return;
	}
	extract_arg_at (anal, fcn, op, reg, sign, type, ptr, access_size, slots > 1, addr_of);
	if (slots > 1) {
		extract_arg_at (anal, fcn, op, reg, sign, type, ptrs[1], sizes[1], true, false);
	}
}

static void extract_arg_at(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, const char *reg, const char *sign, char type, st64 ptr, int access_size, bool exact, bool addr_of) {
	int rw = (op->direction == R_ANAL_OP_DIR_WRITE) ? R_PERM_W : R_PERM_R;
	// a lea, or an add/sub of the stack register into another one, computes an address
	const bool addr_taken = addr_of || op->direction == R_ANAL_OP_DIR_REF;
	// fcn->stack already incorporates this op's stackptr; for stack-adjusting
	// ops the access happens before the adjustment, so undo it locally.
	const st64 fcn_stack = (op->stackop == R_ANAL_STACK_INC)
		? fcn->stack - op->stackptr : fcn->stack;
	if (*sign == '-') {
		ptr = -ptr;
	}
	const bool isarg = *sign == '+' && (type == R_ANAL_VAR_KIND_SPV? ptr >= fcn_stack: ptr >= fcn->bp_off);
	const char *pfx = isarg ? ARGPREFIX : VARPREFIX;
	st64 frame_off;
	if (type == R_ANAL_VAR_KIND_SPV) {
		frame_off = ptr - fcn_stack;
	} else {
		frame_off = ptr - fcn->bp_off;
	}
	// sp moves inside the function, so a stack arg is named after its offset from the entry sp,
	// the one its caller stores it at, not after the sp relative one of the access
	const st64 nameoff = (isarg && type == R_ANAL_VAR_KIND_SPV)? frame_off + fcn->reg_save_area: ptr;
	const st64 maxargoff = 1024 * 8;
	if (frame_off > maxargoff || frame_off < -R_MAX (fcn->maxstack, maxargoff)) {
		return;
	}
	const int var_size = !strcmp (anal->config->arch, "arm")
		? r_anal_cc_wordsize (anal, fcn->callconv): anal->config->bits / 8;
	const bool fuzzy = !exact && !strcmp (anal->config->arch, "arm");
	RAnalVar *var = get_stack_var (anal, fcn, frame_off, access_size, var_size, fuzzy, addr_taken);
	if (var) {
		const st64 interior = frame_off != var->delta && aggregate_extent (anal, var)? frame_off - var->delta: 0;
		r_anal_var_set_access (anal, var, reg, op->addr, rw, ptr - interior);
		// Revisit inferred arguments after a CC change without replacing user edits.
		bool revisit = isarg && var->isarg && var->delta == frame_off;
		if (revisit) {
			const char *deftype = int_type (inferred_var_size (access_size, var_size));
			r_strf_var (autoname, 32, "arg_%" PFMT64x "h", R_ABS (anal->opt.varname_stack? frame_off: nameoff));
			revisit = deftype && !strcmp (var->type, deftype) && !strcmp (var->name, autoname);
		}
		// an access wider than the word is a register pair (strd), two slots
		if (var->delta == frame_off && !addr_taken && access_size <= var_size && !strcmp (anal->config->arch, "arm")) {
			widen_inferred_var (anal, var, access_size);
		} else if (var->delta == frame_off && addr_taken && fuzzy) {
			fold_stored_run (anal, var);
		}
		if (!revisit) {
			return;
		}
	}
	if (!var && isarg && type == R_ANAL_VAR_KIND_SPV && fcn->maxstack > fcn->stack && ptr < fcn->maxstack) {
		const st64 local_frame_off = ptr - fcn->maxstack;
		RAnalVar *local = get_stack_var (anal, fcn, local_frame_off, access_size, var_size, fuzzy, addr_taken);
		if (local && !local->isarg) {
			r_anal_var_set_access (anal, local, reg, op->addr, rw, ptr);
			return;
		}
	}
	char *varname = NULL, *vartype = NULL;
	if (isarg) {
		const bool stack_rev = r_anal_cc_stack_rev (anal, fcn->callconv);
		char *fname = r_type_func_key (anal->sdb_types, fcn->name);
		if (fname) {
			st64 sum_sz = 0;
			int argc = 0;
			r_type_func_args_count (anal->sdb_types, fname, &argc);
			if (r_type_func_is_variadic (anal->sdb_types, fname, argc)) {
				argc--;
			}
			int i;
			for (i = 0; i < argc; i++) {
				const int n = stack_rev? argc - i - 1: i;
				RAnalCCArgSlot slot;
				if (!r_anal_cc_argslot (anal, fcn->callconv, n, argc, true, &slot) || slot.reg) {
					continue;
				}
				char *tp = r_type_func_args_type (anal->sdb_types, fname, n);
				if (!tp) {
					break;
				}
				sum_sz = slot.fixed? slot.off: R_MAX (sum_sz, slot.off);
				if (sum_sz == frame_off + fcn->reg_save_area) {
					vartype = tp;
					varname = strdup (r_type_func_args_name (anal->sdb_types, fname, n));
					break;
				}
				ut64 bit_sz = r_anal_type_bitsize (anal, tp);
				sum_sz += R_ROUND (R_MAX ((bit_sz + 7) / 8, slot.size), slot.size);
				free (tp);
			}
			free (fname);
		}
	}
	if (var) {
		if (varname && r_anal_var_rename (anal, var, varname)) {
			r_anal_var_set_type (anal, var, vartype);
		}
		free (varname);
		free (vartype);
		return;
	}
	if (!varname) {
		if (anal->opt.varname_stack) {
			varname = r_str_newf ("%s_%" PFMT64x "h", pfx, R_ABS (frame_off));
		} else {
			varname = r_anal_function_autoname_var (fcn, type, pfx, nameoff);
		}
	}
	if (varname) {
		const int size = inferred_var_size (access_size, var_size);
		RAnalVar *var = r_anal_function_set_var (fcn, frame_off, type, vartype, size, isarg, varname);
		if (var) {
			var->inferred = !vartype;
			r_anal_var_set_access (anal, var, reg, op->addr, rw, ptr);
		}
		free (varname);
	}
	free (vartype);
}

// Resolve register names once per instruction. An immediate can leave a hole.
static bool is_reg_in_operands(const char *regname, RAnal *anal, const char *const *regs) {
	int i;
	for (i = 0; i < 3; i++) {
		if (regs[i] && r_anal_cc_location_uses (anal, regname, regs[i])) {
			return true;
		}
	}
	return false;
}

static inline bool op_affect_dst(RAnalOp *op) {
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SAL:
	case R_ANAL_OP_TYPE_SAR:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_NOR:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_ROR:
	case R_ANAL_OP_TYPE_ROL:
	case R_ANAL_OP_TYPE_CAST:
		return true;
	default:
		return false;
	}
}

static bool op_writes_constant(RAnal *anal, RAnalOp *op, const RAnalValue *dst, int bits, bool dst_writeonly) {
	const int type = op->type & R_ANAL_OP_TYPE_MASK;
	if (type != R_ANAL_OP_TYPE_XOR && type != R_ANAL_OP_TYPE_SUB && type != R_ANAL_OP_TYPE_OR) {
		return false;
	}
	if (!dst || !dst->reg || dst->memref || op->cond != R_ANAL_CONDTYPE_AL) {
		return false;
	}
	if (type != R_ANAL_OP_TYPE_XOR && (!bits || op->family != R_ANAL_OP_FAMILY_CPU)) {
		return false;
	}
	// Small targets track writes bit by bit. Elsewhere require a full or zero-extending write.
	const int full = anal->config->bits;
	if (bits && full > 16 && bits < full) {
		const char *arch = anal->config->arch;
		if (bits != 32 || full != 64 || (strcmp (arch, "x86") && strcmp (arch, "arm"))) {
			return false;
		}
	}
	// A three-operand subtraction may shift or extend the second source.
	if (type == R_ANAL_OP_TYPE_SUB && dst_writeonly) {
		return false;
	}
	int regs = 0;
	const RAnalValue *imm = NULL;
	RAnalValue *src;
	R_VEC_FOREACH (&op->srcs, src) {
		if (src->memref || (src->reg && strcmp (src->reg, dst->reg))) {
			return false;
		}
		if (src->type == R_ANAL_VAL_IMM) {
			imm = src;
		} else if (src->reg) {
			regs++;
		}
	}
	if (type == R_ANAL_OP_TYPE_OR) {
		const ut64 mask = r_num_bitmask (bits);
		return imm && (imm->imm & mask) == mask;
	}
	if (imm || !regs || regs > 2) {
		return false;
	}
	if (type == R_ANAL_OP_TYPE_SUB) {
		// SBB also reads the carry flag.
		RListIter *iter;
		r_list_foreach (op->access, iter, src) {
			if ((src->access & R_PERM_R) && src->type == R_ANAL_VAL_REG && src->reg && strcmp (src->reg, dst->reg)) {
				return false;
			}
		}
	}
	return true;
}

static bool is_used_like_arg(RAnalOp *op, bool op_dst_writeonly, bool in_src, bool in_dst) {
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_POP:
		return false;
	case R_ANAL_OP_TYPE_MOV:
		return in_src || (in_dst && dst->memref);
	case R_ANAL_OP_TYPE_CMOV:
		return in_src && !in_dst;
	case R_ANAL_OP_TYPE_LEA:
	case R_ANAL_OP_TYPE_LOAD:
		return in_src;
	default:
		return in_src || (in_dst && !(op_dst_writeonly && op_affect_dst (op)));
	}
}

static ut32 reg_overlap_mask(RAnal *anal, const RRegItem *arg, const char *name) {
	RRegItem *ri = name? r_reg_get (anal->reg, name, -1): NULL;
	ut32 mask = 0;
	if (ri && ri->arena == arg->arena && ri->offset >= 0) {
		const int lo = R_MAX (ri->offset, arg->offset);
		const int hi = R_MIN (ri->offset + ri->size, arg->offset + arg->size);
		if (hi > lo) {
			mask = ((1U << (hi - lo)) - 1) << (lo - arg->offset);
		}
	}
	r_unref (ri);
	return mask;
}

// The low two bits hold the argument state; higher bits track overwritten register bits.
static bool is_used_small_reg_arg(RAnal *anal, RAnalOp *op, const RRegItem *arg, int *state, bool dst_writeonly, const char *constant_reg) {
	ut32 reads = 0, writes = 0;
	RAnalValue *value;
	const int type = op->type & R_ANAL_OP_TYPE_MASK;
	if (constant_reg) {
		writes = reg_overlap_mask (anal, arg, constant_reg);
	} else if (op->access) {
		RListIter *iter;
		r_list_foreach (op->access, iter, value) {
			if (value->type == R_ANAL_VAL_REG) {
				const ut32 mask = reg_overlap_mask (anal, arg, value->reg);
				reads |= (value->access & R_PERM_R)? mask: 0;
				writes |= (value->access & R_PERM_W)? mask: 0;
			} else if (value->type == R_ANAL_VAL_MEM) {
				reads |= reg_overlap_mask (anal, arg, value->reg) | reg_overlap_mask (anal, arg, value->regdelta);
			}
		}
	} else {
		R_VEC_FOREACH (&op->srcs, value) {
			reads |= reg_overlap_mask (anal, arg, value->reg) | reg_overlap_mask (anal, arg, value->regdelta);
		}
		R_VEC_FOREACH (&op->dsts, value) {
			const ut32 mask = reg_overlap_mask (anal, arg, value->reg);
			if (value->memref || type == R_ANAL_OP_TYPE_CMP || type == R_ANAL_OP_TYPE_ACMP) {
				reads |= mask | reg_overlap_mask (anal, arg, value->regdelta);
			} else {
				writes |= mask;
				if (!dst_writeonly && op_affect_dst (op)) {
					reads |= mask;
				}
			}
		}
	}
	if (type == R_ANAL_OP_TYPE_CMOV) {
		reads |= writes;
		writes = 0;
	}
	ut32 written = (ut32)*state >> 2;
	const bool used = (reads & ~written) != 0;
	written |= writes;
	*state = (*state & 3) | (written << 2);
	if (!used && written == (1U << arg->size) - 1) {
		*state = 2;
	}
	return used;
}

static void reguse_append_hint(RAnal *anal, ut64 addr, const char *regname, const char *usage) {
	if (R_STR_ISNOTEMPTY (regname)) {
		r_strf_var (text, 128, "%s is %s", regname, usage);
		r_anal_hint_append_reguse (anal, addr, text);
	}
}

static const char *reguse_regname_for_loc(RAnal *anal, RAnalOp *op, const char *loc, const char *opdreg) {
	RAnalValue *src;
	R_VEC_FOREACH (&op->srcs, src) {
		const char *srcreg = get_regname (anal, src, NULL);
		if (srcreg && r_anal_cc_location_uses (anal, loc, srcreg)) {
			return srcreg;
		}
	}
	return opdreg && r_anal_cc_location_uses (anal, loc, opdreg)
		? opdreg: r_anal_cc_location_first (anal, loc);
}

static const char *fparg_type(int bits) {
	return bits > 64? "uint8_t[16]": bits == 32? "float": "double";
}

static inline bool same_reg(const RRegItem *a, const RRegItem *b) {
	return a && b && a->arena == b->arena && a->offset == b->offset;
}

// the variable of an fp slot, whichever of its spellings it was created at
static RAnalVar *fparg_var(RAnal *anal, RAnalFunction *fcn, const RRegItem *reg) {
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		RRegItem *ri = var->kind == R_ANAL_VAR_KIND_REG? r_reg_get (anal->reg, var->regname, -1): NULL;
		const bool same = same_reg (ri, reg);
		r_unref (ri);
		if (same) {
			return var;
		}
	}
	return NULL;
}

typedef struct {
	RAnal *anal;
	RAnalFunction *fcn;
	RRegItem *copy;
	RAnalBlock *first;
	RBitset *called;
	ut64 from;
	int budget;
	int bits;
	bool dst_writeonly;
	bool after_call;
} FpCopyWalk;

// width of the op's read of the copy, or 0; *ends when no later op can read it
static int copy_read_bits(FpCopyWalk *w, RAnalOp *op, bool *ends) {
	const int type = op->type & R_ANAL_OP_TYPE_MASK;
	int bits = 0;
	RAnalValue *v;
	R_VEC_FOREACH (&op->srcs, v) {
		RRegItem *ri = v->reg? r_reg_get (w->anal->reg, v->reg, -1): NULL;
		// a q move only forwards the value, so it is no evidence of width
		if (!bits && same_reg (ri, w->copy) && !(type == R_ANAL_OP_TYPE_MOV && ri->size > 64)) {
			bits = ri->size;
		}
		r_unref (ri);
	}
	// arm lists a compare's first operand as its destination
	const bool dst_read = type == R_ANAL_OP_TYPE_CMP || type == R_ANAL_OP_TYPE_ACMP
		|| (!w->dst_writeonly && op_affect_dst (op));
	R_VEC_FOREACH (&op->dsts, v) {
		RRegItem *ri = v->reg && !v->memref? r_reg_get (w->anal->reg, v->reg, -1): NULL;
		if (same_reg (ri, w->copy)) {
			const bool read = dst_read && v == RVecRArchValue_at (&op->dsts, 0);
			if (read && !bits) {
				bits = ri->size;
			}
			*ends |= !read;
		}
		r_unref (ri);
	}
	// a preserved v register keeps only its low 64 bits across a call
	if (bits > 64 && w->after_call) {
		*ends = true;
		return 0;
	}
	const int calltype = op->type & 0xffff;
	if (calltype == R_ANAL_OP_TYPE_CALL || calltype == R_ANAL_OP_TYPE_UCALL) {
		const char *cc = r_anal_call_convention (w->anal, op);
		// a direct call to an unanalysed target follows the caller's convention
		if (!cc && calltype == R_ANAL_OP_TYPE_CALL) {
			cc = w->fcn->callconv;
		}
		const char *preserves = cc? r_anal_cc_regset (w->anal, cc, true): NULL;
		*ends |= !r_anal_cc_location_in_regset (w->anal, w->copy->name, preserves, false);
		w->after_call = true;
	}
	return bits;
}

static bool mark_called(ut64 addr, void *user) {
	r_bitset_set (user, addr);
	return true;
}

static bool fp_copy_block_cb(RAnalBlock *bb, void *user) {
	FpCopyWalk *w = user;
	if (w->bits || !r_list_contains (bb->fcns, w->fcn)) {
		return false;
	}
	// a call reaches a block through any of its paths, not the walk order
	w->after_call = r_bitset_test (w->called, bb->addr);
	const ut64 end = bb->addr + bb->size;
	ut64 addr = bb == w->first? w->from: bb->addr;
	while (addr < end && w->budget-- > 0) {
		ut8 buf[16];
		RAnalOp op;
		bool ends = false;
		const int avail = R_MIN (sizeof (buf), end - addr);
		if (!w->anal->iob.read_at (w->anal->iob.io, addr, buf, avail)) {
			return false;
		}
		r_anal_op_init (&op);
		const int len = r_anal_op (w->anal, &op, addr, buf, avail, R_ARCH_OP_MASK_VAL);
		w->bits = len > 0? copy_read_bits (w, &op, &ends): 0;
		addr += op.size;
		r_anal_op_fini (&op);
		if (len < 1 || w->bits || ends) {
			return false;
		}
	}
	if (w->after_call) {
		r_anal_block_successor_addrs_foreach (bb, mark_called, w->called);
	}
	return w->budget > 0;
}

// a q copy says nothing about width: the first later read of the copy does
static int copied_read_bits(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, const RRegItem *src, const char *copy, bool dst_writeonly) {
	FpCopyWalk w = {
		.anal = anal, .fcn = fcn, .from = op->addr + op->size, .dst_writeonly = dst_writeonly, .budget = 512,
		.first = r_anal_function_bbget_in (anal, fcn, op->addr), .copy = copy? r_reg_get (anal->reg, copy, -1): NULL
	};
	const bool whole = w.copy && w.copy->size == src->size && w.copy->arena == src->arena && !same_reg (w.copy, src);
	if (w.first && whole) {
		w.called = r_bitset_new ();
		r_anal_block_recurse_followthrough (w.first, fp_copy_block_cb, &w);
		r_bitset_free (w.called);
	}
	r_unref (w.copy);
	return w.bits;
}

static int cc_loc_delta(RAnal *anal, const char *loc) {
	const char *first = loc? r_anal_cc_location_first (anal, loc): NULL;
	RRegItem *ri = first? r_reg_get (anal->reg, first, -1): NULL;
	int delta = ri? ri->index: 0;
	r_unref (ri);
	return delta;
}

static void extract_dyncc_reguse(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, int *reg_set, const char *const *dstregs, bool op_dst_writeonly, const char *const *srcregs) {
	const char *p = fcn->callconv;
	for (; (p = strchr (p, '!')); p++) {
		const char tag = p[1];
		if (!tag) {
			break;
		}
		char label[2];
		int dynslot;
		const char *name = r_anal_cc_rolelabel (tag, label, &dynslot);
		char role[2] = { tag, 0 };
		if (!name) {
			continue;
		}
		const char *loc = r_anal_cc_roleloc (anal, fcn->callconv, role);
		if (!loc) {
			continue;
		}
		const int slot = R_ANAL_CC_DYNSLOT_BASE + dynslot;
		const bool in_src = is_reg_in_operands (loc, anal, srcregs);
		const bool in_dst = is_reg_in_operands (loc, anal, dstregs);
		const bool is_arg = is_used_like_arg (op, op_dst_writeonly, in_src, in_dst);
		if (is_arg && reg_set[slot] != 2) {
			const char *regname = reguse_regname_for_loc (anal, op, loc, dstregs[0]);
			reguse_append_hint (anal, op->addr, regname, name);
			reg_set[slot] = 1;
		} else if (in_src || in_dst) {
			reg_set[slot] = 2;
		}
	}
}

// a direct jump out of the function is a tail call and forwards args like one
static bool op_forwards_args(RAnalFunction *fcn, RAnalOp *op) {
	// full opcode: a low-nibble check aliases MUL (0x14) with UCALL
	const int type = op->type & 0xffff;
	if (type == R_ANAL_OP_TYPE_CALL || type == R_ANAL_OP_TYPE_UCALL) {
		return op->jump != UT64_MAX || op->ptr != UT64_MAX;
	}
	return type == R_ANAL_OP_TYPE_JMP && op->jump != UT64_MAX && !r_anal_function_contains (fcn, op->jump);
}

// arg count excluding the trailing "..." slot, which is no real caller arg register
static int func_fixed_args(Sdb *TDB, const char *name) {
	int argc;
	if (!r_type_func_args_count (TDB, name, &argc) || argc < 1) {
		return 0;
	}
	return r_type_func_is_variadic (TDB, name, argc)? argc - 1: argc;
}

static const RAnalArgSeq *argseq_of(RAnal *anal, const char *cc) {
	RAnalPriv *priv = R_ANAL_PRIV (anal);
	RAnalArgSeq *seq = &priv->argseq;
	if (seq->cc == cc && seq->generation == priv->cc_generation) {
		return seq;
	}
	seq->cc = cc;
	seq->generation = priv->cc_generation;
	seq->max_arg = r_anal_cc_max_arg (anal, cc);
	int i;
	for (i = 0; i < R_ANAL_ARGSEQ_SLOTS; i++) {
		const char *loc = r_anal_cc_argloc (anal, cc, i, 0, 0); // TODO: pass argn
		seq->loc[i] = loc? r_str_constpool_get (&anal->constpool, loc): NULL;
	}
	return seq;
}

// a stripped function or an unrecognised kind lets register usage decide,
// while a symbol that is not swift-mangled is a c function and gets none
static int lookup_swift_roles(RAnal *anal, RAnalFunction *fcn) {
	if (!anal->binb.swift_roles || !anal->flb.f) {
		return R_BIN_SWIFT_ROLE_ANY;
	}
	const RVecFlagItemPtr *flags = r_flag_get_vec (anal->flb.f, fcn->addr);
	int roles = R_BIN_SWIFT_ROLE_ANY;
	RFlagItem **it, *fi;
	r_flag_item_vec_foreach (flags, it, fi) {
		// a synthetic func.<addr> sits beside the real symbol: keep looking
		const int r = fi->rawname? anal->binb.swift_roles (fi->rawname): R_BIN_SWIFT_ROLE_ANY;
		if (r == R_BIN_SWIFT_ROLE_ANY) {
			continue;
		}
		if (r) {
			return r;
		}
		roles = 0;
	}
	if (roles == R_BIN_SWIFT_ROLE_ANY && anal->binb.bin && anal->binb.get_symbol_at) {
		// the flag rawname may be clobbered by a func.<addr> start; ask the bin
		RBinSymbol *sym = anal->binb.get_symbol_at (anal->binb.bin, fcn->addr);
		if (sym && sym->name) {
			const char *name = sym->name->oname? sym->name->oname: sym->name->name;
			if (name) {
				roles = anal->binb.swift_roles (name);
			}
		}
	}
	return roles;
}

static int function_swift_roles(RAnal *anal, RAnalFunction *fcn) {
	if (fcn->swift_roles == UT8_MAX) {
		fcn->swift_roles = lookup_swift_roles (anal, fcn);
	}
	return fcn->swift_roles;
}

static bool is_stack_reg(RAnal *anal, const char *reg) {
	return STR_EQUAL (reg, r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP))
		|| STR_EQUAL (reg, r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP));
}

static bool is_stack_slot(RAnal *anal, RAnalValue *v) {
	return v && v->memref && v->reg && is_stack_reg (anal, v->reg);
}

// a callee-save spill or restore says nothing about the incoming value
static bool is_stack_traffic(RAnal *anal, RAnalOp *op) {
	return is_stack_slot (anal, RVecRArchValue_at (&op->dsts, 0))
		|| is_stack_slot (anal, RVecRArchValue_at (&op->srcs, 0))
		|| is_stack_slot (anal, RVecRArchValue_at (&op->srcs, 1));
}

static int positional_reg_args(RAnalFunction *f) {
	int n = 0;
	RAnalVar **it;
	R_VEC_FOREACH (&f->vars, it) {
		n += (*it)->kind == R_ANAL_VAR_KIND_REG && !r_anal_var_is_abi_role (*it);
	}
	return n;
}

// A previous pass numbered sparse arguments densely. Move a later slot back
// to its convention name when a newly discovered earlier argument needs it.
static bool free_forwarded_arg_name(RAnalFunction *fcn, const char *name, int slot) {
	RAnalVar *taken = r_anal_function_get_var_byname (fcn, name);
	if (!taken) {
		return true;
	}
	if (!taken->isarg || taken->kind != R_ANAL_VAR_KIND_REG) {
		return false;
	}
	const int next = cc_reg_index (fcn->anal, fcn->callconv, taken->regname);
	// Strictly increasing, bounded by the register argument sequence.
	if (next <= slot) {
		return false;
	}
	r_strf_var (newname, 32, "arg%d", next + 1);
	return free_forwarded_arg_name (fcn, newname, next) && r_anal_var_rename (fcn->anal, taken, newname);
}

R_API void r_anal_extract_rarg(RAnal *anal, RAnalOp *op, RAnalFunction *fcn, int *reg_set, int *count) {
	int i = 0, argc = 0;
	R_RETURN_IF_FAIL (anal && op && fcn);
	if (!fcn->callconv) {
		R_LOG_DEBUG ("No calling convention for function '%s' to extract register arguments", fcn->name);
		return;
	}
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	int dst_bits;
	const char *opdreg = get_regname (anal, dst, &dst_bits);
	const char *dstregs[3] = { opdreg };
	if ((op->type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_LOAD) {
		size_t di;
		for (di = 1; di < R_ARRAY_SIZE (dstregs) && di < RVecRArchValue_length (&op->dsts); di++) {
			dstregs[di] = get_regname (anal, RVecRArchValue_at (&op->dsts, di), NULL);
		}
	}
	const bool writeonly = r_arch_info (anal->arch, R_ARCH_INFO_WODST) == 1;
	const char *constant_reg = op_writes_constant (anal, op, dst, dst_bits, writeonly)? dst->reg: NULL;
	const bool op_dst_writeonly = writeonly || constant_reg;
	const char *srcregs[3] = {0};
	if (!constant_reg) {
		size_t si;
		for (si = 0; si < R_ARRAY_SIZE (srcregs) && si < RVecRArchValue_length (&op->srcs); si++) {
			srcregs[si] = get_regname (anal, RVecRArchValue_at (&op->srcs, si), NULL);
		}
	}
	const int size = (fcn->bits ? fcn->bits : anal->config->bits) / 8;
	const RAnalArgSeq *seq = argseq_of (anal, fcn->callconv);
	// the prototype lookup is costly and most instructions never need it
	char *fname = NULL;
	bool fname_done = false;
	Sdb *TDB = anal->sdb_types;
	const int max_count = seq->max_arg;
	const bool scan_args = max_count > 0 && *count < max_count;

	if (scan_args && op_forwards_args (fcn, op)) {
		fname = r_type_func_key (TDB, fcn->name);
		int callee_rargs = 0;
		char *callee = NULL;
		ut64 offset = op->jump == UT64_MAX ? op->ptr : op->jump;
		// a plt stub has no args of its own: a sym.plt.X flag names the local
		// function it forwards to, so resolve the args at sym.X instead
		if (anal->flb.f) {
			RFlagItem *sf = r_flag_get_by_spaces (anal->flb.f, false, offset, R_FLAGS_FS_SYMBOLS, NULL);
			if (sf && sf->name && r_str_startswith (sf->name, "sym.plt.")) {
				char *tn = r_str_newf ("sym.%s", sf->name + strlen ("sym.plt."));
				RFlagItem *tf = r_flag_get (anal->flb.f, tn);
				if (tf && tf->addr != offset) {
					offset = tf->addr;
				}
				free (tn);
			}
		}
		RAnalFunction *f = r_anal_get_function_at (anal, offset);
		if (!f) {
			RCore *core = (RCore *)anal->coreb.core;
			RFlagItem *flag = r_flag_get_by_spaces (core->flags, false, offset, R_FLAGS_FS_IMPORTS, NULL);
			if (flag) {
				callee = r_type_func_guess (TDB, flag->name);
				if (callee) {
					const char *cc = r_anal_cc_func (anal, callee);
					if (cc && !strcmp (fcn->callconv, cc)) {
						callee_rargs = func_fixed_args (TDB, callee);
					}
				}
			}
		} else if (!(f->attrs & R_ANAL_FCN_ATTR_VARIADIC) && fcn->callconv && f->callconv && !strcmp (fcn->callconv, f->callconv)) {
			callee = r_type_func_guess (TDB, f->name);
			if (callee) {
				callee_rargs = func_fixed_args (TDB, callee);
			}
			callee_rargs = callee_rargs? callee_rargs: positional_reg_args (f);
		}
		int i;
		// a callee may hold more register vars than reg_set has argument slots
		const int total = R_MIN (callee_rargs, max_count);
		for (i = 0; i < total; i++) {
			const char *vname = NULL;
			char *type = NULL;
			char *name = NULL;
			const char *regname = r_anal_cc_argloc (anal, fcn->callconv, i, 0, total);
			int delta = cc_loc_delta (anal, regname);
			RAnalVar *old_var = r_anal_function_get_var (fcn, R_ANAL_VAR_KIND_REG, delta);
			if (old_var && !r_anal_var_is_default_argname (old_var->name)) {
				continue;
			}
			if ((reg_set[i] & 3) && (!old_var || !r_anal_var_is_default_argname (old_var->name)
					|| !RVecAnalVarAccess_empty (&old_var->accesses))) {
				continue;
			}
			if (fname) {
				type = r_type_func_args_type (TDB, fname, i);
				vname = r_type_func_args_name (TDB, fname, i);
			}
			if (!vname && callee) {
				type = r_type_func_args_type (TDB, callee, i);
				vname = r_type_func_args_name (TDB, callee, i);
			}
			if (vname) {
				reg_set[i] = 1;
			} else {
				// argnum can be discovery order, so match the register
				RAnalVar *found_arg = f? r_anal_function_get_var (f, R_ANAL_VAR_KIND_REG, delta): NULL;
				if (found_arg && found_arg->isarg) {
					type = strdup (found_arg->type);
					vname = name = strdup (found_arg->name);
				}
			}
			if (!vname) {
				name = r_str_newf ("arg%u", (int)i + 1);
				vname = name;
			}
			RRegItem *reg = regname? r_reg_get (anal->reg, regname, -1): NULL;
			const int regsize = reg && reg->size > 0? BITS2BYTES (reg->size): size;
			r_unref (reg);
			RAnalVar *var = r_anal_function_set_var (fcn, delta, R_ANAL_VAR_KIND_REG, type, regsize, true, vname);
			if (!var && !old_var && r_anal_var_is_default_argname (vname) && free_forwarded_arg_name (fcn, vname, i)) {
				var = r_anal_function_set_var (fcn, delta, R_ANAL_VAR_KIND_REG, type, regsize, true, vname);
			}
			if (var && var->argnum < 0) {
				var->argnum = *count;
				(*count)++;
			} else if (!old_var) {
				(*count)++;
			}
			free (name);
			free (type);
		}
		free (callee);
		free (fname);
		return;
	}

	// only an fp/vector instruction can carry an fp argument, so the second
	// sequence is not worth walking for the integer bulk of a function
	const bool scan_fpargs = op->family == R_ANAL_OP_FAMILY_FPU
		|| op->family == R_ANAL_OP_FAMILY_VEC
		|| op->family == R_ANAL_OP_FAMILY_SIMD
		|| op->family == R_ANAL_OP_FAMILY_UNKNOWN;
	// The fixed register-state array lets both sequences use one bounded walk.
	for (i = 0; i < R_ANAL_ARGSEQ_SLOTS; i++) {
		const bool fp = i >= R_ANAL_CC_MAXARG;
		const int n = fp? i - R_ANAL_CC_MAXARG: i;
		const int slot = fp? R_ANAL_CC_FPSLOT_BASE + n: n;
		const char *deftype = fp? "double": NULL;
		if ((reg_set[slot] & 3) == 2 || (fp && !scan_fpargs) || (!fp && (!scan_args || n >= max_count))) {
			continue;
		}
		const char *regname = seq->loc[i];
		if (!regname) {
			continue;
		}
		const bool in_src = is_reg_in_operands (regname, anal, srcregs);
		const bool in_dst = is_reg_in_operands (regname, anal, dstregs);
		int delta = 0;
		RAnalVar *var = NULL;
		RRegItem *reg = anal->config->bits <= 16? r_reg_get (anal->reg, regname, -1): NULL;
		const bool partial = reg && reg->size > 0 && reg->size <= 16 && reg->offset >= 0;
		// A partial register is decided on which bits the operands touch, which
		// is not what r_anal_cc_location_uses answers, so the skip below is for
		// whole registers only.
		if (!partial && !in_src && !in_dst) {
			// neither an argument read nor a clobber: nothing below applies
			r_unref (reg);
			continue;
		}
		const int regsize = reg && reg->size > 0? BITS2BYTES (reg->size): size;
		bool is_arg = partial? is_used_small_reg_arg (anal, op, reg, &reg_set[slot], op_dst_writeonly, constant_reg)
			: is_used_like_arg (op, op_dst_writeonly, in_src, in_dst);
		if (is_arg) {
			delta = reg? reg->index: cc_loc_delta (anal, regname);
		}
		r_unref (reg);
		// only a location with several spellings of the slot can show a width
		const char *argreg = is_arg && fp && *regname == '{'? reguse_regname_for_loc (anal, op, regname, opdreg): NULL;
		RRegItem *ari = argreg? r_reg_get (anal->reg, argreg, -1): NULL;
		if (is_arg) {
			var = ari? fparg_var (anal, fcn, ari): r_anal_function_get_var (fcn, R_ANAL_VAR_KIND_REG, delta);
		}
		int fpbits = ari? ari->size: 64;
		if (ari && !var) {
			if (ari->size > 64 && (op->type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_MOV) {
				const bool fresh = (reg_set[slot] & 3) != 1 && dst && !dst->memref;
				const int bits = fresh? copied_read_bits (anal, fcn, op, ari, opdreg, op_dst_writeonly): 0;
				fpbits = bits > 0? bits: 64;
			}
			RRegItem *alias = r_reg_get_at (anal->reg, ari->type, fpbits, BITS2BYTES (ari->offset));
			delta = alias? alias->index: ari->index;
		}
		r_unref (ari);
		if (is_arg && (reg_set[slot] & 3) != 1) {
			const char *vname = NULL;
			char *type = NULL;
			char *name = NULL;
			// only the integer sequence indexes a prototype: the position of
			// a float depends on an interleaving the code cannot see
			if (!fp && !fname_done) {
				fname_done = true;
				fname = r_type_func_key (TDB, fcn->name);
				argc = fname? func_fixed_args (TDB, fname): 0;
			}
			if (!fp && (n < argc) && fname) {
				type = r_type_func_args_type (TDB, fname, n);
				vname = r_type_func_args_name (TDB, fname, n);
			}
			if (!vname) {
				name = r_str_newf ("arg%d", fp? max_count + n + 1: n + 1);
				vname = name;
			}
			if (!var) {
				var = r_anal_function_set_var (fcn, delta, R_ANAL_VAR_KIND_REG,
					type? type: argreg? fparg_type (fpbits): deftype, argreg? BITS2BYTES (fpbits): regsize, true, vname);
			}
			// a var numbered below *count was already counted, e.g. by a forwarding call
			if (var && var->argnum < 0) {
				var->argnum = *count;
			}
			if (!var || var->argnum >= *count) {
				(*count)++;
			}
			free (name);
			free (type);
		} else if (!is_arg) {
			if (!partial && (in_src || in_dst)) {
				reg_set[slot] = 2;
			}
			continue;
		}
		reg_set[slot] = (reg_set[slot] & ~3) | 1;
		if (var) {
			r_anal_var_set_access (anal, var, var->regname, op->addr, R_PERM_R, 0);
			r_meta_set_string (anal, R_META_TYPE_VARTYPE, op->addr, var->name);
			is_arg = r_anal_var_is_default_argname (var->name);
		}
		if (is_arg) {
			const char *hintreg = argreg? argreg: reguse_regname_for_loc (anal, op, regname, opdreg);
			r_strf_var (usage, 32, "arg%d", fp? R_ANAL_CC_MAXARG + n: n);
			reguse_append_hint (anal, op->addr, hintreg, usage);
		}
	}

	i = max_count;
	const bool is_dyncc = r_str_startswith (fcn->callconv, "dyncc:");
	const char *selfreg = r_anal_cc_roleloc (anal, fcn->callconv, is_dyncc? "T": "self");
	const char *errorreg = r_anal_cc_roleloc (anal, fcn->callconv, is_dyncc? "E": "error");
	const bool in_src = selfreg && is_reg_in_operands (selfreg, anal, srcregs);
	const bool in_dst = selfreg && is_reg_in_operands (selfreg, anal, dstregs);
	const bool err_in_src = errorreg && is_reg_in_operands (errorreg, anal, srcregs);
	const bool gated = !strcmp (fcn->callconv, "swift")
		&& (in_src || in_dst || err_in_src || STR_EQUAL (opdreg, selfreg) || STR_EQUAL (opdreg, errorreg));
	const int roles = gated? function_swift_roles (anal, fcn): R_BIN_SWIFT_ROLE_ANY;
	if (selfreg && (roles & R_BIN_SWIFT_ROLE_SELF)) {
		// an ignored spill leaves the state alone: the value is still incoming
		const bool spill = (roles & R_BIN_SWIFT_ROLE_SELF_UNKNOWN) && !in_dst && is_stack_traffic (anal, op);
		bool is_arg = !spill && is_used_like_arg (op, op_dst_writeonly, in_src, in_dst);
		if (is_arg && reg_set[i] != 2) {
			int delta = cc_loc_delta (anal, selfreg);
			RAnalVar *newvar = r_anal_function_set_var (fcn, delta, R_ANAL_VAR_KIND_REG, 0, size, true, "self");
			if (newvar) {
				r_anal_var_set_access (anal, newvar, newvar->regname, op->addr, R_PERM_R, 0);
			}
			if (!is_dyncc) {
				const char *hintreg = reguse_regname_for_loc (anal, op, selfreg, opdreg);
				reguse_append_hint (anal, op->addr, hintreg, "self");
			}
			r_meta_set_string (anal, R_META_TYPE_VARTYPE, op->addr, "self");
			*count += is_dyncc;
		} else if (!spill && (in_src || in_dst)) {
			reg_set[i] = 2;
		}
	}
	if (selfreg) {
		i++;
	}

	// reading the incoming value, spilling it or restoring it from the frame
	// is the callee-save contract; only a fresh value in the register throws
	const bool err_unknown = roles & R_BIN_SWIFT_ROLE_ERROR_UNKNOWN;
	const bool err_kept = err_unknown && reg_set[i] == 0
		&& (err_in_src? !is_stack_traffic (anal, op): STR_EQUAL (opdreg, errorreg) && is_stack_traffic (anal, op));
	if (err_kept) {
		reg_set[i] = 2;
	} else if (errorreg && (roles & R_BIN_SWIFT_ROLE_ERROR) && reg_set[i] == 0 && STR_EQUAL (opdreg, errorreg)) {
		int delta = cc_loc_delta (anal, errorreg);
		RAnalVar *newvar = r_anal_function_set_var (fcn, delta, R_ANAL_VAR_KIND_REG, 0, size, true, "error");
		if (newvar) {
			r_anal_var_set_access (anal, newvar, newvar->regname, op->addr, R_PERM_R, 0);
		}
		r_meta_set_string (anal, R_META_TYPE_VARTYPE, op->addr, "error");
		*count += is_dyncc;
		reg_set[i] = 2;
		if (!is_dyncc) {
			const char *hintreg = reguse_regname_for_loc (anal, op, errorreg, opdreg);
			reguse_append_hint (anal, op->addr, hintreg, "error");
		}
	}
	if (is_dyncc) {
		extract_dyncc_reguse (anal, fcn, op, reg_set, dstregs, op_dst_writeonly, srcregs);
	}
	free (fname);
}

R_API void r_anal_extract_vars(RAnal *anal, RAnalFunction *fcn, RAnalOp *op) {
	R_RETURN_IF_FAIL (anal && fcn && op);

	// A function that never sets up a frame uses the base pointer as an
	// ordinary register, and an access through it is a field of whatever
	// it holds, not a stack variable. `r_core_anal_fcn` deletes the
	// variables this would create once the frame check has run, but every
	// later extraction (`afva`, type propagation) recreated them.
	const char *bpreg = fcn->bp_frame? r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP): NULL;
	if (bpreg) {
		extract_arg (anal, fcn, op, bpreg, "+", R_ANAL_VAR_KIND_BPV);
		extract_arg (anal, fcn, op, bpreg, "-", R_ANAL_VAR_KIND_BPV);
	}
	const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
	if (spreg) {
		extract_arg (anal, fcn, op, spreg, "+", R_ANAL_VAR_KIND_SPV);
	}
}

static int var_comparator(const RAnalVar *a, const RAnalVar *b) {
	if (a && b) {
		if (a->isarg && !b->isarg) {
			return -1;
		}
		if (!a->isarg && b->isarg) {
			return 1;
		}
		if (a->kind == R_ANAL_VAR_KIND_REG && a->kind == b->kind) {
			if (a->argnum > b->argnum) {
				return 1;
			}
			if (a->argnum < b->argnum) {
				return -1;
			}
			return 0;
		}
		if (a->kind == b->kind && a->fcn) { // && a->fcn->bits == 32) {
			if (a->kind == R_ANAL_VAR_KIND_BPV) {
				if (a->isarg && b->isarg) {
					if (a->delta > b->delta) {
						return 1;
					}
					if (a->delta < b->delta) {
						return -1;
					}
				}
				if (a->delta > b->delta) {
					return -1;
				}
				if (a->delta < b->delta) {
					return 1;
				}
			}
		}
		if (a->delta > b->delta) {
			return 1;
		}
		if (a->delta < b->delta) {
			return -1;
		}
		return 0;
	} else if (a) {
		return 1;
	} else if (b) {
		return -1;
	}
	return 0;
	// avoid NULL dereference
	// return (a && b)? (a->delta > b->delta) - (a->delta < b->delta) : 0;
}

static int var_ptr_comparator(RAnalVar * const *a, RAnalVar * const *b) {
	return var_comparator (a? *a: NULL, b? *b: NULL);
}

R_IPI bool r_anal_var_is_default_argname(const char *name) {
	if (!name || !r_str_startswith (name, "arg") || !name[3]) {
		return false;
	}
	const char *ptr = name + 3;
	for (; *ptr; ptr++) {
		if (!isdigit ((ut8)*ptr)) {
			return false;
		}
	}
	return true;
}

static void assign_reg_argnums(RAnal *anal, RAnalFunction *fcn, RVecAnalVarPtr *rvars) {
	RAnalVar **it;
	R_VEC_FOREACH (rvars, it) {
		RAnalVar *var = *it;
		if (!var->isarg) {
			var->argnum = -1;
			continue;
		}
		const char *regname = var->regname;
		if (!regname) {
			RRegItem *ri = r_reg_index_get (anal->reg, var->delta);
			regname = ri? ri->name: NULL;
		}
		var->argnum = cc_reg_index (anal, fcn->callconv, regname);
	}
	RVecAnalVarPtr_sort (rvars, var_ptr_comparator);
	int dense = 0;
	R_VEC_FOREACH (rvars, it) {
		RAnalVar *var = *it;
		if (var->argnum < 0) {
			continue;
		}
		var->argnum = dense++;
	}
}

// Name the register arguments after their convention order; runs once when recovery is done
R_API void r_anal_function_rename_default_args(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn && fcn->anal);
	RAnal *anal = fcn->anal;
	RVecAnalVarPtr *rvars = r_anal_var_vec (anal, fcn, R_ANAL_VAR_KIND_REG);
	assign_reg_argnums (anal, fcn, rvars);
	RAnalVar **it;
	R_VEC_FOREACH (rvars, it) {
		RAnalVar *var = *it;
		if (var->argnum >= 0 && r_anal_var_is_default_argname (var->name)) {
			char *newname = r_str_newf ("arg%d", var->argnum + 1);
			r_anal_var_rename (anal, var, newname);
			free (newname);
		}
	}
	RVecAnalVarPtr_free (rvars);
}

static void anal_var_ptr_append_kind(RVecAnalVarPtr *dst, RAnalFunction *fcn, int kind) {
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (var->kind == kind) {
			RVecAnalVarPtr_push_back (dst, &var);
		}
	}
}

R_API RVecAnalVarPtr *r_anal_function_vars(RAnal *anal, RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, NULL);
	RVecAnalVarPtr *vec = RVecAnalVarPtr_new ();
	RVecAnalVarPtr_reserve (vec, RVecAnalVarPtr_length (&fcn->vars));
	anal_var_ptr_append_kind (vec, fcn, R_ANAL_VAR_KIND_REG);
	assign_reg_argnums (anal, fcn, vec);
	anal_var_ptr_append_kind (vec, fcn, R_ANAL_VAR_KIND_BPV);
	anal_var_ptr_append_kind (vec, fcn, R_ANAL_VAR_KIND_SPV);
	return vec;
}

R_API RVecAnalVarPtr *r_anal_var_vec(RAnal *a, RAnalFunction *fcn, int kind) {
	R_RETURN_VAL_IF_FAIL (a && fcn, NULL);
	if (kind < 1) {
		kind = R_ANAL_VAR_KIND_BPV; // by default show vars
	}
	RVecAnalVarPtr *vec = RVecAnalVarPtr_new ();
	RVecAnalVarPtr_reserve (vec, RVecAnalVarPtr_length (&fcn->vars));
	anal_var_ptr_append_kind (vec, fcn, kind);
	return vec;
}

static void var_field_free(RAnalVarField *field) {
	if (field) {
		free (field->name);
		free (field);
	}
}

R_API RList *r_anal_function_get_var_fields(RAnalFunction *fcn, int kind) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	RList *list = r_list_newf ((RListFree)var_field_free);
	if (kind < 1) {
		kind = R_ANAL_VAR_KIND_BPV; // by default show vars
	}
	R_CRITICAL_ENTER (fcn->anal);
	RAnalVar **it;
	R_VEC_FOREACH (&fcn->vars, it) {
		RAnalVar *var = *it;
		if (!var) {
			break;
		}
		if (var->kind != kind) {
			continue;
		}
		if (var_add_structure_fields_to_list (fcn->anal, var, list)) {
			// this var is a struct and var_add_structure_fields_to_list added all the fields
			continue;
		}
		RAnalVarField *field = R_NEW0 (RAnalVarField);
		field->name = strdup (var->name);
		if (!field->name) {
			var_field_free (field);
			break;
		}
		field->delta = var->delta;
		r_list_push (list, field);
	}
	R_CRITICAL_LEAVE (fcn->anal);
	return list;
}

R_API char *r_anal_var_list_show(RAnal *anal, RAnalFunction *fcn, int kind, int mode, PJ *pj) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, NULL);
	if (!pj && mode == 'j') {
		return NULL;
	}
	RStrBuf sb;
	r_strbuf_init (&sb);
	if (mode == 'j') {
		pj_a (pj);
	}
	RVecAnalVarPtr *vec = r_anal_var_vec (anal, fcn, kind);
	if (!vec) {
		if (mode == 'j') {
			pj_end (pj);
		}
		return NULL;
	}
	//s- at the end of the loop
	if (mode == '*' && !RVecAnalVarPtr_empty (vec)) {
		r_strbuf_appendf (&sb, "s 0x%" PFMT64x "\n", fcn->addr);
	}
	if (kind == R_ANAL_VAR_KIND_REG) {
		assign_reg_argnums (anal, fcn, vec);
	}
	RVecAnalVarPtr_sort (vec, var_ptr_comparator);
	RAnalVar **it;
	R_VEC_FOREACH (vec, it) {
		RAnalVar *var = *it;
		if (var->kind != kind) {
			continue;
		}
		switch (mode) {
		case '*':
			// we can't express all type info here :(
			if (kind == R_ANAL_VAR_KIND_REG) { // registers
				RRegItem *i = r_reg_index_get (anal->reg, var->delta);
				if (!i) {
					R_LOG_ERROR ("Register not found");
					break;
				}
				r_strbuf_appendf (&sb, "'afv%c %s %s %s\n",
					kind, i->name, var->name, var->type);
			} else {
				r_strbuf_appendf (&sb, "'afv%c %"PFMT64d" %s %s\n", kind,
					r_anal_var_frame_delta (anal, fcn, kind, var->delta),
					var->name, var->type);
			}
			break;
		case 'j':
			switch (var->kind) {
			case R_ANAL_VAR_KIND_BPV: {
				st64 delta = r_anal_var_frame_delta (anal, fcn, var->kind, var->delta);
				pj_o (pj);
				pj_ks (pj, "name", var->name);
				if (var->isarg) {
					pj_ks (pj, "kind", "arg");
				} else {
					pj_ks (pj, "kind", "var");
				}
				pj_ks (pj, "type", var->type);
				pj_k (pj, "ref");
				pj_o (pj);
				{
					const char *bpreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
					pj_ks (pj, "base", bpreg? bpreg: "BP");
				}
				pj_kN (pj, "offset", delta);
				pj_end (pj);
				pj_end (pj);
			}
				break;
			case R_ANAL_VAR_KIND_REG: {
				RRegItem *i = r_reg_index_get (anal->reg, var->delta);
				if (!i) {
					R_LOG_ERROR ("Register not found");
					break;
				}
				pj_o (pj);
				pj_ks (pj, "name", var->name);
				pj_ks (pj, "kind", "reg");
				pj_ks (pj, "type", var->type);
				pj_ks (pj, "ref", i->name);
				pj_end (pj);
			}
				break;
			case R_ANAL_VAR_KIND_SPV: {
				st64 delta = r_anal_var_frame_delta (anal, fcn, var->kind, var->delta);
				pj_o (pj);
				pj_ks (pj, "name", var->name);
				if (var->isarg) {
					pj_ks (pj, "kind", "arg");
				} else {
					pj_ks (pj, "kind", "var");
				}
				pj_ks (pj, "type", var->type);
				pj_k (pj, "ref");
				pj_o (pj);
				{
					const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
					pj_ks (pj, "base", spreg? spreg: "SP");
				}
				pj_kN (pj, "offset", delta);
				pj_end (pj);
				pj_end (pj);
			}
				break;
			}
			break;
		default:
			switch (kind) {
			case R_ANAL_VAR_KIND_BPV:
			{
				int delta = var->delta + fcn->bp_off;
				const char *bpreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
				if (var->isarg) {
					r_strbuf_appendf (&sb, "arg %s %s @ %s+0x%x\n",
						var->type, var->name, bpreg? bpreg: "BP", delta);
				} else {
					char sign = (-var->delta <= fcn->bp_off) ? '+' : '-';
					r_strbuf_appendf (&sb, "var %s %s @ %s%c0x%x\n",
						var->type, var->name, bpreg? bpreg: "BP",
						sign, R_ABS (delta));
				}
			}
				break;
			case R_ANAL_VAR_KIND_REG: {
				RRegItem *i = r_reg_index_get (anal->reg, var->delta);
				if (!i) {
					R_LOG_ERROR ("Register not found");
					break;
				}
				r_strbuf_appendf (&sb, "%s %s %s @ %s\n",
					var->isarg ? "arg" : "var", var->type, var->name, i->name);
				}
				break;
			case R_ANAL_VAR_KIND_SPV:
			{
				int delta = (int)r_anal_var_frame_delta (anal, fcn, var->kind, var->delta);
				const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
				if (!var->isarg) {
					char sign = (-var->delta <= fcn->maxstack) ? '+' : '-';
					r_strbuf_appendf (&sb, "var %s %s @ %s%c0x%x\n",
						var->type, var->name, spreg? spreg: "SP", sign, R_ABS (delta));
				} else {
					r_strbuf_appendf (&sb, "arg %s %s @ %s+0x%x\n",
						var->type, var->name, spreg? spreg: "SP", delta);

				}
			}
				break;
			}
		}
	}
	if (mode == '*' && !RVecAnalVarPtr_empty (vec)) {
		r_strbuf_append (&sb, "s-\n");
	}
	RVecAnalVarPtr_free (vec);
	if (mode == 'j') {
		pj_end (pj);
		return NULL;
	}
	return r_strbuf_drain_nofree (&sb);
}

R_API void r_anal_function_vars_cache_init(RAnal *anal, RAnalFcnVarsCache *cache, RAnalFunction *fcn) {
	cache->bvars = r_anal_var_vec (anal, fcn, R_ANAL_VAR_KIND_BPV);
	cache->rvars = r_anal_var_vec (anal, fcn, R_ANAL_VAR_KIND_REG);
	cache->svars = r_anal_var_vec (anal, fcn, R_ANAL_VAR_KIND_SPV);
	RVecAnalVarPtr_sort (cache->bvars, var_ptr_comparator);
	assign_reg_argnums (anal, fcn, cache->rvars);
	RVecAnalVarPtr_sort (cache->svars, var_ptr_comparator);
}

R_API void r_anal_function_vars_cache_fini(RAnalFcnVarsCache *cache) {
	if (!cache) {
		return;
	}
	RVecAnalVarPtr_free (cache->bvars);
	RVecAnalVarPtr_free (cache->rvars);
	RVecAnalVarPtr_free (cache->svars);
}

R_API char *r_anal_function_format_sig(RAnal * R_NONNULL anal, RAnalFunction * R_NONNULL fcn, char * R_NULLABLE fcn_name,
		RAnalFcnVarsCache * R_NULLABLE reuse_cache, const char * R_NULLABLE fcn_name_pre, const char * R_NULLABLE fcn_name_post) {
	RAnalFcnVarsCache *cache = NULL;

	const char *comma = "";
	if (!fcn_name) {
		fcn_name = fcn->name;
		if (!fcn_name) {
			return NULL;
		}
	}

	RStrBuf *buf = r_strbuf_new (NULL);
	Sdb *TDB = anal->sdb_types;
	char *type_fcn_name = r_type_func_key (TDB, fcn_name);
	if (type_fcn_name) {
		const char *fcn_type = r_type_func_ret (anal->sdb_types, type_fcn_name);
		if (R_STR_ISNOTEMPTY (fcn_type)) {
			const char *sp = " ";
			if (*fcn_type && (fcn_type[strlen (fcn_type) - 1] == '*')) {
				sp = "";
			}
			r_strbuf_appendf (buf, "%s%s", fcn_type, sp);
		}
	}

	if (fcn_name_pre) {
		r_strbuf_append (buf, fcn_name_pre);
	}
	r_strbuf_append (buf, fcn_name);
	if (fcn_name_post) {
		r_strbuf_append (buf, fcn_name_post);
	}
	r_strbuf_append (buf, " (");

	int argc;
	if (type_fcn_name && r_type_func_args_count (TDB, type_fcn_name, &argc)) {
		int i;
		// This avoids false positives present in argument recovery
		// and straight away print arguments fetched from types db
#if 1
		for (i = 0; i < argc; i++) {
			char *type = r_type_func_args_type (TDB, type_fcn_name, i);
			const char *name = r_type_func_args_name (TDB, type_fcn_name, i);
			if (r_type_arg_is_vararg (type, name)) {
				R_LOG_DEBUG ("Detected, but unhandled vararg type"); // TODO implement vararg support
				// this is vararg type!
				free (type);
				type = strdup ("vararg");
			}
			if (R_STR_ISEMPTY (type)) {
				R_LOG_WARN ("Missing type for arg %d of function '%s'", i, type_fcn_name);
				free (type);
				goto beach;
			}
			size_t len = strlen (type);
			const char *tc = len > 0 && type[len - 1] == '*'? "": " ";
			r_strbuf_appendf (buf, "%s%s%s%s", comma, type, tc, name);
			comma = ", ";
			free (type);
		}
#endif
		goto beach;
	}
	R_FREE (type_fcn_name);

	cache = reuse_cache;
	if (!cache) {
		cache = R_NEW0 (RAnalFcnVarsCache);
		r_anal_function_vars_cache_init (anal, cache, fcn);
	}

	RVecAnalVarPtr *groups[] = { cache->rvars, cache->bvars, cache->svars };
	int kind;
	for (kind = 0; kind < R_ARRAY_SIZE (groups); kind++) {
		RAnalVar **it;
		R_VEC_FOREACH (groups[kind], it) {
			RAnalVar *var = *it;
			if (kind? !var->isarg: r_anal_var_is_abi_role (var)) {
				continue;
			}
			size_t len = strlen (var->type);
			if (len > 0) {
				r_strbuf_appendf (buf, "%s%s%s%s", comma, var->type,
					var->type[len - 1] == '*'? "": " ", var->name);
				comma = ", ";
			}
		}
	}
beach:
	r_strbuf_append (buf, ");");
	R_FREE (type_fcn_name);
		if (!reuse_cache) {
			// !reuse_cache => we created our own cache
			r_anal_function_vars_cache_fini (cache);
			free (cache);
		}
		return r_strbuf_drain (buf);
	}
