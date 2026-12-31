/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_ANAL_C2_LAYOUT_H
#define R_ANAL_C2_LAYOUT_H

#include <r_anal.h>

typedef struct {
	RAnal *anal;
	HtPP *layouts;
	int ptr_size;
	bool windows;
} KVCLayoutContext;

static inline KVCLayoutContext kvc_layout_context(RAnal *anal, int ptr_size) {
	const char *os = anal && anal->config? anal->config->os: NULL;
	return (KVCLayoutContext){
		.anal = anal,
		.ptr_size = ptr_size > 0? ptr_size: 8,
		.windows = os && !strcmp (os, "windows")
	};
}

// bytes taken by a scalar type, 0 if the name is not known
static inline int kvc_scalar_size(const char *name, int ptr_size, bool windows) {
	if (strchr (name, '*')) {
		return ptr_size;
	}
	if (R_STR_STARTSWITH_ANY (name, "struct ", "union ")) {
		return 0;
	}
	const char *space;
	while ((space = strchr (name, ' ')) && R_STR_STARTSWITH_ANY (name, "const ", "volatile ", "unsigned ", "signed ")) {
		name = space + 1;
	}
	if (R_STR_CMP_ANY (name, "char", "bool", "_Bool") || r_str_endswith (name, "8") || r_str_endswith (name, "int8_t")) {
		return 1;
	}
	if (R_STR_CMP_ANY (name, "short", "short int") || r_str_endswith (name, "16") || r_str_endswith (name, "int16_t")) {
		return 2;
	}
	if (R_STR_CMP_ANY (name, "long long", "long long int", "double") || r_str_endswith (name, "64") || r_str_endswith (name, "int64_t")) {
		return 8;
	}
	if (R_STR_CMP_ANY (name, "size_t", "ssize_t", "intptr_t", "uintptr_t")) {
		return ptr_size;
	}
	if (R_STR_CMP_ANY (name, "long", "long int")) {
		return windows? 4: R_MAX (4, ptr_size);
	}
	if (!strcmp (name, "wchar_t")) {
		return windows? 2: 4;
	}
	if (R_STR_CMP_ANY (name, "unsigned", "signed", "float") || r_str_startswith (name, "int") || r_str_endswith (name, "int32_t")) {
		return 4;
	}
	return 0;
}

typedef struct {
	ut64 size;
	int align;
} KVCLayout;

static void kvc_layout_free(HtPPKv *kv) {
	free (kv->key);
	free (kv->value);
}

static void kvc_save_layout(KVCLayoutContext *ctx, const char *name, KVCLayout layout) {
	if (!ctx->layouts) {
		ctx->layouts = ht_pp_new (NULL, kvc_layout_free, NULL);
		if (!ctx->layouts) {
			return;
		}
	}
	KVCLayout *copy = R_NEW (KVCLayout);
	*copy = layout;
	if (!ht_pp_update (ctx->layouts, name, copy)) {
		free (copy);
	}
}

static inline ut64 kvc_align_size(ut64 size, int align) {
	return size % align? size + align - size % align: size;
}

static KVCLayout kvc_member_layout(KVCLayoutContext *ctx, const char *name, int depth) {
	const KVCLayout fallback = { 4, 4 };
	if (depth >= 32) {
		return fallback;
	}
	while (R_STR_STARTSWITH_ANY (name, "const ", "volatile ")) {
		name = strchr (name, ' ') + 1;
	}
	const char *tag = R_STR_STARTSWITH_ANY (name, "struct ", "union ")? strchr (name, ' ') + 1: name;
	KVCLayout *known = ctx->layouts? ht_pp_find (ctx->layouts, tag, NULL): NULL;
	if (known) {
		return *known;
	}
	int size = kvc_scalar_size (name, ctx->ptr_size, ctx->windows);
	if (size) {
		return (KVCLayout){ size, size };
	}
	if (!ctx->anal || !ctx->anal->sdb_types) {
		return fallback;
	}
	Sdb *db = ctx->anal->sdb_types;
	const char *kind = sdb_const_get (db, tag, NULL);
	if (!kind) {
		return fallback;
	}
	if (!strcmp (kind, "func")) {
		return (KVCLayout){ ctx->ptr_size, ctx->ptr_size };
	}
	if (tag == name) {
		char *target = r_type_resolve_typedef (db, tag);
		if (target) {
			KVCLayout layout = r_str_startswith (target, "func.")
				? (KVCLayout){ ctx->ptr_size, ctx->ptr_size }
				: kvc_member_layout (ctx, target, depth + 1);
			free (target);
			return layout;
		}
	}
	if (!R_STR_CMP_ANY (kind, "struct", "union")) {
		ut64 bits = r_type_get_bitsize (db, tag);
		if (bits && !(bits % 8) && bits / 8 <= ST32_MAX) {
			size = bits / 8;
			return (KVCLayout){ size, R_MIN (size, 8) };
		}
		return fallback;
	}
	RAnalBaseType *bt = r_anal_get_base_type (ctx->anal, tag);
	if (!bt) {
		return fallback;
	}
	// Bound recursive references while measuring previously imported aggregates.
	kvc_save_layout (ctx, tag, fallback);
	KVCLayout layout = { 0, 1 };
	int pack = sdb_num_getf (db, NULL, "%s.%s.@.pack", kind, tag);
	if (sdb_const_getf (db, NULL, "%s.%s.@.packed", kind, tag)) {
		pack = 1;
	}
	RAnalTypeMember *m;
	R_VEC_FOREACH (r_anal_base_type_members (bt), m) {
		KVCLayout field = kvc_member_layout (ctx, m->type, depth + 1);
		int av = sdb_num_getf (db, NULL, "%s.%s.%s.@.aligned", kind, tag, m->name);
		av = av > 0? av: field.align;
		layout.align = R_MAX (layout.align, pack > 0? R_MIN (av, pack): av);
		ut64 end;
		if (r_mul_overflow (field.size, (ut64)R_MAX (1, m->count), &end)
				|| r_add_overflow (end, (ut64)m->offset, &end) || end > ST32_MAX) {
			layout.size = ST32_MAX + 1ULL;
			break;
		}
		layout.size = R_MAX (layout.size, end);
	}
	if (bt->size || sdb_const_getf (db, NULL, "type.%s.size", tag)) {
		layout.size = bt->size / 8;
	}
	r_anal_base_type_free (bt);
	layout.size = kvc_align_size (layout.size, layout.align);
	kvc_save_layout (ctx, tag, layout);
	return layout;
}

#endif
