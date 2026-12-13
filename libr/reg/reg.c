/* radare - LGPL - Copyright 2009-2026 - pancake */

#include <r_reg.h>
#include <r_util.h>
#include <r_lib.h>

R_LIB_VERSION (r_reg);

static const char * const types[R_REG_TYPE_LAST + 1] = {
	"gpr", "drx", "fpu", "vec64", "vec128", "vec256", "vec512", "flg", "seg", "pri", NULL
	// FUTURE?  vec* -> vec
};

R_API bool r_reg_hasbits_check(RReg *reg, int size) {
	return reg->hasbits & size;
}

R_API void r_reg_hasbits_clear(RReg *reg) {
	reg->hasbits = 0;
}

/// XXX use R_SYS_PACK_BITS instead
R_API bool r_reg_hasbits_use(RReg *reg, int size) {
	bool done = false;
#define HB(x) if (size&(x)) { reg->hasbits |= (x); done = true; }
	HB(1);
	HB(2);
	HB(4);
	HB(8);
	HB(16);
	HB(32);
	HB(64);
	HB(128);
	HB(256);
	HB(512);
	HB(1024);
	HB(2048);
#undef HB
	return done;
}

// Take the 32bits name of a register, and return the 64 bit name of it.
// If there is no equivalent 64 bit register return NULL.
// SLOW
R_API const char *r_reg_32_to_64(RReg *reg, const char *rreg32) {
	int j = -1;
	RListIter *iter;
	RRegItem *item;
	const int i = R_REG_TYPE_GPR;
	r_list_foreach (reg->regset[i].regs, iter, item) {
		if (item->size == 32 && !r_str_casecmp (rreg32, item->name)) {
			j = item->offset;
			break;
		}
	}
	if (j != -1) {
		r_list_foreach (reg->regset[i].regs, iter, item) {
			if (item->offset == j && item->size == 64) {
				return item->name;
			}
		}
	}
	return NULL;
}

// Take the 64 bits name of a register, and return the 32 bit name of it.
// If there is no equivalent 32 bit register return NULL.
// SLOW
R_API const char *r_reg_64_to_32(RReg *reg, const char *rreg64) {
	int j = -1;
	RListIter *iter;
	RRegItem *item;
	const int i = R_REG_TYPE_GPR;
	r_list_foreach (reg->regset[i].regs, iter, item) {
		if (item->size == 64 && !r_str_casecmp (rreg64, item->name)) {
			j = item->offset;
			break;
		}
	}
	if (j != -1) {
		r_list_foreach (reg->regset[i].regs, iter, item) {
			if (item->offset == j && item->size == 32) {
				return item->name;
			}
		}
	}
	return NULL;
}

R_API const char *r_reg_type_tostring(int idx) {
	return (idx >= 0 && idx < R_REG_TYPE_LAST) ? types[idx] : NULL;
}

#if 0
R_API const char *r_reg_alias_tostring(RReg *reg, const char *alias_name) {
	const int n = r_reg_get_name_idx (alias_name);
	return (n != -1)? r_reg_alias_tostring (reg, n): NULL;
}
#endif

R_API int r_reg_default_bits(RReg *reg) {
	return reg->bits_default;
}

R_API int r_reg_default_endian(RReg *reg) {
	return reg->endian;
}

R_API int r_reg_type_by_name(const char *str) {
	R_RETURN_VAL_IF_FAIL (str, -1);
	int i;
	if (!strcmp (str, "all")) {
		return R_REG_TYPE_ALL;
	}
	for (i = 0; i < R_REG_TYPE_LAST && types[i]; i++) {
		if (!strcmp (types[i], str)) {
			return i;
		}
	}
	return -1;
}

R_IPI void r_reg_item_unref(RRegItem *item) {
	r_unref (item);
}

R_IPI void r_reg_item_free(RRegItem *item) {
	if (item) {
		free (item->name);
		free (item->flags);
		free (item->comment);
		free (item);
	}
}

R_API int r_reg_alias_fromstring(const char *type) {
	R_RETURN_VAL_IF_FAIL (type, -1);
	char type0 = type[0];
	if (!type0 || !type[1] || !isupper (type0)) {
		return -1;
	}
	if (!type[2])
	switch (type0 | (type[1] << 8)) {
	// flags
	case 'Z' + ('F' << 8): return R_REG_ALIAS_ZF;
	case 'S' + ('F' << 8): return R_REG_ALIAS_SF;
	case 'C' + ('F' << 8): return R_REG_ALIAS_CF;
	case 'O' + ('F' << 8): return R_REG_ALIAS_OF;
	// gpr
	case 'P' + ('C' << 8): return R_REG_ALIAS_PC;
	case 'S' + ('R' << 8): return R_REG_ALIAS_SR;
	case 'L' + ('R' << 8): return R_REG_ALIAS_LR;
	case 'S' + ('P' << 8): return R_REG_ALIAS_SP;
	case 'G' + ('P' << 8): return R_REG_ALIAS_GP;
	case 'R' + ('A' << 8): return R_REG_ALIAS_RA;
	case 'B' + ('P' << 8): return R_REG_ALIAS_BP;
	case 'S' + ('N' << 8): return R_REG_ALIAS_SN;
	// args
	case 'A' + ('0' << 8): return R_REG_ALIAS_A0;
	case 'A' + ('1' << 8): return R_REG_ALIAS_A1;
	case 'A' + ('2' << 8): return R_REG_ALIAS_A2;
	case 'A' + ('3' << 8): return R_REG_ALIAS_A3;
	case 'A' + ('4' << 8): return R_REG_ALIAS_A4;
	case 'A' + ('5' << 8): return R_REG_ALIAS_A5;
	case 'A' + ('6' << 8): return R_REG_ALIAS_A6;
	case 'A' + ('7' << 8): return R_REG_ALIAS_A7;
	case 'A' + ('8' << 8): return R_REG_ALIAS_A8;
	case 'A' + ('9' << 8): return R_REG_ALIAS_A9;
	// return values
	case 'R' + ('0' << 8): return R_REG_ALIAS_R0;
	case 'R' + ('1' << 8): return R_REG_ALIAS_R1;
	case 'R' + ('2' << 8): return R_REG_ALIAS_R2;
	case 'R' + ('3' << 8): return R_REG_ALIAS_R3;
	case 'F' + ('0' << 8): return R_REG_ALIAS_F0;
	case 'F' + ('1' << 8): return R_REG_ALIAS_F1;
	case 'F' + ('2' << 8): return R_REG_ALIAS_F2;
	case 'F' + ('3' << 8): return R_REG_ALIAS_F3;
	// thread register
	case 'T' + ('R' << 8): return R_REG_ALIAS_TR;
	}
	return -1;
}

R_API bool r_reg_alias_setname(RReg *reg, RRegAlias alias, const char *name) {
	R_RETURN_VAL_IF_FAIL (reg && name, false);
	if (alias >= 0 && alias < R_REG_ALIAS_LAST) {
		free (reg->alias[alias]);
		reg->alias[alias] = strdup (name);
		return true;
	}
	return false;
}

R_API const char *r_reg_alias_getname(RReg *reg, RRegAlias alias) {
	R_RETURN_VAL_IF_FAIL (reg, NULL);
	if (alias >= 0 && alias < R_REG_ALIAS_LAST) {
		return reg->alias[alias];
	}
	return NULL;
}

static const char * const alias_names[R_REG_ALIAS_LAST + 1] = {
	"PC", "SP", "GP", "RA", "SR", "BP", "LR", "RS",
	"A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9",
	"R0", "R1", "R2", "R3", "F0", "F1", "F2", "F3",
	"ZF", "SF", "CF", "OF",
	"TR", "SN",
	NULL
};

R_API const char *r_reg_alias_tostring(RRegAlias alias) {
	if (alias >= 0 && alias < R_REG_ALIAS_LAST) {
		return alias_names[alias];
	}
	return NULL;
}

R_IPI void r_reg_free_internal(RReg *reg, bool init) {
	R_RETURN_IF_FAIL (reg);
	ut32 i;
	R_FREE (reg->reg_profile_str);
	R_FREE (reg->reg_profile_cmt);
	R_FREE (reg->roregs);

	for (i = 0; i < R_REG_ALIAS_LAST; i++) {
		if (reg->alias[i]) {
			R_FREE (reg->alias[i]);
		}
	}
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		ht_pp_free (reg->regset[i].ht_regs);
		reg->regset[i].ht_regs = NULL;
		RVecRegVBank_fini (&reg->regset[i].vbanks);
		if (!reg->regset[i].pool) {
			continue;
		}
		if (init) {
			r_list_free (reg->regset[i].regs);
			reg->regset[i].regs = r_list_newf ((RListFree)r_reg_item_unref);
		} else {
			r_list_free (reg->regset[i].regs);
			reg->regset[i].regs = NULL;
			// Ensure arena is freed and its registered in the pool
			if (!r_list_delete_data (reg->regset[i].pool, reg->regset[i].arena)) {
				r_reg_arena_free (reg->regset[i].arena);
			}
			reg->regset[i].arena = NULL;
			r_list_free (reg->regset[i].pool);
			reg->regset[i].pool = NULL;
		}
	}
	r_list_free (reg->allregs);
	reg->allregs = NULL;
	reg->size = 0;
}

static int regcmp(RRegItem *a, RRegItem *b) {
	int offa = (a->offset * 16) + a->size;
	int offb = (b->offset * 16) + b->size;
	int cmp = (offa > offb) - (offa < offb);
	return cmp? cmp: strcmp (a->name, b->name);
}

typedef struct {
	RRegItem *item;
	RRegVBank *vbank;
	int key;
	int seq;
} RRegIndexEntry;
R_VEC_TYPE (RVecRegIndexEntry, RRegIndexEntry);

static bool vbank_name_index(const char *name, int *index) {
	if (!name[0]) {
		return false;
	}
	const char *p = name + 1;
	if (!r_reg_vbank_prefix (name[0]) || !isdigit ((ut8)*p)) {
		return false;
	}
	if (*p == '0' && p[1]) {
		return false;
	}
	char *end = NULL;
	long n = strtol (p, &end, 10);
	if (*end || n >= R_REG_VBANK_MAX_REGS) {
		return false;
	}
	*index = (int)n;
	return true;
}

static RRegVBank *vbank_match(RReg *reg, int arena, const char *name, int *index) {
	int idx = 0;
	if (!vbank_name_index (name, &idx)) {
		return NULL;
	}
	RVecRegVBank *banks = &reg->regset[arena].vbanks;
	RRegVBank *vb;
	R_VEC_FOREACH (banks, vb) {
		if (vb->prefix == name[0] && idx < vb->count) {
			*index = idx;
			return vb;
		}
	}
	return NULL;
}

static RRegItem *vbank_materialize(RReg *reg, RRegVBank *vb, const char *name, int index) {
	RRegItem *item = R_NEW0 (RRegItem);
	item->type = vb->type;
	item->arena = vb->arena;
	item->name = strdup (name);
	item->size = vb->size;
	item->packed_size = vb->packed_size;
	item->offset = vb->offset + index * vb->size;
	item->index = vb->index + index;
	r_ref_init (item, r_reg_item_free);
	r_list_append (reg->regset[vb->arena].regs, item);
	if (!reg->regset[vb->arena].ht_regs) {
		reg->regset[vb->arena].ht_regs = ht_pp_new0 ();
	}
	ht_pp_insert (reg->regset[vb->arena].ht_regs, item->name, item);
	r_list_free (reg->allregs);
	reg->allregs = NULL;
	return item;
}

static RRegItem *vbank_materialize_index(RReg *reg, RRegVBank *vb, int index) {
	char name[32];
	snprintf (name, sizeof (name), "%c%d", vb->prefix, index);
	HtPP *pp = reg->regset[vb->arena].ht_regs;
	if (pp) {
		bool found = false;
		RRegItem *item = ht_pp_find (pp, name, &found);
		if (found) {
			item->index = vb->index + index;
			return item;
		}
	}
	return vbank_materialize (reg, vb, name, index);
}

static bool vbank_item_slot(RReg *reg, RRegItem *item, RRegVBank **out_vb, int *out_index) {
	R_RETURN_VAL_IF_FAIL (reg && item, false);
	int n = 0;
	RRegVBank *vb = vbank_match (reg, item->arena, item->name, &n);
	if (!vb || item->type != vb->type || item->size != vb->size) {
		return false;
	}
	const int delta = item->offset - vb->offset;
	if (delta < 0 || delta != n * vb->size) {
		return false;
	}
	if (out_vb && out_index) {
		*out_vb = vb;
		*out_index = n;
	}
	return true;
}

static int reg_index_entry_cmp(const RRegIndexEntry *a, const RRegIndexEntry *b) {
	int cmp = (a->key > b->key) - (a->key < b->key);
	return cmp? cmp: (a->seq > b->seq) - (a->seq < b->seq);
}

R_IPI void r_reg_reindex(RReg *reg) {
	R_RETURN_IF_FAIL (reg);
	int i, index = 0, seq = 0;
	RListIter *iter, *iter2;
	RRegItem *r;
	RRegVBank *vb;
	RRegIndexEntry *entry;
	RVecRegIndexEntry entries;
	RVecRegIndexEntry_init (&entries);
	RList *all = r_list_newf (NULL);
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		r_list_foreach (reg->regset[i].regs, iter, r) {
			if (vbank_item_slot (reg, r, NULL, NULL)) {
				continue;
			}
			entry = RVecRegIndexEntry_emplace_back (&entries);
			entry->item = r;
			entry->key = (r->offset * 16) + r->size;
			entry->seq = seq++;
		}
		R_VEC_FOREACH (&reg->regset[i].vbanks, vb) {
			entry = RVecRegIndexEntry_emplace_back (&entries);
			entry->vbank = vb;
			entry->key = (vb->offset * 16) + vb->size;
			entry->seq = seq++;
		}
	}
	RVecRegIndexEntry_sort (&entries, reg_index_entry_cmp);
	R_VEC_FOREACH (&entries, entry) {
		if (entry->item) {
			entry->item->index = index++;
			r_list_append (all, entry->item);
			continue;
		}
		int vindex;
		RRegVBank *item_vb;
		entry->vbank->index = index;
		r_list_foreach (reg->regset[entry->vbank->arena].regs, iter2, r) {
			if (vbank_item_slot (reg, r, &item_vb, &vindex) && item_vb == entry->vbank) {
				r->index = index + vindex;
				r_list_append (all, r);
			}
		}
		index += entry->vbank->count;
	}
	r_list_sort (all, (RListComparator)regcmp);
	RVecRegIndexEntry_fini (&entries);
	r_list_free (reg->allregs);
	reg->allregs = all;
}

R_API RRegItem *r_reg_index_get(RReg *reg, int idx) {
	R_RETURN_VAL_IF_FAIL (reg, NULL);
	RRegItem *r;
	RListIter *iter;
	if (idx < 0) {
		return NULL;
	}
	if (!reg->allregs) {
		r_reg_reindex (reg);
	}
	r_list_foreach (reg->allregs, iter, r) {
		if (r->index == idx) {
			return r;
		}
	}
	int i;
	RRegVBank *vb;
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		R_VEC_FOREACH (&reg->regset[i].vbanks, vb) {
			const int vindex = idx - vb->index;
			if (vindex >= 0 && vindex < vb->count) {
				return vbank_materialize_index (reg, vb, vindex);
			}
		}
	}
	return NULL;
}

R_API void r_reg_free(RReg *reg) {
	if (reg) {
		r_reg_free_internal (reg, false);
		free (reg);
	}
}

R_API RReg *r_reg_init(RReg *reg) {
	R_RETURN_VAL_IF_FAIL (reg, NULL);
	r_ref_init (reg, &r_reg_free);
	reg->endian = R_SYS_ENDIAN;
	size_t i;
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		memset (&reg->regset[i], 0, sizeof (RRegSet));
		RRegArena *arena = r_reg_arena_new (0);
		if (!arena) {
			free (reg);
			return NULL;
		}
		reg->regset[i].pool = r_list_newf ((RListFree)r_reg_arena_free);
		reg->regset[i].regs = r_list_newf ((RListFree)r_reg_item_unref);
		r_list_push (reg->regset[i].pool, arena);
		reg->regset[i].arena = arena;
	}
	r_reg_arena_push (reg);
	r_reg_hasbits_clear (reg);
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		reg->regset[i].cur = r_list_tail (reg->regset[i].pool);
	}
	return reg;
}

R_API RReg *r_reg_new(void) {
	return r_reg_init (R_NEW0 (RReg));
}

R_API RRegItem *r_reg_item_clone(RRegItem *r) {
	R_RETURN_VAL_IF_FAIL (r, NULL);
	RRegItem *ri = R_NEW0 (RRegItem);
	ri->name = strdup (r->name);
	ri->size = r->size;
	ri->type = r->type;
	ri->offset = r->offset;
	ri->packed_size = r->packed_size;
	ri->is_float = r->is_float;
	if (r->flags) {
		ri->flags = strdup (r->flags);
	}
	if (r->comment) {
		ri->comment = strdup (r->comment);
	}
	ri->index = r->index;
	ri->arena = r->arena;
	r_ref_init (ri, r_reg_item_free);
	return ri;
}

// TODO rename regset to reggroup . R_API void r_reg_group_copy(RRegGroup *d, RRegGroup *s) ..
R_API void r_reg_set_copy(RRegSet *d, RRegSet *s) {
	R_RETURN_IF_FAIL (d && s);
	d->cur = NULL;
	d->arena = NULL;
	d->maskregstype = s->maskregstype;
	RRegArena *a;
	RListIter *iter;
	d->pool = r_list_newf ((RListFree)r_reg_arena_free);
	d->regs = r_list_newf ((RListFree)r_reg_item_unref);
	r_list_foreach (s->pool, iter, a) {
		RRegArena *na = r_reg_arena_clone (a);
		RListIter *cloned = r_list_append (d->pool, na);
		if (a == s->arena) {
			// cur and arena must belong to the cloned pool, not to the source
			d->cur = cloned;
			d->arena = na;
		}
	}
	if (!d->cur && s->arena) {
		// source arena was not registered in its pool
		d->arena = r_reg_arena_clone (s->arena);
		d->cur = r_list_append (d->pool, d->arena);
	}
	HtPP *pp = ht_pp_new0 ();
	RRegItem *r;
	r_list_foreach (s->regs, iter, r) {
		RRegItem *nr = r_reg_item_clone (r);
		r_list_append (d->regs, nr);
		ht_pp_insert (pp, nr->name, nr);
	}
	d->ht_regs = pp;
	RVecRegVBank_append (&d->vbanks, &s->vbanks, NULL);
}

static inline char *dups(const char *x) {
	return x? strdup (x): NULL;
}

R_API RReg *r_reg_clone(RReg *r) {
	R_RETURN_VAL_IF_FAIL (r, NULL);
	RReg *rr = R_NEW0 (RReg);
	rr->profile = dups (r->profile);
	rr->reg_profile_cmt = dups (r->reg_profile_cmt);
	rr->reg_profile_str = dups (r->reg_profile_str);
	int i;
	for (i = 0; i < R_REG_ALIAS_LAST; i++) {
		rr->alias[i] = dups (r->alias[i]);
	}
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		r_reg_set_copy (&rr->regset[i], &r->regset[i]);
	}
	rr->iters = r->iters;
	rr->size = r->size;
	rr->bits_default = r->bits_default;
	rr->hasbits = r->hasbits;
	rr->endian = r->endian;
	r_reg_hasbits_clear (rr);
	return rr;
}

R_API bool r_reg_ro_reset(RReg *reg, const char *arg) {
	free (reg->roregs);
	reg->roregs = arg? strdup (arg): NULL;
	RRegItem *ri;
	const char *regname;
	RListIter *iter;
	int i;
	for (i = 0; i < R_REG_TYPE_LAST; i++) {
		r_list_foreach (reg->regset[i].regs, iter, ri) {
			ri->ro = false;
		}
	}
	bool res = true;
	if (reg->roregs) {
		RList *roregs = r_str_split_duplist (arg, ",", true);
		r_list_foreach (roregs, iter, regname) {
			RRegItem *ri = r_reg_get (reg, regname, -1);
			if (ri) {
				ri->ro = true;
				r_unref (ri);
			} else {
				res = false;
			}
		}
		r_list_free (roregs);
	}
	return res;
}

R_API bool r_reg_setv(RReg *reg, const char *name, ut64 val) {
	R_RETURN_VAL_IF_FAIL (reg && name, UT64_MAX);
	bool res = false;
	RRegItem *ri = r_reg_get (reg, name, -1);
	if (ri) {
		res = r_reg_set_value (reg, ri, val);
		r_unref (ri);
	}
	return res;
}

R_API ut64 r_reg_getv(RReg *reg, const char *name) {
	R_RETURN_VAL_IF_FAIL (reg && name, UT64_MAX);
	RRegItem *ri = r_reg_get (reg, name, -1);
	ut64 res = UT64_MAX;
	if (ri) {
		res = r_reg_get_value (reg, ri);
		r_unref (ri);
	}
	return res;
}

// Indexed register names are transient 64-bit views of the backing arena.
static RRegItem *reg_slice(RReg *reg, const char *name, int type) {
	const char *open = strchr (name, '[');
	char base_name[128], *end;
	if (!open || open == name || (size_t)(open - name) >= sizeof (base_name) || !isdigit ((ut8)open[1])) {
		return NULL;
	}
	const unsigned long index = strtoul (open + 1, &end, 10);
	if (*end != ']' || end[1] || end - open > 11) {
		return NULL;
	}
	const size_t len = open - name;
	memcpy (base_name, name, len);
	base_name[len] = 0;
	RRegItem *base = r_reg_get (reg, base_name, type);
	if (!base) {
		return NULL;
	}
	RRegItem *slice = NULL;
	if (base->size > 0 && base->offset >= 0 && !(base->offset & 7) && !(base->size & 7)
		&& index <= (base->size - 1) / 64) {
		const int offset = index * 64;
		RRegArena *arena = reg->regset[base->arena].arena;
		const int bits = R_MIN (64, base->size - offset);
		const st64 end_bit = (st64)base->offset + offset + bits;
		if (arena && arena->bytes && end_bit <= INT_MAX && end_bit <= (st64)arena->size * 8) {
			const size_t name_size = strlen (name) + 1;
			slice = calloc (1, sizeof (*slice) + name_size);
			if (!slice) {
				r_unref (base);
				return NULL;
			}
			slice->name = (char *)(slice + 1);
			memcpy (slice->name, name, name_size);
			slice->offset = base->offset + offset;
			slice->size = bits;
			slice->packed_size = R_MIN (base->packed_size, bits);
			slice->type = base->type;
			slice->arena = base->arena;
			slice->index = -1;
			slice->ro = base->ro;
			r_ref_init (slice, free);
		}
	}
	r_unref (base);
	return slice;
}

R_API RRegItem *r_reg_get(RReg *reg, const char *name, int type) {
	int i, e;
	R_RETURN_VAL_IF_FAIL (reg && name, NULL);
	int alias = r_reg_alias_fromstring (name);
	if (alias != -1) {
		const char *nname = r_reg_alias_getname (reg, alias);
		if (nname) {
			name = nname;
		}
	}
	if (type == -1) {
		i = 0;
		e = R_REG_TYPE_LAST;
	} else {
		// TODO: define flag register as R_REG_TYPE_FLG
		i = (type == R_REG_TYPE_FLG)? R_REG_TYPE_GPR: type;
		e = i + 1;
	}
	int j;
	for (j = i; j < e; j++) {
		HtPP *pp = reg->regset[j].ht_regs;
		if (pp) {
			bool found = false;
			RRegItem *item = ht_pp_find (pp, name, &found);
			if (found) {
				return r_ref (item);
			}
		}
	}
	for (j = i; j < e; j++) {
		int idx;
		RRegVBank *vb = vbank_match (reg, j, name, &idx);
		if (vb) {
			RRegItem *item = vbank_materialize (reg, vb, name, idx);
			return r_ref (item);
		}
	}
	return reg_slice (reg, name, type);
}

R_API RList *r_reg_get_list(RReg *reg, int type) {
	R_RETURN_VAL_IF_FAIL (reg, NULL);
	if (type == R_REG_TYPE_ALL) {
		if (!reg->allregs) {
			r_reg_reindex (reg);
		}
		return reg->allregs;
	}
	RList *regs = reg->regset[type].regs;
	if (regs && r_list_length (regs) == 0) {
		int i, mask = ((ut32)1 << type);
		for (i = 0; i < R_REG_TYPE_LAST; i++) {
			if (reg->regset[i].maskregstype & mask) {
				regs = reg->regset[i].regs;
			}
		}
	}
	return regs;
}

// TODO regsize is in bits, delta in bytes, maybe we should standarize this..
R_API RRegItem *r_reg_get_at(RReg *reg, int type, int regsize, int delta) {
	R_RETURN_VAL_IF_FAIL (reg, NULL);
	RList *list = r_reg_get_list (reg, type);
	RRegItem *ri;
	RListIter *iter;
	r_list_foreach (list, iter, ri) {
		if (ri->size == regsize) {
			if (BITS2BYTES (ri->offset) == delta) {
				return ri;
			}
		}
	}
	return NULL;
}

/* return the next register in the current regset that differs from */
R_API RRegItem *r_reg_next_diff(RReg *reg, int type, const ut8 *buf, int buflen, RRegItem *prev_ri, int regsize) {
	R_RETURN_VAL_IF_FAIL (reg && buf, NULL);
	if (type < 0 || type > (R_REG_TYPE_LAST - 1)) {
		return NULL;
	}
	const st64 prev_end = prev_ri? (st64)prev_ri->offset + prev_ri->size: 0;
	RList *list = reg->regset[type].regs;
	RRegItem *ri;
	RListIter *iter;
	r_list_foreach (list, iter, ri) {
		const int offset = ri->offset / 8;
		RRegArena *arena = r_reg_value_arena (reg, ri);
		if (arena && ri->offset >= prev_end && offset <= buflen && ri->size / 8 <= buflen - offset
				&& memcmp (arena->bytes + offset, buf + offset, ri->size / 8)) {
			return ri;
		}
	}
	return NULL;
}

// XXX conflicts with r_reg_set_get wtf bad namings :D
R_API RRegSet *r_reg_regset_get(RReg *r, int type) {
	R_RETURN_VAL_IF_FAIL (r, NULL);
	if (type < 0 || type >= R_REG_TYPE_LAST) {
		return NULL;
	}
	RRegSet *rs = &r->regset[type];
	return rs->arena ? rs : NULL;
}
