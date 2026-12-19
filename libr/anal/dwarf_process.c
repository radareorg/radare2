/* radare - LGPL - Copyright 2012-2025 - pancake, houndthe */

#include <ctype.h>
#include <r_anal.h>
#include <r_anal_priv.h>
#include <r_bin_dwarf.h>

#ifndef DW_OP_GNU_parameter_ref
#define DW_OP_GNU_parameter_ref 0xfa
#endif

typedef struct dwarf_parse_context_t {
	const RAnal *anal;
	const RBinDwarfDie *all_dies;
	const ut64 count;
	Sdb *sdb;
	const RBinDwarfDebugInfo *info;
	HtUP/*<offset, RBinDwarfLocList*>*/  *locations;
	RBinDwarfLocLists *loclists; // .debug_loclists, read on demand
	RBinDwarfLocListForeach loclist_foreach;
	const RBinDwarfCompUnit *unit;
	ut64 scope_lo; // the function a location list is picked for
	ut64 scope_hi;
	const char *lang; // for demangling
	RArena *arena;
	Sdb *cxx_methods; // linkage name to binary method attributes
	HtUP/*<offset, DwarfType*>*/ *types; // rendered once per load
	HtUP/*<unit, size_t*>*/ *siblings; // per unit, index of the DIE after each subtree
	HtUP/*<key, LocMemo*>*/ *picks; // location list picks, many DIEs can share one list
	ut32 type_depth; // references from the root type to this one
	ut32 type_reach; // deepest type_depth met below this type
	bool parameter_ref; // the last location named a parameter the caller passed, not a register
} Context;

typedef struct {
	ut64 size;
	st32 tag;
	ut32 height; // longest reference chain below, or the part walked
	char str[];
} DwarfType;

// compilers never nest a declarator this deep, a longer DW_AT_type chain is crafted
#define DWARF_TYPE_MAX_DEPTH 64
// not a DW_TAG: the chain below passed the cap from where it was walked
#define DWARF_TYPE_TOO_DEEP (-2)
// not a DW_TAG: the render of this type is on the call stack, a reference to it is a cycle
#define DWARF_TYPE_IN_PROGRESS (-3)
// every DIE referring to a type keeps its own copy of the text, real declarations never get this long
#define DWARF_TYPE_MAX_LEN 4096

typedef struct dwarf_function_t {
	ut64 addr;
	const char *name;
	char *signature;
	bool prototype_complete;
	bool has_external;
	bool is_external;
	bool noreturn;
	bool declared_inline;
	bool is_method;
	bool is_virtual;
	bool is_trampoline; // intermediary in making call to another func
	bool is_clone; // an optimiser clone whose registers differ from its abstract origin
	ut8 access; // DW_ACCESS_* or unknown
	ut64 vtable_addr; // location description
	ut64 call_conv; // normal || program || nocall
} Function;

typedef enum dwarf_location_kind {
	LOCATION_UNKNOWN = 0,
	LOCATION_GLOBAL = 1,
	LOCATION_BP = 2,
	LOCATION_SP = 3,
	LOCATION_REGISTER = 4,
	LOCATION_CFA = 5,
} VariableLocationKind;

typedef struct dwarf_var_location_t {
	VariableLocationKind kind;
	ut64 address;
	ut64 reg_num;
	st64 offset;
	const char *reg_name; /* string literal */
} VariableLocation;

typedef enum dwarf_variable_kind_t {
	VARIABLE_KIND_INVALID = 0,
	VARIABLE_KIND_FORMAL_PARAMETER = 1,
	VARIABLE_KIND_LOCAL = 2,
} VariableKind;

typedef struct dwarf_variable_t {
	VariableLocation *location;
	char *name;
	char *type;
	VariableKind kind;
	bool is_result;
	bool no_convention; // its location is known not to be the convention's slot
} Variable;

static void variable_free(Variable *var) {
	if (var) {
		free (var->name);
		free (var->location);
		free (var->type);
		free (var);
	}
}

/**
 * @brief Pasted from r_strbuf_*
 *        Prepends string before a last occurrence of character c
 * 	      Used to replicate proper C declaration for function pointers
 * @param sb
 * @param s
 * @param c
 */
static bool strbuf_rev_prepend_char(RStrBuf *sb, const char *s, int c) {
	R_RETURN_VAL_IF_FAIL (sb && s, false);
	size_t l = strlen (s);
	// fast path if no chars to append
	if (l == 0) {
		return true;
	}
	size_t newlen = l + sb->len;
	char *ns = malloc (newlen + 1);
	if (!ns) {
		return false;
	}
	bool ret = false;
	char *sb_str = sb->ptr ? sb->ptr : sb->buf;
	char *pivot = sb->len? (char *)r_str_rchr (sb_str, sb_str + sb->len - 1, c): NULL;
	if (pivot) {
		size_t idx = pivot - sb_str;
		memcpy (ns, sb_str, idx);
		memcpy (ns + idx, s, l);
		memcpy (ns + idx + l, sb_str + idx, sb->len - idx);
		ns[newlen] = 0;
		ret = r_strbuf_set (sb, ns);
	}
	free (ns);
	return ret;
}
/**
 * @brief Pasted from r_strbuf_*
 * 	      Appends string after a first occurrence of character c
 * 	      Used to replicate proper C declaration for function pointers
 * @param sb
 * @param s
 * @param needle
 */
static bool strbuf_rev_append_char(RStrBuf *sb, const char *s, const char *needle) {
	R_RETURN_VAL_IF_FAIL (sb && s, false);
	size_t l = strlen (s);
	// fast path if no chars to append
	if (l == 0) {
		return true;
	}
	bool ret = false;
	char *sb_str = sb->ptr ? sb->ptr : sb->buf;
	char *pivot = strstr (sb_str, needle);
	if (!pivot) {
		return false;
	}
	pivot += strlen (needle);
	size_t idx = pivot - sb_str;
	size_t newlen = l + sb->len;
	char *ns = malloc (newlen + 1);
	if (ns) {
		memcpy (ns, sb_str, idx);
		memcpy (ns + idx, s, l);
		memcpy (ns + idx + l, sb_str + idx, sb->len - idx);
		ns[newlen] = 0;
		ret = r_strbuf_set (sb, ns);
		free (ns);
	}
	return ret;
}

static inline char *create_type_name_from_offset(RArena *arena, ut64 offset) {
	return r_arena_push_strf (arena, "type_0x%" PFMT64x, offset);
}

/**
 * @brief Get the DIE name or create unique one from it's offset
 *
 * @param die
 * @return char* DIEs name or NULL if error
 */
static const char *get_die_name(RArena *arena, const RBinDwarfCompUnit *cu, const RBinDwarfDie *die) {
	RBinDwarfAttrValue *av = r_bin_dwarf_die_find_attr (cu, die, DW_AT_name);
	if (av && av->kind == DW_AT_KIND_STRING && av->string.content) {
		return av->string.content;
	}
	return create_type_name_from_offset (arena, die->offset);
}

/**
 * @brief Get the DIE size in bits
 *
 * @param die
 * @return ut64 size in bits or 0 if not found
 */
static ut64 get_die_size(const RBinDwarfCompUnit *cu, const RBinDwarfDie *die) {
	ut64 size = 0;
	RBinDwarfAttrValue *av = r_bin_dwarf_die_find_attr (cu, die, DW_AT_byte_size);

	if (av) {
		// the size is in bits, do not wrap on a crafted byte size
		size = av->uconstant <= UT64_MAX / CHAR_BIT? av->uconstant * CHAR_BIT: 0;
	} else {
		av = r_bin_dwarf_die_find_attr (cu, die, DW_AT_bit_size);

		if (av) {
			size = av->uconstant;
		}
	}
	return size;
}

static void free_siblings_kv(HtUPKv *kv) {
	free (kv->value);
}

// index of the DIE after the subtree at idx, built once per unit so child walks stay linear
static size_t die_next_sibling(Context *ctx, const RBinDwarfCompUnit *unit, size_t idx) {
	const size_t count = RVecDwarfDie_length (unit->dies);
	size_t *next = ht_up_find (ctx->siblings, (ut64)(size_t)unit, NULL);
	if (!next) {
		next = R_NEWS (size_t, count);
		if (!next) {
			R_LOG_WARN ("anal.dwarf: cannot index the DIE tree, children are skipped");
			return count;
		}
		const RBinDwarfDie *dies = unit->dies->_start;
		size_t i = count;
		// backwards, so the children of a DIE are resolved before it
		while (i-- > 0) {
			size_t j = i + 1;
			if (dies[i].has_children) {
				while (j < count && dies[j].abbrev_code) {
					j = next[j];
				}
				// skip the null entry terminating the sibling list
				j += j < count;
			}
			next[i] = j;
		}
		ht_up_insert (ctx->siblings, (ut64)(size_t)unit, next);
	}
	return next[idx];
}

// walks the direct children of the DIE at idx, the sibling list is terminated by a null entry
#define DIE_FOREACH_CHILD(ctx, unit, idx, j, count) \
	for (j = (idx) + 1; j < (count) && RVecDwarfDie_at ((unit)->dies, j)->abbrev_code; j = die_next_sibling (ctx, unit, j))

// appends the subrange extents of an array DIE, its children live in its own unit
static void parse_array_type(Context *ctx, const RBinDwarfCompUnit *unit, const RBinDwarfDie *die, RStrBuf *strbuf) {
	if (die->has_children) {
		const size_t count = RVecDwarfDie_length (unit->dies);
		size_t j;
		DIE_FOREACH_CHILD (ctx, unit, (size_t)(die - unit->dies->_start), j, count) {
			if (strbuf->len > DWARF_TYPE_MAX_LEN) {
				break;
			}
			const RBinDwarfDie *child_die = RVecDwarfDie_at (unit->dies, j);
			// can be also DW_TAG_suprogram for class methods or tag for templates
			if (child_die->tag == DW_TAG_subrange_type) {
				RBinDwarfAttrValue *value;
				bool has_extent = false; // a subrange carries only one of the two
				R_BIN_DWARF_DIE_FOREACH_ATTR (unit, child_die, value) {
					switch (value->attr_name) {
					case DW_AT_upper_bound:
						// The last index, so the extent is one more than it.
						if (!has_extent && value->uconstant != UT64_MAX) {
							r_strbuf_appendf (strbuf, "[%" PFMT64d "]", value->uconstant + 1);
							has_extent = true;
						}
						break;
					case DW_AT_count:
						// Already the extent. Adding one to it as well made every
						// clang-built array import one element too large, so
						// `int32_t r[8]` came back as `int32_t[9]`.
						if (!has_extent) {
							r_strbuf_appendf (strbuf, "[%" PFMT64d "]", value->uconstant);
							has_extent = true;
						}
						break;
					default:
						break;
					}
				}
			}
		}
	}
}

static const char *type_qualifier(ut16 tag) {
	switch (tag) {
	case DW_TAG_const_type:
		return " const";
	case DW_TAG_volatile_type:
		return " volatile";
	case DW_TAG_restrict_type:
		return " restrict";
	case DW_TAG_rvalue_reference_type:
		return " &&";
	default:
		return " &";
	}
}

static bool is_cxx_unit(const RBinDwarfCompUnit *unit) {
	const RBinDwarfDie *cu = RVecDwarfDie_at (unit->dies, 0);
	RBinDwarfAttrValue *lang = cu? r_bin_dwarf_die_find_attr (unit, cu, DW_AT_language): NULL;
	if (lang && lang->kind == DW_AT_KIND_CONSTANT) {
		switch (lang->uconstant) {
		case DW_LANG_C_plus_plus:
		case DW_LANG_C_plus_plus_03:
		case DW_LANG_C_plus_plus_11:
		case DW_LANG_C_plus_plus_14:
		case DW_LANG_C_plus_plus_17:
		case DW_LANG_C_plus_plus_20:
		case DW_LANG_C_plus_plus_23:
		case DW_LANG_ObjC_plus_plus:
			return true;
		}
	}
	return false;
}

static st32 parse_type(Context *ctx, const ut64 offset, RStrBuf *strbuf, ut64 *size);

/**
 * @brief Recursively parses type entry of a certain offset into strbuf
 *        saves type size into *size
 *
 * @param ctx
 * @param offset offset of the type entry
 * @param strbuf string to store the type into
 * @param size ptr to size of a type to fill up (can be NULL if unwanted)
 * @return st32 -1 if error else DW_TAG of the entry
 */
static st32 parse_type_at(Context *ctx, const ut64 offset, RStrBuf *strbuf, ut64 *size) {
	RBinDwarfCompUnit *unit;
	RBinDwarfDie *die = r_bin_dwarf_find_die (ctx->info, offset, &unit);
	if (!die) {
		return -1;
	}
	if (!die->attr_count && die->tag != DW_TAG_subroutine_type && die->tag != DW_TAG_pointer_type) {
		// A qualifier with no attribute at all qualifies `void`, which DWARF
		// spells by omission; returning nothing here left `const void *`
		// rendered as a bare ` *`.
		switch (die->tag) {
		case DW_TAG_const_type:
			r_strbuf_append (strbuf, "void const");
			return 0;
		case DW_TAG_volatile_type:
			r_strbuf_append (strbuf, "void volatile");
			return 0;
		case DW_TAG_restrict_type:
			r_strbuf_append (strbuf, "void restrict");
			return 0;
		default:
			return -1;
		}
	}
	st32 tag;
	st32 result = (st32)die->tag;
	const char *name = NULL;
	// get size of first type DIE that has size
	if (size && *size == 0) {
		*size = get_die_size (unit, die);
	}
	RBinDwarfAttrValue *type_attr;
	switch (die->tag) {
	// this should be recursive search for the type until you find base/user defined type
	case DW_TAG_pointer_type:
		type_attr = r_bin_dwarf_die_find_attr (unit, die, DW_AT_type);
		if (!type_attr) {
			r_strbuf_append (strbuf, "void");
			r_strbuf_append (strbuf, " *");
		} else {
			tag = parse_type (ctx, type_attr->reference, strbuf, size);
			if (tag < 0) {
				return -1;
			}
			if (tag == DW_TAG_subroutine_type) {
				strbuf_rev_append_char (strbuf, "*)(", "(");
			} else if (tag == DW_TAG_pointer_type) {
				if (!strbuf_rev_append_char (strbuf, "*", "(*")) {
					strbuf_rev_prepend_char (strbuf, "*", '*');
				}
			} else {
				r_strbuf_append (strbuf, " *");
			}
		}
		break;
	// We won't parse them as a complete type, because that will already be done
	// so just a name now
	case DW_TAG_typedef:
	case DW_TAG_base_type:
	case DW_TAG_structure_type:
	case DW_TAG_enumeration_type:
	case DW_TAG_union_type:
	case DW_TAG_class_type:
		name = get_die_name (ctx->arena, unit, die);
		if (name) {
			r_strbuf_append (strbuf, name);
		}
		break;
	case DW_TAG_subroutine_type:
		type_attr = r_bin_dwarf_die_find_attr (unit, die, DW_AT_type);
		if (!type_attr) {
			r_strbuf_append (strbuf, "void");
		} else {
			tag = parse_type (ctx, type_attr->reference, strbuf, size);
			// Returning another callable needs a nested C declarator, not concatenation.
			if (tag < 0 || strchr (r_strbuf_get (strbuf), '(')) {
				return -1;
			}
		}
		r_strbuf_append (strbuf, " (");
		RBinDwarfAttrValue *prototyped = r_bin_dwarf_die_find_attr (unit, die, DW_AT_prototyped);
		bool prototype_known = (prototyped && prototyped->flag) || is_cxx_unit (unit);
		bool first_parameter = true;
		if (die->has_children) {
			size_t j;
			const size_t count = RVecDwarfDie_length (unit->dies);
			DIE_FOREACH_CHILD (ctx, unit, (size_t)(die - unit->dies->_start), j, count) {
				if (strbuf->len > DWARF_TYPE_MAX_LEN) {
					return -1;
				}
				const RBinDwarfDie *child = RVecDwarfDie_at (unit->dies, j);
				if ((child->tag == DW_TAG_formal_parameter || child->tag == DW_TAG_unspecified_parameters)) {
					// A lone unspecified child also represents an old C declaration with unknown arity.
					if (child->tag == DW_TAG_unspecified_parameters && first_parameter && !prototype_known) {
						if (child->has_children) {
							return -1;
						}
						continue;
					}
					if (!first_parameter) {
						r_strbuf_append (strbuf, ", ");
					}
					first_parameter = false;
					if (child->tag == DW_TAG_unspecified_parameters) {
						r_strbuf_append (strbuf, "...");
					} else {
						RBinDwarfAttrValue *parameter_type = r_bin_dwarf_die_find_attr (unit, child, DW_AT_type);
						RStrBuf parameter;
						r_strbuf_init (&parameter);
						if (!parameter_type || parse_type (ctx, parameter_type->reference, &parameter, NULL) < 0 || !parameter.len) {
							r_strbuf_append (strbuf, "?");
						} else {
							r_strbuf_append (strbuf, r_strbuf_get (&parameter));
						}
						r_strbuf_fini (&parameter);
					}
				}
			}
			if (j >= count) {
				return -1;
			}
		}
		if (first_parameter && prototype_known) {
			r_strbuf_append (strbuf, "void");
		}
		r_strbuf_append (strbuf, ")");
		break;
	case DW_TAG_array_type:
	case DW_TAG_const_type:
	case DW_TAG_volatile_type:
	case DW_TAG_restrict_type:
	case DW_TAG_rvalue_reference_type:
	case DW_TAG_reference_type:
		type_attr = r_bin_dwarf_die_find_attr (unit, die, DW_AT_type);
		if (type_attr) {
			if (parse_type (ctx, type_attr->reference, strbuf, size) < 0) {
				return -1;
			}
		}
		if (die->tag == DW_TAG_array_type) {
			parse_array_type (ctx, unit, die, strbuf);
		} else {
			r_strbuf_append (strbuf, type_qualifier (die->tag));
		}
		break;
	default:
		break;
	}
	return result;
}

// a type is rendered once per load, every DIE referring to it reuses the text
static st32 parse_type(Context *ctx, const ut64 offset, RStrBuf *strbuf, ut64 *size) {
	const ut32 depth = ctx->type_depth;
	const ut32 outer = ctx->type_reach;
	DwarfType *t = ht_up_find (ctx->types, offset, NULL);
	ut32 reach = depth + (t? t->height: 0);
	if ((!t || t->tag == DWARF_TYPE_TOO_DEEP) && reach <= DWARF_TYPE_MAX_DEPTH) {
		// a reference back into a render still in progress is a cycle
		// the shared sentinel is replaced before the function returns
		static DwarfType in_progress = { .tag = DWARF_TYPE_IN_PROGRESS };
		ht_up_update (ctx->types, offset, &in_progress);
		RStrBuf text;
		r_strbuf_init (&text);
		ut64 tsize = 0;
		ctx->type_reach = depth;
		ctx->type_depth++;
		st32 tag = parse_type_at (ctx, offset, &text, &tsize);
		ctx->type_depth--;
		reach = ctx->type_reach;
		if (reach > DWARF_TYPE_MAX_DEPTH) {
			// a shallower reference may still render it
			DwarfType *deep = r_arena_calloc (ctx->arena, sizeof (DwarfType) + 1);
			if (deep) {
				deep->tag = DWARF_TYPE_TOO_DEEP;
				deep->height = reach - depth;
				ht_up_update (ctx->types, offset, deep);
			}
			t = NULL;
		} else {
			if (text.len > DWARF_TYPE_MAX_LEN) {
				R_LOG_DEBUG ("anal.dwarf.parse_type: type too long at 0x%" PFMT64x, offset);
				r_strbuf_set (&text, "");
				tag = -1;
			}
			DwarfType *rendered = r_arena_alloc (ctx->arena, sizeof (DwarfType) + text.len + 1);
			if (rendered) {
				rendered->size = tsize;
				rendered->tag = tag;
				rendered->height = reach - depth;
				memcpy (rendered->str, r_strbuf_get (&text), text.len + 1);
				ht_up_update (ctx->types, offset, rendered);
				t = rendered;
			} else {
				t = NULL;
			}
		}
		r_strbuf_fini (&text);
	}
	ctx->type_reach = R_MAX (outer, reach);
	if (!t || t->tag == DWARF_TYPE_IN_PROGRESS || strbuf->len > DWARF_TYPE_MAX_LEN) {
		return -1;
	}
	r_strbuf_append (strbuf, t->str);
	if (size && !*size) {
		*size = t->size;
	}
	return t->tag;
}

/**
 * @brief Parses structured entry into *result RAnalStructMember
 * https://www.dwarfstd.org/doc/DWARF4.pdf#page=102&zoom=100,0,0
 *
 * @param ctx
 * @param idx index of the current entry
 * @param result ptr to result member to fill up
 * @return RAnalStructMember* ptr to parsed Member
 */
static RAnalStructMember *parse_struct_member(Context *ctx, ut64 idx, RAnalStructMember *result) {
	R_RETURN_VAL_IF_FAIL (result, NULL);
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return NULL;
	}

	const char *name = NULL;
	char *type = NULL;
	ut64 offset = 0;
	ut64 size = 0;
	RStrBuf strbuf;
	r_strbuf_init (&strbuf);

	RBinDwarfAttrValue *value;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, value) {
		switch (value->attr_name) {
		case DW_AT_name:
			name = get_die_name (ctx->arena, ctx->unit, die);
			if (!name) {
				goto cleanup;
			}
			break;
		case DW_AT_type:
			parse_type (ctx, value->reference, &strbuf, &size);
			free (type);
			type = r_strbuf_drain_nofree (&strbuf);
			if (!type || !*type) {
				goto cleanup;
			}
			break;
		case DW_AT_data_member_location:
			/*
				2 cases, 1.: If val is integer, it offset in bytes from
				the beginning of containing entity. If containing entity has
				a bit offset, member has that bit offset aswell
				2.: value is a location description
				https://www.dwarfstd.org/doc/DWARF4.pdf#page=39&zoom=100,0,0
			*/
			offset = value->uconstant;
			break;
		case DW_AT_accessibility: // private, public etc.
		case DW_AT_mutable: // flag is it is mutable
		case DW_AT_data_bit_offset:
			/*
				int that specifies the number of bits from beginning
				of containing entity to the beginning of the data member
			*/
			break;
		// If the size of a data member is not the same as the
		//  size of the type given for the data member
		case DW_AT_byte_size:
			// the size is in bits, do not wrap on a crafted byte size
			size = value->uconstant <= UT64_MAX / CHAR_BIT? value->uconstant * CHAR_BIT: 0;
			break;
		case DW_AT_bit_size:
			size = value->uconstant;
			break;
		case DW_AT_containing_type:
		default:
			break;
		}
	}

	if (!name || !type) {
		goto cleanup;
	}

	result->name = strdup (name);
	result->type = strdup (type);
	free (type);
	r_strbuf_fini (&strbuf);
	result->offset = offset;
	result->bitsize = size;
	return result;
cleanup:
	free (type);
	r_strbuf_fini (&strbuf);
	return NULL;
}

/**
 * @brief  Parses enum entry into *result RAnalEnumCase
 * https://www.dwarfstd.org/doc/DWARF4.pdf#page=110&zoom=100,0,0
 *
 * @param ctx
 * @param idx index of the current entry
 * @param result ptr to result case to fill up
 * @return RAnalEnumCase* Ptr to parsed enum case
 */
static RAnalEnumCase *parse_enumerator(Context *ctx, ut64 idx, RAnalEnumCase *result) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return NULL;
	}

	const char *name = NULL;
	int val = 0;

	// Enumerator has DW_AT_name and DW_AT_const_value
	RBinDwarfAttrValue *value;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, value) {
		switch (value->attr_name) {
		case DW_AT_name:
			name = get_die_name (ctx->arena, ctx->unit, die);
			if (!name) {
				goto cleanup;
			}
			break;
		case DW_AT_const_value:
			// ?? can be block, sdata, data, string w/e
			if (value->attr_form == DW_FORM_data16) {
				// 16 bytes in the target byte order, the low half is what an int can hold
				const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ctx->anal->config);
				val = (value->block.length == 16 && value->block.data)
					? r_read_ble64 (value->block.data + (be? 8: 0), be): 0;
				break;
			}
			val = value->uconstant; // TODO solve the encoding, I don't know in which union member is it store
			break;
		default:
			break;
		}
	}

	if (!name) {
		goto cleanup;
	}

	if (result->name != name) {
		result->name = strdup (name);
	}
	result->val = (int)val;
	return result;
cleanup:
	return NULL;
}

static const char *method_linkage(const RBinDwarfCompUnit *unit, const RBinDwarfDie *die) {
	RBinDwarfAttrValue *link = r_bin_dwarf_die_find_attr (unit, die, DW_AT_linkage_name);
	if (!link) {
		link = r_bin_dwarf_die_find_attr (unit, die, DW_AT_MIPS_linkage_name);
	}
	return link && link->kind == DW_AT_KIND_STRING? link->string.content: NULL;
}

// A constructor or destructor variant can refer to its declaration via an abstract origin.
static void record_cxx_variant(Context *ctx, const RBinDwarfDie *die, const RBinDwarfCompUnit *unit, const RBinDwarfDie *origin) {
	if (!ctx->cxx_methods || origin->tag != DW_TAG_subprogram) {
		return;
	}
	const char *impl = method_linkage (ctx->unit, die);
	if (!impl) {
		return;
	}
	const char *decl = method_linkage (unit, origin);
	if (!decl) {
		RBinDwarfAttrValue *spec = r_bin_dwarf_die_find_attr (unit, origin, DW_AT_specification);
		RBinDwarfCompUnit *spec_unit;
		RBinDwarfDie *target = spec? r_bin_dwarf_find_die (ctx->info, spec->reference, &spec_unit): NULL;
		if (target && target->tag == DW_TAG_subprogram) {
			decl = method_linkage (spec_unit, target);
		}
	}
	if (decl && strcmp (impl, decl)) {
		ut64 flags = sdb_num_get (ctx->cxx_methods, decl, NULL);
		if (flags) {
			sdb_num_set (ctx->cxx_methods, impl, flags, 0);
		}
	}
}

static void record_cxx_method(Context *ctx, const RBinDwarfDie *owner, size_t idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	const RBinDwarfCompUnit *unit = ctx->unit;
	const char *link = method_linkage (unit, die);
	if (!link || !r_str_startswith (link, "_ZN")) {
		return;
	}
	RBinDwarfAttrValue *access = r_bin_dwarf_die_find_attr (unit, die, DW_AT_accessibility);
	ut64 flags = owner->tag == DW_TAG_class_type? R_BIN_ATTR_PRIVATE: R_BIN_ATTR_PUBLIC;
	if (access) {
		if (access->kind != DW_AT_KIND_CONSTANT) {
			return;
		}
		switch (access->uconstant) {
		case DW_ACCESS_private:
			flags = R_BIN_ATTR_PRIVATE;
			break;
		case DW_ACCESS_protected:
			flags = R_BIN_ATTR_PROTECTED;
			break;
		case DW_ACCESS_public:
			flags = R_BIN_ATTR_PUBLIC;
			break;
		default:
			return;
		}
	}
	RBinDwarfAttrValue *virt = r_bin_dwarf_die_find_attr (unit, die, DW_AT_virtuality);
	if (virt && virt->kind == DW_AT_KIND_CONSTANT && virt->uconstant == DW_VIRTUALITY_pure_virtual) {
		flags |= R_BIN_ATTR_VIRTUAL | R_BIN_ATTR_ABSTRACT;
	} else if (virt && virt->kind == DW_AT_KIND_CONSTANT && virt->uconstant == DW_VIRTUALITY_virtual) {
		flags |= R_BIN_ATTR_VIRTUAL;
	} else if (!r_bin_dwarf_die_find_attr (unit, die, DW_AT_object_pointer)) {
		// Older DWARF producers only mark the implicit this parameter as artificial.
		const RBinDwarfDie *first = die->has_children && idx + 1 < ctx->count? &ctx->all_dies[idx + 1]: NULL;
		if (!first || !first->abbrev_code || (first->tag == DW_TAG_formal_parameter
				&& !r_bin_dwarf_die_find_attr (unit, first, DW_AT_artificial))) {
			flags |= R_BIN_ATTR_STATIC;
		}
	}
	sdb_num_set (ctx->cxx_methods, link, flags, 0);
}

/**
 * @brief  Parses a structured entry (structs, classes, unions) into
 *         RAnalBaseType and saves it using r_anal_save_base_type ()
 *
 * @param ctx
 * @param idx index of the current entry
 */
// https://www.dwarfstd.org/doc/DWARF4.pdf#page=102&zoom=100,0,0
static void parse_structure_type(Context *ctx, ut64 idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];

	if (r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_declaration)) {
		return;
	}

	RAnalBaseTypeKind kind;
	if (die->tag == DW_TAG_union_type) {
		kind = R_ANAL_BASE_TYPE_KIND_UNION;
	} else {
		kind = R_ANAL_BASE_TYPE_KIND_STRUCT;
	}

	RAnalBaseType *base_type = r_anal_base_type_new (kind);
	if (!base_type) {
		return;
	}

	const char *name = get_die_name (ctx->arena, ctx->unit, die);
	if (!name) {
		goto cleanup;
	}
	base_type->name = strdup (name);

	// if it is definition of previous declaration (TODO Fix, big ugly hotfix addition)
	RBinDwarfAttrValue *spec = r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_specification);
	if (spec) {
		RBinDwarfCompUnit *decl_unit;
		RBinDwarfDie *decl_die = r_bin_dwarf_find_die (ctx->info, spec->reference, &decl_unit);
		if (!decl_die) {
			goto cleanup;
		}
		if (r_bin_dwarf_die_find_attr (decl_unit, decl_die, DW_AT_name)) {
			const char *decl_name = get_die_name (ctx->arena, decl_unit, decl_die);
			if (decl_name) {
				free (base_type->name);
				base_type->name = strdup (decl_name);
			}
		}
	}

	base_type->size = get_die_size (ctx->unit, die);

	RAnalStructMember member = {0};
	// Parse out all members, can this in someway be extracted to a function?
	if (die->has_children) {
		size_t j;
		DIE_FOREACH_CHILD (ctx, ctx->unit, idx, j, ctx->count) {
			const RBinDwarfDie *child_die = &ctx->all_dies[j];
			if (child_die->tag == DW_TAG_subprogram && ctx->cxx_methods) {
				record_cxx_method (ctx, die, j);
			} else if (child_die->tag == DW_TAG_member) {
				RAnalStructMember *result = parse_struct_member (ctx, j, &member);
				if (!result) {
					goto cleanup;
				}
				RAnalTypeMember *slot = RVecAnalTypeMember_emplace_back (r_anal_base_type_members (base_type));
				if (!slot) {
					anal_type_member_fini (&member);
					goto cleanup;
				}
				*slot = member;
			}
		}
	}
	r_anal_save_base_type (ctx->anal, base_type);
cleanup:
	r_anal_base_type_free (base_type);
}

/**
 * @brief Parses a enum entry into RAnalBaseType and saves it
 *        int Sdb using r_anal_save_base_type ()
 *
 * @param ctx
 * @param idx index of the current entry
 */
static void parse_enum_type(Context *ctx, ut64 idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];

	RAnalBaseType *base_type = r_anal_base_type_new (R_ANAL_BASE_TYPE_KIND_ENUM);
	if (!base_type) {
		return;
	}

	const char *name = get_die_name (ctx->arena, ctx->unit, die);
	if (!name) {
		goto cleanup;
	}
	base_type->name = strdup (name);
	base_type->size = get_die_size (ctx->unit, die);

	RBinDwarfAttrValue *attr = r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_type);
	if (attr) {
		RStrBuf strbuf;
		r_strbuf_init (&strbuf);
		parse_type (ctx, attr->reference, &strbuf, &base_type->size);
		base_type->type = r_strbuf_drain_nofree (&strbuf);
	}

	RAnalEnumCase cas = {0};
	if (die->has_children) {
		size_t j;
		DIE_FOREACH_CHILD (ctx, ctx->unit, idx, j, ctx->count) {
			const RBinDwarfDie *child_die = &ctx->all_dies[j];
			if (child_die->tag == DW_TAG_enumerator) {
				RAnalEnumCase *result = parse_enumerator (ctx, j, &cas);
				if (!result) {
					goto cleanup;
				}

				RAnalEnumCase *slot = RVecAnalEnumCase_emplace_back (&base_type->enum_data.cases);
				if (!slot) {
					free (cas.name);
					cas.name = NULL;
					goto cleanup;
				}
				*slot = cas;
				cas.name = NULL;
			}
		}
	}
	r_anal_save_base_type (ctx->anal, base_type);
cleanup:
	r_anal_base_type_free (base_type);
}

/**
 * @brief Parses a typedef entry into RAnalBaseType and saves it
 *        using r_anal_save_base_type ()
 *
 * https://www.dwarfstd.org/doc/DWARF4.pdf#page=96&zoom=100,0,0
 *
 * @param ctx
 * @param idx index of the current entry
 */
static void parse_typedef(Context *ctx, ut64 idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return;
	}

	const char *name = NULL;
	const char *type = NULL;
	ut64 size = 0;
	RStrBuf strbuf;
	r_strbuf_init (&strbuf);

	RBinDwarfAttrValue *value;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, value) {
		switch (value->attr_name) {
		case DW_AT_name:
			name = get_die_name (ctx->arena, ctx->unit, die);
			if (!name) {
				goto cleanup;
			}
			break;
		case DW_AT_type:
			if (parse_type (ctx, value->reference, &strbuf, &size) < 0) {
				goto cleanup;
			}
			type = r_strbuf_drain_nofree (&strbuf);
			if (!type) {
				goto cleanup;
			}
			break;
		default:
			break;
		}
	}
	if (!name) {
		goto cleanup;
	}
	if (!type) {
		type = strdup ("void");
	}
	RAnalBaseType *base_type = r_anal_base_type_new (R_ANAL_BASE_TYPE_KIND_TYPEDEF);
	if (!base_type) {
		goto cleanup;
	}
	base_type->name = strdup (name);
	base_type->type = strdup (type);
	r_anal_save_base_type (ctx->anal, base_type);
	r_anal_base_type_free (base_type);
	r_strbuf_fini (&strbuf);
	R_FREE (type);
	return;
cleanup:
	R_FREE (type);
	r_strbuf_fini (&strbuf);
}

static const char *atomic_type_format(ut64 encoding, ut64 size) {
	if (encoding == DW_ATE_float) {
		return size == 32? "f": size == 64? "F": NULL;
	}
	switch (encoding) {
	case DW_ATE_boolean:
	case DW_ATE_signed:
	case DW_ATE_signed_char:
	case DW_ATE_unsigned:
	case DW_ATE_unsigned_char:
		switch (size) {
		case 8:
			return encoding == DW_ATE_signed_char? "c": "b";
		case 16:
			return "w";
		case 32:
			return encoding == DW_ATE_unsigned? "i": "d";
		case 64:
			return "q";
		}
	}
	return NULL;
}

static void parse_atomic_type(Context *ctx, ut64 idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return;
	}

	const char *name = NULL;
	ut64 size = 0;
	ut64 encoding = 0;
	RBinDwarfAttrValue *value;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, value) {
		switch (value->attr_name) {
		case DW_AT_name:
			if (value->kind == DW_AT_KIND_STRING) {
				if (!value->string.content) {
					name = create_type_name_from_offset (ctx->arena, die->offset);
				} else {
					name = value->string.content;
				}
			}
			if (!name) {
				return;
			}
			break;
		case DW_AT_byte_size:
			// the size is in bits, do not wrap on a crafted byte size
			size = value->uconstant <= UT64_MAX / CHAR_BIT? value->uconstant * CHAR_BIT: 0;
			break;
		case DW_AT_bit_size:
			size = value->uconstant;
			break;
		case DW_AT_encoding:
			encoding = value->uconstant;
			break;
		default:
			break;
		}
	}
	if (!name) { // type has to have a name for now
		return;
	}
	RAnalBaseType *base_type = r_anal_base_type_new (R_ANAL_BASE_TYPE_KIND_ATOMIC);
	if (!base_type) {
		return;
	}
	base_type->name = strdup (name);
	base_type->size = size;
	const char *format = atomic_type_format (encoding, size);
	base_type->type = format? strdup (format): NULL;
	r_anal_save_base_type (ctx->anal, base_type);
	r_anal_base_type_free (base_type);
}

static const char *get_specification_die_name(const RBinDwarfCompUnit *cu, const RBinDwarfDie *die) {
	RBinDwarfAttrValue *attr = r_bin_dwarf_die_find_attr (cu, die, DW_AT_linkage_name);
	if (attr && attr->kind == DW_AT_KIND_STRING && attr->string.content) {
		return attr->string.content;
	}
	attr = r_bin_dwarf_die_find_attr (cu, die, DW_AT_name);
	if (attr && attr->kind == DW_AT_KIND_STRING && attr->string.content) {
		return attr->string.content;
	}
	return NULL;
}

static void get_spec_die_type(Context *ctx, const RBinDwarfCompUnit *cu, const RBinDwarfDie *die, RStrBuf *ret_type) {
	RBinDwarfAttrValue *attr = r_bin_dwarf_die_find_attr (cu, die, DW_AT_type);
	if (attr) {
		ut64 size = 0;
		parse_type (ctx, attr->reference, ret_type, &size);
	}
}

// Linkage names retain namespaces, including Rust's distinction from C main.
static bool prefer_linkage_name(const char *lang) {
	if (!lang || !strcmp (lang, "ada")) {
		return false;
	}
	return true;
}

static void parse_abstract_origin(Context *ctx, ut64 offset, RStrBuf *type, const char **name) {
	RBinDwarfCompUnit *unit;
	RBinDwarfDie *die = r_bin_dwarf_find_die (ctx->info, offset, &unit);
	if (!die) {
		return;
	}
	ut64 size = 0;
	bool has_linkage_name = false;
	bool get_linkage_name = prefer_linkage_name (ctx->lang);
	const RBinDwarfAttrValue *val;
	R_BIN_DWARF_DIE_FOREACH_ATTR (unit, die, val) {
		switch (val->attr_name) {
		case DW_AT_name:
			if ((!get_linkage_name || !has_linkage_name) && val->kind == DW_AT_KIND_STRING) {
				*name = val->string.content;
			}
			break;
		case DW_AT_linkage_name:
		case DW_AT_MIPS_linkage_name:
			if (val->kind == DW_AT_KIND_STRING) {
				*name = val->string.content;
				has_linkage_name = true;
			}
			break;
		case DW_AT_type:
			parse_type (ctx, val->reference, type, &size);
			break;
		default:
			break;
		}
	}
}

/* x86_64 https://software.intel.com/sites/default/files/article/402129/mpx-linux64-abi.pdf */
		// https://raw.githubusercontent.com/wiki/hjl-tools/x86-psABI/x86-64-psABI-1.0.pdf
static const char *map_dwarf_reg_to_x86_64_reg(ut64 reg_num, VariableLocationKind *kind) {
	*kind = LOCATION_REGISTER;
	switch (reg_num) {
	case 0: return "rax";
	case 1: return "rdx";
	case 2: return "rcx";
	case 3: return "rbx";
	case 4: return "rsi";
	case 5: return "rdi";
	case 6:
		*kind = LOCATION_BP;
		return "rbp";
	case 7:
		*kind = LOCATION_SP;
		return "rsp";
	case 8: return "r8";
	case 9: return "r9";
	case 10: return "r10";
	case 11: return "r11";
	case 12: return "r12";
	case 13: return "r13";
	case 14: return "r14";
	case 15: return "r15";
	case 16: return "reserved"; // return address
	case 17: return "xmm0";
	case 18: return "xmm1";
	case 19: return "xmm2";
	case 20: return "xmm3";
	case 21: return "xmm4";
	case 22: return "xmm5";
	case 23: return "xmm6";
	case 24: return "xmm7";
	case 25: return "xmm8";
	case 26: return "xmm9";
	case 27: return "xmm10";
	case 28: return "xmm11";
	case 29: return "xmm12";
	case 30: return "xmm13";
	case 31: return "xmm14";
	case 32: return "xmm15";

	case 33: return "st0";
	case 34: return "st1";
	case 35: return "st2";
	case 36: return "st3";
	case 37: return "st4";
	case 38: return "st5";
	case 39: return "st6";
	case 40: return "st7";

	case 41: return "mm4";
	case 42: return "mm5";
	case 43: return "mm6";
	case 44: return "mm7";
	case 45: return "mm8";
	case 46: return "mm9";
	case 47: return "mm10";
	case 48: return "mm11";

	case 49: return "rflags";
	case 50: return "es";
	case 51: return "cs";
	case 52: return "ss";
	case 53: return "ds";
	case 54: return "fs";
	case 55: return "gs";

	case 58: return "fs.base";
	case 59: return "gs.base";

	case 62: return "tr";
	case 63: return "ldtr";
	case 64: return "mxcsr";
	case 65: return "fcw";
	case 66: return "fsw";

	case 67: return "xmm16";
	case 68: return "xmm17";
	case 69: return "xmm18";
	case 70: return "xmm19";
	case 71: return "xmm20";
	case 72: return "xmm21";
	case 73: return "xmm22";
	case 74: return "xmm23";
	case 75: return "xmm24";
	case 76: return "xmm25";
	case 77: return "xmm26";
	case 78: return "xmm27";
	case 79: return "xmm28";
	case 80: return "xmm29";
	case 81: return "xmm30";
	case 82: return "xmm31";

	case 118: return "k0";
	case 119: return "k1";
	case 120: return "k2";
	case 121: return "k3";
	case 122: return "k4";
	case 123: return "k5";
	case 124: return "k6";
	case 125: return "k7";

	default:
		*kind = LOCATION_UNKNOWN;
		return "unsupported_reg";
	}
}

static const char *map_dwarf_reg_to_arm64_reg(ut64 reg_num, VariableLocationKind *kind) {
	*kind = LOCATION_REGISTER;
	switch (reg_num) {
	case 0: return "x0";
	case 1: return "x1";
	case 2: return "x2";
	case 3: return "x3";
	case 4: return "x4";
	case 5: return "x5";
	case 6: return "x6";
	case 7: return "x7";
	case 8: return "x8";
	case 9: return "x9";
	case 10: return "x10";
	case 11: return "x11";
	case 12: return "x12";
	case 13: return "x13";
	case 14: return "x14";
	case 15: return "x15";
	case 16: return "x16";
	case 17: return "x17";
	case 18: return "x18";
	case 19: return "x19";
	case 20: return "x20";
	case 21: return "x21";
	case 22: return "x22";
	case 23: return "x23";
	case 24: return "x24";
	case 25: return "x25";
	case 26: return "x26";
	case 27: return "x27";
	case 28: return "x28";
	case 29:
		// the frame pointer, so a location against it is a frame variable not a register
		*kind = LOCATION_BP;
		return "x29";
	case 30: return "x30";
	case 31:
		// the stack pointer, so a location against it is a frame variable not a register
		*kind = LOCATION_SP;
		return "sp";
	case 32: return "pc";
	case 33: return "elr_mode";
	case 34: return "rasign_state";
	case 35: return "tpidrr0_el0";
	case 36: return "tpidr_el0";
	case 37: return "tpidr_el1";
	case 38: return "tpidr_el2";
	case 39: return "tpidr_el3";
	}
#if 0
ARM64 - dwarf register mapping
0–30	X0–X30	64-bit general registers (Note 1)
31	SP	64-bit stack pointer
32	PC	64-bit program counter (Note 9)
33	ELR_mode	The current mode exception link register
34	RA_SIGN_STATE	Return address signed state pseudo-register (Note 8)
35	TPIDRRO_ELO	EL0 Read-Only Software Thread ID register
36	TPIDR_ELO	EL0 Read/Write Software Thread ID register
37	TPIDR_EL1	EL1 Software Thread ID register
38	TPIDR_EL2	EL2 Software Thread ID register
39	TPIDR_EL3	EL3 Software Thread ID register
40-45	Reserved	-
46	VG (Beta)	64-bit SVE vector granule pseudo-register (Note 2, Note 3)
47	FFR (Beta)	VG × 8-bit SVE first fault register (Note 4)
48-63	P0-P15 (Beta)	VG × 8-bit SVE predicate registers (Note 4)
64-95	V0-V31	128-bit FP/Advanced SIMD registers (Note 5, Note 7)
96-127	Z0-Z31 (Beta)	VG × 64-bit SVE vector registers (Note 6, Note 7)
#endif
	*kind = LOCATION_UNKNOWN;
	return "unk"; // please complete the list :___
}

static const char *map_dwarf_reg_to_v850_reg(ut64 reg_num, VariableLocationKind *kind) {
	*kind = LOCATION_REGISTER;
	switch (reg_num) {
	case 0: return "r0"; // wired to ground so it may shift
	case 1: return "r1";
	case 2: return "r2";
	case 3: return "r3";
	case 4: return "r4";
	case 5: return "r5";
	case 6: return "r6";
	case 7: return "r7";
	case 8: return "r8";
	case 9: return "r9";
	case 10: return "r10";
	case 11: return "r11";
	case 12: return "r12";
	case 13: return "r13";
	case 14: return "r14";
	case 15: return "r15";
	case 16: return "r16";
	case 17: return "r17";
	case 18: return "r18";
	case 19: return "r19";
	case 20: return "r20";
	case 21: return "r21";
	case 22: return "r22";
	case 23: return "r23";
	case 24: return "r24";
	case 25: return "r25";
	case 26: return "r26";
	case 27: return "r27";
	case 28: return "r28";
	case 29: return "r29";
	case 30: return "r30";
	case 31: return "r31";
	case 32: return "pc"; // uhm
	default:
		R_LOG_WARN ("Unhandled dwarf register reference number %d", (int)reg_num);
		*kind = LOCATION_UNKNOWN;
		return "unsupported_reg";
	}
}

/* x86 https://01.org/sites/default/files/file_attach/intel386-psabi-1.0.pdf */
static const char *map_dwarf_reg_to_x86_reg(ut64 reg_num, VariableLocationKind *kind) {
	*kind = LOCATION_REGISTER;
	switch (reg_num) {
	case 0: return "eax";
	case 1: return "edx";
	case 2: return "ecx";
	case 3: return "ebx";
	case 4:
		*kind = LOCATION_SP;
		return "esp";
	case 5:
		*kind = LOCATION_BP;
		return "ebp";
	case 6: return "esi";
	case 7: return "edi";
	case 8: return "eip"; // return address register, should not be used
	case 9: return "eflags";

	case 10: return "reserved";
	case 11: return "st0";
	case 12: return "st1";
	case 13: return "st2";
	case 14: return "st3";
	case 15: return "st4";
	case 16: return "st5";
	case 17: return "st6";
	case 18: return "st7";

	case 19: return "reserved";
	case 20: return "reserved";

	case 21: return "xmm0";
	case 22: return "xmm1";
	case 23: return "xmm2";
	case 24: return "xmm3";
	case 25: return "xmm4";
	case 26: return "xmm5";
	case 27: return "xmm6";
	case 28: return "xmm7";

	case 29: return "mm0";
	case 30: return "mm1";
	case 31: return "mm2";
	case 32: return "mm3";
	case 33: return "mm4";
	case 34: return "mm5";
	case 35: return "mm6";
	case 36: return "mm7";

	case 40: return "es";
	case 41: return "cs";
	case 42: return "ss";
	case 43: return "ds";
	case 44: return "fs";
	case 45: return "gs";

	case 48: return "tr";
	case 49: return "ldtr";

	default:
		R_LOG_WARN ("Unhandled dwarf register reference number %d", (int)reg_num);
		*kind = LOCATION_UNKNOWN;
		return "unsupported_reg";
	}
}

/* https://refspecs.linuxfoundation.org/ELF/ppc64/PPC-elf64abi-1.9.html#DW-REG */
static const char *map_dwarf_reg_to_ppc64_reg(ut64 reg_num, VariableLocationKind *kind) {
	*kind = LOCATION_REGISTER;
	switch (reg_num) {
	case 0: return "r0";
	case 1:
		*kind = LOCATION_SP;
		return "r1";
	case 2: return "r2";
	case 3: return "r3";
	case 4: return "r4";
	case 5: return "r5";
	case 6: return "r6";
	case 7: return "r7";
	case 8: return "r8";
	case 9: return "r9";
	case 10: return "r10";
	case 11: return "r11";
	case 12: return "r12";
	case 13: return "r13";
	case 14: return "r14";
	case 15: return "r15";
	case 16: return "r16";
	case 17: return "r17";
	case 18: return "r18";
	case 19: return "r19";
	case 20: return "r20";
	case 21: return "r21";
	case 22: return "r22";
	case 23: return "r23";
	case 24: return "r24";
	case 25: return "r25";
	case 26: return "r26";
	case 27: return "r27";
	case 28: return "r28";
	case 29: return "r29";
	case 30: return "r30";
	case 31: return "r31";
	default:
		R_WARN_IF_REACHED ();
		*kind = LOCATION_UNKNOWN;
		return "unsupported_reg";
	}
}

/* returns string literal register name!
 * TODO add more arches                 */
static const char *get_dwarf_reg_name(const char *arch, int reg_num, VariableLocationKind *kind, int bits) {
	R_LOG_DEBUG ("get_dwarf_reg_name %s %d", arch, bits);
	if (arch) {
		if (!strcmp (arch, "x86")) {
			if (bits == 64) {
				return map_dwarf_reg_to_x86_64_reg (reg_num, kind);
			}
			return map_dwarf_reg_to_x86_reg (reg_num, kind);
		}
		if (!strcmp (arch, "arm") && bits == 64) {
			return map_dwarf_reg_to_arm64_reg (reg_num, kind);
		}
		if (!strcmp (arch, "v850")) {
			return map_dwarf_reg_to_v850_reg (reg_num, kind);
		}
		if (!strcmp (arch, "ppc") && bits == 64) {
			return map_dwarf_reg_to_ppc64_reg (reg_num, kind);
		}
	}
	// this can be very anoying as its printed over 9000 times
	R_LOG_DEBUG ("get_dwarf_reg_name: unsupported arch: '%s' with %d bits", arch, bits);
	*kind = LOCATION_UNKNOWN;
	return "unsupported_reg";
}

typedef struct {
	ut64 lo;
	ut64 hi;
	ut64 best_len;
	ut64 best_start;
	RBinDwarfBlock best; // the expression data stays in the section bytes
	RBinDwarfBlock dflt;
	bool has_best;
	bool has_dflt;
	bool at_entry; // a formal parameter takes its location at entry
} LocPick;

// parameters take their first range, others the one covering most of scope
static void pick_range(LocPick *pick, ut64 start, ut64 end, const RBinDwarfBlock *expr) {
	const ut64 from = R_MAX (start, pick->lo);
	const ut64 to = R_MIN (end, pick->hi);
	const bool better = pick->at_entry
		? !pick->has_best || start < pick->best_start
		: to - from > pick->best_len;
	if (to > from && better) {
		pick->best_start = start;
		pick->best_len = to - from;
		pick->best = *expr;
		pick->has_best = true;
	}
}

static bool pick_loclist_entry(void *user, ut64 start, ut64 end, const RBinDwarfBlock *expr, bool is_default) {
	LocPick *pick = user;
	if (is_default) {
		pick->dflt = *expr;
		pick->has_dflt = true;
	} else {
		pick_range (pick, start, end, expr);
	}
	return true;
}

typedef struct {
	const RBinDwarfCompUnit *unit;
	ut64 reference;
	ut64 lo;
	ut64 hi;
	RBinDwarfBlock block;
	bool found;
} LocMemo;

static bool walk_location(Context *ctx, const RBinDwarfAttrValue *loc, LocPick *pick) {
	if (loc->kind == DW_AT_KIND_LOCLISTPTR) {
		return ctx->loclist_foreach
			&& ctx->loclist_foreach (ctx->loclists, ctx->unit, loc->reference, pick_loclist_entry, pick);
	}
	RBinDwarfLocList *list = ctx->locations? ht_up_find (ctx->locations, loc->reference, NULL): NULL;
	if (!list) {
		return false;
	}
	RListIter *iter;
	RBinDwarfLocRange *range;
	r_list_foreach (list->list, iter, range) {
		pick_range (pick, range->start, range->end, range->expression);
	}
	return true;
}

// the default location only where no range covers the scope
static bool pick_location(Context *ctx, const RBinDwarfAttrValue *loc, bool at_entry, RBinDwarfBlock *block) {
	const bool loclists = loc->kind == DW_AT_KIND_LOCLISTPTR;
	// .debug_loc ranges lack their unit base, so the scope cannot bound them
	LocPick pick = {
		.lo = loclists? ctx->scope_lo: 0,
		.hi = loclists? ctx->scope_hi: UT64_MAX,
		.at_entry = at_entry
	};
	// the shifted offset is only a hash, two references can land on the same key
	const ut64 key = (loc->reference << 2) | (loclists << 1) | at_entry;
	LocMemo *memo = ht_up_find (ctx->picks, key, NULL);
	if (memo && memo->reference == loc->reference && memo->unit == ctx->unit && memo->lo == pick.lo && memo->hi == pick.hi) {
		*block = memo->block;
		return memo->found;
	}
	const bool found = walk_location (ctx, loc, &pick) && (pick.has_best || pick.has_dflt);
	if (found) {
		*block = pick.has_best? pick.best: pick.dflt;
	}
	if (!memo) {
		memo = r_arena_alloc (ctx->arena, sizeof (LocMemo));
		if (!memo) {
			return found;
		}
		ht_up_insert (ctx->picks, key, memo);
	}
	*memo = (LocMemo){ .unit = ctx->unit, .reference = loc->reference, .lo = pick.lo, .hi = pick.hi, .found = found };
	if (found) {
		memo->block = *block;
	}
	return found;
}

/* TODO move a lot of the parsing here into dwarf.c and do only processing here */
static VariableLocation *parse_dwarf_location(Context *ctx, const RBinDwarfAttrValue *loc, const RBinDwarfAttrValue *frame_base, bool is_frame_base, bool at_entry) {
	if (loc->kind == DW_AT_KIND_ADDRESS) {
		VariableLocation *location = R_NEW0 (VariableLocation);
		location->kind = LOCATION_GLOBAL;
		location->address = loc->address;
		return location;
	}
	/* reg5 - val is in register 5
	fbreg <leb> - offset from frame base
	regx <leb> - contents is in register X
	addr <addr> - contents is in at addr
	bregXX <leb> - contents is at offset from specified register
	- we now support 3 options: SP, BP and register based arguments */

	/* Loclist offset is usually CONSTANT or REFERENCE at older DWARF versions, new one has LocListPtr for that */
	if (loc->kind != DW_AT_KIND_BLOCK && loc->kind != DW_AT_KIND_LOCLISTPTR && loc->kind != DW_AT_KIND_REFERENCE && loc->kind != DW_AT_KIND_CONSTANT) {
		return NULL;
	}
	RBinDwarfBlock block;
	if (loc->kind == DW_AT_KIND_BLOCK) {
		block = loc->block;
	} else if (!pick_location (ctx, loc, at_entry, &block)) {
		return NULL;
	}
	VariableLocationKind kind = LOCATION_UNKNOWN;
	st64 offset = 0;
	ut64 address = 0;
	ut64 reg_num = -1;
	const char *reg_name = NULL; /* literal */
	const char *arch = ctx->anal->config->arch;
	const int bits = ctx->anal->config->bits;
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (ctx->anal->config);
	size_t i;
	for (i = 0; i < block.length; i++) {
		switch (block.data[i]) {
		case DW_OP_fbreg: {
			/* TODO sometimes CFA is referenced, but we don't parse that yet
			   just an offset involving framebase of a function*/
			if (i == block.length - 1) {
				return NULL;
			}
			i++;
			const ut8 *dump = block.data + i;
			offset = r_sleb128 (&dump, block.data + block.length);
			if (frame_base) {
				/* recursive parsing, but frame_base should be only one, but someone
				   could make malicious resource exhaustion attack, so a depth counter might be cool? */
				VariableLocation *location = parse_dwarf_location (ctx, frame_base, NULL, true, at_entry);
				if (location) {
					location->offset += offset;
					return location;
				}
			} else {
				/* Might happen if frame_base has a frame_base reference? I don't think it can tho */
			}
			return NULL;
		}
		case DW_OP_reg0:
		case DW_OP_reg1:
		case DW_OP_reg2:
		case DW_OP_reg3:
		case DW_OP_reg4:
		case DW_OP_reg5:
		case DW_OP_reg6:
		case DW_OP_reg7:
		case DW_OP_reg8:
		case DW_OP_reg9:
		case DW_OP_reg10:
		case DW_OP_reg11:
		case DW_OP_reg12:
		case DW_OP_reg13:
		case DW_OP_reg14:
		case DW_OP_reg15:
		case DW_OP_reg16:
		case DW_OP_reg17:
		case DW_OP_reg18:
		case DW_OP_reg19:
		case DW_OP_reg20:
		case DW_OP_reg21:
		case DW_OP_reg22:
		case DW_OP_reg23:
		case DW_OP_reg24:
		case DW_OP_reg25:
		case DW_OP_reg26:
		case DW_OP_reg27:
		case DW_OP_reg28:
		case DW_OP_reg29:
		case DW_OP_reg30:
		case DW_OP_reg31: {
			/* Will mostly be used for SP based arguments */
			/* TODO I need to find binaries that uses this so I can test it out*/
			reg_num = block.data[i] - DW_OP_reg0; // get the reg number
			reg_name = get_dwarf_reg_name (arch, reg_num, &kind, bits);
			/* The value is in the register, not at it. A frame base is the
			   one exception: there the register is the address a variable's
			   own offset counts from. */
			if (!is_frame_base && kind != LOCATION_UNKNOWN) {
				kind = LOCATION_REGISTER;
			}
			break;
		}
		case DW_OP_breg0:
		case DW_OP_breg1:
		case DW_OP_breg2:
		case DW_OP_breg3:
		case DW_OP_breg4:
		case DW_OP_breg5:
		case DW_OP_breg6:
		case DW_OP_breg7:
		case DW_OP_breg8:
		case DW_OP_breg9:
		case DW_OP_breg10:
		case DW_OP_breg11:
		case DW_OP_breg12:
		case DW_OP_breg13:
		case DW_OP_breg14:
		case DW_OP_breg15:
		case DW_OP_breg16:
		case DW_OP_breg17:
		case DW_OP_breg18:
		case DW_OP_breg19:
		case DW_OP_breg20:
		case DW_OP_breg21:
		case DW_OP_breg22:
		case DW_OP_breg23:
		case DW_OP_breg24:
		case DW_OP_breg25:
		case DW_OP_breg26:
		case DW_OP_breg27:
		case DW_OP_breg28:
		case DW_OP_breg29:
		case DW_OP_breg30:
		case DW_OP_breg31: {
			if (i == block.length - 1) {
				return NULL;
			}
			/* The single operand of the DW_OP_bregn operations provides
			signed LEB128 offset from the specified register.  */
			if (reg_name) {
				// a value combining several registers lives in none of them
				return NULL;
			}
			reg_num = block.data[i] - DW_OP_breg0; // get the reg number
			const ut8 *buffer = &block.data[++i];
			offset = r_sleb128 (&buffer, &block.data[block.length]);
			// move by the amount of bytes sleb reads, not by the buffer position
			i += buffer - &block.data[i] - 1;
			reg_name = get_dwarf_reg_name (arch, reg_num, &kind, bits);
			break;
		}
		case DW_OP_bregx: {
			if (i == block.length - 1) {
				return NULL;
			}
			if (reg_name) {
				return NULL;
			}
			/* 2 operands, reg_number, offset*/
			/* I need to find binaries that uses this so I can test it out*/
			const ut8 *buffer = &block.data[++i];
			const ut8 *buf_end = &block.data[block.length];
			buffer = r_uleb128 (buffer, buf_end - buffer, &reg_num, NULL);
			if (buffer == buf_end) {
				return NULL;
			}
			offset = r_sleb128 (&buffer, buf_end);
			// move past both operands, so they are not decoded as opcodes
			i = (size_t)(buffer - block.data) - 1;
			reg_name = get_dwarf_reg_name (arch, reg_num, &kind, bits);
			break;
		}
		case DW_OP_addr: {
			/* The DW_OP_addr operation has a single operand that encodes a machine address and whose
			size is the size of an address on the target machine.  */
			const int addr_size = bits / 8;
			const ut8 *dump = &block.data[++i];
			/* malformed, not enough bytes to represent address */
			if (block.length - i < addr_size) {
				return NULL;
			}
			switch (addr_size) {
			case 1:
				address = r_read_ble8 (dump);
				break;
			case 2:
				address = r_read_ble16 (dump, be);
				break;
			case 4:
				address = r_read_ble32 (dump, be);
				break;
			case 8:
				address = r_read_ble64 (dump, be);
				break;
			default:
				R_WARN_IF_REACHED (); /* weird addr_size */
				return NULL;
			}
			kind = LOCATION_GLOBAL; // address
			i += addr_size - 1;
			break;
		}
		case DW_OP_call_frame_cfa:
			kind = LOCATION_CFA;
			break;
		case DW_OP_GNU_parameter_ref:
			// its operand is a DIE offset, not an opcode
			ctx->parameter_ref = true;
			return NULL;
		default:
			break;
		}
	}
	if (kind == LOCATION_UNKNOWN) {
		return NULL;
	}
	VariableLocation *location = R_NEW0 (VariableLocation);
	location->reg_name = reg_name;
	location->reg_num = reg_num;
	location->kind = kind;
	location->offset = offset;
	location->address = address;
	return location;
}

static bool parse_function_args_and_vars(Context *ctx, ut64 idx, RStrBuf *args, RList/*<Variable*>*/ *variables, bool *has_unspecified_parameters, bool *is_clone, bool *has_const_formal) {
	const RBinDwarfDie *die = &ctx->all_dies[idx++];
	bool complete = true;

	if (die->has_children) {
		int child_depth = 1;

		bool get_linkage_name = prefer_linkage_name (ctx->lang);
		bool has_linkage_name = false;
		int argNumber = 1;
		ut64 last_formal_origin = 0;
		const char *name = NULL;
		// cache frame_base once instead of looking it up per-variable
		const RBinDwarfAttrValue *frame_base = r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_frame_base);
		size_t j;
		for (j = idx; child_depth > 0 && j < ctx->count; j++) {
			const RBinDwarfDie *child_die = &ctx->all_dies[j];
			if (child_die->tag == DW_TAG_subprogram) {
				// nested functions are parsed on their own
				j = die_next_sibling (ctx, ctx->unit, j) - 1;
				continue;
			}
			RStrBuf type;
			r_strbuf_init (&type);
			if (child_die->tag == DW_TAG_formal_parameter || child_die->tag == DW_TAG_variable) {
				if (!child_die->attr_count) {
					if (child_depth == 1 && child_die->tag == DW_TAG_formal_parameter) {
						complete = false;
					}
					continue;
				}
				Variable *var = R_NEW0 (Variable);
				bool has_location = false;
				bool has_const_value = false;
				name = NULL;
				has_linkage_name = false;
				const RBinDwarfAttrValue *val;
				R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, child_die, val) {
					switch (val->attr_name) {
					case DW_AT_name:
						if ((!get_linkage_name || !has_linkage_name) && val->kind == DW_AT_KIND_STRING) {
							name = val->string.content;
						}
						break;
					case DW_AT_linkage_name:
					case DW_AT_MIPS_linkage_name:
						if (val->kind == DW_AT_KIND_STRING) {
							name = val->string.content;
							has_linkage_name = true;
						}
						break;
					case DW_AT_type:
						parse_type (ctx, val->reference, &type, NULL);
						break;
					// abstract origin is supposed to have omitted information
					case DW_AT_abstract_origin:
						if (child_die->tag == DW_TAG_formal_parameter && child_depth == 1) {
							// a clone reorders its formals against the origin, so its registers differ
							if (val->reference < last_formal_origin) {
								*is_clone = true;
							}
							last_formal_origin = val->reference;
						}
						parse_abstract_origin (ctx, val->reference, &type, &name);
						break;
					case DW_AT_location:
						has_location = true;
						ctx->parameter_ref = false;
						var->location = parse_dwarf_location (ctx, val, frame_base, false,
							child_die->tag == DW_TAG_formal_parameter && child_depth == 1);
						var->no_convention = ctx->parameter_ref;
						break;
					case DW_AT_const_value:
						has_const_value = true;
						break;
					case DW_AT_variable_parameter:
						// go marks a result slot as a formal parameter with this flag set
						var->is_result = val->flag != 0;
						break;
					default:
						break;
					}
				}
				if (child_die->tag == DW_TAG_formal_parameter && child_depth == 1) {
					if (has_const_value && !has_location) {
						*has_const_formal = true;
						var->no_convention = true;
					}
					/* arguments sometimes have only type, create generic argX */
					if (type.len) {
						var->kind = VARIABLE_KIND_FORMAL_PARAMETER;
						if (name) {
							var->name = strdup (name);
						} else {
							var->name = r_str_newf ("arg%d", argNumber);
						}
						r_strbuf_appendf (args, "%s %s,", r_strbuf_get (&type), var->name);
						var->type = strdup (r_strbuf_get (&type));
						r_list_append (variables, var);
					} else {
						complete = false;
						variable_free (var);
					}
					argNumber++;
				} else { /* DW_TAG_variable */
					if (name && type.len) {
						var->kind = VARIABLE_KIND_LOCAL;
						var->name = strdup (name);
						var->type = strdup (r_strbuf_get (&type));
						r_list_append (variables, var);
					} else {
						variable_free (var);
					}
					r_strbuf_fini (&type);
				}
			} else if (child_depth == 1 && child_die->tag == DW_TAG_unspecified_parameters) {
				if (has_unspecified_parameters) {
					*has_unspecified_parameters = true;
				}
				r_strbuf_append (args, "va_args ...,");
			}
			if (child_die->has_children) {
				child_depth++;
			}
			if (child_die->abbrev_code == 0) { /* sibling list is terminated by null entry */
				child_depth--;
			}
			r_strbuf_fini (&type);
		}
		if (args->len > 0) {
			r_strbuf_slice (args, 0, args->len - 1);
		}
	}
	return complete;
}

static char *sanitize_c_identifier(const char *name) {
	R_RETURN_VAL_IF_FAIL (name, NULL);
	const size_t len = strlen (name);
	char *out = malloc (len + 2);
	if (!out) {
		return NULL;
	}
	size_t j = 0;
	size_t i;
	for (i = 0; i < len; i++) {
		const ut8 ch = (ut8)name[i];
		const bool valid = (i == 0)? (isalpha (ch) || ch == '_'): (isalnum (ch) || ch == '_');
		if (valid) {
			out[j++] = (char)ch;
		} else if (j == 0 || out[j - 1] != '_') {
			out[j++] = '_';
		}
	}
	if (j == 0) {
		out[j++] = '_';
	}
	out[j] = 0;
	return out;
}

static bool dwarf_function_type_matches(Sdb *types, const char *name, const char *ret_type, RList/*<Variable*>*/ *variables, bool has_unspecified_parameters) {
	int argc;
	if (!r_type_func_exist (types, name)
		|| !r_type_func_args_count (types, name, &argc)
		|| has_unspecified_parameters != r_type_func_is_variadic (types, name, argc)) {
		return false;
	}
	const char *existing_ret = r_type_func_ret (types, name);
	if (!existing_ret || strcmp (existing_ret, ret_type)) {
		return false;
	}
	int expected_args = has_unspecified_parameters? 1: 0;
	RListIter *iter;
	Variable *var;
	r_list_foreach (variables, iter, var) {
		if (var->kind == VARIABLE_KIND_FORMAL_PARAMETER && var->type) {
			expected_args++;
		}
	}
	if (argc != expected_args) {
		return false;
	}
	int arg_index = 0;
	r_list_foreach (variables, iter, var) {
		if (var->kind != VARIABLE_KIND_FORMAL_PARAMETER || !var->type) {
			continue;
		}
		char *existing_type = r_type_func_args_type (types, name, arg_index++);
		const bool matches = existing_type && !strcmp (existing_type, var->type);
		free (existing_type);
		if (!matches) {
			return false;
		}
	}
	return true;
}

static char *dwarf_function_type_name(Context *ctx, const char *sname, const Function *dwarf_fcn, const char *ret_type, RList/*<Variable*>*/ *variables, bool has_unspecified_parameters) {
	R_RETURN_VAL_IF_FAIL (ctx && ctx->anal && sname && dwarf_fcn && ret_type && variables, NULL);
	Sdb *types = ctx->anal->sdb_types;
	const char *previous_name = sdb_const_getf (ctx->sdb, NULL, "fcn.%s.name", sname);
	const char *previous = sdb_const_getf (ctx->sdb, NULL, "fcn.%s.typed_name", sname);
	if (previous_name && !strcmp (previous_name, dwarf_fcn->name)
		&& previous && r_type_kind (types, previous) == R_TYPE_FUNCTION
		&& sdb_num_getf (ctx->sdb, NULL, "fcn.%s.addr", sname) == dwarf_fcn->addr) {
		return strdup (previous);
	}
	char *name = sanitize_c_identifier (dwarf_fcn->name);
	if (!name || !sdb_const_get (types, name, 0)
		|| dwarf_function_type_matches (types, name, ret_type,
			variables, has_unspecified_parameters)) {
		return name;
	}
	char *candidate = r_str_newf ("%s_%" PFMT64x, name, dwarf_fcn->addr);
	int suffix = 2;
	while (candidate && sdb_const_get (types, candidate, 0)
		&& !dwarf_function_type_matches (types, candidate, ret_type,
			variables, has_unspecified_parameters)) {
		free (candidate);
		candidate = r_str_newf ("%s_%" PFMT64x "_%d", name, dwarf_fcn->addr, suffix++);
	}
	free (name);
	return candidate;
}

static char *sdb_variable_data(const Variable *var) {
	if (!var || !var->location || !var->type) {
		return NULL;
	}
	switch (var->location->kind) {
	case LOCATION_BP:
		return r_str_newf ("b,%" PFMT64d ",%s", var->location->offset, var->type);
	case LOCATION_SP:
		return r_str_newf ("s,%" PFMT64d ",%s", var->location->offset, var->type);
	case LOCATION_CFA:
		return r_str_newf ("c,%" PFMT64d ",%s", var->location->offset, var->type);
	case LOCATION_GLOBAL:
		return r_str_newf ("g,%" PFMT64u ",%s", var->location->address, var->type);
	case LOCATION_REGISTER:
		return r_str_newf ("r,%s,%s", var->location->reg_name, var->type);
	default:
		break;
	}
	return NULL;
}

static bool import_dwarf_function_fallback(RAnal *anal, const char *typed_name, const char *ret_type, RList/*<Variable*>*/ *variables, bool has_unspecified_parameters) {
	R_RETURN_VAL_IF_FAIL (anal && typed_name && ret_type && variables, false);
	Sdb *types = anal->sdb_types;
	if (r_type_func_exist (types, typed_name)) {
		return true;
	}
	sdb_set (types, typed_name, "func", 0);

	sdb_setf (types, ret_type, 0, "func.%s.ret", typed_name);

	const char *default_cc = r_anal_cc_default (anal);
	sdb_setf (types, default_cc? default_cc: "cdecl", 0, "func.%s.cc", typed_name);

	RStrBuf argnames;
	r_strbuf_init (&argnames);
	int arg_index = 0;
	RListIter *iter;
	Variable *var;
	r_list_foreach (variables, iter, var) {
		if (var->kind != VARIABLE_KIND_FORMAL_PARAMETER || !var->type) {
			continue;
		}
		char *arg_name = var->name? strdup (var->name): r_str_newf ("arg%d", arg_index);
		char *arg_val = r_str_newf ("%s,%s", var->type, arg_name);
		sdb_setf (types, arg_val, 0, "func.%s.arg.%d", typed_name, arg_index);
		r_strbuf_appendf (&argnames, "%s%s", arg_index? ",": "", arg_name);
		free (arg_name);
		free (arg_val);
		arg_index++;
	}
	if (has_unspecified_parameters) {
		// canonical types.sdb.txt form: empty type, "..." as the name
		sdb_setf (types, ",...", 0, "func.%s.arg.%d", typed_name, arg_index);
		r_strbuf_appendf (&argnames, "%s...", arg_index? ",": "");
		arg_index++;
	}
	r_strf_buffer (16);
	sdb_setf (types, r_strf ("%d", arg_index), 0, "func.%s.args", typed_name);

	sdb_setf (types, r_strbuf_get (&argnames), 0, "func.%s", typed_name);
	r_strbuf_fini (&argnames);
	return true;
}

// names are pasted into C source for the type parser, only plain type spellings may get there
static bool is_c_spelling(const char *s) {
	return !s[strspn (s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_ *&[]:<>.")];
}

static void import_dwarf_function_type(Context *ctx, const char *sname, const char *typed_name, Function *dwarf_fcn, const char *ret_type, RList/*<Variable*>*/ *variables, bool has_unspecified_parameters) {
	R_RETURN_IF_FAIL (ctx && ctx->anal && sname && typed_name && dwarf_fcn && ret_type && variables);
	RAnal *anal = (RAnal *)ctx->anal;
	sdb_setf (ctx->sdb, typed_name, 0, "fcn.%s.typed_name", sname);

	RStrBuf args_buf;
	r_strbuf_init (&args_buf);
	RListIter *iter;
	Variable *var;
	bool is_c_decl = is_c_spelling (ret_type);
	r_list_foreach (variables, iter, var) {
		if (var->kind != VARIABLE_KIND_FORMAL_PARAMETER || !var->type) {
			continue;
		}
		const char *arg_name = var->name? var->name: "arg";
		is_c_decl = is_c_decl && is_c_spelling (var->type) && is_c_spelling (arg_name);
		r_strbuf_appendf (&args_buf, "%s %s,", var->type, arg_name);
	}
	if (has_unspecified_parameters) {
		r_strbuf_append (&args_buf, "...,");
	}
	if (args_buf.len > 0) {
		r_strbuf_slice (&args_buf, 0, args_buf.len - 1);
	}
	char *csig = r_str_newf ("%s %s(%s);", ret_type, typed_name, r_strbuf_get (&args_buf));
	sdb_setf (ctx->sdb, csig, 0, "fcn.%s.csig", sname);
	r_strbuf_fini (&args_buf);

	if (!sdb_const_get (anal->sdb_types, typed_name, 0)) {
		/* Only attempt C parsing for C-like languages.  Non-C languages
		   (Rust, Go, D, etc.) produce type names that are not valid C and
		   would choke the parser.  Use the fallback which writes the same
		   sdb entries directly. */
		const char *lang = ctx->lang;
		bool is_c_like = !lang || !strcmp (lang, "cxx") || !strcmp (lang, "objc");
		if (is_c_like && is_c_decl) {
			char *errmsg = NULL;
			if (!r_anal_import_c_decls (anal, csig, &errmsg) && errmsg) {
				R_LOG_DEBUG ("DWARF type import fallback for %s: %s", typed_name, errmsg);
			}
			free (errmsg);
		}
		if (!dwarf_function_type_matches (anal->sdb_types, typed_name,
				ret_type, variables, has_unspecified_parameters)) {
			/* The C importer can fail or normalize the declaration into a
			   different prototype. Replace only the function record; the
			   types it references stay registered. */
			r_anal_function_del_signature (anal, typed_name);
			import_dwarf_function_fallback (anal, typed_name, ret_type, variables, has_unspecified_parameters);
		}
	}
	if (dwarf_fcn->prototype_complete && dwarf_function_type_matches (anal->sdb_types,
			typed_name, ret_type, variables, has_unspecified_parameters)) {
		sdb_setf (anal->sdb_types, typed_name, 0, "fcnlink.%08" PFMT64x, dwarf_fcn->addr);
	}
	free (csig);
}

// the cc argslot tables describe integer slots only, so a float formal would be
// handed an integer register it never occupies, colliding with a located arg
static bool dwarf_type_is_fp(const char *type) {
	if (R_STR_ISEMPTY (type) || strchr (type, '*') || strchr (type, '[')) {
		return false;
	}
	while (r_str_startswith (type, "const ") || r_str_startswith (type, "volatile ")) {
		type = strchr (type, ' ') + 1;
	}
	return R_STR_CMP_ANY (type, "float", "double", "long double", "_Float16", "__float128",
		"f32", "f64", "float32", "float64", "complex64", "complex128");
}

/* Place a formal that carries no DW_AT_location (routine at -O2) in the
 * entry slot the calling convention assigns it, instead of dropping it. */
static char *dwarf_formal_convention_meta(Context *ctx, int argno, int argc, const char *type) {
	if (!ctx || !ctx->anal || argno < 0 || R_STR_ISEMPTY (type)) {
		return NULL;
	}
	if (dwarf_type_is_fp (type)) {
		return NULL;
	}
	RAnal *anal = (RAnal *)ctx->anal;
	const char *cc = r_anal_cc_default (anal);
	if (R_STR_ISEMPTY (cc)) {
		return NULL;
	}
	RAnalCCArgSlot slot = { 0 };
	if (!r_anal_cc_argslot (anal, cc, argno, argc, false, &slot)
		|| R_STR_ISEMPTY (slot.reg)) {
		return NULL;
	}
	return r_str_newf ("r,%s,%s", slot.reg, type);
}

// rustc can internalize a public item or export a private one. Keep access and linkage independent.
static void save_rust_attributes(Context *ctx, const Function *fcn) {
	Sdb *rust = sdb_ns (ctx->sdb, "rust", 1);
	if (fcn->access) {
		const char *access = fcn->access == DW_ACCESS_public? "public":
			fcn->access == DW_ACCESS_private? "private": "protected";
		sdb_setf (rust, access, 0, "0x%" PFMT64x ".access", fcn->addr);
	}
	if (fcn->has_external) {
		sdb_setf (rust, fcn->is_external? "1": "0", 0, "0x%" PFMT64x ".external", fcn->addr);
	}
	if (fcn->call_conv == DW_CC_nocall) {
		sdb_setf (rust, "1", 0, "0x%" PFMT64x ".nocall", fcn->addr);
	}
	ut32 attrs = (fcn->noreturn? R_ANAL_FCN_ATTR_NORETURN: 0)
		| (fcn->declared_inline? R_ANAL_FCN_ATTR_INLINE: 0)
		| (fcn->has_external && !fcn->is_external? R_ANAL_FCN_ATTR_STATIC: 0);
	if (attrs) {
		char *letters = r_anal_function_attrs_tostring (attrs, false);
		sdb_setf (rust, letters, 0, "0x%" PFMT64x ".attrs", fcn->addr);
		free (letters);
	}
}

static void sdb_save_dwarf_function(Context *ctx, Function *dwarf_fcn, const char *ret_type, RList/*<Variable*>*/ *variables, bool has_unspecified_parameters) {
	Sdb *sdb = ctx->sdb;
	const char *real_name = dwarf_fcn->name;
	char *sname = r_str_sanitize_sdb_key (real_name);
	if (!sname) {
		return;
	}
	if (ctx->lang && !strcmp (ctx->lang, "rust")) {
		save_rust_attributes (ctx, dwarf_fcn);
	}
	char *typed_name = dwarf_function_type_name (ctx, sname, dwarf_fcn,
		ret_type, variables, has_unspecified_parameters);
	sdb_set (sdb, sname, "fcn", 0);

	char *addr_val = r_str_newf ("0x%" PFMT64x, dwarf_fcn->addr);

	sdb_setf (sdb, addr_val, 0, "fcn.%s.addr", sname);
	free (addr_val);

	/* so we can have name without sanitization */
	sdb_setf (sdb, real_name, 0, "fcn.%s.name", sname);

	sdb_setf (sdb, dwarf_fcn->signature, 0, "fcn.%s.sig", sname);
	if (dwarf_fcn->is_clone) {
		sdb_setf (sdb, "1", 0, "fcn.%s.clone", sname);
	}

	RStrBuf vars_buf;
	RStrBuf args_buf;
	r_strbuf_init (&vars_buf);
	r_strbuf_init (&args_buf);
	// the abi position of a formal counts every parameter the caller passes,
	// while arg_index below must stay dense: apply_debug_info stops reading at
	// the first missing fcn.%s.arg.%d key. a skipped formal separates the two
	int formal_count = 0;
	{
		RListIter *count_iter;
		Variable *count_var;
		r_list_foreach (variables, count_iter, count_var) {
			if (count_var->kind == VARIABLE_KIND_FORMAL_PARAMETER
				&& !count_var->is_result) {
				formal_count++;
			}
		}
	}
	int arg_index = 0;
	int formal_index = 0;
	RListIter *iter;
	Variable *var;
	// names in use mapped to the next suffix to try when they repeat
	HtPP *taken = ht_pp_new0 ();
	r_list_foreach (variables, iter, var) {
		if (var->name && var->kind == VARIABLE_KIND_FORMAL_PARAMETER) {
			ht_pp_insert (taken, var->name, (void *)(size_t)1);
		}
	}
	r_list_foreach (variables, iter, var) {
		const bool is_formal = var->kind == VARIABLE_KIND_FORMAL_PARAMETER
			&& !var->is_result;
		const int argno = formal_index;
		if (is_formal) {
			formal_index++;
		}
		char *meta = sdb_variable_data (var);
		if (!meta && is_formal && !var->location && !var->no_convention) {
			meta = dwarf_formal_convention_meta (ctx, argno, formal_count, var->type);
		}
		if (!meta || !var->name) {
			free (meta);
			continue;
		}
		if (var->kind == VARIABLE_KIND_FORMAL_PARAMETER) {
			char *arg_val = r_str_newf ("%s,%s", var->name, meta);
			sdb_setf (sdb, arg_val, 0, "fcn.%s.arg.%d", sname, arg_index);
			r_strbuf_appendf (&args_buf, "%s,", var->name);
			free (arg_val);
			arg_index++;
		} else if (var->kind == VARIABLE_KIND_LOCAL) {
			// the function has one namespace while DWARF scopes each inlined
			// call and lexical block, so a local that repeats a name is numbered
			// resume from the last suffix tried to avoid quadratic rescans
			size_t n = (size_t)ht_pp_find (taken, var->name, NULL);
			if (n > 0) {
				char *numbered = NULL;
				do {
					free (numbered);
					numbered = r_str_newf ("%s_%d", var->name, (int)n++);
				} while (ht_pp_find (taken, numbered, NULL));
				ht_pp_update (taken, var->name, (void *)n);
				free (var->name);
				var->name = numbered;
			}
			ht_pp_insert (taken, var->name, (void *)(size_t)1);
			sdb_setf (sdb, meta, 0, "fcn.%s.var.%s", sname, var->name);
			r_strbuf_appendf (&vars_buf, "%s,", var->name);
		}
		free (meta);
	}
	ht_pp_free (taken);
	if (vars_buf.len > 0) {
		r_strbuf_slice (&vars_buf, 0, vars_buf.len - 1);
	}
	if (args_buf.len > 0) {
		r_strbuf_slice (&args_buf, 0, args_buf.len - 1);
	}
	sdb_setf (sdb, r_strbuf_get (&vars_buf), 0, "fcn.%s.vars", sname);
	sdb_setf (sdb, r_strbuf_get (&args_buf), 0, "fcn.%s.args", sname);
	r_strbuf_fini (&vars_buf);
	r_strbuf_fini (&args_buf);
	if (typed_name) {
		import_dwarf_function_type (ctx, sname, typed_name, dwarf_fcn, ret_type, variables, has_unspecified_parameters);
	}
	free (typed_name);
	free (sname);
}

// gcc names a clone <name>.isra.N or, when a formal became a constant, <name>.constprop.N
static const char *clone_symbol_name(const RAnal *anal, ut64 addr, bool has_const_formal) {
	RBin *bin = anal->binb.bin;
	if (!bin || !anal->binb.get_symbol_at) {
		return NULL;
	}
	RIOBind *iob = &bin->iob;
	if (iob->io && !iob->io->va) {
		// DWARF addresses stay virtual, but the symbol lookup follows io.va.
		RBinObject *obj = bin->cur? bin->cur->bo: NULL;
		if (!obj || !anal->binb.get_vsect_at) {
			return NULL;
		}
		RBinSection *section = anal->binb.get_vsect_at (bin, addr);
		if (!section) {
			return NULL;
		}
		addr = section->paddr + (addr - section->vaddr - (ut64)obj->baddr_shift);
	}
	RBinSymbol *sym = anal->binb.get_symbol_at (bin, addr);
	if (!sym || !sym->name) {
		return NULL;
	}
	const char *name = sym->name->name? sym->name->name: sym->name->oname;
	if (!name) {
		return NULL;
	}
	if (strstr (name, ".isra.") || (has_const_formal && strstr (name, ".constprop."))) {
		return name;
	}
	return NULL;
}

// Read a declaration before its concrete instance so explicit false flags win.
static void read_rust_attributes(Context *ctx, Function *fcn, const RBinDwarfCompUnit *unit, const RBinDwarfDie *die, int depth) {
	const RBinDwarfAttrValue *ref = r_bin_dwarf_die_find_attr (unit, die, DW_AT_abstract_origin);
	if (!ref) {
		ref = r_bin_dwarf_die_find_attr (unit, die, DW_AT_specification);
	}
	if (ref && ref->kind == DW_AT_KIND_REFERENCE && depth < 8) {
		RBinDwarfCompUnit *origin_unit;
		const RBinDwarfDie *origin = r_bin_dwarf_find_die (ctx->info, ref->reference, &origin_unit);
		if (origin && origin != die && origin->tag == DW_TAG_subprogram) {
			read_rust_attributes (ctx, fcn, origin_unit, origin, depth + 1);
		}
	}
	const RBinDwarfAttrValue *val;
	R_BIN_DWARF_DIE_FOREACH_ATTR (unit, die, val) {
		switch (val->attr_name) {
		case DW_AT_accessibility:
			if (val->kind == DW_AT_KIND_CONSTANT && val->uconstant >= DW_ACCESS_public && val->uconstant <= DW_ACCESS_private) {
				fcn->access = val->uconstant;
			}
			break;
		case DW_AT_external:
			fcn->has_external = val->kind == DW_AT_KIND_FLAG;
			fcn->is_external = fcn->has_external && val->flag;
			break;
		case DW_AT_noreturn:
			fcn->noreturn = val->kind == DW_AT_KIND_FLAG && val->flag;
			break;
		case DW_AT_inline:
			fcn->declared_inline = val->kind == DW_AT_KIND_CONSTANT &&
				(val->uconstant == DW_INL_declared_not_inlined || val->uconstant == DW_INL_declared_inlined);
			break;
		case DW_AT_calling_convention:
			if (val->kind == DW_AT_KIND_CONSTANT) {
				fcn->call_conv = val->uconstant;
			}
			break;
		}
	}
}

static void parse_function(Context *ctx, ut64 idx) {
	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return;
	}

	Function fcn = {0};
	bool has_linkage_name = false;
	bool get_linkage_name = prefer_linkage_name (ctx->lang);
	bool has_ranges = false;
	bool has_ret_type = false;
	bool has_origin = false;
	ut64 low_pc = 0;
	ut64 high_pc = 0;
	ut64 high_pc_delta = 0;
	size_t address_count = 0;
	RStrBuf ret_type;
	r_strbuf_init (&ret_type);
	if (r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_declaration)) {
		return; /* just declaration skip */
	}
	RBinDwarfAttrValue *val;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, val) {
		switch (val->attr_name) {
		case DW_AT_name:
			if ((!get_linkage_name || !has_linkage_name) && val->kind == DW_AT_KIND_STRING) {
				fcn.name = val->string.content;
			}
			break;
		case DW_AT_linkage_name:
		case DW_AT_MIPS_linkage_name:
			if (val->kind == DW_AT_KIND_STRING) {
				fcn.name = val->string.content;
				has_linkage_name = true;
			}
			break;
		case DW_AT_low_pc:
			low_pc = val->address;
			// fallthrough
		case DW_AT_entry_pc:
			fcn.addr = val->address;
			address_count++;
			break;
		case DW_AT_abstract_origin:
		{
			has_origin = true;
			RStrBuf origin_type;
			r_strbuf_init (&origin_type);
			const char *origin_name = NULL;
			RBinDwarfCompUnit *origin_unit;
			RBinDwarfDie *origin_die = r_bin_dwarf_find_die (ctx->info, val->reference, &origin_unit);
			if (origin_die) {
				record_cxx_variant (ctx, die, origin_unit, origin_die);
			}
			has_ret_type |= origin_die && !!r_bin_dwarf_die_find_attr (origin_unit, origin_die, DW_AT_type);
			parse_abstract_origin (ctx, val->reference, &origin_type, &origin_name);
			if (!fcn.name) {
				fcn.name = origin_name;
			}
			if (!ret_type.len && origin_type.len) {
				r_strbuf_append (&ret_type, r_strbuf_get (&origin_type));
			}
			r_strbuf_fini (&origin_type);
			break;
		}
		case DW_AT_specification: /* reference to declaration DIE with more info */
		{
			RBinDwarfCompUnit *spec_unit;
			RBinDwarfDie *spec_die = r_bin_dwarf_find_die (ctx->info, val->reference, &spec_unit);
			if (spec_die) {
				record_cxx_variant (ctx, die, spec_unit, spec_die);
				fcn.name = get_specification_die_name (spec_unit, spec_die);
				has_ret_type |= !!r_bin_dwarf_die_find_attr (spec_unit, spec_die, DW_AT_type);
				get_spec_die_type (ctx, spec_unit, spec_die, &ret_type);
			}
			break;
		}
		case DW_AT_type:
			has_ret_type = true;
			parse_type (ctx, val->reference, &ret_type, NULL);
			break;
		case DW_AT_virtuality:
			fcn.is_method = true; /* method specific attr */
			fcn.is_virtual = true;
			break;
		case DW_AT_object_pointer:
			fcn.is_method = true;
			break;
		case DW_AT_vtable_elem_location:
			fcn.is_method = true;
			fcn.vtable_addr = 0; /* TODO we might use this information */
			break;
		case DW_AT_trampoline:
			fcn.is_trampoline = true;
			break;
		case DW_AT_ranges:
			has_ranges = true;
			break;
		case DW_AT_high_pc:
			if (val->kind == DW_AT_KIND_ADDRESS) {
				high_pc = val->address;
			} else if (val->kind == DW_AT_KIND_CONSTANT) {
				high_pc_delta = val->uconstant;
			}
			break;
		default:
			break;
		}
	}

	if (!fcn.name || !fcn.addr) { /* we need a name, faddr */
		goto cleanup;
	}

	if (ctx->lang && !strcmp (ctx->lang, "rust")) {
		read_rust_attributes (ctx, &fcn, ctx->unit, die, 0);
	}

	RStrBuf args;
	r_strbuf_init (&args);
	/* TODO do the same for arguments in future so we can use their location */
	RList/*<Variable*>*/  *variables = r_list_new ();
	if (!variables) {
		goto cleanup;
	}
	bool has_unspecified_parameters = false;
	if (!low_pc) {
		low_pc = fcn.addr;
	}
	if (high_pc_delta && r_add_overflow (low_pc, high_pc_delta, &high_pc)) {
		high_pc = 0;
	}
	ctx->scope_lo = low_pc;
	ctx->scope_hi = high_pc? high_pc: UT64_MAX;
	bool has_const_formal = false;
	bool formals_complete = parse_function_args_and_vars (ctx, idx, &args, variables, &has_unspecified_parameters, &fcn.is_clone, &has_const_formal);
	const char *clone_name = has_origin? clone_symbol_name (ctx->anal, fcn.addr, has_const_formal): NULL;
	if (clone_name) {
		fcn.is_clone = true;
		fcn.name = clone_name;
	}
	ctx->scope_lo = 0;
	ctx->scope_hi = UT64_MAX;
	fcn.prototype_complete = address_count == 1 && !has_ranges && formals_complete && !fcn.is_clone;

	if (ret_type.len == 0) { /* DW_AT_type is omitted in case of `void` ret type */
		if (has_ret_type) {
			R_LOG_WARN ("Failed to parse DWARF return type for %s at 0x%" PFMT64x, fcn.name, fcn.addr);
		}
		fcn.prototype_complete &= !has_ret_type;
		r_strbuf_append (&ret_type, "void");
	}

	char *demangled_name = NULL;
	if (ctx->anal->binb.demangle) {
		const char *mangled_name = fcn.name;
		demangled_name = ctx->anal->binb.demangle (NULL, ctx->lang, mangled_name, fcn.addr, false);
		if (demangled_name) {
			fcn.name = demangled_name;
		}
	}
	fcn.signature = r_str_newf ("%s %s(%s);", r_strbuf_get (&ret_type), fcn.name, r_strbuf_get (&args));
	sdb_save_dwarf_function (ctx, &fcn, r_strbuf_get (&ret_type), variables, has_unspecified_parameters);

	/* Free the demangled name and signature */
	free (demangled_name);
	free (fcn.signature);

	RListIter *iter;
	Variable *var;
	r_list_foreach (variables, iter, var) {
		variable_free (var);
	}
	r_list_free (variables);
	r_strbuf_fini (&args);
cleanup:
	r_strbuf_fini (&ret_type);
}

/**
 * @brief Get's language from comp unit for demangling
 *
 * @param die
 * @return char* string literal language represantation for demangling BinDemangle
 */
static const char *parse_comp_unit_lang(const RBinDwarfCompUnit *cu, const RBinDwarfDie *die) {
	RBinDwarfAttrValue *val = r_bin_dwarf_die_find_attr (cu, die, DW_AT_language);
	const char *lang = "cxx"; // default fallback
	if (!val) {
		/* What to do now, it should have  one?, just assume C++ */
		return lang;
	}
	R_WARN_IF_FAIL (val->kind == DW_AT_KIND_CONSTANT);

	switch (val->uconstant) {
	case DW_LANG_Java:
		return "java";
	case DW_LANG_ObjC:
	/* subideal, TODO research if dwarf gives me enough info to properly separate C++ and ObjC mangling */
	case DW_LANG_ObjC_plus_plus:
		return "objc";
	case DW_LANG_D:
		return "dlang";
	case DW_LANG_Go:
		return "go";
	case DW_LANG_Rust:
		return "rust";
	case DW_LANG_C_plus_plus:
	case DW_LANG_C_plus_plus_14:
	/* no demangling available */
	case DW_LANG_Ada83:
	case DW_LANG_Cobol74:
	case DW_LANG_Cobol85:
	case DW_LANG_Fortran77:
	case DW_LANG_Fortran90:
	case DW_LANG_Pascal83:
	case DW_LANG_Modula2:
	case DW_LANG_Ada95:
	case DW_LANG_Fortran95:
	case DW_LANG_PLI:
	case DW_LANG_Python:
	case DW_LANG_Swift:
	case DW_LANG_Julia:
	case DW_LANG_Dylan:
	case DW_LANG_Fortran03:
	case DW_LANG_Fortran08:
	case DW_LANG_UPC:
	case DW_LANG_C:
	case DW_LANG_C89:
	case DW_LANG_C99:
	case DW_LANG_C11:
	default:
		return lang;
	}
	return lang;
}

static void parse_global_variable(Context *ctx, const RBinDwarfDie *die) {
	const RBinDwarfAttrValue *location_attr = r_bin_dwarf_die_find_attr (ctx->unit, die, DW_AT_location);
	if (!location_attr || (location_attr->kind != DW_AT_KIND_ADDRESS
		&& (location_attr->kind != DW_AT_KIND_BLOCK || !location_attr->block.data
			|| location_attr->block.length != 1 + ctx->anal->config->bits / 8
			|| location_attr->block.data[0] != DW_OP_addr))) {
		return;
	}
	VariableLocation *location = parse_dwarf_location (ctx, location_attr, NULL, false, false);
	if (!location || location->kind != LOCATION_GLOBAL) {
		free (location);
		return;
	}
	const char *name = NULL;
	RStrBuf type;
	r_strbuf_init (&type);
	const RBinDwarfAttrValue *value;
	R_BIN_DWARF_DIE_FOREACH_ATTR (ctx->unit, die, value) {
		switch (value->attr_name) {
		case DW_AT_name:
			if (value->kind == DW_AT_KIND_STRING) {
				name = value->string.content;
			}
			break;
		case DW_AT_type:
			parse_type (ctx, value->reference, &type, NULL);
			break;
		case DW_AT_specification:
		case DW_AT_abstract_origin:
			parse_abstract_origin (ctx, value->reference, &type, &name);
			break;
		default:
			break;
		}
	}
	if (name && type.len) {
		sdb_setf (ctx->sdb, "global", 0, "global.0x%" PFMT64x, location->address);
		sdb_setf (ctx->sdb, name, 0, "global.0x%" PFMT64x ".name", location->address);
		sdb_setf (ctx->sdb, r_strbuf_get (&type), 0, "global.0x%" PFMT64x ".type", location->address);
	}
	r_strbuf_fini (&type);
	free (location);
}

/**
 * @brief Delegates DIE to it's proper parsing method
 *
 * @param ctx
 * @param idx index of the current entry
 */
static void parse_type_entry(Context *ctx, ut64 idx) {
	R_RETURN_IF_FAIL (ctx);

	const RBinDwarfDie *die = &ctx->all_dies[idx];
	if (!die->attr_count) {
		return;
	}
	switch (die->tag) {
	case DW_TAG_structure_type:
	case DW_TAG_union_type:
	case DW_TAG_class_type:
		parse_structure_type (ctx, idx);
		break;
	case DW_TAG_enumeration_type:
		parse_enum_type (ctx, idx);
		break;
	case DW_TAG_typedef:
		parse_typedef (ctx, idx);
		break;
	case DW_TAG_base_type:
		parse_atomic_type (ctx, idx);
		break;
	case DW_TAG_subprogram:
		parse_function (ctx, idx);
		break;
	case DW_TAG_variable:
		parse_global_variable (ctx, die);
		break;
	case DW_TAG_compile_unit:
		/* used for name demangling */
		ctx->lang = parse_comp_unit_lang (ctx->unit, die);
	default:
		break;
	}
}

/**
 * @brief Parses type and function information out of DWARF entries
 *        and stores them to the sdb for further use
 *
 * @param anal
 * @param ctx
 */
R_API void r_anal_dwarf_process_info(const RAnal *anal, RAnalDwarfContext *ctx) {
	R_RETURN_IF_FAIL (ctx && anal);
	Sdb *dwarf_sdb = sdb_ns (anal->sdb, "dwarf", 1);
	sdb_unset_like (anal->sdb_types, "fcnlink.*");

	const RBinDwarfDebugInfo *info = ctx->info;
	const RBinDwarfCompUnit *unit;
	RArena *arena = r_arena_new ();
	HtUP *types = ht_up_new0 ();
	HtUP *siblings = ht_up_new (NULL, free_siblings_kv, NULL);
	HtUP *picks = ht_up_new0 ();
	RBin *bin = anal->binb.bin;
	RBinFile *bf = bin? bin->cur: NULL;
	R_VEC_FOREACH (info->comp_units, unit) {
		Context dw_context = { // context per unit?
			.anal = anal,
			.all_dies = unit->dies->_start,
			.count = RVecDwarfDie_length(unit->dies),
			.info = info,
			.sdb = dwarf_sdb,
			.locations = ctx->loc,
			.loclists = ctx->loclists,
			.loclist_foreach = ctx->loclist_foreach,
			.unit = unit,
			.scope_hi = UT64_MAX,
			.lang = NULL,
			.arena = arena,
			.types = types,
			.cxx_methods = bf && bf->sdb && is_cxx_unit (unit)? sdb_ns (bf->sdb, "dwarf.cxx", 1): NULL,
			.siblings = siblings,
			.picks = picks
		};
		R_VEC_FOREACH_I (unit->dies, j) {
			parse_type_entry (&dw_context, j);
		}
	}
	ht_up_free (types);
	ht_up_free (siblings);
	ht_up_free (picks);
	r_arena_free (arena);
}

bool filter_sdb_function_names(void *user, const char *k, const char *v) {
	(void) user;
	(void) k;
	return !strcmp (v, "fcn");
}

static bool remove_inferred_global(RFlagItem *flag, void *user) {
	RAnal *anal = user;
	if (flag->space && !strcmp (flag->space->name, "globals")) {
		r_strf_var (key, 64, "global.inferred.0x%" PFMT64x, flag->addr);
		const char *inferred = sdb_const_get (anal->sdb, key, NULL);
		const char *type = r_anal_global_get_type (anal, flag->addr);
		if (inferred && type && !strcmp (inferred, type)) {
			r_anal_global_del (anal, flag->addr);
		}
	}
	return true;
}

static bool integrate_dwarf_global(RAnal *anal, ut64 addr, const char *name, const char *type) {
	RFlagItem *global = r_anal_global_get (anal, addr);
	char *global_name = global? strdup (global->name): r_str_newf ("global.%s", name);
	if (!global_name) {
		return false;
	}
	r_name_filter (global_name, -1);
	RFlagItem *existing = r_flag_get (anal->flb.f, global_name);
	if (existing && existing->addr != addr) {
		char *unique_name = r_str_newf ("%s.0x%" PFMT64x, global_name, addr);
		free (global_name);
		global_name = unique_name;
	}
	bool added = global? r_anal_global_retype (anal, addr, type)
		: global_name && r_anal_global_add (anal, addr - anal->flb.f->base, type, global_name);
	if (added) {
		global = r_anal_global_get (anal, addr);
		r_flag_item_set_realname (anal->flb.f, global, name);
		ut64 end;
		if (!r_add_overflow (addr, global->size, &end)) {
			r_flag_foreach_range (anal->flb.f, addr + 1, end, remove_inferred_global, anal);
		}
	}
	free (global_name);
	return added;
}

static bool filter_sdb_global_names(void *user, const char *key, const char *value) {
	return !strcmp (value, "global") && r_str_startswith (key, "global.0x");
}

static bool integrate_dwarf_var(RAnal *anal, RFlag *flags, RAnalFunction *fcn, const char *var_name, char *var_data, bool is_arg) {
	R_RETURN_VAL_IF_FAIL (anal && flags && var_name && var_data, false);
	char *extra = NULL;
	char *kind = sdb_anext (var_data, &extra);
	char *type = NULL;
	extra = sdb_anext (extra, &type);
	if (!kind || !extra || !type || !*kind) {
		return false;
	}
	st64 offset = 0;
	if (*kind != 'r') {
		offset = strtol (extra, NULL, 10);
	}
	if (*kind == 'g') {
		return integrate_dwarf_global (anal, strtoull (extra, NULL, 10), var_name, type);
	}
	if (!fcn) {
		return false;
	}
	if (*kind == 's') {
		r_anal_function_set_var (fcn, offset - fcn->maxstack, *kind, type, 4, is_arg, var_name);
		return true;
	}
	if (*kind == 'c') {
		// the CFA sits one return slot above the entry stack pointer, which is where stack deltas count from
		const int delta = offset + r_anal_cc_raslot (anal, r_anal_cc_wordsize (anal, fcn->callconv));
		// a slot recovery already named keeps its kind so the declaration takes it over instead of doubling it
		RAnalVar *found = r_anal_function_get_var (fcn, R_ANAL_VAR_KIND_BPV, delta);
		if (!found) {
			found = r_anal_function_get_var (fcn, R_ANAL_VAR_KIND_SPV, delta);
		}
		const char frame_kind = fcn->bp_off? R_ANAL_VAR_KIND_BPV: R_ANAL_VAR_KIND_SPV;
		r_anal_function_set_var (fcn, delta, found? found->kind: frame_kind, type, 4, is_arg, var_name);
		return true;
	}
	if (*kind == 'r') {
		RRegItem *ri = r_reg_get (anal->reg, extra, -1);
		if (!ri) {
			return false;
		}
		r_anal_function_set_var (fcn, ri->index, *kind, type, 4, is_arg, var_name);
		r_unref (ri);
		return true;
	}
	r_anal_function_set_var (fcn, offset - fcn->bp_off, *kind, type, 4, is_arg, var_name);
	return true;
}

/**
 * @brief Use parsed DWARF function info from Sdb in the anal functions
 *  XXX right now we only save parsed name and variables, we can't use signature now
 *  XXX refactor to be more readable
 * @param anal
 * @param dwarf_sdb
 */
R_API void r_anal_dwarf_integrate_functions(RAnal *anal, RFlag *flags, Sdb *dwarf_sdb) {
	R_RETURN_IF_FAIL (anal && flags && dwarf_sdb);
	SdbListIter *it;
	SdbKv *kv;
	SdbList *globals = sdb_foreach_list_filter (dwarf_sdb, filter_sdb_global_names, false);
	ls_foreach (globals, it, kv) {
		const char *key = kv->base.key;
		const char *name = sdb_const_getf (dwarf_sdb, NULL, "%s.name", key);
		const char *type = sdb_const_getf (dwarf_sdb, NULL, "%s.type", key);
		if (name && type) {
			integrate_dwarf_global (anal, r_num_get (NULL, key + 7), name, type);
		}
	}
	ls_free (globals);

	Sdb *rust = sdb_ns (dwarf_sdb, "rust", 0);
	/* get all entries with value == func */
	SdbList *sdb_list = sdb_foreach_list_filter (dwarf_sdb, filter_sdb_function_names, false);
	/* iterate all function entries */
	ls_foreach (sdb_list, it, kv) {
		char *func_sname = kv->base.key;

		ut64 faddr = sdb_num_getf (dwarf_sdb, NULL, "fcn.%s.addr", func_sname);

		/* if the function is analyzed so we can edit */
		RAnalFunction *fcn = r_anal_get_function_at (anal, faddr);
		if (fcn) {
			const char *letters = rust? sdb_const_getf (rust, NULL, "0x%" PFMT64x ".attrs", faddr): NULL;
			ut32 attrs;
			if (letters && r_anal_function_attrs_fromstring (letters, &attrs)) {
				r_anal_function_set_attr (fcn, attrs, true);
			}
			/* prepend dwarf debug info stuff with dbg. */
			const char *value = sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.name", func_sname);
			// a clone keeps its symbol name so the origin's prototype is not looked up for it
			if (value && !sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.clone", func_sname)) {
				char *dwf_name = r_str_newf ("dbg.%s", value);
				(void)r_ref (fcn);
				r_anal_function_rename (fcn, dwf_name);
				const bool registered = r_anal_function_is_registered (fcn);
				r_unref (fcn);
				if (!registered) {
					fcn = NULL;
				}
				free (dwf_name);
			}
			value = sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.sig", func_sname);
			if (fcn && value) {
				/* Apply signature as a comment at a function address */
				r_meta_set_string (anal, R_META_TYPE_COMMENT, faddr, value);
			}
		}
		int arg_index;
		for (arg_index = 0; ; arg_index++) {
			const char *value = sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.arg.%d", func_sname, arg_index);
			char *arg_data = value? strdup (value): NULL;
			if (!arg_data) {
				break;
			}
			char *meta = NULL;
			char *arg_name = sdb_anext (arg_data, &meta);
			if (meta && R_STR_ISNOTEMPTY (arg_name)) {
				(void)integrate_dwarf_var (anal, flags, fcn, arg_name, meta, true);
			}
			free (arg_data);
		}
		const char *value = sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.vars", func_sname);
		char *vars = value? strdup (value): NULL;
		char *var_name;
		sdb_aforeach (var_name, vars) {
			value = sdb_const_getf (dwarf_sdb, NULL, "fcn.%s.var.%s", func_sname, var_name);
			char *var_data = value? strdup (value): NULL;
			if (var_data) {
				(void)integrate_dwarf_var (anal, flags, fcn, var_name, var_data, false);
			}
			free (var_data);
			sdb_aforeach_next (var_name);
		}
		free (vars);
	}
	ls_free (sdb_list);
}
