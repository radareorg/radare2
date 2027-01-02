/* radare - LGPL - Copyright 2010-2026 - nibble, alvaro, pancake */

#define R_LOG_ORIGIN "fcn"

#include <r_anal.h>
#include <r_anal_priv.h>
#include <r_core.h>
#include <r_vec.h>
#include "signature_priv.h"

#define JTDBG 0
#define READ_AHEAD 1
#define SDB_KEY_BB "bb.0x%"PFMT64x ".0x%"PFMT64x
// XXX must be configurable by the user
#define JMPTBL_LEA_SEARCH_SZ 64
#define JMPTBL_MAXFCNSIZE 4096
#define R_ANAL_MAX_INCSTACK (1024 * 1024)
#define R_ANAL_MAX_CALLPOP 8096
#define BB_ALIGN 0x10
#define MAX_SCAN_SIZE 0x7ffffff

#define FIX_JMP_FWD 0

// 64KB max size
// 256KB max function size
#define MAX_FCN_SIZE (1024 * 256)

// Tail called functions walked nested on the stack, about 4KB each
#define MAX_TAILCALL_DEPTH 32
#define MAX_CHAIN_HOPS 8

// Max NOP count to stop analysis
#define MAX_NOP_PREFIX_CNT 1024

#define DB a->sdb_fcns
#define EXISTS(x, ...) (snprintf (key, sizeof (key) - 1, (x), ## __VA_ARGS__), sdb_exists (DB, key))
#define SETKEY(x, ...) snprintf (key, sizeof (key) - 1, x, ## __VA_ARGS__);

R_API const char *r_anal_functiontype_tostring(int type) {
	switch (type) {
	case R_ANAL_FCN_TYPE_NULL: return "null";
	case R_ANAL_FCN_TYPE_FCN: return "fcn";
	case R_ANAL_FCN_TYPE_LOC: return "loc";
	case R_ANAL_FCN_TYPE_SYM: return "sym";
	case R_ANAL_FCN_TYPE_IMP: return "imp";
	case R_ANAL_FCN_TYPE_INT: return "int"; // interrupt
	case R_ANAL_FCN_TYPE_ROOT: return "root";
	}
	return "unk";
}

typedef struct {
	ut8 cache[1024];
	ut64 cache_addr;
	int cache_size;
} ReadAhead;

// TODO: move into io :?
static int read_ahead(ReadAhead *ra, RAnal *anal, ut64 addr, ut8 *buf, int len) {
	if (len < 1) {
		return -1;
	}
	bool is_cached = false;
#if READ_AHEAD
	if (ra->cache_addr != UT64_MAX && addr >= ra->cache_addr) {
		const ut64 delta = addr - ra->cache_addr;
		is_cached = delta < ra->cache_size && len <= ra->cache_size - delta;
	}
#endif
	if (!is_cached) {
		if (len > sizeof (ra->cache)) {
			len = sizeof (ra->cache);
		}
		const int cache_size = anal->iob.read_at (anal->iob.io, addr, ra->cache, sizeof (ra->cache));
		if (cache_size < 1) {
			ra->cache_addr = UT64_MAX;
			ra->cache_size = 0;
			return cache_size;
		}
		ra->cache_addr = addr;
		ra->cache_size = cache_size;
	}
	int delta = addr - ra->cache_addr;
	int length = ra->cache_size - delta;
	const int nread = R_MIN (len, length);
	memcpy (buf, ra->cache + delta, nread);
	return nread;
}

static bool cond_is_inverse(RAnalCondType a, RAnalCondType b) {
	return (a == R_ANAL_CONDTYPE_EQ && b == R_ANAL_CONDTYPE_NE)
		|| (a == R_ANAL_CONDTYPE_NE && b == R_ANAL_CONDTYPE_EQ);
}

static void fcn_stack_delta(RAnalFunction *fcn, RAnalBlock *bb, st64 delta) {
	if (fcn->stack != INT_MAX && R_ABS (delta) < R_ANAL_MAX_INCSTACK) {
		fcn->stack += delta;
		if (fcn->stack > fcn->maxstack) {
			fcn->maxstack = fcn->stack;
		}
	}
	if (bb->stackptr != INT_MAX) {
		bb->stackptr += delta;
	}
}

// The function's calling convention. A bare "dyncc" is resolved when the
// convention is assigned (r_anal_function_set_callconv), so this only reads.
R_API const char *r_anal_function_cc(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, NULL);
	return fcn->callconv;
}

static int fcn_type_stack_pop(RAnal *anal, const char *cc, const char *callee, int bits) {
	if (!callee) {
		return 0;
	}
	int argc;
	if (!r_type_func_args_count (anal->sdb_types, callee, &argc) || argc < 1) {
		return 0;
	}
	const int word = R_MAX (1, bits / 8);
	int pop = 0;
	int i;
	for (i = 0; i < argc; i++) {
		const char *loc = r_anal_cc_argloc (anal, cc, i, 0, argc);
		if (!loc || *loc != '^') {
			continue;
		}
		char *type = r_type_func_args_type (anal->sdb_types, callee, i);
		ut64 bitsize = type? r_anal_type_bitsize (anal, type): 0;
		free (type);
		ut64 slot = bitsize? R_ROUND (R_MAX (bitsize, 8), 8) / 8: word;
		slot = R_ROUND (slot, word);
		if (slot > ST32_MAX || pop > ST32_MAX - (int)slot) {
			return 0;
		}
		pop += (int)slot;
	}
	return pop;
}

static char *fcn_call_type(RAnal *anal, RAnalOp *op, RAnalFunction **callee) {
	ut64 offset = op->jump != UT64_MAX? op->jump: op->ptr;
	if (offset == UT64_MAX) {
		const char *type = r_anal_call_type_at (anal, op->addr);
		return type? strdup (type): NULL;
	}
	*callee = r_anal_get_function_at (anal, offset);
	if (*callee) {
		return r_type_func_guess (anal->sdb_types, (*callee)->name);
	}
	RFlagItem *flag = NULL;
	RCore *core = anal->coreb.core;
	if (core && core->flags) {
		flag = r_flag_get_by_spaces (core->flags, false, offset, R_FLAGS_FS_IMPORTS, NULL);
	}
	if (!flag && anal->flb.f) {
		flag = r_flag_get_by_spaces (anal->flb.f, false, offset, R_FLAGS_FS_IMPORTS, NULL);
	}
	return flag? r_type_func_guess (anal->sdb_types, flag->name): NULL;
}

R_IPI const char *r_anal_call_type_at(RAnal *anal, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal && anal->sdb_types, NULL);
	return sdb_const_getf (anal->sdb_types, NULL,
		"calllink.%08" PFMT64x, addr);
}

R_IPI void r_anal_call_type_set(RAnal *anal, ut64 addr, const char *type) {
	R_RETURN_IF_FAIL (anal && anal->sdb_types);
	if (R_STR_ISNOTEMPTY (type)) {
		sdb_setf (anal->sdb_types, type, 0,
			"calllink.%08" PFMT64x, addr);
	} else {
		char key[64];
		snprintf (key, sizeof (key),
			"calllink.%08" PFMT64x, addr);
		sdb_unset (anal->sdb_types, key, 0);
	}
}

static const char *fcn_call_convention(RAnal *anal, RAnalOp *op, RAnalFunction **callee, char **callee_type) {
	*callee = NULL;
	*callee_type = fcn_call_type (anal, op, callee);
	const char *type_cc = *callee_type? r_anal_cc_func (anal, *callee_type): NULL;
	const char *cc = *callee? r_anal_function_cc (*callee): type_cc;
	const char *defcc = r_anal_cc_default (anal);
	if (*callee && type_cc && (!cc || (defcc && !strcmp (cc, defcc)))) {
		cc = type_cc;
	}
	return cc;
}

R_API const char *r_anal_call_convention(RAnal *anal, RAnalOp *op) {
	R_RETURN_VAL_IF_FAIL (anal && op, NULL);
	RAnalFunction *callee = NULL;
	char *callee_type = NULL;
	const char *cc = fcn_call_convention (anal, op, &callee, &callee_type);
	free (callee_type);
	return cc;
}

R_API int r_anal_call_stack_pop(RAnal *anal, RAnalOp *op) {
	R_RETURN_VAL_IF_FAIL (anal && op, 0);
	RAnalFunction *callee = NULL;
	char *callee_type = NULL;
	const char *cc = fcn_call_convention (anal, op, &callee, &callee_type);
	if (!cc) {
		free (callee_type);
		return 0;
	}
	int pop = r_anal_cc_stack_pop (anal, cc);
	if (pop == R_ANAL_CC_STACK_POP_UNKNOWN) {
		const int bits = callee && callee->bits? callee->bits: anal->config->bits;
		pop = fcn_type_stack_pop (anal, cc, callee_type, bits);
	}
	if (pop <= 0 && callee) {
		pop = R_MAX (0, callee->stack_pop);
	}
	free (callee_type);
	return pop;
}

static void fcn_apply_call_stack_pop(RAnalFunction *fcn, RAnalBlock *bb, RAnalOp *op) {
	int pop = r_anal_call_stack_pop (fcn->anal, op);
	if (pop > 0 && pop < R_ANAL_MAX_CALLPOP) {
		st64 delta = -pop;
		if (op->stackop == R_ANAL_STACK_INC && op->stackptr > 0) {
			delta -= op->stackptr;
		}
		fcn_stack_delta (fcn, bb, delta);
	}
}

static int fcn_ret_stack_pop(RAnalFunction *fcn, RAnalOp *op) {
	if (op->stackop != R_ANAL_STACK_INC || op->stackptr >= 0) {
		return R_ANAL_CC_STACK_POP_UNKNOWN;
	}
	const int bits = fcn->bits? fcn->bits: fcn->anal->config->bits;
	const int word = R_MAX (1, bits / 8);
	const st64 pop = -op->stackptr - word;
	return pop >= 0 && pop <= ST32_MAX? (int)pop: R_ANAL_CC_STACK_POP_UNKNOWN;
}

static void fcn_set_stack_pop(RAnalFunction *fcn, int pop) {
	if (pop < 0) {
		return;
	}
	if (fcn->stack_pop == R_ANAL_CC_STACK_POP_UNKNOWN) {
		fcn->stack_pop = pop;
	} else if (fcn->stack_pop != pop) {
		fcn->stack_pop = R_ANAL_CC_STACK_POP_UNKNOWN;
	}
}

R_API int r_anal_function_resize(RAnalFunction *fcn, int newsize) {
	RAnal *anal = fcn->anal;
	RAnalBlock *bb;

	R_RETURN_VAL_IF_FAIL (fcn, false);

	if (newsize < 1) {
		return false;
	}

	// XXX this is something we should probably do for all the archs
	const char *sarch = R_UNWRAP5 (anal, arch, session, config, arch);
	const bool is_arm = sarch && r_str_startswith (sarch, "arm");
	if (is_arm) {
		return true;
	}

	ut64 eof = fcn->addr + newsize;
	size_t bb_idx;
	for (bb_idx = 0; bb_idx < RVecAnalBlockPtr_length (&fcn->bbs); ) {
		bb = *RVecAnalBlockPtr_at (&fcn->bbs, bb_idx);
		if (bb->addr >= eof) {
			r_anal_function_remove_block (fcn, bb);
			continue;
		}
		if (bb->addr + bb->size >= eof) {
			r_anal_block_set_size (bb, eof - bb->addr);
			r_anal_block_update_hash (bb);
		}
		if (bb->jump != UT64_MAX && bb->jump >= eof) {
			bb->jump = UT64_MAX;
		}
		if (bb->fail != UT64_MAX && bb->fail >= eof) {
			bb->fail = UT64_MAX;
		}
		bb_idx++;
	}
	return true;
}

// Create a new 0-sized basic block inside the function
static RAnalBlock *fcn_append_basic_block(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	RAnalBlock *bb = r_anal_create_block (anal, addr, 0);
	if (bb) {
		r_anal_function_add_block (fcn, bb);
		bb->stackptr = fcn->stack;
		bb->parent_stackptr = fcn->stack;
	}
	return bb;
}

#define gotoBeach(x) ret = x; inherit = false; goto beach;

// class metadata flags outrank symbols and hide the sym.* flag beside them
static bool hides_symbol(RAnal *anal, RFlagItem *flag, ut64 at) {
	return flag->space && !strcmp (flag->space->name, "classes")
		&& anal->flb.exist_at (anal->flb.f, "sym", 3, at);
}

static bool is_symbol_flag(const char *name) {
	return strstr (name, "imp.")
		|| strstr (name, "dbg.")
		// implicit in sym. || r_str_startswith (name, "rsym.")
		|| strstr (name, "sym.")
		|| r_str_startswith (name, "entry")
		|| !strcmp (name, "main");
}

// a pc-relative slot holds one pointer, so it is never a table
static bool is_pcrel_jmp(RAnal *anal, const RAnalOp *op) {
	if (op->ireg || !op->reg) {
		return false;
	}
	const char *pc = r_reg_alias_getname (anal->reg, R_REG_ALIAS_PC);
	return pc && !strcmp (op->reg, pc);
}

static bool next_instruction_is_symbol(RAnal *anal, RAnalOp *op) {
	if (!anal->flb.get_at) {
		return false;
	}
	RFlagItem *fi = anal->flb.get_at (anal->flb.f, op->addr + op->size, false);
	return (fi && fi->name && is_symbol_flag (fi->name));
}

static bool is_delta_pointer_table(ReadAhead *ra, RAnal *anal, RAnalFunction *fcn, ut64 addr, ut64 lea_ptr, ut64 *jmptbl_addr, ut64 *casetbl_addr, RAnalOp *jmp_aop) {
	int i;
	ut64 dst;
	st32 jmptbl[64] = {0};
	/* check if current instruction is followed by an ujmp */
	ut8 buf[JMPTBL_LEA_SEARCH_SZ];
	RAnalOp *aop = jmp_aop;
	RAnalOp omov_aop = {0};
	RAnalOp mov_aop = {0};
	RAnalOp add_aop = {0};
	const char *reg_src = NULL;
	const char *o_reg_dst = NULL;
	RAnalValue cur_scr, cur_dst = {0};
	const int nread = read_ahead (ra, anal, addr, (ut8*)buf, sizeof (buf));
	if (nread < 1) {
		return false;
	}
	bool isValid = false;
	for (i = 0; i + 8 < nread; i++) {
		ut64 at = addr + i;
		int left = nread - i;
		int len = r_anal_op (anal, aop, at, buf + i, left, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT | R_ARCH_OP_MASK_VAL);
		if (len < 1) {
			len = 1;
		}
		if (aop->type == R_ANAL_OP_TYPE_UJMP || aop->type == R_ANAL_OP_TYPE_RJMP) {
			isValid = true;
			r_anal_op_fini (aop);
			break;
		}
		if (aop->type == R_ANAL_OP_TYPE_JMP || aop->type == R_ANAL_OP_TYPE_CJMP) {
			r_anal_op_fini (aop);
			break;
		}
		if (aop->type == R_ANAL_OP_TYPE_MOV) {
			omov_aop = mov_aop;
			mov_aop = *aop;
			o_reg_dst = cur_dst.reg;
			RAnalValue *rval = NULL;
			rval = RVecRArchValue_at (&mov_aop.dsts, 0);
			if (rval) {
				cur_dst = *rval;
			}
			rval = RVecRArchValue_at (&mov_aop.srcs, 0);
			if (rval) {
				cur_scr = *rval;
				reg_src = cur_scr.regdelta;
			}
		}
		if (aop->type == R_ANAL_OP_TYPE_ADD) {
			add_aop = *aop;
		}
		r_anal_op_fini (aop);
		i += len - 1;
	}
	if (!isValid) {
		return false;
	}

	// check if we have a msvc 19xx style jump table using rva table entries
	// lea reg1, [base_addr]
	// mov reg2, dword [reg1 + tbl_off*4 + tbl_loc_off]
	// add reg2, reg1
	// jmp reg2
	if (mov_aop.type && add_aop.type && mov_aop.addr < add_aop.addr && add_aop.addr < jmp_aop->addr
		&& mov_aop.disp && mov_aop.disp != UT64_MAX) {
		// disp in this case should be tbl_loc_off
		*jmptbl_addr += mov_aop.disp;
#if 1
		if (o_reg_dst && reg_src && omov_aop.disp != UT64_MAX) {
			RRegItem *ri0 = r_reg_get (anal->reg, o_reg_dst, R_REG_TYPE_GPR);
			RRegItem *ri1 = r_reg_get (anal->reg, reg_src, R_REG_TYPE_GPR);
			if (ri0 && ri1 && ri0->offset == ri1->offset) {
				*casetbl_addr += omov_aop.disp;
			}
			r_unref (ri0);
			r_unref (ri1);
		}
#else
		if (o_reg_dst && reg_src && !strcmp (o_reg_dst, reg_src) && omov_aop.disp != UT64_MAX) {
			// Special case for indirection
			// lea reg1, [base_addr]
			// movzx reg2, byte [reg1 + tbl_off + casetbl_loc_off]
			// mov reg3, dword [reg1 + reg2*4 + tbl_loc_off]
			// add reg3, reg1
			// jmp reg3
			*casetbl_addr += omov_aop.disp;
		}
#endif
	}
#if 0
	// required for the last jmptbl.. but seems to work without it and breaks other tests
	if (mov_aop.type && mov_aop.ptr) {
		*jmptbl_addr += mov_aop.ptr;
		// absjmptbl
		lea_ptr = mov_aop.ptr;
	}
#endif
	/* check if jump table contains valid deltas */
	read_ahead (ra, anal, *jmptbl_addr, (ut8 *)&jmptbl, 64);
	for (i = 0; i < 3; i++) {
		dst = lea_ptr + (st32)r_read_le32 (jmptbl);
		if (!anal->iob.is_valid_offset (anal->iob.io, dst, 0)) {
			return false;
		}
		if (dst > fcn->addr + JMPTBL_MAXFCNSIZE) {
			return false;
		}
		if (anal->opt.jmpabove && dst < (fcn->addr < JMPTBL_MAXFCNSIZE ? 0 : fcn->addr - JMPTBL_MAXFCNSIZE)) {
			return false;
		}
	}
	return true;
}

static bool try_get_cmpval_from_parents(RAnalFunction *fcn, RAnalBlock *my_bb, const char *cmp_reg, ut64 *cmpval) {
	ut64 res = UT64_MAX;
	bool seen = false;
	RAnalBlock **iter;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		RAnalBlock *tmp_bb = *iter;
		if (tmp_bb->jump != my_bb->addr && tmp_bb->fail != my_bb->addr) {
			continue;
		}
		ut64 val = r_anal_reg_same (fcn->anal, tmp_bb->cmpreg, cmp_reg)? tmp_bb->cmpval: UT64_MAX;
		if (val != UT64_MAX && tmp_bb->cond && (tmp_bb->cond->type == R_ANAL_CONDTYPE_HI || tmp_bb->cond->type == R_ANAL_CONDTYPE_GT)) {
			val++;
		}
		if (seen && (val == UT64_MAX || val != res)) {
			return false;
		}
		seen = true;
		res = val;
	}
	*cmpval = res == UT64_MAX? fcn->anal->cmpval: res;
	return true;
}

static inline const char *val_regcpy(RAnalValue *v, char *buf, size_t bufsz) {
	if (v && v->reg) {
		r_str_ncpy (buf, v->reg, bufsz);
		return buf;
	}
	return NULL;
}

// 0 if not skipped; 1 if skipped; 2 if skipped before
static int skip_hp(RAnal *anal, RAnalFunction *fcn, RAnalOp *op, RAnalBlock *bb, ut64 addr, int oplen, int un_idx, int *idx) {
	// this step is required in order to prevent infinite recursion in some cases
	const bool restarts_function = (addr + un_idx - oplen) == fcn->addr;
	if (!restarts_function) {
		return 0;
	}
	// use addr instead of op->addr to mark repeat
	if (!anal->flb.exist_at (anal->flb.f, "skip", 4, addr)) {
		// rekey ht_addr_fun, tail call targets are registered before the walk
		if (!r_anal_function_relocate (fcn, fcn->addr + oplen)) {
			return 0;
		}
		char *name = r_str_newf ("skip.%"PFMT64x, addr);
		anal->flb.set (anal->flb.f, name, addr, oplen);
		free (name);
		r_anal_block_relocate (bb, bb->addr + oplen, bb->size - oplen);
		*idx = un_idx;
		return 1;
	}
	return 2;
}

static bool purity_checked(HtUP *ht, RAnalFunction *fcn) {
	bool checked = false;
	ht_up_find (ht, fcn->addr, &checked);
	return checked;
}

/*
 * Checks whether a given function is pure and sets its pure attribute.
 * This function marks fcn 'not pure' if fcn, or any function called by fcn, accesses data
 * from outside, even if it only READS it.
 * Probably worth changing it in the future, so that it marks fcn 'impure' only when it
 * (or any function called by fcn) MODIFIES external data.
 */
static void check_purity(HtUP *ht, RAnalFunction *fcn) {
	fcn->attrs |= R_ANAL_FCN_ATTR_PURE;
	ht_up_insert (ht, fcn->addr, NULL);

	// A virtual thunk can dispatch through a register with no outgoing xref.
	ut64 tail = UT64_MAX;
	if ((fcn->attrs & R_ANAL_FCN_ATTR_THUNK) && RVecAnalBlockPtr_length (&fcn->bbs) == 1) {
		RAnalBlock *bb = *RVecAnalBlockPtr_at (&fcn->bbs, 0);
		if (bb->ninstr > 0) {
			tail = r_anal_bb_opaddr_i (bb, bb->ninstr - 1);
		}
	}
	bool resolved = tail == UT64_MAX;
	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (!refs) {
		fcn->attrs &= ~R_ANAL_FCN_ATTR_PURE;
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		const int rt = R_ANAL_REF_TYPE_MASK (ref->type);
		switch (rt) {
		case R_ANAL_REF_TYPE_CALL:
		case R_ANAL_REF_TYPE_CODE:
		case R_ANAL_REF_TYPE_ICOD:
			{
				RAnalFunction *called_fcn = r_anal_get_fcn_in (fcn->anal, ref->addr, 0);
				if (!called_fcn) {
					if (rt == R_ANAL_REF_TYPE_CALL || ref->at == tail) {
						fcn->attrs &= ~R_ANAL_FCN_ATTR_PURE;
						RVecAnalRef_free (refs);
						return;
					}
					continue;
				}
				if (ref->at == tail && called_fcn != fcn) {
					resolved = true;
				}
				if (!purity_checked (ht, called_fcn)) {
					check_purity (ht, called_fcn);
				}
				if (!(called_fcn->attrs & R_ANAL_FCN_ATTR_PURE)) {
					fcn->attrs &= ~R_ANAL_FCN_ATTR_PURE;
					RVecAnalRef_free (refs);
					return;
				}
			}
			break;
		case R_ANAL_REF_TYPE_DATA:
			fcn->attrs &= ~R_ANAL_FCN_ATTR_PURE;
			RVecAnalRef_free (refs);
			return;
		}
	}

	if (!resolved) {
		fcn->attrs &= ~R_ANAL_FCN_ATTR_PURE;
	}
	RVecAnalRef_free (refs);
}

static void leaddr_free(void *pair) {
	RLeaddrPair *_pair = pair;
	free (_pair->reg);
	free (_pair);
}

static RAnalBlock *bbget(RAnal *anal, ut64 addr, bool jumpmid) {
	RList *intersecting = r_anal_get_blocks_in (anal, addr);
	RListIter *iter;
	RAnalBlock *bb, *ret = NULL;

	jumpmid &= r_anal_is_aligned (anal, addr);
	r_list_foreach (intersecting, iter, bb) {
		ut64 eaddr = bb->addr + bb->size;
		if (((bb->addr >= eaddr && addr == bb->addr)
				|| r_anal_block_contains (bb, addr))
				&& (!jumpmid || r_anal_block_op_starts_at (bb, addr))) {
			if (anal->opt.delay) {
				ut8 *buf = malloc (bb->size);
				if (anal->iob.read_at (anal->iob.io, bb->addr, buf, bb->size) == bb->size) {
					const int last_instr_idx = bb->ninstr - 1;
					bool in_delay_slot = false;
					int i;
					for (i = last_instr_idx; i >= 0; i--) {
						const ut64 off = r_anal_bb_offset_inst (bb, i);
						const ut64 at = bb->addr + off;
						if (addr <= at || off >= bb->size) {
							continue;
						}
						RAnalOp op;
						int size = r_anal_op (anal, &op, at, buf + off, bb->size - off, R_ARCH_OP_MASK_BASIC);
						if (size > 0 && op.delay) {
							if (op.delay >= last_instr_idx - i) {
								in_delay_slot = true;
							}
							r_anal_op_fini (&op);
							break;
						}
						r_anal_op_fini (&op);
					}
					if (in_delay_slot) {
						free (buf);
						continue;
					}
				}
				free (buf);
			}
			ret = bb;
			break;
		}
	}
	r_list_free (intersecting);
	return ret;
}

static bool block_belongs_to_function(const RAnalBlock *block, const RAnalFunction *fcn) {
	return r_list_contains ((RList *)block->fcns, (void *)fcn);
}

// stack is the depth every case is entered at, INT_MAX when unknown
static bool add_switch_case_block(RAnal *anal, RAnalFunction *fcn, RAnalBlock *block, ut64 case_addr, int stack) {
	if (!block) {
		block = r_anal_bb_from_offset (anal, case_addr);
	}
	if (!block) {
		return false;
	}
	const bool own = block_belongs_to_function (block, fcn);
	// Let walk_join recover the depth before a split or reconcile a conflicting entry.
	if (own && stack != INT_MAX) {
		return block->addr == case_addr && block->parent_stackptr == stack;
	}
	if (block->addr != case_addr) {
		if (!r_anal_block_op_starts_at (block, case_addr)) {
			return false;
		}
		RAnalBlock *split = r_anal_block_split (block, case_addr);
		if (!split) {
			return false;
		}
		if (!own) {
			r_anal_function_add_block (fcn, split);
		}
		r_unref (split);
		return true;
	}
	if (!own) {
		r_anal_function_add_block (fcn, block);
	}
	return true;
}

// rescan instruction-less blocks unless another function starts there; never free functions mid-walk
static bool is_switch_case_stub(RAnal *anal, RAnalFunction *fcn, RAnalBlock *block) {
	if (block->ninstr > 0) {
		return false;
	}
	RAnalFunction *entry_of = r_anal_get_function_at (anal, block->addr);
	return !entry_of || entry_of == fcn;
}

R_IPI bool r_anal_function_materialize_switch_case(RAnal *anal, RAnalFunction *fcn, ut64 case_addr, int stack) {
	R_RETURN_VAL_IF_FAIL (anal && fcn && case_addr != UT64_MAX && case_addr, false);
	RAnalBlock *block = r_anal_get_block_at (anal, case_addr);
	if (block && is_switch_case_stub (anal, fcn, block)) {
		r_anal_delete_block (block);
		block = NULL;
	}
	return add_switch_case_block (anal, fcn, block, case_addr, stack);
}

R_IPI void r_anal_function_scan_switch_case(RAnal *anal, RAnalFunction *fcn, ut64 case_addr) {
	R_RETURN_IF_FAIL (anal && fcn);
	const bool registered = r_anal_function_is_registered (fcn);
	(void)r_anal_function_bb (anal, fcn, case_addr);
	if (registered && !r_anal_function_is_registered (fcn)) {
		return;
	}
	RAnalBlock *block = r_anal_get_block_at (anal, case_addr);
	if (!block || block->ninstr > 0) {
		(void)add_switch_case_block (anal, fcn, block, case_addr, INT_MAX);
	}
}

typedef struct {
	RAnalFunction *fcn;
	const int stack_diff;
} BlockTakeoverCtx;

static bool fcn_takeover_block_recursive_followthrough_cb(RAnalBlock *block, void *user) {
	BlockTakeoverCtx *ctx = user;
	RAnalFunction *our_fcn = ctx->fcn;
	RAnal *anal = our_fcn->anal;
	const int maxbbsize = anal->opt.vars_maxbbsize;
	const int maxframe = anal->opt.vars_maxframe;
	bool already_owned = r_list_contains (block->fcns, our_fcn);
	block = r_ref (block);
	if (maxbbsize > 0 && block->size > (ut64)maxbbsize) {
		R_LOG_DEBUG ("Skipping variable takeover on oversized block at 0x%08"PFMT64x" (%"PFMT64u" bytes)", block->addr, block->size);
		r_unref (block);
		return false;
	}
	while (!r_list_empty (block->fcns)) {
		RAnalFunction *other_fcn = r_list_first (block->fcns);
		if (other_fcn == our_fcn) {
			// Skip our function - remove from list temporarily, will remain as sole owner
			r_list_delete_data (block->fcns, our_fcn);
			continue;
		}
		if (other_fcn->addr == block->addr) {
			r_unref (block);
			return false;
		}
		// Steal vars from this block
		size_t i;
		for (i = 0; i < block->ninstr; i++) {
			const ut64 addr = r_anal_bb_opaddr_i (block, i);
			RVecAnalVarPtr *vars_used = r_anal_function_get_vars_used_at (other_fcn, addr);
			if (!vars_used) {
				continue;
			}
			// vars_used will get modified if r_anal_var_remove_access_at gets called
			RVecAnalVarPtr *cloned_vars_used = RVecAnalVarPtr_new ();
			if (!cloned_vars_used) {
				break;
			}
			RAnalVar **it;
			R_VEC_FOREACH (vars_used, it) {
				RAnalVar *other_var = *it;
				RVecAnalVarPtr_push_back (cloned_vars_used, &other_var);
			}
			R_VEC_FOREACH (cloned_vars_used, it) {
				RAnalVar *other_var = *it;
				const bool sp_var = other_var->kind == R_ANAL_VAR_KIND_SPV;
				const bool stack_var = sp_var || other_var->kind == R_ANAL_VAR_KIND_BPV;
				const int actual_delta = sp_var
					? (ctx->stack_diff == INT_MAX? INT_MAX: other_var->delta + ctx->stack_diff)
					: other_var->delta + (other_fcn->bp_off - our_fcn->bp_off);
				if (actual_delta != INT_MAX && (!stack_var || maxframe < 1 || (actual_delta <= maxframe && actual_delta >= -maxframe))) {
					RAnalVar *our_var = r_anal_function_get_var (our_fcn, other_var->kind, actual_delta);
					if (!our_var) {
						our_var = r_anal_function_set_var (our_fcn, actual_delta, other_var->kind, other_var->type, 0, other_var->isarg, other_var->name);
					}
					if (our_var) {
						RAnalVarAccess *acc = r_anal_var_get_access_at (other_var, addr);
						if (acc) {
							r_anal_var_set_access (anal, our_var, acc->reg, addr, acc->type, acc->stackptr);
						}
					}
				}
				r_anal_var_remove_access_at (other_var, addr);
				if (RVecAnalVarAccess_empty (&other_var->accesses)) {
					r_anal_function_delete_var (other_fcn, other_var);
				}
			}
			RVecAnalVarPtr_free (cloned_vars_used);
		}

		// TODO: remove block->ninstr from other_fcn considering delay slots
		r_anal_function_remove_block (other_fcn, block);
	}
	if (ctx->stack_diff == INT_MAX) {
		block->stackptr = block->parent_stackptr = INT_MAX;
	} else {
		if (block->stackptr != INT_MAX) {
			block->stackptr -= ctx->stack_diff;
		}
		if (block->parent_stackptr != INT_MAX) {
			block->parent_stackptr -= ctx->stack_diff;
		}
	}
	if (already_owned) {
		// Re-add our_fcn to block->fcns since we removed it in the loop
		r_list_append (block->fcns, our_fcn);
	} else {
		r_anal_function_add_block (our_fcn, block);
	}
	// TODO: add block->ninstr from our_fcn considering delay slots
	r_unref (block);
	return true;
}

// Remove block and all of its recursive successors from all its functions and add them only to fcn
static void fcn_takeover_block_recursive(RAnalFunction *fcn, RAnalBlock *start_block) {
	const int diff = (start_block->parent_stackptr == INT_MAX || fcn->stack == INT_MAX)
		? INT_MAX: start_block->parent_stackptr - fcn->stack;
	BlockTakeoverCtx ctx = { fcn, diff };
	r_anal_block_recurse_followthrough (start_block, fcn_takeover_block_recursive_followthrough_cb, &ctx);
}

static const char *retpoline_reg(RAnal *anal, ut64 addr) {
	RFlagItem *flag = anal->flag_get (anal->flb.f, false, addr);
	if (flag) {
		const char *token = "x86_indirect_thunk_";
		const char *thunk = strstr (flag->name, token);
		if (thunk) {
			return thunk + strlen (token);
		}
	}
#if 0
// TODO: implement following code analysis check for stripped binaries:
// 1) op(addr).type == CALL
// 2) call_dest = op(addr).addr
// 3) op(call_dest).type == STORE
// 4) op(call_dest + op(call_dest).size).type == RET
[0x00000a65]> pid 6
	0x00000a65  sym.__x86_indirect_thunk_rax:
	0x00000a65  .------- e807000000  call 0xa71
	0x00000a6a  |              f390  pause
	0x00000a6c  |            0faee8  lfence
	0x00000a6f  |              ebf9  jmp 0xa6a
	0x00000a71  `---->     48890424  mov qword [rsp], rax
	0x00000a75                   c3  ret
#endif
	return NULL;
}

static void analyze_retpoline(RAnal *anal, RAnalOp *op) {
	if (anal->opt.retpoline) {
		if (op->jump == UT64_MAX) {
			return;
		}
		const char *rr = retpoline_reg (anal, op->jump);
		if (rr) {
			op->type = R_ANAL_OP_TYPE_RJMP;
			op->reg = rr;
		}
	}
}

// read aliases at use: r_anal_op can switch asm.bits and reload the reg profile, freeing them
static inline bool op_is_set_bp(RAnal *anal, const char *op_dst, const char *op_src) {
	const char *sp_reg = anal->reg->alias[R_REG_ALIAS_SP];
	return op_src && sp_reg && !strcmp (sp_reg, op_src) && r_anal_reg_same (anal, anal->reg->alias[R_REG_ALIAS_BP], op_dst);
}

R_API void r_anal_function_syncstack(RAnalFunction *fcn, RAnalOp *op) {
	R_RETURN_IF_FAIL (fcn && op);
	const ut32 type = op->type & R_ANAL_OP_TYPE_MASK;
	if (!fcn->bp_frame || fcn->bp_off <= 0 || op->cond != R_ANAL_CONDTYPE_AL
			|| (type != R_ANAL_OP_TYPE_MOV && type != R_ANAL_OP_TYPE_ADD
				&& type != R_ANAL_OP_TYPE_SUB && type != R_ANAL_OP_TYPE_LEA)) {
		return;
	}
	RAnal *anal = fcn->anal;
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	RAnalValue *src = RVecRArchValue_at (&op->srcs, 0);
	if (!dst || !src || !dst->reg || !src->reg || dst->memref || src->regdelta
			|| !r_anal_reg_same (anal, dst->reg, r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP))
			|| !r_anal_reg_same (anal, src->reg, r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP))) {
		return;
	}
	st64 depth = fcn->bp_off;
	if (type == R_ANAL_OP_TYPE_LEA) {
		// lea sp, [bp - N] reads no memory, its operand is the new sp
		if (!src->memref || op->stackop != R_ANAL_STACK_GET) {
			return;
		}
		depth -= src->delta;
	} else if (src->memref) {
		return;
	} else if (type != R_ANAL_OP_TYPE_MOV) {
		RAnalValue *imm = RVecRArchValue_at (&op->srcs, 1);
		// a two-operand add/sub leaves this slot zeroed with no type
		if (!imm || (!imm->imm && imm->type != R_ANAL_VAL_IMM)) {
			return;
		}
		depth += (type == R_ANAL_OP_TYPE_SUB)? imm->imm: -imm->imm;
	}
	if (R_ABS (depth - fcn->stack) >= R_ANAL_MAX_INCSTACK) {
		return;
	}
	fcn->stack = depth;
	if (depth > fcn->maxstack) {
		fcn->maxstack = depth;
	}
}

static inline bool has_vars(RAnal *anal, ut64 addr) {
	RAnalFunction *fcn = r_anal_get_fcn_in (anal, addr, 0);
	return fcn && r_anal_var_count_all (fcn) > 0;
}

// a symbol or entry point states where the function starts, a nop there is part of it
static bool entry_is_stated(RAnal *anal, ut64 addr) {
	if (!anal->flb.f) {
		return false;
	}
	const RVecFlagItemPtr *flags = anal->flb.get_vec (anal->flb.f, addr);
	RFlagItem **it, *fi;
	r_flag_item_vec_foreach (flags, it, fi) {
		if (fi->space && !strcmp (fi->space->name, R_FLAGS_FS_SYMBOLS)) {
			return true;
		}
	}
	return false;
}

static void fcn_rename_readdr(RAnalFunction *fcn, ut64 to) {
	r_strf_var (addrstr, 64, "%08"PFMT64x, fcn->addr);
	if (!r_anal_function_relocate (fcn, to)) {
		return;
	}
	char *s = strstr (fcn->name, addrstr);
	if (s) {
		char *name = r_str_newf ("%.*s%08"PFMT64x, (int)(s - fcn->name), fcn->name, to);
		r_anal_function_rename (fcn, name);
		free (name);
	}
}

// Resolve short, local constant constructions without carrying values across
// calls, loads, unknown writes or basic-block boundaries. This is deliberately
// not a fallthrough heuristic: a BR may target the next instruction or skip it.
static ut64 arm64_branch_target(RAnal *anal, RAnalBlock *bb, RAnalOp *op) {
	ut8 buf[64];
	if (op->addr < bb->addr || !op->bytes || op->size != 4) {
		return UT64_MAX;
	}
	const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (anal->config);
	const ut32 branch = r_read_ble32 (op->bytes, be);
	if ((branch & 0xfffffc1f) != 0xd61f0000) { // BR Xn, not an authenticated branch
		return UT64_MAX;
	}
	const ut64 size = R_MIN (op->addr - bb->addr, sizeof (buf));
	const ut64 start = op->addr - size;
	if (!size || anal->iob.read_at (anal->iob.io, start, buf, size) != size) {
		return UT64_MAX;
	}
	ut64 values[32] = { 0 };
	ut32 known = 0;
	size_t i;
	for (i = 0; i + 4 <= size; i += 4) {
		const ut32 insn = r_read_ble32 (buf + i, be);
		const unsigned rd = insn & 31, rn = (insn >> 5) & 31, rm = (insn >> 16) & 31;
		const ut32 bit = 1U << rd;
		ut64 value = 0;
		bool valid = false;
		if ((insn & 0x1f000000) == 0x10000000) { // ADR / ADRP
			const st64 delta = (st64)((((ut64)(insn >> 5) & 0x7ffff) << 2 | (insn >> 29 & 3)) ^ 0x100000) - 0x100000;
			value = insn & 0x80000000? ((start + i) & ~0xfffULL) + delta * 4096: start + i + delta;
			valid = true;
		} else if ((insn & 0x9f800000) == 0x92800000) { // 64-bit MOVN / MOVZ / MOVK
			const unsigned shift = (insn >> 21 & 3) * 16, opc = insn >> 29 & 3;
			value = (ut64)(insn >> 5 & 0xffff) << shift;
			valid = opc == 0 || opc == 2 || (opc == 3 && (known & bit));
			if (opc == 0) {
				value = ~value;
			} else if (opc == 3) {
				value |= values[rd] & ~((ut64)0xffff << shift);
			}
		} else if ((insn & 0xbf800000) == 0x91000000) { // ADD / SUB immediate, no SP
			const ut64 imm = (ut64)(insn >> 10 & 0xfff) << ((insn >> 22 & 1) * 12);
			valid = rn != 31 && (known & (1U << rn));
			value = insn & 0x40000000? values[rn] - imm: values[rn] + imm;
		} else if ((insn & 0xbfe00000) == 0x8b000000) { // ADD / SUB shifted register (LSL)
			valid = rn != 31 && rm != 31 && (known & (1U << rn)) && (known & (1U << rm));
			const ut64 rhs = values[rm] << (insn >> 10 & 63);
			value = insn & 0x40000000? values[rn] - rhs: values[rn] + rhs;
		} else if ((insn & 0xffe0ffe0) == 0xaa0003e0) { // MOV Xd, Xm
			valid = rm == 31 || (known & (1U << rm));
			value = rm == 31? 0: values[rm];
		} else if (insn == 0xd503201f) { // NOP
			continue;
		} else {
			known = 0;
			continue;
		}
		known &= ~bit;
		if (valid && rd != 31) {
			values[rd] = value;
			known |= bit;
		}
	}
	const unsigned reg = branch >> 5 & 31;
	return known & (1U << reg)? values[reg]: UT64_MAX;
}

enum {
	WALK_CASE_NONE = 0,
	WALK_CASE,
	WALK_CASE_DEFAULT,
};

enum {
	WALK_ENTER = 0, // scan the block at addr
	WALK_EXIT, // run the epilogue of a scanned block
	WALK_TABLE, // resume a switch table once the case it scheduled has finished
};

// One deferred step of the walk: an Enter scans the block at addr, an Exit runs the
// epilogue of a scanned block once every block it deferred has finished, and a
// Table resumes a switch whose last case has finished.
typedef struct {
	union {
		struct {
			ut64 addr; // block to scan
			ut64 from; // switch instruction that names the case flag, UT64_MAX otherwise
			ut64 cmpval; // anal->cmpval the block sees: what it saw when the scan was a call
			int case_value; // switch case value, part of the flag name
			ut8 case_kind; // WALK_CASE_NONE, WALK_CASE or WALK_CASE_DEFAULT
		} enter;
		struct {
			RAnalBlock *bb; // the scanned block
			int ret; // the block's own return value
			int lea_cnt; // leaddr entries the block pushed
			bool inherit; // return the value of the last finished successor instead of ret
			bool restore; // reinstall stack after the successors
		} exit;
		RAnalSwitchCursor *table; // the suspended table
	};
	int stack; // depth at entry, to restore at exit, or a table's dispatch
	ut8 kind; // WALK_ENTER, WALK_EXIT or WALK_TABLE
} WalkFrame;

R_VEC_TYPE (RVecWalkFrame, WalkFrame);

typedef struct {
	ut64 addr;
	ut64 cmpval;
	const char *reg;
	int stack;
	int size;
	int ptrsize;
} ThumbTable;

R_VEC_TYPE (RVecThumbTable, ThumbTable);

// State of one walk over a function's blocks. The recursion this replaces kept a copy per block.
typedef struct {
	RAnal *anal;
	R_OWNED RAnalFunction *fcn;
	RCons *cons;
	RVecWalkFrame frames;
	RVecThumbTable thumb_tables;
	HtUU *stack_points;
	RVecAnalAddr stack_conflicts;
	ut64 len;
	int last_ret; // return value of the most recently finished block
	bool failed; // the walk could not grow; nothing more is scheduled and the result is an error
	int addrbytes;
	int codealign;
	int maxopsize;
	ut32 opflags;
	bool op_dst_writeonly;
	bool flagends;
	bool flagbounds;
	bool propagate_noreturn;
	bool nopskip;
	bool is_arm;
	bool is_mips;
	bool is_v850;
	bool is_x86;
	bool is_amd64;
	bool is_dalvik;
	bool is_stm8;
	ut64 section_from;
	ut64 section_to;
	bool section_exec;
	bool walk_depth; // a fresh function's walk, so fcn->stack is trustworthy
	bool registered;
	bool follow; // false when only rebuilding a known block (afb+): jump targets are not analyzed
	ReadAhead ra; // one cache for the walk, so a block inside the last read reads no io
} FcnWalk;

static bool walk_block_removed(FcnWalk *w, RAnalBlock *bb) {
	if (r_anal_get_block_at (w->anal, bb->addr) == bb
		&& (!w->registered || r_anal_function_is_registered (w->fcn))) {
		return false;
	}
	w->failed = true;
	return true;
}

// a prelude inside the sized FUNC symbol that starts fcn is a jump target, not a callee
static bool jump_in_own_symbol(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	if (addr <= fcn->addr || !anal->binb.bin || !anal->binb.get_symbol_at) {
		return false;
	}
	RBinSymbol *sym = anal->binb.get_symbol_at (anal->binb.bin, fcn->addr);
	return sym && sym->attr.size > 0 && sym->type && !strcmp (sym->type, R_BIN_TYPE_FUNC_STR)
		&& addr - fcn->addr < sym->attr.size;
}

// A tail jump can return to an enclosing function before it is registered.
static bool is_pending_function_entry(RAnal *anal, ut64 addr) {
	RAnalBlock *entry = r_anal_get_block_at (anal, addr);
	if (entry) {
		RListIter *iter;
		RAnalFunction *owner;
		r_list_foreach (entry->fcns, iter, owner) {
			if (owner->addr == addr) {
				return true;
			}
		}
	}
	return false;
}

// name a tail call target like the core names new functions: after the flag at its address
static const char *tailcall_name(RAnal *anal, ut64 addr) {
	RFlagItem *fi = anal->flag_get? anal->flag_get (anal->flb.f, false, addr): NULL;
	if (fi && fi->name && !r_str_startswith (fi->name, "sect")) {
		return fi->name;
	}
	return NULL;
}

typedef struct {
	ut64 addr;
	int size;
	int bits;
} ChainHop;

// Some functions jump over the update at the top of their entry loop.
static bool chain_enters_entry_loop(RAnal *anal, const ChainHop *hop, RAnalOp *op, const ut8 *buf, int size, int len) {
	const ut64 dst = op->addr;
	const ut64 gap = dst - hop->addr;
	if (dst <= hop->addr || gap <= hop->size || gap > size || dst > UT64_MAX - size) {
		return false;
	}
	int offset = 0;
	while (len > 0 && len < size - offset && !r_anal_op_nonlinear (op->type)) {
		offset += len;
		r_anal_op_fini (op);
		len = r_anal_op (anal, op, dst + offset, buf + offset, size - offset, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT);
	}
	return len > 0 && len <= size - offset && op->type == R_ANAL_OP_TYPE_CJMP
		&& op->jump >= hop->addr + hop->size && op->jump < dst;
}

// follow unconditional direct jumps from dst, UT64_MAX when there is no chain or it loops
static ut64 chain_target(RAnal *anal, ut64 dst, int code_perm, ChainHop *hops, int *count) {
	ut64 at = dst;
	int i, n;
	for (n = 0; n < MAX_CHAIN_HOPS; n++) {
		ut8 buf[32];
		if (!anal->iob.is_valid_offset (anal->iob.io, at, code_perm)) {
			break;
		}
		const int bytes_read = anal->iob.read_at (anal->iob.io, at, buf, sizeof (buf));
		if (bytes_read < 1) {
			break;
		}
		RAnalOp op;
		const int len = r_anal_op (anal, &op, at, buf, bytes_read, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT);
		const bool is_jmp = len > 0 && len <= bytes_read && op.type == R_ANAL_OP_TYPE_JMP && !op.delay && op.jump != UT64_MAX;
		const ut64 next = op.jump;
		if (!is_jmp && n > 0 && chain_enters_entry_loop (anal, &hops[n - 1], &op, buf, bytes_read, len)) {
			n--;
			at = hops[n].addr;
		}
		r_anal_op_fini (&op);
		if (!is_jmp) {
			break;
		}
		hops[n] = (ChainHop){ at, len, anal->config->bits };
		for (i = 0; i <= n; i++) {
			if (hops[i].addr == next) {
				return UT64_MAX;
			}
		}
		at = next;
	}
	*count = n;
	return (n > 0 && n < MAX_CHAIN_HOPS)? at: UT64_MAX;
}

static bool chain_register_thunk(FcnWalk *w, const ChainHop *hop, ut64 next, ut64 target) {
	RAnal *anal = w->anal;
	if (hop->addr > UT64_MAX - hop->size || next - hop->addr < (ut64)hop->size) {
		return false;
	}
	RAnalFunction *fcn = r_anal_get_function_at (anal, hop->addr);
	if (fcn) {
		if (RVecAnalBlockPtr_length (&fcn->bbs) == 1) {
			RAnalBlock *bb = *RVecAnalBlockPtr_at (&fcn->bbs, 0);
			if (bb->addr == hop->addr && bb->size == hop->size && bb->ninstr == 1) {
				fcn->attrs |= R_ANAL_FCN_ATTR_THUNK;
			}
		}
		return true;
	}
	if (hop->addr == w->fcn->addr) {
		return false;
	}
	RList *blocks = r_anal_get_blocks_intersect (anal, hop->addr, hop->size);
	const bool overlaps = !r_list_empty (blocks);
	r_list_free (blocks);
	if (overlaps) {
		return false;
	}
	RAnalBlock *bb = r_anal_create_block (anal, hop->addr, hop->size);
	if (!bb) {
		return false;
	}
	bb->ninstr = 1;
	bb->jump = next;
	fcn = r_anal_function_new (anal);
	fcn->addr = hop->addr;
	fcn->bits = hop->bits;
	fcn->type = R_ANAL_FCN_TYPE_FCN;
	fcn->ninstr = 1;
	fcn->attrs = R_ANAL_FCN_ATTR_THUNK;
	const char *name = tailcall_name (anal, hop->addr);
	if (name) {
		r_anal_function_rename_unique (fcn, name);
	} else {
		RAnalFunction *dst = r_anal_get_function_at (anal, target);
		name = dst? dst->name: tailcall_name (anal, target);
		char *thunk_name = name? r_str_newf ("j.%s", name)
			: r_str_newf ("j.%s.%08"PFMT64x, r_anal_fcn_prefix_at (anal, target), target);
		r_anal_function_rename_unique (fcn, thunk_name);
		free (thunk_name);
	}
	if (!fcn->name) {
		fcn->name = r_str_newf ("%s.%08"PFMT64x, r_anal_fcn_prefix_at (anal, hop->addr), hop->addr);
	}
	r_anal_function_add_block (fcn, bb);
	r_unref (bb);
	if (RVecAnalBlockPtr_empty (&fcn->bbs) || !r_anal_add_function (anal, fcn)) {
		r_anal_function_free (fcn);
		return false;
	}
	if (anal->opt.jmpref) {
		r_anal_xrefs_set (anal, hop->addr, next, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
	}
	// cmd.fcn.new may have written io
	w->ra.cache_addr = UT64_MAX;
	return true;
}

// hint the call or jump at op with the end of the jump chain at its destination
static bool chain_resolve(FcnWalk *w, RAnalOp *op, int code_perm, bool need_entry) {
	RAnal *anal = w->anal;
	ChainHop hops[MAX_CHAIN_HOPS];
	int count;
	const int bits = anal->config->bits;
	ut64 dst = chain_target (anal, op->jump, code_perm, hops, &count);
	if (dst != UT64_MAX && need_entry && !r_anal_get_function_at (anal, dst) && !tailcall_name (anal, dst)) {
		ut8 buf[32];
		const int bytes_read = anal->iob.read_at (anal->iob.io, dst, buf, sizeof (buf));
		if (bytes_read < 1 || !r_anal_is_prelude (anal, dst, buf, bytes_read)) {
			dst = UT64_MAX;
		}
	}
	// Probing the target can apply a Thumb hint even when there is no chain.
	if (anal->config->bits != bits && anal->coreb.setArchBits) {
		anal->coreb.setArchBits (anal->coreb.core, NULL, bits);
	}
	if (dst == UT64_MAX) {
		return false;
	}
	RAnalHint *hint = r_anal_hint_get (anal, op->addr);
	const bool user_jump = hint && hint->jump != UT64_MAX;
	r_anal_hint_free (hint);
	if (user_jump) {
		return false;
	}
	if (w->follow) {
		int i;
		for (i = 0; i < count; i++) {
			const ut64 next = (i + 1 < count)? hops[i + 1].addr: dst;
			if (chain_register_thunk (w, &hops[i], next, dst) && !i && (!need_entry || anal->opt.jmpref)) {
				const RAnalRefType type = need_entry? R_ANAL_REF_TYPE_CODE: R_ANAL_REF_TYPE_CALL;
				r_anal_xrefs_set (anal, op->addr, hops[i].addr, type | R_ANAL_REF_TYPE_EXEC);
			}
		}
	}
	r_anal_hint_set_jump (anal, op->addr, dst);
	op->jump = dst;
	return true;
}

static bool walk_code_section(FcnWalk *w, ut64 addr) {
	RAnal *anal = w->anal;
	if (anal->opt.noncode || !anal->binb.get_vsect_at || !anal->binb.bin) {
		return true;
	}
	if (anal->iob.io && !anal->iob.io->va) {
		return true;
	}
	if (addr >= w->section_from && addr < w->section_to) {
		return w->section_exec;
	}
	RBinSection *section = anal->binb.get_vsect_at (anal->binb.bin, addr);
	RBinObject *bo = anal->binb.bin->cur? anal->binb.bin->cur->bo: NULL;
	if (!section || !bo || section->is_segment) {
		return true;
	}
	ut64 from = bo->baddr_shift + section->vaddr;
	if (from > addr || section->vsize > UT64_MAX - from) {
		return true;
	}
	w->section_from = from;
	w->section_to = from + section->vsize;
	w->section_exec = (section->perm & R_PERM_X) != 0;
	return w->section_exec;
}

// Recover the prefix's exit depth without decoding stateful instructions again.
static int walk_split_stack(FcnWalk *w, RAnalBlock *prefix) {
	if (w->stack_points && prefix->parent_stackptr != INT_MAX) {
		int i;
		for (i = prefix->ninstr - 1; i >= 0; i--) {
			bool found;
			int depth = ht_uu_find (w->stack_points, r_anal_bb_opaddr_i (prefix, i), &found);
			if (found) {
				return depth;
			}
		}
	}
	return prefix->parent_stackptr;
}

static bool walk_join(FcnWalk *w, RAnalBlock *prefix, RAnalBlock *target) {
	if (!target || !block_belongs_to_function (target, w->fcn)) {
		return false;
	}
	if (!w->walk_depth) {
		return true;
	}
	if (prefix != target) {
		target->stackptr = prefix->stackptr;
		prefix->stackptr = walk_split_stack (w, prefix);
		target->parent_stackptr = prefix->stackptr;
	}
	if (target->parent_stackptr != w->fcn->stack) {
		ut64 *slot = RVecAnalAddr_emplace_back (&w->stack_conflicts);
		if (R_UNLIKELY (!slot)) {
			R_LOG_ERROR ("Cannot record stack conflict at 0x%08"PFMT64x, target->addr);
			w->failed = true;
		} else {
			*slot = target->addr;
		}
	}
	return true;
}

static bool invalidate_bb_stack(RAnalBlock *bb, void *user) {
	RAnalFunction *fcn = user;
	if (bb->parent_stackptr == INT_MAX || !block_belongs_to_function (bb, fcn)) {
		return false;
	}
	bb->parent_stackptr = bb->stackptr = INT_MAX;
	const char *sp = r_reg_alias_getname (fcn->anal->reg, R_REG_ALIAS_SP);
	if (!sp || RVecAnalVarPtr_empty (&fcn->vars)) {
		return true;
	}
	int i;
	for (i = 0; i < bb->ninstr; i++) {
		const ut64 addr = r_anal_bb_opaddr_i (bb, i);
		if (addr == UT64_MAX) {
			break;
		}
		RVecAnalVarPtr *vars = r_anal_function_get_vars_used_at (fcn, addr);
		if (!vars) {
			continue;
		}
		// Removing an access also removes the variable from this instruction's vector.
		size_t j = RVecAnalVarPtr_length (vars);
		while (j > 0) {
			RAnalVar *var = *RVecAnalVarPtr_at (vars, --j);
			RAnalVarAccess *access = r_anal_var_get_access_at (var, addr);
			if (access && r_anal_reg_same (fcn->anal, access->reg, sp)) {
				r_anal_var_remove_access_at (var, addr);
				if (RVecAnalVarAccess_empty (&var->accesses)) {
					r_anal_function_delete_var (fcn, var);
				}
			}
		}
	}
	return true;
}

// Schedule a block to be scanned once the current one finishes. False means the
// walk can no longer grow: the failure sticks, so no later successor is scheduled
// either, and the driver drains the epilogues already queued and reports an error
// rather than returning an ordinary result over incomplete work.
static bool walk_defer(FcnWalk *w, ut64 addr, int stack, ut8 case_kind, ut64 from, int case_value) {
	if (w->failed) {
		return false;
	}
	WalkFrame *f = RVecWalkFrame_emplace_back (&w->frames);
	if (R_UNLIKELY (!f)) {
		R_LOG_ERROR ("Cannot defer the block at 0x%08"PFMT64x, addr);
		w->failed = true;
		return false;
	}
	*f = (WalkFrame){ .kind = WALK_ENTER, .stack = stack };
	f->enter.addr = addr;
	f->enter.from = from;
	f->enter.cmpval = w->anal->cmpval;
	f->enter.case_value = case_value;
	f->enter.case_kind = case_kind;
	return true;
}

// A jump-table walker applied a case and holds the rest of its table. The case
// is scheduled first and the table above it -- the epilogue reverses this run of
// frames, so the case then pops before the table, its subtree completes, and the
// table resumes to size its next entry against the blocks that subtree made.
static void walk_sink_suspend(void *user, RAnalSwitchCursor *cursor, ut64 target) {
	FcnWalk *w = user;
	WalkFrame *f = walk_defer (w, target, w->fcn->stack, WALK_CASE_NONE, UT64_MAX, 0)
		? RVecWalkFrame_emplace_back (&w->frames)
		: NULL;
	if (R_UNLIKELY (!f)) {
		if (!w->failed) {
			R_LOG_ERROR ("Cannot defer the switch table at 0x%08"PFMT64x, target);
			w->failed = true;
		}
		r_anal_switch_cursor_finish (cursor);
		return;
	}
	*f = (WalkFrame){ .kind = WALK_TABLE, .stack = w->fcn->stack };
	f->table = cursor;
}

// Outside a block scan, frames pop directly in reverse insertion order.
static void walk_resume_case(void *user, RAnalSwitchCursor *cursor, ut64 target) {
	FcnWalk *w = user;
	WalkFrame *f = RVecWalkFrame_emplace_back (&w->frames);
	if (R_UNLIKELY (!f)) {
		R_LOG_ERROR ("Cannot resume the switch table for 0x%08"PFMT64x, target);
		w->failed = true;
		r_anal_switch_cursor_finish (cursor);
		return;
	}
	*f = (WalkFrame){ .kind = WALK_TABLE, .stack = w->fcn->stack };
	f->table = cursor;
	(void) walk_defer (w, target, w->fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
}

static void walk_table(FcnWalk *w, RAnalSwitchCursor *cursor) {
	ut64 target;
	if (r_anal_switch_cursor_step (cursor, &target)) {
		walk_resume_case (w, cursor, target);
	} else {
		r_anal_switch_cursor_finish (cursor);
	}
}

// A later branch can split the dispatch block or supply a different bound.
static void walk_thumb_table(FcnWalk *w, const ThumbTable *table) {
	RAnalBlock *bb = r_anal_function_bbget_in (w->anal, w->fcn, table->addr);
	if (!bb || walk_block_removed (w, bb)) {
		return;
	}
	w->anal->cmpval = table->cmpval;
	ut64 count;
	if (!try_get_cmpval_from_parents (w->fcn, bb, table->reg, &count)) {
		return;
	}
	if (table->ptrsize == 2) {
		count++;
	}
	w->fcn->stack = table->stack;
	const RAnalScanSink sink = { .suspend = walk_resume_case, .user = w };
	r_anal_jmptbl_walk (w->anal, w->fcn, bb, table->addr, 0, table->addr + table->size,
			table->addr + 4, table->ptrsize, count, UT64_MAX, false, &sink);
}

// Epilogue of a scanned block. Its successors have finished, so their leaddrs are
// gone again and the block may have been split by one of them.
static void walk_exit(FcnWalk *w, const WalkFrame *f) {
	RAnal *anal = w->anal;
	int lea_cnt = f->exit.lea_cnt;
	while (lea_cnt > 0) {
		RLeaddrPair *lea = r_list_pop (anal->leaddrs);
		if (!lea) {
			break;
		}
		leaddr_free (lea);
		lea_cnt--;
	}
	RAnalBlock *bb = f->exit.bb;
	if (bb->size == 0) {
		r_anal_function_remove_block (w->fcn, bb);
	}
	r_anal_block_update_hash (bb);
	RAnalRegUsage *usage = r_anal_block_reg_usage (bb, NULL);
	if (usage) {
		usage->hash = r_swap_ut32 (bb->bbhash);
	}
	r_unref (bb);
	if (f->exit.restore) {
		w->fcn->stack = f->stack;
	}
	if (!f->exit.inherit) {
		w->last_ret = f->exit.ret;
	}
}

typedef struct {
	ut64 then_addr;
	ut64 else_addr;
	RAnalCondType cond;
	int remaining;
} ThumbIT;

static bool thumb_it_linear(const RAnalOp *op) {
	if (op->cond == R_ANAL_CONDTYPE_AL || op->eob || op->stackptr || !op->access || r_anal_op_nonlinear (op->type)) {
		return false;
	}
	RListIter *iter;
	RAnalValue *v;
	r_list_foreach (op->access, iter, v) {
		if ((v->access & R_PERM_W) && v->reg && (!strcmp (v->reg, "cpsr") || !strcmp (v->reg, "pc") || !strcmp (v->reg, "sp"))) {
			return false;
		}
	}
	return true;
}

// Split backwards at decoded instruction boundaries; Thumb slots can be two or four bytes.
static RAnalBlock *thumb_it_split(RAnalBlock *bb, const ThumbIT *it, ut64 at) {
	RAnalBlock *join = r_anal_block_split (bb, at);
	if (!join) {
		return bb;
	}
	join->stackptr = bb->stackptr;
	RAnalBlock *else_bb = r_anal_block_split (bb, it->else_addr);
	if (else_bb) {
		else_bb->stackptr = bb->stackptr;
		r_anal_block_update_hash (else_bb);
		RAnalBlock *then_bb = r_anal_block_split (bb, it->then_addr);
		if (then_bb) {
			then_bb->stackptr = bb->stackptr;
			then_bb->jump = join->addr;
			bb->fail = else_bb->addr;
			if (bb->cond) {
				bb->cond->type = it->cond;
			}
			r_anal_block_update_hash (then_bb);
			r_unref (then_bb);
		}
		r_unref (else_bb);
	}
	r_unref (bb);
	return join;
}

// Only a complete run of T slots followed by E slots forms a diamond.
static RAnalBlock *thumb_it_block(RAnalBlock *bb, ThumbIT *it, RAnalOp *op) {
	if (it->remaining > 0) {
		it->remaining--;
		if (!thumb_it_linear (op) || (it->else_addr && op->cond == it->cond)) {
			*it = (ThumbIT){0};
		} else if (op->cond != it->cond && !it->else_addr) {
			it->else_addr = op->addr;
		}
		return bb;
	}
	if (it->else_addr && it->then_addr < it->else_addr) {
		bb = thumb_it_split (bb, it, op->addr);
	}
	*it = (ThumbIT){0};
	if (op->type == R_ANAL_OP_TYPE_NULL && op->cond != R_ANAL_CONDTYPE_AL && op->val >= 2 && op->val <= 4) {
		it->then_addr = op->addr + op->size;
		it->cond = op->cond;
		it->remaining = op->val;
	}
	return bb;
}

// Scan one block. Its successors are deferred onto the walk beneath the block's own
// Exit frame, so they run in the order the recursion this replaces walked them.
static void fcn_scan(FcnWalk *w, ut64 addr) {
	RAnal *anal = w->anal;
	RAnalFunction *fcn = w->fcn;
	const ut64 len = w->len;
	const char *variadic_reg = NULL;
	ReadAhead *ra = &w->ra;
	char op_dst_buf[32];
	char op_src_buf[32];
	const char *op_dst = NULL;
	const char *op_src = NULL;
	RAnalOp *op = NULL;
	RAnalValue *dst = NULL, *src0 = NULL, *src1 = NULL;
	const char *movbasereg = NULL;
	const int addrbytes = w->addrbytes;
	const char *last_reg_mov_lea_name = NULL;
	RAnalBlock *bb = NULL;
	RAnalBlock *bbg = NULL;
	int ret = R_ANAL_RET_END;
	bool inherit = false;
	bool restore = false;
	int saved_stack = 0;
	bool overlapped = false;
	bool skip_fail = false;
	bool is_import_stub = false;
	int oplen, idx = 0;
	int lea_cnt = 0;
	size_t nop_prefix_cnt = 0;
	struct {
		int cnt;
		int idx;
		int after;
		int pending;
		int adjust;
		int un_idx; // delay.un_idx
	} delay = {
		0
	};
	RCons *cons = w->cons;
	const bool op_dst_writeonly = w->op_dst_writeonly;
	const int codealign = w->codealign;
	const bool flagends = w->flagends;
	const bool flagbounds = w->flagbounds;
	const bool is_arm = w->is_arm;
	ThumbIT it = {0};
	const bool is_mips = w->is_mips;
	const bool is_v850 = w->is_v850;
	const bool is_x86 = w->is_x86;
	const bool is_amd64 = w->is_amd64;
	const bool is_dalvik = w->is_dalvik;
	const bool is_stm8 = w->is_stm8;
	const bool propagate_noreturn = w->propagate_noreturn;
	const int bits = anal->config->bits;
	ut64 v1 = UT64_MAX;

	if (r_cons_is_breaked (cons)) {
		w->last_ret = R_ANAL_RET_END;
		return;
	}
	if (anal->sleep) {
		r_sys_usleep (anal->sleep);
	}

	// code lives in executable memory unless anal.in says data is fair game too
	const int code_perm = anal->opt.noncode? 0: R_PERM_X;
	if (anal->iob.io && !anal->iob.is_valid_offset (anal->iob.io, addr, code_perm)) {
		if (addr != UT64_MAX && !anal->iob.io->va) {
			R_LOG_DEBUG ("Invalid address 0x%"PFMT64x ". Try with io.va=true", addr);
		}
		w->last_ret = R_ANAL_RET_ERROR;
		return;
	}

	if (!walk_code_section (w, addr)) {
		w->last_ret = R_ANAL_RET_ERROR;
		return;
	}

	RAnalFunction *fcn_at_addr = r_anal_get_function_at (anal, addr);
	if (fcn_at_addr && fcn_at_addr != fcn) {
		w->last_ret = R_ANAL_RET_ERROR;
		return;
	}

	RAnalBlock *prefix = bbget (anal, addr, anal->opt.jmpmid);
	if (prefix) {
		RAnalBlock *existing_bb = r_anal_block_split (prefix, addr);
		const bool existing_in_fcn = walk_join (w, prefix, existing_bb);
		if (!existing_in_fcn && existing_bb && existing_bb->addr == fcn->addr) {
			if (anal->opt.slow) {
				// our function starts directly there, so we steal what is ours!
				fcn_takeover_block_recursive (fcn, existing_bb);
			} else {
				R_LOG_DEBUG ("Basic block collides with function 0x%08"PFMT64x, fcn->addr);
			}
		}
		r_unref (existing_bb);
		if (anal->opt.recont) {
			w->last_ret = R_ANAL_RET_END;
			return;
		}
		R_LOG_DEBUG ("r_anal_function_bb() fails at 0x%"PFMT64x, addr);
		w->last_ret = R_ANAL_RET_ERROR;
		return;
	}

	if (anal->opt.stateful && anal->arch->session) {
		r_arch_session_reset (anal->arch->session);
	}
	bb = fcn_append_basic_block (anal, fcn, addr);
	if (!bb) {
		// we checked before whether there is a bb at addr, so the create should have succeeded
		R_LOG_DEBUG ("Missing basic block assertion failed");
		w->last_ret = R_ANAL_RET_ERROR;
		return;
	}
	// The epilogue frame is reserved now, by index so it survives reallocation,
	// so that scheduling a successor can never leave the epilogue unschedulable
	// after it: that ran the epilogue at once, beneath successors already queued.
	const size_t exit_idx = RVecWalkFrame_length (&w->frames);
	const bool exit_reserved = RVecWalkFrame_emplace_back (&w->frames) != NULL;
	if (R_UNLIKELY (!exit_reserved)) {
		R_LOG_ERROR ("Cannot defer the epilogue of the block at 0x%08"PFMT64x, addr);
		w->failed = true;
	}
	const RAnalScanSink sink = { .suspend = walk_sink_suspend, .user = w };
	if (anal->flb.get_at) {
		RFlagItem *fi = anal->flb.get_at (anal->flb.f, addr, false);
		is_import_stub = fi && fi->name && strstr (fi->name, "imp.");
	}

	if (!anal->leaddrs) {
		anal->leaddrs = r_list_newf (leaddr_free);
		if (R_UNLIKELY (!anal->leaddrs)) {
			R_LOG_ERROR ("Cannot create leaddr list");
			gotoBeach (R_ANAL_RET_ERROR);
		}
	}
	ut64 last_reg_mov_lea_val = UT64_MAX;
	bool last_is_reg_mov_lea = false;
	bool last_is_push = false;
	bool last_is_mov_lr_pc = false;
	bool last_is_add_lr_pc = false;
	ut64 last_push_addr = UT64_MAX;
	if (anal->limit && addr + idx < anal->limit->from) {
		R_LOG_DEBUG ("anal.limit");
		gotoBeach (R_ANAL_RET_END);
	}
	int loadsize = 0;

	bool varset = has_vars (anal, addr); // Checks if var is already analyzed at given addr

	ut64 movdisp = UT64_MAX; // used by jmptbl when coded as "mov Reg,[Reg*Scale+Disp]"
	ut64 movdisp_addr = UT64_MAX;
	ut64 movscale = 0;
	int maxlen = len * addrbytes;
	if (is_dalvik) {
		bool skipAnalysis = false;
		const char *name = fcn->name;
		if (r_str_startswith (name, "sym.")) {
			if (r_str_startswith (name + 4, "imp.")) {
				skipAnalysis = true;
			} else if (strstr (name, "field")) {
				skipAnalysis = true;
			}
		}
		if (skipAnalysis) {
			gotoBeach (R_ANAL_RET_END);
		}
	}
	if ((maxlen - (addrbytes * idx)) > MAX_SCAN_SIZE) {
		if (anal->verbose) {
			R_LOG_WARN ("Skipping large memory region");
		}
		maxlen = 0;
	}
	// Only the entry block starts with a known incoming SysV vector argument count.
	if (is_amd64 && addr == fcn->addr) {
		variadic_reg = "rax";
	}
	bool has_variadic_reg = !!variadic_reg;
	const bool nopskip = w->nopskip;
	RAnalOp op_storage;
	r_anal_op_init (&op_storage);
	op = &op_storage;
	const ut32 opflags = w->opflags;
	ut8 buf[sizeof (op->bytes_buf)];
	// Keep the usual lookahead for short instructions and allow longer ones such as EVM PUSH32.
	const size_t read_size = R_CLAMP (w->maxopsize, 32, (int)sizeof (buf));
	while (addrbytes * idx < maxlen) {
		if (!last_is_reg_mov_lea) {
			last_reg_mov_lea_name = NULL;
		}
		if (anal->limit && anal->limit->to <= addr + idx) {
			break;
		}
repeat:
		if (r_cons_is_breaked (cons)) {
			break;
		}
		ut32 at_delta = addrbytes * idx;
		ut64 at = addr + at_delta;
		if (flagbounds && bb->size > 0 && anal->flb.get_at && anal->flb.get_at (anal->flb.f, at, false)) {
			gotoBeach (R_ANAL_RET_END);
		}
		if (!walk_code_section (w, at) || !anal->iob.is_valid_offset (anal->iob.io, at, code_perm)) {
			gotoBeach (R_ANAL_RET_END);
		}
		ut64 bytes_read = R_MIN (len - at_delta, read_size);
		ret = read_ahead (ra, anal, at, buf, bytes_read);
		inherit = false;
		if (ret < 0) {
			R_LOG_ERROR ("Failed to read");
			break;
		}
		if (ret < 1) {
			R_LOG_DEBUG ("Nothing to read at 0x%08"PFMT64x, at);
			gotoBeach (R_ANAL_RET_END);
		}
		// only the first `ret` bytes were filled, the rest of buf is uninitialized
		bytes_read = ret;
		// eprintf("%02x %02x\n", buf[0], buf[1]);
		const bool check_invalid_fill = bb->size < read_size || anal->opt.nonull > 0;
		const bool bits_unknown = !bits || bits > 64 || !fcn->bits || fcn->bits > 64;
		const bool check_zeros = anal->opt.nonull > 0 || is_x86 || bits_unknown;
		if (!is_import_stub && check_invalid_fill && r_anal_is_invalid_code (anal, buf, bytes_read, check_zeros)) {
			R_LOG_DEBUG ("Invalid code prefix at 0x%08"PFMT64x, at);
			gotoBeach (R_ANAL_RET_ERROR)
		}
		r_anal_op_fini (op);
		oplen = r_anal_op (anal, op, at, buf, bytes_read, opflags);

		if (oplen < 1) {
			R_LOG_DEBUG ("Invalid instruction at 0x%"PFMT64x" with %d bits", at, bits);
			// gotoBeach (R_ANAL_RET_ERROR);
			// RET_END causes infinite loops somehow
			gotoBeach (R_ANAL_RET_END);
		}
		R_LOG_DEBUG ("op 0x%08"PFMT64x" %d %s", at, op->size, r_anal_optype_tostring (op->type));
		dst = RVecRArchValue_at (&op->dsts, 0);
		op_dst = val_regcpy (dst, op_dst_buf, sizeof (op_dst_buf));
		src0 = RVecRArchValue_at (&op->srcs, 0);
		op_src = val_regcpy (src0, op_src_buf, sizeof (op_src_buf));
		src1 = RVecRArchValue_at (&op->srcs, 1);

		skip_fail = false;
		if (nopskip && fcn->addr == at) {
			if (codealign > 1) {
				if (at % codealign) {
					goto noskip;
				}
			}
			RFlagItem *fi = anal->flb.get_at (anal->flb.f, addr, false);
			if (!fi || strstr (fi->name, "sym.")) {
				if ((addr + delay.un_idx - oplen) == fcn->addr) {
					if (r_anal_block_relocate (bb, bb->addr + oplen, bb->size - oplen)) {
						fcn_rename_readdr (fcn, fcn->addr + oplen);
						if (walk_block_removed (w, bb)) {
							gotoBeach (R_ANAL_RET_ERROR);
						}
						idx = delay.un_idx;
						r_anal_op_fini (op);
						goto repeat;
					}
				}
			}
			const ut32 optype = op->type & R_ANAL_OP_TYPE_MASK;
			if (optype == R_ANAL_OP_TYPE_NOP && entry_is_stated (anal, at)) {
				goto noskip;
			}
			switch (optype) {
			case R_ANAL_OP_TYPE_TRAP:
			case R_ANAL_OP_TYPE_ILL:
			case R_ANAL_OP_TYPE_NOP:
				nop_prefix_cnt++;
				if (nop_prefix_cnt > MAX_NOP_PREFIX_CNT) {
					gotoBeach (R_ANAL_RET_ERROR);
				}
				if (r_anal_block_relocate (bb, at + op->size, bb->size)) {
					addr = at + op->size;
					fcn_rename_readdr (fcn, addr);
					if (walk_block_removed (w, bb)) {
						gotoBeach (R_ANAL_RET_ERROR);
					}
					r_anal_op_fini (op);
					// force function rename if needed
					goto repeat;
				}
			}
		}
noskip:
		if (op->hint.new_bits) {
			r_anal_hint_set_bits (anal, op->jump, op->hint.new_bits);
		}
		if (idx > 0 && !overlapped) {
			bbg = bbget (anal, at, anal->opt.jmpmid);
			if (bbg && bbg != bb) {
				bb->jump = at;
				if (bbg->addr == at || (anal->opt.jmpmid && r_anal_is_aligned (anal, at))) {
					RAnalBlock *split = r_anal_block_split (bbg, at);
					walk_join (w, bbg, split);
					r_unref (split);
				}
				overlapped = true;
				R_LOG_DEBUG ("Overlapped at 0x%08"PFMT64x, at);
			}
		}
		if (flagends && !flagbounds && fcn->addr != at) {
			RFlagItem *flag = anal->flag_get (anal->flb.f, false, at);
			if (flag && (r_str_startswith (flag->name, "sym") || hides_symbol (anal, flag, at))) {
				gotoBeach (R_ANAL_RET_END);
			}
		}
		if (!overlapped) {
			const ut64 newbbsize = bb->size + oplen;
			if (newbbsize > MAX_FCN_SIZE) {
				gotoBeach (R_ANAL_RET_ERROR);
			}
			r_anal_block_set_size (bb, newbbsize);
			if (!r_anal_bb_set_offset (bb, bb->ninstr++, at - bb->addr)) {
				gotoBeach (R_ANAL_RET_ERROR);
			}
			fcn->ninstr++;
			if (is_arm && bits == 16 && (it.then_addr || op->type == R_ANAL_OP_TYPE_NULL)) {
				bb = thumb_it_block (bb, &it, op);
			}
			if (anal->opt.vars && anal->opt.vars_maxbbsize > 0 && bb->size > (ut64)anal->opt.vars_maxbbsize) {
				R_LOG_DEBUG ("Stopping analysis on oversized block at 0x%08"PFMT64x" for variable analysis (%"PFMT64u" bytes)", bb->addr, bb->size);
				gotoBeach (R_ANAL_RET_END);
			}
		}
		idx += oplen;
		r_anal_block_reg_usage (bb, op);
		delay.un_idx = idx;
		if (anal->opt.delay && op->delay > 0 && !delay.pending) {
			// Handle first pass through a branch delay jump:
			// Come back and handle the current instruction later.
			// Save the location of it in `delay.idx`
			// note, we have still increased size of basic block
			// (and function)
			R_LOG_DEBUG ("Enter branch delay at 0x%08"PFMT64x ". bb->sz=%"PFMT64u, at - oplen, bb->size);
			delay.idx = idx - oplen;
			delay.cnt = op->delay;
			delay.pending = 1; // we need this in case the actual idx is zero...
			delay.adjust = !overlapped; // adjustment is required later to avoid double count
			r_anal_op_fini (op);
			continue;
		}
		if (delay.cnt > 0) {
			// if we had passed a branch delay instruction, keep
			// track of how many still to process.
			delay.cnt--;
			if (!delay.cnt) {
				R_LOG_DEBUG ("Last branch delayed opcode at 0x%08"PFMT64x ". bb->sz=%"PFMT64u, addr + idx - oplen, bb->size);
				delay.after = idx;
				idx = delay.idx;
				// At this point, we are still looking at the
				// last instruction in the branch delay group.
				// Next time, we will again be looking
				// at the original instruction that entered
				// the branch delay.
			}
		} else if (op->delay > 0 && delay.pending) {
			R_LOG_DEBUG ("Revisit branch delay jump at 0x%08"PFMT64x ". bb->sz=%"PFMT64u, addr + idx - oplen, bb->size);
			// This is the second pass of the branch delaying opcode
			// But we also already counted this instruction in the
			// size of the current basic block, so we need to fix that
			if (delay.adjust) {
				r_anal_block_set_size (bb, (ut64)addrbytes * (ut64)delay.after);
				fcn->ninstr--;
				R_LOG_DEBUG ("Correct for branch delay @ %08"PFMT64x " bb.addr=%08"PFMT64x " corrected.bb=%"PFMT64u" f.uncorr=%"PFMT64u,
						addr + idx - oplen, bb->addr, bb->size, r_anal_function_linear_size (fcn));
			}
			// Next time, we go to the opcode after the delay count
			// Take care not to use this below, use delay.un_idx instead ...
			idx = delay.after;
			delay.pending = delay.after = delay.idx = delay.adjust = 0;
		}
		// Note: if we got two branch delay instructions in a row due to an
		// compiler bug or junk or something it wont get treated as a delay
		const int stack_before = fcn->stack;
		switch (op->stackop) {
		case R_ANAL_STACK_INC:
			fcn_stack_delta (fcn, bb, op->stackptr);
			break;
		case R_ANAL_STACK_RESET:
			if (fcn->stack == INT_MAX) {
				fcn->stack = 0;
			}
			bb->stackptr = 0;
			break;
		default:
			break;
		}
		const st64 synced_from = fcn->stack;
		r_anal_function_syncstack (fcn, op);
		if (fcn->stack != synced_from) {
			bb->stackptr = (bb->stackptr == INT_MAX)? fcn->stack: bb->stackptr + (fcn->stack - synced_from);
		}
		if ((op->ptr || (op->refptr > 0 && op->direction)) && op->ptr != UT64_MAX && op->ptr != UT32_MAX) {
			// swapped parameters wtf
			// its read or wr
			RAnalRefType dir = 0;
			if (op->direction & R_ANAL_OP_DIR_READ) {
				dir |= R_ANAL_REF_TYPE_READ;
			}
			if (op->direction & R_ANAL_OP_DIR_REF) {
				dir |= R_ANAL_REF_TYPE_READ;
			}
			if (op->direction & R_ANAL_OP_DIR_WRITE) {
				dir |= R_ANAL_REF_TYPE_WRITE;
			}
			if (op->direction & R_ANAL_OP_DIR_EXEC) {
				dir |= R_ANAL_REF_TYPE_EXEC;
			}
			r_anal_xrefs_setf (anal, fcn, op->addr, op->ptr, R_ANAL_REF_TYPE_DATA | dir);
		}
		if (anal->opt.vars && !varset) {
			// XXX uses op.src/dst and fails because regprofile invalidates the regitems
			// lets just call this BEFORE retpoline() to avoid such issue
			r_anal_extract_vars (anal, fcn, op);
		}
		// this call may cause regprofile changes which cause ranalop.regitem references to be invalid
		analyze_retpoline (anal, op);
#if 0
		RListIter *eiter;
		RAnalPlugin *p;
		r_list_foreach (anal->eligible, eiter, p) {
			RAnalOpFlow res = {0};
			if (p->opflow) {
				res = p->opflow (anal, op);
				if (res.jmptbl_found) {
					eprintf ("JUMP TABLE FOUND\n");
				}
			}
		}
#endif
		switch (op->type & R_ANAL_OP_TYPE_MASK) {
		case R_ANAL_OP_TYPE_CMOV:
		case R_ANAL_OP_TYPE_MOV:
			last_is_reg_mov_lea = false;
			if (is_arm) { // mov lr, pc
				if (op_dst && op_src && !strcmp (op_dst, "lr") && !strcmp (op_src, "pc")) {
					last_is_mov_lr_pc = true;
				}
			}
			// a load or store through sp names sp as a base; only a register move makes bp the frame pointer
			if (fcn->stack != INT_MAX && op_is_set_bp (anal, op_dst, op_src) && !dst->memref && !src0->memref) {
				fcn->bp_off = fcn->stack;
				fcn->bp_from_sp = true;
			}
			// Is this a mov of immediate value into a register?
			if (dst && dst->reg && op->val > 0 && op->val != UT64_MAX) {
				last_reg_mov_lea_name = dst->reg;
				last_reg_mov_lea_val = op->val;
				last_is_reg_mov_lea = true;
			}
			// skip mov reg, reg
			if (anal->opt.jmptbl && op->scale && op->ireg) {
				movdisp = op->disp;
				movdisp_addr = op->addr;
				movscale = op->refptr? op->refptr: op->ptrsize? op->ptrsize: op->scale;
				movbasereg = src0? src0->reg: NULL;
			}
			if (anal->opt.hpskip && op_dst && op_src && !strcmp (op_src, op_dst)) {
				const int skip_ret = skip_hp (anal, fcn, op, bb, addr, oplen, delay.un_idx, &idx);
				if (skip_ret == 1) {
					r_anal_op_fini (op);
					goto repeat;
				}
				if (skip_ret == 2) {
					gotoBeach (R_ANAL_RET_END);
				}
			}
			break;
		case R_ANAL_OP_TYPE_LEA:
			last_is_reg_mov_lea = false;
			// if first byte in op->ptr is 0xff, then set leaddr assuming its a jumptable
#if 0
			{
				ut8 buf[4];
				anal->iob.read_at (anal->iob.io, op->ptr, buf, sizeof (buf));
				if ((buf[2] == 0xff || buf[2] == 0xfe) && buf[3] == 0xff) {
					RLeaddrPair *pair = R_NEW0 (RLeaddrPair);
					pair->op_addr = op->addr;
					pair->leaddr = op->ptr; // XXX movdisp is dupped but seems to be trashed sometimes(?), better track leaddr separately
					r_list_append (anal->leaddrs, pair);
				}
				if (op_is_set_bp (anal, op_dst, op_src)) {
					fcn->bp_off = fcn->stack - op->src[0]->delta;
				}
				if (op->dst && op->dst->reg && op->dst->reg->name && op->ptr > 0 && op->ptr != UT64_MAX) {
					free (last_reg_mov_lea_name);
					if ((last_reg_mov_lea_name = strdup (op->dst->reg->name))) {
						last_reg_mov_lea_val = op->ptr;
						last_is_reg_mov_lea = true;
					}
				}
			}
#else
			if (op->ptr != UT64_MAX) {
				RLeaddrPair *pair = R_NEW0 (RLeaddrPair);
				pair->op_addr = op->addr;
				pair->leaddr = op->ptr; // XXX movdisp is dupped but seems to be trashed sometimes(?), better track leaddr separately
				pair->reg = op->reg
					? strdup (op->reg)
					: dst && dst->reg
					? strdup (dst->reg)
					: NULL;
				lea_cnt++;
				r_list_append (anal->leaddrs, pair);
			}
			if (fcn->stack != INT_MAX && op_is_set_bp (anal, op_dst, op_src)) {
				fcn->bp_off = fcn->stack - src0->delta;
				fcn->bp_from_sp = true;
			}
			if (dst && dst->reg && op->ptr > 0 && op->ptr != UT64_MAX) {
				last_reg_mov_lea_name = dst->reg;
				last_reg_mov_lea_val = op->ptr;
				last_is_reg_mov_lea = true;
			}
			if (op->type == R_ANAL_OP_TYPE_ADD && dst && dst->reg && last_reg_mov_lea_name && !strcmp (dst->reg, last_reg_mov_lea_name) && op->val != UT64_MAX) {
				last_reg_mov_lea_val += op->val;
			}
#endif
#if JTDBG
			eprintf ("0x%08llx - LEA 0x%llx\n", op->addr, op->ptr);
#endif
			// skip lea reg,[reg]
			if (anal->opt.hpskip && op_dst && op_src && !strcmp (op_src, op_dst)) {
				const int skip_ret = skip_hp (anal, fcn, op, bb, at, oplen, delay.un_idx, &idx);
				if (skip_ret == 1) {
					r_anal_op_fini (op);
					goto repeat;
				}
				if (skip_ret == 2) {
					gotoBeach (R_ANAL_RET_END);
				}
			}
			// AArch64 tables can have separate table and case bases. Resolve
			// them at BR instead of treating this ADR as both bases.
			if (anal->opt.jmptbl && !(is_arm && bits == 64)) {
				RAnalOp jmp_aop = {0};
				ut64 jmptbl_addr = op->ptr;
				ut64 casetbl_addr = op->ptr;
				if (is_delta_pointer_table (ra, anal, fcn, op->addr, op->ptr, &jmptbl_addr, &casetbl_addr, &jmp_aop)) {
					ut64 table_size, default_case = 0;
					st64 case_shift = 0;
					// we require both checks here since try_get_jmptbl_info uses
					// BB info of the final jmptbl jump, which is no present with
					// is_delta_pointer_table just scanning ahead
					// try_get_delta_jmptbl_info doesn't work at times where the
					// lea comes after the cmp/default case cjmp, which can be
					// handled with try_get_jmptbl_info
					ut64 addr = jmp_aop.addr;
					bool ready = false;
					if (try_get_jmptbl_info (anal, fcn, addr, bb, &table_size, &default_case, &case_shift)) {
						ready = true;
					} else if (try_get_delta_jmptbl_info (anal, fcn, addr, op->addr, &table_size, &default_case, &case_shift)) {
						ready = true;
					}
					// TODO: -1-
					if (ready) {
						const bool has_jmptbl = casetbl_addr == op->ptr
							? r_anal_jmptbl_walk (anal, fcn, bb, addr, case_shift, jmptbl_addr, op->ptr, 4, table_size, default_case, 4, &sink)
							: try_walkthrough_casetbl (anal, fcn, bb, addr, case_shift, jmptbl_addr, casetbl_addr, op->ptr, 4, table_size, default_case, 4, &sink);
						if (has_jmptbl) {
							r_anal_switch_op_add_deps (anal, addr, op->addr, addr);
							anal->lea_jmptbl_ip = addr;
							ret = true;
						}
					}
				}
				r_anal_op_fini (&jmp_aop);
			}
			break;
		case R_ANAL_OP_TYPE_LOAD: ;
			// An arm64 load whose base the last adrp wrote reads page plus displacement: the slot itself, not the page
			if (is_arm && bits == 64 && op->ptr == UT64_MAX && last_is_reg_mov_lea
					&& last_reg_mov_lea_name && src0 && src0->reg && !strcmp (src0->reg, last_reg_mov_lea_name)) {
				op->ptr = last_reg_mov_lea_val + src0->delta;
				r_anal_xrefs_setf (anal, fcn, op->addr, op->ptr, R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_READ);
			}
			// R2R db/anal/arm db/esil/apple
			//v1 = UT64_MAX; // reset v1 jmptable pointer value for mips only
			// on stm8 this must be disabled.. but maybe we need a global option to disable icod refs
			const bool want_icods = anal->opt.icods && !is_stm8 && op->refptr != 1;
#if JTDBG
			if (anal->opt.jmptbl) {
				eprintf ("0x%08llx - LDRB %d\n", op->addr, op->ptrsize);
				// eprintf ("JMPTBL %d\n", );
			}
#endif
			loadsize = op->ptrsize;
			if (want_icods && anal->iob.is_valid_offset (anal->iob.io, op->ptr, 0)) {
				// TODO: what about the qword loads!??!?
				ut8 dd[4] = {0};
				if (anal->iob.read_at (anal->iob.io, op->ptr, (ut8 *)dd, sizeof (dd)) == sizeof (dd)) {
					// if page have exec perms
					ut64 da = (ut64)r_read_ble32 (dd, R_ARCH_CONFIG_IS_BIG_ENDIAN (anal->config));
					if (da != UT32_MAX && da != UT64_MAX && anal->iob.is_valid_offset (anal->iob.io, da, 0)) {
						/// TODO: this must be CODE | READ , not CODE|DATA, but raises 10 fails
						if (is_mips && anal->opt.jmptbl) {
							if (op_dst && !strcmp (op_dst, "v1")) {
								// eprintf("iftarget is v1 (%s) %llx %llx\n", esil, op->ptr, da);
								v1 = da;
							}
						}
						// r_anal_xrefs_set (anal, op->addr, da, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_DATA);
						// Register an indirect code pointer reference
						r_anal_xrefs_setf (anal, fcn, op->addr, da, R_ANAL_REF_TYPE_ICOD | R_ANAL_REF_TYPE_EXEC);
					} else {
						R_LOG_DEBUG ("Invalid refs 0x%08"PFMT64x" .. 0x%08"PFMT64x" .. 0x%08"PFMT64x" not adding", op->addr, op->ptr, da);
						/// XXX this breaks the db/esil/apple tests
					//	r_meta_set (anal, R_META_TYPE_DATA, op->ptr, 4, "");
					}
				}
				// maybe optional or in the else
				// r_anal_xrefs_set (anal, op->addr, op->ptr, R_ANAL_REF_TYPE_DATA);
				if (anal->opt.loads) {
					// set this address as data if destination is not code
					r_meta_set (anal, R_META_TYPE_DATA, op->ptr, 4, "");
				}
			}
			break;
			// Case of valid but unused "add [rax], al"
		case R_ANAL_OP_TYPE_ADD:
			if (is_mips) {
				if (anal->opt.jmptbl && v1 != UT64_MAX) {
					// TODO: ensure we add in v1 // const char *esil = r_strbuf_get (&op->esil);
					v1 += (st32)op->val;
					// align v1
					while (v1 & 3) {
						v1++;
					}
					R_LOG_DEBUG ("[0x%"PFMT64x"]============= 0x%"PFMT64x, op->addr, v1);
				}
			} else if (is_arm) {
				// bits is already cached
				if (bits == 64) {
#if JTDBG
					eprintf ("0x%08llx - ADD %lld\n", op->addr, op->val);
#endif
					// Finalise `adrp Rd, page; add Rd, Rd, #imm` by bumping
					// the matching leaddr entry. Done per-register so that
					// multiple in-flight adrp's don't cross-contaminate.
					if (op->val != UT64_MAX && dst && dst->reg && src0 && src0->reg
							&& !strcmp (dst->reg, src0->reg)) {
						r_anal_jmptbl_leaddrs_bump (anal->leaddrs, dst->reg, op->val);
					}
					last_is_reg_mov_lea = false;
#if 0
					ut64 casetbl_addr = jmptbl_addr;
					RAnalOp jmp_aop ;
					if (jmptbl_addr != UT64_MAX) {
						eprintf ("CHKLS PTR TABLE AT %llx\n", jmptbl_addr);
						if (is_delta_pointer_table (ra, anal, fcn, op->addr, op->ptr, &jmptbl_addr, &casetbl_addr, &jmp_aop)) {
							eprintf("ISDELTA\n");
						}
					}
#endif
				} else if (bits == 32) {
					if (len >= 4 && !memcmp (buf, "\x00\xe0\x8f\xe2", 4)) {
						// add lr, pc, 0 //
						last_is_add_lr_pc = true; // TODO: support different values, not just 0
					}
				}
			}
			if (anal->opt.ijmp) {
				if ((op->size + 4 <= bytes_read) && !memcmp (buf + op->size, "\x00\x00\x00\x00", 4)) {
					r_anal_block_set_size (bb, bb->size - oplen);
					op->type = R_ANAL_OP_TYPE_RET;
					gotoBeach (R_ANAL_RET_END);
				}
			}
			break;
		case R_ANAL_OP_TYPE_ILL:
			gotoBeach (R_ANAL_RET_END);
		case R_ANAL_OP_TYPE_TRAP:
			gotoBeach (R_ANAL_RET_END);
		case R_ANAL_OP_TYPE_SWI:
			if (op->eob) {
				if (op->jump != UT64_MAX) {
					if (!overlapped) {
						bb->jump = op->jump;
					}
					if (anal->opt.jmpref) {
						r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
					}
				}
				gotoBeach (R_ANAL_RET_END);
			}
			break;
		case R_ANAL_OP_TYPE_NOP:
			// do nothing, because the nopskip goes before this switch
			break;
		case R_ANAL_OP_TYPE_JMP:
			if (op->jump == UT64_MAX) {
				gotoBeach (R_ANAL_RET_END);
			}
			// a function starting with a jump is a link of the chain, not its first site
			if (anal->opt.chain && anal->iob.io && op->addr != fcn->addr) {
				// the flag checks below may end the block before jmpref records the resolved target
				const bool resolved = chain_resolve (w, op, code_perm, true);
				if (resolved && walk_block_removed (w, bb)) {
					gotoBeach (R_ANAL_RET_ERROR);
				}
				if (resolved && anal->opt.jmpref) {
					(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
				}
			}
			{
				RFlagItem *fi = anal->flb.get_at (anal->flb.f, op->jump, false);
				if (fi) {
					if (strstr (fi->name, "imp.")) {
						gotoBeach (R_ANAL_RET_END);
					} else if (strstr (fi->name, "sym.") || r_str_startswith (fi->name, "fcn.")) {
						gotoBeach (R_ANAL_RET_END);
					}
				}
			}
			if (r_cons_is_breaked (cons)) {
				gotoBeach (R_ANAL_RET_END);
			}
			if (anal->opt.jmpref) {
				(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
			}
			if (!anal->opt.jmpabove && (op->jump < fcn->addr)) {
				gotoBeach (R_ANAL_RET_END);
			}
			if (r_anal_noreturn_at (anal, op->jump)) {
				gotoBeach (R_ANAL_RET_END);
			}
			{
				bool must_eob = true;
				RIOMap *map = anal->iob.map_get_at (anal->iob.io, addr);
				if (map) {
					must_eob = ! r_io_map_contain (map, op->jump);
				}
				if (must_eob) {
					op->jump = UT64_MAX;
					gotoBeach (R_ANAL_RET_END);
				}
			}
#if FIX_JMP_FWD
			bb->jump = op->jump;
			bb->fail = UT64_MAX;
			FITFCNSZ ();
			gotoBeach (R_ANAL_RET_END);
#else
			if (!overlapped) {
				bb->jump = op->jump;
				bb->fail = UT64_MAX;
			}
			if (!anal->opt.tailcall || !w->follow) {
				goto beach;
			}
			// TAILCALL CHECKS BELOW
			{ // An existing function, function flag or prelude marks a tail call.
				ut8 buf[32];
				const int nread = anal->iob.read_at (anal->iob.io, op->jump, (ut8 *)buf, sizeof (buf));
				RAnalFunction *nfcn = r_anal_get_function_at (anal, op->jump);
				RFlagItem *flag = anal->flag_get? anal->flag_get (anal->flb.f, false, op->jump): NULL;
				bool function_flag = flag && flag->space && !strcmp (flag->space->name, R_FLAGS_FS_FUNCTIONS);
				if (nfcn || function_flag || (nread > 0 && r_anal_is_prelude (anal, op->jump, buf, nread)
					&& !jump_in_own_symbol (anal, fcn, op->jump))) {
					R_LOG_DEBUG ("tail call jump found at 0x%08"PFMT64x, op->addr);
					// XXX using type-jump wont analyze the destination as a function
					// walking it from here wont make it analyze it either
#if 0
					(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CALL | R_ANAL_REF_TYPE_EXEC);
#else
					(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_JUMP | R_ANAL_REF_TYPE_EXEC);
					if (!nfcn && !is_pending_function_entry (anal, op->jump)) {
						nfcn = r_anal_create_function (anal, tailcall_name (anal, op->jump), op->jump, 0, NULL);
						if (!nfcn) {
							nfcn = r_anal_create_function (anal, NULL, op->jump, 0, NULL);
						}
						if (walk_block_removed (w, bb)) {
							gotoBeach (R_ANAL_RET_ERROR);
						}
						if (anal->fcn_depth < MAX_TAILCALL_DEPTH) {
							r_anal_function (anal, nfcn? nfcn: fcn, op->jump, R_ANAL_REF_TYPE_CALL);
							if (walk_block_removed (w, bb)) {
								gotoBeach (R_ANAL_RET_ERROR);
							}
						} else if (nfcn) {
							// deeper chains are walked by the outermost call instead of nesting on the stack
							RVecAnalAddr_push_back (&anal->tailcalls, &op->jump);
						}
					}
					// cmd.fcn.new may have written io, so the next block reads it again
					w->ra.cache_addr = UT64_MAX;
#endif
					gotoBeach (R_ANAL_RET_END);
				}
			}
			walk_defer (w, op->jump, fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
			inherit = true;
			int tc = anal->opt.tailcall_delta;
			if (tc) {
				int diff = op->jump - op->addr;
				if (tc > 0 && R_ABS (diff) > tc) {
					(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CALL | R_ANAL_REF_TYPE_EXEC);
					gotoBeach (R_ANAL_RET_END);
				}
			}
			goto beach;
#endif
			break;
		case R_ANAL_OP_TYPE_SUB:
			if (op->val != UT64_MAX && op->val > 0) {
				// if register is not stack
				anal->cmpval = op->val;
			}
			break;
		case R_ANAL_OP_TYPE_CMP:
			{
				ut64 val = (is_x86 || is_arm || is_v850)? op->val : op->ptr;
				if (val) {
					anal->cmpval = val;
					bb->cmpval = anal->cmpval;
					bb->cmpreg = op->reg;
					r_anal_cond_free (bb->cond);
					bb->cond = r_anal_cond_new_from_op (op);
					if (bb->cond) {
						src0 = src1 = NULL;
					}
				}
			}
			break;
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_MCJMP:
		case R_ANAL_OP_TYPE_RCJMP:
		case R_ANAL_OP_TYPE_UCJMP:
			if (anal->opt.jmppair && is_x86 && op->jump != UT64_MAX && op->fail == op->addr + op->size) {
				ut8 next_buf[32];
				int next_read = read_ahead (ra, anal, op->fail, next_buf, sizeof (next_buf));
				if (next_read > 0) {
					RAnalOp next = {0};
					int next_len = r_anal_op (anal, &next, op->fail, next_buf, next_read, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT);
					if (next_len > 0
						&& (next.type & R_ANAL_OP_TYPE_MASK) == R_ANAL_OP_TYPE_CJMP
						&& next.jump == op->jump
						&& cond_is_inverse (op->cond, next.cond)) {
						r_anal_hint_set_fail (anal, next.addr, op->jump);
						op->fail = UT64_MAX;
						skip_fail = true;
					}
					r_anal_op_fini (&next);
				}
			}
			if (anal->opt.cjmpref) {
				const bool is_success = r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CODE);
				if (!is_success) {
					R_LOG_DEBUG ("failed to add xref @ %"PFMT64u" -> %"PFMT64u, op->addr, op->jump);
				}
			}
			if (!overlapped) {
				bb->jump = op->jump;
				bb->fail = op->fail;
			}
			if (bb->cond) {
				bb->cond->type = op->cond;
			}
			if (anal->opt.jmptbl && !is_mips) {
				if (is_arm) {
					switch (op->cond) {
					case R_ANAL_CONDTYPE_HI:
						R_LOG_DEBUG ("maxcase %" PFMT64d, anal->cmpval);
						break;
					case R_ANAL_CONDTYPE_LO:
						R_LOG_DEBUG ("lowcase %" PFMT64d, anal->cmpval);
						break;
					default:
						R_LOG_DEBUG ("unkcase %" PFMT64d, anal->cmpval);
						break;
					}
#if JTDBG
					eprintf ("0x%08llx - CJMP %lld\n", op->addr, anal->cmpval);
#endif
				}
				if (op->ptr != UT64_MAX) {
					// TODO : i assume this is for x86 only
					ut64 table_size, default_case;
					table_size = anal->cmpval + 1;
					default_case = op->fail; // is this really default case?
					if (anal->cmpval != UT64_MAX && default_case != UT64_MAX && (op->reg || op->ireg)) {
						// TODO -1
						if (op->ireg) {
							ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, 0, op->ptr, op->ptr, bits >> 3, table_size, default_case, ret, &sink);
						} else { // op->reg
							ret = walkthrough_arm_jmptbl_style (anal, fcn, bb, op->addr, op->ptr, bits >> 3, table_size, default_case, ret, &sink);
						}
						// check if op->jump and op->fail contain jump table location
						// clear jump address, because it's jump table location
						if (op->jump == op->ptr) {
							op->jump = UT64_MAX;
						} else if (op->fail == op->ptr) {
							op->fail = UT64_MAX;
						}
						anal->cmpval = UT64_MAX;
					}
				}
			}
			saved_stack = fcn->stack;
			restore = true;
			walk_defer (w, op->jump, saved_stack, WALK_CASE_NONE, UT64_MAX, 0);
			if (!skip_fail && op->fail != UT64_MAX) {
				walk_defer (w, op->fail, saved_stack, WALK_CASE_NONE, UT64_MAX, 0);
				inherit = true;
			}
			// XXX breaks mips analysis too !op->delay
			// this will be all x86, arm (at least)
			// without which the analysis is really slow,
			// presumably because each opcode would get revisited
			// (and already covered by a bb) many times
			// Delayed branches in MIPS needs to continue
			goto beach;
			break;
		case R_ANAL_OP_TYPE_SWITCH:
			if (op->switch_op && op->switch_op->cases && r_list_length (op->switch_op->cases) > 0) {
				if (!overlapped) {
					if (bb->switch_op) {
						r_anal_switch_op_free (bb->switch_op);
					}
					bb->switch_op = op->switch_op;
					op->switch_op = NULL;
					bb->fail = op->fail;
				}
				saved_stack = fcn->stack;
				restore = true;
				RListIter *cit;
				RAnalCaseOp *cop;
				RAnalSwitchOp *swop = bb->switch_op? bb->switch_op: op->switch_op;
				r_list_foreach (swop->cases, cit, cop) {
					if (cop->jump != UT64_MAX) {
						walk_defer (w, cop->jump, saved_stack, WALK_CASE, op->addr, (int)cop->value);
					}
				}
				if (op->fail != UT64_MAX) {
					walk_defer (w, op->fail, saved_stack, WALK_CASE_DEFAULT, op->addr, 0);
					inherit = true;
				}
				goto beach;
			}
			break;
		case R_ANAL_OP_TYPE_UCALL:
		case R_ANAL_OP_TYPE_RCALL:
		case R_ANAL_OP_TYPE_ICALL:
		case R_ANAL_OP_TYPE_IRCALL:
		case R_ANAL_OP_TYPE_UCCALL:
			/* call [dst] */
			// XXX: this is TYPE_MCALL or indirect-call
			(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->ptr, R_ANAL_REF_TYPE_CALL);

			if (propagate_noreturn && !(op->type & R_ANAL_OP_TYPE_COND) && r_anal_noreturn_at (anal, op->ptr)) {
				gotoBeach (R_ANAL_RET_END);
			}
			has_variadic_reg = false;
			fcn_apply_call_stack_pop (fcn, bb, op);
			break;
		case R_ANAL_OP_TYPE_CCALL:
		case R_ANAL_OP_TYPE_CALL:
			/* call dst */
			if (anal->opt.chain && anal->iob.io && op->jump != UT64_MAX) {
				if (chain_resolve (w, op, code_perm, false) && walk_block_removed (w, bb)) {
					gotoBeach (R_ANAL_RET_ERROR);
				}
			}
			(void) r_anal_xrefs_setf (anal, fcn, op->addr, op->jump, R_ANAL_REF_TYPE_CALL | R_ANAL_REF_TYPE_EXEC);

			if (propagate_noreturn && !(op->type & R_ANAL_OP_TYPE_COND) && r_anal_noreturn_at (anal, op->jump)) {
				gotoBeach (R_ANAL_RET_END);
			}
			has_variadic_reg = false;
			fcn_apply_call_stack_pop (fcn, bb, op);
			break;
		case R_ANAL_OP_TYPE_UJMP:
		case R_ANAL_OP_TYPE_RJMP:
			if (is_arm && bits == 32) {
				if (last_is_mov_lr_pc) {
					break;
				}
				if (last_is_add_lr_pc) {
					op->type = R_ANAL_OP_TYPE_CALL;
					op->fail = op->addr + 4;
					break;
				}
			} else if (is_arm && bits == 64) {
				// arm64 jmptbl dispatcher resolved in libr/anal/jmptbl.c.
				// Resolved or not, the br ends the block: nothing after it is
				// reached by falling through.
				const ut64 target = arm64_branch_target (anal, bb, op);
				RIOMap *map = anal->iob.map_get_at (anal->iob.io, op->addr);
				if (target != UT64_MAX && !(target & 3) && map && r_io_map_contain (map, target)
						&& (anal->opt.jmpabove || target >= fcn->addr)) {
					if (!overlapped) {
						bb->jump = target;
						bb->fail = UT64_MAX;
					}
					if (anal->opt.jmpref) {
						r_anal_xrefs_setf (anal, fcn, op->addr, target, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
					}
					walk_defer (w, target, fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
				} else if (anal->opt.jmptbl) {
					r_anal_jmptbl_arm64_from_br (anal, fcn, bb, op, loadsize, &sink);
				}
				anal->cmpval = 0;
				loadsize = 0;
				gotoBeach (R_ANAL_RET_NOP);
			} else if (is_mips && anal->opt.jmptbl) {
				// lw v1, -0x7fc4(gp) ; gp = 0x684c00 - 0x7fc4 // read 4 bytes at gp-0x7fc4
				// sll v0, s0, 2   // select the case from the pointer table * 4
				// addiu v1, v1, 0x74b4 ; [gp-0x7fc4] + 0x74b4 ;; is jmptbl_ptr_addr
				// addu v0, v0, v1 // increment the pointer
				ut64 jmptbl_ptr_addr = v1; // 0x005a74b4;
				ut64 default_case = UT64_MAX; // op->addr + 8;
				int tablesize = 0;
				ut64 tblptr = v1;
				while (1) {
					ut8 dd[4];
					// read le32 until the number is not negative
					if (anal->iob.read_at (anal->iob.io, tblptr, (ut8 *)dd, sizeof (dd)) != sizeof (dd)) {
						break;
					}
					// if page have exec perms
					st32 n = (st32)r_read_ble32 (dd, R_ARCH_CONFIG_IS_BIG_ENDIAN (anal->config));
					if (n >= -1) {
						break;
					}
					tblptr += 4;
					tablesize ++;
				}
				tablesize *= 4;
				ut64 tblloc = jmptbl_ptr_addr;
				int sz = 4;
				ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, 0,
						tblloc, jmptbl_ptr_addr, sz, tablesize, default_case, ret, &sink);
			} else if (is_v850 && anal->opt.jmptbl) {
				int ptsz = (anal->cmpval && anal->cmpval != UT64_MAX)? anal->cmpval + 1: 4;
				if ((int)anal->cmpval > 0) {
					ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr,
							0, op->addr + 2, op->addr + 2, 2, ptsz, 0, ret, &sink);
				}
				gotoBeach (R_ANAL_RET_END);
				break;
			}
			/* fall through */
		case R_ANAL_OP_TYPE_MJMP:
		case R_ANAL_OP_TYPE_IJMP:
		case R_ANAL_OP_TYPE_IRJMP:
			// if the next instruction is a symbol
			if (anal->opt.ijmp && next_instruction_is_symbol (anal, op)) {
				gotoBeach (R_ANAL_RET_END);
			}
			// switch statement
			// gates every case: movdisp walks these too (bash 0x432b1)
			// on an already-owned block `bb` is still the walk's start block, not the owner of this jump
			if (!overlapped && anal->opt.jmptbl && anal->lea_jmptbl_ip != op->addr
					&& !is_pcrel_jmp (anal, op)) {
				ut8 buf[32]; // 32 bytes is enough to hold any instruction.
					// op->ireg since rip relative addressing produces way too many false positives otherwise
					// op->ireg is 0 for rip relative, "rax", etc otherwise
				if (op->ptr != UT64_MAX && op->ireg) { // direct jump
					ut64 table_size, default_case;
					st64 case_shift = 0;
					if (try_get_jmptbl_info (anal, fcn, op->addr, bb, &table_size, &default_case, &case_shift)) {
						bool case_table = false;
						RAnalOp prev_op_storage;
						r_anal_op_init (&prev_op_storage);
						const int nread = anal->iob.read_at (anal->iob.io, op->addr - op->size, buf, sizeof (buf));
						// out-of-order prev-op probe: must stay non-STATEFUL
						if (nread > 0 && r_anal_op (anal, &prev_op_storage, op->addr - op->size, buf, nread, R_ARCH_OP_MASK_VAL) > 0) {
							RAnalValue *prev_dst = RVecRArchValue_at (&prev_op_storage.dsts, 0);
							bool prev_op_has_dst_name = prev_dst && prev_dst->reg;
							bool op_has_src_name = src0 && src0->reg;
							bool same_reg = (op->ireg && prev_op_has_dst_name && !strcmp (op->ireg, prev_dst->reg))
								|| (op_has_src_name && prev_op_has_dst_name && !strcmp (src0->reg, prev_dst->reg));
							if (prev_op_storage.type == R_ANAL_OP_TYPE_MOV && prev_op_storage.disp && prev_op_storage.disp != UT64_MAX && same_reg) {
								//	movzx reg, byte [reg + case_table]
								//	jmp dword [reg*4 + jump_table]
								if (try_walkthrough_casetbl (anal, fcn, bb, op->addr, case_shift, op->ptr, prev_op_storage.disp, op->ptr, bits >> 3, table_size, default_case, ret, &sink)) {
									r_anal_switch_op_add_deps (anal, op->addr, prev_op_storage.addr, op->addr);
									ret = case_table = true;
								}
							}
						}
						r_anal_op_fini (&prev_op_storage);
						if (!case_table) {
							ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, case_shift, op->ptr, op->ptr, bits >> 3, table_size, default_case, ret, &sink);
						}
					}
				} else if (op->ptr != UT64_MAX && op->reg) { // direct jump
					ut64 table_size, default_case;
					st64 case_shift = 0;
					if (try_get_jmptbl_info (anal, fcn, op->addr, bb, &table_size, &default_case, &case_shift)) {
						ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, case_shift, op->ptr, op->ptr, bits >> 3, table_size, default_case, ret, &sink);
					}
				} else if (movdisp != UT64_MAX) {
					st64 case_shift = 0;
					ut64 table_size, default_case;
					ut64 jmptbl_base = 0; //UT64_MAX;
					ut64 lea_op_off = UT64_MAX;
					ut64 dep_from = movdisp_addr;
					RListIter *iter;
					RLeaddrPair *pair;
					if (movbasereg) {
						// find nearest candidate leaddr before op.addr
						r_list_foreach_prev (anal->leaddrs, iter, pair) {
							if (pair->op_addr >= op->addr) {
								continue;
							}
							if ((lea_op_off == UT64_MAX || lea_op_off > op->addr - pair->op_addr) && pair->reg && !strcmp (movbasereg, pair->reg)) {
								lea_op_off = op->addr - pair->op_addr;
								dep_from = pair->op_addr;
								jmptbl_base = pair->leaddr;
							}
						}
					}
					if (!try_get_jmptbl_info (anal, fcn, op->addr, bb, &table_size, &default_case, &case_shift)) {
						table_size = 0;
						default_case = UT64_MAX;
					}
					ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, case_shift, jmptbl_base + movdisp, jmptbl_base, movscale, table_size, default_case, ret, &sink);
					r_anal_switch_op_add_deps (anal, op->addr, dep_from, op->addr);
					anal->cmpval = UT64_MAX;
#if 0
				} else if (movdisp != UT64_MAX) {
					ut64 table_size, default_case;
					st64 case_shift;
					if (try_get_jmptbl_info (anal, fcn, op->addr, bb, &table_size, &default_case, &case_shift)) {
						op->ptr = movdisp;
						ret = r_anal_jmptbl_walk (anal, fcn, bb, op->addr, case_shift, op->ptr, op->ptr, bits >> 3, table_size, default_case, ret, &sink);
					}
					movdisp = UT64_MAX;
#endif
				} else if (is_arm) {
#if JTDBG
					eprintf ("0x%08llx - BX %d\n", op->addr, op->ptrsize);
#endif
					if (op->ptrsize == 0 && anal->config->bits == 64) {
						if (op->reg && op->ireg) {
							// braa x16, x17 (when bra takes 2 args we skip jump tables dont do that
							goto analopfinish;
						}
						int nreg = (op->reg && *op->reg == 'x')? atoi (op->reg + 1): 0xff;
						if (nreg > 16) {
							// x17 is used for the imports, ignoring that cases
							goto analopfinish;
						}
						if (lea_cnt < 2) {
							while (lea_cnt > 0) {
								r_list_delete (anal->leaddrs, r_list_tail (anal->leaddrs));
								lea_cnt--;
							}
							goto analopfinish;
						}
#if 0
					CODE
						// swift compiler can use ANY register for BR or ADR
						adrp x9, sym.func.100004000
						add x9, x9, 0x114
						adr x10, 0x100004048  // this is why we use op->addr-12
						ldrsw x11, [x9, x8, lsl 2]
						add x10, x10, x11
						br x10 // x10+x11 taking the delta from x9
					ALGO
						x10 = [..4000+0x114]
#endif
						RLeaddrPair *la;
						RListIter *iter;
						ut64 table_addr = UT64_MAX;
						int count = 0;
						r_list_foreach_prev (anal->leaddrs, iter, la) {
							table_addr = la->leaddr;
							if (count == 1) {
								break;
							}
							count++;
						}
						// table_addr = 0x100004114;
#if 0
						table_addr = 0x183997048;
						eprintf ("IFSIH 0x%llx\n", table_addr);
						// try_walkthrough_casetbl (anal, fcn, bb, op->addr, case_shift, op->ptr, prev_op->disp, op->ptr, anal->config->bits >> 3, table_size, default_case, ret, &sink);
						ret = r_anal_jmptbl_walk (anal,
								fcn, bb,
								op->addr + 8, 0,
								table_addr,
								op->addr + 4, 1,
								6, // table size is autodetected
								UT64_MAX, ret, &sink);
#else
						const bool has_jmptbl = r_anal_jmptbl_walk (anal,
								fcn, bb,
								op->addr - 12, 0,
								table_addr,
								op->addr + 4, 4,
								0, // table size is autodetected
								UT64_MAX, ret, &sink);
						if (has_jmptbl) {
							r_anal_switch_op_add_deps (anal, op->addr - 12, op->addr - 12, op->addr);
							ret = true;
						}
#endif
						// skip inlined jumptable
						// idx += table_size;
					} else if (op->ptrsize == 1 || op->ptrsize == 2) { // TBB or TBH
						ThumbTable *table = RVecThumbTable_emplace_back (&w->thumb_tables);
						const char *reg = r_str_constpool_get (&anal->constpool, op->ireg);
						if (R_UNLIKELY (!table || (op->ireg && !reg))) {
							R_LOG_ERROR ("Cannot defer Thumb table at 0x%08"PFMT64x, op->addr);
							w->failed = true;
							gotoBeach (R_ANAL_RET_ERROR);
						}
						*table = (ThumbTable){ op->addr, anal->cmpval, reg, fcn->stack, op->size, op->ptrsize };
						gotoBeach (R_ANAL_RET_END);
					}
				}
			}
			if (anal->lea_jmptbl_ip == op->addr) {
				anal->lea_jmptbl_ip = UT64_MAX;
			}
			if (anal->opt.ijmp) {
				// both targets run after this block ends, so a scan that goes on keeps its own stack
				walk_defer (w, op->jump, fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
				walk_defer (w, op->fail, fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
				inherit = true;
				if (overlapped) {
					goto analopfinish;
				}
				if (r_anal_noreturn_at (anal, op->jump) || op->eob) {
					goto analopfinish;
				}
			} else {
analopfinish:
				if (op->type == R_ANAL_OP_TYPE_RJMP) {
					gotoBeach (R_ANAL_RET_NOP);
				} else {
					gotoBeach (R_ANAL_RET_END);
				}
			}
			break;
		case R_ANAL_OP_TYPE_PUSH:
			last_is_push = true;
			last_push_addr = op->val;
			if (anal->iob.is_valid_offset (anal->iob.io, last_push_addr, 1)) {
				(void) r_anal_xrefs_setf (anal, fcn, op->addr, last_push_addr, R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_WRITE);
			}
			break;
		case R_ANAL_OP_TYPE_UPUSH:
			if ((op->type & R_ANAL_OP_TYPE_REG) && last_is_reg_mov_lea \
				&& (src0 && src0->reg && !strcmp (src0->reg, last_reg_mov_lea_name))) {
				last_is_push = true;
				last_push_addr = last_reg_mov_lea_val;
				if (anal->iob.is_valid_offset (anal->iob.io, last_push_addr, 1)) {
					(void) r_anal_xrefs_setf (anal, fcn, op->addr, last_push_addr, R_ANAL_REF_TYPE_DATA | R_ANAL_REF_TYPE_WRITE);
				}
			}
			break;
		case R_ANAL_OP_TYPE_CRET:
			fcn_set_stack_pop (fcn, fcn_ret_stack_pop (fcn, op));
			/* fall through */
		case R_ANAL_OP_TYPE_COND | R_ANAL_OP_TYPE_TRAP:
			// Only the skipped path continues in this function.
			bb->fail = op->addr + op->size;
			saved_stack = fcn->stack;
			restore = true;
			walk_defer (w, bb->fail, saved_stack, WALK_CASE_NONE, UT64_MAX, 0);
			inherit = true;
			goto beach;
		case R_ANAL_OP_TYPE_RET:
			// On x86 only the immediate discards arguments, regardless of the return frame width.
			fcn_set_stack_pop (fcn, is_x86 && op->val <= UT16_MAX? (int)op->val: fcn_ret_stack_pop (fcn, op));
			if (op->family == R_ANAL_OP_FAMILY_PRIV) {
				fcn->type = R_ANAL_FCN_TYPE_INT;
			}
			if (last_is_push && anal->opt.pushret) {
				op->type = R_ANAL_OP_TYPE_JMP;
				op->jump = last_push_addr;
				bb->jump = op->jump;
				walk_defer (w, op->jump, fcn->stack, WALK_CASE_NONE, UT64_MAX, 0);
				inherit = true;
				goto beach;
			}
			if (!op->cond) {
				if (anal->verbose) {
					R_LOG_DEBUG ("RET 0x%08"PFMT64x ". overlap=%s %"PFMT64u" %"PFMT64u,
							addr + delay.un_idx - oplen, r_str_bool (overlapped),
							bb->size, r_anal_function_linear_size (fcn));
				}
				gotoBeach (R_ANAL_RET_END);
			}
			break;
		}
		// Record the final depth, including any arguments popped by a callee.
		if (w->walk_depth && !overlapped && fcn->stack != stack_before) {
			if (!w->stack_points) {
				w->stack_points = ht_uu_new0 ();
			}
			if (R_UNLIKELY (!w->stack_points || !ht_uu_update (w->stack_points, op->addr, fcn->stack))) {
				R_LOG_ERROR ("Cannot record stack depth at 0x%08"PFMT64x, op->addr);
				w->failed = true;
				gotoBeach (R_ANAL_RET_ERROR);
			}
		}
		const ut32 optype = op->type & R_ANAL_OP_TYPE_MASK;
		if (fcn->stack != INT_MAX && op_dst_writeonly && src1 && (optype == R_ANAL_OP_TYPE_ADD || optype == R_ANAL_OP_TYPE_SUB)
				&& op_is_set_bp (anal, op_dst, op_src) && !dst->memref && !src0->memref) {
			fcn->bp_off = (optype == R_ANAL_OP_TYPE_ADD)? fcn->stack - src1->imm: fcn->stack + src1->imm;
			fcn->bp_from_sp = true;
		}
#if 0
		if (anal->opt.vars && !varset) {
			// XXX uses op.src/dst and fails because regprofile invalidates the regitems
			// we must ranalop in here to avoid uaf
			r_anal_extract_vars (anal, fcn, op);
		}
#endif
		if (op->type != R_ANAL_OP_TYPE_MOV && op->type != R_ANAL_OP_TYPE_CMOV && op->type != R_ANAL_OP_TYPE_LEA) {
			last_is_reg_mov_lea = false;
		}
		if (op->type != R_ANAL_OP_TYPE_PUSH && op->type != R_ANAL_OP_TYPE_RPUSH) {
			last_is_push = false;
		}
		if (is_arm && op->type != R_ANAL_OP_TYPE_MOV) {
			last_is_mov_lr_pc = false;
		}
		if (has_variadic_reg && !(fcn->attrs & R_ANAL_FCN_ATTR_VARIADIC)) {
			variadic_reg = "rax";
#if 1
			// XXX arm_cs plugin
			bool dst_overlaps_variadic = false;
			bool dst_is_variadic = dst && dst->reg && variadic_reg;
			if (dst_is_variadic) {
				dst_is_variadic = false;
				RRegItem *ri0 = r_reg_get (anal->reg, dst->reg, R_REG_TYPE_GPR);
				RRegItem *ri1 = r_reg_get (anal->reg, variadic_reg, R_REG_TYPE_GPR);
				if (ri0 && ri1 && ri0->offset == ri1->offset) {
					dst_overlaps_variadic = true;
					// the convention passes the vector-register count in the low subregister, so only that one marks a variadic
					int lowest = ri1->size;
					RList *gprs = r_reg_get_list (anal->reg, R_REG_TYPE_GPR);
					if (gprs) {
						RRegItem *gpr;
						RListIter *gpr_iter;
						r_list_foreach (gprs, gpr_iter, gpr) {
							if (gpr->offset == ri1->offset && gpr->size < lowest) {
								lowest = gpr->size;
							}
						}
					}
					dst_is_variadic = ri0->size == lowest;
				}
				r_unref (ri0);
				r_unref (ri1);
			}
#else
			bool dst_overlaps_variadic = dst && dst->reg && variadic_reg && !strcmp (dst->reg, variadic_reg);
			bool dst_is_variadic = dst && dst->reg && variadic_reg && !strcmp (dst->reg, variadic_reg);
#endif
			bool op_is_cmp = (op->type == R_ANAL_OP_TYPE_CMP) || op->type == R_ANAL_OP_TYPE_ACMP;
			if (dst_overlaps_variadic && !op_is_cmp) {
				has_variadic_reg = false;
			} else if (op_is_cmp) {
				if (dst_is_variadic && src0 && src0->reg && (dst->reg == src0->reg)) {
					fcn->attrs |= R_ANAL_FCN_ATTR_VARIADIC;
				}
			}
		}
	}
beach:
	r_anal_op_fini (op);
	{
		WalkFrame done = { .kind = WALK_EXIT, .stack = saved_stack };
		done.exit.bb = bb;
		done.exit.ret = ret;
		done.exit.lea_cnt = lea_cnt;
		done.exit.inherit = inherit;
		done.exit.restore = restore;
		if (R_UNLIKELY (!exit_reserved)) {
			// nothing could be scheduled above a frame that does not exist
			walk_exit (w, &done);
			return;
		}
		*RVecWalkFrame_at (&w->frames, exit_idx) = done;
		if (RVecWalkFrame_length (&w->frames) == exit_idx + 1) {
			// a leaf: no successor to wait for, so the epilogue runs now
			RVecWalkFrame_pop_back (&w->frames);
			walk_exit (w, &done);
			return;
		}
		// successors were deferred in program order; reverse them so the first one pops first
		size_t lo = exit_idx + 1;
		size_t hi = RVecWalkFrame_length (&w->frames) - 1;
		while (lo < hi) {
			WalkFrame *a = RVecWalkFrame_at (&w->frames, lo);
			WalkFrame *b = RVecWalkFrame_at (&w->frames, hi);
			const WalkFrame tmp = *a;
			*a = *b;
			*b = tmp;
			lo++;
			hi--;
		}
	}
}

// Walk the blocks reachable from addr with an explicit stack of frames, scanning them in
// the order the recursion this replaces scanned them and returning the value it returned.
static int fcn_walk(RAnal *anal, RAnalFunction *fcn, ut64 addr, ut64 len, bool follow) {
	r_anal_reg_usage_check_profile (anal);
	RCore *core = anal->coreb.core;
	const char *arch = anal->config? anal->config->arch: R_SYS_ARCH;
	FcnWalk w = {
		.anal = anal,
		.fcn = r_ref (fcn),
		.cons = core->cons,
		.len = len,
		.last_ret = R_ANAL_RET_END,
		.addrbytes = anal->iob.io ? anal->iob.io->addrbytes : 1,
		.codealign = R_MAX (1, r_arch_info (anal->arch, R_ARCH_INFO_CODE_ALIGN)),
		.maxopsize = r_arch_info (anal->arch, R_ARCH_INFO_MAXOP_SIZE),
		.opflags = R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_VAL | R_ARCH_OP_MASK_HINT
			| (anal->opt.stateful? R_ARCH_OP_MASK_STATEFUL: 0),
		.op_dst_writeonly = r_arch_info (anal->arch, R_ARCH_INFO_WODST) == 1,
		.flagends = anal->opt.flagends,
		.flagbounds = anal->opt.flagbounds,
		.propagate_noreturn = anal->opt.propagate_noreturn,
		// blocks added by hand (afb+, projects) keep the entry point they are given
		.nopskip = follow && anal->opt.nopskip && r_arch_info (anal->arch, R_ARCH_INFO_ISVM) != R_ARCH_INFO_ISVM,
		.follow = follow,
		.registered = r_anal_function_is_registered (fcn),
	};
	w.is_arm = r_str_startswith (arch, "arm");
	w.is_mips = !w.is_arm && r_str_startswith (arch, "mips");
	w.is_v850 = w.is_arm ? false: (arch && (!strncmp (arch, "v850", 4) || !strncmp (anal->coreb.cfgGet (core, "asm.cpu"), "v850", 4)));
	w.is_x86 = w.is_arm ? false: arch && !strncmp (arch, "x86", 3);
	w.is_amd64 = w.is_x86 ? fcn->callconv && !strcmp (fcn->callconv, "amd64") : false;
	w.is_dalvik = w.is_x86 ? false : arch && !strncmp (arch, "dalvik", 6);
	w.is_stm8 = (w.is_x86 || w.is_arm || w.is_dalvik || w.is_mips) ? false : arch && r_str_startswith (arch, "stm8");
	w.walk_depth = RVecAnalBlockPtr_empty (&fcn->bbs);
	w.ra.cache_addr = UT64_MAX;
	RVecWalkFrame_init (&w.frames);
	RVecThumbTable_init (&w.thumb_tables);
	RVecAnalAddr_init (&w.stack_conflicts);
	// A comparison can bound a jump table only within the same walk.
	const ut64 saved_cmpval = anal->cmpval;
	anal->cmpval = UT64_MAX;
	fcn_scan (&w, addr);
	size_t next_table = 0;
	st64 saved_stack = 0;
	int ret = R_ANAL_RET_END;
	for (;;) {
		if (RVecWalkFrame_empty (&w.frames)) {
			if (!next_table) {
				saved_stack = fcn->stack;
				ret = w.last_ret;
			}
			if (w.failed || next_table == RVecThumbTable_length (&w.thumb_tables) || r_cons_is_breaked (w.cons)) {
				break;
			}
			walk_thumb_table (&w, RVecThumbTable_at (&w.thumb_tables, next_table++));
			continue;
		}
		const WalkFrame f = *RVecWalkFrame_last (&w.frames);
		RVecWalkFrame_pop_back (&w.frames);
		if (f.kind == WALK_EXIT) {
			walk_exit (&w, &f);
			continue;
		}
		if (w.failed) {
			// drain the epilogues in order; schedule nothing new
			if (f.kind == WALK_TABLE) {
				r_anal_switch_cursor_finish (f.table);
			}
			continue;
		}
		if (f.kind == WALK_TABLE) {
			fcn->stack = f.stack;
			walk_table (&w, f.table);
			continue;
		}
		if (f.enter.case_kind == WALK_CASE) {
			(void) r_anal_xrefs_setf (anal, fcn, f.enter.from, f.enter.addr, R_ANAL_REF_TYPE_CODE | R_ANAL_REF_TYPE_EXEC);
			if (anal->flb.set) {
				r_strf_var (flagname, 64, "case.0x%"PFMT64x".%d", f.enter.from, R_ABS (f.enter.case_value));
				anal->flb.set (anal->flb.f, flagname, f.enter.addr, 1);
			}
		} else if (f.enter.case_kind == WALK_CASE_DEFAULT && anal->flb.set) {
			r_strf_var (flagname, 64, "case.default.0x%"PFMT64x, f.enter.from);
			anal->flb.set (anal->flb.f, flagname, f.enter.addr, 1);
		}
		if (!follow) {
			w.last_ret = R_ANAL_RET_ERROR;
			continue;
		}
		fcn->stack = f.stack;
		anal->cmpval = f.enter.cmpval;
		fcn_scan (&w, f.enter.addr);
	}
	fcn->stack = saved_stack;
	RVecThumbTable_fini (&w.thumb_tables);
	RVecWalkFrame_fini (&w.frames);
	ht_uu_free (w.stack_points);
	// A back edge can reveal a conflict while a loop exit is still queued.
	ut64 *conflict;
	R_VEC_FOREACH (&w.stack_conflicts, conflict) {
		RAnalBlock *bb = r_anal_get_block_at (anal, *conflict);
		if (bb && bb->parent_stackptr != INT_MAX) {
			r_anal_block_recurse_followthrough (bb, invalidate_bb_stack, fcn);
		}
	}
	RVecAnalAddr_fini (&w.stack_conflicts);
	anal->cmpval = saved_cmpval;
	r_unref (fcn);
	return w.failed? R_ANAL_RET_ERROR: ret;
}

R_API int r_anal_function_bb(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, -1);
	// Plugin notification is in r_anal_function() to fire once per function
	return fcn_walk (anal, fcn, addr, anal->opt.bb_max_size, true);
}

R_API bool r_anal_check_fcn(RAnal *anal, ut8 *buf, ut16 bufsz, ut64 addr, ut64 low, ut64 high) {
	R_RETURN_VAL_IF_FAIL (anal && buf, false);
	RAnalOp op = {
		0
	};
	int i, oplen, opcnt = 0, pushcnt = 0, movcnt = 0, brcnt = 0;
	if (r_anal_is_prelude (anal, addr, buf, bufsz)) {
		return true;
	}
	for (i = 0; i < bufsz && opcnt < 10; i += oplen, opcnt++) {
		r_anal_op_fini (&op);
		if ((oplen = r_anal_op (anal, &op, addr + i, buf + i, bufsz - i, R_ARCH_OP_MASK_BASIC | R_ARCH_OP_MASK_HINT)) < 1) {
			r_anal_op_fini (&op);
			return false;
		}
		switch (op.type) {
		case R_ANAL_OP_TYPE_PUSH:
		case R_ANAL_OP_TYPE_UPUSH:
		case R_ANAL_OP_TYPE_RPUSH:
			pushcnt++;
			break;
		case R_ANAL_OP_TYPE_MOV:
		case R_ANAL_OP_TYPE_CMOV:
			movcnt++;
			break;
		case R_ANAL_OP_TYPE_JMP:
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_CALL:
			if (op.jump < low || op.jump >= high) {
				r_anal_op_fini (&op);
				return false;
			}
			brcnt++;
			break;
		case R_ANAL_OP_TYPE_UNK:
			r_anal_op_fini (&op);
			return false;
		default:
			break;
		}
	}
	r_anal_op_fini (&op);
	return (pushcnt + movcnt + brcnt > 5);
}

R_API void r_anal_trim_jmprefs(RAnal *anal, RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (anal && fcn);

	const char *arch = R_UNWRAP4 (anal, arch, session, name);
	const bool is_x86 = arch && !strcmp (arch, "x86"); // HACK

	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (!refs) {
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		int rt = R_ANAL_REF_TYPE_MASK (ref->type);
		// TODO: honor REF_TYPE_ICOD too?
		if (rt == R_ANAL_REF_TYPE_CODE && r_anal_function_contains (fcn, ref->addr)
			&& (!is_x86 || !r_anal_function_contains (fcn, ref->at))) {
			r_anal_xref_del (anal, ref->at, ref->addr);
		}
	}

	RVecAnalRef_free (refs);
}

R_API void r_anal_del_jmprefs(RAnal *anal, RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (anal && fcn);

	RVecAnalRef *refs = r_anal_function_get_refs (fcn);
	if (!refs) {
		return;
	}

	RAnalRef *ref;
	R_VEC_FOREACH (refs, ref) {
		RAnalRefType rt = R_ANAL_REF_TYPE_MASK (ref->type);
		// TODO: honor REF_TYPE_ICOD too?
		if (rt == R_ANAL_REF_TYPE_CODE) {
			r_anal_xref_del (anal, ref->at, ref->addr);
		}
	}
	RVecAnalRef_free (refs);
}

/* Does NOT invalidate read-ahead cache. */
R_API int r_anal_function(RAnal *anal, RAnalFunction *fcn, ut64 addr, int reftype) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, 0);
	RVecIntervalNodePtr *metas = r_meta_get_all_in (anal, addr, R_META_TYPE_ANY);
	if (metas) {
		RIntervalNode **it;
		R_VEC_FOREACH (metas, it) {
			RAnalMetaItem *meta = (*it)->data;
			switch (meta->type) {
			case R_META_TYPE_DATA:
			case R_META_TYPE_STRING:
			case R_META_TYPE_FORMAT:
				RVecIntervalNodePtr_free (metas);
				return 0;
			default:
				break;
			}
		}
		RVecIntervalNodePtr_free (metas);
	}
	if (anal->opt.norevisit) {
		if (!anal->visited) {
			anal->visited = r_bitset_new ();
		}
		if (!r_bitset_set (anal->visited, addr)) {
			R_LOG_ERROR ("visit at 0x%08"PFMT64x" %c", addr, reftype);
			return R_ANAL_RET_END;
		}
	} else if (anal->visited) {
		r_bitset_free (anal->visited);
		anal->visited = NULL;
	}
	/* defines fcn. or loc. prefix */
	fcn->type = (R_ANAL_REF_TYPE_MASK (reftype) == R_ANAL_REF_TYPE_CODE) ? R_ANAL_FCN_TYPE_LOC : R_ANAL_FCN_TYPE_FCN;
	if (fcn->addr == UT64_MAX) {
		fcn->addr = addr;
	}
	// re-entry continues an in-progress frame, so only preset a function with no blocks yet
	if (RVecAnalBlockPtr_empty (&fcn->bbs)) {
		const int shadow = r_anal_cc_shadow (anal, fcn->callconv);
		const int frame = (shadow > 0)? shadow + r_anal_cc_raslot (anal, r_anal_cc_wordsize (anal, fcn->callconv)): 0;
		fcn->stack = fcn->maxstack = fcn->reg_save_area = frame;
	}
	anal->fcn_depth++;
	const bool registered = r_anal_function_is_registered (fcn);
	(void)r_ref (fcn);
	int ret = r_anal_function_bb (anal, fcn, addr);
	anal->fcn_depth--;
	if (ret < 0) {
		R_LOG_DEBUG ("Failed to analyze basic block at 0x%"PFMT64x, addr);
	}
	// Notify plugins after all basic blocks are analyzed
	if ((ret >= 0 || ret == R_ANAL_RET_END) && (!registered || r_anal_function_is_registered (fcn))) {
		const bool naked = !RVecAnalBlockPtr_empty (&fcn->bbs)
			&& (ut64)fcn->maxstack == fcn->reg_save_area && !fcn->bp_from_sp && !fcn->bp_off;
		R_MASK_SET (fcn->attrs, R_ANAL_FCN_ATTR_NAKED, naked);
		r_anal_plugin_action (anal, R_ANAL_PLUGIN_ACTION_ANALYZE_FCN, fcn);
		if (!registered || r_anal_function_is_registered (fcn)) {
			r_anal_function_sort_blocks (fcn);
		}
	}
	if (!anal->fcn_depth) {
		anal->fcn_depth++;
		while (!RVecAnalAddr_empty (&anal->tailcalls)) {
			const ut64 at = *RVecAnalAddr_last (&anal->tailcalls);
			RVecAnalAddr_pop_back (&anal->tailcalls);
			RAnalFunction *tfcn = r_anal_get_function_at (anal, at);
			if (tfcn && RVecAnalBlockPtr_empty (&tfcn->bbs)) {
				r_anal_function (anal, tfcn, at, R_ANAL_REF_TYPE_CALL);
			}
		}
		anal->fcn_depth--;
	}
	r_unref (fcn);
	return ret;
}

R_API int r_anal_function_del(RAnal *a, ut64 addr) {
	RAnalFunction *fcn = r_anal_get_function_at (a, addr);
	return fcn && r_anal_function_delete (a, fcn);
}

R_API RAnalFunction *r_anal_get_fcn_in(RAnal *anal, ut64 addr, int type) {
	RList *list = r_anal_get_functions_in (anal, addr);
	RAnalFunction *ret = NULL;
	if (list && !r_list_empty (list)) {
		if (type == R_ANAL_FCN_TYPE_ROOT) {
			RAnalFunction *fcn;
			RListIter *iter;
			r_list_foreach (list, iter, fcn) {
				if (fcn->addr == addr) {
					ret = fcn;
					break;
				}
			}
		} else {
			ret = r_list_first (list);
		}
	}
	r_list_free (list);
	return ret;
}

R_API RAnalFunction *r_anal_get_fcn_in_bounds(RAnal *anal, ut64 addr, int type) {
	RAnalFunction *fcn, *ret = NULL;
	RListIter *iter;
	if (type == R_ANAL_FCN_TYPE_ROOT) {
		r_list_foreach (anal->fcns, iter, fcn) {
			if (addr == fcn->addr) {
				return fcn;
			}
		}
		return NULL;
	}
	r_list_foreach (anal->fcns, iter, fcn) {
		if (!type || (fcn && fcn->type & type)) {
			if (r_anal_function_contains (fcn, addr)) {
				return fcn;
			}
		}
	}
	return ret;
}

R_API RAnalFunction *r_anal_get_function_byname(RAnal *a, const char *name) {
	bool found = false;
	RAnalFunction *f = ht_pp_find (a->ht_name_fun, name, &found);
	if (f && found) {
		return f;
	}
	return NULL;
}

/* rename RAnalFunctionBB.add() */
// R2580 - R_API bool r_anal_function_add_new_block(RAnalFunction *fcn, ut64 addr, ut64 size, ut64 jump, ut64 fail, R_UNOWNED RAnalDiff *diff) {
R_API bool r_anal_function_add_bb(RAnal *a, RAnalFunction *fcn, ut64 addr, ut64 size, ut64 jump, ut64 fail, R_UNOWNED RAnalDiff *diff) {
	if (size == 0) { // empty basic blocks allowed?
		R_LOG_WARN ("empty basic block at 0x%08"PFMT64x" is not allowed. pending discussion", addr);
		return false;
	}
	if (size > a->opt.bb_max_size) {
		R_LOG_WARN ("can't allocate such big bb of %"PFMT64d" bytes at 0x%08"PFMT64x, (st64)size, addr);
		return false;
	}

	RAnalBlock *block = r_anal_get_block_at (a, addr);
	if (block) {
		r_anal_delete_block (block);
		block = NULL;
	}

	// XXX R2_592 - try to remove this check, no need to be x86 specific
	const char *sarch = R_UNWRAP5 (a, arch, session, config, arch);
	const bool is_x86 = sarch && r_str_startswith (sarch, "x86");
	if (is_x86) {
		fcn_walk (a, fcn, addr, size, false);
		block = r_anal_get_block_at (a, addr);
		if (block) {
			r_anal_block_set_size (block, size);
		}
	} else {
		block = r_anal_create_block (a, addr, size);
	}

	if (!block) {
		R_LOG_DEBUG ("r_anal_function_add_bb failed in fcn 0x%08"PFMT64x" at 0x%08"PFMT64x, fcn->addr, addr);
		return false;
	}

	r_anal_function_add_block (fcn, block);

	block->jump = jump;
	block->fail = fail;
	RAnalRegUsage *usage = r_anal_block_reg_usage (block, NULL);
	if (usage) {
		usage->unknown = true; // Handcrafted blocks do not establish a complete callee body.
	}
	if (diff) {
		if (!block->diff) {
			block->diff = r_anal_diff_new ();
		}
		if (block->diff) {
			block->diff->type = diff->type;
			block->diff->addr = diff->addr;
			if (diff->name) {
				R_FREE (block->diff->name);
				block->diff->name = strdup (diff->name);
			}
		}
	}
	return true;
}

R_API int r_anal_function_loops(RAnalFunction *fcn) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	ut32 loops = 0;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (bb->jump != UT64_MAX && bb->jump < bb->addr) {
			loops ++;
		}
		if (bb->fail != UT64_MAX && bb->fail < bb->addr) {
			loops ++;
		}
	}
	return loops;
}

R_API int r_anal_function_complexity(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
#if 0
	* CC = E - N + 2P
	* E = the number of edges of the graph.
	* N = the number of nodes of the graph.
	* P = the number of connected components (exit nodes).
#endif
	RAnal *anal = fcn->anal;
	int E = 0, N = 0, P = 0;
	RAnalBlock **iter;
	RAnalBlock *bb;

	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		N++; // nodes
		if ((!anal || anal->verbose) && bb->jump == UT64_MAX && bb->fail != UT64_MAX) {
			R_LOG_WARN ("invalid bb jump/fail pair at 0x%08"PFMT64x" (fcn 0x%08"PFMT64x, bb->addr, fcn->addr);
		}
		if (bb->jump == UT64_MAX && bb->fail == UT64_MAX) {
			P++; // exit nodes
		} else {
			E++; // edges
			if (bb->fail != UT64_MAX) {
				E++;
			}
		}
		if (bb->switch_op && bb->switch_op->cases) {
			E += r_list_length (bb->switch_op->cases);
		}
	}

	const int result = E - N + (2 * P);
	if (result < 1 && (!anal || anal->verbose)) {
		R_LOG_WARN ("CC = E(%d) - N(%d) + (2 * P(%d)) < 1 at 0x%08"PFMT64x, E, N, P, fcn->addr);
	}
	// R_RETURN_VAL_IF_FAIL (result > 0, 0);
	return result;
}

static char *function_signature_type_name(RAnal *anal, RAnalFunction *fcn);

R_API bool r_anal_function_del_signature(RAnal *a, const char *name) {
	int i;

	R_RETURN_VAL_IF_FAIL (a && a->sdb_types && name, false);
	Sdb *db = a->sdb_types;
	char *type_name = r_type_func_key (db, name);
	if (!type_name) {
		type_name = strdup (name);
	}
	if (!type_name) {
		return false;
	}
	const char *s = sdb_const_get (db, type_name, 0);
	if (!s || strcmp (s, "func")) {
		free (type_name);
		return false;
	}
	char *sdb_ret = r_str_newf ("func.%s.ret", type_name);
	char *sdb_cc = r_str_newf ("func.%s.cc", type_name);
	char *sdb_noreturn = r_str_newf ("func.%s.noreturn", type_name);
	char *sdb_args = r_str_newf ("func.%s.args", type_name);
	char *sdb_func = r_str_newf ("func.%s", type_name);
	int argc = sdb_num_get (db, sdb_args, 0);

	if (sdb_bool_get (db, sdb_noreturn, NULL)) {
		r_anal_noreturn_clear_attrs (a, type_name);
	}
	sdb_unset (db, sdb_ret, 0);
	sdb_unset (db, sdb_cc, 0);
	sdb_unset (db, sdb_noreturn, 0);
	sdb_unset (db, sdb_args, 0);
	sdb_unset (db, sdb_func, 0);
	for (i = 0; i < argc; i++) {
		char *sdb_arg = r_str_newf ("func.%s.arg.%d", type_name, i);
		sdb_unset (db, sdb_arg, 0);
		free (sdb_arg);
	}
	sdb_unset (db, type_name, 0);
	free (type_name);
	free (sdb_ret);
	free (sdb_cc);
	free (sdb_noreturn);
	free (sdb_args);
	free (sdb_func);
	return true;
}

static const char *function_signature_lookup_name(RAnal *anal, RAnalFunction *fcn) {
	const char *name = fcn->name;

	R_RETURN_VAL_IF_FAIL (anal && fcn && fcn->name, NULL);
	if (anal->flb.f) {
		// only override with the flag name when it's actually an import stub
		RFlagItem *flag = r_flag_get_by_spaces (anal->flb.f, false, fcn->addr, R_FLAGS_FS_IMPORTS, NULL);
		if (flag && R_STR_ISNOTEMPTY (flag->name)) {
			name = flag->name;
		}
	}
	return name;
}

static char *function_signature_try_type_name(Sdb *types, const char *candidate) {
	R_RETURN_VAL_IF_FAIL (types && candidate && *candidate, NULL);
	// the prototype namespace decides: a struct tag may have overwritten the shared kind key
	char *name = r_type_func_key (types, candidate);
	if (name) {
		if (r_type_func_prototype_exist (types, name)) {
			return name;
		}
		free (name);
	}
	return r_type_func_prototype_exist (types, candidate)? strdup (candidate): NULL;
}

// The prototype's key, and whether the address or the name selected it.
static char *function_signature_type_name_origin(RAnal *anal, RAnalFunction *fcn, RAnalFunctionSignatureOrigin *origin) {
	const char *basename;

	R_RETURN_VAL_IF_FAIL (anal && anal->sdb_types && fcn && fcn->name, NULL);
	*origin = R_ANAL_FUNCTION_SIGNATURE_ORIGIN_NAME;
	const char *linked = function_signature_address_type_name (anal->sdb_types, fcn->addr);
	if (linked) {
		*origin = R_ANAL_FUNCTION_SIGNATURE_ORIGIN_ADDRESS;
		return strdup (linked);
	}
	const char *lookup_name = function_signature_lookup_name (anal, fcn);
	char *name = function_signature_try_type_name (anal->sdb_types, lookup_name);
	if (name) {
		return name;
	}
	if (lookup_name != fcn->name) {
		name = function_signature_try_type_name (anal->sdb_types, fcn->name);
		if (name) {
			return name;
		}
	}
	basename = r_str_rchr (lookup_name, NULL, '.');
	if (basename && basename[1]) {
		name = function_signature_try_type_name (anal->sdb_types, basename + 1);
		if (name) {
			return name;
		}
	}
	if (lookup_name != fcn->name) {
		basename = r_str_rchr (fcn->name, NULL, '.');
		if (basename && basename[1]) {
			name = function_signature_try_type_name (anal->sdb_types, basename + 1);
			if (name) {
				return name;
			}
		}
	}
	// auto-detect JNI native functions (Java_Package_Class_method)
	if (r_str_startswith (lookup_name, "Java_")) {
		name = function_signature_try_type_name (anal->sdb_types, "jni_native");
		if (name) {
			return name;
		}
	}
	basename = r_str_rchr (lookup_name, NULL, '.');
	if (basename && r_str_startswith (basename + 1, "Java_")) {
		name = function_signature_try_type_name (anal->sdb_types, "jni_native");
		if (name) {
			return name;
		}
	}
	return strdup (lookup_name);
}

static char *function_signature_type_name(RAnal *anal, RAnalFunction *fcn) {
	RAnalFunctionSignatureOrigin origin;
	return function_signature_type_name_origin (anal, fcn, &origin);
}

static const char *function_signature_callconv(RAnal *anal, RAnalFunction *fcn, const char *type_name) {
	const char *callconv = NULL;

	R_RETURN_VAL_IF_FAIL (anal && fcn, NULL);
	if (R_STR_ISNOTEMPTY (type_name)) {
		callconv = sdb_const_getf (anal->sdb_types, NULL, "func.%s.cc", type_name);
	}
	if (R_STR_ISNOTEMPTY (callconv) && r_anal_cc_exist (anal, callconv)) {
		return callconv;
	}
	const char *fcncc = r_anal_function_cc (fcn);
	if (R_STR_ISNOTEMPTY (fcncc) && r_anal_cc_exist (anal, fcncc)) {
		callconv = fcncc;
	}
	if (!callconv) {
		callconv = r_anal_cc_default (anal);
	}
	return callconv;
}

static void function_param_free(RAnalFunctionParam *param) {
	if (!param) {
		return;
	}
	free (param->name);
	free (param->type);
	free (param);
}

static char *function_param_string(const RAnalFunctionParam *param) {
	R_RETURN_VAL_IF_FAIL (param && param->type, NULL);
	if (r_type_arg_is_vararg (param->type, param->name)) {
		return strdup ("...");
	}
	if (R_STR_ISEMPTY (param->name)) {
		return strdup (param->type);
	}
	if (r_str_endswith (param->type, "*")) {
		return r_str_newf ("%s%s", param->type, param->name);
	}
	return r_str_newf ("%s %s", param->type, param->name);
}

static const RAnalFunctionParam *function_signature_default_param(const RAnalFunctionParam *param, RAnalFunctionParam *tmp, size_t idx, char **default_name) {
	*default_name = NULL;
	tmp->type = (param && R_STR_ISNOTEMPTY (param->type))? param->type: "void";
	if (param && R_STR_ISNOTEMPTY (param->name)) {
		tmp->name = param->name;
		return tmp;
	}
	*default_name = r_str_newf ("arg%zu", idx);
	if (!*default_name) {
		return NULL;
	}
	tmp->name = *default_name;
	return tmp;
}

static bool function_signature_append_arg(RStrBuf *args, const RAnalFunctionParam *param, bool first) {
	char *arg = function_param_string (param);
	if (!arg) {
		return false;
	}
	const bool ok = r_strbuf_appendf (args, "%s%s", first? "": ", ", arg);
	free (arg);
	return ok;
}

static char *function_signature_string(const char *name, const char *ret_type, RList *params, bool sanitize_name, bool fill_defaults) {
	RListIter *iter;
	RAnalFunctionParam *param;
	RStrBuf args;
	char *sane = NULL;
	char *signature = NULL;
	size_t i = 0;
	bool first = true;
	bool ok = true;

	R_RETURN_VAL_IF_FAIL (name, NULL);
	r_strbuf_init (&args);
	if (params) {
		r_list_foreach (params, iter, param) {
			RAnalFunctionParam tmp = {0};
			char *default_name = NULL;
			const RAnalFunctionParam *current = fill_defaults
				? function_signature_default_param (param, &tmp, i, &default_name)
				: param;
			ok = current && function_signature_append_arg (&args, current, first);
			free (default_name);
			if (!ok) {
				break;
			}
			first = false;
			i++;
		}
	}
	if (ok && sanitize_name) {
		sane = r_name_filter_dup (name);
		if (sane) {
			r_str_replace_ch (sane, ':', '_', true);
		}
	}
	if (ok) {
		signature = r_str_newf ("%s %s (%s);", r_str_get_fail (ret_type, "void"), r_str_get_fail (sane, name), r_strbuf_get (&args));
	}
	free (sane);
	r_strbuf_fini (&args);
	return signature;
}

static int function_arg_var_cmp(const RAnalVar *a, const RAnalVar *b) {
	if (a && b) {
		if (a->isarg && !b->isarg) {
			return -1;
		}
		if (!a->isarg && b->isarg) {
			return 1;
		}
		// Register deltas are register indexes, not stack offsets.
		if ((a->kind == R_ANAL_VAR_KIND_REG) != (b->kind == R_ANAL_VAR_KIND_REG)) {
			return a->kind == R_ANAL_VAR_KIND_REG? -1: 1;
		}
		if (a->kind == R_ANAL_VAR_KIND_REG) {
			if (a->argnum > b->argnum) {
				return 1;
			}
			if (a->argnum < b->argnum) {
				return -1;
			}
			return 0;
		}
		if (a->delta > b->delta) {
			return 1;
		}
		if (a->delta < b->delta) {
			return -1;
		}
	}
	return 0;
}

static int arg_var_ptr_cmp(RAnalVar * const *a, RAnalVar * const *b) {
	return function_arg_var_cmp (a? *a: NULL, b? *b: NULL);
}

static bool function_signature_fallback_to_vars(RAnal *anal, RAnalFunction *fcn, RAnalFunctionSignature *signature) {
	bool ok = true;

	R_RETURN_VAL_IF_FAIL (anal && fcn && signature && signature->params, false);
	RVecAnalVarPtr *vars = r_anal_function_vars (anal, fcn);
	RVecAnalVarPtr_sort (vars, arg_var_ptr_cmp);
	RAnalVar **it;
	R_VEC_FOREACH (vars, it) {
		RAnalVar *var = *it;
		RAnalFunctionParam *param;
		if (!var->isarg || R_STR_ISEMPTY (var->type) || r_anal_var_is_abi_role (var)) {
			continue;
		}
		param = R_NEW0 (RAnalFunctionParam);
		param->name = var->name? strdup (var->name): NULL;
		param->type = strdup (var->type);
		r_list_append (signature->params, param);
		if (!param->type) {
			ok = false;
			break;
		}
	}
	RVecAnalVarPtr_free (vars);
	return ok;
}

// A typed signature mirrors noreturn into the live function, including aliases.
R_IPI void r_anal_noreturn_clear_attrs(RAnal *anal, const char *type_name) {
	RListIter *iter;
	RAnalFunction *fcn;
	r_list_foreach (anal->fcns, iter, fcn) {
		if (!(fcn->attrs & R_ANAL_FCN_ATTR_NORETURN) || r_anal_noreturn_at_addr (anal, fcn->addr)) {
			continue;
		}
		char *key = function_signature_type_name (anal, fcn);
		if (key && (type_name? !strcmp (type_name, key): r_str_is_true (noreturn_value (anal->sdb_types, key)))) {
			r_anal_function_set_attr (fcn, R_ANAL_FCN_ATTR_NORETURN, false);
		}
		free (key);
	}
}

static bool function_signature_set_attrs(RAnal *anal, const char *type_name, const char *callconv, bool noreturn) {
	char *cc_key;
	char *noreturn_key;

	R_RETURN_VAL_IF_FAIL (anal && anal->sdb_types && R_STR_ISNOTEMPTY (type_name), false);
	cc_key = r_str_newf ("func.%s.cc", type_name);
	noreturn_key = r_str_newf ("func.%s.noreturn", type_name);
	if (!cc_key || !noreturn_key) {
		free (cc_key);
		free (noreturn_key);
		return false;
	}
	if (R_STR_ISNOTEMPTY (callconv)) {
		sdb_set (anal->sdb_types, cc_key, callconv, 0);
	} else {
		sdb_unset (anal->sdb_types, cc_key, 0);
	}
	if (!noreturn && sdb_bool_get (anal->sdb_types, noreturn_key, NULL)) {
		r_anal_noreturn_clear_attrs (anal, type_name);
	}
	sdb_set (anal->sdb_types, noreturn_key, noreturn? "true": "false", 0);
	free (cc_key);
	free (noreturn_key);
	return true;
}

R_API void r_anal_function_signature_free(RAnalFunctionSignature *signature) {
	if (signature) {
		free (signature->signature);
		free (signature->ret_type);
		free (signature->callconv);
		r_list_free (signature->params);
		free (signature);
	}
}

R_API RAnalFunctionSignature *r_anal_function_get_signature(RAnalFunction *function) {
	char *type_name;
	int i;
	RAnal *anal;
	RAnalFunctionSignature *signature = NULL;

	// reads what the type database holds; r_anal_types_prepare loads it
	R_RETURN_VAL_IF_FAIL (function && function->anal && function->anal->sdb_types, NULL);
	anal = function->anal;
	RAnalFunctionSignatureOrigin origin;
	type_name = function_signature_type_name_origin (anal, function, &origin);
	if (!type_name) {
		return NULL;
	}
	signature = R_NEW0 (RAnalFunctionSignature);
	signature->origin = origin;
	signature->params = r_list_newf ((RListFree)function_param_free);
	const char *ret_type = r_type_func_ret (anal->sdb_types, type_name);
	if (ret_type) {
		signature->ret_type = strdup (ret_type);
		if (!signature->ret_type) {
			goto beach;
		}
	}
	int argc = -1;
	r_type_func_args_count (anal->sdb_types, type_name, &argc);
	for (i = 0; i < argc; i++) {
		const char *param_name = r_type_func_args_name (anal->sdb_types, type_name, i);
		RAnalFunctionParam *param = R_NEW0 (RAnalFunctionParam);
		param->name = param_name? strdup (param_name): NULL;
		param->type = r_type_func_args_type (anal->sdb_types, type_name, i);
		r_list_append (signature->params, param);
		if (!param->type) {
			break;
		}
	}
	if (argc < 0) {
		if (!function_signature_fallback_to_vars (anal, function, signature)) {
			goto beach;
		}
		signature->origin = R_ANAL_FUNCTION_SIGNATURE_ORIGIN_VARIABLES;
	}
	// the declaration carries the function's own name; the key is only a lookup handle
	signature->signature = function_signature_string (
		R_STR_ISNOTEMPTY (function->name)? function->name: type_name,
		signature->ret_type, signature->params, true, false);
	if (!signature->signature) {
		goto beach;
	}
	const char *callconv = function_signature_callconv (anal, function, type_name);
	if (callconv) {
		signature->callconv = strdup (callconv);
		if (!signature->callconv) {
			goto beach;
		}
	}
	signature->noreturn = function_noreturn (function, origin == R_ANAL_FUNCTION_SIGNATURE_ORIGIN_ADDRESS? type_name: NULL);
	free (type_name);
	return signature;

beach:
	free (type_name);
	r_anal_function_signature_free (signature);
	return NULL;
}

R_API char *r_anal_function_get_signature_string(RAnalFunction *fcn) {
	R_RETURN_VAL_IF_FAIL (fcn && fcn->anal && fcn->anal->sdb_types, NULL);
	RAnalFunctionSignature *signature = r_anal_function_get_signature (fcn);
	if (!signature) {
		return NULL;
	}
	char *res = signature->signature;
	signature->signature = NULL;
	r_anal_function_signature_free (signature);
	return res;
}

R_API bool r_anal_function_set_signature(RAnal *anal, RAnalFunction *fcn, const RAnalFunctionSignature *signature) {
	char *decl = NULL;
	char *type_name;
	char *resolved_callconv = NULL;
	const char *resolved_ret_type;
	bool ok = false;

	R_RETURN_VAL_IF_FAIL (anal && fcn && anal->sdb_types && signature, false);
	type_name = function_signature_type_name (anal, fcn);
	if (R_STR_ISEMPTY (type_name)) {
		free (type_name);
		return false;
	}
	resolved_ret_type = R_STR_ISNOTEMPTY (signature->ret_type)? signature->ret_type: "void";
	const char *callconv = R_STR_ISNOTEMPTY (signature->callconv)
		? signature->callconv
		: function_signature_callconv (anal, fcn, type_name);
	if (callconv) {
		resolved_callconv = strdup (callconv);
	}
	decl = function_signature_string (type_name, resolved_ret_type, signature->params, false, true);
	if (decl) {
		ok = r_anal_str_to_fcn (anal, fcn, decl);
		if (ok) {
			ok = function_signature_set_attrs (anal, type_name, resolved_callconv, signature->noreturn);
		}
	}
	if (ok) {
		r_anal_function_store_callconv (anal, fcn, function_signature_callconv (anal, fcn, type_name));
		r_anal_function_set_attr (fcn, R_ANAL_FCN_ATTR_NORETURN, signature->noreturn || r_anal_noreturn_at_addr (anal, fcn->addr));
	}
	free (decl);
	free (resolved_callconv);
	free (type_name);
	return ok;
}

/* set function signature from string */
R_API int r_anal_str_to_fcn(RAnal *a, RAnalFunction *f, const char *sig) {
	R_RETURN_VAL_IF_FAIL (a && f && sig, false);
	char *error_msg = NULL;
	const bool success = r_anal_types_save (a, r_anal_cparse (a, sig, &error_msg));
	if (success) {
		char *type_name = function_signature_type_name (a, f);
		r_anal_function_store_callconv (a, f, function_signature_callconv (a, f, type_name));
		free (type_name);
	}
	if (error_msg) {
		R_LOG_ERROR ("%s", error_msg);
		free (error_msg);
	}

	return success;
}

R_API RAnalFunction *r_anal_function_next(RAnal *anal, ut64 addr) {
	RAnalFunction *fcni;
	RListIter *iter;
	RAnalFunction *closer = NULL;
	r_list_foreach (anal->fcns, iter, fcni) {
		// if (fcni->addr == addr)
		if (fcni->addr > addr && (!closer || fcni->addr < closer->addr)) {
			closer = fcni;
		}
	}
	return closer;
}

R_API int r_anal_function_count(RAnal *anal, ut64 from, ut64 to) {
	int n = 0;
	RAnalFunction *fcni;
	RListIter *iter;
	r_list_foreach (anal->fcns, iter, fcni) {
		if (fcni->addr >= from && fcni->addr < to) {
			n++;
		}
	}
	return n;
}

static RAnalBlock *r_anal_function_bbget_in_linear(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	const bool aligned = r_anal_is_aligned (anal, addr);
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (fcn->bbs_sorted && bb->addr > addr) {
			break;
		}
		if (r_anal_block_contains (bb, addr)) {
			if ((!anal->opt.jmpmid || !aligned || r_anal_block_op_starts_at (bb, addr))) {
				return bb;
			}
		}
	}
	return NULL;
}

typedef struct {
	RAnal *anal;
	RAnalFunction *fcn;
	RAnalBlock *bb;
	ut64 addr;
	bool aligned;
	int matches;
} RAnalFunctionBBGetInCtx;

static bool r_anal_function_bbget_in_cb(RAnalBlock *bb, void *user) {
	RAnalFunctionBBGetInCtx *ctx = user;
	if (!r_list_contains (bb->fcns, ctx->fcn)) {
		return true;
	}
	if (ctx->anal->opt.jmpmid && ctx->aligned && !r_anal_block_op_starts_at (bb, ctx->addr)) {
		return true;
	}
	ctx->bb = bb;
	ctx->matches++;
	return ctx->matches < 2;
}

/* return the basic block in fcn found at the given address.
 * NULL is returned if such basic block doesn't exist. */
R_API RAnalBlock *r_anal_function_bbget_in(RAnal *anal, RAnalFunction *fcn, ut64 addr) {
	R_RETURN_VAL_IF_FAIL (anal && fcn, NULL);
	if (addr == UT64_MAX) {
		return NULL;
	}
	if (fcn->anal != anal || !anal->bb_tree) {
		return r_anal_function_bbget_in_linear (anal, fcn, addr);
	}
	RAnalFunctionBBGetInCtx ctx = {
		.anal = anal,
		.fcn = fcn,
		.addr = addr,
		.aligned = r_anal_is_aligned (anal, addr),
	};
	r_anal_blocks_foreach_in (anal, addr, r_anal_function_bbget_in_cb, &ctx);
	if (ctx.matches > 1) {
		return r_anal_function_bbget_in_linear (anal, fcn, addr);
	}
	return ctx.bb;
}

// compute the cyclomatic cost
R_API ut32 r_anal_function_cost(RAnalFunction *fcn) {
	RAnalBlock **iter;
	RAnalBlock *bb;
	ut32 totalCycles = 0;
	if (!fcn) {
		return 0;
	}
	RAnal *anal = fcn->anal;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		RAnalOp op;
		ut64 at, end = bb->addr + bb->size;
		ut8 *buf = malloc (bb->size);
		if (!buf) {
			continue;
		}
		if (anal->iob.read_at (anal->iob.io, bb->addr, (ut8 *)buf, bb->size) != bb->size) {
			free (buf);
			continue;
		}
		int idx = 0;
		for (at = bb->addr; at < end;) {
			memset (&op, 0, sizeof (op));
			(void) r_anal_op (anal, &op, at, buf + idx, bb->size - idx, R_ARCH_OP_MASK_BASIC);
			if (op.size < 1) {
				op.size = 1;
			}
			idx += op.size;
			at += op.size;
			totalCycles += op.cycles;
			r_anal_op_fini (&op);
		}
		free (buf);
	}
	return totalCycles;
}

R_API int r_anal_function_count_edges(const RAnalFunction *fcn, int * R_NULLABLE ebbs) {
	R_RETURN_VAL_IF_FAIL (fcn, 0);
	RAnalBlock **iter;
	RAnalBlock *bb;
	int edges = 0;
	if (ebbs) {
		*ebbs = 0;
	}
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		if (ebbs && bb->jump == UT64_MAX && bb->fail == UT64_MAX) {
			*ebbs = *ebbs + 1;
		} else {
			if (bb->jump != UT64_MAX) {
				edges ++;
			}
			if (bb->fail != UT64_MAX) {
				edges ++;
			}
		}
	}
	return edges;
}


R_API bool r_anal_function_purity(RAnalFunction *fcn) {
	if (fcn->has_changed) {
		HtUP *ht = ht_up_new (NULL, NULL, NULL);
		if (ht) {
			check_purity (ht, fcn);
			ht_up_free (ht);
		}
	}
	return fcn->attrs & R_ANAL_FCN_ATTR_PURE;
}

R_API bool r_anal_function_set_attr(RAnalFunction *fcn, RAnalFcnAttr attr, bool enable) {
	R_RETURN_VAL_IF_FAIL (fcn, false);
	const ut32 attrs = fcn->attrs;
	R_MASK_SET (fcn->attrs, attr, enable);
	if (fcn->attrs != attrs && fcn->anal) {
		R_DIRTY_SET (fcn->anal);
	}
	return true;
}

static const RAnalFcnAttrInfo fcn_attrs[] = {
	{ R_ANAL_FCN_ATTR_NORETURN, 'N', "noreturn", "the function never returns to its caller" },
	{ R_ANAL_FCN_ATTR_INLINE, 'I', "inline", "the function is inlined at its call sites" },
	{ R_ANAL_FCN_ATTR_PURE, 'P', "pure", "the function does not read or write outside state (computed)" },
	{ R_ANAL_FCN_ATTR_VARIADIC, 'V', "variadic", "the function takes a variable number of arguments (see afs)" },
	{ R_ANAL_FCN_ATTR_THUNK, 'T', "thunk", "the function only jumps to another one" },
	{ R_ANAL_FCN_ATTR_LIBRARY, 'L', "library", "the function is an import stub or library code" },
	{ R_ANAL_FCN_ATTR_STATIC, 'S', "static", "the function has internal linkage and is not exported" },
	{ R_ANAL_FCN_ATTR_CONSTRUCTOR, 'C', "constructor", "the function runs before main" },
	{ R_ANAL_FCN_ATTR_DESTRUCTOR, 'D', "destructor", "the function runs at exit" },
	{ R_ANAL_FCN_ATTR_NAKED, 'K', "naked", "the function has no compiler prologue or epilogue" },
	{ R_ANAL_FCN_ATTR_INTERRUPT, 'Q', "interrupt", "the function is an interrupt handler" },
	{ R_ANAL_FCN_ATTR_LINEAL, 'E', "lineal", "the function blocks are contiguous (computed)" },
	{ R_ANAL_FCN_ATTR_RECURSIVE, 'R', "recursive", "the function calls itself directly (computed)" },
	{ R_ANAL_FCN_ATTR_METHOD, 'M', "method", "the calling convention defines a receiver/self role (computed)" },
};

static const char *const origin_names[] = { "unk", "app", "lib", "sys", "rt" };

R_API const char *r_anal_function_origin_name(RAnalFcnOrigin origin) {
	return (ut32)origin < R_ARRAY_SIZE (origin_names)? origin_names[origin]: origin_names[0];
}

R_API bool r_anal_function_origin_parse(const char *name, RAnalFcnOrigin *origin) {
	R_RETURN_VAL_IF_FAIL (name && origin, false);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (origin_names); i++) {
		if (!strcmp (name, origin_names[i])) {
			*origin = (RAnalFcnOrigin)i;
			return true;
		}
	}
	return false;
}

R_API const RAnalFcnAttrInfo *r_anal_function_attr_info(size_t idx) {
	return idx < R_ARRAY_SIZE (fcn_attrs)? &fcn_attrs[idx]: NULL;
}

R_API char *r_anal_function_attrs_tostring(ut32 attrs, bool verbose) {
	size_t i;
	if (!verbose) {
		char letters[R_ARRAY_SIZE (fcn_attrs) + 1];
		size_t length = 0;
		for (i = 0; i < R_ARRAY_SIZE (fcn_attrs); i++) {
			if (attrs & fcn_attrs[i].bit) {
				letters[length++] = fcn_attrs[i].letter;
			}
		}
		letters[length] = 0;
		return strdup (letters);
	}
	RStrBuf *sb = r_strbuf_new ("");
	for (i = 0; i < R_ARRAY_SIZE (fcn_attrs); i++) {
		const RAnalFcnAttrInfo *ai = &fcn_attrs[i];
		if (!(attrs & ai->bit)) {
			continue;
		}
		r_strbuf_appendf (sb, "%s%s", r_strbuf_is_empty (sb)? "": ",", ai->name);
	}
	return r_strbuf_drain (sb);
}

static const RAnalFcnAttrInfo *fcn_attr_find(const char *name, char letter) {
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (fcn_attrs); i++) {
		if (name? !strcmp (fcn_attrs[i].name, name): fcn_attrs[i].letter == letter) {
			return &fcn_attrs[i];
		}
	}
	return NULL;
}

R_API bool r_anal_function_attrs_fromstring(const char *str, ut32 *attrs) {
	R_RETURN_VAL_IF_FAIL (str && attrs, false);
	char *words = strdup (str);
	r_str_replace_char (words, ',', ' ');
	RList *list = r_str_split_list (words, " ", 0);
	RListIter *iter;
	const char *word;
	ut32 mask = 0;
	bool ok = true;
	r_list_foreach (list, iter, word) {
		if (!*word) {
			continue;
		}
		if (!isupper ((ut8)*word)) {
			const RAnalFcnAttrInfo *ai = fcn_attr_find (word, 0);
			if (!ai) {
				R_LOG_ERROR ("Unknown function attribute '%s'", word);
				ok = false;
				continue;
			}
			mask |= ai->bit;
			continue;
		}
		const char *c;
		for (c = word; *c; c++) {
			const RAnalFcnAttrInfo *ai = fcn_attr_find (NULL, *c);
			if (!ai) {
				R_LOG_ERROR ("Unknown function attribute letter '%c'", *c);
				ok = false;
				continue;
			}
			mask |= ai->bit;
		}
	}
	r_list_free (list);
	free (words);
	*attrs = mask;
	return ok;
}

static bool can_affect_bp(RAnal *anal, RAnalOp *op) {
	const char *bpreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_BP);
	if (!bpreg) {
		return false;
	}
	if (op->type == R_ANAL_OP_TYPE_XCHG) {
		RAnalValue *dst;
		R_VEC_FOREACH (&op->dsts, dst) {
			if (dst->reg && !dst->memref && !strcmp (dst->reg, bpreg)) {
				return true;
			}
		}
		RAnalValue *src = RVecRArchValue_at (&op->srcs, 0);
		return src && src->reg && !src->memref && !strcmp (src->reg, bpreg);
	}
	RAnalValue *dst = RVecRArchValue_at (&op->dsts, 0);
	return dst && dst->reg && !dst->memref && !strcmp (dst->reg, bpreg);
}

/*
 * This function checks whether any operation in a given function may change bp (excluding "mov bp, sp"
 * and "pop bp" at the end).
 */
R_API void r_anal_function_check_bp_use(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn);
	RAnal *anal = fcn->anal;
	RAnalBlock **iter;
	RAnalBlock *bb;
	R_VEC_FOREACH (&fcn->bbs, iter) {
		bb = *iter;
		RAnalOp op;
		ut64 at, end = bb->addr + bb->size;
		ut8 *buf = malloc (bb->size);
		if (!buf) {
			continue;
		}
		if (anal->iob.read_at (anal->iob.io, bb->addr, (ut8 *)buf, bb->size) != bb->size) {
			free (buf);
			continue;
		}
		int idx = 0;
		for (at = bb->addr; at < end;) {
			r_anal_op (anal, &op, at, buf + idx, bb->size - idx, R_ARCH_OP_MASK_VAL);
			if (op.size < 1) {
				op.size = 1;
			}
			RAnalValue *src = RVecRArchValue_at (&op.srcs, 0);
			switch (op.type) {
			case R_ANAL_OP_TYPE_MOV:
			case R_ANAL_OP_TYPE_LEA:
				if (can_affect_bp (anal, &op)) {
					const char *spreg = r_reg_alias_getname (anal->reg, R_REG_ALIAS_SP);
					if (spreg && src && src->reg && strcmp (src->reg, spreg)) {
						fcn->bp_frame = false;
						r_anal_op_fini (&op);
						free (buf);
						return;
					}
				}
				break;
			case R_ANAL_OP_TYPE_ADD:
			case R_ANAL_OP_TYPE_AND:
			case R_ANAL_OP_TYPE_CMOV:
			case R_ANAL_OP_TYPE_NOT:
			case R_ANAL_OP_TYPE_OR:
			case R_ANAL_OP_TYPE_ROL:
			case R_ANAL_OP_TYPE_ROR:
			case R_ANAL_OP_TYPE_SAL:
			case R_ANAL_OP_TYPE_SAR:
			case R_ANAL_OP_TYPE_SHR:
			case R_ANAL_OP_TYPE_SUB:
			case R_ANAL_OP_TYPE_XOR:
			case R_ANAL_OP_TYPE_SHL:
			case R_ANAL_OP_TYPE_XCHG:
				if (can_affect_bp (anal, &op)) {
					fcn->bp_frame = false;
					r_anal_op_fini (&op);
					free (buf);
					return;
				}
				break;
			case R_ANAL_OP_TYPE_POP:
				break;
			default:
				break;
			}
			idx += op.size;
			at += op.size;
			r_anal_op_fini (&op);
		}
		free (buf);
	}
}

typedef struct {
	R_OWNED RAnalFunction *fcn;
	RBitset *reachable;
	bool registered;
} FcnUpdate;

static void fcn_update_fini(FcnUpdate *update) {
	r_unref (update->fcn);
	r_bitset_free (update->reachable);
}

R_VEC_TYPE_WITH_FINI (RVecFcnUpdate, FcnUpdate, fcn_update_fini);

static bool mark_as_visited(RAnalBlock *bb, void *user) {
	r_bitset_set (user, bb->addr);
	return true;
}

static bool collect_successor(ut64 addr, void *user) {
	ut64 *slot = RVecAnalAddr_emplace_back (user);
	if (!slot) {
		return false;
	}
	*slot = addr;
	return true;
}

static bool update_function_removed(const FcnUpdate *update) {
	return update->registered && !r_anal_function_is_registered (update->fcn);
}

typedef struct {
	FcnUpdate *update;
	RBitset *visited;
	RVecAnalAddr successors;
} FcnUpdateWalk;

static bool update_successors(RAnalBlock *block, void *user) {
	FcnUpdateWalk *walk = user;
	RAnalFunction *fcn = walk->update->fcn;
	RAnal *anal = fcn->anal;
	RVecAnalAddr_clear (&walk->successors);
	// A case scan can change the dispatch block or remove the function.
	if (!r_anal_block_successor_addrs_foreach (block, collect_successor, &walk->successors)) {
		return false;
	}
	const ut64 *addr;
	R_VEC_FOREACH (&walk->successors, addr) {
		RAnalBlock *bb = r_anal_get_block_at (anal, *addr);
		if (!bb || !r_list_contains (bb->fcns, fcn)) {
			const size_t old_count = RVecAnalBlockPtr_length (&fcn->bbs);
			r_anal_function_bb (anal, fcn, *addr);
			if (update_function_removed (walk->update)) {
				return false;
			}
			bb = r_anal_get_block_at (anal, *addr);
			if (bb && old_count != RVecAnalBlockPtr_length (&fcn->bbs)) {
				r_anal_block_recurse (bb, mark_as_visited, walk->visited);
			}
		}
		r_bitset_set (walk->visited, *addr);
	}
	return true;
}

static void update_var_analysis(RAnalFunction *fcn, int align, ut64 from, ut64 to) {
	RAnal *anal = fcn->anal;
	ut64 cur_addr;
	int opsz;
	from = align ? from - (from % align) : from;
	to = align ? R_ROUND (to, align) : to;
	ut64 len;
	if (r_sub_overflow (to, from, &len)) {
		return;
	}
	ut8 *buf = malloc (len);
	if (!buf) {
		return;
	}
	if (anal->iob.read_at (anal->iob.io, from, buf, len) != len) {
		free (buf);
		return;
	}
	for (cur_addr = from; cur_addr < to; cur_addr += opsz, len -= opsz) {
		RAnalOp op;
		// int ret = r_anal_op (anal->coreb.core, &op, cur_addr, buf, len, R_ARCH_OP_MASK_ESIL | R_ARCH_OP_MASK_VAL);
		int ret = r_anal_op (anal, &op, cur_addr, buf, len, R_ARCH_OP_MASK_ESIL | R_ARCH_OP_MASK_VAL);
		if (ret < 1 || op.size < 1) {
			r_anal_op_fini (&op);
			break;
		}
		opsz = op.size;
		r_anal_extract_vars (anal, fcn, &op);
		r_anal_op_fini (&op);
	}
	free (buf);
}

// Clear function variable acesses inside in a block
static void clear_bb_vars(RAnalFunction *fcn, RAnalBlock *bb, ut64 from, ut64 to) {
	int i;
	if (RVecAnalVarPtr_empty (&fcn->vars)) {
		return;
	}
	for (i = 0; i < bb->ninstr; i++) {
		const ut64 addr = r_anal_bb_opaddr_i (bb, i);
		if (addr < from) {
			continue;
		}
		if (addr >= to || addr == UT64_MAX) {
			break;
		}
		RVecAnalVarPtr *vars = r_anal_function_get_vars_used_at (fcn, addr);
		if (vars) {
			RVecAnalVarPtr *vars_clone = RVecAnalVarPtr_new ();
			if (vars_clone) {
				RAnalVar **v;
				R_VEC_FOREACH (vars, v) {
					RAnalVar *vv = *v;
					RVecAnalVarPtr_push_back (vars_clone, &vv);
				}
				R_VEC_FOREACH (vars_clone, v) {
					r_anal_var_remove_access_at ((RAnalVar *)*v, addr);
				}
				RVecAnalVarPtr_clear (vars_clone);
				RVecAnalVarPtr_free (vars_clone);
			}
		}
	}
}

static void update_analysis(RAnal *anal, RVecFcnUpdate *updates) {
	bool old_jmpmid = anal->opt.jmpmid;
	anal->opt.jmpmid = true;
	FcnUpdate *update;
	R_VEC_FOREACH (updates, update) {
		if (update_function_removed (update)) {
			continue;
		}
		RAnalFunction *fcn = update->fcn;
		RAnalBlock *bb = r_anal_get_block_at (anal, fcn->addr);
		if (!bb) {
			r_anal_function_bb (anal, fcn, fcn->addr);
			bb = r_anal_get_block_at (anal, fcn->addr);
			if (!bb || update_function_removed (update)) {
				continue;
			}
		}
		RBitset *bs = r_bitset_new ();
		r_bitset_set (bs, bb->addr);
		FcnUpdateWalk walk = { .update = update, .visited = bs };
		RVecAnalAddr_init (&walk.successors);
		const bool completed = r_anal_block_recurse (bb, update_successors, &walk);
		RVecAnalAddr_fini (&walk.successors);
		if (!completed) {
			r_bitset_free (bs);
			continue;
		}

		// Remove non-reachable blocks
		size_t bb_idx;
		for (bb_idx = RVecAnalBlockPtr_length (&fcn->bbs); bb_idx > 0; bb_idx--) {
			bb = *RVecAnalBlockPtr_at (&fcn->bbs, bb_idx - 1);
			if (r_bitset_test (bs, bb->addr)) {
				continue;
			}
			if (!r_bitset_test (update->reachable, bb->addr)) {
				// Avoid removing blocks that were already not reachable
				continue;
			}
			fcn->ninstr -= bb->ninstr;
			r_anal_function_remove_block (fcn, bb);
		}
		r_bitset_free (bs);

		RList *bbs = r_list_new ();
		RAnalBlock **bbit;
		R_VEC_FOREACH (&fcn->bbs, bbit) {
			r_list_append (bbs, *bbit);
		}
		r_anal_block_automerge (bbs);
		r_anal_function_delete_unused_vars (fcn);
		r_list_free (bbs);
	}
	anal->opt.jmpmid = old_jmpmid;
}

static void calc_reachable_and_remove_block(RVecFcnUpdate *updates, RAnalFunction *fcn, RAnalBlock *bb) {
	clear_bb_vars (fcn, bb, bb->addr, bb->addr + bb->size);
	FcnUpdate *update;
	R_VEC_FOREACH (updates, update) {
		if (update->fcn == fcn) {
			goto remove_block;
		}
	}
	update = RVecFcnUpdate_emplace_back (updates);
	if (!update) {
		return;
	}
	*update = (FcnUpdate) {
		.fcn = r_ref (fcn),
		.reachable = r_bitset_new (),
		.registered = r_anal_function_is_registered (fcn),
	};
	RAnalBlock *entry = r_anal_get_block_at (fcn->anal, fcn->addr);
	if (entry) {
		r_anal_block_recurse (entry, mark_as_visited, update->reachable);
	}
remove_block:
	fcn->ninstr -= bb->ninstr;
	r_anal_function_remove_block (fcn, bb);
}

R_API void r_anal_update_analysis_range(RAnal *anal, ut64 addr, int size) {
	R_RETURN_IF_FAIL (anal);
	RListIter *it, *it2, *tmp;
	RAnalBlock *bb;
	RAnalFunction *fcn;
	RList *blocks = r_anal_get_blocks_intersect (anal, addr, size);
	if (r_list_empty (blocks)) {
		r_list_free (blocks);
		return;
	}
	RVecFcnUpdate updates;
	RVecFcnUpdate_init (&updates);
	const int align = R_MAX (1, r_arch_info (anal->arch, R_ARCH_INFO_CODE_ALIGN));
	const ut64 end_write = addr + size;

	r_list_foreach (blocks, it, bb) {
		if (!r_anal_block_was_modified (bb)) {
			continue;
		}
		r_list_foreach_safe (bb->fcns, it2, tmp, fcn) {
			if (align > 1) {
				if ((end_write < r_anal_bb_opaddr_i (bb, bb->ninstr - 1))
					&& (!bb->switch_op || end_write < bb->switch_op->addr)) {
					// Special case when instructions are aligned and we don't
					// need to worry about a write messing with the jump instructions
					clear_bb_vars (fcn, bb, addr > bb->addr ? addr : bb->addr, end_write);
					update_var_analysis (fcn, align, addr > bb->addr ? addr : bb->addr, end_write);
					r_anal_function_delete_unused_vars (fcn);
					continue;
				}
			}
			calc_reachable_and_remove_block (&updates, fcn, bb);
		}
	}
	r_list_free (blocks); // This will call r_unref to actually remove blocks from RAnal
	update_analysis (anal, &updates);
	RVecFcnUpdate_fini (&updates);
}

R_API void r_anal_function_update_analysis(RAnalFunction *fcn) {
	R_RETURN_IF_FAIL (fcn);
	RListIter *it2, *tmp2;
	RAnalBlock *bb;
	RAnalFunction *f;
	RVecFcnUpdate updates;
	RVecFcnUpdate_init (&updates);
	size_t bb_idx;
	for (bb_idx = RVecAnalBlockPtr_length (&fcn->bbs); bb_idx > 0; bb_idx--) {
		bb = *RVecAnalBlockPtr_at (&fcn->bbs, bb_idx - 1);
		if (r_anal_block_was_modified (bb)) {
			r_list_foreach_safe (bb->fcns, it2, tmp2, f) {
				calc_reachable_and_remove_block (&updates, f, bb);
			}
		}
	}
	update_analysis (fcn->anal, &updates);
	RVecFcnUpdate_fini (&updates);
}
