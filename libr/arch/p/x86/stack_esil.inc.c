/* radare2 - LGPL - Copyright 2026 - pancake, avi */

static const char *sp_reg(int bits) {
	switch (bits) {
	case 16:
		return "sp";
	case 32:
		return "esp";
	default:
		return "rsp";
	}
}

static const char *pc_reg(int bits) {
	switch (bits) {
	case 16:
		return "ip";
	case 32:
		return "eip";
	default:
		return "rip";
	}
}

static const char *bp_reg(int bits) {
	switch (bits) {
	case 16:
		return "bp";
	case 32:
		return "ebp";
	default:
		return "rbp";
	}
}

static inline RAnalValue * R_NONNULL newvalue(int type, int access, const char *regname, st64 delta, int memref) {
	RAnalValue *val = R_NEW0 (RAnalValue);
	val->type = type;
	val->access = access;
	val->reg = regname;
	val->delta = delta;
	val->memref = memref;
	return val;
}

static void x86_ret_access(RList *access, int bits, int size, bool is_far) {
	const char *sp = sp_reg (bits);
	r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, 0, size));
	if (is_far) {
		r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, size, 2));
	}
}

static void x86_far_call_esil(RAnalOp *op, int bits, int size, ut16 segment, ut32 offset) {
	const char *sp = sp_reg (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	esilprintf (op, "%d,%s,-=,cs,%s,=[%d],%d,%s,-=,%s,%s,=[%d],%u,cs,=,%u,%s,=",
		size, sp, sp, size, size, sp, pc, sp, size, segment, offset, pc);
}

static void x86_ret(RAnalOp *op, int size, bool is_far, ut16 cleanup) {
	op->type = R_ANAL_OP_TYPE_RET;
	op->stackop = R_ANAL_STACK_INC;
	op->val = cleanup;
	op->stackptr = -(size * (is_far? 2: 1) + cleanup);
}

static void x86_ret_esil(RAnalOp *op, int bits, int size, bool is_far) {
	const char *sp = sp_reg (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	const int delta = -op->stackptr;
	esilprintf (op, "%s,[%d],%s,=,%d,%s,+=", sp, size, pc, is_far? size: delta, sp);
	if (is_far) {
		// CS occupies a full slot but only the low 16 bits select the segment.
		r_strbuf_appendf (&op->esil, ",%s,[2],cs,=,%d,%s,+=", sp, delta - size, sp);
	}
}

static void x86_push_pop_all_esil(RAnalOp *op, int stack_bits, int operand_bits, bool push) {
	static const char *const regs[] = { "ax", "cx", "dx", "bx", NULL, "bp", "si", "di" };
	const int count = R_ARRAY_SIZE (regs);
	const int size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *prefix = operand_bits == 16? "": "e";
	int i;
	if (push) {
		// Capture the original stack pointer for the NULL slot.
		esilprintf (op, "0,%ssp,+", prefix);
		for (i = 0; i < count; i++) {
			r_strbuf_appendf (&op->esil, ",%d,%s,-=", size, sp);
			if (regs[i]) {
				r_strbuf_appendf (&op->esil, ",%s%s", prefix, regs[i]);
			}
			r_strbuf_appendf (&op->esil, ",%s,=[%d]", sp, size);
		}
	} else {
		for (i = count - 1; i >= 0; i--) {
			if (regs[i]) {
				r_strbuf_appendf (&op->esil, "%s,[%d],%d,%s,+=,%s%s,=%s",
					sp, size, size, sp, prefix, regs[i], i? ",": "");
			} else {
				r_strbuf_appendf (&op->esil, "%d,%s,+=,", size, sp);
			}
		}
	}
}

static void x86_enter_esil(RAnalOp *op, int stack_bits, int operand_bits, ut64 frame_size, int level) {
	const int slot_size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *frame_bp = bp_reg (operand_bits);
	const char *frame_sp = sp_reg (operand_bits);
	const char *stack_bp = bp_reg (stack_bits);
	const ut64 stack_mask = UT64_MAX >> (64 - stack_bits);
	const bool snapshot = level > 0;
	int i;
	esilprintf (op, "%d,%s,-=,%s,%s,=[%d],%s%s",
		slot_size, sp, frame_bp, sp, slot_size, frame_sp, snapshot? ",NUM": "");
	for (i = 1; i < level; i++) {
		r_strbuf_appendf (&op->esil, ",%d,%s,-,0x%" PFMT64x ",&,[%d]", i * slot_size, stack_bp, stack_mask, slot_size);
		r_strbuf_appendf (&op->esil, ",%d,%s,-=,%s,=[%d]", slot_size, sp, sp, slot_size);
	}
	if (snapshot) {
		r_strbuf_appendf (&op->esil, ",%d,%s,-=,DUP,%s,=[%d]", slot_size, sp, sp, slot_size);
	}
	r_strbuf_appendf (&op->esil, ",%s,=,%" PFMT64u ",%s,-=", frame_bp, frame_size, sp);
}

static void x86_leave_esil(RAnalOp *op, int stack_bits, int operand_bits) {
	const int slot_size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *stack_bp = bp_reg (stack_bits);
	const char *frame_bp = bp_reg (operand_bits);
	esilprintf (op, "%s,%s,=,%s,[%d],%s,=,%d,%s,+=", stack_bp, sp, sp, slot_size, frame_bp, slot_size, sp);
}
