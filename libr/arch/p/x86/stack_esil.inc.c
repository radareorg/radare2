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

static void x86_iret_access(RList *access, int bits, int size) {
	const char *sp = sp_reg (bits);
	r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, 0, size));
	r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, size, size));
	r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, 2 * size, size));
	if (bits == 64) {
		r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, 3 * size, size));
		r_list_append (access, newvalue (R_ANAL_VAL_MEM, R_PERM_R, sp, 4 * size, size));
	}
}

#define X86_ESIL_SS ",4,ss,<<,+"

static const char *stack_addr(int bits) {
	return bits == 16? "sp" X86_ESIL_SS: sp_reg (bits);
}

static void x86_push_esil(RAnalOp *op, int bits, int size, const char *src) {
	const char *sp = sp_reg (bits);
	// PUSH SP reads the original SP. Wrap the new offset before adding SS.
	const char *suffix = bits == 16? ",0xffff,&" X86_ESIL_SS: "";
	esilprintf (op, "%s,%d,%s,-%s,=[%d],%d,%s,-=", src, size, sp, suffix, size, size, sp);
}

static void x86_push_pop_flags_esil(RAnalOp *op, int bits, int size, bool push) {
	const char *sp = sp_reg (bits);
	const char *flags = size == 2? "flags": size == 4? "eflags": "rflags";
	if (push) {
		esilprintf (op, "%d,%s,-=,%s,%s,=[%d]", size, sp, flags, stack_addr (bits), size);
	} else {
		esilprintf (op, "%s,[%d],%s,=,%d,%s,+=", stack_addr (bits), size, flags, size, sp);
	}
}

static void x86_call_esil(RAnalOp *op, int bits, int size, const char *target) {
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	esilprintf (op, "%s,%s,%d,%s,-=,%s,=[%d],%s,=", target, pc, size, sp_reg (bits), stack_addr (bits), size, pc);
}

static void x86_far_call_esil(RAnalOp *op, int bits, int size, ut16 segment, ut32 offset) {
	const char *sp = sp_reg (bits);
	const char *stack = stack_addr (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	esilprintf (op, "%d,%s,-=,cs,%s,=[%d],%d,%s,-=,%s,%s,=[%d],%u,cs,=,%u,%s,=",
		size, sp, stack, size, size, sp, pc, stack, size, segment, offset, pc);
}

static void x86_far_call_mem_esil(RAnalOp *op, int bits, int size, const char *addr) {
	const char *sp = sp_reg (bits);
	const char *stack = stack_addr (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	// Load the far pointer before the pushes, its address may depend on SP.
	esilprintf (op, "%s,DUP,[%d],SWAP,%d,+,[2],%d,%s,-=,cs,%s,=[%d],%d,%s,-=,%s,%s,=[%d],cs,=,%s,=",
		addr, size, size, size, sp, stack, size, size, sp, pc, stack, size, pc);
}

static void x86_far_jmp_esil(RAnalOp *op, int bits, int size, ut16 segment, ut32 offset) {
	esilprintf (op, "0x%x,cs,=,0x%x,%s,=", segment, offset, pc_reg (R_MAX (bits, size * 8)));
}

static void x86_far_jmp_mem_esil(RAnalOp *op, int bits, int size, const char *addr) {
	esilprintf (op, "%s,DUP,[%d],SWAP,%d,+,[2],cs,=,%s,=", addr, size, size, pc_reg (R_MAX (bits, size * 8)));
}

static void x86_ret(RAnalOp *op, int size, bool is_far, ut16 cleanup) {
	op->type = R_ANAL_OP_TYPE_RET;
	op->stackop = R_ANAL_STACK_INC;
	op->val = cleanup;
	op->stackptr = -(size * (is_far? 2: 1) + cleanup);
}

static void x86_ret_esil(RAnalOp *op, int bits, int size, bool is_far) {
	const char *sp = sp_reg (bits);
	const char *stack = stack_addr (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	const int delta = -op->stackptr;
	esilprintf (op, "%s,[%d],%s,=,%d,%s,+=", stack, size, pc, is_far? size: delta, sp);
	if (is_far) {
		// CS occupies a full slot but only the low 16 bits select the segment.
		r_strbuf_appendf (&op->esil, ",%s,[2],cs,=,%d,%s,+=", stack, delta - size, sp);
	}
}

static void x86_iret(RAnalOp *op, int bits, int size) {
	op->family = R_ANAL_OP_FAMILY_PRIV;
	op->type = R_ANAL_OP_TYPE_RET;
	if (bits == 64) {
		op->stackop = R_ANAL_STACK_RESET;
		op->stackptr = 0;
	} else {
		op->stackop = R_ANAL_STACK_INC;
		op->stackptr = -3 * size;
	}
}

static void x86_sysret(RAnalOp *op) {
	op->family = R_ANAL_OP_FAMILY_PRIV;
	op->type = R_ANAL_OP_TYPE_RET;
	op->stackop = R_ANAL_STACK_NULL;
	op->stackptr = 0;
}

static void x86_iret_esil(RAnalOp *op, int bits, int size) {
	const char *sp = sp_reg (bits);
	const char *stack = stack_addr (bits);
	const char *pc = pc_reg (R_MAX (bits, size * 8));
	const char *flags = size == 2? "flags": size == 4? "eflags": "rflags";
	const char *segmask = size > 2? ",0xffff,&": "";
	esilprintf (op, "%s,[%d],%s,=,%d,%s,+=,%s,[%d]%s,cs,=,%d,%s,+=,%s,[%d],%s,=,%d,%s,+=",
		stack, size, pc, size, sp, stack, size, segmask, size, sp, stack, size, flags, size, sp);
	if (bits == 64) {
		r_strbuf_appendf (&op->esil, ",%s,[%d],%d,%s,+=,%s,[%d]%s,ss,=,%s,=",
			stack, size, size, sp, stack, size, segmask, sp);
	}
}

static void x86_sysret_esil(RAnalOp *op, int bits, int size) {
	if (bits == 64) {
		const char *src = size == 8? "rcx": "ecx";
		esilprintf (op, "%s,rip,=,r11,0x3c7fd7,&,2,|,rflags,=", src);
	} else {
		esilprintf (op, "ecx,%s,=,0x200,eflags,|=", pc_reg (bits));
	}
}

static void x86_syscall_esil(RAnalOp *op, int bits) {
	if (bits == 64) {
		// SDM: RCX gets the next RIP and R11 gets RFLAGS before the kernel runs
		esilprintf (op, "rip,rcx,=,rflags,r11,=,rax,()");
	} else {
		esilprintf (op, "rax,()");
	}
}

static void x86_push_pop_all_esil(RAnalOp *op, int stack_bits, int operand_bits, bool push) {
	static const char *const regs[] = { "ax", "cx", "dx", "bx", NULL, "bp", "si", "di" };
	const int count = R_ARRAY_SIZE (regs);
	const int size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *stack = stack_addr (stack_bits);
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
			r_strbuf_appendf (&op->esil, ",%s,=[%d]", stack, size);
		}
	} else {
		for (i = count - 1; i >= 0; i--) {
			if (regs[i]) {
				r_strbuf_appendf (&op->esil, "%s,[%d],%d,%s,+=,%s%s,=%s",
					stack, size, size, sp, prefix, regs[i], i? ",": "");
			} else {
				r_strbuf_appendf (&op->esil, "%d,%s,+=,", size, sp);
			}
		}
	}
}

static void x86_enter_esil(RAnalOp *op, int stack_bits, int operand_bits, ut64 frame_size, int level) {
	const int slot_size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *stack = stack_addr (stack_bits);
	const char *frame_bp = bp_reg (operand_bits);
	const char *frame_sp = sp_reg (operand_bits);
	const char *stack_bp = bp_reg (stack_bits);
	const ut64 stack_mask = UT64_MAX >> (64 - stack_bits);
	const bool snapshot = level > 0;
	int i;
	esilprintf (op, "%d,%s,-=,%s,%s,=[%d],%s%s",
		slot_size, sp, frame_bp, stack, slot_size, frame_sp, snapshot? ",NUM": "");
	for (i = 1; i < level; i++) {
		r_strbuf_appendf (&op->esil, ",%d,%s,-,0x%" PFMT64x ",&%s,[%d]",
			i * slot_size, stack_bp, stack_mask, stack_bits == 16? X86_ESIL_SS: "", slot_size);
		r_strbuf_appendf (&op->esil, ",%d,%s,-=,%s,=[%d]", slot_size, sp, stack, slot_size);
	}
	if (snapshot) {
		r_strbuf_appendf (&op->esil, ",%d,%s,-=,DUP,%s,=[%d]", slot_size, sp, stack, slot_size);
	}
	r_strbuf_appendf (&op->esil, ",%s,=,%" PFMT64u ",%s,-=", frame_bp, frame_size, sp);
}

static void x86_leave_esil(RAnalOp *op, int stack_bits, int operand_bits) {
	const int slot_size = operand_bits / 8;
	const char *sp = sp_reg (stack_bits);
	const char *stack_bp = bp_reg (stack_bits);
	const char *frame_bp = bp_reg (operand_bits);
	esilprintf (op, "%s,%s,=,%s,[%d],%s,=,%d,%s,+=", stack_bp, sp, stack_addr (stack_bits), slot_size, frame_bp, slot_size, sp);
}
