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
