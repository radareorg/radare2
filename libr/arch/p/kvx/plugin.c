/* radare - LGPL - Copyright 2022 - jmaselbas */

#include <string.h>
#include <r_types.h>
#include <r_lib.h>
#include <r_arch.h>

#include "kvx.h"
#include "../packet.h"

static const char *kvx_reg_profile = ""
	"=PC	pc\n"
	"=SP	r12\n"
	"=LR	ra\n"
	"=SN	r0\n"
	"=A0	r0\n"
	"=A1	r1\n"
	"=A2	r2\n"
	"=A3	r3\n"
	"=A4	r4\n"
	"=A5	r5\n"
	"=A6	r6\n"
	"=A7	r7\n"
	"=A8	r8\n"
	"=A9	r9\n"
	/* FIXME: alias of three char are not supported */
#if 0
	"=A10	r10\n"
	"=A11	r11\n"
#endif
	"=R0	r0\n"
	"gpr	r0	.64 0 0\n"
	"gpr	r1	.64 8 0\n"
	"gpr	r2	.64 16 0\n"
	"gpr	r3	.64 24 0\n"
	"gpr	r4	.64 32 0\n"
	"gpr	r5	.64 40 0\n"
	"gpr	r6	.64 48 0\n"
	"gpr	r7	.64 56 0\n"
	"gpr	r8	.64 64 0\n"
	"gpr	r9	.64 72 0\n"
	"gpr	r10	.64 80 0\n"
	"gpr	r11	.64 88 0\n"
	"gpr	r12	.64 96 0\n"
	"gpr	r13	.64 104 0\n"
	"gpr	r14	.64 112 0\n"
	"gpr	r15	.64 120 0\n"
	"gpr	r16	.64 128 0\n"
	"gpr	r17	.64 136 0\n"
	"gpr	r18	.64 144 0\n"
	"gpr	r19	.64 152 0\n"
	"gpr	r20	.64 160 0\n"
	"gpr	r21	.64 168 0\n"
	"gpr	r22	.64 176 0\n"
	"gpr	r23	.64 184 0\n"
	"gpr	r24	.64 192 0\n"
	"gpr	r25	.64 200 0\n"
	"gpr	r26	.64 208 0\n"
	"gpr	r27	.64 216 0\n"
	"gpr	r28	.64 224 0\n"
	"gpr	r29	.64 232 0\n"
	"gpr	r30	.64 240 0\n"
	"gpr	r31	.64 248 0\n"
	"gpr	r32	.64 256 0\n"
	"gpr	r33	.64 264 0\n"
	"gpr	r34	.64 272 0\n"
	"gpr	r35	.64 280 0\n"
	"gpr	r36	.64 288 0\n"
	"gpr	r37	.64 296 0\n"
	"gpr	r38	.64 304 0\n"
	"gpr	r39	.64 312 0\n"
	"gpr	r40	.64 320 0\n"
	"gpr	r41	.64 328 0\n"
	"gpr	r42	.64 336 0\n"
	"gpr	r43	.64 344 0\n"
	"gpr	r44	.64 352 0\n"
	"gpr	r45	.64 360 0\n"
	"gpr	r46	.64 368 0\n"
	"gpr	r47	.64 376 0\n"
	"gpr	r48	.64 384 0\n"
	"gpr	r49	.64 392 0\n"
	"gpr	r50	.64 400 0\n"
	"gpr	r51	.64 408 0\n"
	"gpr	r52	.64 416 0\n"
	"gpr	r53	.64 424 0\n"
	"gpr	r54	.64 432 0\n"
	"gpr	r55	.64 440 0\n"
	"gpr	r56	.64 448 0\n"
	"gpr	r57	.64 456 0\n"
	"gpr	r58	.64 464 0\n"
	"gpr	r59	.64 472 0\n"
	"gpr	r60	.64 480 0\n"
	"gpr	r61	.64 488 0\n"
	"gpr	r62	.64 496 0\n"
	"gpr	r63	.64 504 0\n"
	"gpr	r0r1	.128 0 0\n"
	"gpr	r2r3	.128 16 0\n"
	"gpr	r4r5	.128 32 0\n"
	"gpr	r6r7	.128 48 0\n"
	"gpr	r8r9	.128 64 0\n"
	"gpr	r10r11	.128 80 0\n"
	"gpr	r12r13	.128 96 0\n"
	"gpr	r14r15	.128 112 0\n"
	"gpr	r16r17	.128 128 0\n"
	"gpr	r18r19	.128 144 0\n"
	"gpr	r20r21	.128 160 0\n"
	"gpr	r22r23	.128 176 0\n"
	"gpr	r24r25	.128 192 0\n"
	"gpr	r26r27	.128 208 0\n"
	"gpr	r28r29	.128 224 0\n"
	"gpr	r30r31	.128 240 0\n"
	"gpr	r32r33	.128 256 0\n"
	"gpr	r34r35	.128 272 0\n"
	"gpr	r36r37	.128 288 0\n"
	"gpr	r38r39	.128 304 0\n"
	"gpr	r40r41	.128 320 0\n"
	"gpr	r42r43	.128 336 0\n"
	"gpr	r44r45	.128 352 0\n"
	"gpr	r46r47	.128 368 0\n"
	"gpr	r48r49	.128 384 0\n"
	"gpr	r50r51	.128 400 0\n"
	"gpr	r52r53	.128 416 0\n"
	"gpr	r54r55	.128 432 0\n"
	"gpr	r56r57	.128 448 0\n"
	"gpr	r58r59	.128 464 0\n"
	"gpr	r60r61	.128 480 0\n"
	"gpr	r62r63	.128 496 0\n"
	"gpr	r0r1r2r3	.256 0 0\n"
	"gpr	r4r5r6r7	.256 32 0\n"
	"gpr	r8r9r10r11	.256 64 0\n"
	"gpr	r12r13r14r15	.256 96 0\n"
	"gpr	r16r17r18r19	.256 128 0\n"
	"gpr	r20r21r22r23	.256 160 0\n"
	"gpr	r24r25r26r27	.256 192 0\n"
	"gpr	r28r29r30r31	.256 224 0\n"
	"gpr	r32r33r34r35	.256 256 0\n"
	"gpr	r36r37r38r39	.256 288 0\n"
	"gpr	r40r41r42r43	.256 320 0\n"
	"gpr	r44r45r46r47	.256 352 0\n"
	"gpr	r48r49r50r51	.256 384 0\n"
	"gpr	r52r53r54r55	.256 416 0\n"
	"gpr	r56r57r58r59	.256 448 0\n"
	"gpr	r60r61r62r63	.256 480 0\n"
	"gpr	pc	.64 512 0\n"
	"gpr	ps	.64 520 0\n"
	"gpr	pcr	.64 528 0\n"
	"gpr	ra	.64 536 0\n"
	"gpr	cs	.64 544 0\n"
	"gpr	csit	.64 552 0\n"
	"gpr	aespc	.64 560 0\n"
	"gpr	ls	.64 568 0\n"
	"gpr	le	.64 576 0\n"
	"gpr	lc	.64 584 0\n"
	"gpr	ipe	.64 592 0\n"
	"gpr	men	.64 600 0\n"
	"gpr	pmc	.64 608 0\n"
	"gpr	pm0	.64 616 0\n"
	"gpr	pm1	.64 624 0\n"
	"gpr	pm2	.64 632 0\n"
	"gpr	pm3	.64 640 0\n"
	"gpr	pmsa	.64 648 0\n"
	"gpr	tcr	.64 656 0\n"
	"gpr	t0v	.64 664 0\n"
	"gpr	t1v	.64 672 0\n"
	"gpr	t0r	.64 680 0\n"
	"gpr	t1r	.64 688 0\n"
	"gpr	wdv	.64 696 0\n"
	"gpr	wdr	.64 704 0\n"
	"gpr	ile	.64 712 0\n"
	"gpr	ill	.64 720 0\n"
	"gpr	ilr	.64 728 0\n"
	"gpr	mmc	.64 736 0\n"
	"gpr	tel	.64 744 0\n"
	"gpr	teh	.64 752 0\n"
	"gpr	syo	.64 768 0\n"
	"gpr	hto	.64 776 0\n"
	"gpr	ito	.64 784 0\n"
	"gpr	do	.64 792 0\n"
	"gpr	mo	.64 800 0\n"
	"gpr	pso	.64 808 0\n"
	"gpr	dc	.64 832 0\n"
	"gpr	dba0	.64 840 0\n"
	"gpr	dba1	.64 848 0\n"
	"gpr	dwa0	.64 856 0\n"
	"gpr	dwa1	.64 864 0\n"
	"gpr	mes	.64 872 0\n"
	"gpr	ws	.64 880 0\n"
	"gpr	spc_pl0	.64 1024 0\n"
	"gpr	spc_pl1	.64 1032 0\n"
	"gpr	spc_pl2	.64 1040 0\n"
	"gpr	spc_pl3	.64 1048 0\n"
	"gpr	sps_pl0	.64 1056 0\n"
	"gpr	sps_pl1	.64 1064 0\n"
	"gpr	sps_pl2	.64 1072 0\n"
	"gpr	sps_pl3	.64 1080 0\n"
	"gpr	ea_pl0	.64 1088 0\n"
	"gpr	ea_pl1	.64 1096 0\n"
	"gpr	ea_pl2	.64 1104 0\n"
	"gpr	ea_pl3	.64 1112 0\n"
	"gpr	ev_pl0	.64 1120 0\n"
	"gpr	ev_pl1	.64 1128 0\n"
	"gpr	ev_pl2	.64 1136 0\n"
	"gpr	ev_pl3	.64 1144 0\n"
	"gpr	sr_pl0	.64 1152 0\n"
	"gpr	sr_pl1	.64 1160 0\n"
	"gpr	sr_pl2	.64 1168 0\n"
	"gpr	sr_pl3	.64 1176 0\n"
	"gpr	es_pl0	.64 1184 0\n"
	"gpr	es_pl1	.64 1192 0\n"
	"gpr	es_pl2	.64 1200 0\n"
	"gpr	es_pl3	.64 1208 0\n"
	"gpr	syow	.64 1280 0\n"
	"gpr	htow	.64 1288 0\n"
	"gpr	itow	.64 1296 0\n"
	"gpr	dow	.64 1304 0\n"
	"gpr	mow	.64 1312 0\n"
	"gpr	psow	.64 1320 0\n"
	"gpr	spc	.64 1536 0\n"
	"gpr	sps	.64 1568 0\n"
	"gpr	ea	.64 1600 0\n"
	"gpr	ev	.64 1632 0\n"
	"gpr	sr	.64 1664 0\n"
	"gpr	es	.64 1696 0\n"
	;

static void print_slot(RStrBuf *sb, const insn_t *insn, ut64 addr) {
	if (r_strbuf_length (sb)) {
		r_strbuf_append (sb, " || ");
	}
	if (!insn->opc) {
		r_strbuf_append (sb, "invalid");
		return;
	}
	r_strbuf_append (sb, insn->opc->mnemonic);
	const char *fmt = insn->opc->format;
	if (*fmt) {
		r_strbuf_append (sb, " ");
	}
	int i;
	for (i = 0; i < insn->count; i++) {
		const char *field = strstr (fmt, "%s");
		if (!field) {
			break;
		}
		r_strbuf_append_n (sb, fmt, field - fmt);
		const operand_t *arg = &insn->operands[i];
		if (arg->type == KVX_OPER_TYPE_REG) {
			r_strbuf_append (sb, arg->reg);
		} else {
			r_strbuf_appendf (sb, "0x%" PFMT64x, arg->imm + (arg->type == KVX_OPER_TYPE_OFF? addr: 0));
		}
		fmt = field + 2;
	}
	r_strbuf_append (sb, fmt);
}

static ut32 slot_type(const insn_t *insn) {
	if (insn->opc) {
		const char *name = insn->opc->mnemonic;
		if (!strcmp (name, "make") || !strcmp (name, "get") || !strcmp (name, "set")) {
			return R_ANAL_OP_TYPE_MOV;
		}
		if (insn->opc->type) {
			return insn->opc->type;
		}
	}
	return R_ANAL_OP_TYPE_UNK;
}

static void analyze_slot(RAnalOp *op, const insn_t *insn, bool single) {
	ut32 type = slot_type (insn);
	switch (type) {
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CALL:
		if (insn->count && insn->operands[insn->count - 1].type == KVX_OPER_TYPE_OFF) {
			op->jump = op->addr + insn->operands[insn->count - 1].imm;
		}
		if (type != R_ANAL_OP_TYPE_JMP) {
			op->fail = op->addr + op->size;
		}
		op->eob = type != R_ANAL_OP_TYPE_CALL;
		break;
	case R_ANAL_OP_TYPE_RCALL:
		op->fail = op->addr + op->size;
		break;
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_RET:
		op->eob = true;
		break;
	default:
		if (!single) {
			return;
		}
		break;
	}
	op->type = type;
	if (insn->opc) {
		op->cond = insn->opc->cond;
	}
}

static const char *reg_name(const operand_t *arg) {
	return arg->reg && *arg->reg == '$'? arg->reg + 1: arg->reg;
}

static int mem_width(const char *name) {
	if (!strcmp (name, "ld") || !strcmp (name, "sd")) {
		return 8;
	}
	if (!strcmp (name, "lwz") || !strcmp (name, "sw")) {
		return 4;
	}
	if (!strcmp (name, "lhz") || !strcmp (name, "sh")) {
		return 2;
	}
	return (!strcmp (name, "lbz") || !strcmp (name, "sb"))? 1: 0;
}

static void slot_json(PJ *pj, RAnalOp *op, const insn_t *insn, int issue) {
	static const char *units[] = { "bcu", "tca", "alu0", "alu1", "mau", "lsu" };
	const char *name = insn->opc? insn->opc->mnemonic: "invalid";
	ut32 type = slot_type (insn);
	const operand_t *args = insn->operands;
	int width = mem_width (name);
	bool store = type == R_ANAL_OP_TYPE_STORE;
	int i;
	pj_o (pj);
	pj_ks (pj, "unit", units[issue]);
	pj_ka (pj, "bits");
	for (i = 0; i < insn->len; i++) {
		packet_bits (pj, insn->offsets[i], 32);
	}
	pj_end (pj);
	pj_ks (pj, "mnemonic", name);
	pj_ks (pj, "type", r_arch_optype_tostring (type));
	if (issue == BUNDLE_ISSUE_BCU) {
		if (op->jump != UT64_MAX) {
			pj_kn (pj, "jump", op->jump);
		}
		if (op->fail != UT64_MAX) {
			pj_kn (pj, "fail", op->fail);
		}
	}
	bool predicated = insn->opc && r_str_startswith (insn->opc->format, "%s?");
	if (predicated && args->type == KVX_OPER_TYPE_REG) {
		const char *condition = strrchr (name, '.');
		pj_ko (pj, "predicate");
		pj_ks (pj, "reg", reg_name (args));
		pj_ks (pj, "condition", condition? condition + 1: name);
		pj_end (pj);
	}
	pj_ka (pj, "operands");
	for (i = 0; i < insn->count; i++) {
		const operand_t *arg = &args[i];
		pj_o (pj);
		if (width && i == (store? 0: 1)) {
			pj_ks (pj, "type", "mem");
			pj_ks (pj, "base", reg_name (&args[++i]));
			if (arg->type == KVX_OPER_TYPE_REG) {
				pj_ks (pj, "index", reg_name (arg));
			} else {
				pj_kN (pj, "disp", arg->imm);
			}
			pj_ki (pj, "size", width);
			pj_ki (pj, "rw", store? 2: 1);
		} else if (arg->type == KVX_OPER_TYPE_REG) {
			pj_ks (pj, "type", "reg");
			pj_ks (pj, "value", reg_name (arg));
			if (insn->opc && strstr (insn->opc->format, "%s = ") && i == (int)predicated) {
				pj_ki (pj, "rw", 2);
			} else {
				pj_ki (pj, "rw", 1);
			}
		} else {
			r_strf_buffer (24);
			ut64 value = arg->imm + (arg->type == KVX_OPER_TYPE_OFF? op->addr: 0);
			pj_ks (pj, "type", "imm");
			pj_ks (pj, "value", r_strf ("0x%" PFMT64x, value));
		}
		pj_end (pj);
	}
	if (type == R_ANAL_OP_TYPE_CALL || type == R_ANAL_OP_TYPE_RCALL || !strcmp (name, "ret")) {
		pj_o (pj);
		pj_ks (pj, "type", "reg");
		pj_ks (pj, "value", "ra");
		pj_ki (pj, "rw", type == R_ANAL_OP_TYPE_RET? 1: 2);
		pj_kb (pj, "implicit", true);
		pj_end (pj);
	}
	pj_end (pj);
	pj_end (pj);
}

static void push_operand(RStrBuf *sb, const operand_t *arg) {
	if (arg->type == KVX_OPER_TYPE_REG) {
		r_strbuf_appendf (sb, "%s,", reg_name (arg));
	} else {
		r_strbuf_appendf (sb, "0x%" PFMT64x ",", arg->imm);
	}
}

static bool lift_packet(RAnalOp *op, const bundle_t *bundle, RStrBuf *sb) {
	const char *dst[KVX_MAX_BUNDLE_ISSUE] = {0};
	int store = 0;
	int i;
	// Resolve every input on the ESIL stack before committing any results.
	for (i = 0; i < KVX_MAX_BUNDLE_ISSUE; i++) {
		const insn_t *insn = &bundle->issue[i];
		if (!insn->len) {
			continue;
		}
		if (!insn->opc) {
			return false;
		}
		const operand_t *args = insn->operands;
		const char *name = insn->opc->mnemonic;
		const char *binary = NULL;
		if (!strcmp (name, "nop") || !strcmp (name, "goto") || !strcmp (name, "call") || !strcmp (name, "ret")) {
			continue;
		}
		if (!strcmp (name, "igoto") || !strcmp (name, "icall")) {
			r_strbuf_appendf (sb, "%s,NUM,", reg_name (args));
			continue;
		}
		if (!strcmp (name, "cb.dnez") || !strcmp (name, "cb.deqz")
				|| !strcmp (name, "cb.wnez") || !strcmp (name, "cb.weqz")) {
			r_strbuf_appendf (sb, "%s,%s%s", reg_name (args),
				name[3] == 'w'? "0xffffffff,&,": "", name[4] == 'n'? "!,!,": "!,");
			continue;
		}
		int width = mem_width (name);
		if (width && *name == 's') {
			store = width;
			push_operand (sb, &args[2]);
			r_strbuf_append (sb, "NUM,");
			push_operand (sb, args);
			push_operand (sb, &args[1]);
			r_strbuf_append (sb, "+,");
			continue;
		}
		if (args->type != KVX_OPER_TYPE_REG) {
			return false;
		}
		dst[i] = reg_name (args);
		int j;
		for (j = 0; j < i; j++) {
			if (dst[j] && !strcmp (dst[j], dst[i])) {
				return false;
			}
		}
		if (width) {
			push_operand (sb, &args[1]);
			push_operand (sb, &args[2]);
			r_strbuf_appendf (sb, "+,[%d],", width);
			continue;
		}
		if (!strcmp (name, "copyd") || !strcmp (name, "make")
				|| (!strcmp (name, "get") && !strcmp (reg_name (&args[1]), "ra"))
				|| (!strcmp (name, "set") && !strcmp (dst[i], "ra"))) {
			push_operand (sb, &args[1]);
			if (args[1].type == KVX_OPER_TYPE_REG) {
				r_strbuf_append (sb, "NUM,");
			}
			continue;
		}
		if (!strcmp (name, "addd")) {
			binary = "+";
		} else if (!strcmp (name, "andd")) {
			binary = "&";
		} else if (!strcmp (name, "ord")) {
			binary = "|";
		} else if (!strcmp (name, "xord")) {
			binary = "^";
		} else {
			return false;
		}
		push_operand (sb, &args[2]);
		push_operand (sb, &args[1]);
		r_strbuf_appendf (sb, "%s,", binary);
	}
	if (store) {
		r_strbuf_appendf (sb, "=[%d],", store);
	}
	for (i = KVX_MAX_BUNDLE_ISSUE - 1; i >= 0; i--) {
		if (dst[i]) {
			r_strbuf_appendf (sb, "%s,=,", dst[i]);
		}
	}
	if (op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_RCALL) {
		r_strbuf_appendf (sb, "0x%" PFMT64x ",ra,=,", op->fail);
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_CJMP:
		r_strbuf_appendf (sb, "?{,0x%" PFMT64x ",pc,=,},", op->jump);
		break;
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CALL:
		r_strbuf_appendf (sb, "0x%" PFMT64x ",pc,=,", op->jump);
		break;
	case R_ANAL_OP_TYPE_RET:
		// Only the BCU can set ra, so a parallel slot cannot overwrite it.
		r_strbuf_append (sb, "ra,pc,=,");
		break;
	case R_ANAL_OP_TYPE_RJMP:
	case R_ANAL_OP_TYPE_RCALL:
		r_strbuf_append (sb, "pc,=,");
		break;
	}
	if (r_strbuf_length (sb)) {
		r_strbuf_slice (sb, 0, r_strbuf_length (sb) - 1);
	} else {
		r_strbuf_append (sb, ",");
	}
	return true;
}

static bool kvx_op(RArchSession *a, RAnalOp *op, RArchDecodeMask mask) {
	bundle_t bundle = {0};
	if (op->addr % 4 || !kvx_bundle_decode (&bundle, op->bytes, op->size)) {
		return false;
	}
	op->size = bundle.size;
	op->vliw = -bundle.count;
	op->type = R_ANAL_OP_TYPE_UNK;
	PJ *pj = mask & (R_ARCH_OP_MASK_OPEX | R_ARCH_OP_MASK_PACKET)? packet_begin (): NULL;
	RStrBuf text = {0};
	int i;
	for (i = 0; i < KVX_MAX_BUNDLE_ISSUE; i++) {
		const insn_t *insn = &bundle.issue[i];
		if (insn->len) {
			analyze_slot (op, insn, bundle.count == 1);
			if (pj) {
				slot_json (pj, op, insn, i);
			}
			if (mask & R_ARCH_OP_MASK_DISASM) {
				print_slot (&text, insn, op->addr);
			}
		}
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		r_strbuf_append (&text, " ;;");
		op->mnemonic = r_strbuf_drain_nofree (&text);
	}
	if (pj || (mask & R_ARCH_OP_MASK_ESIL)) {
		RStrBuf esil = {0};
		bool modeled = lift_packet (op, &bundle, &esil);
		if (modeled && (mask & R_ARCH_OP_MASK_ESIL)) {
			r_strbuf_copy (&op->esil, &esil);
		}
		r_strbuf_fini (&esil);
		if (pj) {
			packet_end (pj, op, modeled);
		}
	}
	return true;
}

static int kvx_info(RArchSession *a, ut32 query) {
	switch (query) {
	case R_ARCH_INFO_MINOP_SIZE:
		return 4;
	case R_ARCH_INFO_MAXOP_SIZE:
		return KVX_MAX_BUNDLE_WORDS * 4;
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_CODE_ALIGN:
		return 4;
	case R_ARCH_INFO_DATA_ALIGN:
		return 0;
	default:
		return 0;
	}
}

static char *kvx_regs(RArchSession *a) {
	return strdup (kvx_reg_profile);
}

const RArchPlugin r_arch_plugin_kvx = {
	.meta = {
		.name = "kvx",
		.author = "jmaselbas",
		.desc = "Kalray VLIW core",
		.license = "LGPL-3.0-only"
	},
	.arch = "kvx",
	.bits = R_SYS_BITS_PACK1 (64),
	.endian = R_SYS_ENDIAN_LITTLE,
	.info = kvx_info,
	.regs = kvx_regs,
	.decode = kvx_op,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_kvx,
	.version = R2_VERSION
};
#endif
