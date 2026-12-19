/*
 * TMS320 disassembly analyzer
 *
 * Written by Ilya V. Matveychikov <i.matveychikov@milabs.ru>
 *
 * Distributed under LGPL
 */

#include <r_arch.h>
#include "tms320_p.h"
#include "tms320_dasm.h"

typedef struct plugin_data_t PluginData;

static tms320_dasm_t *tms320_engine_for_session(RArchSession *as);

typedef int (* TMS_ANAL_OP_FN)(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask);

static int tms320_c54x_op(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask);
static int tms320_c55x_op(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask);

static bool c55x_plus_is_qualifier(ut8 opcode) {
	switch (opcode) {
	case 0x24:
	case 0x25:
	case 0x26:
	case 0x28:
	case 0x29:
	case 0x2a:
	case 0x2b:
	case 0x2d:
	case 0x2e:
	case 0x2f:
		return true;
	}
	return false;
}

static int tms320_c55x_plus_op(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *_buf, int len, RAnalOpMask mask) {
	if (!_buf || len < 1) {
		return 0;
	}
	op->size = 1;

	tms320_dasm_t *engine = tms320_engine_for_session (as);
	int ins_len = tms320_dasm (engine, _buf, len);
	if (ins_len <= 0) {
		return 0;
	}
	op->size = ins_len;
	op->addr = addr;
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = strdup (engine->syntax);
	}
	if (engine->status & TMS320_S_INVAL) {
		op->type = R_ANAL_OP_TYPE_ILL;
		return op->size;
	}
	op->type = R_ANAL_OP_TYPE_UNK;

	ut8 buf[8] = {0};
	memcpy (buf, _buf, R_MIN (len, sizeof (buf)));
	const ut8 *ins = buf;
	int size = ins_len;
	if (size > 1 && c55x_plus_is_qualifier (ins[0])) {
		ins++;
		size--;
	}
	const ut64 next = (addr + ins_len) & UT24_MAX;
	switch (ins[0]) {
	case 0x20:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case 0x21:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case 0x00:
		switch (ins[1] >> 4) {
		case 0x0: // nop_16
			op->type = R_ANAL_OP_TYPE_NOP;
			break;
		case 0xc: // reti
		case 0xd: // fret
			op->type = R_ANAL_OP_TYPE_RET;
			break;
		}
		break;
	case 0x02: // b ACx, call ACx
		if (ins[1] & 0x80) {
			op->type = R_ANAL_OP_TYPE_UCALL;
		} else {
			op->type = R_ANAL_OP_TYPE_UJMP;
		}
		break;
	case 0x03:
		switch (ins[1] >> 6) {
		case 0:
			op->type = R_ANAL_OP_TYPE_SWI;
			op->val = ins[1] & 0x1f;
			break;
		case 1:
			op->type = R_ANAL_OP_TYPE_TRAP;
			op->val = ins[1] & 0x1f;
			break;
		}
		break;
	case 0x08: // retcc
		op->type = R_ANAL_OP_TYPE_CRET;
		break;
	case 0x68: // b rel16
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = next + (st16)r_read_be16 (ins + 1);
		break;
	case 0x69: // call rel16
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = next + (st16)r_read_be16 (ins + 1);
		break;
	case 0x6a: // bcc rel8
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = next + (st8)ins[1];
		break;
	case 0x9a: // bcc rel16
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = next + (st16)r_read_be16 (ins + 1);
		break;
	case 0x9b: // callcc rel16
		op->type = R_ANAL_OP_TYPE_CCALL;
		op->jump = next + (st16)r_read_be16 (ins + 1);
		break;
	case 0x9c: // b abs24
	case 0x9e: // far b abs24
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = r_read_be24 (ins + 1);
		break;
	case 0x9d: // call abs24
	case 0x9f: // far call abs24
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = r_read_be24 (ins + 1);
		break;
	case 0xb0: // bcc rel16, Smem != #0
	case 0xda: // compare and branch
	case 0xdb:
	case 0xdc:
	case 0xdd:
	case 0xde:
	case 0xdf:
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = next + (st16)r_read_be16 (ins + 3);
		break;
	case 0xd8: // bcc abs24
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = r_read_be24 (ins + 1);
		break;
	case 0xd9: // callcc abs24
		op->type = R_ANAL_OP_TYPE_CCALL;
		op->jump = r_read_be24 (ins + 1);
		break;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CALL:
		op->jump &= UT24_MAX;
		break;
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_CCALL:
		op->jump &= UT24_MAX;
		op->fail = next;
		break;
	}
	return op->size;
}

// c64x
#include <capstone/capstone.h>

#ifdef CAPSTONE_TMS320C64X_H
#define CAPSTONE_HAS_TMS320C64X 1
#else
#define CAPSTONE_HAS_TMS320C64X 0
#warning Cannot find capstone-tms320c64x support
#endif

#if CAPSTONE_HAS_TMS320C64X

#include "../packet.h"

#define INSOP(n) insn->detail->tms320c64x.operands[n]
#define INSCC insn->detail->tms320c64x.cc

static void c64_operands(PJ *pj, csh handle, cs_insn *insn, ut32 type) {
	int i;
	pj_ka (pj, "operands");
	if (insn->detail) {
		cs_tms320c64x *x = &insn->detail->tms320c64x;
		for (i = 0; i < x->op_count; i++) {
			cs_tms320c64x_op *op = x->operands + i;
			pj_o (pj);
			switch (op->type) {
			case TMS320C64X_OP_REGPAIR:
			case TMS320C64X_OP_REG:
				pj_ks (pj, "type", "reg");
				pj_ks (pj, "value", cs_reg_name (handle, op->reg));
				if (op->type == TMS320C64X_OP_REGPAIR) {
					pj_ki (pj, "count", 2);
				}
				if (type != R_ANAL_OP_TYPE_UNK) {
					bool dest = i == x->op_count - 1 && type != R_ANAL_OP_TYPE_STORE
						&& insn->id != TMS320C64X_INS_B && insn->id != TMS320C64X_INS_BNOP;
					bool update = insn->id == TMS320C64X_INS_ADDK || insn->id == TMS320C64X_INS_MVKLH;
					pj_ki (pj, "rw", dest? (update? 3: 2): 1);
				}
				break;
			case TMS320C64X_OP_IMM:
				pj_ks (pj, "type", "imm");
				pj_ki (pj, "value", op->imm);
				break;
			case TMS320C64X_OP_MEM:
				pj_ks (pj, "type", "mem");
				if (op->mem.base != TMS320C64X_REG_INVALID) {
					pj_ks (pj, "base", cs_reg_name (handle, op->mem.base));
				}
				if (op->mem.disptype == TMS320C64X_MEM_DISP_REGISTER) {
					pj_ks (pj, "index", cs_reg_name (handle, op->mem.disp));
				} else {
					pj_kN (pj, "disp", (st64)op->mem.disp);
				}
				pj_kb (pj, "scaled", op->mem.scaled);
				pj_kb (pj, "subtract", op->mem.direction == TMS320C64X_MEM_DIR_BW);
				if (op->mem.modify >= TMS320C64X_MEM_MOD_PRE) {
					pj_ks (pj, "writeback", op->mem.modify == TMS320C64X_MEM_MOD_PRE? "pre": "post");
				}
				pj_ki (pj, "rw", type == R_ANAL_OP_TYPE_STORE? 2: 1);
				break;
			default:
				pj_ks (pj, "type", "invalid");
				break;
			}
			pj_end (pj); /* o operand */
		}
	}
	pj_end (pj);
}

#define CSINC_MODE (R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config)? CS_MODE_BIG_ENDIAN: CS_MODE_LITTLE_ENDIAN)
#define CSINC TMS320C64X
#include "../capstone.inc.c"

typedef struct plugin_data_t {
	CapstonePluginData cpd;
	tms320_dasm_t engine;
} PluginData;

static tms320_dasm_t *tms320_engine_for_session(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, 0);
	PluginData *pd = as->data;
	return &pd->engine;
}

static csh cs_handle_for_session(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, 0);
	PluginData *pd = as->data;
	return r2cs_handle (as, &pd->cpd);
}

static void c64_analyze(RAnalOp *op, cs_insn *insn, ut64 addr) {
	switch (insn->id) {
	case TMS320C64X_INS_INVALID:
		op->type = R_ANAL_OP_TYPE_ILL;
		break;
	case TMS320C64X_INS_AND:
	case TMS320C64X_INS_ANDN:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case TMS320C64X_INS_NOT:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case TMS320C64X_INS_NEG:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case TMS320C64X_INS_MVK:
	case TMS320C64X_INS_MVKL:
	case TMS320C64X_INS_MVKLH:
	case TMS320C64X_INS_SWAP2:
	case TMS320C64X_INS_SWAP4:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case TMS320C64X_INS_NOP:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case TMS320C64X_INS_CMPEQ:
	case TMS320C64X_INS_CMPEQ2:
	case TMS320C64X_INS_CMPEQ4:
	case TMS320C64X_INS_CMPGT:
	case TMS320C64X_INS_CMPGT2:
	case TMS320C64X_INS_CMPGTU4:
	case TMS320C64X_INS_CMPLT:
	case TMS320C64X_INS_CMPLTU:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case TMS320C64X_INS_BNOP:
	case TMS320C64X_INS_B:
		op->type = R_ANAL_OP_TYPE_JMP;
		if (insn->detail && INSOP(0).type == TMS320C64X_OP_REG) {
			// b3 holds the return address
			op->type = (INSOP(0).reg == TMS320C64X_REG_B3)? R_ANAL_OP_TYPE_RET: R_ANAL_OP_TYPE_UJMP;
		} else if (insn->detail) {
			// higher 32bits of the 64bit address is lost, lets clone
			op->jump = (ut32)INSOP(0).imm + (addr & 0xFFFFFFFF00000000);
		}
		if (insn->detail->tms320c64x.condition.reg) {
			op->type |= R_ANAL_OP_TYPE_COND;
		}
		break;
	case TMS320C64X_INS_LDB:
	case TMS320C64X_INS_LDBU:
	case TMS320C64X_INS_LDDW:
	case TMS320C64X_INS_LDH:
	case TMS320C64X_INS_LDHU:
	case TMS320C64X_INS_LDNDW:
	case TMS320C64X_INS_LDNW:
	case TMS320C64X_INS_LDW:
		op->type = R_ANAL_OP_TYPE_LOAD;
		break;
	case TMS320C64X_INS_STB:
	case TMS320C64X_INS_STDW:
	case TMS320C64X_INS_STH:
	case TMS320C64X_INS_STNDW:
	case TMS320C64X_INS_STNW:
	case TMS320C64X_INS_STW:
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case TMS320C64X_INS_OR:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case TMS320C64X_INS_SSUB:
	case TMS320C64X_INS_SUB:
	case TMS320C64X_INS_SUB2:
	case TMS320C64X_INS_SUB4:
	case TMS320C64X_INS_SUBAB:
	case TMS320C64X_INS_SUBABS4:
	case TMS320C64X_INS_SUBAH:
	case TMS320C64X_INS_SUBAW:
	case TMS320C64X_INS_SUBC:
	case TMS320C64X_INS_SUBU:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case TMS320C64X_INS_ADD:
	case TMS320C64X_INS_ADD2:
	case TMS320C64X_INS_ADD4:
	case TMS320C64X_INS_ADDAB:
	case TMS320C64X_INS_ADDAD:
	case TMS320C64X_INS_ADDAH:
	case TMS320C64X_INS_ADDAW:
	case TMS320C64X_INS_ADDK:
	case TMS320C64X_INS_ADDKPC:
	case TMS320C64X_INS_ADDU:
	case TMS320C64X_INS_SADD:
	case TMS320C64X_INS_SADD2:
	case TMS320C64X_INS_SADDU4:
	case TMS320C64X_INS_SADDUS2:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	}
}

static void c64_slot(PJ *pj, csh handle, cs_insn *insn, RAnalOp *slot, int index) {
	const cs_tms320c64x *x = &insn->detail->tms320c64x;
	pj_o (pj);
	pj_ka (pj, "bits");
	packet_bits (pj, index * 32, 32);
	pj_end (pj);
	pj_ks (pj, "mnemonic", insn->id == TMS320C64X_INS_MVK? "mvk": cs_insn_name (handle, insn->id));
	pj_ks (pj, "type", r_arch_optype_tostring (slot->type));
	if (x->funit.unit >= TMS320C64X_FUNIT_D && x->funit.unit <= TMS320C64X_FUNIT_S) {
		r_strf_buffer (16);
		pj_ks (pj, "unit", r_strf ("%c%u", " DLMS"[x->funit.unit], x->funit.side));
		pj_ki (pj, "crosspath", x->funit.crosspath);
	}
	if (x->condition.reg) {
		pj_ko (pj, "predicate");
		pj_ks (pj, "reg", cs_reg_name (handle, x->condition.reg));
		pj_kb (pj, "negated", x->condition.zero != 0);
		pj_end (pj);
	}
	if (insn->id == TMS320C64X_INS_B || insn->id == TMS320C64X_INS_BNOP) {
		pj_ki (pj, "delay_cycles", 5);
		if (slot->jump != UT64_MAX) {
			pj_kn (pj, "jump", slot->jump);
		}
		if (insn->id == TMS320C64X_INS_BNOP && x->op_count > 1 && INSOP(1).type == TMS320C64X_OP_IMM) {
			pj_ki (pj, "nop_cycles", INSOP(1).imm);
		}
	} else if (slot->type == R_ANAL_OP_TYPE_LOAD) {
		pj_ki (pj, "delay_cycles", 4);
	}
	c64_operands (pj, handle, insn, slot->type);
	pj_end (pj);
}

static int tms320c64x_analop(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask) {
	csh handle = cs_handle_for_session (as);
	if (!handle) {
		return -1;
	}
	bool big = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config);
	int count = 0;
	do {
		if (count >= 8 || len < (count + 1) * 4) {
			return -1;
		}
		count++;
	} while (buf[count * 4 - (big? 1: 4)] & 1);
	op->size = count * 4;
	op->type = R_ANAL_OP_TYPE_UNK;
	op->vliw = -count;
	PJ *pj = mask & (R_ARCH_OP_MASK_OPEX | R_ARCH_OP_MASK_PACKET)? pj_new (): NULL;
	if (pj) {
		pj_o (pj);
	}
	RStrBuf text = {0};
	int branches = 0;
	int i;
	for (i = 0; i < count; i++) {
		const ut8 *word = buf + i * 4;
		ut64 pc = addr + i * 4;
		RArchCSInsn csi;
		cs_insn *insn = &csi.insn;
		cs_option (handle, CS_OPT_DETAIL, CS_OPT_ON);
		bool ok = r2cs_disasm_iter (handle, word, 4, pc, &csi);
		RAnalOp slot = { .type = R_ANAL_OP_TYPE_UNK, .jump = UT64_MAX };
		if (ok) {
			c64_analyze (&slot, insn, pc);
			if (count == 1) {
				op->id = insn->id;
				op->type = slot.type;
			}
			if (insn->id == TMS320C64X_INS_B || insn->id == TMS320C64X_INS_BNOP) {
				branches++;
				op->type = branches == 1? slot.type: R_ANAL_OP_TYPE_UNK;
				op->jump = branches == 1? slot.jump: UT64_MAX;
				op->eob = branches == 1;
			}
		} else if (count == 1) {
			op->type = R_ANAL_OP_TYPE_ILL;
		}
		if (pj) {
			if (!i) {
				if (ok && count == 1) {
					c64_operands (pj, handle, insn, slot.type);
				}
				pj_ko (pj, "packet");
				pj_ki (pj, "version", 1);
				pj_ka (pj, "slots");
			}
			if (ok) {
				c64_slot (pj, handle, insn, &slot, i);
			} else {
				pj_o (pj);
				pj_ks (pj, "mnemonic", "invalid");
				pj_ks (pj, "type", "ill");
				pj_ka (pj, "bits");
				packet_bits (pj, i * 32, 32);
				pj_end (pj);
				pj_end (pj);
			}
		}
		if (mask & R_ARCH_OP_MASK_DISASM) {
			if (i) {
				r_strbuf_append (&text, " || ");
			}
			if (ok && insn->detail->tms320c64x.condition.reg) {
				const cs_tms320c64x *x = &insn->detail->tms320c64x;
				r_strbuf_appendf (&text, "[%s%s] ", x->condition.zero? "!": "", cs_reg_name (handle, x->condition.reg));
			}
			// Capstone adds unit suffixes and a trailing parallel marker with detail on.
			cs_insn *plain = NULL;
			cs_option (handle, CS_OPT_DETAIL, CS_OPT_OFF);
			int n = ok? cs_disasm (handle, word, 4, pc, 1, &plain): 0;
			if (n > 0) {
				r_strbuf_appendf (&text, "%s%s%s", plain->mnemonic, *plain->op_str? " ": "", plain->op_str);
				cs_free (plain, n);
			} else {
				r_strbuf_append (&text, "invalid");
			}
		}
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = r_strbuf_drain_nofree (&text);
		r_str_replace_char (op->mnemonic, '%', 0);
		r_str_case (op->mnemonic, false);
	}
	if (pj) {
		packet_end (pj, op, false);
	}
	return op->size;
}
#endif

static bool match(const char * str, const char *token) {
	return !strncasecmp (str, token, strlen (token));
}

static int tms320_c54x_op(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask) {
	tms320_dasm_t *engine = tms320_engine_for_session (as);
	op->size = tms320_dasm (engine, buf, len);
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = strdup (engine->syntax);
	}
	return op->size;
}

static void c55x_branch_target(tms320_dasm_t *engine, RAnalOp *op, ut64 addr) {
	const ut64 next = (addr + op->size) & UT24_MAX;
	if (field_valid (engine, P24)) {
		op->jump = be24 (field_value (engine, P24));
	} else if (field_valid (engine, L16)) {
		op->jump = next + (st16)be16 (field_value (engine, L16));
	} else if (field_valid (engine, L8)) {
		op->jump = next + (st8)field_value (engine, L8);
	} else if (field_valid (engine, L7)) {
		const int offset = field_value (engine, L7);
		op->jump = next + ((offset & 0x40)? offset - 0x80: offset);
	} else if (field_valid (engine, l1) && field_valid (engine, l3)) {
		op->jump = next + tms320_c55x_l4 (engine);
	} else {
		return;
	}
	op->jump &= UT24_MAX;
	if (op->type == R_ANAL_OP_TYPE_CJMP || op->type == R_ANAL_OP_TYPE_CCALL) {
		op->fail = next;
	}
}

static int tms320_c55x_op(RArchSession *as, RAnalOp *op, ut64 addr, const ut8 *buf, int len, RAnalOpMask mask) {
	tms320_dasm_t *engine = tms320_engine_for_session (as);
	const char *str = engine->syntax;

	op->delay = 0;
	op->size = tms320_dasm (engine, buf, len);
	op->type = R_ANAL_OP_TYPE_NULL;

	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = strdup (str);
	}

	str = strstr (str, "||") ? str + 3 : str;
	if (match (str, "B ")) {
		op->type = R_ANAL_OP_TYPE_JMP;
		if (match (str, "B AC")) {
			op->type = R_ANAL_OP_TYPE_UJMP;
		}
	} else if (match (str, "BCC ") || match (str, "BCCU ")) {
		op->type = R_ANAL_OP_TYPE_CJMP;
	} else if (match (str, "CALL ")) {
		op->type = R_ANAL_OP_TYPE_CALL;
		if (match (str, "CALL AC")) {
			op->type = R_ANAL_OP_TYPE_UCALL;
		}
	} else if (match (str, "CALLCC ")) {
		op->type = R_ANAL_OP_TYPE_CCALL;
	} else if (match (str, "RET")) {
		op->type = R_ANAL_OP_TYPE_RET;
		if (match (str, "RETCC")) {
			op->type = R_ANAL_OP_TYPE_CRET;
		}
	} else if (match (str, "MOV ")) {
		op->type = R_ANAL_OP_TYPE_MOV;
	} else if (match (str, "PSHBOTH ")) {
		op->type = R_ANAL_OP_TYPE_UPUSH;
	} else if (match (str, "PSH ")) {
		op->type = R_ANAL_OP_TYPE_PUSH;
	} else if (match (str, "POPBOTH ") || match (str, "POP ")) {
		op->type = R_ANAL_OP_TYPE_POP;
	} else if (match (str, "CMP ")) {
		op->type = R_ANAL_OP_TYPE_CMP;
	} else if (match (str, "CMPAND ")) {
		op->type = R_ANAL_OP_TYPE_ACMP;
	} else if (match (str, "NOP")) {
		op->type = R_ANAL_OP_TYPE_NOP;
	} else if (match (str, "INTR ")) {
		op->type = R_ANAL_OP_TYPE_SWI;
	} else if (match (str, "TRAP ")) {
		op->type = R_ANAL_OP_TYPE_TRAP;
	} else if (match (str, "INVALID")) {
		op->type = R_ANAL_OP_TYPE_UNK;
	}
	switch (op->type) {
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_CJMP:
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_CCALL:
		c55x_branch_target (engine, op, addr);
		break;
	}

	return op->size;
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	const ut64 addr = op->addr;
	ut8 *buf = op->bytes;
	const int len = op->size;
	op->size = 2;
	const char *cpu = as->config->cpu;
#ifdef CAPSTONE_TMS320C64X_H
	// default to c64x if available
	TMS_ANAL_OP_FN aop = tms320c64x_analop;
#else
	TMS_ANAL_OP_FN aop = tms320_c55x_op;
#endif
	if (R_STR_ISNOTEMPTY (cpu)) {
		tms320_dasm_t *engine = tms320_engine_for_session (as);
		if (!r_str_casecmp (cpu, "c64x")) {
#ifdef CAPSTONE_TMS320C64X_H
			tms320_f_set_cpu (engine, TMS320_F_CPU_C64X);
			aop = tms320c64x_analop;
#else
			return false;
#endif
		} else if (!r_str_casecmp (cpu, "c54x")) {
			tms320_f_set_cpu (engine, TMS320_F_CPU_C54X);
			aop = tms320_c54x_op;
		} else if (!r_str_casecmp (cpu, "c55x")) {
			tms320_f_set_cpu (engine, TMS320_F_CPU_C55X);
			aop = tms320_c55x_op;
		} else if (!r_str_casecmp (cpu, "c55x+")) {
			tms320_f_set_cpu (engine, TMS320_F_CPU_C55X_PLUS);
			aop = tms320_c55x_plus_op;
		}
	}
	if (len > 3 && R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config) && (aop == tms320_c54x_op || aop == tms320_c55x_op || aop == tms320_c55x_plus_op)) {
		r_mem_swaporcopy (buf, buf, 4, true);
	}
	return aop (as, op, addr, buf, len, mask) > 0;
}

static bool tms320_init(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	if (as->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}

	as->data = R_NEW0 (PluginData);
	PluginData *pd = as->data;
	if (!r2cs_handle (as, &pd->cpd)) {
		R_FREE (as->data);
		return false;
	}

	if (!tms320_dasm_init (&pd->engine)) {
		R_LOG_ERROR ("Cannot initialize tms320 engine");
		r2cs_fini (&pd->cpd);
		R_FREE (as->data);
		return false;
	}

	return true;
}

static bool tms320_fini(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as && as->data, false);

	PluginData *pd = as->data;
	r2cs_fini (&pd->cpd);

	tms320_dasm_fini (&pd->engine);

	R_FREE (as->data);
	return true;
}

static char *mnemonics(RArchSession *s, int id, bool json) {
	CapstonePluginData *cpd = (CapstonePluginData*)s->data;
	return r2cs_mnemonics (s, r2cs_handle (s, cpd), id, json);
}

static int archinfo(RArchSession *as, ut32 q) {
	const bool c64x = R_STR_ISEMPTY (as->config->cpu) || !r_str_casecmp (as->config->cpu, "c64x") || !r_str_casecmp (as->config->cpu, "tms320");
	const bool c55x_plus = as->config->cpu && !r_str_casecmp (as->config->cpu, "c55x+");
	switch (q) {
	case R_ARCH_INFO_DATA_ALIGN:
		return 2;
	case R_ARCH_INFO_CODE_ALIGN:
		return c64x? 4: c55x_plus? 1: 2;
	case R_ARCH_INFO_MAXOP_SIZE:
		return c64x? 32: c55x_plus? 18: 8;
	case R_ARCH_INFO_INVOP_SIZE:
	case R_ARCH_INFO_MINOP_SIZE:
		return c64x? 4: c55x_plus? 1: 2;
	}
	return 4;
}

const RArchPlugin r_arch_plugin_tms320 = {
	.meta = {
		.name = "tms320",
		.license = "LGPL-3.0-only",
#if CAPSTONE_HAS_TMS320C64X
		.desc = "TMS320 DSP family (c54x,c55x,c55x+,c64x)",
#else
		.desc = "TMS320 DSP family (c54x,c55x,c55x+)",
#endif
	},
	.arch = "tms320",
	.bits = R_SYS_BITS_PACK1 (32),
	.init = tms320_init,
	.fini = tms320_fini,
	.endian = R_SYS_ENDIAN_LITTLE | R_SYS_ENDIAN_BIG,
	.info = archinfo,
#if CAPSTONE_HAS_TMS320C64X
	.cpus = "c54x,c55x,c55x+,c64x",
	.mnemonics = mnemonics,
#else
	.cpus = "c54x,c55x,c55x+",
#endif
	.decode = decode,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_tms320,
	.version = R2_VERSION
};
#endif
