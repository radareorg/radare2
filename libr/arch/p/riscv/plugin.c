/* radare - LGPL - Copyright 2015-2026 - pancake, qnix */

#include <r_arch.h>
#include "./riscv-opc.c"
#include "./riscv.c"
#include "./riscvasm.c"
#define RISCVARGSMAX (8)
#define RISCVARGSIZE (64)
#define RISCVARGN(x) ((x)->arg[(x)->num++])
#define RISCVPRINTF(x, ...) snprintf(RISCVARGN(args), RISCVARGSIZE, x, __VA_ARGS__)

typedef struct plugin_data_t {
	bool init0;
	const struct riscv_opcode *riscv_hash[OP_MASK_OP + 1];
} PluginData;

typedef struct riscv_args {
	int num;
	char arg[RISCVARGSMAX][RISCVARGSIZE];
} riscv_args_t;

static bool riscv_encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	char *line = strdup (op->mnemonic);
	if (!line) {
		return false;
	}
	ut8 buf[4];
	const int size = riscv_assemble (line, op->addr, s->config->bits, buf);
	free (line);
	return size > 0 && r_anal_op_set_bytes (op, op->addr, buf, size);
}

#define is_any(...) _is_any (name, __VA_ARGS__, NULL)
static bool _is_any(const char *str, ...) {
	char *cur;
	va_list va;
	va_start (va, str);
	while (true) {
		cur = va_arg (va, char *);
		if (!cur) {
			break;
		}
		if (r_str_startswith (str, cur)) {
			va_end (va);
			return true;
		}
	}
	va_end (va);
	return false;
}

static void arg_p2(char *buf, unsigned long val, const char *const *array, size_t size) {
	const char *s = (val >= size || array[val])? array[val]: "unknown";
	snprintf (buf, RISCVARGSIZE, "%s", s);
	//	r_str_ncpy (buf, s, RISCVARGSIZE);
}

/* Print insn arguments for 32/64-bit code.  */
static void get_riscv_args(riscv_args_t *args, const char *d, insn_t l, ut64 pc) {
	int rs1 = (l >> OP_SH_RS1) & OP_MASK_RS1;
	int rd = (l >> OP_SH_RD) & OP_MASK_RD;
	ut64 target;
	args->num = 0;

	for (; *d != '\0' && args->num < RISCVARGSMAX; d++) {
		switch (*d) {
		/* Xcustom */
		case '^':
			d++;
			switch (*d) {
			case 'd':
				RISCVPRINTF ("%d", rd);
				break;
			case 's':
				RISCVPRINTF ("%d", rs1);
				break;
			case 't':
				RISCVPRINTF ("%d", (int)EXTRACT_OPERAND (RS2, l));
				break;
			case 'j':
				RISCVPRINTF ("%d", (int)EXTRACT_OPERAND (CUSTOM_IMM, l));
				break;
			}
			break;
		case 'C': /* RVC */
			d++;
			switch (*d) {
			case 's': /* RS1 x8-x15 */
			case 'w': /* RS1 x8-x15 */
				RISCVPRINTF ("%s", riscv_gpr_names[EXTRACT_OPERAND (CRS1S, l) + 8]);
				break;
			case 't': /* RS2 x8-x15 */
			case 'x': /* RS2 x8-x15 */
				RISCVPRINTF ("%s", riscv_gpr_names[EXTRACT_OPERAND (CRS2S, l) + 8]);
				break;
			case 'U': /* RS1, constrained to equal RD in CI format*/
				RISCVPRINTF ("%s", riscv_gpr_names[rd]);
				break;
			case 'c': /* RS1, constrained to equal sp */
				RISCVPRINTF ("%s", riscv_gpr_names[X_SP]);
				break;
			case 'V': /* RS2 */
				RISCVPRINTF ("%s", riscv_gpr_names[EXTRACT_OPERAND (CRS2, l)]);
				break;
			case 'i':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_SIMM3 (l));
				break;
			case 'j':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_IMM (l));
				break;
			case 'k':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_LW_IMM (l));
				break;
			case 'l':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_LD_IMM (l));
				break;
			case 'm':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_LWSP_IMM (l));
				break;
			case 'n':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_LDSP_IMM (l));
				break;
			case 'K':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_ADDI4SPN_IMM (l));
				break;
			case 'L':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_ADDI16SP_IMM (l));
				break;
			case 'M':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_SWSP_IMM (l));
				break;
			case 'N':
				RISCVPRINTF ("%d", (int)EXTRACT_RVC_SDSP_IMM (l));
				break;
			case 'p':
				target = EXTRACT_RVC_B_IMM (l) + pc;
				RISCVPRINTF ("0x%" PFMT64x, (ut64)target);
				break;
			case 'a':
				target = EXTRACT_RVC_J_IMM (l) + pc;
				RISCVPRINTF ("0x%" PFMT64x, (ut64)target);
				break;
			case 'u':
				RISCVPRINTF ("0x%x", (int) (EXTRACT_RVC_IMM (l) &(RISCV_BIGIMM_REACH - 1)));
				break;
			case '>':
				RISCVPRINTF ("0x%x", (int)EXTRACT_RVC_IMM (l) & 0x3f);
				break;
			case '<':
				RISCVPRINTF ("0x%x", (int)EXTRACT_RVC_IMM (l) & 0x1f);
				break;
			case 'T': /* floating-point RS2 */
				RISCVPRINTF ("%s", riscv_fpr_names[EXTRACT_OPERAND (CRS2, l)]);
				break;
			case 'D': /* floating-point RS2 x8-x15 */
				RISCVPRINTF ("%s", riscv_fpr_names[EXTRACT_OPERAND (CRS2S, l) + 8]);
				break;
			}
			break;
		case ',':
		case '(':
		case ')':
		case '[':
		case ']':
			break;
		case '0':
			/* Only print constant 0 if it is the last argument */
			if (!d[1]) {
				snprintf (RISCVARGN (args), RISCVARGSIZE, "0");
			}
			break;
		case 'b':
		case 's':
			RISCVPRINTF ("%s", riscv_gpr_names[rs1]);
			break;
		case 't':
			RISCVPRINTF ("%s", riscv_gpr_names[EXTRACT_OPERAND (RS2, l)]);
			break;
		case 'u':
			RISCVPRINTF ("0x%x", (unsigned)EXTRACT_UTYPE_IMM (l) >> RISCV_IMM_BITS);
			break;

		case 'm':
			arg_p2 (RISCVARGN (args), EXTRACT_OPERAND (RM, l), riscv_rm, ARRAY_SIZE (riscv_rm));
			break;

		case 'P':
			arg_p2 (RISCVARGN (args), EXTRACT_OPERAND (PRED, l), riscv_pred_succ, ARRAY_SIZE (riscv_pred_succ));
			break;

		case 'Q':
			arg_p2 (RISCVARGN (args), EXTRACT_OPERAND (SUCC, l), riscv_pred_succ, ARRAY_SIZE (riscv_pred_succ));
			break;
		case 'o':
		case 'j':
			RISCVPRINTF ("%d", (int)EXTRACT_ITYPE_IMM (l));
			break;
		case 'q':
			RISCVPRINTF ("%d", (int)EXTRACT_STYPE_IMM (l));
			break;
		case 'a':
			target = EXTRACT_UJTYPE_IMM (l) + pc;
			RISCVPRINTF ("0x%" PFMT64x, (ut64)target);
			break;
		case 'p':
			target = EXTRACT_SBTYPE_IMM (l) + pc;
			RISCVPRINTF ("0x%" PFMT64x, (ut64)target);
			break;
		case 'd':
			RISCVPRINTF ("%s", riscv_gpr_names[rd]);
			break;
		case 'z':
			RISCVPRINTF ("%s", riscv_gpr_names[0]);
			break;
		case '>':
			RISCVPRINTF ("0x%x", (int)EXTRACT_OPERAND (SHAMT, l));
			break;
		case '<':
			RISCVPRINTF ("0x%x", (int)EXTRACT_OPERAND (SHAMTW, l));
			break;
		case 'S':
		case 'U':
			RISCVPRINTF ("%s", riscv_fpr_names[rs1]);
			break;
		case 'T':
			RISCVPRINTF ("%s", riscv_fpr_names[EXTRACT_OPERAND (RS2, l)]);
			break;
		case 'D':
			RISCVPRINTF ("%s", riscv_fpr_names[rd]);
			break;
		case 'R':
			RISCVPRINTF ("%s", riscv_fpr_names[EXTRACT_OPERAND (RS3, l)]);
			break;
		case 'E':
			{
				const char *csr_name = NULL;
				unsigned int csr = EXTRACT_OPERAND (CSR, l);
				switch (csr) {
#define DECLARE_CSR(name, num) \
	case num: csr_name = #name; break;
#undef RISCV_ENCODING_H
#include "./riscv-opc.h"
#undef DECLARE_CSR
				}
				if (csr_name) {
					RISCVPRINTF ("%s", csr_name);
				} else {
					RISCVPRINTF ("0x%x", csr);
				}
				break;
			}
		case 'Z':
			RISCVPRINTF ("%d", rs1);
			break;
		default:
			/* xgettext:c-format */
			RISCVPRINTF ("# internal error, undefined modifier (%c)", *d);
			return;
		}
	}
}

static const char *arg_n(riscv_args_t *args, int n) {
	if (n >= args->num || !strcmp (args->arg[n], "zero")) {
		return "0";
	}
	return args->arg[n];
}

static const char *riscv_reg_name(const char *name) {
	size_t i;
	if (R_STR_ISEMPTY (name)) {
		return NULL;
	}
	for (i = 0; i < NGPR; i++) {
		if (!strcmp (name, riscv_gpr_names[i])) {
			return riscv_gpr_names[i];
		}
	}
	for (i = 0; i < NFPR; i++) {
		if (!strcmp (name, riscv_fpr_names[i])) {
			return riscv_fpr_names[i];
		}
	}
	return NULL;
}

static bool riscv_arg_is_imm(const char *arg) {
	return arg && (*arg == '-' || *arg == '+' || r_num_is_valid_input (NULL, arg));
}

static void riscv_set_val_reg(RVecRArchValue *vals, const char *name) {
	const char *reg = riscv_reg_name (name);
	if (reg) {
		RAnalValue *val = RVecRArchValue_emplace_back (vals);
		val->type = R_ANAL_VAL_REG;
		val->reg = reg;
	}
}

static void riscv_set_val_imm(RVecRArchValue *vals, const char *arg) {
	if (riscv_arg_is_imm (arg)) {
		RAnalValue *val = RVecRArchValue_emplace_back (vals);
		val->type = R_ANAL_VAL_IMM;
		val->imm = (st64)r_num_math (NULL, arg);
	}
}

static void riscv_set_val_reg_or_imm(RVecRArchValue *vals, const char *arg) {
	const char *reg = riscv_reg_name (arg);
	if (reg) {
		riscv_set_val_reg (vals, reg);
	} else {
		riscv_set_val_imm (vals, arg);
	}
}

static bool riscv_mnemonic_is(const char *name, const char *mnemonic) {
	size_t len = strlen (mnemonic);
	return r_str_startswith (name, mnemonic) && (!name[len] || name[len] == ' ' || name[len] == '\t');
}

static void riscv_fillval(RAnalOp *op, riscv_args_t *args) {
	if (args->num < 2) {
		return;
	}
	int i = 0;
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_CJMP:
		break;
	case R_ANAL_OP_TYPE_ADD:
	case R_ANAL_OP_TYPE_SUB:
	case R_ANAL_OP_TYPE_MUL:
	case R_ANAL_OP_TYPE_DIV:
	case R_ANAL_OP_TYPE_MOD:
	case R_ANAL_OP_TYPE_AND:
	case R_ANAL_OP_TYPE_OR:
	case R_ANAL_OP_TYPE_XOR:
	case R_ANAL_OP_TYPE_NOT:
	case R_ANAL_OP_TYPE_MOV:
	case R_ANAL_OP_TYPE_CMP:
	case R_ANAL_OP_TYPE_SHL:
	case R_ANAL_OP_TYPE_SHR:
	case R_ANAL_OP_TYPE_SAR:
		riscv_set_val_reg (&op->dsts, arg_n (args, 0));
		i = 1;
		break;
	default:
		return;
	}
	for (; i < args->num; i++) {
		riscv_set_val_reg_or_imm (&op->srcs, arg_n (args, i));
	}
}

static void riscv_set_stackop(RAnalOp *op, riscv_args_t *args, const char *name) {
	if (!op || !args || !args->num) {
		return;
	}
	if (riscv_mnemonic_is (name, "addi16sp") || riscv_mnemonic_is (name, "c.addi16sp")) {
		if (!strcmp (arg_n (args, 0), riscv_gpr_names[X_SP])) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = r_num_math (NULL, arg_n (args, 1));
		}
		return;
	}
	if (riscv_mnemonic_is (name, "addi") || riscv_mnemonic_is (name, "addiw")
			|| riscv_mnemonic_is (name, "c.addi") || riscv_mnemonic_is (name, "c.addiw")) {
		if (args->num >= 3 && !strcmp (arg_n (args, 0), riscv_gpr_names[X_SP]) && !strcmp (arg_n (args, 1), riscv_gpr_names[X_SP])) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -(st64)r_num_math (NULL, arg_n (args, 2));
		}
		return;
	}
}

static struct riscv_opcode *riscv_get_opcode(PluginData *pd, insn_t word) {
	struct riscv_opcode *op = NULL;

#define OP_HASH_IDX(i) ((i) &(riscv_insn_length (i) == 2? 3: OP_MASK_OP))
	if (!pd->init0) {
		size_t i;
		for (i = 0; i < OP_MASK_OP + 1; i++) {
			pd->riscv_hash[i] = 0;
		}
		for (op = riscv_opcodes; op <= &riscv_opcodes[NUMOPCODES - 1]; op++) {
			if (!pd->riscv_hash[OP_HASH_IDX (op->match)]) {
				pd->riscv_hash[OP_HASH_IDX (op->match)] = op;
			}
		}
		pd->init0 = true;
	}
	return (struct riscv_opcode *)pd->riscv_hash[OP_HASH_IDX (word)];
}

static char *riscv_disassemble(const struct riscv_opcode *op, ut64 addr, insn_t word, size_t len, int xlen) {
	if (len < riscv_insn_length (word)) {
		return NULL;
	}
	for (; op < &riscv_opcodes[NUMOPCODES]; op++) {
		if (! (op->match_func) (op, word)) {
			continue;
		}
		if (isdigit ((ut8)op->subset[0]) && atoi (op->subset) != xlen) {
			continue;
		}
		if (op->name && op->args) {
			RStrBuf *sb = r_strbuf_new (op->name);
			get_insn_args (sb, op->args, word, addr);
			return r_strbuf_drain (sb);
		}
		break;
	}
	return NULL;
}

static bool riscv_decode_branch(RAnalOp *op, const struct riscv_opcode *opcode, ut64 word, int xlen, RArchDecodeMask mask) {
	const ut64 match = opcode->match;
	const char *cmp;
	if (match == MATCH_BEQ || match == MATCH_C_BEQZ) {
		cmp = "==,$z";
	} else if (match == MATCH_BNE || match == MATCH_C_BNEZ) {
		cmp = "==,$z,!";
	} else if (match == MATCH_BLT || match == MATCH_BLTU) {
		cmp = "<";
	} else if (match == MATCH_BGE || match == MATCH_BGEU) {
		cmp = ">=";
	} else {
		return false;
	}
	const bool compressed = op->size == 2;
	const ut64 disp = compressed? EXTRACT_RVC_B_IMM (word): EXTRACT_SBTYPE_IMM (word);
	op->type = R_ANAL_OP_TYPE_CJMP;
	op->jump = op->addr + disp;
	op->fail = op->addr + op->size;
	if (mask & R_ARCH_OP_MASK_ESIL) {
		const unsigned int rs1 = compressed? EXTRACT_OPERAND (CRS1S, word) + 8: EXTRACT_OPERAND (RS1, word);
		const unsigned int rs2 = compressed? 0: EXTRACT_OPERAND (RS2, word);
		const bool uns = match == MATCH_BLTU || match == MATCH_BGEU;
		// Unsigned comparisons zero-extend RV32 values and bias RV64 values by their sign bit.
		const char *suffix = uns? (xlen == 64? ",0x8000000000000000,^": ",NUM"): "";
		esilprintf (op, "%s%s,%s%s,%s,?{,0x%" PFMT64x ",pc,:=,},",
			rs2? riscv_gpr_names[rs2]: "0", suffix, rs1? riscv_gpr_names[rs1]: "0", suffix, cmp, op->jump);
	}
	if (mask & R_ARCH_OP_MASK_VAL) {
		riscv_args_t args = { 0 };
		get_riscv_args (&args, opcode->args, word, op->addr);
		riscv_fillval (op, &args);
	}
	return true;
}

static void riscv_esil_load(RAnalOp *op, riscv_args_t *args, int bytes, bool extend) {
	const char *rd = arg_n (args, 0);
	const char *base = arg_n (args, 2);
	const char *offset = arg_n (args, 1);
	if (!strcmp (rd, "0")) {
		esilprintf (op, "%s,%s,+,[%d],POP", base, offset, bytes);
	} else if (extend) {
		esilprintf (op, "%d,%s,%s,+,[%d],~,%s,=", bytes * 8, base, offset, bytes, rd);
	} else {
		esilprintf (op, "%s,%s,+,[%d],%s,=", base, offset, bytes, rd);
	}
}

static void riscv_esil_mul(RAnalOp *op, insn_t match, int xlen, const char *rd, const char *rs1, const char *rs2) {
	if (match == MATCH_MUL) {
		esilprintf (op, "%s,%s,*,%s,=", rs2, rs1, rd);
	} else if (match == MATCH_MULW) {
		esilprintf (op, "32,%s,%s,*,~,%s,=", rs2, rs1, rd);
	} else if (xlen == 32) {
		if (match == MATCH_MULHU) {
			esilprintf (op, "32,%s,%s,*,>>,%s,=", rs2, rs1, rd);
		} else if (match == MATCH_MULHSU) {
			esilprintf (op, "32,%s,32,%s,~,*,>>,%s,=", rs2, rs1, rd);
		} else {
			esilprintf (op, "32,32,%s,~,32,%s,~,*,>>,%s,=", rs2, rs1, rd);
		}
	} else if (match == MATCH_MULHU) {
		esilprintf (op, "%s,%s,L*,POP,%s,=", rs2, rs1, rd);
	} else {
		// Subtract the other operand for each negative signed input.
		esilprintf (op, "63,%s,>>,%s,*,", rs1, rs2);
		if (match == MATCH_MULH) {
			r_strbuf_appendf (&op->esil, "63,%s,>>,%s,*,+,", rs2, rs1);
		}
		r_strbuf_appendf (&op->esil, "%s,%s,L*,POP,-,%s,=", rs2, rs1, rd);
	}
}

static void riscv_esil_divrem(RAnalOp *op, int xlen, bool word, const char *rd, const char *rs1, const char *rs2) {
	const bool rem = op->type == R_ANAL_OP_TYPE_MOD;
	const char *on_zero = rem? rs1: "-1";
	r_strbuf_set (&op->esil, word? "32,": "");
	if (!strcmp (rs2, "0")) {
		r_strbuf_appendf (&op->esil, "%s,", on_zero);
	} else {
		const bool sext = op->sign && (word || xlen == 32);
		const char *prefix = sext? "32,": "";
		const char *suffix = sext? ",~": word? ",0xffffffff,&": "";
		// Test the narrowed divisor before consuming it. RISC-V never traps on division by zero.
		r_strbuf_appendf (&op->esil, "%s%s%s,DUP,?{,%s%s%s,%s%c,}{,POP,%s,},",
			prefix, rs2, suffix, prefix, rs1, suffix, op->sign? "~": "", rem? '%': '/', on_zero);
	}
	r_strbuf_appendf (&op->esil, "%s%s,=", word? "~,": "", rd);
}

static bool riscv_decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	int len = op->size;
	const int no_alias = 1;
	const int xlen = s->config->bits;
	op->type = R_ANAL_OP_TYPE_UNK;
	op->size = 4;
	if (len < 2) {
		op->size = 2;
		free (op->mnemonic);
		op->type = R_ANAL_OP_TYPE_ILL;
		op->mnemonic = strdup ("truncated");
		return false;
	}

	// Instruction parcels are little-endian independently of data endianness.
	insn_t word;
	if ((size_t)len >= sizeof (word)) {
		word = r_read_le64 (buf);
	} else {
		ut8 word_bytes[sizeof (word)] = { 0 };
		memcpy (word_bytes, buf, len);
		word = r_read_le64 (word_bytes);
	}

	PluginData *pd = s->data;
	struct riscv_opcode *o = riscv_get_opcode (pd, word);
	if (word == UT64_MAX) {
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	if (!o || !o->name) {
		return op->size;
	}
	op->mnemonic = riscv_disassemble (o, addr, word, len, xlen);
	if (!op->mnemonic) {
		op->mnemonic = strdup ("invalid");
	}

	for (; o <= &riscv_opcodes[NUMOPCODES - 1]; o++) {
		if (no_alias && (o->pinfo & INSN_ALIAS)) {
			continue;
		}
		if (isdigit ((ut8) (o->subset[0])) && atoi (o->subset) != xlen) {
			continue;
		}
		if (o->match_func && ! (o->match_func) (o, word)) {
			continue;
		}
		break;
	}

	if (o > &riscv_opcodes[NUMOPCODES - 1]) {
		return false;
	}

	op->size = r_str_startswith (o->name, "c.")? 2: 4;
	if (len >= op->size && riscv_decode_branch (op, o, word, xlen, mask)) {
		return true;
	}
	// Only discard pure integer results. Loads to x0 must still access memory.
	if (!EXTRACT_OPERAND (RD, word)) {
		switch (word & OP_MASK_OP) {
		case MATCH_ADD:
		case MATCH_ADDI:
		case MATCH_ADDW:
		case MATCH_ADDIW:
		case MATCH_LUI:
		case MATCH_AUIPC:
			op->type = R_ANAL_OP_TYPE_NOP;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				esilprintf (op, ",");
			}
			return true;
		}
	}
	riscv_args_t args = { 0 };
	if (mask & (R_ARCH_OP_MASK_ESIL | R_ARCH_OP_MASK_VAL)) {
		get_riscv_args (&args, o->args, word, addr);
	}
	const bool word_op = !strcmp (o->subset, "64M");
	if (word_op || !strcmp (o->subset, "M")) {
		if (o->name[0] == 'm') {
			op->type = R_ANAL_OP_TYPE_MUL;
		} else {
			op->type = o->name[0] == 'r'? R_ANAL_OP_TYPE_MOD: R_ANAL_OP_TYPE_DIV;
			op->sign = o->name[3] != 'u';
		}
		if (mask & R_ARCH_OP_MASK_ESIL) {
			const char *rd = arg_n (&args, 0);
			const char *rs1 = arg_n (&args, 1);
			const char *rs2 = arg_n (&args, 2);
			if (op->type == R_ANAL_OP_TYPE_MUL) {
				riscv_esil_mul (op, o->match, xlen, rd, rs1, rs2);
			} else {
				riscv_esil_divrem (op, xlen, word_op, rd, rs1, rs2);
			}
		}
		if (mask & R_ARCH_OP_MASK_VAL) {
			riscv_fillval (op, &args);
		}
		return true;
	}
	const bool set_less = o->match == MATCH_SLTU || o->match == MATCH_SLTIU || o->match == MATCH_SLT || o->match == MATCH_SLTI;
	const bool addiw_op = xlen == 64 && (o->match == MATCH_ADDIW || o->match == MATCH_C_ADDIW);
	const char *name = op->mnemonic? op->mnemonic: o->name;
	const char *arg = strstr (name, "0x");
	if (!arg) {
		arg = strstr (name, ", ");
		if (arg) {
			arg++;
		} else {
			arg = strchr (name, ' ');
			if (arg) {
				arg++;
			}
		}
	}
	riscv_set_stackop (op, &args, name);
	if (mask & R_ARCH_OP_MASK_ESIL) {
		// Test for compressed instruction
#undef ARG
#define ARG(x) (arg_n (&args, (x)))
		if (is_any ("nop")) {
			esilprintf (op, ",");
		}
		// math
		else if (r_str_startswith (name, "addi16sp")) {
			esilprintf (op, "%s,sp,+,%s,=", ARG (1), ARG (0));
			if (!strcmp (ARG (0), riscv_gpr_names[X_SP])) {
				op->stackop = R_ANAL_STACK_INC;
				op->stackptr = r_num_math (NULL, ARG (1));
			}
		} else if (is_any ("ret")) {
			esilprintf (op, "ra,pc,:=");
			op->type = R_ANAL_OP_TYPE_RET;
		} else if (r_str_startswith (name, "addiw") || addiw_op) {
			r_strbuf_appendf (&op->esil, "%s,0xffffffff,%s,&,", ARG (2), ARG (1));
			r_strbuf_appendf (&op->esil, "+,%s,=,", ARG (0));
			r_strbuf_appendf (&op->esil, "32,%s,~=", ARG (0));
			if (!strcmp (ARG (0), riscv_gpr_names[X_SP]) &&
				!strcmp (ARG (1), riscv_gpr_names[X_SP])) {
				op->stackop = R_ANAL_STACK_INC;
				op->stackptr = r_num_math (NULL, ARG (2));
			}
		} else if (r_str_startswith (name, "addw")) {
			esilprintf (op, "0xffffffff,%s,&,", ARG (2));
			r_strbuf_appendf (&op->esil, "0xffffffff,%s,&,", ARG (1));
			r_strbuf_appendf (&op->esil, "+,%s,=,", ARG (0));
			r_strbuf_appendf (&op->esil, "32,%s,~=", ARG (0));
		} else if (r_str_startswith (name, "add")) {
			esilprintf (op, "%s,%s,+,%s,=", ARG (2), ARG (1), ARG (0));
			if (name[3] == 'i' && !strcmp (ARG (0), riscv_gpr_names[X_SP]) &&
				!strcmp (ARG (1), riscv_gpr_names[X_SP])) {
				op->stackop = R_ANAL_STACK_INC;
				op->stackptr = - (signed)r_num_math (NULL, ARG (2));
			}
		} else if (r_str_startswith (name, "subw") || o->match == MATCH_SUBW) {
			esilprintf (op, "0xffffffff,%s,&,", ARG (2));
			r_strbuf_appendf (&op->esil, "0xffffffff,%s,&,", ARG (1));
			r_strbuf_appendf (&op->esil, "-,%s,=,", ARG (0));
			r_strbuf_appendf (&op->esil, "32,%s,~=", ARG (0));
		} else if (r_str_startswith (name, "sub") || o->match == MATCH_SUB) {
			esilprintf (op, "%s,%s,-,%s,=", ARG (2), ARG (1), ARG (0));
			if (name[3] == 'i' && !strcmp (ARG (0), riscv_gpr_names[X_SP]) &&
				!strcmp (ARG (1), riscv_gpr_names[X_SP])) {
				op->stackop = R_ANAL_STACK_INC;
				op->stackptr = r_num_math (NULL, ARG (2));
			}
		} else if (is_any ("not ")) {
			esilprintf (op, "0xffffffffffffffff,%s,^,%s,=", ARG (1), ARG (0));
		} else if (r_str_startswith (name, "xor")) {
			esilprintf (op, "%s,%s,^,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "or")) {
			esilprintf (op, "%s,%s,|,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "and")) {
			esilprintf (op, "%s,%s,&,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "auipc")) {
			esilprintf (op, "%s000,0x%" PFMT64x ",+,%s,=", ARG (1), addr, ARG (0));
		} else if (o->match == MATCH_SLL || o->match == MATCH_SRL || o->match == MATCH_SRA) {
			const char *shift = o->match == MATCH_SLL? "<<": o->match == MATCH_SRL? ">>": "ASR";
			esilprintf (op, "0x%x,%s,&,%s,%s,%s,=", xlen - 1, ARG (2), ARG (1), shift, ARG (0));
		} else if (is_any ("sllw", "slliw")) {
			esilprintf (op, "32,0x1f,%s,&,%s,<<,~,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("srlw", "srliw")) {
			esilprintf (op, "32,0x1f,%s,&,0xffffffff,%s,&,>>,~,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("sraw", "sraiw")) {
			esilprintf (op, "0x1f,%s,&,32,%s,~,ASR,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "sll")) {
			esilprintf (op, "%s,%s,<<,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "srl")) {
			esilprintf (op, "%s,%s,>>,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "sra")) {
			esilprintf (op, "%s,%s,ASR,%s,=", ARG (2), ARG (1), ARG (0));
		}
		// assigns
		else if (r_str_startswith (name, "mv")) {
			esilprintf (op, "%s,%s,=", ARG (1), ARG (0));
			op->type = R_ANAL_OP_TYPE_MOV;
		} else if (r_str_startswith (name, "li")) {
			esilprintf (op, "%s,%s,=", ARG (2), ARG (0));
		} else if (r_str_startswith (name, "lui")) {
			esilprintf (op, "%s000,%s,=", ARG (1), ARG (0));
			if (s->config->bits == 64) {
				// r_strbuf_appendf (&op->esil, ",32,%s,~=", ARG (0));
			}
			// csr instrs
			// <csr op> rd, rs1, CSR
		} else if (r_str_startswith (name, "csrrw")) {
			// Writes rs1 into CSR, places the old value in rd
			esilprintf (op, "%s,0,+,%s,%s,=,%s,=", ARG (1), ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "csrrs")) {
			// Ors rs1 with CSR, places old value in rd
			esilprintf (op, "%s,0,+,%s,%s,|=,%s,=", ARG (1), ARG (2), ARG (1), ARG (0));
		} else if (r_str_startswith (name, "csrrc")) {
			// Ands the inverse of rs1 with CSR, places old value in rd
			esilprintf (op, "%s,0,+,%s,1,+,0,-,%s,&=,%s,=", ARG (1), ARG (1), ARG (2), ARG (0));
		}
		// stores
		else if (is_any ("sd ", "sdsp")) {
			esilprintf (op, "%s,%s,%s,+,=[8]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("sw ", "swsp")) {
			esilprintf (op, "%s,%s,%s,+,=[4]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("sh ", "shsp")) {
			esilprintf (op, "%s,%s,%s,+,=[2]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("sb ", "sbsp")) {
			esilprintf (op, "%s,%s,%s,+,=[1]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("fsq ", "fsqsp")) {
			esilprintf (op, "%s,%s,+,[16],%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("fsd ", "fsdsp")) {
			esilprintf (op, "%s,%s,%s,+,=[8]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("fsw ", "fswsp")) {
			esilprintf (op, "%s,%s,%s,+,=[4]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("fsh ", "fshsp")) {
			esilprintf (op, "%s,%s,%s,+,=[2]", ARG (0), ARG (2), ARG (1));
		} else if (is_any ("fsb ", "fsbsp")) {
			esilprintf (op, "%s,%s,%s,+,=[1]", ARG (0), ARG (2), ARG (1));
		}
		// loads
		else if (is_any ("ld ", "ldsp ")) {
			riscv_esil_load (op, &args, 8, false);
		} else if (is_any ("lw ", "lwu ", "lwsp")) {
			riscv_esil_load (op, &args, 4, xlen == 64 && !is_any ("lwu "));
		} else if (is_any ("lh ", "lhu ", "lhsp")) {
			riscv_esil_load (op, &args, 2, !is_any ("lhu "));
		} else if (is_any ("lb ", "lbu ", "lbsp")) {
			riscv_esil_load (op, &args, 1, !is_any ("lbu "));
		} else if (is_any ("lfq ", "lfqsp")) {
			esilprintf (op, "%s,%s,+,[16],%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("lfd ", "lfdsp")) {
			esilprintf (op, "%s,%s,+,[8],%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("lfw ", "lfwsp")) {
			esilprintf (op, "%s,%s,+,[4],%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("lfh ", "lfhsp")) {
			esilprintf (op, "%s,%s,+,[2],%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("lfb ", "lfbsp")) {
			esilprintf (op, "%s,%s,+,[1],%s,=", ARG (2), ARG (1), ARG (0));
		}
		// atomics, the reservation is not modelled so sc always succeeds
		else if (is_any ("lr.", "sc.", "amo")) {
			const int xlen = s->config->bits;
			const bool dw = strstr (name, ".d") != NULL;
			const int w = dw? 8: 4;
			const bool sext = !dw && xlen == 64;
			if (is_any ("sc.")) {
				esilprintf (op, "%s,%s,=[%d],0,%s,=", ARG (1), ARG (2), w, ARG (0));
			} else if (is_any ("lr.")) {
				esilprintf (op, "%s,[%d],", ARG (1), w);
				if (sext) {
					r_strbuf_append (&op->esil, "32,SWAP,~,");
				}
				r_strbuf_appendf (&op->esil, "%s,=", ARG (0));
			} else {
				const char *rd = ARG (0);
				const char *rs2 = ARG (1);
				const char *rs1 = ARG (2);
				const int bits = w * 8;
				const char *msb = dw? "0x8000000000000000": "0x80000000";
				esilprintf (op, "%s,[%d],", rs1, w);
				if (is_any ("amoswap")) {
					r_strbuf_appendf (&op->esil, "%s,%s,=[%d],", rs2, rs1, w);
				} else if (is_any ("amoadd", "amoxor", "amoand", "amoor")) {
					const char *opc = is_any ("amoadd")? "+": is_any ("amoxor")? "^": is_any ("amoand")? "&": "|";
					r_strbuf_appendf (&op->esil, "DUP,%s,%s,%s,=[%d],", rs2, opc, rs1, w);
				} else {
					// min and max compare sign extended values, the unsigned forms flip the sign bit first
					const bool uns = is_any ("amominu", "amomaxu");
					const bool isMax = is_any ("amomax");
					char vm[128], vo[128];
					if (uns) {
						snprintf (vm, sizeof (vm), "%d,%s,%s,^,~", bits, msb, rs2);
						snprintf (vo, sizeof (vo), "%d,%s,%s,[%d],^,~", bits, msb, rs1, w);
					} else {
						snprintf (vm, sizeof (vm), "%d,%s,~", bits, rs2);
						snprintf (vo, sizeof (vo), "%d,%s,[%d],~", bits, rs1, w);
					}
					r_strbuf_appendf (&op->esil, "%s,%s,<,?{,%s,%s,=[%d],},",
						isMax? vm: vo, isMax? vo: vm, rs2, rs1, w);
				}
				if (sext) {
					r_strbuf_append (&op->esil, "32,SWAP,~,");
				}
				r_strbuf_appendf (&op->esil, "%s,=", rd);
			}
		}
		// jumps
		else if (is_any ("jalr")) {
			if (strcmp (ARG (0), "0")) {
				esilprintf (op, "%s,%s,+,pc,:=,0x%" PFMT64x ",%s,=", ARG (2), ARG (1), addr + op->size, ARG (0));
			} else {
				esilprintf (op, "%s,%s,+,pc,:=", ARG (2), ARG (1));
			}
		} else if (is_any ("jal ")) {
			if (strcmp (ARG (0), "0")) {
				if (args.num == 1) {
					// esilprintf (op, "%d,$$,+,ra,=,%s,pc,:=", op->size, ARG (0));
					esilprintf (op, "pc,ra,:=,%s,pc,:=", ARG (0));
				} else {
					esilprintf (op, "0x%" PFMT64x ",%s,:=,%s,pc,:=", addr + op->size, ARG (0), ARG (1));
				}
			} else {
				esilprintf (op, "%s,pc,:=", ARG (1));
			}
		} else if (is_any ("jr ", "j ")) {
			esilprintf (op, "%s,pc,:=", ARG (1));
		} else if (is_any ("ecall", "ebreak")) {
			esilprintf (op, "TRAP");
		} else if (is_any ("seq ")) {
			esilprintf (op, "%s,%s,==,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("sne ")) {
			esilprintf (op, "%s,%s,!=,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("sle ")) {
			esilprintf (op, "%s,%s,<=,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (o->match == MATCH_SLTU || o->match == MATCH_SLTIU) {
			const char *mask = xlen == 64? ",0x8000000000000000,^": ",0xffffffff,&";
			esilprintf (op, "%s%s,%s%s,<,%s,=", ARG (2), mask, ARG (1), mask, ARG (0));
		} else if (o->match == MATCH_SLT || o->match == MATCH_SLTI) {
			esilprintf (op, xlen == 64? "%s,%s,<,%s,=": "32,%s,~,32,%s,~,<,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("sge ")) {
			esilprintf (op, "%s,%s,>=,%s,=", ARG (2), ARG (1), ARG (0));
		} else if (is_any ("sgt ")) {
			esilprintf (op, "%s,%s,>,%s,=", ARG (2), ARG (1), ARG (0));
		}
		// debug
		// else if (strcmp (name, "unimp") != 0 && name[0] != 'f' && name[1] != 'm') {
		//	int i;
		//	eprintf ("[esil] missing risc v esil: %s", name);
		//	for (i = 0; i < args.num; i++) {
		//		eprintf (" %s", ARG (i));
		//	}
		//	eprintf ("\n");
		//}
#undef ARG
	}
	// branch/jumps/calls/rets
	if (is_any ("ret")) {
		op->type = R_ANAL_OP_TYPE_RET;
	} else if (is_any ("c.jr")) {
		op->type = R_ANAL_OP_TYPE_RET;
	} else if (is_any ("jal ")) {
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = arg? r_num_get (NULL, arg): op->addr;
		op->fail = addr + op->size;
	} else if (is_any ("j ")) {
		// decide whether it's jump or call
		// int rd = (word >> OP_SH_RD) & OP_MASK_RD;
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = arg? r_num_get (NULL, arg): op->addr;
	} else if (is_any ("jalr")) {
		// decide whether it's ret or call
		int rd = (word >> OP_SH_RD) & OP_MASK_RD;
		op->type = (rd == 0)? R_ANAL_OP_TYPE_RET: R_ANAL_OP_TYPE_UCALL;
	} else if (is_any ("c.jal ")) {
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = EXTRACT_RVC_IMM (word) + addr;
		op->fail = addr + op->size;
	} else if (is_any ("jr ")) {
		op->type = R_ANAL_OP_TYPE_RJMP;
	} else if (is_any ("c.j ", "jump ")) {
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = EXTRACT_RVC_J_IMM (word) + addr;
	} else if (is_any ("c.ret")) {
		op->type = R_ANAL_OP_TYPE_RET;
	} else if (is_any ("c.jalr")) {
		op->type = R_ANAL_OP_TYPE_UCALL;
		// math
	} else if (is_any ("auipc")) {
		op->type = R_ANAL_OP_TYPE_LEA;
	} else if (is_any ("addi", "addw", "addiw", "add", "c.addi", "c.addw", "c.add", "c.addiw", "c.addi4spn", "c.addi16sp")
			|| addiw_op) {
		if (strstr (name, ", zero,")) {
			op->type = R_ANAL_OP_TYPE_MOV;
		} else {
			op->type = R_ANAL_OP_TYPE_ADD;
		}
	} else if (is_any ("ret")) {
		op->type = R_ANAL_OP_TYPE_RET;
	} else if (is_any ("c.mv", "csrrw", "csrrc", "csrrs")) {
		op->type = R_ANAL_OP_TYPE_MOV;
	} else if (is_any ("subi", "subw", "sub", "c.sub", "c.subw") || o->match == MATCH_SUB || o->match == MATCH_SUBW) {
		op->type = R_ANAL_OP_TYPE_SUB;
	} else if (is_any ("xori", "xor", "c.xor")) {
		op->type = R_ANAL_OP_TYPE_XOR;
	} else if (is_any ("andi", "and", "c.andi", "c.and")) {
		op->type = R_ANAL_OP_TYPE_AND;
	} else if (is_any ("ori", "or", "c.or")) {
		op->type = R_ANAL_OP_TYPE_OR;
	} else if (is_any ("not")) {
		op->type = R_ANAL_OP_TYPE_NOT;
	} else if (set_less) {
		op->type = R_ANAL_OP_TYPE_CMP;
		op->sign = o->match == MATCH_SLT || o->match == MATCH_SLTI;
	} else if (is_any ("c.nop", "nop", "cnop")) {
		op->type = R_ANAL_OP_TYPE_NOP;
	} else if (is_any ("sll", "slli", "sllw", "slliw", "c.slli")) {
		op->type = R_ANAL_OP_TYPE_SHL;
	} else if (is_any ("srl", "srlw", "srliw", "c.srli")) {
		op->type = R_ANAL_OP_TYPE_SHR;
	} else if (is_any ("sra", "sra", "srai", "sraiw", "c.srai")) {
		op->type = R_ANAL_OP_TYPE_SAR;
		// memory
	} else if (is_any ("sd", "sb", "sh", "sw", "c.sd", "c.sw", "c.swsp", "c.sdsp")) {
		op->type = R_ANAL_OP_TYPE_STORE;
	} else if (is_any ("li", "c.li", "lui", "c.lui")) {
		op->type = R_ANAL_OP_TYPE_MOV;
	} else if (is_any ("ld", "lw", "lwu", "lb", "lbu", "lh", "lhu", "la", "lla", "c.ld", "c.lw", "c.lwsp")) {
		op->type = R_ANAL_OP_TYPE_LOAD;
	}
	if (mask & R_ARCH_OP_MASK_VAL && args.num) {
		riscv_fillval (op, &args);
	}
	if (r_str_startswith (name, "ill")) {
		op->type = R_ANAL_OP_TYPE_ILL;
	}
	return op->size > 0;
}

static char *get_reg_profile(RArchSession *s) {
	const char *p = NULL;
	switch (s->config->bits) {
	case 32:
		p =
			"=PC	pc\n"
			"=A0	a0\n"
			"=A1	a1\n"
			"=A2	a2\n"
			"=A3	a3\n"
			"=A4	a4\n"
			"=A5	a5\n"
			"=A6	a6\n"
			"=A7	a7\n"
			"=TR	tp\n"
			"=R0	a0\n"
			"=R1	a1\n"
			"=SP	sp\n" // ABI: stack pointer
			"=LR	ra\n" // ABI: return address
			"=BP	s0\n" // ABI: frame pointer
			"=SN	a7\n" // ABI: syscall numer
			"gpr	pc	.32	0	0\n"
			// RV32I regs (ABI names)
			// From user-Level ISA Specification, section 2.1
			// "zero" has been left out as it ignores writes and always reads as zero
			"gpr	ra	.32	4	0\n" // =x1
			"gpr	sp	.32	8	0\n" // =x2
			"gpr	gp	.32	12	0\n" // =x3
			"gpr	tp	.32	16	0\n" // =x4
			"gpr	t0	.32	20	0\n" // =x5
			"gpr	t1	.32	24	0\n" // =x6
			"gpr	t2	.32	28	0\n" // =x7
			"gpr	s0	.32	32	0\n" // =x8
			"gpr	s1	.32	36	0\n" // =x9
			"gpr	a0	.32	40	0\n" // =x10
			"gpr	a1	.32	44	0\n" // =x11
			"gpr	a2	.32	48	0\n" // =x12
			"gpr	a3	.32	52	0\n" // =x13
			"gpr	a4	.32	56	0\n" // =x14
			"gpr	a5	.32	60	0\n" // =x15
			"gpr	a6	.32	64	0\n" // =x16
			"gpr	a7	.32	68	0\n" // =x17
			"gpr	s2	.32	72	0\n" // =x18
			"gpr	s3	.32	76	0\n" // =x19
			"gpr	s4	.32	80	0\n" // =x20
			"gpr	s5	.32	84	0\n" // =x21
			"gpr	s6	.32	88	0\n" // =x22
			"gpr	s7	.32	92	0\n" // =x23
			"gpr	s8	.32	96	0\n" // =x24
			"gpr	s9	.32	100	0\n" // =x25
			"gpr	s10	.32	104	0\n" // =x26
			"gpr	s11	.32	108	0\n" // =x27
			"gpr	t3	.32	112	0\n" // =x28
			"gpr	t4	.32	116	0\n" // =x29
			"gpr	t5	.32	120	0\n" // =x30
			"gpr	t6	.32	124	0\n" // =x31
			// RV32F/D regs (ABI names)
			// From user-Level ISA Specification, section 8.1 and 9.1
			"fpu	ft0	.64	128	0\n" // =f0
			"fpu	ft1	.64	136	0\n" // =f1
			"fpu	ft2	.64	144	0\n" // =f2
			"fpu	ft3	.64	152	0\n" // =f3
			"fpu	ft4	.64	160	0\n" // =f4
			"fpu	ft5	.64	168	0\n" // =f5
			"fpu	ft6	.64	176	0\n" // =f6
			"fpu	ft7	.64	184	0\n" // =f7
			"fpu	fs0	.64	192	0\n" // =f8
			"fpu	fs1	.64	200	0\n" // =f9
			"fpu	fa0	.64	208	0\n" // =f10
			"fpu	fa1	.64	216	0\n" // =f11
			"fpu	fa2	.64	224	0\n" // =f12
			"fpu	fa3	.64	232	0\n" // =f13
			"fpu	fa4	.64	240	0\n" // =f14
			"fpu	fa5	.64	248	0\n" // =f15
			"fpu	fa6	.64	256	0\n" // =f16
			"fpu	fa7	.64	264	0\n" // =f17
			"fpu	fs2	.64	272	0\n" // =f18
			"fpu	fs3	.64	280	0\n" // =f19
			"fpu	fs4	.64	288	0\n" // =f20
			"fpu	fs5	.64	296	0\n" // =f21
			"fpu	fs6	.64	304	0\n" // =f22
			"fpu	fs7	.64	312	0\n" // =f23
			"fpu	fs8	.64	320	0\n" // =f24
			"fpu	fs9	.64	328	0\n" // =f25
			"fpu	fs10	.64	336	0\n" // =f26
			"fpu	fs11	.64	344	0\n" // =f27
			"fpu	ft8	.64	352	0\n" // =f28
			"fpu	ft9	.64	360	0\n" // =f29
			"fpu	ft10	.64	368	0\n" // =f30
			"fpu	ft11	.64	376	0\n" // =f31
			"fpu	fcsr	.32	384	0\n"
			"flg	nx	.1	3072	0\n"
			"flg	uf	.1	3073	0\n"
			"flg	of	.1	3074	0\n"
			"flg	dz	.1	3075	0\n"
			"flg	nv	.1	3076	0\n"
			"flg	frm	.3	3077	0\n";
		break;
	case 64:
		p =
			"=PC	pc\n"
			"=SP	sp\n" // ABI: stack pointer
			"=LR	ra\n" // ABI: return address
			"=BP	s0\n" // ABI: frame pointer
			"=A0	a0\n"
			"=A1	a1\n"
			"=A2	a2\n"
			"=A3	a3\n"
			"=A4	a4\n"
			"=A5	a5\n"
			"=A6	a6\n"
			"=A7	a7\n"
			"=R0	a0\n"
			"=R1	a1\n"
			"=SN	a7\n" // ABI: syscall numer
			"gpr	pc	.64	0	0\n"
			// RV64I regs (ABI names)
			// From user-Level ISA Specification, section 2.1 and 4.1
			// "zero" has been left out as it ignores writes and always reads as zero
			"gpr	ra	.64	8	0\n" // =x1
			"gpr	sp	.64	16	0\n" // =x2
			"gpr	gp	.64	24	0\n" // =x3
			"gpr	tp	.64	32	0\n" // =x4 // thread pointer register
			"gpr	t0	.64	40	0\n" // =x5
			"gpr	t1	.64	48	0\n" // =x6
			"gpr	t2	.64	56	0\n" // =x7
			"gpr	s0	.64	64	0\n" // =x8
			"gpr	s1	.64	72	0\n" // =x9
			"gpr	a0	.64	80	0\n" // =x10
			"gpr	a1	.64	88	0\n" // =x11
			"gpr	a2	.64	96	0\n" // =x12
			"gpr	a3	.64	104	0\n" // =x13
			"gpr	a4	.64	112	0\n" // =x14
			"gpr	a5	.64	120	0\n" // =x15
			"gpr	a6	.64	128	0\n" // =x16
			"gpr	a7	.64	136	0\n" // =x17
			"gpr	s2	.64	144	0\n" // =x18
			"gpr	s3	.64	152	0\n" // =x19
			"gpr	s4	.64	160	0\n" // =x20
			"gpr	s5	.64	168	0\n" // =x21
			"gpr	s6	.64	176	0\n" // =x22
			"gpr	s7	.64	184	0\n" // =x23
			"gpr	s8	.64	192	0\n" // =x24
			"gpr	s9	.64	200	0\n" // =x25
			"gpr	s10	.64	208	0\n" // =x26
			"gpr	s11	.64	216	0\n" // =x27
			"gpr	t3	.64	224	0\n" // =x28
			"gpr	t4	.64	232	0\n" // =x29
			"gpr	t5	.64	240	0\n" // =x30
			"gpr	t6	.64	248	0\n" // =x31
			// RV64F/D regs (ABI names)
			"fpu	ft0	.64	256	0\n" // =f0
			"fpu	ft1	.64	264	0\n" // =f1
			"fpu	ft2	.64	272	0\n" // =f2
			"fpu	ft3	.64	280	0\n" // =f3
			"fpu	ft4	.64	288	0\n" // =f4
			"fpu	ft5	.64	296	0\n" // =f5
			"fpu	ft6	.64	304	0\n" // =f6
			"fpu	ft7	.64	312	0\n" // =f7
			"fpu	fs0	.64	320	0\n" // =f8
			"fpu	fs1	.64	328	0\n" // =f9
			"fpu	fa0	.64	336	0\n" // =f10
			"fpu	fa1	.64	344	0\n" // =f11
			"fpu	fa2	.64	352	0\n" // =f12
			"fpu	fa3	.64	360	0\n" // =f13
			"fpu	fa4	.64	368	0\n" // =f14
			"fpu	fa5	.64	376	0\n" // =f15
			"fpu	fa6	.64	384	0\n" // =f16
			"fpu	fa7	.64	392	0\n" // =f17
			"fpu	fs2	.64	400	0\n" // =f18
			"fpu	fs3	.64	408	0\n" // =f19
			"fpu	fs4	.64	416	0\n" // =f20
			"fpu	fs5	.64	424	0\n" // =f21
			"fpu	fs6	.64	432	0\n" // =f22
			"fpu	fs7	.64	440	0\n" // =f23
			"fpu	fs8	.64	448	0\n" // =f24
			"fpu	fs9	.64	456	0\n" // =f25
			"fpu	fs10	.64	464	0\n" // =f26
			"fpu	fs11	.64	472	0\n" // =f27
			"fpu	ft8	.64	480	0\n" // =f28
			"fpu	ft9	.64	488	0\n" // =f29
			"fpu	ft10	.64	496	0\n" // =f30
			"fpu	ft11	.64	504	0\n" // =f31
			"fpu	fcsr	.32	512	0\n"
			"flg	nx	.1	4096	0\n"
			"flg	uf	.1	4097	0\n"
			"flg	of	.1	4098	0\n"
			"flg	dz	.1	4099	0\n"
			"flg	nv	.1	4100	0\n"
			"flg	frm	.3	4101	0\n";

		break;
	}
	return R_STR_ISNOTEMPTY (p)? strdup (p): NULL;
}

static int info(RArchSession *s, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 1;
	case R_ARCH_INFO_CODE_ALIGN:
		return 2;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 4;
	case R_ARCH_INFO_INVOP_SIZE:
		return 2;
	case R_ARCH_INFO_MINOP_SIZE:
		return 2;
	}
	return 0;
}

static bool _init(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	if (as->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}

	as->data = R_NEW0 (PluginData);
	return !!as->data;
}

static bool _fini(RArchSession *as) {
	R_RETURN_VAL_IF_FAIL (as, false);
	R_FREE (as->data);
	return true;
}

const RArchPlugin r_arch_plugin_riscv = {
	.meta = {
		.name = "riscv",
		.desc = "RISC-V ISA architecture",
		.author = "pancake,qnix",
		.license = "GPL-3.0-only",
	},
	.arch = "riscv",
	.endian = R_SYS_ENDIAN_LITTLE | R_SYS_ENDIAN_BIG,
	.bits = R_SYS_BITS_PACK2 (32, 64),
	.encode = riscv_encode,
	.decode = riscv_decode,
	.info = info,
	.regs = get_reg_profile,
	.init = _init,
	.fini = _fini,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_riscv,
	.version = R2_VERSION
};
#endif
