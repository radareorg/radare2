/* radare - LGPL - Copyright 2016-2024 - pancake, condret */

#include <r_arch.h>
#include "./gperfdb.c"

static char *i4004_regs(RArchSession *a) {
	const char *p =
#include "./regs.h"
		;
	return strdup (p);
}

static const ut8 i4004_ins_len[16] = {
	1, 2, 2, 1, 2, 2, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1
};

static const char *i4004_e[16] = {
	"wrm",
	"wmp",
	"wrr",
	"wpm",
	"wr0",
	"wr1",
	"wr2",
	"wr3",
	"sbm",
	"rdm",
	"rdr",
	"adm",
	"rd0",
	"rd1",
	"rd2",
	"rd3"
};

static const char *i4004_f[16] = {
	"clb",
	"clc",
	"iac",
	"cmc",
	"cma",
	"ral",
	"rar",
	"tcc",
	"dac", // decrement
	"tcs",
	"stc",
	"daa",
	"kbp",
	"dcl",
	"invalid",
	"invalid"
};

static int i4004_get_ins_len(ut8 opcode) {
	return (opcode & 0xf1) == 0x21? 1: i4004_ins_len[opcode >> 4];
}

static int i4004_info(RArchSession *s, ut32 query) {
	return query == R_ARCH_INFO_MAXOP_SIZE? 2: -1;
}

static void jcn_esil(RAnalOp *op, ut8 condition) {
	static const char *const flags[] = { ",test,!,|", ",cy,|", ",acc,!,|" };
	r_strbuf_setf (&op->esil, "0x%03"PFMT64x",PC,:=,0", op->fail);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (flags); i++) {
		if (condition & (1 << i)) {
			r_strbuf_append (&op->esil, flags[i]);
		}
	}
	if (condition & 8) {
		r_strbuf_append (&op->esil, ",!");
	}
	r_strbuf_appendf (&op->esil, ",?{,0x%03"PFMT64x",PC,:=,}", op->jump);
}

static bool i4004_decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	const ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	const int len = op->size;
	if (!buf || len < 1) {
		return false;
	}
	char basm[64];
	const size_t basz = sizeof (basm);
	const int rlen = i4004_get_ins_len (*buf);
	const ut8 high = *buf >> 4;
	const ut8 low = *buf & 0xf;
	const ut16 next = (addr + rlen) & 0xfff;
	const bool esil = mask & R_ARCH_OP_MASK_ESIL;
	basm[0] = 0;

	if (rlen > len) {
		op->size = 0;
		op->type = R_ANAL_OP_TYPE_ILL;
		return false;
	}
	switch (high) {
	case 0:
		if (low) {
			op->type = R_ANAL_OP_TYPE_ILL;
			if (mask & R_ARCH_OP_MASK_DISASM) {
				strcpy (basm, "invalid");
			}
		} else {
			op->type = R_ANAL_OP_TYPE_NOP;
			if (mask & R_ARCH_OP_MASK_DISASM) {
				strcpy (basm, "nop");
			}
		}
		break;
	case 1:
		op->type = !low? R_ANAL_OP_TYPE_NOP: low == 8? R_ANAL_OP_TYPE_JMP: R_ANAL_OP_TYPE_CJMP;
		if (esil && !low) {
			r_strbuf_setf (&op->esil, "0x%03x,PC,:=", next);
		}
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "jcn 0x%x 0x%x", low, buf[1]);
		}
		break;
	case 2:
		if (rlen == 1) {
			if (mask & R_ARCH_OP_MASK_DISASM) {
				snprintf (basm, basz, "src r%d", (low & 0xe) >> 1);
			}
		} else {
			op->type = R_ANAL_OP_TYPE_MOV;
			op->val = buf[1];
			if (mask & R_ARCH_OP_MASK_DISASM) {
				snprintf (basm, basz, "fim r%dr%d, 0x%x", low & 0xe,
					(low & 0xe) + 1, buf[1]);
			}
		}
		break;
	case 3:
		if (low & 1) {
			op->type = R_ANAL_OP_TYPE_RJMP;
			if (esil) {
				r_strbuf_setf (&op->esil, "4,r%d,<<,r%d,|,0x%03x,|,PC,:=",
					low & 0xe, (low & 0xe) + 1, next & 0xf00);
			}
			if (mask & R_ARCH_OP_MASK_DISASM) {
				snprintf (basm, basz, "jin r%dr%d", low & 0xe, (low & 0xe) + 1);
			}
		} else {
			op->type = R_ANAL_OP_TYPE_MOV;
			if (mask & R_ARCH_OP_MASK_DISASM) {
				snprintf (basm, basz, "fin r%dr%d", low & 0xe, (low & 0xe) + 1);
			}
		}
		break;
	case 4:
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = (ut16) (low << 8) | buf[1];
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "jun 0x%x", (ut16)op->jump);
		}
		break;
	case 5:
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = (ut16) (low << 8) | buf[1];
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "jms 0x%x", (ut16)op->jump);
		}
		break;
	case 6:
		op->type = R_ANAL_OP_TYPE_ADD;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "inc r%d", low);
		}
		break;
	case 7:
		op->type = R_ANAL_OP_TYPE_CJMP;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "isz r%d, 0x%x", low, buf[1]);
		}
		break;
	case 8:
		op->type = R_ANAL_OP_TYPE_ADD;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "add r%d", low);
		}
		break;
	case 9:
		op->type = R_ANAL_OP_TYPE_SUB;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "sub r%d", low);
		}
		break;
	case 10:
		op->type = R_ANAL_OP_TYPE_MOV;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "ld r%d", low);
		}
		break;
	case 11:
		op->type = R_ANAL_OP_TYPE_XCHG;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "xch r%d", low);
		}
		break;
	case 12:
		op->type = R_ANAL_OP_TYPE_RET;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "bbl 0x%x", low);
		}
		break;
	case 13:
		op->type = R_ANAL_OP_TYPE_LOAD;
		if (mask & R_ARCH_OP_MASK_DISASM) {
			snprintf (basm, basz, "ldm 0x%x", low);
		}
		break;
	case 14:
		r_str_ncpy (basm, i4004_e[low], basz);
		break;
	case 15:
		r_str_ncpy (basm, i4004_f[low], basz);
		if (!strcmp (basm, "dac")) {
			op->type = R_ANAL_OP_TYPE_SUB;
		}
		break;
	}
	if ((high == 1 && low) || high == 7) {
		// After fetching JCN or ISZ, the new PC supplies the target page.
		op->jump = (next & 0xf00) | buf[1];
		if (op->type == R_ANAL_OP_TYPE_CJMP) {
			op->fail = next;
			if (esil) {
				if (high == 1) {
					jcn_esil (op, low);
				} else {
					r_strbuf_setf (&op->esil, "0x%03x,PC,:=,1,r%d,+,0xf,&,DUP,r%d,:=,?{,0x%03"PFMT64x",PC,:=,}",
						next, low, low, op->jump);
				}
			}
		}
	}
	if (esil && op->type == R_ANAL_OP_TYPE_JMP) {
		r_strbuf_setf (&op->esil, "0x%03"PFMT64x",PC,:=", op->jump);
	}
	if (!strcmp (basm, "invalid")) {
		op->type = R_ANAL_OP_TYPE_ILL;
	} else if (!strcmp (basm, "ral")) {
		op->type = R_ANAL_OP_TYPE_SHL;
	} else if (!strcmp (basm, "rar")) {
		op->type = R_ANAL_OP_TYPE_SHR;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = strdup (basm);
	}
	op->size = rlen;
	return true;
}

static int i4004_number(const char *operand, ut16 max) {
	if (!isdigit ((ut8)*operand)) {
		return -1;
	}
	int base = 0;
	if (r_str_startswith (operand, "0b") || r_str_startswith (operand, "0o")) {
		base = operand[1] == 'b'? 2: 8;
		operand += 2;
		if (!isdigit ((ut8)*operand)) {
			return -1;
		}
	}
	char *end;
	unsigned long value = strtoul (operand, &end, base);
	return end != operand && !*end && value <= max? (int)value: -1;
}

static int i4004_pair(const char *operand) {
	int reg;
	for (reg = 0; reg < 16; reg += 2) {
		char pair[8];
		snprintf (pair, sizeof (pair), "r%dr%d", reg, reg + 1);
		if (!strcmp (operand, pair)) {
			return reg;
		}
	}
	return -1;
}

static int i4004_assemble(char *mnemonic, ut8 *bytes) {
	char *first = strpbrk (mnemonic, " 	");
	char *second = NULL;
	if (first) {
		*first++ = 0;
		r_str_trim_head (first);
		second = strpbrk (first, ", 	");
		if (second) {
			bool comma = *second == ',';
			*second++ = 0;
			r_str_trim_head (second);
			if (!comma && *second == ',') {
				second++;
				r_str_trim_head (second);
			}
		}
	}
	const bool jun = !strcmp (mnemonic, "jun");
	const bool jms = !strcmp (mnemonic, "jms");
	if (jun || jms) {
		int address = first && !second? i4004_number (first, 0xfff): -1;
		if (address < 0) {
			return 0;
		}
		bytes[0] = (jun? 0x40: 0x50) | (address >> 8);
		bytes[1] = address & 0xff;
		return 2;
	}
	if (second) {
		int operand = -1;
		ut8 opcode = 0;
		int immediate = i4004_number (second, 0xff);
		if (immediate < 0) {
			return 0;
		}
		if (!strcmp (mnemonic, "jcn")) {
			opcode = 0x10;
			operand = i4004_number (first, 0xf);
		} else if (!strcmp (mnemonic, "fim")) {
			opcode = 0x20;
			operand = i4004_pair (first);
		} else if (!strcmp (mnemonic, "isz") && *first == 'r') {
			opcode = 0x70;
			operand = i4004_number (first + 1, 0xf);
		}
		if (operand < 0) {
			return 0;
		}
		bytes[0] = opcode | operand;
		bytes[1] = immediate;
		return 2;
	}
	char *key = NULL;
	if (first) {
		int immediate = i4004_number (first, 0xf);
		key = immediate >= 0
			? r_str_newf ("%s 0x%x", mnemonic, immediate)
			: r_str_newf ("%s %s", mnemonic, first);
		if (!key) {
			return 0;
		}
	}
	const char *hex = gperf_i4004_get (key? key: mnemonic);
	free (key);
	int byte = hex && strlen (hex) == 2? r_hex_pair2bin (hex): -1;
	if (byte < 0) {
		return 0;
	}
	bytes[0] = byte;
	return 1;
}

static bool i4004_encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	char *mnemonic = r_str_trim_dup (op->mnemonic);
	if (!mnemonic) {
		return false;
	}
	r_str_case (mnemonic, false);
	ut8 bytes[2];
	int size = i4004_assemble (mnemonic, bytes);
	free (mnemonic);
	return size > 0 && r_anal_op_set_bytes (op, op->addr, bytes, size);
}

const RArchPlugin r_arch_plugin_i4004 = {
	.meta = {
		.name = "i4004",
		.author = "pancake,condret",
		.desc = "The classic Intel 4004",
		.license = "LGPL-3.0-only",
	},
	.arch = "i4004",
	.endian = R_SYS_ENDIAN_BIG,
	.bits = R_SYS_BITS_PACK1 (4),
	.addr_bits = R_SYS_BITS_PACK1 (12),
	.decode = &i4004_decode,
	.encode = &i4004_encode,
	.info = i4004_info,
	.regs = &i4004_regs,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_i4004,
	.version = R2_VERSION
};
#endif
