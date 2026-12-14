/* radare2 - LGPL - Copyright 2022-2025 - pancake, Sylvain Pelissier */

#define R_LOG_ORIGIN "arch.evm"

#include <r_asm.h>
#include <r_lib.h>
#include <sdb/ht_su.h>
#include <sdb/ht_uu.h>

#include <capstone/capstone.h>
#if CS_API_MAJOR >= 5
#include <capstone/evm.h>

enum {
	EVM_OP_SHL = 0x1b,
	EVM_OP_SHR,
	EVM_OP_SAR,
	EVM_OP_PUSH0 = 0x5f,
	EVM_PUSH_BYTES = 32
};

// Use current opcode names where older Capstone versions have gaps or obsolete names.
static const char *evm_name(csh handle, unsigned int opcode) {
	static const char *const names[256] = {
		[EVM_OP_SHL] = "shl", "shr", "sar",
		[0x3f] = "extcodehash",
		[0x46] = "chainid", "selfbalance", "basefee", "blobhash", "blobbasefee",
		[0x5c] = "tload", "tstore", "mcopy", "push0",
		[0xf5] = "create2",
		[0xfe] = "invalid", "selfdestruct",
	};
	if (opcode >= R_ARRAY_SIZE (names)) {
		return NULL;
	}
	return names[opcode]? names[opcode]: cs_insn_name (handle, opcode);
}

#define CSINC EVM
#define CSINC_INS_NAME evm_name
#define CSINC_INS_START EVM_INS_STOP
#include "../capstone.inc.c"

typedef struct {
	HtUU *pushes;
	HtSU *opcodes;
	CapstonePluginData cpd;
} EvmPluginData;

static void set_opdir(RAnalOp *op) {
	switch (op->type & R_ANAL_OP_TYPE_MASK) {
	case R_ANAL_OP_TYPE_LOAD:
		op->direction = R_ANAL_OP_DIR_READ;
		break;
	case R_ANAL_OP_TYPE_STORE:
		op->direction = R_ANAL_OP_DIR_WRITE;
		break;
	case R_ANAL_OP_TYPE_LEA:
		op->direction = R_ANAL_OP_DIR_REF;
		break;
	case R_ANAL_OP_TYPE_CALL:
	case R_ANAL_OP_TYPE_JMP:
	case R_ANAL_OP_TYPE_UJMP:
	case R_ANAL_OP_TYPE_UCALL:
		op->direction = R_ANAL_OP_DIR_EXEC;
		break;
	default:
		break;
	}
}

// Remember a possible target for the JUMP or JUMPI immediately after this PUSH.
static void record_push(HtUU *pushes, ut64 next, const ut8 *data, int size) {
	ut8 word[sizeof (ut64)] = {0};
	const int n = R_MIN (size, (int)sizeof (word));
	if (!r_mem_is_zero (data, size - n)) {
		ht_uu_delete (pushes, next);
		return;
	}
	memcpy (word + sizeof (word) - n, data + size - n, n);
	ht_uu_update (pushes, next, r_read_be64 (word));
}

static HtSU *evm_opcodes(csh handle) {
	HtSU *opcodes = ht_su_new0 ();
	if (!opcodes) {
		return NULL;
	}
	int i;
	for (i = 0; i <= UT8_MAX; i++) {
		const char *name = evm_name (handle, i);
		if (name && !ht_su_insert (opcodes, name, i)) {
			ht_su_free (opcodes);
			return NULL;
		}
	}
	return opcodes;
}

static int push_size(ut8 opcode) {
	return opcode >= EVM_INS_PUSH1 && opcode <= EVM_INS_PUSH32? opcode - EVM_OP_PUSH0: 0;
}

static bool encode(RArchSession *s, RAnalOp *op, RArchEncodeMask mask) {
	EvmPluginData *epd = s->data;
	if (!epd->opcodes) {
		epd->opcodes = evm_opcodes (r2cs_handle (s, &epd->cpd));
		if (!epd->opcodes) {
			return false;
		}
	}
	char name[CS_MNEMONIC_SIZE];
	const char *args = r_str_trim_head_wp (op->mnemonic);
	const size_t len = args - op->mnemonic;
	if (!len || len >= sizeof (name)) {
		return false;
	}
	r_str_ncpy (name, op->mnemonic, len + 1);
	bool found;
	ut8 buf[1 + EVM_PUSH_BYTES] = {0};
	buf[0] = ht_su_find (epd->opcodes, name, &found);
	if (!found) {
		return false;
	}
	const size_t size = push_size (buf[0]);
	if (!size) {
		return !*args && r_anal_op_set_bytes (op, op->addr, buf, 1);
	}
	const char *hex = r_str_trim_head_ro (args);
	if (!r_str_startswith (hex, "0x")) {
		return false;
	}
	hex += 2;
	const size_t digits = r_str_nlen (hex, size * 2 + 1);
	if (!digits || digits > size * 2) {
		return false;
	}
	// Right-align the digits so an odd first nibble gets a leading zero.
	size_t i;
	for (i = size * 2 - digits; i < size * 2; i++) {
		if (!r_hex_to_byte (&buf[1 + i / 2], *hex++)) {
			return false;
		}
	}
	return r_anal_op_set_bytes (op, op->addr, buf, size + 1);
}

// ESIL models a 256-bit slot as four limbs, least significant first.
// The stack grows upwards and sp points just past the top slot.
static void evm_push_esil(RAnalOp *op, const ut8 *data, int size) {
	ut8 word[EVM_PUSH_BYTES] = {0};
	memcpy (word + sizeof (word) - size, data, size);
	int i;
	for (i = 0; i < EVM_PUSH_BYTES; i += 8) {
		ut64 limb = r_read_be64 (word + sizeof (word) - i - 8);
		r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%d,sp,+,=[8],", limb, i);
	}
	r_strbuf_append (&op->esil, "32,sp,+=");
}

static void evm_copy_esil(RAnalOp *op, int depth, bool swap) {
	int i;
	for (i = 0; i < EVM_PUSH_BYTES; i += 8) {
		int slot = depth * EVM_PUSH_BYTES - i;
		if (swap) {
			int top = EVM_PUSH_BYTES - i;
			r_strbuf_appendf (&op->esil,
				"%d,sp,-,[8],%d,sp,-,[8],%d,sp,-,=[8],%d,sp,-,=[8]%s",
				top, slot, top, slot, i == 24? "": ",");
		} else {
			r_strbuf_appendf (&op->esil, "%d,sp,-,[8],%d,sp,+,=[8],", slot, i);
		}
	}
	if (!swap) {
		r_strbuf_append (&op->esil, "32,sp,+=");
	}
}

static bool decode(RArchSession *s, RAnalOp *op, RArchDecodeMask mask) {
	R_RETURN_VAL_IF_FAIL (s && op && s->data, false);
	const ut64 addr = op->addr;
	const ut8 *buf = op->bytes;
	const int len = op->size;
	if (len < 1) {
		return false;
	}
	EvmPluginData *epd = s->data;
	const ut8 opcode = buf[0];
	const int size = push_size (opcode);
	const char *name = evm_name (epd->cpd.cs_handle, opcode);
	op->size = 1;
	op->type = R_ANAL_OP_TYPE_UNK;
	if (!name || len <= size) {
		if (mask & R_ARCH_OP_MASK_DISASM) {
			op->mnemonic = strdup ("invalid");
		}
		return true;
	}
	op->size = 1 + size;
	op->id = opcode;
	if (mask & R_ARCH_OP_MASK_DISASM) {
		if (size) {
			char hex[2 * EVM_PUSH_BYTES + 1];
			r_hex_bin2str (buf + 1, size, hex);
			op->mnemonic = r_str_newf ("%s 0x%s", name, hex);
		} else {
			op->mnemonic = strdup (name);
		}
	}
	if (opcode == EVM_OP_PUSH0 || size) {
		op->type = R_ANAL_OP_TYPE_PUSH;
		record_push (epd->pushes, addr + op->size, buf + 1, size);
		if (mask & R_ARCH_OP_MASK_ESIL) {
			evm_push_esil (op, buf + 1, size);
		}
		return true;
	}
	switch (opcode) {
	case EVM_OP_SHL:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case EVM_OP_SHR:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case EVM_OP_SAR:
		op->type = R_ANAL_OP_TYPE_SAR;
		break;
	case EVM_INS_SUB:
		op->type = R_ANAL_OP_TYPE_SUB;
		break;
	case EVM_INS_MOD:
	case EVM_INS_SMOD:
		op->type = R_ANAL_OP_TYPE_MOD;
		break;
	case EVM_INS_JUMP:
	case EVM_INS_JUMPI:
		{
			bool found;
			ut64 target = ht_uu_find (epd->pushes, addr, &found);
			op->jump = found? target: UT64_MAX;
			op->fail = addr + 1;
			op->type = opcode == EVM_INS_JUMP? R_ANAL_OP_TYPE_JMP: R_ANAL_OP_TYPE_CJMP;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				if (opcode == EVM_INS_JUMP) {
					esilprintf (op, "32,sp,-=,sp,[8],pc,:=");
				} else {
					esilprintf (op, "64,sp,-=,sp,[8],8,sp,+,[8],|,16,sp,+,[8],|,24,sp,+,[8],|,?{,32,sp,+,[8],pc,:=,}");
				}
			}
		}
		break;
	case EVM_INS_JUMPDEST:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case EVM_INS_MLOAD:
	case EVM_INS_SLOAD:
		op->type = R_ANAL_OP_TYPE_LOAD;
		break;
	case EVM_INS_MSTORE:
	case EVM_INS_MSTORE8:
	case EVM_INS_SSTORE:
		op->type = R_ANAL_OP_TYPE_STORE;
		break;
	case EVM_INS_LT:
	case EVM_INS_GT:
	case EVM_INS_SLT:
	case EVM_INS_SGT:
	case EVM_INS_EQ:
	case EVM_INS_ISZERO:
		op->type = R_ANAL_OP_TYPE_CMP;
		break;
	case EVM_INS_COINBASE:
	case EVM_INS_BLOCKHASH:
		break;
	case EVM_INS_SHA3:
		op->type = R_ANAL_OP_TYPE_CRYPTO;
		break;
	case EVM_INS_CODECOPY:
	case EVM_INS_GAS:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
	case EVM_INS_MUL:
	case EVM_INS_EXP:
	case EVM_INS_MULMOD:
		op->type = R_ANAL_OP_TYPE_MUL;
		break;
	case EVM_INS_STOP:
#if CS_API_MAJOR >= 6
	case EVM_INS_SELFDESTRUCT:
#else
	case EVM_INS_SUICIDE:
#endif
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	case EVM_INS_DELEGATECALL:
	case EVM_INS_CALLDATACOPY:
	case EVM_INS_CALLDATALOAD:
		op->type = R_ANAL_OP_TYPE_CALL;
		break;
	case EVM_INS_DIV:
	case EVM_INS_SDIV:
		op->type = R_ANAL_OP_TYPE_DIV;
		break;
	case EVM_INS_AND:
		op->type = R_ANAL_OP_TYPE_AND;
		break;
	case EVM_INS_OR:
		op->type = R_ANAL_OP_TYPE_OR;
		break;
	case EVM_INS_XOR:
		op->type = R_ANAL_OP_TYPE_XOR;
		break;
	case EVM_INS_NOT:
		op->type = R_ANAL_OP_TYPE_NOT;
		break;
	case EVM_INS_REVERT:
	case EVM_INS_RETURN:
		op->type = R_ANAL_OP_TYPE_RET;
		break;
	case EVM_INS_ADD:
	case EVM_INS_ADDMOD:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case EVM_INS_POP:
		op->type = R_ANAL_OP_TYPE_POP;
		if (mask & R_ARCH_OP_MASK_ESIL) {
			esilprintf (op, "32,sp,-=");
		}
		break;
	case EVM_INS_CODESIZE:
		op->type = R_ANAL_OP_TYPE_LENGTH;
		break;
	default:
		if (opcode >= EVM_INS_DUP1 && opcode <= EVM_INS_DUP16) {
			op->type = R_ANAL_OP_TYPE_PUSH;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				evm_copy_esil (op, opcode - EVM_INS_DUP1 + 1, false);
			}
		} else if (opcode >= EVM_INS_SWAP1 && opcode <= EVM_INS_SWAP16) {
			op->type = R_ANAL_OP_TYPE_MOV;
			if (mask & R_ARCH_OP_MASK_ESIL) {
				evm_copy_esil (op, opcode - EVM_INS_SWAP1 + 2, true);
			}
		} else if (opcode >= EVM_INS_LOG0 && opcode <= EVM_INS_LOG4) {
			op->type = R_ANAL_OP_TYPE_TRAP;
		}
		break;
	}
	set_opdir (op);
	return true;
}

static char *regs(RArchSession *as) {
	return strdup (
		"=PC	pc\n"
		"=SP	sp\n"
		"=BP	bp\n"
		"=A0	r0\n"
		"=SN	r0\n"

		"gpr	pc	.32	0	0\n"
		"gpr	sp	.32	4	0\n"
		"gpr	bp	.32	8	0\n"
		"gpr	r0	.32	12	0\n");
}

static bool init(RArchSession *s) {
	R_RETURN_VAL_IF_FAIL (s, false);
	if (s->data) {
		R_LOG_WARN ("Already initialized");
		return false;
	}
	s->data = R_NEW0 (EvmPluginData);
	EvmPluginData *epd = (EvmPluginData *)s->data;
	if (!r2cs_handle (s, &epd->cpd)) {
		R_FREE (s->data);
		return false;
	}
	epd->pushes = ht_uu_new0 ();
	if (!epd->pushes) {
		r2cs_fini (&epd->cpd);
		R_FREE (s->data);
		return false;
	}
	return true;
}

static bool fini(RArchSession *s) {
	R_RETURN_VAL_IF_FAIL (s, false);
	EvmPluginData *epd = (EvmPluginData *)s->data;
	if (!epd) {
		return true;
	}
	ht_su_free (epd->opcodes);
	ht_uu_free (epd->pushes);
	r2cs_fini (&epd->cpd);
	R_FREE (s->data);
	return true;
}

static int archinfo(RArchSession *a, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_CODE_ALIGN:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 1 + EVM_PUSH_BYTES;
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	}
	return 0;
}

static char *mnemonics(RArchSession *s, int id, bool json) {
	EvmPluginData *epd = (EvmPluginData *)s->data;
	return r2cs_mnemonics (s, r2cs_handle (s, &epd->cpd), id, json);
}

const RArchPlugin r_arch_plugin_evm = {
	.meta = {
		.name = "evm",
		.author = "pancake,Sylvain Pelissier",
		.desc = "EthereumVM bytecode (EVM)",
		.license = "BSD-3-Clause",
	},
	.arch = "evm",
	.regs = regs,
	.info = archinfo,
	.bits = 32,
	.decode = &decode,
	.encode = &encode,
	.mnemonics = mnemonics,
	.init = init,
	.fini = fini
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_evm,
	.version = R2_VERSION
};
#endif

#else
const RArchPlugin r_arch_plugin_evm = { 0 };
#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.version = R2_VERSION
};
#endif
#endif
