/* radare2 - LGPL - Copyright 2022-2025 - pancake, Sylvain Pelissier */

#define R_LOG_ORIGIN "arch.evm"

#include <r_asm.h>
#include <r_lib.h>
#include <sdb/ht_su.h>

#include <capstone/capstone.h>
#if CS_API_MAJOR >= 5
#include <capstone/evm.h>

// Use current opcode names where older Capstone versions have gaps or obsolete names.
static const char *evm_name(csh handle, unsigned int opcode) {
	static const char *const names[256] = {
		[0x1b] = "shl", "shr", "sar",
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
	Sdb *pushs_db;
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

/* Jumps/calls in EVM are done via first pushing dst value
 * on the stack, and then calling a jump/jumpi instruction, for example:
 *   0x0000000d push 0x42
 *   0x0000000f jumpi
 *
 * we are storing the value in push instruction to db, but not at the
 * addr of the push instruction, but at the addr of next jumpi instruction.
 * So in our example we are inserting (0xf, 0x42)
 */
static int evm_add_push_to_db(RArchSession *s, RAnalOp *op, ut64 addr, const ut8 *buf, int len) {
	EvmPluginData *epd = (EvmPluginData *)s->data;
	ut64 dst_addr = 0;
	size_t i;

	size_t push_size = op->id - EVM_INS_PUSH1;
	ut64 next_cmd_addr = addr + push_size + 2;

	for (i = 0; i < push_size + 1; i++) {
		dst_addr <<= 8;
		dst_addr |= buf[i + 1];
	}

	sdb_num_nset (epd->pushs_db, next_cmd_addr, dst_addr, 0);

	return 0;
}

static ut64 evm_get_jmp_addr(RArchSession *s, ut64 addr) {
	EvmPluginData *epd = (EvmPluginData *)s->data;
	return sdb_num_nget (epd->pushs_db, addr, 0);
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
	return opcode >= EVM_INS_PUSH1 && opcode <= EVM_INS_PUSH32? opcode - EVM_INS_PUSH1 + 1: 0;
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
	ut8 buf[33] = {0};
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
			char hex[65];
			r_hex_bin2str (buf + 1, size, hex);
			op->mnemonic = r_str_newf ("%s 0x%s", name, hex);
		} else {
			op->mnemonic = strdup (name);
		}
	}
	switch (opcode) {
	case 0x1b:
		op->type = R_ANAL_OP_TYPE_SHL;
		break;
	case 0x1c:
		op->type = R_ANAL_OP_TYPE_SHR;
		break;
	case 0x1d:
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
		op->type = R_ANAL_OP_TYPE_JMP;
		op->fail = op->addr + 1;
		op->jump = evm_get_jmp_addr (s, addr);
		esilprintf (op, "32,sp,-=,sp,[1],pc,:=");
		break;
	case EVM_INS_JUMPDEST:
		op->type = R_ANAL_OP_TYPE_NOP;
		break;
	case EVM_INS_JUMPI:
		op->fail = op->addr + 1;
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = evm_get_jmp_addr (s, addr);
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
	case EVM_INS_SWAP1:
	case EVM_INS_SWAP2:
	case EVM_INS_SWAP3:
	case EVM_INS_SWAP4:
	case EVM_INS_SWAP5:
	case EVM_INS_SWAP6:
	case EVM_INS_SWAP7:
	case EVM_INS_SWAP8:
	case EVM_INS_SWAP9:
	case EVM_INS_SWAP10:
	case EVM_INS_SWAP11:
	case EVM_INS_SWAP12:
		op->type = R_ANAL_OP_TYPE_MOV;
		break;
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
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
#else
	case EVM_INS_SUICIDE:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
#endif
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
	case EVM_INS_DUP1:
	case EVM_INS_DUP2:
	case EVM_INS_DUP3:
	case EVM_INS_DUP4:
	case EVM_INS_DUP5:
	case EVM_INS_DUP6:
	case EVM_INS_DUP7:
	case EVM_INS_DUP8:
	case EVM_INS_DUP9:
	case EVM_INS_DUP10:
	case EVM_INS_DUP11:
	case EVM_INS_DUP12:
	case EVM_INS_DUP13:
	case EVM_INS_DUP14:
	case EVM_INS_DUP15:
	case EVM_INS_DUP16:
		op->type = R_ANAL_OP_TYPE_PUSH;
		break;
#if 0
#if CS_API_MAJOR >= 6
	case EVM_INS_PUSH0:
		esilprintf (op, "0x0,sp,=[1],32,sp,+=");
		op->type = R_ANAL_OP_TYPE_PUSH;
		evm_add_push_to_db (s, op, addr, buf, len);
		break;
#endif
#endif
	case EVM_INS_PUSH1:
		esilprintf (op, "0x%02x,sp,=[1],32,sp,+=", buf[1]);
		op->type = R_ANAL_OP_TYPE_PUSH;
		evm_add_push_to_db (s, op, addr, buf, len);
		break;
	case EVM_INS_PUSH2:
	case EVM_INS_PUSH3:
	case EVM_INS_PUSH4:
	case EVM_INS_PUSH5:
	case EVM_INS_PUSH6:
	case EVM_INS_PUSH9:
	case EVM_INS_PUSH10:
	case EVM_INS_PUSH11:
	case EVM_INS_PUSH12:
	case EVM_INS_PUSH13:
	case EVM_INS_PUSH14:
	case EVM_INS_PUSH15:
	case EVM_INS_PUSH16:
	case EVM_INS_PUSH17:
	case EVM_INS_PUSH18:
	case EVM_INS_PUSH19:
	case EVM_INS_PUSH20:
	case EVM_INS_PUSH21:
	case EVM_INS_PUSH22:
	case EVM_INS_PUSH23:
		op->type = R_ANAL_OP_TYPE_PUSH;
		evm_add_push_to_db (s, op, addr, buf, len);
		break;
	// Handle https://github.com/capstone-engine/capstone/pull/1231. Can be removed when merged.
	case EVM_INS_PUSH24:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 25;
		break;
	case EVM_INS_PUSH25:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 26;
		break;
	case EVM_INS_PUSH26:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 27;
		break;
	case EVM_INS_PUSH27:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 28;
		break;
	case EVM_INS_PUSH28:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 29;
		break;
	case EVM_INS_PUSH29:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 30;
		break;
	case EVM_INS_PUSH30:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 31;
		break;
	case EVM_INS_PUSH31:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 32;
		break;
	case EVM_INS_PUSH32:
		op->type = R_ANAL_OP_TYPE_PUSH;
		op->size = 33;
		break;
	case EVM_INS_ADD:
	case EVM_INS_ADDMOD:
		op->type = R_ANAL_OP_TYPE_ADD;
		break;
	case EVM_INS_POP:
		op->type = R_ANAL_OP_TYPE_POP;
		break;
	case EVM_INS_CODESIZE:
		op->type = R_ANAL_OP_TYPE_LENGTH;
		break;
	case EVM_INS_LOG0:
	case EVM_INS_LOG1:
	case EVM_INS_LOG2:
	case EVM_INS_LOG3:
	case EVM_INS_LOG4:
		op->type = R_ANAL_OP_TYPE_TRAP;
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
	epd->pushs_db = sdb_new0 ();
	return true;
}

static bool fini(RArchSession *s) {
	R_RETURN_VAL_IF_FAIL (s, false);
	EvmPluginData *epd = (EvmPluginData *)s->data;
	if (!epd) {
		return true;
	}
	ht_su_free (epd->opcodes);
	sdb_free (epd->pushs_db);
	r2cs_fini (&epd->cpd);
	R_FREE (s->data);
	return true;
}

static int archinfo(RArchSession *a, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_CODE_ALIGN:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 33;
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
