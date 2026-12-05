#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <sys/types.h>

#include "evm.h"

static const EvmOpDef opcodes[256] = {
	[EVM_OP_STOP] = { "stop", 1 },
	[EVM_OP_ADD] = { "add", 1 },
	[EVM_OP_MUL] = { "mul", 1 },
	[EVM_OP_SUB] = { "sub", 1 },
	[EVM_OP_DIV] = { "div", 1 },
	[EVM_OP_SDIV] = { "sdiv", 1 },
	[EVM_OP_MOD] = { "mod", 1 },
	[EVM_OP_SMOD] = { "smod", 1 },
	[EVM_OP_ADDMOD] = { "addmod", 1 },
	[EVM_OP_MULMOD] = { "mulmod", 1 },
	[EVM_OP_EXP] = { "exp", 1 },
	[EVM_OP_SIGNEXTEND] = { "signextend", 1 },
	[EVM_OP_LT] = { "lt", 1 },
	[EVM_OP_GT] = { "gt", 1 },
	[EVM_OP_SLT] = { "slt", 1 },
	[EVM_OP_SGT] = { "sgt", 1 },
	[EVM_OP_EQ] = { "eq", 1 },
	[EVM_OP_ISZERO] = { "iszero", 1 },
	[EVM_OP_AND] = { "and", 1 },
	[EVM_OP_OR] = { "or", 1 },
	[EVM_OP_XOR] = { "xor", 1 },
	[EVM_OP_NOT] = { "not", 1 },
	[EVM_OP_BYTE] = { "byte", 1 },
	[EVM_OP_SHL] = { "shl", 1 },
	[EVM_OP_SHR] = { "shr", 1 },
	[EVM_OP_SAR] = { "sar", 1 },
	[EVM_OP_SHA3] = { "sha3", 1 },
	[EVM_OP_ADDRESS] = { "address", 1 },
	[EVM_OP_BALANCE] = { "balance", 1 },
	[EVM_OP_ORIGIN] = { "origin", 1 },
	[EVM_OP_CALLER] = { "caller", 1 },
	[EVM_OP_CALLVALUE] = { "callvalue", 1 },
	[EVM_OP_CALLDATALOAD] = { "calldataload", 1 },
	[EVM_OP_CALLDATASIZE] = { "calldatasize", 1 },
	[EVM_OP_CALLDATACOPY] = { "calldatacopy", 1 },
	[EVM_OP_CODESIZE] = { "codesize", 1 },
	[EVM_OP_CODECOPY] = { "codecopy", 1 },
	[EVM_OP_GASPRICE] = { "gasprice", 1 },
	[EVM_OP_EXTCODESIZE] = { "extcodesize", 1 },
	[EVM_OP_EXTCODECOPY] = { "extcodecopy", 1 },
	[EVM_OP_RETURNDATASIZE] = { "returndatasize", 1},
	[EVM_OP_RETURNDATACOPY] = { "returndatacopy", 1},
	[EVM_OP_EXTCODEHASH] = { "extcodehash", 1},
	[EVM_OP_BLOCKHASH] = { "blockhash", 1 },
	[EVM_OP_COINBASE] = { "coinbase", 1 },
	[EVM_OP_TIMESTAMP] = { "timestamp", 1 },
	[EVM_OP_NUMBER] = { "number", 1 },
	[EVM_OP_DIFFICULTY] = { "difficulty", 1 },
	[EVM_OP_GASLIMIT] = { "gaslimit", 1 },
	[EVM_OP_CHAINID] = { "chainid", 1 },
	[EVM_OP_SELFBALANCE] = { "selfbalance", 1 },
	[EVM_OP_BASEFEE] = { "basefee", 1 },
	[EVM_OP_BLOBHASH] = { "blobhash", 1 },
	[EVM_OP_BLOBBASEFEE] = { "blobbasefee", 1 },
	[EVM_OP_POP] = { "pop", 1 },
	[EVM_OP_MLOAD] = { "mload", 1 },
	[EVM_OP_MSTORE] = { "mstore", 1 },
	[EVM_OP_MSTORE8] = { "mstore8", 1 },
	[EVM_OP_SLOAD] = { "sload", 1 },
	[EVM_OP_SSTORE] = { "sstore", 1 },
	[EVM_OP_JUMP] = { "jump", 1 },
	[EVM_OP_JUMPI] = { "jumpi", 1 },
	[EVM_OP_PC] = { "pc", 1 },
	[EVM_OP_MSIZE] = { "msize", 1 },
	[EVM_OP_GAS] = { "gas", 1 },
	[EVM_OP_JUMPDEST] = { "jumpdest", 1 },
	[EVM_OP_TLOAD] = { "tload", 1 },
	[EVM_OP_TSTORE] = { "tstore", 1 },
	[EVM_OP_MCOPY] = { "mcopy", 1 },
	[EVM_OP_PUSH0] = { "push0", 1 },
	// ....
	[EVM_OP_CREATE] = { "create", 1 },
	[EVM_OP_CALL] = { "call", 1 },
	[EVM_OP_CALLCODE] = { "callcode", 1 },
	[EVM_OP_RETURN] = { "return", 1 },
	[EVM_OP_DELEGATECALL] = { "delegatecall", 1 },
	[EVM_OP_CREATE2] = { "create2", 1 },
	[EVM_OP_STATICCALL] = { "staticcall", 1 },
	[EVM_OP_REVERT] = { "revert", 1 },
	[EVM_OP_INVALID] = { "invalid", 1 },
	[EVM_OP_SELFDESTRUCT] = { "selfdestruct", 1 },
};

static R_PRINTF_CHECK(2, 3) void settxtf(EvmOp *op, const char *fmt, ...) {
	if (strchr (fmt, '%')) {
		va_list ap;
		va_start (ap, fmt);
		op->txt = op->txt_buf;
		vsnprintf (op->txt_buf, sizeof (op->txt_buf), fmt, ap);
		va_end (ap);
	} else {
		op->txt = fmt;
	}
}

typedef struct {
	const char *prefix;
	int min;
	int max;
	ut8 base;
} EvmFamily;

static const EvmFamily evm_families[] = {
	{ "push", 1, 32, EVM_OP_PUSH1 },
	{ "dup", 1, 16, EVM_OP_DUP1 },
	{ "swap", 1, 16, EVM_OP_SWAP1 },
	{ "log", 0, 4, EVM_OP_LOG0 },
};

// the index is one or two decimal digits without a leading zero
static bool evm_parse_index(const char *digits, const char *end, int min, int max, int *index) {
	const size_t len = end - digits;
	if (len < 1 || len > 2 || (digits[0] == '0' && len > 1)) {
		return false;
	}
	bool error = false;
	const ut64 n = r_strs_tonum (r_strs_new (digits, end), 10, &error);
	if (error || n < (ut64)min || n > (ut64)max) {
		return false;
	}
	*index = (int)n;
	return true;
}

// pushN takes a 0x hex immediate of at most N bytes, left padded with zeros
static int evm_asm_push(const char *args, int size, ut8 *buf, int buf_len) {
	if (buf_len < size + 1 || !IS_WHITESPACE (*args)) {
		return -1;
	}
	const char *hex = r_str_trim_head_ro (args);
	if (!r_str_startswith (hex, "0x")) {
		return -1;
	}
	hex += 2;
	const size_t digits = r_str_nlen (hex, size * 2 + 1);
	if (digits < 1 || digits > (size_t)size * 2) {
		return -1;
	}
	memset (buf + 1, 0, size);
	size_t i;
	for (i = 0; i < digits; i++) {
		ut8 nibble = 0;
		if (!r_hex_to_byte (&nibble, hex[digits - 1 - i])) {
			return -1;
		}
		buf[size - i / 2] |= nibble << ((i & 1) * 4);
	}
	buf[0] = EVM_OP_PUSH1 + size - 1;
	return size + 1;
}

static int evm_asm_family(const char *str, ut8 *buf, int buf_len) {
	if (buf_len < 1) {
		return -1;
	}
	size_t i;
	for (i = 0; i < sizeof (evm_families) / sizeof (evm_families[0]); i++) {
		const EvmFamily *family = &evm_families[i];
		const char *digits = r_str_skip_prefix (str, family->prefix);
		if (digits == str) {
			continue;
		}
		const char *end = r_str_trim_head_digits (digits);
		int n;
		if (!evm_parse_index (digits, end, family->min, family->max, &n)) {
			return -1;
		}
		if (family->base == EVM_OP_PUSH1) {
			return evm_asm_push (end, n, buf, buf_len);
		}
		if (*end) {
			return -1;
		}
		buf[0] = family->base + n - family->min;
		return 1;
	}
	return -1;
}

int evm_asm(const char *str, ut8 *buf, int buf_len) {
	int i;
	for (i = 0; i < 0xff; i++) {
		const EvmOpDef *opdef = &opcodes[i];
		if (opdef->txt) {
			if (!strcmp (opdef->txt, str)) {
				buf[0] = i;
				// r_strbuf_appendf (buf, "%d", i);
				return 1;
			}
		}
	}
	return evm_asm_family (str, buf, buf_len);
}

int evm_dis(EvmOp *op, const unsigned char *buf, int buf_len) {
	op->len = 1;
	op->op = buf[0];
	const EvmOpDef *opdef = &opcodes[buf[0]];
	if (opdef->txt) {
		op->txt = opdef->txt;
		op->len = opdef->len;
		if (op->len < 1) {
			op->len = 1;
		}
		return op->len;
	}
	switch (op->op) {
	case EVM_OP_PUSH1:
	case EVM_OP_PUSH2:
	case EVM_OP_PUSH3:
	case EVM_OP_PUSH4:
	case EVM_OP_PUSH5:
	case EVM_OP_PUSH6:
	case EVM_OP_PUSH7:
	case EVM_OP_PUSH8:
	case EVM_OP_PUSH9:
	case EVM_OP_PUSH10:
	case EVM_OP_PUSH11:
	case EVM_OP_PUSH12:
	case EVM_OP_PUSH13:
	case EVM_OP_PUSH14:
	case EVM_OP_PUSH15:
	case EVM_OP_PUSH16:
	case EVM_OP_PUSH17:
	case EVM_OP_PUSH18:
	case EVM_OP_PUSH19:
	case EVM_OP_PUSH20:
	case EVM_OP_PUSH21:
	case EVM_OP_PUSH22:
	case EVM_OP_PUSH23:
	case EVM_OP_PUSH24:
	case EVM_OP_PUSH25:
	case EVM_OP_PUSH26:
	case EVM_OP_PUSH27:
	case EVM_OP_PUSH28:
	case EVM_OP_PUSH29:
	case EVM_OP_PUSH30:
	case EVM_OP_PUSH31:
	case EVM_OP_PUSH32:
	{
		int pushSize = buf[0] - EVM_OP_PUSH1;
		char hexbuf[64] = {0};
		int res = r_hex_bin2str (buf + 1, pushSize + 1, hexbuf);
		if (res < 1 || !*hexbuf) {
			strcpy (hexbuf, "0");
		}
		settxtf (op, "push%d 0x%s", pushSize + 1, hexbuf);
		op->len = 2 + pushSize;
	}
	break;
	case EVM_OP_DUP1:
	case EVM_OP_DUP2:
	case EVM_OP_DUP3:
	case EVM_OP_DUP4:
	case EVM_OP_DUP5:
	case EVM_OP_DUP6:
	case EVM_OP_DUP7:
	case EVM_OP_DUP8:
	case EVM_OP_DUP9:
	case EVM_OP_DUP10:
	case EVM_OP_DUP11:
	case EVM_OP_DUP12:
	case EVM_OP_DUP13:
	case EVM_OP_DUP14:
	case EVM_OP_DUP15:
	case EVM_OP_DUP16:
	{
		int dupSize = buf[0] - EVM_OP_DUP1 + 1;
		settxtf (op, "dup%d", dupSize);
		op->len = 1;
	}
	break;
	case EVM_OP_SWAP1:
	case EVM_OP_SWAP2:
	case EVM_OP_SWAP3:
	case EVM_OP_SWAP4:
	case EVM_OP_SWAP5:
	case EVM_OP_SWAP6:
	case EVM_OP_SWAP7:
	case EVM_OP_SWAP8:
	case EVM_OP_SWAP9:
	case EVM_OP_SWAP10:
	case EVM_OP_SWAP11:
	case EVM_OP_SWAP12:
	case EVM_OP_SWAP13:
	case EVM_OP_SWAP14:
	case EVM_OP_SWAP15:
	case EVM_OP_SWAP16:
	{
		int swapSize = buf[0] - EVM_OP_SWAP1 + 1;
		settxtf (op, "swap%d", swapSize);
		op->len = 1;
	}
	break;
	case EVM_OP_LOG0:
	case EVM_OP_LOG1:
	case EVM_OP_LOG2:
	case EVM_OP_LOG3:
	case EVM_OP_LOG4:
	{
		int logSize = buf[0] - EVM_OP_LOG0;
		settxtf (op, "log%d", logSize);
		op->len = 1;
	}
	break;
	default:
		settxtf (op, "unassigned");
		op->len = 0;
		break;
	}
	return op->len;
}

typedef const unsigned char *buf_t;

#if HAS_MAIN
int main() {
#if 0
	[1] 6060    PUSH1 0x60
	[3] 6040    PUSH1 0x40
	[4] 52      MSTORE
	[5] 36      CALLDATASIZE
	[6] 15      ISZERO// WRONG ?? should be 11
	[9] PUSH2 0x00da
	[10] JUMPI
	[12] PUSH1 0xe0
	[14] PUSH1 0x02
	[15] EXP
#endif
	int i;
	EvmOp op = {
		0
	};
	buf_t b = (buf_t) "\x60\x60\x60\x40\x52\x36\x15\x61\x00\xda\x57\x60\xe0\x60\x02";
	for (i = 0; i < sizeof (b); i++) {
		evm_dis (&op, b + i, sizeof (b) - i);
		printf ("len=%d op=0x%02x  %s\n", op.len, op.op, op.txt);
		if (op.len < 1) {
			break;
		}
		i += op.len - 1;
	}
	return 0;
}
#endif
