/* radare - GPL - Copyright 2002-2025 - pancake, condret, unlogic */

#include <r_arch.h>
#include <string.h>
#include "z80_tab.h"
#include "z80dis.h"

// Map Z80 CB-prefixed opcodes to their table index
// This handles the special encoding where bit operations with [ix+d]/[iy+d]
// have irregular opcode spacing
static ut8 z80_op_24_branch_index_res(ut8 hex) {
	// First 64 opcodes (0x00-0x3f): rotate/shift operations, direct mapping
	if (hex < 0x40) {
		return hex;
	}
	// Opcodes 0x40-0x7f: bit test operations with (HL)
	// Only every 8th opcode (0x46, 0x4e, 0x56, 0x5e, 0x66, 0x6e, 0x76, 0x7e) is valid
	// These map to indices 0x40-0x47
	if (hex < 0x80) {
		if ((hex & 0x07) == 0x06) {  // Check if lowest 3 bits are 110
			return 0x40 + ((hex - 0x46) >> 3);
		}
		return 0xc8;  // Invalid opcode
	}
	// Opcodes 0x80+: res/set operations, offset by 0x38
	return hex - 0x38;
}

void z80_op_size(const ut8 *_data, int len, int *size, int *size_prefix) {
	ut8 data[4] = { 0 };
	int type = 0;
	if (len < 1) {
		return;
	}
	memcpy (data, _data, R_MIN (len, 4));
	switch (data[0]) {
	case 0xed:
		{
			const int idx = z80_ed_branch_index_res (data[1]);
			type = ed[idx].type;
		}
		break;
	case 0xcb:
		type = Z80_OP16;
		break;
	case 0xdd:
		type = dd[z80_fddd_branch_index_res (data[1])].type;
		break;
	case 0xfd:
		type = fd[z80_fddd_branch_index_res (data[1])].type;
		break;
	default:
		type = z80_op[data[0]].type;
		break;
	}

	if (type & Z80_OP8) {
		*size_prefix = 1;
	} else if (type & Z80_OP16) {
		*size_prefix = 2;
	} else if (type & Z80_OP24) {
		*size_prefix = 3;
	}
	if (type & Z80_ARG16) {
		*size = *size_prefix + 2;
	} else if (type & Z80_ARG8) {
		*size = *size_prefix + 1;
	} else {
		*size = *size_prefix;
	}
}

char *z80dis(const ut8 *buf, int len, ut64 addr) {
	int op_size = 0, op_size_prefix = 0;
	z80_op_size (buf, len, &op_size, &op_size_prefix);
	if (op_size < 1 || op_size > len) {
		return NULL;
	}
	const z80_opcode *z_op = z80_op;
	r_strf_buffer (64);
	const char *buf_asm = "invalid";
	switch (z_op[buf[0]].type) {
	case Z80_OP8:
		buf_asm = r_strf ("%s", z_op[buf[0]].name);
		break;
	case Z80_OP8 ^ Z80_ARG8:
		if (buf[0] == 0x10 || buf[0] == 0x18 || (buf[0] & 0xe7) == 0x20) {
			buf_asm = r_strf (z_op[buf[0]].name, (ut16)(addr + 2 + (st8)buf[1]));
		} else {
			buf_asm = r_strf (z_op[buf[0]].name, buf[1]);
		}
		break;
	case Z80_OP8 ^ Z80_ARG16:
		buf_asm = r_strf (z_op[buf[0]].name, buf[1] + (buf[2] << 8));
		break;
	case Z80_OP16:
		{
			const char **cb_tab = (const char **)z_op[buf[0]].op_moar;
			buf_asm = r_strf ("%s", cb_tab[buf[1]]);
		}
		break;
	case Z80_OP_UNK ^ Z80_ENC1:
		z_op = (const z80_opcode *)z_op[buf[0]].op_moar;
		{
			const ut8 res = z80_ed_branch_index_res (buf[1]);
			if (z_op[res].type == Z80_OP16) {
				buf_asm = r_strf ("%s", z_op[res].name);
			}
			if (z_op[res].type == (Z80_OP16 ^ Z80_ARG16)) {
				buf_asm = r_strf (z_op[res].name, buf[2] + (buf[3] << 8));
			}
		}
		break;
	case Z80_OP_UNK ^ Z80_ENC0:
		z_op = (const z80_opcode *)z_op[buf[0]].op_moar;
		{
			const ut8 res = z80_fddd_branch_index_res (buf[1]);
			const int type = z_op[res].type;
			const char *format = z_op[res].name;
			switch (type) {
			case Z80_OP16:
				buf_asm = r_strf ("%s", format);
				break;
			case Z80_OP16 ^ Z80_ARG16:
				buf_asm = r_strf (format, buf[2] + (buf[3] << 8));
				break;
			case Z80_OP24 ^ Z80_ARG8: {
				const char **cb_tab = (const char **)z_op[res].op_moar;
				format = cb_tab[z80_op_24_branch_index_res (buf[3])];
			}
			// fall through
			case Z80_OP16 ^ Z80_ARG8:
			case Z80_OP16 ^ Z80_ARG8 ^ Z80_ARG16: {
				const bool negative = buf[2] > ST8_MAX && strchr (format, '+');
				const unsigned magnitude = negative? 0x100 - buf[2]: buf[2];
				const unsigned immediate = type == (Z80_OP16 ^ Z80_ARG8 ^ Z80_ARG16)? buf[3]: 0;
				char *mnemonic = r_strf (format, magnitude, immediate);
				char *sign = negative? strchr (mnemonic, '+'): NULL;
				if (sign) {
					*sign = '-';
				}
				buf_asm = mnemonic;
				break;
			}
			default:
				break;
			}
		}
		break;
	}
	if (!strcmp (buf_asm, "invalid")) {
		return NULL;
	}
	return strdup (buf_asm);
}
