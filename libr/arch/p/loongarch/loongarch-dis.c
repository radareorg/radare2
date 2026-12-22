/* radare - LGPL - Copyright 2021-2022 - junchao82@qq.com;zhaojunchao@loongson.cn love lanhy*/

#include <r_util.h>
#include "loongarch-private.h"
#include "../../include/disas-asm.h"

#define INSNLEN 4

static const struct loongarch_opcode * get_loongarch_opcode_by_binfmt (insn_t insn) {
	const struct loongarch_opcode *it;
	struct loongarch_ase *ase;
	size_t i;
	for (ase = loongarch_ASEs; ase->enabled; ase++) {
		if (!*ase->enabled || (ase->include && !*ase->include) || (ase->exclude && *ase->exclude)) {
			continue;
		}
		if (!ase->opc_htab_inited) {
			for (it = ase->opcodes; it->mask; it++) {
				if (!ase->opc_htab[LARCH_INSN_OPC (it->match)] && !it->macro) {
					ase->opc_htab[LARCH_INSN_OPC (it->match)] = it;
				}
			}
			for (i = 0; i < 16; i++) {
				if (!ase->opc_htab[i]) {
					ase->opc_htab[i] = it;
				}
			}
			ase->opc_htab_inited = 1;
		}

		it = ase->opc_htab[LARCH_INSN_OPC(insn)];
		for (; it->name; it++) {
			if ((insn & it->mask) == it->match
					&& it->mask
					&& !(it->include && !*it->include)
					&& !(it->exclude && *it->exclude)) {
				return it;
			}
		}
	}
	return NULL;
}

typedef struct print_state_t {
	struct disassemble_info *info;
	insn_t insn;
	bool need_comma;
} PrintState;

static st32 dis_one_arg(char kind, char sub, const char *field, const char *arg, void *user) {
	if (!kind) {
		return 0;
	}
	PrintState *state = user;
	struct disassemble_info *info = state->info;
	const char *sep = state->need_comma? ", ": "  ";
	state->need_comma = true;
	const st32 value = loongarch_decode_imm (field, state->insn, kind == 's');
	const char *name;
	switch (kind) {
	case 'r':
		name = loongarch_r_lp64_name[value];
		break;
	case 'f':
		name = loongarch_f_normal_name[value];
		break;
	case 'c':
		name = sub == 'r'? loongarch_cr_normal_name[value]: loongarch_c_normal_name[value];
		break;
	case 'v':
		name = loongarch_v_normal_name[value];
		break;
	case 'x':
		name = loongarch_x_normal_name[value];
		break;
	case 'u':
		info->fprintf_func (info->stream, "%s0x%x", sep, value);
		return 0;
	case 's':
		if (value) {
			info->fprintf_func (info->stream, "%s%s0x%x", sep, value < 0? "-": "", abs (value));
		} else {
			info->fprintf_func (info->stream, "%s0", sep);
		}
		if (sub == 'b') {
			info->insn_type = dis_branch;
			info->target += value;
		}
		return 0;
	default:
		return 0;
	}
	info->fprintf_func (info->stream, "%s%s", sep, name);
	return 0;
}

int print_insn_loongarch(bfd_vma memaddr, struct disassemble_info *info) {
	bfd_byte buffer[INSNLEN];
	int status = info->read_memory_func (memaddr, buffer, INSNLEN, info);
	if (status) {
		info->memory_error_func (status, memaddr, info);
		return -1;
	}
	const insn_t insn = r_read_le32 (buffer);
	const struct loongarch_opcode *opc = get_loongarch_opcode_by_binfmt (insn);
	if (!opc) {
		info->insn_type = dis_noninsn;
		info->fprintf_func (info->stream, "0x%08x", insn);
		return INSNLEN;
	}

	info->bytes_per_line = INSNLEN;
	info->bytes_per_chunk = INSNLEN;
	info->display_endian = info->endian;
	info->insn_info_valid = 1;
	info->branch_delay_insns = 0;
	info->data_size = 0;
	info->insn_type = dis_nonbranch;
	info->target = 0;
	info->target2 = 0;
	info->fprintf_func (info->stream, "%s", opc->name);
	PrintState state = { .info = info, .insn = insn };
	loongarch_foreach_args (opc->format, NULL, dis_one_arg, &state);
	if (info->insn_type == dis_branch) {
		info->fprintf_func (info->stream, " #");
	}
	return INSNLEN;
}
