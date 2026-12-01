/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_CORE_SWITCH_H
#define R_CORE_SWITCH_H

static inline int core_switch_case_base(RCore *core, ut64 addr) {
	const RVecAnalAddrHintRecord *hints = r_anal_addr_hints_at (core->anal, addr);
	if (hints) {
		const RAnalAddrHintRecord *hint;
		R_VEC_FOREACH (hints, hint) {
			if (hint->type == R_ANAL_ADDR_HINT_TYPE_IMMBASE && hint->immbase) {
				return hint->immbase;
			}
		}
	}
	return r_config_get_i (core->config, "asm.imm.base");
}

static inline char *core_switch_case_format(ut64 value, int base) {
	switch (base) {
	case 1:
		if (value == '\'' || value == '\\') {
			return r_str_newf ("'\\%c'", (int)value);
		}
		if (IS_PRINTABLE (value)) {
			return r_str_newf ("'%c'", (int)value);
		}
		if (value <= UT8_MAX) {
			return r_str_newf ("'\\x%02" PFMT64x "'", value);
		}
		break;
	case 8:
		return r_str_newf ("%#" PFMT64o, value);
	case 11:
		return r_str_newf ("%" PFMT64u, value);
	case 16:
		return r_str_newf ("0x%" PFMT64x, value);
	}
	return r_str_newf ("%" PFMT64d, (st64)value);
}

static inline ut64 core_switch_dispatch_addr(const RAnalSwitchOp *sw) {
	return sw->jump_addr != UT64_MAX? sw->jump_addr: sw->addr;
}

#endif
