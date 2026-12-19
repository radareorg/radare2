/* radare - LGPL - Copyright 2022 - jmaselbas */

#include "kvx.h"
#include "kvx-reg.h"
#include <stdio.h>
#include <string.h>
#include <r_anal.h>

const opc_t kv3_opc[] = {
#include "kv3.opc"
};
#define KV3_OPC_COUNT R_ARRAY_SIZE(kv3_opc)

static const int immx_to_bundle_issue[] = {
	[IMMX_ISSUE_ALU0] = BUNDLE_ISSUE_ALU0,
	[IMMX_ISSUE_ALU1] = BUNDLE_ISSUE_ALU1,
	[IMMX_ISSUE_MAU] = BUNDLE_ISSUE_MAU,
	[IMMX_ISSUE_LSU] = BUNDLE_ISSUE_LSU,
};

static inline int kvx_steering(ut32 x) {
	return (((x) & 0x60000000) >> 29);
}

static inline int kvx_extension(ut32 x) {
	return (((x) & 0x18000000) >> 27);
}

static inline int kvx_has_parallel_bit(ut32 x) {
	return (((x) & 0x80000000) == 0x80000000);
}

static inline int kvx_is_tca_opcode(ut32 x) {
	unsigned major = ((x)>>24) & 0x1F;
	return (major > 1) && (major < 8);
}

static inline bool kvx_opc_match(const opc_t *opc, insn_t *insn) {
	int i;
	if (opc->len != insn->len) {
		return false;
	}
	for (i = 0; i < insn->len; i++) {
		if ((insn->value[i] & opc->mask[i]) != opc->value[i]) {
			return false;
		}
	}
	return true;
}

bool kvx_bundle_decode(bundle_t *bundle, const ut8 *buf, int len) {
	bool used[KVX_MAX_BUNDLE_ISSUE] = {0};
	int bcu = 0;
	int issue = 0;
	int i;
	for (i = 0; i < KVX_MAX_BUNDLE_WORDS && len >= 4; i++, len -= 4) {
		bool extension = false;
		ut32 word = r_read_le32 (buf + 4 * i);
		switch (kvx_steering (word)) {
		case STEERING_BCU:
			if (i == 0 && !kvx_is_tca_opcode (word)) {
				bcu = 1;
				issue = BUNDLE_ISSUE_BCU;
			} else if ((i == 0 && kvx_is_tca_opcode (word))
				|| (i == 1 && bcu && kvx_is_tca_opcode (word))) {
				issue = BUNDLE_ISSUE_TCA;
			} else {
				issue = immx_to_bundle_issue[kvx_extension (word)];
				extension = true;
			}
			break;
		case STEERING_ALU:
			if (!used[BUNDLE_ISSUE_ALU0]) {
				issue = BUNDLE_ISSUE_ALU0;
			} else if (!used[BUNDLE_ISSUE_ALU1]) {
				issue = BUNDLE_ISSUE_ALU1;
			} else if (!used[BUNDLE_ISSUE_MAU]) {
				issue = BUNDLE_ISSUE_MAU;
			} else if (!used[BUNDLE_ISSUE_LSU]) {
				issue = BUNDLE_ISSUE_LSU;
			} else {
				/* too many ALUs */
				return false;
			}
			break;
		case STEERING_MAU:
			issue = BUNDLE_ISSUE_MAU;
			break;
		case STEERING_LSU:
			issue = BUNDLE_ISSUE_LSU;
			break;
		}

		insn_t *insn = &bundle->issue[issue];
		if (used[issue] != extension || insn->len == KVX_MAX_SYLLABLES) {
			return false;
		}
		used[issue] = true;
		insn->offsets[insn->len] = i * 32;
		insn->value[insn->len++] = word;
		if (!kvx_has_parallel_bit (word)) {
			bundle->size = (i + 1) * 4;
			break;
		}
	}
	if (!bundle->size) {
		return false;
	}
	for (issue = 0; issue < KVX_MAX_BUNDLE_ISSUE; issue++) {
		if (!used[issue]) {
			continue;
		}
		bundle->count++;
		insn_t *insn = &bundle->issue[issue];
		for (i = 0; i < KV3_OPC_COUNT; i++) {
			const opc_t *opc = &kv3_opc[i];
			if (kvx_opc_match (opc, insn)) {
				insn->opc = opc;
				int j;
				for (j = 0; j < KVX_MAX_OPERANDS && opc->decode[j]; j++) {
					opc->decode[j] (&insn->operands[j], insn->value);
					if (insn->operands[j].type != KVX_OPER_TYPE_UNK) {
						insn->count++;
					}
				}
				break;
			}
		}
	}
	return true;
}
