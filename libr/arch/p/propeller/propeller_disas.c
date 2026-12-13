#include <r_types.h>
#include <r_util.h>

#include "propeller_disas.h"

static const char *const instrs[64] = {
	[PROP_ABS]		= "abs",
	[PROP_ABSNEG]	= "absneg",
	[PROP_ADD]		= "add",
	[PROP_ADDABS]	= "addabs",
	[PROP_ADDS]		= "adds",
	[PROP_ADDSX]	= "addsx",
	[PROP_ADDX]		= "addx",
	[PROP_AND]		= "and", // or TEST
	[PROP_ANDN]		= "andn", // or TESTN
	[PROP_JMP]		= "jmp",
	[PROP_CMP]		= "cmp",
	[PROP_CMPS]		= "cmps",
	[PROP_CMPSUB]	= "cmpsub",
	[PROP_CMPSX]	= "cmpsx",
	[PROP_CMPX]		= "cmpx",
	[PROP_DJNZ]		= "djnz",
	[PROP_HUBOP]	= "hubop",
	[PROP_MOV]		= "mov",
	[PROP_MAX]		= "max",
	[PROP_MAXS]		= "maxs",
	[PROP_MIN]		= "min",
	[PROP_MINS]		= "mins",
	[PROP_MOVD]		= "movd",
	[PROP_MOVI]		= "movi",
	[PROP_MOVS]		= "movs",
	[PROP_MUXC]		= "muxc",
	[PROP_MUXNC]	= "muxnc",
	[PROP_MUXNZ]	= "muxnz",
	[PROP_MUXZ]		= "muxz",
	[PROP_NEG]		= "neg",
	[PROP_NEGC]		= "negc",
	[PROP_NEGNC]	= "negnc",
	[PROP_NEGNZ]	= "negnz",
	[PROP_NEGZ]		= "negz",
	[PROP_OR]		= "or",
	[PROP_RCL]		= "rcl",
	[PROP_RCR]		= "rcr",
	[PROP_RDBYTE]	= "rdbyte",
	[PROP_RDLONG]	= "rdlong",
	[PROP_RDWORD]	= "rdword",
	[PROP_REV]		= "rev",
	[PROP_ROL]		= "rol",
	[PROP_ROR]		= "ror",
	[PROP_SAR]		= "sar",
	[PROP_SHL]		= "shl",
	[PROP_SHR]		= "shr",
	[PROP_SUBABS]	= "subabs",
	[PROP_SUBS]		= "subs",
	[PROP_SUBSX]	= "subsx",
	[PROP_SUMC]		= "sumc",
	[PROP_SUMNC]	= "sumnc",
	[PROP_SUMNZ]	= "sumnz",
	[PROP_SUMZ]		= "sumz",
	[PROP_TJNZ]		= "tjnz",
	[PROP_TJZ]		= "tjz",
	[PROP_WAITCNT]	= "waitcnt",
	[PROP_WAITPEQ]	= "waitpeq",
	[PROP_WAITPNE]	= "waitpne",
	[PROP_WAITVID]	= "waitvid",
	[PROP_XOR]		= "xor",
};

static const char *const ext_instrs[] = {
	[PROP_CLKSET]	= "clkset",
	[PROP_COGID]	= "cogid",
	[PROP_COGINIT]	= "coginit",
	[PROP_COGSTOP]	= "cogstop",
	[PROP_LOCKCLR]	= "lockclr",
	[PROP_LOCKNEW]	= "locknew",
	[PROP_LOCKRET]	= "lockret",
	[PROP_LOCKSET]	= "lockset",
};

static const char *const conditions[] = {
	[PROP_IF_ALWAYS]	= "",
	[PROP_IF_NEVER]		= "",
	[PROP_IF_E]			= "if_e",
	[PROP_IF_NE]		= "if_ne",
	[PROP_IF_A]			= "if_a",
	[PROP_IF_B]			= "if_b",
	[PROP_IF_AE]		= "if_ae",
	[PROP_IF_BE]		= "if_be",
	[PROP_IF_C_EQ_Z]	= "if_c_eq_z",
	[PROP_IF_C_NE_Z]	= "if_c_ne_z",
	[PROP_IF_C_AND_Z]	= "if_c_and_z",
	[PROP_IF_C_AND_NZ]	= "if_c_and_nz",
	[PROP_IF_NC_AND_Z]	= "if_nc_and_z",
	[PROP_IF_NZ_OR_NC]	= "if_nc_or_nz",
	[PROP_IF_NZ_OR_C]	= "if_nz_or_c",
	[PROP_IF_Z_OR_NC]	= "if_z_or_nc",
};

static bool is_test_branch(ut16 opcode) {
	return opcode == PROP_DJNZ || opcode == PROP_TJZ || opcode == PROP_TJNZ;
}

bool propeller_decode_command(const ut8 *instr, struct propeller_cmd *cmd) {
	const ut32 word = r_read_be32 (instr);
	cmd->opcode = word >> 26;
	cmd->modifiers = (word >> 22) & 0xf;
	cmd->condition = (word >> 18) & 0xf;
	cmd->dst = (word >> 9) & PROP_COG_WORD_MASK;
	cmd->src = word & PROP_COG_WORD_MASK;
	cmd->prefix = conditions[cmd->condition];
	cmd->operands[0] = 0;
	if (cmd->condition == PROP_IF_NEVER) {
		r_str_cpy (cmd->instr, "nop");
		return true;
	}
	const char *name = instrs[cmd->opcode];
	if (!name) {
		return false;
	}
	const bool immed = cmd->modifiers & PROP_IMMEDIATE;
	const bool writes = cmd->modifiers & PROP_WRITE_RESULT;
	const bool test_branch = is_test_branch (cmd->opcode);
	const bool jump = cmd->opcode == PROP_JMP;
	const char *wz = cmd->modifiers & PROP_WRITE_ZERO? " wz": "";
	const char *wc = cmd->modifiers & PROP_WRITE_CARRY? " wc": "";
	if (jump) {
		if (writes) {
			name = "jmpret";
			snprintf (cmd->operands, sizeof (cmd->operands), "0x%x, %s0x%x%s%s",
				cmd->dst << 2, immed? "#": "", cmd->src << 2, wz, wc);
		} else {
			snprintf (cmd->operands, sizeof (cmd->operands), "%s0x%x%s%s",
				immed? "#": "", cmd->src << 2, wz, wc);
		}
	} else if (cmd->opcode == PROP_HUBOP && immed && cmd->src < 8) {
		name = ext_instrs[PROP_CLKSET + cmd->src];
		snprintf (cmd->operands, sizeof (cmd->operands), "%u", cmd->dst << 2);
	} else {
		if (cmd->opcode == PROP_SUB && writes) {
			name = "sub";
		} else if (cmd->opcode == PROP_SUBX && writes) {
			name = "subx";
		} else if (!writes && cmd->opcode <= PROP_RDLONG) {
			static const char *const stores[] = { "wrbyte", "wrword", "wrlong" };
			name = stores[cmd->opcode];
		}
		const char *result = cmd->opcode == PROP_DJNZ? (writes? "": " nr"): (test_branch && writes? " wr": "");
		if (immed) {
			snprintf (cmd->operands, sizeof (cmd->operands), "0x%x, #%u%s%s%s",
				cmd->dst << 2, cmd->src, result, test_branch? wz: "", test_branch? wc: "");
		} else {
			snprintf (cmd->operands, sizeof (cmd->operands), "0x%x, 0x%x%s%s%s",
				cmd->dst << 2, cmd->src << 2, result, test_branch? wz: "", test_branch? wc: "");
		}
	}
	r_str_cpy (cmd->instr, name);
	return true;
}

static char *next_word(char **text) {
	char *word = *text;
	char *end = strpbrk (word, " \t");
	if (end) {
		*end++ = 0;
		r_str_trim_head (end);
	} else {
		end = word + strlen (word);
	}
	*text = end;
	return word;
}

static bool parse_field(char **text, bool address, ut32 *field) {
	if (!isdigit ((ut8)**text)) {
		return false;
	}
	char *end;
	unsigned long value = strtoul (*text, &end, 0);
	if (address) {
		if (value % PROP_INSN_SIZE) {
			return false;
		}
		value /= PROP_INSN_SIZE;
	}
	if (value > PROP_COG_WORD_MASK) {
		return false;
	}
	*field = value;
	*text = end;
	return true;
}

bool propeller_encode_command(char *text, ut8 *bytes) {
	ut32 condition = PROP_IF_ALWAYS;
	const char *mnemonic = next_word (&text);
	if (r_str_startswith (mnemonic, "if_")) {
		for (condition = 1; condition < PROP_IF_ALWAYS; condition++) {
			if (!strcmp (mnemonic, conditions[condition])) {
				break;
			}
		}
		if (condition == PROP_IF_ALWAYS) {
			return false;
		}
		mnemonic = next_word (&text);
	}
	if (!strcmp (mnemonic, "nop") && condition == PROP_IF_ALWAYS && !*text) {
		r_write_be32 (bytes, 0);
		return true;
	}
	ut32 opcode = PROP_JMP;
	const bool link = !strcmp (mnemonic, "jmpret");
	if (!link && strcmp (mnemonic, instrs[PROP_JMP])) {
		static const ut8 branches[] = { PROP_DJNZ, PROP_TJNZ, PROP_TJZ };
		size_t i;
		for (i = 0; i < R_ARRAY_SIZE (branches); i++) {
			if (!strcmp (mnemonic, instrs[branches[i]])) {
				opcode = branches[i];
				break;
			}
		}
		if (opcode == PROP_JMP) {
			return false;
		}
	}
	const bool jump = opcode == PROP_JMP;
	ut32 dst = 0;
	if (!jump || link) {
		if (!parse_field (&text, true, &dst)) {
			return false;
		}
		r_str_trim_head (text);
		if (*text != ',') {
			return false;
		}
		text++;
		r_str_trim_head (text);
	}
	const bool immed = *text == '#';
	if (immed) {
		text++;
	}
	ut32 src;
	if (!parse_field (&text, jump || !immed, &src) || (*text && !isspace ((ut8)*text))) {
		return false;
	}
	ut32 modifiers = immed? PROP_IMMEDIATE: 0;
	if (link || opcode == PROP_DJNZ) {
		modifiers |= PROP_WRITE_RESULT;
	}
	r_str_trim_head (text);
	while (*text) {
		const char *modifier = next_word (&text);
		if (!strcmp (modifier, "nr") && opcode == PROP_DJNZ && (modifiers & PROP_WRITE_RESULT)) {
			modifiers &= ~PROP_WRITE_RESULT;
		} else if (!strcmp (modifier, "wr") && (opcode == PROP_TJZ || opcode == PROP_TJNZ)
				&& !(modifiers & PROP_WRITE_RESULT)) {
			modifiers |= PROP_WRITE_RESULT;
		} else if (!strcmp (modifier, "wc") && !(modifiers & PROP_WRITE_CARRY)) {
			modifiers |= PROP_WRITE_CARRY;
		} else if (!strcmp (modifier, "wz") && !(modifiers & PROP_WRITE_ZERO)) {
			modifiers |= PROP_WRITE_ZERO;
		} else {
			return false;
		}
	}
	r_write_be32 (bytes, (opcode << 26) | (modifiers << 22) | (condition << 18) | (dst << 9) | src);
	return true;
}
