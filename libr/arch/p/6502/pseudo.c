/* radare - LGPL - Copyright 2015-2025 - pancake, qnix */

#include <r_lib.h>
#include <r_asm.h>
#include <r_util.h>

static const char *pseudo_rules[] = {
	"lda/1/a = $1",
	"ldx/1/x = $1",
	"ldy/1/y = $1",
	"sta/1/$1 = a",
	"stx/1/$1 = x",
	"sty/1/$1 = y",
	"dec/1/$1--",
	"inc/1/$1++",
	"dex/0/x--",
	"dey/0/y--",
	"inx/0/x++",
	"iny/0/y++",
	"tax/0/x = a",
	"tay/0/y = a",
	"txa/0/a = x",
	"tya/0/a = y",
	"tsx/0/x = sp",
	"txs/0/sp = x",
	"brk/0/break",
	"clc/0/clear_carry",
	"cld/0/clear_decimal",
	"cli/0/clear_interrupt",
	"clv/0/clear_overflow",
	"sec/0/set_carry",
	"sed/0/set_decimal",
	"sei/0/set_interrupt",
	"jsr/1/$1 ()",
	"jmp/1/goto $1",
	"rts/0/return",
	"rti/0/return from interrupt",
	"bne/1/if (!z) goto $1",
	"beq/1/if (z) goto $1",
	"bcc/1/if (!c) goto $1",
	"bcs/1/if (c) goto $1",
	"bpl/1/if (!n) goto $1",
	"bmi/1/if (n) goto $1",
	"bvc/1/if (!v) goto $1",
	"bvs/1/if (v) goto $1",
	"pha/0/push a",
	"pla/0/a = pop()",
	"php/0/push p",
	"plp/0/p = pop()",
	"adc/1/a += $1 + c",
	"sbc/1/a -= $1 + !c",
	"and/1/a &= $1",
	"eor/1/a ^= $1",
	"ora/1/a |= $1",
	"cmp/1/compare(a, $1)",
	"cpx/1/compare(x, $1)",
	"cpy/1/compare(y, $1)",
	"bit/1/z = !(a & $1); n = ($1 >> 7) & 1; v = ($1 >> 6) & 1",
	"asl/1/$1 <<= 1",
	"lsr/1/$1 >>= 1",
	"rol/1/$1 = ($1 << 1) | c",
	"ror/1/$1 = ($1 >> 1) | (c << 7)",
	"nop/1/nop",
	NULL
};

static char *format_operand(const char *mnemonic, char *operand) {
	if (*operand == '#') {
		return r_str_trim_dup (operand + 1);
	}
	if (!r_str_casecmp (operand, "a")) {
		return strdup ("a");
	}
	char *end = *operand == '('? strchr (operand, ')'): NULL;
	if (end) {
		*end = 0;
		char *pointer = operand + 1;
		r_str_trim (pointer);
		char *index = strchr (pointer, ',');
		if (index) {
			*index = 0;
			r_str_trim (pointer);
			return r_str_newf ("[[%s+%s]]", pointer, r_str_trim_head_ro (index + 1));
		}
		const char *suffix = r_str_trim_head_ro (end + 1);
		if (*suffix == ',') {
			return r_str_newf ("[[%s]+%s]", pointer, r_str_trim_head_ro (suffix + 1));
		}
		return r_str_newf ("[%s]", pointer);
	}
	char *index = strchr (operand, ',');
	if (index) {
		*index = 0;
		r_str_trim (operand);
		return r_str_newf ("[%s+%s]", operand, r_str_trim_head_ro (index + 1));
	}
	if (!strcmp (mnemonic, "jmp") || !strcmp (mnemonic, "jsr")
			|| (*mnemonic == 'b' && strcmp (mnemonic, "bit"))) {
		return strdup (operand);
	}
	return r_str_newf ("[%s]", operand);
}

static char *parse(RAsmPluginSession *s, const char *data) {
	if (!data) {
		return NULL;
	}
	char *mnemonic = r_str_trim_dup (data);
	if (!mnemonic) {
		return NULL;
	}
	char *operand = strpbrk (mnemonic, " \t");
	if (!operand) {
		char *out = r_str_pseudo_transform (pseudo_rules, mnemonic);
		free (mnemonic);
		return out;
	}
	*operand = 0;
	r_str_case (mnemonic, false);
	operand++;
	r_str_trim (operand);
	char *formatted = format_operand (mnemonic, operand);
	if (!formatted) {
		free (mnemonic);
		return NULL;
	}
	char *instruction = r_str_newf ("%s %s", mnemonic, formatted);
	char *out = r_str_pseudo_transform (pseudo_rules, instruction);
	if (out && !strcmp (out, instruction)) {
		free (out);
		out = r_str_trim_dup (data);
	}
	free (instruction);
	free (formatted);
	free (mnemonic);
	return out;
}

RAsmPlugin r_asm_plugin_6502 = {
	.meta = {
		.name = "6502",
		.desc = "6502 pseudo syntax",
		.author = "pancake",
		.license = "LGPL-3.0-only",
	},
	.parse = parse,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ASM,
	.data = &r_asm_plugin_6502,
	.version = R2_VERSION};
#endif
