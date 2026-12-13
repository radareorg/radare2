/* radare2 - LGPL-3.0-only - Copyright 2026 - pancake */

#include <r_asm.h>
#include <r_lib.h>

#define RAM "ram[(bm << 4) | bl]"
#define INCB "bl = (bl + 1) & 0xf; skip = bl == 8"
#define DECB "bl = (bl - 1) & 0xf; skip = bl == 0xf"
#define PAGE "((cb << 10) | (sp & 0x3c0))"

static const char *pseudo_rules[] = {
	"addc/0/sum = acc + " RAM " + c; acc = sum & 0xf; c = skip = sum >> 4",
	"adx/1/skip = $1 != 0xa && acc + $1 > 0xf; acc = (acc + $1) & 0xf",
	"cend/0/halt ()",
	"coma/0/acc ^= 0xf",
	"comcb/0/cb ^= 1",
	"decb/0/" DECB,
	"exc/1/swap (acc, " RAM "); bm ^= $1",
	"excd/1/swap (acc, " RAM "); bm ^= $1; " DECB,
	"exci/1/swap (acc, " RAM "); bm ^= $1; " INCB,
	"incb/0/" INCB,
	"lax/1/if ((lastop & 0xf0) != 0x20) acc = $1",
	"rc/0/c = 0",
	"rtn/0/return",
	"rtns/0/skip = 1; return",
	"sc/0/c = 1",
	"skip/0/nop ()",
	"ssr/1/sp = (sp & 0x43f) | ($1 << 6)",
	"ta/0/skip = alpha",
	"ta0/0/skip = !acc",
	"tabl/0/skip = acc == bl",
	"tam/0/skip = acc == " RAM,
	"tb/0/skip = beta",
	"tc/0/skip = !c",
	"tg/0/skip = !gamma; gamma = 0",
	"tm/1/skip = !!(" RAM " & (1 << $1))",
	"tr/1/goto (sub ? (pc & ~0x3f) : " PAGE ") | $1",
	"trs/1/if (sub) goto (pc & ~0xff) | (($1 & 0x30) << 2) | ($1 & 0xf); "
		"else call (((lastop & 0xf0) == 0x70) ? " PAGE " : 0) | $1",
	NULL
};

static char *parse(RAsmPluginSession *aps, const char *data) {
	return r_str_pseudo_transform (pseudo_rules, data);
}

RAsmPlugin r_asm_plugin_sm5xx = {
	.meta = {
		.name = "sm5xx",
		.desc = "Sharp SM5xx pseudo syntax",
		.author = "pancake",
		.license = "LGPL-3.0-only",
	},
	.parse = parse,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ASM,
	.data = &r_asm_plugin_sm5xx,
	.version = R2_VERSION,
};
#endif
