/* radare - LGPL - Copyright 2012-2024 - pancake */

// This file is based on the Z80 analyser and modified for
// the Intel 8080 disassembler by Alexander Demin, 2012.

#include <r_arch.h>
#include "i8080.h"

static char *get_reg_profile (RArchSession *as) {
	const char p[] =
		"=PC	pc\n"
		"=SP	sp\n"
		"=BP	sp\n" // XXX
		"=SN	a\n"
		"=R0	a\n"
		"=A0	a\n"
		"=A1	b\n"
		"=A2	c\n"
		"=A3	d\n"
		"gpr	psw	.16	0	0\n"
		"gpr	flags	.8	0	0\n"
		"gpr	a	.8	1	0\n"
		"gpr	bc	.16	2	0\n"
		"gpr	c	.8	2	0\n"
		"gpr	b	.8	3	0\n"
		"gpr	de	.16	4	0\n"
		"gpr	e	.8	4	0\n"
		"gpr	d	.8	5	0\n"
		"gpr	hl	.16	6	0\n"
		"gpr	l	.8	6	0\n"
		"gpr	h	.8	7	0\n"
		"gpr	sp	.16	8	0\n"
		"gpr	pc	.16	10	0\n"
		"flg	cf	.1	.0	0\n"
		"flg	pf	.1	.2	0\n"
		"flg	hf	.1	.4	0\n"
		"flg	zf	.1	.6	0\n"
		"flg	sf	.1	.7	0\n";
	return strdup (p);
}

static int archinfo (RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 3;
	}
	return 1;
}

const RArchPlugin r_arch_plugin_i8080 = {
	.meta = {
		.name = "i8080",
		.author = "pancake",
		.desc = "Intel 8080",
		.license = "LGPL-3.0-only",
	},
	.arch = "i8080",
	.bits = R_SYS_BITS_PACK1 (16),
	.endian = R_SYS_ENDIAN_LITTLE,
	.decode = &i8080_decode,
	.encode = &i8080_encode,
	.info = archinfo,
	.regs = get_reg_profile
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_i8080,
	.version = R2_VERSION
};
#endif
