/* radare - GPL - Copyright 2016-2026 - pancake */

#define R_LOG_ORIGIN "arch.stm8"

#include <r_arch.h>
#include "gmtdisas/asm.c"

// cc bits: V 0x80, H 0x10, N 4, Z 2, C 1
static const char *stm8_jump_cond(const char *mn) {
	static const struct {
		const char *name;
		const char *cond;
	} conds[] = {
		{ "jrugt", "3,cc,&,!" }, { "jrule", "3,cc,&" },
		{ "jrnc", "1,cc,&,!" }, { "jrc", "1,cc,&" },
		{ "jrne", "2,cc,&,!" }, { "jreq", "2,cc,&" },
		{ "jrnv", "0x80,cc,&,!" }, { "jrv", "0x80,cc,&" },
		{ "jrpl", "4,cc,&,!" }, { "jrmi", "4,cc,&" },
		{ "jrsgt", "5,cc,>>,cc,^,4,&,2,cc,&,|,!" },
		{ "jrsle", "5,cc,>>,cc,^,4,&,2,cc,&,|" },
		{ "jrsge", "5,cc,>>,cc,^,4,&,!" },
		{ "jrslt", "5,cc,>>,cc,^,4,&" },
		{ "jrnh", "0x10,cc,&,!" }, { "jrh", "0x10,cc,&" },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (conds); i++) {
		const size_t n = strlen (conds[i].name);
		if (!strncmp (mn, conds[i].name, n) && mn[n] == ' ') {
			return conds[i].cond;
		}
	}
	return NULL;
}

static bool stm8_op(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	int len = 0;
	ut64 jump = UT64_MAX;
	op->type = R_ANAL_OP_TYPE_ILL;
	// op->type = R_ANAL_OP_TYPE_NOP;
	op->mnemonic = stm8_disasm (op->addr, op->bytes, op->size, &op->type, &jump, &len);
	if (op->mnemonic) {
		const char *ox = strstr (op->mnemonic, " 0x");
		if (ox) {
			ut64 v = r_num_get (NULL, ox);
			if (v && v != UT64_MAX && v != op->jump) {
				op->val = v;
			}
		}
		ox = strstr (op->mnemonic, "[0x");
		if (ox) {
			ut64 v = r_num_get (NULL, ox + 1);
			if (v != UT64_MAX) {
				// we need to use op->ptr.. but disable icod refs for stm8 only
				op->ptr = v;
				if (op->type == R_ANAL_OP_TYPE_LOAD || op->type == R_ANAL_OP_TYPE_CJMP || r_str_startswith (op->mnemonic, "cp ") || r_str_startswith (op->mnemonic, "cpw ") || r_str_startswith (op->mnemonic, "tnz ") || r_str_startswith (op->mnemonic, "tnzw ") || r_str_startswith (op->mnemonic, "bcp ")) {
					op->direction = R_ANAL_OP_DIR_READ;
				} else if (op->type == R_ANAL_OP_TYPE_STORE || r_str_startswith (op->mnemonic, "clr ") || r_str_startswith (op->mnemonic, "mov ")) {
					op->direction = R_ANAL_OP_DIR_WRITE;
				} else {
					op->direction = R_ANAL_OP_DIR_RW;
				}
			}
		}
	}
	if (jump != UT64_MAX && (op->type == R_ANAL_OP_TYPE_JMP || op->type == R_ANAL_OP_TYPE_CJMP || op->type == R_ANAL_OP_TYPE_CALL || op->type == R_ANAL_OP_TYPE_SWI)) {
		op->jump = jump;
		op->fail = UT64_MAX;
		switch (op->type) {
		case R_ANAL_OP_TYPE_CJMP:
		case R_ANAL_OP_TYPE_CALL:
			op->fail = op->addr + len; // not for non-conditional
			break;
		}
	}
	if (len == 1 && op->bytes[0] == 0x80) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	}
	if (mask & R_ARCH_OP_MASK_ESIL) {
		if ((len == 1 && op->bytes[0] == 0x42)
				|| (len == 2 && op->bytes[0] == 0x90 && op->bytes[1] == 0x42)) {
			const char *index = len == 1? "x": "y";
			r_strbuf_setf (&op->esil, "a,0xff,%s,&,*,%s,=,0xee,cc,&,cc,:=", index, index);
		} else if (len == 1 && op->bytes[0] == 0x80) {
			r_strbuf_set (&op->esil, "1,sp,+,0xffff,&,[1],cc,:=,2,sp,+,0xffff,&,[1],a,="
				",8,3,sp,+,0xffff,&,[1],<<,4,sp,+,0xffff,&,[1],|,x,="
				",8,5,sp,+,0xffff,&,[1],<<,6,sp,+,0xffff,&,[1],|,y,="
				",16,7,sp,+,0xffff,&,[1],<<,8,8,sp,+,0xffff,&,[1],<<,|,9,sp,+,0xffff,&,[1],|,pc,:=,9,sp,+,sp,=");
		} else if (len == 1 && op->bytes[0] == 0x9b) {
			r_strbuf_set (&op->esil, "0x28,cc,|,cc,:=");
		} else if (len == 1 && op->bytes[0] == 0x9a) {
			r_strbuf_set (&op->esil, "0xf7,cc,&,0x20,|,cc,:=");
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_CJMP) {
			const char *cond = stm8_jump_cond (op->mnemonic);
			if (cond) {
				r_strbuf_setf (&op->esil, "%s,?{,0x%"PFMT64x",pc,:=,}", cond, jump);
			}
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_JMP
				&& (r_str_startswith (op->mnemonic, "jra ") || (r_str_startswith (op->mnemonic, "jp ") && op->mnemonic[3] != '['))) {
			r_strbuf_setf (&op->esil, "0x%"PFMT64x",pc,:=", jump);
		} else if (op->mnemonic && jump != UT64_MAX && op->type == R_ANAL_OP_TYPE_CALL
				&& ((r_str_startswith (op->mnemonic, "call ") && op->mnemonic[5] != '[') || r_str_startswith (op->mnemonic, "callr "))) {
			// the return address is pushed low byte first, the stack grows down
			r_strbuf_setf (&op->esil, "pc,sp,=[1],8,pc,>>,1,sp,-,=[1],2,sp,-,sp,:=,0x%"PFMT64x",pc,:=", jump);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "push a") || !strcmp (op->mnemonic, "push cc"))) {
			r_strbuf_setf (&op->esil, "%s,sp,=[1],1,sp,-,sp,:=", op->mnemonic + 5);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "pop a") || !strcmp (op->mnemonic, "pop cc"))) {
			r_strbuf_setf (&op->esil, "1,sp,+,sp,:=,sp,[1],%s,=", op->mnemonic + 4);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "pushw x") || !strcmp (op->mnemonic, "pushw y"))) {
			const char r = op->mnemonic[6];
			r_strbuf_setf (&op->esil, "%cl,sp,=[1],%ch,1,sp,-,=[1],2,sp,-,sp,:=", r, r);
		} else if (op->mnemonic && (!strcmp (op->mnemonic, "popw x") || !strcmp (op->mnemonic, "popw y"))) {
			r_strbuf_setf (&op->esil, "2,sp,+,[1],8,1,sp,+,[1],<<,|,%c,=,2,sp,+,sp,:=", op->mnemonic[5]);
		} else if (len == 1 && op->bytes[0] == 0x81) {
			r_strbuf_set (&op->esil, "2,sp,+,[1],8,1,sp,+,[1],<<,|,pc,:=,2,sp,+,sp,:=");
		}
	}
	op->size = len;
	return op->size;
}

static char *regs(RArchSession *as) {
	const char *const p =
	"=PC	pc\n"
	"=SP	sp\n"
	"=SN	x\n"
	"=A0	x\n"
	"=A1	y\n"
	"=A2	a\n"
	"=R0	a\n"
	"gpr	pc	.24	0	0\n"
	"gpr	sp	.16	8	0\n"
	"gpr	x	.16	16	0\n"
	"gpr	y	.16	18	0\n"
	"gpr	a	.8	20	0\n"
	"gpr	xh	.8	17	0\n"
	"gpr	xl	.8	16	0\n"
	"gpr	yh	.8	19	0\n"
	"gpr	yl	.8	18	0\n"
	"gpr	cc	.8	21	0\n"
	;
	return strdup (p);
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 0;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 5;
	case R_ARCH_INFO_MINOP_SIZE:
		return 1;
	}
	return 1; /* :D */
}

const RArchPlugin r_arch_plugin_stm8 = {
	.meta = {
		.name = "stm8",
		.desc = "STMicroelectronics 8-bit microcontroller unit",
		.author = "pancake",
		.license = "GPL-3.0-only",
	},
	.arch = "stm8",
	.endian = R_SYS_ENDIAN_LITTLE,
	.bits = R_SYS_BITS_PACK2 (8, 16),
	.info = archinfo,
	.decode = &stm8_op,
	.regs = &regs,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_stm8,
	.version = R2_VERSION
};
#endif
