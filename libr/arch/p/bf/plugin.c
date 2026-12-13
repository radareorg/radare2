/* radare2 - LGPL - Copyright 2011-2026 - pancake */

#include <r_arch.h>

static int run_length(const ut8 *buf, int len) {
	int size = 1;
	while (size < len && buf[size] == *buf) {
		size++;
	}
	return size;
}

static void _write_asm(ut8 *outbuf, size_t outbufsz, int value, int n) {
	memset (outbuf, value, R_MIN (n, outbufsz));
}

static int assemble(const char *buf, ut8 **outbuf) {
	int n = 0;
	if (buf[0] && buf[1] == ' ') {
		buf += 2;
	}
	const char *arg = strchr (buf, ',');
	const char *ref = strchr (buf, '[');
	if (arg) {
		n = atoi (arg + 1);
	} else {
		n = 1;
	}

	size_t outbufsz = n;
	*outbuf = malloc (outbufsz);
	if (!(*outbuf)) {
		return 0;
	}

	if (r_str_startswith (buf, "trap")) {
		_write_asm (*outbuf, outbufsz, 0xcc, n);
	} else if (r_str_startswith (buf, "nop")) {
		_write_asm (*outbuf, outbufsz, 0x90, n);
	} else if (r_str_startswith (buf, "inc")) {
		char ch = ref? '+': '>';
		n = 1;
		_write_asm (*outbuf, outbufsz, ch, n);
	} else if (r_str_startswith (buf, "dec")) {
		char ch = ref? '-': '<';
		n = 1;
		_write_asm (*outbuf, outbufsz, ch, n);
	} else if (r_str_startswith (buf, "sub")) {
		char ch = ref? '-': '<';
		_write_asm (*outbuf, outbufsz, ch, n);
	} else if (r_str_startswith (buf, "add")) {
		char ch = ref? '+': '>';
		_write_asm (*outbuf, outbufsz, ch, n);
	} else if (r_str_startswith (buf, "while")) {
		n = 1;
		_write_asm (*outbuf, outbufsz, '[', 1);
	} else if (r_str_startswith (buf, "loop")) {
		n = 1;
		_write_asm (*outbuf, outbufsz, ']', 1);
	} else if (r_str_startswith (buf, "in")) {
		_write_asm (*outbuf, outbufsz, ',', n);
	} else if (r_str_startswith (buf, "out")) {
		_write_asm (*outbuf, outbufsz, '.', n);
	} else {
		R_FREE (*outbuf);
		n = 0;
	}
	return n;
}

static ut64 loop_end(RArchSession *as, const RAnalOp *op, int len) {
	const ut8 *buf = op->bytes;
	const int limit = R_MIN (UT16_MAX, UT64_MAX - op->addr);
	ut8 block[256];
	int depth = 1;
	int i = 1;
	int offset;
	for (offset = 1; offset < limit; offset++, i++) {
		if (i == len) {
			RBin *bin = R_UNWRAP2 (as->arch, binb.bin);
			if (!bin || !bin->iob.read_at) {
				break;
			}
			len = bin->iob.read_at (bin->iob.io, op->addr + offset, block, R_MIN (sizeof (block), limit - offset));
			if (len < 1) {
				break;
			}
			buf = block;
			i = 0;
		}
		switch (buf[i]) {
		case '[':
			depth++;
			break;
		case ']':
			depth--;
			if (!depth) {
				return op->addr + offset + 1;
			}
			break;
		case 0:
		case 0xff:
			return UT64_MAX;
		}
	}
	return UT64_MAX;
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	static const ut8 ids[256] = {
		['['] = 1, [']'] = 2, ['<'] = 3, ['>'] = 4,
		['+'] = 5, ['-'] = 6, [','] = 7, ['.'] = 8,
		[0] = 9, [0xff] = 9
	};
	const int len = op->size;
	const ut8 *buf = op->bytes;
	if (len < 1 || !buf) {
		return false;
	}
	const char *name;
	r_strbuf_init (&op->esil);
	op->size = 1;
	op->id = ids[*buf];
	switch (buf[0]) {
	case '[':
		name = "while [ptr]";
		op->jump = loop_end (as, op, len);
		op->fail = op->addr + 1;
		op->type = op->jump == UT64_MAX? R_ANAL_OP_TYPE_UCJMP: R_ANAL_OP_TYPE_CJMP;
		if (op->jump != UT64_MAX) {
			r_strbuf_setf (&op->esil, "ptr,[1],?{,1,pc,-,brk,=[4],4,brk,+=,}{,0x%"PFMT64x",pc,=,}", op->jump);
		}
		break;
	case ']':
		name = "loop";
		op->type = R_ANAL_OP_TYPE_UCJMP;
		op->fail = op->addr + 1;
		r_strbuf_set (&op->esil, "4,brk,-=,ptr,[1],?{,brk,[4],pc,=,}");
		break;
	case '>':
	case '<':
	case '+':
	case '-': {
		const bool add = *buf == '>' || *buf == '+';
		const bool cell = *buf == '+' || *buf == '-';
		op->type = add? R_ANAL_OP_TYPE_ADD: R_ANAL_OP_TYPE_SUB;
		op->size = run_length (buf, len);
		r_strbuf_setf (&op->esil, "%d,ptr,%c=%s", op->size, add? '+': '-', cell? "[1]": "");
		if (mask & R_ARCH_OP_MASK_DISASM) {
			const char *operand = cell? "[ptr]": "ptr";
			if (op->size > 1) {
				op->mnemonic = r_str_newf ("%s %s, %d", add? "add": "sub", operand, op->size);
			} else {
				op->mnemonic = r_str_newf ("%s %s", add? "inc": "dec", operand);
			}
		}
		return true;
	}
	case '.':
		name = "out [ptr]";
		op->type = R_ANAL_OP_TYPE_STORE;
		r_strbuf_set (&op->esil, "ptr,[1],scr,=[1],1,scr,+=");
		break;
	case ',':
		name = "in [ptr]";
		op->type = R_ANAL_OP_TYPE_LOAD;
		r_strbuf_set (&op->esil, "kbd,[1],ptr,=[1],1,kbd,+=");
		break;
	case 0x00:
	case 0xff:
		name = "trap";
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	default:
		name = "nop";
		op->type = R_ANAL_OP_TYPE_NOP;
		op->size = run_length (buf, len);
		r_strbuf_set (&op->esil, ",");
		break;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = op->size > 1? r_str_newf ("%s %d", name, op->size): strdup (name);
	}
	return true;
}

static char *regs(RArchSession *as) {
	if (as->config->bits == 8) {
		return strdup (
		"=PC	pc\n"
		"=BP	brk\n"
		"=SP	ptr\n"
		"=A0	tmp\n"
		"=A1	tmp\n"
		"=A2	tmp\n"
		"=A3	tmp\n"
		"gpr	ptr	.8	0	0\n" // data pointer
		"gpr	pc	.8	4	0\n" // program counter
		"gpr	brk	.8	8	0\n" // brackets
		"gpr	scr	.32	12	0\n" // screen
		"gpr	kbd	.32	16	0\n" // keyboard
		"gpr	tmp	.32	20	0\n" // keyboard
		);
	}
	return strdup (
		"=PC	pc\n"
		"=BP	brk\n"
		"=SP	ptr\n"
		"=A0	ptr\n"
		"=A1	ptr\n"
		"=A2	ptr\n"
		"=A3	ptr\n"
		"gpr	ptr	.32	0	0\n" // data pointer
		"gpr	pc	.32	4	0\n" // program counter
		"gpr	brk	.32	8	0\n" // brackets
		"gpr	scr	.32	12	0\n" // screen
		"gpr	kbd	.32	16	0\n" // keyboard
	);
}

static bool encode(RArchSession *as, RAnalOp *op, RArchEncodeMask mask) {
	ut8 *outbuf = NULL;
	int size = assemble (op->mnemonic, &outbuf);
	free (op->bytes);
	op->bytes = outbuf;
	op->size = size;
	return size > 0;
}

static int archinfo(RArchSession *as, ut32 q) {
	switch (q) {
	case R_ARCH_INFO_WODST:
		return 0;
	case R_ARCH_INFO_ISVM:
		return R_ARCH_INFO_ISVM;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 32;
		// return 32;
	}
	return 1;
}

const RArchPlugin r_arch_plugin_bf = {
	.meta = {
		.name = "bf",
		.desc = "brainfuck",
		.license = "LGPL-3.0-only",
		.author = "pancake"
	},
	.arch = "bf",
	.bits = R_SYS_BITS_PACK (32),
	.endian = R_SYS_ENDIAN_NONE,
	.decode = &decode,
	.encode = &encode,
	.regs = regs,
	.info = &archinfo
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_bf,
	.version = R2_VERSION
};
#endif
