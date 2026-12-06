/* radare2 - LGPL - Copyright 2011-2026 - pancake */

#include <r_arch.h>

static size_t countChar(const ut8 *buf, int len, ut8 ch) {
	size_t i;
	for (i = 0; i < len; i++) {
		if (buf[i] != ch) {
			break;
		}
	}
	return i;
}

static int getid(char ch) {
	const char *const keys = "[]<>+-,.";
	const char *const cidx = strchr (keys, ch);
	return cidx? cidx - keys + 1: 0;
}

/* Bytes that fold into one counted instruction: the pointer and cell arithmetic and the nops.
 * Brackets, I/O and traps stay one byte each, so every one of them keeps its own ESIL. */
static size_t run_length(const ut8 *buf, int len) {
	switch (*buf) {
	case '[':
	case ']':
	case ',':
	case '.':
	case 0x00:
	case 0xff:
		return 1;
	}
	return countChar (buf, len, *buf);
}

static int disassemble(RAnalOp *op, const ut8 *buf, int len) {
	const size_t rep = run_length (buf, len);
	const char *buf_asm = "invalid";
	switch (*buf) {
	case '[':
		buf_asm = "while [ptr]";
		break;
	case ']':
		buf_asm = "loop";
		break;
	case '>':
		buf_asm = (rep > 1)? "add ptr": "inc ptr";
		break;
	case '<':
		buf_asm = (rep > 1)? "sub ptr": "dec ptr";
		break;
	case '+':
		buf_asm = (rep > 1)? "add [ptr]": "inc [ptr]";
		break;
	case '-':
		buf_asm = (rep > 1)? "sub [ptr]": "dec [ptr]";
		break;
	case ',':
		buf_asm = "in [ptr]";
		break;
	case '.':
		buf_asm = "out [ptr]";
		break;
	case 0xff:
	case 0x00:
		buf_asm = "trap";
		break;
	default:
		buf_asm = "nop";
		break;
	}

	char buf_asm_local[256];
	if (rep > 1) {
		/* Note: snprintf's source and destination buffers may not overlap. */
		const char *fmt = strchr (buf_asm, ' ')? "%s, %d": "%s %d";
		snprintf (buf_asm_local, sizeof (buf_asm_local), fmt, buf_asm, (int)rep);
		buf_asm = buf_asm_local;
	}
	op->mnemonic = strdup (buf_asm);
	op->size = rep;
	return rep;
}

static void _write_asm(ut8 *outbuf, size_t outbufsz, int value, int n) {
	memset (outbuf, value, R_MIN (n, outbufsz));
}

#define BF_MAX_COUNT 0xffff

/* The repeat count: nothing (one), or a plain decimal number from 1 to BF_MAX_COUNT.
 * Anything else ("-1", "2junk", "0") is an error. */
static bool parse_count(const char *s, int *n) {
	s = r_str_trim_head_ro (s);
	if (!*s) {
		*n = 1;
		return true;
	}
	if (!isdigit ((ut8)*s)) {
		return false;
	}
	char *end = NULL;
	const long v = strtol (s, &end, 10);
	if (v < 1 || v > BF_MAX_COUNT || *r_str_trim_head_ro (end)) {
		return false;
	}
	*n = (int)v;
	return true;
}

static int assemble(const char *buf, ut8 **outbuf) {
	*outbuf = NULL;
	if (buf[0] && buf[1] == ' ') {
		buf += 2;
	}
	buf = r_str_trim_head_ro (buf);
	/* mnemonic, then the optional "ptr" or "[ptr]" operand, then the count after a comma or a space */
	const char *end = buf;
	while (*end && *end != ' ' && *end != ',') {
		end++;
	}
	const size_t mlen = end - buf;
	static const struct {
		const char *name;
		char plain; // byte without the [ptr] operand
		char ref; // byte with it
		bool operand; // takes ptr or [ptr]
	} insns[] = {
		{ "trap", 0x00, 0x00, false },
		{ "nop", 0x90, 0x90, false },
		{ "inc", '>', '+', true },
		{ "add", '>', '+', true },
		{ "dec", '<', '-', true },
		{ "sub", '<', '-', true },
		{ "while", '[', '[', true },
		{ "loop", ']', ']', false },
		{ "in", ',', ',', true },
		{ "out", '.', '.', true },
		{ NULL }
	};
	int i;
	for (i = 0; insns[i].name; i++) {
		if (strlen (insns[i].name) == mlen && !strncmp (buf, insns[i].name, mlen)) {
			break;
		}
	}
	if (!insns[i].name) {
		return 0;
	}
	const char *rest = r_str_trim_head_ro (end);
	bool ref = false;
	if (insns[i].operand) {
		if (r_str_startswith (rest, "[ptr]")) {
			ref = true;
			rest += 5;
		} else if (r_str_startswith (rest, "ptr")) {
			rest += 3;
		} else if (*rest == '[') {
			return 0;
		}
		rest = r_str_trim_head_ro (rest);
	}
	if (*rest == ',') {
		rest++;
	}
	int n = 1;
	if (!parse_count (rest, &n)) {
		return 0;
	}
	*outbuf = malloc (n);
	if (!*outbuf) {
		return 0;
	}
	_write_asm (*outbuf, n, ref? insns[i].ref: insns[i].plain, n);
	return n;
}

#define BUFSIZE_INC 32
static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	int len = op->size;
	if (len < 1) {
		return false;
	}
	ut8 *buf = op->bytes;
	const ut64 addr = op->addr;
	ut64 dst = 0LL;
	if (!op) {
		return 1;
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		(void) disassemble (op, buf, len);
	}
	r_strbuf_init (&op->esil);
	op->size = 1;
	op->id = getid (buf[0]);
	switch (buf[0]) {
	case '[':
		op->type = R_ANAL_OP_TYPE_CJMP;
		// read ahead to find the ] bracket
		op->jump = dst;
		op->fail = addr + 1;
		RArch *a = as->arch;
		RIOReadAt read_at = NULL;
		RBin *bin = R_UNWRAP2 (a, binb.bin);
		ut8 *owned_buf = NULL;
		if (bin && bin->iob.read_at) {
			read_at = bin->iob.read_at;
			owned_buf = malloc (0xff);
			if (owned_buf) {
				const int nread = read_at (bin->iob.io, op->addr, owned_buf, 0xff);
				if (nread > 0) {
					buf = owned_buf;
					len = nread;
				}
			}
		}
		r_strbuf_set (&op->esil, "1,pc,-,brk,=[4],4,brk,+=");
#if 1
		if (len > 1) {
			const ut8 *p = buf + 1;
			int lev = 1, i = 1;
			len--;
			while (i < len && *p) {
				switch (*p) {
				case '[':
					lev++;
					break;
				case ']':
					lev--;
					if (lev < 1) {
						size_t delta = p - buf;
						dst = addr + (size_t)delta + 1;
						op->jump = dst;
						r_strbuf_set (&op->esil, "1,pc,-,brk,=[4],4,brk,+=,");
						goto beach;
					}
					break;
				case 0:
				case 0xff:
					op->type = R_ANAL_OP_TYPE_ILL;
					goto beach;
				}
				if (read_at && i == len - 1) {
#if 0
					// XXX unnecessary just break
					int new_buf_len = len + 1 + BUFSIZE_INC;
					ut8 *new_buf = calloc (new_buf_len, 1);
					if (new_buf) {
						free (buf);
						memcpy (new_buf, op->bytes, new_buf_len);
						buf = new_buf;
						read_at (bin->iob.io, op->addr + i, buf + i, 0xff);
						p = buf + i;
						len += BUFSIZE_INC;
					}
#else
					break;
#endif
				}
				p++;
				i++;
			}
		}
beach:
		free (owned_buf);
#endif
		break;
	case ']':
		op->type = R_ANAL_OP_TYPE_UJMP;
		r_strbuf_set (&op->esil, "4,brk,-=,ptr,[1],?{,brk,[4],pc,=,}");
		break;
	case '>':
		op->type = R_ANAL_OP_TYPE_ADD;
		op->size = countChar (buf, len, '>');
		r_strbuf_setf (&op->esil, "%d,ptr,+=", op->size);
		break;
	case '<':
		op->type = R_ANAL_OP_TYPE_SUB;
		op->size = countChar (buf, len, '<');
		r_strbuf_setf (&op->esil, "%d,ptr,-=", op->size);
		break;
	case '+':
		op->size = countChar (buf, len, '+');
		op->type = R_ANAL_OP_TYPE_ADD;
		r_strbuf_setf (&op->esil, "%d,ptr,+=[1]", op->size);
		break;
	case '-':
		op->type = R_ANAL_OP_TYPE_SUB;
		op->size = countChar (buf, len, '-');
		r_strbuf_setf (&op->esil, "%d,ptr,-=[1]", op->size);
		break;
	case '.':
		// print element in stack to screen
		op->type = R_ANAL_OP_TYPE_STORE;
		r_strbuf_set (&op->esil, "ptr,[1],scr,=[1],1,scr,+=");
		break;
	case ',':
		op->type = R_ANAL_OP_TYPE_LOAD;
		r_strbuf_set (&op->esil, "kbd,[1],ptr,=[1],1,kbd,+=");
		break;
	case 0x00:
	case 0xff:
		op->type = R_ANAL_OP_TYPE_TRAP;
		break;
	default:
		// a run of the same nop byte is one instruction, sized like the disassembly says
		op->type = R_ANAL_OP_TYPE_NOP;
		op->size = run_length (buf, len);
		r_strbuf_set (&op->esil, ",");
		break;
	}
	return op->size;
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
