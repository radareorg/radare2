/* radare - Copyright 2012-2022 - pancake */

#include <r_util.h>

static const char *const regs[33] = {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
	"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra",
	NULL
};

static struct {
	const char *name;
	int type;
	int args;
	int n;
	int x;
} ops[] = {
	{ "nop", 'N', 0, 0, 0 },
	{ "lui", 'I', 2, 15, 0 },
	{ "sw", 'I', 3, 43, 0 },
	{ "sh", 'I', 3, 41, 0 },
	{ "sb", 'I', 3, 40, 0 },
	{ "lw", 'I', 3, 35, 0 },
	{ "lh", 'I', 3, 33, 0 },
	{ "lb", 'I', 3, 32, 0 },
	{ "lbu", 'I', 3, 36, 0 },
	{ "lhu", 'I', 3, 37, 0 },
	{ "lwl", 'I', 3, 34, 0 },
	{ "lwr", 'I', 3, 38, 0 },
	{ "swl", 'I', 3, 42, 0 },
	{ "swr", 'I', 3, 46, 0 },
	{ "ll", 'I', 3, 48, 0 },
	{ "sc", 'I', 3, 56, 0 },
	{ "lwc1", 'I', 3, 49, 0 },
	{ "lwc2", 'I', 3, 50, 0 },
	{ "ldc1", 'I', 3, 53, 0 },
	{ "ldc2", 'I', 3, 54, 0 },
	{ "swc1", 'I', 3, 57, 0 },
	{ "swc2", 'I', 3, 58, 0 },
	{ "sdc1", 'I', 3, 61, 0 },
	{ "sdc2", 'I', 3, 62, 0 },
	{ "pref", 'I', 3, 51, 0 },
	{ "cache", 'I', 3, 47, 0 },
	{ "slti", 'I', 3, 10, 0 },
	{ "sltiu", 'I', 3, 11, 0 },
	{ "ori", 'I', 3, 13, 0 },
	{ "andi", 'I', 3, 12, 0 },
	{ "xori", 'I', 3, 14, 0 },
	{ "addi", 'I', 3, 8, 0 },
	{ "addiu", 'I', 3, 9, 0 },
	{ "b", 'B', -1, 4, 0 },
	{ "bnez", 'B', 2, 5, 0 },
	{ "beqz", 'B', 2, 4, 0 },
	{ "bal", 'B', -1, -1, 17 },
	{ "bne", 'B', 3, 5, 0 },
	{ "beq", 'B', 3, 4, 0 },
	{ "beql", 'B', 3, 20, 0 },
	{ "bnel", 'B', 3, 21, 0 },
	{ "blezl", 'B', -2, 22, 0 },
	{ "bgtzl", 'B', -2, 23, 0 },
	{ "tgei", 'I', -2, -1, 8 },
	{ "tgeiu", 'I', -2, -1, 9 },
	{ "tlti", 'I', -2, -1, 10 },
	{ "tltiu", 'I', -2, -1, 11 },
	{ "teqi", 'I', -2, -1, 12 },
	{ "tnei", 'I', -2, -1, 14 },
	{ "bltzl", 'B', -2, -1, 2 },
	{ "bgezl", 'B', -2, -1, 3 },
	{ "bltzall", 'B', -2, -1, 18 },
	{ "bgezall", 'B', -2, -1, 19 },
	{ "bgez", 'B', -2, -1, 1 },
	{ "bgezal", 'B', -2, -1, 17 },
	{ "bltzal", 'B', -2, -1, 16 },
	{ "bgtz", 'B', -2, 7, 0 },
	{ "blez", 'B', -2, 6, 0 },
	{ "bltz", 'B', -2, 1, 0 },
	{ "syscall", 'R', -16, 12, 0 },
	{ "break", 'R', -16, 13, 0 },
	{ "nor", 'R', 3, 39, 0 },
	{ "or", 'R', 3, 37, 0 },
	{ "xor", 'R', 3, 38, 0 },
	{ "and", 'R', 3, 36, 0 },
	{ "sll", 'R', -3, 0, 0 },
	{ "sllv", 'R', -3, -4, 0 },
	{ "slt", 'R', 3, 42, 0 },
	{ "sltu", 'R', 3, 43, 0 },
	{ "sra", 'R', -3, 3, 0 },
	{ "srl", 'R', -3, 2, 0 },
	{ "srlv", 'R', -3, -6, 0 },
	{ "srav", 'R', -3, -7, 0 },
	{ "add", 'R', 3, 32, 0 },
	{ "move", 'R', -2, 33, 0 },
	{ "addu", 'R', 3, 33, 0 },
	{ "sub", 'R', 3, 34, 0 },
	{ "subu", 'R', 3, 35, 0 },
	{ "mult", 'R', 2, 24, 0 },
	{ "multu", 'R', 2, 25, 0 },
	{ "div", 'R', 2, 26, 0 },
	{ "divu", 'R', 2, 27, 0 },
	{ "mfhi", 'R', -1, 16, 0 },
	{ "mflo", 'R', -1, 18, 0 },
	{ "mthi", 'R', 1, 17, 0 },
	{ "mtlo", 'R', 1, 19, 0 },
	{ "jalr", 'R', -2, 9, 0 },
	{ "jr", 'R', 1, 8, 0 },
	{ "jal", 'J', 1, 3, 0 },
	{ "jalx", 'J', 1, 29, 0 },
	{ "j", 'J', 1, 2, 0 },
	{ "movz", 'R', 3, 10, 0 },
	{ "movn", 'R', 3, 11, 0 },
	{ "tge", 'R', -20, 48, 0 },
	{ "tgeu", 'R', -20, 49, 0 },
	{ "tlt", 'R', -20, 50, 0 },
	{ "tltu", 'R', -20, 51, 0 },
	{ "teq", 'R', -20, 52, 0 },
	{ "tne", 'R', -20, 54, 0 },
	{ "sync", 'R', -15, 15, 0 },
	{ "rotr", 'R', -17, 2, 0 },
	{ "rotrv", 'R', -18, 6, 0 },
	{ "movf", 'R', -19, 1, 0 },
	{ "movt", 'R', -19, 1, 1 },
	{ "mul", 'T', 3, 2, 0 },
	{ "madd", 'T', 2, 0, 0 },
	{ "maddu", 'T', 2, 1, 0 },
	{ "msub", 'T', 2, 4, 0 },
	{ "msubu", 'T', 2, 5, 0 },
	{ "clz", 'T', -9, 32, 0 },
	{ "clo", 'T', -9, 33, 0 },
	{ "ext", 'U', 4, 0, 0 },
	{ "ins", 'U', 5, 4, 0 },
	{ "wsbh", 'U', -11, 32, 2 },
	{ "seb", 'U', -11, 32, 16 },
	{ "seh", 'U', -11, 32, 24 },
	{ "rdhwr", 'U', -12, 59, 0 },
	{ "ssnop", 'K', 0, 0x40, 0 },
	{ "ehb", 'K', 0, 0xc0, 0 },
	{ "eret", 'K', 0, 0x42000018, 0 },
	{ "deret", 'K', 0, 0x4200001f, 0 },
	{ "mfc0", 'C', 3, 0, 16 },
	{ "mtc0", 'C', 3, 4, 16 },
	{ "mfhc0", 'C', 3, 2, 16 },
	{ "mthc0", 'C', 3, 6, 16 },
	{ "mfc1", 'C', 3, 0, 17 },
	{ "mtc1", 'C', 3, 4, 17 },
	{ "mfhc1", 'C', 3, 3, 17 },
	{ "mthc1", 'C', 3, 7, 17 },
	{ "cfc1", 'C', 3, 2, 17 },
	{ "ctc1", 'C', 3, 6, 17 },
	{ "bc1f", 'G', 9, 0, 17 },
	{ "bc1t", 'G', 9, 1, 17 },
	{ "bc1fl", 'G', 9, 2, 17 },
	{ "bc1tl", 'G', 9, 3, 17 },
	{ "bc2f", 'G', 9, 0, 18 },
	{ "bc2t", 'G', 9, 1, 18 },
	{ "bc2fl", 'G', 9, 2, 18 },
	{ "bc2tl", 'G', 9, 3, 18 },
	{ "bc0f", 'G', 9, 0, 16 },
	{ "bc0t", 'G', 9, 1, 16 },
	{ "bc0fl", 'G', 9, 2, 16 },
	{ "bc0tl", 'G', 9, 3, 16 },
	{ "sdbbp", 'T', -16, 63, 0 },
	{ "add.s", 'F', 3, 0, 16 },
	{ "add.d", 'F', 3, 0, 17 },
	{ "sub.s", 'F', 3, 1, 16 },
	{ "sub.d", 'F', 3, 1, 17 },
	{ "mul.s", 'F', 3, 2, 16 },
	{ "mul.d", 'F', 3, 2, 17 },
	{ "div.s", 'F', 3, 3, 16 },
	{ "div.d", 'F', 3, 3, 17 },
	{ "sqrt.s", 'F', -13, 4, 16 },
	{ "sqrt.d", 'F', -13, 4, 17 },
	{ "abs.s", 'F', -13, 5, 16 },
	{ "abs.d", 'F', -13, 5, 17 },
	{ "mov.s", 'F', -13, 6, 16 },
	{ "mov.d", 'F', -13, 6, 17 },
	{ "neg.s", 'F', -13, 7, 16 },
	{ "neg.d", 'F', -13, 7, 17 },
	{ "trunc.w.s", 'F', -13, 13, 16 },
	{ "trunc.w.d", 'F', -13, 13, 17 },
	{ "round.w.s", 'F', -13, 12, 16 },
	{ "round.w.d", 'F', -13, 12, 17 },
	{ "ceil.w.s", 'F', -13, 14, 16 },
	{ "ceil.w.d", 'F', -13, 14, 17 },
	{ "floor.w.s", 'F', -13, 15, 16 },
	{ "floor.w.d", 'F', -13, 15, 17 },
	{ "cvt.s.d", 'F', -13, 32, 17 },
	{ "cvt.s.w", 'F', -13, 32, 20 },
	{ "cvt.d.s", 'F', -13, 33, 16 },
	{ "cvt.d.w", 'F', -13, 33, 20 },
	{ "cvt.w.d", 'F', -13, 36, 17 },
	{ "cvt.w.s", 'F', -13, 36, 16 },
	{ "c.f.s", 'F', -14, 48, 16 },
	{ "c.f.d", 'F', -14, 48, 17 },
	{ "c.un.s", 'F', -14, 49, 16 },
	{ "c.un.d", 'F', -14, 49, 17 },
	{ "c.eq.s", 'F', -14, 50, 16 },
	{ "c.eq.d", 'F', -14, 50, 17 },
	{ "c.ueq.s", 'F', -14, 51, 16 },
	{ "c.ueq.d", 'F', -14, 51, 17 },
	{ "c.olt.s", 'F', -14, 52, 16 },
	{ "c.olt.d", 'F', -14, 52, 17 },
	{ "c.ult.s", 'F', -14, 53, 16 },
	{ "c.ult.d", 'F', -14, 53, 17 },
	{ "c.ole.s", 'F', -14, 54, 16 },
	{ "c.ole.d", 'F', -14, 54, 17 },
	{ "c.ule.s", 'F', -14, 55, 16 },
	{ "c.ule.d", 'F', -14, 55, 17 },
	{ "c.sf.s", 'F', -14, 56, 16 },
	{ "c.sf.d", 'F', -14, 56, 17 },
	{ "c.ngle.s", 'F', -14, 57, 16 },
	{ "c.ngle.d", 'F', -14, 57, 17 },
	{ "c.seq.s", 'F', -14, 58, 16 },
	{ "c.seq.d", 'F', -14, 58, 17 },
	{ "c.ngl.s", 'F', -14, 59, 16 },
	{ "c.ngl.d", 'F', -14, 59, 17 },
	{ "c.lt.s", 'F', -14, 60, 16 },
	{ "c.lt.d", 'F', -14, 60, 17 },
	{ "c.nge.s", 'F', -14, 61, 16 },
	{ "c.nge.d", 'F', -14, 61, 17 },
	{ "c.le.s", 'F', -14, 62, 16 },
	{ "c.le.d", 'F', -14, 62, 17 },
	{ "c.ngt.s", 'F', -14, 63, 16 },
	{ "c.ngt.d", 'F', -14, 63, 17 },
	{ NULL }
};

// every field of the encoded word has a fixed width, so check the value against
// it before it is shifted into place
static bool mips_field(int v, int bits) {
	return v >= 0 && v <= ((1 << bits) - 1);
}

static int mips_r(ut8 *b, int op, int rs, int rt, int rd, int sa, int fun) {
//^this will keep the below mips_r fuctions working
// diff instructions use a diff arg order (add is rd, rs, rt - sll is rd, rt, sa - sllv is rd, rt, rs
//static int mips_r (ut8 *b, int op, int rd, int rs, int rt, int sa, int fun) {
	if (!mips_field (op, 6) || !mips_field (rs, 5) || !mips_field (rt, 5)
			|| !mips_field (rd, 5) || !mips_field (sa, 5) || !mips_field (fun, 6)) {
		return -1;
	}
	b[3] = ((op << 2) & 0xfc) | ((rs >> 3) & 3); // 2
	b[2] = (rs << 5) | (rt & 0x1f); // 1
	b[1] = ((rd << 3) & 0xff) | (sa >> 2); // 0
	b[0] = (fun & 0x3f) | ((sa & 3) << 6);
	return 4;
}

static int mips_i(ut8 *b, int op, int rs, int rt, int imm, int is_branch, ut64 pc) {
	if (!mips_field (op, 6) || !mips_field (rs, 5) || !mips_field (rt, 5)) {
		return -1;
	}
	// the immediate is a 16-bit field, signed or unsigned depending on the opcode
	if (!is_branch && (imm < -32768 || imm > 65535)) {
		return -1;
	}
	if (is_branch) {
		// the offset counts instructions from the one after the branch
		const st32 delta = (st32)((ut32)imm - (ut32)(pc + 4));
		if (delta % 4 || delta < -0x20000 || delta > 0x1fffc) {
			// misaligned or out of range
			return -1;
		}
		imm = delta / 4;
	}
	b[3] = ((op << 2) & 0xfc) | ((rs >> 3) & 3);
	b[2] = (rs << 5) | (rt);
	b[1] = (imm >> 8)  & 0xff;
	b[0] = imm & 0xff;
	return 4;
}

static int mips_j(ut8 *b, int op, int addr) {
	if (!mips_field (op, 6) || (addr & 3)) {
		return -1;
	}
	addr /= 4;
	b[3] = ((op << 2) & 0xfc) | ((addr >> 24) & 3);
	b[2] = (addr >> 16) & 0xff;
	b[1] = (addr >> 8)  & 0xff;
	b[0] = addr & 0xff;
	return 4;
}

static int getreg(const char *p) {
	int n;
	if (!p || !*p) {
		R_LOG_ERROR ("Missing argument");
		return -1;
	}
	if (p[0] == '$') {
		p++;
	}
	/* check if it's a register */
	for (n = 0; regs[n]; n++) {
		if (!strcmp (p, regs[n])) {
			return n;
		}
	}
	if (!strcmp (p, "fp")) {
		return 30;
	}
	if (!strncmp (p, "cc", 2) && isdigit ((ut8)p[2])) {
		n = (int) r_num_get (NULL, &p[2]);
		if (n >= 0 && n < 8) {
			return n;
		}
		return -1;
	}
	if (!strncmp (p, "fcc", 3) && isdigit ((ut8)p[3])) {
		n = (int) r_num_get (NULL, &p[3]);
		if (n >= 0 && n < 8) {
			return n;
		}
		return -1;
	}
	if (p[0] == 'f' && isdigit ((ut8)p[1])) {
		// coprocessor 1 register
		n = (int) r_num_get (NULL, &p[1]);
		if (n >= 0 && n < 32) {
			return n;
		}
	}
	/* try to convert it into a number */
	if (p[0] == '-') {
		n = (int) r_num_get (NULL, &p[1]);
		n = -n;
	} else {
		n = (int) r_num_get (NULL, p);
	}
	if (n != 0 || p[0] == '0') {
		return n;
	}
	R_LOG_ERROR ("Invalid reg name (%s) at pos %d", p, n);
	return -1;
}

R_IPI int mips_assemble(const char *str, ut64 pc, ut8 *out) {
	int i, hasp;
	char w0[32], w1[32], w2[32], w3[32], w4[32];
	char *s = strdup (str);
	if (!s) {
		return -1;
	}

	r_str_replace_char (s, ',', ' ');
	hasp = r_str_replace_char (s, '(', ' ');
	r_str_replace_char (s, ')', ' ');

	*out = 0;
	*w0 = 0;
	*w1 = 0;
	*w2 = 0;
	*w3 = 0;
	*w4 = 0;

	if (!strncmp (s, "jalr", 4) && !strchr (str, ',')) {
		char opstr[32];
		const char *arg = strchr (s, ' ');
		if (arg) {
			snprintf (opstr, sizeof (opstr), "jalr ra %s", arg + 1);
			free (s);
			s = strdup (opstr);
			if (!s) {
				return -1;
			}
		}
	}

	sscanf (s, "%31s", w0);
	if (*w0) {
		for (i = 0; ops[i].name; i++) {
			if (!strcmp (ops[i].name, w0)) {
				switch (ops[i].args) {
				case 3: sscanf (s, "%31s %31s %31s %31s", w0, w1, w2, w3); break;
				case -3: sscanf (s, "%31s %31s %31s %31s", w0, w1, w2, w3); break;
				case 2: sscanf (s, "%31s %31s %31s", w0, w1, w2); break;
				case -2: sscanf (s, "%31s %31s %31s", w0, w1, w2); break;
				case 1: sscanf (s, "%31s %31s", w0, w1); break;
				case -1: sscanf (s, "%31s %31s", w0, w1); break;
				case 0: sscanf (s, "%31s", w0); break;
				default: sscanf (s, "%31s %31s %31s %31s %31s", w0, w1, w2, w3, w4); break;
				}
				if (hasp) {
					char tmp[32];
					strcpy (tmp, w2);
					strcpy (w2, w3);
					strcpy (w3, tmp);
				}
				switch (ops[i].type) {
				case 'T': // SPECIAL2
				case 'U': // SPECIAL3
				case 'R': {
					// reg order diff per instruction 'group' - ordered to number of likelyhood to call (add > mfhi)
					int op = ops[i].type == 'T'? 28: ops[i].type == 'U'? 31: 0;
					int rs = 0, rt = 0, rd = 0, sa = 0, fn = 0;
					bool invalid = false;
					switch (ops[i].args) {
					case 4: // ext rt, rs, pos, size
					case 5: { // ins rt, rs, pos, size
						int pos, size;
						if (!*w3 || !*w4) { // pos and size are both required
							invalid = true;
							break;
						}
						pos = getreg (w3);
						size = getreg (w4);
						if (pos < 0 || pos > 31 || size < 1 || size > 32 - pos) {
							invalid = true;
							break;
						}
						rt = getreg (w1);
						rs = getreg (w2);
						sa = pos;
						rd = ops[i].args == 5? pos + size - 1: size - 1;
						fn = ops[i].n;
						break;
					}
					case -9: // clz rd, rs (rt = rd)
						rs = getreg (w2);
						rd = getreg (w1);
						rt = rd;
						fn = ops[i].n;
						break;
					case -11: // seb/seh/wsbh rd, rt (sa selects the function)
						rt = getreg (w2);
						rd = getreg (w1);
						sa = ops[i].x;
						fn = ops[i].n;
						break;
					case -12: // rdhwr rt, rd
						rt = getreg (w1);
						rd = getreg (w2);
						fn = ops[i].n;
						break;
					case -15: // sync with an optional stype
						sa = *w1? getreg (w1): 0;
						fn = ops[i].n;
						break;
					case -16: { // syscall/sdbbp take a 20 bit code, break two 10 bit halves
						int code;
						if (ops[i].type == 'R' && ops[i].n == 13) { // break
							int hi = *w1? getreg (w1): 0;
							int lo = *w2? getreg (w2): 0;
							if (hi < 0 || hi > 0x3ff || lo < 0 || lo > 0x3ff) {
								invalid = true;
								break;
							}
							code = (hi << 10) | lo;
						} else {
							code = *w1? getreg (w1): 0;
							if (code < 0 || code > 0xfffff) {
								invalid = true;
								break;
							}
						}
						rs = (code >> 15) & 0x1f;
						rt = (code >> 10) & 0x1f;
						rd = (code >> 5) & 0x1f;
						sa = code & 0x1f;
						fn = ops[i].n;
						break;
					}
					case -20: { // traps with an optional 10 bit code
						int code = 0;
						rs = getreg (w1);
						rt = getreg (w2);
						if (*w3) {
							code = getreg (w3);
							if (code < 0 || code > 0x3ff) {
								invalid = true;
								break;
							}
						}
						rd = (code >> 5) & 0x1f;
						sa = code & 0x1f;
						fn = ops[i].n;
						break;
					}
					case -17: // rotr rd, rt, sa (rs = 1)
						rt = getreg (w2);
						rd = getreg (w1);
						sa = getreg (w3);
						rs = 1;
						fn = ops[i].n;
						break;
					case -18: // rotrv rd, rt, rs (sa = 1)
						rs = getreg (w3);
						rt = getreg (w2);
						rd = getreg (w1);
						sa = 1;
						fn = ops[i].n;
						break;
					case -19: { // movf/movt rd, rs, cc
						int cc = getreg (w3);
						if (cc < 0 || cc > 7) {
							invalid = true;
							break;
						}
						rs = getreg (w2);
						rd = getreg (w1);
						rt = (cc << 2) | ops[i].x;
						fn = ops[i].n;
						break;
					}
					case 3:
						rs = getreg (w2);
						rt = getreg (w3);
						rd = getreg (w1);
						fn = ops[i].n;
						break;
					case -3:
						if (ops[i].n > -1) {
							rt = getreg (w2);
							rd = getreg (w1);
							sa = getreg (w3);
							fn = ops[i].n;
						} else {
							rs = getreg (w3);
							rt = getreg (w2);
							rd = getreg (w1);
							fn = (-1 * ops[i].n);
						}
						break;
					case 2:
						rs = getreg (w1);
						rt = getreg (w2);
						fn = ops[i].n;
						break;
					case 1:
						rs = getreg (w1);
						fn = ops[i].n;
						break;
					case -2:
						rs = getreg (w2);
						rd = getreg (w1);
						fn = ops[i].n;
						break;
					case -1:
						rd = getreg (w1);
						fn = ops[i].n;
						break;
					case 0:
						fn = ops[i].n;
						break;
					default:
						invalid = true;
						break;
					}
					if (!invalid) {
						free (s);
						return mips_r (out, op, rs, rt, rd, sa, fn);
					}
					break;
				}
				case 'I':
				case 'B': {
					bool invalid = false;
					int op = 0, rs = 0, rt = 0, imm = 0, is_branch = ops[i].type == 'B';
					switch (ops[i].args) {
					case 2:
						op = ops[i].n;
						if (is_branch) {
							rs = getreg (w1);
						} else {
							rt = getreg (w1);
						}
						imm = getreg (w2);
						break;
					case 3:
						op = ops[i].n;
						if (is_branch) {
							rs = getreg (w1);
							rt = getreg (w2);
						} else {
							rs = getreg (w2);
							rt = getreg (w1);
						}
						imm = getreg (w3);
						break;
					case -2:
						if (ops[i].n > 0) {
							op = ops[i].n;
							rs = getreg (w1);
							imm = getreg (w2);
						} else {
							op = (-1 * ops[i].n);
							rs = getreg (w1);
							rt = ops[i].x;
							imm = getreg (w2);
						}
						break;
					case -1:
						if (ops[i].n > 0) {
							op = ops[i].n;
							imm = getreg (w1);
						} else {
							op = (-1 * ops[i].n);
							rt = ops[i].x;
							imm = getreg (w1);
						}
						break;
					default:
						invalid = true;
						break;
					}
					if (!invalid) {
						free (s);
						return mips_i (out, op, rs, rt, imm, is_branch, pc);
					}
					break;
				}
				case 'J':
					if (ops[i].args == 1) {
						free (s);
						return mips_j (out, ops[i].n, getreg (w1));
					}
					break;
				case 'C': { // moves between gpr and coprocessor registers
					int rt = getreg (w1);
					int rd = getreg (w2);
					int sel = *w3? getreg (w3): 0;
					if (sel < 0 || sel > 7) {
						break;
					}
					free (s);
					/* the coprocessor select lives in bits 2..0 */
					return mips_r (out, ops[i].x, ops[i].n, rt, rd, 0, sel);
				}
				case 'F': { // cop1 arithmetic, fmt in x and funct in n
					int ft = 0, fs = 0, fd = 0;
					bool invalid = false;
					switch (ops[i].args) {
					case 3:
						fd = getreg (w1);
						fs = getreg (w2);
						ft = getreg (w3);
						break;
					case -13:
						fd = getreg (w1);
						fs = getreg (w2);
						break;
					case -14: // c.cond.fmt with an optional leading cc
						if (*w3) {
							fd = getreg (w1); // cc, shifted below
							if (fd < 0 || fd > 7) {
								invalid = true;
								break;
							}
							fs = getreg (w2);
							ft = getreg (w3);
							fd <<= 2;
						} else {
							fs = getreg (w1);
							ft = getreg (w2);
						}
						break;
					default:
						invalid = true;
						break;
					}
					if (!invalid) {
						free (s);
						return mips_r (out, 17, ops[i].x, ft, fs, fd, ops[i].n);
					}
					break;
				}
				case 'G': { // coprocessor branch on a condition code
					int cc = 0;
					const char *addr = w1;
					if (*w2) {
						cc = getreg (w1);
						addr = w2;
					}
					if (cc < 0 || cc > 7) {
						break;
					}
					int rt = (cc << 2) | ops[i].n;
					free (s);
					return mips_i (out, ops[i].x, 8, rt, getreg (addr), 1, pc);
				}
				case 'K': // fixed 32 bit words: eret, deret, ssnop, ehb
					out[3] = (ops[i].n >> 24) & 0xff;
					out[2] = (ops[i].n >> 16) & 0xff;
					out[1] = (ops[i].n >> 8) & 0xff;
					out[0] = ops[i].n & 0xff;
					free (s);
					return 4;
				case 'N': // nop
					memset (out, 0, 4);
					free (s);
					return 4;
				}
				free (s);
				return -1;
			}
		}
	}
	free (s);
	return -1;
}
