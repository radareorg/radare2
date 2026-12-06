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
	{ "syscall", 'R', 0, 12, 0 },
	{ "break", 'R', 0, 13, 0 },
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
	{ NULL }
};

static int mips_r(ut8 *b, int op, int rs, int rt, int rd, int sa, int fun) {
//^this will keep the below mips_r fuctions working
// diff instructions use a diff arg order (add is rd, rs, rt - sll is rd, rt, sa - sllv is rd, rt, rs
//static int mips_r (ut8 *b, int op, int rd, int rs, int rt, int sa, int fun) {
	if (rs < 0 || rt < 0 || rd < 0 || sa < 0) {
		return -1;
	}
	// every field is 5 bits wide: a shift amount of 32 would otherwise spill into rd
	if (rs > 31 || rt > 31 || rd > 31 || sa > 31) {
		return -1;
	}
	b[3] = ((op << 2) & 0xfc) | ((rs >> 3) & 3); // 2
	b[2] = (rs << 5) | (rt & 0x1f); // 1
	b[1] = ((rd << 3) & 0xff) | (sa >> 2); // 0
	b[0] = (fun & 0x3f) | ((sa & 3) << 6);
	return 4;
}

static int mips_i(ut8 *b, int op, int rs, int rt, st64 imm64, int is_branch, ut64 pc, int bits) {
	int imm = (int)imm64;
	if (rs < 0 || rt < 0 || rs > 31 || rt > 31) {
		return -1;
	}
	if (is_branch) {
		// the offset counts instructions from the one after the branch, keep the full width target
		const ut64 mask = bits == 64? UT64_MAX: 0xffffffffULL;
		if ((ut64)imm64 & ~mask) {
			return -1;
		}
		const st64 delta = (st64)(((ut64)imm64 - (pc + 4)) & mask);
		const st64 sdelta = bits == 64? delta: (st64)(st32)delta;
		if (sdelta % 4 || sdelta < -0x20000 || sdelta > 0x1fffc) {
			// misaligned or out of range
			return -1;
		}
		imm = (int)(sdelta / 4);
	}
	b[3] = ((op << 2) & 0xfc) | ((rs >> 3) & 3);
	b[2] = (rs << 5) | (rt);
	b[1] = (imm >> 8)  & 0xff;
	b[0] = imm & 0xff;
	return 4;
}

static int mips_j(ut8 *b, int op, st64 target, ut64 pc, int bits) {
	// the target is a word address inside the 256MB region of the delay slot
	const ut64 mask = bits == 64? UT64_MAX: 0xffffffffULL;
	const ut64 addr64 = (ut64)target;
	if (target < 0 && bits != 64) {
		return -1;
	}
	if ((addr64 & ~mask) || (addr64 & 3) || (addr64 & ~0x0fffffffULL) != (((pc + 4) & mask) & ~0x0fffffffULL)) {
		return -1;
	}
	const int addr = (int)((addr64 & 0x0fffffffULL) / 4);
	b[3] = ((op << 2) & 0xfc) | ((addr >> 24) & 3);
	b[2] = (addr >> 16) & 0xff;
	b[1] = (addr >> 8)  & 0xff;
	b[0] = addr & 0xff;
	return 4;
}

static int getreg(const char *p);

// numeric operand at full width, register names still resolve like getreg()
static st64 getval(const char *p) {
	if (p && (isdigit ((ut8)*p) || (*p == '-' && p[1]))) {
		if (*p == '-') {
			return -(st64)r_num_get (NULL, p + 1);
		}
		return (st64)r_num_get (NULL, p);
	}
	return getreg (p);
}

static int getreg(const char *p) {
	int n;
	if (!p || !*p) {
		R_LOG_ERROR ("Missing argument");
		return -1;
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

R_IPI int mips_assemble(const char *str, ut64 pc, ut8 *out, int bits) {
	int i, hasp;
	char w0[32], w1[32], w2[32], w3[32];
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
				}
				if (hasp) {
					char tmp[32];
					strcpy (tmp, w2);
					strcpy (w2, w3);
					strcpy (w3, tmp);
				}
				switch (ops[i].type) {
				case 'R': {
					// reg order diff per instruction 'group' - ordered to number of likelyhood to call (add > mfhi)
					int op = 0, rs = 0, rt = 0, rd = 0, sa = 0, fn = 0;
					bool invalid = false;
					switch (ops[i].args) {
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
							{
								// check the original value before narrowing it
								const st64 sa64 = getval (w3);
								sa = (sa64 < 0 || sa64 > 31)? -1: (int)sa64;
							}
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
					st64 imm = 0;
					int op = 0, rs = 0, rt = 0, is_branch = ops[i].type == 'B';
					switch (ops[i].args) {
					case 2:
						op = ops[i].n;
						if (is_branch) {
							rs = getreg (w1);
						} else {
							rt = getreg (w1);
						}
						imm = getval (w2);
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
						imm = getval (w3);
						break;
					case -2:
						if (ops[i].n > 0) {
							op = ops[i].n;
							rs = getreg (w1);
							imm = getval (w2);
						} else {
							op = (-1 * ops[i].n);
							rs = getreg (w1);
							rt = ops[i].x;
							imm = getval (w2);
						}
						break;
					case -1:
						if (ops[i].n > 0) {
							op = ops[i].n;
							imm = getval (w1);
						} else {
							op = (-1 * ops[i].n);
							rt = ops[i].x;
							imm = getval (w1);
						}
						break;
					default:
						invalid = true;
						break;
					}
					if (!invalid) {
						free (s);
						return mips_i (out, op, rs, rt, imm, is_branch, pc, bits);
					}
					break;
				}
				case 'J':
					if (ops[i].args == 1) {
						free (s);
						return mips_j (out, ops[i].n, getval (w1), pc, bits);
					}
					break;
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
