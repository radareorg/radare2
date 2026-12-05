/* radare - Copyright 2021-2023 - pancake */
// inspired by https://www.csl.cornell.edu/courses/ece5745/handouts/ece5745-tinyrv-isa.txt

#include <r_util.h>

#if 0
// hello world writing into the serial console. that should compile
addi a0, x0, 0x68
li a1, 0x10000000
sb a0,(a1) # 'h'
loop:
j loop
#endif

static const char *const regs[33] = {
	"x0",
	"x1",
	"x2",
	"x3",
	"x4",
	"x5",
	"x6",
	"x7",
	"x8",
	"x9",
	"x10",
	"x11",
	"x12",
	"x13",
	"x14",
	"x15",
	"x16",
	"x17",
	"x18",
	"x19",
	"x20",
	"x21",
	"x22",
	"x23",
	"x24",
	"x25",
	"x26",
	"x27",
	"x28",
	"x29",
	"x30",
	"x31",
	NULL
};

// alias
static const char *const aregs[33] = {
	"zero",
	"ra",
	"sp",
	"gp",
	"tp",
	"t0",
	"t1",
	"t2",
	"s0",
	"s1",
	"a0",
	"a1",
	"a2",
	"a3",
	"a4",
	"a5",
	"a6",
	"a7",
	"s2",
	"s3",
	"s4",
	"s5",
	"s6",
	"s7",
	"s8",
	"s9",
	"s10",
	"s11",
	"t3",
	"t4",
	"t5",
	"t6",
	NULL
};

static const char *const fregs[33] = {
	"ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7",
	"fs0", "fs1",
	"fa0", "fa1", "fa2", "fa3", "fa4", "fa5", "fa6", "fa7",
	"fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11",
	"ft8", "ft9", "ft10", "ft11",
	NULL
};

static struct {
	ut32 op;
	const char *name;
	char type;
	int args;
	int n;
	int x;
} ops[] = {
	{ 0x1, "c.nop", 'N', 0, 0, 0 }, // c.nop
	{ 0x13, "nop", 'N', 0, 0, 0 }, // addi x0, x0, 0 // 13010100 (mov sp, sp)
	{ 0x37, "lui", 'I', 2, 0, 0 }, // lui x0, 33
	// TODO { 0x37, "li", 'I', 2, 0, 0 }, // lui x0, 33
	{ 0x13, "addi", 'I', 3, 0, 0 }, // addi x1, x3, 33
	{ 0x7013, "andi", 'I', 3, 0, 0 }, // andi x1, x3, 33
	{ 0x6013, "ori", 'I', 3, 0, 0 }, // ori x1, x3, 33
	{ 0x4013, "xori", 'I', 3, 0, 0 }, // xori x1, x3, 33
	{ 0x17, "auipc", 'I', 2, 0, 0 }, // auipc t0, 0x0
	{ 0x2013, "slti", 'I', 3, 0, 0 },
	{ 0x3013, "sltiu", 'I', 3, 0, 0 },
	{ 0x1013, "slli", 'H', 3, 0, 0 },
	{ 0x5013, "srli", 'H', 3, 0, 0 },
	{ 0x40005013, "srai", 'H', 3, 0, 0 },
	{ 0x0003, "lb", 'I', 3, 0, 0 },
	{ 0x1003, "lh", 'I', 3, 0, 0 },
	{ 0x2003, "lw", 'I', 3, 0, 0 },
	{ 0x3003, "ld", 'I', 3, 0, 0 },
	{ 0x4003, "lbu", 'I', 3, 0, 0 },
	{ 0x5003, "lhu", 'I', 3, 0, 0 },
	{ 0x6003, "lwu", 'I', 3, 0, 0 },
	{ 0x0023, "sb", 'S', 3, 0, 0 },
	{ 0x1023, "sh", 'S', 3, 0, 0 },
	{ 0x2023, "sw", 'S', 3, 0, 0 },
	{ 0x3023, "sd", 'S', 3, 0, 0 },
	{ 0x1b, "addiw", 'I', 3, 0, 0 },
	{ 0x101b, "slliw", 'H', 3, 0, 0 },
	{ 0x501b, "srliw", 'H', 3, 0, 0 },
	{ 0x4000501b, "sraiw", 'H', 3, 0, 0 },
	{ 0x33, "add", 'X', 3, 0, 0 }, // add rd, rs1, rs2
	{ 0x40000033, "sub", 'X', 3, 0, 0 },
	{ 0x1033, "sll", 'X', 3, 0, 0 },
	{ 0x2033, "slt", 'X', 3, 0, 0 },
	{ 0x3033, "sltu", 'X', 3, 0, 0 },
	{ 0x4033, "xor", 'X', 3, 0, 0 },
	{ 0x5033, "srl", 'X', 3, 0, 0 },
	{ 0x40005033, "sra", 'X', 3, 0, 0 },
	{ 0x6033, "or", 'X', 3, 0, 0 },
	{ 0x7033, "and", 'X', 3, 0, 0 },
	{ 0x2000033, "mul", 'X', 3, 0, 0 },
	{ 0x2001033, "mulh", 'X', 3, 0, 0 },
	{ 0x2002033, "mulhsu", 'X', 3, 0, 0 },
	{ 0x2003033, "mulhu", 'X', 3, 0, 0 },
	{ 0x2004033, "div", 'X', 3, 0, 0 },
	{ 0x2005033, "divu", 'X', 3, 0, 0 },
	{ 0x2006033, "rem", 'X', 3, 0, 0 },
	{ 0x2007033, "remu", 'X', 3, 0, 0 },
	{ 0x3b, "addw", 'X', 3, 0, 0 },
	{ 0x4000003b, "subw", 'X', 3, 0, 0 },
	{ 0x103b, "sllw", 'X', 3, 0, 0 },
	{ 0x503b, "srlw", 'X', 3, 0, 0 },
	{ 0x4000503b, "sraw", 'X', 3, 0, 0 },
	{ 0x200003b, "mulw", 'X', 3, 0, 0 },
	{ 0x200403b, "divw", 'X', 3, 0, 0 },
	{ 0x200503b, "divuw", 'X', 3, 0, 0 },
	{ 0x200603b, "remw", 'X', 3, 0, 0 },
	{ 0x200703b, "remuw", 'X', 3, 0, 0 },
	{ 0x63, "beq", 'B', 3, 0, 0 }, // beq rs1, rs2, target
	{ 0x1063, "bne", 'B', 3, 0, 0 },
	{ 0x4063, "blt", 'B', 3, 0, 0 },
	{ 0x5063, "bge", 'B', 3, 0, 0 },
	{ 0x6063, "bltu", 'B', 3, 0, 0 },
	{ 0x7063, "bgeu", 'B', 3, 0, 0 },
	{ 0x6f, "jal", 'J', 2, 0, 0 }, // jal rd, target or jal target
	{ 0x6f, "j", 'J', 1, 0, 0 }, // jal zero, target
	{ 0x73, "ecall", 'N', 0, 0, 0 },
	{ 0x100073, "ebreak", 'N', 0, 0, 0 },
	{ 0x13, "mv", 'M', 2, 0, 0 }, // addi rd, rs, 0
	{ 0x13, "li", 'L', 2, 0, 0 }, // addi rd, zero, imm
	{ 0x67, "jr", 'R', 3, 0, 0 }, // alias for jalr zero, rX
	{ 0x67, "jalr", 'R', 3, 0, 0 },
	{ 0x20000053, "fsgnj.s", 'X', 3, 0, 0 },
	{ 0x20001053, "fsgnjn.s", 'X', 3, 0, 0 },
	{ 0x20002053, "fsgnjx.s", 'X', 3, 0, 0 },
	{ 0x22000053, "fsgnj.d", 'X', 3, 0, 0 },
	{ 0x22001053, "fsgnjn.d", 'X', 3, 0, 0 },
	{ 0x22002053, "fsgnjx.d", 'X', 3, 0, 0 },
	{ 0x28000053, "fmin.s", 'X', 3, 0, 0 },
	{ 0x28001053, "fmax.s", 'X', 3, 0, 0 },
	{ 0x2a000053, "fmin.d", 'X', 3, 0, 0 },
	{ 0x2a001053, "fmax.d", 'X', 3, 0, 0 },
	{ 0xa0002053, "feq.s", 'X', 3, 0, 0 },
	{ 0xa0001053, "flt.s", 'X', 3, 0, 0 },
	{ 0xa0000053, "fle.s", 'X', 3, 0, 0 },
	{ 0xa2002053, "feq.d", 'X', 3, 0, 0 },
	{ 0xa2001053, "flt.d", 'X', 3, 0, 0 },
	{ 0xa2000053, "fle.d", 'X', 3, 0, 0 },
	{ 0xe0000053, "fmv.x.w", 'M', 2, 0, 0 },
	{ 0xf0000053, "fmv.w.x", 'M', 2, 0, 0 },
	{ 0x0000, "c.addi4spn", '0', 3, 0, 0 },
	{ 0x2000, "c.fld", '1', 3, 0, 0 },
	{ 0x4000, "c.lw", '2', 3, 0, 0 },
	{ 0x6000, "c.flw", '2', 3, 0, 0 },
	{ 0x6000, "c.ld", '1', 3, 0, 0 },
	{ 0xa000, "c.fsd", '5', 3, 0, 0 },
	{ 0xc000, "c.sw", '3', 3, 0, 0 },
	{ 0xe000, "c.fsw", '3', 3, 0, 0 },
	{ 0xe000, "c.sd", '5', 3, 0, 0 },
	{ 0x0001, "c.addi", '7', 2, 0, 0 },
	{ 0x2001, "c.addiw", '7', 2, 0, 0 },
	{ 0x2001, "c.jal", 'j', 1, 0, 0 },
	{ 0x4001, "c.li", '7', 2, 0, 0 },
	{ 0x6001, "c.lui", '8', 2, 0, 0 },
	{ 0x6101, "c.addi16sp", '9', 2, 0, 0 },
	{ 0x8001, "c.srli", 's', -3, 0, 0 },
	{ 0x8401, "c.srai", 's', -3, 0, 0 },
	{ 0x8801, "c.andi", 's', -3, 0, 0 },
	{ 0x8c01, "c.sub", 'c', 2, 0, 0 },
	{ 0x8c21, "c.xor", 'c', 2, 0, 0 },
	{ 0x8c41, "c.or", 'c', 2, 0, 0 },
	{ 0x8c61, "c.and", 'c', 2, 0, 0 },
	{ 0x9c01, "c.subw", 'c', 2, 0, 0 },
	{ 0x9c21, "c.addw", 'c', 2, 0, 0 },
	{ 0xa001, "c.j", 'j', 1, 0, 0 },
	{ 0xc001, "c.beqz", 'b', 2, 0, 0 },
	{ 0xe001, "c.bnez", 'b', 2, 0, 0 },
	{ 0x0002, "c.slli", '7', 2, 0, 0 },
	{ 0x2002, "c.fldsp", 'G', 3, 0, 0 },
	{ 0x4002, "c.lwsp", 'g', 3, 0, 0 },
	{ 0x6002, "c.flwsp", 'g', 3, 0, 0 },
	{ 0x6002, "c.ldsp", 'G', 3, 0, 0 },
	{ 0x8002, "c.jr", 'r', 1, 0, 0 },
	{ 0x8002, "c.mv", 'v', 2, 0, 0 },
	{ 0x9002, "c.ebreak", 'N', 0, 0, 0 },
	{ 0x9002, "c.jalr", 'r', 1, 0, 0 },
	{ 0x9002, "c.add", 'v', 2, 0, 0 },
	{ 0xa002, "c.fsdsp", 'z', 3, 0, 0 },
	{ 0xc002, "c.swsp", 'y', 3, 0, 0 },
	{ 0xe002, "c.fswsp", 'y', 3, 0, 0 },
	{ 0xe002, "c.sdsp", 'z', 3, 0, 0 },
	{ 0 }
};

// lui
static int riscv_ri(ut8 *b, int op, int rt, int imm) {
	if (rt < 0 || rt > 31 || imm < 0 || imm > 0xfffff) {
		return -1;
	}
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= (rt << 7);
	*insn |= ((ut32) (imm & 0xfffff) << 12);
	return 4;
}

static int riscv_rri(ut8 *b, ut32 op, int rs, int rt, int imm) {
	if (rs < 0 || rs > 31 || rt < 0 || rt > 31 || imm < -2048 || imm > 2047) {
		return -1;
	}
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= (rt << 7);
	*insn |= (rs << 15);
	*insn |= ((ut32)imm & 0xfff) << 20;
	return 4;
}

// sw rs2, imm(rs1)
static int riscv_store(ut8 *b, ut32 op, int rs1, int rs2, int imm) {
	if (rs1 < 0 || rs1 > 31 || rs2 < 0 || rs2 > 31 || imm < -2048 || imm > 2047) {
		return -1;
	}
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= ((ut32)imm & 0x1f) << 7;
	*insn |= rs1 << 15;
	*insn |= rs2 << 20;
	*insn |= (((ut32)imm >> 5) & 0x7f) << 25;
	return 4;
}

// add rd, rs1, rs2
static int riscv_rrr(ut8 *b, ut32 op, int rd, int rs1, int rs2) {
	if (rd < 0 || rd > 31 || rs1 < 0 || rs1 > 31 || rs2 < 0 || rs2 > 31) {
		return -1;
	}
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= rd << 7;
	*insn |= rs1 << 15;
	*insn |= rs2 << 20;
	return 4;
}

// beq rs1, rs2, target
static int riscv_branch(ut8 *b, ut32 op, int rs1, int rs2, st64 off) {
	if (rs1 < 0 || rs1 > 31 || rs2 < 0 || rs2 > 31 || off < -4096 || off > 4094 || (off & 1)) {
		return -1;
	}
	const ut32 imm = (ut32)off;
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= ((imm >> 11) & 1) << 7;
	*insn |= ((imm >> 1) & 0xf) << 8;
	*insn |= rs1 << 15;
	*insn |= rs2 << 20;
	*insn |= ((imm >> 5) & 0x3f) << 25;
	*insn |= ((imm >> 12) & 1) << 31;
	return 4;
}

// jal rd, target
static int riscv_jal(ut8 *b, ut32 op, int rd, st64 off) {
	if (rd < 0 || rd > 31 || off < -0x100000 || off > 0xffffe || (off & 1)) {
		return -1;
	}
	const ut32 imm = (ut32)off;
	ut32 *insn = (ut32 *)b;
	*insn |= op;
	*insn |= rd << 7;
	*insn |= ((imm >> 12) & 0xff) << 12;
	*insn |= ((imm >> 11) & 1) << 20;
	*insn |= ((imm >> 1) & 0x3ff) << 21;
	*insn |= ((imm >> 20) & 1) << 31;
	return 4;
}

static int getreg(const char *p) {
	int n;
	if (R_STR_ISEMPTY (p)) {
		R_LOG_ERROR ("Missing argument");
		return -1;
	}
	/* check if it's a register */
	for (n = 0; regs[n]; n++) {
		if (!strcmp (p, regs[n])) {
			return n;
		}
	}
	/* check if it's a register alias */
	for (n = 0; aregs[n]; n++) {
		if (!strcmp (p, aregs[n])) {
			return n;
		}
	}
	/* try to convert it into a number */
	if (p[0] == '-') {
		n = (int)r_num_get (NULL, p + 1);
		n = -n;
	} else {
		n = (int)r_num_get (NULL, p);
	}
	if (n != 0 || p[0] == '0') {
		return n;
	}
	R_LOG_ERROR ("Invalid reg name (%s) at pos %d", p, n);
	return -1;
}

static int getfreg(const char *p) {
	int n;
	if (R_STR_ISEMPTY (p)) {
		return -1;
	}
	if (p[0] == 'f' && isdigit ((ut8)p[1])) {
		n = (int)r_num_get (NULL, p + 1);
		if (n >= 0 && n <= 31) {
			return n;
		}
	}
	for (n = 0; fregs[n]; n++) {
		if (!strcmp (p, fregs[n])) {
			return n;
		}
	}
	R_LOG_ERROR ("Invalid fp reg name (%s)", p);
	return -1;
}

static int riscv_assemble_legacy(const char *str, ut64 pc, int bits, ut8 *out) {
	int i, hasp;
	char w0[32], w1[32], w2[32], w3[32], w4[32], w5[32];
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
	*w5 = 0;
	sscanf (s, "%31s", w0);
	if (*w0) {
		// alias for 'j $$' which is an alias for 'addi pc, pc, -2
		if (!strcmp (w0, "jinf")) {
			out[0] = 0x01;
			out[1] = 0xa0;
			return 2;
		}
		for (i = 0; ops[i].name; i++) {
			if (strcmp (ops[i].name, w0)) {
				continue;
			}
			switch (ops[i].args < 0? -ops[i].args: ops[i].args) {
			case 4: sscanf (s, "%31s %31s %31s %31s %31s %31s", w0, w1, w2, w3, w4, w5); break;
			case 3: sscanf (s, "%31s %31s %31s %31s %31s", w0, w1, w2, w3, w4); break;
			case 2: sscanf (s, "%31s %31s %31s", w0, w1, w2); break;
			case 1: sscanf (s, "%31s %31s", w0, w1); break;
			case 0: sscanf (s, "%31s", w0); break;
			}
			if (ops[i].type == 'R') {
				// jalr rs, jalr rd, rs, jalr rd, imm(rs), jr rs or jr imm(rs)
				const bool jr = !strcmp (w0, "jr");
				const int n = (*w1 != 0) + (*w2 != 0) + (*w3 != 0);
				int rd = jr? 0: 1;
				int rs = -1;
				int imm = 0;
				if (n == 1) {
					rs = getreg (w1);
				} else if (n == 2 && hasp) {
					imm = getreg (w1);
					rs = getreg (w2);
				} else if (n == 2 && !jr) {
					rd = getreg (w1);
					rs = getreg (w2);
				} else if (n == 3 && !jr) {
					rd = getreg (w1);
					rs = getreg (hasp? w3: w2);
					imm = getreg (hasp? w2: w3);
				}
				free (s);
				return riscv_rri (out, ops[i].op, rs, rd, imm);
			}
			if (hasp) {
				char tmp[32];
				strcpy (tmp, w2);
				strcpy (w2, w3);
				strcpy (w3, tmp);
			}
			switch (ops[i].type) {
			case 'I':
				{
					int op = 0, rs = 0, rt = 0, imm = 0;
					switch (ops[i].args) {
					case 2: // lui x0, 33
						rt = getreg (w1);
						imm = getreg (w2);
						free (s);
						return riscv_ri (out, ops[i].op, rt, imm);
					case 3: // addi x1, x2, 3
						rs = getreg (w2);
						rt = getreg (w1);
						imm = getreg (w3);
						free (s);
						return riscv_rri (out, ops[i].op, rs, rt, imm);
					default:
						// invalid
						op = ops[i].op;
						free (s);
						return riscv_ri (out, op, rs, imm);
					}
					break;
				}
			case 'H': // slli rd, rs, shamt
				{
					const int rt = getreg (w1);
					const int rs = getreg (w2);
					const int shamt = getreg (w3);
					free (s);
					if (shamt < 0 || shamt > 63) {
						return -1;
					}
					return riscv_rri (out, ops[i].op, rs, rt, shamt);
				}
			case 'S': // sw rs2, imm(rs1)
				{
					const int rs2 = getreg (w1);
					const int rs1 = getreg (w2);
					const int imm = getreg (w3);
					free (s);
					return riscv_store (out, ops[i].op, rs1, rs2, imm);
				}
			case 'X': // add rd, rs1, rs2
				{
					const int rd = getreg (w1);
					const int rs1 = getreg (w2);
					const int rs2 = getreg (w3);
					free (s);
					return riscv_rrr (out, ops[i].op, rd, rs1, rs2);
				}
			case 'B': // beq rs1, rs2, target
				{
					const int rs1 = getreg (w1);
					const int rs2 = getreg (w2);
					const st64 off = r_num_get (NULL, w3) - pc;
					free (s);
					return riscv_branch (out, ops[i].op, rs1, rs2, off);
				}
			case 'J': // jal rd, target, jal target or j target
				{
					const bool rd_given = *w2 != 0;
					const int rd = rd_given? getreg (w1): ops[i].args == 2? 1: 0;
					const st64 off = r_num_get (NULL, rd_given? w2: w1) - pc;
					free (s);
					return riscv_jal (out, ops[i].op, rd, off);
				}
			case 'M': // mv rd, rs; fmv.w.x fd, rs; fmv.x.w rd, fs
				{
					int rd, rs;
					if (!strcmp (ops[i].name, "fmv.w.x")) {
						rd = getfreg (w1);
						rs = getreg (w2);
					} else if (!strcmp (ops[i].name, "fmv.x.w")) {
						rd = getreg (w1);
						rs = getfreg (w2);
					} else {
						rd = getreg (w1);
						rs = getreg (w2);
					}
					free (s);
					if (rd < 0 || rd > 31 || rs < 0 || rs > 31) {
						return -1;
					}
					return riscv_rri (out, ops[i].op, rs, rd, 0);
				}
			case 'L': // li rd, imm, only the 12-bit immediates a single addi can hold
				{
					const int rd = getreg (w1);
					const int imm = getreg (w2);
					free (s);
					return riscv_rri (out, ops[i].op, 0, rd, imm);
				}
			case 'N': // nop
				memset (out, 0, 4);
				r_write_le32 (out, ops[i].op);
				free (s);
				if (r_str_startswith (ops[i].name, "c.")) {
					return 2;
				}
				return 4;
			case '0': // c.addi4spn rd', sp, nzuimm
				{
					const int rd = getreg (w1) - 8;
					const int imm = getreg (*w3? w3: w2);
					free (s);
					if (rd < 0 || rd > 7 || imm < 4 || imm > 1020 || (imm & 3)) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_ADDI4SPN_IMM ((ut32)imm);
					*insn |= rd << 2;
					return 2;
				}
			case '1': // c.fld rd', uimm(rs1') (double layout, fpdst), c.ld rd', uimm(rs1') (RV64)
			case '2': // c.lw rd', uimm(rs1') (word layout), c.flw rd', uimm(rs1') (RV32, fpdst)
				{
					const bool fp = ops[i].op == 0x2000 || (ops[i].type == '2' && ops[i].op == 0x6000);
					if ((ops[i].type == '1' && ops[i].op == 0x6000 && bits != 64) || \
						(ops[i].type == '2' && ops[i].op == 0x6000 && bits != 32)) {
						free (s);
						return -1; // c.ld is RV64-only, c.flw is RV32-only
					}
					const int rd = (fp? getfreg: getreg) (w1) - 8;
					const int rs1 = getreg (w2) - 8;
					const int imm = getreg (w3);
					free (s);
					const int maximm = ops[i].type == '1'? 248: 124;
					if (rd < 0 || rd > 7 || rs1 < 0 || rs1 > 7 || imm < 0 || imm > maximm || (imm & (ops[i].type == '1'? 7: 3))) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ops[i].type == '1'? ENCODE_RVC_LD_IMM ((ut32)imm): ENCODE_RVC_LW_IMM ((ut32)imm);
					*insn |= rs1 << 7;
					*insn |= rd << 2;
					return 2;
				}
			case '3': // c.sw rs2', uimm(rs1') (word layout), c.fsw (RV32, fpsrc)
			case '5': // c.sd rs2', uimm(rs1') (RV64), c.fsd rs2', uimm(rs1') (fpsrc)
				{
					const bool fp = (ops[i].type == '3' && ops[i].op == 0xe000) || \
						(ops[i].type == '5' && ops[i].op == 0xa000);
					if ((ops[i].type == '3' && ops[i].op == 0xe000 && bits != 32) || \
						(ops[i].type == '5' && ops[i].op == 0xe000 && bits != 64)) {
						free (s);
						return -1; // c.fsw is RV32-only, c.sd is RV64-only
					}
					const int rs2 = (fp? getfreg: getreg) (w1) - 8;
					const int rs1 = getreg (w2) - 8;
					const int imm = getreg (w3);
					free (s);
					const int maximm = ops[i].type == '5'? 248: 124;
					if (rs2 < 0 || rs2 > 7 || rs1 < 0 || rs1 > 7 || imm < 0 || imm > maximm || (imm & (ops[i].type == '5'? 7: 3))) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ops[i].type == '5'? ENCODE_RVC_LD_IMM ((ut32)imm): ENCODE_RVC_LW_IMM ((ut32)imm);
					*insn |= rs1 << 7;
					*insn |= rs2 << 2;
					return 2;
				}
			case '7': // c.addi/c.addiw/c.li/c.slli rd, imm
				{
					if (ops[i].op == 0x2001 && bits != 64) {
						free (s);
						return -1; // c.addiw is RV64-only
					}
					const int rd = getreg (w1);
					const int imm = getreg (w2);
					const int maximm = ops[i].op == 0x0002? 63: 31; // c.slli takes a 6 bit shamt
					free (s);
					if (rd < 0 || rd > 31 || imm < -32 || imm > maximm) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_IMM ((ut32)imm);
					*insn |= rd << 7;
					return 2;
				}
			case '8': // c.lui rd, imm (same convention as lui: imm is the nzimm[17:12] field value)
				{
					const int rd = getreg (w1);
					const int imm = getreg (w2);
					free (s);
					if (rd < 1 || rd > 31 || rd == 2 || !imm || imm < -32 || imm > 31) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_IMM ((ut32)imm);
					*insn |= rd << 7;
					return 2;
				}
			case '9': // c.addi16sp [sp,] imm
				{
					const int imm = getreg (*w2? w2: w1);
					free (s);
					if (!imm || (imm & 0xf) || imm < -512 || imm > 496) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_ADDI16SP_IMM ((ut32)imm);
					return 2;
				}
			case 's': // c.srli/c.srai/c.andi rd', [rd',] shamt (the disassembler prints rd' twice)
				{
					const int rd = getreg (w1) - 8;
					const int imm = getreg (*w3? w3: w2);
					const int maximm = ops[i].op == 0x8801? 31: (bits == 32? 31: 63); // c.andi takes a signed 6 bit immediate
					free (s);
					if (rd < 0 || rd > 7 || imm < -32 || imm > maximm || (ops[i].op != 0x8801 && imm < 0)) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_IMM ((ut32)imm);
					*insn |= rd << 7;
					return 2;
				}
			case 'c': // c.sub/c.xor/c.or/c.and/c.subw/c.addw rd', rs2'
				{
					if ((ops[i].op & 0xfc00) == 0x9c00 && bits != 64) {
						free (s);
						return -1; // c.subw/c.addw are RV64-only
					}
					const int rd = getreg (w1) - 8;
					const int rs2 = getreg (w2) - 8;
					free (s);
					if (rd < 0 || rd > 7 || rs2 < 0 || rs2 > 7) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rs2 << 2;
					return 2;
				}
			case 'j': // c.j/c.jal target
				{
					if (ops[i].op == 0x2001 && bits != 32) {
						free (s);
						return -1; // c.jal is RV32-only
					}
					const st64 off = r_num_get (NULL, w1) - pc;
					free (s);
					if (off < -2048 || off > 2046 || (off & 1)) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_J_IMM ((ut32)off);
					return 2;
				}
			case 'b': // c.beqz/c.bnez rs1', target
				{
					const int rs1 = getreg (w1) - 8;
					const st64 off = r_num_get (NULL, w2) - pc;
					free (s);
					if (rs1 < 0 || rs1 > 7 || off < -256 || off > 254 || (off & 1)) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_B_IMM ((ut32)off);
					*insn |= rs1 << 7;
					return 2;
				}
			case 'r': // c.jr/c.jalr rs1
				{
					const int rs1 = getreg (w1);
					free (s);
					if (rs1 < 1 || rs1 > 31) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= rs1 << 7;
					return 2;
				}
			case 'v': // c.mv/c.add rd, rs2
				{
					const int rd = getreg (w1);
					const int rs2 = getreg (w2);
					free (s);
					if (rd < 1 || rd > 31 || rs2 < 1 || rs2 > 31) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rs2 << 2;
					return 2;
				}
			case 'g': // c.lwsp rd, uimm(sp) (word layout), c.flwsp fd, uimm(sp) (RV32)
			case 'G': // c.ldsp rd, uimm(sp) (RV64), c.fldsp fd, uimm(sp)
				{
					const bool fp = (ops[i].type == 'G' && ops[i].op == 0x2002) || \
						(ops[i].type == 'g' && ops[i].op == 0x6002);
					if ((ops[i].type == 'G' && ops[i].op == 0x6002 && bits != 64) || \
						(ops[i].type == 'g' && ops[i].op == 0x6002 && bits != 32)) {
						free (s);
						return -1; // c.ldsp is RV64-only, c.flwsp is RV32-only
					}
					if (!hasp || strcmp (w2, "sp")) {
						free (s);
						return -1; // the stack pointer base is mandatory
					}
					const int rd = fp? getfreg (w1): getreg (w1);
					const int imm = getreg (w3);
					free (s);
					const int maximm = ops[i].type == 'G'? 504: 252;
					if (rd < (fp? 0: 1) || rd > 31 || imm < 0 || imm > maximm || (imm & (ops[i].type == 'G'? 7: 3))) {
						return -1; // only the integer forms forbid x0/f0 is fine
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ops[i].type == 'G'? ENCODE_RVC_LDSP_IMM ((ut32)imm): ENCODE_RVC_LWSP_IMM ((ut32)imm);
					*insn |= rd << 7;
					return 2;
				}
			case 'y': // c.swsp rs2, uimm(sp) (word layout), c.fswsp (RV32)
			case 'z': // c.sdsp rs2, uimm(sp) (RV64), c.fsdsp
				{
					const bool fp = (ops[i].type == 'z' && ops[i].op == 0xa002) || \
						(ops[i].type == 'y' && ops[i].op == 0xe002);
					if ((ops[i].type == 'z' && ops[i].op == 0xe002 && bits != 64) || \
						(ops[i].type == 'y' && ops[i].op == 0xe002 && bits != 32)) {
						free (s);
						return -1; // c.sdsp is RV64-only, c.fswsp is RV32-only
					}
					if (!hasp || strcmp (w2, "sp")) {
						free (s);
						return -1; // the stack pointer base is mandatory
					}
					const int rs2 = fp? getfreg (w1): getreg (w1);
					const int imm = getreg (w3);
					free (s);
					const int maximm = ops[i].type == 'z'? 504: 252;
					if (rs2 < 0 || rs2 > 31 || imm < 0 || imm > maximm || (imm & (ops[i].type == 'z'? 7: 3))) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ops[i].type == 'z'? ENCODE_RVC_SDSP_IMM ((ut32)imm): ENCODE_RVC_SWSP_IMM ((ut32)imm);
					*insn |= rs2 << 2;
					return 2;
				}
			default:
				R_LOG_ERROR ("Unknown type");
				break;
			}
			free (s);
			return -1;
		}
	}
	free (s);
	return -1;
}

typedef struct {
	const char *name;
	int number;
} RiscvCsrName;

static const RiscvCsrName riscv_csr_names[] = {
#define DECLARE_CSR(name, num) { #name, num },
#undef RISCV_ENCODING_H
#include "./riscv-opc.h"
#undef DECLARE_CSR
	{ NULL, 0 }
};

static const char *riscv_asm_skip_space(const char *p) {
	while (isspace ((ut8)*p)) {
		p++;
	}
	return p;
}

static int riscv_asm_name_index(const char *const *names, size_t count, const char *tok) {
	size_t i;
	for (i = 0; i < count; i++) {
		if (names[i] && !strcmp (names[i], tok)) {
			return (int)i;
		}
	}
	return -1;
}

static int riscv_asm_gpr(const char *tok) {
	int n = riscv_asm_name_index (riscv_gpr_names_abi, NGPR, tok);
	if (n < 0) {
		n = riscv_asm_name_index (riscv_gpr_names_numeric, NGPR, tok);
	}
	return (n < 0 && !strcmp (tok, "fp"))? 8: n;
}

static int riscv_asm_fpr(const char *tok) {
	int n = riscv_asm_name_index (riscv_fpr_names_abi, NFPR, tok);
	return (n < 0)? riscv_asm_name_index (riscv_fpr_names_numeric, NFPR, tok): n;
}

static bool riscv_asm_number(const char *tok, st64 *value) {
	if (isdigit ((ut8)*tok) || ((*tok == '-' || *tok == '+') && isdigit ((ut8)tok[1]))) {
		*value = (st64)r_num_math (NULL, tok);
		return true;
	}
	return false;
}

static bool riscv_asm_in_range(const char *tok, st64 min, st64 max, st64 *value) {
	return riscv_asm_number (tok, value) && *value >= min && *value <= max;
}

static bool riscv_asm_csr(const char *tok, st64 *value) {
	size_t i;
	for (i = 0; riscv_csr_names[i].name; i++) {
		if (!strcmp (riscv_csr_names[i].name, tok)) {
			*value = riscv_csr_names[i].number;
			return true;
		}
	}
	return riscv_asm_in_range (tok, 0, 0xfff, value);
}

static bool riscv_asm_fixed_name(const char *tok, const char *const *names, size_t count, st64 max, st64 *value) {
	const int n = riscv_asm_name_index (names, count, tok);
	if (n >= 0) {
		*value = n;
		return true;
	}
	return riscv_asm_in_range (tok, 0, max, value);
}

// operand letters follow the riscv_opcodes table, see get_riscv_args()
static bool riscv_asm_operand(char kind, const char *tok, ut64 pc, int bits, ut32 *insn) {
	st64 v = 0;
	int reg;
	switch (kind) {
	case 'd':
		reg = riscv_asm_gpr (tok);
		*insn |= (ut32)reg << OP_SH_RD;
		return reg >= 0;
	case 's':
	case 'b':
		reg = riscv_asm_gpr (tok);
		*insn |= (ut32)reg << OP_SH_RS1;
		return reg >= 0;
	case 't':
		reg = riscv_asm_gpr (tok);
		*insn |= (ut32)reg << OP_SH_RS2;
		return reg >= 0;
	case 'z':
		return riscv_asm_gpr (tok) == 0;
	case 'D':
		reg = riscv_asm_fpr (tok);
		*insn |= (ut32)reg << OP_SH_RD;
		return reg >= 0;
	case 'S':
	case 'U':
		reg = riscv_asm_fpr (tok);
		*insn |= (ut32)reg << OP_SH_RS1;
		return reg >= 0;
	case 'T':
		reg = riscv_asm_fpr (tok);
		*insn |= (ut32)reg << OP_SH_RS2;
		return reg >= 0;
	case 'R':
		reg = riscv_asm_fpr (tok);
		*insn |= (ut32)reg << OP_SH_RS3;
		return reg >= 0;
	case 'o':
	case 'j':
		if (!riscv_asm_in_range (tok, -2048, 2047, &v)) {
			return false;
		}
		*insn |= ENCODE_ITYPE_IMM (v);
		return true;
	case 'q':
		if (!riscv_asm_in_range (tok, -2048, 2047, &v)) {
			return false;
		}
		*insn |= ENCODE_STYPE_IMM (v);
		return true;
	case 'u':
		if (!riscv_asm_in_range (tok, 0, 0xfffff, &v)) {
			return false;
		}
		*insn |= (ut32)v << RISCV_IMM_BITS;
		return true;
	case 'p':
		if (!riscv_asm_number (tok, &v)) {
			return false;
		}
		v = (st64)((ut64)v - pc);
		if (v < -4096 || v > 4094 || (v & 1)) {
			return false;
		}
		*insn |= ENCODE_SBTYPE_IMM (v);
		return true;
	case 'a':
		if (!riscv_asm_number (tok, &v)) {
			return false;
		}
		v = (st64)((ut64)v - pc);
		if (v < -0x100000 || v > 0xffffe || (v & 1)) {
			return false;
		}
		*insn |= ENCODE_UJTYPE_IMM (v);
		return true;
	case '>':
		if (!riscv_asm_in_range (tok, 0, bits == 32? 31: 63, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_SHAMT;
		return true;
	case '<':
		if (!riscv_asm_in_range (tok, 0, 31, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_SHAMTW;
		return true;
	case 'm':
		if (!riscv_asm_fixed_name (tok, riscv_rm, ARRAY_SIZE (riscv_rm), 7, &v) || v == 5 || v == 6) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_RM;
		return true;
	case 'P':
		if (!riscv_asm_fixed_name (tok, riscv_pred_succ, ARRAY_SIZE (riscv_pred_succ), 15, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_PRED;
		return true;
	case 'Q':
		if (!riscv_asm_fixed_name (tok, riscv_pred_succ, ARRAY_SIZE (riscv_pred_succ), 15, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_SUCC;
		return true;
	case 'E':
		if (!riscv_asm_csr (tok, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_CSR;
		return true;
	case 'Z':
		if (!riscv_asm_in_range (tok, 0, 31, &v)) {
			return false;
		}
		*insn |= (ut32)v << OP_SH_RS1;
		return true;
	}
	return false;
}

static bool riscv_asm_entry(const struct riscv_opcode *op, const char *in, ut64 pc, int bits, ut32 *out) {
	ut32 insn = (ut32)op->match;
	const char *d = op->args;
	while (*d) {
		in = riscv_asm_skip_space (in);
		switch (*d) {
		case ',':
		case '(':
		case ')':
			if (*in != *d) {
				return false;
			}
			in++;
			d++;
			continue;
		case '0':
			if (*in == '0' && !isalnum ((ut8)in[1])) {
				in++;
			}
			d++;
			continue;
		case '[':
		case ']':
		case '^':
		case 'C':
			return false;
		}
		char tok[48];
		size_t len = strcspn (in, ",()");
		while (len > 0 && isspace ((ut8)in[len - 1])) {
			len--;
		}
		if (!len || len >= sizeof (tok)) {
			return false;
		}
		memcpy (tok, in, len);
		tok[len] = 0;
		if (!riscv_asm_operand (*d, tok, pc, bits, &insn)) {
			return false;
		}
		in += len;
		d++;
	}
	if (*riscv_asm_skip_space (in) || !op->match_func (op, insn)) {
		return false;
	}
	*out = insn;
	return true;
}

// the generic path assembles any non-macro, non-compressed entry of the opcode table
static int riscv_assemble_table(const char *str, ut64 pc, int bits, ut8 *out) {
	char name[32];
	str = riscv_asm_skip_space (str);
	size_t len = strcspn (str, " \t");
	if (!len || len >= sizeof (name)) {
		return -1;
	}
	memcpy (name, str, len);
	name[len] = 0;
	const struct riscv_opcode *op;
	for (op = riscv_opcodes; op < &riscv_opcodes[NUMOPCODES]; op++) {
		ut32 insn;
		if (op->pinfo == INSN_MACRO || strcmp (op->name, name) || strchr (op->subset, 'C')) {
			continue;
		}
		if (isdigit ((ut8)op->subset[0]) && atoi (op->subset) != bits) {
			continue;
		}
		if (riscv_asm_entry (op, str + len, pc, bits, &insn)) {
			r_write_le32 (out, insn);
			return 4;
		}
	}
	return -1;
}

R_IPI int riscv_assemble(const char *str, ut64 pc, int bits, ut8 *out) {
	const int size = riscv_assemble_legacy (str, pc, bits, out);
	if (size > 0) {
		return size;
	}
	return riscv_assemble_table (str, pc, bits, out);
}
