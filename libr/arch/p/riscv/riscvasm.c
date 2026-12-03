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
	{ 0x8067, "ret", 'N', 0, 0, 0 }, // jalr zero, 0(ra)
	{ 0x13, "mv", 'M', 2, 0, 0 }, // addi rd, rs, 0
	{ 0x13, "li", 'L', 2, 0, 0 }, // addi rd, zero, imm
	{ 0x67, "jr", 'R', 3, 0, 0 }, // alias for jalr zero, rX
	{ 0x67, "jalr", 'R', 3, 0, 0 },
	{ 0x2007, "flw", 'I', 3, 0, 0 },
	{ 0x3007, "fld", 'I', 3, 0, 0 },
	{ 0x4007, "flq", 'I', 3, 0, 0 },
	{ 0x2027, "fsw", 'S', 3, 0, 0 },
	{ 0x3027, "fsd", 'S', 3, 0, 0 },
	{ 0x4027, "fsq", 'S', 3, 0, 0 },
	{ 0x0063, "beqz", 'P', 2, 0, 0 },
	{ 0x1063, "bnez", 'P', 2, 0, 0 },
	{ 0x4063, "bltz", 'P', 2, 0, 0 },
	{ 0x5063, "bgez", 'P', 2, 0, 0 },
	{ 0x4063, "bgtz", 'P', 2, 0, 1 },
	{ 0x5063, "blez", 'P', 2, 0, 1 },
	{ 0x4063, "bgt", 'P', 3, 0, 1 },
	{ 0x6063, "bgtu", 'P', 3, 0, 1 },
	{ 0x5063, "ble", 'P', 3, 0, 1 },
	{ 0x7063, "bleu", 'P', 3, 0, 1 },
	{ 0x1073, "csrrw", 'C', 3, 0, 0 },
	{ 0x2073, "csrrs", 'C', 3, 0, 0 },
	{ 0x3073, "csrrc", 'C', 3, 0, 0 },
	{ 0x5073, "csrrwi", 'C', 3, 0, 0 },
	{ 0x6073, "csrrsi", 'C', 3, 0, 0 },
	{ 0x7073, "csrrci", 'C', 3, 0, 0 },
	{ 0x1b, "sext.w", 'M', 2, 0, 0 },
	{ 0x0f, "fence", 'E', 2, 0, 0 },
	{ 0x100f, "fence.i", 'N', 0, 0, 0 },
	{ 0x10200073, "sret", 'N', 0, 0, 0 },
	{ 0x30200073, "mret", 'N', 0, 0, 0 },
	{ 0x10500073, "wfi", 'N', 0, 0, 0 },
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
	{ 0xe0000053, "fmv.x.s", 'M', 2, 0, 0 },
	{ 0xf0000053, "fmv.w.x", 'M', 2, 0, 0 },
	{ 0xf0000053, "fmv.s.x", 'M', 2, 0, 0 },
	{ 0xe2000053, "fmv.x.d", 'M', 2, 0, 0 },
	{ 0xf2000053, "fmv.d.x", 'M', 2, 0, 0 },
	{ 0xe0001053, "fclass.s", 'M', 2, 0, 0 },
	{ 0xe2001053, "fclass.d", 'M', 2, 0, 0 },
	{ 0x00000053, "fadd.s", 'F', 3, 0, 0 },
	{ 0x02000053, "fadd.d", 'F', 3, 0, 0 },
	{ 0x06000053, "fadd.q", 'F', 3, 0, 0 },
	{ 0x08000053, "fsub.s", 'F', 3, 0, 0 },
	{ 0x0a000053, "fsub.d", 'F', 3, 0, 0 },
	{ 0x0e000053, "fsub.q", 'F', 3, 0, 0 },
	{ 0x10000053, "fmul.s", 'F', 3, 0, 0 },
	{ 0x12000053, "fmul.d", 'F', 3, 0, 0 },
	{ 0x16000053, "fmul.q", 'F', 3, 0, 0 },
	{ 0x18000053, "fdiv.s", 'F', 3, 0, 0 },
	{ 0x1a000053, "fdiv.d", 'F', 3, 0, 0 },
	{ 0x1e000053, "fdiv.q", 'F', 3, 0, 0 },
	{ 0x58000053, "fsqrt.s", 'F', 2, 0, 0 },
	{ 0x5a000053, "fsqrt.d", 'F', 2, 0, 0 },
	{ 0x5e000053, "fsqrt.q", 'F', 2, 0, 0 },
	{ 0x40100053, "fcvt.s.d", 'F', 2, 0, 1 },
	{ 0x40300053, "fcvt.s.q", 'F', 2, 0, 3 },
	{ 0x42000053, "fcvt.d.s", 'F', 2, 0, 0 },
	{ 0x42300053, "fcvt.d.q", 'F', 2, 0, 3 },
	{ 0x46000053, "fcvt.q.s", 'F', 2, 0, 0 },
	{ 0x46100053, "fcvt.q.d", 'F', 2, 0, 1 },
	{ 0xd0000053, "fcvt.s.w", 'F', 2, 0, 0 },
	{ 0xd0100053, "fcvt.s.wu", 'F', 2, 0, 1 },
	{ 0xd0200053, "fcvt.s.l", 'F', 2, 0, 2 },
	{ 0xd0300053, "fcvt.s.lu", 'F', 2, 0, 3 },
	{ 0xd2000053, "fcvt.d.w", 'F', 2, 0, 0 },
	{ 0xd2100053, "fcvt.d.wu", 'F', 2, 0, 1 },
	{ 0xd2200053, "fcvt.d.l", 'F', 2, 0, 2 },
	{ 0xd2300053, "fcvt.d.lu", 'F', 2, 0, 3 },
	{ 0xd6000053, "fcvt.q.w", 'F', 2, 0, 0 },
	{ 0xd6100053, "fcvt.q.wu", 'F', 2, 0, 1 },
	{ 0xd6200053, "fcvt.q.l", 'F', 2, 0, 2 },
	{ 0xd6300053, "fcvt.q.lu", 'F', 2, 0, 3 },
	{ 0xc0000053, "fcvt.w.s", 'F', 2, 0, 0 },
	{ 0xc0100053, "fcvt.wu.s", 'F', 2, 0, 1 },
	{ 0xc0200053, "fcvt.l.s", 'F', 2, 0, 2 },
	{ 0xc0300053, "fcvt.lu.s", 'F', 2, 0, 3 },
	{ 0xc2000053, "fcvt.w.d", 'F', 2, 0, 0 },
	{ 0xc2100053, "fcvt.wu.d", 'F', 2, 0, 1 },
	{ 0xc2200053, "fcvt.l.d", 'F', 2, 0, 2 },
	{ 0xc2300053, "fcvt.lu.d", 'F', 2, 0, 3 },
	{ 0xc6000053, "fcvt.w.q", 'F', 2, 0, 0 },
	{ 0xc6100053, "fcvt.wu.q", 'F', 2, 0, 1 },
	{ 0xc6200053, "fcvt.l.q", 'F', 2, 0, 2 },
	{ 0xc6300053, "fcvt.lu.q", 'F', 2, 0, 3 },
	{ 0x00000043, "fmadd.s", 'W', 4, 0, 0 },
	{ 0x00000047, "fmsub.s", 'W', 4, 0, 0 },
	{ 0x0000004b, "fnmsub.s", 'W', 4, 0, 0 },
	{ 0x0000004f, "fnmadd.s", 'W', 4, 0, 0 },
	{ 0x02000043, "fmadd.d", 'W', 4, 0, 0 },
	{ 0x02000047, "fmsub.d", 'W', 4, 0, 0 },
	{ 0x0200004b, "fnmsub.d", 'W', 4, 0, 0 },
	{ 0x0200004f, "fnmadd.d", 'W', 4, 0, 0 },
	{ 0x06000043, "fmadd.q", 'W', 4, 0, 0 },
	{ 0x06000047, "fmsub.q", 'W', 4, 0, 0 },
	{ 0x0600004b, "fnmsub.q", 'W', 4, 0, 0 },
	{ 0x0600004f, "fnmadd.q", 'W', 4, 0, 0 },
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
	{ 0x3073, "csrc", 'C', 2, 0, 0 }, // csrrc zero, csr, rs1
	{ 0x1073, "csrw", 'C', 2, 0, 0 }, // csrrw zero, csr, rs1
	{ 0x2073, "csrs", 'C', 2, 0, 0 }, // csrrs zero, csr, rs1
	{ 0x7073, "csrci", 'C', 2, 0, 0 },
	{ 0x5073, "csrwi", 'C', 2, 0, 0 },
	{ 0x6073, "csrsi", 'C', 2, 0, 0 },
	{ 0x2073, "csrr", 'C', 2, 1, 0 }, // csrrs rd, csr, zero
	{ 0x2073, "rdcycle", 'C', 1, 1, 0xc00 },
	{ 0x2073, "rdtime", 'C', 1, 1, 0xc01 },
	{ 0x2073, "rdinstret", 'C', 1, 1, 0xc02 },
	{ 0x2073, "rdcycleh", 'C', 1, 1, 0xc80 },
	{ 0x2073, "rdtimeh", 'C', 1, 1, 0xc81 },
	{ 0x2073, "rdinstreth", 'C', 1, 1, 0xc82 },
	{ 0x0000202f, "amoadd.w", 'A', 3, 0, 0 },
	{ 0x0000302f, "amoadd.d", 'A', 3, 0, 0 },
	{ 0x0400202f, "amoadd.w.aq", 'A', 3, 0, 0 },
	{ 0x0400302f, "amoadd.d.aq", 'A', 3, 0, 0 },
	{ 0x0200202f, "amoadd.w.rl", 'A', 3, 0, 0 },
	{ 0x0200302f, "amoadd.d.rl", 'A', 3, 0, 0 },
	{ 0x0600202f, "amoadd.w.aqrl", 'A', 3, 0, 0 },
	{ 0x0600302f, "amoadd.d.aqrl", 'A', 3, 0, 0 },
	{ 0x0800202f, "amoswap.w", 'A', 3, 0, 0 },
	{ 0x0800302f, "amoswap.d", 'A', 3, 0, 0 },
	{ 0x0c00202f, "amoswap.w.aq", 'A', 3, 0, 0 },
	{ 0x0c00302f, "amoswap.d.aq", 'A', 3, 0, 0 },
	{ 0x0a00202f, "amoswap.w.rl", 'A', 3, 0, 0 },
	{ 0x0a00302f, "amoswap.d.rl", 'A', 3, 0, 0 },
	{ 0x0e00202f, "amoswap.w.aqrl", 'A', 3, 0, 0 },
	{ 0x0e00302f, "amoswap.d.aqrl", 'A', 3, 0, 0 },
	{ 0x2000202f, "amoxor.w", 'A', 3, 0, 0 },
	{ 0x2000302f, "amoxor.d", 'A', 3, 0, 0 },
	{ 0x2400202f, "amoxor.w.aq", 'A', 3, 0, 0 },
	{ 0x2400302f, "amoxor.d.aq", 'A', 3, 0, 0 },
	{ 0x2200202f, "amoxor.w.rl", 'A', 3, 0, 0 },
	{ 0x2200302f, "amoxor.d.rl", 'A', 3, 0, 0 },
	{ 0x2600202f, "amoxor.w.aqrl", 'A', 3, 0, 0 },
	{ 0x2600302f, "amoxor.d.aqrl", 'A', 3, 0, 0 },
	{ 0x6000202f, "amoand.w", 'A', 3, 0, 0 },
	{ 0x6000302f, "amoand.d", 'A', 3, 0, 0 },
	{ 0x6400202f, "amoand.w.aq", 'A', 3, 0, 0 },
	{ 0x6400302f, "amoand.d.aq", 'A', 3, 0, 0 },
	{ 0x6200202f, "amoand.w.rl", 'A', 3, 0, 0 },
	{ 0x6200302f, "amoand.d.rl", 'A', 3, 0, 0 },
	{ 0x6600202f, "amoand.w.aqrl", 'A', 3, 0, 0 },
	{ 0x6600302f, "amoand.d.aqrl", 'A', 3, 0, 0 },
	{ 0x4000202f, "amoor.w", 'A', 3, 0, 0 },
	{ 0x4000302f, "amoor.d", 'A', 3, 0, 0 },
	{ 0x4400202f, "amoor.w.aq", 'A', 3, 0, 0 },
	{ 0x4400302f, "amoor.d.aq", 'A', 3, 0, 0 },
	{ 0x4200202f, "amoor.w.rl", 'A', 3, 0, 0 },
	{ 0x4200302f, "amoor.d.rl", 'A', 3, 0, 0 },
	{ 0x4600202f, "amoor.w.aqrl", 'A', 3, 0, 0 },
	{ 0x4600302f, "amoor.d.aqrl", 'A', 3, 0, 0 },
	{ 0x8000202f, "amomin.w", 'A', 3, 0, 0 },
	{ 0x8000302f, "amomin.d", 'A', 3, 0, 0 },
	{ 0x8400202f, "amomin.w.aq", 'A', 3, 0, 0 },
	{ 0x8400302f, "amomin.d.aq", 'A', 3, 0, 0 },
	{ 0x8200202f, "amomin.w.rl", 'A', 3, 0, 0 },
	{ 0x8200302f, "amomin.d.rl", 'A', 3, 0, 0 },
	{ 0x8600202f, "amomin.w.aqrl", 'A', 3, 0, 0 },
	{ 0x8600302f, "amomin.d.aqrl", 'A', 3, 0, 0 },
	{ 0xa000202f, "amomax.w", 'A', 3, 0, 0 },
	{ 0xa000302f, "amomax.d", 'A', 3, 0, 0 },
	{ 0xa400202f, "amomax.w.aq", 'A', 3, 0, 0 },
	{ 0xa400302f, "amomax.d.aq", 'A', 3, 0, 0 },
	{ 0xa200202f, "amomax.w.rl", 'A', 3, 0, 0 },
	{ 0xa200302f, "amomax.d.rl", 'A', 3, 0, 0 },
	{ 0xa600202f, "amomax.w.aqrl", 'A', 3, 0, 0 },
	{ 0xa600302f, "amomax.d.aqrl", 'A', 3, 0, 0 },
	{ 0xc000202f, "amominu.w", 'A', 3, 0, 0 },
	{ 0xc000302f, "amominu.d", 'A', 3, 0, 0 },
	{ 0xc400202f, "amominu.w.aq", 'A', 3, 0, 0 },
	{ 0xc400302f, "amominu.d.aq", 'A', 3, 0, 0 },
	{ 0xc200202f, "amominu.w.rl", 'A', 3, 0, 0 },
	{ 0xc200302f, "amominu.d.rl", 'A', 3, 0, 0 },
	{ 0xc600202f, "amominu.w.aqrl", 'A', 3, 0, 0 },
	{ 0xc600302f, "amominu.d.aqrl", 'A', 3, 0, 0 },
	{ 0xe000202f, "amomaxu.w", 'A', 3, 0, 0 },
	{ 0xe000302f, "amomaxu.d", 'A', 3, 0, 0 },
	{ 0xe400202f, "amomaxu.w.aq", 'A', 3, 0, 0 },
	{ 0xe400302f, "amomaxu.d.aq", 'A', 3, 0, 0 },
	{ 0xe200202f, "amomaxu.w.rl", 'A', 3, 0, 0 },
	{ 0xe200302f, "amomaxu.d.rl", 'A', 3, 0, 0 },
	{ 0xe600202f, "amomaxu.w.aqrl", 'A', 3, 0, 0 },
	{ 0xe600302f, "amomaxu.d.aqrl", 'A', 3, 0, 0 },
	{ 0x1000202f, "lr.w", 'A', 2, 0, 0 },
	{ 0x1000302f, "lr.d", 'A', 2, 0, 0 },
	{ 0x1400202f, "lr.w.aq", 'A', 2, 0, 0 },
	{ 0x1400302f, "lr.d.aq", 'A', 2, 0, 0 },
	{ 0x1200202f, "lr.w.rl", 'A', 2, 0, 0 },
	{ 0x1200302f, "lr.d.rl", 'A', 2, 0, 0 },
	{ 0x1600202f, "lr.w.aqrl", 'A', 2, 0, 0 },
	{ 0x1600302f, "lr.d.aqrl", 'A', 2, 0, 0 },
	{ 0x1800202f, "sc.w", 'A', 3, 0, 0 },
	{ 0x1800302f, "sc.d", 'A', 3, 0, 0 },
	{ 0x1c00202f, "sc.w.aq", 'A', 3, 0, 0 },
	{ 0x1c00302f, "sc.d.aq", 'A', 3, 0, 0 },
	{ 0x1a00202f, "sc.w.rl", 'A', 3, 0, 0 },
	{ 0x1a00302f, "sc.d.rl", 'A', 3, 0, 0 },
	{ 0x1e00202f, "sc.w.aqrl", 'A', 3, 0, 0 },
	{ 0x1e00302f, "sc.d.aqrl", 'A', 3, 0, 0 },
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

static int riscv_fence_set(const char *p) {
	int v = 0;
	for (; *p; p++) {
		switch (*p) {
		case 'i': v |= 8; break;
		case 'o': v |= 4; break;
		case 'r': v |= 2; break;
		case 'w': v |= 1; break;
		default: return -1;
		}
	}
	return v;
}

static int getrm(const char *p) {
	static const char *const rms[] = { "rne", "rtz", "rdn", "rup", "rmm", NULL };
	int n;
	for (n = 0; rms[n]; n++) {
		if (!strcmp (p, rms[n])) {
			return n;
		}
	}
	if (!strcmp (p, "dyn")) {
		return 7;
	}
	R_LOG_ERROR ("Invalid rounding mode (%s)", p);
	return -1;
}

static const struct {
	const char *name;
	int val;
} csrnames[] = {
	{ "ustatus", 0x000 }, { "fflags", 0x001 }, { "frm", 0x002 }, { "fcsr", 0x003 },
	{ "uie", 0x004 }, { "utvec", 0x005 }, { "uscratch", 0x040 }, { "uepc", 0x041 },
	{ "ucause", 0x042 }, { "utval", 0x043 }, { "uip", 0x044 },
	{ "sstatus", 0x100 }, { "sedeleg", 0x102 }, { "sideleg", 0x103 }, { "sie", 0x104 },
	{ "stvec", 0x105 }, { "scounteren", 0x106 }, { "senvcfg", 0x10a },
	{ "sscratch", 0x140 }, { "sepc", 0x141 }, { "scause", 0x142 }, { "stval", 0x143 },
	{ "sip", 0x144 }, { "satp", 0x180 }, { "sptbr", 0x180 },
	{ "vsstatus", 0x200 }, { "vsie", 0x204 }, { "vstvec", 0x205 }, { "vsscratch", 0x240 },
	{ "vsepc", 0x241 }, { "vscause", 0x242 }, { "vstval", 0x243 }, { "vsip", 0x244 },
	{ "vsatp", 0x280 },
	{ "hstatus", 0x600 }, { "hedeleg", 0x602 }, { "hideleg", 0x603 }, { "hie", 0x604 },
	{ "htimedelta", 0x605 }, { "hcounteren", 0x606 }, { "hgeie", 0x607 },
	{ "henvcfg", 0x60a }, { "htval", 0x643 }, { "hip", 0x644 }, { "hvip", 0x645 },
	{ "htinst", 0x64a }, { "hgatp", 0x680 }, { "hgeip", 0xe12 },
	{ "cycle", 0xc00 }, { "time", 0xc01 }, { "instret", 0xc02 },
	{ "cycleh", 0xc80 }, { "timeh", 0xc81 }, { "instreth", 0xc82 },
	{ "mvendorid", 0xf11 }, { "marchid", 0xf12 }, { "mimpid", 0xf13 }, { "mhartid", 0xf14 },
	{ "mstatus", 0x300 }, { "misa", 0x301 }, { "medeleg", 0x302 }, { "mideleg", 0x303 },
	{ "mie", 0x304 }, { "mtvec", 0x305 }, { "mcounteren", 0x306 }, { "mstatush", 0x310 },
	{ "mcountinhibit", 0x320 }, { "mscratch", 0x340 }, { "mepc", 0x341 },
	{ "mcause", 0x342 }, { "mtval", 0x343 }, { "mip", 0x344 }, { "mtinst", 0x34a },
	{ "mtval2", 0x34b }, { "mcycle", 0xb00 }, { "minstret", 0xb02 },
	{ "tselect", 0x7a0 }, { "tdata1", 0x7a1 }, { "tdata2", 0x7a2 }, { "tdata3", 0x7a3 },
	{ "tcontrol", 0x7a5 }, { "mcontext", 0x7a8 }, { "scontext", 0x7a9 },
	{ "dcsr", 0x7b0 }, { "dpc", 0x7b1 }, { "dscratch0", 0x7b2 }, { "dscratch1", 0x7b3 },
	{ "mcycleh", 0xb80 }, { "minstreth", 0xb82 },
	{ NULL, 0 }
};

static int getcsr(const char *p) {
	int i;
	for (i = 0; csrnames[i].name; i++) {
		if (!strcmp (p, csrnames[i].name)) {
			return csrnames[i].val;
		}
	}
	int n = (int)r_num_get (NULL, p);
	if (r_str_startswith (p, "mhpmcounter")) {
		n = (r_str_endswith (p, "h")? 0xb83: 0xb03) + atoi (p + strlen ("mhpmcounter")) - 3;
	} else if (r_str_startswith (p, "mhpmevent")) {
		n = 0x323 + atoi (p + strlen ("mhpmevent")) - 3;
	} else if (r_str_startswith (p, "hpmcounter")) {
		n = (r_str_endswith (p, "h")? 0xc83: 0xc03) + atoi (p + strlen ("hpmcounter")) - 3;
	}
	if (n >= 0 && n <= 0xfff && (n != 0 || p[0] == '0' || isalpha ((ut8)p[0]))) {
		return n;
	}
	R_LOG_ERROR ("Invalid CSR (%s)", p);
	return -1;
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
	/* check if it's a floating point register name or alias */
	if (p[0] == 'f' && p[1] >= '0' && p[1] <= '9') {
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

static int riscv_assemble_legacy(const char *str, ut64 pc, ut8 *out) {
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
			if (ops[i].type == 'F') {
				// an optional rounding mode follows the register operands
				sscanf (s, "%31s %31s %31s %31s %31s %31s", w0, w1, w2, w3, w4, w5);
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
			case 'M': // mv rd, rs
				{
					const int rd = getreg (w1);
					const int rs = getreg (w2);
					free (s);
					return riscv_rri (out, ops[i].op, rs, rd, 0);
				}
			case 'L': // li rd, imm, only the 12-bit immediates a single addi can hold
				{
					const int rd = getreg (w1);
					const int imm = getreg (w2);
					free (s);
					return riscv_rri (out, ops[i].op, 0, rd, imm);
				}
			case 'E': // fence [pred, succ], defaults to iorw, iorw like gas
				{
					int pred = 15, succ = 15;
					if (*w1 || *w2) {
						if (!*w1 || !*w2) {
							free (s);
							return -1;
						}
						pred = riscv_fence_set (w1);
						succ = riscv_fence_set (w2);
						if (pred < 0 || succ < 0) {
							free (s);
							return -1;
						}
					}
					memset (out, 0, 4);
					r_write_le32 (out, ops[i].op | (pred << 24) | (succ << 20));
					free (s);
					return 4;
				}
			case 'N': // nop
				memset (out, 0, 4);
				r_write_le32 (out, ops[i].op);
				free (s);
				if (r_str_startswith (ops[i].name, "c.")) {
					return 2;
				}
				return 4;
			case 'P': // branch pseudoinstructions, beqz/bnez/bltz/bgez/bgtz/blez/bgt/bgtu/ble/bleu
				{
					int rs1 = getreg (w1);
					int rs2 = ops[i].args == 2? 0: getreg (w2);
					const char *t = ops[i].args == 2? w2: w3;
					if (ops[i].x) {
						int tmp = rs1;
						rs1 = rs2;
						rs2 = tmp;
					}
					const st64 off = r_num_get (NULL, t) - pc;
					free (s);
					return riscv_branch (out, ops[i].op, rs1, rs2, off);
				}
			case 'A': // amoswap.w rd, rs2, (rs1), lr.w rd, (rs1)
				{
					const int rd = getreg (w1);
					int rs1, rs2;
					if (ops[i].args == 2) { // lr rd, (rs1)
						rs1 = getreg (hasp? w3: w2);
						rs2 = 0;
					} else { // amo rd, rs2, (rs1) (w2 and w3 were swapped when the parens were split)
						rs2 = getreg (hasp? w3: w2);
						rs1 = getreg (hasp? w2: w3);
					}
					free (s);
					memset (out, 0, 4);
					ut32 *insn = (ut32 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rs1 << 15;
					*insn |= rs2 << 20;
					return 4;
				}
			case 'C': // csrrw rd, csr, rs1 (rs1 is a 5 bit immediate for the i forms)
				{
					int rd, csr, rs1;
					if (ops[i].args == 1) { // rdcycle rd
						rd = getreg (w1);
						csr = ops[i].x;
						rs1 = 0;
					} else if (ops[i].args == 2) {
						if (ops[i].n) { // csrr rd, csr
							rd = getreg (w1);
							csr = getcsr (w2);
							rs1 = 0;
						} else { // csrw csr, rs1
							rd = 0;
							csr = getcsr (w1);
							rs1 = getreg (w2);
						}
					} else {
						rd = getreg (w1);
						csr = getcsr (w2);
						rs1 = getreg (w3);
					}
					free (s);
					if (csr < 0 || csr > 0xfff || rs1 < 0 || rs1 > 31) {
						return -1;
					}
					memset (out, 0, 4);
					ut32 *insn = (ut32 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rs1 << 15;
					*insn |= (ut32)csr << 20;
					return 4;
				}
			case 'F': // floating point arithmetic with an optional rounding mode
				{
					const int rd = getreg (w1);
					const int rs1 = getreg (w2);
					int rs2, rm;
					const char *rmp;
					if (ops[i].args == 3) {
						rs2 = getreg (w3);
						rmp = w4;
					} else {
						rs2 = ops[i].x;
						rmp = w3;
					}
					rm = *rmp? getrm (rmp): 7;
					free (s);
					if (rs2 < 0 || rs2 > 31 || rm < 0) {
						return -1;
					}
					memset (out, 0, 4);
					ut32 *insn = (ut32 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rm << 12;
					*insn |= rs1 << 15;
					*insn |= rs2 << 20;
					return 4;
				}
			case 'W': // fmadd.s rd, rs1, rs2, rs3[, rm]
				{
					const int rd = getreg (w1);
					const int rs1 = getreg (w2);
					const int rs2 = getreg (w3);
					const int rs3 = getreg (w4);
					const int rm = *w5? getrm (w5): 7;
					free (s);
					if (rm < 0) {
						return -1;
					}
					memset (out, 0, 4);
					ut32 *insn = (ut32 *)out;
					*insn |= ops[i].op;
					*insn |= rd << 7;
					*insn |= rm << 12;
					*insn |= rs1 << 15;
					*insn |= rs2 << 20;
					*insn |= rs3 << 27;
					return 4;
				}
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
			case '1': // c.fld rd', uimm(rs1') (double layout)
			case '2': // c.lw rd', uimm(rs1') (word layout)
				{
					const int rd = getreg (w1) - 8;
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
			case '3': // c.sw rs2', uimm(rs1') (word layout)
			case '5': // c.sd rs2', uimm(rs1') (double layout)
				{
					const int rs2 = getreg (w1) - 8;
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
			case '8': // c.lui rd, imm
				{
					const int rd = getreg (w1);
					const int imm = getreg (w2);
					free (s);
					if (rd < 1 || rd > 31 || rd == 2 || !imm || (imm & 0xfff) || imm < -0x20000 || imm > 0x1f000) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ENCODE_RVC_IMM ((ut32) (imm >> 12));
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
					free (s);
					if (rd < 0 || rd > 7 || imm < -32 || imm > 63) {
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
			case 'g': // c.lwsp rd, uimm(sp) (word layout)
			case 'G': // c.ldsp rd, uimm(sp) (double layout)
				{
					const int rd = getreg (w1);
					const int imm = getreg (w3);
					free (s);
					const int maximm = ops[i].type == 'G'? 504: 252;
					if (rd < 1 || rd > 31 || imm < 0 || imm > maximm || (imm & (ops[i].type == 'G'? 7: 3))) {
						return -1;
					}
					memset (out, 0, 4);
					ut16 *insn = (ut16 *)out;
					*insn |= ops[i].op;
					*insn |= ops[i].type == 'G'? ENCODE_RVC_LDSP_IMM ((ut32)imm): ENCODE_RVC_LWSP_IMM ((ut32)imm);
					*insn |= rd << 7;
					return 2;
				}
			case 'y': // c.swsp rs2, uimm(sp) (word layout)
			case 'z': // c.sdsp rs2, uimm(sp) (double layout)
				{
					const int rs2 = getreg (w1);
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
	const int size = riscv_assemble_legacy (str, pc, out);
	if (size > 0) {
		return size;
	}
	return riscv_assemble_table (str, pc, bits, out);
}
