/* SSE and MMX assembler, included from nzasm.c when R_X86_ASM_VECTOR is 1 */

// SSE and MMX instructions: one row per encoding, matched on the operand classes
#define SSE_FM 1
#define SSE_FR 2

typedef enum {
	SSE_X,  // xmm, xmm/m
	SSE_S,  // m, xmm (store form)
	SSE_R,  // xmm, xmm (reg only)
	SSE_P,  // mm, mm/m or xmm, xmm/m (66 prefix), packed integer
	SSE_XI, // xmm, xmm/m, imm8
	SSE_XA, // xmm, xmm/m with the imm8 predicate in ext (cmpeqps and friends)
	SSE_MI, // mm, mm/m, imm8
	SSE_PI, // mm, mm/m, imm8 or xmm, xmm/m, imm8 (66 prefix)
	SSE_SH, // mm or xmm, imm8 with the opcode extension in ext
	SSE_GX, // r32/r64, xmm/m (or mm/xmm for pmovmskb, see SSE_GP)
	SSE_GP, // r32, mm or xmm
	SSE_XG, // xmm, r/m32 or r/m64
	SSE_XV, // xmm, xmm/m, xmm0
	SSE_XM, // xmm, mm/m
	SSE_MX, // mm, xmm/m
	SSE_SM, // m, mm
	SSE_GXI, // r32, mm or xmm, imm8
	SSE_IG, // xmm, r/m32 (r/m64 for ext 1), imm8
	SSE_EI, // r/m32 (r/m64 for ext 1), xmm, imm8
} SseKind;

typedef struct {
	const char *name;
	SseKind kind;
	ut8 pfx;
	ut8 map; // 0 for 0f xx, 0x38 for 0f 38 xx and 0x3a for 0f 3a xx
	ut8 opc;
	ut8 ext;
	ut8 form; // SSE_FM memory operand only, SSE_FR register operands only, 0 for both
} SseRow;

static const SseRow sse_rows[] = {
	{ "addpd", SSE_X, 0x66, 0x00, 0x58, 0 },
	{ "addps", SSE_X, 0x00, 0x00, 0x58, 0 },
	{ "addsd", SSE_X, 0xf2, 0x00, 0x58, 0 },
	{ "addss", SSE_X, 0xf3, 0x00, 0x58, 0 },
	{ "addsubpd", SSE_X, 0x66, 0x00, 0xd0, 0 },
	{ "addsubps", SSE_X, 0xf2, 0x00, 0xd0, 0 },
	{ "aesdec", SSE_X, 0x66, 0x38, 0xde, 0 },
	{ "aesdeclast", SSE_X, 0x66, 0x38, 0xdf, 0 },
	{ "aesenc", SSE_X, 0x66, 0x38, 0xdc, 0 },
	{ "aesenclast", SSE_X, 0x66, 0x38, 0xdd, 0 },
	{ "aesimc", SSE_X, 0x66, 0x38, 0xdb, 0 },
	{ "andnpd", SSE_X, 0x66, 0x00, 0x55, 0 },
	{ "andnps", SSE_X, 0x00, 0x00, 0x55, 0 },
	{ "andpd", SSE_X, 0x66, 0x00, 0x54, 0 },
	{ "andps", SSE_X, 0x00, 0x00, 0x54, 0 },
	{ "blendpd", SSE_XI, 0x66, 0x3a, 0x0d, 0 },
	{ "blendps", SSE_XI, 0x66, 0x3a, 0x0c, 0 },
	{ "blendvpd", SSE_XV, 0x66, 0x38, 0x15, 0 },
	{ "blendvps", SSE_XV, 0x66, 0x38, 0x14, 0 },
	{ "cmpeqpd", SSE_XA, 0x66, 0x00, 0xc2, 0 },
	{ "cmpeqps", SSE_XA, 0x00, 0x00, 0xc2, 0 },
	{ "cmpeqsd", SSE_XA, 0xf2, 0x00, 0xc2, 0 },
	{ "cmpeqss", SSE_XA, 0xf3, 0x00, 0xc2, 0 },
	{ "cmplepd", SSE_XA, 0x66, 0x00, 0xc2, 2 },
	{ "cmpleps", SSE_XA, 0x00, 0x00, 0xc2, 2 },
	{ "cmplesd", SSE_XA, 0xf2, 0x00, 0xc2, 2 },
	{ "cmpless", SSE_XA, 0xf3, 0x00, 0xc2, 2 },
	{ "cmpltpd", SSE_XA, 0x66, 0x00, 0xc2, 1 },
	{ "cmpltps", SSE_XA, 0x00, 0x00, 0xc2, 1 },
	{ "cmpltsd", SSE_XA, 0xf2, 0x00, 0xc2, 1 },
	{ "cmpltss", SSE_XA, 0xf3, 0x00, 0xc2, 1 },
	{ "cmpneqpd", SSE_XA, 0x66, 0x00, 0xc2, 4 },
	{ "cmpneqps", SSE_XA, 0x00, 0x00, 0xc2, 4 },
	{ "cmpneqsd", SSE_XA, 0xf2, 0x00, 0xc2, 4 },
	{ "cmpneqss", SSE_XA, 0xf3, 0x00, 0xc2, 4 },
	{ "cmpnlepd", SSE_XA, 0x66, 0x00, 0xc2, 6 },
	{ "cmpnleps", SSE_XA, 0x00, 0x00, 0xc2, 6 },
	{ "cmpnlesd", SSE_XA, 0xf2, 0x00, 0xc2, 6 },
	{ "cmpnless", SSE_XA, 0xf3, 0x00, 0xc2, 6 },
	{ "cmpnltpd", SSE_XA, 0x66, 0x00, 0xc2, 5 },
	{ "cmpnltps", SSE_XA, 0x00, 0x00, 0xc2, 5 },
	{ "cmpnltsd", SSE_XA, 0xf2, 0x00, 0xc2, 5 },
	{ "cmpnltss", SSE_XA, 0xf3, 0x00, 0xc2, 5 },
	{ "cmpordpd", SSE_XA, 0x66, 0x00, 0xc2, 7 },
	{ "cmpordps", SSE_XA, 0x00, 0x00, 0xc2, 7 },
	{ "cmpordsd", SSE_XA, 0xf2, 0x00, 0xc2, 7 },
	{ "cmpordss", SSE_XA, 0xf3, 0x00, 0xc2, 7 },
	{ "cmppd", SSE_XI, 0x66, 0x00, 0xc2, 0 },
	{ "cmpps", SSE_XI, 0x00, 0x00, 0xc2, 0 },
	{ "cmpsd", SSE_XI, 0xf2, 0x00, 0xc2, 0 },
	{ "cmpss", SSE_XI, 0xf3, 0x00, 0xc2, 0 },
	{ "cmpunordpd", SSE_XA, 0x66, 0x00, 0xc2, 3 },
	{ "cmpunordps", SSE_XA, 0x00, 0x00, 0xc2, 3 },
	{ "cmpunordsd", SSE_XA, 0xf2, 0x00, 0xc2, 3 },
	{ "cmpunordss", SSE_XA, 0xf3, 0x00, 0xc2, 3 },
	{ "comisd", SSE_X, 0x66, 0x00, 0x2f, 0 },
	{ "comiss", SSE_X, 0x00, 0x00, 0x2f, 0 },
	{ "cvtdq2pd", SSE_X, 0xf3, 0x00, 0xe6, 0 },
	{ "cvtdq2ps", SSE_X, 0x00, 0x00, 0x5b, 0 },
	{ "cvtpd2dq", SSE_X, 0xf2, 0x00, 0xe6, 0 },
	{ "cvtpd2pi", SSE_MX, 0x66, 0x00, 0x2d, 0 },
	{ "cvtpd2ps", SSE_X, 0x66, 0x00, 0x5a, 0 },
	{ "cvtpi2pd", SSE_XM, 0x66, 0x00, 0x2a, 0 },
	{ "cvtpi2ps", SSE_XM, 0x00, 0x00, 0x2a, 0 },
	{ "cvtps2dq", SSE_X, 0x66, 0x00, 0x5b, 0 },
	{ "cvtps2pd", SSE_X, 0x00, 0x00, 0x5a, 0 },
	{ "cvtps2pi", SSE_MX, 0x00, 0x00, 0x2d, 0 },
	{ "cvtsd2si", SSE_GX, 0xf2, 0x00, 0x2d, 0 },
	{ "cvtsd2ss", SSE_X, 0xf2, 0x00, 0x5a, 0 },
	{ "cvtsi2sd", SSE_XG, 0xf2, 0x00, 0x2a, 0 },
	{ "cvtsi2ss", SSE_XG, 0xf3, 0x00, 0x2a, 0 },
	{ "cvtss2sd", SSE_X, 0xf3, 0x00, 0x5a, 0 },
	{ "cvtss2si", SSE_GX, 0xf3, 0x00, 0x2d, 0 },
	{ "cvttpd2dq", SSE_X, 0x66, 0x00, 0xe6, 0 },
	{ "cvttpd2pi", SSE_MX, 0x66, 0x00, 0x2c, 0 },
	{ "cvttps2dq", SSE_X, 0xf3, 0x00, 0x5b, 0 },
	{ "cvttps2pi", SSE_MX, 0x00, 0x00, 0x2c, 0 },
	{ "cvttsd2si", SSE_GX, 0xf2, 0x00, 0x2c, 0 },
	{ "cvttss2si", SSE_GX, 0xf3, 0x00, 0x2c, 0 },
	{ "divpd", SSE_X, 0x66, 0x00, 0x5e, 0 },
	{ "divps", SSE_X, 0x00, 0x00, 0x5e, 0 },
	{ "divsd", SSE_X, 0xf2, 0x00, 0x5e, 0 },
	{ "divss", SSE_X, 0xf3, 0x00, 0x5e, 0 },
	{ "dppd", SSE_XI, 0x66, 0x3a, 0x41, 0 },
	{ "dpps", SSE_XI, 0x66, 0x3a, 0x40, 0 },
	{ "extractps", SSE_EI, 0x66, 0x3a, 0x17, 0 },
	{ "gf2p8mulb", SSE_X, 0x66, 0x38, 0xcf, 0 },
	{ "haddpd", SSE_X, 0x66, 0x00, 0x7c, 0 },
	{ "haddps", SSE_X, 0xf2, 0x00, 0x7c, 0 },
	{ "hsubpd", SSE_X, 0x66, 0x00, 0x7d, 0 },
	{ "hsubps", SSE_X, 0xf2, 0x00, 0x7d, 0 },
	{ "insertps", SSE_XI, 0x66, 0x3a, 0x21, 0 },
	{ "lddqu", SSE_X, 0xf2, 0x00, 0xf0, 0, SSE_FM },
	{ "maxpd", SSE_X, 0x66, 0x00, 0x5f, 0 },
	{ "maxps", SSE_X, 0x00, 0x00, 0x5f, 0 },
	{ "maxsd", SSE_X, 0xf2, 0x00, 0x5f, 0 },
	{ "maxss", SSE_X, 0xf3, 0x00, 0x5f, 0 },
	{ "minpd", SSE_X, 0x66, 0x00, 0x5d, 0 },
	{ "minps", SSE_X, 0x00, 0x00, 0x5d, 0 },
	{ "minsd", SSE_X, 0xf2, 0x00, 0x5d, 0 },
	{ "minss", SSE_X, 0xf3, 0x00, 0x5d, 0 },
	{ "movapd", SSE_X, 0x66, 0x00, 0x28, 0 },
	{ "movapd", SSE_S, 0x66, 0x00, 0x29, 0 },
	{ "movaps", SSE_X, 0x00, 0x00, 0x28, 0 },
	{ "movaps", SSE_S, 0x00, 0x00, 0x29, 0 },
	{ "movddup", SSE_X, 0xf2, 0x00, 0x12, 0 },
	{ "movdq2q", SSE_MX, 0xf2, 0x00, 0xd6, 0, SSE_FR },
	{ "movdqa", SSE_X, 0x66, 0x00, 0x6f, 0 },
	{ "movdqa", SSE_S, 0x66, 0x00, 0x7f, 0 },
	{ "movdqu", SSE_X, 0xf3, 0x00, 0x6f, 0 },
	{ "movdqu", SSE_S, 0xf3, 0x00, 0x7f, 0 },
	{ "movhlps", SSE_R, 0x00, 0x00, 0x12, 0 },
	{ "movhpd", SSE_X, 0x66, 0x00, 0x16, 0, SSE_FM },
	{ "movhpd", SSE_S, 0x66, 0x00, 0x17, 0 },
	{ "movhps", SSE_X, 0x00, 0x00, 0x16, 0, SSE_FM },
	{ "movhps", SSE_S, 0x00, 0x00, 0x17, 0 },
	{ "movlhps", SSE_R, 0x00, 0x00, 0x16, 0 },
	{ "movlpd", SSE_X, 0x66, 0x00, 0x12, 0, SSE_FM },
	{ "movlpd", SSE_S, 0x66, 0x00, 0x13, 0 },
	{ "movlps", SSE_X, 0x00, 0x00, 0x12, 0, SSE_FM },
	{ "movlps", SSE_S, 0x00, 0x00, 0x13, 0 },
	{ "movmskpd", SSE_GX, 0x66, 0x00, 0x50, 0, SSE_FR },
	{ "movmskps", SSE_GX, 0x00, 0x00, 0x50, 0, SSE_FR },
	{ "movntdq", SSE_S, 0x66, 0x00, 0xe7, 0 },
	{ "movntdqa", SSE_X, 0x66, 0x38, 0x2a, 0, SSE_FM },
	{ "movntpd", SSE_S, 0x66, 0x00, 0x2b, 0 },
	{ "movntps", SSE_S, 0x00, 0x00, 0x2b, 0 },
	{ "movntq", SSE_SM, 0x00, 0x00, 0xe7, 0 },
	{ "movq2dq", SSE_XM, 0xf3, 0x00, 0xd6, 0, SSE_FR },
	{ "movsd", SSE_X, 0xf2, 0x00, 0x10, 0 },
	{ "movsd", SSE_S, 0xf2, 0x00, 0x11, 0 },
	{ "movshdup", SSE_X, 0xf3, 0x00, 0x16, 0 },
	{ "movsldup", SSE_X, 0xf3, 0x00, 0x12, 0 },
	{ "movss", SSE_X, 0xf3, 0x00, 0x10, 0 },
	{ "movss", SSE_S, 0xf3, 0x00, 0x11, 0 },
	{ "movupd", SSE_X, 0x66, 0x00, 0x10, 0 },
	{ "movupd", SSE_S, 0x66, 0x00, 0x11, 0 },
	{ "movups", SSE_X, 0x00, 0x00, 0x10, 0 },
	{ "movups", SSE_S, 0x00, 0x00, 0x11, 0 },
	{ "mpsadbw", SSE_XI, 0x66, 0x3a, 0x42, 0 },
	{ "mulpd", SSE_X, 0x66, 0x00, 0x59, 0 },
	{ "mulps", SSE_X, 0x00, 0x00, 0x59, 0 },
	{ "mulsd", SSE_X, 0xf2, 0x00, 0x59, 0 },
	{ "mulss", SSE_X, 0xf3, 0x00, 0x59, 0 },
	{ "orpd", SSE_X, 0x66, 0x00, 0x56, 0 },
	{ "orps", SSE_X, 0x00, 0x00, 0x56, 0 },
	{ "pabsb", SSE_P, 0x00, 0x38, 0x1c, 0 },
	{ "pabsd", SSE_P, 0x00, 0x38, 0x1e, 0 },
	{ "pabsw", SSE_P, 0x00, 0x38, 0x1d, 0 },
	{ "packssdw", SSE_P, 0x00, 0x00, 0x6b, 0 },
	{ "packsswb", SSE_P, 0x00, 0x00, 0x63, 0 },
	{ "packusdw", SSE_X, 0x66, 0x38, 0x2b, 0 },
	{ "packuswb", SSE_P, 0x00, 0x00, 0x67, 0 },
	{ "paddb", SSE_P, 0x00, 0x00, 0xfc, 0 },
	{ "paddd", SSE_P, 0x00, 0x00, 0xfe, 0 },
	{ "paddq", SSE_P, 0x00, 0x00, 0xd4, 0 },
	{ "paddsb", SSE_P, 0x00, 0x00, 0xec, 0 },
	{ "paddsw", SSE_P, 0x00, 0x00, 0xed, 0 },
	{ "paddusb", SSE_P, 0x00, 0x00, 0xdc, 0 },
	{ "paddusw", SSE_P, 0x00, 0x00, 0xdd, 0 },
	{ "paddw", SSE_P, 0x00, 0x00, 0xfd, 0 },
	{ "palignr", SSE_PI, 0x00, 0x3a, 0x0f, 0 },
	{ "pand", SSE_P, 0x00, 0x00, 0xdb, 0 },
	{ "pandn", SSE_P, 0x00, 0x00, 0xdf, 0 },
	{ "pavgb", SSE_P, 0x00, 0x00, 0xe0, 0 },
	{ "pavgw", SSE_P, 0x00, 0x00, 0xe3, 0 },
	{ "pblendvb", SSE_XV, 0x66, 0x38, 0x10, 0 },
	{ "pblendw", SSE_XI, 0x66, 0x3a, 0x0e, 0 },
	{ "pclmulqdq", SSE_XI, 0x66, 0x3a, 0x44, 0 },
	{ "pcmpeqb", SSE_P, 0x00, 0x00, 0x74, 0 },
	{ "pcmpeqd", SSE_P, 0x00, 0x00, 0x76, 0 },
	{ "pcmpeqq", SSE_X, 0x66, 0x38, 0x29, 0 },
	{ "pcmpeqw", SSE_P, 0x00, 0x00, 0x75, 0 },
	{ "pcmpestri", SSE_XI, 0x66, 0x3a, 0x61, 0 },
	{ "pcmpestrm", SSE_XI, 0x66, 0x3a, 0x60, 0 },
	{ "pcmpgtb", SSE_P, 0x00, 0x00, 0x64, 0 },
	{ "pcmpgtd", SSE_P, 0x00, 0x00, 0x66, 0 },
	{ "pcmpgtq", SSE_X, 0x66, 0x38, 0x37, 0 },
	{ "pcmpgtw", SSE_P, 0x00, 0x00, 0x65, 0 },
	{ "pcmpistri", SSE_XI, 0x66, 0x3a, 0x63, 0 },
	{ "pcmpistrm", SSE_XI, 0x66, 0x3a, 0x62, 0 },
	{ "pextrb", SSE_EI, 0x66, 0x3a, 0x14, 0 },
	{ "pextrd", SSE_EI, 0x66, 0x3a, 0x16, 0 },
	{ "pextrq", SSE_EI, 0x66, 0x3a, 0x16, 1 },
	{ "pextrw", SSE_GXI, 0x00, 0x00, 0xc5, 0 },
	{ "pextrw", SSE_EI, 0x66, 0x3a, 0x15, 0 },
	{ "phaddd", SSE_P, 0x00, 0x38, 0x02, 0 },
	{ "phaddsw", SSE_P, 0x00, 0x38, 0x03, 0 },
	{ "phaddw", SSE_P, 0x00, 0x38, 0x01, 0 },
	{ "phminposuw", SSE_X, 0x66, 0x38, 0x41, 0 },
	{ "phsubd", SSE_P, 0x00, 0x38, 0x06, 0 },
	{ "phsubsw", SSE_P, 0x00, 0x38, 0x07, 0 },
	{ "phsubw", SSE_P, 0x00, 0x38, 0x05, 0 },
	{ "pinsrb", SSE_IG, 0x66, 0x3a, 0x20, 0 },
	{ "pinsrd", SSE_IG, 0x66, 0x3a, 0x22, 0 },
	{ "pinsrq", SSE_IG, 0x66, 0x3a, 0x22, 1 },
	{ "pinsrw", SSE_IG, 0x00, 0x00, 0xc4, 0 },
	{ "pmaddubsw", SSE_P, 0x00, 0x38, 0x04, 0 },
	{ "pmaddwd", SSE_P, 0x00, 0x00, 0xf5, 0 },
	{ "pmaxsb", SSE_X, 0x66, 0x38, 0x3c, 0 },
	{ "pmaxsd", SSE_X, 0x66, 0x38, 0x3d, 0 },
	{ "pmaxsw", SSE_P, 0x00, 0x00, 0xee, 0 },
	{ "pmaxub", SSE_P, 0x00, 0x00, 0xde, 0 },
	{ "pmaxud", SSE_X, 0x66, 0x38, 0x3f, 0 },
	{ "pmaxuw", SSE_X, 0x66, 0x38, 0x3e, 0 },
	{ "pminsb", SSE_X, 0x66, 0x38, 0x38, 0 },
	{ "pminsd", SSE_X, 0x66, 0x38, 0x39, 0 },
	{ "pminsw", SSE_P, 0x00, 0x00, 0xea, 0 },
	{ "pminub", SSE_P, 0x00, 0x00, 0xda, 0 },
	{ "pminud", SSE_X, 0x66, 0x38, 0x3b, 0 },
	{ "pminuw", SSE_X, 0x66, 0x38, 0x3a, 0 },
	{ "pmovmskb", SSE_GP, 0x00, 0x00, 0xd7, 0 },
	{ "pmovsxbd", SSE_X, 0x66, 0x38, 0x21, 0 },
	{ "pmovsxbq", SSE_X, 0x66, 0x38, 0x22, 0 },
	{ "pmovsxbw", SSE_X, 0x66, 0x38, 0x20, 0 },
	{ "pmovsxdq", SSE_X, 0x66, 0x38, 0x25, 0 },
	{ "pmovsxwd", SSE_X, 0x66, 0x38, 0x23, 0 },
	{ "pmovsxwq", SSE_X, 0x66, 0x38, 0x24, 0 },
	{ "pmovzxbd", SSE_X, 0x66, 0x38, 0x31, 0 },
	{ "pmovzxbq", SSE_X, 0x66, 0x38, 0x32, 0 },
	{ "pmovzxbw", SSE_X, 0x66, 0x38, 0x30, 0 },
	{ "pmovzxdq", SSE_X, 0x66, 0x38, 0x35, 0 },
	{ "pmovzxwd", SSE_X, 0x66, 0x38, 0x33, 0 },
	{ "pmovzxwq", SSE_X, 0x66, 0x38, 0x34, 0 },
	{ "pmuldq", SSE_X, 0x66, 0x38, 0x28, 0 },
	{ "pmulhrsw", SSE_P, 0x00, 0x38, 0x0b, 0 },
	{ "pmulhuw", SSE_P, 0x00, 0x00, 0xe4, 0 },
	{ "pmulhw", SSE_P, 0x00, 0x00, 0xe5, 0 },
	{ "pmulld", SSE_X, 0x66, 0x38, 0x40, 0 },
	{ "pmullw", SSE_P, 0x00, 0x00, 0xd5, 0 },
	{ "pmuludq", SSE_P, 0x00, 0x00, 0xf4, 0 },
	{ "por", SSE_P, 0x00, 0x00, 0xeb, 0 },
	{ "psadbw", SSE_P, 0x00, 0x00, 0xf6, 0 },
	{ "pshufb", SSE_P, 0x00, 0x38, 0x00, 0 },
	{ "pshufd", SSE_XI, 0x66, 0x00, 0x70, 0 },
	{ "pshufhw", SSE_XI, 0xf3, 0x00, 0x70, 0 },
	{ "pshuflw", SSE_XI, 0xf2, 0x00, 0x70, 0 },
	{ "pshufw", SSE_MI, 0x00, 0x00, 0x70, 0 },
	{ "psignb", SSE_P, 0x00, 0x38, 0x08, 0 },
	{ "psignd", SSE_P, 0x00, 0x38, 0x0a, 0 },
	{ "psignw", SSE_P, 0x00, 0x38, 0x09, 0 },
	{ "pslld", SSE_P, 0x00, 0x00, 0xf2, 0 },
	{ "pslld", SSE_SH, 0x00, 0x00, 0x72, 6 },
	{ "pslldq", SSE_SH, 0x66, 0x00, 0x73, 7 },
	{ "psllq", SSE_P, 0x00, 0x00, 0xf3, 0 },
	{ "psllq", SSE_SH, 0x00, 0x00, 0x73, 6 },
	{ "psllw", SSE_P, 0x00, 0x00, 0xf1, 0 },
	{ "psllw", SSE_SH, 0x00, 0x00, 0x71, 6 },
	{ "psrad", SSE_P, 0x00, 0x00, 0xe2, 0 },
	{ "psrad", SSE_SH, 0x00, 0x00, 0x72, 4 },
	{ "psraw", SSE_P, 0x00, 0x00, 0xe1, 0 },
	{ "psraw", SSE_SH, 0x00, 0x00, 0x71, 4 },
	{ "psrld", SSE_P, 0x00, 0x00, 0xd2, 0 },
	{ "psrld", SSE_SH, 0x00, 0x00, 0x72, 2 },
	{ "psrldq", SSE_SH, 0x66, 0x00, 0x73, 3 },
	{ "psrlq", SSE_P, 0x00, 0x00, 0xd3, 0 },
	{ "psrlq", SSE_SH, 0x00, 0x00, 0x73, 2 },
	{ "psrlw", SSE_P, 0x00, 0x00, 0xd1, 0 },
	{ "psrlw", SSE_SH, 0x00, 0x00, 0x71, 2 },
	{ "psubb", SSE_P, 0x00, 0x00, 0xf8, 0 },
	{ "psubd", SSE_P, 0x00, 0x00, 0xfa, 0 },
	{ "psubq", SSE_P, 0x00, 0x00, 0xfb, 0 },
	{ "psubsb", SSE_P, 0x00, 0x00, 0xe8, 0 },
	{ "psubsw", SSE_P, 0x00, 0x00, 0xe9, 0 },
	{ "psubusb", SSE_P, 0x00, 0x00, 0xd8, 0 },
	{ "psubusw", SSE_P, 0x00, 0x00, 0xd9, 0 },
	{ "psubw", SSE_P, 0x00, 0x00, 0xf9, 0 },
	{ "ptest", SSE_X, 0x66, 0x38, 0x17, 0 },
	{ "punpckhbw", SSE_P, 0x00, 0x00, 0x68, 0 },
	{ "punpckhdq", SSE_P, 0x00, 0x00, 0x6a, 0 },
	{ "punpckhqdq", SSE_X, 0x66, 0x00, 0x6d, 0 },
	{ "punpckhwd", SSE_P, 0x00, 0x00, 0x69, 0 },
	{ "punpcklbw", SSE_P, 0x00, 0x00, 0x60, 0 },
	{ "punpckldq", SSE_P, 0x00, 0x00, 0x62, 0 },
	{ "punpcklqdq", SSE_X, 0x66, 0x00, 0x6c, 0 },
	{ "punpcklwd", SSE_P, 0x00, 0x00, 0x61, 0 },
	{ "pxor", SSE_P, 0x00, 0x00, 0xef, 0 },
	{ "rcpps", SSE_X, 0x00, 0x00, 0x53, 0 },
	{ "rcpss", SSE_X, 0xf3, 0x00, 0x53, 0 },
	{ "roundpd", SSE_XI, 0x66, 0x3a, 0x09, 0 },
	{ "roundps", SSE_XI, 0x66, 0x3a, 0x08, 0 },
	{ "roundsd", SSE_XI, 0x66, 0x3a, 0x0b, 0 },
	{ "roundss", SSE_XI, 0x66, 0x3a, 0x0a, 0 },
	{ "rsqrtps", SSE_X, 0x00, 0x00, 0x52, 0 },
	{ "rsqrtss", SSE_X, 0xf3, 0x00, 0x52, 0 },
	{ "sha1msg1", SSE_X, 0x00, 0x38, 0xc9, 0 },
	{ "sha1msg2", SSE_X, 0x00, 0x38, 0xca, 0 },
	{ "sha1nexte", SSE_X, 0x00, 0x38, 0xc8, 0 },
	{ "sha1rnds4", SSE_XI, 0x00, 0x3a, 0xcc, 0 },
	{ "sha256msg1", SSE_X, 0x00, 0x38, 0xcc, 0 },
	{ "sha256msg2", SSE_X, 0x00, 0x38, 0xcd, 0 },
	{ "sha256rnds2", SSE_XV, 0x00, 0x38, 0xcb, 0 },
	{ "shufpd", SSE_XI, 0x66, 0x00, 0xc6, 0 },
	{ "shufps", SSE_XI, 0x00, 0x00, 0xc6, 0 },
	{ "sqrtpd", SSE_X, 0x66, 0x00, 0x51, 0 },
	{ "sqrtps", SSE_X, 0x00, 0x00, 0x51, 0 },
	{ "sqrtsd", SSE_X, 0xf2, 0x00, 0x51, 0 },
	{ "sqrtss", SSE_X, 0xf3, 0x00, 0x51, 0 },
	{ "subpd", SSE_X, 0x66, 0x00, 0x5c, 0 },
	{ "subps", SSE_X, 0x00, 0x00, 0x5c, 0 },
	{ "subsd", SSE_X, 0xf2, 0x00, 0x5c, 0 },
	{ "subss", SSE_X, 0xf3, 0x00, 0x5c, 0 },
	{ "ucomisd", SSE_X, 0x66, 0x00, 0x2e, 0 },
	{ "ucomiss", SSE_X, 0x00, 0x00, 0x2e, 0 },
	{ "unpckhpd", SSE_X, 0x66, 0x00, 0x15, 0 },
	{ "unpckhps", SSE_X, 0x00, 0x00, 0x15, 0 },
	{ "unpcklpd", SSE_X, 0x66, 0x00, 0x14, 0 },
	{ "unpcklps", SSE_X, 0x00, 0x00, 0x14, 0 },
	{ "xorpd", SSE_X, 0x66, 0x00, 0x57, 0 },
	{ "xorps", SSE_X, 0x00, 0x00, 0x57, 0 },
};

#define SSE_IS_XMM(o) (((o)->type & OT_XMMREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_MMX(o) (((o)->type & OT_MMXREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_GPR(o) (((o)->type & OT_GPREG & ~OT_REGALL) && !((o)->type & OT_MEMORY))
#define SSE_IS_MEM(o) ((o)->type & OT_MEMORY)
#define SSE_IS_IMM(o) ((o)->type & OT_CONSTANT)

static int sse_regnum(const Operand *o) {
	return (o->reg & 7) | ((o->reg & 8) || o->extended? 8: 0);
}

// imm8 operand: the sign is kept apart from the value, so apply it before checking the range
static bool sse_imm8(const Operand *o, ut8 *out) {
	st64 v = (st64)o->immediate;
	if (o->sign < 0) {
		v = -v;
	}
	if (v < -128 || v > 255) {
		return false;
	}
	*out = (ut8)v;
	return true;
}

// an explicit size on a memory operand must be one the instruction reads or writes
static bool sse_mem_size_ok(const Operand *o, ut32 sizes) {
	const ut32 size = o->dest_size & (ALL_SIZE | OT_TBYTE);
	return !size || (size & sizes);
}

static bool sse_name_is(const SseRow *r, const char *names) {
	const size_t n = strlen (r->name);
	const char *p = names;
	while (*p) {
		const char *sp = strchr (p, ' ');
		const size_t l = sp? (size_t)(sp - p): strlen (p);
		if (l == n && !strncmp (p, r->name, l)) {
			return true;
		}
		p += l + (sp? 1: 0);
	}
	return false;
}

// memory sizes the row accepts: scalar single is 4 bytes, scalar double 8, packed 16 (8 for mm)
static ut32 sse_msize(const SseRow *r, bool mmx) {
	switch (r->kind) {
	case SSE_XM:
	case SSE_SM:
		return OT_QWORD;
	case SSE_MX:
		return sse_name_is (r, "cvtpd2pi cvttpd2pi")? OT_OWORD: OT_QWORD;
	default:
		break;
	}
	if (mmx) {
		return sse_name_is (r, "punpcklbw punpcklwd punpckldq")? (OT_DWORD | OT_QWORD): OT_QWORD;
	}
	if (sse_name_is (r, "movlps movlpd movhps movhpd movddup cvtps2pd cvtdq2pd cvtsd2ss cvtsd2si cvttsd2si pmovsxbw pmovsxwd pmovsxdq pmovzxbw pmovzxwd pmovzxdq")) {
		return OT_QWORD;
	}
	if (sse_name_is (r, "cvtss2sd cvtss2si cvttss2si insertps pmovsxbd pmovsxwq pmovzxbd pmovzxwq")) {
		return OT_DWORD;
	}
	if (sse_name_is (r, "pmovsxbq pmovzxbq")) {
		return OT_WORD;
	}
	const size_t l = strlen (r->name);
	if (l > 2 && !strcmp (r->name + l - 2, "ss")) {
		return OT_DWORD;
	}
	if (l > 2 && !strcmp (r->name + l - 2, "sd")) {
		return OT_QWORD;
	}
	return OT_OWORD;
}

// size of the element moved by pinsr* and pextr*
static ut32 sse_elem_size(const SseRow *r) {
	switch (r->opc) {
	case 0x14:
	case 0x20:
		return OT_BYTE;
	case 0xc4:
	case 0x15:
		return OT_WORD;
	case 0x16:
	case 0x22:
		return r->ext? OT_QWORD: OT_DWORD;
	}
	return OT_DWORD;
}

// the r/m operand: a register, or memory of an accepted size, unless the row is restricted to one of them
static bool sse_rm_ok(const SseRow *r, const Operand *o, bool mmx) {
	if (SSE_IS_MEM (o)) {
		return r->form != SSE_FR && sse_mem_size_ok (o, sse_msize (r, mmx));
	}
	return r->form != SSE_FM;
}

// prefix, rex, 0f escape, opcode and modrm for reg and an xmm, mm or memory r/m
static int sse_emit(RArchSession *a, ut8 *data, const SseRow *r, int reg, const Operand *rm, bool rm_is_reg, bool wide) {
	ut8 modrm[16];
	ut8 rex = (reg & 8)? 4: 0;
	int n;
	int l = 0;
	if (wide) {
		rex |= 8;
	}
	if (rm_is_reg) {
		const int num = sse_regnum (rm);
		if (num & 8) {
			rex |= 1;
		}
		modrm[0] = 0xc0 | (reg & 7) << 3 | (num & 7);
		n = 1;
	} else {
		n = encode_mem (modrm, reg & 7, rm, &rex);
		if (n < 0) {
			return -1;
		}
		if (mem_needs_addr32 (a, rm)) {
			data[l++] = 0x67;
		}
	}
	if (rex && a->config->bits != 64) {
		return -1;
	}
	if (r->pfx) {
		data[l++] = r->pfx;
	}
	if (rex) {
		data[l++] = 0x40 | rex;
	}
	data[l++] = 0x0f;
	if (r->map) {
		data[l++] = r->map;
	}
	data[l++] = r->opc;
	memcpy (data + l, modrm, n);
	return l + n;
}

// emit the row, then the imm8 operand when there is one
static int sse_emit_imm(RArchSession *a, ut8 *data, const SseRow *r, int reg, const Operand *rm, bool rm_is_reg, bool wide, const Operand *imm) {
	ut8 v;
	if (!sse_imm8 (imm, &v)) {
		return -1;
	}
	int l = sse_emit (a, data, r, reg, rm, rm_is_reg, wide);
	if (l > 0) {
		data[l++] = v;
	}
	return l;
}

static int opsse_row(RArchSession *a, ut8 *data, const Opcode *op, const SseRow *r) {
	const Operand *o0 = &op->operands[0];
	const Operand *o1 = &op->operands[1];
	const Operand *o2 = &op->operands[2];
	const int cnt = op->operands_count;
	SseRow row = *r;
	switch (r->kind) {
	case SSE_X:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, false)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_R:
		if (cnt == 2 && SSE_IS_XMM (o0) && SSE_IS_XMM (o1)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, true, false);
		}
		break;
	case SSE_S:
		if (cnt == 2 && SSE_IS_MEM (o0) && SSE_IS_XMM (o1) && sse_mem_size_ok (o0, sse_msize (r, false))) {
			return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
		}
		break;
	case SSE_P:
	case SSE_PI:
	case SSE_MI: {
		const int want = (r->kind == SSE_P)? 2: 3;
		if (cnt != want || (want == 3 && !SSE_IS_IMM (o2))) {
			break;
		}
		if (SSE_IS_MMX (o0) && (SSE_IS_MMX (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, true)) {
			row.pfx = 0;
		} else if (r->kind != SSE_MI && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, false)) {
			row.pfx = 0x66;
		} else {
			break;
		}
		if (want == 3) {
			return sse_emit_imm (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false, o2);
		}
		return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
	}
	case SSE_XA:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, false)) {
			const int l = sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
			if (l > 0) {
				data[l] = r->ext;
				return l + 1;
			}
			return l;
		}
		break;
	case SSE_XI:
		if (cnt == 3 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && SSE_IS_IMM (o2) && sse_rm_ok (r, o1, false)) {
			return sse_emit_imm (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false, o2);
		}
		break;
	case SSE_SH:
		if (cnt == 2 && (SSE_IS_XMM (o0) || SSE_IS_MMX (o0)) && SSE_IS_IMM (o1)) {
			if (SSE_IS_XMM (o0) && !r->pfx) {
				row.pfx = 0x66;
			} else if (SSE_IS_MMX (o0)) {
				if (r->pfx) {
					break; // psrldq and pslldq have no mm form
				}
				row.pfx = 0;
			}
			return sse_emit_imm (a, data, &row, r->ext, o0, true, false, o1);
		}
		break;
	case SSE_GX:
		// cvtss2si and friends take a 32 or 64 bit register, REX.W selects the 64 bit one
		if (cnt == 2 && SSE_IS_GPR (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, false)) {
			if (!(o0->type & (OT_DWORD | OT_QWORD))) {
				break;
			}
			// the mask is zero extended, so REX.W makes no difference for movmskps
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), r->form != SSE_FR && (o0->type & OT_QWORD));
		}
		break;
	case SSE_GP:
		if (cnt == 2 && SSE_IS_GPR (o0) && (o0->type & OT_DWORD) && (SSE_IS_XMM (o1) || SSE_IS_MMX (o1))) {
			row.pfx = SSE_IS_XMM (o1)? 0x66: 0;
			return sse_emit (a, data, &row, sse_regnum (o0), o1, true, false);
		}
		break;
	case SSE_XG:
		// cvtsi2ss and cvtsi2sd: a 32 or 64 bit source selects REX.W
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_GPR (o1) || SSE_IS_MEM (o1))) {
			if (SSE_IS_GPR (o1) && !(o1->type & (OT_DWORD | OT_QWORD))) {
				break;
			}
			if (SSE_IS_MEM (o1) && !sse_mem_size_ok (o1, OT_DWORD | OT_QWORD)) {
				break;
			}
			return sse_emit (a, data, &row, sse_regnum (o0), o1, SSE_IS_GPR (o1), (o1->type | o1->dest_size) & OT_QWORD);
		}
		break;
	case SSE_XV:
		if (cnt == 3 && SSE_IS_XMM (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && SSE_IS_XMM (o2) && sse_regnum (o2) == 0 && sse_rm_ok (r, o1, false)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_XM:
		if (cnt == 2 && SSE_IS_XMM (o0) && (SSE_IS_MMX (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, true)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_MX:
		if (cnt == 2 && SSE_IS_MMX (o0) && (SSE_IS_XMM (o1) || SSE_IS_MEM (o1)) && sse_rm_ok (r, o1, false)) {
			return sse_emit (a, data, &row, sse_regnum (o0), o1, !SSE_IS_MEM (o1), false);
		}
		break;
	case SSE_SM:
		if (cnt == 2 && SSE_IS_MEM (o0) && SSE_IS_MMX (o1) && sse_mem_size_ok (o0, OT_QWORD)) {
			return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
		}
		break;
	case SSE_GXI:
		if (cnt == 3 && SSE_IS_GPR (o0) && (o0->type & OT_DWORD) && (SSE_IS_XMM (o1) || SSE_IS_MMX (o1)) && SSE_IS_IMM (o2)) {
			row.pfx = SSE_IS_XMM (o1)? 0x66: 0;
			return sse_emit_imm (a, data, &row, sse_regnum (o0), o1, true, false, o2);
		}
		break;
	case SSE_IG:
		// the register is as wide as the element: pinsrq takes r64, the others r32
		if (cnt == 3 && SSE_IS_IMM (o2) && (SSE_IS_GPR (o1) || SSE_IS_MEM (o1))) {
			const ut32 elem = sse_elem_size (r);
			if (SSE_IS_GPR (o1)? !(o1->type & (r->ext? OT_QWORD: OT_DWORD)): !sse_mem_size_ok (o1, elem)) {
				break;
			}
			if (r->opc == 0xc4 && SSE_IS_MMX (o0)) {
				row.pfx = 0; // pinsrw mm, r32/m16, imm8
			} else if (r->opc == 0xc4) {
				row.pfx = 0x66;
			}
			if (SSE_IS_XMM (o0) || (r->opc == 0xc4 && SSE_IS_MMX (o0))) {
				return sse_emit_imm (a, data, &row, sse_regnum (o0), o1, SSE_IS_GPR (o1), r->ext, o2);
			}
		}
		break;
	case SSE_EI:
		if (cnt == 3 && SSE_IS_XMM (o1) && SSE_IS_IMM (o2) && (SSE_IS_GPR (o0) || SSE_IS_MEM (o0))) {
			const ut32 elem = sse_elem_size (r);
			if (SSE_IS_GPR (o0)? !(o0->type & (r->ext? OT_QWORD: OT_DWORD)): !sse_mem_size_ok (o0, elem)) {
				break;
			}
			return sse_emit_imm (a, data, &row, sse_regnum (o1), o0, SSE_IS_GPR (o0), r->ext, o2);
		}
		break;
	}
	return -1;
}

// first row named like the mnemonic, rows are sorted by name so a miss costs a binary search
static size_t sse_first_row(const char *mnemonic) {
	size_t lo = 0;
	size_t hi = R_ARRAY_SIZE (sse_rows);
	while (lo < hi) {
		const size_t mid = lo + (hi - lo) / 2;
		if (r_str_casecmp (sse_rows[mid].name, mnemonic) < 0) {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	return lo;
}

static int opsse(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	size_t i;
	for (i = sse_first_row (op->mnemonic); i < R_ARRAY_SIZE (sse_rows); i++) {
		if (r_str_casecmp (sse_rows[i].name, op->mnemonic)) {
			break;
		}
		int l = opsse_row (a, data, op, &sse_rows[i]);
		if (l > 0) {
			return l;
		}
	}
	return -1;
}

// movd and movq between mm or xmm registers, general purpose registers and memory
static int opmovdq(RArchSession *a, ut8 *data, const Opcode *op) {
	is_valid_registers (op);
	if (op->operands_count != 2) {
		return -1;
	}
	const bool is_q = !strcmp (op->mnemonic, "movq");
	const Operand *o0 = &op->operands[0];
	const Operand *o1 = &op->operands[1];
	SseRow row = { op->mnemonic, SSE_X, 0, 0, 0, 0, 0 };
	const bool x0 = SSE_IS_XMM (o0), x1 = SSE_IS_XMM (o1);
	const bool m0 = SSE_IS_MMX (o0), m1 = SSE_IS_MMX (o1);
	const bool g0 = SSE_IS_GPR (o0), g1 = SSE_IS_GPR (o1);
	const bool e0 = SSE_IS_MEM (o0), e1 = SSE_IS_MEM (o1);
	// movd takes r/m32, movq r/m64. movd with a 64 bit register is the movq encoding (REX.W)
	const ut32 msz = is_q? OT_QWORD: OT_DWORD;
	if ((x0 || m0) && (g1 || (e1 && !is_q))) {
		if (g1? !((o1->type & OT_QWORD) || (!is_q && (o1->type & OT_DWORD))): !sse_mem_size_ok (o1, msz)) {
			return -1;
		}
		row.pfx = x0? 0x66: 0;
		row.opc = 0x6e;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, g1, g1 && (o1->type & OT_QWORD));
	}
	if ((x1 || m1) && (g0 || (e0 && !is_q))) {
		if (g0? !((o0->type & OT_QWORD) || (!is_q && (o0->type & OT_DWORD))): !sse_mem_size_ok (o0, msz)) {
			return -1;
		}
		row.pfx = x1? 0x66: 0;
		row.opc = 0x7e;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, g0, g0 && (o0->type & OT_QWORD));
	}
	if (!is_q) {
		return -1;
	}
	if (m0 && (m1 || e1) && (!e1 || sse_mem_size_ok (o1, OT_QWORD))) {
		row.opc = 0x6f;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, m1, false);
	}
	if (e0 && m1 && sse_mem_size_ok (o0, OT_QWORD)) {
		row.opc = 0x7f;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
	}
	if (x0 && (x1 || e1) && (!e1 || sse_mem_size_ok (o1, OT_QWORD))) {
		row.pfx = 0xf3;
		row.opc = 0x7e;
		return sse_emit (a, data, &row, sse_regnum (o0), o1, x1, false);
	}
	if (e0 && x1 && sse_mem_size_ok (o0, OT_QWORD)) {
		row.pfx = 0x66;
		row.opc = 0xd6;
		return sse_emit (a, data, &row, sse_regnum (o1), o0, false, false);
	}
	return -1;
}

// the vector mnemonics are not in oplookup, they are found in the sorted sse_rows
static const LookupTable x86nz_vector_entry = { "", 0, &opsse, 0, 0 };

static const LookupTable *x86nz_vector_lookup(const char *mnemonic) {
	const size_t i = sse_first_row (mnemonic);
	if (i < R_ARRAY_SIZE (sse_rows) && !r_str_casecmp (sse_rows[i].name, mnemonic)) {
		return &x86nz_vector_entry;
	}
	return NULL;
}
