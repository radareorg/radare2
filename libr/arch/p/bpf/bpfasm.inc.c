// strict number: whole token must be consumed and fit in [lo, hi]
static bool parse_number(const char *t, st64 lo, st64 hi, st64 *out) {
	const char *d = t + (*t == '-' || *t == '+');
	if (!isdigit ((ut8)*d)) {
		return false;
	}
	char *end = NULL;
	errno = 0;
	st64 v;
	if (*t == '-') {
		v = strtoll (t, &end, 0);
	} else {
		const ut64 u = strtoull (d, &end, 0);
		if (u > (ut64)INT64_MAX) {
			return false;
		}
		v = (st64)u;
	}
	if (errno || !end || *end || v < lo || v > hi) {
		return false;
	}
	*out = v;
	return true;
}

static bool parse_register(const char *t, int *reg) {
	if ((t[0] | 32) != 'r' || !isdigit ((ut8)t[1])) {
		return false;
	}
	char *end = NULL;
	const long v = strtol (t + 1, &end, 10);
	if (*end || v < 0 || v > 10) {
		return false;
	}
	*reg = (int)v;
	return true;
}

// parses "[rN]" or "[rN+off]" at op[*i], moves *i past the closing bracket.
// The offset is signed, or the raw hex bits (up to 0xffff) that capstone prints
static bool parse_mem(bpf_token *op, int opc, int *i, int *reg, st64 *off, st64 lo, st64 hi) {
	int n = *i;
	if (n + 2 >= opc || !TOKEN_EQ (op[n], "[") || !parse_register (op[n + 1], reg)) {
		return false;
	}
	n += 2;
	*off = 0;
	if (n < opc && (op[n][0] == '+' || op[n][0] == '-')) {
		if (!parse_number (op[n], lo, hi, off)) {
			return false;
		}
		n++;
	}
	if (n >= opc || !TOKEN_EQ (op[n], "]")) {
		return false;
	}
	*i = n + 1;
	return true;
}

#define OFF_MIN (-0x8000)
#define OFF_MAX 0xffff
#define IMM_MIN (-0x80000000LL)
#define IMM_MAX 0xffffffffLL

#define PARSE_REG(_tok, _out) do { \
	int __v = -1; \
	PARSE_NEED (parse_register ((_tok), &__v)); \
	_out = __v; \
} while (0)
#define EMIT(_opc,_dst,_src,_off,_imm) do { \
	out[0] = (_opc); \
	out[1] = (((_src)&0x0f) << 4) | ((_dst)&0x0f); \
	r_write_le16 (out + 2, (st16)(_off)); \
	r_write_le32 (out + 4, (ut32)(_imm)); \
	*outlen = 8; \
	return true; \
} while (0)
// ALU ops (imm/reg), shared by the 32 and 64 bit forms
#define ALUI(_opk,_opx) do { \
	PARSE_NEED (opc == 3); \
	PARSE_REG (op[0], rd); \
	PARSE_STR (op[1], ","); \
	if (((op[2][0]|32) == 'r')) { PARSE_REG (op[2], rs); EMIT ((_opx), rd, rs, 0, 0); } \
	else { \
		st64 __imm = 0; \
		PARSE_NEED (parse_number (op[2], IMM_MIN, IMM_MAX, &__imm)); \
		EMIT ((_opk), rd, 0, 0, (ut32)__imm); \
	} \
} while (0)
#define ALU64(_opk,_opx) ALUI (_opk, _opx)
#define ALU32(_opk,_opx) ALUI (_opk, _opx)
#define JCC(_opk,_opx) do { \
	st64 __off = 0, __imm = 0; \
	PARSE_NEED (opc == 5); \
	PARSE_REG (op[0], rd); \
	PARSE_STR (op[1], ","); \
	if (((op[2][0]|32) == 'r')) { PARSE_REG (op[2], rs); } else { rs = -1; } \
	PARSE_STR (op[3], ","); \
	PARSE_NEED (parse_number (op[4], OFF_MIN, OFF_MAX, &__off)); \
	if (rs >= 0) { EMIT ((_opx), rd, rs, __off, 0); } \
	PARSE_NEED (parse_number (op[2], IMM_MIN, IMM_MAX, &__imm)); \
	EMIT ((_opk), rd, 0, __off, (ut32)__imm); \
} while (0)

// the parser writes little endian fields, big endian targets want the offset
// and immediate of every 8 byte slot swapped and the dst/src nibbles exchanged
static void swap_ebpf_fields(ut8 *b, int len) {
	int i;
	for (i = 0; i + 8 <= len; i += 8) {
		b[i + 1] = (b[i + 1] << 4) | (b[i + 1] >> 4);
		r_write_be16 (b + i + 2, r_read_le16 (b + i + 2));
		r_write_be32 (b + i + 4, r_read_le32 (b + i + 4));
	}
}

static inline bool parse_instruction(RBpfSockFilter *f, BPFAsmParser *p, ut64 pc, RBpfDialect dialect, ut8 *out, int *outlen) {
	const char *mnemonic_tok = token_next (p);
	PARSE_NEED_TOKEN (mnemonic_tok);
	int mlen = r_str_nlen (mnemonic_tok, 16);
	if (mlen < 2 || mlen > 15) {
		R_LOG_ERROR ("invalid mnemonic");
		return false;
	}

	char mnemonic[16] = {0};
	strncpy (mnemonic, mnemonic_tok, 15);

	int opc;
	bpf_token op[11] = {0};
	if (dialect != R_BPF_DIALECT_EXTENDED) {
		for (opc = 0; opc < (int)(sizeof (op) / sizeof (op[0]));) {
			const char *t = token_next (p);
			if (t == NULL) {
				break;
			}
			strncpy (op[opc++], t, TOKEN_MAX_LEN);
		}
		PARSE_NEED (!p->overflow);
	} else {
		opc = 0;
	}

	if (dialect == R_BPF_DIALECT_EXTENDED) {
		// eBPF assembler fast-path for common instructions
		// Encoding: out[0]=opcode, out[1]=(src<<4)|dst, out[2..3]=off(le16), out[4..7]=imm(le32)
		int opc = 0;
		bpf_token op[12] = {0};
		for (opc = 0; opc < (int)(sizeof (op) / sizeof (op[0])); opc++) {
			const char *t = token_next (p);
			if (!t) break;
			strncpy (op[opc], t, TOKEN_MAX_LEN);
		}
		PARSE_NEED (!p->overflow);
		// helpers
		int rd, rs;

		// exit
		if (TOKEN_EQ (mnemonic, "exit")) {
			PARSE_NEED (opc == 0);
			EMIT (0x95, 0, 0, 0, 0);
		}
		// call imm
		if (TOKEN_EQ (mnemonic, "call")) {
			PARSE_NEED (opc == 1);
			st64 imm = 0;
			PARSE_NEED (parse_number (op[0], IMM_MIN, IMM_MAX, &imm));
			EMIT (0x85, 0, 0, 0, (ut32)imm);
		}
		// ja/jmp +off
		if (TOKEN_EQ (mnemonic, "ja") || TOKEN_EQ (mnemonic, "jmp")) {
			PARSE_NEED (opc == 1);
			st64 off = 0;
			PARSE_NEED (parse_number (op[0], OFF_MIN, OFF_MAX, &off));
			EMIT (0x05, 0, 0, off, 0);
		}
		if (TOKEN_EQ (mnemonic, "mov64")) { ALU64 (0xb7, 0xbf); }
		if (TOKEN_EQ (mnemonic, "mov")) { ALU32 (0xb4, 0xbc); }
		if (TOKEN_EQ (mnemonic, "add64")) { ALU64 (0x07, 0x0f); }
		if (TOKEN_EQ (mnemonic, "sub64")) { ALU64 (0x17, 0x1f); }
		if (TOKEN_EQ (mnemonic, "mul64")) { ALU64 (0x27, 0x2f); }
		if (TOKEN_EQ (mnemonic, "div64")) { ALU64 (0x37, 0x3f); }
		if (TOKEN_EQ (mnemonic, "or64")) { ALU64 (0x47, 0x4f); }
		if (TOKEN_EQ (mnemonic, "and64")) { ALU64 (0x57, 0x5f); }
		if (TOKEN_EQ (mnemonic, "lsh64")) { ALU64 (0x67, 0x6f); }
		if (TOKEN_EQ (mnemonic, "rsh64")) { ALU64 (0x77, 0x7f); }
		if (TOKEN_EQ (mnemonic, "xor64")) { ALU64 (0xa7, 0xaf); }
		if (TOKEN_EQ (mnemonic, "mod64")) { ALU64 (0x97, 0x9f); }
		if (TOKEN_EQ (mnemonic, "arsh64")) { ALU64 (0xc7, 0xcf); }
		if (TOKEN_EQ (mnemonic, "add")) {
			if (opc == 1) {
				st64 imm = 0;
				PARSE_NEED (parse_number (op[0], IMM_MIN, IMM_MAX, &imm));
				EMIT (0x04, 0, 0, 0, (ut32)imm);
			}
			ALU32 (0x04, 0x0c);
		}
		if (TOKEN_EQ (mnemonic, "sub")) { ALU32 (0x14, 0x1c); }
		if (TOKEN_EQ (mnemonic, "mul")) { ALU32 (0x24, 0x2c); }
		if (TOKEN_EQ (mnemonic, "div")) { ALU32 (0x34, 0x3c); }
		if (TOKEN_EQ (mnemonic, "or"))  { ALU32 (0x44, 0x4c); }
		if (TOKEN_EQ (mnemonic, "and")) { ALU32 (0x54, 0x5c); }
		if (TOKEN_EQ (mnemonic, "lsh")) { ALU32 (0x64, 0x6c); }
		if (TOKEN_EQ (mnemonic, "rsh")) { ALU32 (0x74, 0x7c); }
		if (TOKEN_EQ (mnemonic, "xor")) { ALU32 (0xa4, 0xac); }
		if (TOKEN_EQ (mnemonic, "mod")) { ALU32 (0x94, 0x9c); }
		if (TOKEN_EQ (mnemonic, "arsh")) { ALU32 (0xc4, 0xcc); }
		// neg/neg64
		if (TOKEN_EQ (mnemonic, "neg64") || TOKEN_EQ (mnemonic, "neg")) {
			PARSE_NEED (opc == 1);
			PARSE_REG (op[0], rd);
			EMIT (TOKEN_EQ (mnemonic, "neg64") ? 0x87 : 0x84, rd, 0, 0, 0);
		}
		// loads: ldx[b|h|w|dw] rd, [rs+off]
		if (TOKEN_EQ (mnemonic, "ldxb") || TOKEN_EQ (mnemonic, "ldxh") || TOKEN_EQ (mnemonic, "ldxw") || TOKEN_EQ (mnemonic, "ldxdw")) {
			ut8 base = TOKEN_EQ (mnemonic, "ldxb")? 0x71: TOKEN_EQ (mnemonic, "ldxh")? 0x69: TOKEN_EQ (mnemonic, "ldxw")? 0x61: 0x79;
			int i = 0;
			st64 off = 0;
			PARSE_NEED (opc >= 2 && parse_register (op[0], &rd) && TOKEN_EQ (op[1], ","));
			i = 2;
			PARSE_NEED (parse_mem (op, opc, &i, &rs, &off, OFF_MIN, OFF_MAX) && i == opc);
			EMIT (base, rd, rs, off, 0);
		}
		// stores: stx[b|h|w|dw] [rd+off], rs
		if (TOKEN_EQ (mnemonic, "stxb") || TOKEN_EQ (mnemonic, "stxh") || TOKEN_EQ (mnemonic, "stxw") || TOKEN_EQ (mnemonic, "stxdw")) {
			ut8 base = TOKEN_EQ (mnemonic, "stxb")? 0x73: TOKEN_EQ (mnemonic, "stxh")? 0x6b: TOKEN_EQ (mnemonic, "stxw")? 0x63: 0x7b;
			int i = 0;
			st64 off = 0;
			PARSE_NEED (parse_mem (op, opc, &i, &rd, &off, OFF_MIN, OFF_MAX));
			PARSE_NEED (i + 2 == opc && TOKEN_EQ (op[i], ",") && parse_register (op[i + 1], &rs));
			EMIT (base, rd, rs, off, 0);
		}
		// stores of an immediate: stb/sth/stw/stdw [rd+off], imm
		if (TOKEN_EQ (mnemonic, "stb") || TOKEN_EQ (mnemonic, "sth") || TOKEN_EQ (mnemonic, "stw") || TOKEN_EQ (mnemonic, "stdw")) {
			ut8 base = TOKEN_EQ (mnemonic, "stb")? 0x72: TOKEN_EQ (mnemonic, "sth")? 0x6a: TOKEN_EQ (mnemonic, "stw")? 0x62: 0x7a;
			int i = 0;
			st64 off = 0, imm = 0;
			PARSE_NEED (parse_mem (op, opc, &i, &rd, &off, OFF_MIN, OFF_MAX));
			PARSE_NEED (i + 2 == opc && TOKEN_EQ (op[i], ",") && parse_number (op[i + 1], IMM_MIN, IMM_MAX, &imm));
			EMIT (base, rd, 0, off, (ut32)imm);
		}
		// legacy packet loads: ldw/ldh/ldb/lddw [imm] and [rs+imm], and the
		// capstone 6 spellings ldabs{w,h,b} [skb+imm] and ldind{w,h,b} [skb+rs]
		if (TOKEN_EQ (mnemonic, "ldw") || TOKEN_EQ (mnemonic, "ldh") || TOKEN_EQ (mnemonic, "ldb") || (TOKEN_EQ (mnemonic, "lddw") && opc > 0 && TOKEN_EQ (op[0], "["))) {
			ut8 base = TOKEN_EQ (mnemonic, "ldw")? 0x00: TOKEN_EQ (mnemonic, "ldh")? 0x08: TOKEN_EQ (mnemonic, "ldb")? 0x10: 0x18;
			st64 imm = 0;
			int i = 0;
			PARSE_NEED (opc >= 3 && TOKEN_EQ (op[0], "["));
			if ((op[1][0] | 32) == 'r') {
				PARSE_NEED (parse_mem (op, opc, &i, &rs, &imm, IMM_MIN, IMM_MAX) && i == opc);
				EMIT (0x40 | base, 0, rs, 0, (ut32)imm);
			}
			PARSE_NEED (opc == 3 && TOKEN_EQ (op[2], "]") && parse_number (op[1], IMM_MIN, IMM_MAX, &imm));
			EMIT (0x20 | base, 0, 0, 0, (ut32)imm);
		}
		if (!strncmp (mnemonic, "ldabs", 5) || !strncmp (mnemonic, "ldind", 5)) {
			const char sz = mnemonic[5];
			PARSE_NEED (sz && !mnemonic[6] && strchr ("whb", sz));
			ut8 base = sz == 'w'? 0x00: sz == 'h'? 0x08: 0x10;
			st64 imm = 0;
			PARSE_NEED (opc == 4 && TOKEN_EQ (op[0], "[") && TOKEN_EQ (op[1], "skb") && TOKEN_EQ (op[3], "]"));
			if (mnemonic[2] == 'a') {
				PARSE_NEED (parse_number (op[2], IMM_MIN, IMM_MAX, &imm));
				EMIT (0x20 | base, 0, 0, 0, (ut32)imm);
			}
			// the printer drops the immediate, only the zero one is recoverable
			PARSE_NEED (op[2][0] == '+' && parse_register (op[2] + 1, &rs));
			EMIT (0x40 | base, 0, rs, 0, 0);
		}
		// lddw rd, imm64 spans two slots
		if (TOKEN_EQ (mnemonic, "lddw")) {
			PARSE_NEED (opc == 3);
			PARSE_REG (op[0], rd);
			PARSE_STR (op[1], ",");
			PARSE_NEED (isdigit ((ut8)op[2][op[2][0] == '-'? 1: 0]));
			char *end = NULL;
			errno = 0;
			const bool neg = op[2][0] == '-';
			ut64 v64 = neg? (ut64)strtoll (op[2], &end, 0): strtoull (op[2], &end, 0);
			PARSE_NEED (!errno && end && !*end);
			memset (out, 0, 16);
			out[0] = 0x18;
			out[1] = rd & 0x0f;
			r_write_le32 (out + 4, (ut32)(v64 & UT32_MAX));
			r_write_le32 (out + 12, (ut32)(v64 >> 32));
			*outlen = 16;
			return true;
		}
		// callx rN, the register number is carried in the immediate
		if (TOKEN_EQ (mnemonic, "callx")) {
			PARSE_NEED (opc == 1);
			PARSE_REG (op[0], rs);
			EMIT (0x8d, 0, 0, 0, rs);
		}
		// byte swaps: le16/le32/le64/be16/be32/be64 rd
		if ((mnemonic[0] == 'l' || mnemonic[0] == 'b') && mnemonic[1] == 'e' && isdigit ((ut8)mnemonic[2])) {
			st64 bits = 0;
			PARSE_NEED (parse_number (mnemonic + 2, 16, 64, &bits) && (bits == 16 || bits == 32 || bits == 64));
			PARSE_NEED (opc == 1);
			PARSE_REG (op[0], rd);
			EMIT (mnemonic[0] == 'l'? 0xd4: 0xdc, rd, 0, 0, bits);
		}
		// conditionals: jeq/jne/jgt/jge ... with reg or imm
		if (TOKEN_EQ (mnemonic, "jeq")) { JCC (0x15, 0x1d); }
		if (TOKEN_EQ (mnemonic, "jne")) { JCC (0x55, 0x5d); }
		if (TOKEN_EQ (mnemonic, "jgt")) { JCC (0x25, 0x2d); }
		if (TOKEN_EQ (mnemonic, "jge")) { JCC (0x35, 0x3d); }
		if (TOKEN_EQ (mnemonic, "jset")) { JCC (0x45, 0x4d); }
		if (TOKEN_EQ (mnemonic, "jlt")) { JCC (0xa5, 0xad); }
		if (TOKEN_EQ (mnemonic, "jle")) { JCC (0xb5, 0xbd); }
		if (TOKEN_EQ (mnemonic, "jsgt")) { JCC (0x65, 0x6d); }
		if (TOKEN_EQ (mnemonic, "jsge")) { JCC (0x75, 0x7d); }
		if (TOKEN_EQ (mnemonic, "jslt")) { JCC (0xc5, 0xcd); }
		if (TOKEN_EQ (mnemonic, "jsle")) { JCC (0xd5, 0xdd); }

		// atomics: [a|af]{add,or,and,xor}[64] plus axchg64 and acmpxchg64, and the
		// older xaddw/xadddw/stxaddw/stxaddd spellings
		{
			static const struct { const char *name; ut8 op; ut32 imm; } atomics[] = {
				{ "aadd", 0xc3, 0x00 }, { "aor", 0xc3, 0x40 }, { "aand", 0xc3, 0x50 }, { "axor", 0xc3, 0xa0 },
				{ "afadd", 0xc3, 0x01 }, { "afor", 0xc3, 0x41 }, { "afand", 0xc3, 0x51 }, { "afxor", 0xc3, 0xa1 },
				{ "aadd64", 0xdb, 0x00 }, { "aor64", 0xdb, 0x40 }, { "aand64", 0xdb, 0x50 }, { "axor64", 0xdb, 0xa0 },
				{ "afadd64", 0xdb, 0x01 }, { "afor64", 0xdb, 0x41 }, { "afand64", 0xdb, 0x51 }, { "afxor64", 0xdb, 0xa1 },
				{ "axchg64", 0xdb, 0xe1 }, { "acmpxchg64", 0xdb, 0xf1 },
				{ "xaddw", 0xc3, 0x00 }, { "stxaddw", 0xc3, 0x00 },
				{ "xadddw", 0xdb, 0x00 }, { "stxaddd", 0xdb, 0x00 },
				{ NULL, 0, 0 }
			};
			int k;
			for (k = 0; atomics[k].name; k++) {
				if (TOKEN_EQ (mnemonic, atomics[k].name)) {
					int i = 0;
					st64 off = 0;
					PARSE_NEED (parse_mem (op, opc, &i, &rd, &off, OFF_MIN, OFF_MAX));
					PARSE_NEED (i + 2 == opc && TOKEN_EQ (op[i], ",") && parse_register (op[i + 1], &rs));
					EMIT (atomics[k].op, rd, rs, off, atomics[k].imm);
				}
			}
		}

		return false;
	}

	if (TOKEN_EQ (mnemonic, "txa")) {
		f->code = BPF_MISC_TXA;
		return true;
	}
	if (TOKEN_EQ (mnemonic, "tax")) {
		f->code = BPF_MISC_TAX;
		return true;
	}

	if (TOKEN_EQ (mnemonic, "ret")) {
		f->code = BPF_RET;
		PARSE_NEED (opc == 1);
		if (is_k_tok (op[0])) {
			f->code |= BPF_K;
			return parse_k (f, op[0]);
		} else if (TOKEN_EQ (op[0], "x")) {
			f->code |= BPF_X;
			return true;
		} else if (TOKEN_EQ (op[0], "a")) {
			f->code |= BPF_A;
			return true;
		} else {
			return false;
		}
	}

	if (strncmp (mnemonic, "ld", 2) == 0) {
		return parse_ld (f, mnemonic, opc, op);
	}

	if (strncmp (mnemonic, "st", 2) == 0) {
		switch (mnemonic[2]) {
			case '\0': f->code = BPF_ST; break;
			case 'x': f->code = BPF_STX; break;
			default: return false;
		}
		// Expect: M[<k>]
		PARSE_NEED (opc == 4);
		PARSE_NEED (TOKEN_EQ (op[0], "M") || TOKEN_EQ (op[0], "m"));
		PARSE_STR (op[1], "[");
		PARSE_NEED (parse_k (f, op[2]));
		PARSE_STR (op[3], "]");
		return true;
	}

	if (mnemonic[0] == 'j') {
		return parse_j (f, mnemonic, opc, op, pc);
	}

	return parse_alu (f, mnemonic, opc, op);
}
