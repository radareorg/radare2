// Narrow operand bounds reject strtoll saturation as well as truncation.
static inline bool parse_number(const char *token, st64 lo, st64 hi, st64 *out) {
	char *end;
	const st64 value = strtoll (token, &end, 0);
	if (end == token || *end || value < lo || value > hi) {
		return false;
	}
	*out = value;
	return true;
}

static inline bool parse_register(const char *token, int *reg) {
	if ((token[0] | 32) != 'r' || !R_BETWEEN ('0', token[1], '9')) {
		return false;
	}
	char *end;
	const long value = strtol (token + 1, &end, 10);
	if (*end || value > 10) {
		return false;
	}
	*reg = value;
	return true;
}

static int parse_mem(const bpf_token *op, int opc, int *reg, st64 *off, st64 lo, st64 hi) {
	if (opc < 3 || !TOKEN_EQ (op[0], "[") || !parse_register (op[1], reg)) {
		return 0;
	}
	*off = 0;
	int end = 2;
	if (is_arithmetic (op[end][0])) {
		if (opc < 4 || !parse_number (op[end], lo, hi, off)) {
			return 0;
		}
		end++;
	}
	return TOKEN_EQ (op[end], "]")? end + 1: 0;
}

static inline void emit_ebpf(ut8 *out, bool big_endian, ut8 opcode, int dst, int src, st64 off, ut32 imm) {
	out[0] = opcode;
	out[1] = big_endian? (dst << 4) | src: (src << 4) | dst;
	r_write_ble16 (out + 2, (ut16)off, big_endian);
	r_write_ble32 (out + 4, imm, big_endian);
}

#define PARSE_REG(tok, reg) PARSE_NEED (parse_register ((tok), &(reg)))
#define EMIT(opcode, dst, src, off, imm) do { \
	emit_ebpf (out, big_endian, (opcode), (dst), (src), (off), (imm)); \
	*outlen = 8; \
	return true; \
} while (0)
#define JCC(opcode) do { \
	st64 off, imm; \
	PARSE_NEED (opc == 5); \
	PARSE_REG (op[0], rd); \
	PARSE_STR (op[1], ","); \
	PARSE_STR (op[3], ","); \
	PARSE_NEED (parse_number (op[4], ST16_MIN, UT16_MAX, &off)); \
	if ((op[2][0] | 32) == 'r') { \
		PARSE_REG (op[2], rs); \
		EMIT ((opcode) | BPF_X, rd, rs, off, 0); \
	} \
	PARSE_NEED (parse_number (op[2], ST32_MIN, UT32_MAX, &imm)); \
	EMIT ((opcode), rd, 0, off, imm); \
} while (0)

static int mem_width(const char *width) {
	if (TOKEN_EQ (width, "dw")) {
		return 0x18;
	}
	if (!*width || width[1]) {
		return -1;
	}
	switch (*width) {
	case 'w': return BPF_W;
	case 'h': return BPF_H;
	case 'b': return BPF_B;
	default: return -1;
	}
}

// Capstone 5 prints signed 16-bit offsets as unsigned hex.
static bool parse_ebpf(char *mnemonic, int mlen, int opc, const bpf_token *op, ut8 *out, int *outlen, bool big_endian) {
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
		PARSE_NEED (parse_number (op[0], ST32_MIN, UT32_MAX, &imm));
		EMIT (0x85, 0, 0, 0, (ut32)imm);
	}
	// ja/jmp +off
	if (TOKEN_EQ (mnemonic, "ja") || TOKEN_EQ (mnemonic, "jmp")) {
		PARSE_NEED (opc == 1);
		st64 off = 0;
		PARSE_NEED (parse_number (op[0], ST16_MIN, UT16_MAX, &off));
		EMIT (0x05, 0, 0, off, 0);
	}
	if (opc == 1 || opc == 3) {
		const bool wide = mlen > 2 && TOKEN_EQ (mnemonic + mlen - 2, "64");
		if (wide) {
			mnemonic[mlen - 2] = 0;
		}
		static const char *const alu_names[] = {
			"add", "sub", "mul", "div", "or", "and", "lsh", "rsh", "neg", "mod", "xor", "mov", "arsh"
		};
		int alu;
		for (alu = 0; alu < R_ARRAY_SIZE (alu_names); alu++) {
			if (TOKEN_EQ (mnemonic, alu_names[alu])) {
				const ut8 opcode = (alu << 4) | (wide? 0x07: BPF_ALU);
				st64 imm;
				if (alu == (BPF_NEG >> 4)) {
					PARSE_NEED (opc == 1);
					PARSE_REG (op[0], rd);
					EMIT (opcode, rd, 0, 0, 0);
				}
				if (opcode == BPF_ALU_ADD && opc == 1) {
					PARSE_NEED (parse_number (op[0], ST32_MIN, UT32_MAX, &imm));
					EMIT (opcode, 0, 0, 0, imm);
				}
				PARSE_NEED (opc == 3);
				PARSE_REG (op[0], rd);
				PARSE_STR (op[1], ",");
				if ((op[2][0] | 32) == 'r') {
					PARSE_REG (op[2], rs);
					EMIT (opcode | BPF_X, rd, rs, 0, 0);
				}
				PARSE_NEED (parse_number (op[2], ST32_MIN, UT32_MAX, &imm));
				if (alu == (BPF_LSH >> 4) || alu == (BPF_RSH >> 4) || alu == 0xc) {
					PARSE_NEED (imm >= 0 && imm < (wide? 64: 32));
				}
				EMIT (opcode, rd, 0, 0, imm);
			}
		}
		if (wide) {
			mnemonic[mlen - 2] = '6';
		}
	}
	if (!strncmp (mnemonic, "ldx", 3)) {
		const int size = mem_width (mnemonic + 3);
		st64 off;
		PARSE_NEED (size >= 0 && opc >= 5);
		PARSE_REG (op[0], rd);
		PARSE_STR (op[1], ",");
		PARSE_NEED (parse_mem (op + 2, opc - 2, &rs, &off, ST16_MIN, UT16_MAX) == opc - 2);
		EMIT (0x60 | size | BPF_LDX, rd, rs, off, 0);
	}
	// Register and immediate stores share the address and comma.
	if (!strncmp (mnemonic, "st", 2)) {
		const bool from_reg = mnemonic[2] == 'x';
		const char *width = mnemonic + (from_reg? 3: 2);
		const int size = mem_width (width);
		if (size >= 0) {
			st64 off, imm = 0;
			const int end = parse_mem (op, opc, &rd, &off, ST16_MIN, UT16_MAX);
			PARSE_NEED (end && end + 2 == opc && TOKEN_EQ (op[end], ","));
			rs = 0;
			if (from_reg) {
				PARSE_REG (op[end + 1], rs);
			} else {
				PARSE_NEED (parse_number (op[end + 1], ST32_MIN, UT32_MAX, &imm));
			}
			EMIT (0x60 | size | (from_reg? BPF_STX: BPF_ST), rd, rs, off, imm);
		}
	}
	// legacy packet loads: ldw/ldh/ldb/lddw [imm] and [rs+imm], and the
	// capstone 6 spellings ldabs{w,h,b} [skb+imm] and ldind{w,h,b} [skb+rs]
	if (opc >= 3 && TOKEN_EQ (op[0], "[") && !strncmp (mnemonic, "ld", 2)) {
		const int size = mem_width (mnemonic + 2);
		if (size >= 0) {
			st64 imm = 0;
			if ((op[1][0] | 32) == 'r') {
				PARSE_NEED (parse_mem (op, opc, &rs, &imm, ST32_MIN, UT32_MAX) == opc);
				EMIT (0x40 | size, 0, rs, 0, (ut32)imm);
			}
			PARSE_NEED (opc == 3 && TOKEN_EQ (op[2], "]") && parse_number (op[1], ST32_MIN, UT32_MAX, &imm));
			EMIT (0x20 | size, 0, 0, 0, (ut32)imm);
		}
	}
	if (!strncmp (mnemonic, "ldabs", 5) || !strncmp (mnemonic, "ldind", 5)) {
		const int size = mem_width (mnemonic + 5);
		PARSE_NEED (size >= 0 && size != 0x18);
		st64 imm = 0;
		PARSE_NEED (opc == 4 && TOKEN_EQ (op[0], "[") && TOKEN_EQ (op[1], "skb") && TOKEN_EQ (op[3], "]"));
		if (mnemonic[2] == 'a') {
			PARSE_NEED (parse_number (op[2], ST32_MIN, UT32_MAX, &imm));
			EMIT (0x20 | size, 0, 0, 0, (ut32)imm);
		}
		// the printer drops the immediate, only the zero one is recoverable
		PARSE_NEED (op[2][0] == '+' && parse_register (op[2] + 1, &rs));
		EMIT (0x40 | size, 0, rs, 0, 0);
	}
	// lddw rd, imm64 spans two slots
	if (TOKEN_EQ (mnemonic, "lddw")) {
		PARSE_NEED (opc == 3);
		PARSE_REG (op[0], rd);
		PARSE_STR (op[1], ",");
		char *end;
		errno = 0;
		const bool neg = op[2][0] == '-';
		ut64 v64 = neg? (ut64)strtoll (op[2], &end, 0): strtoull (op[2], &end, 0);
		PARSE_NEED (!errno && end != op[2] && !*end);
		emit_ebpf (out, big_endian, 0x18, rd, 0, 0, v64);
		emit_ebpf (out + 8, big_endian, 0, 0, 0, 0, v64 >> 32);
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
	if (TOKEN_EQ (mnemonic, "jeq")) { JCC (0x15); }
	if (TOKEN_EQ (mnemonic, "jne")) { JCC (0x55); }
	if (TOKEN_EQ (mnemonic, "jgt")) { JCC (0x25); }
	if (TOKEN_EQ (mnemonic, "jge")) { JCC (0x35); }
	if (TOKEN_EQ (mnemonic, "jset")) { JCC (0x45); }
	if (TOKEN_EQ (mnemonic, "jlt")) { JCC (0xa5); }
	if (TOKEN_EQ (mnemonic, "jle")) { JCC (0xb5); }
	if (TOKEN_EQ (mnemonic, "jsgt")) { JCC (0x65); }
	if (TOKEN_EQ (mnemonic, "jsge")) { JCC (0x75); }
	if (TOKEN_EQ (mnemonic, "jslt")) { JCC (0xc5); }
	if (TOKEN_EQ (mnemonic, "jsle")) { JCC (0xd5); }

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
		};
		int k;
		for (k = 0; k < R_ARRAY_SIZE (atomics); k++) {
			if (TOKEN_EQ (mnemonic, atomics[k].name)) {
				st64 off;
				const int end = parse_mem (op, opc, &rd, &off, ST16_MIN, UT16_MAX);
				PARSE_NEED (end && end + 2 == opc && TOKEN_EQ (op[end], ","));
				PARSE_REG (op[end + 1], rs);
				EMIT (atomics[k].op, rd, rs, off, atomics[k].imm);
			}
		}
	}

	return false;
}

static bool parse_classic(RBpfSockFilter *f, const char *mnemonic, int opc, const bpf_token *op, ut64 pc) {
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

static bool encode_bpf(RArchSession *s, RAnalOp *op, RBpfDialect dialect, bool split_commas) {
	const char *cursor = op->mnemonic;
	bpf_token mnemonic;
	const int mlen = token_next (&cursor, split_commas, mnemonic);
	PARSE_NEED (mlen >= 2 && mlen <= 15);

	bpf_token operands[12];
	int count = 0;
	for (; count < R_ARRAY_SIZE (operands); count++) {
		const int len = token_next (&cursor, split_commas, operands[count]);
		PARSE_NEED (len >= 0);
		if (!len) {
			break;
		}
	}
	PARSE_NEED (count < R_ARRAY_SIZE (operands));

	const bool big_endian = R_ARCH_CONFIG_IS_BIG_ENDIAN (s->config);
	ut8 bytes[16];
	int size = 8;
	if (dialect == R_BPF_DIALECT_EXTENDED) {
		PARSE_NEED (parse_ebpf (mnemonic, mlen, count, operands, bytes, &size, big_endian));
	} else {
		RBpfSockFilter f = {0};
		PARSE_NEED (parse_classic (&f, mnemonic, count, operands, op->addr));
		r_write_ble16 (bytes, f.code, big_endian);
		bytes[2] = f.jt;
		bytes[3] = f.jf;
		r_write_ble32 (bytes + 4, f.k, big_endian);
	}
	return r_anal_op_set_bytes (op, op->addr, bytes, size);
}
