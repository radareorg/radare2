/* radare2 - MIT - Copyright 2024-2025 - pancake */

#include <r_util.h>

typedef int(*AssemblerFunc)(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code);

typedef struct {
	const char *mnemonic;
	AssemblerFunc assemble;
} Instruction;

// Function to tokenize a string into tokens
static int tokenize(const char *str, char tokens[][256], int max_tokens) {
	int num_tokens = 0;
	const char *p = str;
	while (*p != '\0' && num_tokens < max_tokens) {
		// Skip leading delimiters
		while (*p == ' ' || *p == '\t' || *p == ',') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		// Copy the token into tokens[num_tokens]
		int len = 0;
		while (*p != '\0' && *p != ' ' && *p != '\t' && *p != ',') {
			if (len < 255) {
				tokens[num_tokens][len++] = *p;
			}
			p++;
		}
		tokens[num_tokens][len] = '\0';
		num_tokens++;
	}
	return num_tokens;
}

// Parse an immediate value. Accept optional leading '#' and hex (0x) or decimal.
static int parse_immediate_token(const char *token, int *out_val) {
	const char *p = token;
	if (*p == '#') {
		p++;
	}
	if (*p == '\0') {
		return 0;
	}
	char *endptr = NULL;
	long val = strtol (p, &endptr, 0);
	if (endptr == p) {
		return 0;
	}
	*out_val = (int)val;
	return 1;
}

// Function to map register name to register number
static int parse_register(const char *reg_str) {
	if (tolower (reg_str[0]) == 'd') {
		const int reg_num = atoi (reg_str + 1);
		if (reg_num >= 0 && reg_num <= 7) {
			return reg_num;
		}
	}
	return -1; // Invalid register
}

// Parse simple address register indirect: " (A<reg>)" returns reg 0..7 or -1
static int parse_addr_indirect(const char *tok) {
	if (!tok || tok[0] != '(') {
		return -1;
	}
	// Expect format (A<d>)
	if ((tok[1] != 'A' && tok[1] != 'a')) {
		return -1;
	}
	if (!tok[2] || tok[3] != ')' || tok[4] != '\0') {
		return -1;
	}
	int n = tok[2] - '0';
	if (n < 0 || n > 7) {
		return -1;
	}
	return n;
}

// Parse address register postincrement: " (A<reg>)+"
static int parse_addr_postinc(const char *tok) {
	size_t len = tok ? strlen (tok) : 0;
	if (len < 5 || tok[0] != '(' || (tok[1] != 'A' && tok[1] != 'a')) {
		return -1;
	}
	if (tok[len - 1] != '+' || tok[len - 2] != ')') {
		return -1;
	}
	// Expected format is exactly 5 chars: " (A<d>)+"
	if (len != 5) {
		return -1;
	}
	int n = tok[2] - '0';
	if (n < 0 || n > 7) {
		return -1;
	}
	return n;
}

// Parse address register predecrement: "- (A<reg>)"
static int parse_addr_predec(const char *tok) {
	if (!tok || tok[0] != '-' || tok[1] != '(' || (tok[2] != 'A' && tok[2] != 'a')) {
		return -1;
	}
	if (!tok[3] || tok[4] != ')' || tok[5] != '\0') {
		return -1;
	}
	int n = tok[3] - '0';
	if (n < 0 || n > 7) {
		return -1;
	}
	return n;
}

// Helper to parse number prefix before '(' in tokens like "123 (PC)" or "0x30 (A0,D3.W)"
static bool parse_number_before_paren(const char *tok, int *out) {
	const char *p = strchr (tok, '(');
	if (!p) {
		return false;
	}
	if (p == tok) {
		*out = 0;
		return true; // no number, treat as 0
	}
	char num[64];
	size_t n = R_MIN ((size_t) (p - tok), sizeof (num) - 1);
	memcpy (num, tok, n);
	num[n] = '\0';
	char *end = NULL;
	long v = strtol (num, &end, 0);
	if (end == num) {
		return false;
	}
	*out = (int)v;
	return true;
}

typedef struct {
	int mode;    // 0..7
	int reg;     // 0..7
	ut16 ext[2];
	int ext_len; // in bytes
} EA;

// Minimal EA parser for needed MOVE cases
static bool parse_ea(const char *tok, EA *ea) {
	memset (ea, 0, sizeof (*ea));
	int r = parse_register (tok);
	if (r >= 0) {
		ea->mode = 0; ea->reg = r; ea->ext_len = 0; return true; // Dn
	}
	r = parse_addr_indirect (tok);
	if (r >= 0) {
		ea->mode = 2; ea->reg = r; ea->ext_len = 0; return true; // (An)
	}
	r = parse_addr_postinc (tok);
	if (r >= 0) {
		ea->mode = 3; ea->reg = r; ea->ext_len = 0; return true; // (An)+
	}
	r = parse_addr_predec (tok);
	if (r >= 0) {
		ea->mode = 4; ea->reg = r; ea->ext_len = 0; return true; // - (An)
	}
	// PC-relative displaced: <disp> (PC)
	if (strstr (tok, " (PC)") || strstr (tok, " (pc)")) {
		int disp;
		if (!parse_number_before_paren (tok, &disp)) {
			return false;
		}
		ea->mode = 7; ea->reg = 2; // (d16,PC)
		ea->ext_len = 2;
		// On 68k, PC for (d16,PC) points to the extension word during EA calc.
		// Adjust displacement by -2 so users can specify target relative to opcode PC.
		ea->ext[0] = (ut16) ((disp - 2) & 0xFFFF);
		return true;
	}
	// Absolute .W/.L: <abs>.W or <abs>.L
	size_t len = strlen (tok);
	if (len > 2 && tok[len - 2] == '.' && (tok[len - 1] == 'W' || tok[len - 1] == 'L')) {
		char num[128];
		size_t n = R_MIN (len - 2, sizeof (num) - 1);
		memcpy (num, tok, n);
		num[n] = '\0';
		char *end = NULL;
		long v = strtol (num, &end, 0);
		if (end == num) {
			return false;
		}
		ea->mode = 7;
		if (tok[len - 1] == 'W') {
			ea->reg = 0; // abs.W
			ea->ext_len = 2;
			ea->ext[0] = (ut16) (v & 0xFFFF);
		} else {
			ea->reg = 1; // abs.L
			ea->ext_len = 4;
			ea->ext[0] = (ut16) ((v >> 16) & 0xFFFF);
			ea->ext[1] = (ut16) (v & 0xFFFF);
		}
		return true;
	}
	// Indexed: <disp> (A<base>, D<idx>.<sz>) brief extension word only
	const char *lp = strchr (tok, '(');
	const char *comma = lp ? strchr (lp, ',') : NULL;
	const char *rp = tok ? strrchr (tok, ')') : NULL;
	if (lp && comma && rp && rp > comma) {
		// Expect like "<disp> (A0,D3.W)"
		if (! ((lp[1] == 'A' || lp[1] == 'a') && isdigit ((unsigned char)lp[2]))) {
			return false;
		}
		int baseA = lp[2] - '0';
		if (baseA < 0 || baseA > 7) {
			return false;
		}
		// After comma: Dn.size)
		const char *q = comma + 1;
		while (*q == ' ') q++;
		if (! (*q == 'D' || *q == 'd')) {
			return false;
		}
		int idxD = atoi (q + 1);
		if (idxD < 0 || idxD > 7) {
			return false;
		}
		const char *dot = strchr (q, '.');
		char szc = dot ? dot[1] : 'W'; // default word
		bool idx_long = (szc == 'L' || szc == 'l');
		int disp;
		if (!parse_number_before_paren (tok, &disp)) {
			return false;
		}
		// Build brief extension word
		ut16 ext = 0;
		ext |= 0 << 15;                 // Dn index
		ext |= (idxD & 7) << 12;        // index reg
		ext |= (idx_long ? 1 : 0) << 11;// size 0=word 1=long
		ext |= (0 /*scale x1*/) << 9;   // scale
		ext |= 0 << 8;                  // brief format
		ext |= (ut16) (disp & 0xFF);     // 8-bit displacement
		ea->mode = 6; ea->reg = baseA & 7;
		ea->ext_len = 2;
		ea->ext[0] = ext;
		return true;
	}
	return false;
}

// Implement assembler functions for each instruction
static int assemble_reset(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2) {
		return 0; // Cannot assemble, buffer too small
	}
	buf[0] = 0x4e;
	buf[1] = 0x70;
	return 2;
}

static int assemble_nop(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2) {
		return 0; // Cannot assemble, buffer too small
	}
	// NOP opcode is 0x4E71
	buf[0] = 0x4E;
	buf[1] = 0x71;
	return 2;
}

static int assemble_moveq(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		R_LOG_ERROR ("Invalid number of operands for moveq");
		return 0;
	}

	// tokens[0] = "MOVEQ"
	// tokens[1] = "#<data>" or "<data>"
	// tokens[2] = "D<reg>"

	int imm_value = 0;
	if (!parse_immediate_token (tokens[1], &imm_value)) {
		R_LOG_ERROR ("Cannot parse immediate %s", tokens[1]);
		return 0; // Immediate parse failed
	}

	int8_t byte_value = (int8_t) (imm_value & 0xff);
	imm_value = byte_value;

	int register_number = parse_register (tokens[2]);
	if (register_number < 0) {
		R_LOG_ERROR ("Immediate register name %s", tokens[2]);
		return 0; // Invalid register
	}

	// Opcode: 0x7000 | (Dn << 9) | (imm_value & 0xFF)
	ut16 opcode = 0x7000;
	opcode |= (register_number << 9);
	opcode |= (imm_value & 0xFF);

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;

	return 2;
}

static int assemble_move(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	// Handle special tokenization when first operand contains a comma inside parentheses
	char combined[256];
	const char *op1, *op2;
	if (num_tokens == 3) {
		op1 = tokens[1];
		op2 = tokens[2];
	} else if (num_tokens == 4 && strchr (tokens[1], '(') && tokens[2][strlen (tokens[2]) - 1] == ')') {
		snprintf (combined, sizeof (combined), "%s,%s", tokens[1], tokens[2]);
		op1 = combined;
		op2 = tokens[3];
	} else {
		return 0;
	}

	int sc = (size_code >= 0) ? size_code : 1; // 0=byte,1=word,2=long
	if (sc < 0 || sc > 2) {
		return 0;
	}
	// MOVE size top bits: 00ss (01=byte -> 0x1000, 11=word -> 0x3000, 10=long -> 0x2000)
	ut16 base;
	switch (sc) {
	case 0: base = 0x1000; break; // byte
	case 1: base = 0x3000; break; // word
	case 2: base = 0x2000; break; // long
	default: return 0;
	}

	EA src = {0}, dst = {0};
	if (!parse_ea (op1, &src)) {
		return 0;
	}
	if (!parse_ea (op2, &dst)) {
		return 0;
	}

	ut16 opcode = base;
	opcode |= (dst.reg & 7) << 9;  // destination reg
	opcode |= (dst.mode & 7) << 6; // destination mode
	opcode |= (src.mode & 7) << 3; // source mode
	opcode |= (src.reg & 7);       // source reg

	int total = 2 + src.ext_len + dst.ext_len;
	if (size < total) {
		return 0;
	}
	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	int off = 2;
	// Emit source EA extensions first
	if (src.ext_len == 2) {
		buf[off++] = (src.ext[0] >> 8) & 0xFF;
		buf[off++] = src.ext[0] & 0xFF;
	} else if (src.ext_len == 4) {
		buf[off++] = (src.ext[0] >> 8) & 0xFF;
		buf[off++] = src.ext[0] & 0xFF;
		buf[off++] = (src.ext[1] >> 8) & 0xFF;
		buf[off++] = src.ext[1] & 0xFF;
	}
	// Then destination EA extensions
	if (dst.ext_len == 2) {
		buf[off++] = (dst.ext[0] >> 8) & 0xFF;
		buf[off++] = dst.ext[0] & 0xFF;
	} else if (dst.ext_len == 4) {
		buf[off++] = (dst.ext[0] >> 8) & 0xFF;
		buf[off++] = dst.ext[0] & 0xFF;
		buf[off++] = (dst.ext[1] >> 8) & 0xFF;
		buf[off++] = dst.ext[1] & 0xFF;
	}
	return total;
}

static int assemble_addq(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}
	// tokens[0] = "ADDQ"
	// tokens[1] = "#<data>" or "<data>"
	// tokens[2] = "D<reg>"
	int imm_value = 0;
	if (!parse_immediate_token (tokens[1], &imm_value)) {
		return 0;
	}
	if (imm_value < 1 || imm_value > 8) {
		return 0;
	}
	if (imm_value == 8) {
		imm_value = 0;
	}
	int register_number = parse_register (tokens[2]);
	if (register_number < 0) {
		return 0; // Invalid register
	}
	int sc = (size_code >= 0) ? size_code : 1; // default word
	ut16 opcode = 0x5000;
	opcode |= (imm_value & 7) << 9;
	opcode |= (sc & 3) << 6; // size
	opcode |= (0 << 3); // Mode code for data register direct
	opcode |= register_number & 7;

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_subq(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}

	// tokens[0] = "SUBQ"
	// tokens[1] = "#<data>" or "<data>"
	// tokens[2] = "D<reg>"
	int imm_value = 0;
	if (!parse_immediate_token (tokens[1], &imm_value)) {
		return 0;
	}
	if (imm_value < 1 || imm_value > 8) {
		return 0;
	}
	if (imm_value == 8) {
		imm_value = 0;
	}
	int register_number = parse_register (tokens[2]);
	if (register_number < 0) {
		return 0; // Invalid register
	}

	int sc = (size_code >= 0) ? size_code : 1; // default word
	ut16 opcode = 0x5100;
	opcode |= (imm_value & 7) << 9;
	opcode |= (sc & 3) << 6; // size
	opcode |= (0 << 3); // Mode code for data register direct
	opcode |= register_number & 7;

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_bne(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (num_tokens != 2) {
		return 0;
	}
	// tokens[0] = "BNE"
	// tokens[1] = "<offset>"
	int offset = 0;
	if (!parse_immediate_token (tokens[1], &offset)) {
		return 0;
	}

	if (offset >= -128 && offset <= 127) {
		if (size < 2) {
			return 0;
		}
		offset -= 2; // instruction size
		ut16 opcode = 0x6600 | (offset & 0xFF);
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		return 2;
	} else if (offset >= -32768 && offset <= 32767) {
		if (size < 4) {
			return 0;
		}
		offset -= 4; // instruction size
		ut16 opcode = 0x6600;
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		ut16 displacement = offset & 0xFFFF;
		buf[2] = (displacement >> 8) & 0xFF;
		buf[3] = displacement & 0xFF;
		return 4;
	}
	return 0; // Offset out of range
}

static int assemble_beq(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (num_tokens != 2) {
		return 0;
	}
	int offset = 0;
	if (!parse_immediate_token (tokens[1], &offset)) {
		return 0;
	}
	if (offset >= -128 && offset <= 127) {
		if (size < 2) {
			return 0;
		}
		offset -= 2;
		ut16 opcode = 0x6700 | (offset & 0xFF);
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		return 2;
	} else if (offset >= -32768 && offset <= 32767) {
		if (size < 4) {
			return 0;
		}
		offset -= 4;
		ut16 opcode = 0x6700;
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		ut16 disp = offset & 0xFFFF;
		buf[2] = (disp >> 8) & 0xFF;
		buf[3] = disp & 0xFF;
		return 4;
	}
	return 0;
}

static int assemble_bra(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (num_tokens != 2) {
		return 0;
	}
	int offset = 0;
	if (!parse_immediate_token (tokens[1], &offset)) {
		return 0;
	}
	// 0x60xx for BRA with 8-bit displacement; 0x6000 + ext for word
	if (offset >= -128 && offset <= 127) {
		if (size < 2) {
			return 0;
		}
		offset -= 2; // PC after opcode
		ut16 opcode = 0x6000 | (offset & 0xFF);
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		return 2;
	} else if (offset >= -32768 && offset <= 32767) {
		if (size < 4) {
			return 0;
		}
		offset -= 2; // displacement relative to extension word address
		ut16 opcode = 0x6000;
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		ut16 disp = offset & 0xFFFF;
		buf[2] = (disp >> 8) & 0xFF;
		buf[3] = disp & 0xFF;
		return 4;
	}
	return 0;
}

static int assemble_eor(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}
	// EOR D<src>, <ea>
	const int src_reg = parse_register (tokens[1]);
	if (src_reg < 0) {
		return 0;
	}

	int sc = (size_code >= 0) ? size_code : 1; // default to word
	if (sc < 0 || sc > 2) {
		return 0;
	}

	int mode = -1, reg = -1;
	int dreg = parse_register (tokens[2]);
	if (dreg >= 0) {
		mode = 0; // data register direct
		reg = dreg & 7;
	} else {
		int areg = parse_addr_indirect (tokens[2]);
		if (areg >= 0) {
			mode = 2; // (An)
			reg = areg & 7;
		}
	}
	if (mode < 0) {
		// Unsupported EA for now
		return 0;
	}

	ut16 opcode = 0xB000;
	opcode |= (src_reg & 7) << 9; // source Dn
	opcode |= (1 << 8);           // direction bit: register -> memory/EA
	opcode |= (sc & 3) << 6;      // size
	opcode |= (mode & 7) << 3;    // EA mode
	opcode |= (reg & 7);          // EA reg

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_clr(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 2) {
		return 0;
	}

	// tokens[0] = "CLR" (size suffix parsed separately)
	// tokens[1] = "D<reg>"

	int dest_reg = parse_register (tokens[1]);
	if (dest_reg < 0) {
		return 0;
	}

	// Default to word size if unspecified
	int sc = (size_code >= 0) ? size_code : 1; // 0=byte,1=word,2=long
	if (sc < 0 || sc > 2) {
		return 0;
	}

	ut16 opcode = 0x4200;
	opcode |= (sc & 3) << 6; // size bits
	opcode |= (0 << 3); // dest_mode = 0 (data register direct)
	opcode |= dest_reg & 7;

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_tst(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	// TST.<size> <ea>
	if (num_tokens != 2) {
		return 0;
	}
	int sc = (size_code >= 0) ? size_code : 1; // default word
	if (sc < 0 || sc > 2) {
		return 0;
	}
	EA ea;
	if (!parse_ea (tokens[1], &ea)) {
		return 0;
	}
	ut16 opcode = 0x4A00;
	opcode |= (sc & 3) << 6;
	opcode |= (ea.mode & 7) << 3;
	opcode |= (ea.reg & 7);

	int total = 2 + ea.ext_len;
	if (size < total) {
		return 0;
	}
	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	int off = 2;
	if (ea.ext_len == 2) {
		buf[off++] = (ea.ext[0] >> 8) & 0xFF;
		buf[off++] = ea.ext[0] & 0xFF;
	} else if (ea.ext_len == 4) {
		buf[off++] = (ea.ext[0] >> 8) & 0xFF;
		buf[off++] = ea.ext[0] & 0xFF;
		buf[off++] = (ea.ext[1] >> 8) & 0xFF;
		buf[off++] = ea.ext[1] & 0xFF;
	}
	return total;
}

static int assemble_lea(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	// LEA <ea>, A<dest>
	if (num_tokens != 3) {
		return 0;
	}
	EA ea;
	if (!parse_ea (tokens[1], &ea)) {
		return 0;
	}
	// Destination must be An
	const char *t = tokens[2];
	if (! (t[0] == 'A' || t[0] == 'a')) {
		return 0;
	}
	int dest = atoi (t + 1);
	if (dest < 0 || dest > 7) {
		return 0;
	}
	ut16 opcode = 0x41C0; // base for LEA with ddd = 000
	opcode |= (dest & 7) << 9;
	opcode |= (ea.mode & 7) << 3;
	opcode |= (ea.reg & 7);

	int total = 2 + ea.ext_len;
	if (size < total) {
		return 0;
	}
	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	int off = 2;
	if (ea.ext_len == 2) {
		buf[off++] = (ea.ext[0] >> 8) & 0xFF;
		buf[off++] = ea.ext[0] & 0xFF;
	} else if (ea.ext_len == 4) {
		buf[off++] = (ea.ext[0] >> 8) & 0xFF;
		buf[off++] = ea.ext[0] & 0xFF;
		buf[off++] = (ea.ext[1] >> 8) & 0xFF;
		buf[off++] = ea.ext[1] & 0xFF;
	}
	return total;
}

static int assemble_bchg(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}
	// BCHG #imm,<ea>  or BCHG Dn,<ea> (including Dn)

	int imm_val = 0;
	if (parse_immediate_token (tokens[1], &imm_val)) {
		// Immediate bit number form: only valid with memory EAs
		EA ea;
		if (!parse_ea (tokens[2], &ea)) {
			return 0;
		}
		if (ea.mode == 0) { // data register direct not allowed with immediate form
			return 0;
		}
		ut16 opcode = 0x0840; // 0000 1000 01 mmm rrr
		opcode |= (ea.mode & 7) << 3;
		opcode |= (ea.reg & 7);
		int total = 2 + 2 + ea.ext_len; // opcode + imm word + EA ext
		if (size < total) {
			return 0;
		}
		buf[0] = (opcode >> 8) & 0xFF;
		buf[1] = opcode & 0xFF;
		// immediate extension word (only low 8 bits used)
		ut16 w = (ut16) (imm_val & 0xFF);
		buf[2] = (w >> 8) & 0xFF;
		buf[3] = w & 0xFF;
		int off = 4;
		if (ea.ext_len == 2) {
			buf[off++] = (ea.ext[0] >> 8) & 0xFF;
			buf[off++] = ea.ext[0] & 0xFF;
		} else if (ea.ext_len == 4) {
			buf[off++] = (ea.ext[0] >> 8) & 0xFF;
			buf[off++] = ea.ext[0] & 0xFF;
			buf[off++] = (ea.ext[1] >> 8) & 0xFF;
			buf[off++] = ea.ext[1] & 0xFF;
		}
		return total;
	}

	// Register-specified bit number form: BCHG Dn,<ea>
	int src_reg = parse_register (tokens[1]);
	if (src_reg < 0) {
		return 0;
	}
	EA ea;
	if (!parse_ea (tokens[2], &ea)) {
		return 0;
	}

	ut16 opcode = 0x0140; // 0000 0001 01 mmm rrr with reg in bits 11..9
	opcode |= (src_reg & 7) << 9;
	opcode |= (ea.mode & 7) << 3;
	opcode |= (ea.reg & 7);

	int total = 2 + ea.ext_len;
	if (size < total) {
		return 0;
	}
	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	if (ea.ext_len == 2) {
		buf[2] = (ea.ext[0] >> 8) & 0xFF;
		buf[3] = ea.ext[0] & 0xFF;
	} else if (ea.ext_len == 4) {
		buf[2] = (ea.ext[0] >> 8) & 0xFF;
		buf[3] = ea.ext[0] & 0xFF;
		buf[4] = (ea.ext[1] >> 8) & 0xFF;
		buf[5] = ea.ext[1] & 0xFF;
	}
	return total;
}

static int assemble_and(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}

	// tokens[0] = "AND"
	// tokens[1] = "D<src>"
	// tokens[2] = "D<dest>"

	int src_reg = parse_register (tokens[1]);
	int dest_reg = parse_register (tokens[2]);

	if (src_reg < 0 || dest_reg < 0) {
		return 0;
	}

	int sc = (size_code >= 0) ? size_code : 1; // default to word
	ut16 opcode = 0xC000;
	// AND <ea>,Dn encoding:
	// 1100 ddd ssm mmm rrr
	//  ddd = destination Dn (bits 11..9)
	//  ss  = size (00=byte,01=word,10=long) at bits 7..6
	//  mmm rrr = effective address (here data register direct)
	opcode |= (dest_reg << 9);     // Dn (destination)
	opcode |= (sc << 6);           // size in opmode field
	opcode |= (0 << 3);            // mode 000 = data register direct
	opcode |= src_reg;             // register for <ea>

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_or(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}

	// tokens[0] = "OR"
	// tokens[1] = "D<src>"
	// tokens[2] = "D<dest>"

	const int src_reg = parse_register (tokens[1]);
	const int dest_reg = parse_register (tokens[2]);

	if (src_reg < 0 || dest_reg < 0) {
		return 0;
	}

	// OR <ea>,Dn encoding (like AND):
	// 1000 ddd ssm mmm rrr
	// ddd = destination Dn, ss = size (00/01/10) in bits 7..6
	// mmm rrr = source effective address (data register direct here)
	int sc = (size_code >= 0) ? size_code : 1; // default word
	ut16 opcode = 0x8000;
	opcode |= (dest_reg << 9);   // destination Dn
	opcode |= (sc << 6);         // size
	opcode |= (0 << 3);          // mode 000 = data register direct
	opcode |= src_reg & 7;       // source reg

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_btst(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}

	// tokens[0] = "BTST"
	// tokens[1] = "D<src>"
	// tokens[2] = "D<dest>"

	const int src_reg = parse_register (tokens[1]);
	const int dest_reg = parse_register (tokens[2]);

	if (src_reg < 0 || dest_reg < 0) {
		return 0;
	}

	ut16 opcode = 0x0100;
	opcode |= (src_reg << 9);
	opcode |= (0 << 3); // dest_mode = 0
	opcode |= dest_reg & 7;

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

static int assemble_ori(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	// ORI #imm,<ea>
	if (num_tokens != 3) {
		return 0;
	}

	int sc = (size_code >= 0) ? size_code : 1; // default to word
	if (sc < 0 || sc > 2) {
		return 0;
	}

	int imm;
	if (!parse_immediate_token (tokens[1], &imm)) {
		return 0;
	}

	int mode = -1, reg = -1;
	int dreg = parse_register (tokens[2]);
	if (dreg >= 0) {
		mode = 0; // Dn
		reg = dreg & 7;
	} else {
		int areg = parse_addr_indirect (tokens[2]);
		if (areg >= 0) {
			mode = 2; // (An)
			reg = areg & 7;
		}
	}
	if (mode < 0) {
		return 0; // unsupported EA for now
	}

	// Base opcode for ORI: 0000 0000 ss mmm rrr
	ut16 opcode = 0x0000;
	opcode |= (sc & 3) << 6;      // size
	opcode |= (mode & 7) << 3;    // mode
	opcode |= (reg & 7);          // reg

	// Calculate total size and check buffer
	int total = 2; // opcode
	if (sc == 2) {
		total += 4; // long immediate
	} else {
		total += 2; // word immediate (used for byte and word sizes)
	}
	if (size < total) {
		return 0;
	}

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;

	if (sc == 2) {
		// long immediate
		ut32 v = (ut32)imm;
		buf[2] = (v >> 24) & 0xFF;
		buf[3] = (v >> 16) & 0xFF;
		buf[4] = (v >> 8) & 0xFF;
		buf[5] = v & 0xFF;
	} else {
		// word immediate; for .b only low 8 bits are significant
		ut16 v = (ut16)imm;
		buf[2] = (v >> 8) & 0xFF;
		buf[3] = v & 0xFF;
	}

	return total;
}

static int assemble_ror(char tokens[][256], int num_tokens, ut8 *buf, int size, int size_code) {
	if (size < 2 || num_tokens != 3) {
		return 0;
	}

	// tokens[0] = "ROR"
	// tokens[1] = "#<cnt>" | "D<src>" (count from register)
	// tokens[2] = "D<dest>"

	int dest_reg = parse_register (tokens[2]);
	if (dest_reg < 0) {
		return 0;
	}

	int sc = (size_code >= 0) ? size_code : 1; // default word
	if (sc < 0 || sc > 2) {
		return 0;
	}

	ut16 opcode = 0xE000; // shift/rotate group
	const int op_ror = 0x3; // ttt bits for ROR (bits 5..3)

	int imm_val = 0;
	if (parse_immediate_token (tokens[1], &imm_val)) {
		// Immediate count: 1..8 (8 encoded as 0)
		if (imm_val < 1 || imm_val > 8) {
			return 0;
		}
		if (imm_val == 8) {
			imm_val = 0;
		}
		opcode |= (imm_val & 7) << 9; // count
					      // bit8 = 0 for immediate (already 0)
	} else {
		// Try register-specified count variant: ROR size D<src>, D<dest>
		int src_reg = parse_register (tokens[1]);
		if (src_reg < 0) {
			return 0;
		}
		opcode |= (src_reg & 7) << 9; // count from Dx
		opcode |= (1 << 8);           // bit8=1 indicates register count
	}

	opcode |= (sc & 3) << 6;      // size bits
	opcode |= (op_ror & 7) << 3;  // operation = ROR
	opcode |= (dest_reg & 7);     // destination register

	buf[0] = (opcode >> 8) & 0xFF;
	buf[1] = opcode & 0xFF;
	return 2;
}

// Global array of instructions
static Instruction instruction_set[] = {
	{ "NOP", assemble_nop },
	{ "RESET", assemble_reset },
	{ "MOVEQ", assemble_moveq },
	{ "MOVE", assemble_move },
	{ "ADDQ", assemble_addq },
	{ "SUBQ", assemble_subq },
	{ "BEQ", assemble_beq },
	{ "BRA", assemble_bra },
	{ "BNE", assemble_bne },
	{ "EOR", assemble_eor },
	{ "TST", assemble_tst },
	{ "LEA", assemble_lea },
	{ "CLR", assemble_clr },
	{ "BCHG", assemble_bchg },
	{ "ORI", assemble_ori },
	{ "ROR", assemble_ror },
	{ "AND", assemble_and },
	{ "OR", assemble_or },
	{ "BTST", assemble_btst },
	{ NULL, NULL } // Sentinel value to mark the end of the array
};










// effective address based assembler, tried before the table above

typedef enum {
	M68K_EA_NONE,
	M68K_EA_EA, // register, memory and absolute operands
	M68K_EA_IMM
} M68kEAKind;

typedef struct {
	M68kEAKind kind;
	int mode;
	int reg;
	ut8 ext[10];
	int ext_len;
	st64 imm;
} M68kOperand;

static const char *const m68k_conditions[] = {
	"t", "f", "hi", "ls", "cc", "cs", "ne", "eq", "vc", "vs", "pl", "mi", "ge", "lt", "gt", "le", NULL
};

static void m68k_put16(ut8 *p, ut32 v) {
	p[0] = (v >> 8) & 0xff;
	p[1] = v & 0xff;
}

static void m68k_put32(ut8 *p, ut32 v) {
	m68k_put16 (p, v >> 16);
	m68k_put16 (p + 2, v & 0xffff);
}

static bool m68k_number(const char *s, st64 *out) {
	if (*s == '#') {
		s++;
	}
	if (!*s) {
		return false;
	}
	char *end = NULL;
	const bool neg = *s == '-';
	const long long v = strtoll (s + neg, &end, 0);
	if (end == s + neg || *end) {
		return false;
	}
	*out = neg? -v: v;
	return true;
}

static int m68k_regnum(const char *s, char kind) {
	if (kind == 'a' && !strcmp (s, "sp")) {
		return 7;
	}
	if (s[0] == kind && s[1] >= '0' && s[1] <= '7' && !s[2]) {
		return s[1] - '0';
	}
	return -1;
}

// Dn.w, An.l * 4 and so on, returns the brief extension word without displacement
static bool m68k_index(const char *s, ut16 *ext) {
	char tmp[32];
	r_str_ncpy (tmp, s, sizeof (tmp));
	char *scale = strchr (tmp, '*');
	int shift = 0;
	if (scale) {
		*scale++ = 0;
		st64 factor;
		if (!m68k_number (r_str_trim_head_ro (scale), &factor) || factor < 1 || factor > 8 || (factor & (factor - 1))) {
			return false;
		}
		shift = factor == 8? 3: factor == 4? 2: factor == 2? 1: 0;
	}
	r_str_trim (tmp);
	bool is_long = false;
	char *dot = strchr (tmp, '.');
	if (dot) {
		*dot++ = 0;
		if (!strcmp (dot, "l")) {
			is_long = true;
		} else if (strcmp (dot, "w")) {
			return false;
		}
	}
	int reg = m68k_regnum (tmp, 'd');
	bool areg = false;
	if (reg < 0) {
		reg = m68k_regnum (tmp, 'a');
		areg = true;
	}
	if (reg < 0) {
		return false;
	}
	*ext = (areg? 0x8000: 0) | (reg << 12) | (is_long? 0x800: 0) | (shift << 9);
	return true;
}

// accept a displacement as a signed value or in the sign extended 32 bit form the disassembler prints
static bool m68k_disp_fit(st64 *disp, int bits) {
	const st64 v = *disp;
	const ut32 u = (ut32)v;
	if (bits == 8) {
		if (v >= -128 && v <= 127) {
			return true;
		}
		if (u >= 0xffffff80u) {
			*disp = (st8)u;
			return true;
		}
		return false;
	}
	if (v >= -32768 && v <= 32767) {
		return true;
	}
	if (u >= 0xffff8000u) {
		*disp = (st16)u;
		return true;
	}
	return false;
}

// register list mask for movem, like d0-d3/d7/a0 or d1/d3/a5
static bool m68k_reglist(const char *s, ut16 *maskp) {
	ut16 mask = 0;
	int seen = 0;
	while (*s) {
		const char kind = *s;
		if ((kind != 'd' && kind != 'a') || s[1] < '0' || s[1] > '7') {
			return false;
		}
		const int lo = s[1] - '0';
		int hi = lo;
		s += 2;
		if (*s == '-' && s[1] == kind && s[2] >= '0' && s[2] <= '7') {
			hi = s[2] - '0';
			s += 3;
		}
		if (hi < lo) {
			return false;
		}
		int i;
		for (i = lo; i <= hi; i++) {
			mask |= 1 << ((kind == 'a'? 8: 0) + i);
			seen++;
		}
		if (*s == '/') {
			s++;
		} else if (*s) {
			return false;
		}
	}
	if (!seen) {
		return false;
	}
	*maskp = mask;
	return true;
}

static ut16 m68k_rbits(ut16 m) {
	ut16 r = 0;
	int i;
	for (i = 0; i < 16; i++) {
		if (m & (1 << i)) {
			r |= 0x8000 >> i;
		}
	}
	return r;
}

// size of a 68020 full format displacement: 0 null, 2 word, 3 long, -1 does not fit
static int m68k_disp_size(st64 v) {
	if (v == 0) {
		return 0;
	}
	// capstone prints full format words unsigned, so both signed and unsigned 16 bit forms fit
	if (v >= -32768 && v <= 65535) {
		return 2;
	}
	return 3;
}

static int m68k_disp_store(ut8 *p, st64 v, int sz) {
	if (sz == 2) {
		m68k_put16 (p, (ut32)v);
		return 2;
	}
	m68k_put32 (p, (ut32)v);
	return 4;
}

static const char *m68k_skip_ws(const char *s) {
	while (*s == ' ' || *s == '\t') {
		s++;
	}
	return s;
}

// 68020 full format extension word: disp(base, index) with long base displacement,
// a suppressed base, or the memory indirect forms ([bd, an], xn, od)
static bool m68k_operand_full(const char *tok, M68kOperand *op) {
	char buf[96];
	r_str_ncpy (buf, tok, sizeof (buf));
	r_str_trim (buf);
	const size_t len = strlen (buf);
	ut16 index = 0;
	bool has_index = false;
	bool have_base = false;
	int basereg = 0;
	st64 bd = 0;
	bool has_bd = false;
	st64 od = 0;
	int od_sz = 0;
	int iis = 0; // 0 no indirection, 1-3 pre null/word/long, 5-7 post null/word/long
	char *parts[4] = { NULL };
	if (buf[0] != '(') {
		// disp(base, index) or disp(index) beyond the brief 8 bit displacement
		char *lp = strchr (buf, '(');
		char *rp = strrchr (buf, ')');
		if (!lp || !rp || rp[1] || lp == buf) {
			return false;
		}
		*lp = 0;
		*rp = 0;
		r_str_trim (buf);
		if (!m68k_number (buf, &bd)) {
			return false;
		}
		has_bd = true;
		char *body = lp + 1;
		char *comma = strchr (body, ',');
		const char *idxstr = NULL;
		if (comma) {
			*comma++ = 0;
			r_str_trim (body);
			basereg = m68k_regnum (body, 'a');
			if (basereg < 0) {
				return false;
			}
			have_base = true;
			idxstr = m68k_skip_ws (comma);
		} else {
			r_str_trim (body);
			if (!strchr (body, '.') && !strchr (body, '*')) {
				return false;
			}
			idxstr = body;
		}
		if (!m68k_index (idxstr, &index)) {
			return false;
		}
		has_index = true;
		const int bd_sz = m68k_disp_size (bd);
		if (bd_sz == 0) {
			return false;
		}
		ut8 *p = op->ext;
		m68k_put16 (p, index | 0x100 | (have_base? 0: 0x80) | ((bd_sz? bd_sz: 1) << 4));
		p += 2 + m68k_disp_store (p + 2, bd, bd_sz);
		op->ext_len = p - op->ext;
		op->kind = M68K_EA_EA;
		op->mode = 6;
		op->reg = basereg;
		return true;
	}
	if (len < 3 || buf[len - 1] != ')') {
		return false;
	}
	buf[len - 1] = 0;
	char *body = buf + 1;
	if (body[0] == '[') {
		char *rb = strchr (body, ']');
		if (!rb) {
			return false;
		}
		*rb++ = 0;
		char *inside = body + 1;
		// collect the parts after the closing bracket: index and outer displacement
		int nparts = 0;
		if (*rb) {
			if (*rb != ',') {
				return false;
			}
			rb++;
			char *c = strchr (rb, ',');
			if (c) {
				*c++ = 0;
				parts[nparts++] = rb;
				parts[nparts++] = c;
			} else {
				parts[nparts++] = rb;
			}
		}
		// classify the bracketed tokens: displacement, base register, index register
		bool index_inside = false;
		char *toks[3] = { NULL };
		int ntoks = 0;
		if (*inside) {
			toks[ntoks++] = inside;
			char *c = strchr (inside, ',');
			if (c) {
				*c++ = 0;
				toks[ntoks++] = c;
				c = strchr (c, ',');
				if (c) {
					*c++ = 0;
					toks[ntoks++] = c;
				}
			}
		}
		int i;
		for (i = 0; i < ntoks; i++) {
			char *t = (char *)m68k_skip_ws (toks[i]);
			st64 n;
			if (!*t) {
				continue;
			}
			if (m68k_number (t, &n)) {
				if (has_bd) {
					return false;
				}
				bd = n;
				has_bd = true;
			} else if (strchr (t, '.') || strchr (t, '*')) {
				if (has_index || !m68k_index (t, &index)) {
					return false;
				}
				has_index = true;
				index_inside = true;
			} else {
				const int r = m68k_regnum (t, 'a');
				if (r < 0 || have_base) {
					return false;
				}
				basereg = r;
				have_base = true;
			}
		}
		for (i = 0; i < nparts; i++) {
			char *t = (char *)m68k_skip_ws (parts[i]);
			st64 n;
			if (m68k_number (t, &n)) {
				if (od_sz) {
					return false;
				}
				od = n;
				od_sz = m68k_disp_size (n);
				if (od_sz == 0) {
					od_sz = 2;
				}
			} else if (strchr (t, '.') || strchr (t, '*')) {
				if (has_index || !m68k_index (t, &index)) {
					return false;
				}
				has_index = true;
			} else {
				return false;
			}
		}
		if (!has_index || index_inside) {
			iis = od_sz? (od_sz == 2? 2: 3): 1;
		} else {
			iis = od_sz? (od_sz == 2? 6: 7): 5;
		}
	} else {
		return false;
	}
	const int bd_sz = m68k_disp_size (bd);
	ut8 *p = op->ext;
	const ut16 w = index | 0x100 | (have_base? 0: 0x80) | (has_index? 0: 0x40) | ((bd_sz? bd_sz: 1) << 4) | iis;
	m68k_put16 (p, w);
	p += 2;
	if (bd_sz) {
		p += m68k_disp_store (p, bd, bd_sz);
	}
	if (od_sz) {
		p += m68k_disp_store (p, od, od_sz);
	}
	op->ext_len = p - op->ext;
	op->kind = M68K_EA_EA;
	op->mode = 6;
	op->reg = basereg;
	return true;
}

// pc is the address of the first extension word of this operand
static bool m68k_operand_brief(const char *tok, ut64 pc, M68kOperand *op) {
	memset (op, 0, sizeof (*op));
	int r = m68k_regnum (tok, 'd');
	if (r >= 0) {
		op->kind = M68K_EA_EA;
		op->reg = r;
		return true;
	}
	r = m68k_regnum (tok, 'a');
	if (r >= 0) {
		op->kind = M68K_EA_EA;
		op->mode = 1;
		op->reg = r;
		return true;
	}
	st64 n;
	if (*tok == '#' || (m68k_number (tok, &n) && !strchr (tok, '('))) {
		if (!m68k_number (tok, &n)) {
			return false;
		}
		op->kind = M68K_EA_IMM;
		op->mode = 7;
		op->reg = 4;
		op->imm = n;
		return true;
	}
	const size_t len = strlen (tok);
	if (len > 2 && tok[len - 2] == '.' && (tok[len - 1] == 'w' || tok[len - 1] == 'l')) {
		char num[48];
		if (len - 2 >= sizeof (num)) {
			return false;
		}
		memcpy (num, tok, len - 2);
		num[len - 2] = 0;
		if (!m68k_number (num, &n)) {
			return false;
		}
		op->kind = M68K_EA_EA;
		op->mode = 7;
		if (tok[len - 1] == 'w') {
			m68k_put16 (op->ext, (ut32)n);
			op->ext_len = 2;
		} else {
			op->reg = 1;
			m68k_put32 (op->ext, (ut32)n);
			op->ext_len = 4;
		}
		return true;
	}
	op->kind = M68K_EA_EA;
	if (tok[0] == '-' && tok[1] == '(' && tok[len - 1] == ')') {
		char inner[16];
		r_str_ncpy (inner, tok + 2, R_MIN (len - 2, sizeof (inner)));
		r = m68k_regnum (inner, 'a');
		op->mode = 4;
		op->reg = r;
		return r >= 0;
	}
	const char *lp = strchr (tok, '(');
	const char *rp = strrchr (tok, ')');
	if (!lp || !rp || rp < lp || (rp[1] && strcmp (rp, ")+"))) {
		return false;
	}
	char head[48];
	char body[48];
	if ((size_t) (lp - tok) >= sizeof (head) || (size_t) (rp - lp - 1) >= sizeof (body)) {
		return false;
	}
	memcpy (head, tok, lp - tok);
	head[lp - tok] = 0;
	memcpy (body, lp + 1, rp - lp - 1);
	body[rp - lp - 1] = 0;
	r_str_trim (head);
	st64 disp = 0;
	if (*head && !m68k_number (head, &disp)) {
		return false;
	}
	char *comma = strchr (body, ',');
	if (comma) {
		*comma++ = 0;
	}
	r_str_trim (body);
	const bool is_pc = !strcmp (body, "pc");
	r = is_pc? 0: m68k_regnum (body, 'a');
	if (r < 0) {
		return false;
	}
	if (rp[1] == '+') {
		op->mode = 3;
		op->reg = r;
		return !comma && !*head;
	}
	if (is_pc) {
		disp -= pc;
	}
	if (comma) {
		ut16 ext;
		if (!m68k_index (comma, &ext) || !m68k_disp_fit (&disp, 8)) {
			return false;
		}
		m68k_put16 (op->ext, ext | (disp & 0xff));
		op->ext_len = 2;
		op->mode = is_pc? 7: 6;
		op->reg = is_pc? 3: r;
		return true;
	}
	if (!m68k_disp_fit (&disp, 16)) {
		return false;
	}
	if (!*head && !is_pc) {
		op->mode = 2;
		op->reg = r;
		return true;
	}
	m68k_put16 (op->ext, (ut32)disp);
	op->ext_len = 2;
	op->mode = is_pc? 7: 5;
	op->reg = is_pc? 2: r;
	return true;
}

static bool m68k_operand(const char *tok, ut64 pc, M68kOperand *op) {
	if (m68k_operand_brief (tok, pc, op)) {
		return true;
	}
	if (strchr (tok, '(')) {
		memset (op, 0, sizeof (*op));
		return m68k_operand_full (tok, op);
	}
	return false;
}

static int m68k_imm_bytes(int sc) {
	return sc == 2? 4: 2;
}

static void m68k_emit_imm(ut8 *p, int sc, st64 imm) {
	if (sc == 2) {
		m68k_put32 (p, (ut32)imm);
	} else {
		m68k_put16 (p, sc == 0? (ut32)imm & 0xff: (ut32)imm & 0xffff);
	}
}

static bool m68k_imm_fits(int sc, st64 imm) {
	switch (sc) {
	case 0: return imm >= -128 && imm <= 255;
	case 1: return imm >= -32768 && imm <= 65535;
	default: return imm >= -2147483648LL && imm <= 4294967295LL;
	}
}

typedef struct {
	ut8 *buf;
	int cap;
	int len;
} M68kOut;

static bool m68k_out_word(M68kOut *o, ut32 w) {
	if (o->len + 2 > o->cap) {
		return false;
	}
	m68k_put16 (o->buf + o->len, w);
	o->len += 2;
	return true;
}

static bool m68k_out_bytes(M68kOut *o, const ut8 *p, int n) {
	if (o->len + n > o->cap) {
		return false;
	}
	memcpy (o->buf + o->len, p, n);
	o->len += n;
	return true;
}

static ut32 m68k_ea_bits(const M68kOperand *op) {
	return (op->mode << 3) | op->reg;
}

static bool m68k_out_ea_ext(M68kOut *o, const M68kOperand *op, int sc) {
	if (op->kind == M68K_EA_IMM) {
		ut8 tmp[4];
		m68k_emit_imm (tmp, sc, op->imm);
		return m68k_out_bytes (o, tmp, m68k_imm_bytes (sc));
	}
	return m68k_out_bytes (o, op->ext, op->ext_len);
}

// alterable data operand: no An, no pc relative, no immediate
static bool m68k_is_alterable(const M68kOperand *op, bool allow_an) {
	if (op->kind != M68K_EA_EA) {
		return false;
	}
	if (op->mode == 1) {
		return allow_an;
	}
	return op->mode != 7 || op->reg < 2;
}

static bool m68k_is_control(const M68kOperand *op) {
	return op->kind == M68K_EA_EA && (op->mode == 2 || op->mode == 5 || op->mode == 6 || (op->mode == 7 && op->reg < 4));
}

static bool m68k_is_data(const M68kOperand *op) {
	return op->kind == M68K_EA_IMM || (op->kind == M68K_EA_EA && op->mode != 1);
}

static int m68k_split(char *s, char **ops, int max) {
	int n = 0;
	int depth = 0;
	ops[n++] = s;
	for (; *s; s++) {
		if (*s == '(') {
			depth++;
		} else if (*s == ')') {
			depth--;
		} else if (*s == ',' && depth == 0) {
			if (n >= max) {
				return -1;
			}
			*s = 0;
			ops[n++] = s + 1;
		}
	}
	int i;
	for (i = 0; i < n; i++) {
		r_str_trim (ops[i]);
		if (!*ops[i]) {
			return i == 0 && n == 1? 0: -1;
		}
	}
	return n;
}

static int m68k_condition(const char *name) {
	int i;
	for (i = 0; m68k_conditions[i]; i++) {
		if (!strcmp (m68k_conditions[i], name)) {
			return i;
		}
	}
	if (!strcmp (name, "hs")) {
		return 4;
	}
	if (!strcmp (name, "lo")) {
		return 5;
	}
	return -1;
}

static int m68k_shift_type(const char *name, int *dir) {
	static const char *const names[] = { "as", "ls", "rox", "ro" };
	const size_t len = strlen (name);
	if (len < 3 || (name[len - 1] != 'l' && name[len - 1] != 'r')) {
		return -1;
	}
	int i;
	for (i = 0; i < 4; i++) {
		if (strlen (names[i]) == len - 1 && !strncmp (name, names[i], len - 1)) {
			*dir = name[len - 1] == 'l';
			return i;
		}
	}
	return -1;
}

typedef struct {
	const char *name;
	ut16 base; // opcode with size and ea cleared
	char kind;
} M68kForm;

static const M68kForm m68k_forms[] = {
	{ "add", 0xd000, 'A' }, { "sub", 0x9000, 'A' }, { "and", 0xc000, 'A' }, { "or", 0x8000, 'A' },
	{ "cmp", 0xb000, 'C' }, { "eor", 0xb000, 'E' },
	{ "adda", 0xd000, 'P' }, { "suba", 0x9000, 'P' }, { "cmpa", 0xb000, 'P' },
	{ "ori", 0x0000, 'I' }, { "andi", 0x0200, 'I' }, { "subi", 0x0400, 'I' },
	{ "addi", 0x0600, 'I' }, { "eori", 0x0a00, 'I' }, { "cmpi", 0x0c00, 'I' },
	{ "addq", 0x5000, 'Q' }, { "subq", 0x5100, 'Q' },
	{ "negx", 0x4000, 'O' }, { "clr", 0x4200, 'O' }, { "neg", 0x4400, 'O' }, { "not", 0x4600, 'O' }, { "tst", 0x4a00, 'O' },
	{ "nbcd", 0x4800, 'B' }, { "tas", 0x4ac0, 'B' }, { "jmp", 0x4ec0, 'J' }, { "jsr", 0x4e80, 'J' }, { "pea", 0x4840, 'J' },
	{ "lea", 0x41c0, 'L' }, { "chk", 0x4180, 'D' },
	{ "mulu", 0xc0c0, 'D' }, { "muls", 0xc1c0, 'D' }, { "divu", 0x80c0, 'D' }, { "divs", 0x81c0, 'D' },
	{ "btst", 0x0000, 'T' }, { "bchg", 0x0040, 'T' }, { "bclr", 0x0080, 'T' }, { "bset", 0x00c0, 'T' },
	{ "addx", 0xd100, 'X' }, { "subx", 0x9100, 'X' }, { "abcd", 0xc100, 'Y' }, { "sbcd", 0x8100, 'Y' },
	{ NULL, 0, 0 }
};

static int m68k_assemble_form(const M68kForm *f, int sc, M68kOperand *a, M68kOperand *b, int nops, M68kOut *o) {
	const bool two = nops == 2;
	ut32 w = f->base;
	switch (f->kind) {
	case 'A': // add, sub, and, or
		if (!two || sc < 0) {
			return 0;
		}
		const bool an_ok = a->kind == M68K_EA_EA && a->mode == 1 && sc > 0 && f->base != 0xc000 && f->base != 0x8000;
		if (b->kind == M68K_EA_EA && b->mode == 0 && (m68k_is_data (a) || an_ok)) {
			w |= (b->reg << 9) | (sc << 6) | m68k_ea_bits (a);
			return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc);
		}
		if (a->kind == M68K_EA_EA && a->mode == 0 && b->kind == M68K_EA_EA && m68k_is_alterable (b, false) && b->mode != 0) {
			w |= (a->reg << 9) | ((4 + sc) << 6) | m68k_ea_bits (b);
			return m68k_out_word (o, w) && m68k_out_ea_ext (o, b, sc);
		}
		return 0;
	case 'C': // cmp
		if (!two || sc < 0 || b->kind != M68K_EA_EA || b->mode != 0 || (a->mode == 1 && a->kind == M68K_EA_EA && sc == 0)) {
			return 0;
		}
		w |= (b->reg << 9) | (sc << 6) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc);
	case 'E': // eor
		if (!two || sc < 0 || a->kind != M68K_EA_EA || a->mode != 0 || !m68k_is_alterable (b, false)) {
			return 0;
		}
		w |= (a->reg << 9) | ((4 + sc) << 6) | m68k_ea_bits (b);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, b, sc);
	case 'P': // adda, suba, cmpa
		if (!two || b->kind != M68K_EA_EA || b->mode != 1 || (sc != 1 && sc != 2)) {
			return 0;
		}
		w = (w & 0xf000) | (b->reg << 9) | (sc == 2? 0x1c0: 0xc0) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc);
	case 'I': // immediate to ea
		if (!two || sc < 0 || a->kind != M68K_EA_IMM || !m68k_imm_fits (sc, a->imm) || !m68k_is_alterable (b, false)) {
			return 0;
		}
		w |= (sc << 6) | m68k_ea_bits (b);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc) && m68k_out_ea_ext (o, b, sc);
	case 'Q': // addq, subq
		if (!two || a->kind != M68K_EA_IMM || a->imm < 1 || a->imm > 8 || !m68k_is_alterable (b, true)) {
			return 0;
		}
		if (sc < 0) {
			sc = 1;
		}
		if (b->mode == 1 && sc == 0) {
			return 0;
		}
		w |= ((a->imm & 7) << 9) | (sc << 6) | m68k_ea_bits (b);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, b, sc);
	case 'O': // single operand with size
		if (nops != 1 || sc < 0 || !m68k_is_alterable (a, false)) {
			return 0;
		}
		if (f->base == 0x4a00 && 0) {
			return 0;
		}
		w |= (sc << 6) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc);
	case 'B': // single operand, byte
		if (nops != 1 || !m68k_is_alterable (a, false)) {
			return 0;
		}
		w |= m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, 0);
	case 'J': // control operand
		if (nops != 1 || !m68k_is_control (a)) {
			return 0;
		}
		w |= m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, 2);
	case 'L': // lea
		if (!two || !m68k_is_control (a) || b->kind != M68K_EA_EA || b->mode != 1) {
			return 0;
		}
		w |= (b->reg << 9) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, 2);
	case 'D': // ea to dn, word operand
		if (!two || !m68k_is_data (a) || b->kind != M68K_EA_EA || b->mode != 0) {
			return 0;
		}
		w |= (b->reg << 9) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, 1);
	case 'T': // bit operations
		if (!two) {
			return 0;
		}
		if (a->kind == M68K_EA_EA && a->mode == 0 && (f->base == 0? m68k_is_data (b): m68k_is_alterable (b, false)) && b->kind != M68K_EA_IMM) {
			w |= 0x100 | (a->reg << 9) | m68k_ea_bits (b);
			return m68k_out_word (o, w) && m68k_out_ea_ext (o, b, 0);
		}
		if (a->kind == M68K_EA_IMM && a->imm >= 0 && a->imm <= 255 && b->kind == M68K_EA_EA && b->mode != 1 && (f->base == 0? true: m68k_is_alterable (b, false))) {
			w |= 0x800 | m68k_ea_bits (b);
			return m68k_out_word (o, w) && m68k_out_word (o, a->imm) && m68k_out_ea_ext (o, b, 0);
		}
		return 0;
	case 'X': // addx, subx
	case 'Y': // abcd, sbcd
		if (!two || a->kind != M68K_EA_EA || b->kind != M68K_EA_EA) {
			return 0;
		}
		if (f->kind == 'Y') {
			sc = 0;
		}
		if (sc < 0 || a->mode != b->mode || (a->mode != 0 && a->mode != 4)) {
			return 0;
		}
		w |= (b->reg << 9) | (sc << 6) | (a->mode? 8: 0) | a->reg;
		return m68k_out_word (o, w);
	}
	return 0;
}

static int m68k_size_code(const char *suffix) {
	if (!suffix) {
		return -1;
	}
	switch (*suffix) {
	case 'b': return 0;
	case 'w': return 1;
	case 'l': return 2;
	}
	return -2;
}

static int m68k_assemble_move(int sc, M68kOperand *a, M68kOperand *b, bool movea, M68kOut *o) {
	if (sc < 0) {
		sc = 1;
	}
	if (movea && (b->kind != M68K_EA_EA || b->mode != 1 || sc == 0)) {
		return 0;
	}
	if (!movea && !m68k_is_alterable (b, sc != 0)) {
		return 0;
	}
	if (a->kind == M68K_EA_EA && a->mode == 1 && sc == 0) {
		return 0;
	}
	const ut32 base = sc == 0? 0x1000: sc == 1? 0x3000: 0x2000;
	const ut32 w = base | (b->reg << 9) | (b->mode << 6) | m68k_ea_bits (a);
	return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, sc) && m68k_out_ea_ext (o, b, sc);
}

static int m68k_assemble_shift(int type, int dir, int sc, M68kOperand *a, M68kOperand *b, int nops, M68kOut *o) {
	if (nops == 1) {
		if ((sc != -1 && sc != 1) || !m68k_is_alterable (a, false) || a->mode == 0) {
			return 0;
		}
		const ut32 w = 0xe0c0 | (type << 9) | (dir << 8) | m68k_ea_bits (a);
		return m68k_out_word (o, w) && m68k_out_ea_ext (o, a, 1);
	}
	if (nops == 1 || b->kind != M68K_EA_EA || b->mode != 0) {
		return 0;
	}
	if (sc < 0) {
		sc = 1;
	}
	ut32 w = 0xe000 | (dir << 8) | (sc << 6) | (type << 3) | b->reg;
	if (a->kind == M68K_EA_IMM) {
		if (a->imm < 1 || a->imm > 8) {
			return 0;
		}
		w |= (a->imm & 7) << 9;
	} else if (a->kind == M68K_EA_EA && a->mode == 0) {
		w |= (a->reg << 9) | 0x20;
	} else {
		return 0;
	}
	return m68k_out_word (o, w);
}

// pc relative displacement of a branch whose opcode is at pc
static bool m68k_branch_disp(st64 target, ut64 pc, st64 *disp) {
	*disp = (st64) (((ut64)target - (pc + 2)) & 0xffffffff);
	if (*disp & 0x80000000) {
		*disp -= 0x100000000LL;
	}
	return true;
}

static int m68k_assemble_branch(const char *name, int sc, const char *target_str, ut64 pc, M68kOut *o) {
	int cc = -1;
	ut32 base;
	if (!strcmp (name, "bra")) {
		base = 0x6000;
	} else if (!strcmp (name, "bsr")) {
		base = 0x6100;
	} else if (name[0] == 'b' && (cc = m68k_condition (name + 1)) >= 2) {
		base = 0x6000 | (cc << 8);
	} else {
		return -1;
	}
	st64 target;
	if (!m68k_number (target_str, &target)) {
		return 0;
	}
	st64 disp;
	m68k_branch_disp (target, pc, &disp);
	if (sc == -1 || sc == 0) {
		if (disp >= -128 && disp <= 127 && disp != 0 && disp != -1) {
			return m68k_out_word (o, base | (disp & 0xff));
		}
		if (sc == 0) {
			return 0;
		}
	}
	if ((sc == -1 || sc == 1) && disp >= -32768 && disp <= 32767) {
		return m68k_out_word (o, base) && m68k_out_word (o, disp & 0xffff);
	}
	if (sc == 2) {
		return m68k_out_word (o, base | 0xff) && m68k_out_word (o, ((ut32)disp >> 16) & 0xffff) && m68k_out_word (o, (ut32)disp & 0xffff);
	}
	return 0;
}

static int m68k_assemble_v2(const char *text, ut64 pc, ut8 *buf, int size) {
	char line[160];
	r_str_ncpy (line, text, sizeof (line));
	r_str_trim (line);
	r_str_case (line, false);
	char *args = strpbrk (line, " \t");
	if (args) {
		*args++ = 0;
	}
	char *suffix = strchr (line, '.');
	if (suffix) {
		*suffix++ = 0;
	}
	int sc = m68k_size_code (suffix);
	if (sc == -2 && !(suffix && !strcmp (suffix, "s"))) {
		return -1;
	}
	char *raw[3] = { NULL };
	int nops = 0;
	if (args) {
		nops = m68k_split (args, raw, 3);
		if (nops < 0 || nops > 2) {
			return 0;
		}
	}
	const char *name = line;
	M68kOut out = { buf, size, 0 };
	M68kOperand a = { 0 };
	M68kOperand b = { 0 };
	bool is_branch = (name[0] == 'b' && (!strcmp (name, "bra") || !strcmp (name, "bsr") || m68k_condition (name + 1) >= 2));
	if (is_branch && !(name[1] == 'c' && name[2] == 'h') ) {
		if (nops != 1) {
			return 0;
		}
		const int r = m68k_assemble_branch (name, sc == -2? -1: sc, raw[0], pc, &out);
		return r > 0? out.len: 0;
	}
	if (!strncmp (name, "db", 2) && (m68k_condition (name + 2) >= 0 || !strcmp (name, "dbra"))) {
		const int cc = !strcmp (name, "dbra")? 1: m68k_condition (name + 2);
		st64 target;
		const int dn = nops == 2? m68k_regnum (raw[0], 'd'): -1;
		if (dn < 0 || !m68k_number (raw[1], &target) || (sc != -1 && sc != 1)) {
			return 0;
		}
		st64 disp;
		m68k_branch_disp (target, pc, &disp);
		if (disp < -32768 || disp > 32767) {
			return 0;
		}
		return m68k_out_word (&out, 0x50c8 | (cc << 8) | dn) && m68k_out_word (&out, disp & 0xffff)? out.len: 0;
	}
	if (!strcmp (name, "movem")) {
		ut16 mask;
		if (nops != 2 || (sc != 1 && sc != 2)) {
			return 0;
		}
		M68kOperand ea = { 0 };
		if (m68k_reglist (raw[0], &mask)) {
			// register list to memory
			if (!m68k_operand (raw[1], pc + 4, &ea) || ea.kind != M68K_EA_EA || ea.mode == 0 || ea.mode == 1 || ea.mode == 3 || (ea.mode == 7 && ea.reg > 1)) {
				return 0;
			}
			if (ea.mode == 4) {
				mask = m68k_rbits (mask);
			}
			const ut32 w = 0x4880 | (sc == 2? 0x40: 0) | m68k_ea_bits (&ea);
			return m68k_out_word (&out, w) && m68k_out_word (&out, mask) && m68k_out_ea_ext (&out, &ea, sc)? out.len: 0;
		}
		if (!m68k_reglist (raw[1], &mask) || !m68k_operand (raw[0], pc + 4, &ea) || ea.kind != M68K_EA_EA || ea.mode == 0 || ea.mode == 1 || ea.mode == 4 || (ea.mode == 7 && ea.reg > 3)) {
			return 0;
		}
		const ut32 w = 0x4c80 | (sc == 2? 0x40: 0) | m68k_ea_bits (&ea);
		return m68k_out_word (&out, w) && m68k_out_word (&out, mask) && m68k_out_ea_ext (&out, &ea, sc)? out.len: 0;
	}
	if (!strcmp (name, "move") && nops == 2 && (!strcmp (raw[0], "sr") || !strcmp (raw[0], "usp") || !strcmp (raw[1], "sr") || !strcmp (raw[1], "ccr") || !strcmp (raw[1], "usp"))) {
		M68kOperand ea = { 0 };
		if (!strcmp (raw[1], "sr")) {
			if (sc != 1 || !m68k_operand (raw[0], pc + 2, &ea) || !m68k_is_data (&ea)) {
				return 0;
			}
			return m68k_out_word (&out, 0x46c0 | m68k_ea_bits (&ea)) && m68k_out_ea_ext (&out, &ea, 1)? out.len: 0;
		}
		if (!strcmp (raw[0], "sr")) {
			if (sc != 1 || !m68k_operand (raw[1], pc + 2, &ea) || !m68k_is_alterable (&ea, false)) {
				return 0;
			}
			return m68k_out_word (&out, 0x40c0 | m68k_ea_bits (&ea)) && m68k_out_ea_ext (&out, &ea, 1)? out.len: 0;
		}
		if (!strcmp (raw[1], "ccr")) {
			if (sc != 1 || !m68k_operand (raw[0], pc + 2, &ea) || !m68k_is_data (&ea)) {
				return 0;
			}
			return m68k_out_word (&out, 0x44c0 | m68k_ea_bits (&ea)) && m68k_out_ea_ext (&out, &ea, 1)? out.len: 0;
		}
		if (sc != -1 && sc != 2) {
			return 0;
		}
		int an;
		if (!strcmp (raw[0], "usp")) {
			an = m68k_regnum (raw[1], 'a');
			return an >= 0 && m68k_out_word (&out, 0x4e68 | an)? out.len: 0;
		}
		an = m68k_regnum (raw[0], 'a');
		return an >= 0 && m68k_out_word (&out, 0x4e60 | an)? out.len: 0;
	}
	if (nops == 0) {
		ut32 w;
		if (!strcmp (name, "rts")) {
			w = 0x4e75;
		} else if (!strcmp (name, "rte")) {
			w = 0x4e73;
		} else if (!strcmp (name, "rtr")) {
			w = 0x4e77;
		} else if (!strcmp (name, "trapv")) {
			w = 0x4e76;
		} else if (!strcmp (name, "illegal")) {
			w = 0x4afc;
		} else {
			return -1;
		}
		return m68k_out_word (&out, w)? out.len: 0;
	}
	// operands that need to know where their extension words land
	ut64 ext_pc = pc + 2;
	if (!m68k_operand (raw[0], ext_pc, &a)) {
		return -1;
	}
	if (nops == 2) {
		if (a.kind == M68K_EA_IMM) {
			ext_pc += m68k_imm_bytes (sc < 0? 1: sc);
		} else {
			ext_pc += a.ext_len;
		}
		if (!m68k_operand (raw[1], ext_pc, &b)) {
			return -1;
		}
	}
	int r = 0;
	int dir;
	int type;
	if (!strcmp (name, "exg")) {
		if (nops != 2 || (sc != -1 && sc != 2) || a.kind != M68K_EA_EA || b.kind != M68K_EA_EA) {
			return 0;
		}
		if (a.mode == 0 && b.mode == 0) {
			r = m68k_out_word (&out, 0xc140 | (a.reg << 9) | b.reg);
		} else if (a.mode == 1 && b.mode == 1) {
			r = m68k_out_word (&out, 0xc148 | (a.reg << 9) | b.reg);
		} else if (a.mode == 0 && b.mode == 1) {
			r = m68k_out_word (&out, 0xc188 | (a.reg << 9) | b.reg);
		} else if (a.mode == 1 && b.mode == 0) {
			r = m68k_out_word (&out, 0xc188 | (b.reg << 9) | a.reg);
		} else {
			return 0;
		}
		return r? out.len: 0;
	}
	if (!strcmp (name, "swap")) {
		if (nops != 1 || (sc != -1 && sc != 1) || a.kind != M68K_EA_EA || a.mode != 0) {
			return 0;
		}
		return m68k_out_word (&out, 0x4840 | a.reg)? out.len: 0;
	}
	if (!strcmp (name, "ext")) {
		if (nops != 1 || (sc != 1 && sc != 2) || a.kind != M68K_EA_EA || a.mode != 0) {
			return 0;
		}
		return m68k_out_word (&out, (sc == 1? 0x4880: 0x48c0) | a.reg)? out.len: 0;
	}
	if (!strcmp (name, "link")) {
		if (nops != 2 || (sc != -1 && sc != 1) || a.kind != M68K_EA_EA || a.mode != 1 || b.kind != M68K_EA_IMM) {
			return 0;
		}
		return m68k_out_word (&out, 0x4e50 | a.reg) && m68k_out_word (&out, b.imm & 0xffff)? out.len: 0;
	}
	if (!strcmp (name, "unlk")) {
		if (nops != 1 || sc != -1 || a.kind != M68K_EA_EA || a.mode != 1) {
			return 0;
		}
		return m68k_out_word (&out, 0x4e58 | a.reg)? out.len: 0;
	}
	if (!strcmp (name, "trap")) {
		if (nops != 1 || sc != -1 || a.kind != M68K_EA_IMM || a.imm < 0 || a.imm > 15) {
			return 0;
		}
		return m68k_out_word (&out, 0x4e40 | a.imm)? out.len: 0;
	}
	if (!strcmp (name, "stop")) {
		if (nops != 1 || sc != -1 || a.kind != M68K_EA_IMM) {
			return 0;
		}
		return m68k_out_word (&out, 0x4e72) && m68k_out_word (&out, a.imm & 0xffff)? out.len: 0;
	}
	if (!strcmp (name, "cmpm")) {
		if (nops != 2 || sc < 0 || a.kind != M68K_EA_EA || b.kind != M68K_EA_EA || a.mode != 3 || b.mode != 3) {
			return 0;
		}
		return m68k_out_word (&out, 0xb108 | (b.reg << 9) | (sc << 6) | a.reg)? out.len: 0;
	}
	if (!strcmp (name, "movep")) {
		if (nops != 2 || (sc != 1 && sc != 2)) {
			return 0;
		}
		if (a.kind == M68K_EA_EA && a.mode == 5 && b.kind == M68K_EA_EA && b.mode == 0) {
			r = m68k_out_word (&out, (sc == 1? 0x0108: 0x0148) | (b.reg << 9) | a.reg) && m68k_out_bytes (&out, a.ext, 2);
		} else if (a.kind == M68K_EA_EA && a.mode == 0 && b.kind == M68K_EA_EA && b.mode == 5) {
			r = m68k_out_word (&out, (sc == 1? 0x0188: 0x01c8) | (a.reg << 9) | b.reg) && m68k_out_bytes (&out, b.ext, 2);
		} else {
			return 0;
		}
		return r? out.len: 0;
	}
	if (!strcmp (name, "move") || !strcmp (name, "movea")) {
		if (nops != 2) {
			return 0;
		}
		r = m68k_assemble_move (sc, &a, &b, !strcmp (name, "movea"), &out);
		return r? out.len: 0;
	}
	if ((type = m68k_shift_type (name, &dir)) >= 0) {
		r = m68k_assemble_shift (type, dir, sc, &a, &b, nops, &out);
		return r? out.len: 0;
	}
	if (name[0] == 's' && (m68k_condition (name + 1) >= 0 || !strcmp (name, "sf")) && nops == 1 && (sc == -1 || sc == 0)) {
		const int cc = m68k_condition (name + 1);
		if (cc >= 0 && m68k_is_alterable (&a, false)) {
			r = m68k_out_word (&out, 0x50c0 | (cc << 8) | m68k_ea_bits (&a)) && m68k_out_ea_ext (&out, &a, 0);
			return r? out.len: 0;
		}
	}
	const M68kForm *f;
	for (f = m68k_forms; f->name; f++) {
		if (!strcmp (f->name, name)) {
			int fsc = sc;
			if (fsc == -1 && (f->kind == 'A' || f->kind == 'C' || f->kind == 'E' || f->kind == 'I' || f->kind == 'O' || f->kind == 'X' || f->kind == 'P')) {
				fsc = 1;
			}
			if (f->kind == 'T' && sc == -1) {
				fsc = 0;
			}
			r = m68k_assemble_form (f, fsc, &a, &b, nops, &out);
			return r? out.len: 0;
		}
	}
	return -1;
}

static inline int m68kass_legacy(const char *instruction_str, ut8 *buf, int size) {
	// Convert instruction_str to uppercase
	char instr_upper[256];
	int i = 0;
	while (instruction_str[i] != '\0' && i < sizeof (instr_upper) - 1) {
		instr_upper[i] = toupper ((ut8)instruction_str[i]);
		i++;
	}
	instr_upper[i] = '\0';

	// Normalize original instruction (lowercase, collapse spaces)
	char norm[256];
	int ni = 0;
	int last_was_space = 0;
	const char *s = instruction_str;
	// Skip leading angle-bracketed token like "<asm>"
	if (*s == '<') {
		const char *p = s + 1;
		while (*p && *p != '>') {
			p++;
		}
		if (*p == '>') {
			s = p + 1;
		}
	}
	for (i = 0; s[i] && ni < (int)sizeof (norm) - 1; i++) {
		char c = s[i];
		if (c == '\t' || c == ',') {
			c = ' ';
		}
		// skip size suffixes like .b .w .l
		if (c == '.') {
			char next = s[i + 1];
			if (next == 'b' || next == 'w' || next == 'l' || next == 'B' || next == 'W' || next == 'L') {
				i++; // skip the size char too
				continue;
			}
		}
		if (c == ' ') {
			if (last_was_space) {
				continue;
			}
			last_was_space = 1;
		} else {
			last_was_space = 0;
			if (c >= 'A' && c <= 'Z') {
				c = c - 'A' + 'a';
			}
		}
		// skip angle brackets if present elsewhere
		if (c == '<' || c == '>') {
			continue;
		}
		norm[ni++] = c;
	}
	while (ni > 0 && norm[ni - 1] == ' ') {
		ni--;
	}
	norm[ni] = '\0';

	// Tokenize the instruction string
	char tokens[10][256]; // Up to 10 tokens
	int num_tokens = tokenize (instr_upper, tokens, 10);
	if (num_tokens == 0) {
		return 0; // Cannot parse instruction
	}

	// Strip size suffix from mnemonic token (e.g., ".b", ".w", ".l") and compute size_code
	int size_code = -1; // -1 means unspecified
	char *dot = strchr (tokens[0], '.');
	if (dot) {
		char sz = tolower ((unsigned char)dot[1]);
		if (sz == 'b') {
			size_code = 0;
		} else if (sz == 'w') {
			size_code = 1;
		} else if (sz == 'l') {
			size_code = 2;
		}
		*dot = '\0';
	}

	// Find the instruction in the instruction_set array
	for (i = 0; instruction_set[i].mnemonic != NULL; i++) {
		if (!strcmp (tokens[0], instruction_set[i].mnemonic)) {
			// Found the instruction, call its assembler function
			return instruction_set[i].assemble (tokens, num_tokens, buf, size, size_code);
		}
	}

	return 0;
}
static inline int m68kass(const char *instruction_str, ut64 pc, ut8 *buf, int size) {
	const int len = m68k_assemble_v2 (instruction_str, pc, buf, size);
	if (len != -1) {
		return len;
	}
	return m68kass_legacy (instruction_str, buf, size);
}
#if 0
int main(int argc, char **argv) {
	ut8 out[4];
	if (argc < 2) {
		printf ("usage %s [m68kop]\n", argv[0]);
		return 1;
	}
	const char *text = argv[1];
	int len = assemble_instruction (text, out, sizeof (out));
	if (len > 0) {
		int i;
		for (i = 0; i < len; i++) {
			printf ("%02x", out[i]);
		}
		printf ("\n");
	}
	return 0;
}
#endif
