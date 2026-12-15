/* radare2 - LGPL - Copyright 2026 - pancake */

// Abstract interpretation of deployed EVM code. Keep provenance across the
// operand stack and constant return jumps into shared ABI decoders. ESIL's
// concrete integer operators alone cannot represent a symbolic 256-bit word.
enum {
	ABI_UNKNOWN, ABI_CONST, ABI_POWER, ABI_MASK, ABI_LEFT_MASK, ABI_INPUT, ABI_SELECTOR,
	ABI_MATCH, ABI_MISMATCH, ABI_VALUE, ABI_ZERO_VALUE, ABI_WORD, ABI_NEGATED, ABI_POINTER, ABI_CAST, ABI_CHECK
};

typedef struct {
	ut64 n;
	int kind, width;
	bool fixed_bytes;
} EvmValue;

enum {
	EVM_STACK = 128, EVM_PATHS = 64, EVM_ARGS = 64
};

enum {
	EVM_PURE, EVM_READ, EVM_WRITE
};

typedef struct {
	EvmValue stack[EVM_STACK];
	int sp, pc, effect;
	bool zero_value;
} EvmPath;

typedef struct {
	int width; // negative for signed, 1 for bool, 0 for an unconstrained word
	bool read, dynamic, conflict, checked, fixed_bytes, arithmetic, signed_math;
} EvmArg;

typedef struct {
	EvmArg args[EVM_ARGS];
	int count, effect;
	bool returns, accepts_value, partial;
} EvmSignature;

typedef struct {
	RCore *core;
	PJ *pj;
	ut8 *code, *sizes;
	int len, budget;
	EvmPath *work;
	HtUU *entries;
	bool partial;
} EvmContract;

static EvmValue evm_const(ut64 n) {
	return (EvmValue){ n, ABI_CONST };
}

static EvmValue evm_literal(const ut8 *bytes, int len) {
	while (len && !*bytes) {
		bytes++;
		len--;
	}
	int i;
	if (len <= 8) {
		ut64 n = 0;
		for (i = 0; i < len; i++) {
			n = (n << 8) | bytes[i];
		}
		return evm_const (n);
	}
	if (*bytes == 1 && r_mem_is_zero (bytes + 1, len - 1)) {
		return (EvmValue){ (len - 1) * 8, ABI_POWER };
	}
	for (i = 0; i < len && bytes[i] == 0xff; i++) {
	}
	if (len == 32 && i && i < len && r_mem_is_zero (bytes + i, len - i)) {
		return (EvmValue){ i * 8, ABI_LEFT_MASK };
	}
	return (EvmValue){ len * 8, i == len? ABI_MASK: ABI_UNKNOWN };
}

static int evm_mask_bits(EvmValue v) {
	if (v.kind == ABI_MASK) {
		return v.n;
	}
	if (v.kind != ABI_CONST || !v.n || (v.n & (v.n + 1))) {
		return 0;
	}
	int bits = 0;
	while (v.n) {
		bits++;
		v.n >>= 1;
	}
	return bits;
}

// Prefer an ABI equality check against the original word over a cast
// performed by the function body. Two conflicting checks stay unknown.
static EvmValue evm_constrain(EvmSignature *fn, EvmValue a, int bits, bool fixed_bytes) {
	bool checked = a.kind == ABI_CHECK;
	if (fn && (checked || a.kind == ABI_WORD) && bits && (bits == 1 || !(bits % 8))) {
		EvmArg *arg = &fn->args[a.n];
		if (!arg->checked || checked) {
			if (arg->checked != checked) {
				arg->conflict = false;
			} else if (arg->width && (arg->width != bits || arg->fixed_bytes != fixed_bytes)) {
				arg->conflict = true;
			}
			arg->width = bits;
			arg->fixed_bytes = fixed_bytes;
			arg->checked = checked;
		}
		return (EvmValue){ a.n, ABI_CAST, bits, fixed_bytes };
	}
	return (EvmValue){0};
}

static EvmValue evm_calldata(EvmSignature *fn, EvmValue offset) {
	if (offset.kind == ABI_CONST && !offset.n) {
		return (EvmValue){ 0, ABI_INPUT };
	}
	if (fn) {
		if (offset.kind == ABI_POINTER) {
			fn->args[offset.n].dynamic = true;
		} else if (offset.kind == ABI_CONST && offset.n >= 4
				&& (offset.n - 4) % 32 == 0 && (offset.n - 4) / 32 < EVM_ARGS) {
			int index = (offset.n - 4) / 32;
			fn->count = R_MAX (fn->count, index + 1);
			fn->args[index].read = true;
			return (EvmValue){ index, ABI_WORD };
		} else {
			fn->partial = true;
		}
	}
	return (EvmValue){0};
}

static EvmValue evm_expr(EvmSignature *fn, ut8 op, EvmValue a, EvmValue b) {
	if (op == 0x15) { // ISZERO
		switch (a.kind) {
		case ABI_CONST:
			return evm_const (!a.n);
		case ABI_MATCH:
			return (EvmValue){ a.n, ABI_MISMATCH };
		case ABI_MISMATCH:
			return (EvmValue){ a.n, ABI_MATCH };
		case ABI_VALUE:
			return (EvmValue){ 0, ABI_ZERO_VALUE };
		case ABI_ZERO_VALUE:
			return (EvmValue){ 0, ABI_VALUE };
		case ABI_WORD:
			return (EvmValue){ a.n, ABI_NEGATED };
		case ABI_NEGATED:
			return evm_constrain (fn, (EvmValue){ a.n, ABI_WORD }, 1, false);
		}
	} else if (op == 0x35) {
		return evm_calldata (fn, a);
	} else if (op == 0x0b && a.kind == ABI_CONST && a.n < 32) { // SIGNEXTEND
		return evm_constrain (fn, b, -8 * ((int)a.n + 1), false);
	} else if (op == 0x1c && a.kind == ABI_CONST && a.n == 224 && b.kind == ABI_INPUT) {
		return (EvmValue){ 0, ABI_SELECTOR };
	} else if (op == 0x04 && a.kind == ABI_INPUT && b.kind == ABI_POWER && b.n == 224) {
		return (EvmValue){ 0, ABI_SELECTOR };
	} else if (op == 0x1b && a.kind == ABI_CONST && a.n < 256) {
		if (b.kind == ABI_CONST && b.n == 1) {
			return a.n < 64? evm_const (1ULL << a.n): (EvmValue){ a.n, ABI_POWER };
		}
		// Solidity aligns bytesN to the high end of the calldata word.
		int width = evm_mask_bits (b);
		if (width && a.n && width + a.n == 256) {
			return (EvmValue){ width, ABI_LEFT_MASK };
		}
	} else if (op == 0x19) {
		int width = evm_mask_bits (a);
		if (width && width < 256) {
			return (EvmValue){ 256 - width, ABI_LEFT_MASK };
		}
	} else if (op == 0x03 && b.kind == ABI_CONST && b.n == 1 && a.kind == ABI_POWER) {
		return (EvmValue){ a.n, ABI_MASK };
	} else if (op == 0x01 || op == 0x14 || op == 0x16 || op == 0x03 || op == 0x18) {
		// Both SUB and XOR are used as inequality tests by IR codegen.
		if (op == 0x03 && a.kind == ABI_CONST && b.kind == ABI_CONST) {
			return a.n >= b.n? evm_const (a.n - b.n): (EvmValue){0};
		}
		bool compare = op == 0x14 || op == 0x03 || op == 0x18;
		if (a.kind == ABI_CONST || a.kind == ABI_MASK || a.kind == ABI_LEFT_MASK || a.kind == ABI_CAST) {
			EvmValue tmp = a;
			a = b;
			b = tmp;
		}
		if (compare && a.kind == ABI_WORD && b.kind == ABI_CAST && a.n == b.n) {
			return (EvmValue){ a.n, ABI_CHECK, b.width, b.fixed_bytes };
		}
		if (compare && a.kind == ABI_SELECTOR && b.kind == ABI_CONST && b.n <= UT32_MAX) {
			return (EvmValue){ b.n, op == 0x14? ABI_MATCH: ABI_MISMATCH };
		}
		if (op == 0x01 && a.kind == ABI_WORD && b.kind == ABI_CONST && b.n == 4) {
			return (EvmValue){ a.n, ABI_POINTER };
		}
		if (op == 0x16) {
			if (b.kind == ABI_LEFT_MASK) {
				return evm_constrain (fn, a, b.n, true);
			}
			int width = evm_mask_bits (b);
			if (width == 32 && a.kind == ABI_SELECTOR) {
				return a;
			}
			return evm_constrain (fn, a, width, false);
		}
	}
	if (op == 0x03 && a.kind == ABI_WORD && b.kind == ABI_WORD && a.n == b.n) {
		return evm_const (0);
	}
	if (fn && op >= 1 && op <= 7) {
		bool is_signed = op == 0x05 || op == 0x07;
		if (a.kind == ABI_WORD) {
			fn->args[a.n].arithmetic = true;
			fn->args[a.n].signed_math |= is_signed;
		}
		if (b.kind == ABI_WORD) {
			fn->args[b.n].arithmetic = true;
			fn->args[b.n].signed_math |= is_signed;
		}
	}
	if (a.kind == ABI_CONST && b.kind == ABI_CONST) {
		if (op == 0x01 && a.n <= UT64_MAX - b.n) {
			return evm_const (a.n + b.n);
		}
		if (op == 0x14) {
			return evm_const (a.n == b.n);
		}
	}
	return (EvmValue){0};
}

// Stack effects of opcodes that do not alter control flow. A missing
// opcode ends just this path instead of guessing its stack effect.
static bool evm_step(EvmContract *c, EvmPath *p, EvmSignature *fn, int pc, ut8 op) {
	int pop = 0, push = 1;
	EvmValue value = {0};
	if (op >= 0x5f && op <= 0x7f) {
		value = evm_literal (c->code + pc + 1, c->sizes[pc] - 1);
	} else if (op >= 0x80 && op <= 0x9f) {
		bool swap = op >= 0x90;
		int index = p->sp - 1 - (op & 15) - swap;
		if (index < 0) {
			return false;
		}
		value = p->stack[index];
		if (swap) {
			p->stack[index] = p->stack[--p->sp];
		}
	} else if (op >= 0xa0 && op <= 0xa4) {
		p->effect = EVM_WRITE;
		pop = 2 + op - 0xa0;
		push = 0;
	} else {
		// Track observable state separately from CALLVALUE guards.
		if (op == 0x55 || op == 0x5d || (op >= 0xf0 && op <= 0xf5) || op == 0xff) {
			p->effect = EVM_WRITE;
		} else if ((op >= 0x30 && op <= 0x33) || op == 0x3a || op == 0x3b || op == 0x3c
				|| (op >= 0x3f && op <= 0x4a) || op == 0x54 || op == 0x5c || op == 0xfa) {
			p->effect = R_MAX (p->effect, EVM_READ);
		}
		switch (op) {
		case 0x34:
			value.kind = ABI_VALUE;
			break;
		case 0x58:
			value = evm_const (pc);
			break;
		case 0x30: case 0x32: case 0x33: case 0x36: case 0x38:
		case 0x3a: case 0x3d: case 0x41: case 0x42: case 0x43:
		case 0x44: case 0x45: case 0x46: case 0x47: case 0x48:
		case 0x4a: case 0x59: case 0x5a:
			break;
		case 0x5b:
			return true;
		case 0x50:
			push = 0;
			pop = 1;
			break;
		case 0x15: case 0x19: case 0x31: case 0x35: case 0x3b:
		case 0x3f: case 0x40: case 0x49: case 0x51: case 0x54: case 0x5c:
			pop = 1;
			break;
		case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06:
		case 0x07: case 0x0a: case 0x0b: case 0x10: case 0x11: case 0x12:
		case 0x13: case 0x14: case 0x16: case 0x17: case 0x18: case 0x1a:
		case 0x1b: case 0x1c: case 0x1d: case 0x20:
			pop = 2;
			break;
		case 0x52: case 0x53: case 0x55: case 0x5d:
			pop = 2;
			push = 0;
			break;
		case 0x37: case 0x39: case 0x3c: case 0x3e: case 0x5e:
			pop = op == 0x3c? 4: 3;
			push = 0;
			break;
		case 0x08: case 0x09: case 0xf0:
			pop = 3;
			break;
		case 0xf5:
			pop = 4;
			break;
		case 0xf1: case 0xf2:
			pop = 7;
			break;
		case 0xf4: case 0xfa:
			pop = 6;
			break;
		default:
			return false;
		}
		if (p->sp < pop) {
			return false;
		}
		if (pop && push) {
			value = evm_expr (fn, op, p->stack[p->sp - 1],
				pop > 1? p->stack[p->sp - 2]: (EvmValue){0});
		}
	}
	p->sp -= pop;
	if (p->sp < 0 || p->sp + push > EVM_STACK) {
		return false;
	}
	if (push) {
		p->stack[p->sp++] = value;
	}
	return true;
}

static void evm_walk(EvmContract *c, EvmSignature *fn);

static void evm_function(EvmContract *c, const EvmPath *path, ut32 selector, int entry) {
	ut64 key = ((ut64)selector << 32) | entry;
	bool seen;
	ht_uu_find (c->entries, key, &seen);
	if (seen) {
		return;
	}
	ht_uu_insert (c->entries, key, 1);
	EvmSignature fn = {0};
	c->work[EVM_PATHS] = *path;
	c->work[EVM_PATHS].pc = entry;
	evm_walk (c, &fn);
	const char *state = "unknown";
	if (fn.returns && !fn.partial) {
		state = fn.accepts_value? "payable":
			fn.effect == EVM_WRITE? "nonpayable":
			fn.effect == EVM_READ? "view": "pure";
	}
	char sel[16];
	snprintf (sel, sizeof (sel), "0x%08x", selector);
	PJ *pj = c->pj;
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "selector", sel);
		pj_ki (pj, "offset", entry);
		pj_ka (pj, "arguments");
	} else {
		r_cons_printf (c->core->cons, "0x%08x %s(", entry, sel);
	}
	int i;
	for (i = 0; i < fn.count; i++) {
		EvmArg *a = &fn.args[i];
		const char *type = "unknown";
		char typename_buf[16];
		if (a->dynamic) {
			type = "dynamic";
		} else if (a->read && !a->conflict) {
			if (a->fixed_bytes) {
				snprintf (typename_buf, sizeof (typename_buf), "bytes%d", a->width / 8);
				type = typename_buf;
			} else if (a->width == 1) {
				type = "bool";
			} else if (a->width == 160) {
				type = "address";
			} else if (a->width) {
				snprintf (typename_buf, sizeof (typename_buf), "%sint%d", a->width < 0? "": "u", R_ABS (a->width));
				type = typename_buf;
			} else if (a->signed_math) {
				type = "int256";
			} else {
				type = a->arithmetic? "uint256": "word";
			}
		}
		if (pj) {
			pj_s (pj, type);
		} else {
			r_cons_printf (c->core->cons, "%s%s", i? ", ": "", type);
		}
	}
	if (pj) {
		pj_end (pj);
		pj_ks (pj, "state_mutability", state);
		pj_kb (pj, "partial", fn.partial);
		pj_end (pj);
	} else {
		r_cons_printf (c->core->cons, ") %s%s\n", state, fn.partial? " (partial)": "");
	}
	c->partial |= fn.partial;
}

// One worklist for the dispatcher and a disjoint one for a single entry.
// Keep the stack for each branch, including return addresses. Never merge
// different callers of a shared decoder by instruction address alone.
static void evm_walk(EvmContract *c, EvmSignature *fn) {
	EvmPath *paths = c->work + (fn? EVM_PATHS: 0);
	bool *partial = fn? &fn->partial: &c->partial;
	int pending = 1, remaining = 32768;
	while (pending) {
		EvmPath *p = &paths[--pending];
		while (p->pc <= c->len) {
			if (--remaining <= 0 || c->budget <= 0 || (!(c->budget & 1023) && r_cons_is_breaked (c->core->cons))) {
				*partial = true;
				return;
			}
			c->budget--;
			int pc = p->pc;
			ut8 op = pc == c->len? 0: c->code[pc]; // implicit STOP at EOF
			if (pc < c->len && !c->sizes[pc]) {
				*partial = true;
				break;
			}
			p->pc += pc < c->len? c->sizes[pc]: 0;
			if (op == 0xfd || op == 0xfe) { // REVERT or INVALID
				break;
			}
			if (op == 0 || op == 0xf3 || op == 0xff) {
				if (p->sp < (op == 0xf3? 2: op == 0xff? 1: 0)) {
					*partial = true;
				} else if (fn) {
					fn->returns = true;
					fn->accepts_value |= !p->zero_value;
					fn->effect = R_MAX (fn->effect, op == 0xff? EVM_WRITE: p->effect);
				}
				break;
			}
			if (op != 0x56 && op != 0x57) {
				if (!evm_step (c, p, fn, pc, op)) {
					*partial = true;
					break;
				}
				continue;
			}
			if (p->sp < (op == 0x56? 1: 2)) {
				*partial = true;
				break;
			}
			EvmValue dest = p->stack[--p->sp];
			EvmValue cond = op == 0x56? evm_const (1): p->stack[--p->sp];
			if (cond.kind == ABI_CONST && !cond.n) {
				continue;
			}
			if (dest.kind != ABI_CONST || dest.n >= c->len || !c->sizes[dest.n] || c->code[dest.n] != 0x5b) {
				*partial = true;
				if (cond.kind == ABI_CONST) {
					break;
				}
				continue;
			}
			if (cond.kind == ABI_CONST) {
				p->pc = dest.n;
			} else if (!fn && cond.kind == ABI_MATCH) {
				evm_function (c, p, cond.n, dest.n);
			} else if (!fn && cond.kind == ABI_MISMATCH) {
				evm_function (c, p, cond.n, p->pc);
				p->pc = dest.n;
			} else if (pending + 1 < EVM_PATHS) {
				if (cond.kind == ABI_CHECK) {
					evm_constrain (fn, cond, cond.width, cond.fixed_bytes);
				}
				// Queue the taken path while tracing fallthrough first.
				paths[pending + 1] = *p;
				p->pc = dest.n;
				p->zero_value |= cond.kind == ABI_ZERO_VALUE;
				p = &paths[++pending];
				p->zero_value |= cond.kind == ABI_VALUE;
			} else {
				*partial = true;
			}
		}
	}
}

static void cmd_anal_evm(RCore *core, const char *input) {
	bool json = !strcmp (input, "j");
	if (*input && !json) {
		r_cons_cmd_help_match (core->cons, help_msg_ae, "aeE", 0, false);
		return;
	}
	if (strcmp (r_config_get (core->config, "asm.arch"), "evm")) {
		R_LOG_ERROR ("Use -a evm with deployed contract bytecode");
		return;
	}
	ut64 size = r_io_size (core->io);
	if (size <= core->addr || size - core->addr > R_MIN (core->blocksize_max, INT_MAX)) {
		R_LOG_ERROR ("Expected deployed EVM code from seek to EOF within the maximum block size (bM)");
		return;
	}
	EvmContract c = { .core = core, .len = size - core->addr, .budget = 1048576 };
	c.code = malloc (c.len);
	c.sizes = calloc (c.len, 1);
	c.work = R_NEWS0 (EvmPath, EVM_PATHS * 2);
	c.entries = ht_uu_new0 ();
	c.pj = json? pj_new (): NULL;
	if (!c.code || !c.sizes || !c.work || !c.entries || (json && !c.pj)
			|| r_io_nread_at (core->io, core->addr, c.code, c.len) != c.len) {
		R_LOG_ERROR ("Cannot read deployed EVM code");
		goto beach;
	}
	// Mark decoded starts. In particular a 0x5b inside PUSH data is never
	// a valid jump destination, even if it is followed by plausible code.
	int pc = 0;
	while (pc < c.len) {
		RAnalOp op;
		int n = r_anal_op (core->anal, &op, core->addr + pc, c.code + pc, c.len - pc, R_ARCH_OP_MASK_BASIC);
		bool valid = n > 0 && n <= c.len - pc && op.id == c.code[pc];
		r_anal_op_fini (&op);
		if (c.code[pc] >= 0x60 && c.code[pc] <= 0x7f && n != c.code[pc] - 0x5f + 1) {
			break;
		}
		c.sizes[pc] = valid? n: 0;
		pc += valid? n: 1;
		if (r_cons_is_breaked (core->cons)) {
			goto beach;
		}
	}
	if (json) {
		pj_o (c.pj);
		pj_ka (c.pj, "functions");
	}
	evm_walk (&c, NULL);
	if (json) {
		pj_end (c.pj);
		pj_kb (c.pj, "partial", c.partial);
		pj_end (c.pj);
		r_cons_println (core->cons, pj_string (c.pj));
	} else if (c.partial) {
		R_LOG_WARN ("Partial EVM analysis (unresolved operation, jump or analysis limit)");
	}
beach:
	pj_free (c.pj);
	ht_uu_free (c.entries);
	free (c.work);
	free (c.sizes);
	free (c.code);
}
