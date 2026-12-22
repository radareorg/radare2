// R2R db/cmd/numvars

static ut64 getref(RAnalFunction *fcn, int n, char t, int type) {
	if (n < 0) {
		n = 0;
	}
	RVecAnalRef *anal_refs = (t == 'r')
		? r_anal_function_get_refs (fcn)
		: r_anal_function_get_xrefs (fcn);
	int i = 0;
	if (anal_refs) {
		RAnalRef *r;
		R_VEC_FOREACH (anal_refs, r) {
			if (r->type == type) {
				if (i == n) {
					ut64 addr = r->addr;
					RVecAnalRef_free (anal_refs);
					return addr;
				}
				i++;
			}
		}
	}
	RVecAnalRef_free (anal_refs);
	return UT64_MAX;
}

static ut64 invalid_numvar(RCoreNumContext *ctx, const char *str) {
	ctx->num->nc.errors ++;
	ctx->num->nc.calc_err = str;
	return 0;
}

static ut64 numvar_context_callback(RNum *user, const char *str, bool *ok);

static ut64 numvar_nested(RCoreNumContext *ctx, const char *expr, ut64 (*parse)(RNum *, const char *), bool *valid) {
	RCoreNumContext nested = *ctx;
	RNum num = { .callback = numvar_context_callback, .userptr = &nested, .value = ctx->num->value };
	nested.num = &num;
	ut64 value = parse (&num, expr);
	if (valid) {
		*valid = !num.nc.errors;
	}
	return value;
}

static void numvar_decode(RCore *core, RAnalOp *op, ut64 addr) {
	ut8 data[32];
	const int len = r_io_nread_at (core->io, addr, data, sizeof (data));
	if (len > 0) {
		r_anal_op (core->anal, op, addr, data, len, R_ARCH_OP_MASK_BASIC);
	} else {
		r_anal_op_init (op);
	}
}

static ut64 numvar_instruction_prev(RCore *core, ut64 at, int n) {
	if (n < 1) {
		R_LOG_ERROR ("Invalid negative value");
		n = 1;
	}
	ut64 addr;
	if (r_core_prevop_addr (core, at, n, &addr)) {
		return addr;
	}
	const int mininstrsize = r_arch_info (core->anal->arch, R_ARCH_INFO_MINOP_SIZE);
	ut64 val = at;
	addr = at;
	int i;
	for (i = 0; i < n; i++) {
		ut64 prev_addr = r_core_prevop_addr_force (core, addr, 1);
		if (prev_addr == UT64_MAX) {
			prev_addr = addr - mininstrsize;
		}
		if (prev_addr == UT64_MAX || prev_addr >= at) {
			break;
		}
		RAnalOp op;
		numvar_decode (core, &op, prev_addr);
		val -= R_MAX (op.size, mininstrsize);
		r_anal_op_fini (&op);
		addr = prev_addr;
	}
	return val;
}

static ut64 numvar_instruction_next(RCore *core, ut64 addr, int n) {
	int i;
	for (i = 0; i < n; i++) {
		RAnalOp op;
		numvar_decode (core, &op, addr);
		const int size = op.size;
		r_anal_op_fini (&op);
		if (size < 1) {
			break;
		}
		addr += size;
	}
	return addr;
}

static ut64 numvar_instruction(RCoreNumContext *ctx, const char *str, bool *ok) {
	RCore *core = ctx->core;
	RAnalOp *op = ctx->op;
	const ut64 at = ctx->at;
	const char kind = *str;
	int count = 1;
	if (kind && str[1]) {
		if (str[1] == ':' || str[1] == '{') {
			count = r_num_math (NULL, str + 2);
		} else if (isdigit ((ut8)str[1])) {
			count = r_num_math (NULL, str + 1);
		} else {
			return invalid_numvar (ctx, "expected :,{ after $i?");
		}
	}
	if (kind == 'n' || kind == 's') { // "$in", "$is"
		ut64 next = at;
		if (op && count > 0) {
			next += op->size;
			count--;
		}
		next = numvar_instruction_next (core, next, count);
		return kind == 'n'? next: next - at;
	}
	if (kind == 'p') { // "$ip"
		return numvar_instruction_prev (core, at, count);
	}
	if (count != 1) {
		return invalid_numvar (ctx, "expected :,{ after $i?");
	}
	RAnalOp decoded;
	if (!op) {
		op = &decoded;
		numvar_decode (core, op, at);
	}
	ut64 value;
	switch (kind) {
	case 'j': value = op->jump; break;
	case 'f': value = op->fail; break;
	case 'r': value = op->ptr; break;
	case 'v': value = op->val; break;
	case 'e': value = r_anal_op_is_eob (op); break;
	default:
		if (ok) {
			*ok = false;
		}
		value = invalid_numvar (ctx, "invalid $i?");
		break;
	}
	if (op == &decoded) {
		r_anal_op_fini (op);
	}
	return value;
}

static ut64 numvar_k(RCoreNumContext *ctx, const char *str) {
	if (!str[2]) {
		return invalid_numvar (ctx, "Usage: $k:key or $k{key}");
	}
	char *bptr = strdup (str + 3);
	if (str[2] == ':') {
		// do nothing
	} else if (str[2] == '{') {
		char *ptr = strchr (bptr, '}');
		if (!ptr) {
			free (bptr);
			return invalid_numvar (ctx, "missing closing brace");
		}
		*ptr = '\0';
	} else {
		free (bptr);
		return invalid_numvar (ctx, "Expected '{' or ':' after 'k'");
	}
	char *out = sdb_querys (ctx->core->sdb, NULL, 0, bptr);
	if (R_STR_ISNOTEMPTY (out)) {
		if (strstr (out, "$k{")) {
			free (bptr);
			free (out);
			return invalid_numvar (ctx, "Recursivity is not permitted here");
		}
		free (bptr);
		ut64 r = numvar_nested (ctx, out, r_num_math, NULL);
		free (out);
		return r;
	}
	free (bptr);
	free (out);
	return invalid_numvar (ctx, "unknown $k{key}");
}

static ut64 numvar_section(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	char ch0 = *str;
	char *name = NULL;
	if (ch0) {
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $S");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $S");
			}
			// invalid
		}
	}
	RBinObject *bo = r_bin_cur_object (core->bin);
	if (!bo) {
		free (name);
		return invalid_numvar (ctx, "cant reference sections without a bin object");
	}
	RBinSection *s = NULL;
	if (name) {
		ut64 at = r_num_get (NULL, name);
		// TODO check numerrors
		if (at && at != UT64_MAX) {
			s = r_bin_get_section_at (bo, at, true);
		} else {
			// resolve section by name
			RBinSection *sec;
			R_VEC_FOREACH (&bo->sections_vec, sec) {
				if (!strcmp (sec->name, name)) {
					s = sec;
					break;
				}
			}
			if (!s) {
				R_VEC_FOREACH (&bo->sections_vec, sec) {
					if (strstr (sec->name, name)) {
						s = sec;
						break;
					}
				}
			}
		}
		R_FREE (name);
	} else {
		s = r_bin_get_section_at (bo, ctx->at, true);
	}
	if (!s) {
		return invalid_numvar (ctx, "cant find section");
	}
	switch (ch0) {
	case 0: // "$S"
	case 'B': // "$SB"
		return s->vaddr;
	case 'S': // "$SS"
	case 's': // "$SS"
		return s->size;
	case 'D': // "$SD"
	case 'd': // "$SD"
		return ctx->at - s->vaddr;
	case 'E': // "$SE"
	case 'e': // "$SE"
		return s->vaddr + s->size;
	}
	return invalid_numvar (ctx, "unknown $S subvar");
}

static ut64 numvar_bb(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	char ch0 = *str;
	char *name = NULL;
	if (ch0) {
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $B");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $B");
			}
			// invalid
		}
	}
	int nth = -1;
	RAnalBlock *bb = NULL;
	if (name) {
		if (ch0 == 'C') {
			// index cases $BC:0 $BC:1 ...
			nth = atoi (name);
		} else {
			ut64 at = numvar_nested (ctx, name, r_num_get, NULL);
			R_FREE (name);
			// TODO check numerrors
			if (!at || at == UT64_MAX) {
				return invalid_numvar (ctx, "cant find basic block");
			}
			// bb = r_anal_get_block_at (core->anal, at); // only works at the bb addr
			bb = r_anal_bb_from_offset (core->anal, at);
		}
		R_FREE (name);
	} else {
		bb = r_anal_bb_from_offset (core->anal, ctx->at);
	}
	if (!bb) {
		return invalid_numvar (ctx, "cant find basic block");
	}
	switch (ch0) {
	/* function bounds (uppercase) */
	case 0:
	case 'B': return bb->addr;
	case 'D': return ctx->at - bb->addr;
	case 'E': return bb->addr + bb->size;
	case 'S': return bb->size;
	case 'I':
	case 'i': return bb->ninstr;
	case 'J':
	case 'j': return bb->jump;
	case 'F':
	case 'f': return bb->fail;
	case 'C': // cases
		  if (bb->switch_op) {
			  if (nth != -1) {
				  RAnalCaseOp *op = (RAnalCaseOp *)r_list_get_n (bb->switch_op->cases, nth);
				  if (op) {
					  return op->addr;
				  }
			  } else {
				  return r_list_length (bb->switch_op->cases);
			  }
		  }
		  return 0;
	//	  return invalid_numvar (ctx, "no switch case in this block");
	}
	return invalid_numvar (ctx, "unknown $B subvar");
}

static ut64 numvar_debug(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	char ch0 = *str;
	char *name = NULL;
	if (ch0) {
		if (ch0 == 'A') {
			return r_debug_get_baddr (core->dbg, NULL);
		}
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $S");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $S");
			}
			// invalid
		}
	}
	RDebugMap *dmap = NULL;
	RDebugMap *map;
	RListIter *iter;
	r_debug_map_sync (core->dbg);
	if (name) {
		ut64 at = r_num_get (NULL, name);
		// TODO check numerrors
		if (at && at != UT64_MAX) {
			r_list_foreach (core->dbg->maps, iter, map) {
				if (at >= map->addr && at < map->addr_end) {
					dmap = map;
					break;
				}
			}
		} else {
			r_list_foreach (core->dbg->maps, iter, map) {
				if (at >= map->addr && at < map->addr_end) {
					dmap = map;
					break;
				}
			}
		}
		R_FREE (name);
	} else {
		const ut64 at = ctx->at;
		r_list_foreach (core->dbg->maps, iter, map) {
			if (at >= map->addr && at < map->addr_end) {
				dmap = map;
				break;
			}
		}
	}
	if (!dmap) {
		return invalid_numvar (ctx, "cant find debug map");
	}
	switch (ch0) {
	case 0: // "$S"
	case 'B': // "$SB"
		return dmap->addr;
	case 'S': // "$SS"
	case 's': // "$SS"
		return dmap->size;
	case 'D': // "$SD"
	case 'd': // "$SD"
		return ctx->at - dmap->addr;
	case 'E': // "$SE"
	case 'e': // "$SE"
		return dmap->addr + dmap->size;
	}
	return invalid_numvar (ctx, "unknown $S subvar");
}

typedef struct {
	const char *name;
	RIOMap *map;
} MapLoopData;

static bool mapscb(void *user, void *data, ut32 id) {
	MapLoopData *mld = (void *)user;
	RIOMap *map = (RIOMap *)mld;
	if (map) {
		if (!strcmp (mld->name, map->name)) {
			mld->map = map;
			return false;
		}
	}
	return true;
}
static ut64 numvar_maps(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	char ch0 = *str;
	char *name = NULL;
	if (ch0) {
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $M");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $M");
			}
			// invalid
		}
	}
	RIOMap *map = NULL;
	if (name) {
		ut64 at = r_num_get (NULL, name);
		// TODO check numerrors
		if (at && at != UT64_MAX) {
			map = r_io_map_get_at (core->io, at);
		} else {
			MapLoopData mld = { .name = name };
			r_id_storage_foreach (&core->io->maps, mapscb, &mld);
			map = mld.map;
		}
		R_FREE (name);
	} else {
		map = r_io_map_get_at (core->io, ctx->at);
	}
	if (!map) {
		return invalid_numvar (ctx, "cant find a map");
	}
	switch (ch0) {
	case 0:
	case 'b':
	case 'B': return r_io_map_begin (map);
	case 'd':
	case 'D': return ctx->at - r_io_map_begin (map);
	case 'e':
	case 'E': return r_io_map_end (map);
	case 'S': return r_io_map_size (map);
	case 'M': // "MM"
		  {
			  ut64 lower = r_io_map_begin (map);
			  const int clear_bits = 16;
			  lower >>= clear_bits;
			  lower <<= clear_bits;
			  return lower;
		  }
	}
	return invalid_numvar (ctx, "unknown $M subvar");
}

static ut64 numvar_function(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	char ch0 = *str;
	char *name = NULL;
	int nth = -1;
	if (ch0) {
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $F");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $F");
			}
			// invalid
		}
		if (name && isdigit (*name)) {
			nth = atoi (name);
			R_FREE (name);
		}
	}
	RAnalFunction *fcn = NULL;
	if (name) {
		ut64 at = r_num_get (NULL, name);
		// TODO check numerrors
		if (at && at != UT64_MAX) {
			RList *fcns = r_anal_get_functions_in (core->anal, at);
			if (fcns && r_list_length (fcns) > 0) {
				fcn = r_list_get_n (fcns, 0);
			}
			r_list_free (fcns);
//			fcn = r_anal_get_function_in (core->anal, at);
		} else {
			fcn = r_anal_get_function_byname (core->anal, name);
			R_FREE (name);
		}
		R_FREE (name);
	} else {
		RList *fcns = r_anal_get_functions_in (core->anal, ctx->at);
		if (fcns && r_list_length (fcns) > 0) {
			fcn = r_list_get_n (fcns, 0);
		}
		r_list_free (fcns);
	}
	if (!fcn) {
		return invalid_numvar (ctx, "cant find function");
	}
	switch (ch0) {
	case 0:
	case 'b':
	case 'B': return fcn->addr; // begin
	case 'd':
	case 'D': return ctx->at - fcn->addr; // begin
	case 'e':
	case 'E': return r_anal_function_max_addr (fcn); // end
	case 's': return r_anal_function_linear_size (fcn);
	case 'S': return r_anal_function_realsize (fcn);
	case 'i': return fcn->ninstr;
	case 'I': return fcn->ninstr;
	// refs/xrefs
	case 'c':
	case 'C': // $FC nth call
		if (nth < 0) {
			return invalid_numvar (ctx, "missing or invalid nth index for $FC");
		}
		return getref (fcn, nth, 'r', R_ANAL_REF_TYPE_CALL);
	case 'r':
	case 'R':
		if (nth < 0) {
			return invalid_numvar (ctx, "missing or invalid nth index for $FR");
		}
		return getref (fcn, nth, 'r', R_ANAL_REF_TYPE_DATA);
	case 'j':
	case 'J': // $FJ nth jump
		if (nth < 0) {
			return invalid_numvar (ctx, "missing or invalid nth index for $FJ");
		}
		return getref (fcn, nth, 'r', R_ANAL_REF_TYPE_CODE);
	case 'x':
	case 'X': // $FX nth xref
		if (nth < 0) {
			return invalid_numvar (ctx, "missing or invalid nth index for $FX");
		}
		return getref (fcn, nth, 'x', R_ANAL_REF_TYPE_CALL);
	}
	return invalid_numvar (ctx, "unknown $F subvar");
}

static ut64 numvar_flag(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
#if 0
* `$f` -> address of closest flag
  * `$fs` -> flag size
  * `$fd` -> distance to closest flag (delta offset)
  * `$fe` -> end of flag
* `$f{sym.main}` -> address of sym.main flag. same as `sym.main`
  * `$fs{sym.main}` -> size of sym.main
  * `$fd{sym.puts}` -> sym.puts-$$
  * `$fe{sym.main}` -> address where sym.main flag ends
#endif
	char ch0 = *str;
	char *name = NULL;
	if (ch0) {
		const char ch1 = str[1];
		if (ch0 == ':') {
			name = strdup (str + 1);
			ch0 = 0;
		} else if (ch1 == ':') {
			name = strdup (str + 2);
		} else if (ch0 == '{') {
			ch0 = 0;
			name = strdup (str + 1);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $f");
			}
		} else if (ch1 == '{') {
			name = strdup (str + 2);
			char *ch = strchr (name, '}');
			if (ch) {
				*ch = 0;
			} else {
				free (name);
				return invalid_numvar (ctx, "missing } in $f");
			}
			// invalid
		}
	}
	RFlagItem *fi = NULL;
	ut64 addr = ctx->at;
	if (name) {
		fi = r_flag_get (core->flags, name);
		if (!fi) {
			addr = numvar_nested (ctx, name, r_num_math, NULL);
		}
		free (name);
	}
	if (!fi) {
		fi = r_flag_get_in (core->flags, addr);
		if (!fi) {
			fi = r_flag_get_at (core->flags, ctx->at, true);
		}
	}
	if (!fi) {
		return invalid_numvar (ctx, "cant find flag");
	}
	switch (ch0) {
	case 0: // "$f"
	case 'b': // "$fb"
		return ctx->at;
	case 's': // "$fs"
		return fi->size;
	case 'd': // "$fd"
		return ctx->at - fi->addr;
	case 'e': // "$fe"
		return fi->addr + fi->size;
	}
	return invalid_numvar (ctx, "unknown $f subvar");
}

static ut64 numvar_dollar(RCoreNumContext *ctx, const char *str) {
	RCore *core = ctx->core;
	const ut64 at = ctx->at;
	if (r_str_startswith (str, "$$")) {
		switch (str[2]) {
		case 0: // "$$"
			return at;
		case '.': // assume partial relative addressing "$$..3f3"
			return r_num_tail (ctx->num, at, str + 2);
		case '$': // "$$$" -- prompt address vs cursor
			if (!strcmp (str, "$$.")) {
				return r_num_tail (ctx->num, core->prompt_addr, str + 3);
			}
			if (!strcmp (str, "$$$")) {
				return core->prompt_addr;
			}
			if (!strcmp (str, "$$$c")) {
				const RCorePriv *priv = core->priv;
				if (priv->panel_cursor) {
					return *priv->panel_cursor;
				}
				if (core->print->cur_enabled) {
					return core->prompt_addr + core->print->cur;
				}
				return core->prompt_addr;
			}
			break;
		case 'c': // "$$c" -- cursor address
			if (core->print->cur_enabled) {
				return at + core->print->cur;
			}
			return at;
		}
	}
	return invalid_numvar (ctx, str);
}

static ut64 numvar_eval(RCoreNumContext *ctx, const char *str, bool *ok) {
	RCore *core = ctx->core;
	const ut64 at = ctx->at;
	char *ptr, *bptr, *out = NULL;
	RFlagItem *flag;
	ut64 ret = 0;

	if (ok) {
		*ok = false;
	}
	switch (*str) {
	case '.':
		if (str[1] == '.') {
			if (ok) {
				*ok = true;
			}
			return r_num_tail (ctx->num, at, str + 2);
		}
		if (ctx->num->nc.curr_tok == '+') {
			ut64 off = ctx->num->nc.number_value.n;
			if (!off) {
				off = at;
			}
			RAnalFunction *fcn = r_anal_get_function_at (core->anal, off);
			if (fcn) {
				if (ok) {
					*ok = true;
				}
				ut64 dst = r_anal_function_get_label (fcn, str + 1);
				if (dst == UT64_MAX) {
					dst = fcn->addr;
				}
				st64 delta = dst - off;
				if (delta < 0) {
					ctx->num->nc.curr_tok = '-';
					delta = off - dst;
				}
				return delta;
			}
		}
		break;
	case '[':
{
		if (ok) {
			*ok = true;
		}
		ut64 n = 0LL;
		int refsz = core->rasm->config->bits / 8;
		const char *p = str + 1;
		while (isdigit ((ut8)*p)) {
			p++;
		}
		if (p > str + 1 && *p == ':') {
			const char *size = str + 1;
			while (*size == '0') {
				size++;
			}
			if (p - size != 1 || !strchr ("1248", *size)) {
				return invalid_numvar (ctx, "invalid reference size");
			}
			refsz = *size - '0';
			str = p;
		}
		// push state
		if (!str[0] || !str[1]) {
			return 0;
		}
		char *o = strdup (str + 1);
		if (o) {
			char *end = strrchr (o, ']');
			if (end) {
				*end = 0;
				bool valid;
				n = numvar_nested (ctx, o, r_num_math, &valid);
				if (!valid) {
					free (o);
					return 0;
				}
			}
			free (o);
		}
		// pop state
		ut8 buf[sizeof (ut64)] = {0};
		(void)r_io_read_at (core->io, n, buf, R_MIN (sizeof (buf), refsz));
		const bool be = R_ARCH_CONFIG_IS_BIG_ENDIAN (core->rasm->config);
		switch (refsz) {
		case 8:
			return r_read_ble64 (buf, be);
		case 4:
			return r_read_ble32 (buf, be);
		case 2:
			return r_read_ble16 (buf, be);
		case 1:
			return r_read_ble8 (buf);
		default:
			R_LOG_ERROR ("Invalid reference size: %d (%s)", refsz, str);
			return 0LL;
		}
}
		break;
	case '$':
		if (ok) {
			*ok = true;
		}
		switch (str[1]) {
		case 'i': // "$i"
			return numvar_instruction (ctx, str + 2, ok);
		case '.': // can use pc, sp, a0, a1, ...
			return r_debug_reg_get (core->dbg, str + 2);
		case 'k': // "$k{ey}" "$k:ey"
			return numvar_k (ctx, str);
		case '{': // ${ev} eval var
			bptr = strdup (str + 2);
			ptr = strchr (bptr, '}');
			if (ptr) {
				ptr[0] = '\0';
				ut64 ret = r_config_get_i (core->config, bptr);
				free (bptr);
				return ret;
			} else {
				free (bptr);
				return invalid_numvar (ctx, "missing } in ${}");
			}
			break;
		case 'c': // $c console width
			return r_cons_get_size (core->cons, NULL);
		case 'd': // $d - same as 'op'
			if (core->io && core->io->desc) {
				return core->io->desc->fd;
			}
			return 0;
		case 'r': // $r
			if (str[2] == '{' || str[2] == ':') {
				bptr = strdup (str + 3);
				if (str[2] == '{') {
					ptr = strchr (bptr, '}');
					if (!ptr) {
						free (bptr);
						break;
					}
					*ptr = 0;
				}
				if (r_config_get_b (core->config, "cfg.debug")) {
					if (r_debug_reg_sync (core->dbg, R_REG_TYPE_GPR, false)) {
						RRegItem *r = r_reg_get (core->dbg->reg, bptr, -1);
						if (r) {
							free (bptr);
							const ut64 v = r_reg_get_value (core->dbg->reg, r);
							r_unref (r);
							return v;
						}
					}
				} else {
					RRegItem *r = r_reg_get (core->anal->reg, bptr, -1);
					if (r) {
						free (bptr);
						const ut64 v = r_reg_get_value (core->anal->reg, r);
						r_unref (r);
						return v;
					}
				}
				free (bptr);
				return 0; // UT64_MAX;
			}
			int rows;
			(void)r_cons_get_size (core->cons, &rows);
			return rows;
		case 'p': // $p
			return r_sys_getpid ();
		case 'P': // $P
			return core->dbg->pid > 0 ? core->dbg->pid : 0;
		case 'f': // $f flags
			return numvar_flag (ctx, str + 2);
		case 'M': // $M map address
			return numvar_maps (ctx, str + 2);
		case 'b': // "$b" block size
			return core->blocksize;
		case 's': // $s file size
			if (str[2] == '{') { // $s{flag} flag size
				bptr = strdup (str + 3);
				ptr = strchr (bptr, '}');
				if (!ptr) {
					// invalid json
					free (bptr);
					break;
				}
				*ptr = '\0';
				RFlagItem *flag = r_flag_get (core->flags, bptr);
				ret = flag? flag->size: 0LL; // flag
				free (bptr);
				free (out);
				return ret;
			} else if (core->io->desc) {
				return r_io_fd_size (core->io, core->io->desc->fd);
			}
			return 0LL;
		case 'w': // $w word size
			return r_config_get_i (core->config, "asm.bits") / 8;
		case 'S': // $S section offset
			return numvar_section (ctx, str + 2);
		case 'D': // $D
			return numvar_debug (ctx, str + 2);
		case '?': // $?
			return ctx->num->value; // rc;
		case '$': // $$ offset
			return numvar_dollar (ctx, str);
		case 'o': // $o
			{
				RBinObject *bo = r_bin_cur_object (core->bin);
				if (bo) {
					RBinSection *s = r_bin_get_section_at (bo, at, true);
					if (s) {
						return at - s->vaddr + s->paddr;
					}
				}
				return at;
			}
		case 'F': // $F function
			return numvar_function (ctx, str + 2);
		case 'B': // $B basic blocks
			return numvar_bb (ctx, str + 2);
		default:
			return invalid_numvar (ctx, str);
		}
		break;
	default:
		{
		const char str0 = *str;
		if (str0 >= 'A' || str0 == ':' || str0 == '_') {
			// NOTE: functions override flags
			RAnalFunction *fcn = r_anal_get_function_byname (core->anal, str);
			if (fcn) {
				if (ok) {
					*ok = true;
				}
				return fcn->addr;
			}
			if (((RCorePriv*)core->priv)->regnums) {
				// check for reg alias
				RRegItem *r = r_reg_get (core->dbg->reg, str, -1);
				if (r) {
					if (ok) {
						*ok = true;
					}
					ret = r_reg_get_value (core->dbg->reg, r);
					r_unref (r);
					return ret;
				}
			}
			if ((flag = r_flag_get (core->flags, str))) {
				ret = flag->addr;
				if (ok) {
					*ok = true;
				}
				return ret;
			}

			// check for reg alias
			RRegItem *r = r_reg_get (core->dbg->reg, str, -1);
			if (r) {
				if (ok) {
					*ok = true;
				}
				ret = r_reg_get_value (core->dbg->reg, r);
				r_unref (r);
				return ret;
			}
		}
		}
		break;
	}
	return ret;
}

static ut64 numvar_context_callback(RNum *user, const char *str, bool *ok) {
	return numvar_eval ((RCoreNumContext *)user, str, ok);
}

static ut64 num_callback(RNum *userptr, const char *str, bool *ok) {
	RCore *core = (RCore *)userptr;
	RCoreNumContext ctx = { core, core->num, core->addr, NULL };
	return numvar_eval (&ctx, str, ok);
}
