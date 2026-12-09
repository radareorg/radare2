/* radare - LGPL - Copyright 2009-2026 - pancake */

#if R_INCLUDE_BEGIN

// R2R db/cmd/cmd_flags_graph

static RCoreHelpMessage help_msg_fR = {
	"Usage: fR", " [from] [to] ([mask])", " # Move flags by mask between bases",
	"fR", " entry0 `dm~:1[1]`", "rebase entrypoint",
	NULL
};

static RCoreHelpMessage help_msg_fv = {
	"Usage: fv", "[?jv*-] [key] [addr]", " # visual marks (mK/'K); fV is a compatibility alias",
	"fv", "", "list visual marks",
	"fv", " a", "get the address of visual mark 'a'",
	"fv", " a 33", "set mark 'a' (or 0x61) to address 33; keys are characters or byte values",
	"fv", "-[key]", "delete a visual mark",
	"fv", "-*", "delete all visual marks",
	"fv", "*", "dump visual marks as r2 commands",
	"fv", "j", "list visual marks as JSON",
	"fv", "v", "list visual marks with flags and comments",
	NULL
};

static RCoreHelpMessage help_msg_f = {
	"Usage: f", "[?] [flagname]", " # Manage offset-name flags",
	"f", "", "list flags (will only list flags from selected flagspaces)",
	"f", " name 12 @ 33", "set flag 'name' with length 12 at offset 33",
	"f", " name = 33", "alias for 'f name @ 33' or 'f name 1 33'",
	"f", " name 12 33 [cmt]", "same as above + optional comment",
	"f?", "flagname", "check if flag exists or not, See ?? and ?!",
	"f.", " [*[*]]", "list local per-function flags (*) as r2 commands",
	"f.", "blah=$$+12", "set local function label named 'blah' (f.blah@$$+12)",
	"f.", "-blah", "delete local function label named 'blah'",
	"f.", " fname", "list all local labels for the given function",
	"f,", "", "table output for flags",
	"f*", "", "list flags in r commands",
	"f-", ".blah@fcn.foo", "delete local label from function at current seek (also f.-)",
	"f-", "name", "remove flag 'name'",
	"f-", "@addr", "remove flag at address expression (same as f-$$ or f-0x..)",
	"f--", "", "delete all flags and flagspaces (deinit)",
	"f+", "name 12 @ 33", "like above but creates new one if doesnt exist",
	"f=", " [glob]", "list range bars graphics with flag offsets and sizes",
	"fa", "[- ][name] [alias]", "set or unset(-) an alias expression for a flag",
	"fb", " [addr]", "set base address for new flags",
	"fb", " [addr] [flag*]", "move flags matching 'flag' to relative addr",
	"fc", "[?][name] [color]", "set color for given flag",
	"fC", " [name] [cmt]", "set comment for given flag",
	"fd", "[?] addr", "return flag+delta",
	"fD", "[?] rawname", "(de)mangle flag or set a new flag", // XXX we have id isnt'
	"fe", " [name]", "create flag name.#num# enumerated flag. (f.ex: fe foo @@= 1 2 3 4)",
	"fe-", "", "resets the enumerator counter",
	"ff", " ([glob])", "distance in bytes to reach the next flag (see sn/sp)",
	"fi", "[?jn*] [size] | [from] [to]", "show flags in current block or range",
	"fg", "", "bring coretasks jobs to the foreground (see '&' command)",
	"fh", " [prefix]", "show the flag name hierarchy with addresses",
	"fhq", " [prefix]", "show only the names in the flag hierarchy",
	"fhj", " [prefix]", "show the flag hierarchy as a JSON tree",
	"fh*", " [prefix]", "show the flag hierarchy as graph commands",
	"fj", "", "list flags in JSON format",
	"fl", " (@[flag]) [size]", "show or set flag length (size)",
	"fla", " [glob]", "automatically compute the size of all flags matching glob",
	"fm", " addr", "move flag at current offset to new address",
	"fn", "", "list flags displaying the real name (demangled)",
	"fnj", "", "list flags displaying the real name (demangled) in JSON format",
	"fN", "", "show real name of flag at current address",
	"fN", " [[name]] [realname]", "set flag real name (seek if none given)",
	"fo", "", "show fortunes",
	"fO", " [glob]", "flag as ordinals (sym.* func.* method.*)",
	"fq", "", "list flags in quiet mode",
	//" fc [name] [cmt]  ; set execution command for a specific flag"
	"fr", " [[old]] [new]", "rename flag (if no new flag current seek is used)",
	"fR", "[?] [from] [to] [mask]", "relocate all flags matching from&~m",
	"fs", "[?]+-*", "manage flagspaces",
	"ft", "[?]*", "flag tags, useful to find all flags matching some words",
	"fv", "[?jv*-] [key] [addr]", "list, get or set visual marks (mK/'K)",
	"fx", "[d]", "show hexdump (or disasm) of flag:flagsize",
	"fu", " [name]", "show unreal flag information (yeah that names is pretty bad)",
	"fz", "[?][name]", "show info about named flag zone. see fz?[name]",
	NULL
};

static RCoreHelpMessage help_msg_fc = {
	"Usage: fc", "<flagname> [color]", " # List colors with 'ecs'",
	"fc", "", "same as fc.",
	"fc", " color", "set color to all flags in current offset",
	"fc", " flag=color", "set color to given flag. Same as 'fc color@flag'",
	"fc.", "", "get color of all flags in current offset",
	"fc-", "", "remove color from current offset",
	"fc-", "flagname", "remove color from given flag",
	"fc-*", "", "reset all color flags",
	"fc*", "", "list all flags colors in r2 commands",
	"fc.*", "", "set color to all flags in current offset",
	NULL
};

static RCoreHelpMessage help_msg_feq = {
	"Usage: f=", " [glob]", " # Grep flag names using glob expression",
	"f=", " str*", "filter all flags starting with str",
	NULL
};

static RCoreHelpMessage help_msg_ft = {
	"Usage: ft", "[?ln] ([k] [v ...])", "# Grep flag names using glob expression",
	"ft", " tag strcpy strlen ...", "set words for the 'string' tag",
	"ft", " tag", "get offsets of all matching flags",
	"ft", "", "list all tags",
	"ftn", " tag", "get matching flagnames fot given tag",
	"ftw", "", "flag tags within this file",
	"ftj", "", "list all flagtags in JSON format",
	"ft*", "", "list all flagtags in r2 commands",
	NULL
};

static RCoreHelpMessage help_msg_fD = {
	"Usage: fD[*.j]", " [rawname]", " # filter/mangle raw symbol name to be valid flag name",
	"fD", " rawname" , "print mangled flag name from raw name (see ' prefix)",
 	"fD.", " rawname", "set a flag using the orig raw name in the current offset",
	"fDj", " rawname", "same as fD but output is in json",
	"fD*", " rawname", "filter raw name to be a valid flag and output in r2 commands",
	NULL
};

static RCoreHelpMessage help_msg_fd = {
	"Usage: fd[d]", " [offset|flag|expression]", " # Describe flags",
	"fd", " $$" , "describe flag + delta for given offset",
 	"fd.", " $$", "check flags in current address (no delta)",
	"fdj", " $$", "describe current flag in json",
	"fdd", " $$", "describe flag without space restrictions",
	"fdw", " [string]", "filter closest flag by string for current offset",
	NULL
};

static RCoreHelpMessage help_msg_fs = {
	"Usage: fs", "[*] [+-][flagspace|addr]", " # Manage flagspaces",
	"fs", "", "display flagspaces",
	"fs*", "", "display flagspaces as r2 commands",
	"fsj", "", "display flagspaces in JSON",
	"fs", " *", "select all flagspaces",
	"fs", " flagspace", "select flagspace or create if it doesn't exist",
	"fs", "-flagspace", "remove flagspace",
	"fs", "-*", "remove all flagspaces",
	"fs", "+foo", "push previous flagspace and set",
	"fs", "-", "pop to the previous flagspace",
	"fs", "-.", "remove the current flagspace",
	"fsr", " [old] new", "rename a flagspace (selected space if old is omitted)",
	"fsq", "", "list flagspaces in quiet mode",
	"fsm", " [addr]", "move flags at given address to the current flagspace",
	"fsp", " <space> <prefix>", "associate flag name prefix with given flagspace",
	"fss", "", "display flagspaces stack",
	"fss*", "", "display flagspaces stack in r2 commands",
	"fssj", "", "display flagspaces stack in JSON",
	NULL
};

static RCoreHelpMessage help_msg_fz = {
	"Usage: f", "[?|-name| name] [@addr]", " # Manage flagzones",
	"fz", " math", "show info about flag zone by name",
	"fz+", "math", "add new flagzone named 'math'",
	"fz-", "math", "remove the math flagzone",
	"fz-", "*", "remove all flagzones",
	"fz.", "", "show around flagzone context",
	"fz*", "", "dump into r2 commands, for projects",
	"fzj", "", "list all flag zones in json",
	"fzn", "", "seek to next flag zone",
	"fzp", "", "seek to previous flag zone",
	"fzs", " math", "seek to that flag zone by name",
	"fzv", "", "useful for cmd.vprompt to view previous and next flag zones",
	NULL
};

static bool listFlag(RFlagItem *fi, void *user) {
	r_list_append ((RList *)user, fi);
	return true;
}

static void flag_command_failed(RCore *core) {
	r_core_return_value (core, 1);
	r_core_return_code (core, R_CMD_RC_FAILURE);
}

static bool flag_parse_num(RCore *core, const char *expr, ut64 *value) {
	const char *arg = r_str_trim_head_ro (expr);
	const char *err = NULL;
	*value = r_num_math_err (core->num, arg, &err);
	if (!*arg || err || core->num->dbz) {
		R_LOG_ERROR ("Invalid flag expression '%s'", arg);
		flag_command_failed (core);
		return false;
	}
	return true;
}

static int strcmp_cb(const void *a, const void *b) {
	const RFlagItem *fa = *(const RFlagItem **)a;
	const RFlagItem *fb = *(const RFlagItem **)b;
	return strcmp (fa->name, fb->name);
}

static size_t common_prefix_len(const char *a, const char *b, size_t start) {
	size_t k = start;
	while (a[k] && b[k] && a[k] == b[k]) {
		k++;
	}
	return k;
}

static void print_flag_hierarchy_node(RCore *core, PJ *pj, const char *name, size_t parent_len, RFlagItem *flag, bool group, int mode) {
	if (mode == '*') {
		r_cons_printf (core->cons, "'agn %s %s\n", name, name + parent_len);
		return;
	}
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "name", name + parent_len);
		pj_ks (pj, "full_name", name);
		if (flag) {
			pj_kn (pj, "offset", flag->addr);
		}
		if (group) {
			pj_ka (pj, "children");
		} else {
			pj_end (pj);
		}
		return;
	}
	if (mode == 'q') {
		r_cons_printf (core->cons, "%*s %s\n", (int)parent_len, "", name + parent_len);
	} else if (flag) {
		r_cons_printf (core->cons, "0x%08"PFMT64x" %*s %s\n", flag->addr, (int)parent_len, "", name + parent_len);
	} else {
		r_cons_printf (core->cons, "          %*s %s\n", (int)parent_len, "", name + parent_len);
	}
}

static void __printRecursive(RCore *core, RList *flags, const char *prefix, int mode, PJ *pj) {
	/* Context structure for iterative traversal */
	typedef struct {
		char *prefix;
		size_t prefix_len;
		size_t start;
		size_t end;
		size_t index;
		HtPP *processed;
		bool json_open;
	} FlagContext;

	size_t prefix_len = strlen (prefix);
	if (mode == '*' && !*prefix) {
		r_cons_printf (core->cons, "agn root\n");
	}
	/* If prefix is an actual flag name, do nothing (leaf) */
	if (r_flag_get (core->flags, prefix)) {
		return;
	}

	/* Build and sort array of flag items (cache all flags under the given prefix) */
	size_t total = r_list_length (flags);
	if (total == 0) {
		return;
	}
	RFlagItem **flag_array = malloc (total * sizeof (RFlagItem *));
	if (!flag_array) {
		return;
	}
	size_t count = 0;
	RListIter *it;
	RFlagItem *f;
	r_list_foreach (flags, it, f) {
		if (r_cons_is_breaked (core->cons)) {
			free (flag_array);
			return;
		}
		const char *name = f->name;
		size_t len = strlen (name);
		if (prefix_len > 0) {
			if (len <= prefix_len || strncmp (name, prefix, prefix_len) != 0) {
				continue;
			}
		}
		/* Exclude the prefix itself if present (already handled above by r_flag_get) */
		flag_array[count++] = f;
	}
	if (count == 0) {
		free (flag_array);
		return;
	}
	qsort (flag_array, count, sizeof (RFlagItem *), strcmp_cb);

	/* Stack for DFS traversal of flag hierarchy */
	RList *stack = r_list_newf (NULL);
	if (!stack) {
		free (flag_array);
		return;
	}
	/* Initialize root context */
	FlagContext *root_ctx = R_NEW0 (FlagContext);
	root_ctx->prefix = strdup (prefix);
	root_ctx->prefix_len = prefix_len;
	root_ctx->start = 0;
	root_ctx->end = count;
	root_ctx->index = 0;
	root_ctx->processed = ht_pp_new0 ();
	if (!root_ctx->processed) {
		free (root_ctx->prefix);
		free (root_ctx);
		r_list_free (stack);
		free (flag_array);
		return;
	}
	r_list_append (stack, root_ctx);

	bool aborted = false;
	/* Depth-first traversal using stack */
	while (!r_list_empty (stack) && !aborted) {
		FlagContext *ctx = r_list_pop (stack);  /* get current context (LIFO) */
		if (!ctx) {
			continue;
		}
		size_t i = ctx->index;
		const char *parent_prefix = ctx->prefix;
		size_t parent_len = ctx->prefix_len;
		bool resume = false;
		/* Iterate over children in this context */
		while (i < ctx->end && !r_cons_is_breaked (core->cons)) {
			const char *name = flag_array[i]->name;
			/* Skip printing if the child name equals the parent prefix */
			if (!strcmp (name, parent_prefix)) {
				i++;
				continue;
			}
			/* Case 1: current name is prefix of next name -> output current and skip grouping */
			if (i + 1 < ctx->end && strncmp (flag_array[i+1]->name, name, strlen (name)) == 0) {
				if (pj) {
					size_t j = i + 2;
					while (j < ctx->end && r_str_startswith (flag_array[j]->name, name)) {
						j++;
					}
					FlagContext *child_ctx = R_NEW0 (FlagContext);
					child_ctx->prefix = strdup (name);
					child_ctx->prefix_len = strlen (name);
					child_ctx->start = i + 1;
					child_ctx->end = j;
					child_ctx->index = i + 1;
					child_ctx->processed = ht_pp_new0 ();
					if (!child_ctx->processed) {
						free (child_ctx->prefix);
						free (child_ctx);
						aborted = true;
						break;
					}
					print_flag_hierarchy_node (core, pj, name, parent_len, flag_array[i], true, mode);
					child_ctx->json_open = true;
					ctx->index = j;
					r_list_append (stack, ctx);
					r_list_append (stack, child_ctx);
					resume = true;
					break;
				}
				if (!ht_pp_find (ctx->processed, name, NULL) && strcmp (name, parent_prefix) != 0) {
					ht_pp_insert (ctx->processed, name, (void *)1);
					print_flag_hierarchy_node (core, pj, name, parent_len, flag_array[i], false, mode);
					if (mode == '*') {
						r_cons_printf (core->cons, "'age %s %s\n", *parent_prefix ? parent_prefix : "root", name);
					}
				}
				/* No recursive push for actual flag (leaf) */
				i++;
				continue;
			}
			/* Case 2: last element or no shared prefix beyond parent -> output current as leaf */
			if (i + 1 >= ctx->end) {
				if (!ht_pp_find (ctx->processed, name, NULL) && strcmp (name, parent_prefix) != 0) {
					ht_pp_insert (ctx->processed, name, (void *)1);
					print_flag_hierarchy_node (core, pj, name, parent_len, flag_array[i], false, mode);
					if (mode == '*') {
						r_cons_printf (core->cons, "'age %s %s\n", *parent_prefix ? parent_prefix : "root", name);
					}
				}
				i++;
				continue;
			}
			/* Case 3: there is a common prefix with the next name beyond parent_prefix */
			const char *next_name = flag_array[i + 1]->name;
			size_t common_len = common_prefix_len (name, next_name, parent_len);
			if (common_len <= parent_len) {
				/* No additional common prefix beyond parent -> current is a standalone leaf */
				if (!ht_pp_find (ctx->processed, name, NULL) && strcmp (name, parent_prefix) != 0) {
					ht_pp_insert (ctx->processed, name, (void *)1);
					print_flag_hierarchy_node (core, pj, name, parent_len, flag_array[i], false, mode);
					if (mode == '*') {
						r_cons_printf (core->cons, "'age %s %s\n", *parent_prefix ? parent_prefix : "root", name);
					}
				}
				i++;
				continue;
			}
			/* Determine the cluster of names sharing the common prefix */
			size_t j = i + 2;
			size_t cluster_prefix_len = common_len;
			while (j < ctx->end && strncmp (flag_array[j]->name, name, cluster_prefix_len) == 0) {
				size_t new_common = common_prefix_len (name, flag_array[j]->name, parent_len);
				if (new_common < cluster_prefix_len) {
					cluster_prefix_len = new_common;
				}
				j++;
			}
			bool skip_group = (cluster_prefix_len == strlen(name));
			if (j - i < 2) {
				skip_group = true;  /* only one element in cluster */
			}
			if (!skip_group) {
				/* Create a group prefix for this cluster */
				char *group = r_str_ndup(name, cluster_prefix_len);
				if (!group) {
					aborted = true;
					break;
				}
				if (!ht_pp_find (ctx->processed, group, NULL) && strcmp (group, parent_prefix) != 0) {
					/* Prepare new context for this group */
					FlagContext *child_ctx = R_NEW0 (FlagContext);
					child_ctx->prefix = group;
					child_ctx->prefix_len = cluster_prefix_len;
					child_ctx->start = i;
					child_ctx->end = j;
					child_ctx->index = i;
					child_ctx->processed = ht_pp_new0 ();
					if (!child_ctx->processed) {
						free (child_ctx->prefix);
						free (child_ctx);
						aborted = true;
						break;
					}
					ht_pp_insert (ctx->processed, group, (void *)1);
					print_flag_hierarchy_node (core, pj, group, parent_len, NULL, true, mode);
					if (mode == '*') {
						r_cons_printf (core->cons, "'age %s %s\n", *parent_prefix ? parent_prefix : "root", group);
					}
					child_ctx->json_open = pj != NULL;
					/* Update current context to resume after this cluster */
					ctx->index = j;
					/* Push current context back and push the new child context */
					r_list_append (stack, ctx);
					r_list_append (stack, child_ctx);
					resume = true;
					break;  /* dive into child context next */
				} else {
					/* Group prefix already processed or equals parent prefix, skip grouping */
					free (group);
					/* Just skip this cluster since it's already handled */
					i = j;
					continue;
				}
			} else {
				/* No grouping: output each element in the cluster individually */
				size_t k;
				for (k = i; k < j && !r_cons_is_breaked (core->cons); k++) {
					const char *fname = flag_array[k]->name;
					if (!ht_pp_find (ctx->processed, fname, NULL) && strcmp (fname, parent_prefix) != 0) {
						ht_pp_insert (ctx->processed, fname, (void *)1);
						print_flag_hierarchy_node (core, pj, fname, parent_len, flag_array[k], false, mode);
						if (mode == '*') {
							r_cons_printf (core->cons, "'age %s %s\n", *parent_prefix ? parent_prefix : "root", fname);
						}
					}
				}
				if (r_cons_is_breaked (core->cons)) {
					break;
				}
				/* Advance index past this cluster */
				i = j;
				continue;
			}
		} /* end while over children */

		if (r_cons_is_breaked (core->cons)) {
			aborted = true;
		}
		if (!resume) {
			/* Context finished processing all children (or aborted), free it */
			if (ctx->json_open) {
				pj_end (pj);
				pj_end (pj);
			}
			ht_pp_free (ctx->processed);
			free (ctx->prefix);
			free (ctx);
		} else {
			/* If we broke out early to dive, the context was pushed back on stack */
			/* Do NOT free ctx here, it remains on stack for later processing */
		}
	}

	/* If aborted, clear any remaining stack entries without processing */
	if (aborted) {
		FlagContext *ctx;
		while ((ctx = r_list_pop (stack))) {
			if (ctx->json_open) {
				pj_end (pj);
				pj_end (pj);
			}
			ht_pp_free (ctx->processed);
			free (ctx->prefix);
			free (ctx);
		}
	}
	r_list_free (stack);
	free (flag_array);
}

static void __flag_graph(RCore *core, const char *input, int mode) {
	RList *flags = r_list_newf (NULL);
	r_flag_foreach_space (core->flags, r_flag_space_cur (core->flags), listFlag, flags);
	PJ *pj = mode == 'j' ? r_core_pj_new (core) : NULL;
	if (pj) {
		pj_a (pj);
	}
	r_cons_break_push (core->cons, NULL, NULL);
	__printRecursive (core, flags, input, mode, pj);
	r_cons_break_pop (core->cons);
	if (pj) {
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
	}
	r_list_free (flags);
}

static void spaces_list(RCore *core, RSpaces *sp, int mode) {
	RSpaceIter *it;
	RSpace *s;
	const RSpace *cur = r_spaces_current (sp);
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	r_spaces_foreach (sp, it, s) {
		int count = r_spaces_count (sp, s->name);
		if (mode == 'j') {
			pj_o (pj);
			pj_ks (pj, "name", s->name);
			pj_ki (pj, "count", count);
			pj_kb (pj, "selected", cur == s);
			pj_end (pj);
		} else if (mode == 'q') {
			r_cons_printf (core->cons, "%s\n", s->name);
		} else if (mode == '*') {
			r_cons_printf (core->cons, "%s %s\n", sp->name, s->name);
		} else {
			r_cons_printf (core->cons, "%5d %c %s\n", count, (!cur || cur == s)? '*': '.',
				s->name);
		}
	}
	if (mode == '*' && r_spaces_current (sp)) {
		r_cons_printf (core->cons, "%s %s # current\n", sp->name, r_spaces_current_name (sp));
	}
	if (mode == 'j') {
		pj_end (pj);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	}
}

static void cmd_fzs(RCore *core, const char *input) {
	switch (*input) {
	case ' ':
		{
			const char *name = r_str_trim_head_ro (input + 1);
			RFlagZoneItem *fz = r_flag_zone_get (core->flags, name);
			if (fz) {
				r_core_seek (core, fz->from, true);
			} else {
				R_LOG_ERROR ("There is no flag zone with this name");
				flag_command_failed (core);
			}
		}
		break;
	default:
		r_core_return_invalid_command (core, "fzs", *input);
		break;
	}
}

static void cmd_fz(RCore *core, const char *input) {
	switch (*input) {
	case '?': // "fz?"
		r_cons_cmd_help (core->cons, help_msg_fz);
		break;
	case '.': // "fz."
		{
			const char *a = NULL, *b = NULL;
			r_flag_zone_around (core->flags, core->addr, &a, &b);
			r_cons_printf (core->cons, "%s %s\n", r_str_get_fail (a, "~"), r_str_get_fail (b, "~"));
		}
		break;
	case 'v': // "fzv"
		{
			const char *a, *b;
			int a_len = 0;
			int w = r_cons_get_size (core->cons, NULL);
			r_flag_zone_around (core->flags, core->addr, &a, &b);
			if (a) {
				r_cons_printf (core->cons, "[<< %s]", a);
				a_len = strlen (a) + 4;
			}
			int padsize = (w / 2)  - a_len;
			int title_size = 12;
			if (a || b) {
				char *title = r_str_newf ("[ 0x%08"PFMT64x" ]", core->addr);
				title_size = strlen (title);
				padsize -= strlen (title) / 2;
				char *halfpad = r_str_pad (NULL, 0, ' ', padsize);
				r_cons_printf (core->cons, "%s%s", halfpad, title);
				free (halfpad);
				free (title);
			}
			if (b) {
				padsize = (w / 2) - title_size - strlen (b) - 4;
				char *halfpad = r_str_pad (NULL, 0, ' ', padsize);
				r_cons_printf (core->cons, "%s[%s >>]", halfpad, b);
				free (halfpad);
			}
			if (a || b) {
				r_cons_newline (core->cons);
			}
		}
		break;
	case ' ':
		{
			const char *name = r_str_trim_head_ro (input + 1);
			RFlagZoneItem *fz = r_flag_zone_get (core->flags, name);
			if (fz) {
				r_cons_printf (core->cons, "0x%08"PFMT64x, fz->from);
			} else {
				R_LOG_ERROR ("There is no flag zone with this name");
			}
		}
		break;
	case '+':
		{
			const char *name = r_str_trim_head_ro (input + 1);
			RFlagZoneItem *fz = r_flag_zone_get (core->flags, name);
			if (fz) {
				R_LOG_ERROR ("This flagzone already exists, delete it with 'fz-' or seek there with 'fzs'");
			} else {
				r_flag_zone_add (core->flags, name, core->addr);
			}
		}
		break;
	case '-':
		if (input[1] == '*') {
			r_flag_zone_reset (core->flags);
		} else {
			r_flag_zone_del (core->flags, input + 1);
		}
		break;
	case 'n': // "fzn"
		{
			const char *next = NULL;
			r_flag_zone_around (core->flags, core->addr, NULL, &next);
			if (next) {
				RFlagZoneItem *zi = r_flag_zone_get (core->flags, next);
				if (zi) {
					r_core_seek (core, zi->from, true);
				}
			} else {
				R_LOG_ERROR ("No next flag zone");
			}
		}
		break;
	case 'p': // "fzp"
		{
			const char *prev = NULL;
			r_flag_zone_around (core->flags, core->addr, &prev, NULL);
			if (prev) {
				RFlagZoneItem *zi = r_flag_zone_get (core->flags, prev);
				if (zi) {
					r_core_seek (core, zi->from, true);
				}
			} else {
				R_LOG_ERROR ("No previous flag zone");
			}
		}
		break;
	case 'j': // "fzj"
		{
			PJ *pj = r_core_pj_new (core);
			pj_a (pj);
			RFlagZoneItem *zone;
			R_VEC_FOREACH (&core->flags->zones, zone) {
				pj_o (pj);
				pj_kn (pj, "from", zone->from);
				pj_kn (pj, "to", zone->to);
				pj_ks (pj, "name", zone->name);
				pj_end (pj);
			}
			pj_end (pj);
			r_cons_println (core->cons, pj_string (pj));
			pj_free (pj);
		} break;
	case '*':
	case 0:
		{
			char *s = r_flag_zone_list (core->flags, *input);
			r_cons_print (core->cons, s);
			free (s);
		}
		break;
	default:
		r_core_return_invalid_command (core, "fz", *input);
		break;
	}
}

struct flagbar_t {
	RCore *core;
	int cols;
};

static bool flagbar_foreach(RFlagItem *fi, void *user) {
	struct flagbar_t *u = (struct flagbar_t *)user;
	ut64 min = 0, max = r_io_size (u->core->io);
	RIOMap *m = r_io_map_get_at (u->core->io, fi->addr);
	if (m) {
		min = m->itv.addr;
		max = m->itv.addr + m->itv.size;
	}
	r_cons_printf (u->core->cons, "0x%08"PFMT64x" ", fi->addr);
	r_print_rangebar (u->core->print, fi->addr, fi->addr + fi->size, min, max, u->cols);
	r_cons_printf (u->core->cons, "  %s\n", fi->name);
	return true;
}

static void flagbars(RCore *core, const char *glob) {
	int cols = r_cons_get_size (core->cons, NULL);
	cols -= 80;
	if (cols < 0) {
		cols += 80;
	}
	struct flagbar_t u = { .core = core, .cols = cols };
	r_flag_foreach_space_glob (core->flags, glob, r_flag_space_cur (core->flags), flagbar_foreach, &u);
}

struct flag_to_flag_t {
	ut64 next;
	ut64 addr;
};

static bool flag_to_flag_foreach(RFlagItem *fi, void *user) {
	struct flag_to_flag_t *u = (struct flag_to_flag_t *)user;
	if (fi->addr < u->next && fi->addr > u->addr) {
		u->next = fi->addr;
	}
	return true;
}

static int flag_to_flag(RCore *core, const char *glob) {
	glob = r_str_trim_head_ro (glob);
	struct flag_to_flag_t u = { .next = UT64_MAX, .addr = core->addr };
	r_flag_foreach_glob (core->flags, glob, flag_to_flag_foreach, &u);
	if (u.next != UT64_MAX && u.next > core->addr) {
		return u.next - core->addr;
	}
	return 0;
}

typedef struct {
	RTable *t;
} FlagTableData;

static bool __tableItemCallback(RFlagItem *flag, void *user) {
	FlagTableData *ftd = user;
	if (!R_STR_ISEMPTY (flag->name)) {
		RTable *t = ftd->t;
		const char *spaceName = (flag->space && flag->space->name)? flag->space->name: "";
		r_strf_var (addr, 32, "0x%08"PFMT64x, flag->addr);
		r_strf_var (size, 32, "%"PFMT64d, flag->size);
		r_table_add_row (t, addr, size, spaceName, flag->name, NULL);
	}
	return true;
}

static void cmd_flag_table(RCore *core, const char *input) {
	const char fmt = *input++;
	const char *q = input;
	FlagTableData ftd = {0};
	RTable *t = r_core_table_new (core, "flags");
	ftd.t = t;
	RTableColumnType *typeString = r_table_type ("string");
	RTableColumnType *typeNumber = r_table_type ("number");
	r_table_add_column (t, typeNumber, "addr", 0);
	r_table_add_column (t, typeNumber, "size", 0);
	r_table_add_column (t, typeString, "space", 0);
	r_table_add_column (t, typeString, "name", 0);

	RSpace *curSpace = r_flag_space_cur (core->flags);
	r_flag_foreach_space (core->flags, curSpace, __tableItemCallback, &ftd);
	if (r_table_query (t, q)) {
		char *s = (fmt == 'j')
			? r_table_tojson (t)
			: r_table_tostring (t);
		r_cons_printf (core->cons, "%s\n", s);
		free (s);
	}
	r_table_free (t);
}

static void load_default_flag_tags(RCore *core) {
	RCorePriv *priv = core->priv;
	if (priv->tags_loaded) {
		return;
	}
	priv->tags_loaded = true;
	char *a = r_str_r2_prefix (R2_FLAGS);
	if (a) {
		char *file = r_str_newf ("%s/tags.r2", a);
		bool p = core->print->enable_progressbar;
		core->print->enable_progressbar = false;
		(void)r_core_run_script (core, file);
		core->print->enable_progressbar = p;
		free (file);
		free (a);
	}
}

static void cmd_flag_tags(RCore *core, const char *input) {
	load_default_flag_tags (core);
	char mode = input[1];
	char submode = mode ? input[2] : 0;
	for (; *input && !IS_WHITESPACE (*input); input++) {}
	char *inp = strdup (input);
	char *arg = inp;
	r_str_trim (arg);
	if (!*arg && !mode) {
		const char *tag;
		RListIter *iter;
		RList *list = r_flag_tags_list (core->flags, NULL);
		r_list_foreach (list, iter, tag) {
			r_cons_printf (core->cons, "%s\n", tag);
		}
		r_list_free (list);
		free (inp);
		return;
	}
	if (mode == '?') {
		r_cons_cmd_help (core->cons, help_msg_ft);
		free (inp);
		return;
	}
	if (mode == 'w') { // "ftw"
		const char *tag;
		RListIter *iter;
		RList *list = r_flag_tags_list (core->flags, NULL);
		r_list_foreach (list, iter, tag) {
			r_core_callf (core, "ftn %s", tag);
		}
		r_list_free (list);
		free (inp);
		return;
	}
	if (mode == '*') {
		RListIter *iter;
		const char *tag;
		RList *list = r_flag_tags_list (core->flags, NULL);
		r_list_foreach (list, iter, tag) {
			const char *flags = sdb_const_getf (core->flags->tags, NULL, "tag.%s", tag);
			r_cons_printf (core->cons, "'ft %s %s\n", tag, flags);
		}
		r_list_free (list);
		free (inp);
		return;
	}
	if (mode == 'j') { // "ftj"
		RListIter *iter, *iter2;
		const char *tag, *flg;
		PJ *pj = r_core_pj_new (core);
		pj_o (pj);
		RList *list = r_flag_tags_list (core->flags, NULL);
		r_list_foreach (list, iter, tag) {
			pj_k (pj, tag);
			pj_a (pj);
			RList *flags = r_flag_tags_list (core->flags, tag);
			r_list_foreach (flags, iter2, flg) {
				pj_s (pj, flg);
			}
			pj_end (pj);
			r_list_free (flags);
		}
		pj_end (pj);
		r_list_free (list);
		free (inp);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
		return;
	}
	char *arg1 = strchr (arg, ' ');
	if (arg1) {
		*arg1 = 0;
		const char *a1 = r_str_trim_head_ro (arg1 + 1);
		r_flag_tags_set (core->flags, arg, a1);
	} else {
		RListIter *iter;
		RFlagItem *flag;
		RList *flags = r_flag_tags_get (core->flags, arg);
		switch (mode) {
		case 'n': // "ftn"
			if (submode == 'j') { // "ftnj"
				PJ *pj = r_core_pj_new (core);
				pj_a (pj);
				r_list_foreach (flags, iter, flag) {
					pj_o (pj);
					pj_kn (pj, "addr", flag->addr);
					pj_ks (pj, "tag", arg);
					pj_ks (pj, "name", flag->name);
					pj_end (pj);
				}
				pj_end (pj);
				r_cons_printf (core->cons, "%s\n", pj_string (pj));
				pj_free (pj);
			} else {
				r_list_foreach (flags, iter, flag) {
					r_cons_printf (core->cons, "0x%08"PFMT64x"  %s  %s\n",
							flag->addr, arg, flag->name);
				}
			}
			break;
		default:
			r_list_foreach (flags, iter, flag) {
				r_cons_printf (core->cons, "0x%08"PFMT64x"\n", flag->addr);
			}
			break;
		}
	}
	free (inp);
}

struct rename_flag_t {
	RCore *core;
	const char *pfx;
	int count;
};

static bool rename_flag_ordinal(RFlagItem *fi, void *user) {
	struct rename_flag_t *u = (struct rename_flag_t *)user;
	char *newName = r_str_newf ("%s%d", u->pfx, u->count++);
	if (!newName) {
		return false;
	}
	r_flag_rename (u->core->flags, fi, newName);
	free (newName);
	return true;
}

static void flag_ordinals(RCore *core, const char *str) {
	const char *glob = r_str_trim_head_ro (str);
	char *pfx = strdup (glob);
	char *p = strchr (pfx, '*');
	if (p) {
		*p = 0;
	}
	struct rename_flag_t u = { .core = core, .pfx = pfx, .count = 0 };
	r_flag_foreach_glob (core->flags, glob, rename_flag_ordinal, &u);
	free (pfx);
}

static int cmpflag(RFlagItem * const *a, RFlagItem * const *b) {
	const RFlagItem *flag1 = *a, *flag2 = *b;
	if (flag1->addr < flag2->addr) {
		return -1;
	}
	if (flag1->addr > flag2->addr) {
		return 1;
	}
	return 0;
}

static bool adjust_offset(RFlagItem *flag, void *user) {
	flag->addr += *(const ut64 *)user;
	return true;
}

static void print_space_stack(RCore *core, int ordinal, const char *name, bool selected, PJ *pj, int mode) {
	bool first = ordinal == 0;
	switch (mode) {
	case 'j': {
		char *ename = r_str_escape (name);
		if (!ename) {
			return;
		}

		pj_o (pj);
		pj_ki (pj, "ordinal", ordinal);
		pj_ks (pj, "name", ename);
		pj_kb (pj, "selected", selected);
		pj_end (pj);
		free (ename);
		break;
	}
	case '*': {
		const char *fmt = first? "fs %s\n": "fs+%s\n";
		r_cons_printf (core->cons, fmt, name);
		break;
	}
	default:
		r_cons_printf (core->cons, "%-2d %s%s\n", ordinal, name, selected? " (selected)": "");
		break;
	}
}

static int flag_space_stack_list(RCore *core, int mode) {
	RListIter *iter;
	char *space;
	int i = 0;
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	r_list_foreach (core->flags->spaces.spacestack, iter, space) {
		print_space_stack (core, i++, space, false, pj, mode);
	}
	const char *cur_name = r_flag_space_cur_name (core->flags);
	print_space_stack (core, i++, cur_name, true, pj, mode);
	if (mode == 'j') {
		pj_end (pj);
		r_cons_printf (core->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	}
	return i;
}

static char *flag_name_filter_dup(RCore *core, const char *name) {
	char *filtered = strdup (name);
	if (filtered) {
		r_flag_name_filter (core->flags, filtered);
		if (!*filtered) {
			R_FREE (filtered);
		}
	}
	return filtered;
}

typedef struct {
	RCore *core;
	int rad;
	PJ *pj;
	RAnalFunction *fcn;
} PrintFcnLabelsCtx;

static bool print_function_labels_cb(void *user, const ut64 addr, const void *v) {
	const PrintFcnLabelsCtx *ctx = user;
	RCons *cons = ctx->core->cons;
	const char *name = v;
	switch (ctx->rad) {
	case '*':
	case 1:
		{
			char *fname = flag_name_filter_dup (ctx->core, name);
			if (fname) {
				r_cons_printf (cons, "'@0x%08"PFMT64x"'f.%s\n", addr, fname);
				free (fname);
			}
		}
		break;
	case 'j':
		pj_kn (ctx->pj, name, addr);
		break;
	default:
		r_cons_printf (cons, "0x%08"PFMT64x" %s   [%s + %"PFMT64d"]\n",
			addr,
			name, ctx->fcn->name,
			addr - ctx->fcn->addr);
		break;
	}
	return true;
}

static void print_flag_color(RCore *core, RFlagItem *fi, bool rad) {
	const RFlagItemMeta *fim = r_flag_get_meta (core->flags, fi->id);
	if (!fim || !fim->color) {
		return;
	}
	if (rad) {
		char *fname = strdup (fi->name);
		if (fname) {
			r_cons_printf (core->cons, "'fc %s=%s\n", fname, fim->color);
			free (fname);
		}
		return;
	}
	char padstr[16];
	r_str_pad (padstr, sizeof (padstr), ' ', 10 - strlen (fi->name));
	r_cons_printf (core->cons, "0x%08"PFMT64x"  %s%s%s\n", fi->addr, fi->name, padstr, fim->color);
}

static void cmd_fd_dot(RCore *core, const char *input) {
	RFlagItem *flag;
	RFlagItem **iter;
	const char *arg = strchr (input, ' ');
	ut64 addr = core->addr;
	if (arg) {
		addr = r_num_math (core->num, arg + 1);
	}
	const RVecFlagItemPtr *flaglist = r_flag_get_vec (core->flags, addr);
	bool isJson = strchr (input, 'j') != NULL;
	PJ *pj = isJson? r_core_pj_new (core): NULL;
	if (pj) {
		pj_a (pj);
	}
	r_flag_item_vec_foreach (flaglist, iter, flag) {
		if (isJson) {
			pj_o (pj);
			pj_ks (pj, "name", flag->name);
			if (flag->realname) {
				pj_ks (pj, "realname", flag->realname);
			}
			pj_end (pj);
		} else {
			const char *name = (core->flags->realnames && flag->realname)
				? flag->realname : flag->name;
			r_cons_println (core->cons, name);
		}
	}
	if (pj) {
		pj_end (pj);
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
	}
}

static void print_function_labels_for(RCore *core, RAnalFunction *fcn, int rad, PJ *pj) {
	bool json = rad == 'j';
	if (json) {
		pj_o (pj);
	}
	PrintFcnLabelsCtx ctx = { core, rad, pj, fcn };
	if (fcn->labels) {
		ht_up_foreach (fcn->labels, print_function_labels_cb, &ctx);
	}
	if (json) {
		pj_end (pj);
	}
}

static void print_function_labels(RCore *core, RAnalFunction *fcn, int rad) {
	RAnal *anal = core->anal;
	PJ *pj = NULL;
	bool json = rad == 'j';
	if (json) {
		pj = r_core_pj_new (core);
	}
	if (fcn) {
		print_function_labels_for (core, fcn, rad, pj);
	} else {
		if (json) {
			pj_o (pj);
		}
		RAnalFunction *f;
		RListIter *iter;
		r_list_foreach (anal->fcns, iter, f) {
			if (!f->labels || !f->labels->count) {
				continue;
			}
			if (json) {
				pj_k (pj, f->name);
			}
			print_function_labels_for (core, f, rad, pj);
		}
		if (json) {
			pj_end (pj);
		}
	}
	if (json) {
		r_cons_println (core->cons, pj_string (pj));
		pj_free (pj);
	}
}

static void cmd_fd(RCore *core, const char *input) {
	ut64 addr = core->addr;
	const char *arg = NULL;
	RFlagItem *f = NULL;
	bool strict_offset = false;
	switch (input[1]) {
	case '?':
		r_cons_cmd_help (core->cons, help_msg_fd);
		return;
	case '\0':
		addr = core->addr;
		break;
	case 'd':
		arg = strchr (input, ' ');
		if (arg) {
			addr = r_num_math (core->num, arg + 1);
		}
		break;
	case '.': // "fd." list all flags at given offset
		cmd_fd_dot (core, input);
		return;
	case 'w': {
			  arg = strchr (input, ' ');
			  if (!arg) {
				  return;
			  }
			  arg++;
			  if (!*arg) {
				  return;
			  }

			  RVecFlagItemPtr *temp = r_flag_all_list (core->flags, true);
			  ut64 loff = 0;
			  ut64 uoff = 0;
			  ut64 curseek = core->addr;
			  char *lmatch = NULL , *umatch = NULL;
			  RFlagItem *flag;
			  RFlagItem **iter;
			  RVecFlagItemPtr_sort (temp, &cmpflag);
			  r_flag_item_vec_foreach (temp, iter, flag) {
				  if (strstr (flag->name , arg)) {
					  if (flag->addr < core->addr) {
						  loff = flag->addr;
						  lmatch = flag->name;
						  continue;
					  }
					  uoff = flag->addr;
					  umatch = flag->name;
					  break;
				  }
			  }
			  char *match = (curseek - loff) < (uoff - curseek) ? lmatch : umatch ;
			  if (match) {
				  if (*match) {
					  r_cons_println (core->cons, match);
				  }
			  }
			  RVecFlagItemPtr_free (temp);
			  return;
		  }
		  break;
	default:
		  arg = strchr (input, ' ');
		  if (arg) {
			  addr = r_num_math (core->num, arg + 1);
		  }
		  break;
	}
	f = r_flag_get_at (core->flags, addr, !strict_offset);
	if (f) {
		if (f->addr != addr) {
			// if input contains 'j' print json
			if (strchr (input, 'j')) {
				PJ *pj = r_core_pj_new (core);
				pj_o (pj);
				pj_kn (pj, "addr", f->addr);
				pj_ks (pj, "name", f->name);
				// Print flag's real name if defined
				if (f->realname) {
					pj_ks (pj, "realname", f->realname);
				}
				pj_end (pj);
				r_cons_println (core->cons, pj_string (pj));
				pj_free (pj);
			} else {
				// Print realname if exists and asm.flags.real is enabled
				const char *name = (core->flags->realnames && f->realname)
					? f->realname: f->name;
				r_cons_printf (core->cons, "%s + %d\n", name, (int)(addr - f->addr));
			}
		} else {
			if (strchr (input, 'j')) {
				PJ *pj = r_core_pj_new (core);
				pj_o (pj);
				pj_ks (pj, "name", f->name);
				// Print flag's real name if defined
				if (f->realname) {
					pj_ks (pj, "realname", f->realname);
				}
				pj_end (pj);
				r_cons_println (core->cons, pj_string (pj));
				pj_free (pj);
			} else {
				// Print realname if exists and asm.flags.real is enabled
				if (core->flags->realnames && f->realname) {
					r_cons_println (core->cons, f->realname);
				} else {
					r_cons_println (core->cons, f->name);
				}
			}
		}
	} else if (input[1] == 'j') {
		r_cons_println (core->cons, "{}");
	}
}

static int cmd_flag(void *data, const char *input);

static bool cmd_flag_add(RCore * R_NONNULL core, char *str, bool addsign) {
	r_str_trim_head (str);
	if (*str == '.') {
		return cmd_flag (core, str) == R_CMD_RC_SUCCESS;
	}
	char *eq = strchr (str, '=');
	const char *b64 = strstr (str, "base64:");
	char *s = strchr (str, ' ');
	char *s2 = NULL, *s3 = NULL;
	char *comment = NULL;
	bool comment_needs_free = false;
	RFlagItem *item;
	ut32 bsze = 1;
	ut64 off = core->addr;
	// Check base64 padding
	if (eq && !(b64 && eq > b64 && (eq[1] == '\0' || (eq[1] == '=' && eq[2] == '\0')))) {
		*eq = 0;
		ut64 arg = r_num_math (core->num, eq + 1);
		if (core->num->nc.errors) {
			R_LOG_ERROR ("Invalid eq number (%s)", eq + 1);
			return 0;
		}
		off = arg;
	}
	if (s) {
		*s = '\0';
		s2 = strchr (s + 1, ' ');
		if (s2) {
			*s2 = '\0';
			const char *arg = r_str_trim_head_ro (s2 + 1);
			if (*arg) {
				off = r_num_math (core->num, arg);
				if (core->num->nc.errors) {
					R_LOG_ERROR ("Invalid s2 number (%s)", arg);
					return false;
				}
			}
			s3 = strchr (s2 + 1, ' ');
			if (s3) {
				*s3 = '\0';
				if (r_str_startswith (s3 + 1, "base64:")) {
					comment = (char *) r_base64_decode_dyn (s3 + 8, -1, NULL, false);
					comment_needs_free = true;
				} else if (s3[1]) {
					comment = s3 + 1;
				}
			}
		}
		if (s[1] == '=') {
			bsze = 1;
		} else {
			bsze = r_num_math (core->num, s + 1);
			if (core->num->nc.errors) {
				R_LOG_ERROR ("Invalid number (%s)", s + 1);
				return false;
			}
		}
	}

	bool addFlag = true;
	if (addsign) {
		if ((item = r_flag_get_at (core->flags, off, false))) {
			addFlag = false;
		}
	}
	if (addFlag) {
		if (!r_name_check_utf8 (str, core->flags->utf8)) {
			R_LOG_ERROR ("Invalid flag name '%s'", str);
			return false;
		}
		item = r_flag_set (core->flags, str, off, bsze);
	}
	if (item && comment) {
		r_flag_item_set_comment (core->flags, item, comment);
	}
	if (comment_needs_free) {
		free (comment);
	}
	return item != NULL;
}

static void cmd_fR(RCore *core, char *str) {
	switch (*str) {
	case '\0':
		r_cons_cmd_help_match (core->cons, help_msg_f, "fR", 0, true);
		R_LOG_INFO ("Relocate PIE flags in debugger with f.ex: fR entry0 `dm~:1[1]`");
		break;
	case '?':
		r_cons_cmd_help (core->cons, help_msg_fR);
		break;
	case ' ':
		{
			char *p = strchr (str + 1, ' ');
			ut64 from, to, mask = 0xffff;
			int ret;
			if (p) {
				char *q = strchr (p + 1, ' ');
				*p = 0;
				if (q) {
					*q++ = 0;
					if (!flag_parse_num (core, q, &mask)) {
						return;
					}
				}
				if (!flag_parse_num (core, str + 1, &from)
						|| !flag_parse_num (core, p + 1, &to)) {
					return;
				}
				ret = r_flag_relocate (core->flags, from, mask, to);
				R_LOG_INFO ("Relocated %d flags", ret);
			} else {
				r_cons_cmd_help_match (core->cons, help_msg_f, "fR", 0, true);
				R_LOG_INFO ("Relocate PIE flags in debugger with f.ex: fR entry0 `dm~:1[1]`");
			}
		}
		break;
	default:
		r_core_return_invalid_command (core, "fR", *str);
		break;
	}
}

static void cmd_fsp(RCore *core, const char *input) {
	if (input[2] == '?') {
		r_cons_cmd_help_match (core->cons, help_msg_fs, "fsp", 0, true);
		return;
	}
	if (!input[2]) {
		R_LOG_ERROR ("Usage: fsp <flagspace> <flagprefix>");
		return;
	}
	if (input[2] != ' ') {
		r_core_return_invalid_command (core, "fsp", input[2]);
		return;
	}
	char *spname = r_str_trim_dup (input + 3);
	char *sep = strchr (spname, ' ');
	if (!sep) {
		R_LOG_ERROR ("Usage: fsp <flagspace> <flagprefix>");
		free (spname);
		return;
	}
	*sep++ = '\0';
	char *prefix = r_str_trim_dup (sep);
	const RSpace *cursp = r_flag_space_cur (core->flags);
	RSpace *target = r_flag_space_get (core->flags, spname);
	if (!target) {
		r_flag_space_set (core->flags, spname);
		target = r_flag_space_get (core->flags, spname);
		if (!target) {
			R_LOG_ERROR ("Cannot create/get flagspace '%s'", spname);
			free (prefix);
			free (spname);
			return;
		}
	}
	if (cursp) {
		r_flag_space_set (core->flags, cursp->name);
	}
	if (!target->prefixes) {
		((RSpace *)target)->prefixes = r_list_newf (free);
	}
	r_list_append (((RSpace *)target)->prefixes, strdup (prefix));
	free (prefix);
	free (spname);
}

static void cmd_flag_spaces(RCore *core, const char *input) {
	switch (input[1]) {
	case '?': // "fs?"
		r_cons_cmd_help (core->cons, help_msg_fs);
		break;
	case '+': // "fs+"
		r_flag_space_push (core->flags, r_str_trim_head_ro (input + 2));
		break;
	case 'r': // "fsr"
		if (input[2] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_fs, "fsr", 0, true);
		} else if (input[2] == ' ') {
			char *name = r_str_trim_dup (input + 3);
			if (!name) {
				flag_command_failed (core);
				break;
			}
			const char *oldname = NULL;
			const char *newname = name;
			char *sep = strpbrk (name, " \t");
			if (sep) {
				*sep = 0;
				oldname = name;
				newname = r_str_trim_head_ro (sep + 1);
			}
			if (!*newname || !r_flag_space_rename (core->flags, oldname, newname)) {
				R_LOG_ERROR ("Cannot rename flagspace to '%s'", newname);
				flag_command_failed (core);
			}
			free (name);
		} else {
			r_core_return_invalid_command (core, "fsr", input[2]);
		}
		break;
	case 's': // "fss"
		flag_space_stack_list (core, input[2]);
		break;
	case '-': // "fs-"
		switch (input[2]) {
		case '*':
			r_flag_space_unset (core->flags, NULL);
			break;
		case '.': {
				  const RSpace *sp = r_flag_space_cur (core->flags);
				  if (sp) {
					  r_flag_space_unset (core->flags, sp->name);
				  }
				  break;
			  }
		case 0:
			  r_flag_space_pop (core->flags);
			  break;
		default:
			  r_flag_space_unset (core->flags, r_str_trim_head_ro (input + 2));
			  break;
		}
		break;
	case ' ':
		{
			char *name = r_str_trim_dup (input + 2);
			r_flag_space_set (core->flags, name);
			free (name);
			break;
		}
	case 'm': // "fsm"
		{
			ut64 off = core->addr;
			if (input[2] == ' ') {
				off = r_num_math (core->num, input+2);
			}
			RFlagItem *f = r_flag_get_in (core->flags, off);
			if (f) {
				f->space = r_flag_space_cur (core->flags);
			} else {
				R_LOG_ERROR ("Cannot find any flag at 0x%"PFMT64x, off);
			}
			break;
		}
	case 'p': // "fsp"
		cmd_fsp (core, input);
		break;
	case 'j':
	case '\0':
	case '*':
	case 'q':
		spaces_list (core, &core->flags->spaces, input[1]);
		break;
	default:
		spaces_list (core, &core->flags->spaces, 0);
		break;
	}
}

static void cmd_fu(RCore *core, const char *input) {
	if (input[1] == '=') {
		char *a = r_str_trim_dup (input + 2);
		RList *args = r_str_split_list (a, " ", 0);
		/* Expected args: <size> <name> <rawname_b64> <realname_b64> */
		char *szs = (char *)r_list_pop_head (args);
		char *nme = (char *)r_list_pop_head (args);
		char *rawb64 = (char *)r_list_pop_head (args);
		char *realb64 = (char *)r_list_pop_head (args);
		ut64 sz = 1;
		if (R_STR_ISNOTEMPTY (szs)) {
			sz = r_num_math (core->num, szs);
		}
		RFlagItem *item = r_flag_get_in (core->flags, core->addr);
		if (!item) {
			if (R_STR_ISNOTEMPTY (nme)) {
				item = r_flag_set (core->flags, nme, core->addr, (ut32)sz);
			} else {
				R_LOG_ERROR ("fu=: missing flag at this address and no name provided");
				r_list_free (args);
				return;
			}
		} else {
			item->size = sz;
			if (nme && *nme && strcmp (item->name, nme)) {
				(void)r_flag_rename (core->flags, item, nme);
			}
		}
		if (rawb64 && *rawb64) {
			char *rawdec = (char *)r_base64_decode_dyn (rawb64, -1, NULL, false);
			r_flag_item_set_rawname (core->flags, item, rawdec);
			free (rawdec);
		}
		if (realb64 && *realb64) {
			char *realdec = (char *)r_base64_decode_dyn (realb64, -1, NULL, false);
			if (realdec) {
				(void)r_flag_item_set_realname (core->flags, item, realdec);
				free (realdec);
			} else {
				(void)r_flag_item_set_realname (core->flags, item, NULL);
			}
		}
		r_list_free (args);
		free (a);
	} else if (input[1] == '*') {
		const char *arg = r_str_trim_head_ro (input + 2);
		RFlagItem *item = r_flag_get (core->flags, arg);
		if (!item) {
			ut64 addr = *arg? r_num_math (core->num, arg): core->addr;
			item = r_flag_get_in (core->flags, addr);
		}
		if (item) {
			char *rawname = item->rawname? r_base64_encode_dyn ((void*)item->rawname, strlen (item->rawname)): NULL;
			char *realname = item->realname? r_base64_encode_dyn ((void*)item->realname, strlen (item->realname)): NULL;
			r_cons_printf (core->cons, "'@0x%08"PFMT64x"'fu %"PFMT64u" %s %s %s\n",
					item->addr, item->size, item->name, rawname, realname);
			free (rawname);
			free (realname);
		} else {
			R_LOG_WARN ("Unable to find a flag by %s", arg);
		}
	} else if (input[1] == ' ' || input[1] == '.' || input[1] == 0) {
		RFlagItem *item;
		if (input[1] == '.' || !input[1]) {
			item = r_flag_get_in (core->flags, core->addr);
		} else {
			const char *arg = r_str_trim_head_ro (input + 2);
			item = r_flag_get (core->flags, arg);
			if (!item) {
				ut64 addr = r_num_math (core->num, arg);
				item = r_flag_get_in (core->flags, addr);
			}
		}
		if (item) {
			r_cons_printf (core->cons, "addr 0x%08"PFMT64x"\n", item->addr);
			r_cons_printf (core->cons, "name %s\n", item->name);
			r_cons_printf (core->cons, "rawn %s\n", item->rawname);
			r_cons_printf (core->cons, "disp %s\n", item->realname);
		} else {
			R_LOG_WARN ("Unable to find a flag");
		}
	} else {
		r_core_return_invalid_command (core, "fu", input[1]);
	}
}

static bool cmd_fv(RCore *core, const char *input) {
	switch (input[1]) {
	case '*':
	case 'j':
	case 'v':
	case '?':
		if (input[2]) {
			R_LOG_ERROR ("Unexpected argument, see fv?");
			return false;
		}
		if (input[1] == '?') {
			r_cons_cmd_help (core->cons, help_msg_fv);
		} else {
			r_core_vmark_dump (core, input[1]);
		}
		return true;
	case 0:
		r_core_vmark_dump (core, 0);
		return true;
	case '-':
		if (!strcmp (r_str_trim_head_ro (input + 2), "*")) {
			r_core_vmark_reset (core);
			return true;
		}
		break;
	case ' ':
	case '\t':
		break;
	default:
		r_core_return_invalid_command (core, "fv", input[1]);
		return false;
	}
	char *key = r_str_trim_dup (input + 2);
	if (!key) {
		return false;
	}
	r_str_replace_char (key, '\t', ' ');
	char *arg = key + strcspn (key, " \t");
	if (*arg) {
		*arg++ = 0;
	}
	arg = (char *)r_str_trim_head_ro (arg);
	const char *err = NULL;
	core->num->dbz = 0;
	ut64 ch = strlen (key) == 1? (ut8)*key: r_num_math_err (core->num, key, &err);
	bool ok = false;
	if (!*key || err || core->num->dbz || ch > UT8_MAX) {
		R_LOG_ERROR ("Invalid visual mark key");
	} else if (input[1] == '-') {
		if (*arg) {
			R_LOG_ERROR ("Usage: fv-[key]");
		} else {
			r_core_vmark_del (core, ch);
			ok = true;
		}
	} else {
		ut64 addr = *arg? r_num_math_err (core->num, arg, &err): r_core_vmark_get (core, ch);
		if (err || core->num->dbz || addr == UT64_MAX || *r_str_trim_head_ro (arg + r_num_str_len (arg))) {
			R_LOG_ERROR ("%s", *arg? "Invalid visual mark address": "No mark for this key");
		} else {
			if (*arg) {
				r_core_vmark_set (core, ch, addr, 0, 0);
			} else {
				r_cons_printf (core->cons, "0x%08"PFMT64x"\n", addr);
			}
			ok = true;
		}
	}
	free (key);
	return ok;
}

static int cmd_fi(RCore *core, const char *input) {
	char mode = *input;
	if (mode == '?' && !input[1]) {
		r_cons_cmd_help_match (core->cons, help_msg_f, "fi", 0, false);
		return R_CMD_RC_SUCCESS;
	}
	if (mode && !IS_WHITESPACE (mode)) {
		if (!strchr ("jn*", mode) || (input[1] && !IS_WHITESPACE (input[1]))) {
			r_core_return_invalid_command (core, "fi", mode);
			return R_CMD_RC_FAILURE;
		}
		input++;
	} else {
		mode = ' ';
	}
	const char *arg = r_str_trim_head_ro (input);
	char *range;
	if (!*arg) {
		range = r_str_newf ("%c0x%"PFMT64x" 0x%"PFMT64x, mode, core->addr, core->addr + core->blocksize);
	} else if (strchr (arg, ' ')) {
		range = r_str_newf ("%c%s", mode, arg);
	} else {
		range = r_str_newf ("%c0x%"PFMT64x" %s+0x%"PFMT64x, mode, core->addr, arg, core->addr);
	}
	if (!range) {
		r_core_return_value (core, 1);
		r_core_return_code (core, R_CMD_RC_FAILURE);
		return R_CMD_RC_FAILURE;
	}
	char *s = r_flag_list (core->flags, 'i', range);
	r_cons_print (core->cons, s);
	free (s);
	free (range);
	return R_CMD_RC_SUCCESS;
}

static int cmd_flag(void *data, const char *input) {
	static R_TH_LOCAL int flagenum = 0;
	RCore *core = (RCore *)data;
	ut64 off = core->addr;
	char *ptr;
	RFlagItem *item;
	char *name = NULL;

	char *str = (*input)? strdup (input + 1): NULL;
	switch (*input) {
	case 'f': // "ff"
		if (input[1] == '?') { // "ff?"
			r_cons_cmd_help_match (core->cons, help_msg_f, "ff", 0, false);
		} else if (input[1] == 's') { // "ffs"
			const int delta = flag_to_flag (core, input + 2);
			if (delta > 0) {
				r_cons_printf (core->cons, "0x%08"PFMT64x"\n", core->addr + delta);
			}
		} else {
			r_cons_printf (core->cons, "%d\n", flag_to_flag (core, input + 1));
		}
		break;
	case 'e': // "fe"
		switch (input[1]) {
		case ' ':
			ptr = r_str_newf ("%s.%d", input + 2, flagenum);
			(void)r_flag_set (core->flags, ptr, core->addr, 1);
			flagenum++;
			free (ptr);
			break;
		case '-':
			flagenum = 0;
			break;
		case '?':
			r_cons_cmd_help_match (core->cons, help_msg_f, "fe", 0, false);
			break;
		default:
			r_core_return_invalid_command (core, "fe", input[1]);
			break;
		}
		break;
	case '=': // "f="
		switch (input[1]) {
		case 0:
			flagbars (core, NULL);
			break;
		case ' ':
			flagbars (core, input + 2);
			break;
		case '?':
			r_cons_cmd_help (core->cons, help_msg_feq);
			break;
		default:
			r_core_return_invalid_command (core, "f=", input[1]);
			break;
		}
		break;
	case 'a': // "fa"
		switch (input[1]) {
		case 0:
		case '.':
			{
				RFlagItem *fi = r_flag_get_at (core->flags, core->addr, false);
				if (fi) {
					const char *alias = r_flag_item_set_alias (core->flags, fi, NULL);
					if (alias) {
						r_cons_println (core->cons, alias);
					} else {
						R_LOG_ERROR ("No alias set for this flag");
					}
				} else {
					R_LOG_ERROR ("Cannot find flag at 0x%08"PFMT64x, core->addr);
				}
			}
			break;
		case '-':
			{
				const char *name = (char *)r_str_trim_head_ro (input + 2);
				if (*name) {
					if (*name == '*') {
						R_LOG_ERROR ("Not implemented");
						break;
					}
					RFlagItem *fi;
					if (*name == '.') {
						fi = r_flag_get_at (core->flags, core->addr, false);
					} else {
						fi = r_flag_get (core->flags, name);
					}
					if (fi) {
						r_flag_item_set_alias (core->flags, fi, "");
					} else {
						R_LOG_ERROR ("Cannot find flag '%s'", name);
					}
				} else {
					R_LOG_ERROR ("Missing flag name to remove its alias");
				}
			}
			break;
		case ' ':
			R_FREE (str);
			str = strdup (input + 2);
			ptr = strchr (str, '=');
			if (!ptr) {
				ptr = strchr (str, ' ');
			}
			if (ptr) {
				*ptr++ = 0;
			}
			name = (char *)r_str_trim_head_ro (str);
			ptr = (char *)r_str_trim_head_ro (ptr);
			RFlagItem *fi = r_flag_get (core->flags, name);
			if (!fi) {
				fi = r_flag_set (core->flags, name, core->addr, 1);
			}
			if (fi) {
				r_flag_item_set_alias (core->flags, fi, ptr);
			} else {
				R_LOG_ERROR ("Cannot find flag '%s'", name);
			}
			break;
		case '?':
			r_cons_cmd_help_match (core->cons, help_msg_f, "fa", 0, true);
			break;
		default:
			r_core_return_invalid_command (core, "fa", input[1]);
			break;
		}
		break;
	case 'V': // Compatibility with old project scripts
	case 'v': // "fv" visual marks
		r_core_return_value (core, cmd_fv (core, input)? 0: 1);
		r_core_return_code (core, core->num->value);
		free (str);
		return core->rc;
	case 'm': // "fm"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fm", 0, false);
		} else if (input[1] == ' ') {
			ut64 addr;
			if (flag_parse_num (core, input + 1, &addr) && !r_flag_move (core->flags, core->addr, addr)) {
				R_LOG_ERROR ("Cannot find flag at 0x%08"PFMT64x, core->addr);
				flag_command_failed (core);
			}
		} else {
			r_core_return_invalid_command (core, "fm", input[1]);
		}
		break;
	case 'R': // "fR"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fR", 0, false);
		} else {
			cmd_fR (core, str);
		}
		break;
	case 'b': // "fb"
		switch (input[1]) {
		case ' ': {
			if (!str) {
				flag_command_failed (core);
				break;
			}
			char *arg = str + 1;
			ptr = strchr (arg, ' ');
			if (ptr) {
				*ptr = 0;
				ut64 delta;
				if (flag_parse_num (core, arg, &delta)) {
					r_flag_foreach_glob (core->flags, ptr + 1, adjust_offset, &delta);
				}
			} else {
				ut64 base;
				if (flag_parse_num (core, arg, &base)) {
					core->flags->base = base;
				}
			}
			break;
		}
		case '\0':
			r_cons_printf (core->cons, "%"PFMT64d" 0x%"PFMT64x"\n",
				core->flags->base, core->flags->base);
			break;
		default:
			r_cons_cmd_help_match (core->cons, help_msg_f, "fb", 0, true);
			break;
		}
		break;
	case '+': // "f+'
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "f+", 0, false);
		} else if (!cmd_flag_add (core, str, true)) {
			flag_command_failed (core);
		}
		break;
	case ' ': // "f "
		if (!cmd_flag_add (core, str, false)) {
			flag_command_failed (core);
		}
		break;
	case '-': // "f-"
		if (input[1] == '-') {
			r_flag_unset_all (core->flags);
		} else if (input[1]) {
			const char *flagname = r_str_trim_head_ro (input + 1);
			if (*flagname == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_f, "f-", 0, false);
			} else if (isdigit (*flagname)) {
				ut64 addr;
				if (flag_parse_num (core, flagname, &addr)) {
					r_flag_unset_addr (core->flags, addr);
				}
			} else if (!strcmp (flagname, "$$")) {
				r_flag_unset_addr (core->flags, core->addr);
			} else if (*flagname == '.') {
				RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, off, 0);
				if (fcn) {
					r_anal_function_delete_label_at (fcn, off);
				} else {
					R_LOG_ERROR ("Cannot find function at 0x%08"PFMT64x, off);
				}
			} else {
				if (strchr (flagname, '*')) {
					r_flag_unset_glob (core->flags, flagname);
				} else {
					r_flag_unset_name (core->flags, flagname);
				}
			}
		} else {
			r_flag_unset_addr (core->flags, off);
		}
		break;
	case '.': // "f."
		input = r_str_trim_head_ro (input + 1) - 1;
		if (input[1]) {
			if (input[1] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_f, "f.", 0, false);
			} else if (input[1] == '*' || input[1] == 'j') {
				if (input[2] == '*') {
					print_function_labels (core, NULL, input[1]);
				} else {
					RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, off, 0);
					if (fcn) {
						print_function_labels (core, fcn, input[1]);
					} else {
						R_LOG_ERROR ("Cannot find function at 0x%08"PFMT64x, off);
					}
				}
			} else {
				char *name = strdup (input + ((input[2] == ' ')? 2: 1));
				RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, off, 0);
				if (name) {
					char *eq = strchr (name, '=');
					if (eq) {
						*eq = 0;
						off = r_num_math (core->num, eq + 1);
					}
					r_str_trim (name);
					if (fcn) {
						if (*name == '-') {
							r_anal_function_delete_label (fcn, name + 1);
						} else {
							r_anal_function_set_label (fcn, name, off);
						}
					} else {
						R_LOG_ERROR ("Cannot find function at 0x%08"PFMT64x, off);
					}
					free (name);
				}
			}
		} else {
			RAnalFunction *fcn = r_anal_get_fcn_in (core->anal, off, 0);
			if (fcn) {
				print_function_labels (core, fcn, 0);
			} else {
				R_LOG_ERROR ("Local flags require a function to work");
			}
		}
		break;
	case 'l': // "fl"
		if (input[1] == '?') { // "fl?"
			r_cons_cmd_help_match (core->cons, help_msg_f, "fl", 0, false);
		} else if (input[1] == 'a') { // "fla"
			if (input[2] == '?' && !input[3]) { // "fla?"
				r_cons_cmd_help_match (core->cons, help_msg_f, "fla", 0, true);
				break;
			}
			if (input[2] && !IS_WHITESPACE (input[2])) {
				r_core_return_invalid_command (core, "fla", input[2]);
				break;
			}
			const char *glob = r_str_trim_head_ro (input + 2);
			RVecFlagItemPtr *all_flags = r_flag_all_list (core->flags, false);
			size_t i;
			for (i = 0; i < r_flag_item_vec_length (all_flags); i++) {
				RFlagItem *fi = *RVecFlagItemPtr_at (all_flags, i);
				if (fi->size != 0) {
					continue;
				}
				if (*glob && !r_str_glob (fi->name, glob)) {
					continue;
				}
				size_t n;
				for (n = i + 1; n < r_flag_item_vec_length (all_flags); n++) {
					RFlagItem *nf = *RVecFlagItemPtr_at (all_flags, n);
					if (nf->addr > fi->addr) {
						fi->size = nf->addr - fi->addr;
						break;
					}
				}
			}
			RVecFlagItemPtr_free (all_flags);
		} else if (input[1] == ' ') { // "fl ..."
			if (!str) {
				flag_command_failed (core);
				break;
			}
			r_str_trim (str);
			ut64 addr = core->addr;
			char *size_expr = strchr (str, ' ');
			if (size_expr) {
				*size_expr++ = 0;
				if (!flag_parse_num (core, str, &addr)) {
					break;
				}
			} else {
				size_expr = str;
			}
			ut64 size;
			const bool set_size = *size_expr;
			if (!set_size || flag_parse_num (core, size_expr, &size)) {
				item = r_flag_get_in (core->flags, addr);
				if (set_size) {
					if (item) {
						item->size = size;
					} else {
						R_LOG_ERROR ("Cannot find flag at 0x%08"PFMT64x, addr);
						flag_command_failed (core);
					}
				} else if (item) {
					r_cons_printf (core->cons, "0x%08"PFMT64x"\n", item->size);
				}
			}
		} else if (!input[1]) { // "fl"
			item = r_flag_get_in (core->flags, core->addr);
			if (item) {
				r_cons_printf (core->cons, "0x%08"PFMT64x"\n", item->size);
			}
		} else {
			r_core_return_invalid_command (core, "fl", input[1]);
		}
		break;
	case 'z': // "fz" or "fzs"
		if (input[1] == 's') {
			cmd_fzs (core, input + 2);
		} else {
			cmd_fz (core, input + 1);
		}
		break;
	case 'u': // "fu"
		cmd_fu (core, input);
		break;
	case 'x': // "fx"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fx", 0, false);
		} else if (input[1] == ' ') {
			RFlagItem *item = r_flag_get_in (core->flags,
				r_num_math (core->num, input + 2));
			if (item) {
				r_cons_printf (core->cons, "0x%08"PFMT64x"\n", item->addr);
				r_core_cmdf (core, "px@%"PFMT64d":%"PFMT64d, item->addr, item->size);
			}
		} else {
			R_LOG_ERROR ("Missing arguments");
		}
		break;
	case ',': // "f,"
		cmd_flag_table (core, input);
		break;
	case 't': // "ft"
		cmd_flag_tags (core, input);
		break;
	case 's': // "fs"
		cmd_flag_spaces (core, input);
		break;
	case 'g': // "fg"
		if (input[1]) {
			if (input[1] == '?') {
				r_cons_cmd_help_match (core->cons, help_msg_f, "fg", 0, false);
			} else if (input[1] == ' ') {
				r_core_cmdf (core, "&& %d", atoi (input + 2));
			} else {
				R_LOG_ERROR ("fg: wait for all backaground jobs to finish");
			}
		} else {
			r_core_cmd0 (core, "&&");
		}
		break;
	case 'h': // "fh"
		switch (input[1]) {
		case '?':
			r_cons_cmd_help_match (core->cons, help_msg_f, "fh", 0, false);
			break;
		case '*':
			__flag_graph (core, r_str_trim_head_ro (input + 2), '*');
			break;
		case 'q':
		case 'j':
			if (input[2] && input[2] != ' ') {
				r_cons_cmd_help_match (core->cons, help_msg_f, "fh", 0, false);
			} else {
				__flag_graph (core, r_str_trim_head_ro (input + 2), input[1]);
			}
			break;
		case ' ':
			__flag_graph (core, r_str_trim_head_ro (input + 2), ' ');
			break;
		case 0:
			__flag_graph (core, r_str_trim_head_ro (input + 1), 0);
			break;
		default:
			r_cons_cmd_help_match (core->cons, help_msg_f, "fh", 0, false);
			break;
		}
		break;
	case 'c': // "fc"
		if (input[1] == 0 || input[1] == '.') {
			RFlagItem *fi;
			RVecFlagItemPtr *list_to_free = input[1]? NULL: r_flag_all_list (core->flags, false);
			bool rad = input[1] && input[2] == '*';
			RFlagItem **viter;
			if (input[1]) {
				const RVecFlagItemPtr *list = r_flag_get_vec (core->flags, core->addr);
				r_flag_item_vec_foreach (list, viter, fi) {
					print_flag_color (core, fi, rad);
				}
			} else {
				r_flag_item_vec_foreach (list_to_free, viter, fi) {
					print_flag_color (core, fi, rad);
				}
			}
			RVecFlagItemPtr_free (list_to_free);
		} else if (input[1] == '-') {
			RFlagItem *fi;
			const char *arg = r_str_trim_head_ro (input + 2);
			if (!strcmp (arg, "*")) {
				RFlagItem **iter;
				RVecFlagItemPtr *list = r_flag_all_list (core->flags, false);
				r_flag_item_vec_foreach (list, iter, fi) {
					r_flag_item_set_color (core->flags, fi, "");
				}
				RVecFlagItemPtr_free (list);
			} else {
				ut64 addr = core->addr;
				if (*arg) {
					fi = r_flag_get (core->flags, arg);
					if (fi) {
						r_flag_item_set_color (core->flags, fi, "");
						break;
					}
					if (!flag_parse_num (core, arg, &addr)) {
						break;
					}
				}
				RFlagItem **iter;
				const RVecFlagItemPtr *list = r_flag_get_vec (core->flags, addr);
				r_flag_item_vec_foreach (list, iter, fi) {
					r_flag_item_set_color (core->flags, fi, "");
				}
			}
		} else if (input[1] == '*') {
			RFlagItem **iter;
			RFlagItem *fi;
			RVecFlagItemPtr *list = r_flag_all_list (core->flags, false);
			r_flag_item_vec_foreach (list, iter, fi) {
				const RFlagItemMeta *fim = r_flag_get_meta (core->flags, fi->id);
				if (fim && fim->color) {
					char *fname = strdup (fi->name);
					if (fname) {
						r_cons_printf (core->cons, "'fc %s=%s\n", fname, fim->color);
						free (fname);
					}
				}
			}
			RVecFlagItemPtr_free (list);
		} else if (input[1] == ' ') {
			const char *ret;
			char *arg = r_str_trim_dup (input + 2);
			char *color = strchr (arg, '=');
			if (color) {
				*color++ = 0;
				RFlagItem *fi = r_flag_get (core->flags, arg);
				if (fi) {
					if (*color) {
						ret = r_flag_item_set_color (core->flags, fi, color);
						if (ret) {
							r_cons_println (core->cons, ret);
						}
					} else {
						r_flag_item_set_color (core->flags, fi, NULL);
					}
				} else {
					R_LOG_ERROR ("Unknown flag '%s'", arg);
				}
			} else {
				const RVecFlagItemPtr *list = r_flag_get_vec (core->flags, core->addr);
				char *color = r_str_trim_dup (input + 2);
				RFlagItem **iter;
				RFlagItem *fi;
				r_flag_item_vec_foreach (list, iter, fi) {
					r_flag_item_set_color (core->flags, fi, color);
				}
				free (color);
			}
			free (arg);
		} else {
			r_cons_cmd_help (core->cons, help_msg_fc);
		}
		break;
	case 'C': // "fC"
		if (input[1] == ' ') {
			RFlagItem *item;
			char *q, *p = strdup (input + 2), *dec = NULL;
			q = strchr (p, ' ');
			if (q) {
				*q = 0;
				item = r_flag_get (core->flags, p);
				if (item) {
					if (!strncmp (q + 1, "base64:", 7)) {
						dec = (char *) r_base64_decode_dyn (q + 8, -1, NULL, false);
						if (dec) {
							r_flag_item_set_comment (core->flags, item, dec);
							free (dec);
						} else {
							R_LOG_ERROR ("Failed to decode base64-encoded string");
						}
					} else {
						r_flag_item_set_comment (core->flags, item, q + 1);
					}
				} else {
					R_LOG_ERROR ("Cannot find flag with name '%s'", p);
				}
			} else {
				item = r_flag_get_in (core->flags, r_num_math (core->num, p));
				if (item) {
					const char *cmt = r_flag_item_set_comment (core->flags, item, NULL);
					if (cmt) {
						r_cons_println (core->cons, cmt);
					}
				} else {
					R_LOG_ERROR ("Cannot find item");
				}
			}
			free (p);
		} else {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fC", 0, true);
		}
		break;
	case 'o': // "fo"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fo", 0, false);
		} else {
			r_core_fortune_print_random (core);
		}
		break;
	case 'O': // "fO"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fO", 0, false);
		} else {
			flag_ordinals (core, input + 1);
		}
		break;
	case 'r': // "fr"
		if (input[1] == '?') {
			r_cons_cmd_help_match (core->cons, help_msg_f, "fr", 0, false);
		} else if (input[1] == ' ' && input[2]) {
			RFlagItem *item = NULL;
			char *old = str + 1;
			char *new = strchr (old, ' ');
			if (new) {
				*new++ = 0;
				item = r_flag_get (core->flags, old);
				if (!item && r_str_startswith (old, "fcn.")) {
					item = r_flag_get (core->flags, old + 4);
				}
			} else {
				new = old;
				item = r_flag_get_in (core->flags, core->addr);
			}
			if (item) {
				if (!r_flag_rename (core->flags, item, new)) {
					R_LOG_ERROR ("Invalid name");
					flag_command_failed (core);
				}
			} else {
				R_LOG_ERROR ("Cannot find flag with given name");
				flag_command_failed (core);
			}
		} else {
			r_core_return_invalid_command (core, "fr", input[1]);
		}
		break;
	case 'N':
		if (!input[1]) {
			RFlagItem *item = r_flag_get_in (core->flags, core->addr);
			if (item) {
				r_cons_printf (core->cons, "%s\n", item->realname);
			}
			break;
		} else if (input[1] == ' ' && input[2]) {
			RFlagItem *item;
			char *name = str + 1;
			char *realname = strchr (name, ' ');
			if (realname) {
				*realname++ = 0;
				item = r_flag_get (core->flags, name);
				if (!item && r_str_startswith (name, "fcn.")) {
					item = r_flag_get (core->flags, name + 4);
				}
			} else {
				realname = name;
				item = r_flag_get_in (core->flags, core->addr);
			}
			if (item) {
				if (r_str_startswith (realname, "base64:")) {
					char *dec = (char *)r_base64_decode_dyn (realname + 7, -1, NULL, false);
					if (dec) {
						r_flag_item_set_realname (core->flags, item, dec);
						free (dec);
					} else {
						R_LOG_ERROR ("Failed to decode base64-encoded realname");
					}
				} else {
					r_flag_item_set_realname (core->flags, item, realname);
				}
			}
			break;
		}
		r_cons_cmd_help_match (core->cons, help_msg_f, "fN", 0, false);
		break;
	case '\0':
	case 'n': // "fn" "fnj"
	case '*': // "f*"
	case 'j': // "fj"
	case 'q': // "fq"
		if (input[0]) {
			switch (input[1]) {
			case 'j':
			case 'q':
			case 'n':
			case '*':
				input++;
				break;
			}
		}
		if (input[0] && input[1] == '?') {
			char cmd[3] = "fn";
			cmd[1] = input[0];
			r_cons_cmd_help_match (core->cons, help_msg_f, cmd, 0, false);
			break;
		}
		if (input[0] && input[1] == '.') {
			const int mode = input[2];
			const RVecFlagItemPtr *list = r_flag_get_vec (core->flags, core->addr);
			PJ *pj = NULL;
			if (mode == 'j') {
				pj = r_core_pj_new (core);
				pj_a (pj);
			}
			RFlagItem **iter;
			RFlagItem *item;
			r_flag_item_vec_foreach (list, iter, item) {
				switch (mode) {
				case '*':
					{
					char *fname = strdup (item->name);
					if (fname) {
						r_cons_printf (core->cons, "'f %s = 0x%08"PFMT64x"\n", fname, item->addr);
						free (fname);
					}
				}
					break;
				case 'j':
					{
						pj_o (pj);
						pj_ks (pj, "name", item->name);
						pj_ks (pj, "realname", item->realname);
						pj_kn (pj, "addr", item->addr);
						pj_kn (pj, "size", item->size);
						pj_end (pj);
					}
					break;
				default:
					r_cons_printf (core->cons, "%s\n", item->name);
					break;
				}
			}
			if (mode == 'j') {
				pj_end (pj);
				char *s = pj_drain (pj);
				r_cons_printf (core->cons, "%s\n", s);
				free (s);
			}
		} else {
			char *s = r_flag_list (core->flags, *input, input[0]? input + 1: "");
			if (*input == 'j') {
				r_cons_println (core->cons, s);
			} else {
				r_cons_print (core->cons, s);
			}
			free (s);
		}
		break;
	case 'i': // "fi"
		free (str);
		return cmd_fi (core, input + 1);
	case 'D': // "fD"
		switch (input[1]) {
		case ' ':
			{
				char *orig = r_str_trim_dup (input + 2);
				char *nfn = flag_name_filter_dup (core, orig);
				r_cons_printf (core->cons, "%s\n", nfn);
				free (nfn);
				free (orig);
			}
			break;
		case '*':
			if (input[2] == ' ') {
				char *orig = r_str_trim_dup (input + 3);
				char *nfn = flag_name_filter_dup (core, orig);
				r_cons_printf (core->cons, "f %s\n", nfn);
				free (nfn);
				free (orig);
			} else {
				r_cons_cmd_help (core->cons, help_msg_fD);
			}
			break;
		case '.':
			if (input[2] == ' ') {
				char *orig = r_str_trim_dup (input + 3);
				char *nfn = flag_name_filter_dup (core, orig);
				r_flag_set (core->flags, nfn, core->addr, 1);
				free (nfn);
				free (orig);
			} else {
				r_cons_cmd_help (core->cons, help_msg_fD);
			}
			break;
		case 'j':
			if (input[2] == ' ') {
				char *orig = r_str_trim_dup (input + 2);
				char *nfn = flag_name_filter_dup (core, orig);
				PJ *pj = r_core_pj_new (core);
				pj_o (pj);
				pj_ks (pj, "orig", orig);
				pj_ks (pj, "filtered", nfn);
				pj_end (pj);
				free (nfn);
				free (orig);
			} else {
				r_cons_cmd_help (core->cons, help_msg_fD);
			}
			break;
		default:
			r_cons_cmd_help (core->cons, help_msg_fD);
			break;
		}
		break;
	case 'd': // "fd"
		cmd_fd (core, input);
		break;
	case '?':
		if (input[1]) {
			const char *arg = r_str_trim_head_ro (input + 1);
			RFlagItem *fi = r_flag_get (core->flags, arg);
			r_core_return_value (core, fi? 1:0);
		} else {
			r_cons_cmd_help (core->cons, help_msg_f);
		}
		break;
	default:
		r_core_return_invalid_command (core, "f", *input);
		break;
	}
	free (str);
	return core->rc;
}
#endif
