/* radare - LGPL - Copyright 2009-2025 - pancake */

#if R_INCLUDE_BEGIN

typedef struct {
	RCore *core;
	char *ofile;
	int hits;
	int calls;
	bool text;
	ut64 from;
	ut64 to;
	const ut8 *bytes;
	size_t available;
} MagicContext;

#define MAX_MAGIC_DEPTH 64
// Bound branching as well as depth for each top-level address.
#define MAX_MAGIC_CALLS 256

// Descriptions contain untrusted file bytes; only allow plain names inside dir.magic.
static char *magic_sub_database(RCore *core, const char *name) {
	if (*name == '.' || strpbrk (name, "/\\")) {
		return NULL;
	}
	const char *magicpath = r_config_get (core->config, "dir.magic");
	char *path = r_file_new (magicpath, name, NULL);
	if (path && r_file_is_regular (path)) {
		return path;
	}
	free (path);
	return NULL;
}

static int magic_at(MagicContext *mc, RSearchKeyword *kw, const char *file, ut64 addr, int depth, bool v, PJ *pj) {
	RCore *core = mc->core;
	const char *fmt;
	char *q, *p;
	const char *str;
	int ret;
	ut64 curoffset = core->addr;
	int max_hits = r_config_get_i (core->config, "search.maxhits");
	char *flag = NULL;

	if (mc->to && (addr < mc->from || addr >= mc->to)) {
		return 0;
	}
	if (max_hits > 0 && mc->hits >= max_hits) {
		return 0;
	}

	if (depth == 0) {
		mc->calls = 0;
	}
	if (depth > MAX_MAGIC_DEPTH || mc->calls >= MAX_MAGIC_CALLS) {
		return 0;
	}
	mc->calls++;
	bool must_report_progress = !pj;
	if (must_report_progress) {
		must_report_progress = r_config_get_b (core->config, "search.verbose");
		if (must_report_progress) {
			must_report_progress = r_config_get_b (core->config, "scr.interactive");
		}
	}
	if (core->search->align) {
		const int mod = addr % core->search->align;
		if (mod) {
			return core->search->align - mod;
		}
	}
	if (((addr & 7) == 0) && ((addr & (7 << 8)) == 0)) {
		if (must_report_progress) {
			eprintf ("0x%08" PFMT64x " [%d matches found]\r", addr, mc->hits);
		}
	}
	if (file) {
		file = r_str_trim_head_ro (file);
		if (R_STR_ISEMPTY (file)) {
			file = NULL;
		}
	}
	if (core->magic && strcmp (r_str_get (file), r_str_get (mc->ofile))) {
		r_magic_free (core->magic);
		core->magic = NULL;
	}
	if (!core->magic) {
		char *database = file? strdup (file): NULL;
		if (file && !database) {
			ret = -1;
			goto seek_exit;
		}
		free (mc->ofile);
		mc->ofile = database;
		const char *magicpath = database? database: r_config_get (core->config, "dir.magic");
		core->magic = r_magic_new (mc->text? R_MAGIC_CHECK_TEXT: 0);
		if (!r_magic_load (core->magic, magicpath)) {
			const char *err = r_str_get (r_magic_error (core->magic));
			R_LOG_ERROR ("failed r_magic_load (\"%s\") %s", magicpath, err);
			r_magic_free (core->magic);
			core->magic = NULL;
			ret = -1;
			goto seek_exit;
		}
	}
	const ut8 *bytes = mc->bytes;
	size_t available = mc->available;
	if (depth || !bytes) {
		if (addr != core->addr) {
			r_core_seek (core, addr, true);
		}
		bytes = core->block;
		available = core->blocksize;
	}
	if (mc->to) {
		available = R_MIN (available, mc->to - addr);
	}
	if (available < 2) {
		ret = 1;
		goto seek_exit;
	}
	str = r_magic_buffer (core->magic, bytes, available);
	if (str) {
		const char *cmdhit;
#if USE_LIB_MAGIC
		if (!v && (!strcmp (str, "data") || strstr (str, "ASCII") || strstr (str, "ISO-8859") || strstr (str, "no line terminator"))) {
#else
		if (!v && (!strcmp (str, "data"))) {
#endif
			ret = R_MAX (1, core->search->align);
			goto seek_exit;
		}
		p = strdup (str);
		fmt = p;
		// processing newline
		for (q = p; *q; q++) {
			if (q[0] == '\\' && q[1] == 'n') {
				*q = '\n';
				strcpy (q + 1, q + ((q[2] == ' ')? 3: 2));
			}
		}
		mc->hits++;
		cmdhit = r_config_get (core->config, "cmd.hit");
		if (cmdhit && *cmdhit) {
			r_core_seek (core, addr, true);
			r_core_cmd0 (core, cmdhit);
		}

		const char *searchprefix = r_config_get (core->config, "search.prefix");

		// We do not flag for pm command.
		if (kw) {
			flag = r_str_newf ("%s%d_%d", searchprefix, kw->kwidx, kw->count);
			kw->count++;
			r_flag_set (core->flags, flag, addr, 1);
		}
		// TODO: This must be a callback .. move this into RSearch?
		if (!pj) {
			if (kw) {
				r_cons_printf (core->cons, "0x%08" PFMT64x " %d %s %s\n", addr, depth, flag, p);
			} else {
				r_cons_printf (core->cons, "0x%08" PFMT64x " %d %s\n", addr, depth, p);
			}
		} else {
			pj_o (pj);
			pj_kN (pj, "offset", addr);
			pj_ki (pj, "depth", depth);
			pj_ks (pj, "info", p);
			pj_end (pj);
		}
		free (flag);

		if (must_report_progress) {
			r_cons_clear_line (core->cons, true, true);
		}
		// walking children
		for (q = p; *q && mc->calls < MAX_MAGIC_CALLS; q++) {
			switch (*q) {
			case ' ':
				fmt = q + 1;
				break;
			case '@':
				{
					ut64 addr = 0LL;
					*q = 0;
					if (r_str_startswith (q + 1, "0x")) {
						sscanf (q + 3, "%"PFMT64x, &addr);
					} else {
						sscanf (q + 1, "%"PFMT64d, &addr);
					}
					char *sub = *fmt? magic_sub_database (core, fmt): NULL;
					if (!*fmt || sub) {
						magic_at (mc, kw, sub? sub: file, addr, depth + 1, true, pj);
					} else {
						R_LOG_WARN ("Ignoring unknown magic database '%s' named in the description", fmt);
					}
					free (sub);
					*q = '@';
				}
				break;
			}
		}
		R_FREE (p);
		if (!kw && core->magic) {
			r_magic_free (core->magic);
			core->magic = NULL;
		}
	}
	ret = R_MAX (1, core->search->align);
seek_exit:
	if (core->addr != curoffset) {
		r_core_seek (core, curoffset, true);
	}
	return ret;
}

static void r_core_magic(RCore *core, const char *file, int v, PJ *pj) {
	const ut64 addr = core->addr;
	MagicContext mc = {
		.core = core,
		.ofile = NULL,
		.hits = 0
	};

	magic_at (&mc, NULL, file, addr, 0, v, pj);
	free (mc.ofile);
	if (pj) {
		r_cons_newline (core->cons);
	}
	if (addr != core->addr) {
		r_core_seek (core, addr, true);
	}
}

#endif
