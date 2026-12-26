/* radare - LGPL - Copyright 2009-2026 - pancake */

#if R_INCLUDE_BEGIN

static RCoreHelpMessage help_msg_m = {
	"Usage:", "m[?*] [...]", "mountpoints and filesystems",
	"m", " /mnt ext2 0", "mount ext2 at /mnt, offset 0",
	"m", " /mnt", "autodetect fs at current offset",
	"m", "", "list mountpoints",
	"m*", "", "list mountpoints as r2 commands",
	"m-", " /path", "umount path",
	"m:", "[?] cmd", "run filesystem plugin command",
	"mL", "[?]", "list filesystem plugins",
	"mc", "[?] file", "print file contents",
	"md", "[?] path", "list directory",
	"mdx", "[?] path", "list deleted entries",
	"mf", "[?] path name", "find files",
	"mg", "[?] path", "dump file or directory",
	"mi", "[?] path", "show file metadata",
	"miv", "[?] path", "list retained versions",
	"mj", "", "list mountpoints as JSON",
	"mmc", " [left] [right]", "dual-panel file manager",
	"mn", " [path]", "show mount details",
	"mo", " [path]", "open file in malloc://",
	"mp", "[?] [type] [offset]", "list partitions",
	"ms", " [path]", "filesystem shell",
	"mw", "[?] file data", "write file",
	"my", " [file]", "yank file",
	NULL
};

static RCoreHelpMessage help_msg_mcolon = {
	"Usage:", "m:[?] cmd", "run a command in the selected filesystem",
	"m:?", " @m:/mount", "show help for the selected mount",
	"m:", "", "list filesystem plugins",
	"e", " fs.cwd=/mount", "select a filesystem",
	NULL
};

static RCoreHelpMessage help_msg_mL = {
	"Usage:", "mL[Lj]", "list filesystem plugins",
	"mL", "", "list plugins with descriptions",
	"mLL", "", "list plugin names only",
	"mLj", "", "list plugins as JSON",
	NULL
};

static RCoreHelpMessage help_msg_mc = {
	"Usage:", "mc[jv] file", "print file contents",
	"mc", " /foo", "print file",
	"mcj", " /foo [offset]", "print a block as hex JSON",
	"mcvj", " /foo index [offset [id]]", "print a retained version block",
	NULL
};

static RCoreHelpMessage help_msg_md = {
	"Usage:", "md[+djqtx] [path]", "list directories",
	"md", " /", "list directory",
	"md+", " /dir", "create directory",
	"mdj", " /", "list as JSON",
	"mdq", " /", "list names only",
	"mdd", " /", "long listing",
	"mddq", " /", "long listing, names only",
	"mddx", " /", "long listing of deleted entries",
	"mddxq", " /", "deleted names only, long form",
	"mdt", " [path] [depth]", "show tree, incl. deleted subtrees and orphans",
	NULL
};

static RCoreHelpMessage help_msg_mdxv = {
	"Usage:", "mdxv[j] /path [id]", "forensic evidence",
	"mdxv", " /path", "inspect a directory",
	"mdxvj", " /path/file", "show retained version references",
	"mdxvj", " /mount 0", "scan the volume as JSON",
	"", "", "volume scans also list carved MFT remnants (mgx-able)",
	"", "", "disk offsets vs logical file offsets",
	NULL
};

static RCoreHelpMessage help_msg_mdx = {
	"Usage:", "mdx[rjv] path", "list deleted and forensic entries",
	"mdx", " /path [id]", "list deleted entries",
	"mdxj", " /path [id]", "list deleted entries as JSON",
	"mdxq", " /path [id]", "list deleted names only",
	"mdxr", " /path [depth]", "walk deleted entries recursively, orphans annotated",
	"mdxrj", " /path [depth]", "recursive walk as JSON",
	"mdxv", "[?] /path [id]", "show forensic evidence",
	NULL
};

static RCoreHelpMessage help_msg_mf = {
	"Usage:", "mf[no] [...]", "search files",
	"mfn", " /foo *.c", "search by name",
	"mfo", " /foo 0x5e91", "find files containing an offset",
	"mfoj", " /mount offset", "show paths for an offset",
	"mfu", " /mount [state]", "list allocation ranges",
	"mfuj", " /mount [state]", "list ranges as JSON",
	"", "", "states: free, allocated, orphan, bad",
	"", "", "unknown, unwritten, slack, all",
	NULL
};

static RCoreHelpMessage help_msg_mg = {
	"Usage:", "mg[vx] path", "dump or recover files",
	"mg", " /foo [offset [size]]", "dump file to current directory",
	"mg", " /dir", "dump directory recursively",
	"mgv", " version:ref output|-", "export a retained version",
	"mgx", " /mount id out|- [mode]", "recover a deleted file or remnant",
	"mgxj", " /mount id [mode]", "recover as JSON",
	NULL
};

static RCoreHelpMessage help_msg_mi = {
	"Usage:", "mi[jxse] [path|off]", "show file metadata",
	"mi", " /path", "show metadata",
	"mij", " /path", "show metadata as JSON",
	"mi", " 0x1234", "find filename by offset",
	"mix", " 0x1234", "find deleted filename by offset",
	"mis", " /path", "seek to file offset",
	"mie", " /path [mode]", "show file extents",
	"miej", " /path [mode]", "show extents as JSON",
	NULL
};

static RCoreHelpMessage help_msg_miv = {
	"Usage:", "miv[j] path", "list retained versions",
	"miv", " /path", "list versions of a file",
	"miv", " /mount entry-id", "list versions by entry ID",
	"mivj", " /path", "show provenance as JSON",
	NULL
};

static RCoreHelpMessage help_msg_mp = {
	"Usage:", "mp[?] [type [offset]]", "list partitions",
	"mp", "", "list partition types",
	"mp", " gpt", "list GPT partitions",
	"mp", " md", "find Linux MD superblocks",
	"mp", " md <offset>", "probe one MD member",
	"", "", "columns: number, type, start, exclusive end",
	NULL
};

static RCoreHelpMessage help_msg_mw = {
	"Usage:", "mw[f] file data", "write files",
	"mw", " file data", "write quoted data to file",
	"mwf", " diskfile path", "write local file into mounted path",
	NULL
};

static const char *mount_file_type(const char ch) {
	switch (ch) {
	case 'f':
	case 'r': return "file";
	case 'd': return "directory";
	case 'l': return "symlink";
	case 's': return "special";
	case 'm': return "mountpoint";
	}
	return "unknown";
}

static char *mount_path(RCmdContext *ctx) {
	const char *path = r_cmdctx_arg (ctx, 0).a;
	if (!path || !r_str_startswith (path, "base64:")) {
		return strdup (path? path: "");
	}
	int length = 0;
	char *decoded = (char *)sdb_decode (path + 7, &length);
	if (!decoded || length < 1 || memchr (decoded, 0, length)) {
		R_LOG_ERROR ("Invalid base64 filename");
		free (decoded);
		return NULL;
	}
	return decoded;
}

static void mount_evidence_number(RCons *cons, PJ *pj, const char *key, ut64 value) {
	if (value != UT64_MAX) {
		if (pj) {
			pj_kn (pj, key, value);
		} else {
			r_cons_printf (cons, " %s=%"PFMT64u, key, value);
		}
	}
}

#define MOUNT_VERSION_PREFIX "version:"
#define MOUNT_VERSION_REF_SIZE (6 * sizeof (ut64))

static void mount_version_ref(PJ *pj, const RFSVersionRef *ref) {
	if (ref->mount_id) {
		ut8 bytes[MOUNT_VERSION_REF_SIZE];
		r_write_be64 (bytes, ref->mount_id);
		r_write_be64 (bytes + 8, ref->id);
		r_write_be64 (bytes + 16, ref->generation);
		r_write_be64 (bytes + 24, ref->transaction);
		r_write_be64 (bytes + 32, ref->view);
		r_write_be64 (bytes + 40, ref->record);
		char token[sizeof (MOUNT_VERSION_PREFIX) + sizeof (bytes) * 2];
		memcpy (token, MOUNT_VERSION_PREFIX, sizeof (MOUNT_VERSION_PREFIX) - 1);
		r_hex_bin2str (bytes, sizeof (bytes), token + sizeof (MOUNT_VERSION_PREFIX) - 1);
		pj_ks (pj, "ref", token);
	}
}

static const char *mount_version_match(const RFSVersion *version) {
	return version->match == R_FS_VERSION_MATCH_IDENTITY? "identity":
		version->match == R_FS_VERSION_MATCH_PATH? "path_only": "object_id";
}

static void mount_evidence(RCons *cons, PJ *pj, const RFSFile *file, const RFSVersion *version) {
	const RFSFileEvidence *ev = r_fs_file_evidence (file);
	const ut32 flags = file->flags & ~R_FS_FILE_EVIDENCE;
	const char *state = flags & R_FS_FILE_UNKNOWN? "unknown": flags & R_FS_FILE_ORPHAN? "orphan":
		flags & R_FS_FILE_DELETED? "deleted": "retained";
	const char *source = ev? ev->source: "directory";
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "name", file->name);
		pj_ks (pj, "type", mount_file_type (file->type));
		pj_ks (pj, "state", state);
		pj_ks (pj, "source", source);
		pj_kn (pj, "flags", flags);
		mount_evidence_number (cons, pj, "id", file->id);
	} else {
		char *name = r_str_escape_utf8_keep_printable (file->name, false, true);
		r_cons_printf (cons, "%s %s %s", state, source, name? name: "");
		free (name);
		if (file->id != UT64_MAX) {
			r_cons_printf (cons, " id=0x%"PFMT64x, file->id);
		}
	}
	mount_evidence_number (cons, pj, flags & R_FS_FILE_SIZE_UNKNOWN? "capacity": "size", file->size);
	mount_evidence_number (cons, pj, "physical", file->off);
	if (file->time) {
		mount_evidence_number (cons, pj, "modified", file->time);
	}
	if (ev) {
		mount_evidence_number (cons, pj, "record", ev->record);
		mount_evidence_number (cons, pj, "parent", ev->parent);
		mount_evidence_number (cons, pj, "metadata", ev->metadata);
		mount_evidence_number (cons, pj, "logical", ev->logical);
		mount_evidence_number (cons, pj, "available", ev->available);
		mount_evidence_number (cons, pj, "first", ev->first);
		mount_evidence_number (cons, pj, "next", ev->next);
		mount_evidence_number (cons, pj, "generation", ev->generation);
		mount_evidence_number (cons, pj, "parent_generation", ev->parent_generation);
		mount_evidence_number (cons, pj, "transaction", ev->transaction);
		mount_evidence_number (cons, pj, "deleted_at", ev->deleted_at);
		mount_evidence_number (cons, pj, "object", ev->object);
		mount_evidence_number (cons, pj, "streams", ev->streams);
		if (ev->protection != UT64_MAX) {
			mount_evidence_number (cons, pj, "uid", file->uid);
			mount_evidence_number (cons, pj, "gid", file->gid);
			mount_evidence_number (cons, pj, "protection", ev->protection);
		}
		if (ev->comment) {
			if (pj) {
				pj_ks (pj, "comment", ev->comment);
			} else {
				char *comment = r_str_escape_utf8_keep_printable (ev->comment, false, true);
				r_cons_printf (cons, " comment=%s", comment? comment: "");
				free (comment);
			}
		}
	}
	if (version) {
		const char *match = mount_version_match (version);
		if (pj) {
			pj_ks (pj, "match", match);
			if (version->mount_options) {
				pj_ks (pj, "mount_options", version->mount_options);
			}
			mount_version_ref (pj, &version->ref);
		} else {
			r_cons_printf (cons, " match=%s", match);
			if (version->mount_options) {
				r_cons_printf (cons, " %s", version->mount_options);
			}
		}
	}
	static const struct {
		ut32 bit;
		const char *name;
	} labels[] = {
		{ R_FS_FILE_CARVED, "carved" }, { R_FS_FILE_HEURISTIC, "heuristic" },
		{ R_FS_FILE_PARTIAL, "partial" }, { R_FS_FILE_CONFLICT, "conflict" },
		{ R_FS_FILE_NAME_LOST, "name_lost" }, { R_FS_FILE_SIZE_UNKNOWN, "size_unknown" },
		{ R_FS_FILE_CHECKSUM_VALID, "checksum_valid" }, { R_FS_FILE_CHECKSUM_INVALID, "checksum_invalid" },
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (labels); i++) {
		if (flags & labels[i].bit) {
			if (pj) {
				pj_kb (pj, labels[i].name, true);
			} else {
				r_cons_printf (cons, " %s", labels[i].name);
			}
		}
	}
	if (pj) {
		pj_end (pj);
	} else {
		r_cons_newline (cons);
	}
}

typedef struct {
	RCons *cons;
	PJ *pj;
	const char *path;
} MountEvidence;

static bool mount_retained(const RFSVersion *version, void *user) {
	if (!strcmp (version->source, "current")) {
		return true;
	}
	MountEvidence *out = user;
	RFSFile *file = r_fs_file_new (NULL, version->name? version->name: out->path);
	file->type = 'f';
	file->size = version->size;
	file->flags = version->flags;
	RFSFileEvidence *ev = r_fs_file_add_evidence (file, version->source);
	ev->object = version->object_id;
	ev->generation = version->generation;
	ev->transaction = version->transaction;
	mount_evidence (out->cons, out->pj, file, version);
	r_fs_file_free (file);
	return !r_cons_is_breaked (out->cons);
}

static bool mount_ls(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	const char *modes = command->name + 2;
	const bool is_json = strchr (modes, 'j');
	const bool long_format = strchr (modes, 'd');
	const bool deleted_only = strchr (modes, 'x');
	const bool evidence = strchr (modes, 'v');
	const bool quiet = strchr (modes, 'q');
	RListIter *iter;
	RFSFile *file;
	RFSRoot *root;
	char *input = mount_path (ctx);
	if (!input) {
		return false;
	}
	ut64 id = UT64_MAX;
	if (r_cmdctx_argc (ctx) > 1 && !r_cmdctx_num (ctx, 1, core->num, &id)) {
		free (input);
		return false;
	}
	int view = deleted_only? R_FS_VIEW_DELETED: r_config_get_i (core->config, "fs.view");
	RList *list = r_fs_dir (core->fs, input, id, evidence? R_FS_VIEW_FORENSIC: view);
	PJ *pj = NULL;
	if (is_json) {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	bool ok = list || strlen (input) <= 1;
	if (evidence && !list && id == UT64_MAX) {
		MountEvidence output = { ctx->cons, pj, input };
		const RBreakBind brk = r_cons_break_bind (ctx->cons);
		int status = r_fs_versions (core->fs, input, id, mount_retained, &output, &brk);
		ok = status >= R_FS_WALK_STOPPED || status == R_FS_WALK_PARTIAL;
	}
	r_list_foreach (list, iter, file) {
		if (evidence) {
			if (r_cons_is_breaked (ctx->cons)) {
				break;
			}
			mount_evidence (ctx->cons, pj, file, NULL);
			continue;
		}
		bool is_deleted = file->flags & R_FS_FILE_DELETED;
		if (deleted_only && !is_deleted) {
			continue;
		}
		if (pj) {
			pj_o (pj);
			pj_ks (pj, "type", mount_file_type (file->type));
			pj_kn (pj, "size", file->size);
			pj_ks (pj, "name", file->name);
			if (file->id != UT64_MAX) {
				pj_kn (pj, "id", file->id);
				pj_kb (pj, "deleted", is_deleted);
				pj_kn (pj, "flags", file->flags);
			}
			pj_end (pj);
		} else {
			char ftype = is_deleted? R_FS_FILE_TYPE_DELETED: file->type;
			char *escaped = is_deleted? r_str_escape_utf8_keep_printable (file->name, false, true): NULL;
			const char *name = escaped? escaped: file->name;
			if (quiet) {
				r_cons_printf (ctx->cons, "%s%s\n", name, ftype == 'd'? "/": "");
			} else if (long_format) {
				r_cons_printf (ctx->cons, "%c %10"PFMT64u" %s\n", ftype, file->size, name);
			} else if (is_deleted && file->id != UT64_MAX) {
				r_cons_printf (ctx->cons, "%c 0x%"PFMT64x" %s\n", ftype, file->id, name);
			} else {
				r_cons_printf (ctx->cons, "%c %s\n", ftype, name);
			}
			free (escaped);
		}
	}
	r_list_free (list);
	const char *path = *input? input: "/";
	r_list_foreach (core->fs->roots, iter, root) {
		const char *slash = r_str_lchr (root->path, '/');
		if (evidence || !slash || !r_strs_equals_str (r_strs_new (root->path, slash + 1), path)) {
			continue;
		}
		ok = true;
		if (pj) {
			pj_o (pj);
			pj_ks (pj, "path", root->path);
			pj_kn (pj, "delta", root->delta);
			pj_ks (pj, "type", root->p->meta.name);
			pj_end (pj);
		} else {
			r_cons_printf (ctx->cons, "m %s\n", root->path);
		}
	}
	if (!ok) {
		R_LOG_ERROR ("Invalid path");
	}
	if (pj) {
		pj_end (pj);
		r_cons_printf (ctx->cons, "%s\n", pj_string (pj));
		pj_free (pj);
	}
	free (input);
	return ok;
}

static bool mount_deleted_walk(RCmdContext *ctx, const char *path, const char *display, ut64 id, int depth, int *budget, PJ *pj, RList *seen) {
	RCore *core = ctx->user;
	RList *list = r_fs_dir (core->fs, path, id, R_FS_VIEW_NORMAL | R_FS_VIEW_DELETED);
	if (!list) {
		return false;
	}
	bool ok = true;
	RListIter *iter;
	RFSFile *file;
	r_list_foreach (list, iter, file) {
		if (!strcmp (file->name, ".") || !strcmp (file->name, "..")) {
			continue;
		}
		if (--(*budget) < 0 || r_cons_is_breaked (ctx->cons)) {
			ok = false;
			break;
		}
		char *child = r_str_newf ("%s/%s", !strcmp (display, "/")? "": display, file->name);
		if (!child) {
			ok = false;
			break;
		}
		if (file->flags & R_FS_FILE_DELETED) {
			if (seen && file->id != UT64_MAX) {
				ut64 *copy = malloc (sizeof (ut64));
				if (copy) {
					*copy = file->id;
					r_list_append (seen, copy);
				}
			}
			if (pj) {
				pj_o (pj);
				pj_ks (pj, "path", child);
				pj_kn (pj, "id", file->id);
				pj_ks (pj, "type", mount_file_type (file->type));
				pj_kn (pj, "size", file->size);
				pj_kn (pj, "flags", file->flags);
				pj_end (pj);
			} else {
				char *escaped = r_str_escape_utf8_keep_printable (child, false, true);
				r_cons_printf (ctx->cons, "0x%"PFMT64x" %c %"PFMT64u" %s\n", file->id, file->type, file->size, escaped? escaped: child);
				free (escaped);
			}
		}
		if (file->type == R_FS_FILE_TYPE_DIRECTORY && depth > 1) {
			const char *select = file->id != UT64_MAX? file->root->path: child;
			ok &= mount_deleted_walk (ctx, select, child, file->id, depth - 1, budget, pj, seen);
		}
		free (child);
		if (*budget < 0) {
			break;
		}
	}
	r_list_free (list);
	return ok;
}

static bool mount_fs_has_open_id(RFS *fs, const char *path) {
	RListIter *iter;
	RFSRoot *root;
	r_list_foreach (fs->roots, iter, root) {
		if (root && root->p && root->p->open_id) {
			ut64 n = strlen (root->path);
			if (!strncmp (path, root->path, n) && (path[n] == 0 || path[n] == '/')) {
				return true;
			}
		}
	}
	return false;
}

static bool mount_id_listed(RList *seen, ut64 id) {
	RListIter *it;
	ut64 *v;
	r_list_foreach (seen, it, v) {
		if (*v == id) {
			return true;
		}
	}
	return false;
}

// Deleted entries whose parent chain is broken (parent record reused for
// another file, or gone entirely) are unreachable from the path walk; surface
// them from a volume scan with an orphan annotation instead of dropping them.
// Entries already listed by the walk are never re-emitted, and a filesystem
// whose parent references do not resolve through open_id is left alone.
static void mount_deleted_orphans(RCore *core, RCmdContext *ctx, const char *path, PJ *pj, RList *seen) {
	RList *scan = r_fs_dir (core->fs, path, 0, R_FS_VIEW_FORENSIC | R_FS_VIEW_DELETED);
	RListIter *iter;
	RFSFile *file;
	r_list_foreach (scan, iter, file) {
		if (r_cons_is_breaked (ctx->cons)) {
			break;
		}
		// Bit 62 marks synthetic stream/fork/history evidence ids (shared
		// convention across fs plugins); those belong to the parent entry's
		// mdxv view, not the deleted-entry orphan list.
		if (file->id & (1ULL << 62)) {
			continue;
		}
		if (seen && file->id != UT64_MAX && mount_id_listed (seen, file->id)) {
			continue;
		}
		const RFSFileEvidence *ev = r_fs_file_evidence (file);
		if (!ev || ev->parent == 0) {
			continue;
		}
		bool orphan = ev->parent == UT64_MAX;
		if (!orphan) {
			RFSFile *parent = r_fs_open_id (core->fs, path, ev->parent, 0);
			orphan = parent && parent->type != R_FS_FILE_TYPE_DIRECTORY;
			if (parent) {
				r_fs_close (core->fs, parent);
				r_fs_file_free (parent);
			}
		}
		if (!orphan) {
			continue;
		}
		if (pj) {
			pj_o (pj);
			pj_ks (pj, "path", file->name);
			pj_kn (pj, "id", file->id);
			pj_ks (pj, "type", mount_file_type (file->type));
			pj_kn (pj, "size", file->size);
			pj_kn (pj, "flags", file->flags);
			pj_kb (pj, "orphan", true);
			if (ev->parent != UT64_MAX) {
				pj_kn (pj, "parent", ev->parent);
				pj_kn (pj, "parent_generation", ev->parent_generation);
			}
			if (ev->comment) {
				pj_ks (pj, "comment", ev->comment);
			}
			pj_end (pj);
		} else {
			char *escaped = r_str_escape_utf8_keep_printable (file->name, false, true);
			char *note = ev->comment? r_str_newf (" (%s)", ev->comment): NULL;
			if (ev->parent != UT64_MAX) {
				r_cons_printf (ctx->cons, "0x%"PFMT64x" %c %"PFMT64u" %s [orphan parent=0x%"PFMT64x"]%s\n",
						file->id, file->type, file->size, escaped? escaped: "", ev->parent, note? note: "");
			} else {
				r_cons_printf (ctx->cons, "0x%"PFMT64x" %c %"PFMT64u" %s [orphan]%s\n",
						file->id, file->type, file->size, escaped? escaped: "", note? note: "");
			}
			free (escaped);
			free (note);
		}
	}
	r_list_free (scan);
}

typedef struct {
	ut64 record;
	char *name;
} MountOrphanRemnant;

typedef struct {
	ut64 record;
	RTreeNode *node;
} MountOrphanSlot;

static void mount_orphan_remnant_free(void *p) {
	MountOrphanRemnant *r = p;
	free (r->name);
	free (r);
}

// Render orphan entries with broken parent chains as synthetic subtrees under
// the tree root. When a carved remnant preserves the former name of a deleted
// parent record, the remnant name becomes the synthetic directory node, so the
// reconstructed path (e.g. dir3/sing2.dat) becomes visible in the tree.
static void mount_tree_orphans(RCore *core, const char *path, RTree *tree, RTreeNode *parent, int *budget) {
	if (!mount_fs_has_open_id (core->fs, path)) {
		return;
	}
	RList *scan = r_fs_dir (core->fs, path, 0, R_FS_VIEW_FORENSIC | R_FS_VIEW_DELETED);
	if (!scan) {
		return;
	}
	RList *remnants = r_list_newf (mount_orphan_remnant_free);
	RList *placed = r_list_newf (free);
	RListIter *iter, *rit, *pit, *rit2;
	RFSFile *file;
	r_list_foreach (scan, iter, file) {
		const RFSFileEvidence *ev = r_fs_file_evidence (file);
		if (!ev || !file->name || strcmp (ev->source, "remnant")
				|| file->type != R_FS_FILE_TYPE_DIRECTORY || ev->record == UT64_MAX) {
			continue;
		}
		MountOrphanRemnant *rem = R_NEW0 (MountOrphanRemnant);
		if (!rem) {
			break;
		}
		rem->record = ev->record;
		rem->name = strdup (file->name);
		if (rem->name) {
			r_list_append (remnants, rem);
		} else {
			free (rem);
		}
	}
	r_list_foreach (scan, iter, file) {
		const RFSFileEvidence *ev = r_fs_file_evidence (file);
		if (!ev || !file->name || !strcmp (ev->source, "remnant")
				|| !(file->flags & R_FS_FILE_DELETED) || ev->parent == UT64_MAX || *budget < 0) {
			continue;
		}
		RFSFile *pf = r_fs_open_id (core->fs, path, ev->parent, 0);
		bool broken = !pf || pf->type != R_FS_FILE_TYPE_DIRECTORY;
		if (pf) {
			r_fs_close (core->fs, pf);
			r_fs_file_free (pf);
		}
		if (!broken) {
			continue;
		}
		RTreeNode *pnode = NULL;
		MountOrphanSlot *slot;
		r_list_foreach (placed, pit, slot) {
			if (slot->record == ev->parent) {
				pnode = slot->node;
				break;
			}
		}
		if (!pnode) {
			const char *pname = NULL;
			MountOrphanRemnant *rem;
			r_list_foreach (remnants, rit2, rem) {
				if (rem->record == ev->parent) {
					pname = rem->name;
					break;
				}
			}
			char *label = pname
					? r_str_newf ("%s/ [remnant]", pname)
					: r_str_newf ("(orphan record 0x%"PFMT64x")/", ev->parent);
			if (!label) {
				continue;
			}
			char *escaped = r_str_escape_utf8_keep_printable (label, false, true);
			RTreeNode *node = escaped? r_tree_add_node (tree, parent, escaped): NULL;
			if (node) {
				node->free = free; // tree owns `escaped` now
				MountOrphanSlot *ns = R_NEW0 (MountOrphanSlot);
				if (ns) {
					ns->record = ev->parent;
					ns->node = node;
					r_list_append (placed, ns);
				}
				(*budget)--;
				pnode = node;
			} else {
				free (escaped);
			}
			free (label);
		}
		if (!pnode) {
			continue;
		}
		char *flabel = r_str_newf ("%s [orphan]", file->name);
		if (flabel) {
			char *fescaped = r_str_escape_utf8_keep_printable (flabel, false, true);
			RTreeNode *fnode = fescaped? r_tree_add_node (tree, pnode, fescaped): NULL;
			if (fnode) {
				fnode->free = free; // tree owns `fescaped` now
				(*budget)--;
			} else {
				free (fescaped);
			}
			free (flabel);
		}
	}
	r_list_free (scan);
	r_list_free (remnants);
	r_list_free (placed);
}

static bool mount_deleted_recursive(RCmdContext *ctx) {
	RCore *core = ctx->user;
	ut64 depth = 64;
	if (!r_cmdctx_num (ctx, 1, core->num, &depth) || depth < 1 || depth > 64) {
		R_LOG_ERROR ("Directory depth must be between 1 and 64");
		return false;
	}
	char *path = mount_path (ctx);
	if (!path) {
		return false;
	}
	const RCmdRow *command = ctx->handler_user;
	PJ *pj = strchr (command->name, 'j')? r_core_pj_new (core): NULL;
	if (pj) {
		pj_a (pj);
	}
	int budget = 0x4000;
	RList *seen = r_list_newf (free);
	r_cons_break_push (core->cons, NULL, NULL);
	r_fs_batch (core->fs, true);
	bool ok = mount_deleted_walk (ctx, path, path, UT64_MAX, depth, &budget, pj, seen);
	if (ok && mount_fs_has_open_id (core->fs, path)) {
		mount_deleted_orphans (core, ctx, path, pj, seen);
	}
	r_fs_batch (core->fs, false);
	r_cons_break_pop (core->cons);
	r_list_free (seen);
	if (pj) {
		pj_end (pj);
		r_cons_println (ctx->cons, pj_string (pj));
		pj_free (pj);
	}
	if (!ok) {
		R_LOG_ERROR ("Deleted directory walk is incomplete");
	}
	free (path);
	return ok;
}

static int mount_tree_file_cmp(const void *a, const void *b) {
	const RFSFile *fa = a;
	const RFSFile *fb = b;
	return strcmp (fa->name, fb->name);
}

static RList *mount_tree_dir(RCore *core, RFSRoot *root, const char *path, ut64 id) {
	RList *list = root? root->p->dir (root, path, id, r_config_get_i (core->config, "fs.view")): r_fs_dir (core->fs, path, id, r_config_get_i (core->config, "fs.view"));
	if (!root && !strcmp (path, "/")) {
		if (!list) {
			list = r_list_newf ((RListFree)r_fs_file_free);
		}
		RListIter *iter;
		RFSRoot *mount;
		r_list_foreach (core->fs->roots, iter, mount) {
			if (!strcmp (mount->path, "/")) {
				continue;
			}
			RFSFile *file = r_fs_file_new (NULL, mount->path + 1);
			file->type = R_FS_FILE_TYPE_MOUNTPOINT;
			r_list_append (list, file);
		}
	}
	if (!list) {
		return NULL;
	}
	RListIter *iter, *next;
	RFSFile *file;
	r_list_foreach_safe (list, iter, next, file) {
		if (R_STR_ISEMPTY (file->name) || !strcmp (file->name, ".") || !strcmp (file->name, "..")
			|| strchr (file->name, '/') || strchr (file->name, '\\')) {
			r_list_delete (list, iter);
		}
	}
	r_list_sort (list, mount_tree_file_cmp);
	return list;
}

// the depth limit alone does not bound the tree: an image can make several
// entries of a directory point back at it, doubling the number of nodes per level
#define MOUNT_TREE_MAX_NODES 0x4000

static bool mount_tree_collect(RCore *core, RFSRoot *root, const char *path, int depth, RList *list, RTreeNode *parent, int *budget) {
	bool ok = true;
	RListIter *iter;
	RFSFile *file;
	r_list_foreach (list, iter, file) {
		if (r_cons_is_breaked (core->cons) || --(*budget) < 0) {
			return false;
		}
		bool directory = file->type == R_FS_FILE_TYPE_DIRECTORY || file->type == R_FS_FILE_TYPE_MOUNTPOINT;
		char *escaped = r_str_escape_utf8_keep_printable (file->name, false, true);
		char *name = escaped? r_str_newf ("%s%s", escaped, directory? "/": ""): NULL;
		free (escaped);
		if (!name) {
			return false;
		}
		RTreeNode *node = r_tree_add_node (parent->tree, parent, name);
		if (!node) {
			free (name);
			return false;
		}
		node->free = free;
		if (!directory || depth <= 1) {
			continue;
		}
		char *child = r_str_newf ("%s/%s", !strcmp (path, "/")? "": path, file->name);
		if (!child) {
			return false;
		}
		RList *children = mount_tree_dir (core, root, child,
				(file->flags & R_FS_FILE_DELETED)? file->id: UT64_MAX);
		if (children) {
			ok &= mount_tree_collect (core, root, child, depth - 1, children, node, budget);
		} else {
			ok = false;
		}
		r_list_free (children);
		free (child);
	}
	return ok;
}

static bool core_fs_tree(RCore *core, RFSRoot *root, const char *path, int depth) {
	RList *list = mount_tree_dir (core, root, path, UT64_MAX);
	if (!list) {
		R_LOG_ERROR ("Invalid path");
		return false;
	}
	char *escaped = r_str_escape_utf8_keep_printable (path, false, true);
	if (!escaped) {
		r_list_free (list);
		return false;
	}
	RTree *tree = r_tree_new ();
	RTreeNode *node = r_tree_add_node (tree, NULL, escaped);
	node->free = free;
	r_cons_break_push (core->cons, NULL, NULL);
	int budget = MOUNT_TREE_MAX_NODES;
	bool ok = mount_tree_collect (core, root, path, depth, list, node, &budget);
	mount_tree_orphans (core, path, tree, node, &budget);
	r_cons_break_pop (core->cons);
	if (budget < 0) {
		R_LOG_WARN ("Tree truncated after %d entries, use a smaller depth or md to list subdirectories", MOUNT_TREE_MAX_NODES);
	}
	char *text = r_tree_to_string (tree, NULL, NULL, r_config_get_b (core->config, "scr.utf8"));
	if (text) {
		r_cons_print (core->cons, text);
	} else {
		ok = false;
	}
	free (text);
	r_tree_free (tree);
	r_list_free (list);
	return ok;
}

static bool mount_tree(RCmdContext *ctx) {
	RCore *core = ctx->user;
	ut64 depth = 64;
	if (!r_cmdctx_num (ctx, 1, core->num, &depth) || depth < 1 || depth > 64) {
		R_LOG_ERROR ("Tree depth must be between 1 and 64");
		return false;
	}
	char *path = mount_path (ctx);
	if (!path) {
		return false;
	}
	r_str_trim_path (path);
	bool ok = core_fs_tree (core, NULL, *path? path: "/", depth);
	free (path);
	return ok;
}

static RFSFile *mount_open_file(RCore *core, const char *path) {
	if (!r_str_startswith (path, MOUNT_VERSION_PREFIX)) {
		return r_fs_open (core->fs, path, false);
	}
	const char *hex = path + sizeof (MOUNT_VERSION_PREFIX) - 1;
	const size_t length = MOUNT_VERSION_REF_SIZE * 2;
	ut8 bytes[MOUNT_VERSION_REF_SIZE];
	if (strlen (hex) != length || strspn (hex, "0123456789abcdefABCDEF") != length
			|| r_hex_str2bin (hex, bytes) != sizeof (bytes)) {
		return NULL;
	}
	const RFSVersionRef ref = {
		r_read_be64 (bytes), r_read_be64 (bytes + 8), r_read_be64 (bytes + 16),
		r_read_be64 (bytes + 24), r_read_be64 (bytes + 32), r_read_be64 (bytes + 40),
	};
	return r_fs_open_version (core->fs, &ref);
}

// R2R test/db/cmd/cmd_mount
static R_OWNED RFSFile *mount_read_file(RCore *core, const char *filename) {
	RFSFile *file = mount_open_file (core, filename);
	if (!file) {
		R_LOG_ERROR ("Cannot open %s", filename);
		return NULL;
	}
	int nread = file->size > INT_MAX? -1: file->size;
	if (nread > 0 && !file->data) {
		nread = r_fs_read (core->fs, file, 0, nread);
	}
	if (nread >= 0 && nread == file->size && (!nread || file->data)) {
		return file;
	}
	R_LOG_ERROR ("Cannot read %s", filename);
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return NULL;
}

static bool mount_cat(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RFSFile *file = mount_read_file (core, r_cmdctx_arg (ctx, 0).a);
	if (!file) {
		return false;
	}
	if (file->size > 0) {
		r_cons_write (ctx->cons, (const char *)file->data, file->size);
		r_cons_newline (ctx->cons);
	}
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return true;
}

static bool mount_page_json(RCmdContext *ctx, RFSFile *file, ut64 offset, ut64 available, PJ *pj) {
	RCore *core = ctx->user;
	if (available > file->size) {
		R_LOG_ERROR ("Recovery ranges exceed file size");
		return false;
	}
	if (offset > available) {
		R_LOG_ERROR ("%s", available < file->size? "Member offset exceeds recoverable prefix": "Member offset exceeds file size");
		return false;
	}
	const int len = R_MIN (available - offset, R_MIN (ctx->blocksize, INT_MAX));
	const ut8 *bytes = NULL;
	if (len > 0) {
		if (file->data) {
			bytes = file->data + offset;
		} else if (r_fs_read (core->fs, file, offset, len) == len) {
			bytes = file->data;
		}
		if (!bytes) {
			R_LOG_ERROR ("Cannot read filesystem member");
			return false;
		}
	}
	char *hex = r_hex_bin2strdup (bytes, len);
	if (!hex) {
		R_LOG_ERROR ("Cannot encode filesystem member");
		return false;
	}
	pj_kn (pj, "size", file->size);
	pj_kn (pj, "offset", offset);
	pj_ks (pj, "hex", hex);
	free (hex);
	if (offset + len < available) {
		pj_kn (pj, "next_offset", offset + len);
	}
	return true;
}

static bool mount_print_page(RCmdContext *ctx, RFSFile *file, ut64 offset, ut64 available, PJ *pj) {
	const bool ok = mount_page_json (ctx, file, offset, available, pj);
	if (ok) {
		pj_end (pj);
		r_cons_println (ctx->cons, pj_string (pj));
	}
	pj_free (pj);
	return ok;
}

static RFSFile *mount_open_path(RCmdContext *ctx) {
	RCore *core = ctx->user;
	char *path = mount_path (ctx);
	if (!path) {
		return NULL;
	}
	RFSFile *file = mount_open_file (core, path);
	free (path);
	return file;
}

static bool mount_cat_json(RCmdContext *ctx) {
	RCore *core = ctx->user;
	ut64 offset = 0;
	if (!r_cmdctx_num (ctx, 1, core->num, &offset) || offset > ST64_MAX) {
		R_LOG_ERROR ("Invalid member offset");
		return false;
	}
	RFSFile *file = mount_open_path (ctx);
	if (!file) {
		R_LOG_ERROR ("Cannot open filesystem member");
		return false;
	}
	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	bool ok = mount_print_page (ctx, file, offset, file->size, pj);
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static ut64 mount_dump_file(RCmdContext *ctx, RFSFile *file, const char *output, ut64 offset, ut64 size) {
	RCore *core = ctx->user;
	bool standard_output = !strcmp (output, "-");
	if (!standard_output && !r_file_dump (output, NULL, 0, false)) {
		return UT64_MAX;
	}
	ut64 written = 0;
	const int chunk = R_CLAMP (ctx->blocksize, 1, INT_MAX);
	const bool cached = file->data != NULL;
	while (written < size && !r_cons_is_breaked (ctx->cons)) {
		int len = R_MIN (size - written, chunk);
		int nread = cached? len: r_fs_read (core->fs, file, offset + written, len);
		if (nread < 1 || nread > len || !file->data) {
			break;
		}
		const ut8 *data = file->data + (cached? offset + written: 0);
		if (standard_output) {
			r_cons_write (ctx->cons, (const char *)data, nread);
		} else if (!r_file_dump (output, data, nread, true)) {
			break;
		}
		written += nread;
	}
	return written;
}

static bool mount_get_version(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *ref = r_cmdctx_arg (ctx, 0).a;
	RFSFile *file = r_str_startswith (ref, MOUNT_VERSION_PREFIX)? mount_open_file (core, ref): NULL;
	if (!file) {
		R_LOG_ERROR ("Cannot reopen filesystem version");
		return false;
	}
	r_cons_break_push (ctx->cons, NULL, NULL);
	ut64 written = mount_dump_file (ctx, file, r_cmdctx_arg (ctx, 1).a, 0, file->size);
	r_cons_break_pop (ctx->cons);
	bool ok = written == file->size;
	if (!ok) {
		R_LOG_WARN ("Partial version recovery: %" PFMT64u " of %" PFMT64u " bytes",
			written == UT64_MAX? 0: written, file->size);
	}
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_recovery_mode(const char *mode, ut32 *flags) {
	if (!mode || !strcmp (mode, "chain")) {
		*flags = R_FS_OPEN_CHAIN;
		return true;
	}
	if (!strcmp (mode, "contiguous")) {
		*flags = R_FS_OPEN_CONTIGUOUS;
		return true;
	}
	if (!strcmp (mode, "salvage")) {
		*flags = R_FS_OPEN_SALVAGE;
		return true;
	}
	R_LOG_ERROR ("Recovery mode must be chain, contiguous or salvage");
	return false;
}

static const char *mount_walk_status(int status) {
	switch (status) {
	case R_FS_WALK_COMPLETE: return "complete";
	case R_FS_WALK_STOPPED: return "stopped";
	case R_FS_WALK_UNSUPPORTED: return "unsupported";
	case R_FS_WALK_PARTIAL: return "partial";
	}
	return "error";
}

static bool mount_recovery_size(const RFSRange *range, void *user) {
	RInterval *span = user;
	ut64 end;
	if (r_add_overflow_ut64 (range->logical, range->size, &end)) {
		return false;
	}
	// A later extent never fills a gap in the requested fragment.
	if (range->logical <= r_itv_end (*span) && end > r_itv_end (*span)) {
		span->size = end - span->addr;
	}
	return true;
}

static bool mount_recover(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	const bool json = command->name[3] == 'j';
	ut64 id = 0, offset = 0;
	ut32 flags;
	if (!r_cmdctx_num (ctx, 1, core->num, &id) || !mount_recovery_mode (r_cmdctx_arg (ctx, json? 2: 3).a, &flags)) {
		return false;
	}
	bool salvage = flags & R_FS_OPEN_SALVAGE;
	if (!r_cmdctx_num (ctx, json? 3: 4, core->num, &offset) || offset > ST64_MAX || (!json && offset && !salvage)) {
		R_LOG_ERROR ("Invalid member offset");
		return false;
	}
	RFSFile *file = r_fs_open_id (core->fs, r_cmdctx_arg (ctx, 0).a, id, flags | R_FS_OPEN_RECOVER);
	if (!file || (file->type != 'f' && file->type != 'l' && file->type != R_FS_FILE_TYPE_REGULAR)) {
		if (file) {
			r_fs_close (core->fs, file);
			r_fs_file_free (file);
		}
		R_LOG_ERROR ("Cannot open a recoverable file entry");
		return false;
	}
	RInterval span = { .addr = salvage? offset: 0 };
	r_cons_break_push (core->cons, NULL, NULL);
	int status = r_fs_extents (file, mount_recovery_size, &span);
	ut64 available = span.size;
	bool ok;
	if (json) {
		PJ *pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ks (pj, "status", mount_walk_status (status));
		pj_kn (pj, "flags", file->flags);
		pj_kn (pj, "available", available);
		pj_kb (pj, "complete", status == R_FS_WALK_COMPLETE && available == file->size);
		ok = mount_print_page (ctx, file, offset, r_itv_end (span), pj);
	} else {
		ut64 written = UT64_MAX;
		if (available || (status == R_FS_WALK_COMPLETE && !file->size)) {
			written = mount_dump_file (ctx, file, r_cmdctx_arg (ctx, 2).a, span.addr, available);
		}
		ok = salvage? written == available: status == R_FS_WALK_COMPLETE && written == file->size;
		if (!ok) {
			R_LOG_WARN ("Partial recovery: %"PFMT64u" of %"PFMT64u" bytes, flags 0x%x",
				written == UT64_MAX? 0: written, file->size, file->flags);
		}
	}
	r_cons_break_pop (core->cons);
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_get(RCmdContext *ctx) {
	RCore *core = ctx->user;
	ut64 offset = 0, size = 0;
	if (!r_cmdctx_num (ctx, 1, core->num, &offset) || !r_cmdctx_num (ctx, 2, core->num, &size)
			|| offset > ST64_MAX || size > ST64_MAX) {
		R_LOG_ERROR ("Invalid offset or size");
		return false;
	}
	char *filename = mount_path (ctx);
	if (!filename) {
		return false;
	}
	bool ok = false;
	RFSFile *file = r_fs_open (core->fs, filename, false);
	if (!file) {
		// With only a directory path, dump its contents recursively into the current directory.
		ok = r_cmdctx_argc (ctx) == 1 && r_fs_dir_dump (core->fs, filename, "./");
	} else if (offset <= file->size) {
		const char *localfile = r_file_basename (filename);
		size = R_MIN (size? size: file->size, file->size - offset);
		r_cons_break_push (core->cons, NULL, NULL);
		ok = mount_dump_file (ctx, file, localfile, offset, size) == size;
		r_cons_break_pop (core->cons);
	}
	if (file) {
		r_fs_close (core->fs, file);
		r_fs_file_free (file);
	}
	if (!ok) {
		R_LOG_ERROR ("Cannot dump %s", filename);
	}
	free (filename);
	return ok;
}

static bool mount_add(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *args[4];
	r_cmdctx_args (ctx, args, R_ARRAY_SIZE (args));
	const bool reversed = args[1] && *args[0] != '/';
	const char *path = args[reversed? 1: 0];
	const char *type = args[reversed? 0: 1];
	ut64 offset = type? 0: core->addr;
	const char *options = args[3];
	if (args[2]) {
		// Three-argument mounts may omit the offset when passing plugin options.
		const char *error = NULL;
		ut64 value = r_num_math_err (core->num, args[2], &error);
		if (!error && !core->num->dbz) {
			if (value > ST64_MAX) {
				R_LOG_ERROR ("Invalid mount offset");
				return false;
			}
			offset = value;
		} else if (!options && (strchr (args[2], '=') || strchr (args[2], ':'))) {
			options = args[2];
		} else {
			R_LOG_ERROR ("Invalid mount offset; use an explicit offset before plugin options");
			return false;
		}
	}
	return r_fs_mount_with_options (core->fs, type, path, offset, options) != NULL;
}

static bool mount_list(RCmdContext *ctx) {
	if (r_cmdctx_arg (ctx, 0).a) {
		return mount_add (ctx);
	}
	RCore *core = ctx->user;
	RListIter *iter;
	RFSRoot *root;
	const RCmdRow *command = ctx->handler_user;
	const char mode = command->name[1];
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ka (pj, "mountpoints");
	}
	r_list_foreach (core->fs->roots, iter, root) {
		if (pj) {
			pj_o (pj);
			pj_ks (pj, "path", root->path);
			pj_ks (pj, "plugin", root->p->meta.name);
			pj_kn (pj, "offset", root->delta);
			if (root->options) {
				pj_ks (pj, "options", root->options);
			}
			pj_end (pj);
		} else if (mode == '*') {
			char *path = r_str_arg_escape (root->path);
			char *options = root->options? r_str_arg_escape (root->options): NULL;
			r_cons_printf (ctx->cons, "m %s %s 0x%" PFMT64x "%s%s\n",
				path, root->p->meta.name, root->delta,
				options? " ": "", options? options: "");
			free (path);
			free (options);
		} else {
			r_cons_printf (ctx->cons, "%s\t0x%" PFMT64x "\t%s%s%s\n",
				root->p->meta.name, root->delta, root->path,
				root->options? "\t": "", root->options? root->options: "");
		}
	}
	if (pj) {
		RFSPlugin *plug;
		pj_end (pj);
		pj_ka (pj, "plugins");
		r_list_foreach (core->fs->libstore->plugins, iter, plug) {
			pj_o (pj);
			pj_ks (pj, "name", plug->meta.name);
			pj_ks (pj, "description", plug->meta.desc);
			pj_end (pj);
		}
		pj_end (pj);
		pj_end (pj);
		r_cons_println (ctx->cons, pj_string (pj));
		pj_free (pj);
	}
	return true;
}

static bool mount_plugins(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	const char mode = command->name[strlen (command->name) - 1];
	const bool names = !strcmp (command->name, "mLL") || mode == ':';
	PJ *pj = mode == 'j'? r_core_pj_new (core): NULL;
	if (pj) {
		pj_a (pj);
	}
	RListIter *iter;
	RFSPlugin *plug;
	r_list_foreach (core->fs->libstore->plugins, iter, plug) {
		if (pj) {
			pj_o (pj);
			r_lib_meta_pj (pj, &plug->meta);
			pj_end (pj);
		} else if (names) {
			r_cons_println (ctx->cons, plug->meta.name);
		} else {
			r_cons_printf (ctx->cons, "%10s  %s\n", plug->meta.name, plug->meta.desc);
		}
	}
	if (pj) {
		pj_end (pj);
		r_cons_println (ctx->cons, pj_string (pj));
		pj_free (pj);
	}
	return true;
}

static bool mount_umount(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *path = r_cmdctx_arg (ctx, 0).a;
	if (!r_fs_umount (core->fs, path)) {
		R_LOG_ERROR ("Nothing to unmount");
		return false;
	}
	return true;
}

static bool mount_details(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RFSRoot *root = NULL;
	const char *path = r_cmdctx_arg (ctx, 0).a;
	if (path) {
		RFSRoot *candidate;
		RListIter *iter;
		r_list_foreach (core->fs->roots, iter, candidate) {
			if (!strcmp (candidate->path, path)) {
				root = candidate;
				break;
			}
		}
		if (!root) {
			R_LOG_ERROR ("Mountpoint '%s' not found", path);
			return false;
		}
	} else {
		root = r_list_first (core->fs->roots);
		if (!root) {
			R_LOG_ERROR ("No filesystems mounted");
			return false;
		}
	}
	if (!root->p->details) {
		R_LOG_ERROR ("Filesystem does not provide details information");
		return false;
	}
	RStrBuf *sb = r_strbuf_new ("");
	root->p->details (root, sb);
	r_cons_print (ctx->cons, r_strbuf_get (sb));
	r_strbuf_free (sb);
	return true;
}

static bool mount_mkdir(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *arg = r_cmdctx_arg (ctx, 0).a;
	char *path = *arg == '/'? strdup (arg): r_str_newf ("%s/%s", r_config_get (core->config, "fs.cwd"), arg);
	if (!path) {
		return false;
	}
	r_str_trim_path (path);
	bool ok = r_fs_mkdir (core->fs, *path? path: "/");
	free (path);
	if (!ok) {
		R_LOG_ERROR ("Cannot create directory");
	}
	return ok;
}

static bool mount_partitions(RCmdContext *ctx) {
	RCore *core = ctx->user;
	if (!r_cmdctx_arg (ctx, 0).a) {
		int i;
		for (i = 0;; i++) {
			const char *name = r_fs_partition_type_get (i);
			if (!name) {
				break;
			}
			r_cons_println (ctx->cons, name);
		}
		return true;
	}
	ut64 off = 0;
	if (!r_cmdctx_num (ctx, 1, core->num, &off)) {
		return false;
	}
	RList *list = r_fs_partitions (core->fs, r_cmdctx_arg (ctx, 0).a, off);
	if (!list) {
		R_LOG_ERROR ("Cannot read partition");
		return false;
	}
	RListIter *iter;
	RFSPartition *part;
	r_list_foreach (list, iter, part) {
		r_cons_printf (ctx->cons, "%d %02x 0x%010" PFMT64x " 0x%010" PFMT64x "\n",
			part->number, part->type, part->start, part->start + part->length);
	}
	r_list_free (list);
	return true;
}

static void mount_print_paths(RCmdContext *ctx, RList *R_OWNED list, bool escape) {
	RListIter *iter;
	char *path;
	r_list_foreach (list, iter, path) {
		char *escaped = escape? r_str_escape_utf8_keep_printable (path, false, true): NULL;
		r_cons_println (ctx->cons, escaped? escaped: path);
		free (escaped);
	}
	r_list_free (list);
}

typedef struct {
	RCmdContext *ctx;
	PJ *pj;
} MountWalkOutput;

static bool mount_range_cb(const RFSRange *range, void *user) {
	MountWalkOutput *output = user;
	if (r_cons_is_breaked (output->ctx->cons)) {
		return false;
	}
	if (output->pj) {
		pj_o (output->pj);
		pj_kn (output->pj, "logical", range->logical);
		pj_kn (output->pj, "physical", range->physical);
		pj_kn (output->pj, "size", range->size);
		pj_kn (output->pj, "flags", range->flags);
		pj_end (output->pj);
	} else {
		r_cons_printf (output->ctx->cons, "0x%08"PFMT64x" 0x%08"PFMT64x" %"PFMT64u" 0x%x\n",
			range->logical, range->physical, range->size, range->flags);
	}
	return true;
}

static bool mount_version_cb(const RFSVersion *version, void *user) {
	MountWalkOutput *output = user;
	const char *match = mount_version_match (version);
	PJ *pj = output->pj;
	if (!pj) {
		RCons *cons = output->ctx->cons;
		r_cons_printf (cons, "%s %s object=%" PFMT64u " size=%" PFMT64u,
			version->source, match, version->object_id, version->size);
		if (version->id != UT64_MAX) {
			r_cons_printf (cons, " id=0x%" PFMT64x, version->id);
		}
		if (version->transaction != UT64_MAX) {
			r_cons_printf (cons, " transaction=%" PFMT64u, version->transaction);
		}
		if (version->mount_options) {
			r_cons_printf (cons, " %s", version->mount_options);
		}
		r_cons_newline (cons);
		return true;
	}
	pj_o (pj);
	pj_ks (pj, "source", version->source);
	pj_ks (pj, "match", match);
	pj_ks (pj, "filesystem", version->root->p->meta.name);
	pj_ks (pj, "mountpoint", version->root->path);
	pj_kn (pj, "mount_offset", version->root->delta);
	pj_kn (pj, "object_id", version->object_id);
	pj_kn (pj, "size", version->size);
	pj_kn (pj, "flags", version->flags);
	if (version->id != UT64_MAX) {
		pj_kn (pj, "id", version->id);
	}
	if (version->generation != UT64_MAX) {
		pj_kn (pj, "generation", version->generation);
	}
	if (version->transaction != UT64_MAX) {
		pj_kn (pj, "transaction", version->transaction);
	}
	if (version->name) {
		pj_ks (pj, "name", version->name);
	}
	if (version->mount_options) {
		pj_ks (pj, "mount_options", version->mount_options);
	}
	mount_version_ref (pj, &version->ref);
	pj_end (pj);
	return true;
}

typedef struct {
	MountWalkOutput output;
	ut64 index;
	RFSVersionRef ref;
} MountVersionPage;

static bool mount_select_version(const RFSVersion *version, void *user) {
	MountVersionPage *page = user;
	if (page->index) {
		page->index--;
		return true;
	}
	page->ref = version->ref;
	pj_k (page->output.pj, "version");
	mount_version_cb (version, &page->output);
	return false;
}

// Version references must be reopened on the same mount that issued them.
static bool mount_version_page(RCmdContext *ctx) {
	RCore *core = ctx->user;
	ut64 id = UT64_MAX, index = 0, offset = 0;
	if (!r_cmdctx_num (ctx, 1, core->num, &index) || !r_cmdctx_num (ctx, 2, core->num, &offset)
			|| offset > ST64_MAX || (r_cmdctx_argc (ctx) == 4 && (!r_cmdctx_num (ctx, 3, core->num, &id) || id == UT64_MAX))) {
		R_LOG_ERROR ("Invalid version index, offset or entry ID");
		return false;
	}
	char *path = mount_path (ctx);
	if (!path) {
		return false;
	}
	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	pj_kn (pj, "index", index);
	MountVersionPage page = { .output = { ctx, pj }, .index = index };
	const RBreakBind brk = r_cons_break_bind (ctx->cons);
	int status = r_fs_versions (core->fs, path, id, mount_select_version, &page, &brk);
	free (path);
	RFSFile *file = page.ref.mount_id? r_fs_open_version (core->fs, &page.ref): NULL;
	if (!file) {
		R_LOG_ERROR ("Cannot open filesystem version at index %" PFMT64u " (%s)", index, mount_walk_status (status));
		pj_free (pj);
		return false;
	}
	bool ok = mount_print_page (ctx, file, offset, file->size, pj);
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_versions(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	ut64 id = UT64_MAX;
	if (r_cmdctx_argc (ctx) > 1 && (!r_cmdctx_num (ctx, 1, core->num, &id) || id == UT64_MAX)) {
		R_LOG_ERROR ("invalid entry ID");
		return false;
	}
	char *path = mount_path (ctx);
	if (!path) {
		return false;
	}
	const bool json = command->name[3] == 'j';
	MountWalkOutput output = { ctx, json? r_core_pj_new (core): NULL };
	if (json && !output.pj) {
		free (path);
		return false;
	}
	if (output.pj) {
		pj_o (output.pj);
		pj_ka (output.pj, "versions");
	}
	const RBreakBind brk = r_cons_break_bind (ctx->cons);
	int status = r_fs_versions (core->fs, path, id, mount_version_cb, &output, &brk);
	free (path);
	if (output.pj) {
		pj_end (output.pj);
		pj_ks (output.pj, "status", mount_walk_status (status));
		pj_end (output.pj);
		r_cons_println (ctx->cons, pj_string (output.pj));
		pj_free (output.pj);
	} else if (status != R_FS_WALK_COMPLETE) {
		R_LOG_INFO ("filesystem version enumeration is %s", mount_walk_status (status));
	}
	return status >= R_FS_WALK_STOPPED || status == R_FS_WALK_PARTIAL;
}

static bool mount_ranges(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	bool extents = command->name[1] == 'i';
	MountWalkOutput output = { ctx, strchr (command->name, 'j')? r_core_pj_new (core): NULL };
	ut32 flags = R_FS_RANGE_FREE;
	ut64 id = UT64_MAX;
	const char *path = r_cmdctx_arg (ctx, 0).a;
	const char *state = r_cmdctx_arg (ctx, 1).a;
	if (extents) {
		if ((state && !r_cmdctx_num (ctx, 1, core->num, &id))
				|| !mount_recovery_mode (r_cmdctx_arg (ctx, 2).a, &flags)) {
			pj_free (output.pj);
			return false;
		}
	} else if (state) {
		const char *names[] = { "free", "allocated", "orphan", "bad", "unknown", "unwritten", "slack", "all" };
		ut32 masks[] = { R_FS_RANGE_FREE, R_FS_RANGE_ALLOCATED, R_FS_RANGE_ORPHAN, R_FS_RANGE_BAD, R_FS_RANGE_UNKNOWN, R_FS_RANGE_UNWRITTEN, R_FS_RANGE_SLACK, 31 };
		int i;
		for (i = 0; i < R_ARRAY_SIZE (names) && strcmp (state, names[i]); i++) {
		}
		if (i == R_ARRAY_SIZE (names)) {
			R_LOG_ERROR ("Expected free, allocated, orphan, bad, unknown, unwritten, slack or all");
			pj_free (output.pj);
			return false;
		}
		flags = masks[i];
	}
	RFSFile *file = NULL;
	if (extents) {
		file = state? r_fs_open_id (core->fs, path, id, flags | R_FS_OPEN_RECOVER): mount_open_path (ctx);
		if (!file) {
			R_LOG_ERROR ("Cannot open file");
			pj_free (output.pj);
			return false;
		}
	}
	if (output.pj) {
		pj_o (output.pj);
		pj_ka (output.pj, "ranges");
	}
	r_cons_break_push (core->cons, NULL, NULL);
	int status = extents? r_fs_extents (file, mount_range_cb, &output)
		: r_fs_ranges (core->fs, path, flags, mount_range_cb, &output);
	r_cons_break_pop (core->cons);
	if (output.pj) {
		pj_end (output.pj);
		pj_ks (output.pj, "status", mount_walk_status (status));
		if (file) {
			pj_kn (output.pj, "flags", file->flags);
		}
		pj_end (output.pj);
		r_cons_println (ctx->cons, pj_string (output.pj));
		pj_free (output.pj);
	}
	if (file) {
		r_fs_close (core->fs, file);
		r_fs_file_free (file);
	}
	if (status != R_FS_WALK_COMPLETE) {
		R_LOG_ERROR ("Filesystem range enumeration: %s", mount_walk_status (status));
	}
	return status == R_FS_WALK_COMPLETE;
}

static bool mount_info(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *path = r_cmdctx_arg (ctx, 0).a;
	const RCmdRow *command = ctx->handler_user;
	const char mode = command->name[2];
	int argc = r_cmdctx_argc (ctx);
	if (mode == 'x' || (!mode && argc == 1 && (r_str_isnumber (path) || r_str_startswith (path, "0x")))) {
		ut64 off = 0;
		if (!r_cmdctx_num (ctx, argc == 2? 1: 0, core->num, &off)) {
			return false;
		}
		const char *cwd = argc == 2? path: r_config_get (core->config, "fs.cwd");
		int view = mode == 'x'? R_FS_VIEW_DELETED: r_config_get_i (core->config, "fs.view");
		mount_print_paths (ctx, r_fs_find_off (core->fs, cwd, off, view), mode == 'x');
		return true;
	}
	ut64 id = UT64_MAX;
	if (argc == 2 && !r_cmdctx_num (ctx, 1, core->num, &id)) {
		return false;
	}
	RFSFile *file = argc == 2? r_fs_open_id (core->fs, path, id, R_FS_OPEN_CHAIN): mount_open_path (ctx);
	if (!file) {
		R_LOG_ERROR ("Cannot open file");
		return false;
	}
	bool ok = true;
	if (mode == 'j') {
		PJ *pj = r_core_pj_new (core);
		pj_o (pj);
		pj_ks (pj, "name", file->name);
		pj_ks (pj, "type", mount_file_type (file->type));
		pj_kn (pj, "size", file->size);
		if (file->id != UT64_MAX) {
			pj_kn (pj, "id", file->id);
		}
		if (file->off != UT64_MAX) {
			pj_kn (pj, "offset", file->off);
		}
		pj_kn (pj, "flags", file->flags);
		pj_kn (pj, "time", file->time);
		pj_end (pj);
		r_cons_println (ctx->cons, pj_string (pj));
		pj_free (pj);
	} else if (file->off == UT64_MAX) {
		r_cons_printf (ctx->cons, "size %"PFMT64u" offset unknown\n", file->size);
		ok = mode != 's';
		if (!ok) {
			R_LOG_ERROR ("File has no known disk offset");
		}
	} else {
		if (mode == 's') {
			r_core_seek (core, file->off, true);
		}
		r_cons_printf (ctx->cons, "'f file %"PFMT64u" 0x%08"PFMT64x"\n", file->size, file->off);
	}
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_owners(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *path = r_cmdctx_arg (ctx, 0).a;
	ut64 offset = 0;
	if (!r_cmdctx_num (ctx, 1, core->num, &offset) || !r_fs_mountpoint (core->fs, path)) {
		R_LOG_ERROR ("Invalid mountpoint or disk offset");
		return false;
	}
	PJ *pj = r_core_pj_new (core);
	pj_o (pj);
	pj_kn (pj, "offset", offset);
	const int views[] = { R_FS_VIEW_NORMAL, R_FS_VIEW_DELETED };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (views); i++) {
		RList *paths = r_fs_find_off (core->fs, path, offset, views[i]);
		if (!paths) {
			pj_free (pj);
			return false;
		}
		pj_ka (pj, views[i] == R_FS_VIEW_NORMAL? "live": "deleted");
		RListIter *iter;
		const char *name;
		r_list_foreach (paths, iter, name) {
			pj_s (pj, name);
		}
		pj_end (pj);
		r_list_free (paths);
	}
	pj_end (pj);
	r_cons_println (ctx->cons, pj_string (pj));
	pj_free (pj);
	return true;
}

static bool mount_find(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	const char *args[2];
	r_cmdctx_args (ctx, args, R_ARRAY_SIZE (args));
	ut64 offset = 0;
	const bool by_name = command->name[2] == 'n';
	if (!by_name && !r_cmdctx_num (ctx, 1, core->num, &offset)) {
		return false;
	}
	RList *list = by_name? r_fs_find_name (core->fs, args[0], args[1], r_config_get_i (core->config, "fs.view"))
		: r_fs_find_off (core->fs, args[0], offset, r_config_get_i (core->config, "fs.view"));
	mount_print_paths (ctx, list, false);
	return true;
}

static bool mount_open(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RFSFile *file = mount_read_file (core, r_cmdctx_arg (ctx, 0).a);
	if (!file) {
		return false;
	}
	bool ok = false;
	if (file->size > 0) {
		char *uri = r_str_newf ("malloc://%"PFMT64u, file->size);
		RIODesc *fd = r_io_open (core->io, uri, R_PERM_RW, 0);
		free (uri);
		if (fd) {
			if (r_io_desc_write (fd, file->data, file->size) == file->size) {
				// Load and raise the new binfile so its config and seek become active.
				r_core_cmdf (core, "oba 0;obo %d", fd->fd);
				ok = true;
			} else {
				r_io_desc_close (fd);
			}
		}
	}
	if (!ok) {
		R_LOG_ERROR ("Cannot open %s into malloc://", r_cmdctx_arg (ctx, 0).a);
	}
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_write(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const RCmdRow *command = ctx->handler_user;
	const bool from_file = !strcmp (command->name, "mwf");
	const char *path = r_cmdctx_arg (ctx, from_file? 1: 0).a;
	char *buffer = NULL;
	RStrs arg = r_cmdctx_arg (ctx, 1);
	const char *data = arg.a? arg.a: "";
	size_t size = r_strs_len (arg);
	if (from_file) {
		data = buffer = r_file_slurp (r_cmdctx_arg (ctx, 0).a, &size);
		if (!buffer) {
			R_LOG_ERROR ("Cannot read %s", r_cmdctx_arg (ctx, 0).a);
			return false;
		}
	}
	bool ok = false;
	if (size <= INT_MAX) {
		RFSFile *file = r_fs_open (core->fs, path, true);
		if (file) {
			ok = r_fs_write (core->fs, file, 0, (const ut8 *)data, size) == size;
			r_fs_close (core->fs, file);
			r_fs_file_free (file);
		}
	}
	free (buffer);
	if (!ok) {
		R_LOG_ERROR ("Cannot write");
	}
	return ok;
}

static bool mount_yank(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RFSFile *file = mount_read_file (core, r_cmdctx_arg (ctx, 0).a);
	if (!file) {
		return false;
	}
	bool ok = r_core_yank_set (core, 0, file->data, file->size);
	if (!ok) {
		R_LOG_ERROR ("Cannot yank %s", r_cmdctx_arg (ctx, 0).a);
	}
	r_fs_close (core->fs, file);
	r_fs_file_free (file);
	return ok;
}

static bool mount_shell(RCmdContext *ctx) {
	RCore *core = ctx->user;
	if (!r_config_get_b (core->config, "scr.interactive")) {
		R_LOG_ERROR ("mount shell requires scr.interactive");
		return false;
	}
	if (core->http_up) {
		return true;
	}
	r_cons_set_raw (ctx->cons, false);
	free (core->rfs->cwd);
	core->rfs->cons = ctx->cons;
	core->rfs->cwd = strdup (r_config_get (core->config, "fs.cwd"));
	core->rfs->set_prompt = r_line_set_prompt;
	core->rfs->readline = r_line_readline;
	core->rfs->hist_add = r_line_hist_add;
	core->autocomplete_type = AUTOCOMPLETE_MS;
	r_core_autocomplete_reload (core);
	const char *path = r_cmdctx_arg (ctx, 0).a;
	r_fs_shell (core->rfs, core->fs, path? path: "");
	core->autocomplete_type = AUTOCOMPLETE_DEFAULT;
	r_core_autocomplete_reload (core);
	r_config_set (core->config, "fs.cwd", core->rfs->cwd);
	return true;
}

static bool mount_command_help(RCmdContext *ctx) {
	RCore *core = ctx->user;
	const char *cwd = r_config_get (core->config, "fs.cwd");
	if (!r_fs_cmd_at (core->fs, cwd, "?")) {
		r_cons_cmd_help (ctx->cons, help_msg_mcolon);
	}
	return true;
}

static bool mount_command(RCmdContext *ctx) {
	RCore *core = ctx->user;
	RStrs input = r_strs_from (ctx->subcmd.b);
	r_strs_trim (&input);
	if (r_strs_empty (input) || r_strs_equals_str (input, "l")) {
		return mount_plugins (ctx);
	}
	if (r_strs_equals_str (input, "?")) {
		return mount_command_help (ctx);
	}
	r_cons_break_push (ctx->cons, NULL, NULL);
	const char *cwd = r_config_get (core->config, "fs.cwd");
	bool handled = r_fs_cmd_at (core->fs, cwd, input.a) || r_fs_cmd (core->fs, input.a);
	r_cons_break_pop (ctx->cons);
	return handled;
}

static bool mount_help_mf(RCmdContext *ctx) {
	r_cons_cmd_help (ctx->cons, help_msg_mf);
	return true;
}

static bool mount_mmc_missing(RCmdContext *ctx) {
	R_LOG_ERROR ("The mmc core plugin is not compiled in or loaded");
	return false;
}

static bool r_core_cmd_mount_init(RCmd *cmd) {
	static const RCmdRow rows[] = {
		{ "m", mount_list, " [mountpoint] [fstype] [offset] [options]", help_msg_m, 0, 4 },
		{ "m*", mount_list, "", NULL, 0, 0 },
		{ "m-", mount_umount, " [mountpoint]", NULL, 1, 1, R_CMD_ARGS_ATTACHED },
		{ "m:", mount_command, "[plugin-command]", help_msg_mcolon, 0, 0, R_CMD_ARGS_ATTACHED | R_CMD_ARGS_VERBATIM },
		{ "m:?", mount_command_help, "", help_msg_mcolon, 0, 0 },
		{ "mL", mount_plugins, "", help_msg_mL, 0, 0 },
		{ "mLL", mount_plugins, "", help_msg_mL, 0, 0 },
		{ "mLj", mount_plugins, "", help_msg_mL, 0, 0 },
		{ "mc", mount_cat, " [filename]", help_msg_mc, 1, 1 },
		{ "mcj", mount_cat_json, " [filename] [offset]", help_msg_mc, 1, 2 },
		{ "mcvj", mount_version_page, " /path index [offset [id]]", help_msg_mc, 2, 4 },
		{ "md", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "md+", mount_mkdir, " /path", help_msg_md, 1, 1 },
		{ "mdd", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mddq", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mddx", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mddxq", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mdj", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mdq", mount_ls, " [path]", help_msg_md, 0, 1 },
		{ "mdt", mount_tree, " [path] [depth]", help_msg_md, 0, 2 },
		{ "mdx", mount_ls, " [path] [directory-id]", help_msg_mdx, 0, 2 },
		{ "mdxj", mount_ls, " [path] [directory-id]", help_msg_mdx, 0, 2 },
		{ "mdxq", mount_ls, " [path] [directory-id]", help_msg_mdx, 0, 2 },
		{ "mdxr", mount_deleted_recursive, " /path [depth]", help_msg_mdx, 1, 2 },
		{ "mdxrj", mount_deleted_recursive, " /path [depth]", help_msg_mdx, 1, 2 },
		{ "mdxv", mount_ls, " [path] [directory-id]", help_msg_mdxv, 0, 2 },
		{ "mdxvj", mount_ls, " [path] [directory-id]", help_msg_mdxv, 0, 2 },
		{ "mf", mount_help_mf, "[no] [path] [name|offset]", help_msg_mf, 0, 0 },
		{ "mfn", mount_find, " [path] [pattern]", help_msg_mf, 2, 2 },
		{ "mfo", mount_find, " [path] [offset]", help_msg_mf, 2, 2 },
		{ "mfoj", mount_owners, " /mount offset", help_msg_mf, 2, 2 },
		{ "mfu", mount_ranges, " /mount [free|allocated|orphan|bad|unknown|unwritten|slack|all]", help_msg_mf, 1, 2 },
		{ "mfuj", mount_ranges, " /mount [free|allocated|orphan|bad|unknown|unwritten|slack|all]", help_msg_mf, 1, 2 },
		{ "mg", mount_get, " [filename] [offset [size]]", help_msg_mg, 1, 3 },
		{ "mgv", mount_get_version, " version:ref output|-", help_msg_mg, 2, 2 },
		{ "mgx", mount_recover, " /mount id output|- [mode [offset]]", help_msg_mg, 3, 5 },
		{ "mgxj", mount_recover, " /mount id [chain|contiguous|salvage [offset]]", help_msg_mg, 2, 4 },
		{ "mi", mount_info, " [path|offset] [entry-id]", help_msg_mi, 1, 2 },
		{ "mie", mount_ranges, " [path | /mount entry-id [chain|contiguous|salvage] | version:ref]", help_msg_mi, 1, 3 },
		{ "miej", mount_ranges, " [path | /mount entry-id [chain|contiguous|salvage] | version:ref]", help_msg_mi, 1, 3 },
		{ "mij", mount_info, " [path | /mount entry-id | version:ref]", help_msg_mi, 1, 2 },
		{ "mis", mount_info, " [path]", help_msg_mi, 1, 1 },
		{ "miv", mount_versions, " /path | /mount entry-id", help_msg_miv, 1, 2 },
		{ "mivj", mount_versions, " /path | /mount entry-id", help_msg_miv, 1, 2 },
		{ "mix", mount_info, " [mountpoint] offset", help_msg_mi, 1, 2 },
		{ "mj", mount_list, "", NULL, 0, 0 },
		{ "mmc", mount_mmc_missing, "", NULL, 0, UT8_MAX },
		{ "mn", mount_details, " [mountpoint]", NULL, 0, 1 },
		{ "mo", mount_open, " [path]", NULL, 1, 1 },
		{ "mp", mount_partitions, " [type] [offset]", help_msg_mp, 0, 2 },
		{ "ms", mount_shell, " [path]", NULL, 0, 1 },
		{ "mw", mount_write, " [file] [data]", help_msg_mw, 1, 2 },
		{ "mwf", mount_write, " [diskfile] [r2filepath]", help_msg_mw, 2, 2 },
		{ "my", mount_yank, " [file]", NULL, 1, 1 },
	};
	static const RCmdTable table = { help_msg_m, rows, R_ARRAY_SIZE (rows) };
	return r_cmd_register_table (cmd, "m", &table);
}

#endif
