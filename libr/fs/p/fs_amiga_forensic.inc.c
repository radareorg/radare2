/* SPDX-License-Identifier: MIT */

static bool load_bitmap(AmigaFS *fs, AmigaIndex *index) {
	ut8 table[AMIGA_MAX_BLOCK], page[AMIGA_MAX_BLOCK];
	if (!read_header (fs, fs->root_block, table) || r_read_be32 (table + fs->block_size - 200) != UT32_MAX) {
		return false;
	}
	// The first bit covers block 2. Each bitmap page starts with its checksum.
	size_t left;
	if (r_mul_overflow_size_t (((ut64)fs->blocks - 2 + 31) / 32, 4, &left)) {
		return false;
	}
	index->bitmap = malloc (left);
	if (!index->bitmap) {
		return false;
	}
	ut8 *out = index->bitmap;
	const ut8 *ptr = table + fs->block_size - 196;
	ut32 count = 25;
	while (left) {
		if (!count) {
			ut32 ext = r_read_be32 (ptr);
			if (!read_block (fs, ext, table) || !r_bitset_set (index->used, ext)) {
				return false;
			}
			ptr = table;
			count = fs->block_size / 4 - 1;
		}
		ut32 block = r_read_be32 (ptr);
		if (!read_block (fs, block, page) || !r_bitset_set (index->used, block) || !checksum (fs, page)) {
			return false;
		}
		size_t len = R_MIN (left, fs->block_size - 4);
		memcpy (out, page + 4, len);
		out += len;
		left -= len;
		ptr += 4;
		count--;
	}
	return true;
}

static bool index_directory(AmigaFS *fs, AmigaIndex *index, ut32 id) {
	ut32 *dir = AmigaBlocks_emplace_back (&index->dirs);
	if (!dir) {
		return false;
	}
	*dir = id;
	if (fs->dos == 4 || fs->dos == 5) {
		ut8 buf[AMIGA_MAX_BLOCK];
		if (!read_header (fs, id, buf)) {
			return false;
		}
		ut32 cache = r_read_be32 (buf + fs->block_size - 8);
		while (cache) {
			if (!r_bitset_set (index->used, cache) || !read_block (fs, cache, buf)
					|| r_read_be32 (buf) != 33 || r_read_be32 (buf + 4) != cache
					|| r_read_be32 (buf + 8) != id || !checksum (fs, buf)) {
				return false;
			}
			cache = r_read_be32 (buf + 16);
		}
	}
	return true;
}

static bool index_entry(AmigaFS *fs, const AmigaEntry *entry, void *user) {
	AmigaIndex *index = user;
	if (r_bitset_test (index->live, entry->id)) {
		return true;
	}
	if (!r_bitset_set (index->live, entry->id)) {
		return false;
	}
	if (entry->comment) {
		ut8 buf[AMIGA_MAX_BLOCK];
		ut32 comment = entry->comment;
		if (!r_bitset_set (index->used, comment) || !read_block (fs, comment, buf)
				|| r_read_be32 (buf) != 64 || r_read_be32 (buf + 4) != comment
				|| r_read_be32 (buf + 8) != entry->id || !checksum (fs, buf)) {
			return false;
		}
	}
	if (entry->target) {
		AmigaEntry target;
		return r_bitset_set (index->used, entry->id) && read_entry (fs, entry->target, &target)
			&& target.type == (entry->type == AMIGA_LINKDIR? AMIGA_DIR: AMIGA_FILE)
			&& index_entry (fs, &target, index);
	}
	if (entry->type != AMIGA_FILE || !entry->size) {
		return r_bitset_set (index->used, entry->id)
			&& (entry->type != AMIGA_DIR || index_directory (fs, index, entry->id));
	}
	AmigaFile handle = { .entry = *entry };
	ut32 last = 0;
	bool ok = map_blocks (fs, &handle, index->used, NULL, &last);
	if (ok && index->bitmap && entry->size % (fs->block_size - fs->skip)) {
		AmigaTail *tail = AmigaTails_emplace_back (&index->tails);
		if (!tail) {
			return false;
		}
		*tail = (AmigaTail) { last, entry->id, entry->size };
	}
	return ok;
}

static void free_index(void *ptr) {
	AmigaIndex *index = ptr;
	if (index) {
		r_bitset_free (index->used);
		r_bitset_free (index->live);
		AmigaBlocks_fini (&index->dirs);
		AmigaTails_fini (&index->tails);
		ht_up_free (index->children);
		r_list_free (index->deleted);
		free (index->bitmap);
		free (index);
	}
}

static void release_index(AmigaFS *fs, AmigaIndex *index) {
	if (index != fs->root->cache) {
		free_index (index);
	}
}

static AmigaIndex *get_index(AmigaFS *fs, const RBreakBind *brk) {
	RFSRoot *root = fs->root;
	if (root->batch && root->cache) {
		return root->cache;
	}
	AmigaIndex *index = R_NEW0 (AmigaIndex);
	index->used = r_bitset_new ();
	index->live = r_bitset_new ();
	if (!index->used || !index->live || !r_bitset_set (index->used, fs->root_block)) {
		free_index (index);
		return NULL;
	}
	if (!load_bitmap (fs, index)) {
		R_FREE (index->bitmap);
	}
	index->complete = index_directory (fs, index, fs->root_block);
	size_t i;
	for (i = 0; i < AmigaBlocks_length (&index->dirs); i++) {
		ut32 id = *AmigaBlocks_at (&index->dirs, i);
		if (r_break_check (brk)) {
			free_index (index);
			return NULL;
		}
		if (!walk_dir (fs, id, NULL, NULL, index_entry, index)) {
			index->complete = false;
		}
	}
	if (root->batch) {
		root->cache = index;
		root->cache_free = free_index;
	}
	return index;
}

static int walk_ranges(AmigaFS *fs, AmigaIndex *index, ut32 flags, RFSRangeCb cb, void *user) {
	bool complete = index->complete && index->bitmap;
	if (flags & R_FS_RANGE_SLACK) {
		ut8 buf[AMIGA_MAX_BLOCK];
		ut32 payload = fs->block_size - fs->skip;
		AmigaTail *tail;
		R_VEC_FOREACH (&index->tails, tail) {
			if (is_free (index, tail->block)) {
				complete = false;
				continue;
			}
			ut32 used = tail->size % payload;
			if (fs->skip && (!ofs_data (fs, tail->block, tail->header, tail->size / payload + 1, used, buf)
					|| r_read_be32 (buf + 16))) {
				complete = false;
				continue;
			}
			ut64 off = block_offset (fs, tail->block) + fs->skip + used;
			RFSRange range = { off - fs->root->delta, off, payload - used, R_FS_RANGE_ALLOCATED | R_FS_RANGE_SLACK };
			if (!cb (&range, user)) {
				return R_FS_WALK_STOPPED;
			}
		}
		if (flags == R_FS_RANGE_SLACK) {
			return complete? R_FS_WALK_COMPLETE: R_FS_WALK_PARTIAL;
		}
	}
	RFSRange run = {0};
	ut32 block;
	for (block = 0; block < fs->blocks; block++) {
		ut32 state = R_FS_RANGE_ALLOCATED;
		if (block >= 2) {
			if (!index->bitmap) {
				state = R_FS_RANGE_UNKNOWN;
			} else if (is_free (index, block)) {
				state = r_bitset_test (index->used, block)? R_FS_RANGE_UNKNOWN: R_FS_RANGE_FREE;
			} else if ((flags & R_FS_RANGE_ORPHAN) && index->complete && !r_bitset_test (index->used, block)) {
				state |= R_FS_RANGE_ORPHAN;
			}
		}
		if (run.size && run.flags != state) {
			if (!cb (&run, user)) {
				return R_FS_WALK_STOPPED;
			}
			run.size = 0;
		}
		if (flags & state) {
			if (!run.size) {
				run.logical = (ut64)block * fs->block_size;
				run.physical = fs->root->delta + run.logical;
				run.flags = state;
			}
			run.size += fs->block_size;
		}
	}
	if (run.size && !cb (&run, user)) {
		return R_FS_WALK_STOPPED;
	}
	// Without a bitmap the entire block area is explicitly covered by the unknown range.
	if (!index->bitmap && flags == R_FS_RANGE_UNKNOWN) {
		return R_FS_WALK_COMPLETE;
	}
	return complete? R_FS_WALK_COMPLETE: R_FS_WALK_PARTIAL;
}

R_IPI int amiga_ranges(RFSRoot *root, ut32 flags, RFSRangeCb cb, void *user) {
	ut32 states = R_FS_RANGE_FREE | R_FS_RANGE_ALLOCATED | R_FS_RANGE_ORPHAN
		| R_FS_RANGE_BAD | R_FS_RANGE_UNKNOWN | R_FS_RANGE_SLACK;
	if (!flags || (flags & ~states)) {
		return R_FS_WALK_UNSUPPORTED;
	}
	AmigaFS *fs = root->ptr;
	AmigaIndex *index = get_index (fs, NULL);
	int status = index? walk_ranges (fs, index, flags, cb, user): R_FS_WALK_ERROR;
	release_index (fs, index);
	return status;
}

static void free_children(HtUPKv *kv) {
	r_list_free (kv->value);
}

#define AMIGA_DETACHED 0x100000000ULL

static bool add_deleted_child(AmigaIndex *index, ut64 parent, AmigaEntry *entry) {
	RList *children = ht_up_find (index->children, parent, NULL);
	if (!children) {
		children = r_list_new ();
		if (!children || !ht_up_insert (index->children, parent, children)) {
			r_list_free (children);
			return false;
		}
	}
	return r_list_append (children, entry) != NULL;
}

static ut32 evidence_flags(AmigaView source) {
	if (source == AMIGA_DELETED) {
		return R_FS_FILE_DELETED | R_FS_FILE_HEURISTIC;
	}
	return source == AMIGA_ORPHAN? R_FS_FILE_HEURISTIC: 0;
}

typedef struct {
	AmigaFS *fs;
	AmigaIndex *index;
	AmigaPieces pieces;
} AmigaDeletedScan;

static bool remember_deleted(void *user, const AmigaEntry *entry) {
	AmigaIndex *index = user;
	AmigaEntry *copy = R_NEW (AmigaEntry);
	*copy = *entry;
	if (!r_list_append (index->deleted, copy)) {
		free (copy);
		return false;
	}
	return true;
}

static bool deleted_block(void *user, ut32 block, const ut8 *buf) {
	AmigaDeletedScan *scan = user;
	AmigaFS *fs = scan->fs;
	AmigaEntry entry;
	if (r_read_be32 (buf) == AMIGA_HEADER && r_read_be32 (buf + 4) == block
			&& checksum (fs, buf) && parse_entry (fs, block, buf, &entry) && !entry.target) {
		return remember_deleted (scan->index, &entry);
	}
	return collect_piece (fs, &scan->pieces, block, buf);
}

static bool scan_deleted(AmigaFS *fs, AmigaIndex *index, const RBreakBind *brk) {
	if (index->deleted) {
		return true;
	}
	if (!index->bitmap || !index->complete) {
		return false;
	}
	index->children = ht_up_new (NULL, free_children, NULL);
	index->deleted = r_list_newf (free);
	RBitset *dirs = r_bitset_new ();
	AmigaDeletedScan scan = { .fs = fs, .index = index };
	bool ok = false;
	if (!index->children || !index->deleted || !dirs) {
		goto done;
	}
	ut32 *dir;
	R_VEC_FOREACH (&index->dirs, dir) {
		if (!r_bitset_set (dirs, *dir)) {
			goto done;
		}
	}
	if (!scan_volume (fs, index, brk, deleted_block, &scan)
			|| !group_pieces (fs, index, &scan.pieces, remember_deleted, index, brk)) {
		goto done;
	}
	// A retained parent directory may occur later on disk than its children.
	RListIter *iter;
	AmigaEntry *entry;
	r_list_foreach (index->deleted, iter, entry) {
		if (entry->type == AMIGA_DIR && !r_bitset_set (dirs, entry->id)) {
			goto done;
		}
	}
	r_list_foreach (index->deleted, iter, entry) {
		ut64 parent = r_bitset_test (dirs, entry->parent)? entry->parent: AMIGA_DETACHED;
		if (!add_deleted_child (index, parent, entry)) {
			goto done;
		}
	}
	ok = true;
done:
	r_bitset_free (dirs);
	AmigaPieces_fini (&scan.pieces);
	if (!ok) {
		ht_up_free (index->children);
		index->children = NULL;
		r_list_free (index->deleted);
		index->deleted = NULL;
	}
	return ok;
}

static bool entry_by_id(AmigaFS *fs, AmigaIndex *index, ut64 id, AmigaEntry *entry, AmigaView *view) {
	ut32 block = (ut32)id;
	if (id > UT32_MAX) {
		ut8 buf[AMIGA_MAX_BLOCK];
		AmigaPiece piece;
		if (!read_block (fs, block, buf) || !parse_piece (fs, block, buf, &piece)) {
			return false;
		}
		*entry = piece_entry (&piece);
		if (id != entry->carved) {
			return false;
		}
		entry->checksum = r_read_be32 (buf + 20);
	} else if (!read_entry (fs, block, entry)) {
		return false;
	} else if (r_bitset_test (index->live, block)) {
		*view = AMIGA_LIVE;
		return resolve_link (fs, entry);
	}
	*view = is_free (index, block)? AMIGA_DELETED: AMIGA_ORPHAN;
	return !entry->target && (*view == AMIGA_DELETED || entry->type == AMIGA_FILE)
		&& recoverable (index, block, *view);
}

R_IPI RList *amiga_dir(RFSRoot *root, const char *path, ut64 id, int view) {
	AmigaFS *fs = root->ptr;
	AmigaView source = AMIGA_LIVE;
	bool all = !id && (view & R_FS_VIEW_DELETED);
	AmigaIndex *index = NULL;
	RList *list = NULL;
	if (id != UT64_MAX || (view & R_FS_VIEW_DELETED)) {
		index = get_index (fs, NULL);
		if (!index) {
			return NULL;
		}
	}
	ut64 parent = fs->root_block;
	if (id == AMIGA_DETACHED) {
		parent = id;
		source = AMIGA_DELETED;
	} else if (!all && id != fs->root_block) {
		AmigaEntry dir;
		if (!(id == UT64_MAX? lookup (fs, path, &dir): entry_by_id (fs, index, id, &dir, &source)) || !directory (&dir)) {
			goto done;
		}
		parent = dir.target? dir.target: dir.id;
	}
	list = r_list_newf ((RListFree)r_fs_file_free);
	if (!list) {
		goto done;
	}
	if (source == AMIGA_LIVE && (view & R_FS_VIEW_NORMAL) && !walk_dir (fs, parent, NULL, NULL, list_entry, list)) {
		R_LOG_WARN ("Incomplete AmigaDOS directory listing");
	}
	if (view & R_FS_VIEW_DELETED) {
		if (!scan_deleted (fs, index, NULL)) {
			R_LOG_WARN ("Incomplete AmigaDOS allocation or ownership information");
			goto done;
		}
		RList *entries = all? index->deleted: ht_up_find (index->children, parent, NULL);
		RListIter *iter;
		AmigaEntry *entry;
		r_list_foreach (entries, iter, entry) {
			RFSFile *file = entry_file (fs, entry);
			file->flags = R_FS_FILE_DELETED | R_FS_FILE_HEURISTIC;
			if (entry->carved && (entry->sequence != 1 || entry->next)) {
				file->flags |= R_FS_FILE_PARTIAL;
			}
			if (!r_list_append (list, file)) {
				r_fs_file_free (file);
				break;
			}
		}
		if (!all && parent == fs->root_block && ht_up_find (index->children, AMIGA_DETACHED, NULL)) {
			RFSFile *file = r_fs_file_new (root, "[detached]");
			file->type = 'd';
			file->id = AMIGA_DETACHED;
			file->flags = R_FS_FILE_DELETED | R_FS_FILE_HEURISTIC;
			if (!r_list_append (list, file)) {
				r_fs_file_free (file);
			}
		}
	}
done:
	release_index (fs, index);
	return list;
}

R_IPI RFSFile *amiga_open_id(RFSRoot *root, ut64 id, ut32 flags) {
	if (flags & ~(R_FS_OPEN_RECOVER | R_FS_OPEN_CONTIGUOUS | R_FS_OPEN_SALVAGE)) {
		return NULL;
	}
	AmigaFS *fs = root->ptr;
	AmigaIndex *index = get_index (fs, NULL);
	AmigaEntry entry;
	RFSFile *file = NULL;
	AmigaView source;
	if (index && entry_by_id (fs, index, id, &entry, &source)
			&& (!(flags & R_FS_OPEN_CONTIGUOUS) || (source == AMIGA_DELETED && !entry.carved && entry.type == AMIGA_FILE))) {
		file = open_entry (fs, &entry);
		if (source != AMIGA_LIVE) {
			AmigaFile *handle = file->ptr;
			handle->mode = flags;
			handle->view = source;
			file->flags = evidence_flags (source);
			prepare_file (file, index);
		}
	}
	release_index (fs, index);
	return file;
}

static bool emit_version(RFSRoot *root, const AmigaEntry *entry, AmigaView source, RFSVersionMatch match, RFSVersionCb cb, void *user) {
	ut64 id = entry->carved? entry->carved: entry->id;
	RFSVersion version = {
		.root = root,
		.source = entry->carved? "carved": source == AMIGA_ORPHAN? "orphan": source == AMIGA_DELETED? "catalog": "current",
		.name = entry->name,
		.id = id,
		.object_id = entry->target? entry->target: entry->id,
		.generation = UT64_MAX,
		.transaction = UT64_MAX,
		.size = entry->size,
		.flags = evidence_flags (source) | (entry->carved && (entry->sequence != 1 || entry->next)? R_FS_FILE_PARTIAL: 0),
		.match = match,
		.ref = { .mount_id = root->mount_id, .id = id, .view = source, .record = entry->checksum },
	};
	return cb (&version, user);
}

R_IPI int amiga_versions(RFSRoot *root, const char *path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *brk) {
	AmigaFS *fs = root->ptr;
	AmigaEntry entry;
	AmigaIndex *index = NULL;
	AmigaView source = AMIGA_LIVE;
	ut32 parent;
	const char *name;
	int status = R_FS_WALK_ERROR;
	if (!path && id > UT32_MAX) {
		RFSFile *file = amiga_open_id (root, id, R_FS_OPEN_RECOVER);
		if (!file) {
			return R_FS_WALK_ERROR;
		}
		AmigaFile *handle = file->ptr;
		bool ok = emit_version (root, &handle->entry, handle->view, R_FS_VERSION_MATCH_IDENTITY, cb, user);
		amiga_close (file);
		r_fs_file_free (file);
		return ok? R_FS_WALK_COMPLETE: R_FS_WALK_STOPPED;
	}
	if (!path) {
		index = get_index (fs, brk);
		if (!index || !entry_by_id (fs, index, id, &entry, &source)) {
			goto done;
		}
	} else if (!lookup (fs, path, &entry)) {
		const char *slash = strrchr (path, '/');
		if (!slash || !slash[1] || slash - path > INT_MAX) {
			return R_FS_WALK_ERROR;
		}
		char *base = r_str_ndup (path, slash - path);
		bool ok = base && lookup (fs, base, &entry) && directory (&entry);
		free (base);
		if (!ok) {
			return R_FS_WALK_ERROR;
		}
		parent = entry.target? entry.target: entry.id;
		name = slash + 1;
		id = UT64_MAX;
		goto retained;
	}
	if (directory (&entry)) {
		goto done;
	}
	if (!emit_version (root, &entry, source, R_FS_VERSION_MATCH_IDENTITY, cb, user)) {
		status = R_FS_WALK_STOPPED;
		goto done;
	}
	id = entry.id;
	parent = entry.parent;
	name = entry.name;
retained:
	if (!index) {
		index = get_index (fs, brk);
	}
	if (!index || !scan_deleted (fs, index, brk)) {
		status = R_FS_WALK_PARTIAL;
		goto done;
	}
	ut8 key[AMIGA_MAX_NAME + 1];
	if (!name_key (fs, name, key, NULL)) {
		goto done;
	}
	RList *entries = ht_up_find (index->children, parent, NULL);
	RListIter *iter;
	AmigaEntry *candidate;
	status = R_FS_WALK_COMPLETE;
	r_list_foreach (entries, iter, candidate) {
		ut8 other[AMIGA_MAX_NAME + 1];
		if (r_break_check (brk)) {
			break;
		}
		if (candidate->id != id && !directory (candidate) && name_key (fs, candidate->name, other, NULL)
				&& !strcmp ((char *)key, (char *)other)
				&& !emit_version (root, candidate, AMIGA_DELETED, R_FS_VERSION_MATCH_PATH, cb, user)) {
			status = R_FS_WALK_STOPPED;
			break;
		}
	}
done:
	release_index (fs, index);
	return r_break_check (brk)? R_FS_WALK_STOPPED: status;
}

R_IPI RFSFile *amiga_open_version(RFSRoot *root, const RFSVersionRef *ref) {
	RFSFile *file = amiga_open_id (root, ref->id, R_FS_OPEN_RECOVER);
	if (file) {
		AmigaFile *handle = file->ptr;
		if (directory (&handle->entry) || ref->view != handle->view
				|| ref->record != handle->entry.checksum || ref->generation || ref->transaction) {
			amiga_close (file);
			r_fs_file_free (file);
			return NULL;
		}
	}
	return file;
}
