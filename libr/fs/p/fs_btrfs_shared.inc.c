/* radare2 - LGPL - Copyright 2026 - pancake */

enum {
	BTRFS_EXTENT_TREE = 2,
	BTRFS_EXTENT_ITEM = 168,
	BTRFS_EXTENT_OWNER_REF = 172,
	BTRFS_EXTENT_DATA_REF = 178,
	BTRFS_SHARED_DATA_REF = 184,
	BTRFS_EXTENT_ITEM_SIZE = 24,
	BTRFS_DATA_REF_SIZE = 28,
	BTRFS_INLINE_REF_SIZE = 9,
};

typedef struct {
	ut64 subvol;
	ut64 inode;
} BtrfsExtentOwner;

R_VEC_TYPE (BtrfsExtentOwners, BtrfsExtentOwner);
R_VEC_TYPE (BtrfsSharedExtents, BtrfsExtent);

typedef struct {
	RFS *fs;
	PJ *json;
	HtSU *seen;
	BtrfsInode seed;
	BtrfsExtentOwners owners;
	BtrfsSharedExtents extents;
	size_t unresolved;
	bool reported;
	RFSFile *file;
} BtrfsShared;

static bool btrfs_shareable(const BtrfsExtent *extent) {
	return !extent->inline_data && !(extent->flags & (R_FS_RANGE_SPARSE | R_FS_RANGE_UNWRITTEN))
		&& !extent->unknown_encoding;
}

static int btrfs_shared_extent_cmp(const BtrfsExtent *a, const BtrfsExtent *b) {
	return (a->address > b->address) - (a->address < b->address);
}

static int btrfs_shared_collect(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsShared *shared = user;
	if (btrfs_history_interrupted (shared->fs)) {
		return R_FS_WALK_STOPPED;
	}
	if (btrfs_shareable (extent)) {
		const BtrfsChunk *chunk = btrfs_map (&fs->chunks, extent->address, extent->stored_size);
		if (!chunk || !(chunk->type & BTRFS_BLOCK_GROUP_DATA)) {
			return R_FS_WALK_ERROR;
		}
		BtrfsExtent *stored = BtrfsSharedExtents_emplace_back (&shared->extents);
		if (!stored) {
			return R_FS_WALK_ERROR;
		}
		*stored = *extent;
	}
	return R_FS_WALK_COMPLETE;
}

static bool btrfs_shared_owner(BtrfsShared *shared, const ut8 *data) {
	BtrfsExtentOwner owner = { r_read_le64 (data), r_read_le64 (data + 8) };
	if (!r_read_le32 (data + 24)) {
		return false;
	}
	if (owner.subvol == shared->seed.subvol && owner.inode == shared->seed.ino) {
		return true;
	}
	if (!btrfs_is_subvolume (owner.subvol)) {
		shared->unresolved++;
		return true;
	}
	char key[34];
	snprintf (key, sizeof (key), "%016" PFMT64x "/%016" PFMT64x, owner.subvol, owner.inode);
	bool found;
	ht_su_find (shared->seen, key, &found);
	if (found) {
		return true;
	}
	if (!ht_su_insert (shared->seen, key, 0)) {
		return false;
	}
	BtrfsExtentOwner *entry = BtrfsExtentOwners_emplace_back (&shared->owners);
	if (!entry) {
		ht_su_delete (shared->seen, key);
		return false;
	}
	*entry = owner;
	return true;
}

static bool btrfs_count_ref(ut64 *remaining, ut32 count) {
	if (!count || count > *remaining) {
		return false;
	}
	*remaining -= count;
	return true;
}

static bool btrfs_shared_inline_refs(BtrfsShared *shared, const ut8 *data, ut32 size, ut64 *remaining) {
	while (size) {
		ut32 length;
		switch (data[0]) {
		case BTRFS_EXTENT_DATA_REF:
			length = 1 + BTRFS_DATA_REF_SIZE;
			if (size < length || !btrfs_count_ref (remaining, r_read_le32 (data + 25))
					|| !btrfs_shared_owner (shared, data + 1)) {
				return false;
			}
			break;
		case BTRFS_SHARED_DATA_REF:
			length = BTRFS_INLINE_REF_SIZE + 4;
			if (size < length || !btrfs_count_ref (remaining, r_read_le32 (data + BTRFS_INLINE_REF_SIZE))) {
				return false;
			}
			shared->unresolved++;
			break;
		case BTRFS_EXTENT_OWNER_REF:
			length = BTRFS_INLINE_REF_SIZE;
			break;
		default: return false;
		}
		if (size < length) {
			return false;
		}
		data += length;
		size -= length;
	}
	return true;
}

static bool btrfs_shared_refs(BtrfsShared *shared, BtrfsPath *path, BtrfsTree tree, const BtrfsExtent *extent) {
	BtrfsItem item;
	BtrfsKey key = { extent->address, BTRFS_EXTENT_ITEM, extent->stored_size };
	if (btrfs_lookup (path, tree, key, &item) != 1 || item.size < BTRFS_EXTENT_ITEM_SIZE
			|| !(r_read_le64 (item.data + 16) & 1)) {
		return false;
	}
	ut64 remaining = r_read_le64 (item.data);
	if (!btrfs_shared_inline_refs (shared, item.data + BTRFS_EXTENT_ITEM_SIZE,
			item.size - BTRFS_EXTENT_ITEM_SIZE, &remaining)) {
		return false;
	}
	path->blocks[0].slot++;
	while (btrfs_peek (path, &item)) {
		if (item.key.objectid != extent->address || item.key.type > BTRFS_SHARED_DATA_REF) {
			return !remaining;
		}
		if (item.key.type == BTRFS_EXTENT_DATA_REF) {
			if (item.size != BTRFS_DATA_REF_SIZE || !btrfs_count_ref (&remaining, r_read_le32 (item.data + 24))
					|| !btrfs_shared_owner (shared, item.data)) {
				return false;
			}
		} else if (item.key.type == BTRFS_SHARED_DATA_REF) {
			if (item.size != 4 || !btrfs_count_ref (&remaining, r_read_le32 (item.data))) {
				return false;
			}
			shared->unresolved++;
		}
		path->blocks[0].slot++;
	}
	return false;
}

static int btrfs_shared_overlap(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsShared *shared = user;
	if (btrfs_history_interrupted (shared->fs)) {
		return R_FS_WALK_STOPPED;
	}
	if (!btrfs_shareable (extent)) {
		return R_FS_WALK_COMPLETE;
	}
	BtrfsExtent key = { .address = extent->address };
	size_t i = BtrfsSharedExtents_lower_bound (&shared->extents, &key, btrfs_shared_extent_cmp);
	size_t count = BtrfsSharedExtents_length (&shared->extents);
	for (; i < count; i++) {
		const BtrfsExtent *seed = BtrfsSharedExtents_at (&shared->extents, i);
		if (seed->address != extent->address) {
			break;
		}
		ut64 start = R_MAX (seed->offset, extent->offset);
		ut64 end = R_MIN (seed->offset + seed->size, extent->offset + extent->size);
		if (start >= end || seed->stored_size != extent->stored_size || seed->compression != extent->compression) {
			continue;
		}
		PJ *json = shared->json;
		if (!shared->reported) {
			const BtrfsFile *file = shared->file->ptr;
			pj_o (json);
			pj_kn (json, "subvolid", file->inode.subvol);
			pj_kn (json, "inode", file->inode.ino);
			pj_kn (json, "inode_generation", file->generation);
			pj_ka (json, "ranges");
			shared->reported = true;
		}
		pj_o (json);
		pj_kn (json, "disk_bytenr", extent->address);
		pj_kn (json, "stored_size", extent->stored_size);
		pj_kn (json, "compression", extent->compression);
		pj_kn (json, "seed_offset", seed->start + (start - seed->offset));
		pj_kn (json, "file_offset", extent->start + (start - extent->offset));
		pj_kn (json, "size", end - start);
		pj_end (json);
	}
	return R_FS_WALK_COMPLETE;
}

static bool btrfs_shared_probe(BtrfsShared *shared, BtrfsPath *path) {
	BtrfsItem item;
	if (btrfs_root_item (path, BTRFS_EXTENT_TREE, &item) != 1) {
		return false;
	}
	BtrfsTree tree = btrfs_root_ref (&item);
	path->owner = BTRFS_EXTENT_TREE;
	BtrfsSharedExtents_sort (&shared->extents, btrfs_shared_extent_cmp);
	const BtrfsExtent *previous = NULL;
	const BtrfsExtent *extent;
	bool complete = true;
	R_VEC_FOREACH (&shared->extents, extent) {
		if (btrfs_history_interrupted (shared->fs)) {
			return false;
		}
		if (!previous || previous->address != extent->address) {
			complete &= btrfs_shared_refs (shared, path, tree, extent);
		} else if (previous->stored_size != extent->stored_size) {
			complete = false;
		}
		previous = extent;
	}
	const BtrfsExtentOwner *owner;
	R_VEC_FOREACH (&shared->owners, owner) {
		if (btrfs_history_interrupted (shared->fs)) {
			return false;
		}
		BtrfsInode inode;
		if (!btrfs_subvolume (path, owner->subvol, &inode)) {
			complete = false;
			continue;
		}
		inode.ino = owner->inode;
		RFSFile *file = btrfs_open_inode (path, inode, "");
		if (!file) {
			complete = false;
			continue;
		}
		BtrfsFile *handle = file->ptr;
		shared->file = file;
		shared->reported = false;
		int status = btrfs_walk_file (file, &handle->path, 0, file->size, btrfs_shared_overlap, shared);
		complete &= status == R_FS_WALK_COMPLETE;
		if (shared->reported) {
			pj_end (shared->json);
			pj_end (shared->json);
		}
		btrfs_close (file);
		r_fs_file_free (file);
	}
	return complete;
}

static void btrfs_shared(BtrfsShared *shared, BtrfsFS *fs, const char *name) {
	BtrfsPath path = { .fs = fs };
	ut8 type;
	bool complete = false;
	shared->seed = fs->top;
	PJ *json = shared->json;
	pj_o (json);
	pj_ka (json, "references");
	if (btrfs_resolve (&path, name, &shared->seed, &type, NULL) == 1 && type == BTRFS_FT_REG) {
		RFSFile *file = btrfs_open_inode (&path, shared->seed, name);
		if (file) {
			BtrfsFile *handle = file->ptr;
			int status = btrfs_walk_file (file, &handle->path, 0, file->size, btrfs_shared_collect, shared);
			shared->seen = ht_su_new0 ();
			bool found = shared->seen && (BtrfsSharedExtents_empty (&shared->extents) || btrfs_shared_probe (shared, &path));
			complete = found && status == R_FS_WALK_COMPLETE;
			btrfs_close (file);
			r_fs_file_free (file);
		}
	}
	pj_end (json);
	pj_kn (json, "unresolved_backrefs", shared->unresolved);
	pj_ks (json, "status", complete && !shared->unresolved? "complete": "partial");
	pj_end (json);
	RConsBind *cons = &shared->fs->csb;
	cons->cb_printf (cons->cons, "%s\n", pj_string (json));
	btrfs_path_fini (&path);
	ht_su_free (shared->seen);
	BtrfsExtentOwners_fini (&shared->owners);
	BtrfsSharedExtents_fini (&shared->extents);
}
