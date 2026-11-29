/* radare2 - LGPL - Copyright 2026 - pancake */

#include <sdb/ht_su.h>

typedef struct {
	size_t parent;
	size_t weight;
} BtrfsLineageNode;

R_VEC_TYPE (BtrfsLineage, BtrfsLineageNode);

typedef struct {
	ut64 id;
	size_t uuid;
} BtrfsHistoryVolume;

R_VEC_TYPE (BtrfsHistoryVolumes, BtrfsHistoryVolume);

typedef struct {
	RFS *fs;
	PJ *json;
	RFSVersionCb cb;
	void *user;
	const RBreakBind *brk;
	const char *relative;
	ut64 inode;
	ut64 generation;
	bool stopped;
	bool unreadable_backup[BTRFS_BACKUP_COUNT];
} BtrfsHistory;

static bool btrfs_history_interrupted(RFS *fs) {
	RConsBind *cons = &fs->csb;
	return cons->is_breaked && cons->is_breaked (cons->cons);
}

static bool btrfs_history_cancelled(const BtrfsHistory *history) {
	return history->stopped || r_break_check (history->brk)
		|| (history->fs && btrfs_history_interrupted (history->fs));
}

static bool btrfs_uuid_set(const ut8 *uuid) {
	static const ut8 empty[16] = {0};
	return memcmp (uuid, empty, sizeof (empty)) != 0;
}

static bool btrfs_volume_uuids(const BtrfsItem *item, const ut8 **uuid, const ut8 **parent) {
	if (item->size < 279 || r_read_le64 (item->data + 160) != r_read_le64 (item->data + 239)) {
		return false;
	}
	*uuid = item->data + 247;
	*parent = item->data + 263;
	return btrfs_uuid_set (*uuid);
}

static size_t btrfs_lineage_add(BtrfsLineage *lineage, HtSU *uuids, const ut8 *uuid) {
	char key[33];
	r_hex_bin2str (uuid, 16, key);
	bool found;
	size_t index = ht_su_find (uuids, key, &found);
	if (found) {
		return index;
	}
	index = BtrfsLineage_length (lineage);
	if (!ht_su_insert (uuids, key, index)) {
		return SZT_MAX;
	}
	BtrfsLineageNode *node = BtrfsLineage_emplace_back (lineage);
	if (!node) {
		ht_su_delete (uuids, key);
		return SZT_MAX;
	}
	*node = (BtrfsLineageNode){ index, 1 };
	return index;
}

static size_t btrfs_lineage_find(BtrfsLineage *lineage, size_t index) {
	BtrfsLineageNode *node = BtrfsLineage_at (lineage, index);
	while (node->parent != index) {
		node->parent = BtrfsLineage_at (lineage, node->parent)->parent;
		index = node->parent;
		node = BtrfsLineage_at (lineage, index);
	}
	return index;
}

static void btrfs_lineage_join(BtrfsLineage *lineage, size_t a, size_t b) {
	a = btrfs_lineage_find (lineage, a);
	b = btrfs_lineage_find (lineage, b);
	if (a != b) {
		BtrfsLineageNode *first = BtrfsLineage_at (lineage, a);
		BtrfsLineageNode *second = BtrfsLineage_at (lineage, b);
		if (first->weight < second->weight) {
			first->parent = b;
			second->weight += first->weight;
		} else {
			second->parent = a;
			first->weight += second->weight;
		}
	}
}

static bool btrfs_history_volumes(BtrfsHistory *history, BtrfsPath *path, BtrfsHistoryVolumes *volumes, BtrfsLineage *lineage, HtSU *uuids) {
	path->owner = BTRFS_ROOT_TREE;
	if (!btrfs_seek (path, path->fs->root_tree, (BtrfsKey){ BTRFS_FS_TREE, BTRFS_ROOT_ITEM, 0 }, false)) {
		return false;
	}
	BtrfsItem item;
	while (!btrfs_history_cancelled (history) && btrfs_peek (path, &item)) {
		if (!item.key.type || item.key.objectid >> 48) {
			return true;
		}
		path->blocks[0].slot++;
		if (item.key.type != BTRFS_ROOT_ITEM || !btrfs_is_subvolume (item.key.objectid)) {
			continue;
		}
		BtrfsInode inode;
		const ut8 *uuid, *parent;
		if (!btrfs_subvolume_item (&item, &inode) || !btrfs_volume_uuids (&item, &uuid, &parent)) {
			continue;
		}
		size_t node = btrfs_lineage_add (lineage, uuids, uuid);
		if (node == SZT_MAX) {
			return false;
		}
		BtrfsHistoryVolume *volume = BtrfsHistoryVolumes_last (volumes);
		if (!volume || volume->id != inode.subvol) {
			volume = BtrfsHistoryVolumes_emplace_back (volumes);
			if (!volume) {
				return false;
			}
		}
		*volume = (BtrfsHistoryVolume){ inode.subvol, node };
		if (btrfs_uuid_set (parent)) {
			size_t ancestor = btrfs_lineage_add (lineage, uuids, parent);
			if (ancestor == SZT_MAX) {
				return false;
			}
			btrfs_lineage_join (lineage, node, ancestor);
		}
	}
	return false;
}

static int btrfs_history_extent(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsHistory *history = user;
	if (btrfs_history_cancelled (history)) {
		return R_FS_WALK_STOPPED;
	}
	PJ *json = history->json;
	pj_o (json);
	pj_kn (json, "file_offset", extent->start);
	pj_kn (json, "size", extent->size);
	pj_kn (json, "flags", extent->flags);
	bool mapped = true;
	if (!(extent->flags & R_FS_RANGE_SPARSE)) {
		pj_kn (json, "extent_offset", extent->offset);
		pj_kn (json, "stored_size", extent->stored_size);
		pj_kn (json, "extent_generation", extent->generation);
		pj_kn (json, "compression", extent->compression);
		pj_kb (json, "decodable", !extent->unknown_encoding && btrfs_has_decoder (extent->compression));
		ut64 physical = extent->address;
		if (!extent->inline_data) {
			pj_kn (json, "disk_bytenr", extent->address);
			const BtrfsChunk *chunk = btrfs_map (&fs->chunks, extent->address, extent->stored_size);
			mapped = chunk && (chunk->type & BTRFS_BLOCK_GROUP_DATA);
			if (mapped) {
				physical = chunk->physical[0] + (extent->address - chunk->logical);
			}
		}
		if (mapped && !r_add_overflow_ut64 (fs->root->delta, physical, &physical)) {
			pj_kn (json, "physical", physical);
		}
	}
	pj_end (json);
	return mapped? R_FS_WALK_COMPLETE: R_FS_WALK_ERROR;
}

static bool btrfs_history_report(BtrfsHistory *history, BtrfsFS *fs, RFSFile *file, const char *source, RFSVersionMatch match) {
	BtrfsFile *handle = file->ptr;
	char options[80];
	if (fs->backup >= 0) {
		snprintf (options, sizeof (options), "backup=%d,subvolid=%" PFMT64u, fs->backup, handle->inode.subvol);
	} else {
		snprintf (options, sizeof (options), "subvolid=%" PFMT64u ",verify", handle->inode.subvol);
	}
	if (history->cb) {
		const bool known_name = history->relative && (match == R_FS_VERSION_MATCH_PATH || !strcmp (source, "current"));
		const RFSVersion version = {
			.root = fs->root,
			.source = source,
			.name = known_name? file->name: NULL,
			.mount_options = options,
			.id = file->id,
			.object_id = handle->inode.ino,
			.generation = handle->generation,
			.transaction = fs->root_tree.generation,
			.size = file->size,
			.flags = file->flags,
			.match = match,
			.ref = {
				.mount_id = fs->root->mount_id, .id = file->id, .generation = handle->generation,
				.transaction = fs->root_tree.generation, .view = handle->inode.subvol, .record = fs->backup + 1,
			},
		};
		history->stopped = !history->cb (&version, history->user);
		return !history->stopped;
	}
	const char *match_name = match == R_FS_VERSION_MATCH_PATH? "path_only": "inode";
	PJ *json = history->json;
	if (!json) {
		RConsBind *cons = &history->fs->csb;
		cons->cb_printf (cons->cons, "%s %s transaction=%" PFMT64u " inode=%" PFMT64u " size=%" PFMT64u " %s\n",
			source, match_name, fs->root_tree.generation, file->id, file->size, options);
		return true;
	}
	pj_o (json);
	pj_ks (json, "source", source);
	pj_ks (json, "match", match_name);
	pj_kn (json, "transaction", fs->root_tree.generation);
	pj_kn (json, "root", handle->inode.tree.logical);
	pj_kn (json, "root_generation", handle->inode.tree.generation);
	pj_kn (json, "subvolid", handle->inode.subvol);
	pj_kn (json, "inode", file->id);
	pj_kn (json, "inode_generation", handle->generation);
	pj_kn (json, "inode_transid", handle->transid);
	pj_kn (json, "size", file->size);
	pj_ks (json, "mount_options", options);
	pj_ka (json, "extents");
	int status = btrfs_walk_file (file, &handle->path, 0, file->size, btrfs_history_extent, history);
	pj_end (json);
	pj_kb (json, "extents_complete", status == R_FS_WALK_COMPLETE);
	pj_end (json);
	return status == R_FS_WALK_COMPLETE;
}

static bool btrfs_history_match(BtrfsHistory *history, BtrfsPath *path, BtrfsInode dir, const char *source) {
	RFSFile *file = NULL;
	RFSVersionMatch match = R_FS_VERSION_MATCH_IDENTITY;
	if (history->inode) {
		BtrfsInode inode = dir;
		inode.ino = history->inode;
		BtrfsItem item;
		path->owner = 0;
		int found = btrfs_lookup (path, inode.tree, (BtrfsKey){ inode.ino, BTRFS_INODE_ITEM, 0 }, &item);
		if (found < 0 || (found == 1 && item.size < 160)) {
			return false;
		}
		if (found == 1 && r_read_le64 (item.data) == history->generation) {
			file = btrfs_open_inode (path, inode, history->relative? history->relative: "");
			if (!file) {
				return false;
			}
		}
	}
	if (!file && history->relative) {
		BtrfsInode inode = dir;
		ut8 type;
		int found = btrfs_resolve (path, history->relative, &inode, &type, NULL);
		if (found < 0) {
			return false;
		}
		if (found == 1 && type == BTRFS_FT_REG && inode.subvol == dir.subvol) {
			file = btrfs_open_inode (path, inode, history->relative);
			if (!file) {
				return false;
			}
			match = R_FS_VERSION_MATCH_PATH;
		}
	}
	bool ok = true;
	if (file) {
		ok = btrfs_history_report (history, path->fs, file, source, match);
		btrfs_close (file);
		r_fs_file_free (file);
	}
	return ok;
}

static bool btrfs_history_snapshots(BtrfsHistory *history, BtrfsPath *path, ut64 subvol, const ut8 *uuid) {
	if (!btrfs_uuid_set (uuid)) {
		return true;
	}
	BtrfsLineage lineage = {0};
	BtrfsHistoryVolumes volumes = {0};
	HtSU *uuids = ht_su_new0 ();
	bool ok = false;
	if (uuids) {
		size_t seed = btrfs_lineage_add (&lineage, uuids, uuid);
		if (seed != SZT_MAX) {
			ok = btrfs_history_volumes (history, path, &volumes, &lineage, uuids);
			size_t group = btrfs_lineage_find (&lineage, seed);
			const BtrfsHistoryVolume *vol;
			R_VEC_FOREACH (&volumes, vol) {
				if (btrfs_history_cancelled (history)) {
					ok = false;
					break;
				}
				if (vol->id != subvol && btrfs_lineage_find (&lineage, vol->uuid) == group) {
					BtrfsInode dir;
					ok &= btrfs_subvolume (path, vol->id, &dir)
						&& btrfs_history_match (history, path, dir, "snapshot");
				}
			}
		}
	}
	ht_su_free (uuids);
	BtrfsHistoryVolumes_fini (&volumes);
	BtrfsLineage_fini (&lineage);
	return ok;
}

static bool btrfs_history_backup(BtrfsHistory *history, BtrfsFS *fs, int slot, ut64 subvol, const ut8 *uuid) {
	BtrfsFS view = *fs;
	view.chunks = (BtrfsChunks){0};
	BtrfsPath path = { .fs = &view };
	bool ok = btrfs_backup_view (&view, slot);
	if (ok) {
		BtrfsItem item;
		int found = btrfs_root_item (&path, subvol, &item);
		ok = found >= 0;
		BtrfsInode dir;
		if (found == 1 && btrfs_subvolume_item (&item, &dir)) {
			const ut8 *old_uuid, *parent;
			if (!btrfs_volume_uuids (&item, &old_uuid, &parent)
					|| !btrfs_uuid_set (uuid) || !memcmp (uuid, old_uuid, 16)) {
				ok = btrfs_history_match (history, &path, dir, "backup");
			}
		}
	}
	btrfs_path_fini (&path);
	BtrfsChunks_fini (&view.chunks);
	return ok;
}

static int btrfs_history(BtrfsHistory *history, BtrfsFS *fs, const char *path_name, ut64 id) {
	if (btrfs_history_cancelled (history)) {
		return R_FS_WALK_STOPPED;
	}
	BtrfsPath path = { .fs = fs };
	BtrfsInode inode = fs->top;
	ut8 type = BTRFS_FT_REG;
	int resolved = 1;
	if (path_name) {
		resolved = btrfs_resolve (&path, path_name, &inode, &type, &history->relative);
	} else {
		inode.ino = id;
	}
	ut64 subvol = inode.subvol? inode.subvol: fs->top.subvol;
	if (!inode.subvol) {
		history->relative = path_name;
	}
	bool complete = resolved >= 0;
	if (resolved == 1 && type == BTRFS_FT_REG) {
		RFSFile *file = btrfs_open_inode (&path, inode, path_name? path_name: "");
		if (file) {
			history->inode = file->id;
			history->generation = ((BtrfsFile *)file->ptr)->generation;
			complete = btrfs_history_report (history, fs, file, "current", R_FS_VERSION_MATCH_IDENTITY);
			btrfs_close (file);
			r_fs_file_free (file);
		} else {
			if (!path_name) {
				btrfs_path_fini (&path);
				return R_FS_WALK_ERROR;
			}
			complete = false;
		}
	}
	if (btrfs_history_cancelled (history)) {
		btrfs_path_fini (&path);
		return R_FS_WALK_STOPPED;
	}
	ut8 uuid[16] = {0};
	BtrfsItem item;
	const ut8 *seed, *parent;
	if (btrfs_root_item (&path, subvol, &item) == 1 && btrfs_volume_uuids (&item, &seed, &parent)) {
		memcpy (uuid, seed, sizeof (uuid));
	}
	complete &= btrfs_history_snapshots (history, &path, subvol, uuid);
	int slot;
	for (slot = 0; slot < BTRFS_BACKUP_COUNT; slot++) {
		if (btrfs_history_cancelled (history)) {
			break;
		}
		BtrfsTree tree = fs->backups[slot].root;
		if (!tree.logical || (tree.logical == fs->root_tree.logical && tree.generation == fs->root_tree.generation)) {
			continue;
		}
		bool found = btrfs_history_backup (history, fs, slot, subvol, uuid);
		complete &= found;
		history->unreadable_backup[slot] = !found && !btrfs_history_cancelled (history);
	}
	btrfs_path_fini (&path);
	return btrfs_history_cancelled (history)? R_FS_WALK_STOPPED: complete? R_FS_WALK_COMPLETE: R_FS_WALK_PARTIAL;
}

static int btrfs_versions(RFSRoot *root, const char *path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *brk) {
	BtrfsFS *fs = root->ptr;
	if (fs->backup >= 0) {
		return R_FS_WALK_UNSUPPORTED;
	}
	BtrfsHistory history = { .cb = cb, .user = user, .brk = brk };
	return btrfs_history (&history, fs, path, id);
}

static RFSFile *btrfs_open_version(RFSRoot *root, const RFSVersionRef *ref) {
	BtrfsFS *fs = root->ptr;
	if (fs->backup >= 0 || ref->record > BTRFS_BACKUP_COUNT || !ref->view) {
		return NULL;
	}
	BtrfsFS *view = R_NEW (BtrfsFS);
	*view = *fs;
	bool ok = true;
	if (ref->record) {
		view->chunks = (BtrfsChunks){0};
		ok = btrfs_backup_view (view, ref->record - 1);
	} else if (!view->verify) {
		ok = btrfs_checksum_root (view);
	}
	view->verify = true;
	BtrfsPath path = { .fs = view };
	BtrfsInode inode;
	RFSFile *file = NULL;
	if (ok && ref->transaction == view->root_tree.generation && btrfs_subvolume (&path, ref->view, &inode)) {
		inode.ino = ref->id;
		file = btrfs_open_inode (&path, inode, "");
	}
	btrfs_path_fini (&path);
	if (!file) {
		btrfs_view_free (view);
		return NULL;
	}
	BtrfsFile *handle = file->ptr;
	handle->owned_view = view;
	if (handle->generation != ref->generation) {
		btrfs_close (file);
		r_fs_file_free (file);
		return NULL;
	}
	return file;
}

static void btrfs_history_output(BtrfsHistory *history, BtrfsFS *fs, const char *path) {
	PJ *json = history->json;
	if (json) {
		pj_o (json);
		pj_ka (json, "versions");
	}
	bool complete = btrfs_history (history, fs, path, UT64_MAX) == R_FS_WALK_COMPLETE;
	RConsBind *cons = &history->fs->csb;
	if (json) {
		pj_end (json);
		pj_ka (json, "unreadable_backup_slots");
		int slot;
		for (slot = 0; slot < BTRFS_BACKUP_COUNT; slot++) {
			if (history->unreadable_backup[slot]) {
				pj_i (json, slot);
			}
		}
		pj_end (json);
		pj_ks (json, "status", complete? "complete": "partial");
		pj_end (json);
		cons->cb_printf (cons->cons, "%s\n", pj_string (json));
	} else if (!complete) {
		R_LOG_WARN ("incomplete Btrfs history; use historyj for extent and backup status");
	}
}

#include "fs_btrfs_shared.inc.c"

static bool btrfs_command_at(RFS *fs, RFSRoot *root, const char *cmd) {
	int argc = 0;
	char **argv = r_str_argv (cmd, &argc);
	if (!argv) {
		return true;
	}
	const int command_index = root? 0: 1;
	const char *action = argc > command_index? argv[command_index]: "";
	const bool shared = !strcmp (action, "sharedj");
	const bool json = shared || !strcmp (action, "historyj");
	const bool known = json || !strcmp (action, "history");
	if (root && !known && strcmp (action, "?") && strcmp (action, "history?")) {
		r_str_argv_free (argv);
		return false;
	}
	if (!fs->csb.cb_printf) {
		r_str_argv_free (argv);
		return true;
	}
	if (!known || argc != (root? 2: 4)) {
		const char *prefix = root? "m:": "m:btrfs ";
		const char *mount_arg = root? "": " /mount";
		fs->csb.cb_printf (fs->csb.cons, "Usage: %shistory[j]%s /path/within/mount\n"
			"       %ssharedj%s /path/within/mount\n"
			"Find inode versions in retained roots and shared ranges via direct extent refs.\n"
			"Mount a result using its mount options, then run mgx /mount inode output.\n", prefix, mount_arg, prefix, mount_arg);
		r_str_argv_free (argv);
		return true;
	}
	if (!root) {
		root = r_fs_mountpoint (fs, argv[2]);
	}
	const char *path = argv[argc - 1];
	BtrfsFS *mounted = root && !strcmp (root->p->meta.name, "btrfs")? root->ptr: NULL;
	if (!mounted || mounted->backup >= 0) {
		R_LOG_ERROR ("Btrfs history requires a current Btrfs mount");
	} else if (shared) {
		BtrfsShared refs = { .fs = fs, .json = pj_new () };
		if (refs.json) {
			btrfs_shared (&refs, mounted, path);
			pj_free (refs.json);
		}
	} else {
		BtrfsHistory history = { .fs = fs, .json = json? pj_new (): NULL };
		if (!json || history.json) {
			btrfs_history_output (&history, mounted, path);
		}
		pj_free (history.json);
	}
	r_str_argv_free (argv);
	return true;
}

static bool btrfs_command(RFS *fs, const char *cmd) {
	return r_str_startswith (cmd, "btrfs") && (!cmd[5] || cmd[5] == '?' || IS_WHITECHAR (cmd[5]))
		&& btrfs_command_at (fs, NULL, cmd);
}
