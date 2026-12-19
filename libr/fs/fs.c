/* radare2 - LGPL - Copyright 2011-2026 - pancake */

#define R_LOG_ORIGIN "fs"

#include <r_fs.h>
#include <config.h>
#include "p/fs_fat.h"

#if WITH_GPL
#ifndef USE_GRUB
#define USE_GRUB 1
#endif
#endif

#if WITH_GPL && USE_GRUB
#include "p/grub/include/grubfs.h"
#include "p/grub/include/grub/msdos_partition.h"
#endif

R_LIB_VERSION(r_fs);

#if !defined(R_FS_STATIC_PLUGINS)
#define R_FS_STATIC_PLUGINS 0
#endif

static const RFSPlugin *fs_static_plugins[] = {
	R_FS_STATIC_PLUGINS
};

static const RFSType fstypes[] = {
	{ "hfs", 0x400, "BD", 2, 0, 0, 0x400 },
	{ "hfsplus", 0x400, "H+", 2, 0, 0, 0x400 },
	{ "hfsplus", 0x400, "HX", 2, 0, 0, 0x400 },
	{ "ubifs", 0x0, "\x31\x18", 2, 0, 0, 0 },
	{ "fat", 0x36, "FAT12", 5, 0, 0, 0 },
	{ "fat", 0x36, "FAT16", 5, 0, 0, 0 },
	{ "fat", 0x52, "FAT32", 5, 0, 0, 0 },
	{ "fossil", 0x20000, "\x37\x76\xae\x89", 4, 0, 0, 0 },
	{ "ext2", 0x438, "\x53\xef", 2, 0, 0, 0 },
	{ "btrfs", 0x10040, "_BHRfS_M", 8, 0, 0, 0x0 },
	{ "iso9660", 0x8000, "\x01" "CD0", 4, 0, 0, 0x8000 },
	{ "apfs", 0x5020, "\x4e\x58\x53\x42", 4, 0, 0, 0 },
	{ "ntfs", 0x3, "NTFS    ", 8, 0, 0, 0 },
	{ "minix", 0x410, "\x7f\x13", 2, 0, 0, 0 },
	{ "jfs", 0x8000, "JFS1", 4, 0, 0, 0 },
	{ "reiserfs", 0x10034, "ReIsEr", 6, 0, 0, 0 },
	{ "squashfs", 0, "hsqs", 4, 0, 0, 0 },
	{ "xfs", 0, "XFSB", 4, 0, 0, 0 },
	{ "udf", 0x8000, "BEA01", 5, 0, 0, 0 },
	{ "ofs", 0, "DOS\x00", 4, 0, 0, 0 },
	{ "ffs", 0, "DOS\x01", 4, 0, 0, 0 },
	{ "ofs", 0, "DOS\x02", 4, 0, 0, 0 },
	{ "ffs", 0, "DOS\x03", 4, 0, 0, 0 },
	{ "ofs", 0, "DOS\x04", 4, 0, 0, 0 },
	{ "ffs", 0, "DOS\x05", 4, 0, 0, 0 },
	{ "ofs", 0, "DOS\x06", 4, 0, 0, 0 },
	{ "ffs", 0, "DOS\x07", 4, 0, 0, 0 },
	{ "bfs", 544, "\x31\x53\x46\x42", 4, 0, 0, 0 },
	{ "bfs", 544, "\x31\x53\x42\x4f", 4, 0, 0, 0 }, // openbfs, handled by the same plugin
#if AUTOZIP
	{ "tar", 0x101, "ustar", 5, 0, 0, 0 },
	{ "cpio", 0, "070701", 6, 0, 0, 0 },
	{ "zip", 0, "PK", 2, 0, 0, 0 },
#endif
	{ NULL }
};

R_API R_MUSTUSE const RFSType *r_fs_type_index(int i) {
	if (i < 0 || i >= R_ARRAY_SIZE (fstypes)) {
		return NULL;
	}
	return &fstypes[i];
}

R_API R_MUSTUSE RFS *r_fs_new(void) {
	RFS *fs = R_NEW0 (RFS);
	fs->roots = r_list_new ();
	if (!fs->roots) {
		r_fs_free (fs);
		return NULL;
	}
	fs->roots->free = (RListFree)r_fs_root_free;
	ut8 seed[sizeof (ut64)];
	if (!r_num_randbuf (seed, sizeof (seed))) {
		// Mount IDs only need a seed to distinguish filesystem instances.
		size_t i;
		for (i = 0; i < sizeof (seed); i++) {
			seed[i] = r_num_rand (256);
		}
	}
	fs->next_mount_id = r_read_le64 (seed);
	r_libstore_new (&fs->libstore, fs, fs_static_plugins, (RListFree)free, NULL, (RLibPluginAddCb)r_fs_plugin_add, NULL);
	return fs;
}

R_API bool r_fs_cmd(RFS *fs, const char *cmd) {
	R_RETURN_VAL_IF_FAIL (fs && cmd, false);
	RFSRoot *root = NULL;
	RFSPlugin *p;
	/* Prefer plugin associated to last mounted root */
	if (fs->roots) {
		root = r_list_last (fs->roots);
	}
	if (root && root->p && root->p->cmd) {
		if (root->p->cmd (fs, cmd)) {
			return true;
		}
	}
	RListIter *iter;
	r_list_foreach (fs->libstore->plugins, iter, p) {
		if (p->cmd && p->cmd (fs, cmd)) {
			return true;
		}
	}
	return false;
}

R_API void r_fs_free(RFS *fs) {
	if (fs) {
		// r_io_free (fs->iob.io);
		// root makes use of plugin so revert to avoid UaF
		r_list_free (fs->roots);
		r_libstore_free (fs->libstore);
		free (fs);
	}
}

/* plugins */
R_API bool r_fs_plugin_add(RFS *fs, RFSPlugin *p) {
	R_RETURN_VAL_IF_FAIL (fs && p && p->meta.name, false);
	if (p->init) {
		// TODO. return false if init fails?
		if (!p->init ()) {
			return false;
		}
	}
	RFSPlugin *sp = R_NEW0 (RFSPlugin);
	memcpy (sp, p, sizeof (RFSPlugin));
	r_list_append (fs->libstore->plugins, sp);
	return true;
}

/* mountpoint */
R_API RFSRoot *r_fs_mount_with_options(RFS *fs, const char *R_NULLABLE fstype, const char *path, ut64 delta, const char *R_NULLABLE options) {
	R_RETURN_VAL_IF_FAIL (fs && path, NULL);
	RFSRoot *root;
	RListIter *iter;
	char *str;
	int len, lenstr;
	char *heapFsType = NULL;

	if (path[0] != '/') {
		R_LOG_ERROR ("Invalid mountpoint %s", path);
		return NULL;
	}
	if (R_STR_ISEMPTY (fstype)) {
		heapFsType = r_fs_name (fs, delta);
		fstype = (const char *)heapFsType;
	}
	RFSPlugin *p = fstype? r_libstore_find_name (fs->libstore, fstype): NULL;
	if (!p) {
		R_LOG_ERROR ("Unknown filesystem type: %s", fstype? fstype: "autodetect");
	}
	free (heapFsType);
	if (!p) {
		return NULL;
	}
	str = strdup (path);
	if (!str) {
		return NULL;
	}
	r_str_trim_path (str);
	if (*str && strchr (str + 1, '/')) {
		R_LOG_ERROR ("mountpoint must have no subdirectories");
		free (str);
		return NULL;
	}
	/* Check if path exists */
	r_list_foreach (fs->roots, iter, root) {
		len = strlen (root->path);
		lenstr = strlen (str);
		if (!strncmp (str, root->path, len)) {
			if (len < lenstr && str[len] != '/') {
				continue;
			}
			if (len > lenstr && root->path[lenstr] == '/') {
				continue;
			}
			R_LOG_ERROR ("Invalid mount point");
			free (str);
			return NULL;
		}
	}
	RFSFile *file = r_fs_open (fs, str, false);
	if (file) {
		r_fs_close (fs, file);
		r_fs_file_free (file);
		R_LOG_ERROR ("Invalid mount point");
		free (str);
		return NULL;
	}
	RList *list = r_fs_dir (fs, str, UT64_MAX, R_FS_VIEW_NORMAL);
	if (!r_list_empty (list)) {
		r_list_free (list);
		R_LOG_ERROR ("r_fs_mount: Invalid mount point");
		free (str);
		return NULL;
	}
	r_list_free (list);
	// TODO: we should just construct the root with the rfs instance
	root = r_fs_root_new (str, delta);
	if (!root) {
		free (str);
		return NULL;
	}
	if (R_STR_ISNOTEMPTY (options)) {
		root->options = strdup (options);
		if (!root->options) {
			free (str);
			r_fs_root_free (root);
			return NULL;
		}
	}
	root->p = p;
	root->iob = fs->iob;
	root->cob = fs->cob;
	if (p->mount && !p->mount (root)) {
		free (str);
		r_fs_root_free (root);
		return NULL;
	}
	root->mount_id = ++fs->next_mount_id;
	if (!root->mount_id) {
		root->mount_id = ++fs->next_mount_id;
	}
	if (!r_list_append (fs->roots, root)) {
		r_fs_root_free (root);
		free (str);
		return NULL;
	}
	R_LOG_DEBUG ("Mounted %s on %s at 0x%" PFMT64x, p->meta.name, str, delta);
	free (str);
	return root;
}

R_API RFSRoot *r_fs_mount(RFS *fs, const char *R_NULLABLE fstype, const char *path, ut64 delta) {
	return r_fs_mount_with_options (fs, fstype, path, delta, NULL);
}

static inline bool r_fs_match(const char *root, const char *path, int len) {
	return (!strncmp (path, root, len));
}

R_API RFSRoot *r_fs_root_by_fd(RFS *fs, int fd) {
	R_RETURN_VAL_IF_FAIL (fs, NULL);
	if (fd < 0) {
		return NULL;
	}
	RListIter *iter;
	RFSRoot *root;
	r_list_foreach (fs->roots, iter, root) {
		if (root->fd == fd) {
			return root;
		}
	}
	return NULL;
}

R_API bool r_fs_umount(RFS *fs, const char *path) {
	R_RETURN_VAL_IF_FAIL (fs && path, false);
	RFSRoot *root;
	RListIter *iter, *riter = NULL;

	r_list_foreach (fs->roots, iter, root) {
		int len = strlen (root->path);
		if (r_fs_match (path, root->path, len)) {
			riter = iter;
		}
	}
	if (riter) {
		r_list_delete (fs->roots, riter);
		return true;
	}
	return false;
}

R_API RList *r_fs_root(RFS *fs, const char *p) {
	R_RETURN_VAL_IF_FAIL (fs && p, NULL);
	RFSRoot *root;
	RListIter *iter;
	int len, olen;
	char *path = strdup (p);
	if (!path) {
		return NULL;
	}
	RList *roots = r_list_new ();
	r_str_trim_path (path);
	r_list_foreach (fs->roots, iter, root) {
		len = strlen (root->path);
		if (r_fs_match (path, root->path, len)) {
			olen = strlen (path);
			if (len == 1 || olen == len) {
				r_list_append (roots, root);
			} else if (olen > len && path[len] == '/') {
				r_list_append (roots, root);
			}
		}
	}
	free (path);
	return roots;
}

/* filez */
R_API RFSFile *r_fs_open(RFS *fs, const char *p, bool create) {
	R_RETURN_VAL_IF_FAIL (fs && p, NULL);
	RFSRoot *root;
	RListIter *iter;
	RFSFile *f = NULL;
	const char *dir;
	char *path = r_str_trim_dup (p);
	r_str_trim_path (path);
	RList *roots = r_fs_root (fs, path);
	if (!r_list_empty (roots)) {
		r_list_foreach (roots, iter, root) {
			if (create) {
				if (root && root->p && root->p->write) {
					f = r_fs_file_new (root, path + strlen (root->path));
					break;
				}
				continue;
			}
			if (root && root->p && root->p->open) {
				if (strlen (root->path) == 1) {
					dir = path;
				} else {
					dir = path + strlen (root->path);
				}
				f = root->p->open (root, dir, false);
				if (f) {
					break;
				}
			}
		}
	}
	r_list_free (roots);
	free (path);
	return f;
}

R_API RFSRoot *r_fs_mountpoint(RFS *fs, const char *path) {
	R_RETURN_VAL_IF_FAIL (fs && path, NULL);
	RListIter *iter;
	RFSRoot *root;
	r_list_foreach (fs->roots, iter, root) {
		if (!strcmp (root->path, path)) {
			return root;
		}
	}
	return NULL;
}

static RFSRoot *fs_path_root(RFS *fs, const char *path) {
	RList *roots = r_fs_root (fs, path);
	RFSRoot *root = NULL;
	RFSRoot *candidate;
	RListIter *iter;
	size_t longest = 0;
	r_list_foreach (roots, iter, candidate) {
		size_t length = strlen (candidate->path);
		if (length > longest) {
			root = candidate;
			longest = length;
		}
	}
	r_list_free (roots);
	return root;
}

R_API bool r_fs_cmd_at(RFS *fs, const char *path, const char *cmd) {
	R_RETURN_VAL_IF_FAIL (fs && path && cmd, false);
	if (*path != '/') {
		return false;
	}
	const char *input = r_str_trim_head_ro (cmd);
	RFSRoot *root = fs_path_root (fs, path);
	return root && root->p->cmd_at && root->p->cmd_at (fs, root, input);
}

R_API RFSFile *r_fs_open_id(RFS *fs, const char *mountpoint, ut64 id, ut32 flags) {
	R_RETURN_VAL_IF_FAIL (fs && mountpoint, NULL);
	RFSRoot *root = r_fs_mountpoint (fs, mountpoint);
	return root && root->p->open_id? root->p->open_id (root, id, flags): NULL;
}

R_API RFSFile *r_fs_open_version(RFS *fs, const RFSVersionRef *ref) {
	R_RETURN_VAL_IF_FAIL (fs && ref, NULL);
	if (!ref->mount_id) {
		return NULL;
	}
	RFSRoot *root;
	RListIter *iter;
	r_list_foreach (fs->roots, iter, root) {
		if (root->mount_id == ref->mount_id) {
			return root->p->open_version? root->p->open_version (root, ref): NULL;
		}
	}
	return NULL;
}

R_API int r_fs_extents(RFSFile *file, RFSRangeCb cb, void *user) {
	R_RETURN_VAL_IF_FAIL (file && file->root && file->root->p && cb, R_FS_WALK_ERROR);
	RFSPlugin *p = file->root->p;
	return p->extents && !r_fs_file_evidence (file)? p->extents (file, cb, user): R_FS_WALK_UNSUPPORTED;
}

R_API int r_fs_ranges(RFS *fs, const char *mountpoint, ut32 flags, RFSRangeCb cb, void *user) {
	R_RETURN_VAL_IF_FAIL (fs && mountpoint && cb, R_FS_WALK_ERROR);
	RFSRoot *root = r_fs_mountpoint (fs, mountpoint);
	if (!root) {
		return R_FS_WALK_ERROR;
	}
	return root->p->ranges? root->p->ranges (root, flags, cb, user): R_FS_WALK_UNSUPPORTED;
}

R_API int r_fs_versions(RFS *fs, const char *path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *brk) {
	R_RETURN_VAL_IF_FAIL (fs && path && cb, R_FS_WALK_ERROR);
	char *name = r_str_trim_dup (path);
	if (!name) {
		return R_FS_WALK_ERROR;
	}
	r_str_trim_path (name);
	RFSRoot *root = id == UT64_MAX? fs_path_root (fs, name): r_fs_mountpoint (fs, name);
	const char *relative = NULL;
	if (root && id == UT64_MAX) {
		size_t length = strlen (root->path);
		relative = length == 1? name: name + length;
	}
	int status = R_FS_WALK_ERROR;
	if (root && root->p) {
		if (!root->p->versions) {
			status = R_FS_WALK_UNSUPPORTED;
		} else if (r_break_begin (brk)) {
			status = r_break_check (brk)? R_FS_WALK_STOPPED: root->p->versions (root, relative, id, cb, user, brk);
			r_break_end (brk);
		} else {
			status = R_FS_WALK_STOPPED;
		}
	}
	free (name);
	return status;
}

// Batches let plugins reuse expensive ownership state across handles; the image must not change meanwhile
R_API void r_fs_batch(RFS *fs, bool enable) {
	R_RETURN_IF_FAIL (fs);
	RListIter *iter;
	RFSRoot *root;
	r_list_foreach (fs->roots, iter, root) {
		if (root->cache_free) {
			root->cache_free (root->cache);
		}
		root->cache = NULL;
		root->cache_free = NULL;
		root->batch = enable;
	}
}

// NOTE: close doesnt free
R_API void r_fs_close(RFS *fs, RFSFile *file) {
	R_RETURN_IF_FAIL (fs && file);
	R_FREE (file->data);
	if (!r_fs_file_evidence (file) && file->root && file->root->p && file->root->p->close) {
		file->root->p->close (file);
	}
}

R_API int r_fs_write(RFS *fs, RFSFile *file, ut64 addr, const ut8 *data, int len) {
	R_RETURN_VAL_IF_FAIL (fs && file && file->root && data && len >= 0, -1);
	if (!r_fs_file_evidence (file)) {
		// TODO: fill file->data? looks like dupe of rbuffer
		if (file->root->p && file->root->p->write) {
			return file->root->p->write (file, addr, data, len);
		}
		R_LOG_ERROR ("null file->root->p->write");
	}
	return -1;
}

R_API int r_fs_read(RFS *fs, RFSFile *file, ut64 addr, int len) {
	R_RETURN_VAL_IF_FAIL (fs && file && file->root && len > 0, -1);
	if (r_fs_file_evidence (file)) {
		return -1;
	}
	if (file->root->p && file->root->p->read) {
		// some plugins write len bytes into the existing buffer, so it must be
		// sized for every request, not only for the first one
		free (file->data);
		file->data = calloc (1, (size_t)len + 1);
		if (!file->data) {
			return -1;
		}
		return file->root->p->read (file, addr, len);
	}
	R_LOG_ERROR ("null file->root->p->read");
	return -1;
}

R_API RList *r_fs_dir_bins(RFS *fs, RBuffer *buf) {
	R_RETURN_VAL_IF_FAIL (fs && buf, NULL);
	RFSPlugin *p;
	RListIter *iter;
	r_list_foreach (fs->libstore->plugins, iter, p) {
		if (!p->bins) {
			continue;
		}
		RList *res = p->bins (buf);
		if (!res) {
			continue;
		}
		if (r_list_empty (res)) {
			r_list_free (res);
			continue;
		}
		RFSFile *f;
		RListIter *it;
		r_list_foreach (res, it, f) {
			f->container = p->meta.name;
		}
		return res;
	}
	return NULL;
}

static bool fs_visible(const RFSFile *file, int view) {
	if (r_fs_file_evidence (file)) {
		return view & R_FS_VIEW_FORENSIC;
	}
	if (file->flags & R_FS_FILE_DELETED) {
		return view & R_FS_VIEW_DELETED;
	}
	bool special = file->type && strchr ("sSbBcC", file->type);
	return view & (special? R_FS_VIEW_SPECIAL: R_FS_VIEW_NORMAL);
}

R_API RList *r_fs_dir(RFS *fs, const char *p, ut64 id, int view) {
	R_RETURN_VAL_IF_FAIL (fs && p, NULL);
	if (view & R_FS_VIEW_FORENSIC) {
		view |= R_FS_VIEW_DELETED;
	}
	RList *ret = NULL;
	RFSRoot *root;
	RListIter *iter;
	char *path = strdup (p);
	r_str_trim_path (path);
	RList *roots = r_fs_root (fs, path);
	r_list_foreach (roots, iter, root) {
		if (root && root->p && root->p->dir && (id == UT64_MAX || root->p->open_id || (!id && (view & R_FS_VIEW_FORENSIC)))) {
			const char *dir = r_str_nlen (root->path, 2) == 1
				? path
				: path + strlen (root->path);
			if (!*dir) {
				dir = "/";
			}
			ret = root->p->dir (root, dir, id, view);
			if (ret) {
				RListIter *it, *next;
				RFSFile *file;
				r_list_foreach_safe (ret, it, next, file) {
					file->root = root;
					if (!fs_visible (file, view)) {
						r_list_delete (ret, it);
					}
				}
				break;
			}
		}
	}
	r_list_free (roots);
	free (path);
	return ret;
}

R_API bool r_fs_mkdir(RFS *fs, const char *path) {
	R_RETURN_VAL_IF_FAIL (fs && path, false);
	char *npath = r_str_trim_dup (path);
	if (!npath) {
		return false;
	}
	r_str_trim_path (npath);
	if (!*npath) {
		free (npath);
		return false;
	}
	if (*npath != '/') {
		free (npath);
		return false;
	}
	bool res = false;
	RList *roots = r_fs_root (fs, npath);
	RListIter *iter;
	RFSRoot *root;
	r_list_foreach (roots, iter, root) {
		if (!root || !root->p || !root->p->mkdir) {
			continue;
		}
		const char *dir = npath;
		size_t plen = strlen (root->path);
		if (plen > 1) {
			if (strncmp (npath, root->path, plen)) {
				continue;
			}
			dir = npath + plen;
			if (!*dir) {
				dir = "/";
			}
		}
		res = root->p->mkdir (root, dir);
		if (res) {
			break;
		}
	}
	r_list_free (roots);
	free (npath);
	return res;
}

// image directories can contain themselves, so recursive walks are bounded
#define FS_WALK_MAX_DEPTH 64
#define FS_WALK_BUDGET 0x400000

// path lookups resolve every component again, so deeper entries cost more
static bool fs_walk_spend(int depth, int *budget) {
	if (depth > FS_WALK_MAX_DEPTH || *budget < depth) {
		*budget = -1;
		return false;
	}
	*budget -= depth;
	return true;
}

static bool fs_dir_dump(RFS *fs, const char *path, const char *name, int depth, int *budget) {
	RListIter *iter;
	RFSFile *file, *item;

	RList *list = r_fs_dir (fs, path, UT64_MAX, R_FS_VIEW_NORMAL);
	if (!list) {
		return false;
	}
	if (!r_sys_mkdir (name)) {
		if (r_sys_mkdir_failed ()) {
			R_LOG_ERROR ("Cannot create \"%s\"", name);
			r_list_free (list);
			return false;
		}
	}
	r_list_foreach (list, iter, file) {
		if (!strcmp (file->name, ".") || !strcmp (file->name, "..")) {
			continue;
		}
		if (!*file->name || strchr (file->name, '/') || strchr (file->name, '\\')) {
			R_LOG_WARN ("Skipping unsafe filename \"%s\"", file->name);
			continue;
		}
		if (!fs_walk_spend (depth, budget)) {
			R_LOG_ERROR ("Directory tree is too large or too deep");
			r_list_free (list);
			return false;
		}
		char *str = r_str_newf ("%s/%s", name, file->name);
		char *npath = r_str_newf ("%s/%s", path, file->name);

		switch (file->type) {
		// DON'T FOLLOW MOUNTPOINTS
		case R_FS_FILE_TYPE_DIRECTORY:
			if (!fs_dir_dump (fs, npath, str, depth + 1, budget)) {
				free (npath);
				free (str);
				r_list_free (list);
				return false;
			}
			break;
		case 'f':
		case R_FS_FILE_TYPE_REGULAR:
			item = r_fs_open (fs, npath, false);
			bool ok = item && r_file_dump (str, NULL, 0, false);
			ut64 offset = 0;
			while (ok && offset < item->size) {
				int chunk = R_MIN (item->size - offset, 65536);
				int nread = r_fs_read (fs, item, offset, chunk);
				ok = nread > 0 && nread <= chunk && item->data && r_file_dump (str, item->data, nread, true);
				if (ok) {
					offset += nread;
				}
			}
			if (item) {
				r_fs_close (fs, item);
				r_fs_file_free (item);
			}
			if (!ok) {
				free (npath);
				free (str);
				r_list_free (list);
				return false;
			}
			break;
		}
		free (npath);
		free (str);
	}
	r_list_free (list);
	return true;
}

R_API bool r_fs_dir_dump(RFS *fs, const char *path, const char *name) {
	R_RETURN_VAL_IF_FAIL (fs && path && name, false);
	int budget = FS_WALK_BUDGET;
	return fs_dir_dump (fs, path, name, 1, &budget);
}

typedef struct {
	ut64 offset;
	bool found;
} FSFindOffset;

static bool fs_find_extent(const RFSRange *range, void *user) {
	FSFindOffset *query = user;
	if (range->physical != UT64_MAX && query->offset >= range->physical
			&& query->offset - range->physical < range->size) {
		query->found = true;
		return false;
	}
	return true;
}

static void fs_find(RFS *fs, const char *path, ut64 id, const char *glob, ut64 offset, int view, RList *list, int depth, int *budget) {
	RListIter *iter;
	RFSFile *item;
	RList *dirs = r_fs_dir (fs, path, id, view | R_FS_VIEW_NORMAL);
	r_list_foreach (dirs, iter, item) {
		if (!strcmp (item->name, ".") || !strcmp (item->name, "..")) {
			continue;
		}
		if (!fs_walk_spend (depth, budget)) {
			break;
		}
		char *found = r_str_newf ("%s/%s", !strcmp (path, "/")? "": path, item->name);
		if (!found) {
			break;
		}
		bool visible = fs_visible (item, view);
		bool matches = visible && glob && r_str_glob (item->name, glob);
		if (visible && !glob && item->type != R_FS_FILE_TYPE_DIRECTORY) {
			RFSFile *file = item->id != UT64_MAX? r_fs_open_id (fs, item->root->path, item->id, R_FS_OPEN_CHAIN): r_fs_open (fs, found, false);
			if (file) {
				FSFindOffset query = { .offset = offset };
				int status = r_fs_extents (file, fs_find_extent, &query);
				matches = status == R_FS_WALK_UNSUPPORTED? file->off != UT64_MAX && file->off == offset: query.found;
				r_fs_close (fs, file);
				r_fs_file_free (file);
			}
		}
		if (matches) {
			r_list_append (list, found);
		}
		if (item->type == R_FS_FILE_TYPE_DIRECTORY) {
			fs_find (fs, found, item->id, glob, offset, view, list, depth + 1, budget);
		}
		if (!matches) {
			free (found);
		}
	}
	r_list_free (dirs);
}

static RList *fs_find_paths(RFS *fs, const char *name, const char *glob, ut64 offset, int view) {
	char *path = strdup (name);
	if (!path) {
		return NULL;
	}
	r_str_trim_path (path);
	RList *list = r_list_newf (free);
	int budget = FS_WALK_BUDGET;
	RFSRoot *first = r_list_first (fs->roots);
	bool batch = first && !first->batch;
	if (batch) {
		r_fs_batch (fs, true);
	}
	if (!*path || !strcmp (path, "/")) {
		RListIter *iter;
		RFSRoot *root;
		r_list_foreach (fs->roots, iter, root) {
			fs_find (fs, root->path, UT64_MAX, glob, offset, view, list, 1, &budget);
		}
	} else {
		fs_find (fs, path, UT64_MAX, glob, offset, view, list, 1, &budget);
	}
	if (batch) {
		r_fs_batch (fs, false);
	}
	if (budget < 0) {
		R_LOG_WARN ("Search stopped: directory tree is too large or too deep");
	}
	free (path);
	return list;
}

R_API RList *r_fs_find_off(RFS *fs, const char *name, ut64 off, int view) {
	R_RETURN_VAL_IF_FAIL (fs && name, NULL);
	return fs_find_paths (fs, name, NULL, off, view);
}

R_API RList *r_fs_find_name(RFS *fs, const char *name, const char *glob, int view) {
	R_RETURN_VAL_IF_FAIL (fs && name && glob, NULL);
	return fs_find_paths (fs, name, glob, 0, view);
}

// returns the file with its whole contents in file->data and the plugin handle
// already closed, release it with r_fs_file_free
R_API RFSFile *r_fs_slurp(RFS *fs, const char *p) {
	R_RETURN_VAL_IF_FAIL (fs && p, NULL);
	RFSFile *file = NULL;
	RFSRoot *root;
	RListIter *iter;
	char *path = r_str_trim_dup (p);
	r_str_trim_path (path);
	RList *roots = r_fs_root (fs, path);
	r_list_foreach (roots, iter, root) {
		if (!root || !root->p) {
			continue;
		}
		const char *dir = strlen (root->path) == 1? path: path + strlen (root->path);
		if (!*dir) {
			dir = "/";
		}
		if (root->p->open && root->p->read) {
			file = root->p->open (root, dir, false);
			if (!file) {
				continue;
			}
			int len = !file->size? 0: file->size <= INT_MAX? r_fs_read (fs, file, 0, file->size): -1;
			ut8 *data = file->data;
			file->data = NULL;
			if (root->p->close) {
				root->p->close (file);
			}
			if (len < 0 || (ut64)len != file->size || (!data && !(data = calloc (1, 1)))) {
				free (data);
				r_fs_file_free (file);
				file = NULL;
				continue;
			}
			file->data = data;
			break;
		}
		if (root->p->slurp) {
			file = root->p->slurp (root, dir);
			if (file) {
				break;
			}
		}
	}
	if (!file) {
		R_LOG_ERROR ("cannot slurp %s", path);
	}
	r_list_free (roots);
	free (path);
	return file;
}

#if USE_GRUB && WITH_GPL
static int grub_parhook(void *disk, void *ptr, void *closure) {
	struct grub_partition *par = ptr;
	RList *list = (RList *)closure;
	RFSPartition *p = r_fs_partition_new (
		r_list_length (list),
		par->start * 512, 512 * par->len);
	p->type = par->msdostype;
	r_list_append (list, p);
	return 0;
}
#endif

static int fs_parhook(void *disk, void *ptr, void *closure) {
	RFSPartition *par = ptr;
	RList *list = (RList *)closure;
	r_list_append (list, par);
	return 0;
}

typedef struct {
	void *user;
	int (*read_at)(void *user, ut64 offset, ut8 *buf, int length);
} FSPartitionReader;

static int fs_part_read_at(void *user, ut64 offset, ut8 *buf, int length) {
	RFS *fs = user;
	return fs->iob.read_at (fs->iob.io, offset, buf, length);
}

#include "p/part_dos.c"
#include "p/part_gpt.c"
#include "p/part_apm.c"
#include "p/part_bsd.c"
#include "p/part_md.c"

static RFSPartitionType partitions[] = {
	/* LGPL code */
	{ "mbr", &fs_part_mbr, fs_parhook },
	{ "ebr", &fs_part_ebr, fs_parhook },
	{ "gpt", &fs_part_gpt, fs_parhook },
	{ "apm", &fs_part_apm, fs_parhook },
	{ "bsd", &fs_part_bsd, fs_parhook },
#if USE_GRUB
/* WARNING GPL code */
#if !__EMSCRIPTEN__
	// wtf for some reason is not available on emscripten
	{ "msdos", &grub_msdos_partition_map, grub_parhook },
#endif
	{ "apple", &grub_apple_partition_map, grub_parhook },
	{ "sun", &grub_sun_partition_map, grub_parhook },
	{ "sunpc", &grub_sun_pc_partition_map, grub_parhook },
	{ "amiga", &grub_amiga_partition_map, grub_parhook },
	{ "bsdlabel", &grub_bsdlabel_partition_map, grub_parhook },
	{ "gpt", &grub_gpt_partition_map, grub_parhook },
#endif
	// XXX: In BURG all bsd partition map are in bsdlabel
	//{ "openbsdlabel", &grub_openbsd_partition_map },
	//{ "netbsdlabel", &grub_netbsd_partition_map },
	//{ "acorn", &grub_acorn_partition_map },
	{ "md", NULL, NULL },
	{ NULL }
};

R_API const char *r_fs_partition_type_get(int n) {
	if (n < 0 || n >= R_FS_PARTITIONS_LENGTH) {
		return NULL;
	}
	return partitions[n].name;
}

R_API RList *r_fs_partitions(RFS *fs, const char *ptype, ut64 delta) {
	R_RETURN_VAL_IF_FAIL (fs && ptype, NULL);
	if (!strcmp (ptype, "md")) {
		return fs_partitions_md (fs, delta);
	}
	int i, cur = -1;
	for (i = 0; partitions[i].name; i++) {
		if (!strcmp (ptype, partitions[i].name)) {
			cur = i;
			break;
		}
	}
	if (cur != -1) {
		RList *list = r_list_newf ((RListFree)r_fs_partition_free);
#if USE_GRUB
		void *disk = NULL;
		if (partitions[i].iterate == grub_parhook) {
			struct grub_partition_map *gpt = partitions[i].ptr;
			grubfs_bind_io (NULL, 0);
			disk = (void *)grubfs_disk (&fs->iob);
			if (gpt) {
				gpt->iterate (disk,
					(void *)partitions[i].iterate, list);
			}
			grubfs_disk_free (disk);
		} else {
#else
		{
#endif
			RFSPartitionIterator iterate = partitions[i].ptr;
			iterate (fs, partitions[i].iterate, list);
		}
		return list;
	}
	if (R_STR_ISNOTEMPTY (ptype)) {
		R_LOG_ERROR ("Unknown partition type '%s'. Use 'mL' command to list them all", ptype);
	}
	return NULL;
}

R_API int r_fs_partition_type_str(const char *type) {
#if USE_GRUB && WITH_GPL
	// TODO: properly implement our types to not depend on grub
	if (!strcmp (type, "fat")) {
		return GRUB_PC_PARTITION_TYPE_FAT32;
	}
	if (!strcmp (type, "ext2")) {
		return GRUB_PC_PARTITION_TYPE_EXT2FS;
	}
	if (!strcmp (type, "hfs")) {
		return GRUB_PC_PARTITION_TYPE_HFS;
	}
#endif
	return 0;
}

R_API const char *r_fs_partition_type(const char *part, int type) {
#if USE_GRUB && WITH_GPL
	// XXX: part is ignored O_o
	switch (type) {
	case GRUB_PC_PARTITION_TYPE_FAT12:
	case GRUB_PC_PARTITION_TYPE_FAT16_GT32M:
	case GRUB_PC_PARTITION_TYPE_FAT16_LT32M:
	case GRUB_PC_PARTITION_TYPE_FAT32:
	case GRUB_PC_PARTITION_TYPE_FAT32_LBA:
	case GRUB_PC_PARTITION_TYPE_FAT16_LBA:
		return strdup ("fat");
	case GRUB_PC_PARTITION_TYPE_EXT2FS:
		return strdup ("ext2");
	case GRUB_PC_PARTITION_TYPE_MINIX:
	case GRUB_PC_PARTITION_TYPE_LINUX_MINIX:
		return strdup ("minix");
	case GRUB_PC_PARTITION_TYPE_NTFS:
		return strdup ("ntfs");
	case GRUB_PC_PARTITION_TYPE_EXTENDED:
	case GRUB_PC_PARTITION_TYPE_LINUX_EXTENDED:
		return strdup ("ext3"); // XXX
	case GRUB_PC_PARTITION_TYPE_HFS:
		return strdup ("hfs");
	case GRUB_PC_PARTITION_TYPE_WIN95_EXTENDED: // fat?
	case GRUB_PC_PARTITION_TYPE_EZD:
	case GRUB_PC_PARTITION_TYPE_VSTAFS:
	case GRUB_PC_PARTITION_TYPE_FREEBSD: // ufs
	case GRUB_PC_PARTITION_TYPE_OPENBSD: // ufs
	case GRUB_PC_PARTITION_TYPE_NETBSD: // ufs
	case GRUB_PC_PARTITION_TYPE_GPT_DISK:
	case GRUB_PC_PARTITION_TYPE_LINUX_RAID:
	case GRUB_PC_PARTITION_TYPE_NONE:
	default:
		return NULL;
	}
#endif
	return NULL;
}

R_API char *r_fs_name(RFS *fs, ut64 offset) {
	R_RETURN_VAL_IF_FAIL (fs, NULL);
	ut8 buf[1024];
	int i, j, len, ret = false;
	FatGeometry geometry;
	if (fs->iob.read_at (fs->iob.io, offset, buf, 512) == 512 && fat_geometry (buf, &geometry)) {
		return strdup ("fat");
	}

	for (i = 0; fstypes[i].name; i++) {
		const RFSType *f = &fstypes[i];
		len = R_MIN (f->buflen, sizeof (buf) - 1);
		if (fs->iob.read_at (fs->iob.io, offset + f->bufoff, buf, len) != len) {
			continue;
		}
		if (f->buflen > 0 && !memcmp (buf, f->buf, f->buflen)) {
			ret = true;
			len = R_MIN (f->bytelen, sizeof (buf));
			if (fs->iob.read_at (fs->iob.io, offset + f->byteoff, buf, len) != len) {
				continue;
			}
			// for (j = 0; j < f->bytelen; j++) {
			for (j = 0; j < len; j++) {
				if (buf[j] != f->byte) {
					ret = false;
					break;
				}
			}
			if (ret) {
				return strdup (f->name);
			}
		}
	}
	return NULL;
}

R_API bool r_fs_check(RFS *fs, const char *p) {
	R_RETURN_VAL_IF_FAIL (fs && p, false);
	RFSRoot *root;
	RListIter *iter;
	char *path = strdup (p);
	if (path) {
		r_str_trim_path (path);
		r_list_foreach (fs->roots, iter, root) {
			if (r_fs_match (path, root->path, strlen (root->path))) {
				free (path);
				return true;
			}
		}
		free (path);
	}
	return false;
}
