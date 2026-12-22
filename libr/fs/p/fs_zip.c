/* radare - LGPL - Copyright 2022-2026 - pancake */

#include <r_fs.h>
#include <r_lib.h>
#include <sys/stat.h>
#include <r_userconf.h>
#if WANT_ZIP
#include <zip.h>

typedef struct {
	zip_t *archive;
	zip_file_t *member;
	ut64 index, cursor;
} ZipHandle;

static zip_t *fs_zip_archive(RFSRoot *root) {
	if (r_sandbox_enable (false)) {
		R_LOG_ERROR ("Sandbox prevents listing zip mounts");
		return NULL;
	}
	RIOMap *map = root->iob.map_get_at (root->iob.io, root->delta);
	if (!map) {
		return NULL;
	}
	ut64 size = r_itv_end (map->itv) - root->delta;
	if (!size || size > INT_MAX) {
		R_LOG_ERROR ("ZIP map exceeds IO read range");
		return NULL;
	}
	ut8 *buf = malloc (size);
	if (!buf || root->iob.read_at (root->iob.io, root->delta, buf, size) != size) {
		free (buf);
		return NULL;
	}
	zip_error_t error;
	zip_source_t *zs = zip_source_buffer_create (buf, size, 1, &error);
	if (!zs) {
		free (buf);
		return NULL;
	}
	zip_t *za = zip_open_from_source (zs, ZIP_RDONLY, &error);
	if (!za) {
		zip_source_free (zs);
	}
	return za;
}

static RFSFile *fs_zip_open(RFSRoot *root, const char *path, bool create) {
	if (create || !*path || r_str_endswith (path, "/")) {
		return NULL;
	}
	zip_t *za = fs_zip_archive (root);
	if (!za) {
		return NULL;
	}
	zip_int64_t idx = zip_name_locate (za, *path == '/'? path + 1: path, 0);
	zip_stat_t sb;
	zip_stat_init (&sb);
	if (idx < 0 || zip_stat_index (za, idx, 0, &sb) < 0) {
		zip_close (za);
		return NULL;
	}
	RFSFile *file = r_fs_file_new (root, path);
	if (!file) {
		zip_close (za);
		return NULL;
	}
	ZipHandle *h = R_NEW0 (ZipHandle);
	h->archive = za;
	h->index = idx;
	file->ptr = h;
	file->type = 'f';
	file->size = sb.size;
	return file;
}

static int fs_zip_read(RFSFile *file, ut64 addr, int len) {
	ZipHandle *h = file->ptr;
	if (!h || len < 0) {
		return -1;
	}
	if (addr >= file->size || !len) {
		return 0;
	}
	// The decoder is forward only. Reopen for backwards reads and
	// discard the prefix in bounded chunks instead of expanding a member.
	if (h->member && addr < h->cursor) {
		zip_fclose (h->member);
		h->member = NULL;
	}
	if (!h->member) {
		h->member = zip_fopen_index (h->archive, h->index, 0);
		if (!h->member) {
			return -1;
		}
		h->cursor = 0;
	}
	ut8 scratch[8192];
	while (h->cursor < addr) {
		zip_int64_t n = zip_fread (h->member, scratch, R_MIN (sizeof (scratch), addr - h->cursor));
		if (n <= 0) {
			return -1;
		}
		h->cursor += n;
	}
	zip_int64_t n = zip_fread (h->member, file->data, R_MIN (len, file->size - addr));
	if (n > 0) {
		h->cursor += n;
	}
	return n;
}

static void fs_zip_close(RFSFile *file) {
	ZipHandle *h = file->ptr;
	if (h) {
		if (h->member) {
			zip_fclose (h->member);
		}
		zip_close (h->archive);
		R_FREE (file->ptr);
	}
}

static RList *fs_zip_dir(RFSRoot *root, const char *path, R_UNUSED ut64 id, R_UNUSED int view) {
	zip_t *za = fs_zip_archive (root);
	if (!za) {
		return NULL;
	}
	int num_entries = zip_get_num_files (za);
	int i;
	if (*path == '/') {
		path++;
	}
	size_t path_len = strlen (path);
	bool hasdir = !path_len;
	RList *list = r_list_newf ((RListFree)r_fs_file_free);
	HtPP *names = ht_pp_new0 ();
	bool failed = !list || !names;
	for (i = 0; !failed && i < num_entries; i++) {
		struct zip_stat sb;
		zip_stat_init (&sb);
		if (zip_stat_index (za, i, 0, &sb) < 0 || !sb.name) {
			failed = true;
			break;
		}
		const char *name = sb.name;
		if (path_len) {
			if (strncmp (name, path, path_len) || name[path_len] != '/') {
				continue;
			}
			name += path_len + 1;
		}
		hasdir = true;
		if (!*name) {
			continue;
		}
		const char *slash = strchr (name, '/');
		char *child = slash? r_str_ndup (name, slash - name): strdup (name);
		if (!child) {
			failed = true;
			break;
		}
		if (!*child || ht_pp_find (names, child, NULL)) {
			free (child);
			continue;
		}
		RFSFile *file = r_fs_file_new (NULL, child);
		free (child);
		if (!file || !file->path || !file->name) {
			r_fs_file_free (file);
			failed = true;
			break;
		}
		file->type = slash? 'd': 'f';
		file->size = slash? 0: sb.size;
		if (!ht_pp_insert (names, file->name, file) || !r_list_append (list, file)) {
			r_fs_file_free (file);
			failed = true;
		}
	}
	ht_pp_free (names);
	zip_close (za);
	if (!hasdir || failed) {
		r_list_free (list);
		list = NULL;
	}
	return list;
}

RFSPlugin r_fs_plugin_zip = {
	.meta = {
		.name = "zip",
		.author = "pancake",
		.desc = "access compressed zip contents",
		.license = "MIT",
	},
	.open = fs_zip_open,
	.read = fs_zip_read,
	.close = fs_zip_close,
	.dir = &fs_zip_dir,
};
#else
RFSPlugin r_fs_plugin_zip = {
	.meta = {
		.name = "zip",
		.author = "pancake",
		.desc = "access compressed zip contents (not available)",
		.license = "MIT",
	},
};
#endif

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_zip,
	.version = R2_VERSION
};
#endif
