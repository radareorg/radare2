/* radare - LGPL - Copyright 2026 - pancake */

#include <r_fs.h>
#include <r_lib.h>
#include "../../bin/format/omf/omf_specs.h"

#define OMF_LIBHDR 0xf0
#define OMF_LIBEND 0xf1
#define OMF_RECORD_HEADER_SIZE 3
#define OMF_DICT_BLOCK_SIZE 512

static bool read_name(RBuffer *buf, ut64 offset, ut16 length, char name[256]) {
	ut8 size;
	if (length < 2 || r_buf_read_at (buf, offset, &size, 1) != 1 || size != length - 2) {
		return false;
	}
	if (r_buf_read_at (buf, offset + 1, (ut8 *)name, size) != size) {
		return false;
	}
	name[size] = 0;
	return true;
}

static bool is_device_name(const char *name) {
	const size_t length = strcspn (name, ".");
	if (length == 3) {
		return r_str_startswith (name, "aux") || r_str_startswith (name, "con") ||
			r_str_startswith (name, "nul") || r_str_startswith (name, "prn");
	}
	return length == 4 && name[3] >= '1' && name[3] <= '9' &&
		(r_str_startswith (name, "com") || r_str_startswith (name, "lpt"));
}

static char *member_filename(char *name, HtPP *names, ut64 page) {
	char *stem = (char *)r_file_basename (name);
	char *ext = strrchr (stem, '.');
	if (ext && ext > stem) {
		*ext = 0;
	}
	char *p;
	for (p = stem; *p; p++) {
		if ((!r_name_validate_char (*p) || *p == ':') && *p != '-') {
			*p = '_';
		}
	}
	if (!*stem || !strcmp (stem, ".") || !strcmp (stem, "..")) {
		stem = "module";
	}
	char filename[256];
	snprintf (filename, sizeof (filename), "%.240s.obj", stem);
	char key[sizeof (filename)];
	r_str_cpy (key, filename);
	r_str_case (key, false);
	// Prefix DOS device names, which are reserved even with a file extension.
	if (is_device_name (key)) {
		return r_str_newf ("_%.240s~%" PFMT64u ".obj", stem, page);
	}
	if (ht_pp_find (names, key, NULL)) {
		return r_str_newf ("%.240s~%" PFMT64u ".obj", stem, page);
	}
	return ht_pp_insert (names, key, (void *)1)? strdup (filename): NULL;
}

static RFSFile *read_member(RBuffer *buf, ut64 start, ut64 limit, const ut8 *first, ut64 page, HtPP *names) {
	ut8 header[OMF_RECORD_HEADER_SIZE];
	char name[256] = {0};
	const ut16 first_length = r_read_le16 (first + 1);
	const ut64 first_payload = start + sizeof (header);
	if ((first[0] != OMF_THEADR && first[0] != OMF_LHEADR) ||
			first_length > limit - first_payload || !read_name (buf, first_payload, first_length, name)) {
		return NULL;
	}
	int bits = 16;
	ut64 offset = first_payload + first_length;
	while (limit - offset >= sizeof (header)) {
		if (r_buf_read_at (buf, offset, header, sizeof (header)) != sizeof (header)) {
			return NULL;
		}
		const ut8 type = header[0];
		const ut16 length = r_read_le16 (header + 1);
		const ut64 payload = offset + sizeof (header);
		if (!length || length > limit - payload) {
			return NULL;
		}
		if (type == OMF_THEADR || type == OMF_LHEADR || type == OMF_LIBHDR || type == OMF_LIBEND) {
			return NULL;
		} else if (type == OMF_COMENT && length >= 4) {
			ut8 comment[2];
			if (r_buf_read_at (buf, payload, comment, sizeof (comment)) != sizeof (comment)) {
				return NULL;
			}
			if (comment[1] == OMF_COMENT_LIBMOD && !read_name (buf, payload + 2, length - 2, name)) {
				return NULL;
			}
		} else if ((type == OMF_SEGDEF || type == OMF_SEGDEF32) && length >= 2 && bits == 16) {
			ut8 attributes;
			if (r_buf_read_at (buf, payload, &attributes, 1) != 1) {
				return NULL;
			}
			bits = (attributes & 1)? 32: 16;
		}
		offset = payload + length;
		if (type == OMF_MODEND || type == OMF_MODEND32) {
			if (length < 2) {
				return NULL;
			}
			char *filename = member_filename (name, names, page);
			if (!filename) {
				return NULL;
			}
			RFSFile *file = r_fs_file_new (NULL, filename);
			free (filename);
			file->type = R_FS_FILE_TYPE_REGULAR;
			file->off = start;
			file->size = offset - start;
			file->buf = r_buf_new_slice (buf, start, file->size);
			file->arch = strdup ("x86");
			file->bits = bits;
			if (!file->name || !file->path || !file->buf || !file->arch) {
				r_fs_file_free (file);
				return NULL;
			}
			return file;
		}
	}
	return NULL;
}

static RList *omflib_members(RBuffer *buf) {
	ut8 header[10];
	const ut64 size = r_buf_size (buf);
	if (size < sizeof (header) || r_buf_read_at (buf, 0, header, sizeof (header)) != sizeof (header) ||
			header[0] != OMF_LIBHDR) {
		return NULL;
	}
	const ut64 page_size = r_read_le16 (header + 1) + OMF_RECORD_HEADER_SIZE;
	const ut64 dict_offset = r_read_le32 (header + 3);
	const ut64 dict_size = (ut64)r_read_le16 (header + 7) * OMF_DICT_BLOCK_SIZE;
	if (page_size < 16 || page_size > 32768 || (page_size & (page_size - 1)) ||
			dict_offset < page_size || dict_offset > size || dict_size > size - dict_offset) {
		return NULL;
	}
	RList *members = r_list_newf ((RListFree)r_fs_file_free);
	HtPP *names = ht_pp_new0 ();
	if (!members || !names) {
		goto fail;
	}
	ut64 offset = page_size;
	ut8 record[OMF_RECORD_HEADER_SIZE];
	while (dict_offset - offset >= sizeof (record)) {
		if (r_buf_read_at (buf, offset, record, sizeof (record)) != sizeof (record)) {
			break;
		}
		if (record[0] == OMF_LIBEND) {
			// LIBEND padding extends up to the dictionary.
			if (r_read_le16 (record + 1) == dict_offset - offset - sizeof (record)) {
				ht_pp_free (names);
				return members;
			}
			break;
		}
		RFSFile *file = read_member (buf, offset, dict_offset, record, offset / page_size, names);
		if (!file || !r_list_append (members, file)) {
			r_fs_file_free (file);
			break;
		}
		const ut64 end = offset + file->size;
		offset = (end + page_size - 1) & ~(page_size - 1);
		if (offset > dict_offset) {
			break;
		}
	}
fail:
	ht_pp_free (names);
	r_list_free (members);
	return NULL;
}

static bool fs_omflib_mount(RFSRoot *root) {
	RIOBind *iob = &root->iob;
	if (!iob->io || !iob->io->desc) {
		return false;
	}
	int fd = iob->io->desc->fd;
	ut64 offset = root->delta;
	RIOMap *map = iob->io->va? iob->map_get_at (iob->io, offset): NULL;
	if (map) {
		if (r_add_overflow_ut64 (offset - r_itv_begin (map->itv), map->delta, &offset)) {
			return false;
		}
		fd = map->fd;
	}
	RBuffer *buf = r_buf_new_with_io (iob, fd);
	if (!buf) {
		return false;
	}
	const ut64 size = r_buf_size (buf);
	RBuffer *slice = (offset && offset < size)? r_buf_new_slice (buf, offset, size - offset): NULL;
	root->ptr = slice? omflib_members (slice): !offset? omflib_members (buf): NULL;
	r_unref (slice);
	r_unref (buf);
	if (!root->ptr) {
		return false;
	}
	root->fd = fd;
	return true;
}

static void fs_omflib_umount(RFSRoot *root) {
	r_list_free (root->ptr);
}

static RFSFile *member_file(RFSRoot *root, const RFSFile *member, const char *path) {
	RFSFile *file = r_fs_file_new (root, path);
	if (!file->path || !file->name || r_add_overflow_ut64 (root->delta, member->off, &file->off)) {
		r_fs_file_free (file);
		return NULL;
	}
	file->type = member->type;
	file->size = member->size;
	return file;
}

static RFSFile *fs_omflib_open(RFSRoot *root, const char *path, bool create) {
	if (create) {
		return NULL;
	}
	const char *name = *path == '/'? path + 1: path;
	RList *members = root->ptr;
	RListIter *iter;
	RFSFile *member;
	r_list_foreach (members, iter, member) {
		if (!strcmp (name, member->name)) {
			RFSFile *file = member_file (root, member, path);
			if (file) {
				file->buf = r_ref (member->buf);
			}
			return file;
		}
	}
	return NULL;
}

static int fs_omflib_read(RFSFile *file, ut64 offset, int len) {
	if (offset >= file->size) {
		return 0;
	}
	return r_buf_read_at (file->buf, offset, file->data, R_MIN (len, file->size - offset));
}

static RList *fs_omflib_dir(RFSRoot *root, const char *path, R_UNUSED ut64 id, R_UNUSED int view) {
	if (*path && strcmp (path, "/")) {
		return NULL;
	}
	RList *files = r_list_newf ((RListFree)r_fs_file_free);
	if (!files) {
		return NULL;
	}
	RList *members = root->ptr;
	RListIter *iter;
	RFSFile *member;
	r_list_foreach (members, iter, member) {
		RFSFile *file = member_file (root, member, member->name);
		if (!file || !r_list_append (files, file)) {
			r_fs_file_free (file);
			r_list_free (files);
			return NULL;
		}
	}
	return files;
}

RFSPlugin r_fs_plugin_omflib = {
	.meta = {
		.name = "omflib",
		.desc = "Object Module Format library",
		.author = "pancake",
		.license = "LGPL-3.0-only",
	},
	.mount = fs_omflib_mount,
	.umount = fs_omflib_umount,
	.open = fs_omflib_open,
	.read = fs_omflib_read,
	.dir = fs_omflib_dir,
	.bins = omflib_members,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_omflib,
	.version = R2_VERSION
};
#endif
