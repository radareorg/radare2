/* cpio.c - cpio and tar filesystem.  */
/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2007,2008,2009 Free Software Foundation, Inc.
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *(at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <grub/file.h>
#include <grub/mm.h>
#include <grub/misc.h>
#include <grub/disk.h>
#include <r_types.h>

#ifndef MODE_USTAR
/* cpio support */
#define MAGIC_BCPIO 070707
R_PACKED(
	struct head {
		grub_uint16_t magic;
		grub_uint16_t dev;
		grub_uint16_t ino;
		grub_uint16_t mode;
		grub_uint16_t uid;
		grub_uint16_t gid;
		grub_uint16_t nlink;
		grub_uint16_t rdev;
		grub_uint16_t mtime_1;
		grub_uint16_t mtime_2;
		grub_uint16_t namesize;
		grub_uint16_t filesize_1;
		grub_uint16_t filesize_2;
	});
#else
/* tar support */
#define MAGIC_USTAR "ustar"

R_PACKED(
	struct head {
		char name[100];
		char mode[8];
		char uid[8];
		char gid[8];
		char size[12];
		char mtime[12];
		char chksum[8];
		char typeflag;
		char linkname[100];
		char magic[6];
		char version[2];
		char uname[32];
		char gname[32];
		char devmajor[8];
		char devminor[8];
		char prefix[155];
	});
#endif

struct grub_cpio_data {
	grub_disk_t disk;
	grub_uint32_t hofs;
	grub_uint32_t dofs;
	grub_uint32_t size;
};

#ifndef MODE_USTAR

static void
grub_cpio_convert_header(struct head *head) {
	if (head->magic != MAGIC_BCPIO) {
		head->magic = grub_swap_bytes16 (head->magic);
		head->namesize = grub_swap_bytes16 (head->namesize);
		head->filesize_1 = grub_swap_bytes16 (head->filesize_1);
		head->filesize_2 = grub_swap_bytes16 (head->filesize_2);
	}
}

#endif

static grub_err_t
grub_cpio_find_file(struct grub_cpio_data *data, char **name, grub_uint32_t *ofs) {
#ifndef MODE_USTAR
	struct head hd;

	if (grub_disk_read (data->disk, 0, data->hofs, sizeof (hd), &hd)) {
		return grub_errno;
	}
	grub_cpio_convert_header (&hd);

	if (hd.magic != MAGIC_BCPIO) {
		return grub_error (GRUB_ERR_BAD_FS, "invalid cpio archive");
	}

	data->size = (((grub_uint32_t)hd.filesize_1) << 16) + hd.filesize_2;

	const grub_size_t namesize = hd.namesize + (hd.namesize & 1);
	if ((*name = grub_malloc (namesize + 1)) == NULL) {
		return grub_errno;
	}

	if (grub_disk_read (data->disk, 0, data->hofs + sizeof (hd), namesize, *name)) {
		grub_free (*name);
		return grub_errno;
	}
	(*name)[namesize] = 0;

	if (data->size == 0 && hd.mode == 0 && namesize == 11 + 1 && !memcmp (*name, "TRAILER!!!", 11)) {
		*ofs = 0;
		return GRUB_ERR_NONE;
	}

	const ut64 start = (ut64)data->hofs + sizeof (hd) + namesize;
	const ut64 next = start + data->size + (data->size & 1);
	if (next > UT32_MAX) {
		grub_free (*name);
		*name = NULL;
		return grub_error (GRUB_ERR_OUT_OF_RANGE, "cpio member exceeds archive offset range");
	}
	data->dofs = start;
	*ofs = next;
#else
	struct head hd;

	if (grub_disk_read (data->disk, 0, data->hofs, sizeof (hd), &hd)) {
		return grub_errno;
	}

	if (!hd.name[0]) {
		*ofs = 0;
		return GRUB_ERR_NONE;
	}

	if (memcmp (hd.magic, MAGIC_USTAR, sizeof (MAGIC_USTAR) - 1)) {
		return grub_error (GRUB_ERR_BAD_FS, "invalid tar archive");
	}

	char size[sizeof (hd.size) + 1] = {0};
	memcpy (size, hd.size, sizeof (hd.size));
	const ut64 bytes = grub_strtoull (size, NULL, 8);
	const ut64 start = (ut64)data->hofs + GRUB_DISK_SECTOR_SIZE;
	const ut64 next = start + R_ROUND (bytes, GRUB_DISK_SECTOR_SIZE);
	if (next > UT32_MAX) {
		return grub_error (GRUB_ERR_OUT_OF_RANGE, "tar member exceeds archive offset range");
	}
	char path[sizeof (hd.prefix) + sizeof (hd.name) + 3];
	const bool prefix = !hd.magic[5] && hd.prefix[0];
	snprintf (path, sizeof (path), "%.*s%s%.*s%s", prefix? (int)sizeof (hd.prefix): 0,
		hd.prefix, prefix? "/": "", (int)sizeof (hd.name), hd.name, hd.typeflag == '5'? "/": "");
	const char *member = path;
	while (!strncmp (member, "./", 2)) {
		member += 2;
	}
	*name = grub_strdup (member);
	if (!*name) {
		return grub_errno;
	}
	data->size = bytes;
	data->dofs = start;
	*ofs = next;
#endif
	return GRUB_ERR_NONE;
}

static struct grub_cpio_data *
grub_cpio_mount(grub_disk_t disk) {
	struct head hd;
	struct grub_cpio_data *data;
	int test;

	if (grub_disk_read (disk, 0, 0, sizeof (hd), &hd)) {
		goto fail;
	}

#ifndef MODE_USTAR
	grub_cpio_convert_header (&hd);
	test = hd.magic != MAGIC_BCPIO;
#else
	test = memcmp (hd.magic, MAGIC_USTAR, sizeof (MAGIC_USTAR) - 1);
#endif
	if (test) {
		goto fail;
	}

	data = (struct grub_cpio_data *)grub_malloc (sizeof (*data));
	if (!data) {
		goto fail;
	}

	data->disk = disk;

	return data;

fail:
	grub_error (GRUB_ERR_BAD_FS, "not a "
#ifdef MODE_USTAR
				"tar"
#else
				"cpio"
#endif
				" filesystem");
	return 0;
}

static grub_err_t
grub_cpio_dir(grub_device_t device, const char *path, int(*hook)(const char *filename, const struct grub_dirhook_info *info, void *closure), void *closure) {
	struct grub_cpio_data *data = grub_cpio_mount (device->disk);
	if (!data) {
		return grub_errno;
	}
	const char *dir = path + 1;
	size_t len = strlen (dir);
	while (len && dir[len - 1] == '/') {
		len--;
	}
	char *prev = NULL;
	bool found = !len;
	data->hofs = 0;
	while (hook) {
		char *name = NULL;
		grub_uint32_t next = 0;
		if (grub_cpio_find_file (data, &name, &next)) {
			break;
		}
		if (!next) {
			grub_free (name);
			break;
		}
		data->hofs = next;
		if (len && (strncmp (dir, name, len) || name[len] != '/')) {
			grub_free (name);
			continue;
		}
		found = true;
		char *child = name + len;
		while (*child == '/') {
			child++;
		}
		char *slash = strchr (child, '/');
		if (slash) {
			*slash = 0;
		}
		if (!*child || (prev && !strcmp (prev, name))) {
			grub_free (name);
			continue;
		}
		struct grub_dirhook_info info = {0};
		info.dir = slash != NULL;
		info.size = info.dir? 0: data->size;
		grub_free (prev);
		prev = name;
		if (hook (child, &info, closure)) {
			break;
		}
	}
	grub_free (prev);
	grub_free (data);
	if (!found && !grub_errno) {
		return grub_error (GRUB_ERR_FILE_NOT_FOUND, "directory not found");
	}
	return grub_errno;
}

static grub_err_t
grub_cpio_open(grub_file_t file, const char *name) {
	struct grub_cpio_data *data = NULL;
	grub_uint32_t ofs = 0;
	char *fn = NULL;
	int i, j;

	data = grub_cpio_mount (file->device->disk);
	if (!data) {
		goto fail;
	}

	data->hofs = 0;
	while (1) {
		if (grub_cpio_find_file (data, &fn, &ofs)) {
			goto fail;
		}

		if (!ofs) {
			grub_error (GRUB_ERR_FILE_NOT_FOUND, "file not found");
			break;
		}

		/* Compare NAME and FN by hand in order to cope with duplicate
		slashes.  */
		i = 0;
		j = 0;
		while (name[i] == '/') {
			i++;
		}
		while (1) {
			if (fn && name[i] != fn[j]) {
				goto no_match;
			}

			if (name[i] == '\0') {
				break;
			}

			while (name[i] == '/' && name[i + 1] == '/') {
				i++;
			}

			i++;
			j++;
		}

		if (fn && name[i] != fn[j]) {
			goto no_match;
		}

		file->data = data;
		file->size = data->size;
		grub_free (fn);

		return GRUB_ERR_NONE;

no_match:

		grub_free (fn);
		fn = NULL;
		data->hofs = ofs;
	}

fail:

	if (data) {
		grub_free (data);
	}

	return grub_errno;
}

static grub_ssize_t
grub_cpio_read(grub_file_t file, char *buf, grub_size_t len) {
	struct grub_cpio_data *data;

	data = file->data;
	return (grub_disk_read (data->disk, 0, data->dofs + file->offset, len, buf))? -1: (grub_ssize_t)len;
}

static grub_err_t
grub_cpio_close(grub_file_t file) {
	grub_free (file->data);

	return grub_errno;
}

#ifndef MODE_USTAR
struct grub_fs grub_cpio_fs = {
	.name = "cpiofs",
	.dir = grub_cpio_dir,
	.open = grub_cpio_open,
	.read = grub_cpio_read,
	.close = grub_cpio_close,
};
#else
struct grub_fs grub_tar_fs = {
	.name = "tarfs",
	.dir = grub_cpio_dir,
	.open = grub_cpio_open,
	.read = grub_cpio_read,
	.close = grub_cpio_close,
};
#endif
