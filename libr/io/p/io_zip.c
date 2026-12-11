/* radare - LGPL - Copyright 2012-2026 - dso, pancake */

#include <r_io.h>
#include <r_lib.h>
#include <errno.h>
#include <zip.h>

// limits to avoid memory exhaustion with crafted archives (zipbombs)
#define R_IO_ZIP_MAX_ENTRY_SIZE (1ULL << 30) /* 1 GiB per entry */
#define R_IO_ZIP_MAX_TOTAL_SIZE (2ULL << 30) /* 2 GiB for all the entries in *all:// */
#define R_IO_ZIP_MAX_ENTRIES 4096
#define R_IO_ZIP_MAX_RATIO 1000
#define R_IO_ZIP_RATIO_SLACK (1024 * 1024)

typedef enum {
	R_IO_PARENT_ZIP = 0x0001,
	R_IO_CHILD_FILE = 0x0002,
	R_IO_NEW_FILE = 0x0004,
	R_IO_EXISTING_FILE = 0x0008,
	R_IO_MODIFIED_FILE = 0x0010,
	R_IO_DELETED_FILE = 0x0020,
} R_IO_ZIP_ARCHIVE_TYPE;

typedef struct r_io_zip_uri_const_t {
	const char *name;
	ut32 len;
} RIOZipConstURI;

static RIOZipConstURI ZIP_URIS[] = {
	{ "zip://", 6 },
	{ "ipa://", 6 },
	{ "jar://", 6 },
	{ NULL, 0 }
};

static RIOZipConstURI ZIP_ALL_URIS[] = {
	{ "apk://", 6 },
	{ "zip0://", 7 },
	{ "zipall://", 9 },
	{ "apkall://", 9 },
	{ "ipaall://", 9 },
	{ "jarall://", 9 },
	{ NULL, 0 }
};

// the archive a *all:// open lists, kept for the lazy loads of its entries:
// reopening it per entry validates every local header each time (quadratic)
typedef struct r_io_zip_archive_t {
	struct zip *za;
	int refs;
} RIOZipArchive;

typedef struct r_io_zfo_t {
	char *name;
	char *archivename;
	int mode;
	int rw;
	int fd;
	int opened;
	ut64 entry;
	int perm;
	ut8 modified;
	RBuffer *b;
	char *password;
	ut8 encryption_value;
	RIO *io_backref;
	RIOZipArchive *archive;
} RIOZipFileObj;

static bool r_io_zip_has_uri_substr(const char *file) {
	return (file && strstr (file, "://"));
}

static bool r_io_zip_check_uri_many(const char *file) {
	int i;
	if (r_io_zip_has_uri_substr (file)) {
		for (i = 0; ZIP_ALL_URIS[i].name; i++) {
			if (!strncmp (file, ZIP_ALL_URIS[i].name, ZIP_ALL_URIS[i].len) && file[ZIP_ALL_URIS[i].len]) {
				return true;
			}
		}
	}
	return false;
}

static bool r_io_zip_check_uri(const char *file) {
	int i;
	if (r_io_zip_has_uri_substr (file)) {
		for (i = 0; ZIP_URIS[i].name; i++) {
			if (!strncmp (file, ZIP_URIS[i].name, ZIP_URIS[i].len) && file[ZIP_URIS[i].len]) {
				return true;
			}
		}
	}
	return false;
}

static bool r_io_zip_plugin_open(RIO *io, const char *file, bool many) {
	if (io && file) {
		if (many) {
			return r_io_zip_check_uri_many (file);
		}
		return r_io_zip_check_uri (file);
	}
	return false;
}

static inline const char *ziperrmsg(int zip_errorp) {
	switch (zip_errorp) {
	case ZIP_ER_INVAL: return "Invalid file name (NULL)";
	case ZIP_ER_OPEN: return "File could not be opened";
	case ZIP_ER_NOENT: return "File does not exist";
	case ZIP_ER_READ: return "Read error occurred";
	case ZIP_ER_NOZIP: return "File is not a valid ZIP archive";
	case ZIP_ER_INCONS: return "ZIP file had some inconsistencies";
	default: return "Something bad happened, get your debug on";
	}
}

static struct zip *r_io_zip_open_archive(const char *archivename, ut32 perm, int mode, int rw) {
	R_RETURN_VAL_IF_FAIL (archivename, NULL);
	if (rw & R_PERM_W) {
		R_LOG_ERROR ("Opening zip archives in write mode is not supported");
		return NULL;
	}
	// zip_open reads the file itself, so apply the same rules as r_sandbox_open
	if (!r_sandbox_check (R_SANDBOX_GRAIN_DISK) || (r_sandbox_enable (false) && !r_sandbox_check_path (archivename))) {
		R_LOG_ERROR ("Sandbox prevents accessing zip archive '%s'", archivename);
		return NULL;
	}
	(void)mode; // unused
	int zip_errorp;
	struct zip *za = zip_open (archivename, perm, &zip_errorp);
	if (!za) {
		R_LOG_ERROR ("%s", ziperrmsg (zip_errorp));
	}
	return za;
}

static RBuffer *r_io_zip_read_entry(struct zip_file *zf, ut64 size) {
	if (!size) {
		return r_buf_new ();
	}
	if (size > SIZE_MAX) {
		return NULL;
	}
	ut8 *buf = malloc (size);
	if (!buf) {
		return NULL;
	}
	RBuffer *b = NULL;
	if (zip_fread (zf, buf, size) == (zip_int64_t)size) {
		b = r_buf_new_with_pointers (buf, size, true);
	}
	if (!b) {
		free (buf);
	}
	return b;
}

static bool r_io_zip_entry_size_ok(struct zip_stat *sb) {
	const ut64 need = ZIP_STAT_SIZE | ZIP_STAT_COMP_SIZE;
	if ((sb->valid & need) != need) {
		return false;
	}
	const char *name = r_str_get (sb->name);
	if (sb->size > R_IO_ZIP_MAX_ENTRY_SIZE) {
		R_LOG_ERROR ("Entry '%s' is too large (%" PFMT64u " bytes)", name, (ut64)sb->size);
		return false;
	}
	if (sb->size > R_IO_ZIP_RATIO_SLACK && sb->comp_size < (sb->size - R_IO_ZIP_RATIO_SLACK) / R_IO_ZIP_MAX_RATIO) {
		R_LOG_ERROR ("Entry '%s' has a suspicious compression ratio, possible zipbomb", name);
		return false;
	}
	return true;
}

static bool r_io_zip_slurp_entry(struct zip *za, RIOZipFileObj *zfo) {
	if (zfo->entry == -1) {
		return false;
	}
	struct zip_stat sb;
	zip_stat_init (&sb);
	if (zip_stat_index (za, zfo->entry, 0, &sb) || !r_io_zip_entry_size_ok (&sb)) {
		return false;
	}
	struct zip_file *zFile = zip_fopen_index (za, zfo->entry, 0);
	if (!zFile) {
		return false;
	}
	RBuffer *b = r_io_zip_read_entry (zFile, sb.size);
	zip_fclose (zFile);
	if (!b) {
		return false;
	}
	r_unref (zfo->b);
	zfo->b = b;
	zfo->opened = true;
	return true;
}

// entries opened via *all:// are inflated on first access to keep memory bounded
static bool r_io_zip_load(RIOZipFileObj *zfo) {
	if (zfo->opened || zfo->entry == -1) {
		return true;
	}
	zfo->opened = true;
	struct zip *za = zfo->archive? zfo->archive->za: r_io_zip_open_archive (zfo->archivename, zfo->perm, zfo->mode, zfo->rw);
	if (!za) {
		return false;
	}
	const bool ok = r_io_zip_slurp_entry (za, zfo);
	if (!zfo->archive) {
		zip_close (za);
	}
	if (!ok) {
		R_LOG_WARN ("Cannot inflate '%s'", zfo->name);
	}
	return ok;
}

static RList *r_io_zip_get_files(char *archivename, ut32 perm, int mode, int rw) {
	struct zip *za = r_io_zip_open_archive (archivename, perm, mode, rw);
	if (!za) {
		return NULL;
	}
	RList *files = r_list_newf (free);
	ut64 i, num_entries = zip_get_num_files (za);
	for (i = 0; i < num_entries; i++) {
		struct zip_stat sb;
		zip_stat_init (&sb);
		zip_stat_index (za, i, 0, &sb);
		r_list_append (files, strdup (sb.name));
	}
	zip_close (za);
	return files;
}

static int r_io_zip_flush_file(RIOZipFileObj *zfo) {
	int res = false;
	if (!zfo) {
		return res;
	}
	struct zip *za = r_io_zip_open_archive (
		zfo->archivename, zfo->perm, zfo->mode, zfo->rw);
	if (!za) {
		return res;
	}

	ut64 tmpsz;
	const ut8 *tmp = r_buf_data (zfo->b, &tmpsz);
	struct zip_source *s = zip_source_buffer (za, tmp, tmpsz, 0);
	bool source_owned = true; /* Track whether source ownership was transferred to archive */
	if (s) {
		if (zfo->entry != -1) {
			if (zip_replace (za, zfo->entry, s) == 0) {
				source_owned = false; /* Ownership transferred to archive */
				res = true;
			}
		} else if (zfo->name) {
			if (zip_add (za, zfo->name, s) == 0) {
				source_owned = false; /* Ownership transferred to archive */
				zfo->entry = zip_name_locate (za, zfo->name, 0);
				res = true;
			}
		}
	}
	zip_close (za);
	if (s && source_owned) {
		zip_source_free (s);
	}
	return res;
}

static void r_io_zip_free_zipfileobj(RIOZipFileObj *zfo) {
	if (!zfo) {
		return;
	}
	if (zfo->modified) {
		r_io_zip_flush_file (zfo);
	}
	if (zfo->archive && --zfo->archive->refs < 1) {
		zip_close (zfo->archive->za);
		free (zfo->archive);
	}
	free (zfo->archivename);
	free (zfo->name);
	free (zfo->password);
	r_unref (zfo->b);
	free (zfo);
}

static RIOZipFileObj *r_io_zip_create_new_file(const char *archivename, const char *filename, struct zip_stat *sb, ut32 perm, int mode, int rw) {
	RIOZipFileObj *zfo = R_NEW0 (RIOZipFileObj);
	zfo->b = r_buf_new ();
	zfo->archivename = strdup (archivename);
	zfo->name = strdup (sb? sb->name: filename);
	zfo->entry = !sb? -1: sb->index;
	zfo->fd = r_num_rand (0xFFFF); // XXX: Use r_io_fd api
	zfo->perm = perm;
	zfo->mode = mode;
	zfo->rw = rw;
	return zfo;
}

/* The file can be a file in the archive or ::[num].  */
static RIOZipFileObj *alloc_zipfileobj(const char *archivename, const char *filename, ut32 perm, int mode, int rw) {
	RIOZipFileObj *zfo = NULL;
	struct zip_stat sb;
	struct zip *za = r_io_zip_open_archive (archivename, perm, mode, rw);
	if (!za) {
		return NULL;
	}
	ut64 i, num_entries = zip_get_num_files (za);
	for (i = 0; i < num_entries; i++) {
		zip_stat_init (&sb);
		zip_stat_index (za, i, 0, &sb);
		if (sb.name) {
			if (!strcmp (sb.name, filename)) {
				zfo = r_io_zip_create_new_file (
					archivename, filename, &sb, perm, mode, rw);
				r_io_zip_slurp_entry (za, zfo);
				break;
			}
		}
	}
	if (!zfo) {
		zfo = r_io_zip_create_new_file (archivename,
			filename,
			NULL,
			perm,
			mode,
			rw);
	}
	zip_close (za);
	return zfo;
}

static int perms_for_file(const char *name) {
	static const char *const exec_exts[] = {
		".so", ".exe", ".dll", ".dylib", ".dex", ".class",
	};
	const char *ext = strrchr (r_file_basename (name), '.');
	if (!ext) {
		return R_PERM_RX;
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (exec_exts); i++) {
		if (!r_str_casecmp (ext, exec_exts[i])) {
			return R_PERM_RX;
		}
	}
	return R_PERM_R;
}

// Below this line are the r_io_zip plugin APIs
static RList *r_io_zip_open_many(RIO *io, const char *file, int rw, int mode) {
	char *zip_filename = NULL, *zip_uri;

	if (!r_io_zip_plugin_open (io, file, true)) {
		return NULL;
	}

	zip_uri = strdup (file);
	if (!zip_uri) {
		return NULL;
	}
	// 1) Tokenize to the '//' and find the base file directory ('/')
	zip_filename = strstr (zip_uri, "//");
	if (zip_filename && zip_filename[2]) {
		if (zip_filename[0] && zip_filename[0] == '/' &&
			zip_filename[1] && zip_filename[1] == '/') {
			*zip_filename++ = 0;
		}
		*zip_filename++ = 0;
	} else {
		free (zip_uri);
		return NULL;
	}

	int perm = 0;
	struct zip_stat sb;
	struct zip *za = r_io_zip_open_archive (zip_filename, perm, mode, rw);
	if (!za) {
		free (zip_uri);
		return NULL;
	}
	RIOZipArchive *archive = NULL;
	RList *list_fds = r_list_new ();
	if (!list_fds) {
		zip_close (za);
		free (zip_uri);
		return NULL;
	}
	ut64 i, num_entries = zip_get_num_files (za);
	ut64 total = 0;
	for (i = 0; i < num_entries; i++) {
		zip_stat_init (&sb);
		if (zip_stat_index (za, i, 0, &sb) || !sb.name) {
			continue;
		}
		bool append = false;
		if (r_str_startswith (file, "apkall://") || r_str_startswith (file, "apk://")) {
			if (!strcmp (sb.name, "AndroidManifest.xml")) {
				append = true;
			} else if (r_str_endswith (sb.name, ".dex")) {
				append = true;
			}
		} else {
			append = true;
		}
		if (append) {
			if (r_list_length (list_fds) >= R_IO_ZIP_MAX_ENTRIES) {
				R_LOG_WARN ("Too many entries, only the first %d are opened", R_IO_ZIP_MAX_ENTRIES);
				break;
			}
			if (sb.size > R_IO_ZIP_MAX_TOTAL_SIZE - total) {
				R_LOG_WARN ("Archive contents exceed the %" PFMT64u " bytes budget, stopping at '%s'", (ut64)R_IO_ZIP_MAX_TOTAL_SIZE, sb.name);
				break;
			}
			if (!r_io_zip_entry_size_ok (&sb)) {
				continue;
			}
			RIOZipFileObj *zfo = r_io_zip_create_new_file (zip_filename, sb.name, &sb, perm, mode, rw);
			total += sb.size;
			zfo->io_backref = io;
			char *name = r_str_newf ("zip://%s//%s", zip_filename, sb.name);
			int perms = perms_for_file (sb.name);
			RIODesc *res = r_io_desc_new (io, &r_io_plugin_zip, name, perms, mode, zfo);
			free (name);
			if (!res) {
				r_io_zip_free_zipfileobj (zfo);
				continue;
			}
			if (!archive) {
				archive = R_NEW0 (RIOZipArchive);
				archive->za = za;
			}
			zfo->archive = archive;
			archive->refs++;
			r_list_append (list_fds, res);
			if (r_str_startswith (file, "zip0://")) {
				break;
			}
		}
	}

	if (!archive) {
		zip_close (za);
	}
	free (zip_uri);
	return list_fds;
}

static char *r_io_zip_get_by_file_idx(const char *archivename, const char *idx, ut32 perm, int mode, int rw) {
	if (!idx || !isdigit ((ut8)*idx)) {
		return NULL;
	}
	char *end;
	errno = 0;
	ut64 file_idx = strtoull (idx, &end, 10);
	if (errno == ERANGE || *end) {
		return NULL;
	}
	struct zip *za = r_io_zip_open_archive (archivename, perm, mode, rw);
	if (!za) {
		return NULL;
	}
	struct zip_stat sb;
	zip_stat_init (&sb);
	char *filename = !zip_stat_index (za, file_idx, 0, &sb) && sb.name? strdup (sb.name): NULL;
	zip_close (za);
	return filename;
}

static RIODesc *r_io_zip_open(RIO *io, const char *file, int rw, int mode) {
	if (!r_io_zip_plugin_open (io, file, false)) {
		return NULL;
	}
	char *zip_uri = strdup (file);
	if (!zip_uri) {
		return NULL;
	}
	RIODesc *res = NULL;
	char *zip_filename = NULL;
	char *zip_filename_alloc = NULL;
	char *filename_in_zipfile = NULL;

	char *pikaboo = strstr (zip_uri, "://");
	if (pikaboo) {
		char *dslash = strstr (pikaboo + 3, "//");
		if (dslash) {
			zip_filename_alloc = strdup (dslash);
			zip_filename = zip_filename_alloc;
		}
		if (!zip_filename) {
			if (r_str_startswith (zip_uri, "ipa://")) {
				zip_filename_alloc = strdup (pikaboo + 3);
				zip_filename = zip_filename_alloc;
				RList *files = r_io_zip_get_files (zip_filename, 0, mode, rw);
				if (files) {
					char *name;
					RListIter *iter;
					r_list_foreach (files, iter, name) {
						char *bin_name = strstr (name, ".app/");
						if (bin_name) {
							const char *slash = r_str_rchr (name, bin_name, '/');
							if (slash) {
								bin_name = r_str_ndup (slash + 1, (bin_name - slash) - 1);
								char *chkstr = r_str_newf ("Payload/%s.app/%s", bin_name, bin_name);
								if (!strcmp (name, chkstr)) {
									free (zip_filename_alloc);
									zip_filename_alloc = r_str_newf ("//%s", chkstr);
									zip_filename = zip_filename_alloc;
									free (chkstr);
									free (bin_name);
									break;
								}
								free (chkstr);
								free (bin_name);
							}
						}
					}
					r_list_free (files);
				}
			} else {
				zip_filename_alloc = strdup (pikaboo + 1);
				zip_filename = zip_filename_alloc;
			}
		} else {
			free (zip_filename_alloc);
			zip_filename_alloc = strdup (pikaboo + 1);
			zip_filename = zip_filename_alloc;
		}
	}
	if (zip_filename && zip_filename[1] && zip_filename[2]) {
		if (zip_filename[0] == '/' && zip_filename[1] == '/') {
			*zip_filename++ = 0;
		}
		*zip_filename++ = 0;

		char *sep = strstr (zip_filename, "//");
		if (sep && sep[2]) {
			*sep++ = 0;
			*sep++ = 0;
			filename_in_zipfile = strdup (sep);
		} else if ((sep = strstr (zip_filename, "::")) && sep[2]) {
			*sep++ = 0;
			*sep++ = 0;
			ut32 idx_perm = (rw & R_PERM_W)? ZIP_CREATE: ZIP_RDONLY;
			filename_in_zipfile = r_io_zip_get_by_file_idx (zip_filename, sep, idx_perm, mode, rw);
			if (!filename_in_zipfile) {
				R_LOG_ERROR ("Cannot open ZIP member at index '%s'", sep);
				goto beach;
			}
		} else {
			filename_in_zipfile = strdup (zip_filename);
			free (zip_filename_alloc);
			zip_filename_alloc = strdup (pikaboo + 3);
			zip_filename = zip_filename_alloc;
			if (!strcmp (zip_filename, filename_in_zipfile)) {
				R_FREE (filename_in_zipfile);
			}
		}
	}

	if (!filename_in_zipfile) {
		R_LOG_ERROR ("ZIP member required: use zip://archive.zip//path or zip://archive.zip::index");
		R_LOG_INFO ("List files with: rafs2 -t zip -l / archive.zip");
		R_LOG_INFO ("Use zipall://archive.zip to open all files or zip0://archive.zip to open the first");
	} else {
		ut32 perm = (rw & R_PERM_W)? ZIP_CREATE: ZIP_RDONLY;
		RIOZipFileObj *zfo = alloc_zipfileobj (zip_filename, filename_in_zipfile, perm, mode, rw);
		if (zfo) {
			if (zfo->entry == -1) {
				if (rw & R_PERM_W) {
					R_LOG_WARN ("File did not exist, creating a new one");
				} else {
					R_LOG_ERROR ("File '%s' not found in archive", filename_in_zipfile);
					r_io_zip_free_zipfileobj (zfo);
					zfo = NULL;
				}
			}
			if (zfo) {
				zfo->io_backref = io;
				// the entry name is untrusted, never register it as a uri on its own
				char *uri = r_str_newf ("zip://%s//%s", zip_filename, zfo->name);
				res = r_io_desc_new (io, &r_io_plugin_zip, uri, rw, mode, zfo);
				free (uri);
			}
		}
		if (!res) {
			R_LOG_ERROR ("Failed to open the archive %s and file %s", zip_filename, filename_in_zipfile);
		}
	}
beach:
	free (filename_in_zipfile);
	free (zip_uri);
	free (zip_filename_alloc);
	return res;
}

static ut64 r_io_zip_lseek(RIO *io, RIODesc *fd, ut64 offset, int whence) {
	if (!fd || !fd->data) {
		return -1;
	}

	RIOZipFileObj *zfo = fd->data;
	if (!r_io_zip_load (zfo)) {
		return -1;
	}
	ut64 seek_val = r_buf_tell (zfo->b);
	switch (whence) {
	case R_IO_SEEK_SET:
		seek_val = (r_buf_size (zfo->b) < offset)? r_buf_size (zfo->b): offset;
		break;
	case R_IO_SEEK_CUR:
		seek_val = (r_buf_size (zfo->b) < (offset + r_buf_tell (zfo->b)))? r_buf_size (zfo->b): offset + r_buf_tell (zfo->b);
		break;
	case R_IO_SEEK_END:
		seek_val = r_buf_size (zfo->b);
		break;
	}
	r_buf_seek (zfo->b, seek_val, R_BUF_SET);
	return seek_val;
}

static int r_io_zip_read(RIO *io, RIODesc *fd, ut8 *buf, int count) {
	if (!fd || !fd->data || !buf) {
		return -1;
	}
	RIOZipFileObj *zfo = fd->data;
	if (!r_io_zip_load (zfo)) {
		return -1;
	}
	if (r_buf_size (zfo->b) < io->off) {
		io->off = r_buf_size (zfo->b);
	}
#if 0
	int r = r_buf_read_at (zfo->b, io->off, buf, count);
	if (r >= 0) {
		r_buf_seek (zfo->b, r, R_BUF_CUR);
	}
#else
	const ut64 off = r_buf_tell (zfo->b);
	const int r = r_buf_read (zfo->b, buf, count);
	r_buf_seek (zfo->b, off + r, R_BUF_SET);
#endif
	return r;
}

static int r_io_zip_realloc_buf(RIOZipFileObj *zfo, int count) {
	return r_buf_resize (zfo->b, r_buf_tell (zfo->b) + count);
}

static bool r_io_zip_truncate_buf(RIOZipFileObj *zfo, int size) {
	return r_buf_resize (zfo->b, size > 0? size: 0);
}

static bool r_io_zip_resize(RIO *io, RIODesc *fd, ut64 size) {
	RIOZipFileObj *zfo;
	if (!fd || !fd->data) {
		return false;
	}
	zfo = fd->data;
	if (r_io_zip_load (zfo) && r_io_zip_truncate_buf (zfo, size)) {
		zfo->modified = 1;
		r_io_zip_flush_file (zfo);
		return true;
	}
	return false;
}

static int r_io_zip_write(RIO *io, RIODesc *fd, const ut8 *buf, int count) {
	if (!fd || !fd->data || !buf) {
		return -1;
	}
	RIOZipFileObj *zfo = fd->data;
	if (!(zfo->rw & R_PERM_W) || !r_io_zip_load (zfo)) {
		return -1;
	}
	if (r_buf_tell (zfo->b) + count >= r_buf_size (zfo->b)) {
		r_io_zip_realloc_buf (zfo, count);
	}
	const ut64 off = r_buf_tell (zfo->b);
	const int ret = r_buf_write (zfo->b, buf, count);
	zfo->modified = 1;
	r_buf_seek (zfo->b, off + ret, R_BUF_SET);
	r_io_zip_flush_file (zfo);
	return ret;
}

static bool r_io_zip_close(RIODesc *fd) {
	if (!fd || !fd->data) {
		return false;
	}
	RIOZipFileObj *zfo = fd->data;
	r_io_zip_free_zipfileobj (zfo);
	zfo = fd->data = NULL;
	return true;
}

RIOPlugin r_io_plugin_zip = {
	.meta = {
		.author = "pancake",
		.name = "zip",
		.desc = "Open zip files",
		.license = "BSD-3-Clause",
	},
	.uris = "zip://,apk://,ipa://,jar://,zip0://,zipall://,apkall://,ipaall://,jarall://",
	.open = r_io_zip_open,
	.open_many = r_io_zip_open_many,
	.write = r_io_zip_write,
	.read = r_io_zip_read,
	.close = r_io_zip_close,
	.seek = r_io_zip_lseek,
	.check = r_io_zip_plugin_open,
	.resize = r_io_zip_resize,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_IO,
	.data = &r_io_plugin_zip,
	.version = R2_VERSION
};
#endif
