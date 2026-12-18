#ifndef R2_FS_H
#define R2_FS_H

#include <r_types.h>
#include <r_list.h>
#include <r_bind.h> // RCoreBind
#include <r_io.h> // RIOBind
#include <r_util.h>
#include <r_cons.h>

#ifdef __cplusplus
extern "C" {
#endif

R_LIB_VERSION_HEADER (r_fs);

struct r_fs_plugin_t;
struct r_fs_root_t;
struct r_fs_t;

typedef struct r_fs_t {
	RIOBind iob;
	RCoreBind cob;
	RConsBind csb;
	RList /*<RFSRoot>*/ *roots;
	void *ptr;
	RLibStore *libstore;
	ut64 next_mount_id;
} RFS;

typedef struct r_fs_partition_plugin_t {
	const char *name;
} RFSPartitionPlugin;

typedef struct r_fs_file_t {
	char *name;
	char *path;
	ut64 off;
	ut64 id;
	ut64 size;
	ut32 flags;
	char type;
	ut8 *data;
	ut32 uid; // owner
	ut32 gid; // group
	ut32 perm; // rwx
	ut64 time;
	struct r_fs_root_t *root;
	void *ptr; // internal pointer
	// Populated only when the file is a loadable bin inside a container.
	// r_fs_file_free takes ownership and frees all of these.
	RBuffer *buf;      // zero-copy slice of the container, or decompressed bytes
	char *arch;        // "arm", "x86", ...; NULL when unknown
	char *machine;     // cpu subtype / abi string
	char *btype;       // bin type (exec, dyn, ...)
	const char *container; // name of the producing fs plugin; do not free
	int bits;
	// Original universal Mach-O table values, including CPU capability bits.
	ut32 cpu_type;
	ut32 cpu_subtype;
	ut32 align_exponent;
	bool hidden;
} RFSFile;

typedef struct r_fs_root_t {
	char *path;
	ut64 delta;
	char *options;
	struct r_fs_plugin_t *p;
	void *ptr;
	// Backing IO fd for container filesystems (fatmacho, etc). -1 when not
	// applicable. Closing this fd while the mount is active breaks slice
	// reads, so o- refuses to close fds held by a mount.
	int fd;
	// TODO: deprecate
	RIOBind iob;
	RCoreBind cob;
	// plugin state shared between handles, kept only while r_fs_batch is enabled
	bool batch;
	void *cache;
	void (*cache_free)(void *cache);
	ut64 mount_id;
} RFSRoot;

typedef struct {
	ut64 logical;
	ut64 physical;
	ut64 size;
	ut32 flags;
} RFSRange;

// The range is borrowed; return false to stop enumeration.
typedef bool (*RFSRangeCb)(const RFSRange *range, void *user);

enum {
	R_FS_WALK_PARTIAL = -3,
	R_FS_WALK_UNSUPPORTED = -2,
	R_FS_WALK_ERROR = -1,
	R_FS_WALK_STOPPED = 0,
	R_FS_WALK_COMPLETE = 1,
};

enum {
	R_FS_RANGE_FREE = 1,
	R_FS_RANGE_ALLOCATED = 2,
	R_FS_RANGE_ORPHAN = 4,
	R_FS_RANGE_BAD = 8,
	R_FS_RANGE_UNKNOWN = 16,
	R_FS_RANGE_HEURISTIC = 32,
	R_FS_RANGE_SPARSE = 64,
	R_FS_RANGE_UNWRITTEN = 128,
	R_FS_RANGE_SLACK = 256,
};

enum {
	R_FS_FILE_DELETED = 1,
	R_FS_FILE_HEURISTIC = 2,
	R_FS_FILE_PARTIAL = 4,
	R_FS_FILE_CONFLICT = 8,
	R_FS_FILE_ORPHAN = 16,
	R_FS_FILE_CARVED = 32,
	R_FS_FILE_UNKNOWN = 64,
	R_FS_FILE_NAME_LOST = 128,
	R_FS_FILE_SIZE_UNKNOWN = 256,
	R_FS_FILE_CHECKSUM_VALID = 512,
	R_FS_FILE_CHECKSUM_INVALID = 1024,
	R_FS_FILE_EVIDENCE = 2048, // Directory entry owns evidence in ptr, never a plugin handle.
};

// Only populated for forensic directory results. Unknown numbers are UT64_MAX.
typedef struct {
	const char *source; // Static plugin string.
	char *comment;
	ut64 record, parent, metadata, logical, available;
	ut64 first, next, generation, transaction, deleted_at;
	ut64 object, protection, streams, parent_generation;
} RFSFileEvidence;

static inline RFSFileEvidence *r_fs_file_evidence(const RFSFile *file) {
	return file && (file->flags & R_FS_FILE_EVIDENCE)? (RFSFileEvidence *)file->ptr: NULL;
}

static inline RFSFileEvidence *r_fs_file_add_evidence(RFSFile *file, const char *source) {
	R_RETURN_VAL_IF_FAIL (file && !file->ptr && source, NULL);
	RFSFileEvidence *ev = R_NEW (RFSFileEvidence);
	ev->source = source;
	ev->comment = NULL;
	ev->record = ev->parent = ev->metadata = ev->logical = ev->available = UT64_MAX;
	ev->first = ev->next = ev->generation = ev->transaction = ev->deleted_at = UT64_MAX;
	ev->object = ev->protection = ev->streams = ev->parent_generation = UT64_MAX;
	file->flags |= R_FS_FILE_EVIDENCE;
	file->ptr = ev;
	return ev;
}

enum {
	R_FS_OPEN_CHAIN = 0,
	R_FS_OPEN_CONTIGUOUS = 1,
	R_FS_OPEN_RECOVER = 2,
	R_FS_OPEN_SALVAGE = 4,
};

typedef enum {
	R_FS_VERSION_MATCH_IDENTITY,
	R_FS_VERSION_MATCH_OBJECT,
	R_FS_VERSION_MATCH_PATH,
} RFSVersionMatch;

// Copy by value. Valid on the original mount while its backing image is unchanged.
typedef struct {
	ut64 mount_id; // Zero when the version has no reopenable reference.
	ut64 id;
	ut64 generation;
	ut64 transaction;
	ut64 view; // Plugin-specific view selector.
	ut64 record; // Plugin-specific record selector.
} RFSVersionRef;

typedef struct {
	const RFSRoot *root;
	const char *source; // current, snapshot, backup, journal or catalog
	const char *R_NULLABLE name; // Recorded basename, when known.
	const char *R_NULLABLE mount_options; // Options to reopen this view at root->delta.
	ut64 id; // Entry ID for r_fs_open_id in the indicated view, or UT64_MAX.
	ut64 object_id; // Filesystem object identity, such as an inode or CNID.
	ut64 generation; // Object generation or UT64_MAX when unavailable.
	ut64 transaction; // Opaque filesystem transaction identifier, or UT64_MAX.
	ut64 size;
	ut32 flags; // R_FS_FILE_* evidence flags.
	RFSVersionMatch match;
	RFSVersionRef ref;
} RFSVersion;

// The record and its pointers are borrowed during the callback. Return false to stop.
typedef bool (*RFSVersionCb)(const RFSVersion *version, void *user);

typedef struct r_fs_plugin_t {
	RPluginMeta meta;
	RFSFile* (*slurp)(RFSRoot *root, const char *path);
	RFSFile* (*open)(RFSRoot *root, const char *path, bool create);
	bool (*unlink)(RFSRoot *root, const char *path);
	int (*write)(RFSFile *fs, ut64 addr, const ut8 *data, int len);
	int (*read)(RFSFile *fs, ut64 addr, int len);
	void (*close)(RFSFile *fs);
	RList *(*dir)(RFSRoot *root, const char *path, ut64 id, int view);
	RFSFile *(*open_id)(RFSRoot *root, ut64 id, ut32 flags);
	int (*extents)(RFSFile *file, RFSRangeCb cb, void *user);
	int (*ranges)(RFSRoot *root, ut32 flags, RFSRangeCb cb, void *user);
	bool (*mkdir)(RFSRoot *root, const char *path);
	bool (*init)(void);
	void (*fini)(void);
	bool (*mount)(RFSRoot *root);
	void (*umount)(RFSRoot *root);
	/* callback to run plugin-specific commands (e.g. m:cmd) */
	bool (*cmd)(RFS *fs, const char *cmd);
	/* callback to print filesystem-specific details */
	void (*details)(RFSRoot *root, RStrBuf *sb);
	/* optional: enumerate loadable bins inside a container buffer. Returns
	 * NULL when the plugin is not a bin container or the buffer doesn't
	 * match. Each entry must have ->buf populated (zero-copy slice or
	 * fresh buffer) plus arch/bits/machine/btype when known. */
	RList/*<RFSFile>*/ *(*bins)(RBuffer *buf);
	// R2_640: path is relative to root or NULL when selecting by entry ID.
	int (*versions)(RFSRoot *root, const char *R_NULLABLE path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *R_NULLABLE brk);
	// cmd is the plugin command without a filesystem name or mountpoint.
	bool (*cmd_at)(RFS *fs, RFSRoot *root, const char *cmd);
	RFSFile *(*open_version)(RFSRoot *root, const RFSVersionRef *ref);
} RFSPlugin;

typedef struct r_fs_partition_t {
	int number;
	ut64 start;
	ut64 length;
	int index;
	int type;
} RFSPartition;

typedef struct r_fs_shell_t {
	RCons *cons;
	char *cwd;
	void (*set_prompt)(RLine *line, const char *prompt);
	const char* (*readline)(RCons *cons);
	bool (*hist_add)(RLine *line, const char *text);
} RFSShell;

typedef struct r_fs_type_t {
	const char * const name;
	int bufoff;
	const char * const buf;
	int buflen;
	int byteoff;
	ut8 byte;
	int bytelen;
} RFSType;

static inline RFSShell *r_fs_shell_new(void) {
	return R_NEW0 (RFSShell);
}

static inline void r_fs_shell_free(RFSShell *s) {
	free (s->cwd);
	free (s);
}

#define R_FS_FILE_TYPE_MOUNTPOINT 'm'
#define R_FS_FILE_TYPE_DIRECTORY 'd'
#define R_FS_FILE_TYPE_REGULAR 'r'
#define R_FS_FILE_TYPE_DELETED 'x'
#define R_FS_FILE_TYPE_SPECIAL 's'
#define R_FS_FILE_TYPE_BLOCK 'b'
#define R_FS_FILE_TYPE_CHAR 'c'
#define R_FS_FILE_TYPE_MOUNT 'm'

// symlinked types
#define R_FS_FILE_TYPE_S_MOUNTPOINT 'M'
#define R_FS_FILE_TYPE_S_DIRECTORY 'D'
#define R_FS_FILE_TYPE_S_REGULAR 'R'
#define R_FS_FILE_TYPE_S_DELETED 'X'
#define R_FS_FILE_TYPE_S_SPECIAL 'S'
#define R_FS_FILE_TYPE_S_BLOCK 'B'
#define R_FS_FILE_TYPE_S_CHAR 'C'
#define R_FS_FILE_TYPE_S_MOUNT 'M'

typedef int (*RFSPartitionIterator)(void *disk, void *ptr, void *user);
typedef struct r_fs_partition_type_t {
	const char *name;
	void *ptr; // grub_msdos_partition_map
	RFSPartitionIterator iterate;
	//RFSPartitionIterator parhook;
} RFSPartitionType;
#define R_FS_PARTITIONS_LENGTH (int)(sizeof (partitions)/sizeof (RFSPartitionType)-1)

enum {
	R_FS_VIEW_NORMAL = 1,
	R_FS_VIEW_DELETED = 2,
	R_FS_VIEW_SPECIAL = 4,
	R_FS_VIEW_ALL = 7,
	R_FS_VIEW_FORENSIC = 8, // Opt-in evidence, independent of ordinary visibility.
};

#ifdef R_API
R_API RFS *r_fs_new(void);
R_API void r_fs_free(RFS* fs);

R_API bool r_fs_plugin_add(RFS *fs, RFSPlugin *p);

R_API RFSRoot *r_fs_mount(RFS* fs, const char *fstype, const char *path, ut64 delta);
R_API RFSRoot *r_fs_mount_with_options(RFS* fs, const char *fstype, const char *path, ut64 delta, const char *options);
R_API bool r_fs_umount(RFS* fs, const char *path);
R_API RFSRoot *r_fs_root_by_fd(RFS *fs, int fd);

R_API RFSFile *r_fs_open(RFS* fs, const char *path, bool create);
R_API RFSFile *r_fs_open_id(RFS *fs, const char *mountpoint, ut64 id, ut32 flags);
R_API int r_fs_extents(RFSFile *file, RFSRangeCb cb, void *user);
R_API int r_fs_ranges(RFS *fs, const char *mountpoint, ut32 flags, RFSRangeCb cb, void *user);
// UT64_MAX selects by mounted file path. An entry ID selects within an exact mountpoint.
// R_FS_WALK_COMPLETE describes the search of retained metadata, including an empty result.
// The optional break binding is scoped by this call, and either form of cancellation returns R_FS_WALK_STOPPED.
R_API int r_fs_versions(RFS *fs, const char *path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *R_NULLABLE brk);
// Opens a read-only view. Close and free the handle before unmounting its source.
R_API R_OWNED RFSFile *r_fs_open_version(RFS *fs, const RFSVersionRef *ref);
R_API void r_fs_batch(RFS *fs, bool enable);
R_API void r_fs_close(RFS* fs, RFSFile *file);
R_API int r_fs_read(RFS* fs, RFSFile *file, ut64 addr, int len);
R_API int r_fs_write(RFS* fs, RFSFile* file, ut64 addr, const ut8 *data, int len);
R_API RFSFile *r_fs_slurp(RFS* fs, const char *path);
// UT64_MAX selects by path; otherwise id identifies a directory in its mounted filesystem.
R_API RList *r_fs_dir(RFS *fs, const char *path, ut64 id, int view);
R_API bool r_fs_dir_dump(RFS* fs, const char *path, const char *name);
R_API bool r_fs_mkdir(RFS *fs, const char *path);

/* Probe `buf` against container-capable fs plugins and return RFSFile entries from the first match. */
R_API RList/*<RFSFile>*/ *r_fs_dir_bins(RFS *fs, RBuffer *buf);

// Search all mounted roots for / or an empty path, otherwise stay below the given directory.
R_API RList *r_fs_find_name(RFS *fs, const char *name, const char *glob, int view);
R_API RList *r_fs_find_off(RFS *fs, const char *name, ut64 off, int view);
// For md, delta is a physical member offset. Zero probes the disk and its partitions.
R_API RList *r_fs_partitions(RFS* fs, const char *ptype, ut64 delta);

R_API R_MUSTUSE const RFSType *r_fs_type_index(int i);

R_API char *r_fs_name(RFS *fs, ut64 offset);
R_API bool r_fs_check(RFS *fs, const char *p);
R_API bool r_fs_shell(RFSShell *shell, RFS *fs, const char *root);

/* file.c */
R_API RFSFile *r_fs_file_new(RFSRoot *root, const char *path);
R_API void r_fs_file_free(RFSFile *file);
R_API char* r_fs_file_copy_abs_path(RFSFile* file);

/* run a command against registered fs plugins. Returns true if handled */
R_API bool r_fs_cmd(RFS *fs, const char *cmd);
// Dispatch only to the mount containing the absolute path.
R_API bool r_fs_cmd_at(RFS *fs, const char *path, const char *cmd);

// root
R_API RList *r_fs_root(RFS *fs, const char *path);
R_API R_UNOWNED RFSRoot *r_fs_mountpoint(RFS *fs, const char *path);
R_API RFSRoot *r_fs_root_new(const char *path, ut64 delta);
R_API void r_fs_root_free(RFSRoot *root);
R_API RFSPartition *r_fs_partition_new(int num, ut64 start, ut64 length);
R_API void r_fs_partition_free(RFSPartition *p);
R_API const char *r_fs_partition_type(const char *part, int type);
R_API const char *r_fs_partition_type_get(int n);

/* plugins */
extern RFSPlugin r_fs_plugin_afs;
extern RFSPlugin r_fs_plugin_bfs;
extern RFSPlugin r_fs_plugin_btrfs;
extern RFSPlugin r_fs_plugin_cpio;
extern RFSPlugin r_fs_plugin_ext2;
extern RFSPlugin r_fs_plugin_fat;
extern RFSPlugin r_fs_plugin_fb;
extern RFSPlugin r_fs_plugin_ffs;
extern RFSPlugin r_fs_plugin_fossil;
extern RFSPlugin r_fs_plugin_hfs;
extern RFSPlugin r_fs_plugin_hfsplus;
extern RFSPlugin r_fs_plugin_io;
extern RFSPlugin r_fs_plugin_iso9660;
extern RFSPlugin r_fs_plugin_jfs;
extern RFSPlugin r_fs_plugin_minix;
extern RFSPlugin r_fs_plugin_ntfs;
extern RFSPlugin r_fs_plugin_ofs;
extern RFSPlugin r_fs_plugin_omflib;
extern RFSPlugin r_fs_plugin_p9;
extern RFSPlugin r_fs_plugin_posix;
extern RFSPlugin r_fs_plugin_r2;
extern RFSPlugin r_fs_plugin_tmp;
extern RFSPlugin r_fs_plugin_reiserfs;
extern RFSPlugin r_fs_plugin_sfs;
extern RFSPlugin r_fs_plugin_squashfs;
extern RFSPlugin r_fs_plugin_tar;
extern RFSPlugin r_fs_plugin_tar;
extern RFSPlugin r_fs_plugin_udf;
extern RFSPlugin r_fs_plugin_ufs2;
extern RFSPlugin r_fs_plugin_ufs;
extern RFSPlugin r_fs_plugin_xfs;
extern RFSPlugin r_fs_plugin_zip;
extern RFSPlugin r_fs_plugin_apfs;
extern RFSPlugin r_fs_plugin_ubifs;
extern RFSPlugin r_fs_plugin_fatmacho;
extern RFSPlugin r_fs_plugin_sep64;
#endif

#ifdef __cplusplus
}
#endif

#endif
