#include <r_fs.h>
#include <r_io.h>
#include <r_userconf.h>
#include "minunit.h"

static bool test_r_fs_ext2_read_bounds(void) {
#if WITH_GPL
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, "bins/fs/ext2.img", R_PERM_R, 0), "open ext2 image");
	mu_assert_notnull (r_fs_mount (fs, "ext2", "/mnt", 0), "mount ext2 image");
	RFSFile *file = r_fs_open (fs, "/mnt/README.md", false);
	mu_assert_notnull (file, "open ext2 file");
	mu_assert_eq (r_fs_read (fs, file, 0, 1), 1, "read a single byte");
	mu_assert_eq (r_fs_read (fs, file, 0, 16), 16, "read within file");
	mu_assert_memeq (file->data, (const ut8 *)"This", 4, "read file contents");
	mu_assert_eq (r_fs_read (fs, file, 0, 32), R_MIN (file->size, 32), "grow read buffer again");
	mu_assert_memeq (file->data, (const ut8 *)"This", 4, "read contents after growing buffer");
	mu_assert_eq (file->data[32], 0, "read buffer terminator");
	memset (file->data, 0xa5, 16);
	mu_assert_eq (r_fs_read (fs, file, file->size - 2, 4), 2, "clamp read at EOF");
	mu_assert_eq (file->data[2], 0, "short read leaves zero padding");
	mu_assert_eq (file->data[4], 0, "short read buffer terminator");

	const ut8 empty[3] = { 0 };
	const ut64 offsets[] = { file->size, file->size + 1, file->size + 2, UT32_MAX + 1ULL, UT64_MAX };
	r_fs_close (fs, file);
	r_fs_file_free (file);
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (offsets); i++) {
		file = r_fs_open (fs, "/mnt/README.md", false);
		mu_assert_notnull (file, "reopen file after read error");
		mu_assert_eq (r_fs_read (fs, file, 0, 16), 16, "read before boundary check");
		memset (file->data, 0xa5, 16);
		mu_assert_eq (r_fs_read (fs, file, offsets[i], 2), -1, "reject read at or beyond EOF");
		mu_assert_memeq (file->data, empty, sizeof (empty), "rejected read leaves a zeroed buffer");
		r_fs_close (fs, file);
		r_fs_file_free (file);
	}
	r_fs_free (fs);
	r_io_free (io);
#endif
	mu_end;
}

typedef struct {
	int count, begins, ends;
	ut64 last_id;
	RFSVersionRef ref;
	bool cancelled, keep_going;
} VersionTest;

static bool version_test_begin(void *user) {
	VersionTest *test = user;
	test->begins++;
	return true;
}

static bool version_test_check(void *user) {
	VersionTest *test = user;
	return test->cancelled;
}

static void version_test_end(void *user) {
	VersionTest *test = user;
	test->ends++;
}

static bool version_test_record(const RFSVersion *version, void *user) {
	VersionTest *test = user;
	test->count++;
	test->last_id = version->id;
	test->ref = version->ref;
	return test->keep_going;
}

static int version_test_walk(RFSRoot *root, const char *path, ut64 id, RFSVersionCb cb, void *user, R_UNUSED const RBreakBind *brk) {
	if (path? strcmp (path, "/target"): id != 42) {
		return R_FS_WALK_ERROR;
	}
	const RFSVersion version = {
		.root = root, .source = "current", .id = 42, .object_id = 42,
		.ref = { .mount_id = root->mount_id, .id = 42 },
	};
	return cb (&version, user)? R_FS_WALK_COMPLETE: R_FS_WALK_STOPPED;
}

static RFSFile *version_test_open(RFSRoot *root, const RFSVersionRef *ref) {
	return ref->id == 42? r_fs_file_new (root, "target"): NULL;
}

static bool test_r_fs_version_dispatch(void) {
	RFS *fs = r_fs_new ();
	RFSPlugin plugin = { .meta.name = "version-test", .versions = version_test_walk, .open_version = version_test_open };
	mu_assert_true (r_fs_plugin_add (fs, &plugin), "register version test plugin");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/mnt", 0), "mount version test filesystem");
	VersionTest test = { .keep_going = true };
	RBreakBind brk = { &test, version_test_begin, version_test_check, version_test_end };
	mu_assert_eq (r_fs_versions (fs, "/mnt/target", UT64_MAX, version_test_record, &test, &brk), R_FS_WALK_COMPLETE, "dispatch by path");
	mu_assert_eq (test.last_id, 42, "return the entry ID");
	test.keep_going = false;
	mu_assert_eq (r_fs_versions (fs, "/mnt", 42, version_test_record, &test, &brk), R_FS_WALK_STOPPED, "stop when the callback declines");
	test.cancelled = true;
	mu_assert_eq (r_fs_versions (fs, "/mnt/target", UT64_MAX, version_test_record, &test, &brk), R_FS_WALK_STOPPED, "cancel before dispatch");
	mu_assert_eq (test.count, 2, "cancelled dispatch leaves the callback untouched");
	mu_assert_eq (test.begins, 3, "begin every query");
	mu_assert_eq (test.ends, test.begins, "balance break scopes");
	mu_assert_eq (r_fs_versions (fs, "/mnt/target", 42, version_test_record, &test, NULL), R_FS_WALK_ERROR, "an ID requires a mountpoint");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/other", 32), "mount a second source");
	RFSFile *file = r_fs_open_version (fs, &test.ref);
	mu_assert_notnull (file, "reopen the copied reference after enumeration");
	mu_assert_streq (file->root->path, "/mnt", "reopen on the original mount");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	mu_assert_true (r_fs_umount (fs, "/mnt"), "unmount the original source");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/mnt", 0), "remount at the same path");
	mu_assert_null (r_fs_open_version (fs, &test.ref), "reject references to the old mount");
	r_fs_free (fs);
	mu_end;
}

#if WITH_GPL && WANT_ZIP
static bool ext_version_test_ref(const RFSVersion *version, void *user) {
	if (version->transaction != 201) {
		return true;
	}
	RFSVersionRef *ref = user;
	*ref = version->ref;
	return false;
}
#endif

static bool test_r_fs_journal_version_read(void) {
#if WITH_GPL && WANT_ZIP
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, "gzip://bins/fs/ext-journal/ext4-versions.img.gz", R_PERM_R, 0), "open journal fixture");
	mu_assert_notnull (r_fs_mount (fs, "ext2", "/mnt", 0), "mount journal fixture");
	RFSVersionRef ref = {0};
	mu_assert_eq (r_fs_versions (fs, "/mnt/live", UT64_MAX, ext_version_test_ref, &ref, NULL), R_FS_WALK_STOPPED, "copy a journal reference");
	RFSFile *file = r_fs_open_version (fs, &ref);
	mu_assert_notnull (file, "reopen the retained journal file");
	mu_assert_eq (r_fs_read (fs, file, 7, 8), 2, "read the historical suffix up to EOF");
	mu_assert_memeq (file->data, (const ut8 *)"1\n", 2, "read the historical version bytes");
	mu_assert_eq (r_fs_read (fs, file, 0, 4), 4, "read backward within the historical file");
	mu_assert_memeq (file->data, (const ut8 *)"vers", 4, "read the historical prefix");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	ref.generation++;
	mu_assert_null (r_fs_open_version (fs, &ref), "reject a reference to the wrong inode generation");
	r_fs_free (fs);
	r_io_free (io);
#endif
	mu_end;
}

#if WANT_ZIP
typedef struct {
	int slack;
	int orphans;
	int stop_after;
} FatRangeTest;

static bool fat_range_cb(const RFSRange *range, void *user) {
	FatRangeTest *test = user;
	if (range->flags == (R_FS_RANGE_SLACK | R_FS_RANGE_ALLOCATED)) {
		test->slack++;
	} else if (range->flags & R_FS_RANGE_ORPHAN) {
		test->orphans++;
	}
	return !test->stop_after || test->slack < test->stop_after;
}
#endif

static bool test_r_fs_fat_slack(void) {
#if WANT_ZIP
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, "gzip://bins/fs/fat/fat12.img.gz", R_PERM_R, 0), "open FAT fixture");
	mu_assert_notnull (r_fs_mount (fs, "fat", "/mnt", 0), "mount FAT fixture");
	FatRangeTest test = { .stop_after = 3 };
	ut32 flags = R_FS_RANGE_SLACK | R_FS_RANGE_ORPHAN;
	mu_assert_eq (r_fs_ranges (fs, "/mnt", flags, fat_range_cb, &test), R_FS_WALK_STOPPED, "stop inside a subdirectory");
	mu_assert_eq (test.slack, 3, "stop before the next file");
	mu_assert_eq (test.orphans, 0, "skip the allocation scan after cancellation");
	test = (FatRangeTest){0};
	mu_assert_eq (r_fs_ranges (fs, "/mnt", flags, fat_range_cb, &test), R_FS_WALK_COMPLETE, "enumerate both range types");
	mu_assert_eq (test.slack, 5, "one tail per live file with slack");
	mu_assert_eq (test.orphans, 3, "preserve orphan runs");
	r_fs_free (fs);
	r_io_free (io);
#endif
	mu_end;
}

static bool test_r_fs_amiga_versions(void) {
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	io->va = true;
	ut64 base = 0x123400;
	mu_assert_notnull (r_io_open_at (io, "bins/fs/amiga/ofs.adf", R_PERM_R, 0, base), "map OFS image");
	mu_assert_null (r_fs_mount (fs, "ffs", "/a", base), "reject OFS as FFS");
	mu_assert_notnull (r_fs_mount (fs, NULL, "/a", base), "detect the mapped OFS image");
	RList *entries = r_fs_dir (fs, "/a", UT64_MAX, R_FS_VIEW_FORENSIC);
	RFSFile *note = r_list_first (entries);
	RFSFileEvidence *ev = r_fs_file_evidence (note);
	mu_assert_notnull (ev, "OFS header evidence");
	mu_assert_eq (ev->record, 956, "volume-relative block number");
	mu_assert_eq (ev->metadata, base + 956 * 512, "mapped header offset");
	mu_assert_eq (note->off, base + 957 * 512 + 24, "mapped payload offset");
	r_list_free (entries);
	VersionTest test = { .keep_going = true };
	mu_assert_eq (r_fs_versions (fs, "/a/note", UT64_MAX, version_test_record, &test, NULL), R_FS_WALK_COMPLETE, "find retained Note");
	mu_assert_eq (test.count, 2, "one current and one deleted header");
	mu_assert_eq (test.last_id, 956, "deleted header block");
	RFSFile *file = r_fs_open_version (fs, &test.ref);
	mu_assert_notnull (file, "reopen by retained header");
	mu_assert_eq (file->off, base + 957 * 512 + 24, "account for mount delta and OFS header");
	mu_assert_eq (r_fs_read (fs, file, 8, 12), 5, "stop at EOF");
	mu_assert_memeq (file->data, (const ut8 *)"note\n", 5, "retained suffix");
	mu_assert_eq (r_fs_read (fs, file, 0, 7), 7, "seek backwards");
	mu_assert_memeq (file->data, (const ut8 *)"Earlier", 7, "retained prefix");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	test.ref.record++;
	mu_assert_null (r_fs_open_version (fs, &test.ref), "reject a mismatched header checksum");
	test.keep_going = false;
	mu_assert_eq (r_fs_versions (fs, "/a", 956, version_test_record, &test, NULL), R_FS_WALK_STOPPED, "honor early stop by ID");
	r_fs_free (fs);
	r_io_free (io);
	mu_end;
}

static bool cmd_at_test_dispatch(R_UNUSED RFS *fs, RFSRoot *root, const char *cmd) {
	return root->delta == 32 && !strcmp (cmd, "inspect \"file name\"");
}

static RList *evidence_dir(RFSRoot *root, R_UNUSED const char *path, R_UNUSED ut64 id, R_UNUSED int view) {
	RList *list = r_list_newf ((RListFree)r_fs_file_free);
	RFSFile *file = r_fs_file_new (root, "orphan");
	file->flags = R_FS_FILE_ORPHAN;
	RFSFileEvidence *ev = r_fs_file_add_evidence (file, "inode");
	ev->record = 0;
	ev->comment = strdup ("retained");
	r_list_append (list, file);
	return list;
}

static bool test_r_fs_evidence(void) {
	RFS *fs = r_fs_new ();
	RFSPlugin plugin = { .meta.name = "evidence-test", .dir = evidence_dir };
	mu_assert_true (r_fs_plugin_add (fs, &plugin), "register test filesystem");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/mnt", 0), "mount");
	RList *list = r_fs_dir (fs, "/mnt", UT64_MAX, R_FS_VIEW_ALL);
	mu_assert_true (r_list_empty (list), "ordinary listings exclude orphan evidence");
	r_list_free (list);
	list = r_fs_dir (fs, "/mnt", 0, R_FS_VIEW_FORENSIC);
	mu_assert_eq (r_list_length (list), 1, "forensic listing without open_id");
	RFSFile *file = r_list_first (list);
	RFSFileEvidence *ev = r_fs_file_evidence (file);
	mu_assert_notnull (ev, "owned evidence");
	mu_assert_eq (ev->record, 0, "zero is a valid record");
	mu_assert_eq (ev->parent, UT64_MAX, "unknown parent");
	mu_assert_eq (r_fs_read (fs, file, 0, 1), -1, "a listing is not a readable handle");
	r_fs_close (fs, file);
	r_list_free (list);
	r_fs_free (fs);
	mu_end;
}

static bool test_r_fs_cmd_at(void) {
	RFS *fs = r_fs_new ();
	RFSPlugin plugin = { .meta.name = "cmd-test", .cmd_at = cmd_at_test_dispatch };
	mu_assert_true (r_fs_plugin_add (fs, &plugin), "register command test plugin");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/mnt", 32), "mount command test filesystem");
	mu_assert_notnull (r_fs_mount (fs, plugin.meta.name, "/mnt2", 0), "mount second instance of the plugin");
	const char *cmd = "inspect \"file name\"";
	mu_assert_true (r_fs_cmd_at (fs, "/mnt", cmd), "dispatch to the requested mount");
	mu_assert_true (r_fs_cmd_at (fs, "/mnt/subdir", cmd), "dispatch from a directory inside the mount");
	mu_assert_false (r_fs_cmd_at (fs, "/mnt2/subdir", cmd), "keep the scope when its command declines");
	mu_assert_false (r_fs_cmd_at (fs, "/mnt3/subdir", cmd), "match whole path components");
	r_fs_free (fs);
	mu_end;
}

static void bfs_put_run(ut8 *p, ut16 start, ut16 len) {
	r_write_le32 (p, 0);
	r_write_le16 (p + 4, start);
	r_write_le16 (p + 6, len);
}

static void bfs_put_inode(ut8 *img, int block, ut32 mode, ut16 start, ut16 len, ut64 size) {
	ut8 *inode = img + block * 1024;
	r_write_le32 (inode, 0x3bbe0ad9);
	r_write_le32 (inode + 20, mode);
	bfs_put_run (inode + 72, start, len);
	r_write_le64 (inode + 208, size);
}

static bool test_r_fs_bfs_read_whole_file(void) {
	ut8 img[12 * 1024] = { 0 };
	// superblock: 1024 byte blocks, root directory inode at block 2
	r_write_le32 (img + 512 + 32, 0x42465331);
	r_write_le32 (img + 512 + 40, 1024);
	r_write_le32 (img + 512 + 44, 10);
	r_write_le32 (img + 512 + 76, 10);
	bfs_put_run (img + 512 + 116, 2, 1);
	// root directory b+tree in blocks 3-4 with one entry "a" -> inode at block 5
	bfs_put_inode (img, 2, 0x41ed, 3, 2, 2048);
	r_write_le32 (img + 3 * 1024, 0x69f6c2e8);
	r_write_le32 (img + 3 * 1024 + 4, 1024);
	r_write_le32 (img + 3 * 1024 + 8, 1);
	r_write_le64 (img + 3 * 1024 + 16, 1024);
	ut8 *node = img + 4 * 1024;
	r_write_le64 (node + 8, UT64_MAX);
	r_write_le16 (node + 24, 2);
	r_write_le16 (node + 26, 2);
	node[28] = 'a';
	node[29] = 'b';
	r_write_le16 (node + 32, 1);
	r_write_le16 (node + 34, 2);
	r_write_le64 (node + 36, 5);
	r_write_le64 (node + 44, 11);
	// Two multi-block runs separated by a block that is not part of the file.
	bfs_put_inode (img, 5, 0x81a4, 6, 2, 3500);
	bfs_put_run (img + 5 * 1024 + 80, 9, 2);
	memset (img + 6 * 1024, 'A', 1024);
	memset (img + 7 * 1024, 'B', 1024);
	memset (img + 8 * 1024, 'X', 1024);
	memset (img + 9 * 1024, 'C', 1024);
	memset (img + 10 * 1024, 'D', 1024);
	bfs_put_inode (img, 11, 0x81a4, 6, 1, 0x10000);
	ut8 expected[3500];
	memset (expected, 'A', 1024);
	memset (expected + 1024, 'B', 1024);
	memset (expected + 2048, 'C', 1024);
	memset (expected + 3072, 'D', sizeof (expected) - 3072);

	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, "malloc://12288", R_PERM_RW, 0), "open bfs image");
	r_io_write_at (io, 0, img, sizeof (img));
	mu_assert_notnull (r_fs_mount (fs, "bfs", "/mnt", 0), "mount bfs image");
	RFSFile *file = r_fs_open (fs, "/mnt/a", false);
	mu_assert_notnull (file, "open bfs file");
	mu_assert_eq (file->size, sizeof (expected), "bfs file size");
	mu_assert_eq (r_fs_read (fs, file, 0, file->size), sizeof (expected), "read all runs");
	mu_assert_memeq (file->data, expected, sizeof (expected), "whole file contents");
	mu_assert_eq (file->data[file->size], 0, "whole file terminator");
	mu_assert_eq (r_fs_read (fs, file, 1000, 1100), 1100, "unaligned read across both runs");
	mu_assert_memeq (file->data, expected + 1000, 1100, "unaligned contents");
	mu_assert_eq (r_fs_read (fs, file, 3490, 100), 10, "clamp to file tail");
	mu_assert_memeq (file->data, expected + 3490, 10, "tail contents");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	file = r_fs_open (fs, "/mnt/b", false);
	mu_assert_notnull (file, "open file with missing runs");
	mu_assert_eq (r_fs_read (fs, file, 0, 1024), 1024, "read backed part of truncated file");
	mu_assert_eq (file->data[1023], 'A', "first block contents");
	mu_assert_eq (r_fs_read (fs, file, 0, file->size), -1, "reject read beyond available runs");
	mu_assert_eq (file->data[file->size - 1], 0, "failed read buffer covers the whole file");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	r_fs_free (fs);
	r_io_free (io);
	mu_end;
}

static bool test_r_fs_ntfs_fixup_bounds(void) {
#if WITH_GPL
	size_t size = 0;
	ut8 *img = (ut8 *)r_file_slurp ("bins/fs/ntfs.img", &size);
	mu_assert_notnull (img, "load ntfs image");
	char *uri = r_str_newf ("malloc://%" PFMTSZu, size);
	// root.txt is MFT record 76, end its update sequence array 2 bytes past the record
	ut8 *rec = img + 0x4000 + 76 * 1024;
	mu_assert_memeq (rec, (const ut8 *)"FILE", 4, "root.txt MFT record");
	r_write_le16 (rec + 4, 1020);
	r_write_le16 (rec + 1020, r_read_le16 (rec + 1022));
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, uri, R_PERM_RW, 0), "open ntfs image");
	r_io_write_at (io, 0, img, size);
	mu_assert_notnull (r_fs_mount (fs, "ntfs", "/mnt", 0), "mount ntfs image");
	RFSFile *file = r_fs_open (fs, "/mnt/folder1/file1.txt", false);
	mu_assert_notnull (file, "open file with a valid MFT record");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	mu_assert_null (r_fs_open (fs, "/mnt/root.txt", false), "reject update sequence array past the MFT record");
	r_fs_free (fs);
	r_io_free (io);

	// zero sectors per cluster makes the MFT records 0 bytes long
	img[13] = 0;
	img[0x40] = 1;
	io = r_io_new ();
	fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, uri, R_PERM_RW, 0), "open ntfs image with empty records");
	r_io_write_at (io, 0, img, size);
	mu_assert_null (r_fs_mount (fs, "ntfs", "/mnt", 0), "reject empty MFT records");
	r_fs_free (fs);
	r_io_free (io);
	free (uri);
	free (img);
#endif
	mu_end;
}

static bool test_r_fs_ntfs_attribute_list_real_size_overflow(void) {
#if WITH_GPL
	size_t size = 0;
	ut8 *img = (ut8 *)r_file_slurp ("bins/fs/ntfs.img", &size);
	mu_assert_notnull (img, "load ntfs image");
	char *uri = r_str_newf ("malloc://%" PFMTSZu, size);

	// root.txt is MFT record 76, same record the fixup-bounds test uses.
	ut8 *rec = img + 0x4000 + 76 * 1024;
	mu_assert_memeq (rec, (const ut8 *)"FILE", 4, "root.txt MFT record");

	// Walk the existing attributes to find $DATA (0x80) and the terminator.
	ut16 attr_off = r_read_le16 (rec + 0x14);
	ut16 off = attr_off, data_off = 0, term_off = 0;
	bool found_data = false, found_term = false;
	while (off < 1024) {
		ut32 atype = r_read_le32 (rec + off);
		if (atype == 0xFFFFFFFF) {
			term_off = off;
			found_term = true;
			break;
		}
		ut32 alen = r_read_le32 (rec + off + 4);
		if (atype == 0x80) {
			data_off = off;
			found_data = true;
		}
		off += alen;
	}
	mu_assert_true (found_data, "found $DATA attribute");
	mu_assert_true (found_term, "found attribute list terminator");

	rec[data_off] = 0x00;

	ut8 attack[64] = { 0 };
	r_write_le32 (attack + 0x00, 0x20); // type = ATTRIBUTE_LIST
	r_write_le32 (attack + 0x04, 0x40); // length = 64
	attack[0x08] = 1;                   // non-resident = true
	r_write_le16 (attack + 0x0E, 5);    // attribute id
	r_write_le16 (attack + 0x20, 0x40); // data-runs offset (never read: len==0 short-circuits)
	r_write_le32 (attack + 0x30, 0xFFFFFFFF); // "real size" -- the attack value

	const ut16 new_term_off = term_off + sizeof (attack);
	const ut32 new_used = new_term_off + 4;
	mu_assert_true (new_used <= 1024 - 8, "crafted record stays inside the MFT record");
	memcpy (rec + term_off, attack, sizeof (attack));
	r_write_le32 (rec + new_term_off, 0xFFFFFFFF);
	r_write_le32 (rec + 0x18, new_used);

	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, uri, R_PERM_RW, 0), "open ntfs image");
	r_io_write_at (io, 0, img, size);
	mu_assert_notnull (r_fs_mount (fs, "ntfs", "/mnt", 0), "mount ntfs image");
	mu_assert_null (r_fs_open (fs, "/mnt/root.txt", false),
		"reject a non-resident attribute list whose real size overflows the sector rounding");
	RFSFile *file = r_fs_open (fs, "/mnt/folder1/file1.txt", false);
	mu_assert_notnull (file, "other files remain readable");
	r_fs_close (fs, file);
	r_fs_file_free (file);
	r_fs_free (fs);
	r_io_free (io);
	free (uri);
	free (img);
#endif
	mu_end;
}

static ut8 *ntfs_alst_image(ut32 first_type, ut16 first_len, ut16 last_off) {
	const ut32 list_off = 0x98, value_off = list_off + 0x18;
	ut8 *img = calloc (1, 0x21000);
	memcpy (img + 3, "NTFS    ", 8);
	r_write_le16 (img + 0x0b, 512);
	img[0x0d] = 1;
	r_write_le64 (img + 0x30, 32);
	img[0x40] = 0xf6;
	img[0x44] = 1;
	ut8 *rec = img + 32 * 512;
	memcpy (rec, "FILE", 4);
	r_write_le16 (rec + 4, 0x30);
	r_write_le16 (rec + 6, 3);
	r_write_le16 (rec + 0x14, 0x38);
	r_write_le16 (rec + 0x16, 1);
	// non-resident $DATA with two runs
	ut8 *data = rec + 0x38;
	r_write_le32 (data, 0x80);
	r_write_le32 (data + 4, list_off - 0x38);
	data[8] = 1;
	r_write_le16 (data + 0x20, 0x40);
	const ut8 runs[] = { 0x81, 1, 0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0, 0x82, 100, 0, 0xfd, 0x0d, 0x1f, 0x30, 0, 0, 0, 0 };
	memcpy (data + 0x40, runs, sizeof (runs));
	// resident $ATTRIBUTE_LIST ending at the end of the record
	ut8 *list = rec + list_off;
	r_write_le32 (list, 0x20);
	r_write_le32 (list + 4, 1024 - list_off);
	r_write_le32 (list + 0x10, 1024 - value_off);
	r_write_le16 (list + 0x14, 0x18);
	r_write_le32 (rec + value_off, first_type);
	r_write_le16 (rec + value_off + 4, first_len);
	r_write_le64 (rec + value_off + 8, ST64_MAX);
	// the $DATA entry at last_off is cut off by the end of the record
	ut8 entry[0x20] = { 0x80, 0, 0, 0, 0x20 };
	r_write_le64 (entry + 8, ST64_MAX);
	memcpy (rec + last_off, entry, 1024 - last_off);
	memcpy (rec + 0x32, rec + 510, 2);
	memcpy (rec + 0x34, rec + 1022, 2);
	rec[0x30] = rec[510] = rec[1022] = 1;
	rec[0x31] = rec[511] = rec[1023] = 0;
	return img;
}

static bool test_r_fs_ntfs_attribute_list_entry_bounds(void) {
#if WITH_GPL
	const struct {
		ut32 first_type;
		ut16 first_len;
		ut16 last_off;
	} cases[] = {
		{ 0x10, 0x3f8 - 0xb0, 0x3f8 }, // first $DATA entry cut off
		{ 0x10, 0x3e9 - 0xb0, 0x3e9 }, // first $DATA entry cut off
		{ 0x80, 0x3f4 - 0xb0, 0x3f4 }, // second $DATA entry cut off
		{ 0x10, 0, 0x3f8 }, // entry that does not advance the walk
	};
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (cases); i++) {
		ut8 *img = ntfs_alst_image (cases[i].first_type, cases[i].first_len, cases[i].last_off);
		RIO *io = r_io_new ();
		RFS *fs = r_fs_new ();
		r_io_bind (io, &fs->iob);
		mu_assert_notnull (r_io_open (io, "malloc://0x21000", R_PERM_RW, 0), "open ntfs image");
		r_io_write_at (io, 0, img, 0x21000);
		mu_assert_null (r_fs_mount (fs, "ntfs", "/mnt", 0), "reject $MFT attribute list entries past its end");
		r_fs_free (fs);
		r_io_free (io);
		free (img);
	}
#endif
	mu_end;
}

static bool test_r_fs_sfs_unterminated_names(void) {
	const int bs = 512;
	const int imgsz = 8192;
	ut8 *img = calloc (1, imgsz);
	mu_assert_notnull (img, "alloc sfs image");
	// rootblock at sector 0: magic "SFS\0", big endian fields
	memcpy (img, "SFS", 3);
	r_write_be32 (img + 52, bs); // blocksize
	r_write_be32 (img + 104, 1); // rootobject -> sector 1
	// root object container at sector 1: objects[0] starts at offset 24,
	// its dir.dir_objc is at offset 40 and its filename at offset 49
	ut8 *robjc = img + bs;
	r_write_be32 (robjc + 40, 2); // dir container -> sector 2
	memcpy (robjc + 49, "VOL", 3); // short terminated volume label
	// directory object container at sector 2: the first entry name runs to
	// the end of the block with no terminator, which made grub_strlen walk
	// off the end of the blocksize sized heap buffer
	ut8 *dobjc = img + 2 * bs;
	memset (dobjc + 49, 'A', bs - 49);

	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	mu_assert_notnull (r_io_open (io, "malloc://8192", R_PERM_RW, 0), "open sfs image");
	r_io_write_at (io, 0, img, imgsz);
	mu_assert_notnull (r_fs_mount (fs, "sfs", "/mnt", 0), "mount sfs image with unterminated label");
	RList *dir = r_fs_dir (fs, "/mnt", UT64_MAX, R_FS_VIEW_NORMAL);
	mu_assert_notnull (dir, "list a directory with an unterminated entry name");
	r_list_free (dir);
	r_fs_free (fs);
	r_io_free (io);
	free (img);
	mu_end;
}

int all_tests(void) {
	mu_run_test (test_r_fs_ext2_read_bounds);
	mu_run_test (test_r_fs_version_dispatch);
	mu_run_test (test_r_fs_journal_version_read);
	mu_run_test (test_r_fs_fat_slack);
	mu_run_test (test_r_fs_amiga_versions);
	mu_run_test (test_r_fs_evidence);
	mu_run_test (test_r_fs_cmd_at);
	mu_run_test (test_r_fs_bfs_read_whole_file);
	mu_run_test (test_r_fs_ntfs_fixup_bounds);
	mu_run_test (test_r_fs_ntfs_attribute_list_real_size_overflow);
	mu_run_test (test_r_fs_ntfs_attribute_list_entry_bounds);
	mu_run_test (test_r_fs_sfs_unterminated_names);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
