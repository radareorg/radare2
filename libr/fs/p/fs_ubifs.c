/* radare2: Unsorted Block Images File System - LGPL - Copyright 2025 - MiKi (mikelloc) */

#include <r_fs.h>
#include <r_lib.h>
#include <r_util.h>
#include <sdb/ht_uu.h>
#include "fs_scan.inc.c"

// UBI Magic numbers
#define UBI_EC_HDR_MAGIC       0x55424923 // "UBI#"
#define UBI_VID_HDR_MAGIC      0x55424921 // "UBI!"
#define UBI_CRC32_INIT         0xFFFFFFFF
#define UBI_EC_HDR_SZ          64
#define UBI_VID_HDR_SZ         64
#define UBI_VTBL_REC_SZ        172
#define UBI_MAX_VOLUMES        128
#define UBI_INTERNAL_VOL_START 2147479551U

// UBIFS Magic and constants
#define UBIFS_NODE_MAGIC    0x06101831 // Little-endian!
#define UBIFS_CRC32_INIT    0xFFFFFFFF
#define UBIFS_COMMON_HDR_SZ 24
#define UBIFS_BLOCK_SIZE    4096
#define UBIFS_MAX_KEY_LEN   16
#define UBIFS_SK_LEN        8
#define UBIFS_ROOT_INO      1
#define UBIFS_MAX_INDEX_DEPTH 64
#define UBIFS_MAX_INDEX_NODES 262144

// UBIFS node types
#define UBIFS_INO_NODE  0
#define UBIFS_DATA_NODE 1
#define UBIFS_DENT_NODE 2
#define UBIFS_XENT_NODE 3
#define UBIFS_TRUN_NODE 4
#define UBIFS_PAD_NODE  5
#define UBIFS_SB_NODE   6
#define UBIFS_MST_NODE  7
#define UBIFS_REF_NODE  8
#define UBIFS_IDX_NODE  9
#define UBIFS_CS_NODE   10
#define UBIFS_ORPH_NODE 11
#define UBIFS_AUTH_NODE 12
#define UBIFS_SIG_NODE  13

// UBIFS key types
#define UBIFS_INO_KEY  0
#define UBIFS_DATA_KEY 1
#define UBIFS_DENT_KEY 2
#define UBIFS_XENT_KEY 3

// UBIFS inode types
#define UBIFS_ITYPE_REG  0
#define UBIFS_ITYPE_DIR  1
#define UBIFS_ITYPE_LNK  2
#define UBIFS_ITYPE_BLK  3
#define UBIFS_ITYPE_CHR  4
#define UBIFS_ITYPE_FIFO 5
#define UBIFS_ITYPE_SOCK 6

// Compression types
#define UBIFS_COMPR_NONE 0
#define UBIFS_COMPR_LZO  1
#define UBIFS_COMPR_ZLIB 2
#define UBIFS_COMPR_ZSTD 3

// Key parsing macros
#define UBIFS_S_KEY_BLOCK_MASK 0x1FFFFFFF

// Erase Counter Header
R_PACKED (
typedef struct {
	ut32 magic;
	ut8 version;
	ut8 padding1[3];
	ut64 ec;
	ut32 vid_hdr_offset;
	ut32 data_offset;
	ut32 image_seq;
	ut8 padding2[32];
	ut32 hdr_crc;
}) ubi_ec_hdr_t;

// Volume ID Header
R_PACKED (
typedef struct {
	ut32 magic;
	ut8 version;
	ut8 vol_type;
	ut8 copy_flag;
	ut8 compat;
	ut32 vol_id;
	ut32 lnum;
	ut8 padding1[4];
	ut32 data_size;
	ut32 used_ebs;
	ut32 data_pad;
	ut32 data_crc;
	ut8 padding2[4];
	ut64 sqnum;
	ut8 padding3[12];
	ut32 hdr_crc;
}) ubi_vid_hdr_t;

// Volume Table Record
R_PACKED (
typedef struct {
	ut32 reserved_pebs;
	ut32 alignment;
	ut32 data_pad;
	ut8 vol_type;
	ut8 upd_marker;
	ut16 name_len;
	char name[128];
	ut8 flags;
	ut8 padding[23];
	ut32 crc;
}) ubi_vtbl_rec_t;

// Common Header
R_PACKED (
typedef struct {
	ut32 magic;
	ut32 crc;
	ut64 sqnum;
	ut32 len;
	ut8 node_type;
	ut8 group_type;
	ut8 padding[2];
}) ubifs_ch_t;

// Superblock Node
R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut8 padding[2];
	ut8 key_hash;
	ut8 key_fmt;
	ut32 flags;
	ut32 min_io_size;
	ut32 leb_size;
	ut32 leb_cnt;
	ut32 max_leb_cnt;
	ut64 max_bud_bytes;
	ut32 log_lebs;
	ut32 lpt_lebs;
	ut32 orph_lebs;
	ut32 jhead_cnt;
	ut32 fanout;
	ut32 lsave_cnt;
	ut16 fmt_version;
	ut16 default_compr;
	ut8 padding1[2];
	ut32 rp_uid;
	ut32 rp_gid;
	ut64 rp_size;
	ut32 time_gran;
	ut8 uuid[16];
	ut32 ro_compat_version;
	ut8 hmac[64];
	ut8 hmac_wkm[64];
	ut16 hash_algo;
	ut8 hash_mst[64];
	ut8 padding2[3774];
}) ubifs_sb_node_t;

// Master Node
R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut64 highest_inum;
	ut64 cmt_no;
	ut32 flags;
	ut32 log_lnum;
	ut32 root_lnum;
	ut32 root_offs;
	ut32 root_len;
	ut32 gc_lnum;
	ut32 ihead_lnum;
	ut32 ihead_offs;
	ut64 index_size;
	ut64 total_free;
	ut64 total_dirty;
	ut64 total_used;
	ut64 total_dead;
	ut64 total_dark;
	ut32 lpt_lnum;
	ut32 lpt_offs;
	ut32 nhead_lnum;
	ut32 nhead_offs;
	ut32 ltab_lnum;
	ut32 ltab_offs;
	ut32 lsave_lnum;
	ut32 lsave_offs;
	ut32 lscan_lnum;
	ut32 empty_lebs;
	ut32 idx_lebs;
	ut32 leb_cnt;
	ut8 hash_root_idx[64];
	ut8 hash_lpt[64];
	ut8 hmac[64];
	ut8 padding[152];
}) ubifs_mst_node_t;

// Index Node
R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut16 child_cnt;
	ut16 level;
	// branches follow
}) ubifs_idx_node_t;

R_PACKED (
typedef struct {
	ut32 lnum;
	ut32 offs;
	ut32 len;
	ut8 key[UBIFS_SK_LEN];
}) ubifs_branch_t;

// Inode Node
R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut8 key[UBIFS_MAX_KEY_LEN];
	ut64 creat_sqnum;
	ut64 size;
	ut64 atime_sec;
	ut64 ctime_sec;
	ut64 mtime_sec;
	ut32 atime_nsec;
	ut32 ctime_nsec;
	ut32 mtime_nsec;
	ut32 nlink;
	ut32 uid;
	ut32 gid;
	ut32 mode;
	ut32 flags;
	ut32 data_len;
	ut32 xattr_cnt;
	ut32 xattr_size;
	ut8 padding1[4];
	ut32 xattr_names;
	ut16 compr_type;
	ut8 padding2[26];
	// data follows
}) ubifs_ino_node_t;

// Directory Entry Node
R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut8 key[UBIFS_MAX_KEY_LEN];
	ut64 inum;
	ut8 padding1;
	ut8 type;
	ut16 nlen;
	ut32 cookie;
	// name follows
}) ubifs_dent_node_t;

R_PACKED (
typedef struct {
	ubifs_ch_t ch;
	ut8 key[UBIFS_MAX_KEY_LEN];
	ut32 size;
	ut16 compr_type;
	ut16 plaintext_size;
	// data follows
}) ubifs_data_node_t;

// Parsed key structure
typedef struct {
	ut32 ino_num;
	ut32 key_type;
	ut32 khash;
} ubifs_key_t;

// Inode cache entry
typedef struct {
	ut64 ino_num;
	ubifs_ino_node_t *ino;
	RList *data_nodes;
	RList *dent_nodes;
} ubifs_inode_t;

// Filesystem context
typedef struct {
	RIOBind *iob;
	ut64 delta;
	ut32 leb_size;
	ut32 min_io_size;
	ut32 leb_cnt;
	ut32 max_leb_cnt;
	ut16 default_compr;
	ut32 root_lnum;
	ut32 root_offs;
	HtUU *indexed;
	HtUP *inodes; // Hash table: ino_num -> ubifs_inode_t
	bool mounted;
} ubifs_ctx_t;

static ubifs_key_t ubifs_parse_key(const ut8 *key_buf) {
	ubifs_key_t key = { 0 };
	ut32 hkey = r_read_le32 (key_buf);
	ut32 lkey = r_read_le32 (key_buf + 4);

	key.ino_num = hkey;
	key.key_type = lkey >> 29;
	key.khash = lkey;

	return key;
}

static bool ubifs_walk_index(ubifs_ctx_t *ctx, ut32 lnum, ut32 offs, HtUU *visited, ut32 depth, ut32 *remaining);
static ubifs_inode_t *ubifs_get_inode(ubifs_ctx_t *ctx, ut64 ino_num);
static ut64 ubifs_lookup_path(ubifs_ctx_t *ctx, const char *path);

static void ubifs_inode_kv_free(HtUPKv *kv) {
	ubifs_inode_t *inode = kv->value;
	r_list_free (inode->data_nodes);
	r_list_free (inode->dent_nodes);
	free (inode->ino);
	free (inode);
}

static void ubifs_ctx_free(ubifs_ctx_t *ctx) {
	if (ctx) {
		ht_uu_free (ctx->indexed);
		ht_up_free (ctx->inodes);
		free (ctx);
	}
}

static bool ubifs_read_at(ubifs_ctx_t *ctx, ut64 offset, ut8 *buf, int len) {
	if (!ctx || !ctx->iob || !ctx->iob->read_at) {
		return false;
	}
	return ctx->iob->read_at (ctx->iob->io, ctx->delta + offset, buf, len) == len;
}

static bool ubifs_read_ch(ubifs_ctx_t *ctx, ut64 offset, ubifs_ch_t *ch) {
	if (!ubifs_read_at (ctx, offset, (ut8 *)ch, UBIFS_COMMON_HDR_SZ)) {
		return false;
	}
	if (r_read_le32 ((ut8 *)&ch->magic) != UBIFS_NODE_MAGIC) {
		return false;
	}
	return true;
}

// reads only the header and the name, so entries near the end of the image are kept
static bool ubifs_read_dent(ubifs_ctx_t *ctx, ut64 offset, char name[256], ut64 *inum) {
	ubifs_dent_node_t dent;
	if (!ubifs_read_at (ctx, offset, (ut8 *)&dent, sizeof (dent))) {
		return false;
	}
	ut16 nlen = r_read_le16 ((ut8 *)&dent.nlen);
	if (nlen == 0 || nlen > 255 || !ubifs_read_at (ctx, offset + sizeof (dent), (ut8 *)name, nlen)) {
		return false;
	}
	name[nlen] = 0;
	*inum = r_read_le64 ((ut8 *)&dent.inum);
	return true;
}

static ubifs_inode_t *ubifs_ensure_inode(ubifs_ctx_t *ctx, ut64 ino_num) {
	ubifs_inode_t *inode = ht_up_find (ctx->inodes, ino_num, NULL);
	if (!inode) {
		inode = R_NEW0 (ubifs_inode_t);
		inode->ino_num = ino_num;
		inode->data_nodes = r_list_newf (free);
		inode->dent_nodes = r_list_newf (free);
		ht_up_insert (ctx->inodes, ino_num, inode);
	}
	return inode;
}

static ut32 ubifs_min_node_len(ut8 node_type) {
	switch (node_type) {
	case UBIFS_INO_NODE:
		return sizeof (ubifs_ino_node_t);
	case UBIFS_DENT_NODE:
		return sizeof (ubifs_dent_node_t);
	case UBIFS_DATA_NODE:
		return sizeof (ubifs_data_node_t);
	case UBIFS_IDX_NODE:
		return sizeof (ubifs_idx_node_t);
	default:
		return UBIFS_COMMON_HDR_SZ;
	}
}

static bool ubifs_walk_index(ubifs_ctx_t *ctx, ut32 lnum, ut32 offs, HtUU *visited, ut32 depth, ut32 *remaining) {
	ut64 location = ((ut64)lnum << 32) | offs;
	bool found = false;
	if (depth >= UBIFS_MAX_INDEX_DEPTH || !*remaining) {
		return false;
	}
	ht_uu_find (visited, location, &found);
	if (found) {
		// cycles and shared subtrees are skipped, the rest of the index is still walked
		return true;
	}
	if (!ht_uu_insert (visited, location, 1)) {
		return false;
	}
	(*remaining)--;
	ut64 offset = (ut64)lnum * ctx->leb_size + offs;

	ubifs_ch_t ch;
	if (!ubifs_read_ch (ctx, offset, &ch)) {
		return false;
	}

	ut32 node_len = r_read_le32 ((ut8 *)&ch.len);
	ut8 node_type = ch.node_type;

	if (node_len == 0 || node_len > ctx->leb_size) {
		return false;
	}
	// the node buffer is cast to the type-specific struct below, so it must
	// hold at least that struct before any field past the common header is read
	if (node_len < ubifs_min_node_len (node_type)) {
		return true;
	}

	// only the fixed part of each node is used, index branches are read one by one,
	// so no node sized buffer is held while recursing
	union {
		ubifs_idx_node_t idx;
		ubifs_ino_node_t ino;
		ubifs_dent_node_t dent;
		ubifs_data_node_t data;
	} node;
	ut8 *buf = (ut8 *)&node;
	if (!ubifs_read_at (ctx, offset, buf, ubifs_min_node_len (node_type))) {
		return false;
	}

	bool ret = true;

	switch (node_type) {
	case UBIFS_IDX_NODE: {
		ubifs_idx_node_t *idx = (ubifs_idx_node_t *)buf;
		ut16 child_cnt = r_read_le16 ((ut8 *)&idx->child_cnt);
		ut32 branches_size = node_len - sizeof (ubifs_idx_node_t);
		ut32 branch_size = child_cnt > 0 ? branches_size / child_cnt : 0;
		ut16 i;

		ut32 max_children = branches_size / sizeof (ubifs_branch_t);
		if (child_cnt == 0 || child_cnt > max_children || branch_size < sizeof (ubifs_branch_t)) {
			break;
		}

		ut64 branch_off = offset + sizeof (ubifs_idx_node_t);
		for (i = 0; i < child_cnt && ret; i++) {
			ubifs_branch_t br;
			if (!ubifs_read_at (ctx, branch_off, (ut8 *)&br, sizeof (br))) {
				break;
			}
			ut32 br_lnum = r_read_le32 ((ut8 *)&br.lnum);
			ut32 br_offs = r_read_le32 ((ut8 *)&br.offs);

			ret = ubifs_walk_index (ctx, br_lnum, br_offs, visited, depth + 1, remaining);
			branch_off += branch_size;
		}
		break;
	}

	case UBIFS_INO_NODE: {
		ubifs_ino_node_t *ino = (ubifs_ino_node_t *)buf;
		ubifs_key_t key = ubifs_parse_key (ino->key);

		ubifs_inode_t *inode = ubifs_ensure_inode (ctx, key.ino_num);
		if (!inode->ino) {
			inode->ino = R_NEW0 (ubifs_ino_node_t);
			memcpy (inode->ino, ino, sizeof (ubifs_ino_node_t));
		}
		break;
	}

	case UBIFS_DENT_NODE: {
		ubifs_dent_node_t *dent = (ubifs_dent_node_t *)buf;
		ubifs_key_t key = ubifs_parse_key (dent->key);

		ubifs_inode_t *inode = ubifs_ensure_inode (ctx, key.ino_num);
		ut64 *dent_off = R_NEW (ut64);
		*dent_off = offset;
		r_list_append (inode->dent_nodes, dent_off);
		break;
	}

	case UBIFS_DATA_NODE: {
		ubifs_data_node_t *data = (ubifs_data_node_t *)buf;
		ubifs_key_t key = ubifs_parse_key (data->key);

		ubifs_inode_t *inode = ubifs_ensure_inode (ctx, key.ino_num);
		ut64 *data_off = R_NEW (ut64);
		*data_off = offset;
		r_list_append (inode->data_nodes, data_off);
		break;
	}
	}
	return ret;
}

// every commit appends a master node to LEBs 1 and 2, the highest sqnum is the current one
static bool ubifs_find_master(ubifs_ctx_t *ctx) {
	const ut64 align = ctx->min_io_size? ctx->min_io_size: 8;
	const ut64 step = (sizeof (ubifs_mst_node_t) + align - 1) / align * align;
	ut64 best_sqnum = 0;
	bool found = false;
	ut32 lnum;
	for (lnum = 1; lnum <= 2; lnum++) {
		ut64 offs;
		for (offs = 0; offs + sizeof (ubifs_mst_node_t) <= ctx->leb_size; offs += step) {
			const ut64 at = (ut64)lnum * ctx->leb_size + offs;
			// only the fixed part of the master node is used, whatever its declared length
			ubifs_mst_node_t mst;
			if (!ubifs_read_ch (ctx, at, &mst.ch) || mst.ch.node_type != UBIFS_MST_NODE) {
				break;
			}
			const ut64 sqnum = r_read_le64 ((ut8 *)&mst.ch.sqnum);
			if (r_read_le32 ((ut8 *)&mst.ch.len) < sizeof (mst) || (found && sqnum <= best_sqnum)) {
				continue;
			}
			if (!ubifs_read_at (ctx, at, (ut8 *)&mst, sizeof (mst))) {
				break;
			}
			ctx->root_lnum = r_read_le32 ((ut8 *)&mst.root_lnum);
			ctx->root_offs = r_read_le32 ((ut8 *)&mst.root_offs);
			best_sqnum = sqnum;
			found = true;
		}
	}
	return found;
}

static ubifs_inode_t *ubifs_get_inode(ubifs_ctx_t *ctx, ut64 ino_num) {
	return ht_up_find (ctx->inodes, ino_num, NULL);
}

static bool fs_ubifs_mount(RFSRoot *root) {
	R_RETURN_VAL_IF_FAIL (root, false);

	ubifs_ctx_t *ctx = R_NEW0 (ubifs_ctx_t);
	ctx->iob = &root->iob;
	ctx->delta = root->delta;
	ctx->inodes = ht_up_new (NULL, ubifs_inode_kv_free, NULL);

	ubifs_ch_t ch;
	if (!ubifs_read_ch (ctx, 0, &ch)) {
		R_LOG_ERROR ("Failed to read UBIFS superblock");
		goto fail;
	}

	if (ch.node_type != UBIFS_SB_NODE) {
		R_LOG_ERROR ("Invalid superblock node type: %d", ch.node_type);
		goto fail;
	}

	ut32 sb_len = r_read_le32 ((ut8 *)&ch.len);
	// the fields below are read at fixed offsets inside sb_buf, so it must hold
	// a full superblock node; 64KB stays as a reasonable upper bound
	if (sb_len < sizeof (ubifs_sb_node_t) || sb_len > 65536) {
		R_LOG_ERROR ("Invalid superblock length: %u", sb_len);
		goto fail;
	}

	ut8 *sb_buf = calloc (1, sb_len);
	if (!sb_buf) {
		goto fail;
	}

	if (!ubifs_read_at (ctx, 0, sb_buf, sb_len)) {
		free (sb_buf);
		goto fail;
	}

	// Read fields directly from the buffer at correct offsets to avoid structure packing issues
	// The C structure offsets don't match the on-disk format
	ctx->leb_size = r_read_le32 (sb_buf + 36);
	ctx->min_io_size = r_read_le32 (sb_buf + 32);
	ctx->leb_cnt = r_read_le32 (sb_buf + 40);
	ctx->max_leb_cnt = r_read_le32 (sb_buf + 44);
	ctx->default_compr = r_read_le16 (sb_buf + 0x54);

	free (sb_buf);

	if (!ubifs_find_master (ctx)) {
		R_LOG_ERROR ("Cannot find a valid UBIFS master node");
		goto fail;
	}

	ctx->indexed = ht_uu_new0 ();
	if (!ctx->indexed) {
		goto fail;
	}
	ut32 remaining = UBIFS_MAX_INDEX_NODES;
	bool ok = ubifs_walk_index (ctx, ctx->root_lnum, ctx->root_offs, ctx->indexed, 0, &remaining);
	if (!ok) {
		R_LOG_ERROR ("Invalid UBIFS index");
		goto fail;
	}

	ctx->mounted = true;
	root->ptr = ctx;
	return true;

fail:
	ubifs_ctx_free (ctx);
	return false;
}

static void fs_ubifs_umount(RFSRoot *root) {
	R_RETURN_IF_FAIL (root);

	ubifs_ctx_free (root->ptr);
	root->ptr = NULL;
}

static char ubifs_mode_type(ut32 mode) {
	switch ((mode >> 12) & 15) {
	case 4: return R_FS_FILE_TYPE_DIRECTORY;
	case 8: return R_FS_FILE_TYPE_REGULAR;
	case 10: return 'l';
	default: return R_FS_FILE_TYPE_SPECIAL;
	}
}

static bool ubifs_checksum(const ut8 *buf, ut32 size) {
	ut32 crc = UBIFS_CRC32_INIT;
	ut32 i;
	for (i = 8; i < size; i++) {
		crc ^= buf[i];
		int bit;
		for (bit = 0; bit < 8; bit++) {
			crc = (crc >> 1) ^ ((crc & 1)? 0xedb88320: 0);
		}
	}
	return crc == r_read_le32 (buf + 4);
}

static void ubifs_evidence(RFSRoot *root, RList *files, void *user, ut64 offset, ut8 *buf, ut32 left) {
	if (r_read_le32 (buf) != UBIFS_NODE_MAGIC) {
		return;
	}
	ubifs_ctx_t *ctx = root->ptr;
	ut64 parent = *(ut64 *)user;
	ut32 within = offset % ctx->leb_size;
	ut64 location = ((offset / ctx->leb_size) << 32) | within;
	if (ht_uu_find (ctx->indexed, location, NULL)) {
		return;
	}
	ubifs_ch_t header;
	if (left < sizeof (header) && !ubifs_read_ch (ctx, offset, &header)) {
		return;
	}
	ubifs_ch_t *ch = left < sizeof (header)? &header: (ubifs_ch_t *)buf;
	ut8 type = ch->node_type;
	ut32 size = r_read_le32 (&ch->len);
	ut8 tmp[sizeof (ubifs_data_node_t) + 2 * UBIFS_BLOCK_SIZE];
	if (type > UBIFS_DENT_NODE || (parent && type != UBIFS_DENT_NODE) || !r_read_le64 (&ch->sqnum)
			|| size < ubifs_min_node_len (type) || size > ctx->leb_size - within || size > sizeof (tmp)) {
		return;
	}
	if (left < size) {
		if (!ubifs_read_at (ctx, offset, tmp, size)) {
			return;
		}
		buf = tmp;
	}
	ubifs_key_t key = ubifs_parse_key (buf + UBIFS_COMMON_HDR_SZ);
	if (!key.ino_num || key.key_type != type || (parent && key.ino_num != parent) || !ubifs_checksum (buf, size)) {
		return;
	}
	RFSFile *file;
	RFSFileEvidence *ev;
	if (type == UBIFS_DENT_NODE) {
		ubifs_dent_node_t *dent = (ubifs_dent_node_t *)buf;
		ut16 len = r_read_le16 (&dent->nlen);
		const char *name = (const char *)(dent + 1);
		if (!len || len > 255 || sizeof (*dent) + len + 1 != size || name[len]
				|| memchr (name, 0, len) || memchr (name, '/', len)) {
			return;
		}
		file = r_fs_file_new (root, name);
		file->type = dent->type == UBIFS_ITYPE_DIR? 'd': dent->type == UBIFS_ITYPE_LNK? 'l': dent->type == UBIFS_ITYPE_REG? 'f': 's';
		file->size = UT64_MAX;
		file->flags = R_FS_FILE_SIZE_UNKNOWN;
		ev = r_fs_file_add_evidence (file, "dirent");
		ev->parent = key.ino_num;
		if (r_read_le64 (&dent->inum)) {
			ev->object = r_read_le64 (&dent->inum);
		} else {
			file->flags |= R_FS_FILE_DELETED;
		}
	} else {
		bool data = type == UBIFS_DATA_NODE;
		char name[64];
		snprintf (name, sizeof (name), "%s-%u", data? "data": "inode", key.ino_num);
		file = r_fs_file_new (root, name);
		file->flags = R_FS_FILE_NAME_LOST;
		ev = r_fs_file_add_evidence (file, data? "data": "inode");
		ev->object = key.ino_num;
		if (data) {
			ubifs_data_node_t *node = (ubifs_data_node_t *)buf;
			file->type = 'f';
			file->size = r_read_le32 (&node->size);
			if (!file->size || file->size > UBIFS_BLOCK_SIZE || size <= sizeof (*node)) {
				r_fs_file_free (file);
				return;
			}
			file->flags |= R_FS_FILE_PARTIAL;
			ev->logical = (ut64)(key.khash & UBIFS_S_KEY_BLOCK_MASK) * UBIFS_BLOCK_SIZE;
			if (!r_read_le16 (&node->compr_type) && size - sizeof (*node) == file->size) {
				file->off = root->delta + offset + sizeof (*node);
				ev->available = file->size;
			}
		} else {
			ubifs_ino_node_t *ino = (ubifs_ino_node_t *)buf;
			ut32 mode = r_read_le32 (&ino->mode);
			file->type = ubifs_mode_type (mode);
			file->size = r_read_le64 (&ino->size);
			file->time = r_read_le64 (&ino->mtime_sec);
			file->uid = r_read_le32 (&ino->uid);
			file->gid = r_read_le32 (&ino->gid);
			ev->protection = mode & 07777;
			ev->generation = r_read_le64 (&ino->creat_sqnum);
			if (!r_read_le32 (&ino->nlink)) {
				file->flags |= R_FS_FILE_DELETED;
			}
		}
	}
	file->flags |= R_FS_FILE_CHECKSUM_VALID | R_FS_FILE_CARVED;
	ev->record = r_read_le64 (&ch->sqnum);
	ev->metadata = root->delta + offset;
	if (!r_list_append (files, file)) {
		r_fs_file_free (file);
	}
}

static RList *fs_ubifs_dir(RFSRoot *root, const char *path, ut64 id, int view) {
	R_RETURN_VAL_IF_FAIL (root, NULL);

	ubifs_ctx_t *ctx = root->ptr;
	if (!ctx || !ctx->mounted) {
		return NULL;
	}

	if (view & R_FS_VIEW_FORENSIC) {
		ut64 parent = id? ubifs_lookup_path (ctx, path): 0;
		ut64 blocks = (ut64)ctx->leb_cnt * ctx->leb_size / 8;
		return id && !parent? NULL: fs_scan_blocks (root, &parent, ctx->delta, blocks, 8, ubifs_evidence);
	}
	RList *list = r_list_newf ((RListFree)r_fs_file_free);
	if (!list) {
		return NULL;
	}

	ut64 dir_inum = ubifs_lookup_path (ctx, path);
	if (!dir_inum) {
		r_list_free (list);
		return NULL;
	}

	ubifs_inode_t *dir_inode = ubifs_get_inode (ctx, dir_inum);
	if (!dir_inode || !dir_inode->dent_nodes) {
		return list;
	}

	RListIter *iter;
	ut64 *dent_off;
	r_list_foreach (dir_inode->dent_nodes, iter, dent_off) {
		char name[256];
		ut64 target_inum;
		if (!ubifs_read_dent (ctx, *dent_off, name, &target_inum)) {
			continue;
		}

		ubifs_inode_t *target_inode = ubifs_get_inode (ctx, target_inum);
		if (!target_inode || !target_inode->ino) {
			continue;
		}

		RFSFile *fsf = r_fs_file_new (NULL, name);
		fsf->type = ubifs_mode_type (r_read_le32 (&target_inode->ino->mode));
		if (fsf->type == R_FS_FILE_TYPE_REGULAR) {
			fsf->size = r_read_le64 (&target_inode->ino->size);
		}
		fsf->time = r_read_le64 ((ut8 *)&target_inode->ino->mtime_sec);

		r_list_append (list, fsf);
	}

	return list;
}

static ut64 ubifs_lookup_path(ubifs_ctx_t *ctx, const char *path) {
	if (!ctx || !path) {
		return 0;
	}

	ut64 dir_inum = UBIFS_ROOT_INO;

	if (!path || !*path || (path[0] == '/' && path[1] == 0)) {
		return UBIFS_ROOT_INO;
	}

	if (*path == '/') {
		path++;
	}
	char *path_copy = strdup (path);
	if (!path_copy) {
		return 0;
	}

	RList *components = r_str_split_list (path_copy, "/", 0);
	if (!components) {
		free (path_copy);
		return 0;
	}

	RListIter *comp_iter;
	char *component;
	r_list_foreach (components, comp_iter, component) {
		ubifs_inode_t *dir_inode = ubifs_get_inode (ctx, dir_inum);
		if (!dir_inode || !dir_inode->dent_nodes) {
			r_list_free (components);
			free (path_copy);
			return 0;
		}

		bool found = false;
		RListIter *iter;
		ut64 *dent_off;
		r_list_foreach (dir_inode->dent_nodes, iter, dent_off) {
			char name[256];
			ut64 inum;
			if (ubifs_read_dent (ctx, *dent_off, name, &inum) && !strcmp (name, component)) {
				dir_inum = inum;
				found = true;
				break;
			}
		}

		if (!found) {
			r_list_free (components);
			free (path_copy);
			return 0;
		}
	}

	r_list_free (components);
	free (path_copy);
	return dir_inum;
}

static RFSFile *fs_ubifs_open(RFSRoot *root, const char *path, bool create) {
	R_RETURN_VAL_IF_FAIL (root && path, NULL);

	ubifs_ctx_t *ctx = root->ptr;
	if (!ctx || !ctx->mounted) {
		R_LOG_ERROR ("Open: filesystem not mounted");
		return NULL;
	}

	if (create) {
		return NULL;
	}

	ut64 ino_num = ubifs_lookup_path (ctx, path);
	if (ino_num == 0) {
		R_LOG_ERROR ("Open: path not found: %s", path);
		return NULL;
	}

	ubifs_inode_t *inode = ubifs_get_inode (ctx, ino_num);
	if (!inode || !inode->ino) {
		R_LOG_ERROR ("Open: cannot get inode %" PFMT64u, ino_num);
		return NULL;
	}

	ut32 mode = r_read_le32 ((ut8 *)&inode->ino->mode);
	ut32 itype = (mode >> 12) & 0xF;

	if (itype != 8) {
		R_LOG_ERROR ("Open: not a regular file (itype=%u, mode=0x%x)", itype, mode);
		return NULL;
	}

	RFSFile *file = r_fs_file_new (root, path);
	if (!file) {
		R_LOG_ERROR ("Open: r_fs_file_new failed");
		return NULL;
	}

	file->ptr = inode;
	file->size = r_read_le64 ((ut8 *)&inode->ino->size);
	file->type = R_FS_FILE_TYPE_REGULAR;

	// Set file offset to first data node's data (skip header)
	if (inode->data_nodes && r_list_length (inode->data_nodes) > 0) {
		ut64 *first_data_off = (ut64 *)r_list_get_n (inode->data_nodes, 0);
		if (first_data_off) {
			// Point to actual data, not header
			file->off = *first_data_off + sizeof (ubifs_data_node_t);
		}
	}

	return file;
}

static int fs_ubifs_read(RFSFile *file, ut64 addr, int len) {
	R_RETURN_VAL_IF_FAIL (file, -1);

	if (!file->ptr) {
		R_LOG_ERROR ("Read: file->ptr is NULL");
		return -1;
	}

	ubifs_inode_t *inode = (ubifs_inode_t *)file->ptr;
	if (!inode->data_nodes) {
		return 0;
	}

	RFSRoot *root = file->root;
	if (!root || !root->ptr) {
		return -1;
	}

	ubifs_ctx_t *ctx = (ubifs_ctx_t *)root->ptr;
	ut64 file_size = r_read_le64 ((ut8 *)&inode->ino->size);
	// a file cannot be larger than the volume, read whatever fits
	const ut64 max_fs_size = (ut64)ctx->leb_size * ctx->leb_cnt;
	if (max_fs_size && file_size > max_fs_size) {
		R_LOG_WARN ("File size (%"PFMT64u") exceeds filesystem size (%"PFMT64u")", file_size, max_fs_size);
		file_size = max_fs_size;
	}

	if (addr >= file_size) {
		return 0;
	}

	// file->data holds [addr, addr + len), sized for the request so callers can use file->size bytes
	ut8 *out = calloc (1, (size_t)len + 1);
	if (!out) {
		return -1;
	}
	free (file->data);
	file->data = out;
	if (len > file_size - addr) {
		len = file_size - addr;
	}

	RListIter *iter;
	ut64 *data_off;
	r_list_foreach (inode->data_nodes, iter, data_off) {
		ut8 hdr_buf[sizeof (ubifs_data_node_t)];
		if (!ubifs_read_at (ctx, *data_off, hdr_buf, sizeof (hdr_buf))) {
			R_LOG_ERROR ("Failed to read data node header");
			continue;
		}

		ubifs_data_node_t *data_node = (ubifs_data_node_t *)hdr_buf;
		ut32 data_size = r_read_le32 ((ut8 *)&data_node->size);
		ut32 node_len = r_read_le32 ((ut8 *)&data_node->ch.len);
		ut16 compr_type = r_read_le16 ((ut8 *)&data_node->compr_type);

		// size is the uncompressed length, the stored payload is the rest of the node
		if (data_size == 0 || data_size > UBIFS_BLOCK_SIZE || node_len <= sizeof (ubifs_data_node_t)) {
			continue;
		}
		ut32 comp_size = node_len - sizeof (ubifs_data_node_t);
		if (comp_size > UBIFS_BLOCK_SIZE * 2) {
			continue;
		}

		ubifs_key_t key = ubifs_parse_key (data_node->key);
		ut32 block_num = key.khash & UBIFS_S_KEY_BLOCK_MASK;
		ut64 file_offset = (ut64)block_num * UBIFS_BLOCK_SIZE;

		if (file_offset >= addr + len || file_offset + data_size <= addr) {
			continue;
		}

		ut8 *comp_buf = calloc (1, comp_size);
		if (!comp_buf) {
			continue;
		}

		if (!ubifs_read_at (ctx, *data_off + sizeof (ubifs_data_node_t), comp_buf, comp_size)) {
			free (comp_buf);
			continue;
		}

		ut8 *uncomp_buf = NULL;
		ut32 uncomp_size = 0;
		bool need_free = false;

		if (compr_type == UBIFS_COMPR_NONE) {
			uncomp_buf = comp_buf;
			uncomp_size = comp_size;
		} else if (compr_type == UBIFS_COMPR_ZLIB) {
			// Decompress ZLIB (raw deflate format)
			int src_consumed = 0;
			int dst_len = 0;
			uncomp_buf = r_inflate_raw (comp_buf, comp_size, &src_consumed, &dst_len);
			if (uncomp_buf && dst_len > 0) {
				uncomp_size = dst_len;
				need_free = true;
			} else {
				R_LOG_ERROR ("ZLIB decompression failed");
			}
		} else if (compr_type == UBIFS_COMPR_LZO) {
			// LZO decompression not implemented
			// radare2 core does not provide LZO decompression API
			// Files using LZO compression cannot be read
		} else if (compr_type == UBIFS_COMPR_ZSTD) {
			// ZSTD decompression not implemented
			// radare2 core does not provide ZSTD decompression API
			// Files using ZSTD compression cannot be read
		}

		uncomp_size = R_MIN (uncomp_size, data_size);
		if (uncomp_buf && uncomp_size > 0) {
			// copy only the overlap of this block with [addr, addr + len)
			ut64 src = addr > file_offset? addr - file_offset: 0;
			ut64 dst = file_offset + src - addr;
			if (src < uncomp_size) {
				ut64 copy_size = R_MIN (uncomp_size - src, (ut64)len - dst);
				memcpy (out + dst, uncomp_buf + src, copy_size);
			}
		}

		if (need_free && uncomp_buf) {
			free (uncomp_buf);
		}
		free (comp_buf);
	}

	return len;
}

static void fs_ubifs_close(RFSFile *file) {
	R_RETURN_IF_FAIL (file);

	R_FREE (file->data);
}

static void fs_ubifs_details(RFSRoot *root, RStrBuf *sb) {
	R_RETURN_IF_FAIL (root && sb);

	ubifs_ctx_t *ctx = (ubifs_ctx_t *)root->ptr;
	if (!ctx) {
		return;
	}

	const char *compr_name = "Unknown";
	switch (ctx->default_compr) {
	case UBIFS_COMPR_NONE:
		compr_name = "None";
		break;
	case UBIFS_COMPR_LZO:
		compr_name = "LZO";
		break;
	case UBIFS_COMPR_ZLIB:
		compr_name = "ZLIB";
		break;
	case UBIFS_COMPR_ZSTD:
		compr_name = "ZSTD";
		break;
	}

	ut64 total_size = (ut64)ctx->leb_size * ctx->leb_cnt;
	ut64 max_size = (ut64)ctx->leb_size * ctx->max_leb_cnt;

	r_strbuf_append (sb, "Type: UBIFS (Unsorted Block Image File System)\n");
	r_strbuf_appendf (sb, "Block Size (LEB): %u bytes\n", ctx->leb_size);
	r_strbuf_appendf (sb, "Min I/O Size: %u bytes\n", ctx->min_io_size);
	r_strbuf_appendf (sb, "LEB Count: %u\n", ctx->leb_cnt);
	r_strbuf_appendf (sb, "Max LEB Count: %u\n", ctx->max_leb_cnt);
	r_strbuf_appendf (sb, "Total Size: %"PFMT64u" bytes (%.2f MB)\n", total_size, (double)total_size / (1024.0 * 1024.0));
	r_strbuf_appendf (sb, "Max Size: %"PFMT64u" bytes (%.2f MB)\n", max_size, (double)max_size / (1024.0 * 1024.0));
	r_strbuf_appendf (sb, "Compression: %s\n", compr_name);
	r_strbuf_append (sb, "Purpose: Flash filesystem for embedded devices (MTD/UBI)\n");
}

RFSPlugin r_fs_plugin_ubifs = {
	.meta = {
		.name = "ubifs",
		.desc = "UBIFS (Unsorted Block Images File System)",
		.author = "MiKi (mikelloc)",
		.license = "LGPL-3.0-only",
	},
	.open = fs_ubifs_open,
	.read = fs_ubifs_read,
	.close = fs_ubifs_close,
	.dir = fs_ubifs_dir,
	.mount = fs_ubifs_mount,
	.umount = fs_ubifs_umount,
	.details = fs_ubifs_details,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_ubifs,
	.version = R2_VERSION
};
#endif
