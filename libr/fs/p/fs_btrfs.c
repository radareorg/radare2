/* radare2 - LGPL - Copyright 2026 - pancake */

#define R_LOG_ORIGIN "fs.btrfs"

#include <r_fs.h>
#include <r_userconf.h>
#ifndef BTRFS_HAVE_ZSTD
#define BTRFS_HAVE_ZSTD 0
#endif
#if WANT_ZIP
#include <zlib.h>
#endif
#if BTRFS_HAVE_ZSTD
#include <zstd.h>
#if ZSTD_VERSION_NUMBER < 10400
#undef BTRFS_HAVE_ZSTD
#define BTRFS_HAVE_ZSTD 0
#endif
#endif

enum {
	BTRFS_MAX_LEVEL = 8,
	BTRFS_MAX_NODESIZE = 65536,
	BTRFS_SUPER_SIZE = 4096,
	BTRFS_SYSTEM_ARRAY = 811,
	BTRFS_SYSTEM_ARRAY_SIZE = 2048,
	BTRFS_BACKUP_ARRAY = BTRFS_SYSTEM_ARRAY + BTRFS_SYSTEM_ARRAY_SIZE,
	BTRFS_BACKUP_SIZE = 168,
	BTRFS_BACKUP_COUNT = 4,
	BTRFS_MAX_COMPRESSED = 128 * 1024,
	BTRFS_HEADER_SIZE = 101,
	BTRFS_KEY_SIZE = 17,
	BTRFS_ITEM_SIZE = 25,
	BTRFS_KEY_PTR_SIZE = 33,
	BTRFS_ROOT_TREE = 1,
	BTRFS_CHUNK_TREE = 3,
	BTRFS_FS_TREE = 5,
	BTRFS_CSUM_TREE = 7,
	BTRFS_FIRST_FREE_OBJECTID = 256,
	BTRFS_INODE_ITEM = 1,
	BTRFS_DIR_ITEM = 84,
	BTRFS_DIR_INDEX = 96,
	BTRFS_EXTENT_DATA = 108,
	BTRFS_EXTENT_CSUM = 128,
	BTRFS_ROOT_ITEM = 132,
	BTRFS_ROOT_REF = 156,
	BTRFS_CHUNK_ITEM = 228,
	BTRFS_CHUNK_HEADER_SIZE = 48,
	BTRFS_STRIPE_SIZE = 32,
	BTRFS_DIR_ITEM_SIZE = 30,
	BTRFS_ROOT_REF_SIZE = 18,
	BTRFS_INLINE_HEADER_SIZE = 21,
	BTRFS_FILE_EXTENT_SIZE = 53,
	BTRFS_EXTENT_INLINE = 0,
	BTRFS_EXTENT_REG = 1,
	BTRFS_EXTENT_PREALLOC = 2,
	BTRFS_COMPRESSION_ZLIB = 1,
	BTRFS_COMPRESSION_LZO = 2,
	BTRFS_COMPRESSION_ZSTD = 3,
	BTRFS_FT_REG = 1,
	BTRFS_FT_DIR = 2,
	BTRFS_FT_CHAR = 3,
	BTRFS_FT_BLOCK = 4,
	BTRFS_BLOCK_GROUP_DATA = 1 << 0,
	BTRFS_BLOCK_GROUP_SYSTEM = 1 << 1,
	BTRFS_BLOCK_GROUP_METADATA = 1 << 2,
	BTRFS_BLOCK_GROUP_DUP = 1 << 5,
	BTRFS_MIXED_BACKREF = 1 << 0,
	BTRFS_DEFAULT_SUBVOL = 1 << 1,
	BTRFS_MIXED_GROUPS = 1 << 2,
	BTRFS_COMPRESS_LZO = 1 << 3,
	BTRFS_COMPRESS_ZSTD = 1 << 4,
	BTRFS_BIG_METADATA = 1 << 5,
	BTRFS_EXTENDED_IREF = 1 << 6,
	BTRFS_SKINNY_METADATA = 1 << 8,
	BTRFS_NO_HOLES = 1 << 9,
	BTRFS_METADATA_UUID = 1 << 10,
	BTRFS_SIMPLE_QUOTA = 1 << 16,
};

#define BTRFS_INCOMPAT_SUPPORTED ((ut64)(BTRFS_MIXED_BACKREF | BTRFS_DEFAULT_SUBVOL | BTRFS_MIXED_GROUPS \
	| BTRFS_COMPRESS_LZO | BTRFS_COMPRESS_ZSTD | BTRFS_BIG_METADATA | BTRFS_EXTENDED_IREF \
	| BTRFS_SKINNY_METADATA | BTRFS_NO_HOLES | BTRFS_METADATA_UUID | BTRFS_SIMPLE_QUOTA))
#define BTRFS_BLOCK_GROUP_TYPES (BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_SYSTEM | BTRFS_BLOCK_GROUP_METADATA)
#define BTRFS_SUPER_UNSUPPORTED_FLAGS ((0xfULL << 33) | (7ULL << 38))
#define BTRFS_EXTENT_CSUM_OBJECTID (UT64_MAX - 9)

typedef struct {
	ut64 objectid;
	ut8 type;
	ut64 offset;
} BtrfsKey;

typedef struct {
	ut64 logical;
	ut64 size;
	ut64 physical[2];
	ut16 copies;
	ut8 type;
} BtrfsChunk;

R_VEC_TYPE (BtrfsChunks, BtrfsChunk);

typedef struct {
	ut64 logical;
	ut64 generation;
	ut8 level;
} BtrfsTree;

typedef struct {
	BtrfsTree tree;
	ut64 ino;
	ut64 subvol;
} BtrfsInode;

typedef struct {
	BtrfsTree root;
	BtrfsTree chunk;
} BtrfsBackup;

typedef struct {
	RFSRoot *root;
	BtrfsChunks chunks;
	BtrfsChunks system_chunks;
	BtrfsTree root_tree;
	BtrfsTree csum_tree;
	BtrfsBackup backups[BTRFS_BACKUP_COUNT];
	BtrfsInode top;
	ut64 super_at;
	ut64 device_size;
	ut64 devid;
	ut32 nodesize;
	ut32 sectorsize;
	int backup;
	bool verify;
	ut8 metadata_uuid[16];
	ut8 device_uuid[16];
	char label[257];
} BtrfsFS;

typedef struct {
	ut8 *data;
	ut64 logical;
	ut64 physical;
	ut32 count;
	ut32 slot;
} BtrfsBlock;

typedef struct {
	BtrfsFS *fs;
	BtrfsBlock blocks[BTRFS_MAX_LEVEL];
	ut64 owner;
	ut8 level;
} BtrfsPath;

typedef struct {
	BtrfsInode inode;
	BtrfsPath path;
	BtrfsPath checksums;
	BtrfsFS *owned_view;
	ut64 generation;
	ut64 transid;
	ut8 *sector;
	ut8 *encoded;
	ut8 *decoded;
	ut64 decoded_at;
	ut64 decoded_size;
	ut64 decoded_stored_size;
	ut64 decoded_ram_size;
	ut8 decoded_compression;
} BtrfsFile;

typedef struct {
	BtrfsKey key;
	const ut8 *data;
	ut64 physical;
	ut32 size;
} BtrfsItem;

static ut32 btrfs_crc32c(ut32 crc, const ut8 *data, size_t size) {
	static const ut32 table[] = {
		0x00000000, 0x105ec76f, 0x20bd8ede, 0x30e349b1,
		0x417b1dbc, 0x5125dad3, 0x61c69362, 0x7198540d,
		0x82f63b78, 0x92a8fc17, 0xa24bb5a6, 0xb21572c9,
		0xc38d26c4, 0xd3d3e1ab, 0xe330a81a, 0xf36e6f75,
	};
	size_t i;
	for (i = 0; i < size; i++) {
		crc ^= data[i];
		crc = (crc >> 4) ^ table[crc & 15];
		crc = (crc >> 4) ^ table[crc & 15];
	}
	return crc;
}

static bool btrfs_check_csum(const ut8 *data, ut32 size) {
	return r_read_le32 (data) == ~btrfs_crc32c (UT32_MAX, data + 32, size - 32);
}

static bool btrfs_read_at(BtrfsFS *fs, ut64 physical, ut8 *data, int size) {
	ut64 addr;
	return physical <= fs->device_size && (ut64)size <= fs->device_size - physical
		&& !r_add_overflow_ut64 (fs->root->delta, physical, &addr)
		&& (ut64)size <= UT64_MAX - addr
		&& fs->root->iob.read_at (fs->root->iob.io, addr, data, size) == size;
}

static BtrfsKey btrfs_key(const ut8 *data) {
	return (BtrfsKey){ r_read_le64 (data), data[8], r_read_le64 (data + 9) };
}

static int btrfs_key_cmp(BtrfsKey a, BtrfsKey b) {
	if (a.objectid != b.objectid) {
		return a.objectid < b.objectid? -1: 1;
	}
	if (a.type != b.type) {
		return a.type < b.type? -1: 1;
	}
	return (a.offset > b.offset) - (a.offset < b.offset);
}

static int btrfs_chunk_cmp(const BtrfsChunk *a, const BtrfsChunk *b) {
	return (a->logical > b->logical) - (a->logical < b->logical);
}

static const BtrfsChunk *btrfs_map(BtrfsChunks *chunks, ut64 logical, ut64 size) {
	if (BtrfsChunks_empty (chunks)) {
		return NULL;
	}
	BtrfsChunk key = { .logical = logical };
	size_t index = BtrfsChunks_upper_bound (chunks, &key, btrfs_chunk_cmp);
	if (!index) {
		return NULL;
	}
	const BtrfsChunk *chunk = BtrfsChunks_at (chunks, index - 1);
	ut64 offset = logical - chunk->logical;
	return offset < chunk->size && size <= chunk->size - offset? chunk: NULL;
}

static ut32 btrfs_add_chunk(BtrfsFS *fs, BtrfsChunks *chunks, BtrfsKey key, const ut8 *data, ut32 size, bool system) {
	if (size < BTRFS_CHUNK_HEADER_SIZE || key.objectid != BTRFS_FIRST_FREE_OBJECTID
			|| key.type != BTRFS_CHUNK_ITEM || key.offset % fs->sectorsize) {
		return 0;
	}
	ut64 type = r_read_le64 (data + 24);
	ut8 kind = type & BTRFS_BLOCK_GROUP_TYPES;
	ut16 copies = r_read_le16 (data + 44);
	ut32 item_size = BTRFS_CHUNK_HEADER_SIZE + copies * BTRFS_STRIPE_SIZE;
	if (!kind || (type & ~(ut64)(BTRFS_BLOCK_GROUP_TYPES | BTRFS_BLOCK_GROUP_DUP))
			|| ((system || (kind & BTRFS_BLOCK_GROUP_SYSTEM)) && kind != BTRFS_BLOCK_GROUP_SYSTEM)
			|| copies != (type & BTRFS_BLOCK_GROUP_DUP? 2: 1)
			|| item_size > size || (!system && item_size != size)) {
		return 0;
	}
	BtrfsChunk chunk = { .logical = key.offset, .size = r_read_le64 (data), .copies = copies, .type = kind };
	if (!chunk.size || chunk.size % fs->sectorsize || chunk.size > UT64_MAX - chunk.logical) {
		return 0;
	}
	ut16 i;
	for (i = 0; i < copies; i++) {
		const ut8 *stripe = data + BTRFS_CHUNK_HEADER_SIZE + i * BTRFS_STRIPE_SIZE;
		ut64 physical = r_read_le64 (stripe + 8);
		if (r_read_le64 (stripe) != fs->devid || memcmp (stripe + 16, fs->device_uuid, 16)
				|| physical % fs->sectorsize || physical >= fs->device_size
				|| chunk.size > fs->device_size - physical) {
			return 0;
		}
		chunk.physical[i] = physical;
	}
	if (copies == 2 && R_MAX (chunk.physical[0], chunk.physical[1]) - R_MIN (chunk.physical[0], chunk.physical[1]) < chunk.size) {
		return 0;
	}
	BtrfsChunk *entry = BtrfsChunks_emplace_back (chunks);
	if (!entry) {
		return 0;
	}
	*entry = chunk;
	return item_size;
}

static bool btrfs_chunks_ordered(BtrfsChunks *chunks) {
	const BtrfsChunk *previous = NULL;
	const BtrfsChunk *chunk;
	R_VEC_FOREACH (chunks, chunk) {
		if (previous && chunk->logical < previous->logical + previous->size) {
			return false;
		}
		previous = chunk;
	}
	return previous != NULL;
}

static bool btrfs_check_block(BtrfsPath *path, BtrfsTree ref, const ut8 *data) {
	const BtrfsFS *fs = path->fs;
	if (data[100] != ref.level || r_read_le64 (data + 48) != ref.logical
			|| r_read_le64 (data + 80) != ref.generation || !(data[56] & 1)
			|| (path->owner && r_read_le64 (data + 88) != path->owner)
			|| memcmp (data + 32, fs->metadata_uuid, 16)
			|| !btrfs_check_csum (data, fs->nodesize)) {
		return false;
	}
	ut32 count = r_read_le32 (data + 96);
	ut32 stride = ref.level? BTRFS_KEY_PTR_SIZE: BTRFS_ITEM_SIZE;
	ut32 data_start = fs->nodesize - BTRFS_HEADER_SIZE;
	if (!count || count > data_start / stride) {
		return false;
	}
	ut32 slots_end = count * stride;
	BtrfsKey previous = {0};
	ut32 i;
	for (i = 0; i < count; i++) {
		const ut8 *slot = data + BTRFS_HEADER_SIZE + i * stride;
		BtrfsKey key = btrfs_key (slot);
		if (!key.type || (i && btrfs_key_cmp (previous, key) >= 0)) {
			return false;
		}
		previous = key;
		if (!ref.level) {
			ut32 offset = r_read_le32 (slot + BTRFS_KEY_SIZE);
			ut32 size = r_read_le32 (slot + BTRFS_KEY_SIZE + 4);
			if (offset < slots_end || offset > data_start || size != data_start - offset) {
				return false;
			}
			data_start = offset;
		}
	}
	return true;
}

static bool btrfs_load_block(BtrfsPath *path, BtrfsTree ref, const ut8 *parent_key) {
	BtrfsFS *fs = path->fs;
	if (ref.level >= BTRFS_MAX_LEVEL || !ref.logical || !ref.generation || ref.logical % fs->sectorsize) {
		return false;
	}
	BtrfsBlock *block = &path->blocks[ref.level];
	if (block->logical != ref.logical || r_read_le64 (block->data + 80) != ref.generation
			|| (path->owner && r_read_le64 (block->data + 88) != path->owner)) {
		const BtrfsChunk *chunk = btrfs_map (&fs->chunks, ref.logical, fs->nodesize);
		block->logical = 0;
		if (!chunk || !(chunk->type & (BTRFS_BLOCK_GROUP_SYSTEM | BTRFS_BLOCK_GROUP_METADATA))) {
			return false;
		}
		if (!block->data) {
			block->data = malloc (fs->nodesize);
			if (!block->data) {
				return false;
			}
		}
		ut16 i;
		for (i = 0; i < chunk->copies; i++) {
			ut64 physical = chunk->physical[i] + (ref.logical - chunk->logical);
			if (btrfs_read_at (fs, physical, block->data, fs->nodesize)
					&& btrfs_check_block (path, ref, block->data)
					&& (!parent_key || !memcmp (parent_key, block->data + BTRFS_HEADER_SIZE, BTRFS_KEY_SIZE))) {
				block->logical = ref.logical;
				block->physical = physical;
				block->count = r_read_le32 (block->data + 96);
				return true;
			}
		}
		return false;
	}
	return !parent_key || !memcmp (parent_key, block->data + BTRFS_HEADER_SIZE, BTRFS_KEY_SIZE);
}

static void btrfs_path_fini(BtrfsPath *path) {
	int i;
	for (i = 0; i < BTRFS_MAX_LEVEL; i++) {
		free (path->blocks[i].data);
	}
}

static const ut8 *btrfs_slot(BtrfsBlock *block, int level, ut32 slot) {
	return block->data + BTRFS_HEADER_SIZE + slot * (level? BTRFS_KEY_PTR_SIZE: BTRFS_ITEM_SIZE);
}

static BtrfsTree btrfs_child(const ut8 *slot, int level) {
	return (BtrfsTree){ r_read_le64 (slot + BTRFS_KEY_SIZE), r_read_le64 (slot + BTRFS_KEY_SIZE + 8), level - 1 };
}

static bool btrfs_seek(BtrfsPath *path, BtrfsTree ref, BtrfsKey key, bool floor) {
	path->level = ref.level;
	const ut8 *parent_key = NULL;
	for (;;) {
		if (!btrfs_load_block (path, ref, parent_key)) {
			return false;
		}
		BtrfsBlock *block = &path->blocks[ref.level];
		ut32 lo = 0, hi = block->count;
		bool upper = ref.level || floor;
		while (lo < hi) {
			ut32 mid = lo + (hi - lo) / 2;
			int cmp = btrfs_key_cmp (btrfs_key (btrfs_slot (block, ref.level, mid)), key);
			if (cmp < 0 || (upper && !cmp)) {
				lo = mid + 1;
			} else {
				hi = mid;
			}
		}
		block->slot = upper && lo? lo - 1: lo;
		if (!ref.level) {
			return true;
		}
		parent_key = btrfs_slot (block, ref.level, block->slot);
		ref = btrfs_child (parent_key, ref.level);
	}
}

static bool btrfs_peek(BtrfsPath *path, BtrfsItem *item) {
	BtrfsBlock *leaf = &path->blocks[0];
	if (leaf->slot >= leaf->count) {
		BtrfsKey previous = btrfs_key (btrfs_slot (leaf, 0, leaf->count - 1));
		int level;
		for (level = 1; level <= path->level; level++) {
			BtrfsBlock *node = &path->blocks[level];
			node->slot++;
			if (node->slot < node->count) {
				break;
			}
		}
		if (level > path->level) {
			*item = (BtrfsItem){0};
			return true;
		}
		for (; level > 0; level--) {
			const ut8 *slot = btrfs_slot (&path->blocks[level], level, path->blocks[level].slot);
			if (!btrfs_load_block (path, btrfs_child (slot, level), slot)) {
				return false;
			}
			path->blocks[level - 1].slot = 0;
		}
		if (btrfs_key_cmp (previous, btrfs_key (btrfs_slot (leaf, 0, 0))) >= 0) {
			return false;
		}
	}
	const ut8 *slot = btrfs_slot (leaf, 0, leaf->slot);
	ut32 offset = BTRFS_HEADER_SIZE + r_read_le32 (slot + BTRFS_KEY_SIZE);
	*item = (BtrfsItem){ btrfs_key (slot), leaf->data + offset, leaf->physical + offset,
		r_read_le32 (slot + BTRFS_KEY_SIZE + 4) };
	return true;
}

static int btrfs_lookup(BtrfsPath *path, BtrfsTree tree, BtrfsKey key, BtrfsItem *item) {
	if (!btrfs_seek (path, tree, key, false) || !btrfs_peek (path, item)) {
		return -1;
	}
	return !btrfs_key_cmp (item->key, key);
}

static int btrfs_root_item(BtrfsPath *path, ut64 id, BtrfsItem *item) {
	path->owner = BTRFS_ROOT_TREE;
	if (!btrfs_seek (path, path->fs->root_tree, (BtrfsKey){ id, BTRFS_ROOT_ITEM, UT64_MAX }, true)
			|| !btrfs_peek (path, item)) {
		return -1;
	}
	if (item->key.objectid != id || item->key.type != BTRFS_ROOT_ITEM) {
		return 0;
	}
	return item->size >= 239? 1: -1;
}

static BtrfsTree btrfs_root_ref(const BtrfsItem *item) {
	return (BtrfsTree){ r_read_le64 (item->data + 176), r_read_le64 (item->data + 160), item->data[238] };
}

static bool btrfs_is_subvolume(ut64 id) {
	return id == BTRFS_FS_TREE || (id >= BTRFS_FIRST_FREE_OBJECTID && !(id >> 48));
}

static bool btrfs_subvolume_item(const BtrfsItem *item, BtrfsInode *inode) {
	if (item->size < 239 || !r_read_le32 (item->data + 216)) {
		return false;
	}
	*inode = (BtrfsInode){
		.tree = btrfs_root_ref (item),
		.ino = r_read_le64 (item->data + 168),
		.subvol = item->key.objectid,
	};
	return inode->ino >= BTRFS_FIRST_FREE_OBJECTID;
}

static bool btrfs_subvolume(BtrfsPath *path, ut64 id, BtrfsInode *inode) {
	BtrfsItem item;
	return btrfs_is_subvolume (id) && btrfs_root_item (path, id, &item) == 1
		&& btrfs_subvolume_item (&item, inode);
}

typedef struct {
	BtrfsKey target;
	const ut8 *name;
	ut16 length;
	ut8 type;
} BtrfsDirEntry;

static bool btrfs_dir_entry(BtrfsItem *item, BtrfsDirEntry *entry) {
	const ut8 *data = item->data;
	if (item->size < BTRFS_DIR_ITEM_SIZE) {
		return false;
	}
	ut16 length = r_read_le16 (data + 27);
	ut32 size = BTRFS_DIR_ITEM_SIZE + length + r_read_le16 (data + 25);
	const ut8 *name = data + BTRFS_DIR_ITEM_SIZE;
	if (!length || length > 255 || size > item->size
			|| memchr (name, 0, length) || memchr (name, '/', length)
			|| (name[0] == '.' && (length == 1 || (length == 2 && name[1] == '.')))) {
		return false;
	}
	*entry = (BtrfsDirEntry){ btrfs_key (data), name, length, data[29] };
	item->data += size;
	item->size -= size;
	return true;
}

static int btrfs_find_name(BtrfsPath *path, BtrfsInode dir, const char *name, size_t length, BtrfsDirEntry *entry) {
	BtrfsItem item;
	BtrfsKey key = { dir.ino, BTRFS_DIR_ITEM, btrfs_crc32c (UT32_MAX - 1, (const ut8 *)name, length) };
	int found = btrfs_lookup (path, dir.tree, key, &item);
	if (found != 1) {
		return found;
	}
	while (item.size) {
		if (!btrfs_dir_entry (&item, entry)) {
			return -1;
		}
		if (entry->length == length && !memcmp (entry->name, name, length)) {
			return 1;
		}
	}
	return 0;
}

static bool btrfs_nested_subvolume(BtrfsPath *path, BtrfsInode *inode, ut64 id, const char *name, size_t length) {
	BtrfsFS *fs = path->fs;
	BtrfsItem item;
	path->owner = BTRFS_ROOT_TREE;
	int found = btrfs_lookup (path, fs->root_tree, (BtrfsKey){ inode->subvol, BTRFS_ROOT_REF, id }, &item);
	if (!found) {
		// Snapshots preserve directory entries for nested subvolumes without root refs.
		*inode = (BtrfsInode){0};
		return true;
	}
	return found == 1 && item.size == BTRFS_ROOT_REF_SIZE + length
		&& r_read_le64 (item.data) == inode->ino && r_read_le16 (item.data + 16) == length
		&& !memcmp (item.data + BTRFS_ROOT_REF_SIZE, name, length)
		&& btrfs_subvolume (path, id, inode);
}

static int btrfs_resolve(BtrfsPath *path, const char *name, BtrfsInode *inode, ut8 *type, const char **relative) {
	*type = BTRFS_FT_DIR;
	if (relative) {
		*relative = name;
	}
	while (*name) {
		if (*name == '/') {
			name++;
			continue;
		}
		const char *end = strchr (name, '/');
		size_t length = end? end - name: strlen (name);
		BtrfsDirEntry entry;
		path->owner = 0;
		if (*type != BTRFS_FT_DIR || length > 255 || !inode->tree.logical) {
			return 0;
		}
		int found = btrfs_find_name (path, *inode, name, length, &entry);
		if (found != 1) {
			return found;
		}
		*type = entry.type;
		if (entry.target.type == BTRFS_ROOT_ITEM) {
			if (*type != BTRFS_FT_DIR || !btrfs_nested_subvolume (path, inode, entry.target.objectid, name, length)) {
				return -1;
			}
			if (relative) {
				*relative = name + length;
			}
		} else if (entry.target.type == BTRFS_INODE_ITEM && !entry.target.offset) {
			inode->ino = entry.target.objectid;
		} else {
			return -1;
		}
		name += length;
	}
	return 1;
}

static bool btrfs_stat(BtrfsPath *path, BtrfsInode inode, RFSFile *file, BtrfsFile *handle) {
	BtrfsItem item;
	path->owner = 0;
	if (btrfs_lookup (path, inode.tree, (BtrfsKey){ inode.ino, BTRFS_INODE_ITEM, 0 }, &item) != 1
			|| item.size < 160) {
		return false;
	}
	ut32 mode = r_read_le32 (item.data + 52);
	if ((file->type == R_FS_FILE_TYPE_REGULAR && (mode & 0170000) != 0100000)
			|| (file->type == R_FS_FILE_TYPE_DIRECTORY && (mode & 0170000) != 0040000)) {
		return false;
	}
	file->size = r_read_le64 (item.data + 16);
	file->uid = r_read_le32 (item.data + 44);
	file->gid = r_read_le32 (item.data + 48);
	file->perm = mode & 07777;
	file->time = r_read_le64 (item.data + 136);
	file->id = inode.ino;
	if (handle) {
		handle->generation = r_read_le64 (item.data);
		handle->transid = r_read_le64 (item.data + 8);
	}
	return true;
}

static RFSFile *btrfs_open_inode(BtrfsPath *path, BtrfsInode inode, const char *name) {
	RFSFile *file = r_fs_file_new (path->fs->root, name);
	file->type = R_FS_FILE_TYPE_REGULAR;
	BtrfsFile *handle = R_NEW0 (BtrfsFile);
	if (!btrfs_stat (path, inode, file, handle)) {
		free (handle);
		r_fs_file_free (file);
		return NULL;
	}
	handle->inode = inode;
	handle->path = *path;
	handle->checksums = (BtrfsPath){ .fs = path->fs, .owner = BTRFS_CSUM_TREE };
	*path = (BtrfsPath){ .fs = path->fs };
	file->ptr = handle;
	return file;
}

static RFSFile *btrfs_open(RFSRoot *root, const char *name, bool create) {
	if (create) {
		return NULL;
	}
	BtrfsFS *fs = root->ptr;
	BtrfsPath path = { .fs = fs };
	BtrfsInode inode = fs->top;
	ut8 type;
	RFSFile *file = NULL;
	if (btrfs_resolve (&path, name, &inode, &type, NULL) == 1 && type == BTRFS_FT_REG) {
		file = btrfs_open_inode (&path, inode, name);
	}
	btrfs_path_fini (&path);
	return file;
}

static RFSFile *btrfs_open_id(RFSRoot *root, ut64 id, ut32 flags) {
	BtrfsFS *fs = root->ptr;
	if (flags & R_FS_OPEN_CONTIGUOUS) {
		return NULL;
	}
	if ((flags & R_FS_OPEN_RECOVER) && !fs->verify) {
		R_LOG_ERROR ("mount with verify to recover Btrfs files by inode");
		return NULL;
	}
	BtrfsPath path = { .fs = fs };
	BtrfsInode inode = fs->top;
	inode.ino = id;
	RFSFile *file = btrfs_open_inode (&path, inode, "");
	btrfs_path_fini (&path);
	return file;
}

static void btrfs_view_free(BtrfsFS *view) {
	if (view) {
		if (view->backup >= 0) {
			BtrfsChunks_fini (&view->chunks);
		}
		free (view);
	}
}

static void btrfs_close(RFSFile *file) {
	BtrfsFile *handle = file->ptr;
	if (handle) {
		btrfs_path_fini (&handle->path);
		btrfs_path_fini (&handle->checksums);
		free (handle->sector);
		free (handle->encoded);
		free (handle->decoded);
		btrfs_view_free (handle->owned_view);
		R_FREE (file->ptr);
	}
}

static RList *btrfs_dir(RFSRoot *root, const char *name, ut64 id, int view) {
	if (id != UT64_MAX || !(view & R_FS_VIEW_NORMAL)) {
		return NULL;
	}
	BtrfsFS *fs = root->ptr;
	BtrfsPath path = { .fs = fs };
	BtrfsPath stat_path = { .fs = fs };
	BtrfsInode dir = fs->top;
	ut8 type;
	RList *files = NULL;
	if (btrfs_resolve (&path, name, &dir, &type, NULL) != 1 || type != BTRFS_FT_DIR) {
		goto done;
	}
	if (!dir.tree.logical) {
		files = r_list_newf ((RListFree)r_fs_file_free);
		goto done;
	}
	path.owner = 0;
	if (!btrfs_seek (&path, dir.tree, (BtrfsKey){ dir.ino, BTRFS_DIR_INDEX, 0 }, false)) {
		goto done;
	}
	files = r_list_newf ((RListFree)r_fs_file_free);
	BtrfsItem item;
	while (files && btrfs_peek (&path, &item)) {
		if (item.key.objectid != dir.ino || item.key.type != BTRFS_DIR_INDEX) {
			goto done;
		}
		BtrfsDirEntry entry;
		if (!btrfs_dir_entry (&item, &entry) || item.size) {
			break;
		}
		char filename[256];
		memcpy (filename, entry.name, entry.length);
		filename[entry.length] = 0;
		RFSFile *file = r_fs_file_new (root, filename);
		switch (entry.type) {
		case BTRFS_FT_REG: file->type = R_FS_FILE_TYPE_REGULAR; break;
		case BTRFS_FT_DIR: file->type = R_FS_FILE_TYPE_DIRECTORY; break;
		case BTRFS_FT_CHAR: file->type = R_FS_FILE_TYPE_CHAR; break;
		case BTRFS_FT_BLOCK: file->type = R_FS_FILE_TYPE_BLOCK; break;
		default: file->type = R_FS_FILE_TYPE_SPECIAL; break;
		}
		BtrfsInode child = dir;
		if (entry.target.type == BTRFS_INODE_ITEM) {
			child.ino = entry.target.objectid;
			btrfs_stat (&stat_path, child, file, NULL);
			// Inode numbers are local to a subvolume. Traverse directories by path.
			file->id = UT64_MAX;
		}
		if (!r_list_append (files, file)) {
			r_fs_file_free (file);
			break;
		}
		path.blocks[0].slot++;
	}
	r_list_free (files);
	files = NULL;
done:
	btrfs_path_fini (&stat_path);
	btrfs_path_fini (&path);
	return files;
}

typedef struct {
	ut64 start;
	ut64 size;
	ut64 address;
	ut64 offset;
	ut64 stored_size;
	ut64 ram_size;
	ut64 generation;
	const ut8 *inline_data;
	ut32 flags;
	ut8 compression;
	bool unknown_encoding;
} BtrfsExtent;

typedef int (*BtrfsExtentCb)(BtrfsFS *fs, const BtrfsExtent *extent, void *user);

static bool btrfs_extent(const BtrfsItem *item, BtrfsExtent *extent, ut32 sectorsize) {
	if (item->size < BTRFS_INLINE_HEADER_SIZE) {
		return false;
	}
	const ut8 *data = item->data;
	ut64 ram_size = r_read_le64 (data + 8);
	ut8 type = data[20];
	*extent = (BtrfsExtent){
		.start = item->key.offset,
		.flags = R_FS_RANGE_ALLOCATED,
		.compression = data[16],
		.unknown_encoding = data[17] || r_read_le16 (data + 18),
		.ram_size = ram_size,
		.generation = r_read_le64 (data),
	};
	if (type == BTRFS_EXTENT_INLINE) {
		extent->stored_size = item->size - BTRFS_INLINE_HEADER_SIZE;
		if (extent->start || (!extent->compression && !extent->unknown_encoding && ram_size != extent->stored_size)) {
			return false;
		}
		extent->size = ram_size;
		extent->inline_data = data + BTRFS_INLINE_HEADER_SIZE;
		extent->address = item->physical + BTRFS_INLINE_HEADER_SIZE;
	} else {
		if ((type != BTRFS_EXTENT_REG && type != BTRFS_EXTENT_PREALLOC)
				|| item->size != BTRFS_FILE_EXTENT_SIZE) {
			return false;
		}
		ut64 disk = r_read_le64 (data + 21);
		ut64 disk_size = r_read_le64 (data + 29);
		ut64 offset = r_read_le64 (data + 37);
		extent->size = r_read_le64 (data + 45);
		if ((extent->start | extent->size | disk | disk_size | offset) & (sectorsize - 1)) {
			return false;
		}
		if (disk) {
			ut64 backing_size = extent->compression || extent->unknown_encoding? ram_size: disk_size;
			if (!disk_size || disk_size > UT64_MAX - disk || offset > backing_size || extent->size > backing_size - offset) {
				return false;
			}
			extent->address = disk;
			extent->offset = offset;
			extent->stored_size = disk_size;
			if (type == BTRFS_EXTENT_PREALLOC) {
				if (extent->compression || extent->unknown_encoding) {
					return false;
				}
				extent->flags |= R_FS_RANGE_UNWRITTEN;
			}
		} else {
			if (type != BTRFS_EXTENT_REG || disk_size || offset || extent->compression || extent->unknown_encoding) {
				return false;
			}
			extent->flags = R_FS_RANGE_SPARSE;
		}
	}
	return extent->size && extent->size <= UT64_MAX - extent->start;
}

static int btrfs_walk_file(RFSFile *file, BtrfsPath *path, ut64 position, ut64 end, BtrfsExtentCb cb, void *user) {
	if (position >= end) {
		return R_FS_WALK_COMPLETE;
	}
	BtrfsFile *handle = file->ptr;
	const BtrfsInode *inode = &handle->inode;
	BtrfsFS *fs = path->fs;
	BtrfsKey key = { inode->ino, BTRFS_EXTENT_DATA, position };
	if (!btrfs_seek (path, inode->tree, key, true)) {
		return R_FS_WALK_ERROR;
	}
	BtrfsItem item;
	if (!btrfs_peek (path, &item)) {
		return R_FS_WALK_ERROR;
	}
	if (btrfs_key_cmp (item.key, (BtrfsKey){ inode->ino, BTRFS_EXTENT_DATA, 0 }) < 0) {
		path->blocks[0].slot++;
	}
	ut64 previous_end = 0;
	while (position < end) {
		if (!btrfs_peek (path, &item)) {
			return R_FS_WALK_ERROR;
		}
		BtrfsExtent extent = { .start = position, .flags = R_FS_RANGE_SPARSE };
		if (item.key.objectid != inode->ino || item.key.type != BTRFS_EXTENT_DATA || item.key.offset >= end) {
			extent.size = end - position;
		} else if (item.key.offset > position) {
			extent.size = item.key.offset - position;
		} else {
			if (!btrfs_extent (&item, &extent, fs->sectorsize) || extent.start < previous_end) {
				return R_FS_WALK_ERROR;
			}
			path->blocks[0].slot++;
			previous_end = extent.start + extent.size;
			if (previous_end <= position) {
				continue;
			}
			ut64 skip = position - extent.start;
			extent.size = R_MIN (extent.size - skip, end - position);
			extent.start = position;
			if (!(extent.flags & R_FS_RANGE_SPARSE)) {
				extent.offset += skip;
			}
		}
		int status = cb (fs, &extent, user);
		if (status != R_FS_WALK_COMPLETE) {
			return status;
		}
		position += extent.size;
	}
	return R_FS_WALK_COMPLETE;
}

static bool btrfs_data_checksum(BtrfsFS *fs, BtrfsFile *file, ut64 logical, ut32 *checksum) {
	BtrfsItem item;
	BtrfsKey key = { BTRFS_EXTENT_CSUM_OBJECTID, BTRFS_EXTENT_CSUM, logical };
	if (!btrfs_seek (&file->checksums, fs->csum_tree, key, true) || !btrfs_peek (&file->checksums, &item)
			|| item.key.objectid != key.objectid || item.key.type != key.type
			|| item.key.offset > logical || item.key.offset % fs->sectorsize || item.size % 4) {
		return false;
	}
	ut64 index = (logical - item.key.offset) / fs->sectorsize;
	if (index >= item.size / 4) {
		return false;
	}
	*checksum = r_read_le32 (item.data + index * 4);
	return true;
}

static bool btrfs_read_copy(BtrfsFS *fs, ut64 logical, ut8 *out, int size, const ut32 *checksum) {
	const BtrfsChunk *chunk = btrfs_map (&fs->chunks, logical, size);
	if (!chunk || !(chunk->type & BTRFS_BLOCK_GROUP_DATA)) {
		return false;
	}
	ut64 offset = logical - chunk->logical;
	ut16 i;
	for (i = 0; i < chunk->copies; i++) {
		if (btrfs_read_at (fs, chunk->physical[i] + offset, out, size)
				&& (!checksum || ~btrfs_crc32c (UT32_MAX, out, size) == *checksum)) {
			return true;
		}
	}
	return false;
}

static bool btrfs_read_data(BtrfsFS *fs, BtrfsFile *file, ut64 logical, ut8 *out, int size) {
	if (!fs->verify) {
		return btrfs_read_copy (fs, logical, out, size, NULL);
	}
	while (size > 0) {
		ut32 offset = logical % fs->sectorsize;
		ut64 sector = logical - offset;
		int take = R_MIN ((ut32)size, fs->sectorsize - offset);
		ut8 *dest = out;
		if (take != fs->sectorsize) {
			if (!file->sector) {
				file->sector = malloc (fs->sectorsize);
				if (!file->sector) {
					return false;
				}
			}
			dest = file->sector;
		}
		ut32 checksum;
		if (!btrfs_data_checksum (fs, file, sector, &checksum)
				|| !btrfs_read_copy (fs, sector, dest, fs->sectorsize, &checksum)) {
			R_LOG_WARN ("cannot verify Btrfs data sector 0x%" PFMT64x, sector);
			return false;
		}
		if (dest != out) {
			memcpy (out, dest + offset, take);
		}
		size -= take;
		logical += take;
		out += take;
	}
	return true;
}

static bool btrfs_has_decoder(ut8 compression) {
	switch (compression) {
	case 0: return true;
	case BTRFS_COMPRESSION_ZLIB: return WANT_ZIP;
	case BTRFS_COMPRESSION_ZSTD: return BTRFS_HAVE_ZSTD;
	default: return false;
	}
}

static size_t btrfs_decompress(ut8 compression, const ut8 *input, size_t size, ut8 *output, size_t capacity) {
	switch (compression) {
#if WANT_ZIP
	case BTRFS_COMPRESSION_ZLIB: {
		z_stream stream = {0};
		if (inflateInit (&stream) != Z_OK) {
			return 0;
		}
		stream.next_in = (ut8 *)input;
		stream.avail_in = size;
		stream.next_out = output;
		stream.avail_out = capacity;
		int status = inflate (&stream, Z_FINISH);
		inflateEnd (&stream);
		return status == Z_STREAM_END? stream.total_out: 0;
	}
#endif
#if BTRFS_HAVE_ZSTD
	case BTRFS_COMPRESSION_ZSTD: {
		size_t frame = ZSTD_findFrameCompressedSize (input, size);
		if (ZSTD_isError (frame)) {
			return 0;
		}
		size_t length = ZSTD_decompress (output, capacity, input, frame);
		return ZSTD_isError (length)? 0: length;
	}
#endif
	default: return 0;
	}
}

static bool btrfs_read_compressed(BtrfsFS *fs, BtrfsFile *file, const BtrfsExtent *extent, ut8 *out) {
	if (!extent->stored_size || extent->stored_size > BTRFS_MAX_COMPRESSED
			|| !extent->ram_size || extent->ram_size > BTRFS_MAX_COMPRESSED) {
		return false;
	}
	if (!file->decoded_size || file->decoded_at != extent->address || file->decoded_compression != extent->compression
			|| file->decoded_stored_size != extent->stored_size || file->decoded_ram_size != extent->ram_size) {
		file->decoded_size = 0;
		const ut8 *input = extent->inline_data;
		if (!input) {
			if (!file->encoded) {
				file->encoded = malloc (BTRFS_MAX_COMPRESSED);
			}
			if (!file->encoded || !btrfs_read_data (fs, file, extent->address, file->encoded, extent->stored_size)) {
				return false;
			}
			input = file->encoded;
		}
		if (!file->decoded) {
			file->decoded = malloc (BTRFS_MAX_COMPRESSED);
			if (!file->decoded) {
				return false;
			}
		}
		file->decoded_size = btrfs_decompress (extent->compression, input, extent->stored_size,
			file->decoded, extent->ram_size);
		file->decoded_at = extent->address;
		file->decoded_compression = extent->compression;
		file->decoded_stored_size = extent->stored_size;
		file->decoded_ram_size = extent->ram_size;
	}
	if (extent->offset > file->decoded_size || extent->size > file->decoded_size - extent->offset) {
		return false;
	}
	memcpy (out, file->decoded + extent->offset, extent->size);
	return true;
}

typedef struct {
	BtrfsFile *file;
	ut8 *out;
} BtrfsRead;

static int btrfs_read_extent(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsRead *read = user;
	if (extent->unknown_encoding || !btrfs_has_decoder (extent->compression)) {
		R_LOG_WARN ("unsupported Btrfs extent encoding");
		return R_FS_WALK_UNSUPPORTED;
	}
	if (extent->flags & (R_FS_RANGE_SPARSE | R_FS_RANGE_UNWRITTEN)) {
		memset (read->out, 0, extent->size);
	} else if (extent->compression) {
		if (!btrfs_read_compressed (fs, read->file, extent, read->out)) {
			R_LOG_WARN ("cannot decode Btrfs extent 0x%" PFMT64x, extent->address);
			return R_FS_WALK_ERROR;
		}
	} else if (extent->inline_data) {
		memcpy (read->out, extent->inline_data + extent->offset, extent->size);
	} else if (!btrfs_read_data (fs, read->file, extent->address + extent->offset, read->out, extent->size)) {
		return R_FS_WALK_ERROR;
	}
	read->out += extent->size;
	return R_FS_WALK_COMPLETE;
}

static int btrfs_read(RFSFile *file, ut64 addr, int len) {
	if (addr >= file->size) {
		return 0;
	}
	BtrfsFile *handle = file->ptr;
	int size = R_MIN ((ut64)len, file->size - addr);
	BtrfsRead read = { handle, file->data };
	int status = btrfs_walk_file (file, &handle->path, addr, addr + size, btrfs_read_extent, &read);
	return status == R_FS_WALK_COMPLETE? size: -1;
}

typedef struct {
	RFSRangeCb cb;
	void *user;
} BtrfsRanges;

static int btrfs_report_extent(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsRanges *ranges = user;
	RFSRange range = { extent->start, UT64_MAX, extent->size, extent->flags };
	if (extent->unknown_encoding || !btrfs_has_decoder (extent->compression)) {
		return R_FS_WALK_UNSUPPORTED;
	}
	if (!extent->compression && !(extent->flags & R_FS_RANGE_SPARSE)) {
		ut64 physical = extent->address + extent->offset;
		if (!extent->inline_data) {
			const BtrfsChunk *chunk = btrfs_map (&fs->chunks, physical, extent->size);
			if (!chunk || !(chunk->type & BTRFS_BLOCK_GROUP_DATA)) {
				return R_FS_WALK_ERROR;
			}
			physical = chunk->physical[0] + (physical - chunk->logical);
		}
		if (r_add_overflow_ut64 (fs->root->delta, physical, &range.physical)) {
			return R_FS_WALK_ERROR;
		}
	}
	return ranges->cb (&range, ranges->user)? R_FS_WALK_COMPLETE: R_FS_WALK_STOPPED;
}

static int btrfs_extents(RFSFile *file, RFSRangeCb cb, void *user) {
	BtrfsRanges ranges = { cb, user };
	BtrfsFile *handle = file->ptr;
	BtrfsPath path = { .fs = handle->path.fs };
	int status = btrfs_walk_file (file, &path, 0, file->size, btrfs_report_extent, &ranges);
	btrfs_path_fini (&path);
	return status;
}

static bool btrfs_super(BtrfsFS *fs, ut8 *super) {
	static const ut64 mirrors[] = { 65536, 64ULL << 20, 256ULL << 30 };
	ut8 copy[BTRFS_SUPER_SIZE];
	ut64 generation = 0;
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (mirrors); i++) {
		ut64 at = mirrors[i];
		if (!btrfs_read_at (fs, at, copy, sizeof (copy)) || memcmp (copy + 64, "_BHRfS_M", 8)
				|| r_read_le64 (copy + 48) != at || r_read_le16 (copy + 196) != 0
				|| !btrfs_check_csum (copy, sizeof (copy))) {
			continue;
		}
		ut64 gen = r_read_le64 (copy + 72);
		ut64 device_size = r_read_le64 (copy + 209);
		if (gen <= generation || device_size < at + sizeof (copy)
				|| (generation && (memcmp (copy + 32, super + 32, 16)
					|| memcmp (copy + 267, super + 267, 16)))) {
			continue;
		}
		memcpy (super, copy, sizeof (copy));
		fs->super_at = at;
		generation = gen;
	}
	if (generation) {
		fs->device_size = r_read_le64 (super + 209);
	}
	return generation != 0;
}

static bool btrfs_system_chunks(BtrfsFS *fs, const ut8 *super) {
	ut32 left = r_read_le32 (super + 160);
	if (left > BTRFS_SYSTEM_ARRAY_SIZE) {
		return false;
	}
	const ut8 *array = super + BTRFS_SYSTEM_ARRAY;
	while (left >= BTRFS_KEY_SIZE) {
		BtrfsKey key = btrfs_key (array);
		ut32 size = btrfs_add_chunk (fs, &fs->system_chunks, key, array + BTRFS_KEY_SIZE, left - BTRFS_KEY_SIZE, true);
		if (!size) {
			return false;
		}
		array += BTRFS_KEY_SIZE + size;
		left -= BTRFS_KEY_SIZE + size;
	}
	BtrfsChunks_sort (&fs->system_chunks, btrfs_chunk_cmp);
	return !left && btrfs_chunks_ordered (&fs->system_chunks);
}

static bool btrfs_load_chunks(BtrfsFS *fs, BtrfsTree tree) {
	BtrfsFS bootstrap = *fs;
	bootstrap.chunks = fs->system_chunks;
	BtrfsPath path = { .fs = &bootstrap, .owner = BTRFS_CHUNK_TREE };
	BtrfsChunks chunks = {0};
	bool ok = false;
	if (btrfs_seek (&path, tree, (BtrfsKey){ BTRFS_FIRST_FREE_OBJECTID, BTRFS_CHUNK_ITEM, 0 }, false)) {
		BtrfsItem item;
		while (btrfs_peek (&path, &item)) {
			if (item.key.objectid != BTRFS_FIRST_FREE_OBJECTID || item.key.type != BTRFS_CHUNK_ITEM) {
				ok = btrfs_chunks_ordered (&chunks);
				break;
			}
			if (!btrfs_add_chunk (fs, &chunks, item.key, item.data, item.size, false)) {
				break;
			}
			path.blocks[0].slot++;
		}
	}
	if (ok && fs->backup < 0) {
		const BtrfsChunk *system;
		R_VEC_FOREACH (&fs->system_chunks, system) {
			const BtrfsChunk *chunk = btrfs_map (&chunks, system->logical, system->size);
			if (!chunk || chunk->logical != system->logical || chunk->size != system->size
					|| chunk->type != system->type || chunk->copies != system->copies
					|| memcmp (chunk->physical, system->physical, sizeof (chunk->physical))) {
				ok = false;
				break;
			}
		}
	}
	if (ok) {
		BtrfsChunks_swap (&fs->chunks, &chunks);
	}
	BtrfsChunks_fini (&chunks);
	btrfs_path_fini (&path);
	return ok;
}

static bool btrfs_checksum_root(BtrfsFS *fs) {
	BtrfsPath path = { .fs = fs };
	BtrfsItem item;
	bool found = btrfs_root_item (&path, BTRFS_CSUM_TREE, &item) == 1;
	if (found) {
		fs->csum_tree = btrfs_root_ref (&item);
		found = fs->csum_tree.generation && fs->csum_tree.generation <= fs->root_tree.generation;
	}
	btrfs_path_fini (&path);
	return found;
}

static bool btrfs_backup_view(BtrfsFS *fs, int slot) {
	BtrfsBackup backup = fs->backups[slot];
	if (!backup.root.logical || !backup.chunk.logical || backup.root.generation > fs->root_tree.generation
			|| backup.chunk.generation > backup.root.generation) {
		return false;
	}
	fs->backup = slot;
	fs->root_tree = backup.root;
	fs->verify = true;
	return btrfs_load_chunks (fs, backup.chunk) && btrfs_checksum_root (fs);
}

static bool btrfs_options(BtrfsFS *fs, const char *options, ut64 *subvol) {
	if (R_STR_ISEMPTY (options)) {
		return true;
	}
	const char *option = options;
	while (*option) {
		if (r_str_startswith (option, "verify") && (!option[6] || option[6] == ',')) {
			fs->verify = true;
			option += 6;
		} else {
			bool backup = r_str_startswith (option, "backup=");
			if (!backup && !r_str_startswith (option, "subvolid=")) {
				return false;
			}
			const char *number = option + (backup? 7: 9);
			if (!isdigit ((ut8)*number)) {
				return false;
			}
			errno = 0;
			char *end;
			ut64 id = strtoull (number, &end, 10);
			if (errno || (*end && *end != ',')) {
				return false;
			}
			if (backup) {
				if (fs->backup >= 0 || id >= BTRFS_BACKUP_COUNT) {
					return false;
				}
				fs->backup = id;
			} else {
				*subvol = id? id: BTRFS_FS_TREE;
			}
			option = end;
		}
		if (!*option) {
			return true;
		}
		option++;
	}
	return false;
}

static void btrfs_umount(RFSRoot *root) {
	BtrfsFS *fs = root->ptr;
	if (fs) {
		BtrfsChunks_fini (&fs->chunks);
		BtrfsChunks_fini (&fs->system_chunks);
		free (fs);
		root->ptr = NULL;
	}
}

static bool btrfs_mount(RFSRoot *root) {
	if (!root->iob.read_at) {
		return false;
	}
	BtrfsFS *fs = R_NEW0 (BtrfsFS);
	fs->root = root;
	fs->device_size = UT64_MAX;
	fs->backup = -1;
	root->ptr = fs;
	ut64 subvol = 0;
	if (!btrfs_options (fs, root->options, &subvol)) {
		R_LOG_ERROR ("invalid Btrfs mount options");
		return false;
	}
	ut8 super[BTRFS_SUPER_SIZE];
	if (!btrfs_super (fs, super)) {
		R_LOG_ERROR ("no valid Btrfs CRC32C superblock");
		return false;
	}
	ut64 incompat = r_read_le64 (super + 188);
	if (r_read_le64 (super + 136) != 1 || (incompat & ~BTRFS_INCOMPAT_SUPPORTED)
			|| (r_read_le64 (super + 56) & BTRFS_SUPER_UNSUPPORTED_FLAGS)) {
		R_LOG_ERROR ("unsupported Btrfs device layout or filesystem features");
		return false;
	}
	fs->nodesize = r_read_le32 (super + 148);
	fs->sectorsize = r_read_le32 (super + 144);
	if (fs->sectorsize < 4096 || fs->nodesize < fs->sectorsize || fs->nodesize > BTRFS_MAX_NODESIZE
			|| (fs->sectorsize & (fs->sectorsize - 1)) || (fs->nodesize & (fs->nodesize - 1))) {
		R_LOG_ERROR ("invalid Btrfs node or sector size");
		return false;
	}
	memcpy (fs->metadata_uuid, super + (incompat & BTRFS_METADATA_UUID? 571: 32), 16);
	memcpy (fs->device_uuid, super + 267, 16);
	memcpy (fs->label, super + 299, 256);
	fs->devid = r_read_le64 (super + 201);
	fs->root_tree = (BtrfsTree){ r_read_le64 (super + 80), r_read_le64 (super + 72), super[198] };
	int i;
	for (i = 0; i < BTRFS_BACKUP_COUNT; i++) {
		const ut8 *backup = super + BTRFS_BACKUP_ARRAY + i * BTRFS_BACKUP_SIZE;
		fs->backups[i] = (BtrfsBackup){
			.root = { r_read_le64 (backup), r_read_le64 (backup + 8), backup[152] },
			.chunk = { r_read_le64 (backup + 16), r_read_le64 (backup + 24), backup[153] },
		};
	}
	if (!btrfs_system_chunks (fs, super)) {
		R_LOG_ERROR ("invalid or unsupported Btrfs chunk map");
		return false;
	}
	if (fs->backup >= 0) {
		if (!btrfs_backup_view (fs, fs->backup)) {
			R_LOG_ERROR ("cannot read Btrfs backup root slot %d", fs->backup);
			return false;
		}
	} else {
		BtrfsTree chunk = { r_read_le64 (super + 88), r_read_le64 (super + 164), super[199] };
		if (!btrfs_load_chunks (fs, chunk) || (fs->verify && !btrfs_checksum_root (fs))) {
			R_LOG_ERROR ("cannot read Btrfs chunk or checksum tree");
			return false;
		}
	}
	BtrfsPath path = { .fs = fs, .owner = BTRFS_ROOT_TREE };
	bool ok = true;
	if (!subvol) {
		BtrfsInode dir = { fs->root_tree, r_read_le64 (super + 128), 0 };
		BtrfsDirEntry entry;
		int found = btrfs_find_name (&path, dir, "default", 7, &entry);
		ok = !found || (found == 1 && entry.target.type == BTRFS_ROOT_ITEM);
		subvol = found == 1 && ok? entry.target.objectid: BTRFS_FS_TREE;
	}
	ok = ok && btrfs_subvolume (&path, subvol, &fs->top);
	RFSFile info = { .type = R_FS_FILE_TYPE_DIRECTORY };
	ok = ok && btrfs_stat (&path, fs->top, &info, NULL);
	btrfs_path_fini (&path);
	if (!ok) {
		R_LOG_ERROR ("cannot read Btrfs subvolume %" PFMT64u, subvol);
	}
	return ok;
}

static void btrfs_details(RFSRoot *root, RStrBuf *sb) {
	const BtrfsFS *fs = root->ptr;
	char *label = r_str_escape_utf8_keep_printable (fs->label, false, true);
	r_strbuf_appendf (sb, "Filesystem: Btrfs\nLabel: %s\nSuperblock: 0x%" PFMT64x "\n",
		label? label: "", fs->super_at);
	r_strbuf_appendf (sb, "Generation: %" PFMT64u "\nSubvolume ID: %" PFMT64u "\n"
		"Sector Size: %u\nNode Size: %u\nDevice Size: %" PFMT64u "\n",
		fs->root_tree.generation, fs->top.subvol, fs->sectorsize, fs->nodesize, fs->device_size);
	free (label);
}

#include "fs_btrfs_history.inc.c"

RFSPlugin r_fs_plugin_btrfs = {
	.meta = {
		.name = "btrfs",
		.author = "pancake",
		.desc = "Btrfs read-only filesystem",
		.license = "LGPL-3.0-only",
	},
	.mount = btrfs_mount,
	.umount = btrfs_umount,
	.details = btrfs_details,
	.dir = btrfs_dir,
	.open = btrfs_open,
	.open_id = btrfs_open_id,
	.read = btrfs_read,
	.close = btrfs_close,
	.extents = btrfs_extents,
	.cmd = btrfs_command,
	.versions = btrfs_versions,
	.open_version = btrfs_open_version,
	.cmd_at = btrfs_command_at,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_btrfs,
	.version = R2_VERSION,
};
#endif
