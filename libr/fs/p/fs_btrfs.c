/* radare2 - LGPL - Copyright 2026 - pancake */

#define R_LOG_ORIGIN "fs.btrfs"

#include <r_fs.h>

enum {
	BTRFS_MAX_LEVEL = 8,
	BTRFS_MAX_NODESIZE = 65536,
	BTRFS_SUPER_SIZE = 4096,
	BTRFS_SYSTEM_ARRAY = 811,
	BTRFS_SYSTEM_ARRAY_SIZE = 2048,
	BTRFS_HEADER_SIZE = 101,
	BTRFS_KEY_SIZE = 17,
	BTRFS_ITEM_SIZE = 25,
	BTRFS_KEY_PTR_SIZE = 33,
	BTRFS_ROOT_TREE = 1,
	BTRFS_CHUNK_TREE = 3,
	BTRFS_FS_TREE = 5,
	BTRFS_FIRST_FREE_OBJECTID = 256,
	BTRFS_INODE_ITEM = 1,
	BTRFS_DIR_ITEM = 84,
	BTRFS_DIR_INDEX = 96,
	BTRFS_EXTENT_DATA = 108,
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
	RFSRoot *root;
	BtrfsChunks chunks;
	BtrfsTree root_tree;
	BtrfsInode top;
	ut64 super_at;
	ut64 device_size;
	ut64 devid;
	ut32 nodesize;
	ut32 sectorsize;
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

static bool btrfs_subvolume(BtrfsFS *fs, BtrfsPath *path, ut64 id, BtrfsInode *inode) {
	if (id != BTRFS_FS_TREE && (id < BTRFS_FIRST_FREE_OBJECTID || id >> 48)) {
		return false;
	}
	BtrfsItem item;
	path->owner = BTRFS_ROOT_TREE;
	if (!btrfs_seek (path, fs->root_tree, (BtrfsKey){ id, BTRFS_ROOT_ITEM, UT64_MAX }, true)
			|| !btrfs_peek (path, &item) || item.key.objectid != id
			|| item.key.type != BTRFS_ROOT_ITEM || item.size < 239
			|| !r_read_le32 (item.data + 216)) {
		return false;
	}
	*inode = (BtrfsInode){
		.tree = { r_read_le64 (item.data + 176), r_read_le64 (item.data + 160), item.data[238] },
		.ino = r_read_le64 (item.data + 168),
		.subvol = id,
	};
	return inode->ino >= BTRFS_FIRST_FREE_OBJECTID;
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
		&& btrfs_subvolume (fs, path, id, inode);
}

static bool btrfs_resolve(BtrfsFS *fs, BtrfsPath *path, const char *name, BtrfsInode *inode, ut8 *type) {
	*inode = fs->top;
	*type = BTRFS_FT_DIR;
	while (*name) {
		if (*name == '/') {
			name++;
			continue;
		}
		const char *end = strchr (name, '/');
		size_t length = end? end - name: strlen (name);
		BtrfsDirEntry entry;
		path->owner = 0;
		if (*type != BTRFS_FT_DIR || length > 255 || btrfs_find_name (path, *inode, name, length, &entry) != 1) {
			return false;
		}
		*type = entry.type;
		if (entry.target.type == BTRFS_ROOT_ITEM) {
			if (*type != BTRFS_FT_DIR || !btrfs_nested_subvolume (path, inode, entry.target.objectid, name, length)) {
				return false;
			}
		} else if (entry.target.type == BTRFS_INODE_ITEM && !entry.target.offset) {
			inode->ino = entry.target.objectid;
		} else {
			return false;
		}
		name += length;
	}
	return true;
}

static bool btrfs_stat(BtrfsPath *path, BtrfsInode inode, RFSFile *file) {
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
	return true;
}

static RFSFile *btrfs_open(RFSRoot *root, const char *name, bool create) {
	if (create) {
		return NULL;
	}
	BtrfsFS *fs = root->ptr;
	BtrfsPath path = { .fs = fs };
	BtrfsInode inode;
	ut8 type;
	RFSFile *file = NULL;
	if (btrfs_resolve (fs, &path, name, &inode, &type) && type == BTRFS_FT_REG) {
		file = r_fs_file_new (root, name);
		file->type = R_FS_FILE_TYPE_REGULAR;
		if (btrfs_stat (&path, inode, file)) {
			BtrfsFile *handle = R_NEW (BtrfsFile);
			*handle = (BtrfsFile){ inode, path };
			file->ptr = handle;
			return file;
		} else {
			r_fs_file_free (file);
			file = NULL;
		}
	}
	btrfs_path_fini (&path);
	return file;
}

static void btrfs_close(RFSFile *file) {
	BtrfsFile *handle = file->ptr;
	if (handle) {
		btrfs_path_fini (&handle->path);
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
	BtrfsInode dir;
	ut8 type;
	RList *files = NULL;
	if (!btrfs_resolve (fs, &path, name, &dir, &type) || type != BTRFS_FT_DIR) {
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
			btrfs_stat (&stat_path, child, file);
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
	const ut8 *inline_data;
	ut32 flags;
	bool encoded;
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
		.encoded = r_read_le32 (data + 16) != 0,
	};
	if (type == BTRFS_EXTENT_INLINE) {
		if (extent->start || (!extent->encoded && ram_size != item->size - BTRFS_INLINE_HEADER_SIZE)) {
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
			ut64 backing_size = extent->encoded? ram_size: disk_size;
			if (disk_size > UT64_MAX - disk || offset > backing_size || extent->size > backing_size - offset
					|| r_add_overflow_ut64 (disk, offset, &extent->address)) {
				return false;
			}
			if (type == BTRFS_EXTENT_PREALLOC) {
				extent->flags |= R_FS_RANGE_UNWRITTEN;
			}
		} else {
			if (type != BTRFS_EXTENT_REG || disk_size || offset || extent->encoded) {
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
			if (extent.encoded) {
				R_LOG_WARN ("unsupported encoding in Btrfs file %s", file->name);
				return R_FS_WALK_UNSUPPORTED;
			}
			ut64 skip = position - extent.start;
			extent.size = R_MIN (extent.size - skip, end - position);
			extent.start = position;
			if (!(extent.flags & R_FS_RANGE_SPARSE)) {
				extent.address += skip;
			}
			if (extent.inline_data) {
				extent.inline_data += skip;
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

static int btrfs_read_extent(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	ut8 **out = user;
	if (extent->flags & (R_FS_RANGE_SPARSE | R_FS_RANGE_UNWRITTEN)) {
		memset (*out, 0, extent->size);
	} else if (extent->inline_data) {
		memcpy (*out, extent->inline_data, extent->size);
	} else {
		const BtrfsChunk *chunk = btrfs_map (&fs->chunks, extent->address, extent->size);
		if (!chunk || !(chunk->type & BTRFS_BLOCK_GROUP_DATA)) {
			return R_FS_WALK_ERROR;
		}
		ut64 offset = extent->address - chunk->logical;
		ut16 i;
		for (i = 0; i < chunk->copies; i++) {
			if (btrfs_read_at (fs, chunk->physical[i] + offset, *out, extent->size)) {
				break;
			}
		}
		if (i == chunk->copies) {
			return R_FS_WALK_ERROR;
		}
	}
	*out += extent->size;
	return R_FS_WALK_COMPLETE;
}

static int btrfs_read(RFSFile *file, ut64 addr, int len) {
	if (addr >= file->size) {
		return 0;
	}
	BtrfsFile *handle = file->ptr;
	int size = R_MIN ((ut64)len, file->size - addr);
	ut8 *out = file->data;
	int status = btrfs_walk_file (file, &handle->path, addr, addr + size, btrfs_read_extent, &out);
	return status == R_FS_WALK_COMPLETE? size: -1;
}

typedef struct {
	RFSRangeCb cb;
	void *user;
} BtrfsRanges;

static int btrfs_report_extent(BtrfsFS *fs, const BtrfsExtent *extent, void *user) {
	BtrfsRanges *ranges = user;
	RFSRange range = { extent->start, UT64_MAX, extent->size, extent->flags };
	if (!(extent->flags & R_FS_RANGE_SPARSE)) {
		ut64 physical = extent->address;
		if (!extent->inline_data) {
			const BtrfsChunk *chunk = btrfs_map (&fs->chunks, extent->address, extent->size);
			if (!chunk || !(chunk->type & BTRFS_BLOCK_GROUP_DATA)) {
				return R_FS_WALK_ERROR;
			}
			physical = chunk->physical[0] + (extent->address - chunk->logical);
		}
		if (r_add_overflow_ut64 (fs->root->delta, physical, &range.physical)) {
			return R_FS_WALK_ERROR;
		}
	}
	return ranges->cb (&range, ranges->user)? R_FS_WALK_COMPLETE: R_FS_WALK_STOPPED;
}

static int btrfs_extents(RFSFile *file, RFSRangeCb cb, void *user) {
	BtrfsRanges ranges = { cb, user };
	BtrfsPath path = { .fs = file->root->ptr };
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

static bool btrfs_load_chunks(BtrfsFS *fs, const ut8 *super) {
	ut32 left = r_read_le32 (super + 160);
	if (left > BTRFS_SYSTEM_ARRAY_SIZE) {
		return false;
	}
	const ut8 *array = super + BTRFS_SYSTEM_ARRAY;
	while (left >= BTRFS_KEY_SIZE) {
		BtrfsKey key = btrfs_key (array);
		ut32 size = btrfs_add_chunk (fs, &fs->chunks, key, array + BTRFS_KEY_SIZE, left - BTRFS_KEY_SIZE, true);
		if (!size) {
			return false;
		}
		array += BTRFS_KEY_SIZE + size;
		left -= BTRFS_KEY_SIZE + size;
	}
	BtrfsChunks_sort (&fs->chunks, btrfs_chunk_cmp);
	if (left || !btrfs_chunks_ordered (&fs->chunks)) {
		return false;
	}
	BtrfsPath path = { .fs = fs, .owner = BTRFS_CHUNK_TREE };
	BtrfsTree tree = { r_read_le64 (super + 88), r_read_le64 (super + 164), super[199] };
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
	if (ok) {
		const BtrfsChunk *system;
		R_VEC_FOREACH (&fs->chunks, system) {
			const BtrfsChunk *chunk = btrfs_map (&chunks, system->logical, system->size);
			if (!chunk || chunk->logical != system->logical || chunk->size != system->size
					|| chunk->type != system->type || chunk->copies != system->copies
					|| memcmp (chunk->physical, system->physical, sizeof (chunk->physical))) {
				ok = false;
				break;
			}
		}
		if (ok) {
			BtrfsChunks_swap (&fs->chunks, &chunks);
		}
	}
	BtrfsChunks_fini (&chunks);
	btrfs_path_fini (&path);
	return ok;
}

static void btrfs_umount(RFSRoot *root) {
	BtrfsFS *fs = root->ptr;
	if (fs) {
		BtrfsChunks_fini (&fs->chunks);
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
	root->ptr = fs;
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
	if (!btrfs_load_chunks (fs, super)) {
		R_LOG_ERROR ("invalid or unsupported Btrfs chunk map");
		return false;
	}
	ut64 subvol = BTRFS_FS_TREE;
	BtrfsPath path = { .fs = fs, .owner = BTRFS_ROOT_TREE };
	bool ok = true;
	if (R_STR_ISNOTEMPTY (root->options)) {
		const char *option = root->options;
		char *end;
		if (!r_str_startswith (option, "subvolid=") || !isdigit ((ut8)option[9])) {
			return false;
		}
		errno = 0;
		subvol = strtoull (option + 9, &end, 10);
		if (errno || *end) {
			return false;
		}
		if (!subvol) {
			subvol = BTRFS_FS_TREE;
		}
	} else {
		BtrfsInode dir = { fs->root_tree, r_read_le64 (super + 128), 0 };
		BtrfsDirEntry entry;
		int found = btrfs_find_name (&path, dir, "default", 7, &entry);
		ok = !found || (found == 1 && entry.target.type == BTRFS_ROOT_ITEM);
		if (found == 1 && ok) {
			subvol = entry.target.objectid;
		}
	}
	ok = ok && btrfs_subvolume (fs, &path, subvol, &fs->top);
	RFSFile info = { .type = R_FS_FILE_TYPE_DIRECTORY };
	ok = ok && btrfs_stat (&path, fs->top, &info);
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
	.read = btrfs_read,
	.close = btrfs_close,
	.extents = btrfs_extents,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_btrfs,
	.version = R2_VERSION,
};
#endif
