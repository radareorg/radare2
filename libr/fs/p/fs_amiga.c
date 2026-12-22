/* SPDX-License-Identifier: MIT */

// R2R db/cmd/cmd_fs_amiga
#define R_LOG_ORIGIN "fs.amiga"
#include "fs_amiga.h"

#define AMIGA_MAX_BLOCK 4096
#define AMIGA_MAX_NAME 110
#define AMIGA_HEADER 2
#define AMIGA_DATA 8
#define AMIGA_LIST 16
#define AMIGA_ROOT 1
#define AMIGA_DIR 2
#define AMIGA_SOFTLINK 3
#define AMIGA_LINKDIR 4
#define AMIGA_FILE (-3)
#define AMIGA_LINKFILE (-4)

typedef struct {
	RFSRoot *root;
	ut32 blocks;
	ut32 root_block;
	ut32 block_size;
	ut32 slots;
	ut32 skip;
	ut8 dos;
	char label[61];
} AmigaFS;

typedef struct {
	ut32 id;
	ut32 sequence;
	ut64 carved;
	ut32 parent;
	ut32 next;
	ut32 target;
	ut32 first;
	ut32 size;
	ut32 owner;
	ut32 protection;
	ut32 checksum;
	ut32 comment;
	ut64 time;
	st32 type;
	char name[AMIGA_MAX_NAME * 2 + 1];
} AmigaEntry;

typedef struct {
	ut32 block;
	ut32 header;
	ut32 size;
} AmigaTail;

R_VEC_TYPE (AmigaBlocks, ut32);
R_VEC_TYPE (AmigaRanges, RFSRange);
R_VEC_TYPE (AmigaTails, AmigaTail);

typedef struct {
	ut8 *bitmap;
	RBitset *used;
	RBitset *live;
	AmigaBlocks dirs;
	AmigaTails tails;
	HtUP *children;
	RList *deleted;
	bool complete;
} AmigaIndex;

typedef enum {
	AMIGA_LIVE,
	AMIGA_DELETED,
	AMIGA_ORPHAN
} AmigaView;

typedef struct {
	AmigaEntry entry;
	AmigaView view;
	AmigaBlocks data;
	AmigaRanges claims;
	ut32 mode;
	ut32 flags;
	int status;
} AmigaFile;

static bool valid_block(AmigaFS *fs, ut32 block) {
	return block >= 2 && block < fs->blocks;
}

static ut64 block_offset(AmigaFS *fs, ut32 block) {
	return fs->root->delta + (ut64)block * fs->block_size;
}

static bool read_block(AmigaFS *fs, ut32 block, ut8 *buf) {
	RIOBind *io = &fs->root->iob;
	return valid_block (fs, block) && io->read_at (io->io, block_offset (fs, block), buf, fs->block_size) == fs->block_size;
}

static bool checksum(AmigaFS *fs, const ut8 *buf) {
	ut32 sum = 0, i;
	for (i = 0; i < fs->block_size; i += 4) {
		sum += r_read_be32 (buf + i);
	}
	return !sum;
}

static bool read_bstr(const ut8 *src, size_t max, char *out, bool name) {
	ut8 len = *src++;
	if (len > max) {
		return false;
	}
	ut32 i, n = 0;
	for (i = 0; i < len; i++) {
		ut8 ch = src[i];
		bool control = ch < 32 || ch == 127 || (!name && ch >= 128 && ch < 160);
		if (name && (control || ch == '/' || ch == ':')) {
			return false;
		}
		n += r_utf8_encode ((ut8 *)out + n, control? '?': ch);
	}
	out[n] = 0;
	return !name || (strcmp (out, ".") && strcmp (out, ".."));
}

static ut64 amiga_date(ut32 days, ut32 mins, ut32 ticks) {
	return mins < 1440 && ticks < 3000? 252460800ULL + (ut64)days * 86400 + mins * 60 + ticks / 50: 0;
}

static ut64 amiga_time(const ut8 *buf) {
	return amiga_date (r_read_be32 (buf), r_read_be32 (buf + 4), r_read_be32 (buf + 8));
}

static bool read_header(AmigaFS *fs, ut32 block, ut8 *buf) {
	return read_block (fs, block, buf) && r_read_be32 (buf) == AMIGA_HEADER
		&& r_read_be32 (buf + 4) == (block == fs->root_block? 0: block) && checksum (fs, buf);
}

static bool root_valid(AmigaFS *fs) {
	ut8 buf[AMIGA_MAX_BLOCK];
	return read_header (fs, fs->root_block, buf) && r_read_be32 (buf + 12) == fs->slots
		&& r_read_be32 (buf + fs->block_size - 4) == AMIGA_ROOT
		&& read_bstr (buf + fs->block_size - 80, 30, fs->label, true);
}

R_IPI bool amiga_mount(RFSRoot *root) {
	RIOBind *io = &root->iob;
	ut8 boot[12];
	if (root->delta > UT64_MAX - sizeof (boot) || io->read_at (io->io, root->delta, boot, sizeof (boot)) != sizeof (boot)
			|| memcmp (boot, "DOS", 3) || boot[3] > 7 || (boot[3] & 1) != !strcmp (root->p->meta.name, "ffs")) {
		return false;
	}
	RIOMap *map = io->map_get_at? io->map_get_at (io->io, root->delta): NULL;
	ut64 end = map? r_itv_end (map->itv): io->desc_size && io->io->desc? io->desc_size (io->io->desc): 0;
	if (end <= root->delta || end == UT64_MAX) {
		return false;
	}
	ut64 bytes = end - root->delta;
	ut32 hint = r_read_be32 (boot + 8);
	AmigaFS *fs = R_NEW0 (AmigaFS);
	fs->root = root;
	fs->dos = boot[3];
	fs->skip = fs->dos & 1? 0: 24;
	ut32 size;
	for (size = 512; size <= AMIGA_MAX_BLOCK; size *= 2) {
		ut64 blocks = bytes / size;
		if (blocks < 4 || blocks > UT32_MAX) {
			continue;
		}
		fs->blocks = blocks;
		fs->block_size = size;
		fs->slots = size / 4 - 56;
		fs->root_block = (blocks + 1) / 2;
		if (!root_valid (fs)) {
			// A boot block can identify a volume embedded in a larger mapping.
			if (hint < 2 || hint >= fs->root_block || (ut64)hint * 2 > blocks) {
				continue;
			}
			fs->blocks = hint * 2;
			fs->root_block = hint;
			if (!root_valid (fs)) {
				continue;
			}
		}
		root->ptr = fs;
		return true;
	}
	free (fs);
	return false;
}

R_IPI void amiga_umount(RFSRoot *root) {
	R_FREE (root->ptr);
}

R_IPI void amiga_details(RFSRoot *root, RStrBuf *sb) {
	AmigaFS *fs = root->ptr;
	r_strbuf_appendf (sb, "Filesystem Type: Amiga %s (DOS%u)\n", fs->skip? "OFS": "FFS", fs->dos);
	r_strbuf_appendf (sb, "Volume Label: %s\nRoot Block: %u\n", fs->label, fs->root_block);
	r_strbuf_appendf (sb, "Block Size: %u\nData Bytes per Block: %u\nTotal Blocks: %u\n",
		fs->block_size, fs->block_size - fs->skip, fs->blocks);
}

static bool read_comment_block(AmigaFS *fs, const AmigaEntry *entry, ut8 *buf) {
	return read_block (fs, entry->comment, buf) && r_read_be32 (buf) == 64 && r_read_be32 (buf + 4) == entry->comment
		&& r_read_be32 (buf + 8) == entry->id && checksum (fs, buf);
}

static bool parse_entry(AmigaFS *fs, ut32 block, const ut8 *buf, AmigaEntry *entry) {
	const ut8 *end = buf + fs->block_size;
	st32 type = (st32)r_read_be32 (end - 4);
	bool longname = fs->dos >= 6;
	*entry = (AmigaEntry) {
		.id = block,
		.type = type,
		.parent = r_read_be32 (end - 12),
		.next = r_read_be32 (end - 16),
		.time = amiga_time (end - (longname? 60: 92)),
		.owner = r_read_be32 (end - 196),
		.protection = r_read_be32 (end - 192),
		.checksum = r_read_be32 (buf + 20),
		.comment = longname? r_read_be32 (end - 72): 0,
	};
	if (!valid_block (fs, entry->parent) || entry->parent == block
			|| !read_bstr (end - (longname? 184: 80), longname? AMIGA_MAX_NAME: 30, entry->name, true) || !*entry->name) {
		return false;
	}
	switch (type) {
	case AMIGA_DIR:
		break;
	case AMIGA_FILE:
		entry->size = r_read_be32 (end - 188);
		entry->first = r_read_be32 (end - 204);
		if (!entry->first && fs->skip) {
			entry->first = r_read_be32 (buf + 16);
		}
		break;
	case AMIGA_SOFTLINK:
		entry->size = r_str_nlen ((const char *)buf + 24, fs->slots * 4);
		if (entry->size == fs->slots * 4) {
			return false;
		}
		break;
	case AMIGA_LINKFILE:
	case AMIGA_LINKDIR:
		entry->target = r_read_be32 (end - 44);
		return valid_block (fs, entry->target) && entry->target != block;
	default:
		return false;
	}
	return true;
}

static bool read_entry(AmigaFS *fs, ut32 block, AmigaEntry *entry) {
	ut8 buf[AMIGA_MAX_BLOCK];
	return block != fs->root_block && read_header (fs, block, buf) && parse_entry (fs, block, buf, entry);
}

static bool resolve_link(AmigaFS *fs, AmigaEntry *entry) {
	if (!entry->target) {
		return true;
	}
	AmigaEntry target;
	if (!read_entry (fs, entry->target, &target) || target.type != (entry->type == AMIGA_LINKDIR? AMIGA_DIR: AMIGA_FILE)) {
		return false;
	}
	entry->first = target.first;
	entry->size = target.size;
	return true;
}

static bool directory(const AmigaEntry *entry) {
	return entry->type == AMIGA_ROOT || entry->type == AMIGA_DIR || entry->type == AMIGA_LINKDIR;
}

// AmigaDOS hashes uppercased Latin-1 bytes, including accented letters on DOS2 and later.
static bool name_key(AmigaFS *fs, const char *name, ut8 *key, ut32 *slot) {
	size_t left = strlen (name), n = 0;
	while (left) {
		RRune ch;
		int len = r_utf8_decode ((const ut8 *)name, left, &ch);
		if (len <= 0 || ch > 255 || n == AMIGA_MAX_NAME) {
			return false;
		}
		if ((ch >= 'a' && ch <= 'z') || (fs->dos >= 2 && ch >= 224 && ch <= 254 && ch != 247)) {
			ch -= 32;
		}
		key[n++] = ch;
		left -= len;
		name += len;
	}
	key[n] = 0;
	if (slot) {
		ut32 hash = n;
		size_t i;
		for (i = 0; i < n; i++) {
			hash = (hash * 13 + key[i]) & 0x7ff;
		}
		*slot = hash % fs->slots;
	}
	return n > 0;
}

typedef bool (*AmigaVisit)(AmigaFS *fs, const AmigaEntry *entry, void *user);

static bool walk_dir(AmigaFS *fs, ut32 parent, const char *name, AmigaEntry *found, AmigaVisit visit, void *user) {
	ut8 buf[AMIGA_MAX_BLOCK], key[AMIGA_MAX_NAME + 1];
	ut32 slot = 0;
	if (!read_header (fs, parent, buf) || r_read_be32 (buf + fs->block_size - 4) != (parent == fs->root_block? AMIGA_ROOT: AMIGA_DIR)
			|| (name && !name_key (fs, name, key, &slot))) {
		return false;
	}
	ut32 limit = name? slot + 1: fs->slots;
	RBitset *seen = r_bitset_new ();
	if (!seen) {
		return false;
	}
	bool ok = !name;
	for (; slot < limit; slot++) {
		ut32 block = r_read_be32 (buf + 24 + slot * 4);
		while (block) {
			AmigaEntry entry;
			if (!r_bitset_set (seen, block) || !read_entry (fs, block, &entry) || entry.parent != parent) {
				ok = false;
				break;
			}
			if (name) {
				ut8 candidate[AMIGA_MAX_NAME + 1];
				if (name_key (fs, entry.name, candidate, NULL) && !strcmp ((char *)key, (char *)candidate)) {
					*found = entry;
					ok = resolve_link (fs, found);
					goto done;
				}
			} else if (!visit (fs, &entry, user)) {
				ok = false;
				goto done;
			}
			block = entry.next;
		}
	}
done:
	r_bitset_free (seen);
	return ok;
}

static bool lookup(AmigaFS *fs, const char *path, AmigaEntry *entry) {
	*entry = (AmigaEntry) { .id = fs->root_block, .type = AMIGA_ROOT };
	char *copy = strdup (path);
	if (!copy) {
		return false;
	}
	bool ok = true;
	char *state, *part = r_str_tok_r (copy, "/", &state);
	while (part) {
		ut32 parent = entry->target? entry->target: entry->id;
		if (!directory (entry) || !walk_dir (fs, parent, part, entry, NULL, NULL)) {
			ok = false;
			break;
		}
		part = r_str_tok_r (NULL, "/", &state);
	}
	free (copy);
	return ok;
}

static ut32 evidence_flags(const AmigaEntry *entry, AmigaView source) {
	if (source == AMIGA_LIVE) {
		return 0;
	}
	ut32 flags = R_FS_FILE_HEURISTIC | (source == AMIGA_DELETED? R_FS_FILE_DELETED: 0);
	if (entry->carved && (entry->sequence != 1 || entry->next)) {
		flags |= R_FS_FILE_PARTIAL;
	}
	return flags;
}

static RFSFile *entry_file(AmigaFS *fs, const AmigaEntry *entry) {
	RFSFile *file = r_fs_file_new (fs->root, entry->name);
	file->type = directory (entry)? 'd': entry->type == AMIGA_SOFTLINK? 'l': 'f';
	file->id = entry->carved? entry->carved: entry->id;
	file->size = entry->size;
	file->time = entry->time;
	file->uid = entry->owner >> 16;
	file->gid = entry->owner & 0xffff;
	file->perm = ((~entry->protection >> 1) & 7) << 6 | ((entry->protection >> 9) & 7) << 3 | ((entry->protection >> 13) & 7);
	if (entry->type == AMIGA_SOFTLINK) {
		file->off = block_offset (fs, entry->id) + 24;
	} else if (file->size && valid_block (fs, entry->first)) {
		file->off = block_offset (fs, entry->first) + fs->skip;
	}
	return file;
}

static bool list_entry(AmigaFS *fs, const AmigaEntry *entry, void *user) {
	AmigaEntry item = *entry;
	if (!resolve_link (fs, &item)) {
		return false;
	}
	RFSFile *file = entry_file (fs, &item);
	if (!r_list_append (user, file)) {
		r_fs_file_free (file);
		return false;
	}
	return true;
}

static RFSFile *open_entry(AmigaFS *fs, const AmigaEntry *entry) {
	RFSFile *file = entry_file (fs, entry);
	AmigaFile *handle = R_NEW0 (AmigaFile);
	handle->entry = *entry;
	file->ptr = handle;
	return file;
}

R_IPI RFSFile *amiga_open(RFSRoot *root, const char *path, bool create) {
	AmigaFS *fs = root->ptr;
	AmigaEntry entry;
	if (create || !lookup (fs, path, &entry) || directory (&entry)) {
		return NULL;
	}
	return open_entry (fs, &entry);
}

R_IPI void amiga_close(RFSFile *file) {
	AmigaFile *handle = file->ptr;
	if (handle) {
		AmigaBlocks_fini (&handle->data);
		AmigaRanges_fini (&handle->claims);
		R_FREE (file->ptr);
	}
}

static bool ofs_data(AmigaFS *fs, ut32 block, ut32 header, ut32 seq, ut32 size, ut8 *buf) {
	return read_block (fs, block, buf) && r_read_be32 (buf) == AMIGA_DATA && r_read_be32 (buf + 4) == header
		&& r_read_be32 (buf + 8) == seq && r_read_be32 (buf + 12) == size && checksum (fs, buf);
}

static bool is_free(AmigaIndex *index, ut32 block) {
	if (!index->bitmap || block < 2) {
		return false;
	}
	ut32 bit = block - 2;
	return (r_read_be32 (index->bitmap + bit / 32 * 4) >> (bit % 32)) & 1;
}

static bool recoverable(AmigaIndex *index, ut32 block, AmigaView view) {
	return index->complete && index->bitmap && is_free (index, block) == (view == AMIGA_DELETED)
		&& !r_bitset_test (index->used, block);
}

static bool valid_list(AmigaFS *fs, const ut8 *buf, ut32 block, ut32 header) {
	return r_read_be32 (buf) == AMIGA_LIST && r_read_be32 (buf + 4) == block
		&& r_read_be32 (buf + fs->block_size - 12) == header
		&& (st32)r_read_be32 (buf + fs->block_size - 4) == AMIGA_FILE && checksum (fs, buf);
}

#include "fs_amiga_carve.inc.c"

static bool map_blocks(AmigaFS *fs, AmigaFile *handle, RBitset *seen, AmigaIndex *guard, ut32 *last) {
	AmigaEntry *entry = &handle->entry;
	ut32 header = entry->target? entry->target: entry->id;
	ut32 remaining = entry->size;
	ut32 payload = fs->block_size - fs->skip;
	bool contiguous = handle->mode & R_FS_OPEN_CONTIGUOUS;
	ut8 buf[AMIGA_MAX_BLOCK], data[AMIGA_MAX_BLOCK];
	if (!r_bitset_set (seen, header)) {
		return false;
	}
	if (entry->carved) {
		ut32 table = (ut32)entry->carved;
		if (!r_bitset_set (seen, table) || !read_block (fs, table, buf) || !valid_list (fs, buf, table, header)) {
			return false;
		}
	} else if (!read_header (fs, header, buf)) {
		return false;
	}
	ut32 seq = 0, next_data = 0;
	while (remaining) {
		ut32 count = contiguous? fs->slots: r_read_be32 (buf + 8);
		if (!count || count > fs->slots) {
			return false;
		}
		ut32 i;
		for (i = 0; i < count && remaining; i++) {
			// AmigaDOS stores file block pointers in reverse order.
			ut32 block = contiguous? entry->first + seq: r_read_be32 (buf + fs->block_size - 204 - i * 4);
			ut32 bytes = R_MIN (payload, remaining);
			if (next_data && next_data != block) {
				if (!(handle->mode & R_FS_OPEN_SALVAGE)) {
					return false;
				}
				// Salvage can fall back to the table if the linked successor is stale.
				if (valid_block (fs, next_data) && !r_bitset_test (seen, next_data)
						&& recoverable (guard, next_data, handle->view)
						&& ofs_data (fs, next_data, header, seq + 1, bytes, data)) {
					block = next_data;
				}
			}
			if (!valid_block (fs, block) || !r_bitset_set (seen, block) || block == fs->root_block) {
				if (!(handle->mode & R_FS_OPEN_SALVAGE)) {
					return false;
				}
				block = 0;
			}
			if (guard && (!recoverable (guard, block, handle->view) || (entry->carved && block == entry->next))) {
				handle->flags |= R_FS_FILE_CONFLICT;
				if (!fs->skip && handle->mode == R_FS_OPEN_CHAIN) {
					// Keep stale FFS pointers for offset queries, never in readable data.
					RFSRange *claim = AmigaRanges_emplace_back (&handle->claims);
					if (!claim) {
						return false;
					}
					ut32 state = is_free (guard, block)? R_FS_RANGE_UNKNOWN: R_FS_RANGE_ALLOCATED;
					*claim = (RFSRange) { entry->size - remaining, block_offset (fs, block), bytes, state | R_FS_RANGE_HEURISTIC };
				} else if (!(handle->mode & R_FS_OPEN_SALVAGE)) {
					return false;
				}
				block = 0;
			}
			// Ownership walks only need the tail block for slack.
			ut32 *slot = last? last: AmigaBlocks_emplace_back (&handle->data);
			if (!slot) {
				return false;
			}
			*slot = block;
			seq++;
			remaining -= bytes;
			if (guard && fs->skip && !contiguous && remaining) {
				next_data = block && ofs_data (fs, block, header, seq, bytes, data)? r_read_be32 (data + 16): 0;
			}
		}
		if (!remaining || contiguous) {
			continue;
		}
		ut32 table = r_read_be32 (buf + fs->block_size - 8);
		if (!valid_block (fs, table) || !r_bitset_set (seen, table)) {
			return false;
		}
		if (guard && !recoverable (guard, table, handle->view)) {
			handle->flags |= R_FS_FILE_CONFLICT;
			return false;
		}
		if (!read_block (fs, table, buf) || !valid_list (fs, buf, table, header)) {
			return false;
		}
	}
	return true;
}

// A retained file may have only a linked tail. A carved file has no size until the chain ends.
static bool recover_ofs_tail(AmigaFS *fs, AmigaFile *handle, AmigaIndex *guard) {
	AmigaEntry *entry = &handle->entry;
	ut32 payload = fs->block_size - fs->skip;
	ut32 count = AmigaBlocks_length (&handle->data);
	ut32 block = entry->first;
	ut8 buf[AMIGA_MAX_BLOCK];
	if (count) {
		if (!ofs_data (fs, *AmigaBlocks_last (&handle->data), entry->id, count, payload, buf)) {
			return false;
		}
		block = r_read_be32 (buf + 16);
	}
	ut32 size = count * payload;
	ut32 sequence = entry->carved? entry->sequence: count + 1;
	while (valid_block (fs, block)) {
		if (!recoverable (guard, block, handle->view)) {
			handle->flags |= R_FS_FILE_CONFLICT;
			break;
		}
		AmigaPiece piece;
		if (!read_block (fs, block, buf) || !ofs_piece (fs, block, buf, &piece)
				|| piece.header != entry->id || piece.sequence != sequence
				|| (!entry->carved && piece.size != R_MIN (payload, entry->size - size))) {
			break;
		}
		ut32 *slot = AmigaBlocks_emplace_back (&handle->data);
		if (!slot) {
			return false;
		}
		*slot = block;
		size += piece.size;
		sequence++;
		block = piece.next;
		if (piece.size < payload || (!entry->carved && size == entry->size)) {
			break;
		}
	}
	if (entry->carved) {
		entry->size = size;
		entry->next = block;
		return !block && entry->sequence == 1;
	}
	return size == entry->size;
}

static int prepare_file(RFSFile *file, AmigaIndex *guard) {
	AmigaFile *handle = file->ptr;
	if (handle->status) {
		return handle->status;
	}
	if (file->type != 'f' || !file->size) {
		file->flags |= evidence_flags (&handle->entry, handle->view);
		return R_FS_WALK_COMPLETE;
	}
	AmigaFS *fs = file->root->ptr;
	bool carved = handle->entry.carved != 0;
	bool ok = false;
	if (!carved || !fs->skip) {
		RBitset *seen = r_bitset_new ();
		ok = seen && map_blocks (fs, handle, seen, guard, NULL);
		r_bitset_free (seen);
	}
	if (!ok && guard && fs->skip && !handle->flags && !(handle->mode & R_FS_OPEN_CONTIGUOUS)) {
		ok = recover_ofs_tail (fs, handle, guard);
		file->size = handle->entry.size;
	}
	file->flags |= evidence_flags (&handle->entry, handle->view);
	if (!ok || handle->flags) {
		file->flags |= handle->flags | R_FS_FILE_PARTIAL;
	}
	handle->status = file->flags & R_FS_FILE_PARTIAL? R_FS_WALK_PARTIAL: R_FS_WALK_COMPLETE;
	return handle->status;
}

static bool file_range(RFSFile *file, ut64 off, ut64 limit, RFSRange *range, ut8 *out) {
	AmigaFS *fs = file->root->ptr;
	AmigaFile *handle = file->ptr;
	*range = (RFSRange) { .logical = off, .flags = file->flags & R_FS_FILE_DELETED? R_FS_RANGE_FREE: R_FS_RANGE_ALLOCATED };
	if (handle->view == AMIGA_ORPHAN) {
		range->flags |= R_FS_RANGE_ORPHAN | R_FS_RANGE_HEURISTIC;
	}
	if (handle->entry.carved || (handle->mode & R_FS_OPEN_CONTIGUOUS)) {
		range->flags |= R_FS_RANGE_HEURISTIC;
	}
	if (file->type == 'l') {
		range->physical = file->off + off;
		range->size = limit - off;
		return true;
	}
	ut32 payload = fs->block_size - fs->skip;
	size_t index = off / payload;
	if (index >= AmigaBlocks_length (&handle->data)) {
		return false;
	}
	ut32 block = *AmigaBlocks_at (&handle->data, index);
	ut32 delta = off % payload;
	range->physical = block? block_offset (fs, block) + fs->skip + delta: UT64_MAX;
	range->size = R_MIN (limit - off, payload - delta);
	if (fs->skip && block) {
		ut8 buf[AMIGA_MAX_BLOCK];
		ut32 header = handle->entry.target? handle->entry.target: handle->entry.id;
		ut32 bytes = R_MIN (file->size - off + delta, payload);
		ut32 first = handle->entry.sequence? handle->entry.sequence: 1;
		if (!ofs_data (fs, block, header, index + first, bytes, buf)) {
			range->physical = UT64_MAX;
			return handle->mode & R_FS_OPEN_SALVAGE;
		}
		if (!(handle->mode & (R_FS_OPEN_CONTIGUOUS | R_FS_OPEN_SALVAGE)) && index + 1 < AmigaBlocks_length (&handle->data)
				&& r_read_be32 (buf + 16) != *AmigaBlocks_at (&handle->data, index + 1)) {
			return false;
		}
		if (out) {
			memcpy (out, buf + fs->skip + delta, range->size);
		}
		return true;
	}
	while (block && range->size < limit - off && ++index < AmigaBlocks_length (&handle->data)
			&& *AmigaBlocks_at (&handle->data, index) == block + 1) {
		range->size += R_MIN (limit - off - range->size, payload);
		block++;
	}
	return true;
}

R_IPI int amiga_read(RFSFile *file, ut64 off, int len) {
	if (off >= file->size) {
		return 0;
	}
	prepare_file (file, NULL);
	RIOBind *io = &file->root->iob;
	AmigaFS *fs = file->root->ptr;
	bool raw = !fs->skip || file->type == 'l';
	ut64 limit = R_MIN (file->size, off + len);
	int done = 0;
	while (off < limit) {
		RFSRange range;
		if (!file_range (file, off, limit, &range, file->data + done) || range.physical == UT64_MAX
				|| (raw && io->read_at (io->io, range.physical, file->data + done, range.size) != range.size)) {
			file->flags |= R_FS_FILE_PARTIAL;
			return done? done: -1;
		}
		done += range.size;
		off += range.size;
	}
	return done;
}

R_IPI int amiga_extents(RFSFile *file, RFSRangeCb cb, void *user) {
	int status = prepare_file (file, NULL);
	AmigaFile *handle = file->ptr;
	size_t claim = 0;
	ut64 off = 0;
	while (off < file->size) {
		RFSRange range;
		if (!file_range (file, off, file->size, &range, NULL)) {
			file->flags |= R_FS_FILE_PARTIAL;
			return R_FS_WALK_PARTIAL;
		}
		if (range.physical == UT64_MAX && claim < AmigaRanges_length (&handle->claims)) {
			range = *AmigaRanges_at (&handle->claims, claim++);
		}
		if (range.physical == UT64_MAX) {
			file->flags |= R_FS_FILE_PARTIAL;
			status = R_FS_WALK_PARTIAL;
		} else if (!cb (&range, user)) {
			return R_FS_WALK_STOPPED;
		}
		off += range.size;
	}
	return status;
}

#include "fs_amiga_forensic.inc.c"
#include "fs_amiga_inspect.inc.c"
