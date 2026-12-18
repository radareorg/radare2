/* SPDX-License-Identifier: MIT */

// R2R db/cmd/cmd_fs_amiga_inspect
#define AMIGA_OFS_CHAIN 0x200000000ULL
#define AMIGA_FFS_LIST 0x300000000ULL

typedef struct {
	ut32 header;
	ut32 block;
	ut32 first;
	ut32 sequence;
	ut32 size;
	ut32 next;
} AmigaPiece;

R_VEC_TYPE (AmigaPieces, AmigaPiece);

static bool ofs_piece(AmigaFS *fs, ut32 block, const ut8 *buf, AmigaPiece *piece) {
	if (r_read_be32 (buf) != AMIGA_DATA) {
		return false;
	}
	*piece = (AmigaPiece) {
		.header = r_read_be32 (buf + 4),
		.block = block,
		.sequence = r_read_be32 (buf + 8),
		.size = r_read_be32 (buf + 12),
		.next = r_read_be32 (buf + 16),
	};
	return valid_block (fs, piece->header) && piece->header != block && piece->header != fs->root_block
		&& piece->sequence && piece->sequence < fs->blocks && piece->size && piece->size <= fs->block_size - fs->skip
		&& (ut64)(piece->sequence - 1) * (fs->block_size - fs->skip) + piece->size <= UT32_MAX
		&& checksum (fs, buf);
}

static bool list_piece(AmigaFS *fs, ut32 block, const ut8 *buf, AmigaPiece *piece) {
	if (r_read_be32 (buf) != AMIGA_LIST) {
		return false;
	}
	ut32 header = r_read_be32 (buf + fs->block_size - 12);
	ut32 count = r_read_be32 (buf + 8);
	if (!valid_block (fs, header) || header == block || header == fs->root_block || !count || count > fs->slots
			|| !valid_list (fs, buf, block, header)) {
		return false;
	}
	*piece = (AmigaPiece) {
		.header = header, .block = block, .size = count * fs->block_size,
		.first = r_read_be32 (buf + fs->block_size - 204),
		.next = r_read_be32 (buf + fs->block_size - 8),
	};
	return true;
}

static bool collect_piece(AmigaFS *fs, AmigaPieces *pieces, ut32 block, const ut8 *buf) {
	AmigaPiece piece;
	if (!(fs->skip? ofs_piece (fs, block, buf, &piece): list_piece (fs, block, buf, &piece))) {
		return true;
	}
	AmigaPiece *slot = AmigaPieces_emplace_back (pieces);
	if (!slot) {
		return false;
	}
	*slot = piece;
	return true;
}

static int piece_cmp(const AmigaPiece *a, const AmigaPiece *b) {
	if (a->header != b->header) {
		return a->header < b->header? -1: 1;
	}
	if (a->sequence != b->sequence) {
		return a->sequence < b->sequence? -1: 1;
	}
	return (a->block > b->block) - (a->block < b->block);
}

static bool follows_piece(AmigaFS *fs, const AmigaPiece *prev, const AmigaPiece *piece) {
	return prev->next == piece->block && prev->header == piece->header && prev->sequence + 1 == piece->sequence
		&& prev->size == fs->block_size - fs->skip;
}

static AmigaEntry piece_entry(const AmigaPiece *piece) {
	bool ofs = piece->sequence != 0;
	AmigaEntry entry = {
		.id = piece->header, .type = AMIGA_FILE, .first = ofs? piece->block: piece->first,
		.carved = (ofs? AMIGA_OFS_CHAIN: AMIGA_FFS_LIST) | piece->block,
		.sequence = piece->sequence, .size = piece->size, .next = piece->next,
	};
	snprintf (entry.name, sizeof (entry.name), "%s-%u-%u", ofs? "ofs": "ffs", piece->header, piece->block);
	return entry;
}

typedef bool (*AmigaFound)(void *user, const AmigaEntry *entry);

static bool group_pieces(AmigaFS *fs, AmigaIndex *index, AmigaPieces *pieces, AmigaFound found, void *user, const RBreakBind *brk) {
	AmigaPieces_sort (pieces, piece_cmp);
	ut32 checked = 0;
	size_t i = 0, count = AmigaPieces_length (pieces);
	while (i < count) {
		AmigaPiece *piece = AmigaPieces_at (pieces, i);
		if (r_break_check (brk)) {
			return false;
		}
		AmigaEntry header;
		if (piece->header != checked && read_entry (fs, piece->header, &header) && header.type == AMIGA_FILE) {
			do {
				i++;
			} while (i < count && AmigaPieces_at (pieces, i)->header == header.id);
			continue;
		}
		checked = piece->header;
		AmigaEntry entry = piece_entry (piece);
		i++;
		while (fs->skip && i < count) {
			AmigaPiece *next = AmigaPieces_at (pieces, i);
			if (!follows_piece (fs, piece, next) || is_free (index, piece->block) != is_free (index, next->block)) {
				break;
			}
			entry.size += next->size;
			piece = next;
			i++;
		}
		entry.next = piece->next;
		if (!found (user, &entry)) {
			return false;
		}
	}
	return true;
}

static RFSFile *open_ofs_chain(AmigaFS *fs, AmigaIndex *index, ut32 block, ut32 flags) {
	if (!fs->skip || !valid_block (fs, block) || (flags & R_FS_OPEN_CONTIGUOUS)) {
		return NULL;
	}
	AmigaView view = is_free (index, block)? AMIGA_DELETED: AMIGA_ORPHAN;
	ut8 buf[AMIGA_MAX_BLOCK];
	AmigaPiece prev = {0};
	RFSFile *file = NULL;
	while (valid_block (fs, block) && recoverable (index, block, view)) {
		AmigaPiece piece;
		if (!read_block (fs, block, buf) || !ofs_piece (fs, block, buf, &piece) || (file && !follows_piece (fs, &prev, &piece))) {
			break;
		}
		if (!file) {
			AmigaEntry entry = piece_entry (&piece);
			file = open_entry (fs, &entry);
			file->size = 0;
			file->flags = evidence_flags (view);
		}
		AmigaFile *handle = file->ptr;
		handle->view = view;
		ut32 *slot = AmigaBlocks_emplace_back (&handle->data);
		if (!slot) {
			amiga_close (file);
			r_fs_file_free (file);
			return NULL;
		}
		*slot = block;
		file->size += piece.size;
		prev = piece;
		block = piece.next;
	}
	if (file) {
		AmigaFile *handle = file->ptr;
		handle->entry.size = file->size;
		handle->status = R_FS_WALK_COMPLETE;
		if (block || handle->entry.sequence != 1) {
			file->flags |= R_FS_FILE_PARTIAL;
			handle->status = R_FS_WALK_PARTIAL;
		}
	}
	return file;
}

static bool scan_volume(AmigaFS *fs, AmigaIndex *free_only, const RBreakBind *brk, bool (*visit)(void *, ut32, const ut8 *), void *user) {
	RIOBind *io = &fs->root->iob;
	const ut32 chunk = 65536;
	ut8 *buf = malloc (chunk);
	if (!buf) {
		return false;
	}
	ut32 block = 2;
	bool ok = true;
	while (block < fs->blocks) {
		if (r_break_check (brk)) {
			ok = false;
			break;
		}
		if (free_only && !recoverable (free_only, block, AMIGA_DELETED)) {
			block++;
			continue;
		}
		ut32 count = R_MIN (fs->blocks - block, chunk / fs->block_size);
		ut32 bytes = count * fs->block_size;
		if (io->read_at (io->io, block_offset (fs, block), buf, bytes) != bytes) {
			ok = false;
			break;
		}
		ut32 i;
		for (i = 0; i < count; i++, block++) {
			if ((!free_only || recoverable (free_only, block, AMIGA_DELETED))
					&& !visit (user, block, buf + i * fs->block_size)) {
				ok = false;
				goto done;
			}
		}
	}
done:
	free (buf);
	return ok;
}
