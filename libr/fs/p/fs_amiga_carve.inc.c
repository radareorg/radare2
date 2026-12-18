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
	bool linked;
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

static bool parse_piece(AmigaFS *fs, ut32 block, const ut8 *buf, AmigaPiece *piece) {
	return fs->skip? ofs_piece (fs, block, buf, piece): list_piece (fs, block, buf, piece);
}

static bool collect_piece(AmigaFS *fs, AmigaPieces *pieces, ut32 block, const ut8 *buf) {
	AmigaPiece piece;
	if (!parse_piece (fs, block, buf, &piece)) {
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
	size_t count = AmigaPieces_length (pieces), i;
	// Fold verified tails backwards. Equal sequence numbers can have different physical keys.
	for (i = count; fs->skip && i > 0; i--) {
		AmigaPiece *piece = AmigaPieces_at (pieces, i - 1);
		if (!piece->next || piece->size != fs->block_size - fs->skip) {
			continue;
		}
		AmigaPiece key = { .header = piece->header, .sequence = piece->sequence + 1, .block = piece->next };
		size_t pos = AmigaPieces_lower_bound (pieces, &key, piece_cmp);
		AmigaPiece *next = pos < count? AmigaPieces_at (pieces, pos): NULL;
		if (next && !piece_cmp (&key, next) && is_free (index, piece->block) == is_free (index, next->block)) {
			next->linked = true;
			piece->size += next->size;
			piece->next = next->next;
		}
	}
	ut32 checked = 0;
	AmigaEntry header;
	ut8 buf[AMIGA_MAX_BLOCK];
	bool named = false;
	AmigaPiece *piece;
	R_VEC_FOREACH (pieces, piece) {
		if (r_break_check (brk)) {
			return false;
		}
		if (piece->linked) {
			continue;
		}
		if (checked != piece->header) {
			checked = piece->header;
			named = read_header (fs, checked, buf) && parse_entry (fs, checked, buf, &header) && header.type == AMIGA_FILE;
		}
		// Header keys can be reused. Suppress only pieces covered by the surviving file.
		if (named && fs->skip) {
			ut32 seq = piece->sequence;
			ut64 end = (ut64)(seq - 1) * (fs->block_size - fs->skip) + piece->size;
			if (end <= header.size && (seq == 1? header.first == piece->block:
					seq <= fs->slots && r_read_be32 (buf + fs->block_size - 200 - seq * 4) == piece->block)) {
				continue;
			}
		} else if (named && header.size > fs->slots * fs->block_size && r_read_be32 (buf + fs->block_size - 8) == piece->block) {
			continue;
		}
		AmigaEntry entry = piece_entry (piece);
		if (!found (user, &entry)) {
			return false;
		}
	}
	return true;
}

static bool scan_volume(AmigaFS *fs, AmigaIndex *free_only, const RBreakBind *brk, bool (*visit)(void *, ut32, const ut8 *), void *user) {
	RIOBind *io = &fs->root->iob;
	const ut32 chunk = 65536;
	ut8 *buf = malloc (chunk);
	if (!buf) {
		return false;
	}
	ut32 block = 2;
	while (block < fs->blocks && !r_break_check (brk)) {
		if (free_only && !recoverable (free_only, block, AMIGA_DELETED)) {
			block++;
			continue;
		}
		ut32 count = R_MIN (fs->blocks - block, chunk / fs->block_size);
		ut32 bytes = count * fs->block_size;
		if (io->read_at (io->io, block_offset (fs, block), buf, bytes) != bytes) {
			break;
		}
		ut32 i;
		for (i = 0; i < count; i++, block++) {
			if ((!free_only || recoverable (free_only, block, AMIGA_DELETED))
					&& !visit (user, block, buf + i * fs->block_size)) {
				goto done;
			}
		}
	}
done:
	free (buf);
	return block == fs->blocks;
}
