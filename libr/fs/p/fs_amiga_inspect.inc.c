/* SPDX-License-Identifier: MIT */

// R2R db/cmd/cmd_fs_amiga_inspect
static bool inspect_boot(AmigaFS *fs, RFS *rfs, PJ *pj) {
	ut8 boot[1024], root[AMIGA_MAX_BLOCK];
	RIOBind *io = &fs->root->iob;
	if (io->read_at (io->io, fs->root->delta, boot, sizeof (boot)) != sizeof (boot)
			|| !read_header (fs, fs->root_block, root)) {
		return false;
	}
	ut32 sum = 0, i;
	for (i = 0; i < sizeof (boot); i += 4) {
		if (i != 4) {
			ut32 word = r_read_be32 (boot + i);
			sum += word;
			sum += sum < word;
		}
	}
	ut32 stored = r_read_be32 (boot + 4);
	ut32 hint = r_read_be32 (boot + 8);
	ut32 end = sizeof (boot);
	while (end > 12 && !boot[end - 1]) {
		end--;
	}
	char code[1012 * 2 + 1] = {0};
	r_hex_bin2str (boot + 12, end - 12, code);
	const ut8 *tail = root + fs->block_size;
	ut64 created = amiga_time (tail - 28);
	ut64 changed = amiga_time (tail - 40);
	ut64 modified = amiga_time (tail - 92);
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "label", fs->label);
		pj_kn (pj, "dos", boot[3]);
		pj_kn (pj, "checksum", stored);
		pj_kn (pj, "expected", ~sum);
		pj_kb (pj, "valid", stored == ~sum);
		pj_kn (pj, "root_hint", hint);
		pj_kn (pj, "root", fs->root_block);
		pj_kb (pj, "mismatch", hint && hint != fs->root_block);
		pj_kn (pj, "created", created);
		pj_kn (pj, "changed", changed);
		pj_kn (pj, "modified", modified);
		pj_kn (pj, "offset", fs->root->delta + 12);
		pj_ks (pj, "code", code);
		pj_end (pj);
	} else {
		rfs->csb.cb_printf (rfs->csb.cons, "%s DOS%u root %u hint %u%s\n"
			"checksum 0x%08x expected 0x%08x (%s)\n"
			"created %"PFMT64u" changed %"PFMT64u" modified %"PFMT64u"\n"
			"boot code at 0x%"PFMT64x" %s\n",
			fs->label, boot[3], fs->root_block, hint, hint && hint != fs->root_block? " (mismatch)": "",
			stored, ~sum, stored == ~sum? "valid": "invalid", created, changed, modified,
			fs->root->delta + 12, *code? code: "(empty)");
	}
	return true;
}

typedef struct {
	AmigaEntry entry;
	const char *source;
	ut64 offset;
	char comment[159];
	bool damaged;
} AmigaRecord;

R_VEC_TYPE (AmigaRecords, AmigaRecord);

typedef struct {
	AmigaFS *fs;
	RFS *rfs;
	PJ *pj;
	AmigaIndex *index;
	AmigaRecords *events;
	AmigaPieces pieces;
	RList *files;
	ut64 parent;
	bool slack;
} AmigaInspect;

static bool inspect_break(void *user) {
	RFS *rfs = user;
	return rfs->csb.is_breaked && rfs->csb.is_breaked (rfs->csb.cons);
}

static bool add_evidence(AmigaInspect *scan, const AmigaEntry *entry, const AmigaRecord *record) {
	AmigaFS *fs = scan->fs;
	AmigaIndex *index = scan->index;
	ut32 block = entry->carved? (ut32)entry->carved: entry->id;
	bool cache = record && record->source;
	if (cache && r_bitset_test (index->live, block) && !strcmp (record->source, "cache")) {
		return true;
	}
	RFSFile *file = entry_file (fs, entry);
	bool damaged = record && record->damaged;
	bool known = !damaged && !cache && index->bitmap && index->complete;
	AmigaView view = known && is_free (index, block)? AMIGA_DELETED: AMIGA_ORPHAN;
	file->flags = evidence_flags (entry, view);
	file->flags |= damaged? R_FS_FILE_CHECKSUM_INVALID: R_FS_FILE_CHECKSUM_VALID;
	if (!known) {
		file->flags |= R_FS_FILE_UNKNOWN;
		file->off = file->id = UT64_MAX;
	} else if (view == AMIGA_ORPHAN) {
		file->flags |= R_FS_FILE_ORPHAN;
	}
	if (entry->target || (view == AMIGA_ORPHAN && entry->type != AMIGA_FILE)) {
		file->id = UT64_MAX;
	}
	const char *source = cache? record->source: record? "header": fs->skip? "ofs-data": "ffs-list";
	RFSFileEvidence *ev = r_fs_file_add_evidence (file, source);
	ev->metadata = record? record->offset: block_offset (fs, block);
	ev->record = (ev->metadata - fs->root->delta) / fs->block_size;
	if (entry->first) {
		ev->first = entry->first;
	}
	if (record) {
		ev->parent = entry->parent;
		ev->protection = entry->protection;
		ev->comment = *record->comment? strdup (record->comment): NULL;
		if (cache) {
			ev->object = entry->id;
		}
	} else {
		file->flags |= R_FS_FILE_CARVED | R_FS_FILE_NAME_LOST;
		ev->object = entry->id;
		ev->next = entry->next;
		if (fs->skip) {
			ev->logical = (ut64)(entry->sequence - 1) * (fs->block_size - fs->skip);
			ev->available = known? entry->size: UT64_MAX;
		} else {
			file->flags |= R_FS_FILE_SIZE_UNKNOWN;
		}
	}
	if (!r_list_append (scan->files, file)) {
		r_fs_file_free (file);
		return false;
	}
	return true;
}

static bool emit_record(AmigaInspect *scan, const AmigaRecord *record) {
	if (scan->files) {
		ut32 parent = record->entry.parent;
		if (scan->parent == AMIGA_DETACHED) {
			AmigaEntry dir;
			if (parent == scan->fs->root_block || r_bitset_test (scan->index->live, parent)
					|| (is_free (scan->index, parent) && read_entry (scan->fs, parent, &dir) && directory (&dir))) {
				return true;
			}
		} else if (scan->parent && scan->parent != parent) {
			return true;
		}
		return add_evidence (scan, &record->entry, record);
	}
	if (scan->events) {
		AmigaRecord *event = AmigaRecords_emplace_back (scan->events);
		if (!event) {
			return false;
		}
		*event = *record;
		return true;
	}
	const AmigaEntry *entry = &record->entry;
	PJ *pj = scan->pj;
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "source", record->source);
		pj_kn (pj, "offset", record->offset);
		pj_kn (pj, "id", entry->id);
		pj_kn (pj, "parent", entry->parent);
		pj_ki (pj, "type", entry->type);
		pj_ks (pj, "name", entry->name);
		pj_kn (pj, "size", entry->size);
		pj_kn (pj, "modified", entry->time);
		pj_kn (pj, "uid", entry->owner >> 16);
		pj_kn (pj, "gid", entry->owner & 0xffff);
		pj_kn (pj, "protection", entry->protection);
		pj_ks (pj, "comment", record->comment);
		pj_end (pj);
	} else {
		RFS *rfs = scan->rfs;
		rfs->csb.cb_printf (rfs->csb.cons, "%"PFMT64u" %s 0x%"PFMT64x" %u/%u %u %u:%u 0x%x %s%s%s\n",
			entry->time, record->source, record->offset, entry->parent, entry->id, entry->size,
			entry->owner >> 16, entry->owner & 0xffff, entry->protection, entry->name,
			*record->comment? "  ": "", record->comment);
	}
	return true;
}

static ut32 cache_record(AmigaFS *fs, const ut8 *p, ut32 left, AmigaRecord *record) {
	if (left < 26 || !p[23] || 25U + p[23] > left) {
		return 0;
	}
	AmigaEntry *entry = &record->entry;
	entry->id = r_read_be32 (p);
	entry->type = (st8)p[22];
	entry->size = r_read_be32 (p + 4);
	ut32 comment = 24 + p[23];
	if (!valid_block (fs, entry->id) || entry->id == entry->parent || entry->id == fs->root_block
			|| (entry->type != AMIGA_FILE && entry->type != AMIGA_DIR && entry->type != AMIGA_LINKFILE
				&& entry->type != AMIGA_LINKDIR && entry->type != AMIGA_SOFTLINK)
			|| !read_bstr (p + 23, 30, entry->name, true)
			|| !read_bstr (p + comment, R_MIN (79U, left - comment - 1), record->comment, false)) {
		return 0;
	}
	entry->protection = r_read_be32 (p + 8);
	entry->owner = r_read_be32 (p + 12);
	entry->time = amiga_date (r_read_be16 (p + 16), r_read_be16 (p + 18), r_read_be16 (p + 20));
	return entry->time? (comment + 2 + p[comment]) & ~1U: 0;
}

static void show_slack(AmigaInspect *scan, ut32 block, const ut8 *buf, ut32 start, ut32 end, const char *field) {
	while (start < end && !buf[start]) {
		start++;
	}
	if (start >= end) {
		return;
	}
	while (!buf[end - 1]) {
		end--;
	}
	char hex[2 * AMIGA_MAX_BLOCK + 1];
	r_hex_bin2str (buf + start, end - start, hex);
	ut64 offset = block_offset (scan->fs, block) + start;
	PJ *pj = scan->pj;
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "field", field);
		pj_kn (pj, "block", block);
		pj_kn (pj, "offset", offset);
		pj_ks (pj, "hex", hex);
		pj_end (pj);
	} else {
		scan->rfs->csb.cb_printf (scan->rfs->csb.cons, "0x%"PFMT64x" %u %s %s\n", offset, block, field, hex);
	}
}

static bool inspect_cache(void *user, ut32 block, const ut8 *buf) {
	AmigaInspect *scan = user;
	AmigaFS *fs = scan->fs;
	ut32 parent = r_read_be32 (buf + 8);
	ut32 count = r_read_be32 (buf + 12);
	if (r_read_be32 (buf) != 33 || r_read_be32 (buf + 4) != block || parent == block
			|| !valid_block (fs, parent) || count > (fs->block_size - 24) / 26 || !checksum (fs, buf)) {
		return true;
	}
	ut32 at = 24;
	while (at < fs->block_size) {
		if (scan->slack && !count) {
			show_slack (scan, block, buf, at, fs->block_size, "cache");
			break;
		}
		AmigaRecord record = { .entry.parent = parent, .offset = block_offset (fs, block) + at };
		ut32 len = cache_record (fs, buf + at, fs->block_size - at, &record);
		if (len) {
			record.source = count? "cache": "cache-slack";
			if (!scan->slack && !emit_record (scan, &record)) {
				return false;
			}
			if (count) {
				count--;
			}
			at += len;
		} else if (scan->slack) {
			break;
		} else {
			// A damaged record loses framing. Later word-aligned records are only candidates.
			count = 0;
			at += 2;
		}
	}
	return true;
}

static bool inspect_slack(void *user, ut32 block, const ut8 *buf) {
	AmigaInspect *scan = user;
	AmigaFS *fs = scan->fs;
	ut32 end = fs->block_size;
	ut32 type = r_read_be32 (buf);
	if (type == 33 && (fs->dos == 4 || fs->dos == 5)) {
		return inspect_cache (user, block, buf);
	}
	if (r_read_be32 (buf + 4) != block || !checksum (fs, buf)) {
		return true;
	}
	if (type == 64 && fs->dos >= 6 && buf[24] <= 79) {
		show_slack (scan, block, buf, 25 + buf[24], end, "comment");
	} else if (type == AMIGA_HEADER) {
		AmigaEntry entry;
		if (!parse_entry (fs, block, buf, &entry)) {
			return true;
		}
		ut32 start = end - 184;
		if (fs->dos >= 6) {
			start += 1 + buf[start];
		} else {
			show_slack (scan, block, buf, end - 79 + buf[end - 80], end - 49, "name");
		}
		show_slack (scan, block, buf, start + 1 + buf[start], end - (fs->dos >= 6? 72: 104), "comment");
		if (entry.type == AMIGA_SOFTLINK) {
			show_slack (scan, block, buf, 25 + entry.size, end - 200, "link");
		}
	}
	ut32 used = r_read_be32 (buf + 8);
	if ((type == AMIGA_HEADER || type == AMIGA_LIST) && (st32)r_read_be32 (buf + end - 4) == AMIGA_FILE && used < fs->slots) {
		show_slack (scan, block, buf, 24, end - 200 - used * 4, "pointers");
	}
	return true;
}

static int compare_records(const AmigaRecord *a, const AmigaRecord *b) {
	if (a->entry.time != b->entry.time) {
		return a->entry.time < b->entry.time? -1: 1;
	}
	return (a->offset > b->offset) - (a->offset < b->offset);
}

static const char *entry_source(AmigaIndex *index, ut32 block) {
	if (r_bitset_test (index->live, block)) {
		return "live";
	}
	if (!index->bitmap || !index->complete || r_bitset_test (index->used, block)) {
		return "unknown";
	}
	return is_free (index, block)? "deleted": "orphan";
}

static void record_comment(AmigaFS *fs, const ut8 *buf, AmigaRecord *record) {
	const ut8 *p = buf + fs->block_size - 184;
	ut32 start = fs->dos < 6? 0: 1 + *p;
	ut8 comment[AMIGA_MAX_BLOCK];
	if (!p[start] && record->entry.comment && read_comment_block (fs, &record->entry, comment)) {
		read_bstr (comment + 24, 79, record->comment, false);
	} else {
		read_bstr (p + start, R_MIN (79U, 111 - start), record->comment, false);
	}
}

static bool show_chain(void *user, const AmigaEntry *entry) {
	AmigaInspect *scan = user;
	if (scan->files) {
		return add_evidence (scan, entry, NULL);
	}
	AmigaFS *fs = scan->fs;
	PJ *pj = scan->pj;
	ut32 block = (ut32)entry->carved;
	const char *state = entry_source (scan->index, block);
	bool ofs = fs->skip != 0;
	ut64 logical = ofs? (ut64)(entry->sequence - 1) * (fs->block_size - fs->skip): 0;
	ut64 offset = block_offset (fs, block) + fs->skip;
	bool partial = !ofs || logical || entry->next;
	if (pj) {
		pj_o (pj);
		pj_ks (pj, "source", ofs? "ofs-data": "ffs-list");
		pj_ks (pj, "state", state);
		pj_kn (pj, "id", entry->carved);
		pj_kn (pj, "header", entry->id);
		if (ofs) {
			pj_kn (pj, "offset", offset);
			pj_kn (pj, "logical", logical);
			pj_kn (pj, "size", entry->size);
		} else {
			// A detached FFS list has no original offset or exact end-of-file.
			pj_kn (pj, "table", block);
			pj_kn (pj, "next", entry->next);
			pj_knull (pj, "logical");
			pj_kn (pj, "capacity", entry->size);
		}
		pj_kb (pj, "partial", partial);
		pj_end (pj);
	} else if (ofs) {
		scan->rfs->csb.cb_printf (scan->rfs->csb.cons, "ofs-data %s id=0x%"PFMT64x" header=%u offset=0x%"PFMT64x
			" logical=%"PFMT64u" size=%u%s\n", state, entry->carved, entry->id, offset, logical,
			entry->size, partial? " partial": "");
	} else {
		scan->rfs->csb.cb_printf (scan->rfs->csb.cons, "ffs-list %s id=0x%"PFMT64x" header=%u table=%u next=%u capacity=%u partial\n",
			state, entry->carved, entry->id, block, entry->next, entry->size);
	}
	return true;
}

static bool inspect_record(void *user, ut32 block, const ut8 *buf) {
	AmigaInspect *scan = user;
	AmigaFS *fs = scan->fs;
	if ((scan->events || scan->files) && r_read_be32 (buf) == 33 && (fs->dos == 4 || fs->dos == 5)) {
		return inspect_cache (user, block, buf);
	}
	if (!scan->events && r_bitset_test (scan->index->used, block)) {
		return true;
	}
	if (r_read_be32 (buf) != AMIGA_HEADER) {
		return scan->events || (scan->parent && scan->parent != AMIGA_DETACHED)
			|| collect_piece (fs, &scan->pieces, block, buf);
	}
	AmigaRecord record = { .offset = block_offset (fs, block) };
	if (r_read_be32 (buf + 4) != block || !parse_entry (fs, block, buf, &record.entry)
			|| (scan->events && !record.entry.time)) {
		return true;
	}
	record.damaged = !checksum (fs, buf);
	if (record.damaged && !scan->files) {
		return true;
	}
	record.source = scan->files? NULL: entry_source (scan->index, block);
	if (!record.damaged) {
		record_comment (fs, buf, &record);
	}
	return emit_record (scan, &record);
}

static bool scan_records(AmigaInspect *scan, const RBreakBind *brk) {
	bool ok = scan->index && scan_volume (scan->fs, NULL, brk, inspect_record, scan);
	if (ok && !scan->events) {
		ok = group_pieces (scan->fs, scan->index, &scan->pieces, show_chain, scan, brk);
	}
	AmigaPieces_fini (&scan->pieces);
	return ok;
}

static bool amiga_evidence(AmigaFS *fs, AmigaIndex *index, ut64 parent, RList *files) {
	AmigaInspect scan = { .fs = fs, .index = index, .files = files, .parent = parent };
	return scan_records (&scan, NULL);
}

static bool inspect_headers(AmigaInspect *scan, const RBreakBind *brk, bool timeline) {
	AmigaRecords events = {0};
	scan->events = timeline? &events: NULL;
	scan->index = get_index (scan->fs, brk);
	bool ok = scan_records (scan, brk);
	release_index (scan->fs, scan->index);
	if (timeline && !r_break_check (brk)) {
		scan->events = NULL;
		AmigaRecords_sort (&events, compare_records);
		AmigaRecord *record;
		R_VEC_FOREACH (&events, record) {
			if (r_break_check (brk)) {
				ok = false;
				break;
			}
			emit_record (scan, record);
		}
	}
	AmigaRecords_fini (&events);
	return ok;
}

R_IPI bool amiga_cmd_at(RFS *rfs, RFSRoot *root, const char *cmd) {
	if (!rfs->csb.cb_printf) {
		return false;
	}
	if (!strcmp (cmd, "?")) {
		rfs->csb.cb_printf (rfs->csb.cons,
			"m:boot[j]      Inspect boot checksum, code and volume dates\n"
			"m:carve[j]     Scan headers, OFS data chains and FFS lists for mgx\n"
			"m:cache[j]     Scan DOS4/5 directory caches and unused record space\n"
			"m:slack[j]     Show nonzero bytes in unused metadata space\n"
			"m:timeline[j]  Sort live, retained and cached modification dates\n");
		return true;
	}
	bool boot = !strcmp (cmd, "boot") || !strcmp (cmd, "bootj");
	bool timeline = !strcmp (cmd, "timeline") || !strcmp (cmd, "timelinej");
	bool carve = !strcmp (cmd, "carve") || !strcmp (cmd, "carvej");
	bool slack = !strcmp (cmd, "slack") || !strcmp (cmd, "slackj");
	if (!boot && !timeline && !carve && !slack && strcmp (cmd, "cache") && strcmp (cmd, "cachej")) {
		return false;
	}
	bool json = r_str_endswith (cmd, "j");
	PJ *pj = json? pj_new (): NULL;
	if (json && !pj) {
		return true;
	}
	AmigaFS *fs = root->ptr;
	bool ok = true;
	if (boot) {
		ok = inspect_boot (fs, rfs, pj);
	} else {
		AmigaInspect scan = { .fs = fs, .rfs = rfs, .pj = pj, .slack = slack };
		RBreakBind brk = { .user = rfs, .check = inspect_break };
		if (pj) {
			pj_a (pj);
		}
		if (timeline || carve) {
			ok = inspect_headers (&scan, &brk, timeline);
		} else if (slack) {
			ok = scan_volume (fs, NULL, &brk, inspect_slack, &scan);
		} else if (fs->dos == 4 || fs->dos == 5) {
			ok = scan_volume (fs, NULL, &brk, inspect_cache, &scan);
		}
		if (pj) {
			pj_end (pj);
		}
	}
	if (!ok) {
		R_LOG_WARN ("Incomplete Amiga filesystem inspection");
	}
	if (pj && (ok || !boot)) {
		rfs->csb.cb_printf (rfs->csb.cons, "%s\n", pj_string (pj));
	}
	pj_free (pj);
	return true;
}
