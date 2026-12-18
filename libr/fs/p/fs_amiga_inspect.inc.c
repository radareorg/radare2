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
} AmigaRecord;

typedef struct {
	AmigaFS *fs;
	RFS *rfs;
	PJ *pj;
} AmigaInspect;

static bool inspect_break(void *user) {
	RFS *rfs = user;
	return rfs->csb.is_breaked && rfs->csb.is_breaked (rfs->csb.cons);
}

static bool scan_volume(AmigaFS *fs, const RBreakBind *brk, bool (*visit)(void *, ut32, const ut8 *), void *user) {
	RIOBind *io = &fs->root->iob;
	const ut32 chunk = 65536;
	ut8 *buf = malloc (chunk);
	if (!buf) {
		return false;
	}
	ut32 block = 2;
	bool ok = true;
	while (block < fs->blocks) {
		ut32 count = R_MIN (fs->blocks - block, chunk / fs->block_size);
		ut32 bytes = count * fs->block_size;
		if (r_break_check (brk) || io->read_at (io->io, block_offset (fs, block), buf, bytes) != bytes) {
			ok = false;
			break;
		}
		ut32 i;
		for (i = 0; i < count; i++, block++) {
			if (!visit (user, block, buf + i * fs->block_size)) {
				ok = false;
				goto done;
			}
		}
	}
done:
	free (buf);
	return ok;
}

static void show_record(AmigaInspect *scan, const AmigaRecord *record) {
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
}

static bool read_comment(const ut8 *src, size_t left, char *out) {
	if (!left || *src > 79 || *src >= left) {
		return false;
	}
	ut32 i, len = *src++;
	for (i = 0; i < len; i++) {
		ut8 ch = src[i];
		out += r_utf8_encode ((ut8 *)out, ch < 32 || (ch >= 127 && ch < 160)? '?': ch);
	}
	*out = 0;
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
			|| !read_name (p + 23, 30, entry->name)
			|| !read_comment (p + comment, left - comment, record->comment)) {
		return 0;
	}
	entry->protection = r_read_be32 (p + 8);
	entry->owner = r_read_be32 (p + 12);
	ut8 date[12];
	r_write_be32 (date, r_read_be16 (p + 16));
	r_write_be32 (date + 4, r_read_be16 (p + 18));
	r_write_be32 (date + 8, r_read_be16 (p + 20));
	entry->time = amiga_time (date);
	return entry->time? (comment + 2 + p[comment]) & ~1U: 0;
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
	while (at + 26 <= fs->block_size) {
		AmigaRecord record = { .entry.parent = parent, .offset = block_offset (fs, block) + at };
		ut32 len = cache_record (fs, buf + at, fs->block_size - at, &record);
		if (len) {
			record.source = count? "cache": "cache-slack";
			show_record (scan, &record);
			if (count) {
				count--;
			}
			at += len;
		} else {
			// A damaged record loses framing. Later word-aligned records are only candidates.
			count = 0;
			at += 2;
		}
	}
	return true;
}

R_IPI bool amiga_cmd_at(RFS *rfs, RFSRoot *root, const char *cmd) {
	if (!rfs->csb.cb_printf) {
		return false;
	}
	if (!strcmp (cmd, "?")) {
		rfs->csb.cb_printf (rfs->csb.cons,
			"m:boot[j]   Inspect boot checksum, code and volume dates\n"
			"m:cache[j]  Scan DOS4/5 directory caches and unused record space\n");
		return true;
	}
	bool boot = !strcmp (cmd, "boot") || !strcmp (cmd, "bootj");
	if (!boot && strcmp (cmd, "cache") && strcmp (cmd, "cachej")) {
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
		AmigaInspect scan = { .fs = fs, .rfs = rfs, .pj = pj };
		RBreakBind brk = { .user = rfs, .check = inspect_break };
		if (pj) {
			pj_a (pj);
		}
		if (fs->dos == 4 || fs->dos == 5) {
			ok = scan_volume (fs, &brk, inspect_cache, &scan);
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
