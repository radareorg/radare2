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

R_IPI bool amiga_cmd_at(RFS *rfs, RFSRoot *root, const char *cmd) {
	if (!rfs->csb.cb_printf) {
		return false;
	}
	if (!strcmp (cmd, "?")) {
		rfs->csb.cb_printf (rfs->csb.cons, "m:boot[j]  Inspect boot checksum, code and volume dates\n");
		return true;
	}
	if (strcmp (cmd, "boot") && strcmp (cmd, "bootj")) {
		return false;
	}
	PJ *pj = r_str_endswith (cmd, "j")? pj_new (): NULL;
	if (!inspect_boot (root->ptr, rfs, pj)) {
		R_LOG_ERROR ("Cannot read Amiga boot or root block");
	} else if (pj) {
		rfs->csb.cb_printf (rfs->csb.cons, "%s\n", pj_string (pj));
	}
	pj_free (pj);
	return true;
}
