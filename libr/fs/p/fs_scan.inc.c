/* SPDX-License-Identifier: MIT */

typedef void (*FSScanBlock)(RFSRoot *root, RList *files, ut64 parent, ut64 offset, ut8 *buf, ut32 left);

static RList *fs_scan_blocks(RFSRoot *root, ut64 parent, ut64 blocks, ut32 stride, FSScanBlock visit) {
	RIOBind *io = &root->iob;
	RIOMap *map = io->map_get_at? io->map_get_at (io->io, root->delta): NULL;
	ut64 end = map? r_itv_end (map->itv): io->desc_size && io->io->desc? io->desc_size (io->io->desc): 0;
	if (!stride || end <= root->delta || end == UT64_MAX) {
		return NULL;
	}
	blocks = R_MIN (blocks, (end - root->delta) / stride);
	ut32 chunk = R_MAX (65536U, stride);
	ut8 *buf = malloc (chunk);
	if (!buf) {
		return NULL;
	}
	RList *files = r_list_newf ((RListFree)r_fs_file_free);
	ut64 offset = 0;
	while (files && blocks) {
		ut32 count = R_MIN (blocks, chunk / stride);
		ut32 size = count * stride;
		if (io->read_at (io->io, root->delta + offset, buf, size) != size) {
			R_LOG_WARN ("Incomplete filesystem evidence scan");
			break;
		}
		ut32 pos;
		for (pos = 0; pos < size; pos += stride) {
			visit (root, files, parent, offset + pos, buf + pos, size - pos);
		}
		offset += size;
		blocks -= count;
	}
	free (buf);
	return files;
}
