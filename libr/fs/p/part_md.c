/* radare2 - LGPL - Copyright 2026 - pancake */

// On-disk fields are defined in Linux's include/uapi/linux/raid/md_p.h.
#define MD_MAGIC 0xa92b4efc
#define MD_SECTOR_SIZE 512
#define MD_SUPERBLOCK_SIZE 4096
#define MD_LEGACY_RESERVE 65536
#define MD_LEGACY_MAX_DISKS 27
#define MD_LEGACY_CHECKSUM_OFFSET 152
#define MD_HEADER_SIZE 256
#define MD_CHECKSUM_OFFSET 216
#define MD_PARTITION_TYPE 0xfd

static ut32 md_checksum(const ut8 *sb, int length, int checksum_offset, bool big_endian) {
	ut64 sum = 0;
	int i;
	for (i = 0; i + 4 <= length; i += 4) {
		if (i != checksum_offset) {
			sum += r_read_ble32 (sb + i, big_endian);
		}
	}
	if (i < length) {
		sum += r_read_le16 (sb + i);
	}
	return (ut32)sum + (sum >> 32);
}

static ut32 md_legacy_checksum_fold(ut32 sum) {
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16);
}

static bool md_legacy_valid(const ut8 *sb, ut64 offset) {
	const bool big_endian = r_read_be32 (sb) == MD_MAGIC;
	if (r_read_ble32 (sb, big_endian) != MD_MAGIC || r_read_ble32 (sb + 4, big_endian)) {
		return false;
	}
	const ut32 minor = r_read_ble32 (sb + 8, big_endian);
	const ut32 disks = r_read_ble32 (sb + 40, big_endian);
	const st32 level = (st32)r_read_ble32 (sb + 28, big_endian);
	if ((minor != 90 && minor != 91) || !disks || disks > MD_LEGACY_MAX_DISKS
			|| (level >= 1 && r_read_ble32 (sb + 32, big_endian) > offset / 1024)) {
		return false;
	}
	const ut32 sum = md_checksum (sb, MD_SUPERBLOCK_SIZE, MD_LEGACY_CHECKSUM_OFFSET, big_endian);
	const ut32 stored = r_read_ble32 (sb + MD_LEGACY_CHECKSUM_OFFSET, big_endian);
	return md_legacy_checksum_fold (sum) == md_legacy_checksum_fold (stored);
}

static int md_v1_size(const ut8 *sb, ut64 offset, ut64 length, bool at_end) {
	const ut32 roles = r_read_le32 (sb + 220);
	const ut64 super_sector = offset / MD_SECTOR_SIZE;
	if (r_read_le32 (sb) != MD_MAGIC || r_read_le32 (sb + 4) != 1
			|| !r_read_le32 (sb + 92) || roles > (MD_SUPERBLOCK_SIZE - MD_HEADER_SIZE) / 2
			|| r_read_le64 (sb + 144) != super_sector) {
		return 0;
	}
	const int size = MD_HEADER_SIZE + 2 * roles;
	const ut64 sectors = length / MD_SECTOR_SIZE;
	const ut64 data_start = r_read_le64 (sb + 128);
	const ut64 data_size = r_read_le64 (sb + 136);
	const ut64 header_sectors = (size + MD_SECTOR_SIZE - 1) / MD_SECTOR_SIZE;
	if (data_start > sectors || data_size < 10 || data_size > sectors - data_start
			|| (at_end? data_size > super_sector: data_start < super_sector + header_sectors)) {
		return 0;
	}
	return md_checksum (sb, size, MD_CHECKSUM_OFFSET, false) == r_read_le32 (sb + MD_CHECKSUM_OFFSET)
		? size: 0;
}

static void md_probe_member(RBuffer *buf, RList *found, ut64 start, ut64 length) {
	const ut64 aligned_end = length & ~((ut64)MD_SUPERBLOCK_SIZE - 1);
	const ut64 legacy_end = length & ~((ut64)MD_LEGACY_RESERVE - 1);
	const ut64 tail = aligned_end >= 2 * MD_SUPERBLOCK_SIZE? aligned_end - 2 * MD_SUPERBLOCK_SIZE: UT64_MAX;
	const ut64 legacy = legacy_end? legacy_end - MD_LEGACY_RESERVE: UT64_MAX;
	const struct {
		ut64 offset;
		bool at_end;
		bool legacy;
	} candidates[] = {
		{ MD_SUPERBLOCK_SIZE, false, false },
		{ 0, false, false },
		{ tail, true, false },
		{ legacy, true, true },
	};
	ut8 sb[MD_SUPERBLOCK_SIZE];
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (candidates); i++) {
		const ut64 offset = candidates[i].offset;
		if (offset > length || sizeof (sb) > length - offset) {
			continue;
		}
		const ut64 absolute = start + offset;
		if (r_buf_read_at (buf, absolute, sb, sizeof (sb)) != sizeof (sb)) {
			continue;
		}
		int size;
		if (candidates[i].legacy) {
			size = md_legacy_valid (sb, offset)? MD_SUPERBLOCK_SIZE: 0;
		} else {
			size = md_v1_size (sb, offset, length, candidates[i].at_end);
		}
		if (!size) {
			continue;
		}
		RListIter *iter = NULL;
		RFSPartition *part;
		r_list_foreach (found, iter, part) {
			if (part->start == absolute) {
				break;
			}
		}
		if (!iter) {
			part = r_fs_partition_new (r_list_length (found), absolute, size);
			part->type = MD_PARTITION_TYPE;
			if (!r_list_append (found, part)) {
				r_fs_partition_free (part);
			}
		}
	}
}

static int md_read_at(void *user, ut64 offset, ut8 *buf, int length) {
	return r_buf_read_at (user, offset, buf, length);
}

static RList *md_partition_ranges(RBuffer *buf) {
	RList *ranges = r_list_newf ((RListFree)r_fs_partition_free);
	const FSPartitionReader reader = { buf, md_read_at };
	const ut64 sector_sizes[] = { MD_SECTOR_SIZE, MD_SUPERBLOCK_SIZE };
	ut8 signature[GPT_SIGNATURE_LEN];
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (sector_sizes); i++) {
		const ut64 sector_size = sector_sizes[i];
		if (r_buf_read_at (buf, sector_size, signature, sizeof (signature)) == sizeof (signature)
				&& !memcmp (signature, GPT_SIGNATURE, sizeof (signature))) {
			parse_gpt_partitions (&reader, fs_parhook, ranges, sector_size);
			return ranges;
		}
	}
	if (r_buf_read_at (buf, 510, signature, 2) == 2 && r_read_le16 (signature) == 0xaa55) {
		int part_index = 0;
		parse_mbr_partitions (&reader, fs_parhook, ranges, true, &part_index);
	}
	return ranges;
}

static RList *fs_partitions_md(RFS *fs, ut64 offset) {
	RIOBind *iob = &fs->iob;
	RIODesc *desc = iob->io? iob->io->desc: NULL;
	if (!desc || !iob->fd_size || !iob->fd_seek || !iob->fd_read) {
		return NULL;
	}
	const int fd = desc->fd;
	const ut64 cursor = iob->fd_seek (iob->io, fd, 0, R_IO_SEEK_CUR);
	RBuffer *buf = r_buf_new_with_io (iob, fd);
	if (!buf) {
		return NULL;
	}
	if (cursor <= ST64_MAX) {
		iob->fd_seek (iob->io, fd, cursor, R_IO_SEEK_SET);
	}
	const ut64 size = r_buf_size (buf);
	if (size > ST64_MAX || offset > size) {
		r_unref (buf);
		return NULL;
	}
	RList *found = r_list_newf ((RListFree)r_fs_partition_free);
	RList *ranges = md_partition_ranges (buf);
	RListIter *iter;
	RFSPartition *part;
	bool matched = false;
	r_list_foreach (ranges, iter, part) {
		if ((offset && part->start != offset) || !part->start || part->start >= size || part->type == 0xee) {
			continue;
		}
		matched = true;
		if (part->length && part->length <= size - part->start) {
			md_probe_member (buf, found, part->start, part->length);
		}
	}
	if (!offset || !matched) {
		md_probe_member (buf, found, offset, size - offset);
	}
	r_list_free (ranges);
	r_unref (buf);
	return found;
}
