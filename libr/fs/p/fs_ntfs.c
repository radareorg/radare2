/* radare - LGPL - Copyright 2011-2025 pancake, MiKi (mikelloc) */

#include <r_userconf.h>
#include <r_fs.h>

#define FSP(x) ntfs_##x
#define FSS(x) x##_ntfs
#define FSNAME "ntfs"
#define FSDESC "NTFS filesystem"
#define FSPRFX ntfs
#define FSIPTR grub_ntfs_fs

#if WITH_GPL

R_PACKED(
typedef struct {
	ut8 jump[3];
	char oem_id[8];
	ut16 bytes_per_sector;
	ut8 sectors_per_cluster;
	ut16 reserved_sectors;
	ut8 unused1[3];
	ut16 unused2;
	ut8 media_descriptor;
	ut16 unused3;
	ut16 sectors_per_track;
	ut16 num_heads;
	ut32 hidden_sectors;
	ut32 unused4;
	ut32 unused5;
	ut64 total_sectors;
	ut64 mft_cluster;
	ut64 mft_mirror_cluster;
	st8 clusters_per_mft_record;
	ut8 unused6[3];
	st8 clusters_per_index_block;
	ut8 unused7[3];
	ut64 volume_serial;
	ut32 checksum;
}) ntfs_bpb_t;

// Convert NTFS FILETIME (100-nanosecond intervals since 1601-01-01) to Unix time
static time_t ntfs_filetime_to_unix(ut64 filetime) {
	// NTFS epoch (1601-01-01) to Unix epoch (1970-01-01) is 11644473600 seconds
	const ut64 ntfs_epoch_offset = 11644473600ULL;
	ut64 seconds = filetime / 10000000ULL;
	if (seconds < ntfs_epoch_offset) {
		return 0;
	}
	return (time_t)(seconds - ntfs_epoch_offset);
}

static ut32 ntfs_clusters_to_size(st8 clusters, ut32 cluster_size) {
	if (clusters > 0) {
		return clusters * cluster_size;
	}
	return (-clusters < 32)? 1U << -clusters: 0;
}

static void details_ntfs(RFSRoot *root, RStrBuf *sb);
#define FSDETAILS details_ntfs
#endif

#include "fs_grub_reader.inc.c"

#if WITH_GPL
#include "fs_ntfs_forensic.inc.c"

static bool ntfs_volume_record(NtfsFS *fs, ut64 mft_cluster, ut8 *record) {
	if (fs->native) {
		return ntfs_record (fs, 3, record);
	}
	// GRUB-only mounts have no MFT run map.
	ut64 offset;
	return mft_cluster < fs->clusters
		&& !r_add_overflow_ut64 (mft_cluster * fs->cluster_size, 3 * fs->record_size, &offset)
		&& ntfs_disk (fs, offset, record, fs->record_size) && ntfs_record_fixup (fs, 3, record);
}

static void details_ntfs(RFSRoot *root, RStrBuf *sb) {
	ntfs_bpb_t bpb;
	if (root->iob.read_at (root->iob.io, root->delta, (ut8 *)&bpb, sizeof (bpb)) != sizeof (bpb)) {
		r_strbuf_append (sb, "ERROR: Could not read NTFS boot sector\n");
		return;
	}

	char oem_id[9] = {0};
	int i;
	memcpy (oem_id, bpb.oem_id, 8);
	if (memcmp (oem_id, "NTFS    ", 8) != 0) {
		r_strbuf_append (sb, "ERROR: Invalid NTFS signature\n");
		return;
	}
	// Trim trailing spaces and non-printable characters
	for (i = 7; i >= 0 && (oem_id[i] == ' ' || oem_id[i] < 32); i--) {
		oem_id[i] = 0;
	}

	ut16 bytes_per_sector = r_read_le16 ((ut8 *)&bpb.bytes_per_sector);
	ut8 sectors_per_cluster = bpb.sectors_per_cluster;
	ut64 total_sectors = r_read_le64 ((ut8 *)&bpb.total_sectors);
	ut64 mft_cluster = r_read_le64 ((ut8 *)&bpb.mft_cluster);
	ut64 mft_mirror_cluster = r_read_le64 ((ut8 *)&bpb.mft_mirror_cluster);
	ut64 volume_serial = r_read_le64 ((ut8 *)&bpb.volume_serial);

	ut32 cluster_size = bytes_per_sector * sectors_per_cluster;
	ut64 total_size = total_sectors * bytes_per_sector;

	const ut32 mft_record_size = ntfs_clusters_to_size (bpb.clusters_per_mft_record, cluster_size);
	const ut32 index_block_size = ntfs_clusters_to_size (bpb.clusters_per_index_block, cluster_size);

	char *volume_label = NULL;
	ut64 creation_time = 0;
	ut64 modification_time = 0;

	ut8 version_major = 0;
	ut8 version_minor = 0;
	ut16 volume_flags = 0;

	NtfsFS *fs = root->ptr;
	ut8 *mft_record = mft_record_size == fs->record_size? malloc (fs->record_size): NULL;
	if (mft_record && ntfs_volume_record (fs, mft_cluster, mft_record)) {
		ut32 offset = r_read_le16 (mft_record + 20);
		const ut8 *attr;
		while (ntfs_attribute (mft_record, &offset, &attr) == R_FS_WALK_STOPPED) {
			if (attr[8]) {
				continue;
			}
			const ut32 len = r_read_le32 (attr + 16);
			const ut8 *value = attr + r_read_le16 (attr + 20);
			switch (r_read_le32 (attr)) {
			case 0x10: // $STANDARD_INFORMATION
				if (len >= 36) {
					creation_time = r_read_le64 (value);
					modification_time = r_read_le64 (value + 8);
				}
				break;
			case 0x60: // $VOLUME_NAME
				if (!(len % sizeof (ut16))) {
					const ut32 units = len / sizeof (ut16);
					free (volume_label);
					volume_label = ntfs_decode_name (value, units, "");
				}
				break;
			case 0x70: // $VOLUME_INFORMATION
				if (len >= 12) {
					version_major = value[8];
					version_minor = value[9];
					volume_flags = r_read_le16 (value + 10);
				}
				break;
			}
		}
	}
	free (mft_record);

	r_strbuf_append (sb, "Filesystem Type: NTFS\n");
	r_strbuf_appendf (sb, "OEM ID: %s\n", oem_id);

	if (R_STR_ISNOTEMPTY (volume_label)) {
		r_strbuf_appendf (sb, "Volume Label: %s\n", volume_label);
	}
	free (volume_label);

	r_strbuf_appendf (sb, "Volume Serial Number: %016"PFMT64x"\n", volume_serial);

	if (version_major) {
		r_strbuf_appendf (sb, "NTFS Version: %u.%u\n", version_major, version_minor);
		r_strbuf_appendf (sb, "Volume Flags: 0x%04x%s\n", volume_flags, (volume_flags & 1)? " (dirty)": "");
	}

	if (creation_time) {
		time_t t = ntfs_filetime_to_unix (creation_time);
		struct tm *tm = gmtime (&t);
		if (tm) {
			r_strbuf_appendf (sb, "Volume Creation Time: %04d-%02d-%02d %02d:%02d:%02d\n",
				tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
				tm->tm_hour, tm->tm_min, tm->tm_sec);
		}
	}
	if (modification_time) {
		time_t t = ntfs_filetime_to_unix (modification_time);
		struct tm *tm = gmtime (&t);
		if (tm) {
			r_strbuf_appendf (sb, "Volume Modification Time: %04d-%02d-%02d %02d:%02d:%02d\n",
				tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
				tm->tm_hour, tm->tm_min, tm->tm_sec);
		}
	}

	r_strbuf_appendf (sb, "Bytes per Sector: %u\n", bytes_per_sector);
	r_strbuf_appendf (sb, "Sectors per Cluster: %u\n", sectors_per_cluster);
	r_strbuf_appendf (sb, "Cluster Size: %u bytes\n", cluster_size);
	r_strbuf_appendf (sb, "Total Sectors: %"PFMT64u"\n", total_sectors);
	r_strbuf_appendf (sb, "Total Size: %"PFMT64u" bytes (%.2f MB)\n", total_size, (double)total_size / (1024.0 * 1024.0));
	r_strbuf_appendf (sb, "MFT Cluster: %"PFMT64u"\n", mft_cluster);
	r_strbuf_appendf (sb, "MFT Offset: 0x%"PFMT64x"\n", mft_cluster * cluster_size);
	r_strbuf_appendf (sb, "MFT Mirror Cluster: %"PFMT64u"\n", mft_mirror_cluster);
	r_strbuf_appendf (sb, "MFT Record Size: %u bytes\n", mft_record_size);
	r_strbuf_appendf (sb, "Index Block Size: %u bytes\n", index_block_size);
	r_strbuf_appendf (sb, "Media Descriptor: 0x%02x\n", bpb.media_descriptor);
}
#endif

RFSPlugin r_fs_plugin_ntfs = {
	.meta = {
		.name = FSNAME,
		.author = "pancake",
		.desc = FSDESC,
		.license = "GPL-3.0-only",
	},
#if WITH_GPL
	.open = FSP(_forensic_open),
	.read = FSP(_forensic_read),
	.close = FSP(_forensic_close),
	.dir = FSP(_forensic_dir),
	.open_id = FSP(_forensic_open_id),
	.extents = FSP(_forensic_extents),
	.ranges = FSP(_forensic_ranges),
	.mount = FSP(_forensic_mount),
	.umount = FSP(_forensic_umount),
	.details = FSP(details),
#endif
};
