/* SPDX-License-Identifier: MIT */

#include "fs_amiga.h"

RFSPlugin r_fs_plugin_ffs = {
	.meta = {
		.name = "ffs",
		.author = "pancake",
		.desc = "Amiga Fast File System",
		.license = "MIT",
	},
	.mount = amiga_mount,
	.umount = amiga_umount,
	.dir = amiga_dir,
	.open = amiga_open,
	.open_id = amiga_open_id,
	.ranges = amiga_ranges,
	.versions = amiga_versions,
	.open_version = amiga_open_version,
	.read = amiga_read,
	.close = amiga_close,
	.extents = amiga_extents,
	.details = amiga_details,
	.cmd_at = amiga_cmd_at,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_FS,
	.data = &r_fs_plugin_ffs,
	.version = R2_VERSION
};
#endif
