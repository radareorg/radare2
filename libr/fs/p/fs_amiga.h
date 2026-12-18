/* SPDX-License-Identifier: MIT */

#ifndef R_FS_AMIGA_H
#define R_FS_AMIGA_H

#include <r_fs.h>

R_IPI bool amiga_cmd_at(RFS *fs, RFSRoot *root, const char *cmd);
R_IPI bool amiga_mount(RFSRoot *root);
R_IPI void amiga_umount(RFSRoot *root);
R_IPI RList *amiga_dir(RFSRoot *root, const char *path, ut64 id, int view);
R_IPI RFSFile *amiga_open(RFSRoot *root, const char *path, bool create);
R_IPI RFSFile *amiga_open_id(RFSRoot *root, ut64 id, ut32 flags);
R_IPI int amiga_ranges(RFSRoot *root, ut32 flags, RFSRangeCb cb, void *user);
R_IPI int amiga_versions(RFSRoot *root, const char *path, ut64 id, RFSVersionCb cb, void *user, const RBreakBind *brk);
R_IPI RFSFile *amiga_open_version(RFSRoot *root, const RFSVersionRef *ref);
R_IPI int amiga_read(RFSFile *file, ut64 off, int len);
R_IPI void amiga_close(RFSFile *file);
R_IPI int amiga_extents(RFSFile *file, RFSRangeCb cb, void *user);
R_IPI void amiga_details(RFSRoot *root, RStrBuf *sb);

#endif
