/* xfs.c - XFS.  */
/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2005,2006,2007,2008,2009  Free Software Foundation, Inc.
 *
 *  GRUB is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *(at your option) any later version.
 *
 *  GRUB is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GRUB.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <grub/err.h>
#include <grub/file.h>
#include <grub/mm.h>
#include <grub/misc.h>
#include <grub/disk.h>
#include <grub/types.h>
#include <grub/fshelp.h>
#include <r_types.h>

#define XFS_INODE_EXTENTS 9
#define GRUB_XFS_MAX_SYMLNK_LEN 4096

#define XFS_INODE_FORMAT_INO 1
#define XFS_INODE_FORMAT_EXT 2
#define XFS_INODE_FORMAT_BTREE 3
#define XFS_DIR2_LEAF_OFFSET (1ULL << 35)
#define XFS_NO_BLOCK ((grub_uint64_t)-1)

R_PACKED(
	struct grub_xfs_sblock {
		grub_uint8_t magic[4];
		grub_uint32_t bsize;
		grub_uint8_t unused1[24];
		grub_uint16_t uuid[8];
		grub_uint8_t unused2[8];
		grub_uint64_t rootino;
		grub_uint8_t unused3[20];
		grub_uint32_t agsize;
		grub_uint8_t unused4[20];
		grub_uint8_t label[12];
		grub_uint8_t log2_bsize;
		grub_uint8_t log2_sect;
		grub_uint8_t log2_inode;
		grub_uint8_t log2_inop;
		grub_uint8_t log2_agblk;
		grub_uint8_t unused6[67];
		grub_uint8_t log2_dirblk;
	});

R_PACKED(
	struct grub_xfs_dir_header {
		grub_uint8_t count;
		grub_uint8_t smallino;
		R_PACKED (
			union {
				grub_uint32_t i4;
				grub_uint64_t i8;
			})
		parent;
	});

R_PACKED(
	struct grub_xfs_dir_entry {
		grub_uint8_t len;
		grub_uint16_t offset;
		char name[1];
		/* Inode number follows, 32 bits.  */
	});

R_PACKED(
	struct grub_xfs_dir2_entry {
		grub_uint64_t inode;
		grub_uint8_t len;
	});

typedef grub_unaligned_uint32_t grub_xfs_extent[4];

R_PACKED(
	struct grub_xfs_btree_node {
		grub_uint8_t magic[4];
		grub_uint16_t level;
		grub_uint16_t numrecs;
		grub_uint64_t left;
		grub_uint64_t right;
		grub_uint64_t keys[1];
	});

R_PACKED(
	struct grub_xfs_btree_root {
		grub_uint16_t level;
		grub_uint16_t numrecs;
		grub_unaligned_uint64_t keys[1];
	});

R_PACKED(
	struct grub_xfs_inode {
		grub_uint8_t magic[2];
		grub_uint16_t mode;
		grub_uint8_t version;
		grub_uint8_t format;
		grub_uint8_t unused2[50];
		grub_uint64_t size;
		grub_uint64_t nblocks;
		grub_uint32_t extsize;
		grub_uint32_t nextents;
		grub_uint8_t unused3[20];
		R_PACKED (
			union {
				char raw[156];
				struct dir {
					struct grub_xfs_dir_header dirhead;
					struct grub_xfs_dir_entry direntry[1];
				} dir;
				grub_xfs_extent extents[XFS_INODE_EXTENTS];
				struct grub_xfs_btree_root btree;
			})
		data;
	});

R_PACKED(
	struct grub_xfs_dirblock_tail {
		grub_uint32_t leaf_count;
		grub_uint32_t leaf_stale;
	});

struct grub_fshelp_node {
	struct grub_xfs_data *data;
	grub_uint64_t ino;
	int inode_read;
	struct grub_xfs_inode inode;
};

struct grub_xfs_data {
	struct grub_xfs_sblock sblock;
	grub_disk_t disk;
	int pos;
	int bsize;
	grub_uint32_t agsize;
	struct grub_fshelp_node diropen;
};

/* Filetype information as used in inodes.  */
#define FILETYPE_INO_MASK 0170000
#define FILETYPE_INO_REG 0100000
#define FILETYPE_INO_DIRECTORY 0040000
#define FILETYPE_INO_SYMLINK 0120000

#define GRUB_XFS_INO_AGBITS(data) \
	((data)->sblock.log2_agblk + (data)->sblock.log2_inop)
#define GRUB_XFS_INO_INOINAG(data, ino) \
	(grub_be_to_cpu64 (ino) &((1LL << GRUB_XFS_INO_AGBITS (data)) - 1))
#define GRUB_XFS_INO_AG(data, ino) \
	(grub_be_to_cpu64 (ino) >> GRUB_XFS_INO_AGBITS (data))

#define GRUB_XFS_FSB_TO_BLOCK(data, fsb) \
	(((fsb) >> (data)->sblock.log2_agblk) *(data)->agsize + ((fsb) &((1LL << (data)->sblock.log2_agblk) - 1)))

#define GRUB_XFS_EXTENT_OFFSET(exts, ex) \
	((grub_uint64_t)(grub_be_to_cpu32 (exts[ex][0]) & 0x7fffffffU) << 23 | grub_be_to_cpu32 (exts[ex][1]) >> 9)

#define GRUB_XFS_EXTENT_BLOCK(exts, ex) \
	((grub_uint64_t) (grub_be_to_cpu32 (exts[ex][1]) &(0x1ff)) << 43 | (grub_uint64_t)grub_be_to_cpu32 (exts[ex][2]) << 11 | grub_be_to_cpu32 (exts[ex][3]) >> 21)

#define GRUB_XFS_EXTENT_SIZE(exts, ex) \
	(grub_be_to_cpu32 (exts[ex][3]) &((1 << 20) - 1))

#define GRUB_XFS_ROUND_TO_DIRENT(pos) ((((pos) + 8 - 1) / 8) * 8)
#define GRUB_XFS_NEXT_DIRENT(pos, len) \
	(pos) + GRUB_XFS_ROUND_TO_DIRENT (8 + 1 + len + 2)

static inline grub_uint64_t
grub_xfs_inode_block(struct grub_xfs_data *data,
	grub_uint64_t ino) {
	grub_uint64_t inoinag = GRUB_XFS_INO_INOINAG (data, ino);
	grub_uint64_t ag = GRUB_XFS_INO_AG (data, ino);
	grub_uint64_t block;

	block = (inoinag >> data->sblock.log2_inop) + ag * data->agsize;
	block <<= (data->sblock.log2_bsize - GRUB_DISK_SECTOR_BITS);
	return block;
}

static inline int
grub_xfs_inode_offset(struct grub_xfs_data *data,
	grub_uint64_t ino) {
	int inoag = GRUB_XFS_INO_INOINAG (data, ino);
	return ((inoag &((1 << data->sblock.log2_inop) - 1)) << data->sblock.log2_inode);
}

static grub_err_t
grub_xfs_read_inode(struct grub_xfs_data *data, grub_uint64_t ino, struct grub_xfs_inode *inode) {
	grub_uint64_t block = grub_xfs_inode_block (data, ino);
	int offset = grub_xfs_inode_offset (data, ino);

	/* Read the inode.  */
	if (grub_disk_read (data->disk, block, offset, 1 << data->sblock.log2_inode, inode)) {
		return grub_errno;
	}

	if (strncmp ((char *)inode->magic, "IN", 2)) {
		return grub_error (GRUB_ERR_BAD_FS, "not a correct XFS inode");
	}

	return 0;
}

static inline bool records_fit(const void *recs, const char *end, int nrec, size_t recsize) {
	return nrec >= 0 && nrec <= (end - (const char *)recs) / (ptrdiff_t)recsize;
}

/* Map FILEBLOCK to a disk block, 0 for a hole.  If NEXT is set, it gets
the first mapped file block after FILEBLOCK that the lookup saw, or
XFS_NO_BLOCK when there is none, so callers can skip holes.  */
static grub_disk_addr_t
grub_xfs_map_block(grub_fshelp_node_t node, grub_disk_addr_t fileblock, grub_uint64_t *next) {
	struct grub_xfs_btree_node *leaf = 0;
	const char *end = (const char *)&node->inode + (1 << node->data->sblock.log2_inode);
	int ex, nrec;
	grub_xfs_extent *exts;
	grub_uint64_t ret = 0;

	if (next) {
		*next = XFS_NO_BLOCK;
	}
	if (node->inode.format == XFS_INODE_FORMAT_BTREE) {
		grub_unaligned_uint64_t *keys;
		int level = grub_be_to_cpu16 (node->inode.data.btree.level);

		leaf = grub_malloc (node->data->bsize);
		if (leaf == 0) {
			return 0;
		}

		nrec = grub_be_to_cpu16 (node->inode.data.btree.numrecs);
		keys = &node->inode.data.btree.keys[0];
		do {
			int i;

			// nrec keys are followed by nrec block numbers
			if (!records_fit (keys, end, nrec, 2 * sizeof (*keys))) {
				grub_free (leaf);
				grub_error (GRUB_ERR_BAD_FS, "invalid number of XFS BMAP keys");
				return 0;
			}
			for (i = 0; i < nrec; i++) {
				if (fileblock < grub_be_to_cpu64 (keys[i])) {
					break;
				}
			}

			if (next && i < nrec && grub_be_to_cpu64 (keys[i]) < *next) {
				*next = grub_be_to_cpu64 (keys[i]);
			}
			/* Sparse block.  */
			if (i == 0) {
				grub_free (leaf);
				return 0;
			}

			if (grub_disk_read (node->data->disk,
				grub_be_to_cpu64 (keys[i - 1 + nrec])
					<< (node->data->sblock.log2_bsize - GRUB_DISK_SECTOR_BITS),
				0,
				node->data->bsize,
				leaf)) {
				grub_free (leaf);
				return 0;
			}

			// each child is one level below its parent, so cycles cannot loop forever
			if (strncmp ((char *)leaf->magic, "BMAP", 4) || grub_be_to_cpu16 (leaf->level) != --level) {
				grub_free (leaf);
				grub_error (GRUB_ERR_BAD_FS, "not a correct XFS BMAP node");
				return 0;
			}

			nrec = grub_be_to_cpu16 (leaf->numrecs);
			keys = &leaf->keys[0];
			end = (const char *)leaf + node->data->bsize;
		} while (leaf->level);
		exts = (grub_xfs_extent *)keys;
	} else if (node->inode.format == XFS_INODE_FORMAT_EXT) {
		nrec = grub_be_to_cpu32 (node->inode.nextents);
		exts = &node->inode.data.extents[0];
	} else {
		grub_error (GRUB_ERR_NOT_IMPLEMENTED_YET,
			"XFS does not support inode format %d yet",
			node->inode.format);
		return 0;
	}
	if (!records_fit (exts, end, nrec, sizeof (grub_xfs_extent))) {
		grub_free (leaf);
		grub_error (GRUB_ERR_BAD_FS, "invalid number of XFS extents");
		return 0;
	}

	/* Iterate over each extent to figure out which extent has
	the block we are looking for.  */
	for (ex = 0; ex < nrec; ex++) {
		grub_uint64_t start = GRUB_XFS_EXTENT_BLOCK (exts, ex);
		grub_uint64_t offset = GRUB_XFS_EXTENT_OFFSET (exts, ex);
		grub_uint64_t size = GRUB_XFS_EXTENT_SIZE (exts, ex);

		/* Sparse block, extents are sorted so this one is the next mapped.  */
		if (fileblock < offset) {
			if (next && offset < *next) {
				*next = offset;
			}
			break;
		} else if (fileblock < offset + size) {
			ret = (fileblock - offset + start);
			break;
		}
	}

	grub_free (leaf);
	return GRUB_XFS_FSB_TO_BLOCK (node->data, ret);
}

static grub_disk_addr_t
grub_xfs_read_block(grub_fshelp_node_t node, grub_disk_addr_t fileblock) {
	return grub_xfs_map_block (node, fileblock, NULL);
}

/* Read directory block BLK into BUF with one lookup per filesystem block.
Return 1 when read, 0 when its first block is a hole (NEXT gets the next
mapped file block, or XFS_NO_BLOCK), -1 on error.  */
static int
grub_xfs_read_dirblock(grub_fshelp_node_t dir, grub_uint64_t blk, char *buf, grub_uint64_t *next) {
	struct grub_xfs_data *data = dir->data;
	const int nblocks = 1 << data->sblock.log2_dirblk;
	const int log2_sectors = data->sblock.log2_bsize - GRUB_DISK_SECTOR_BITS;
	const grub_uint64_t fileblock = blk << data->sblock.log2_dirblk;
	int i;

	for (i = 0; i < nblocks; i++) {
		char *dst = buf + ((grub_size_t)i << data->sblock.log2_bsize);
		grub_disk_addr_t block = grub_xfs_map_block (dir, fileblock + i, i? NULL: next);
		if (!block) {
			if (grub_errno) {
				return -1;
			}
			if (!i) {
				return 0;
			}
			grub_memset (dst, 0, data->bsize);
			continue;
		}
		if (grub_disk_read (data->disk, block << log2_sectors, 0, data->bsize, dst)) {
			return -1;
		}
	}
	return 1;
}

/* Read LEN bytes from the file described by DATA starting with byte
POS.  Return the amount of read bytes in READ.  */
static grub_ssize_t
grub_xfs_read_file(grub_fshelp_node_t node,
	void (*read_hook) (grub_disk_addr_t sector,
		unsigned offset,
		unsigned length,
		void *closure),
	void *closure,
	int flags,
	grub_off_t pos,
	grub_size_t len,
	char *buf) {
	return grub_fshelp_read_file (node->data->disk, node, read_hook, closure, flags, pos, len, buf, grub_xfs_read_block, grub_be_to_cpu64 (node->inode.size), node->data->sblock.log2_bsize - GRUB_DISK_SECTOR_BITS);
}

static char *
grub_xfs_read_symlink(grub_fshelp_node_t node) {
	/* Clamp corrupt sizes and keep whatever part of the target can be read.  */
	const grub_size_t size = R_MIN (grub_be_to_cpu64 (node->inode.size), GRUB_XFS_MAX_SYMLNK_LEN);

	switch (node->inode.format) {
	case XFS_INODE_FORMAT_INO:
		return grub_strndup (node->inode.data.raw, R_MIN (size, sizeof (node->inode.data.raw)));

	case XFS_INODE_FORMAT_EXT:
		{
			char *symlink;
			grub_ssize_t numread;

			symlink = grub_malloc (size + 1);
			if (!symlink) {
				return 0;
			}

			numread = grub_xfs_read_file (node, 0, 0, 0, 0, size, symlink);
			if (numread < 0) {
				grub_free (symlink);
				return 0;
			}
			symlink[numread] = '\0';
			return symlink;
		}
	}

	return 0;
}

static enum grub_fshelp_filetype
grub_xfs_mode_to_filetype(grub_uint16_t mode) {
	if ((grub_be_to_cpu16 (mode) & FILETYPE_INO_MASK) == FILETYPE_INO_DIRECTORY) {
		return GRUB_FSHELP_DIR;
	} else if ((grub_be_to_cpu16 (mode) & FILETYPE_INO_MASK) == FILETYPE_INO_SYMLINK) {
		return GRUB_FSHELP_SYMLINK;
	} else if ((grub_be_to_cpu16 (mode) & FILETYPE_INO_MASK) == FILETYPE_INO_REG) {
		return GRUB_FSHELP_REG;
	}
	return GRUB_FSHELP_UNKNOWN;
}

struct grub_xfs_iterate_dir_closure {
	int (*hook) (const char *filename,
		enum grub_fshelp_filetype filetype,
		grub_fshelp_node_t node,
		void *closure);
	void *closure;
	struct grub_fshelp_node *diro;
};

static int
call_hook(grub_uint64_t ino, const char *filename, struct grub_xfs_iterate_dir_closure *c) {
	struct grub_fshelp_node *fdiro;

	fdiro = grub_malloc (sizeof (struct grub_fshelp_node) - sizeof (struct grub_xfs_inode) + (1 << c->diro->data->sblock.log2_inode));
	if (!fdiro) {
		return 0;
	}

	/* The inode should be read, otherwise the filetype can
	not be determined.  */
	fdiro->ino = ino;
	fdiro->inode_read = 1;
	fdiro->data = c->diro->data;
	grub_xfs_read_inode (fdiro->data, ino, &fdiro->inode);

	if (c->hook) {
		return c->hook (filename,
			grub_xfs_mode_to_filetype (fdiro->inode.mode),
			fdiro,
			c->closure);
	}
	return 0;
}

static int
grub_xfs_iterate_dir(grub_fshelp_node_t dir,
	int (*hook) (const char *filename,
		enum grub_fshelp_filetype filetype,
		grub_fshelp_node_t node,
		void *closure),
	void *closure) {
	struct grub_fshelp_node *diro = (struct grub_fshelp_node *)dir;
	struct grub_xfs_iterate_dir_closure c;

	c.hook = hook;
	c.closure = closure;
	c.diro = diro;
	switch (diro->inode.format) {
	case XFS_INODE_FORMAT_INO:
		{
			struct grub_xfs_dir_entry *de = &diro->inode.data.dir.direntry[0];
			int smallino = !diro->inode.data.dir.dirhead.smallino;
			int inosize = smallino? sizeof (grub_uint32_t): sizeof (grub_uint64_t);
			char *end = (char *)&diro->inode + (1 << diro->data->sblock.log2_inode);
			int i;
			grub_uint64_t parent;

			/* If small inode numbers are used to pack the direntry, the
			parent inode number is small too.  */
			if (smallino) {
				parent = grub_be_to_cpu32 (diro->inode.data.dir.dirhead.parent.i4);
				parent = grub_cpu_to_be64 (parent);
				/* The header is a bit smaller than usual.  */
				de = (struct grub_xfs_dir_entry *) ((char *)de - 4);
			} else {
				parent = diro->inode.data.dir.dirhead.parent.i8;
			}

			/* Synthesize the direntries for `.' and `..'.  */
			if (call_hook (diro->ino, ".", &c)) {
				return 1;
			}

			if (call_hook (parent, "..", &c)) {
				return 1;
			}

			for (i = 0; i < diro->inode.data.dir.dirhead.count; i++) {
				grub_uint64_t ino;
				void *inopos;

				/* The name and the inode number after it have to be
				inside the inode.  */
				if ((char *)de + sizeof (struct grub_xfs_dir_entry) > end
					|| (char *)de + sizeof (struct grub_xfs_dir_entry) + de->len - 1 + inosize > end) {
					grub_error (GRUB_ERR_BAD_FS, "invalid XFS directory entry");
					return 0;
				}

				inopos = (((char *)de) + sizeof (struct grub_xfs_dir_entry) + de->len - 1);
				char name[UT8_MAX + 1]; // de->len is a ut8
				if (smallino) {
					ino = r_read_be32 (inopos);
					ino = grub_cpu_to_be64 (ino);
				} else {
					grub_memcpy (&ino, inopos, sizeof (ino));
				}

				grub_memcpy (name, de->name, de->len);
				name[de->len] = '\0';
				if (call_hook (ino, name, &c)) {
					return 1;
				}

				de = ((struct grub_xfs_dir_entry *) (((char *)de) + sizeof (struct grub_xfs_dir_entry) + de->len + inosize - 1));
			}
			break;
		}

	case XFS_INODE_FORMAT_BTREE:
	case XFS_INODE_FORMAT_EXT:
		{
			char *dirblock;
			grub_uint64_t blk;
			int dirblk_size, dirblk_log2;

			dirblk_log2 = (dir->data->sblock.log2_bsize + dir->data->sblock.log2_dirblk);
			dirblk_size = 1 << dirblk_log2;

			dirblock = grub_malloc (dirblk_size);
			if (!dirblock) {
				return 0;
			}

			/* Directory data blocks all sit below the 32 GiB leaf offset.  */
			grub_uint64_t dirblks = grub_be_to_cpu64 (dir->inode.size);
			if (dirblks > XFS_DIR2_LEAF_OFFSET) {
				dirblks = XFS_DIR2_LEAF_OFFSET;
			}
			dirblks >>= dirblk_log2;

			/* Iterate over every block the directory has.  */
			for (blk = 0;
				blk < dirblks;
				blk++) {
				/* The header is skipped, the first direntry is stored
				from byte 16.  */
				int pos = 16;
				grub_uint32_t entries;
				int tail_start = (dirblk_size - sizeof (struct grub_xfs_dirblock_tail));

				struct grub_xfs_dirblock_tail *tail;
				tail = (struct grub_xfs_dirblock_tail *)&dirblock[tail_start];

				/* Skip holes, a huge corrupt size is mostly holes and every
				zeroed entry would be looked up as an inode.  */
				grub_uint64_t next;
				int res = grub_xfs_read_dirblock (dir, blk, dirblock, &next);
				if (res < 0) {
					grub_free (dirblock);
					return 0;
				}
				if (!res) {
					if (next == XFS_NO_BLOCK) {
						break;
					}
					/* Jump to the directory block holding the next mapped block.  */
					grub_uint64_t nblk = next >> dir->data->sblock.log2_dirblk;
					if (nblk > blk) {
						blk = nblk - 1;
					}
					continue;
				}
				// live entries cannot outnumber the bytes in the block,
				// this also keeps the count out of signed overflow range
				if (grub_be_to_cpu32 (tail->leaf_stale) > grub_be_to_cpu32 (tail->leaf_count)
					|| grub_be_to_cpu32 (tail->leaf_count) - grub_be_to_cpu32 (tail->leaf_stale) > (grub_uint32_t)dirblk_size) {
					grub_error (GRUB_ERR_BAD_FS, "invalid XFS directory leaf count");
					grub_free (dirblock);
					return 0;
				}
				entries = grub_be_to_cpu32 (tail->leaf_count) - grub_be_to_cpu32 (tail->leaf_stale);

				/* Iterate over all entries within this block.  */
				while (pos < (dirblk_size - (int)sizeof (struct grub_xfs_dir2_entry))) {
					struct grub_xfs_dir2_entry *direntry;
					grub_unaligned_uint16_t *freetag;
					char *filename;

					direntry = (struct grub_xfs_dir2_entry *)&dirblock[pos];
					freetag = (grub_unaligned_uint16_t *)direntry;

					if (*freetag == 0XFFFF) {
						grub_uint16_t *skip = (grub_uint16_t *) (freetag + 1);
						if (!*skip) {
							break;
						}

						/* This entry is not used, go to the next one.  */
						pos += grub_be_to_cpu16 (*skip);

						continue;
					}

					/* The name and the byte after it have to be inside
					the block.  */
					if (pos + (int)sizeof (*direntry) + direntry->len >= dirblk_size) {
						grub_error (GRUB_ERR_BAD_FS, "invalid XFS directory entry");
						grub_free (dirblock);
						return 0;
					}

					filename = &dirblock[pos + sizeof (*direntry)];
					/* The byte after the filename is for the tag, which
					is not used by GRUB.  So it can be overwritten.  */
					filename[direntry->len] = '\0';

					if (call_hook (direntry->inode, filename, &c)) {
						grub_free (dirblock);
						return 1;
					}

					/* Check if last direntry in this block is
					reached.  */
					if (entries > 0) {
						entries--;
					}
					if (!entries) {
						break;
					}

					/* Select the next directory entry.  */
					pos = GRUB_XFS_NEXT_DIRENT (pos, direntry->len);
					pos = GRUB_XFS_ROUND_TO_DIRENT (pos);
				}
			}
			grub_free (dirblock);
			break;
		}

	default:
		grub_error (GRUB_ERR_NOT_IMPLEMENTED_YET,
			"XFS does not support inode format %d yet",
			diro->inode.format);
	}
	return 0;
}

static struct grub_xfs_data *
grub_xfs_mount(grub_disk_t disk) {
	struct grub_xfs_data *data = 0;

	data = grub_zalloc (sizeof (struct grub_xfs_data));
	if (!data) {
		return 0;
	}

	/* Read the superblock.  */
	if (grub_disk_read (disk, 0, 0, sizeof (struct grub_xfs_sblock), &data->sblock)) {
		goto fail;
	}

	if (strncmp ((char *) (data->sblock.magic), "XFSB", 4)) {
		grub_error (GRUB_ERR_BAD_FS, "not a XFS filesystem");
		goto fail;
	}
	// 512 byte to 64 KiB blocks, 256 byte to 2 KiB inodes as the on-disk format allows
	const grub_uint8_t log2_bsize = data->sblock.log2_bsize;
	const grub_uint8_t log2_inode = data->sblock.log2_inode;
	if (log2_bsize < GRUB_DISK_SECTOR_BITS || log2_bsize > 16 || grub_be_to_cpu32 (data->sblock.bsize) != 1U << log2_bsize || log2_inode < 8 || log2_inode > 11) {
		grub_error (GRUB_ERR_BAD_FS, "invalid XFS block or inode size");
		goto fail;
	}
	// directory blocks are at most 64 KiB
	if (log2_bsize + data->sblock.log2_dirblk > 16) {
		grub_error (GRUB_ERR_BAD_FS, "invalid XFS directory block size");
		goto fail;
	}

	// inodes per block and blocks per allocation group are shift counts
	if (data->sblock.log2_inop > 8 || data->sblock.log2_agblk > 32) {
		grub_error (GRUB_ERR_BAD_FS, "invalid XFS inode or allocation group geometry");
		goto fail;
	}

	data = grub_realloc (data,
		sizeof (struct grub_xfs_data) - sizeof (struct grub_xfs_inode) + (1 << data->sblock.log2_inode));

	if (!data) {
		goto fail;
	}

	data->diropen.data = data;
	data->diropen.ino = data->sblock.rootino;
	data->diropen.inode_read = 1;
	data->bsize = grub_be_to_cpu32 (data->sblock.bsize);
	data->agsize = grub_be_to_cpu32 (data->sblock.agsize);

	data->disk = disk;
	data->pos = 0;

	grub_xfs_read_inode (data, data->diropen.ino, &data->diropen.inode);

	return data;
fail:

	if (grub_errno == GRUB_ERR_OUT_OF_RANGE) {
		grub_error (GRUB_ERR_BAD_FS, "not an XFS filesystem");
	}

	grub_free (data);

	return 0;
}

struct grub_xfs_dir_closure {
	int (*hook) (const char *filename,
		const struct grub_dirhook_info *info,
		void *closure);
	void *closure;
};

static int
iterate(const char *filename,
	enum grub_fshelp_filetype filetype,
	grub_fshelp_node_t node,
	void *closure) {
	struct grub_xfs_dir_closure *c = closure;
	struct grub_dirhook_info info;
	grub_memset (&info, 0, sizeof (info));
	info.dir = ((filetype & GRUB_FSHELP_TYPE_MASK) == GRUB_FSHELP_DIR);
	info.symlink = ((filetype & GRUB_FSHELP_TYPE_MASK) == GRUB_FSHELP_SYMLINK);
	grub_free (node);
	return c->hook (filename, &info, c->closure);
}

static grub_err_t
grub_xfs_dir(grub_device_t device, const char *path, int(*hook)(const char *filename, const struct grub_dirhook_info *info, void *closure), void *closure) {
	struct grub_xfs_data *data = 0;
	struct grub_fshelp_node *fdiro = 0;
	struct grub_xfs_dir_closure c;

	data = grub_xfs_mount (device->disk);
	if (!data) {
		goto mount_fail;
	}

	grub_fshelp_find_file (path, &data->diropen, &fdiro, grub_xfs_iterate_dir, 0, grub_xfs_read_symlink, GRUB_FSHELP_DIR);
	if (grub_errno) {
		goto fail;
	}

	c.hook = hook;
	c.closure = closure;
	grub_xfs_iterate_dir (fdiro, iterate, &c);

fail:
	if (fdiro != &data->diropen) {
		grub_free (fdiro);
	}
	grub_free (data);

mount_fail:
	return grub_errno;
}

/* Open a file named NAME and initialize FILE.  */
static grub_err_t
grub_xfs_open(struct grub_file *file, const char *name) {
	struct grub_xfs_data *data;
	struct grub_fshelp_node *fdiro = 0;

	data = grub_xfs_mount (file->device->disk);
	if (!data) {
		goto mount_fail;
	}

	grub_fshelp_find_file (name, &data->diropen, &fdiro, grub_xfs_iterate_dir, 0, grub_xfs_read_symlink, GRUB_FSHELP_REG);
	if (grub_errno) {
		goto fail;
	}

	if (!fdiro->inode_read) {
		grub_xfs_read_inode (data, fdiro->ino, &fdiro->inode);
		if (grub_errno) {
			goto fail;
		}
	}

	if (fdiro != &data->diropen) {
		grub_memcpy (&data->diropen, fdiro, sizeof (struct grub_fshelp_node) - sizeof (struct grub_xfs_inode) + (1 << data->sblock.log2_inode));
	}

	file->size = grub_be_to_cpu64 (data->diropen.inode.size);
	file->data = data;
	file->offset = 0;

	return 0;

fail:
	if (fdiro != &data->diropen) {
		grub_free (fdiro);
	}
	grub_free (data);

mount_fail:
	return grub_errno;
}

static grub_ssize_t
grub_xfs_read(grub_file_t file, char *buf, grub_size_t len) {
	struct grub_xfs_data *data =
		(struct grub_xfs_data *)file->data;

	return grub_xfs_read_file (&data->diropen, file->read_hook, file->closure, file->flags, file->offset, len, buf);
}

static grub_err_t
grub_xfs_close(grub_file_t file) {
	grub_free (file->data);

	return GRUB_ERR_NONE;
}

static grub_err_t
grub_xfs_label(grub_device_t device, char **label) {
	struct grub_xfs_data *data;
	grub_disk_t disk = device->disk;

	data = grub_xfs_mount (disk);
	if (data) {
		*label = grub_strndup ((char *) (data->sblock.label), 12);
	} else {
		*label = 0;
	}

	grub_free (data);

	return grub_errno;
}

static grub_err_t
grub_xfs_uuid(grub_device_t device, char **uuid) {
	struct grub_xfs_data *data;
	grub_disk_t disk = device->disk;

	data = grub_xfs_mount (disk);
	if (data) {
		*uuid = grub_xasprintf ("%04x%04x-%04x-%04x-%04x-%04x%04x%04x",
			grub_be_to_cpu16 (data->sblock.uuid[0]),
			grub_be_to_cpu16 (data->sblock.uuid[1]),
			grub_be_to_cpu16 (data->sblock.uuid[2]),
			grub_be_to_cpu16 (data->sblock.uuid[3]),
			grub_be_to_cpu16 (data->sblock.uuid[4]),
			grub_be_to_cpu16 (data->sblock.uuid[5]),
			grub_be_to_cpu16 (data->sblock.uuid[6]),
			grub_be_to_cpu16 (data->sblock.uuid[7]));
	} else {
		*uuid = NULL;
	}

	grub_free (data);

	return grub_errno;
}

struct grub_fs grub_xfs_fs = {
	.name = "xfs",
	.dir = grub_xfs_dir,
	.open = grub_xfs_open,
	.read = grub_xfs_read,
	.close = grub_xfs_close,
	.label = grub_xfs_label,
	.uuid = grub_xfs_uuid,
	.next = 0
};
