/* ntfs.c - NTFS filesystem */
/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2007,2008,2009 Free Software Foundation, Inc.
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *(at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <grub/file.h>
#include <grub/mm.h>
#include <grub/misc.h>
#include <grub/disk.h>
#include <grub/fshelp.h>
#include <grub/ntfs.h>
#include <grub/charset.h>
#include <grub/partition.h>

GRUB_EXPORT(grub_ntfscomp_func);
GRUB_EXPORT(grub_ntfs_read_run_list);

ntfscomp_func_t grub_ntfscomp_func;

static grub_err_t
fixup(struct grub_ntfs_data *data, char *buf, int len, char *magic) {
	if (len < 1 || memcmp (buf, magic, 4)) {
		return grub_error (GRUB_ERR_BAD_FS, "%s label not found", magic);
	}

	const int ss = u16at (buf, 6) - 1;
	if (ss < 1 || ss * data->blocksize != len * GRUB_DISK_SECTOR_SIZE) {
		return grub_error (GRUB_ERR_BAD_FS, "invalid fixup sector count");
	}
	// the update sequence number and its ss fixup values must be inside the record
	const int usa = u16at (buf, 4);
	if (usa < 8 || usa + 2 * (ss + 1) > data->blocksize - 2) {
		return grub_error (GRUB_ERR_BAD_FS, "fixup array outside of the record");
	}
	const grub_uint16_t us = u16at (buf, usa);
	int i;
	for (i = 1; i <= ss; i++) {
		const grub_size_t trailer = i * data->blocksize - 2;
		if (u16at (buf, trailer) != us) {
			return grub_error (GRUB_ERR_BAD_FS, "fixup signature not match");
		}
		r_write_at_le16 (buf, u16at (buf, usa + i * 2), trailer);
	}

	return 0;
}

static grub_err_t read_mft(struct grub_ntfs_data *data, char *buf, grub_uint32_t mftno, grub_uint32_t *sector);
static grub_err_t read_attr(struct grub_ntfs_attr *at, char *dest, grub_disk_addr_t ofs, grub_size_t len, int cached, void(*read_hook)(grub_disk_addr_t sector, unsigned offset, unsigned length, void *closure), void *closure, int flags);

static grub_err_t read_data(struct grub_ntfs_attr *at, char *pa, char *dest, grub_disk_addr_t ofs, grub_size_t len, int cached, void(*read_hook)(grub_disk_addr_t sector, unsigned offset, unsigned length, void *closure), void *closure, int flags);

static char *first_attr(char *record, grub_size_t bytes) {
	const grub_uint16_t offset = u16at (record, 0x14);
	return offset >= 0x2a && offset < bytes? record + offset: NULL;
}

static void
init_attr(struct grub_ntfs_attr *at, struct grub_ntfs_file *mft) {
	at->mft = mft;
	at->flags = (mft == &mft->data->mmft)? AF_MMFT: 0;
	at->attr_nxt = first_attr (mft->buf, mft->data->mft_size << BLK_SHR);
	at->attr_cur = at->attr_end = at->emft_buf = at->edat_buf = at->sbuf = NULL;
}

static void
free_attr(struct grub_ntfs_attr *at) {
	grub_free (at->emft_buf);
	grub_free (at->edat_buf);
	grub_free (at->sbuf);
	at->emft_buf = at->edat_buf = at->sbuf = NULL;
}

// Validate the header and the name, value or run-list offsets in one place.
static bool attr_fits(const char *pa, const char *end) {
	if (end - pa < 0x18 || (unsigned char)pa[8] > 1) {
		return false;
	}
	const grub_uint32_t alen = u32at (pa, 4);
	const grub_uint32_t header = pa[8]? 0x40: 0x18;
	if (alen < header || alen > end - pa) {
		return false;
	}
	const grub_uint16_t offset = u16at (pa, pa[8]? 0x20: 0x14);
	if (offset < header || offset > alen) {
		return false;
	}
	if (pa[9]) {
		const grub_uint16_t name = u16at (pa, 0xA);
		if (name < header || name + 2 * (unsigned char)pa[9] > offset) {
			return false;
		}
	}
	return pa[8]? offset < alen: u32at (pa, 0x10) <= alen - offset;
}

// an $ATTRIBUTE_LIST entry is used up to offset 0x1a and must advance the walk
static bool alst_entry_fits(const char *pa, const char *end) {
	if (pa >= end || end - pa < 0x1a) {
		return false;
	}
	const grub_uint16_t elen = u16at (pa, 4);
	return elen >= 0x1a && elen <= end - pa;
}

static char *
find_attr(struct grub_ntfs_attr *at, unsigned char attr) {
	const grub_size_t mft_bytes = at->mft->data->mft_size << BLK_SHR;
	if (at->flags & AF_ALST) {
retry:
		while (alst_entry_fits (at->attr_nxt, at->attr_end)) {
			at->attr_cur = at->attr_nxt;
			at->attr_nxt += u16at (at->attr_cur, 4);
			if (((unsigned char)*at->attr_cur == attr) || (attr == 0)) {
				char *new_pos;

				if (at->flags & AF_MMFT) {
					if (grub_disk_read (at->mft->data->disk, u32at (at->attr_cur, 0x10), 0, GRUB_DISK_SECTOR_SIZE, at->emft_buf) ||
						(mft_bytes > GRUB_DISK_SECTOR_SIZE && grub_disk_read (at->mft->data->disk, u32at (at->attr_cur, 0x14), 0, GRUB_DISK_SECTOR_SIZE, at->emft_buf + GRUB_DISK_SECTOR_SIZE))) {
						return NULL;
					}

					if (fixup (at->mft->data, at->emft_buf, at->mft->data->mft_size, "FILE")) {
						return NULL;
					}
				} else {
					if (read_mft (at->mft->data, at->emft_buf, u32at (at->attr_cur, 0x10), 0)) {
						return NULL;
					}
				}

				new_pos = first_attr (at->emft_buf, mft_bytes);
				while (new_pos && new_pos < at->emft_buf + mft_bytes && (unsigned char)*new_pos != 0xFF) {
					if (!attr_fits (new_pos, at->emft_buf + mft_bytes)) {
						break;
					}
					if (((unsigned char)*new_pos ==
						(unsigned char)*at->attr_cur) &&
						(u16at (new_pos, 0xE) == u16at (at->attr_cur, 0x18))) {
						return new_pos;
					}
					new_pos += u32at (new_pos, 4);
				}
				grub_error (GRUB_ERR_BAD_FS,
					"can\'t find 0x%X in attribute list",
					(unsigned char)*at->attr_cur);
				return NULL;
			}
		}
		return NULL;
	}
	if (!at->attr_nxt) {
		grub_error (GRUB_ERR_BAD_FS, "invalid first MFT attribute offset");
		return NULL;
	}
	at->attr_cur = at->attr_nxt;
	while (at->attr_cur < at->mft->buf + mft_bytes && (unsigned char)*at->attr_cur != 0xFF) {
		if (!attr_fits (at->attr_cur, at->mft->buf + mft_bytes)) {
			grub_error (GRUB_ERR_BAD_FS, "attribute outside of the MFT record");
			return NULL;
		}
		at->attr_nxt += u32at (at->attr_cur, 4);
		if ((unsigned char)*at->attr_cur == AT_ATTRIBUTE_LIST) {
			at->attr_end = at->attr_cur;
		}
		if (((unsigned char)*at->attr_cur == attr) || (attr == 0)) {
			return at->attr_cur;
		}
		at->attr_cur = at->attr_nxt;
	}
	if (at->attr_end) {
		char *pa = at->attr_end;
		char *list;
		grub_uint64_t size;
		if (pa[8]) {
			size = u64at (pa, 0x30);
			if (!size || size > 16 * 1024 * 1024 || size > u64at (pa, 0x38)) {
				grub_error (GRUB_ERR_BAD_FS,
					"invalid non-resident attribute list size");
				return NULL;
			}
			at->edat_buf = grub_malloc (size);
			if (!at->edat_buf) {
				return NULL;
			}
			if (read_data (at, pa, at->edat_buf, 0, size, 0, 0, 0, 0)) {
				free_attr (at);
				grub_error (GRUB_ERR_BAD_FS,
					"fail to read non-resident attribute list");
				return NULL;
			}
			list = at->edat_buf;
		} else {
			list = pa + u16at (pa, 0x14);
			size = u32at (pa, 0x10);
		}
		at->emft_buf = grub_malloc (mft_bytes);
		if (!at->emft_buf) {
			free_attr (at);
			return NULL;
		}
		at->attr_nxt = list;
		at->attr_end = list + size;
		at->flags |= AF_ALST;
		while (alst_entry_fits (at->attr_nxt, at->attr_end)) {
			if (((unsigned char)*at->attr_nxt == attr) || (attr == 0)) {
				break;
			}
			at->attr_nxt += u16at (at->attr_nxt, 4);
		}
		if (!alst_entry_fits (at->attr_nxt, at->attr_end)) {
			return NULL;
		}

		if ((at->flags & AF_MMFT) && (attr == AT_DATA)) {
			at->flags |= AF_GPOS;
			at->attr_cur = at->attr_nxt;
			pa = at->attr_cur;
			r_write_at_le32 (pa, at->mft->data->mft_start, 0x10);
			r_write_at_le32 (pa, at->mft->data->mft_start + 1, 0x14);
			pa = at->attr_nxt + u16at (pa, 4);
			while (alst_entry_fits (pa, at->attr_end)) {
				if ((unsigned char)*pa != attr) {
					break;
				}
				if (read_attr (at, pa + 0x10, (grub_disk_addr_t)u32at (pa, 0x10) * mft_bytes, mft_bytes, 0, 0, 0, 0)) {
					at->flags &= ~AF_GPOS;
					return NULL;
				}
				pa += u16at (pa, 4);
			}
			at->attr_nxt = at->attr_cur;
			at->flags &= ~AF_GPOS;
		}
		goto retry;
	}
	return NULL;
}

static char *
locate_attr(struct grub_ntfs_attr *at, struct grub_ntfs_file *mft, unsigned char attr) {
	char *pa;

	init_attr (at, mft);
	if ((pa = find_attr (at, attr)) == NULL) {
		return NULL;
	}
	if ((at->flags & AF_ALST) == 0) {
		while (1) {
			if ((pa = find_attr (at, attr)) == NULL) {
				break;
			}
			if (at->flags & AF_ALST) {
				return pa;
			}
		}
		if (grub_errno) {
			return NULL;
		}
		free_attr (at);
		init_attr (at, mft);
		pa = find_attr (at, attr);
	}
	return pa;
}

static grub_disk_addr_t read_run_data(const char *run, int size) {
	grub_disk_addr_t value = 0;
	int i;
	for (i = 0; i < size; i++) {
		value |= (grub_disk_addr_t)(unsigned char)run[i] << (i * 8);
	}
	return value;
}

grub_err_t
grub_ntfs_read_run_list(struct grub_ntfs_rlst *ctx) {
	int c1, c2;
	char *run;

	run = ctx->cur_run;
retry:
	if (!run || run >= ctx->run_end) {
		return grub_error (GRUB_ERR_BAD_FS, "run list overflown");
	}
	c1 = ((unsigned char) (*run) & 0xF);
	c2 = ((unsigned char) (*run) >> 4);
	// the header byte, the length and the offset fields must be inside the attribute
	if (c1 > 8 || c2 > 8 || ctx->run_end - run < 1 + c1 + c2 || (!c1 && c2)) {
		return grub_error (GRUB_ERR_BAD_FS, "run list overflown");
	}
	if (!c1) {
		if ((ctx->attr) && (ctx->attr->flags & AF_ALST)) {
			void (*save_hook) (grub_disk_addr_t sector,
				unsigned offset,
				unsigned length,
				void *closure);

			save_hook = ctx->comp.disk->read_hook;
			ctx->comp.disk->read_hook = 0;
			run = find_attr (ctx->attr, (unsigned char)*ctx->attr->attr_cur);
			ctx->comp.disk->read_hook = save_hook;
			if (run) {
				if (!run[8] || u64at (run, 0x10) != ctx->next_vcn) {
					return grub_error (GRUB_ERR_BAD_FS, "invalid non-resident attribute continuation");
				}
				ctx->run_end = run + u32at (run, 4);
				run += u16at (run, 0x20);
				ctx->curr_lcn = 0;
				goto retry;
			}
		}
		return grub_error (GRUB_ERR_BAD_FS, "run list overflown");
	}
	const grub_disk_addr_t count = read_run_data (run + 1, c1);
	if (!count || count > UT64_MAX - ctx->next_vcn) {
		return grub_error (GRUB_ERR_BAD_FS, "invalid run length");
	}
	if (c2) {
		const char *delta = run + 1 + c1;
		grub_disk_addr_t offset = read_run_data (delta, c2);
		if (c2 < 8 && ((unsigned char)delta[c2 - 1] & 0x80)) {
			offset |= UT64_MAX << (c2 * 8);
		}
		const grub_disk_addr_t max_lcn = (UT64_MAX >> BLK_SHR) / ctx->comp.spc;
		const grub_disk_addr_t lcn = ctx->curr_lcn + offset;
		if (lcn > max_lcn || count - 1 > max_lcn - lcn) {
			return grub_error (GRUB_ERR_BAD_FS, "invalid run location");
		}
		ctx->curr_lcn = lcn;
		ctx->flags &= ~RF_BLNK;
	} else {
		ctx->flags |= RF_BLNK;
	}
	ctx->curr_vcn = ctx->next_vcn;
	ctx->next_vcn += count;
	ctx->cur_run = run + 1 + c1 + c2;
	return 0;
}

static grub_disk_addr_t
grub_ntfs_read_block(grub_fshelp_node_t node, grub_disk_addr_t block) {
	struct grub_ntfs_rlst *ctx;

	ctx = (struct grub_ntfs_rlst *)node;
	while (block >= ctx->next_vcn) {
		if (grub_ntfs_read_run_list (ctx)) {
			return -1;
		}
	}
	// a hole is zero filled, also when it is the run that was just loaded
	return (ctx->flags & RF_BLNK)? 0: (block - ctx->curr_vcn + ctx->curr_lcn);
}

static grub_err_t
read_data(struct grub_ntfs_attr *at, char *pa, char *dest, grub_disk_addr_t ofs, grub_size_t len, int cached, void(*read_hook)(grub_disk_addr_t sector, unsigned offset, unsigned length, void *closure), void *closure, int flags) {
	grub_disk_addr_t vcn;
	struct grub_ntfs_rlst cc, *ctx;

	if (len == 0) {
		return 0;
	}

	grub_memset (&cc, 0, sizeof (cc));
	ctx = &cc;
	ctx->attr = at;
	ctx->comp.spc = at->mft->data->spc;
	ctx->comp.disk = at->mft->data->disk;

	if (pa[8] == 0) {
		const grub_uint32_t size = u32at (pa, 0x10);
		if ((at->flags & AF_GPOS) || ofs > size || len > size - ofs) {
			return grub_error (GRUB_ERR_BAD_FS, "read out of range");
		}
		pa += u16at (pa, 0x14) + ofs;
		if (dest) {
			grub_memcpy (dest, pa, len);
		}
		if (read_hook && !(at->flags & AF_ALST)) {
			if ((pa >= at->mft->buf) && (pa < at->mft->buf + 512)) {
				read_hook (at->mft->sector, pa - at->mft->buf, len, closure);
			} else if ((pa >= at->mft->buf + 512) && (pa < at->mft->buf + 1024)) {
				read_hook (at->mft->sector + 1, pa - at->mft->buf - 512, len, closure);
			}
		}
		return 0;
	}

	const grub_disk_addr_t cluster_mask = ((grub_disk_addr_t)ctx->comp.spc << BLK_SHR) - 1;
	if (len > UT64_MAX - cluster_mask || ofs > UT64_MAX - cluster_mask - len) {
		return grub_error (GRUB_ERR_BAD_FS, "read out of range");
	}
	if (u16at (pa, 0xC) & FLAG_COMPRESSED) {
		ctx->flags |= RF_COMP;
	} else {
		ctx->flags &= ~RF_COMP;
	}
	ctx->cur_run = pa + u16at (pa, 0x20);
	ctx->run_end = pa + u32at (pa, 4);

	if (ctx->flags & RF_COMP) {
		if (!cached) {
			return grub_error (GRUB_ERR_BAD_FS, "attribute can\'t be compressed");
		}

		if (!dest) {
			return grub_error (GRUB_ERR_BAD_FS, "can\'t get blocklist");
		}

		if (at->sbuf) {
			if ((ofs &(~ (COM_LEN - 1))) == at->save_pos) {
				grub_disk_addr_t n;

				n = COM_LEN - (ofs - at->save_pos);
				if (n > len) {
					n = len;
				}

				grub_memcpy (dest, at->sbuf + ofs - at->save_pos, n);
				if (n == len) {
					return 0;
				}

				dest += n;
				len -= n;
				ofs += n;
			}
		} else {
			at->sbuf = grub_malloc (COM_LEN);
			if (at->sbuf == NULL) {
				return grub_errno;
			}
			at->save_pos = 1;
		}

		vcn = ctx->target_vcn = (ofs >> COM_LOG_LEN) *(COM_SEC / ctx->comp.spc);
		ctx->target_vcn &= ~0xF;
	} else {
		vcn = ctx->target_vcn = grub_divmod64 (ofs >> BLK_SHR, ctx->comp.spc, 0);
	}

	ctx->next_vcn = u64at (pa, 0x10);
	if (ctx->target_vcn < ctx->next_vcn) {
		return grub_error (GRUB_ERR_BAD_FS, "read before the start of attribute extent");
	}
	while (ctx->next_vcn <= ctx->target_vcn) {
		if (grub_ntfs_read_run_list (ctx)) {
			return grub_errno;
		}
	}

	if (at->flags & AF_GPOS) {
		grub_size_t i;
		for (i = 0; i < (len >> BLK_SHR); i++) {
			grub_uint32_t offset;
			const grub_disk_addr_t vcn = grub_divmod64 ((ofs >> BLK_SHR) + i, ctx->comp.spc, &offset);
			const grub_disk_addr_t lcn = grub_ntfs_read_block ((grub_fshelp_node_t)ctx, vcn);
			const grub_disk_addr_t sector = lcn * ctx->comp.spc + offset;
			if (grub_errno || !lcn || sector > UT32_MAX) {
				return grub_error (GRUB_ERR_BAD_FS, "invalid MFT extent location");
			}
			r_write_at_le32 (dest, sector, i * 4);
		}
		return 0;
	}

	if (! (ctx->flags & RF_COMP)) {
		unsigned int pow;

		if (!grub_fshelp_log2blksize (ctx->comp.spc, &pow)) {
			grub_fshelp_read_file (ctx->comp.disk, (grub_fshelp_node_t)ctx, read_hook, closure, flags, ofs, len, dest, grub_ntfs_read_block, ofs + len, pow);
		}
		return grub_errno;
	}

	return (grub_ntfscomp_func)? grub_ntfscomp_func (at, dest, ofs, len, ctx, vcn): grub_error (GRUB_ERR_BAD_FS, "ntfscomp module not loaded");
}

static grub_err_t
read_attr(struct grub_ntfs_attr *at, char *dest, grub_disk_addr_t ofs, grub_size_t len, int cached, void(*read_hook)(grub_disk_addr_t sector, unsigned offset, unsigned length, void *closure), void *closure, int flags) {
	char *save_cur;
	unsigned char attr;
	char *pp;
	grub_err_t ret;

	save_cur = at->attr_cur;
	at->attr_nxt = at->attr_cur;
	attr = (unsigned char)*at->attr_nxt;
	if (at->flags & AF_ALST) {
		char *pa;
		grub_disk_addr_t vcn;

		vcn = grub_divmod64 (ofs, at->mft->data->spc << BLK_SHR, 0);
		pa = at->attr_nxt + u16at (at->attr_nxt, 4);
		while (alst_entry_fits (pa, at->attr_end)) {
			if ((unsigned char)*pa != attr) {
				break;
			}
			if (u64at (pa, 8) > vcn) {
				break;
			}
			at->attr_nxt = pa;
			pa += u16at (pa, 4);
		}
	}
	pp = find_attr (at, attr);
	if (pp) {
		ret = read_data (at, pp, dest, ofs, len, cached, read_hook, closure, flags);
	} else {
		ret =
			(grub_errno)? grub_errno: grub_error (GRUB_ERR_BAD_FS, "attribute not found");
	}
	at->attr_cur = save_cur;
	return ret;
}

static void
read_mft_hook(grub_disk_addr_t sector, unsigned offset, unsigned length, void *closure) {
	grub_uint32_t **s = closure;

	if (*s) {
		if ((offset != 0) || (length != GRUB_DISK_SECTOR_SIZE)) {
			grub_error (GRUB_ERR_BAD_FS, "invalid mft location");
		}
		**s = sector;
		*s = 0;
	}
}

static grub_err_t
read_mft(struct grub_ntfs_data *data, char *buf, grub_uint32_t mftno, grub_uint32_t *sector) {
	if (read_attr (&data->mmft.attr, buf, mftno *((grub_disk_addr_t)data->mft_size << BLK_SHR), data->mft_size << BLK_SHR, 0, read_mft_hook, &sector, 0)) {
		return grub_error (GRUB_ERR_BAD_FS, "Read MFT 0x%X fails", mftno);
	}
	return fixup (data, buf, data->mft_size, "FILE");
}

static grub_err_t
init_file(struct grub_ntfs_file *mft, grub_uint32_t mftno) {
	unsigned short flag;

	mft->inode_read = 1;

	mft->buf = grub_malloc (mft->data->mft_size << BLK_SHR);
	if (mft->buf == NULL) {
		return grub_errno;
	}

	if (read_mft (mft->data, mft->buf, mftno, &mft->sector)) {
		return grub_errno;
	}

	flag = u16at (mft->buf, 0x16);
	if ((flag & 1) == 0) {
		return grub_error (GRUB_ERR_BAD_FS, "MFT 0x%X is not in use", mftno);
	}

	if ((flag & 2) == 0) {
		char *pa;

		pa = locate_attr (&mft->attr, mft, AT_DATA);
		if (pa == NULL) {
			return grub_error (GRUB_ERR_BAD_FS, "no $DATA in MFT 0x%X", mftno);
		}

		if (!pa[8]) {
			mft->size = u32at (pa, 0x10);
		} else {
			mft->size = u64at (pa, 0x30);
		}

		if ((mft->attr.flags & AF_ALST) == 0) {
			mft->attr.attr_end = 0; /*  Don't jump to attribute list */
		}
	} else {
		init_attr (&mft->attr, mft);
	}

	return 0;
}

static void
free_file(struct grub_ntfs_file *mft) {
	free_attr (&mft->attr);
	grub_free (mft->buf);
}

static char *
utf16le_to_utf8(const char *src, int len) {
	grub_uint16_t *tmp;
	char *dst;
	int i;

	if (len < 0) {
		return NULL;
	}
	tmp = grub_malloc ((len + 1) * sizeof (*tmp));
	if (!tmp) {
		return NULL;
	}
	dst = grub_malloc (len * 4 + 1);
	if (!dst) {
		grub_free (tmp);
		return NULL;
	}
	for (i = 0; i < len; i++) {
		const grub_uint8_t *p = (const grub_uint8_t *)src + (i * 2);
		tmp[i] = (grub_uint16_t)(p[0] | (p[1] << 8));
	}
	*grub_utf16_to_utf8 ((grub_uint8_t *)dst, tmp, len) = '\0';
	grub_free (tmp);
	return dst;
}

static int
list_file(struct grub_ntfs_file *diro, char *hdr, const char *limit, int(*hook)(const char *filename, enum grub_fshelp_filetype filetype, grub_fshelp_node_t node, void *closure), void *closure) {
	char *np;
	int ns;

	if (hook) {
		// HDR is the index header (first entry offset at 0, used length at 4) and
		// LIMIT the end of the buffer that holds it: the $INDEX_ROOT value or an INDX block
		if (limit - hdr < 0x10) {
			grub_error (GRUB_ERR_BAD_FS, "index header outside of the buffer");
			return 0;
		}
		const grub_uint32_t first = u32at (hdr, 0);
		const grub_uint32_t used = u32at (hdr, 4);
		if (first < 0x10 || first > used || used > (grub_uint64_t) (limit - hdr)) {
			grub_error (GRUB_ERR_BAD_FS, "bad index header");
			return 0;
		}
		char *pos = hdr + first;
		const char *end = hdr + used;
		for (;;) {
			char *ustr, namespace;

			// every index entry has a 0x10 byte header (length at 8, key length at 0xA, flags at 0xC)
			if (pos >= end || end - pos < 0x10) {
				grub_error (GRUB_ERR_BAD_FS, "index entry outside of the buffer");
				return 0;
			}
			if (pos[0xC] & 2) { /* end signature */
				break;
			}
			const grub_uint16_t elen = u16at (pos, 8);
			if (elen < 0x10 || elen > end - pos) {
				grub_error (GRUB_ERR_BAD_FS, "bad index entry length");
				return 0;
			}
			// the key is a $FILE_NAME: 0x40 bytes, the name length and the namespace, then the name
			const grub_uint16_t keylen = u16at (pos, 0xA);
			if (keylen < 0x42 || keylen > elen - 0x10) {
				grub_error (GRUB_ERR_BAD_FS, "bad index entry key length");
				return 0;
			}

			np = pos + 0x50;
			ns = (unsigned char)*(np++);
			namespace = *(np++);
			if (0x42 + 2 * ns > keylen) {
				grub_error (GRUB_ERR_BAD_FS, "file name outside of the index entry key");
				return 0;
			}

			/*
			 *  Ignore files in DOS namespace, as they will reappear as Win32
			 *  names.
			 */
			if ((ns) && (namespace != 2)) {
				enum grub_fshelp_filetype type;
				struct grub_ntfs_file *fdiro;

				if (u16at (pos, 4)) {
					grub_error (GRUB_ERR_BAD_FS, "64-bit MFT number");
					return 0;
				}

				grub_uint32_t attributes = u32at (pos, 0x48);
				if (attributes & ATTR_DIRECTORY) {
					type = GRUB_FSHELP_DIR;
				} else if (attributes & ATTR_INDEX_VIEW) {
					type = GRUB_FSHELP_SPECIAL;
				} else {
					type = GRUB_FSHELP_REG;
				}

				fdiro = grub_zalloc (sizeof (struct grub_ntfs_file));
				if (!fdiro) {
					return 0;
				}

				fdiro->data = diro->data;
				fdiro->ino = u32at (pos, 0);

				ustr = utf16le_to_utf8 (np, ns);
				if (ustr == NULL) {
					grub_free (fdiro);
					return 0;
				}

				if (namespace) {
					type |= GRUB_FSHELP_CASE_INSENSITIVE;
				}

				if (hook (ustr, type, fdiro, closure)) {
					grub_free (ustr);
					return 1;
				}

				grub_free (ustr);
			}
			pos += elen;
		}
	}
	return 0;
}

static bool is_i30(const char *attr) {
	if (attr[9] != 4) {
		return false;
	}
	const grub_uint16_t offset = u16at (attr, 0xA);
	return u64at (attr, offset) == 0x0030003300490024ULL;
}

static int
grub_ntfs_iterate_dir(grub_fshelp_node_t dir,
	int (*hook) (const char *filename,
		enum grub_fshelp_filetype filetype,
		grub_fshelp_node_t node,
		void *closure),
	void *closure) {
	unsigned char *bitmap;
	struct grub_ntfs_attr attr, battr, *at;
	char *cur_pos, *indx, *bmp, *root_end = NULL;
	int ret = 0;
	grub_size_t bitmap_len;
	struct grub_ntfs_file *mft;

	mft = (struct grub_ntfs_file *)dir;

	if (!mft->inode_read) {
		if (init_file (mft, mft->ino)) {
			return 0;
		}
	}

	indx = NULL;
	bmp = NULL;

	at = &attr;
	init_attr (at, mft);
	// the second walk, over $BITMAP, keeps its own attribute list state
	init_attr (&battr, mft);
	while (1) {
		if ((cur_pos = find_attr (at, AT_INDEX_ROOT)) == NULL) {
			grub_error (GRUB_ERR_BAD_FS, "no $INDEX_ROOT");
			goto done;
		}

		if (cur_pos[8] || !is_i30 (cur_pos)) {
			continue;
		}
		const grub_uint32_t roff = u16at (cur_pos, 0x14);
		const grub_uint32_t vlen = u32at (cur_pos, 0x10);
		if (vlen < 0x20) {
			continue;
		}
		root_end = cur_pos + roff + vlen;
		cur_pos += roff;
		if (*cur_pos != 0x30) { /* Not filename index */
			continue;
		}
		break;
	}

	ret = list_file (mft, cur_pos + 0x10, root_end, hook, closure);
	if (ret || grub_errno) {
		goto done;
	}

	bitmap = NULL;
	bitmap_len = 0;
	free_attr (at);
	cur_pos = locate_attr (at, mft, AT_INDEX_ALLOCATION);
	while (cur_pos != NULL) {
		if (cur_pos[8] && is_i30 (cur_pos)) {
			break;
		}
		cur_pos = find_attr (at, AT_INDEX_ALLOCATION);
	}

	if (grub_errno) {
		goto done;
	}

	// the index blocks that exist, which also bound the bitmap bytes worth reading
	const grub_uint64_t blksize = (grub_uint64_t)mft->data->idx_size << BLK_SHR;
	const grub_uint64_t nblocks = cur_pos? u64at (cur_pos, 0x30) / blksize: 0;
	const grub_uint64_t bitmap_need = nblocks / 8 + (nblocks % 8? 1: 0);

	char *bpos;
	bool bitmap_found = false;
	while ((bpos = find_attr (&battr, AT_BITMAP)) != NULL) {
		if (is_i30 (bpos)) {
			const bool is_resident = !bpos[8];
			const grub_uint64_t size = is_resident? u32at (bpos, 0x10): u64at (bpos, 0x38);
			if (!is_resident && size > u64at (bpos, 0x28)) {
				grub_error (GRUB_ERR_BAD_FS, "$BITMAP initialized size past its allocation");
				goto done;
			}
			bitmap_found = true;
			bitmap_len = R_MIN (size, bitmap_need);
			if (!bitmap_len) {
				break;
			}

			bmp = grub_malloc (bitmap_len);
			if (bmp == NULL) {
				goto done;
			}

			if (is_resident) {
				grub_memcpy (bmp, (char *) (bpos + u16at (bpos, 0x14)), bitmap_len);
			} else if (read_data (&battr, bpos, bmp, 0, bitmap_len, 0, 0, 0, 0)) {
				grub_error (GRUB_ERR_BAD_FS,
					"fails to read non-resident $BITMAP");
				goto done;
			}

			bitmap = (unsigned char *)bmp;
			break;
		}
	}

	if (grub_errno) {
		goto done;
	}
	if (!cur_pos && bitmap_found) {
		grub_error (GRUB_ERR_BAD_FS, "$BITMAP without $INDEX_ALLOCATION");
		goto done;
	}

	if (bitmap) {
		grub_disk_addr_t v, i;

		indx = grub_malloc (blksize);
		if (indx == NULL) {
			goto done;
		}

		v = 1;
		for (i = 0; i < (grub_disk_addr_t)bitmap_len * 8 && i < nblocks; i++) {
			if (*bitmap & v) {
				if ((read_attr (at, indx, i * blksize, blksize, 0, 0, 0, 0)) || (fixup (mft->data, indx, mft->data->idx_size, "INDX"))) {
					goto done;
				}
				ret = list_file (mft, indx + 0x18, indx + blksize, hook, closure);
				if (ret || grub_errno) {
					goto done;
				}
			}
			v <<= 1;
			if (v >= 0x100) {
				v = 1;
				bitmap++;
			}
		}
	}

done:
	free_attr (at);
	free_attr (&battr);
	grub_free (indx);
	grub_free (bmp);

	return ret;
}

static grub_uint32_t record_sectors(grub_int8_t code, grub_uint32_t spc) {
	if (code > 0) {
		return spc * code;
	}
	const int shift = -(int)code - BLK_SHR;
	return shift >= 0 && shift < 32? 1U << shift: 0;
}

static struct grub_ntfs_data *
grub_ntfs_mount(grub_disk_t disk) {
	struct grub_ntfs_bpb bpb;
	struct grub_ntfs_data *data = 0;

	grub_errno = GRUB_ERR_NONE;
	if (!disk) {
		goto fail;
	}

	data = (struct grub_ntfs_data *)grub_zalloc (sizeof (*data));
	if (!data) {
		goto fail;
	}

	data->disk = disk;

	/* Read the BPB.  */
	if (grub_disk_read (disk, 0, 0, sizeof (bpb), &bpb)) {
		goto fail;
	}

	if (memcmp ((char *)&bpb.oem_name, "NTFS", 4)) {
		goto fail;
	}

	data->blocksize = grub_le_to_cpu16 (bpb.bytes_per_sector);
	if (data->blocksize < GRUB_DISK_SECTOR_SIZE || (data->blocksize & (data->blocksize - 1))) {
		goto fail;
	}
	const grub_uint32_t sectors = data->blocksize >> BLK_SHR;
	data->spc = bpb.sectors_per_cluster * sectors;
	if (!data->spc || (data->spc & (data->spc - 1))) {
		goto fail;
	}

	data->mft_size = record_sectors (bpb.clusters_per_mft, data->spc);
	data->idx_size = record_sectors (bpb.clusters_per_index, data->spc);
	if (data->mft_size < sectors || data->mft_size > MAX_MFT
		|| data->idx_size < sectors || data->idx_size > MAX_IDX) {
		goto fail;
	}

	const grub_uint64_t mft_lcn = grub_le_to_cpu64 (bpb.mft_lcn);
	if (mft_lcn > (UT32_MAX - (data->mft_size - 1)) / data->spc) {
		goto fail;
	}
	data->mft_start = mft_lcn * data->spc;

	data->mmft.data = data;
	data->cmft.data = data;

	data->mmft.buf = grub_malloc (data->mft_size << BLK_SHR);
	if (!data->mmft.buf) {
		goto fail;
	}

	if (grub_disk_read (disk, data->mft_start, 0, data->mft_size << BLK_SHR, data->mmft.buf)) {
		goto fail;
	}
	data->mmft.sector = data->mft_start +
		grub_partition_get_start (disk->partition);

	data->uuid = grub_le_to_cpu64 (bpb.num_serial);

	if (fixup (data, data->mmft.buf, data->mft_size, "FILE")) {
		goto fail;
	}

	if (!locate_attr (&data->mmft.attr, &data->mmft, AT_DATA)) {
		goto fail;
	}

	if (init_file (&data->cmft, FILE_ROOT)) {
		goto fail;
	}

	return data;

fail:
	grub_error (GRUB_ERR_BAD_FS, "not an ntfs filesystem");

	if (data) {
		free_file (&data->mmft);
		free_file (&data->cmft);
		grub_free (data);
	}
	return 0;
}

struct grub_ntfs_dir_closure {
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
	struct grub_ntfs_dir_closure *c = closure;
	struct grub_dirhook_info info;
	grub_memset (&info, 0, sizeof (info));
	info.dir = ((filetype & GRUB_FSHELP_TYPE_MASK) == GRUB_FSHELP_DIR);
	info.special = ((filetype & GRUB_FSHELP_TYPE_MASK) == GRUB_FSHELP_SPECIAL);
	grub_free (node);
	return c->hook (filename, &info, c->closure);
}

static grub_err_t
grub_ntfs_dir(grub_device_t device, const char *path, int(*hook)(const char *filename, const struct grub_dirhook_info *info, void *closure), void *closure) {
	struct grub_ntfs_data *data = 0;
	struct grub_fshelp_node *fdiro = 0;
	struct grub_ntfs_dir_closure c;

	data = grub_ntfs_mount (device->disk);
	if (!data) {
		goto fail;
	}

	grub_fshelp_find_file (path, &data->cmft, &fdiro, grub_ntfs_iterate_dir, 0, 0, GRUB_FSHELP_DIR);

	if (grub_errno) {
		goto fail;
	}

	c.hook = hook;
	c.closure = closure;
	grub_ntfs_iterate_dir (fdiro, iterate, &c);

fail:
	if ((fdiro) && (fdiro != &data->cmft)) {
		free_file (fdiro);
		grub_free (fdiro);
	}
	if (data) {
		free_file (&data->mmft);
		free_file (&data->cmft);
		grub_free (data);
	}

	return grub_errno;
}

static grub_err_t
grub_ntfs_open(grub_file_t file, const char *name) {
	struct grub_ntfs_data *data = 0;
	struct grub_fshelp_node *mft = 0;

	data = grub_ntfs_mount (file->device->disk);
	if (!data) {
		goto fail;
	}

	grub_fshelp_find_file (name, &data->cmft, &mft, grub_ntfs_iterate_dir, 0, 0, GRUB_FSHELP_REG);

	if (grub_errno) {
		goto fail;
	}

	if (mft != &data->cmft) {
		free_file (&data->cmft);
		grub_memcpy (&data->cmft, mft, sizeof (*mft));
		grub_free (mft);
		if (!data->cmft.inode_read) {
			if (init_file (&data->cmft, data->cmft.ino)) {
				goto fail;
			}
		}
	}

	file->size = data->cmft.size;
	file->data = data;
	file->offset = 0;

	return 0;

fail:
	if (data) {
		free_file (&data->mmft);
		free_file (&data->cmft);
		grub_free (data);
	}

	return grub_errno;
}

static grub_ssize_t
grub_ntfs_read(grub_file_t file, char *buf, grub_size_t len) {
	struct grub_ntfs_file *mft;

	mft = &((struct grub_ntfs_data *)file->data)->cmft;
	if (file->read_hook) {
		mft->attr.save_pos = 1;
	}

	grub_errno = GRUB_ERR_NONE;
	return read_attr (&mft->attr, buf, file->offset, len, 1, file->read_hook, file->closure, file->flags)? 0: len;
}

static grub_err_t
grub_ntfs_close(grub_file_t file) {
	struct grub_ntfs_data *data;

	data = file->data;

	if (data) {
		free_file (&data->mmft);
		free_file (&data->cmft);
		grub_free (data);
	}

	return grub_errno;
}

static grub_err_t
grub_ntfs_label(grub_device_t device, char **label) {
	struct grub_ntfs_data *data = 0;
	struct grub_fshelp_node *mft = 0;
	char *pa;

	*label = 0;

	data = grub_ntfs_mount (device->disk);
	if (!data) {
		goto fail;
	}

	grub_fshelp_find_file ("/$Volume", &data->cmft, &mft, grub_ntfs_iterate_dir, 0, 0, GRUB_FSHELP_REG);

	if (grub_errno) {
		goto fail;
	}

	if (!mft->inode_read) {
		mft->buf = grub_malloc (mft->data->mft_size << BLK_SHR);
		if (mft->buf == NULL) {
			goto fail;
		}

		if (read_mft (mft->data, mft->buf, mft->ino, &mft->sector)) {
			goto fail;
		}
	}

	init_attr (&mft->attr, mft);
	pa = find_attr (&mft->attr, AT_VOLUME_NAME);
	if ((pa) && (pa[8] == 0) && (u32at (pa, 0x10))) {
		char *buf;
		int len;

		len = u32at (pa, 0x10) / 2;
		pa += u16at (pa, 0x14);
		buf = utf16le_to_utf8 (pa, len);
		if (!buf) {
			goto fail;
		}
		*label = buf;
	}

fail:
	if ((mft) && (mft != &data->cmft)) {
		free_file (mft);
		grub_free (mft);
	}
	if (data) {
		free_file (&data->mmft);
		free_file (&data->cmft);
		grub_free (data);
	}

	return grub_errno;
}

static grub_err_t
grub_ntfs_uuid(grub_device_t device, char **uuid) {
	struct grub_ntfs_data *data;
	grub_disk_t disk = device->disk;

	data = grub_ntfs_mount (disk);
	if (data) {
		*uuid = grub_xasprintf ("%016" PFMT64x, (ut64)data->uuid);
	} else {
		*uuid = NULL;
	}

	grub_free (data);

	return grub_errno;
}

struct grub_fs grub_ntfs_fs = {
	.name = "ntfs",
	.dir = grub_ntfs_dir,
	.open = grub_ntfs_open,
	.read = grub_ntfs_read,
	.close = grub_ntfs_close,
	.label = grub_ntfs_label,
	.uuid = grub_ntfs_uuid,
#ifdef GRUB_UTIL
	.reserved_first_sector = 1,
#endif
	.next = 0
};
