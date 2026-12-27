/* radare - LGPL - Copyright 2026 - pancake */

#include <r_vec.h>
#include <sdb/ht_su.h>

// R2R db/cmd/cmd_fs_ntfs

#define NTFS_STREAM_ID (1ULL << 62)
#define NTFS_REMNANT_ID (1ULL << 61) // synthetic id space for carved MFT remnants
#define NTFS_NAME_MAX 255 // UTF-16 units, on-disk name lengths are one byte
// Upper bound on free clusters inspected by the remnant scan (deep-scan cost
// control; a full-volume sweep is a separate, explicit operation).
#define NTFS_REMNANT_SCAN_MAX (1 << 16)

// UTF-16 surrogate code unit ranges
#define UT16_HIGH_SURROGATE_MIN 0xd800
#define UT16_HIGH_SURROGATE_MAX 0xdbff
#define UT16_LOW_SURROGATE_MIN 0xdc00
#define UT16_LOW_SURROGATE_MAX 0xdfff

static inline bool is_high_surrogate(ut32 ch) {
	return ch >= UT16_HIGH_SURROGATE_MIN && ch <= UT16_HIGH_SURROGATE_MAX;
}

static inline bool is_low_surrogate(ut32 ch) {
	return ch >= UT16_LOW_SURROGATE_MIN && ch <= UT16_LOW_SURROGATE_MAX;
}

static inline bool is_surrogate(ut32 ch) {
	return ch >= UT16_HIGH_SURROGATE_MIN && ch <= UT16_LOW_SURROGATE_MAX;
}

typedef struct {
	ut64 logical, physical, size;
} NtfsRun;
R_VEC_TYPE (RVecNtfsRun, NtfsRun);

typedef struct {
	RVecNtfsRun runs, metadata;
	ut8 *resident;
	ut64 size, allocated, initialized, record, local_size;
	ut32 value_offset, usa;
	ut16 flags;
	int status;
	bool present;
} NtfsStream;

typedef struct {
	ut64 owner;
	ut16 sequence, state;
	char *name;
	NtfsStream data;
	bool conflict;
} NtfsData;
R_VEC_TYPE (RVecNtfsData, NtfsData);

typedef struct {
	ut64 page;
	ut32 size;
	ut8 data[4096];
	bool known;
} NtfsBitmapCache;

typedef struct {
	ut64 id, parent, size, time;
	ut16 sequence, parent_sequence;
	ut32 flags;
	char type;
	char *name;
	bool has_data;
} NtfsName;

// Stale MFT record remnants carved from unallocated space. NTFS 3.1 records
// embed their own record number before the update sequence array, which makes
// attribution to an MFT slot direct rather than heuristic.
typedef struct {
	ut64 offset; // volume offset of the record start
	ut32 number; // embedded MFT record number, or UT32_MAX
	ut16 sequence; // record sequence at snapshot time
	ut16 parent_sequence;
	ut64 parent; // $FILE_NAME parent reference, or UT64_MAX
	ut64 time; // MFT-modified time, unix epoch
	ut64 size; // $DATA size, 0 when unknown
	char type; // 'd', 'f', or 0
	bool in_use; // in-use flag at snapshot time
	bool fixup_valid; // update sequence array was consistent
	char *name; // parsed $FILE_NAME name, or NULL
	ut32 hash; // content hash for deduplication (fixup bytes masked)
} NtfsRemnant;
R_VEC_TYPE (RVecNtfsRemnant, NtfsRemnant);

typedef struct {
	RFSRoot *root;
	GrubFS *grub;
	ut64 size, clusters, records, mirror;
	ut32 sector_size, cluster_size, record_size;
	NtfsStream mft, mft_bitmap, bitmap;
	NtfsBitmapCache mft_cache, bitmap_cache;
	RVecNtfsRun owners, bad, slack, unwritten;
	RVecNtfsData streams;
	RList *names;
	HtUP *nodes, *children;
	RVecNtfsRemnant remnants;
	bool geometry, native, dirty, catalog_ready, catalog_complete, owners_complete;
	bool slack_complete, unwritten_complete, remnants_scanned;
} NtfsFS;

typedef struct {
	NtfsFS *fs;
	GrubFS *grub;
	NtfsStream local, *data;
	ut64 id, readable, rem_off;
	bool deleted, recovery, planned, salvage, conflict, remnant;
} NtfsFile;

static ut64 ntfs_duplicate_limit(NtfsStream *stream);

static void ntfs_stream_fini(NtfsStream *stream) {
	RVecNtfsRun_fini (&stream->runs);
	RVecNtfsRun_fini (&stream->metadata);
	free (stream->resident);
	memset (stream, 0, sizeof (*stream));
}

static bool ntfs_disk(NtfsFS *fs, ut64 offset, ut8 *buf, int len) {
	return len >= 0 && offset <= fs->size && (ut64)len <= fs->size - offset
		&& fs->root->iob.read_at (fs->root->iob.io, fs->root->delta + offset, buf, len) == len;
}

static NtfsRun *ntfs_run_at(RVecNtfsRun *runs, ut64 offset) {
	size_t low = 0, high = RVecNtfsRun_length (runs);
	while (low < high) {
		size_t mid = low + (high - low) / 2;
		NtfsRun *run = RVecNtfsRun_at (runs, mid);
		if (run->logical > offset) {
			high = mid;
		} else if (offset - run->logical >= run->size) {
			low = mid + 1;
		} else {
			return run;
		}
	}
	return NULL;
}

static bool ntfs_stream_read(NtfsFS *fs, NtfsStream *stream, ut64 offset, ut8 *buf, int len) {
	if (len < 0 || offset > stream->size || (ut64)len > stream->size - offset || stream->status == R_FS_WALK_UNSUPPORTED) {
		return false;
	}
	if (stream->resident) {
		memcpy (buf, stream->resident + offset, len);
		return true;
	}
	int done = 0;
	while (done < len) {
		ut64 logical = offset + done;
		NtfsRun *run = ntfs_run_at (&stream->runs, logical);
		if (!run) {
			return false;
		}
		int chunk = R_MIN ((ut64)(len - done), run->size - (logical - run->logical));
		if (run->physical == UT64_MAX || logical >= stream->initialized) {
			memset (buf + done, 0, chunk);
		} else {
			chunk = R_MIN ((ut64)chunk, stream->initialized - logical);
			if (!ntfs_disk (fs, run->physical + logical - run->logical, buf + done, chunk)) {
				return false;
			}
		}
		done += chunk;
	}
	return true;
}

// Structural MFT record header validation, split from fixup application so
// carved remnants can be accepted even when their update sequence array is
// inconsistent (journal copies often carry zeroed sector tails).
static bool ntfs_record_header(NtfsFS *fs, const ut8 *record) {
	if (memcmp (record, "FILE", 4)) {
		return false;
	}
	ut32 size = fs->record_size;
	ut32 usa = r_read_le16 (record + 4), count = r_read_le16 (record + 6);
	ut32 first = r_read_le16 (record + 20), used = r_read_le32 (record + 24), allocated = r_read_le32 (record + 28);
	if (usa < 42 || (usa & 1) || count != size / fs->sector_size + 1
			|| usa > fs->sector_size - 2 || count * 2 > fs->sector_size - 2 - usa
			|| first < usa + count * 2 || (first & 7) || first > used || used > allocated || allocated > size || used - first < 4) {
		return false;
	}
	return true;
}

static bool ntfs_fixup(NtfsFS *fs, ut8 *record) {
	if (!ntfs_record_header (fs, record)) {
		return false;
	}
	ut32 usa = r_read_le16 (record + 4), count = r_read_le16 (record + 6);
	ut16 signature = r_read_le16 (record + usa);
	ut32 i;
	for (i = 1; i < count; i++) {
		if (r_read_le16 (record + i * fs->sector_size - 2) != signature) {
			return false;
		}
	}
	for (i = 1; i < count; i++) {
		r_write_le16 (record + i * fs->sector_size - 2, r_read_le16 (record + usa + i * 2));
	}
	return true;
}

// Attribute offsets are checked before interpreting any resident value or run list.
static int ntfs_attribute(const ut8 *record, ut32 *offset, const ut8 **attribute) {
	ut32 used = r_read_le32 (record + 24);
	if (*offset > used || used - *offset < 4) {
		return R_FS_WALK_ERROR;
	}
	const ut8 *attr = record + *offset;
	if (r_read_le32 (attr) == UT32_MAX) {
		return R_FS_WALK_COMPLETE;
	}
	if (used - *offset < 24) {
		return R_FS_WALK_ERROR;
	}
	ut32 len = r_read_le32 (attr + 4);
	if (len < 24 || (len & 7) || len > used - *offset || attr[8] > 1) {
		return R_FS_WALK_ERROR;
	}
	ut32 header = attr[8]? 64: 24, name = r_read_le16 (attr + 10), namesize = (ut32)attr[9] * 2;
	if (len < header || (namesize && (name < header || name > len || namesize > len - name))) {
		return R_FS_WALK_ERROR;
	}
	ut32 value = r_read_le16 (attr + (attr[8]? 32: 20));
	if (value < header || value > len || (namesize && name + namesize > value)
			|| (!attr[8] && r_read_le32 (attr + 16) > len - value)) {
		return R_FS_WALK_ERROR;
	}
	*attribute = attr;
	*offset += len;
	return R_FS_WALK_STOPPED;
}

static ut64 ntfs_unsigned(const ut8 *bytes, unsigned size) {
	ut64 value = 0;
	unsigned i;
	for (i = 0; i < size; i++) {
		value |= (ut64)bytes[i] << (i * 8);
	}
	return value;
}

static int ntfs_runs(NtfsFS *fs, const ut8 *attr, RVecNtfsRun *runs) {
	ut64 vcn = r_read_le64 (attr + 16), highest = r_read_le64 (attr + 24), lcn = 0;
	ut32 offset = r_read_le16 (attr + 32), length = r_read_le32 (attr + 4);
	if (!vcn && highest == UT64_MAX && offset < length && !attr[offset]) {
		return R_FS_WALK_COMPLETE;
	}
	if (highest == UT64_MAX || vcn > highest || highest >= UT64_MAX / fs->cluster_size) {
		return R_FS_WALK_ERROR;
	}
	while (offset < length && attr[offset]) {
		unsigned count_size = attr[offset] & 15, delta_size = attr[offset++] >> 4;
		if (!count_size || count_size > 8 || delta_size > 8 || count_size + delta_size > length - offset) {
			return R_FS_WALK_ERROR;
		}
		ut64 count = ntfs_unsigned (attr + offset, count_size);
		offset += count_size;
		if (!count || count > highest + 1 - vcn) {
			return R_FS_WALK_ERROR;
		}
		ut64 physical = UT64_MAX;
		// Only a zero offset width denotes a hole; a signed zero delta still maps storage.
		if (delta_size) {
			ut64 delta = ntfs_unsigned (attr + offset, delta_size);
			bool negative = attr[offset + delta_size - 1] & 128;
			if (negative) {
				ut64 magnitude = delta_size == 8? ~delta + 1: ((ut64)1 << (delta_size * 8)) - delta;
				if (magnitude > lcn) {
					return R_FS_WALK_ERROR;
				}
				lcn -= magnitude;
			} else {
				if (delta > UT64_MAX - lcn) {
					return R_FS_WALK_ERROR;
				}
				lcn += delta;
			}
			if (lcn >= fs->clusters || count > fs->clusters - lcn) {
				return R_FS_WALK_ERROR;
			}
			physical = lcn * fs->cluster_size;
		}
		offset += delta_size;
		NtfsRun *run = RVecNtfsRun_emplace_back (runs);
		if (!run) {
			return R_FS_WALK_ERROR;
		}
		*run = (NtfsRun){ vcn * fs->cluster_size, physical, count * fs->cluster_size };
		vcn += count;
	}
	return offset < length && vcn == highest + 1? R_FS_WALK_COMPLETE: R_FS_WALK_ERROR;
}

static int ntfs_stream_add(NtfsFS *fs, const ut8 *record, ut64 id, const ut8 *attr, NtfsStream *stream, bool first) {
	if (first) {
		stream->present = true;
		stream->flags = r_read_le16 (attr + 12);
		stream->size = attr[8]? r_read_le64 (attr + 48): r_read_le32 (attr + 16);
		stream->allocated = attr[8]? r_read_le64 (attr + 40): 0;
		stream->initialized = attr[8]? r_read_le64 (attr + 56): stream->size;
		if (stream->initialized > stream->size || stream->size > INT64_MAX) {
			return R_FS_WALK_ERROR;
		}
	} else if (stream->resident || !attr[8] || stream->flags != r_read_le16 (attr + 12)) {
		return R_FS_WALK_ERROR;
	}
	if (r_read_le16 (attr + 12) & (1 | 0x4000)) {
		return R_FS_WALK_UNSUPPORTED;
	}
	if (attr[8]) {
		NtfsRun *last = RVecNtfsRun_last (&stream->runs);
		ut64 next = last? (last->logical + last->size) / fs->cluster_size: 0;
		if (r_read_le64 (attr + 16) != next) {
			return R_FS_WALK_ERROR;
		}
		return ntfs_runs (fs, attr, &stream->runs);
	}
	ut32 size = r_read_le32 (attr + 16), value = r_read_le16 (attr + 20);
	stream->resident = malloc (R_MAX (size, 1));
	if (!stream->resident) {
		return R_FS_WALK_ERROR;
	}
	memcpy (stream->resident, attr + value, size);
	stream->record = id;
	stream->value_offset = attr - record + value;
	stream->usa = r_read_le16 (record + 4);
	return R_FS_WALK_COMPLETE;
}

static int ntfs_stream_finish(NtfsStream *stream) {
	NtfsRun *last = RVecNtfsRun_last (&stream->runs);
	if (stream->status == R_FS_WALK_COMPLETE && !stream->resident
			&& (last? stream->size > last->logical + last->size: stream->size != 0)) {
		stream->status = R_FS_WALK_ERROR;
	}
	return stream->status;
}

typedef struct {
	NtfsFS *fs;
	const ut8 *base, *record;
	ut8 *extension;
	ut64 base_id, id, position, cached_id;
	ut32 offset;
	NtfsStream list;
	HtUP *seen;
	int status;
	bool base_done, has_list;
} NtfsAttrIter;

static bool ntfs_record(NtfsFS *fs, ut64 id, ut8 *record);

static void ntfs_attrs_init(NtfsAttrIter *iter, NtfsFS *fs, const ut8 *record, ut64 id) {
	*iter = (NtfsAttrIter){ .fs = fs, .base = record, .record = record,
		.base_id = id, .id = id, .cached_id = UT64_MAX,
		.offset = r_read_le16 (record + 20), .status = R_FS_WALK_COMPLETE };
}

static void ntfs_attrs_fini(NtfsAttrIter *iter) {
	ntfs_stream_fini (&iter->list);
	ht_up_free (iter->seen);
	free (iter->extension);
}

static bool ntfs_attrs_list(NtfsAttrIter *iter, const ut8 *attr) {
	if (iter->has_list || r_read_le64 (iter->base + 32)) {
		return false;
	}
	iter->has_list = true;
	iter->list.status = ntfs_stream_add (iter->fs, iter->base, iter->base_id, attr, &iter->list, true);
	if (attr[9] || r_read_le16 (attr + 12) || ntfs_stream_finish (&iter->list) != R_FS_WALK_COMPLETE
			|| iter->list.size < 26 || iter->list.size > iter->fs->size || iter->list.initialized != iter->list.size) {
		return false;
	}
	size_t i;
	for (i = 0; i < RVecNtfsRun_length (&iter->list.runs); i++) {
		if (RVecNtfsRun_at (&iter->list.runs, i)->physical == UT64_MAX) {
			return false;
		}
	}
	iter->seen = ht_up_new0 ();
	iter->extension = malloc (iter->fs->record_size);
	return iter->seen && iter->extension;
}

static int ntfs_attrs_next(NtfsAttrIter *iter, const ut8 **attribute) {
	if (!iter->base_done) {
		int status = ntfs_attribute (iter->base, &iter->offset, attribute);
		if (status == R_FS_WALK_STOPPED) {
			if (r_read_le32 (*attribute) == 0x20 && !ntfs_attrs_list (iter, *attribute)) {
				iter->status = R_FS_WALK_ERROR;
			}
			return status;
		}
		iter->base_done = true;
		if (status != R_FS_WALK_COMPLETE) {
			iter->status = R_FS_WALK_ERROR;
		}
	}
	if (iter->status != R_FS_WALK_COMPLETE || !iter->has_list) {
		return iter->status;
	}
	while (iter->position < iter->list.size) {
		ut8 entry[26], name[NTFS_NAME_MAX * sizeof (ut16)];
		if (!ntfs_stream_read (iter->fs, &iter->list, iter->position, entry, sizeof (entry))) {
			break;
		}
		ut32 length = r_read_le16 (entry + 4), namesize = (ut32)entry[6] * 2, start = entry[7];
		ut64 reference = r_read_le64 (entry + 16), id = reference & 0xffffffffffffULL;
		ut64 vcn = r_read_le64 (entry + 8), key = (id << 16) | r_read_le16 (entry + 24);
		if (length < sizeof (entry) || (length & 7) || length > iter->list.size - iter->position
				|| !r_read_le32 (entry) || r_read_le32 (entry) == UT32_MAX
				|| (namesize && (start < sizeof (entry) || start > length || namesize > length - start))
				|| ht_up_find (iter->seen, key, NULL) || !ht_up_insert (iter->seen, key, iter)
				|| (namesize && !ntfs_stream_read (iter->fs, &iter->list, iter->position + start, name, namesize))) {
			break;
		}
		if (id == iter->base_id) {
			iter->record = iter->base;
		} else {
			if (id != iter->cached_id) {
				if (!ntfs_record (iter->fs, id, iter->extension)) {
					break;
				}
				iter->cached_id = id;
			}
			iter->record = iter->extension;
			ut64 base = iter->base_id | (ut64)r_read_le16 (iter->base + 16) << 48;
			if (r_read_le64 (iter->record + 32) != base
					|| ((r_read_le16 (iter->record + 22) ^ r_read_le16 (iter->base + 22)) & 1)) {
				break;
			}
		}
		if (!r_read_le16 (iter->record + 16) || r_read_le16 (iter->record + 16) != reference >> 48) {
			break;
		}
		ut32 offset = r_read_le16 (iter->record + 20);
		const ut8 *attr, *found = NULL;
		int status;
		while ((status = ntfs_attribute (iter->record, &offset, &attr)) == R_FS_WALK_STOPPED) {
			if (id != iter->base_id && r_read_le32 (attr) == 0x20) {
				status = R_FS_WALK_ERROR;
				break;
			}
			if (r_read_le16 (attr + 14) == r_read_le16 (entry + 24)) {
				if (found || r_read_le32 (attr) != r_read_le32 (entry) || attr[9] != entry[6]
						|| (attr[8]? r_read_le64 (attr + 16): 0) != vcn
						|| (namesize && memcmp (attr + r_read_le16 (attr + 10), name, namesize))) {
					status = R_FS_WALK_ERROR;
					break;
				}
				found = attr;
			}
		}
		if (status != R_FS_WALK_COMPLETE || !found) {
			break;
		}
		iter->position += length;
		if (id != iter->base_id) {
			iter->id = id;
			*attribute = found;
			return R_FS_WALK_STOPPED;
		}
	}
	iter->status = iter->position == iter->list.size? R_FS_WALK_COMPLETE: R_FS_WALK_ERROR;
	return iter->status;
}

static int ntfs_stream(NtfsFS *fs, const ut8 *record, ut64 id, ut32 type, NtfsStream *stream) {
	NtfsAttrIter iter;
	ntfs_attrs_init (&iter, fs, record, id);
	const ut8 *attr;
	bool found = false;
	int status;
	stream->status = R_FS_WALK_UNSUPPORTED;
	while ((status = ntfs_attrs_next (&iter, &attr)) == R_FS_WALK_STOPPED) {
		if (r_read_le32 (attr) != type || attr[9]) {
			continue;
		}
		if (!found || stream->status == R_FS_WALK_COMPLETE) {
			stream->status = ntfs_stream_add (fs, iter.record, iter.id, attr, stream, !found);
			if (iter.id == id) {
				NtfsRun *last = RVecNtfsRun_last (&stream->runs);
				stream->local_size = stream->resident? stream->size: last? R_MIN (stream->size, last->logical + last->size): 0;
			}
		}
		found = true;
	}
	if (status != R_FS_WALK_COMPLETE) {
		stream->status = R_FS_WALK_ERROR;
	}
	stream->metadata = iter.list.runs;
	memset (&iter.list.runs, 0, sizeof (iter.list.runs));
	ntfs_attrs_fini (&iter);
	return ntfs_stream_finish (stream);
}

static bool ntfs_record_fixup(NtfsFS *fs, ut64 id, ut8 *record) {
	if (!ntfs_fixup (fs, record)) {
		return false;
	}
	// NTFS 3.1 added the record number before the update sequence array.
	const ut32 number = r_read_le16 (record + 4) >= 48? r_read_le32 (record + 44): 0;
	return !number || number == (ut32)id;
}

static bool ntfs_record(NtfsFS *fs, ut64 id, ut8 *record) {
	return id < fs->mft.initialized / fs->record_size && ntfs_stream_read (fs, &fs->mft, id * fs->record_size, record, fs->record_size)
		&& ntfs_record_fixup (fs, id, record);
}

static int ntfs_bit(NtfsFS *fs, NtfsStream *stream, NtfsBitmapCache *cache, ut64 bit) {
	ut64 byte = bit / 8;
	if (stream->status != R_FS_WALK_COMPLETE || byte >= stream->initialized) {
		return -1;
	}
	if (!cache->size || byte < cache->page || byte - cache->page >= cache->size) {
		cache->page = byte / sizeof (cache->data) * sizeof (cache->data);
		cache->size = R_MIN ((ut64)sizeof (cache->data), stream->initialized - cache->page);
		cache->known = true;
		ut64 offset = cache->page, end = offset + cache->size;
		while (!stream->resident && offset < end) {
			NtfsRun *run = ntfs_run_at (&stream->runs, offset);
			if (!run || run->physical == UT64_MAX) {
				cache->known = false;
				break;
			}
			offset += R_MIN (end - offset, run->size - (offset - run->logical));
		}
		cache->known = cache->known && ntfs_stream_read (fs, stream, cache->page, cache->data, cache->size);
	}
	return cache->known? (cache->data[byte - cache->page] >> (bit % 8)) & 1: -1;
}

static bool ntfs_initialize(NtfsFS *fs) {
	ut8 boot[512];
	if (fs->root->delta > UT64_MAX - sizeof (boot)
			|| fs->root->iob.read_at (fs->root->iob.io, fs->root->delta, boot, sizeof (boot)) != sizeof (boot)
			|| memcmp (boot + 3, "NTFS    ", 8)) {
		return false;
	}
	fs->sector_size = r_read_le16 (boot + 11);
	ut32 spc = boot[13];
	if (fs->sector_size < 512 || fs->sector_size > 4096 || (fs->sector_size & (fs->sector_size - 1))
			|| !spc || (spc & (spc - 1))) {
		return false;
	}
	fs->cluster_size = fs->sector_size * spc;
	fs->record_size = ntfs_clusters_to_size ((st8)boot[64], fs->cluster_size);
	ut32 index_size = ntfs_clusters_to_size ((st8)boot[68], fs->cluster_size);
	ut64 mft = r_read_le64 (boot + 48);
	fs->mirror = r_read_le64 (boot + 56);
	if (!fs->record_size || fs->record_size < fs->sector_size || fs->record_size > 65536
			|| fs->record_size % fs->sector_size || index_size < fs->sector_size
			|| index_size > 65536 || index_size % fs->sector_size) {
		return false;
	}
	fs->geometry = true;
	ut64 sectors = r_read_le64 (boot + 40);
	if (!sectors || sectors > (UT64_MAX - fs->root->delta) / fs->sector_size) {
		return false;
	}
	fs->size = sectors * fs->sector_size;
	fs->clusters = sectors / spc;
	if (mft >= fs->clusters) {
		return false;
	}
	if (r_read_le16 (boot + 510) != 0xaa55) {
		R_LOG_WARN ("Damaged NTFS boot signature: retaining MFT inspection");
	}
	ut8 *record = malloc (fs->record_size);
	if (!record) {
		return false;
	}
	bool ok = ntfs_disk (fs, mft * fs->cluster_size, record, fs->record_size) && ntfs_fixup (fs, record)
		&& ntfs_stream (fs, record, 0, 0x80, &fs->mft) != R_FS_WALK_UNSUPPORTED
		&& !fs->mft.resident && RVecNtfsRun_length (&fs->mft.runs) && fs->mft.size <= fs->size;
	if (ok) {
		fs->records = fs->mft.initialized / fs->record_size;
		NtfsRun *first = ntfs_run_at (&fs->mft.runs, 0);
		ok = first && first->physical == mft * fs->cluster_size && ntfs_duplicate_limit (&fs->mft) == UT64_MAX;
		size_t i;
		for (i = 0; i < RVecNtfsRun_length (&fs->mft.runs); i++) {
			if (RVecNtfsRun_at (&fs->mft.runs, i)->physical == UT64_MAX) {
				ok = false;
			}
		}
		if (!ok) {
			fs->mft.status = R_FS_WALK_ERROR;
		} else if (fs->mft.status != R_FS_WALK_COMPLETE) {
			R_LOG_WARN ("Incomplete NTFS MFT mapping: retaining readable records");
		}
		ntfs_stream (fs, record, 0, 0xb0, &fs->mft_bitmap);
		if (ntfs_record (fs, 6, record)) {
			ntfs_stream (fs, record, 6, 0x80, &fs->bitmap);
		}
		fs->dirty = true;
		if (ntfs_record (fs, 3, record)) {
			NtfsAttrIter attrs;
			ntfs_attrs_init (&attrs, fs, record, 3);
			const ut8 *attr;
			bool clean = false;
			int status;
			while ((status = ntfs_attrs_next (&attrs, &attr)) == R_FS_WALK_STOPPED) {
				if (r_read_le32 (attr) == 0x70 && !attr[8] && r_read_le32 (attr + 16) >= 12) {
					const ut8 *value = attr + r_read_le16 (attr + 20);
					clean = value[8] == 3 && value[9] <= 1 && !(r_read_le16 (value + 10) & 1);
				}
			}
			fs->dirty = !clean || status != R_FS_WALK_COMPLETE;
			ntfs_attrs_fini (&attrs);
		}
	}
	free (record);
	return ok && fs->records > 6;
}

static void ntfs_name_free(void *ptr) {
	NtfsName *name = ptr;
	free (name->name);
	free (name);
}

static int ntfs_physical_compare(const NtfsRun *left, const NtfsRun *right) {
	return left->physical < right->physical? -1: left->physical > right->physical;
}

static void ntfs_merge_runs(RVecNtfsRun *runs) {
	RVecNtfsRun_sort (runs, ntfs_physical_compare);
	size_t i, count = 0, length = RVecNtfsRun_length (runs);
	for (i = 0; i < length; i++) {
		NtfsRun run = *RVecNtfsRun_at (runs, i);
		NtfsRun *previous = count? RVecNtfsRun_at (runs, count - 1): NULL;
		if (previous && run.physical <= previous->physical + previous->size) {
			previous->size = R_MAX (previous->size, run.physical + run.size - previous->physical);
		} else {
			run.logical = run.physical;
			*RVecNtfsRun_at (runs, count++) = run;
		}
	}
	while (RVecNtfsRun_length (runs) > count) {
		RVecNtfsRun_pop_back (runs);
	}
}

static bool ntfs_live_runs(NtfsFS *fs, const ut8 *record, ut64 id) {
	NtfsAttrIter iter;
	ntfs_attrs_init (&iter, fs, record, id);
	const ut8 *attr;
	int status;
	bool complete = true;
	while ((status = ntfs_attrs_next (&iter, &attr)) == R_FS_WALK_STOPPED) {
		if (!attr[8]) {
			continue;
		}
		RVecNtfsRun runs = {0};
		complete &= ntfs_runs (fs, attr, &runs) == R_FS_WALK_COMPLETE;
		size_t i;
		for (i = 0; i < RVecNtfsRun_length (&runs); i++) {
			NtfsRun *run = RVecNtfsRun_at (&runs, i);
			if (run->physical == UT64_MAX) {
				continue;
			}
			NtfsRun *copy = RVecNtfsRun_emplace_back (&fs->owners);
			if (!copy) {
				RVecNtfsRun_fini (&runs);
				ntfs_attrs_fini (&iter);
				return false;
			}
			*copy = *run;
			if (id == 8 && r_read_le32 (attr) == 0x80) {
				copy = RVecNtfsRun_emplace_back (&fs->bad);
				if (!copy) {
					RVecNtfsRun_fini (&runs);
					ntfs_attrs_fini (&iter);
					return false;
				}
				*copy = *run;
			}
		}
		RVecNtfsRun_fini (&runs);
	}
	ntfs_attrs_fini (&iter);
	return complete && status == R_FS_WALK_COMPLETE;
}

static bool ntfs_span_add(RVecNtfsRun *spans, const NtfsStream *stream, ut64 from, ut64 to) {
	if (stream->status != R_FS_WALK_COMPLETE) {
		return stream->status == R_FS_WALK_UNSUPPORTED;
	}
	if (from >= to) {
		return true;
	}
	size_t i;
	for (i = RVecNtfsRun_length (&stream->runs); i > 0; i--) {
		const NtfsRun *run = RVecNtfsRun_at (&stream->runs, i - 1);
		ut64 end = R_MIN (to, run->logical + run->size);
		if (end <= from) {
			break;
		}
		ut64 start = R_MAX (from, run->logical);
		if (run->physical == UT64_MAX || start >= end) {
			continue;
		}
		NtfsRun *span = RVecNtfsRun_emplace_back (spans);
		if (!span) {
			return false;
		}
		*span = (NtfsRun){ 0, run->physical + (start - run->logical), end - start };
	}
	return true;
}

// compressed and encrypted streams have no run map, so their unwritten
// ranges cannot be enumerated and the result must not be reported as complete
static bool ntfs_unwritten_add(NtfsFS *fs, const NtfsStream *stream) {
	if (stream->status == R_FS_WALK_UNSUPPORTED) {
		// no unnamed data stream (a directory) or nothing past ValidDataLength
		return !stream->present || stream->initialized >= stream->size;
	}
	return ntfs_span_add (&fs->unwritten, stream, stream->initialized, stream->size);
}

static void ntfs_children_free(HtUPKv *kv) {
	r_list_free (kv->value);
}

static bool ntfs_add_name(NtfsFS *fs, NtfsName *name) {
	if (!r_list_append (fs->names, name)) {
		ntfs_name_free (name);
		return false;
	}
	if (!ht_up_find (fs->nodes, name->id, NULL) && !ht_up_insert (fs->nodes, name->id, name)) {
		return false;
	}
	RList *children = ht_up_find (fs->children, name->parent, NULL);
	if (!children) {
		children = r_list_new ();
		if (!children || !ht_up_insert (fs->children, name->parent, children)) {
			r_list_free (children);
			return false;
		}
	}
	return r_list_append (children, name) != NULL;
}

static bool ntfs_valid_name(const ut8 *value, ut32 length) {
	ut32 i;
	for (i = 0; i < length; i++) {
		ut16 ch = r_read_le16 (value + i * 2);
		if (!ch || ch == '/' || ch == '\\' || is_low_surrogate (ch)) {
			return false;
		}
		if (is_high_surrogate (ch)) {
			if (++i >= length) {
				return false;
			}
			ch = r_read_le16 (value + i * 2);
			if (!is_low_surrogate (ch)) {
				return false;
			}
		}
	}
	return true;
}

static int ntfs_name_compare(const void *a, const void *b) {
	const NtfsName *left = a, *right = b;
	int result = r_str_casecmp (left->name, right->name);
	return result? result: strcmp (left->name, right->name);
}

static bool ntfs_sort_children(void *user, const ut64 id, const void *value) {
	r_list_sort ((RList *)value, ntfs_name_compare);
	return true;
}

// Escape control characters, unpaired surrogates and the given reserved characters.
static char *ntfs_decode_name(const ut8 *value, ut32 length, const char *reserved) {
	RStrBuf *sb = r_strbuf_new ("");
	R_RETURN_VAL_IF_FAIL (sb, NULL);
	ut32 i;
	for (i = 0; i < length; i++) {
		ut32 code = r_read_le16 (value + i * 2);
		if (is_high_surrogate (code) && i + 1 < length) {
			ut32 low = r_read_le16 (value + (i + 1) * 2);
			if (is_low_surrogate (low)) {
				code = 0x10000 + ((code - UT16_HIGH_SURROGATE_MIN) << 10) + low - UT16_LOW_SURROGATE_MIN;
				i++;
			}
		}
		bool ok = true;
		if (is_surrogate (code)) {
			ok = r_strbuf_appendf (sb, "%%u%04X", code);
		} else if (code < 32 || code == 127 || (code < 127 && strchr (reserved, code))) {
			ok = r_strbuf_appendf (sb, "%%%02X", code);
		} else {
			ut8 utf8[4];
			int len = r_utf8_encode (utf8, code);
			if (len > 0) {
				ok = r_strbuf_append_n (sb, (const char *)utf8, len);
			}
		}
		if (!ok) {
			r_strbuf_free (sb);
			return NULL;
		}
	}
	return r_strbuf_drain (sb);
}

static bool ntfs_data_add(NtfsFS *fs, NtfsAttrIter *iter, const ut8 *attr, HtSU *index) {
	char *name = ntfs_decode_name (attr + r_read_le16 (attr + 10), attr[9], "/\\:%");
	if (R_STR_ISEMPTY (name)) {
		free (name);
		return false;
	}
	bool found;
	ut64 position = ht_su_find (index, name, &found);
	NtfsData *data;
	if (found) {
		data = RVecNtfsData_at (&fs->streams, position);
		free (name);
		if (!attr[8] || !r_read_le64 (attr + 16)) {
			data->conflict = true;
			data->data.status = R_FS_WALK_ERROR;
		}
	} else {
		position = RVecNtfsData_length (&fs->streams);
		data = RVecNtfsData_emplace_back (&fs->streams);
		if (!data) {
			free (name);
			return false;
		}
		*data = (NtfsData){ .owner = iter->base_id, .sequence = r_read_le16 (iter->base + 16),
			.state = r_read_le16 (iter->base + 22), .name = name };
		if (!ht_su_insert (index, name, position)) {
			data->data.status = R_FS_WALK_ERROR;
			return false;
		}
	}
	if (!found || data->data.status == R_FS_WALK_COMPLETE) {
		data->data.status = ntfs_stream_add (fs, iter->record, iter->id, attr, &data->data, !found);
		if (iter->id == iter->base_id) {
			NtfsRun *last = RVecNtfsRun_last (&data->data.runs);
			data->data.local_size = data->data.resident? data->data.size: last? R_MIN (data->data.size, last->logical + last->size): 0;
		}
	}
	return true;
}

static void ntfs_data_finish(NtfsFS *fs, NtfsAttrIter *iter, size_t first, int status, bool in_use) {
	size_t i, j;
	for (i = first; i < RVecNtfsData_length (&fs->streams); i++) {
		NtfsStream *data = &RVecNtfsData_at (&fs->streams, i)->data;
		if (status != R_FS_WALK_COMPLETE) {
			data->status = R_FS_WALK_ERROR;
		}
		for (j = 0; j < RVecNtfsRun_length (&iter->list.runs); j++) {
			NtfsRun *run = RVecNtfsRun_emplace_back (&data->metadata);
			if (!run) {
				data->status = R_FS_WALK_ERROR;
				fs->owners_complete = false;
				break;
			}
			*run = *RVecNtfsRun_at (&iter->list.runs, j);
		}
		if (ntfs_stream_finish (data) == R_FS_WALK_ERROR && in_use) {
			fs->owners_complete = false;
		}
		if (in_use && iter->base_id != 8) {
			fs->slack_complete &= ntfs_span_add (&fs->slack, data, data->size, data->allocated);
			fs->unwritten_complete &= ntfs_unwritten_add (fs, data);
		}
	}
}

static size_t ntfs_data_first(NtfsFS *fs, ut64 owner) {
	size_t low = 0, high = RVecNtfsData_length (&fs->streams);
	while (low < high) {
		size_t mid = low + (high - low) / 2;
		if (RVecNtfsData_at (&fs->streams, mid)->owner < owner) {
			low = mid + 1;
		} else {
			high = mid;
		}
	}
	return low;
}

static bool ntfs_catalog(NtfsFS *fs) {
	if (fs->catalog_ready) {
		return fs->catalog_complete;
	}
	fs->catalog_ready = true;
	fs->catalog_complete = true;
	fs->slack_complete = true;
	fs->unwritten_complete = true;
	fs->owners_complete = fs->mft_bitmap.status == R_FS_WALK_COMPLETE;
	fs->owners_complete &= fs->mft.status == R_FS_WALK_COMPLETE;
	fs->owners_complete &= fs->mft_bitmap.initialized >= (fs->records + 7) / 8;
	fs->owners_complete &= !fs->dirty;
	fs->names = r_list_newf (ntfs_name_free);
	fs->nodes = ht_up_new0 ();
	fs->children = ht_up_new (NULL, ntfs_children_free, NULL);
	ut8 *record = malloc (fs->record_size);
	if (!record || !fs->names || !fs->nodes || !fs->children) {
		free (record);
		fs->catalog_complete = fs->owners_complete = false;
		return false;
	}
	NtfsRun *boot = RVecNtfsRun_emplace_back (&fs->owners);
	if (boot) {
		*boot = (NtfsRun){ 0, 0, fs->cluster_size };
	} else {
		fs->owners_complete = false;
	}
	if (fs->mirror < fs->clusters) {
		NtfsRun *mirror = RVecNtfsRun_emplace_back (&fs->owners);
		if (mirror) {
			ut64 offset = fs->mirror * fs->cluster_size;
			*mirror = (NtfsRun){ offset, offset, R_MIN (fs->size - offset, R_MAX ((ut64)fs->record_size * 4, fs->cluster_size)) };
		} else {
			fs->owners_complete = false;
		}
	} else {
		fs->owners_complete = false;
	}
	size_t index;
	for (index = 0; index < RVecNtfsRun_length (&fs->mft.runs); index++) {
		NtfsRun *copy = RVecNtfsRun_emplace_back (&fs->owners);
		if (!copy) {
			fs->owners_complete = false;
			break;
		}
		*copy = *RVecNtfsRun_at (&fs->mft.runs, index);
	}
	ut64 id;
	for (id = 0; id < fs->records; id++) {
		int allocated = ntfs_bit (fs, &fs->mft_bitmap, &fs->mft_cache, id);
		if (!ntfs_record (fs, id, record)) {
			if (allocated != 0 || id < 12) {
				fs->catalog_complete = fs->owners_complete = false;
			}
			continue;
		}
		bool in_use = (r_read_le16 (record + 22) & 1) != 0;
		bool live = id < 24 || in_use || allocated != 0;
		if (live) {
			fs->owners_complete &= ntfs_live_runs (fs, record, id);
		}
		if (r_read_le64 (record + 32)) {
			continue;
		}
		NtfsAttrIter attrs;
		ntfs_attrs_init (&attrs, fs, record, id);
		const ut8 *attr;
		NtfsStream data = {0};
		ntfs_stream (fs, record, id, 0x80, &data);
		bool named = false;
		HtSU *streams = NULL;
		size_t first_stream = RVecNtfsData_length (&fs->streams);
		int status;
		while ((status = ntfs_attrs_next (&attrs, &attr)) == R_FS_WALK_STOPPED) {
			if (r_read_le32 (attr) == 0x80 && attr[9]) {
				if (!streams) {
					streams = ht_su_new0 ();
				}
				if (!streams || !ntfs_data_add (fs, &attrs, attr, streams)) {
					fs->catalog_complete = fs->owners_complete = false;
				}
			}
			if (r_read_le32 (attr) != 0x30 || attr[8] || r_read_le32 (attr + 16) < 66) {
				continue;
			}
			const ut8 *value = attr + r_read_le16 (attr + 20);
			ut32 length = value[64];
			if (!length || value[65] > 3 || value[65] == 2 || length * 2 > r_read_le32 (attr + 16) - 66
					|| !ntfs_valid_name (value + 66, length)) {
				continue;
			}
			char name[NTFS_NAME_MAX * 4 + 1];
			int bytes = r_str_utf16_to_utf8 ((ut8 *)name, sizeof (name), value + 66, length * 2, false);
			if (bytes < 1) {
				continue;
			}
			if (strchr (name, '/') || strchr (name, '\\')) {
				continue;
			}
			NtfsName *entry = R_NEW0 (NtfsName);
			entry->id = id;
			entry->parent = r_read_le64 (value) & 0xffffffffffffULL;
			entry->parent_sequence = r_read_le64 (value) >> 48;
			entry->sequence = r_read_le16 (record + 16);
			entry->type = r_read_le16 (record + 22) & 2? 'd': r_read_le32 (value + 56) & 0x20000000? 's': 'f';
			entry->size = entry->type == 'f'? data.size: 0;
			entry->has_data = data.present;
			entry->time = ntfs_filetime_to_unix (r_read_le64 (value + 16));
			entry->flags = r_read_le16 (record + 22) & 1? 0: R_FS_FILE_DELETED | R_FS_FILE_HEURISTIC;
			if ((entry->flags & R_FS_FILE_DELETED) && allocated > 0) {
				entry->flags |= R_FS_FILE_CONFLICT;
			} else if (allocated < 0) {
				entry->flags |= R_FS_FILE_PARTIAL;
			}
			entry->name = strdup (name);
			if (!entry->name) {
				ntfs_name_free (entry);
				fs->catalog_complete = fs->owners_complete = false;
				break;
			}
			if (!ntfs_add_name (fs, entry)) {
				fs->catalog_complete = fs->owners_complete = false;
				break;
			}
			named = true;
		}
		if (!named && (id == 5 || (id >= 24 && !live && r_read_le16 (record + 16)
				&& (data.status != R_FS_WALK_UNSUPPORTED || first_stream < RVecNtfsData_length (&fs->streams))))) {
			NtfsName *entry = R_NEW0 (NtfsName);
			entry->id = id;
			entry->parent = id == 5? 5: UT64_MAX;
			entry->sequence = r_read_le16 (record + 16);
			entry->parent_sequence = entry->sequence;
			entry->type = id == 5? 'd': 'f';
			entry->size = data.size;
			entry->has_data = data.present;
			entry->flags = id == 5? 0: R_FS_FILE_DELETED | R_FS_FILE_HEURISTIC;
			entry->name = id == 5? strdup ("."): r_str_newf ("mft-%"PFMT64u, id);
			if (!entry->name) {
				ntfs_name_free (entry);
				fs->catalog_complete = fs->owners_complete = false;
			} else if (!ntfs_add_name (fs, entry)) {
				fs->catalog_complete = fs->owners_complete = false;
			}
		}
		fs->catalog_complete &= status == R_FS_WALK_COMPLETE;
		ntfs_data_finish (fs, &attrs, first_stream, status, in_use);
		if (in_use && id != 8) {
			fs->slack_complete &= ntfs_span_add (&fs->slack, &data, data.size, data.allocated);
			fs->unwritten_complete &= ntfs_unwritten_add (fs, &data);
		}
		ht_su_free (streams);
		ntfs_attrs_fini (&attrs);
		ntfs_stream_fini (&data);
	}
	free (record);
	ntfs_merge_runs (&fs->owners);
	ntfs_merge_runs (&fs->bad);
	ntfs_merge_runs (&fs->slack);
	ntfs_merge_runs (&fs->unwritten);
	ht_up_foreach (fs->children, ntfs_sort_children, NULL);
	RListIter *iter;
	NtfsName *name;
	r_list_foreach (fs->names, iter, name) {
		NtfsName *parent = ht_up_find (fs->nodes, name->parent, NULL);
		if (name->parent == UT64_MAX) {
			continue;
		}
		// A child stores its parent's sequence as of its own creation; a stale
		// (older) reference is normal because directories bump their sequence on
		// every modification. Only a missing parent, a parent record that is no
		// longer a directory (reused), or a future sequence is a real conflict.
		if (!parent || parent->type != 'd' || name->parent_sequence > parent->sequence) {
			name->flags |= R_FS_FILE_CONFLICT | R_FS_FILE_HEURISTIC;
		}
	}
	if (!fs->catalog_complete) {
		R_LOG_WARN ("Damaged NTFS metadata: retaining readable MFT entries");
	}
	return fs->catalog_complete;
}

static NtfsName *ntfs_named_record(NtfsFS *fs, ut64 id) {
	return fs->nodes? ht_up_find (fs->nodes, id, NULL): NULL;
}

static ut64 ntfs_lookup(NtfsFS *fs, const char *path) {
	ntfs_catalog (fs);
	ut64 parent = 5;
	char *copy = strdup (path), *state = NULL;
	if (!copy) {
		return UT64_MAX;
	}
	char *part = r_str_tok_r (copy, "/", &state);
	while (part) {
		NtfsName *directory = ntfs_named_record (fs, parent);
		if (!directory || directory->type != 'd') {
			parent = UT64_MAX;
			break;
		}
		if (!strcmp (part, ".") || !strcmp (part, "..")) {
			if (!strcmp (part, "..")) {
				parent = directory->parent;
			}
			part = r_str_tok_r (NULL, "/", &state);
			continue;
		}
		ut64 found = UT64_MAX;
		bool exact = false, ambiguous = false;
		RListIter *iter;
		NtfsName *name;
		RList *children = ht_up_find (fs->children, parent, NULL);
		r_list_foreach (children, iter, name) {
			if (directory && name->parent == parent && name->parent_sequence <= directory->sequence
					&& !(name->flags & R_FS_FILE_DELETED) && !r_str_casecmp (name->name, part)) {
				bool matches = !strcmp (name->name, part);
				if (exact && !matches) {
					continue;
				}
				if (matches && !exact) {
					found = name->id;
					exact = true;
					ambiguous = false;
				} else {
					ambiguous |= found != UT64_MAX && found != name->id;
					found = name->id;
				}
			}
		}
		parent = ambiguous? UT64_MAX: found;
		if (parent == UT64_MAX) {
			break;
		}
		part = r_str_tok_r (NULL, "/", &state);
	}
	free (copy);
	return parent;
}

static ut64 ntfs_fork_path(NtfsFS *fs, const char *path, NtfsName **owner, bool *recognized) {
	*owner = NULL;
	*recognized = false;
	const char *at = path, *marker = NULL;
	while ((at = strstr (at, "/..namedfork"))) {
		if (!at[12] || at[12] == '/') {
			marker = at;
		}
		at++;
	}
	if (!marker) {
		return UT64_MAX;
	}
	char *base = r_str_ndup (path, marker - path);
	if (!base) {
		return UT64_MAX;
	}
	ut64 id = ntfs_lookup (fs, base);
	free (base);
	*owner = ntfs_named_record (fs, id);
	if (!*owner) {
		return UT64_MAX;
	}
	*recognized = true;
	const char *name = marker + 12;
	if (*name == '/') {
		name++;
	}
	if (!strcmp (name, "data") && (*owner)->type != 'd' && (*owner)->has_data) {
		return id;
	}
	if (!r_str_startswith (name, "ads:")) {
		return UT64_MAX;
	}
	size_t i;
	for (i = ntfs_data_first (fs, id); i < RVecNtfsData_length (&fs->streams); i++) {
		NtfsData *stream = RVecNtfsData_at (&fs->streams, i);
		if (stream->owner != id) {
			break;
		}
		if (!strcmp (stream->name, name + 4)) {
			return NTFS_STREAM_ID | i;
		}
	}
	return UT64_MAX;
}

static ut64 ntfs_duplicate_limit(NtfsStream *stream) {
	RVecNtfsRun physical = {0};
	size_t i;
	ut64 limit = UT64_MAX;
	for (i = 0; i < RVecNtfsRun_length (&stream->runs); i++) {
		NtfsRun *run = RVecNtfsRun_at (&stream->runs, i);
		if (run->physical != UT64_MAX) {
			NtfsRun *copy = RVecNtfsRun_emplace_back (&physical);
			if (!copy) {
				limit = 0;
				goto done;
			}
			*copy = *run;
		}
	}
	RVecNtfsRun_sort (&physical, ntfs_physical_compare);
	ut64 end = 0, first = 0;
	for (i = 0; i < RVecNtfsRun_length (&physical); i++) {
		NtfsRun *run = RVecNtfsRun_at (&physical, i);
		if (i && run->physical < end) {
			limit = R_MIN (limit, R_MAX (first, run->logical));
			first = R_MIN (first, run->logical);
			end = R_MAX (end, run->physical + run->size);
		} else {
			first = run->logical;
			end = run->physical + run->size;
		}
	}
 done:
	RVecNtfsRun_fini (&physical);
	return limit;
}

static bool ntfs_resident_location(NtfsFS *fs, NtfsStream *stream, ut64 logical, ut64 *physical, ut64 *available) {
	ut64 offset = stream->value_offset + logical;
	ut64 sector = offset / fs->sector_size, within = offset % fs->sector_size;
	// The original sector-trailer bytes are stored in the update sequence array.
	if (within >= fs->sector_size - 2) {
		offset = stream->usa + (sector + 1) * 2 + within - (fs->sector_size - 2);
		*available = fs->sector_size - within;
	} else {
		*available = fs->sector_size - 2 - within;
	}
	ut64 address = stream->record * fs->record_size + offset;
	NtfsRun *run = ntfs_run_at (&fs->mft.runs, address);
	if (!run || run->physical == UT64_MAX) {
		return false;
	}
	*physical = run->physical + address - run->logical;
	*available = R_MIN (*available, run->size - (address - run->logical));
	return true;
}

static int ntfs_emit_range(RFSRange *run, const RFSRange *next, RFSRangeCb cb, void *user) {
	if (run->size && (run->flags != next->flags || run->logical + run->size != next->logical
			|| (next->physical != UT64_MAX && run->physical + run->size != next->physical))) {
		if (!cb (run, user)) {
			return R_FS_WALK_STOPPED;
		}
		run->size = 0;
	}
	if (!run->size) {
		*run = *next;
	} else {
		run->size += next->size;
	}
	return R_FS_WALK_COMPLETE;
}

static int FSP(_forensic_extents)(RFSFile *file, RFSRangeCb cb, void *user) {
	NtfsFile *entry = file->ptr;
	NtfsFS *fs = entry->fs;
	NtfsStream *stream = entry->data;
	if (!fs->native || file->type != 'f' || stream->status == R_FS_WALK_UNSUPPORTED) {
		return R_FS_WALK_UNSUPPORTED;
	}
	ut64 limit = file->size, logical = 0, readable = UT64_MAX;
	int status = stream->status;
	// Carved remnants are historical snapshots: skip the deleted-record
	// reallocation gate (their clusters may legitimately be free or reused;
	// the carved/partial flags already convey the uncertainty).
	if (entry->recovery && !entry->remnant) {
		ntfs_catalog (fs);
		int allocated = ntfs_bit (fs, &fs->mft_bitmap, &fs->mft_cache, entry->id);
		if (stream->resident && stream->record != entry->id) {
			int extension = ntfs_bit (fs, &fs->mft_bitmap, &fs->mft_cache, stream->record);
			if (extension != 0) {
				allocated = extension;
			}
		}
		if (!entry->deleted || !fs->owners_complete || allocated != 0 || entry->conflict) {
			file->flags |= R_FS_FILE_PARTIAL;
			if (!entry->deleted || allocated > 0 || entry->conflict) {
				file->flags |= R_FS_FILE_CONFLICT;
			}
			entry->planned = true;
			entry->readable = 0;
			return R_FS_WALK_ERROR;
		}
		ut64 duplicate = ntfs_duplicate_limit (stream);
		if (duplicate < limit) {
			limit = duplicate;
			file->flags |= R_FS_FILE_CONFLICT;
			status = R_FS_WALK_ERROR;
		}
		size_t i;
		for (i = 0; i < RVecNtfsRun_length (&stream->metadata); i++) {
			NtfsRun *metadata = RVecNtfsRun_at (&stream->metadata, i);
			if (metadata->physical == UT64_MAX) {
				limit = R_MIN (limit, stream->local_size);
				status = R_FS_WALK_ERROR;
				break;
			}
			ut64 offset;
			for (offset = 0; offset < metadata->size; offset += fs->cluster_size) {
				ut64 physical = metadata->physical + offset;
				int allocated = ntfs_bit (fs, &fs->bitmap, &fs->bitmap_cache, physical / fs->cluster_size);
				bool owned = ntfs_run_at (&fs->owners, physical) != NULL;
				if (allocated != 0 || owned) {
					limit = R_MIN (limit, stream->local_size);
					status = R_FS_WALK_ERROR;
					if (allocated > 0 || owned) {
						file->flags |= R_FS_FILE_CONFLICT;
					}
					break;
				}
			}
		}
	}
	RFSRange run = {0};
	while (logical < limit) {
		ut64 physical, size;
		ut32 flags;
		if (stream->resident) {
			if (entry->remnant && entry->rem_off != UT64_MAX) {
				// carved record: content lives at the remnant's disk location,
				// not in an MFT slot ntfs_resident_location could map
				physical = entry->rem_off + stream->value_offset + logical;
				size = stream->size - logical;
			} else if (!ntfs_resident_location (fs, stream, logical, &physical, &size)) {
				status = R_FS_WALK_ERROR;
				break;
			}
			flags = R_FS_RANGE_ALLOCATED;
		} else {
			NtfsRun *mapping = ntfs_run_at (&stream->runs, logical);
			if (!mapping) {
				status = R_FS_WALK_ERROR;
				break;
			}
			size = mapping->size - (logical - mapping->logical);
			physical = mapping->physical == UT64_MAX? UT64_MAX: mapping->physical + logical - mapping->logical;
			if (physical == UT64_MAX) {
				flags = R_FS_RANGE_SPARSE;
			} else {
				size = R_MIN (size, fs->cluster_size - physical % fs->cluster_size);
				int allocated = ntfs_bit (fs, &fs->bitmap, &fs->bitmap_cache, physical / fs->cluster_size);
				bool owned = entry->recovery && ntfs_run_at (&fs->owners, physical);
				if (entry->recovery && (allocated != 0 || owned)) {
					if (allocated > 0 || owned) {
						file->flags |= R_FS_FILE_CONFLICT;
					}
					status = R_FS_WALK_ERROR;
					if (!entry->salvage) {
						break;
					}
					readable = R_MIN (readable, logical);
					logical += R_MIN (size, limit - logical);
					continue;
				}
				flags = allocated < 0? R_FS_RANGE_UNKNOWN: allocated? R_FS_RANGE_ALLOCATED: R_FS_RANGE_FREE;
				if (allocated < 0) {
					status = R_FS_WALK_ERROR;
				}
				if (logical >= stream->initialized) {
					flags |= R_FS_RANGE_UNWRITTEN;
				} else {
					size = R_MIN (size, stream->initialized - logical);
				}
			}
		}
		size = R_MIN (size, limit - logical);
		RFSRange next = { logical, physical == UT64_MAX? UT64_MAX: file->root->delta + physical, size, flags };
		if (ntfs_emit_range (&run, &next, cb, user) == R_FS_WALK_STOPPED) {
			return R_FS_WALK_STOPPED;
		}
		logical += size;
	}
	if (run.size && !cb (&run, user)) {
		return R_FS_WALK_STOPPED;
	}
	if (entry->recovery) {
		entry->readable = R_MIN (readable, logical);
		entry->planned = true;
	}
	if (status != R_FS_WALK_COMPLETE || logical != file->size) {
		file->flags |= R_FS_FILE_PARTIAL;
		return R_FS_WALK_ERROR;
	}
	return R_FS_WALK_COMPLETE;
}

static bool ntfs_accept_range(const RFSRange *range, void *user) {
	return true;
}

static void FSP(_forensic_close)(RFSFile *file) {
	NtfsFile *entry = file->ptr;
	if (entry->grub) {
		file->ptr = entry->grub;
		FSP(_close) (file);
		grubfs_free (entry->grub);
	}
	ntfs_stream_fini (&entry->local);
	free (entry);
	file->ptr = NULL;
}

static void ntfs_remnants_scan(NtfsFS *fs);

static RFSFile *FSP(_forensic_open_id)(RFSRoot *root, ut64 id, ut32 flags) {
	NtfsFS *fs = root->ptr;
	if (!fs->native || (flags & ~(R_FS_OPEN_RECOVER | R_FS_OPEN_SALVAGE))) {
		return NULL;
	}
	if (id & NTFS_REMNANT_ID) {
		// Carved MFT remnant: open the stale record at its disk location and
		// serve its $DATA through the normal stream machinery. Ids are
		// index-based (NTFS_REMNANT_ID | scan index) because several remnants
		// can share one record number across generations.
		ntfs_catalog (fs);
		ntfs_remnants_scan (fs);
		ut64 index = id ^ NTFS_REMNANT_ID;
		if (index >= RVecNtfsRemnant_length (&fs->remnants)) {
			return NULL;
		}
		NtfsRemnant *rem = RVecNtfsRemnant_at (&fs->remnants, index);
		ut8 *record = malloc (fs->record_size);
		if (!record) {
			return NULL;
		}
		bool ok = ntfs_disk (fs, rem->offset, record, fs->record_size)
				&& ntfs_record_header (fs, record);
		if (ok) {
			ntfs_fixup (fs, record); // best effort, as in the scanner
			if (rem->number != UT32_MAX && r_read_le16 (record + 4) >= 48) {
				// the record at the carved offset must still be the carved one
				ok = r_read_le32 (record + 44) == rem->number;
			}
		}
		if (!ok) {
			free (record);
			return NULL;
		}
		RFSFile *file = r_fs_file_new (root, rem->name? rem->name: "remnant");
		if (!file) {
			free (record);
			return NULL;
		}
		NtfsFile *entry = R_NEW0 (NtfsFile);
		if (!entry) {
			r_fs_file_free (file);
			free (record);
			return NULL;
		}
		entry->fs = fs;
		entry->data = &entry->local;
		entry->id = rem->number;
		entry->remnant = true;
		entry->rem_off = rem->offset;
		file->ptr = entry;
		file->id = id;
		file->type = rem->type;
		file->time = rem->time;
		file->flags |= R_FS_FILE_CARVED | (rem->fixup_valid? 0: R_FS_FILE_PARTIAL);
		ntfs_stream (fs, record, rem->number, 0x80, entry->data);
		file->size = entry->data->size;
		if (entry->data->status == R_FS_WALK_ERROR) {
			file->flags |= R_FS_FILE_PARTIAL;
		}
		if (entry->data->resident && file->size) {
			// resident content lives inside the carved record, not the MFT slot
			file->off = root->delta + rem->offset + entry->data->value_offset;
		} else {
			NtfsRun *run = ntfs_run_at (&entry->data->runs, 0);
			if (run && run->physical != UT64_MAX) {
				file->off = root->delta + run->physical;
			}
		}
		free (record);
		return file;
	}
	ut64 file_id = id;
	NtfsData *selected = NULL;
	if (id & NTFS_STREAM_ID) {
		ntfs_catalog (fs);
		ut64 index = id ^ NTFS_STREAM_ID;
		if (index >= RVecNtfsData_length (&fs->streams)) {
			return NULL;
		}
		selected = RVecNtfsData_at (&fs->streams, index);
		id = selected->owner;
	}
	if (id >= fs->records) {
		return NULL;
	}
	ut8 *record = malloc (fs->record_size);
	if (!record) {
		return NULL;
	}
	if (!ntfs_record (fs, id, record) || r_read_le64 (record + 32) || !r_read_le16 (record + 16)
			|| (selected && (r_read_le16 (record + 16) != selected->sequence || r_read_le16 (record + 22) != selected->state))) {
		free (record);
		return NULL;
	}
	bool deleted = !(r_read_le16 (record + 22) & 1);
	if ((flags & R_FS_OPEN_RECOVER) && (id < 24 || !deleted || ntfs_bit (fs, &fs->mft_bitmap, &fs->mft_cache, id) != 0)) {
		free (record);
		return NULL;
	}
	char *name = selected? r_str_newf ("ads:%s", selected->name): r_str_newf ("mft-%"PFMT64u, id);
	RFSFile *file = r_fs_file_new (root, name);
	free (name);
	NtfsFile *entry = R_NEW0 (NtfsFile);
	entry->fs = fs;
	entry->data = selected? &selected->data: &entry->local;
	entry->conflict = selected && selected->conflict;
	entry->id = id;
	entry->deleted = deleted;
	entry->recovery = flags & R_FS_OPEN_RECOVER;
	entry->salvage = entry->recovery && (flags & R_FS_OPEN_SALVAGE);
	file->ptr = entry;
	file->id = file_id;
	file->type = r_read_le16 (record + 22) & 2? 'd': 'f';
	NtfsAttrIter attrs;
	ntfs_attrs_init (&attrs, fs, record, id);
	const ut8 *attr;
	while (ntfs_attrs_next (&attrs, &attr) == R_FS_WALK_STOPPED) {
		if (attr[8]) {
			continue;
		}
		const ut8 *value = attr + r_read_le16 (attr + 20);
		if (r_read_le32 (attr) == 0x10 && r_read_le32 (attr + 16) >= 16) {
			file->time = ntfs_filetime_to_unix (r_read_le64 (value + 8));
		} else if (r_read_le32 (attr) == 0x30 && r_read_le32 (attr + 16) >= 66
				&& file->type != 'd' && (r_read_le32 (value + 56) & 0x20000000)) {
			file->type = 's';
		}
	}
	ntfs_attrs_fini (&attrs);
	if (selected) {
		file->type = 'f';
	} else {
		ntfs_stream (fs, record, id, 0x80, entry->data);
	}
	file->size = entry->data->size;
	if (deleted) {
		file->flags |= R_FS_FILE_DELETED;
	}
	if (entry->conflict) {
		file->flags |= R_FS_FILE_CONFLICT;
	}
	if (entry->data->status == R_FS_WALK_ERROR) {
		file->flags |= R_FS_FILE_PARTIAL;
	}
	if (entry->data->resident && file->size) {
		ut64 physical, available;
		if (ntfs_resident_location (fs, entry->data, 0, &physical, &available)) {
			file->off = root->delta + physical;
		}
	} else {
		NtfsRun *run = ntfs_run_at (&entry->data->runs, 0);
		if (run && run->physical != UT64_MAX) {
			file->off = root->delta + run->physical;
		}
	}
	free (record);
	return file;
}

static int FSP(_forensic_read)(RFSFile *file, ut64 addr, int len) {
	NtfsFile *entry = file->ptr;
	if (entry->grub && entry->data->status == R_FS_WALK_UNSUPPORTED) {
		file->ptr = entry->grub;
		int result = FSP(_read) (file, addr, len);
		file->ptr = entry;
		return result;
	}
	if (addr >= file->size) {
		return 0;
	}
	ut64 readable = file->size;
	if (entry->deleted) {
		if (!entry->planned) {
			bool recovery = entry->recovery;
			entry->recovery = true;
			FSP(_forensic_extents) (file, ntfs_accept_range, NULL);
			entry->recovery = recovery;
		}
		readable = entry->planned? entry->readable: 0;
	}
	if (addr >= readable) {
		return -1;
	}
	len = R_MIN ((ut64)len, readable - addr);
	int done = 0;
	while (done < len) {
		ut64 logical = addr + done;
		int chunk = len - done;
		if (!entry->data->resident) {
			NtfsRun *run = ntfs_run_at (&entry->data->runs, logical);
			if (!run) {
				file->flags |= R_FS_FILE_PARTIAL;
				break;
			}
			chunk = R_MIN ((ut64)chunk, run->size - (logical - run->logical));
			chunk = R_MIN ((ut64)chunk, entry->fs->cluster_size - logical % entry->fs->cluster_size);
		}
		if (!ntfs_stream_read (entry->fs, entry->data, logical, file->data + done, chunk)) {
			file->flags |= R_FS_FILE_PARTIAL;
			break;
		}
		done += chunk;
	}
	return done? done: -1;
}

static RFSFile *FSP(_forensic_open)(RFSRoot *root, const char *path, bool create) {
	NtfsFS *fs = root->ptr;
	ut64 id = fs->native? ntfs_lookup (fs, path): UT64_MAX;
	bool fork_path = false;
	NtfsName *owner;
	if (fs->native && id == UT64_MAX) {
		id = ntfs_fork_path (fs, path, &owner, &fork_path);
	}
	RFSFile *native = id != UT64_MAX? FSP(_forensic_open_id) (root, id, 0): NULL;
	if (native && native->type == 'f' && ((NtfsFile *)native->ptr)->data->status != R_FS_WALK_UNSUPPORTED) {
		NtfsFile *entry = native->ptr;
		if (entry->data->status == R_FS_WALK_ERROR && !entry->data->resident && !RVecNtfsRun_length (&entry->data->runs)) {
			FSP(_forensic_close) (native);
			r_fs_file_free (native);
			return NULL;
		}
		RFSFile *file = r_fs_file_new (root, path);
		file->ptr = entry;
		file->id = native->id;
		file->off = native->off;
		file->size = native->size;
		file->type = native->type;
		file->flags = native->flags;
		file->time = native->time;
		r_fs_file_free (native);
		return file;
	}
	if (fork_path) {
		if (native) {
			FSP(_forensic_close) (native);
			r_fs_file_free (native);
		}
		return NULL;
	}
	RFSFile *file = FSP(_open) (root, path, create);
	if (!file) {
		if (native) {
			FSP(_forensic_close) (native);
			r_fs_file_free (native);
		}
		return NULL;
	}
	NtfsFile *entry = native? native->ptr: R_NEW0 (NtfsFile);
	entry->fs = fs;
	entry->grub = file->ptr;
	if (!native) {
		entry->data = &entry->local;
		entry->data->status = R_FS_WALK_UNSUPPORTED;
	} else {
		file->id = native->id;
		r_fs_file_free (native);
	}
	file->ptr = entry;
	return file;
}

static void ntfs_evidence(NtfsFS *fs, RFSFile *file, const NtfsName *name, const char *source) {
	RFSFileEvidence *ev = r_fs_file_add_evidence (file, source);
	ev->record = name->id;
	ev->parent = name->parent;
	ev->generation = name->sequence;
	if (name->parent != UT64_MAX) {
		ev->parent_generation = name->parent_sequence;
	} else {
		file->flags |= R_FS_FILE_CARVED | R_FS_FILE_NAME_LOST;
	}
	ut64 address = name->id * fs->record_size;
	NtfsRun *run = ntfs_run_at (&fs->mft.runs, address);
	if (run && run->physical != UT64_MAX) {
		ev->metadata = fs->root->delta + run->physical + (address - run->logical);
	}
	if (file->id == name->id) {
		ev->streams = ntfs_data_first (fs, name->id + 1) - ntfs_data_first (fs, name->id);
	}
}

static RList *ntfs_stream_directory(NtfsFS *fs, NtfsName *owner, int view) {
	RList *result = r_list_newf ((RListFree)r_fs_file_free);
	if (!(view & (owner->flags & R_FS_FILE_DELETED? R_FS_VIEW_DELETED: R_FS_VIEW_NORMAL | R_FS_VIEW_SPECIAL))) {
		return result;
	}
	if (owner->type != 'd' && owner->has_data) {
		RFSFile *file = r_fs_file_new (fs->root, "data");
		file->id = owner->id;
		file->size = owner->size;
		file->type = 'f';
		file->flags = owner->flags;
		if (view & R_FS_VIEW_FORENSIC) {
			ntfs_evidence (fs, file, owner, "data");
		}
		r_list_append (result, file);
	}
	size_t i;
	for (i = ntfs_data_first (fs, owner->id); i < RVecNtfsData_length (&fs->streams); i++) {
		NtfsData *stream = RVecNtfsData_at (&fs->streams, i);
		if (stream->owner != owner->id) {
			break;
		}
		char *name = r_str_newf ("ads:%s", stream->name);
		if (!name) {
			continue;
		}
		RFSFile *file = r_fs_file_new (fs->root, name);
		free (name);
		file->id = NTFS_STREAM_ID | i;
		file->size = stream->data.size;
		file->type = 'f';
		file->flags = owner->flags;
		if (view & R_FS_VIEW_FORENSIC) {
			ntfs_evidence (fs, file, owner, "ads");
		}
		if (stream->conflict) {
			file->flags |= R_FS_FILE_CONFLICT;
		}
		if (stream->data.status != R_FS_WALK_COMPLETE) {
			file->flags |= R_FS_FILE_PARTIAL;
		}
		r_list_append (result, file);
	}
	return result;
}

static ut32 ntfs_remnant_hash(NtfsFS *fs, const ut8 *data) {
	// Mask the fixup tails (last 2 bytes of each sector) so records differing
	// only in fixup state hash identically.
	ut32 h = 2166136261u;
	ut32 i;
	for (i = 0; i < fs->record_size; i++) {
		if (fs->sector_size >= 2 && ((i + 2) % fs->sector_size == 0 || (i + 1) % fs->sector_size == 0)) {
			continue;
		}
		h = (h ^ data[i]) * 16777619u;
	}
	return h;
}

static void ntfs_remnant_clear(NtfsRemnant *rem) {
	free (rem->name);
	memset (rem, 0, sizeof (*rem));
}

// Validate a candidate MFT record and extract its forensic identity. The
// record must pass fixup/USA validation, carry a parsable $FILE_NAME, and be
// a base record (no extension cross-references into the live MFT).
static bool ntfs_remnant_parse(NtfsFS *fs, const ut8 *raw, NtfsRemnant *out) {
	ut8 *record = malloc (fs->record_size);
	bool ok = false;
	memset (out, 0, sizeof (*out));
	out->number = UT32_MAX;
	out->parent = UT64_MAX;
	out->parent_sequence = UT16_MAX;
	if (!record) {
		return false;
	}
	memcpy (record, raw, fs->record_size);
	if (!ntfs_record_header (fs, record)) {
		goto cleanup;
	}
	out->fixup_valid = ntfs_fixup (fs, record);
	ut32 usa = r_read_le16 (record + 4);
	out->sequence = r_read_le16 (record + 16);
	out->in_use = r_read_le16 (record + 22) & 1;
	out->hash = ntfs_remnant_hash (fs, record);
	if (usa >= 48) {
		ut32 number = r_read_le32 (record + 44);
		if (number < fs->records) {
			out->number = number;
		}
	}
	ut64 base = r_read_le64 (record + 32);
	if (base && (!out->number || base != out->number)) {
		goto cleanup;
	}
	ut32 offset = r_read_le16 (record + 20);
	const ut8 *attr;
	int status;
	bool named = false;
	while ((status = ntfs_attribute (record, &offset, &attr)) == R_FS_WALK_STOPPED) {
		ut32 type = r_read_le32 (attr);
		if (type == 0x30 && !attr[8] && !named) {
			ut32 vlen = r_read_le32 (attr + 16);
			ut32 voff = r_read_le16 (attr + 20);
			if (voff <= vlen && vlen >= 66) {
				const ut8 *value = attr + voff;
				ut32 length = value[64];
				ut32 ns = value[65];
				if (!length || ns > 3 || ns == 2 || length > NTFS_NAME_MAX
						|| length * 2 > vlen - 66 || !ntfs_valid_name (value + 66, length)) {
					continue;
				}
				char name[NTFS_NAME_MAX + 1];
				int bytes = r_str_utf16_to_utf8 ((ut8 *)name, sizeof (name) - 1, value + 66, length * 2, false);
				if (bytes < 1 || strchr (name, '/') || strchr (name, '\\')) {
					continue;
				}
				name[bytes] = 0;
				out->name = strdup (name);
				ut64 reference = r_read_le64 (value);
				out->parent = reference & 0xffffffffffffULL;
				out->parent_sequence = reference >> 48;
				out->time = ntfs_filetime_to_unix (r_read_le64 (value + 16));
				// carved records can carry corrupted timestamps; reject
				// implausible values (past year 2100) rather than report them
				if (out->time > 4102444800ULL) {
					out->time = 0;
				}
				named = out->name != NULL;
			}
		} else if (type == 0x90 || type == 0xa0) {
			out->type = 'd';
		} else if (type == 0x80) {
			if (out->type != 'd') {
				out->type = 'f';
			}
			ut64 size = attr[8]? r_read_le64 (attr + 48): r_read_le32 (attr + 16);
			if (size <= ST64_MAX) {
				out->size = size;
			}
		}
	}
	if (status != R_FS_WALK_COMPLETE || !named) {
		goto cleanup;
	}
	ok = true;
cleanup:
	if (!ok) {
		ntfs_remnant_clear (out);
	}
	free (record);
	return ok;
}

static bool ntfs_remnant_duplicate(NtfsFS *fs, const NtfsRemnant *rem) {
	size_t i;
	for (i = 0; i < RVecNtfsRemnant_length (&fs->remnants); i++) {
		const NtfsRemnant *old = RVecNtfsRemnant_at (&fs->remnants, i);
		// journal often logs the same MFT state repeatedly: one copy per
		// (record, name, sequence) historical state is enough
		if (old->number == rem->number && old->sequence == rem->sequence
				&& !strcmp (old->name? old->name: "", rem->name? rem->name: "")) {
			return true;
		}
		if (old->hash == rem->hash && old->number == rem->number) {
			return true;
		}
	}
	if (rem->number != UT32_MAX && fs->nodes) {
		// a copy of the record's current catalog state adds no information
		NtfsName *current = ht_up_find (fs->nodes, rem->number, NULL);
		if (current && current->sequence == rem->sequence
				&& current->name && rem->name && !strcmp (current->name, rem->name)) {
			return true;
		}
		ut8 *live = malloc (fs->record_size);
		if (live) {
			bool dup = false;
			if (ntfs_record (fs, rem->number, live)) {
				ut8 *copy = malloc (fs->record_size);
				if (copy) {
					memcpy (copy, live, fs->record_size);
					dup = ntfs_remnant_hash (fs, copy) == rem->hash;
					free (copy);
				}
			}
			free (live);
			if (dup) {
				return true;
			}
		}
	}
	return false;
}

// Scan a byte range for stale MFT record candidates. Candidates may start at
// arbitrary offsets and span cluster boundaries, so every position is offered
// and validated through the disk read.
static void ntfs_remnant_scan_range(NtfsFS *fs, ut64 base, ut64 size, ut8 *cluster, ut8 *record, ut64 *scanned) {
	ut64 pos = base;
	ut64 end = base + size;
	while (pos < end && *scanned < NTFS_REMNANT_SCAN_MAX) {
		ut64 chunk = R_MIN (fs->cluster_size, end - pos);
		(*scanned)++;
		if (!ntfs_disk (fs, pos, cluster, chunk)) {
			pos += fs->cluster_size;
			continue;
		}
		ut32 o;
		for (o = 0; o + 4 <= chunk; o++) {
			if (memcmp (cluster + o, "FILE", 4)) {
				continue;
			}
			if (pos + o + fs->record_size > fs->size) {
				continue;
			}
			if (!ntfs_disk (fs, pos + o, record, fs->record_size)) {
				continue;
			}
			NtfsRemnant rem;
			if (!ntfs_remnant_parse (fs, record, &rem)) {
				continue;
			}
			rem.offset = pos + o;
			if (ntfs_remnant_duplicate (fs, &rem)) {
				ntfs_remnant_clear (&rem);
				continue;
			}
			NtfsRemnant *slot = RVecNtfsRemnant_emplace_back (&fs->remnants);
			if (!slot) {
				ntfs_remnant_clear (&rem);
				return;
			}
			*slot = rem;
		}
		pos += fs->cluster_size;
	}
}

// The NTFS journal keeps transactional copies of MFT records, which are a
// rich source of pre-deletion metadata even while their clusters stay
// allocated. Scan $LogFile extents in addition to free space.
static void ntfs_remnant_scan_journal(NtfsFS *fs, const char *name, ut8 *cluster, ut8 *record, ut64 *scanned) {
	size_t i;
	for (i = 0; i < r_list_length (fs->names); i++) {
		NtfsName *n = r_list_get_n (fs->names, i);
		if (!n || !n->name || strcmp (n->name, name)) {
			continue;
		}
		ut8 *buf = malloc (fs->record_size);
		if (!buf) {
			return;
		}
		if (ntfs_record (fs, n->id, buf)) {
			NtfsStream stream = {0};
			ntfs_stream (fs, buf, n->id, 0x80, &stream);
			size_t r;
			for (r = 0; r < RVecNtfsRun_length (&stream.runs); r++) {
				NtfsRun *run = RVecNtfsRun_at (&stream.runs, r);
				if (run && run->physical != UT64_MAX && run->size) {
					ntfs_remnant_scan_range (fs, run->physical, run->size, cluster, record, scanned);
				}
			}
			ntfs_stream_fini (&stream);
		}
		free (buf);
		return;
	}
}

// Scan free clusters (per $Bitmap) plus the NTFS journal for stale MFT
// records. Remnants may start at arbitrary byte offsets, so every position
// in every scanned cluster is offered as a candidate; validation rejects
// the noise.
static void ntfs_remnants_scan(NtfsFS *fs) {
	if (fs->remnants_scanned) {
		return;
	}
	fs->remnants_scanned = true;
	if (!fs->native || !fs->cluster_size || !fs->record_size) {
		return;
	}
	ut8 *cluster = malloc (fs->cluster_size);
	ut8 *record = malloc (fs->record_size);
	if (!cluster || !record) {
		free (cluster);
		free (record);
		return;
	}
	ut64 scanned = 0;
	if (fs->bitmap.status == R_FS_WALK_COMPLETE) {
		ut64 c;
		for (c = 0; c < fs->clusters && scanned < NTFS_REMNANT_SCAN_MAX; c++) {
			if (ntfs_bit (fs, &fs->bitmap, &fs->bitmap_cache, c) != 0) {
				continue;
			}
			ntfs_remnant_scan_range (fs, c * fs->cluster_size, fs->cluster_size, cluster, record, &scanned);
		}
	}
	if (scanned < NTFS_REMNANT_SCAN_MAX) {
		ntfs_remnant_scan_journal (fs, "$LogFile", cluster, record, &scanned);
	}
	free (cluster);
	free (record);
}

static char *ntfs_remnant_comment(NtfsFS *fs, const NtfsRemnant *rem) {
	char slot[160];
	if (rem->number == UT32_MAX) {
		snprintf (slot, sizeof (slot), "no embedded record number");
	} else {
		NtfsName *live = fs->nodes? ht_up_find (fs->nodes, rem->number, NULL): NULL;
		if (live) {
			snprintf (slot, sizeof (slot), "prior state of record %u (catalog: '%s')", rem->number, live->name);
		} else {
			snprintf (slot, sizeof (slot), "record %u (slot now free)", rem->number);
		}
	}
	return r_str_newf ("%s, found at cluster %"PFMT64u" +0x%x",
			slot, rem->offset / fs->cluster_size, (ut32)(rem->offset % fs->cluster_size));
}

// Annotate deleted entries whose parent chain is broken when a remnant
// preserves the parent's former name.
static void ntfs_remnant_annotate(NtfsFS *fs, RList *result) {
	RListIter *iter;
	RFSFile *file;
	size_t ri;
	r_list_foreach (result, iter, file) {
		RFSFileEvidence *ev = r_fs_file_evidence (file);
		if (!ev || ev->parent == UT64_MAX || !(file->flags & R_FS_FILE_DELETED)
				|| !(file->flags & R_FS_FILE_CONFLICT)) {
			continue;
		}
		for (ri = 0; ri < RVecNtfsRemnant_length (&fs->remnants); ri++) {
			NtfsRemnant *rem = RVecNtfsRemnant_at (&fs->remnants, ri);
			if (rem->number == ev->parent && rem->type == 'd' && rem->name) {
				char *note = r_str_newf ("parent record %u was directory '%s' (remnant)", rem->number, rem->name);
				if (note) {
					if (ev->comment) {
						// r_str_append frees the old buffer on failure
						ev->comment = r_str_append (ev->comment, note);
						free (note);
					} else {
						ev->comment = note; // take ownership
					}
				}
				break;
			}
		}
	}
}

// Surface carved remnants as forensic evidence entries in volume scans.
static void ntfs_remnant_emit(NtfsFS *fs, RFSRoot *root, RList *result) {
	size_t ri;
	for (ri = 0; ri < RVecNtfsRemnant_length (&fs->remnants); ri++) {
		NtfsRemnant *rem = RVecNtfsRemnant_at (&fs->remnants, ri);
		RFSFile *file = r_fs_file_new (root, rem->name);
		if (!file) {
			continue;
		}
		// index-based ids: record numbers collide across generations
		file->id = NTFS_REMNANT_ID | ri;
		file->type = rem->type? rem->type: 'f';
		file->size = rem->size;
		file->time = rem->time;
		file->flags = R_FS_FILE_CARVED | R_FS_FILE_HEURISTIC | (rem->size? 0: R_FS_FILE_SIZE_UNKNOWN)
			| (rem->fixup_valid? 0: R_FS_FILE_PARTIAL);
		RFSFileEvidence *ev = r_fs_file_add_evidence (file, "remnant");
		if (!ev) {
			r_fs_file_free (file);
			continue;
		}
		ev->record = rem->number == UT32_MAX? UT64_MAX: rem->number;
		ev->parent = rem->parent;
		if (rem->parent != UT64_MAX) {
			ev->parent_generation = rem->parent_sequence;
		}
		ev->generation = rem->sequence;
		ev->metadata = fs->root->delta + rem->offset;
		ev->comment = ntfs_remnant_comment (fs, rem);
		r_list_append (result, file);
	}
}

static RList *FSP(_forensic_dir)(RFSRoot *root, const char *path, ut64 id, int view) {
	NtfsFS *fs = root->ptr;
	if (!fs->native) {
		if (!(view & (R_FS_VIEW_NORMAL | R_FS_VIEW_SPECIAL))) {
			return NULL;
		}
		root->ptr = fs->grub;
		RList *result = FSP(_dir) (root, path, id, view);
		root->ptr = fs;
		return result;
	}
	ntfs_catalog (fs);
	bool carve = !id && (view & R_FS_VIEW_DELETED);
	ut64 parent = id == UT64_MAX? ntfs_lookup (fs, path): id;
	NtfsName *directory = ntfs_named_record (fs, parent);
	if (!carve && !directory && id == UT64_MAX) {
		bool recognized;
		ut64 selected = ntfs_fork_path (fs, path, &directory, &recognized);
		if (recognized && directory && selected == UT64_MAX
				&& (r_str_endswith (path, "/..namedfork") || r_str_endswith (path, "/..namedfork/"))) {
			return ntfs_stream_directory (fs, directory, view);
		}
		return NULL;
	}
	if (!carve && directory && (directory->type != 'd' || (id != UT64_MAX
			&& (r_str_endswith (path, "/..namedfork") || r_str_endswith (path, "/..namedfork/"))))) {
		return ntfs_stream_directory (fs, directory, view);
	}
	if (!carve && !directory) {
		return NULL;
	}
	RList *result = r_list_newf ((RListFree)r_fs_file_free);
	RListIter *iter;
	NtfsName *name;
	RList *children = carve? fs->names: ht_up_find (fs->children, parent, NULL);
	r_list_foreach (children, iter, name) {
		if (name->id == parent && !strcmp (name->name, ".")) {
			continue;
		}
		if ((!carve && (name->parent != parent || name->parent_sequence > directory->sequence))
				|| !(view & (name->flags & R_FS_FILE_DELETED? R_FS_VIEW_DELETED: R_FS_VIEW_NORMAL | R_FS_VIEW_SPECIAL))
				|| (carve && !(name->flags & R_FS_FILE_DELETED))) {
			continue;
		}
		RFSFile *file = r_fs_file_new (root, name->name);
		file->id = name->id;
		file->size = name->size;
		file->time = name->time;
		file->type = name->type;
		file->flags = name->flags;
		if (view & R_FS_VIEW_FORENSIC) {
			ntfs_evidence (fs, file, name, "mft");
		}
		r_list_append (result, file);
	}
	if (carve) {
		ntfs_remnants_scan (fs);
		ntfs_remnant_annotate (fs, result);
		ntfs_remnant_emit (fs, root, result);
	}
	return result;
}

static int ntfs_emit_spans(NtfsFS *fs, RVecNtfsRun *spans, ut32 kind, RFSRange *run, RFSRangeCb cb, void *user) {
	int status = R_FS_WALK_COMPLETE;
	size_t i;
	for (i = 0; i < RVecNtfsRun_length (spans); i++) {
		const NtfsRun *span = RVecNtfsRun_at (spans, i);
		ut64 cur = span->physical;
		ut64 end = span->physical + span->size;
		while (cur < end) {
			ut64 cluster = cur / fs->cluster_size;
			ut64 step = R_MIN (end, (cluster + 1) * fs->cluster_size) - cur;
			int allocated = ntfs_bit (fs, &fs->bitmap, &fs->bitmap_cache, cluster);
			if (allocated < 0) {
				status = R_FS_WALK_ERROR;
			} else if (allocated > 0 && !ntfs_run_at (&fs->bad, cluster* fs->cluster_size)) {
				RFSRange next = { cur, fs->root->delta + cur, step, kind | R_FS_RANGE_ALLOCATED };
				if (ntfs_emit_range (run, &next, cb, user) == R_FS_WALK_STOPPED) {
					return R_FS_WALK_STOPPED;
				}
			}
			cur += step;
		}
	}
	return status;
}

static int FSP(_forensic_ranges)(RFSRoot *root, ut32 flags, RFSRangeCb cb, void *user) {
	NtfsFS *fs = root->ptr;
	if (!fs->native || !flags || (flags & ~(R_FS_RANGE_FREE | R_FS_RANGE_ALLOCATED | R_FS_RANGE_ORPHAN | R_FS_RANGE_BAD | R_FS_RANGE_UNKNOWN | R_FS_RANGE_SLACK | R_FS_RANGE_UNWRITTEN))) {
		return R_FS_WALK_UNSUPPORTED;
	}
	ntfs_catalog (fs);
	if (((flags & (R_FS_RANGE_ORPHAN | R_FS_RANGE_SLACK | R_FS_RANGE_UNWRITTEN)) && !fs->owners_complete)
			|| ((flags & R_FS_RANGE_SLACK) && !fs->slack_complete)
			|| ((flags & R_FS_RANGE_UNWRITTEN) && !fs->unwritten_complete)) {
		return R_FS_WALK_ERROR;
	}
	RFSRange run = {0};
	int status = R_FS_WALK_COMPLETE;
	if (flags & ~(R_FS_RANGE_SLACK | R_FS_RANGE_UNWRITTEN)) {
		ut64 cluster;
		for (cluster = 0; cluster < fs->clusters; cluster++) {
			ut64 offset = cluster * fs->cluster_size;
			int allocated = ntfs_bit (fs, &fs->bitmap, &fs->bitmap_cache, cluster);
			ut32 state = allocated < 0? R_FS_RANGE_UNKNOWN: allocated? R_FS_RANGE_ALLOCATED: R_FS_RANGE_FREE;
			if (allocated < 0) {
				status = R_FS_WALK_ERROR;
			}
			if (ntfs_run_at (&fs->bad, offset)) {
				state = R_FS_RANGE_BAD;
			} else if ((flags & R_FS_RANGE_ORPHAN) && allocated > 0 && !ntfs_run_at (&fs->owners, offset)) {
				state |= R_FS_RANGE_ORPHAN;
			}
			if (!(flags & state)) {
				if (run.size && !cb (&run, user)) {
					return R_FS_WALK_STOPPED;
				}
				run.size = 0;
				continue;
			}
			RFSRange next = { offset, root->delta + offset, fs->cluster_size, state };
			if (ntfs_emit_range (&run, &next, cb, user) == R_FS_WALK_STOPPED) {
				return R_FS_WALK_STOPPED;
			}
		}
		if (run.size) {
			if (!cb (&run, user)) {
				return R_FS_WALK_STOPPED;
			}
			run.size = 0;
		}
	}

	const struct { ut32 kind; RVecNtfsRun *spans; } kinds[] = {
		{ R_FS_RANGE_SLACK, &fs->slack },
		{ R_FS_RANGE_UNWRITTEN, &fs->unwritten },
	};
	size_t k;
	for (k = 0; k < R_ARRAY_SIZE (kinds); k++) {
		if (!(flags & kinds[k].kind)) {
			continue;
		}
		int span_status = ntfs_emit_spans (fs, kinds[k].spans, kinds[k].kind, &run, cb, user);
		if (span_status == R_FS_WALK_STOPPED) {
			return R_FS_WALK_STOPPED;
		}
		if (span_status != R_FS_WALK_COMPLETE) {
			status = span_status;
		}
	}
	return run.size && !cb (&run, user)? R_FS_WALK_STOPPED: status;
}

static bool FSP(_forensic_mount)(RFSRoot *root) {
	NtfsFS *fs = R_NEW0 (NtfsFS);
	fs->root = root;
	fs->native = ntfs_initialize (fs);
	bool mounted = false;
	if (fs->native) {
		fs->grub = grubfs_new (&FSIPTR, &root->iob);
		fs->native = fs->grub != NULL;
	} else if (fs->geometry && fs->mft.status != R_FS_WALK_ERROR) {
		mounted = FSP(_mount) (root);
		fs->grub = root->ptr;
	}
	root->ptr = fs;
	return mounted || fs->native;
}

static void FSP(_forensic_umount)(RFSRoot *root) {
	NtfsFS *fs = root->ptr;
	if (!fs) {
		return;
	}
	root->ptr = fs->grub;
	FSP(_umount) (root);
	ntfs_stream_fini (&fs->mft);
	ntfs_stream_fini (&fs->mft_bitmap);
	ntfs_stream_fini (&fs->bitmap);
	size_t i;
	for (i = 0; i < RVecNtfsData_length (&fs->streams); i++) {
		NtfsData *stream = RVecNtfsData_at (&fs->streams, i);
		free (stream->name);
		ntfs_stream_fini (&stream->data);
	}
	RVecNtfsData_fini (&fs->streams);
	RVecNtfsRun_fini (&fs->owners);
	RVecNtfsRun_fini (&fs->bad);
	RVecNtfsRun_fini (&fs->slack);
	RVecNtfsRun_fini (&fs->unwritten);
	for (i = 0; i < RVecNtfsRemnant_length (&fs->remnants); i++) {
		free (RVecNtfsRemnant_at (&fs->remnants, i)->name);
	}
	RVecNtfsRemnant_fini (&fs->remnants);
	ht_up_free (fs->nodes);
	ht_up_free (fs->children);
	r_list_free (fs->names);
	free (fs);
}
