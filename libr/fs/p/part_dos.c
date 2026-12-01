/* radare2 - LGPL - Copyright 2015-2025 - pancake */

#include <r_fs.h>
#include <r_types.h>

#define MAX_EBR_DEPTH 100

R_PACKED(
	typedef struct {
		ut8 flag; // 0x80 if active
		ut8 start_head;
		ut8 start_sector;
		ut8 start_cylinder;
		ut8 type;
		ut8 end_head;
		ut8 end_sector;
		ut8 end_cylinder;
		ut32 start; // sector count (starting from 0)
		ut32 length; // in sector
	})
DOS_ENTRY;
R_PACKED(
	typedef struct {
		ut8 code[446]; // code
		DOS_ENTRY entries[4];
		ut16 aa55; // the signature
	})
MBR;

static void parse_ebr(const FSPartitionReader *reader, RFSPartitionIterator iterate, RList *list, ut64 extended_start, ut64 ebr_sector, int *part_index, int depth) {
	MBR ebr;
	ut64 addr, aend;
	DOS_ENTRY *e;

	if (depth > MAX_EBR_DEPTH) {
		return;
	}

	memset (&ebr, 0, sizeof (ebr));
	if (reader->read_at (reader->user, ebr_sector * 512, (ut8 *)&ebr, sizeof (ebr)) != sizeof (ebr)) {
		return;
	}
	if (r_read_le16 (&ebr.aa55) != 0xaa55) {
		R_LOG_ERROR ("Invalid EBR signature at sector 0x%" PFMT64x, ebr_sector);
		return;
	}

	// First entry: logical partition
	e = &ebr.entries[0];
	if (e->type != 0) {
		addr = (ebr_sector + r_read_le32 (&e->start)) * 512;
		aend = (ut64)r_read_le32 (&e->length) * 512;
		RFSPartition *par = r_fs_partition_new (*part_index, addr, aend);
		par->index = 4 + (*part_index);
		par->type = e->type;
		iterate (reader->user, par, list);
		(*part_index)++;
	}

	// Second entry: next EBR
	e = &ebr.entries[1];
	if (e->type != 0) {
		ut64 next_ebr_sector = extended_start + r_read_le32 (&e->start);
		parse_ebr (reader, iterate, list, extended_start, next_ebr_sector, part_index, depth + 1);
	}
}

static int parse_mbr_partitions(const FSPartitionReader *reader, RFSPartitionIterator iterate, RList *list, bool handle_ebr, int *part_index) {
	int i;
	MBR mbr;
	RFSPartition *par = NULL;

	memset (&mbr, 0, sizeof (mbr));
	if (reader->read_at (reader->user, 0, (ut8 *)&mbr, sizeof (mbr)) != sizeof (mbr)) {
		return 0;
	}
	if (r_read_le16 (&mbr.aa55) != 0xaa55) {
		R_LOG_ERROR ("Invalid DOS signature at 0x%x", (int)r_offsetof (MBR, aa55));
		return 0;
	}
	for (i = 0; i < 4; i++) {
		ut64 addr, aend;
		DOS_ENTRY *e = &mbr.entries[i];
		if (e->type != 0) {
			if (handle_ebr && (e->type == 0x05 || e->type == 0x0F || e->type == 0x85)) { // Extended partition
				// Parse EBR chain
				ut64 extended_start = r_read_le32 (&e->start);
				parse_ebr (reader, iterate, list, extended_start, extended_start, part_index, 0);
			} else {
				// Primary partition
				addr = (ut64)r_read_le32 (&e->start) * 512;
				aend = (ut64)r_read_le32 (&e->length) * 512;
				par = r_fs_partition_new (i, addr, aend);
				par->index = i;
				par->type = e->type;
				iterate (reader->user, par, list);
				(*part_index)++;
			}
		} else {
			// TODO: make deleted entries accessible?
		}
	}
	return 0;
}

static int fs_part_mbr(void *disk, void *ptr, void *closure) {
	const FSPartitionReader reader = { disk, fs_part_read_at };
	int part_index = 0;
	return parse_mbr_partitions (&reader, ptr, closure, false, &part_index);
}

static int fs_part_ebr(void *disk, void *ptr, void *closure) {
	const FSPartitionReader reader = { disk, fs_part_read_at };
	int part_index = 0;
	return parse_mbr_partitions (&reader, ptr, closure, true, &part_index);
}
