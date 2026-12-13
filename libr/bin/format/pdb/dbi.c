#include "types.h"
#include "dbi.h"
#include "stream_file.h"
#include "tpi.h"

#define PDB_ALIGN 4

static void free_dbi_stream(STpiStream *ss, void *stream) {
	SDbiStream *t = (SDbiStream *)stream;
	SDBIExHeader *dbi_ex_header = NULL;
	RListIter *it = r_list_iterator (t->dbiexhdrs);
	while (r_list_iter_next (it)) {
		dbi_ex_header = (SDBIExHeader *)r_list_iter_get (it);
		free (dbi_ex_header->modName.name);
		free (dbi_ex_header->objName.name);
		free (dbi_ex_header);
	}
	r_list_free (t->dbiexhdrs);
}

static void parse_dbi_header(SDBIHeader *dbi_header, R_STREAM_FILE *stream_file) {
	dbi_header->magic = stream_file_read_le32 (stream_file);
	dbi_header->version = stream_file_read_le32 (stream_file);
	dbi_header->age = stream_file_read_le32 (stream_file);
	dbi_header->gssymStream = stream_file_read_sle16 (stream_file);
	dbi_header->vers = stream_file_read_le16 (stream_file);
	dbi_header->pssymStream = stream_file_read_sle16 (stream_file);
	dbi_header->pdbver = stream_file_read_le16 (stream_file);
	dbi_header->symrecStream = stream_file_read_sle16 (stream_file);
	dbi_header->pdbver2 = stream_file_read_le16 (stream_file);
	dbi_header->module_size = stream_file_read_le32 (stream_file);
	dbi_header->seccon_size = stream_file_read_le32 (stream_file);
	dbi_header->secmap_size = stream_file_read_le32 (stream_file);
	dbi_header->filinf_size = stream_file_read_le32 (stream_file);
	dbi_header->tsmap_size = stream_file_read_le32 (stream_file);
	dbi_header->mfc_index = stream_file_read_le32 (stream_file);
	dbi_header->dbghdr_size = stream_file_read_le32 (stream_file);
	dbi_header->ecinfo_size = stream_file_read_le32 (stream_file);
	dbi_header->flags = stream_file_read_le16 (stream_file);
	dbi_header->machine = stream_file_read_le16 (stream_file);
	dbi_header->resvd = stream_file_read_le32 (stream_file);
}

static int parse_ssymbol_range(const ut8 *data, ut32 max_len, SSymbolRange *symbol_range) {
	const ut32 size = 28;
	if (!can_read (0, size, max_len)) {
		return 0;
	}
	symbol_range->section = r_read_le16 (data);
	symbol_range->padding1 = r_read_le16 (data + 2);
	symbol_range->offset = (st32)r_read_le32 (data + 4);
	symbol_range->size = (st32)r_read_le32 (data + 8);
	symbol_range->flags = r_read_le32 (data + 12);
	symbol_range->module = (st32)r_read_le32 (data + 16);
	symbol_range->data_crc = r_read_le32 (data + 20);
	symbol_range->reloc_crc = r_read_le32 (data + 24);
	return size;
}

static int parse_dbi_ex_header(ut8 *data, ut32 max_len, SDBIExHeader *dbi_ex_header) {
	const ut32 fixed_size = 64;
	dbi_ex_header->modName.name = NULL;
	dbi_ex_header->objName.name = NULL;
	if (!can_read (0, fixed_size, max_len)) {
		return 0;
	}
	dbi_ex_header->opened = r_read_le32 (data);
	int range_sz = parse_ssymbol_range (data + 4, max_len - 4, &dbi_ex_header->range);
	if (range_sz == 0) {
		return 0;
	}
	const ut8 *p = data + 4 + range_sz;
	dbi_ex_header->flags = r_read_le16 (p);
	dbi_ex_header->stream = (st16)r_read_le16 (p + 2);
	dbi_ex_header->symSize = r_read_le32 (p + 4);
	dbi_ex_header->oldLineSize = r_read_le32 (p + 8);
	dbi_ex_header->lineSize = r_read_le32 (p + 12);
	dbi_ex_header->nSrcFiles = (st16)r_read_le16 (p + 16);
	dbi_ex_header->padding1 = (st16)r_read_le16 (p + 18);
	dbi_ex_header->offsets = r_read_le32 (p + 20);
	dbi_ex_header->niSource = r_read_le32 (p + 24);
	dbi_ex_header->niCompiler = r_read_le32 (p + 28);
	ut32 read_bytes = fixed_size;
	ut8 *str_data = data + fixed_size;
	ut32 before = read_bytes;
	if (!parse_sctring (&dbi_ex_header->modName, str_data, &read_bytes, max_len)) {
		return 0;
	}
	str_data += (read_bytes - before);
	if (!parse_sctring (&dbi_ex_header->objName, str_data, &read_bytes, max_len)) {
		return 0;
	}
	return read_bytes;
}

static void parse_dbg_header(SDbiDbgHeader *dbg_header, R_STREAM_FILE *stream_file, ut32 size) {
	if (size % 2 || size > stream_file->end - stream_file->pos) {
		stream_file->error = READ_PAGE_FAIL;
		return;
	}
	ut8 indices[sizeof (SDbiDbgHeader)];
	// Missing optional indices are encoded as 0xffff.
	memset (indices, 0xff, sizeof (indices));
	if (size) {
		stream_file_read (stream_file, R_MIN (size, sizeof (indices)), (char *)indices);
		if (stream_file->error) {
			return;
		}
	}
	dbg_header->sn_fpo = (st16)r_read_le16 (indices);
	dbg_header->sn_exception = (st16)r_read_le16 (indices + 2);
	dbg_header->sn_fixup = (st16)r_read_le16 (indices + 4);
	dbg_header->sn_omap_to_src = (st16)r_read_le16 (indices + 6);
	dbg_header->sn_omap_from_src = (st16)r_read_le16 (indices + 8);
	dbg_header->sn_section_hdr = (st16)r_read_le16 (indices + 10);
	dbg_header->sn_token_rid_map = (st16)r_read_le16 (indices + 12);
	dbg_header->sn_xdata = (st16)r_read_le16 (indices + 14);
	dbg_header->sn_pdata = (st16)r_read_le16 (indices + 16);
	dbg_header->sn_new_fpo = (st16)r_read_le16 (indices + 18);
	dbg_header->sn_section_hdr_orig = (st16)r_read_le16 (indices + 20);
}

void init_dbi_stream(SDbiStream *dbi_stream) {
	dbi_stream->free_ = free_dbi_stream;
}

void parse_dbi_stream(void *parsed_pdb_stream, R_STREAM_FILE *stream_file) {
	SDbiStream *dbi_stream = (SDbiStream *)parsed_pdb_stream;

	parse_dbi_header (&dbi_stream->dbi_header, stream_file);
	if (stream_file->error) {
		return;
	}

	dbi_stream->dbiexhdrs = r_list_new ();
	const int size = dbi_stream->dbi_header.module_size;
	if (size < 0 || size > stream_file->end - stream_file->pos) {
		R_LOG_WARN ("Invalid module info size in the PDB DBI stream");
		stream_file->error = READ_PAGE_FAIL;
		return;
	}
	ut8 *dbiexhdr_data = NULL;
	if (size) {
		dbiexhdr_data = malloc (size);
		if (!dbiexhdr_data) {
			stream_file->error = READ_PAGE_FAIL;
			return;
		}
		stream_file_read (stream_file, size, (char *)dbiexhdr_data);
		if (stream_file->error) {
			free (dbiexhdr_data);
			return;
		}
	}
	ut8 *p_tmp = dbiexhdr_data;
	int i = 0;
	while (i < size) {
		SDBIExHeader *dbi_ex_header = malloc (sizeof (SDBIExHeader));
		if (!dbi_ex_header) {
			break;
		}
		int sz = parse_dbi_ex_header (p_tmp, size - i, dbi_ex_header);
		int padding = (PDB_ALIGN - sz % PDB_ALIGN) % PDB_ALIGN;
		if (sz < 1 || sz > size - i - padding) {
			free (dbi_ex_header->modName.name);
			free (dbi_ex_header->objName.name);
			free (dbi_ex_header);
			free (dbiexhdr_data);
			stream_file->error = READ_PAGE_FAIL;
			return;
		}
		sz += padding;
		i += sz;
		p_tmp += sz;
		r_list_append (dbi_stream->dbiexhdrs, dbi_ex_header);
	}
	free (dbiexhdr_data);

	// skip unparsed sections
	ut64 skip_size = (ut64)dbi_stream->dbi_header.seccon_size + dbi_stream->dbi_header.secmap_size
		+ dbi_stream->dbi_header.filinf_size + dbi_stream->dbi_header.tsmap_size
		+ dbi_stream->dbi_header.ecinfo_size;
	if (skip_size > stream_file->end - stream_file->pos) {
		stream_file->error = READ_PAGE_FAIL;
		return;
	}
	stream_file_seek (stream_file, (int)skip_size, 1);

	parse_dbg_header (&dbi_stream->dbg_header, stream_file, dbi_stream->dbi_header.dbghdr_size);
}
