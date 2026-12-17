/* radare - LGPL - Copyright 2014-2026 - inisider, pancake */

#include <r_bin.h>
#include <sdb/ht_su.h>
#include <sdb/set.h>

#include "types.h"
#include "stream_pe.h"
#include "stream_file.h"
#include "tpi.h"
#include "dbi.h"
#include "fpo.h"
#include "gdata.inc.c"
#include "omap.h"

#define PDB2_SIGNATURE "Microsoft C/C++ program database 2.00\r\n\032JG\0\0"
#define PDB2_SIGNATURE_LEN 51

#define PDB7_SIGNATURE "Microsoft C/C++ MSF 7.00\r\n\x1A" \
		"DS\0\0\0"
#define PDB7_SIGNATURE_LEN 32

typedef void(*parse_stream_)(STpiStream *ss, void *stream, R_STREAM_FILE *stream_file);

typedef struct {
	RBinPdb *pdb;
	int indx;
	parse_stream_ parse_stream;
	void *stream;
	EStream type;
	free_func free;
} SStreamParseFunc;

static void free_info_stream(STpiStream *ss, void *stream);


static void free_pdb_stream(STpiStream *ss, void *stream) {
	R_PDB_STREAM *pdb_stream = (R_PDB_STREAM *)stream;
	if (pdb_stream) {
		pdb_stream->pages = NULL;
	}
}

static void free_stream_page(void *ptr) {
	if (!ptr) {
		return;
	}
	SPage *page = (SPage *)ptr;
	free (page->stream_pages);
	page->stream_pages = NULL;
	free (page);
}

static STpiStream *get_tpi_stream(const RBinPdb *pdb) {
	if (!pdb || !pdb->pdb_streams) {
		return NULL;
	}
	return pdb_stream_at (pdb->pdb_streams, ePDB_STREAM_TPI);
}

static void free_stream_parse_func(SStreamParseFunc *stream_parse_func) {
	if (!stream_parse_func) {
		return;
	}
	if (stream_parse_func->free) {
		stream_parse_func->free (get_tpi_stream (stream_parse_func->pdb), stream_parse_func->stream);
		free (stream_parse_func->stream);
		stream_parse_func->stream = NULL;
	}
	free (stream_parse_func);
}

static void free_stream_parse_func_cb(void *ptr) {
	free_stream_parse_func ((SStreamParseFunc *)ptr);
}

static void free_root_stream(RBinPdb *pdb) {
	if (!pdb) {
		return;
	}
	R_PDB7_ROOT_STREAM *root_stream = pdb->root_stream;
	if (!root_stream) {
		return;
	}
	r_list_free (root_stream->streams_list);
	root_stream->streams_list = NULL;
	free (root_stream);
	pdb->root_stream = NULL;
}

static void free_pdb_streams2(RBinPdb *pdb) {
	if (!pdb || !pdb->pdb_streams2) {
		return;
	}
	r_list_free (pdb->pdb_streams2);
	pdb->pdb_streams2 = NULL;
}

static void free_pdb_stream_entry(int index, void *entry) {
	STpiStream *stpi = (STpiStream *)entry;
	SDbiStream *sdbi = (SDbiStream *)entry;
	switch (index) {
	case ePDB_STREAM_PDB:
		free_info_stream (NULL, entry);
		free (entry);
		break;
	case ePDB_STREAM_TPI:
		if (stpi->free_) {
			stpi->free_ (stpi, stpi);
		}
		free (stpi);
		break;
	case ePDB_STREAM_DBI:
		if (sdbi->free_) {
			sdbi->free_ (NULL, sdbi);
		}
		free (sdbi);
		break;
	default:
		free_pdb_stream (NULL, entry);
		free (entry);
		break;
	}
}

static void free_pdb_streams(RBinPdb *pdb) {
	void *entry;
	RListIter *it = NULL;
	int i = 0;
	if (!pdb || !pdb->pdb_streams) {
		return;
	}
	r_list_foreach (pdb->pdb_streams, it, entry) {
		if (!entry) {
			i++;
			continue;
		}
		free_pdb_stream_entry (i, entry);
		i++;
	}
	r_list_free (pdb->pdb_streams);
	pdb->pdb_streams = NULL;
}

static char *create_type_name_from_offset(ut64 offset) {
	return r_str_newf ("type_0x%" PFMT64x, offset);
}

// size = -1 (default), page_size = 0x1000 (default)
static int init_r_pdb_stream(R_PDB_STREAM *pdb_stream, RBuffer *buf, int *pages, int pages_amount, int index, int size, int page_size) {
	pdb_stream->buf = buf;
	pdb_stream->pages = pages;
	pdb_stream->indx = index;
	pdb_stream->page_size = page_size;
	pdb_stream->pages_amount = pages_amount;
	if (size == -1) {
		pdb_stream->size = (size_t)pages_amount * page_size;
	} else {
		pdb_stream->size = size;
	}
	init_r_stream_file (&(pdb_stream->stream_file), buf, pages, pages_amount, size, page_size);
	pdb_stream->free_ = free_pdb_stream;

	return 1;
}


static int read_int_var(char *var_name, int *var, RBinPdb *pdb) {
	if (var) {
		*var = 0;
	}
	ut8 data[4] = {0};
	int bytes_read = r_buf_read (pdb->buf, data, sizeof (data));
	if (bytes_read != 4) {
		R_LOG_ERROR ("reading from file '%s'", var_name);
		return 0;
	}
	if (var) {
		*var = (int)r_read_le32 (data);
	}
	return bytes_read;
}


static int count_pages(int length, int page_size) {
	int num_pages = 0;
	if (page_size > 0) {
		num_pages = length / page_size;
		if (length % page_size) {
			num_pages++;
		}
	}
	return num_pages;
}


static int init_pdb7_root_stream(RBinPdb *pdb, int *root_page_list, int pages_amount, EStream indx, int root_size, int page_size) {
	pdb->root_stream = R_NEW0 (R_PDB7_ROOT_STREAM);
	R_PDB7_ROOT_STREAM *root_stream = pdb->root_stream;
	init_r_pdb_stream (&root_stream->pdb_stream, pdb->buf, root_page_list, pages_amount, indx, root_size, page_size);
	R_STREAM_FILE *stream = &root_stream->pdb_stream.stream_file;
	int data_size = stream_file_get_size (stream);
	if (data_size < 4) {
		return 0;
	}
	char *data = (char *)calloc (1, data_size);
	if (!data) {
		return 0;
	}
	if (!stream_file_get_data (stream, data)) {
		goto error;
	}
	ut32 num_streams = r_read_le32 (data);
	if (num_streams > (ut32)((data_size - 4) / 4)) {
		R_LOG_ERROR ("Too many streams: current PDB file is incorrect");
		goto error;
	}
	root_stream->num_streams = num_streams;
	root_stream->streams_list = r_list_newf ((RListFree)free_stream_page);
	if (!root_stream->streams_list) {
		goto error;
	}
	char *page_data = data + 4 + (num_streams * 4);
	int remaining = data_size - 4 - (num_streams * 4);
	ut64 file_pages = r_buf_size (pdb->buf) / page_size;
	ut64 free_pages = file_pages;
	ut32 i;
	for (i = 0; i < num_streams; i++) {
		int stream_size = (int)r_read_le32 (data + 4 + (i * 4));
		if (stream_size == -1) {
			stream_size = 0;
		}
		if (stream_size < 0) {
			R_LOG_WARN ("Invalid PDB stream size");
			goto error;
		}
		int num_pages = count_pages (stream_size, page_size);
		if (num_pages > free_pages) {
			R_LOG_WARN ("PDB streams use more pages than the file has");
			goto error;
		}
		free_pages -= num_pages;
		if (num_pages > UT16_MAX / 4 || num_pages > remaining / 4) {
			R_LOG_WARN ("Invalid PDB stream page count");
			goto error;
		}
		SPage *page = R_NEW0 (SPage);
		if (!r_list_append (root_stream->streams_list, page)) {
			free_stream_page (page);
			goto error;
		}
		page->stream_size = stream_size;
		page->num_pages = num_pages;
		if (num_pages) {
			page->stream_pages = (int *)calloc (num_pages, sizeof (int));
			if (!page->stream_pages) {
				goto error;
			}
			int j;
			for (j = 0; j < num_pages; j++) {
				ut32 page_index = r_read_le32 (page_data + (j * 4));
				if (page_index > ST32_MAX || page_index >= file_pages) {
					R_LOG_WARN ("Invalid PDB stream page index");
					goto error;
				}
				page->stream_pages[j] = page_index;
			}
		}
		page_data += num_pages * 4;
		remaining -= num_pages * 4;
	}
	free (data);
	return 1;
error:
	free (data);
	return 0;
}

static void parse_pdb_info_stream(void *parsed_pdb_stream, R_STREAM_FILE *stream) {
	SPDBInfoStream *tmp = (SPDBInfoStream *)parsed_pdb_stream;
	tmp->names = NULL;
	tmp->version = stream_file_read_le32 (stream);
	tmp->time_date_stamp = stream_file_read_le32 (stream);
	tmp->age = stream_file_read_le32 (stream);
	tmp->guid.data1 = stream_file_read_le32 (stream);
	tmp->guid.data2 = stream_file_read_le16 (stream);
	tmp->guid.data3 = stream_file_read_le16 (stream);
	stream_file_read (stream, 8, (char *)&tmp->guid.data4);
	tmp->cb_names = stream_file_read_le32 (stream);

	const int remaining = stream_file_get_size (stream);
	if (remaining < 0 || tmp->cb_names > (ut32)remaining) {
		R_LOG_ERROR ("Invalid cb_names in PDB info stream");
		tmp->cb_names = 0;
		return;
	}
	if (tmp->cb_names == 0) {
		return;
	}
	tmp->names = (char *)calloc (1, tmp->cb_names);
	if (!tmp->names) {
		tmp->cb_names = 0;
		return;
	}
	stream_file_read (stream, tmp->cb_names, tmp->names);
}


static void free_info_stream(STpiStream *ss, void *stream) {
	SPDBInfoStream *info_stream = (SPDBInfoStream *)stream;
	free (info_stream->names);
}


static void *add_index(RList *list, RBinPdb *pdb, int index, int stream_size, EStream stream_type, free_func ff, parse_stream_ parse_func) {
	if (index == -1) {
		return NULL;
	}
	SStreamParseFunc *stream_parse_func = R_NEW0 (SStreamParseFunc);
	stream_parse_func->pdb = pdb;
	stream_parse_func->indx = (index);
	stream_parse_func->type = (stream_type);
	stream_parse_func->parse_stream = (parse_func);
	stream_parse_func->free = (ff);
	if (stream_size) {
		stream_parse_func->stream = calloc (1, stream_size);
		if (!stream_parse_func->stream) {
			R_FREE (stream_parse_func);
			return NULL;
		}
	} else {
		stream_parse_func->stream = NULL;
	}
	r_list_append (list, stream_parse_func);
	return stream_parse_func->stream;
}


static void fill_list_for_stream_parsing(RList *l, RBinPdb *pdb, SDbiStream *dbis) {
	add_index (l, pdb, dbis->dbi_header.symrecStream, sizeof (SGDATAStream), ePDB_STREAM_GSYM, free_gdata_stream, parse_gdata_stream);
	add_index (l, pdb, dbis->dbg_header.sn_section_hdr, sizeof (SPEStream), ePDB_STREAM_SECT_HDR, free_pe_stream, parse_pe_stream);
	add_index (l, pdb, dbis->dbg_header.sn_section_hdr_orig, sizeof (SPEStream), ePDB_STREAM_SECT__HDR_ORIG, free_pe_stream, parse_pe_stream);
	add_index (l, pdb, dbis->dbg_header.sn_omap_to_src, sizeof (SOmapStream), ePDB_STREAM_OMAP_TO_SRC, free_omap_stream, parse_omap_stream);
	add_index (l, pdb, dbis->dbg_header.sn_omap_from_src, sizeof (SOmapStream), ePDB_STREAM_OMAP_FROM_SRC, free_omap_stream, parse_omap_stream);
	add_index (l, pdb, dbis->dbg_header.sn_fpo, sizeof (SFPOStream), ePDB_STREAM_FPO, free_fpo_stream, parse_fpo_stream);
	add_index (l, pdb, dbis->dbg_header.sn_new_fpo, sizeof (SFPONewStream), ePDB_STREAM_FPO_NEW, free_fpo_stream, parse_fpo_new_stream);

	// unparsed, but know their names
	add_index (l, pdb, dbis->dbg_header.sn_xdata, 0, ePDB_STREAM_XDATA, 0, 0);
	add_index (l, pdb, dbis->dbg_header.sn_pdata, 0, ePDB_STREAM_PDATA, 0, 0);
	add_index (l, pdb, dbis->dbg_header.sn_token_rid_map, 0, ePDB_STREAM_TOKEN_RID_MAP, 0, 0);
	SDBIExHeader *module;
	RListIter *it;
	r_list_foreach (dbis->dbiexhdrs, it, module) {
		if (module->stream > 0 && module->symSize > 4) {
			SModuleStream *ms = add_index (l, pdb, module->stream, sizeof (SModuleStream), ePDB_STREAM_MODULE, free_module_stream, parse_module_stream);
			if (ms) {
				ms->sym_size = module->symSize;
			}
		}
	}
}


static int pdb_read_root(RBinPdb *pdb) {
	int i = 0;
	RList *pList = pdb->pdb_streams;
	R_PDB7_ROOT_STREAM *root_stream = pdb->root_stream;
	R_PDB_STREAM *pdb_stream = NULL;
	SPDBInfoStream *pdb_info_stream = NULL;
	STpiStream *ss = NULL;
	R_STREAM_FILE stream_file;
	RListIter *it;
	SPage *page = NULL;
	SStreamParseFunc *stream_parse_func = NULL;
	SStreamParseFunc **stream_parsers = NULL;

	r_list_foreach (root_stream->streams_list, it, page) {
		if (page->stream_pages == NULL) {
			R_LOG_DEBUG ("no stream pages. Skipping");
			r_list_append (pList, NULL);
			i++;
			continue;
		}
		init_r_stream_file (&stream_file, pdb->buf, (int *)page->stream_pages, page->num_pages /*root_stream->pdb_stream.pages_amount*/, page->stream_size, root_stream->pdb_stream.page_size);
		switch (i) {
		// TODO: rewrite for style like for streams from dbg stream
		case ePDB_STREAM_PDB:
			pdb_info_stream = R_NEW0 (SPDBInfoStream);
			pdb_info_stream->free_ = free_info_stream;
			parse_pdb_info_stream (pdb_info_stream, &stream_file);
			r_list_append (pList, pdb_info_stream);
			break;
		case ePDB_STREAM_TPI:
			ss = R_NEW0 (STpiStream);
			init_tpi_stream (ss);
			if (!parse_tpi_stream (ss, &stream_file)) {
				r_list_free (ss->types);
				free (ss);
				goto error;
			}
			r_list_append (pList, ss);
			break;
		case ePDB_STREAM_DBI:
			{
				SDbiStream *dbi_stream = R_NEW0 (SDbiStream);
				init_dbi_stream (dbi_stream);
				parse_dbi_stream (dbi_stream, &stream_file);
				r_list_append (pList, dbi_stream);
				pdb->pdb_streams2 = r_list_newf (free_stream_parse_func_cb);
				if (!pdb->pdb_streams2) {
					goto error;
				}
				fill_list_for_stream_parsing (pdb->pdb_streams2, pdb, dbi_stream);
				size_t index_size;
				if (r_mul_overflow_size_t (root_stream->num_streams, sizeof (*stream_parsers), &index_size)) {
					goto error;
				}
				stream_parsers = calloc (1, index_size);
				if (!stream_parsers) {
					goto error;
				}
				RListIter *parser_it;
				SStreamParseFunc *parser;
				r_list_foreach (pdb->pdb_streams2, parser_it, parser) {
					int index = parser->indx;
					if (index >= 0 && index < root_stream->num_streams && !stream_parsers[index]) {
						stream_parsers[index] = parser;
					}
				}
				break;
			}
		default:
			stream_parse_func = stream_parsers? stream_parsers[i]: NULL;
			if (stream_parse_func && stream_parse_func->parse_stream) {
				stream_parse_func->parse_stream (ss, stream_parse_func->stream, &stream_file);
				r_list_append (pList, NULL);
				break;
			}

			pdb_stream = R_NEW0 (R_PDB_STREAM);
			init_r_pdb_stream (pdb_stream, pdb->buf, page->stream_pages, page->num_pages, i, page->stream_size, root_stream->pdb_stream.page_size);
			r_list_append (pList, pdb_stream);
			break;
		}
		if (stream_file.error) {
			goto error;
		}
		i++;
	}
	free (stream_parsers);
	return 1;
error:
	free (stream_parsers);
	return 0;
}

static bool pdb7_parse(RBinPdb *pdb) {
	char signature[PDB7_SIGNATURE_LEN + 1];
	ut8 *root_index_data = NULL;
	void *root_page_data = NULL;
	int *root_page_list = NULL;

	void *p_tmp;
	int i = 0;

	int bytes_read = r_buf_read (pdb->buf, (unsigned char *)signature, PDB7_SIGNATURE_LEN);
	if (bytes_read != PDB7_SIGNATURE_LEN) {
		// R_LOG_ERROR ("while reading PDB7_SIGNATURE");
		goto error;
	}
	int page_size, alloc_tbl_ptr, num_file_pages, reserved, root_size;
	if (!read_int_var ("page_size", &page_size, pdb)) {
		goto error;
	}
	if (!read_int_var ("alloc_tbl_ptr", &alloc_tbl_ptr, pdb)) {
		goto error;
	}
	if (!read_int_var ("num_file_pages", &num_file_pages, pdb)) {
		goto error;
	}
	if (!read_int_var ("root_size", &root_size, pdb)) {
		goto error;
	}
	if (!read_int_var ("reserved", &reserved, pdb)) {
		goto error;
	}
	if (memcmp (signature, PDB7_SIGNATURE, PDB7_SIGNATURE_LEN) != 0) {
		R_LOG_ERROR ("Invalid signature for PDB7 format");
		goto error;
	}

	if (root_size <= 0 || page_size < 1 || page_size > UT16_MAX) {
		R_LOG_ERROR ("Invalid root size or page size");
		goto error;
	}

	int num_root_pages = count_pages (root_size, page_size);
	ut64 file_pages = r_buf_size (pdb->buf) / page_size;
	if (num_root_pages > UT16_MAX || num_root_pages > file_pages) {
		R_LOG_ERROR ("Invalid page count");
		goto error;
	}
	int num_root_index_pages = count_pages ((num_root_pages * 4), page_size);
	if (num_root_index_pages > 4096 || num_root_index_pages > file_pages) {
		R_LOG_ERROR ("Invalid root index page count");
		goto error;
	}
	int index = 4 * num_root_index_pages;
	root_index_data = (ut8 *)calloc (num_root_index_pages, 4);
	if (!root_index_data) {
		R_LOG_ERROR ("memory allocation");
		goto error;
	}
	bytes_read = r_buf_read (pdb->buf, root_index_data, index);
	if (bytes_read != index) {
		R_LOG_ERROR ("reading root_index_pages");
		goto error;
	}
	root_page_data = (int *)calloc (page_size, num_root_index_pages);
	if (!root_page_data) {
		R_LOG_ERROR ("memory allocation of root_page_data");
		goto error;
	}
	p_tmp = root_page_data;
	for (i = 0; i < num_root_index_pages; i++) {
		ut64 page_index = r_read_le32 (root_index_data + (i * 4));
		if (page_index >= file_pages ||
			r_buf_read_at (pdb->buf, page_index * page_size, p_tmp, page_size) != page_size) {
			R_LOG_ERROR ("Invalid root index page");
			goto error;
		}
		p_tmp = (char *)p_tmp + page_size;
	}
	root_page_list = (int *)calloc (sizeof (int), num_root_pages);
	if (!root_page_list) {
		R_LOG_ERROR ("memory allocation of root page");
		goto error;
	}

	p_tmp = root_page_data;
	for (i = 0; i < num_root_pages; i++) {
		root_page_list[i] = (int)r_read_le32 (p_tmp);
		p_tmp = (char *)p_tmp + 4;
	}

	pdb->pdb_streams2 = NULL;
	if (!init_pdb7_root_stream (pdb, root_page_list, num_root_pages, ePDB_STREAM_ROOT, root_size, page_size)) {
		R_LOG_ERROR ("Could not initialize root stream");
		goto error;
	}
	if (!pdb_read_root (pdb)) {
		R_LOG_ERROR ("PDB root was not initialized");
		goto error;
	}

	R_FREE (root_page_list);
	R_FREE (root_page_data);
	free (root_index_data);
	return true;
error:
	R_FREE (root_page_list);
	R_FREE (root_page_data);
	free (root_index_data);
	return false;
}

static void finish_pdb_parse(RBinPdb *pdb) {
	if (!pdb) {
		return;
	}
	free_root_stream (pdb);
	free_pdb_streams2 (pdb);
	free_pdb_streams (pdb);
	free (pdb->stream_map);
	pdb->stream_map = NULL;
	if (pdb->buf) {
		r_unref (pdb->buf);
		pdb->buf = NULL;
	}
}

static SimpleTypeMode get_simple_type_mode(PDB_SIMPLE_TYPES type) {
	ut32 value = type; // cast to unsigned for defined bitwise operations
	/*   https://llvm.org/docs/PDB/TpiStream.html#type-indices
	.---------------------------.------.----------.
	|           Unused          | Mode |   Kind   |
	'---------------------------'------'----------'
	|+32                        |+12   |+8        |+0
	 */
	// because mode is only number between 0-7, 1 byte is enough
	return (value >> 8) & 0xF;
}

static SimpleTypeKind get_simple_type_kind(PDB_SIMPLE_TYPES type) {
	ut32 value = type; // cast to unsigned for defined bitwise operations
	/*   https://llvm.org/docs/PDB/TpiStream.html#type-indices
	.---------------------------.------.----------.
	|           Unused          | Mode |   Kind   |
	'---------------------------'------'----------'
	|+32                        |+12   |+8        |+0
	 */
	return (value & 0x00000000000FF);
}

// returns -1 if unparsable, -2 if skipped, 0 if ok
static int direct_type_to_format(ut32 simple_type, char **member_format) {
	SimpleTypeKind kind = get_simple_type_kind (simple_type);
	switch (kind) {
	case PDB_NONE:
	case PDB_VOID:
	case PDB_NOT_TRANSLATED:
		return -1;
	case PDB_SIGNED_CHAR:
	case PDB_NARROW_CHAR:
	case PDB_CHAR8:
		*member_format = "c";
		break;
	case PDB_UNSIGNED_CHAR:
		*member_format = "b";
		break;
	case PDB_SBYTE:
		*member_format = "n1";
		break;
	case PDB_BOOL8:
	case PDB_BYTE:
		*member_format = "N1";
		break;
	case PDB_INT16_SHORT:
	case PDB_INT16:
		*member_format = "n2";
		break;
	case PDB_UINT16_SHORT:
	case PDB_UINT16:
	case PDB_WIDE_CHAR: // TODO what ideal format for wchar?
	case PDB_CHAR16:
	case PDB_BOOL16:
		*member_format = "N2";
		break;
	case PDB_INT32_LONG:
	case PDB_INT32:
	case PDB_HRESULT:
		*member_format = "n4";
		break;
	case PDB_UINT32_LONG:
	case PDB_UINT32:
	case PDB_CHAR32:
	case PDB_BOOL32:
		*member_format = "N4";
		break;
	case PDB_INT64_QUAD:
	case PDB_INT64:
		*member_format = "n8";
		break;
	case PDB_UINT64_QUAD:
	case PDB_UINT64:
	case PDB_BOOL64:
		*member_format = "N8";
		break;
		// TODO these when formatting for them will exist
	case PDB_INT128_OCT:
	case PDB_UINT128_OCT:
	case PDB_INT128:
	case PDB_UINT128:
	case PDB_BOOL128:
		*member_format = "::::";
		return -2;
		////////////////////////////////////
		// TODO these when formatting for them will exist
		// I assume complex are made up by 2 floats
	case PDB_COMPLEX16:
		*member_format = "..";
		return -2;
	case PDB_COMPLEX32:
	case PDB_COMPLEX32_PP:
		*member_format = ":";
		return -2;
	case PDB_COMPLEX48:
		*member_format = ":.";
		return -2;
	case PDB_COMPLEX64:
		*member_format = "::";
		return -2;
	case PDB_COMPLEX80:
		*member_format = "::..";
		return -2;
	case PDB_COMPLEX128:
		*member_format = "::::";
		return -2;

	case PDB_FLOAT32:
	case PDB_FLOAT32_PP:
		*member_format = "f";
		break;
	case PDB_FLOAT64:
		*member_format = "F";
		break;
		////////////////////////////////////
		// TODO these when formatting for them will exist
	case PDB_FLOAT16:
		*member_format = "..";
		return -2;
	case PDB_FLOAT48:
		*member_format = ":.";
		return -2;
	case PDB_FLOAT80:
		*member_format = "::..";
		return -2;
	case PDB_FLOAT128:
		*member_format = "::::";
		return -2;
	default:
		R_WARN_IF_REACHED ();
		break;
	}
	return 0;
}

static int simple_type_to_format(const SLF_SIMPLE_TYPE *simple_type, char **member_format) {
	SimpleTypeMode mode = get_simple_type_mode (simple_type->simple_type);
	switch (mode) {
	case DIRECT:
		return direct_type_to_format (simple_type->simple_type, member_format);
	case NEAR_POINTER:
		*member_format = "p2";
		break;
	case FAR_POINTER:
		*member_format = "p4";
		break;
	case HUGE_POINTER:
		*member_format = "p4";
		break;
	case NEAR_POINTER32:
		*member_format = "p4";
		break;
	case FAR_POINTER32:
		*member_format = "p4";
		break;
	case NEAR_POINTER64:
		*member_format = "p8";
		break;
	case NEAR_POINTER128:
		*member_format = "p8::"; // TODO fix when support for 16 bytes
		break;
	default:
		// unknown mode??
		R_WARN_IF_REACHED ();
		return -1;
	}
	return 0;
}

static int build_member_format(STpiStream *ss, STypeInfo *type_info, RStrBuf *format, RStrBuf *names) {
	if (!type_info || !format || !names || !type_info->type_info) {
		return -1;
	}

	char *name = NULL;
	if (type_info->cb->get_name) {
		type_info->cb->get_name (ss, type_info, &name);
	}
	if (!name) { // name should never be null, but malformed PDB exists
		return -1;
	}
	name = r_str_sanitize_sdb_key (name);

	SType *under_type = NULL;
	if (type_info->leaf_type == eLF_MEMBER ||
		type_info->leaf_type == eLF_NESTTYPE) {
		if (type_info->cb->get_index) {
			type_info->cb->get_index (ss, type_info, (void **)&under_type);
		} else {
			R_WARN_IF_REACHED ();
		}
	} else if (type_info->leaf_type == eLF_METHOD ||
		type_info->leaf_type == eLF_ONEMETHOD) {
		return 0; // skip method member
	} else {
		R_WARN_IF_REACHED ();
		return -1;
	}
	if (under_type) {
		type_info = &under_type->type_data;
	}
	if (!type_info) {
		return 0;
	}

	char *member_format = NULL;
	char tmp_format[32] = { 0 }; // used as writable format buffer

	switch (type_info->leaf_type) {
	case eLF_MODIFIER:
		// TODO: this info is not exposed outside the debug log
		snprintf (tmp_format, sizeof (tmp_format), "d");
		member_format = tmp_format;
		R_LOG_DEBUG ("eLF_MODIFIER: %s", name);
		r_strbuf_appendf (names, "(int)%s", name);
		break;
	case eLF_SIMPLE_TYPE:
		{
			int map_result = simple_type_to_format (type_info->type_info, &member_format);
			if (map_result != 0) {
				if (map_result == -1) { // unparsable
					goto error;
				} else if (map_result == -2) { // skip
					goto skip;
				}
			}
			r_strbuf_append (names, name);
			break;
		}
	case eLF_POINTER:
		{
			int size = 4;
			if (type_info->cb->get_val) {
				type_info->cb->get_val (ss, type_info, &size);
			}
			snprintf (tmp_format, sizeof (tmp_format), "p%d", size);
			member_format = tmp_format;
			r_strbuf_append (names, name);
			break;
		}
	case eLF_CLASS:
	case eLF_UNION:
	case eLF_STRUCTURE:
		{
			member_format = "?";
			char *field_name = NULL;
			if (type_info->cb->get_name) {
				type_info->cb->get_name (ss, type_info, &field_name);
			}
			if (!field_name) {
				field_name = create_type_name_from_offset (under_type->tpi_idx);
			} else {
				field_name = r_str_sanitize_sdb_key (field_name);
			}
			r_strbuf_appendf (names, "(%s)%s", field_name, name);
			free (field_name);
			break;
		}
	// TODO complete the type with additional info
	case eLF_BITFIELD:
		{
			member_format = "B";
			r_strbuf_appendf (names, "(uint)%s", name);
			break;
		}
		// TODO complete the type with additional info
	case eLF_ENUM:
		{
			member_format = "E";
			r_strbuf_appendf (names, "(int)%s", name);
			break;
		}
	case eLF_ARRAY:
		{
			int size = 0;
			if (type_info->cb->get_val) {
				type_info->cb->get_val (ss, type_info, &size);
			}
			snprintf (tmp_format, 5, "[%d]", size);
			member_format = tmp_format;
			r_strbuf_append (names, name); // TODO complete the type with additional info
			break;
		}

	default:
		R_LOG_WARN ("Unknown type format %d", type_info->leaf_type);
		goto error;
	}

	if (!member_format) {
		R_LOG_WARN ("Unknown member format");
		goto error;
	}
	r_strbuf_append (format, member_format);
skip: // shortcut for unknown types where we only skip the bytes
	free (name);
	return 0;
error:
	free (name);
	return -1;
}

static inline bool is_printable_type(ELeafType type) {
	return (type == eLF_STRUCTURE ||
		type == eLF_UNION ||
		type == eLF_ENUM ||
		type == eLF_CLASS);
}

static char *get_enum_base_type_name(STpiStream *ss, STypeInfo *type_info) {
	char *base_type_name = NULL;
	if (type_info->cb->get_utype) {
		SType *base_type = NULL;
		type_info->cb->get_utype (ss, type_info, (void **)&base_type);
		if (base_type && base_type->type_data.leaf_type == eLF_SIMPLE_TYPE) {
			SLF_SIMPLE_TYPE *tmp = base_type->type_data.type_info;
			base_type_name = tmp->type;
		}
	}
	if (!base_type_name) {
		base_type_name = "unknown_t";
	}
	return base_type_name;
}

// members without a name come from truncated records
static bool member_info(STpiStream *ss, STypeInfo *m, R_OUT R_UNOWNED char **name, R_OUT int *val, R_OUT R_OWNED char ** R_NULLABLE type) {
	*name = NULL;
	*val = 0;
	if (m->cb->get_name) {
		m->cb->get_name (ss, m, name);
	}
	if (!*name) {
		return false;
	}
	if (m->cb->get_val) {
		m->cb->get_val (ss, m, val);
	}
	if (type) {
		*type = NULL;
		if (m->cb->get_print_type) {
			m->cb->get_print_type (ss, m, type);
		}
	}
	return true;
}

static void print_struct(STpiStream *ss, const char *name, const int size, const RList *members, RStrBuf *sb) {
	if (!name || !sb) {
		return;
	}
	r_strbuf_appendf (sb, "struct %s { // size 0x%x\n", name, size);
	STypeInfo *m;
	RListIter *iter;
	r_list_foreach (members, iter, m) {
		char *member_name, *type_name;
		int offset;
		if (member_info (ss, m, &member_name, &offset, &type_name)) {
			r_strbuf_appendf (sb, "  %s %s; // offset +0x%x\n", type_name, member_name, offset);
			free (type_name);
		}
	}
	r_strbuf_append (sb, "};\n");
}

static void print_union(STpiStream *ss, const char *name, const int size, const RList *members, RStrBuf *sb) {
	if (!sb) {
		return;
	}
	const char *n = R_STR_ISEMPTY (name)? "<unnamed>": name;
	r_strbuf_appendf (sb, "union %s { // size 0x%x\n", n, size);
	STypeInfo *m;
	RListIter *iter;
	r_list_foreach (members, iter, m) {
		char *member_name, *type_name;
		int offset;
		if (member_info (ss, m, &member_name, &offset, &type_name)) {
			r_strbuf_appendf (sb, "  %s %s;\n", type_name, member_name);
			free (type_name);
		}
	}
	r_strbuf_append (sb, "};\n");
}

static void print_enum(STpiStream *ss, const char *name, const char *type, const RList *members, RStrBuf *sb) {
	if (!name || !sb) {
		return;
	}
	r_strbuf_appendf (sb, "enum %s { // type: %s\n", name, type);
	STypeInfo *m;
	RListIter *iter;
	r_list_foreach (members, iter, m) {
		char *member_name;
		int value;
		if (member_info (ss, m, &member_name, &value, NULL)) {
			r_strbuf_appendf (sb, "  %s = %d,\n", member_name, value);
		}
	}
	r_strbuf_append (sb, "};\n");
}

static void print_types_regular(STpiStream *ss, const RList *types, RStrBuf *sb) {
	if (!types || !sb) {
		return;
	}
	SType *type;
	RListIter *it;
	r_list_foreach (types, it, type) {
		STypeInfo *type_info = &type->type_data;
		// skip unprintable types
		if (!type || !is_printable_type (type_info->leaf_type)) {
			continue;
		}
		// skip forward references
		if (type_info->cb->is_fwdref) {
			int is_fwdref = 0;
			type_info->cb->is_fwdref (ss, type_info, &is_fwdref);
			if (is_fwdref == 1) {
				continue;
			}
		}
		char *name = NULL;
		if (type_info->cb->get_name) {
			type_info->cb->get_name (ss, type_info, &name);
		}
		int size = 0;
		if (type_info->cb->get_val) {
			type_info->cb->get_val (ss, type_info, &size);
		}
		RList *members = NULL;
		if (type_info->cb->get_members) { // do we wanna print empty types?
			type_info->cb->get_members (ss, type_info, &members);
		}

		switch (type_info->leaf_type) {
		case eLF_CLASS:
		case eLF_STRUCTURE:
			print_struct (ss, name, size, members, sb);
			break;
		case eLF_UNION:
			print_union (ss, name, size, members, sb);
			break;
		case eLF_ENUM:;
			print_enum (ss, name, get_enum_base_type_name (ss, type_info), members, sb);
			break;
		default:
			// Unimplemented printing of printable type
			R_WARN_IF_REACHED ();
			break;
		}
	}
}

static void print_types_json(const RBinPdb *pdb, PJ *pj, STpiStream *ss, const RList *types) {
	if (!pdb || !types || !pj) {
		return;
	}

	SType *type;
	RListIter *it;

	pj_ka (pj, "types");

	r_list_foreach (types, it, type) {
		STypeInfo *type_info = &type->type_data;
		// skip unprintable types
		if (!type || !is_printable_type (type_info->leaf_type)) {
			continue;
		}
		// skip forward references
		if (type_info->cb->is_fwdref) {
			int is_fwdref = 0;
			type_info->cb->is_fwdref (ss, type_info, &is_fwdref);
			if (is_fwdref == 1) {
				continue;
			}
		}
		// get the necessary type information
		char *name = NULL;
		if (type_info->cb->get_name) {
			type_info->cb->get_name (ss, type_info, &name);
		}
		// nameless types come from truncated records, the regular listing skips them too
		if (R_STR_ISEMPTY (name)) {
			if (type_info->leaf_type != eLF_UNION) {
				continue;
			}
			name = "<unnamed>";
		}
		int size = 0;
		if (type_info->cb->get_val) {
			type_info->cb->get_val (ss, type_info, &size);
		}
		RList *members = NULL; // Should we print empty structures/enums?
		if (type_info->cb->get_members) {
			type_info->cb->get_members (ss, type_info, &members);
		}

		// Maybe refactor these into their own functions aswell
		switch (type_info->leaf_type) {
		case eLF_MODIFIER:
			pj_o (pj);
			pj_ks (pj, "modifier", name);
			pj_end (pj);
			break;
		case eLF_CLASS:
		case eLF_STRUCTURE:
		case eLF_UNION:
			{
				pj_o (pj);
				pj_ks (pj, "type", "structure");
				pj_ks (pj, "name", name);
				pj_kn (pj, "size", size);
				pj_ka (pj, "members");

				if (members) {
					STypeInfo *minfo;
					RListIter *member_iter;
					r_list_foreach (members, member_iter, minfo) {
						char *member_name, *type_name;
						int offset;
						if (!member_info (ss, minfo, &member_name, &offset, &type_name)) {
							continue;
						}
						pj_o (pj);
						pj_ks (pj, "member_type", type_name);
						pj_ks (pj, "member_name", member_name);
						pj_kN (pj, "offset", offset);
						pj_end (pj);
						free (type_name);
					}
				}
				pj_end (pj);
				pj_end (pj);
				break;
			}
		case eLF_ENUM:
			{
				pj_o (pj);
				pj_ks (pj, "type", "enum");
				pj_ks (pj, "name", name);
				pj_ks (pj, "base_type", get_enum_base_type_name (ss, type_info));
				pj_ka (pj, "cases");

				if (members) {
					STypeInfo *minfo;
					RListIter *member_iter;
					r_list_foreach (members, member_iter, minfo) {
						char *member_name;
						int value;
						if (!member_info (ss, minfo, &member_name, &value, NULL)) {
							continue;
						}
						pj_o (pj);
						pj_ks (pj, "enum_name", member_name);
						pj_kn (pj, "enum_val", value);
						pj_end (pj);
					}
				}
				pj_end (pj);
				pj_end (pj);
				break;
			}
		default:
			// Unimplemented printing of printable type
			R_WARN_IF_REACHED ();
			break;
		}
	}
	pj_end (pj);
}

static bool has_unsupported_layout(STpiStream *ss, STypeInfo *type) {
	if (!type->type_info) {
		return true;
	}
	ut32 index = type->leaf_type == eLF_UNION
		? ((SLF_UNION *)type->type_info)->field_list
		: ((SLF_STRUCTURE *)type->type_info)->field_list;
	if (index < ss->ctx.base_idx) {
		return true;
	}
	SType *fields = r_list_get_n (ss->ctx.types_list, index - ss->ctx.base_idx);
	return !fields || fields->type_data.leaf_type != eLF_FIELDLIST || !fields->type_data.type_info
		|| ((SLF_FIELDLIST *)fields->type_data.type_info)->unsupported_layout;
}

static void print_types_format(STpiStream *ss, const RList *types, RStrBuf *sb) {
	if (!types || !sb) {
		return;
	}
	SType *type;
	RListIter *it;
	r_list_foreach (types, it, type) {
		STypeInfo *type_info = &type->type_data;
		// skip unprintable types and enums
		if (!type || !is_printable_type (type_info->leaf_type) || type_info->leaf_type == eLF_ENUM) {
			continue;
		}
		// skip forward references
		if (type_info->cb->is_fwdref) {
			int is_fwdref = 0;
			type_info->cb->is_fwdref (ss, type_info, &is_fwdref);
			if (is_fwdref == 1) {
				continue;
			}
		}
		char *name = NULL;
		if (type_info->cb->get_name) {
			type_info->cb->get_name (ss, type_info, &name);
		}
		bool owned_name = false;
		if (!name) {
			name = create_type_name_from_offset (type->tpi_idx);
			owned_name = true;
		}
		int size = 0;
		if (type_info->cb->get_val) {
			type_info->cb->get_val (ss, type_info, &size);
		}
		RList *members = NULL;
		if (type_info->cb->get_members) {
			type_info->cb->get_members (ss, type_info, &members);
		}
		if (has_unsupported_layout (ss, type_info)) {
			if (owned_name) {
				free (name);
			}
			continue;
		}
		RStrBuf format;
		r_strbuf_init (&format);
		RStrBuf member_names;
		r_strbuf_init (&member_names);

		if (type_info->leaf_type == eLF_UNION) {
			r_strbuf_append (&format, "0");
		}

		bool failed = false;
		STypeInfo *member_info;
		RListIter *member_iter;
		r_list_foreach (members, member_iter, member_info) {
			switch (type_info->leaf_type) {
			case eLF_STRUCTURE:
			case eLF_CLASS:
			case eLF_UNION:
				if (build_member_format (ss, member_info, &format, &member_names) == -1) {
					failed = true;
				}
				break;
			default:
				R_WARN_IF_REACHED ();
			}
			if (failed) {
				break;
			}
			r_strbuf_append (&member_names, " ");
		}
		if (!failed && format.len > 0) {
			char *sanitized_name = r_str_sanitize_sdb_key (name);
			r_strbuf_appendf (sb, "pf.%s %s %s\n", sanitized_name, r_strbuf_get (&format), r_strbuf_get (&member_names));
			free (sanitized_name);
		}
		if (owned_name) {
			free (name);
		}
		r_strbuf_fini (&format);
		r_strbuf_fini (&member_names);
	}
}

static char *print_types(const RBinPdb *pdb, PJ *pj, const int mode) {
	STpiStream *ss = get_tpi_stream (pdb);
	if (R_LIKELY (ss)) {
		switch (mode) {
		case 'd': {
			RStrBuf sb;
			r_strbuf_init (&sb);
			print_types_regular (ss, ss->types, &sb);
			return r_strbuf_drain_nofree (&sb);
		}
		case 'j': print_types_json (pdb, pj, ss, ss->types); return NULL;
		case 'r': {
			RStrBuf sb;
			r_strbuf_init (&sb);
			print_types_format (ss, ss->types, &sb);
			return r_strbuf_drain_nofree (&sb);
		}
		}
	} else {
		R_LOG_ERROR ("There is no tpi stream in current pdb");
	}
	return NULL;
}


typedef struct {
	RStrBuf sb;
	RStrBuf fcns;
	PJ *pj;
	int format;
	HtSU *names;
	HtUP *fcn_names; // first flag name of each function, the target of the thunks
	SetU *fcn_addrs;
	bool function_space;
} GVarsOutput;

static void free_fcn_name(HtUPKv *kv) {
	free (kv->value);
}

static char *unique_gvar_name(GVarsOutput *out, char *name, ut64 addr, bool unique) {
	if (!name) {
		return NULL;
	}
	bool found = false;
	ht_su_find (out->names, name, &found);
	if (found && unique) {
		char *suffixed = r_str_newf ("%s_%" PFMT64x, name, addr);
		free (name);
		name = suffixed;
	}
	if (name) {
		ht_su_update (out->names, name, addr);
	}
	return name;
}

static void print_gvar(GVarsOutput *out, ut64 addr, ut32 symtype, ut32 size, const char *sname, const char *name, bool unique) {
	if (R_STR_ISEMPTY (name)) {
		return;
	}
	switch (out->format) {
	case 2:
	case 'j': // JSON
		pj_o (out->pj);
		pj_kN (out->pj, "address", addr);
		pj_kN (out->pj, "symtype", symtype);
		if (size) {
			pj_kn (out->pj, "size", size);
		}
		pj_ks (out->pj, "section_name", sname);
		pj_ks (out->pj, "gdata_name", name);
		pj_end (out->pj);
		break;
	case 1:
	case '*':
	case 'r': { // r2 script
		char *filtered_name = r_name_filter_dup (r_str_trim_head_ro (name));
		if (R_STR_ISEMPTY (filtered_name)) {
			free (filtered_name);
			return;
		}
		filtered_name = unique_gvar_name (out, filtered_name, addr, unique);
		if (!filtered_name) {
			return;
		}
		bool is_function = symtype & PDB_PUBSYM_FUNCTION;
		if (out->function_space != is_function) {
			r_strbuf_appendf (&out->sb, "fs %s\n", is_function? "functions": "symbols");
			out->function_space = is_function;
		}
		if (size) {
			r_strbuf_appendf (&out->sb, "'@0x%" PFMT64x "'f pdb.%s %u\n", addr, filtered_name, size);
		} else {
			r_strbuf_appendf (&out->sb, "'@0x%" PFMT64x "'f pdb.%s\n", addr, filtered_name);
		}
		// the filtered name drops characters like the ++ of operator++
		char *realname = r_base64_encode_dyn ((const ut8 *)name, strlen (name));
		if (realname) {
			r_strbuf_appendf (&out->sb, "'fN pdb.%s base64:%s\n", filtered_name, realname);
			free (realname);
		}
		if (symtype & PDB_PUBSYM_FUNCTION) {
			if (!ht_up_find (out->fcn_names, addr, NULL)) {
				ht_up_insert (out->fcn_names, addr, strdup (filtered_name));
			}
			if (!set_u_contains (out->fcn_addrs, addr)) {
				r_strbuf_appendf (&out->fcns, "af @ 0x%" PFMT64x " @e:anal.nopskip=false\n", addr);
			}
			// x86-32 MSVC member functions: this in ecx and the callee cleans the stack
			if (strstr (name, "__thiscall")) {
				r_strbuf_appendf (&out->fcns, "'@0x%" PFMT64x "'afc thiscall\n", addr);
				r_strbuf_appendf (&out->fcns, "'@0x%" PFMT64x "'afva\n", addr);
			}
		}
		free (filtered_name);
		break;
	}
	// case 'd':
	default:
		r_strbuf_appendf (&out->sb, "0x%08" PFMT64x "  %d  %s  %s\n", addr, symtype, sname, name);
		break;
	}
	if (symtype & PDB_PUBSYM_FUNCTION) {
		set_u_add (out->fcn_addrs, addr);
	}
}

static bool pdb_symbol_address(const SIMAGE_SECTION_HEADER *section, SOmapStream *omap, ut32 offset, ut64 base, ut64 *address) {
	ut32 rva;
	if (!section || r_add_overflow_ut32 (section->virtual_address, offset, &rva)) {
		return false;
	}
	if (omap) {
		rva = omap_remap (omap, rva);
		if (!rva || rva == UT32_MAX) {
			return false;
		}
	}
	return !r_add_overflow_ut64 (base, rva, address);
}

static char *print_gvars(RBinPdb *pdb, ut64 img_base, PJ *pj, int format) {
	SStreamParseFunc *omap = NULL, *sctns = NULL, *sctns_orig = NULL, *gsym = NULL, *tmp;
	SIMAGE_SECTION_HEADER *sctn_header = NULL;
	SGlobal *gdata;
	RListIter *it;
	char *name;

	r_list_foreach (pdb->pdb_streams2, it, tmp) {
		switch (tmp->type) {
		case ePDB_STREAM_SECT__HDR_ORIG:
			sctns_orig = tmp;
			break;
		case ePDB_STREAM_SECT_HDR:
			sctns = tmp;
			break;
		case ePDB_STREAM_OMAP_FROM_SRC:
			omap = tmp;
			break;
		case ePDB_STREAM_GSYM:
			gsym = tmp;
			break;
		default:
			break;
		}
	}

	SGDATAStream *gsym_data_stream = gsym? (SGDATAStream *)gsym->stream: NULL;
	SPEStream *pe_stream = NULL;
	if ((omap != 0) && (sctns_orig != 0)) {
		pe_stream = (SPEStream *)sctns_orig->stream;
	} else if (sctns) {
		pe_stream = (SPEStream *)sctns->stream;
	}
	if (!pe_stream) {
		return NULL;
	}
	GVarsOutput out = {
		.pj = pj, .format = format, .names = ht_su_new0 (),
		.fcn_names = ht_up_new (NULL, free_fcn_name, NULL), .fcn_addrs = set_u_new ()
	};
	if (!out.names || !out.fcn_names || !out.fcn_addrs) {
		ht_su_free (out.names);
		ht_up_free (out.fcn_names);
		set_u_free (out.fcn_addrs);
		return NULL;
	}
	r_strbuf_init (&out.sb);
	r_strbuf_init (&out.fcns);
	if (format == 'j') {
		pj_ka (pj, "gvars");
	}
	if (format == 'r' || format == '*' || format == 1) {
		// Function flags mark entrypoints before any function is analyzed.
		r_strbuf_append (&out.sb, "fs+symbols\n");
	}
	char sname[PDB_SIZEOF_SECTION_NAME + 1];
	SOmapStream *omap_stream = omap? omap->stream: NULL;
	// Prefer the scalar deleting destructor when ??_G and ??_E share an address.
	int pass;
	for (pass = 0; gsym_data_stream && pass < 2; pass++) {
		r_list_foreach (gsym_data_stream->globals_list, it, gdata) {
			if (R_STR_ISEMPTY (gdata->name.name) || r_str_startswith (gdata->name.name, "??_E") != (pass == 1)) {
				continue;
			}
			sctn_header = pdb_pe_section (pe_stream, gdata->segment - 1);
			ut64 addr;
			if (!pdb_symbol_address (sctn_header, omap_stream, gdata->offset, img_base, &addr)) {
				continue;
			}
			r_str_ncpy (sname, sctn_header->name, sizeof (sname));
			r_str_sanitize (sname);
			name = r_bin_demangle_msvc (gdata->name.name);
			name = (name)? name: strdup (gdata->name.name);
			print_gvar (&out, addr, gdata->symtype, 0, sname, name, false);
			free (name);
		}
	}
	// the procedures of the modules add the static functions, which have no public symbol
	r_list_foreach (pdb->pdb_streams2, it, tmp) {
		if (tmp->type != ePDB_STREAM_MODULE || !tmp->stream) {
			continue;
		}
		SModuleStream *module = (SModuleStream *)tmp->stream;
		SModuleProc *proc;
		RListIter *iter;
		r_list_foreach (module->procs, iter, proc) {
			sctn_header = pdb_pe_section (pe_stream, proc->segment - 1);
			ut64 addr;
			if (R_STR_ISEMPTY (proc->name)
					|| !pdb_symbol_address (sctn_header, omap_stream, proc->offset, img_base, &addr)) {
				continue;
			}
			if (set_u_contains (out.fcn_addrs, addr)) {
				continue;
			}
			r_str_ncpy (sname, sctn_header->name, sizeof (sname));
			r_str_sanitize (sname);
			print_gvar (&out, addr, PDB_PUBSYM_FUNCTION, proc->size, sname, proc->name, true);
		}
	}
	// Mark ILT entrypoints before analysis and analyze the thunks after their targets.
	if (format == 'r' || format == '*' || format == 1) {
		r_list_foreach (pdb->pdb_streams2, it, tmp) {
			if (tmp->type != ePDB_STREAM_MODULE || !tmp->stream) {
				continue;
			}
			SModuleStream *module = (SModuleStream *)tmp->stream;
			SModuleTrampoline *tramp;
			RListIter *iter;
			r_list_foreach (module->trampolines, iter, tramp) {
				ut64 thunk, target;
				if (!pdb_symbol_address (pdb_pe_section (pe_stream, tramp->thunk_segment - 1), omap_stream, tramp->thunk_offset, img_base, &thunk)
						|| !pdb_symbol_address (pdb_pe_section (pe_stream, tramp->target_segment - 1), omap_stream, tramp->target_offset, img_base, &target)) {
					continue;
				}
				if (set_u_contains (out.fcn_addrs, target) && !set_u_contains (out.fcn_addrs, thunk)) {
					set_u_add (out.fcn_addrs, thunk);
					const char *target_name = ht_up_find (out.fcn_names, target, NULL);
					if (target_name) {
						if (!out.function_space) {
							r_strbuf_append (&out.sb, "fs functions\n");
							out.function_space = true;
						}
						char *thunk_name = unique_gvar_name (&out, r_str_newf ("j.pdb.%s", target_name), thunk, true);
						if (!thunk_name) {
							continue;
						}
						r_strbuf_appendf (&out.sb, "'@0x%" PFMT64x "'f %s\n", thunk, thunk_name);
						free (thunk_name);
					}
					r_strbuf_appendf (&out.fcns, "af @ 0x%" PFMT64x " @e:anal.nopskip=false\n", thunk);
					// Missing code may leave the entrypoint without a function.
					r_strbuf_appendf (&out.fcns, "?= `afi. @ 0x%" PFMT64x "~?`\n", thunk);
					r_strbuf_appendf (&out.fcns, "'?+ '@0x%" PFMT64x "'afia+ thunk\n", thunk);
				}
			}
		}
	}
	// Exception handler labels outside procedures become functions.
	r_list_foreach (pdb->pdb_streams2, it, tmp) {
		if (tmp->type != ePDB_STREAM_MODULE || !tmp->stream) {
			continue;
		}
		SModuleStream *module = (SModuleStream *)tmp->stream;
		SModuleProc *label;
		RListIter *iter;
		r_list_foreach (module->labels, iter, label) {
			sctn_header = pdb_pe_section (pe_stream, label->segment - 1);
			ut64 addr;
			if (!pdb_symbol_address (sctn_header, omap_stream, label->offset, img_base, &addr)
					|| set_u_contains (out.fcn_addrs, addr)) {
				continue;
			}
			const ut32 symtype = (!label->nested && (sctn_header->charactestics & PDB_SCN_MEM_EXECUTE))
				? PDB_PUBSYM_FUNCTION: 0;
			r_str_ncpy (sname, sctn_header->name, sizeof (sname));
			r_str_sanitize (sname);
			print_gvar (&out, addr, symtype, 0, sname, label->name, true);
		}
	}
	set_u_free (out.fcn_addrs);
	ht_su_free (out.names);
	ht_up_free (out.fcn_names);
	if (format == 'j') {
		pj_end (pj);
		r_strbuf_fini (&out.sb);
		r_strbuf_fini (&out.fcns);
		return NULL;
	}
	if (format == 'r' || format == '*' || format == 1) {
		r_strbuf_append (&out.sb, "fs-\n");
	}
	// functions are analyzed after every flag is set, so jumps into them are seen as tail calls
	r_strbuf_append (&out.sb, r_strbuf_get (&out.fcns));
	r_strbuf_fini (&out.fcns);
	return r_strbuf_drain_nofree (&out.sb);
}


R_API bool r_bin_pdb_parser_with_buf(RBinPdb *pdb, R_OWNED RBuffer *buf) {
	char *signature = NULL;

	if (!pdb) {
		R_LOG_ERROR ("R_PDB structure is incorrect");
		goto error;
	}
	pdb->buf = buf;
	if (!pdb->buf) {
		R_LOG_ERROR ("Invalid PDB buffer");
		goto error;
	}
	signature = (char *)calloc (1, PDB7_SIGNATURE_LEN);
	if (!signature) {
		R_LOG_ERROR ("Memory allocation error");
		goto error;
	}

	int bytes_read = r_buf_read (pdb->buf, (ut8 *)signature, PDB7_SIGNATURE_LEN);
	if (bytes_read != PDB7_SIGNATURE_LEN) {
		R_LOG_ERROR ("PDB reading error");
		goto error;
	}

	r_buf_seek (pdb->buf, 0, R_BUF_SET);

	if (!memcmp (signature, PDB7_SIGNATURE, PDB7_SIGNATURE_LEN)) {
		pdb->pdb_parse = pdb7_parse;
		R_FREE (signature);
		pdb->pdb_streams = r_list_new ();
		pdb->stream_map = NULL;
		pdb->finish_pdb_parse = finish_pdb_parse;
		pdb->print_types = print_types;
		pdb->print_gvars = print_gvars;
		return true;
	}

error:
	R_FREE (signature);
	if (pdb && pdb->buf) {
		r_unref (pdb->buf);
		pdb->buf = NULL;
	}
	return false;
}

R_API bool r_bin_pdb_parser(RBinPdb *pdb, const char *filename) {
	RBuffer *buf = r_buf_new_from_file (filename);
	if (!buf) {
		R_LOG_ERROR ("%s: Error reading file \"%s\"", __func__, filename);
		return false;
	}
	return r_bin_pdb_parser_with_buf (pdb, buf);
}

// Same GUID and hexadecimal age format as RBinInfo.guid.
R_API char *r_bin_pdb_guid(const RBinPdb *pdb) {
	R_RETURN_VAL_IF_FAIL (pdb, NULL);
	const SPDBInfoStream *info = pdb_stream_at (pdb->pdb_streams, ePDB_STREAM_PDB);
	if (!info) {
		return NULL;
	}
	const SGUID *guid = &info->guid;
	return r_str_newf ("%08X%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X%X",
		guid->data1, guid->data2, guid->data3,
		guid->data4[0], guid->data4[1], guid->data4[2], guid->data4[3],
		guid->data4[4], guid->data4[5], guid->data4[6], guid->data4[7], info->age);
}
