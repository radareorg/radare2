/* radare - LGPL - Copyright 2026 - pancake */

#include "format/pe/pe_specs.h"
#include "bin_create_pe.inc.c"

typedef struct {
	RBuffer *data;
	ut64 data_rva;
	ut64 directory;
	ut64 lookup;
} Pe64ImportTable;

static HtPP *pe64_find_providers(const RList *libraries) {
	HtPP *providers = ht_pp_new0 ();
	if (!providers) {
		return NULL;
	}
	RBin *bin = r_bin_new ();
	bin->filter_rules = R_BIN_REQ_SYMBOLS;
	RListIter *iter;
	const char *library;
	r_list_foreach (libraries, iter, library) {
		RBuffer *file = r_buf_new_file (library, O_RDONLY, 0);
		if (!file) {
			continue;
		}
		RBinFileOptions options;
		r_bin_file_options_init (&options, -1, 0, 0, 0);
		options.filename = library;
		options.pluginname = "pe64";
		if (r_bin_open_buf (bin, file, &options)) {
			RBinInfo *info = r_bin_get_info (bin);
			RVecRBinSymbol *symbols = info && info->bits == 64 && info->arch && !strcmp (info->arch, "x86")
				? r_bin_get_symbols_vec (bin): NULL;
			if (symbols) {
				RBinSymbol *symbol;
				R_VEC_FOREACH (symbols, symbol) {
					if (!symbol->is_imported && symbol->name && symbol->name->oname) {
						ht_pp_insert (providers, symbol->name->oname, (void *)library);
					}
				}
			}
			r_bin_file_delete_all (bin);
		}
		r_unref (file);
	}
	r_bin_free (bin);
	return providers;
}

static bool pe64_append_import(Pe64ImportTable *table, const char *library, const RBinLinkImport *import, ut64 slot) {
	const char *dll = r_file_basename (library);
	size_t dll_size = strlen (dll) + 1;
	const ut64 name = r_buf_size (table->data);
	const ut64 hint = R_ROUND (name + dll_size, 2);
	const ut64 hint_size = import? 2 + strlen (import->name) + 1: 0;
	if (!*dll || hint + hint_size > UT32_MAX - table->data_rva
			|| !r_buf_append_bytes (table->data, (const ut8 *)dll, dll_size)
			|| !r_buf_resize (table->data, hint + hint_size)) {
		return false;
	}
	Pe64_image_import_directory entry = {0};
	r_write_le32 (&entry.Characteristics, table->data_rva + table->lookup);
	r_write_le32 (&entry.Name, table->data_rva + name);
	r_write_le32 (&entry.FirstThunk, table->data_rva + slot);
	if (import) {
		ut8 thunk[8];
		r_write_le64 (thunk, table->data_rva + hint);
		if (r_buf_write_at (table->data, hint + 2, (const ut8 *)import->name, hint_size - 2) != hint_size - 2
				|| r_buf_write_at (table->data, table->lookup, thunk, sizeof (thunk)) != sizeof (thunk)
				|| r_buf_write_at (table->data, slot, thunk, sizeof (thunk)) != sizeof (thunk)) {
			return false;
		}
	}
	bool ok = r_buf_write_at (table->data, table->directory, (const ut8 *)&entry, sizeof (entry)) == sizeof (entry);
	table->directory += sizeof (entry);
	table->lookup += 16;
	return ok;
}

static RBuffer *link_pe64(const RBinCreateOptions *opt, const RList *libraries, const RList *imports) {
	const char *default_library = "kernel32.dll";
	const char *only_library = r_list_empty (libraries)? default_library: r_list_first (libraries);
	const bool multiple = r_list_length (libraries) > 1;
	const ut64 count = r_list_length (imports);
	const ut64 dir = R_ROUND ((ut64)opt->datalen, 8);
	const ut64 lookup = R_ROUND (dir + (count + r_list_length (libraries) + 1) * sizeof (Pe64_image_import_directory), 8);
	const ut64 initial_size = lookup + (count + r_list_length (libraries)) * 16;
	const ut64 data_rva = pe_create_data_rva (opt->codelen);
	const ut64 data_start = data_rva - 0x1000;
	if (initial_size > ST32_MAX || initial_size > UT32_MAX - data_rva) {
		return NULL;
	}
	Pe64ImportTable table = { r_buf_new_empty (initial_size), data_rva, dir, lookup };
	const char **assigned = count? calloc (count, sizeof (*assigned)): NULL;
	HtPP *providers = NULL;
	RBuffer *result = NULL;
	if (!table.data || (count && !assigned)
			|| (opt->datalen && r_buf_write_at (table.data, 0, opt->data, opt->datalen) != opt->datalen)) {
		goto done;
	}
	RListIter *iter;
	const RBinLinkImport *import;
	size_t i = 0;
	r_list_foreach (imports, iter, import) {
		if (import->offset < data_start || opt->datalen < 16 || import->offset - data_start > (ut64)opt->datalen - 16
				|| import->offset % 8 || r_read_le64 (opt->data + import->offset - data_start + 8)) {
			R_LOG_ERROR ("Import '%s' needs an aligned, terminated pointer slot in .data", import->name);
			goto done;
		}
		const char *library = import->library;
		if (!library && multiple) {
			if (!providers) {
				providers = pe64_find_providers (libraries);
			}
			library = providers? ht_pp_find (providers, import->name, NULL): NULL;
			if (!library) {
				R_LOG_ERROR ("Cannot resolve '%s' from the declared DLLs", import->name);
				goto done;
			}
		}
		assigned[i++] = library? library: only_library;
	}
	RListIter *libiter = r_list_head (libraries);
	const char *library = libiter? libiter->data: only_library;
	ut64 written = 0;
	while (library) {
		bool added = false;
		i = 0;
		r_list_foreach (imports, iter, import) {
			if (!strcmp (assigned[i++], library)) {
				if (!pe64_append_import (&table, library, import, import->offset - data_start)) {
					goto done;
				}
				added = true;
				written++;
			}
		}
		if (!added && libiter && !pe64_append_import (&table, library, NULL, table.lookup)) {
			goto done;
		}
		libiter = libiter? libiter->n: NULL;
		library = libiter? libiter->data: NULL;
	}
	if (written != count) {
		R_LOG_ERROR ("An import names an undeclared DLL");
		goto done;
	}
	ut64 size;
	const ut8 *bytes = r_buf_data (table.data, &size);
	if (size <= ST32_MAX) {
		result = pe_create (opt->code, opt->codelen, bytes, size, true, dir,
			table.directory - dir + sizeof (Pe64_image_import_directory));
	}
done:
	ht_pp_free (providers);
	free (assigned);
	r_unref (table.data);
	return result;
}
