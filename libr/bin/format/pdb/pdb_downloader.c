/* radare - LGPL - Copyright 2014-2025 - inisider */

#include <r_core.h>
#include "pdb_downloader.h"

static bool checkExtract(void) {
#if R2__WINDOWS__
	return r_sys_cmd ("expand -? >nul") == 0;
#else
	return r_sys_cmd ("cabextract -v > /dev/null") == 0;
#endif
}

static bool download_and_write(SPDBDownloaderOpt *opt, const char *file) {
	char *dir = r_str_newf ("%s%s%s%s%s",
		opt->symbol_store_path,
		R_SYS_DIR,
		opt->dbg_file,
		R_SYS_DIR,
		opt->guid);
	if (!r_sys_mkdirp (dir)) {
		free (dir);
		return false;
	}
	char *path = r_str_newf ("%s%s%s", dir, R_SYS_DIR, file);
#if R2__WINDOWS__
	if (r_str_startswith (opt->symbol_server, "\\\\")) { // Network path
		char *unc = r_str_newf ("%s/%s/%s/%s", opt->symbol_server, opt->dbg_file, opt->guid, file);
		LPCWSTR origin = r_utf8_to_utf16 (unc);
		LPCWSTR dest = r_utf8_to_utf16 (path);
		BOOL ret = CopyFileW (origin, dest, FALSE);
		free (unc);
		free (dir);
		free (path);
		free ((void *)origin);
		free ((void *)dest);
		return ret;
	}
#endif
	// the pdb name comes from the binary, keep it a literal path segment
	char *name = r_str_uri_encode (opt->dbg_file);
	char *fname = r_str_uri_encode (file);
	char *url = r_str_newf ("%s/%s/%s/%s", opt->symbol_server, name, opt->guid, fname);
	free (name);
	free (fname);
	int len;
	char *file_buf = r_socket_http_get (url, NULL, NULL, &len);
	free (url);
	if (!len || R_STR_ISEMPTY (file_buf)) {
		free (dir);
		free (file_buf);
		free (path);
		return false;
	}
	bool ok = r_file_dump (path, (const ut8 *)file_buf, len, false);
	free (dir);
	free (path);
	free (file_buf);
	return ok;
}

static int download(struct SPDBDownloader *pd) {
	SPDBDownloaderOpt *opt = pd->opt;
	int res = 0;
	int cmd_ret;

	if (!opt->dbg_file || !*opt->dbg_file) {
		// no pdb debug file
		return 0;
	}

	char *abspath_to_file = r_str_newf ("%s%s%s%s%s%s%s",
		opt->symbol_store_path,
		R_SYS_DIR,
		opt->dbg_file,
		R_SYS_DIR,
		opt->guid,
		R_SYS_DIR,
		opt->dbg_file);

	if (r_file_exists (abspath_to_file)) {
		R_LOG_ERROR ("File already downloaded");
		free (abspath_to_file);
		return 1;
	}

	if (opt->extract == 0 || checkExtract ()) {
		char *archive_name = strdup (opt->dbg_file);
		archive_name[strlen (archive_name) - 1] = '_';
		char *abspath_to_archive = r_str_newf ("%s%s%s%s%s%s%s",
			opt->symbol_store_path,
			R_SYS_DIR,
			opt->dbg_file,
			R_SYS_DIR,
			opt->guid,
			R_SYS_DIR,
			archive_name);

		if (!opt->extract && r_file_exists (abspath_to_archive)) {
			res = 1;
		} else {
			R_LOG_INFO ("Attempting to download compressed pdb in %s", abspath_to_archive);
			res = download_and_write (opt, archive_name);
		}

		if (opt->extract > 0 && res) {
			char *extractor_cmd = NULL;
			char *abs_arch_esc = r_str_escape_sh (abspath_to_archive);
#if R2__WINDOWS__
			char *abs_file_esc = r_str_escape_sh (abspath_to_file);
			// expand %1 %2
			// %1 - absolute path to archive
			// %2 - absolute path to file that will be dearchive
			extractor_cmd = r_str_newf ("expand \"%s\" \"%s\"", abs_arch_esc, abs_file_esc);
			free (abs_file_esc);
#else
			char *abspath_to_dir = r_file_dirname (abspath_to_archive);
			char *abs_dir_esc = r_str_escape_sh (abspath_to_dir);
			// cabextract -d %1 %2
			// %1 - path to directory where to extract all files from cab archive
			// %2 - absolute path to cab archive
			extractor_cmd = r_str_newf ("cabextract -d \"%s\" \"%s\"", abs_dir_esc, abs_arch_esc);
			free (abs_dir_esc);
			free (abspath_to_dir);
#endif
			free (abs_arch_esc);
			R_LOG_INFO ("Attempting to decompress pdb");
			if ((cmd_ret = r_sys_cmd (extractor_cmd)) != 0) {
				R_LOG_ERROR ("cab extractor exited with error %d", cmd_ret);
				res = 0;
			}
			free (extractor_cmd);
			r_file_rm (abspath_to_archive);
		}
		free (archive_name);
		free (abspath_to_archive);
	}
	if (res == 0) {
		R_LOG_INFO ("Falling back to uncompressed pdb download: %s", abspath_to_file);
		res = download_and_write (opt, opt->dbg_file);
	}
	free (abspath_to_file);
	return res;
}

void init_pdb_downloader(SPDBDownloaderOpt *opt, SPDBDownloader *pd) {
	pd->opt = R_NEW0 (SPDBDownloaderOpt);
	pd->opt->dbg_file = strdup (opt->dbg_file);
	pd->opt->guid = strdup (opt->guid);
	pd->opt->symbol_server = strdup (opt->symbol_server);
	pd->opt->user_agent = strdup (opt->user_agent);
	pd->opt->symbol_store_path = strdup (opt->symbol_store_path);
	pd->opt->extract = opt->extract;
	pd->download = download;
}

void deinit_pdb_downloader(SPDBDownloader *pd) {
	R_FREE (pd->opt->dbg_file);
	R_FREE (pd->opt->guid);
	R_FREE (pd->opt->symbol_server);
	R_FREE (pd->opt->user_agent);
	R_FREE (pd->opt->symbol_store_path);
	R_FREE (pd->opt);
	pd->download = 0;
}

static bool is_valid_guid(const char *guid) {
	if (!guid) {
		return false;
	}
	size_t i;
	for (i = 0; guid[i]; i++) {
		if (!isxdigit ((unsigned char)guid[i])) {
			return false;
		}
	}
	return i >= 33; // len of GUID and age
}

R_API const char *r_bin_pdb_basename(const char *path) {
	R_RETURN_VAL_IF_FAIL (path, NULL);
	const char *p;
	for (p = path; *p; p++) {
		if (*p == '/' || *p == '\\') {
			path = p + 1;
		}
	}
	return path;
}

#if R2__WINDOWS__
static bool is_windows_device_name(const char *name, const char *end) {
	const char *extension = strchr (name, '.');
	if (extension) {
		end = extension;
	}
	while (end > name && end[-1] == ' ') {
		end--;
	}
	size_t len = end - name;
	static const char *const devices[] = { "AUX", "CON", "CONIN$", "CONOUT$", "NUL", "PRN" };
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (devices); i++) {
		if (len == strlen (devices[i]) && !r_str_ncasecmp (name, devices[i], len)) {
			return true;
		}
	}
	if ((len == 4 || len == 5) && (!r_str_ncasecmp (name, "COM", 3) || !r_str_ncasecmp (name, "LPT", 3))) {
		if (len == 4) {
			return name[3] >= '1' && name[3] <= '9';
		}
		// Win32 also recognizes superscript digits 1, 2 and 3.
		return (ut8)name[3] == 0xc2 && strchr ("\xb9\xb2\xb3", name[4]);
	}
	return false;
}
#endif

static bool is_valid_pdb_name(const char *name) {
	if (R_STR_ISEMPTY (name) || !strcmp (name, ".") || !strcmp (name, "..")) {
		return false;
	}
	const char *p;
	for (p = name; *p; p++) {
		if (*p == '/' || *p == '\\' || *p == ':') {
			return false;
		}
#if R2__WINDOWS__
		if ((ut8)*p < 32 || strchr ("<>\"|?*", *p)) {
			return false;
		}
#endif
	}
#if R2__WINDOWS__
	return p[-1] != '.' && p[-1] != ' ' && !is_windows_device_name (name, p);
#else
	return true;
#endif
}

static void pdb_download_json(PJ *pj, const char *file, bool ok) {
	if (pj) {
		pj_o (pj);
		if (file) {
			pj_ks (pj, "file", file);
		}
		pj_kb (pj, "download", ok);
		pj_end (pj);
	}
}

int r_bin_pdb_download(RCore *core, PJ *pj, SPDBOptions *options) {
	SPDBDownloaderOpt opt;
	SPDBDownloader pdb_downloader;
	RBinInfo *info = r_bin_get_info (core->bin);

	if (!info || !info->debug_file_name) {
		R_LOG_ERROR ("Can't find debug filename");
		pdb_download_json (pj, NULL, false);
		return 1;
	}

	if (!is_valid_guid (info->guid)) {
		R_LOG_ERROR ("Invalid GUID for file");
		pdb_download_json (pj, NULL, false);
		return 1;
	}

	if (!options || !options->symbol_server || !options->user_agent) {
		R_LOG_ERROR ("Can't retrieve pdb configurations");
		pdb_download_json (pj, NULL, false);
		return 1;
	}

	opt.dbg_file = (char *)r_bin_pdb_basename (info->debug_file_name);
	if (!is_valid_pdb_name (opt.dbg_file)) {
		R_LOG_ERROR ("Invalid debug filename");
		pdb_download_json (pj, NULL, false);
		return 1;
	}
	opt.guid = info->guid;
	opt.symbol_server = options->symbol_server;
	opt.user_agent = options->user_agent;
	opt.symbol_store_path = options->symbol_store_path;
	opt.extract = options->extract;

	init_pdb_downloader (&opt, &pdb_downloader);
	int ret = pdb_downloader.download? pdb_downloader.download (&pdb_downloader): 0;
	if (pj) {
		pdb_download_json (pj, opt.dbg_file, (bool)ret);
	} else {
		r_cons_printf (core->cons, "PDB \"%s\" download %s\n", opt.dbg_file, ret? "success": "failed");
	}
	deinit_pdb_downloader (&pdb_downloader);

	return !ret;
}
