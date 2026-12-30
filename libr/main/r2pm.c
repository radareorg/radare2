/* radare - LGPL - Copyright 2021-2026 - pancake */

#define R_LOG_ORIGIN "r2pm"

#include <r_main.h>
#include <r_core.h>
#include <r_lib.h>

#define R2PM_GITHUB "https://github.com/"
#define R2PM_GITURL R2PM_GITHUB "radareorg/radare2-pm"
#define R2PM_INSTALL_R2 "\nR2PM_INSTALL_R2() {\n"
#define R2PM_INSTALL_QJS "\nR2PM_INSTALL_QJS() {\n"
#define R2PM_INSTALL_UNIX "\nR2PM_INSTALL() {\n"
#define R2PM_INSTALL_WINDOWS "\nR2PM_INSTALL_WINDOWS() {\n"
#define R2PM_BINSTALL "\nR2PM_BINSTALL() {\n"
#define R2PM_BINSTALL_WINDOWS "\nR2PM_BINSTALL_WINDOWS() {\n"
#define R2PM_BUNINSTALL "\nR2PM_BUNINSTALL() {\n"
#define R2PM_BUNINSTALL_WINDOWS "\nR2PM_BUNINSTALL_WINDOWS() {\n"
#define R2PM_UNINSTALL_R2 "\nR2PM_UNINSTALL_R2() {\n"
#define R2PM_VERSION_MAP "\nR2PM_VERSION_MAP"
#define R2PM_PKG_VERSION "\nR2PM_PKG_VERSION "
#define R2PM_TARBALL_STAMP ".r2pm-tarball"

#if defined(__ANDROID__)
#define R2PM_OS "android"
#elif TARGET_OS_IPHONE
#define R2PM_OS "ios"
#else
#define R2PM_OS R_SYS_OS
#endif

#if defined(__LP64__) || defined(_WIN64)
#define R2PM_BITS "64"
#else
#define R2PM_BITS "32"
#endif
#define R2PM_TRIPLET R2PM_OS "-" R_SYS_ARCH "-" R2PM_BITS

#ifndef R2PM_STALE_DAYS
#define R2PM_STALE_DAYS 14
#endif

static int r2pm_install(RList *targets, bool uninstall, bool clean, bool warn_stale, bool global, bool binary);

static const char *helpmsg =
	"Usage: r2pm [-flags] [pkgs...]\n"
	"Commands:\n"
	" -A                include unsupported packages in search results\n"
	" -a [repository]   add or -delete external repository\n"
	" -b                install only binary packages; fail if unavailable (requires -i)\n"
	" -c <pkgname>      clear cached sources for the given package (see -cp)\n"
	" -ci <pkgname>     clean named packages and install\n"
	" -cp               clean the user's home plugin directory\n"
	" -d,doc <pkgname>  show documentation and source for given package\n"
	" -e <pkgname>      edit using $EDITOR the given package script\n"
	" -f                force operation (requires -U, -i or -u)\n"
	" -gi <pkg>         global install (system-wide)\n"
	" -h                display this help message\n"
	" -H ([variable])   list all or selected r2pm environment variables\n"
	" -i <pkgname>      install/update package and its dependencies (see -c, -g)\n"
	" -I                information about the repository and installed packages\n"
	" -j                json output (requires -l, -s or -v)\n"
	" -l                list installed packages\n"
	" -q                be quiet (requires an action)\n"
	" -r <cmd ...args>  run command with R2PM_BINDIR in PATH (quote shell commands)\n"
	" -R <pkgname>      reload plugin (See R2PM_RELOAD code block package)\n"
	" -s [<keyword>]    search available packages in database matching a string\n"
	" -t <YYYY-MM-DD>   set the package checkout date (requires an action)\n"
	" -u <pkgname>      uninstall package (see -f to force uninstall)\n"
	" -uci <pkgname>    uninstall + clean + install\n"
	" -ui <pkgname>     uninstall + install\n"
	" -U                download/initialize or update database (-f for a clean clone)\n"
	" -UU               same as -U but upgrade all installed packages\n"
	" -V [filter]       browse, install and remove packages visually\n"
	" -v                show version\n";

typedef struct r_r2pm_t {
	bool add;
	bool all;
	bool binary;
	bool clean;
	bool doc;
	bool edit;
	bool envhelp;
	bool force;
	bool global;
	bool help;
	bool info;
	bool init;
	bool install;
	bool list;
	bool plugdir; // requires -c/clean
	bool quiet;
	bool json;
	bool run;
	bool search;
	bool reload;
	bool uninstall;
	bool upgrade;
	bool version;
	int rc;
	const char *time;
} R2Pm;

static int r2pm_missing_action(const char *option) {
	R_LOG_ERROR ("Option '%s' requires an action", option);
	return 1;
}

static int r2pm_missing_argument(const char *option, const char *what) {
	R_LOG_ERROR ("Option '%s' requires %s", option, what);
	return 1;
}

static const char *r2pm_modifier_option(const R2Pm *r2pm) {
	if (r2pm->all) {
		return "-A";
	}
	if (r2pm->json) {
		return "-j";
	}
	if (r2pm->quiet) {
		return "-q";
	}
	if (r2pm->force) {
		return "-f";
	}
	if (r2pm->global) {
		return "-g";
	}
	if (r2pm->time) {
		return "-t";
	}
	return NULL;
}

static int r2pm_check_arguments(R2Pm *r2pm, int argc, int ind, bool action) {
	if (r2pm->binary && r2pm->upgrade) {
		R_LOG_ERROR ("Option '-b' cannot be combined with '-UU'");
		return 1;
	}
	if (r2pm->binary && !r2pm->help && !r2pm->version && !r2pm->envhelp) {
		if (!r2pm->install) {
			return r2pm_missing_argument ("-b", "-i");
		}
	}
	if (!action && argc > 1) {
		const char *modifier = r2pm_modifier_option (r2pm);
		if (modifier) {
			return r2pm_missing_action (modifier);
		}
		r2pm->help = true;
		r2pm->rc = 1;
	}
	if (ind < argc) {
		return 0;
	}
	if (r2pm->run) {
		return r2pm_missing_argument ("-r", "a command to run");
	}
	if (r2pm->install) {
		return r2pm_missing_argument ("-i", "one or more packages");
	}
	if (r2pm->uninstall && !r2pm->install) {
		return r2pm_missing_argument ("-u", "one or more packages");
	}
	if (r2pm->doc) {
		return r2pm_missing_argument ("-d", "one or more packages");
	}
	if (r2pm->edit) {
		return r2pm_missing_argument ("-e", "one or more packages");
	}
	if (r2pm->reload) {
		return r2pm_missing_argument ("-R", "one or more packages");
	}
	if (r2pm->clean && !r2pm->plugdir && !r2pm->install && !r2pm->uninstall) {
		return r2pm_missing_argument ("-c", "one or more packages or -cp");
	}
	return 0;
}

static int git_pull(const char *dir, bool verbose, bool reset) {
	if (!r_file_is_directory (dir)) {
		R_LOG_ERROR ("Directory '%s' does not exist", dir);
		return -1;
	}
	char *edir = r_str_escape_sh (dir);
	if (!edir) {
		return -1;
	}
	if (reset) {
		char *s = r_str_newf ("cd \"%s\" && git clean -xdf && git reset --hard @~2 && git checkout", edir);
		R_UNUSED_RESULT (r_sandbox_system (s, 1));
		free (s);
	}
	const char *quiet = verbose? "": "--quiet";
#if R2__WINDOWS__
	char *s = r_str_newf ("cd /d \"%s\" && git pull %s && git diff", edir, quiet);
#else
	char *s = r_str_newf ("cd \"%s\" && git pull %s", edir, quiet);
#endif
	int rc = r_sandbox_system (s, 1);
	free (s);
	free (edir);
	return rc;
}

static int git_clone(const char *dir, const char *url) {
	char *git = r_file_path ("git");
	if (!git) {
		R_LOG_ERROR ("Cannot find `git` in $PATH");
		return 1;
	}
	free (git);
	char *eurl = r_str_escape_sh (url);
	char *edir = r_str_escape_sh (dir);
	if (!eurl || !edir) {
		free (eurl);
		free (edir);
		return -1;
	}
	char *cmd = r_str_newf ("git clone --depth=1 --recursive -c core.autocrlf=input \"%s\" \"%s\"", eurl, edir);
	R_LOG_INFO ("%s", cmd);
	int rc = r_sandbox_system (cmd, 1);
	free (cmd);
	free (eurl);
	free (edir);
	return rc;
}

static bool r2pm_add(R2Pm *r2pm, const char *repository) {
	R_LOG_INFO ("r2pm.add is not implemented");
	return false;
}

static char *r2pm_gitdir(void) {
	char *e = r_sys_getenv ("R2PM_GITDIR");
	if (R_STR_ISNOTEMPTY (e)) {
		return e;
	}
	free (e);
	return r_xdg_datadir ("r2pm/git");
}

static char *r2pm_dbdir(void) {
	char *e = r_sys_getenv ("R2PM_DBDIR");
	if (R_STR_ISNOTEMPTY (e)) {
		return e;
	}
	free (e);
	char *gitdir = r2pm_gitdir ();
	char *res = r_str_newf ("%s/radare2-pm/db", gitdir);
	free (gitdir);
	return res;
}

static char *r2pm_pkgdir(void) {
	return r_xdg_datadir ("r2pm/pkg");
}

typedef enum {
	TT_VALUE,
	TT_WORDLIST,
	TT_CODEBLOCK,
} R2pmTokenType;

static void r2pm_register(const char *pkg, bool g, bool binary, const char *version, const char *source) {
	char *pkgdir = r2pm_pkgdir ();
	r_sys_mkdirp (pkgdir);
	char *f = r_str_newf ("%s/%s", pkgdir, pkg);
	free (pkgdir);
	if (f) {
		RStrBuf *sb = r_strbuf_new ("");
		r_strbuf_appendf (sb, "Global: %s\n", r_str_bool (g));
		r_strbuf_appendf (sb, "Binary: %s\n", r_str_bool (binary));
		if (version) {
			r_strbuf_appendf (sb, "Version: %s\n", version);
		}
		if (source) {
			r_strbuf_appendf (sb, "Source: %s\n", source);
		}
		char *s = r_time_secs_tostring (r_time_today ());
		r_strbuf_appendf (sb, "InstallationDate: %s\n", s);
		free (s);
		char *ss = r_strbuf_drain (sb);
		r_file_dump (f, (const ut8 *)ss, strlen (ss), false);
		free (ss);
		free (f);
	}
}

static bool r2pm_is_binary(const char *pkg) {
	char *pkgdir = r2pm_pkgdir ();
	char *f = r_str_newf ("%s/%s", pkgdir, pkg);
	free (pkgdir);
	char *data = f? r_file_slurp (f, NULL): NULL;
	free (f);
	bool res = data && strstr (data, "\nBinary: true\n");
	free (data);
	return res;
}

static void r2pm_unregister(const char *pkg) {
	char *pkgdir = r2pm_pkgdir ();
	char *f = r_str_newf ("%s/%s", pkgdir, pkg);
	free (pkgdir);
	if (R_LIKELY (f)) {
		r_file_rm (f);
		free (f);
	}
}

static char *r2pm_pkgpath(const char *file) {
	char *dbdir = r2pm_dbdir ();
	char *path = r_str_newf ("%s/%s", dbdir, file);
	free (dbdir);
	if (r_file_exists (path)) {
		return path;
	}
	free (path);
	return NULL;
}

static char *r2pm_parse_block(const char *begin, const char *delimiter, size_t delimiter_length) {
	const char *line = begin;
	while (line) {
		const char *next = strchr (line, '\n');
		size_t length = next? (size_t)(next - line): strlen (line);
		if (length == delimiter_length && !strncmp (line, delimiter, length)) {
			const char *end = line > begin? line - 1: line;
			return r_str_ndup (begin, end - begin);
		}
		line = next? next + 1: NULL;
	}
	R_LOG_ERROR ("Cannot find end of block");
	return NULL;
}

static char *r2pm_parse(char *data, const char *token, R2pmTokenType type) {
	r_str_normalize_newlines (data);
	const char *begin = strstr (data, token);
	if (!begin) {
		return NULL;
	}
	begin += strlen (token);
	if (type == TT_CODEBLOCK) {
		return r2pm_parse_block (begin, "}", 1);
	}
	begin += strspn (begin, " \t");
	if (*begin == '=') {
		begin += 1 + strspn (begin + 1, " \t");
	}
	const char *end = strchr (begin, '\n');
	end = end? end: begin + strlen (begin);
	if (r_str_startswith (begin, "<<")) {
		const char *delimiter = begin + 2;
		delimiter += strspn (delimiter, " \t");
		const char *delimiter_end = end;
		while (delimiter_end > delimiter && IS_WHITESPACE (delimiter_end[-1])) {
			delimiter_end--;
		}
		size_t length = delimiter_end - delimiter;
		if (!length || strcspn (delimiter, " \t\r\n") != length) {
			R_LOG_ERROR ("Invalid heredoc delimiter");
			return NULL;
		}
		return r2pm_parse_block (*end? end + 1: end, delimiter, length);
	}
	if (type == TT_VALUE && *begin == '"') {
		begin++;
		if (begin == end) {
			return r2pm_parse_block (*end? end + 1: end, "\"", 1);
		}
		if (end > begin && end[-1] == '"') {
			end--;
		}
	}
	return r_str_ndup (begin, end - begin);
}

static char *r2pm_get(const char *file, const char *token, R2pmTokenType type) {
	char *dbdir = r2pm_dbdir ();
	char *path = r_str_newf ("%s/%s", dbdir, file);
	free (dbdir);
	char *data = r_file_slurp (path, NULL);
	free (path);
	char *res = data? r2pm_parse (data, token, type): NULL;
	free (data);
	return res;
}

static void striptrim(RList *list) {
	char *s;
	RListIter *iter, *iter2;
	r_list_foreach_safe (list, iter, iter2, s) {
		if (R_STR_ISEMPTY (s)) {
			r_list_delete (list, iter);
		}
	}
}

static void r2pm_set_global(bool global) {
	char *r2_plugdir = global? r_str_r2_prefix (R2_PLUGINS): r_xdg_datadir ("plugins");
	r_sys_setenv ("R2PM_PLUGDIR", r2_plugdir);
	free (r2_plugdir);

	if (global) {
		r_sys_setenv ("GLOBAL", "1");
		r_sys_setenv ("R2PM_GLOBAL", "1");
		char *sudo = r_sys_getenv ("SUDO");
		if (R_STR_ISEMPTY (sudo)) {
			free (sudo);
			sudo = strdup ("sudo");
		}
		r_sys_setenv ("R2PM_SUDO", sudo);
		r_sys_setenv ("SUDO", sudo);
		free (sudo);
	} else {
		r_sys_setenv ("GLOBAL", "0");
		r_sys_setenv ("R2PM_GLOBAL", "0");
		r_sys_setenv ("R2PM_SUDO", "");
		r_sys_setenv ("SUDO", "");
	}
}

static int r2pm_upgrade(const R2Pm *r2pm) {
	char *pkgdir = r2pm_pkgdir ();
	RList *files = pkgdir? r_sys_dir (pkgdir): NULL;
	if (!files) {
		free (pkgdir);
		R_LOG_INFO ("No packages to upgrade");
		return 0;
	}
	// groups: 0=user source, 1=global source, 2=user binary, 3=global binary
	RList *groups[4];
	int i;
	for (i = 0; i < 4; i++) {
		groups[i] = r_list_newf (free);
	}
	int rc = 0;
	RListIter *iter;
	const char *file;
	r_list_foreach (files, iter, file) {
		if (*file == '.') {
			continue;
		}
		char *path = r_file_new (pkgdir, file, NULL);
		char *data = r_file_is_regular (path)? r_file_slurp (path, NULL): NULL;
		free (path);
		if (!data) {
			continue;
		}
		bool global = r_str_startswith (data, "Global: true\n");
		bool binary = strstr (data, "\nBinary: true\n");
		free (data);
		int group = (binary? 2: 0) | (global? 1: 0);
		char *package = strdup (file);
		if (!package || !r_list_append (groups[group], package)) {
			free (package);
			rc = 1;
		}
	}
	r_list_free (files);
	free (pkgdir);
	char *sudo = r_sys_getenv ("SUDO");
	bool any = false;
	for (i = 0; i < 4; i++) {
		if (!r_list_empty (groups[i])) {
			bool global = i & 1;
			bool binary = i & 2;
			any = true;
			r_sys_setenv ("SUDO", sudo);
			r2pm_set_global (global);
			rc |= r2pm_install (groups[i], false, true, false, global, binary);
		}
		r_list_free (groups[i]);
	}
	r_sys_setenv ("SUDO", sudo);
	r2pm_set_global (r2pm->global);
	free (sudo);
	if (!any) {
		R_LOG_INFO ("No packages to upgrade");
	}
	return rc? 1: 0;
}

static bool download(const char *url, const char *outfile);
static bool unzip(const char *file, const char *dir);

// owner/repo of a github R2PM_GITURL, the only host with known archive urls
static char *r2pm_github_repo(void) {
	char *giturl = r_sys_getenv ("R2PM_GITURL");
	if (R_STR_ISEMPTY (giturl)) {
		free (giturl);
		giturl = strdup (R2PM_GITURL);
	}
	char *repo = NULL;
	if (r_str_startswith (giturl, R2PM_GITHUB)) {
		repo = strdup (giturl + strlen (R2PM_GITHUB));
		size_t len = strlen (repo);
		while (len > 0 && repo[len - 1] == '/') {
			repo[--len] = 0;
		}
		if (r_str_endswith (repo, ".git")) {
			repo[len - 4] = 0;
		}
	}
	free (giturl);
	return repo;
}

// latest commit of the default branch, NULL when the github api is unreachable
static char *r2pm_github_head(const char *repo, const char *gpath) {
	char *url = r_str_newf ("https://api.github.com/repos/%s/commits?per_page=1", repo);
	char *file = r_file_new (gpath, "radare2-pm.json", NULL);
	char *sha = NULL;
	if (download (url, file)) {
		char *data = r_file_slurp (file, NULL);
		RJson *json = data? r_json_parsedup (data): NULL;
		const RJson *commit = json? r_json_item (json, 0): NULL;
		const char *value = commit? r_json_get_str (commit, "sha"): NULL;
		if (value && strlen (value) == 40 && strspn (value, "0123456789abcdef") == 40) {
			sha = strdup (value);
		}
		r_json_free (json);
		free (data);
	}
	r_file_rm (file);
	free (file);
	free (url);
	return sha;
}

// fetches the database as a zip archive when git is not available
// the downloaded commit is stored to skip the download when nothing changed
static int r2pm_update_archive(const char *gpath, const char *pmpath) {
	char *repo = r2pm_github_repo ();
	if (!repo) {
		R_LOG_ERROR ("Cannot find `git` in $PATH and R2PM_GITURL is not a GitHub repository");
		return 1;
	}
	char *stamp = r_file_new (pmpath, ".r2pm-commit", NULL);
	char *sha = r2pm_github_head (repo, gpath);
	if (sha) {
		char *local = r_file_slurp (stamp, NULL);
		if (local) {
			r_str_trim (local);
		}
		const bool uptodate = local && !strcmp (local, sha);
		free (local);
		if (uptodate) {
			R_LOG_INFO ("The r2pm database is up to date (%s)", sha);
			free (sha);
			free (stamp);
			free (repo);
			return 0;
		}
	} else {
		R_LOG_WARN ("Cannot check the latest database commit, downloading it anyway");
	}
	char *zipurl = r_str_newf (R2PM_GITHUB "%s/archive/%s.zip", repo, sha? sha: "HEAD");
	char *zipfile = r_file_new (gpath, "radare2-pm.zip", NULL);
	char *tmpdir = r_file_new (gpath, "radare2-pm.tmp", NULL);
	r_file_rm_rf (tmpdir);
	r_sys_mkdirp (tmpdir);
	int rc = 1;
	if (download (zipurl, zipfile) && unzip (zipfile, tmpdir)) {
		// github archives contain a single <repo>-<ref> directory
		RList *files = r_sys_dir (tmpdir);
		RListIter *iter;
		const char *name;
		char *root = NULL;
		r_list_foreach (files, iter, name) {
			if (*name != '.') {
				root = r_file_new (tmpdir, name, NULL);
				break;
			}
		}
		r_list_free (files);
		if (root && r_file_is_directory (root)) {
			r_file_rm_rf (pmpath);
			if (r_file_move (root, pmpath)) {
				// an empty stamp marks the archive checkout and forces the next download
				r_file_dump (stamp, (const ut8 *)(sha? sha: ""), sha? strlen (sha): 0, false);
				rc = 0;
			} else {
				R_LOG_ERROR ("Cannot move %s into %s", root, pmpath);
			}
		} else {
			R_LOG_ERROR ("Unexpected contents in %s", zipurl);
		}
		free (root);
	} else {
		R_LOG_ERROR ("Cannot download the r2pm database from %s", zipurl);
	}
	r_file_rm (zipfile);
	r_file_rm_rf (tmpdir);
	free (tmpdir);
	free (zipfile);
	free (zipurl);
	free (sha);
	free (stamp);
	free (repo);
	return rc;
}

static int r2pm_update(bool force) {
	if (r_sys_getenv_asbool ("R2PM_OFFLINE")) {
		R_LOG_INFO ("Offline mode, skipping database update");
		return 0;
	}
	char *gpath = r2pm_gitdir ();
	if (!gpath) {
		R_LOG_ERROR ("Cannot find gitdir");
		return -1;
	}
	char *pmpath = r_str_newf ("%s/%s", gpath, "radare2-pm");
	r_sys_mkdirp (gpath);
	if (force) {
		r_file_rm_rf (pmpath);
	}
	char *git = r_file_path ("git");
	char *stamp = r_file_new (pmpath, ".r2pm-commit", NULL);
	// databases fetched as archives keep updating the same way
	const bool use_git = git && !r_file_exists (stamp);
	free (stamp);
	free (git);
	int rc = 0;
	if (!use_git) {
		rc = r2pm_update_archive (gpath, pmpath);
	} else if (r_file_is_directory (pmpath)) {
		R_LOG_INFO ("Running git pull on %s", pmpath);
		if (git_pull (pmpath, true, force) != 0) {
			R_LOG_ERROR ("git pull");
			rc = 1;
		}
	} else {
		char *giturl = r_sys_getenv ("R2PM_GITURL");
		if (R_STR_ISEMPTY (giturl)) {
			free (giturl);
			giturl = strdup (R2PM_GITURL);
		}
		rc = git_clone (pmpath, giturl);
		free (giturl);
	}
	free (gpath);
	free (pmpath);
	return rc;
}

static void r2pm_check_pull_age(void) {
	char *gpath = r2pm_gitdir ();
	if (!gpath) {
		return;
	}
	char *pmpath = r_str_newf ("%s/%s", gpath, "radare2-pm");
	free (gpath);
	if (!r_file_is_directory (pmpath)) {
		free (pmpath);
		return;
	}
	/* Get unix epoch of last commit */
	char *epmpath = r_str_escape_sh (pmpath);
	free (pmpath);
	if (!epmpath) {
		return;
	}
	char *out = r_sys_cmd_strf ("git -C \"%s\" log -1 --format=%%ct 2>/dev/null", epmpath);
	free (epmpath);
	if (!out) {
		return;
	}
	r_str_trim (out);
	if (!*out) {
		free (out);
		return;
	}
	long long commit_ts = atoll (out);
	free (out);
	if (commit_ts <= 0) {
		return;
	}
	time_t now = time (NULL);
	const long stale_seconds = (long)R2PM_STALE_DAYS * 24L * 3600L;
	if ((now - (time_t)commit_ts) > (time_t)stale_seconds) {
		R_LOG_WARN ("r2pm database seems older than %d days: Run 'r2pm -U' to update it", R2PM_STALE_DAYS);
	}
}

// Export the library path env var so child r2pm processes find r2 libs.
// On Android (Termux) the OS manages library resolution natively, and
// overriding LD_LIBRARY_PATH breaks child processes, so we skip it there.
static void r2pm_set_ldpath(const char *r2pm_libdir) {
#if defined(__ANDROID__)
	(void)r2pm_libdir;
#else
#if R2__WINDOWS__
	const char *ldpathvar = NULL;
#elif __HAIKU__
	const char *ldpathvar = "LIBRARY_PATH";
#elif __APPLE__
	const char *ldpathvar = "DYLD_LIBRARY_PATH";
#else
	const char *ldpathvar = "LD_LIBRARY_PATH";
#endif
	r_sys_setenv_sep (ldpathvar, r2pm_libdir, false);
	r_sys_setenv_sep (ldpathvar, R2_LIBDIR, false);
#endif
}

static void r2pm_set_build_flags(void) {
	char *r2_cflags = NULL;
	char *r2_ldflags = NULL;
	char *r2_libs = NULL;
	if (r_main_buildflags (&r2_cflags, &r2_ldflags, &r2_libs)) {
		if (r2_cflags) {
			r_sys_setenv ("R2_CFLAGS", r2_cflags);
		}
		if (r2_ldflags) {
			r_sys_setenv ("R2_LDFLAGS", r2_ldflags);
		}
		if (r2_libs) {
			r_sys_setenv ("R2_LIBS", r2_libs);
		}
	}
	free (r2_cflags);
	free (r2_ldflags);
	free (r2_libs);
}

// set python virtual environment when available
static void r2pm_set_pyvenv(R2Pm *r2pm) {
	char *r2_prefix = r_xdg_datadir ("prefix");
	if (!r2_prefix) {
		R_LOG_ERROR ("Cannot resolve xdg.datadir('prefix')");
		return;
	}
	// set PYTHOMHOME, VIRTUAL_ENV and PATH
	char *venv = r_file_new (r2_prefix, "venv", NULL);
	if (r_file_is_directory (venv)) {
		r_sys_setenv ("VIRTUAL_ENV", venv);
		// windows virtualenvs keep the binaries in Scripts, not in bin
		const char *venv_subdir = "bin";
#if R2__WINDOWS__
		venv_subdir = "Scripts";
#endif
		char *venv_bin = r_file_new (venv, venv_subdir, NULL);
		r_sys_setenv_sep ("PATH", venv_bin, false);
		free (venv_bin);
	}
	free (r2_prefix);
	free (venv);
}

static void r2pm_setenv(R2Pm *r2pm) {
	char *gmake = r_file_path ("gmake");
	if (gmake) {
		r_sys_setenv ("MAKE", gmake);
	} else {
		r_sys_setenv ("MAKE", "make");
	}
	free (gmake);
	r2pm_set_pyvenv (r2pm);

	r2pm_set_global (r2pm->global);

	if (r2pm->time) {
		// set R2PM_TIME env var
		r_sys_setenv ("R2PM_TIME", r2pm->time);
	}
	r_sys_setenv ("R2_LIBEXT", R_LIB_EXT);
	r_sys_setenv ("R2PM_OS", R2PM_OS);
	r_sys_setenv ("R2PM_ARCH", R_SYS_ARCH);
	r_sys_setenv ("R2PM_BITS", R2PM_BITS);
	r_sys_setenv ("R2PM_TRIPLET", R2PM_TRIPLET);

	char *gdir = r2pm_gitdir ();
	r_sys_setenv ("R2PM_GITDIR", gdir);
	free (gdir);

	char *gurl = r_sys_getenv ("R2PM_GITURL");
	if (R_STR_ISEMPTY (gurl)) {
		r_sys_setenv ("R2PM_GITURL", R2PM_GITURL);
	}
	free (gurl);

	char *dbdir = r2pm_dbdir ();
	r_sys_setenv ("R2PM_DBDIR", dbdir);
	free (dbdir);

	char *pd = r_sys_cmd_str ("radare2 -NN -H R2_USER_PLUGINS", NULL, NULL);
	if (pd) {
		if (R_STR_ISNOTEMPTY (pd)) {
			r_str_trim (pd);
			r_sys_setenv ("R2_USER_PLUGINS", pd);
			r_sys_mkdirp (pd);
		}
		R_FREE (pd);
	}

	char *r2_prefix = r_xdg_datadir ("prefix");
	if (!r2_prefix) {
		R_LOG_ERROR ("Cannot resolve xdg.datadir('prefix')");
		return;
	}
	r_sys_setenv ("R2PM_PREFIX", r2_prefix);

	char *pkgcfg = r_sys_getenv ("PKG_CONFIG_PATH");
	char *r2pm_pkgcfg = r_xdg_datadir ("prefix/lib/pkgconfig");
	if (R_STR_ISNOTEMPTY (pkgcfg)) {
		char *pcp = r_str_newf ("%s%s%s%s%s", r2pm_pkgcfg,
			R_SYS_ENVSEP, R2_PREFIX "/lib/pkgconfig",
			R_SYS_ENVSEP, pkgcfg);
		r_sys_setenv ("PKG_CONFIG_PATH", pcp);
		free (pcp);
	} else {
		char *pcp = r_str_newf ("%s%s%s", r2pm_pkgcfg,
			R_SYS_ENVSEP, R2_PREFIX "/lib/pkgconfig");
		r_sys_setenv ("PKG_CONFIG_PATH", pcp);
		free (pcp);
	}
	free (r2pm_pkgcfg);
	free (pkgcfg);

	char *r2pm_bindir = r_str_newf ("%s/bin", r2_prefix);
	r_sys_mkdirp (r2pm_bindir);
	r_sys_setenv ("R2PM_BINDIR", r2pm_bindir);
	if (r2pm->install && !r2pm->quiet) {
		char *path = r_sys_getenv ("PATH");
		if (!r_str_cmp_list (path, r2pm_bindir, R_SYS_ENVSEP[0])) {
#if R2__WINDOWS__
			R_LOG_HINT ("Add r2pm programs to PATH: set \"PATH=%%PATH%%;%s\"", r2pm_bindir);
#else
			R_LOG_HINT ("Add r2pm programs to PATH: export PATH=\"$PATH:$(r2pm -H R2PM_BINDIR)\"");
#endif
		}
		free (path);
	}
	r_sys_setenv_sep ("PATH", r2pm_bindir, false);
	r_sys_setenv_sep ("PATH", R2_BINDIR, false);
	free (r2pm_bindir);

	char *mandir = r_str_newf ("%s/man", r2_prefix);
	r_sys_setenv ("R2PM_MANDIR", mandir);
	free (mandir);

	char *docdir = r_str_newf ("%s/doc", r2_prefix);
	r_sys_setenv ("R2PM_DOCDIR", docdir);
	free (docdir);

	char *r2pm_libdir = r_str_newf ("%s/lib", r2_prefix);
	r_sys_setenv ("R2PM_LIBDIR", r2pm_libdir);
	r2pm_set_ldpath (r2pm_libdir);
	r2pm_set_build_flags ();
	free (r2pm_libdir);

	char *incdir = r_str_newf ("%s/include", r2_prefix);
	r_sys_setenv ("R2PM_INCDIR", incdir);
	free (incdir);

	free (r2_prefix);
	static const char *python_bins[] = {
		"python3",
		"python2",
		"python",
		NULL
	};
	const char *bin = python_bins[0];
	char *bin_path = NULL;
	int i;
	char *env_python = r_sys_getenv ("PYTHON");
	if (R_STR_ISNOTEMPTY (env_python)) {
		free (env_python);
		return;
	}

	for (i = 0; python_bins[i]; i++) {
		bin = python_bins[i];
		bin_path = r_file_path (bin);
		if (bin_path) {
			break;
		}
	}

	if (bin_path) {
		r_sys_setenv ("PYTHON", bin_path);
	}
	free (bin_path);
}

static int r2pm_doc_pkg(const char *pkg) {
	char *docstr = r2pm_get (pkg, "\nR2PM_DOC", TT_VALUE);
	if (docstr) {
		printf ("%s\n", docstr);
		free (docstr);
		return 0;
	}
	// R_LOG_ERROR ("Cannot find documentation for '%s'", pkg);
	char *dbdir = r2pm_dbdir ();
	char *pkgfile = r_str_newf ("%s/%s", dbdir, pkg);
	int rc = 0;
	char *script = r_file_slurp (pkgfile, NULL);
	if (script) {
		printf ("%s\n", script);
		free (script);
	} else {
		R_LOG_ERROR ("Cannot find package: %s", pkg);
		rc = 1;
	}
	free (pkgfile);
	free (dbdir);
	return rc;
}

static int r2pm_clean_pkg(const char *pkg) {
	R_LOG_INFO ("Cleaning %s", pkg);
	// TODO. make clean/mrproper instead maybe better?
	char *srcdir = r2pm_gitdir ();
	if (R_STR_ISNOTEMPTY (srcdir)) {
		char *d = r_file_new (srcdir, pkg, NULL);
		if (d && r_file_is_directory (d)) {
			r_file_rm_rf (d);
		}
		free (d);
	}
	free (srcdir);
	return 0;
}

static bool r2pm_have_builddir(const char *pkg) {
	char *url = r2pm_get (pkg, "\nR2PM_TGZ", TT_VALUE);
	if (!url) {
		url = r2pm_get (pkg, "\nR2PM_GIT", TT_VALUE);
	}
	if (url) {
		free (url);
		return true;
	}
	return false;
}

static char *r2pm_source_dir(const char *srcdir, const char *pkg) {
	char *pkgdir = r_file_new (srcdir, pkg, NULL);
	char *dirname = r2pm_get (pkg, "\nR2PM_DIR ", TT_VALUE);
	if (dirname) {
		char *dir = r_file_new (pkgdir, dirname, NULL);
		free (pkgdir);
		pkgdir = dir;
	}
	free (dirname);
	return pkgdir;
}

// cmd /c drops the first and last quote of a line that starts with one, the extra pair keeps the inner ones
static int r2pm_system(const char *cmd) {
#if R2__WINDOWS__
	char *s = r_str_newf ("\"%s\"", cmd);
	int rc = r_sys_cmd (s);
	free (s);
	return rc;
#else
	return r_sys_cmd (cmd);
#endif
}

static int r2pm_run(int argc, const char **argv) {
	if (argc < 1) {
		return 1;
	}
	if (argc == 1 && !r_file_exists (argv[0])) {
		return r2pm_system (argv[0]);
	}
#if R2__WINDOWS__
	if (!r_sandbox_check (R_SANDBOX_GRAIN_EXEC)) {
		return 1;
	}
	char *cmd = r_str_format_msvc_argv (argc, argv);
	if (!cmd) {
		return 1;
	}
	LPTSTR cmdline = r_sys_conv_utf8_to_win (cmd);
	free (cmd);
	if (!cmdline) {
		return 1;
	}
	STARTUPINFO si = {0};
	PROCESS_INFORMATION pi = {0};
	si.cb = sizeof (si);
	BOOL created = CreateProcess (NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
	free (cmdline);
	if (!created) {
		r_sys_perror ("CreateProcess");
		return 1;
	}
	DWORD status = 1;
	if (WaitForSingleObject (pi.hProcess, INFINITE) == WAIT_OBJECT_0) {
		GetExitCodeProcess (pi.hProcess, &status);
	}
	CloseHandle (pi.hThread);
	CloseHandle (pi.hProcess);
	return (int)status;
#else
	RStrBuf *sb = r_strbuf_new ("");
	int i;
	for (i = 0; i < argc; i++) {
		char *arg = r_str_escape_sh (argv[i]);
		if (!arg || !r_strbuf_appendf (sb, "%s\"%s\"", i? " ": "", arg)) {
			free (arg);
			r_strbuf_free (sb);
			return 1;
		}
		free (arg);
	}
	char *cmd = r_strbuf_drain (sb);
	if (!cmd) {
		return 1;
	}
	int res = r2pm_system (cmd);
	free (cmd);
	return res;
#endif
}

static int r2pm_run_r2script(const char *script, const char *dir) {
	char *scriptfile = NULL;
	int fd = r_file_mkstemp ("r2pm", &scriptfile);
	if (fd == -1) {
		R_LOG_ERROR ("Cannot create temporary r2 script");
		return 1;
	}
	size_t script_len = strlen (script);
	bool written = script_len <= INT_MAX
		&& r_sandbox_write (fd, (const ut8 *)script, (int)script_len) == (int)script_len;
	r_sandbox_close (fd);
	if (!written) {
		R_LOG_ERROR ("Cannot write temporary r2 script");
		r_file_rm (scriptfile);
		free (scriptfile);
		return 1;
	}
	char *r2 = r_file_path ("radare2");
	char *er2 = r2? r_str_escape_sh (r2): NULL;
	char *escript = r_str_escape_sh (scriptfile);
	char *cwd = dir? r_sys_getdir (): NULL;
	bool changed_dir = !dir || (cwd && r_sys_chdir (dir));
	int res = 1;
	if (!changed_dir) {
		R_LOG_ERROR ("Cannot enter directory: %s", dir);
	} else if (er2 && escript) {
		char *cmd = r_str_newf ("\"%s\" -NNQ -i \"%s\" --", er2, escript);
		res = r2pm_system (cmd);
		free (cmd);
	} else {
		R_LOG_ERROR ("Cannot find radare2 in PATH");
	}
	if (cwd && !r_sys_chdir (cwd)) {
		R_LOG_WARN ("Cannot restore directory: %s", cwd);
	}
	r_file_rm (scriptfile);
	free (cwd);
	free (escript);
	free (er2);
	free (r2);
	free (scriptfile);
	return res;
}

#if R2__WINDOWS__
// runs a cmd script from a temporary .bat file so set variables survive across lines
// hooks must check failures themselves with `|| exit /b 1`
static int r2pm_run_batch_script(const char *script, const char *dir) {
	char *scriptfile = r_file_temp_ex ("r2pm", ".bat");
	if (!scriptfile) {
		R_LOG_ERROR ("Cannot create temporary batch script");
		return 1;
	}
	r_str_replace_ch (scriptfile, '/', '\\', true);
	// cmd.exe only parses crlf terminated batch files reliably
	char *content = r_str_newf ("@echo off\n%s\n", script);
	content = content? r_str_replace (content, "\n", "\r\n", true): NULL;
	bool written = content && r_file_dump (scriptfile, (const ut8 *)content, strlen (content), false);
	free (content);
	int res = 1;
	if (written) {
		char *epath = r_str_escape_sh (scriptfile);
		char *edir = dir? r_str_escape_sh (dir): NULL;
		if (epath && (!dir || edir)) {
			char *s = edir
				? r_str_newf ("cd /d \"%s\" && \"%s\"", edir, epath)
				: r_str_newf ("\"%s\"", epath);
			res = s? r_sandbox_system (s, 1): 1;
			free (s);
		}
		free (edir);
		free (epath);
	} else {
		R_LOG_ERROR ("Cannot write temporary batch script");
	}
	r_file_rm (scriptfile);
	free (scriptfile);
	return res;
}
#endif

// runs R2PM_BINSTALL/R2PM_BUNINSTALL blocks without a source checkout, takes ownership of script
static int r2pm_run_binary_script(char *script) {
#if R2__WINDOWS__
	int res = r2pm_run_batch_script (script, NULL);
	free (script);
	return res;
#else
	char *s = r_str_newf ("set -e\nR2PM_FAIL(){\n  echo \"$@\" >&2\n  exit 1\n}\n%s", script);
	free (script);
	int res = s? r_sandbox_system (s, 1): 1;
	free (s);
	return res;
#endif
}

// looks copypaste with r2pm_install_pkg ()
static int r2pm_uninstall_pkg(const char *pkg, bool global) {
	R_LOG_INFO ("Uninstalling %s", pkg);
	if (r2pm_is_binary (pkg)) {
#if R2__WINDOWS__
		char *bscript = r2pm_get (pkg, R2PM_BUNINSTALL_WINDOWS, TT_CODEBLOCK);
#else
		char *bscript = r2pm_get (pkg, R2PM_BUNINSTALL, TT_CODEBLOCK);
#endif
		if (R_STR_ISNOTEMPTY (bscript)) {
			int res = r2pm_run_binary_script (bscript);
			if (res == 0) {
				r2pm_unregister (pkg);
			}
			return res;
		}
		free (bscript);
	}
	char *srcdir = r2pm_gitdir ();
	char *pkgdir = r2pm_source_dir (srcdir, pkg);
	if (!r2pm_have_builddir (pkg) || !r_file_is_directory (pkgdir)) {
		R_FREE (pkgdir);
	}
	char *r2script = r2pm_get (pkg, R2PM_UNINSTALL_R2, TT_CODEBLOCK);
	if (r2script) {
		int res = r2pm_run_r2script (r2script, pkgdir);
		if (res == 0) {
			r2pm_unregister (pkg);
		}
		free (pkgdir);
		free (r2script);
		free (srcdir);
		return res;
	}
#if R2__WINDOWS__
	char *script = r2pm_get (pkg, "\nR2PM_UNINSTALL_WINDOWS() {\n", TT_CODEBLOCK);
	if (!script) {
		R_LOG_ERROR ("This package does not have R2PM_UNINSTALL_WINDOWS instructions");
		free (pkgdir);
		free (srcdir);
		return 1;
	}
	int res = r2pm_run_batch_script (script, pkgdir);
#else
	char *script = r2pm_get (pkg, "\nR2PM_UNINSTALL() {\n", TT_CODEBLOCK);
	if (!script) {
		R_LOG_ERROR ("Cannot find the R2PM_UNINSTALL() {} script block for '%s'", pkg);
		free (pkgdir);
		free (srcdir);
		return 1;
	}
	char *epkgdir = pkgdir? r_str_escape_sh (pkgdir): NULL;
	char *s = epkgdir
		? r_str_newf ("cd \"%s\" || exit 1\nexport MAKE=make\nR2PM_FAIL(){\n  echo $@\n}\n%s", epkgdir, script)
		: r_str_newf ("export MAKE=make\nR2PM_FAIL(){\n  echo $@\n}\n%s", script);
	free (epkgdir);
	int res = r_sandbox_system (s, 1);
	free (s);
#endif
	if (res == 0) {
		r2pm_unregister (pkg);
	}
	free (pkgdir);
	free (script);
	free (srcdir);
	return res;
}

static bool download(const char *url, const char *outfile) {
	char *eurl = r_str_escape_sh (url);
	char *eout = r_str_escape_sh (outfile);
	if (!eurl || !eout) {
		free (eurl);
		free (eout);
		return false;
	}
	char *tool = r_file_path ("curl");
	int res = 1;
	R_LOG_INFO ("download: %s into %s", url, outfile);
	if (tool) {
		res = r_sys_cmdf ("curl -sfL -o \"%s\" \"%s\"", eout, eurl);
		free (tool);
		free (eurl);
		free (eout);
		return res == 0;
	}
	tool = r_file_path ("wget");
	if (tool) {
		res = r_sys_cmdf ("wget -qO \"%s\" \"%s\"", eout, eurl);
		free (tool);
		free (eurl);
		free (eout);
		return res == 0;
	}
	free (eurl);
	free (eout);
#if R2__WINDOWS__
	// curl.exe ships since windows 10 1803, older systems only have powershell
	char *psurl = r_str_replace_all (strdup (url), "'", "''");
	char *psout = r_str_replace_all (strdup (outfile), "'", "''");
	res = r_sys_cmdf ("powershell -NoProfile -Command \"$ProgressPreference='SilentlyContinue';"
		"[Net.ServicePointManager]::SecurityProtocol='Tls12';"
		"Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile '%s'\"", psurl, psout);
	free (psurl);
	free (psout);
	return res == 0;
#else
	R_LOG_ERROR ("Please install `curl` or `wget`");
	return false;
#endif
}

static bool unzip(const char *file, const char *dir) {
	char *efile = r_str_escape_sh (file);
	char *edir = r_str_escape_sh (dir);
	if (!efile || !edir) {
		free (efile);
		free (edir);
		return false;
	}
	bool res = false;
	if (r_str_endswith (file, ".tgz") || r_str_endswith (file, ".tar.gz")) {
		res = 0 == r_sys_cmdf ("tar -xzvf \"%s\" -C \"%s\"", efile, edir);
	} else if (r_str_endswith (file, ".zip")) {
#if R2__WINDOWS__
		/* windows ships bsdtar and powershell, but not unzip */
		res = 0 == r_sys_cmdf ("tar -xf \"%s\" -C \"%s\"", efile, edir);
		if (!res) {
			res = 0 == r_sys_cmdf ("powershell -NoProfile -Command \"Expand-Archive -Force -LiteralPath '%s' -DestinationPath '%s'\"", efile, edir);
		}
#else
		res = 0 == r_sys_cmdf ("unzip \"%s\" -d \"%s\"", efile, edir);
		if (!res) {
			char *unzipbin = r_file_path ("unzip");
			if (!unzipbin) {
				/* bsdtar/libarchive reads zip too */
				res = 0 == r_sys_cmdf ("tar -xf \"%s\" -C \"%s\"", efile, edir);
			}
			free (unzipbin);
		}
#endif
	}
	free (efile);
	free (edir);
	return res;
}

// Identifies the tarball release that a versioned recipe extracts
static char *r2pm_tarball_id(const char *pkg) {
	char *git = r2pm_get (pkg, "\nR2PM_GIT ", TT_VALUE);
	char *url = git? NULL: r2pm_get (pkg, "\nR2PM_TGZ", TT_VALUE);
	char *version = url? r2pm_get (pkg, R2PM_PKG_VERSION, TT_VALUE): NULL;
	char *id = version? r_str_newf ("%s %s", version, url): NULL;
	free (version);
	free (url);
	free (git);
	return id;
}

static bool r2pm_tarball_is_stale(const char *pkg, const char *srcdir) {
	char *id = r_file_is_directory (srcdir)? r2pm_tarball_id (pkg): NULL;
	if (!id) {
		return false;
	}
	char *path = r_file_new (srcdir, R2PM_TARBALL_STAMP, NULL);
	char *stamp = r_file_slurp (path, NULL);
	const bool stale = !stamp || strcmp (stamp, id);
	free (stamp);
	free (path);
	free (id);
	return stale;
}

static void r2pm_tarball_stamp(const char *pkg, const char *srcdir) {
	char *id = r2pm_tarball_id (pkg);
	if (id) {
		char *path = r_file_new (srcdir, R2PM_TARBALL_STAMP, NULL);
		if (!r_file_dump (path, (const ut8 *)id, strlen (id), false)) {
			R_LOG_WARN ("Cannot write %s", path);
		}
		free (path);
		free (id);
	}
}

static int r2pm_clone(const char *pkg) {
	char *pkgdir = r2pm_gitdir ();
	char *srcdir = r_file_new (pkgdir, pkg, NULL);
	free (pkgdir);

#if R2__WINDOWS__
	char *script = r2pm_get (pkg, R2PM_INSTALL_WINDOWS, TT_CODEBLOCK);
	if (!script) {
		script = r2pm_get (pkg, R2PM_INSTALL_R2, TT_CODEBLOCK);
		if (!script) {
			R_LOG_ERROR ("This package does not have R2PM_INSTALL_WINDOWS or R2PM_INSTALL_R2 instructions");
			free (srcdir);
			return 1;
		}
	}
	free (script);
#endif

	bool offline = r_sys_getenv_asbool ("R2PM_OFFLINE");
	const bool stale = r2pm_tarball_is_stale (pkg, srcdir);
	if (offline) {
		if (stale) {
			R_LOG_ERROR ("Cached source for %s does not match its recipe", pkg);
		}
		free (srcdir);
		return stale? 1: 0;
	}
	if (stale) {
		r2pm_clean_pkg (pkg);
	}
	bool git_source = false;
	if (r_file_is_directory (srcdir)) {
		// tarball packages are extracted without .git and have nothing to pull
		char *gitmeta = r_file_new (srcdir, ".git", NULL);
		git_source = r_file_exists (gitmeta) || r_file_is_directory (gitmeta);
		free (gitmeta);
		if (git_source && git_pull (srcdir, true, false)) {
			R_LOG_ERROR ("Cannot update %s", srcdir);
			free (srcdir);
			return 1;
		}
	} else {
		char *url_list = r2pm_get (pkg, "\nR2PM_GIT ", TT_WORDLIST);
		if (url_list) {
			r_str_replace_ch (url_list, ',', ' ', true);
			int url_ct, i;
			char **urls = r_str_argv (url_list, &url_ct);
			bool cloned = false;
			for (i = 0; i < url_ct && !cloned; i++) {
				cloned = !git_clone (srcdir, urls[i]);
			}
			git_source = true;
			r_str_argv_free (urls);
			free (url_list);
			if (!cloned) {
				R_LOG_ERROR ("Cannot clone any of the R2PM_GIT repositories for %s", pkg);
				free (srcdir);
				return 1;
			}
		} else {
			char *url = r2pm_get (pkg, "\nR2PM_TGZ", TT_VALUE);
			if (!url) {
				R_LOG_INFO ("Nothing to pull");
				free (srcdir);
				return 0;
			}
			const char *filename = r_file_basename (url);
			char *outfile = r_str_newf ("%s/%s", srcdir, filename);
			r_sys_mkdirp (srcdir);
			if (download (url, outfile)) {
				if (unzip (outfile, srcdir)) {
					R_LOG_INFO ("download and unzip works!");
					r2pm_tarball_stamp (pkg, srcdir);
					free (srcdir);
					free (url);
					return 0;
				} else {
					R_LOG_ERROR ("unzip has failed");
				}
			} else {
				R_LOG_ERROR ("download has failed");
			}
			free (srcdir);
			free (url);
			return 1;
		}
	}
	free (srcdir);
	char *r2pm_time = r_sys_getenv ("R2PM_TIME");
	if (r2pm_time) {
		if (git_source) {
			char *gitdir = r2pm_gitdir ();
			char *egitdir = r_str_escape_sh (gitdir);
			char *epkg = r_str_escape_sh (pkg);
			char *etime = r_str_escape_sh (r2pm_time);
			free (gitdir);
			R_LOG_INFO ("Going back to %s", r2pm_time);
			int rc = (egitdir && epkg && etime)
				? r_sys_cmdf ("cd \"%s/%s\" && git reset --hard && git pull --tags && git reset --hard \"%s\"",
					egitdir, epkg, etime)
				: -1;
			free (egitdir);
			free (epkg);
			free (etime);
			if (rc != 0) {
				R_LOG_ERROR ("Unable to travel back in time");
				free (r2pm_time);
				return 1;
			}
		} else {
			R_LOG_WARN ("Cannot go back in time with tarball packages");
		}
		free (r2pm_time);
	}
	return 0;
}

static bool r2pm_check(const char *program) {
	char *s = r_file_path (program);
	bool found = s != NULL;
	free (s);
	return found;
}

static char *r2pm_binary_version(char *data, const char *pkg, const char *r2_version) {
	if (!strstr (data, R2PM_VERSION_MAP)) {
		return strdup (r2_version);
	}
	char *mapping = r2pm_parse (data, R2PM_VERSION_MAP, TT_VALUE);
	if (!mapping) {
		return NULL;
	}
	char *selected = NULL;
	char *save = NULL;
	char *pair;
	for (pair = r_str_tok_r (mapping, " \t\r\n", &save); pair; pair = r_str_tok_r (NULL, " \t\r\n", &save)) {
		char *package_version = strchr (pair, ':');
		if (!package_version || package_version == pair || !package_version[1] || strchr (package_version + 1, ':')) {
			R_LOG_ERROR ("Invalid R2PM_VERSION_MAP entry for '%s': expected r2-version:package-version", pkg);
			break;
		}
		*package_version++ = 0;
		if (!strcmp (pair, r2_version)) {
			selected = strdup (package_version);
			break;
		}
	}
	if (!pair) {
		R_LOG_ERROR ("No binary release for '%s' matching radare2 %s in R2PM_VERSION_MAP", pkg, r2_version);
	}
	free (mapping);
	return selected;
}

static int r2pm_install_binary_pkg(const char *pkg, bool global) {
	char *path = r2pm_pkgpath (pkg);
	char *data = path? r_file_slurp (path, NULL): NULL;
	free (path);
#if R2__WINDOWS__
	char *script = data? r2pm_parse (data, R2PM_BINSTALL_WINDOWS, TT_CODEBLOCK): NULL;
#else
	char *script = data? r2pm_parse (data, R2PM_BINSTALL, TT_CODEBLOCK): NULL;
#endif
	if (R_STR_ISEMPTY (script)) {
		R_LOG_ERROR ("No binary package for '%s' on " R2PM_TRIPLET "; re-run without -b", pkg);
		free (script);
		free (data);
		return 1;
	}
	char *version = r_sys_getenv ("R2PM_VERSION");
	if (R_STR_ISEMPTY (version)) {
		char *r2_version = r_sys_getenv ("R2V");
		char *package_version = r2pm_binary_version (data, pkg, r2_version);
		free (r2_version);
		if (!package_version) {
			free (version);
			free (script);
			free (data);
			return 1;
		}
		r_sys_setenv ("R2PM_VERSION", package_version);
		free (package_version);
	}
	// Only recipes with explicit release information can certify a package version.
	char *installed_version = strstr (data, R2PM_VERSION_MAP)? r_sys_getenv ("R2PM_VERSION"): NULL;
	free (data);
	int res = r2pm_run_binary_script (script);
	r_sys_setenv ("R2PM_VERSION", version);
	free (version);
	if (res) {
		R_LOG_ERROR ("Binary install failed for '%s'; re-run without -b to build from source", pkg);
	} else {
		r2pm_register (pkg, global, true, installed_version, NULL);
	}
	free (installed_version);
	return res? 1: 0;
}

typedef struct r2pm_install_frame_t {
	const char *package;
	const struct r2pm_install_frame_t *parent;
} R2PmInstallFrame;

static int r2pm_install_pkg(const char *pkg, bool global, bool binary, const R2PmInstallFrame *parent);

static bool r2pm_version_parse(const char *str, ut32 version[3]) {
	if (R_STR_ISEMPTY (str)) {
		return false;
	}
	const char *p = str + (*str == 'v');
	size_t i;
	for (i = 0; i < 3; i++) {
		if (*p < '0' || *p > '9') {
			return false;
		}
		ut64 value = 0;
		do {
			value = value * 10 + (*p++ - '0');
			if (value > UT32_MAX) {
				return false;
			}
		} while (*p >= '0' && *p <= '9');
		version[i] = value;
		if (!*p) {
			return true;
		}
		if (*p++ != '.') {
			return false;
		}
	}
	return false;
}

static bool r2pm_date_valid(const char *date) {
	if (!date || strlen (date) != 10 || date[4] != '-' || date[7] != '-'
			|| strspn (date, "0123456789") != 4
			|| strspn (date + 5, "0123456789") != 2
			|| strspn (date + 8, "0123456789") != 2) {
		return false;
	}
	const int year = atoi (date);
	const int month = atoi (date + 5);
	const int day = atoi (date + 8);
	static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	const bool leap = !(year % 4) && (year % 100 || !(year % 400));
	return year && month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1] + (month == 2 && leap);
}

static const char *r2pm_source_date(const char *source) {
	const char *space = source? strchr (source, ' '): NULL;
	return space? space + 1: NULL;
}

static char *r2pm_source_stamp(const char *pkg) {
	char *gitdir = r2pm_gitdir ();
	char *dir = r_file_new (gitdir, pkg, NULL);
	free (gitdir);
	char *gitmeta = r_file_new (dir, ".git", NULL);
	const bool git = r_file_is_directory (gitmeta) || r_file_is_regular (gitmeta);
	free (gitmeta);
	char *escaped = git? r_str_escape_sh (dir): NULL;
	free (dir);
	char *source = escaped? r_sys_cmd_strf ("git -C \"%s\" log -1 --format=\"%%H %%cs\" --", escaped): NULL;
	free (escaped);
	if (source) {
		r_str_trim (source);
		const char *date = r2pm_source_date (source);
		const size_t length = date? date - source - 1: 0;
		if ((length == 40 || length == 64) && strspn (source, "0123456789abcdef") == length && r2pm_date_valid (date)) {
			return source;
		}
	}
	free (source);
	return NULL;
}

static void r2pm_register_source(const char *pkg, bool global) {
	char *version = r2pm_get (pkg, R2PM_PKG_VERSION, TT_VALUE);
	ut32 parsed[3] = {0};
	char *source = r2pm_source_stamp (pkg);
	r2pm_register (pkg, global, false, r2pm_version_parse (version, parsed)? version: NULL, source);
	free (source);
	free (version);
}

typedef struct {
	char op;
	bool equal;
	bool date;
	bool latest;
	const char *value;
	ut32 version[3];
} R2PmRequirement;

static bool r2pm_requirement_parse(R2PmRequirement *req, const char *op) {
	req->op = *op++;
	req->equal = req->op == '=' || *op == '=';
	req->value = op + (req->op != '=' && *op == '=');
	req->latest = !strcmp (req->value, "latest");
	req->date = r2pm_date_valid (req->value);
	return req->latest? req->op == '=': req->date || r2pm_version_parse (req->value, req->version);
}

static bool r2pm_order_matches(const R2PmRequirement *req, int cmp) {
	if (!cmp) {
		return req->equal;
	}
	return (req->op == '<' && cmp < 0) || (req->op == '>' && cmp > 0);
}

static bool r2pm_requirement_matches(const R2PmRequirement *req, const char *value) {
	if (req->date) {
		return r2pm_date_valid (value) && r2pm_order_matches (req, strcmp (value, req->value));
	}
	ut32 version[3] = {0};
	if (!r2pm_version_parse (value, version)) {
		return false;
	}
	size_t i;
	for (i = 0; i < R_ARRAY_SIZE (version); i++) {
		if (version[i] != req->version[i]) {
			return r2pm_order_matches (req, version[i] < req->version[i]? -1: 1);
		}
	}
	return req->equal;
}

static bool r2pm_install_dep(const char *spec, const char *pkgdir, bool global, const R2PmInstallFrame *frame) {
	const char *op = strpbrk (spec, "=<>");
	R2PmRequirement req = {0};
	if (op && (op == spec || !r2pm_requirement_parse (&req, op))) {
		R_LOG_ERROR ("Invalid dependency '%s' in %s", spec, frame->package);
		return false;
	}
	char *name = op? r_str_ndup (spec, op - spec): NULL;
	if (op && !name) {
		return false;
	}
	const char *dep = name? name: spec;
	char *path = r_file_new (pkgdir, dep, NULL);
	bool reuse = !op && r_file_exists (path);
	char *installed = NULL;
	char *candidate = NULL;
	char *record = op? r_file_slurp (path, NULL): NULL;
	free (path);
	if (record && (!global || r_str_startswith (record, "Global: true\n"))) {
		installed = r2pm_parse (record, (req.date || req.latest)? "\nSource: ": "\nVersion: ", TT_VALUE);
		reuse = !req.latest && r2pm_requirement_matches (&req, req.date? r2pm_source_date (installed): installed);
	}
	free (record);
	bool ok = reuse;
	if (reuse) {
		goto beach;
	}
	if (op && !req.date && !req.latest) {
		candidate = r2pm_get (dep, R2PM_PKG_VERSION, TT_VALUE);
		if (!r2pm_requirement_matches (&req, candidate)) {
			goto incompatible;
		}
	}
	const R2PmInstallFrame *ancestor;
	for (ancestor = frame; ancestor; ancestor = ancestor->parent) {
		if (!strcmp (ancestor->package, dep)) {
			R_LOG_ERROR ("Dependency cycle through '%s'", dep);
			goto beach;
		}
	}
	if (r2pm_clone (dep) != 0) {
		goto failed;
	}
	if (req.latest || req.date) {
		candidate = r2pm_source_stamp (dep);
		if (req.latest) {
			if (!candidate) {
				goto incompatible;
			}
			ok = installed && !strcmp (candidate, installed);
			if (ok) {
				goto beach;
			}
		} else if (!r2pm_requirement_matches (&req, r2pm_source_date (candidate))) {
			goto incompatible;
		}
	}
	if (r2pm_install_pkg (dep, global, false, frame) != 0) {
		goto failed;
	}
	ok = true;
	goto beach;

failed:
	R_LOG_ERROR ("Cannot install %s, required by %s", spec, frame->package);
	goto beach;

incompatible:
	R_LOG_ERROR ("Cannot satisfy %s, required by %s (installed: %s, available: %s)",
		spec, frame->package, installed? installed: "unknown", candidate? candidate: "unknown");
beach:
	free (candidate);
	free (installed);
	free (name);
	return ok;
}

static int r2pm_install_pkg(const char *pkg, bool global, bool binary, const R2PmInstallFrame *parent) {
	R_LOG_INFO ("Starting install for %s", pkg);
	char *needs = binary? NULL: r2pm_get (pkg, "\nR2PM_NEEDS ", TT_VALUE);
	if (needs) {
		bool error = false;
		char *dep;
		RListIter *iter;
		RList *l = r_str_split_list (needs, " ", 0);
		r_list_foreach (l, iter, dep) {
			if (!r2pm_check (dep)) {
				R_LOG_ERROR ("R2PM_NEEDS: Cannot find %s in PATH", dep);
				error = true;
			} else {
				R_LOG_INFO ("R2PM_NEEDS: Found %s in PATH", dep);
			}
		}
		r_list_free (l);
		free (needs);
		if (error) {
			if (r2pm_check ("apt") && r_file_is_directory ("/system/bin")) {
				RCons *cons = r_cons_singleton ();
				if (r_cons_yesno (cons, 'y', "Install system dependencies (Y/n)")) {
					const char cmd[] = "apt install build-essential ninja git make patch python wget binutils";
					R_LOG_INFO ("Running %s", cmd);
					if (r_sys_cmd (cmd) == 0) {
						const char cmd[] = "pip3 install meson --break-system-packages";
						if (r_sys_cmd (cmd) == 0) {
							return r2pm_install_pkg (pkg, global, false, parent);
						}
					}
				}
			}
			return -1;
		}
	}
	char *conflict = r2pm_get (pkg, "\nR2PM_CONFLICT ", TT_VALUE);
	if (conflict) {
		RListIter *iter, *iter2;
		RList *l = r_str_split_list (conflict, " ", 0); // conflictive packages
		char *pkgdir = r2pm_pkgdir (); // installed packages
		RList *files = r_sys_dir (pkgdir);
		free (pkgdir);
		if (!files) {
			r_list_free (l);
			free (conflict);
			return -1;
		}
		const char *file, *dep;
		bool has_conflict = false;
		r_list_foreach (files, iter, file) {
			if (*file != '.') {
				r_list_foreach (l, iter2, dep) {
					if (!strcmp (dep, file)) {
						R_LOG_ERROR ("This package conflicts with %s", file);
						has_conflict = true;
						break;
					}
				}
				if (has_conflict) {
					break;
				}
			}
		}
		r_list_free (files);
		r_list_free (l);
		free (conflict);
		if (has_conflict) {
			return -1;
		}
	}
	if (binary) {
		return r2pm_install_binary_pkg (pkg, global);
	}
	bool have_builddir = r2pm_have_builddir (pkg);
	// Older clients only know R2PM_DEPS, so version requirements have their own directive
	char *deps = r2pm_get (pkg, "\nR2PM_REQUIRES ", TT_VALUE);
	const bool constrained = deps != NULL;
	if (!deps) {
		deps = r2pm_get (pkg, "\nR2PM_DEPS ", TT_VALUE);
	}
	if (deps) {
		const R2PmInstallFrame frame = { pkg, parent };
		char *pkgdir = r2pm_pkgdir ();
		char *save = NULL;
		char *dep;
		bool failed = false;
		for (dep = r_str_tok_r (deps, " \t\r\n", &save); dep; dep = r_str_tok_r (NULL, " \t\r\n", &save)) {
			if (!constrained && strpbrk (dep, "=<>")) {
				R_LOG_ERROR ("Dependency '%s' in %s needs R2PM_REQUIRES", dep, pkg);
				failed = true;
				break;
			}
			if (!r2pm_install_dep (dep, pkgdir, global, &frame)) {
				failed = true;
				break;
			}
		}
		free (pkgdir);
		free (deps);
		if (failed) {
			return 1;
		}
	}
	char *srcdir = r2pm_gitdir ();
	R_LOG_DEBUG ("Entering %s", srcdir);
	char *r2script = r2pm_get (pkg, R2PM_INSTALL_R2, TT_CODEBLOCK);
	if (r2script) {
		char *pkgdir = have_builddir? r2pm_source_dir (srcdir, pkg): NULL;
		int res = r2pm_run_r2script (r2script, pkgdir);
		if (res == 0) {
			r2pm_register_source (pkg, global);
		}
		free (pkgdir);
		free (r2script);
		free (srcdir);
		return res;
	}
	char *qjs_script = r2pm_get (pkg, "\nR2PM_INSTALL_QJS() {\n", TT_CODEBLOCK);
#if WANT_QJS && R2__UNIX__ && !defined(__wasi__)
	if (qjs_script) {
		int res = 1;
		const char *const argv[5] = {
			"radare2", "-j", "-e", qjs_script, NULL
		};
		int child = fork ();
		if (child == -1) {
			R_LOG_ERROR ("Cannot find radare2 in PATH");
			free (qjs_script);
			free (srcdir);
			return -1;
		}
		if (child) {
			int status;
			if (waitpid (child, &status, 0) == child && WIFEXITED (status)) {
				res = WEXITSTATUS (status);
			}
		} else {
			execv (argv[0], (char *const *)argv);
			exit (1);
		}
		if (!res) {
			r2pm_register_source (pkg, global);
		}
		free (qjs_script);
		free (srcdir);
		return res;
	}
#else
	free (qjs_script);
#endif
#if R2__WINDOWS__
	char *script = r2pm_get (pkg, "\nR2PM_INSTALL_WINDOWS() {\n", TT_CODEBLOCK);
	if (!script) {
		R_LOG_ERROR ("This package does not have R2PM_INSTALL_WINDOWS instructions");
		free (srcdir);
		return 1;
	}
#else
	char *script = r2pm_get (pkg, "\nR2PM_INSTALL() {\n", TT_CODEBLOCK);
	if (!script) {
		R_LOG_ERROR ("Cannot find '%s' package or missing R2PM_INSTALL block", pkg);
		free (srcdir);
		return 1;
	}
	R_LOG_INFO ("SCRIPT=<<EOF");
	R_LOG_INFO ("%s", script);
	R_LOG_INFO ("EOF");
#endif
	char *pkgdir = have_builddir? r2pm_source_dir (srcdir, pkg): NULL;
	if (have_builddir && !r_file_is_directory (pkgdir)) {
		R_LOG_ERROR ("Cannot find directory: %s", pkgdir);
		free (pkgdir);
		free (script);
		free (srcdir);
		return 1;
	}
#if R2__WINDOWS__
	int res = r2pm_run_batch_script (script, pkgdir);
#else
	char *epkgdir = pkgdir? r_str_escape_sh (pkgdir): NULL;
	char *s = epkgdir
		? r_str_newf ("cd \"%s\"\nexport MAKE=make\nR2PM_FAIL(){\n  echo $@\nexit 1\n}\n%s", epkgdir, script)
		: r_str_newf ("export MAKE=make\nR2PM_FAIL(){\n  echo $@\nexit 1\n}\n%s", script);
	free (epkgdir);
	int res = r_sandbox_system (s, 1);
	free (s);
#endif
	free (pkgdir);
	if (res == 0) {
		r2pm_register_source (pkg, global);
	}
	free (script);
	free (srcdir);
	return res;
}

static bool r2pm_have_packages(void) {
	char *dbdir = r2pm_dbdir ();
	bool res = r_file_is_directory (dbdir);
	free (dbdir);
	return res;
}

#if R2__WINDOWS__
static bool r2pm_windows_installable(const char *path, bool *binary_only) {
	*binary_only = false;
	char *data = r_file_slurp (path, NULL);
	if (!data) {
		return true;
	}
	r_str_normalize_newlines (data);
	const bool source = strstr (data, R2PM_INSTALL_WINDOWS) || strstr (data, R2PM_INSTALL_R2);
	const bool binary = strstr (data, R2PM_BINSTALL_WINDOWS);
	free (data);
	*binary_only = binary && !source;
	return source || binary;
}
#endif

static bool r2pm_install_setup(bool binary) {
	char *r2v = r_sys_cmd_str ("radare2 -NNqv", NULL, NULL);
	if (R_STR_ISEMPTY (r2v)) {
		R_LOG_ERROR ("Cannot run radare2 -qv");
		free (r2v);
		return false;
	}
	r_str_trim (r2v);
	R_LOG_INFO ("Using r2-%s and r2pm-" R2_VERSION, r2v);
#if R2__WINDOWS__
	// packages without a source installer fall back to their binary release
	const bool may_binary = true;
#else
	const bool may_binary = binary;
#endif
	if (may_binary) {
		char *version = r_sys_getenv ("R2V");
		if (R_STR_ISEMPTY (version)) {
			r_sys_setenv ("R2V", r2v);
		}
		free (version);
	}
	free (r2v);
	return true;
}

static int r2pm_install(RList *targets, bool uninstall, bool clean, bool warn_stale, bool global, bool binary) {
	if (!r2pm_have_packages ()) {
		R_LOG_ERROR ("Please run r2pm -U to initialize/update the database");
		return 1;
	}
	RListIter *iter;
	const char *t;
	int rc = 0;
	bool started = false;
	r_list_foreach (targets, iter, t) {
		if (R_STR_ISEMPTY (t)) {
			continue;
		}
		char *path = r2pm_pkgpath (t);
		if (!path) {
			R_LOG_ERROR ("Cannot find package: %s", t);
			rc |= 1;
			continue;
		}
#if R2__WINDOWS__
		bool binary_only;
		const bool installable = r2pm_windows_installable (path, &binary_only);
#endif
		free (path);
		if (!started) {
			if (warn_stale) {
				r2pm_check_pull_age ();
			}
			if (!r2pm_install_setup (binary)) {
				return -1;
			}
			started = true;
		}
		if (uninstall) {
			r2pm_uninstall_pkg (t, global);
		}
		if (clean) {
			r2pm_clean_pkg (t);
		}
		bool use_binary = binary;
#if R2__WINDOWS__
		if (!installable) {
			R_LOG_ERROR ("%s cannot be installed on Windows", t);
			rc = 1;
			continue;
		}
		if (binary_only && !binary) {
			R_LOG_INFO ("%s has no Windows source installer, using its binary release", t);
			use_binary = true;
		}
#endif
		if (use_binary || r2pm_clone (t) == 0) {
			rc |= r2pm_install_pkg (t, global, use_binary, NULL);
		} else {
			R_LOG_ERROR ("Cannot clone %s", t);
			rc = 1;
		}
	}
	return rc;
}

static int r2pm_edit(RList *targets) {
	RListIter *iter;
	const char *t;
	int rc = 0;
	r_list_foreach (targets, iter, t) {
		char *pkgpath = r2pm_pkgpath (t);
		if (pkgpath) {
			char *editor = r_sys_getenv ("EDITOR");
			char *epkgpath = r_str_escape_sh (pkgpath);
			if (R_STR_ISNOTEMPTY (editor) && epkgpath) {
				char *eeditor = r_str_escape_sh (editor);
				char *cmd = eeditor? r_str_newf ("\"%s\" \"%s\"", eeditor, epkgpath): NULL;
				rc = cmd? r2pm_system (cmd): -1;
				free (cmd);
				free (eeditor);
			} else if (epkgpath) {
#if R2__WINDOWS__
				rc = r_sys_cmdf ("notepad \"%s\"", epkgpath);
#else
				rc = r_sys_cmdf ("vim \"%s\"", epkgpath);
#endif
			}
			free (epkgpath);
			free (editor);
#if 0
			r_line_dietline_init ();
			r_cons_editor (pkgpath, NULL);
			int rc = r_sys_cmdf ("r2 -c 'oe %s;q' --", pkgpath);
#endif
			if (rc != 0) {
				printf ("%s\n", pkgpath);
			}
		} else {
			R_LOG_ERROR ("Unknown package");
		}
		free (pkgpath);
	}
	return rc;
}

static int r2pm_doc(RList *targets) {
	RListIter *iter;
	const char *t;
	int rc = 0;
	r_list_foreach (targets, iter, t) {
		rc |= r2pm_doc_pkg (t);
	}
	return rc;
}

static int r2pm_clean(RList *targets) {
	RListIter *iter;
	const char *t;
	int rc = 0;
	r_list_foreach (targets, iter, t) {
		rc |= r2pm_clean_pkg (t);
	}
	return rc;
}

static int r2pm_uninstall(RList *targets, bool global) {
	RListIter *iter;
	const char *t;
	int rc = 0;
	r_list_foreach (targets, iter, t) {
		rc |= r2pm_uninstall_pkg (t, global);
	}
	return rc;
}

typedef struct {
	const char *category;
	const char *type;
} PackageMetadata;

static const char *package_field(const char *pkg, const char *data, const char *token, const char *const *allowed) {
	const char *value = NULL;
	const char *line = data;
	size_t size = strlen (token);
	while ((line = strstr (line, token))) {
		line += size;
		if (*line && !IS_WHITESPACE (*line)) {
			continue;
		}
		if (value) {
			R_LOG_WARN ("%s: duplicate %s", pkg, token + 1);
			return NULL;
		}
		value = line;
	}
	if (!value) {
		return NULL;
	}
	value += strspn (value, " \t");
	size_t len = strcspn (value, "\n");
	while (len && IS_WHITESPACE (value[len - 1])) {
		len--;
	}
	if (len >= 2 && *value == '"' && value[len - 1] == '"') {
		value++;
		len -= 2;
	}
	for (; *allowed; allowed++) {
		if (strlen (*allowed) == len && !strncmp (*allowed, value, len)) {
			return *allowed;
		}
	}
	R_LOG_WARN ("%s: invalid %s '%.*s'", pkg, token + 1, (int)R_MIN (len, 80), value);
	return NULL;
}

static PackageMetadata package_metadata(const char *pkg, const char *data) {
	static const char *const categories[] = {
		"Decompilers", "Debugging", "Interfaces", "Languages",
		"Architectures", "Analysis", "Extensions", "Tools", NULL
	};
	static const char *const types[] = { "Plugin", "Program", "Library", "Other", NULL };
	PackageMetadata meta = { NULL, "Other" };
	if (data) {
		meta.category = package_field (pkg, data, "\nR2PM_CATEGORY", categories);
		const char *type = package_field (pkg, data, "\nR2PM_TYPE", types);
		if (type) {
			meta.type = type;
		}
	}
	return meta;
}

static bool is_valid_package(const char *dbdir, const char *pkg) {
	if (*pkg == '.') {
		return false;
	}
	char *path = r_file_new (dbdir, pkg, NULL);
	char *data = r_file_slurp (path, NULL);
	free (path);
	if (data) {
		r_str_normalize_newlines (data);
		package_metadata (pkg, data);
	}
#if R2__WINDOWS__
	bool valid = data && (strstr (data, R2PM_INSTALL_R2)
		|| strstr (data, R2PM_INSTALL_WINDOWS)
		|| strstr (data, R2PM_BINSTALL_WINDOWS));
#else
	bool valid = data && (strstr (data, R2PM_INSTALL_R2)
		|| strstr (data, R2PM_INSTALL_QJS)
		|| strstr (data, R2PM_INSTALL_UNIX)
		|| strstr (data, R2PM_INSTALL_WINDOWS)
		|| strstr (data, R2PM_BINSTALL)
		|| strstr (data, R2PM_BINSTALL_WINDOWS));
#endif
	if (!valid) {
		R_LOG_DEBUG ("Unable to find an R2PM_INSTALL script in '%s'", pkg);
	}
	free (data);
	return valid;
}

static int count_available(void) {
	char *dbdir = r2pm_dbdir ();
	RListIter *iter;
	const char *c;
	RList *dbfiles = r_sys_dir (dbdir);
	int count = 0;
	r_list_foreach (dbfiles, iter, c) {
		if (is_valid_package (dbdir, c)) {
			count++;
		}
	}
	r_list_free (dbfiles);
	free (dbdir);
	return count;
}

static int count_installed(void) {
	char *dbdir = r2pm_pkgdir ();
	RListIter *iter;
	const char *c;
	RList *dbfiles = r_sys_dir (dbdir);
	int count = 0;
	r_list_foreach (dbfiles, iter, c) {
		if (*c != '.') {
			count++;
		}
	}
	r_list_free (dbfiles);
	free (dbdir);
	return count;
}

static int r2pm_info(void) {
	const int installed_packages = count_installed ();
	const int available_packages = count_available ();
	printf ("Installed %d packages of %d in database\n",
		installed_packages, available_packages);
	return 0;
}

static const char *r2pm_platform(char **env) {
	*env = r_sys_getenv ("R2PM_PLATFORM");
	if (R_STR_ISNOTEMPTY (*env)) {
		return *env;
	}
	free (*env);
	*env = NULL;
	return "r2 " R2PM_OS " " R2PM_TRIPLET
#if WANT_QJS
		" qjs r2js"
#endif
#if TERMUX_BUILD
		" termux"
#endif
#if R2__UNIX__ && !defined(__wasi__) && !defined(__EMSCRIPTEN__)
		" unix"
#endif
		;
}

static RList *r2pm_pkg_platforms(char *data) {
	char *declared = r2pm_parse (data, "\nR2PM_PLATFORMS ", TT_VALUE);
	if (declared) {
		r_str_trim (declared);
	}
	if (R_STR_ISNOTEMPTY (declared)) {
		RList *platforms = r_str_split_duplist (declared, " ", true);
		free (declared);
		striptrim (platforms);
		return platforms;
	}
	free (declared);
	RList *platforms = r_list_newf (free);
	if (strstr (data, R2PM_INSTALL_R2)) {
		r_list_append (platforms, strdup ("r2"));
	}
	if (strstr (data, R2PM_INSTALL_WINDOWS) || strstr (data, R2PM_BINSTALL_WINDOWS)) {
		r_list_append (platforms, strdup ("windows"));
	}
	if (strstr (data, R2PM_INSTALL_UNIX) || strstr (data, R2PM_BINSTALL)) {
		r_list_append (platforms, strdup ("unix"));
	}
	if (strstr (data, R2PM_INSTALL_QJS)) {
		r_list_append (platforms, strdup ("qjs"));
	}
	return platforms;
}

static bool r2pm_pkg_supported(RList *platforms) {
	char *env = NULL;
	const char *platform = r2pm_platform (&env);
	RListIter *iter;
	const char *name;
	bool supported = false;
	r_list_foreach (platforms, iter, name) {
		if (!strcmp (name, "any") || r_str_cmp_list (platform, "any", ' ')
			|| r_str_cmp_list (platform, name, ' ')
			|| (!strcmp (name, "r2js") && r_str_cmp_list (platform, "qjs", ' '))
			|| (!strcmp (name, "qjs") && r_str_cmp_list (platform, "r2js", ' '))) {
			supported = true;
			break;
		}
	}
	free (env);
	return supported;
}

enum { PKG_INSTALLED = 1, PKG_BINARY = 2, PKG_PLATFORM = 4 };

typedef struct {
	char *name, *systems, *description;
	char flags[7];
	int attrs;
	bool marked;
} PackageRow;

static void package_row_fini(PackageRow *row) {
	free (row->name);
	free (row->systems);
	free (row->description);
}

R_VEC_TYPE_WITH_FINI (PackageRows, PackageRow, package_row_fini);

static void add_package_row(PackageRows *rows, const char *pkgdir, const char *file, RList *platforms, const char *desc, bool binary, bool supported) {
	if (!r_str_is_printable (file)) {
		return;
	}
	PackageRow *row = PackageRows_emplace_back (rows);
	if (!row) {
		return;
	}
	char *marker = r_file_new (pkgdir, file, NULL);
	char *platform = r_str_list_join (platforms, " ");
	bool installed = r_file_exists (marker);
	*row = (PackageRow) {
		.name = strdup (file),
		.systems = r_str_escape_utf8_keep_printable (r_str_get (platform), false, false),
		.description = r_str_escape_utf8_keep_printable (desc, false, false),
		.attrs = (installed? PKG_INSTALLED: 0) | (binary? PKG_BINARY: 0) | (supported? PKG_PLATFORM: 0)
	};
	snprintf (row->flags, sizeof (row->flags), "%c%c%c%c%c%c", installed? 'i': '-', binary? 'b': '-',
		r_str_cmp_list (row->systems, "unix", ' ')? 'u': '-', r_str_cmp_list (row->systems, "windows", ' ')? 'w': '-',
		r_str_cmp_list (row->systems, "r2", ' ')? 'r': '-', (r_str_cmp_list (row->systems, "qjs", ' ') || r_str_cmp_list (row->systems, "r2js", ' '))? 'j': '-');
	free (platform);
	free (marker);
}

static int r2pm_list(RCons *cons, const R2Pm *pm, const char *grep, PackageRows *rows) {
	char *path = pm->search? r2pm_dbdir (): r2pm_pkgdir ();
	RList *files = r_sys_dir (path);
	if (!files) {
		free (path);
		return 1;
	}
	r_list_sort (files, (RListComparator)strcmp);
	char *pkgdir = rows? r2pm_pkgdir (): NULL;
	PJ *pj = pm->json? pj_new (): NULL;
	if (pj) {
		pj_a (pj);
	}
	bool found = false;
	RListIter *iter;
	const char *file;
	r_list_foreach (files, iter, file) {
		if (*file == '.') {
			continue;
		}
		if (!pm->search) {
			if (pj) {
				pj_s (pj, file);
			} else {
				r_cons_println (cons, file);
			}
			continue;
		}
		char *pkgpath = r_file_new (path, file, NULL);
		char *data = r_file_slurp (pkgpath, NULL);
		free (pkgpath);
		char *desc = data? r2pm_parse (data, "\nR2PM_DESC ", TT_VALUE): NULL;
		PackageMetadata meta = package_metadata (file, data);
		if (!desc || (R_STR_ISNOTEMPTY (grep) && !r_str_casestr (file, grep) && !r_str_casestr (desc, grep))) {
			free (desc);
			free (data);
			continue;
		}
		RList *platforms = r2pm_pkg_platforms (data);
		bool supported = r2pm_pkg_supported (platforms);
		if (pm->all || supported) {
			found = true;
			bool binary = (rows || pj) && (strstr (data, R2PM_BINSTALL) || strstr (data, R2PM_BINSTALL_WINDOWS));
			if (rows) {
				add_package_row (rows, pkgdir, file, platforms, desc, binary, supported);
			} else if (pj) {
				pj_o (pj);
				pj_ks (pj, "name", file);
				pj_ks (pj, "desc", desc);
				pj_ks (pj, "type", meta.type);
				if (meta.category) {
					pj_ks (pj, "category", meta.category);
				}
				pj_ka (pj, "platforms");
				RListIter *platform_iter;
				const char *platform;
				r_list_foreach (platforms, platform_iter, platform) {
					pj_s (pj, platform);
				}
				pj_end (pj);
				pj_kb (pj, "binary", binary);
				pj_kb (pj, "supported", supported);
				pj_end (pj);
			} else {
				r_cons_printf (cons, "%-20s%s%s\n", file, supported? "": "[unsupported] ", desc);
			}
		}
		r_list_free (platforms);
		free (desc);
		free (data);
	}
	r_list_free (files);
	free (path);
	free (pkgdir);
	if (pj) {
		pj_end (pj);
		r_cons_print (cons, pj_string (pj));
		pj_free (pj);
	}
	return pm->search && !found;
}

#include "r2pm_visual.inc.c"

static void r2pm_envhelp(void) {
	int r2pm_log_level = r_sys_getenv_asint ("R2_LOG_LEVEL");
	char *r2pm_plugdir = r_sys_getenv ("R2PM_PLUGDIR");
	char *r2pm_bindir = r_sys_getenv ("R2PM_BINDIR");
	char *r2pm_mandir = r_sys_getenv ("R2PM_MANDIR");
	char *r2pm_docdir = r_sys_getenv ("R2PM_DOCDIR");
	char *r2pm_libdir = r_sys_getenv ("R2PM_LIBDIR");
	char *r2pm_dbdir = r_sys_getenv ("R2PM_DBDIR");
	char *r2pm_prefix = r_sys_getenv ("R2PM_PREFIX");
	char *r2pm_gitdir = r_sys_getenv ("R2PM_GITDIR");
	char *r2pm_giturl = r_sys_getenv ("R2PM_GITURL");
	char *r2_cflags = r_sys_getenv ("R2_CFLAGS");
	char *r2_ldflags = r_sys_getenv ("R2_LDFLAGS");
	char *r2_libs = r_sys_getenv ("R2_LIBS");
	bool r2pm_offline = r_sys_getenv_asbool ("R2PM_OFFLINE");
	char *r2pm_plugdir2 = r_str_r2_prefix (R2_PLUGINS);
	printf ("R2_LOG_LEVEL=%d         # define log.level for r2pm\n"
	"SUDO=sudo              # path to the SUDO executable\n"
	"MAKE=make              # path to the GNU MAKE executable\n"
	"R2PM_OFFLINE=%d         # don't git pull\n"
	"R2PM_TIME=YYYY-MM-DD\n"
	"R2PM_PLATFORM=          # r2, unix, windows, qjs or any (overrides the search filter)\n"
	"R2V=                    # radare2 version for binary installers (defaults to radare2 -qv)\n"
	"R2PM_VERSION=           # package release override (default: R2PM_VERSION_MAP or R2V)\n"
	"R2PM_OS=" R2PM_OS "\n"
	"R2PM_ARCH=" R_SYS_ARCH "\n"
	"R2PM_BITS=" R2PM_BITS "\n"
	"R2PM_TRIPLET=" R2PM_TRIPLET "\n"
	"R2PM_PLUGDIR=%s\n"
	"R2PM_PLUGDIR=%s (global)\n"
	"R2PM_PREFIX=%s\n"
	"R2PM_BINDIR=%s\n"
	"R2PM_MANDIR=%s\n"
	"R2PM_DOCDIR=%s\n"
	"R2PM_LIBDIR=%s\n"
	"R2PM_DBDIR=%s\n"
	"R2PM_GITDIR=%s\n"
	"R2PM_GITURL=%s\n"
	"R2_CFLAGS=%s\n"
	"R2_LDFLAGS=%s\n"
	"R2_LIBS=%s\n",
		r2pm_log_level,
		r2pm_offline,
		r2pm_plugdir,
		r2pm_plugdir2,
		r2pm_prefix,
		r2pm_bindir,
		r2pm_mandir,
		r2pm_docdir,
		r2pm_libdir,
		r2pm_dbdir,
		r2pm_gitdir,
		r2pm_giturl,
		r2_cflags? r2_cflags: "",
		r2_ldflags? r2_ldflags: "",
		r2_libs? r2_libs: "");
	free (r2pm_plugdir);
	free (r2pm_plugdir2);
	free (r2pm_prefix);
	free (r2pm_bindir);
	free (r2pm_mandir);
	free (r2pm_docdir);
	free (r2pm_libdir);
	free (r2pm_dbdir);
	free (r2pm_gitdir);
	free (r2pm_giturl);
	free (r2_cflags);
	free (r2_ldflags);
	free (r2_libs);
}

static void r2pm_varprint(const char *name) {
	char *v = r_sys_getenv (name);
	if (R_STR_ISNOTEMPTY (v)) {
		printf ("%s\n", v);
	}
	free (v);
}

R_API int r_main_r2pm(int argc, const char **argv) {
	RCons *cons = r_cons_global (NULL);
	const bool own_cons = !cons;
#if R2__UNIX__
	char *wd = getcwd (NULL, 0);
	while (!wd) {
		if (chdir ("..") == -1) {
			R_LOG_ERROR ("Cannot chdir one dir up");
			return 1;
		}
		free (wd);
		wd = getcwd (NULL, 0);
	}
	free (wd);
#endif
	if (argc >= 2 && !strcmp (argv[1], "-V")) {
		if (argc > 3) {
			R_LOG_ERROR ("Usage: r2pm -V [filter]");
			return 1;
		}
		bool tty = r_cons_isatty (0) && r_cons_isatty (1);
		RCore *core = own_cons && tty? r_core_new (): NULL;
		if (own_cons) {
			cons = core? core->cons: r_cons_new ();
		}
		r2pm_visual (cons, core, argc == 3? argv[2]: "", tty);
		if (core) {
			r_core_free (core);
			return 0;
		}
		return r_main_cons_fini (cons, own_cons, 0);
	}
	if (own_cons) {
		cons = r_cons_new ();
	}
	int level = r_sys_getenv_asint ("R2_LOG_LEVEL");
	if (level > 0) {
		r_log_set_level (level);
	} else {
		level = 2;
	}
	char *levelstr = r_str_newf ("%d", level);
	r_sys_setenv ("R2_LOG_LEVEL", levelstr);
	free (levelstr);

	R2Pm r2pm = {
		0
	};
	RGetopt opt;
	r_getopt_init (&opt, argc, argv, "AabqecdiIjhH:flgrRpst:uUv");
	int i, c;
	bool action = false;
	// -H option without argument
	if (argc == 2 && !strcmp (argv[1], "-H")) {
		r2pm_setenv (&r2pm);
		r2pm_envhelp ();
		return r_main_cons_fini (cons, own_cons, 0);
	}
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'A':
			r2pm.all = true;
			break;
		case 'b':
			r2pm.binary = true;
			break;
		case 'a':
			r2pm.add = true;
			action = true;
			break;
		case 'j':
			r2pm.json = true;
			break;
		case 'q':
			r2pm.quiet = true;
			break;
		case 'c':
			r2pm.clean = true;
			action = true;
			break;
		case 'i':
			r2pm.install = true;
			action = true;
			break;
		case 'd':
			r2pm.doc = true;
			action = true;
			break;
		case 'p':
			r2pm.plugdir = true;
			break;
		case 'I':
			r2pm.info = true;
			action = true;
			break;
		case 'u':
			r2pm.uninstall = true;
			action = true;
			break;
		case 'e':
			r2pm.edit = true;
			action = true;
			break;
		case 'f':
			r2pm.force = true;
			break;
		case 'U':
			if (r2pm.init) {
				r2pm.upgrade = true;
			}
			r2pm.init = true;
			action = true;
			break;
		case 'l':
			r2pm.list = true;
			action = true;
			break;
		case 's':
			r2pm.search = true;
			action = true;
			break;
		case 't':
			r2pm.time = opt.arg;
			break;
		case 'R':
			r2pm.reload = true;
			action = true;
			break;
		case 'r':
			r2pm.run = true;
			action = true;
			break;
		case 'g':
			r2pm.global = true;
			break;
		case 'H':
			r2pm.envhelp = true;
			action = true;
			break;
		case 'h':
			r2pm.help = true;
			action = true;
			break;
		case 'v':
			r2pm.version = true;
			action = true;
			break;
		default:
			r2pm.help = true;
			r2pm.rc = 1;
			break;
		}
	}
	r2pm_setenv (&r2pm);
	if (r2pm_check_arguments (&r2pm, argc, opt.ind, action)) {
		return r_main_cons_fini (cons, own_cons, 1);
	}
	if (r2pm.plugdir) {
		if (r2pm.clean) {
			char *plugdir = r_xdg_datadir ("plugins");
			if (R_STR_ISNOTEMPTY (plugdir)) {
				r_file_rm_rf (plugdir);
			}
			free (plugdir);
		} else {
			R_LOG_ERROR ("-p requires -c");
			return r_main_cons_fini (cons, own_cons, 1);
		}
	}
	if (r2pm.init && r2pm_update (r2pm.force)) {
		r2pm.rc = 1;
	}
	if (r2pm.upgrade) {
		if (r2pm_upgrade (&r2pm)) {
			r2pm.rc = 1;
		}
	}
	if (r2pm.version) {
		int mode = r2pm.json? 'j': r2pm.quiet? 'q': 0;
		return r_main_cons_fini (cons, own_cons, r_main_version_print (cons, "r2pm", mode));
	}
	if (r2pm.envhelp) {
		r2pm_varprint (opt.arg);
		return r_main_cons_fini (cons, own_cons, r2pm.rc);
	}
	if (r2pm.help || argc == 1) {
		printf ("%s", helpmsg);
		return r_main_cons_fini (cons, own_cons, r2pm.rc);
	}
	{
		char *dbdir = r2pm_dbdir ();
		char *readme = r_file_new (dbdir, "..", "README.md", NULL);
		if (!r_file_exists (readme)) {
			r2pm.init = true;
		}
		free (readme);
		free (dbdir);
	}

	const bool installing = r2pm.install && !r2pm.run && !r2pm.add
		&& !r2pm.search && !r2pm.info && !r2pm.doc && !r2pm.edit;
	const bool warn_stale = !r2pm.init && !r2pm.quiet;
	if (warn_stale && !installing) {
		r2pm_check_pull_age ();
	}
	if (r2pm.run) {
		int res = r2pm_run (argc - opt.ind, argv + opt.ind);
		if (res > 255) {
			res = 1;
		}
		return r_main_cons_fini (cons, own_cons, res);
	}
	if (r2pm.add) {
		if (opt.ind == argc) {
			printf (R2PM_GITURL "\n");
		} else {
			for (i = opt.ind; i < argc; i++) {
				r2pm_add (&r2pm, argv[i]);
			}
		}
		return r_main_cons_fini (cons, own_cons, 0);
	}
	RList *targets = r_list_newf (free);
	for (i = opt.ind; i < argc; i++) {
		r_list_append (targets, strdup (argv[i]));
	}
	int res = -1;
	if (r2pm.search) {
		res = r2pm_list (cons, &r2pm, argv[opt.ind], NULL);
	} else if (r2pm.info) {
		res = r2pm_info ();
	} else if (r2pm.doc) {
		res = r2pm_doc (targets);
	} else if (r2pm.edit) {
		res = r2pm_edit (targets);
	} else if (r2pm.install) {
		res = r2pm_install (targets, r2pm.uninstall, r2pm.clean, warn_stale, r2pm.global, r2pm.binary);
	} else if (r2pm.uninstall) {
		res = r2pm_uninstall (targets, r2pm.global);
		// Uninstall hooks may need the sources, so clean them last
		if (!res && r2pm.clean) {
			res = r2pm_clean (targets);
		}
	} else if (r2pm.clean) {
		res = r2pm_clean (targets);
	} else if (r2pm.list) {
		res = r2pm_list (cons, &r2pm, NULL, NULL);
	}
	if (r2pm.reload) {
		RListIter *iter;
		const char *pkg;
		r_list_foreach (targets, iter, pkg) {
			char *s = r2pm_get (pkg, "\nR2PM_RELOAD() {", TT_CODEBLOCK);
			if (s) {
				char *t = r_str_trim_lines (s);
				r_cons_print (cons, t);
				free (t);
			}
		}
		if (own_cons) {
			r_cons_flush (cons);
		}
	}
	r_list_free (targets);
	if (res != -1) {
		return r_main_cons_fini (cons, own_cons, res);
	}
	if (r2pm.init || opt.ind == 1) {
		return r_main_cons_fini (cons, own_cons, r2pm.rc);
	}
	return r_main_cons_fini (cons, own_cons, 1);
}
