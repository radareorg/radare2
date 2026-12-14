/* radare2 - LGPL - Copyright 2013-2026 - pancake */

#include "index.h"
#include <r_main.h>
#include "private.h"

#if __APPLE__ && (__arm__ || __arm64__ || __aarch64__)
#define USE_IOS_JETSAM 1

#define MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT 6
extern int memorystatus_control(uint32_t command, pid_t pid, uint32_t flags, void *buffer, size_t buffersize);

#else
#define USE_IOS_JETSAM 0
#endif

static int usage(bool v) {
	printf ("Usage: r2agent [-adhsuLjvU] [-g grains] [-p port] [-t file]\n"
	"  -a        listen for everyone (localhost by default)\n"
	"  -d        run in daemon mode (background)\n"
	"  -g [g,..] sandbox grains to permit, implies -s (e.g. socket,exec)\n"
	"  -h        show this help message\n"
	"  -s        run in sandbox mode (refuses to open files and kill processes)\n"
	"  -U        permit io uris (r2pipe://, dbg://, ..) in /file/open/\n"
	"  -u        enable http authorization access\n"
	"  -t        user:password authentication file\n"
	"  -p [port] specify listening port (defaults to 8080)\n"
	"  -L        list currently loaded r2 sessions and exit\n"
	"  -v        show r2 version information and exit\n"
	"  -j        output JSON when used with -v or -L\n");
	return !v;
}

static RList *auth_tokens_split(char *str) {
	RList *tokens = r_str_split_list (str, "\n", 0);
	RListIter *iter;
	RListIter *tmp;
	char *tok;
	r_list_foreach_safe (tokens, iter, tmp, tok) {
		if (R_STR_ISEMPTY (tok)) {
			r_list_delete (tokens, iter);
		}
	}
	if (r_list_empty (tokens)) {
		r_list_free (tokens);
		return NULL;
	}
	return tokens;
}

R_API int r_main_r2agent(int argc, const char **argv) {
	RSocket *s;
	RCons *cons = NULL;
	RSocketHTTPOptions so = { 0 };
	int c;
	bool dodaemon = false;
	bool dosandbox = false;
	bool allow_uris = false;
	ut32 sandbox_grain = R_SANDBOX_GRAIN_SOCKET;
	bool listenlocal = true;
	const char *port = "8080";
	const char *httpauthfile = NULL;
	char *pfile = NULL;
	char *pidfile = NULL;
	int ret = 0;

	RGetopt opt;
	bool list_sessions = false;
	bool list_json = false;
	bool show_version = false;
	r_getopt_init (&opt, argc, argv, "adg:hup:t:svLjU");
	while ((c = r_getopt_next (&opt)) != -1) {
		switch (c) {
		case 'a':
			listenlocal = false;
			break;
		case 's':
			dosandbox = true;
			break;
		case 'g':
			if (!r_sandbox_grain_parse (opt.arg, &sandbox_grain)) {
				R_LOG_ERROR ("Invalid sandbox grain '%s'", opt.arg);
				return usage (false);
			}
			dosandbox = true;
			break;
		case 'U':
			allow_uris = true;
			break;
		case 'd':
			dodaemon = true;
			break;
		case 'h':
			return usage (true);
		case 'v':
			show_version = true;
			break;
		case 'u':
			so.httpauth = true;
			break;
		case 't':
			httpauthfile = opt.arg;
			break;
		case 'p':
			port = opt.arg;
			break;
		case 'L':
			list_sessions = true;
			break;
		case 'j':
			list_json = true;
			break;
		default:
			return usage (false);
		}
	}
	if (opt.ind != argc) {
		return usage (false);
	}

	if (show_version) {
		int mode = list_json? 'j': 0;
		return r_main_version_print (NULL, "r2agent", mode);
	}

	if (list_sessions) {
		RCore *core = r_core_new ();
		if (!core) {
			R_LOG_ERROR ("Unable to create RCore instance");
			return 1;
		}
		ret = r_main_list_sessions (core, list_json);
		r_core_free (core);
		return ret;
	}

	so.accept_timeout = 0;
	so.timeout = 3;

	if (so.httpauth) {
		if (!httpauthfile) {
			R_LOG_ERROR ("No authentication user list set");
			return usage (false);
		}

		size_t sz;
		pfile = r_file_slurp (httpauthfile, &sz);
		if (pfile) {
			so.authtokens = auth_tokens_split (pfile);
			if (!so.authtokens) {
				R_LOG_ERROR ("Empty list of HTTP users");
				free (pfile);
				return usage (false);
			}
		} else {
			R_LOG_ERROR ("Empty list of HTTP users");
			return usage (false);
		}
	}
#if USE_IOS_JETSAM
	memorystatus_control (MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, r_sys_getpid (), 256, NULL, 0);
#endif
	if (dodaemon) {
#if LIBC_HAVE_FORK
		int pid = r_sys_fork ();
		if (pid > 0) {
			printf ("%d\n", pid);
			return 0;
		}
#endif
	}

	s = r_socket_new (false);
	s->local = listenlocal;
	if (!r_socket_listen (s, port, NULL)) {
		R_LOG_ERROR ("Cannot listen on %d", s->port);
		ret = 1;
		goto cleanup;
	}

	R_LOG_INFO ("http://localhost:%d/", s->port);
	/* Create a pid file in tmpdir/r2/<pid>.pid so r2 (=l) can discover this server */
	{
		char *suri = r_str_newf ("r2web://127.0.0.1:%d/cmd", s->port);
		pidfile = r_core_session_pidfile_write (suri); /* keep ownership to remove on exit */
		free (suri);
	}

	if (dosandbox) {
		r_sandbox_grain (sandbox_grain);
	}
	if (dosandbox && !r_sandbox_enable (true)) {
		R_LOG_ERROR ("Cannot enable the sandbox");
		ret = 1;
		goto cleanup;
	}

	cons = r_cons_new ();

	while (!r_cons_is_breaked (cons)) {
		char *res = NULL;
		RSocketHTTPRequest *rs = r_socket_http_accept (s, &so);
		if (!rs) {
			R_LOG_ERROR ("Failed to accept http client");
			continue;
		}
		if (!rs->auth) {
			r_socket_http_response (rs, 401, "", 0, NULL);
			r_socket_http_close (rs);
			r_socket_http_free (rs);
			continue;
		}
		if (!strcmp (rs->method, "GET")) {
			bool needs_exec = r_str_startswith (rs->path, "/proc/kill/") || r_str_startswith (rs->path, "/file/open/");
			if (needs_exec &&!r_sandbox_check (R_SANDBOX_GRAIN_EXEC)) {
				r_socket_http_response (rs, 403, "", 0, NULL);
				r_socket_http_close (rs);
				r_socket_http_free (rs);
				continue;
			}
			if (r_str_startswith (rs->path, "/proc/kill/")) {
				/* TODO: show page here? */
				int pid = atoi (rs->path + strlen ("/proc/kill/"));
				if (pid > 0) {
#if R2__WINDOWS__
					r_sandbox_kill (pid, 0);
#else
					r_sandbox_kill (pid, SIGKILL);
#endif
				}
			} else if (r_str_startswith (rs->path, "/file/open/")) {
				const char *filename = r_str_trim_head_ro (rs->path + strlen ("/file/open/"));
				// r2 stops opening files after "--", so reject option-shaped names instead
				// io uris run programs or connect to peers before the session sandbox exists
				if (*filename == '-' || (!allow_uris && strstr (filename, "://"))) {
					r_socket_http_response (rs, 400, "", 0, NULL);
					r_socket_http_close (rs);
					r_socket_http_free (rs);
					continue;
				}
				int session_port = 3000 + r_num_rand (1024);
				char *escaped_filename = r_str_escape_sh (filename);
				char *authargs = NULL;
				if (so.httpauth) {
					char *ea = r_str_escape_sh (httpauthfile);
						authargs = r_str_newf ("-e http.auth=true -e \"http.auth.file=%s\" ", ea);
					free (ea);
				}
				char *cmd = r_str_newf ("r2 -q %s%s-e http.port=%d -c=h \"%s\"",
					listenlocal? "": "-e http.bind=public ",
					r_str_get (authargs),
					session_port, escaped_filename);

				/* TODO: use r_sys api to get pid when running in bg */
				int pid = r_sys_cmdbg (cmd);
				free (cmd);
				free (authargs);
				free (escaped_filename);

				res = r_str_newf ("<html><body>"
						"<a href='/'>back</a><hr size=1/>"
						" - <a target='_blank' href='http://localhost:%d/'>open</a><br />"
						" - <a href='/proc/kill/%d'>kill</a><br />"
						"</body></html>",
					session_port, pid);
				R_LOG_DEBUG ("child pid %d", pid);
			}
		}
		r_socket_http_response (rs, 200, res? res: page_index, 0, NULL);
		r_socket_http_close (rs);
		r_socket_http_free (rs);
		R_FREE (res);
	}

cleanup:
	r_cons_free (cons);
	free (pfile);
	r_list_free (so.authtokens);
	r_socket_free (s);
	/* Remove pid file created at startup so sessions list stays clean */
	if (pidfile) {
		r_file_rm (pidfile);
		free (pidfile);
	}
	return ret;
}
