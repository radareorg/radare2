/* radare - Copyright 2009-2026 - pancake, nibble */

#include "r_core.h"
#include "r_socket.h"
#include "gdb/include/libgdbr.h"
#include "gdb/include/gdbserver/core.h"
#include "gdb/include/utils.h"
#include <r_vec.h>

#if HAVE_LIBUV
#include <uv.h>
R_VEC_TYPE(RVecUVTcpPtr, uv_tcp_t *);
#endif

#if 0
SECURITY IMPLICATIONS
=====================
- no ssl
- no auth
- commands can be executed by anyone
- default is to listen on localhost
- can access full filesystem
- follow symlinks
#endif

#define rtr_n core->rtr_n
#define rtr_host core->rtr_host

typedef struct {
	const char *host;
	const char *port;
	const char *file;
} TextLog;

typedef struct {
	bool enabled;
	bool configured;
	int grain;
	char *expression;
	char *projectdir; // Canonical dir.projects snapshot for this HTTP session.
} HttpSandboxPolicy;

typedef struct {
	RCore *core;
	int launch;
	int browse;
	char *path;
	HttpSandboxPolicy policy;
} HttpThread;

typedef struct {
	RCore *core;
	char* input;
} RapThread;

static void thread_kill_free(RThread **th) {
	if (th && *th) {
		r_th_kill_free (*th);
		*th = NULL;
	}
}

R_API void r_core_wait(RCore *core) {
	// we need a global console break
	// r_cons_context_break (core->cons->context);
	// core->cons->context->breaked = true;
#if R2__UNIX__
	if (core->http_up) {
		r_core_rtr_http_stop (core);
	}
#endif
	RCorePriv *priv = core->priv;
	thread_kill_free (&priv->httpthread);
	thread_kill_free (&priv->rapthread);
}

static R_PRINTF_CHECK(2, 3) void http_logf(RCore *core, const char *fmt, ...) {
	bool http_log_enabled = r_config_get_b (core->config, "http.log");
	va_list ap;
	va_start (ap, fmt);
	if (http_log_enabled) {
		const char *http_log_file = r_config_get (core->config, "http.logfile");
		if (http_log_file && *http_log_file) {
			char * msg = calloc (4096, 1);
			if (msg) {
				vsnprintf (msg, 4095, fmt, ap);
				r_file_dump (http_log_file, (const ut8*)msg, -1, true);
				free (msg);
			}
		} else {
			vfprintf (stderr, fmt, ap);
		}
	}
	va_end (ap);
}

static char *rtrcmd(TextLog T, const char *str) {
	char *ptr = r_str_uri_encode (str);
	char *uri = r_str_newf ("http://%s:%s/%s%s", T.host, T.port, T.file, ptr? ptr: str);
	free (ptr);
	// the body comes NUL terminated without headers, and the caller frees it
	char *res = r_socket_http_get (uri, NULL, NULL, NULL);
	free (uri);
	return res;
}

static void showcursor(RCore *core, int x) {
	RCons *cons = core->cons;
	if (core->vmode) {
		r_cons_show_cursor (cons, x);
		r_cons_enable_mouse (cons, x? r_config_get_b (core->config, "scr.wheel"): false);
	} else {
		r_cons_enable_mouse (cons, false);
	}
	r_cons_flush (cons);
}

// TODO: rename /name to /nick or /so?
// clone of textlog_chat () using rtrcmd()
static void rtr_textlog_chat(RCore *core, TextLog T) {
	char prompt[64];
	char buf[1024];
	int lastmsg = 0;
	const char *me = r_config_get (core->config, "cfg.user");
	char *ret, msg[1024] = {0};

	R_LOG_INFO ("Type '/help' for commands and ^D to quit:");
	char *oldprompt = strdup (core->cons->line->state.prompt);
	snprintf (prompt, sizeof (prompt) - 1, "[%s]> ", me);
	r_line_set_prompt (core->cons->line, prompt);
	ret = rtrcmd (T, msg);
	for (;;) {
		if (lastmsg >= 0) {
			snprintf (msg, sizeof (msg) - 1, "T %d", lastmsg);
		} else {
			strcpy (msg, "T");
		}
		ret = rtrcmd (T, msg);
		if (ret) {
			r_cons_println (core->cons, ret);
			free (ret);
		}
		ret = rtrcmd (T, "Tl");
		if (ret) {
			lastmsg = atoi (ret) - 1;
			free (ret);
		}
		if (r_cons_fgets (core->cons, buf, sizeof (buf), 0, NULL) < 0) {
			goto beach;
		}
		if (!*buf) {
			continue;
		}
		if (!strcmp (buf, "/help")) {
			eprintf ("/quit           quit the chat (same as ^D)\n");
			eprintf ("/nick <nick>    set cfg.user nick name\n");
			eprintf ("/log            show full log\n");
			eprintf ("/clear          clear text log messages\n");
		} else if (!strncmp (buf, "/nick ", 6)) {
			char *m = r_str_newf ("* '%s' is now known as '%s'", me, buf+6);
			r_cons_println (core->cons, m);
			r_core_log_add (core, m);
			r_config_set (core->config, "cfg.user", buf+6);
			me = r_config_get (core->config, "cfg.user");
			snprintf (prompt, sizeof (prompt) - 1, "[%s]> ", me);
			r_line_set_prompt (core->cons->line, prompt);
			free (m);
		} else if (!strcmp (buf, "/log")) {
			char *ret = rtrcmd (T, "T");
			if (ret) {
				r_cons_println (core->cons, ret);
				free (ret);
			}
		} else if (!strcmp (buf, "/clear")) {
			//r_core_log_del (core, 0);
			free (rtrcmd (T, "T-"));
		} else if (!strcmp (buf, "/quit")) {
			goto beach;
		} else if (*buf == '/') {
			R_LOG_ERROR ("Unknown command: %s", buf);
		} else {
			char *cmd = r_str_newf ("T [%s] %s", me, buf);
			free (rtrcmd (T, cmd));
			free (cmd);
		}
	}
beach:
	r_line_set_prompt (core->cons->line, oldprompt);
	free (oldprompt);
}

R_API int r_core_rtr_http_stop(RCore *core) {
	RCorePriv *priv = core->priv;
	const int timeout = 1; // 1 second
#if R2__WINDOWS__
	r_socket_http_server_set_breaked (&core->cons->context->breaked);
#endif
	core->http_up = false;
	if (((size_t)core) > 0xff) { // wtf?
		const char *lp = priv->listenport;
		char *port = strdup (lp? lp: r_config_get (core->config, "http.port"));
		char *sport = r_str_startswith (port, "0x")
			? r_str_newf ("%d", (int)r_num_get (NULL, port))
			: strdup (port);
		RSocket* sock = r_socket_new (0);
		(void)r_socket_connect (sock, "127.0.0.1", sport, R_SOCKET_PROTO_TCP, timeout);
		free (sport);
		r_socket_free (sock);
		free (port);
	}
	r_socket_free (priv->s);
	priv->s = NULL;
	return 0;
}

static void html_append_escaped(RStrBuf *sb, const char *text) {
	while (*text) {
		const size_t plain = strcspn (text, "&<>\"'");
		r_strbuf_append_n (sb, text, plain);
		text += plain;
		if (!*text) {
			break;
		}
		switch (*text) {
		case '&':
			r_strbuf_append (sb, "&amp;");
			break;
		case '<':
			r_strbuf_append (sb, "&lt;");
			break;
		case '>':
			r_strbuf_append (sb, "&gt;");
			break;
		case '"':
			r_strbuf_append (sb, "&quot;");
			break;
		case '\'':
			r_strbuf_append (sb, "&#39;");
			break;
		}
		text++;
	}
}

static char *rtr_dir_files(const char *path, const char *url) {
	RStrBuf *sb = r_strbuf_new ("<html><body>\n");
	const char *file;
	RListIter *iter;
	RList *files = r_sys_dir (path);
	const bool needs_slash = !r_str_endswith (url, "/");
	R_LOG_INFO ("Listing directory %s", path);
	r_list_foreach (files, iter, file) {
		if (file[0] == '.') {
			continue;
		}
		// Start at the current origin even when the path begins with two slashes.
		r_strbuf_append (sb, "<a href=\"/.");
		html_append_escaped (sb, url);
		if (needs_slash) {
			r_strbuf_append (sb, "/");
		}
		html_append_escaped (sb, file);
		r_strbuf_append (sb, "\">");
		html_append_escaped (sb, file);
		r_strbuf_append (sb, "</a><br />\n");
	}
	r_list_free (files);
	r_strbuf_append (sb, "</body></html>\n");
	return r_strbuf_drain (sb);
}

#if R2__UNIX__ && !__wasi__
static void dietime(int sig) {
	eprintf ("It's Time To Die!\n");
	exit (0);
}
#endif

static void activateDieTime(RCore *core) {
	int dt = r_config_get_i (core->config, "http.dietime");
	if (dt > 0) {
#if R2__UNIX__ && !__wasi__
		r_sys_signal (SIGALRM, dietime);
		alarm (dt);
#else
		R_LOG_ERROR ("http.dietime only works on *nix systems");
#endif
	}
}

static const char *rtr_proto_tostring(int proto) {
	switch (proto) {
	case RTR_PROTOCOL_HTTP: return "http"; break;
	case RTR_PROTOCOL_TCP: return "tcp"; break;
	case RTR_PROTOCOL_UDP: return "udp"; break;
	case RTR_PROTOCOL_RAP: return "rap"; break;
	case RTR_PROTOCOL_UNIX: return "unix"; break;
	default: return NULL;
	}
}

#include "rtr_http.inc.c"
#include "rtr_shell.inc.c"

#include "rtr_gdb.inc.c"

static int gdb_cmd_memory(RCore *core, const char *cmd, char *out_buf, size_t max_len) {
	ut64 addr, len;
	const char *end = gdbr_parse_hex_value (cmd + 1, &addr);
	if (!end || *end != ',') {
		return -1;
	}
	end = gdbr_parse_hex_value (end + 1, &len);
	if (!end || !len || len > INT_MAX || UT64_MAX - addr < len - 1) {
		return -1;
	}
	if (*cmd == 'm') {
		return !*end && out_buf && len <= max_len && r_io_read_at (core->io, addr, (ut8 *)out_buf, len)? (int)len: -1;
	}
	if (*end != ':' || strlen (end + 1) != len * 2) {
		return -1;
	}
	const char *hex = end + 1;
	ut8 *bytes = malloc (len);
	if (!bytes) {
		return -1;
	}
	size_t i;
	for (i = 0; i < len; i++) {
		int high = hex2int (hex[2 * i]);
		int low = hex2int (hex[2 * i + 1]);
		if (high < 0 || low < 0) {
			break;
		}
		bytes[i] = (high << 4) | low;
	}
	bool ok = i == len && r_io_write_at (core->io, addr, bytes, len);
	free (bytes);
	return ok? 0: -1;
}

static int gdb_cmd_breakpoint(RDebug *dbg, const char *cmd) {
	const int type = cmd[1] - '0';
	const bool hardware = type != 0;
	const bool watch = type >= 2;
	const int permissions[] = { R_BP_PROT_EXEC, R_BP_PROT_EXEC, R_BP_PROT_WRITE, R_BP_PROT_READ, R_BP_PROT_ACCESS };
	if (type < 0 || type >= R_ARRAY_SIZE (permissions)) {
		return GDBR_SERVER_UNSUPPORTED;
	}
	if (watch) {
#if __i386__ || __x86_64__
		if (type == 3) {
			return GDBR_SERVER_UNSUPPORTED;
		}
#else
		return GDBR_SERVER_UNSUPPORTED;
#endif
	}
	RBreakpoint *bp = dbg->bp;
	if (hardware && !bp->breakpoint) {
		return GDBR_SERVER_UNSUPPORTED;
	}
#if !__i386__ && !__x86_64__ && !__HAIKU__
#if !((__ARM_ARCH && __linux__) || ((__arm64__ || __aarch64__) && (__APPLE__ || __linux__)))
	if (hardware) {
		return GDBR_SERVER_UNSUPPORTED;
	}
#endif
#endif
	ut64 addr, kind;
	const char *end = gdbr_parse_hex_value (cmd + 3, &addr);
	if (!end || *end != ',') {
		return -1;
	}
	end = gdbr_parse_hex_value (end + 1, &kind);
	if (!end || *end || kind > INT_MAX || (watch && (kind != 1 && kind != 2 && kind != 4 && kind != 8))) {
		return -1;
	}
	int size = kind? (int)kind: r_bp_size (bp);
	if (size < 1 || UT64_MAX - addr < (ut64)size - 1 || (!watch && size > 16)) {
		return -1;
	}
	RBreakpointItem *existing = r_bp_get_at (bp, addr);
	if (existing && (existing->size != size || existing->perm != permissions[type] || !!existing->hw != hardware)) {
		return -1;
	}
	if (*cmd == 'z') {
		if (existing) {
			r_bp_restore (bp, false);
			r_bp_del (bp, addr);
		}
		return 0;
	}
	if (existing) {
		return 0;
	}
	RBreakpointItem *item = hardware? r_bp_add_hw (bp, addr, size, permissions[type]):
		r_bp_add_sw (bp, addr, size, permissions[type]);
	return item? 0: -1;
}

static int r_core_rtr_gdb_cb(libgdbr_t *g, void *core_ptr, const char *cmd,
			     char *out_buf, size_t max_len) {
	int ret;
	RList *list;
	RListIter *iter;
	RDebugPid *dbgpid;
	if (!core_ptr || !cmd) {
		return -1;
	}
	RCore *core = (RCore*) core_ptr;
	RDebug *dbg = core->dbg;
	switch (cmd[0]) {
	case '?': // Stop reason
		if (!out_buf || !max_len) {
			return -1;
		}
		if (dbg->reason.type == R_DEBUG_REASON_DEAD || dbg->reason.type == R_DEBUG_REASON_EXIT_PID) {
			if (!dbg->reason.exited_normally && dbg->reason.signum > 0 && dbg->reason.signum <= UT8_MAX) {
				return snprintf (out_buf, max_len, "X%02x", (unsigned int)dbg->reason.signum);
			}
			return snprintf (out_buf, max_len, "W%02"PFMT32x, dbg->reason.exit_code);
		}
		unsigned int signal = dbg->reason.type == R_DEBUG_REASON_SIGNAL && dbg->reason.signum > 0?
			dbg->reason.signum: 5;
		return snprintf (out_buf, max_len, "T%02xthread:%x;", signal, (unsigned int)dbg->tid);
	case 'd':
		switch (cmd[1]) {
		case 's':
		case 'c':
			ret = cmd[1] == 's'? r_debug_step (dbg, 1): r_debug_continue (dbg);
			return ret > 0 || dbg->reason.type == R_DEBUG_REASON_DEAD
				|| dbg->reason.type == R_DEBUG_REASON_EXIT_PID? 0: -1;
		case 'k':
			return r_debug_kill (dbg, dbg->pid, dbg->tid, 9)? 0: -1;
		case 'm': // dm
			if (snprintf (out_buf, max_len - 1, "%"PFMT64x, r_debug_get_baddr (core->dbg, NULL)) < 0) {
				return -1;
			}
			return 0;
		case 'p': // dp
			switch (cmd[2]) {
			case '\0': // dp
				// TODO support multiprocess
				snprintf (out_buf, max_len - 1, "QC%x", core->dbg->tid);
				return 0;
			case 't':
				switch (cmd[3]) {
				case '=':
					return r_debug_select (dbg, dbg->pid, atoi (cmd + 4))? 0: -1;
				case '\0': // dpt
					{
						if (!out_buf || max_len < 2) {
							return -1;
						}
						RDebugPlugin *plugin = R_UNWRAP3 (dbg, current, plugin);
						list = plugin && plugin->threads? plugin->threads (dbg, dbg->pid): NULL;
						size_t length = 1;
						out_buf[0] = 'm';
						r_list_foreach (list, iter, dbgpid) {
							int n = snprintf (out_buf + length, max_len - length, "%s%x",
								length > 1? ",": "", (unsigned int)dbgpid->pid);
							if (n < 0 || n >= max_len - length) {
								r_list_free (list);
								return -1;
							}
							length += n;
						}
						r_list_free (list);
						if (length == 1) {
							out_buf[0] = 'l';
						}
						out_buf[length] = '\0';
						return length;
					}
				case 'r': // dptr -> return current tid as int
					return core->dbg->tid;
				default:
					return r_core_cmd (core, cmd, 0);
				}
			}
			break;
		case 'r': // dr
			return gdb_cmd_reg (core->dbg, g->registers, cmd + 2, out_buf, max_len);
		default:
			return r_core_cmd (core, cmd, 0);
		}
		break;
	case 'i':
		switch (cmd[1]) {
		case 'f':
		{
			ut64 off, len, sz, namelen;
			RIODesc *desc = core->io->desc;
			if (sscanf (cmd + 2, "%"PFMT64x",%"PFMT64x, &off, &len) != 2) {
				strcpy (out_buf, "E00");
				return 0;
			}
			namelen = desc ? strlen (desc->name) : 0;
			if (off >= namelen) {
				out_buf[0] = 'l';
				return 0;
			}
			sz = R_MIN (max_len, len + 2);
			len = snprintf (out_buf, sz, "l%s", desc ? (desc->name + off) : "");
			if (len >= sz) {
				// There's more left
				out_buf[0] = 'm';
			}
			return 0;
		}
		}
		break;
	case 'm':
	case 'M':
		return gdb_cmd_memory (core, cmd, out_buf, max_len);
	case 'D':
		return r_debug_detach (dbg, g->pid)? 0: -1;
	case 'z':
	case 'Z':
		return gdb_cmd_breakpoint (dbg, cmd);
	default:
		return r_core_cmd (core, cmd, 0);
	}
	return -1;
}

// path = "<port> <file_name>"
static int r_core_rtr_gdb_run(RCore *core, int launch, const char *path) {
	if (!core || !path) {
		return -1;
	}
	path = r_str_trim_head_ro (path);
	if (!*path) {
		R_LOG_ERROR ("gdbserver: Port not specified");
		return -1;
	}
	int p = atoi (path);
	if (p <= 0 || p > 65535) {
		R_LOG_ERROR ("gdbserver: Invalid port: %d", p);
		return -1;
	}
	char port[16];
	snprintf (port, sizeof (port), "%d", p);
	const char *space = strchr (path, ' ');
	const char *filename = space? r_str_trim_head_ro (space): "";
	if (!*filename) {
		R_LOG_ERROR ("gdbserver: File not specified");
		return -1;
	}
	const char *args = strchr (filename, ' ');
	char *file = args? r_str_ndup (filename, args - filename): strdup (filename);
	if (!r_core_file_open (core, file, R_PERM_RX, 0)) {
		R_LOG_ERROR ("Cannot open file (%s)", file);
		free (file);
		return -1;
	}
	r_core_file_reopen_debug (core, args? r_str_trim_head_ro (args): "");
	RSocket *sock = r_socket_new (false);
	if (!sock || !r_socket_listen (sock, port, NULL)) {
		R_LOG_ERROR ("gdbserver: Cannot listen on port: %s", port);
		r_socket_free (sock);
		free (file);
		return -1;
	}
	libgdbr_t *g = R_NEW0 (libgdbr_t);
	if (gdbr_init (g, true) < 0) {
		gdbr_cleanup (g);
		free (g);
		free (file);
		r_socket_free (sock);
		return -1;
	}
	r_socket_free (g->sock);
	g->sock = NULL;
	g->pid = core->dbg->pid;
	int arch = r_sys_arch_id (r_config_get (core->config, "asm.arch"));
	int bits = r_config_get_i (core->config, "asm.bits");
	gdbr_set_architecture (g, arch, bits);
	core->gdbserver_up = 1;
	R_LOG_INFO ("gdbserver started on port: %s, file: %s", port, file);
	free (file);

	for (;;) {
		if (!(g->sock = r_socket_accept (sock))) {
			break;
		}
		g->no_ack = false;
		g->ack_retries = -1;
		g->read_len = 0;
		g->connected = 1;
		int ret = gdbr_server_serve (g, r_core_rtr_gdb_cb, (void*) core);
		r_socket_free (g->sock);
		g->sock = NULL;
		g->connected = 0;
		if (ret < 0) {
			break;
		}
	}
	core->gdbserver_up = 0;
	gdbr_cleanup (g);
	free (g);
	r_socket_free (sock);
	return 0;
}

R_API int r_core_rtr_gdb(RCore *core, int launch, const char *path) {
	int ret;
	if (!r_sandbox_check (R_SANDBOX_GRAIN_NETWORK)) {
		R_LOG_ERROR ("connect disabled in sandbox mode");
		return -1;
	}
	// TODO: do stuff with launch
	if (core->gdbserver_up) {
		R_LOG_INFO ("the gdbserver is already running");
		return -1;
	}
	ret = r_core_rtr_gdb_run (core, launch, path);
	return ret;
}

R_API void r_core_rtr_pushout(RCore *core, const char *input) {
	int fd = atoi (input);
	const char *cmd = NULL;
	char *str = NULL;
	if (fd) {
		for (rtr_n = 0; rtr_host[rtr_n].fd && rtr_n < RTR_MAX_HOSTS - 1; rtr_n++) {
			if (rtr_host[rtr_n].fd->fd != fd) {
				continue;
			}
		}
		if (!(cmd = strchr (input, ' '))) {
			R_LOG_ERROR ("Missing space");
			return;
		}
	} else {
		cmd = input;
	}

	if (!rtr_host[rtr_n].fd || !rtr_host[rtr_n].fd->fd) {
		R_LOG_ERROR ("Unknown host");
		return;
	}

	if (!(str = r_core_cmd_str (core, cmd))) {
		R_LOG_ERROR ("radare_cmd_str returned NULL");
		return;
	}

	switch (rtr_host[rtr_n].proto) {
	case RTR_PROTOCOL_RAP:
		R_LOG_ERROR ("Cannot use '=<' to a rap connection");
		break;
	case RTR_PROTOCOL_UNIX:
		r_socket_write (rtr_host[rtr_n].fd, str, strlen (str));
		break;
	case RTR_PROTOCOL_HTTP:
		R_LOG_TODO ("RTR_PROTOCOL_HTTP");
		break;
	case RTR_PROTOCOL_TCP:
	case RTR_PROTOCOL_UDP:
		r_socket_write (rtr_host[rtr_n].fd, str, strlen (str));
		break;
	default:
		R_LOG_ERROR ("Unknown protocol");
		break;
	}
	free (str);
}

R_API void r_core_rtr_list(RCore *core, int mode) {
	int i;
	PJ *pj = NULL;
	if (mode == 'j') {
		pj = r_core_pj_new (core);
		pj_a (pj);
	}
	for (i = 0; i < RTR_MAX_HOSTS; i++) {
		if (!rtr_host[i].fd) {
			continue;
		}
		const char *proto = rtr_proto_tostring (rtr_host[i].proto);
		if (pj) {
			pj_o (pj);
			pj_ks (pj, "protocol", proto);
			pj_kn (pj, "fd", rtr_host[i].fd->fd);
			pj_ks (pj, "host", rtr_host[i].host);
			pj_kn (pj, "port", rtr_host[i].port);
			pj_ks (pj, "file", rtr_host[i].file);
			pj_end (pj);
		} else if (mode == '*') {
			r_cons_printf (core->cons, "# %d fd:%i %s://%s:%i/%s\n",
				i, rtr_host[i].fd->fd, proto, rtr_host[i].host,
				rtr_host[i].port, rtr_host[i].file);
		} else {
			r_cons_printf (core->cons, "%d fd:%i %s://%s:%i/%s\n",
				i, rtr_host[i].fd->fd, proto, rtr_host[i].host,
				rtr_host[i].port, rtr_host[i].file);
		}
	}
	if (pj) {
		pj_end (pj);
		char *s = pj_drain (pj);
		r_cons_println (core->cons, s);
		free (s);
	}
}

R_API void r_core_rtr_add(RCore *core, const char *_input) {
	char *port, input[1024], *file = NULL, *ptr = NULL;
	int i, timeout, ret;
	RSocket *fd;

	timeout = r_config_get_i (core->config, "http.timeout");
	strncpy (input, _input, sizeof (input) - 4);
	input[sizeof (input) - 4] = '\0';

	int proto = RTR_PROTOCOL_RAP;
	char *host = (char *)r_str_trim_head_ro (input);
	char *pikaboo = strstr (host, "://");
	if (pikaboo) {
		struct {
			const char *name;
			int protocol;
		} uris[7] = {
			{ "tcp", RTR_PROTOCOL_TCP},
			{ "udp", RTR_PROTOCOL_UDP},
			{ "rap", RTR_PROTOCOL_RAP},
			{ "r2p", RTR_PROTOCOL_RAP},
			{ "http", RTR_PROTOCOL_HTTP},
			{ "unix", RTR_PROTOCOL_UNIX},
			{NULL, 0}
		};
		char *s = r_str_ndup (input, pikaboo - input);
		//int nlen = pikaboo - input;
		for (i = 0; uris[i].name; i++) {
			if (r_str_endswith (s, uris[i].name)) {
				proto = uris[i].protocol;
				host = pikaboo + 3;
				break;
			}
		}
		free (s);
	}
	if (host) {
		if (!(ptr = strchr (host, ':'))) {
			ptr = host;
			port = "80";
		} else {
			*ptr++ = '\0';
			port = ptr;
			r_str_trim (port);
		}
	} else {
		port = NULL;
	}
	file = strchr (ptr, '/');
	if (file) {
		*file = 0;
		file = (char *)r_str_trim_head_ro (file + 1);
	} else {
		if (*host == ':' || strstr (host, "://:")) { // listen
			// it's fine to listen without serving a file
		} else {
			file = "cmd/";
			R_LOG_ERROR ("Missing '/'");
			//c:wreturn;
		}
	}

	if (!r_sandbox_check (R_SANDBOX_GRAIN_NETWORK)) {
		R_LOG_ERROR ("sandbox: connect disabled");
		return;
	}

	fd = r_socket_new (false);
	if (!fd) {
		R_LOG_ERROR ("Cannot create new socket");
		return;
	}
	switch (proto) {
	case RTR_PROTOCOL_HTTP:
		{
			int len;
			char *uri = r_str_newf ("http://%s:%s/%s", host, port, file);
			char *str = r_socket_http_get (uri, NULL, NULL, &len);
			if (!str) {
				R_LOG_ERROR ("Cannot find peer");
				r_socket_free (fd);
				return;
			}
			// eprintf ("Connected to: 'http://%s:%s'\n", host, port);
			r_core_return_value (core, R_CMD_RC_SUCCESS);
			free (str);
		}
		break;
	case RTR_PROTOCOL_RAP:
		if (!r_socket_connect_tcp (fd, host, port, timeout)) { //TODO: Use rap.ssl
			R_LOG_ERROR ("Cannot connect to '%s' (%s)", host, port);
			r_socket_free (fd);
			return;
		} else {
			if (r_config_get_b (core->config, "rap.reverse")) {
				R_LOG_WARN ("Remote RAP servers can run commands in this r2 instance. Use -e rap.reverse=false to disable");
			}
			int n = r_socket_rap_client_open (fd, file, 0);
			R_LOG_INFO ("opened as fd = %d", n);
		}
		break;
	case RTR_PROTOCOL_UNIX:
		if (!r_socket_connect_unix (fd, host)) {
			r_core_return_value (core, R_CMD_RC_FAILURE);
			R_LOG_ERROR ("Cannot connect to 'unix://%s'", host);
			r_socket_free (fd);
			return;
		}
		r_core_return_value (core, R_CMD_RC_SUCCESS);
		R_LOG_INFO ("Connected to: 'unix://%s'", host);
		break;
	case RTR_PROTOCOL_TCP:
		if (!r_socket_connect_tcp (fd, host, port, timeout)) { //TODO: Use rap.ssl
			r_core_return_value (core, R_CMD_RC_FAILURE);
			R_LOG_ERROR ("Cannot connect to '%s' (%s)", host, port);
			r_socket_free (fd);
			return;
		}
		r_core_return_value (core, R_CMD_RC_SUCCESS);
		R_LOG_INFO ("Connected to: %s at port %s", host, port);
		break;
	case RTR_PROTOCOL_UDP:
		if (!r_socket_connect_udp (fd, host, port, timeout)) { //TODO: Use rap.ssl
			r_core_return_value (core, R_CMD_RC_FAILURE);
			R_LOG_ERROR ("Cannot connect to '%s' (%s)", host, port);
			r_socket_free (fd);
			return;
		}
		r_core_return_value (core, R_CMD_RC_SUCCESS);
		R_LOG_INFO ("Connected to: %s at port %s", host, port);
		break;
	}
	ret = core->num->value;
	for (i = 0; i < RTR_MAX_HOSTS; i++) {
		if (rtr_host[i].fd) {
			continue;
		}
		rtr_host[i].proto = proto;
		strncpy (rtr_host[i].host, host, sizeof (rtr_host[i].host)-1);
		rtr_host[i].port = r_num_get (core->num, port);
		if (!file) {
			file = "";
		}
		strncpy (rtr_host[i].file, file, sizeof (rtr_host[i].file)-1);
		rtr_host[i].fd = fd;
		rtr_n = i;
		break;
	}
	r_core_return_value (core, ret);
	// double free wtf is freed this here? r_socket_free (fd);
	//r_core_rtr_list (core);
}

R_API void r_core_rtr_remove(RCore *core, const char *input) {
	int i;

	if (isdigit (input[0])) {
		i = r_num_math (core->num, input);
		if (i >= 0 && i < RTR_MAX_HOSTS) {
			r_socket_free (rtr_host[i].fd);
			rtr_host[i].fd = NULL;
		}
	} else {
		for (i = 0; i < RTR_MAX_HOSTS; i++) {
			if (rtr_host[i].fd) {
				r_socket_free (rtr_host[i].fd);
				rtr_host[i].fd = NULL;
			}
		}
		memset (rtr_host, '\0', RTR_MAX_HOSTS * sizeof (RCoreRtrHost));
		rtr_n = 0;
	}
}

R_API void r_core_rtr_event(RCore *core, const char *input) {
	RCorePriv *priv = core->priv;
	// creates a fifo in the temporary directory and replaces the stderr of the process
	if (r_sandbox_enable (false)) {
		R_LOG_ERROR ("The === command is disabled in sandbox mode");
		return;
	}
#if R2__UNIX__ && !__wasi__
	if (*input == '-') {
		if (!strcmp (input + 1, "errmsg") && priv->errmsg_tmpfile) {
			dup2 (priv->errmsg_stderr, 2);
			close (priv->errmsg_stderr);
			close (priv->errmsg_fd);
			r_file_rm (priv->errmsg_tmpfile);
			R_FREE (priv->errmsg_tmpfile);
		}
		return;
	}
	if (!strcmp (input, "errmsg")) {
		// TODO: support udp, tcp, rap, ...
		if (priv->errmsg_tmpfile) {
			R_LOG_ERROR ("Already redirected to %s", priv->errmsg_tmpfile);
			return;
		}
		char *f = r_file_temp ("errmsg");
		r_file_rm (f);
		if (mkfifo (f, 0600) == -1) {
			r_sys_perror ("mkfifo");
			free (f);
			return;
		}
		int fd = open (f, O_RDWR);
		if (fd == -1) {
			R_LOG_ERROR ("Cannot open fifo: %s", f);
			r_file_rm (f);
			free (f);
			return;
		}
		r_cons_println (core->cons, f);
		priv->errmsg_stderr = dup (2);
		dup2 (fd, 2);
		priv->errmsg_fd = fd;
		priv->errmsg_tmpfile = f;
		return;
	}
#else
	if (!strcmp (input, "errmsg") || !strcmp (input, "-errmsg")) {
		R_LOG_ERROR ("Not supported for your platform");
		return;
	}
#endif
	R_LOG_INFO ("Input (%s)", input);
	R_LOG_INFO ("Event types: errmsg, stdin, stdout, stderr, #fdn");
}

R_API void r_core_rtr_session(RCore *core, const char *input) {
	__rtr_shell (core, atoi (input));
}

static bool r_core_rtr_rap_run(RCore *core, const char *input) {
	char *file = r_str_newf ("rap://%s", input);
	int flags = R_PERM_RW;
	RIODesc *fd = r_io_open_nomap (core->io, file, flags, 0644);
	RConsContext *c = core->cons->context;
	if (fd) {
		if (r_io_desc_info (fd).listener) {
			if (!r_core_serve (core, fd)) {
				c->breaked = true;
			}
			r_io_desc_close (fd);
			// avoid double free, we are not the owners of this fd so we can't destroy it
			//r_io_desc_free (fd);
		}
	} else {
		c->breaked = true;
	}
	return !c->breaked;
}

static RThreadFunctionRet r_core_rtr_rap_thread(RThread *th) {
	if (!th) {
		return false;
	}
	RapThread *rt = th->user;
	if (!rt || !rt->core) {
		return false;
	}
	return r_core_rtr_rap_run (rt->core, rt->input) ? R_TH_REPEAT : R_TH_STOP;
}

R_API void r_core_rtr_cmd(RCore *core, const char *input) {
	RCorePriv *priv = core->priv;
	unsigned int cmd_len = 0;
	int fd = atoi (input);
	if (!fd && *input != '0') {
		fd = -1;
	}
	const char *cmd = strchr (r_str_trim_head_ro (input), ' ');
	if (cmd) {
		cmd ++;
		cmd_len = strlen (cmd);
	}
	// "=:"
	if (*input == ':' && !strchr (input + 1, ':')) {
		void *bed = r_cons_sleep_begin (core->cons);
		r_core_rtr_rap_run (core, input);
		r_cons_sleep_end (core->cons, bed);
		return;
	}

	if (*input == '&') { // "=h&" "=&:9090" -> start in background using taskmode
		if (r_sandbox_enable (false)) {
			R_LOG_ERROR ("Background RAP servers are disabled in sandbox mode");
			return;
		}
		if (priv->rapthread) {
			R_LOG_INFO ("RAP Thread is already running");
			R_LOG_INFO ("This is experimental and probably buggy. Use at your own risk");
		} else {
			// Use core tasks so it honors cfg.taskmode
			RapThread *RT = R_NEW0 (RapThread);
			RT->core = core;
			RT->input = strdup (input + 1);
			// Submit background task; empty cmd label
			RCoreTask *t = r_core_task_submit (core, "rap&", (RCoreTaskCallback)r_core_rtr_rap_thread, RT, false, -1);
			if (t) {
				R_LOG_INFO ("Background rap server started (task %d)", r_core_task_id (t));
			}
		}
		return;
	}

	if (fd != -1) {
		if (fd >= 0 && fd < RTR_MAX_HOSTS) {
			rtr_n = fd;
		} else {
			fd = -1;
		}
	} else {
		// XXX
		cmd = input;
	}

	if (!rtr_host[rtr_n].fd) {
		R_LOG_ERROR ("Unknown host");
		r_core_return_value (core, R_CMD_RC_FAILURE);
		return;
	}

	if (rtr_host[rtr_n].proto == RTR_PROTOCOL_TCP) {
		RCoreRtrHost *rh = &rtr_host[rtr_n];
		RSocket *s = rh->fd;
		if (cmd_len < 1 || cmd_len > 16384) {
			return;
		}
		r_socket_close (s);
		r_strf_var (portstr, 32, "%d", rh->port);
		if (!r_socket_connect (s, rh->host, portstr, R_SOCKET_PROTO_TCP, 0)) {
			// the socket is owned by the host table until '=-', keep it (closed) for the next retry
			R_LOG_ERROR ("Cannot connect to '%s' (%d)", rh->host, rh->port);
			r_core_return_value (core, R_CMD_RC_FAILURE);
			return;
		}
		r_socket_write (s, (ut8*)cmd, cmd_len);
		r_socket_write (s, "\n", 2);
		int maxlen = 4096; // r_read_le32 (blen);
		char *cmd_output = calloc (1, maxlen + 1);
		if (!cmd_output) {
			R_LOG_ERROR ("Allocating cmd output");
			return;
		}
		(void)r_socket_read_block (s, (ut8*)cmd_output, maxlen);
		//ensure the termination
		r_socket_close (s);
		cmd_output[maxlen] = 0;
		r_cons_println (core->cons, cmd_output);
		free ((void *)cmd_output);
		return;
	}

	if (rtr_host[rtr_n].proto == RTR_PROTOCOL_HTTP) {
		RCoreRtrHost *rh = &rtr_host[rtr_n];
		if (cmd_len < 1 || cmd_len > 16384) {
			return;
		}
		int len;
		char *uri = r_str_newf ("http://%s:%d/cmd/%s", rh->host, rh->port, cmd);
		char *str = r_socket_http_get (uri, NULL, NULL, &len);
		if (!str) {
			R_LOG_ERROR ("Cannot find '%s'", uri);
			return;
		}
		r_core_return_value (core, R_CMD_RC_SUCCESS);
		str[len] = 0;
		r_cons_print (core->cons, str);
		free ((void *)str);
		free ((void *)uri);
		return;
	}

	if (rtr_host[rtr_n].proto == RTR_PROTOCOL_RAP) {
		r_core_return_value (core, R_CMD_RC_SUCCESS);
		cmd = r_str_trim_head_ro (cmd);
		RSocket *fh = rtr_host[rtr_n].fd;
		if (!strlen (cmd)) {
			// just check if we can connect
			r_socket_close (fh);
			return;
		}
		char *cmd_output = r_socket_rap_client_command (fh, cmd, &core->anal->coreb);
		r_cons_println (core->cons, cmd_output);
		free (cmd_output);
		return;
	}
	R_LOG_ERROR ("Unknown protocol");
}

// TODO: support len for binary data?
R_API char *r_core_rtr_cmds_query(RCore *core, const char *host, const char *port, const char *cmd) {
	RSocket *s = r_socket_new (0);
	const int timeout = 0;
	char *rbuf = NULL;
	int retries = 6;
	ut8 buf[1024];

	for (; retries > 0; r_sys_usleep (10 * 1000)) {
		if (r_socket_connect (s, host, port, R_SOCKET_PROTO_TCP, timeout)) {
			break;
		}
		retries--;
	}
	if (retries > 0) {
		rbuf = strdup ("");
		r_socket_write (s, (void*)cmd, strlen (cmd));
		//r_socket_write (s, "px\n", 3);
		for (;;) {
			int ret = r_socket_read (s, buf, sizeof (buf) - 1);
			if (ret < 1) {
				break;
			}
			buf[ret] = 0;
			rbuf = r_str_append (rbuf, (const char *)buf);
		}
	} else {
		R_LOG_ERROR ("Cannot connect");
	}
	r_socket_free (s);
	return rbuf;
}

#if HAVE_LIBUV

typedef struct rtr_cmds_context_t {
	uv_tcp_t server;
	RVecUVTcpPtr clients;
	void *bed;
} rtr_cmds_context;

typedef struct rtr_cmds_client_context_t {
	RCore *core;
	char buf[4096];
	char *res;
	size_t len;
	uv_tcp_t *client;
} rtr_cmds_client_context;

static void rtr_cmds_client_close(uv_tcp_t *client, bool remove) {
	uv_loop_t *loop = client->loop;
	rtr_cmds_context *context = loop->data;
	if (remove) {
		size_t i;
		for (i = 0; i < RVecUVTcpPtr_length (&context->clients); i++) {
			uv_tcp_t **slot = RVecUVTcpPtr_at (&context->clients, i);
			if (slot && *slot == client) {
				RVecUVTcpPtr_remove (&context->clients, i);
				break;
			}
		}
	}
	rtr_cmds_client_context *client_context = client->data;
	uv_close ((uv_handle_t *) client, (uv_close_cb) free);
	free (client_context->res);
	free (client_context);
}

static void rtr_cmds_alloc_buffer(uv_handle_t *handle, size_t suggested_size, uv_buf_t *buf) {
	rtr_cmds_client_context *context = handle->data;
	buf->base = context->buf + context->len;
	buf->len = sizeof (context->buf) - context->len - 1;
}

static void rtr_cmds_write(uv_write_t *req, int status) {
	rtr_cmds_client_context *context = req->data;
	if (status) {
		R_LOG_ERROR ("Cannot write %s", uv_strerror (status));
	}
	free (req);
	rtr_cmds_client_close (context->client, true);
}

static void rtr_cmds_read(uv_stream_t *client, ssize_t nread, const uv_buf_t *buf) {
	rtr_cmds_context *context = client->loop->data;
	rtr_cmds_client_context *client_context = client->data;

	if (nread < 0) {
		if (nread != UV_EOF) {
			R_LOG_ERROR ("Failed to read: %s", uv_err_name ((int) nread));
		}
		rtr_cmds_client_close ((uv_tcp_t *) client, true);
		return;
	} else if (nread == 0) {
		return;
	}
	RCore *core = client_context->core;

	buf->base[nread] = '\0';
	char *end = strchr (buf->base, '\n');
	if (!end) {
		return;
	}
	*end = '\0';

	r_cons_sleep_end (core->cons, context->bed);
	client_context->res = r_core_cmd_str (client_context->core, (const char *)client_context->buf);
	context->bed = r_cons_sleep_begin (core->cons);

	if (!client_context->res || !*client_context->res) {
		free (client_context->res);
		client_context->res = strdup ("\n");
	}

	if (!client_context->res || (!r_config_get_b (client_context->core->config, "scr.prompt") &&
				 !strcmp ((char *)buf, "q!")) ||
				 !strcmp ((char *)buf, ".--")) {
		rtr_cmds_client_close ((uv_tcp_t *) client, true);
		return;
	}

	uv_write_t *req = R_NEW (uv_write_t);
	req->data = client_context;
	uv_buf_t wrbuf = uv_buf_init (client_context->res, (unsigned int) strlen (client_context->res));
	uv_write (req, client, &wrbuf, 1, rtr_cmds_write);
	uv_read_stop (client);
}

static void rtr_cmds_new_connection(uv_stream_t *server, int status) {
	if (status < 0) {
		R_LOG_ERROR ("New connection failed: %s", uv_strerror (status));
		return;
	}

	rtr_cmds_context *context = server->loop->data;

	uv_tcp_t *client = R_NEW (uv_tcp_t);

	uv_tcp_init (server->loop, client);
	if (uv_accept (server, (uv_stream_t *)client) == 0) {
		rtr_cmds_client_context *client_context = R_NEW (rtr_cmds_client_context);
		client_context->core = server->data;
		client_context->len = 0;
		client_context->buf[0] = '\0';
		client_context->res = NULL;
		client_context->client = client;
		client->data = client_context;
		uv_read_start ((uv_stream_t *)client, rtr_cmds_alloc_buffer, rtr_cmds_read);
		RVecUVTcpPtr_push_back (&context->clients, &client);
	} else {
		uv_close ((uv_handle_t *)client, NULL);
	}
}

static void rtr_cmds_stop(uv_async_t *handle) {
	uv_close ((uv_handle_t *) handle, NULL);

	rtr_cmds_context *context = handle->loop->data;

	uv_close ((uv_handle_t *) &context->server, NULL);

	uv_tcp_t **it;
	R_VEC_FOREACH (&context->clients, it) {
		uv_tcp_t *client = *it;
		rtr_cmds_client_close (client, false);
	}
}

static void rtr_cmds_break(uv_async_t *async) {
	uv_async_send (async);
}

R_API bool r_core_rtr_cmds(RCore *core, const char *port) {
	if (!port || port[0] == '?') {
		r_cons_printf (core->cons, "Usage: .:[tcp-port]    run r2 commands for clients\n");
		return false;
	}

	uv_loop_t *loop = R_NEW (uv_loop_t);
	uv_loop_init (loop);

	rtr_cmds_context context;
	RVecUVTcpPtr_init (&context.clients);
	loop->data = &context;

	context.server.data = core;
	uv_tcp_init (loop, &context.server);

	struct sockaddr_in addr;
	int porti = r_socket_port_by_name (port);
	const char *http_bind = r_config_get (core->config, "http.bind");
	const bool local = R_STR_ISEMPTY (http_bind) || r_str_startswith (http_bind, "local");
	uv_ip4_addr (local ? "127.0.0.1" : "0.0.0.0", porti, &addr);

	uv_tcp_bind (&context.server, (const struct sockaddr *) &addr, 0);
	int r = uv_listen ((uv_stream_t *)&context.server, 32, rtr_cmds_new_connection);
	if (r) {
		R_LOG_ERROR ("Failed to listen: %s", uv_strerror (r));
	} else {
		uv_async_t stop_async;
		uv_async_init (loop, &stop_async, rtr_cmds_stop);

		r_cons_break_push (core->cons, (RConsBreak) rtr_cmds_break, &stop_async);
		context.bed = r_cons_sleep_begin (core->cons);
		uv_run (loop, UV_RUN_DEFAULT);
		r_cons_sleep_end (core->cons, context.bed);
		r_cons_break_pop (core->cons);
	}
	uv_loop_close (loop);
	free (loop);
	RVecUVTcpPtr_clear (&context.clients);
	return true;
}

#else

R_API bool r_core_rtr_cmds(RCore *core, const char * R_NULLABLE port) {
	R_RETURN_VAL_IF_FAIL (core, false);
	RCorePriv *priv = core->priv;
	ut8 buf[4097];
	RSocket *ch = NULL;
	int i, ret;
	char *str;

	if (!port || port[0] == '?') {
		r_cons_printf (core->cons, "Usage: .:[tcp-port]    run r2 commands for clients\n");
		return false;
	}

	RSocket *s = r_socket_new (0);
	const char *http_bind = r_config_get (core->config, "http.bind");
	const bool local = R_STR_ISEMPTY (http_bind) || r_str_startswith (http_bind, "local");
	s->local = local;

	if (!r_socket_listen (s, port, NULL)) {
		R_LOG_ERROR ("listening on port %s", port);
		r_socket_free (s);
		return false;
	}

	R_LOG_INFO ("Listening for commands on port %s", port);
	priv->listenport = port;
	r_cons_break_push (core->cons, (RConsBreak)r_core_rtr_http_stop, core);
	for (;;) {
		if (r_cons_is_breaked (core->cons)) {
			break;
		}
		void *bed = r_cons_sleep_begin (core->cons);
		ch = r_socket_accept (s);
		buf[0] = 0;
		ret = r_socket_read (ch, buf, sizeof (buf) - 1);
		r_cons_sleep_end (core->cons, bed);
		if (ret > 0) {
			buf[ret] = 0;
			for (i = 0; buf[i]; i++) {
				if (buf[i] == '\n') {
					buf[i] = buf[i + 1]? ';': '\0';
				}
			}
			if ((!r_config_get_b (core->config, "scr.prompt") && !strcmp ((char *)buf, "q!")) || !strcmp ((char *)buf, ".--")) {
				r_socket_close (ch);
				break;
			}
			str = r_core_cmd_str (core, (const char *)buf);
			bed = r_cons_sleep_begin (core->cons);
			if (str && *str)  {
				r_socket_write (ch, str, strlen (str));
			} else {
				r_socket_write (ch, "\n", 1);
			}
			r_cons_sleep_end (core->cons, bed);
			free (str);
		}
		r_socket_close (ch);
		r_socket_free (ch);
		ch = NULL;
	}
	r_cons_break_pop (core->cons);
	r_socket_free (s);
	r_socket_free (ch);
	return true;
}

#endif

/* Session registration API - used to track HTTP sessions for r2agent -L */
// writes <tmp>/r2/<pid>.pid without following symlinks, returns its path
R_API char *r_core_session_pidfile_write(const char *data) {
	char *tmpdir = r_file_tmpdir ();
	char *dir = r_str_newf ("%s/r2", tmpdir);
	char *fn = r_str_newf ("%s/%d.pid", dir, r_sys_getpid ());
	bool ok = false;
	r_sys_mkdir (dir);
#if R2__UNIX__ && !__wasi__
	struct stat st;
	if (lstat (dir, &st) || !S_ISDIR (st.st_mode) || st.st_uid != geteuid ()) {
		R_LOG_WARN ("Refusing to use session directory %s: not a directory owned by the current user", dir);
	} else {
		// a leftover file with our pid is stale, unlink removes symlinks without following them
		unlink (fn);
		int fd = r_sandbox_open (fn, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
		if (fd != -1) {
			const size_t len = strlen (data);
			ok = write (fd, data, len) == (ssize_t)len;
			close (fd);
			if (!ok) {
				unlink (fn);
			}
		}
	}
#else
	ok = r_file_dump (fn, (const ut8 *)data, strlen (data), false);
#endif
	free (dir);
	free (tmpdir);
	if (!ok) {
		R_FREE (fn);
	}
	return fn;
}

R_API bool r_core_session_register(RCore *core, const char *uri, int port) {
	R_RETURN_VAL_IF_FAIL (core && uri, false);
	/* Get filename or project name for context */
	char *filename = NULL;
	if (core->io && core->io->desc && core->io->desc->uri) {
		filename = strdup (core->io->desc->uri);
	} else if (core->io && core->io->desc && core->io->desc->name) {
		filename = strdup (r_file_basename (core->io->desc->name));
	} else if (core->prj && core->prj->name) {
		filename = strdup (core->prj->name);
	} else {
		R_LOG_WARN ("Session without a file name");
		filename = strdup ("");
	}

	/* Store URI and filename separated by # for parsing */
	char *suri = r_str_newf ("%s://%s:%d/cmd#%s", uri,
		r_config_get (core->config, "http.bind"), port, filename);
	char *fn = r_core_session_pidfile_write (suri);
	if (fn) {
		/* Store pidfile path in core for cleanup */
		free (core->sessionfile);
		core->sessionfile = fn;
	}
	free (suri);
	free (filename);
	return fn != NULL;
}

R_API bool r_core_session_unregister(RCore *core) {
	if (!core || !core->sessionfile) {
		return false;
	}
	r_file_rm (core->sessionfile);
	free (core->sessionfile);
	core->sessionfile = NULL;
	return true;
}
