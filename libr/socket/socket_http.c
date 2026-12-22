/* radare - LGPL - Copyright 2011-2026 - pancake */

#include <r_socket.h>
#include <r_util.h>
#include "socket_io.h"

#if !R2_NETWORK
R_API char *r_socket_http_post(const char *url, const char **headers, const char *data, int *code, int *rlen) {
	if (code) {
		*code = 0;
	}
	if (rlen) {
		*rlen = 0;
	}
	return NULL;
}

R_API char *r_socket_http_get(const char *url, const char **headers, int *code, int *rlen) {
	return r_socket_http_post (url, headers, NULL, code, rlen);
}

R_API bool r_socket_http_download(const char *url, const char **headers, const char *filepath) {
	return false;
}
#else
#if R2__WINDOWS__
#include <wininet.h>
#endif

#if R2_WASM_BROWSER || R2_WASM_HTTP
extern char *r2_js_http_request(int post, const char *url, const char *headers, const char *data, int *code, int *rlen) __attribute__((import_module("r2"), import_name("http_request")));

static char *socket_http_request(int post, const char *url, const char **headers, const char *data, int *code, int *rlen) {
	size_t count = 0;
	if (headers) {
		while (headers[count]) {
			count++;
		}
	}
	char *fields = r_str_array_join (headers, count, "\n");
	char *res = r2_js_http_request (post, url, fields, data, code, rlen);
	free (fields);
	return res;
}
#endif

#include "socket_http_fscmd.inc.c"

#define SOCKET_HTTP_MAX_HEADER_LENGTH 0x2000
#define SOCKET_HTTP_MAX_REDIRECTS 5

static bool socket_http_requires_curl(const char *url) {
#if !HAVE_LIB_SSL && !R2__WINDOWS__
	return r_str_startswith (url, "https://");
#else
	return false;
#endif
}

/* Check sandbox network permission for URL or host */
static bool socket_http_sandbox_check(const char *url_or_host) {
#if R2_WASM_BROWSER || R2_WASM_HTTP
	// Host HTTP clients may follow redirects beyond the initial host.
	return r_sandbox_check (R_SANDBOX_GRAIN_SOCKET) && r_sandbox_check (R_SANDBOX_GRAIN_NETWORK);
#else
	if (r_sandbox_check (R_SANDBOX_GRAIN_NETWORK)) {
		return true;
	}
	if (socket_http_requires_curl (url_or_host) || !r_sandbox_check_connect (url_or_host)) {
		R_LOG_ERROR ("sandbox: network access denied for '%s'", url_or_host);
		return false;
	}
	return true;
#endif
}

static bool socket_http_use_curl(const char *url) {
	return r_sandbox_check (R_SANDBOX_GRAIN_NETWORK)
		&& (r_sys_getenv_asbool ("R2_CURL") || socket_http_requires_curl (url));
}

typedef struct {
	char *host;
	char *port;
	char *path;
} SocketHttpUrl;

static void socket_http_url_fini(SocketHttpUrl *u) {
	free (u->host);
	free (u->port);
	free (u->path);
}

// split the authority like r_sandbox_check_localhost does, so the checked host is the connected one
static bool socket_http_url_parse(SocketHttpUrl *u, const char *url, bool ssl) {
	const char *authority = strstr (url, "://");
	if (!authority) {
		R_LOG_ERROR ("Invalid URI");
		return false;
	}
	authority += 3;
	const size_t authority_len = strcspn (authority, "/?#");
	char *hostport = r_str_ndup (authority, authority_len);
	if (!hostport) {
		return false;
	}
	char *at = strrchr (hostport, '@');
	char *host = at? at + 1: hostport;
	char *port = NULL;
	if (*host == '[') {
		char *end = strchr (++host, ']');
		port = end? end + 1: NULL;
		if (!end || (*port && *port != ':')) {
			R_LOG_ERROR ("Invalid IPv6 host in URI");
			free (hostport);
			return false;
		}
		*end = 0;
	} else {
		port = strchr (host, ':');
	}
	if (port && *port == ':') {
		*port++ = 0;
	}
	const char *path = authority + authority_len;
	if (*path == '/') {
		path++;
	}
	u->host = strdup (host);
	u->port = strdup (R_STR_ISNOTEMPTY (port)? port: ssl? "443": "80");
	u->path = r_str_ndup (path, strcspn (path, "#"));
	free (hostport);
	if (R_STR_ISEMPTY (u->host) || !u->port || !u->path) {
		socket_http_url_fini (u);
		return false;
	}
	return true;
}

static bool socket_http_append_headers(RStrBuf *sb, const char **headers, bool post, bool close_connection) {
	bool content_type = false;
	for (; headers && *headers; headers++) {
		const char *header = *headers;
		if (!*header) {
			continue;
		}
		content_type |= !r_str_ncasecmp (header, "Content-Type:", 13);
		close_connection &= r_str_ncasecmp (header, "Connection:", 11) != 0;
		if (!r_strbuf_appendf (sb, "%s\r\n", header)) {
			return false;
		}
	}
	return (!post || content_type || r_strbuf_append (sb, "Content-Type: application/x-www-form-urlencoded\r\n"))
		&& (!close_connection || r_strbuf_append (sb, "Connection: close\r\n"))
		&& r_strbuf_append (sb, "\r\n");
}

static inline int socket_http_read(RSocket *s, char *buf, int len, const SocketIOControl *control) {
	return control? socket_read_controlled (s, (ut8 *)buf, len, control): r_socket_read (s, (ut8 *)buf, len);
}

static int socket_http_read_line(RSocket *s, char *line, int max, const SocketIOControl *control) {
	int i;
	for (i = 0; i < max; i++) {
		if (socket_http_read (s, line + i, 1, control) != 1 || !line[i]) {
			break;
		}
		if (line[i] == '\n') {
			line[i && line[i - 1] == '\r'? i - 1: i] = 0;
			return i + 1;
		}
	}
	return 0;
}

static int socket_http_parse_length(const char *text, int base) {
	const char *digits = base == 10? "0123456789": "0123456789abcdefABCDEF";
	size_t n = strspn (text, digits);
	if (!n) {
		return -1;
	}
	const char *rest = r_str_trim_head_ro (text + n);
	if (*rest && (base == 10 || *rest != ';')) {
		return -1;
	}
	ut64 len = strtoull (text, NULL, base);
	return len <= INT_MAX? (int)len: -1;
}

static bool socket_http_append_body(RSocket *s, RStrBuf *body, int len, bool allow_partial, const SocketIOControl *control) {
	char buf[4096];
	while (len) {
		int n = socket_http_read (s, buf, len < 0? sizeof (buf): R_MIN (len, sizeof (buf)), control);
		if (n <= 0) {
			return allow_partial || (len < 0 && !n);
		}
		if (r_strbuf_length (body) > INT_MAX - n || !r_strbuf_append_n (body, buf, n)) {
			return false;
		}
		if (len > 0) {
			len -= n;
		}
	}
	return true;
}

static bool socket_http_read_chunks(RSocket *s, RStrBuf *body, char *line, const SocketIOControl *control) {
	while (socket_http_read_line (s, line, SOCKET_HTTP_MAX_HEADER_LENGTH, control)) {
		int len = socket_http_parse_length (line, 16);
		if (len < 0) {
			break;
		}
		if (!len) {
			int n, remaining = SOCKET_HTTP_MAX_HEADER_LENGTH;
			do {
				n = socket_http_read_line (s, line, remaining, control);
				remaining -= n;
			} while (n && *line);
			return n != 0;
		}
		if (!socket_http_append_body (s, body, len, false, control)
				|| !socket_http_read_line (s, line, 2, control) || *line) {
			break;
		}
	}
	return false;
}

static bool socket_http_redirect_status(int status) {
	return (status >= 300 && status <= 303) || status == 307 || status == 308;
}

static char *socket_http_answer(RSocket *s, int *code, int *rlen, char **location, const SocketIOControl *control) {
	if (!control) {
		if (r_socket_ready (s, 1, 0) != 1) {
			return NULL;
		}
		r_socket_block_time (s, true, 1, 0);
	}
	char *line = malloc (SOCKET_HTTP_MAX_HEADER_LENGTH);
	if (!line) {
		return NULL;
	}
	char *res = NULL, *redirect = NULL;
	RStrBuf body = {0};
	int status, length, n, remaining = SOCKET_HTTP_MAX_HEADER_LENGTH;
	bool chunked, has_body;
	do {
		n = socket_http_read_line (s, line, remaining, control);
		if (!n || sscanf (line, "HTTP/%*s %3d", &status) != 1 || status < 100 || status > 599) {
			goto beach;
		}
		length = -1;
		chunked = false;
		has_body = status >= 200 && status != 204 && status != 304;
		do {
			remaining -= n;
			n = socket_http_read_line (s, line, remaining, control);
			if (!n) {
				goto beach;
			}
			if (!has_body) {
				continue;
			}
			if (!r_str_ncasecmp (line, "Content-Length:", 15)) {
				const int len = socket_http_parse_length (r_str_trim_head_ro (line + 15), 10);
				if (len < 0 || (length >= 0 && length != len)) {
					goto beach;
				}
				length = len;
			} else if (!r_str_ncasecmp (line, "Transfer-Encoding:", 18)) {
				r_str_trim (line + 18);
				if (chunked || r_str_casecmp (line + 18, "chunked")) {
					goto beach;
				}
				chunked = true;
			} else if (!redirect && socket_http_redirect_status (status) && !r_str_ncasecmp (line, "Location:", 9)) {
				r_str_trim (line + 9);
				redirect = strdup (line + 9);
				if (!redirect) {
					goto beach;
				}
			}
		} while (*line);
		remaining -= n;
	} while (status < 200 && status != 101);
	if (code) {
		*code = status;
	}
	if (redirect) {
		*location = redirect;
		redirect = NULL;
	} else if (!has_body || (chunked? socket_http_read_chunks (s, &body, line, control)
			: socket_http_append_body (s, &body, length, !control, control))) {
		const size_t size = r_strbuf_length (&body);
		res = malloc (size + 1);
		if (res) {
			memcpy (res, r_strbuf_get (&body), size + 1);
			if (rlen) {
				*rlen = size;
			}
		}
	}
beach:
	free (redirect);
	free (line);
	r_strbuf_fini (&body);
	return res;
}

static bool socket_http_write(RSocket *s, const char *buf, int len, const SocketIOControl *control) {
	while (len > 0) {
		int n = control? socket_write_controlled (s, buf, len, control): r_socket_write (s, buf, len);
		if (n < 1) {
			return false;
		}
		buf += n;
		len -= n;
	}
	return true;
}

static char *socket_http_get_recursive(const char *url, const char **headers, int *code, int *rlen, ut32 redirections, const SocketIOControl *control, const RSocketHTTPClientOptions *options);

static char *socket_http_native(const char *url, const char **headers, const char *data, int *code, int *rlen, ut32 redirections, const SocketIOControl *control) {
	const bool ssl = r_str_startswith (url, "https://");
	const size_t length = data? strlen (data): 0;
	if ((ssl && !HAVE_LIB_SSL) || length > INT_MAX
			|| (control && !ssl && !r_str_startswith (url, "http://"))) {
		return NULL;
	}
	SocketHttpUrl u = {0};
	if (!socket_http_url_parse (&u, url, ssl)) {
		return NULL;
	}
	RSocket *s = r_socket_new (ssl);
	char *response = NULL, *location = NULL;
	if (!s) {
		goto beach;
	}
	if (!(control? socket_connect_tcp_controlled (s, u.host, u.port, control): r_socket_connect_tcp (s, u.host, u.port, 0))) {
		R_LOG_ERROR ("Cannot connect to %s:%s", u.host, u.port);
		goto beach;
	}
	const bool ipv6 = strchr (u.host, ':');
	RStrBuf sb = {0};
	const bool sent = r_strbuf_appendf (&sb, "%s /%s HTTP/1.%c\r\n"
		"User-Agent: radare2 " R2_VERSION "\r\n"
		"Accept: */*\r\n"
		"Host: %s%s%s:%s\r\n", data? "POST": "GET", u.path, data? '0': '1',
		ipv6? "[": "", u.host, ipv6? "]": "", u.port)
		&& (!data || r_strbuf_appendf (&sb, "Content-Length: %d\r\n", (int)length))
		&& socket_http_append_headers (&sb, headers, data != NULL, control != NULL)
		&& r_strbuf_length (&sb) <= INT_MAX
		&& socket_http_write (s, r_strbuf_get (&sb), r_strbuf_length (&sb), control);
	r_strbuf_fini (&sb);
	if (sent && socket_http_write (s, data, length, control)) {
		response = socket_http_answer (s, code, rlen, &location, control);
	}
beach:
	if (control) {
		r_socket_close_fd (s);
	}
	r_socket_free (s);
	if (location) {
		if (!redirections) {
			R_LOG_ERROR ("Too many redirects");
		} else {
			const char *scheme = ssl? "https": "http";
			const bool ipv6 = strchr (u.host, ':');
			const char *next = location;
			char *absolute = NULL;
			if (r_str_startswith (location, "//")) {
				next = absolute = r_str_newf ("%s:%s", scheme, location);
			} else if (*location == '/') {
				next = absolute = r_str_newf ("%s://%s%s%s:%s%s", scheme,
					ipv6? "[": "", u.host, ipv6? "]": "", u.port, location);
			}
			if (R_STR_ISNOTEMPTY (next)) {
				response = socket_http_get_recursive (next, NULL, code, rlen, redirections - 1, control, NULL);
			}
			free (absolute);
		}
		free (location);
	}
	socket_http_url_fini (&u);
	return response;
}

static char *socket_http_controlled(const char *url, const char **headers, const char *data, const RSocketHTTPClientOptions *options, int *code, int *rlen, bool native_only) {
	SocketIOControl control = { .options = options, .native_only = native_only };
	if (options && options->timeout_ms) {
		control.deadline = r_time_now_mono () + (ut64)options->timeout_ms * 1000;
	}
	if (!socket_io_active (&control)) {
		return NULL;
	}
	int status = 0, length = 0;
	char *body = socket_http_native (url, headers, data, &status, &length, data? 0: SOCKET_HTTP_MAX_REDIRECTS, &control);
	if (!body || !socket_io_active (&control)) {
		free (body);
		return NULL;
	}
	if (code) {
		*code = status;
	}
	if (rlen) {
		*rlen = length;
	}
	return body;
}

#if R2__WINDOWS__
static char *http_get_w32(const char *url, int *code, int *rlen) {
	HINTERNET hInternet = InternetOpenA ("radare2 " R2_VERSION, INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
	if (!hInternet) {
		r_sys_perror ("InternetOpenA");
		return NULL;
	}
	HINTERNET hOpenUrl = InternetOpenUrlA (hInternet, url, NULL, 0, 0, 0);
	if (!hOpenUrl) {
		r_sys_perror ("InternetOpenUrlA");
		InternetCloseHandle (hInternet);
		return NULL;
	}

	char *ret = NULL;
	size_t read_sz = 0x100000;
	DWORD r = 0, w = 0;
	bool res = true;
	do {
		w += r;
		if (!res && GetLastError () == ERROR_INSUFFICIENT_BUFFER) {
			read_sz *= 2;
		}
		char *tmp = realloc (ret, read_sz + w);
		if (!tmp) {
			R_FREE (ret);
			goto exit;
		}
		ret = tmp;
	} while (! (res = InternetReadFile (hOpenUrl, ret + w, read_sz, &r)) || r);

	if (res) {
		char *tmp = realloc (ret, (size_t)w + 1);
		if (tmp) {
			ret = tmp;
			ret[w] = 0;
		} else {
			R_FREE (ret);
		}
	} else {
		R_FREE (ret);
	}

exit:
	if (rlen) {
		*rlen = w;
	}
	if (code && w) {
		*code = 200;
	}
	InternetCloseHandle (hInternet);
	InternetCloseHandle (hOpenUrl);
	return ret;
}
#endif

static char *socket_http_get_recursive(const char *url, const char **headers, int *code, int *rlen, ut32 redirections, const SocketIOControl *control, const RSocketHTTPClientOptions *options) {
	if (code) {
		*code = 0;
	}
	if (rlen) {
		*rlen = 0;
	}
	/* Check sandbox network permission */
	if (!socket_http_sandbox_check (url)) {
		return NULL;
	}
	if (control) {
		if (!socket_io_active (control)) {
			return NULL;
		}
		if (control->native_only) {
			return socket_http_native (url, headers, NULL, code, rlen, redirections, control);
		}
	}
#if R2_WASM_BROWSER || R2_WASM_HTTP
	return socket_http_request (false, url, headers, NULL, code, rlen);
#elif __wasi__
	return NULL;
#endif
	char *relay_response = NULL;
	if (socket_http_fscmd (false, url, headers, NULL, code, rlen, &relay_response)) {
		return relay_response;
	}
	const bool use_curl = socket_http_use_curl (url);
	const bool requires_curl = socket_http_requires_curl (url);
	if (use_curl) {
		if (requires_curl) {
			char *curl_path = r_file_path ("curl");
			if (!curl_path) {
				R_LOG_ERROR ("Tried to get '%s', but SSL support is disabled and curl was not found", url);
				return NULL;
			}
			free (curl_path);
		}
		char *header_file = r_file_temp ("r2_http_hdr");
		char *body_file = r_file_temp ("r2_http_body");
		if (!header_file || !body_file) {
			free (header_file);
			free (body_file);
			return NULL;
		}
		char *escaped_header_file = r_str_escape_sh (header_file);
		char *escaped_body_file = r_str_escape_sh (body_file);
		if (!escaped_header_file || !escaped_body_file) {
			free (header_file);
			free (body_file);
			free (escaped_header_file);
			free (escaped_body_file);
			return NULL;
		}
		char *escaped_url = r_str_escape_sh (url);
		if (!escaped_url) {
			free (header_file);
			free (body_file);
			free (escaped_header_file);
			free (escaped_body_file);
			return NULL;
		}
		RStrBuf *sb = r_strbuf_new ("curl -s -g -D ");
		r_strbuf_appendf (sb, "\"%s\" -o \"%s\" -L --max-redirs %u", escaped_header_file, escaped_body_file, redirections);
		if (headers) {
			const char **header = headers;
			while (*header) {
				char *escaped_header = r_str_escape_sh (*header);
				if (!escaped_header) {
					r_strbuf_free (sb);
					free (escaped_url);
					free (escaped_header_file);
					free (escaped_body_file);
					free (header_file);
					free (body_file);
					return NULL;
				}
				r_strbuf_appendf (sb, " -H \"%s\"", escaped_header);
				free (escaped_header);
				header++;
			}
		}
		r_strbuf_appendf (sb, " \"%s\"", escaped_url);
		char *command = r_strbuf_drain (sb);
		free (escaped_url);
		free (escaped_header_file);
		free (escaped_body_file);

		int cmd_result = r_sys_cmd (command);
		free (command);

		if (cmd_result != 0) {
			if (requires_curl) {
				R_LOG_ERROR ("curl failed to fetch '%s'", url);
			}
			r_file_rm (header_file);
			r_file_rm (body_file);
			free (header_file);
			free (body_file);
			if (code) {
				*code = 500;
			}
			return NULL;
		}

		// Parse status code from header file
		size_t hdr_len;
		char *hdr_content = r_file_slurp (header_file, &hdr_len);
		if (hdr_content) {
			if (code) {
				char *status_line = strstr (hdr_content, "HTTP/");
				if (status_line) {
					char *space = strchr (status_line, ' ');
					if (space) {
						*code = atoi (space + 1);
					} else {
						*code = 200;
					}
				} else {
					*code = 200;
				}
			}
			free (hdr_content);
		} else {
			if (code) {
				*code = 200;
			}
		}

		// Read body
		size_t body_len;
		char *res = r_file_slurp (body_file, &body_len);
		if (rlen) {
			*rlen = body_len;
		}

		r_file_rm (header_file);
		r_file_rm (body_file);
		free (header_file);
		free (body_file);
		return res;
	}
#if R2__WINDOWS__
	if (r_sandbox_check (R_SANDBOX_GRAIN_NETWORK)) {
		return http_get_w32 (url, code, rlen);
	}
#endif
	if (options) {
		return socket_http_controlled (url, headers, NULL, options, code, rlen, false);
	}
	return socket_http_native (url, headers, NULL, code, rlen, redirections, control);
}

R_API char *r_socket_http_get(const char *url, const char **headers, int *code, int *rlen) {
	return socket_http_get_recursive (url, headers, code, rlen, SOCKET_HTTP_MAX_REDIRECTS, NULL, NULL);
}

R_API bool r_socket_http_download(const char *url, const char **headers, const char *filepath) {
	int code, rlen;
	char *data = r_socket_http_get (url, headers, &code, &rlen);
	if (!data || code != 200) {
		if (code != 200) {
			R_LOG_ERROR ("HTTP download failed with status code %d", code);
		}
		free (data);
		return false;
	}
	bool ret = r_file_dump (filepath, (const ut8 *)data, rlen, false);
	free (data);
	return ret;
}

static char *socket_http_post(const char *url, const char **headers, const char *data, const RSocketHTTPClientOptions *options, int *code, int *rlen) {
	if (code) {
		*code = 0;
	}
	if (rlen) {
		*rlen = 0;
	}
	/* Check sandbox network permission */
	if (!socket_http_sandbox_check (url)) {
		return NULL;
	}
#if R2_WASM_BROWSER || R2_WASM_HTTP
	return socket_http_request (true, url, headers, data, code, rlen);
#elif __wasi__
	return NULL;
#endif
	char *relay_response = NULL;
	if (socket_http_fscmd (true, url, headers, data, code, rlen, &relay_response)) {
		return relay_response;
	}
	const bool use_curl = socket_http_use_curl (url);
	const bool requires_curl = socket_http_requires_curl (url);
	if (use_curl) {
		if (requires_curl) {
			char *curl_path = r_file_path ("curl");
			if (!curl_path) {
				R_LOG_ERROR ("Tried to post '%s', but SSL support is disabled and curl was not found", url);
				return NULL;
			}
			free (curl_path);
		}
		int len;
		char *escaped_url = r_str_escape_sh (url);
		if (!escaped_url) {
			return NULL;
		}
		RStrBuf *sb = r_strbuf_new ("curl -s -g -D - -L");
		if (headers) {
			const char **header = headers;
			while (*header) {
				char *escaped_header = r_str_escape_sh (*header);
				if (!escaped_header) {
					r_strbuf_free (sb);
					free (escaped_url);
					return NULL;
				}
				r_strbuf_appendf (sb, " -H \"%s\"", escaped_header);
				free (escaped_header);
				header++;
			}
		}
		char *escaped_data = r_str_escape_sh (data);
		r_strbuf_appendf (sb, " --data-raw \"%s\"", escaped_data);
		free (escaped_data);
		r_strbuf_appendf (sb, " \"%s\"", escaped_url);
		char *command = r_strbuf_drain (sb);

		char *error = NULL;
		char *res = NULL;

		// Execute curl command
		int cmd_result = r_sys_cmd_str_full (command, NULL, 0, &res, &len, &error);

		free (escaped_url);
		free (command);

		if (cmd_result <= 0 || !res) {
			// Command failed to execute
			if (code) {
				*code = 500; // Internal error
			}
			if (error && *error) {
				R_LOG_ERROR ("curl failed: %s", error);
				char *err_msg = strdup (error);
				free (error);
				free (res);
				return err_msg;
			} else {
				R_LOG_ERROR ("curl failed to execute");
				free (error);
				free (res);
				return NULL;
			}
		}

		// with -L curl dumps one header block per response, the body follows the last one
		char *body = res;
		int status = 200;
		while (r_str_startswith (body, "HTTP/")) {
			char *end = strstr (body, "\r\n\r\n");
			if (!end) {
				break;
			}
			const char *space = strchr (body, ' ');
			status = space? atoi (space + 1): 200;
			body = end + 4;
			if (status >= 200 && (status < 300 || status >= 400)) {
				break;
			}
		}
		if (code) {
			*code = status;
		}
		const size_t skip = body - res;
		const size_t body_len = ((size_t)len >= skip)? len - skip: strlen (body);
		memmove (res, body, body_len + 1);
		free (error);
		if (rlen) {
			*rlen = body_len;
		}

		return res;
	}
	if (options) {
		return r_socket_http_request (url, headers, data, options, code, rlen);
	}
	return socket_http_native (url, headers, data, code, rlen, 0, NULL);
}

R_API char *r_socket_http_post(const char *url, const char **headers, const char *data, int *code, int *rlen) {
	return socket_http_post (url, headers, data, NULL, code, rlen);
}

#endif

R_API R_OWNED char *r_socket_http_fetch(const char *url, const char **headers, const char *data, const RSocketHTTPClientOptions *options, int *code, int *rlen) {
	R_RETURN_VAL_IF_FAIL (url && *url, NULL);
#if R2_NETWORK
	return data? socket_http_post (url, headers, data, options, code, rlen)
		: socket_http_get_recursive (url, headers, code, rlen, SOCKET_HTTP_MAX_REDIRECTS, NULL, options);
#else
	return r_socket_http_post (url, headers, data, code, rlen);
#endif
}

R_API R_OWNED char *r_socket_http_request(const char *url, const char **headers, const char *data, const RSocketHTTPClientOptions *options, int *code, int *rlen) {
	if (code) {
		*code = 0;
	}
	if (rlen) {
		*rlen = 0;
	}
	R_RETURN_VAL_IF_FAIL (url && *url, NULL);
#if R2_NETWORK && !__wasi__ && !R2_WASM_BROWSER && !R2_WASM_HTTP
	if ((!r_str_startswith (url, "http://") && !r_str_startswith (url, "https://"))
			|| !socket_http_sandbox_check (url)) {
		return NULL;
	}
	return socket_http_controlled (url, headers, data, options, code, rlen, true);
#else
	return NULL;
#endif
}
