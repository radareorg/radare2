#include <r_core.h>
#include "minunit.h"

#if R2_NETWORK && R2__UNIX__ && LIBC_HAVE_FORK && !__wasi__
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>

static int local_socket(int port, bool do_connect) {
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons (port) };
	addr.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
	int fd = socket (AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return -1;
	}
	struct sockaddr *sa = (struct sockaddr *)&addr;
	if (do_connect? connect (fd, sa, sizeof (addr)): bind (fd, sa, sizeof (addr))) {
		close (fd);
		return -1;
	}
	return fd;
}

static int unused_port(void) {
	struct sockaddr_in addr;
	socklen_t len = sizeof (addr);
	int port = -1;
	int fd = local_socket (0, false);
	if (fd >= 0 && !getsockname (fd, (struct sockaddr *)&addr, &len)) {
		port = ntohs (addr.sin_port);
	}
	close (fd);
	return port;
}

static bool test_http_allow_reset_peer(void) {
	int port = unused_port ();
	mu_assert ("find an unused port", port > 0);
	pid_t server = r_sys_fork ();
	mu_assert ("fork http server", server >= 0);
	if (!server) {
		alarm (30);
		RCore *core = r_core_new ();
		r_config_set (core->config, "http.allow", "127.0.0.1");
		r_core_cmdf (core, "=h %d", port);
		_exit (0);
	}
	// The server handles one client at a time, keep it busy with an idle one
	int i, idle = -1;
	for (i = 0; i < 100 && idle < 0; i++) {
		r_sys_usleep (50000);
		idle = local_socket (port, true);
	}
	// The next request is reset while queued, so its peer address is unknown once accepted
	const char request[] = "GET / HTTP/1.0\r\n\r\n";
	struct linger reset = { .l_onoff = 1, .l_linger = 0 };
	int client = local_socket (port, true);
	bool sent = client >= 0 && write (client, request, strlen (request)) == strlen (request)
		&& !setsockopt (client, SOL_SOCKET, SO_LINGER, &reset, sizeof (reset));
	close (client);
	close (idle);
	char *url = r_str_newf ("http://127.0.0.1:%d/cmd/?e%%20alive", port);
	int code = 0;
	char *reply = r_socket_http_get (url, NULL, &code, NULL);
	free (url);
	kill (server, SIGKILL);
	waitpid (server, NULL, 0);
	mu_assert ("reset a queued request", sent);
	mu_assert_eq (code, 200, "allowed peer is served after the reset one");
	mu_assert_nullable_streq (reply, "alive\n", "command output");
	free (reply);
	mu_end;
}
static int http_raw_request(int port, const char *req, char **body) {
	if (body) {
		*body = NULL;
	}
	int fd = local_socket (port, true);
	if (fd < 0) {
		return -1;
	}
	size_t len = strlen (req);
	size_t off = 0;
	while (off < len) {
		ssize_t n = write (fd, req + off, len - off);
		if (n <= 0) {
			close (fd);
			return -1;
		}
		off += (size_t)n;
	}
	RStrBuf *sb = r_strbuf_new ("");
	char buf[1024];
	ssize_t n;
	while ((n = read (fd, buf, sizeof (buf))) > 0) {
		r_strbuf_append_n (sb, buf, (int)n);
	}
	close (fd);
	char *resp = r_strbuf_drain (sb);
	if (!resp) {
		return -1;
	}
	int code = -1;
	const char *sp = strchr (resp, ' ');
	if (sp) {
		code = atoi (sp + 1);
	}
	if (body) {
		const char *sep = strstr (resp, "\r\n\r\n");
		*body = sep? strdup (sep + 4): strdup ("");
	}
	free (resp);
	return code;
}

static bool wait_for_server(int port) {
	int i;
	for (i = 0; i < 100; i++) {
		int fd = local_socket (port, true);
		if (fd >= 0) {
			close (fd);
			return true;
		}
		r_sys_usleep (50000);
	}
	return false;
}

static bool test_http_sandbox_project_write_restricted(void) {
	int port = unused_port ();
	mu_assert ("find an unused port", port > 0);
	char *dir = r_file_temp ("r2-http-prj");
	mu_assert_true (r_sys_mkdir (dir), "create temp project root");
	char *projects = r_file_abspath (dir);
	pid_t server = r_sys_fork ();
	mu_assert ("fork http server", server >= 0);
	if (!server) {
		alarm (30);
		RCore *core = r_core_new ();
		r_config_set (core->config, "scr.color", "0");
		r_config_set_b (core->config, "scr.interactive", false);
		r_config_set_b (core->config, "prj.vc", false);
		r_config_set (core->config, "http.bind", "127.0.0.1");
		r_config_set (core->config, "dir.projects", projects);
		r_core_file_open (core, "malloc://64", R_PERM_RW, 0);
		r_core_cmd0 (core, "f initial_flag=0x11; Ps sample");
		r_core_cmdf (core, "=h %d", port);
		_exit (0);
	}
	bool ready = wait_for_server (port);
	char *script = r_file_new (projects, "sample", "rc.r2", NULL);
	char *before = r_file_slurp (script, NULL);
	const char *payload = "# r2 rdb project file\n!echo ESCAPED\n";
	size_t plen = strlen (payload);
	char *hex = malloc (plen * 2 + 1);
	r_hex_bin2str ((const ut8 *)payload, (int)plen, hex);
	char *cmd = r_str_newf ("wx %s; wtf %s %zu", hex, script, plen);
	char *req = r_str_newf (
		"POST /cmd/ HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Content-Length: %zu\r\n\r\n%s",
		port, strlen (cmd), cmd);
	int wtf_code = http_raw_request (port, req, NULL);
	free (req);
	free (cmd);
	free (hex);

	cmd = r_str_newf ("e scr.tee=%s; ?e !echo ESCAPED", script);
	req = r_str_newf (
		"POST /cmd/ HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Content-Length: %zu\r\n\r\n%s",
		port, strlen (cmd), cmd);
	int tee_code = http_raw_request (port, req, NULL);
	free (req);
	free (cmd);

	char *after_attack = r_file_slurp (script, NULL);

	const char *save_cmd = "f saved_from_web=0x42; Ps sample";
	req = r_str_newf (
		"POST /cmd/ HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Content-Length: %zu\r\n\r\n%s",
		port, strlen (save_cmd), save_cmd);
	int save_code = http_raw_request (port, req, NULL);
	free (req);

	char *after_save = r_file_slurp (script, NULL);

	kill (server, SIGKILL);
	waitpid (server, NULL, 0);
	r_file_rm_rf (dir);
	free (dir);
	free (projects);
	free (script);

	mu_assert ("http server started", ready);
	mu_assert_notnull (before, "initial project script exists");
	mu_assert_eq (wtf_code, 200, "wtf request served");
	mu_assert_eq (tee_code, 200, "scr.tee request served");
	mu_assert_notnull (after_attack, "project script still readable");
	mu_assert_streq (after_attack, before, "sandboxed wtf and scr.tee cannot modify rc.r2");
	mu_assert ("no shell line planted", !strstr (after_attack, "!echo ESCAPED"));
	mu_assert_eq (save_code, 200, "project save request served");
	mu_assert_notnull (after_save, "saved project script readable");
	mu_assert ("Ps still saves project updates", strstr (after_save, "saved_from_web") != NULL);
	free (before);
	free (after_attack);
	free (after_save);
	mu_end;
}

static bool test_http_cross_site_rejected(void) {
	int port = unused_port ();
	mu_assert ("find an unused port", port > 0);
	pid_t server = r_sys_fork ();
	mu_assert ("fork http server", server >= 0);
	if (!server) {
		alarm (30);
		RCore *core = r_core_new ();
		r_config_set (core->config, "scr.color", "0");
		r_config_set (core->config, "http.bind", "127.0.0.1");
		r_core_cmdf (core, "=h %d", port);
		_exit (0);
	}
	bool ready = wait_for_server (port);
	char *body = NULL;
	char *req = r_str_newf (
		"GET /cmd/?e%%20ok HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Origin: http://127.0.0.1:%d\r\n"
		"Referer: http://127.0.0.1:%d/m/\r\n"
		"Sec-Fetch-Site: same-origin\r\n\r\n",
		port, port, port);
	int same_code = http_raw_request (port, req, &body);
	free (req);

	req = r_str_newf (
		"POST /cmd/ HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Origin: https://evil.example\r\n"
		"Content-Length: 9\r\n\r\nf pwned=1",
		port);
	int origin_code = http_raw_request (port, req, NULL);
	free (req);

	req = r_str_newf (
		"POST /cmd/ HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Origin: null\r\n"
		"Content-Length: 9\r\n\r\nf pwned=1",
		port);
	int null_origin_code = http_raw_request (port, req, NULL);
	free (req);

	req = r_str_newf (
		"GET /cmd/f%%20pwned=1 HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Referer: https://evil.example/a\r\n\r\n",
		port);
	int referer_code = http_raw_request (port, req, NULL);
	free (req);

	req = r_str_newf (
		"GET /cmd/f%%20pwned=1 HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n"
		"Sec-Fetch-Site: cross-site\r\n\r\n",
		port);
	int fetch_site_code = http_raw_request (port, req, NULL);
	free (req);

	req = r_str_newf (
		"GET /cmd/f%%20pwned=1 HTTP/1.0\r\n"
		"Host: evil.example:%d\r\n\r\n",
		port);
	int host_code = http_raw_request (port, req, NULL);
	free (req);

	char *flags = NULL;
	req = r_str_newf (
		"GET /cmd/f~pwned HTTP/1.0\r\n"
		"Host: 127.0.0.1:%d\r\n\r\n",
		port);
	int check_code = http_raw_request (port, req, &flags);
	free (req);

	kill (server, SIGKILL);
	waitpid (server, NULL, 0);

	mu_assert ("http server started", ready);
	mu_assert_eq (same_code, 200, "same-origin request succeeds");
	mu_assert_nullable_streq (body, "ok\n", "same-origin command output");
	mu_assert_eq (origin_code, 403, "cross-site Origin rejected");
	mu_assert_eq (null_origin_code, 403, "null Origin rejected");
	mu_assert_eq (referer_code, 403, "cross-site Referer rejected");
	mu_assert_eq (fetch_site_code, 403, "Sec-Fetch-Site: cross-site rejected");
	mu_assert_eq (host_code, 403, "non-local Host rejected");
	mu_assert_eq (check_code, 200, "flag check succeeds");
	mu_assert_nullable_streq (flags, "", "rejected cross-site commands did not execute");
	free (body);
	free (flags);
	mu_end;
}
#endif

static int all_tests(void) {
#if R2_NETWORK && R2__UNIX__ && LIBC_HAVE_FORK && !__wasi__
	mu_run_test (test_http_allow_reset_peer);
	mu_run_test (test_http_sandbox_project_write_restricted);
	mu_run_test (test_http_cross_site_rejected);
#endif
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
