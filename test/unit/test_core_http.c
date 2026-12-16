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
#endif

static int all_tests(void) {
#if R2_NETWORK && R2__UNIX__ && LIBC_HAVE_FORK && !__wasi__
	mu_run_test (test_http_allow_reset_peer);
#endif
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests ();
}
