/* radare - LGPL - Copyright 2006-2026 - pancake */

/* must be included first because of winsock2.h and windows.h */
#include <r_socket.h>
#include <r_types.h>
#include <r_util.h>
#include <r_lib.h>
#include <errno.h>
#include "socket_io.h"

#if HAVE_LIB_SSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#endif

#if __linux__ && !R2_UEFI
#include "i/isotp.h"
#endif

#if !R2_NETWORK || EMSCRIPTEN || __wasi__ || defined(__serenity__) || defined(__MINGW32__)
#define NETWORK_DISABLED 1
#else
#define NETWORK_DISABLED 0
#endif

R_LIB_VERSION(r_socket);

#if NETWORK_DISABLED
R_IPI bool socket_connect_tcp_controlled(RSocket *s, const char *host, const char *port, const SocketIOControl *control) {
	return false;
}

R_IPI int socket_read_controlled(RSocket *s, ut8 *buf, int len, const SocketIOControl *control) {
	return -1;
}

R_IPI int socket_write_controlled(RSocket *s, const void *buf, int len, const SocketIOControl *control) {
	return -1;
}

/* no network */
R_API RSocket *r_socket_new(bool is_ssl) {
	return NULL;
}
R_API bool r_socket_is_connected(RSocket *s) {
	return false;
}
R_API bool r_socket_connect(RSocket *s, const char *host, const char *port, int proto, unsigned int timeout) {
	return false;
}
R_API bool r_socket_spawn(RSocket *s, const char *cmd, unsigned int timeout) {
	return false;
}
R_API bool r_socket_close_fd(RSocket *s) {
	return false;
}
R_API bool r_socket_close(RSocket *s) {
	return false;
}
R_API void r_socket_free(RSocket *s) {
}
R_API int r_socket_port_by_name(const char *name) {
	return -1;
}
R_API bool r_socket_listen(RSocket *s, const char *port, const char *certfile) {
	return false;
}
R_API RSocket *r_socket_accept(RSocket *s) {
	return NULL;
}
R_API RSocket *r_socket_accept_timeout(RSocket *s, unsigned int timeout) {
	return NULL;
}
R_API bool r_socket_block_time(RSocket *s, bool block, int sec, int usec) {
	return false;
}
R_API int r_socket_flush(RSocket *s) {
	return -1;
}
R_API int r_socket_ready(RSocket *s, int secs, int usecs) {
	return -1;
}
R_API char *r_socket_tostring(RSocket *s) {
	return NULL;
}
R_API int r_socket_write(RSocket *s, const void *buf, int len) {
	return -1;
}
R_API int r_socket_puts(RSocket *s, char *buf) {
	return -1;
}
R_API void r_socket_printf(RSocket *s, const char *fmt, ...) {
	/* nothing here */
}
R_API int r_socket_read(RSocket *s, unsigned char *buf, int len) {
	return -1;
}
R_API int r_socket_read_block(RSocket *s, unsigned char *buf, int len) {
	return -1;
}
R_API int r_socket_gets(RSocket *s, char *buf, int size) {
	return -1;
}
R_API RSocket *r_socket_new_from_fd(int fd) {
	return NULL;
}
R_API ut8 *r_socket_slurp(RSocket *s, int *len) {
	return NULL;
}
#else

static bool socket_connect_finished(RSocket *s) {
	int error = 0;
	socklen_t len = sizeof (error);
	if (getsockopt (s->fd, SOL_SOCKET, SO_ERROR, (char *)&error, &len) != 0) {
		r_sys_perror ("getsockopt");
		return false;
	}
	return !error;
}

R_API bool r_socket_is_connected(RSocket *s) {
	if (!r_sandbox_check (R_SANDBOX_GRAIN_SOCKET)) {
		return false;
	}
#if R2__WINDOWS__
	char buf[2];
	r_socket_block_time (s, false, 0, 0);
#ifdef _MSC_VER
	int ret = recv (s->fd, (char *)&buf, 1, MSG_PEEK);
#else
	ssize_t ret = recv (s->fd, (char *)&buf, 1, MSG_PEEK);
#endif
	r_socket_block_time (s, true, 0, 0);
	return ret == 1;
#else
	return socket_connect_finished (s);
#endif
}

/* waits until the socket is readable (or writable when wr is set) */
/* returns -1 on error, 0 on timeout, 1 when ready */
static int socket_wait(RSocket *s, bool wr, ut32 secs, ut32 usecs) {
#if HAVE_POLL
	// an fd_set only has room for descriptors below FD_SETSIZE, so
	// FD_SET() and select() on any other descriptor corrupt the stack
	struct pollfd pfd = { .fd = s->fd, .events = wr? POLLOUT: POLLIN };
	ut64 msecs = ((ut64)secs * 1000) + (((ut64)usecs + 999) / 1000);
	int ret = poll (&pfd, 1, (int)R_MIN (msecs, INT_MAX));
	if (ret > 0 && (pfd.revents & POLLNVAL)) {
		errno = EBADF;
		return -1;
	}
	return ret;
#else
#if R2__UNIX__
	if (s->fd < 0 || s->fd >= FD_SETSIZE) {
		errno = s->fd < 0? EBADF: EINVAL;
		return -1;
	}
#endif
	fd_set fds;
	FD_ZERO (&fds);
	FD_SET (s->fd, &fds);
	struct timeval tv = { secs, usecs };
#if R2__WINDOWS__
	fd_set failed = fds;
	return select (0, wr? NULL: &fds, wr? &fds: NULL, wr? &failed: NULL, &tv);
#else
	return select (s->fd + 1, wr? NULL: &fds, wr? &fds: NULL, NULL, &tv);
#endif
#endif
}

static inline bool socket_would_block(void) {
#if R2__WINDOWS__
	return WSAGetLastError () == WSAEWOULDBLOCK;
#else
	return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

static inline bool socket_interrupted(void) {
#if R2__WINDOWS__
	return WSAGetLastError () == WSAEINTR;
#else
	return errno == EINTR;
#endif
}

static bool socket_wait_controlled(RSocket *s, bool write, const SocketIOControl *control) {
	while (socket_io_active (control)) {
		ut64 wait = 100000;
		if (control->deadline) {
			const ut64 now = r_time_now_mono ();
			if (now >= control->deadline) {
				return false;
			}
			wait = R_MIN (wait, control->deadline - now);
		}
		const int ready = socket_wait (s, write, 0, wait);
		if (ready > 0) {
			return socket_io_active (control);
		}
		if (ready < 0 && !socket_interrupted ()) {
			return false;
		}
	}
	return false;
}

static bool socket_set_blocking(RSocket *s, bool block) {
#if R2__WINDOWS__
	u_long nonblock = !block;
	return ioctlsocket (s->fd, FIONBIO, &nonblock) == 0;
#elif R2__UNIX__
	int flags = fcntl (s->fd, F_GETFL, 0);
	return flags >= 0 && fcntl (s->fd, F_SETFL, block? flags & ~O_NONBLOCK: flags | O_NONBLOCK) == 0;
#else
	return true;
#endif
}

#if HAVE_LIB_SSL
static bool socket_ssl_wait(RSocket *s, int error, const SocketIOControl *control) {
	if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
		return false;
	}
	const bool write = error == SSL_ERROR_WANT_WRITE;
	return control? socket_wait_controlled (s, write, control): socket_wait (s, write, 1, 0) > 0;
}

static bool socket_ssl_verify_peer(RSocket *s, const char *host) {
#if OPENSSL_VERSION_NUMBER >= 0x10002000L
	if (!SSL_CTX_set_default_verify_paths (s->ctx)) {
		return false;
	}
	SSL_set_verify (s->sfd, SSL_VERIFY_PEER, NULL);
	X509_VERIFY_PARAM *verify = SSL_get0_param (s->sfd);
	X509_VERIFY_PARAM_set_hostflags (verify, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
	return X509_VERIFY_PARAM_set1_ip_asc (verify, host)
		|| (X509_VERIFY_PARAM_set1_host (verify, host, 0) && SSL_set_tlsext_host_name (s->sfd, host));
#else
	return false;
#endif
}

static bool socket_ssl_connect(RSocket *s, const char *host, const SocketIOControl *control) {
	s->ctx = SSL_CTX_new (SSLv23_client_method ());
	if (!s->ctx) {
		return false;
	}
	s->sfd = SSL_new (s->ctx);
	if (!s->sfd || !SSL_set_fd (s->sfd, s->fd) || (control && !socket_ssl_verify_peer (s, host))) {
		return false;
	}
	int retries = 10;
	while (!control || socket_io_active (control)) {
		ERR_clear_error ();
		const int ret = SSL_connect (s->sfd);
		if (ret == 1) {
			return true;
		}
		if (!ret || (!control && !retries--) || !socket_ssl_wait (s, SSL_get_error (s->sfd, ret), control)) {
			break;
		}
	}
	return false;
}
#endif

#if R2__UNIX__
static bool __connect_unix(RSocket *s, const char *file) {
	struct sockaddr_un addr;
	int sock = socket (PF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		return false;
	}
	// TODO: set socket options
	addr.sun_family = AF_UNIX;
	strncpy (addr.sun_path, file, sizeof (addr.sun_path) - 1);
	addr.sun_path[sizeof (addr.sun_path) - 1] = '\0';

	if (connect (sock, (struct sockaddr *)&addr, sizeof (addr)) == -1) {
		close (sock);
		return false;
	}
	s->fd = sock;
	s->is_ssl = false;
	return true;
}

static bool __listen_unix(RSocket *s, const char *file) {
	struct sockaddr_un unix_name;
	int sock = socket (PF_UNIX, SOCK_STREAM, 0);
	if (sock < 0) {
		return false;
	}
	// TODO: set socket options
	unix_name.sun_family = AF_UNIX;
	strncpy (unix_name.sun_path, file, sizeof (unix_name.sun_path) - 1);
	unix_name.sun_path[sizeof (unix_name.sun_path) - 1] = '\0';

	/* just to make sure there is no other socket file */
	unlink (unix_name.sun_path);

	if (bind (sock, (struct sockaddr *)&unix_name, sizeof (unix_name)) < 0) {
		close (sock);
		return false;
	}
	r_sys_signal (SIGPIPE, SIG_IGN);

	/* change permissions */
	if (chmod (unix_name.sun_path, 0777) != 0) {
		close (sock);
		return false;
	}
	if (listen (sock, 1)) {
		close (sock);
		return false;
	}
	s->fd = sock;
	return true;
}
#endif

R_API RSocket *r_socket_new(bool is_ssl) {
	RSocket *s = R_NEW0 (RSocket);
	s->is_ssl = is_ssl;
	s->port = 0;
#if __UNIX_
	r_sys_signal (SIGPIPE, SIG_IGN);
#endif
	s->local = 0;
	s->fd = R_INVALID_SOCKET;
#if HAVE_LIB_SSL
	if (is_ssl) {
		s->sfd = NULL;
		s->ctx = NULL;
		s->bio = NULL;
#if OPENSSL_VERSION_NUMBER < 0x1010000fL
		if (!SSL_library_init ()) {
			r_socket_free (s);
			return NULL;
		}
		SSL_load_error_strings ();
#endif
	}
#endif
	return s;
}

R_API bool r_socket_spawn(RSocket *s, const char *cmd, unsigned int timeout) {
	if (!r_sandbox_check (R_SANDBOX_GRAIN_EXEC)) {
		return false;
	}
	// XXX TODO: dont use sockets, we can achieve the same with pipes
	const int port = 2000 + r_num_rand (2000);
	int childPid = r_sys_fork ();
	if (childPid == 0) {
		char *a = r_str_escape_sh (cmd);
		int res = r_sys_cmdf ("rarun2 system=\"%s\" listen=%d", a, port);
		free (a);
#if 0
		// TODO: use the api
		char *profile = r_str_newf (
				"system=%s\n"
				"listen=%d\n", cmd, port);
		RRunProfile *rp = r_run_new (profile);
		if (!r_run_start (rp)) {
			R_LOG_ERROR ("r_run_start failed");
		}
		r_run_free (rp);
		free (profile);
#endif
		if (res != 0) {
			R_LOG_ERROR ("rarun2 has failed");
			exit (1);
		}
		R_LOG_ERROR ("r_socket_spawn: %s is dead", cmd);
		exit (0);
	}
	r_sys_sleep (1); // wait for the process to start listening.. <- thats a bottleneck
	r_sys_usleep (timeout);

	r_strf_var (aport, 32, "%d", port);
	// redirect stdin/stdout/stderr
	bool sock = r_socket_connect (s, "127.0.0.1", aport, R_SOCKET_PROTO_TCP, 2000);
	if (!sock) {
		return false;
	}
#if R2__UNIX__
	// unnecessary naps
	// r_sys_sleep (2);
	// r_sys_usleep (timeout);

	int status = 0;
	int ret = waitpid (childPid, &status, WNOHANG | WUNTRACED);
	if (ret != 0) {
		r_socket_close (s);
		return false;
	}
#endif
	return true;
}

static bool socket_connect(RSocket *s, const char *host, const char *port, int proto, unsigned int timeout, const SocketIOControl *control) {
	if (control && !socket_io_active (control)) {
		return false;
	}
	if (!r_sandbox_check_connect (host)) {
		R_LOG_ERROR ("sandbox: network access denied for '%s'", host);
		return false;
	}
#if R2__WINDOWS__
#define gai_strerror gai_strerrorA
	WSADATA wsadata;

	if (WSAStartup (MAKEWORD (1, 1), &wsadata) == SOCKET_ERROR) {
		R_LOG_ERROR ("WSAStartup failed");
		return false;
	}
#endif
	int ret;
	struct addrinfo hints = { 0 };
	struct addrinfo *res, *rp;
	if (proto == R_SOCKET_PROTO_NONE) {
		proto = R_SOCKET_PROTO_DEFAULT;
	}
#if R2__UNIX__
	r_sys_signal (SIGPIPE, SIG_IGN);
#endif
	if (proto == R_SOCKET_PROTO_UNIX) {
#if R2__UNIX__
		if (!__connect_unix (s, host)) {
			return false;
		}
#endif
	} else if (proto == R_SOCKET_PROTO_CAN) {
#if __linux__ && !R2_UEFI
		// host: can interface name
		// port: src and dst can identifiers
		ut32 srcid = 0;
		ut32 dstid = 0;
		if (sscanf (port, "0x%x/0x%x", &srcid, &dstid) != 2) {
			return false;
		}
		// s = socket (PF_CAN, SOCK_RAW, CAN_RAW);
		int fd = socket (PF_CAN, SOCK_DGRAM, CAN_ISOTP);
		if (fd == -1) {
			return false;
		}
		struct can_isotp_options opts = {
			.txpad_content = 0xcc,
			.rxpad_content = 0xcc,
			.frame_txtime = 0x1000,
		};
		if (setsockopt (fd, SOL_CAN_ISOTP, CAN_ISOTP_OPTS, &opts, sizeof (opts)) == -1) {
			close (fd);
			return false;
		}
		struct can_isotp_fc_options fcopts = {
			.stmin = 0xf3
		};
		if (setsockopt (fd, SOL_CAN_ISOTP, CAN_ISOTP_RECV_FC, &fcopts, sizeof (fcopts)) == -1) {
			close (fd);
			return false;
		}
		struct can_isotp_ll_options llopts = {
			.mtu = 8,
			.tx_dl = 8,
		};
		if (setsockopt (fd, SOL_CAN_ISOTP, CAN_ISOTP_LL_OPTS, &llopts, sizeof (llopts)) == -1) {
			close (fd);
			return false;
		}

		struct ifreq ifr;
		memset (&ifr, 0, sizeof (ifr));
		r_str_ncpy (ifr.ifr_name, host, sizeof (ifr.ifr_name));
		if (ioctl (fd, SIOCGIFINDEX, &ifr) == -1) {
			r_sys_perror ("ioctl");
			close (fd);
			return false;
		}

		struct sockaddr_can addr = { 0 };
		addr.can_family = AF_CAN;
		addr.can_ifindex = ifr.ifr_ifindex;
		addr.can_addr.tp.rx_id = srcid | 0x80000000;
		addr.can_addr.tp.tx_id = dstid | 0x80000000;

		if (bind (fd, (struct sockaddr *)&addr, sizeof (addr)) < 0) {
			r_sys_perror ("bind");
			close (fd);
			return false;
		}
		s->fd = fd;
		s->is_ssl = false;
		return true;
#else
		R_LOG_ERROR ("Unsupported ISOTP socket protocol");
		return false;
#endif
	} else {
		hints.ai_family = AF_UNSPEC; /* Allow IPv4 or IPv6 */
		hints.ai_protocol = proto;
		int gai = getaddrinfo (host, port, &hints, &res);
		if (gai != 0) {
			R_LOG_ERROR ("getaddrinfo: %s (%s:%s)",
				gai_strerror (gai), host, port);
			return false;
		}
		for (rp = res; rp && (!control || socket_io_active (control)); rp = rp->ai_next) {
			int flag = 1;

			s->fd = socket (rp->ai_family, rp->ai_socktype, rp->ai_protocol);
			if (s->fd == R_INVALID_SOCKET) {
				r_sys_perror ("socket");
				continue;
			}

			switch (proto) {
			case R_SOCKET_PROTO_TCP:
				ret = setsockopt (s->fd, IPPROTO_TCP, TCP_NODELAY, (char *)&flag, sizeof (flag));
				if (ret < 0 || (control && !socket_set_blocking (s, false))) {
					r_sys_perror ("configure TCP socket");
					r_socket_close_fd (s);
					continue;
				}
				if (!control) {
					r_socket_block_time (s, true, 1, 0);
				}
				ret = connect (s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			case R_SOCKET_PROTO_UDP:
				memset (&s->sa, 0, sizeof (s->sa));
				s->sa.sin_family = AF_INET;
				s->sa.sin_addr.s_addr = htonl (s->local? INADDR_LOOPBACK: INADDR_ANY);
				s->port = r_socket_port_by_name (port);
				if (s->port < 1) {
					continue;
				}
				s->sa.sin_port = htons (s->port);
				if (bind (s->fd, (struct sockaddr *)&s->sa, sizeof (s->sa)) < 0) {
					r_sys_perror ("bind");
#ifdef R2__WINDOWS__
					closesocket (s->fd);
#else
					close (s->fd);
#endif
					continue;
				}
				ret = connect (s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			default:
				r_socket_block_time (s, true, 1, 0);
				ret = connect (s->fd, rp->ai_addr, rp->ai_addrlen);
				break;
			}

			if (ret && control) {
#if R2__WINDOWS__
				const bool pending = socket_would_block ();
#else
				const bool pending = errno == EINPROGRESS || socket_interrupted ();
#endif
				if (pending && socket_wait_controlled (s, true, control) && socket_connect_finished (s)) {
					ret = 0;
				}
			} else if (ret && errno == EINPROGRESS) {
				if (socket_wait (s, true, timeout, 0) != -1) {
					if (r_socket_is_connected (s)) {
						ret = 0;
					}
				} else {
					r_sys_perror ("connect");
				}
			}
			if (!ret) {
				freeaddrinfo (res);
				goto success;
			}
			if (control) {
				r_socket_close_fd (s);
			} else {
				r_socket_close (s);
			}
		}
		freeaddrinfo (res);
		return false;
	}
success:
#if HAVE_LIB_SSL
	if (s->is_ssl && !socket_ssl_connect (s, host, control)) {
		if (control) {
			r_socket_close_fd (s);
		}
		r_socket_close (s);
		return false;
	}
#endif
	return true;
}

R_API bool r_socket_connect(RSocket *s, const char *host, const char *port, int proto, unsigned int timeout) {
	R_RETURN_VAL_IF_FAIL (s, false);
	return socket_connect (s, host, port, proto, timeout, NULL);
}

R_IPI bool socket_connect_tcp_controlled(RSocket *s, const char *host, const char *port, const SocketIOControl *control) {
	return socket_connect (s, host, port, R_SOCKET_PROTO_TCP, 0, control);
}

/* close the file descriptor associated with the RSocket s */
R_API bool r_socket_close_fd(RSocket *s) {
	if (!s || s->fd == R_INVALID_SOCKET) {
		return false;
	}
#if R2__WINDOWS__
	int ret = closesocket (s->fd);
#else
	int ret = close (s->fd);
#endif
	s->fd = R_INVALID_SOCKET;
	return ret != 0;
}

/* shutdown the socket and close the file descriptor */
R_API bool r_socket_close(RSocket *s) {
	int ret = false;
	if (!s) {
		return false;
	}
	if (s->fd != R_INVALID_SOCKET) {
#if R2__UNIX__
		shutdown (s->fd, SHUT_RDWR);
#endif
#if R2__WINDOWS__
		// https://msdn.microsoft.com/en-us/library/windows/desktop/ms740481 (v=vs.85).aspx
		shutdown (s->fd, SD_SEND);
		{
			u_long nonblock = 1;
			char drain;
			ioctlsocket (s->fd, FIONBIO, &nonblock);
			while (recv (s->fd, &drain, 1, 0) > 0) {}
			nonblock = 0;
			ioctlsocket (s->fd, FIONBIO, &nonblock);
		}
#endif
		ret = r_socket_close_fd (s);
	}
#if HAVE_LIB_SSL
	if (s->is_ssl && s->sfd) {
		SSL_free (s->sfd);
		s->sfd = NULL;
	}
#endif
	return ret;
}

/* shutdown the socket, close the file descriptor and free the RSocket */
R_API void r_socket_free(RSocket *s) {
	(void)r_socket_close (s);
#if HAVE_LIB_SSL
	if (s && s->is_ssl) {
		if (s->ctx) {
			SSL_CTX_free (s->ctx);
			s->ctx = NULL;
		}
	}
#endif
	free (s);
}

R_API int r_socket_port_by_name(const char *name) {
	struct servent *p = getservbyname (name, "tcp");
	return (p && p->s_port)? ntohs (p->s_port): r_num_get (NULL, name);
}

static bool socket_listen_open(RSocket *s, bool range) {
	switch (s->proto) {
	case R_SOCKET_PROTO_TCP:
		s->fd = socket (AF_INET, SOCK_STREAM, R_SOCKET_PROTO_TCP);
		break;
	case R_SOCKET_PROTO_UDP:
		s->fd = socket (AF_INET, SOCK_DGRAM, R_SOCKET_PROTO_UDP);
		break;
	default:
		R_LOG_ERROR ("Invalid protocol for socket");
		return false;
	}
	if (s->fd == R_INVALID_SOCKET) {
		return false;
	}

	struct linger linger = { .l_onoff = 1, .l_linger = 1 };
#if R2__WINDOWS__
	// Windows accepted sockets inherit SO_SNDBUF, so keep room for HTTP responses.
	int sendbuf = 65536;
	int optval = 1;
	const int reuseopt = range? SO_EXCLUSIVEADDRUSE: SO_REUSEADDR;
#else
	int sendbuf = 1500; // Force MTU to fix close after write.
	int optval = !range || s->proto == R_SOCKET_PROTO_TCP;
	const int reuseopt = SO_REUSEADDR;
#endif
	if (setsockopt (s->fd, SOL_SOCKET, SO_LINGER, (void *)&linger, sizeof (linger)) < 0
			|| setsockopt (s->fd, SOL_SOCKET, SO_SNDBUF, (void *)&sendbuf, sizeof (sendbuf)) < 0
			|| setsockopt (s->fd, SOL_SOCKET, reuseopt, (void *)&optval, sizeof (optval)) < 0) {
		r_socket_close_fd (s);
		return false;
	}
	return true;
}

static bool socket_port_unavailable(void) {
#if R2__WINDOWS__
	const int error = WSAGetLastError ();
	return error == WSAEADDRINUSE || error == WSAEACCES;
#else
	return errno == EADDRINUSE || errno == EACCES;
#endif
}

R_API bool r_socket_listen(RSocket *s, const char *port, const char *certfile) {
	R_RETURN_VAL_IF_FAIL (s && port, false);
	if (s->proto == R_SOCKET_PROTO_UNIX) {
#if R2__UNIX__
		return __listen_unix (s, port);
#else
		return false;
#endif
	}
	if (!r_sandbox_check (R_SANDBOX_GRAIN_SOCKET)) {
		return false;
	}
#if R2__WINDOWS__
	WSADATA wsadata;
	if (WSAStartup (MAKEWORD (1, 1), &wsadata) == SOCKET_ERROR) {
		R_LOG_ERROR ("WSAStartup failed");
		return false;
	}
#endif
	int first, last;
	const char *range = strstr (port, "..");
	if (range) {
		char *end;
		const unsigned long low = strtoul (port, &end, 10);
		if (!isdigit ((ut8)*port) || end != range || !low || low > UT16_MAX) {
			return false;
		}
		const unsigned long high = strtoul (range + 2, &end, 10);
		if (!isdigit ((ut8)range[2]) || *end || high < low || high > UT16_MAX) {
			return false;
		}
		first = (int)low;
		last = (int)high;
	} else if (!strcmp (port, "0")) {
		first = last = 0;
	} else {
		first = r_socket_port_by_name (port);
		if (first < 1 || first > UT16_MAX) {
			return false;
		}
		last = first;
	}
	if (s->proto == R_SOCKET_PROTO_NONE) {
		s->proto = R_SOCKET_PROTO_DEFAULT;
	}

	memset (&s->sa, 0, sizeof (s->sa));
	s->sa.sin_family = AF_INET;
	s->sa.sin_addr.s_addr = htonl (s->local? INADDR_LOOPBACK: INADDR_ANY);
#if R2__UNIX__
	r_sys_signal (SIGPIPE, SIG_IGN);
#endif
	int candidate;
	for (candidate = first; candidate <= last; candidate++) {
		if (!socket_listen_open (s, !!range)) {
			return false;
		}
		s->sa.sin_port = htons (candidate);
		const char *failed = NULL;
		if (bind (s->fd, (struct sockaddr *)&s->sa, sizeof (s->sa)) < 0) {
			failed = "bind";
		} else if (s->proto == R_SOCKET_PROTO_TCP && listen (s->fd, 32) < 0) {
			failed = "listen";
		}
		if (!failed) {
			break;
		}
		const bool retry = candidate < last && socket_port_unavailable ();
		if (!retry) {
			r_sys_perror (failed);
		}
		r_socket_close_fd (s);
		if (!retry) {
			return false;
		}
	}
	if (!candidate) {
		socklen_t len = sizeof (s->sa);
		if (getsockname (s->fd, (struct sockaddr *)&s->sa, &len) < 0) {
			r_sys_perror ("getsockname");
			r_socket_close_fd (s);
			return false;
		}
	}
	s->port = ntohs (s->sa.sin_port);
#if HAVE_LIB_SSL
	if (s->is_ssl) {
		s->ctx = SSL_CTX_new (SSLv23_method ());
		if (!s->ctx) {
			r_socket_free (s);
			return false;
		}
		if (!SSL_CTX_use_certificate_chain_file (s->ctx, certfile)) {
			r_socket_free (s);
			return false;
		}
		if (!SSL_CTX_use_PrivateKey_file (s->ctx, certfile, SSL_FILETYPE_PEM)) {
			r_socket_free (s);
			return false;
		}
		SSL_CTX_set_verify_depth (s->ctx, 1);
	}
#endif
	return true;
}

R_API RSocket *r_socket_accept(RSocket *s) {
	RSocket *sock;
	socklen_t salen = sizeof (s->sa);
	if (!s) {
		return NULL;
	}
	sock = R_NEW0 (RSocket);
	// signal (SIGPIPE, SIG_DFL);
	sock->fd = accept (s->fd, (struct sockaddr *)&sock->sa, &salen);
	if (sock->fd == R_INVALID_SOCKET) {
		// EINTR Is received when the terminal is resized
		if (errno != EWOULDBLOCK && errno != EINTR) {
			// not just a timeout
			r_sys_perror ("accept");
		}
		free (sock);
		return NULL;
	}
	sock->proto = s->proto;
	if (sock->proto == R_SOCKET_PROTO_TCP) {
		int enabled = 1;
		setsockopt (sock->fd, IPPROTO_TCP, TCP_NODELAY, (char *)&enabled, sizeof (enabled));
	}
#if HAVE_LIB_SSL
	sock->is_ssl = s->is_ssl;
	if (sock->is_ssl) {
		sock->sfd = NULL;
		sock->ctx = NULL;
		sock->bio = NULL;
		BIO *sbio = BIO_new_socket (sock->fd, BIO_NOCLOSE);
		sock->sfd = SSL_new (s->ctx);
		SSL_set_bio (sock->sfd, sbio, sbio);
		if (SSL_accept (sock->sfd) <= 0) {
			r_socket_free (sock);
			return NULL;
		}
		sock->bio = BIO_new (BIO_f_buffer ());
		sbio = BIO_new (BIO_f_ssl ());
		BIO_set_ssl (sbio, sock->sfd, BIO_CLOSE);
		BIO_push (sock->bio, sbio);
	}
#else
	sock->is_ssl = 0;
#endif
	return sock;
}

R_API RSocket *r_socket_accept_timeout(RSocket *s, unsigned int timeout) {
	int r = socket_wait (s, false, timeout, 0);
	if (r < 0) {
#if !R2__WINDOWS__
		if (errno == EINTR) {
			return NULL;
		}
#endif
		r_sys_perror ("select");
	} else if (r > 0) {
		return r_socket_accept (s);
	}

	return NULL;
}

// Only applies to read in UNIX
R_API bool r_socket_block_time(RSocket *s, bool block, int sec, int usec) {
	if (!s || !socket_set_blocking (s, block)) {
		return false;
	}
	if (sec < 0) {
		sec = 0;
	}
	if (usec < 0) {
		usec = 0;
	}
	struct timeval tv = { sec, usec };
	if (setsockopt (s->fd, SOL_SOCKET, SO_RCVTIMEO, (char *)&tv, sizeof (tv)) < 0) {
		return false;
	}
	return true;
}

R_API int r_socket_flush(RSocket *s) {
#if HAVE_LIB_SSL
	if (s->is_ssl && s->bio) {
		return BIO_flush (s->bio);
	}
#endif
	return true;
}

/* waits secs until new data is received.	  */
/* returns -1 on error, 0 is false, 1 is true */
R_API int r_socket_ready(RSocket *s, int secs, int usecs) {
	if (secs < 0) {
		secs = 0;
	}
	if (usecs < 0) {
		usecs = 0;
	}
	if (s->fd == R_INVALID_SOCKET) {
		return -1;
	}
	return socket_wait (s, false, secs, usecs);
}

R_API char *r_socket_tostring(RSocket *s) {
#if R2__WINDOWS__
	return r_str_newf ("fd%d", (int) (size_t)s->fd);
#elif R2__UNIX__
	char *str = NULL;
	struct sockaddr sa;
	socklen_t sl = sizeof (sa);
	memset (&sa, 0, sizeof (sa));
	if (!getpeername (s->fd, &sa, &sl)) {
		struct sockaddr_in *sain = (struct sockaddr_in *)&sa;
		ut8 *a = (ut8 *)&(sain->sin_addr);
		str = r_str_newf ("%d.%d.%d.%d:%d",
			a[0], a[1], a[2], a[3], ntohs (sain->sin_port));
	} else {
		r_sys_perror ("getpeername");
	}
	return str;
#else
	return NULL;
#endif
}

/* Read/Write functions */
static int socket_transfer_controlled(RSocket *s, void *input, const void *output, int len, const SocketIOControl *control) {
	const bool write = output != NULL;
	while (socket_io_active (control)) {
#if HAVE_LIB_SSL
		if (s->is_ssl) {
			ERR_clear_error ();
			const int n = write? SSL_write (s->sfd, output, len): SSL_read (s->sfd, input, len);
			if (n > 0) {
				return n;
			}
			const int error = SSL_get_error (s->sfd, n);
			if (error == SSL_ERROR_ZERO_RETURN) {
				return 0;
			}
			if (!socket_ssl_wait (s, error, control)) {
				break;
			}
			continue;
		}
#endif
		const int n = write? send (s->fd, output, len, 0): recv (s->fd, input, len, 0);
		if (n >= 0) {
			return n;
		}
		if (!socket_interrupted () && (!socket_would_block () || !socket_wait_controlled (s, write, control))) {
			break;
		}
	}
	return -1;
}

R_IPI int socket_read_controlled(RSocket *s, ut8 *buf, int len, const SocketIOControl *control) {
	return socket_transfer_controlled (s, buf, NULL, len, control);
}

R_IPI int socket_write_controlled(RSocket *s, const void *buf, int len, const SocketIOControl *control) {
	return socket_transfer_controlled (s, NULL, buf, len, control);
}

R_API int r_socket_write(RSocket *s, const void *buf, int len) {
	int ret, delta = 0;
#if R2__UNIX__
	// this is on non-linux only in theory..
	r_sys_signal (SIGPIPE, SIG_IGN);
#endif
	for (;;) {
		int b = 1500; // 65536; // Use MTU 1500?
		if (b > len) {
			b = len;
		}
#if HAVE_LIB_SSL
		if (s->is_ssl) {
			if (s->bio) {
				ret = BIO_write (s->bio, buf + delta, b);
			} else {
				ret = SSL_write (s->sfd, buf + delta, b);
			}
		} else /* block */
#endif
			if (s->proto == R_SOCKET_PROTO_SERIAL) {
			ret = write (s->fd, (char *)buf + delta, b);
		} else {
#if __linux__
			ret = send (s->fd, (char *)buf + delta, b, MSG_NOSIGNAL);
#else
			ret = send (s->fd, (char *)buf + delta, b, 0);
#endif
		}
		// if (ret == 0) return -1;
		if (ret < 1) {
			break;
		}
		if (ret == len) {
			return delta + ret;
		}
		delta += ret;
		len -= ret;
	}
	return (ret == -1)? -1: delta;
}

R_API int r_socket_puts(RSocket *s, char *buf) {
	return r_socket_write (s, buf, strlen (buf));
}

R_API void r_socket_printf(RSocket *s, const char *fmt, ...) {
	va_list ap, ap0;
	if (s->fd != R_INVALID_SOCKET) {
		va_start (ap, fmt);
		va_copy (ap0, ap);
		size_t len = vsnprintf (NULL, 0, fmt, ap0);
		char *buf = calloc (len + 1, 1);
		if (buf) {
			vsnprintf (buf, len + 1, fmt, ap);
			size_t left = len;
			size_t done = 0;
			while (left > 0) {
				int res = r_socket_write (s, buf + done, left);
				if (res < 1) {
					break;
				}
				if (res == left) {
					break;
				}
				left -= res;
				done += res;
			}
			free (buf);
		}
		va_end (ap);
	}
}

R_API int r_socket_read(RSocket *s, unsigned char *buf, int len) {
	if (!s) {
		return -1;
	}
#if HAVE_LIB_SSL
	if (s->is_ssl) {
		if (s->bio) {
			return BIO_read (s->bio, buf, len);
		}
		return SSL_read (s->sfd, buf, len);
	}
#endif
	if (s->proto == R_SOCKET_PROTO_SERIAL) {
		return read (s->fd, (char *)buf, len);
	}
	return recv (s->fd, (char *)buf, len, 0);
}

R_API int r_socket_read_block(RSocket *s, ut8 *buf, int len) {
	int ret = 0;
	for (ret = 0; ret < len;) {
		int r = r_socket_read (s, buf + ret, len - ret);
		if (r == -1) {
#if HAVE_LIB_SSL
			if (s->is_ssl && SSL_get_error (s->sfd, r) == SSL_ERROR_WANT_READ) {
				if (r_socket_ready (s, 1, 0) == 1) {
					continue;
				}
			}
#endif
			return -1;
		}
		if (r < 1) {
			break;
		}
		ret += r;
	}
	return ret;
}

R_API int r_socket_gets(RSocket *s, char *buf, int size) {
	R_RETURN_VAL_IF_FAIL (s && buf && size > 0, -1);
	int i = 0;
	int ret = 0;

	if (s->fd == R_INVALID_SOCKET) {
		return -1;
	}
	while (i + 1 < size) {
		ret = r_socket_read (s, (ut8 *)buf + i, 1);
		if (ret == 0) {
			if (i > 0) {
				return i;
			}
			return -1;
		}
		if (ret < 0) {
			r_socket_close (s);
			return i == 0? -1: i;
		}
		if (buf[i] == '\r' || buf[i] == '\n') {
			buf[i] = 0;
			break;
		}
		i += ret;
	}
	buf[i] = '\0';
	return i;
}

R_API RSocket *r_socket_new_from_fd(int fd) {
	RSocket *s = R_NEW0 (RSocket);
	s->fd = fd;
	s->proto = R_SOCKET_PROTO_DEFAULT;
	return s;
}

R_API ut8 *r_socket_slurp(RSocket *s, int *len) {
	int blockSize = 4096;
	ut8 *ptr, *buf = malloc (blockSize);
	if (!buf) {
		return NULL;
	}
	int copied = 0;
	if (len) {
		*len = 0;
	}
	for (;;) {
		if (copied > INT_MAX - 2 * blockSize) {
			R_LOG_ERROR ("Stream is too large");
			copied = 0;
			break;
		}
		int rc = r_socket_read (s, buf + copied, blockSize);
		if (rc > 0) {
			copied += rc;
		}
		ptr = realloc (buf, copied + blockSize);
		if (!ptr) {
			break;
		}
		buf = ptr;
		if (rc < 1) {
			break;
		}
	}
	if (copied == 0) {
		R_FREE (buf);
	}
	if (len) {
		*len = copied;
	}
	return buf;
}

#endif // EMSCRIPTEN
