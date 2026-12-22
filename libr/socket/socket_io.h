/* radare - LGPL - Copyright 2026 - pancake */

#ifndef R_SOCKET_IO_H
#define R_SOCKET_IO_H

typedef struct {
	ut64 deadline;
	const RSocketHTTPClientOptions *options;
	bool native_only;
} SocketIOControl;

static inline bool socket_io_active(const SocketIOControl *control) {
	const RSocketHTTPClientOptions *options = control->options;
	return (!control->deadline || r_time_now_mono () < control->deadline)
		&& (!options || !options->cancel || !options->cancel (options->user));
}

R_IPI bool socket_connect_tcp_controlled(RSocket *s, const char *host, const char *port, const SocketIOControl *control);
R_IPI int socket_read_controlled(RSocket *s, ut8 *buf, int len, const SocketIOControl *control);
R_IPI int socket_write_controlled(RSocket *s, const void *buf, int len, const SocketIOControl *control);

#endif
