#!/usr/bin/env python3
"""Attach to a KD target that refuses the handshake and keep using the debugger."""
import os
import socket
import struct
import subprocess
import tempfile
import threading

R2 = os.environ.get('R2', 'r2')

KD_PACKET_CTRL = 0x69696969
KD_PACKET_TYPE_RESEND = 5


def serve(listener):
    # kd_packet_t: leader, type, length, id, checksum
    resend = struct.pack('<IHHII', KD_PACKET_CTRL, KD_PACKET_TYPE_RESEND, 0, 0, 0)
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            # r2 sends the break-in byte followed by a RESET control packet
            conn.recv(1 + 16, socket.MSG_WAITALL)
            conn.sendall(resend)
            while conn.recv(4096):
                pass


def main():
    with tempfile.TemporaryDirectory(prefix='r2-winkd-') as directory:
        path = os.path.join(directory, 'kd.sock')
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        listener.listen(1)
        threading.Thread(target=serve, args=(listener,), daemon=True).start()
        # every debug command must fail cleanly once the handshake failed
        cmds = 'dp;dpt;dm;dp=0;dc;ds;dr;dp-'
        try:
            # -a x86 keeps the test host-independent: the winkd plugin only
            # attaches when the arch is x86, -a sets it on every host.
            result = subprocess.run([R2, '-N', '-a', 'x86', '-q', '-c', cmds, '-d', 'winkd://' + path],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=directory,
                                    stdin=subprocess.DEVNULL, timeout=60)
        finally:
            listener.close()
        assert result.returncode == 0, 'r2 exited with %d: %s' % (result.returncode, result.stderr.decode(errors='replace'))
        assert b'Could not connect to winkd' in result.stderr, result.stderr.decode(errors='replace')
    print('winkd attach failure handled')


if __name__ == '__main__':
    main()
