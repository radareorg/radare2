#!/usr/bin/env python3

import os
import re
import signal
import socket
import subprocess
import time

R2AGENT = os.environ.get("R2AGENT", "r2agent")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port, process=None):
    for _ in range(300):
        if process is not None and process.poll() is not None:
            raise AssertionError("r2agent exited before listening")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing is listening on port {port}")


def get(port, path):
    # raw request line, so the path reaches r2agent exactly as written
    with socket.create_connection(("127.0.0.1", port), timeout=20) as connection:
        connection.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
        return connection.makefile(errors="replace").read()


def status(reply):
    return int(reply.split(None, 2)[1])


class Agent:
    def __init__(self, *args):
        self.port = free_port()
        # own process group, so the r2 sessions it spawns are stopped together with it
        self.process = subprocess.Popen([R2AGENT, *args, "-p", str(self.port)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        start_new_session=True)

    def __enter__(self):
        wait_for_port(self.port, self.process)
        return self

    def __exit__(self, *exc):
        os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait(timeout=5)

    def get(self, path):
        return get(self.port, path)


def session_answers(page):
    assert status(page) == 200
    session_port = int(re.search(r"http://localhost:(\d+)/", page).group(1))
    wait_for_port(session_port)
    assert get(session_port, "/cmd/?e%20hello").endswith("hello\n")


def check_default():
    with Agent() as agent:
        assert status(agent.get("/file/open/-q")) == 400
        for uri in ("r2pipe://true", "rap://127.0.0.1:9/", "malloc://16", "file:///dev/null"):
            assert status(agent.get("/file/open/" + uri)) == 400, uri
        session_answers(agent.get("/file/open//dev/null"))
    print("PASS r2agent rejects io uris by default")


def check_allow_uris():
    with Agent("-U") as agent:
        assert status(agent.get("/file/open/-q")) == 400
        session_answers(agent.get("/file/open/malloc://16"))
    print("PASS r2agent -U permits io uris")


def check_sandbox():
    sleeper = subprocess.Popen(["sleep", "60"])
    try:
        with Agent("-s") as agent:
            assert status(agent.get("/file/open//dev/null")) == 403
            assert status(agent.get(f"/proc/kill/{sleeper.pid}")) == 403
            assert status(agent.get("/")) == 200
            time.sleep(0.5)
            assert sleeper.poll() is None
        with Agent("-g", "socket,exec") as agent:
            assert status(agent.get("/file/open/malloc://16")) == 400
            session_answers(agent.get("/file/open//dev/null"))
    finally:
        sleeper.kill()
        sleeper.wait()
    print("PASS r2agent -s and -g sandbox grains")


if __name__ == "__main__":
    check_default()
    check_allow_uris()
    check_sandbox()
