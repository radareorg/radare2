#!/usr/bin/env python3

import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import time


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/silent":
            self.server.waiting.set()
            self.server.release.wait(timeout=15)
            return
        if self.path == "/slow":
            time.sleep(1.3)
        status = 201 if self.command == "POST" else 200
        body = json.dumps({
            "method": self.command,
            "authorization": self.headers.get("Authorization"),
            "content_types": self.headers.get_all("Content-Type", []),
            "data": data.decode(),
        }).encode()
        if self.path == "/missing":
            status, body = 404, b"missing"
        elif self.path == "/empty":
            status, body = 204, b""
        elif self.path == "/text":
            body = "hello món\x00end".encode()
        elif self.path == "/redirect":
            status, body = 302, b""
        elif self.path == "/disconnect":
            self.close_connection = True
            return
        self.send_response(status)
        if status == 302:
            self.send_header("Location", self.server.https_url)
        self.send_header("Content-Length", str(len(body)))
        try:
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_POST = do_GET

    def log_message(self, *_):
        pass


def command(executable, script, timeout=False):
    settings = ["-e", "log.level=3", "-e", "scr.timeout=1"] if timeout else ["-e", "log.level=0"]
    return [executable, "-NNq", "-e", "scr.color=0", *settings,
            "-c", "'js " + script, "-c", "q", "-"]


def check_silent(executable, url, server, *, timeout):
    server.waiting = threading.Event()
    script = ('try { r2.http("GET", "' + url + '/silent", ""); } '
              'catch (e) { console.log(e.message); }')
    process = subprocess.Popen(command(executable, script, timeout), env=dict(os.environ, R2_CURL="0"),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if not server.waiting.wait(timeout=5):
            raise AssertionError("Native HTTP request did not reach the server")
        if not timeout:
            process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode == 0, (process.returncode, stderr)
        if timeout:
            assert "Stopped because of timeout" in stderr, stderr
        else:
            assert not stderr, stderr
        assert stdout == "HTTP request failed or denied\n", stdout
    finally:
        if process.returncode is None:
            process.kill()
            process.communicate(timeout=5)


def check_https_redirect(executable, url, server):
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "key.pem"
        cert = Path(directory) / "cert.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", key, "-out", cert], capture_output=True, timeout=15, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as tls:
            tls.socket = context.wrap_socket(tls.socket, server_side=True)
            server.https_url = f"https://127.0.0.1:{tls.server_port}/text"
            urls = json.dumps([server.https_url, url + "/redirect"])
            script = 'for (const url of ' + urls + ') { console.log(JSON.stringify(r2.http("GET", url, ""))); }'
            env = dict(os.environ, R2_CURL="0", CURL_CA_BUNDLE=str(cert), SSL_CERT_FILE=str(cert),
                       NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            thread = threading.Thread(target=tls.serve_forever, daemon=True)
            thread.start()
            try:
                result = subprocess.run(command(executable, script), env=env, capture_output=True,
                                        text=True, timeout=15, check=True)
            finally:
                tls.shutdown()
                thread.join(timeout=5)
            assert not result.stderr, result.stderr
            responses = [json.loads(line) for line in result.stdout.splitlines()]
            assert responses == [{"status": 200, "body": "hello món\x00end"}] * 2, responses


def main():
    root = Path(__file__).resolve().parents[2]
    executable = os.environ.get("R2", str(root / "binr/radare2/radare2"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.release = threading.Event()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}"
    cases = [
        ("GET", "/", "Authorization: Bearer test", None),
        ("POST", "/slow", "Authorization: Bearer test\ncontent-type: application/json", '{"prompt":"hello món"}'),
        ("POST", "/", "", None),
        ("GET", "/missing", "", None),
        ("GET", "/empty", "", None),
        ("GET", "/text", "", None),
        ("GET", "/disconnect", "", None),
    ]
    script = ""
    for method, path, headers, data in cases:
        args = [method, url + path, headers]
        if data is not None:
            args.append(data)
        call = "r2.http(" + ",".join(json.dumps(arg) for arg in args) + ")"
        script += "try { console.log(JSON.stringify(" + call + ")); }"
        script += " catch (e) { console.log(JSON.stringify({error:e.message})); }"
    try:
        transports = ["0", "1"] if shutil.which("curl") else ["0"]
        for curl in transports:
            env = dict(os.environ, R2_CURL=curl)
            result = subprocess.run(command(executable, script), env=env, capture_output=True,
                                    text=True, timeout=30, check=True)
            assert not result.stderr, result.stderr
            responses = [json.loads(line) for line in result.stdout.splitlines()]
            assert len(responses) == len(cases), result.stdout
            for response, case in zip(responses[:3], cases[:3]):
                method, _, _, data = case
                assert response.get("status") == (201 if method == "POST" else 200), (curl, response)
                received = json.loads(response["body"])
                assert received["method"] == method
                assert received["data"] == (data or "")
            assert json.loads(responses[0]["body"])["authorization"] == "Bearer test"
            post = json.loads(responses[1]["body"])
            assert post["authorization"] == "Bearer test"
            assert post["content_types"] == ["application/json"], post
            assert json.loads(responses[2]["body"])["content_types"] == ["application/x-www-form-urlencoded"]
            assert responses[3] == {"status": 404, "body": "missing"}
            assert responses[4] == {"status": 204, "body": ""}
            assert responses[5] == {"status": 200, "body": "hello món\x00end"}
            assert responses[6] == {"error": "HTTP request failed or denied"}
        if os.name == "posix":
            check_silent(executable, url, server, timeout=False)
            check_silent(executable, url, server, timeout=True)
            if shutil.which("curl") and shutil.which("openssl"):
                check_https_redirect(executable, url, server)
        print("QuickJS HTTP: GET, delayed POST, headers, status, UTF-8/NUL bodies and transport failures passed")
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
