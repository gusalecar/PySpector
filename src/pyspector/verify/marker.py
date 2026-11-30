"""Out-of-band callback marker service.

Some exploits produce no reflected output: a blind SSRF fetches an attacker URL,
a blind command runs ``id`` with nowhere to print, a deserialization gadget calls
``os.system``. The marker is a tiny in-process HTTP listener; the payload is made
to contact ``http://<marker>/<token>`` (optionally appending command output), and
observing that token arrive proves the code ran.

The listener binds to loopback, so in the **local** runtime the target reaches it
directly. For the Docker runtime the sandbox rewrites the marker host to the
address the container uses to reach the host.
"""
from __future__ import annotations

import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


class MarkerService:
    def __init__(self, host: str = "127.0.0.1"):
        self._hits: dict[str, list[str]] = {}
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host = host
        self.port: int | None = None
        # Host the TARGET uses to reach the marker. Same as `host` for the local
        # runtime; the Docker sandbox sets this to host.docker.internal.
        self.reachable_host: str | None = None

    def start(self) -> "MarkerService":
        service = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self) -> None:
                path = urlparse(self.path).path.strip("/")
                token = path.split("/")[0] if path else ""
                body = ""
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    try:
                        body = self.rfile.read(length).decode("utf-8", errors="replace")
                    except Exception:
                        body = ""
                # The rest of the path can carry decoded command output.
                tail = path[len(token) + 1:] if len(path) > len(token) else ""
                service._note(token, tail + " " + body + " " + (self.headers.get("X-Pyspx", "")))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_GET = _record
            do_POST = _record
            do_PUT = _record

            def log_message(self, format, *args):  # silence access logs
                return

        self._server = ThreadingHTTPServer((self.host, 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def _note(self, token: str, payload: str) -> None:
        with self._lock:
            self._hits.setdefault(token, []).append(payload)

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise RuntimeError("marker not started")
        host = self.reachable_host or self.host
        return f"http://{host}:{self.port}"

    def new_token(self) -> str:
        return "cb" + secrets.token_hex(8)

    def url_for(self, token: str) -> str:
        return f"{self.base_url}/{token}"

    def saw(self, token: str) -> bool:
        with self._lock:
            return token in self._hits

    def payloads(self, token: str) -> list[str]:
        with self._lock:
            return list(self._hits.get(token, []))

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
