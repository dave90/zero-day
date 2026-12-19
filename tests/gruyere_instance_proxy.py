"""GET-only path gate for one live Gruyere instance in opt-in Codex tests.

The native runtime's current gateway enforces origins, not HTTPS paths. This
host fixture exposes only the supplied instance's home and snippets endpoint
through a local HTTP origin; Kali cannot dial Gruyere directly.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import httpx

from tests.gruyere_fixture import GRUYERE_URL


_INSTANCE_PATH = urlsplit(GRUYERE_URL).path
_HOME = _INSTANCE_PATH
_SNIPPETS = _INSTANCE_PATH + "snippets.gtl"
_UPSTREAM = "https://google-gruyere.appspot.com"


def permitted_gruyere_path(target: str) -> bool:
    """Allow two exact paths under the supplied instance, with one bounded uid."""
    if not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or parts.fragment or "%" in parts.path:
        return False
    if parts.path == _HOME:
        return not parts.query
    if parts.path != _SNIPPETS or len(parts.query) > 512:
        return False
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return len(pairs) == 1 and pairs[0][0] == "uid" and len(pairs[0][1]) <= 128


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        proxy: PathGuardedGruyereProxy = self.server
        self.close_connection = True
        if not permitted_gruyere_path(self.path):
            proxy.blocked.append(self.path)
            self._answer(403, b"instance path denied")
            return
        with proxy._visits_lock:
            limited = len(proxy.visits) >= proxy.max_requests
            if not limited:
                proxy.visits.append(self.path)
        if limited:
            self._answer(429, b"request limit reached")
            return
        try:
            with httpx.Client(timeout=15, follow_redirects=False) as client:
                response = client.get(_UPSTREAM + self.path)
            if 300 <= response.status_code < 400:
                self._answer(502, b"upstream redirect blocked")
            elif len(response.content) > 1_000_000:
                self._answer(502, b"upstream response too large")
            else:
                self._answer(response.status_code, response.content,
                             response.headers.get("content-type", "text/plain"))
        except httpx.HTTPError:
            self._answer(502, b"upstream unavailable")

    def _answer(self, status: int, body: bytes, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class PathGuardedGruyereProxy(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *, max_requests: int = 6) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.max_requests = max_requests
        self.visits: list[str] = []
        self.blocked: list[str] = []
        self._visits_lock = threading.Lock()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self) -> PathGuardedGruyereProxy:
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=5)
