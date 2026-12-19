"""Container end of the candidate networkless HTTP egress relay.

The trusted host starts this as root with ``docker exec -i``. It listens only on
container loopback and forwards opaque TCP bytes over its own stdio channel.
The host endpoint applies scope policy; this process makes no target decisions.
It must never share this channel with review or audit messages.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import sys
import threading


MAX_DATA = 64 * 1024
MAX_FRAME = 100_000
MAX_CONNECTIONS = 128


class _Relay:
    def __init__(self, port: int) -> None:
        self.port = port
        self.clients: dict[int, socket.socket] = {}
        self.clients_lock = threading.Lock()
        self.output_lock = threading.Lock()
        self.client_eof: set[int] = set()
        self.host_eof: set[int] = set()

    def _mark_closed(self, key: int, *, from_host: bool) -> None:
        with self.clients_lock:
            (self.host_eof if from_host else self.client_eof).add(key)
            if key not in self.host_eof or key not in self.client_eof:
                return
            client = self.clients.pop(key, None)
            self.host_eof.discard(key)
            self.client_eof.discard(key)
        if client is not None:
            client.close()

    def _emit(self, kind: str, key: int, data: bytes | None = None) -> None:
        frame: dict[str, object] = {"type": kind, "id": key}
        if data is not None:
            frame["data"] = base64.b64encode(data).decode("ascii")
        encoded = json.dumps(frame, separators=(",", ":")).encode("ascii") + b"\n"
        with self.output_lock:
            sys.stdout.buffer.write(encoded)
            sys.stdout.buffer.flush()

    def _read_client(self, key: int, client: socket.socket) -> None:
        try:
            while data := client.recv(MAX_DATA):
                self._emit("data", key, data)
        except OSError:
            pass
        finally:
            try:
                self._emit("close", key)
            except OSError:
                pass
            self._mark_closed(key, from_host=False)

    def _read_host(self) -> None:
        for raw in sys.stdin.buffer:
            if len(raw) > MAX_FRAME:
                break
            try:
                frame = json.loads(raw)
                kind, key = frame["type"], frame["id"]
                if kind not in {"data", "close"} or type(key) is not int:
                    break
                with self.clients_lock:
                    client = self.clients.get(key)
                if client is None:
                    continue
                if kind == "data":
                    data = base64.b64decode(frame["data"], validate=True)
                    if len(data) > MAX_DATA:
                        break
                    try:
                        client.sendall(data)
                    except OSError:
                        self._mark_closed(key, from_host=True)
                else:
                    try:
                        client.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    finally:
                        self._mark_closed(key, from_host=True)
            except (KeyError, TypeError, ValueError):
                break
        # Losing the host transport closes the local proxy; a tool never gets
        # a direct route merely because this thread exits.
        os._exit(1)

    def serve(self) -> None:
        if os.geteuid() != 0:
            raise RuntimeError("egress relay must have a separate root identity")
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.port))
        listener.listen()
        self._emit("ready", 0)
        threading.Thread(target=self._read_host, daemon=True).start()
        key = 0
        while True:
            client, _ = listener.accept()
            with self.clients_lock:
                if len(self.clients) >= MAX_CONNECTIONS:
                    client.close()
                    continue
                key += 1
                self.clients[key] = client
            self._emit("open", key)
            threading.Thread(target=self._read_client, args=(key, client), daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18080)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    _Relay(args.port).serve()


if __name__ == "__main__":
    main()
