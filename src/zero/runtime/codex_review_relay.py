"""Container-side hook socket, carried to the host over docker exec stdio.

The host launches this process as root. Its socket directory is root-owned and
searchable by the actor, but the actor cannot replace the listener. This relay
does not decide or record approvals; it forwards one proposal at a time.
"""
from __future__ import annotations

import json
import select
import socket
import stat
import sys
import threading
from pathlib import Path

from zero.runtime.command_review import MAX_MESSAGE_BYTES, ActionProposal, _unique_keys


def _prepare_socket(path: Path) -> None:
    parent = path.parent
    if parent.exists():
        info = parent.stat()
        if (parent.is_symlink() or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o711):
            raise RuntimeError("review socket directory is not root-owned and private")
    else:
        parent.mkdir(mode=0o711)
    if path.exists() or path.is_symlink():
        raise RuntimeError("review socket path already exists")


def run(path: Path) -> None:
    _prepare_socket(path)
    busy = threading.Lock()
    output_lock = threading.Lock()
    stopped = threading.Event()

    def send_host(request: bytes) -> None:
        with output_lock:
            sys.stdout.buffer.write(request)
            sys.stdout.buffer.flush()

    def host_answer() -> bytes | None:
        try:
            answer = sys.stdin.buffer.readline(MAX_MESSAGE_BYTES + 1)
        except (OSError, ValueError):
            stopped.set()
            return None
        if not answer or len(answer) > MAX_MESSAGE_BYTES or not answer.endswith(b"\n"):
            stopped.set()
            return None
        return answer

    def watch_disconnect(conn: socket.socket, proposal: ActionProposal,
                         done: threading.Event) -> None:
        # The host must cancel the exact pending review before this relay can
        # reuse its single response stream for another action.
        while not done.wait(0.1):
            try:
                readable, _, _ = select.select([conn], [], [], 0)
                disconnected = bool(readable) and not conn.recv(1, socket.MSG_PEEK)
            except (OSError, ValueError):
                disconnected = True
            if disconnected:
                try:
                    send_host((json.dumps({
                        "kind": "cancel_review", "call_id": proposal.call_id,
                        "scope_digest": proposal.scope_digest,
                    }) + "\n").encode())
                except (OSError, ValueError):
                    stopped.set()
                return

    def reject(conn: socket.socket, proposal: ActionProposal, reason: str) -> None:
        conn.sendall((json.dumps({
            "call_id": proposal.call_id, "scope_digest": proposal.scope_digest,
            "decision": "reject", "reason": reason,
        }) + "\n").encode())

    def forward(conn: socket.socket) -> None:
        acquired = False
        done = threading.Event()
        try:
            with conn:
                conn.settimeout(5)
                request = conn.makefile("rb").readline(MAX_MESSAGE_BYTES + 1)
                if not request or len(request) > MAX_MESSAGE_BYTES or not request.endswith(b"\n"):
                    conn.sendall(b'{"decision":"reject","reason":"invalid proposal"}\n')
                    return
                proposal = ActionProposal.from_dict(json.loads(request, object_pairs_hook=_unique_keys))
                acquired = busy.acquire(blocking=False)
                if not acquired:
                    reject(conn, proposal, "review busy; another action is awaiting a decision")
                    return
                conn.settimeout(None)
                send_host(request)
                threading.Thread(target=watch_disconnect, args=(conn, proposal, done),
                                 daemon=True).start()
                answer = host_answer()
                done.set()
                if answer is None:
                    reject(conn, proposal, "host review unavailable")
                    return
                conn.sendall(answer)
        except (OSError, ValueError):
            pass  # A cancelled hook may reset its socket; later reviews still run.
        finally:
            done.set()
            if acquired:
                busy.release()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        path.chmod(0o666)  # The actor can connect, not replace the root-owned socket.
        listener.listen(16)
        listener.settimeout(0.5)
        sys.stdout.buffer.write(b'{"kind":"ready"}\n')
        sys.stdout.buffer.flush()
        try:
            while not stopped.is_set():
                try:
                    conn, _ = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=forward, args=(conn,), daemon=True).start()
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 -m zero.runtime.codex_review_relay SOCKET")
    run(Path(sys.argv[1]))
