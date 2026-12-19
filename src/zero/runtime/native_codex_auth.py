"""Private host checkpoint for a Kali Codex actor's refreshed login.

Only the host opens this directory. The actor receives a copy in container
tmpfs; neither the host state nor its temporary replacement is mounted into
Kali. File contents never enter process arguments or an audit event.
"""
from __future__ import annotations

import json
import os
import stat
import uuid
from pathlib import Path


MAX_AUTH_BYTES = 1_000_000


class CodexAuthStateError(ValueError):
    """The private auth checkpoint is unavailable or malformed."""


def _validate_auth(raw: bytes) -> bytes:
    if not raw or len(raw) > MAX_AUTH_BYTES:
        raise CodexAuthStateError("Codex auth has an invalid length")
    try:
        decoded = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CodexAuthStateError("Codex auth is not valid JSON") from None
    if not isinstance(decoded, dict) or not decoded:
        raise CodexAuthStateError("Codex auth must be a nonempty JSON object")
    return raw


def _read_regular(path: Path, *, private: bool) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise CodexAuthStateError("Codex auth file cannot be opened") from exc
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > MAX_AUTH_BYTES
                or (private and (info.st_uid != os.getuid()
                                 or stat.S_IMODE(info.st_mode) != 0o600))):
            raise CodexAuthStateError("Codex auth file ownership or mode is invalid")
        raw = bytearray()
        while len(raw) <= MAX_AUTH_BYTES:
            chunk = os.read(fd, min(65536, MAX_AUTH_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        return _validate_auth(bytes(raw))
    finally:
        os.close(fd)


class NativeCodexAuthState:
    """Atomic 0600 auth.json beneath one private NativeLayout.run_root."""

    def __init__(self, run_root: Path) -> None:
        self.run_root = run_root
        self.root = run_root / "codex-auth-state"
        self.path = self.root / "auth.json"

    def _ensure_root(self) -> None:
        if (self.run_root.is_symlink() or not self.run_root.is_dir()
                or self.run_root.resolve() != self.run_root
                or self.run_root.stat().st_uid != os.getuid()
                or stat.S_IMODE(self.run_root.stat().st_mode) != 0o700):
            raise CodexAuthStateError("native run root is not private")
        try:
            self.root.mkdir(mode=0o700, exist_ok=True)
        except OSError as exc:
            raise CodexAuthStateError("Codex auth state cannot be created") from exc
        if (self.root.is_symlink() or self.root.resolve() != self.root
                or not self.root.is_dir() or self.root.stat().st_uid != os.getuid()
                or stat.S_IMODE(self.root.stat().st_mode) != 0o700):
            raise CodexAuthStateError("Codex auth state is not private")

    def current_or_seed(self, source: Path) -> bytes:
        self._ensure_root()
        if self.path.exists() or self.path.is_symlink():
            return _read_regular(self.path, private=True)
        raw = _read_regular(source, private=False)
        self.persist(raw)
        return raw

    def persist(self, raw: bytes) -> None:
        self._ensure_root()
        _validate_auth(raw)
        if self.path.is_symlink():
            raise CodexAuthStateError("Codex auth state is redirected")
        temporary = self.root / f".auth-{uuid.uuid4().hex}"
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600)
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.path)
            directory_fd = os.open(self.root, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise CodexAuthStateError("Codex auth state could not be written") from exc
        finally:
            temporary.unlink(missing_ok=True)
