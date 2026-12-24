"""Run-owned immutable script publication, never execution or actor path access."""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import tempfile
from pathlib import Path

ROOT = "/work/.zero-custom-tools"
_REFERENCE = re.compile(re.escape(ROOT) + r"/([A-Za-z0-9][A-Za-z0-9_-]{0,63})/v([1-9][0-9]*)\Z")


class NativeCustomArtifacts:
    def __init__(self, root: Path, run_id: str) -> None:
        if root.is_symlink():
            raise ValueError("custom artifact root cannot be a symlink")
        root.mkdir(mode=0o755, parents=True, exist_ok=True)
        if not root.is_dir():
            raise ValueError("custom artifact root must be a directory")
        self.root = root.resolve(strict=True)
        self.run_id = run_id
        marker = self.root / ".zero-run"
        self._exclusive(marker, run_id.encode(), 0o444)
        self._versions: dict[tuple[str, int], dict] = {}

    @staticmethod
    def _exclusive(path: Path, raw: bytes, mode: int) -> None:
        fd, temporary = tempfile.mkstemp(prefix=".zero-publish-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
                os.fchmod(output.fileno(), mode)
            try:
                # Link publishes complete bytes exclusively, never a partial
                # file visible on an already-running actor's read-only mount.
                os.link(temporary, path, follow_symlinks=False)
            except FileExistsError:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as existing:
                    if not stat.S_ISREG(os.fstat(existing.fileno()).st_mode) or existing.read(len(raw) + 1) != raw:
                        raise ValueError("published custom artifact differs from durable source") from None
            directory_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            os.unlink(temporary)

    def publish(self, value: dict) -> None:
        if value.get("deleted"):
            return  # Published versions remain readable after catalog deletion.
        name, version = value["name"], value["version"]
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", name) is None or type(version) is not int or version < 1:
            raise ValueError("invalid custom artifact identity")
        directory = self.root / name
        if directory.is_symlink():
            raise ValueError("custom artifact directory cannot be a symlink")
        directory.mkdir(mode=0o755, exist_ok=True)
        raw = value["content"].encode()
        self._exclusive(directory / f"v{version}", raw, 0o555)
        self._versions[(name, version)] = {
            "path": f"{ROOT}/{name}/v{version}", "run_id": self.run_id,
            "creator_actor_id": value["actor_id"], "name": name, "version": version,
            "sha256": hashlib.sha256(raw).hexdigest(), "source": value["content"],
        }

    def referenced(self, command: str) -> list[dict]:
        if not isinstance(command, str):
            raise ValueError("custom script command must be text")
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        try:
            tokens = list(lexer)
        except ValueError:
            return []  # Invalid shell syntax remains opaque to source attestation.
        references = [match.groups() for token in tokens if (match := _REFERENCE.fullmatch(token))]
        results = []
        for name, version in dict.fromkeys(references):
            value = self._versions.get((name, int(version)))
            if value is None:
                raise ValueError("custom artifact path is not registered for this run")
            # Resolve only journal-derived simple names; never open an actor-supplied path.
            directory = self.root / name
            if self.root.is_symlink() or directory.is_symlink():
                raise ValueError("custom artifact publication path changed")
            path = directory / f"v{version}"
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError("custom artifact publication is not a regular file")
                raw = source.read(65_537)
            if hashlib.sha256(raw).hexdigest() != value["sha256"]:
                raise ValueError("custom artifact bytes differ from published source")
            if sum(len(item["source"].encode()) for item in results) + len(raw) > 128_000:
                raise ValueError("published script review context exceeds bounded source limit")
            results.append(dict(value))
        return results
