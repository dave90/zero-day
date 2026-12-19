"""Bounded, host-owned mirror of native actor files into Studio artifacts.

Only the actor's narrow /work and /evidence mounts are read. The mirror never
imports the mounted pentest.md placeholder, provider home, audit, or findings.
Source files are opened relative to no-follow directory descriptors so an
actor-created symlink cannot redirect a Studio artifact read outside the run.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from zero_web.artifacts import contained


MAX_FILES = 2_000
MAX_ENTRIES = 5_000
MAX_DEPTH = 16
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
SCAN_INTERVAL_SECONDS = 1.0
_ACTOR_ID = re.compile(r"[A-Za-z0-9_-]{1,80}\Z")
_SECURE_FD_SCAN = all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


@dataclass(frozen=True, slots=True)
class MirrorSummary:
    copied: int = 0
    skipped: int = 0


class NativeEvidenceMirror:
    """Copy only regular actor files to a visible, sealable Studio directory."""

    def __init__(self, *, run_root: Path, work_root: Path, session_id: str,
                 actor_ids: tuple[str, ...]):
        if not _SECURE_FD_SCAN or os.name == "nt":
            raise ValueError("Native evidence needs no-follow directory descriptors")
        if not _ACTOR_ID.fullmatch(session_id):
            raise ValueError("native evidence needs a path-safe session ID")
        if not actor_ids or len(set(actor_ids)) != len(actor_ids) or any(
            not isinstance(actor_id, str) or not _ACTOR_ID.fullmatch(actor_id)
            for actor_id in actor_ids
        ):
            raise ValueError("native evidence needs unique path-safe actor IDs")
        self.run_root = run_root
        self.work_root = work_root
        self.actor_ids = actor_ids
        self.destination = work_root / ".native_artifacts" / session_id
        self._last_scan = 0.0

    def sync(self, *, force: bool = False) -> MirrorSummary:
        """Mirror settled files; the final forced call runs after actor teardown."""
        now = time.monotonic()
        if not force and now - self._last_scan < SCAN_INTERVAL_SECONDS:
            return MirrorSummary()
        self._last_scan = now
        budget = _Budget()
        budget.stored_files, budget.stored_bytes = self._stored_usage()
        for actor_id in self.actor_ids:
            token = hashlib.sha256(actor_id.encode()).hexdigest()[:24]
            for kind in ("work", "evidence"):
                source = self.run_root / "actors" / token / kind
                try:
                    source_fd = os.open(source, _DIR_FLAGS)
                except FileNotFoundError:
                    continue  # A planned validator may never start.
                except OSError:
                    budget.skipped += 1
                    continue
                try:
                    self._walk(source_fd, self.destination / actor_id / kind,
                               kind=kind, depth=0, budget=budget, force=force)
                finally:
                    os.close(source_fd)
        return MirrorSummary(budget.copied, budget.skipped)

    def _stored_usage(self) -> tuple[int, int]:
        if not self.destination.exists():
            return 0, 0
        contained(self.work_root, self.destination)
        files = total = entries = 0
        for path in self.destination.rglob("*"):
            entries += 1
            if entries > MAX_ENTRIES:
                return MAX_FILES, MAX_TOTAL_BYTES
            safe = contained(self.work_root, path)
            if safe.is_file():
                files += 1
                total += safe.stat().st_size
                if files >= MAX_FILES or total >= MAX_TOTAL_BYTES:
                    return files, total
        return files, total

    def _walk(self, source_fd: int, destination: Path, *, kind: str,
              depth: int, budget: _Budget, force: bool) -> None:
        if depth >= MAX_DEPTH:
            budget.skipped += 1
            return
        with os.scandir(source_fd) as entries:
            for entry in entries:
                budget.entries += 1
                if budget.entries > MAX_ENTRIES:
                    budget.skipped += 1
                    return
                if (kind == "work" and depth == 0 and entry.name == "pentest.md"):
                    continue
                try:
                    mode = entry.stat(follow_symlinks=False).st_mode
                except OSError:
                    budget.skipped += 1
                    continue
                if stat.S_ISDIR(mode):
                    try:
                        child_fd = os.open(entry.name, _DIR_FLAGS, dir_fd=source_fd)
                    except OSError:
                        budget.skipped += 1
                        continue
                    try:
                        self._walk(child_fd, destination / entry.name, kind=kind,
                                   depth=depth + 1, budget=budget, force=force)
                    finally:
                        os.close(child_fd)
                elif stat.S_ISREG(mode):
                    budget.files += 1
                    if budget.files > MAX_FILES:
                        budget.skipped += 1
                        continue
                    self._copy_file(source_fd, entry.name, destination / entry.name,
                                    budget=budget, force=force)
                else:
                    budget.skipped += 1

    def _ensure_destination(self, parent: Path) -> None:
        if not self.work_root.is_dir() or self.work_root.is_symlink():
            raise ValueError("Studio work root is missing or redirected")
        contained(self.work_root, parent)
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        contained(self.work_root, parent)

    def _copy_file(self, source_dir_fd: int, name: str, destination: Path, *,
                   budget: _Budget, force: bool) -> None:
        try:
            source_fd = os.open(name, _FILE_FLAGS, dir_fd=source_dir_fd)
        except OSError:
            budget.skipped += 1
            return
        try:
            before = os.fstat(source_fd)
            if not stat.S_ISREG(before.st_mode):
                budget.skipped += 1
                return
            if (before.st_size > MAX_FILE_BYTES
                    or budget.total_bytes + before.st_size > MAX_TOTAL_BYTES):
                budget.skipped += 1
                return
            budget.total_bytes += before.st_size
            self._ensure_destination(destination.parent)
            current = None
            if not destination.is_symlink():
                try:
                    current = destination.stat()
                except FileNotFoundError:
                    pass
            if (not force and current is not None
                    and current.st_size == before.st_size
                    and current.st_mtime_ns == before.st_mtime_ns):
                return
            old_size = current.st_size if current is not None else 0
            if (budget.stored_files + (current is None) > MAX_FILES
                    or budget.stored_bytes - old_size + before.st_size > MAX_TOTAL_BYTES):
                budget.skipped += 1
                return
            target_fd, temporary = tempfile.mkstemp(prefix=".native-copy-",
                                                     dir=destination.parent)
            try:
                with os.fdopen(target_fd, "wb") as output:
                    remaining = before.st_size
                    while remaining:
                        chunk = os.read(source_fd, min(remaining, 1024 * 1024))
                        if not chunk:
                            budget.skipped += 1
                            return
                        output.write(chunk)
                        remaining -= len(chunk)
                after = os.fstat(source_fd)
                if (after.st_ino != before.st_ino or after.st_size != before.st_size
                        or after.st_mtime_ns != before.st_mtime_ns):
                    budget.skipped += 1
                    return
                os.utime(temporary, ns=(before.st_atime_ns, before.st_mtime_ns),
                         follow_symlinks=False)
                contained(self.work_root, destination.parent)
                os.replace(temporary, destination)
                budget.copied += 1
                budget.stored_files += current is None
                budget.stored_bytes += before.st_size - old_size
            finally:
                Path(temporary).unlink(missing_ok=True)
        finally:
            os.close(source_fd)


@dataclass(slots=True)
class _Budget:
    entries: int = 0
    files: int = 0
    total_bytes: int = 0
    stored_files: int = 0
    stored_bytes: int = 0
    copied: int = 0
    skipped: int = 0
