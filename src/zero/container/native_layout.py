"""Host-owned filesystem layout for native-runtime boundary experiments.

This is separate from the production tool-RPC container. The native runtime
cannot be launched from this module: network is disabled, provider credentials
are absent, and no event collector is connected. Those boundaries must be
proved before a launcher can expose native actions.
"""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from zero.orchestrator.frozen_scope import FrozenScope, ScopeError, freeze_pentest_md


@dataclass(frozen=True, slots=True)
class NativeLayout:
    engagement_dir: Path
    run_root: Path
    work_dir: Path
    evidence_dir: Path
    scope: FrozenScope


def prepare_native_layout(engagement_dir: Path, run_root: Path) -> NativeLayout:
    """Stage isolated writable directories and the immutable engagement brief.

    The engagement directory, including ``.pentest`` audit and findings, is not
    mounted. Only ``work_dir`` and ``evidence_dir`` may become writable in a
    container. A fresh ``run_root`` is required for each run so stale files
    cannot be confused with new evidence or a prior scope snapshot.
    """
    engagement_dir = engagement_dir.resolve(strict=True)
    if not engagement_dir.is_dir():
        raise ScopeError("engagement path must be a directory")
    run_root = run_root.resolve()
    if (run_root == engagement_dir or run_root in engagement_dir.parents
            or engagement_dir in run_root.parents):
        raise ScopeError("native run directory must not overlap the engagement directory")
    if run_root.exists():
        raise ScopeError("native run directory must be fresh")
    run_root.mkdir(mode=0o700, parents=True)
    if stat.S_IMODE(run_root.stat().st_mode) != 0o700:
        raise ScopeError("native run directory must be private")
    work_dir = run_root / "work"
    work_dir.mkdir(mode=0o700)
    evidence_dir = run_root / "evidence"
    evidence_dir.mkdir(mode=0o700)
    scope = freeze_pentest_md(engagement_dir, run_root / "scope")
    # A file mount requires a file at the destination on Docker Desktop. The
    # placeholder is empty; the only authoritative copy is the host snapshot.
    fd = os.open(work_dir / "pentest.md", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    os.close(fd)
    return NativeLayout(
        engagement_dir=engagement_dir, run_root=run_root,
        work_dir=work_dir, evidence_dir=evidence_dir, scope=scope,
    )


def build_native_layout_probe_args(
    layout: NativeLayout, *, image: str, name: str, command: str,
) -> list[str]:
    """Build an offline Docker probe of mounts and file ownership.

    This is not the native runtime launcher. It runs a supplied harmless test
    command with no network, provider home, or host state mount. The caller
    checks the result and removes the probe container.
    """
    _validate_layout(layout)
    return [
        "docker", "run", "--rm", "--name", name,
        "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
        "--mount", f"type=bind,src={layout.work_dir},dst=/work",
        "--mount", f"type=bind,src={layout.evidence_dir},dst=/evidence",
        "--mount", f"type=bind,src={layout.scope.snapshot_path},dst=/work/pentest.md,readonly",
        "-w", "/work", "--entrypoint", "/bin/sh", image, "-c", command,
    ]


def _validate_layout(layout: NativeLayout) -> None:
    root = layout.run_root
    engagement = layout.engagement_dir
    if (not root.is_dir() or root.resolve() != root
            or stat.S_IMODE(root.stat().st_mode) != 0o700
            or root == engagement or root in engagement.parents
            or engagement in root.parents):
        raise ScopeError("native run directory is not private and disjoint")
    for directory, expected in (
        (layout.work_dir, root / "work"),
        (layout.evidence_dir, root / "evidence"),
    ):
        if (directory != expected or not directory.is_dir()
                or directory.resolve() != directory):
            raise ScopeError("native writable directory is missing or redirected")
    placeholder = layout.work_dir / "pentest.md"
    if placeholder.is_symlink() or not placeholder.is_file():
        raise ScopeError("native scope mount destination is missing or redirected")
    snapshot = layout.scope.snapshot_path
    if (snapshot.parent != root / "scope" or snapshot.is_symlink()
            or not snapshot.is_file() or snapshot.resolve() != snapshot
            or stat.S_IMODE(snapshot.stat().st_mode) != 0o400):
        raise ScopeError("native scope snapshot is missing or changed")
    raw = snapshot.read_bytes()
    if (raw != layout.scope.text.encode("utf-8")
            or hashlib.sha256(raw).hexdigest() != layout.scope.digest):
        raise ScopeError("native scope snapshot changed after freezing")
