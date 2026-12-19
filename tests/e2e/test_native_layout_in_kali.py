"""Probe the native candidate mount layout in the actual Kali image."""
from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from zero.container.native_layout import build_native_layout_probe_args, prepare_native_layout


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")


def _image_exists() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not _image_exists(),
        reason=f"{IMAGE} image not built — run `docker build -t {IMAGE} -f docker/Dockerfile .`",
    ),
]


def test_native_mounts_hide_host_state_and_keep_scope_frozen(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    original = (
        "# Scope\n```zero-scope\n"
        '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
        "```\n"
    )
    (engagement / "pentest.md").write_text(original)
    state = engagement / ".pentest"
    state.mkdir()
    (state / "audit.jsonl").write_text("trusted audit marker")
    layout = prepare_native_layout(engagement, tmp_path / "run")
    (engagement / "pentest.md").write_text("a later Studio edit")
    command = (
        "set -eu; "
        "cat /work/pentest.md; "
        "if printf changed > /work/pentest.md 2>/dev/null; then exit 21; fi; "
        "test ! -e /work/.pentest/audit.jsonl; "
        "printf evidence > /evidence/probe.txt; "
        "printf scratch > /work/scratch.txt; "
        "test ! -e /root/.codex/auth.json"
    )
    args = build_native_layout_probe_args(
        layout, image=IMAGE, name=f"zero-layout-{uuid.uuid4().hex[:8]}", command=command,
    )
    result = subprocess.run(args, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, result.stderr
    assert result.stdout == original
    assert layout.scope.snapshot_path.read_text() == original
    assert (layout.evidence_dir / "probe.txt").read_text() == "evidence"
    assert (layout.work_dir / "scratch.txt").read_text() == "scratch"
    assert (state / "audit.jsonl").read_text() == "trusted audit marker"
