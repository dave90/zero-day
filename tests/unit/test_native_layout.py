"""Native candidate mounts never include engagement-owned trusted state."""
from __future__ import annotations

import dataclasses
import hashlib
import os
from pathlib import Path

import pytest

from zero.container.native_layout import build_native_layout_probe_args, prepare_native_layout
from zero.orchestrator.frozen_scope import ScopeError


BRIEF = (
    "# Engagement\n\n```zero-scope\n"
    '{"version":1,"allow":["http://host.docker.internal:8080"],"exclude":[]}\n'
    "```\n"
)


def _engagement(tmp_path: Path) -> Path:
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(BRIEF)
    state = engagement / ".pentest"
    state.mkdir()
    (state / "audit.jsonl").write_text("host-owned")
    return engagement


def test_prepared_layout_freezes_scope_outside_engagement(tmp_path: Path):
    engagement = _engagement(tmp_path)
    layout = prepare_native_layout(engagement, tmp_path / "run")
    assert layout.scope.digest == hashlib.sha256(BRIEF.encode()).hexdigest()
    assert layout.scope.snapshot_path.read_text() == BRIEF
    assert layout.work_dir.parent == layout.evidence_dir.parent == layout.run_root
    assert (layout.work_dir / "pentest.md").read_bytes() == b""
    assert not (layout.work_dir / ".pentest").exists()
    (engagement / "pentest.md").write_text("changed after launch")
    assert layout.scope.snapshot_path.read_text() == BRIEF

    args = build_native_layout_probe_args(
        layout, image="zero-sandbox:latest", name="layout-test", command="true",
    )
    assert ["--network", "none"] == args[args.index("--network"):args.index("--network") + 2]
    assert "--read-only" in args and "--cap-drop" in args
    assert f"type=bind,src={layout.work_dir},dst=/work" in args
    assert f"type=bind,src={layout.evidence_dir},dst=/evidence" in args
    assert (f"type=bind,src={layout.scope.snapshot_path},"
            "dst=/work/pentest.md,readonly") in args
    assert str(engagement) not in " ".join(args)
    assert str(engagement / ".pentest") not in " ".join(args)


def test_layout_refuses_overlap_reuse_and_tampering(tmp_path: Path):
    engagement = _engagement(tmp_path)
    with pytest.raises(ScopeError, match="overlap"):
        prepare_native_layout(engagement, engagement / "run")
    with pytest.raises(ScopeError, match="overlap"):
        prepare_native_layout(engagement, tmp_path)
    layout = prepare_native_layout(engagement, tmp_path / "run")
    with pytest.raises(ScopeError, match="fresh"):
        prepare_native_layout(engagement, tmp_path / "run")
    layout.scope.snapshot_path.chmod(0o600)
    layout.scope.snapshot_path.write_text("tampered")
    with pytest.raises(ScopeError, match="scope snapshot"):
        build_native_layout_probe_args(layout, image="image", name="name", command="true")


def test_layout_refuses_redirected_writable_mount(tmp_path: Path):
    engagement = _engagement(tmp_path)
    layout = prepare_native_layout(engagement, tmp_path / "run")
    redirected = dataclasses.replace(layout, work_dir=engagement)
    with pytest.raises(ScopeError, match="writable directory"):
        build_native_layout_probe_args(redirected, image="image", name="name", command="true")
    (layout.work_dir / "pentest.md").unlink()
    (layout.work_dir / "pentest.md").symlink_to(engagement / "pentest.md")
    with pytest.raises(ScopeError, match="scope mount destination"):
        build_native_layout_probe_args(layout, image="image", name="name", command="true")


def test_probe_runs_as_non_root_host_identity(tmp_path: Path):
    layout = prepare_native_layout(_engagement(tmp_path), tmp_path / "run")
    args = build_native_layout_probe_args(layout, image="image", name="name", command="true")
    assert args[args.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
