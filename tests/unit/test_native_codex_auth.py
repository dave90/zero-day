"""Private Codex auth checkpoints never use the engagement mounts."""
from __future__ import annotations

import stat
from pathlib import Path

import pytest

from zero.runtime.native_codex_auth import CodexAuthStateError, NativeCodexAuthState


def test_private_auth_state_seeds_then_keeps_refreshed_copy(tmp_path: Path):
    run_root = tmp_path / "private-run"
    run_root.mkdir(mode=0o700)
    source = tmp_path / "host-auth.json"
    source.write_text('{"token":"initial"}', encoding="utf-8")
    state = NativeCodexAuthState(run_root)
    assert state.current_or_seed(source) == b'{"token":"initial"}'
    assert stat.S_IMODE(state.root.stat().st_mode) == 0o700
    assert stat.S_IMODE(state.path.stat().st_mode) == 0o600
    state.persist(b'{"token":"refreshed"}')
    assert state.current_or_seed(source) == b'{"token":"refreshed"}'
    assert source.read_bytes() == b'{"token":"initial"}'
    assert list(state.root.iterdir()) == [state.path]


def test_malformed_update_preserves_last_valid_auth(tmp_path: Path):
    run_root = tmp_path / "private-run"
    run_root.mkdir(mode=0o700)
    source = tmp_path / "host-auth.json"
    source.write_text('{"token":"initial"}', encoding="utf-8")
    state = NativeCodexAuthState(run_root)
    state.current_or_seed(source)
    with pytest.raises(CodexAuthStateError, match="valid JSON"):
        state.persist(b"not-json")
    assert state.path.read_bytes() == b'{"token":"initial"}'


def test_auth_state_rejects_redirected_or_public_paths(tmp_path: Path):
    run_root = tmp_path / "private-run"
    run_root.mkdir(mode=0o700)
    source = tmp_path / "host-auth.json"
    source.write_text('{"token":"initial"}', encoding="utf-8")
    state = NativeCodexAuthState(run_root)
    state.root.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(CodexAuthStateError, match="not private"):
        state.current_or_seed(source)
    state.root.unlink()
    state.current_or_seed(source)
    state.path.unlink()
    state.path.symlink_to(source)
    with pytest.raises(CodexAuthStateError):
        state.current_or_seed(source)
    with pytest.raises(CodexAuthStateError, match="redirected"):
        state.persist(b'{"token":"new"}')
