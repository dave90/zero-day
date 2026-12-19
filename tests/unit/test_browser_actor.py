"""The candidate browser launcher keeps actor state and evidence separate."""
from __future__ import annotations

import stat

import pytest

from zero.container.browser import browser_mcp_command, browser_paths, prepare_browser_paths


def test_actor_paths_are_stable_distinct_and_inside_evidence(tmp_path):
    a1 = browser_paths("swarm:peer/1", tmp_path)
    a2 = browser_paths("swarm:peer/1", tmp_path)
    b = browser_paths("swarm:peer/2", tmp_path)
    assert a1 == a2
    assert a1.actor_root != b.actor_root
    assert a1.actor_root.parent == tmp_path / "browser"
    assert a1.profile.parent == a1.actor_root
    assert a1.artifacts.parent == a1.actor_root
    assert "swarm" not in str(a1.actor_root)


@pytest.mark.parametrize("actor_id", ["", "x" * 257, "bad\nactor", "bad\x00actor"])
def test_invalid_actor_id_is_rejected(tmp_path, actor_id):
    with pytest.raises(ValueError):
        browser_paths(actor_id, tmp_path)


def test_launcher_uses_persistent_private_profile_and_evidence(tmp_path):
    paths = browser_paths("actor-a", tmp_path)
    prepare_browser_paths(paths)
    for path in (paths.actor_root.parent, paths.actor_root, paths.profile, paths.artifacts):
        assert path.is_dir()
        assert stat.S_IMODE(path.stat().st_mode) == 0o700
    argv = browser_mcp_command(paths)
    assert "--headless" in argv and "--sandbox" in argv
    assert "--no-sandbox" not in argv and "--isolated" not in argv
    assert argv[argv.index("--user-data-dir") + 1] == str(paths.profile)
    assert argv[argv.index("--output-dir") + 1] == str(paths.artifacts)
    assert "--ignore-roots" in argv and "--no-webmcp" in argv
    proxied = browser_mcp_command(paths, proxy_server="http://127.0.0.1:18080")
    assert proxied[-2:] == ["--proxy-server", "http://127.0.0.1:18080"]
    prepare_browser_paths(paths)  # resuming the same actor does not reset its profile


def test_symlinked_browser_directory_cannot_escape_evidence(tmp_path):
    evidence = tmp_path / "evidence"
    outside = tmp_path / "outside"
    evidence.mkdir()
    outside.mkdir()
    (evidence / "browser").symlink_to(outside)
    with pytest.raises(RuntimeError):
        prepare_browser_paths(browser_paths("actor", evidence))
