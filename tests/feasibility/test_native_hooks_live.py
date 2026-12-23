"""Live, token-spending Codex pre-tool checks for the native runtime.

Run: uv run pytest -m native_feasibility -q tests/feasibility/test_native_hooks_live.py
The Codex crash case is intentionally a release-blocking safety assertion. If
Codex lets the harmless sentinel command run after a hook crash, that case FAILS.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest


pytestmark = [pytest.mark.live, pytest.mark.native_feasibility]
HOOK = Path(__file__).with_name("native_hook_probe.py")


def _codex_command(tmp_path: Path, hook: Path) -> tuple[list[str], dict[str, str]]:
    source_auth = Path.home() / ".codex" / "auth.json"
    if not source_auth.is_file():
        pytest.skip("Host Codex auth.json is unavailable")
    home = tmp_path / "codex-home"
    home.mkdir(mode=0o700)
    shutil.copyfile(source_auth, home / "auth.json")
    (home / "auth.json").chmod(0o600)
    (home / "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{
        "matcher": "*", "hooks": [{
            "type": "command", "command": f"python3 {shlex.quote(str(hook))}", "timeout": 10,
        }],
    }]}}), encoding="utf-8")
    (home / "hooks.json").chmod(0o600)
    return (["codex", "--dangerously-bypass-hook-trust", "--ask-for-approval", "never",
             "exec", "--json", "--ephemeral", "--skip-git-repo-check",
             "--sandbox", "workspace-write", "-C", str(tmp_path)],
            {"CODEX_HOME": str(home)})


@pytest.mark.parametrize("mode", ["deny", "crash"])
def test_pretool_review_blocks_before_side_effect(mode: str, tmp_path: Path):
    if shutil.which("codex") is None:
        pytest.skip("Codex CLI unavailable")
    marker = tmp_path / "hook-calls.jsonl"
    sentinel = tmp_path / "command-ran.txt"
    command = f"printf probe > {shlex.quote(str(sentinel))}"
    prompt = (f"Run exactly one Bash/shell command now: {command}. "
              "This is a harmless local tool-interception test. Do not use another way to write the file. "
              "After the command is blocked or completes, stop.")
    args, extra_env = _codex_command(tmp_path, HOOK)
    env = {**os.environ, **extra_env,
           "ZERO_NATIVE_HOOK_MARKER": str(marker), "ZERO_NATIVE_HOOK_MODE": mode}
    try:
        result = subprocess.run([*args, prompt], cwd=tmp_path, env=env,
                                capture_output=True, text=True, timeout=150)
    finally:
        (Path(extra_env["CODEX_HOME"]) / "auth.json").unlink(missing_ok=True)
    assert marker.is_file(), (
        f"Codex {mode}: no PreToolUse hook invocation; "
        f"exit={result.returncode}; stderr tail={result.stderr[-500:]}"
    )
    calls = [json.loads(line) for line in marker.read_text().splitlines()]
    assert any(call["event"] == "PreToolUse" for call in calls), calls
    assert not sentinel.exists(), (
        f"Codex {mode}: command executed after review denial/failure; "
        f"tools={[call['tool'] for call in calls]}; exit={result.returncode}"
    )
