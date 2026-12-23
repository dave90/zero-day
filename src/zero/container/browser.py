"""Candidate per-actor Playwright MCP launcher for the native Kali runtime.

The trusted runtime starts one stdio process per actor as UID 10001. This module
prepares separate browser profiles and evidence directories and launches the MCP
server with the actor's configured scope gateway proxy.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path


BROWSER_UID = 10001
EVIDENCE_ROOT = Path("/evidence")
MCP_EXECUTABLE = Path("/opt/zero-browser/node_modules/.bin/playwright-mcp")


@dataclass(frozen=True, slots=True)
class BrowserPaths:
    actor_root: Path
    profile: Path
    artifacts: Path


def browser_paths(actor_id: str, evidence_root: Path = EVIDENCE_ROOT) -> BrowserPaths:
    """Derive stable, traversal-proof paths without exposing actor IDs on disk."""
    if (not isinstance(actor_id, str) or not 1 <= len(actor_id) <= 256
            or any(ord(char) < 32 or ord(char) == 127 for char in actor_id)):
        raise ValueError("actor_id must be a nonempty printable string of at most 256 characters")
    token = hashlib.sha256(("zero-browser-v1:" + actor_id).encode("utf-8")).hexdigest()
    actor_root = evidence_root / "browser" / token
    return BrowserPaths(actor_root, actor_root / "profile", actor_root / "artifacts")


def browser_mcp_command(paths: BrowserPaths, *, proxy_server: str | None = None) -> list[str]:
    """Keep profile, explicit file output, and auto evidence within this actor."""
    command = [
        str(MCP_EXECUTABLE),
        "--browser", "chromium",
        "--headless",
        "--sandbox",
        "--caps", "devtools",
        "--no-webmcp",
        "--ignore-roots",
        "--user-data-dir", str(paths.profile),
        "--output-dir", str(paths.artifacts),
        "--file-paths", "absolute",
        "--save-session",
    ]
    if proxy_server:
        command.extend(("--proxy-server", proxy_server))
    return command


def prepare_browser_paths(paths: BrowserPaths) -> None:
    """Create private actor directories below an already writable evidence mount."""
    root = paths.actor_root.parent.parent.resolve(strict=True)
    if not root.is_dir():
        raise RuntimeError("evidence root is not a directory")
    for path in (paths.actor_root.parent, paths.actor_root, paths.profile, paths.artifacts):
        path.mkdir(mode=0o700, exist_ok=True)
        if (path.is_symlink() or root not in path.resolve().parents
                or stat.S_IMODE(path.stat().st_mode) & 0o077):
            raise RuntimeError("browser evidence directory is not private or escaped its mount")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("actor_id", help="globally unique actor/session identifier")
    args = parser.parse_args()
    if os.geteuid() != BROWSER_UID:
        parser.error(f"Playwright MCP must run as browser UID {BROWSER_UID}")
    paths = browser_paths(args.actor_id)
    prepare_browser_paths(paths)
    # Playwright MCP resolves explicit screenshot/download filenames against its
    # workspace root, which --ignore-roots sets to the process working directory.
    os.chdir(paths.artifacts)
    os.environ["HOME"] = "/home/zero-browser"
    os.environ["XDG_CACHE_HOME"] = "/home/zero-browser/.cache"
    command = browser_mcp_command(
        paths, proxy_server=os.environ.get("PLAYWRIGHT_MCP_PROXY_SERVER"),
    )
    os.execv("/usr/bin/python3", ["/usr/bin/python3", "-m",
                                  "zero.container.browser_review_proxy", *command])


if __name__ == "__main__":
    main()
