"""Read Git metadata without modifying the checkout or printing file contents."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path


def git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, timeout=30, check=False
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or "Git command failed")
    return result.stdout


def find_repo(path: Path) -> Path:
    path = path.expanduser().resolve()
    if not path.is_dir():
        raise ValueError(f"Repository directory does not exist: {path}")
    try:
        return Path(os.fsdecode(git(path, "rev-parse", "--show-toplevel")).strip())
    except (ValueError, FileNotFoundError):
        return path


def changed_paths(repo: Path, base: str = "HEAD") -> list[str]:
    # Resolve to a commit first: a ref supplied by the caller must never become a
    # git-diff option (for example --output=...) in this read-only operation.
    commit = git(repo, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}")
    # --no-renames retains both sides of a move for component impact analysis.
    changed = git(repo, "diff", "--no-renames", "--name-only", "-z", commit.decode().strip(), "--")
    untracked = git(repo, "ls-files", "--others", "--exclude-standard", "-z")
    return sorted({os.fsdecode(p) for p in (changed + untracked).split(b"\0") if p})


def snapshot(repo: Path) -> dict:
    """Fingerprint tracked and non-ignored untracked contents, including dirty work.

    Mtimes alone cannot identify the code that was tested. Symlinks contribute their
    link text rather than reading arbitrary files outside the repository.
    """
    head = git(repo, "rev-parse", "HEAD").decode().strip()
    paths = git(repo, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    digest = hashlib.sha256()
    for name in sorted(set(paths.split(b"\0")) - {b""}):
        path = repo / os.fsdecode(name)
        digest.update(name + b"\0")
        if path.is_symlink():
            digest.update(b"link:" + os.fsencode(os.readlink(path)))
        elif path.is_file():
            digest.update(b"executable:" + str(bool(path.stat().st_mode & 0o111)).encode())
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        else:
            digest.update(b"missing")
        digest.update(b"\0")
    return {"commit": head, "sha256": digest.hexdigest(), "changed_paths": changed_paths(repo)}
