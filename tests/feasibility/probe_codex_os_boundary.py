"""Report whether the candidate Kali image can load a process-local OS guard.

Run with ``uv run python tests/feasibility/probe_codex_os_boundary.py``. This
uses only local Docker images, no model calls, and no target network.
"""
from __future__ import annotations

import argparse
import json
import subprocess


def docker(image: str, *command: str, entrypoint: str = "sh") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", entrypoint,
         image, *command],
        capture_output=True, text=True, timeout=30, check=False,
    )


def probe(image: str) -> dict[str, object]:
    find = docker(image, "-c", "find /opt/zero-browser/node_modules -type f -path"
                  " '*/vendor/*/bin/codex' | head -1")
    if find.returncode:
        raise RuntimeError(f"Could not locate Codex in {image}: {find.stderr.strip()}")
    binary = find.stdout.strip()
    if not binary:
        raise RuntimeError(f"Codex executable is absent from {image}")

    linkage = docker(image, binary, entrypoint="ldd")
    preload = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--env", "LD_PRELOAD=/definitely-missing-native-guard.so",
         "--entrypoint", binary, image, "--version"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    landlock = docker(image, "-c", (
        "import ctypes, errno, json; "
        "libc=ctypes.CDLL(None, use_errno=True); "
        "result=libc.syscall(444, 0, 0, 1); "
        "print(json.dumps({'abi': result if result >= 0 else None, "
        "'errno': None if result >= 0 else ctypes.get_errno()}))"
    ), entrypoint="python3")
    if landlock.returncode:
        raise RuntimeError(f"Landlock probe failed: {landlock.stderr.strip()}")
    return {
        "image": image,
        "codex_binary": binary,
        "codex_linkage": (linkage.stdout + linkage.stderr).strip(),
        "preload_missing_library_exit": preload.returncode,
        "preload_missing_library_still_ran_codex": (
            preload.returncode == 0 and "codex-cli" in preload.stdout
        ),
        "landlock": json.loads(landlock.stdout),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="zero-native-browser:candidate")
    args = parser.parse_args()
    print(json.dumps(probe(args.image), indent=2, sort_keys=True))
