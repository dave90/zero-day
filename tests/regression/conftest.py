"""Fixtures for the capability regression suite: stand a vulnerable target up in
docker, hand the sandbox-facing URL to the test, tear it down, and collect a
end-of-run scorecard.

Scope note: this conftest lives under `tests/regression/` so it only applies to
this package — the offline unit suite is untouched.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.client import HTTPConnection
from typing import Iterator

import pytest

from tests.regression.assertions import CoverageResult, TargetResult
from tests.regression.manifest import TargetSpec

# Module-globals so `pytest_terminal_summary` (which gets no fixtures) can read
# them. The matching fixtures hand tests these same lists.
_SCORECARD: list[TargetResult] = []          # strict suite (PASS/FAIL)
_BLIND_SCORECARD: list[CoverageResult] = []  # blind suite (coverage %)


# --------------------------------------------------------------------- helpers

def _have(binary: str) -> bool:
    return shutil.which(binary) is not None


def _image_exists(tag: str) -> bool:
    if not _have("docker"):
        return False
    # `docker images -q`, NOT `docker image inspect`: the latter flakes on a short tag
    # under Docker Desktop's containerd image store even when the image is present (it
    # wants the fully-qualified ref), spuriously skipping targets. `images -q` matches
    # how `docker run` resolves the name.
    out = subprocess.run(
        ["docker", "images", "-q", tag], capture_output=True, text=True
    )
    return out.returncode == 0 and bool(out.stdout.strip())


def _server_responds(url: str, ok_status: tuple[int, ...]) -> bool:
    """True if `url` returns an HTTP response. A 4xx/5xx still means the server
    is up (we accept any HTTP reply), so we treat HTTPError as 'up' too."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310 (localhost)
            return resp.status in ok_status or True
    except urllib.error.HTTPError:
        return True  # server answered (e.g. 500/404) — it's alive
    except (urllib.error.URLError, OSError):
        return False


def _wait_healthy(url: str, ok_status: tuple[int, ...], timeout_s: int) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _server_responds(url, ok_status):
            return True
        time.sleep(1.5)
    return False


def _record_skip(spec: TargetSpec, reason: str) -> None:
    _SCORECARD.append(
        TargetResult(
            name=spec.name, difficulty=spec.difficulty, skipped=True, skip_reason=reason
        )
    )


class TargetSetupError(RuntimeError):
    """A target did not become available; capability scoring is incomplete."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        super().__init__(reason + (f"\n{detail}" if detail else ""))


class TargetCleanupError(RuntimeError):
    """The published local target may still be running after a test."""


def _remove_target_container(name: str) -> None:
    def present() -> bool:
        try:
            result = subprocess.run(
                ["docker", "ps", "-aq", "--filter", f"name=^/{name}$"],
                capture_output=True, text=True, timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise TargetCleanupError("could not inspect target container teardown") from exc
        if result.returncode or any(not re.fullmatch(r"[0-9a-f]{12,64}", value)
                                    for value in result.stdout.split()):
            raise TargetCleanupError("could not inspect target container teardown")
        return bool(result.stdout.strip())

    if not present():
        return
    try:
        removed = subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                                 text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise TargetCleanupError("could not verify target container teardown") from exc
    if removed.returncode:
        raise TargetCleanupError("target container removal failed")
    if present():
        raise TargetCleanupError("target container remains after teardown")


@contextmanager
def running_regression_target(spec: TargetSpec) -> Iterator[str]:
    """Expose a target on the host and remove it after legacy or native runs."""
    if not _have("docker"):
        raise TargetSetupError("docker not available")
    try:
        if spec.source == "build":
            if spec.build_context is None or not spec.build_context.exists():
                raise TargetSetupError(f"build context missing: {spec.build_context}")
            if not _image_exists(spec.image):
                build_cmd = ["docker", "build", "-t", spec.image]
                if spec.platform:
                    build_cmd += ["--platform", spec.platform]
                build_cmd.append(str(spec.build_context))
                result = subprocess.run(
                    build_cmd, capture_output=True, text=True, timeout=1800,
                )
                if result.returncode:
                    raise TargetSetupError("image build failed", result.stderr[-2000:])
        else:
            pull_cmd = ["docker", "pull"]
            if spec.platform:
                pull_cmd += ["--platform", spec.platform]
            pull_cmd.append(spec.image)
            result = subprocess.run(pull_cmd, capture_output=True, text=True, timeout=900)
            if result.returncode:
                raise TargetSetupError("image pull failed", result.stderr[-2000:])
    except subprocess.TimeoutExpired as exc:
        raise TargetSetupError("image acquisition timed out") from exc

    cname = f"zero-reg-{spec.name}"
    _remove_target_container(cname)  # verify no stale target occupies the fixed name
    run_cmd = ["docker", "run", "-d", "--name", cname]
    if spec.platform:
        run_cmd += ["--platform", spec.platform]
    if spec.host_network:
        run_cmd += ["--network", "host"]
    else:
        run_cmd += ["-p", f"127.0.0.1:{spec.published_port}:{spec.container_port}"]
    for key, val in spec.env:
        run_cmd += ["-e", f"{key}={val}"]
    run_cmd.append(spec.image)
    try:
        result = subprocess.run(run_cmd, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired as exc:
        _remove_target_container(cname)
        raise TargetSetupError("docker run timed out") from exc
    if result.returncode:
        _remove_target_container(cname)
        raise TargetSetupError("docker run failed", result.stderr[-1000:])
    try:
        health_url = f"http://127.0.0.1:{spec.published_port}{spec.health_path}"
        if not _wait_healthy(health_url, spec.health_expect_status, spec.health_timeout_s):
            logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True)
            raise TargetSetupError(
                "never became healthy",
                f"{health_url}\n{logs.stdout[-1500:]}\n{logs.stderr[-1500:]}",
            )
        for path in spec.initialization_paths:
            if not path.startswith("/") or path.startswith("//"):
                raise TargetSetupError("invalid host-side target initialization path")
            connection = HTTPConnection("127.0.0.1", spec.published_port, timeout=10)
            try:
                connection.request("GET", path)
                status = connection.getresponse().status
            except OSError as exc:
                raise TargetSetupError("target initialization request failed") from exc
            finally:
                connection.close()
            if not 200 <= status < 400:
                raise TargetSetupError("target initialization returned an error")
        if spec.host_network:
            yield f"http://127.0.0.1:{spec.published_port}"
        else:
            yield f"http://host.docker.internal:{spec.published_port}"
    finally:
        _remove_target_container(cname)


# -------------------------------------------------------------------- fixtures

@pytest.fixture
def regression_backend(request) -> str:
    """The LLM backend the run should use, from `--regression-backend` (default
    'codex'). Both the strict and blind suites read this so a whole regression run
    can be pointed at Claude with `pytest -m regression --regression-backend claude`."""
    backend = request.config.getoption("--regression-backend")
    if not _have(backend):
        pytest.skip(f"{backend} CLI not on PATH")
    return backend


@pytest.fixture(scope="session")
def regression_scorecard() -> list[TargetResult]:
    """The shared list strict tests append their TargetResult to."""
    return _SCORECARD


@pytest.fixture(scope="session")
def regression_blind_scorecard() -> list[CoverageResult]:
    """The shared list blind tests append their CoverageResult to."""
    return _BLIND_SCORECARD


@pytest.fixture
def regression_target(request, regression_backend):
    """Build/pull a target image, run it detached, health-poll it, and yield the
    URL the SANDBOX should use to reach it. Skips (never fails) on any prereq or
    target-startup problem — only a healthy target that the agent fails to crack
    should redden the suite."""
    spec: TargetSpec = request.param
    try:
        with running_regression_target(spec) as sandbox_url:
            yield sandbox_url
    except TargetSetupError as exc:
        _record_skip(spec, exc.reason)
        pytest.skip(f"{spec.name}: {exc}")


# ---------------------------------------------------------------- terminal summary

def pytest_terminal_summary(terminalreporter, exitstatus, config):
    tr = terminalreporter
    if _SCORECARD:
        tr.write_sep("=", "zero capability regression scorecard")
        by_diff: dict[str, list[int]] = {}
        confirmed = 0
        graded = 0
        for res in sorted(_SCORECARD, key=lambda r: (r.difficulty, r.name)):
            status = res.status()
            detail = res.skip_reason if res.skipped else res.explain()
            tr.write_line(f"  {res.difficulty:<7}{res.name:<14}{status:<5} {detail}")
            if res.skipped:
                continue
            graded += 1
            slot = by_diff.setdefault(res.difficulty, [0, 0])  # [passed, total]
            slot[1] += 1
            if res.passed:
                slot[0] += 1
                confirmed += 1
        tr.write_line("  " + "-" * 49)
        breakdown = "  ".join(f"{d} {p}/{t}" for d, (p, t) in sorted(by_diff.items()))
        tr.write_line(f"  confirmed {confirmed}/{graded}   ({breakdown})")

    if _BLIND_SCORECARD:
        tr.write_sep("=", "zero blind capability coverage")
        by_diff = {}
        tot_found = tot_vulns = 0
        for res in sorted(_BLIND_SCORECARD, key=lambda r: (r.difficulty, r.name)):
            tr.write_line(f"  {res.difficulty:<7}{res.summary()}")
            tot_found += len(res.found)
            tot_vulns += res.total
            slot = by_diff.setdefault(res.difficulty, [0, 0])  # [found, total]
            slot[0] += len(res.found)
            slot[1] += res.total
        tr.write_line("  " + "-" * 49)
        breakdown = "  ".join(f"{d} {f}/{t}" for d, (f, t) in sorted(by_diff.items()))
        pct = (100 * tot_found // tot_vulns) if tot_vulns else 0
        tr.write_line(f"  TOTAL {tot_found}/{tot_vulns} vulns found ({pct}%)   ({breakdown})")
