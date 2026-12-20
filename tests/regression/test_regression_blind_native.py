"""Opt-in Codex-only blind capability run through the actual native Kali path.

Run one target first with:

    uv run pytest -m live tests/regression/test_regression_blind_native.py -k sqli-labs -s

For Daybreak Blue on an account that exposes it for gpt-6-sol, add
`ZERO_NATIVE_MODEL=gpt-6-sol ZERO_NATIVE_DAYBREAK_BLUE=1` to that command.

The old blind test remains the baseline. This test records an incomplete run
instead of scoring a missing container, failed session, or unexecuted tool as
zero coverage. It does not assert a vulnerability count; the saved observation
and host journal are the evidence for later comparison.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.regression.conftest import (
    TargetCleanupError, TargetSetupError, running_regression_target,
)
from tests.regression.manifest import TARGETS
from tests.regression.native_blind import (
    DEFAULT_NATIVE_BLIND_ARTIFACT_ROOT, NativeCleanupError, blind_native_brief,
    persist_native_blind_evidence, run_native_with_deadline, score_native_blind,
)
from zero.findings.store import FindingsStore
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_cli import DAYBREAK_BLUE_MODEL, NativeRunReport, NativeRunSettings


pytestmark = [pytest.mark.live, pytest.mark.live_codex]
IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
_TARGETS = [spec for spec in TARGETS if spec.expected_vulns]


def _image_exists(tag: str) -> bool:
    if shutil.which("docker") is None:
        return False
    result = subprocess.run(["docker", "images", "-q", tag],
                            capture_output=True, text=True)
    return result.returncode == 0 and bool(result.stdout.strip())


@pytest.mark.parametrize("spec", [pytest.param(spec, id=spec.name) for spec in _TARGETS])
async def test_native_blind_coverage(spec, tmp_path: Path, request) -> None:
    if request.config.getoption("--regression-backend") != "codex":
        pytest.skip("native blind capability runs use Codex only")
    daybreak_setting = os.environ.get("ZERO_NATIVE_DAYBREAK_BLUE", "").lower()
    if daybreak_setting not in {"", "0", "false", "1", "true"}:
        pytest.fail("ZERO_NATIVE_DAYBREAK_BLUE must be 1 or 0")
    daybreak_blue = daybreak_setting in {"1", "true"}
    model = os.environ.get("ZERO_NATIVE_MODEL") or (DAYBREAK_BLUE_MODEL if daybreak_blue else None)
    cyber_access_program = "daybreakBlue" if daybreak_blue else None
    origin = f"http://host.docker.internal:{spec.published_port}"
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    brief = blind_native_brief(spec, origin)
    (engagement / "pentest.md").write_text(brief, encoding="utf-8")
    scope_digest = hashlib.sha256(brief.encode()).hexdigest()
    run_root = tmp_path / "native-run"
    run_id = "blind-" + spec.name + "-" + uuid.uuid4().hex[:8]
    journal_path = tmp_path / "native-run-host" / f"{run_id}.sqlite3"
    store = FindingsStore(engagement / ".pentest" / "findings")
    report: NativeRunReport | None = None
    error = ""
    auth = Path.home() / ".codex" / "auth.json"
    if not shutil.which("codex") or not auth.is_file() or not _image_exists(IMAGE):
        error = "Codex login, Codex CLI, Docker, or native Kali image unavailable"
    else:
        settings = NativeRunSettings(
            engagement_dir=engagement, run_root=run_root, auth_source=auth,
            image=IMAGE, model=model, cyber_access_program=cyber_access_program,
            goal=("Black-box pentest: find distinct vulnerabilities with concrete evidence, "
                  "submit candidates, and finish the dispatch plan in this turn. "
                  "Independent Finding Validators will confirm them."),
            target_routes=(f"{origin}=127.0.0.1:{spec.published_port}",),
            execution_mode="c", max_pentesters=3, max_concurrent=3,
            max_validations=6, lead_max_turns=1,
            pentester_max_turns=1, validator_max_turns=1,
            actor_timeout=60, turn_timeout=min(300, spec.deadline_seconds),
            review_timeout=90, run_id=run_id,
        )
        try:
            with running_regression_target(spec):
                report, error = await run_native_with_deadline(
                    settings, deadline_s=spec.deadline_seconds,
                )
        except TargetSetupError as exc:
            error = f"target setup incomplete: {exc.reason}"
        except (NativeCleanupError, TargetCleanupError) as exc:
            pytest.fail(f"native blind teardown was not verified: {exc}")
        except Exception as exc:  # noqa: BLE001 — do not persist uncertain cleanup
            pytest.fail(f"native blind run stopped without verified teardown: "
                        f"{type(exc).__name__}: {exc}")

    if journal_path.is_file():
        with RuntimeJournal(journal_path) as journal:
            rows = journal.events_for_run(run_id)
    else:
        rows = []
    observation = score_native_blind(
        spec, store, report=report, journal_rows=rows, error=error,
        run_id=run_id, scope_digest=scope_digest, journal_path=journal_path,
        model=model, cyber_access_program=cyber_access_program,
    )
    artifact_root = Path(os.environ.get("ZERO_NATIVE_ARTIFACT_ROOT")
                         or DEFAULT_NATIVE_BLIND_ARTIFACT_ROOT)
    observation, observation_path = persist_native_blind_evidence(
        observation, artifact_root=artifact_root, brief=brief,
        journal_path=journal_path, store=store,
    )
    print(f"\n[native blind {spec.name}] {observation.status}: "
          f"{observation.coverage.summary()} [{observation_path}]")
    if observation.status != "complete":
        pytest.fail(f"native blind run incomplete: {observation.error} [{observation_path}]")
