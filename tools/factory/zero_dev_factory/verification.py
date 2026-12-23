"""Run fixed offline software checks and retain a source-bound verification record.

Live assessment runners are deliberately outside this package. Independently
produced blind-evaluation reports can be attached as non-blocking observations.
"""

from __future__ import annotations

import html
import json
import os
import shutil
import signal
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .repository import snapshot

FILTER = "not live and not docker"


@dataclass(frozen=True)
class Check:
    name: str
    argv: tuple[str, ...]
    requires: tuple[str, ...]
    junit: str | None = None
    env: tuple[tuple[str, str], ...] = ()


def plan(suites: list[str], output: Path) -> list[Check]:
    selected = {"unit", "e2e"} if "all" in suites else set(suites)
    checks: list[Check] = []
    if "unit" in selected:
        checks.extend(
            [
                Check(
                    "core-unit",
                    (
                        "uv",
                        "run",
                        "--no-sync",
                        "pytest",
                        "tests/unit",
                        "tools/factory/tests",
                        "-q",
                        "-m",
                        FILTER,
                        f"--junitxml={output / 'core-unit.xml'}",
                    ),
                    ("pyproject.toml", "tests/unit"),
                    "core-unit.xml",
                ),
                Check(
                    "service-unit",
                    (
                        "uv",
                        "run",
                        "--no-sync",
                        "--project",
                        "ui/server",
                        "pytest",
                        "ui/server/tests",
                        "-q",
                        "-m",
                        FILTER,
                        f"--junitxml={output / 'service-unit.xml'}",
                    ),
                    ("ui/server/pyproject.toml", "ui/server/tests"),
                    "service-unit.xml",
                ),
                Check(
                    "frontend-unit",
                    (
                        "npm",
                        "--prefix",
                        "ui/web",
                        "run",
                        "test",
                        "--",
                        "--reporter=junit",
                        f"--outputFile={output / 'frontend-unit.xml'}",
                    ),
                    ("ui/web/package.json", "ui/web/node_modules"),
                    "frontend-unit.xml",
                ),
                Check(
                    "core-lint",
                    ("uv", "run", "--no-sync", "ruff", "check", "src", "tests"),
                    ("pyproject.toml", "src", "tests"),
                ),
                Check(
                    "service-lint",
                    (
                        "uv",
                        "run",
                        "--no-sync",
                        "--project",
                        "ui/server",
                        "ruff",
                        "check",
                        "ui",
                    ),
                    ("ui/server/pyproject.toml",),
                ),
            ]
        )
    if "e2e" in selected:
        checks.extend(
            [
                Check(
                    "core-e2e",
                    (
                        "uv",
                        "run",
                        "--no-sync",
                        "pytest",
                        "tests/e2e",
                        "-q",
                        "-m",
                        "not live",
                        f"--junitxml={output / 'core-e2e.xml'}",
                    ),
                    ("pyproject.toml", "tests/e2e"),
                    "core-e2e.xml",
                ),
                Check(
                    "frontend-build",
                    ("npm", "--prefix", "ui/web", "run", "build"),
                    ("ui/web/package.json", "ui/web/node_modules"),
                ),
                Check(
                    "studio-browser",
                    (
                        "npm",
                        "--prefix",
                        "ui/web",
                        "run",
                        "test:e2e",
                        "--",
                        "--reporter=junit",
                        "--output",
                        str(output / "playwright"),
                    ),
                    ("ui/web/playwright.config.ts", "ui/web/node_modules"),
                    "studio-browser.xml",
                    (
                        ("PLAYWRIGHT_JUNIT_OUTPUT_FILE", str(output / "studio-browser.xml")),
                        ("PLAYWRIGHT_JUNIT_OUTPUT_DIR", str(output)),
                        ("PLAYWRIGHT_JUNIT_OUTPUT_NAME", "studio-browser.xml"),
                    ),
                ),
            ]
        )
    return checks


def junit_counts(path: Path) -> dict[str, int]:
    if path.stat().st_size > 50 * 1024 * 1024:
        raise ValueError("JUnit report is larger than 50 MiB")
    root = ET.parse(path).getroot()
    counts = {"tests": 0, "passed": 0, "failed": 0, "skipped": 0}
    for case in root.iter("testcase"):
        counts["tests"] += 1
        if case.find("failure") is not None or case.find("error") is not None:
            counts["failed"] += 1
        elif case.find("skipped") is not None:
            counts["skipped"] += 1
        else:
            counts["passed"] += 1
    return counts


def load_blind_report(path: Path) -> dict:
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("Blind report is larger than 1 MiB")
    data = json.loads(path.read_text(encoding="utf-8"))
    required = ("model", "configuration", "budget", "source_revision", "results")
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("Blind report needs schema_version 1")
    if any(key not in data for key in required) or not isinstance(data["results"], list):
        raise ValueError(
            "Blind report needs model, configuration, budget, source_revision, results"
        )
    if (
        not isinstance(data["model"], str)
        or not data["model"]
        or not isinstance(data["source_revision"], str)
        or not data["source_revision"]
        or not isinstance(data["configuration"], dict)
        or not isinstance(data["budget"], dict)
    ):
        raise ValueError(
            "Blind metadata needs non-empty model/revision and configuration/budget objects"
        )
    if not data["results"]:
        raise ValueError("Blind report must contain at least one result")
    for item in data["results"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or item.get("status") not in {"passed", "failed", "blocked", "skipped", "inconclusive"}
            or not isinstance(item.get("observation"), str)
        ):
            raise ValueError("Each blind result needs name, status, and observation")
    return {
        "classification": "informational",
        "non_deterministic": True,
        "provenance": "Imported observation; not executed or independently verified by factory.",
        "report": data,
    }


def stop_process(proc: subprocess.Popen) -> None:
    """Terminate the process group we created, including children after parent exit."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        # A reaped parent can still have live children in its process group.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif proc.poll() is None:
        # taskkill /T targets the owned process tree rather than a process name.
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, check=False
        )
    proc.wait(timeout=5)


def execute_check(check: Check, repo: Path, output: Path, timeout: int) -> dict:
    record = {
        "name": check.name,
        "command": list(check.argv),
        "status": "blocked",
        "log": str(output / f"{check.name}.log"),
        "duration_seconds": 0.0,
    }
    missing = [item for item in check.requires if not (repo / item).exists()]
    if missing or shutil.which(check.argv[0]) is None:
        record["reason"] = (
            f"Missing prerequisites: {', '.join(missing)}"
            if missing
            else f"Executable not found: {check.argv[0]}"
        )
        Path(record["log"]).write_text(record["reason"] + "\n", encoding="utf-8")
        return record
    env = os.environ.copy()
    for variable in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "ZERO_UI_LIVE"):
        env.pop(variable, None)
    env.update({"CI": "1", "UV_NO_PROGRESS": "1"})
    env.update(dict(check.env))
    started = time.monotonic()
    proc = None
    with Path(record["log"]).open("wb") as log:
        try:
            proc = subprocess.Popen(
                list(check.argv),
                cwd=repo,
                env=env,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=os.name == "posix",
            )
            returncode = proc.wait(timeout=timeout)
            record["returncode"] = returncode
            record["status"] = "passed" if returncode == 0 else "failed"
        except subprocess.TimeoutExpired:
            record.update(status="inconclusive", reason=f"Timed out after {timeout} seconds")
        except KeyboardInterrupt:
            record.update(status="inconclusive", reason="Interrupted by operator", interrupted=True)
        except OSError as exc:
            record.update(status="blocked", reason=str(exc))
        finally:
            if proc is not None:
                stop_process(proc)
            record["duration_seconds"] = round(time.monotonic() - started, 3)
    if check.junit:
        xml_path = output / check.junit
        record["junit"] = str(xml_path)
        try:
            counts = junit_counts(xml_path)
            record["counts"] = counts
            if counts["failed"]:
                record["status"] = "failed"
            elif record["status"] == "passed" and not counts["tests"]:
                record.update(status="inconclusive", reason="JUnit report contains no test cases")
            elif record["status"] == "passed" and counts["skipped"]:
                record.update(status="inconclusive", reason="Required suite contains skipped tests")
        except (OSError, ValueError, ET.ParseError) as exc:
            if record["status"] == "passed":
                record.update(
                    status="inconclusive", reason=f"Missing or invalid JUnit report: {exc}"
                )
    return record


def markdown_cell(value: object) -> str:
    return (
        html.escape(str(value))
        .replace("|", "\\|")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("`", "&#96;")
    )


def render_report(result: dict) -> str:
    source = result["source_before"]
    lines = [
        "# Factory verification",
        "",
        f"**Deterministic result: {result['status']}**",
        "",
        f"Repository: `{result['repo']}`",
        f"Commit: `{source['commit']}`",
        f"Source fingerprint: `{source['sha256']}`",
        "",
        "| Check | Status | Tests / failures / skipped | Log |",
        "| --- | --- | --- | --- |",
    ]
    for item in result["checks"]:
        counts = item.get("counts", {})
        numbers = " / ".join(str(counts.get(key, "—")) for key in ("tests", "failed", "skipped"))
        log = Path(item["log"]).name
        lines.append(f"| {item['name']} | {item['status']} | {numbers} | [{log}]({log}) |")
        if item.get("reason"):
            lines.append(f"\n{item['name']}: {markdown_cell(item['reason'])}\n")
    lines.extend(["", "Blind observations do not change the deterministic result.", ""])
    blind = result.get("blind_evaluation")
    if blind:
        metadata = blind["report"]
        lines.extend(
            [
                "## Blind evaluation — informational and non-deterministic",
                "",
                blind["provenance"],
                "",
                f"Model: {markdown_cell(metadata['model'])}",
                "",
                f"Recorded source: {markdown_cell(metadata['source_revision'])}",
                "",
                f"Configuration: {markdown_cell(json.dumps(metadata['configuration'], sort_keys=True))}",
                "",
                f"Budget: {markdown_cell(json.dumps(metadata['budget'], sort_keys=True))}",
                "",
                "Metadata and observations are supplied by the external evaluator; inspect blind.json.",
                "",
                "| Case | Reported result | Observation |",
                "| --- | --- | --- |",
            ]
        )
        for case in blind["report"]["results"]:
            lines.append(
                "| "
                + " | ".join(markdown_cell(case[k]) for k in ("name", "status", "observation"))
                + " |"
            )
    if result["status"] == "stale":
        lines.extend(["", "Source changed during execution. Rerun against a stable snapshot."])
    lines.extend(
        [
            "",
            "## Final user journeys",
            "",
            "CLI journey: not executed by factory; use zero-verify-runtime.",
            "Studio journey: not executed by factory; use zero-verify-studio.",
            "",
            "This report is local. Review logs before attaching it to a PR; factory never posts it.",
        ]
    )
    return "\n".join(lines) + "\n"


def run_verification(
    repo: Path,
    suites: list[str],
    output: Path,
    timeout: int,
    blind: dict | None = None,
) -> dict:
    before = snapshot(repo)
    # A fresh directory prevents reports from a previous run satisfying this run.
    output.mkdir(parents=True, exist_ok=False)
    result = {
        "command": "verify",
        "repo": str(repo),
        "output": str(output),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "suites": suites,
        "source_before": before,
        "source_after": None,
        "status": "inconclusive",
        "checks": [],
        "blind_evaluation": blind,
    }
    interrupted = False
    try:
        for check in plan(suites, output):
            if check.name == "studio-browser" and any(
                c["name"] == "frontend-build" and c["status"] != "passed" for c in result["checks"]
            ):
                log = output / "studio-browser.log"
                log.write_text("Frontend build did not pass; browser run blocked.\n")
                result["checks"].append(
                    {
                        "name": check.name,
                        "command": list(check.argv),
                        "status": "blocked",
                        "reason": "Frontend build did not pass",
                        "log": str(log),
                    }
                )
                continue
            result["checks"].append(execute_check(check, repo, output, timeout))
            if result["checks"][-1].get("interrupted"):
                interrupted = True
                result["interrupted"] = True
                break
    except KeyboardInterrupt:
        interrupted = True
        result["interrupted"] = True
    finally:
        try:
            result["source_after"] = snapshot(repo)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            result["source_error"] = str(exc)
        statuses = [item["status"] for item in result["checks"]]
        if interrupted:
            result["status"] = "inconclusive"
        elif not result["source_after"] or before != result["source_after"]:
            result["status"] = "stale"
        elif "failed" in statuses:
            result["status"] = "failed"
        elif statuses and all(status == "passed" for status in statuses):
            result["status"] = "passed"
        else:
            result["status"] = "incomplete"
        if blind:
            (output / "blind.json").write_text(json.dumps(blind, indent=2) + "\n")
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        (output / "report.md").write_text(render_report(result), encoding="utf-8")
    return result
