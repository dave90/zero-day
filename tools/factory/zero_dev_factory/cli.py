from __future__ import annotations

import argparse
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from . import __version__
from .documentation import check_docs, docs_impact
from .repository import find_repo
from .verification import load_blind_report, plan, run_verification


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="factory", description="Development checks for Zero; no assessment runner."
    )
    root.add_argument("--version", action="version", version=f"factory {__version__}")
    root.add_argument(
        "--repo", type=Path, default=Path.cwd(), help="Zero checkout or a subdirectory"
    )
    root.add_argument("--docs-root", type=Path, help="HTML documentation directory")
    root.add_argument("--json", action="store_true", help="Return structured JSON")
    commands = root.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify", help="Run unit/E2E software checks and write a PR report"
    )
    verify.add_argument(
        "--suite",
        choices=("unit", "e2e", "all"),
        action="append",
        help="Repeat to select suites; default: unit. all excludes live evaluations.",
    )
    verify.add_argument("--dry-run", action="store_true", help="Print commands without executing")
    verify.add_argument("--timeout", type=int, default=900, help="Seconds allowed per check")
    verify.add_argument("--output", type=Path, help="New artifact directory; must not exist")
    verify.add_argument(
        "--blind-report",
        type=Path,
        help="Import externally produced blind observations; informational only",
    )
    docs = commands.add_parser("docs", help="Check HTML documentation or suggest affected pages")
    doc_commands = docs.add_subparsers(dest="docs_command", required=True)
    doc_commands.add_parser("check", help="Validate local structure, links, anchors and indexes")
    impact = doc_commands.add_parser("impact", help="Map changed source files to component pages")
    impact.add_argument("--base", default="HEAD", help="Git comparison base; includes dirty work")
    impact.add_argument(
        "--paths", nargs="+", help="Explicit repository-relative paths instead of Git"
    )
    return root


def emit(data: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, indent=2))
        return
    print(f"{data['command']}: {data['status']}")
    if "docs_root" in data:
        print(f"Documentation: {data['docs_root']}")
    for error in data.get("errors", []):
        print(f"  ERROR: {error}")
    for item in data.get("affected", []):
        print(f"  {item['component']}: {item['page']} ({item['reason']})")
    for path in data.get("unmapped_paths", []):
        print(f"  UNMAPPED: {path}")
    for check in data.get("checks", []):
        print(f"  {check['name']}: {check['status']}")
        if check.get("reason"):
            print(f"    {check['reason']}")
        if data["status"] == "planned":
            print(f"    {json.dumps(check['command'])}")
    if data.get("output") and data["status"] != "planned":
        print(f"Report: {Path(data['output']) / 'report.md'}")
    if data.get("limitations"):
        print(data["limitations"])


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        repo = find_repo(args.repo)
        if args.command == "docs":
            if args.docs_root:
                docs = args.docs_root.expanduser().resolve()
            elif (repo / "docs" / "index.html").is_file():
                docs = repo / "docs"
            else:
                docs = Path(__file__).parent / "docs"
            result = (
                check_docs(repo, docs)
                if args.docs_command == "check"
                else docs_impact(repo, docs, args.paths, args.base)
            )
        else:
            if args.timeout < 1:
                raise ValueError("--timeout must be at least 1 second")
            if args.output:
                output = args.output.expanduser().resolve()
            else:
                state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state")))
                name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
                output = state / "zero-dev-factory" / "runs" / name
            # Keep generated artifacts outside the tested source so they cannot make
            # their own source fingerprint stale or pollute the user's dirty tree.
            if output.is_relative_to(repo):
                raise ValueError("--output must be outside the tested repository")
            suites = args.suite or ["unit"]
            blind = load_blind_report(args.blind_report) if args.blind_report else None
            if args.dry_run:
                result = {
                    "command": "verify",
                    "status": "planned",
                    "repo": str(repo),
                    "output": str(output),
                    "suites": suites,
                    "checks": [
                        {"name": c.name, "command": list(c.argv), "status": "planned"}
                        for c in plan(suites, output)
                    ],
                    "blind_evaluation": blind,
                }
            else:
                result = run_verification(repo, suites, output, args.timeout, blind)
        emit(result, args.json)
        if result["status"] == "failed":
            return 1
        if result["status"] in {"incomplete", "inconclusive", "stale", "blocked"}:
            return 2
        return 0
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        emit({"command": args.command, "status": "blocked", "errors": [str(exc)]}, args.json)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
