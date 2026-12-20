"""Top-level CLI for `zero`."""
from __future__ import annotations

import asyncio
import tempfile
import uuid
from pathlib import Path

import click


DEFAULT_PENTEST_MD = """\
# pentest.md

Describe the engagement, credentials, and goals here. Replace the example
origin with the exact target origin before running Zero. Add excluded origins
or use zero-scope version 2 for path restrictions.

```zero-scope
{"version": 1, "allow": ["https://example.com:443"], "exclude": []}
```

## Credentials

## Goal
"""


@click.group()
@click.version_option()
def main() -> None:
    """zero: autonomous web-app pentesting agent."""


@main.command()
@click.option("--goal", required=True, help="Goal for this Codex assessment.")
@click.option("--execution-mode", type=click.Choice(["a", "c"]), default="c",
              show_default=True, help="Single agent or orchestrated run.")
@click.option(
    "--engagement-dir", type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=".", show_default=True, help="Directory containing the scoped pentest.md.",
)
@click.option(
    "--run-root", type=click.Path(file_okay=False, path_type=Path),
    help="Fresh private host path for actor containers and evidence. Created automatically.",
)
@click.option(
    "--target-route", multiple=True, required=True, metavar="ORIGIN=IP:PORT",
    help="Pinned host dial address for each allowed origin in zero-scope. Repeat per origin.",
)
@click.option(
    "--auth-source", type=click.Path(dir_okay=False, path_type=Path),
    default=lambda: Path.home() / ".codex" / "auth.json",
    help="Existing Codex login file on the host.",
)
@click.option("--image", default="zero-sandbox:latest", show_default=True)
@click.option("--model", default=None,
              help="Codex model for native actors and the Command Validator.")
@click.option("--daybreak-blue", is_flag=True,
              help="Use Daybreak Blue on every native Codex and Command Validator turn.")
@click.option("--max-pentesters", type=click.IntRange(0, 100), default=3, show_default=True,
              help="Maximum lead-dispatched pentesters in mode c.")
@click.option("--max-concurrent", type=click.IntRange(1, 100), default=3, show_default=True,
              help="Maximum concurrent native actors in mode c.")
@click.option("--max-validations", type=click.IntRange(1, 100), default=6, show_default=True)
@click.option("--lead-max-turns", type=click.IntRange(1, 100), default=1,
              show_default=True, help="Maximum native Codex turns for the lead.")
@click.option("--pentester-max-turns", type=click.IntRange(1, 100), default=1,
              show_default=True, help="Maximum native Codex turns per pentester.")
@click.option("--validator-max-turns", type=click.IntRange(1, 100), default=1,
              show_default=True, help="Maximum native Codex turns per Finding Validator.")
@click.option("--actor-timeout", type=click.FloatRange(min=1), default=60, show_default=True)
@click.option("--turn-timeout", type=click.FloatRange(min=1), default=900, show_default=True)
@click.option("--review-timeout", type=click.FloatRange(min=1), default=90, show_default=True)
def run(goal: str, execution_mode: str, engagement_dir: Path, run_root: Path | None,
        target_route: tuple[str, ...], auth_source: Path, image: str,
        model: str | None, daybreak_blue: bool,
        max_pentesters: int, max_concurrent: int, max_validations: int,
        lead_max_turns: int, pentester_max_turns: int, validator_max_turns: int,
        actor_timeout: float, turn_timeout: float,
        review_timeout: float) -> None:
    """Run Codex lead, pentesters, and independent validators inside Kali.

    Scope uses a zero-scope block in pentest.md. Target routes must pin every
    allowed origin to a host-reachable IP and port.
    """
    from zero.orchestrator.frozen_scope import ScopeError
    from zero.runtime.native_cli import (
        DAYBREAK_BLUE_MODEL, NativeCLIError, NativeRunSettings, run_native_codex,
    )
    from zero.runtime.native_supervisor import NativeSessionError

    async def ask_ambiguous(proposal, verdict) -> bool:
        question = (f"Ambiguous {proposal.tool} action by {proposal.actor_id}: "
                    f"{verdict.reason}. Approve this one action?")
        return await asyncio.to_thread(click.confirm, question, default=False)

    settings = NativeRunSettings(
        engagement_dir=engagement_dir,
        run_root=run_root or Path(tempfile.gettempdir()) / f"zero-run-{uuid.uuid4().hex}",
        auth_source=auth_source,
        image=image, goal=goal, target_routes=target_route,
        model=(model or DAYBREAK_BLUE_MODEL) if daybreak_blue else model,
        cyber_access_program="daybreakBlue" if daybreak_blue else None,
        execution_mode=execution_mode, max_pentesters=max_pentesters,
        max_concurrent=max_concurrent,
        max_validations=max_validations, lead_max_turns=lead_max_turns,
        pentester_max_turns=pentester_max_turns,
        validator_max_turns=validator_max_turns, actor_timeout=actor_timeout,
        turn_timeout=turn_timeout, review_timeout=review_timeout,
    )
    try:
        report = asyncio.run(run_native_codex(settings, operator=ask_ambiguous))
    except (NativeCLIError, NativeSessionError, ScopeError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Run: {report.run_id}")
    click.echo(f"Scope SHA-256: {report.scope_digest}")
    click.echo(f"Host journal: {report.journal_path}")
    click.echo(f"Execution mode: {execution_mode}")
    click.echo(f"Outcome: {report.result.outcome}")
    for turn in getattr(report.result, "pentesters", ()):
        click.echo(f"Pentester: {turn.actor_id} {turn.status}")
    for record in report.result.records:
        verdict = record.validation.verdict if record.validation is not None else "pending"
        click.echo(f"Finding: {record.id} {verdict} {record.finding.title}")
    if report.result.error and report.result.outcome != "failed":
        click.echo(f"Warning: {report.result.error}")
    if report.result.outcome == "failed":
        raise click.ClickException(report.result.error or "native run failed")


@main.command()
def init() -> None:
    """Scaffold ./pentest.md and ./.pentest/ in the current directory."""
    cwd = Path.cwd()
    pentest_md = cwd / "pentest.md"
    if pentest_md.exists():
        click.echo(f"{pentest_md} already exists; leaving it alone.")
    else:
        pentest_md.write_text(DEFAULT_PENTEST_MD, encoding="utf-8")
        click.echo(f"wrote {pentest_md}")

    pdir = cwd / ".pentest"
    for sub in ("findings/confirmed", "findings/rejected", "findings/pending"):
        (pdir / sub).mkdir(parents=True, exist_ok=True)
    click.echo(f"scaffolded {pdir}/")

@main.command()
@click.confirmation_option(prompt="Delete ./.pentest/ ?")
def reset() -> None:
    """Remove ./.pentest/ in the current directory."""
    import shutil

    pdir = Path.cwd() / ".pentest"
    if pdir.exists():
        shutil.rmtree(pdir)
        click.echo(f"removed {pdir}")
    else:
        click.echo(f"{pdir} does not exist")


if __name__ == "__main__":
    main()
