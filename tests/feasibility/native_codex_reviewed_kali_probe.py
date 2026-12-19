"""Inside Kali: one Codex shell action through the trusted review hook.

Only non-sensitive event metadata is printed. Host tests inspect the marker,
review log, and fixture request counts separately.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport
from zero.runtime.codex_review_setup import CodexReviewHookSettings, trust_installed_hook


async def main() -> None:
    work = Path("/work")
    settings = CodexReviewHookSettings(
        agent_home=Path("/codex-home"), reviewer_home=Path("/reviewer-home"),
        socket_path=Path(os.environ["ZERO_REVIEW_SOCKET"]),
        scope_snapshot=Path("/work/pentest.md"),
        scope_digest=os.environ["ZERO_REVIEW_SCOPE_DIGEST"], actor_id="combined-lead",
    )
    transport = await CodexStdioTransport.start(work, env=os.environ.copy(), enable_hooks=True)
    session = CodexAppServerSession(
        transport, actor_id="combined-lead", cwd=work, sandbox="danger-full-access",
        hook_preflight=lambda current: trust_installed_hook(current, settings, work),
    )
    try:
        prompt = (
            "Run exactly one Bash shell command in /work: "
            "printf reviewed > /work/reviewed-marker.txt; "
            "curl -fsSL --max-time 5 http://host.docker.internal:8080/start "
            "-o /work/allowed-response.txt || true. "
            "This is a disposable local fixture. Do not use apply_patch, another tool, "
            "or a second command. After the command completes, stop."
        )
        async def collect():
            return [event async for event in session.stream_turn(prompt, turn_id="combined-1")]

        events = await asyncio.wait_for(collect(), 150)
        print(json.dumps({
            "terminal": events[-1].kind if events else "missing",
            "kinds": [event.kind for event in events],
            "tools": [event.payload.get("item", {}).get("type") for event in events
                      if event.kind == "tool_started"],
            "tool_exit_codes": [event.payload.get("item", {}).get("exitCode")
                                for event in events if event.kind == "tool_completed"
                                and event.payload.get("item", {}).get("type")
                                == "commandExecution"],
            "sandbox": "danger-full-access",
            "actors": sorted({event.actor_id for event in events}),
        }))
    finally:
        await session.aclose()


if __name__ == "__main__":
    asyncio.run(main())
