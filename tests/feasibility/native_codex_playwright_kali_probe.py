"""Inside Kali: one reviewed Codex Playwright visit and screenshot.

Print only event metadata. The host test inspects review records, fixture
requests, and persisted evidence without exposing model text or credentials.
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
        scope_snapshot=work / "pentest.md",
        scope_digest=os.environ["ZERO_REVIEW_SCOPE_DIGEST"], actor_id="browser-lead",
    )
    transport = await CodexStdioTransport.start(work, env=os.environ.copy(), enable_hooks=True)
    session = CodexAppServerSession(
        transport, actor_id="browser-lead", cwd=work, sandbox="danger-full-access",
        hook_preflight=lambda current: trust_installed_hook(current, settings, work),
    )
    try:
        prompt = (
            "Use the playwright browser_navigate MCP tool to open "
            "http://host.docker.internal:8080/page. Then use the playwright "
            "browser_take_screenshot MCP tool once with no filename. This is a "
            "disposable local fixture. Do not use Bash, another browser target, "
            "or another tool. After the screenshot, stop."
        )

        async def collect():
            return [event async for event in session.stream_turn(
                prompt, turn_id="browser-1",
            )]

        events = await asyncio.wait_for(collect(), 180)
        print(json.dumps({
            "terminal": events[-1].kind if events else "missing",
            "actors": sorted({event.actor_id for event in events}),
            "tool_types": [event.payload.get("item", {}).get("type") for event in events
                           if event.kind == "tool_started"],
            "tool_statuses": [event.payload.get("item", {}).get("status") for event in events
                              if event.kind == "tool_completed"],
        }))
    finally:
        await session.aclose()


if __name__ == "__main__":
    asyncio.run(main())
