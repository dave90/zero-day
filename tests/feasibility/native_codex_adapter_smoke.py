"""Run inside the candidate Kali image; print only non-sensitive event metadata."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from zero.llm.codex_app_server import CodexAppServerSession, CodexStdioTransport


async def main() -> None:
    work = Path("/work")
    transport = await CodexStdioTransport.start(work, env=os.environ.copy())
    session = CodexAppServerSession(
        transport, actor_id="kali-smoke-actor", cwd=work,
        experimental_native_turns=True,
    )
    try:
        async def collect():
            return [event async for event in session.stream_turn(
                "Reply with exactly HELLO. Do not use tools.", turn_id="kali-smoke-turn",
            )]

        events = await asyncio.wait_for(collect(), 120)
        print(json.dumps({
            "kinds": [event.kind for event in events],
            "actors": sorted({event.actor_id for event in events}),
            "turns": sorted({event.turn_id for event in events}),
            "provider_turn_count": len({event.provider_turn_id for event in events}),
            "terminal": events[-1].kind if events else "missing",
        }))
    finally:
        await session.aclose()


if __name__ == "__main__":
    asyncio.run(main())
