# Kali browser runtime

Native Codex actors launch this browser through `zero run` and Studio. See
[architecture.md](../../architecture.md) for current execution.

The candidate image contains Codex CLI 0.173.0, Playwright MCP 0.0.88, and the
Chromium revision downloaded by Playwright 1.67.0-alpha-2026-12-17. The npm
lockfile pins this combination. The native supervisor starts each actor directly.

```bash
docker build -t zero-sandbox:latest -f docker/Dockerfile .
UV_CACHE_DIR=/private/tmp/zero-uv-cache uv run pytest -m docker -q \
  tests/e2e/test_native_browser.py
```

Set `ZERO_NATIVE_IMAGE` to run the Docker test against another image tag.

For each native actor, the trusted supervisor supplies a private writable
`/evidence` mount and runs `python3 -m zero.container.browser <actor-id>` as UID
10001. Its stdio proxy adds `browser_inspect_click` and verifies a declared
`destination_url` and selector against the live link or form immediately before a click.
The launcher hashes the actor ID into
`/evidence/browser/<digest>/profile` and `artifacts`, then starts a distinct
Playwright MCP stdio process. The profile persists across turns and process
restarts. Screenshots, downloads, traces, and session files go into the actor's
artifacts directory; explicit filenames are rooted there too.

The Docker test uses a 1 GB shared-memory segment, a Docker-internal fixture
network, and a private macOS host bind mount. On this Docker Desktop host a
0700 host-owned directory was writable from UID 10001 while remaining owned by
the host user. Linux host ownership or idmapped mounts still need verification.
The launcher requests Chromium's sandbox and runs as a non-root user; the test
proves browser launch and function, not the kernel's complete sandbox state.

Each actor has a separate MCP profile. That prevents cookies crossing through
the MCP sessions tested here. An arbitrary shell with access to the same
`/evidence` mount could still read another actor's profile, so this is not a
hard filesystem isolation boundary. Provider credential isolation, mandatory
review, and network egress control remain separate release gates. Playwright
MCP's own origin options do not enforce scoped network access.

The browser settings follow the [Playwright Docker guidance](https://playwright.dev/docs/docker)
and [Playwright MCP configuration](https://github.com/microsoft/playwright-mcp#configuration).
