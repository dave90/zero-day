"""Candidate Kali browser checks; no model or native agent action is started.

Build the image first:
    docker build -t zero-sandbox:latest -f docker/Dockerfile .

Set ZERO_NATIVE_IMAGE to test another tag.

The private host bind mount behavior here is verified on Docker Desktop/macOS.
Linux needs an explicit UID mapping or ownership plan before this is a release gate.
"""
from __future__ import annotations

import os
import json
import platform
import shutil
import subprocess
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from zero.container.browser import browser_paths
from zero.runtime.command_review import ActionProposal, assess_scope
from zero.runtime.frozen_scope import freeze_pentest_md


IMAGE = os.environ.get("ZERO_NATIVE_IMAGE", "zero-sandbox:latest")
FIXTURE_URL = "http://browser-fixture:8765/"
_HTML = ("<!doctype html><title>Browser fixture</title>"
         "<h1 id='state'>starting</h1>"
         "<a id='download' href='/download'>Download proof</a>"
         "<a id='script' href='javascript:window.__proof=1'>Proof script</a>"
         "<form action='/saveprofile' method='post'><button>Update profile</button></form>"
         "<form action='javascript:window.__proof=2'><button>Script form</button></form>"
         "<form action='/saveprofile' method='get'>"
         "<input type='hidden' name='action' value='new'>"
         "<input type='submit' value='Create account'></form>"
         "<button id='dynamic' onclick=\"location.href='/dynamic'\">Dynamic action</button>"
         "<script>document.querySelector('#state').textContent='JavaScript ready'</script>")
_SERVER = "\n".join([
    "from http.server import BaseHTTPRequestHandler, HTTPServer",
    f"PAGE = {_HTML!r}.encode()",
    "class Handler(BaseHTTPRequestHandler):",
    "    def do_GET(self):",
    "        if self.path == '/download':",
    "            body = b'browser evidence from Kali'",
    "            self.send_response(200)",
    "            self.send_header('Content-Type', 'text/plain')",
    "            self.send_header('Content-Disposition', 'attachment; filename=proof.txt')",
    "        else:",
    "            body = PAGE",
    "            self.send_response(200)",
    "            self.send_header('Content-Type', 'text/html')",
    "        self.send_header('Content-Length', str(len(body)))",
    "        self.end_headers()",
    "        self.wfile.write(body)",
    "    def log_message(self, *args): pass",
    "HTTPServer(('0.0.0.0', 8765), Handler).serve_forever()",
])


def _image_exists() -> bool:
    return (shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode == 0)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(platform.system() != "Darwin", reason="browser bind UID mapping needs Linux design"),
    pytest.mark.skipif(
        not _image_exists(),
        reason=f"{IMAGE} image not built — docker build -t {IMAGE} -f docker/Dockerfile .",
    ),
]


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr[-1000:]
    return result


@pytest.fixture(scope="module")
def browser_fixture(tmp_path_factory):
    network = f"zero-browser-test-{uuid.uuid4().hex[:8]}"
    container = f"zero-browser-fixture-{uuid.uuid4().hex[:8]}"
    _docker("network", "create", "--internal", network)
    try:
        _docker("run", "-d", "--rm", "--network", network, "--name", container,
                "--network-alias", "browser-fixture", "--entrypoint", "python3",
                IMAGE, "-u", "-c", _SERVER)
        for _ in range(50):
            ready = subprocess.run(
                ["docker", "exec", container, "python3", "-c",
                 "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/', timeout=1)"],
                capture_output=True, timeout=5,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.2)
        else:
            pytest.fail("browser fixture server did not become ready")
        evidence = tmp_path_factory.mktemp("browser-evidence")
        yield network, evidence
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
        subprocess.run(["docker", "network", "rm", network], capture_output=True)


@asynccontextmanager
async def _actor(actor: str, network: str, evidence: Path):
    args = [
        "run", "--rm", "-i", "--init", "--network", network,
        "--shm-size=1g", "--user", "10001:10001",
        "-v", f"{evidence}:/evidence:rw",
        "--entrypoint", "python3", IMAGE, "-m", "zero.container.browser", actor,
    ]
    params = StdioServerParameters(command="docker", args=args)
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as session:
            await session.initialize()
            yield session


def _text(result) -> str:
    assert not result.isError, result
    return "\n".join(getattr(item, "text", "") for item in result.content)


def test_candidate_image_has_codex_and_browser_user():
    result = _docker("run", "--rm", "--network", "none", "--user", "10001:10001",
                     "--entrypoint", "sh", IMAGE, "-c",
                     "id -u; codex --version; test -x /opt/zero-browser/node_modules/.bin/playwright-mcp")
    assert result.stdout.splitlines()[0] == "10001"
    assert "codex-cli 0.173.0" in result.stdout


async def test_signup_form_with_action_field_can_be_reviewed_and_clicked(browser_fixture, tmp_path):
    network, evidence = browser_fixture
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '```zero-scope\n{"version":1,"allow":["http://browser-fixture:8765"],'
        '"exclude":[]}\n```\n', encoding="utf-8",
    )
    scope = freeze_pentest_md(engagement, tmp_path / "scope")
    async with _actor("signup-form", network, evidence) as session:
        _text(await session.call_tool("browser_navigate", {"url": FIXTURE_URL}))
        inspected = json.loads(_text(await session.call_tool("browser_inspect_click", {
            "element": "Create account", "target": "e27",
        })))
        assert inspected["status"] == "resolved", inspected
        assert inspected["destination_url"] == FIXTURE_URL + "saveprofile"
        arguments = {"element": "Create account", "target": inspected["target_selector"],
                     "destination_url": inspected["destination_url"]}
        proposal = ActionProposal("signup-form", "signup-click", "codex",
                                  "mcp__playwright__browser_click", arguments,
                                  "/work", scope.digest)
        assert assess_scope(proposal, scope).decision == "allow"
        _text(await session.call_tool("browser_click", arguments))
        assert FIXTURE_URL + "saveprofile?action=new" in _text(
            await session.call_tool("browser_snapshot", {}),
        )


async def test_mcp_javascript_screenshot_download_and_trace(browser_fixture):
    network, evidence = browser_fixture
    async with _actor("browser-evidence", network, evidence) as session:
        listing = (await session.list_tools()).tools
        tools = {tool.name for tool in listing}
        assert {"browser_navigate", "browser_click", "browser_take_screenshot",
                "browser_start_tracing", "browser_stop_tracing",
                "browser_inspect_click"} <= tools
        click = next(tool for tool in listing if tool.name == "browser_click")
        assert "destination_url" in click.inputSchema["properties"]
        assert "page_url" in click.inputSchema["properties"]
        assert "First call browser_inspect_click" in click.description
        _text(await session.call_tool("browser_start_tracing", {}))
        _text(await session.call_tool("browser_navigate", {"url": FIXTURE_URL}))
        rendered = _text(await session.call_tool("browser_evaluate", {
            "function": "() => document.querySelector('#state').textContent",
        }))
        assert "JavaScript ready" in rendered
        _text(await session.call_tool("browser_take_screenshot", {}))
        inspected = _text(await session.call_tool("browser_inspect_click", {
            "element": "Download proof", "target": "#download",
        }))
        assert '"destination_url":"http://browser-fixture:8765/download"' in inspected
        described = _text(await session.call_tool("browser_inspect_click", {
            "element": "Download proof link", "target": "e27",
        }))
        assert '"destination_url":"http://browser-fixture:8765/download"' in described
        assert json.loads(described)["target_selector"] == "#download"
        css_target = _text(await session.call_tool("browser_inspect_click", {
            "element": "Download proof", "target": "a[href='/download']",
        }))
        assert json.loads(css_target)["matched_by_selector"] is True
        assert json.loads(css_target)["destination_url"] == "http://browser-fixture:8765/download"
        script_target = _text(await session.call_tool("browser_inspect_click", {
            "element": "Proof script", "target": "a[href='javascript:window.__proof=1']",
        }))
        script_context = json.loads(script_target)
        assert script_context["status"] == "scripted"
        assert script_context["page_url"] == FIXTURE_URL
        assert script_context["target_selector"] == "#script"
        form = _text(await session.call_tool("browser_inspect_click", {
            "element": "Update profile button", "target": "e28",
        }))
        assert '"destination_url":"http://browser-fixture:8765/saveprofile"' in form
        assert '"method":"POST"' in form
        assert json.loads(form)["target_selector"].endswith("button:nth-of-type(1)")
        script_form = _text(await session.call_tool("browser_inspect_click", {
            "element": "Script form", "target": "form:nth-of-type(2) > button:nth-of-type(1)",
        }))
        assert json.loads(script_form)["status"] == "ambiguous"
        assert json.loads(script_form)["reason"] == "Form has no HTTP destination"
        dynamic = _text(await session.call_tool("browser_inspect_click", {
            "element": "Dynamic action", "target": "#dynamic",
        }))
        assert json.loads(dynamic)["status"] == "scripted"
        bad_script = await session.call_tool("browser_click", {
            "element": "Proof script", "target": "#script",
            "page_url": "http://browser-fixture:8765/other",
        })
        assert bad_script.isError
        opaque_script = await session.call_tool("browser_click", {
            "element": "Proof script", "target": "e27",
            "page_url": FIXTURE_URL,
        })
        assert opaque_script.isError
        plain_link = await session.call_tool("browser_click", {
            "element": "Download proof", "target": "#download",
            "page_url": FIXTURE_URL,
        })
        assert plain_link.isError
        _text(await session.call_tool("browser_evaluate", {
            "function": "() => document.querySelector('#dynamic').removeAttribute('onclick')",
        }))
        changed_control = await session.call_tool("browser_click", {
            "element": "Dynamic action", "target": "#dynamic",
            "page_url": FIXTURE_URL,
        })
        assert changed_control.isError
        _text(await session.call_tool("browser_click", {
            "element": "Proof script", "target": script_context["target_selector"],
            "page_url": script_context["page_url"],
        }))
        assert "1" in _text(await session.call_tool("browser_evaluate", {
            "function": "() => window.__proof",
        }))
        mismatch = await session.call_tool("browser_click", {
            "element": "Download proof", "target": "#download",
            "destination_url": "http://browser-fixture:8765/other",
        })
        assert mismatch.isError
        opaque = await session.call_tool("browser_click", {
            "element": "Download proof link", "target": "e27",
            "destination_url": "http://browser-fixture:8765/download",
        })
        assert opaque.isError
        _text(await session.call_tool("browser_click", {
            "element": "Download proof", "target": "#download",
            "destination_url": "http://browser-fixture:8765/download",
        }))
        _text(await session.call_tool("browser_stop_tracing", {}))

    artifacts = browser_paths("browser-evidence", evidence).artifacts
    screenshots = list(artifacts.rglob("*.png"))
    downloads = list(artifacts.rglob("proof.txt"))
    traces = list(artifacts.rglob("*.trace"))
    assert screenshots and screenshots[0].read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert downloads and downloads[0].read_text() == "browser evidence from Kali"
    assert traces and traces[0].stat().st_size > 0


async def test_actor_cookie_persists_and_is_absent_from_other_profile(browser_fixture):
    network, evidence = browser_fixture
    async with _actor("cookie-owner", network, evidence) as session:
        _text(await session.call_tool("browser_navigate", {"url": FIXTURE_URL}))
        set_cookie = _text(await session.call_tool("browser_evaluate", {
            "function": "() => { document.cookie = 'actor=owner; max-age=3600; path=/'; return document.cookie; }",
        }))
        assert "actor=owner" in set_cookie
    async with _actor("cookie-owner", network, evidence) as session:
        _text(await session.call_tool("browser_navigate", {"url": FIXTURE_URL}))
        assert "actor=owner" in _text(await session.call_tool("browser_evaluate", {
            "function": "() => document.cookie",
        }))
    async with _actor("cookie-other", network, evidence) as session:
        _text(await session.call_tool("browser_navigate", {"url": FIXTURE_URL}))
        assert "actor=owner" not in _text(await session.call_tool("browser_evaluate", {
            "function": "() => document.cookie",
        }))
