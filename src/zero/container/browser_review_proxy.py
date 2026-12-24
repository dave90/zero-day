"""Keep Playwright on stdio while verifying declared click destinations."""

from __future__ import annotations

import asyncio
import json
import re
import sys
import uuid
from typing import Any


_INSPECT = r"""() => {
  const label = INPUT_LABEL;
  const target = INPUT_TARGET;
  let nodes = [];
  let matched_by_selector = false;
  if (target.startsWith('#') || target.startsWith('.') || target.includes('[') ||
      target.includes(' > ')) {
    try { nodes = [...document.querySelectorAll(target)]; } catch (_) {}
    matched_by_selector = nodes.length > 0;
  }
  if (!nodes.length && label) {
    const labels = [label.trim(), label.trim().replace(/\s+(link|button)$/i, '')];
    nodes = [...document.querySelectorAll('a,button,input[type=submit],input[type=button]')]
      .filter(node => {
        const name = (node.getAttribute('aria-label') || node.innerText || node.value || '').trim();
        return labels.includes(name) && node.getClientRects().length > 0;
      });
  }
  const page_url = location.href;
  if (nodes.length !== 1) return {page_url, status:'ambiguous'};
  const node = nodes[0];
  const parts = [];
  for (let current = node; current; current = current.parentElement) {
    const siblings = current.parentElement
      ? [...current.parentElement.children].filter(item => item.localName === current.localName)
      : [current];
    parts.unshift(current.localName + ':nth-of-type(' + (siblings.indexOf(current) + 1) + ')');
  }
  const target_selector = node.id ? '#' + CSS.escape(node.id) : parts.join(' > ');
  if (document.querySelectorAll(target_selector).length !== 1)
    return {page_url, status:'ambiguous'};
  if (node.closest('[onclick]') ||
      (node instanceof HTMLAnchorElement && /^javascript:/i.test(node.href)))
    return {page_url, status:'scripted', target_selector, matched_by_selector};
  if (node instanceof HTMLAnchorElement) {
    if (!/^https?:\/\//i.test(node.href))
      return {page_url, status:'ambiguous', reason:/^javascript:/i.test(node.href)
        ? 'JavaScript link has no HTTP destination' : 'Link has no HTTP destination'};
    return {page_url, status:'resolved', destination_url:node.href, method:'GET',
      target_selector, matched_by_selector};
  }
  const form = node.form;
  const type = (node.getAttribute('type') || 'submit').toLowerCase();
  if (!form || type !== 'submit' || Element.prototype.hasAttribute.call(form, 'onsubmit'))
    return {page_url, status:'ambiguous'};
  // Named controls (e.g. <input name="action">) shadow form properties.
  // Native getters retain the browser's URL resolution and method defaults.
  const form_value = name => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name)
    .get.call(form);
  const destination_url = node.hasAttribute('formaction') ? node.formAction : form_value('action');
  if (!/^https?:\/\//i.test(destination_url))
    return {page_url, status:'ambiguous', reason:'Form has no HTTP destination'};
  return {page_url, status:'resolved', destination_url,
    method:(node.hasAttribute('formmethod') ? node.formMethod : form_value('method')).toUpperCase(),
    target_selector, matched_by_selector};
}"""
_INSPECT_TOOL = {
    "name": "browser_inspect_click",
    "description": ("Read the current page's exact link or native form destination for "
                    "a named click target. Call this before browser_click, then pass "
                    "destination_url for a native link or form, or page_url for a "
                    "scripted control. Use target_selector as browser_click's target. "
                    "Nonunique controls and controls without either verified context "
                    "remain subject to operator review."),
    "inputSchema": {"type": "object", "properties": {
        "element": {"type": "string"}, "target": {"type": "string"},
    }, "required": ["element", "target"], "additionalProperties": False},
    "annotations": {"readOnlyHint": True},
}


def _inspection_function(arguments: dict) -> str | None:
    label, target = arguments.get("element"), arguments.get("target")
    if not isinstance(label, str) or not isinstance(target, str):
        return None
    return re.sub(r"INPUT_LABEL|INPUT_TARGET", lambda match: json.dumps(
        label[:300] if match.group() == "INPUT_LABEL" else target[:300],
    ), _INSPECT)


def _inspection_result(result: dict) -> dict | None:
    payload = result.get("result", {})
    blocks = payload.get("content", []) if isinstance(payload, dict) else []
    if payload.get("isError") or not isinstance(blocks, list) or len(blocks) != 1:
        return None
    body = blocks[0].get("text", "") if isinstance(blocks[0], dict) else ""
    if not body.startswith("### Result\n"):
        return None
    try:
        value, _ = json.JSONDecoder().raw_decode(body[len("### Result\n"):])
    except (ValueError, TypeError):
        return None
    if (not isinstance(value, dict) or value.get("status") not in {
            "resolved", "scripted", "ambiguous"}
            or not isinstance(value.get("page_url"), str)):
        return None
    return value


def _click_error(request_id: Any, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": {
        "isError": True, "content": [{"type": "text", "text": message}],
    }}


class BrowserReviewProxy:
    def __init__(self, upstream: asyncio.subprocess.Process) -> None:
        self.upstream = upstream
        self.pending: dict[str, asyncio.Future[dict]] = {}
        self.list_ids: set[Any] = set()
        self.write_lock = asyncio.Lock()
        self.tool_lock = asyncio.Lock()
        self.tasks: set[asyncio.Task] = set()

    async def _output(self, message: dict) -> None:
        async with self.write_lock:
            sys.stdout.buffer.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
            sys.stdout.buffer.flush()

    async def _upstream(self, message: dict) -> None:
        assert self.upstream.stdin is not None
        self.upstream.stdin.write((json.dumps(message, separators=(",", ":")) + "\n").encode())
        await self.upstream.stdin.drain()

    async def _call(self, name: str, arguments: dict) -> dict:
        request_id = f"zero-inspect-{uuid.uuid4().hex}"
        future = asyncio.get_running_loop().create_future()
        self.pending[request_id] = future
        try:
            await self._upstream({"jsonrpc": "2.0", "id": request_id,
                                  "method": "tools/call", "params": {
                                      "name": name, "arguments": arguments}})
            return await asyncio.wait_for(future, 30)
        finally:
            self.pending.pop(request_id, None)

    async def _inspect(self, arguments: dict) -> dict | None:
        function = _inspection_function(arguments)
        if function is None:
            return None
        return _inspection_result(await self._call("browser_evaluate", {
            "function": function,
        }))

    async def _tool(self, request: dict) -> None:
        request_id = request["id"]
        try:
            params = request.get("params", {})
            name = params.get("name") if isinstance(params, dict) else None
            arguments = params.get("arguments") if isinstance(params, dict) else None
            if not isinstance(arguments, dict):
                await self._output(_click_error(request_id, "Invalid browser arguments"))
                return
            async with self.tool_lock:
                if name == "browser_inspect_click":
                    context = await self._inspect(arguments)
                    result = {"jsonrpc": "2.0", "id": request_id, "result": {
                        "content": [{"type": "text", "text": json.dumps(
                            context or {"status": "ambiguous"}, separators=(",", ":"),
                        )}],
                    }}
                    await self._output(result)
                    return
                if name == "browser_click" and (
                        "destination_url" in arguments or "page_url" in arguments):
                    native = "destination_url" in arguments and "page_url" not in arguments
                    declared = arguments.get("destination_url" if native else "page_url")
                    context = await self._inspect(arguments)
                    if (not isinstance(declared, str) or context is None
                            or context.get("status") != ("resolved" if native else "scripted")
                            or context.get("matched_by_selector") is not True
                            or context.get("destination_url" if native else "page_url") != declared
                            or ("destination_url" in arguments and "page_url" in arguments)):
                        await self._output(_click_error(
                            request_id,
                            "Click context could not be verified against this selector. "
                            "Use the context and target_selector from browser_inspect_click, "
                            "or retry without either URL to request operator review.",
                        ))
                        return
                    arguments = {key: value for key, value in arguments.items()
                                 if key not in {"destination_url", "page_url"}}
                result = await self._call(name, arguments)
                result["id"] = request_id
                await self._output(result)
        except (OSError, ValueError, TimeoutError, KeyError):
            await self._output(_click_error(request_id, "Browser review proxy unavailable"))

    async def _responses(self) -> None:
        assert self.upstream.stdout is not None
        while line := await self.upstream.stdout.readline():
            try:
                message = json.loads(line)
            except ValueError:
                continue
            request_id = message.get("id")
            if isinstance(request_id, str) and request_id in self.pending:
                future = self.pending[request_id]
                if not future.done():
                    future.set_result(message)
                continue
            if request_id in self.list_ids and isinstance(message.get("result"), dict):
                self.list_ids.discard(request_id)
                tools = message["result"].get("tools")
                if isinstance(tools, list):
                    for tool in tools:
                        if isinstance(tool, dict) and tool.get("name") == "browser_click":
                            tool["description"] = (
                                "First call browser_inspect_click for this element and target. "
                                "Pass its exact destination_url for a native link/form or "
                                "page_url for a scripted control, and use target_selector "
                                "as target. Omit both URLs for operator review if ambiguous.\n" +
                                str(tool.get("description", ""))
                            )
                            schema = tool.get("inputSchema", {})
                            schema.setdefault("properties", {})["destination_url"] = {
                                "type": "string", "description": (
                                    "Exact destination_url returned by browser_inspect_click. "
                                    "Use only for a resolved native link or form."
                                ),
                            }
                            schema["properties"]["page_url"] = {
                                "type": "string", "description": (
                                    "Exact page_url returned for a scripted control by "
                                    "browser_inspect_click. Use instead of destination_url."
                                ),
                            }
                    tools.append(_INSPECT_TOOL)
            await self._output(message)

    async def run(self) -> None:
        reader = asyncio.StreamReader(limit=20_000_000)
        protocol = asyncio.StreamReaderProtocol(reader)
        await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin.buffer)
        response_task = asyncio.create_task(self._responses())
        try:
            while line := await reader.readline():
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if (message.get("method") == "tools/call" and "id" in message):
                    task = asyncio.create_task(self._tool(message))
                    self.tasks.add(task)
                    task.add_done_callback(self.tasks.discard)
                else:
                    if message.get("method") == "tools/list" and "id" in message:
                        self.list_ids.add(message["id"])
                    await self._upstream(message)
        finally:
            for task in self.tasks:
                task.cancel()
            response_task.cancel()
            if self.upstream.returncode is None:
                self.upstream.terminate()
            await self.upstream.wait()


async def _main() -> None:
    upstream = await asyncio.create_subprocess_exec(
        *sys.argv[1:], stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        limit=20_000_000,
    )
    await BrowserReviewProxy(upstream).run()


if __name__ == "__main__":
    asyncio.run(_main())
