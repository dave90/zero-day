from pathlib import Path

import pytest

from zero_web.config import RunConfig
from zero_web.storage import Store

API = "/api/v1"


async def create(client, name="First", **kwargs):
    r = await client.post(
        API + "/engagements",
        json={
            "name": name,
            "target": "https://app.example",
            "context": "# Isolated context\n" + name,
            **kwargs,
        },
    )
    assert r.status_code == 201, r.text
    return r.json()










@pytest.mark.parametrize("kind", ["approvals", "questions", "plans"])
async def test_ack_retires_interaction_before_delayed_worker_event(client, monkeypatch, kind):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    a = await create(client)
    store = client._transport.app.state.store
    manager = client._transport.app.state.manager
    session = store.create_session(a["id"], RunConfig().model_dump())
    sid, rid = session["id"], "waiting-for-operator"
    event_kind = {
        "approvals": "approval_prompt",
        "questions": "ask_user",
        "plans": "plan_checkpoint",
    }[kind]
    store.append(sid, {"kind": event_kind, "request_id": rid, "free_form": True})
    # The worker accepts the reply, but its event pump has not published
    # InteractionResolved yet. This ordering is common on Windows.
    command = AsyncMock(return_value={})
    monkeypatch.setattr(manager, "worker", lambda _: SimpleNamespace(command=command))
    url = API + f"/sessions/{sid}/{kind}/{rid}"
    body = {"answer": "Orders"} if kind == "questions" else {"decision": "yes"}
    if kind == "plans":
        body = {"decision": "approve", "revision": "fixture-revision"}
    response = await client.post(url, json={**body, "idempotency_key": "first"})
    assert response.status_code == 200, response.text
    assert rid not in store.session(sid)["snapshot"]["interactions"]
    assert (await client.post(url, json={**body, "idempotency_key": "first"})).status_code == 200
    assert (await client.post(url, json={**body, "idempotency_key": "second"})).status_code == 409
    command.assert_awaited_once()


async def test_local_boundary_context_conflict_and_containment(client):
    assert (
        await client.post(API + "/engagements", json={}, headers={"Origin": "https://evil.example"})
    ).status_code == 403
    assert (
        await client.post(API + "/engagements", json={}, headers={"X-Zero-CSRF": ""})
    ).status_code == 403
    a = await create(client)
    path = API + f"/engagements/{a['id']}"
    assert (
        await client.put(path + "/context", json={"revision": 0, "content": "stale"})
    ).status_code == 409
    assert (await client.put(path + "/context", json={"revision": 1, "content": "saved"})).json()[
        "revision"
    ] == 2
    for name in ("../escape", "/tmp/escape", "a/../../escape", ".pentest/secrets", "C:\\escape"):
        assert (
            await client.post(path + "/files", json={"name": name, "content": "x"})
        ).status_code == 422
    assert (
        await client.post(
            path + "/files", json={"name": "source/api.txt", "content": "<script>evil()</script>"}
        )
    ).status_code == 200
    assert (
        await client.post(path + "/files", json={"name": "source/api.txt", "content": "overwrite"})
    ).status_code == 409
    assert (await client.get(path + "/context")).json()["content"] == "saved"


async def test_symlink_import_and_artifact_read_rejected(client):
    a = await create(client)
    store = client._transport.app.state.store
    work = store.work(a["id"])
    outside = work.parent / "secret.txt"
    outside.write_text("secret")
    (work / "zero_files" / "link").symlink_to(outside)
    path = API + f"/engagements/{a['id']}"
    assert (
        await client.post(path + "/files", json={"name": "link", "content": "override"})
    ).status_code == 422
    files = (await client.get(path + "/artifacts")).json()
    assert not any("link" in f["path"] for f in files)
    assert outside.read_text() == "secret"






def test_restart_marks_unrecovered_sessions_interrupted(tmp_path: Path):
    from zero_web.sessions import Manager

    s = Store(tmp_path)
    a = s.create("Attack", "https://example.test", "# Scope")
    session = s.create_session(a["id"], RunConfig().model_dump())
    Manager(s)
    assert s.session(session["id"])["snapshot"]["lifecycle"] == "interrupted"
    s.db.close()
