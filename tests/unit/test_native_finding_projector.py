"""Host findings projection grants no verdict authority to runtime candidates."""
from __future__ import annotations

from pathlib import Path

import pytest

from zero.container.native_layout import build_native_layout_probe_args, prepare_native_layout
from zero.findings.dedup import dedup_hash
from zero.findings.schema import Finding, FindingRecord, Validation
from zero.findings.store import FindingsStore
from zero.runtime import HostEvent, ProtocolError, RuntimeEvent, RuntimeJournal
from zero.runtime.finding_projector import (
    FindingProjectionError,
    NativeFindingProjector,
    native_finding_id,
)


def fixture(tmp_path: Path):
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    (engagement / "pentest.md").write_text(
        '# Scope\n```zero-scope\n'
        '{"version":1,"allow":["http://fixture.test:8080"],"exclude":[]}\n```\n',
    )
    layout = prepare_native_layout(engagement, tmp_path / "run")
    journal = RuntimeJournal(tmp_path / "host" / "events.sqlite3")
    store = FindingsStore(engagement / ".pentest" / "findings")
    projector = NativeFindingProjector(journal, store, layout,
                                       session_id="session-1", run_id="run-1")
    return journal, store, projector, layout


def finding(endpoint: str = "/orders/1041") -> Finding:
    return Finding(
        title="Cross-account order access", summary="An order can be read across accounts",
        endpoint=endpoint, method="GET", cwe="CWE-639", payload_shape="numeric order ID",
        evidence="GET /orders/1041 returned the other account's order",
    )


def candidate(sequence: int, event_id: str, item: Finding, *, actor: str = "pentester-1",
              turn: str = "turn-1", extra: dict | None = None) -> RuntimeEvent:
    return RuntimeEvent(
        session_id="session-1", run_id="run-1", event_id=event_id, sequence=sequence,
        actor_id=actor, turn_id=turn, kind="candidate_finding",
        payload={"finding": item.model_dump(mode="json"), **(extra or {})},
    )


def validation(verdict: str = "confirmed") -> Validation:
    return Validation(
        verdict=verdict, rationale="Independent account comparison",
        reproducer="Log in as two accounts and request the other account's order",
        cwe="CWE-639", cvss40_score=7.1,
    )


def host_verdict(fid: str, *, actor: str = "pentester-1", turn: str = "turn-1",
                 candidate_event_id: str = "candidate-1", validator: str = "finding-validator-1",
                 verdict: str = "confirmed", event_id: str = "verdict-1") -> HostEvent:
    result = validation(verdict)
    return HostEvent(
        session_id="session-1", run_id="run-1", event_id=event_id,
        origin="finding_validator", actor_id=actor, turn_id=turn,
        kind="finding_verdict", payload={
            "finding_id": fid, "candidate_event_id": candidate_event_id,
            "validator_actor_id": validator, "verdict": result.verdict,
            "validation": result.model_dump(mode="json"),
        },
    )


def test_runtime_forged_verdict_can_only_create_pending_evidence(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    with pytest.raises(ProtocolError, match="runtime cannot emit"):
        RuntimeEvent(session_id="session-1", run_id="run-1", event_id="forged",
                     sequence=1, actor_id="pentester-1", turn_id="turn-1",
                     kind="finding_verdict", payload={"verdict": "confirmed"})
    journal.append_runtime(candidate(1, "candidate-1", finding(), extra={
        "verdict": "confirmed", "validation": validation().model_dump(mode="json"),
    }))
    projected = projector.project()
    assert len(projected.records) == 1
    record = projected.records[0]
    assert record.id == native_finding_id("session-1", "candidate-1")
    assert record.validation is None and record.submitted_by == "pentester-1"
    assert record.source_turn_id == "turn-1" and record.source_event_id == "candidate-1"
    assert len(store.all_records("pending")) == 1
    assert store.all_records("confirmed") == []
    journal.close()


def test_distinct_host_validator_verdict_promotes_exact_candidate(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding()))
    projector.project()
    with pytest.raises(FindingProjectionError, match="distinct actor"):
        projector.commit_validator_verdict("candidate-1", "pentester-1", validation())
    event = projector.commit_validator_verdict("candidate-1", "finding-validator-1",
                                               validation())
    assert event.origin == "finding_validator" and event.turn_id == "turn-1"
    assert event.payload["finding_id"] == native_finding_id("session-1", "candidate-1")
    # Same trusted handoff is an idempotent journal retry; a conflicting verdict is refused.
    assert projector.commit_validator_verdict("candidate-1", "finding-validator-1",
                                              validation()) == event
    with pytest.raises(ProtocolError, match="replay differs"):
        projector.commit_validator_verdict("candidate-1", "finding-validator-1",
                                           validation("rejected"))
    projected = projector.project()
    assert len(projected.records) == 1
    record = store.all_records("confirmed")[0]
    assert record.validation is not None and record.validation.verdict == "confirmed"
    assert record.validated_by == "finding-validator-1"
    assert record.validation_event_id == event.event_id
    assert record.source_session_id == "session-1" and record.source_run_id == "run-1"
    assert store.all_records("pending") == []
    journal.close()


def test_independent_validator_rejection_wins_over_forged_candidate_confirmation(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding(), extra={
        "verdict": "confirmed", "validation": validation().model_dump(mode="json"),
    }))
    projector.commit_validator_verdict("candidate-1", "finding-validator-1",
                                       validation("rejected"))
    projected = projector.project()
    assert projected.records[0].validation is not None
    assert projected.records[0].validation.verdict == "rejected"
    assert len(store.all_records("rejected")) == 1
    assert store.all_records("confirmed") == []
    journal.close()


@pytest.mark.parametrize("override", [
    {"actor": "other-actor"},
    {"turn": "other-turn"},
    {"candidate_event_id": "unknown-candidate"},
    {"validator": "pentester-1"},
])
def test_spoofed_or_unmatched_host_verdict_cannot_promote(tmp_path: Path, override: dict):
    journal, store, projector, _ = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding()))
    fid = native_finding_id("session-1", "candidate-1")
    journal.append_host(host_verdict(fid, **override))
    projector.project()
    assert len(store.all_records("pending")) == 1
    assert store.all_records("confirmed") == []
    journal.close()


def test_wrong_finding_id_cannot_promote_candidate(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding()))
    journal.append_host(host_verdict("not-the-derived-id"))
    projector.project()
    assert len(store.all_records("pending")) == 1
    assert store.all_records("confirmed") == []
    journal.close()


def test_mismatched_host_validation_remains_pending(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding()))
    event = host_verdict(native_finding_id("session-1", "candidate-1"))
    event.payload["validation"]["verdict"] = "rejected"
    journal.append_host(event)
    projector.project()
    assert len(store.all_records("pending")) == 1
    assert store.all_records("confirmed") == []
    journal.close()


def test_duplicate_candidates_and_replay_do_not_duplicate_findings(tmp_path: Path):
    journal, store, projector, layout = fixture(tmp_path)
    first = candidate(1, "candidate-1", finding("/orders/1041"))
    second = candidate(2, "candidate-2", finding("/orders/2042"))
    journal.append_runtime(first)
    journal.append_runtime(second)
    result = projector.project()
    first_id = native_finding_id("session-1", "candidate-1")
    second_id = native_finding_id("session-1", "candidate-2")
    assert result.duplicate_of == {second_id: first_id}
    assert [record.id for record in store.all_records()] == [first_id]
    assert journal.append_runtime(first) == 2  # Transport replay does not create another row.
    restarted = NativeFindingProjector(journal, FindingsStore(store.root), layout,
                                       session_id="session-1", run_id="run-1")
    assert restarted.project().records == result.records
    assert [record.id for record in store.all_records()] == [first_id]
    assert list(store.root.glob("*/*.md")) == [store.root / "pending" / f"{first_id}.md"]
    journal.close()


def test_prior_host_finding_deduplicates_new_runtime_candidate(tmp_path: Path):
    journal, store, projector, _ = fixture(tmp_path)
    prior = FindingRecord(id="legacy1234", finding=finding(), validation=validation(),
                          dedup_hash=dedup_hash(finding()))
    store.promote(prior, "confirmed")
    journal.append_runtime(candidate(1, "candidate-1", finding("/orders/2042")))
    result = projector.project()
    assert result.records == ()
    assert result.duplicate_of == {
        native_finding_id("session-1", "candidate-1"): prior.id,
    }
    assert [record.id for record in store.all_records()] == [prior.id]
    journal.close()


def test_replay_heals_index_after_crash_between_record_and_index(tmp_path: Path, monkeypatch):
    journal, store, projector, layout = fixture(tmp_path)
    journal.append_runtime(candidate(1, "candidate-1", finding()))

    def failed_index(_index):
        raise OSError("synthetic crash after record file write")

    monkeypatch.setattr(store, "_write_index", failed_index)
    with pytest.raises(OSError, match="synthetic crash"):
        projector.project()
    assert len(list(store.root.glob("pending/*.md"))) == 1
    recovered = FindingsStore(store.root)
    NativeFindingProjector(journal, recovered, layout, session_id="session-1",
                           run_id="run-1").project()
    assert len(recovered.all_records()) == 1
    assert recovered.index()[dedup_hash(finding())]["verdict"] == "pending"
    journal.close()


def test_findings_store_must_be_host_only_and_outside_mounted_work(tmp_path: Path):
    journal, store, _, layout = fixture(tmp_path)
    for root in (layout.work_dir / "findings", layout.evidence_dir / "findings"):
        with pytest.raises(FindingProjectionError, match="host engagement store"):
            NativeFindingProjector(journal, FindingsStore(root), layout,
                                   session_id="session-1", run_id="run-1")
    args = build_native_layout_probe_args(layout, image="fixture", name="fixture", command="true")
    assert str(store.root) not in " ".join(args)
    assert str(layout.engagement_dir / ".pentest") not in " ".join(args)
    journal.close()
