"""Host-only projection of untrusted native candidates into durable findings.

The container never receives the engagement's findings directory. A runtime
candidate can create pending evidence; only a matching host validator event
can select a final verdict. This projector replays the committed journal from
the beginning, then writes the desired state to the host FindingsStore.
"""
from __future__ import annotations

import hashlib
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from zero.container.native_layout import NativeLayout, _validate_layout
from zero.findings.dedup import dedup_hash
from zero.findings.schema import Finding, FindingRecord, Validation, Verdict
from zero.findings.store import FindingsStore
from zero.runtime.journal import RuntimeJournal
from zero.runtime.protocol import HostEvent


class FindingProjectionError(ValueError):
    """The host finding destination or requested validator handoff is invalid."""


@dataclass(frozen=True, slots=True)
class _Candidate:
    position: int
    event_id: str
    finding_id: str
    actor_id: str
    turn_id: str
    finding: Finding


@dataclass(frozen=True, slots=True)
class _Verdict:
    event_id: str
    validator_actor_id: str
    validation: Validation


@dataclass(frozen=True, slots=True)
class FindingProjection:
    """Canonical current-session records and duplicate candidate IDs."""

    records: tuple[FindingRecord, ...]
    duplicate_of: dict[str, str]


def native_finding_id(session_id: str, candidate_event_id: str) -> str:
    """Stable 10-hex ID, with both values length-delimited before hashing."""
    raw = f"{len(session_id)}:{session_id}{len(candidate_event_id)}:{candidate_event_id}"
    return hashlib.sha256(raw.encode()).hexdigest()[:10]


def _actor_identifier(value: object) -> bool:
    return (isinstance(value, str) and bool(value) and len(value) <= 160
            and all(33 <= ord(char) <= 126 for char in value))


class NativeFindingProjector:
    def __init__(self, journal: RuntimeJournal, store: FindingsStore,
                 layout: NativeLayout, *, session_id: str, run_id: str) -> None:
        _validate_layout(layout)
        expected = layout.engagement_dir / ".pentest" / "findings"
        if store.root.resolve() != expected.resolve():
            raise FindingProjectionError("native findings must use the host engagement store")
        if store.root.resolve().is_relative_to(layout.run_root):
            raise FindingProjectionError("native findings cannot be in a mounted run directory")
        if journal.path.resolve().is_relative_to(layout.run_root):
            raise FindingProjectionError("native journal cannot be in a mounted run directory")
        self.journal = journal
        self.store = store
        self.layout = layout
        self.session_id = session_id
        self.run_id = run_id

    def commit_validator_verdict(self, candidate_event_id: str,
                                 validator_actor_id: str,
                                 validation: Validation) -> HostEvent:
        """Host-only handoff from an independently named Finding Validator.

        The caller must run and authenticate that validator session. This
        helper checks identity and binds its verdict to the candidate before
        invoking the journal's host-only append API.
        """
        candidates = self._candidates(self.journal.events_after(self.session_id))
        candidate = candidates.get(candidate_event_id)
        if candidate is None:
            raise FindingProjectionError("unknown native candidate event")
        if (not _actor_identifier(validator_actor_id)
                or validator_actor_id == candidate.actor_id):
            raise FindingProjectionError("finding validator needs a distinct actor ID")
        if not isinstance(validation, Validation):
            raise FindingProjectionError("finding validator must return Validation")
        event = HostEvent(
            session_id=self.session_id, run_id=self.run_id,
            event_id=f"finding-verdict:{candidate.finding_id}",
            origin="finding_validator", actor_id=candidate.actor_id,
            kind="finding_verdict", turn_id=candidate.turn_id,
            payload={
                "finding_id": candidate.finding_id,
                "candidate_event_id": candidate.event_id,
                "validator_actor_id": validator_actor_id,
                "verdict": validation.verdict,
                "validation": validation.model_dump(mode="json"),
            },
        )
        self.journal.append_host(event)
        return event

    def project(self) -> FindingProjection:
        """Rebuild desired outcomes from the journal, then update host files.

        A crash after a finding file write but before its index update is safe:
        replay reads files, skips matching records, and rebuilds the index.
        """
        rows = self.journal.events_after(self.session_id)
        candidates = self._candidates(rows)
        verdicts = self._verdicts(rows, candidates)
        existing = self.store.all_records()
        by_id = {record.id: record for record in existing}
        by_hash = {record.dedup_hash: record for record in existing}
        duplicate_ids = {fid for fid, count in Counter(record.id for record in existing).items()
                         if count > 1}
        canonical: dict[str, str] = {}
        duplicate_of: dict[str, str] = {}
        desired: list[tuple[FindingRecord, Verdict]] = []
        for candidate in sorted(candidates.values(), key=lambda item: item.position):
            digest = dedup_hash(candidate.finding)
            prior = canonical.get(digest)
            if prior is None and digest in by_hash and by_hash[digest].id != candidate.finding_id:
                prior = by_hash[digest].id
            if prior is not None:
                duplicate_of[candidate.finding_id] = prior
                continue
            canonical[digest] = candidate.finding_id
            verdict = verdicts.get(candidate.event_id)
            old = by_id.get(candidate.finding_id)
            if old is not None and (old.dedup_hash != digest
                                    or old.source_event_id != candidate.event_id):
                raise FindingProjectionError("native finding ID conflicts with another record")
            record = FindingRecord(
                id=candidate.finding_id, finding=candidate.finding,
                validation=verdict.validation if verdict else None,
                dedup_hash=digest,
                created_at=old.created_at if old else time.time(),
                submitted_by=candidate.actor_id,
                source_session_id=self.session_id, source_run_id=self.run_id,
                source_turn_id=candidate.turn_id, source_event_id=candidate.event_id,
                validated_by=verdict.validator_actor_id if verdict else "",
                validation_event_id=verdict.event_id if verdict else "",
            )
            bucket: Verdict = verdict.validation.verdict if verdict else "pending"
            desired.append((record, bucket))
        for record, bucket in desired:
            old = by_id.get(record.id)
            old_bucket = next((name for name, directory in self.store.dirs.items()
                               if (directory / f"{record.id}.md").exists()), None)
            if old != record or old_bucket != bucket or record.id in duplicate_ids:
                self.store.promote(record, bucket)
        self.store.rebuild_index()
        return FindingProjection(tuple(record for record, _ in desired), duplicate_of)

    def _candidates(self, rows: list[dict[str, Any]]) -> dict[str, _Candidate]:
        found: dict[str, _Candidate] = {}
        ids: dict[str, str] = {}
        for row in rows:
            event = row["event"]
            if row["origin"] != "runtime" or event["kind"] != "candidate_finding":
                continue
            if (event["session_id"] != self.session_id or event["run_id"] != self.run_id
                    or not isinstance(event.get("turn_id"), str)):
                continue
            raw = event["payload"].get("finding")
            if not isinstance(raw, dict):
                continue
            try:
                finding = Finding.model_validate(raw)
            except ValidationError:
                continue
            fid = native_finding_id(self.session_id, event["event_id"])
            if fid in ids and ids[fid] != event["event_id"]:
                raise FindingProjectionError("native finding ID hash collision")
            ids[fid] = event["event_id"]
            found[event["event_id"]] = _Candidate(
                position=row["position"], event_id=event["event_id"], finding_id=fid,
                actor_id=event["actor_id"], turn_id=event["turn_id"], finding=finding,
            )
        return found

    def _verdicts(self, rows: list[dict[str, Any]],
                  candidates: dict[str, _Candidate]) -> dict[str, _Verdict]:
        found: dict[str, _Verdict] = {}
        for row in rows:
            event = row["event"]
            if row["origin"] != "finding_validator" or event["kind"] != "finding_verdict":
                continue
            payload = event["payload"]
            if set(payload) != {
                "finding_id", "candidate_event_id", "validator_actor_id",
                "verdict", "validation",
            }:
                continue
            candidate_id = payload.get("candidate_event_id")
            if not isinstance(candidate_id, str):
                continue
            candidate = candidates.get(candidate_id)
            validator = payload.get("validator_actor_id")
            if (candidate is None or row["position"] <= candidate.position
                    or event["session_id"] != self.session_id or event["run_id"] != self.run_id
                    or event["actor_id"] != candidate.actor_id
                    or event.get("turn_id") != candidate.turn_id
                    or payload.get("finding_id") != candidate.finding_id
                    or not _actor_identifier(validator)
                    or validator == candidate.actor_id):
                continue
            raw = payload.get("validation")
            if not isinstance(raw, dict):
                continue
            try:
                validation = Validation.model_validate(raw)
            except ValidationError:
                continue
            if validation.verdict != payload.get("verdict"):
                continue
            found[candidate_id] = _Verdict(event["event_id"], validator, validation)
        return found
