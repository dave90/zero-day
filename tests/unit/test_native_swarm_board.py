"""Native swarm board lifecycle and recovery without model or Docker calls."""
from __future__ import annotations

import copy

import pytest

from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_swarm_board import (
    NativeSwarmBoard, SwarmBoardError, board_report, board_state_from_event,
    parse_swarm_plan,
)


def plan() -> dict:
    return {
        "goal": "Assess the scoped shop",
        "inventory": [
            {"id": "orders_read", "description": "GET /orders/:id", "epic_id": "orders"},
            {"id": "orders_write", "description": "PATCH /orders/:id", "epic_id": "orders"},
        ],
        "gaps": [{"id": "orders_unknown", "description": "Other order flows could not be listed",
                  "epic_id": "orders"}],
        "epics": [{"id": "orders", "title": "Orders API", "description": "Order routes",
                   "priority": 1, "acceptance_criteria": ["All observed routes are assessed"]}],
        "tasks": [
            {"id": "read", "epic_id": "orders", "title": "Read isolation",
             "description": "Check cross-account reads", "priority": 1,
             "acceptance_criteria": ["Compare two accounts"], "dependencies": [],
             "surface_ids": ["orders_read"]},
            {"id": "write", "epic_id": "orders", "title": "Write isolation",
             "description": "Check cross-account updates and other order flows", "priority": 2,
             "acceptance_criteria": ["Compare allowed and denied writes"],
             "dependencies": ["read"], "surface_ids": ["orders_write", "orders_unknown"]},
        ],
    }


def dossier(*, candidates: bool = False) -> dict:
    ids = ["candidate-1"] if candidates else []
    return {
        "surface_tested": ["GET /orders/1"],
        "methods_and_roles": ["GET as account A and account B"],
        "positive_results": [],
        "negative_results": ["Account B received 403 for A's order"],
        "unresolved_hypotheses": [],
        "artifacts": ["/evidence/order-read-403.txt"],
        "candidate_ids": ids,
        "finding_outcomes": ({"candidate-1": {"verdict": "pending",
                                              "reason": "Validation budget exhausted"}}
                             if candidates else {}),
        "child_agent_ids": ["pentester-1"],
    }


def test_task_dossier_retains_more_than_one_hundred_child_identities(tmp_path):
    path = tmp_path / "host.sqlite3"
    children = [f"pentester-{index}" for index in range(101)]
    with RuntimeJournal(path) as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True, feedback="Mapped")
        board.approve_plan(1, operator_id="operator")
        board.assign("read", "worker-1", lease_seconds=60)
        task = board.snapshot()["tasks"]["read"]
        evidence = dossier()
        evidence["child_agent_ids"] = children
        board.submit("read", "worker-1", task["lease_token"], evidence)
    with RuntimeJournal(path) as journal:
        recovered = NativeSwarmBoard(journal, "native-test", "a" * 64)
        assert recovered.snapshot()["tasks"]["read"]["dossier"]["child_agent_ids"] == children


def test_explicit_continuation_preserves_plan_and_attempt_history(tmp_path):
    path = tmp_path / "host.sqlite3"
    with RuntimeJournal(path) as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Observed routes are mapped")
        board.approve_plan(1, operator_id="operator")
        for index in range(5):
            board.assign("read", f"worker-{index + 1}", lease_seconds=60)
            board.release("read", reason="Worker turn limit reached")
        board.block_task("read", "Task attempt budget exhausted")
        board.finish(reason="Open tasks remain")
        before = board.snapshot()
        continued = board.continue_work(5)
        assert continued["phase"] == "execution"
        assert continued["plan"] == before["plan"]
        assert continued["revision"] == before["revision"]
        assert continued["approved_revision"] == before["approved_revision"]
        assert continued["tasks"]["read"]["attempts"] == 5
        assert continued["tasks"]["read"]["attempt_budget"] == 10
        assert continued["tasks"]["read"]["blocker"] == ""
        board.assign("read", "worker-6", lease_seconds=60)
    with RuntimeJournal(path) as journal:
        recovered = NativeSwarmBoard(journal, "native-test", "a" * 64).snapshot()
        assert recovered["tasks"]["read"]["attempts"] == 6
        assert recovered["plan"] == before["plan"]


def test_large_board_uses_small_deltas_and_periodic_replayable_checkpoints(tmp_path):
    path = tmp_path / "host.sqlite3"
    with RuntimeJournal(path) as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        for index in range(10):
            board.message("worker-1", ["workers"], f"{index}: " + "evidence " * 700)
        rows = journal.events_after("board-native-test")
        assert "state" in rows[0]["event"]["payload"]
        assert "state_delta" in rows[-1]["event"]["payload"]
        assert len(str(rows[-1]["event"]["payload"])) < 10_000
        state = None
        for row in rows:
            state = board_state_from_event(row["event"]["payload"], state)
        assert len(state["messages"]) == 10
        for index in range(41):
            board.message("worker-1", ["workers"], f"extra-{index}")
        assert "state_zlib" in journal.events_after("board-native-test")[-1]["event"]["payload"]
    with RuntimeJournal(path) as journal:
        assert len(NativeSwarmBoard(journal, "native-test", "a" * 64)
                   .snapshot()["messages"]) == 51


def test_full_task_review_lifecycle_recovers_from_journal(tmp_path):
    now = [100.0]
    path = tmp_path / "host.sqlite3"
    with RuntimeJournal(path) as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64, clock=lambda: now[0])
        proposed = board.propose_plan(plan(), source="lead")
        assert proposed["revision"] == 1
        with pytest.raises(SwarmBoardError, match="current pending revision"):
            board.approve_plan(0, operator_id="operator")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Observed routes are mapped")
        board.approve_plan(1, operator_id="operator")
        with pytest.raises(SwarmBoardError, match="dependencies"):
            board.assign("write", "worker-2", lease_seconds=30)
        board.assign("read", "worker-1", lease_seconds=30)
        first = board.snapshot()["tasks"]["read"]
        with pytest.raises(SwarmBoardError, match="already owns"):
            board.assign("write", "worker-1", lease_seconds=30)
        board.submit("read", "worker-1", first["lease_token"], dossier(candidates=True))
        submitted = board.snapshot()["tasks"]["read"]
        submission = submitted["submission"]
        with pytest.raises(SwarmBoardError, match="not independent"):
            board.review("read", submission["id"], 1, "pentester-1", decision="complete",
                         reason="Looks complete")
        board.review("read", submission["id"], 1, "task-reviewer-1",
                     decision="needs_work", reason="Missing allowed comparison",
                     next_action="Capture account A's allowed read")
        assert board.snapshot()["tasks"]["read"]["status"] == "in_progress"
        board.submit("read", "worker-1", first["lease_token"], dossier())
        submission = board.snapshot()["tasks"]["read"]["submission"]
        board.review("read", submission["id"], 1, "task-reviewer-2",
                     decision="complete", reason="Both outcomes are documented")
        board.assign("write", "worker-2", lease_seconds=30)
        assert board_report(board.snapshot())["areas"][0]["closed_tasks"] == 1
        assert board_report(board.snapshot())["areas"][0]["incomplete_tasks"] == 1
        with pytest.raises(SwarmBoardError, match="open tasks"):
            board.close_epic("orders", lead_id="lead", coverage_reason="All routes covered")
        now[0] = 131.0
        assert board.expire_leases() == ["write"]
        assert board.snapshot()["tasks"]["write"]["status"] == "not_started"
    with RuntimeJournal(path) as journal:
        recovered = NativeSwarmBoard(journal, "native-test", "a" * 64,
                                     clock=lambda: now[0])
        assert recovered.snapshot()["tasks"]["read"]["status"] == "closed"
        assert recovered.snapshot()["tasks"]["write"]["attempts"] == 1
        recovered.assign("write", "worker-3", lease_seconds=30)
        second = recovered.snapshot()["tasks"]["write"]
        recovered.submit("write", "worker-3", second["lease_token"], dossier())
        submitted = recovered.snapshot()["tasks"]["write"]["submission"]
        recovered.review_failure("write", submitted["id"], "Reviewer timed out")
        assert recovered.snapshot()["tasks"]["write"]["status"] == "to_verify"
        recovered.review("write", submitted["id"], second["spec_revision"],
                         "task-reviewer-3", decision="complete", reason="Coverage verified")
        recovered.close_epic("orders", lead_id="lead", coverage_reason="Routes and gap checked")
        recovered.finish()
        report = board_report(recovered.snapshot())
        assert report["phase"] == "complete"
        assert report["areas"][0]["closed_tasks"] == 2


def test_plan_revision_reopens_changed_task_and_rejects_stale_review(tmp_path):
    with RuntimeJournal(tmp_path / "host.sqlite3") as journal:
        board = NativeSwarmBoard(journal, "native-test", "b" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Coverage is mapped")
        board.approve_plan(1, operator_id="operator")
        board.assign("read", "worker-1", lease_seconds=60)
        task = board.snapshot()["tasks"]["read"]
        board.submit("read", "worker-1", task["lease_token"], dossier())
        submitted = board.snapshot()["tasks"]["read"]["submission"]
        changed = copy.deepcopy(plan())
        changed["tasks"][0]["acceptance_criteria"] = ["Compare three accounts"]
        board.propose_plan(changed, source="operator", feedback="Test an admin too")
        assert board.snapshot()["tasks"]["read"]["status"] == "to_verify"
        board.record_plan_review(2, "plan-reviewer-2", approved=True,
                                 feedback="New criterion is testable")
        board.approve_plan(2, operator_id="operator")
        assert board.snapshot()["tasks"]["read"]["status"] == "not_started"
        with pytest.raises(SwarmBoardError, match="not awaiting review"):
            board.review("read", submitted["id"], 1, "task-reviewer-1",
                         decision="complete", reason="Old criteria")
        assert "read@1" in board.snapshot()["retired_tasks"]


def test_plan_requires_surface_mapping_and_acyclic_dependencies():
    missing = plan()
    missing["tasks"][1]["surface_ids"] = ["orders_write"]
    with pytest.raises(SwarmBoardError, match="no task"):
        parse_swarm_plan(missing)
    cyclic = plan()
    cyclic["tasks"][0]["dependencies"] = ["write"]
    with pytest.raises(SwarmBoardError, match="cycle"):
        parse_swarm_plan(cyclic)


def test_discovery_and_requeued_attempt_remain_visible_in_coverage(tmp_path):
    with RuntimeJournal(tmp_path / "host.sqlite3") as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Mapped")
        board.approve_plan(1, operator_id="operator")
        board.report_discovery("read", "worker-1", "GET /orders/:id")
        assert board.snapshot()["discoveries"] == []
        board.report_discovery("read", "worker-1", "GET /orders/export")
        board.report_discovery("read", "worker-1", "GET /orders/export")
        assert len(board.snapshot()["discoveries"]) == 1
        board.assign("read", "worker-1", lease_seconds=60)
        board.release("read", reason="Worker crashed")
        report = board_report(board.snapshot())["areas"][0]
        assert report["incomplete_tasks"] == 1
        assert report["untested_tasks"] == 1
        assert report["uncovered_discoveries"] == ["GET /orders/export"]


def test_epic_gap_cannot_be_erased_by_unchanged_plan(tmp_path):
    with RuntimeJournal(tmp_path / "host.sqlite3") as journal:
        board = NativeSwarmBoard(journal, "native-test", "a" * 64)
        board.propose_plan(plan(), source="lead")
        board.record_plan_review(1, "plan-reviewer-1", approved=True,
                                 feedback="Mapped")
        board.approve_plan(1, operator_id="operator")
        board.block_epic("orders", reason="Admin route needs coverage")
        board.propose_plan(plan(), source="lead", feedback="Check admin")
        board.record_plan_review(2, "plan-reviewer-2", approved=True,
                                 feedback="Looks mapped")
        with pytest.raises(SwarmBoardError, match="changed coverage work"):
            board.approve_plan(2, operator_id="operator")
