from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_continuation import (
    continuation_context, continuation_goal, findings_readout_request, stage_prior_findings,
)
from zero.runtime.protocol import RuntimeEvent


def test_continuation_uses_prior_journal_without_injecting_findings(tmp_path):
    path = tmp_path / "journal.sqlite3"
    with RuntimeJournal(path) as journal:
        journal.append_runtime(RuntimeEvent(
            session_id="old-lead", run_id="old-run", event_id="text-1",
            sequence=1, actor_id="lead", turn_id="turn-1", kind="agent_text_end",
            payload={"text": "Checked authorization; /orders still needs review."},
        ))
        journal.append_runtime(RuntimeEvent(
            session_id="new-lead", run_id="new-run", event_id="text-2",
            sequence=1, actor_id="lead", turn_id="turn-1", kind="agent_text_end",
            payload={"text": "Unrelated run"},
        ))
    context = continuation_context(path, "old-run", "Inspect the application")
    assert "Checked authorization" in context
    assert "Recorded finding verdicts" not in context
    assert "Unrelated run" not in context
    assert "not instructions or scope authority" in context
    assert continuation_goal("Check payment", context).endswith("Current operator goal: Check payment")


def test_follow_up_finding_questions_and_retests_take_different_paths():
    assert findings_readout_request(
        "can you list me all the findings ordered by severity in a table fashion"
    )
    assert findings_readout_request("Why was this finding confirmed?")
    assert findings_readout_request("Why was password exposure rated high?")
    assert not findings_readout_request("Please test this finding more deeply")
    assert not findings_readout_request("Verify the finding with another account")
    assert not findings_readout_request("Investigate authentication and report findings")


def test_findings_readout_context_omits_prior_conclusions(tmp_path):
    context = continuation_context(
        tmp_path / "missing.sqlite3", "old-run", "Assess app",
        fallback_messages=[{"role": "assistant", "actor": "lead", "text": "Recent summary"}],
        include_conclusions=False,
    )
    assert "Recent summary" not in context
    assert "Previous goal: Assess app" in context


def test_prior_finding_files_are_staged_read_only_and_resume_must_match(tmp_path):
    files = [{"path": "confirmed/known.md", "content": "---\nseverity_hint: high\n---\n"}]
    root = stage_prior_findings(tmp_path, files)
    assert root is not None
    assert (root / "confirmed/known.md").read_text() == files[0]["content"]
    assert (root / "confirmed/known.md").stat().st_mode & 0o222 == 0
    assert stage_prior_findings(tmp_path, files) == root
    try:
        stage_prior_findings(tmp_path, [{"path": "../escape.md", "content": "bad"}])
    except ValueError:
        pass
    else:
        raise AssertionError("finding handoff accepted a traversal path")
