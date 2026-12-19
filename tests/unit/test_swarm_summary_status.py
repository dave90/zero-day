"""Fallback summaries must describe contribution availability, not claim success."""
from zero.swarm.summarizer import deterministic_summary


def test_unavailable_peers_make_the_fallback_summary_incomplete():
    summary = deterministic_summary({"contributions": [
        {"worker_id": "worker-1", "status": "unavailable", "body": "Provider rejected the request"}
    ]})
    assert summary.startswith("Swarm response incomplete.")
    assert "Provider rejected the request" in summary
    assert "assessment complete" not in summary.lower()


def test_missing_peer_input_is_not_reported_as_success():
    summary = deterministic_summary({"contributions": [], "missing_workers": ["worker-1"]})
    assert summary.startswith("Swarm response incomplete.")
    assert "worker-1" in summary


def test_collected_contributions_do_not_claim_full_assessment_coverage():
    summary = deterministic_summary({"contributions": [
        {"worker_id": "worker-1", "status": "complete", "body": "Partial task evidence recorded"}
    ]})
    assert summary.startswith("Swarm contributions collected.")
    assert "assessment complete" not in summary.lower()
