"""Offline contract checks for the opt-in live matrix; no target/model is contacted."""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "matrix", Path(__file__).resolve().parents[2] / "tests/live/matrix.py"
)
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)




def test_capability_needs_independent_verdict_and_reproducer():
    candidate = {
        "verdict": "pending",
        "finding": {"cwe": "CWE-79", "endpoint": "/snippets.gtl", "evidence": "uid=marker"},
        "validation": None,
    }
    assert not matrix.known_confirmed([candidate])
    confirmed = {
        **candidate,
        "verdict": "confirmed",
        "validation": {
            "cwe": "CWE-79",
            "rationale": "Independently retested",
            "reproducer": "GET snippets.gtl?uid=marker",
        },
    }
    assert matrix.known_confirmed([confirmed])
    assert not matrix.known_confirmed(
        [{**confirmed, "validation": {**confirmed["validation"], "rationale": ""}}]
    )
