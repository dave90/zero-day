"""Pure worker coverage data validation; reports carry no finding authority."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Literal

MAX_REPORT_BYTES = 8192
WORKER_REPORT_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "coverage": {"type": "string", "enum": ["complete", "blocked", "unfinished"]},
        "summary": {"type": "string", "minLength": 1, "maxLength": 2000},
        "remaining": {"type": "array", "maxItems": 8,
                      "items": {"type": "string", "minLength": 1, "maxLength": 500}},
    }, "required": ["coverage", "summary", "remaining"],
}


class WorkerReportError(ValueError):
    def __init__(self, errors: list[dict[str, str]]) -> None:
        self.errors = errors[:16]
        super().__init__("worker report invalid: " + ", ".join(
            f"{error['path']} ({error['code']})" for error in self.errors))


def _error(path: str, code: str, message: str) -> WorkerReportError:
    return WorkerReportError([{"path": path, "code": code, "message": message}])


@dataclass(frozen=True, slots=True)
class WorkerReport:
    coverage: Literal["complete", "blocked", "unfinished"]
    summary: str
    remaining: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"coverage": self.coverage, "summary": self.summary, "remaining": list(self.remaining)}


def validate_worker_report(value: object) -> WorkerReport:
    if not isinstance(value, dict):
        raise _error("$", "type", "Report must be an object.")
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False,
                         separators=(",", ":")).encode("utf-8")
    except UnicodeError:
        raise _error("$", "encoding", "Report must be valid UTF-8.") from None
    except (TypeError, ValueError, RecursionError):
        raise _error("$", "json", "Report must contain finite JSON data.") from None
    if len(raw) > MAX_REPORT_BYTES:
        raise _error("$", "length", "Report must not exceed 8192 bytes.")
    errors: list[dict[str, str]] = []

    def add(path: str, code: str, message: str) -> None:
        errors.append({"path": path, "code": code, "message": message})

    for field in WORKER_REPORT_SCHEMA["required"]:
        if field not in value:
            add(field, "required", "This report field is required.")
    coverage, summary, remaining = (value.get(key) for key in ("coverage", "summary", "remaining"))
    if "coverage" in value:
        if not isinstance(coverage, str):
            add("coverage", "type", "Coverage must be text.")
        elif coverage not in {"complete", "blocked", "unfinished"}:
            add("coverage", "enum", "Use complete, blocked, or unfinished.")
    if "summary" in value:
        if not isinstance(summary, str):
            add("summary", "type", "Summary must be text.")
        elif not summary.strip():
            add("summary", "empty", "Summary must describe the work or blockers.")
        elif len(summary) > 2000:
            add("summary", "length", "Summary must not exceed 2000 characters.")
        elif any(ord(char) < 32 and char not in "\n\t" for char in summary):
            add("summary", "characters", "Summary contains unsupported control characters.")
    if "remaining" in value:
        if not isinstance(remaining, list):
            add("remaining", "type", "Remaining must be a list of unchecked goals.")
        else:
            if len(remaining) > 8:
                add("remaining", "length", "Remaining must contain at most 8 goals.")
            for index, item in enumerate(remaining[:8]):
                path = f"remaining.{index}"
                if not isinstance(item, str):
                    add(path, "type", "An unchecked goal must be text.")
                elif not item.strip():
                    add(path, "empty", "An unchecked goal must not be empty.")
                elif len(item) > 500:
                    add(path, "length", "An unchecked goal must not exceed 500 characters.")
                elif any(ord(char) < 32 for char in item):
                    add(path, "characters", "An unchecked goal contains control characters.")
            if isinstance(coverage, str) and coverage in {"complete", "blocked", "unfinished"}:
                if (coverage == "complete") != (not remaining):
                    add("remaining", "coverage_consistency", "Use an empty list only when coverage is complete.")
    if errors:
        raise WorkerReportError(errors)
    # Auxiliary metadata is deliberately discarded, never interpreted as claims.
    return WorkerReport(coverage, summary.strip(), tuple(remaining))


def parse_worker_report(text: str) -> WorkerReport:
    if not isinstance(text, str):
        raise _error("$", "type", "Report must be JSON text.")
    try:
        raw = text.encode("utf-8")
    except UnicodeError:
        raise _error("$", "encoding", "Report must be valid UTF-8.") from None
    if len(raw) > MAX_REPORT_BYTES:
        raise _error("$", "length", "Report must not exceed 8192 bytes.")

    def unique(pairs: list[tuple[str, object]]) -> dict:
        result = {}
        for key, value in pairs:
            if key in result:
                path = key if key in WORKER_REPORT_SCHEMA["required"] else "$"
                raise _error(path, "duplicate_key", "Duplicate JSON keys are not accepted.")
            result[key] = value
        return result

    try:
        value = json.loads(text, object_pairs_hook=unique)
    except WorkerReportError:
        raise
    except (ValueError, RecursionError):
        raise _error("$", "json", "Return a JSON object without surrounding prose or fences.") from None
    return validate_worker_report(value)
