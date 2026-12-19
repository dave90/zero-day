"""The native runtime may only start with an unambiguous frozen origin policy."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import stat
from pathlib import Path

import pytest

from zero.orchestrator.frozen_scope import (
    Origin,
    ScopeError,
    TargetDecision,
    freeze_pentest_md,
    parse_scope,
)


def _brief(*, allow: list[str], exclude: list[str]) -> str:
    policy = {"version": 1, "allow": allow, "exclude": exclude}
    return "# Engagement\n\nInvestigate the target.\n\n```zero-scope\n" + json.dumps(policy) + "\n```\n"


def _path_brief(*, allow: list[object], exclude: list[object]) -> str:
    policy = {"version": 2, "allow": allow, "exclude": exclude}
    return "# Engagement\n\n```zero-scope\n" + json.dumps(policy) + "\n```\n"


def _path_rule(prefix: str, origin: str = "https://google-gruyere.appspot.com:443") -> dict[str, str]:
    return {"origin": origin, "path_prefix": prefix}


def test_exact_origin_and_explicit_exclusion_precedence():
    policy = parse_scope(_brief(
        allow=["HTTP://HOST.DOCKER.INTERNAL:8080", "https://[2001:db8::1]:8443"],
        exclude=["http://host.docker.internal:9090", "http://host.docker.internal:8080"],
    ))
    assert policy.allowed == (
        Origin("http", "host.docker.internal", 8080),
        Origin("https", "2001:db8::1", 8443),
    )
    assert policy.allowed[1].url == "https://[2001:db8::1]:8443"
    assert policy.classify_target("http://host.docker.internal:8080/admin?q=1") == TargetDecision.EXCLUDED
    assert policy.classify_target("http://host.docker.internal:9090/") == TargetDecision.EXCLUDED
    assert policy.classify_target("https://[2001:db8::1]:8443/login") == TargetDecision.ALLOWED
    assert policy.classify_target("http://host.docker.internal:8081/") == TargetDecision.OUT_OF_SCOPE
    assert policy.classify_target("https://host.docker.internal:8080/") == TargetDecision.OUT_OF_SCOPE


def test_version_two_exact_instance_prefix_and_path_exclusion():
    instance = "/554906294150075200827896525189694841833/"
    policy = parse_scope(_path_brief(
        allow=[_path_rule(instance)],
        exclude=[_path_rule(instance + "private/")],
    ))
    origin = Origin("https", "google-gruyere.appspot.com", 443)
    assert policy.allowed == (origin,)
    assert policy.classify_target(origin.url + instance) == TargetDecision.ALLOWED
    assert policy.classify_target(origin.url + instance + "a?q=1") == TargetDecision.ALLOWED
    assert policy.classify_target(origin.url + instance + "private/a") == TargetDecision.EXCLUDED
    assert policy.classify_target(origin.url + "/554906294150075200827896525189694841834/") == (
        TargetDecision.OUT_OF_SCOPE
    )
    assert policy.classify_target(origin.url + instance[:-1] + "X/page") == (
        TargetDecision.OUT_OF_SCOPE
    )
    assert policy.classify_target("http://google-gruyere.appspot.com:80" + instance) == (
        TargetDecision.OUT_OF_SCOPE
    )


@pytest.mark.parametrize("path", [
    "/id/%2e%2e/other", "/id/../other", "/id/./other", "/id//other",
    "/id/;other", "/id/\\other", "/id/é", "//id/other", "/id/other#fragment",
])
def test_version_two_refuses_ambiguous_target_paths(path: str):
    policy = parse_scope(_path_brief(allow=[_path_rule("/id/")], exclude=[]))
    with pytest.raises(ScopeError):
        policy.classify_target("https://google-gruyere.appspot.com:443" + path)


@pytest.mark.parametrize("entry", [
    {"origin": "http://example.com:80", "path_prefix": "/id"},
    {"origin": "http://example.com:80", "path_prefix": "id/"},
    {"origin": "http://example.com:80", "path_prefix": "/id/../"},
    {"origin": "http://example.com:80", "path_prefix": "/id/%2f"},
    {"origin": "http://example.com:80/id/", "path_prefix": "/id/"},
    {"origin": "http://example.com:80", "path_prefix": "/id/", "extra": True},
    "http://example.com:80/id/",
])
def test_version_two_refuses_ambiguous_or_unknown_path_rules(entry: object):
    with pytest.raises(ScopeError):
        parse_scope(_path_brief(allow=[entry], exclude=[]))


def test_version_two_rejects_duplicate_path_rules_and_empty_allow():
    rule = _path_rule("/id/", "http://example.com:80")
    with pytest.raises(ScopeError, match="duplicate"):
        parse_scope(_path_brief(allow=[rule, rule], exclude=[]))
    with pytest.raises(ScopeError, match="at least one"):
        parse_scope(_path_brief(allow=[], exclude=[]))


@pytest.mark.parametrize("entry", [
    "http://example.com",  # no explicit port
    "http://example.com:80/only-this-path",
    "http://example.com:80?only=this",
    "http://example.com:80#section",
    "http://user:pass@example.com:80",
    "ftp://example.com:21",
    "http://*.example.com:80",
    "http://example.com:0",
    "http://example.com:65536",
    "http://example.com:",
    "http://0177.0.0.1:80",
    "http://0x7f.0.0.1:80",
    "http://example.com:80\\@excluded.test:80",
    "http://example.com:80\nother",
    "http://[fe80::1%25eth0]:80",
])
def test_unsupported_or_ambiguous_origin_rejected(entry: str):
    with pytest.raises(ScopeError):
        parse_scope(_brief(allow=[entry], exclude=[]))


@pytest.mark.parametrize("body", [
    "No machine-readable policy",
    "```zero-scope\n{broken}\n```",
    "```zero-scope\n{}\n```",
    "```zero-scope\n{\"version\": 2, \"allow\": [], \"exclude\": []}\n```",
    "```zero-scope\n{\"version\": true, \"allow\": [], \"exclude\": []}\n```",
    "```zero-scope\n{\"version\": 1, \"allow\": [], \"exclude\": []}\n```",
    "```zero-scope\n{\"version\": 1, \"allow\": [\"http://a:80\"], \"exclude\": [], \"x\": 1}\n```",
    "```zero-scope\n{\"version\": 1, \"allow\": [\"http://a:80\"], \"allow\": [], \"exclude\": []}\n```",
    "```zero-scope\n{\"version\": 1, \"allow\": [\"http://a:80\"], \"exclude\": []}",
])
def test_missing_malformed_or_unsupported_manifest_rejected(body: str):
    with pytest.raises(ScopeError):
        parse_scope(body)


def test_multiple_scope_blocks_or_duplicate_origins_rejected():
    body = _brief(allow=["http://a:80"], exclude=[])
    with pytest.raises(ScopeError):
        parse_scope(body + body)
    with pytest.raises(ScopeError):
        parse_scope(_brief(allow=["http://a:80", "http://A:80"], exclude=[]))


def test_crlf_scope_fence_is_accepted():
    text = _brief(allow=["https://example.com:443"], exclude=[]).replace("\n", "\r\n")
    assert parse_scope(text).classify_target("https://example.com/") == TargetDecision.ALLOWED


def test_snapshot_preserves_exact_bytes_and_policy_after_source_edit(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    source = work / "pentest.md"
    first = _brief(allow=["http://host.docker.internal:8080"], exclude=[
        "http://host.docker.internal:9090",
    ])
    source.write_text(first, encoding="utf-8")
    snapshot = freeze_pentest_md(work, tmp_path / "host-snapshots")
    assert snapshot.digest == hashlib.sha256(first.encode()).hexdigest()
    assert snapshot.snapshot_path.read_bytes() == first.encode()
    assert stat.S_IMODE(snapshot.snapshot_path.stat().st_mode) == 0o400
    assert snapshot.policy.classify_target("http://host.docker.internal:9090") == TargetDecision.EXCLUDED
    with pytest.raises(dataclasses.FrozenInstanceError):
        snapshot.digest = "changed"

    second = _brief(allow=["http://host.docker.internal:9090"], exclude=[])
    source.write_text(second, encoding="utf-8")
    assert snapshot.snapshot_path.read_bytes() == first.encode()
    assert snapshot.policy.classify_target("http://host.docker.internal:9090") == TargetDecision.EXCLUDED
    newer = freeze_pentest_md(work, tmp_path / "host-snapshots")
    assert newer.digest != snapshot.digest
    assert newer.policy.classify_target("http://host.docker.internal:9090") == TargetDecision.ALLOWED


def test_snapshot_rejects_writable_mount_location_and_tampered_copy(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "pentest.md").write_text(_brief(allow=["http://a:80"], exclude=[]))
    with pytest.raises(ScopeError, match="outside"):
        freeze_pentest_md(work, work / ".pentest" / "scope")
    frozen = freeze_pentest_md(work, tmp_path / "snapshots")
    frozen.snapshot_path.chmod(0o600)
    frozen.snapshot_path.write_text("tampered")
    with pytest.raises(ScopeError, match="does not match"):
        freeze_pentest_md(work, tmp_path / "snapshots")


def test_snapshot_rejects_symlinked_source(tmp_path: Path):
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text(_brief(allow=["http://a:80"], exclude=[]))
    (work / "pentest.md").symlink_to(outside)
    with pytest.raises(ScopeError, match="regular file"):
        freeze_pentest_md(work, tmp_path / "snapshots")
