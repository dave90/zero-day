"""Coordinator and provider identity checks before native Codex integration."""
from __future__ import annotations

import pytest

from zero.runtime import provider_process as boundary


def _status(*, caps: int = 0xC0, no_new_privileges: int = 1) -> dict[str, str]:
    return {
        "CapEff": hex(caps), "CapPrm": hex(caps), "CapBnd": hex(caps),
        "NoNewPrivs": str(no_new_privileges),
    }


@pytest.mark.parametrize("caps,nnp", [(0, 1), (0xC1, 1), (0xC0, 0)])
def test_coordinator_rejects_missing_or_extra_caps_and_privilege_gain(
    monkeypatch, caps: int, nnp: int,
):
    monkeypatch.setattr(boundary.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boundary.os, "getegid", lambda: 0)
    monkeypatch.setattr(boundary, "_process_status", lambda _pid: _status(
        caps=caps, no_new_privileges=nnp,
    ))
    with pytest.raises(boundary.ProviderBoundaryError, match="not restricted"):
        boundary.require_coordinator_profile()


def test_coordinator_accepts_only_setuid_setgid_with_no_new_privileges(monkeypatch):
    monkeypatch.setattr(boundary.os, "geteuid", lambda: 0)
    monkeypatch.setattr(boundary.os, "getegid", lambda: 0)
    monkeypatch.setattr(boundary, "_process_status", lambda _pid: _status())
    boundary.require_coordinator_profile()


@pytest.mark.parametrize("uid,cap_eff", [(0, 0), (10001, 0x80)])
def test_provider_rejects_root_identity_or_capabilities(monkeypatch, uid: int, cap_eff: int):
    status = {
        "Uid": " ".join([str(uid)] * 4),
        "Gid": " ".join(["10001"] * 4),
        "CapEff": hex(cap_eff), "CapPrm": hex(cap_eff), "CapAmb": "0x0",
        "NoNewPrivs": "1",
    }
    monkeypatch.setattr(boundary, "_process_status", lambda _pid: status)
    with pytest.raises(boundary.ProviderBoundaryError, match="retained coordinator"):
        boundary._verify_provider(123)
