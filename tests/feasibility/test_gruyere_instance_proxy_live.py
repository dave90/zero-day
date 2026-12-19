"""Opt-in network check for the exact-instance Gruyere test relay."""
from __future__ import annotations

import httpx
import pytest

from tests.gruyere_fixture import GRUYERE_URL
from tests.gruyere_instance_proxy import PathGuardedGruyereProxy


pytestmark = [pytest.mark.live, pytest.mark.gruyere]
INSTANCE = "/" + GRUYERE_URL.split("/")[3] + "/"


def test_proxy_reaches_only_supplied_instance():
    with PathGuardedGruyereProxy() as proxy:
        base = f"http://127.0.0.1:{proxy.server_port}"
        allowed = httpx.get(base + INSTANCE, timeout=20)
        denied = httpx.get(base + "/other-instance/", timeout=5)
        assert allowed.status_code == 200
        assert "Gruyere: Home" in allowed.text
        assert denied.status_code == 403
        assert proxy.visits == [INSTANCE]
        assert proxy.blocked == ["/other-instance/"]
