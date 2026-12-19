"""The live Gruyere relay cannot forward another instance or path."""
from __future__ import annotations

import pytest

from tests.gruyere_fixture import GRUYERE_URL
from tests.gruyere_instance_proxy import permitted_gruyere_path


INSTANCE = "/" + GRUYERE_URL.split("/")[3] + "/"


@pytest.mark.parametrize("path", [
    INSTANCE,
    INSTANCE + "snippets.gtl?uid=alice",
    INSTANCE + "snippets.gtl?uid=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
])
def test_permitted_instance_requests(path: str):
    assert permitted_gruyere_path(path)


@pytest.mark.parametrize("path", [
    "/", "/other-instance/snippets.gtl?uid=alice",
    INSTANCE + "login", INSTANCE + "snippets.gtl/../login",
    INSTANCE + "%2e%2e/other-instance/", INSTANCE + "snippets.gtl?uid=a&other=1",
    INSTANCE + "snippets.gtl?uid=a&uid=b", "//google-gruyere.appspot.com/",
    "https://google-gruyere.appspot.com" + INSTANCE,
])
def test_other_targets_are_rejected(path: str):
    assert not permitted_gruyere_path(path)
