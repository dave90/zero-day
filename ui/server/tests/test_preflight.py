"""Startup failures identify the actual Docker error without starting an actor."""

import pytest

from zero_web.app import preflight


@pytest.mark.parametrize("detail", [
    b"Error: No such image: zero-sandbox:latest",
    b"Cannot connect to the Docker daemon",
])
async def test_image_inspection_reports_the_configured_image_and_docker_error(monkeypatch, detail):
    class Process:
        def __init__(self, returncode, stderr=b""):
            self.returncode = returncode
            self.stderr = stderr

        async def communicate(self):
            return b"", self.stderr

    async def spawn(*args, **_kwargs):
        if args == ("codex", "login", "status"):
            return Process(0)
        assert args == ("docker", "image", "inspect", "zero-sandbox:latest")
        return Process(1, detail)

    monkeypatch.setattr("zero_web.app.shutil.which", lambda command: f"/bin/{command}")
    monkeypatch.setattr("zero_web.app.asyncio.create_subprocess_exec", spawn)
    with pytest.raises(ValueError) as error:
        await preflight({"container_image": "zero-sandbox:latest"}, scripted=False)
    assert "'zero-sandbox:latest'" in str(error.value)
    assert detail.decode() in str(error.value)
