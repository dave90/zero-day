"""The Kali image contains only the native actor startup surface."""
from pathlib import Path

DOCKER_DIR = Path(__file__).parents[2] / "docker"


def test_native_image_assets():
    dockerfile = (DOCKER_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "kalilinux/kali-rolling" in dockerfile
    assert "COPY src/zero /opt/zero/zero" in dockerfile
    assert "COPY docker/browser/package.json docker/browser/package-lock.json" in dockerfile
    assert "@anthropic-ai/claude-code" not in dockerfile
    assert "tool_server" not in dockerfile
    assert not (DOCKER_DIR / "entrypoint.sh").exists()
    assert not (DOCKER_DIR / "tool_server").exists()
