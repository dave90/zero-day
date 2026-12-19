"""Frozen exact-origin scope for the future native-agent runtime.

``pentest.md`` remains prose except for one fenced ``zero-scope`` JSON block::

    ```zero-scope
    {"version": 1, "allow": ["http://host.docker.internal:8080"], "exclude": []}
    ```

Version 1 entries name a scheme, host, and port and cover all paths. Version 2
rules name an origin and a slash-terminated path prefix. A path-scoped HTTPS
origin cannot be opened through an opaque CONNECT tunnel. The gateway refuses
it until a trusted TLS inspection path exists. This module prepares a policy
and host-owned snapshot; it does not enforce network access or change the
existing runtime's advisory scope.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit


_FENCE = re.compile(r"^```zero-scope[ \t]*\r?\n(.*?)^```[ \t]*\r?$", re.MULTILINE | re.DOTALL)
_FENCE_START = re.compile(r"^```zero-scope[ \t]*\r?$", re.MULTILINE)
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class ScopeError(ValueError):
    """The engagement scope is absent, ambiguous, or cannot be enforced safely."""


class TargetDecision(StrEnum):
    ALLOWED = "allowed"
    EXCLUDED = "excluded"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass(frozen=True, slots=True, order=True)
class Origin:
    scheme: str
    host: str
    port: int

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


@dataclass(frozen=True, slots=True, order=True)
class PathScope:
    origin: Origin
    path_prefix: str

    def matches(self, origin: Origin, path: str) -> bool:
        return self.origin == origin and path.startswith(self.path_prefix)


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    allowed: tuple[Origin, ...]
    excluded: tuple[Origin, ...]
    path_allowed: tuple[PathScope, ...] = ()
    path_excluded: tuple[PathScope, ...] = ()

    def classify_target(self, url: str) -> TargetDecision:
        """Classify a concrete URL; exclusions win even when also allowed."""
        origin = _parse_origin(url, allow_path=True)
        if self.path_allowed:
            parts = urlsplit(url)
            if parts.fragment:
                raise ScopeError("path scope cannot classify URL fragments")
            path = _scoped_path(parts.path or "/")
            if any(rule.matches(origin, path) for rule in self.path_excluded):
                return TargetDecision.EXCLUDED
            if any(rule.matches(origin, path) for rule in self.path_allowed):
                return TargetDecision.ALLOWED
            return TargetDecision.OUT_OF_SCOPE
        if origin in self.excluded:
            return TargetDecision.EXCLUDED
        if origin in self.allowed:
            return TargetDecision.ALLOWED
        return TargetDecision.OUT_OF_SCOPE


def target_origin(url: str) -> Origin:
    """Return the same canonical origin used by scope classification."""
    return _parse_origin(url, allow_path=True)


@dataclass(frozen=True, slots=True)
class FrozenScope:
    text: str
    digest: str
    policy: ScopePolicy
    snapshot_path: Path


def parse_scope(text: str) -> ScopePolicy:
    """Parse the sole zero-scope block, refusing unknown syntax or policy keys."""
    starts = list(_FENCE_START.finditer(text))
    matches = list(_FENCE.finditer(text))
    if len(starts) != 1 or len(matches) != 1 or matches[0].start() != starts[0].start():
        raise ScopeError("pentest.md must contain exactly one complete zero-scope block")
    try:
        data = json.loads(matches[0].group(1), object_pairs_hook=_unique_keys)
    except (json.JSONDecodeError, ScopeError) as exc:
        raise ScopeError("zero-scope must be valid JSON with unique keys") from exc
    if not isinstance(data, dict) or set(data) != {"version", "allow", "exclude"}:
        raise ScopeError("zero-scope requires only version, allow, and exclude")
    if type(data["version"]) is not int or data["version"] not in {1, 2}:
        raise ScopeError("unsupported zero-scope version")
    if data["version"] == 2:
        path_allow = _parse_path_entries(data["allow"], "allow")
        path_exclude = _parse_path_entries(data["exclude"], "exclude")
        if not path_allow:
            raise ScopeError("zero-scope allow must name at least one path prefix")
        return ScopePolicy(
            allowed=tuple(sorted({rule.origin for rule in path_allow})), excluded=(),
            path_allowed=path_allow, path_excluded=path_exclude,
        )
    allow = _parse_entries(data["allow"], "allow")
    exclude = _parse_entries(data["exclude"], "exclude")
    if not allow:
        raise ScopeError("zero-scope allow must name at least one origin")
    return ScopePolicy(allowed=allow, excluded=exclude)


def freeze_pentest_md(work_dir: Path, snapshot_dir: Path) -> FrozenScope:
    """Copy the brief into a private host directory and return its fixed digest.

    The caller must bind ``snapshot_path`` read-only over ``/work/pentest.md`` and
    keep ``snapshot_dir`` out of the agent's writable mounts. A later edit of the
    source is deliberately invisible to the returned policy and snapshot.
    """
    work_dir = work_dir.resolve()
    source = work_dir / "pentest.md"
    if source.is_symlink():
        raise ScopeError("pentest.md must be a regular file")
    try:
        # O_NOFOLLOW keeps a replacement symlink from escaping the workdir
        # between a path check and the read. fstat checks the opened inode.
        fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as brief:
            if not stat.S_ISREG(os.fstat(brief.fileno()).st_mode):
                raise ScopeError("pentest.md must be a regular file")
            raw = brief.read()
        text = raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ScopeError("pentest.md must be readable UTF-8") from exc
    policy = parse_scope(text)
    digest = hashlib.sha256(raw).hexdigest()

    snapshot_dir = snapshot_dir.resolve()
    if snapshot_dir == work_dir or work_dir in snapshot_dir.parents:
        raise ScopeError("scope snapshot directory must be outside the writable work directory")
    try:
        snapshot_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not snapshot_dir.is_dir() or stat.S_IMODE(snapshot_dir.stat().st_mode) & 0o077:
            raise ScopeError("scope snapshot directory must be private to the host user")
    except OSError as exc:
        raise ScopeError("could not prepare scope snapshot directory") from exc
    destination = snapshot_dir / f"{digest}.md"
    try:
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    except FileExistsError:
        try:
            valid = (not destination.is_symlink() and destination.is_file()
                     and stat.S_IMODE(destination.stat().st_mode) == 0o400
                     and destination.read_bytes() == raw)
        except OSError:
            valid = False
        if not valid:
            raise ScopeError("existing scope snapshot does not match its digest") from None
    except OSError as exc:
        raise ScopeError("could not create scope snapshot") from exc
    else:
        try:
            with os.fdopen(fd, "wb") as snapshot:
                snapshot.write(raw)
                snapshot.flush()
                os.fsync(snapshot.fileno())
        except OSError as exc:
            destination.unlink(missing_ok=True)
            raise ScopeError("could not write scope snapshot") from exc
    return FrozenScope(text=text, digest=digest, policy=policy, snapshot_path=destination)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ScopeError("duplicate JSON key")
        result[key] = value
    return result


def _parse_entries(entries: object, field: str) -> tuple[Origin, ...]:
    if not isinstance(entries, list) or any(not isinstance(value, str) for value in entries):
        raise ScopeError(f"zero-scope {field} must be a list of origin URLs")
    parsed = tuple(_parse_origin(value, allow_path=False) for value in entries)
    if len(set(parsed)) != len(parsed):
        raise ScopeError(f"zero-scope {field} contains duplicate origins")
    return tuple(sorted(parsed))


def _parse_path_entries(entries: object, field: str) -> tuple[PathScope, ...]:
    if not isinstance(entries, list):
        raise ScopeError(f"zero-scope {field} must be a list of path rules")
    parsed: list[PathScope] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"origin", "path_prefix"}:
            raise ScopeError("path rules require only origin and path_prefix")
        if not isinstance(entry["origin"], str):
            raise ScopeError("path rule origin must be a URL string")
        origin = _parse_origin(entry["origin"], allow_path=False)
        prefix = entry["path_prefix"]
        if (not isinstance(prefix, str) or not prefix.endswith("/")
                or len(prefix) > 1024):
            raise ScopeError("path scope requires a slash-terminated prefix")
        _scoped_path(prefix)
        parsed.append(PathScope(origin, prefix))
    if len(set(parsed)) != len(parsed):
        raise ScopeError(f"zero-scope {field} contains duplicate path rules")
    return tuple(sorted(parsed))


def _scoped_path(path: str) -> str:
    """Reject encodings and path forms that a target might normalize differently."""
    if (not path.startswith("/") or path.startswith("//") or not path.isascii()
            or len(path) > 4096 or any(
                ord(char) <= 32 or ord(char) == 127 or char in "%\\;#"
                for char in path
            ) or "//" in path or any(part in {".", ".."} for part in path.split("/"))):
        raise ScopeError("path scope cannot classify an ambiguous request path")
    return path


def _parse_origin(value: str, *, allow_path: bool) -> Origin:
    if any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in value):
        raise ScopeError("scope URLs cannot contain whitespace, controls, or backslashes")
    try:
        parts = urlsplit(value)
        port = parts.port
        host = parts.hostname
    except ValueError as exc:
        raise ScopeError("invalid origin URL") from exc
    if parts.scheme not in {"http", "https"} or not host or not parts.netloc:
        raise ScopeError("scope URLs require http or https and a host")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("scope URLs cannot contain credentials")
    if not allow_path and (parts.path or parts.query or parts.fragment):
        raise ScopeError("origin scope cannot enforce path, query, or fragment restrictions")
    if parts.netloc.endswith(":"):
        raise ScopeError("scope URLs cannot have an empty port")
    if port is None:
        if not allow_path:
            raise ScopeError("scope origins must specify a port")
        port = 80 if parts.scheme == "http" else 443
    if port == 0:
        raise ScopeError("scope ports must be between 1 and 65535")
    return Origin(parts.scheme, _canonical_host(host), port)


def _canonical_host(host: str) -> str:
    if "%" in host:  # IPv6 zone IDs and encoded host characters are ambiguous here.
        raise ScopeError("scope hosts cannot contain percent escapes or zone IDs")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    try:
        ascii_host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError("invalid scope hostname") from exc
    if (not ascii_host or len(ascii_host) > 253
            or any(not _DNS_LABEL.fullmatch(label) for label in ascii_host.split("."))):
        raise ScopeError("invalid scope hostname")
    # Browsers and HTTP stacks may interpret legacy numeric forms as IPv4 even
    # when ipaddress rejects them. Only canonical IPv4 literals may be scoped.
    if all(re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", label)
           for label in ascii_host.split(".")):
        raise ScopeError("ambiguous numeric host; use a canonical IP address")
    return ascii_host
