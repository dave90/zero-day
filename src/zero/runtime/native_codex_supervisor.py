"""Candidate one-actor Codex session behind the frozen native boundaries.

This is an explicit host API, separate from CLI and Studio. The host owns the
scope gateway, review decisions, and journal; the Kali coordinator only emits
ordered observations. The untrusted Codex process runs as UID 10001.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import stat
import uuid
from pathlib import Path
from typing import Literal, Mapping

from zero.container.browser import browser_paths
from zero.container.native_egress import (
    DecisionObserver, DockerExecEgressRelay, GatewayEndpoint, ScopeGateway,
)
from zero.container.native_layout import NativeLayout, _validate_layout
from zero.runtime.frozen_scope import Origin, ScopeError
from zero.runtime.candidate_submission import SOCKET_PATH as FINDING_SOCKET
from zero.runtime.codex_review_setup import CodexReviewHookSettings
from zero.runtime.command_review import (
    CommandReviewService, CommandValidatorAgent, DockerExecReviewBridge,
    JournalReviewBinding, NATIVE_RELAY_PROXY_URL, OperatorReview, ReviewAudit,
)
from zero.runtime.journal import RuntimeJournal
from zero.runtime.native_control import ControlHandler
from zero.runtime.native_codex_auth import MAX_AUTH_BYTES, NativeCodexAuthState
from zero.runtime.native_supervisor import NativeSessionError, NativeSessionSupervisor, _docker
from zero.runtime.protocol import HostCommand, HostEvent
from zero.runtime.stdio_collector import RuntimeStdioCollector


_REVIEW_SOCKET = "/tmp/zero-review/review.sock"
_PROXY = NATIVE_RELAY_PROXY_URL
_TARGET_CA = "/tmp/zero-target-ca.pem"
_TARGET_CA_BUNDLE = "/tmp/zero-target-ca-bundle.pem"


def _playwright_config(actor_id: str, role: str = "pentester") -> str:
    # Validate the ID before embedding it in trusted root-owned Codex config.
    browser_paths(actor_id)
    return (
        "[mcp_servers.zero_control]\n"
        f"command = {json.dumps('/usr/bin/python3')}\n"
        f"args = {json.dumps(['-m', 'zero.runtime.control_mcp'])}\n"
        f"env = {{ PYTHONPATH = \"/opt/zero\", ZERO_CONTROL_ROLE = {json.dumps(role)} }}\n"
        'default_tools_approval_mode = "approve"\n'
        "\n[mcp_servers.playwright]\n"
        f"command = {json.dumps('/usr/bin/python3')}\n"
        f"args = {json.dumps(['-m', 'zero.container.browser', actor_id], ensure_ascii=False)}\n"
        "env = { PYTHONPATH = \"/opt/zero\", "
        "PLAYWRIGHT_BROWSERS_PATH = \"/opt/ms-playwright\", "
        f"PLAYWRIGHT_MCP_PROXY_SERVER = {json.dumps(_PROXY)} }}\n"
        'default_tools_approval_mode = "approve"\n'
        "\n[mcp_servers.zero_findings]\n"
        f"command = {json.dumps('/usr/bin/python3')}\n"
        f"args = {json.dumps(['-m', 'zero.runtime.finding_mcp'])}\n"
        f"env = {{ PYTHONPATH = \"/opt/zero\", "
        f"ZERO_FINDING_SOCKET = {json.dumps(str(FINDING_SOCKET))}, "
        "ZERO_PRIOR_FINDINGS_DIR = \"/prior-findings\" }\n"
        'default_tools_approval_mode = "approve"\n'
    )


_WRITE_FILE = (
    "import os,sys\n"
    "fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n"
    "with os.fdopen(fd,'wb') as output:\n"
    " output.write(sys.stdin.buffer.read()); output.flush(); os.fsync(output.fileno())\n"
    "os.chmod(sys.argv[1],int(sys.argv[2],8))\n"
)
_READ_AUTH = (
    "import os,stat,sys\n"
    "fd=os.open('/codex-home/auth.json',os.O_RDONLY|os.O_NOFOLLOW)\n"
    "with os.fdopen(fd,'rb') as source:\n"
    " info=os.fstat(source.fileno())\n"
    " assert stat.S_ISREG(info.st_mode) and info.st_size<=int(sys.argv[1])\n"
    " raw=source.read(int(sys.argv[1])+1)\n"
    " assert len(raw)<=int(sys.argv[1])\n"
    " sys.stdout.buffer.write(raw)\n"
)
_STAGE_TARGET_CA = (
    "import os,pathlib,sys\n"
    "ca=sys.stdin.buffer.read(100000)\n"
    "assert ca.startswith(b'-----BEGIN CERTIFICATE-----') and len(ca)<100000\n"
    f"ca_path=pathlib.Path({_TARGET_CA!r})\n"
    f"bundle_path=pathlib.Path({_TARGET_CA_BUNDLE!r})\n"
    "system=pathlib.Path('/etc/ssl/certs/ca-certificates.crt').read_bytes()\n"
    "for path,data in ((ca_path,ca),(bundle_path,system+b'\\n'+ca)):\n"
    " fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)\n"
    " with os.fdopen(fd,'wb') as output: output.write(data)\n"
)
_PROBE_ACCESS = (
    "import hashlib,os,pathlib,stat,sys\n"
    "scope=pathlib.Path('/work/pentest.md').read_bytes()\n"
    "assert hashlib.sha256(scope).hexdigest()==sys.argv[1]\n"
    "assert pathlib.Path('/codex-home/auth.json').read_bytes()\n"
    "assert pathlib.Path('/codex-home/hooks.json').read_bytes()\n"
    "home=pathlib.Path('/codex-home')\n"
    "assert home.stat().st_uid==0 and stat.S_IMODE(home.stat().st_mode)==0o1777\n"
    "for name in ('hooks.json','config.toml'):\n"
    " path=home/name\n"
    " assert path.stat().st_uid==0\n"
    " for operation in (lambda: path.open('a'), lambda: path.unlink(), "
    "lambda: path.rename(home/(name+'.moved'))):\n"
    "  try: operation()\n"
    "  except PermissionError: pass\n"
    "  else: raise AssertionError('actor can replace trusted hook or config')\n"
    "for directory in ('/work','/evidence'):\n"
    " marker=pathlib.Path(directory)/'.zero-permission-probe'\n"
    " marker.write_bytes(b'ok'); marker.unlink()\n"
)


class NativeCodexSessionSupervisor(NativeSessionSupervisor):
    """Launch a reviewed Codex actor in networkless Kali, one session at a time."""

    def __init__(
        self, journal: RuntimeJournal, layout: NativeLayout, *, image: str,
        session_id: str, run_id: str, actor_id: str,
        reviewer: CommandValidatorAgent, auth_source: Path,
        target_routes: Mapping[Origin, GatewayEndpoint],
        provider_routes: Mapping[Origin, GatewayEndpoint] | None = None,
        operator: OperatorReview | None = None,
        codex_binary: str = "codex",
        egress_observer: DecisionObserver | None = None,
        model: str | None = None,
        cyber_access_program: Literal["daybreakBlue"] | None = None,
        input_dir: Path | None = None,
        codebase_dir: Path | None = None,
        prior_findings_dir: Path | None = None,
        control_handler: ControlHandler | None = None,
        role: str = "pentester",
        custom_tools_dir: Path | None = None,
    ) -> None:
        super().__init__(journal, layout, image=image, session_id=session_id,
                         run_id=run_id, actor_id=actor_id)
        if reviewer.scope.digest != layout.scope.digest:
            raise ValueError("Command Validator must use the native frozen scope")
        if auth_source.is_symlink() or not auth_source.is_file():
            raise ValueError("Codex auth source must be a regular file")
        resolved_auth = auth_source.resolve(strict=True)
        if (resolved_auth.is_relative_to(layout.engagement_dir)
                or resolved_auth.is_relative_to(layout.run_root)):
            raise ValueError("Codex auth source must be outside engagement and native run")
        if not codex_binary or "\x00" in codex_binary:
            raise ValueError("Codex binary path is invalid")
        if cyber_access_program and (cyber_access_program != "daybreakBlue" or not model):
            raise ValueError("Daybreak requires an explicit supported Codex model")
        self.custom_tools_dir = None
        if custom_tools_dir is not None:
            if custom_tools_dir.is_symlink() or not custom_tools_dir.is_dir():
                raise ValueError("custom tools directory must be a real run-owned directory")
            marker = custom_tools_dir / ".zero-run"
            try:
                fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as source:
                    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                        raise ValueError("custom tools provenance must be a regular file")
                    if source.read(1025) != run_id.encode():
                        raise ValueError("custom tools directory provenance differs from run")
            except OSError as exc:
                raise ValueError("custom tools provenance is unavailable") from exc
            self.custom_tools_dir = custom_tools_dir.resolve(strict=True)
        self.control_handler = control_handler
        self.role = role
        self.reviewer = reviewer
        self.auth_source = resolved_auth
        self.target_routes = dict(target_routes)
        self.provider_routes = dict(provider_routes or {})
        self.operator = operator
        self.codex_binary = codex_binary
        self.model = model
        self.cyber_access_program = cyber_access_program
        for label, directory in (("input", input_dir), ("codebase", codebase_dir),
                                 ("prior findings", prior_findings_dir)):
            if directory is not None and (directory.is_symlink() or not directory.is_dir()):
                raise ValueError(f"native {label} directory must be a real directory")
        self.input_dir = input_dir.resolve() if input_dir is not None else None
        self.codebase_dir = codebase_dir.resolve() if codebase_dir is not None else None
        self.prior_findings_dir = (prior_findings_dir.resolve()
                                   if prior_findings_dir is not None else None)
        self.egress_observer = egress_observer
        self._scope_mount = layout.run_root / "actor-scope.md"
        self._auth_stage = layout.run_root / "auth-stage"
        self._auth_state = NativeCodexAuthState(layout.run_root)
        self._actor_home_staged = False
        self._gateway: ScopeGateway | None = None
        self._egress_relay: DockerExecEgressRelay | None = None
        self._review_bridge: DockerExecReviewBridge | None = None
        self._closing_session = False
        self._channel_cleanup_error: Exception | None = None

    def _stage_mounts(self) -> dict[str, str]:
        _validate_layout(self.layout)
        # The parent run root stays 0700 on the host. Only its two explicitly
        # bind-mounted children become writable to UID 10001 inside Kali.
        self.layout.work_dir.chmod(0o777)
        self.layout.evidence_dir.chmod(0o777)
        raw = self.layout.scope.snapshot_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != self.layout.scope.digest:
            raise ScopeError("native scope changed before actor staging")
        fd = os.open(self._scope_mount, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
        self._scope_mount.chmod(0o444)
        self._auth_stage.mkdir(mode=0o700)
        agent_home = self._auth_stage / "agent"
        reviewer_home = self._auth_stage / "reviewer"
        agent_home.mkdir(mode=0o700)
        reviewer_home.mkdir(mode=0o700)
        auth = agent_home / "auth.json"
        raw_auth = self._auth_state.current_or_seed(self.auth_source)
        fd = os.open(auth, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(raw_auth)
        (agent_home / "config.toml").write_text(
            _playwright_config(self.actor_id, self.role), encoding="utf-8",
        )
        return CodexReviewHookSettings(
            agent_home=agent_home, reviewer_home=reviewer_home,
            socket_path=Path(_REVIEW_SOCKET),
            scope_snapshot=self.layout.scope.snapshot_path,
            scope_digest=self.layout.scope.digest, actor_id=self.actor_id,
            runtime_home=Path("/codex-home"),
            runtime_scope_path=Path("/work/pentest.md"),
        ).install()

    def _container_args(self) -> list[str]:
        layout = self.layout
        args = [
            "run", "-d", "--init", "--name", self.name,
            # The host knows this ID before Docker starts. A service crash or
            # forced worker kill can find an actor even before session_started
            # reaches the journal.
            "--label", f"zero.native.session_id={self.session_id}",
            "--label", f"zero.native.run_id={self.run_id}",
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges", "--user", "0:0",
            "--shm-size", "1g",
            "--tmpfs", "/tmp:rw,nosuid,nodev,uid=0,gid=0,mode=1777,size=1g",
            "--tmpfs", "/codex-home:rw,nosuid,nodev,uid=0,gid=0,mode=1777,size=64m",
            "--tmpfs", "/home/zero-browser:rw,nosuid,nodev,uid=10001,gid=10001,size=256m",
            "--mount", f"type=bind,src={layout.work_dir},dst=/work",
            "--mount", f"type=bind,src={layout.evidence_dir},dst=/evidence",
            "--mount", f"type=bind,src={self._scope_mount},dst=/work/pentest.md,readonly",
        ]
        if self.custom_tools_dir is not None:
            args += ["--mount", f"type=bind,src={self.custom_tools_dir},dst=/work/.zero-custom-tools,readonly"]
        if self.input_dir is not None:
            args += ["--mount", f"type=bind,src={self.input_dir},dst=/inputs,readonly"]
        if self.codebase_dir is not None:
            args += ["--mount", f"type=bind,src={self.codebase_dir},dst=/app/codebase,readonly"]
        if self.prior_findings_dir is not None:
            args += ["--mount", f"type=bind,src={self.prior_findings_dir},dst=/prior-findings,readonly"]
        return args + ["-w", "/work", "--entrypoint", "/bin/sh", self.image,
                       "-c", "sleep infinity"]

    async def _write_actor_file(self, name: str, mode: int, user: str) -> None:
        data = (self._auth_stage / "agent" / name).read_bytes()
        process = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", user, self.name,
            "/usr/bin/python3", "-I", "-c", _WRITE_FILE,
            f"/codex-home/{name}", oct(mode),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(process.communicate(data), 30)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise NativeSessionError("Codex home staging timed out") from None
        if process.returncode:
            raise NativeSessionError("could not stage private Codex home")

    async def _stage_actor_home(self) -> None:
        for name, mode, user in (
            ("auth.json", 0o600, "10001:10001"),
            ("hooks.json", 0o444, "0:0"),
            ("config.toml", 0o644, "0:0"),
        ):
            await self._write_actor_file(name, mode, user)
        if await _docker(
            "exec", "--user", "10001:10001", self.name,
            "/usr/bin/python3", "-I", "-c", _PROBE_ACCESS, self.layout.scope.digest,
        ):
            raise NativeSessionError("actor cannot read frozen scope or write work/evidence")
        self._actor_home_staged = True

    async def _stage_target_ca(self) -> None:
        # One ephemeral gateway CA covers target and provider certificates.
        if self._gateway is None or self._gateway.tls_authority is None:
            return
        process = await asyncio.create_subprocess_exec(
            "docker", "exec", "-i", "--user", "0:0", self.name,
            "/usr/bin/python3", "-I", "-c", _STAGE_TARGET_CA,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(process.communicate(self._gateway.tls_authority.ca_pem), 30)
        except TimeoutError:
            process.kill()
            await process.wait()
            raise NativeSessionError("gateway CA staging timed out") from None
        if process.returncode:
            raise NativeSessionError("could not stage the scoped gateway CA")
        nss_home = "/home/zero-browser/.pki/nssdb"
        if await _docker(
            "exec", "--user", "10001:10001", self.name,
            "/bin/sh", "-c", (
                f"mkdir -p {nss_home} && "
                f"certutil -N --empty-password -d sql:{nss_home} && "
                f"certutil -A -d sql:{nss_home} -n zero-native-target-ca "
                f"-t 'C,,' -i {_TARGET_CA}"
            ),
        ):
            raise NativeSessionError("could not trust the scoped gateway CA in Chromium")

    async def _checkpoint_codex_auth(self) -> None:
        """Read only auth.json from tmpfs into an atomic host-private checkpoint."""
        if not self._actor_home_staged or not self._container_started:
            raise NativeSessionError("Codex auth home is unavailable for checkpoint")
        try:
            process = await asyncio.create_subprocess_exec(
                "docker", "exec", "--user", "10001:10001", self.name,
                "/usr/bin/python3", "-I", "-c", _READ_AUTH, str(MAX_AUTH_BYTES),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await asyncio.wait_for(process.communicate(), 20)
            except TimeoutError:
                process.kill()
                await process.wait()
                raise NativeSessionError("Codex auth checkpoint timed out") from None
            if process.returncode or len(stdout) > MAX_AUTH_BYTES:
                raise NativeSessionError("Codex auth checkpoint read failed")
            self._auth_state.persist(stdout)
        except OSError as exc:
            raise NativeSessionError("Codex auth checkpoint unavailable") from exc

    def _worker_args(self, hook_env: dict[str, str]) -> list[str]:
        env = {
            **hook_env,
            "HOME": "/home/zero-browser", "HTTPS_PROXY": _PROXY,
            "HTTP_PROXY": _PROXY, "ALL_PROXY": _PROXY, "NO_PROXY": "",
            "https_proxy": _PROXY, "http_proxy": _PROXY,
            "all_proxy": _PROXY, "no_proxy": "",
        }
        if self._gateway is not None and self._gateway.tls_authority is not None:
            env.update({
                "CURL_CA_BUNDLE": _TARGET_CA_BUNDLE,
                "REQUESTS_CA_BUNDLE": _TARGET_CA_BUNDLE,
                "SSL_CERT_FILE": _TARGET_CA_BUNDLE,
                "GIT_SSL_CAINFO": _TARGET_CA_BUNDLE,
                "NODE_EXTRA_CA_CERTS": _TARGET_CA,
            })
        args = ["docker", "exec", "-i", "--user", "0:0", "-w", "/work"]
        for key, value in env.items():
            args.extend(("-e", f"{key}={value}"))
        worker = [
            *args, self.name, "python3", "-u", "-m", "zero.runtime.native_worker",
            "--session-id", self.session_id, "--run-id", self.run_id,
            "--actor-id", self.actor_id, "--backend", "codex",
            "--codex-binary", self.codex_binary,
        ]
        if self.model is not None:
            worker.extend(("--model", self.model))
        if self.cyber_access_program is not None:
            worker.extend(("--cyber-access-program", self.cyber_access_program))
        return worker

    async def start(self, *, timeout: float = 30) -> None:
        if self._started or self._container_started:
            raise NativeSessionError("native session already started")
        if (self.journal.events_after(self.session_id)
                or self.journal.pending_commands(self.session_id)):
            raise NativeSessionError("session ID already has journal state")
        try:
            hook_env = self._stage_mounts()
            self._gateway = ScopeGateway(
                self.layout.scope, self.target_routes, self.provider_routes,
                observer=self.egress_observer,
            ).start()
            if await _docker(*self._container_args(), timeout=timeout):
                raise NativeSessionError("Docker could not start the native Codex container")
            self._container_started = True
            await self._stage_actor_home()
            await self._stage_target_ca()
            self._egress_relay = DockerExecEgressRelay(self.name, self._gateway)
            await asyncio.to_thread(self._egress_relay.start)
            binding = JournalReviewBinding(
                self.journal, self.session_id, self.run_id, self.actor_id,
                lambda: self._active_turn,
            )
            service = CommandReviewService(
                self.layout.scope, self.reviewer,
                ReviewAudit(self.journal.path.parent / f"{self.name}.review.jsonl"),
                operator=self.operator, journal_binding=binding,
            )
            self._review_bridge = DockerExecReviewBridge(self.name, _REVIEW_SOCKET, service)
            await self._review_bridge.start()
            self._process = await asyncio.create_subprocess_exec(
                *self._worker_args(hook_env),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            assert self._process.stdin is not None and self._process.stdout is not None
            collector = RuntimeStdioCollector(
                self.journal, session_id=self.session_id, run_id=self.run_id,
                write_lock=self._write_lock, actor_id=self.actor_id,
                control_handler=self.control_handler, active_turn=lambda: self._active_turn,
            )
            self._collector_task = asyncio.create_task(
                collector.collect(self._process.stdout, self._process.stdin),
            )
            await self._wait_for("actor_started", None, timeout=timeout)
            self.journal.append_host(HostEvent(
                session_id=self.session_id, run_id=self.run_id,
                event_id=uuid.uuid4().hex, origin="supervisor", actor_id=self.actor_id,
                kind="session_started", payload={
                    "container": self.name,
                    "model": self.model,
                    "cyber_access_program": self.cyber_access_program or "standard",
                },
            ))
            self._started = True
            shutil.rmtree(self._auth_stage)
        except BaseException:
            await self._teardown()
            raise

    async def start_turn(self, prompt: str, *, turn_id: str) -> HostCommand:
        if not self._started:
            raise NativeSessionError("native session is not running")
        if self._active_turn is not None:
            raise NativeSessionError("another actor turn is active")
        if turn_id in self._used_turns:
            raise NativeSessionError("turn ID was already used")
        command = HostCommand(
            session_id=self.session_id, run_id=self.run_id,
            command_id=uuid.uuid4().hex, kind="start_turn", actor_id=self.actor_id,
            turn_id=turn_id, payload={"prompt": prompt},
        )
        self._used_turns.add(turn_id)
        self._active_turn = turn_id
        try:
            await self._deliver(command)
        except BaseException:
            self._active_turn = None
            await self.close()
            raise
        return command

    async def cancel_turn(self, turn_id: str) -> HostCommand:
        if self._review_bridge is None:
            raise NativeSessionError("review bridge is unavailable")
        if self._active_turn != turn_id or turn_id in self._cancel_requested:
            raise NativeSessionError("turn is not active or cancellation was requested")
        await self._review_bridge.fence_turn(turn_id)
        try:
            return await super().cancel_turn(turn_id)
        except BaseException:
            await self.close()
            raise

    async def wait_turn(self, turn_id: str, *, timeout: float | None = None) -> dict:
        event = await super().wait_turn(turn_id, timeout=timeout)
        if turn_id in self._cancel_requested and not self._closing_session:
            # A provider terminal event does not prove all native descendants
            # stopped. Docker removal is the termination boundary.
            await self.close()
        elif not self._closing_session:
            try:
                await self._checkpoint_codex_auth()
            except Exception as exc:
                try:
                    await self.close()
                except Exception as close_exc:
                    raise NativeSessionError(
                        "Codex auth checkpoint and session teardown failed"
                    ) from close_exc
                raise NativeSessionError("Codex auth checkpoint failed") from exc
        return event

    async def close(self) -> None:
        self._closing_session = True
        try:
            await super().close()
        finally:
            self._closing_session = False
        if self._channel_cleanup_error is not None:
            error = self._channel_cleanup_error
            self._channel_cleanup_error = None
            raise NativeSessionError("native channel cleanup failed") from error

    async def _teardown(self) -> None:
        # Stop target/provider traffic before reporting session closure. A
        # removal failure leaves the session open so cleanup can be retried.
        close_error: Exception | None = None
        if self._actor_home_staged and self._container_started:
            try:
                await self._checkpoint_codex_auth()
            except Exception as exc:  # noqa: BLE001
                close_error = exc
        for close in (
            (lambda: asyncio.to_thread(self._gateway.close)) if self._gateway else None,
            self._review_bridge.aclose if self._review_bridge else None,
            (lambda: asyncio.to_thread(self._egress_relay.close)) if self._egress_relay else None,
        ):
            if close is None:
                continue
            try:
                await close()
            except Exception as exc:  # noqa: BLE001
                close_error = close_error or exc
        await super()._teardown()
        if not self._container_started:
            self._actor_home_staged = False
            shutil.rmtree(self._auth_stage, ignore_errors=True)
            self._scope_mount.unlink(missing_ok=True)
            for directory in (self.layout.work_dir, self.layout.evidence_dir):
                if directory.is_dir() and not directory.is_symlink():
                    directory.chmod(0o700)
        if close_error is not None:
            self._channel_cleanup_error = self._channel_cleanup_error or close_error
