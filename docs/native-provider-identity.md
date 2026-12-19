# Candidate provider UID boundary

`zero.runtime.provider_process.spawn_provider_process` is a Kali-only process
primitive for a future trusted coordinator. It checks that the coordinator is
root with `no-new-privileges` and exactly `CAP_SETUID` and `CAP_SETGID` effective,
permitted, and bounded. It starts one provider child with real, effective,
saved, and filesystem UID/GID 10001, a new process group, zero effective and
permitted capabilities, and `no-new-privileges`. The helper uses a short fixed
UID 10001 signal process to stop and reap that child because the root
coordinator has no `CAP_KILL` over a different UID.

The no-token Kali test uses `--network none`, a read-only root filesystem,
`--cap-drop ALL`, only `--cap-add SETUID --cap-add SETGID`, and
`no-new-privileges` (candidate image
`sha256:7751a033b3b060957e2a0c2a1f09a9a86cb97927145902ba3cc1088284adcaf0`).
The provider child attempted to open
`/proc/<coordinator>/fd/1` for writing and received an OS denial. Its own
stdout contained a forged runtime-event frame, but the host collector received
only the coordinator's two events, persisted them in order, and acknowledged
them. A descendant stayed in the provider's process group and ignored
`SIGTERM` after the leader exited. Teardown sent `SIGKILL`, waited for the
group to disappear, and observed both `/proc` entries gone with Docker `--init`
reaping the orphan.

`CodexStdioTransport.start(..., isolated_provider=True, enable_hooks=True)`
now uses this primitive to launch Codex app-server as UID 10001. Its
`aclose()` uses provider process-group teardown. The default transport launch
is unchanged. The isolated option refuses to start unless the Codex hooks
feature is enabled. That flag alone does not install or authenticate a review
hook. A no-token Kali test starts app-server with no auth mount, initializes
the protocol, and closes it under the narrow root profile above; it does not
start a model turn or execute an action.

This does not configure the review hook or scoped gateway, hand off
credentials, or prove that a native tool which creates a new process session
cannot survive this group cleanup. A
future supervisor must remove the entire container before reporting a stopped
turn, verify provider/tool descendants stay UID 10001 without capabilities,
and keep the coordinator event pipe inaccessible to them. The existing
`DockerExecEgressRelay` startup guard checks `CapDrop` but not `CapAdd`; adding
this coordinator profile to that path requires an explicit approved-capability
check and a Docker regression. The current scripted supervisor keeps its
UID 10002 and `--cap-drop ALL` configuration.
