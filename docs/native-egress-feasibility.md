# Networkless native egress feasibility

`tests/e2e/test_native_egress.py` exercises a candidate target egress boundary
without a model, credentials, or external target. It uses the integrated Kali
image and local synthetic HTTP fixtures on 127.0.0.1:8080 (allowed) and :9090
(explicitly excluded).

```bash
docker build -t zero-sandbox:latest -f docker/Dockerfile .
uv run pytest -m docker tests/e2e/test_native_egress.py -q
```

The test starts the Kali actor container with `--network none`, a read-only root
filesystem, all capabilities dropped, and `no-new-privileges`. The actor runs
as UID 10001. A **separate root-owned process** listens on container loopback
at 127.0.0.1:18080 and carries opaque TCP bytes over a dedicated
`docker exec -i` stdio channel. The host end connects each relayed stream only
to a host-owned HTTP proxy. This proxy reads the same exact-origin
`zero-scope` policy type as the frozen scope parser. Its fixture implementation
forwards `http://host.docker.internal:8080` to the local allowed server and
rejects every other target origin. A synthetic `CONNECT provider.test:443`
exception tunnels to a local PING/PONG provider stand-in.

```mermaid
flowchart LR
    A["Kali actor UID 10001<br/>network none"] --> L["127.0.0.1:18080<br/>root relay"]
    L -->|dedicated docker exec stdio| G["Host scope proxy"]
    G -->|allow| T["127.0.0.1:8080"]
    G -.->|deny| X["127.0.0.1:9090"]
    G -->|synthetic provider CONNECT| P["local provider fixture"]
```

On 2026-12-19, four Docker tests passed on Docker Desktop's LinuxKit 6.12.5
arm64 kernel with `zero-sandbox:latest` image
`sha256:47165edc5859277dae4be8eef689f18c72a7fd1fb7d50b18b63dbbaf5fa1aef0`.
Shell `curl` and Chromium reached :8080 through the proxy. The test attempted
direct navigation, HTTP redirects, page JavaScript, iframe loading, a Python
subprocess, raw proxy requests using alternate DNS/IP/IPv6 authorities, and
`CONNECT` tunnels to :9090. The proxy recorded denials and the excluded
fixture recorded **zero requests**. Direct IPv4/IPv6 and DNS route attempts
from UID 10001 also failed. A synthetic provider `CONNECT` tunnel exchanged
PING/PONG, demonstrating that the host can offer an explicit separate
destination while the actor lacks a default route.

Docker Desktop would not bind-mount a live host Unix socket into this Kali
container: a file bind failed with `operation not supported`, and a directory
bind exposed a socket that reset connections. The stdio relay avoids that
mount. It is for untrusted **egress bytes only**; command-review decisions
need a distinct channel and host parser. The current native runtime does not
start this relay or use this proxy.

This is a feasibility proof, not a production proxy. Its small HTTP parser and
synthetic provider tunnel have not been hardened for arbitrary HTTP/2, TLS,
DNS rebinding, payload smuggling, or provider authentication. Codex app-server
has not been tested through the relay with its real API, so API continuity is
unverified. Shell traffic can use the synthetic provider CONNECT exception
through the proxy; this test does not restrict that route to the Codex process.
Mandatory review and cancellation remain separate gates.

`--network none` also prevents raw-socket tools from reaching the **allowed**
fixture. Browser and proxy-aware HTTP tools work, but CLI tools that cannot use
an HTTP proxy would lose target access. Production must either provide a
separately proved packet-level policy for those tools or document and test the
reduced capability. The Docker test is enabled on Linux, but this result was
observed only on Docker Desktop/macOS; Linux host behavior remains to be run.
