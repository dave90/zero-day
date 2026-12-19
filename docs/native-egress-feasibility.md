# Networkless native egress feasibility

This record includes early candidate-image experiments. The integrated native
supervisor now uses the relay and inspected TLS gateway for both target and
Codex provider traffic; see [native runtime progress](native-runtime-progress.md)
for the current image and verification results.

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
need a distinct channel and host parser. The first feasibility probe did not
start a production session; the integrated native supervisor now does.

## Reusable candidate modules

`zero.container.native_egress.ScopeGateway` now accepts a verified frozen
`pentest.md` snapshot, a pinned literal-IP route for each non-excluded allowed
origin, and separate inspected HTTPS provider routes. It rejects route
overlap and scope-snapshot edits. `DockerExecEgressRelay` starts a root-owned
`zero.container.egress_relay` process through `docker exec -i`; the untrusted
actor keeps UID 10001 and `--network none`. Stdio frames carry opaque egress
bytes only. Closing the gateway shuts down active CONNECT tunnels, and both
relay ends remove closed stream sockets. Before starting, the host relay
inspects Docker state and refuses a container with another network mode, a
writable root, retained capabilities, privilege, or missing
`no-new-privileges`.
The gateway also refuses an upstream CONNECT that finishes dialing after
shutdown begins; a paused-registration regression checks that no `200 CONNECT`
or tunneled bytes appear after `close()` returns.

The candidate image `zero-native-egress-runtime:candidate`
(`sha256:6dd7ceabde2b966447b8800fc8c248d1714afca3507a15f9e1b03dd97dba0c9a`,
linux/arm64) passed `tests/e2e/test_native_egress_runtime.py`: real curl and
Playwright MCP traffic reached the allowed :8080 fixture; redirects,
JavaScript, iframe, and direct navigation left the excluded :9090 fixture at
zero requests. A focused unit probe sent CONNECT headers and payload in one
write, received the payload upstream, then verified that gateway shutdown
closed the tunnel.

One harmless Codex app-server text turn also completed through the gateway in
`tests/feasibility/test_codex_egress_gateway_live.py`. It used a disposable copy
of the existing Codex login, an actor container with `--network none`, and
explicit `chatgpt.com:443` / `api.openai.com:443` provider routes. It invoked no
native tool and contacted no target. This demonstrates normal API continuity
for that one authenticated Codex version and image on this host.

Target HTTP forwards GET, HEAD, POST, PUT,
PATCH, DELETE, and OPTIONS to a pinned IP after classifying each absolute URL
against the frozen exact-origin policy. Caller end-to-end headers, including
Cookie and Authorization, pass through; the URL supplies Host, and hop-by-hop
and proxy headers are removed. Request bodies are capped at 1 MiB with a
10-second total read deadline, and responses at 8 MiB. The Docker fixture
confirms an authenticated POST and POST redirect to excluded :9090, with zero
requests at that fixture. Target routes still need explicit pinned IPs.
Chunked requests and `Expect: 100-continue` are refused. The gateway negotiates
HTTP/1.1 for inspected TLS and does not implement arbitrary HTTP/2 or slow
request-header protection. Target and Codex provider CONNECT now terminate at a
host-owned temporary CA: CONNECT authority, TLS SNI, decrypted Host, and
upstream certificate are checked before forwarding to a pinned IP. Production
provider DNS is resolved once at startup and refuses non-public answers.
Gateway `close()` shuts down registered HTTP client and upstream sockets. A
late dial cannot send a request after shutdown; registration finishes under a
lock, then a potentially blocked write runs outside it so close can interrupt
the socket. A remote server may continue processing a request already sent
before shutdown, even after these local sockets close.
The host frame reader serializes per-stream writes, so a stalled stream can
delay others for up to its socket timeout. Shell traffic can use provider
CONNECT exceptions; the gateway does not restrict them to the Codex process.
Mandatory review and cancellation remain separate gates. The explicit native
CLI and Studio routes now start these modules.

## Path-scoped targets

Version 2 of the frozen `zero-scope` block represents slash-terminated path
prefixes on exact origins:

```json
{"version":2,"allow":[{"origin":"https://example.test:443","path_prefix":"/instance-id/"}],"exclude":[]}
```

The gateway checks each visible absolute HTTP request against this prefix,
including requests made after a redirect. It rejects paths whose interpretation
could change after forwarding: percent escapes, dot segments, repeated slashes,
backslashes, semicolons, non-ASCII characters, and URL fragments. For these
rules it forwards the canonical policy authority as `Host` even if the client
uses a different spelling. An HTTP fixture test confirms that a sibling
instance, an encoded traversal, and a redirect follow-up cause no out-of-scope
upstream request.

The candidate inspected **HTTPS** lane terminates target CONNECT with an
ephemeral CA whose private key remains host-side. Native Kali curl and Chromium
trust only its public certificate. The gateway rejects a mismatched SNI, Host,
CONNECT authority, or decrypted path, dials only the pinned literal IP, and
verifies the upstream certificate for the allowed hostname. Local no-model
Docker tests showed curl and Chromium reaching the allowed HTTPS instance path,
while a sibling path,
excluded private path, and another virtual host caused zero upstream requests.
A redirect to the excluded virtual host was denied. An IP-literal HTTPS scope
also passed with a standard client that omitted SNI; the gateway still checked
the decrypted Host and the upstream IP SAN. The supervisor staged the CA bundle
and browser NSS trust in a real Kali container before a successful curl request.
A benign real Codex text turn completed with an HTTPS target route configured,
showing that the CA bundle did not disrupt that provider connection. A read-only
direct HTTPS GET to the exact supplied Gruyere instance returned 200; a
different instance path returned 403.

An earlier HTTP alias validation changed the browser origin and was therefore
limited evidence for the original HTTPS site. More release evidence is still
needed for JavaScript and iframe requests, malformed HTTP framing, concurrent
shutdown, direct-network bypass attempts, and full Codex action review on the
new HTTPS route. Targets with an untrusted upstream certificate fail TLS
verification; there is no operator-supplied CA configuration yet.

`--network none` also prevents raw-socket tools from reaching the **allowed**
fixture. Browser and proxy-aware HTTP tools work, but CLI tools that cannot use
an HTTP proxy would lose target access. Production must either provide a
separately proved packet-level policy for those tools or document and test the
reduced capability. The Docker test is enabled on Linux, but this result was
observed only on Docker Desktop/macOS; Linux host behavior remains to be run.
