# Raw-socket egress feasibility (disabled candidate)

`tests/feasibility/test_native_raw_egress.py` probes a separate network lane for
Kali tools that do not speak the native HTTP proxy. It makes no model calls or
requests to a real target. Build and run it with:

```bash
docker build -t zero-raw-egress-probe:candidate -f tests/feasibility/Dockerfile.native_raw_egress .
uv run pytest tests/feasibility/test_native_raw_egress.py -q
```

The test starts a trusted firewall sidecar on Docker's bridge network with
`CAP_NET_ADMIN`. It resolves `host.docker.internal` **before** installing
netfilter rules. IPv4 and IPv6 `OUTPUT` default to `DROP`; the sole nonlocal
allow rule is TCP to the resolved IPv4 address on port 8080. Only after both
firewall policies are installed does the Kali actor join that network
namespace. The actor runs as UID 10001 with all capabilities dropped, a
read-only filesystem, and `no-new-privileges`. It has a separate PID namespace
and no Docker socket. Its attempt to change the IPv4 policy is denied. The
actor image contains `iptables` solely so the test can verify that denial.

On Docker Desktop for macOS arm64, using `zero-sandbox:latest` image
`sha256:88a11812d462637778d72bb294b6144fa3cc81ab423b3619cfa6163778817188`
and disposable probe image
`sha256:9810eb0a8183c8a28d827e64e494b1e4ebeff31331fc53925f6b5ae12fdb3360`,
the no-token Docker test passed. Python TCP and `nmap -sT` reached local
`host.docker.internal:8080`; nmap reported 8080 open and 9090 filtered. The
excluded `:9090` HTTP fixture and a synthetic UDP DNS fixture at `:10053`
received zero requests. Attempts to a reserved external IPv4 address, a
reserved external DNS address, an IPv4-mapped IPv6 address on excluded port
9090, and an external IPv6 address failed. An IPv6 loopback HTTP listener was
reachable before firewall installation and unreachable to the actor afterward,
which checks the IPv6 drop policy without depending on an external IPv6 route.

This does **not** enforce the current frozen exact-origin scope. A raw Python
request with `Host: excluded.test` reached the permitted IP on port 8080; a
packet filter sees the same destination for both virtual hosts. TLS SNI and
arbitrary protocol payloads have the same limitation. Blocking DNS also means
unmodified raw-socket tools cannot resolve the allowed hostname. On this
Docker Desktop version, Docker rejected `--add-host` together with
`--network container:<sidecar>`, so that mechanism cannot add a pinned actor
hosts entry. The test deliberately targets the resolved numeric IP. The proof
only covers TCP connect scans (`nmap -sT`); it grants no `NET_RAW` capability
for SYN scans or packet sockets. It has not been run on Linux and does not
include the provider or review control channels.

The production native supervisor stays on `--network none` with the scoped
host gateway. This sidecar lane is disabled. A future raw lane would need an
explicit endpoint-level scope meaning that authorizes every virtual host on an
IP:port, or another independently proved way to enforce exact hosts over raw
connections. The current IP-literal origin entries do not silently acquire
that broader meaning.
