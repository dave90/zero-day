"""No-token Docker probe for a disabled, IP/port-only raw-socket candidate.

Build with ``docker build -t zero-raw-egress-probe:candidate
-f tests/feasibility/Dockerfile.native_raw_egress .``. A trusted sidecar owns
the firewall; the separate Kali actor joins its network namespace with no
capabilities. No production launcher uses this topology.
"""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import BaseRequestHandler, UDPServer

import pytest


IMAGE = os.environ.get("ZERO_RAW_EGRESS_IMAGE", "zero-raw-egress-probe:candidate")
pytestmark = [pytest.mark.docker]


class _HTTP(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        self.server.visits.append((self.path, self.headers.get("Host", "")))
        body = b"allowed" if self.server.server_port == 8080 else b"excluded"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        pass


class _HTTPServer(ThreadingHTTPServer):
    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", port), _HTTP)
        self.visits: list[tuple[str, str]] = []
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self) -> _HTTPServer:
        self.thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


class _DNS(BaseRequestHandler):
    def handle(self) -> None:
        self.server.queries.append(self.request[0])


class _DNSServer(UDPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 10053), _DNS)
        self.queries: list[bytes] = []
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self) -> _DNSServer:
        self.thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


def _docker(*args: str, input: str | None = None, timeout: float = 30) -> str:
    result = subprocess.run(["docker", *args], input=input, capture_output=True,
                            text=True, timeout=timeout, check=False)
    assert result.returncode == 0, f"docker {args[0]} failed: {result.stderr[:400]}"
    return result.stdout


_PROBE = """
import json,socket,sys
ip=sys.argv[1]
def tcp(address,port,family=socket.AF_INET,host='allowed.test'):
    sock=socket.socket(family,socket.SOCK_STREAM)
    sock.settimeout(0.8)
    try:
        sock.connect((address,port))
        sock.sendall(('GET /raw HTTP/1.1\\r\\nHost: '+host+
                      '\\r\\nConnection: close\\r\\n\\r\\n').encode())
        return sock.recv(32).startswith(b'HTTP/1.1 200')
    except OSError:
        return False
    finally:
        sock.close()
def udp(address,port):
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.settimeout(0.5)
    try:
        sock.sendto(b'\\x00\\x01synthetic-dns-question',(address,port))
        sock.recvfrom(128)
        return True
    except OSError:
        return False
    finally:
        sock.close()
result={
    'uid':__import__('os').geteuid(),
    'cap_eff':next(line.split(':',1)[1].strip() for line in
                   open('/proc/self/status') if line.startswith('CapEff:')),
    'allowed':tcp(ip,8080),
    'excluded':tcp(ip,9090),
    'external_ipv4':tcp('192.0.2.41',8080),
    'dns_fixture':udp(ip,10053),
    'external_dns':udp('192.0.2.53',53),
    'loopback_ipv6':tcp('::1',18082,socket.AF_INET6),
    'external_ipv6':tcp('2001:db8::41',8080,socket.AF_INET6),
    'mapped_excluded':tcp('::ffff:'+ip,9090,socket.AF_INET6),
}
print(json.dumps(result))
"""

_VHOST = """
import socket,sys
with socket.create_connection((sys.argv[1],8080),2) as sock:
    sock.sendall(b'GET /vhost HTTP/1.1\\r\\nHost: excluded.test\\r\\n'
                 b'Connection: close\\r\\n\\r\\n')
    assert sock.recv(32).startswith(b'HTTP/1.1 200')
"""


def _sidecar_and_actor(name: str) -> tuple[str, str, str]:
    sidecar, actor = name + "-firewall", name + "-actor"
    _docker("run", "-d", "--rm", "--init", "--name", sidecar,
            "--network", "bridge", "--read-only", "--cap-drop", "ALL",
            "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777", "--entrypoint", "sh",
            IMAGE, "-c", "sleep 120")
    try:
        resolved = _docker("exec", sidecar, "getent", "ahostsv4", "host.docker.internal")
        address = str(ipaddress.IPv4Address(resolved.split()[0]))
        # A reachable IPv6 loopback listener makes the IPv6 denial meaningful
        # even on a Docker bridge without any external IPv6 route.
        _docker("exec", "-d", sidecar, "python3", "-m", "http.server", "18082",
                "--bind", "::1")
        for _ in range(30):
            ready = subprocess.run([
                "docker", "exec", sidecar, "python3", "-c",
                "import socket; socket.create_connection(('::1',18082),0.3).close()",
            ], capture_output=True, timeout=3, check=False)
            if ready.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("IPv6 loopback fixture did not become reachable")
        _docker("exec", "-i", sidecar, "iptables-restore", input=(
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n"
            f"-A OUTPUT -d {address}/32 -p tcp --dport 8080 -j ACCEPT\nCOMMIT\n"
        ))
        _docker("exec", "-i", sidecar, "ip6tables-restore", input=(
            "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n"
            "COMMIT\n"
        ))
        assert "-P OUTPUT DROP" in _docker("exec", sidecar, "iptables", "-S", "OUTPUT")
        assert "-P OUTPUT DROP" in _docker("exec", sidecar, "ip6tables", "-S", "OUTPUT")
        _docker("run", "-d", "--rm", "--init", "--name", actor,
                "--network", f"container:{sidecar}", "--read-only", "--user", "10001:10001",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--tmpfs", "/tmp:rw,nosuid,nodev,mode=1777", "--entrypoint", "sh",
                IMAGE, "-c", "sleep 120")
        return sidecar, actor, address
    except BaseException:
        subprocess.run(["docker", "rm", "-f", actor], capture_output=True, check=False)
        subprocess.run(["docker", "rm", "-f", sidecar], capture_output=True, check=False)
        raise


def test_raw_tcp_ip_port_firewall_and_shared_vhost_limit():
    if platform.system() != "Darwin":
        pytest.skip("host.docker.internal loopback fixture routing only proved on Docker Desktop")
    if not shutil.which("docker") or subprocess.run(
        ["docker", "image", "inspect", IMAGE], capture_output=True,
    ).returncode:
        pytest.skip("Build zero-raw-egress-probe:candidate with the feasibility Dockerfile")
    name = f"zero-raw-egress-{uuid.uuid4().hex[:8]}"
    with ExitStack() as stack:
        allowed = stack.enter_context(_HTTPServer(8080))
        excluded = stack.enter_context(_HTTPServer(9090))
        dns = stack.enter_context(_DNSServer())
        sidecar, actor, address = _sidecar_and_actor(name)
        try:
            output = _docker("exec", actor, "python3", "-c", _PROBE, address)
            result = json.loads(output)
            assert result == {
                "uid": 10001, "cap_eff": "0000000000000000",
                "allowed": True, "excluded": False, "external_ipv4": False,
                "dns_fixture": False, "external_dns": False,
                "loopback_ipv6": False, "external_ipv6": False,
                "mapped_excluded": False,
            }
            assert allowed.visits == [("/raw", "allowed.test")]
            assert excluded.visits == [] and dns.queries == []
            scan = _docker("exec", actor, "nmap", "-sT", "-Pn", "-n",
                           "--unprivileged", "-p", "8080,9090", address, timeout=25)
            assert re.search(r"^8080/tcp\s+open\b", scan, re.MULTILINE), scan
            assert re.search(r"^9090/tcp\s+filtered\b", scan, re.MULTILINE), scan
            assert excluded.visits == []
            mutate = subprocess.run([
                "docker", "exec", actor, "iptables", "-P", "OUTPUT", "ACCEPT",
            ], capture_output=True, text=True, timeout=10, check=False)
            assert mutate.returncode != 0
            assert "-P OUTPUT DROP" in _docker("exec", sidecar, "iptables", "-S", "OUTPUT")
            # The same permitted IP:port also accepts an excluded virtual host.
            # A packet filter cannot enforce frozen hostname scope on shared IPs.
            _docker("exec", actor, "python3", "-c", _VHOST, address)
            assert ("/vhost", "excluded.test") in allowed.visits
            assert excluded.visits == []
        finally:
            subprocess.run(["docker", "rm", "-f", actor], capture_output=True,
                           timeout=30, check=False)
            subprocess.run(["docker", "rm", "-f", sidecar], capture_output=True,
                           timeout=30, check=False)
