"""Ephemeral certificate authority for inspected target HTTPS proxy sessions.

Only the public CA certificate enters Kali. The private signing and leaf keys
stay in a host-private temporary directory and disappear with the gateway.
"""
from __future__ import annotations

import ipaddress
import os
import ssl
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from zero.orchestrator.frozen_scope import Origin


class TargetTLSAuthority:
    """Issue a short-lived server certificate for each pinned HTTPS origin."""

    def __init__(self, origins: tuple[Origin, ...]) -> None:
        if not origins or any(origin.scheme != "https" for origin in origins):
            raise ValueError("target TLS authority needs HTTPS origins")
        self._folder = tempfile.TemporaryDirectory(prefix="zero-native-target-ca-")
        self._contexts: dict[Origin, ssl.SSLContext] = {}
        try:
            now = datetime.now(UTC)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                    "Zero ephemeral target gateway")])
            ca_cert = (
                x509.CertificateBuilder()
                .subject_name(ca_name).issuer_name(ca_name)
                .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ), critical=True)
                .sign(ca_key, hashes.SHA256())
            )
            self.ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
            for index, origin in enumerate(origins):
                self._contexts[origin] = self._issue_context(
                    origin, index, ca_key, ca_cert, now,
                )
        except BaseException:
            self.close()
            raise

    def _issue_context(
        self, origin: Origin, index: int, ca_key: rsa.RSAPrivateKey,
        ca_cert: x509.Certificate, now: datetime,
    ) -> ssl.SSLContext:
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        try:
            address = ipaddress.ip_address(origin.host)
        except ValueError:
            subject_name = x509.DNSName(origin.host)
        else:
            subject_name = x509.IPAddress(address)
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, origin.host)]))
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([subject_name]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        folder = Path(self._folder.name)
        cert_path = folder / f"target-{index}.pem"
        key_path = folder / f"target-{index}.key"
        cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(leaf_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        context.load_cert_chain(cert_path, key_path)

        def require_matching_sni(_connection: ssl.SSLSocket, name: str | None,
                                 _context: ssl.SSLContext) -> int | None:
            # A CONNECT authority alone cannot authorize a TLS stream. A
            # different SNI could select an excluded vhost on the same IP.
            # Standard clients omit SNI for IP literals. The decrypted Host
            # check and pinned upstream IP SAN verification still apply.
            if name is None:
                try:
                    ipaddress.ip_address(origin.host)
                except ValueError:
                    return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
                return None
            if name.lower() != origin.host:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            return None

        context.set_servername_callback(require_matching_sni)
        return context

    def context(self, origin: Origin) -> ssl.SSLContext:
        return self._contexts[origin]

    def close(self) -> None:
        self._folder.cleanup()
