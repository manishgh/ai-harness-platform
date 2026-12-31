"""Ephemeral TLS/mTLS CA, server/client certs, RSA JWT keys, and AES-256 key generator
for the local/staging Docker Compose stack. NEVER use ephemeral dev keys in production.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

POSTGRES_UID = 70
POSTGRES_GID = 70
APP_UID = 10001
APP_GID = 10001


def _chown_if_root(path: Path, uid: int, gid: int) -> None:
    if hasattr(os, "geteuid") and hasattr(os, "chown") and os.geteuid() == 0:
        try:
            os.chown(path, uid, gid)
        except OSError:
            pass


def _write_file(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o644,
    owner: tuple[int, int] | None = None,
) -> None:
    path.write_bytes(data)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    if owner is not None:
        _chown_if_root(path, owner[0], owner[1])


def _make_ca(now: datetime) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AI Harness Local Dev CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _make_leaf(
    out_dir: Path,
    name: str,
    cn: str,
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    now: datetime,
    *,
    dns_names: list[str] | None = None,
    ips: list[str] | None = None,
    server: bool = True,
    key_owner: tuple[int, int] = (APP_UID, APP_GID),
) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
    )
    if server:
        sans: list[x509.GeneralName] = [x509.DNSName(d) for d in (dns_names or [cn])]
        for ip_str in ips or ["127.0.0.1"]:
            sans.append(x509.IPAddress(ipaddress.ip_address(ip_str)))
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )

    cert = builder.sign(ca_key, hashes.SHA256())
    _write_file(out_dir / f"{name}.crt", cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    _write_file(
        out_dir / f"{name}.key",
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        mode=0o600,
        owner=key_owner,
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--data-dir", type=Path, default=None)
    args = parser.parse_args()
    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.data_dir is not None:
        args.data_dir.mkdir(parents=True, exist_ok=True)
        _chown_if_root(args.data_dir, APP_UID, APP_GID)
    sentinel = out_dir / ".ready"
    if sentinel.exists():
        print("Bootstrap artifacts already exist; skipping regeneration.")
        return

    now = datetime.now(timezone.utc)
    ca_key, ca_cert = _make_ca(now)
    _write_file(out_dir / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM), mode=0o644)

    _make_leaf(
        out_dir,
        "pg-server",
        "postgres",
        ca_key,
        ca_cert,
        now,
        dns_names=["postgres", "localhost"],
        server=True,
        key_owner=(POSTGRES_UID, POSTGRES_GID),
    )
    _make_leaf(out_dir, "api-server", "api", ca_key, ca_cert, now, dns_names=["api", "localhost"], server=True)
    _make_leaf(
        out_dir,
        "policy-server",
        "boundary-policy",
        ca_key,
        ca_cert,
        now,
        dns_names=["boundary-policy", "localhost"],
        server=True,
    )
    _make_leaf(
        out_dir,
        "connector-server",
        "boundary-connector",
        ca_key,
        ca_cert,
        now,
        dns_names=["boundary-connector", "localhost"],
        server=True,
    )
    _make_leaf(out_dir, "api-client", "harness-api", ca_key, ca_cert, now, server=False)
    _make_leaf(out_dir, "worker-client", "harness-worker", ca_key, ca_cert, now, server=False)

    jwt_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write_file(
        out_dir / "jwt_private.pem",
        jwt_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        mode=0o600,
        owner=(APP_UID, APP_GID),
    )
    jwt_pub_pem = (
        jwt_key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )
    _write_file(
        out_dir / "jwks_map.json",
        json.dumps({"local-kid-1": jwt_pub_pem}).encode("utf-8"),
        mode=0o644,
    )
    _write_file(
        out_dir / "enc_key.b64",
        base64.b64encode(os.urandom(32)),
        mode=0o600,
        owner=(APP_UID, APP_GID),
    )
    _write_file(sentinel, b"ok\n", mode=0o644)
    print(f"Bootstrapped ephemeral TLS/mTLS certs and keys into {out_dir}")


if __name__ == "__main__":
    main()
