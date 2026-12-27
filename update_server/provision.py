"""Local-only creation of a new installation's trust material. No listener or network calls."""
import argparse
import datetime as dt
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def write(path: Path, data: bytes):
    with path.open("xb") as file:
        file.write(data)


def private(path: Path, key):
    write(path, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))


def issue(root: Path, host: str, *, tls_only: bool = False):
    os.umask(0o077)
    for name in ("public", "admin-tls", "delivery-tls", "signing"):
        (root / name).mkdir(mode=0o700, parents=True, exist_ok=True)
    if not tls_only:
        signing = ed25519.Ed25519PrivateKey.generate()
        private(root / "signing/ed25519.pem", signing)
        write(root / "public/signing.pem", signing.public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    now = dt.datetime.now(dt.UTC)
    for role, address in (("admin", "127.0.0.1"), ("delivery", host)):
        try:
            san = x509.IPAddress(ipaddress.ip_address(address))
        except ValueError:
            san = x509.DNSName(address.encode("idna").decode("ascii"))
        # Separate, single-use, offline issuer for each listener. Never persist its private key.
        issuer = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"STools {role} local CA")])
        def cert(public, lifetime, subject=subject):
            return (x509.CertificateBuilder().issuer_name(subject).public_key(public)
                    .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
                    .not_valid_after(now + dt.timedelta(days=lifetime)))
        ca = (cert(issuer.public_key(), 400).subject_name(subject)
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()), critical=False)
              .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
              .sign(issuer, hashes.SHA256()))
        leaf = ec.generate_private_key(ec.SECP256R1())
        server = (cert(leaf.public_key(), 365)
                  .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"STools {role}")]))
                  .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                  .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
                  .add_extension(x509.SubjectAlternativeName([san]), critical=False)
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                  .sign(issuer, hashes.SHA256()))
        write(root / f"public/{role}-ca.pem", ca.public_bytes(ser.Encoding.PEM))
        write(root / f"{role}-tls/server.crt", server.public_bytes(ser.Encoding.PEM))
        private(root / f"{role}-tls/server.key", leaf)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", help="DNS name or IP used by STools clients")
    parser.add_argument("--tls-only", action="store_true")
    args = parser.parse_args()
    issue(Path("/state"), args.host, tls_only=args.tls_only)
