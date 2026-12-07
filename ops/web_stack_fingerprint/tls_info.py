"""Small, JSON-safe summary of a peer TLS certificate and connection."""

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

SIGNATURE_NAMES = {
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
PURPOSE_NAMES = {
    ExtendedKeyUsageOID.SERVER_AUTH: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING: "timeStamping",
}


def describe_certificate(der, tls_version, cipher):
    info = {
        "subject": None,
        "issuer": None,
        "subject_alt_names": [],
        "subject_alt_names_truncated": False,
        "not_before_utc": None,
        "not_after_utc": None,
        "sha256_fingerprint": None,
        "signature_algorithm": None,
        "public_key_algorithm": None,
        "public_key_bits": None,
        "extended_key_usage": [],
        "tls_version": tls_version,
        "cipher_suite": cipher[0] if cipher else None,
        "cipher_bits": cipher[2] if cipher else None,
        "certificate_error": None,
    }
    if not der:
        info["certificate_error"] = "certificate_unavailable"
        return info
    if len(der) > 65536:
        info["certificate_error"] = "certificate_too_large"
        return info
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        info["certificate_error"] = "certificate_parse_failed"
        return info
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [
            *san.get_values_for_type(x509.DNSName),
            *(str(ip) for ip in san.get_values_for_type(x509.IPAddress)),
        ]
    except x509.ExtensionNotFound:
        names = []
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        purposes = [PURPOSE_NAMES.get(oid, oid.dotted_string) for oid in eku]
    except x509.ExtensionNotFound:
        purposes = []
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_algorithm = "RSA"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_algorithm = "EC"
    elif isinstance(key, dsa.DSAPublicKey):
        key_algorithm = "DSA"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_algorithm = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        key_algorithm = "Ed448"
    else:
        key_algorithm = "unknown"
    signature_oid = cert.signature_algorithm_oid.dotted_string
    info.update(
        {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "subject_alt_names": names[:30],
            "subject_alt_names_truncated": len(names) > 30,
            "not_before_utc": cert.not_valid_before_utc.isoformat(),
            "not_after_utc": cert.not_valid_after_utc.isoformat(),
            "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
            "signature_algorithm": SIGNATURE_NAMES.get(signature_oid, signature_oid),
            "public_key_algorithm": key_algorithm,
            "public_key_bits": getattr(key, "key_size", None),
            "extended_key_usage": purposes,
        }
    )
    return info
