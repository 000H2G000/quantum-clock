"""Read the public key type of a site's certificate with a normal TLS connection."""

from __future__ import annotations

import socket
import ssl

# DER-encoded OIDs of public key algorithms, used if `cryptography` is missing.
_OIDS = {
    bytes.fromhex("06092a864886f70d010101"): "RSA",
    bytes.fromhex("06072a8648ce3d0201"): "ECDSA",
    bytes.fromhex("06032b6570"): "Ed25519",
    bytes.fromhex("0609608648016503040311"): "ML-DSA-44",
    bytes.fromhex("0609608648016503040312"): "ML-DSA-65",
    bytes.fromhex("0609608648016503040313"): "ML-DSA-87",
}
QUANTUM_SAFE_KEYS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}


def key_type_from_der(der: bytes) -> str:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

        key = x509.load_der_x509_certificate(der).public_key()
        if isinstance(key, rsa.RSAPublicKey):
            return f"RSA-{key.key_size}"
        if isinstance(key, ec.EllipticCurvePublicKey):
            return f"ECDSA-{key.curve.name}"
        if isinstance(key, ed25519.Ed25519PublicKey):
            return "Ed25519"
        return type(key).__name__
    except Exception:
        for oid, name in _OIDS.items():
            if oid in der:
                return name
        return "unknown"


def certificate_key_type(host: str, port: int = 443, timeout: float = 8.0,
                         connect_host: str | None = None,
                         verify: bool = False) -> tuple[str | None, str | None]:
    """Return (key_type, error). Certificate validity is not judged here."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((connect_host or host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        return (key_type_from_der(der) if der else None), None
    except (OSError, ssl.SSLError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
