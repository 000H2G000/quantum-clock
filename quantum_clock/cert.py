"""Read a site's public certificate with one normal TLS connection."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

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


def details_from_der(der: bytes) -> dict:
    """Return key type, key size, issuer and expiry, as far as can be read."""
    info: dict = {"cert_key": "unknown", "cert_key_bits": None,
                  "cert_issuer": None, "cert_expires": None, "cert_days_left": None}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        for oid, name in _OIDS.items():
            if oid in der:
                info["cert_key"] = name
                break
        return info

    cert = x509.load_der_x509_certificate(der)
    try:
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            info["cert_key"], info["cert_key_bits"] = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            info["cert_key"], info["cert_key_bits"] = "ECDSA", key.curve.key_size
        elif isinstance(key, ed25519.Ed25519PublicKey):
            info["cert_key"], info["cert_key_bits"] = "Ed25519", 256
        else:
            info["cert_key"] = type(key).__name__
    except Exception:  # e.g. an algorithm this library can't load yet
        for oid, name in _OIDS.items():
            if oid in der:
                info["cert_key"] = name
                break

    orgs = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    cns = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    info["cert_issuer"] = (orgs or cns)[0].value if (orgs or cns) else None
    expires = cert.not_valid_after_utc
    info["cert_expires"] = expires.date().isoformat()
    info["cert_days_left"] = (expires - datetime.now(timezone.utc)).days
    return info


def certificate_details(host: str, port: int = 443, timeout: float = 8.0,
                        connect_host: str | None = None) -> dict:
    """Read the certificate. Validity is reported, not enforced."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((connect_host or host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        return {"cert_error": f"{type(exc).__name__}: {exc}"}
    return details_from_der(der) if der else {"cert_error": "no certificate"}
