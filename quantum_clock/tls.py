"""Build a single TLS ClientHello and read the server's first reply.

The checker never completes a handshake and never sends application data.
It sends the same kind of greeting a modern browser sends, offering a
hybrid post-quantum key share (X25519MLKEM768) next to a classical one
(X25519), reads which one the server picks, and closes the connection.
"""

from __future__ import annotations

import os
import secrets
import socket
import struct
from dataclasses import dataclass, field

# Named groups (IANA TLS Supported Groups registry).
GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x6399}

X25519MLKEM768 = 0x11EC
X25519 = 0x001D

VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}

# RFC 8446 section 4.1.3: a HelloRetryRequest is a ServerHello with this random.
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

ALERTS = {
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}

MLKEM_Q = 3329


@dataclass
class HandshakeResult:
    host: str
    port: int = 443
    tls_version: str | None = None
    group: str | None = None
    group_id: int | None = None
    post_quantum: bool = False
    hello_retry: bool = False
    cipher_suite: int | None = None
    ip: str | None = None
    error: str | None = None
    notes: list[str] = field(default_factory=list)


def mlkem768_dummy_encapsulation_key() -> bytes:
    """Return a well-formed ML-KEM-768 encapsulation key (FIPS 203).

    It is three polynomials of 256 coefficients, each below q = 3329,
    packed 12 bits each, followed by a 32-byte seed. Nobody holds the
    matching secret key, which is fine: the checker only needs the server
    to accept the key share and say which group it chose.
    """
    out = bytearray()
    for _ in range(3 * 256 // 2):
        a = secrets.randbelow(MLKEM_Q)
        b = secrets.randbelow(MLKEM_Q)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    out += os.urandom(32)
    assert len(out) == 1184
    return bytes(out)


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _vec16(body)


def build_client_hello(server_name: str, offer_pq: bool = True) -> bytes:
    """Return a full TLS record holding one ClientHello."""
    cipher_suites = [
        0x1301, 0x1302, 0x1303,  # TLS 1.3
        0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,  # ECDHE AEAD
        0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,  # older fallbacks
    ]
    groups = ([X25519MLKEM768] if offer_pq else []) + [X25519, 0x0017, 0x0018]
    sig_algs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
                0x0401, 0x0501, 0x0601, 0x0807]

    shares = b""
    if offer_pq:
        hybrid = mlkem768_dummy_encapsulation_key() + os.urandom(32)
        shares += _u16(X25519MLKEM768) + _vec16(hybrid)
    shares += _u16(X25519) + _vec16(os.urandom(32))

    name = server_name.encode("idna")
    sni = _vec16(b"\x00" + _vec16(name))

    exts = b"".join([
        _ext(0x0000, sni),
        _ext(0x0017, b""),                       # extended_master_secret
        _ext(0xFF01, b"\x00"),                   # renegotiation_info
        _ext(0x000A, _vec16(b"".join(_u16(g) for g in groups))),
        _ext(0x000B, b"\x01\x00"),               # ec_point_formats
        _ext(0x0010, _vec16(b"\x02h2\x08http/1.1")),  # ALPN
        _ext(0x000D, _vec16(b"".join(_u16(s) for s in sig_algs))),
        _ext(0x002B, b"\x04\x03\x04\x03\x03"),   # supported_versions 1.3, 1.2
        _ext(0x002D, b"\x01\x01"),               # psk_key_exchange_modes
        _ext(0x0033, _vec16(shares)),            # key_share
    ])

    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20" + os.urandom(32)
        + _vec16(b"".join(_u16(c) for c in cipher_suites))
        + b"\x01\x00"
        + _vec16(exts)
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + _vec16(handshake)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _read_first_handshake_message(sock: socket.socket) -> tuple[str, bytes]:
    """Return ("alert", body) or ("handshake", server_hello_message)."""
    buf = b""
    while True:
        header = _recv_exact(sock, 5)
        ctype, _version, length = header[0], header[1:3], struct.unpack(">H", header[3:5])[0]
        if length > 1 << 15:
            raise ValueError("record too long")
        payload = _recv_exact(sock, length)
        if ctype == 0x15:
            return "alert", payload
        if ctype != 0x16:
            raise ValueError(f"unexpected record type {ctype}")
        buf += payload
        if len(buf) >= 4:
            msg_len = int.from_bytes(buf[1:4], "big")
            if len(buf) >= 4 + msg_len:
                return "handshake", buf[: 4 + msg_len]


def parse_server_hello(msg: bytes, result: HandshakeResult) -> None:
    if msg[0] != 0x02:
        raise ValueError(f"expected ServerHello, got handshake type {msg[0]}")
    p = 4
    legacy_version = struct.unpack(">H", msg[p:p + 2])[0]; p += 2
    random = msg[p:p + 32]; p += 32
    sid_len = msg[p]; p += 1 + sid_len
    result.cipher_suite = struct.unpack(">H", msg[p:p + 2])[0]; p += 2
    p += 1  # compression method
    result.hello_retry = random == HRR_RANDOM

    version = legacy_version
    group = None
    if p + 2 <= len(msg):
        ext_total = struct.unpack(">H", msg[p:p + 2])[0]; p += 2
        end = p + ext_total
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", msg[p:p + 4]); p += 4
            edata = msg[p:p + elen]; p += elen
            if etype == 0x002B and elen == 2:
                version = struct.unpack(">H", edata)[0]
            elif etype == 0x0033 and elen >= 2:
                group = struct.unpack(">H", edata[:2])[0]

    result.tls_version = VERSIONS.get(version, hex(version))
    if version == 0x0304 and group is not None:
        result.group_id = group
        result.group = GROUPS.get(group, hex(group))
        result.post_quantum = group in PQ_GROUPS
        if result.hello_retry:
            result.notes.append("server asked to retry with this group")
    elif version != 0x0304:
        result.notes.append("TLS 1.3 not negotiated, so no post-quantum key exchange")


def check_host(host: str, port: int = 443, timeout: float = 8.0,
               connect_host: str | None = None) -> HandshakeResult:
    """Send one ClientHello to host and report the key exchange it picks.

    connect_host lets tests connect to 127.0.0.1 while sending another SNI.
    """
    result = HandshakeResult(host=host, port=port)
    try:
        with socket.create_connection((connect_host or host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            result.ip = sock.getpeername()[0]
            sock.sendall(build_client_hello(host))
            kind, data = _read_first_handshake_message(sock)
            if kind == "alert":
                desc = data[1] if len(data) > 1 else -1
                result.error = f"alert: {ALERTS.get(desc, desc)}"
            else:
                parse_server_hello(data, result)
    except (OSError, ValueError, ConnectionError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    return result
