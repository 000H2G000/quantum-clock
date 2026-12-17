"""The logic behind the website's live check, kept apart from any web framework.

Safety limits:
- only a hostname is accepted: no IP addresses, ports or paths;
- every address the name resolves to must be public, so the check can't be
  pointed at internal networks or cloud metadata services;
- the connection goes to the address that was checked, so DNS can't be
  switched between the check and the connection;
- only port 443, one greeting and one certificate read, short timeouts;
- nothing is stored.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from collections import defaultdict, deque
from typing import Callable
from urllib.parse import urlsplit

from .analysis import enrich
from .cert import certificate_details
from .i18n import LANGS, SNIPPETS, t
from .tls import check_host

TIMEOUT = 5.0
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class CheckRefused(ValueError):
    """The input can't be checked. `code` is a stable reason for the page."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def normalize_host(text: str) -> str:
    """Turn what a person typed ('https://www.x.tn/page') into 'www.x.tn'."""
    text = (text or "").strip().lower()
    if not text:
        raise CheckRefused("empty")
    if "://" not in text:
        text = "https://" + text
    parts = urlsplit(text)
    if parts.username or parts.password:
        raise CheckRefused("invalid")
    if parts.port not in (None, 443):
        raise CheckRefused("port")
    host = (parts.hostname or "").rstrip(".")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise CheckRefused("ip_address")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise CheckRefused("invalid") from exc
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels) or labels[-1].isdigit():
        raise CheckRefused("invalid")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        raise CheckRefused("not_public")
    return host


def resolve_public(host: str, resolver: Callable[[str], list[str]] | None = None,
                   allow_private: bool = False) -> str:
    """Resolve host and return one public address to connect to."""
    def default(h: str) -> list[str]:
        infos = socket.getaddrinfo(h, 443, type=socket.SOCK_STREAM)
        return [i[4][0] for i in infos]

    try:
        addrs = (resolver or default)(host)
    except OSError as exc:
        raise CheckRefused("no_dns") from exc
    if not addrs:
        raise CheckRefused("no_dns")
    if not allow_private:
        for a in addrs:
            if not ipaddress.ip_address(a.split("%")[0]).is_global:
                raise CheckRefused("not_public")
    v4 = [a for a in addrs if ":" not in a]
    return (v4 or addrs)[0]


def check_public(text: str, lang: str = "en", resolver=None, allow_private: bool = False,
                 port: int = 443) -> dict:
    """Run one live check and return a result ready for the page."""
    lang = lang if lang in LANGS else "en"
    host = normalize_host(text)
    ip = resolve_public(host, resolver, allow_private)
    res = check_host(host, port, timeout=TIMEOUT, connect_host=ip)
    row = {
        "host": host, "tls_version": res.tls_version, "group": res.group,
        "post_quantum": res.post_quantum, "error": res.error, "ip": ip,
    }
    if res.error is None:
        row.update(certificate_details(host, port, timeout=TIMEOUT, connect_host=ip))
    enrich(row, ptr_lookup=False)
    return {
        "host": host,
        "grade": row["grade"],
        "meaning": t(lang, "grade_" + row["grade"]),
        "tls_version": row.get("tls_version"),
        "key_exchange": row.get("group"),
        "post_quantum": bool(row.get("post_quantum")),
        "certificate": {
            "key": row.get("cert_key"), "bits": row.get("cert_key_bits"),
            "issuer": row.get("cert_issuer"), "expires": row.get("cert_expires"),
        },
        "hosting": {"kind": row.get("hosting"), "label": t(lang, "host_" + row.get("hosting", "unknown")),
                    "provider": row.get("hosting_provider")},
        "issues": [{"code": i, "text": t(lang, "issue_" + i)} for i in row["issues"]],
        "fixes": [{"code": f, "text": t(lang, "fix_" + f), "snippet": SNIPPETS.get(f)} for f in row["fixes"]],
        "checked_at": int(time.time()),
    }


class RateLimiter:
    """Best-effort limit per client address, per running instance."""

    def __init__(self, limit: int = 10, window: float = 60.0):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True
