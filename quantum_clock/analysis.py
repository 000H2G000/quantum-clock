"""Grades, hosting hints and fix steps, worked out from a scan result.

Nothing here contacts the network except an optional reverse-DNS lookup,
which asks the resolver for the name of an IP address, like `nslookup`.
"""

from __future__ import annotations

import ipaddress
import socket

# Cloudflare's published edge ranges (cloudflare.com/ips).
_CDN_RANGES = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    ],
}
_CDN_NETS = [(name, ipaddress.ip_network(n)) for name, nets in _CDN_RANGES.items() for n in nets]

# Reverse-DNS name endings of large global networks and clouds.
_PTR_SUFFIXES = {
    "akamaitechnologies.com": "Akamai",
    "akamaiedge.net": "Akamai",
    "cloudfront.net": "Amazon CloudFront",
    "amazonaws.com": "Amazon Web Services",
    "1e100.net": "Google",
    "googleusercontent.com": "Google Cloud",
    "fastly.net": "Fastly",
    "cloudapp.net": "Microsoft Azure",
    "azure.com": "Microsoft Azure",
    "msedge.net": "Microsoft",
    "ovh.net": "OVHcloud",
    "your-server.de": "Hetzner",
    "linode.com": "Akamai Linode",
    "vultrusercontent.com": "Vultr",
    "digitalocean.com": "DigitalOcean",
}

# Global CDNs that switch hybrid post-quantum key exchange on for customers.
CDN_PROVIDERS = {"Cloudflare", "Akamai", "Amazon CloudFront", "Fastly", "Google"}

GRADES = ("A", "B", "C", "F")


def hosting_hint(ip: str | None, ptr_lookup: bool = True) -> dict:
    """Guess who runs the server: a global CDN or cloud, or someone else."""
    if not ip:
        return {"hosting": "unknown", "hosting_provider": None}
    addr = ipaddress.ip_address(ip)
    for name, net in _CDN_NETS:
        if addr.version == net.version and addr in net:
            return {"hosting": "global_cdn", "hosting_provider": name}
    if addr.is_private or addr.is_loopback:
        return {"hosting": "local", "hosting_provider": None}
    if ptr_lookup:
        try:
            ptr = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
        except OSError:
            ptr = ""
        for suffix, name in _PTR_SUFFIXES.items():
            if ptr == suffix or ptr.endswith("." + suffix):
                kind = "global_cdn" if name in CDN_PROVIDERS else "global_cloud"
                return {"hosting": kind, "hosting_provider": name}
    return {"hosting": "self_or_local", "hosting_provider": None}


def grade(row: dict) -> str:
    """A: post-quantum key exchange. B: TLS 1.3, classical only.
    C: TLS 1.2 or older, so post-quantum is impossible. F: no answer."""
    if row.get("error") or not row.get("tls_version"):
        return "F"
    if row.get("post_quantum"):
        return "A"
    if row.get("tls_version") == "TLS 1.3":
        return "B"
    return "C"


def issues(row: dict) -> list[str]:
    """Short issue codes, translated in i18n.py."""
    out = []
    g = grade(row)
    if g == "F":
        return ["no_answer"]
    if g in ("B", "C"):
        out.append("hndl_exposed")
    if g == "C":
        out.append("no_tls13")
    if row.get("cert_key") == "RSA" and (row.get("cert_key_bits") or 0) < 2048:
        out.append("weak_rsa")
    days = row.get("cert_days_left")
    if days is not None and days < 0:
        out.append("cert_expired")
    elif days is not None and days < 21:
        out.append("cert_expiring")
    if row.get("cert_key") and row.get("cert_key") not in ("unknown",) and not row["cert_key"].startswith("ML-DSA"):
        out.append("classical_cert")
    return out


def fixes(row: dict) -> list[str]:
    """Fix codes, ordered by what to do first. Translated in i18n.py."""
    g = grade(row)
    if g == "A":
        return []
    if g == "F":
        return ["check_reachable"]
    out = []
    if g == "C":
        out.append("enable_tls13")
    out += ["upgrade_openssl", "nginx_groups", "apache_groups"]
    if row.get("hosting") == "global_cdn":
        out.insert(0, "cdn_setting")
    return out


def enrich(row: dict, ptr_lookup: bool = True) -> dict:
    """Add grade, hosting, issues and fixes to a scan row, in place."""
    if "hosting" not in row:
        row.update(hosting_hint(row.get("ip"), ptr_lookup=ptr_lookup))
    row["grade"] = grade(row)
    row["issues"] = issues(row)
    row["fixes"] = fixes(row)
    return row
