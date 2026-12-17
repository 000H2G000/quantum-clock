# Measurement and disclosure policy

Quantum Clock measures public websites the same way a visitor's browser meets them. These rules apply to every scan.

## What a check does
- Opens one TCP connection to port 443 of a public website.
- Sends one standard TLS ClientHello, the greeting every browser sends.
- Reads the server's first reply to learn the TLS version and which key exchange it picked.
- Optionally opens one more normal TLS connection to read the public certificate.
- Closes the connection. No pages are requested, no logins are tried, nothing is guessed or fuzzed.

## Limits
- Only websites that anyone can open in a browser. No internal systems, no other ports, no IP ranges.
- One site at a time, at least one second apart (three by default).
- No attempt to get around blocks. If a site refuses, the result is recorded as "no answer".

## Disclosure
- Before anything is published, each institution gets its own result privately, with time to respond.
- Public reports show sector totals by default. Site-by-site results are published only after private notice.
- Any site owner can ask to be removed from future scans.
