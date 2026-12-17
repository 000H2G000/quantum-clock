# Measurement and disclosure policy

Quantum Clock measures public websites the same way a visitor's browser meets them. These rules apply to every scan.

## What a check does
- Opens one TCP connection to port 443 of a public website.
- Sends one standard TLS ClientHello, the greeting every browser sends.
- Reads the server's first reply to learn the TLS version and which key exchange it picked.
- Optionally opens one more normal TLS connection to read the public certificate.
- Optionally asks the DNS resolver for the name of the server's IP address (a reverse lookup, like `nslookup`), to tell whether the site sits behind a global CDN or cloud. This never touches the site itself.
- Closes the connection. No pages are requested, no logins are tried, nothing is guessed or fuzzed.

## Limits
- Only websites that anyone can open in a browser. No internal systems, no other ports, no IP ranges.
- One site at a time, at least one second apart (three by default).
- No attempt to get around blocks. If a site refuses, the result is recorded as "no answer".

## Disclosure
- Before anything is published, each institution gets its own result privately, with time to respond.
- Public reports show sector totals by default. Site-by-site results are published only after private notice.
- Any site owner can ask to be removed from future scans.
- `python -m quantum_clock letters` writes one draft letter per site, in Arabic, French or English. It never sends anything: each letter is reviewed and sent by a person.

## Website live check

The website's "check a website" box follows the same rules: one greeting per request, only public website names on port 443, no storage of who checked what or the results. The page asks visitors to check only sites they run or are allowed to look at. Totals for a region come only from the command-line tool's scans, under the disclosure rules above, never from visitors' checks.
