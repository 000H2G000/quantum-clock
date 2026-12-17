# Quantum Clock

A passive checker that measures how ready public websites are for quantum computers, starting with Tunisia and North Africa. Reports and letters come in English, French and Arabic.

## Why

Most encrypted web traffic today uses RSA or elliptic-curve key exchange. A large quantum computer could break both, and anyone recording traffic now could read it later ("harvest now, decrypt later"). NIST published post-quantum standards in 2024, and browsers already offer a hybrid key exchange, X25519MLKEM768. Whether a website accepts it depends on its server. Sites behind big global CDNs often get it switched on for them; many self-hosted public services, banks and small organizations don't. No one publishes this measurement for North Africa. Quantum Clock is a first step toward a public, repeatable one.

## What it does

| Feature | What you get |
|---|---|
| **Handshake check** | One standard TLS greeting per site, offering hybrid X25519MLKEM768 with a well-formed ML-KEM-768 key share. Records the TLS version and the key exchange the server picks. |
| **Grade** | **A** post-quantum key exchange in use, **B** TLS 1.3 but classical only, **C** TLS 1.2 or older, **F** no answer. |
| **Fix steps** | For each site: what to change, with nginx and Apache config lines. |
| **Certificate** | Key type and size, issuer and expiry, with flags for weak RSA keys and certificates about to expire. |
| **Who runs it** | Whether the site sits behind a global CDN or cloud, or is self-hosted. This shows who actually decides a site's quantum safety. |
| **Reports in 3 languages** | HTML reports in English, French and Arabic (right-to-left), by grade, sector and hosting, plus a CSV export. |
| **Change over time** | Compare two scans to see which sites improved: the "clock" moving. |
| **Private letters** | One draft letter per site in Arabic, French or English, with its result and fix steps, for private disclosure before anything is published. The tool never sends them. |

It never finishes a handshake, requests a page or tries a login. See [POLICY.md](POLICY.md) for the measurement and disclosure rules.

## Quick start

Python 3.10 or newer. No other dependencies; installing `cryptography` adds certificate key size, issuer and expiry.

```bash
# one site, with its grade and fix steps (in French)
python -m quantum_clock check example.org --lang fr

# a list of sites: host,sector,country,name
python -m quantum_clock scan sites/example.csv -o results.jsonl

# report in Arabic, compared with an earlier scan, plus a CSV
python -m quantum_clock report results.jsonl --lang ar --previous old.jsonl -o report.ar.html --csv results.csv

# what changed between two scans
python -m quantum_clock compare old.jsonl results.jsonl

# private draft letters in French, never sent automatically
python -m quantum_clock letters results.jsonl --lang fr --sender "Your Name" --contact you@example.org --publish-after 2027-09-01 -o letters/
```

Reports show totals by default. Add `--show-hosts` only after each institution has had its result privately.

## Demo

The files in [docs/](docs/) were made by the real tool against local test servers set up to behave like a post-quantum site, a classical TLS 1.3 site, a TLS 1.2 site and a site with a weak, expiring certificate. The names and numbers are not real measurements.

- [English report](docs/demo-report.html), [French report](docs/demo-report.fr.html), [Arabic report](docs/demo-report.ar.html)
- [CSV export](docs/demo-results.csv)
- [Draft letters](docs/demo-letters/) in Arabic, French and English

To rebuild them: `python tests/make_demo.py` (needs Go).

## Tests

```bash
python -m unittest discover -s tests -t . -v
```

The handshake tests start a Go TLS server on 127.0.0.1 in four modes (post-quantum, classical, TLS 1.2 only, weak certificate), so they need Go 1.24 or newer. They never contact a real website.

## Roadmap

- [x] One-greeting checker with a well-formed ML-KEM-768 key share
- [x] Grades, fix steps and certificate details
- [x] CDN and self-hosting hint
- [x] Reports in English, French and Arabic, CSV export
- [x] Change tracking between scans
- [x] Private disclosure letters
- [ ] Reviewed list of public Tunisian sites by sector, with partners
- [ ] Migration kit in Arabic, French and English for nginx, Apache and hosting panels
- [ ] Public dashboard that updates after each scan
- [ ] First North Africa readiness report and open dataset

## License

MIT. See [LICENSE](LICENSE).
