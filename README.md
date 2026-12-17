# Quantum Clock

A passive checker that measures how ready public websites are for quantum computers, starting with Tunisia and North Africa.

## Why

Most encrypted web traffic today uses RSA or elliptic-curve key exchange. A large quantum computer could break both. Anyone recording traffic now could read it later ("harvest now, decrypt later"). NIST published post-quantum standards in 2024, and browsers already offer a hybrid key exchange, X25519MLKEM768. Whether a website accepts it depends on its server, and many self-hosted public services, banks and small organizations don't yet. No one publishes this measurement for North Africa. Quantum Clock is a first step toward a public, repeatable one.

## What it checks

For each public website, Quantum Clock sends one standard TLS greeting (a ClientHello, just like a browser's) that offers the hybrid post-quantum key exchange alongside the classical X25519. It reads the server's first reply and records:

- the TLS version (1.3, or 1.2 and older)
- the key exchange the server picked, and whether it is post-quantum
- the type of public key in the site's certificate (RSA, ECDSA, or ML-DSA)

It never finishes a handshake, requests a page or tries a login. See [POLICY.md](POLICY.md) for the full measurement and disclosure rules.

## Quick start

Python 3.10 or newer, no other dependencies (`cryptography` is used if installed, for a clearer certificate label).

```bash
# one site
python -m quantum_clock check example.org

# a list of sites: host,sector,country,name
python -m quantum_clock scan sites/example.csv -o results.jsonl

# sector summary as an HTML page
python -m quantum_clock report results.jsonl -o report.html
```

The report shows sector totals. Add `--show-hosts` only after each institution has had its result privately.

## Demo

[docs/demo-report.html](docs/demo-report.html) was produced by the real tool against local test servers set up to behave like a post-quantum site, a classical TLS 1.3 site and a TLS 1.2 site. The names and numbers are not real measurements.

## Tests

```bash
python -m unittest discover -s tests -t . -v
```

The handshake tests start a Go TLS server on 127.0.0.1 in three modes (post-quantum, classical, TLS 1.2 only), so they need Go 1.24 or newer. They never contact a real website.

## Roadmap

- [x] One-greeting checker with a well-formed ML-KEM-768 key share
- [x] Certificate key type
- [x] Sector summary and HTML report
- [ ] Reviewed list of public Tunisian sites by sector, with partners
- [ ] Private disclosure workflow (one letter per institution)
- [ ] Migration kit in Arabic, French and English for nginx, Apache and hosting panels
- [ ] First North Africa readiness report and open dataset

## License

MIT. See [LICENSE](LICENSE).
