# ipfacts

Offline, deterministic analysis of IP address literals: every parser dialect's reading, IANA registry classification, and transition-mechanism decoding. Planned as a language-neutral conformance suite plus a `no_std` Rust reference implementation.

**Status:** specification only (December 2026). No code, releases, or packages yet. See [`spec.md`](spec.md).

## Problem

Standards and implementations disagree on what an IP literal means. `"0177.0.0.1"` is:

| Parser | Result |
|---|---|
| RFC dotted-quad grammar | rejected |
| WHATWG URL (browsers), BSD `inet_aton` | `127.0.0.1` |
| Apple `inet_pton` | `177.0.0.1` |

Most libraries return one reading and reduce IANA's special-purpose registries to booleans such as `is_private` / `is_global`. Differences between parsers are a known source of SSRF bypasses. Gaps in standard libraries: Rust `std::net` has kept `is_global`, `is_shared` and `is_reserved` unstable under `feature(ip)` for 11+ years; Python's `ipaddress` lags IANA by runtime version.

## What it does

- Reports every dialect reading of a literal at once, with structured reason codes for each acceptance or rejection.
- Classifies addresses against the IANA IPv4/IPv6 special-purpose and address-space registries, keeping all registry columns, longest-prefix carve-outs, explicit `N/A`, and a `sha256` hash of the vendored snapshot.
- Decodes NAT64 (well-known and RFC 6052 network-specific prefixes, with u-byte check), Teredo, and 6to4.
- Makes no network calls and does not delegate to the host's `inet_pton` / `getaddrinfo`.

Out of scope: allow/deny verdicts, risk scores, DNS resolution, CIDR set algebra.

## Planned deliverables

1. **`spec/`: conformance suite.** JSONL test vectors, JSON Schemas, pinned IANA CSVs, and a zero-dependency verifier (`spec/verify.py`). Any implementation can be checked by writing a small stdin/stdout adapter. Conformance can be certified per dialect or layer.
2. **`ipfacts-core`: reference implementation.** Rust, `#![no_std]`, `#![forbid(unsafe_code)]`, no heap allocation on the hot path. Bindings are planned for Python (PyO3), JS/WASM (`wasm-bindgen`), and C (`cbindgen`).

The package name `ipfacts` was confirmed free on crates.io, PyPI, npm, and CRAN on 2026-12-13.

## Prior work: raddr

ipfacts generalises [raddr](https://github.com/bart-turczynski/raddr), an R package by the same author that implements these semantics today:

- On CRAN as version 0.1.2: [cran.r-project.org/package=raddr](https://cran.r-project.org/package=raddr)
- 2,063-literal adversarial parser corpus and an IANA classification test suite. These will seed `spec/vectors/`.
- Used by [ssrfr](https://cran.r-project.org/package=ssrfr), an SSRF guard on CRAN.

Plan: settle raddr's remaining semantic questions (multicast reachability, IPv6 multicast scope and flags, glibc/musl dialects, Apple zone handling), export the v1.0 vectors, then certify both raddr and `ipfacts-core` against the same `spec/` manifest.

## Open design questions

The vector wire format, the dialect set for v0.1, build-time versus runtime IANA tables, and the C ABI layout. Details are in [`spec.md` §8](spec.md#8-open-questions-for-next-discussion).

## Repository

Developed on [GitLab](https://gitlab.com/bart-turczynski/ipfacts); [GitHub](https://github.com/bart-turczynski/ipfacts) is a read-only mirror.

## Maintainer

Bart Turczynski. Author of the seor family of R packages for URL, domain, and IP handling; 7 are on CRAN (rurl, punycoder, pslr, raddr, pagerankr, robotstxtr, ssrfr).
