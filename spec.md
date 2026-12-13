# ipfacts — Initial Specification & Architectural Notes

> **Status:** Starting point for discussion and future `fp` backlog planning (2026-12-13).
> Nothing here is binding until settled into issues and ADRs.

## 1. Origin and thesis

`ipfacts` is the cross-language successor, **portable conformance specification**,
and shared backend born from the R package
[`raddr`](https://gitlab.com/bart-turczynski/raddr).

**Two co-equal products:**
1. **A language-neutral, executable conformance suite (`spec/`)** — pure-data
   golden test vectors, JSON Schemas, pinned IANA snapshots, and a zero-dependency
   verifier (`spec/verify.py`). Think *Wycheproof* / *JSONTestSuite* / *WPT* for
   IP literals and IANA classification: any human or coding agent in any language
   can write a ~20-line stdin/stdout adapter and iterate until 100% compliant
   without rediscovering years of RFC errata, libc quirks, and IANA carve-outs.
2. **A `no_std` Rust reference implementation + thin bindings** (`crates.io`,
   PyPI, npm/WASM, C99 ABI) certified against `spec/`.

**Core thesis ("shower, not protector"):**
Standards and implementations disagree about what an IP address literal means:
`"0177.0.0.1"` is rejected by RFC dotted-quad grammar, read as `127.0.0.1` by
WHATWG browsers and BSD `inet_aton`, and read as `177.0.0.1` by Apple `inet_pton`.
Most libraries pick one reading, discard the rest, and collapse IANA's six-column
special-purpose registries into one or two lossy booleans (`is_private` / `is_global`).

`ipfacts` never picks and never returns an allow/deny verdict or a risk score. It:

1. **Reports every dialect reading at once** with structured reason codes explaining
   each acceptance or rejection, and never silently collapses disagreeing readings.
2. **Classifies parsed values faithfully against the IANA IPv4 and IPv6
   special-purpose and address-space registries**, preserving all six registry
   columns, longest-prefix-match carve-outs, explicit `N/A` states, and a
   content-addressed provenance hash (`sha256:`) of the vendored registry snapshot.
3. **Decodes transition-mechanism embeddings** (NAT64 well-known + caller-supplied
   RFC 6052 Network-Specific Prefix with u-byte check, Teredo server + client, 6to4).
4. **Is completely offline, deterministic, and OS-independent** — zero network
   access, zero host `inet_pton`/`getaddrinfo` delegation.

## 2. Standing design tenets

Carried directly from `raddr`:

- **Allow "perfect" work for each specific dialect** rather than approximating a
  lowest common denominator.
- **Always report ambiguity** (e.g., IANA `N/A`, divergent readings across dialects,
  OS-varying libc behavior).
- **Make everything explicit** — fix actual gaps rather than hiding them behind a
  "Limitations" section.
- **Stay focused:** no DNS resolution, no HTTP/SSRF allow/deny policy, no general
  CIDR set algebra (collapse/exclude/subnets stay with dedicated network libraries).

## 3. Target audience

`raddr` happened to start in R, but the primary audience for a multi-dialect,
IANA-faithful IP literal analyzer is broader:

- **AppSec & SSRF-defense engineers** (Python, TypeScript/Node, Rust, Go) guarding
  webhooks, URL fetchers, image/PDF renderers, and AI agent tool-use sandboxes.
- **Edge, proxy, WAF, and SIEM engineers** (Cloudflare Workers, Envoy/WASM filters,
  NGINX, log triage pipelines) where literals cross multiple parsers.
- **Security researchers & internet-measurement teams** needing reproducible,
  version-pinned parser-differential and registry-classification evidence.
- **Rust / Python / JS developers hitting stdlib gaps** (e.g., Rust `std::net`
  has kept `is_global`/`is_shared`/`is_reserved` unstable under `feature(ip)` for
  11+ years; Python's `ipaddress` lags IANA by runtime version and has IPv4-mapped
  inconsistencies; JS `node-ip`/`netmask` have a history of SSRF CVEs).

## 4. Naming & cross-registry availability

Verified free across **crates.io, PyPI, npm, and CRAN** on 2026-12-13:

- Base name: **`ipfacts`**
- Allowed language suffixes where needed: `ipfacts` (core / Rust / PyPI / npm),
  `ipfacts-c` (C ABI), `ipfacts-py`, `ipfacts-js` / `ipfacts-wasm`, `ipfacts-r`
  (or swapping `raddr`'s backend later).
- Forge: private GitLab repo `bart-turczynski/ipfacts` initially; mirror publicly
  to GitHub (`bart-turczynski/ipfacts`) when ready.

## 5. Tentative architecture decision: `no_std` Rust core

**Tentative pick:** `#![no_std]` + `#![forbid(unsafe_code)]` Rust core, exposing
thin language bindings from one repository/workspace:

| Surface | Mechanism | Target audience |
|---|---|---|
| Native Rust crate | `ipfacts` on crates.io | Rust services, proxies, security tools, filling `feature(ip)` gap |
| Python package | PyO3 + `maturin` prebuilt wheels on PyPI | AppSec, AI agents, threat intel, web backends |
| JS / TS / Edge | `wasm-bindgen` (~30–60 KB WASM) on npm | Node, browsers, Cloudflare Workers, edge proxies |
| C ABI | `cbindgen` (`ipfacts.h` + static/shared lib) | C/C++, NGINX, Ruby, PHP, Java (FFM), .NET, Go (`cgo`), optional future `raddr` backend |

**Performance target:** zero heap allocation on the hot path; ~100–300 ns per
literal (several million addresses/sec per core native, sub-microsecond in WASM).

**Weighed alternative (recorded for discussion):**
Zero-malloc C99 amalgamation (`ipfacts.c` + `ipfacts.h`, SQLite style). Wins on
drop-in vendoring (including CRAN R packages without a Rust toolchain), but loses
on PyO3/`wasm-bindgen`/crates.io distribution ergonomics and faces memory-safety
skepticism from AppSec buyers for a new parser of untrusted network input.

## 6. Spec-first architecture: portable conformance suite (`spec/`)

Rather than burying fixtures inside one language's test suite, `spec/` is a
standalone, versioned, language-neutral artifact at the repository root:

```text
ipfacts/
├── spec/                        # Standalone, language-neutral conformance suite
│   ├── manifest.json            # Spec version + SHA-256 of every vector file & IANA snapshot
│   ├── schema/                  # JSON Schemas for inputs, outputs, and reason codes
│   ├── iana/                    # Pinned upstream IANA CSVs + provenance metadata
│   ├── vectors/                 # Pure data (JSONL; hex/escaped bytes for control chars)
│   │   ├── parse-classes.jsonl      # ~25 minimal, documented dialect-divergence classes
│   │   ├── parse-corpus.jsonl       # Full 2,063+ adversarial / boundary / WPT corpus
│   │   ├── classify-iana.jsonl      # Every IANA block, LPM carve-out, N/A, multicast scope
│   │   ├── embeddings.jsonl         # NAT64 (well-known + NSP + u-byte), Teredo, 6to4
│   │   ├── format-rfc5952.jsonl     # Canonical formatting + binary/hex/int round-trips
│   │   └── reverse-pointer.jsonl    # in-addr.arpa / ip6.arpa + zone handling
│   └── verify.py                # Zero-dependency verifier: feeds vectors to ANY adapter
├── crates/
│   ├── ipfacts-core/            # #![no_std], #![forbid(unsafe_code)] reference implementation
│   ├── ipfacts-cli/             # CLI + spec adapter
│   └── ipfacts-ffi/             # C99 ABI (cbindgen -> ipfacts.h)
├── bindings/
│   ├── python/                  # PyO3 / maturin
│   └── wasm/                    # wasm-bindgen (npm / Cloudflare Workers)
└── comparisons/                 # Peer adapters (Python, Go, Rust std, R ipaddress, libc)
```

### Design rules for an agent-executable conformance suite

1. **Composable conformance profiles** (honoring *"perfect work for a specific
   dialect"*): callers can certify a single dialect or layer without implementing
   everything (e.g., `verify.py --profile parse:strict,classify ./my-adapter` or
   `--profile all ./ipfacts-cli`).
2. **Two-tier, self-explaining vectors:** every vector carries a stable `id`,
   raw/hex-escaped input, expected outputs per dialect/layer, expected
   `reason_codes`, and an `rfc_ref` / `note` explaining *why*. Minimal class
   vectors teach each rule one at a time; the 2,000+ adversarial/WPT vectors
   prevent overfitting or shortcuts.
3. **Strict, anti-vacuity wire protocol:** adapters speak a minimal stdin/stdout
   JSONL (or NUL-delimited) protocol (~20 lines in any language). `verify.py`
   fails loudly if any vector ID is missing, reordered, or silently skipped, and
   surfaces minimal class failures ahead of bulk corpus failures.

## 7. Relationship to `raddr` and bootstrap sequence

`raddr` is the reference specification and second certified implementation:

- **Bootstrap order:** finish `raddr` Epic P (`RADD-zbzlycem`) first so the
  remaining semantic decisions are settled:
  1. Explicit multicast global reachability (`ff0e::1` and multicast blocks).
  2. RFC 4291 §2.7 IPv6 multicast scope and flags reporting.
  3. First-class `glibc` and `musl` libc reality dialects alongside Apple libc.
  4. Explicit reason code for Apple `inet_pton` KAME zone-in-bits folding.
- **Export v1.0 vectors from `raddr`:** seed `ipfacts/spec/vectors/` from
  `raddr`'s 2,063-literal parser corpus (`sha256:ead4b1299bb9...`), named parser
  classes, 55+ address IANA classification suite (`sha256:de2c8ab21cec...`),
  embedding/formatting/reverse-pointer corpora, and pinned IANA CSV snapshots.
- **Certify both:** `spec/verify.py` certifies both `raddr` (R) and
  `ipfacts-core` (Rust) against the exact same frozen `spec/` manifest.

## 8. Open questions for next discussion

1. **Vector wire format:** JSONL with hex-encoded raw bytes for non-UTF-8 /
   control-character inputs (portable, human-readable, schema-validatable) vs.
   NUL-delimited binary wire format?
2. **Exact dialect set for v0.1:** `strict`, `whatwg`, `pton_apple`, `pton_glibc`,
   `pton_musl`, `aton_apple`, `aton_glibc`, `aton_musl`, `getaddrinfo_*`, `curl_*`
   — how should OS-specific reality dialects be named and grouped in the API and
   conformance profiles?
3. **IANA registry updates:** codegen at build time from `spec/iana/` CSVs
   (compile-time static tables in `no_std`) vs. optional runtime-loadable snapshot?
4. **C ABI boundary:** flat fixed-size C structs with zero allocation (caller-owned
   output struct) and stable enum/bitmask codes?
5. **`raddr` relationship:** keep `raddr` pure R indefinitely (zero compiler needed
   on CRAN) or optionally support `ipfacts-c` as an accelerated backend later?
