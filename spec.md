# ipfacts — Initial Specification & Architectural Notes

> **Status:** Starting point for discussion and future `fp` backlog planning (2026-12-13).
> Nothing here is binding until settled into issues and ADRs.

## 1. Origin and thesis

`ipfacts` is the cross-language successor / shared backend born from the R package
[`raddr`](https://gitlab.com/bart-turczynski/raddr).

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

## 6. Relationship to `raddr` and conformance oracle

`raddr` serves as the reference specification and test oracle:

- **Shared language-independent test oracle:** `raddr`'s 2,063-literal parser
  corpus (`sha256:ead4b1299bb9...`), 20 named parser classes, and 55-address live
  IANA classification suite (`sha256:de2c8ab21cec...`) in
  `raddr/tests/testthat/fixtures/library-comparison/` (verified by
  `raddr/dev/library-comparison/replicate.sh`).
- **Pending `raddr` Epic P (`RADD-zbzlycem`) items to include from day one in `ipfacts`:**
  1. Explicit multicast global reachability (`ff0e::1` and multicast blocks).
  2. RFC 4291 §2.7 IPv6 multicast scope and flags reporting.
  3. First-class `glibc` and `musl` libc reality dialects alongside Apple libc.
  4. Explicit reason code for Apple `inet_pton` KAME zone-in-bits folding.
- **Registry data:** generated from the same pinned IANA CSV snapshots (with
  content-addressed `sha256:` provenance hash).

## 7. Open questions for next discussion

1. **Workspace layout:** single monorepo (`crates/ipfacts-core`, `crates/ipfacts-ffi`,
   `bindings/python`, `bindings/wasm`, `bindings/c`) vs. core repo + separate
   binding repos?
2. **Exact dialect set for v0.1:** `strict`, `whatwg`, `pton_apple`, `pton_glibc`,
   `pton_musl`, `aton_apple`, `aton_glibc`, `aton_musl`, `getaddrinfo_*`, `curl_*`
   — how should OS-specific reality dialects be named and grouped in the API?
3. **IANA registry updates:** codegen at build time from vendored CSVs (compile-time
   static tables in `no_std`) vs. optional runtime-loadable snapshot?
4. **C ABI boundary:** flat fixed-size C structs with zero allocation (caller-owned
   output struct) and stable enum/bitmask codes?
5. **`raddr` relationship:** keep `raddr` pure R indefinitely (zero compiler needed
   on CRAN) or optionally support `ipfacts-c` as an accelerated backend later?
