# Dependency and License Review

## Direct Rust dependencies

| Component | Locked version | Declared license | Purpose | Review status |
|---|---:|---|---|---|
| RustCrypto `sha2` | `0.11.3` | MIT OR Apache-2.0 | Standards-based SHA-256 streaming digest | Included in lockfile; cargo-deny advisory/license/source checks passed |
| Goblin | `0.10.7` | MIT | Bounded ELF header parsing (header only in this milestone) | Included in lockfile; cargo-deny advisory/license/source checks passed |

Goblin parses ELF metadata from a bounded input buffer. HRI reports header identifiers, entry point, table counts, and symbol counts; it does not extract section contents, relocations, or code. The CLI enforces a configurable input cap (64 MiB default) before the parser receives bytes.

## Locked transitive dependency inventory

Cargo.lock is committed and pins exact versions and registry checksums. The declared license expressions were reviewed through cargo-deny; the policy explicitly permits MIT, Apache-2.0, and Unicode-3.0.

| Crate | Locked version | Declared license | Role |
|---|---:|---|---|
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 | Digest buffering |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | Conditional compilation |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT | OID support |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 | CPU feature detection |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 | Cryptographic traits |
| `digest` | 0.11.3 | MIT OR Apache-2.0 | Digest interface |
| `goblin` | 0.10.7 | MIT | ELF parsing |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 | Fixed-size array abstractions |
| `libc` | 0.2.192 | MIT OR Apache-2.0 | Platform bindings |
| `log` | 0.4.35 | MIT OR Apache-2.0 | Logging facade dependency |
| `plain` | 0.2.3 | MIT | Plain data conversion |
| `proc-macro2` | 1.0.113 | MIT OR Apache-2.0 | Procedural macro support |
| `quote` | 1.0.47 | MIT OR Apache-2.0 | Procedural macro support |
| `scroll` | 0.13.0 | MIT | Binary parsing primitives |
| `scroll_derive` | 0.13.2 | MIT | Derive support for scroll |
| `syn` | 3.0.15 | MIT OR Apache-2.0 | Rust syntax parsing for derives |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | Type-level numeric support |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | Unicode identifier tables |

The exact crate source archives and license files must still be retained or made available with distributed source/binary packages as required by each license. Registry metadata and cargo-deny are useful automated checks, not a substitute for distribution notice collection.

## Automated supply-chain policy

`deny.toml` currently configures:
- yanked dependencies: deny;
- known advisories: deny unless explicitly reviewed and listed;
- licenses: allow MIT, Apache-2.0, Unicode-3.0;
- wildcard dependencies: deny;
- multiple versions: warn;
- unknown registries and git sources: deny.

The cargo-deny binary is pinned to version 0.22.3 and downloaded with a verified SHA-256 checksum. The CI workflow uses immutable GitHub Action commit SHAs and runs `scripts/check_action_pins.py` to reject floating action tags. The supply-chain job passed in run #53082019354 on commit `55c35e4974daf2d520a2825923d7e14217e48e31`; it must pass again on the exact final tagged commit.

## Remaining distribution gates

- [x] Add SPDX 2.3 SBOM generation from the committed Cargo.lock; CI validated a 20-package inventory in run #53081757774. Re-run on the exact final tagged commit.
- [x] Add exact-source third-party license collection; CI collected 37 license/notice files across 19 registry packages in run #53081757774. Re-run on the exact final tagged commit.
- [x] Build and install the Python wheel and smoke-test the installed CLI/core on Linux and Windows in run #53082019354. Re-run on the exact final tagged commit.
- [ ] Record exact tag, source commit, workflow run, artifact hashes, and provenance.
- [ ] Repeat cargo-deny and platform tests on the exact tagged commit.

## Revalidation policy

Repeat dependency, license, notice, and advisory review whenever Cargo.toml, Cargo.lock, build scripts, GitHub Actions, Python package metadata, or packaged runtime dependencies change. Do not mark supply-chain review complete for a release until every distribution gate above is closed.
