# Huffman Reverse Intelligence (HRI)

<sub>**PRE-ALPHA · IMPLEMENTATION INTEGRATION UNDER REVIEW · NOT A RELEASE**</sub>

HRI is a local-first, evidence-driven reverse-engineering workbench for artifacts and systems users are authorized to examine. Its goal is to make advanced technical analysis more reproducible, extensible, and accessible through independently implemented components and optional specialist engines.

## Current public implementation

The public branch now contains the first read-only artifact-intake implementation, ported from the separately maintained Apache-2.0 engineering workspace for review:

- Rust core streams local file reads, enforces caller-supplied size limits, computes SHA-256, and identifies a bounded set of file signatures.
- Bounded ELF32/ELF64 metadata parser: class, endianness, machine and object-type identifiers, entry point, program/section header counts, and symbol counts.
- Bounded PE32/PE32+ COFF metadata parser: class, machine, section count, characteristics, entry-point RVA, image base, subsystem, and COFF symbol-table count.
- Python CLI exposes `hri inspect`, `hri elf-info`, and `hri pe-info`, emitting versioned JSON manifests.
- Linux and Windows CI exercises Rust tests, Python tests, installed-wheel smoke checks, dependency/license checks, and SBOM generation.

This is an artifact-intake and header-metadata foundation—not yet a full reverse-engineering suite.

## Capability boundary

| Capability | Current state |
|---|---|
| Read-only local artifact intake and SHA-256 | Implemented; CI evidence required on this branch |
| ELF32/ELF64 header and structural metadata | Implemented; bounded parser |
| PE32/PE32+ header metadata | Implemented; bounded parser |
| Signature identification for ZIP, gzip, PDF, Mach-O/fat and unknown inputs | Implemented as prefix identification only |
| Disassembly and instruction decoding | Not implemented |
| Function discovery, cross-references, call graphs and CFG | Not implemented |
| Decompilation and type/structure recovery | Not implemented |
| Firmware, mobile, protocol and document analysis | Research only |
| Dynamic analysis or sample execution | Not implemented; input artifacts are never executed by this core |
| OS sandbox, network isolation and filesystem containment | Not provided by this intake tool |
| Evidence graph, signed provenance and chain of custody | Not implemented |

## Quick start

Requirements: Rust stable 1.88+, Python 3.11+, and Cargo.

```bash
cargo test --locked --manifest-path core/Cargo.toml
cargo build --locked --release --manifest-path core/Cargo.toml
python -m pip install .
export HRI_CORE_BIN="$PWD/target/release/hri-core"
hri --version
hri inspect ./sample.bin --max-bytes 268435456
hri elf-info ./sample.elf --max-bytes 67108864
hri pe-info ./sample.exe --max-bytes 67108864
```

The CLI uses the Rust core. Set `HRI_CORE_BIN` to its executable for an installed Python wheel. From a source checkout, Cargo can run the core automatically.

## Safety and research boundaries

- Local files only; no automatic artifact upload or network collection.
- Inspected artifacts are not executed.
- Final-component no-follow handling is used on Linux and Windows, but parent-component symlinks/reparse points and all filesystem race conditions are not fully eliminated.
- Header metadata is not a malware verdict or a security assessment.
- Use only public, properly licensed, owned, or explicitly authorized material.
- Do not bypass access controls, DRM, authentication, or licensing restrictions.
- Do not publish confidential data, credentials, trade secrets, or exploit instructions enabling unauthorized compromise.

See [THREAT-MODEL.md](docs/THREAT-MODEL.md), [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md), and [SECURITY.md](SECURITY.md).

## Licensing and provenance

Original HRI materials are licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party dependencies retain their own licenses and notices; see [DEPENDENCIES.md](DEPENDENCIES.md). No third-party binary-analysis engine is bundled. Dependency, attribution, and supply-chain checks are part of CI.

## Development

```bash
cargo fmt --manifest-path core/Cargo.toml -- --check
cargo test --locked --manifest-path core/Cargo.toml
cargo clippy --locked --workspace --all-targets -- -D warnings
python -m pip install -e .
python -m unittest discover -s tests/python -v
```

See [CAPABILITIES.md](docs/CAPABILITIES.md), [ROADMAP.md](docs/ROADMAP.md), and [BENCHMARK-METHODOLOGY.md](docs/BENCHMARK-METHODOLOGY.md).

**No Ghidra/IDA-equivalence, universal compatibility, or performance superiority is claimed.** The next milestones are robust object-table parsing, instruction decoding through vetted libraries, a licensed ground-truth corpus, and reproducible differential evaluation.
