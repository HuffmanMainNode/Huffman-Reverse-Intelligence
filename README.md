# Huffman Reverse Intelligence (HRI)

<sub>**PRE-ALPHA · PUBLIC SOURCE · NOT A VERSIONED RELEASE**</sub>

HRI is a local-first, evidence-driven reverse-engineering workbench for artifacts and systems users are authorized to examine. The goal is to make advanced technical analysis more reproducible, extensible, and accessible through independently implemented components and optional specialist engines.

## Current public implementation

- Rust local-file intake with bounded reads, streaming SHA-256, format hints, and final-component no-follow handling on Linux/Windows.
- Bounded ELF32/ELF64 metadata parsing.
- Bounded PE32/PE32+ COFF and optional-header metadata parsing.
- Python CLI commands: `hri inspect`, `hri elf-info`, and `hri pe-info`.
- Versioned JSON manifests.
- Unit and malformed-input tests.
- Linux + Windows CI, immutable Actions pins, cargo-deny, SPDX SBOM generation, and third-party license collection.

This is an artifact-intake and header-metadata foundation—not a complete reverse-engineering suite.

## Capability boundary

| Capability | State |
|---|---|
| Local artifact intake and SHA-256 | Implemented; bounded, read-only |
| ELF32/ELF64 header and structural metadata | Implemented; bounded parser |
| PE32/PE32+ header metadata | Implemented; bounded parser |
| ZIP, gzip, PDF, Mach-O/fat signature hints | Prefix identification only |
| Disassembly / instruction decoding | Not implemented |
| Function discovery, cross-references, call graphs, CFG | Not implemented |
| Decompilation and type recovery | Not implemented |
| Firmware, mobile, protocol, document analysis | Research only |
| Dynamic analysis / sample execution | Not implemented; input artifacts are never executed by this core |
| OS sandbox, filesystem containment, network isolation | Not provided |
| Signed evidence ledger | Not implemented |
| GitHub build provenance for version-tag release assets | Configured in tag-only release workflow; first tag run not yet verified |

## Quick start

Requirements: Rust stable 1.88+, Python 3.11+, Cargo.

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

For a source checkout, the Python CLI can invoke Cargo automatically. For an installed wheel, set `HRI_CORE_BIN` to the built core binary or install `hri-core` on PATH.

## Development checks

```bash
cargo fmt --manifest-path core/Cargo.toml -- --check
cargo test --locked --manifest-path core/Cargo.toml
cargo clippy --locked --workspace --all-targets -- -D warnings
python -m pip install -e .
python -m unittest discover -s tests/python -v
```

## Safety and rights

- Local files only; no automatic uploads or telemetry.
- Inspected artifacts are not executed.
- Final-component no-follow handling is used on Linux and Windows. Parent-component symlinks/reparse points and all filesystem race conditions are not fully eliminated.
- Header metadata is not a malware verdict or security assessment.
- Use only public, properly licensed, owned, or explicitly authorized material.
- Do not bypass authentication, DRM, licensing restrictions, or access controls.
- Do not publish confidential data, credentials, trade secrets, or exploit instructions enabling unauthorized compromise.

See [THREAT-MODEL.md](docs/THREAT-MODEL.md), [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md), and [SECURITY.md](SECURITY.md).

## License and third-party notices

Original HRI project materials are licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party dependencies retain their own licenses and notices; see [DEPENDENCIES.md](DEPENDENCIES.md). No third-party binary-analysis engine is bundled.

## Research direction

The active study target is the accessible multi-engine binary-analysis workbench: public capability research across IDA Pro, Ghidra, and Rizin, followed by independent implementation and reproducible evaluation. See [T-0002 dossier](https://github.com/HuffmanMainNode/REVERSE-ENGINEERING-TARGETS/blob/main/docs/T-0002-BINARY-ANALYSIS-WORKBENCH.md) and the [decoder-engine evaluation](docs/DECODER-ENGINE-EVALUATION.md), which selects Capstone for a bounded cross-platform integration spike; it is not yet integrated.

HRI does not claim Ghidra/IDA parity, universal compatibility, or performance superiority. Next milestones are deeper ELF/PE table validation, Mach-O metadata, instruction decoding through vetted libraries, function/CFG analysis, a licensed ground-truth corpus, and differential benchmarks.

## Release status

The first alpha implementation is merged into the public default branch. See [implementation review record](docs/ALPHA-IMPLEMENTATION-REVIEW.md) and [public roadmap](docs/ROADMAP.md). PR checks and post-merge main CI passed on exact commits; no versioned public release is published. No versioned public release is published.
