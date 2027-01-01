# HRI pre-alpha release notes

This draft release is for the first bounded artifact-intake milestone. It must be reviewed against the exact tag, source commit, CI run, and attached checksums before publication.

## Scope

Huffman Reverse Intelligence (HRI) provides a local, read-only artifact-intake CLI and bounded ELF/PE header-metadata inspection. This is not a complete reverse-engineering suite.

## Implemented capabilities

- Streaming SHA-256 hashing for local files.
- Caller-configurable input-size limits and regular-file checks.
- Linux final-component `O_NOFOLLOW` and Windows final-component `FILE_FLAG_OPEN_REPARSE_POINT` handling, with opened-handle metadata checks.
- Bounded ELF32/ELF64 metadata: class, endianness, machine/type IDs, entry point, program/section-header counts, symbol counts, and dynamic-symbol counts.
- Bounded PE32/PE32+ COFF and optional-header metadata: class, machine, section count, characteristics, entry-point RVA, image base, subsystem, and COFF symbol-table count.
- Prefix signature hints for PDF, ZIP, gzip, Mach-O/fat, MZ/PE-or-DOS, ELF, and unknown inputs.
- Python CLI: `hri inspect`, `hri elf-info`, and `hri pe-info`.
- Versioned JSON manifests with explicit static/read-only mode flags.
- Separate Rust core and Python wheel, with Linux and Windows x86-64 binaries.

## Validation

The tag workflow runs locked dependency validation, immutable Action pin checks, Rust formatting/tests/Clippy, Python tests, release builds, wheel installation, installed CLI/core smoke tests, SBOM generation, exact third-party license collection, and cargo-deny supply-chain checks on the tagged source.

The exact tag, source commit, workflow run, platform results, and generated checksums must be retained. A successful workflow is evidence only for its configured tests; it is not a formal security certification.

## Known limitations

- No disassembler, instruction decoder, function recovery, cross-reference graph, control-flow graph, data-flow analysis, type recovery, decompiler, debugger, or reconstruction engine.
- No OS sandbox, filesystem namespace isolation, network egress enforcement, CPU quota, or memory quota.
- Parent path components may traverse symlinks/reparse points; final-component no-follow handling is not a complete hostile-filesystem defense.
- File size and modification-time checks cannot prove immutable content on every filesystem.
- ELF and PE support is bounded header/metadata inspection, not complete format validation; section contents, imports/exports, relocations, resources, certificates, and code are not extracted.
- No signed evidence ledger or user-managed signing-key lifecycle.
- GitHub build-provenance attestations are configured for version-tag release assets in a dedicated least-privilege job. The first tag-triggered run has not yet been executed or independently verified.
- Not Ghidra/IDA-equivalent and not production-certified for hostile multi-user environments.

## Downloads and integrity

The draft release attaches Linux and Windows Rust core binaries, the platform-independent Python CLI wheel, an SPDX 2.3 SBOM generated from the committed Cargo.lock, `THIRD-PARTY-LICENSES.zip`, `THIRD-PARTY-NOTICES.md`, and `SHA256SUMS.txt`. Verify every checksum before use and retain third-party notices when redistributing.

## License

Original HRI materials are licensed under Apache-2.0. Third-party dependency licenses and notices are listed in `DEPENDENCIES.md` and must be included with distributed packages.
