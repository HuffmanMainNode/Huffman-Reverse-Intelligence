# Capability Registry

This registry describes the public implementation state on the current development branch. It is not a list of aspirations or a certification.

| Capability | State | Evidence / limitation |
|---|---|---|
| Local artifact intake and SHA-256 | Implemented | Rust streaming read; caller byte cap; regular-file checks; final-component no-follow handling on Linux/Windows; metadata consistency checks. Parent path components and all races are not proven safe. |
| Signature identification | Implemented | Bounded prefix recognition for ELF, PE/DOS MZ, PDF, ZIP, gzip and Mach-O/fat; unknown formats remain unknown. Signature recognition is not full format validation. |
| ELF32/ELF64 metadata | Implemented | Goblin-backed bounded parse of header and structural counts, symbols, entry point, class, endianness and machine/type identifiers; 64 MiB maximum parse input. Not a full ELF section/relocation audit. |
| PE32/PE32+ metadata | Implemented | Bounded COFF/optional-header metadata; 64 MiB maximum parse input. Does not extract imports, exports, resources, certificates or section contents. |
| Python CLI and JSON manifests | Implemented | `inspect`, `elf-info`, `pe-info`; strict protocol shape checks; installed wheel smoke tests. |
| Rust tests and cross-platform CI | Implemented | Linux/Windows CI configured; record exact successful run and commit before claiming a green release candidate. |
| Dependency/license inventory and SBOM | Implemented in CI | cargo-deny, third-party license collection and SPDX SBOM generation; generated output must be retained with each release. |
| Disassembly / instruction decoding | Unavailable | No decoder integrated. |
| Function discovery / xrefs / call graph / CFG | Unavailable | No analysis graph engine. |
| Decompilation / type recovery | Unavailable | No decompiler. |
| Dynamic analysis / debugging | Unavailable | No execution or debugger. |
| Firmware, mobile, protocol and document analysis | Research | No implementation. |
| Evidence graph, signed provenance and chain of custody | Research | Current JSON manifest is not signed and is not a full evidence ledger. |
| OS sandbox / filesystem and network isolation | Unavailable | This tool is read-only by design but is not a sandbox. |

## Status definitions

- **Verified**: independently reproducible tests and a documented reference corpus support the exact claim.
- **Supported**: implemented and tested, with known limitations.
- **Experimental**: implementation exists but validation is incomplete.
- **Research**: investigation or design only.
- **Unavailable**: not implemented or required dependency is absent.

Do not infer support for a file format, architecture, operating system, or engine from a broad roadmap category. A passing CI job verifies only the tests it ran.
