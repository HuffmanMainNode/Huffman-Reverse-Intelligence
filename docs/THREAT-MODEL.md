# Initial Threat Model — Artifact Intake

## Scope

This document covers the first read-only artifact-intake milestone only. It is not a complete HRI security assessment.

## Assets

- User-selected local artifact bytes.
- Artifact identity (byte count and SHA-256 digest).
- Evidence output and its provenance.
- Host filesystem and process resources.

## Trust boundaries

- The artifact is untrusted input.
- The Rust intake core is a parser-adjacent component and must treat every byte and filesystem result as hostile.
- The Python CLI is an orchestration boundary, not a security sandbox.
- Cargo and crates.io are build-time supply-chain dependencies.
- The user controls the local machine and the selected input path.

## Implemented controls in this milestone

- Read-only open using Linux `O_NOFOLLOW` or Windows `FILE_FLAG_OPEN_REPARSE_POINT` for the final path component.
- File type, size, and modification metadata are read from the opened file handle, not by reopening the path after the scan.
- Caller-configurable maximum byte count, checked before and during streaming.
- Streaming SHA-256; the entire artifact is not loaded into memory.
- Bounded prefix inspection for common file signatures.
- Goblin-based bounded ELF32/ELF64 structural metadata parsing, with caller-enforced input-size cap and no extraction of section contents.
- Before/after metadata consistency checks on the opened handle.
- No artifact execution, dynamic loading, network access, or implicit upload.
- Linux and Windows CI.

## Known gaps and limitations

- Final-component no-follow flags reduce a symlink/reparse-point race, but parent path components may still traverse links. This is not a complete descriptor-relative path-resolution policy.
- CI now includes a Windows file-symlink/reparse-point refusal regression test. Broader reparse types, junctions, parent-component traversal, and filesystem configurations still need adversarial coverage; a successful build alone does not establish complete protection.
- File modification time and size checks cannot prove that a file was immutable during reading on every filesystem.
- The process has no OS sandbox, CPU quota, memory quota, filesystem namespace isolation, or network egress policy.
- No signed evidence manifest, key management, canonical serialization, or provenance attestation exists yet.
- ELF program-header/section-header counts and symbol counts are reported, but section contents, relocations, and code are not extracted. No PE metadata parser, archive extraction, recursive parsing, disassembler, or dynamic analysis exists.
- Python subprocess invocation depends on Cargo and a working Rust toolchain.
- The current safe-open implementation is explicitly supported on Linux and Windows. Other operating systems return an I/O error rather than silently falling back to a following open.

## Out of scope / prohibited in this milestone

- Executing or loading the inspected artifact.
- Network access or artifact upload.
- Credential collection, persistence, stealth, destructive behavior, or access-control bypass.

## Required follow-up

- Add Linux and Windows adversarial tests for final-component symlinks, Windows reparse points, parent-component links, replacement and mutation behavior.
- Evaluate descriptor-relative path resolution and platform-specific handle semantics.
- Keep Cargo.lock committed and rerun dependency/advisory/license checks on every tagged source revision.
- Add process/resource isolation only with measured, platform-specific enforcement and tests.
- Extend reproducible packaging and install smoke tests to clean environments and all supported release artifacts.
- Do not describe the current checks as a sandbox or complete hostile-filesystem defense.
