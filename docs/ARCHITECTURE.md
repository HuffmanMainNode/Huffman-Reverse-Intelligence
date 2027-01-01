# HRI Public Architecture

## Status

This document records the selected working implementation direction for the pre-alpha project. It is an architecture decision, not evidence that the described components have been implemented.

- Core implementation language: Rust.
- User-facing CLI and orchestration: Python.
- Primary operating model: local-first and offline-capable.
- Project license: Apache License 2.0 for original project materials; see the root LICENSE and NOTICE files.
- Dynamic execution: out of scope for the first implementation milestone.

## Design goals

HRI aims to be a local-first, offline-capable, modular reverse-engineering workbench. Its core should orchestrate independently maintained specialist engines, preserve evidence provenance, and expose stable analysis contracts to a CLI and optional desktop interface.

The initial implementation should prioritize deterministic artifact intake, bounded parsing, reproducible evidence, and safe failure behavior before attempting disassembly, decompilation, dynamic analysis, or broad format coverage.

## Selected implementation architecture

### Rust analysis core

Rust is the preferred implementation language for the core because it provides explicit ownership and memory-safety guarantees, strong type modeling, and suitable performance for bounded binary processing. These properties reduce classes of implementation risk; they do not eliminate parser vulnerabilities or replace testing.

The core is expected to own:
- Artifact identity and immutable input metadata.
- Bounded, read-only byte access.
- Format and architecture identification through reviewed libraries.
- Versioned internal data structures and machine-readable results.
- Resource-limit enforcement for core parsing operations.
- Stable error categories and structured diagnostics.

The core must not execute inspected artifacts. It must not silently access the network, upload inputs, or follow filesystem links outside an explicitly authorized intake boundary.

### Python CLI and orchestration

Python is the preferred initial interface and orchestration layer because it supports rapid CLI development, test harnesses, integration with existing research tooling, and automation.

The Python layer is expected to own:
- Command-line argument parsing and user-facing workflows.
- Configuration and output presentation.
- Invocation of the Rust core through a versioned interface.
- Optional adapter discovery and orchestration.
- Export of evidence bundles and machine-readable reports.

The initial interface is a versioned subprocess protocol: the Python CLI invokes the Rust core executable through Cargo and validates the `HRI1` response marker before constructing JSON output. This favors crash isolation and a simple cross-platform boundary during bootstrap. A packaged binary-discovery and installation workflow remains future work; do not add a Python extension unless measured packaging or performance evidence justifies it.

### Specialist adapters

Specialist tools should be integrated through narrow, replaceable adapters rather than embedded as mandatory dependencies. Each adapter must declare:
- Stable adapter ID and version.
- Supported input types and architectures.
- Platform requirements and dependency versions.
- License and third-party notices.
- Whether it can execute inputs or access the network.
- Resource limits and isolation requirements.
- Output schema, error behavior, and known limitations.

Optional tools such as Ghidra or Rizin may be integrated after compatibility, licensing, security, and reproducibility review. Their presence must not be implied when unavailable.

## Proposed layers

1. Artifact intake and immutable identification.
2. Format, architecture, and container identification.
3. Specialist analysis adapters for binaries, source, firmware, mobile, protocols, documents, and hardware references.
4. Evidence graph for observations, derived facts, hypotheses, contradictions, and provenance.
5. Reconstruction models for structures, control/data flow, formats, and protocol state machines.
6. Verification through golden corpora, differential testing, round trips, and independent review.
7. CLI and optional desktop interfaces.

## First implementation milestone: read-only artifact intake

The first code milestone is deliberately narrow:

1. Accept a user-selected local file path.
2. Open the file read-only and reject unsupported file types or unsafe path conditions.
3. Enforce configurable, conservative maximum file-size and processing limits.
4. Compute SHA-256 incrementally without loading an unbounded file into memory.
5. Record file size, digest, intake timestamp, tool version, and relevant warnings in a versioned evidence manifest.
6. Identify a small, explicitly documented set of basic file signatures without executing the file.
7. Produce deterministic JSON output, with stable error codes for malformed, inaccessible, oversized, and unsupported inputs.

The milestone must include tests for empty files, large files, truncated signatures, malformed inputs, permission errors, path/symlink edge cases, interrupted reads, and digest correctness. Cross-platform behavior must be tested on Linux and Windows. The initial milestone must not claim general binary analysis, disassembly, decompilation, sandboxing, or malware detection.

## Evidence requirements

A complete evidence record is expected to identify the input digest, operation, tool and adapter versions, configuration, timestamp, output digest, warnings, and whether a claim is observed, derived, or hypothesized. Confidence must be tied to a stated method, not generated as an unsupported number.

Input artifacts should remain unchanged. Derived outputs should be written separately and linked to the source digest. Reports must distinguish missing data from negative findings.

## Dependency and licensing gate

Before selecting implementation dependencies:
- Review current maintenance activity, release history, known security advisories, supported platforms, and API stability.
- Review each dependency's license and transitive dependency notices.
- Record version constraints and provenance.
- Prefer maintained libraries with clear security and licensing posture over custom parsers or decoders.
- Do not implement a custom instruction decoder as the first path when suitable maintained engines exist.

The Apache-2.0 project license applies only to original project materials contributed under that license. It does not relicense third-party components, datasets, documentation, trademarks, or assets. Each such item must retain its own license terms and required notices. No dependency should be described as approved until its review is recorded.

## Safety boundary

Parsing is not execution. Dynamic analysis, when designed, must use disposable isolation with explicit consent, constrained resources, controlled networking, no host credentials, and teardown verification. The public project has not implemented that runner.

The first milestone is static, read-only intake. It must not execute samples, load plugins from untrusted paths, or perform network operations.

## Verification and release gates

Every implementation increment must have:
- Unit and integration tests for its stated behavior.
- Malformed-input and boundary-condition tests.
- Linux and Windows CI coverage for supported versions.
- Reproducible test fixtures with documented provenance and licensing.
- Dependency and license review.
- Explicit capability and limitation updates.

A green CI run proves only that the executed checks passed for that commit and matrix. It does not establish broad correctness, security certification, or compatibility beyond the tested cases.
