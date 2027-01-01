# Public Roadmap

Milestones are not complete until code, tests, documentation and exact-commit evidence support them.

## Phase 0 — Governance and provenance
- [x] Establish public scope, acceptable-use policy, threat model, architecture and capability registry.
- [x] Select Apache-2.0 for original HRI materials.
- [x] Publish dependency/license inventory and CI SBOM generation.
- [x] Merge the read-only Rust/Python artifact-intake implementation into public main (PR #4).
- [x] Pass exact PR-head Linux, Windows, and supply-chain checks (run #53106678375).
- [x] Publish Apache-2.0 LICENSE, NOTICE, dependency inventory, SBOM and third-party license tooling.
- [x] Complete post-merge main CI revalidation (run #53106990676, Ubuntu + Windows + supply-chain passed).
- [x] Build Linux/Windows validation packages and pass exact-head CI with wheel-reproducibility gate (run #53107992171).
- [x] Verify Linux/Windows Python wheel byte identity after deterministic normalization.
- [ ] Complete independent clean-machine install review.
- [ ] Run and inspect the tag-gated draft-release workflow before publishing any versioned release.
- [ ] Verify release artifacts, provenance, and security review before the first versioned public release.

## Phase 1 — Artifact intake and object metadata
- [x] Local read-only file intake and streaming SHA-256.
- [x] Caller-controlled byte limits and regular-file checks.
- [x] Bounded ELF32/ELF64 metadata.
- [x] Bounded PE32/PE32+ COFF and optional-header metadata.
- [x] Versioned Python JSON manifests and installed-wheel smoke test.
- [ ] Expand ELF program/section table validation and expose bounded section metadata.
- [ ] Add PE data-directory validation and bounded section inventory.
- [ ] Add Mach-O and thin/fat architecture metadata.
- [ ] Add malformed-input fuzzing and Windows reparse-point/parent-component tests.

## Phase 2 — Instruction analysis
- [x] Evaluate Capstone, LLVM MC, and external Rizin/Ghidra adapter models; record license and platform trade-offs in [DECODER-ENGINE-EVALUATION.md](DECODER-ENGINE-EVALUATION.md).
- [ ] Integrate Capstone behind a feature-gated HRI adapter; keep it out of the default path until Linux/Windows builds, license bundle, fixtures, and resource caps pass.
- [ ] Define architecture-neutral instruction records with address, bytes, mnemonic, operands and decode status.
- [ ] Add function-boundary hypotheses with explicit confidence and evidence references.
- [ ] Build cross-reference and basic-block graphs from validated decode streams.
- [ ] Add CFG export and deterministic graph serialization.
- [ ] Preserve undecodable regions and ambiguity; never silently invent instructions.

## Phase 3 — Higher-level reconstruction
- [ ] Type and calling-convention recovery.
- [ ] Data-flow and control-flow summaries.
- [ ] Decompiler adapter boundary; evaluate existing permissively licensed projects and dependency obligations.
- [ ] Evidence-linked pseudocode hypotheses and analyst corrections.
- [ ] Differential tests against independent reference engines.

## Phase 4 — Evidence and research workflow
- [ ] Versioned evidence schema with artifact digest, toolchain, parser versions, source references and environment.
- [ ] Content-addressed immutable analysis bundles.
- [ ] Signed manifests using established libraries and explicit key lifecycle.
- [ ] Reproducible, legally distributable fixture corpus with ground-truth labels.
- [ ] Differential benchmark harness for correctness, coverage, speed and memory.
- [ ] Document failures, unsupported architectures and confidence calibration.

## Phase 5 — Integration and extensibility
- [ ] Versioned ZERG Task Contracts adapter; no second scheduler.
- [ ] Submit work to ZERG Hive Core; supervise local workers through Resource Governor.
- [ ] Verify output digest and signed receipt end-to-end.
- [ ] Optional Ghidra/Rizin interoperability adapters that invoke user-installed tools; do not bundle or relicense upstream code.
- [ ] Plugin interface with explicit capabilities, input/output schemas and provenance.

## Phase 6 — Release readiness
- [ ] Supported OS/architecture matrix and clean-machine install verification.
- [ ] Reproducible builds and pinned toolchains.
- [ ] SBOM, third-party license bundle, checksums and build provenance in release assets.
- [ ] Security review, dependency audit and rights review.
- [ ] Versioned release notes and known-limitations document.
- [ ] Benchmark results published only after independent reproduction.

## Explicit non-goals

- Executing unknown samples in the parser process.
- Automatic artifact uploads or telemetry.
- Bypassing access controls, DRM, authentication or licensing restrictions.
- Bundling third-party tools without reviewing and preserving their licenses.
- Claiming parity or superiority over Ghidra, IDA Pro, Rizin or other tools without reproducible evidence.
