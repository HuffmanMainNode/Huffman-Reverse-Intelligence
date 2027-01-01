# Public Roadmap

All entries are planned work until merged, tested, and documented. Priorities may change through public review.

## Phase 0: Project governance
- [x] Establish public scope and pre-alpha status
- [x] Publish architecture, capability registry, security policy, and roadmap
- [x] Select and publish Apache-2.0 for original project materials (third-party dependency and legal review remains a release gate)
- [ ] Establish contribution and release governance

## Phase 1: Reproducible artifact foundation
- [ ] Implement the research specification in [RECONSTRUCTION-ALGORITHM.md](RECONSTRUCTION-ALGORITHM.md); specification is not implementation
- [ ] Local artifact intake and SHA-256 identity
- [ ] Versioned evidence manifest
- [ ] Bounded file identification and parser limits
- [ ] Cross-platform CLI tests and malformed-input corpus

## Phase 2: Specialist engine adapters
- [ ] Object format and architecture metadata
- [ ] Optional Ghidra and Rizin integration
- [ ] Optional Android package analysis
- [ ] Firmware/container analysis
- [ ] Source and dependency intelligence

## Phase 3: Deeper analysis
- [ ] Disassembly and control-flow representations
- [ ] Structural recovery and decompilation adapters
- [ ] Dynamic tracing in isolated disposable environments
- [ ] Protocol and file-format inference

## Phase 4: Cross-domain evidence
- [ ] Evidence graph and contradiction tracking
- [ ] Document/OCR extraction with provenance
- [ ] Hardware-reference and firmware correlation
- [ ] Differential reconstruction and regression corpus

## Phase 5: Release readiness
- [ ] Supported-platform matrix
- [ ] Reproducible build and release process
- [ ] Third-party security review
- [ ] License and legal review
- [ ] Publish benchmark methodology, wins, failures, and unsupported cases
