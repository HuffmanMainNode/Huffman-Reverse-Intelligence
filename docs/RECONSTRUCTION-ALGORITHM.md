# Evidence-Guided Iterative Reconstruction (EGIR)

**Status: research specification — not implemented, not benchmarked, and not a capability claim.**

EGIR is the proposed analysis strategy for the HRI binary reconstruction engine. Its goal is to improve the quality, explainability, and prioritization of binary analysis by treating reverse engineering as a constrained, evidence-producing inference process rather than a single disassembly/decompilation pass.

The intended differentiator is an iterative loop that preserves competing interpretations, measures disagreement between independent analysis methods, and chooses the next analysis step according to expected information gain and cost. This is a research direction, not a claim that a new algorithm already outperforms Ghidra.

## 1. Problem statement

A binary rarely contains enough explicit information to recover its original source structure exactly. Compiler transformations, stripped symbols, architecture-specific semantics, optimizations, packed sections, and ambiguous code/data boundaries create uncertainty.

A useful engine must therefore:

- preserve raw observations separately from inferred facts;
- retain competing hypotheses when evidence is incomplete;
- normalize instruction semantics without discarding architecture-specific detail;
- reason across control flow, data flow, calling conventions, types, and references;
- expose why a conclusion was reached and what evidence could falsify it;
- prioritize additional analysis where it is most likely to resolve uncertainty.

## 2. Proposed pipeline

1. **Immutable intake.** Read the input as data, calculate SHA-256, record size and provenance, and never execute it during intake. Apply configurable size, nesting, and parser limits.
2. **Format and architecture hypotheses.** Combine container metadata, magic values, structural validation, section layout, and architecture probes. Preserve conflicts instead of selecting the first matching signature.
3. **Decoder ensemble.** Query available decoder adapters (initial candidates: Ghidra/SLEIGH, Capstone, LLVM MC, and Rizin). Record adapter versions, settings, instruction bytes, and disagreements. An adapter is optional; absence is explicit.
4. **Canonical semantic representation.** Lift decoded instructions into a versioned HRI intermediate representation (HIR) containing typed operations, register and memory effects, control transfers, flags, and source-byte/address mappings. Retain original decoder output for audit.
5. **Multi-hypothesis control-flow recovery.** Seed candidate entry points from validated format metadata, symbols, relocations, exports, exception tables, and observed call targets. Combine recursive traversal with bounded linear-sweep candidates. Maintain competing code/data and function-boundary hypotheses.
6. **Data-flow and abstract interpretation.** Construct basic blocks and control-flow graphs; derive SSA where valid; calculate def-use chains, reaching definitions, stack deltas, calling-convention clues, constant propagation, and conservative value ranges.
7. **Structural recovery.** Infer candidate function boundaries, prototypes, variable lifetimes, jump tables, vtables, strings and cross-references. Mark every inferred type and boundary with its evidence set and uncertainty state.
8. **Cross-method comparison.** Compare normalized instruction semantics, control-flow shape, call neighborhoods, constants, data references, and graph features. Use this for function matching, version diffing, and clone-family discovery.
9. **Optional dynamic evidence.** Only in a separately designed, disposable, resource-limited environment with explicit operator approval. Dynamic traces may corroborate or contradict static hypotheses; they never silently overwrite static evidence.
10. **Evidence ledger and report.** Produce a machine-readable result containing artifact digest, toolchain versions, configuration, observations, derived claims, hypotheses, contradictions, warnings, and reproducibility metadata.
11. **Active analysis planner.** Rank unresolved questions by expected information gain, estimated compute cost, and safety policy. Select the next permitted analysis action, update the evidence graph, and repeat until a stopping condition is reached.

## 3. Core research algorithm

Let H be the current set of competing hypotheses, E the accumulated evidence, A the set of available analysis actions, and C(a) the estimated cost of action a.

At each iteration:

1. Generate candidate hypotheses from validated observations and existing H.
2. Reject hypotheses that violate hard format, control-flow, or architecture constraints.
3. Attach provenance links from every claim to the bytes, metadata, decoder output, or analysis rule that supports it.
4. Detect contradictions between independent methods and preserve them as first-class evidence.
5. Estimate which action a in A is most likely to distinguish the remaining hypotheses.
6. Select the highest-value action subject to resource, authorization, and safety constraints.
7. Execute the action without changing the immutable input; append its output to E.
8. Recompute the hypothesis ranking and stop when no permitted action has sufficient expected value, a resource limit is reached, or the operator stops the run.

A first implementation should use deterministic rules and transparent ranking. Numeric confidence must not be presented as probability until it is calibrated on held-out, representative corpora. Correlated evidence sources must not be counted as independent votes.

## 4. HRI intermediate representation

HIR should be architecture-neutral enough for shared analyses but explicit enough to preserve machine semantics. The initial schema should represent:

- instruction address, raw bytes, length, and decoder provenance;
- operation and operand types;
- register reads/writes and alias relationships;
- memory reads/writes with address-space and width information;
- flags and implicit architectural state;
- direct, indirect, conditional, and fall-through control transfers;
- call/return semantics and calling-convention annotations;
- mapping back to original bytes and architecture-specific instruction text.

HIR requires a schema version and compatibility policy. It must not erase semantics merely to make different architectures look identical.

## 5. What may make EGIR competitive

The research hypothesis is that several focused capabilities can outperform a single-pass workflow on selected workloads:

- **Disagreement-driven analysis:** spend compute on regions where independent decoders or analysis passes disagree.
- **Explicit uncertainty:** distinguish observed bytes from inferred instructions, functions, types, and prototypes.
- **Cross-binary evidence:** use version diffs and function-neighborhood matching to transfer analyst annotations with provenance.
- **Reproducible analysis:** every result can be regenerated from an artifact digest, tool versions, configuration, and corpus version.
- **Composable engines:** use mature decoders and analyzers as adapters where appropriate while keeping HRI's evidence model, reconstruction planner, and report format independent.

These are hypotheses to test, not proven advantages.

## 6. Initial implementation sequence

### Stage A — Artifact foundation
- [ ] Read-only intake and SHA-256 manifest
- [ ] Bounded ELF and PE metadata identification
- [ ] Versioned JSON evidence schema
- [ ] Malformed-input and oversized-input tests
- [ ] No execution path in the intake process

### Stage B — Decoder and HIR
- [ ] Adapter interface and capability discovery
- [ ] First architecture target: x86-64
- [ ] Second architecture target: AArch64
- [ ] HIR schema and deterministic serialization
- [ ] Byte/address mapping tests and decoder differential fixtures

### Stage C — CFG and evidence loop
- [ ] Basic-block construction
- [ ] Candidate function-boundary tracking
- [ ] SSA and def-use analysis
- [ ] Contradiction records
- [ ] Deterministic action ranking and stopping conditions

### Stage D — Structural and comparative analysis
- [ ] Calling-convention and prototype hypotheses
- [ ] Function similarity and version-diff experiments
- [ ] Cross-binary annotation transfer with provenance
- [ ] Optional dynamic evidence adapter, only after isolation design and review

## 7. Benchmark protocol

Do not compare tools using screenshots or hand-picked demonstrations alone. Publish a versioned, legally redistributable corpus with known ground truth and independent build instructions.

Measure at least:

| Dimension | Measurement |
|---|---|
| Format identification | Precision, recall, and unsupported-format rate |
| Instruction decoding | Valid instruction coverage and false decode rate |
| Function recovery | Precision, recall, and F1 against labeled symbols/ground truth |
| CFG recovery | Edge precision, recall, and F1 |
| Structural recovery | Prototype/type accuracy on labeled fixtures |
| Function matching | Precision/recall across compiler and version changes |
| Robustness | Crashes, hangs, malformed-input handling, resource exhaustion |
| Efficiency | Wall time, peak memory, and scaling by artifact size |
| Reproducibility | Identical outputs under pinned toolchain/configuration |

Benchmark Ghidra, Rizin, angr, and relevant decoder libraries at pinned versions. Record versions, commands, configuration, hardware, corpus hashes, and failed cases. Compare equivalent tasks and disclose where tools have different scopes. Do not claim an overall winner from a narrow benchmark.

## 8. Initial corpus strategy

Start with small, self-generated fixtures whose source and build configuration are included:

- unoptimized and optimized C/C++ programs;
- stripped and symbol-rich ELF and PE samples;
- x86-64 and AArch64 functions;
- compiler-generated switch tables, indirect calls, recursion, and exception paths;
- known code/data interleaving and malformed headers;
- multiple compiler versions and optimization levels.

Add third-party samples only after confirming redistribution rights and recording source, license, version, build recipe, and digest. Never place private, leaked, or unauthorized samples in the public corpus.

## 9. Security and legal boundaries

The initial engine is for authorized analysis of user-owned or otherwise authorized artifacts. It must not implement unauthorized access, credential extraction, destructive payload generation, stealth, persistence, or circumvention of access controls. Static parsing must remain separate from execution. Any future dynamic runner requires explicit consent, disposable isolation, strict resource ceilings, controlled networking, no host credentials, and verified teardown.

Treat every input as hostile. Parsers and adapters need timeouts, memory limits, process isolation where appropriate, and regression tests for crashes and resource exhaustion. Do not load untrusted plugins into the core process.

## 10. Dependencies and design references

Candidates for evaluation, not unconditional dependencies:

- Ghidra/SLEIGH for architecture semantics and a reference analysis pipeline;
- Capstone and LLVM MC for independent decoding;
- Rizin for scriptable analysis and an alternative toolchain;
- angr for program analysis and symbolic execution research;
- LIEF for executable-format parsing, subject to version and license review.

Before adoption, record the exact upstream version, license, maintenance status, known vulnerabilities, platform support, transitive dependencies, and whether the component is optional or required. Prefer adapters over copied or vendored implementations. Do not copy proprietary code or protected assets.

## 11. Release and claim gates

EGIR remains **research only** until code exists. No capability is supported until it has tests, documented supported inputs, known limitations, and reproducible evidence. No superiority claim is permitted until benchmark results are published with corpus hashes and complete methodology. A release must pass the repository's required Linux and Windows checks; macOS CI is not part of the project matrix unless project policy is explicitly changed.
