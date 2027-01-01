# HRI Benchmark and Differential Evaluation Plan

**Status: methodology proposal — no benchmark has been run and no comparative performance claim is made.**

This document defines how HRI may be evaluated against established reverse-engineering tools. A benchmark result is meaningful only when the artifact corpus, ground truth, tool versions, settings, hardware, operating system, and scoring rules are published.

## 1. Evaluation principles

- Compare specific tasks and supported architectures, not broad product reputations.
- Separate correctness, coverage, speed, resource use, stability, and analyst usability.
- Never score an unknown answer as correct.
- Preserve tool failures, timeouts, unsupported inputs, and incomplete outputs in the results.
- Do not compare different input sets or materially different configurations.
- Publish scripts, fixture hashes, expected outputs, raw measurements, and limitations.
- Use only owned, synthetic, public-domain, or explicitly redistributable test artifacts.
- Do not execute test artifacts on the host. Dynamic evaluation requires a separately reviewed disposable isolation design.

## 2. Candidate comparison systems

Candidate baselines, subject to current release, license, platform, and dependency review:
- Ghidra (including SLEIGH-based analysis and decompiler)
- Rizin / rz-bin / rz-analysis
- Capstone (instruction decoding baseline, not a full decompiler)
- LLVM MC / object tooling (component-level baseline)
- angr (program analysis framework; task-specific comparison only)

These tools have different scopes. Do not present them as interchangeable products or compare a component's result against an entire suite without qualification.

## 3. Corpus design

Build a versioned corpus with:
- small compiler-generated fixtures for each supported ISA and object format;
- multiple optimization levels and compiler families;
- stripped and unstripped variants;
- functions with known control-flow and data-flow ground truth;
- malformed, truncated, overlapping, and adversarial parser inputs;
- legal firmware and embedded samples only where redistribution rights are explicit.

Each fixture record should include SHA-256, origin and license, build recipe, compiler/version/flags, architecture, format, expected metadata, and known limitations.

## 4. Metrics

| Area | Metric | Ground truth |
|---|---|---|
| Format identification | Exact format/architecture accuracy; false-positive rate | Fixture metadata |
| Instruction decoding | Correct instruction boundaries and semantics | Assembler/compiler source and independent decoder |
| Function recovery | Precision, recall, F1 for function boundaries | Symbols and manually reviewed fixtures |
| Control-flow recovery | Basic-block and edge precision/recall | Compiler/debug metadata plus review |
| Decompilation | Semantic equivalence on generated test inputs; structural review | Original source and reproducible tests |
| Data-flow recovery | Def-use and dependency edge precision/recall | Source/IR ground truth |
| Stability | Crashes, hangs, malformed-input rejection | Instrumented repeated runs |
| Efficiency | Wall time, CPU, peak memory, throughput | Same controlled host and configuration |
| Explainability | Provenance completeness and reproducibility | Required evidence-manifest fields |

Do not collapse all metrics into a single score until weighting is preregistered and sensitivity analysis is published.

## 5. Experimental controls

For every run, record:
- source commit and build identifier;
- tool and adapter versions;
- OS, kernel, CPU, memory, and relevant environment;
- exact command line and configuration;
- fixture digest;
- start/end timestamps and exit status;
- output digest, warnings, timeout, and resource use.

Use repeated runs for timing and report median and spread. Pin CPU/resource constraints where practical. Separate cold-start and warm-cache results.

## 6. Differential analysis

When tools disagree:
1. preserve each raw output;
2. normalize only fields with documented semantics;
3. classify the disagreement (format, decode, boundary, CFG, type, data-flow, decompiler);
4. identify whether the fixture has authoritative ground truth;
5. resolve only with independent evidence;
6. retain unresolved contradictions in the evidence graph.

Agreement among tools is not proof of correctness; correlated dependencies and shared assumptions can produce correlated errors.

## 7. Release gate for comparative claims

A claim such as “faster,” “more accurate,” or “rivals Ghidra” requires:
- a named task and supported input scope;
- a published, licensed corpus and reproducible scripts;
- comparable baseline configurations;
- all failures and unsupported cases disclosed;
- independent reproduction or review;
- a statement of statistical and methodological limitations.

Until those conditions are met, describe HRI as an experimental project with a research objective, not as a Ghidra replacement or superior engine.
