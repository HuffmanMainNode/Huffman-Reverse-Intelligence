# HRI and ZERG Ecosystem Integration Map

**Status: proposed integration architecture. No cross-repository runtime integration is implemented by this document.**

Huffman Reverse Intelligence (HRI) should reuse mature, audited capabilities from the existing ZERG ecosystem where their boundaries fit. HRI remains the reverse-engineering analysis workbench; ZERG supplies optional task governance and execution infrastructure.

## Proposed responsibility boundaries

| Capability | Existing component | Proposed HRI use | Current evidence |
|---|---|---|---|
| Task contract, permissions, outputs, budgets | [ZERG-TASK-CONTRACTS](https://github.com/HuffmanMainNode/ZERG-TASK-CONTRACTS) | Express bounded analysis jobs, parser tasks, corpus validation, and review requests | Python schema validator and conflict checker exist |
| Durable task scheduling, leases, dependency state | [ZERG-HIVE-CORE](https://github.com/HuffmanMainNode/ZERG-HIVE-CORE) | Schedule independent analysis stages and worker handoffs | SQLite scheduler, leases, dependency checks, signed receipt acceptance, CLI and tests exist |
| Child-process resource boundaries | [ZERG-RESOURCE-GOVERNOR](https://github.com/HuffmanMainNode/ZERG-RESOURCE-GOVERNOR) | Supervise approved offline parsers and analysis adapters | Local supervisor exists; POSIX CPU/address-space limits; Windows wall-clock process-tree termination only |
| Worker role/skill manifests | [ZERG-WORKER-KIT](https://github.com/HuffmanMainNode/ZERG-WORKER-KIT) | Describe narrow parser, disassembler, decompiler-review, corpus, and verification roles | Manifest schema and examples; no runtime enforcement by this repo |
| Execution continuity and checkpoint lineage | [ZERG-AGENT-CONTINUITY-CENTER](https://github.com/HuffmanMainNode/ZERG-AGENT-CONTINUITY-CENTER) | Preserve job identity, artifact digests, checkpoints, handoffs, and recovery assessments | Documentation/schema foundation only; no production restoration runtime |
| Evidence and project research | [OPEN-RESEARCH-GRID](https://github.com/HuffmanMainNode/OPEN-RESEARCH-GRID) | Maintain source-backed target and capability dossiers | Local registry CLI and tests exist |
| Capability dossier creation | [OPEN-CAPABILITY-LAB](https://github.com/HuffmanMainNode/OPEN-CAPABILITY-LAB) | Capture capability hypotheses, observed behavior, and validation plans | Local dossier CLI and tests exist |

## HRI must own its specialist analysis layer

The following remain HRI responsibilities and must not be delegated to a generic task scheduler:
- immutable artifact intake and SHA-256 identity;
- bounded file-format and architecture identification;
- decoder and decompiler adapters;
- normalized instruction and intermediate representations;
- function, control-flow, data-flow, type, and calling-convention recovery;
- competing reconstruction hypotheses and evidence links;
- differential analysis and benchmark methodology;
- safe offline-by-default artifact handling.

## Proposed execution flow

1. HRI creates an immutable artifact record and evidence manifest.
2. HRI generates a Task Contract for a specific bounded analysis operation.
3. Task Contracts validates scope, permissions, outputs, and resource budgets.
4. Hive schedules eligible tasks, enforces leases/dependencies, and prevents overlapping write paths.
5. Resource Governor supervises the selected adapter process using only limits supported by the current OS backend.
6. The adapter returns structured output and artifact digests; it does not self-approve its result.
7. An independent verifier checks the output against task acceptance criteria and signs a verification receipt.
8. Hive accepts the result only after receipt validation; HRI records the evidence, provenance, warnings, and unresolved hypotheses.
9. Continuity records preserve checkpoint lineage and recovery decisions where the continuity runtime is available.

## Security and correctness boundaries

- A Task Contract is not an OS sandbox. The adapter runtime must enforce filesystem, network, process, and secret boundaries independently.
- Resource Governor currently does not provide network egress isolation, provider cost metering, or filesystem isolation. Windows hard CPU/memory Job Object enforcement is not implemented.
- Hive's signed receipt acceptance verifies a receipt; it does not independently perform the analysis verification.
- The local Hive event table is not a tamper-evident ledger.
- Worker skill manifests are descriptive unless a runtime maps and enforces their permissions.
- No artifact is automatically executed. Static parsing is the default; dynamic analysis requires a separate threat model and disposable isolation design.
- Each dependency requires license, provenance, vulnerability, compatibility, and platform review before HRI bundles or requires it.

## Integration maturity

All links above identify existing repositories, not completed integration. The initial HRI implementation may define narrow adapter interfaces and optional integrations, but must remain usable without a ZERG service or mandatory hosted coordinator. Integration tests must use real local processes and persisted state, not mocks presented as operational functionality.
