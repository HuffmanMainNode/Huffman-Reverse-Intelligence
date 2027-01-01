# Decoder engine evaluation — T-0002

**Decision:** Capstone is the preferred first decoder integration candidate.  
**Status:** SELECTED FOR SPIKE; not integrated into HRI yet.  
**Evaluation date:** 2027-01-01

## 1. Why this is the next gate

The current HRI public implementation identifies and inspects ELF/PE metadata but does not decode instructions. A useful reverse-engineering workflow needs architecture-aware instruction records while preserving undecodable bytes and uncertainty.

The first decoder must be:
- Cross-platform on Linux and Windows, matching the project's runner policy.
- Multi-architecture and usable from Rust.
- Available under an open license with reproducible dependency provenance.
- Bounded and deterministic over caller-provided byte slices.
- Able to expose instruction addresses, byte lengths, bytes, mnemonic, operands, and decode failures.
- Optional or feature-gated until the binary-size and build costs are understood.

## 2. Candidate comparison

| Candidate | Strength | Cost / concern | Decision |
|---|---|---|---|
| Capstone Rust binding | High-level Rust API; multi-architecture; supports Windows/Linux; instruction detail and architecture-neutral access; MIT Rust binding with bundled Capstone BSD license | Native C code compiled through `cc`; build matrix and exact bundled license texts need validation; decoder output is not a CFG or decompiler | **Preferred spike** |
| LLVM MC | Broad LLVM target ecosystem; Apache-2.0 with LLVM exception | Much heavier toolchain/runtime integration; packaging and API surface more complex | Keep as later alternative / differential oracle |
| Rizin | Full open-source reverse-engineering framework and CLI | Larger external engine boundary; separate install and adapter/provenance requirements | Optional external-engine adapter, not embedded dependency |
| Ghidra | Full open-source reverse-engineering suite and decompiler | Java-based application ecosystem; HRI should interoperate rather than duplicate its entire scope | Optional external-engine adapter / reference engine |

## 3. Capstone evidence

The Rust `capstone` crate 0.14.0 provides a high-level API and documents Linux, Windows, and FreeBSD support; its minimum Rust version is 1.81. The crate's own Cargo manifest declares MIT. It depends on `capstone-sys` 0.18.0, which builds the bundled Capstone C implementation using the `cc` crate. The upstream Capstone project is distributed under a BSD license and documents support for many instruction-set families, including x86, ARM/AArch64, MIPS, PowerPC, RISC-V, SystemZ, and BPF.

Sources:
- https://docs.rs/crate/capstone/0.14.0
- https://docs.rs/crate/capstone/0.14.0/source/Cargo.toml.orig
- https://docs.rs/crate/capstone-sys/0.18.0/source/README.md
- https://github.com/capstone-engine/capstone
- https://docs.rs/capstone/latest/capstone/struct.Capstone.html

These are project/package documentation claims, not independent correctness or performance measurements.

## 4. Proposed integration contract

Do not expose Capstone-specific types outside the adapter. Define an HRI-owned, versioned instruction record:

- `schema_version`
- `artifact_sha256`
- `architecture`
- `endianness`
- `address`
- `file_offset`
- `bytes_hex`
- `byte_length`
- `mnemonic`
- `operands`
- `decoder_id`
- `decoder_version`
- `decode_status`
- `warnings`

A decode response should include the exact input byte range, start address, mode, count/byte limits, decoded instructions, undecoded tail, and provenance. The adapter must never silently skip undecodable bytes or infer a function boundary.

## 5. Spike acceptance gates

1. Add the dependency behind a Cargo feature; no default behavior change until validated.
2. Pin exact crate versions in Cargo.lock.
3. Verify MIT binding and BSD bundled-engine license texts appear in third-party license collection.
4. Build and test on Ubuntu and Windows; do not add macOS runners.
5. Decode synthetic x86-64, AArch64, and RISC-V fixtures with known bytes and expected instruction records.
6. Test empty input, truncated instructions, invalid mode, unsupported architecture, high instruction counts, and configured byte/instruction caps.
7. Ensure every byte is accounted for as decoded or explicitly undecoded.
8. Compare results against independently generated reference outputs; preserve mismatches.
9. Measure binary size, build duration, memory, and throughput before deciding whether the dependency should be default or optional.

## 6. Explicit limits

Capstone is an instruction decoder, not a decompiler, function recovery engine, CFG builder, malware classifier, debugger, or sandbox. HRI must build and validate those capabilities separately. Do not claim parity with Ghidra or IDA based on a successful disassembly spike.
