from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import shutil


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hri")
    parser.add_argument("--version", action="version", version="hri 0.1.0")
    subparsers = parser.add_subparsers(dest="command", required=True)
    inspect = subparsers.add_parser("inspect", help="hash and identify a local file")
    inspect.add_argument("path", type=Path)
    inspect.add_argument("--max-bytes", type=int, default=268_435_456)
    elf_info = subparsers.add_parser("elf-info", help="parse bounded ELF structural metadata")
    elf_info.add_argument("path", type=Path)
    elf_info.add_argument("--max-bytes", type=int, default=67_108_864)

    pe_info = subparsers.add_parser("pe-info", help="parse bounded PE/COFF header metadata")
    pe_info.add_argument("path", type=Path)
    pe_info.add_argument("--max-bytes", type=int, default=67_108_864)
    return parser


def _core_command(repo_root: Path) -> list[str]:
    configured = os.environ.get("HRI_CORE_BIN")
    if configured:
        return [configured]
    core_manifest = repo_root / "core" / "Cargo.toml"
    if core_manifest.is_file():
        return [
            "cargo", "run", "--quiet", "--manifest-path", str(core_manifest), "--"
        ]
    installed = shutil.which("hri-core")
    if installed:
        return [installed]
    raise RuntimeError("E_CORE_NOT_FOUND: set HRI_CORE_BIN or install hri-core on PATH")


def run_inspect(path: Path, max_bytes: int, repo_root: Path) -> dict:
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0:
        raise ValueError("max-bytes must be a non-negative integer")
    # Make the path absolute without resolving symlinks; the Rust core must see
    # the final path component and enforce its own no-follow policy.
    target_path = Path(os.path.abspath(os.path.expanduser(str(path))))
    command = _core_command(repo_root) + [
        "inspect",
        str(target_path),
        str(max_bytes),
    ]
    completed = subprocess.run(
        command,
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=os.environ.copy(),
    )
    if completed.returncode != 0:
        code = completed.stderr.strip().splitlines()[-1] if completed.stderr.strip() else "E_CORE"
        raise RuntimeError(code)
    fields = completed.stdout.splitlines()
    if len(fields) != 4 or fields[0] != "HRI1":
        raise RuntimeError("E_CORE_PROTOCOL")
    _, digest, size_text, signature = fields
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise RuntimeError("E_CORE_PROTOCOL")
    if not size_text.isdecimal():
        raise RuntimeError("E_CORE_PROTOCOL")
    if signature not in {"elf32_le", "elf32_be", "elf64_le", "elf64_be", "elf_invalid", "pe_or_dos_mz", "pdf", "zip", "gzip", "macho_or_fat", "unknown"}:
        raise RuntimeError("E_CORE_PROTOCOL")
    size = int(size_text)
    return {
        "manifest_version": "1.0",
        "tool_version": "0.1.0",
        "intake_timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "artifact": {
            "path": str(path),
            "size_bytes": size,
            "sha256": digest,
            "detected_signature": signature,
        },
        "analysis": {
            "mode": "static-read-only",
            "sample_executed": False,
            "network_accessed": False,
        },
    }



def run_elf_info(path: Path, max_bytes: int, repo_root: Path) -> dict:
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ValueError("max-bytes must be a positive integer")
    if max_bytes > 67_108_864:
        raise ValueError("ELF parser max-bytes cannot exceed 67108864")
    target_path = Path(os.path.abspath(os.path.expanduser(str(path))))
    command = _core_command(repo_root) + ["elf-info", str(target_path), str(max_bytes)]
    completed = subprocess.run(
        command,
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=os.environ.copy(),
    )
    if completed.returncode != 0:
        code = completed.stderr.strip().splitlines()[-1] if completed.stderr.strip() else "E_CORE"
        raise RuntimeError(code)
    fields = completed.stdout.splitlines()
    if len(fields) != 10 or fields[0] != "HRI-ELF1":
        raise RuntimeError("E_ELF_PROTOCOL")
    _, elf_class, endianness, machine, object_type, entry, phnum, shnum, symnum, dynsymnum = fields
    if elf_class not in {"ELF32", "ELF64"} or endianness not in {"little", "big"}:
        raise RuntimeError("E_ELF_PROTOCOL")
    if any(not value.isdecimal() for value in (machine, object_type, phnum, shnum, symnum, dynsymnum)):
        raise RuntimeError("E_ELF_PROTOCOL")
    if not entry.startswith("0x") or not entry[2:] or any(ch not in "0123456789abcdefABCDEF" for ch in entry[2:]):
        raise RuntimeError("E_ELF_PROTOCOL")
    return {
        "manifest_version": "1.0",
        "tool_version": "0.1.0",
        "intake_timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "artifact": {"path": str(path)},
        "analysis": {
            "mode": "static-read-only",
            "format": "ELF",
            "class": elf_class,
            "endianness": endianness,
            "machine_id": int(machine),
            "object_type_id": int(object_type),
            "entry_point": entry.lower(),
            "program_header_count": int(phnum),
            "section_header_count": int(shnum),
            "symbol_count": int(symnum),
            "dynamic_symbol_count": int(dynsymnum),
            "sample_executed": False,
            "network_accessed": False,
        },
    }


def run_pe_info(path: Path, max_bytes: int, repo_root: Path) -> dict:
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ValueError("max-bytes must be a positive integer")
    if max_bytes > 67_108_864:
        raise ValueError("PE parser max-bytes cannot exceed 67108864")
    target_path = Path(os.path.abspath(os.path.expanduser(str(path))))
    command = _core_command(repo_root) + ["pe-info", str(target_path), str(max_bytes)]
    completed = subprocess.run(
        command,
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=os.environ.copy(),
    )
    if completed.returncode != 0:
        code = completed.stderr.strip().splitlines()[-1] if completed.stderr.strip() else "E_CORE"
        raise RuntimeError(code)
    fields = completed.stdout.splitlines()
    if len(fields) != 9 or fields[0] != "HRI-PE1":
        raise RuntimeError("E_PE_PROTOCOL")
    _, pe_class, machine, sections, characteristics, entry, image_base, subsystem, symbol_count = fields
    if pe_class not in {"PE32", "PE32+"}:
        raise RuntimeError("E_PE_PROTOCOL")
    if any(not value.isdecimal() for value in (machine, sections, characteristics, subsystem, symbol_count)):
        raise RuntimeError("E_PE_PROTOCOL")
    for value in (entry, image_base):
        if not value.startswith("0x") or not value[2:] or any(ch not in "0123456789abcdefABCDEF" for ch in value[2:]):
            raise RuntimeError("E_PE_PROTOCOL")
    return {
        "manifest_version": "1.0",
        "tool_version": "0.1.0",
        "intake_timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "artifact": {"path": str(path)},
        "analysis": {
            "mode": "static-read-only",
            "format": "PE",
            "class": pe_class,
            "machine_id": int(machine),
            "section_count": int(sections),
            "characteristics": int(characteristics),
            "entry_point_rva": entry.lower(),
            "image_base": image_base.lower(),
            "subsystem_id": int(subsystem),
            "coff_symbol_count": int(symbol_count),
            "sample_executed": False,
            "network_accessed": False,
        },
    }

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result = run_inspect(args.path, args.max_bytes, Path(__file__).resolve().parents[2])
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
        if args.command == "elf-info":
            result = run_elf_info(args.path, args.max_bytes, Path(__file__).resolve().parents[2])
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0

        if args.command == "pe-info":
            result = run_pe_info(args.path, args.max_bytes, Path(__file__).resolve().parents[2])
            print(json.dumps(result, sort_keys=True, separators=(",", ":")))
            return 0
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
