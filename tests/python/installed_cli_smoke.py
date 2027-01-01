"""Smoke-test the installed Python entrypoint against the packaged Rust binary."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main() -> int:
    repository = Path(__file__).resolve().parents[2]
    executable = "hri-core.exe" if os.name == "nt" else "hri-core"
    core_binary = repository / "target" / "release" / executable
    if not core_binary.is_file():
        raise SystemExit(f"missing release core binary: {core_binary}")

    hri = shutil.which("hri")
    if not hri:
        raise SystemExit("installed hri console script was not found on PATH")

    env = os.environ.copy()
    env["HRI_CORE_BIN"] = str(core_binary)

    version = subprocess.run(
        [hri, "--version"], env=env, check=True, capture_output=True, text=True
    )
    if "0.1.0" not in version.stdout:
        raise SystemExit(f"unexpected CLI version output: {version.stdout!r}")

    with tempfile.TemporaryDirectory(prefix="hri-install-smoke-") as folder:
        sample = Path(folder) / "sample.elf"
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[4] = 2  # ELFCLASS64
        header[5] = 1  # ELFDATA2LSB
        header[6] = 1  # EV_CURRENT
        header[16:18] = (2).to_bytes(2, "little")
        header[18:20] = (62).to_bytes(2, "little")
        header[20:24] = (1).to_bytes(4, "little")
        header[52:54] = (64).to_bytes(2, "little")
        sample.write_bytes(header + b"HRI install smoke fixture")
        inspected = subprocess.run(
            [hri, "inspect", str(sample), "--max-bytes", "1024"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        manifest = json.loads(inspected.stdout)
        if manifest["artifact"]["detected_signature"] != "elf64_le":
            raise SystemExit("installed CLI did not identify ELF fixture")
        if manifest["artifact"]["size_bytes"] != sample.stat().st_size:
            raise SystemExit("installed CLI reported an incorrect file size")
        if manifest["analysis"]["sample_executed"] or manifest["analysis"]["network_accessed"]:
            raise SystemExit("installed CLI reported prohibited analysis activity")

        elf_info = subprocess.run(
            [hri, "elf-info", str(sample), "--max-bytes", "1024"],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        structural = json.loads(elf_info.stdout)
        if structural["analysis"]["class"] != "ELF64":
            raise SystemExit("installed CLI did not parse ELF64 metadata")
        if structural["analysis"]["machine_id"] != 62:
            raise SystemExit("installed CLI returned an incorrect ELF machine ID")

    print("INSTALLED_CLI_SMOKE_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
