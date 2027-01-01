"""Collect exact third-party license texts from Cargo's resolved source packages."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import zipfile
from typing import Any


LICENSE_PREFIXES = ("license", "copying", "notice")


def collect(metadata: dict[str, Any], output: Path, notices: Path) -> int:
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        raise ValueError("cargo metadata does not contain packages")
    entries: list[tuple[str, str, str, Path]] = []
    missing: list[str] = []

    for package in packages:
        source = package.get("source")
        if not source:
            continue
        name, version = package["name"], package["version"]
        manifest = Path(package["manifest_path"])
        root = manifest.parent
        candidates = sorted(
            item for item in root.iterdir()
            if item.is_file()
            and not item.is_symlink()
            and item.name.casefold().startswith(LICENSE_PREFIXES)
        )
        if not candidates:
            missing.append(f"{name} {version}: no LICENSE/COPYING/NOTICE file in {root}")
            continue
        license_expr = package.get("license") or "NOASSERTION"
        repository = package.get("repository") or "not declared"
        entries.extend((name, version, license_expr, item) for item in candidates)

    if missing:
        raise ValueError("third-party license text missing:\n" + "\n".join(missing))

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, version, _, source in entries:
            archive.write(source, f"{name}-{version}/{source.name}")

    lines = [
        "# Third-Party Notices",
        "",
        "License texts below are collected from the exact Cargo registry source archives used by the locked build.",
        "The original package license terms remain controlling; this index is not a replacement for the license files.",
        "",
        "| Package | Version | Declared license | Upstream |",
        "|---|---:|---|---|",
    ]
    for package in sorted(
        (p for p in packages if p.get("source")),
        key=lambda p: (p["name"], p["version"]),
    ):
        lines.append(
            f"| {package['name']} | {package['version']} | {package.get('license') or 'NOASSERTION'} | {package.get('repository') or 'Not declared'} |"
        )
    notices.parent.mkdir(parents=True, exist_ok=True)
    notices.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"LICENSE_BUNDLE_OK files={len(entries)} packages={len({x[0] + '@' + x[1] for x in entries})}")
    return len(entries)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--notices", type=Path, required=True)
    args = parser.parse_args()
    try:
        run = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        collect(json.loads(run.stdout), args.output, args.notices)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"LICENSE_BUNDLE_ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
