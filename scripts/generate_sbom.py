"""Generate an SPDX 2.3 SBOM from locked Cargo metadata."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from typing import Any


def _package_id(name: str, version: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}")
    return "SPDXRef-Package-" + safe


def build_sbom(metadata: dict[str, Any], lock_data: dict[str, Any], source_commit: str, created: str, lock_digest: str) -> dict[str, Any]:
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        raise ValueError("cargo metadata does not contain a package list")

    lock_packages = {
        (item.get("name"), item.get("version")): item
        for item in lock_data.get("package", [])
        if isinstance(item, dict)
    }
    package_ids: dict[str, str] = {}
    spdx_packages: list[dict[str, Any]] = []

    for package in packages:
        name, version = package.get("name"), package.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise ValueError("Cargo package is missing name or version")
        ref = _package_id(name, version)
        if ref in package_ids.values():
            raise ValueError(f"SPDX package identifier collision: {ref}")
        package_ids[f"{name}@{version}"] = ref
        source = package.get("source") or ""
        download_location = (
            f"https://crates.io/crates/{name}/{version}"
            if source.startswith("registry+") and "crates.io" in source
            else "NOASSERTION"
        )
        item: dict[str, Any] = {
            "name": name,
            "SPDXID": ref,
            "versionInfo": version,
            "downloadLocation": download_location,
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": package.get("license") or "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "LIBRARY",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:cargo/{name}@{version}",
                }
            ],
        }
        locked = lock_packages.get((name, version))
        if locked and isinstance(locked.get("checksum"), str):
            item["checksums"] = [{"algorithm": "SHA256", "checksumValue": locked["checksum"]}]
        spdx_packages.append(item)

    relationships: list[dict[str, str]] = []
    resolve = metadata.get("resolve") or {}
    for node in resolve.get("nodes", []):
        source = package_ids.get(node.get("id", "").split("#")[-1])
        if source is None:
            # Cargo package IDs commonly end in name@version; parse that suffix.
            suffix = node.get("id", "").split("#")[-1]
            source = package_ids.get(suffix)
        if source is None:
            continue
        for dep in node.get("deps", []):
            target = package_ids.get(dep.get("pkg", "").split("#")[-1])
            if target:
                relationships.append({
                    "spdxElementId": source,
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": target,
                })

    workspace_members = metadata.get("workspace_members", [])
    for member in workspace_members:
        suffix = member.split("#")[-1]
        ref = package_ids.get(suffix)
        if ref:
            relationships.append({
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": ref,
            })

    namespace_digest = hashlib.sha256(f"{source_commit}:{lock_digest}".encode()).hexdigest()
    namespace = f"https://spdx.org/spdxdocs/huffman-reverse-intelligence-{namespace_digest}"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "Huffman Reverse Intelligence Rust dependency inventory",
        "documentNamespace": namespace,
        "creationInfo": {
            "created": created,
            "creators": ["Tool: HRI-SBOM-Generator-0.1.0"],
            "comment": f"Source commit: {source_commit}; Cargo.lock SHA-256: {lock_digest}",
        },
        "packages": sorted(spdx_packages, key=lambda item: (item["name"], item["versionInfo"])),
        "relationships": sorted(
            relationships,
            key=lambda item: (item["spdxElementId"], item["relationshipType"], item["relatedSpdxElement"]),
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lockfile", type=Path, default=Path("Cargo.lock"))
    parser.add_argument("--source-commit", default=None)
    args = parser.parse_args()

    try:
        metadata_run = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        metadata = json.loads(metadata_run.stdout)
        lock_bytes = args.lockfile.read_bytes()
        lock_data = tomllib.loads(lock_bytes.decode("utf-8"))
        lock_digest = hashlib.sha256(lock_bytes).hexdigest()
        source_commit = args.source_commit or subprocess.run(
            ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True, timeout=10
        ).stdout.strip()
        created = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        sbom = build_sbom(metadata, lock_data, source_commit, created, lock_digest)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"SBOM_OK packages={len(sbom['packages'])} output={args.output}")
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"SBOM_ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
