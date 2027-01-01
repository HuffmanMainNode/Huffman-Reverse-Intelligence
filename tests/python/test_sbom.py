import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from generate_sbom import build_sbom


class SbomTests(unittest.TestCase):
    def test_builds_spdx_inventory_with_dependency_relationships(self):
        metadata = {
            "packages": [
                {"name": "hri-core", "version": "0.1.0", "license": "Apache-2.0", "repository": None},
                {"name": "sha2", "version": "0.11.3", "license": "MIT OR Apache-2.0", "repository": "https://github.com/RustCrypto/hashes", "source": "registry+https://github.com/rust-lang/crates.io-index"},
            ],
            "resolve": {
                "nodes": [
                    {"id": "path+file:///workspace#hri-core@0.1.0", "deps": [
                        {"pkg": "registry+https://github.com/rust-lang/crates.io-index#sha2@0.11.3"}
                    ]},
                    {"id": "registry+https://github.com/rust-lang/crates.io-index#sha2@0.11.3", "deps": []},
                ]
            },
            "workspace_members": ["path+file:///workspace#hri-core@0.1.0"],
        }
        lock = {
            "package": [
                {"name": "sha2", "version": "0.11.3", "checksum": "a" * 64},
                {"name": "hri-core", "version": "0.1.0"},
            ]
        }
        result = build_sbom(metadata, lock, "b" * 40, "2027-01-01T00:00:00Z", "c" * 64)
        self.assertEqual(result["spdxVersion"], "SPDX-2.3")
        self.assertEqual(len(result["packages"]), 2)
        self.assertTrue(any(r["relationshipType"] == "DEPENDS_ON" for r in result["relationships"]))
        self.assertTrue(any(r["relationshipType"] == "DESCRIBES" for r in result["relationships"]))
        sha = next(p for p in result["packages"] if p["name"] == "sha2")
        self.assertEqual(sha["checksums"][0]["checksumValue"], "a" * 64)
        self.assertEqual(sha["downloadLocation"], "https://crates.io/crates/sha2/0.11.3")


if __name__ == "__main__":
    unittest.main()
