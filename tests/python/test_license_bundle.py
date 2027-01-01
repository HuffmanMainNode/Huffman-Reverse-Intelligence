import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from collect_third_party_licenses import collect


class ThirdPartyLicenseTests(unittest.TestCase):
    def test_collects_license_text_and_writes_notice_index(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = root / "vendor" / "sample-1.2.3"
            package.mkdir(parents=True)
            (package / "Cargo.toml").write_text("[package]\nname='sample'\nversion='1.2.3'\n", encoding="utf-8")
            (package / "LICENSE-MIT").write_text("sample license text", encoding="utf-8")
            metadata = {
                "packages": [{
                    "name": "sample", "version": "1.2.3",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "manifest_path": str(package / "Cargo.toml"),
                    "license": "MIT", "repository": "https://example.invalid/sample",
                }]
            }
            archive = root / "THIRD-PARTY-LICENSES.zip"
            notices = root / "THIRD-PARTY-NOTICES.md"
            count = collect(metadata, archive, notices)
            self.assertEqual(count, 1)
            self.assertTrue(archive.is_file())
            self.assertIn("sample", notices.read_text(encoding="utf-8"))

    def test_fails_when_registry_package_has_no_license_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = root / "vendor" / "missing-1.0"
            package.mkdir(parents=True)
            manifest = package / "Cargo.toml"
            manifest.write_text("[package]\nname='missing'\nversion='1.0'\n", encoding="utf-8")
            metadata = {"packages": [{
                "name": "missing", "version": "1.0",
                "source": "registry+https://github.com/rust-lang/crates.io-index",
                "manifest_path": str(manifest), "license": "MIT",
            }]}
            with self.assertRaisesRegex(ValueError, "license text missing"):
                collect(metadata, root / "bundle.zip", root / "notices.md")


if __name__ == "__main__":
    unittest.main()
