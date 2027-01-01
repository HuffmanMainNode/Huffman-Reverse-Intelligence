from __future__ import annotations

import base64
import csv
from hashlib import sha256
import io
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from normalize_wheel import normalize_wheel


class NormalizeWheelTests(unittest.TestCase):
    def _make_wheel(self, path: Path, newline: bytes, timestamp: tuple[int, int, int, int, int, int]) -> None:
        members = {
            "hri_cli/__init__.py": b"VALUE = 1" + newline,
            "hri_cli-0.1.0.dist-info/METADATA": b"Name: hri-cli" + newline + b"Version: 0.1.0" + newline,
            "hri_cli-0.1.0.dist-info/WHEEL": b"Wheel-Version: 1.0" + newline,
            "hri_cli-0.1.0.dist-info/RECORD": b"",
        }
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in members.items():
                info = zipfile.ZipInfo(name, date_time=timestamp)
                archive.writestr(info, content)

    def test_normalizes_line_endings_timestamps_and_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            linux_wheel = root / "linux.whl"
            windows_wheel = root / "windows.whl"
            self._make_wheel(linux_wheel, b"\n", (2027, 1, 1, 1, 0, 0))
            self._make_wheel(windows_wheel, b"\r\n", (2027, 1, 1, 1, 1, 0))

            linux_digest = normalize_wheel(linux_wheel, 1798761600)
            windows_digest = normalize_wheel(windows_wheel, 1798761600)
            self.assertEqual(linux_digest, windows_digest)
            self.assertEqual(linux_wheel.read_bytes(), windows_wheel.read_bytes())

            with zipfile.ZipFile(linux_wheel) as archive:
                record_name = "hri_cli-0.1.0.dist-info/RECORD"
                rows = list(csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))))
                recorded = {row[0]: row[1:] for row in rows}
                for name in archive.namelist():
                    if name == record_name:
                        continue
                    data = archive.read(name)
                    digest = base64.urlsafe_b64encode(sha256(data).digest()).rstrip(b"=").decode("ascii")
                    self.assertEqual(recorded[name], [f"sha256={digest}", str(len(data))])
                self.assertEqual(recorded[record_name], ["", ""])

    def test_rejects_non_wheel(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-a-wheel.zip"
            path.write_bytes(b"not a wheel")
            with self.assertRaises(ValueError):
                normalize_wheel(path, 1798761600)

    def test_rejects_signed_record(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "signed.whl"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("pkg-1.dist-info/RECORD", "")
                archive.writestr("pkg-1.dist-info/RECORD.jws", "signature")
            with self.assertRaises(ValueError):
                normalize_wheel(path, 1798761600)


if __name__ == "__main__":
    unittest.main()
