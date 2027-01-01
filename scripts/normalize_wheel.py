"""Normalize a pure-Python wheel for deterministic cross-platform packaging."""

from __future__ import annotations

import argparse
import base64
import csv
from datetime import datetime, timezone
from hashlib import sha256
import io
import os
from pathlib import Path
import tempfile
import zipfile


TEXT_SUFFIXES = {".py", ".txt", ".md", ".json", ".toml", ".yml", ".yaml", ".cfg", ".ini"}


def _normalize_text(name: str, data: bytes) -> bytes:
    path = Path(name)
    is_dist_info_text = ".dist-info/" in name and (
        path.name in {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt"}
        or "licenses/" in name
    )
    if path.suffix.lower() in TEXT_SUFFIXES or is_dist_info_text:
        return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return data


def normalize_wheel(wheel_path: Path, source_date_epoch: int) -> str:
    """Rewrite a wheel with normalized text, stable metadata, and a correct RECORD."""
    if not wheel_path.is_file() or wheel_path.suffix != ".whl":
        raise ValueError("input must be an existing .whl file")

    timestamp = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc)
    if timestamp.year < 1980:
        raise ValueError("SOURCE_DATE_EPOCH must map to year 1980 or later")
    zip_time = (
        timestamp.year,
        timestamp.month,
        timestamp.day,
        timestamp.hour,
        timestamp.minute,
        timestamp.second - timestamp.second % 2,
    )

    entries: dict[str, bytes] = {}
    record_paths: list[str] = []
    with zipfile.ZipFile(wheel_path, "r") as source:
        for info in source.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.endswith(".dist-info/RECORD"):
                record_paths.append(name)
                continue
            if name.endswith((".dist-info/RECORD.jws", ".dist-info/RECORD.p7s")):
                raise ValueError("signed wheel RECORD cannot be normalized")
            if name in entries:
                raise ValueError(f"duplicate wheel member: {name}")
            entries[name] = _normalize_text(name, source.read(info))

    if len(record_paths) != 1:
        raise ValueError(f"expected exactly one .dist-info/RECORD, found {len(record_paths)}")
    record_path = record_paths[0]

    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name in sorted(entries):
        digest = base64.urlsafe_b64encode(sha256(entries[name]).digest()).rstrip(b"=").decode("ascii")
        writer.writerow((name, f"sha256={digest}", str(len(entries[name]))))
    writer.writerow((record_path, "", ""))
    entries[record_path] = output.getvalue().encode("utf-8")

    wheel_path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=wheel_path.name + ".", suffix=".tmp", dir=wheel_path.parent)
    os.close(fd)
    temp_path = Path(temp_name)
    try:
        # Stored entries avoid zlib-version differences across operating systems.
        with zipfile.ZipFile(temp_path, "w", compression=zipfile.ZIP_STORED) as target:
            for name in sorted(entries):
                info = zipfile.ZipInfo(name, date_time=zip_time)
                info.compress_type = zipfile.ZIP_STORED
                info.create_system = 3
                info.external_attr = (0o100644 & 0xFFFF) << 16
                info.internal_attr = 0
                info.extra = b""
                info.comment = b""
                target.writestr(info, entries[name])
        os.replace(temp_path, wheel_path)
    finally:
        if temp_path.exists():
            temp_path.unlink()

    return sha256(wheel_path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument(
        "--source-date-epoch",
        type=int,
        default=int(os.environ.get("SOURCE_DATE_EPOCH", "0")),
    )
    args = parser.parse_args()
    try:
        digest = normalize_wheel(args.wheel, args.source_date_epoch)
        print(f"WHEEL_NORMALIZED_OK sha256={digest} file={args.wheel}")
        return 0
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"WHEEL_NORMALIZATION_ERROR: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
