"""Cardless regression checks for compact CAP selection and size limits."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


def cap_hash(path):
    return subprocess.run([sys.argv[1], "hash", "--sha256", str(path)],
                          capture_output=True, text=True)


def check_hash(path, expected):
    result = cap_hash(path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().lower() == expected.lower()


with tempfile.TemporaryDirectory() as directory:
    fixture = Path(__file__).resolve().parents[1] / "examples/gpshell3/helloworld.cap"
    candidate = Path(directory) / "application.cap"
    shutil.copyfile(fixture, candidate)
    baseline = cap_hash(fixture)
    baseline.check_returncode()
    with ZipFile(candidate, "a", compression=ZIP_DEFLATED) as archive:
        archive.writestr("META-INF/resources.bin", bytes(16 * 1024 * 1024 + 1))
        archive.writestr("metadata/NotHeader.cap", b"optional metadata")
    check_hash(candidate, baseline.stdout.strip())

    # Test the compact component boundary independently of applet installation.
    path = "package/" * 40 + "javacard/Method.cap"
    component = bytes.fromhex("07ffff") + bytes(65535)
    with ZipFile(candidate, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(path, component)
    check_hash(candidate, hashlib.sha256(component).hexdigest())
    with ZipFile(candidate, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(path, component + bytes(1))
    rejected = cap_hash(candidate)
    assert rejected.returncode != 0 and "0x8030F009" in rejected.stderr, rejected.stderr
