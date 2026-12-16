"""Validate the signed Debian security index offline before any build."""
import datetime as dt
from pathlib import Path
import runpy
import tempfile

from provider import DEB, HERE, hashed, require, run

KEYS = {"debian.asc":"844c07d242db37f283afab9d5531270a0550841e90f9f1a9c3bd599722b808b7",
        "bookworm.asc":"74f81645b4e3156d1e9a88c8dd9259271b89c7099d64af89a2a6996b592faa1f"}


def verified(source):
    for name, pin in KEYS.items():
        require(hashed(source/name, 1 << 20) == pin, "untrusted archive key")
    checks = {n: hashed(source/n, 8 << 20) for n in ("InRelease","Packages.xz")}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root/"keys.asc").write_bytes(b"\n".join((source/k).read_bytes() for k in KEYS))
        run("gpg", "--no-options", "--batch", "--homedir", root, "--dearmor", "-o", root/"archive.gpg", root/"keys.asc")
        status = run("gpg", "--no-options", "--batch", "--homedir", root, "--no-default-keyring",
                     "--keyring", root/"archive.gpg", "--status-fd", "1", "--decrypt",
                     "--output", root/"Release", source/"InRelease")
        require(b"[GNUPG:] VALIDSIG 89C87ACEA5DD6B8E6A7068808E9F831205B4BA95 " in status, "missing Debian signature")
        parse = runpy.run_path(str(HERE.parent/"guest/controller.py"))["parse_index"]
        digest, size = parse((root/"Release").read_text(), (source/"Packages.xz").read_bytes(),
                             dict(package_name="passwd", candidate_version="1:4.17.5-0+deb13u1"), dt.datetime.now(dt.UTC))
        require(digest == DEB == hashed(source/"candidate.deb") and (source/"candidate.deb").stat().st_size == size, "wrong package")
    return checks
