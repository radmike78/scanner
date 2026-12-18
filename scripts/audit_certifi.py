"""Prepare the inert offline console regression pair from reviewed local inputs."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import zipfile

from platform_image import make_image


WHEELS = {
    "2024.6.2": "ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56",
    "2026.11.20": "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f",
}
GHSA = "GHSA-248v-346w-9cwc"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("oversized input")
    return raw


def prepare(args):
    data = read(args.records, 4 << 20)
    if digest(data) != args.records_sha256:
        raise ValueError("advisory bundle mismatch")
    records = json.loads(data)
    matches = []
    for entry in records["entries"]:
        for item in entry.get("github_osv", []):
            raw = base64.b64decode(item, validate=True)
            advisory = json.loads(raw)
            if advisory["id"] == GHSA and "CVE-2024-39689" in advisory["aliases"]:
                matches.append(raw)
    if len(matches) != 1:
        raise ValueError("expected one certifi advisory")
    root = args.output
    root.mkdir(mode=0o700)
    with zipfile.ZipFile(root / "PyPI.zip", "x") as archive:
        archive.writestr(zipfile.ZipInfo(GHSA + ".json"), matches[0])
    feed = dict(issued=records["retrieved"], expires=records["expires"], ecosystem="PyPI",
                sha256=digest((root / "PyPI.zip").read_bytes()))
    images = []
    for version, pin in WHEELS.items():
        wheel = read(args.wheels / f"certifi-{version}-py3-none-any.whl", 1 << 20)
        if digest(wheel) != pin:
            raise ValueError("wheel mismatch")
        with zipfile.ZipFile(io.BytesIO(wheel)) as package:
            files = {"usr/local/lib/python3.12/site-packages/" + name: package.read(name)
                     for name in package.namelist() if not name.endswith("/")}
        image, manifest, _ = make_image(files, "0" * 40)
        (root / (manifest[7:] + ".tar")).write_bytes(image)
        images.append(dict(application="Certifi offline lab " + version,
                           digest=manifest, platform="linux/amd64"))
    policy = dict(tenant="local", expires=records["expires"], images=images, feeds=dict(krino=feed))
    raw = json.dumps(policy, indent=2).encode()
    (root / "policy.json").write_bytes(raw)
    print(digest(raw))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("records", "wheels", "output"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--records-sha256", required=True)
    prepare(parser.parse_args())
