"""Produce a private CLI build statement or check an externally signed one."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import build_evidence


REPO = "https://" + build_evidence.PROJECT
FLAGS = ["-trimpath", "-buildvcs=true", "-mod=readonly"]
BOM = "krino.cdx.json"
PROVENANCE = "krino.intoto.json"


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular artifact required")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def statement(revision, binary_digest, sbom_digest):
    if (not re.fullmatch("[a-f0-9]{40}", revision)
            or not all(re.fullmatch("[a-f0-9]{64}", h) for h in (binary_digest, sbom_digest))):
        raise ValueError("invalid build identity")
    recipe = f"{REPO}/blob/{revision}/scripts/cli_provenance.py"
    data = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "krino", "digest": {"sha256": binary_digest}},
            {"name": BOM, "digest": {"sha256": sbom_digest}},
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": recipe,
                "externalParameters": {
                    "source": REPO, "revision": revision, "package": "./cmd/krino",
                    "flags": FLAGS, "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0",
                },
                "resolvedDependencies": [{"uri": "git+" + REPO, "digest": {"gitCommit": revision}}],
            },
            "runDetails": {"builder": {"id": recipe}},
        },
    }
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def build(directory):
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("expected private output directory")
    if build_evidence.command("git", "status", "--porcelain"):
        raise ValueError("build requires a clean tree")
    revision = build_evidence.command("git", "rev-parse", "HEAD")
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0",
               GOTOOLCHAIN="local", GOFLAGS="", GOWORK="off", GOENV="off")
    binary = Path("bin/krino")
    subprocess.run(["go", "build", *FLAGS, "-o", str(binary), "./cmd/krino"], env=env, check=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        tmp_bom = Path(tmp) / BOM
        build_evidence.main(tmp_bom)
        doc = json.loads(tmp_bom.read_bytes())
        component = doc["metadata"]["component"]
        actual = digest(binary)
        if (component["version"] != revision
                or component["hashes"] != [{"alg": "SHA-256", "content": actual}]):
            raise ValueError("binary changed after inventory")
        record = statement(revision, actual, digest(tmp_bom))
        with (directory / BOM).open("xb") as out:
            out.write(tmp_bom.read_bytes())
        with (directory / PROVENANCE).open("xb") as out:
            out.write(record)


def verify(directory, revision, key):
    expected = statement(revision, digest(directory / "krino"), digest(directory / BOM))
    verify_signature(directory, PROVENANCE, key, expected)


def verify_signature(directory, name, key, expected):
    # Only the pinned public key and expected revision are trust inputs.
    # Neither paths nor algorithms are read from untrusted evidence.
    evidence = directory / name
    signature = directory / (name + ".sig")
    if any(p.is_symlink() or not p.is_file() or p.stat().st_size > 16384
           for p in [evidence, signature, key]) or signature.stat().st_size != 64:
        raise ValueError("invalid evidence, signature or public key")
    spki = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"],
                          capture_output=True, check=True, timeout=15).stdout
    # RFC 8410 SubjectPublicKeyInfo with id-Ed25519 and 32 key bytes.
    if len(spki) != 44 or not spki.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("expected Ed25519 public key")
    if evidence.read_bytes() != expected:
        raise ValueError("unexpected statement, revision or artifact digest")
    # Use the exact bytes compared above, without reopening the statement.
    with tempfile.TemporaryDirectory() as tmp:
        checked = Path(tmp) / "checked"
        checked.write_bytes(expected)
        public = Path(tmp) / "key.der"
        public.write_bytes(spki)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(public),
                        "-rawin", "-in", str(checked), "-sigfile", str(signature)],
                       check=True, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest="operation", required=True)
    modes.add_parser("build").add_argument("directory", type=Path)
    check = modes.add_parser("verify")
    check.add_argument("directory", type=Path)
    check.add_argument("--revision", required=True)
    check.add_argument("--public-key", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.operation == "build":
        build(args.directory)
    else:
        verify(args.directory, args.revision, args.public_key)
        print("Verified CLI, SBOM, revision and detached signature")
