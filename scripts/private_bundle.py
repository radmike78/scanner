"""Assemble a private Linux evaluation bundle. No automatic signing or publishing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from build_evidence import command
import cli_provenance as cli
import platform_image as platform


ARCHIVE = "krino-linux-amd64.zip"
PROOF = "krino-linux-amd64.intoto.json"
GUIDES = ("cli-build", "platform-storage", "assessment-console", "collection",
          "operator", "feeds", "release-readiness", "deployment-release-gates")
README = """Krino private Linux amd64 evaluation bundle
Source revision {revision}

The builder does not sign or publish software. Require independent approval
and offline verification of the outer statement before extraction. The
internal SHA256SUMS is for transfer checks only. This archive contains the
CLI, the PostgreSQL assessment service binary and its OCI image, linked
module inventories, unsigned statements, license files, deployment examples
and selected guides. See docs/release-readiness.md before evaluation.
Use the matching trusted checkout for verification tools. Deployment
requires separate infrastructure, credentials and approved content.
No production authorization, feeds, scanner tools or database are included.
"""


def statement(directory, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("full approved git revision required")
    recipe = f"{cli.REPO}/blob/{revision}/scripts/private_bundle.py"
    doc = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": ARCHIVE, "digest": {"sha256": cli.digest(directory / ARCHIVE)}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": recipe,
                "externalParameters": {"source": cli.REPO, "revision": revision, "target": "linux/amd64"},
                "resolvedDependencies": [{"uri": "git+" + cli.REPO, "digest": {"gitCommit": revision}}],
            },
            "runDetails": {"builder": {"id": recipe}},
        },
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def linked_notices(root):
    modules = set()
    for name in (cli.BOM, platform.BOM):
        doc = json.loads((root / name).read_bytes())
        modules.update(item["name"] for item in doc["components"])
    for name in sorted(modules):
        if name == "stdlib":
            directory = Path(command("go", "env", "GOROOT"))
        else:
            directory = Path(command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", name))
        if not directory.is_absolute():
            raise ValueError("missing linked module directory")
        notices = [f for f in directory.iterdir() if f.is_file() and
                   f.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "COPYRIGHT", "PATENTS"))]
        if not any(f.name.upper().startswith(("LICENSE", "COPYING")) for f in notices):
            raise ValueError("manual license review required for " + name)
        for item in notices:
            yield "licenses/" + name + "/" + item.name, item


def check_statements(root, revision):
    expected = cli.statement(revision, cli.digest(root / "krino"), cli.digest(root / cli.BOM))
    if (root / cli.PROVENANCE).read_bytes() != expected:
        raise ValueError("CLI changed during staging")
    if (root / platform.PROOF).read_bytes() != platform.statement(root, revision):
        raise ValueError("service changed during staging")


def pack(root, destination, revision):
    names = ("krino", cli.BOM, cli.PROVENANCE, platform.APP, platform.BOM, platform.PROOF, platform.IMAGE)
    files = {name: root / name for name in names}
    files.update(linked_notices(root))
    # Do not glob an administrator's working tree or stage ignored credentials.
    tracked = command("git", "ls-files", "--", "deploy/platform").splitlines()
    for name in ["LICENSE", *tracked, *("docs/" + item + ".md" for item in GUIDES),
                 "scripts/render_platform.sh"]:
        files[name] = Path(name)
    checksums = []
    with zipfile.ZipFile(destination, "x") as archive:
        def add(name, raw):
            if (not re.fullmatch(r"[A-Za-z0-9_.+/-]+", name)
                    or any(p in ("", ".", "..") for p in name.split("/"))):
                raise ValueError("unsafe package path")
            mode = 0o500 if name in ("krino", platform.APP) or name.endswith(".sh") else 0o400
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
            checksums.append(hashlib.sha256(raw).hexdigest() + "  " + name + "\n")

        add("README.txt", README.format(revision=revision).encode())
        for name, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file():
                raise ValueError("expected regular input")
            add(name, path.read_bytes())
        add("SHA256SUMS", "".join(checksums).encode())


def build(directory):
    if (not directory.is_absolute() or directory.is_symlink() or not directory.is_dir()
            or directory.stat().st_mode & 0o077 or any(directory.iterdir())):
        raise ValueError("use an absolute, empty, private directory")
    os.environ.update(GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOFLAGS="")
    revision = command("git", "rev-parse", "HEAD")
    subprocess.run(["go", "mod", "verify"], check=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        root = Path(tmp)
        platform.build(root)
        cli.build(root)
        shutil.copyfile("bin/krino", root / "krino")
        check_statements(root, revision)
        pack(root, root / ARCHIVE, revision)
        check_statements(root, revision)
        if command("git", "rev-parse", "HEAD") != revision or command("git", "status", "--porcelain"):
            raise ValueError("checkout changed")
        (root / PROOF).write_bytes(statement(root, revision))
        os.link(root / ARCHIVE, directory / ARCHIVE)
        os.link(root / PROOF, directory / PROOF)
    print("Unsigned bundle", revision, cli.digest(directory / ARCHIVE))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest="operation", required=True)
    modes.add_parser("build").add_argument("directory", type=Path)
    verify = modes.add_parser("verify")
    verify.add_argument("directory", type=Path)
    verify.add_argument("--revision", required=True)
    verify.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.operation == "build":
        build(args.directory)
    else:
        cli.verify_signature(args.directory, PROOF, args.public_key, statement(args.directory, args.revision))
        print("Verified signed private bundle and source revision")
