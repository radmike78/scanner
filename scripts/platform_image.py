"""Build a deterministic private Linux amd64 OCI archive and offline evidence."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

import build_evidence
from cli_provenance import FLAGS, REPO, digest, verify_signature

APP = "krino-platform"
IMAGE = APP + ".oci.tar"
BOM = APP + ".cdx.json"
PROOF = APP + ".intoto.json"
OCI = "application/vnd.oci.image."


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def pack(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o555 if name == APP else 0o444
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


def make_image(files, revision):
    entries = {"oci-layout": encode({"imageLayoutVersion": "1.0.0"})}

    def blob(kind, data):
        sha = hashlib.sha256(data).hexdigest()
        entries["blobs/sha256/" + sha] = data
        return {"mediaType": OCI + kind, "digest": "sha256:" + sha, "size": len(data)}

    layer = blob("layer.v1.tar", pack(files))
    config = blob("config.v1+json", encode({
        "os": "linux", "architecture": "amd64",
        "config": {"Entrypoint": ["/" + APP], "User": "65532:65532", "WorkingDir": "/",
                   "Labels": {"org.opencontainers.image.revision": revision}},
        "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
    }))
    manifest = blob("manifest.v1+json", encode({
        "schemaVersion": 2, "mediaType": OCI + "manifest.v1+json", "config": config, "layers": [layer],
    }))
    entries["index.json"] = encode({"schemaVersion": 2, "mediaType": OCI + "index.v1+json",
                                    "manifests": [manifest]})
    # Docker's legacy loader uses the same content-addressed blobs. No tags
    # are created or replaced, including when an administrator imports twice.
    entries["manifest.json"] = encode([{"Config": "blobs/" + config["digest"].replace(":", "/"),
                                       "RepoTags": [], "Layers": ["blobs/" + layer["digest"].replace(":", "/")]}])
    return pack(entries), manifest["digest"], config["digest"]


def statement(directory, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid expected revision")
    recipe = f"{REPO}/blob/{revision}/scripts/platform_image.py"
    return encode({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f, "digest": {"sha256": digest(directory / f)}} for f in (APP, IMAGE, BOM)],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {"buildDefinition": {
            "buildType": recipe,
            "externalParameters": {"source": REPO, "revision": revision, "package": "./cmd/" + APP,
                                   "flags": FLAGS, "GOOS": "linux", "GOARCH": "amd64",
                                   "GOAMD64": "v1", "CGO_ENABLED": "0"},
            "resolvedDependencies": [{"uri": "git+" + REPO, "digest": {"gitCommit": revision}}],
        }, "runDetails": {"builder": {"id": recipe}}},
    }) + b"\n"


def build(directory):
    if directory.is_symlink() or not directory.is_dir() or any(directory.iterdir()):
        raise ValueError("use a fresh empty private build directory")
    if build_evidence.command("git", "status", "--porcelain"):
        raise ValueError("dirty tree")
    revision = build_evidence.command("git", "rev-parse", "HEAD")
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", GOAMD64="v1", CGO_ENABLED="0",
               GOTOOLCHAIN="local", GOFLAGS="", GOWORK="off", GOENV="off")
    binary = Path("bin") / APP
    subprocess.run(["go", "build", *FLAGS, "-o", str(binary), "./cmd/" + APP], check=True, env=env)
    build_evidence.main(directory / BOM, APP)
    shutil.copyfile(binary, directory / APP)
    os.chmod(directory / APP, 0o500)
    doc = json.loads((directory / BOM).read_bytes())
    if (doc["metadata"]["component"]["hashes"][0]["content"] != digest(directory / APP)
            or doc["metadata"]["component"]["version"] != revision):
        raise ValueError("inventory mismatch")
    files = {APP: (directory / APP).read_bytes(), "LICENSE": Path("LICENSE").read_bytes()}
    for item in doc["components"]:
        name = item["name"]
        if name == "stdlib":
            location = build_evidence.command("go", "env", "GOROOT")
        elif name in ("github.com/klauspost/compress", "github.com/lib/pq",
                      "github.com/go-logr/logr", "k8s.io/apimachinery", "k8s.io/klog/v2", "k8s.io/utils",
                      "github.com/docker/cli", "github.com/docker/docker-credential-helpers",
                      "github.com/google/go-containerregistry", "github.com/opencontainers/go-digest",
                      "github.com/sirupsen/logrus", "go.yaml.in/yaml/v2",
                      "golang.org/x/sys", "sigs.k8s.io/yaml",
                      "github.com/opencontainers/image-spec", "github.com/fxamacker/cbor/v2",
                      "github.com/x448/float16", "golang.org/x/sync", "gopkg.in/inf.v0",
                      "sigs.k8s.io/json"):
            location = build_evidence.command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", name)
        else:
            raise ValueError("review additional module license for " + name)
        notices = ["LICENSE"]
        if name in ("github.com/docker/cli", "go.yaml.in/yaml/v2"):
            notices.append("NOTICE")
        if name == "go.yaml.in/yaml/v2":
            notices.append("LICENSE.libyaml")
        if name in ("stdlib", "golang.org/x/sys", "golang.org/x/sync"):
            notices.append("PATENTS")
        if name == "github.com/klauspost/compress":
            notices.extend(["internal/snapref/LICENSE", "zstd/internal/xxhash/LICENSE.txt"])
        if name == "github.com/opencontainers/go-digest":
            notices.append("LICENSE.docs")
        if name in ("k8s.io/apimachinery", "k8s.io/utils"):
            base = ("internal/" if name == "k8s.io/utils" else "") + "third_party/forked/golang/"
            notices.extend([base + "LICENSE", base + "PATENTS"])
        for notice in notices:
            files[f"licenses/{name}/{notice}"] = (Path(location) / notice).read_bytes()
    archive, manifest, identity = make_image(files, revision)
    (directory / IMAGE).write_bytes(archive)
    (directory / PROOF).write_bytes(statement(directory, revision))
    print("OCI manifest", manifest)
    print("Image config", identity)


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
        verify_signature(args.directory, PROOF, args.public_key, statement(args.directory, args.revision))
        print("Verified platform binary, OCI archive, linked SBOM and revision")
