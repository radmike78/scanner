"""Offline evaluation build inventory. Run from a clean, trusted Git checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_evidence import APPLICATIONS, PROJECT, command, main as evidence


def combined(boms, revision):
    if set(boms) != set(APPLICATIONS):
        raise ValueError("Missing or unknown evaluation target")
    root = {"type": "application", "name": "Krino evaluation", "version": revision,
            "bom-ref": "evaluation-" + revision}
    parts, edges, apps = {}, [], []
    for name, bom in sorted(boms.items()):
        app = bom["metadata"]["component"]
        if app["name"] != name or app["version"] != revision:
            raise ValueError("Mixed build inputs")
        refs = []
        for component in bom["components"]:
            ref = component["bom-ref"]
            if ref in refs or parts.setdefault(ref, component) != component:
                raise ValueError("Conflicting component")
            refs.append(ref)
        apps.append(app)
        edges.append({"ref": app["bom-ref"], "dependsOn": sorted(refs)})
    edges.append({"ref": root["bom-ref"], "dependsOn": [a["bom-ref"] for a in apps]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": root, "properties": [{
                "name": "krino:scope",
                "value": "Linux amd64 Go build. Linked modules by executable. Excludes images, hosts and optional tools."}]},
            "components": apps + [parts[k] for k in sorted(parts)], "dependencies": edges}


def documents(root, paths):
    copies = {}
    for path in sorted(paths | {root}):
        if not path.is_relative_to(root) or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError("Unexpected package directory")
        while True:
            for f in sorted(path.iterdir()):
                if re.fullmatch(r"(?:licen[cs]e|copying|notice|copyright|patents)(?:[.-](?:txt|md|libyaml|docs|bsd|mit|apache))?",
                                f.name, re.I):
                    if f.is_symlink() or not f.is_file() or not 0 < f.stat().st_size <= 1 << 20:
                        raise ValueError("Unsafe notice file")
                    copies[f.relative_to(root).as_posix()] = f.read_bytes().decode("utf8")
            if path == root:
                break
            path = path.parent
    if not any(k.upper().startswith(("LICENSE", "COPYING")) for k in copies):
        raise ValueError("Missing root license for " + root.name)
    return copies


def notices(bom, paths):
    index, texts = [], []
    for row in bom["components"]:
        if row["type"] != "library":
            continue
        name, version = row["name"], row["version"]
        root, folders = paths[name, version]
        docs = documents(root, folders)
        texts.append("\n\n===== " + name + "  " + version + " =====\n")
        fingerprints = {}
        for key, data in sorted(docs.items()):
            fingerprints[key] = hashlib.sha256(data.encode()).hexdigest()
            texts.append("\n--- " + key + " ---\n" + data)
        index.append(dict(component=name, version=version, notices=fingerprints))
    return index, "".join(texts)


def collect(out):
    if command("git", "status", "--porcelain") or out.resolve().is_relative_to(Path.cwd()):
        raise ValueError("Use a clean checkout and a new external directory")
    revision = command("git", "rev-parse", "HEAD")
    os.environ.update(GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="-mod=readonly",
                      CGO_ENABLED="0", GOOS="linux", GOARCH="amd64")
    command("go", "mod", "verify")
    targets = ["./cmd/" + name for name in APPLICATIONS]
    fmt = "{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}\t{{.Module.Version}}\t{{.Module.Dir}}\t{{.Dir}}{{end}}{{end}}"
    if set(command("go", "list", "-f", "{{.ImportPath}}", "./cmd/...").splitlines()) != {
            PROJECT + "/cmd/" + name for name in APPLICATIONS}:
        raise ValueError("Review evaluation command coverage")
    if command("go", "list", "-deps", "-f", fmt, "./cmd/krino-integrity"):
        raise ValueError("Integrity utility now depends on non-standard modules")
    paths = {}
    for line in command("go", "list", "-deps", "-f", fmt, *targets).splitlines():
        name, version, folder, package = line.split("\t")
        paths.setdefault((name, version), (Path(folder), set()))[1].add(Path(package))
    goroot = Path(command("go", "env", "GOROOT"))
    paths["stdlib", command("go", "env", "GOVERSION")] = (goroot, set())
    with tempfile.TemporaryDirectory() as private:
        binaries = Path(private)
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=true", "-ldflags=-s -w",
                        "-o", str(binaries) + "/", *targets], check=True)
        out.mkdir(mode=0o700)
        boms = {name: evidence(out / (name + ".cdx.json"), name, binaries) for name in APPLICATIONS}
        bom = combined(boms, revision)
        index, texts = notices(bom, paths)
        if command("git", "rev-parse", "HEAD") != revision or command("git", "status", "--porcelain"):
            raise ValueError("Checkout changed during audit")
        (out / "NOTICES.txt").write_text(texts, encoding="utf8")
        (out / "notices.json").write_text(json.dumps(index, indent=2) + "\n")
        (out / "evaluation.cdx.json").write_text(json.dumps(bom, indent=2) + "\n")
        print("Linked libraries including the standard library", len(index))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    collect(parser.parse_args().out)
