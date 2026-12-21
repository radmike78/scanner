"""Check each built executable against this checkout and emit a linked-module SBOM."""

import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote


PROJECT = "github.com/radmike78/scanner"


APPLICATIONS = {"krino": "CLI", "krino-platform": "platform service", "krino-eval": "evaluation console",
                "krino-local": "local processor", "krino-audit": "assessment worker",
                "krino-routes": "application CI recorder", "krino-compare": "comparison worker",
                "krino-trial": "remediation trial", "krino-integrity": "integrity utility",
                "krino-recovery-stage": "recovery staging"}


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def check_build(info, revision, toolchain, sums, name="krino"):
    settings = {item["Key"]: item["Value"] for item in info["Settings"]}
    required = {
        "vcs": "git", "vcs.revision": revision, "vcs.modified": "false",
        "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64",
    }
    if len(settings) != len(info["Settings"]) or not required.items() <= settings.items():
        raise ValueError("wrong checkout, dirty tree or unexpected build configuration")
    if (info["Path"] != PROJECT + "/cmd/" + name or info["Main"]["Path"] != PROJECT
            or "Replace" in info["Main"] or info["GoVersion"] != toolchain):
        raise ValueError("unexpected application or toolchain")
    modules = {"stdlib": {"Version": toolchain}}
    deps = info.get("Deps")
    # Only the integrity helper is intentionally stdlib-only. The evaluation
    # collector also verifies its source import graph before accepting this.
    if name == "krino-integrity":
        if deps is not None and deps != []:
            raise ValueError("unexpected integrity utility dependencies")
        return modules
    if not deps:
        raise ValueError("missing module inventory")
    for dep in info["Deps"]:
        name = dep["Path"]
        if name in modules or "Replace" in dep:
            raise ValueError("duplicate or replaced linked module")
        checksum = dep["Sum"]
        if (not checksum.startswith("h1:") or len(base64.b64decode(checksum[3:], validate=True)) != 32
                or (name, dep["Version"], checksum) not in sums):
            raise ValueError("linked module checksum mismatch")
        modules[name] = dep
    return modules


def inventory(modules, revision, digest, app_name="krino"):
    scope = APPLICATIONS[app_name]
    components = []
    for name, dep in sorted(modules.items()):
        version = dep["Version"]
        ref = "pkg:golang/" + quote(name, safe="/") + "@" + quote(version, safe="")
        component = {"type": "library", "bom-ref": ref, "name": name,
                     "version": version, "purl": ref}
        if "Sum" in dep:
            component["properties"] = [{"name": "go:module:h1", "value": dep["Sum"]}]
        components.append(component)
    app = {
        "type": "application", "name": app_name, "version": revision,
        "bom-ref": app_name + "-" + revision, "hashes": [{"alg": "SHA-256", "content": digest}],
    }
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {
            "component": app,
            "properties": [{"name": "krino:scope", "value": f"Linux amd64 {scope}, linked Go modules and stdlib"}],
        },
        "components": components,
    }


def main(output, name="krino", directory=Path("bin")):
    if name not in APPLICATIONS:
        raise ValueError("unexpected binary")
    revision = command("git", "rev-parse", "HEAD")
    if command("git", "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("build evidence requires a clean checkout")
    toolchain = "go" + json.loads(command("go", "mod", "edit", "-json"))["Go"]
    binary = directory / name
    info = json.loads(command("go", "version", "-m", "-json", str(binary)))
    sums = {tuple(line.split()) for line in Path("go.sum").read_text().splitlines()}
    modules = check_build(info, revision, toolchain, sums, name)
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    data = inventory(modules, revision, digest, name)
    output.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Verified build metadata for {revision} and {len(modules)-1} linked modules")
    print(f"{name} SHA-256 {digest}")
    return data


if __name__ == "__main__":
    main(Path(sys.argv[1]))
