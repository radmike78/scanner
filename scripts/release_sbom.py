#!/usr/bin/env python3
"""Writes what a Krino binary was built from, as a CycloneDX document.

    go version -m BINARY | python3 -IB scripts/release_sbom.py NAME VERSION

The Go toolchain records in every binary the exact modules compiled into
it. This reads that record, which is the truth about the binary, and not
go.mod, which is only what the build was allowed to choose from.

The output has no timestamp and no random serial number: the same binary
always gives the same document, so the document can be rebuilt and checked.
"""

import hashlib
import json
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    name, version = sys.argv[1], sys.argv[2]
    go, main_module, deps, settings = "", "", [], {}
    for line in sys.stdin:
        fields = line.rstrip("\n").split("\t")
        # The first line is "BINARY: go1.2.3"; the rest are tab-indented.
        if not line.startswith("\t"):
            go = line.rsplit(": ", 1)[-1].strip()
            continue
        kind = fields[1] if len(fields) > 1 else ""
        if kind == "mod" and len(fields) > 2:
            main_module = fields[2]
        elif kind in ("dep", "=>") and len(fields) > 3:
            # A replaced module is followed by a "=>" line naming what was
            # really compiled in; that line takes the place of the one before.
            entry = {"path": fields[2], "version": fields[3], "sum": fields[4] if len(fields) > 4 else ""}
            if kind == "=>" and deps:
                deps[-1] = entry
            else:
                deps.append(entry)
        elif kind == "build" and len(fields) > 2 and "=" in fields[2]:
            key, value = fields[2].split("=", 1)
            settings[key] = value
    if not go or not main_module:
        print("that is not the output of go version -m for a Go binary", file=sys.stderr)
        return 1

    components = [
        {
            "type": "library",
            "bom-ref": f"pkg:golang/{d['path']}@{d['version']}",
            "name": d["path"],
            "version": d["version"],
            "purl": f"pkg:golang/{d['path']}@{d['version']}",
            "properties": [{"name": "go:sum", "value": d["sum"]}] if d["sum"] else [],
        }
        for d in sorted(deps, key=lambda d: d["path"])
    ]
    components.append(
        {"type": "platform", "bom-ref": f"pkg:golang/stdlib@{go.removeprefix('go')}", "name": "Go standard library and toolchain", "version": go.removeprefix("go")}
    )
    root = f"pkg:golang/{main_module}@{version}"
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": root, "name": name, "version": version, "purl": root},
            "properties": [{"name": f"go:build:{k}", "value": v} for k, v in sorted(settings.items()) if k in ("GOOS", "GOARCH", "CGO_ENABLED", "-trimpath")],
        },
        "components": components,
        "dependencies": [{"ref": root, "dependsOn": [c["bom-ref"] for c in components]}],
    }
    # A serial number that names this exact content, so that it is the same
    # every time the same binary is described.
    digest = hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()
    document["serialNumber"] = f"urn:uuid:{digest[:8]}-{digest[8:12]}-5{digest[13:16]}-8{digest[17:20]}-{digest[20:32]}"
    json.dump(document, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
