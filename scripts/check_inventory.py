"""Compare the collected platform OCI layer to the build's independent linked SBOM."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(cli, root, manifest):
    archive = root / "krino-platform.oci.tar"
    sbom = json.loads((root / "krino-platform.cdx.json").read_bytes())
    expected = {(c["name"], c["version"].removeprefix("go" if c["name"] == "stdlib" else "v"))
                for c in sbom["components"]}
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "inventory"
        cmd = [cli, "inventory-oci", "--input", archive, "--output", out, "--manifest"]
        bad = subprocess.run([*cmd, "sha256:" + "0"*64], capture_output=True, timeout=20)
        if not bad.returncode or out.exists():
            raise ValueError("untrusted OCI bytes accepted")
        subprocess.run([*cmd, manifest], check=True, timeout=20)
        inv = json.loads(out.read_bytes())
        components = [(c["name"], c["version"]) for c in inv["packages"]]
        deps = [(name, version) for name, version in components if name != "github.com/radmike78/scanner"]
        if (inv["partial"] or inv["source"]["digest"] != manifest or set(deps) != expected
                or len(deps) != len(expected) or len(components) != len(deps)+1
                or out.stat().st_mode & 0o077):
            raise ValueError("platform inventory does not match build")
    print("OCI inventory matched the platform linked SBOM and rejected a wrong digest")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]), sys.argv[3])
