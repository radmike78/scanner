"""Exercise dpkg-query against a private synthetic status file, never host data."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(binary):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        db = root / "db"
        db.mkdir()
        (db / "status").write_text("""Package: sample-one
Status: install ok installed
Architecture: amd64
Maintainer: Test <test@example.invalid>
Version: 1:2.3-4
Description: installed example

Package: removed-two
Status: deinstall ok config-files
Architecture: amd64
Maintainer: Test <test@example.invalid>
Version: 1.0
Description: removed example

""")
        mounted = root / "guest" / "var" / "lib" / "dpkg"
        (mounted / "updates").mkdir(parents=True)
        status = mounted / "status"
        status.write_bytes((db / "status").read_bytes())
        capture = [binary, "capture-dpkg", "--root", root / "guest", "--output"]
        subprocess.run([*capture, root / "installed"], check=True, cwd=root, timeout=10)
        expected = b"sample-one:amd64\t1:2.3-4\tinstalled\tok\n"
        if (root / "installed").read_bytes() != expected or (root / "installed").stat().st_mode & 0o077:
            raise ValueError("wrong projected package set")
        def reject():
            r = subprocess.run([*capture, root / "rejected"], capture_output=True, timeout=10)
            if not r.returncode or (root / "rejected").exists():
                raise ValueError("unsafe source accepted")
        pending = mounted / "updates" / "0001"
        pending.touch()
        reject()
        pending.unlink()
        status.unlink()
        status.symlink_to(db / "status")
        reject()
        query = r"${Package}:${Architecture}\t${Version}\t${db:Status-Status}\t${db:Status-Eflag}\n"
        export = subprocess.check_output(["dpkg-query", "--admindir=" + str(db), "--show",
                                          "--showformat=" + query], cwd=root, timeout=10)
        (root / "export").write_bytes(export)
        snapshot = {"schema": "krino.snapshot/v1", "captured_at": "2026-01-01T00:00:00Z",
                    "assets": [{"id": "disk", "kind": "vm_disk", "application": "test",
                                "expected": ["native"], "runs": []}]}
        base = json.dumps(snapshot).encode()
        (root / "snapshot").write_bytes(base)
        guest = {"platform": "nutanix", "source": "isolated", "id": "vm-4",
                 "object": {"metadata": {"kind": "vm", "uuid": "vm-4"}},
                 "os": "linux", "release": "fixture", "advisory": "example-baseline",
                 "required": [{"name": "sample-one:amd64", "version": "1:2.3-4"},
                              {"name": "removed-two:amd64", "version": "1.0"}],
                 "package_export": {"format": "dpkg-query", "sha256": hashlib.sha256(export).hexdigest()}}
        collection = {"schema": "krino.collection/v1", "snapshot_sha256": hashlib.sha256(base).hexdigest(),
                      "items": [{"asset": "disk", "guest": guest}]}
        (root / "scope").write_text(json.dumps(collection))
        cmd = [binary, "attach-evidence", "--snapshot", "snapshot", "--input", "scope",
               "--packages", "export", "--output", "result"]
        subprocess.run(cmd, check=True, cwd=root, timeout=10)
        raw = (root / "result").read_bytes()
        result = subprocess.check_output([binary, "report", "--snapshot", "result"], cwd=root, timeout=10)
        p = json.loads(result)
        checks = {c["topic"]: c for c in p["workload_checks"]}
        if (b"sample-one" in raw or b"removed-two" in raw or p["totals"]["incomplete_runs"] != 1
                or checks["Baseline packages"]["status"] != "review"
                or "1 of 2" not in checks["Baseline packages"]["detail"]
                or "1 installed" not in checks["Offline package export"]["detail"]):
            raise ValueError("unexpected coverage, baseline or inventory disclosure")
        (root / "export").write_bytes(export + b"\n")
        if subprocess.run(cmd[:-1] + ["changed"], cwd=root, capture_output=True, timeout=10).returncode == 0 or (root / "changed").exists():
            raise ValueError("modified package source accepted")
        print("Isolated dpkg-query export, guest association, baseline and digest rejection passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
