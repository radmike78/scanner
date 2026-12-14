"""Offline interoperability with OpenSSL Ed25519 and inert bytes only."""
import base64
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def check(binary):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True, timeout=10)

        for name in ["producer", "other"]:
            openssl("genpkey", "-algorithm", "ED25519", "-out", name)
            openssl("pkey", "-in", name, "-pubout", "-out", name + ".pem")
        artifact = b"inert fixture only\x00" * 4096
        digest = hashlib.sha256(artifact).hexdigest()
        (root / "object").write_bytes(artifact)
        model = {"name": "fixture", "format": "pickle", "sha256": digest}
        asset = {"id": "gpu", "kind": "ai", "application": "example", "expected": ["native"],
                 "runs": [], "posture": {"ai": {"models": [model]}}}
        snapshot = {"schema": "krino.snapshot/v1", "captured_at": "2026-01-01T00:00:00Z",
                    "assets": [asset]}
        (root / "input").write_text(json.dumps(snapshot))
        builder = "https://builder.invalid/offline"
        subject = {"name": "fixture", "digest": {"sha256": digest}}
        statement = {
            "_type": "https://in-toto.io/Statement/v1", "subject": [subject],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"runDetails": {"builder": {"id": builder}},
                          "buildDefinition": {"buildType": "https://builder.invalid/type",
                                              "externalParameters": {"sentinel": "private-data"}}},
        }

        def sign():
            content = json.dumps(statement).encode()
            kind = "application/vnd.in-toto+json"
            pae = f"DSSEv1 {len(kind)} {kind} {len(content)} ".encode() + content
            (root / "message").write_bytes(pae)
            openssl("pkeyutl", "-sign", "-inkey", "producer", "-rawin", "-in", "message", "-out", "sig")
            envelope = {"payloadType": kind, "payload": base64.b64encode(content).decode(),
                        "signatures": [{"sig": base64.b64encode((root / "sig").read_bytes()).decode()}]}
            (root / "envelope").write_text(json.dumps(envelope))
            return envelope

        args = [binary, "verify-model", "--snapshot", "input", "--asset", "gpu", "--model", "fixture",
                "--artifact", "object", "--envelope", "envelope", "--key", "producer.pem",
                "--builder", builder, "--output", "output"]
        envelope = sign()
        subprocess.run(args, check=True, cwd=root, timeout=10)
        output = root / "output"
        data = output.read_bytes()
        if b"private-data" in data or b"builder.invalid" in data or stat.S_IMODE(output.stat().st_mode) != 0o600:
            raise ValueError("sensitive metadata or permissions")
        result = subprocess.check_output([binary, "report", "--snapshot", "output"], cwd=root, timeout=10)
        portfolio = json.loads(result)
        checks = {c["topic"]: c["status"] for c in portfolio["workload_checks"]}
        if (checks["Model artifact · fixture"] != "review" or checks["Model provenance · fixture"] != "reported"
                or portfolio["totals"]["incomplete_runs"] != 1):
            raise ValueError("unsafe model or coverage misclassified")
        measured = json.loads(data)["assets"][0]["posture"]["ai"]["models"][0]["dsse_measurement"]
        if measured["bytes"] != len(artifact) or measured["envelope_sha256"] != hashlib.sha256((root / "envelope").read_bytes()).hexdigest():
            raise ValueError("measurement mismatch")

        def reject(*options):
            cmd = args[:-1] + ["rejected", *options]
            trial = subprocess.run(cmd, cwd=root, capture_output=True, timeout=10)
            if trial.returncode == 0 or (root / "rejected").exists() or b"private-data" in trial.stderr:
                raise ValueError("accepted invalid model evidence")

        reject("--snapshot", "output")
        reject("--asset", "unrelated")
        reject("--model", "unrelated")
        reject("--key", "other.pem")
        reject("--builder", "https://other.invalid/build")
        (root / "link").symlink_to("object")
        reject("--artifact", "link")
        (root / "object").write_bytes(b"x" + artifact[1:])
        reject()
        (root / "object").write_bytes(artifact)
        envelope["signatures"][0]["sig"] = base64.b64encode(bytes(64)).decode()
        (root / "envelope").write_text(json.dumps(envelope))
        reject()
        statement["subject"].append(subject)
        sign()
        reject()
        statement["subject"].pop()
        subject["digest"]["sha256"] = "f" * 64
        sign()
        reject()
        (root / "envelope").write_bytes(b" " * (1 << 20) + b"{}")
        reject()
        print("Inert DSSE verification, disclosure, coverage, unsafe format and rejection checks passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
