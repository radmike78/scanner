"""Check a downloaded controlled exercise against the operator's temporary pin."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def require(ok):
    if not ok:
        raise ValueError("invalid exercise")


def parse(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def verify(raw, pin):
    require(0 < len(raw) < 512 * 1024)
    env = json.loads(raw, object_pairs_hook=parse)
    require(set(env) == {"payload", "public_der", "signature"})
    pub, data, sig = (base64.b64decode(env[k], validate=True)
                      for k in ("public_der", "payload", "signature"))
    require(hashlib.sha256(pub).hexdigest() == pin and len(sig) == 64)
    require(len(pub) == 44 and pub[:12] == bytes.fromhex("302a300506032b6570032100"))
    with tempfile.TemporaryDirectory() as d:
        paths = [Path(d) / name for name in ("key", "payload", "signature")]
        for path, value in zip(paths, (pub, data, sig)):
            path.write_bytes(value)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                        "-inkey", paths[0], "-rawin", "-in", paths[1], "-sigfile", paths[2]],
                       capture_output=True, timeout=8, check=True)
    record = json.loads(data, object_pairs_hook=parse)
    require(record["schema"] == "krino.exercise/v1" and record["tenant"] == "local")
    if "output" in record:
        require(record["state"] in ("held", "quarantined"))
        require([e["action"] for e in record["events"]] == ["request", "approve", record["state"]])
        record["output"] = json.loads(base64.b64decode(record["output"], validate=True), object_pairs_hook=parse)
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--pin", required=True)
    opts = parser.parse_args()
    try:
        with opts.record.open("rb") as file:
            result = verify(file.read(512 * 1024), opts.pin)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RecursionError):
        raise SystemExit("Exercise signature, pin or record invalid.") from None
    print(json.dumps(result, sort_keys=True, indent=2))
