"""One coordinated candidate. No paths, build instructions or secrets from the browser."""
from pathlib import Path
import os
import re
import tempfile
import time

from provider import CANCEL, encode, hashed, read, require, run, sha


def decision(folder, action, identity, permit):
    path = folder / action
    if not path.exists():
        return None
    hashed(path, 512)
    raw = path.read_bytes()
    purpose = "approve-recovery" if action == "approve" and permit.get("recovery_review") else action
    line, sig = raw[:-64], raw[-64:]
    require(len(raw) <= 512 and re.fullmatch(
        rb"krino-build-v1 " + purpose.encode() + b" " + identity.encode() + rb" [a-f0-9]{64} [0-9]{10}", line),
        "decision scope")
    _, _, _, actor, stamp = line.split()
    require(permit["issued"] <= int(stamp) <= time.time() < permit["expires"], "expired approval")
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp)
        (f/"sig").write_bytes(sig)
        (f/"body").write_bytes(line)
        (f/"pub").write_bytes((folder/"console.pem").read_bytes())
        require(hashed(f/"pub", 512) == permit["console"], "wrong approver")
        run("openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",f/"pub",
            "-sigfile",f/"sig","-in",f/"body")
    return actor, int(stamp)


def active(folder, permit):
    require(not CANCEL.is_set() and time.time() < permit["expires"]
            and not (folder/"stop").exists(), "candidate stopped")


def wait_for_approval(root, permit, job, original):
    # Separate mounts. The worker can publish offers but can only read decisions.
    decisions = root.parent/"decisions"
    offer = dict(plan=sha(encode(permit)), job=sha(encode(job)), original=original)
    raw = encode(offer)
    identity = sha(raw)
    target = root.parent/"progress"/"offer.json"
    with target.open("xb") as file:
        file.write(raw)
        file.flush()
        os.fsync(file.fileno())
    deadline = time.monotonic()+300
    while time.monotonic() < deadline:
        active(decisions, permit)
        if (decisions/"approve").exists():
            a = decision(decisions, "request", identity, permit)
            b = decision(decisions, "approve", identity, permit)
            require(a and b and a[0] != b[0] and a[1] <= b[1], "separate review required")
            active(decisions, permit)
            return decisions
        time.sleep(.25)
    raise ValueError("missing build approval")


def stage(root, name):
    path = root.parent/"progress"/"stage"
    private = path.with_suffix(".pending")
    with private.open("xb") as out:
        out.write(name.encode())
        out.flush()
        os.fsync(out.fileno())
    private.replace(path)
