"""Consume an exact console request only under independently supplied operator pins."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import delivery
from scanner_media import FLAGS, PIN, check, unique


def parameters(raw, args, revision, now):
    check(hashlib.sha256(raw).hexdigest() == args.approval, "Request fingerprint mismatch.")
    request = json.loads(raw, object_pairs_hook=unique)
    check(isinstance(request, dict) and set(request) == {
        "schema", "operation", "revision", "recipient", "manifest", "signer",
        "kit", "kit_signer", "include", "trial", "pins", "created", "deadline"
    } and request["schema"] == "krino.operator-request/v1", "Unsupported request.")
    check(request["revision"] == revision and request["recipient"] == args.recipient and
          request["signer"] == args.signer_pin and request["kit_signer"] == args.kit_signer_pin and
          request["operation"] == args.operation, "Wrong recipient, revision, operation or signer.")
    start, end = request["created"], request["deadline"]
    check(type(start) is int and type(end) is int and start <= now < end <= start + 900,
          "Request has expired or is outside its review window.")
    inputs = request["pins"]
    check(isinstance(inputs, dict) and set(inputs) <= {"audit", "media", "project", "build"} and
          ("media" in inputs) == ("audit" in inputs) and ("build" not in inputs or "project" in inputs)
          and inputs, "Unsupported media selection.")
    trial = request["trial"]
    check(all(isinstance(v, str) and PIN.fullmatch(v)
              for v in [request["manifest"], request["signer"], request["kit"],
                        request["kit_signer"], *inputs.values()]) and
          (trial is None or ("project" in inputs and PIN.fullmatch(trial))), "Invalid approval pins.")
    mode = request["include"]
    check(mode in ("demo", "scanner", "registry") and (mode == "demo") == ("audit" not in inputs))
    op = args.operation
    if op in ("retire", "recover"):
        check(args.decision_dir is not None and args.decision_dir.is_absolute(),
              "Use a new private decision directory on the enrolled workstation.")
        delivery.lifecycle.verify_request(args.directory, request)
        return ["request", str(args.directory), "--recipient", args.recipient,
                "--manifest-pin", request["manifest"], "--signer-pin", args.signer_pin,
                "--operation", op, "--decision-dir", str(args.decision_dir)]
    check(args.decision_dir is None, "Decision directories apply only to retirement and recovery.")
    run = op in ("scanner", "project")
    check(not run or (op == "scanner" and "audit" in inputs) or (op == "project" and trial),
          "The worker is outside the signed kit.")
    argv = ["launch" if run else op, str(args.directory), "--recipient", args.recipient,
            "--manifest-pin", request["manifest"], "--signer-pin", args.signer_pin,
            "--include", mode, "--kit-pin", request["kit"], "--kit-signer-pin", args.kit_signer_pin]
    for field, pin in sorted(inputs.items()):
        argv.extend(["--" + field + "-pin", pin])
    if trial:
        argv.extend(["--trial-id", trial])
    if run:
        argv.extend(["--run", op])
    return argv


def main(argv, revision, *hooks):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("operation", choices=("verify", "install", "scanner", "project", "retire", "recover"))
    parser.add_argument("directory", type=Path, help="absolute private delivery path")
    parser.add_argument("--decision-dir", type=Path, help="new private decision directory for retirement or recovery")
    parser.add_argument("--request", required=True, type=Path)
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--approval", required=True, help="approved request SHA-256 from separate review")
    parser.add_argument("--signer-pin", required=True, help="trusted input signer SHA-256")
    parser.add_argument("--kit-signer-pin", required=True, help="trusted service signer SHA-256")
    args = parser.parse_args(argv)
    check(os.getuid() != 0 and args.directory.is_absolute() and
          re.fullmatch("[a-z0-9][a-z0-9._-]{0,62}", args.recipient), "Use an authorized rootless site.")
    try:
        with os.fdopen(os.open(args.request, FLAGS), "rb") as stream:
            item = os.fstat(stream.fileno())
            check(stat.S_ISREG(item.st_mode) and item.st_uid == os.geteuid() and not item.st_mode & 0o077
                  and 0 < item.st_size <= 4096, "Use a private, owner-only request file.")
            raw = stream.read(4097)
            check(len(raw) == item.st_size)
        params = parameters(raw, args, revision, time.time())
    except (KeyError, OSError, TypeError, ValueError, RecursionError, OverflowError, subprocess.SubprocessError):
        raise RuntimeError("Cannot read a valid operator request.") from None
    # Reconstruct only a narrow argument vector. The normal delivery path
    # revalidates both signatures, all staged bytes, expiration and authority.
    return delivery.main(params, revision, *hooks)
