"""Signed local retirement and recovery of a combined disconnected kit.

A decision changes future launch eligibility only. No input, worker state,
volume or candidate record is deleted or rewritten. The rootless Podman
account and retention of its audit volumes are part of the trust boundary.
"""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

import kit
import project_media
import scanner_media
from scanner_media import PIN, check, instant

SCHEMA = "krino.delivery-decision/v1"
PREFIX = "krino-decision-"
MAX_DECISIONS = 33  # reserve the final slot for retirement
SERVICES = ("trial", "audit", "processor", "db", "web", "transfer")


def canonical(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private(directory):
    check(directory.is_absolute() and directory.resolve() == directory, "Use an absolute private path without links.")
    fd = os.open(directory, scanner_media.FLAGS | os.O_DIRECTORY)
    try:
        scanner_media.secure_dir(fd)
    finally:
        os.close(fd)


def labels(owned, name, manifest):
    volume = owned("volume", name)
    check(volume and volume.get("Driver") == "local" and not volume.get("Options") and
          (volume.get("Labels") or {}).get("io.krino.delivery") == manifest,
          "Missing or inconsistent local delivery record.")
    return volume["Labels"]


def scope(manifest, revision, recipient, instance, chain):
    check(len(chain) < MAX_DECISIONS, "Decision history full. Provision a separately approved delivery.")
    return dict(schema=SCHEMA, revision=revision, recipient=recipient, delivery=manifest,
                installation=instance, sequence=len(chain)+1,
                previous=chain[-1][0] if chain else instance,
                operation="recover" if len(chain) % 2 else "retire")


def validate(raw, expected, at):
    check(len(raw) <= 1024, "Oversized decision.")
    doc = json.loads(raw)
    issued = instant(doc["issued"])
    end = instant(doc["expires"])
    check(raw == canonical(dict(expected, issued=doc["issued"], expires=doc["expires"], nonce=doc["nonce"])) and
          PIN.fullmatch(doc["nonce"]) and end == issued + dt.timedelta(minutes=15) and issued <= at < end,
          "Decision expired, out of order or inconsistent with this delivery.")
    return doc


def read_chain(owned, pod, manifest, revision, recipient, instance):
    """Verify retained approvals before allowing a launch, including after restart."""
    check(PIN.fullmatch(instance or ""), "Missing installation identity.")
    prefix = PREFIX + manifest + "-"
    names = [v for v in pod("volume", "ls", "--quiet").splitlines()
             if v.startswith(prefix)]
    check(len(names) <= MAX_DECISIONS, "Invalid decision count.")
    chain = []
    for index, name in enumerate(sorted(names), 1):
        check(name == prefix+f"{index:02d}", "Missing or unexpected decision record.")
        data = labels(owned, name, manifest)
        pin = data["io.krino.decision"]
        signer = data["io.krino.custodian"]
        check(PIN.fullmatch(pin) and PIN.fullmatch(signer), "Invalid decision fingerprint.")
        with tempfile.TemporaryDirectory() as work:
            source = Path(work)
            for key in ("signer.der", "decision.json", "decision.sig"):
                encoded = data["io.krino."+key]
                check(len(encoded) <= 1500, "Invalid retained approval.")
                (source/key).write_bytes(base64.b64decode(encoded, validate=True))
            temp = source/"check"
            temp.mkdir()
            raw, _ = kit.signed_document(source, temp, "decision", pin, signer)
        at = instant(data["io.krino.applied"])
        doc = validate(raw, scope(manifest, revision, recipient, instance, chain), at)
        check(not chain or at >= chain[-1][1], "Inconsistent application times.")
        chain.append((pin, at, doc["operation"], signer))
    return chain


def available(owned, pod, manifest, revision, marker):
    instance = marker.get("io.krino.instance")
    check(instance and marker.get("io.krino.recipient"), "Incomplete delivery identity.")
    chain = read_chain(owned, pod, manifest, revision, marker["io.krino.recipient"], instance)
    check(not chain or chain[-1][2] != "retire",
          "Delivery retired. Use a fresh approval for recovery or another generation.")


def subject(args, revision, scratch):
    private(args.directory)
    raw, doc = kit.signed_document(args.directory, scratch, "inputs", args.manifest_pin, args.signer_pin)
    check(raw == canonical(doc) and doc["schema"] == "krino.private-inputs/v2" and
          doc["revision"] == revision and doc["recipient"] == args.recipient and
          set(doc["records"]) in ({"scanner"}, {"project"}, {"scanner", "project"}),
          "Expected the installed signed delivery, recipient and revision.")
    return doc


def verify_request(directory, request):
    """Confirm all console selections against both signatures, even on expired media."""
    with tempfile.TemporaryDirectory() as work:
        scratch = Path(work)
        args = argparse.Namespace(directory=directory, recipient=request["recipient"],
                                  manifest_pin=request["manifest"], signer_pin=request["signer"])
        doc = subject(args, request["revision"], scratch)
        check(doc["pins"] == request["pins"] and doc["services"] == {
            "manifest":request["kit"], "signer":request["kit_signer"], "include":request["include"]
        }, "Requested service or worker differs from signed input approval.")
        private(directory/"services")
        services = scratch/"services"
        services.mkdir()
        raw, signed = kit.signed_document(directory/"services", services, "images",
                                        request["kit"], request["kit_signer"])
        check(raw == canonical(signed) and signed["schema"] == kit.SCHEMA and
              signed["revision"] == request["revision"] and
              signed["images"].get("krino-eval-trial", {}).get("id") == request["trial"],
              "Requested service set differs from signed service approval.")


def check_recovery(owned, doc, manifest, scanner_volume, now):
    check(all(instant(item["expires"]) > now for item in doc["records"].values()),
          "Recovery cannot extend expired inputs. Prepare fresh media.")
    pins = doc["pins"]
    expected = {}
    if "scanner" in doc["records"]:
        expected[scanner_volume+"-"+manifest] = {"policy":pins["audit"], "media":pins["media"]}
    if "project" in doc["records"]:
        expected[project_media.PROJECT+"-"+manifest] = {"project":pins["project"]}
    if "build" in pins:
        expected[project_media.OUTPUT+"-"+pins["build"]] = {"build":pins["build"]}
    for name, required in expected.items():
        volume = owned("volume", name)
        check(volume and volume.get("Driver") == "local" and not volume.get("Options") and
              all((volume.get("Labels") or {}).get("io.krino."+key) == pin for key,pin in required.items()),
              "Missing or inconsistent installed worker volume. Keep this delivery retired.")


def decide(args, revision, hooks, scratch, doc):
    _, owned, pod, scanner_volume, label = hooks[:5]
    manifest = args.manifest_pin
    marker = labels(owned, "krino-ready-"+manifest, manifest)
    instance = marker.get("io.krino.instance")
    check(instance and marker.get("io.krino.recipient") == args.recipient and
          marker.get("io.krino.signer") == args.signer_pin and marker.get("io.krino.revision") == revision,
          "Approval differs from the installed delivery.")
    chain = read_chain(owned, pod, manifest, revision, args.recipient, instance)
    expected = scope(manifest, revision, args.recipient, instance, chain)
    check(expected["operation"] == args.operation, "Invalid transition. Check delivery history.")
    now = dt.datetime.now(dt.timezone.utc)
    check(not chain or now >= chain[-1][1], "Check the local clock.")
    if args.operation == "recover":
        check_recovery(owned, doc, manifest, scanner_volume, now)
    if args.action == "request":
        out = args.decision_dir
        check(out.is_absolute() and out.resolve() == out, "Choose an absolute new private directory.")
        raw = canonical(dict(expected, issued=now.isoformat(), expires=(now+dt.timedelta(minutes=15)).isoformat(),
                             nonce=secrets.token_hex(32)))
        out.mkdir(mode=0o700)
        with (out/"decision.json").open("xb") as request:
            request.write(raw)
            request.flush()
            os.fsync(request.fileno())
        print("Unsigned", args.operation, "request for", manifest, "· no state change")
        print("Decision SHA-256", sha(raw))
        return
    check(all(owned("container", "krino-eval-"+role) is None for role in SERVICES),
          "Stop the evaluation before applying a delivery decision.")
    private(args.decision_dir)
    check(args.decision_signer_pin not in (args.signer_pin, doc["services"]["signer"]),
          "Use a separate authorized decision key.")
    copied = scratch/"signed"
    copied.mkdir()
    raw, _ = kit.signed_document(args.decision_dir, copied, "decision", args.decision_pin, args.decision_signer_pin)
    at = dt.datetime.now(dt.timezone.utc)
    validate(raw, expected, at)
    if args.operation == "recover":
        check(all(instant(item["expires"]) > at for item in doc["records"].values()), "Inputs expired.")
    fields = {"delivery":manifest, "decision":args.decision_pin, "applied":at.isoformat(),
              "custodian":args.decision_signer_pin}
    for key in ("signer.der", "decision.json", "decision.sig"):
        fields[key] = base64.b64encode((copied/key).read_bytes()).decode()
    flags = [flag for k, v in fields.items() for flag in ("--label", "io.krino."+k+"="+v)]
    name = PREFIX+manifest+f"-{len(chain)+1:02d}"
    pod("volume", "create", "--label", label, *flags, name)
    updated = read_chain(owned, pod, manifest, revision, args.recipient, instance)
    check(len(updated) == len(chain)+1 and updated[-1][0] == args.decision_pin,
          "Decision record could not be verified. Inspect the local store.")
    print("Applied", args.operation, "· delivery", manifest, "· signed decision", args.decision_pin)
    print("No service started. Launch still requires a verified, current delivery and worker approvals.")


def main(argv, revision, hooks):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("request", "apply"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--manifest-pin", required=True)
    parser.add_argument("--signer-pin", required=True)
    parser.add_argument("--operation", choices=("retire", "recover"), required=True)
    parser.add_argument("--decision-dir", required=True, type=Path)
    parser.add_argument("--decision-pin")
    parser.add_argument("--decision-signer-pin")
    args = parser.parse_args(argv)
    check(os.getuid() != 0 and re.fullmatch("[a-z0-9][a-z0-9._-]{0,62}", args.recipient) and
          re.fullmatch("[a-f0-9]{40}", revision) and PIN.fullmatch(args.manifest_pin) and
          PIN.fullmatch(args.signer_pin), "Invalid account, recipient or delivery fingerprint.")
    pins = (args.decision_pin, args.decision_signer_pin)
    check(all(pin is None for pin in pins) if args.action == "request" else all(PIN.fullmatch(pin or "") for pin in pins),
          "Supply the two decision pins only on apply.")
    previous = os.umask(0o077)
    try:
        with tempfile.TemporaryDirectory() as temp:
            scratch = Path(temp)
            doc = subject(args, revision, scratch)
            graph = hooks[0]()["store"]["graphRoot"]
            fd = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                decide(args, revision, hooks, scratch, doc)
            finally:
                os.close(fd)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError, subprocess.SubprocessError):
        raise RuntimeError("Delivery decision failed. Verify signatures, protected paths and local history.") from None
    finally:
        os.umask(previous)
