"""Create, verify or install signed private scanner and project media. No service activation."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

import kit
import project_media
import scanner_media
from scanner_media import MIB, PIN, check, instant

SCHEMA = "krino.private-inputs/v1"


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def inventory(section, source, pins, archive):
    # Stage only the existing worker validators' allowlisted files. No unpack
    # of operator-supplied tarballs and no traversal of the operator's home.
    if section == "scanner":
        fingerprint, _, policy = scanner_media.stage(source, pins["audit"], archive)
        check(fingerprint == pins["media"], "Unapproved scanner inputs.")
        check("clair" not in policy["feeds"], "Keep Clair tokens at the receiving site.")
        expires = min(instant(x["expires"]) for x in (policy, *policy["feeds"].values()))
        for engine, feed in sorted(policy["feeds"].items()):
            print(engine, feed.get("basis") or "unspecified", "snapshot SHA-256", feed["sha256"],
                  "issued", feed["issued"], "expires", feed["expires"])
    else:
        fd = os.open(source, scanner_media.FLAGS | os.O_DIRECTORY)
        try:
            tool, expires = project_media.stage(fd, pins["project"], pins.get("build"), archive)
        finally:
            os.close(fd)
        print(tool, "build" if "build" in pins else "resolution", "expires", expires.isoformat())
    check(archive.stat().st_size <= 12 * 1024 * MIB, "Input archive exceeds transfer budget.")
    return {"expires": expires.isoformat(), **kit.transfer(archive, None, 12 * 1024 * MIB)}


def portable(archive, output):
    # Only a fresh archive produced here by our validators is ever read.
    output.mkdir(mode=0o700)
    with tarfile.open(archive, "r:") as tar:
        for entry in tar:
            if entry.isdir():
                continue
            parts = entry.name.split("/")
            check(entry.isreg() and not set(parts).intersection({"", ".", ".."}))
            target = output.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with target.open("xb") as dest, tar.extractfile(entry) as data:
                shutil.copyfileobj(data, dest, 1 << 20)


def install(records, pins, scratch, hooks):
    prerequisites, owned, pod, name, label = hooks
    graph = prerequisites()["store"]["graphRoot"]
    lock = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need = sum(x["bytes"] for x in records.values()) + 256 * MIB
        check(shutil.disk_usage(graph).free >= need, "Insufficient storage for authorized volumes.")
        for service in ("krino-eval-trial", "krino-eval-audit", "krino-eval-processor"):
            check(owned("container", service) is None, "Stop the evaluation before provisioning inputs.")
        if "scanner" in records:
            check(owned("volume", name) is None, "Existing scanner volume. No automatic replacement.")
        check(all(instant(item["expires"]) > dt.datetime.now(dt.timezone.utc) for item in records.values()),
              "Media expired. Reauthorize fresh inputs.")
        if "project" in records:
            project_media.provision(pod, owned, label, scratch/"project.tar", pins["project"], pins.get("build"))
        if "scanner" in records:
            pod("volume", "create", "--label", label, "--label", "io.krino.policy="+pins["audit"],
                "--label", "io.krino.media="+pins["media"], name)
            pod("volume", "import", name, str(scratch/"scanner.tar"), timeout=900)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Provisioning interrupted. Quarantine reserved volumes before any startup.") from None
    finally:
        os.close(lock)
    print("Installed inputs. Scanner and build authorization remain separate. No services started.")


def deliver(args, revision, hooks):
    pins = {k: getattr(args, k) for k in ("audit", "media", "project", "build") if getattr(args, k) is not None}
    exporting = args.action == "export"
    check(re.fullmatch("[0-9a-f]{40}", revision) and all(PIN.fullmatch(x) for x in pins.values()))
    check(("audit" in pins) == ("media" in pins) and ("build" not in pins or "project" in pins)
          and ("audit" in pins or "project" in pins), "Specify both scanner pins, a project pin, or both sets.")
    parts = [k for k, pin in (("scanner", "audit"), ("project", "project")) if pin in pins]
    target = args.directory
    check(target.is_absolute() and target.resolve() == target, "Use an absolute private directory without links.")
    if exporting:
        check(not args.manifest and not args.signer and
              set(parts) == {k for k in ("scanner", "project") if getattr(args, k + "_dir")},
              "Choose one input directory per requested section.")
        target.mkdir(mode=0o700)
    else:
        check(not args.scanner_dir and not args.project_dir and PIN.fullmatch(args.manifest or "") and
              PIN.fullmatch(args.signer or ""), "Verify the manifest and signer fingerprints independently.")
        check(target.is_dir())
        fd = os.open(target, scanner_media.FLAGS | os.O_DIRECTORY)
        try:
            scanner_media.secure_dir(fd)
        finally:
            os.close(fd)
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        expected = None
        if not exporting:
            expected, _ = kit.signed_document(target, scratch, "inputs", args.manifest, args.signer)
        records = {}
        for section in parts:
            archive = scratch/(section+".tar")
            source = getattr(args, section+"_dir") if exporting else target/section
            records[section] = inventory(section, source, pins, archive)
            if exporting:
                portable(archive, target/section)
        soon = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)
        for section, item in sorted(records.items()):
            if instant(item["expires"]) <= soon:
                print("Expires within one hour ·", section, "·", item["expires"],
                      "· Renew before a longer exercise.")
        statement = canonical({"schema": SCHEMA, "revision": revision, "recipient": args.recipient,
                               "pins": pins, "records": records})
        if exporting:
            with (target/"inputs.json").open("xb") as stream:
                stream.write(statement)
            print("Unsigned private export. Have the custodian verify and sign inputs.json.")
            print("Manifest SHA-256", hashlib.sha256(statement).hexdigest())
        else:
            check(statement == expected, "Media, revision, recipient or requested permissions differ from approval.")
            print("Authenticated input set for", args.recipient, revision)
            if args.action == "install":
                install(records, pins, scratch, hooks)


def main(argv, revision, *hooks):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("export", "verify", "install"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--recipient", required=True, help="Approved receiving site identifier")
    for field in ("scanner", "project"):
        parser.add_argument("--"+field+"-dir", type=Path, help="Private inputs for export only")
    for field in ("audit", "media", "project", "build", "manifest", "signer"):
        parser.add_argument("--"+field+"-pin", dest=field, help="Independent "+field+" SHA-256 approval")
    args = parser.parse_args(argv)
    check(os.getuid() != 0 and re.fullmatch("[a-z0-9][a-z0-9._-]{0,62}", args.recipient),
          "Use an unprivileged account and a short receiving site identifier.")
    old = os.umask(0o077)
    try:
        deliver(args, revision, hooks)
    except (ValueError, OSError, KeyError, AttributeError, TypeError, OverflowError, RecursionError, tarfile.TarError):
        raise RuntimeError("Check private directories, media, signature and authorization limits.") from None
    finally:
        os.umask(old)
