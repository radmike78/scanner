"""Explicit, stopped evaluation cutover. Never build, pull or reuse a failed database."""
import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile

import delivery
import kit
import maintenance
from scanner_media import PIN, MIB, check, instant, unique

RESERVED = "krino-eval-cutover"
ACTIVE = "krino-eval-selected"
FAILURES = (OSError, RuntimeError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError, OverflowError)
REV = re.compile("[a-f0-9]{40}")


def volume(owned, name):
    item = owned("volume", name)
    check(item and item.get("Driver") == "local" and not item.get("Options"),
          "Missing or unsupported recovery volume.")
    return item


def create(api, name, **labels):
    check(api.owned("volume", name) is None, "Existing reservation. Quarantine interrupted installations.")
    options = [arg for k, v in labels.items() for arg in ("--label", "io.krino."+k+"="+v)]
    api.pod("volume", "create", "--label", api.RESOURCE, *options, name)
    created = volume(api.owned, name)
    check(all(created["Labels"].get("io.krino."+k) == v for k,v in labels.items()),
          "Inconsistent recovery reservation.")


def selected(owned, revision, image, manifest=None):
    labels = volume(owned, ACTIVE)["Labels"]
    backup = labels["io.krino.backup"]
    chosen = labels["io.krino.kit"]
    check(PIN.fullmatch(backup) and PIN.fullmatch(chosen) and
          volume(owned, RESERVED)["Labels"]["io.krino.backup"] == backup and
          labels["io.krino.revision"] == revision and labels["io.krino.database"] == image and
          (manifest is None or manifest == chosen), "Selected generation differs from approval.")
    name = "krino-eval-restored-"+chosen
    data = volume(owned, name)
    check(data["Labels"]["io.krino.backup"] == backup and data["Labels"]["io.krino.kit"] == chosen and
          not data.get("MountCount"), "Unexpected or busy recovery volume.")
    return name


def services(api, directory, revision, manifest, signer):
    delivery.lifecycle.private(directory)
    with tempfile.TemporaryDirectory() as tmp:
        records = kit.stage(directory, Path(tmp), api.IMAGES, revision, manifest, signer)
    # Both versions must already exist. Never retag or load over a previous kit.
    ids = {}
    for name, item in records.items():
        image = api.owned("image", item["id"])
        check(kit.check_id(image, revision, name) == item["id"], "Preinstall the exact approved images.")
        if name == api.DB:
            check(image["Config"]["Entrypoint"] == ["/bin/sh", "/opt/database.sh"],
                  "Expected an evaluation database image.")
        ids[name] = item["id"]
    return ids


def stopped(api):
    names = (api.WEB, api.PROCESSOR, api.AUDIT, api.TRIAL, api.TRANSFER, api.DB)
    check(all(api.owned("container", n) is None for n in names), "Stop all services before cutover.")


def attempt(api, start, fallback=None):
    """After a failed restore or start, verify shutdown before any retry."""
    for previous in (False, True):
        try:
            (fallback if previous else start)()
            return previous
        except FAILURES:
            api.stop({name: api.owned("container", name) for name in (api.WEB, api.PROCESSOR, api.AUDIT, api.DB)})
            stopped(api)
            if previous or fallback is None:
                raise RuntimeError("No generation passed readiness. Keep services stopped and inspect the store.") from None
            print("Target failed. Checking the separately authorized fallback.")


def launch(api, port, revision, data, ids, grant=None, probe=None):
    for name in (api.EXCHANGE, api.PEER, api.CHANNEL, api.SOCKET):
        if api.owned("volume", name) is None:
            create(api, name)
        volume(api.owned, name)
    opts = argparse.Namespace(transfer_pin=None, trial_image=None, audit_pin=grant.pins["audit"] if grant else None)
    source = api.INPUT+"-"+grant.manifest if grant else None
    api.run_stack(opts, port, revision, data, ids, source, [], "none", None, [], probe)
    for name, expected in ids.items():
        obj = api.owned("container", name)
        check(obj["State"]["Running"] and obj["Image"].removeprefix("sha256:") == expected,
              "Service identity or readiness changed.")
    check(api.db_ready() and api.ready(port), "Service no longer ready.")


def restore(api, tape, backup, manifest, image):
    name = "krino-eval-restored-"+manifest
    create(api, name, backup=backup, kit=manifest)
    command = maintenance.environment("restore", image, name, backup)
    tape.seek(0)
    subprocess.run(command, stdin=tape, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=450)
    return name


def upgrade(api, args, revision):
    if args.action == "resume":
        labels = volume(api.owned, ACTIVE)["Labels"]
        check(labels.get("io.krino.launcher") == revision, "Use the approved target launcher for restart.")
        revision = labels["io.krino.revision"]
        check(REV.fullmatch(revision))
    ids = services(api, args.kit, revision, args.kit_pin, args.kit_signer_pin)
    if args.action == "resume":
        data = selected(api.owned, revision, ids[api.DB], args.kit_pin)
        return attempt(api, lambda: launch(api, args.port, revision, data, ids))

    check(args.prior_revision != revision and REV.fullmatch(args.prior_revision) and
          args.key.is_absolute() and args.key.resolve() == args.key and not args.key.is_relative_to(args.backup),
          "Supply the approved original revision and an independent trust directory.")
    delivery.lifecycle.private(args.backup)
    old = services(api, args.prior_kit, args.prior_revision, args.prior_kit_pin, args.prior_kit_signer_pin)
    for name in (api.DATA, api.EXCHANGE, api.CHANNEL, api.PEER, api.SOCKET, RESERVED, ACTIVE):
        check(api.owned("volume", name) is None, "Use an empty recovery account.")
    check(shutil.disk_usage(tempfile.gettempdir()).free >= 320*MIB, "Reserve maintenance scratch.")
    with tempfile.TemporaryFile() as tape:
        maintenance.inputs(tape, args.backup, args.key, args.approved_sha256)
        create(api, RESERVED, backup=args.approved_sha256)
        # Establish a verified rollback point before trying a migration.
        prior = restore(api, tape, args.approved_sha256, args.prior_kit_pin, old[api.DB])

        def target():
            data = restore(api, tape, args.approved_sha256, args.kit_pin, ids[api.DB])
            launch(api, args.port, revision, data, ids)

        previous = attempt(api, target, lambda: launch(api, args.port, args.prior_revision, prior, old))
    # Never try another generation if a commit may already have succeeded.
    chosen, rev, images = ((args.prior_kit_pin, args.prior_revision, old) if previous
                           else (args.kit_pin, revision, ids))
    try:
        create(api, ACTIVE, backup=args.approved_sha256, revision=rev, launcher=revision, database=images[api.DB], kit=chosen)
    except FAILURES:
        api.stop({n: api.owned("container", n) for n in (api.WEB, api.PROCESSOR, api.DB)})
        raise RuntimeError("Selection uncertain. Inspect retained recovery volumes before restart.") from None
    print("Selected service manifest", chosen, "revision", rev)
    return previous


# Run as the rootless Podman namespace owner. This private, read-only check
# completes before the processor can take any jobs. No credential is exported.
PROBE = """
import http.client, os, socket, sys, time
os.chdir(sys.argv[1])
until = time.monotonic()+45
while True:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        try:
            sock.connect("private/worker.sock")
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= until:
                sys.exit(1)
            time.sleep(0.25)
            continue
        sock.sendall(b"GET /catalog HTTP/1.0\\r\\nHost: audit\\r\\n\\r\\n")
        response = http.client.HTTPResponse(sock)
        response.begin()
        if response.status != 200:
            sys.exit(1)
        body = response.read(65537)
        if len(body) > 65536:
            sys.exit(1)
        sys.stdout.buffer.write(body)
        break
"""


def probe_catalog(api, policy, pin):
    path = Path(volume(api.owned, api.SOCKET)["Mountpoint"])
    check(path.is_absolute() and path.resolve() == path)
    raw = api.pod("unshare", sys.executable, "-IB", "-c", PROBE, str(path), timeout=55)
    catalog = json.loads(raw, object_pairs_hook=unique)
    feeds = policy["feeds"]
    check(catalog["policy"] == pin and not catalog.get("media_issues") and
          catalog["feeds"].keys() == feeds.keys() == catalog["identities"].keys() and
          instant(catalog["expires"]) == instant(policy["expires"]), "Scanner catalog differs from approval.")
    for name, item in feeds.items():
        entry = catalog["identities"][name]
        check(entry["sha256"] == item["sha256"] and instant(entry["issued"]) == instant(item["issued"]) and
              entry.get("basis") == item.get("basis") and
              instant(catalog["feeds"][name]) == instant(item["expires"]), "Scanner feed identity mismatch.")


def scanners(api, args, revision):
    check(api.owned("volume", RESERVED) is None, "Use the original scanner evaluation account.")
    check(not volume(api.owned, api.DATA).get("MountCount"), "Busy database.")
    tags = {**api.IMAGES, api.AUDIT: "localhost/krino-eval-audit:local"}

    def verify(prefix):
        def field(name):
            return getattr(args, prefix+name)

        path = field("delivery")
        argv = ["launch", str(path), "--run", "scanner", "--recipient", args.recipient,
                "--include", "scanner", "--kit-pin", args.kit_pin, "--kit-signer-pin", args.kit_signer_pin,
                "--signer-pin", args.signer_pin, "--manifest-pin", field("manifest_pin"),
                "--audit-pin", field("audit_pin"), "--media-pin", field("media_pin")]
        grant = delivery.main(argv, revision, api.prerequisites, api.owned, api.pod, api.INPUT, api.RESOURCE,
                              lambda approved: approved)
        grant.validate(api.owned, tags, revision, api.INPUT)
        return grant, delivery.previous_policy(path/"scanner", grant.pins["audit"])

    prior, old = verify("prior_")
    candidate, new = verify("")
    delivery.renewal_due(old, new, 12, dt.datetime.now(dt.timezone.utc))

    def activate(grant, policy):
        ids = grant.validate(api.owned, tags, revision, api.INPUT)
        launch(api, args.port, revision, api.DATA, ids, grant,
               lambda: probe_catalog(api, policy, grant.pins["audit"]))
        delivery.fresh(grant.records)

    previous = attempt(api, lambda: activate(candidate, new), lambda: activate(prior, old))
    try:
        (prior if previous else candidate).record_ready(api.pod, api.RESOURCE)
    except FAILURES:
        api.stop({n: api.owned("container", n) for n in (api.WEB, api.PROCESSOR, api.AUDIT, api.DB)})
        raise RuntimeError("Failed to record activation. Inspect delivery history.") from None
    return previous


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("upgrade", "resume", "scanner"):
        p = sub.add_parser(action, allow_abbrev=False)
        p.add_argument("--port", type=int, default=8080)
        p.add_argument("--kit-pin", required=True)
        p.add_argument("--kit-signer-pin", required=True)
        if action != "scanner":
            p.add_argument("--kit", type=Path, required=True)
        if action == "upgrade":
            p.add_argument("--backup", type=Path, required=True)
            p.add_argument("--key", type=Path, required=True)
            p.add_argument("--approved-sha256", required=True)
            p.add_argument("--prior-revision", required=True)
            p.add_argument("--prior-kit", type=Path, required=True)
            p.add_argument("--prior-kit-pin", required=True)
            p.add_argument("--prior-kit-signer-pin", required=True)
            p.add_argument("--authorize-all-tenants", action="store_true", required=True)
        if action == "scanner":
            p.add_argument("--recipient", required=True)
            p.add_argument("--signer-pin", required=True)
            for prefix in ("", "prior-"):
                p.add_argument("--"+prefix+"delivery", type=Path, required=True)
                for field in ("manifest", "audit", "media"):
                    p.add_argument("--"+prefix+field+"-pin", required=True)
        if action != "resume":
            p.add_argument("--authorize-fallback", action="store_true", required=True)
    args = parser.parse_args(argv)
    check(1024 <= args.port <= 65535 and
          all(PIN.fullmatch(v) for k,v in vars(args).items() if k.endswith("_pin") or k == "approved_sha256"),
          "Provide both independent approvals and a valid unprivileged loopback port.")
    return args


def main(argv, revision, api):
    args = parse(argv)
    check(REV.fullmatch(revision))
    os.umask(0o077)
    info = api.prerequisites()
    graph = info["store"]["graphRoot"]
    fd = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stopped(api)
        api.build(info, revision, check_only=True)
        if args.action == "upgrade":
            check(shutil.disk_usage(graph).free >= 4096*MIB, "Reserve storage for two complete restores.")
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", args.port))
        previous = (scanners if args.action == "scanner" else upgrade)(api, args, revision)
        api.access(args.port)
        if previous:
            raise RuntimeError("Target launch failed. Approved fallback passed readiness and remains running.")
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, AttributeError, OverflowError, RecursionError):
        raise RuntimeError("Cutover interrupted. Inspect service state and quarantine incomplete volumes.") from None
    finally:
        os.close(fd)
