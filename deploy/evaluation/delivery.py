"""Transfer approved offline inputs and optional signed services. Only launch starts services."""
import argparse
from dataclasses import dataclass
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile

import delivery_lifecycle as lifecycle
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


def fresh(records):
    check(all(instant(item["expires"]) > dt.datetime.now(dt.timezone.utc) for item in records.values()),
          "Media expired. Reauthorize fresh inputs.")


def service_set(args, revision, scratch, modes):
    """Authenticate the fixed service role set before importing any material."""
    exporting = args.action == "export"
    if all(v is None for v in (args.kit_pin, args.kit_signer_pin, args.services, args.include, args.trial_id)):
        check(args.action != "launch", "Launch needs the separately signed service kit.")
        return None
    check(args.include in ("demo", "scanner", "registry") and PIN.fullmatch(args.kit_pin or "")
          and PIN.fullmatch(args.kit_signer_pin or "") and bool(args.services) == exporting,
          "Use --include, --kit-pin and --kit-signer-pin. Give --services only on export.")
    check((args.include != "demo") == ("scanner" in modes),
          "The service selection must agree with the approved scanner inputs.")
    names = ["krino-eval-db", "krino-eval-processor", "krino-eval-web"]
    if args.include != "demo":
        names.append("krino-eval-audit")
    if args.include == "registry":
        names.append("krino-eval-transfer")
    images = {name: "localhost/"+name+":local" for name in names}
    if args.trial_id is not None:
        check("project" in modes and PIN.fullmatch(args.trial_id),
              "Transfer an isolated worker only with its approved project.")
        images["krino-eval-trial"] = args.trial_id
    private = scratch/"services"
    media = args.directory/"services"
    source = args.services if exporting else media
    check(source.is_absolute() and source.resolve() == source and source.is_dir(),
          "Use an absolute local service directory without links.")
    private.mkdir(mode=0o700)
    records = kit.stage(source, private, images, revision, args.kit_pin, args.kit_signer_pin)
    if exporting:
        shutil.copytree(private, media)
    return records


@dataclass
class Approved:
    """In-process handoff. Never take these flags or labels from an unsigned manifest."""
    argv: list
    revision: str
    manifest: str
    records: dict
    pins: dict
    services: dict
    recipient: str
    signer: str
    pod: object

    def validate(self, owned, images, revision, input_volume):
        check(self.revision == revision, "Checkout changed since approval.")
        fresh(self.records)
        expected = {k: self.services[k] for k in images}
        for name, tag in images.items():
            item = expected[name]
            check(item["tag"] == tag and kit.check_id(owned("image", tag), revision, name) == item["id"],
                  "Service differs from the installed, approved kit.")
        if "scanner" in self.records:
            volume = owned("volume", input_volume+"-"+self.manifest)
            check(volume and volume.get("Driver") == "local" and not volume.get("Options")
                  and (volume.get("Labels") or {}).get("io.krino.policy") == self.pins["audit"]
                  and (volume.get("Labels") or {}).get("io.krino.media") == self.pins["media"],
                  "Missing volume for this scanner delivery.")
        marker = owned("volume", "krino-ready-"+self.manifest)
        check(marker and marker.get("Driver") == "local" and not marker.get("Options")
              and (marker.get("Labels") or {}).get("io.krino.delivery") == self.manifest,
              "Delivery is incomplete. Do not start this generation.")
        labels = marker["Labels"]
        check(labels.get("io.krino.recipient") == self.recipient and labels.get("io.krino.signer") == self.signer and
              labels.get("io.krino.revision") == revision, "Installation differs from approved site or signer.")
        lifecycle.available(owned, self.pod, self.manifest, revision, labels)
        fresh(self.records)
        return {name: item["id"] for name, item in expected.items()}

    def record_ready(self, pod, label):
        # Empty markers are local lifecycle history, never trusted for authorizing a launch.
        role = "scanner" if self.argv[0] == "live" else "project"
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"krino-launch-{stamp}-{role}-{self.manifest}-{secrets.token_hex(6)}"
        pod("volume", "create", "--label", label, "--label", "io.krino.delivery="+self.manifest, name)
        print("Activated", role, "· delivery", self.manifest)


def history(prerequisites, owned, pod, name, label, *unused):
    prerequisites()
    names = pod("volume", "ls", "--quiet", "--filter", "label="+label,
                "--filter", "label=io.krino.delivery").splitlines()
    events = []
    for volume in names:
        active = re.fullmatch(r"krino-launch-([0-9]{8}T[0-9]{6}Z)-(scanner|project)-([a-f0-9]{64})-[a-f0-9]{12}", volume)
        ready = re.fullmatch(r"krino-ready-([a-f0-9]{64})", volume)
        if not active and not ready:
            continue
        manifest = active[3] if active else ready[1]
        item = owned("volume", volume)
        check(item and (item.get("Labels") or {}).get("io.krino.delivery") == manifest,
              "Inconsistent local delivery records. Review the storage account.")
        events.append((active[1], active[2], manifest) if active else ("Installed", "inputs", manifest))
        if ready and item["Labels"].get("io.krino.instance"):
            data = item["Labels"]
            chain = lifecycle.read_chain(owned, pod, manifest, data["io.krino.revision"],
                                         data["io.krino.recipient"], data["io.krino.instance"])
            for pin, when, operation, signer in chain:
                events.append((when.strftime("%Y%m%dT%H%M%S.%fZ"), operation, manifest, "decision", pin, "signer", signer))
    print("Local delivery history · readiness and signed decisions · check current approval before reuse")
    for event in sorted(events, reverse=True):
        print(*event)
    if not events:
        print("No combined delivery history in this evaluation account.")


def launch_args(args, pins):
    check(args.action == "launch" or all(v is None for v in
          (args.run, args.trial_image, args.port, args.transfer_pin)), "Worker settings apply only to launch.")
    if args.retain_originals or args.review_build:
        check(args.action == "launch" and args.run == "scanner" and args.retain_originals,
              "Private live review needs scanner launch, retention and separate local volumes.")
    if args.action != "launch":
        return []
    check(args.run in ("scanner", "project"), "Choose one approved worker with --run scanner or project.")
    if args.run == "scanner":
        check("audit" in pins and args.trial_image is None, "This delivery does not authorize a scanner launch.")
        result = ["live", "--audit-pin", pins["audit"]]
        if args.retain_originals:
            result.append("--retain-originals")
        if args.review_build:
            result.append("--review-build")
        if args.transfer_pin is not None:
            check(args.include == "registry" and PIN.fullmatch(args.transfer_pin),
                  "Private registry transfer needs a registry kit and a separate local grant.")
            result.extend(["--transfer-pin", args.transfer_pin])
    else:
        trial = args.trial_id or args.trial_image
        check("project" in pins and PIN.fullmatch(trial or "") and args.transfer_pin is None
              and (args.trial_id is None or args.trial_image is None),
              "Project use needs one approved isolated worker image and no registry.")
        result = ["demo", "--project-pin", pins["project"], "--trial-image", trial]
        if "build" in pins:
            result.extend(["--build-pin", pins["build"]])
    if args.port is not None:
        check(1024 <= args.port <= 65535, "Choose a valid unprivileged loopback port.")
        result.extend(["--port", str(args.port)])
    return result


def install(records, pins, scratch, hooks, services, manifest, revision, recipient, signer, renewal=None):
    prerequisites, owned, pod, name, label = hooks[:5]
    suffix = "-"+manifest if services else ""
    name += suffix
    project = project_media.PROJECT + suffix
    # A changed delivery must never reset a prior candidate's single-use directory.
    output = project_media.OUTPUT + ("-"+pins["build"] if services and "build" in pins else "")
    graph = prerequisites()["store"]["graphRoot"]
    lock = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if renewal:
            # Recheck after acquiring the same store lock used by retirement.
            renewal_source(renewal, revision, owned, pod, hooks[3])
        need = sum(x["bytes"] for x in records.values()) + 256 * MIB
        if services:
            need += max(4096*MIB, sum(x["bytes"] for x in services.values()))
        check(shutil.disk_usage(graph).free >= need, "Insufficient storage for authorized volumes.")
        for service in ("krino-eval-trial", "krino-eval-audit", "krino-eval-processor", "krino-eval-db",
                        "krino-eval-web", "krino-eval-transfer"):
            check(renewal or owned("container", service) is None, "Stop the evaluation before provisioning inputs.")
        if "scanner" in records:
            check(owned("volume", name) is None, "Existing scanner volume. No automatic replacement.")
        if "project" in records:
            project_media.guard_output(owned, pins.get("build"), output)
            check(owned("volume", project) is None and
                  ("build" not in pins or owned("volume", output) is None),
                  "Project or candidate volume already exists. Preserve prior decisions.")
        fresh(records)
        if services:
            check(owned("volume", "krino-ready-"+manifest) is None, "Delivery already installed.")
            images = {key: item["tag"] for key, item in services.items()}
            if renewal:
                for service, tag in images.items():
                    check(kit.check_id(owned("image", tag), revision, service) == services[service]["id"],
                          "Service changed. No renewal.")
            else:
                kit.load_staged(scratch/"services", services, images, revision, owned, pod)
            fresh(records)
        if "project" in records:
            project_media.provision(pod, owned, label, scratch/"project.tar", pins["project"], pins.get("build"),
                                    project=project, output=output)
        if "scanner" in records:
            pod("volume", "create", "--label", label, "--label", "io.krino.policy="+pins["audit"],
                "--label", "io.krino.media="+pins["media"], name)
            pod("volume", "import", name, str(scratch/"scanner.tar"), timeout=900)
        if services:
            fresh(records)
            pod("volume", "create", "--label", label, "--label", "io.krino.delivery="+manifest,
                "--label", "io.krino.instance="+secrets.token_hex(32), "--label", "io.krino.signer="+signer,
                "--label", "io.krino.recipient="+recipient, "--label", "io.krino.revision="+revision,
                "krino-ready-"+manifest)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Provisioning interrupted. Quarantine reserved volumes before any startup.") from None
    finally:
        os.close(lock)
    print("Installed inputs. Scanner and build authorization remain separate. No services started.")


def previous_policy(path, expected):
    check(path.is_absolute() and path.resolve() == path, "Use a private directory without links.")
    fd = os.open(path, scanner_media.FLAGS | os.O_DIRECTORY)
    try:
        scanner_media.secure_dir(fd)
        with scanner_media.opened(fd, "policy.json", 65536) as f:
            raw = f.read(65537)
    finally:
        os.close(fd)
    check(len(raw) <= 65536 and hashlib.sha256(raw).hexdigest() == expected, "Prior policy pin changed.")
    return json.loads(raw, object_pairs_hook=scanner_media.unique)


def renewal_due(prior, candidate, hours, now):
    """Advance only database versions within the same approved scan scope."""
    check({k: v for k, v in prior.items() if k not in ("feeds", "expires")} ==
          {k: v for k, v in candidate.items() if k not in ("feeds", "expires")} and
          prior["feeds"].keys() == candidate["feeds"].keys(), "Renewal cannot change assessment scope.")
    deadline = min(instant(x["expires"]) for x in (prior, *prior["feeds"].values()))
    after = min(instant(x["expires"]) for x in (candidate, *candidate["feeds"].values()))
    check(after > max(deadline, now), "No improvement to scanner availability.")
    updated = False
    for name, old in prior["feeds"].items():
        new = candidate["feeds"][name]
        if new == old:
            continue
        check(new.get("basis") == old.get("basis") == "evaluation" and
              new.get("ecosystem") == old.get("ecosystem") and
              new["sha256"] != old["sha256"] and instant(new["issued"]) > instant(old["issued"]) and
              instant(new["expires"]) >= instant(old["expires"]),
              "A changed stream requires new, current evaluation data with the same origin.")
        prior_grant = old.get("grype_snapshot", {})
        next_grant = new.get("grype_snapshot", {})
        check(bool(prior_grant) == bool(next_grant) and
              all(prior_grant.get(k) == next_grant.get(k) for k in ("scope", "reader", "schema_sha256")),
              "Use a separate installation for changed Grype compatibility.")
        updated = True
    check(updated, "A renewal must update an approved scanner database.")
    print("Prior scanner coverage expires", deadline.isoformat())
    return deadline <= now + dt.timedelta(hours=hours)


def renewal_source(args, revision, owned, pod, name):
    current = owned("volume", name+"-"+args.prior_manifest)
    check(current and current.get("Driver") == "local" and not current.get("Options") and
          current.get("Labels", {}).get("io.krino.policy") == args.prior_pin,
          "Prior installation does not match the operator pin.")
    marker = lifecycle.labels(owned, "krino-ready-"+args.prior_manifest, args.prior_manifest)
    check(marker.get("io.krino.recipient") == args.recipient and marker.get("io.krino.revision") == revision,
          "Prior generation belongs to a different site or revision.")
    lifecycle.available(owned, pod, args.prior_manifest, revision, marker)


def renew(args, revision, hooks, services, scratch, records, pins):
    # The signed candidate has already been fully staged and verified. The
    # previous pin comes from the operator, never from the incoming media.
    prior = previous_policy(args.prior_policy, args.prior_pin)
    with tarfile.open(scratch/"scanner.tar", "r:") as archive:
        with archive.extractfile("policy.json") as f:
            raw = f.read(65537)
    check(hashlib.sha256(raw).hexdigest() == pins["audit"])
    candidate = json.loads(raw, object_pairs_hook=scanner_media.unique)
    if not renewal_due(prior, candidate, args.within_hours, dt.datetime.now(dt.timezone.utc)):
        print("Renewal not due. No change.")
        return
    prerequisites, owned, pod, name, label = hooks[:5]
    for service, item in services.items():
        check(kit.check_id(owned("image", item["tag"]), revision, service) == item["id"],
              "Renewal requires the already installed service set.")
    if owned("volume", "krino-ready-"+args.manifest) is not None:
        renewal_source(args, revision, owned, pod, name)
        Approved([], revision, args.manifest, records, pins, services, args.recipient, args.signer, pod).validate(
            owned, {k: v["tag"] for k, v in services.items()}, revision, name)
        print("Renewal already staged. No change.")
        return
    install(records, pins, scratch, hooks, services, args.manifest, revision, args.recipient, args.signer, renewal=args)



def deliver(args, revision, hooks):
    pins = {k: getattr(args, k) for k in ("audit", "media", "project", "build") if getattr(args, k) is not None}
    exporting = args.action == "export"
    check(re.fullmatch("[0-9a-f]{40}", revision) and all(PIN.fullmatch(x) for x in pins.values()))
    check(("audit" in pins) == ("media" in pins) and ("build" not in pins or "project" in pins)
          and ("audit" in pins or "project" in pins), "Specify both scanner pins, a project pin, or both sets.")
    parts = [k for k, pin in (("scanner", "audit"), ("project", "project")) if pin in pins]
    if args.action == "renew":
        check(parts == ["scanner"] and args.include in ("scanner", "registry") and
              PIN.fullmatch(args.prior_pin or "") and PIN.fullmatch(args.prior_manifest or "") and
              args.prior_policy and args.within_hours and 1 <= args.within_hours <= 12,
              "Renew only signed scanner kits. Supply the previous policy directory, policy and delivery pins and a 1–12 hour window.")
    else:
        check(all(v is None for v in (args.prior_pin, args.prior_policy, args.prior_manifest, args.within_hours)),
              "Prior generation settings apply only to renew.")
    worker = launch_args(args, pins)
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
        services = service_set(args, revision, scratch, parts)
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
        document = {"schema": SCHEMA, "revision": revision, "recipient": args.recipient,
                    "pins": pins, "records": records}
        if services:
            document.update(schema="krino.private-inputs/v2", services={
                "manifest": args.kit_pin, "signer": args.kit_signer_pin, "include": args.include})
        statement = canonical(document)
        if exporting:
            with (target/"inputs.json").open("xb") as stream:
                stream.write(statement)
            print("Unsigned private export. Have the custodian verify and sign inputs.json.")
            print("Manifest SHA-256", hashlib.sha256(statement).hexdigest())
        else:
            check(statement == expected, "Media, revision, recipient or requested permissions differ from approval.")
            print("Authenticated input set for", args.recipient, revision)
            if args.action == "install":
                install(records, pins, scratch, hooks, services, args.manifest, revision, args.recipient, args.signer)
            elif args.action == "renew":
                renew(args, revision, hooks, services, scratch, records, pins)
            elif worker:
                check(len(hooks) == 6, "Missing launcher.")
                return Approved(worker, revision, args.manifest, records, pins, services, args.recipient, args.signer, hooks[2])


def main(argv, revision, *hooks):
    if argv and argv[0] in ("request", "apply"):
        return lifecycle.main(argv, revision, hooks)
    if argv == ["history"]:
        check(os.getuid() != 0, "Use a rootless evaluation account.")
        return history(*hooks)
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Use delivery request and apply for signed retirement and recovery. Use delivery history to list local events.")
    parser.add_argument("action", choices=("export", "verify", "install", "launch", "renew"))
    parser.add_argument("--prior-pin", help="Previously approved audit policy SHA-256")
    parser.add_argument("--prior-policy", type=Path, help="Retained prior scanner directory")
    parser.add_argument("--prior-manifest", help="Previously installed combined delivery SHA-256")
    parser.add_argument("--within-hours", type=int, help="Renew within 1–12 hours of coverage expiry")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--recipient", required=True, help="Approved receiving site identifier")
    for field in ("scanner", "project"):
        parser.add_argument("--"+field+"-dir", type=Path, help="Private inputs for export only")
    for field in ("audit", "media", "project", "build", "manifest", "signer"):
        parser.add_argument("--"+field+"-pin", dest=field, help="Independent "+field+" SHA-256 approval")
    parser.add_argument("--include", choices=("demo", "scanner", "registry"), help="Also verify the service kit")
    parser.add_argument("--services", type=Path, help="Signed service directory for export only")
    parser.add_argument("--kit-pin", help="Trusted service manifest SHA-256")
    parser.add_argument("--kit-signer-pin", help="Trusted service signer DER SHA-256")
    parser.add_argument("--run", choices=("project","scanner"), help="Worker to start on explicit launch only")
    parser.add_argument("--trial-id", help="Approved image ID of the trial worker included in the signed kit")
    parser.add_argument("--trial-image", help="Pinned local trial image for project launch")
    parser.add_argument("--transfer-pin", help="Independent private registry grant for scanner launch")
    parser.add_argument("--retain-originals", action="store_true", help="Use the site's private capture volumes")
    parser.add_argument("--review-build", action="store_true", help="Use existing local private review grants")
    parser.add_argument("--port", type=int, help="Local browser port for launch")
    args = parser.parse_args(argv)
    check(os.getuid() != 0 and re.fullmatch("[a-z0-9][a-z0-9._-]{0,62}", args.recipient),
          "Use an unprivileged account and a short receiving site identifier.")
    old = os.umask(0o077)
    try:
        approved = deliver(args, revision, hooks)
    except (ValueError, OSError, KeyError, AttributeError, TypeError, OverflowError, RecursionError, tarfile.TarError):
        raise RuntimeError("Check private directories, media, signature and authorization limits.") from None
    finally:
        os.umask(old)
    if approved is not None:
        return hooks[-1](approved)
