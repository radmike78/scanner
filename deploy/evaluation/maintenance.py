"""Private backup and isolated restore rehearsal for the two-tenant evaluation."""
import argparse
import base64
import io
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from scanner_media import FLAGS, MIB, PIN, check, opened, secure_dir

LIMITS = {"database.dump": 192*MIB, "audit.log": 32*MIB, "checkpoint.json": 2048, "manifest.json": 4096}
SPACE = 256*MIB


def unpack(tape, destination, revision, image):
    check(0 < tape.tell() <= SPACE, "Unexpected backup size.")
    tape.seek(0)
    seen = set()
    destination.mkdir(mode=0o700)
    # The archive comes from our pinned database service. Never extract
    # paths, permissions, links, or executable metadata from archive members.
    with tarfile.open(fileobj=tape, mode="r:") as archive:
        for item in archive:
            check(item.name in LIMITS and item.name not in seen and item.isreg() and
                  not item.issparse() and 0 < item.size <= LIMITS[item.name], "Invalid backup component.")
            seen.add(item.name)
            with (destination/item.name).open("xb") as out, archive.extractfile(item) as stream:
                shutil.copyfileobj(stream, out, 1 << 20)
    check(seen == set(LIMITS), "Incomplete backup.")
    pin = hashlib.sha256((destination/"manifest.json").read_bytes()).hexdigest()
    print("Backup manifest SHA-256", pin)
    print("Record source revision", revision, "and database image", image, "in the independent register.")
    print("Unsigned backup. Verify tenant histories and sign before any restore.")


def rotation_key(raw):
    # Compare canonical key material, not filenames or alternative PEM encodings.
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/]{59}=)\n-----END PUBLIC KEY-----\n", raw)
    check(match, "Rotation requires canonical Ed25519 SPKI public keys.")
    der = base64.b64decode(match.group(1), validate=True)
    check(der.startswith(bytes.fromhex("302a300506032b6570032100")) and
          base64.b64encode(der) == match.group(1), "Expected a canonical Ed25519 public key.")
    return der


def inputs(tape, folder, key, pin, next_key=None, next_pin=None):
    # Only host-created, fixed-name regular entries reach the isolated reader.
    root = os.open(folder, FLAGS | os.O_DIRECTORY)
    try:
        secure_dir(root)
        with tarfile.open(fileobj=tape, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            keys = {"trusted.pem": key}
            limits = {"manifest.sig": 64, **LIMITS, "trusted.pem": 4096}
            previous = None
            if next_key is not None:
                keys["next.pem"] = next_key
                limits.update({"rotation.sig": 64, "next.pem": 4096})
            for name, limit in limits.items():
                if name in keys:
                    source = os.open(keys[name].parent, FLAGS | os.O_DIRECTORY)
                    try:
                        secure_dir(source)
                        handle = opened(source, keys[name].name, limit)
                    finally:
                        os.close(source)
                else:
                    handle = opened(root, name, limit)
                with handle:
                    member = tarfile.TarInfo(name)
                    member.size = os.fstat(handle.fileno()).st_size
                    member.mode = 0o600
                    member.uid = member.gid = 70
                    if name == "manifest.json" or name in keys:
                        raw = handle.read(limit+1)
                        check(len(raw) == member.size <= limit, "Recovery inputs changed during staging.")
                        if name == "manifest.json":
                            check(hashlib.sha256(raw).hexdigest() == pin, "Wrong approved revision.")
                        elif next_key is not None:
                            der = rotation_key(raw)
                            if name == "trusted.pem":
                                previous = der
                            else:
                                check(previous and previous != der and hashlib.sha256(der).hexdigest() == next_pin,
                                      "Expected a distinct approved next public key.")
                        tar.addfile(member, io.BytesIO(raw))
                    else:
                        tar.addfile(member, handle)
                    check(not handle.read(1), "Backup changed during staging.")
        tape.seek(0)
    finally:
        os.close(root)


def environment(mode, image, data, pin):
    args = ["podman", "run", "--pull=never", "--image-volume=ignore", "--rm", "--timeout=420",
            "--network=none", "--read-only", "--user=70:70", "--cap-drop=all",
            "--security-opt=no-new-privileges", "--pids-limit=96", "--memory=1536m", "--cpus=2",
            "--tmpfs=/tmp:rw,noexec,nodev,nosuid,size=256m,mode=1777"]
    if mode == "backup":
        args.extend(["-v", data+":/var/lib/postgresql/data:nocopy,nodev,nosuid,noexec"])
    elif mode == "restore":
        args.extend(["-i", "-v", data+":/var/lib/postgresql/data:U,nocopy,nodev,nosuid,noexec"])
    else:
        args.extend(["-i", "--tmpfs=/var/lib/postgresql/data:rw,noexec,nodev,nosuid,size=768m,mode=1777"])
    script = Path(__file__).with_name("maintenance.sh").read_text(encoding="utf8")
    return [*args, "--entrypoint=/bin/sh", image, "-ec", script, "maintenance", mode, pin or ""]


def main(argv, revision, prerequisites, owned, database, data):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("backup", "rehearse"))
    p.add_argument("directory", type=Path)
    p.add_argument("--image", required=True, help="Approved local database image ID for this checkout")
    p.add_argument("--authorize-all-tenants", action="store_true", required=True,
                   help="Confirm the change record permits this operation for both evaluation and local data")
    p.add_argument("--approved-sha256", help="Approved database recovery manifest pin")
    p.add_argument("--key", type=Path, help="Trusted public key outside the recovery media")
    p.add_argument("--next-key", type=Path, help="Second public key for a dual-signature rehearsal")
    p.add_argument("--next-key-sha256", help="Separately approved SHA-256 of the next Ed25519 DER public key")
    args = p.parse_args(argv)
    os.umask(0o077)
    target = args.directory
    check(PIN.fullmatch(args.image) and re.fullmatch("[a-f0-9]{40}", revision))
    check(target.is_absolute() and target.resolve() == target,
          "Choose a private absolute directory without symlinks.")
    if args.next_key is not None or args.next_key_sha256 is not None:
        check(args.action == "rehearse" and args.next_key and args.next_key.is_absolute()
              and args.next_key.resolve() == args.next_key and not args.next_key.is_relative_to(target)
              and PIN.fullmatch(args.next_key_sha256 or ""),
              "Use both next key options, with a separate trust directory, for a rotation rehearsal.")
    if args.action == "backup":
        check(args.key is None and args.approved_sha256 is None and not target.exists(),
              "Backup needs a new directory and no verification options.")
        check(target.parent.stat().st_mode & 0o077 == 0 and target.parent.stat().st_uid == os.getuid(),
              "Use an owner-only parent directory for the backup.")
        check(shutil.disk_usage(target.parent).free >= 2*SPACE + 64*MIB, "Insufficient private backup storage.")
    else:
        check(args.key and args.key.is_absolute() and args.key.resolve() == args.key and
              not args.key.is_relative_to(target) and PIN.fullmatch(args.approved_sha256 or ""),
              "Use an approved manifest SHA-256 and separate private trust directory.")
    graph = prerequisites()["store"]["graphRoot"]
    lock = os.open(graph, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for service in (database, "krino-eval-web", "krino-eval-processor", "krino-eval-trial",
                        "krino-eval-audit", "krino-eval-transfer"):
            check(owned("container", service) is None, "Stop evaluation services before maintenance.")
        if args.action == "backup" and owned("volume", "krino-eval-cutover"):
            import cutover
            active = cutover.volume(owned, cutover.ACTIVE)
            check(active["Labels"].get("io.krino.launcher") == revision, "Use the approved target launcher.")
            revision = active["Labels"]["io.krino.revision"]
            check(re.fullmatch("[a-f0-9]{40}", revision))
            data = cutover.selected(owned, revision, args.image)
        image = owned("image", args.image)
        check(image and image.get("Id", "").removeprefix("sha256:") == args.image and
              image.get("Labels", {}).get("io.krino.revision") == revision and
              image.get("Config", {}).get("Entrypoint") == ["/bin/sh", "/opt/database.sh"],
              "Use the approved evaluation database image for this checkout.")
        if args.action == "backup":
            volume = owned("volume", data)
            check(volume and volume["Driver"] == "local" and not volume.get("Options") and
                  not volume.get("MountCount"), "Expected an idle local evaluation database volume.")
        check(shutil.disk_usage(tempfile.gettempdir()).free >= SPACE + 64*MIB,
              "Reserve 320 MiB of private scratch.")
        command = environment(args.action, args.image, data, args.approved_sha256)
        with tempfile.TemporaryFile() as tape:
            if args.action == "backup":
                subprocess.run(command, stdout=tape, stderr=subprocess.DEVNULL, check=True, timeout=450)
                unpack(tape, target, revision, args.image)
            else:
                inputs(tape, target, args.key, args.approved_sha256, args.next_key, args.next_key_sha256)
                if args.next_key:
                    command.append("rotate")
                subprocess.run(command, stdin=tape, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               check=True, timeout=450)
                if args.next_key:
                    print("Current and next key signatures verified. No trust register modified.")
                print("Signature, restore, migrations, role readiness and evaluation audit replay passed.")
                print("The disposable restore has ended. No cutover or service startup.")
    except subprocess.CalledProcessError as exc:
        # Never forward database or runtime stderr, paths, or argv to the console.
        stage = {31: "private input staging", 32: "signature and archive verification",
                 33: "disposable database initialization", 34: "private PostgreSQL startup",
                 35: "role creation", 36: "transactional restore", 37: "schema migration",
                 38: "scoped login readiness", 39: "audit replay",
                 125: "rootless container initialization"}.get(exc.returncode, "maintenance process")
        raise RuntimeError("Maintenance stopped during " + stage +
                           ". Check private storage, media and role scope. Quarantine any partial backup.") from None
    except (subprocess.SubprocessError, tarfile.TarError, OSError, ValueError):
        raise RuntimeError("Maintenance failed. Check stopped services, approved media, storage and role scope. "
                           "Quarantine any partial backup.") from None
    finally:
        os.close(lock)
