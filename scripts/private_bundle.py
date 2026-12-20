"""Assemble a private Linux evaluation bundle. No automatic signing or publishing."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile

from build_evidence import command
import cli_provenance as cli
import platform_image as platform


INSTALLER = "krino-installer.pyz"
ARCHIVE = "krino-linux-amd64.zip"
PROOF = "krino-linux-amd64.intoto.json"
GUIDES = ("administrator-acceptance", "cli-build", "platform-storage", "assessment-console", "collection",
          "operator", "feeds", "security-test-plan", "threat-model", "unified-reporting", "gosec-review", "release-readiness", "deployment-release-gates")
README = """Krino private Linux amd64 evaluation bundle
Source revision {revision}

The builder does not sign or publish software. Require independent approval
and offline verification of the outer statement before extraction. The
internal SHA256SUMS is for transfer checks only. This archive contains the
CLI, the PostgreSQL assessment service binary and its OCI image, linked
module inventories, unsigned statements, license files, deployment examples
and selected guides. See docs/release-readiness.md before evaluation.
Use the matching trusted checkout for verification tools. Deployment
requires separate infrastructure, credentials and approved content.
No production authorization, feeds, scanner tools or database are included.
Additional manifests are examples. Do not deploy development tags. Obtain
approved private digests for each separate component and review its RBAC.
"""


def statement(directory, revision):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("full approved git revision required")
    info = (directory / ARCHIVE).lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 256 << 20:
        raise ValueError("expected bounded regular archive")
    recipe = f"{cli.REPO}/blob/{revision}/scripts/private_bundle.py"
    doc = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": ARCHIVE, "digest": {"sha256": cli.digest(directory / ARCHIVE)}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": recipe,
                "externalParameters": {"source": cli.REPO, "revision": revision, "target": "linux/amd64"},
                "resolvedDependencies": [{"uri": "git+" + cli.REPO, "digest": {"gitCommit": revision}}],
            },
            "runDetails": {"builder": {"id": recipe}},
        },
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def linked_notices(root):
    modules = set()
    for name in (cli.BOM, platform.BOM):
        doc = json.loads((root / name).read_bytes())
        modules.update(item["name"] for item in doc["components"])
    for name in sorted(modules):
        if name == "stdlib":
            directory = Path(command("go", "env", "GOROOT"))
        else:
            directory = Path(command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", name))
        if not directory.is_absolute():
            raise ValueError("missing linked module directory")
        notices = [f for f in directory.iterdir() if f.is_file() and
                   f.name.upper().startswith(("LICENSE", "COPYING", "NOTICE", "COPYRIGHT", "PATENTS"))]
        if not any(f.name.upper().startswith(("LICENSE", "COPYING")) for f in notices):
            raise ValueError("manual license review required for " + name)
        for item in notices:
            yield "licenses/" + name + "/" + item.name, item


def check_statements(root, revision):
    expected = cli.statement(revision, cli.digest(root / "krino"), cli.digest(root / cli.BOM))
    if (root / cli.PROVENANCE).read_bytes() != expected:
        raise ValueError("CLI changed during staging")
    if (root / platform.PROOF).read_bytes() != platform.statement(root, revision):
        raise ValueError("service changed during staging")


def installer(root):
    # Bootstrap from an independently verified digest before reading any media.
    # All imports are from this zip application or the Python standard library.
    with zipfile.ZipFile(root / INSTALLER, "x") as app:
        for name in ("private_bundle", "build_evidence", "cli_provenance", "platform_image"):
            target = "__main__.py" if name == "private_bundle" else name + ".py"
            info = zipfile.ZipInfo(target)
            info.create_system = 3
            info.external_attr = 0o100400 << 16
            app.writestr(info, Path("scripts", name + ".py").read_bytes())


def pack(root, destination, revision):
    names = (INSTALLER, "krino", cli.BOM, cli.PROVENANCE, platform.APP, platform.BOM, platform.PROOF, platform.IMAGE)
    files = {name: root / name for name in names}
    files.update(linked_notices(root))
    # Do not glob an administrator's working tree or stage ignored credentials.
    tracked = command("git", "ls-files", "--", "deploy/platform", "deploy/results", "deploy/integrity",
                      "deploy/crds", "deploy/operator", "deploy/admission").splitlines()
    for name in ["LICENSE", *tracked, "deploy/README.md", "deploy/kustomization.yaml",
                 "scripts/render_results.sh", "scripts/render_integrity.sh", "docs/offline-delivery.md", *("docs/" + item + ".md" for item in GUIDES),
                 "scripts/render_platform.sh", "scripts/gosec-reviewed.json", "scripts/acceptance.py"]:
        target = "prerequisites.json" if name == "deploy/platform/prerequisites.json" else name
        files[target] = Path(name)
    checksums = []
    with zipfile.ZipFile(destination, "x") as archive:
        def add(name, raw):
            if (not re.fullmatch(r"[A-Za-z0-9_.+/-]+", name)
                    or any(p in ("", ".", "..") for p in name.split("/"))):
                raise ValueError("unsafe package path")
            mode = 0o500 if name in ("krino", platform.APP) or name.endswith(".sh") else 0o400
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
            checksums.append(hashlib.sha256(raw).hexdigest() + "  " + name + "\n")

        add("README.txt", README.format(revision=revision).encode())
        for name, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file():
                raise ValueError("expected regular input")
            add(name, path.read_bytes())
        add("SHA256SUMS", "".join(checksums).encode())


def build(directory):
    if (not directory.is_absolute() or directory.is_symlink() or not directory.is_dir()
            or directory.stat().st_mode & 0o077 or any(directory.iterdir())):
        raise ValueError("use an absolute, empty, private directory")
    os.environ.update(GOPROXY="off", GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOFLAGS="")
    revision = command("git", "rev-parse", "HEAD")
    subprocess.run(["go", "mod", "verify"], check=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        root = Path(tmp)
        platform.build(root)
        cli.build(root)
        shutil.copyfile("bin/krino", root / "krino")
        check_statements(root, revision)
        installer(root)
        pack(root, root / ARCHIVE, revision)
        check_statements(root, revision)
        if command("git", "rev-parse", "HEAD") != revision or command("git", "status", "--porcelain"):
            raise ValueError("checkout changed")
        (root / PROOF).write_bytes(statement(root, revision))
        os.link(root / ARCHIVE, directory / ARCHIVE)
        os.link(root / PROOF, directory / PROOF)
        os.link(root / INSTALLER, directory / INSTALLER)
    print("Unsigned bundle", revision, cli.digest(directory / ARCHIVE))



def stage(directory, revision, key, output=None):
    """Stage an authenticated copy in a new private tree on the same volume."""
    if (not directory.is_absolute() or directory != directory.resolve(strict=True)
            or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077):
        raise ValueError("private directory required")
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("invalid revision")
    target = (output or directory) / ("staged-" + revision)
    archive = directory / ARCHIVE
    if target.exists() or target.is_symlink() or archive.is_symlink() or not archive.is_file():
        raise ValueError("staging destination exists or invalid archive")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        scratch = Path(tmp)
        copy = scratch / ARCHIVE
        with archive.open("rb") as src, copy.open("xb") as dst:
            for block in iter(lambda: src.read(1 << 20), b""):
                if dst.tell() + len(block) > 256 << 20:
                    raise ValueError("oversized archive")
                dst.write(block)
        cli.verify_signature(directory, PROOF, key, statement(scratch, revision))
        root = scratch / "private"
        root.mkdir(mode=0o700)
        unpack(copy, root)
        check_statements(root, revision)
        if target.exists() or target.is_symlink():
            raise ValueError("staging destination exists")
        root.rename(target)
    print("Verified and staged private evaluation", revision)


def unpack(archive, root):
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        names = set(z.namelist())
        required = {"krino", platform.APP, platform.IMAGE, cli.BOM, platform.BOM,
                    cli.PROVENANCE, platform.PROOF, "LICENSE", "SHA256SUMS",
                    INSTALLER, "README.txt", "scripts/gosec-reviewed.json", "scripts/acceptance.py",
                    *("docs/" + item + ".md" for item in GUIDES),
                    "deploy/platform/Chart.yaml", "prerequisites.json"}
        if (not required <= names or len(names) != len(entries) or len(entries) > 4096
                or sum(e.file_size for e in entries) > 512 << 20
                or z.getinfo("SHA256SUMS").file_size > 1 << 20):
            raise ValueError("invalid archive inventory")
        checks = {}
        for line in z.read("SHA256SUMS").decode("ascii").splitlines():
            expected, name = line.split("  ", 1)
            if not re.fullmatch("[0-9a-f]{64}", expected) or name in checks:
                raise ValueError("invalid checksum entry")
            checks[name] = expected
        if set(checks) != names - {"SHA256SUMS"}:
            raise ValueError("incomplete checksum coverage")
        for entry in entries:
            name = entry.filename
            mode = 0o500 if name in ("krino", platform.APP) or name.endswith(".sh") else 0o400
            if (not re.fullmatch("[A-Za-z0-9_.+/-]{1,512}", name)
                    or any(p in ("", ".", "..") for p in name.split("/"))
                    or name != entry.orig_filename or entry.external_attr >> 16 != (0o100000 | mode)
                    or entry.compress_type != zipfile.ZIP_DEFLATED or entry.flag_bits & 1):
                raise ValueError("invalid entry")
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with z.open(entry) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
                dst.flush()
                os.fchmod(dst.fileno(), mode)
                os.fsync(dst.fileno())
            if name != "SHA256SUMS" and cli.digest(path) != checks[name]:
                raise ValueError("checksum mismatch")
    # Persist children before the release directory becomes selectable.
    for parent, _, _ in os.walk(root, topdown=False, onerror=raise_walk):
        fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def raise_walk(error):
    raise error


def compare_tree(reference, installed):
    """Require the exact signed tree, including directory and file types."""
    def members(root):
        st = root.lstat()
        if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.getuid():
            raise ValueError("unsafe release root")
        result = {}
        for parent, dirs, files in os.walk(root, onerror=raise_walk):
            for name in [*dirs, *files]:
                path = Path(parent) / name
                st = path.lstat()
                if (st.st_uid != os.getuid() or path.is_symlink() or st.st_mode & 0o077
                        or (name in files and (not path.is_file() or st.st_nlink != 1 or st.st_size > 256 << 20))):
                    raise ValueError("unsafe installed file")
                result[path.relative_to(root)] = (st.st_mode, cli.digest(path) if name in files else "")
                if len(result) > 8192:
                    raise ValueError("unexpected installation size")
        return result

    if members(reference) != members(installed):
        raise ValueError("installed tree differs from verified package")


def activate(directory, revision, key, prefix, previous, *, verify_only=False):
    """Compare-and-swap only the private evaluation selection. Never run payloads."""
    import fcntl
    import platform as host
    if (os.geteuid() == 0 or host.system() != "Linux" or host.machine() != "x86_64"
            or not prefix.is_absolute() or prefix != prefix.resolve(strict=True)
            or prefix.stat().st_uid != os.getuid() or stat.S_IMODE(prefix.stat().st_mode) != 0o700
            or not re.fullmatch("[0-9a-f]{40}", revision) or revision == "0"*40
            or (previous and not re.fullmatch("[0-9a-f]{40}", previous))):
        raise ValueError("private unprivileged Linux amd64 installation required")
    current = prefix / "current"
    destination = prefix / ("release-" + revision)
    descriptor = os.open(prefix, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        lock = fcntl.LOCK_SH if verify_only else fcntl.LOCK_EX
        fcntl.flock(descriptor, lock | fcntl.LOCK_NB)
        if verify_only:
            previous = revision
        if previous:
            if not current.is_symlink() or os.readlink(current) != "release-" + previous:
                raise ValueError("wrong prior revision")
        elif os.path.lexists(current):
            raise ValueError("previous revision required")
        if shutil.disk_usage(prefix).free < 1 << 30:
            raise ValueError("need 1 GiB free for installation")
        with tempfile.TemporaryDirectory(dir=prefix) as temp:
            scratch = Path(temp)
            stage(directory, revision, key, scratch)
            source = scratch / ("staged-" + revision)
            if verify_only:
                compare_tree(source, destination)
                print("Verified selected installation against signed bundle", revision)
                return
            if os.path.lexists(destination):
                compare_tree(source, destination)
            else:
                source.rename(destination)
            os.fsync(descriptor)
            link = scratch / "selector"
            link.symlink_to(destination.name)
            link.replace(current)
            os.fsync(descriptor)
    finally:
        os.close(descriptor)
    print("Activated private evaluation", revision, "services unchanged")


DELIVERY = "krino-transfer.json"
DELIVERY_FILES = {ARCHIVE: 256 << 20, PROOF: 16384, PROOF + ".sig": 64, INSTALLER: 1 << 20}


def copy_member(parent, name, limit, target):
    """Read each fixed name once, including when the transport is removable."""
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    with os.fdopen(fd, "rb") as src:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit
                or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1):
            raise ValueError("unsafe transfer member")
        with (target / name).open("xb") as dst:
            remaining = info.st_size
            while remaining:
                block = src.read(min(remaining, 1 << 20))
                if not block:
                    raise ValueError("incomplete transfer")
                dst.write(block)
                remaining -= len(block)
            if src.read(1):
                raise ValueError("transfer grew")
            dst.flush()
            os.fchmod(dst.fileno(), 0o400)
            os.fsync(dst.fileno())


def delivery_record(packet, revision, key, installer_pin, scratch):
    # No archive processing until the exact private copy matches the externally
    # approved statement. No import, subprocess or key selection from payloads.
    cli.verify_signature(packet, PROOF, key, statement(packet, revision))
    if cli.digest(packet / INSTALLER) != installer_pin:
        raise ValueError("wrong independently pinned installer")
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp)
        unpack(packet / ARCHIVE, root)
        check_statements(root, revision)
        if cli.digest(root / INSTALLER) != installer_pin:
            raise ValueError("installer does not match signed archive")
        record = {
            "schema": "krino.private-delivery/v1",
            "revision": revision,
            "target": "linux/amd64",
            "scope": "private-evaluation",
            "files": {name: {"sha256": cli.digest(packet / name),
                             "bytes": (packet / name).stat().st_size}
                      for name in DELIVERY_FILES},
            "contents": {name: cli.digest(root / name) for name in
                         ("krino", cli.BOM, platform.APP, platform.IMAGE,
                          platform.BOM, "prerequisites.json", "SHA256SUMS")},
        }
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def check_media(parent):
    names = set(DELIVERY_FILES) | {DELIVERY}
    with os.scandir(parent) as entries:
        for entry in entries:
            if entry.name not in names:
                raise ValueError("unexpected transfer member")
            names.remove(entry.name)
    if names:
        raise ValueError("missing transfer member")


def transfer(operation, source, revision, key, output, installer_pin):
    """Export or independently reverify and import without selecting a release."""
    import fcntl
    from contextlib import ExitStack
    if (operation not in ("export", "import") or os.geteuid() == 0
            or not re.fullmatch("[0-9a-f]{40}", revision) or revision == "0" * 40
            or not re.fullmatch("[0-9a-f]{64}", installer_pin) or installer_pin == "0" * 64
            or output.is_relative_to(source) or source.is_relative_to(output)
            or key != key.resolve(strict=True) or key.is_relative_to(source) or key.is_relative_to(output)
            or not key.is_file() or key.stat().st_uid not in (0, os.getuid()) or key.stat().st_mode & 0o022):
        raise ValueError("independent trust inputs and disjoint private roots required")
    name = "delivery-" + revision
    with ExitStack() as stack:
        def lock(root, mode):
            if root != root.resolve(strict=True):
                raise ValueError("use an absolute directory without links")
            fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
                raise ValueError("private directory required")
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
            return fd
        src = lock(source, fcntl.LOCK_SH)
        dest = lock(output, fcntl.LOCK_EX)
        if os.path.lexists(output / name) or shutil.disk_usage(output).free < 1 << 30:
            raise ValueError("new destination with 1 GiB free required")
        if operation == "import":
            check_media(src)
        with tempfile.TemporaryDirectory(dir=output) as tmp:
            scratch = Path(tmp)
            packet = scratch / name
            packet.mkdir(mode=0o700)
            for leaf, limit in DELIVERY_FILES.items():
                copy_member(src, leaf, limit, packet)
            expected = delivery_record(packet, revision, key, installer_pin, scratch)
            if operation == "import":
                copy_member(src, DELIVERY, 16384, packet)
                if (packet / DELIVERY).read_bytes() != expected:
                    raise ValueError("transfer inventory mismatch")
                check_media(src)
            else:
                with (packet / DELIVERY).open("xb") as stream:
                    stream.write(expected)
                    stream.flush()
                    os.fchmod(stream.fileno(), 0o400)
                    os.fsync(stream.fileno())
            os.fsync(lock(packet, fcntl.LOCK_EX))
            if os.path.lexists(output / name):
                raise ValueError("delivery already exists")
            packet.rename(output / name)
            os.fsync(dest)
    print("Verified", operation, name, "inventory SHA-256", hashlib.sha256(expected).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(dest="operation", required=True)
    modes.add_parser("build").add_argument("directory", type=Path)
    for operation in ("verify", "stage", "activate", "export", "import"):
        verify = modes.add_parser(operation)
        verify.add_argument("directory", type=Path)
        verify.add_argument("--revision", required=True)
        verify.add_argument("--public-key", type=Path, required=True)
        if operation in ("export", "import"):
            verify.add_argument("--output", type=Path, required=True)
            verify.add_argument("--installer-sha256", required=True)
        if operation == "verify":
            verify.add_argument("--prefix", type=Path, help="also authenticate the selected installation")
        if operation == "activate":
            verify.add_argument("--prefix", type=Path, required=True)
            verify.add_argument("--expected-current", default="")
    args = parser.parse_args()
    os.umask(0o077)
    if args.operation == "build":
        build(args.directory)
    elif args.operation in ("export", "import"):
        try:
            transfer(args.operation, args.directory, args.revision, args.public_key, args.output, args.installer_sha256)
        except (ValueError, OSError, subprocess.SubprocessError, zipfile.BadZipFile):
            raise SystemExit("Delivery refused. Check trust pins, private roots, new destination, capacity and media integrity.") from None
    elif args.operation == "verify" and args.prefix is not None:
        activate(args.directory, args.revision, args.public_key, args.prefix, "", verify_only=True)
    elif args.operation == "activate":
        activate(args.directory, args.revision, args.public_key, args.prefix, args.expected_current)
    elif args.operation == "stage":
        stage(args.directory, args.revision, args.public_key)
    else:
        cli.verify_signature(args.directory, PROOF, args.public_key, statement(args.directory, args.revision))
        print("Verified signed private bundle and source revision")
