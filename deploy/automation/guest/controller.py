"""Offline VM controller. All files are inside the permit-pinned execution image."""
import datetime as dt
from email.utils import parsedate_to_datetime
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent
INPUT = ROOT / "input"
KEY = "/usr/share/keyrings/debian-archive-trixie-security-automatic.gpg"
PHASES = ("apply", "postflight", "recovery")


def require(ok):
    if not ok:
        raise ValueError("invalid guest trial")


def read(path, limit):
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit)
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def parse_index(release, compressed, plan, now, ubuntu=False):
    lines = release.splitlines()
    expected = (("Origin: Ubuntu", "Label: Ubuntu", "Suite: noble-security", "Codename: noble", "Version: 24.04")
                if ubuntu else ("Origin: Debian", "Label: Debian-Security", "Codename: trixie-security", "Version: 13"))
    for item in expected:
        require(lines.count(item) == 1)
    def date(prefix):
        value, = [row[len(prefix):] for row in lines if row.startswith(prefix)]
        return parsedate_to_datetime(value)
    start = date("Date: ")
    # Ubuntu often omits Valid-Until. Apply a local 48-hour maximum.
    end = start + dt.timedelta(hours=48) if ubuntu else date("Valid-Until: ")
    if ubuntu and any(row.startswith("Valid-Until:") for row in lines):
        end = min(end, date("Valid-Until: "))
    require(start <= now and now + dt.timedelta(minutes=25) < end <= start + dt.timedelta(days=7))
    entries = release.split("\nSHA256:\n", 1)[1].splitlines()
    entry, = [e.split() for e in entries if e.endswith(" main/binary-amd64/Packages.xz")]
    require(entry == [sha(compressed), str(len(compressed)), "main/binary-amd64/Packages.xz"])
    xz = lzma.LZMADecompressor(memlimit=64 << 20)
    raw = xz.decompress(compressed, max_length=32 << 20)
    require(xz.eof and not xz.unused_data)
    entries = [block for block in raw.decode().split("\n\n") if block.startswith("Package: " + plan["package_name"] + "\n")]
    block, = entries
    record = unique([row.split(": ", 1) for row in block.splitlines() if row and not row[0].isspace() and ": " in row])
    require(record["Architecture"] == "amd64" and record["Version"] == plan["candidate_version"])
    return record["SHA256"], int(record["Size"])


def verify(plan, directory):
    require(os.uname().machine == "x86_64")
    catalog = read(INPUT / "catalog.json", 4096)
    selector = plan["selector"]
    require(sha(catalog) == selector["catalog_sha256"])
    data = json.loads(catalog, object_pairs_hook=unique)
    distribution = selector["distribution"]
    profiles = {"debian-13": ("apt-guest/v1", "trixie", "trixie-security"),
                "ubuntu-24.04": ("apt-guest/v1", "noble", "noble-security"),
                "rhel-9": ("dnf-guest/v1", "el9-baseos", "rhel-9-baseos"),
                "rocky-9": ("dnf-guest/v1", "el9-baseos", "rocky-9-baseos"),
                "almalinux-9": ("dnf-guest/v1", "el9-baseos", "almalinux-9-baseos")}
    require(profiles[distribution] == (selector["profile"], data["stream"], selector["repository"]))
    rpm = selector["profile"] == "dnf-guest/v1"
    require(data["dependencies"] == "unchanged" and data["service"] == "systemd-journald.service"
            and data["restart"] == "reboot" and data["recovery"] == "restore-original"
            and data["repository"] == selector["repository"])
    for field in ("package_name", "installed_version", "candidate_version"):
        require(data[field] == plan[field])
    for field in ("target", "disk_sha256", "advisory", "reference", "fix_path"):
        require(data[field] == selector[field])
    for name in ("kernel", "initrd", "disk.qcow2"):
        with (INPUT / name).open("rb") as f:
            require(hashlib.file_digest(f, "sha256").hexdigest() == data[("disk" if name == "disk.qcow2" else name) + "_sha256"])
    image = json.loads(subprocess.check_output(["qemu-img", "info", "--output=json", "-f", "qcow2", INPUT / "disk.qcow2"], timeout=20))
    require("backing-filename" not in image and image["virtual-size"] <= 8 << 30)
    now = dt.datetime.now(dt.UTC)
    params = {"distribution": distribution, "stream": data["stream"]}
    if "application" in data:
        import runpy
        validator = runpy.run_path(str(ROOT / "application.py"))["validate_profile"]
        params["application"] = validator(data["application"])
    if rpm:
        # The independent approver pins one supported BaseOS RPM and signing key.
        # No online solver, third-party repositories or unsigned candidates.
        issued = dt.datetime.fromisoformat(data["issued_at"])
        expires = dt.datetime.fromisoformat(data["expires_at"])
        require(issued <= now and now + dt.timedelta(minutes=25) < expires <= issued + dt.timedelta(days=7))
        require(re.fullmatch(r"RPM-GPG-KEY-[a-zA-Z0-9._-]{1,80}", data["key"]))
        require(re.fullmatch("[0-9a-f]{64}", data["key_sha256"]))
        require(re.fullmatch("[0-9a-f-]{36}", data["root_uuid"]))
        params.update(key=data["key"], key_sha256=data["key_sha256"], root_uuid=data["root_uuid"])
        deb = read(INPUT / "candidate.rpm", 64 << 20)
        payload, size = data["rpm_sha256"], len(deb)
    else:
        ubuntu = distribution == "ubuntu-24.04"
        key = "/usr/share/keyrings/ubuntu-archive-keyring.gpg" if ubuntu else KEY
        release = directory / "Release"
        require(sha(read(INPUT / "InRelease", 1 << 20)) == data["InRelease_sha256"])
        subprocess.run(["sqv", "--keyring", key, "--cleartext", "--output", release, INPUT / "InRelease"],
                       check=True, timeout=15, capture_output=True)
        payload, size = parse_index(read(release, 1 << 20).decode(), read(INPUT / "Packages.xz", 8 << 20),
                                    plan, now, ubuntu)
        deb = read(INPUT / "candidate.deb", 64 << 20)
    require(len(deb) == size and sha(deb) == payload)
    (directory / "payload").write_bytes(deb + bytes(-size % 512))
    return {**params, "size": size, "payload": payload, **{k: plan[k] for k in ("package_name", "installed_version", "candidate_version")}}


def boot(phase):
    require(phase in PHASES)
    params = json.loads(read(Path("plan"), 2048))
    ticket = "krino-" + secrets.token_hex(16)
    disk = "recovery.qcow2" if phase == "recovery" else "trial.qcow2"
    if phase != "postflight":
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", INPUT / "disk.qcow2", disk],
                       check=True, timeout=20)
    Path("meta-data").write_text(f"instance-id: {ticket}\nlocal-hostname: krino-lab\n")
    Path("network-config").write_text("version: 2\nethernets: {}\n")
    code = (ROOT / "guest.py").read_text()
    if "application" in params:
        code += "\n" + (ROOT / "application.py").read_text()
    Path("user-data").write_text("#!/usr/bin/python3\n" + code + "\nperform(" + repr(dict(params, ticket=ticket, phase=phase)) + ")\n")
    subprocess.run(["genisoimage", "-quiet", "-V", "cidata", "-J", "-r", "-o", "seed.iso",
                    "meta-data", "network-config", "user-data"], check=True, timeout=10)
    share = Path(shutil.which("qemu-system-x86_64")).resolve().parents[1] / "share"
    root = "UUID=" + params["root_uuid"] if "root_uuid" in params else "/dev/vda1"
    args = ["qemu-system-x86_64", "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "768", "-smp", "1",
            "-kernel", INPUT / "kernel", "-initrd", INPUT / "initrd", "-append",
            f"root={root} ro console=ttyS0 net.ifnames=0 systemd.mask=systemd-networkd-wait-online.service",
            "-L", share / "qemu", "-bios", share / "seabios/bios-256k.bin",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-nic", "none", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-no-reboot", "-smbios", "type=1,serial=" + ticket, "-drive", f"file={disk},format=qcow2,if=virtio",
            "-drive", "file=seed.iso,format=raw,if=virtio,readonly=on"]
    if phase == "apply":
        args.extend(["-drive", "file=payload,format=raw,if=virtio,readonly=on"])
    start = time.monotonic()
    with tempfile.TemporaryFile() as console:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=console, stderr=subprocess.DEVNULL) as proc:
            try:
                while proc.poll() is None:
                    require(time.monotonic() - start < 390 and console.tell() < 2 << 20)
                    time.sleep(.5)
                require(proc.returncode == 0 and console.tell() < 2 << 20)
            finally:
                if proc.poll() is None:
                    proc.kill()
        console.seek(0)
        row, = [line[6:] for line in console.read().splitlines() if line.startswith(b"KRINO ")]
    result = json.loads(row, object_pairs_hook=unique)
    require(result.pop("ticket") == ticket)
    result["seconds"] = int(time.monotonic() - start)
    Path(phase + ".json").write_text(json.dumps(result))
    require(result["stage"] == "passed")


def summarize(request, directory, completed):
    reports = {}
    for phase in PHASES:
        path = directory / (phase + ".json")
        if path.exists():
            reports[phase] = json.loads(read(path, 2048))
    response = {"request": request, "state": "quarantined", "completed": ["catalog"], "guest": reports}
    if completed and tuple(reports) == PHASES and all(r["stage"] == "passed" for r in reports.values()):
        trial = reports["apply"]
        if (len({r["boot"] for r in reports.values()}) == 3
                and trial["before"] == reports["recovery"]["before"]
                and trial["after"] == reports["postflight"]["before"]):
            response.update(state="guest_rehearsed", completed=["catalog", "baseline", "resolution", "candidate",
                                                              "restart", "reboot", "postflight", "recovery"])
    return response


def ordered(events):
    return events == [(event, phase, "lab") for phase in PHASES
                      for event in ("runner_on_start", "runner_on_ok")]


def run(plan):
    require(os.geteuid() != 0)
    import ansible_runner
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "plan").write_text(json.dumps(verify(plan, directory)))
        events = []

        def observe(event):
            if event.get("event", "").startswith("runner_on_"):
                entry = event["event_data"]
                events.append((event["event"], entry.get("task"), entry.get("host")))
            return False

        result = ansible_runner.run(
            private_data_dir=tmp, project_dir=str(ROOT.parent / "project"), playbook="guest.yml",
            inventory={"all": {"hosts": {"lab": {"ansible_connection": "local",
                       "ansible_python_interpreter": sys.executable}}}},
            extravars={"workspace": tmp, "controller": str(ROOT / "controller.py")},
            quiet=True, timeout=1250, event_handler=observe,
            envvars={"ANSIBLE_LOCAL_TEMP": tmp+"/local", "ANSIBLE_REMOTE_TEMP": tmp+"/remote",
                     "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORKS": "1", "LC_ALL": "C.UTF-8"})
        ok = result.rc == 0 and result.status == "successful" and ordered(events)
        return summarize(plan["request"], directory, ok)


if __name__ == "__main__":
    os.umask(0o077)
    boot(sys.argv[1])
