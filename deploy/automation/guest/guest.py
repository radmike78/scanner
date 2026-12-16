"""Fixed cloud-init program for an offline, disposable Debian VM only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def require(ok):
    if not ok:
        raise ValueError("guest check failed")


def command(*args):
    return subprocess.check_output(args, stdin=subprocess.DEVNULL, stderr=None,
                                   timeout=100, text=True, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                                               "DEBIAN_FRONTEND": "noninteractive"}).strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inspect(package, expected):
    rows = command("dpkg-query", "-W", "-f=${binary:Package} ${Version} ${db:Status-Abbrev}\\n").splitlines()
    require([row.strip() for row in rows if row.split()[0] == package] == [f"{package} {expected} ii"])
    require(not command("dpkg", "--audit"))
    command("apt-get", "check")
    config = Path("/etc/login.defs").read_bytes()
    return {"inventory": sha("\n".join(sorted(rows)).encode()),
            "others": sha("\n".join(sorted(row for row in rows if row.split()[0] != package)).encode()),
            "configuration": sha(config), "count": len(rows)}


def service():
    unit = "systemd-journald.service"
    require(command("systemctl", "is-active", unit) == "active")
    invocation = command("systemctl", "show", "--value", "-p", "InvocationID", unit)
    require(len(invocation) == 32)
    marker = os.urandom(16).hex()
    command("logger", "-t", "krino-health", marker)
    command("journalctl", "--sync")
    require(command("journalctl", "-b", "-t", "krino-health", "-o", "cat", "-n", "1") == marker)
    return invocation


def install(plan):
    with tempfile.TemporaryDirectory(dir="/var/tmp") as folder:
        deb = Path(folder) / "candidate.deb"
        with open("/dev/vdc", "rb") as source:
            data = source.read(plan["size"])
        require(sha(data) == plan["payload"])
        deb.write_bytes(data)
        for key, expected in [("Package", plan["package_name"]), ("Architecture", "amd64"),
                              ("Version", plan["candidate_version"])]:
            require(command("dpkg-deb", "-f", str(deb), key) == expected)
        command("dpkg", "--compare-versions", plan["installed_version"], "lt", plan["candidate_version"])
        args = ["--no-remove", "--no-install-recommends", "-o", "Dir::Etc::sourcelist=-",
                "-o", "Dir::Etc::sourceparts=-", "install", str(deb)]
        preview = command("apt-get", "-s", *args)
        verify_changes(preview, plan["package_name"])
        transaction = command("apt-get", "-y", *args)
        return sha((preview + "\n" + transaction).encode())


def verify_changes(preview, package):
    for op in ("Inst", "Conf"):
        require([line.split()[1] for line in preview.splitlines() if line.startswith(op + " ")] == [package])
    require(not any(line.startswith(("Remv ", "Purg ")) for line in preview.splitlines()))


def perform(p):
    result = {"stage": "identity", "ticket": p["ticket"], "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    try:
        require(Path("/sys/class/dmi/id/product_serial").read_text().strip() == p["ticket"])
        require(os.uname().machine == "x86_64" and set(os.listdir("/sys/class/net")) == {"lo"})
        release = dict(row.split("=", 1) for row in Path("/etc/os-release").read_text().splitlines() if "=" in row)
        distro = release["ID"].strip('"')
        version = release["VERSION_ID"].strip('"')
        rpm = "key" in p
        require(p["distribution"] == distro + "-" + (version.split(".")[0] if rpm else version))
        if not rpm:
            require(release["VERSION_CODENAME"].strip('"') == p["stream"])
            require(command("dpkg", "--print-architecture") == "amd64")
        inventory = inspect_rpm if rpm else inspect
        result["stage"] = "inventory"
        package = p["package_name"]
        result["before"] = inventory(package, p["candidate_version"] if p["phase"] == "postflight" else p["installed_version"])
        result["stage"] = "health"
        old = service()
        if "application" in p:
            result["stage"] = "application"
            result["application_ms"] = exercise(p["application"], "baseline" if p["phase"] == "apply" else p["phase"])
        if p["phase"] == "apply":
            result["stage"] = "transaction"
            result["transaction"] = install_rpm(p) if rpm else install(p)
            result["stage"] = "restart"
            command("systemctl", "restart", "systemd-journald.service")
            require(old != service())
            if "application" in p:
                result["stage"] = "application"
                result["candidate_ms"] = exercise(p["application"], "candidate")
            result["stage"] = "delta"
            result["after"] = inventory(package, p["candidate_version"])
            for field in ("others", "count", "configuration"):
                require(result["before"][field] == result["after"][field])
        result["stage"] = "passed"
    finally:
        fd = os.open("/dev/ttyS0", os.O_WRONLY | os.O_NOCTTY)
        os.write(fd, ("\nKRINO " + json.dumps(result) + "\n").encode())
        os.close(fd)
        command("systemctl", "--no-block", "poweroff")


def inspect_rpm(package, expected):
    rows = sorted(command("rpm", "-qa", "--qf", "%{NAME} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE} %{ARCH}\\n").splitlines())
    found, = [r.split() for r in rows if r.split()[0] == package]
    require(found[1:] == [expected, "x86_64"])
    command("dnf", "--noplugins", "--cacheonly", "--disablerepo=*", "check")
    return {"inventory": sha("\n".join(rows).encode()), "count": len(rows),
            "others": sha("\n".join(r for r in rows if r.split()[0] != package).encode()),
            "configuration": sha(Path("/etc/login.defs").read_bytes())}


def install_rpm(p):
    import dnf
    import rpm
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmp, dnf.Base() as base:
        payload = Path(tmp) / "candidate.rpm"
        with open("/dev/vdc", "rb") as source:
            data = source.read(p["size"])
        require(sha(data) == p["payload"])
        payload.write_bytes(data)
        # Use a dedicated RPM database with only the approved distribution key.
        key = Path("/etc/pki/rpm-gpg") / p["key"]
        require(sha(key.read_bytes()) == p["key_sha256"])
        database = str(Path(tmp) / "keys")
        command("rpm", "--dbpath", database, "--initdb")
        command("rpmkeys", "--dbpath", database, "--import", str(key))
        signature = command("rpmkeys", "--dbpath", database, "--checksig", str(payload))
        require(signature.endswith("digests signatures OK"))
        base.conf.plugins = False
        base.conf.cacheonly = True
        base.conf.localpkg_gpgcheck = True
        base.conf.install_weak_deps = False
        base.fill_sack(load_system_repo=True, load_available_repos=False)
        old, = base.sack.query().installed().filter(name=p["package_name"])
        new, = base.add_remote_rpms([str(payload)], strict=True)
        require(old.evr == p["installed_version"] and new.evr == p["candidate_version"] and
                new.name == old.name and new.arch == old.arch == "x86_64" and ".el9" in new.release)
        def evr(item):
            return str(item.epoch), item.version, item.release
        require(rpm.labelCompare(evr(new), evr(old)) > 0)
        base.package_install(new, strict=True)
        require(base.resolve(allow_erasing=False) and list(base.transaction.install_set) == [new]
                and list(base.transaction.remove_set) == [old])
        transaction = base.do_transaction()
        require(isinstance(transaction, int) and transaction > 0)
        return sha(f"{transaction} {new} {signature}".encode())
