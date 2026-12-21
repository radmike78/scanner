"""Verify an authorized local Debian or Ubuntu solution. Simulation only."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from linux_resolve import HOLD, checked, decode, sha, stamp
from node_isolation import private_worker
sys.path.pop(0)

MEDIA = Path("/input")
RELEASES = {"debian": ("12", "13"), "ubuntu": ("22.04", "24.04")}
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{1,127}")
VERSION = re.compile(r"(?:[0-9]{1,8}:)?[0-9][a-zA-Z0-9.+~]*(?:-[a-zA-Z0-9.+~]+)*")
PREFIX = "RUN apt-get update && apt-get install -y --no-install-recommends "


def require(ok):
    if not ok:
        raise ValueError("APT review mismatch")


def permit(raw, pin, now):
    require(0 < len(raw) <= 32768 and sha(raw) == pin)
    job = decode(raw)
    require(set(job) == {"schema", "tenant", "platform", "family", "release", "baseline",
                         "issued", "expires", "advisories", "hashes"})
    require(job["schema"] == "krino.apt-resolution/v1" and job["platform"] == "linux/amd64")
    require(job["release"] in RELEASES.get(job["family"], ()))
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", job["baseline"]) and job["baseline"] != "sha256:" + "0"*64)
    require(re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", job["tenant"]))
    start, end = stamp(job["issued"]), stamp(job["expires"])
    require(start <= now < end <= start + timedelta(hours=24))
    advisories = job["advisories"]
    require(isinstance(advisories, dict) and 1 <= len(advisories) <= 32)
    prefix = "DSA" if job["family"] == "debian" else "USN"
    for name, ident in advisories.items():
        require(NAME.fullmatch(name) and re.fullmatch(prefix + r"-[0-9]{4,7}-[0-9]{1,3}", ident))
    files = {"status", "review.json", "Containerfile"}
    files.update(f"{i}.deb" for i in range(len(advisories)))
    require(files == set(job["hashes"]))
    require(all(re.fullmatch("[a-f0-9]{64}", value) for value in job["hashes"].values()))
    return job


def pins(review, recipe, advisories):
    require(review["kind"] == "linux" and review["tool"] == "apt")
    require(review["holds"] == [HOLD] and not review.get("matches"))
    require(review["inputs"] == {"Containerfile": sha(recipe)})
    lines = recipe.decode("ascii").removesuffix("\n").split("\n")
    require(len(lines) in (2, 3) and re.fullmatch(r"FROM [a-z0-9._:-]+/[a-z0-9._/-]+@sha256:[a-f0-9]{64}", lines[0]))
    if len(lines) == 3:
        require(re.fullmatch(r"USER [a-zA-Z0-9_][a-zA-Z0-9_.:-]*", lines[2]))
    require(lines[1].startswith(PREFIX))
    targets = review["targets"]
    require(set(targets) == set(advisories))
    direct, edits = {}, []
    position = len(lines[0]) + 1 + len(PREFIX)
    candidate = bytearray()
    cursor = 0
    for item in lines[1][len(PREFIX):].split(" "):
        name, old = item.split("=")
        require(NAME.fullmatch(name) and name not in direct and len(direct) < 128)
        require(len(old) <= 128 and VERSION.fullmatch(old))
        direct[name] = old
        if name in targets:
            before, after = targets[name]
            require(before == old and old != after and len(after) <= 128 and VERSION.fullmatch(after))
            at = position + len(name) + 1
            end = at + len(old)
            candidate.extend(recipe[cursor:at] + after.encode())
            cursor = end
            edits.append((at, old, after, sha(recipe[:at] + after.encode() + recipe[end:])))
        position += len(item) + 1
    change, = review["files"]
    require(change["name"] == "Containerfile" and change["sha256"] == sha(recipe))
    require(set(targets) <= set(direct) and len(change["edits"]) == len(edits))
    for e, expected in zip(change["edits"], edits):
        require(e["name"] == change["name"] and e["sha256"] == change["sha256"])
        require(type(e["byte_offset"]) is int and
                (e["byte_offset"], e["before"], e["after"], e["candidate_sha256"]) == expected)
    require(change["candidate_sha256"] == sha(candidate + recipe[cursor:]))
    return direct


def simulate(work, media, direct, targets):
    # Never load the host's lists, preferences, apt hooks or installed state.
    # Disable the dpkg backend independently of --simulate.
    require(platform.machine() == "x86_64" and 1 <= len(targets) <= 32)
    require(all(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(path)) for path in (work, media)))
    require(all(direct.get(name) == pair[0] for name, pair in targets.items()))
    for name in ("etc/apt.conf.d", "etc/sources.list.d", "etc/preferences.d",
                 "state/lists/partial", "cache/archives/partial", "log"):
        (work / name).mkdir(parents=True)
    (work / "etc/sources.list").touch()
    config = work / "apt.conf"
    config.write_text(f'''Dir::Etc "{work}/etc";
Dir::State "{work}/state";
Dir::State::status "{media}/status";
Dir::Cache "{work}/cache";
Dir::Log "{work}/log";
Dir::Bin::dpkg "/bin/false";
APT::Architecture "amd64";
APT::Get::Show-User-Simulation-Note "false";
''')

    def run(binary, *args):
        with tempfile.TemporaryFile(dir=work) as out, tempfile.TemporaryFile(dir=work) as err:
            subprocess.run(["/usr/bin/" + binary, *args], timeout=20, check=True, cwd=work,
                           env={"LC_ALL": "C", "PATH": "/usr/bin", "APT_CONFIG": str(config),
                                "HOME": str(work), "TMPDIR": str(work)},
                           stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            require(out.tell() <= 1 << 20 and err.tell() == 0)
            out.seek(0)
            return out.read().decode("ascii").splitlines()

    info = run("apt-get", "--version")[0].split()
    require(info[0] == "apt" and re.fullmatch(r"[23]\.[0-9]{1,4}(?:\.[0-9]{1,4}){0,2}", info[1]))
    fmt = r"--showformat=${Package}\t${Version}\t${Architecture}"
    installed = {}
    for row in run("dpkg-query", "--admindir=" + str(media), "--show", fmt + r"\t${Status}\n"):
        name, version, arch, state = row.split("\t")
        require(NAME.fullmatch(name) and name not in installed and len(installed) < 2048)
        require(arch in ("amd64", "all") and state == "install ok installed")
        require(0 < len(version) <= 128 and VERSION.fullmatch(version))
        installed[name] = (version, arch)
    require(all(installed.get(name, ("",))[0] == pin for name, pin in direct.items()))
    paths, expected, arches = [], [], {}
    for i, name in enumerate(sorted(targets)):
        path = str(media / f"{i}.deb")
        paths.append(path)
        old, new = targets[name]
        arches[name] = arch = installed[name][1]
        require(run("dpkg-deb", "--show", fmt + r"\n", path) == [f"{name}\t{new}\t{arch}"])
        run("dpkg", "--compare-versions", old, "lt", new)
        expected.extend([f"Inst {name} [{old}] ({new} local-deb [{arch}])",
                         f"Conf {name} ({new} local-deb [{arch}])"])
    actual = run("apt-get", "-qq", "--simulate", "--no-download", "--no-remove",
                 "--only-upgrade", "--no-install-recommends", "install", *paths)
    require(sorted(actual) == sorted(expected))
    inventory = "".join(f"{name}\t{version}\t{arch}\n" for name, (version, arch) in sorted(installed.items()))
    return info[1], arches, sha(inventory.encode())


def resolve(job):
    hashes = job["hashes"]
    require(set(os.listdir(MEDIA)) == set(hashes) and os.statvfs(MEDIA).f_flag & os.ST_RDONLY)
    checked(MEDIA / "status", hashes["status"], 16 << 20)
    review = decode(checked(MEDIA / "review.json", hashes["review.json"], 128 << 10, keep=True))
    recipe = checked(MEDIA / "Containerfile", hashes["Containerfile"], 128 << 10, keep=True)
    direct = pins(review, recipe, job["advisories"])
    total = 0
    for i in range(len(review["targets"])):
        name = f"{i}.deb"
        total += checked(MEDIA / name, hashes[name], 128 << 20)
        require(total <= 256 << 20)
    with tempfile.TemporaryDirectory() as tmp:
        apt, arches, inventory = simulate(Path(tmp), MEDIA, direct, review["targets"])
    return {**{k: job[k] for k in ("baseline", "tenant", "family", "release", "platform",
                                   "issued", "expires", "advisories")},
            "state": "resolution_only", "apt": apt, "architectures": arches,
            "installed_sha256": inventory, "targets": review["targets"], "holds": review["holds"],
            "review_sha256": hashes["review.json"], "source_sha256": sha(recipe),
            "candidate_recipe_sha256": review["files"][0]["candidate_sha256"]}


if __name__ == "__main__":
    try:
        private_worker(require)
        payload = sys.stdin.buffer.read(32769)
        require(len(sys.argv) == 2)
        request = permit(payload, sys.argv[1], datetime.now(timezone.utc))
        result = resolve(request)
        require(datetime.now(timezone.utc) < stamp(request["expires"]))
        print(json.dumps(dict(result, job_sha256=sha(payload)), sort_keys=True))
    except Exception:
        sys.exit("Offline APT resolution held. Check authorization, inputs and native runtime.")
