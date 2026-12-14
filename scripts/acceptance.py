"""Check a private staged evaluation or review captured lab evidence offline."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


GATES = {
    "podman": "rootless worker restrictions restart",
    "kubernetes": "pods policy handoff disruption",
    "openshift": "pods policy uid handoff disruption",
    "runtime": "isolation delivery loss",
    "database": "migration isolation recovery rotation load",
    "scanners": "registry clair postgres vulnerable patched truth accuracy resources timing",
    "linux": "inventory advisory disk",
    "windows": "inventory servicing disk",
    "vmware": "mapping guest",
    "nutanix": "mapping guest",
    "kubevirt": "mapping guest",
    "ai": "gpu dependencies provenance inference",
    "compliance": "entitlement content execution review",
    "identity": "oidc saml piv revocation separation",
    "remediation": "approval test rollout rollback closure",
    "disconnected": "trust install feeds recovery",
    "security": "scope independent retest",
}


def require(value):
    if not value:
        raise ValueError("acceptance check failed")


def read(path, limit=4 << 20):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit)
        data = f.read(limit + 1)
        require(len(data) == st.st_size)
        return data


def parse(raw):
    def unique(items):
        obj = dict(items)
        require(len(obj) == len(items))
        return obj
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def valid_sha(value):
    return re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def inventory(root, revision):
    require(stat.S_IMODE(root.stat().st_mode) == 0o700)
    names, parents = set(), set()
    for line in read(root / "SHA256SUMS", 1 << 20).decode("ascii").splitlines():
        expected, name = line.split("  ", 1)
        require(name not in names and re.fullmatch("[A-Za-z0-9_.+/-]{1,512}", name))
        require(all(item not in ("", ".", "..") for item in name.split("/")))
        require(name != "SHA256SUMS" and len(names) < 4095)
        names.add(name)
        parents.update(Path(name).parents)
        path = root / name
        require(path.resolve() == path and digest(read(path, 256 << 20)) == expected)
    # Extra deployment templates and unlisted scripts are also changes.
    actual = set()
    def failed(error):
        raise error
    for parent, dirs, files in os.walk(root, onerror=failed):
        for item in dirs + files:
            path = Path(parent) / item
            st = path.lstat()
            require(not path.is_symlink() and st.st_uid == os.getuid() and not st.st_mode & 0o077)
            if item in files:
                require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                relative = str(path.relative_to(root))
                mode = 0o500 if relative in ("krino", "krino-platform") or relative.endswith(".sh") else 0o400
                require(stat.S_IMODE(st.st_mode) == mode)
                actual.add(relative)
            else:
                require(path.relative_to(root) in parents and stat.S_IMODE(st.st_mode) == 0o700)
    require(actual == names | {"SHA256SUMS"})
    require({"krino-installer.pyz", "README.txt", "krino", "krino-platform", "krino-platform.oci.tar", "scripts/acceptance.py",
             "prerequisites.json", "LICENSE", "docs/gosec-review.md", "scripts/gosec-reviewed.json",
             "docs/administrator-acceptance.md"} <= names)
    require(parse(read(root / "prerequisites.json"))["scope"] == "private-evaluation")
    for app in ("krino", "krino-platform"):
        require({app + ".cdx.json", app + ".intoto.json"} <= names)
        proof = parse(read(root / (app + ".intoto.json")))
        config = proof["predicate"]["buildDefinition"]
        require(config["externalParameters"]["revision"] == revision)
    return {"checked_files": len(names), "revision": revision}


def check_commands(init, app, role):
    # Match the deployed profiles, including every argument of the readiness
    # check. A valid executable prefix alone cannot establish what it checks.
    db = ["--config", "/run/krino/db.json"]
    console = ["--console-config", "/run/krino/console.json"]
    args = app["args"]
    ready = ["/krino-platform", "ready", *db, "--role", role]
    profile = role
    if role == "worker":
        require(args == ["worker", *db, "--cpu", "500", "--memory", "256"])
    elif args[0] == "current-console":
        profile = "current"
        stream = args[3]
        require(re.fullmatch(r"--stream=[a-z][a-z0-9_-]{0,47}", stream))
        common = [*db, stream, "--policy", "/run/krino/policy.json", "--key", "/run/krino/producer.pem"]
        require(args == ["current-console", *common, *console])
        ready = ["/krino-platform", "stream-ready", *common]
    else:
        job = args[4]
        require(re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", job))
        require(args == ["console", *db, "--job", job, *console])
    require(init["args"] == ["stage", profile] and not init.get("restartPolicy"))
    # The API may materialize the defaults for initial delay and success count.
    # Treat bools and floats as invalid even if equal to the integer defaults.
    require("readinessProbe" not in init)
    probe = app["readinessProbe"]
    require(probe["exec"] == {"command": ready})
    timing = {"initialDelaySeconds": 0, "successThreshold": 1, **probe}
    del timing["exec"]
    require(all(type(value) is int for value in timing.values()))
    require(timing == {"initialDelaySeconds": 0, "successThreshold": 1, "timeoutSeconds": 8,
                       "periodSeconds": 15, "failureThreshold": 2})
    return profile


def check_resources(init, app):
    # Both shipped profiles use the same canonical Kubernetes quantities.
    # A positive quantity alone says nothing about the actual worker budget.
    require(init["resources"]["requests"] == {"cpu": "25m", "memory": "32Mi", "ephemeral-storage": "4Mi"})
    require(init["resources"]["limits"] == {"cpu": "200m", "memory": "64Mi", "ephemeral-storage": "8Mi"})
    require(app["resources"]["requests"] == {"cpu": "500m", "memory": "256Mi", "ephemeral-storage": "8Mi"})
    require(app["resources"]["limits"] == {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "16Mi"})


def check_pods(raw, openshift, image):
    require(valid_sha(image))
    document = parse(raw)
    require(document["kind"] in ("List", "PodList") and len(document["items"]) == 2)
    wanted = {"krino-worker", "krino-console"}
    for pod in document["items"]:
        meta, spec, status = pod["metadata"], pod["spec"], pod["status"]
        require(meta["namespace"] == "krino-platform" and not meta.get("deletionTimestamp"))
        if openshift:
            require(meta["annotations"]["openshift.io/scc"] == "restricted-v2")
        service = spec["serviceAccountName"]
        require(service in wanted and meta["labels"]["app.kubernetes.io/name"] == service)
        wanted.remove(service)
        require(spec["automountServiceAccountToken"] is False and
                not any(spec.get(k) for k in ("hostPID", "hostNetwork", "hostIPC", "ephemeralContainers")))
        require(spec["enableServiceLinks"] is False and not spec.get("shareProcessNamespace"))
        volumes = {v["name"]: v for v in spec["volumes"]}
        require(len(spec["volumes"]) == 2 and set(volumes) == {"projected", "credentials"})
        require(set(volumes["projected"]) == {"name", "secret"}
                and set(volumes["credentials"]) == {"name", "emptyDir"})
        require(volumes["credentials"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "2Mi"})
        ready = [c["status"] for c in status["conditions"] if c["type"] == "Ready"]
        require(status["phase"] == "Running" and ready == ["True"])
        require(len(spec["initContainers"]) == len(spec["containers"]) == 1)
        init, app = spec["initContainers"][0], spec["containers"][0]
        role = service.removeprefix("krino-")
        require(init["name"] == "stage" and app["name"] == role)
        profile = check_commands(init, app, role)
        check_resources(init, app)
        secret = volumes["projected"]["secret"]
        require(secret["secretName"] == "krino-" + profile and not secret.get("optional"))
        require(secret["defaultMode"] == 0o444 and not secret.get("items"))
        require(len(app["volumeMounts"]) == 1 and len(init["volumeMounts"]) == 2)
        mounts = {m["name"]: m for m in init["volumeMounts"]}
        require(mounts["projected"]["mountPath"] == "/projected" and mounts["projected"]["readOnly"] is True
                and mounts["credentials"]["mountPath"] == "/run/krino")
        selected = app["volumeMounts"][0]
        require(selected["name"] == "credentials" and selected["mountPath"] == "/run/krino"
                and selected["readOnly"] is True)
        # Staging writes mode 0600 files. The app must have the same owner.
        # An unset Kubernetes UID inherits the platform image's USER.
        uids = set()
        for container in (init, app):
            require(container["image"].endswith("@sha256:" + image))
            require(not any(container.get(k) for k in ("command", "env", "envFrom", "ports", "lifecycle", "livenessProbe", "startupProbe")))
            require(all(not m.get("subPath") and not m.get("subPathExpr") for m in container["volumeMounts"]))
            sc = {**spec["securityContext"], **container["securityContext"]}
            uid = sc.get("runAsUser", 65532)
            require(type(uid) is int and 0 < uid < 2**32 - 1)
            uids.add(uid)
            if openshift:
                require("runAsUser" in sc)
            require(sc["runAsNonRoot"] is True
                    and sc["seccompProfile"]["type"] == "RuntimeDefault"
                    and sc["readOnlyRootFilesystem"] is True and sc["allowPrivilegeEscalation"] is False
                    and not sc.get("privileged") and not sc["capabilities"].get("add")
                    and sc["capabilities"]["drop"] == ["ALL"])
        require(len(uids) == 1)
    return {"pod_specs_checked": 2, "image_sha256": image}


def check_podman():
    require(os.getuid() != 0)
    for query, expected in (("Security.Rootless", b"true"), ("CgroupsVersion", b"v2")):
        p = subprocess.run(["podman", "info", "--format", "{{.Host." + query + "}}"],
                           check=True, timeout=15, capture_output=True)
        require(p.stdout.strip() == expected)
    return {"local_rootless_preflight": True}


def safe_trust(path):
    info = path.lstat()
    require(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022 and not path.is_symlink())


def verify_gate(folder, trust, revision, gate, now):
    # Fixed names only. Evidence never specifies a path or executable.
    group = folder / gate
    require(not group.is_symlink())
    raw = read(group / "record.json", 32768)
    sig = read(group / "record.sig", 64)
    key_path = trust / (gate + ".pem")
    safe_trust(key_path)
    key = read(key_path, 4096)
    require(len(sig) == 64)
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        for name, data in (("record", raw), ("sig", sig), ("key", key)):
            (base / name).write_bytes(data)
        def openssl(*args):
            return subprocess.run(["openssl", *args], check=True, capture_output=True,
                                  timeout=15, cwd=base).stdout
        der = openssl("pkey", "-pubin", "-in", "key", "-outform", "DER")
        require(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")))
        (base / "public").write_bytes(der)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", "public", "-in", "record", "-sigfile", "sig")
    doc = parse(raw)
    require(set(doc) == {"schema", "gate", "revision", "reviewed_at", "expires_at", "artifacts"})
    require(doc["schema"] == "krino.lab-review/v1" and doc["revision"] == revision and doc["gate"] == gate)
    issued, expiry = (datetime.fromisoformat(doc[k]) for k in ("reviewed_at", "expires_at"))
    require(issued <= now < expiry)
    artifacts = doc["artifacts"]
    require(isinstance(artifacts, dict) and set(artifacts) == set(GATES[gate].split()))
    require(len(set(artifacts.values())) == len(artifacts))
    for name, expected in artifacts.items():
        require(valid_sha(expected) and digest(read(group / (name + ".evidence"), 32 << 20)) == expected)
    return digest(der)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("podman")
    modes.add_parser("requirements")
    for name in ("kubernetes", "openshift"):
        sub = modes.add_parser(name)
        sub.add_argument("capture", type=Path)
        sub.add_argument("--image-sha256", required=True)
    for name in ("staged", "reviews"):
        sub = modes.add_parser(name)
        sub.add_argument("directory", type=Path)
        sub.add_argument("--revision", required=True)
        if name == "reviews":
            sub.add_argument("--trust", type=Path, required=True)
    args = parser.parse_args()
    if args.mode == "podman":
        return check_podman()
    if args.mode == "requirements":
        return GATES
    if args.mode in ("kubernetes", "openshift"):
        return check_pods(read(args.capture), args.mode == "openshift", args.image_sha256)
    require(re.fullmatch("[a-f0-9]{40}", args.revision) and args.revision != "0" * 40)
    root = args.directory.resolve(strict=True)
    require(root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077)
    if args.mode == "staged":
        return inventory(root, args.revision)
    trust = args.trust.resolve(strict=True)
    require(trust != root and root not in trust.parents and trust not in root.parents)
    safe_trust(trust)
    now = datetime.now(timezone.utc)
    results, signers = {}, {}
    for gate in GATES:
        try:
            signers[gate] = verify_gate(root, trust, args.revision, gate, now)
            results[gate] = "authenticated review"
        except (ValueError, OSError, KeyError, IndexError, AttributeError, TypeError, RecursionError, subprocess.SubprocessError):
            results[gate] = "missing or invalid"
    if "security" in signers and list(signers.values()).count(signers["security"]) > 1:
        results["security"] = "separate security reviewer required"
    print(json.dumps(results, sort_keys=True))
    if any(v != "authenticated review" for v in results.values()):
        raise SystemExit(1)
    return {"authenticated_reviews": len(results), "revision": args.revision}


if __name__ == "__main__":
    try:
        print(json.dumps(main(), sort_keys=True))
    except (ValueError, OSError, KeyError, IndexError, AttributeError, TypeError, RecursionError, subprocess.SubprocessError):
        raise SystemExit("Acceptance check unavailable or failed") from None
