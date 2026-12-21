"""One authorized offline transaction or checkpoint recovery trial on a Krino application pair. Linux only."""
import argparse
import base64
import ctypes as ct
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import select
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_exercise import parse, require, verify

APP = "opt/krino-app"
PATH = "PATH=/usr/local/bin:/usr/bin:/bin"
MEDIA = "application/vnd.oci.image."
ENV = {"PATH": "/usr/bin:/bin", "OPENSSL_CONF": "/dev/null"}
LIMIT = 64 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


def valid(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        data = handle.read(limit + 1)
        require(len(data) == info.st_size)
        return data


def decode(data):
    require(0 < len(data) <= 65536)
    return json.loads(data, object_pairs_hook=parse)


def authorize(request, approval, receipt, pin, now):
    require(sha(request) == approval and valid(pin))
    q = decode(request)
    record = verify(receipt, pin)
    events, out = record["events"], record["output"]
    require(record["state"] == "held" and record["example"] == "build" and
            len(set(e["actor"] for e in events)) == 3 and all(valid(e["actor"]) for e in events)
            and events[-1]["actor"] == pin and record["ticket"] == out["ticket"] and
            record["project"]["job_sha256"] == record["build"]["job_sha256"] and
            record["build_sha256"] == out["build_sha256"])
    common = {"schema", "receipt_sha256", "original", "candidate", "nonce", "expires"}
    if q["schema"] == "krino.transaction/v2":
        require(set(q) == common | {"plan_sha256", "exchanges"} and valid(q["plan_sha256"]) and
                record["build"].get("original_manifest") == q["original"])
    else:
        require(q["schema"] == "krino.transaction/v1" and set(q) == common | {"original_stdout", "candidate_stdout"}
                and valid(q["original_stdout"]) and valid(q["candidate_stdout"]))
    require(valid(q["nonce"]) and q["receipt_sha256"] == sha(receipt) and
            record["build"].get("original_manifest", q["original"]) == q["original"] and
            q["candidate"] == out["manifest"] and q["original"] != q["candidate"] and
            all(re.fullmatch("sha256:[0-9a-f]{64}", q[k]) for k in ("original", "candidate")) and
            type(q["expires"]) is int and now < q["expires"] <= now + 3600)
    return q, record


def unpack(data, max_files):
    # Accept only the regular USTAR subset emitted by the builder. Never
    # delegate path handling, link resolution or permission changes to tar.
    files = {}
    seen = set()
    offset = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as stream:
        for h in stream:
            name = h.name
            require(h.offset == offset and h.offset_data == offset + 512 and
                    not h.pax_headers and h.sparse is None and not h.linkname and
                    0 <= h.size <= len(data) and not h.mode & 0o7000)
            offset = h.offset_data + ((h.size + 511) // 512) * 512
            require(len(seen) < max_files and name not in seen and
                    re.fullmatch(r"[A-Za-z0-9_@+./-]{1,255}", name) and
                    all(s not in ("", ".", "..") and not s.startswith(".wh.") for s in name.split("/")))
            seen.add(name)
            if h.isdir():
                require(not h.size)
                continue
            require(h.type in (tarfile.REGTYPE, tarfile.AREGTYPE))
            files[name] = (stream.extractfile(h).read(), 0o555 if h.mode & 0o111 else 0o444)
    require(offset + 1024 <= len(data) and not any(data[offset:]))
    return files


def image(data, expected, entry):
    blobs = unpack(data, 6)
    require(decode(blobs.pop("oci-layout")[0]) == {"imageLayoutVersion": "1.0.0"})
    index = decode(blobs.pop("index.json")[0])

    def blob(desc, media):
        digest = desc["digest"]
        require(desc["mediaType"] == MEDIA + media and re.fullmatch("sha256:[0-9a-f]{64}", digest))
        value = blobs.pop("blobs/sha256/" + digest[7:])[0]
        require(len(value) == desc["size"] and sha(value) == digest[7:])
        return value

    desc, = index["manifests"]
    require(index["schemaVersion"] == 2 and desc["digest"] == expected)
    manifest = decode(blob(desc, "manifest.v1+json"))
    require(manifest["schemaVersion"] == 2)
    cfg = decode(blob(manifest["config"], "config.v1+json"))
    layers = manifest["layers"]
    base, app = [blob(x, "layer.v1.tar") for x in layers]
    require(not blobs and cfg["os"] == "linux" and cfg["architecture"] == "amd64" and
            cfg["rootfs"] == {"type": "layers", "diff_ids": [x["digest"] for x in layers]})
    command, env = {
        ".py": (["/usr/local/bin/python3"], [PATH, "PYTHONPATH=/"+APP, "PYTHONDONTWRITEBYTECODE=1"]),
        ".jar": (["/usr/bin/java", "-jar"], [PATH]),
        **{s: (["/usr/local/bin/node"], [PATH]) for s in (".js", ".mjs", ".cjs")}
    }[Path(entry).suffix]
    require(not entry.startswith("-") and cfg["config"] == {
        "User": "65532:65532", "WorkingDir": "/"+APP, "Entrypoint": command+[entry], "Env": env})
    runtime, files = unpack(base, 8192), unpack(app, 8192)
    require(command[0][1:] in runtime and APP+"/"+entry in files and
            all(n.startswith(APP+"/") for n in files) and
            all(not n.startswith(APP+"/") for n in runtime))
    return cfg["config"], layers, runtime | files


def limits():
    for k, value in ((resource.RLIMIT_CPU, 6), (resource.RLIMIT_AS, 1 << 30),
                     (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_NOFILE, 64),
                     (resource.RLIMIT_NPROC, 384), (resource.RLIMIT_CORE, 0)):
        hard = resource.getrlimit(k)[1]
        if hard != resource.RLIM_INFINITY:
            value = min(hard, value)
        resource.setrlimit(k, (value, value))


def sandbox_filter(target):
    # Apply after bubblewrap finishes setting up the PID and mount namespaces.
    # Threaded runtimes may use clone with CLONE_THREAD. Disallow child processes.
    class Compare(ct.Structure):
        _fields_ = [("arg", ct.c_uint), ("op", ct.c_int),
                    ("mask", ct.c_uint64), ("value", ct.c_uint64)]

    sec = ct.CDLL("libseccomp.so.2")
    sec.seccomp_init.argtypes = [ct.c_uint32]
    sec.seccomp_init.restype = ct.c_void_p
    sec.seccomp_release.argtypes = [ct.c_void_p]
    sec.seccomp_release.restype = None
    sec.seccomp_syscall_resolve_name.argtypes = [ct.c_char_p]
    sec.seccomp_rule_add_array.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_int, ct.c_uint, ct.POINTER(Compare)]
    sec.seccomp_export_bpf.argtypes = [ct.c_void_p, ct.c_int]
    ctx = sec.seccomp_init(0x7fff0000)
    require(ctx)
    try:
        for name in ("fork", "vfork", "clone", "clone3", "socket", "connect", "io_uring_setup",
                     "unshare", "setns", "ptrace", "mount", "bpf", "keyctl", "perf_event_open"):
            call = sec.seccomp_syscall_resolve_name(name.encode())
            cond = ct.pointer(Compare(0, 7, 0x10000, 0)) if name == "clone" else None
            deny = errno.ENOSYS if name == "clone3" else errno.EPERM
            require(call >= 0 and sec.seccomp_rule_add_array(ctx, 0x50000 | deny, call,
                                                            int(bool(cond)), cond) == 0)
        require(sec.seccomp_export_bpf(ctx, target.fileno()) == 0)
        target.seek(0)
    finally:
        sec.seccomp_release(ctx)


def observe(cmd, expected, fd):
    # A pipe bounds collection even if the application ignores SIGXFSZ.
    end = time.monotonic() + 12
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, preexec_fn=limits, env=ENV, pass_fds=(fd,)) as p:
        try:
            output = bytearray()
            while True:
                if not select.select([p.stdout], [], [], max(0, end-time.monotonic()))[0]:
                    return "timeout"
                block = os.read(p.stdout.fileno(), 4097-len(output))
                if not block:
                    break
                output.extend(block)
                if len(output) > 4096:
                    return "overflow"
            if p.wait(timeout=max(0, end-time.monotonic())):
                return "failed"
            return "matched" if output and sha(output) == expected else "mismatch"
        except subprocess.TimeoutExpired:
            return "timeout"
        finally:
            if p.poll() is None:
                p.kill()


STATE_PHASES = ("original", "candidate", "restart", "restored")
RESTORE_FROM = {"candidate": "original", "restart": "candidate", "restored": "original"}


def bind_session(data, q):
    """Recompute every private input commitment before reserving a worker."""
    require(sha(data) == q["plan_sha256"])
    plan = decode(data)
    require(set(plan) == {"schema", *STATE_PHASES} and plan["schema"] == "krino.state-plan/v1")
    exchanges, inputs = {}, {}
    for phase in STATE_PHASES:
        rows = plan[phase]
        require(isinstance(rows, list) and 2 <= len(rows) <= 4)
        inputs[phase], exchanges[phase] = [], []
        for i, step in enumerate(rows):
            require(isinstance(step, dict) and valid(step["output_sha256"]))
            if i == 0 and phase in RESTORE_FROM:
                source = RESTORE_FROM[phase]
                require(set(step) == {"restore", "output_sha256"} and step["restore"] == source)
                digest = exchanges[source][-1][1]
                inputs[phase].append(None)
            else:
                require(set(step) == {"input", "output_sha256"} and isinstance(step["input"], str)
                        and re.fullmatch(r"[ -~]{1,512}", step["input"]))
                wire = (step["input"] + "\n").encode("ascii")
                inputs[phase].append(wire)
                digest = sha(wire)
            exchanges[phase].append([digest, step["output_sha256"]])
    require(q["exchanges"] == exchanges)
    # Recovery must reproduce the baseline, including after a failed candidate.
    for phase in ("restored", "restart"):
        require(exchanges[phase][-1][1] == exchanges[RESTORE_FROM[phase]][-1][1])
    return inputs


def observe_session(cmd, expected, fd, inputs):
    # One absolute deadline per phase. No supplied value reaches argv, a path,
    # the environment, a socket or the returned evidence as plain text.
    end = time.monotonic() + 12
    total = passed = 0
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          preexec_fn=limits, env=ENV, pass_fds=(fd,), bufsize=0) as p:
        try:
            os.set_blocking(p.stdin.fileno(), False)
            for wire, (source, target) in zip(inputs, expected, strict=True):
                require(wire and len(wire) <= 513 and sha(wire) == source)
                if time.monotonic() >= end:
                    return "timeout", passed, None
                if os.write(p.stdin.fileno(), wire) != len(wire):
                    return "failed", passed, None
                reply = bytearray()
                while not reply.endswith(b"\n"):
                    remain = end-time.monotonic()
                    if remain <= 0 or not select.select([p.stdout], [], [], remain)[0]:
                        return "timeout", passed, None
                    part = os.read(p.stdout.fileno(), 4097-total)
                    if not part:
                        return "failed", passed, None
                    total += len(part)
                    if total > 4096:
                        return "overflow", passed, None
                    reply.extend(part)
                if not re.fullmatch(rb"[ -~]{1,512}\n", reply) or sha(reply) != target:
                    return "mismatch", passed, None
                passed += 1
            # EOF is the only shutdown convention. An extra reply or an
            # unclean stop invalidates the otherwise matched checkpoint.
            p.stdin.close()
            remain = end-time.monotonic()
            if remain <= 0 or not select.select([p.stdout], [], [], remain)[0]:
                return "timeout", passed, None
            if os.read(p.stdout.fileno(), 1):
                return "overflow", passed, None
            if p.wait(timeout=max(0, end-time.monotonic())):
                return "failed", passed, None
            return "matched", passed, bytes(reply)
        except subprocess.TimeoutExpired:
            return "timeout", passed, None
        except OSError:
            return "failed", passed, None
        finally:
            if p.poll() is None:
                p.kill()


def execute(img, expected, inputs=None):
    config, _, files = img
    with tempfile.TemporaryDirectory() as parent:
        root = Path(parent)/"image"
        for name, (data, mode) in files.items():
            path = Path(root)/name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with path.open("xb") as f:
                f.write(data)
            path.chmod(mode)
        for directory, _, _ in os.walk(root):
            Path(directory).chmod(0o755)
        command = ["/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns",
                   "--die-with-parent", "--new-session", "--uid", "65532", "--gid", "65532",
                   "--cap-drop", "ALL", "--clearenv", "--ro-bind", root, "/", "--chdir", "/"+APP]
        for pair in config["Env"]:
            command.extend(["--setenv", *pair.split("=", 1)])
        with tempfile.TemporaryFile() as policy:
            sandbox_filter(policy)
            fd = policy.fileno()
            cmd = command + ["--seccomp", str(fd), "--"] + config["Entrypoint"]
            if inputs is not None:
                return observe_session(cmd, expected, fd, inputs)
            return observe(cmd, expected, fd)


def trial(q, images, inputs=None):
    events, checkpoints = [], {}
    for phase, name in (("original", "original"), ("candidate", "candidate"),
                        ("restart", "candidate"), ("restored", "original")):
        if phase == "restart" and events[-1]["result"] != "matched":
            continue
        start = time.monotonic()
        extra = {}
        try:
            if inputs is None:
                status = execute(images[name], q[name+"_stdout"])
            else:
                extra["matched_steps"] = 0
                rows = list(inputs[phase])
                if phase in RESTORE_FROM:
                    rows[0] = checkpoints[RESTORE_FROM[phase]]
                status, passed, last = execute(images[name], q["exchanges"][phase], rows)
                extra["matched_steps"] = passed
                if status == "matched":
                    checkpoints[phase] = last
                    extra["checkpoint_sha256"] = sha(last)
        except (OSError, subprocess.SubprocessError):
            status = "failed"
        events.append(dict(phase=phase, manifest=q[name], result=status, **extra,
                           elapsed_ms=int((time.monotonic()-start)*1000)))
        if phase == "original" and status != "matched":
            return "blocked", events
    return ("held" if all(e["result"] == "matched" for e in events) else "quarantined"), events


def sign(payload, target):
    def ssl(*args):
        return subprocess.run(["/usr/bin/openssl", *args], capture_output=True, timeout=8,
                              env=ENV, check=True).stdout

    with tempfile.TemporaryDirectory() as tmp:
        key, src = Path(tmp)/"key", Path(tmp)/"payload"
        src.write_bytes(json.dumps(payload, separators=(",", ":")).encode())
        ssl("genpkey", "-algorithm", "ED25519", "-out", key)
        pub = ssl("pkey", "-in", key, "-pubout", "-outform", "DER")
        sig = ssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", src)
        with target.open("x") as f:
            json.dump({k: base64.b64encode(v).decode() for k, v in
                       (("payload", src.read_bytes()), ("signature", sig), ("public_der", pub))}, f)
        return sha(pub)


def run(args):
    info = args.ledger.lstat()
    require(os.getuid() != 0 and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700)
    request = read(args.request, 4096)
    q, r = authorize(request, args.approval, read(args.record, 512 << 10), args.worker_pin, time.time())
    inputs = None
    if q["schema"] == "krino.transaction/v2":
        require(args.session_plan is not None)
        inputs = bind_session(read(args.session_plan, 16384), q)
    else:
        require(getattr(args, "session_plan", None) is None)
    images, archives = {}, {}
    for name in ("original", "candidate"):
        data = read(getattr(args, name), LIMIT)
        archives[name] = sha(data)
        images[name] = image(data, q[name], r["build"]["entry"])
    require(archives["candidate"] == r["output"]["archive_sha256"] and
            images["candidate"][1][1]["digest"] == r["output"]["layer"] and
            images["original"][1][0] == images["candidate"][1][0] and
            images["original"][0] == images["candidate"][0] and time.time() < q["expires"])
    destination = args.ledger / q["nonce"]
    destination.mkdir(mode=0o700)
    with (destination/"request.json").open("xb") as f:
        f.write(request)
        f.flush()
        os.fsync(f.fileno())
    for directory in (destination, args.ledger):
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    state, events = trial(q, images, inputs)
    schema = "krino.transaction-result/v2" if inputs is not None else "krino.transaction-result/v1"
    pin = sign(dict(schema=schema, request=q, approval=args.approval,
                    archives=archives, worker=args.worker_pin, state=state, events=events),
               destination/"result.json")
    print(state, q["nonce"], pin)
    return 0 if state == "held" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ledger", "original", "candidate", "record", "request"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--session-plan", type=Path, help="Private line-protocol plan for a signed baseline")
    parser.add_argument("--approval", required=True, help="Separately approved request SHA-256")
    parser.add_argument("--worker-pin", required=True, help="Observer fingerprint from trusted build log")
    os.umask(0o077)
    os.environ["PATH"] = ENV["PATH"]
    try:
        raise SystemExit(run(parser.parse_args()))
    except FileExistsError:
        raise SystemExit("Request already used or conflicting paths. No retry.") from None
    except (OSError, TypeError, KeyError, ValueError, AttributeError, RecursionError, IndexError,
            subprocess.SubprocessError, tarfile.TarError):
        raise SystemExit("Validation refused. Check the signed record, approval, images and private storage.") from None
