"""Opt-in Linux service pair. No published ports, host paths or registry access."""
import argparse
import base64
import hmac
import http.client
import io
import fcntl
import json
import os
import shutil
import subprocess
import time

import clair_remote

SERVER = "krino-eval-clair"
IMAGE = "quay.io/projectquay/clair:4.9.0@sha256:23329c3368e4425514af425c98e61dcc2492e0578f100655b83f0ddb3a8f2f93"
POSTGRES = "docker.io/library/postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67"
COMMON = ("--pull=never", "--http-proxy=false", "--user=70:70", "--read-only", "--cap-drop=all",
          "--security-opt=no-new-privileges", "--pids-limit=128", "--cpus=1",
          "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777")


def database_ready(run, database):
    return run("podman", "exec", database, "psql", "-XAt", "-h", "/var/run/postgresql",
               "-U", "clair", "-d", "matcher", "-c", "SELECT 1", check=False,
               timeout=8).stdout.strip() == "1"


def ticket(run, database):
    # Short-lived token for this pair only. Never put keys in argv, logs,
    # environment variables, the dashboard or any external request.
    seed = run("podman", "exec", database, "sh", "-ec",
               "awk '/^    key:/ {print $2}' /var/run/postgresql/config.yaml", timeout=5).stdout.strip()
    # The generated YAML uses an explicitly quoted base64 scalar.
    if len(seed) != 46 or seed[0] != '"' or seed[-1] != '"':
        raise RuntimeError("Invalid local Clair signing key format")
    key = base64.b64decode(seed[1:-1], validate=True)
    if len(key) != 32:
        raise RuntimeError("Invalid signing key length")

    def part(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    now = int(time.time())
    claims = dict(iss="krino-local", iat=now, nbf=now-1, exp=now+20)
    payload = part(b'{"alg":"HS256"}') + b"." + part(json.dumps(claims).encode())
    return payload + b"." + part(hmac.digest(key, payload, "sha256"))


def indexer(run, database):
    jwt = ticket(run, database)
    request = (b"GET " + clair_remote.INDEX.encode() + b" HTTP/1.1\r\nHost: 127.0.0.1:6060\r\n"
               b"Connection: close\r\nAccept: application/json\r\nAuthorization: Bearer " + jwt + b"\r\n\r\n")
    response = subprocess.run(["podman", "exec", "-i", database, "nc", "-w", "4", "127.0.0.1", "6060"],
                              input=request, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8)
    if response.returncode or len(response.stdout) > 65536:
        raise RuntimeError("Isolated Clair API transport failed")

    class Reply:
        def makefile(self, mode):
            return io.BytesIO(response.stdout)

    with http.client.HTTPResponse(Reply()) as parsed:
        parsed.begin()
        if parsed.status != 200:
            raise RuntimeError(f"Clair indexer state returned HTTP {parsed.status}")
        if not clair_remote.valid_index(parsed.read(65537)):
            raise RuntimeError("Clair indexer state missing")
        return True


def ready(run, database):
    # Check both endpoints over loopback in the pair's isolated network namespace.
    return run("podman", "exec", database, "sh", "-ec",
               'wget -T 3 -qO - http://127.0.0.1:8089/readyz && '
               'test "$(wget -T 3 -qO - http://127.0.0.1:8089/healthz)" = ok',
               check=False, timeout=10).returncode == 0 and indexer(run, database)


def service(action, info, owned, run, pod, stop, wait, resource, server=SERVER):
    database, data, socket = server+"-db", server+"-data", server+"-socket"
    pair = {name: owned("container", name) for name in (server, database)}
    if action in ("stop", "uninstall"):
        stop(pair)
        if action == "uninstall":
            for name in (socket, data):
                if owned("volume", name):
                    pod("volume", "rm", name)
        return "stopped"
    if all(c and c["State"]["Running"] for c in pair.values()):
        try:
            if database_ready(run, database) and ready(run, database):
                return "ready"
        except (RuntimeError, subprocess.SubprocessError, http.client.HTTPException, ValueError):
            if action != "status":
                raise RuntimeError("Unexpected Clair response. Check the service before restarting.") from None
    if action == "status":
        return "unavailable" if any(pair.values()) else "stopped"
    if info["host"]["memTotal"] < 3500 * 1024**2 or shutil.disk_usage(info["store"]["graphRoot"]).free < 2 * 1024**3:
        raise RuntimeError("Provide 4 GiB RAM and free 2 GiB of rootless Podman storage for Clair.")
    for image in (POSTGRES, IMAGE):
        if run("podman", "image", "exists", image, check=False).returncode != 0:
            print("Pulling pinned", image.split("@")[0], flush=True)
            pod("pull", image, timeout=600)
    script = run("git", "show", "HEAD:deploy/evaluation/clair-db.sh").stdout
    if server != SERVER:
        if not server.startswith("krino-lab-"):
            raise RuntimeError("Unknown Clair service")
        script = "export KRINO_MARKER_LAB=1\n" + script
    stop(pair)
    for name in (data, socket):
        if not owned("volume", name):
            pod("volume", "create", "--label", resource, name)
    try:
        pod("run", "-d", "--name", database, "--label", resource, *COMMON,
            "--memory=512m", "--network=none", "-v", data+":/var/lib/postgresql/data:U",
            "-v", socket+":/var/run/postgresql:z,U", "--entrypoint=/bin/sh", POSTGRES, "-ec", script)
        wait(database, lambda: database_ready(run, database))
        pod("run", "-d", "--name", server, "--label", resource, *COMMON,
            "--memory=768m", "--network=container:"+database, "-e", "GOMEMLIMIT=512MiB",
            "-e", "GOMAXPROCS=2", "-v", socket+":/config:ro,z", IMAGE)
        wait(server, lambda: ready(run, database))
    except (RuntimeError, subprocess.SubprocessError, http.client.HTTPException, ValueError) as error:
        stop({name: owned("container", name) for name in pair})
        if isinstance(error, RuntimeError):
            raise
        raise RuntimeError(f"Clair startup failed ({type(error).__name__}). Check storage, service configuration and migrations.") from None
    return "ready"


def main(args, prerequisites, owned, run, pod, stop, wait, resource):
    parser = argparse.ArgumentParser(description="Isolated Clair evaluation service")
    parser.add_argument("action", choices=["start", "status", "stop", "uninstall"])
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--config", help="Absolute path to a private JSON list of authorized HTTPS services")
    opts = parser.parse_args(args)
    if opts.action == "uninstall" and not opts.yes:
        parser.error("Repeat with --yes to delete only the Clair database and socket volumes.")
    if opts.config and opts.action != "status":
        parser.error("--config is only available with status")
    info = prerequisites()
    lock = os.open(info["store"]["graphRoot"], os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = service(opts.action, info, owned, run, pod, stop, wait, resource)
    print("Local Clair:", state, "· offline service only · no advisory updates or image scans")
    rows = [dict(name="local", kind="local", state=state)]
    if opts.config:
        try:
            others = clair_remote.verify(opts.config)
        except (OSError, ValueError, RecursionError):
            raise RuntimeError("Invalid service configuration. Check the private file, permissions and HTTPS origins.") from None
        rows.extend(others)
        for row in others:
            print(row["name"], row["kind"], row["state"])
    web = owned("container", "krino-eval-web")
    if web and web["State"]["Running"]:
        subprocess.run(["podman","exec","-i","krino-eval-web","/krino-eval","services"],
                       input=json.dumps(rows).encode(), check=True, timeout=10)
        print("Open Integrations in Krino to review the latest service check.")
    if opts.action == "status" and (any(i["state"] != "ready" for i in rows[1:]) or
                                    (state != "ready" and not (opts.config and state == "stopped"))):
        raise SystemExit(1)
