"""Opt-in Linux service pair. No published ports, host paths or registry access."""
import argparse
import fcntl
import json
import os
import shutil
import subprocess

SERVER = "krino-eval-clair"
DATABASE = SERVER + "-db"
SOCKET = SERVER + "-socket"
DATA = SERVER + "-data"
IMAGE = "quay.io/projectquay/clair:4.9.0@sha256:23329c3368e4425514af425c98e61dcc2492e0578f100655b83f0ddb3a8f2f93"
POSTGRES = "docker.io/library/postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67"
COMMON = ("--pull=never", "--user=70:70", "--read-only", "--cap-drop=all",
          "--security-opt=no-new-privileges", "--pids-limit=128", "--cpus=1",
          "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777")


def database_ready(run):
    return run("podman", "exec", DATABASE, "psql", "-XAt", "-h", "/var/run/postgresql",
               "-U", "clair", "-d", "matcher", "-c", "SELECT 1", check=False,
               timeout=8).stdout.strip() == "1"


def ready(run):
    # Check both endpoints over loopback in the pair's isolated network namespace.
    return run("podman", "exec", DATABASE, "sh", "-ec",
               'wget -T 3 -qO - http://127.0.0.1:8089/readyz && '
               'test "$(wget -T 3 -qO - http://127.0.0.1:8089/healthz)" = ok',
               check=False, timeout=10).returncode == 0


def service(action, info, owned, run, pod, stop, wait, resource):
    pair = {name: owned("container", name) for name in (SERVER, DATABASE)}
    if action in ("stop", "uninstall"):
        stop(pair)
        if action == "uninstall":
            for name in (SOCKET, DATA):
                if owned("volume", name):
                    pod("volume", "rm", name)
        return "stopped"
    if all(c and c["State"]["Running"] for c in pair.values()) and database_ready(run) and ready(run):
        return "ready"
    if action == "status":
        return "unavailable" if any(pair.values()) else "stopped"
    if info["host"]["memTotal"] < 3500 * 1024**2 or shutil.disk_usage(info["store"]["graphRoot"]).free < 2 * 1024**3:
        raise RuntimeError("Provide 4 GiB RAM and free 2 GiB of rootless Podman storage for Clair.")
    for image in (POSTGRES, IMAGE):
        if run("podman", "image", "exists", image, check=False).returncode != 0:
            print("Pulling pinned", image.split("@")[0], flush=True)
            pod("pull", image, timeout=600)
    script = run("git", "show", "HEAD:deploy/evaluation/clair-db.sh").stdout
    stop(pair)
    for name in (DATA, SOCKET):
        if not owned("volume", name):
            pod("volume", "create", "--label", resource, name)
    try:
        pod("run", "-d", "--name", DATABASE, "--label", resource, *COMMON,
            "--memory=512m", "--network=none", "-v", DATA+":/var/lib/postgresql/data:U",
            "-v", SOCKET+":/var/run/postgresql:z,U", "--entrypoint=/bin/sh", POSTGRES, "-ec", script)
        wait(DATABASE, lambda: database_ready(run))
        pod("run", "-d", "--name", SERVER, "--label", resource, *COMMON,
            "--memory=768m", "--network=container:"+DATABASE, "-e", "GOMEMLIMIT=512MiB",
            "-e", "GOMAXPROCS=2", "-v", SOCKET+":/config:ro,z", IMAGE)
        wait(SERVER, lambda: ready(run))
    except (RuntimeError, subprocess.SubprocessError):
        stop({name: owned("container", name) for name in pair})
        raise RuntimeError("Clair startup failed. Check rootless storage, service configuration and database migration.") from None
    return "ready"


def main(args, prerequisites, owned, run, pod, stop, wait, resource):
    parser = argparse.ArgumentParser(description="Isolated Clair evaluation service")
    parser.add_argument("action", choices=["start", "status", "stop", "uninstall"])
    parser.add_argument("--yes", action="store_true")
    opts = parser.parse_args(args)
    if opts.action == "uninstall" and not opts.yes:
        parser.error("Repeat with --yes to delete only the Clair database and socket volumes.")
    info = prerequisites()
    lock = os.open(info["store"]["graphRoot"], os.O_RDONLY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    state = service(opts.action, info, owned, run, pod, stop, wait, resource)
    print("Local Clair:", state, "· offline service only · no advisory updates or image scans")
    if opts.action == "status" and state != "ready":
        raise SystemExit(1)
