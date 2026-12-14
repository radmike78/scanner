"""Experimental desktop bridge. Run the Linux launcher with a local engine inside the VM."""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

VM = "podman-machine-default"
REPO = "https://github.com/radmike78/scanner.git"
ROOT = Path(__file__).resolve().parents[2]
ACTIONS = ("start", "status", "logs", "stop", "reset", "uninstall", "reviewer")


def output(*argv, timeout=30):
    return subprocess.run(argv, cwd=ROOT, check=True, timeout=timeout, text=True,
                          stdout=subprocess.PIPE).stdout.strip()


def check_machine(info):
    if (len(info) != 1 or info[0].get("Name") != VM or info[0].get("Rootful") is not False
            or info[0].get("State") != "running"):
        raise RuntimeError("Start the default rootless Podman Machine and check podman machine inspect.")


def command(revision, action, port, confirmed):
    # machine ssh invokes a remote shell. No caller paths, flags or arbitrary
    # arguments cross that boundary. Pin the checkout on both sides.
    if (not re.fullmatch("[0-9a-f]{40}", revision) or action not in ACTIONS
            or type(port) is not int or not 1024 <= port <= 65535):
        raise ValueError("Invalid revision, action or port.")
    if action in ("uninstall", "reset") and not confirmed:
        raise ValueError("This removes the evaluation database. Repeat with --yes to confirm.")
    args = "status" if action == "reviewer" else action
    if action in ("reset", "start"):
        args += f" --port {port}"
    if action in ("reset", "uninstall"):
        args += " --yes"
    return f'''set -eu
umask 077
test "$(id -u)" != 0
for tool in git tar python3 podman; do
  command -v "$tool" >/dev/null || {{ echo "Missing $tool inside Podman Machine" >&2; exit 1; }}
done
base="$HOME/.local/share/krino-evaluation"
mkdir -p "$base"
src="$base/{revision}"
if [ ! -d "$src" ]; then
  work=$(mktemp -d "$base/build.XXXXXXXX")
  git init -q "$work"
  GIT_TERMINAL_PROMPT=0 git -C "$work" fetch -q --depth=1 --no-tags {REPO} {revision}
  git -C "$work" checkout -q --detach {revision}
  mv -T "$work" "$src"
fi
cd "$src"
test "$(git rev-parse HEAD)" = {revision}
test -z "$(git status --porcelain --ignored)"
KRINO_MACHINE_QUIET=1 ./quickstart.sh {args}'''


def loopback_only(platform, table, port):
    """Fail closed on wildcard, nonlocal or unrecognized listener output."""
    found = False
    for line in table.splitlines():
        fields = line.split()
        if platform == "win32":
            if len(fields) < 4 or fields[0] != "TCP" or fields[2] not in ("0.0.0.0:0", "[::]:0"):
                continue
            address = fields[1]
        else:
            if not line.startswith("n"):
                continue
            address = line[1:]
        if address.endswith(f":{port}"):
            if address not in (f"127.0.0.1:{port}", f"[::1]:{port}"):
                return False
            found = True
    return found


def host_ready(port, instance):
    if sys.platform == "darwin":
        table = output("/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fn")
    else:
        table = output(str(Path(os.environ["SystemRoot"]) / "System32" / "netstat.exe"), "-an")
    if not loopback_only(sys.platform, table, port):
        raise RuntimeError("Cannot verify loopback-only forwarding. Stop Krino and check VM networking.")
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request("GET", "/ready", headers={"Host": f"localhost:{port}"})
        response = client.getresponse()
        return (response.status == 204 and response.getheader("Cache-Control") == "no-store"
                and response.getheader("X-Krino-Instance") == instance)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description="Experimental Krino desktop VM launcher")
    parser.add_argument("action", nargs="?", default="start", choices=ACTIONS)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args()
    if sys.platform not in ("darwin", "win32") or os.getenv("CONTAINER_HOST") or os.getenv("CONTAINER_CONNECTION"):
        raise RuntimeError("Use a local default Podman Machine on macOS or Windows.")
    check_machine(json.loads(output("podman", "machine", "inspect", VM)))
    revision = output("git", "rev-parse", "HEAD")
    remote = command(revision, args.action, args.port, args.yes)
    ssh = ["podman", "machine", "ssh", VM]
    subprocess.run([*ssh, remote], cwd=ROOT, check=True, timeout=3900)
    if args.action in ("stop", "uninstall", "logs"):
        return
    # Confirm the VM and host refer to the same published port before
    # displaying a key. Never send a credential to a health endpoint.
    binding = output(*ssh, "podman port krino-eval-web 8080/tcp")
    match = re.fullmatch(r"127\.0\.0\.1:([0-9]{4,5})", binding)
    if not match or not 1024 <= int(match[1]) <= 65535:
        raise RuntimeError("Unexpected guest port binding. Stop Krino.")
    port = int(match[1])
    try:
        instance = output(*ssh, "podman exec krino-eval-web /krino-eval instance")
        if not re.fullmatch("[A-Z2-7]{26,64}", instance):
            raise RuntimeError("Unexpected VM instance response. Check the running revision.")
        for _ in range(10):
            try:
                if host_ready(port, instance):
                    break
            except (OSError, subprocess.CalledProcessError, http.client.HTTPException):
                pass
            time.sleep(1)
        else:
            raise RuntimeError("Host forwarding unavailable. Verify Podman Machine loopback support.")
    except (RuntimeError, OSError, subprocess.SubprocessError):
        if args.action in ("start", "reset"):
            subprocess.run([*ssh, command(revision, "stop", port, False)], check=True, timeout=100)
        raise
    print(f"Host ready at http://localhost:{port}")
    if args.action == "status":
        return
    if not sys.stdout.isatty():
        print("Repeat in a private terminal for the key.")
        return
    mode = "reviewer" if args.action == "reviewer" else "key"
    key = output(*ssh, "podman exec krino-eval-web /krino-eval " + mode)
    if not re.fullmatch("[0-9a-f]{64}", key):
        raise RuntimeError("Unexpected response. Check the machine and application status.")
    print("Private evaluation", mode, key)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print("Krino:", str(exc) if isinstance(exc, (ValueError, RuntimeError)) else
              "Machine command failed. Check the VM prerequisites and logs.", file=sys.stderr)
        sys.exit(1)
