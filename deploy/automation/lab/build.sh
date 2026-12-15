#!/bin/bash
# Public distribution inputs only. Never send the checkout as a build context.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
test "$(id -u)" != 0
test "$(uname -m)" = x86_64
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
python3 -c 'import sys; sys.exit(sys.version_info[:2] != (3,12))'
ctx=$(mktemp -d)
trap 'rm -rf -- "$ctx"' EXIT
cp Containerfile requirements.txt exercise.py probe.py "$ctx"
mkdir -p "$ctx/project/roles/certifi/tasks" "$ctx/wheels"
cp project/patch.yml "$ctx/project"
cp project/roles/certifi/tasks/main.yml "$ctx/project/roles/certifi/tasks/"
python3 -IB -m pip --isolated download --require-hashes --only-binary=:all: -r requirements.txt -d "$ctx/dependencies" >&2
cd "$ctx/wheels"
curl --proto '=https' --fail --silent --show-error --max-time 45 -O https://files.pythonhosted.org/packages/5b/11/1e78951465b4a225519b8c3ad29769c49e0d8d157a070f681d5b6d64737f/certifi-2024.6.2-py3-none-any.whl
curl --proto '=https' --fail --silent --show-error --max-time 45 -O https://files.pythonhosted.org/packages/6d/39/5eec3296860b94ac20bb8ed807725b88f6adfab3f343df592afd975f5f86/certifi-2026.11.20-py3-none-any.whl
sha256sum -c - >&2 <<'PINS'
ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56  certifi-2024.6.2-py3-none-any.whl
7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f  certifi-2026.11.20-py3-none-any.whl
PINS
cd "$ctx"
podman --remote=false build --no-cache --network=none --timestamp=0 --iidfile "$ctx/id" . >&2
sed 's/^sha256://' "$ctx/id"
