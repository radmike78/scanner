#!/usr/bin/env bash
# Dedicated GitHub-hosted runner only. Never edit a workstation's pull policy.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
umask 077
mkdir -p "$HOME/.config/containers" "$RUNNER_TEMP/public-docker"
test ! -e "$HOME/.config/containers/registries.conf"
cat > "$HOME/.config/containers/registries.conf" <<'CONF'
[[registry]]
prefix = "docker.io/library"
location = "docker.io/library"
mirror-by-digest-only = true
[[registry.mirror]]
location = "mirror.gcr.io/library"
[[registry.mirror]]
location = "public.ecr.aws/docker/library"
CONF
# Never forward a hosted runner's Docker Hub login to evaluation processes.
echo '{"auths":{}}' >"$RUNNER_TEMP/public-docker/config.json"
echo "DOCKER_CONFIG=$RUNNER_TEMP/public-docker" >>"$GITHUB_ENV"
echo "REGISTRY_AUTH_FILE=$RUNNER_TEMP/public-docker/config.json" >>"$GITHUB_ENV"
