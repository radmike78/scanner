#!/usr/bin/env bash
# Run only against checked-out history. Never echo a finding or raw tool log.
set -euo pipefail
umask 077
if [[ "$(git rev-parse --is-shallow-repository)" != false ]]; then
  echo "Full checkout required for secret checks." >&2
  exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-time 120 --retry 2 -o "$tmp/tool.tgz" \
  https://github.com/gitleaks/gitleaks/releases/download/v8.28.0/gitleaks_8.28.0_linux_x64.tar.gz
echo "a65b5253807a68ac0cafa4414031fd740aeb55f54fb7e55f386acb52e6a840eb  $tmp/tool.tgz" | sha256sum --check
tar -xzf "$tmp/tool.tgz" -C "$tmp" gitleaks LICENSE
printf '[extend]\nuseDefault = true\n' >"$tmp/defaults.toml"
touch "$tmp/.gitleaksignore"
if ! "$tmp/gitleaks" git --log-opts=HEAD --redact=100 --no-banner --no-color \
  --config "$tmp/defaults.toml" --gitleaks-ignore-path "$tmp/.gitleaksignore" \
  --ignore-gitleaks-allow --log-level error --exit-code 23 . >"$tmp/log" 2>&1; then
  echo "Secret check failed. Reproduce privately with scripts/check_secrets.sh and review redacted results locally." >&2
  exit 1
fi
