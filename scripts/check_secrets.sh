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
# History cannot be edited once it is published, so a finding in an old
# commit that a person has looked at and found harmless is listed, one exact
# place at a time with the reason, in scripts/secrets-reviewed.txt. Nothing in
# the files as they are now is ever excused: they are checked a second time,
# below, with no list at all.
reviewed="$(dirname "$0")/secrets-reviewed.txt"
: >"$tmp/.gitleaksignore"
if [[ -f "$reviewed" ]]; then
  previous=
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ -z "$line" ]]; then previous=; continue; fi
    if [[ "$line" == \#* ]]; then previous=reason; continue; fi
    if [[ ! "$line" =~ ^[0-9a-f]{40}:[^:]+:[a-z0-9-]+:[0-9]+$ ]] || [[ "$previous" != reason ]]; then
      echo "scripts/secrets-reviewed.txt: each entry is COMMIT:FILE:RULE:LINE on the line after its reason." >&2
      exit 1
    fi
    if ! git merge-base --is-ancestor "${line%%:*}" HEAD 2>/dev/null; then
      echo "scripts/secrets-reviewed.txt: an entry names a commit that is not in this history." >&2
      exit 1
    fi
    printf '%s\n' "$line" >>"$tmp/.gitleaksignore"
    previous=
  done <"$reviewed"
fi
: >"$tmp/none"
if ! "$tmp/gitleaks" dir --redact=100 --no-banner --no-color \
  --config "$tmp/defaults.toml" --gitleaks-ignore-path "$tmp/none" \
  --ignore-gitleaks-allow --log-level error --exit-code 23 . >"$tmp/log-now" 2>&1; then
  echo "Secret check failed on the files as they are now. Reproduce privately with scripts/check_secrets.sh and review redacted results locally." >&2
  exit 1
fi
if ! "$tmp/gitleaks" git --log-opts=HEAD --redact=100 --no-banner --no-color \
  --config "$tmp/defaults.toml" --gitleaks-ignore-path "$tmp/.gitleaksignore" \
  --ignore-gitleaks-allow --log-level error --exit-code 23 . >"$tmp/log" 2>&1; then
  echo "Secret check failed. Reproduce privately with scripts/check_secrets.sh and review redacted results locally." >&2
  exit 1
fi
