#!/usr/bin/env bash
set -euo pipefail
umask 077
tmp=$1
job=$2
port=$3
[[ "$tmp" == /tmp/krino-pg.* && "$KRINO_TEST_SOCKET" == "$tmp/socket" && $(id -u) != 0 ]]
here=$(dirname "$0")
uid=$(id -u):$(id -g)
mkdir "$tmp"/{client,projected,stage,artifacts}
CGO_ENABLED=0 go build -trimpath -o "$tmp/probe" "$here/testdata/console_probe.go"
chmod 0500 "$tmp/probe"
python3 -B scripts/platform_image.py build "$tmp/artifacts" > "$tmp/probe-build.log"
cat "$tmp/probe-build.log"
image=$(awk '/^Image config /{print $3}' "$tmp/probe-build.log")
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
cleanup() {
  if [[ -f "$tmp/server-id" ]]; then docker stop --time 12 "$(cat "$tmp/server-id")" >/dev/null || true; fi
  if [[ -f "$tmp/image-loaded" ]]; then
    # Docker can return from stop before asynchronous --rm has released
    # the image. Wait for references to drain, never force their removal.
    local attempt refs
    for attempt in {1..50}; do
      refs=$(timeout 3s docker container ls --all --quiet --filter "ancestor=$image") || return 1
      [[ -n "$refs" ]] || break
      sleep 0.1
    done
    docker image rm "$image" >/dev/null
  fi
}
trap cleanup EXIT
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker load -i "$tmp/artifacts/krino-platform.oci.tar"
  touch "$tmp/image-loaded"
fi
openssl req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=PrivateFixture -keyout "$tmp/ca.key" -out "$tmp/client/ca" 2>"$tmp/pki.log"
for name in server viewer monitor replacement; do
  dir="$tmp/client"
  echo extendedKeyUsage=clientAuth >"$tmp/ext"
  if [[ $name == server ]]; then
    dir="$tmp/projected"
    printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$tmp/ext"
  fi
  openssl req -newkey ed25519 -nodes -subj "/CN=$name" -keyout "$dir/$name.key" -out "$tmp/csr" 2>>"$tmp/pki.log"
  openssl x509 -req -in "$tmp/csr" -CA "$tmp/client/ca" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 -extfile "$tmp/ext" -out "$dir/$name.crt" 2>>"$tmp/pki.log"
  openssl pkey -in "$dir/$name.key" -pubout -outform DER | sha256sum | cut -d' ' -f1 >"$tmp/$name.pin"
done
cp "$tmp/client/ca" "$tmp/projected/client-ca.pem"
cp "$tmp/server.pem" "$tmp/projected/ca.pem"
openssl rand -hex 24 >"$tmp/projected/password"
printf '{"host":"/socket","database":"platform","port":%d,"user":"review_a"}\n' "$port" >"$tmp/projected/db.json"
cat >"$tmp/projected/console.json" <<CONF
{"schema":"krino.console/v1","port":8443,"certificate":"/run/krino/server.crt","key":"/run/krino/server.key","client_ca":"/run/krino/client-ca.pem","tenants":[{"id":"blue","members":[{"id":"viewer","role":"viewer","spki_sha256":"$(cat "$tmp/viewer.pin")"},{"id":"monitor","role":"monitor","spki_sha256":"$(cat "$tmp/monitor.pin")"}]}]}
CONF
limits=(--rm --pull=never --read-only --cap-drop=ALL --security-opt=no-new-privileges --user "$uid" --cpus=0.5 --memory=512m --pids-limit=32)
docker run "${limits[@]}" --network=none -v "$tmp/projected:/projected:ro" -v "$tmp/stage:/run/krino:rw" "$image" stage console
[[ "$(stat -c %a "$tmp/stage/server.key")" == 600 ]]
server=(--network=none -v "$tmp/socket:/socket:ro" -v "$tmp/stage:/run/krino:ro")
args=(--config /run/krino/db.json --console-config /run/krino/console.json --job "$job")
docker run "${limits[@]}" "${server[@]}" "$image" review-checkpoint "${args[@]}" | grep -q '"events":2'
for n in 1 2; do
  if [[ $n == 2 ]]; then
    # Rotate monitor key in a fresh projection after draining. Prove that
    # the previously authorized, still CA-valid certificate loses access.
    for ext in crt key; do
      mv "$tmp/client/monitor.$ext" "$tmp/client/retired.$ext"
      mv "$tmp/client/replacement.$ext" "$tmp/client/monitor.$ext"
    done
    sed -i "s/$(cat "$tmp/monitor.pin")/$(cat "$tmp/replacement.pin")/" "$tmp/projected/console.json"
    docker run "${limits[@]}" --network=none -v "$tmp/projected:/projected:ro" -v "$tmp/stage:/run/krino:rw" "$image" stage console
  fi
  docker run -d "${limits[@]}" "${server[@]}" --cidfile "$tmp/server-id" "$image" console "${args[@]}" >/dev/null
  container=$(cat "$tmp/server-id")
  sleep 1
  docker run "${limits[@]}" --network="container:$container" -v "$tmp/client:/client:ro" -v "$tmp/probe:/probe:ro" --entrypoint=/probe "$image"
  docker stop --time 12 "$container" >/dev/null
  mv "$tmp/server-id" "$tmp/closed-$n"
done
echo 'Console credential staging and container restart passed without external networking'
