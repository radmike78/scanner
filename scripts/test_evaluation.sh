#!/usr/bin/env bash
# Only run on a disposable runner. Never print the key, HTTP responses or cookies.
set -euo pipefail
test "$(id -u)" != 0
for resource in krino-eval-transfer krino-eval-audit krino-eval-web krino-eval-processor krino-eval-db; do
    if podman container exists "$resource"; then exit 1; fi
done
for volume in krino-eval-transfer-channel krino-transfer-approved krino-eval-data krino-eval-exchange krino-eval-peer krino-eval-channel krino-eval-audit-channel krino-audit-approved; do
    if podman volume exists "$volume"; then exit 1; fi
done
test -z "$(git status --porcelain)"
python3 -IB - <<'PY'
import socket, subprocess
with socket.socket() as sock:
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    run = subprocess.run(['./quickstart.sh','--port',str(sock.getsockname()[1])],capture_output=True)
    assert run.returncode and b'Cannot bind port' in run.stderr, 'port preflight failed'
PY
./quickstart.sh doctor
if ./quickstart.sh live; then exit 1; fi
python3 -IB - <<'CHECK'
import json,resource,subprocess,time
def free():
    return int(subprocess.check_output(["df","-B1","--output=avail",subprocess.check_output(
        ["podman","info","--format","{{.Store.GraphRoot}}"],text=True).strip()],text=True).splitlines()[-1])
before=free()
start=time.monotonic()
subprocess.run(["./quickstart.sh","demo"],check=True)
elapsed=time.monotonic()-start
usage=resource.getrusage(resource.RUSAGE_CHILDREN)
print("Cold demo",json.dumps(dict(seconds=round(elapsed,3),storage_delta_bytes=before-free(),
    child_cpu_seconds=usage.ru_utime+usage.ru_stime,largest_child_kib=usage.ru_maxrss)))
CHECK
./quickstart.sh status
if check=$(./quickstart.sh clair status); then exit 1; fi
[[ "$check" == *"Local Clair: stopped"* ]]
if [[ -n "${BROWSER_PYTHON:-}" ]]; then
    "$BROWSER_PYTHON" -IB scripts/evaluation_browser.py --chromium "$(command -v google-chrome)" --sandbox --fresh-workspace
    echo "Authenticated Chromium desktop, mobile and report checks passed"
fi
test "$(podman port krino-eval-web 8080/tcp)" = '127.0.0.1:8080'
test -z "$(podman port krino-eval-db)"
web_id=$(podman inspect --format '{{.Id}}' krino-eval-web)
job() { podman exec krino-eval-db sh -c 'cat "$PGDATA/$(sha256sum /opt/sample.json | cut -d" " -f1)"'; }
first=$(job)
test -n "$first"
./quickstart.sh
test "$web_id" = "$(podman inspect --format '{{.Id}}' krino-eval-web)"
python3 -IB - <<'PY'
import http.client, json, subprocess
key = subprocess.check_output(['podman','exec','krino-eval-web','/krino-eval','key']).decode()
assert len(key)==64
for args in [['podman','inspect','krino-eval-web'],['./quickstart.sh','logs'],['./quickstart.sh']]:
    result=subprocess.run(args,check=True,capture_output=True)
    assert key.encode() not in result.stdout+result.stderr
conn=http.client.HTTPConnection('localhost',8080, timeout=10)
instance=subprocess.check_output(['podman','exec','krino-eval-web','/krino-eval','instance']).decode()
conn.request('GET','/ready')
resp=conn.getresponse()
assert resp.status==204 and len(instance)>=26 and resp.getheader('X-Krino-Instance')==instance
resp.read()
conn.request('GET','/assessment.json')
resp=conn.getresponse()
assert resp.status==401
resp.read()
conn.request('POST','/login','key='+key,{'Content-Type':'application/x-www-form-urlencoded','Origin':'http://localhost:8080'})
resp=conn.getresponse()
assert resp.status==303
cookie=resp.getheader('Set-Cookie')
assert all(x in cookie for x in ('HttpOnly','Secure','SameSite=Strict'))
resp.read()
conn.request("GET","/local/services",headers={"Cookie":cookie.split(";")[0]})
resp=conn.getresponse()
assert resp.status==200
assert json.loads(resp.read())["services"]==[{"name":"local","kind":"local","state":"stopped"}]
for path in ['/','/assessment.json','/assessment.xlsx','/assessment.html','/assessment.csv','/assessment.sarif','/sample.json']:
    conn.request('GET',path,headers={'Cookie':cookie.split(';')[0]})
    resp=conn.getresponse()
    data=resp.read()
    assert resp.status==200 and len(data)>100
    if path=='/': assert b'What are you looking to do?' in data
    if path=='/assessment.json': assert json.loads(data)['totals']['incomplete_runs']>0
PY
# Check isolation, review durability and reset using the actual service.
workspace_state() {
    if [[ -z "${BROWSER_PYTHON:-}" ]]; then return; fi
    python3 -IB - "$1" "$2" <<'PY'
import base64, hashlib, http.client, json, subprocess, sys
port, expected = map(int,sys.argv[1:])
conn = http.client.HTTPConnection('localhost',port,timeout=10)
key = subprocess.check_output(['podman','exec','krino-eval-web','/krino-eval','key']).decode()
headers={'Content-Type':'application/x-www-form-urlencoded','Origin':f'http://localhost:{port}'}
conn.request('POST','/login','key='+key,headers)
resp=conn.getresponse()
assert resp.status==303
cookie={'Cookie':resp.getheader('Set-Cookie').split(';')[0]}
resp.read()
def get(path):
    conn.request('GET','/local/'+path,headers=cookie)
    resp=conn.getresponse()
    assert resp.status==200
    return json.loads(resp.read())
jobs=get("jobs")["jobs"]
assert len(jobs)==expected
assert [p["id"] for p in get("profiles")]==(["pair_review"] if expected else [])
if expected:
    scoped, = [j for j in jobs if j.get("profile_id")=="pair_review"]
    assert scoped["gaps"]==1 and scoped["state"]=="partial"
desk=get("campaigns")
assert desk["saved"]+desk["other"]==expected
assert bool(desk["rows"]) == bool(expected)
if expected:
    assert sorted(j["origin"] for j in jobs)==["Imported evidence"]*10+["Native · OCI inventory","Native · entered settings","Native · running worker"]
    file, = [j for j in jobs if "software_artifact" in j.get("kinds",[])]
    assert file["gaps"] == 4 and file["state"] == "partial" and file["origin"] == "Imported evidence"
    inventory = get("report/"+file["id"]+"/assessment.json")["imported_evidence"][0]["file_inventory"]
    assert inventory["packages"][0]["purl"] == "pkg:pypi/example@2"
    combined, = [j for j in jobs if j["label"].startswith("Imported sample · ")]
    assert combined["origin"] == "Imported evidence" and combined["state"] == "partial" and combined["gaps"] == 4
    prefix = "report/" + combined["id"] + "/"
    original = get(prefix + "source.json")["assets"][0]
    report = get(prefix + "assessment.json")
    imported, = report["imported_evidence"]
    assert imported["manifest"] == original["id"]
    assert set(imported["sources"]) == {"cyclonedx", "trivy", "grype", "krino", "clair"}
    assert imported["sources"] == {k: hashlib.sha256(base64.b64decode(v, validate=True)).hexdigest()
                                   for k,v in original["documents"].items()}
    assert report["totals"]["instances"] == 2 and report["totals"]["conflicting_proposals"] == 1
    assert report["totals"]["incomplete_runs"] == 4
    assert all(j["state"]=="partial" and j["gaps"] for j in jobs if j["origin"].startswith("Native"))
    assert not any({"key","reason","evidence","subject"} & set(row) for row in desk["rows"])
    reopened,=[row for row in desk["rows"] if row["recurrence"]]
    assert reopened["state"]=="reopen" and not reopened.get("owner")
    entry=next(x for x in jobs if x["id"]==reopened["prior_closure"]["job"])
    assert entry["label"].startswith("Catalog · catalog-api")
    events=get("report/"+entry["id"]+"/history.json")
    assert [e['action'] for e in events]==['request','approve','assign','assign','evidence','close']
    assert events[2]['owner']==events[3]['owner']=='local-analyst'
    assert events[2]['due']>events[3]['due']
conn.close()
PY
}

workspace_state 8080 13
./quickstart.sh stop
if ./quickstart.sh status; then exit 1; fi
./quickstart.sh --port 8181
test "$first" = "$(job)"
workspace_state 8181 13
podman stop krino-eval-db >/dev/null
if ./quickstart.sh status; then exit 1; fi
./quickstart.sh --port 8181
test "$first" = "$(job)"
workspace_state 8181 13
if ./quickstart.sh reset 2>/dev/null; then exit 1; fi
# Break only the synthetic job reference in this disposable test volume.
podman exec krino-eval-db sh -ec 'echo invalid > "$PGDATA/$(sha256sum /opt/sample.json | cut -d" " -f1)"'
./quickstart.sh stop
if ./quickstart.sh --port 8181 > /dev/null 2>&1; then exit 1; fi
if podman container exists krino-eval-web; then exit 1; fi
if ./quickstart.sh status; then exit 1; fi
./quickstart.sh reset --yes
test "$first" != "$(job)"
workspace_state 8080 0
KRINO_DISPOSABLE_EVAL=1 "${BROWSER_PYTHON:-python3}" -IB scripts/audit_smoke.py
# Export only the three service images. Use an ephemeral fixture signer.
kit=$(mktemp -d)
trap 'rm -rf -- "$kit"' EXIT
(
    umask 077
    image=$(podman image inspect --format '{{.Id}}' localhost/krino-eval-db:local)
    ./quickstart.sh maintenance backup "$kit/backup" --image "${image#sha256:}" --authorize-all-tenants
    mkdir -m 700 "$kit/trust"
    openssl genpkey -algorithm ED25519 -out "$kit/custodian"
    openssl pkey -in "$kit/custodian" -pubout -out "$kit/trust/public.pem"
    openssl pkeyutl -sign -rawin -inkey "$kit/custodian" -in "$kit/backup/manifest.json" -out "$kit/backup/manifest.sig"
    openssl genpkey -algorithm ED25519 -out "$kit/next-custodian"
    openssl pkey -in "$kit/next-custodian" -pubout -out "$kit/trust/next.pem"
    openssl pkeyutl -sign -rawin -inkey "$kit/next-custodian" -in "$kit/backup/manifest.json" -out "$kit/backup/rotation.sig"
    next_pin=$(openssl pkey -in "$kit/next-custodian" -pubout -outform DER | sha256sum | cut -d' ' -f1)
    ./quickstart.sh maintenance rehearse "$kit/backup" --image "${image#sha256:}" --authorize-all-tenants \
        --next-key "$kit/trust/next.pem" --next-key-sha256 "$next_pin" \
        --approved-sha256 "$(sha256sum "$kit/backup/manifest.json" | cut -d' ' -f1)" --key "$kit/trust/public.pem"
)
./quickstart.sh export-images --offline-kit "$kit/media"
openssl genpkey -algorithm ED25519 -out "$kit/key"
openssl pkey -in "$kit/key" -pubout -outform DER -out "$kit/media/signer.der"
openssl pkeyutl -sign -rawin -inkey "$kit/key" -in "$kit/media/images.json" -out "$kit/media/images.sig"
./quickstart.sh uninstall --yes
./quickstart.sh demo --offline-kit "$kit/media" \
    --kit-pin "$(sha256sum "$kit/media/images.json" | cut -d' ' -f1)" \
    --signer-pin "$(sha256sum "$kit/media/signer.der" | cut -d' ' -f1)"
workspace_state 8080 0
echo 'Signed offline console image restore passed'
./quickstart.sh uninstall --yes
if podman volume exists krino-eval-data; then exit 1; fi
echo 'Rootless lifecycle passed'
