"""Stage public CVE records for independent review. Never signs or activates data."""
import argparse
import base64
import datetime
import http.client
import json
import re
import time
import urllib.request

ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,12}")
LIMIT = 1 << 20


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(host, path):
    # Fixed HTTPS origins only. Respect the administrator's HTTPS proxy.
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request("https://" + host + path, headers={"Accept": "application/json"})
    with opener.open(request, timeout=15) as response:
        data = response.read(LIMIT + 1)
        if response.status != 200 or len(data) > LIMIT:
            raise ValueError("source unavailable or too large")
        return data


def retrieve(cve, nvd=False):
    _, year, seq = cve.split("-")
    path = f"/CVEProject/cvelistV5/main/cves/{year}/{seq[:-3]}xxx/{cve}.json"
    for source, uri in (("cveawg.mitre.org", "/api/cve/" + cve),
                        ("raw.githubusercontent.com", path)):
        try:
            raw = get(source, uri)
            meta = json.loads(raw)["cveMetadata"]
            if meta["cveId"] != cve or meta["state"] != "PUBLISHED":
                raise SystemExit("Rejected record for " + cve)
            break
        except (OSError, ValueError, http.client.HTTPException):
            continue
    else:
        raise SystemExit("No record for " + cve)
    entry = {"source": source, "record": base64.b64encode(raw).decode()}
    if nvd:
        data = get("services.nvd.nist.gov", "/rest/json/cves/2.0?cveId=" + cve)
        entry["nvd"] = base64.b64encode(data).decode()
        time.sleep(6.1)
    return entry


def prepare(ids, nvd=False):
    if not 1 <= len(ids) <= 256 or any(not ID.fullmatch(x) for x in ids):
        raise SystemExit("Supply 1 to 256 approved public CVE IDs")
    at = datetime.datetime.now(datetime.timezone.utc)
    entries = []
    size = 0
    for cve in sorted(set(ids)):
        record = retrieve(cve, nvd)
        size += len(json.dumps(record))
        if size > 15 << 20:
            raise SystemExit("Reduce the approved set")
        entries.append(record)
    return {"schema": "krino.research/v1", "retrieved": at.isoformat(),
            "expires": (at + datetime.timedelta(hours=24)).isoformat(), "entries": entries}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_ids", nargs="+")
    parser.add_argument("--nvd", action="store_true")
    args = parser.parse_args()
    print(json.dumps(prepare(args.public_ids, args.nvd)))
