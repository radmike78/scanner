"""Read-only HTTPS diagnostics for explicitly configured services, never browser URLs."""
import concurrent.futures
import http.client
import json
import os
import re
import ssl
import stat
import urllib.parse


def private(path):
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError("Expected an absolute private file path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
                or st.st_mode & 0o077 or not 0 < st.st_size <= 65536):
            raise ValueError("Use a private regular file owned by this user (mode 0600)")
        data = stream.read(65537)
        if len(data) != st.st_size:
            raise ValueError("File changed during read")
        return data


def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("Duplicate field")
    return dict(items)


def profiles(path):
    data = json.loads(private(path), object_pairs_hook=unique)
    if not isinstance(data, list) or not 1 <= len(data) <= 12:
        raise ValueError("Configure 1 to 12 instances")
    names = {"local"}
    for item in data:
        if (not isinstance(item, dict) or not {"name", "kind", "origin"} <= item.keys()
                or item.keys() - {"name", "kind", "origin", "ca", "token_file"}
                or item["kind"] not in ("clair", "clair-health", "quay")
                or not isinstance(item["name"], str) or not re.fullmatch("[a-z][a-z0-9-]{0,31}", item["name"])
                or item["name"] in names):
            raise ValueError("Invalid or duplicate instance")
        names.add(item["name"])
        url = item["origin"]
        if not isinstance(url, str) or not re.fullmatch(r"https://[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}(:[0-9]{1,5})?", url):
            raise ValueError("Use an HTTPS origin without a path or credentials")
        if urllib.parse.urlsplit(url).port == 0:
            raise ValueError("Invalid port")
        if any(not isinstance(item[k], str) or not os.path.isabs(item[k]) for k in ("ca","token_file") if k in item):
            raise ValueError("Use absolute paths")
    return data


def read(instance, path, context, headers):
    origin = urllib.parse.urlsplit(instance["origin"])
    client = http.client.HTTPSConnection(origin.hostname, origin.port, context=context, timeout=5)
    try:
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        if response.status in (401, 403):
            raise PermissionError
        if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("Unexpected response")
        data = response.read(65537)
        if len(data) > 65536 or (response.length is not None and response.length != 0):
            raise ValueError("Response exceeds limit or is truncated")
        return data
    finally:
        client.close()


INDEX = "/indexer/api/v1/index_state"


def valid_index(body):
    data = json.loads(body, object_pairs_hook=unique)
    return isinstance(data, dict) and isinstance(data.get("state"), str) and bool(data["state"].strip())


def check(item):
    try:
        context = ssl.create_default_context(cafile=item.get("ca"))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        headers = {"Connection": "close"}
        if "token_file" in item:
            token = private(item["token_file"]).decode("ascii").strip()
            if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,8192}", token):
                raise ValueError("Invalid token")
            headers["Authorization"] = "Bearer " + token
        if item["kind"] == "clair":
            headers["Accept"] = "application/json"
            if not valid_index(read(item, INDEX, context, headers)):
                return "invalid"
        elif item["kind"] == "clair-health":
            if read(item, "/readyz", context, headers) or read(item, "/healthz", context, headers) != b"ok":
                return "invalid"
        else:
            result = json.loads(read(item, "/health/endtoend", context, headers), object_pairs_hook=unique)
            services = result.get("services") if isinstance(result, dict) else None
            if not isinstance(services, dict) or not services or not all(v is True for v in services.values()):
                return "invalid"
        return "ready"
    except ssl.SSLError:
        return "tls-error"
    except PermissionError:
        return "denied"
    except (OSError, ValueError, RecursionError, http.client.HTTPException):
        return "unavailable"


def verify(path):
    items = profiles(path)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        return [dict(name=i["name"], kind=i["kind"], state=s) for i,s in zip(items, pool.map(check, items))]
