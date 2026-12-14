"""Run only on the just-built private test package. Use disposable loopback PKI."""
from contextlib import closing, contextmanager
import hashlib
import html
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def require(condition):
    if not condition:
        raise ValueError("installed console regression")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(name, raw):
    path = Path(name).absolute()
    path.write_bytes(raw)
    return str(path)


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, timeout=10, capture_output=True).stdout


def identity(name, role=None):
    openssl("req", "-newkey", "ed25519", "-nodes", "-subj", "/CN="+name,
            "-keyout", name+".key", "-out", "request")
    usage = "extendedKeyUsage=clientAuth"
    if name == "server":
        usage = "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth"
    save("extensions", usage.encode()+b"\n")
    openssl("x509", "-req", "-in", "request", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "extensions", "-out", name+".pem")
    public = openssl("pkey", "-in", name+".key", "-pubout", "-outform", "DER")
    return dict(id=name, role=role or name, spki_sha256=digest(public))


def exercise(binary, work, examples):
    openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
            "-subj", "/CN=TestOnly", "-keyout", "ca.key", "-out", "ca.pem")
    identity("server")
    identity("unknown")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"https://127.0.0.1:{port}"
    roles = ("analyst", "viewer", "approver", "monitor", "custodian")
    config = dict(schema="krino.console/v1", port=port, client_ca=work+"/ca.pem",
                  certificate=work+"/server.pem", key=work+"/server.key", state=work+"/state",
                  tenants=[dict(id="alpha", results=save("alpha", (examples/"results.json").read_bytes()),
                                members=[identity(n) for n in roles]),
                           dict(id="beta", snapshot=save("beta", (examples/"portfolio.json").read_bytes()),
                                members=[identity("other", "custodian")])])
    os.mkdir("state", 0o700)
    path = save("config", json.dumps(config).encode())

    def fetch(user, route, status=200, body=None, source=origin):
        ctx = ssl.create_default_context(cafile="ca.pem")
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(user+".pem", user+".key")
        headers = {"Origin": source, "Content-Type": "application/json", "X-Krino-Intent": "review"}
        with closing(http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)) as con:
            con.request("POST" if body else "GET", route, body, headers if body else {})
            response = con.getresponse()
            data = response.read(4 << 20)
            require(response.status == status and len(data) < 4 << 20)
            require(response.getheader("Cache-Control") == "no-store")
            require("frame-ancestors 'none'" in response.getheader("Content-Security-Policy"))
            require(response.getheader("X-Content-Type-Options") == "nosniff")
            require(not response.getheader("Access-Control-Allow-Origin"))
            if status >= 400:
                require(b"Demo checkout" not in data and b"Forecast" not in data)
            return data

    @contextmanager
    def serve():
        with subprocess.Popen([binary, "console", "--config", path], stdout=subprocess.DEVNULL) as server:
            try:
                for _ in range(100):
                    require(server.poll() is None)
                    try:
                        fetch("viewer", "/ready", 204)
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                else:
                    raise TimeoutError("private console readiness")
                yield
            finally:
                server.terminate()
                try:
                    require(server.wait(timeout=40) == 0)
                except subprocess.TimeoutExpired:
                    server.kill()
                    raise

    def state(action, *args, success=True):
        result = subprocess.run([binary, "console-state", "--config", path, *args, action],
                                capture_output=True, timeout=15)
        require(result.returncode == 0 if success else result.returncode > 0)

    state("preflight")
    with serve():
        fetch("unknown", "/", 403)
        fetch("viewer", "/metrics", 403)
        for route in ("/", "/assessment.json", "/assessment.csv", "/assessment.sarif"):
            alpha = fetch("viewer", route)
            beta = fetch("other", route)
            require(b"Demo checkout" in alpha and b"Forecast" not in alpha)
            require(b"Forecast" in beta and b"Demo checkout" not in beta)
            fetch("monitor", route, 403)
        run = json.loads(fetch("viewer", "/assessment.sarif"))["runs"][0]
        require(run["invocations"][0]["executionSuccessful"] is False)
        page = fetch("analyst", "/").decode()
        doc = json.loads(html.unescape(page.split('<template id="data">')[1].split('</template>')[0]))
        proposal = dict(index=0, subject=doc["Subjects"][0], action="request", reason="Synthetic review",
                        revision=0, digest=doc["Portfolio"]["snapshot_sha256"])
        body = json.dumps(proposal)
        for user in ("viewer", "monitor", "custodian", "other"):
            fetch(user, "/decision", 403, body)
        fetch("analyst", "/decision", 403, body, "https://example.invalid")
        fetch("analyst", "/decision", 413, "x"*2049)
        fetch("analyst", "/decision", 400, body[:-1]+',"index":0}')
        fetch("analyst", "/decision", 200, body)
        fetch("analyst", "/decision", 409, body)
        approval = json.dumps(dict(proposal, revision=1, action="approve"))
        fetch("analyst", "/decision", 409, approval)
        fetch("approver", "/decision", 200, approval)
        history = fetch("viewer", "/history.json")
        require(len(json.loads(history)["events"]) == 2)
        require(json.loads(fetch("other", "/history.json"))["events"] == [])

    args = ["--tenant", "alpha", "--key", save("archive.key", os.urandom(32)), "--archive", work+"/backup"]
    state("backup", *args)
    archive = Path("backup").read_bytes()
    args += ["--expect-sha256", digest(archive)]
    state("check", *args)
    save("backup", archive[:-1]+bytes([archive[-1] ^ 1]))
    state("check", *args, success=False)
    # A replacement digest cannot authenticate modified ciphertext.
    state("check", *args[:-1], digest(Path("backup").read_bytes()), success=False)
    save("backup", archive)
    os.mkdir("restore", 0o700)
    config["state"] = work+"/restore"
    save("config", json.dumps(config).encode())
    state("restore", *args)
    state("preflight")
    with serve():
        require(fetch("viewer", "/history.json") == history)
        fetch("approver", "/decision", 409, approval)
    print("Installed CLI passed mTLS tenant, export, decision, backup integrity and restored replay checks")


if __name__ == "__main__":
    os.umask(0o077)
    executable = Path(sys.argv[1]).resolve(strict=True)
    fixtures = Path(__file__).resolve().parents[2] / "testdata"
    with tempfile.TemporaryDirectory() as folder:
        os.chdir(folder)
        exercise(executable, folder, fixtures)
