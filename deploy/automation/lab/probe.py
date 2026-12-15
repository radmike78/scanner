"""Independent, offline checks for one disposable TLS client fixture."""
from hashlib import sha256
from pathlib import Path
import importlib.metadata as md
import json
import re
import socket
import ssl
import statistics
import sys
import time

# DER fingerprints for the two vendor withdrawals. The fixed case checks
# absence in the installed PEM, independently of version metadata.
ROOTS = {
    "CVE-2024-39689": "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
    "CVE-2026-144304": "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}


def check():
    import certifi
    directory = Path(sys.prefix)
    if directory == Path(sys.base_prefix) or not Path(certifi.__file__).is_relative_to(directory):
        raise RuntimeError("wrong interpreter")
    settings = (directory / "client.json").read_bytes()
    path = Path(certifi.where())
    pem = path.read_bytes()
    loaded = certifi.contents().encode("ascii")
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem.decode("ascii"), re.S)
    roots = {sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest() for block in certs}
    issues = sorted(name for name, fingerprint in ROOTS.items() if fingerprint in roots)
    # Exercise an in-process application health endpoint over a private
    # socket pair. No port, listener, external TLS request or credentials.
    samples = []
    healthy = True
    for _ in range(7):
        start = time.perf_counter_ns()
        client, service = socket.socketpair()
        with client, service:
            client.settimeout(1)
            service.settimeout(1)
            client.sendall(b"GET /health\n")
            if service.recv(64) != b"GET /health\n":
                raise RuntimeError("unexpected request")
            context = ssl.create_default_context(cafile=str(path))
            ready = (context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
                     and context.cert_store_stats()["x509_ca"] > 0 and json.loads(settings)["ready"])
            service.sendall(b"200" if ready else b"503")
            healthy &= client.recv(64) == b"200"
        samples.append(time.perf_counter_ns() - start)
    installed = [(item.name, item.version) for item in md.distributions()]
    return dict(version=md.version("certifi"), pem_sha256=sha256(pem).hexdigest(),
                configuration=sha256(settings).hexdigest(), advisories=issues,
                dependencies=installed == [("certifi", md.version("certifi"))] and not md.requires("certifi"),
                service=healthy, api=loaded == pem and bool(certs), median_ns=statistics.median(samples))


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))
