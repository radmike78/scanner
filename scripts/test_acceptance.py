from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

import acceptance as a
from private_bundle import unpack


class Acceptance(unittest.TestCase):
    def test_cluster(self):
        def pod(name):
            limits = dict(cpu="1", memory="128Mi", **{"ephemeral-storage": "8Mi"})
            container = dict(image="private/app@sha256:" + "b"*64,
                             resources=dict(requests=limits, limits=limits), readinessProbe={"exec": {}},
                             securityContext=dict(readOnlyRootFilesystem=True,
                                 allowPrivilegeEscalation=False, capabilities={"drop": ["ALL"]}))
            return dict(metadata=dict(namespace="krino-platform", annotations={"openshift.io/scc": "restricted-v2"},
                                      labels={"app.kubernetes.io/name": name}),
                        spec=dict(serviceAccountName=name, automountServiceAccountToken=False,
                                  volumes=[], containers=[container], initContainers=[container],
                                  securityContext=dict(runAsNonRoot=True, seccompProfile={"type": "RuntimeDefault"})),
                        status=dict(phase="Running", conditions=[dict(type="Ready", status="True")]))
        items = [pod("krino-console"), pod("krino-worker")]
        def check():
            a.check_pods(json.dumps(dict(kind="List", items=items)), True, "b"*64)
        check()
        for obj, name, value in [(items[0]["spec"], "hostPID", True),
                                 (items[1]["spec"]["securityContext"], "runAsUser", 0),
                                 (items[1]["metadata"]["annotations"], "openshift.io/scc", "anyuid"),
                                 (items[0]["spec"]["containers"][0], "image", "mutable")]:
            old = obj.get(name)
            obj[name] = value
            with self.assertRaises(ValueError):
                check()
            obj[name] = old

    def test_review(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            gate = root / "linux"
            gate.mkdir()
            (root / "trust").mkdir()
            now = datetime.now(timezone.utc)
            rev = "a"*40
            artifacts = {}
            for name in a.GATES["linux"].split():
                (gate / (name + ".evidence")).write_text(name)
                artifacts[name] = a.digest(name.encode())
            doc = dict(schema="krino.lab-review/v1", gate="linux", revision=rev, artifacts=artifacts,
                       reviewed_at=now.isoformat(), expires_at=(now + timedelta(hours=1)).isoformat())
            (gate / "record.json").write_text(json.dumps(doc))
            def run(*args):
                subprocess.run(["openssl", *args], cwd=root, capture_output=True, check=True, timeout=15)
            run("genpkey", "-algorithm", "Ed25519", "-out", "test")
            run("pkey", "-in", "test", "-pubout", "-out", "trust/linux.pem")
            run("pkeyutl", "-sign", "-rawin", "-inkey", "test", "-in", "linux/record.json",
                "-out", "linux/record.sig")
            def check(revision=rev, at=now):
                a.verify_gate(root, root / "trust", revision, "linux", at)
            check()
            with self.assertRaises(ValueError):
                check("b"*40)
            with self.assertRaises(ValueError):
                check(at=now + timedelta(hours=1))
            (gate / "inventory.evidence").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check()
            (gate / "record.json").write_text("{}")
            with self.assertRaises(subprocess.CalledProcessError):
                check()

    def test_ambiguous_inputs(self):
        with self.assertRaises(ValueError):
            a.parse(b'{"ok":false,"ok":true}')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with zipfile.ZipFile(root / "archive", "x") as z:
                z.writestr("../outside", "no")
            with self.assertRaises(ValueError):
                unpack(root / "archive", root)
