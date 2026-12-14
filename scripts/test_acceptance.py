from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

import acceptance as a
from private_bundle import unpack


class Acceptance(unittest.TestCase):
    def test_cluster(self):
        def pod(name):
            def resources(cpu, memory, disk):
                return {"cpu": cpu, "memory": memory, "ephemeral-storage": disk}
            container = dict(image="private/app@sha256:" + "b"*64,
                             securityContext=dict(readOnlyRootFilesystem=True,
                                 allowPrivilegeEscalation=False, capabilities={"drop": ["ALL"]}))
            role = name.removeprefix("krino-")
            projected = dict(name="projected", mountPath="/projected", readOnly=True)
            cred = dict(name="credentials", mountPath="/run/krino")
            init = dict(container, name="stage", args=["stage", role], volumeMounts=[projected, cred],
                        securityContext=container["securityContext"].copy(),
                        resources=dict(requests=resources("25m", "32Mi", "4Mi"),
                                       limits=resources("200m", "64Mi", "8Mi")))
            db = ["--config", "/run/krino/db.json"]
            tail = (["--cpu", "500", "--memory", "256"] if role == "worker" else
                    ["--job", "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa", "--console-config", "/run/krino/console.json"])
            app = dict(container, name=role, args=[role, *db, *tail], volumeMounts=[dict(cred, readOnly=True)],
                       resources=dict(requests=resources("500m", "256Mi", "8Mi"),
                                      limits=resources("500m", "512Mi", "16Mi")),
                       readinessProbe={"exec": {"command": ["/krino-platform", "ready", *db, "--role", role]},
                                       "periodSeconds": 15, "failureThreshold": 2, "timeoutSeconds": 8})
            volumes = [dict(name="projected", secret=dict(secretName=name, defaultMode=292)),
                       dict(name="credentials", emptyDir=dict(medium="Memory", sizeLimit="2Mi"))]
            return dict(metadata=dict(namespace="krino-platform", annotations={"openshift.io/scc": "restricted-v2"},
                                      labels={"app.kubernetes.io/name": name}),
                        spec=dict(serviceAccountName=name, automountServiceAccountToken=False,
                                  volumes=volumes, containers=[app], initContainers=[init], enableServiceLinks=False,
                                  securityContext=dict(runAsNonRoot=True, runAsUser=100001, seccompProfile={"type": "RuntimeDefault"})),
                        status=dict(phase="Running", conditions=[dict(type="Ready", status="True")]))
        items = [pod("krino-console"), pod("krino-worker")]
        def check():
            a.check_pods(json.dumps(dict(kind="List", items=items)), True, "b"*64)
        check()
        worker = items[1]["spec"]
        init = worker["initContainers"][0]
        app = worker["containers"][0]
        # The API may return the omitted default success threshold explicitly.
        app["readinessProbe"]["successThreshold"] = 1
        check()
        for target, key, value in [
            (init["resources"]["limits"], "cpu", "8"),
            (init["resources"]["requests"], "memory", "1Mi"),
            (app["resources"]["limits"], "memory", "8Gi"),
            (app["resources"]["requests"], "ephemeral-storage", "1Mi"),
            (app["readinessProbe"], "failureThreshold", 100),
            (app["readinessProbe"], "successThreshold", True),
            (app["readinessProbe"], "initialDelaySeconds", 300),
            (init["securityContext"], "runAsUser", 2000),
            (worker["securityContext"], "runAsUser", 2**32 - 1),
        ]:
            with self.subTest(field=key, value=value):
                before = target.copy()
                target[key] = value
                with self.assertRaises(ValueError):
                    check()
                target.clear()
                target.update(before)
        items[1]["status"]["conditions"].append(dict(type="Ready", status="False"))
        with self.assertRaises(ValueError):
            check()
        items[1]["status"]["conditions"].pop()
        del worker["securityContext"]["runAsUser"]
        a.check_pods(json.dumps(dict(kind="PodList", items=items)), False, "b"*64)
        with self.assertRaises(ValueError):
            check()
        worker["securityContext"]["runAsUser"] = 100001
        c = items[0]["spec"]["containers"][0]
        for key in ("args", "readinessProbe"):
            value = c[key] if key == "args" else c[key]["exec"]["command"]
            value.append("--config=/tmp/foreign")
            with self.assertRaises(ValueError):
                check()
            value.pop()
        c["env"] = [{"name": "UNEXPECTED", "value": "true"}]
        with self.assertRaises(ValueError):
            check()
        del c["env"]
        for obj, name, value in [(c["volumeMounts"][0], "readOnly", False),
                                 (c["resources"]["limits"], "cpu", "0"),
                                 (items[0]["spec"]["securityContext"], "runAsUser", True),
                                 (items[0]["spec"]["volumes"][1]["emptyDir"], "medium", ""),
                                 (items[0]["spec"], "hostPID", True),
                                 (items[1]["spec"]["securityContext"], "runAsUser", 0),
                                 (items[1]["metadata"]["annotations"], "openshift.io/scc", "anyuid"),
                                 (items[0]["spec"]["containers"][0], "image", "mutable")]:
            old = obj.get(name)
            obj[name] = value
            with self.assertRaises(ValueError):
                check()
            obj[name] = old

        spec = items[0]["spec"]
        spec["volumes"][0]["secret"]["secretName"] = "krino-current"
        spec["initContainers"][0]["args"] = ["stage", "current"]
        common = ["--config", "/run/krino/db.json", "--stream=blue", "--policy",
                  "/run/krino/policy.json", "--key", "/run/krino/producer.pem"]
        c["args"] = ["current-console", *common, "--console-config", "/run/krino/console.json"]
        command = ["/krino-platform", "stream-ready", *common]
        c["readinessProbe"]["exec"]["command"] = command
        check()
        command[4] = "--stream=foreign"
        with self.assertRaises(ValueError):
            check()

    def test_handoff_coverage(self):
        guide = (Path(__file__).resolve().parents[1] / "docs/administrator-acceptance.md").read_text()
        handoff = guide.split("## One administrator handoff", 1)[1]
        names = [line.split("|")[1].strip() for line in handoff.splitlines() if line.startswith("| ")]
        self.assertEqual(names[0], "Gate")
        self.assertCountEqual(names[1:], a.GATES)
        for name in a.GATES:
            row = next(s for s in handoff.splitlines() if s.startswith(f"| {name} |"))
            fields = [x.strip() for x in row.split("|") if x.strip()]
            self.assertEqual(len(fields), 7)
            self.assertEqual(fields[-2].split(), a.GATES[name].split())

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
            (root / "trust/linux.pem").chmod(0o600)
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

    def test_separate_security_reviewer(self):
        # Disposable signatures exercise the checker only. No lab result is retained.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lab, trust = root / "lab", root / "trust"
            lab.mkdir(mode=0o700)
            trust.mkdir(mode=0o700)
            rev = "a"*40
            now = datetime.now(timezone.utc)
            def openssl(*args):
                subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=15)
            for key in ("team", "independent"):
                openssl("genpkey", "-algorithm", "Ed25519", "-out", key)
            def sign(gate, key):
                folder = lab / gate
                public = trust / (gate + ".pem")
                openssl("pkey", "-in", key, "-pubout", "-out", public)
                public.chmod(0o600)
                openssl("pkeyutl", "-sign", "-rawin", "-inkey", key,
                        "-in", folder / "record.json", "-out", folder / "record.sig")
            for gate, names in a.GATES.items():
                folder = lab / gate
                folder.mkdir()
                artifacts = {}
                for name in names.split():
                    raw = (gate + name).encode()
                    (folder / (name + ".evidence")).write_bytes(raw)
                    artifacts[name] = a.digest(raw)
                doc = dict(schema="krino.lab-review/v1", gate=gate, revision=rev, artifacts=artifacts,
                           reviewed_at=now.isoformat(), expires_at=(now + timedelta(hours=1)).isoformat())
                (folder / "record.json").write_text(json.dumps(doc))
                sign(gate, "team")
            def check(keys=trust):
                return subprocess.run([sys.executable, "-ISB", a.__file__, "reviews", lab, "--trust", keys,
                                       "--revision", rev], capture_output=True, timeout=30)
            self.assertIn(b"separate security reviewer required", check().stdout)
            sign("security", "independent")
            self.assertEqual(check().returncode, 0)
            self.assertNotEqual(check(root).returncode, 0)
            (trust / "security.pem").chmod(0o620)
            self.assertIn(b'"security": "missing or invalid"', check().stdout)

    def test_ambiguous_inputs(self):
        with self.assertRaises(ValueError):
            a.parse(b'{"ok":false,"ok":true}')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with zipfile.ZipFile(root / "archive", "x") as z:
                z.writestr("../outside", "no")
            with self.assertRaises(ValueError):
                unpack(root / "archive", root)
