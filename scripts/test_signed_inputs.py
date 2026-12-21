"""Real signatures and native media staging with controlled inputs, no network."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import audit_smoke

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"deploy/evaluation"))
import delivery


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sign(root, directory, name):
    key = root/"test-key"
    public = directory/"signer.der"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public], check=True)
    statement = directory/(name+".json")
    subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", statement,
                    "-out", directory/(name+".sig")], check=True)
    return ["--manifest-pin", sha(statement.read_bytes()), "--signer-pin", sha(public.read_bytes())]


class Inputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.media = self.root/"media"
        source = self.root/"source"
        source.mkdir(mode=0o700)
        pin = audit_smoke.stage(source)
        media = self.root/"scanner.tar"
        wheel = "example-1.0-py3-none-any.whl"
        (source/"wheels").mkdir(mode=0o700)
        (source/"wheels"/wheel).write_bytes(b"example")
        review = dict(research="a"*64, expires=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=15)).isoformat(),
                      targets={"example": ["1", "2"]}, kind="pypi", tool="pip", inputs={"manifest": sha(b"data")})
        doc = json.dumps(dict(review=review, files={"manifest": "ZGF0YQ=="}, pins={wheel:sha(b"example")})).encode()
        (source/"job.json").write_bytes(doc)
        (source/"secret").write_bytes(b"never package this")
        for f in source.rglob("*"):
            if f.is_file():
                f.chmod(0o600)
        fp = delivery.scanner_media.stage(source, pin, media)[0]
        opts = [str(self.media), "--recipient", "site", "--audit-pin", pin, "--media-pin", fp,
                "--project-pin", sha(doc)]
        self.revision = "a"*40
        delivery.main(["export", *opts, "--scanner-dir", str(source), "--project-dir", str(source)], self.revision)
        self.opts = opts + sign(self.root, self.media, "inputs")

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_due_scanner_only_renewal(self, storage):
        # Synthetic policy bytes exercise the evaluation-only branch. No
        # database or image is activated, and no scanner result is claimed.
        import copy
        combined = self.combined()
        source = self.root/"source"
        policy = json.loads((source/"policy.json").read_text())
        old = copy.deepcopy(policy)
        now = dt.datetime.now(dt.timezone.utc)
        old["feeds"]["krino"].update(issued=(now-dt.timedelta(hours=2)).isoformat(),
                                     basis="evaluation", sha256="a"*64)
        old["expires"] = (now+dt.timedelta(minutes=8)).isoformat()
        old["feeds"]["krino"]["expires"] = old["expires"]
        policy["feeds"]["krino"]["basis"] = "evaluation"
        self.assertTrue(delivery.renewal_due(old, policy, 1, now))
        self.assertFalse(delivery.renewal_due(old, policy, 1, now-dt.timedelta(hours=2)))
        for field, value in [("issued",old["feeds"]["krino"]["issued"]), ("sha256","a"*64),
                             ("basis","historical"), ("ecosystem","PyPI")]:
            bad = copy.deepcopy(policy)
            bad["feeds"]["krino"][field] = value
            with self.assertRaises(RuntimeError):
                delivery.renewal_due(old, bad, 1, now)
        with self.assertRaises(RuntimeError):
            delivery.renewal_due(old, dict(policy, images=policy["images"][1:]), 1, now)
        prev = self.root/"prior"
        prev.mkdir(mode=0o700)
        data = json.dumps(old).encode()
        (prev/"policy.json").write_bytes(data)
        (prev/"policy.json").chmod(0o600)
        pin, before = sha(data), "b"*64
        new = json.dumps(policy).encode()
        (source/"policy.json").write_bytes(new)
        media = delivery.scanner_media.stage(source, sha(new), self.root/"next.tar")[0]
        dest = self.root/"renewal"
        start = combined.index("--include")
        options = [str(dest), "--recipient","site", "--audit-pin", sha(new), "--media-pin", media,
                   *combined[start:-4]]
        delivery.main(["export", *options, "--scanner-dir", str(source), "--services", str(self.root/"services")],
                      self.revision)
        args = ["renew", *options, *sign(self.root, dest, "inputs"), "--prior-policy", str(prev),
                "--prior-pin", pin, "--prior-manifest", before, "--within-hours", "1"]
        volumes = {"krino-ready-"+before: dict(Driver="local", Labels={"io.krino.delivery":before,
                   "io.krino.instance":"c"*64,"io.krino.recipient":"site","io.krino.revision":self.revision}),
                   "audit-"+before: dict(Driver="local", Labels={"io.krino.policy":pin})}
        def owned(kind, name):
            if kind == "image":
                return self.original[name]
            return volumes.get(name)
        calls = []
        def pod(*args, **kwargs):
            if args[:2] == ("volume", "ls"):
                return "\n".join(volumes)
            calls.append(args[:2])
            if args[:2] == ("volume", "create"):
                labels = dict(args[i+1].split("=",1) for i,v in enumerate(args) if v == "--label")
                volumes[args[-1]] = dict(Driver="local", Labels=labels)
        hooks = (lambda: {"store":{"graphRoot":str(self.root)}}, owned, pod, "audit",
                 "io.krino.local-evaluation=v1", Mock())
        with patch.dict(volumes["krino-ready-"+before]["Labels"], {"io.krino.recipient":"elsewhere"}), \
                self.assertRaisesRegex(RuntimeError, "different site"):
            delivery.main(args, self.revision, *hooks)
        with patch.dict(volumes, {"krino-decision-"+before+"-02":{}}), \
                self.assertRaisesRegex(RuntimeError, "Missing"):
            delivery.main(args, self.revision, *hooks)
        self.assertEqual(calls, [])
        for _ in range(2):
            delivery.main(args, self.revision, *hooks)
        self.assertEqual(calls, [("volume", "create"), ("volume","import"), ("volume","create")])
        hooks[-1].assert_not_called()
        (prev/"policy.json").write_bytes(new)
        with self.assertRaisesRegex(RuntimeError,"Prior policy"):
            delivery.main(args, self.revision, *hooks)


    def combined(self, trial=None):
        source = str(self.root/"source")
        services = self.root/"services"
        self.images = {"krino-eval-"+name: "localhost/krino-eval-"+name+":local"
                       for name in ("db", "processor", "web", "audit")}
        self.original = {tag: {"Labels": {"io.krino.revision": self.revision}, "Id":sha(tag.encode())}
                         for tag in self.images.values()}
        if trial:
            self.images["krino-eval-trial"] = trial
            self.original[trial] = {"Labels":{"io.krino.trial":self.revision}, "Id":trial,
                                     "Config":{"Entrypoint":["/opt/krino/worker"]}}
        def save(*args, timeout):
            Path(args[-2]).write_text(args[-1])
        delivery.kit.export(services, self.images, self.revision, lambda kind, tag: self.original[tag], save)
        sig = sign(self.root, services, "images")
        dest = self.root/"combined"
        base = [str(dest), *self.opts[1:-4], "--include", "scanner", "--kit-pin", sig[1],
                "--kit-signer-pin", sig[3]]
        if trial:
            base.extend(["--trial-id", trial])
        delivery.main(["export", *base, "--scanner-dir", source, "--project-dir", source, "--services",
                       str(services)], self.revision)
        return base + sign(self.root, dest, "inputs")

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_combined_offline_install(self, storage):
        options = self.combined("c"*64)
        self.assertFalse(list(Path(options[0]).rglob("secret")))
        delivery.main(["verify", *options], self.revision)
        objects = {}
        def owned(kind, name):
            return objects.get((kind, name))
        def pod(*args, **kwargs):
            if args[0] == "load":
                tag = Path(args[-1]).read_text()
                objects["image", tag] = self.original[tag]
            elif args[:2] == ("volume", "ls"):
                return "\n".join(name for kind, name in objects if kind == "volume")
            elif args[:2] == ("volume", "create"):
                name = args[-1]
                labels = dict(args[i+1].split("=",1) for i,v in enumerate(args) if v == "--label")
                objects["volume", name] = dict(Driver="local", Labels=labels,
                                                Mountpoint=str(self.root/name/"_data"))
            else:
                self.assertIn(args[:2], [("volume","import"),("unshare","chown"),("unshare","chmod")])
        launch = Mock()
        hooks = (lambda: {"store":{"graphRoot":str(self.root)}}, owned, pod, "audit",
                 "io.krino.local-evaluation=v1", launch)
        delivery.main(["install", *options], self.revision, *hooks)
        launch.assert_not_called()
        pin = options[-3]
        self.assertTrue(owned("volume", "krino-eval-project-"+pin))
        self.assertTrue(owned("volume", "audit-"+pin))
        with self.assertRaisesRegex(RuntimeError, "Existing scanner"):
            delivery.main(["install", *options], self.revision, *hooks)
        delivery.main(["launch", *options, "--run", "scanner"], self.revision, *hooks)
        grant = launch.call_args[0][0]
        self.assertEqual(grant.argv, ["live", "--audit-pin", options[4]])
        self.assertEqual(grant.validate(owned, self.images, self.revision, "audit"),
                         {name: self.original[tag]["Id"] for name,tag in self.images.items()})
        with self.assertRaisesRegex(RuntimeError, "Private live review"):
            delivery.main(["launch", *options, "--run", "project", "--review-build"], self.revision, *hooks)
        delivery.main(["launch", *options, "--run", "scanner", "--retain-originals", "--review-build"],
                      self.revision, *hooks)
        self.assertEqual(launch.call_args[0][0].argv, grant.argv + ["--retain-originals", "--review-build"])
        with self.assertRaisesRegex(RuntimeError, "one approved"):
            delivery.main(["launch", *options, "--run", "project", "--trial-image", "e"*64], self.revision, *hooks)
        delivery.main(["launch", *options, "--run", "project"], self.revision, *hooks)
        self.assertEqual(launch.call_args[0][0].argv, ["demo", "--project-pin", options[8], "--trial-image", "c"*64])
        grant.record_ready(pod, hooks[4])
        with patch("builtins.print") as output:
            delivery.main(["history"], self.revision, *hooks)
        output.assert_any_call("Installed", "inputs", pin)
        self.assertTrue(any(call.args[1:] == ("scanner", pin) for call in output.call_args_list))
        del objects["volume", "krino-ready-"+pin]
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            grant.validate(owned, self.images, self.revision, "audit")

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_combined_fail_closed(self, storage):
        options = self.combined()
        pod = Mock()
        for extra in (["--include", "registry"], ["--kit-signer-pin", "d"*64], ["--run", "scanner"]):
            with self.assertRaises(RuntimeError):
                delivery.main(["install", *options, *extra], self.revision, pod)
        (Path(options[0])/"services"/"krino-eval-web.tar").write_bytes(b"changed")
        with self.assertRaisesRegex(RuntimeError, "archive differs"):
            delivery.main(["install", *options], self.revision, pod)
        pod.assert_not_called()

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_decision_console_scope(self, storage):
        trial = "b"*64
        options = self.combined(trial)
        path = Path(options[0])
        doc = json.loads((path/"inputs.json").read_bytes())
        request = dict(recipient="site", manifest=options[-3], signer=options[-1], revision=self.revision,
                       pins=doc["pins"], kit=doc["services"]["manifest"], kit_signer=doc["services"]["signer"],
                       include="scanner", trial=trial)
        delivery.lifecycle.verify_request(path, request)
        for change in [dict(kit_signer="e"*64), dict(trial=None), dict(include="registry"),
                       dict(pins=dict(doc["pins"], project="f"*64))]:
            with self.assertRaises(RuntimeError):
                delivery.lifecycle.verify_request(path, dict(request, **change))
        (path/"services"/"images.sig").write_bytes(bytes(64))
        with self.assertRaises(RuntimeError):
            delivery.lifecycle.verify_request(path, request)

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_signed_lifecycle(self, storage):
        """Real Ed25519 records on an in-memory representation of local volumes."""
        options = self.combined()
        site = [options[0], "--recipient", "site", *options[-4:]]
        generation = options[-3]
        volumes, containers = {}, {}

        def owned(kind, name):
            if kind == "image":
                return self.original[name]
            return (volumes if kind == "volume" else containers).get(name)

        def pod(*args, **kwargs):
            if args[:2] == ("volume", "ls"):
                return "\n".join(volumes)
            if args[:2] == ("volume", "create"):
                name = args[-1]
                self.assertNotIn(name, volumes)
                labels = dict(args[i+1].split("=",1) for i,v in enumerate(args) if v == "--label")
                volumes[name] = dict(Driver="local", Labels=labels, Mountpoint=str(self.root/name/"_data"))
            else:
                self.assertIn(args[:2], [("volume","import"),("unshare","chown"),("unshare","chmod")])

        launch = Mock()
        hooks = (lambda: {"store":{"graphRoot":str(self.root)}}, owned, pod, "audit",
                 "io.krino.local-evaluation=v1", launch)

        def run(*args):
            return delivery.main(list(args), self.revision, *hooks)

        def prepare(action, name, mutate=None):
            out = self.root/name
            args = [*site, "--operation", action, "--decision-dir", str(out)]
            run("request", *args)
            file = out/"decision.json"
            request = json.loads(file.read_bytes())
            if mutate:
                mutate(request)
                file.write_bytes(delivery.canonical(request))
            sig = sign(self.root, out, "decision")
            return ["apply", *args, "--decision-pin", sig[1], "--decision-signer-pin", sig[3]]

        run("install", *options)
        run("launch", *options, "--run", "project", "--trial-image", "c"*64)
        initial = launch.call_args[0][0]
        initial.validate(owned, self.images, self.revision, "audit")
        with self.assertRaisesRegex(RuntimeError, "Invalid transition"):
            prepare("recover", "early")
        with self.assertRaises(RuntimeError):
            run(*prepare("retire", "other", lambda d: d.update(recipient="different")))

        def expire(d):
            when = dt.datetime.now(dt.timezone.utc)
            d["issued"] = (when-dt.timedelta(hours=1)).isoformat()
            d["expires"] = (when-dt.timedelta(minutes=45)).isoformat()
        with self.assertRaisesRegex(RuntimeError,"expired"):
            run(*prepare("retire", "expired", expire))
        decision = prepare("retire", "retire")
        with self.assertRaisesRegex(RuntimeError,"separate"):
            run(*decision[:-1], options[-1])
        containers["krino-eval-trial"] = dict(present=True)
        with self.assertRaisesRegex(RuntimeError,"Stop"):
            run(*decision)
        containers.clear()
        run(*decision)
        with self.assertRaisesRegex(RuntimeError, "retired"):
            initial.validate(owned, self.images, self.revision, "audit")
        with self.assertRaisesRegex(RuntimeError, "Invalid transition"):
            run(*decision)
        class Expired(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return super().now(tz) + dt.timedelta(days=2)
        with patch.object(dt,"datetime",Expired), self.assertRaisesRegex(RuntimeError, "expired"):
            prepare("recover", "expired-media")
        for volume, key in [("audit-", "media"), ("krino-eval-project-", "project")]:
            with patch.dict(volumes[volume+generation]["Labels"], {"io.krino."+key:"b"*64}), \
                    self.assertRaisesRegex(RuntimeError, "worker volume"):
                prepare("recover", "foreign-media")
        run(*prepare("recover", "recover"))
        initial.validate(owned, self.images, self.revision, "audit")
        # Action is again allowed, but the old approval is no longer eligible.
        with self.assertRaisesRegex(RuntimeError, "out of order"):
            run(*decision)
        self.assertEqual(launch.call_count, 1)
        with patch("builtins.print") as output:
            run("history")
        self.assertCountEqual([p.args[1] for p in output.call_args_list if len(p.args) > 3], ["retire", "recover"])
        with patch.object(dt, "datetime", Expired):
            prepare("retire", "expired-media")
        # A signed generation is unique to one installation.
        root = volumes["krino-ready-"+generation]["Labels"]
        with patch.dict(root, {"io.krino.instance": "0"*64}), self.assertRaises(RuntimeError):
            initial.validate(owned, self.images, self.revision, "audit")
        first = "krino-decision-"+generation+"-01"
        second = first[:-1]+"2"
        with patch.dict(volumes[second]["Labels"], {"io.krino.decision.sig":"AA=="}), self.assertRaises(RuntimeError):
            initial.validate(owned, self.images, self.revision, "audit")
        del volumes[first]
        with self.assertRaisesRegex(RuntimeError, "Missing"):
            initial.validate(owned, self.images, self.revision, "audit")

    def test_transfer(self):
        self.assertFalse(list(self.media.rglob("secret")))
        self.assertFalse((self.media/"scanner"/"job.json").exists())
        self.assertFalse((self.media/"project"/"policy.json").exists())
        delivery.main(["verify", *self.opts], self.revision)
        def owned(kind, name):
            if kind == "volume" and name == "audit":
                return {"Driver":"local"}
        pod = Mock()
        with self.assertRaisesRegex(RuntimeError, "No automatic"):
            delivery.main(["install", *self.opts], self.revision,
                          lambda: {"store":{"graphRoot":str(self.root)}}, owned, pod, "audit", "label")
        pod.assert_not_called()

    def test_rejection(self):
        hooks = Mock()
        for rev, args in (("b"*40, self.opts), (self.revision, [*self.opts, "--recipient", "other"]),
                          (self.revision, [*self.opts, "--media-pin", "0"*64])):
            with self.assertRaises(RuntimeError):
                delivery.main(["install", *args], rev, hooks)
        (self.media/"project"/"wheels"/"example-1.0-py3-none-any.whl").write_bytes(b"other")
        with self.assertRaises(RuntimeError):
            delivery.main(["install", *self.opts], self.revision, hooks)
        (self.media/"inputs.sig").write_bytes(bytes(64))
        with self.assertRaisesRegex(RuntimeError, "signature"):
            delivery.main(["verify", *self.opts], self.revision)
        hooks.assert_not_called()

    @patch("shutil.disk_usage", return_value=Mock(free=10 << 30))
    def test_scanner_cutover(self, storage):
        """Fresh signed fixture generations. No real service or assessment."""
        import cutover
        import start
        combined = self.combined()
        services = combined[combined.index("--include"):-4]
        source = self.root/"source"
        now = dt.datetime.now(dt.timezone.utc)
        volumes = {start.DATA:dict(Driver="local")}
        api = Mock(spec=start)
        for name in ("DATA", "IMAGES", "AUDIT", "INPUT", "RESOURCE", "PROCESSOR", "DB", "TRIAL", "TRANSFER", "WEB"):
            setattr(api, name, getattr(start, name))

        def owned(kind, name):
            if kind == "image":
                return self.original[name]
            if kind == "volume":
                return volumes.get(name)

        def pod(*args, **kwargs):
            if args[:2] == ("volume", "ls"):
                return "\n".join(volumes)
            if args[:2] == ("volume", "create"):
                labels = dict(args[i+1].split("=",1) for i,v in enumerate(args) if v == "--label")
                volumes[args[-1]] = dict(Driver="local", Labels=labels)
            else:
                self.assertEqual(args[:2], ("volume","import"))

        api.owned, api.pod = owned, pod
        api.prerequisites.return_value = {"store":{"graphRoot":str(self.root)}}
        hooks = (api.prerequisites, owned, pod, api.INPUT, api.RESOURCE, Mock())
        # Use the same disposable signer for the two synthetic approvals.
        signer = combined[-1]
        argv = ["scanner","--recipient","site","--signer-pin",signer,"--authorize-fallback",*services[2:]]
        manifests = []
        for idx, prefix in enumerate(("prior-","")):
            path = self.root/("generation-"+str(idx))
            policy = json.loads((source/"policy.json").read_bytes())
            data = ("synthetic database "+str(idx)).encode()
            (source/"npm.zip").write_bytes(data)
            policy["expires"] = (now+dt.timedelta(minutes=15+idx)).isoformat()
            policy["feeds"]["krino"].update(basis="evaluation", sha256=sha(data), expires=policy["expires"],
                                             issued=(now-dt.timedelta(minutes=5-idx)).isoformat())
            raw = json.dumps(policy).encode()
            (source/"policy.json").write_bytes(raw)
            media = delivery.scanner_media.stage(source, sha(raw), self.root/("media-"+str(idx)))[0]
            opts = [str(path), "--recipient","site","--audit-pin",sha(raw),"--media-pin",media,*services]
            delivery.main(["export",*opts,"--scanner-dir",str(source),"--services",str(self.root/"services")],
                          self.revision)
            (path/"signer.der").write_bytes((Path(combined[0])/"signer.der").read_bytes())
            subprocess.run(["openssl","pkeyutl","-sign","-rawin","-inkey",self.root/"test-key",
                            "-in",path/"inputs.json","-out",path/"inputs.sig"],check=True)
            manifest = sha((path/"inputs.json").read_bytes())
            manifests.append(manifest)
            delivery.main(["install",*opts,"--manifest-pin",manifest,"--signer-pin",signer],self.revision,*hooks)
            argv.extend(["--"+prefix+"delivery",str(path),"--"+prefix+"manifest-pin",manifest,
                         "--"+prefix+"audit-pin",sha(raw),"--"+prefix+"media-pin",media])

        args = cutover.parse(argv)
        with patch.object(cutover, "launch", side_effect=[RuntimeError("readiness failure"),None]) as launch:
            self.assertTrue(cutover.scanners(api,args,self.revision))
            self.assertEqual([call.args[5].manifest for call in launch.call_args_list],list(reversed(manifests)))
        events = [name for name in volumes if name.startswith("krino-launch-")]
        self.assertEqual(len(events),1)
        self.assertIn(manifests[0],events[0])
        (args.prior_delivery/"inputs.sig").write_bytes(bytes(64))
        with patch.object(cutover,"launch") as launch, self.assertRaisesRegex(RuntimeError,"signature"):
            cutover.scanners(api,args,self.revision)
        launch.assert_not_called()
