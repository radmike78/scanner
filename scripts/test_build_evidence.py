import base64
import copy
import unittest

from build_evidence import PROJECT, check_build, inventory


class BuildEvidence(unittest.TestCase):
    def setUp(self):
        self.toolchain = "go1.27.4"
        self.revision = "1" * 40
        checksum = "h1:" + base64.b64encode(bytes(32)).decode()
        self.sums = {("example.org/module", "v1.0.0", checksum)}
        self.info = {
            "GoVersion": self.toolchain, "Path": PROJECT + "/cmd/krino",
            "Main": {"Path": PROJECT},
            "Settings": [{"Key": k, "Value": v} for k, v in {
                "vcs": "git", "vcs.revision": self.revision, "vcs.modified": "false",
                "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0",
            }.items()],
            "Deps": [{"Path": "example.org/module", "Version": "v1.0.0", "Sum": checksum}],
        }

    def check(self, info):
        return check_build(info, self.revision, self.toolchain, self.sums)

    def test_inventory(self):
        bom = inventory(self.check(self.info), self.revision, "0" * 64)
        self.assertEqual([c["name"] for c in bom["components"]], ["example.org/module", "stdlib"])
        self.assertEqual(bom["metadata"]["component"]["version"], self.revision)

    def test_artifact_scope(self):
        for app, label in [("krino", "CLI"), ("krino-platform", "platform service")]:
            metadata = inventory(self.check(self.info), self.revision, "a"*64, app)["metadata"]
            self.assertEqual(metadata["component"]["name"], app)
            self.assertIn(label, metadata["properties"][0]["value"])

    def test_integrity_has_no_external_modules(self):
        info = dict(self.info, Path=PROJECT + "/cmd/krino-integrity")
        with self.assertRaises(ValueError):
            check_build(info, self.revision, self.toolchain, self.sums, "krino-integrity")
        info["Deps"] = None
        modules = check_build(info, self.revision, self.toolchain, self.sums, "krino-integrity")
        self.assertEqual(set(modules), {"stdlib"})

    def test_untrusted_metadata(self):
        for item in self.info["Settings"]:
            with self.subTest(setting=item["Key"]):
                bad = copy.deepcopy(self.info)
                bad["Settings"].remove(item)
                with self.assertRaises(ValueError):
                    self.check(bad)
        dep = self.info["Deps"][0]
        for mutations in [
            {"GoVersion": "other"}, {"Path": "other"}, {"Deps": []}, {"Deps": [dep, dep]},
            {"Deps": [dict(dep, Version="v0.1.0")]}, {"Deps": [dict(dep, Replace={})]},
            {"Deps": [dict(dep, Sum="h1:AAAA")]},
            {"Settings": self.info["Settings"] + [{"Key": "vcs.modified", "Value": "true"}]},
        ]:
            with self.subTest(mutations=mutations), self.assertRaises(ValueError):
                self.check(dict(self.info, **mutations))
