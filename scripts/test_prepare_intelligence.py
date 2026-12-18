import json
import unittest
from unittest.mock import patch

import prepare_intelligence as research


class PublicResearchTests(unittest.TestCase):
    @patch.object(research, "get")
    def test_identity_before_network(self, get):
        for value in ["internal/service", "CVE-2021-44228?token=x", "CVE-2021-44228\n"]:
            with self.assertRaises(SystemExit):
                research.prepare([value])
        get.assert_not_called()

    @patch.object(research, "get")
    def test_fallback_and_deduplication(self, get):
        cve = "CVE-2021-44228"
        raw = json.dumps({"cveMetadata": {"state": "PUBLISHED", "cveId": cve}}).encode()
        get.side_effect = [OSError(), raw]
        data = research.prepare([cve, cve])
        self.assertEqual(len(data["entries"]), 1)
        self.assertEqual(get.call_args.args, ("raw.githubusercontent.com",
            "/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json"))
        get.side_effect = [raw]
        with self.assertRaises(SystemExit):
            research.prepare(["CVE-2024-3094"])

    @patch.object(research, "get")
    def test_public_supplement(self, get):
        cve = "CVE-2021-44228"
        ghsa = "GHSA-jfh8-c2jp-5v3q"
        with self.assertRaises(SystemExit):
            research.prepare([cve], github=["CVE-2024-3094"])
        get.assert_not_called()
        gh = {"ghsa_id": ghsa, "cve_id": cve, "type": "reviewed"}
        for item in [dict(gh, ghsa_id="../../credentials"), dict(gh, type="unreviewed"),
                     dict(gh, withdrawn_at="2025-01-01"), dict(gh, cve_id="CVE-2024-3094")]:
            get.return_value = json.dumps([item]).encode()
            with self.assertRaises(SystemExit):
                research.supplement({}, cve, False, True)
        self.assertEqual(get.call_count, 4)
        get.side_effect = [json.dumps([gh]).encode(), json.dumps({"id": ghsa, "aliases": [cve]}).encode()]
        result = {}
        research.supplement(result, cve, False, True)
        self.assertEqual(get.call_args.args, ("api.osv.dev", "/v1/vulns/" + ghsa))
        self.assertEqual(len(result["github_osv"]), 1)

    def test_pending_only(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            digest = research.stage(directory, {"test": True})
            with self.assertRaises(FileExistsError):
                research.stage(directory, {"test": True})
            pending = Path(directory) / (digest + ".pending")
            self.assertEqual(list(Path(directory).iterdir()), [pending])
            self.assertEqual(pending.stat().st_mode & 0o777, 0o600)
