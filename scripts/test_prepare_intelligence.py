import json
import unittest
from unittest.mock import patch

import prepare_intelligence as research


class PublicResearchTests(unittest.TestCase):
    @patch.object(research, "get")
    def test_ubuntu_approved_refresh(self, get):
        import datetime
        import tempfile
        import base64
        cve = "CVE-2024-6387"
        raw = json.dumps({"cveMetadata": {"state": "PUBLISHED", "cveId": cve}}).encode()
        data = json.dumps({"id": "UBUNTU-" + cve, "upstream": [cve]}).encode()
        get.side_effect = [raw, data, raw, data, data, data.replace(b"6387", b"6388")]
        doc = research.prepare([cve], ubuntu=[cve])
        self.assertEqual(base64.b64decode(doc["entries"][0]["ubuntu_osv"]), data)
        with tempfile.TemporaryDirectory() as root:
            pin = research.stage(root, doc)
            now = datetime.datetime.now(datetime.timezone.utc)
            for hour in (0, 2):
                self.assertTrue(research.scheduled(root, pin, [6, 3, 8, 4, 2],
                    clock=lambda: now+datetime.timedelta(hours=hour)))
            self.assertEqual(get.call_count, 5)
            self.assertEqual(get.call_args.args, ("api.osv.dev", "/v1/vulns/UBUNTU-" + cve))
            with self.assertRaises(SystemExit):
                research.ubuntu_record(cve)
            with self.assertRaises(SystemExit):
                research.prepare([cve], ubuntu=["CVE-2024-9999"])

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

    @patch.object(research, "supplement")
    @patch.object(research, "retrieve")
    def test_public_scope_renewal(self, retrieve, supplement):
        import base64
        from pathlib import Path
        import tempfile

        def record(cve, nvd):
            meta = {"cveMetadata": {"state": "PUBLISHED", "cveId": cve}}
            return {"source": "cveawg.mitre.org", "record": base64.b64encode(json.dumps(meta).encode()).decode()}

        a, b = "CVE-2021-44228", "CVE-2024-6387"
        retrieve.side_effect = record
        entries = [dict(record(a, True), github="a", github_osv=["b"], nvd="n"),
                   dict(record(b, False), debian_osv="c")]
        with tempfile.TemporaryDirectory() as root:
            def stage(items):
                return research.stage(root, {"entries": items, "schema": "krino.research/v1"})
            pin = stage(entries)
            document = research.renew(root, pin)
            self.assertEqual(len(document["entries"]), 2)
            self.assertEqual([c.args for c in retrieve.call_args_list], [(a, True), (b, False)])
            self.assertEqual([c.args[1:] for c in supplement.call_args_list], [(a, False, True), (b, True, False)])
            retrieve.reset_mock()
            for invalid in [entries[0], record("tenant/app", False), dict(entries[1], source="elsewhere")]:
                with self.assertRaises(ValueError):
                    research.renew(root, stage([entries[0], invalid]))
            path = Path(root) / (pin + ".pending")
            path.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                research.renew(root, pin)
            retrieve.assert_not_called()

    @patch.object(research, "get")
    def test_due_public_refresh(self, get):
        import datetime as dt
        import tempfile

        cve = "CVE-2024-39689"
        get.return_value = json.dumps({"cveMetadata": {"state": "PUBLISHED", "cveId": cve}}).encode()
        with tempfile.TemporaryDirectory() as root:
            doc = research.prepare([cve])
            pin = research.stage(root, doc)
            get.reset_mock()
            self.assertIsNone(research.renew(root, pin, due_hours=6))
            for hours in [0, 25]:
                with self.assertRaises(ValueError):
                    research.renew(root, pin, due_hours=hours)
            doc["expires"] = (dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=26)).isoformat()
            with self.assertRaises(ValueError):
                research.renew(root, research.stage(root, doc), due_hours=6)
            get.assert_not_called()
            self.assertEqual(len(research.renew(root, pin, due_hours=24)["entries"]), 1)
            get.assert_called_once()

    @patch.object(research.time, "sleep")
    @patch.object(research, "get")
    def test_source_ticks(self, get, sleep):
        import datetime as dt
        import tempfile
        from pathlib import Path
        cve = "CVE-2024-39689"
        def answer(host, path):
            if host == "services.nvd.nist.gov":
                return b'{"vulnerabilities":[]}'
            return json.dumps({"cveMetadata": {"state": "PUBLISHED", "cveId": cve}}).encode()
        get.side_effect = answer
        now = dt.datetime.now(dt.timezone.utc)
        with tempfile.TemporaryDirectory() as root:
            pin = research.stage(root, research.prepare([cve], nvd=True))
            cursor = Path(root) / (pin + ".cursor")
            def tick(hour):
                return research.scheduled(root, pin, [8, 3, 6, 6],
                                          clock=lambda: now + dt.timedelta(hours=hour))
            get.reset_mock()
            first = tick(0)
            self.assertEqual(get.call_count, 2)
            get.reset_mock()
            self.assertIsNone(tick(2))
            get.assert_not_called()
            second = tick(3)
            get.assert_called_once_with("services.nvd.nist.gov", "/rest/json/cves/2.0?cveId=" + cve)
            self.assertNotEqual(second, first)
            self.assertEqual(research.approved(root, second)[0]["expires"], (now + dt.timedelta(hours=24)).isoformat())
            cursor_before = cursor.read_bytes()
            get.side_effect = OSError("feed offline")
            with self.assertRaises(OSError):
                tick(6)
            self.assertEqual(cursor.read_bytes(), cursor_before)
            get.reset_mock()
            for hour in [-1, 2]:
                with self.assertRaises(ValueError):
                    tick(hour)
            (Path(root) / (second + ".pending")).write_bytes(b"{}")
            with self.assertRaises(ValueError):
                tick(8)
            get.assert_not_called()
