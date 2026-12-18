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
