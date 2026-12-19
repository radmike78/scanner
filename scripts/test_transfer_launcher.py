"""Check isolation policy without creating a Podman network."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "deploy/evaluation/start.py"
spec = importlib.util.spec_from_file_location("evaluation", path)
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)


class TransferIsolation(unittest.TestCase):
    def test_network_boundary(self):
        network = dict(driver="bridge", internal=True, labels={evaluation.LABEL: "v1"}, id="a" * 64)
        with patch.object(evaluation, "pod", return_value=json.dumps([network])) as pod:
            self.assertEqual(evaluation.transfer_network(), network["id"])
            pod.assert_called_once_with("network", "inspect", evaluation.INTERNAL)
        for changes in [dict(internal=False), dict(internal="true"), dict(driver="host"),
                        dict(labels={}), dict(id="host")]:
            with self.subTest(changes=changes), patch.object(
                    evaluation, "pod", return_value=json.dumps([network | changes])):
                with self.assertRaises(RuntimeError):
                    evaluation.transfer_network()
