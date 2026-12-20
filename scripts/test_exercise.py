import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from verify_exercise import verify

ROOT = Path(__file__).resolve().parents[1]


class TrialLauncher(unittest.TestCase):
    def test_pinned(self):
        spec=importlib.util.spec_from_file_location("launcher",ROOT/"deploy/evaluation/start.py")
        launch=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launch)
        pin, rev="c"*64, "f"*40
        image={"Id": pin,"Labels":{"io.krino.trial":rev},"Config":{"Entrypoint":["/opt/krino/worker"]}}
        with patch.object(launch,"owned",return_value=image):
            self.assertEqual(launch.trial_image(pin,rev),pin)
            for wrong in ({"Id":"d"*64},{"Labels":{}},{"Config":{"Volumes":{"/unsafe":{}}}},
                          {"Config":{"Entrypoint":["/bin/sh"]}}):
                with patch.object(launch,"owned",return_value={**image,**wrong}),self.assertRaises(RuntimeError):
                    launch.trial_image(pin,rev)

    def test_reject_foreign(self):
        with self.assertRaises(ValueError):
            verify(b'{"payload":"","payload":""}',"x")
        for mode,pin in (("live","a"*64),("demo","stable"),("start","a"*64)):
            p=subprocess.run([ROOT/"quickstart.sh",mode,"--trial-image",pin],capture_output=True,timeout=10)
            self.assertIn(b"with demo only",p.stderr)
