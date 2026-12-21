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

    def test_project_volume(self):
        spec=importlib.util.spec_from_file_location("launcher",ROOT/"deploy/evaluation/start.py")
        launch=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launch)
        pin="a"*64
        volume={"Driver":"local","Labels":{"io.krino.project":pin}}
        self.assertEqual(launch.project_mount(None),[])
        with patch.object(launch,"owned",return_value=volume):
            args=launch.project_mount(pin)
            self.assertIn("KRINO_PROJECT_PIN="+pin,args)
            self.assertIn("krino-eval-project:/opt/krino/approved-project:ro,Z,nocopy,nodev,nosuid,noexec",args)
        for other in (None,{},dict(volume,Options={"type":"bind"}),dict(volume,Labels={}),dict(volume,Driver="remote")):
            with patch.object(launch,"owned",return_value=other),self.assertRaises(RuntimeError):
                launch.project_mount(pin)
        output=dict(volume,Labels={"io.krino.build":pin})
        with patch.object(launch,"owned",return_value=output):
            self.assertIn("KRINO_BUILD_PIN="+pin,launch.candidate_mount(pin))
            self.assertIn("krino-eval-candidates-"+pin+":/opt/krino/candidates:rw,Z,nocopy,nodev,nosuid,noexec",
                          launch.candidate_mount(pin,combined=True))
        for rejected in [volume,dict(output,Options={"device":"/"}),dict(output,Driver="remote")]:
            with patch.object(launch,"owned",return_value=rejected),self.assertRaises(RuntimeError):
                launch.candidate_mount(pin)
        result=subprocess.run([ROOT/"quickstart.sh","demo","--build-pin",pin],capture_output=True,timeout=10)
        self.assertIn(b"with --project-pin",result.stderr)
        result=subprocess.run([ROOT/"quickstart.sh","demo","--project-pin",pin],capture_output=True,timeout=10)
        self.assertIn(b"with --trial-image",result.stderr)

    def test_reject_foreign(self):
        with self.assertRaises(ValueError):
            verify(b'{"payload":"","payload":""}',"x")
        for mode,pin in (("live","a"*64),("demo","stable"),("start","a"*64)):
            p=subprocess.run([ROOT/"quickstart.sh",mode,"--trial-image",pin],capture_output=True,timeout=10)
            self.assertIn(b"with demo only",p.stderr)
