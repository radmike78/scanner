"""Inert scorer contract tests. No scanner execution or accuracy claims."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import scanner_benchmark as b


def fixture():
    ids = [b.digest(i) for i in range(3)]
    engines = {name:dict(version="example", issued=1, expires=100, feed=b.digest(name),
                         configuration=b.digest(["settings",name])) for name in b.ENGINES}
    truth = dict(schema="krino.benchmark-truth/v1", adjudicator="reviewer", repeats=2, engines=engines, cases=[])
    runs = dict(schema="krino.benchmark-runs/v1", operator="operator", trials=[], interruptions={})
    for i, state in enumerate(("affected","backport")):
        image = ids[i]
        case = dict(image=image, pair="p1", platform="linux/amd64", distribution="fixture",
                    ecosystem="test", packages=["lib","base"],
                    labels={"case-1":dict(package="lib", state=state, decision=b.digest(state))})
        truth["cases"].append(case)
        for cell in b.CELLS:
            for repeat in range(2):
                t = dict(image=image, platform=case["platform"], cell=cell, repeat=repeat, finished=50,
                         telemetry=b.digest([image,cell,repeat]), engines={}, **dict.fromkeys(b.METRICS,100))
                for j,(name,identity) in enumerate(engines.items()):
                    start = 10*j if cell.startswith("serial") else j
                    packages = ["base"] if name=="clair" else case["packages"]
                    inv = b.digest(sorted(packages))
                    t["engines"][name] = dict(identity=identity, status="complete", image=image,
                        platform=t["platform"], start_ns=start, stop_ns=start+10, cached=cell.endswith("warm"),
                        packages=packages, inventory=inv, report=b.digest([name,image]),
                        hits=["case-1"] if name=="grype" or (i==0 and name=="krino") else [],
                        binding=b.digest([image,t["platform"],name,identity,inv]))
                runs["trials"].append(t)
    runs["truth"]=b.digest(truth)
    for kind in ("failed","cancelled"):
        runs["interruptions"][kind]=dict(status=kind, engine="trivy", image=ids[0], cache_written=False,
            published_complete=False, recovery_ns=10, evidence=b.digest(kind))
    return truth,runs


class Benchmark(unittest.TestCase):
    def test_private_evidence(self):
        ref, data = fixture()
        with tempfile.TemporaryDirectory() as d:
            def save(value):
                path = Path(d, b.digest(value))
                path.write_bytes(json.dumps(value, separators=(",", ":")).encode())
                path.chmod(0o600)
                return path
            for case in ref["cases"]:
                save(case["labels"]["case-1"]["state"])
            for kind in data["interruptions"]:
                save(kind)
            for trial in data["trials"]:
                save([trial["image"], trial["cell"], trial["repeat"]])
                for name, entry in trial["engines"].items():
                    save(sorted(entry["packages"]))
                    report = save([name, trial["image"]])
            b.verify_evidence(ref, data, d)
            report.chmod(0o644)
            with self.assertRaises(ValueError):
                b.verify_evidence(ref, data, d)
            report.chmod(0o600)
            report.write_bytes(b"substitution")
            with self.assertRaises(ValueError):
                b.verify_evidence(ref, data, d)
            report.unlink()
            report.symlink_to(Path(d, b.digest("failed")))
            with self.assertRaises(OSError):
                b.verify_evidence(ref, data, d)

    def test_metrics(self):
        ref, data = fixture()
        r = b.score(ref,data,51)
        cell = r["cells"]["parallel-cold"]
        self.assertEqual(cell["measurements"][0]["overlap_ns"],7)
        self.assertEqual(r["cells"]["serial-warm"]["measurements"][0]["cache_hits"],4)
        scores = cell["scores"]
        self.assertEqual(scores["union"]["precision"],.5)
        self.assertEqual(scores["grype"]["fp"],1)
        self.assertEqual(scores["trivy"]["fn"],1)
        self.assertIsNone(scores["trivy"]["precision"])
        self.assertEqual(scores["clair"]["inventory_completeness"],.5)
        self.assertEqual(scores["clair"]["unknown"],1)
        self.assertEqual(scores["clair"]["backport_recognition"],0)
        self.assertEqual(scores["krino"]["recall"],1)
        self.assertEqual(scores["krino"]["backport_recognition"],1)

    def test_reject_inconsistent_evidence(self):
        for mutate in (
            lambda d,t,e:e.update(status="cancelled"), lambda d,t,e:e.update(image=b.digest("other")),
            lambda d,t,e:e.update(platform="linux/arm64"),lambda d,t,e:e.update(packages=["other"]),
            lambda d,t,e:e.update(binding=b.digest("replay")), lambda d,t,e:e.update(hits=["unknown"]),
            lambda d,t,e:t.update(finished=100), lambda d,t,e:t.update(cpu_ns=True),
            lambda d,t,e:d["trials"].pop(), lambda d,t,e:d["trials"].append(t),
            lambda d,t,e:d.update(operator="reviewer"),lambda d,t,e:d.update(truth=b.digest("wrong")),
            lambda d,t,e:d["interruptions"]["cancelled"].update(cache_written=True),
            lambda d,t,e:e.update(start_ns=0,stop_ns=20),
            lambda d,t,e:d["trials"][2]["engines"]["clair"].update(start_ns=50,stop_ns=60),
            lambda d,t,e:d["trials"][1].update(telemetry=t["telemetry"]),
            lambda d,t,e:e.update(cached=True),lambda d,t,e:e.update(hits=[])):
            ref, data = fixture()
            trial = data["trials"][0]
            mutate(data,trial,trial["engines"]["krino"])
            with self.assertRaises(ValueError):
                b.score(ref,data,110)

    def test_pins_privacy_and_duplicates(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"input"
            path.write_bytes(b'{"a":1}')
            path.chmod(0o600)
            pin=hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(b.read(path,pin),{"a":1})
            with self.assertRaises(ValueError):
                b.read(path,b.digest("bad"))
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                b.read(path,pin)
            path.chmod(0o600)
            path.write_bytes(b'{"a":1,"a":2}')
            with self.assertRaises(ValueError):
                b.read(path,hashlib.sha256(path.read_bytes()).hexdigest())


class RepairReview(unittest.TestCase):
    def sample(self):
        case = dict(id="case-1", origin="controlled", category="repair",
                    artifact=b.digest("image"), environment=b.digest("scope"),
                    advisory="DEMO-1", component="test", version="1",
                    reference_evidence=b.digest("decision basis"), signed_decision=b.digest("decision"))
        ref = dict(schema="krino.repair-reference/v1", frozen=10, adjudicator="authority", cases=[case])
        row = dict(id="case-1", case=b.digest(case), response=b.digest("report"), signed_grade=b.digest("grade"),
                   scores=dict.fromkeys(b.RUBRIC, "correct"))
        grades = dict(schema="krino.repair-review/v1", reference=b.digest(ref), reviewed=20,
                      operator="operator", reviewer="reviewer", cases=[row])
        return ref, grades

    def test_repair_denominators(self):
        ref, grades = self.sample()
        row = grades["cases"][0]
        row["scores"]["implementation"] = "incorrect"
        result, pins = b.repair_score(ref, grades, 30)
        self.assertEqual(len(pins), 4)
        self.assertEqual(result["remaining"]["repair"], 24)
        self.assertEqual(result["metrics"]["implementation"]["agreement"], 0)
        self.assertFalse(result["production_authorized"])
        row["scores"]["replacement"] = "abstained"
        result, _ = b.repair_score(ref, grades, 30)
        self.assertEqual(result["remaining"]["repair"], 25)
        self.assertIsNone(result["metrics"]["replacement"]["agreement"])

    def test_invalid_repair_review(self):
        for field, value in (("reviewer", "operator"), ("reviewed", 9),
                             ("reference", b.digest("swapped"))):
            ref, grades = self.sample()
            grades[field] = value
            with self.assertRaises(ValueError):
                b.repair_score(ref, grades, 30)
        ref, grades = self.sample()
        row = grades["cases"][0]
        row["response"] = ref["cases"][0]["signed_decision"]
        with self.assertRaises(ValueError):
            b.repair_score(ref, grades, 30)
        ref, grades = self.sample()
        row = grades["cases"][0]
        row["scores"]["implementation"] = "not_applicable"
        with self.assertRaises(ValueError):
            b.repair_score(ref, grades, 30)
        ref, grades = self.sample()
        ref["cases"].append(dict(ref["cases"][0], id="duplicate"))
        grades["cases"] *= 2
        grades["reference"] = b.digest(ref)
        with self.assertRaises(ValueError):
            b.repair_score(ref, grades, 30)


class ReviewIntake(unittest.TestCase):
    def test_first_blind_batch(self):
        import csv
        from collections import Counter
        docs=Path(__file__).resolve().parents[1]/"docs"
        with (docs/"qualification-intake.csv").open() as f:
            rows=list(csv.DictReader(f))
        self.assertEqual([r["id"] for r in rows],[f"q{i:02d}" for i in range(1,21)])
        with (docs/"qualification-oracles.csv").open() as f:
            checks=list(csv.DictReader(f))
        self.assertEqual([r["id"] for r in rows],[r["id"] for r in checks])
        self.assertTrue(all(None not in r and all(r.values()) for r in checks))
        guide=(docs/"qualification-review.md").read_text()
        for key,count in Counter(r["category"] for r in rows).items():
            self.assertLessEqual(count,b.QUOTAS[key])
        for row in rows:
            self.assertEqual(set(row),{"id","category","review_question","required_independent_comparator"})
            self.assertTrue(all(row.values()))
            self.assertEqual(guide.count("| "+row["id"]+" |"),1)
