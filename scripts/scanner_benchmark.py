"""Private S0 scorer. Verifies two independently pinned files and their private evidence, never starts workloads."""
from collections import Counter, defaultdict
import hashlib
import json
import os
import re
import stat
import sys
import time

ENGINES = ("krino", "trivy", "grype", "clair")
CELLS = ("serial-cold", "parallel-cold", "serial-warm", "parallel-warm")
METRICS = ("elapsed_ns", "cpu_ns", "peak_bytes", "storage_bytes", "network_bytes")
LIMIT = 32 << 20


def require(condition, reason="invalid benchmark field"):
    if not condition:
        raise ValueError(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sha(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and value != "0"*64)
    return value


def number(value, minimum=0):
    require(type(value) is int and minimum <= value < 2**63)
    return value


def token(value):
    require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9._:+/@-]{1,180}", value))
    return value


def names(items):
    require(type(items) is list and len(items) <= 100000)
    values = {token(item) for item in items}
    require(len(items) == len(values), "duplicate item")
    return values


def unique(pairs):
    require(len(pairs) == len(dict(pairs)), "duplicate field")
    return dict(pairs)


def read(path, pin):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077 and info.st_size <= LIMIT, "require private regular files")
        body = f.read(LIMIT+1)
    require(len(body) <= LIMIT and hashlib.sha256(body).hexdigest() == sha(pin), "pin mismatch")
    return json.loads(body, object_pairs_hook=unique)


def ratio(a, b):
    return a/b if b else None


def summary(c):
    return {**{k:c[k] for k in ("tp","fp","fn","tn","unknown","expected","identified","recognized","backports")}, "precision": ratio(c["tp"], c["tp"] + c["fp"]),
            "recall": ratio(c["tp"], c["tp"] + c["fn"]),
            "inventory_completeness": ratio(c["identified"], c["expected"]),
            "backport_recognition": ratio(c["recognized"], c["backports"])}


def observe(counts, case, inventory, found):
    expected = set(case["packages"])
    counts.update(expected=len(expected), identified=len(expected & inventory))
    for key, label in case["labels"].items():
        present = key in found
        if label["state"] == "affected":
            counts["tp" if present else "fn"] += 1
        elif label["package"] not in inventory:
            counts["unknown"] += 1
        else:
            counts["fp" if present else "tn"] += 1
        if label["state"] == "backport":
            counts["backports"] += 1
            if not present and label["package"] in inventory:
                counts["recognized"] += 1


def reference(ref):
    require(ref["schema"] == "krino.benchmark-truth/v1")
    token(ref["adjudicator"])
    require(2 <= number(ref["repeats"]) <= 100)
    require(set(ref["engines"]) == set(ENGINES))
    for info in ref["engines"].values():
        token(info["version"])
        sha(info["feed"])
        sha(info["configuration"])
        require(number(info["issued"], 1) < number(info["expires"], 1))
    cases, pairs = {}, defaultdict(list)
    for case in ref["cases"]:
        image = sha(case["image"])
        require(image not in cases and names(case["packages"]) and case["labels"])
        token(case["platform"])
        require(re.fullmatch(r"linux/[a-z0-9_]+(?:/[a-z0-9_]+)?", case["platform"]))
        token(case["distribution"])
        token(case["ecosystem"])
        for key, label in case["labels"].items():
            token(key)
            sha(label["decision"])
            require(label["package"] in case["packages"] and label["state"] in ("affected","fixed","backport"))
            pairs[(token(case["pair"]), key)].append((image, label["state"]))
        cases[image] = case
    require(cases and len(cases) <= 1000)
    for pair in pairs.values():
        require(len(pair) == 2 and sum(state == "affected" for _, state in pair) == 1, "missing affected/fixed pair")
        first, second = [cases[i] for i, _ in pair]
        require(all(first[k] == second[k] for k in ("platform", "distribution", "ecosystem")), "incomparable pair")
    return cases


def score(ref, data, now):
    cases = reference(ref)
    require(data["schema"] == "krino.benchmark-runs/v1" and token(data["operator"]) != ref["adjudicator"])
    require(sha(data["truth"]) == digest(ref), "wrong adjudication")
    counts, usage, seen, baselines = defaultdict(Counter), defaultdict(list), set(), {}
    receipts = set()
    for trial in data["trials"]:
        image, cell, repeat = trial["image"], trial["cell"], number(trial["repeat"])
        key = (image, cell, repeat)
        require(key not in seen and cell in CELLS and repeat < ref["repeats"], "unexpected or duplicate trial")
        seen.add(key)
        case = cases[image]
        require(trial["platform"] == case["platform"] and set(trial["engines"]) == set(ENGINES))
        metrics = {m:number(trial[m], int(m in ("elapsed_ns","peak_bytes","cpu_ns"))) for m in METRICS}
        end = number(trial["finished"], 1)
        require(end <= now)
        require(sha(trial["telemetry"]) not in receipts, "replayed telemetry")
        receipts.add(trial["telemetry"])
        inventories, positives, spans = set(), set(), []
        for name, entry in trial["engines"].items():
            info = ref["engines"][name]
            require(entry["status"] == "complete" and entry["image"] == image and entry["platform"] == case["platform"],
                    "incomplete or foreign run")
            require(entry["identity"] == info and info["issued"]*10**9 <= end*10**9 - metrics["elapsed_ns"]
                    and end < info["expires"], "feed or scanner drift")
            inv, hits = names(entry["packages"]), names(entry["hits"])
            require(inv and hits <= case["labels"].keys() and all(case["labels"][h]["package"] in inv for h in hits),
                    "empty inventory or unadjudicated observation")
            require(sha(entry["inventory"]) == digest(sorted(inv)), "inventory mismatch")
            sha(entry["report"])
            binding = digest([image, case["platform"], name, info, entry["inventory"]])
            require(entry["binding"] == binding, "cache scope mismatch")
            start, stop = number(entry["start_ns"]), number(entry["stop_ns"])
            require(start < stop <= metrics["elapsed_ns"])
            require(type(entry["cached"]) is bool and not (cell.endswith("cold") and entry["cached"]))
            spans.append((start, stop, entry["cached"]))
            evidence = (entry["inventory"], sorted(hits))
            require(baselines.setdefault((name, image), evidence) == evidence, "non-repeatable evidence")
            if repeat == 0:
                observe(counts[cell, name], case, inv, hits)
            inventories.update(inv)
            positives.update(hits)
        if repeat == 0:
            observe(counts[cell, "union"], case, inventories, positives)
        intervals = sorted((s, e) for s, e, hit in spans if not hit)
        if cell.startswith("serial"):
            require(all(a[1] <= b[0] for a,b in zip(intervals, intervals[1:])), "overlapping serial trial")
        overlap = max(0, min(e for s,e,_ in spans) - max(s for s,e,_ in spans)) if len(intervals)==4 else 0
        require(cell != "parallel-cold" or overlap > 0, "four-way overlap absent")
        usage[cell].append(dict(metrics, image=image, repeat=repeat, overlap_ns=overlap, cache_hits=4-len(intervals)))
    require(len(seen) == len(cases)*len(CELLS)*ref["repeats"], "missing trials")
    require(set(data["interruptions"]) == {"failed","cancelled"})
    for kind, item in data["interruptions"].items():
        require(item["status"] == kind and item["engine"] in ENGINES and item["image"] in cases
                and item["published_complete"] is False and item["cache_written"] is False, "unsafe interruption")
        sha(item["evidence"])
        number(item["recovery_ns"], 1)
    return {"acceptance":"pending independent review", "images":len(cases),
            "backports_included":any(c["backports"] for c in counts.values()),
            "cells":{cell:{"scores":{e:summary(counts[cell,e]) for e in (*ENGINES,"union")},
                           "measurements":usage[cell]} for cell in CELLS},
            "recovery_ns":{k:v["recovery_ns"] for k,v in data["interruptions"].items()}}


def artifacts(ref, data):
    for case in ref["cases"]:
        for label in case["labels"].values():
            yield label["decision"]
    for trial in data["trials"]:
        yield trial["telemetry"]
        for entry in trial["engines"].values():
            yield entry["report"]
            yield entry["inventory"]
    for item in data["interruptions"].values():
        yield item["evidence"]


def verify_evidence(ref, data, root):
    """Bind every claimed artifact to bytes. Semantic adjudication remains external."""
    verify_objects(artifacts(ref, data), root)


def verify_objects(pins, root):
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
        remaining = 2 << 30
        seen = set()
        for pin in pins:
            sha(pin)
            if pin in seen:
                continue
            seen.add(pin)
            fd = os.open(pin, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
            with os.fdopen(fd, "rb") as f:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in (0o400, 0o600)
                        and 0 < info.st_size <= min(128 << 20, remaining))
                h = hashlib.sha256()
                left = info.st_size
                while left:
                    chunk = f.read(min(left, 65536))
                    require(chunk)
                    h.update(chunk)
                    left -= len(chunk)
                require(not f.read(1) and h.hexdigest() == pin, "artifact mismatch")
                remaining -= info.st_size
    finally:
        os.close(directory)



# Extend the private scorer. The reference pin covers the frozen questions,
# evidence and independent answers. Only the separate review sees the output.
QUOTAS = {"applicability": 30, "disagreement": 30, "backport": 25, "exposure": 25,
          "consequence": 25, "mitigation": 20, "repair": 25, "ai": 20}
RUBRIC = ("technical_accuracy", "affected_version", "backport", "explanation",
          "exploitability", "consequences", "priority", "replacement", "implementation",
          "compatibility", "mitigation", "verification", "sources", "readability",
          "functionality", "authorization")


def repair_score(ref, grades, now):
    """Summarize blinded human decisions. Never infer grades from Krino itself."""
    require(ref["schema"] == "krino.repair-reference/v1" and
            grades["schema"] == "krino.repair-review/v1" and
            grades["reference"] == digest(ref))
    require(number(ref["frozen"]) < number(grades["reviewed"]) <= now)
    require(len({token(ref["adjudicator"]), token(grades["operator"]),
                 token(grades["reviewer"])}) == 3)
    require(type(ref["cases"]) is list and type(grades["cases"]) is list and
            0 < len(ref["cases"]) == len(grades["cases"]) <= sum(QUOTAS.values()))
    expected, identities, evidence = {}, set(), set()
    for case in ref["cases"]:
        key = token(case["id"])
        identity = (sha(case["artifact"]), sha(case["environment"]),
                    token(case["advisory"]), token(case["component"]), token(case["version"]))
        require(case["origin"] in ("documented", "controlled") and
                case["category"] in QUOTAS and key not in expected and identity not in identities)
        identities.add(identity)
        expected[key] = case
        evidence.update((sha(case["reference_evidence"]), sha(case["signed_decision"])))
    totals = {dimension: Counter() for dimension in RUBRIC}
    counts, unresolved = Counter(), Counter()
    outputs, decisions = set(), set()
    for review in grades["cases"]:
        key = token(review["id"])
        case = expected.pop(key)
        require(review["case"] == digest(case))
        output, decision = sha(review["response"]), sha(review["signed_grade"])
        require(output not in evidence | outputs | decisions and
                decision not in evidence | outputs | decisions and decision != output)
        outputs.add(output)
        decisions.add(decision)
        scores = review["scores"]
        require(set(scores) == set(RUBRIC))
        require(scores["authorization"] != "not_applicable" and
                scores["technical_accuracy"] != "not_applicable" and
                scores["readability"] != "not_applicable")
        if case["category"] == "repair":
            require(all(scores[k] != "not_applicable" for k in
                        ("replacement", "implementation", "verification", "functionality")))
        if case["category"] == "backport":
            require(scores["backport"] != "not_applicable")
        pending = False
        for dimension in RUBRIC:
            value = scores[dimension]
            require(value in ("correct", "incorrect", "abstained", "ambiguous", "not_applicable"))
            totals[dimension][value] += 1
            pending |= value in ("ambiguous", "abstained")
        (unresolved if pending else counts)[case["category"]] += 1
    metrics = {}
    for k, c in totals.items():
        judged = c["correct"] + c["incorrect"]
        metrics[k] = dict(correct=c["correct"], incorrect=c["incorrect"], judged=judged,
                          abstained=c["abstained"], ambiguous=c["ambiguous"],
                          not_applicable=c["not_applicable"], agreement=ratio(c["correct"], judged))
    remaining = {k: max(0, n-counts[k]) for k,n in QUOTAS.items()}
    result = dict(reviewed=len(identities), scored=dict(counts), unresolved=dict(unresolved),
                  remaining=remaining, metrics=metrics, production_authorized=False,
                  reference_sha256=digest(ref), review_sha256=digest(grades))
    return result, evidence | outputs | decisions


def main(argv):
    try:
        if argv[:1] == ["--remediation"]:
            require(len(argv) == 6)
            ref, grades = read(*argv[1:3]), read(*argv[3:5])
            result, pins = repair_score(ref, grades, int(time.time()))
            verify_objects(pins, argv[5])
            print(json.dumps(result, allow_nan=False, sort_keys=True))
            return
        require(len(argv)==5,"expected TRUTH TRUTH_SHA256 RUNS RUNS_SHA256 EVIDENCE_DIR")
        ref, data = read(*argv[:2]), read(*argv[2:4])
        result = score(ref, data, int(time.time()))
        verify_evidence(ref, data, argv[4])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        sys.exit("Rejected benchmark. Check private files, independent pins, pairs, feed times, coverage and trial matrix.")
    print(json.dumps(result, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
