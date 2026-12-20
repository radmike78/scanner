"""Only test-plan issuance for the closed, public CI application."""
from pathlib import Path
import secrets
import sys
import time

from archive import verified
from provider import contract, encode, hashed, read, require, sha


def fixtures(source):
    now = int(time.time())
    jobs = [contract(family, hashed(source/"probe")) for family in ("debian","ubuntu","alpine")]
    jobs.append(contract("alpine", hashed(source/"probe"), True))
    jobs.append(contract("alpine", hashed(source/"probe"), coordinated=hashed(source/"python-plan.json")))
    plan = dict(archive=verified(source), schema="krino.image-lab/v1", tenant="evaluation", owner="lab", nonce=secrets.token_hex(32),
                issued=now, expires=now+2400, jobs=jobs, workers=2,
                thresholds=dict(ready_us=2000000, latency_us=250000, min_requests_s=4, wall_ms=30000))
    plan["runtime_inventory"] = True
    if (source/"console.pem").exists():
        plan["recovery_review"] = True
        plan["console"] = hashed(source/"console.pem", 512)
    (source/"plan.json").write_bytes(encode(plan))


def check(source, root):
    plan = read(source/"plan.json")
    for job in plan["jobs"]:
        entry = root/(plan["nonce"]+"-"+sha(encode(job)))
        row = read(entry/"state.json")
        require(row["state"] == ("quarantined" if job["negative"] else "validation pending"), "wrong result")
        require(row["tests"]["recovery"]["passed"] and row["tests"]["candidate"]["passed"] != job["negative"]
                and row["tests"]["restart"]["passed"] != job["negative"], "unexpected application result")
        if "python-plan.json" in job["inputs"]:
            from pythonlock import TRANSITIVE, VERSIONS
            for name in ("original","candidate","restart","recovery"):
                versions={**TRANSITIVE, **{k:v[int(name in ("candidate","restart"))] for k,v in VERSIONS.items()}}
                require(row["tests"][name]["installed_python"]==versions, "missing signed runtime observation")
        require(row["security"]=="unverified" and not row["production_authorized"], "unexpected authorization")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        fixtures(Path(sys.argv[1]))
    else:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
