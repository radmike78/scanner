"""Offline maintenance account only. Publish exact version paths, never a live mutable reader alias."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import sys
import resource

from feed_lock import decode, LIMITS, require, verify
from offline_feeds import check_dir, check_signature, read_file
from review_grype import inspect

DB_LIMIT = 2 << 30
DB_CEILING = 4 << 30
READER = "322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b"
EMPTY = "0"*64


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(value):
    require(re.fullmatch("[0-9a-f]{64}", value) and value != EMPTY)
    return value


def durable(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def record(path, data, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), 0o400)
        os.fsync(f.fileno())
    try:
        if replace:
            temp.replace(path)
        else:
            os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    durable(path.parent)


def storage(policy):
    # Optional settings in the independent trust directory. A decision on
    # incoming media cannot grant a larger quota or approve a new schema.
    if "storage" not in policy:
        return LIMITS["grype"], DB_LIMIT, None
    limits = policy["storage"]
    require(set(limits)=={"archive_bytes","database_bytes","schemas"})
    archive, database, schemas = (limits[k] for k in ("archive_bytes","database_bytes","schemas"))
    require(type(archive) is int and 0 < archive <= 320_000_000 and
            type(database) is int and 512 <= database <= DB_CEILING and
            isinstance(schemas,dict) and all(pin(k) and pin(v) for k,v in schemas.items()))
    return archive, database, schemas


def schema(path, doc, limits):
    if limits[2] is None:
        return None
    expected = pin(limits[2].get(doc["database"],""))
    child = Path(__file__).resolve().with_name("grype_schema.py")
    actual = subprocess.check_output([sys.executable,"-IB",child,path],
                                     timeout=15,stderr=subprocess.DEVNULL).decode().strip()
    require(actual == expected)
    return expected


def capacity(root, limits, reserve):
    statfs = os.statvfs(root)
    versions = [p.name for p in root.iterdir() if re.fullmatch("[0-9a-f]{64}",p.name)]
    return dict(archive_limit=limits[0],database_limit=limits[1],reserve=reserve,
                available_bytes=statfs.f_bavail*statfs.f_frsize,
                next_slot_bytes=reserve+limits[0]+limits[1],slots=len(versions),
                maximum_slots=3,free_inodes=statfs.f_favail)


def prune_revoked(root, prior, policy, target):
    # Explicit single-version retirement after administrative lease drain.
    # Neither active nor last known rollback bytes are eligible.
    pin(target)
    require(prior and target in policy["revoked"] and target!=prior["database"])
    if prior["previous"]!=EMPTY:
        entry = decode(read_file(root/(prior["previous"]+".json"),8192))["decision"]
        require(sha(encode(entry))==prior["previous"] and target!=entry["database"])
    path = root/target
    for parent, child in ((path,"6"),(path/"6","vulnerability.db")):
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and
                stat.S_IMODE(st.st_mode)==0o500 and [p.name for p in parent.iterdir()]==[child])
    db = path/"6/vulnerability.db"
    verify(db,target,DB_CEILING)
    with db.open("rb") as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        (path/"6").chmod(0o700)
        try:
            db.unlink()
        finally:
            (path/"6").chmod(0o500)
        path.chmod(0o700)
        (path/"6").rmdir()
        path.rmdir()
        durable(root)
    return dict(retired=target,active=prior["database"])


def verified(packet, trust, scope):
    require(set(packet)=={"decision","feed","review"})
    doc = packet["decision"]
    raw = encode(doc)
    require(len(raw)<=4096)
    keys = []
    for name in ("feed", "review"):
        key = trust/(name+".pem")
        check_signature(raw, bytes.fromhex(packet[name]), key)
        keys.append(subprocess.run(["openssl","pkey","-pubin","-in",key,"-outform","DER"],
                                   capture_output=True,timeout=10,check=True).stdout)
    require(keys[0]!=keys[1])
    require(set(doc)==set("schema scope action sequence previous archive database bytes issued expires reader compatibility high_water".split()))
    require(doc["schema"]=="krino.grype-store/v1" and doc["scope"]==scope and
            doc["action"] in ("activate","rollback") and doc["reader"]==READER)
    for field in ("archive","database","compatibility"):
        pin(doc[field])
    require(re.fullmatch("[a-f0-9]{64}",doc["previous"]))
    require(all(type(doc[k]) is int and 0<doc[k]<2**63 for k in ("sequence","bytes","issued","expires","high_water")))
    require(doc["bytes"]<=DB_CEILING and doc["issued"]<=doc["high_water"] and
            0<doc["expires"]-doc["issued"]<=86400)
    return doc


def fresh(doc, policy):
    # Storage/security administration pins a separately accepted compatibility
    # review for this reader and database. Two valid feed signatures alone
    # cannot widen the storage policy or turn regression data into live data.
    require(doc["bytes"] <= storage(policy)[1])
    require(policy["accepted"].get(doc["database"])==doc["compatibility"])
    require(doc["sequence"]>=policy["floor"] and doc["database"] not in policy["revoked"]
            and doc["issued"]<=time.time()<doc["expires"])


def database(root, doc):
    return root/doc["database"]/"6"/"vulnerability.db"


def checked(root, doc, limits):
    path = database(root, doc)
    for directory in (path.parent.parent,path.parent):
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode)==0o500 and st.st_uid==os.getuid())
    verify(path, doc["database"], limits[1], doc["bytes"])
    schema(path,doc,limits)
    require({p.name for p in path.parent.iterdir()}=={"vulnerability.db"})
    return path


def stage(root, media, doc, reserve, limits):
    # Hard budget independent of both available disk space and the offline review ceiling.
    limit = limits[0]
    target = database(root,doc).parent.parent
    if os.path.lexists(target):
        return checked(root, doc, limits)
    require(sum(bool(re.fullmatch("[0-9a-f]{64}",p.name)) for p in root.iterdir())<3)
    require(os.statvfs(root).f_favail>16 and
            os.statvfs(root).f_bavail*os.statvfs(root).f_frsize >= reserve + limit + doc["bytes"])
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        scratch = Path(scratch)
        archive = scratch/"approved"
        src = media/(doc["archive"]+".tar.zst")
        fd = os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f, archive.open("xb") as out:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and 0<info.st_size<=limit)
            while block:=f.read(1<<20):
                require(out.tell()+len(block)<=info.st_size)
                out.write(block)
            os.fchmod(out.fileno(),0o400)
        verify(archive,doc["archive"],limit,info.st_size)
        folder = scratch/"snapshot"/"6"
        folder.mkdir(parents=True,mode=0o700)
        db = folder/"vulnerability.db"
        with archive.open("rb") as src, db.open("xb") as out, subprocess.Popen(
                ["timeout","-k","5","90","zstd","-dc","--memory=128MB"],
                stdin=src, stdout=subprocess.PIPE) as proc:
            try:
                _,size,digest=inspect(proc.stdout,doc["bytes"]+65536,out)
                require(proc.wait(timeout=5)==0 and digest==doc["database"] and size==doc["bytes"])
            finally:
                if proc.poll() is None:
                    proc.terminate()
            out.flush()
            os.fchmod(out.fileno(),0o400)
            os.fsync(out.fileno())
        verify(db,doc["database"],limits[1],doc["bytes"])
        schema(db,doc,limits)
        folder.chmod(0o500)
        durable(folder)
        durable(folder.parent)
        folder.parent.rename(target)
        target.chmod(0o500)
        durable(target)
        durable(root)
    return checked(root,doc,limits)


def maintain(root, trust, media=None, *, prune=None, status=False):
    require(sum([media is not None,prune is not None,status])<=1)
    check_dir(root)
    check_dir(trust)
    with contextlib.ExitStack() as stack:
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        stack.callback(os.close,fd)
        fcntl.flock(fd,fcntl.LOCK_EX if media or prune else fcntl.LOCK_SH)
        policy=decode(read_file(trust/"policy.json",8192))
        require(set(policy)-{"storage"}=={"scope","floor","revoked","reserve","accepted"} and
                re.fullmatch("[a-z][a-z0-9-]{0,47}",policy["scope"]) and type(policy["floor"]) is int and
                policy["floor"]>=1 and type(policy["reserve"]) is int and policy["reserve"]>=64<<20
                and isinstance(policy["accepted"],dict)
                and all(pin(k) and pin(v) for k,v in policy["accepted"].items())
                and isinstance(policy["revoked"],list) and all(pin(x) for x in policy["revoked"]))
        limits=storage(policy)
        if status:
            return capacity(root,limits,policy["reserve"])
        scope=policy["scope"]
        head=root/"active.json"
        prior=None
        if os.path.lexists(head):
            previous=read_file(head,8192)
            prior=verified(decode(previous),trust,scope)
            require(read_file(root/(sha(encode(prior))+".json"),8192)==previous)
        if prune is not None:
            return prune_revoked(root,prior,policy,prune)
        if media is None:
            require(prior)
            doc=prior
            fresh(doc,policy)
            path=checked(root,doc,limits)
        else:
            packet=decode(read_file(media/"decision.json",8192))
            doc=verified(packet,trust,scope)
            fresh(doc,policy)
            require(doc["sequence"]==(prior["sequence"]+1 if prior else 1)
                    and doc["previous"]==(sha(encode(prior)) if prior else EMPTY))
            high=prior["high_water"] if prior else 0
            if doc["action"]=="activate":
                require(doc["issued"]>high and doc["high_water"]==doc["issued"])
                path=stage(root,media,doc,policy["reserve"],limits)
            else:
                require(prior and doc["high_water"]==high and prior["previous"]!=EMPTY)
                old=verified(decode(read_file(root/(prior["previous"]+".json"),8192)),trust,scope)
                require(sha(encode(old))==prior["previous"] and old["issued"]<prior["issued"]
                        and all(doc[k]==old[k] for k in ("database","archive","bytes","issued","expires","compatibility")))
                path=checked(root,doc,limits)
            entry=root/(sha(encode(doc))+".json")
            if not os.path.lexists(entry):
                record(entry,encode(packet))
            require(read_file(entry,8192)==encode(packet))
            fresh(doc,policy)
            record(head,encode(packet),replace=True)
        fresh(doc,policy)
        result=dict(decision=sha(encode(doc)),scope=scope,sequence=doc["sequence"],issued=doc["issued"],expires=doc["expires"],
                    worker_volume=str(path.parent.parent),evidence_file=str(path),database=doc["database"])
        if limits[2] is not None:
            result["grype_snapshot"]={k:doc[k] for k in ("scope","compatibility","reader","database","bytes","issued","expires")}
            result["grype_snapshot"].update(decision=result["decision"],schema_sha256=limits[2][doc["database"]])
        return result


def compare_policies(result, worker, coverage):
    """Preflight only. Readers still authenticate their own policy bytes."""
    from datetime import datetime, timezone

    def matches(value, stamp):
        dt = datetime.fromisoformat(value)
        return dt.tzinfo is not None and dt == datetime.fromtimestamp(stamp, timezone.utc)

    grant = result["grype_snapshot"]
    feed = worker["feeds"]["grype"]
    require(worker["tenant"] == grant["scope"] and
            feed["sha256"] == grant["database"] and feed["grype_snapshot"] == grant and
            matches(feed["issued"], grant["issued"]) and matches(feed["expires"], grant["expires"]))
    require(coverage["schema"]=="krino.coverage/v2" and coverage["assets"])
    for asset in coverage["assets"]:
        engine, = [row for row in asset["engines"] if row["engine"]=="grype"]
        image = engine["image"]
        require(engine["version"] == "0.122.1" and image["grype_snapshot"] == grant and
                image["database_sha256"] == grant["database"] and
                matches(image["database_issued_at"], grant["issued"]) and
                matches(image["database_expires_at"], grant["expires"]))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("trust",type=Path)
    parser.add_argument("--media",type=Path,help="Apply one externally signed decision. Omit for a checked read.")
    parser.add_argument("--capacity",action="store_true",help="Inspect quotas without changing the active version")
    parser.add_argument("--prune-revoked",metavar="SHA256",help="After lease drain remove one explicitly revoked inactive version")
    parser.add_argument("--compare-policies",nargs=2,type=Path,metavar=("WORKER","COVERAGE"),
                        help="Check the current storage decision against both independently approved policies")
    args=parser.parse_args()
    if args.compare_policies:
        require(not args.media and not args.prune_revoked and not args.capacity)
    os.umask(0o077)
    start=time.monotonic()
    result=maintain(args.root,args.trust,args.media,prune=args.prune_revoked,status=args.capacity)
    if args.compare_policies:
        raw=[read_file(p,n) for p,n in zip(args.compare_policies,(64<<10,4<<20),strict=True)]
        compare_policies(result,*(decode(b) for b in raw))
        result["compared_policy_sha256"]=[sha(b) for b in raw]
    result["metrics"]={"seconds":time.monotonic()-start,"writer_cpu_s":time.process_time(),
                       "largest_child_kib":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                       "writer_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    print(json.dumps(result))
