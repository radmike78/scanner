"""Generate two immutable non-executable lab images and single-rule test data."""
import datetime
import json
from pathlib import Path
import sqlite3
import tarfile

NAME = "krino-inert-marker"
RULE = "KRINO-LAB-0001"
VERSIONS = ("1.0.0", "1.0.1")


def images(root, platform_image):
    for version in VERSIONS:
        package = {"name": NAME, "version": version}
        key = "node_modules/" + NAME
        lock = {"lockfileVersion": 3, "packages": {key: package}}
        data, manifest, config = platform_image.make_image({
            "app/package-lock.json": platform_image.encode(lock),
            "app/" + key + "/package.json": platform_image.encode(package),
        }, "0" * 40)
        (root/(version+".tar")).write_bytes(data)


def stamp(now):
    return now.isoformat(timespec="seconds").replace("+00:00","Z")


def databases(root):
    now = datetime.datetime.now(datetime.timezone.utc)
    built = stamp(now)
    meta = dict(Version=2,UpdatedAt=built,DownloadedAt=built,
                NextUpdate=stamp(now+datetime.timedelta(hours=1)))
    (root/"metadata.json").write_text(json.dumps(meta))
    # Minimal subset of Grype's v6.1.10 storage model. Always a new file.
    db = sqlite3.connect(":memory:")
    db.executescript("""
    CREATE TABLE db_metadata (build_timestamp datetime,model integer,revision integer,addition integer);
    CREATE TABLE providers (id text primary key,version text,processor text,date_captured datetime,input_digest text);
    CREATE TABLE packages (id integer primary key,ecosystem text,name text);
    CREATE TABLE blobs (id integer primary key,value text);
    CREATE TABLE vulnerability_handles (id integer primary key,name text,status text,provider_id text,blob_id integer,
        published_date datetime,modified_date datetime,withdrawn_date datetime);
    CREATE TABLE affected_package_handles (id integer primary key,vulnerability_id integer,operating_system_id integer,
        package_id integer,blob_id integer);
    CREATE TABLE unaffected_package_handles AS SELECT * FROM affected_package_handles WHERE 0;
    CREATE TABLE package_specifier_overrides (ecosystem text,replacement_ecosystem text);
    CREATE TABLE architecture_aliases (alias text,canonical text);
    CREATE TABLE vulnerability_aliases (name text,alias text);
    CREATE TABLE operating_systems (id integer primary key,name text,release_id text,major_version text,minor_version text,
        label_version text,codename text,channel text);
    CREATE TABLE package_cpes (cpe_id integer,package_id integer);
    CREATE TABLE cpes (id integer primary key,part text,vendor text,product text,edition text,language text,
        software_edition text,target_hardware text,target_software text,other text);
    CREATE TABLE affected_cpe_handles (id integer primary key,vulnerability_id integer,cpe_id integer,blob_id integer);
    CREATE TABLE unaffected_cpe_handles AS SELECT * FROM affected_cpe_handles WHERE 0;
    CREATE TABLE epss_metadata (date datetime);
    CREATE TABLE epss_handles (id integer,cve text,epss real,percentile real);
    CREATE TABLE known_exploited_vulnerability_handles (id integer,cve text,blob_id integer);
    CREATE TABLE cwe_handles (id integer,cve text,cwe text,source text,type text);
    CREATE TABLE ssvc_handles (id integer,cve text,source text,role text,version text,timestamp datetime);
    """)
    db.execute("INSERT INTO db_metadata VALUES (?,6,1,10)", (built,))
    db.execute("INSERT INTO providers VALUES ('krino-lab','1','lab',?,'lab')", (built,))
    db.execute("INSERT INTO packages VALUES (1,'npm',?)",(NAME,))
    db.execute("INSERT INTO vulnerability_handles VALUES(1,?,'active','krino-lab',1,NULL,NULL,NULL)", (RULE,))
    db.execute("INSERT INTO blobs VALUES(1,?)", (json.dumps(dict(id=RULE.lower(), description="Synthetic evaluation only")),))
    match = dict(version=dict(type="semver",constraint="< 1.0.1"),fix=dict(version="1.0.1",state="fixed"))
    db.execute("INSERT INTO blobs VALUES(2,?)", (json.dumps(dict(ranges=[match])),))
    db.execute("INSERT INTO affected_package_handles VALUES(1,1,NULL,1,2)")
    db.commit()
    with sqlite3.connect(root/"vulnerability.db") as dest:
        db.backup(dest)
    dest.close()
    db.close()
    with tarfile.open(root/"lab.tar.gz","w:gz") as archive:
        archive.add(root/"vulnerability.db",arcname="vulnerability.db")
    (root/"vulnerability.db").unlink()


def update():
    vuln = dict(updater="krino-lab", name=RULE, description="Synthetic evaluation only", severity="High",
                normalized_severity="High", package=dict(name=NAME,kind="binary"),
                repository=dict(name="npm"), fixed_in_version=VERSIONS[1],
                range={"[":"semver:0.0.0.0.0.0.0.0.0.0", ")":"semver:0.1.0.1.0.0.0.0.0.0"})
    return json.dumps(dict(Updater="krino-lab", Fingerprint="krino-lab-v1",Kind="vulnerability",
                           Date=stamp(datetime.datetime.now(datetime.timezone.utc)),
                           Ref="5b657086-eb01-44d9-81b6-bfd5b8cb53b3", Vuln=vuln)).encode()


def native(root):
    import zipfile
    record = dict(id=RULE,modified=stamp(datetime.datetime.now(datetime.timezone.utc)),
                  affected=[dict(package=dict(name=NAME,ecosystem="npm"),
                                 ranges=[dict(type="SEMVER",events=[{"introduced":"0"},{"fixed":"1.0.1"}])])])
    with zipfile.ZipFile(root/"npm.zip","x") as archive:
        archive.writestr(RULE+".json",json.dumps(record))
