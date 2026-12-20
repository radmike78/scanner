"""Exercise the console ZIP generator against Git without touching a repository."""
from pathlib import Path
from hashlib import sha256
import os
import subprocess
import io
import json
import tempfile
import unittest
import zipfile


ASSETS = Path(__file__).resolve().parents[1] / "cmd/krino-eval"


class GitOps(unittest.TestCase):
    def test_exact_patch_and_reversal(self):
        js = "\n".join((ASSETS / f).read_text() for f in ("sources.js", "material.js", "manifest.js"))
        js += r"""
const assert=require('node:assert/strict');
const {webcrypto}=require('node:crypto');
const crypto=webcrypto;
(async()=>{
  const source='{"ingress":[{},{"ports":[{"port":80}]}]}\n';
  const bytes=new TextEncoder().encode(source),candidate=new TextEncoder().encode(source.replace('{},',''));
  const data={name:'policy.json',bytes},revision='1'.repeat(40),path='apps/api/policy.json';
  const review={edit:{byte_offset:source.indexOf('{}'),before:'{},',after:'',
    sha256:await materialDigest(bytes),candidate_sha256:await materialDigest(candidate)}};
  for(const bad of ['../policy.json','.git/policy.json','etc/other.json','/absolute/policy.json'])
    await assert.rejects(()=>gitOpsPackage(data,review,bad,revision));
  await assert.rejects(()=>gitOpsPackage(data,review,path,'main'));
  const zip=await gitOpsPackage(data,review,path,revision);
  bytes[0]=0;
  await assert.rejects(()=>gitOpsPackage(data,review,path,revision));
  process.stdout.write(Buffer.from(await zip.arrayBuffer()));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        result = subprocess.run(["node"], input=js.encode(), stdout=subprocess.PIPE, timeout=15, check=True)
        with zipfile.ZipFile(io.BytesIO(result.stdout)) as archive, tempfile.TemporaryDirectory() as tmp:
            item = Path(tmp) / "apps/api/policy.json"
            item.parent.mkdir(parents=True)
            source = b'{"ingress":[{},{"ports":[{"port":80}]}]}\n'
            item.write_bytes(source)
            record = json.loads(archive.read("review.json"))
            self.assertEqual(record["source"], sha256(source).hexdigest())
            for key in ("forward", "reverse"):
                patch = archive.read(key + ".patch")
                self.assertEqual(record[key + "_sha256"], sha256(patch).hexdigest())
                for flags in (["--check"], []):
                    subprocess.run(["git", "apply", *flags], input=patch, cwd=tmp, timeout=5, check=True,
                                   env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
                                        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CEILING_DIRECTORIES": str(Path(tmp).parent)})
                expected = source.replace(b"{},", b"") if key == "forward" else source
                self.assertEqual(item.read_bytes(), expected)
            self.assertEqual(item.read_bytes(), source)
