"""Exercise the exact console verifier with a disposable signing identity."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required for the console checks")
class CandidateFiles(unittest.TestCase):
    def test_signed_outputs(self):
        folder = Path(__file__).resolve().parents[1] / "cmd/krino-eval"
        source = "\n".join((folder / f).read_text() for f in ["exercise.js", "material.js"])
        checks = r"""
const assert=require('node:assert/strict');
globalThis.crypto??=require('node:crypto').webcrypto;
const {generateKeyPairSync,sign}=require('node:crypto');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const key=publicKey.export({format:'der',type:'spki'});
const b64=obj=>Buffer.from(JSON.stringify(obj)).toString('base64');
(async()=>{
  const pin=await materialDigest(key), build='1'.repeat(64), job='2'.repeat(64), ticket='3'.repeat(64);
  const files=[],out={ticket,build_sha256:build,manifest:'sha256:'+'a'.repeat(64)};
  for(const id of ['archive','components','inventory','resolution']){
    const bytes=Buffer.from(id);
    out[id+'_sha256']=await materialDigest(bytes);
    files.push({name:id==='archive'?'held.tar':id+'.json',size:bytes.length,arrayBuffer:async()=>bytes});
  }
  out.bytes=files[0].size;
  const record={schema:'krino.exercise/v1',tenant:'local',example:'build',state:'held',ticket,
    project:{job_sha256:job},build:{job_sha256:job},build_sha256:build,output:b64(out),
    events:['request','approve','held'].map(action=>({action,actor:action==='held'?pin:'other'}))};
  function envelope(r){
    const payload=Buffer.from(JSON.stringify(r));
    return {record:r,evidence:{public_der:key.toString('base64'),payload:payload.toString('base64'),
      signature:sign(null,payload,privateKey).toString('base64')}};
  }
  const data=envelope(record);
  assert.equal(await verifyHeldBuild(data,pin,files),out.manifest);
  await assert.rejects(verifyHeldBuild(data,'b'.repeat(64),files),/worker key/);
  await assert.rejects(verifyHeldBuild(data,pin,files.slice(1)),/exactly/);
  await assert.rejects(verifyHeldBuild(data,pin,[...files,files[0]]),/exactly/);
  for(const f of files){
    const bad=files.map(x=>x===f?{...x,arrayBuffer:async()=>Buffer.alloc(x.size)}:x);
    await assert.rejects(verifyHeldBuild(data,pin,bad),/differs/);
  }
  const huge={...files[0],size:65<<20,arrayBuffer:async()=>{throw Error('unexpected read')}};
  await assert.rejects(verifyHeldBuild(data,pin,[huge,...files.slice(1)]),/unexpected size/);
  await assert.rejects(verifyHeldBuild(envelope({...record,tenant:'remote'}),pin,files),/record/);
  await assert.rejects(verifyHeldBuild({...data,record:{...record,ticket:'other'}},pin,files),/record/);
  await assert.rejects(verifyHeldBuild(envelope({...record,output:b64({...out,ticket:'other'})}),pin,files),/approval/);
  data.evidence.payload=b64({...record,state:'quarantined'});
  await assert.rejects(verifyHeldBuild(data,pin,files),/signature/);
})().catch(err=>{console.error(err);process.exitCode=1});
"""
        subprocess.run(["node"], input=source + "\n" + checks, text=True, timeout=15, check=True)
