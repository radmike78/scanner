"""Browser-local job assembly. All packages and research here are inert fixtures."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required to exercise console logic")
class Material(unittest.TestCase):
    def test_handoff(self):
        folder = Path(__file__).resolve().parents[1] / "cmd/krino-eval"
        src = "\n".join((folder / file).read_text() for file in ("sources.js", "material.js"))
        test = r"""
const assert=require('node:assert/strict');
globalThis.crypto??=require('node:crypto').webcrypto;
const digest=c=>c.repeat(64);
const bytes=v=>new TextEncoder().encode(v);
const f=(name,data,webkitRelativePath='')=>({name,size:data.length,webkitRelativePath,arrayBuffer:async()=>data.buffer});
(async()=>{
 const wheel=f('test-1.2.3-py3-none-any.whl',bytes('sample'));
 const files={'pyproject.toml':btoa('x')};
 const r={inputs:{'pyproject.toml':await materialDigest(bytes('x'))},research:digest('a'),
          expires:'2099-02-03T04:05:06Z',kind:'pypi',tool:'pip'};
 const make=(extra={},groups=[[wheel]],ok=true)=>resolutionJob({...r,...extra},files,groups,()=>ok);
 const result=await make();
 assert.equal(await materialDigest(result.bytes),result.digest);
 const tar=f('source.tar',new Uint8Array(4096)),runtime=f('runtime.tar',new Uint8Array(8192));
 const manifest='sha256:'+digest('c');
 const build=await constructionScope(r,result.digest,tar,runtime,manifest,'src/main.py');
 const auth=JSON.parse(new TextDecoder().decode(build.bytes));
 assert.equal(auth.source_sha256,await materialDigest(await tar.arrayBuffer()));
 assert.equal(auth.runtime_sha256,await materialDigest(await runtime.arrayBuffer()));
 assert.equal(auth.job_sha256,result.digest);
 assert(!Object.hasOwn(auth,'original_manifest'));
 const pin='sha256:'+digest('d');
 const linked=await constructionScope(r,result.digest,tar,runtime,manifest,'src/main.py',pin);
 assert.equal(JSON.parse(new TextDecoder().decode(linked.bytes)).original_manifest,pin);
 for(const original of ['mutable-tag',manifest]){
   await assert.rejects(constructionScope(r,result.digest,tar,runtime,manifest,'src/main.py',original));
 }
 assert.equal(build.digest,await materialDigest(build.bytes));
 for(const entry of ['../run.py','main.js','./main.py','main.py --unsafe']){
    await assert.rejects(constructionScope(r,result.digest,tar,runtime,manifest,entry));
 }
 await assert.rejects(constructionScope(r,result.digest,tar,runtime,'latest','main.py'));
 await assert.rejects(constructionScope(r,result.digest,{size:6<<20},runtime,manifest,'main.py'));
 const job=JSON.parse(new TextDecoder().decode(result.bytes));
 assert.deepEqual(job.files,files);
 assert.equal(job.pins[wheel.name],await materialDigest(bytes('sample')));
 for(const x of [{holds:['hold']},{matches:[{conflicts:['hold']}]},{research:''},
      {expires:'2000-01-01T00:00:00Z'},{inputs:{'pyproject.toml':digest('a')}},{tool:'Gradle'}]){
   await assert.rejects(make(x));
 }
 await assert.rejects(make({},[[wheel]],false));
 await assert.rejects(make({},[[wheel,wheel]]));
 await assert.rejects(make({},[[{...wheel,size:17*1024*1024}]]));
 const tgz=f('sample.tgz',new Uint8Array([31,139,1])),npm={kind:'npm',tool:'npm'};
 await assert.rejects(make(npm,[[tgz]]));
 const node=JSON.parse(new TextDecoder().decode((await make(npm,[[tgz],[tgz]])).bytes));
 assert.deepEqual(node.original,['H4sB']);
 assert.deepEqual(node.candidate,node.original);
 for(const tool of ['pnpm','yarn']){
   const sealed=await make({...npm,tool},[[tgz],[tgz]]);
   assert.deepEqual(JSON.parse(new TextDecoder().decode(sealed.bytes)).candidate,node.original);
   const scope=await constructionScope({...r,...npm,tool},sealed.digest,tar,runtime,manifest,'lib/test.cjs');
   assert.equal(JSON.parse(new TextDecoder().decode(scope.bytes)).entry,'lib/test.cjs');
 }
 const m={kind:'maven',tool:'Maven',maven_requests:['a','b']};
 const pair=['pom','jar'].map(ext=>f('app-1.2.3.'+ext,bytes(ext),'repo/org/lab/app/1.2.3/app-1.2.3.'+ext));
 await assert.rejects(make(m,[[pair[0]]]));
 await assert.rejects(make(m,[[...pair,pair[1]]]));
 const gradle={kind:'maven',tool:'Gradle',gradle_import:true};
 const lock=f('gradle.lockfile',bytes('external'));
 const request=await resolutionJob({...r,...gradle},files,[pair],()=>true,true);
 const payload=JSON.parse(new TextDecoder().decode(request.bytes));
 assert.equal(request.digest,await materialDigest(request.bytes));
 assert.deepEqual(Object.keys(payload).sort(),['approved','files','review']);
 assert.equal(payload.approved['org.lab:app:1.2.3'].length,2);
 await assert.rejects(resolutionJob(r,files,[[wheel]],()=>true,true));
 const imported=await make(gradle,[pair,[lock]]);
 assert.equal(JSON.parse(new TextDecoder().decode(imported.bytes)).candidate_lock,btoa('external'));
 await assert.rejects(make(gradle,[pair]));
 await assert.rejects(make(gradle,[pair,[lock,lock]]));
 const j=JSON.parse(new TextDecoder().decode((await make(m,[pair])).bytes));
 assert.deepEqual(j.approved['org.lab:app:1.2.3'],await Promise.all(['pom','jar'].map(s=>materialDigest(bytes(s)))));
 for(const path of ['../a','/tmp/pom.xml','a/.git/config','NUL.txt','a\\a'])assert(!sourceName(path));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        subprocess.run(["node", "-"], input=src + "\n" + test, text=True, check=True, timeout=20)
