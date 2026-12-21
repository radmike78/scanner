"""Exercise the exact console verifier with a disposable signing identity."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required for the console checks")
class CandidateFiles(unittest.TestCase):
    def test_signed_outputs(self):
        folder = Path(__file__).resolve().parents[1] / "cmd/krino-eval"
        source = "\n".join((folder / f).read_text() for f in ["exercise.js", "material.js", "build-inventory.js", "paired-findings.js"])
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
  const file=obj=>{const raw=Buffer.from(JSON.stringify(obj));return {size:raw.length,arrayBuffer:async()=>raw}};
  const layer='sha256:'+'9'.repeat(64);
  async function image(phase,v){
    const manifest=b64({schemaVersion:2,phase,layers:[{digest:layer}]});
    const manifestDigest='sha256:'+await materialDigest(Buffer.from(manifest,'base64'));
    return {descriptor:{name:'syft',version:'1.0'},source:{type:'image',metadata:{manifest,manifestDigest}},
      artifacts:[{name:'Sample',type:'python',version:v}]};
  }
  const original=await image('old','1'),candidate=await image('new','2');
  const held={...record,build:{job_sha256:job,source_sha256:'4'.repeat(64)},
     events:record.events.map((e,i)=>({...e,actor:i===2?pin:String(i).repeat(64)})),
     project:{job_sha256:job,tool:'pip',targets:{sample:['1','2']}},
     output:b64({...out,manifest:candidate.source.metadata.manifestDigest,observed:{sample:'observed'},layer})};
  const args={receipt:file(envelope(held).evidence),pin,baseline:original.source.metadata.manifestDigest,
              original:file(original),candidate:file(candidate),recovered:file(original)};
  const report=await compareBuildInventory(args);
  assert.equal(report.original_bound_to_build,false);
  const linked={...held,build:{...held.build,original_manifest:args.baseline}};
  const receipt=file(envelope(linked).evidence);
  const pinned=await compareBuildInventory({...args,receipt,baseline:''});
  assert.equal(pinned.original_bound_to_build,true);
  assert.equal(pinned.inputs.original.manifest,args.baseline);
  await assert.rejects(compareBuildInventory({...args,receipt,baseline:layer}),/approved build baseline/);
  await assert.rejects(compareBuildInventory({...args,receipt,original:file(candidate)}),/original Syft/);
  const operator=generateKeyPairSync('ed25519'),der=operator.publicKey.export({format:'der',type:'spki'});
  const tx={schema:'krino.transaction/v1',receipt_sha256:report.receipt_sha256,original:report.inputs.original.manifest,
    candidate:report.inputs.candidate.manifest,nonce:ticket,original_stdout:job,candidate_stdout:build,expires:100};
  const bytes=Buffer.from(JSON.stringify(tx)),opPin=await materialDigest(der);
  const attest=async(events,state='held')=>{
    const payload=Buffer.from(JSON.stringify({worker:pin,approval:await materialDigest(bytes),request:tx,
      archives:{original:job,candidate:out.archive_sha256},schema:'krino.transaction-result/v1',state,events}));
    return {payload:payload.toString('base64'),public_der:der.toString('base64'),signature:sign(null,payload,operator.privateKey).toString('base64')};
  };
  const steps=['original','candidate','restart','restored'].map((phase,i)=>({phase,result:'matched',elapsed_ms:23,
    manifest:i===1||i===2?tx.candidate:tx.original}));
  const proof=await attest(steps);
  assert.equal((await checkTransaction(report,bytes,proof,opPin)).state,'held');
  await assert.rejects(checkTransaction({...report,candidate_archive_sha256:job},bytes,proof,opPin),/must match/);
  await assert.rejects(checkTransaction(report,bytes,proof,pin),/key/);
  await assert.rejects(checkTransaction(report,Buffer.from('{}'),proof,opPin),/must match/);
  await assert.rejects(checkTransaction(report,bytes,await attest(steps.slice(0,3)),opPin),/must match/);
  steps[2].result='failed';
  await assert.rejects(checkTransaction(report,bytes,await attest(steps),opPin),/must match/);
  assert.equal((await checkTransaction(report,bytes,await attest(steps,'quarantined'),opPin)).state,'quarantined');
  const lines={
    original:{inputs:['increment','save'],outputs:['3','restore=3']},
    candidate:{inputs:['increment','save'],outputs:['3','4','restore=4']},
    restart:{inputs:['save'],outputs:['4','restore=4']},
    restored:{inputs:['save'],outputs:['3','restore=3']}
  };
  await assert.rejects(stateTransaction(report,lines),/signed original/);
  const stateDraft=await stateTransaction(pinned,lines);
  const recoveredPlan=JSON.parse(new TextDecoder().decode(stateDraft.bytes));
  assert.equal(recoveredPlan.restored[0].restore,'original');
  assert(!JSON.stringify(stateDraft.scope).includes('increment'));
  assert.equal(stateDraft.scope.exchanges.candidate[0][0],stateDraft.scope.exchanges.original.at(-1)[1]);
  const tx2={...stateDraft.scope,receipt_sha256:pinned.receipt_sha256,original:pinned.inputs.original.manifest,
    candidate:pinned.inputs.candidate.manifest,nonce:ticket,expires:100};
  async function checkState(q,changes={},state='held'){
    const req=Buffer.from(JSON.stringify(q));
    const phases=steps.map((e,i)=>({...e,result:'matched',matched_steps:lines[e.phase].outputs.length,
      checkpoint_sha256:stateDraft.scope.exchanges[e.phase].at(-1)[1],...(changes[i]||{})}));
    const payload=Buffer.from(JSON.stringify({schema:'krino.transaction-result/v2',request:q,worker:pin,
      approval:await materialDigest(req),archives:{original:job,candidate:out.archive_sha256},events:phases,state}));
    return checkTransaction(pinned,req,{payload:payload.toString('base64'),public_der:der.toString('base64'),
      signature:sign(null,payload,operator.privateKey).toString('base64')},opPin);
  }
  assert.equal((await checkState(tx2)).state,'held');
  await assert.rejects(checkState(tx2,{1:{matched_steps:1}}),/must match/);
  await assert.rejects(checkState(tx2,{3:{checkpoint_sha256:job}}),/must match/);
  await assert.rejects(checkState(tx2,{3:{result:'failed'}},'quarantined'),/must match/);
  const tamper=structuredClone(tx2);
  tamper.exchanges.restored[0][0]=job;
  await assert.rejects(checkState(tamper),/must match/);
  lines.restored.outputs[1]='different';
  await assert.rejects(stateTransaction(pinned,lines),/checkpoint/);
  assert.equal(report.state,'held');assert(report.requested[0].match);
  assert.equal(report.recovery,'matching package records');
  assert.equal(report.changes.length,0);
  await assert.rejects(compareBuildInventory({...args,recovered:file(candidate)}),/recovered/);
  await assert.rejects(compareBuildInventory({...args,receipt:file(envelope({...held,events:record.events}).evidence)}),/distinct/);
  await assert.rejects(compareBuildInventory({...args,candidate:file({...candidate,descriptor:{name:'syft',version:'2'}})}),/same Syft/);
  candidate.artifacts.push(original.artifacts[0]);
  let diff=await compareBuildInventory({...args,candidate:file(candidate),recovered:undefined});
  assert(!diff.requested[0].match);assert.equal(diff.changes.length,1);assert.equal(diff.recovery,'not supplied');
  original.artifacts.push({name:'unplanned',version:'1',type:'npm'});
  diff=await compareBuildInventory({...args,recovered:file(original)});
  assert.equal(diff.recovery,'different');assert.equal(diff.recoveryDifferences.length,1);
  candidate.source.metadata.manifest=original.source.metadata.manifest;
  await assert.rejects(compareBuildInventory({...args,candidate:file(candidate)}),/manifest bytes/);
  const pair={digests:[args.baseline,report.inputs.candidate.manifest],ticket,build,receipt:'4'.repeat(64)};
  const images=pair.digests.map(digest=>({application:'fees',platform:'linux/amd64',digest}));
  assert.deepEqual(heldPairTargets([...images].reverse(),pair).map(t=>t.image),images);
  for(const invalid of [[],[...images,images[0]],...[{origin:{}},{application:'other'},{platform:'linux/arm64'}]
    .map(change=>[images[0],{...images[1],...change}])])
    assert.throws(()=>heldPairTargets(invalid,pair),/No image/);
  const batch={ids:['s1','s2'],engines:['krino'],mode:'sequential',policy:'x',feeds:{}};
  const rows=images.map((image,i)=>({id:batch.ids[i],selection:{...batch,image},
    engines:{krino:i?'failed':'partial'},state:i?'failed':'submitted'}));
  const snapshot=pairedScanReport(pair,{...batch,ids:['s2','s1']},rows);
  assert.equal(snapshot.receipt_sha256,pair.receipt);
  assert.deepEqual(snapshot.phases.map(p=>[p.phase,p.scan_id,p.engines.krino]),
    [['original','s1','partial'],['candidate','s2','failed']]);
  for(const invalid of [{ids:['s1','s1']},{ids:['s1','s3']},{engines:['clair']},{policy:'y'},{mode:'adaptive'}])
    assert.equal(pairedScanReport(pair,{...batch,...invalid},rows),null);
  assert.equal(pairedScanReport(pair,batch,[rows[0],rows[0]]),null);
  assert.equal(pairedScanReport(pair,batch,rows.slice(1)),null);
  const digests=[report.inputs.original.manifest,report.inputs.candidate.manifest];
  const queue={policy:pin,application:'a',platform:'linux/amd64',mode:'concurrent',
    receipt_sha256:report.receipt_sha256,ticket,build_sha256:build,
    feed_declarations:{krino:{reader:'r',sha256:job,basis:'synthetic'},clair:null},
    phases:['original','candidate','repeat'].map((phase,i)=>({phase,job:'j'+i,scan_id:'s'+i,
      manifest:digests[i%2],state:'submitted',engines:{krino:'partial',clair:'failed'}}))};
  const reports=queue.phases.map(({manifest:asset},i)=>{
    const common={asset,application:'a',kind:'container'};
    const run={...common,lineage:'linux/amd64 concurrent policy='+pin+' inventory='+build+' expires=2021-09-01T03:00:00Z'};
    return {snapshot_sha256:pin,captured_at:'2021-09-01T01:00:00Z',coverage:[
      {...run,engine:'krino',feed:job,version:'r',status:'partial',source_sha256:pin,observations:1},
      {...run,engine:'clair',status:'failed',observations:0}],
      instances:[{...common,advisory:i===1?'new':'prior',component:'a',installed:'2',reporting_engines:['krino'],
        overlap:{disagreements:['versions']},review_priority:{level:'Review'},evidence:[{engine:'krino'}]}]};
  });
  const compared=compareScanEvidence(queue,reports,report);
  assert.equal(compared.findings[0].repeated,true);
  assert.deepEqual(compared.findings[0].original.conflicts,['versions']);
  assert.equal(compared.findings[1].result,'Candidate only');
  assert.equal(compared.coverage[1].observations,null);
  assert(compared.warnings.includes('krino · synthetic'));
  assert(compared.warnings.includes('krino · expired evidence'));
  for(const change of [{engine:'grype'},{asset:digests[0]},{application:'other'},{observations:2},
                       {lineage:'wrong'},{status:'failed'}]){
     const bad=structuredClone(reports);
     Object.assign(bad[1].coverage[0],change);
     assert.throws(()=>compareScanEvidence(queue,bad,report));
  }
  const drift=structuredClone(reports);
  drift[1].coverage[0].feed=pin;
  assert(compareScanEvidence(queue,drift,report).warnings.some(w=>w.includes('differs between images')));
  assert.throws(()=>compareScanEvidence(queue,reports.slice(0,2),report));
  assert.throws(()=>compareScanEvidence(queue,reports,{...report,ticket:job}));
  data.evidence.payload=b64({...record,state:'quarantined'});
  await assert.rejects(verifyHeldBuild(data,pin,files),/signature/);
})().catch(err=>{console.error(err);process.exitCode=1});
"""
        subprocess.run(["node"], input=source + "\n" + checks, text=True, timeout=15, check=True)
