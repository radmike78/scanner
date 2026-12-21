"""Run the embedded comparison handler using temporary evaluation keys."""
from pathlib import Path
import shutil
import subprocess
import unittest


UI = Path(__file__).resolve().parents[1] / "cmd/krino-eval"


class ScannerComparison(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_signed_inventory_scope(self):
        scripts = "\n".join((UI / name).read_text() for name in (
            "scan-review.js", "history.js"))
        subprocess.run(["node"], input=scripts + """
const {webcrypto:crypto}=require('node:crypto');
const assert=require('node:assert/strict');
function el(tag,text=''){
  return {tag,textContent:text,isConnected:true,children:[],
    setAttribute(){},append(...nodes){this.children.push(...nodes);},
    replaceChildren(...nodes){this.children=nodes;this.textContent='';}};
}
(async()=>{
  const key=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  const pub=Buffer.from(await crypto.subtle.exportKey('raw',key.publicKey));
  const sha256=Buffer.from(await crypto.subtle.digest('SHA-256',pub)).toString('hex');
  const expected={schema:'krino.engine-review/v1',tenant:'local',job:'job',subject:'manifest',
    association:{id:'link',latest:'12'},expires:new Date(Date.now()+60000),shared_packages:4,
    coverage:{policy_sha256:'policy'},engines:[{engine:'krino',inventory_sha256:'inventory',
    packages:3,shared_matches:2,worker_status:'partial'},{engine:'clair',
    worker_status:'unavailable',producer_status:'missing'}]};
  let altered=false,value=expected;
  const api=async path=>{
    if(path==='briefing-key')return {sha256};
    assert.equal(path,'engine-review/job');
    const payload=Buffer.from(JSON.stringify(value));
    const sig=Buffer.from(await crypto.subtle.sign('Ed25519',key.privateKey,payload));
    if(altered)sig[0]^=1;
    return {payload:payload.toString('base64'),signature:sig.toString('base64'),
      public_key:pub.toString('base64')};
  };
  const [button,result]=engineReview(el,api,'job','manifest',expected.association).children;
  await button.onclick();
  assert.match(JSON.stringify(result),/2 exact matches · 1 only in scanner · 2 only in worker/);
  assert.match(JSON.stringify(result),/clair · unavailable/);
  for(const change of [{tenant:'other'},{job:'other'},{subject:'other'},
      {association:{id:'link',latest:'13'}},{expires:new Date(0)},{engines:[]}]){
    value={...expected,...change};
    await button.onclick();
    assert.match(result.textContent,/selection changed/);
    assert.equal(button.disabled,false);
  }
  altered=true;value=expected;
  await button.onclick();
  assert.match(result.textContent,/signing key changed/);
})().catch(e=>{console.error(e);process.exitCode=1;});
""", text=True, timeout=10, check=True)
