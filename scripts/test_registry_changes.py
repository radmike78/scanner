"""Offline checks of the console's adjacent registry discovery comparison."""
from pathlib import Path
import shutil
import subprocess
import unittest


@unittest.skipUnless(shutil.which("node"), "Node required for browser data transformations")
class RegistryChanges(unittest.TestCase):
    def test_adjacent_complete_captures(self):
        code = Path(__file__).resolve().parents[1] / "cmd/krino-eval/image-review.js"
        tests = """
const assert=require('node:assert/strict');
const pin=c=>'sha256:'+c.repeat(64);
const image=(tag,c,arch='amd64')=>({tag,digest:pin(c),platform:'linux/'+arch});
const capture=(seq,images)=>({seq,at:'2026-12-01',due:'2026-12-03',data:{
  state:'connected',id:'west',host:'fixture.invalid',
  repositories:[{name:'lab/demo',state:'connected',images}]}});
const old=capture(11,[image('moved','a'),image('gone','b'),image('moved','c','arm64'),
  {...image('index','d'),index:pin('e')}]);
const now=capture(14,[image('moved','b'),image('other','b'),image('moved','c','arm64'),
  {...image('index','d'),index:pin('f')}]);
const clock=Date.parse('2026-12-02');
const compare=(pair,at=clock)=>compareRegistry(now,pair,at);
const pair=[structuredClone(now),old];
const result=compare(pair);
assert.equal(result.missing,1);
assert.deepEqual(result.rows.map(r=>r.label),['Moved tag','New observation','Index changed']);
assert.equal(result.rows[0].img,now.data.repositories[0].images[0]);
assert.equal(result.rows[0].old.digest,pin('a'));
assert.equal(compare([now]),null);
assert.equal(compare(pair,Date.parse(now.due)),null);
for(const edit of [
 ([a,b])=>b.seq=a.seq, ([a])=>a.seq++, ([a,b])=>b.data.id='east',
 ([a,b])=>b.data.host='other.invalid', ([a,b])=>b.data.state='incomplete',
 ([a,b])=>b.data.repositories[0].state='denied',
 ([a])=>a.data.repositories[0].images[1].digest=pin('c'),
 ([a,b])=>b.data.repositories[0].images.push(image('moved','c')),
 ([a,b])=>b.data.repositories.push(b.data.repositories[0])
]){
 const bad=structuredClone(pair);edit(bad);
 assert.equal(compare(bad),null);
}
"""
        subprocess.run(["node", "-"], input=(code.read_text()+tests).encode(), check=True, timeout=10)

    def test_research_scope_and_expiry(self):
        code = Path(__file__).resolve().parents[1] / "cmd/krino-eval/image-review.js"
        tests = """
const assert=require('node:assert/strict');
let clock=Date.parse('2026-12-01T10:00:00Z'),redraws=0,expire;
Date.now=()=>clock;
global.setTimeout=(fn,delay)=>{expire=fn;assert.equal(delay,3600000);};
const due='2026-12-01T17:00:00Z',captured='2026-12-01T09:45:00Z';
const scope={connected:true,registry:'west',authority:'fixture.invalid',repository:'lab/app',capture:9,due};
const image=(tag,c)=>({tag,digest:'sha256:'+c.repeat(64),platform:'linux/amd64'});
const a=image('first','a'),alias=image('alias','a'),b=image('second','b'),other=image('excluded','c');
const images=[a,alias,b,other];
const link=image=>({...scope,image,current:true,latest:9});
const common={snapshot:'example',application:'service',priority:'Urgent',captured,instances:2,
  engines:['trivy','grype'],complete:1,observations:2,disputes:0,urgent:1};
const research={retrieved:captured,expires:'2026-12-01T11:00:00Z',sha256:'e'.repeat(64),
  kev:{published:'2026-12-01T03:00:00Z',sha256:'f'.repeat(64)}};
const x='CVE-2099-1001',y='CVE-2099-1002',z='CVE-2099-1003';
const rows=[
  {...common,manifest:a.digest,links:[link(a),link(alias)],cves:[x,y],kev:[x,y],
    research:{...research,matched:[x,y],listed:[x]}},
  {...common,manifest:b.digest,links:[link(b)],cves:[x,z],kev:[z],
    research:{...research,matched:[x],listed:[x]}},
  {...common,manifest:other.digest,links:[{...link(other),authority:'other.invalid'}],
    cves:[z],research:{...research,matched:[z],listed:[z]}}
];
const ui=imageReview({api:async()=>rows,scope:()=>scope,redraw:()=>{redraws++}});
(async()=>{
  await ui.sync();
  let t=ui.totals(images);
  assert.equal(t.observed,2);
  assert.equal(t.instances,4);
  assert.equal(t.cves,3);
  assert.equal(t.missing,1);
  assert.equal(t.partial,2);
  assert.equal(t.kev,3);
  assert.deepEqual(t.listed,[x]);
  assert.equal(t.checked,2);
  assert.deepEqual(t.differing,[y]);
  assert.equal(ui.totals([a,alias]).observed,1);
  assert.equal(ui.totals([other]).observed,0);
  const before=redraws;
  clock=Date.parse(research.expires);
  expire();
  assert.equal(redraws,before+1);
  t=ui.totals(images);
  assert.equal(t.checked,0);
  assert.equal(t.kev,3);
  assert.equal(t.expired,true);
  assert.equal(t.priority,'Reassess');
  assert.deepEqual(t.differing,[]);
  assert.deepEqual(t.listed,[]);
  clock=Date.parse('2026-12-01T10:00:00Z');
  delete research.kev;
  for(const r of rows)delete r.research.kev;
  t=ui.totals(images);
  assert.equal(t.matched,2);
  assert.equal(t.checked,0);
  assert.deepEqual(t.listed,[]);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""
        subprocess.run(["node", "-"], input=(code.read_text()+tests).encode(), check=True, timeout=10)
