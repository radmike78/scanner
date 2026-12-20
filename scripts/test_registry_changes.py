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
