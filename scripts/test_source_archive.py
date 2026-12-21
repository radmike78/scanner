"""Round trip the browser's private source handoff through a separate tar reader."""
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import unittest


@unittest.skipUnless(shutil.which("node"), "Node needed for browser logic")
class Sources(unittest.TestCase):
    def test_source_archive(self):
        folder = Path(__file__).resolve().parents[1]/"cmd/krino-eval"
        js = "\n".join((folder/file).read_text() for file in ("sources.js","material.js"))
        result = subprocess.run(["node", "-"], input=js+r"""
const assert=require('node:assert/strict');
globalThis.File??=require('node:buffer').File;
const mock=path=>({name:path.split('/').at(-1),webkitRelativePath:'checkout/'+path,
   size:4,arrayBuffer:async()=>new TextEncoder().encode('pass').buffer});
(async()=>{
  const long='project/'+'a'.repeat(80)+'/'+'b'.repeat(32)+'/x.py';
  const files=[long,'src/main.py','src/.env','.git/hook.py','venv/config.py','node_modules/main.js','web/a.js','lib/A.java'].map(mock);
  const list=projectSourceList(files,'pip');
  assert.deepEqual(list.map(x=>x.path),[long,'src/main.py']);
  for (const tool of ['npm','pnpm','yarn'])assert.deepEqual(projectSourceList(files,tool).map(x=>x.path),['web/a.js']);
  assert.deepEqual(projectSourceList(files,'Maven').map(x=>x.path),['lib/A.java']);
  assert.throws(()=>projectSourceList([...files,mock('src/MAIN.py')],'pip'));
  assert.throws(()=>projectSourceList([mock('bad name.py')],'pip'));
  assert.throws(()=>projectSourceList([mock('a.py')],'Gradle'));
  assert.deepEqual(projectSourceList(files,'Gradle').map(x=>x.path),['lib/A.java']);
  assert.throws(()=>projectSourceList(Array.from({length:513},(_,i)=>mock(i+'.py')),'pip'));
  await assert.rejects(sourceArchive(list,()=>false),/Selection changed/);
  const huge={...list[0],file:{size:1048577,arrayBuffer(){throw Error('read');}}};
  await assert.rejects(sourceArchive([huge],()=>true),/MiB/);
  const pack=async rows=>Buffer.from(await (await sourceArchive(rows,()=>true)).arrayBuffer());
  const one=await pack(list);
  assert.deepEqual(one,await pack(projectSourceList(files.reverse(),'pip')));
  process.stdout.write(one);
})().catch(e=>{console.error(e);process.exitCode=1});
""", text=True, stdout=subprocess.PIPE, check=True, timeout=15)
        with tarfile.open(mode="r:", fileobj=io.BytesIO(result.stdout.encode())) as archive:
            self.assertEqual(archive.getnames(),["project/"+"a"*80+"/"+"b"*32+"/x.py","src/main.py"])
            for info in archive:
                self.assertTrue(info.isreg() and info.mode == 0o600 and not info.mtime)
                self.assertEqual(archive.extractfile(info).read(), b"pass")
