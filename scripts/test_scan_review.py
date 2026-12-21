"""Exercise the embedded console with a disposable, rotating catalog."""
import datetime as dt
import re
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1] / "cmd/krino-eval"


class BatchReview(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_history(self):
        script = (ROOT / "history.js").read_text()
        subprocess.run(["node"], input=script + """
const assert=require('node:assert/strict');
const fields={origin:'Imported',created:'2026-01-01',captured:'2025-12-01',gaps:0,instances:0,state:'complete'};
const jobs=[{...fields,id:'1',label:'Keep'}, {...fields,id:'2',state:'partial',label:'Also keep'},
  {...fields,id:'3',state:'failed',captured:null},{...fields,id:'4',state:'running',captured:null},
  {...fields,id:'5',origin:'Native · OCI inventory'},{...fields,id:'6',gaps:1,instances:2}];
const all=historyReport(jobs,'','all','newest','as-of');
assert.deepEqual(all.counts,{reported:1,incomplete:2,pending:1,unusable:1,inventory:1});
assert.deepEqual(all.records.map(r=>r.reported_instances),[0,null,null,null,null,2]);
assert.equal(all.records[2].report,null);
const pick=historyReport(jobs,'KEEP','incomplete','oldest','as-of');
assert.equal(pick.records.length,1);
assert.equal(pick.records[0].report,'/local/report/2/view');
assert(pick.search_applied);
assert(!JSON.stringify(pick).includes('KEEP'));
""", text=True, check=True, timeout=10)

    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_scope(self):
        script = (ROOT / "scan-review.js").read_text()
        subprocess.run(["node"], input=script + """
const assert=require('node:assert/strict');
const rows=Array.from({length:67},(_,i)=>({digest:String(i),platform:'linux/amd64',tag:'v'}));
const origin={registry:'r',repository:'repo',authority:'registry',index:'index'};
const catalog=rows.map(r=>({...r,origin}));
const now=Date.now(),soon=new Date(now+100000),late=new Date(now+9000000);
const scope=()=>({...origin,connected:true,due:soon});
const images=rows.map(r=>({...r,index:'index'}));
const one=images.slice(0,1);
const target={digest:'sha256:'+'c'.repeat(64),platform:'linux/amd64'};
assert.deepEqual(reviewedManifest([target],target),[{image:target,links:[]}]);
for(const invalid of [[],[target,target],[{...target,origin}],[{...target,platform:'linux/arm64'}],
                      [{...target,digest:'sha256:'+'a'.repeat(64)}]]){
  assert.throws(()=>reviewedManifest(invalid,target));
}
assert.equal(registryReview(images,scope,catalog,now).length,32);
assert.equal(registryReview(images,scope,catalog.slice(32),now)[0].image.digest,'32');
assert.equal(registryReview([one[0],{...one[0],tag:'also'}],scope,catalog,now)[0].links.length,2);
for(const change of [{authority:'wrong'},{registry:'wrong'},{repository:'other'},{index:'other'}]){
 assert.throws(()=>registryReview(one,scope,[{...catalog[0],origin:{...origin,...change}}],now));
}
assert.throws(()=>registryReview(one,scope,catalog,now+100000));
assert.throws(()=>registryReview(images,()=>({...scope(),offline:true}),catalog,now));
assert.throws(()=>registryReview(one,scope,catalog.concat(catalog),now));
assert.throws(()=>registryReview(Array(65).fill(one[0]),scope,catalog,now));
assert.throws(()=>registryReview(images.slice(0,2),scope,catalog.slice(1),now));
assert.equal(registryReview(images.slice(0,2),scope,catalog.slice(1),now,true).length,1);
const draft=saveRegistryDraft(images,scope);
const context={data:{repositories:[{images}]}};
assert.deepEqual([...restoreRegistryDraft(draft,context,scope,now)],images);
for(const change of [{authority:'wrong'},{registry:'other'},{repository:'new'},{offline:true},{connected:false}]){
 assert.throws(()=>restoreRegistryDraft(draft,context,()=>({...scope(),...change}),now));
}
assert.throws(()=>restoreRegistryDraft(draft,context,scope,now+100000));
assert.throws(()=>restoreRegistryDraft(draft,{data:{repositories:[{images:images.slice(1)}]}},scope,now));
assert.throws(()=>restoreRegistryDraft(draft,{data:{repositories:[{images:[...images,images[0]]}]}},scope,now));
assert.throws(()=>saveRegistryDraft([images[0],images[0]],scope));
const c={expires:late,feeds:{krino:soon,trivy:late}};
assert.equal(scannerAvailability(c,'krino',now).issue,'Feed expires within an hour');
assert.equal(scannerAvailability(c,'trivy',now).issue,'');
const missing={...c,media_issues:{trivy:'reader'}};
assert.equal(scannerAvailability(missing,'trivy',now).valid,false);
assert.match(scannerAvailability(missing,'trivy',now).issue,/executable/);
assert.equal(scannerAvailability(missing,'krino',now).valid,true);
assert.equal(scannerAvailability(c,'clair',now).valid,false);
assert.equal(scannerAvailability(c,'krino',now+100000).valid,false);
assert.equal(scannerAvailability({...c,expires:soon},'trivy',now+100000).issue,'Policy expired');
""", text=True, check=True, timeout=10)

    @unittest.skipUnless(shutil.which("chromium"), "Chromium required")
    def test_review_and_reauthorize(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("Playwright required")
        now = dt.datetime.now(dt.UTC)
        expiry = (now + dt.timedelta(minutes=20)).isoformat()
        rows = [{"tag": str(i), "digest": f"sha256:{i:064x}", "platform": "linux/amd64"} for i in range(34)]
        repo = {"name": "tools/demo", "state": "connected", "images": rows}
        data = {"id": "demo", "host": "example.invalid", "state": "connected", "repositories": [repo]}
        catalog = [{"data": data, "seq": 14, "at": now.isoformat(), "due": expiry}]
        resources = (ROOT / 'workspace.go').read_text()
        imports = dict(re.findall(r'//go:embed (\S+)\s+var (\w+) string', resources))
        script = "\n".join((ROOT / path).read_text() for path, var in
                           sorted(imports.items(), key=lambda kv: resources.rfind(kv[1]))
                           if path.endswith(".js"))
        assets = {"": ("text/html", (ROOT / 'workspace.html').read_text()),
                  "workspace.css": ("text/css", (ROOT / 'workspace.css').read_text()),
                  "workspace.js": ("text/javascript", script)}
        requests, errors, rules = [], [], []
        def serve(route):
            name = route.request.url.split('/local/')[-1]
            if name in assets:
                mime, body = assets[name]
                route.fulfill(content_type=mime, body=body)
                return
            responses = {"jobs": {"role": "analyst", "sampling": {}, "jobs": [], "limit": 100},
                         "registries": catalog, "profiles": [], "scan-queue": [], "image-history": []}
            if name == "image-audit":
                batch = rows[:32] if not requests else rows[32:]
                route.fulfill(json={"images": [dict(application='tools', digest=r['digest'], platform=r['platform']) for r in batch],
                                    "expires": expiry, "feeds": {"krino": expiry},
                                    "policy": ("a" if not requests else "b") * 64})
            elif name == "registry-policy":
                data = route.request.post_data_json
                route.fulfill(json=[{"host": data["host"], "repositories": data["scope"],
                                     "credential_file": "/run/private/east.json"}])
            elif name == "scan-rules" and route.request.method == "POST":
                rules.append(route.request.post_data_json)
                route.fulfill(status=201, json="rule-id")
            elif name == "scan-rules/rule-id":
                rules.clear()
                route.fulfill(json=[])
            elif name == "scan-rules":
                route.fulfill(json=[dict(id="rule-id", plan=r, state="scheduled",
                                        due=expiry, deadline=expiry, remaining=r["count"]) for r in rules])
            elif name == "scan-queue" and route.request.method == "POST":
                requests.append(route.request.post_data_json["items"])
                route.fulfill(status=202, json=[str(i) for i in range(len(requests[-1]))])
            else:
                route.fulfill(json=responses.get(name, []))
        with sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=shutil.which('chromium'), headless=True)
            page = browser.new_page(viewport={"width": 360, "height": 804})
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.set_default_timeout(5000)
            page.route("**/*", serve)
            page.goto("http://localhost/local/#integrations")
            page.click("#readerPolicy summary")
            page.fill("#readerID", "east")
            page.fill("#readerHost", "registry.example")
            page.fill("#readerScope", "payments/api")
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
            with page.expect_download() as policy:
                page.click("#saveReader")
            self.assertIn("payments/api", policy.value.path().read_text())
            self.assertIn("/run/private/east.json", page.inner_text("#readerResult"))
            page.click("#readerPolicy summary")
            page.get_by_text("Select all discovered", exact=True).click()
            page.click("#scanSelected")
            page.locator("#batchScope", has_text="32 ready").wait_for()
            self.assertIn("expires within an hour", page.inner_text("#auditScope"))
            page.fill("#auditDelay", "25")
            self.assertTrue(page.is_disabled("#auditStart"))
            page.fill("#auditDelay", "0")
            page.click("#auditStart")
            with page.expect_download() as download:
                page.click("#saveRemaining")
            draft = download.value.path()
            self.assertNotIn("policy", draft.read_text())
            page.click("#batchNext")
            page.locator("#batchScope", has_text="2 ready").wait_for()
            self.assertEqual(len(requests), 1)
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
            page.click("#auditStart")
            page.locator("#batchScope", has_text="34 of 34 queued").wait_for()
            self.assertTrue(page.is_hidden("#batchNext"))
            self.assertEqual([len(a) for a in requests], [32, 2])
            self.assertEqual([a[0]['selection']['policy'] for a in requests], ['a'*64, 'b'*64])
            self.assertEqual([s['links'][0]['image'] for batch in requests for s in batch], rows)
            page.reload()
            page.goto("http://localhost/local/#integrations")
            page.click("#selectionFiles summary")
            page.set_input_files("#restoreSelection", draft)
            page.locator("#selectionStatus", has_text="Restored for review").wait_for()
            self.assertIn("2 unique", page.inner_text("#selectedScope"))
            self.assertEqual(len(requests), 2)
            page.goto("http://localhost/local/#history")
            page.wait_for_selector('#jobs')
            page.goto("http://localhost/local/#scan")
            page.locator('#findManifest summary').click()
            page.fill('#lookupManifest', rows[0]['digest'])
            page.click('#lookupButton')
            page.locator('#auditMessage', has_text='No single staged').wait_for()
            self.assertTrue(page.is_hidden('#auditForm'))
            page.click('#exitPair')
            page.wait_for_selector('#lookupManifest')
            page.fill('#lookupManifest', rows[-1]['digest'])
            page.click('#lookupButton')
            page.wait_for_selector('#auditForm')
            self.assertTrue(page.is_disabled('#auditImage'))
            page.click('#ruleInputs summary')
            page.select_option('#ruleCount', '8')
            self.assertTrue(page.is_disabled('#ruleSave'))
            page.select_option('#ruleCount', '2')
            page.click('#ruleSave')
            page.click('#scheduleList summary')
            self.assertEqual(rules[0]['request']['selection']['image']['digest'], rows[-1]['digest'])
            self.assertEqual(rules[0]['seconds'], 300)
            page.get_by_role("button", name="Stop future checks").click()
            page.locator('#scheduleList summary').wait_for(state='detached')
            self.assertFalse(rules)
            self.assertIn('Krino', page.inner_text('#feedReminder'))
            self.assertEqual(page.inner_text('#auditDigest'), rows[-1]['digest'])
            self.assertEqual(len(requests), 2)
            page.click('#auditStart')
            page.wait_for_function("document.querySelector('#auditStart').disabled===false")
            self.assertEqual(requests[-1][0]['links'], [])
            self.assertEqual(requests[-1][0]['selection']['image']['digest'], rows[-1]['digest'])
            page.locator('#toolsMenu summary').click()
            page.get_by_role('link', name='AI workload inventory').click()
            page.wait_for_selector('#workloadType')
            self.assertEqual(page.input_value('#workloadType'), 'ai')
            self.assertTrue(page.locator('#workloadType').evaluate("e=>document.activeElement===e"))
            page.locator('#toolsMenu summary').click()
            page.get_by_role('link', name='Application headers').click()
            page.wait_for_selector('#projectFiles')
            self.assertEqual(page.input_value('#projectKind'), 'headers')
            self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
            self.assertTrue(page.evaluate("""async()=>{
              const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
              const enc=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
              const key=await crypto.subtle.exportKey('raw',pair.publicKey);
              const bytes=new TextEncoder().encode(JSON.stringify({
                schema:'krino.inventory-leads/v1',job:'demo',subject:'digest',
                expires:new Date(Date.now()+50000),source:'Synthetic',application:'Sample',package_count:1,
                inventory_gaps:0,inventory_at:new Date(),research_sha256:'a'.repeat(64),
                leads:[{advisory:'CVE-2099-0010',priority:'Review',installed:'1.0',
                  assessment:{source:'Fixture',package:'demo',state:'listed affected',fixed_boundary:'1.1'}}]}));
              const receipt={public_key:enc(key),payload:enc(bytes),
                signature:enc(await crypto.subtle.sign('Ed25519',pair.privateKey,bytes))};
              const pin=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',key)),
                v=>v.toString(16).padStart(2,'0')).join('');
              const el=(tag,text)=>{const n=document.createElement(tag);n.textContent=text||'';return n};
              const panel=inventoryRecheck(el,async path=>path==='briefing-key'?{sha256:pin}:receipt,'demo','digest');
              document.body.append(panel);
              const b=panel.querySelector('button');
              await b.onclick();
              const ok=panel.textContent.includes('CVE-2099-0010');
              receipt.payload=btoa('{}');
              await b.onclick();
              panel.remove();
              return ok&&!panel.textContent.includes('CVE-2099')&&panel.textContent.includes('changed');
            }"""))
            self.assertFalse(errors, errors)
            browser.close()
