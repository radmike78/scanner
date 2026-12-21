"""Offline console regression with a controlled reader and canary transport."""

import csv
import os
import json
import zipfile
from pathlib import Path
import shutil
import unittest

ASSETS = Path(__file__).resolve().parents[1] / "cmd/krino-eval"


@unittest.skipUnless(os.getenv("KRINO_TEST_FLEET_BROWSER") == "1", "opt-in controlled Chromium test")
class ClusterConsole(unittest.TestCase):
    def test_reader_and_restore(self):
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            for width in (390, 1280):
                page = browser.new_page(offline=True, viewport={"width": width, "height": 860})
                page.set_default_timeout(5000)
                page.set_content('<main><section id="clusters"></section><section id="trial"></section></main>')
                page.add_style_tag(path=str(ASSETS / "workspace.css"))
                for name in ("inventory", "manifest"):
                    page.add_script_tag(path=str(ASSETS / (name + ".js")))
                page.evaluate("""()=>{
                  const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),{textContent:text,className:css});
                  const $=id=>document.getElementById(id);
                  const reader={alias:'west',identity:'e'.repeat(64),namespace:'public',policy_count:2,cluster_pins:1,policy_sha256:'f'.repeat(64)};
                  const policy=[{expected:{kind:'Role',name:'view',uid:'old',resource_version:'3'},state:'changed',uid:'old',resource_version:'7'},
                    {expected:{kind:'ClusterRole',name:'other',uid:'cl',resource_version:'5'},state:'forbidden'}];
                  const proposal='a'.repeat(64),decision='b'.repeat(64);
                  window.requests=[];
                  const latest=new Date().toISOString(),previous=new Date(Date.now()-300000).toISOString();
                  let reads=0;
                  const api=async(path,q)=>{
                    if(path!=='kube-inventory'||!q.authorized)throw Error('wrong scope');
                    requests.push(q.action);
                    switch(q.action){
                      case 'catalog':return {scopes:[{...reader,every_seconds:300}],schedule:[{alias:'west',state:'saved'}]};
                      case 'saved':
                        return {cluster:q.cluster,pods:0,rows:[],matches:[],reports:{},reader,policy,saved:true,
                            history:[{captured:previous,running:1,unresolved:1,drift:0,unknown:0,inventory:'f'.repeat(64)},
                              {captured:new Date(Date.now()-600000).toISOString(),running:3,unresolved:0,drift:0,unknown:0,inventory:'a'.repeat(64)}],
                            delta:{captured:new Date().toISOString(),absent:1,added:0,images:0,owners:0,health:0,replaced:0},
                            captured:latest,until:new Date(Date.now()+60000).toISOString(),record:{example:true}};
                      case 'trend':
                        if(!q.confirm||q.cluster!==reader.alias||q.identity!==reader.identity||q.trend.from!==previous||
                           q.trend.through!==latest||q.trend.samples!==2)throw Error('bad export');
                        return [{captured:previous,running:1,unresolved:1,policies:2,drift:0,unknown:0,omitted:1,extra:'=private'},
                          {captured:latest,running:0,unresolved:0,policies:2,drift:1,unknown:1,omitted:0,extra:'=private'}];
                      case 'refresh':
                        if(q.cluster!==reader.alias||q.identity!==reader.identity)throw Error('bad identity');
                        return {cluster:q.cluster,pods:1,rows:[{namespace:'public',pod:'app',uid:String(++reads),
                          container:'test',state:'running',ready:true}],matches:[[]],reports:{},reader,policy,
                          captured:new Date().toISOString(),record:{example:true},omitted:['Node']};
                      case 'dispatch':case 'abort':
                        if(q.decision!==decision||!q.confirm)throw Error('not approved');
                        break;
                    }
                    if(q.proposal!==proposal)throw Error('bad proposal');
                    return {trial:{proposal,decision,state:q.action==='trial'?'approved':q.action==='abort'?'stopping':'running',
                         expires:Date.now()/1000+550}};
                  };
                  clusterInventory({el,$,api});
                  $('trial').append(canaryRun({change:{proposal_sha256:proposal},api,current:()=>true,el,
                    note:value=>el('p',value),returning:[]}));
                }""")
                page.get_by_text("Refresh an approved namespace").press("Enter")
                page.get_by_role("button", name="Find approved readers").click()
                refresh = page.get_by_role("button", name="Refresh running workloads")
                refresh.click()
                self.assertEqual(page.evaluate("requests"), ["catalog"])
                for _ in range(2):
                    page.get_by_label("I am authorized").check()
                    refresh.click()
                page.get_by_text("1 changed Pod UID", exact=False).wait_for()
                self.assertIn("Incomplete permissions", page.locator("#clusters").inner_text())
                saved = page.get_by_role("button", name="Open saved inventory")
                saved.click()
                self.assertEqual(page.evaluate("requests"), ["catalog", "refresh", "refresh"])
                page.get_by_label("I am authorized").check()
                saved.click()
                page.get_by_text("Historical observation", exact=False).wait_for()
                self.assertIn("1 no longer seen", page.locator("#clusters").inner_text())
                page.get_by_text("No pods observed", exact=False).wait_for()
                page.get_by_role("button", name="Save signed snapshot").wait_for()
                page.get_by_text("west / public · 1 policy difference · 1 unknown", exact=True).press("Enter")
                page.get_by_text("Cluster-wide / ClusterRole / other · Unknown · access denied", exact=True).wait_for()
                page.get_by_text("public / Role / view · Version changed", exact=True).press("Enter")
                page.get_by_text("Observed UID old · version 7", exact=True).wait_for()
                page.get_by_text("Earlier observations (2)", exact=False).press("Enter")
                page.get_by_text("1 of 1 running without a usable digest", exact=False).wait_for()
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                consent = page.get_by_label("I can export private counts")
                consent.check()
                page.get_by_label("Observations to export").select_option("2")
                self.assertFalse(consent.is_checked())
                for fmt in ("JSON", "CSV"):
                    save = page.get_by_role("button", name="Save trend " + fmt)
                    self.assertTrue(save.is_disabled())
                    consent.check()
                    with page.expect_download() as report:
                        save.click()
                    self.assertEqual(report.value.suggested_filename, "krino-kubernetes-counts." + fmt.lower())
                    raw = report.value.path().read_text()
                    self.assertNotIn("private", raw)
                    self.assertNotIn("west", raw)
                    if fmt == "JSON":
                        rows = json.loads(raw)
                        self.assertEqual([row["running"] for row in rows], [1, 0])
                    else:
                        self.assertEqual(list(csv.DictReader(raw.splitlines())), [{k: str(v) for k, v in row.items()} for row in rows])
                consent.check()
                with page.expect_download() as printable:
                    page.get_by_role("button", name="Save printable report").click()
                html = printable.value.path().read_text()
                self.assertNotIn("west", html)
                self.assertNotIn("=private", html)
                self.assertIn("default-src 'none'", html)
                self.assertNotIn("<script", html)
                cells = page.evaluate("""html=>Array.from(new DOMParser().parseFromString(html,'text/html').querySelectorAll('tbody tr'),
                  tr=>Array.from(tr.cells,c=>c.textContent))""", html)
                self.assertEqual(cells, [[str(v) for v in row.values()] for row in rows])
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.locator("#clusterClear").click()
                self.assertTrue(page.locator("#clusterOutput").is_hidden())
                page.get_by_text("Disposable canary").press("Enter")
                page.get_by_role("button", name="Check worker status").click()
                start = page.get_by_role("button", name="Run and restore canary")
                start.wait_for()
                self.assertTrue(start.is_disabled())
                page.get_by_label("I can run this exact").check()
                start.click()
                page.get_by_role("button", name="Stop and recover").click()
                page.get_by_text("Stopping the trial", exact=False).wait_for()
                self.assertEqual(page.evaluate("requests"), ["catalog", "refresh", "refresh", "saved", "trend", "trend", "trend", "trial", "dispatch", "abort"])
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.close()
            browser.close()

    def test_policy_download(self):
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            page = browser.new_page(offline=True, viewport={"width": 390, "height": 840})
            page.set_default_timeout(7000)
            page.route("https://krino.test/**", lambda r: r.fulfill(content_type="text/html", body="<main></main>"))
            page.goto("https://krino.test/")
            page.add_style_tag(path=str(ASSETS / "workspace.css"))
            for name in ("manifest", "material", "sources"):
                page.add_script_tag(path=str(ASSETS / (name + ".js")))
            page.evaluate("""()=>{
              const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),{textContent:text,className:css});
              const details=(label,...kids)=>{const d=el('details');d.append(el('summary',label),...kids);return d};
              const body={files:{'web.yaml':'e30='},hashes:{'web.yaml':'0'.repeat(64)}};
              let source;
              const api=async(path,q)=>{
                if(path==='kube-inventory'&&q.action==='ownership'&&q.authorized&&q.repository==='staging'){
                  return {ownership:{tenant:'local',repository:q.repository,base_commit:'c'.repeat(40),path:'apps/traffic.json',
                    source,owner:'payments',expires:Date.now()/1000+300},record:{example:true}};
                }
                if(path!=='project'||!q.authorized||q.kind!=='kube-policy-ingress')throw Error('wrong scope');
                const x='policy.json',offset=atob(q.files[x]).indexOf('{}');
                source=q.hashes[x];
                const next=atob(q.files[x]).replace('{}','');
                return {inputs:q.hashes,measure:'Rules',before:1,after:0,policy:'example',path:'/spec/ingress/0',
                  edit:{name:x,byte_offset:offset,before:'{}',after:'',sha256:q.hashes[x],
                    candidate_sha256:await materialDigest(new TextEncoder().encode(next))}};
              };
              document.querySelector('main').append(policyChange({body,api,current:()=>true,el,note:t=>el('p',t),
                details,download:()=>el('span')}));
            }""")
            page.get_by_text("Review network or service account access", exact=True).press("Enter")
            page.get_by_label("Policy or binding source").set_input_files(
                {"name": "traffic.json", "mimeType": "application/json", "buffer": b'{"ingress":[{}]}\n'})
            page.get_by_role("checkbox").check()
            page.get_by_text("Compare permissions", exact=True).click()
            page.get_by_text("Rules · 1 → 0", exact=True).wait_for()
            page.get_by_text("Prepare a GitOps review", exact=True).press("Enter")
            page.get_by_label("Base commit").fill("c" * 40)
            page.get_by_label("Repository path").fill("apps/traffic.json")
            with page.expect_download() as item:
                page.get_by_role("button", name="Save forward and reverse Git patches").click()
            self.assertEqual(item.value.suggested_filename, "krino-git-review.zip")
            page.get_by_label("Repository alias for signed ownership").fill("staging")
            with page.expect_download() as attested:
                page.get_by_role("button", name="Save forward and reverse Git patches").click()
            page.get_by_text("Operator-attested owner", exact=False).wait_for()
            with zipfile.ZipFile(attested.value.path()) as z:
                blob = json.loads(z.read("review.json"))
                self.assertEqual(blob["attestation"]["ownership"]["owner"], "payments")
                self.assertEqual(blob["attestation"]["ownership"]["source"], blob["source"])
            page.get_by_role("checkbox").uncheck()
            self.assertEqual(page.get_by_text("Save policy draft", exact=True).count(), 0)
            browser.close()

    def test_account_review(self):
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=shutil.which("chromium"))
            for width in (390, 1280):
                page = browser.new_page(offline=True, viewport={"width": width, "height": 860})
                page.set_default_timeout(5000)
                page.route("https://krino.test/**", lambda r: r.fulfill(content_type="text/html", body="<main></main>"))
                page.goto("https://krino.test/")
                page.add_style_tag(path=str(ASSETS / "workspace.css"))
                for name in ("manifest", "material"):
                    page.add_script_tag(path=str(ASSETS / (name + ".js")))
                page.evaluate("""()=>{
                  const el=(tag,text='',css='')=>Object.assign(document.createElement(tag),{textContent:text,className:css});
                  const details=(label,...kids)=>{const d=el('details');d.append(el('summary',label),...kids);return d};
                  const body={files:{'web.yaml':'e30='},hashes:{'web.yaml':'0'.repeat(64)}};
                  const api=async(path,q)=>{
                    if(path!=='project'||!q.authorized||q.kind!=='kube-policy-grants'||q.files['workload.yaml']!=='e30='||
                      q.files['context-0.yaml']!=='e30='||q.hashes['context-0.yaml'].length!==64)throw Error('wrong scope');
                    return {account:'test/reader',matching_bindings:1,unresolved:[],inputs:q.hashes,
                      explicit_projection:true,permissions:[{operation:'get core/secrets',scope:'test',paths:['source'],
                      observation:'denied',disagreement:true,impact:'Secret values may be exposed.',correction:'Minimize rights.'}]};
                  };
                  document.querySelector('main').append(accountAccess({body,api,current:()=>true,el,note:t=>el('p',t),
                    details,download:()=>el('span')}));
                }""")
                page.get_by_text("Trace service account permissions", exact=True).press("Enter")
                page.get_by_label("Account, roles, bindings").set_input_files(
                    {"name": "role.json", "mimeType": "application/json", "buffer": b'{}'})
                page.get_by_role("checkbox").check()
                page.get_by_text("Trace permissions", exact=True).click()
                page.get_by_text("Conflict · get core/secrets · test", exact=True).press("Enter")
                page.get_by_text("Minimize rights.", exact=True).wait_for()
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                page.get_by_role("checkbox").uncheck()
                self.assertEqual(page.get_by_text("Minimize rights.", exact=True).count(), 0)
                page.close()
            browser.close()
