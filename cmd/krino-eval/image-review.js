'use strict';
// Uses only authenticated local report endpoints. Registry exports stay in
// this page. No registry string is ever used as a URL or an authorization.
function imageReview({el, api, projects, taskCard, box, redraw, back, combine, scope}) {
  const stamp = value => new Date(value).toLocaleString();
  const levels = ['','Reviewed','Routine','Review','High','Urgent'];
  const short = digest => digest.slice(0,19)+'…';
  const button = (label, fn, cls='quiet') => {
    const b=el('button',label,cls);
    b.type='button';
    b.onclick=fn;
    return b;
  };
  const group=(...nodes)=>{
    const row=el('div','','actions');
    row.append(...nodes);
    return row;
  };
  const details=(label,...nodes)=>{
    const section=el('details');
    section.append(el('summary',label),...nodes);
    return section;
  };
  const note=text=>el('p',text);
  const badge=(text,warn=false)=>el('span',text,warn?'badge warn':'badge');
  const preview=e=>details('Proposed edit · not applied',
    note(e.name+' · byte '+e.byte_offset+' · '+e.before+' → '+e.after),
    note('Source SHA-256 '+e.sha256),note('Proposed SHA-256 '+e.candidate_sha256),
    note('Applies only to the reviewed file and workload. Recheck the input and approval before testing. No deployment is authorized.'));
  const metrics=items=>{
    const list=el('dl','','imageMetrics');
    for(const [title,value] of items){
      const stat=el('div');
      stat.append(el('dt',title),el('dd',String(value)));
      list.append(stat);
    }
    return list;
  };
  const route=r=>r.link?'linked/'+r.link.id+'/'+r.job+'/':'report/'+r.job+'/';
  const reportLink=(record,file,label)=>{
    const a=el('a',label);
    a.href='/local/'+route(record)+file;
    a.target='_blank';
    a.rel='noopener';
    return a;
  };
  let index=new Map(), issue='Checking saved assessments…', generation=0;
  let state=null, opened=0, expiry, researchExpiry;
  const matches=(img,r)=>!r.platform_conflict&&(!r.platform||r.platform===img.platform);
  function records(img){return (index.get(img.digest)||[]).filter(r=>matches(img,r));}
  function eligible(img){
    const x=scope(img);
    return x&&!x.offline&&x.connected&&Date.parse(x.due)>Date.now();
  }
  function linkFor(img,r){
    if(!eligible(img))return;
    const x=scope(img);
    return r.links?.find(l=>l.current&&l.registry===x.registry&&l.repository===x.repository&&
      l.authority===x.authority&&l.latest===x.capture&&Date.parse(l.due)>Date.now()&&
      l.image.digest===img.digest&&l.image.platform===img.platform&&l.image.tag===img.tag&&l.image.index===img.index);
  }
  const aged=r=>r.approval_expires&&!(Date.parse(r.approval_expires)>Date.now())||Date.now()-Date.parse(r.captured)>=86400000||Date.parse(r.captured)>Date.now();
  // Count only the newest authorized observation for an app and repository
  // manifest. Count identical captures once across authorized aliases.
  function totals(images){
    const latest=new Map(), unique=new Set(), linked=new Set(), affected=new Set();
    const cves=new Set(), kev=new Set(), ids=new Set(), seen=new Set();
    const matched=new Set(),checked=new Set(),listed=new Set();
    const now=Date.now();
    let revision=null,expired=false;
    let example=false,partial=0,instances=0,priority=0,last=0,observations=0,disputes=0,urgent=0,stale=0;
    for(const img of images){
      const key=JSON.stringify([scope(img).repository,img.digest,img.platform]);
      unique.add(key);
      if(!eligible(img))continue;
      for(const r of records(img)){
        if(!linkFor(img,r))continue;
        const subject=JSON.stringify([key,r.application]);
        const prev=latest.get(subject);
        if(!prev||prev.r.example&&!r.example||prev.r.example===r.example&&Date.parse(r.captured)>Date.parse(prev.r.captured))
          latest.set(subject,{key,r});
      }
    }
    for(const {key,r} of latest.values()){
      if(aged(r)){stale++;continue;}
      linked.add(key);
      if(r.instances)affected.add(key);
      // One snapshot can include several applications and images. Deduplicate
      // an alias of the same observation without dropping its siblings.
      const observation=JSON.stringify([r.snapshot,r.manifest,r.application]);
      if(seen.has(observation))continue;
      seen.add(observation);
      if(r.example)example=true;
      if(r.complete<r.engines.length)partial++;
      last=Math.max(last,Date.parse(r.captured));
      priority=Math.max(priority,levels.indexOf(r.priority));
      instances+=r.instances;
      observations+=r.observations;
      disputes+=r.disputes;
      urgent+=r.urgent;
      for(const id of r.advisories||[])ids.add(id);
      for(const id of r.cves||[])cves.add(id);
      for(const id of r.kev||[])kev.add(id);
      const research=r.research;
      if(!research)continue;
      if(!(Date.parse(research.retrieved)<=now&&now<Date.parse(research.expires))){
        expired=true;
        continue;
      }
      revision=research;
      for(const id of research.matched||[]){
        matched.add(id);
        if(research.kev)checked.add(id);
      }
      if(research.kev)for(const id of research.listed||[])listed.add(id);
    }
    const differing=[...kev].filter(id=>checked.has(id)&&!listed.has(id)).sort();
    return {example,count:unique.size,missing:unique.size-linked.size,partial,instances,priority:expired?'Reassess':levels[priority],last,
      revision,expired,matched:matched.size,checked:checked.size,listed:[...listed].sort(),differing,
      cves:cves.size,kev:kev.size,observed:seen.size,affected:affected.size,unique:ids.size,observations,disputes,urgent,stale};
  }
  const cveLabel=t=>issue?'Unknown':!t.observed?'Not assessed':t.cves?String(t.cves):t.partial||t.missing?'Unknown':'None reported';
  function summary(images){
    const t=totals(images);
    const div=el('div');
    div.append(metrics([['Images',t.count],['Reported CVEs',cveLabel(t)],
      ['Finding instances',t.instances||'—'],['KEV matches',t.listed.length||(!t.cves?'—':t.checked<t.cves?'Unknown':'None listed')],['Report priority',t.priority||'—']]));
    if(t.cves){
      const source=t.revision;
      const coverage=details('Public intelligence · '+t.checked+' of '+t.cves+(t.cves===1?' CVE':' CVEs')+' checked against KEV',
        note('KEV listings in saved reports · '+t.kev+'. Public research adds no scanner votes. Missing matches cannot establish safety.'));
      if(source)coverage.append(
        note('Signed research · '+t.matched+' matched · expires '+stamp(source.expires)),
        note(source.kev?'CISA Known Exploited Vulnerabilities · published '+stamp(source.kev.published):'No approved KEV catalog in this revision.'));
      else coverage.append(note(t.expired?'Research is outside its validity window. Refresh to recalculate priority.':'No approved research available for this view.'));
      if(t.listed.length)coverage.append(note('Exploitation documented globally · '+t.listed.join(', ')+'. Application exposure is separate.'));
      if(t.differing.length)coverage.append(note('Reported as listed but absent from the matched catalog · '+t.differing.join(', ')+'. Preserve both sources and compare publication dates.'));
      if(source)coverage.append(details('Source fingerprints',note('Research retrieved '+stamp(source.retrieved)),
        el('code','Revision SHA-256 · '+source.sha256),...(source.kev?[note('Catalog SHA-256'),el('code',source.kev.sha256)]:[])));
      if(t.expired||t.differing.length)div.append(badge(t.expired?'Refresh intelligence':'KEV sources differ',true));
      div.append(coverage);
    }
    if(t.stale||t.partial)div.append(note('Earlier findings remain in image history. Missing or partial observations cannot establish remediation.'));
    if(t.observed)div.append(details('Observed scope and disagreements',
      note(t.unique+' distinct advisories · '+t.affected+' affected repository images · '+t.observations+
        ' observations · '+t.disputes+' disputes · '+t.urgent+' urgent instances'),
      note('Saved observations only. Open a finding for placement priority. A smaller count does not establish remediation.')));
    if(t.stale)div.append(badge('Older than 24 hours · reassessment needed',true));
    if(t.example)div.append(badge('Includes synthetic evidence',true));
    div.append(note(issue||[
      t.missing+(t.missing===1?' image':' images')+' without a matching assessment',t.partial+(t.partial===1?' partial report':' partial reports'),
      t.last?'Last capture '+stamp(t.last):'No matching capture'
    ].join(' · ')));
    return div;
  }
  async function sync(){
    const request=++generation;
    clearTimeout(researchExpiry);
    index=new Map();
    issue='Checking saved assessments…';
    reset();
    redraw();
    try {
      const rows=await api('image-history');
      if(request!==generation)return;
      // Most recently submitted first for equal capture times.
      rows.sort((a,b)=>Date.parse(b.captured)-Date.parse(a.captured));
      for(const r of rows){
        if(!index.has(r.manifest))index.set(r.manifest,[]);
        index.get(r.manifest).push(r);
      }
      // Every row in a replay shares a single pinned revision. Recalculate
      // the visible summary at expiry without starting a new assessment.
      const research=rows.find(r=>r.research)?.research;
      const delay=Date.parse(research?.expires)-Date.now();
      if(delay>0)researchExpiry=setTimeout(()=>{
        if(request===generation&&!state?.record)redraw();
      },Math.min(delay,86400000));
      issue='';
    }catch(e){
      if(request!==generation)return;
      issue='Saved assessments unavailable. '+e.message;
    }
    redraw();
  }
  function reset(){clearTimeout(expiry);state=null;opened++;}
  function open(repo,img){
    state={repo,img,record:null,filter:'',offset:0,component:null,finding:null};
    draw(true);
  }
  function crumbs(){
    const s=state;
    const bar=group(button('Repositories',()=>{reset();back();}),
      button(s.repo,()=>{reset();redraw();}),
      button(s.img.tag+' · '+short(s.img.digest),()=>open(s.repo,s.img)));
    bar.setAttribute('role','navigation');
    bar.setAttribute('aria-label','Registry path');
    if(s.record){
      bar.append(button(s.record.application,()=>{s.component=null;s.finding=null;draw(true);}));
      if(s.component)bar.append(button(s.component.label,()=>{s.finding=null;draw(true);}));
      if(s.finding)bar.append(el('strong',s.finding.f.advisory));
    }
    return bar;
  }
  function linkForm(s,r){
    const x=scope(s.img);
    const section=details('Associate this report');
    const reason=el('input');
    reason.maxLength=160;
    const label=el('label','Why does this report apply?');
    label.append(reason);
    const msg=note('');
    msg.setAttribute('role','status');
    const submit=button('Confirm association',async()=>{
      if(!reason.value.trim()){msg.textContent='Enter a review reason without secrets.';return;}
      submit.disabled=true;
      try{
        const img=s.img;
        await api('image-history',{version:1,registry:x.registry,authority:x.authority,repository:x.repository,
          capture:x.capture,image:{digest:img.digest,tag:img.tag,platform:img.platform,index:img.index},
          job:r.job,profile:r.profile,snapshot:r.snapshot,reason:reason.value.trim()});
        if(state!==s)return;
        await sync();
        if(!state&&eligible(img))open(s.repo,img);
      }catch(e){msg.textContent=e.message;submit.disabled=false;}
    });
    section.append(note(x.registry+' · '+x.authority+'/'+s.repo+':'+s.img.tag+' · '+s.img.platform+' · capture '+x.capture),
      el('code',r.manifest),note('Profile '+r.profile+' · '+r.application+' · '+stamp(r.captured)),
      el('code',r.snapshot),note('Confirm this exact scope. This records your review of a supplied claim. Signature and independent coverage remain unverified.'),label,submit,msg);
    return section;
  }
  function historyLinks(panel,s){
    const x=scope(s.img);
    if(!eligible(s.img))return;
    for(const group of index.values())for(const r of group)for(const link of r.links||[]){
      if(link.registry!==x.registry||link.authority!==x.authority||link.repository!==s.repo||
          link.image.tag!==s.img.tag||link.current||link.latest!==x.capture)continue;
      panel.append(details('Historical mapping · '+link.image.platform+' · '+stamp(r.captured),
        el('code',link.image.digest),note('Capture '+link.capture+' · '+r.application+' · excluded from current scope'),
        reportLink({...r,link},'view','Historical report ↗')));
    }
  }
  function draw(focus=false){
    if(!state)return false;
    clearTimeout(expiry);
    const s=state, img=s.img;
    const panel=el('div','','imageReview');
    box.replaceChildren(crumbs(),panel);
    const title=el('h3',s.finding?'Vulnerability review':s.component?'Component findings':s.record?'Software components':'Image assessments');
    title.tabIndex=-1;
    panel.append(title);
    if(s.record)panel.append(badge(s.record.example?'Synthetic evidence':s.record.origin,s.record.example));
    if(s.record){
      const l=s.record.link;
      if(l)panel.append(details(l.profile?'Analyst mapping · unsigned':'Offline worker mapping · unsigned',note(l.authority+'/'+l.repository+' · capture '+l.capture+' · '+stamp(l.at)+' · '+l.actor),
        note(l.reason),note((l.profile?'Profile '+l.profile:'Request SHA-256')+' · '+l.revision),note('Source SHA-256 '+l.source),note('Snapshot SHA-256 '+l.snapshot)));
      else panel.append(badge('Unbound claim · no registry authority',true));
      if(aged(s.record))panel.append(badge('Historical observations only',true));
      const w=s.p.workload_context;
      if(w){
        if(w.safeguards?.length)panel.append(details('Configuration risks · '+w.safeguards.length,
          note('Based on the signed workload review. These recommendations are separate from vulnerability counts and compliance decisions.'),
          ...w.safeguards.map(a=>details(a.title,note(a.observed||a.title),note(a.risk),note(a.action),note(a.impact),note(a.verify),
            ...(a.rollback?[note(a.rollback)]:[]),...(a.rule==='seccomp'&&w.seccomp_preview?[preview(w.seccomp_preview)]:[]),note(a.source.reference+' · '+a.source.revision)))));
        const grants=w.permissions?.join(', ')||'Unknown';
        panel.append(details('Signed workload context · '+w.cluster+' / '+w.namespace,
          note(w.application+' · service '+(w.service||'unknown')+' · '+w.scope.platform),
          note('Pod '+w.pod_uid+' · '+w.container+' · revision '+w.revision),
          note('Exposure '+(w.exposure||'unknown')+' · business impact '+(w.business_impact||'unknown')+' · data '+(w.data_classification||'unknown')),
          note('Service account '+(w.service_account||'unknown')+' · grants '+grants),
          note('Pod host access '+(w.pod_host_access?'observed':'not reported')+' · container privileges '+(w.privileges||'unknown')),
          note('Dependent services · '+(w.dependent_services?.join(', ')||'unknown')),
          note('Pod inventory '+stamp(w.pod_observed_at)+' · '+w.inventory_sha256),
          note('Operator '+w.operator_sha256+' · policy '+w.policy_sha256),
          note('Reviewer '+w.reviewer+' · '+w.evidence_ref+' · '+stamp(w.observed_at)),
          note('Key '+w.reviewer_sha256+' · review '+w.document_sha256),
          note('Checked '+stamp(w.checked_at)+' · expires '+stamp(w.valid_until)+'. Scanner coverage remains independently unverified.')));
      }else panel.append(note(s.p.context_notice||'Runtime identity and exposure unknown.'));
      // Report, signed placement and association can have different clocks.
      // Do not leave derived repair advice active past the first boundary.
      const research=s.p.public_research;
      const limits=[];
      if(w)limits.push([Date.parse(w.valid_until),'Workload review expired.']);
      if(l)limits.push([Date.parse(l.due),'Registry mapping expired.']);
      if(research)limits.push([Date.parse(research.expires),'Public research expired.']);
      if(limits.length){
        const [until,reason]=limits.sort(([a],[b])=>a-b)[0];
        const delay=until-Date.now();
        const invalid=limits.some(([at])=>!Number.isFinite(at))||research&&!(Date.parse(research.retrieved)<=Date.now());
        const expire=()=>{
          if(state!==s||!panel.isConnected)return;
          panel.replaceChildren(badge((invalid?'Check review timestamps.':reason)+' Reload to reassess.',true),
            button('Return to image',()=>open(s.repo,img)));
        };
        if(invalid||delay<=0){expire();return true;}
        expiry=setTimeout(expire,Math.min(delay,2147483647));
      }
    }
    if(focus)title.focus();
    if(s.finding)finding(panel,s);
    else if(s.component)component(panel,s);
    else if(s.record)components(panel,s);
    else {
      panel.append(note(s.repo+' · '+img.tag+' · '+img.platform),el('code',img.digest));
      if(img.index)panel.append(note('Image index '+img.index));
      panel.append(summary([img]),group(button('Import reports for this digest',()=>combine(img.digest))));
      historyLinks(panel,s);
      const all=index.get(img.digest)||[], history=records(img);
      if(all.length!==history.length)panel.append(note('Excluded '+(all.length-history.length)+' conflicting platform records. Review them in History.'));
      const claims=details('Unbound reports for separate review');
      claims.open=scope(img).offline;
      if(!history.length)panel.append(note('No usable assessment linked. A tag or inventory cannot establish vulnerability status.'));
      else panel.append(note('Saved evidence only. Capture time and database labels do not verify freshness. Each assessment retains its own scope.'));
      if(history.length&&!history.some(r=>linkFor(img,r)))panel.append(note('No authorized association. Matching claims are available for separate review only.'));
      for(const record of history){
        const r={...record,link:linkFor(img,record)};
        const entry=el('article');
        const partial=r.complete<r.engines.length;
        entry.append(group(button(r.application,()=>choose(s,r,entry)),badge(r.inventory_only?'Inventory only':partial?'Partial':'Reports present',partial)),
          note(r.origin+' · '+stamp(r.captured)+' · '+(r.platform||'Platform unverified')+(r.profile?' · '+r.profile:'')),
          note(r.complete+' of '+r.engines.length+' complete · '+r.engines.join(', ')+' · '+(r.instances?r.instances+' finding instances':'No findings established')+
            (r.disputes?' · '+r.disputes+(r.disputes===1?' disagreement':' disagreements'):'')));
        if(r.approval_expires)entry.append(note('Worker evidence expires '+stamp(r.approval_expires)));
        if(r.link)entry.prepend(badge(r.profile?'Analyst mapping · unsigned':'Offline worker mapping · unsigned'));
        else{
          entry.prepend(badge('Unbound claim',true));
          if(r.profile&&eligible(img)&&!r.inventory_only)entry.append(linkForm(s,r));
          else if(!r.profile)entry.append(note('Import with a saved profile to associate this observation.'));
        }
        if(aged(r))entry.append(note('Historical · approval expired or observation outside the 24 hour window.'));
        if(r.example)entry.prepend(badge('Synthetic evidence',true));
        if(r.inventory_only&&r.origin==='Native · OCI inventory'&&!scope(img).offline)
          entry.append(inventoryRecheck(el,api,r.job,r.manifest));
        if(r.link&&!r.profile&&r.origin==='Offline image scan · partial coverage')
          entry.append(engineReview(el,api,r.job,r.manifest,r.link));
        if(r.link)panel.append(entry);
        else claims.append(entry);
      }
      if(claims.childElementCount>1)panel.append(claims);
    }
    return true;
  }
  async function choose(s,r,entry){
    const job=++opened;
    const status=note('Verifying stored results…');
    status.setAttribute('role','status');
    entry.append(status);
    try{
      const p=await api(route(r)+'assessment.json');
      if(job!==opened||s!==state)return;
      const runs=p.coverage.filter(x=>x.asset===r.manifest&&x.application===r.application);
      if(p.snapshot_sha256!==r.snapshot||!matches(s.img,r)||!runs.length||runs.length!==r.engines.length)
        throw Error('The selected capture changed. Refresh the registry.');
      const items=new Map();
      const add=(id,version,name,type)=>{
        const key=JSON.stringify([id,version]);
        if(!items.has(key))items.set(key,{id,version,type,label:(name||id)+' '+version,findings:[]});
        return items.get(key);
      };
      const imported=p.imported_evidence?.find(x=>x.manifest===r.manifest);
      for(const pkg of imported?.packages||[])add(pkg.id,pkg.version,pkg.name,pkg.type);
      const inventory=p.package_inventories?.find(x=>x.manifest===r.manifest);
      for(const pkg of inventory?.packages||[])add(pkg.type+'/'+pkg.name,pkg.version,pkg.name,pkg.type);
      for(const [i,f] of (p.instances||[]).entries()){
        if(f.asset!==r.manifest||f.application!==r.application)continue;
        add(f.component,f.installed).findings.push({f,i});
      }
      if([...items.values()].reduce((n,x)=>n+x.findings.length,0)!==r.instances)throw Error('Finding count changed.');
      Object.assign(s,{record:r,p,runs,imported,inventory,items:[...items.values()]});
      draw(true);
    }catch(e){status.textContent='Unable to verify this report. '+e.message;}
  }
  function applicationPlan(panel,s) {
    const w=s.p.workload_context;
    if(!w||!s.record.link||!s.p.instances?.length)return;
    const historical=aged(s.record)||!(Date.parse(w.valid_until)>Date.now());
    const relevant=new Map();
    s.p.instances.forEach((f,i)=>{
      if(f.asset===s.record.manifest&&f.application===s.record.application)relevant.set(i,f);
    });
    if(!relevant.size)return;
    const groups=new Map(),pending=new Set(),reported=new Set();
    const represented=new Set();
    for(const c of s.p.campaigns||[]){
      const ids=c.finding_indices.filter(i=>relevant.has(i));
      if(!ids.length)continue;
      // A common source file alone does not imply a common change window.
      const joined=w.python_plan&&ids.every(i=>{
        const f=relevant.get(i),e=f.response?.correction?.preview;
        return e&&w.python_plan.files.some(file=>file.sha256===e.sha256);
      });
      const key=joined?JSON.stringify([c.wave,c.window_start,c.window_end,c.requires||[]]):c.id;
      if(!groups.has(key))groups.set(key,{joined,wave:c.wave,rank:0,items:[],advisories:new Set()});
      const g=groups.get(key);
      g.rank=Math.max(g.rank,levels.indexOf(c.security_priority));
      g.items.push({c,ids});
      for(const i of ids){
        represented.add(i);
        g.advisories.add(relevant.get(i).advisory);
      }
    }
    for(const [i,f] of relevant){
      reported.add(f.advisory);
      const o=f.response,fix=o?.correction;
      if(historical||!represented.has(i)||!fix?.target||o.hold||f.conflicting_proposals||
        (w.python_hold&&fix.ecosystem==='pypi')||w.file_repairs?.some(file=>file.hold&&file.input.sha256===o.review?.support?.preview_input?.sha256))pending.add(f.advisory);
    }
    const plan=details('Application remediation plan · '+w.application,
      note(w.cluster+' / '+w.namespace+' · '+w.service+' · '+short(s.record.manifest)),
      metrics([['Distinct advisories',reported.size],['Action groups',groups.size],['Potentially addressed',reported.size-pending.size],['Need separate review',pending.size]]),
      note(historical?'Historical evidence. Refresh the signed review before planning changes.':'Potential coverage requires a reviewed target for every reported occurrence here. Compatibility, approvals and independent verification are outstanding.'),
      ...(pending.size?[note('Separate review · '+[...pending].slice(0,12).join(', ')+(pending.size>12?' …':''))]:[]));
    if(w.python_hold)plan.append(badge('Python change on hold',true),note(w.python_hold));
    if(w.python_plan){
      if(!historical&&!pending.size&&w.repair_sha256){
        const handoff=el('a','Review matching build authorization →');
        handoff.href='#campaigns/'+w.repair_sha256;
        plan.append(handoff);
      }
      plan.append(details('Review coordinated Python inputs',
        ...(w.repair_sha256?[note('Repair SHA-256 '+w.repair_sha256),note('Compare this value with the signed trial for this tenant, platform, original digest, target advisories and exact edits. Matching changes do not grant approval.')]:[]),
        note('Resolve all direct pins together using approved offline wheels. Regenerate the hash lock and check every transitive change. A source preview alone does not verify compatibility.'),
        ...w.python_plan.files.map(f=>note(f.name+' · '+f.edits.length+' proposed · SHA-256 '+f.candidate_sha256))));
    }
    const ordered=[...groups.values()].sort((a,b)=>a.wave-b.wave||b.rank-a.rank);
    let offset=0;
    const list=el('div');
    plan.append(list);
    function page(){
      list.replaceChildren();
      for(const [idx,g] of ordered.slice(offset,offset+8).entries()){
        const title=g.joined?'Resolve Python dependencies together':g.items[0].c.action;
        const action=details((offset+idx+1)+'. '+title+' · '+levels[g.rank]+' · wave '+g.wave,
          note([...g.advisories].join(', ')));
        for(const {c,ids} of g.items){
          const item=details(c.action+' · '+c.change_risk+' change risk',
            note((c.owners||[]).join(', ')||'Unassigned'),
            note(c.window_start?stamp(c.window_start)+' – '+stamp(c.window_end):'Maintenance window pending'),
            ...(c.requires?.length?[note('Prerequisites · '+c.requires.join(', '))]:[]),
            ...(c.holds||[]).map(note),...(c.change_reasons||[]).map(note));
          for(const i of ids){
            const f=relevant.get(i),o=f.response,x=o?.explanation,b=o?.correction;
            const component=s.items.find(v=>v.findings.some(t=>t.i===i));
            const lines=[x?.reason,x?.delay,b?.basis,b?.definition,b?.change,b?.impact,b?.protect,b?.test,b?.recovery,x?.verification];
            item.append(details(f.advisory+' · '+f.component+' '+f.installed,
              ...lines.filter(Boolean).map(note),
              ...(component?[button('Review finding',()=>{s.component=component;s.finding={f,i};draw(true);})]:[])));
          }
          action.append(item);
        }
        list.append(action);
      }
      const controls=group();
      if(offset)controls.append(button('Earlier actions',()=>{offset-=8;page();}));
      if(offset+8<ordered.length)controls.append(button('More actions',()=>{offset+=8;page();}));
      list.append(controls);
    }
    plan.addEventListener('toggle',()=>{if(plan.open&&!list.childNodes.length)page();});
    plan.append(note('Keep the original image and configuration. Test the rebuilt application, compare independent security assessments and verify recovery before approval. This plan authorizes no change.'));
    panel.append(plan);
  }
  function components(panel,s){
    applicationPlan(panel,s);
    const r=s.record;
    panel.append(note(r.application+' · '+r.origin+' · '+stamp(r.captured)),
      group(badge(r.complete+' / '+r.engines.length+' complete',r.complete!==r.engines.length),badge('Feed validity unverified',true),reportLink(r,'view','Full assessment ↗'),reportLink(r,'assessment.json','Export JSON')),
      details('Coverage and original evidence',...s.runs.map(run=>note([run.engine,run.status,run.version,run.feed,run.lineage,run.source_sha256].filter(Boolean).join(' · '))),reportLink(r,'source.json','Download stored input')));
    panel.append(note(s.inventory?'Package inventory only. No vulnerability assessment.':s.imported?.packages?.length?'Reported inventory. Missing observations do not establish safety.':'Showing affected components only. Full inventory unavailable.'));
    const label=el('label','Find a component or vulnerability'),search=el('input');
    search.type='search';search.maxLength=120;search.value=s.filter;label.append(search);
    const list=el('div');
    panel.append(label,list);
    function filter(){
      const q=s.filter.toLowerCase().trim();
      const items=s.items.filter(x=>[x.id,x.label,x.type,...x.findings.map(y=>y.f.advisory)].some(v=>v?.toLowerCase().includes(q)));
      list.replaceChildren(note(items.length+' matching components'));
      for(const x of items.slice(s.offset,s.offset+12)){
        list.append(group(button(x.label,()=>{s.component=x;draw(true);}),note(x.findings.length?x.findings.length+' reported findings':'No finding established')));
      }
      const page=group();
      if(s.offset)page.append(button('Previous components',()=>{s.offset-=12;filter();}));
      if(s.offset+12<items.length)page.append(button('Next components',()=>{s.offset+=12;filter();}));
      list.append(page);
    }
    search.oninput=()=>{s.filter=search.value;s.offset=0;filter();};
    filter();
  }
  function component(panel,s){
    const x=s.component;
    panel.append(note([x.label,x.type,x.id].filter(Boolean).join(' · ')),
      note('Direct and transitive dependencies are unknown unless independently established. Review the original inventory before planning a change.'));
    const scopes=new Set();
    for(const item of x.findings)for(const e of item.f.evidence){
      const p=e.package_scope;
      if(p)scopes.add([p.ecosystem,p.distribution,p.platform,p.stream].join(' · '));
    }
    panel.append(note([...scopes].join(' / ')||'Package architecture, distribution and stream unverified.'),
      note('Source versus binary package and backport status require vendor evidence. '+x.findings.length+' recorded findings.'));
    if(!x.findings.length)panel.append(note('No finding for this component in the selected capture. Coverage may be incomplete.'));
    for(const item of x.findings){
      const f=item.f;
      panel.append(group(button(f.advisory,()=>{s.finding=item;draw(true);}),
        badge(f.review_priority.level,f.review_priority.level==='Urgent'),note(f.review_priority.severity+' severity · '+f.reporting_engines.join(', '))));
    }
  }
  function finding(panel,s){
    const {f,i}=s.finding, q=f.intelligence, rank=f.review_priority, o=f.overlap;
    const disputes=o.disagreements||[], response=f.response, review=response?.review;
    const placement=s.p.workload_context;
    const basis=review?'Signed review · '+review.basis.replaceAll('_',' '):q.confidence==='conflicting'?'Conflicting evidence':q.confidence+' confidence';
    const x=response?.explanation, index=s.p.public_research, record=index?.records?.[f.advisory];
    const terms=s.p.glossary||[];
    const describe=t=>details(t.term,note(t.meaning),note(t.damage),note(t.protection));
    const scenario=terms.find(t=>t.term===x?.term);
    const active=record?.kev_listed||record?.cisa_active||q.exploitation_reported;
    panel.append(group(el('h2',f.advisory),badge(rank.level+' review',rank.level==='Urgent'),badge(rank.severity+' reported severity')),
      note(s.record.application+' · '+f.component+' '+f.installed+' · '+(response?.applicability||q.applicability)+' · '+basis),
      group(el('strong',response?.direction||q.next_step),badge(active?'Exploitation reported':'Exploitation unknown',!!active)),
      note(x?.summary||q.consequence));
    const evidence=details('What is established for this application?',
      note('Technical severity · '+rank.severity+'. This describes potential harm under the reported conditions.'),
      note(active?'Exploitation has been reported elsewhere. That alone cannot establish an incident here.':'No confirmed exploitation signal in the available evidence. Reports may be incomplete.'),
      note(record?.epss!=null?'Global estimate · '+(record.epss*100).toFixed(2)+'% over 30 days. This measures reported exploitation across installations, not the chance this application will be compromised.':'No global likelihood estimate in this record.'),
      note(review?.function_use==='observed'?'A reviewer recorded use of the affected function. The exploitation prerequisites still matter.':
        q.reachability_reported?'A source reports a path to the component. Actual use of the vulnerable feature remains unconfirmed.':'Application reachability remains unverified. Package presence alone cannot establish a usable path.'),
      note(review?.tested_control?'Reviewed protection · '+review.tested_control+' · '+review.test_ref+'. Keep checking the control until a repair is verified.':'No tested protective control recorded for this finding. Suggested controls are temporary measures.'),
      note('Decision · '+rank.level+'. '+(response?.hold||x?.reason||q.next_step)));
    panel.append(evidence);
    if(scenario)panel.append(describe(scenario));
    if(x)panel.append(el('strong','How this could affect the application'),note(x.application),
      el('strong','Why this priority'),note(x.reason),el('strong','Recommended response'),note(x.next));
    const fix=response?.correction;
    if(fix){
      const reviewed=review?.support?.preview_input;
      const crossHold=fix.ecosystem==="pypi"&&placement?.python_hold;
      if(crossHold)panel.append(note(crossHold));
      const file=placement?.file_repairs?.find(v=>v.input.sha256===reviewed?.sha256);
      panel.append(group(el('h3','Recommended remediation'),badge(fix.status,true)),
        note(fix.package+' '+fix.installed+(fix.target?' → '+fix.target:'')),note(fix.basis),
        ...(response.hold?[note(response.hold)]:[]),
        note(fix.status==='Change on hold'?'After review · '+fix.change:fix.change),details('Implementation and rollback',
          el('strong','Build inputs'),note(fix.definition),note(fix.impact),
          ...(fix.preview&&!file?.hold&&!crossHold?[preview(fix.preview)]:[note('Manual review only. No authorized, unambiguous source edit is available.')]),
          el('strong','Validate the candidate'),note(fix.test),note(q.verification),
          el('strong','Recovery'),note(fix.recovery)));
      const replacement=response.replacement_check;
      if(projects && ['npm','maven','pypi'].includes(fix.ecosystem) && fix.package && fix.installed && !response.hold && !crossHold && !f.conflicting_proposals && !replacement?.total){
        panel.append(button('Open project review',()=>projects.start(fix.ecosystem,fix.package,fix.installed,review?.support && fix.status!=='Change on hold'?fix.target:'',f.advisory)));
      }
      if(replacement){
        const conflicts=replacement.conflicts||[];
        panel.append(details('Replacement review · '+replacement.version,
          note(replacement.basis+' · '+fix.package+' '+replacement.version),
          note(conflicts.length?'This version appears in affected or conflicting records. Keep the change on hold. '+conflicts.join(', ')+(replacement.total>conflicts.length?' (first eight of '+replacement.total+')':''):
            'No additional conflict found in the approved package records. This comparison cannot establish current support, compatibility or a fix.'),
          note('Research revision '+index.sha256+' · expires '+stamp(index.expires))));
      }
      if(file){
        const changes=!crossHold&&file.candidate;
        const names=new Map();
        for(const item of s.p.instances){
          const c=item.response?.correction;
          if(c?.preview?.sha256===file.input.sha256)names.set(c.preview.byte_offset,c.package);
        }
        panel.append(details('File repair · '+file.input.name,
          note(file.advisories.length+(file.advisories.length===1?' distinct advisory':' distinct advisories')+' · '+file.campaign_ids.length+(file.campaign_ids.length===1?' linked campaign':' linked campaigns')),
          note(file.advisories.join(', ')),
          ...(changes?[
            note('Untested candidate · '+changes.edits.length+(changes.edits.length===1?' unique edit':' unique edits')),
            ...changes.edits.map(e=>group(el('strong',names.get(e.byte_offset)||'Version'),note(e.before+' → '+e.after))),
            details('Verify file and edit locations',
              note('Original SHA-256 '+file.input.sha256),
              ...changes.edits.map(e=>note('Byte '+e.byte_offset+' · '+e.before+' → '+e.after)),
              note('Combined SHA-256 '+changes.candidate_sha256)),
            note('Test all changes together against the approved source. Check lock files, review unrelated changes and repeat each affected transaction before requesting approval.')
          ]:[note(file.hold)])));
      }
      if(fix.protect)panel.append(note('Temporary protection · '+fix.protect));
    }else if(response?.recommendations?.length)panel.append(note('While testing · '+response.recommendations[0]));
    panel.append(note([response?.freshness,placement?.exposure&&'Exposure '+placement.exposure,placement?.business_impact&&'Business impact '+placement.business_impact].filter(Boolean).join(' · ')),
      details('Priority evidence',
        note(x?'Investigation · '+x.investigation+' · Repair · '+x.repair:rank.level),
        ...rank.reasons.map(note),
        note(placement?.public_epss_threshold?'Public EPSS threshold '+(placement.public_epss_threshold*100)+'%':'The report priority is a floor. Missing data cannot establish low risk.')));
    if(x?.advice)panel.append(details('Protection and repair options',
      note('If the affected product and conditions apply'),el('strong','Reduce exposure now'),note(x.advice.protect),
      el('strong','Prepare a lasting repair'),note(x.advice.repair),note('Temporary limits cannot close this finding. Independent verification and approval are required.')));
    if(x)panel.append(details('What to do and when',el('strong','If you wait'),note(x.delay),
      note('Check dependency and interface changes. If a restart interrupts requests, plan a window and test restoration of the original artifact.'),
      note('If a supported targeted update is unavailable, compare a maintained base image, removal of an unused dependency or a supported application upgrade.')));
    const technical=details('Sources, confidence and metric definitions',
      note([x?.source,x?.limit,s.p.research_notice].filter(Boolean).join(' · ')||'Public record matched by exact identifier.'),
      note('Historical examples describe the public issue. Only scoped evidence can establish applicability to this build.'));
    if(record)technical.append(
      note('CVE Program · '+record.source+' · published '+stamp(record.published)+' · updated '+stamp(record.updated)+' · SHA-256 '+record.sha256),
      note('Signed research · retrieved '+stamp(index.retrieved)+' · expires '+stamp(index.expires)+' · revision '+index.sha256),
      note('Signer '+index.signer_sha256),
      note(record.nvd_sha256?'NVD · '+stamp(record.nvd_modified)+' · SHA-256 '+record.nvd_sha256:'No supplementary NVD record'),
      note(index.kev?'KEV · '+(record.kev_listed?'Listed':'No match in snapshot')+' · '+stamp(index.kev.published)+' · '+index.kev.sha256:'Check KEV currency separately.'),
      note(index.epss?'EPSS · '+(record.epss!=null?(record.epss*100).toFixed(2)+'%':'Score unavailable')+' · '+stamp(index.epss.published)+' · '+index.epss.sha256:'Check EPSS currency separately.'),
      note(record.cisa_active?'CISA reported active exploitation on '+stamp(record.cisa_active)+'. This is independent of a local incident determination.':'No active CISA assessment established from this record.'),
      note([...(record.weaknesses||[]),...(record.vectors||[])].join(' · ')||'No supported public weakness or severity vector.'));
    technical.append(
      note('CVSS describes technical harm under stated conditions. Network access may be internal. Required privileges and user interaction are separate prerequisites.'),
      note('EPSS estimates the chance that exploitation will be observed globally over 30 days. It cannot predict a compromise here.'),
      note('A CISA KEV listing means exploitation has been documented. Confirm local exposure promptly.'),
      note('Reachability describes whether a path to affected code was established. Loading a package alone cannot show the affected function ran.'),
      note('VEX records a publisher’s claim about one product. Check identity, version, justification and authority before relying on it.'),
      note('Complete sources reporting this finding · '+o.complete_reporting_engines+' · Coverage '+o.complete_engines+' of '+o.expected_engines+
        (disputes.length?' · Disagreement on '+disputes.join(', '):'')),
      note('Agreement is supporting evidence. Silence cannot prove absence.'));
    panel.append(technical);
    const c=x?x.conditions:q.conditions;
    panel.append(details('Potential consequences and conditions',note(q.mechanism),
      note(x?.conditions_text||(c?'The severity assessment assumes '+c.attack_vector+' access. '+(c.privileges_required==='none'?'No prior account permissions are assumed.':'It requires '+c.privileges_required+' privileges.')+' '+(c.user_interaction==='none'?'It does not require a user to take action.':'A user must interact with the affected feature.'):'Exploitation prerequisites are unverified.')),
      note(c?'Potential for information loss · '+c.confidentiality+' · unauthorized changes · '+c.integrity+' · service disruption · '+c.availability:'Resolve missing or conflicting conditions before relying on impact estimates.'),
      note([q.exploitation_reported?'Exploitation reported':'Exploitation unknown',q.reachability_reported?'Reachability reported':'Reachability unknown',q.incident_review?'Incident review required':'No incident determination'].join(' · ')),
      ...(response?.effects||[]).map(note),
      note('Effects are conditional. A reported severity or a service permission does not establish compromise, effective data access or node control.'),
      note('Confirm exposure and reduce unnecessary access while a fix is evaluated. Verify residual risk again if the control or deployment changes.'),
      reportLink(s.record,'source.json','Review original observations')));
    if(terms.length)panel.append(details('Other security terms',note('Reference only. These are not findings for this workload.'),...terms.filter(t=>t!==scenario).map(describe)));
    const match=response?.package_match;
    if(record?.sources?.length){
      panel.append(details('Package advisory comparison',
        note(match?[match.package,match.version,match.state].join(' · '):'No exact supported source match. Confirm the source name, release and installed version.'),
        ...(match?.introduced_boundary?[note('This release is listed from '+match.introduced_boundary+'. Earlier builds need their own evidence.')]:[]),
        ...(match?.no_fix_listed?[note('The paired advisories list no fix for this range. Keep temporary protections in place and reassess when the feed changes.')]:[]),
        note(match?.fixed_boundary?'First fixed boundary for this advisory · '+match.fixed_boundary+'. Check current vendor support and later advisories before selecting a target.':'A supported correction requires separate review.'),
        note('A version comparison cannot establish closure. OSV and the upstream advisory may share the same source.'),
        ...record.sources.map(v=>note([v.id,stamp(v.modified),v.total_ranges?v.supported_ranges+' of '+v.total_ranges+' supported package entries':'Reviewed advisory reference',v.sha256].join(' · ')))));
    }
    if(placement)panel.append(details('Workload safeguards',
      note('Network policies · inbound '+(placement.ingress_policy||'unknown')+' · outbound '+(placement.egress_policy||'unknown')+'. Selection alone cannot show which requests are blocked.'),
      note('Mounted storage · '+(placement.storage_access||'unknown')+' · Mounted secret · '+(placement.secret_mount_observed?'observed':'unknown')),
      note('Extra permissions · '+(placement.added_capabilities?.join(', ')||'unknown')+' · System call filtering · '+(placement.seccomp||'unknown')+' · SELinux · '+(placement.selinux||'unknown')),
      note(placement.evidence_ref+' · Observed '+stamp(placement.observed_at)+' · Valid until '+stamp(placement.valid_until))));
    if(review)panel.append(details('Applicability evidence',note(review.rationale),note(review.evidence_ref),note('Scope '+[review.package_scope.ecosystem,review.package_scope.distribution,review.package_scope.platform,review.package_scope.stream].join(' · ')),
      note('Original assessment · '+q.applicability+' · '+q.confidence),
      note('The signature authenticates the reviewer. Vendor provenance and independent closure require separate checks.'),
      note('Binary '+review.component+' '+review.installed+' · source '+(review.source_package?review.source_package+' '+review.source_version:'unknown')),
      note('Dependency '+(review.dependency||'unknown')+' · function use '+(review.function_use||'unknown')),
      note(review.test_ref?'Reviewer-tested control · '+review.tested_control+' · '+review.test_ref:'Control effectiveness unknown')));
    if(response)panel.append(details('Defensive measures to evaluate',
      note('Recommendations only. Confirm applicability with the workload owner.'),
      ...response.recommendations.map(note),
      note('Temporary protection leaves residual risk. Reassess after configuration changes and before evidence expires.')));
    const observations=details('Scanner observations · '+f.evidence.length,note('These sources reported the same advisory and component · '+f.reporting_engines.join(', ')+'. Check shared sources and differing claims before relying on a repair.'));
    panel.append(observations);
    for(const e of f.evidence){
      const a=e.context?.advisory_evidence;
      observations.append(details(e.engine+' · '+(e.disposition||'Observation')+' · '+(e.severity||'Severity unknown'),
        note(['Observation '+e.ordinal,stamp(s.record.captured),e.source_advisory,e.run_status,e.impact,e.rationale,e.proposal].filter(Boolean).join(' · ')),
        note([e.context?.kev&&'KEV '+e.context.kev,e.context?.exposure,e.context?.privileges,e.context?.blast_radius,e.epss!=null?'EPSS '+(e.epss*100).toFixed(2)+'%':'',a?.evidence_ref,a?.observed_at,a?.cwe,a?.cvss_vector,a?.maturity,a?.fix_path,a?.control].filter(Boolean).join(' · ')||'No additional context supplied.')));
    }
    for(const v of s.imported?.statements||[]){
      if(v.advisory===f.advisory)observations.append(note('Unverified VEX · '+v.status+' · '+v.author+' · '+v.at+' · No automatic suppression.'));
    }
    const plan=s.p.campaigns?.find(x=>x.finding_indices.includes(i));
    panel.append(el('h3','Remediation'),note(f.conflicting_proposals?'Conflicting repairs. Resolve applicability before testing.':response?.hold||f.proposal||q.next_step));
    if(plan)panel.append(note([plan.action,plan.change_risk+' change risk',plan.workloads.length+(plan.workloads.length===1?' workload':' workloads'),...(plan.holds||[])].join(' · ')));
    if(plan)panel.append(details('Campaign and change constraints',
      note('Potential benefit · '+plan.advisories.length+' distinct advisories across '+plan.workloads.length+' workloads. No verified closures.'),
      note('Advisories · '+plan.advisories.join(', ')),
      note('Owners · '+(plan.owners?.join(', ')||'Unassigned')),
      ...(plan.requires?.length?[note('Review first · '+plan.requires.join(', '))]:[]),
      ...(plan.validation?[note(plan.validation),note(plan.approval)]:[]),
      note([plan.id,'Wave '+plan.wave,plan.security_priority,...(plan.change_reasons||[])].filter(Boolean).join(' · ')),
      note((plan.window_start?stamp(plan.window_start)+' – '+stamp(plan.window_end):'No confirmed maintenance window'))));
    if(!plan)panel.append(note('No matching plan. Hold for review and check interim controls.'));
    panel.append(details('How to verify the repair',...(x?.verification?[note(x.verification)]:[]),note(q.verification),note('Package installation alone cannot close the issue. Publication and deployment are disabled.')));
    panel.append(note('Trial, qualification and recovery evidence unconfirmed. A proposed fix is not installed evidence. Temporary controls leave residual risk.'));
    const task=el('div');
    panel.append(task,group(reportLink(s.record,'view','Full evidence ↗'),reportLink(s.record,'assessment.json','Export assessment')));
    async function refreshDecision(){
      task.replaceChildren(note('Checking the assessment decision ledger…'));
      try{
        const data=await api('campaigns');
        if(s.record.link)await api(route(s.record)+'history.json');
        const row=(data.rows||[]).find(t=>t.job===s.record.job&&t.index===i);
        if(!row||!['asset','application','component','installed','advisory','kind'].every(k=>row[k]===f[k]))throw Error('No matching campaign task. Open the assessment for evidence.');
        const card=taskCard({...row,priority:rank.level,held:row.held||!!plan?.holds?.length});
        for(const link of card.querySelectorAll('a')){if(s.record.link&&link.getAttribute('href')==='/local/report/'+s.record.job+'/view#task-'+i)
            link.href='/local/'+route(s.record)+'view#task-'+i;
          else if(s.record.link){link.remove();continue;}
          link.target='_blank';link.rel='noopener';}
        task.replaceChildren(card,button('Refresh decision',refreshDecision));
      }catch(e){task.replaceChildren(note('Decision unavailable. '+e.message),button('Retry decision',refreshDecision));}
    }
    refreshDecision();
  }
  return {sync,reset,draw,open,summary,totals,cveLabel,records};
}

// Compare observations within the same authorized registry only. A tag can
// reference many platforms and a new alias can point to an existing digest.
function compareRegistry(item,pair,now){
  const valid=r=>r?.data?.state==='connected' && r.data.id===item.data.id &&
    r.data.host===item.data.host && Array.isArray(r.data.repositories) &&
    r.data.repositories.length<=256 && Number.isSafeInteger(r.seq) && r.seq>0;
  if(!valid(item)||pair?.length!==2||!pair.every(valid)||
     pair[0].seq!==item.seq||pair[1].seq>=item.seq||Date.parse(item.due)<=now||
     !Number.isFinite(Date.parse(item.due))||pair[0].at!==item.at||pair[0].due!==item.due||
     !(Date.parse(pair[1].at)<=Date.parse(item.at)))return null;
  function inventory(row){
    const pins=new Map(), repos=new Set(),digest=/^sha256:[a-f0-9]{64}$/;
    for(const repo of row.data.repositories){
      if(repo.state!=='connected'||!repo.name||repos.has(repo.name)||
         !Array.isArray(repo.images)||repo.images.length>256)return null;
      repos.add(repo.name);
      for(const img of repo.images){
        const id=JSON.stringify([repo.name,img.tag,img.platform]);
        if(pins.has(id)||!img.tag||!img.platform||!digest.test(img.digest)||
            (img.index!==undefined&&!digest.test(img.index)))return null;
        pins.set(id,{img,repo:repo.name});
      }
    }
    return pins;
  }
  const previous=inventory(pair[1]),recorded=inventory(pair[0]),current=inventory(item);
  if(!previous||!recorded||!current||recorded.size!==current.size)return null;
  const rows=[];
  for(const [id,{img,repo}] of current){
    const old=previous.get(id)?.img, copy=recorded.get(id)?.img;
    if(!copy||img.digest!==copy.digest||img.index!==copy.index)return null;
    previous.delete(id);
    const label=!old?'New observation':old.digest!==img.digest?'Moved tag':old.index!==img.index?'Index changed':'';
    if(label)rows.push({label,img,repo,old});
  }
  return {rows,missing:previous.size};
}
