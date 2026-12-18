'use strict';
// Uses only authenticated local report endpoints. Registry exports stay in
// this page. No registry string is ever used as a URL or an authorization.
function imageReview({el, api, taskCard, box, redraw, back, combine}) {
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
  const metrics=items=>{
    const list=el('dl','','imageMetrics');
    for(const [title,value] of items){
      const stat=el('div');
      stat.append(el('dt',title),el('dd',String(value)));
      list.append(stat);
    }
    return list;
  };
  const reportLink=(record,file,label)=>{
    const a=el('a',label);
    a.href='/local/report/'+record.job+'/'+file;
    a.target='_blank';
    a.rel='noopener';
    return a;
  };
  let index=new Map(), issue='Checking saved assessments…', generation=0;
  let state=null, opened=0;
  const matches=(img,r)=>!r.platform_conflict&&(!r.platform||r.platform===img.platform);
  function records(img){return (index.get(img.digest)||[]).filter(r=>matches(img,r));}
  // Count one latest report per application and manifest. Retain earlier
  // reports separately, even if a later import has fewer selected engines.
  function totals(images){
    const latest=new Map(), unique=new Map(), blocked=new Set();
    for(const img of images){
      const k=img.digest;
      if(unique.has(k)&&unique.get(k)!==img.platform)blocked.add(k);
      unique.set(k,img.platform);
    }
    let example=false, missing=0, partial=0, instances=0, priority=0, last=0;
    const cves=new Set(), kev=new Set();
    for(const [digest,platform] of unique){
      if(blocked.has(digest)){missing++;continue;}
      const kept=records({digest,platform}).filter(r=>!r.inventory_only);
      if(!kept.length){missing++;continue;}
      for(const r of kept){
        const key=JSON.stringify([digest,r.application]);
        // Example records cannot displace operational records.
        if(!latest.has(key)||latest.get(key).example&&!r.example)latest.set(key,r);
      }
    }
    for(const r of latest.values()){
      if(r.example)example=true;
      if(r.complete<r.engines.length)partial++;
      last=Math.max(last,Date.parse(r.captured));
      priority=Math.max(priority,levels.indexOf(r.priority));
      instances+=r.instances;
      for(const id of r.cves||[])cves.add(id);
      for(const id of r.kev||[])kev.add(id);
    }
    return {example,count:unique.size, missing,partial,instances, priority:levels[priority], last,
      cves:cves.size,kev:kev.size, observed:latest.size};
  }
  const cveLabel=t=>issue?'Unknown':!t.observed?'Not assessed':t.cves?String(t.cves):t.partial||t.missing?'Unknown':'None reported';
  function summary(images){
    const t=totals(images);
    const div=el('div');
    div.append(metrics([['Images',t.count],['Reported CVEs',cveLabel(t)],
      ['Finding instances',t.instances||'—'],['KEV listed',t.kev||'—'],['Highest priority',t.priority||'—']]));
    if(t.example)div.append(badge('Includes synthetic evidence',true));
    div.append(note(issue||[
      t.missing+' images without a matching assessment',t.partial+' partial reports',
      t.last?'Last capture '+stamp(t.last):'No matching capture'
    ].join(' · ')));
    return div;
  }
  async function sync(){
    const request=++generation;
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
      issue='';
    }catch(e){
      if(request!==generation)return;
      issue='Saved assessments unavailable. '+e.message;
    }
    redraw();
  }
  function reset(){state=null;opened++;}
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
  function draw(focus=false){
    if(!state)return false;
    const s=state, img=s.img;
    const panel=el('div','','imageReview');
    box.replaceChildren(crumbs(),panel);
    const title=el('h3',s.finding?'Vulnerability review':s.component?'Component findings':s.record?'Software components':'Image assessments');
    title.tabIndex=-1;
    panel.append(title);
    if(s.record)panel.append(badge(s.record.example?'Synthetic evidence':s.record.origin,s.record.example));
    if(focus)title.focus();
    if(s.finding)finding(panel,s);
    else if(s.component)component(panel,s);
    else if(s.record)components(panel,s);
    else {
      panel.append(note(s.repo+' · '+img.tag+' · '+img.platform),el('code',img.digest));
      if(img.index)panel.append(note('Image index '+img.index));
      panel.append(summary([img]),group(button('Import reports for this digest',()=>combine(img.digest))));
      const all=index.get(img.digest)||[], history=records(img);
      if(all.length!==history.length)panel.append(note('Excluded '+(all.length-history.length)+' conflicting platform records. Review them in History.'));
      if(!history.length)panel.append(note('No usable assessment linked. A tag or inventory cannot establish vulnerability status.'));
      else panel.append(note('Saved evidence only. Capture time and database labels do not verify freshness. Each assessment retains its own scope.'));
      for(const r of history){
        const entry=el('article');
        const partial=r.complete<r.engines.length;
        entry.append(group(button(r.application,()=>choose(s,r,entry)),badge(r.inventory_only?'Inventory only':partial?'Partial':'Reports present',partial)),
          note(r.origin+' · '+stamp(r.captured)+' · '+(r.platform||'Platform unverified')+(r.profile?' · '+r.profile:'')),
          note(r.complete+' of '+r.engines.length+' complete · '+r.engines.join(', ')+' · '+(r.instances?r.instances+' finding instances':'No findings established')+
            (r.disputes?' · '+r.disputes+(r.disputes===1?' disagreement':' disagreements'):'')));
        if(r.example)entry.prepend(badge('Synthetic evidence',true));
        panel.append(entry);
      }
    }
    return true;
  }
  async function choose(s,r,entry){
    const job=++opened;
    const status=note('Verifying stored results…');
    status.setAttribute('role','status');
    entry.append(status);
    try{
      const p=await api('report/'+r.job+'/assessment.json');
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
  function components(panel,s){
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
    if(!x.findings.length)panel.append(note('No finding for this component in the selected capture. Coverage may be incomplete.'));
    for(const item of x.findings){
      const f=item.f;
      panel.append(group(button(f.advisory,()=>{s.finding=item;draw(true);}),
        badge(f.review_priority.level,f.review_priority.level==='Urgent'),note(f.review_priority.severity+' severity · '+f.reporting_engines.join(', '))));
    }
  }
  function finding(panel,s){
    const {f,i}=s.finding, q=f.intelligence, rank=f.review_priority, o=f.overlap;
    const disputes=o.disagreements||[];
    panel.append(group(el('h2',f.advisory),badge(rank.level+' priority',rank.level==='Urgent'),badge(rank.severity+' severity')),
      note(s.record.application+' · '+f.component+' '+f.installed+' · '+q.applicability+' · '+q.confidence+' confidence'),
      el('strong','Why this priority'),note(rank.reasons.join(' ')),
      note(o.complete_reporting_engines+' complete sources reporting · '+o.complete_engines+' of '+o.expected_engines+' complete'+
        (disputes.length?' · Disagreement on '+disputes.join(', '):'')),
      note('Agreement is supporting evidence. Silence cannot prove absence.'));
    const c=q.conditions;
    panel.append(details('Potential consequences and conditions',note(q.mechanism),note(q.consequence),
      note(c?'Vector '+c.attack_vector+' · privileges required '+c.privileges_required+' · user interaction '+c.user_interaction+' · confidentiality '+c.confidentiality+' · integrity '+c.integrity+' · availability '+c.availability:'Exploitation prerequisites are unverified.'),
      note([q.exploitation_reported?'Exploitation reported':'Exploitation unknown',q.reachability_reported?'Reachability reported':'Reachability unknown',q.incident_review?'Incident review required':'No incident determination'].join(' · ')),
      note('Application privileges, data access and downstream impact require workload evidence.')));
    for(const e of f.evidence){
      const a=e.context?.advisory_evidence;
      panel.append(details(e.engine+' · '+(e.disposition||'Observation')+' · '+(e.severity||'Severity unknown'),
        note([e.source_advisory,e.run_status,e.impact,e.rationale,e.proposal].filter(Boolean).join(' · ')),
        note([e.context?.kev&&'KEV '+e.context.kev,e.context?.exposure,e.context?.privileges,e.context?.blast_radius,e.epss!=null?'EPSS '+e.epss:'',a?.evidence_ref,a?.observed_at,a?.fix_path,a?.control].filter(Boolean).join(' · ')||'No additional context supplied.')));
    }
    for(const v of s.imported?.statements||[]){
      if(v.advisory===f.advisory)panel.append(note('Unverified VEX · '+v.status+' · '+v.author+' · '+v.at+' · No automatic suppression.'));
    }
    const plan=s.p.campaigns?.find(x=>x.finding_indices.includes(i));
    panel.append(el('h3','Remediation'),note(f.conflicting_proposals?'Conflicting repairs. Resolve applicability before testing.':f.proposal||q.next_step));
    if(plan)panel.append(note([plan.action,plan.change_risk+' change risk',plan.workloads.length+(plan.workloads.length===1?' workload':' workloads'),...(plan.holds||[])].join(' · ')));
    panel.append(details('How to verify the repair',note(q.verification),note('Package installation alone cannot close the issue. Publication and deployment are disabled.')));
    const task=el('div');
    panel.append(task,group(reportLink(s.record,'view','Full evidence ↗'),reportLink(s.record,'assessment.json','Export assessment')));
    async function review(){
      task.replaceChildren(note('Checking the assessment decision ledger…'));
      try{
        const data=await api('campaigns');
        const row=(data.rows||[]).find(t=>t.job===s.record.job&&t.index===i);
        if(!row||!['asset','application','component','installed','advisory','kind'].every(k=>row[k]===f[k]))throw Error('No matching campaign task. Open the assessment for evidence.');
        const card=taskCard(row);
        for(const link of card.querySelectorAll('a')){link.target='_blank';link.rel='noopener';}
        task.replaceChildren(card,button('Refresh decision',review));
      }catch(e){task.replaceChildren(note('Decision unavailable. '+e.message),button('Retry decision',review));}
    }
    review();
  }
  return {sync,reset,draw,open,summary,totals,cveLabel,records};
}
