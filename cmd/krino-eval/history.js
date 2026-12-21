'use strict';
// Preserve per-capture semantics. A job count cannot tell how many distinct
// vulnerabilities exist across images or whether a remediation worked.
function historyReport(jobs,query,filter,order,asOf){
  const text=query.trim().toLowerCase();
  function status(j){
    if(j.state==='partial'&&j.captured)return 'incomplete';
    if(j.state!=='complete'||!j.captured)return ['running','queued'].includes(j.state)?'pending':'unusable';
    if(!Number.isSafeInteger(j.gaps)||j.gaps!==0)return 'incomplete';
    if(j.origin.startsWith('Native')||!Number.isSafeInteger(j.instances))return 'inventory';
    return 'reported';
  }
  const rows=jobs.filter(j=>(filter==='all'||status(j)===filter)&&
    [j.label,j.id,j.origin,j.revision,j.profile_id,...(j.kinds||[])].some(v=>v&&v.toLowerCase().includes(text)));
  const timestamp=j=>Date.parse(j.created);
  rows.sort((a,b)=>(order==='label'?(a.label||'').localeCompare(b.label||''):
    (order==='oldest'?1:-1)*(timestamp(a)-timestamp(b)))||a.id.localeCompare(b.id));
  const counts={reported:0,incomplete:0,inventory:0,pending:0,unusable:0};
  const records=rows.map(j=>{
    const coverage=status(j);
    counts[coverage]++;
    const captured=['complete','partial'].includes(j.state)&&j.captured;
    return {job:j.id,label:j.label,origin:j.origin,revision:j.revision,state:j.state,coverage,
      submitted:j.created,captured:captured||null,profile:j.profile_id||null,kinds:j.kinds||[],
      reported_instances:captured&&coverage!=='inventory'&&Number.isSafeInteger(j.instances)&&
        (j.instances>0||coverage==='reported')?j.instances:null,
      incomplete_runs:captured?j.gaps??null:null,
      report:captured?'/local/report/'+j.id+'/view':null};
  });
  return {schema:'krino.history/v1',as_of:asOf,source:'Local assessment history',total:jobs.length,
    filter,search_applied:!!text,order,counts,records};
}

function historyControls({el,$,render,api}){
  const selectForBriefing=briefingControls({el,$,api});
  const query=$('historySearch'),filter=$('historyFilter'),order=$('historyOrder');
  const list=$('list'),actions=$('historyActions');
  let jobs=[],analyst=false,asOf,report;
  function draw(){
    report=historyReport(jobs,query.value,filter.value,order.value,asOf);
    const {records,counts}=report;
    selectForBriefing(records);
    const byID=new Map(jobs.map(j=>[j.id,j]));
    $('historyTools').hidden=!jobs.length;
    $('historyTools').querySelector('summary').textContent=report.search_applied||report.filter!=='all'?
      'Filter and export reports · Showing '+records.length+' of '+jobs.length:'Filter and export reports';
    $('historyTally').textContent=records.length+' of '+jobs.length+' jobs · '+counts.incomplete+
      ' incomplete · '+counts.unusable+' without a report · '+counts.pending+' pending';
    actions.hidden=!records.length;
    list.replaceChildren(...records.map(j=>render(byID.get(j.job),jobs,analyst)));
    if(!jobs.length)list.append(el('p','No local assessments yet. The synthetic demo is kept separate.'));
    else if(!records.length)list.append(el('p','No matching assessments. Clear filters to see all jobs.'));
  }
  query.oninput=filter.onchange=order.onchange=draw;
  $('historyClear').onclick=()=>{query.value='';filter.value='all';order.value='newest';draw();query.focus();};
  function save(kind){
    if(!report?.records.length)return;
    const content=kind==='json'?JSON.stringify(report,null,2):fleetCSV({as_of:asOf,
      scope:{source:report.source,total:report.total,selection:report.filter,search_applied:report.search_applied},
      coverage:'Per job only',tasks:report.records.map(({coverage,...rest})=>({status:coverage,...rest}))});
    const url=URL.createObjectURL(new Blob([content],{type:kind==='json'?'application/json':'text/csv;charset=utf-8'}));
    const a=el('a');a.href=url;a.download='assessment-history.'+kind;a.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  $('historyCSV').onclick=()=>save('csv');
  $('historyJSON').onclick=()=>save('json');
  $('historyPrint').onclick=()=>{
    if(!report?.records.length)return;
    const page=el('article','','fleetPrint'),items=el('ol');
    page.append(el('h1','Local assessment history'),el('p',asOf),el('p',$('historyTally').textContent),
      el('p','Per job. Some reports can cover the same asset. Missing results are unknown.'),items);
    for(const row of report.records){
      const item=el('li');
      item.append(el('strong',row.label||row.job),el('p',row.origin+' · '+row.state+' · '+row.coverage),
        el('p',row.submitted+' · Reported findings '+(row.reported_instances??'unknown')+' · Incomplete runs '+(row.incomplete_runs??'unknown')),
        el('p',row.report||row.job));
      items.append(item);
    }
    document.body.append(page);document.body.classList.add('fleetPrinting');
    try{window.print();}finally{document.body.classList.remove('fleetPrinting');page.remove();}
  };
  return (rows,allowed)=>{jobs=rows;analyst=allowed;asOf=new Date().toISOString();draw();};
}

// Only render after checking the exact bytes signed by the current processor.
// Local exports do not confer scanner, approval or publication authority.
async function verifyLocalReceipt(envelope,pin){
  const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
  const bytes=decode(envelope.payload),key=decode(envelope.public_key);
  const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',key)),v=>v.toString(16).padStart(2,'0')).join('');
  const invalid='The report, selection or signing key changed. Refresh History and try again.';
  if(pin!==fingerprint)throw Error(invalid);
  const pub=await crypto.subtle.importKey('raw',key,'Ed25519',false,['verify']);
  if(!await crypto.subtle.verify('Ed25519',pub,decode(envelope.signature),bytes))throw Error(invalid);
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
async function readBriefing(envelope,pin,jobs){
  const invalid='The report, selection or signing key changed. Refresh History and try again.';
  const value=await verifyLocalReceipt(envelope,pin);
  if(value.schema!=='krino.local-briefing/v1'||value.jobs.length!==jobs.length||
      value.jobs.some((j,i)=>j.job!==jobs[i]))throw Error(invalid);
  return value;
}

function briefingRows(jobs){
  return jobs.flatMap(j=>{
    const checks=Object.entries(j.checks||{}).flatMap(([technology,counts])=>
      Object.entries(counts).map(([status,n])=>technology+' '+status+' '+n));
    return (j.engines?.length?j.engines:[null]).map(engine=>({
      job:j.job,source:j.origin,snapshot:j.snapshot_sha256||null,captured:j.captured,
      state:j.state,job_coverage:j.coverage,instances:j.reported_instances,urgent:j.urgent,
      disagreements:j.disagreements,conflicts:j.conflicts,exploitation_reported:j.exploitation_reported,
      matched_instances:j.matched_instances,listed_instances:j.listed_instances,scored_instances:j.scored_instances,inventory_leads:j.inventory_leads,changed_advisories:j.changed_advisories,
      tasks:j.tasks,overdue:j.overdue,review_closed:j.review_closed,exceptions:j.exceptions,
      held:j.held,recurred:j.recurred,checks,engine:engine?.engine??null,
      status:engine?.status??'unknown',basis_sha256:engine?.basis_sha256??null,
      runs:engine?.runs??null,observations:engine?.observations??null,
      report:j.snapshot_sha256?'/local/report/'+j.job+'/view':null
    }));
  });
}

function briefingControls({el,$,api}){
  const output=$('briefingView'),status=$('briefingStatus'),run=$('briefingRun');
  let selection=[],signature='',generation=0;
  function action(title,handler){
    const a=el('button',title,'quiet');a.type='button';a.onclick=handler;return a;
  }
  function save(name,data,type){
    const a=el('a');a.href=URL.createObjectURL(new Blob([data],{type}));
    a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000);
  }
  function display(report,envelope,pin){
    const {jobs,research}=report;
    const page=el('div','','fleetExport'),top=el('div','','fleetSummary');
    const count=key=>jobs.reduce((n,j)=>n+j[key],0);
    const missing=jobs.filter(j=>j.coverage!=='reported').length;
    const tasks=count('tasks');
    top.append(el('strong',jobs.length+' jobs · '+missing+' without complete vulnerability coverage'),
      el('p',count('urgent')+' urgent observations · '+count('disagreements')+' disagreements · '+count('conflicts')+' conflicting fixes'),
      el('p',tasks+' review tasks · '+count('overdue')+' overdue · '+count('held')+' on hold · '+count('exceptions')+' exceptions'),
      el('p',report.scope));
    page.append(top,el('h3','Public intelligence at export'));
    if(!research)page.append(el('p','No current approved public research available. Scanner database freshness is separate.'));
    else{
      page.append(el('p','Retrieved '+research.retrieved+' · Expires '+research.expires),
        el('p','Known exploitation list · '+(research.kev?.published||'Unavailable')+
          ' · Exploit likelihood · '+(research.epss?.published||'Unavailable')),
        el('p','Revision '+research.sha256));
    }
    for(const j of jobs){
      const item=el('details'),rows=briefingRows([j]);
      item.append(el('summary',j.job.slice(0,8)+' · '+j.origin+' · '+j.coverage),
        el('p',j.job+' · '+j.state+' · '+(j.captured||'No capture')));
      if(j.snapshot_sha256){
        const a=el('a','Open assessment');a.href=rows[0].report;
        item.append(el('p','Reported instances '+(j.reported_instances??'unknown')+
          ' · Exploitation reported '+j.exploitation_reported+' · Urgent '+j.urgent),
          el('p','Review closures '+j.review_closed+' · Reported again '+j.recurred+
          ' · Overdue '+j.overdue+' · On hold '+j.held+' · Exceptions '+j.exceptions),
          el('p','Evidence '+j.snapshot_sha256),a);
        if(research){
          item.append(el('p','Research matched '+j.matched_instances+' instances · On the known exploitation list '+
            (research.kev?j.listed_instances:'unknown')+' · With EPSS scores '+(research.epss?j.scored_instances:'unknown')),
            el('p','Inventory leads · '+(j.inventory_leads??'No eligible signed inventory or match limit exceeded')+'. Leads need validation.'));
          if(j.changed_advisories?.length)item.append(el('p','Reassess after a revision change · '+j.changed_advisories.join(', ')));
        }
        if(rows[0].checks.length)item.append(el('p','Checks · '+rows[0].checks.join(' · ')));
        for(const row of rows)if(row.engine)item.append(el('p',row.engine+' · '+row.status+' · '+
          row.runs+' runs · '+row.observations+' recorded observations · Input label hash '+row.basis_sha256));
      }
      page.append(item);
    }
    page.append(el('p','Prepared '+report.as_of+' · Local process key SHA-256 '+pin),
      el('p','The signature protects the JSON export. CSV repeats job values for each engine group. Print and CSV are unsigned views.'));
    const buttons=el('div','','actions');
    buttons.append(action('Save signed JSON',()=>save('krino-briefing.json',JSON.stringify(envelope),'application/json')),
      action('Save engine CSV',()=>save('krino-engines.csv',fleetCSV({as_of:report.as_of,scope:{
        research:research?.sha256??null,expires:research?.expires??null,
        kev:research?.kev?.published??null,epss:research?.epss?.published??null},
        coverage:'Per engine group. Job values repeat. Missing evidence is unknown.',tasks:briefingRows(jobs)}),'text/csv;charset=utf-8')),
      action('Print or save PDF',()=>{
        const print=el('article','','fleetPrint'),copy=page.cloneNode(true);
        for(const d of copy.querySelectorAll('details'))d.open=true;
        print.append(el('h1','Assessment and review report'),copy);document.body.append(print);
        document.body.classList.add('fleetPrinting');
        try{window.print();}finally{document.body.classList.remove('fleetPrinting');print.remove();}
      }));
    output.replaceChildren(page,buttons);
  }
  run.onclick=async()=>{
    const ids=selection,token=++generation;
    run.disabled=true;output.replaceChildren();status.textContent='Checking saved assessments and decisions…';
    try{
      const pin=(await api('briefing-key')).sha256;
      const envelope=await api('briefing',{jobs:ids});
      const report=await readBriefing(envelope,pin,ids);
      if(generation!==token)return;
      display(report,envelope,pin);
      status.textContent='Verified against this local processor. No independent assurance.';
    }catch(e){
      if(generation===token)status.textContent='Report unavailable. '+e.message;
    }finally{if(generation===token)run.disabled=false;}
  };
  return records=>{
    const next=JSON.stringify(records);
    if(next===signature)return;
    signature=next;generation++;
    output.replaceChildren();selection=records.map(j=>j.job);
    run.disabled=!selection.length;
    status.textContent=selection.length?'Selected jobs · '+selection.length:'Select at least one saved job.';
  };
}

// Only public records in this tenant's accepted ledger. No CVE selection
// or application name is sent to a publisher.
function pointText(point){
  if(point===undefined)return 'Outside this revision';
  if(point===null)return 'Older record · no saved signal values';
  const kev=point.kev==null?'KEV unknown':point.kev?'Listed by CISA':'Not listed by CISA';
  const score=point.epss==null?'EPSS unknown':('EPSS '+(point.epss>0 && point.epss<0.000001?'<0.0001':Number((point.epss*100).toFixed(4)))+'%');
  return kev+' · '+score;
}

function researchTimeline(el,history){
  const ids=[...new Set(history.flatMap(r=>Object.keys(r.points||{})))].sort();
  if(!ids.length)return null;
  const panel=el('details'),label=el('label','Vulnerability'),choice=el('select'),rows=el('div');
  panel.append(el('summary','Exploitation history by CVE'),
    el('p','KEV lists vulnerabilities with evidence of exploitation. EPSS estimates the chance of exploitation in the next 30 days. Neither establishes exposure here.'));
  for(const id of ids)choice.append(el('option',id));
  label.append(choice);
  rows.setAttribute('aria-live','polite');
  panel.append(label,rows);
  function draw(){
    rows.replaceChildren();
    for(const [i,r] of history.entries()){
      const point=r.points?.[choice.value],prior=history[i+1]?.points?.[choice.value];
      const entry=el('p');
      entry.append(el('strong',(i===0?'Current · ':'')+new Date(r.retrieved).toISOString().slice(0,16).replace('T',' ')+' UTC'),el('br'),el('span',pointText(point)));
      if(prior&&point&&prior.edition!==point.edition)entry.append(el('br'),el('span','Advisory evidence changed · review the affected versions again.'));
      rows.append(entry);
    }
  }
  choice.onchange=draw;draw();
  return panel;
}

function researchControls({el,$,api}){
  const info=$('researchSummary'),list=$('researchChanges'),update=$('refreshResearch');
  let current=0,timer,lastDigest;
  async function check(){
    const token=++current;
    clearTimeout(timer);update.disabled=true;
    info.textContent='Checking signatures and expiry…';
    try{
      const {notice,active,count,transitions,accepted_revisions}=await api('research-status');
      if(token!==current)return;
      if(!active){list.replaceChildren();lastDigest=null;info.textContent=notice||'No approved research available.';return;}
      const remaining=Date.parse(active.expires)-Date.now();
      if(!(remaining>0)){list.replaceChildren();lastDigest=null;info.textContent='Research expired. Refresh the approved media.';return;}
      info.textContent=count+' public records · '+(remaining<86400000?'Refresh soon · ':'')+'Expires '+active.expires;
      if(lastDigest===active.sha256)return;
      lastDigest=active.sha256;list.replaceChildren();
      list.append(el('p','CISA exploitation list · '+(active.kev?.published||'Unavailable')+
        ' · FIRST exploit likelihood · '+(active.epss?.published||'Unavailable')),
        el('p','Retrieved '+active.retrieved+' · Revision '+active.sha256),
        el('p','These records survive a restart. A missing entry does not mean a fix. Scanner databases are separate.'));
      if(accepted_revisions?.length){
        const timeline=researchTimeline(el,accepted_revisions);
        if(timeline)list.append(timeline);
        const ledger=el('details');
        ledger.append(el('summary','Accepted revisions in this workspace ('+accepted_revisions.length+')'),
          el('p','Newest first. Earlier revisions are historical and cannot be reactivated here.'));
        for(const r of accepted_revisions){
          const row=el('details');
          row.append(el('summary',(r.sha256===active.sha256?'Active · ':'Earlier · ')+r.accepted),
            el('p','Retrieved '+r.retrieved+' · Expires '+r.expires),
            el('p','CISA · '+(r.kev?.published||'Unavailable')+' · FIRST · '+(r.epss?.published||'Unavailable')),
            el('p','Revision '+r.sha256),el('p','Signer '+r.signer_sha256));
          ledger.append(row);
        }
        list.append(ledger);
      }
      for(const r of (transitions||[]).slice().reverse()){
        const row=el('details');
        row.append(el('summary',r.retrieved+' · '+(r.updated+r.omitted)+' CVEs to revisit · '+r.omitted+' omitted'),
          el('p','Check again · '+(r.reassess?.join(', ')||'No identified changes to CVEs')),
          el('p','From '+r.previous+' to '+r.current));
        list.append(row);
      }
    }catch{if(token===current){lastDigest=null;list.replaceChildren();info.textContent='Could not verify the approved revision. Check processor health.';}}
    finally{if(token===current){
      update.disabled=false;
      timer=setTimeout(check,60000);
    }}
  }
  update.onclick=check;
  $('reviewResearch').onclick=()=>{$('briefingPanel').open=true;};
  return visible=>{current++;clearTimeout(timer);if(visible)check();};
}
