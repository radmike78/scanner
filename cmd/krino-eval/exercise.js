'use strict';

// The operator pins a dedicated offline worker. Only fixed choices cross
// this route. Never turn an uploaded project into an executable input.
function buildExercise({el,api,$}){
  const samples={
    resolve:['Approved project · Offline resolution','Resolve the operator-pinned dependency graph. No application code runs and no deployment changes.'],
    node:['Node.js · npm workspace','Update pricing 1.0.0 → 1.0.1 and scale 1.0.0 → 1.1.0. Rebuild the lock, install offline and check four totals.'],
    regression:['Node.js · broken checkout','Use pricing 1.0.2 with a deliberate one-cent error. The application must fail its checks.'],
    java:['Java · Maven ledger','Update client 1.0.0 → 1.2.0 and lib 1.1.0 → 1.3.0. Build the JAR twice and test a broken control.'],
    python:['Python · Requests','Update Requests 2.32.3 → 2.32.4 and certifi 2024.6.2 → 2026.11.20. Compare installed files and certificate trust.'],
    'python-regression':['Python · broken checkout','Run the same dependency change with incorrect checkout totals. Verify quarantine and recovery.'],
    kubernetes:['Kubernetes · disposable API','Exercise a single canary against a temporary test server. Check admission and health, then restore the original settings. No live cluster.']
  };
  const box=$('exerciseBody'), panel=$('exercise');
  const note=t=>el('p',t);
  let generation=0, timer, analyst, last;
  const read=b=>JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b),c=>c.charCodeAt(0))));
  function button(label,action,secondary=true){
    const b=el('button',label,secondary?'quiet':'');
    b.type='button';b.onclick=action;return b;
  }
  function proof(data){
    const info=el('details');
    info.append(el('summary','Evidence and worker identity'),note('Temporary observer key · Compare this fingerprint with the worker log.'),el('code',data.pin),
      note('Worker image · '+data.record.worker_sha256),note('Source revision · '+data.record.revision));
    for(const event of data.record.events)info.append(note(event.action+' · '+new Date(event.at).toLocaleString()));
    info.append(button('Download signed record',()=>{
      const a=el('a'), url=URL.createObjectURL(new Blob([JSON.stringify(data.evidence)],{type:'application/json'}));
      a.download='krino-exercise-'+data.record.ticket.slice(0,12)+'.json';
      a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
    }));
    return info;
  }
  function projectScope(target,p){
    target.append(el('strong',p.tool+' · '+Object.keys(p.targets).length+' requested changes'));
    for(const [name,pair] of Object.entries(p.targets))target.append(note(name+' '+pair.join(' → ')));
    target.append(note('Job SHA-256 · '+p.job_sha256),note('Operator-supplied research expires '+new Date(p.expires).toLocaleString()));
    const evidence=el('details');
    evidence.append(el('summary','Input fingerprints'),note('Research · '+p.research));
    for(const [file,digest] of Object.entries(p.inputs))evidence.append(note(file+' · '+digest));
    target.append(evidence);
  }
  function results(record){
    const raw=read(record.output);
    if(record.example==='resolve'){
      if(raw.tool==='Maven'){
        box.append(note('Maven '+raw.version+' · '+Object.keys(raw.modules).length+' resolved modules'));
        for(const [id,hashes] of Object.entries(raw.modules)){
          const panel=el('details');
          panel.append(el('summary',record.project.modules[id]+(hashes[0]===hashes[1]?' · Unchanged graph':' · Changed graph')),
            note('Original inventory · '+hashes[0]),note('Candidate inventory · '+hashes[1]));
          box.append(panel);
        }
        box.append(note('Compare the inventories with the approved artifacts. Build, application tests and security reassessment remain pending.'));
        return;
      }
      const lock=raw.tool==='pip'?'requirements.lock':'package-lock.json';
      box.append(note(raw.tool+' '+raw.version+' · '+lock),note('SHA-256 · '+raw.lock_sha256));
      const files=el('details');
      files.append(el('summary','Resolved file fingerprints'));
      for(const [file,digest] of Object.entries(raw.files))files.append(note(file+' · '+digest));
      box.append(files,note('Keep the lock private. Match all file hashes before building. Application tests and security reassessment are still required.'));
      box.append(button('Save candidate lock',()=>{
        const bytes=Uint8Array.from(atob(raw.lock),c=>c.charCodeAt(0));
        const a=el('a'),url=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));
        a.download=lock;
        a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
      }));
      return;
    }
    if(record.example==='kubernetes'){
      const r=raw.receipt.result;
      box.append(el('strong',r.workload),note('Staging and recovery dry runs passed. The test API reported a healthy canary and restored the original settings.'));
      return;
    }
    const {phases}=raw.report||raw;
    for(const [name,label] of [['original','Original'],['candidate','Candidate'],['restart','Restart'],['negative','Broken control'],['recovery','Restored original']]){
      const value=phases[name];
      if(!value)continue;
      const row=el('details');
      row.append(el('summary',label+' · '+(value.passed?'Passed':'Failed')+' · '+value.transactions+' transactions'));
      const versions=value.versions||{client:value.client,lib:value.lib};
      row.append(note(Object.entries(versions).map(([k,v])=>k+' '+v).join(' · ')),
        note('Lock SHA-256 · '+value.lock_sha256),note('Artifact SHA-256 · '+(value.artifact_sha256||value.jar_sha256)));
      if(value.withdrawn_roots)row.append(note('Withdrawn roots · '+value.withdrawn_roots.length));
      box.append(row);
    }
    if(phases.recovery.withdrawn_roots?.length)box.append(note('Recovery restored '+phases.recovery.withdrawn_roots.length+' withdrawn trust roots. Keep this baseline isolated.'));
    if(phases.negative)box.append(note('The broken control was quarantined.'));
  }
  function render(data){
    const r=data.record;
    box.replaceChildren();
    const actions=el('div','','actions');
    const act=(label,op,secondary=false)=>actions.append(button(label,()=>refresh({op,ticket:r.ticket}),secondary));
    if(r.state==='idle'){
      if(analyst){
        const select=el('select'), help=el('div');
        select.setAttribute('aria-label','Exercise application');
        for(const name of r.examples)select.add(new Option(samples[name][0],name));
        select.onchange=()=>{
          help.replaceChildren(note(samples[select.value][1]));
          if(select.value==='resolve')projectScope(help,r.project);
        };
        select.onchange();
        actions.append(button('Request trial',()=>refresh({op:'request',ticket:r.ticket,example:select.value}),false));
        box.append(select,help);
      }else box.append(note('No request waiting. An analyst can choose an application in this panel.'));
    }else{
      const [title,description]=samples[r.example];
      box.append(el('h3',title),note(description));
      const solving=r.example==='resolve';
      if(solving)projectScope(box,r.project);
      if(r.state==='pending'){
        box.append(note('Waiting for reviewer approval until '+new Date(r.until).toLocaleTimeString()+(solving?'. Compare the job fingerprint to the separate authorization.':'. The trial includes restoration of the original fixture.')));
        if(!analyst){act(solving?'Approve dependency resolution':'Approve trial and recovery','approve');act('Reject','reject',true);}
        else{
          box.append(note('In a separate browser profile, sign in with the reviewer key and open Remediation.'));
          act('Withdraw request','cancel',true);
        }
      }else if(['running','cancelling'].includes(r.state)){
        box.append(note(r.state==='running'?'Running the isolated trial…':'Stopping the worker process…'));
        if(r.state==='running')act('Cancel trial','cancel',true);
      }else{
        const state={held:'Checks passed · Security review pending',quarantined:'Quarantined · Application regression',expired:'Approval window expired',failed:'Trial incomplete · Check worker tools and approved inputs',cancelled:'Cancelled · Recovery unconfirmed',rejected:'Rejected before execution'};
        if(solving){
          state.held=r.project.tool==='Maven'?'Dependencies resolved · Build pending':'Lock regenerated · Build pending';
          state.cancelled='Resolution cancelled';
        }
        box.append(el('strong',state[r.state]||'Unknown outcome'));
        if(r.output) results(r);
        if(!analyst)act('Clear this trial','clear',true);
        box.append(note('Save the signed record before clearing or stopping the worker. This temporary trial grants no release approval.'));
      }
    }
    actions.append(button('Refresh trial',()=>refresh()));
    box.append(actions,proof(data));
  }
  async function refresh(action,auto=false){
    const turn=++generation;
    clearTimeout(timer);
    if(!panel.open||$('desk').hidden)return;
    if(!auto){box.replaceChildren(note('Checking worker…'));last='';}
    try{
      const data=await api('exercise',action);
      if(turn!==generation)return;
      const state=data.record.state;
      const token=data.record.ticket+state;
      if(token!==last){render(data);last=token;}
      if(['running','cancelling','pending'].includes(state))timer=setTimeout(()=>refresh(undefined,true),1800);
    }catch(err){
      if(turn===generation)box.replaceChildren(note(err.message),button('Refresh trial',()=>refresh()));
    }
  }
  panel.ontoggle=()=>refresh();
  return (active,isAnalyst)=>{
    clearTimeout(timer);generation++;analyst=isAnalyst;last='';box.replaceChildren();
    if(active&&panel.open)refresh();
  };
}
