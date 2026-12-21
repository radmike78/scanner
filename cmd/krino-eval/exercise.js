'use strict';

// The operator pins a dedicated offline worker. Only fixed choices cross
// this route. Never turn an uploaded project into an executable input.
function buildExercise({el,api,$}){
  const samples={
    build:['Approved project · Build candidate','Check dependencies offline, assemble the application and save a private OCI image. No application code runs.'],
    resolve:['Approved project · Offline resolution','Check the operator-approved dependency graph. Gradle requires an externally generated lock. No application code runs.'],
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
    if(data.record.example==='build'&&data.record.state==='held'){
      const panel=el('details'),fields=el('fieldset'),status=note('');
      const label=el('label','Observer fingerprint from the worker log'),pin=el('input');
      pin.autocomplete='off';pin.spellcheck=false;pin.maxLength=64;
      label.append(pin);
      const select=el('label','Private build outputs'),files=el('input');
      files.type='file';files.multiple=true;select.append(files);
      const check=button('Verify build files',async()=>{
        fields.disabled=true;status.textContent='Verifying the signature and files on this device…';
        try{
          const digest=await verifyHeldBuild(data,pin.value.trim(),Array.from(files.files));
          status.replaceChildren(el('strong','Signature and four files match'),note('Verified manifest · '+digest),
            note('This verifies file integrity. Application and vulnerability checks remain separate.'));
        }catch(err){status.textContent=err.message;}
        finally{fields.disabled=false;}
      });
      status.setAttribute('role','status');
      fields.oninput=()=>status.replaceChildren();
      fields.append(label,select,check);
      panel.append(el('summary','Verify private build files'),
        note('Select held.tar, components.json, inventory.json and resolution.json from the approved transfer. Files stay on this device.'),
        fields,status);
      info.append(panel);
    }
    return info;
  }
  function projectScope(target,p){
    if(p.tool==='Gradle')target.append(note('External Gradle lock verification and JDK 21 compilation. No Gradle scripts run here.'));
    const count=Object.keys(p.targets).length;
    target.append(el('strong',p.tool+' · '+count+(count===1?' requested change':' requested changes')));
    for(const [name,pair] of Object.entries(p.targets))target.append(note(name+' '+pair.join(' → ')));
    target.append(note('Job SHA-256 · '+p.job_sha256),note('Operator-supplied research expires '+new Date(p.expires).toLocaleString()));
    const evidence=el('details');
    evidence.append(el('summary','Input fingerprints'),note('Research · '+p.research));
    if(p.tool==='Gradle')evidence.append(note('Imported candidate lock · '+p.imported_lock_sha256));
    for(const [file,digest] of Object.entries(p.inputs))evidence.append(note(file+' · '+digest));
    target.append(evidence);
  }
  function buildScope(target,r){
    target.append(note('Start from '+r.build.entry+' · Authorized until '+new Date(r.build.expires).toLocaleString()),
      note('Match the build fingerprint with the operator’s approval.'),el('code',r.build_sha256));
    const digests=el('details');
    digests.append(el('summary','Source and runtime'),note('Source archive · '+r.build.source_sha256),
      note('Runtime archive · '+r.build.runtime_sha256),note('Base manifest · '+r.build.base_manifest));
    if(r.build.original_manifest)target.append(note('Original application'),el('code',r.build.original_manifest));
    else target.append(note('Source-only approval · No original application digest was bound.'));
    target.append(digests);
  }
  function results(record){
    const raw=read(record.output);
    if(record.example==='build'){
      box.append(note(raw.files+' application files · '+raw.bytes.toLocaleString()+' bytes in held.tar'),
        note('Candidate image'),el('code',raw.manifest),
        note('Private worker storage only. Test the application and reassess this digest before any release decision.'));
      const changes=el('details'), targets=Object.entries(record.project.targets);
      const seen=targets.filter(([name])=>raw.observed[name]==='observed').length;
      changes.append(el('summary',seen+' of '+targets.length+' target versions found in the application layer'));
      const labels={observed:'Target present',different:'Different version present',unknown:'No conclusive evidence'};
      for(const [name,pair] of targets)changes.append(note(name+' '+pair.join(' → ')+' · '+labels[raw.observed[name]]));
      changes.append(note('Compared package metadata or approved JAR hashes. This check excludes the base image. It cannot prove a vulnerability is fixed.'));
      if(raw.unattributed)changes.append(note(raw.unattributed+' files could not be attributed.'));
      box.append(changes);
      const d=el('details');
      d.append(el('summary','Verify the saved files'),note('Components · '+raw.components_sha256),note('Archive · '+raw.archive_sha256),
        note('Inventory · '+raw.inventory_sha256),note('Resolution · '+raw.resolution_sha256));
      box.append(d);
      return;
    }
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
      const lock=raw.tool==='Gradle'?'gradle.lockfile':raw.tool==='pip'?(Object.hasOwn(raw.files,'requirements.txt')?'requirements.txt':'requirements.lock'):raw.tool==='yarn'?'yarn.lock':raw.tool==='pnpm'?'pnpm-lock.yaml':'package-lock.json';
      box.append(note(raw.tool==='Gradle'?'External Gradle lock verified':raw.tool+' '+raw.version+' · '+lock),note('SHA-256 · '+raw.lock_sha256));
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
          if(['resolve','build'].includes(select.value))projectScope(help,r.project);
          if(select.value==='build')buildScope(help,r);
        };
        select.onchange();
        actions.append(button('Request trial',()=>refresh({op:'request',ticket:r.ticket,example:select.value}),false));
        box.append(select,help);
      }else box.append(note('No request waiting. An analyst can choose an application in this panel.'));
    }else{
      const [title,description]=samples[r.example];
      box.append(el('h3',title),note(description));
      const building=r.example==='build', solving=building||r.example==='resolve';
      let review;
      if(building&&r.state==='held'){
        review=el('details');
        review.append(el('summary','Approved inputs and dependency changes'));
      }
      if(solving)projectScope(review||box,r.project);
      if(building)buildScope(review||box,r);
      if(r.state==='pending'){
        box.append(note('Waiting for reviewer approval until '+new Date(r.until).toLocaleTimeString()+(solving?'. Compare the job fingerprint to the separate authorization.':'. The trial includes restoration of the original fixture.')));
        if(!analyst){act(building?'Approve candidate build':solving?'Approve dependency resolution':'Approve trial and recovery','approve');act('Reject','reject',true);}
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
          state.held=r.project.tool==='Gradle'?'External lock checked · Build pending':r.project.tool==='Maven'?'Dependencies resolved · Build pending':'Lock regenerated · Build pending';
          state.cancelled='Resolution cancelled';
        }
        if(building){
          state.held='Image built · Validation pending';
          state.cancelled='Build cancelled · No release authorized';
          state.failed='Build held · Check the source, runtime, offline inputs and storage. A started build needs a fresh authorization.';
        }
        box.append(el('strong',state[r.state]||'Unknown outcome'));
        if(r.output) results(r);
        if(review)box.append(review);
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

// Validate against the signed payload and the fingerprint from a separate
// channel. The downloaded archive is only hashed, never opened or uploaded.
async function verifyLocalEnvelope(evidence,pin){
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  const decode=text=>Uint8Array.from(atob(text),c=>c.charCodeAt(0));
  const parse=bytes=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  check(globalThis.crypto?.subtle,'Use a supported browser on localhost to verify this signature.');
  check(/^[a-f0-9]{64}$/.test(pin),'Enter the full lowercase observer fingerprint.');
  const der=decode(evidence.public_der),payload=decode(evidence.payload),signature=decode(evidence.signature);
  check(der.length===44&&await materialDigest(der)===pin,'The worker key does not match the supplied fingerprint.');
  let verified=false;
  try{
    const key=await crypto.subtle.importKey('spki',der,'Ed25519',false,['verify']);
    verified=await crypto.subtle.verify('Ed25519',key,signature,payload);
  }catch{throw Error('Unable to verify the Ed25519 signature in this browser.');}
  check(verified,'Invalid worker signature.');
  return parse(payload);
}

async function verifiedReceipt(evidence,pin){
  const r=await verifyLocalEnvelope(evidence,pin);
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  check(r.schema==='krino.exercise/v1'&&r.tenant==='local'&&r.example==='build'&&r.state==='held'&&
    r.build?.job_sha256===r.project?.job_sha256&&r.events?.map(e=>e.action).join('/')==='request/approve/held'&&
    r.events[2].actor===pin,'The record does not match the current held build.');
  const out=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(r.output),c=>c.charCodeAt(0))));
  check(out.build_sha256===r.build_sha256&&out.ticket===r.ticket&&/^sha256:[0-9a-f]{64}$/.test(out.manifest),
    'The outcome does not match the approval.');
  if(Object.hasOwn(r.build,'original_manifest'))check(/^sha256:[a-f0-9]{64}$/.test(r.build.original_manifest)&&
    r.build.original_manifest!==r.build.base_manifest&&r.build.original_manifest!==out.manifest,
    'Invalid original application identity in build approval.');
  return {r,out};
}
async function verifyHeldBuild(data,pin,files){
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  const {r,out}=await verifiedReceipt(data.evidence,pin);
  check(r.ticket===data.record.ticket&&r.output===data.record.output&&r.build_sha256===data.record.build_sha256,
    'The record does not match the current held build.');
  const input=new Map(files.map(file=>[file.name,file]));
  const expected=[['inventory.json',out.inventory_sha256,1024*1024],['resolution.json',out.resolution_sha256,160*1024],
    ['components.json',out.components_sha256,4*1024*1024],['held.tar',out.archive_sha256,64*1024*1024]];
  check(files.length===4&&expected.every(([name])=>input.has(name)),'Select exactly the four named build outputs.');
  for(const [name,digest,max] of expected){
    const file=input.get(name);
    check(file.size>0&&file.size<=max&&(name!=='held.tar'||file.size===out.bytes),name+' has an unexpected size.');
    let bytes;
    try{bytes=await file.arrayBuffer();}catch{throw Error('Cannot read '+name+'. Select the files again.');}
    check(await materialDigest(bytes)===digest,name+' differs from the signed build.');
  }
  return out.manifest;
}
