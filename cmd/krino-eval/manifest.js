'use strict';

// Compare only declarations on the exact submitted and rendered documents.
// A removed warning does not imply a change in the live workload.
function showManifest({r,el,details,download,output,note,body,api,current}) {
  const {original,change,candidate,hold}=r;
  const linked=change && candidate && !hold &&
    change.source_sha256===original.sha256 && change.candidate_sha256===candidate.sha256 &&
    ['kind','name','namespace'].every(k=>candidate[k]===original[k]);
  const identity=original.namespace ? original.namespace+'/'+original.name : original.name;
  const high=review=>review.findings.filter(f=>f.priority==='high').length;
  const key=f=>f.scope+'/'+f.id;
  const proposed=new Set(linked ? candidate.findings.map(key) : []);
  const existing=new Set(original.findings.map(key));
  const returning=linked ? original.findings.filter(f=>!proposed.has(key(f))) : [];
  const heading=el('div','','trialHeading');
  heading.append(el('h2',identity),el('strong','Static review'));
  output.append(heading,note([original.kind,original.containers+' container'+(original.containers===1?'':'s'),
    original.ai?'Possible AI workload':'',original.namespace?'':'Namespace unspecified'].filter(Boolean).join(' · ')));
  const stats=el('div','','trialOutcomes');
  function metric(label,value){
    const box=el('div',label);
    box.append(el('strong',String(value)));
    stats.append(box);
  }
  metric('High priority',high(original));
  metric('For review',original.findings.length-high(original));
  if(linked)metric('High after proposed edits',high(candidate));
  output.append(stats,note('Only declared settings were checked. Live exposure, vulnerability status and compliance remain unverified.'));
  if(original.coverage?.length){
    output.append(details('Coverage and manual checks',
      note('Counts describe available declarations in the original workload. A supplied value can still be unsafe. No compliance verdict is issued.'),
      ...original.coverage.map(c=>details(c.control+' · '+c.assessed+' of '+c.applicable+' supplied',
        note(c.missing+' missing or unreadable'),note(c.manual),note(c.reference)))));
  }
  if(original.pod_status){
    const snapshot=original.pod_status;
    const observed=snapshot.rows.filter(row=>row.running).length;
    const urgent=snapshot.findings.filter(f=>f.priority==='high').length;
    const panel=details('Reported pod status · '+observed+' running · '+urgent+' high priority',
      note('Separate from the declaration counts. This export cannot establish current identity or effective permissions. Unknown includes missing and stopped containers.'),
      ...snapshot.findings.map(f=>details(f.scope+' · '+f.title,note(f.why),note(f.action),note(f.verify),note(f.reference))),
      ...snapshot.rows.map(row=>details(row.name+' · '+row.kind+' · '+(row.running?'reported running':'running state unconfirmed'),
        note('Initial user · '+row.user),note('Linux groups · '+row.groups),note('Mount protection · '+row.mounts),note('Image · '+row.image),note('CPU and memory limits · '+row.resources))),
      details('Manual verification',...snapshot.manual.map(note)));
    panel.open=urgent>0;
    output.append(panel);
  }
  if(linked && r.rollout){
    const run=r.rollout;
    const states={
      'recovery-required':'Recovery unconfirmed. Escalate to the staging operator.',
      'dry-run-failed':'Admission check failed. No change attempted.',
      'failed-recovered':'Trial failed. Original restored.',
      'passed-recovered':'Trial passed. Original restored.'
    };
    output.append(el('h3','Signed staging result'),el('strong',states[run.state]||'Unknown result','hold'),
      note('Recorded '+new Date(run.finished_at).toLocaleString()+'. Signature and change match the supplied public key and proposal. This is historical evidence only.'),
      details('Recorder and approval',note('Public key'),el('pre',r.recorder),note('Decision SHA-256'),el('pre',run.decision_sha256),
        note('Proposal SHA-256'),el('pre',run.proposal_sha256),note('This check does not establish independent trust or current workload health.')));
    output.append(note(canaryHealth(run)));
    output.append(download('Save comparison JSON',r,'krino-rollout-review.json'));
  }
  if(hold || (change && !linked)){
    output.append(el('strong','Change on hold','hold'),note(hold||'The proposal does not match the reviewed files.'));
  }
  if(linked){
    output.append(el('h3','Proposed changes · '+change.container));
    const list=el('ul');
    for(const line of change.changes)list.append(el('li',line));
    output.append(list,note(change.impact),details('Validation and recovery',note(change.verify),note(change.recovery),
      ...returning.map(f=>note('Rollback may restore · '+f.scope+' · '+f.title))));
  }
  if(linked&&!r.rollout&&body){
    if(original.kind==='Deployment'&&original.namespace==='krino-trial-local'&&change.digest)
      output.append(canaryRun({change,api,current,el,note,download,returning}));
    output.append(manifestOwner({change,body,api,current,el,note,details,download}));
  }
  if(body&&current&&original.namespace&&!r.rollout){
    const review={body,api,current,el,note,details,download};
    output.append(accountAccess(review),policyChange(review));
  }
  const controls=el('div','','actions');
  const stage=el('select'),category=el('select'),search=el('input');
  stage.setAttribute('aria-label','Manifest version');
  stage.add(new Option('Original','original'));
  if(linked){
    stage.add(new Option('Proposed','candidate'));
    controls.append(stage);
  }
  category.setAttribute('aria-label','Filter checks');
  category.add(new Option('All checks',''));
  category.add(new Option('High priority','high'));
  for (const c of new Set([...original.findings,...(linked ? candidate.findings : [])].map(f=>f.category))) {
    category.add(new Option(c==='AI'?'AI workload':c,c));
  }
  search.type='search';
  search.placeholder='Find a container or check';
  search.setAttribute('aria-label',search.placeholder);
  controls.append(category,search);
  const status=el('p'),items=el('div');
  status.setAttribute('role','status');
  output.append(controls,status,items);
  function render(){
    const after=stage.value==='candidate'&&linked;
    const review=after ? candidate : original;
    const query=search.value.toLowerCase().trim();
    const rows=review.findings.filter(f=>(!category.value||category.value===f.category||category.value===f.priority) &&
      [f.scope,f.title,f.id,f.action].some(s=>s.toLowerCase().includes(query)));
    status.textContent=review.findings.length ? rows.length+' of '+review.findings.length+' items' : 'No matching warnings in this file.';
    items.replaceChildren();
    for (const f of rows){
      const state=linked && !after && !proposed.has(key(f)) ? ' · Absent in proposal' :
        after && !existing.has(key(f)) ? ' · New in proposal' : '';
      const title=(f.priority==='high'?'High':'Review')+' · '+f.scope+' · '+f.title+state;
      items.append(details(title,note(f.why),el('strong','Recommended action'),note(f.action),
        el('strong','How to check'),note(f.verify),note(f.category+' · '+f.reference)));
    }
  }
  controls.oninput=e=>{e.stopPropagation();render();};
  render();
  const exports=el('div','','actions');
  const documents=linked ? [original,candidate] : [original];
  const csv=el('button','All checks CSV','quiet');
  csv.type='button';
  csv.onclick=()=>{
    const quote=value=>{
      let text=String(value).replace(/[\r\n\t]/g,' ');
      if(/^\s*[=+@-]/.test(text))text="'"+text;
      return '"'+text.replaceAll('"','""')+'"';
    };
    const fields=['scope','category','priority','id','title','why','action','verify','reference'];
    const lines=[['review','version','kind','namespace','workload','sha256',...fields]];
    for(const doc of documents)for(const f of doc.findings){
      lines.push(['static',doc===original?'original':'proposed',doc.kind,doc.namespace,doc.name,doc.sha256,...fields.map(k=>f[k])]);
    }
    const file=new Blob([lines.map(line=>line.map(quote).join(',')).join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'});
    const url=URL.createObjectURL(file), link=el('a');
    link.href=url;
    link.download='krino-manifest-findings.csv';
    link.click();
    setTimeout(()=>URL.revokeObjectURL(url),30000);
  };
  exports.append(download('Review JSON',linked?r:{original,hold},'krino-manifest-review.json'),csv);
  if(linked){
    exports.append(download('Proposed patch',change.patch,'krino-change.json'),
      download('Recovery patch',change.rollback_patch,'krino-recovery.json'));
  }
  const identifiers=[note('Original SHA-256 · '+original.sha256)];
  if(linked){
    identifiers.push(note('Proposed SHA-256 · '+candidate.sha256),note('Proposal ID · '+change.proposal_sha256),
      note('Review both patches against the exact source and obtain approval separately. This review never starts a rollout.'));
  }
  output.append(details('Evidence and downloads',...identifiers,note('CSV includes all declaration findings regardless of filters. JSON includes the full review and any supplied status comparison.'),exports));
}

// Reuse the authenticated project route and local byte-checked ZIP builder.
// The proposal and supplied renders have no rollout authority.
function manifestOwner({change,body,api,current,el,note,details,download}){
  const panel=details('Edit Helm values or Kustomize source',
    note(change.harden?'Choose kustomization.yaml with this local workload. Include both renders if it lists more than one resource.':
      'Choose kustomization.yaml or values.yaml with the matching image. Nested values and multi-resource overlays require both renders.'));
  const fields=el('fieldset'),status=note(''),result=el('div');
  status.setAttribute('role','status');
  function pick(text){
    const label=el('label',text),input=el('input');
    input.type='file';
    input.accept='.json,.yaml,.yml';
    label.append(input);
    fields.append(label);
    return input;
  }
  const owner=pick('Source file'),candidate=pick('Candidate workload'),restored=pick('Recovered workload (optional)');
  const compare=details('Compare rendered workloads',
    note('After saving a draft, render it privately with approved tools. Include the recovered version to check a reversal.'),
    candidate.parentElement,restored.parentElement);
  compare.ontoggle=()=>{
    if(!compare.open&&(candidate.files.length||restored.files.length)){
      candidate.value=restored.value='';
      owner.dispatchEvent(new Event('input',{bubbles:true}));
    }
  };
  fields.append(compare);
  const consent=el('input'),agreement=el('label',' I can share these sanitized files with the local processor.','agree');
  consent.type='checkbox';
  agreement.prepend(consent);
  const review=el('button','Review source','quiet');
  review.type='button';
  let epoch=0;
  fields.oninput=event=>{
    epoch++;
    if(event.target!==consent)consent.checked=false;
    status.textContent='';
    result.replaceChildren();
  };
  fields.append(agreement,review);
  panel.append(fields,status,result);
  review.onclick=async()=>{
    const turn=++epoch,active=()=>turn===epoch&&current()&&consent.checked;
    fields.disabled=true;
    result.replaceChildren();
    status.textContent='Checking source…';
    try{
      const file=owner.files[0],after=candidate.files[0],recovery=restored.files[0];
      if(!consent.checked||!file)throw Error('Choose an authorized source and confirm sharing.');
      if(!/^(values\.(ya?ml|json)|kustomization\.ya?ml)$/.test(file.name))throw Error('Choose values.yaml, values.json or kustomization.yaml.');
      if(recovery&&!after)throw Error('Include the candidate render when checking recovery.');
      const request={...body,files:{...body.files},hashes:{...body.hashes}};
      for(const [name,input] of [[file.name,file],['candidate.rendered.yaml',after],['recovered.rendered.yaml',recovery]]){
        if(!input)continue;
        if(Object.hasOwn(request.files,name))throw Error('Use a distinct name for the original workload.');
        if(!input.size||input.size>(input===file?128:256)*1024)throw Error('Select a nonempty source up to 128 KiB and renders up to 256 KiB.');
        const bytes=new Uint8Array(await input.arrayBuffer());
        request.hashes[name]=await materialDigest(bytes);
        let text='';
        for(let i=0;i<bytes.length;i+=8192)text+=String.fromCharCode(...bytes.subarray(i,i+8192));
        request.files[name]=btoa(text);
      }
      if(!active())return;
      const response=await api('project',request);
      if(!active())return;
      const source=response.owner,edit=source?.edit;
      if(source?.proposal_sha256!==change.proposal_sha256||source.workload_sha256!==change.source_sha256||
         edit?.name!==file.name||edit.sha256!==request.hashes[file.name]||
         source.candidate_render_sha256!==request.hashes['candidate.rendered.yaml']||
         source.recovery_render_sha256!==request.hashes['recovered.rendered.yaml'])throw Error('Files or proposal changed. Review the workload again.');
      const draft={owner:source,inputs:request.hashes,files:[{...edit,edits:[edit]}]};
      const archive=await sourceCopies(request,draft);
      if(!active())return;
      const save=el('button','Save source draft','quiet');
      save.type='button';
      save.onclick=()=>{
        if(!active())return;
        const a=el('a'),url=URL.createObjectURL(archive);
        a.href=url;
        a.download='krino-workload-draft.zip';
        a.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
      };
      status.textContent=source.tool+' · '+(recovery?'Both supplied renders match.':after?'Candidate render matches.':'Draft only. Render comparison pending.');
      const buttons=el('div','','actions');
      buttons.append(gitOpsPanel({el,details,note,api,current:active,review:source,
        data:{name:file.name,bytes:Uint8Array.from(atob(request.files[file.name]),c=>c.charCodeAt(0))}}));
      buttons.append(save,download('Save source review',source,'krino-source-review.json'));
      result.append(note('Keep the private draft and original source for review and reversal. Check other resources separately.'),
        buttons,details('Source change · '+file.name,note('Byte '+edit.byte_offset),
          el('pre',edit.before+' → '+edit.after),note('Source SHA-256 · '+edit.sha256),note('Draft SHA-256 · '+edit.candidate_sha256)));
    }catch(error){if(turn===epoch&&current())status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  return panel;
}

// The worker accepts only an installed canary decision. No file contents,
// cluster addresses or operator credentials travel in these requests.
function canaryRun({change,api,current,el,note,download,returning}){
  const panel=el('details'),msg=note(''),actions=el('div'),status=el('div');
  msg.setAttribute('role','status');
  const button=(label,fn)=>{
    const b=el('button',label,'quiet');
    b.type='button';
    b.onclick=fn;
    return b;
  };
  let busy=false,decision='',timer;
  const active=()=>panel.isConnected&&current();
  async function check(action){
    if(!active()||busy)return;
    clearTimeout(timer);
    busy=true;
    actions.replaceChildren();
    msg.textContent='Checking the isolated worker…';
    try{
      const response=await api('kube-inventory',{action,authorized:true,proposal:change.proposal_sha256,decision,confirm:action!=='trial'});
      if(!active())return;
      const r=response.trial;
      if(!r||r.proposal!==change.proposal_sha256||!r.decision||(decision&&r.decision!==decision))throw Error('Worker decision changed. Repeat the review.');
      decision=r.decision;
      const state={
        'running':'Canary in progress. Automatic restoration is required.',
        'stopping':'Stopping the trial. Waiting for recovery evidence.',
        'approved':'Both authorizations are present. No trial started in this session.',
        'dry-run-failed':'Admission or baseline checks failed. No change attempted.',
        'recovery-required':'Isolate the canary. Recovery is unconfirmed.',
        'passed-recovered':'Controller checks passed and the original was restored.',
        'failed-recovered':'Candidate failed. The original controller was restored.'
      };
      msg.textContent=state[r.state]||'No verified outcome. Reconcile the canary with the staging operator.';
      status.replaceChildren(note('Approval record'),el('code',r.decision));
      if(r.state==='approved'){
        const now=Date.now()/1000;
        status.append(note('Expires '+new Date(r.expires*1000).toLocaleString()));
        if(r.expires<now+180||r.expires>now+900)status.append(note('Outside the allowed start window. Request new approval if needed.'));
        else{
          const agree=el('label','','agree'),box=el('input');
          box.type='checkbox';
          agree.append(box,'I can run this exact approved canary and restore its original settings.');
          const run=button('Run and restore canary',()=>{if(box.checked)check('dispatch');});
          run.disabled=true;
          box.onchange=()=>{run.disabled=!box.checked;};
          actions.append(agree,run);
        }
      }else if(r.state==='running'||r.state==='stopping'){
        if(r.state==='running')actions.append(button('Stop and recover',()=>check('abort')));
        timer=setTimeout(()=>{if(panel.open)check('trial');},2000);
      }else if(r.receipt){
        const raw=Uint8Array.from(atob(r.receipt),c=>c.charCodeAt(0));
        const result=JSON.parse(new TextDecoder().decode(raw));
        status.append(note('Recorded '+new Date(result.result.finished_at).toLocaleString()+'. Controller checks cannot establish application behavior or security closure.'),
          download('Save staging receipt',result,'krino-canary.json'),
          download('Save signed observation',response.record,'krino-observation.json'));
        status.append(note(canaryHealth(result.result)));
        if(!r.stored)status.append(note('Worker storage failed. Retain the receipt now.'));
      }
    }catch(e){if(active())msg.textContent=e.message;}
    finally{
      busy=false;
      if(active())actions.append(button('Check worker status',()=>check('trial')));
    }
  }
  panel.append(el('summary','Disposable canary'),note('Only a preinstalled, independently signed stage and recovery pair can run. One test replica is restored even after success. No production rollout.'),
    ...returning.map(f=>note('Restoring the original may bring back '+f.title+'.')),msg,status,actions);
  actions.append(button('Check worker status',()=>check('trial')));
  return panel;
}

function canaryHealth(r){
  const outcome=v=>v?'matched':'unconfirmed';
  const related=r.related_sha256?'Pinned policy resources · Original '+outcome(r.before_related)+' · Candidate '+outcome(r.after_related)+' · Restored '+outcome(r.restored_related)+'. ':'';
  if(!r.application)return related+'Application response checks were not configured.';
  return related+'Application response · Original '+outcome(r.baseline_checked)+' · Candidate '+outcome(r.candidate_checked)+
    ' · Restored '+outcome(r.restore_checked)+'. Full transactions and security closure remain unverified.';
}

// The browser creates both patches from bytes it already holds. Full-file
// hunks keep a strict preimage and can include sensitive local context.
// They are never uploaded to the processor, a remote or a deployment API.
async function gitOpsPackage(data,review,path,revision,attestation){
  const e=review.edit;
  if(!sourceName(path)||path.split('/').length>12||
      !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(revision)||/^0+$/.test(revision)||
      path.split('/').at(-1)!==data.name)throw Error('Use the full source commit and a repository-relative path ending with the selected filename.');
  const bytes=data.bytes;
  const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}),encoder=new TextEncoder();
  const before=encoder.encode(e.before),i=e.byte_offset;
  if(await materialDigest(bytes)!==e.sha256||!Number.isInteger(i)||i<0||!before.length||
    !before.every((v,j)=>bytes[i+j]===v))throw Error('The original no longer matches the reviewed source.');
  const draft=new Uint8Array(await new Blob([bytes.subarray(0,i),encoder.encode(e.after),bytes.subarray(i+before.length)]).arrayBuffer());
  if(await materialDigest(draft)!==e.candidate_sha256)throw Error('The draft no longer matches the reviewed edit.');
  const lines=raw=>{
    const text=decoder.decode(raw);
    if(text.includes('\r')||text.includes('\0')||!text.endsWith('\n'))throw Error('For Git patches use a UTF-8 text file with LF endings and a final newline.');
    return text.slice(0,-1).split('\n');
  };
  const source=lines(bytes),candidate=lines(draft);
  const patch=(left,right)=>encoder.encode([
    'diff --git a/'+path+' b/'+path,'--- a/'+path,'+++ b/'+path,
    '@@ -1,'+left.length+' +1,'+right.length+' @@',
    ...left.map(s=>'-'+s),...right.map(s=>'+'+s),''
  ].join('\n'));
  const forward=patch(source,candidate),reverse=patch(candidate,source);
  const record={base_commit:revision,path,source:e.sha256,candidate:e.candidate_sha256,attestation,
    forward_sha256:await materialDigest(forward),reverse_sha256:await materialDigest(reverse),
    review,authorization:'Review only. Verify the recorded commit and blob in a clean checkout. Separate approvals required for staging and reversal.'};
  return draftZIP([['forward.patch',forward],['reverse.patch',reverse],['review.json',encoder.encode(JSON.stringify(record,null,2))]]);
}

function gitOpsPanel({el,details,note,api,review,current,data}){
  const form=el('div'),message=note('');
  message.setAttribute('role','status');
  function input(label,value){
    const field=el('label',label),box=el('input');
    box.autocomplete='off';
    box.value=value;
    field.append(box);
    form.append(field);
    return box;
  }
  const revision=input('Base commit',''),path=input('Repository path',data.name);
  const repository=input('Repository alias for signed ownership (optional)','');
  const save=el('button','Save forward and reverse Git patches','quiet');
  save.type='button';
  save.onclick=async()=>{
    const base=revision.value.trim(),file=path.value.trim(),alias=repository.value.trim();
    const valid=()=>current()&&revision.value.trim()===base&&path.value.trim()===file&&repository.value.trim()===alias;
    save.disabled=true;
    message.textContent='';
    try{
      let attestation;
      if(alias){
        if(!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(alias)||!sourceName(file)||!file.endsWith(data.name)||
           !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(base))throw Error('Check the approved repository alias, commit and source path.');
        message.textContent='Checking ownership with the approved relay…';
        const source=review.edit.sha256;
        const identity=await materialDigest(new TextEncoder().encode(['krino/git-owner/v1','local',alias,base,file,source].join('\n')));
        if(!valid())return;
        attestation=await api('kube-inventory',{action:'ownership',repository:alias,identity,authorized:true});
        if(!valid())return;
        const claim=attestation.ownership;
        if(!attestation.record||claim?.tenant!=='local'||claim.repository!==alias||claim.base_commit!==base||claim.path!==file||
           claim.source!==source||!claim.owner||!(claim.expires*1000>Date.now()))throw Error('No matching current owner. Check the approved relay record.');
      }
      const archive=await gitOpsPackage(data,review,file,base,attestation);
      if(!valid())return;
      const link=el('a'),url=URL.createObjectURL(archive);
      link.href=url;
      link.download='krino-git-review.zip';
      link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      message.textContent=(attestation?'Operator-attested owner · '+attestation.ownership.owner+'. ':'Ownership unverified. ')+
        'Verify the commit, source digest and patch in a disposable checkout. Obtain separate approval for any change.';
    }catch(e){if(current())message.textContent=e.message;}
    finally{save.disabled=false;}
  };
  form.append(save,message);
  return details('Prepare a GitOps review',note('The private ZIP contains the entire original and draft file in patch form. Enter an alias to require a signed source and owner match from the operator. Leave it empty for an unverified draft. No repository access or push.'),form);
}

function policyChange({body,api,current,el,note,details,download}){
  const fields=el('fieldset'),state=note(''),result=el('div');
  state.setAttribute('role','status');
  function field(label,tag='input'){
    const box=el('label',label),node=el(tag);
    if(tag==='input')node.type='file';
    box.append(node);
    fields.append(box);
    return node;
  }
  const mode=field('Permission to remove','select');
  mode.append(new Option('Unrestricted inbound traffic','ingress'),new Option('Unrestricted outbound traffic','egress'),new Option('Service account access through a risky Role','access'));
  const target=field('Policy or binding source (JSON)');
  target.accept='.json';
  const related=field('Related policies or Roles and bindings');
  related.multiple=true;
  related.accept='.json,.yaml,.yml';
  const consent=el('input'),label=el('label','','agree'),review=el('button','Compare permissions','quiet');
  consent.type='checkbox';
  label.append(consent,'I can share these sanitized policy files with the local processor.');
  review.type='button';
  fields.append(label,review);
  let epoch=0;
  fields.oninput=e=>{
    epoch++;
    if(e.target!==consent)consent.checked=false;
    state.textContent='';
    result.replaceChildren();
  };
  review.onclick=async()=>{
    const turn=++epoch,valid=()=>current()&&turn===epoch&&consent.checked;
    if(!valid()||!target.files.length||related.files.length>14){state.textContent='Confirm permission, choose a JSON source and up to 14 supporting files.';return;}
    const file=target.files[0],workload=Object.keys(body.files)[0];
    const request={kind:'kube-policy-'+mode.value,authorized:true,
      files:{'workload.yaml':body.files[workload]},hashes:{'workload.yaml':body.hashes[workload]}};
    fields.disabled=true;
    result.replaceChildren();
    state.textContent='Checking supplied grants and selectors…';
    try{
      const data={name:file.name,bytes:await includeAccessFiles(request,[file,...related.files],true)};
      if(!valid())return;
      const r=await api('project',request);
      if(!valid())return;
      if(Object.keys(request.hashes).some(k=>r.inputs?.[k]!==request.hashes[k])||r.edit?.sha256!==request.hashes['policy.json'])throw Error('Input identity changed. Review again.');
      const e=r.edit;
      const zip=await sourceCopies(request,{inputs:r.inputs,files:[{...e,edits:[e]}],review:r});
      if(!valid())return;
      const save=el('button','Save policy draft','quiet');
      save.type='button';
      save.onclick=()=>{
        if(!valid())return;
        const link=el('a'),url=URL.createObjectURL(zip);
        link.href=url;
        link.download='krino-policy-draft.zip';
        link.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
      };
      state.textContent=r.measure+' · '+r.before+' → '+r.after;
      result.append(note(r.policy+' · remove '+r.path+(r.account?' for '+r.account:'')),note(r.impact),note(r.verify),note(r.recovery),
        note('Only supplied resources were compared. Effective runtime permissions and network enforcement remain unverified.'),
        save,download('Save policy review',r,'krino-policy.json'),
        gitOpsPanel({el,details,note,api,current:valid,data,review:r}));
    }catch(e){if(turn===epoch&&current())state.textContent=e.message;}
    finally{fields.disabled=false;}
  };
  return details('Review network or service account access',
    note('Select a matching NetworkPolicy or RoleBinding. For access changes include the referenced Role. Include overlapping rules to see what remains.'),fields,state,result);
}

async function includeAccessFiles(request,files,policy=false){
  let total=0,first;
  for(const [i,f] of files.entries()){
    total+=f.size;
    if(!f.size||f.size>262144||total>786432)throw Error('Choose nonempty files up to 256 KiB each and 768 KiB combined.');
    const name=policy&&!i?'policy.json':'context-'+i+'.yaml';
    const bytes=new Uint8Array(await f.arrayBuffer());
    if(!i)first=bytes;
    request.hashes[name]=await materialDigest(bytes);
    let value='';
    for(let n=0;n<bytes.length;n+=8192)value+=String.fromCharCode(...bytes.subarray(n,n+8192));
    request.files[name]=btoa(value);
  }
  return first;
}

function accountAccess({body,api,current,el,note,details,download}){
  const fields=el('fieldset'),state=note(''),result=el('div');
  state.setAttribute('role','status');
  const label=el('label','Account, roles, bindings or access decisions'),files=el('input');
  files.type='file';
  files.multiple=true;
  files.accept='.json,.yaml,.yml';
  label.append(files);
  const consent=el('input'),agree=el('label','','agree'),review=el('button','Trace permissions','quiet');
  consent.type='checkbox';
  agree.append(consent,'I can share these sanitized access records with the local processor.');
  review.type='button';
  fields.append(label,agree,review);
  let epoch=0;
  fields.onchange=e=>{
    epoch++;
    if(e.target!==consent)consent.checked=false;
    state.textContent='';
    result.replaceChildren();
  };
  review.onclick=async()=>{
    const turn=++epoch,valid=()=>current()&&turn===epoch&&consent.checked;
    result.replaceChildren();
    if(!valid()||!files.files.length||files.files.length>15){state.textContent='Confirm permission and choose 1 to 15 access records.';return;}
    const workload=Object.keys(body.files)[0],request={kind:'kube-policy-grants',authorized:true,
      files:{'workload.yaml':body.files[workload]},hashes:{'workload.yaml':body.hashes[workload]}};
    fields.disabled=true;
    state.textContent='Tracing permissions…';
    try{
      await includeAccessFiles(request,[...files.files]);
      if(!valid())return;
      const r=await api('project',request);
      if(!valid())return;
      if(Object.keys(request.hashes).some(k=>r.inputs?.[k]!==request.hashes[k]))throw Error('Input identity changed. Review again.');
      state.textContent=r.account+' · Matching bindings '+r.matching_bindings+' · Conflicts '+r.permissions.filter(p=>p.disagreement).length;
      result.append(note(r.scope),note(r.automount));
      if(r.explicit_projection)result.append(note('The workload explicitly mounts a projected service account token. Automatic mounting settings do not disable this projection.'));
      if(r.unresolved.length)result.append(details('Missing roles · '+r.unresolved.length,...r.unresolved.map(x=>note(x))));
      if(!r.permissions.length)result.append(note('No matching grants or decisions in these records. Access remains unknown.'));
      for(const p of r.permissions){
        const title=(p.disagreement?'Conflict · ':'')+p.operation+' · '+p.scope;
        const path=p.paths.length?p.paths.map(x=>note(x)):[note('No matching path supplied.')];
        result.append(details(title,...path,note('Supplied authorization decision · '+p.observation),note(p.impact),note(p.correction)));
      }
      result.append(note(r.verify),note(r.reference),download('Save access review',r,'krino-account.json'));
    }catch(e){if(turn===epoch&&current())state.textContent=e.message;}
    finally{fields.disabled=false;}
  };
  return details('Trace service account permissions',
    note('Include roles and their bindings from the same cluster. Add a matching ServiceAccount or historical SubjectAccessReview if available. Use one resource per file. No credentials or Secrets.'),fields,state,result);
}
