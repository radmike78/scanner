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
    output.append(manifestOwner({change,body,api,current,el,note,details,download}));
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
  output.append(details('Evidence and downloads',...identifiers,note('Exports include all findings regardless of filters.'),exports));
}

// Reuse the authenticated project route and local byte-checked ZIP builder.
// The proposal and supplied renders have no rollout authority.
function manifestOwner({change,body,api,current,el,note,details,download}){
  const panel=details('Edit Helm values or Kustomize source',
    note(change.harden?'Choose kustomization.yaml with this workload as its only resource.':
      'Choose kustomization.yaml with one workload or values.yaml with the matching repository and digest.'));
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
      buttons.append(save,download('Save source review',source,'krino-source-review.json'));
      result.append(note('Keep the private draft and original source for review and reversal. Check other resources separately.'),
        buttons,details('Source change · '+file.name,note('Byte '+edit.byte_offset),
          el('pre',edit.before+' → '+edit.after),note('Source SHA-256 · '+edit.sha256),note('Draft SHA-256 · '+edit.candidate_sha256)));
    }catch(error){if(turn===epoch&&current())status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  return panel;
}
