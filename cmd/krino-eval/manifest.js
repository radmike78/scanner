'use strict';

// Compare only declarations on the exact submitted and rendered documents.
// A removed warning does not imply a change in the live workload.
function showManifest({r,el,details,download,output,note}) {
  const {original,change,candidate,hold}=r;
  const linked=change && candidate && !hold &&
    change.source_sha256===original.sha256 && change.candidate_sha256===candidate.sha256 &&
    ['kind','name','namespace'].every(k=>candidate[k]===original[k]);
  const identity=original.namespace ? original.namespace+'/'+original.name : original.name;
  const high=review=>review.findings.filter(f=>f.priority==='high').length;
  const key=f=>f.scope+'/'+f.id;
  const proposed=new Set(linked ? candidate.findings.map(key) : []);
  const current=new Set(original.findings.map(key));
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
        after && !current.has(key(f)) ? ' · New in proposal' : '';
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
