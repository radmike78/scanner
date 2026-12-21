'use strict';
// The receipt authenticates the candidate identity. A matching manifest in
// a supplied SBOM does not authenticate the SBOM author's package claims.
async function compareBuildInventory({receipt,pin,baseline,original,candidate,recovered}){
  const check=(ok,text)=>{if(!ok)throw Error(text);};
  const hex=value=>typeof value==='string'&&/^[0-9a-f]{64}$/.test(value);
  const image=value=>typeof value==='string'&&/^sha256:[0-9a-f]{64}$/.test(value);
  async function read(file,max){
    check(file&&file.size>0&&file.size<=max,'Use a record up to 512 KiB and each Syft file up to 8 MiB.');
    try{
      const bytes=await file.arrayBuffer();
      return [JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),await materialDigest(bytes)];
    }catch{throw Error('Cannot read JSON. Check the selected local files.');}
  }
  const [envelope,receiptHash]=await read(receipt,512<<10);
  const {r,out}=await verifiedReceipt(envelope,pin);
  const approved=r.build.original_manifest;
  if(approved){
    if(!baseline)baseline=approved;
    check(approved===baseline,'The original image differs from the approved build baseline.');
  }
  check(image(baseline),'Enter the approved original image manifest digest for this source-only build.');
  const actors=r.events.map(e=>e.actor);
  check(actors.every(hex)&&new Set(actors).size===3&&hex(r.ticket)&&hex(r.build_sha256)&&
    hex(r.build.source_sha256)&&hex(r.project.job_sha256)&&image(out.layer)&&out.manifest!==baseline,
    'Expected distinct approvers and images in a held build.');
  const type={pip:'python',npm:'npm',yarn:'npm',pnpm:'npm',Maven:'java-archive',Gradle:'java-archive'}[r.project.tool];
  const targets=Object.entries(r.project.targets||{});
  check(typeof type==='string'&&targets.length&&targets.length<=32,'Unsupported dependency targets.');
  const norm=(kind,name)=>kind==='python'?name.toLowerCase().replace(/[-_.]+/g,'-'):name;
  const field=s=>typeof s==='string'&&s.length>0&&s.length<=300&&!/[\x00-\x1f\x7f]/.test(s);
  const inputs={},packages=new Map();
  let version;
  async function collect(stage,file,digest){
    const [sbom,hash]=await read(file,8<<20);
    const meta=sbom.source?.metadata;
    check(sbom.descriptor?.name==='syft'&&field(sbom.descriptor.version)&&
      sbom.source?.type==='image'&&meta?.manifestDigest===digest&&typeof meta.manifest==='string'&&
      meta.manifest.length<=1048576,'Check the '+stage+' Syft image and manifest digest.');
    version??=sbom.descriptor.version;
    check(version===sbom.descriptor.version,'Use the same Syft version in every phase.');
    let bytes,manifest;
    try{
      bytes=Uint8Array.from(atob(meta.manifest),c=>c.charCodeAt(0));
      manifest=JSON.parse(new TextDecoder().decode(bytes));
    }catch{throw Error('Invalid embedded image manifest.');}
    check('sha256:'+await materialDigest(bytes)===digest&&manifest?.schemaVersion===2&&
      Array.isArray(manifest.layers)&&manifest.layers.length>0&&manifest.layers.every(x=>image(x?.digest))&&
      (stage!=='candidate'||manifest.layers.at(-1).digest===out.layer),
      'Embedded manifest bytes or candidate layer do not match.');
    const rows=sbom.artifacts;
    check(Array.isArray(rows)&&rows.length>0&&rows.length<=10000,'Expected 1–10,000 Syft package records per image.');
    for(const a of rows){
      check(field(a?.name)&&field(a.type)&&field(a.version),'Missing package identity or version. Comparison is incomplete.');
      let name=a.name;
      if(a.type==='java-archive'&&typeof a.purl==='string'){
        const m=/^pkg:maven\/([^/@]+)\/([^/@]+)@/.exec(a.purl);
        if(m)name=m[1]+':'+m[2];
      }
      name=norm(a.type,name);
      check(field(name),'Unsupported package identifier.');
      const key=a.type+'\n'+name;
      if(!packages.has(key))packages.set(key,{type:a.type,name,original:[],candidate:[],recovered:[]});
      packages.get(key)[stage].push(a.version);
    }
    inputs[stage]={manifest:digest,sha256:hash,records:rows.length};
  }
  await collect('original',original,baseline);
  await collect('candidate',candidate,out.manifest);
  if(recovered)await collect('recovered',recovered,baseline);
  const changes=[],recoveryDifferences=[],requested=[];
  const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
  const expected=new Set();
  for(const row of packages.values()){
    for(const phase of Object.keys(inputs))row[phase].sort();
    if(recovered&&!same(row.original,row.recovered))recoveryDifferences.push(row);
  }
  for(const [name,pair] of targets){
    check(field(name)&&Array.isArray(pair)&&pair.length===2&&pair.every(field),'Invalid approved versions.');
    const row=packages.get(type+'\n'+norm(type,name));
    // Multiple versions or copies require human reconciliation. A match on
    // just one occurrence must not hide an old transitive dependency.
    const match=!!row&&same(row.original,[pair[0]])&&same(row.candidate,[pair[1]])&&out.observed?.[name]==='observed';
    if(match)expected.add(row);
    requested.push({name,from:pair[0],to:pair[1],match});
  }
  for(const row of packages.values())if(!same(row.original,row.candidate)&&!expected.has(row))changes.push(row);
  return {schema:'krino.build-inventory/v1',state:'held',scope:'User-supplied package comparison only',
    original_bound_to_build:!!approved,receipt_sha256:receiptHash,worker_key_sha256:pin,ticket:r.ticket,source_sha256:r.build.source_sha256,
    job_sha256:r.project.job_sha256,build_sha256:r.build_sha256,syft:version,inputs,requested,changes,
    recovery:!recovered?'not supplied':recoveryDifferences.length?'different':'matching package records',recoveryDifferences};
}

function heldPairTargets(images,pair){
  const groups=pair.digests.map(digest=>images.filter(image=>!image.origin&&image.digest===digest));
  if(groups.length!==2||groups.some(matches=>matches.length!==1)||pair.digests[0]===pair.digests[1])
    throw Error('Both digests need separate local scan approval. No image was selected.');
  const [before,after]=groups.map(matches=>matches[0]);
  if(before.application!==after.application||before.platform!==after.platform)
    throw Error('The approved application or platform differs. No image was selected.');
  return [before,after].map(image=>({image,links:[]}));
}

function pairedScanReport(pair,batch,rows){
  if(batch.ids.length!==2||new Set(batch.ids).size!==2)return null;
  const phases=[];
  const records=rows.filter(row=>batch.ids.includes(row.id));
  if(records.length!==2||new Set(records.map(row=>row.id)).size!==2||
     pair.digests.length!==2||new Set(pair.digests).size!==2)return null;
  for(const [i,expected] of pair.digests.entries()){
    const row=records.find(r=>r.selection.image.digest===expected);
    if(!row||row.selection.policy!==batch.policy||row.selection.image.digest!==expected||
      row.selection.image.origin||row.selection.mode!==batch.mode||
      JSON.stringify(row.selection.engines)!==JSON.stringify(batch.engines))return null;
    phases.push({phase:i?'candidate':'original',scan_id:row.id,manifest:expected,job:row.job||null,
      state:row.state,engines:Object.fromEntries(batch.engines.map(name=>[name,row.engines?.[name]||'unknown']))});
  }
  const image=records[0].selection.image;
  if(records.some(r=>r.selection.image.platform!==image.platform||r.selection.image.application!==image.application))return null;
  if(batch.repeat){
    const matches=rows.filter(r=>r.id===batch.repeat);
    if(matches.length!==1||batch.ids.includes(batch.repeat))return null;
    const row=matches[0],s=row.selection;
    if(s.image.digest!==pair.digests[0]||s.image.origin||s.image.application!==image.application||
      s.image.platform!==image.platform||s.policy!==batch.policy||s.mode!==batch.mode||
      JSON.stringify(s.engines)!==JSON.stringify(batch.engines))return null;
    phases.push({phase:'repeat',scan_id:row.id,manifest:s.image.digest,job:row.job||null,state:row.state,
      engines:Object.fromEntries(batch.engines.map(name=>[name,row.engines?.[name]||'unknown']))});
  }
  return {application:image.application,platform:image.platform,schema:'krino.paired-scan/v1',scope:'Local queue snapshot only. No security closure.',
    as_of:new Date().toISOString(),receipt_sha256:pair.receipt,ticket:pair.ticket,
    build_sha256:pair.build,policy:batch.policy,mode:batch.mode,feed_declarations:batch.feeds,phases};
}

function inventoryReview({el,$,onScan,canScan}){
  const root=$('buildInventoryForm'),fields=el('fieldset'),result=el('div');
  let epoch=0;
  const add=(text,file=true)=>{
    const label=el('label',text),input=el('input');
    if(file){input.type='file';input.accept='.json';}
    else{input.autocomplete='off';input.spellcheck=false;input.maxLength=71;}
    label.append(input);fields.append(label);return input;
  };
  const pin=add('Trusted worker fingerprint',false),receipt=add('Signed build record');
  const base=add('Original manifest digest (leave blank if signed in the build)',false),before=add('Original Syft JSON');
  const after=add('Candidate Syft JSON'),restore=add('Recovered Syft JSON (optional)');
  const run=el('button','Compare packages'),clear=el('button','Clear files','quiet');
  run.type=clear.type='button';
  const actions=el('div','','actions');actions.append(run,clear);
  result.setAttribute('role','status');root.append(fields,actions,result);
  function reset(){
    epoch++;run.disabled=fields.disabled=false;result.replaceChildren();
    for(const f of fields.querySelectorAll('input'))f.value='';
  }
  fields.oninput=()=>{epoch++;result.replaceChildren();};
  clear.onclick=()=>{reset();pin.focus();};
  run.onclick=async()=>{
    const turn=++epoch;
    result.textContent='Checking record and image identities…';run.disabled=fields.disabled=true;
    try{
      const report=await compareBuildInventory({pin:pin.value.trim(),baseline:base.value.trim(),
        receipt:receipt.files[0],original:before.files[0],candidate:after.files[0],recovered:restore.files[0]});
      if(turn!==epoch)return;
      const count=report.requested.filter(t=>t.match).length;
      result.replaceChildren(el('h3',count+' of '+report.requested.length+' requested changes matched'),
        el('p','Signed build record verified · Supplied inventories are unverified · Candidate held'));
      result.append(el('p',report.original_bound_to_build?'Original digest matches signed build scope.':
        'Original digest supplied separately. The build approval did not identify this image.'),el('code',report.inputs.original.manifest));
      for(const t of report.requested)result.append(el('p',t.name+' '+t.from+' → '+t.to+' · '+(t.match?'Matched':'Needs review')));
      const list=(label,rows,field)=>{
        if(!rows.length)return;
        const box=el('details');box.append(el('summary',label+' · '+rows.length));
        const values=a=>a.length?a.slice(0,6).join(', ')+(a.length>6?' …':''):'not listed';
        for(const row of rows.slice(0,50))box.append(el('p',row.name+' ('+row.type+') · '+values(row.original)+' → '+values(row[field])));
        if(rows.length>50)box.append(el('p','Save the comparison for the complete list.'));
        result.append(box);
      };
      list('Other changes to review',report.changes,'candidate');
      if(!report.changes.length)result.append(el('p','No other version changes in the supplied records.'));
      result.append(el('p','Recovery · '+report.recovery));
      list('Recovery differences',report.recoveryDifferences,'recovered');
      const save=el('button','Save comparison JSON','quiet');
      save.type='button';save.onclick=()=>{
        const a=el('a'),url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
        a.href=url;a.download='build-inventory.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
      };
      const buttons=el('div','','actions');
      buttons.append(save);
      if(canScan()){
        const scan=el('button','Review paired scan');
        scan.type='button';
        scan.onclick=()=>onScan({inventory:report,receipt:report.receipt_sha256,ticket:report.ticket,build:report.build_sha256,
          digests:[report.inputs.original.manifest,report.inputs.candidate.manifest]});
        buttons.append(scan);
        result.append(el('p','Scanning requires separate approval for both local images. Choose scanners and confirm on the next screen.'));
      }
      result.append(buttons,transactionPanel(el,report));
    }catch(e){if(epoch===turn)result.textContent=e.message;}
    finally{if(epoch===turn)run.disabled=fields.disabled=false;}
  };
  return reset;
}

async function checkTransaction(inventory,requestBytes,envelope,pin){
  const proof=await verifyLocalEnvelope(envelope,pin);
  const q=proof.request;
  const hash=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
  const check=ok=>{if(!ok)throw Error('The result, request and build must match.');};
  check(proof.schema==='krino.transaction-result/v1'&&proof.worker===inventory.worker_key_sha256&&pin!==proof.worker&&
    proof.approval===await materialDigest(requestBytes)&&q.schema==='krino.transaction/v1'&&
    JSON.stringify(q)===JSON.stringify(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(requestBytes)))&&
    hash(q.original_stdout)&&hash(q.candidate_stdout)&&hash(q.nonce)&&Number.isSafeInteger(q.expires)&&
    q.receipt_sha256===inventory.receipt_sha256&&q.original===inventory.inputs.original.manifest&&
    q.candidate===inventory.inputs.candidate.manifest&&hash(proof.archives.original)&&hash(proof.archives.candidate));
  const events=proof.events;
  const pass=i=>events[i]?.result==='matched';
  const expected=!pass(0)?['original']:pass(1)?['original','candidate','restart','restored']:['original','candidate','restored'];
  check(Array.isArray(events)&&events.length===expected.length&&events.every((e,i)=>e.phase===expected[i]&&
    e.manifest===q[i===0||e.phase==='restored'?'original':'candidate']&&Number.isSafeInteger(e.elapsed_ms)&&e.elapsed_ms>=0&&
    ['matched','failed','mismatch','timeout','overflow'].includes(e.result)));
  check(proof.state===(!pass(0)?'blocked':events.every((e,i)=>pass(i))?'held':'quarantined'));
  return proof;
}

function transactionPanel(el,report){
  const box=el('details'),form=el('fieldset'),status=el('div');
  box.append(el('summary','Check application behavior offline'),form,status);
  status.setAttribute('aria-live','polite');
  const input=(title,file=false)=>{
    const node=el('input'),label=el('label',title);
    if(file){node.type='file';node.accept='.json';}
    else{node.maxLength=64;node.spellcheck=false;node.autocomplete='off';}
    label.append(node);form.append(label);return node;
  };
  const button=(label,action)=>{
    const b=el('button',label,'quiet');b.type='button';form.append(b);
    b.onclick=async()=>{
      form.disabled=true;status.textContent='Checking…';delete report.transaction;
      try{await action();}catch(err){status.textContent=err.message;}
      finally{form.disabled=false;}
    };
  };
  form.oninput=()=>{status.replaceChildren();delete report.transaction;};
  form.append(el('p','For one-shot applications, enter the SHA-256 of each expected output including line breaks. A separate operator must approve the run on a disposable Linux host.'));
  const original=input('Expected original output digest'),candidate=input('Expected candidate output digest');
  button('Save test request',async()=>{
    if(![original,candidate].every(n=>/^[a-f0-9]{64}$/.test(n.value.trim())))throw Error('Enter two lowercase SHA-256 values.');
    const q={schema:'krino.transaction/v1',receipt_sha256:report.receipt_sha256,original:report.inputs.original.manifest,
      candidate:report.inputs.candidate.manifest,original_stdout:original.value.trim(),candidate_stdout:candidate.value.trim(),
      nonce:Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join(''),
      expires:Math.floor(Date.now()/1000)+1800};
    const bytes=new TextEncoder().encode(JSON.stringify(q,null,2)),digest=await materialDigest(bytes);
    const a=el('a'),url=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
    a.download='transaction.json';a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
    status.replaceChildren(el('p','Expires in 30 minutes. Give the operator the file and compare this request digest separately.'),el('code',digest));
  });
  form.append(el('h4','Review a signed run'),el('p','Select the saved request and the operator’s result. These files stay on this device.'));
  const request=input('Saved test request',true),record=input('Signed transaction result',true),pin=input('Test operator fingerprint');
  button('Verify test result',async()=>{
    const req=request.files[0],res=record.files[0],key=pin.value.trim();
    if(!req||!res||req.size>4096||res.size>16384)throw Error('Select the original request and signed result files.');
    let result;
    try{result=JSON.parse(await res.text());}catch{throw Error('Cannot read the result file.');}
    const proof=await checkTransaction(report,await req.arrayBuffer(),result,key);
    const title={held:'Outputs matched · Candidate held',blocked:'Baseline failed · Candidate skipped',
      quarantined:'Test failed · Quarantine required'}[proof.state];
    status.replaceChildren(el('h4',title));
    const names={original:'Original',candidate:'Candidate',restart:'Fresh candidate start',restored:'Original run again'};
    for(const e of proof.events)status.append(el('p',names[e.phase]+' · '+e.result+' · '+e.elapsed_ms+' ms'));
    status.append(el('p','Signature verified. This local test cannot change release status, prove vulnerability closure or confirm a live rollback.'));
    report.transaction={result,operator_key_sha256:key,request:await req.text()};
  });
  return box;
}
