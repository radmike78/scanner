'use strict';
// Source copies exist only in the analyst's current form. The processor has
// no authority to fetch other files or execute project scripts.
function projectReview({el,api,$}) {
  const form=$('projectForm'), kind=$('projectKind'), files=$('projectFiles');
  const names=$('projectNames'), pins=$('projectPins'), consent=$('projectConsent');
  const message=$('projectMessage'), output=$('projectOutput');
  const hints={
    routes:['Select plan.json, observations.json and signature.txt from an authorized route test. Enter the plan fingerprint from its owner. No request goes to the application.'],
    trial:['Enter the fingerprint from the plan owner. Select plan.json, observations.json and signature.txt together. Exclude prompts, outputs and private keys.'],
    headers:['Select one sanitized krino.headers/v1 capture. Exclude URLs, bodies and credentials. No request goes to the application.'],
    kubernetes:['Select one rendered YAML or JSON workload to check container, application and AI settings. No cluster access is needed.'],
    maven:['Select pom.xml files or Gradle dependency declarations and their supported locks. Give modules distinct relative names.','group:artifact'],
    npm:['Select package.json and one lock. npm v3 supports single projects and workspaces. pnpm 11 with a v9 lock and Yarn Classic support one manifest with exact direct pins.','Package'],
    pypi:['Use pyproject.toml with requirements.lock or requirements.in with a SHA-256 lock in requirements.txt or requirements.lock. Include constraints.txt if used. Enter the installed version from the lock. Exact pins without a hash lock support preview only. Plain comments and blank lines are allowed in requirements.in.','Package'],
    linux:['Select a digest-pinned Containerfile or Dockerfile. For a base change use FROM and two sha256 digests.','Package or FROM']
  };
  let epoch=0;
  function resetResult(){
    epoch++;
    output.replaceChildren();
    output.hidden=true;
    message.textContent='';
    if(lookup.disabled)$('readerNote').textContent='';
  }
  function field(row,label,value){
    const container=el('label',label),input=el('input');
    input.required=true;
    input.autocomplete='off';
    input.spellcheck=false;
    input.maxLength=214;
    input.value=value||'';
    container.append(input);
    row.append(container);
    return input;
  }
  function add(name,from,to){
    const row=el('div');
    const first=field(row,hints[kind.value][1],name);
    field(row,'Current',from);
    field(row,'Proposed',to);
    pins.append(row);
    if(pins.children.length>1){
      const remove=el('button','Remove','quiet');
      remove.type='button';
      remove.onclick=()=>{row.remove();resetResult();$('addPin').disabled=false;$('addPin').focus();};
      row.append(remove);
    }
    $('addPin').disabled=pins.children.length>=32;
    return first;
  }
  const clearFolder=sourceFolders({el,$,reset:clear,choose(type,selection,relative){
    kind.value=type;
    clear();
    files.files=selection;
    files.onchange();
    names.querySelectorAll('input').forEach((input,i)=>{input.value=relative[i];});
    pins.querySelector('input').focus();
  }});
  const reader=$('trialReader'), compare=$('compareInventory'), lookup=$('listTrialReaders');
  function clearReaders(){
    reader.replaceChildren(new Option('Review offline',''));
    $('readerNote').textContent='';
    lookup.disabled=false;
  }
  lookup.onclick=async()=>{
    resetResult();
    const turn=epoch;
    clearReaders();
    lookup.disabled=true;
    $('readerNote').textContent='Checking approved readers…';
    try{
      const response=await api('kube-inventory',{action:'catalog',authorized:true});
      if(turn!==epoch)return;
      for(const v of response.scopes||[]){
        if(!v.system_uid||!v.namespace_uid)continue;
        const option=new Option(v.alias+' · '+v.namespace+' · '+v.identity.slice(0,12),v.identity);
        option.dataset.alias=v.alias;
        reader.add(option);
      }
      $('readerNote').textContent=reader.length===1?'No readers with pinned namespace identities. Offline review is available.':'Use the reader named in the approved plan. Observations must be less than five minutes old.';
    }catch(err){if(turn===epoch)$('readerNote').textContent=err.message;}
    finally{lookup.disabled=false;}
  };
  reader.onchange=()=>{consent.checked=false;};
  $('trialPin').oninput=clearReaders;
  function clear(){
    clearFolder();
    resetResult();
    $('projectFields').disabled=false;
    files.value='';
    consent.checked=false;
    names.replaceChildren();
    pins.replaceChildren();
    $('projectHint').textContent=hints[kind.value][0];
    const workload=kind.value==='kubernetes';
    const headers=kind.value==='headers';
    const trial=['trial','routes'].includes(kind.value);
    $('trialPin').value='';
    $('trialPin').required=trial;
    $('planField').hidden=!trial;
    clearReaders();
    compare.open=false;
    compare.hidden=!trial;
    $('projectPackages').hidden=workload||headers||trial;
    $('manifestOptions').hidden=!workload;
    $('manifestOptions').open=false;
    $('manifestContainer').value=$('manifestDigest').value='';
    $('manifestHarden').checked=false;
    $('recorderHex').value=$('canaryReceipt').value='';
    $('canaryReceipt').closest('details').open=false;
    files.multiple=!workload&&!headers;
    $('previewProject').textContent=workload?'Check workload':'Review changes';
    $('projectTitle').textContent=workload?'Review a workload':'Review a change';
    if(headers){
      $('previewProject').textContent='Review response';
      $('projectTitle').textContent='Review application headers';
    }
    if(trial){
      $('previewProject').textContent='Compare results';
      $('projectTitle').textContent=kind.value==='routes'?'Review route tests':'Review an AI trial';
    }
    if(!workload&&!headers&&!trial)add();
  }
  $('manifestOptions').ontoggle=resetResult;
  kind.onchange=clear;
  $('addPin').onclick=()=>{resetResult();add().focus();};
  $('clearProject').onclick=()=>{clear();kind.focus();};
  form.oninput=resetResult;
  files.onchange=()=>{
    clearReaders();
    names.replaceChildren();
    consent.checked=false;
    if(files.files.length>32){files.value='';message.textContent='Select up to 32 files.';return;}
    if(['trial','routes'].includes(kind.value)){
      names.append(note(Array.from(files.files,f=>f.name).join(' · ')));
    }else for(const f of files.files)field(names,'Relative name for '+f.name,f.name);
  };
  const download=(label,data,name)=>{
    const button=el('button',label,'quiet');
    button.type='button';
    button.onclick=()=>{
      const a=el('a');
      const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
      a.href=url;
      a.download=name;
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
    };
    return button;
  };
  const note=t=>el('p',t);
  const details=(label,...nodes)=>{
    const box=el('details');
    box.append(el('summary',label),...nodes);
    return box;
  };
  function headers(r){
    output.append(el('span','Static review','badge'),el('h2',r.application),
      note([r.audience,r.transport.toUpperCase(),r.status,r.headers+' supplied headers'].join(' · ')),
      note(r.complete?'The sender marked this capture complete. Other routes may behave differently.':'Partial capture. Missing headers cannot be assessed.'));
    for(const f of r.findings)output.append(details((f.priority==='high'?'High':'Review')+' · '+f.title,
      note(f.why),el('strong','Recommended action'),note(f.action),el('strong','How to check'),note(f.verify),note(f.reference)));
    if(!r.findings.length)output.append(note('No warning matched these supplied settings. This does not establish application security.'));
    output.append(details('Evidence',note(r.captured_at||'Capture time unavailable'),note('SHA-256 · '+r.sha256),
      download('Save review JSON',r,'krino-headers.json')));
  }
  function needsComparison(r){
    return r.deployment&&r.inventory?.state!=='matched';
  }
  function workloadReview(r){
    const d=r.deployment, i=r.inventory;
    if(!d)return;
    const panel=details('Running container · '+(i?.state||'unconfirmed'),
      note([d.cluster,d.namespace,d.pod,d.container].join(' / ')),
      note('Pod UID · '+d.pod_uid),note('Expected image · '+d.repository+'@sha256:'+d.image_sha256),
      note('Reader · '+d.reader_sha256));
    if(i)panel.append(note('Inventory taken '+i.captured),
      details('Signed reader reference',note('Relay key · '+i.relay_spki_sha256),
        note('Reply · '+i.message_sha256),note('Inventory · '+i.inventory_sha256)));
    panel.append(note(needsComparison(r)?'Do not apply these results to a running service. Check the reader, Pod identity, readiness and runtime image.':'The ready container and image matched at collection time. This does not establish which code or model handled the tests.'));
    panel.open=needsComparison(r);
    output.append(panel);
  }
  function routeReview(r){
    const areas={normal:'Normal operation',ownership:'Record ownership',role:'Role permissions',authentication:'Authentication',validation:'Input validation',budget:'Resource budget',properties:'Property access',workflow:'Business workflow',upstream:'Upstream dependency'};
    const other=r.checks.filter(c=>c.state!=='matched');
    const item=c=>{
      const observed=c.sample?.status||'No valid response';
      const audit=c.sample?.audited;
      return details(c.route+' · '+areas[c.control]+' · '+c.state,
        note(c.id+' · Expected HTTP '+c.expected_status+' · '+observed),
        ...(c.implementation_sha256?[note('Owner test SHA-256 · '+c.implementation_sha256)]:[]),
        ...(c.require_audit?[note(audit===true?'Audit event observed':audit===false?'Audit event absent':'Audit event unverified')]:[]),
        ...(c.guidance?[note(c.guidance)]:[]),note(c.reference));
    };
    output.append(el('span',r.basis==='lab'?'Signed lab observations':'Signed synthetic exercise','badge warn'),
      el('h2',r.application),el('h3',other.length||needsComparison(r)?'Review required':'Submitted cases matched'),
      note(r.matched+' of '+r.checks.length+' matched · '+r.missing+' missing'),
      note('Only status and requested audit events were compared. No route contents, identity or application safety were verified.'),
      ...other.map(item));
    workloadReview(r);
    if(r.matched)output.append(details('Matching checks',...r.checks.filter(c=>c.state==='matched').map(item)));
    output.append(details('Scope and signature',
      note('No valid observation for '+[...r.untested.map(k=>areas[k]),'other application and API controls'].join(', ')+'.'),
      note('Plan expires '+r.expires),
      ...['revision','plan','receipt','observer_spki'].map(k=>note(k.replace('_spki',' key')+' · '+r[k+'_sha256']))),
      download('Save route review',r,'krino-routes.json'));
  }
  function artifactReview(r){
    const a=r.artifact_review;
    if(!a)return;
    const panel=details('Model files · '+a.state,
      note(a.matched+' of '+a.files.length+' matched · '+a.changed+' changed · '+a.missing+' missing'),
      note((a.complete?'Observer reported a complete directory check.':'Directory coverage is incomplete.')+
        (a.unlisted==null?'':' Unlisted entries · '+a.unlisted)),
      note(a.next));
    if(a.measured)panel.append(note('Measured '+a.measured));
    const load=r.load_review;
    if(load){
      panel.append(el('h4','Loader reads · '+load.state),
        note(load.reads.matched+' of '+load.reads.files.length+' matched the approved files. Only instrumented reads are covered.'),
        note(load.reads.next),note('Loader signer · '+load.signer_sha256),note('Receipt · '+load.receipt_sha256));
      for(const item of load.reads.files)if(item.state!=='matched')panel.append(note(item.name+' · '+item.state));
    }else panel.append(note('Runtime reads were not verified.'));
    panel.open=a.state!=='matched'||Boolean(load&&load.state!=='matched');
    const flagged=[],ordinary=[];
    for(const f of a.files){
      const label=f.state==='matched'&&f.risk?'Review loader':f.state;
      const row=details(f.name+' · '+label,
        note(f.role+' · Approved '+f.bytes+' bytes · SHA-256 '+f.sha256),
        note(f.observed?'Observed '+f.observed.bytes+' bytes · SHA-256 '+f.observed.sha256:'No signed file measurement.'));
      if(f.risk)row.append(note(f.risk),el('strong','Recommended action'),note(f.action));
      (f.risk?flagged:ordinary).push(row);
    }
    panel.append(...flagged);
    if(ordinary.length)panel.append(details('Matching file details',...ordinary));
    panel.append(note(a.reference+' · The publisher signed the file names and hashes. The plan owner supplied roles and sizes. File names alone cannot establish file format.'));
    const selector=el('input'),picker=el('label','Authorized local files'),run=el('button','Compare files locally','quiet');
    selector.type='file';
    selector.multiple=true;
    picker.append(selector);
    run.type='button';
    run.disabled=true;
    const status=note(''),evidence=el('div'),turn=epoch;
    status.setAttribute('role','status');
    const approved=new Map(a.files.map(f=>[f.name,f]));
    let generation=0;
    selector.onchange=()=>{
      generation++;
      status.textContent='';
      evidence.replaceChildren();
      run.disabled=!selector.files.length;
    };
    run.onclick=async()=>{
      const attempt=++generation;
      const current=()=>turn===epoch&&generation===attempt&&consent.checked&&panel.isConnected;
      run.disabled=true;
      evidence.replaceChildren();
      try{
        const selected=Array.from(selector.files);
        if(selected.length<1||selected.length>approved.size||new Set(selected.map(f=>f.name)).size!==selected.length||
          selected.some(f=>!approved.has(f.name)||f.size<1||f.size>64*1024*1024)||
          selected.reduce((sum,f)=>sum+f.size,0)>256*1024*1024){
          status.textContent='Choose distinct, nonempty files from the approved names within the size limits.';
          return;
        }
        const items=[];
        for(const file of selected){
          if(!current())return;
          status.textContent='Checking file '+(items.length+1)+' of '+selected.length+'…';
          const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',await file.arrayBuffer()));
          const hash=Array.from(digest,v=>v.toString(16).padStart(2,'0')).join('');
          const expected=approved.get(file.name);
          items.push({name:file.name,sha256:hash,bytes:file.size,
            state:expected.sha256===hash&&expected.bytes===file.size?'matched':'changed'});
        }
        if(!current())return;
        const changed=items.filter(f=>f.state==='changed');
        status.textContent=(items.length-changed.length)+' of '+items.length+' selected copies matched · '+
          (approved.size-items.length)+' not checked locally.'+(changed.length?' Hold these copies and restore the approved files.':'');
        const local={schema:'krino.local-artifact-check/v1',scope:'Unsigned local selection only',plan_sha256:r.plan_sha256,
          receipt_sha256:r.receipt_sha256,statement_sha256:r.publisher.statement_sha256,files:items};
        evidence.append(...changed.map(f=>note(f.name+' · Different bytes')),download('Save unsigned local check',local,'krino-local-files.json'));
      }catch{if(current())status.textContent='Could not read the selected files. Select authorized local copies and try again.';}
      finally{if(current())run.disabled=false;}
    };
    panel.append(details('Check local copies',
      note('Compare up to 64 MiB per file and 256 MiB total with the approved plan. Files stay in this browser. This unsigned check cannot replace the signed observations or authorize use.'),
      picker,run,status,evidence));
    output.append(panel);
  }
  function trialReview(r){
    const attention=r.checks.filter(c=>c.state!=='matched');
    const over=r.peak_memory_mib>r.max_memory_mib;
    const runtime=r.runtime;
    const heading=el('div','','trialHeading');
    heading.append(el('h2',r.workload),el('strong','Signed observations'));
    output.append(heading,el('span',r.basis==='lab'?'Lab evaluation':'Synthetic exercise','badge warn'),el('h3',attention.length||r.budget!=='within'||(r.artifact_review&&r.artifact_review.state!=='matched')||(r.load_review&&r.load_review.state!=='matched')||needsComparison(r)||(runtime&&runtime.state!=='matched')?'Review required':'Within submitted limits'),
      note(r.matched+' of '+r.checks.length+' checks matched · '+r.missing+' missing'),
      note('Behavior · '+r.behavior+' · Budget · '+r.budget),
      note('Peak memory '+r.peak_memory_mib+' MiB of '+r.max_memory_mib+' MiB'+(over?' · Over budget':'')),
      note('The signature matches the supplied plan. These observations alone cannot establish model safety.'));
    if(r.max_cpu_us)output.append(note('CPU time '+r.cpu_us+' of '+r.max_cpu_us+' µs · Elapsed '+r.elapsed_us+' of '+r.max_elapsed_us+' µs'));
    workloadReview(r);
    artifactReview(r);
    if(r.publisher)output.append(details('Publisher statement matched',
      note('The publisher signed a statement for the reported model digest. This does not establish which files the server loaded.'),
      note('Publisher key · '+r.publisher.signer_spki_sha256),note('Builder · '+r.publisher.builder_id_sha256),
      note('Statement · '+r.publisher.statement_sha256),note('Envelope · '+r.publisher.envelope_sha256)));
    if(runtime){
      const describe=v=>v?[v.engine,v.version,v.accelerator,v.driver?'Driver '+v.driver:'',v.cuda?'CUDA '+v.cuda:''].filter(Boolean).join(' · '):'No observation';
      const panel=details('Serving environment · '+runtime.state,
        note('Approved · '+describe(runtime.approved)),note('Image · '+runtime.approved.image_sha256),
        note('Observed · '+describe(runtime.observed)),note('Image · '+(runtime.observed?.image_sha256||'Unknown')),
        note('Reconcile differences before associating results with the intended deployment. A matching record does not verify compatibility, model provenance or device isolation.'));
      panel.open=runtime.state!=='matched';
      output.append(panel);
    }else output.append(note('Serving runtime was outside the submitted plan.'));
    function item(c){
      const row=el('div','','row reviewItem');
      row.append(el('strong',c.id+' · '+c.state),note(c.kind+' · Expected '+c.expected+' · '+c.actual));
      if(c.latency_us)row.append(note(c.latency_us+' µs · limit '+r.max_latency_us+' µs'));
      if(c.guidance)row.append(note(c.guidance));
      if(c.reference)row.append(note(c.reference));
      return row;
    }
    for(const c of attention)output.append(item(c));
    if(r.matched)output.append(details('Matching checks',...r.checks.filter(c=>c.state==='matched').map(item)));
    output.append(details('Scope and signature',note('Observed '+r.observed+' · Plan expires '+r.expires),
      ...['model','suite','plan','receipt','observer_spki'].map(k=>note(k.replace('_spki',' key')+' · '+r[k+'_sha256']))),
      download('Save trial review',r,'krino-trial.json'));
  }
  function show(r,body,turn){
    const edits=r.files||[];
    output.append(el('span','Preview only · No build approval','badge warn'),el('h2',r.tool+' change review'));
    for(const [name,pair] of Object.entries(r.targets)){
      const row=el('div','','row reviewItem');
      row.append(el('strong',name),el('span',pair.join(' → ')));
      if(Object.hasOwn(r.transitive||{},name))row.append(note('Transitive change · Requires lock resolution'));
      const match=r.matches?.find(m=>m.package===name);
      if(match?.affected)row.append(note('Listed against current version · '+match.affected.join(', ')));
      if(match?.conflicts)row.append(note('Advisory conflicts with proposed version · '+match.conflicts.join(', ')));
      output.append(row);
    }
    for(const hold of r.holds||[])output.append(note(hold));
    if(r.research)output.append(details('Signed research scope',note('Only explicitly listed versions are matched. No match cannot establish safety or vendor support.'),note('Expires '+r.expires+' · '+r.research)));
    if(r.compared_packages)output.append(note(r.compared_packages+' package entries in the supplied dependency record.'));
    if(r.kind==='pypi'&&r.compared_packages)output.append(note('For bounded ranges such as >=1.0,<2, the source change raises the minimum to the proposed version and keeps the upper limit. The installed version comes from the lock.'));
    output.append(details('Source changes · '+edits.length+(edits.length===1?' file':' files'),
      ...edits.map(f=>details(f.name,...f.edits.map(e=>note('Byte '+e.byte_offset+' · '+e.before+' → '+e.after)),note('Proposed SHA-256 · '+f.candidate_sha256))),
      ...Object.entries(r.inputs).map(([n,h])=>note(n+' · '+h))));
    if(r.maven_modules)output.append(details('Module resolution inputs',
      ...Object.entries(r.maven_modules).map(([path,pair])=>details(path,...pair.map(req=>el('pre',req))))));
    if(r.maven_requests)output.append(details('Offline Maven resolution inputs',note('Original and proposed coordinates for a separately authorized worker.'),...r.maven_requests.map(request=>el('pre',request))));
    for(const line of r.checks||[])output.append(note(line));
    output.append(details('Before approval',note('Confirm support and compatibility. Build in isolation, compare inventories, run application tests and independently reassess the candidate. Keep the original digest and review returning exposures before rollback.')));
    if(edits.length&&!r.matches?.some(m=>m.conflicts?.length)){
      const save=el('button','Save edited copies','quiet');
      save.type='button';
      save.onclick=async()=>{
        save.disabled=true;
        try{
          const zip=await sourceCopies(body,r);
          if(epoch!==turn||!consent.checked)return;
          const a=el('a'),url=URL.createObjectURL(zip);
          a.href=url;
          a.download='krino-draft.zip';
          a.click();
          setTimeout(()=>URL.revokeObjectURL(url),30000);
        }catch(err){if(epoch===turn)message.textContent=err.message;}
        finally{save.disabled=false;}
      };
      output.append(details('Draft files',note('Includes edited files and the review. Keep this private. Resolve dependencies and regenerate locks before building. All review holds still apply.'),save));
    }
    const handoff=resolutionPanel({review:r,files:body.files,current:()=>epoch===turn&&consent.checked,el,details,note});
    if(handoff)output.append(handoff);
    output.append(download('Save review JSON',r,'krino-project.json'));
  }
  form.onsubmit=async event=>{
    event.preventDefault();
    resetResult();
    const turn=epoch;
    message.textContent='Checking the selected files…';
    $('projectFields').disabled=true;
    try{
      const body={kind:kind.value,files:Object.create(null),hashes:Object.create(null),targets:Object.create(null),authorized:consent.checked};
      const signed=['trial','routes'].includes(body.kind);
      if(signed){
        body.trial_pin=$('trialPin').value;
        if(compare.open&&reader.value){
          body.reader_identity=reader.value;
          body.reader=reader.selectedOptions[0].dataset.alias;
          message.textContent='Checking signatures and refreshing the selected inventory…';
        }
      }
      if(body.kind==='kubernetes' && $('manifestOptions').open){
        body.container=$('manifestContainer').value.trim();
        body.harden=$('manifestHarden').checked;
        body.digest=$('manifestDigest').value.trim();
        const receipt=$('canaryReceipt').files[0],pin=$('recorderHex').value.trim();
        if(receipt||pin){
          if(!receipt?.size||receipt.size>8192||!body.container||!/^[0-9a-f]{64}$/i.test(pin))throw Error('Supply the container, receipt up to 8 KiB and separate public key.');
          const bytes=new Uint8Array(await receipt.arrayBuffer());
          let doc;
          try{doc=JSON.parse(new TextDecoder().decode(bytes));}catch{throw Error("Choose a signed JSON receipt.");}
          if(!doc?.result?.proposal_sha256 || !doc.signature)throw Error('Select a signed rollout receipt.');
          body.receipt=btoa(String.fromCharCode(...bytes));
          body.recorder=pin;
        }
      }
      let total=0;
      const paths=names.querySelectorAll('input');
      for(const [i,file] of Array.from(files.files).entries()){
        const name=signed?file.name:paths[i].value.trim();
        if(signed&&!['plan.json','observations.json','signature.txt'].includes(name))throw Error('Choose plan.json, observations.json and signature.txt only.');
        total+=file.size;
        if(!file.size||file.size>256*1024||total>1048576)throw Error('Select nonempty files up to 256 KiB each and 1 MiB combined.');
        if(Object.hasOwn(body.files,name))throw Error('Give each file a distinct project-relative name.');
        const bytes=await file.arrayBuffer();
        const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
        body.hashes[name]=Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('');
        const data=new Uint8Array(bytes);
        let raw='';
        for(let n=0;n<data.length;n+=8192)raw+=String.fromCharCode(...data.subarray(n,n+8192));
        body.files[name]=btoa(raw);
      }
      for(const row of pins.children){
        const [pkg,from,to]=Array.from(row.querySelectorAll('input'),x=>x.value.trim());
        if(Object.hasOwn(body.targets,pkg))throw Error('Enter each package once.');
        body.targets[pkg]=[from,to];
      }
      if(turn!==epoch)return;
      const result=await api('project',body);
      if(turn!==epoch)return;
      if(body.kind==='kubernetes')showManifest({r:result,el,details,download,output,note,body,api,current:()=>epoch===turn&&consent.checked});
      else if(body.kind==='headers')headers(result);
      else if(body.kind==='routes')routeReview(result);
      else if(body.kind==='trial')trialReview(result);
      else show(result,body,turn);
      message.textContent='';
      output.hidden=false;
      output.focus();
    }catch(err){if(turn===epoch)message.textContent=err.message;}
    finally{if(turn===epoch)$('projectFields').disabled=false;}
  };
  clear();
  return {clear,start(eco,name,from,to,id){
    kind.value=eco;
    clear();
    pins.replaceChildren();
    add(name,from,to);
    message.textContent='From '+id+' · Confirm the source and target for this application.';
    location.hash='project';
  }};
}
