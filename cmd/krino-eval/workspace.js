'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const input = $('format');
  const profiles = {'':'All applicable practices', hardening:'Security configuration', industry:'Industry practices', vendor:'Vendor guidance', operations:'Operational readiness', performance:'Resource management', resilience:'Availability and resilience', recovery:'Backup and recovery', lifecycle:'Lifecycle and support', compliance:'Compliance'};
  function choices(selector, keys) {
    selector.replaceChildren(...keys.map(key => new Option(profiles[key],key)));
  }
  choices($('profile'),Object.keys(profiles));
  for (const kind of ('container running_container oci_image container_image kubernetes k8s openshift openshift_virtualization vsphere esxi vcenter vmware nutanix aos ahv prism nkp rhel ubuntu debian linux linux_host windows_server active_directory postgresql database ai ai_workload ai_inference gpu aws azure gcp network storage ci_cd supply_chain service').split(' '))
    $('technology').add(new Option(kind.replaceAll('_',' '),kind));
  const notes = {
    vsphere:'Choose a sanitized dasConfig or toolsVersionStatus2 JSON export and enter the vSphere release. No live connection is made.',
    'oci-archive':'Select a sanitized single-image OCI tar and enter the trusted manifest digest. The local worker reads the archive without starting it. Only package coordinates, image identity and posture persist. Maximum 4 MiB including expanded layers. No CVE matching.',
    'oci-layout':'Use a Linux OCI layout and its trusted platform manifest digest. Select the two metadata files, then the manifest, config and layers in blobs/sha256. You can select all files in that folder. Your browser checks the blobs. Only image identifiers, platform and a user classification go to the local worker. No vulnerability feeds or CVE engines run.',
    'oci-config':'Choose a sanitized OCI image configuration JSON, including os, architecture and config.User. Remove environment variables and credentials.',
    configuration: 'Choose a sanitized krino.configuration/v1 JSON export. Try testdata/practices.json for synthetic data. No credentials or scanner reports.',
    combine: 'Use sanitized, authorized files for one manifest. Supply a digest-bound SBOM with scanner reports. Original files are stored locally. Imported coverage stays incomplete. VEX is advisory only.',
    results: 'Choose a krino.results/v1 JSON document with embedded reports or a file inventory from krino sbom generate. Try testdata/results.json for a synthetic example.',
    snapshot: 'Choose a krino.snapshot/v1 JSON document. Try testdata/coordination.json for a synthetic review exercise.',
    bundle: 'Choose a Krino bundle JSON with asset collection times. Coverage stays unknown or partial.',
    'dpkg-status': 'Use a copy of a Debian status file. Only summarized inventory and evidence fingerprints are retained.',
    'dpkg-query': 'Use installed package rows with tab-separated name:architecture, version, installed and ok fields.',
    'rpm-query': 'Use one tab-separated name:architecture and epoch:version-release per line.',
    'windows-dism': 'Use a supported Windows DISM JSON array of PackageName and PackageState fields. Pending operations prevent acceptance.',
    guest: 'Use a Krino guest JSON record with VMware, Nutanix or OpenShift Virtualization identity and installed packages.',
    pod: 'Choose one exported v1 Pod JSON with UID and creation time. Only the projected posture and evidence digest are stored.',
    openshift: 'Choose one exported OpenShift v1 Pod JSON with UID and creation time.',
    inference: 'Use an inference inventory JSON record with accelerator, model and service metadata. Never upload models.',
    xccdf: 'Use XCCDF 1.2 results XML and the exact target identifier.',
    oval: 'Use OVAL results XML and the exact target identifier.',
    ckl: 'Use a STIG checklist XML and the exact asset identifier.',
    oscal: 'Use OSCAL assessment results JSON and the subject UUID.',
    poam: 'Use an OSCAL POA&M JSON document and the subject UUID.',
  };
  const notice = message => { $('notice').textContent = message; };
  function pick() {
    const type = input.value;
    const contextual = !['results', 'snapshot', 'bundle', 'configuration'].includes(type);
    $('profileLabel').hidden = type !== 'configuration';
    $('techLabel').hidden = type !== 'configuration';
    const needsCluster = ['pod', 'openshift'].includes(type);
    $('policyLabel').hidden = !needsCluster;
    $('admission').replaceChildren(new Option('Unknown',''));
    if (needsCluster) $('admission').add(type==='pod' ?
      new Option('Restricted Linux · Kubernetes 1.22 or later','restricted-linux-1.22+') :
      new Option('Restricted-v2 · OpenShift 4.18','restricted-v2-4.18'));
    const archive=type==='oci-archive';
    $('platformLabel').hidden=$('imagePlatform').disabled=!archive;
    $('imagePlatform').value='';
    const layout=type==='oci-layout';
    $('layoutLabel').hidden=$('layoutLabel').disabled=!layout;
    $('layout').value=$('blobs').value='';
    const combine=type==='combine';
    $('reportScopeLabel').hidden=!(combine||type==='results');
    $('documents').hidden=$('documents').disabled=!combine;
    for(const field of $('documents').elements)field.value='';
    $('fileLabel').hidden=$('file').disabled=layout||combine;
    $('assetPrompt').textContent=(layout||archive||combine)?'Trusted platform manifest digest (sha256:…)':'Asset or control target ID';
    if(layout||archive||combine)$('asset').pattern='sha256:[0-9a-f]{64}';
    else $('asset').removeAttribute('pattern');
    $('guide').textContent = notes[type];
    $('context').disabled = $('context').hidden = !contextual;
    $('extra').hidden = $('source').disabled = !(needsCluster || type === 'vsphere' || ['dpkg-status', 'dpkg-query', 'rpm-query', 'windows-dism'].includes(type));
    $('prompt').textContent = type === 'vsphere' ? 'vSphere version' : needsCluster ? 'Cluster name' : 'Operating system release';
    $('file').value = '';
    $('confirm').checked = false;
  }
  pick();
  input.onchange = pick;
  async function api(path, body) {
    const response = await fetch('/local/' + path, body === undefined ? {} : {
      method: 'POST', headers: {'Content-Type': 'application/json', 'X-Krino-Intent': 'local'},
      body: JSON.stringify(body),
    });
    if (response.status === 401) throw Error('Session expired. Return to the demo link to sign in again.');
    if (!response.ok) throw Error((await response.text()).slice(0, 240));
    return response.status === 204 ? null : response.json();
  }
  const el = (tag, value, cls) => {
    const node = document.createElement(tag);
    if (value) node.textContent = value;
    if (cls) node.className = cls;
    return node;
  };
  let pair=null,pairBatch=null,inventoryAnalyst=false,renderedPair='';
  const buildInventory=inventoryReview({el,$,canScan:()=>inventoryAnalyst,onScan:selection=>{
    if(!inventoryAnalyst)return;
    if(auditBusy){notice('Wait for the active scanner request to finish.');return;}
    requested=[];pair=selection;pairBatch=null;location.hash='scan';
  }});
  const exercise=buildExercise({el,api,$});
  let approvals, auditBusy=false, requested=[], targets=[], watching=[], queueTimer, queueGeneration=0;
  let collection=null,expiryTimer,scanTarget=null;
  function scanManifest(digest,platform,source){
    if(auditBusy||!inventoryAnalyst)return;
    scanTarget={digest,platform,source};
    requested=[];collection=null;pair=pairBatch=null;
    if(location.hash==='#scan')auditCatalog();
    else location.hash='scan';
  }
  $('findManifestForm').onsubmit=e=>{
    e.preventDefault();
    scanManifest($('lookupManifest').value,'','Entered digest');
  };
  const auditNames={krino:'Krino',trivy:'Trivy',grype:'Grype',clair:'Clair'};
  function feedBasis(f){
    return ({historical:'Historical regression',synthetic:'Synthetic data',evaluation:'Evaluation feed'})[f?.basis]||'Origin unspecified';
  }
  // Update only from the last inspected policy. Do not extend the session
  // by polling for credentials or worker state while the operator is idle.
  let feedTimer;
  function watchPolicy(policy){
    clearTimeout(feedTimer);
    const bar=$('feedReminder');
    bar.hidden=true;
    if(!policy||!inventoryAnalyst)return;
    const warn=()=>{
      if(!inventoryAnalyst){bar.hidden=true;return;}
      const now=Date.now();
      const names=Object.keys(auditNames).filter(k=>policy.feeds[k]&&
        scannerAvailability(policy,k,now).until-now<=3600000);
      bar.hidden=!names.length;
      if(names.length)bar.querySelector('span').textContent='Last checked approvals expired or due within an hour · '+names.map(k=>auditNames[k]).join(', ')+'.';
      feedTimer=setTimeout(warn,30000);
    };
    warn();
  }
  let feedRequest=0;
  async function feedStatus(){
    const current=++feedRequest, box=$('feedStatus');
    box.replaceChildren(el('p','Reading worker policy…'));
    try{
      const c=await api('image-audit');
      if(current!==feedRequest)return;
      watchPolicy(c);
      box.replaceChildren(el('p','Policy as of '+new Date().toLocaleTimeString()+'. The worker rechecks each database when a scan runs.'));
      for(const [key,label] of Object.entries(auditNames)){
        const expiry=c.feeds[key], item=c.identities?.[key];
        const {until,issue,valid}=scannerAvailability(c,key,Date.now());
        const state=[valid?feedBasis(item):'',issue].filter(Boolean).join(' · ');
        const line=el('details');
        line.append(el('summary',label+' · '+state));
        if(Number.isFinite(until))line.append(el('p','Policy access ends '+new Date(until).toLocaleString()));
        else line.append(el('p','No feed approved for this engine.'));
        if(item)line.append(el('p','Reader '+item.reader+' · Issued '+new Date(item.issued).toLocaleString()),el('code',item.sha256));
        box.append(line);
      }
    }catch(e){if(current===feedRequest)box.replaceChildren(el('p',e.message));}
  }
  $('inspectFeeds').onclick=feedStatus;
  const selectedEngines=()=>Array.from($('auditChecks').querySelectorAll(':checked'),x=>x.value);
  const auditNote=text=>{$('auditMessage').textContent=text;};
  function auditLock(busy){
    auditBusy=busy;
    $('auditInputs').disabled=$('auditRefresh').disabled=$('exitPair').disabled=$('batchNext').disabled=$('saveRemaining').disabled=$('lookupButton').disabled=busy;

  }
  function chosen(){
    const first=$('auditImage').value;
    return targets.filter((t,i)=>first==='all'||String(i)===first||$('extraImages').querySelector('input[value="'+i+'"]:checked'));
  }
  registryPolicyForm({$,api});
  const schedules=scanSchedules({$,el,api,auditLock,watchQueue});
  function reviewAudit(){
    const list=chosen();
    $('auditDigest').textContent=list.map(t=>t.image.digest).join(' · ');
    $('auditLinks').textContent=pair?'Original then held candidate · Build '+pair.build.slice(0,12)+' · Local inventory only':list.flatMap(t=>t.links.map(l=>l.registry+' / '+l.repository+':'+l.image.tag)).join(' · ')||'Local history only. Start from Integrations to link results to a registry.';
    const selected=selectedEngines(), delay=Number($('auditDelay').value)*60000;
    const now=Date.now();
    const valid=selected.filter(n=>scannerAvailability(approvals,n,now+delay).valid);
    const warnings=selected.flatMap(name=>{
      const {issue}=scannerAvailability(approvals,name,now+delay);
      return issue?[auditNames[name]+' · '+issue.toLowerCase()]:[];
    });
    const stale=list.some(t=>t.links.some(l=>!(Date.parse(scope(l.image)?.due)>now+delay)));
    $('auditScope').textContent=(list.some(t=>t.image.origin)?'Registry transfer · Verify approved content before offline inventory. ':'')+list.length+(list.length===1?' image':' images')+' · '+valid.length+' of '+selected.length+' selected scanners have accessible inputs and approval for this start time. Coverage is partial. No matches cannot establish safety.';
    if(warnings.length)$('auditScope').textContent+=' At scheduled start · '+warnings.join(' / ');
    if(stale)$('auditScope').textContent+=' Registry access must cover the scheduled start.';
    $('auditStart').disabled=stale||!list.length||!valid.length||Date.parse(approvals.expires)<=Date.now()+delay||
      !!pair&&(list.length!==2||list.some((t,i)=>t.image.digest!==pair.digests[i]));
    schedules.review(!pair&&!collection&&list.length===1&&list[0].links.length<=1?list[0]:null,
      approvals,{policy:approvals.policy,engines:selected,mode:$('auditMode').value},!$('auditStart').disabled&&delay===0);
    $('auditStart').textContent=list.length===1?'Start image scan':'Queue '+list.length+' scans';
  }
  function clearAudit(){
    watching=[];
    $('auditResult').hidden=true;
    $('auditResult').removeAttribute('href');
    $('auditProgress').replaceChildren();
    $('pairReceipt').replaceChildren();pairBatch=null;renderedPair='';
    auditNote('Check the platform and digest before starting.');
  }
  function batchNotice(count){
    $('continuation').hidden=!collection;
    if(!collection)return;
    const remaining=new Set(requested.map(img=>img.digest)).size;
    $('batchScope').textContent=(collection.total-remaining)+' of '+collection.total+' queued. '+
      (count?count+' ready for review. ':'')+(remaining?'Confirm each approved batch separately.':'Review coverage below.');
    $('batchNext').hidden=!remaining||!!count;
    $('saveRemaining').hidden=!remaining;
    $('saveStatus').textContent='';
    $('auditRefresh').hidden=true;
  }
  $('batchNext').onclick=()=>{if(collection&&requested.length)auditCatalog();};
  async function auditCatalog(){
    if(auditBusy)return;
    auditLock(true);
    clearAudit();
    $('auditForm').hidden=true;
    $('auditRefresh').hidden=!!collection;
    clearInterval(expiryTimer);
    batchNotice(0);
    $('exitPair').hidden=!pair&&!scanTarget;
    $('findManifest').hidden=!!(pair||requested.length||scanTarget);
    $('reviewManifest').hidden=!scanTarget;
    $('manifestIdentity').textContent=scanTarget?.digest||'';
    $('manifestSource').textContent=scanTarget?scanTarget.source+' · Check the current application and platform. A local scan does not reassess the cluster or update registry links.':'';
    $('lookupManifest').value='';
    auditNote('Checking worker and approvals…');
    try{
      const selection=requested;
      const c=await api('image-audit');
      if(selection!==requested||$('auditPanel').hidden)return;
      approvals=c;
      watchPolicy(c);
      targets=scanTarget?reviewedManifest(c.images,scanTarget):pair?heldPairTargets(c.images,pair):requested.length?registryReview(requested,scope,c.images,Date.now(),!!collection):c.images.filter(i=>!i.origin).map(image=>({image,links:[]}));
      if(!targets.length)throw Error('Choose an approved repository or image in Integrations to request a registry transfer.');
      const sel=$('auditImage');
      const names=targets.map(({image:i})=>i.application+' · '+i.platform+' · '+i.digest.slice(7,19));
      sel.replaceChildren(...names.map((n,i)=>new Option(n,String(i))));
      if(names.length>1)sel.add(new Option('All '+names.length+' images in this selection','all'));
      if(!collection&&requested.length&&targets.length<new Set(requested.map(i=>i.digest)).size)
        collection={total:new Set(requested.map(i=>i.digest)).size};
      batchNotice(targets.length);
      $('auditDetails').open=targets.length<=3;
      sel.disabled=!!scanTarget||!!pair||!!collection;
      if(pair||requested.length&&names.length>1)sel.value='all';
      $('additional').hidden=!!pair||requested.length>0||names.length<2;
      $('extraImages').replaceChildren(...names.map((name,i)=>{
        const check=el('input'),label=el('label','','agree');
        check.type='checkbox';check.value=String(i);
        label.append(check,name);return label;
      }));
      $('auditDelay').value='0';
      $('auditChecks').replaceChildren();
      for(const [name,label] of Object.entries(auditNames)){
        const input=el('input'),row=el('label','','agree'),until=c.feeds[name];
        input.type='checkbox';input.value=name;const state=scannerAvailability(c,name,Date.now());
        input.checked=state.valid;
        const status=!state.valid?state.issue.toLowerCase():feedBasis(c.identities?.[name])+' · until '+new Date(state.until).toLocaleString();
        row.append(input,label+' · '+status);
        $('auditChecks').append(row);
      }
      $('auditForm').hidden=false;
      auditNote('Check the platform and digest before starting.');
      reviewAudit();
      expiryTimer=setInterval(()=>{if(!auditBusy&&approvals)reviewAudit();},30000);
      redraw();
    }catch(e){approvals=null;auditNote(e.message);}
    finally{auditLock(false);}
  }
  $('exitPair').onclick=()=>{scanTarget=null;pair=null;requested=[];auditCatalog();watchQueue();};
  $('auditRefresh').onclick=()=>{auditCatalog();watchQueue();};
  $('auditImage').onchange=()=>{
    $('additional').hidden=!!requested.length||targets.length<2||$('auditImage').value==='all';
    for(const box of $('extraImages').querySelectorAll('input'))box.checked=false;
  };
  $('auditForm').oninput=()=>{clearAudit();reviewAudit();};
  $('auditForm').onchange=()=>{clearAudit();reviewAudit();};
  $('auditForm').onsubmit=async e=>{
    e.preventDefault();
    if(auditBusy||!approvals)return;
    reviewAudit();
    if($('auditStart').disabled)return;
    auditLock(true);
    clearAudit();
    const scopePair=pair,submitted=collection;
    const items=chosen().map(({image,links})=>({links,selection:{
      policy:approvals.policy,image,engines:selectedEngines(),mode:$('auditMode').value
    }}));
    try{
      watching=await api('scan-queue',{items,delay_seconds:Number($('auditDelay').value)*60});
      if(submitted&&submitted===collection){
        if(!Array.isArray(watching)||watching.length!==items.length||new Set(watching).size!==items.length)
          throw Error('Could not confirm the complete reservation.');
        const sent=new Set(items.map(i=>i.selection.image.digest));
        requested=requested.filter(img=>!sent.has(img.digest));
        $('auditForm').hidden=true;
        clearInterval(expiryTimer);
        batchNotice(0);
      }
      if(scopePair&&scopePair===pair){
        const {engines,mode,policy}=items[0].selection;
        pairBatch={ids:watching,engines,mode,policy,
          feeds:Object.fromEntries(engines.map(n=>[n,approvals.identities?.[n]||null]))};
      }
      auditNote('Queued. Follow progress below or return to this page later.');
      watchQueue();
    }catch(err){auditNote(err.message+' Check the queue before retrying.');}
    finally{auditLock(false);}
  };
  async function repeatOriginal(original,batch){
    if(auditBusy||batch!==pairBatch||batch.repeat)throw Error('Review the current selection.');
    auditLock(true);
    try{
      const c=await api('image-audit');
      if(batch!==pairBatch||batch.repeat||c.policy!==batch.policy||Date.parse(c.expires)<=Date.now())
        throw Error('The current policy changed or expired.');
      const {image}=heldPairTargets(c.images,original)[0];
      const selection={image,policy:c.policy,mode:batch.mode,engines:batch.engines};
      const ids=await api('scan-queue',{items:[{selection,links:[]}],delay_seconds:0});
      if(batch!==pairBatch)return;
      if(!Array.isArray(ids)||ids.length!==1)throw Error('Unable to confirm reservation.');
      batch.repeat=ids[0];watching=[...batch.ids,batch.repeat];
      auditNote('Repeat assessment requested. The original image remains unchanged.');
      watchQueue();
    }finally{auditLock(false);}
  }
  function watchQueue(){
    clearTimeout(queueTimer);
    const current=++queueGeneration;
    async function update(){
      try{
        const rows=await api('scan-queue');
        const jobs=rows.some(r=>r.job)?(await api('jobs')).jobs:[];
        if(current!==queueGeneration)return;
        let active=0,finished=0;
        const cards=rows.map(row=>{
          const {image,engines,mode}=row.selection;
          const job=jobs.find(j=>j.id===row.job);
          const running=['queued','running'].includes(row.state);
          const selected=watching.includes(row.id);
          const pending=running||row.job&&job&&!job.captured&&['queued','running'].includes(job.state);
          if(pending)active++;
          if(selected&&!pending)finished++;
          const status=job?.captured?'Partial coverage':row.job?(pending?'Analyzing results':job?.state||'Check History'):row.state;
          const card=el('article','','card');
          const phase=pairBatch?.ids.includes(row.id)?pair.digests.indexOf(image.digest):-1;
          if(pairBatch?.repeat===row.id)card.append(el('strong','Original image · repeat'));
          else if(phase>=0)card.append(el('strong',phase?'Held candidate':'Original image'));
          card.append(el('strong',image.application+' · '+image.platform+' · '+status.replaceAll('_',' ')),
            el('p',new Date(row.created).toLocaleString()+' · '+mode+' · Attempts '+row.attempts),
            el('code',image.digest),
            el('p',engines.map(n=>auditNames[n]+' · '+row.engines[n].replaceAll('_',' ')).join('   /   ')));
          if(image.origin?.index)card.append(el('p','Pinned platform index · '+image.origin.index));
          if(image.origin)card.append(el('p','Registry transfer · '+image.origin.authority+'/'+image.origin.repository));
          if(row.state==='queued'&&Date.parse(row.available)>Date.now())card.append(el('p','Eligible '+new Date(row.available).toLocaleString()));
          if(running){
            const button=el('button','Cancel scan','quiet');
            button.type='button';
            button.onclick=async()=>{
              button.disabled=true;
              try{await api('image-audit/'+row.id,{});}catch(err){auditNote(err.message);}
              watchQueue();
            };
            card.append(button);
          }else if(job?.captured){
            const a=el('a','Review partial assessment →');
            a.href='/local/report/'+job.id+'/view';
            card.append(a);
            if(selected&&watching.length===1){$('auditResult').href=a.getAttribute('href');$('auditResult').hidden=false;}
          }else if(!pending)card.append(el('p','Coverage unverified. Check the approval, worker and History before retrying.'));
          return card;
        });
        $('scanHistory').replaceChildren(...cards);
        if(pair&&pairBatch){
          const snapshot=pairedScanReport(pair,pairBatch,rows);
          const ready=snapshot?.phases.every(p=>p.job&&jobs.some(j=>j.id===p.job&&j.captured));
          const key=JSON.stringify([snapshot?.phases,ready]);
          if(key!==renderedPair){
            renderedPair=key;
            $('pairReceipt').replaceChildren();
            if(snapshot){
              const save=el('button','Save paired scan status','quiet');
              save.type='button';
              save.onclick=()=>{
                const url=URL.createObjectURL(new Blob([JSON.stringify(snapshot,null,2)],{type:'application/json'}));
                const link=el('a');link.href=url;link.download='paired-scan.json';link.click();
                setTimeout(()=>URL.revokeObjectURL(url),30000);
              };
              $('pairReceipt').append(save);
              if(ready){
                const original=pair,batch=pairBatch;
                pairedFindingsPanel({el,api,panel:$('pairReceipt'),snapshot,inventory:pair.inventory,
                  repeat:batch.repeat?null:()=>repeatOriginal(original,batch)});
              }else $('pairReceipt').append(el('p','Each phase needs a captured assessment. Missing reports cannot confirm a fix.'));
            }else $('pairReceipt').textContent='All selected queue records are required for this comparison.';
          }
        }
        $('queueMessage').textContent=rows.length?active+' active · '+rows.length+' requests':'No scan requests for this analyst key.';
        if(watching.length){
          $('auditProgress').textContent=finished+' of '+watching.length+' finished. Review coverage and failures below.';
          if(finished===watching.length)auditNote('Batch finished. Review each result before acting.');
        }
        if(!active)return;
      }catch(err){
        if(current!==queueGeneration)return;
        $('queueMessage').textContent=err.message;
      }
      queueTimer=setTimeout(update,1500);
    }
    update();
  }
  let importDigest='', imagePage=0, expiry;
  // Keys refer to individual display occurrences. The digest set is only
  // derived when showing a count or freezing decoder preferences.
  const subjects=new WeakMap();
  const scope=img=>subjects.get(img);
  const uniquePins=()=>new Set([...selected].map(img=>img.digest));
  clusterInventory({el,api,$,scanManifest});
  const projects=projectReview({el,api,$});
  const images=imageReview({el,api,projects,taskCard,box:$('registryBody'),redraw,scope,
    back:()=>{activeRepo='';redraw();},
    combine:digest=>{importDigest=digest;location.hash='import/manifest';}});
  $('refreshImages').onclick=async()=>{
    if(!offline){
      const id=inventories[$('registryChoice').selectedIndex]?.data.id;
      try{
        const rows=await api('registries');
        if(offline)return;
        loadCatalog(rows,false);
        const pos=rows.findIndex(x=>x.data.id===id);
        if(pos>=0){
          $('registryChoice').selectedIndex=pos;
          $('registryChoice').onchange();
        }
      }catch{
        loadCatalog([],false);
        $('connectionNote').textContent='Refresh failed. Registry access unavailable.';
        return;
      }
    }
    await images.sync();
  };
  $('repoSort').onchange=()=>{images.reset();activeRepo='';hubPage=0;redraw();};
  let inventories=[], offline=false, activeRepo='', selected=new Set(), hubPage=0, loaded=false;
  const selectedReports=()=>Array.from($('scanners').querySelectorAll(':checked'), item=>item.value);
  function updatePolicy(){
    const n=selectedReports().length, mode=$('processMode').value;
    $('policySlots').disabled=mode==='sequential';
    $('profileSummary').textContent=n+' scanners selected · '+mode+' report processing';
    $('saveProfile').disabled=!n;
  }
  function displayProfiles(list){
    const select=$('reportScope'), old=select.value;
    select.replaceChildren(new Option('All four · default',''));
    $('profileList').replaceChildren();
    for(const p of list){
      const text=p.id+' · '+p.scanners.join(', ')+' · '+p.mode;
      select.add(new Option(text,p.id));
      const details=el('details');
      details.append(el('summary',text),el('p',p.scope+' · '+p.target+' · '+p.cpu+' mCPU · '+p.memory+' MiB · '+p.slots+' slots · '+p.timeout+' s per job · '+p.engine_seconds+' s per report'));
      for(const digest of p.digests||[])details.append(el('code',digest));
      $('profileList').append(details);
    }
    if(list.some(p=>p.id===old))select.value=old;
  }
  function startSelected(rows){
    if(auditBusy)return;
    const total=new Set(rows.map(img=>img.digest)).size;
    collection=total>32?{total}:null;
    requested=rows;
    location.hash='scan';
  }
  $('scanSelected').onclick=()=>startSelected([...selected]);
  function downloadDraft(rows,message){
    if(!inventoryAnalyst||offline||auditBusy)return;
    try{
      const file=new Blob([saveRegistryDraft(rows,scope)],{type:'application/json'});
      const url=URL.createObjectURL(file);
      const link=el('a');link.href=url;link.download='krino-image-selection.json';link.click();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
      message.textContent='Keep this file private. Restore in Integrations under the same registry. Check queue history before submitting again.';
    }catch(e){message.textContent=e.message;}
  }
  $('saveRemaining').onclick=()=>downloadDraft(requested,$('saveStatus'));
  $('saveSelection').onclick=()=>downloadDraft([...selected],$('selectionStatus'));
  $('restoreSelection').onchange=async e=>{
    const file=e.target.files[0];
    e.target.value='';
    if(!file||offline||!inventoryAnalyst)return;
    const selectedCatalog=()=>inventories[$('registryChoice').selectedIndex];
    const before=selectedCatalog(),note=$('selectionStatus');
    try{
      if(file.size>4194304)throw Error();
      const text=await file.text();
      if(before!==selectedCatalog()||offline||!inventoryAnalyst||$('catalog').hidden)return;
      selected=restoreRegistryDraft(text,before,scope,Date.now());
      images.reset();activeRepo='';hubPage=0;$('repoQuery').value='';
      redraw();
      note.textContent='Restored for review. No images queued. Check queue history before submitting again.';
    }catch{note.textContent='Cannot restore. Check the file, registry, current approvals and unchanged tag digests. Previous selection retained.';}
  };
  function showCounts(){
    const n=uniquePins().size;
    $('selectedScope').textContent=n+' unique image digests selected · '+selected.size+' tag and platform rows'+
      (n>32?' · Limit exceeded for a single profile. Scan in separately approved batches of up to 32.':'');
    $('scanSelected').hidden=!n||offline;
    $('selectionFiles').hidden=offline||!inventories.length;
    $('saveSelection').disabled=!n;
    $('scanSelected').disabled=[...selected].some(img=>!scope(img).connected||Date.parse(scope(img).due)<=Date.now());
    const review=$('reviewSelection');
    review.hidden=!n;
    const page=$('selectionPage');
    page.replaceChildren();
    for(const img of [...selected].slice(0,32)){
      const row=el('li',scope(img).repository+' · '+img.tag+' · '+img.platform+' ');
      row.append(el('code',img.digest));page.append(row);
    }
    if(selected.size>32)page.append(el('li','First 32 rows shown. Narrow the selection to review every alias.'));
  }
  function redraw(){
    const box=$('registryBody'), item=inventories[$('registryChoice').selectedIndex];
    box.replaceChildren();showCounts();
    if(!item)return;
    const data=item.data,repos=data.repositories, expired=Date.parse(item.due)<=Date.now();
    $('connectionNote').textContent=(offline?'Imported inventory · Unverified · ':'Last registry check · ')+data.state.replaceAll('_',' ')+' · '+new Date(item.at).toLocaleString()+(expired?' · Refresh due':'')+' · '+repos.length+' repositories';
    if(images.draw())return;
    const action=(label,handler)=>{
      const b=el('button',label,'quiet');b.type='button';b.onclick=handler;return b;
    };
    const repo=repos.find(r=>r.name===activeRepo);
    const pins=r=>r.images;
    const toggle=(ids,value)=>{for(const id of ids)if(value)selected.add(id);else selected.delete(id);redraw();};
    const bar=el('div','','actions');
    if(repo){
      bar.append(action('← Repositories',()=>{activeRepo='';redraw();}),el('strong',repo.name));
      box.append(images.summary(repo.images));
      if(!repo.images.length)box.append(el('p',repo.state==='connected'?'No tags returned.':'Discovery incomplete · '+repo.state));
      for(const img of repo.images.slice(imagePage*10,imagePage*10+10)){
        const row=el('article');
        const check=el('input');check.type='checkbox';check.checked=selected.has(img);
        check.onchange=()=>toggle([img],check.checked);
        const label=el('label','','agree');label.append(check,img.tag+' · '+img.platform);
        const view=action('Inspect '+img.tag,()=>images.open(repo.name,img));
        const t=images.totals([img]);
        const line=el('div','','row');
        line.append(label,view);
        if(!offline&&!expired&&repo.state==='connected')line.append(action('Scan image',()=>{
          startSelected([img]);
        }));
        row.append(line,el('code',img.digest),el('p','Reported CVEs · '+images.cveLabel(t)+(t.priority?' · '+t.priority:'')+(t.partial?' · Partial coverage':'')+(t.example?' · Synthetic':'')));
        if(img.index)row.append(el('p','Index '+img.index));
        box.append(row);
      }
      if(imagePage>0)box.append(action('Previous tags',()=>{imagePage--;redraw();}));
      if((imagePage+1)*10<repo.images.length)box.append(action('Next tags',()=>{imagePage++;redraw();}));
      box.prepend(bar);return;
    }
    const query=$('repoQuery').value.trim().toLowerCase();
    const visible=repos.filter(r=>r.name.toLowerCase().includes(query));
    const stats=new Map(visible.map(r=>[r,images.totals(r.images)]));
    const sort=$('repoSort').value;
    visible.sort((a,b)=>(sort==='name'?0:stats.get(b)[sort]-stats.get(a)[sort])||a.name.localeCompare(b.name));
    box.append(images.summary(visible.flatMap(r=>r.images)));
    if(!visible.length)box.append(el('p','No repositories match this view.'));
    bar.append(action('Select all listed',()=>toggle(visible.flatMap(pins),true)),action(offline?'Select entire export':'Select all discovered',()=>toggle(repos.flatMap(pins),true)),action('Clear',()=>toggle([...selected],false)));
    const table=el('table'),head=el('tr');
    for(const text of ['Select','Repository','Images','CVEs'])head.append(el('th',text));
    table.append(head);
    for(const r of visible.slice(hubPage*10,hubPage*10+10)){
      const tr=el('tr'),cell=el('td'),id=el('td'),check=el('input'),ids=[...new Set(pins(r))];
      check.type='checkbox';check.disabled=!ids.length;check.checked=!!ids.length&&ids.every(i=>selected.has(i));
      check.indeterminate=!check.checked&&ids.some(i=>selected.has(i));
      check.setAttribute('aria-label','Select '+r.name);check.onchange=()=>toggle(ids,check.checked);
      cell.append(check);
      id.append(action(r.name,()=>{activeRepo=r.name;imagePage=0;redraw();}));
      if(r.state!=='connected')id.append(el('p',r.state));
      const total=stats.get(r);
      const meta=[total.example?'Synthetic':null,total.priority,total.partial?'Partial':null,total.missing?'Gaps':null,total.last?'Captured '+new Date(total.last).toLocaleDateString():null].filter(Boolean).join(' · ');
      if(meta)id.append(el('div',meta,'repoRisk'));
      tr.append(cell,id,el('td',String(total.count)),el('td',images.cveLabel(total)));table.append(tr);
    }
    box.append(bar,table);
    if(hubPage>0)box.append(action('Previous',()=>{hubPage--;redraw();}));
    if((hubPage+1)*10<visible.length)box.append(action('Next',()=>{hubPage++;redraw();}));
  }
  function loadCatalog(rows,fromFile){
    if(!Array.isArray(rows)||rows.length>16||rows.some(r=>!r?.data||typeof r.data.host!=='string'||typeof r.data.id!=='string'||typeof r.data.state!=='string'||!Number.isFinite(Date.parse(r.at))||!Number.isFinite(Date.parse(r.due))||!Array.isArray(r.data.repositories)||r.data.repositories.length>256||r.data.repositories.some(x=>typeof x?.name!=='string'||!x.name||x.name.length>255||typeof x.state!=='string'||x.state.length>48||!Array.isArray(x.images)||x.images.length>256||x.images.some(i=>!/^sha256:[a-f0-9]{64}$/.test(i?.digest)||typeof i.tag!=='string'||i.tag.length>128||typeof i.platform!=='string'||i.platform.length>100||i.index!==undefined&&!/^sha256:[a-f0-9]{64}$/.test(i.index)))))throw Error('Expected a bounded registry-list export.');
    for(const r of rows){
      if(!r.data.host||r.data.host.length>253||!r.data.id||r.data.id.length>48||r.data.state.length>48||
          new Set(r.data.repositories.map(x=>x.name)).size!==r.data.repositories.length)throw Error('Invalid registry.');
      const seen=new Map();
      for(const repo of r.data.repositories)for(const img of repo.images){
        if(!img.platform||!img.tag||seen.has(img.digest)&&seen.get(img.digest)!==img.platform)throw Error('Ambiguous manifest.');
        seen.set(img.digest,img.platform);
      }
    }
    $('inventoryError').hidden=true;
    $('inventoryError').textContent='';
    inventories=rows;offline=fromFile;
    clearTimeout(expiry);
    for(const item of rows)for(const repo of item.data.repositories)for(const img of repo.images){
      subjects.set(img,{repository:repo.name,registry:item.data.id,authority:item.data.host,capture:String(item.seq),
        due:item.due,offline:fromFile,connected:item.data.state==='connected'&&repo.state==='connected'});
    }
    const invalidate=()=>{
      const now=Date.now();
      const future=rows.map(x=>Date.parse(x.due)).filter(t=>t>now);
      if(future.length)expiry=setTimeout(()=>{
        resetComparison();images.reset();redraw();invalidate();
      },Math.min(86400000,Math.min(...future)-now+1));
    };
    if(!offline)invalidate();
    $('registryChoice').replaceChildren(...rows.map((r,i)=>new Option(r.data.id+' · '+r.data.host,String(i))));
    $('connectionNote').textContent='No registry inventories. Ask an administrator to sync a read-only connection or open a local export.';
    $('registryChoice').onchange();
  }
  const delta=$('deltaPanel'),changes=$('deltaActions'),status=$('deltaState');
  let comparison=0;
  function resetComparison(){
    comparison++;
    delta.open=false;
    changes.replaceChildren();
    status.textContent='';
    delta.hidden=offline||!inventories.length;
  }
  delta.ontoggle=async()=>{
    const generation=++comparison, current=()=>inventories[$('registryChoice').selectedIndex];
    const item=current();
    changes.replaceChildren();
    if(!delta.open||!item||offline)return;
    status.textContent='Comparing saved discoveries…';
    try{
      if(!/^[a-z][a-z0-9_-]{0,47}$/.test(item.data.id))throw Error();
      const pair=await api('registry-pair/'+item.data.id);
      if(comparison!==generation||current()!==item||offline)return;
      const report=compareRegistry(item,pair,Date.now());
      if(!report){
        status.textContent='Refresh to compare two consecutive complete syncs. A current connected inventory is required.';
        return;
      }
      const {rows,missing}=report;
      status.textContent=rows.length+' new or changed tag and platform rows since '+new Date(pair[1].at).toLocaleString()+
        '. '+missing+' no longer observed. Permissions and repository scope can change between syncs.';
      if(!rows.length)return;
      {
        const select=el('button','Select these '+rows.length+' rows instead','quiet');
        select.type='button';
        select.onclick=()=>{
          if(comparison!==generation||current()!==item||offline||Date.parse(item.due)<=Date.now()){
            resetComparison();return;
          }
          selected=new Set(rows.map(t=>t.img));
          activeRepo='';images.reset();redraw();
          $('reviewSelection').open=true;
          $('reviewSelection').querySelector('summary').focus();
        };
        changes.append(select);
      }
      const list=el('div');
      changes.append(list);
      function page(start){
        list.replaceChildren();
        for(const {label,img,repo,old} of rows.slice(start,start+10)){
          const detail=el('details');
          detail.append(el('summary',label+' · '+repo+':'+img.tag+' · '+img.platform));
          for(const [name,value] of [['Previous',old],['Current',img]]){
            if(value)detail.append(el('p',name),el('code',value.digest));
            if(value?.index)detail.append(el('p',name+' index'),el('code',value.index));
          }
          list.append(detail);
        }
        for(const [name,next] of [['Earlier changes',start-10],['More changes',start+10]]){
          if(next<0||next>=rows.length)continue;
          const button=el('button',name,'quiet');
          button.type='button';button.onclick=()=>{page(next);list.querySelector('summary')?.focus();};
          list.append(button);
        }
      }
      page(0);
    }catch{
      if(comparison===generation)status.textContent='Inventory comparison unavailable. Refresh assessments before selecting changes.';
    }
  };
  $('registryChoice').onchange=()=>{$('selectionStatus').textContent='';resetComparison();images.reset();selected.clear();activeRepo='';hubPage=0;$('repoQuery').value='';redraw();};
  $('repoQuery').oninput=()=>{images.reset();activeRepo='';hubPage=0;redraw();};
  $('localCatalog').onchange=async event=>{
    const file=event.target.files[0];if(!file)return;
    try{if(file.size>4194304)throw Error();loadCatalog(JSON.parse(await file.text()),true);}
    catch{
      $('inventoryError').textContent='No changes made. Choose a valid registry-list JSON export under 4 MiB.';
      $('inventoryError').hidden=false;
    }
    event.target.value='';
  };
  $('scannerForm').onchange=updatePolicy;
  $('scannerForm').onsubmit=async event=>{
    event.preventDefault();
    const val=id=>$(id).value;
    const body={id:val('profileID'),scanners:selectedReports(),mode:val('processMode'),scope:val('assignment'),target:val('profileTarget'),cpu:+val('policyCPU'),memory:+val('policyMemory'),slots:$('policySlots').disabled?1:+val('policySlots'),timeout:+val('policyTime'),engine_seconds:+val('policyEngine')};
    if($('pinScope').checked){
      const digests=uniquePins();
      if(!digests.size||digests.size>32){$('profileNote').textContent='Select 1–32 unique image digests first.';return;}
      body.digests=[...digests].sort();
    }
    try{
      displayProfiles(await api('profiles',body));$('newProfile').open=false;
      $('profileNote').textContent='Saved '+body.id+'. Choose this profile when importing reports.';
    }catch(e){$('profileNote').textContent=e.message;}
  };
  async function initializeHub(){
    if(loaded)return;loaded=true;updatePolicy();
    try{displayProfiles(await api('profiles'));loadCatalog(await api('registries'),false);}
    catch(e){$('connectionNote').textContent='Registry workspace unavailable. '+e.message;loaded=false;}
  }
  function outcome(job) {
    if (job.origin === 'Native · OCI inventory') return 'Inventory only · Vulnerabilities not assessed';
    if (job.origin.startsWith('Native')) return 'Posture only';
    if (job.instances == null || (!job.instances && (job.gaps!==0||job.state==='partial'))) return 'Vulnerability status unknown';
    return job.instances + (job.instances === 1 ? ' reported finding' : ' reported findings');
  }
  function render(job, jobs, analyst) {
    const entry = el('article');
    const header = el('div', '', 'row');
    header.append(el('h3', job.label || 'Job ' + job.id.slice(0,8)),
      el('span', ['complete','partial'].includes(job.state) ? (job.gaps!==0||job.state==='partial' ? 'Incomplete coverage' : 'Processed') : job.state.replaceAll('_',' '),
        job.state === 'complete' && job.gaps===0 ? 'badge' : 'badge warn'));
    entry.append(header, el('div', job.origin, 'origin'), el('time', 'Submitted ' + new Date(job.created).toLocaleString()));
    if(job.profile_id)entry.append(el('p','Saved report profile · '+job.profile_id));
    if (job.captured) {
      entry.append(el('p', 'Captured ' + new Date(job.captured).toLocaleString() +
        ' · ' + outcome(job) + ' · ' + job.gaps + ' incomplete runs'));
      const actions = el('div', '', 'actions');
      const view = el('a', 'Open assessment →');
      view.href = '/local/report/' + job.id + '/view';
      actions.append(view);
      if(analyst&&(job.origin==='Native · OCI inventory'||job.kinds?.includes('software_artifact')))
        actions.append(inventoryRecheck(el,api,job.id));
      if(analyst&&job.origin==='Offline image scan · partial coverage')
        actions.append(engineReview(el,api,job.id,job.manifest));
      if(analyst&&job.manifest){
        const scan=el('button','Review for a new scan','quiet');
        scan.type='button';
        scan.onclick=()=>scanManifest(job.manifest,'','Assessment '+job.id.slice(0,8));
        actions.append(scan);
      }
      const earlier = jobs.filter(other => other.captured && other.scope === job.scope && Date.parse(other.captured) < Date.parse(job.captured));
      if (earlier.length) {
        const select = el('select');
        select.setAttribute('aria-label', 'Compare with an earlier capture');
        select.add(new Option('Compare with…', ''));
        for (const other of earlier) select.add(new Option(other.label + ' · ' +
          new Date(other.captured).toLocaleString() + ' · ' + other.id.slice(0,8), other.id));
        select.onchange = () => {
          if (select.value) location.assign('/local/compare/' + select.value + '/' + job.id + '/view');
        };
        actions.append(select);
      }
      entry.append(actions);
    } else if (analyst && ['running','queued'].includes(job.state)) {
      const cancel = el('button', 'Cancel job', 'quiet');
      cancel.onclick = async () => {
        try { await api('cancel/' + job.id, {}); } catch (e) { notice(e.message); }
        await refresh();
      };
      entry.append(cancel);
    } else if (['failed','cancelled','timed_out'].includes(job.state)) {
      entry.append(el('p', 'No usable assessment. Review the input and worker status before retrying.'));
    }
    return entry;
  }
  function choose() {
    const worker = $('target').value === 'worker';
    const openshift = $('target').value === 'openshift';
    choices($('category'), ['', 'hardening','industry', ...(worker ? [] : ['operations','resilience','performance']), ...(openshift ? ['vendor'] : [])]);
    $('practiceValues').replaceChildren();
    if (!worker) {
      const fields = {read_only_root:'All root filesystems read-only', restricted_linux:'Restricted Linux pod required', non_root:'Non-root enforcement on every container', restricted_linux_122:'Restricted Linux on Kubernetes 1.22 or later', cap_limit:'ALL dropped with at most NET_BIND_SERVICE restored', no_api_access_needed:'No API access required', token_automount:'Service account token automount enabled',digest_pinned:'Images pinned by digest',requests:'CPU and memory requests declared',serves_traffic:'Receives traffic',readiness:'Readiness probes configured',grants_reviewed:'Role grants reviewed without flags'};
      if (openshift) Object.assign(fields,{restricted_v2:'Restricted-v2 required',privilege_gain:'Privilege escalation allowed'});
      for (const [key,label] of Object.entries(fields)) {
        const control = el('select');
        control.name = key;
        control.append(new Option('Unknown',''),new Option('Yes','true'),new Option('No','false'));
        const holder = el('label',label);
        holder.append(control);
        $('practiceValues').append(holder);
      }
    }
    $('workerSettings').disabled = $('workerSettings').hidden = !worker;
    $('workload').disabled = $('workload').hidden = worker;
  }
  $('target').onchange = choose;
  choose();
  // Only the appearance preference is stored. Evidence and credentials stay
  // out of browser storage and URLs.
  function applyTheme(dark){
    document.documentElement.dataset.theme=dark?'dark':'light';
    $('theme').textContent=dark?'Light theme':'Dark theme';
  }
  let theme;
  try{theme=localStorage.getItem('krino-theme');}catch{}
  applyTheme(theme?theme==='dark':matchMedia('(prefers-color-scheme: dark)').matches);
  $('theme').onclick=()=>{
    applyTheme(document.documentElement.dataset.theme!=='dark');
    try{localStorage.setItem('krino-theme',document.documentElement.dataset.theme);}catch{}
  };

  const scopes={all:'Comprehensive assessment',vulnerabilities:'Vulnerabilities',security:'Security best practices',
    practices:'Vendor and industry best practices',compliance:'Compliance'};
  // Each input is an existing worker operation. The lists are deliberately
  // explicit so that an unsupported target cannot fall back to a demo.
  const methods={
    worker:['Measure the running worker','security practices'],
    kubernetes:['Enter Kubernetes settings','security practices'],
    ocp:['Enter OpenShift settings','security practices'],
    combine:['Combine image reports','vulnerabilities'],
    results:['Import scanner results','vulnerabilities'],
    snapshot:['Import a Krino snapshot',''],
    bundle:['Import a Krino bundle',''],
    configuration:['Assess configuration export','security practices'],
    pod:['Assess an exported pod','security practices'],
    openshift:['Assess an exported OpenShift pod','security practices'],
    'oci-archive':['Inventory a small OCI archive','security'],
    'oci-layout':['Check a local OCI image','security'],
    'oci-config':['Assess OCI image defaults','security'],
    guest:['Import guest evidence','practices'],
    vsphere:['Assess vSphere properties','practices'],
    inference:['Assess AI inventory','security practices'],
    'dpkg-status':['Debian package status','practices'],
    'dpkg-query':['Debian package list','practices'],
    'rpm-query':['RPM package list','practices'],
    'windows-dism':['Windows DISM inventory','practices'],
    xccdf:['OpenSCAP XCCDF results','compliance'],oval:['OVAL results','compliance'],
    ckl:['STIG checklist','compliance'],oscal:['OSCAL results','compliance'],poam:['POA&M','compliance']
  };
  const technologies=[
    ['worker','Krino evaluation worker','worker','evaluation_worker','Local process only. No host permissions required.'],
    ['containers','Containers and registries','oci-archive oci-layout oci-config results combine configuration','container container_image oci_image running_container','Inventory a small sanitized OCI archive, check a local layout or review exported results. Live registry access requires an isolated worker and read-only pull rights.'],
    ['kubernetes','Kubernetes','kubernetes pod configuration','kubernetes k8s','Enter settings or use Pod JSON from an authorized namespace reader.'],
    ['openshift','Red Hat OpenShift','ocp openshift configuration','openshift','Use entered settings or an admitted Pod export. Confirm SCC and release with the cluster owner.'],
    ['vmware','VMware vSphere','vsphere guest configuration','vsphere vmware esxi vcenter','Read-only vCenter property exports or authorized guest inventory.'],
    ['nutanix','Nutanix','configuration guest','nutanix ahv aos prism nkp','Use an authorized Prism inventory export in Krino format. Verify compatibility entitlements.'],
    ['virtualization','OpenShift Virtualization','configuration guest','openshift_virtualization','Use sanitized VM configuration or guest evidence from a read-only administrator.'],
    ['linux','Linux','dpkg-status dpkg-query rpm-query configuration','linux linux_host rhel ubuntu debian','Use a local package list or configuration export with permission from the system owner.'],
    ['windows','Windows Server and AD','windows-dism configuration','windows windows_server active_directory','Use a DISM inventory or directory configuration export. No domain credentials.'],
    ['cloud','AWS, Azure and Google Cloud','configuration','aws azure gcp','Use configuration observations from an authorized read-only cloud inventory.'],
    ['ai','AI and GPU infrastructure','inference configuration','ai ai_workload ai_inference gpu','Use inference, driver and accelerator inventory. No model binaries.'],
    ['data','Databases, storage and networking','configuration','postgresql database network storage','Use sanitized service settings and recovery evidence with read-only access.'],
    ['pipeline','CI/CD and supply chain','configuration','ci_cd supply_chain','Use pipeline settings without tokens or environment secrets.'],
    ['compliance','Compliance evidence','xccdf oval ckl oscal poam','control_subject','Requires approved benchmark content, usage rights and a matching subject ID.'],
    ['portfolio','Mixed portfolio','configuration snapshot bundle results','', 'Use an authorized Krino configuration, snapshot, bundle or scanner results file.']
  ];
  function available(tech,scope) {
    return tech[2].split(' ').filter(key=>{
      if(scope==='all')return true;
      if(scope==='security'&&['vmware','nutanix','virtualization'].includes(tech[0]))return false;
      return methods[key][1].split(' ').includes(scope);
    });
  }
  const type=() => technologies.find(t=>t[0]===$('workloadType').value);
  const method=()=>$('method').value;
  const native=()=>['worker','kubernetes','ocp'].includes(method());
  const activeForm=()=>$(native()?'nativeForm':'submit');
  const panels=['first','second','third','fourth'];
  const titles=['Choose a technology','Choose your assessment scope','Configure the target','Review and start','Assessment progress','Your results are available'];
  let step=0, route='', initial='all', ticket='', guided=false, lastState='', locked=true;
  function options(select,items){
    select.replaceChildren(...items.map(([id,title])=>new Option(title,id)));
  }
  function technologyChoices(scope,selected){
    options($('workloadType'),technologies.filter(t=>available(t,scope).length));
    if(technologies.some(t=>t[0]===selected&&available(t,scope).length)) $('workloadType').value=selected;
    $('typeHelp').textContent=type()[4]+(scope==='vulnerabilities'?' Only imported results are available.':'');
  }
  $('workloadType').onchange=()=>{ $('typeHelp').textContent=type()[4]+(initial==='vulnerabilities'?' Only imported results are available.':''); };
  function scopeChoices(){
    const choices=Object.entries(scopes).filter(([id])=>available(type(),id).length);
    options($('focus'),choices);
    $('focus').value=initial;
    $('focus').onchange();
  }
  $('focus').onchange=()=>{
    const scope=$('focus').value;
    const help={all:'Includes all checks the selected input supports. Missing evidence is reported.',
      vulnerabilities:'Review actual scanner exports. To run offline package checks, choose Scan an approved container image.',
      security:'Check applicable hardening and configuration rules.',
      practices:'Check applicable vendor guidance, availability, recovery, support and performance.',
      compliance:'Review supplied controls. Results cannot establish certification.'};
    $('scopeHelp').textContent=help[scope]+(scope==='all'&&type()[0]!=='portfolio'?' Offline package checks are a separate workflow.':'');
  };
  function configure(){
    const key=method();
    const form=activeForm();
    form.reset();
    $('fields').append(form);
    for(const id of ['nativeForm','submit']) $(id).hidden=$(id)!==form;
    if(native()){
      $('target').value=key==='ocp'?'openshift':key;
      choose();
    }else{
      input.value=key;
      pick();
      const kinds=type()[3].split(' ');
      const restrict=key==='configuration'&&!!type()[3];
      $('techLabel').classList.toggle('quick',!restrict);
      for(const option of $('technology').options) option.disabled=false;
      if(restrict){
        for(const option of $('technology').options) option.disabled=!kinds.includes(option.value);
        $('technology').value=kinds[0];
      }
    }
    $('method').parentElement.hidden=$('method').options.length===1;
    $('methodHelp').textContent=native()?'Krino native posture checks · No live CVE scan.':'Local processing only · No live connection or scanner execution.';
  }
  $('method').onchange=configure;
  function chooseMethod(){
    const choices=available(type(),$('focus').value);
    options($('method'),choices.map(k=>[k,methods[k][0]]));
    configure();
  }
  function review(){
    const file=$('file').files[0];
    const subject=method()==='oci-layout'?[$('application').value,$('asset').value,'Local OCI layout'].join(' · '):native()?method()==='worker'?'This evaluation worker':[$('appName').value,$('workloadID').value,$('cluster').value,$('namespace').value].join(' / '):
      [method()==='combine'?selectedFiles().map(([key,f])=>key+' · '+f.name).join(', '):file.name,...($('context').disabled?[]:[$('application').value,$('asset').value,$('captured').value])].join(' · ');
    const pairs=[['Technology',type()[1]],['Scope',scopes[$('focus').value]],['Method',methods[method()][0]],['Target',subject]];
    if(native()&&method()!=='worker'){
      pairs.push(['Exposure',$('exposure').selectedOptions[0].text],['Host access',$('access').selectedOptions[0].text]);
      for(const control of $('practiceValues').querySelectorAll('select')){
        if(control.value)pairs.push([control.parentElement.firstChild.textContent,control.selectedOptions[0].text]);
      }
    }
    if(!native()&&!$('source').disabled)pairs.push([$('prompt').textContent,$('source').value]);
    if(['combine','results'].includes(method()))pairs.push(['Scanner profile',$('reportScope').selectedOptions[0].text]);
    if(method()==='worker') pairs.push(['Observation',$('samples').value+' samples']);
    if(method()==='configuration') pairs.push(['Asset kind',$('technology').value||'All supplied kinds']);
    if(!native()&&$('admission').value) pairs.push(['Policy',$('admission').selectedOptions[0].text]);
    if(method()==='oci-archive')pairs.push(['Platform',$('imagePlatform').value],['Local processing','Verify image, inventory packages and check the default user'],['Vulnerability coverage','All four CVE engines unavailable · no advisory feeds in this profile']);
    if(method()==='oci-layout')pairs.push(['Posture','Default user and image identity'],['Vulnerability coverage','Krino, Trivy, Grype and Clair unavailable · no advisory freshness evidence']);
    $('review').replaceChildren(...pairs.flatMap(([k,v])=>[el('dt',k),el('dd',v)]));
    $('limitations').textContent=(native()?'Krino will run local posture checks. ':'Only the supplied evidence will be processed. ')+
      'No live vulnerability scan or infrastructure change. Missing coverage remains visible in results.';
  }
  function showStep(n) {
    step=n;
    for(const [i,id] of panels.entries()) $(id).hidden=n!==i+1;
    $('tracking').hidden=n<5;
    $('controls').hidden=n>=5;
    $('previous').hidden=n===1;
    $('next').textContent=n===4?'Start assessment':n===3?'Review assessment':'Continue';
    $('next').disabled=n===4&&locked;
    $('position').textContent='Step '+n+' of 6';
    $('stepTitle').textContent=titles[n-1];
    [...$('steps').children].forEach((li,i)=>{
      if(i+1===n)li.setAttribute('aria-current','step'); else li.removeAttribute('aria-current');
      li.classList.toggle('done',i+1<n);
    });
    $('stepTitle').focus({preventScroll:true});
    window.scrollTo(0,0);
  }
  function resetFields(){
    for(const id of ['nativeForm','submit']) {
      $(id).reset();
      $('intake').append($(id));
    }
    $('techLabel').classList.add('quick');
    for(const option of $('technology').options) option.disabled=false;
    choose();
    pick();
  }
  $('previous').onclick=()=>{ if(step>1&&step<5) showStep(step-1); };
  $('next').onclick=()=>{
    if(step===1){scopeChoices();showStep(2);}
    else if(step===2){chooseMethod();showStep(3);}
    else if(step===3||step===4)activeForm().requestSubmit();
  };
  function intercept(){
    if(!guided) return false;
    if(step===3) {
      if(method()==='combine'&&selectionError()){notice(selectionError());return true;}
      if(!native()&&!['oci-layout','combine'].includes(method())&&(!$('file').files[0]?.size||$('file').files[0].size>4194304)){
        notice('Choose a non-empty file up to 4 MiB.');return true;
      }
      if(native()&&method()!=='worker'&&!$('access').value&&!$('exposure').value&&
          ![...$('practiceValues').querySelectorAll('select')].some(v=>v.value)){
        notice('Supply at least one observed workload setting.');return true;
      }
      notice('');
      review();
      showStep(4);
      return true;
    }
    if(step!==4||locked)return true;
    ticket='';
    lastState='';
    $('tracking').replaceChildren(el('p','Waiting for the worker…'));
    showStep(5);
    return false;
  }
  function track(jobs,analyst){
    if(!guided||step!==5||!ticket)return;
    const job=jobs.find(j=>j.id===ticket);
    if(!job||job.state===lastState)return;
    lastState=job.state;
    notice('');
    const box=$('tracking');
    const status=job.captured && job.gaps ? 'Processed with incomplete coverage' : job.state.replaceAll('_',' ');
    box.replaceChildren(el('p','Job '+job.id.slice(0,8)+' · '+status));
    if(job.captured){
      showStep(6);
      const open=el('a','Review results →','open-result');
      open.href='/local/report/'+job.id+'/view';
      const restart=el('button','New assessment','quiet');
      restart.onclick=()=>{resetFields();ticket='';showStep(1);};
      box.append(el('p',job.label+' · '+outcome(job)+' · '+job.gaps+' incomplete run'+(job.gaps===1?'':'s')),open,restart);
    }else if(['queued','running'].includes(job.state)&&analyst){
      const stop=el('button','Cancel job','quiet');
      stop.onclick=async()=>{
        try{await api('cancel/'+job.id,{});}catch(e){notice(e.message);}
        await refresh();
      };
      box.append(stop);
    }else{
      const restart=el('button','Start again');
      restart.onclick=()=>{notice('');showStep(1);};
      box.append(el('p','No usable result. Check the input and worker health.'),restart);
    }
  }
  const serviceNames={local:'Local Clair · Offline',clair:'Clair indexer','clair-health':'Clair diagnostics',quay:'Quay registry'};
  const states={ready:'Ready at check',stopped:'Stopped',invalid:'Unexpected response',denied:'Access denied',
    'tls-error':'Certificate or TLS error',unavailable:'Unavailable'};
  async function services(){
    const box=$('serviceState');
    try{
      const snapshot=await api('services');
      if(!snapshot.services.length){
        box.textContent='No checks in this session. Run ./quickstart.sh clair status to check local readiness.';
        return;
      }
      const at=new Date(snapshot.checked);
      const stale=Date.now()-at.getTime()>300000;
      box.replaceChildren(el('p','Last check · '+at.toLocaleString()+(stale?' · Recheck before use':'')));
      for(const row of snapshot.services){
        const line=el('div','','row');
        line.append(el('strong',serviceNames[row.kind]+(row.kind==='local'?'':' · '+row.name)),
          el('span',states[row.state],row.state==='ready'&&!stale?'badge':'badge warn'));
        box.append(line);
      }
    }catch{box.textContent='Service checks unavailable. Check the current session and launcher version.';}
  }
  $('readServices').onclick=services;
  function catalog(jobs,analyst){
    services();
    $('compareImport').hidden=!analyst;
    $('connections').replaceChildren();
    for(const [id,name,keys,kinds,help] of technologies){
      const card=el('details');
      const summary=el('summary',name);
      summary.append(el('span',id==='worker'?'Local only':'Live connection unavailable','badge'));
      const seen=jobs.filter(j=>j.captured&&(id==='portfolio'||j.kinds?.some(k=>kinds.split(' ').includes(k))))
        .sort((a,b)=>Date.parse(b.captured)-Date.parse(a.captured))[0];
      card.append(summary,el('p',help),el('p',keys.split(' ').map(k=>methods[k][0]).join(' · ')),
        el('p','Last matching capture · '+(seen?new Date(seen.captured).toLocaleString()+' · '+seen.origin:'None in local history')));
      if(analyst){
        const link=el('a','Set up assessment →');
        link.href='#assess/all/'+id;
        card.append(link);
      }
      $('connections').append(card);
    }
    const engines=el('details');
    engines.append(el('summary','Vulnerability engines and identity'));
    const content=el('div');
    engines.append(content);
    let request=0;
    engines.ontoggle=async()=>{
      const version=++request;
      if(!engines.open)return;
      content.replaceChildren(el('p','Checking scanner policy…'));
      let policy;
      if(analyst){
        try{policy=await api('image-audit');}catch{}
      }
      if(!engines.isConnected||version!==request)return;
      content.replaceChildren(el('p',!analyst?'Scanner configuration is visible to analysts only.':
        policy?'Policy as of '+new Date().toLocaleTimeString()+'. Execution checks each database again.':
        'Scanner policy unavailable. Check the worker in System health.'));
      if(analyst){
        for(const [id,name] of [['trivy','Trivy'],['clair','Clair image scans'],['grype','Grype'],['krino','Krino native CVE matching']]){
          const availability=policy?.feeds&&scannerAvailability(policy,id,Date.now());
          const state=availability?.valid?[feedBasis(policy.identities?.[id]),availability.issue].filter(Boolean).join(' · '):
            availability?.issue||'Unavailable';
          content.append(el('h3',name+' · '+state));
          if(availability?.valid)content.append(el('p','Policy access ends '+new Date(availability.until).toLocaleString()));
        }
        const details=el('a','Check database details →');details.href='#health';content.append(details);
      }
      content.append(el('h3','Enterprise identity · Unavailable'),el('p','Local evaluation uses separate analyst and reviewer keys.'));
    };
    $('connections').append(engines);
  }
  const taskStates = {
    open:'Open', request:'Review requested', approve:'Testing approved', reject:'Request rejected',
    exception:'Exception requested', grant:'Exception granted', decline:'Exception declined',
    expired:'Exception expired', evidence:'Closure under review', return:'Evidence returned',
    close:'Closed by human review', reopen:'Reopened'
  };
  function taskLink(task,label) {
    const a=el('a',label);
    a.href='/local/report/'+task.job+'/view#task-'+task.index;
    return a;
  }
  function taskCard(t) {
    const card=el('article');
    const title=el('div','','row');
    title.append(el('h3',t.action),el('span',t.priority+' priority',t.priority==='Urgent'?'badge warn':'badge'));
    const identity=[t.application,t.asset,t.advisory,t.component+' '+t.installed];
    const scope=t.package_scope;
    const context=scope?[scope.ecosystem,scope.distribution,scope.platform,scope.stream].join(' · '):'Software scope unknown';
    const status=[taskStates[t.state],t.owner||'Unassigned'];
    if(t.due)status.push((t.overdue?'Overdue since ':'Due ')+t.due);
    if(t.until)status.push('Exception end '+t.until);
    card.append(title,el('p',identity.join(' · ')),el('strong',status.join(' · ')),
      el('p','Wave '+t.wave+' · '+t.change+' change risk'+(t.held?' · Planning hold':'')+' · '+context));
    const links=el('div','','actions');
    links.append(taskLink(t,'Review task →'));
    if(t.exception_review){
      card.append(el('p',t.exception_review));
      if(t.prior_exception)links.append(taskLink(t.prior_exception,'Earlier exception'));
    }
    if(t.recurrence){
      card.append(el('p','Reported affected after human closure. Confirm recurrence against the original evidence.'));
      links.append(taskLink(t.prior_closure,'Earlier closure'));
    }
    links.append(el('time',t.origin+' · '+new Date(t.captured).toLocaleString()));
    card.append(links);
    return card;
  }
  let assigning=false, deskAnalyst=false;
  function campaignTable({rows,saved,other,as_of}) {
    const request=deskRequest;
    const schedule=$('scheduleTasks'), submit=$('scheduleSubmit'), form=$('scheduleForm');
    const selected=new Set();
    function count(){
      submit.disabled=assigning||!selected.size||selected.size>20;
      submit.textContent=selected.size>20?'Limit selection to 20':selected.size?'Assign '+selected.size+(selected.size===1?' task':' tasks'):'Choose tasks';
    }
    function entry(t){
      const card=taskCard(t);
      if(schedule.open && deskAnalyst && t.assignment && !assigning){
        const label=el('label','','agree'),input=el('input');
        input.type='checkbox';
        input.onchange=()=>{if(input.checked)selected.add(t);else selected.delete(t);count();};
        label.append(input,document.createTextNode('Set deadline for '+t.advisory+' · '+t.component));
        card.prepend(label);
      }
      return card;
    }
    form.onsubmit=async e=>{
      e.preventDefault();
      if(assigning||!deskAnalyst||request!==deskRequest||!schedule.open||!selected.size||selected.size>20)return;
      const reason=$('scheduleReason').value.trim(),due=$('scheduleDate').value, status=$('scheduleStatus');
      if(!reason||new TextEncoder().encode(reason).length>256||!due||due<new Date().toISOString().slice(0,10)){
        status.textContent='Enter a note up to 256 bytes and a current or future date.';return;
      }
      const tasks=[...selected], offsets=new Map();
      assigning=true;
      count();
      let recorded=0;
      try{
        for(const task of tasks){
          if(request!==deskRequest||!deskAnalyst)break;
          const {job,index,assignment}=task, offset=offsets.get(job)||0;
          status.textContent='Recording '+(recorded+1)+' of '+tasks.length+'…';
          const receipt=await api('report/'+encodeURIComponent(job)+'/decision',{
            ...assignment,index,action:'assign',owner:'local-analyst',reason,due,revision:assignment.revision+offset
          });
          if(receipt?.action!=='assign'||receipt.index!==index||receipt.subject!==assignment.subject||receipt.due!==due)break;
          recorded++;
          offsets.set(job,offset+1);
        }
      }catch{ /* No retry after an ambiguous or stale decision. */ }
      finally{
        assigning=false;
        status.textContent=recorded+' of '+tasks.length+' assignments confirmed.'+(recorded<tasks.length?' Stopped. Check the refreshed history before retrying.':'');
        if(!$('desk').hidden)await loadCampaigns();
      }
    };
    rows=rows||[];
    $('deskSummary').textContent=saved+' saved assessments · '+other+' jobs without results · '+rows.length+
      ' tasks · '+rows.filter(t=>t.overdue).length+' overdue · '+rows.filter(t=>t.recurrence).length+
      ' reported after closure · Updated '+new Date(as_of).toLocaleTimeString();
    function draw(limit=20) {
      const filter=$('taskFilter').value;
      const search=$('taskQuery').value.trim().toLowerCase();
      const matches=rows.filter(t=>{
        if(search&&![t.owner,t.action,t.application,t.asset,t.advisory,t.component].some(v=>v?.toLowerCase().includes(search)))return false;
        switch(filter){
          case 'active':return t.state!=='close';
          case 'waiting':return ['request','exception','evidence'].includes(t.state);
          case 'exceptions':return Boolean(t.exception_review)||['exception','grant','expired','decline'].includes(t.state);
          case 'overdue':return t.overdue;
          case 'recurrence':return t.recurrence;
          case 'closed':return t.state==='close';
          default:return true;
        }
      });
      if($('taskOrder').value==='date')matches.sort((a,b)=>!a.due-!b.due||(a.due||'').localeCompare(b.due||''));
      if($('taskOrder').value==='captured')matches.sort((a,b)=>Date.parse(b.captured)-Date.parse(a.captured));
      selected.clear();
      count();
      $('taskCount').textContent=matches.length?matches.length+(matches.length===1?' matching task':' matching tasks'):'No matching tasks. Check History for assessment coverage.';
      $('fleetReport').replaceChildren(fleetExport({el,rows:matches,as_of,saved,other,total:rows.length}));
      $('taskList').replaceChildren(...matches.slice(0,limit).map(entry));
      $('moreTasks').hidden=matches.length<=limit;
      $('moreTasks').onclick=()=>draw(limit+20);
    }
    schedule.hidden=!deskAnalyst||!rows.some(t=>t.assignment);
    schedule.ontoggle=$('taskQuery').oninput=$('taskOrder').onchange=$('taskFilter').onchange=()=>draw();
    draw();
  }
  // This panel exists only for an administrator-provisioned, signed lab plan.
  let buildTimer,buildGeneration=0;
  async function loadBuild(){
    const id=++buildGeneration,root=$('buildReview');
    clearTimeout(buildTimer);
    if($('desk').hidden)return;
    const expected=location.hash.split('/')[1];
    const note=t=>el('p',t);
    const more=(label,...nodes)=>{
      const d=el('details');
      d.append(el('summary',label),...nodes);
      return d;
    };
    try{
      const b=await api('build');
      if(id!==buildGeneration||$('desk').hidden)return;
      if(expected&&expected!==b?.Repair)throw Error('No matching signed trial. Changes remain on hold.');
      root.hidden=!b;
      if(!b)return;
      if(root.dataset.version!==[b.Identity,b.State,b.result?.record_sha256].join('/')){
        root.dataset.version=[b.Identity,b.State,b.result?.record_sha256].join('/');
        const plan=more('Source changes and approval scope',
          note('Original '+b.Offer.original),note('Repair '+b.Repair),
          note('Signed plan '+b.Offer.plan),note('Tenant '+b.Tenant+' · Expires '+new Date(b.Expires*1000).toLocaleString()));
        for(const f of b.Proposal.files){
          plan.append(el('strong',f.name),...f.edits.map(x=>note('Byte '+x.byte_offset+' · '+x.before+' → '+x.after)),
            note('Input '+f.sha256),note('Proposed '+f.candidate_sha256));
        }
        const result=b.result;
        const header=el('div','','trialHeading');
        header.append(el('h2','Candidate construction'),el('strong',b.State));
        const context=el('p','Python application · '+b.Tenant+' · '+b.Offer.original.slice(7,19),'trialContext');
        root.replaceChildren(header,context);
        if(result){
          const outcomes=el('div','','trialOutcomes');
          for(const [label,passed] of [['Application',result.application],['Recovery',result.recovery],['Independent security',result.independently_qualified]]){
            const text=passed?'Passed':label==='Independent security'?'Unverified':'Failed';
            const item=el('div',label);
            item.append(el('strong',text,passed?'ok':'hold'));
            outcomes.append(item);
          }
          root.append(outcomes);
        }
        const changes=el('div','','trialChanges');
        const packages=Object.entries(b.Proposal.direct).sort(([a],[z])=>a.localeCompare(z));
        for(const [pkg,pair] of packages){
          const item=el('div');
          item.append(el('strong',pkg),el('span',pair[0]+' → '+pair[1]),el('span',b.Targets['python:'+pkg]));
          changes.append(item);
        }
        root.append(changes);
        const risk=el('div','','returnRisk');
        const observed=result?.record.tests.recovery.installed_python;
        risk.append(el('h3',observed?'What recovery restored':'If you restore the original'));
        if(observed){
          risk.append(note('The two withdrawn trust roots returned. Both were absent after repair and restart.'));
        }else{
          risk.append(note('Restoring this image brings back the old dependencies. Their security risks may return too.'));
        }
        const known=b.Targets['python:certifi']==='CVE-2024-39689' && b.Targets['python:requests']==='CVE-2024-47081';
        if(known)risk.append(note('The client may trust a withdrawn certificate authority or send saved credentials to the wrong site. Restrict connections and remove stored credentials until the repair is reapplied.'));
        risk.append(note('Retest the restored service and reassess both packages. Configuration changes and restored CVEs need separate evidence.'));
        root.append(risk);
        if(result?.findings?.length){
          const outcomes=more('Independent findings for this trial');
          for(const f of result.findings)outcomes.append(note(f.advisory+' · '+f.component+' · '+f.state+' · '+f.why));
          root.append(outcomes);
        }
        root.append(plan,more('Impact and required checks',
          ...(known?[
          note('CVE-2024-39689 · The original certificate bundle trusts GLOBALTRUST, a withdrawn authority. If the application relies on that bundle, a certificate issued through that authority could be accepted. Test required TLS connections after rebuilding.'),
          note('CVE-2024-47081 · Requests can select credentials for the wrong destination when it uses a local .netrc file with certain URLs. Keep credentials out of the application home directory and test authentication against approved endpoints.'),
          note('These are conditional effects. Runtime credential use, network exposure and exploitation of this application have not been established.'),
          note('Sources · OSV GHSA-248v-346w-9cwc and GHSA-9hjg-9r4m-mvj7. The approved trial versions are not a general support recommendation.')]:[]),
          note('Changing trusted certificates can interrupt connections. Changes to request handling can affect authentication. Check the client, service transactions and restart behavior.'),
          note('The lab regenerates the lock offline, compares inventories and restores the original image. A working client cannot prove a vulnerability was fixed.')));
        if(result){
          const row=result.record;
          const installed=row.tests.original.installed_python;
          root.append(
            more('Inventory, tests and signed evidence',
              note('Candidate '+row.candidate.manifest),note('Signed record '+result.record_sha256),
              ...(installed?[note('Runtime packages matched the lock and SBOM in all four application checks. This does not establish vulnerability closure.'),
                note('Two withdrawn certificate roots were present at baseline, absent after repair and restart, and present after restoring the original. The Requests module and certificate bundle matched their approved file hashes.'),
                ...Object.keys(installed).sort().map(pkg=>note(pkg+' · '+installed[pkg]+' → '+row.tests.candidate.installed_python[pkg]+' · Restart '+row.tests.restart.installed_python[pkg]+' · Recovery '+row.tests.recovery.installed_python[pkg]))]:[]),
              note(row.original.package_count+' original and '+row.candidate.package_count+' candidate packages · '+Object.keys(row.changes).length+' changes'),
              note('Original lock '+row.original.lock_sha256),note('Candidate lock '+row.candidate.lock_sha256),
              ...Object.entries(row.tests).map(([k,t])=>note(k+' · '+t.transactions+' transactions · '+(t.passed?'passed':'failed'))),
              ...(result.holds||[]).map(note)));
          const comparisons=more('Before, candidate and recovery evidence');
          for(const phase of ['before','candidate','recovery']){
            const rows=(result.inventory_comparisons||[]).filter(c=>c.phase===phase);
            comparisons.append(el('strong',phase==='before'?'Original':phase==='candidate'?'Candidate':'Restored original'));
            for(const name of ['krino','trivy','grype','clair']){
              const row=rows.find(c=>c.coverage.engine===name);
              comparisons.append(note(name+' · '+(row?row.coverage.status+' · '+row.matched_coordinates+' of '+row.syft_coordinates+' inventory entries matched · '+row.coverage.feed:'Independent evidence missing')));
            }
          }
          for(const finding of result.findings||[]){
            for(const [engine,claims] of Object.entries(finding.claims||{})){
              comparisons.append(note(finding.advisory+' · '+engine+' · '+claims.join(' · ')));
            }
          }
          root.append(comparisons);
          if(b.negative)root.append(more('Separate failure control · quarantined',
            note('The deliberately broken lab application failed its contract. Original application recovery '+(b.negative.recovery?'passed.':'failed.')),
            note('Control record '+b.negative.record_sha256)));
        }
        const labels={request:'Request candidate build',approve:'Approve isolated build',stop:'Stop and quarantine',reject:'Reject candidate',refer:'Refer for separate release review'};
        const actions=el('div','','actions');
        const consent=el('input');
        consent.type='checkbox';
        root.append(note('Disposable trial only. Publication and deployment are disabled.'));
        for(const action of b.Actions||[]){
          const button=el('button',labels[action],action==='reject'||action==='stop'?'quiet':'');
          button.type='button';
          const recovery=action==='approve' && b.RecoveryReview;
          if(recovery){
            const label=el('label','','restoreConsent');
            label.append(consent,'I authorize the isolated build and recovery test on this original image.');
            root.append(label);
            button.disabled=true;
            consent.onchange=()=>{ button.disabled=!consent.checked; };
          }
          button.onclick=async()=>{
            if(recovery&&!consent.checked)return;
            consent.disabled=true;
            clearTimeout(buildTimer);
            for(const btn of actions.children)btn.disabled=true;
            try{
              await api('build',{Action:recovery?'approve-recovery':action,Identity:b.Identity,Repair:b.Repair});
              root.dataset.version='';
              await loadBuild();
            }catch(e){root.dataset.version='';root.replaceChildren(note(e.message+' Refresh before retrying.'));}
          };
          actions.append(button);
        }
        root.append(actions);
      }
      if(!b.result&&!/quarantined|expired/i.test(b.State))buildTimer=setTimeout(loadBuild,1800);
    }catch(e){
      if(id!==buildGeneration)return;
      root.hidden=false;
      root.dataset.version='';
      root.replaceChildren(note(e.message));
    }
  }
  let deskRequest=0;
  async function loadCampaigns(){
    loadBuild();
    $('scheduleForm').reset();
    $('scheduleTasks').ontoggle=null;
    $('scheduleTasks').open=false;
    $('scheduleTasks').hidden=true;
    $('taskOrder').onchange=null;
    const request=++deskRequest;
    $('deskSummary').textContent='Checking saved evidence and review history…';
    $('taskCount').textContent='';
    $('taskList').replaceChildren();
    $('fleetReport').replaceChildren();
    $('moreTasks').hidden=$('taskSearch').hidden=true;
    $('reloadDesk').disabled=true;
    $('taskQuery').oninput=$('taskFilter').onchange=$('moreTasks').onclick=null;
    try {
      const result=await api('campaigns');
      if(request!==deskRequest)return;
      campaignTable(result);
      $('taskSearch').hidden=false;
    } catch(e) {
      if(request===deskRequest)$('deskSummary').textContent='Campaigns unavailable. '+e.message;
    } finally {
      if(request===deskRequest)$('reloadDesk').disabled=false;
    }
  }
  $('reloadDesk').onclick=loadCampaigns;
  const showDelivery=deliveryReview({el,$});
  const researchView=researchControls({el,$,api});
  const historyView=historyControls({el,$,render,api});
  let shortcut=null;
  function focusTask(analyst){
    const link=shortcut;shortcut=null;
    if(!link||link.hash!==location.hash||link.closest('[hidden]'))return;
    if(analyst&&link.dataset.kind&&$('projectKind').value!==link.dataset.kind){
      $('projectKind').value=link.dataset.kind;
      $('projectKind').dispatchEvent(new Event('change'));
    }
    const dest=$(link.dataset.focus);
    const target=dest.closest('[hidden]')||dest.disabled?
      document.querySelector('.switch a[aria-current="page"]'):dest;
    if(!target)return;
    if(target.tagName==='DETAILS')target.open=true;
    const node=target.tagName==='DETAILS'?target.querySelector('summary'):target;
    if(node.tabIndex<0)node.tabIndex=-1;
    node.focus({preventScroll:true});node.scrollIntoView({block:'center'});
  }
  $('toolsMenu').onclick=e=>{
    const link=e.target.closest('a[data-focus]');
    if(!link||e.metaKey||e.ctrlKey||e.shiftKey||e.altKey)return;
    e.preventDefault();shortcut=link;$('toolsMenu').open=false;
    if(location.hash===link.hash)focusTask(inventoryAnalyst);
    else location.hash=link.hash;
  };
  function view(analyst,jobs) {
    const [dest,scope,technology]=location.hash.slice(1).split('/');
    const common=['health','history','integrations','campaigns'];
    inventoryAnalyst=analyst;
    if(!analyst)watchPolicy(null);
    const tab=common.includes(dest)?dest:!analyst?'history':['native','import','scan','project','clusters'].includes(dest)?dest:'assess';
    for(const item of document.querySelectorAll('.switch a')){
      item.hidden=!analyst&&!common.includes(item.hash.slice(1));
      if(item.hash.slice(1).split('/')[0]===tab) item.setAttribute('aria-current','page');
      else item.removeAttribute('aria-current');
    }
    const nextRoute=tab==='campaigns'?location.hash:tab==='assess'?location.hash||'#assess/all':tab;
    if(route===nextRoute)return;
    route=nextRoute;
    notice('');
    guided=tab==='assess';
    step=0;
    ticket='';
    resetFields();
    $('wizard').hidden=!guided;
    $('auditPanel').hidden=tab!=='scan';
    if(tab==='scan'){auditCatalog();watchQueue();schedules.refresh();}
    else{schedules.leave();clearInterval(expiryTimer);scanTarget=null;collection=null;pair=null;pairBatch=null;requested=[];queueGeneration++;clearTimeout(queueTimer);}
    $('intake').hidden=!['import','native'].includes(tab);
    $('nativeForm').hidden=tab!=='native';
    $('submit').hidden=tab!=='import';
    $('jobs').hidden=guided||tab==='scan'||tab==='integrations'||tab==='campaigns';
    $('project').hidden=tab!=='project';
    if(tab!=='project')projects.clear();
    else $('jobs').hidden=true;
    $('clusters').hidden=tab!=='clusters';
    if(tab==='clusters')$('jobs').hidden=true;
    $('desk').hidden=tab!=='campaigns';
    if(tab!=='campaigns')buildInventory();
    exercise(tab==='campaigns',analyst);
    deskAnalyst=analyst;
    if(tab==='campaigns')loadCampaigns();
    else {
      deskRequest++;
      buildGeneration++; clearTimeout(buildTimer);
      $('taskList').replaceChildren();
      $('fleetReport').replaceChildren();
      $('taskQuery').oninput=$('taskFilter').onchange=$('moreTasks').onclick=null;
    }
    $('shortcuts').hidden=!analyst;
    $('system').hidden=tab!=='health';
    researchView(tab==='health');
    showDelivery(analyst&&tab==='health');
    $('feedPanel').hidden=!analyst;
    if(analyst&&tab==='health')feedStatus();
    else{feedRequest++;$('feedStatus').replaceChildren();}
    $('catalog').hidden=tab!=='integrations';
    $('intro').hidden=tab!=='history';
    if(guided) {
      initial=Object.hasOwn(scopes,scope)?scope:'all';
      technologyChoices(initial,technology);
      showStep(1);
    }else if(tab==='integrations'){
      catalog(jobs,analyst);
      if(analyst)images.sync();
    }else if(tab==='import'&&scope==='manifest'&&importDigest){
      input.value='combine';pick();
      $('asset').value=importDigest;importDigest='';
      $('application').value='';$('captured').value='';
      notice('Check the prefilled platform digest against the trusted original before submitting.');
    }
    else if(tab==='import'&&scope==='comparison'){
      input.value='snapshot';
      pick();
    }
  }
  function progress(sample, analyst) {
    $('sampling').hidden = !sample.id;
    if (!sample.id) return;
    $('progress').max = sample.total;
    $('progress').value = sample.count;
    $('phase').textContent = 'Sampling worker · ' + sample.count + ' of ' + sample.total;
    $('cancel').hidden = !analyst;
    $('cancel').onclick = async () => {
      try { await api('cancel/' + sample.id, {}); notice('Sampling cancelled.'); }
      catch (e) { notice(e.message); }
      await refresh();
    };
  }
  let generation = 0, timer, submitting = false;
  let inventoryJobs=[];
  $('softwareForm').onsubmit=async event=>{
    event.preventDefault();
    const submit=event.target.querySelector('button');
    if(submit.disabled)return;
    submit.disabled=true;
    const query=$('softwareQuery').value.toLowerCase().trim();
    const list=$('softwareRows'),status=$('softwareStatus');
    list.replaceChildren();
    let count=0,missing=0;
    // Read authorized saved assessments sequentially. Keep only the visible page.
    try{
      for(const job of inventoryJobs){
        status.textContent='Searching '+job.label+'…';
        let result;
        try{result=await api('report/'+job.id+'/assessment.json');}
        catch{missing++;continue;}
        const apps=new Map(result.coverage.map(c=>[c.asset,c.application]));
        for(const source of result.imported_evidence||[]){
          const inv=source.file_inventory;
          if(!inv)continue;
          const app=apps.get(source.manifest);
          for(const pkg of inv.packages||[]){
            if(![app,source.manifest,inv.name,pkg.name,pkg.version,pkg.purl,pkg.licenses].join(' ').toLowerCase().includes(query))continue;
            if(++count>50)continue;
            const row=el('article'),link=el('a',app+' · '+pkg.name+' '+pkg.version);
            link.href='/local/report/'+job.id+'/view';
            row.append(link,el('p',inv.name+' · '+(pkg.licenses?.join(', ')||'License unknown')),
              el('time','Inventory '+new Date(inv.inventory_at).toLocaleString()+' · Assessment '+new Date(job.captured).toLocaleString()),
              el('p',source.manifest));
            list.append(row);
          }
        }
      }
      status.textContent='Showing '+Math.min(count,50)+' of '+count+' matches. '+missing+' assessments unavailable.';
    }finally{submit.disabled=false;}
  };
  async function refresh() {
    const current = ++generation;
    clearTimeout(timer);
    try {
      const {jobs, limit, role, sampling} = await api('jobs');
      if (generation !== current) return;
      if(!$('retry').hidden){notice('');$('retry').hidden=true;}
      const analyst = role === 'analyst';
      $('role').textContent = analyst ? 'Analyst' : 'Reviewer';
      inventoryJobs=jobs.filter(j=>j.captured&&j.kinds?.includes('software_artifact'));
      $('software').hidden=!inventoryJobs.length;
      $('registryHub').hidden=!analyst;
      if(analyst)initializeHub();
      view(analyst,jobs);
      track(jobs,analyst);
      progress(sampling, analyst);
      $('state').textContent = 'Worker connected';
      locked = submitting || !!sampling.id || !analyst || jobs.length >= limit;
      $('run').disabled = $('enqueue').disabled = locked;
      if(step===4) $('next').disabled=locked;
      if(jobs.length>=limit && step<5) notice('Local job limit reached. Export assessments before resetting the evaluation.');
      $('count').textContent = jobs.length + ' of ' + limit + ' evaluation jobs · Stored on this computer';
      historyView(jobs,analyst);
      $('toolsMenu').hidden=false;
      $('toolAssess').hidden=$('profileTask').hidden=$('feedTask').hidden=!analyst;
      focusTask(analyst);
      const pending = jobs.filter(j => ['queued','running'].includes(j.state)).length;
      if (!$('system').hidden) {
        const system = await api('system');
        if (generation !== current) return;
        $('metrics').textContent = 'PostgreSQL connected · Worker ' + system.state +
          ' · Last heartbeat ' + new Date(system.heartbeat).toLocaleTimeString() +
          ' · Budget ' + system.cpu + ' mCPU / ' + system.memory + ' MiB · ' + pending + ' jobs active or waiting';
      }
      if (sampling.id || pending || submitting) timer = setTimeout(refresh, 500);
      else if (!$('system').hidden) timer = setTimeout(refresh, 5000);
    } catch (e) {
      if (generation !== current) return;
      locked=true;
      if(step===4) $('next').disabled=true;
      $('metrics').textContent = 'Health unavailable';
      $('run').disabled = $('enqueue').disabled = true;
      $('state').textContent = 'Connection lost';
      notice(e.message);
      if(guided) $('retry').hidden=false;
    }
  }
  $('retry').onclick=refresh;
  window.addEventListener('hashchange', refresh);
  $('nativeForm').onsubmit = async event => {
    event.preventDefault();
    if (submitting || intercept()) return;
    const kind = $('target').value;
    const body = {kind, category: $('category').value};
    const ownerRoute=route;
    if(guided&&$('focus').value!=='all')body.scope=$('focus').value;
    if (kind === 'worker') body.samples = Number($('samples').value);
    else Object.assign(body, {
      configuration: {version:$('version').value,owner:$('owner').value,criticality:$('criticality').value,
        values:Object.fromEntries([...$('practiceValues').querySelectorAll('select')].filter(x=>x.value).map(x=>[x.name,x.value]))},
      application: $('appName').value, asset: $('workloadID').value, cluster: $('cluster').value,
      namespace: $('namespace').value, exposure: $('exposure').value,
      host_access: $('access').value ? $('access').value === 'yes' : null,
    });
    submitting = $('run').disabled = true;
    notice('Preparing native check…');
    clearTimeout(timer);
    timer = setTimeout(refresh, 200);
    try {
      const receipt = await api('native', body);
      if(guided&&route===ownerRoute&&step===5){notice('');ticket=receipt.job;}
      else notice('Job ' + receipt.job.slice(0,8) + ' submitted. Open the assessment to inspect checks.');
    } catch (e) {
      if(guided&&route===ownerRoute&&step===5)showStep(3);
      notice(e.name==='AbortError'?'Image check cancelled.':e.message);
    }
    submitting = false;
    await refresh();
  };
  $('refresh').onclick = () => { notice(''); refresh(); };
  // Read an authorized OCI directory in the browser. Never upload archives,
  // raw configs, layer data, paths, annotations, usernames or environment.
  async function inspectLayout(metadata, blobs, pin, signal) {
    const invalid=()=>{throw Error('Check the pinned manifest, platform and SHA-256 blobs. Use an OCI 1.0 layout with local layers up to 128 MiB each.');};
    if(!crypto.subtle || metadata.length!==2 || !blobs.length || blobs.length>2046) invalid();
    const files=new Map();
    for(const file of metadata) {
      if(!['oci-layout','index.json'].includes(file.name)||files.has(file.name))invalid();
      files.set(file.name,file);
    }
    for(const file of blobs){
      const path='blobs/sha256/'+file.name;
      if(!/^[a-f0-9]{64}$/.test(file.name)||files.has(path))invalid();
      files.set(path,file);
    }
    const read=async(path,limit)=>{
      signal.throwIfAborted();
      const f=files.get(path);
      if(!f||!f.size||f.size>limit) invalid();
      return f.arrayBuffer();
    };
    function decode(bytes){
      try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}
      catch{invalid();}
    }
    let total=0;
    async function blob(desc,limit=1048576){
      if(!desc||!/^sha256:[0-9a-f]{64}$/.test(desc.digest)||!Number.isSafeInteger(desc.size)) invalid();
      const bytes=await read('blobs/sha256/'+desc.digest.slice(7),limit);
      if(bytes.byteLength!==desc.size || (total+=bytes.byteLength)>1073741824) invalid();
      const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
      if('sha256:'+Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('')!==desc.digest) invalid();
      return bytes;
    }
    if(decode(await read('oci-layout',4096))?.imageLayoutVersion!=='1.0.0') invalid();
    const index=decode(await read('index.json',1048576));
    if(index?.schemaVersion!==2 || !Array.isArray(index.manifests)) invalid();
    const selected=index.manifests.filter(m=>m?.digest===pin);
    if(selected.length!==1 || selected[0].mediaType!=='application/vnd.oci.image.manifest.v1+json') invalid();
    const image=decode(await blob(selected[0]));
    if(image?.schemaVersion!==2||image.config?.mediaType!=='application/vnd.oci.image.config.v1+json'||
       !Array.isArray(image.layers)||!image.layers.length||image.layers.length>128)invalid();
    const config=decode(await blob(image.config));
    const {os,architecture,variant}=config||{};
    const platform=selected[0].platform;
    if(os!=='linux'||typeof architecture!=='string'||!/^[a-z0-9_-]{1,32}$/.test(architecture)||
       (variant!==undefined&&(typeof variant!=='string'||!/^[a-z0-9_-]{1,32}$/.test(variant)))||
       (platform&&(platform.os!==os||platform.architecture!==architecture||platform.variant!==variant))||
       config.rootfs?.type!=='layers'||!Array.isArray(config.rootfs.diff_ids)||config.rootfs.diff_ids.length!==image.layers.length||
       !config.rootfs.diff_ids.every(d=>typeof d==='string'&&/^sha256:[a-f0-9]{64}$/.test(d)))invalid();
    for(const [i,layer] of image.layers.entries()){
      notice('Checking image layer '+(i+1)+' of '+image.layers.length+'…');
      if(!/^application\/vnd\.oci\.image\.layer\.v1\.tar(\+gzip|\+zstd)?$/.test(layer?.mediaType)) invalid();
      await blob(layer,134217728);
      if(layer.mediaType.endsWith('.tar')&&config.rootfs.diff_ids[i]!==layer.digest) invalid();
    }
    signal.throwIfAborted();
    const user=config.config?.User;
    if(user!==undefined&&typeof user!=='string') invalid();
    const id=user?.split(':')[0];
    const identity=id===undefined?'unknown':id===''||id==='root'||id==='0'?'root':
      /^[1-9][0-9]{0,9}$/.test(id)&&Number(id)<4294967295?'nonroot':'manual';
    return btoa(JSON.stringify({os,architecture,variant,identity,manifest:pin,config:image.config.digest}));
  }
  function selectedFiles(){
    return Array.from($('documents').querySelectorAll('input')).filter(field=>field.files.length).map(field=>[field.id,field.files[0]]);
  }
  function selectionError(){
    const files=selectedFiles();
    if(!files.length||files.some(([,f])=>!f.size))return 'Choose at least one non-empty evidence file.';
    if(files.reduce((total,[,f])=>total+f.size,0)>=3145728)return 'Select less than 3 MiB of evidence.';
    const has=key=>files.some(([name])=>name===key);
    if(['krino','trivy','grype','clair'].some(has)&&!has('cyclonedx')&&!has('spdx'))return 'Include an SPDX or CycloneDX SBOM for these reports.';
    return '';
  }
  function encoded(file){
    return new Promise((resolve,reject)=>{
      const reader=new FileReader();
      reader.onerror=()=>reject(Error('Cannot read evidence file.'));
      reader.onload=()=>resolve(reader.result.split(',').pop());
      reader.readAsDataURL(file);
    });
  }
  async function combineReports(values){
    const documents={};
    for(const [name,file] of selectedFiles())documents[name]=await encoded(file);
    const body=new Blob([JSON.stringify({schema:'krino.results/v1',captured_at:values.captured,
      assets:[{id:values.asset,application:values.application,documents}]})]);
    if(body.size>4194304)throw Error('Evidence exceeds 4 MiB after encoding.');
    return encoded(body);
  }
  $('submit').onsubmit = async event => {
    event.preventDefault();
    if (submitting || intercept()) return;
    const file = $('file').files[0];
    const layout=input.value==='oci-layout';
    const combine=input.value==='combine';
    if(combine&&selectionError())return notice(selectionError());
    if (!layout&&!combine&&(!file || file.size < 1 || file.size > 4194304)) return notice('Choose a non-empty file up to 4 MiB.');
    const ownerRoute=route;
    const values = { format: input.value };
    if((combine||input.value==='results')&&$('reportScope').value)values.profile_id=$('reportScope').value;
    if(guided&&!['all','vulnerabilities'].includes($('focus').value))values.scope=$('focus').value;
    if ($('admission').value) values.admission = $('admission').value;
    if (input.value === 'configuration') Object.assign(values,{category:$('profile').value,technology:$('technology').value});
    if (!$('context').disabled) Object.assign(values, {
      asset: $('asset').value, application: $('application').value,
      captured: new Date($('captured').value).toISOString(),
      source: $('source').disabled ? '' : $('source').value,
    });
    if(values.format==='oci-archive')values.source=$('imagePlatform').value;
    $('enqueue').disabled = true;
    submitting = true;
    notice('Validating file…');
    try {
      const controller=new AbortController();
      if(layout&&guided){
        const cancel=el('button','Cancel image check','quiet');
        cancel.onclick=()=>controller.abort();
        $('tracking').replaceChildren(el('p','Checking local image identity…'),cancel);
      }
      const data = layout ? await inspectLayout(Array.from($('layout').files),Array.from($('blobs').files),values.asset,controller.signal) : combine ? await combineReports(values) : await encoded(file);
      if(combine){
        if(route!==ownerRoute)throw Error('Evidence submission cancelled.');
        values.format='results';
      }
      if(layout){
        if(route!==ownerRoute||controller.signal.aborted)throw Error('Image check cancelled.');
        if(guided)$('tracking').replaceChildren(el('p','Submitting posture evidence…'));
        $('layout').value=$('blobs').value='';
      }
      if(values.format==='oci-archive'){
        if(route!==ownerRoute)throw Error('Archive submission cancelled.');
        notice('Checking the image and reading installed packages…');
        if(guided)$('tracking').replaceChildren(el('p','Verifying the selected archive with the local worker…'));
      }
      const receipt = await api('submit', {...values, data});
      if(combine)for(const field of $('documents').elements)field.value='';
      $('file').value = '';
      $('confirm').checked = false;
      if(guided&&route===ownerRoute&&step===5){notice('');ticket=receipt.job;}
      else notice('Submitted job ' + receipt.job.slice(0,8) + '.');
    } catch (e) {
      if(guided&&route===ownerRoute&&step===5)showStep(3);
      notice(e.name==='AbortError'?'Image check cancelled.':e.message);
    }
    submitting = false;
    await refresh();
  };
  refresh();
})();
