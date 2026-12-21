'use strict';

// Keep the user's full selection intact until the server accepts a batch.
// The worker and queue independently authorize every image and alias.
function registryReview(rows,scope,catalog,now,continued=false){
  const grouped=new Map();
  for(const image of rows){
    const info=scope(image);
    if(!info||info.offline||!info.connected||!(Date.parse(info.due)>now))
      throw Error('Refresh registry access before scanning.');
    const {registry,authority,repository,capture}=info;
    const links=grouped.get(image.digest)||[];
    if(links.length>=64||links.length&&links[0].image.platform!==image.platform)
      throw Error('Narrow the selection. Use one platform and at most 64 references per digest.');
    links.push({registry,authority,repository,capture,image});
    grouped.set(image.digest,links);
  }
  const targets=[];
  let bytes=0;
  for(const [digest,links] of grouped){
    const matches=catalog.filter(item=>item.digest===digest&&links.every(l=>
      item.platform===l.image.platform&&(!item.origin||
        item.origin.registry===l.registry&&item.origin.authority===l.authority&&
        item.origin.repository===l.repository&&(!item.origin.index||item.origin.index===l.image.index))));
    if(matches.length>1)throw Error('Ambiguous image approval. Refresh the catalog.');
    if(!matches.length){
      if(grouped.size<=32&&!continued)
        throw Error('Selection unavailable. Each digest and platform must match an approved local image or exact transfer grant. No images were queued.');
      continue;
    }
    // Leave space for the engine choices, policy, schedule and JSON delimiters.
    const target={image:matches[0],links};
    const size=new TextEncoder().encode(JSON.stringify(target)).length+512;
    if(size>127*1024)throw Error('Too many tag references for one image. Narrow the selection.');
    if(bytes+size>127*1024||targets.length===32)break;
    targets.push(target);
    bytes+=size;
  }
  if(!targets.length)
    throw Error('No remaining image has an exact current grant. Refresh approvals after the operator approves the next set.');
  return targets;
}

function scannerAvailability(catalog,name,now){
  const expires=Date.parse(catalog.expires),feed=Date.parse(catalog.feeds[name]);
  const until=Math.min(expires,feed);
  const valid=Number.isFinite(until)&&until>now;
  let issue='';
  if(!Number.isFinite(until))issue='Unavailable';
  else if(!valid)issue=expires<=feed?'Policy expired':'Feed expired';
  else if(until-now<=3600000)issue=expires<=feed?'Policy expires within an hour':'Feed expires within an hour';
  const media=catalog.media_issues?.[name];
  if(valid&&media){
    const advice={reader:'Install the approved executable',database:'Check database access and size',
      metadata:'Restore approved metadata',listener:'Check the isolated Clair listener',matcher:'Check the matcher record',credential:'Check the private service credential',
      ecosystem:'Choose a supported package ecosystem'};
    return {until,valid:false,issue:advice[media]||'Check scanner media'};
  }
  return {until,valid,issue};
}

// A prior assessment or Pod export can nominate an image but cannot grant
// registry access. Only dispatch the worker's current, exact local identity.
function reviewedManifest(images,review){
  const matches=images.filter(i=>!i.origin&&i.digest===review.digest&&
    (!review.platform||i.platform===review.platform));
  if(!/^sha256:[a-f0-9]{64}$/.test(review.digest)||matches.length!==1)
    throw Error('No single staged image matches this manifest and platform. Check the approved media or select the repository in Integrations.');
  return [{image:matches[0],links:[]}];
}

// No credentials, session state, policy or capture identifier is exported.
// Restoring always selects current server-side rows and requires confirmation.
function registryKey(info,img){
  return JSON.stringify([info.registry,info.authority,info.repository,img.tag,img.platform,img.digest,img.index||'']);
}
function saveRegistryDraft(rows,scope){
  if(!rows.length||rows.length>4096)throw Error('Select 1 to 4,096 image references.');
  const keys=rows.map(img=>{
    const info=scope(img);
    if(!info||info.offline)throw Error('Choose a connected registry.');
    return registryKey(info,img);
  });
  if(new Set(keys).size!==keys.length)throw Error('Duplicate image references. Refresh the registry.');
  return JSON.stringify({format:'krino.registry-selection.v1',keys});
}
function restoreRegistryDraft(text,catalog,scope,now){
  const data=JSON.parse(text);
  if(!data||data.format!=='krino.registry-selection.v1'||!Array.isArray(data.keys)||
    !data.keys.length||data.keys.length>4096||new Set(data.keys).size!==data.keys.length)
    throw Error('Invalid selection.');
  const matches=new Map(), keys=new Set(data.keys);
  for(const repo of catalog.data.repositories)for(const img of repo.images){
    const info=scope(img);
    const key=registryKey(info,img);
    if(!keys.has(key))continue;
    if(!info.connected||info.offline||!(Date.parse(info.due)>now)||matches.has(key))
      throw Error('Registry scope changed or expired.');
    matches.set(key,img);
  }
  if(keys.size!==matches.size)throw Error('Missing or changed registry images.');
  return new Set(data.keys.map(k=>matches.get(k)));
}

// Exact package leads stay separate from scanner findings. Never send a local
// inventory to a public lookup or use a saved identifier as a registry grant.
function inventoryRecheck(el,api,job,manifest){
  const wrapper=el('div'),check=el('button','Check saved packages','quiet'),result=el('div');
  check.type='button';
  wrapper.append(check,result);
  result.setAttribute('role','status');
  let timer;
  check.onclick=async()=>{
    clearTimeout(timer);
    check.disabled=true;
    result.textContent='Checking saved evidence and signed research…';
    try{
      const pin=(await api('briefing-key')).sha256;
      const receipt=await api('inventory-review/'+encodeURIComponent(job));
      const review=await verifyLocalReceipt(receipt,pin);
      if(!wrapper.isConnected)return;
      const expires=Date.parse(review.expires),hits=review.leads||[];
      if(review.schema!=='krino.inventory-leads/v1'||review.job!==job||manifest&&review.subject!==manifest||
         !(expires>Date.now())||!Array.isArray(hits))throw Error('Inventory proof changed or expired. Refresh and check again.');
      const note=x=>el('p',x);
      const details=el('details');
      details.append(el('summary','Evidence and limits'),
        note('Inventory captured '+new Date(review.inventory_at).toLocaleString()+' · '+review.package_count+' packages · '+review.inventory_gaps+' recorded gaps'),
        el('code',review.subject),note('Research SHA-256'),el('code',review.research_sha256),
        note('Check again by '+new Date(expires).toLocaleString()+'. Only exact supported package versions in the approved research can match. Distribution backports and application exposure need separate evidence.'),
        note('Local evaluation signing key SHA-256'),el('code',pin));
      const save=el('button','Save signed review','quiet');
      save.type='button';
      save.onclick=()=>{
        const url=URL.createObjectURL(new Blob([JSON.stringify(receipt)],{type:'application/json'}));
        const link=el('a');link.href=url;link.download='krino-package-review.json';link.click();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
      };
      details.append(save);
      result.replaceChildren(el('strong',hits.length?hits.length+' advisory matches for review':'No exact matches in the approved research'),
        note(review.application+' · '+review.source+'. No new scanner run. Vulnerability coverage remains incomplete.'),details);
      let shown=0;
      const more=el('button','Show more matches','quiet');
      more.type='button';
      function draw(){
        more.remove();
        for(const h of hits.slice(shown,shown+10)){
          const a=h.assessment,row=el('details');
          row.append(el('summary',[h.priority,h.advisory,a.package,h.installed].join(' · ')),
            note(a.source+' · '+a.state),
            note(h.already_reported?'Reported in the original assessment.':'No identical observation in the original assessment. This may reflect coverage differences.'),
            note(a.fixed_boundary?'Historical fix boundary '+a.fixed_boundary+'. Verify a supported compatible release before rebuilding.':
              'No confirmed fix boundary. Reduce exposure and keep the item open.'));
          result.append(row);
          shown++;
        }
        if(shown<hits.length)result.append(more);
      }
      more.onclick=draw;draw();
      timer=setTimeout(()=>{result.textContent='This review expired. Check saved packages again.';},Math.min(expires-Date.now(),2147483647));
    }catch(e){result.textContent=e.message;}
    finally{check.disabled=false;}
  };
  return wrapper;
}

// The tag may advance only to an explicitly reviewed digest. Seeing another
// application under the same tag grants no authority to scan it.
function approvedTransitions(target,catalog){
  if(!target||target.links.length!==1)return [];
  const {image,links:[l]}=target;
  return catalog.filter(next=>next.application===image.application&&next.platform===image.platform&&
    next.digest!==image.digest&&(!next.origin||next.origin.authority===l.authority&&
      next.origin.registry===l.registry&&next.origin.repository===l.repository));
}

function scanSchedules({$,el,api,auditLock,watchQueue}){
  let current,cache='',generation=0,last='',timer;
  const mode=$('rulePeriod'),next=$('ruleNext'),runs=$('ruleCount'),save=$('ruleSave');
  function review(target,catalog,selection,enabled){
    const inputs=$('ruleInputs');
    inputs.hidden=!target;
    if(!target){current=null;inputs.open=false;return;}
    const request={selection:{...selection,image:target.image},links:target.links};
    const candidates=approvedTransitions(target,catalog);
    const key=JSON.stringify([request,candidates]);
    if(cache!==key){
      inputs.open=false;
      cache=key;
      mode.value='300';
      next.replaceChildren(new Option('Choose the approved manifest',''),...candidates.map((i,n)=>new Option(i.digest,String(n))));
      mode.options[3].disabled=!candidates.length;
    }
    const event=mode.value==='0',successor=event?candidates[Number.parseInt(next.value,10)]:undefined;
    $('ruleReplacement').hidden=!event;
    $('ruleRepeat').hidden=event;
    const count=event?1:Number(runs.value),seconds=Number(mode.value);
    $('ruleScope').textContent=event?(successor?'Only when this tag points to '+successor.digest:'Choose the exact approved replacement for this tag.'):'First scan in '+seconds/60+' minutes. Each check uses the current approved digest and scanner policy.';
    const when=Date.now()+seconds*count*1000;
    const valid=selection.engines.some(engine=>scannerAvailability(catalog,engine,when).valid);
    if(!valid)$('ruleScope').textContent+=' Shorten the schedule or refresh scanner access.';
    save.disabled=!enabled||!valid||(event&&!successor);
    current=save.disabled?null:{request,seconds,count,successor};
  }
  function render(rows){
    const key=JSON.stringify(rows);
    if(key===last)return;
    last=key;
    $('scheduleList').replaceChildren(...rows.map(row=>{
      const {request,successor,seconds}=row.plan, {image,engines}=request.selection;
      const item=el('details'),active=row.state==='scheduled';
      const state={scheduled:'Watching tag',stopped:'Stopped',expired:'Expired',blocked:'Blocked',finished:'Sent to queue'};
      const title=active&&!successor?'Next check '+new Date(row.due).toLocaleTimeString():state[row.state];
      item.append(el('summary',image.application+' · '+title),
        el('p',(successor?'Tag change':seconds/60+' min · '+row.remaining+' remaining')+' · '+engines.join(', ')),
        el('code',image.digest));
      for(const l of request.links)item.append(el('p',l.registry+' / '+l.repository+':'+l.image.tag));
      if(successor)item.append(el('p','Approved replacement'),el('code',successor.digest));
      if(row.last_scan)item.append(el('p','Latest queue request · '+row.last_scan));
      if(row.state==='blocked')item.append(el('p','Check image scope, current access and queue limits before authorizing a new schedule.'));
      if(active){
        const stop=el('button','Stop future checks','quiet');
        stop.type='button';
        stop.onclick=async()=>{
          stop.disabled=true;
          try{
            await api('scan-rules/'+row.id,{});
            $('scheduleStatus').textContent='Stopped future checks. Cancel any queued scans separately.';
            await refresh();
          }catch(e){$('scheduleStatus').textContent=e.message;stop.disabled=false;}
        };
        item.append(el('p','Authority ends '+new Date(row.deadline).toLocaleString()),stop);
      }
      return item;
    }));
  }
  async function refresh(){
    const request=++generation;
    clearTimeout(timer);
    try{
      const rows=await api('scan-rules');
      if(request!==generation||$('auditPanel').hidden)return;
      const dispatched=rows.some(r=>r.last_scan&&!last.includes(r.last_scan));
      render(rows);
      if(dispatched)watchQueue();
      if(rows.some(row=>row.state==='scheduled'))timer=setTimeout(refresh,15000);
    }catch(e){if(request===generation)$('scheduleStatus').textContent=e.message;}
  }
  save.onclick=async()=>{
    if(!current||save.disabled)return;
    auditLock(true);
    try{
      await api('scan-rules',current);
      $('scheduleStatus').textContent='Schedule authorized. Check the queue for each scan result.';
      $('ruleInputs').open=false;
      await refresh();
    }catch(e){$('scheduleStatus').textContent=e.message;}
    finally{auditLock(false);}
  };
  return {review,refresh,leave(){generation++;clearTimeout(timer);}};
}

function registryPolicyForm({$,api}){
  const mode=$('readerMode'),host=$('listingHost'),project=$('readerProject'),message=$('readerResult');
  mode.onchange=()=>{
    const provider=mode.value,backing=['nexus','artifactory'].includes(provider);
    $('listingLabel').hidden=!backing&&!['dockerhub','gar','ecr'].includes(provider);
    $('projectLabel').hidden=!backing;
    host.value=({dockerhub:'hub.docker.com',gar:'artifactregistry.googleapis.com'})[provider]||'';
    host.readOnly=!!host.value;
    host.required=provider==='ecr';
    host.placeholder=host.required?'api.ecr.us-east-1.amazonaws.com':'Same as registry';
    project.value='';project.required=backing;
    $('listingWarning').hidden=provider==='exact';
    $('scopeLabel').textContent=(({exact:'Repository paths',quay:'Namespaces',harbor:'Projects',dockerhub:'Namespaces',
      gar:'Project/repository pairs'})[provider]||'Approved repository prefixes')+', one per line';
    message.textContent='';
  };
  $('readerForm').onsubmit=async e=>{
    e.preventDefault();
    const save=$('saveReader');
    if(save.disabled)return;
    save.disabled=true;
    message.textContent='Checking connection policy…';
    try{
      const [connection]=await api('registry-policy',{
        id:$('readerID').value,host:$('readerHost').value.trim(),mode:mode.value,interval:Number($('readerInterval').value)*60,
        scope:$('readerScope').value.split('\n').map(v=>v.trim()).filter(Boolean),listing_host:host.value.trim(),project:project.value.trim()
      });
      const a=document.createElement('a');
      const url=URL.createObjectURL(new Blob([JSON.stringify([connection],null,2)],{type:'application/json'}));
      a.href=url;a.download='connections.json';
      a.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      const files=[connection.ca_file,connection.credential_file,connection.catalog_credential_file].filter(Boolean);
      message.textContent='Policy prepared for '+connection.host+'. Have the administrator review scope and provision '+files.join(', ')+'. Image transfer needs separate approval.';
    }catch(err){message.textContent=err.message;}
    finally{save.disabled=false;}
  };
}

// Keep proof of an inventory association separate from scanner completeness.
// The browser can select a saved job but cannot provide trust anchors.
function engineReview(el,api,job,manifest,link){
  const wrapper=el('div'),check=el('button','Compare scanner inventories','quiet'),result=el('div');
  check.type='button';
  wrapper.append(check,result);
  result.setAttribute('role','status');
  let timer;
  check.onclick=async()=>{
    clearTimeout(timer);
    check.disabled=true;
    result.textContent='Checking encrypted reports and signed inventories…';
    try{
      const pin=(await api('briefing-key')).sha256;
      const envelope=await api('engine-review/'+encodeURIComponent(job));
      const value=await verifyLocalReceipt(envelope,pin);
      if(!wrapper.isConnected)return;
      const expires=Date.parse(value.expires);
      if(value.schema!=='krino.engine-review/v1'||value.tenant!=='local'||value.job!==job||
         manifest&&value.subject!==manifest||link&&(value.association?.id!==link.id||value.association?.latest!==link.latest)||
         !(expires>Date.now())||!Array.isArray(value.engines)||!value.engines.some(e=>e.inventory_sha256))
        throw Error('Assessment or registry selection changed. Refresh and check again.');
      const note=text=>el('p',text),details=el('details'),list=el('ul');
      for(const row of value.engines){
        const item=el('li'),summary=row.inventory_sha256?
          row.shared_matches+' exact matches · '+(row.packages-row.shared_matches)+' only in scanner · '+
          (value.shared_packages-row.shared_matches)+' only in worker':'No matching inventory ('+row.producer_status+')';
        item.append(el('strong',row.engine+' · '+row.worker_status),note(summary));
        list.append(item);
      }
      details.append(el('summary','Evidence and limits'),el('code',value.subject),
        note('Matched by package type, name and version. Location, advisory accuracy and vulnerability closure remain unverified.'),
        note(value.publisher?'Publisher SBOM signature verified with the pinned private trust key. No release authorization.':'No publisher attestation reviewed.'),
        note('Coverage policy SHA-256'),el('code',value.coverage.policy_sha256),
        note('Local evaluation signing key SHA-256'),el('code',pin));
      const save=el('button','Save signed comparison','quiet');
      save.type='button';
      save.onclick=()=>{
        const url=URL.createObjectURL(new Blob([JSON.stringify(envelope)],{type:'application/json'}));
        const a=el('a');a.href=url;a.download='krino-inventory-comparison.json';a.click();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
      };
      details.append(save);
      result.replaceChildren(el('strong','Saved scanner reports · coverage remains partial'),list,
        note('Signed comparison valid until '+new Date(expires).toLocaleString()+'. No new scan.'),details);
      timer=setTimeout(()=>{result.textContent='Comparison expired. Check again.';},Math.max(0,expires-Date.now()));
    }catch(error){result.textContent=error.message;}
    finally{check.disabled=false;}
  };
  return wrapper;
}
