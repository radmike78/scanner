'use strict';

// No cluster endpoints or credentials enter this view. Results live only
// in this page, and linked reports always recheck the registry association.
function clusterInventory({el,api,$,scanManifest}){
  const root=$('clusters');
  const snapshots=new Map();
  const field=(tag,id,label,holder)=>{
    const node=el(tag),box=el('label',label);
    node.id=id;
    box.append(node);
    holder.append(box);
    return node;
  };
  const button=(text,fn)=>{
    const b=el('button',text,'quiet');
    b.type='button';
    b.onclick=fn;
    return b;
  };
  const note=text=>el('p',text);
  const panel=el('details'),form=el('form'),fields=el('fieldset');
  panel.open=true;
  panel.append(el('summary','Add a cluster export'),form);
  form.append(fields);
  const name=field('input','clusterName','Cluster alias',fields);
  name.placeholder='e.g. staging-west';
  name.required=true;
  name.autocomplete='off';
  name.maxLength=63;
  name.pattern='[a-z0-9](?:[a-z0-9\\-]*[a-z0-9])?';
  const file=field('input','clusterExport','Sanitized Pod or inventory JSON · up to 1 MiB',fields);
  file.type='file';
  file.accept='.json,application/json';
  file.required=true;
  fields.append(note('Use a v1 Pod, PodList or List from one cluster. Keep pod UIDs and container statuses. Remove secrets, commands, environment values and private annotations.'));
  const confirm=el('label','','agree'),consent=el('input');
  consent.type='checkbox';
  consent.id='clusterConsent';
  consent.required=true;
  confirm.append(consent,'I can share this sanitized export with the local processor.');
  const submit=el('button','Review inventory');
  submit.id='clusterReview';
  submit.type='submit';
  fields.append(confirm,submit);
  const notice=note('');
  notice.setAttribute('role','status');
  const output=el('div');
  output.id='clusterOutput';
  output.hidden=true;
  const actions=el('div','','actions'),stats=el('div','','bar'),summary=note(''),rows=el('div'),pages=el('div','','actions');
  summary.setAttribute('role','status');
  const filters=el('div','','row');
  const cluster=field('select','clusterChoice','Cluster',filters);
  const namespace=field('select','clusterNamespace','Namespace',filters);
  const search=field('input','clusterSearch','Find a workload or image',filters);
  search.type='search';
  let generation=0;
  const clear=button('Clear inventories',()=>{
    generation++;
    connect.disabled=refresh.disabled=saved.disabled=fields.disabled=clear.disabled=add.disabled=false;
    snapshots.clear();
    refresh.disabled=saved.disabled=profiles.disabled=false;
    profiles.replaceChildren();
    controls.replaceChildren();
    discovered=[];
    connect.disabled=false;
    live.open=false;
    state.textContent='';
    output.hidden=true;
    rows.replaceChildren();
    pages.replaceChildren();
    stats.replaceChildren();
    cluster.replaceChildren();
    namespace.replaceChildren();
    summary.textContent=search.value=notice.textContent='';
    clearTimeout(expiry);
    form.reset();
    panel.open=true;
    if(!root.hidden)name.focus();
  });
  clear.id='clusterClear';
  new MutationObserver(()=>{if(root.hidden)clear.onclick();}).observe(root,{attributes:true,attributeFilter:['hidden']});
  window.addEventListener('pagehide',()=>clear.onclick());
  const add=button('Add another cluster',()=>{panel.open=true;name.focus();});
  actions.append(add,clear);
  output.append(stats,filters,summary,rows,pages,actions);
  const live=el('details'),choices=el('div'),controls=el('div'),state=note('');
  const profiles=field('select','readerProfile','Approved cluster and namespace',choices);
  let discovered=[];
  state.setAttribute('role','status');
  const connect=button('Find approved readers',async()=>{
    const request=++generation;
    state.textContent='Checking the local operator channel…';
    connect.disabled=fields.disabled=true;
    controls.replaceChildren();
    try{
      const response=await api('kube-inventory',{action:'catalog',authorized:true});
      if(request!==generation||root.hidden)return;
      discovered=(response.scopes||[]).map(v=>({...v,progress:(response.schedule||[]).find(p=>p.alias===v.alias)}));
      profiles.replaceChildren(...discovered.map(v=>new Option(v.alias+' / '+v.namespace,v.alias)));
      if(!discovered.length){state.textContent='No namespace readers installed.';return;}
      controls.append(choices,permission,refresh,saved);
      profiles.onchange();
    }catch(e){if(request===generation)state.textContent=e.message;}
    finally{if(request===generation)connect.disabled=fields.disabled=false;}
  });
  const permission=el('label','','agree'),allowed=el('input');
  allowed.type='checkbox';
  permission.append(allowed,'I am authorized to review this namespace.');
  profiles.onchange=()=>{
    allowed.checked=false;
    const v=discovered[profiles.selectedIndex];
    saved.hidden=!v?.progress;
    if(!v)return;
    state.textContent='Reads Pods'+(v.controllers?', controllers':'')+(v.nodes?' and Node platforms':'')+'. Reader scope '+v.identity.slice(0,12)+'.';
    const p=v.progress;
    if(p){
      state.textContent+=v.every_seconds?' Scheduled every '+v.every_seconds+' seconds.':' Manual collection.';
      state.textContent+=' Last status · '+p.state;
      if(p.attempted)state.textContent+=' at '+diskTime(p.attempted);
      if(p.next)state.textContent+=' · next due '+diskTime(p.next);
      if(p.until)state.textContent+=' · retained until '+diskTime(p.until);
    }
  };
  const refresh=button('Refresh running workloads',()=>read('refresh'));
  const saved=button('Open saved inventory',()=>read('saved'));
  async function read(action){
    const v=discovered[profiles.selectedIndex];
    if(!v||!allowed.checked){state.textContent='Select an authorized namespace first.';return;}
    const before=snapshots.get(v.alias);
    if(!before&&snapshots.size>=8){state.textContent='Clear inventories before adding a ninth cluster.';return;}
    if(before && before.reader?.identity!==v.identity){state.textContent='Alias already used with a different source. Clear inventories before changing identity.';return;}
    const request=++generation;
    allowed.checked=false;
    connect.disabled=refresh.disabled=saved.disabled=profiles.disabled=fields.disabled=true;
    state.textContent=action==='saved'?'Checking saved observation…':'Reading the approved namespace…';
    try{
      const x=await api('kube-inventory',{action,authorized:true,cluster:v.alias,identity:v.identity});
      if(request!==generation||root.hidden)return;
      if(x.reader?.identity!==v.identity||x.cluster!==v.alias||!x.record)throw Error('Reader scope changed. Check the connection.');
      if(Boolean(x.saved)!==(action==='saved')||x.saved&&!(Date.parse(x.until)>Date.now()))throw Error('Saved observation unavailable.');
      const d=x.delta;
      const changes=d?'Since '+diskTime(d.captured)+' · '+[d.added+' added',d.absent+' no longer seen',d.replaced+' changed Pod UID',
        d.images+' changed image identity',d.owners+' changed owner',d.health+' changed health'].join(' · ')+(d.incomplete?' · partial evidence.':'.'):runtimeChanges(before,x);
      snapshots.set(x.cluster,x);
      cluster.replaceChildren(new Option('All clusters',''),...Array.from(snapshots.keys()).sort().map(n=>new Option(n,n)));
      search.value='';
      namespaces();
      output.hidden=panel.open=false;
      notice.textContent='';
      state.textContent=(x.saved?'Historical observation · ':'')+x.cluster+' · '+diskTime(x.captured)+' · '+x.pods+' pods. '+changes+coverage(x);
      summary.focus();
    }catch(e){if(request===generation)state.textContent=e.message+(before?' Earlier results remain visible.':'');}
    finally{if(request===generation)connect.disabled=refresh.disabled=saved.disabled=profiles.disabled=fields.disabled=false;}
  }
  function coverage(x){return x.omitted?.length?' Incomplete permissions or APIs for '+x.omitted.join(', ')+'.':'';}
  live.append(el('summary','Refresh an approved namespace'),note('The read-only worker collects on refresh or on an operator schedule. Opening a saved inventory does not contact Kubernetes.'),connect,controls,state);
  const liveArea=el('div');
  liveArea.append(live);
  root.append(el('h2','Kubernetes inventory'),note('Compare running images with saved reports. File exports are unverified. Clearing this view leaves any operator archive in place.'),liveArea,panel,notice,output);

  let offset=0,expiry;
  const batch=12;
  const filtered=()=>Array.from(snapshots.values()).filter(x=>!cluster.value||x.cluster===cluster.value);
  function namespaces(){
    const names=new Set(filtered().flatMap(x=>x.rows.map(r=>r.namespace)));
    namespace.replaceChildren(new Option('All namespaces',''),...Array.from(names).sort().map(n=>new Option(n,n)));
    reset();
  }
  const diskTime=x=>new Date(x).toLocaleString();
  function report(item,r){
    const section=el('details');
    const date=Date.parse(r.captured);
    const aged=date>Date.now()||Date.now()-date>=86400000||(r.approval_expires&&Date.parse(r.approval_expires)<=Date.now());
    const partial=!r.engines.length||r.complete!==r.engines.length;
    const label=r.cves?.length?r.cves.length+' reported CVEs':partial?'CVEs unknown':'No CVEs reported';
    section.append(el('summary',[r.example?'Synthetic':r.origin,aged?'Historical':'Saved',partial?'Partial':'',label].filter(Boolean).join(' · ')),
      note(r.registry+' · '+r.platform+' · '+diskTime(r.captured)),
      note(r.complete+' of '+r.engines.length+' engines complete · '+r.engines.join(', ')+' · '+r.disputes+' disagreements'));
    if(r.cves?.length)section.append(note(r.cves.slice(0,10).join(', ')+(r.cves.length>10?' …':'')));
    if(!item.platform)section.append(note('Node platform missing. This is a digest reference only.'));
    const link=el('a','Open linked assessment ↗');
    link.href='/local/linked/'+r.link+'/'+r.job+'/view';
    link.target='_blank';
    link.rel='noopener';
    section.append(link);
    return section;
  }
  function row(x,r,reports){
    const item=el('details'),title=el('summary');
    let status=r.state;
    if(r.state==='running'){
      status=r.ready?'Running':'Running · not ready';
      if(r.conflict)status+=' · Repository mismatch';
      else if(!r.digest)status+=' · Digest unknown';
      else if(!reports.length)status+=' · No matching report';
      else status+=r.platform?' · Saved reports':' · Platform unknown';
    }
    title.textContent=[x.saved?'Historical '+x.cluster:x.reader?'Signed '+x.cluster:'Export '+x.cluster,r.namespace,r.owner||r.pod,r.container].join(' / ')+' · '+status;
    item.append(title,note('Pod '+r.pod+' · '+r.group+' container · '+(r.platform||'Unknown platform')),
      el('code',r.repository||'Repository unknown'));
    if(r.digest)item.append(note('Runtime image'),el('code',r.digest));
    if(!x.saved&&scanManifest&&r.digest&&r.platform&&!r.conflict&&r.state==='running')
      item.append(button('Review for a local scan',()=>scanManifest(r.digest,r.platform,
        'Pod export · '+x.cluster+' / '+r.namespace+' / '+r.pod+' / '+r.container+' · '+r.platform)));
    if(r.declared&&r.declared!==r.digest)item.append(note('Declared digest · may identify an image index'),el('code',r.declared));
    if(reports.length)item.append(note('Image observations only. Workload applicability and remediation are unverified.'),...reports.map(v=>report(r,v)));
    const evidence=el('details');
    evidence.append(el('summary','Export evidence'),note('Pod UID · '+r.uid),note('Reviewed '+diskTime(x.reviewed)+(x.reader?' · Signed observation':' · Capture time unverified')),el('code',x.sha256));
    if(x.reader){
      evidence.append(note('Collected '+diskTime(x.captured)+' · Scoped reader '+x.reader.identity+coverage(x)));
      evidence.append(download(x));
    }
    item.append(evidence);
    return item;
  }
  function download(x){
    return button('Save signed snapshot',()=>{
        const a=el('a'),url=URL.createObjectURL(new Blob([JSON.stringify(x.record)],{type:'application/json'}));
        a.download=x.cluster+'-runtime.json';
        a.href=url;
        a.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
    });
  }
  function draw(){
    clearTimeout(expiry);
    const query=search.value.trim().toLowerCase(),items=[],ids=new Set();
    let running=0,missing=0,soon=Infinity;
    for(const x of snapshots.values()){
      if(!x.saved)continue;
      if(Date.parse(x.until)<=Date.now()){
        snapshots.delete(x.cluster);
        cluster.replaceChildren(new Option('All clusters',''),...Array.from(snapshots.keys()).sort().map(n=>new Option(n,n)));
        state.textContent='Saved observation expired for '+x.cluster+'.';
        namespaces();
        return;
      }
      soon=Math.min(soon,Date.parse(x.until));
    }
    const observations=filtered();
    for(const x of observations)x.rows.forEach((r,i)=>{
      if(namespace.value&&r.namespace!==namespace.value)return;
      if(query&&![r.pod,r.owner,r.container,r.repository,r.digest].some(s=>s?.toLowerCase().includes(query)))return;
      const reports=(x.matches[i]||[]).map(id=>x.reports[id]).filter(v=>Date.parse(v.due)>Date.now());
      for(const v of reports)soon=Math.min(soon,Date.parse(v.due));
      items.push({x,r,reports});
      if(r.state==='running'){
        running++;
        if(r.digest)ids.add(r.digest);else missing++;
      }
    });
    if(Number.isFinite(soon))expiry=setTimeout(draw,Math.min(86400000,Math.max(10,soon-Date.now()+5)));
    stats.replaceChildren(el('strong',running+(observations.some(x=>x.saved)?' running at observation time':' running containers')),el('span',ids.size+' distinct runtime digests'),el('span',missing+' without a usable digest'));
    rows.replaceChildren(...items.slice(offset,offset+batch).map(v=>row(v.x,v.r,v.reports)));
    for(const x of observations){
      if(x.reader&&!x.pods)rows.append(note(x.cluster+' · No pods observed at '+diskTime(x.captured)+'.'),download(x));
    }
    summary.textContent=items.length?'Showing '+(offset+1)+'–'+Math.min(offset+batch,items.length)+' of '+items.length+' containers':'No matching containers.';
    summary.tabIndex=-1;
    pages.replaceChildren();
    if(offset)pages.append(button('Previous',()=>{offset-=batch;draw();summary.focus();}));
    if(offset+batch<items.length)pages.append(button('Next',()=>{offset+=batch;draw();summary.focus();}));
  }
  function reset(){offset=0;draw();}
  search.oninput=reset;
  cluster.onchange=namespaces;
  namespace.onchange=reset;
  name.oninput=file.onchange=()=>{consent.checked=false;notice.textContent='';};
  form.onsubmit=async e=>{
    e.preventDefault();
    const input=file.files[0],alias=name.value;
    if(!input||input.size>1048576||!input.size||!consent.checked){notice.textContent='Select one authorized JSON export up to 1 MiB.';return;}
    if(snapshots.get(alias)?.reader){notice.textContent='Alias in use by a signed reader. Choose a different alias.';return;}
    if(!snapshots.has(alias)&&snapshots.size>=8){notice.textContent='Eight clusters loaded. Clear the view before adding more.';return;}
    const request=++generation;
    connect.disabled=refresh.disabled=saved.disabled=fields.disabled=clear.disabled=add.disabled=true;
    notice.textContent='Checking inventory and saved assessments…';
    try{
      const raw=new Uint8Array(await input.arrayBuffer());
      const sum=await crypto.subtle.digest('SHA-256',raw);
      const sha256=Array.from(new Uint8Array(sum),b=>b.toString(16).padStart(2,'0')).join('');
      let data='';
      for(let i=0;i<raw.length;i+=8192)data+=String.fromCharCode(...raw.subarray(i,i+8192));
      if(request!==generation||root.hidden)return;
      const result=await api('kube-inventory',{cluster:alias,data:btoa(data),sha256,authorized:true});
      if(request!==generation||root.hidden)return;
      if(result.sha256!==sha256||result.cluster!==alias)throw Error('The export could not be matched to this review.');
      snapshots.set(alias,result);
      cluster.replaceChildren(new Option('All clusters',''),...Array.from(snapshots.keys()).sort().map(n=>new Option(n,n)));
      search.value='';
      namespaces();
      output.hidden=false;
      panel.open=false;
      form.reset();
      notice.textContent=alias+' · '+result.pods+' pods reviewed. Uploading this alias again replaces its view.';
      summary.focus();
    }catch(err){if(request===generation)notice.textContent=err.message;}
    finally{if(request===generation)connect.disabled=refresh.disabled=saved.disabled=fields.disabled=clear.disabled=add.disabled=false;}
  };
}

function runtimeChanges(before,after){
  if(!before?.reader||before.reader.identity!==after.reader.identity)return 'First observation.';
  const key=r=>[r.namespace,r.pod,r.group,r.container].join('/');
  const old=new Map(before.rows.map(r=>[key(r),r]));
  let added=0,replaced=0,changed=0,ownership=0,health=0;
  for(const row of after.rows){
    const prior=old.get(key(row));
    if(!prior){added++;continue;}
    old.delete(key(row));
    if(row.uid!==prior.uid)replaced++;
    if(row.owner!==prior.owner)ownership++;
    if(row.digest!==prior.digest||row.repository!==prior.repository||row.conflict!==prior.conflict)changed++;
    if(row.state!==prior.state||row.ready!==prior.ready)health++;
  }
  return [added+' added',old.size+' no longer seen',replaced+' changed Pod UID',changed+' changed image identity',
    ownership+' changed owner',health+' changed state'].join(' · ')+'.';
}
