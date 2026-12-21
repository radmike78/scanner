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
    fields.disabled=clear.disabled=add.disabled=false;
    snapshots.clear();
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
  root.append(el('h2','Kubernetes inventory'),note('Compare running image digests with saved registry reports. No cluster connection or new scan. Exports are unverified and stay in this session.'),panel,notice,output);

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
    title.textContent=[x.cluster,r.namespace,r.owner||r.pod,r.container].join(' / ')+' · '+status;
    item.append(title,note('Pod '+r.pod+' · '+r.group+' container · '+(r.platform||'Unknown platform')),
      el('code',r.repository||'Repository unknown'));
    if(r.digest)item.append(note('Runtime image'),el('code',r.digest));
    if(scanManifest&&r.digest&&r.platform&&!r.conflict&&r.state==='running')
      item.append(button('Review for a local scan',()=>scanManifest(r.digest,r.platform,
        'Pod export · '+x.cluster+' / '+r.namespace+' / '+r.pod+' / '+r.container+' · '+r.platform)));
    if(r.declared&&r.declared!==r.digest)item.append(note('Declared digest · may identify an image index'),el('code',r.declared));
    if(reports.length)item.append(note('Image observations only. Workload applicability and remediation are unverified.'),...reports.map(v=>report(r,v)));
    const evidence=el('details');
    evidence.append(el('summary','Export evidence'),note('Pod UID · '+r.uid),note('Reviewed '+diskTime(x.reviewed)+' · Capture time unverified'),el('code',x.sha256));
    item.append(evidence);
    return item;
  }
  function draw(){
    clearTimeout(expiry);
    const query=search.value.trim().toLowerCase(),items=[],ids=new Set();
    let running=0,missing=0,soon=Infinity;
    for(const x of filtered())x.rows.forEach((r,i)=>{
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
    stats.replaceChildren(el('strong',running+' running containers'),el('span',ids.size+' distinct runtime digests'),el('span',missing+' without a usable digest'));
    rows.replaceChildren(...items.slice(offset,offset+batch).map(v=>row(v.x,v.r,v.reports)));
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
    if(!snapshots.has(alias)&&snapshots.size>=8){notice.textContent='Eight clusters loaded. Clear the view before adding more.';return;}
    const request=++generation;
    fields.disabled=clear.disabled=add.disabled=true;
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
    finally{if(request===generation)fields.disabled=clear.disabled=add.disabled=false;}
  };
}
