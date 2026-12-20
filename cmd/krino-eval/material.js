'use strict';

// Material is intentionally selected outside the upload form. No file or
// package identifiers cross the network. An operator still authorizes bytes.
function resolutionSupported(r) {
  return (r.kind==='pypi'&&r.tool==='pip'&&Object.hasOwn(r.inputs,'pyproject.toml'))||
    (r.kind==='npm'&&r.tool==='npm')||
    (r.kind==='maven'&&r.tool==='Maven'&&(r.maven_requests?.length===2||Object.keys(r.maven_modules||{}).length>0));
}
function resolutionCurrent(r) {
  return /^[0-9a-f]{64}$/.test(r.research)&&Date.parse(r.expires)>Date.now()&&
    !r.holds?.length&&!r.matches?.some(m=>m.conflicts?.length);
}
async function materialDigest(bytes){
  const digest=await crypto.subtle.digest('SHA-256',bytes);
  return Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
}
async function resolutionJob(review,files,groups,current){
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  const guard=()=>check(current()&&resolutionCurrent(review),'Review changed or expired. Start a new review.');
  guard();
  check(resolutionSupported(review)&&Object.keys(files).length===Object.keys(review.inputs).length,'Unsupported resolution request.');
  for(const [name,sha] of Object.entries(review.inputs)){
    check(Object.hasOwn(files,name)&&sourceName(name)&&await materialDigest(Uint8Array.from(atob(files[name]),c=>c.charCodeAt(0)))===sha,'Original file fingerprint mismatch.');
  }
  const job={review,files};
  const npm=review.tool==='npm',java=review.tool==='Maven';
  const budget=(npm?22:java?48:128)*1024*1024;
  const limit=java?1024:npm?256:128;
  let total=0;
  check(groups.length===(npm?2:1),'Select the required material.');
  for(const [i,list] of groups.entries()){
    check(list.length&&list.length<=limit,'Select between one and '+limit+' files in each group.');
    const graph=i===0?'original':'candidate';
    if(npm)job[graph]=[];
    else if(java)job.approved=Object.create(null);
    else job.pins=Object.create(null);
    for(const file of list){
      guard();
      total+=file.size;
      check(total<=budget&&file.size>0&&file.size<=(npm||java?4:16)*1024*1024,'Material exceeds the job budget or contains an empty file.');
      if(npm){
        check(/\.tgz$/.test(file.name),'Select only reviewed npm tarballs.');
        const bytes=new Uint8Array(await file.arrayBuffer());
        check(bytes[0]===31&&bytes[1]===139,'Expected compressed package tarballs.');
        let raw='';
        for(let j=0;j<bytes.length;j+=8192)raw+=String.fromCharCode(...bytes.subarray(j,j+8192));
        job[graph].push(btoa(raw));
      }else if(java){
        const path=file.webkitRelativePath.split('/').slice(1);
        const fileName=path.pop(),version=path.pop(),name=path.pop();
        const type=fileName?.endsWith('.jar')?1:0;
        check(path.length>0&&path.length<=24&&[...path,name].every(s=>/^[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(s))&&
          /^[0-9]{1,8}(\.[0-9]{1,8}){2}$/.test(version)&&fileName===name+'-'+version+(type?'.jar':'.pom')&&
          (type||file.size<=128*1024),'Select a minimal Maven repository with only matching POM and JAR pairs.');
        const coordinate=[path.join('.'),name,version].join(':');
        const pair=job.approved[coordinate]??=[null,null];
        check(!pair[type],'Duplicate Maven artifact.');
        pair[type]=await materialDigest(await file.arrayBuffer());
      }else{
        check(/^[a-z0-9_]{1,96}-[0-9.]{1,30}-py3-none-any\.whl$/.test(file.name)&&
          !Object.hasOwn(job.pins,file.name),'Select each supported pure Python wheel once.');
        job.pins[file.name]=await materialDigest(await file.arrayBuffer());
      }
    }
  }
  if(java)check(Object.values(job.approved).every(pair=>pair.every(Boolean)),'Every Maven module version needs both a POM and a JAR.');
  const bytes=new TextEncoder().encode(JSON.stringify(job));
  check(bytes.length<=(java?4:32)*1024*1024,'Resolution job exceeds the worker limit.');
  const digest=await materialDigest(bytes);
  guard();
  return {bytes,digest};
}

function resolutionPanel({review,files,current,el,details,note}){
  if(!resolutionSupported(review))return null;
  if(!resolutionCurrent(review))return details('Offline resolution unavailable',note('A current signed research review with no holds is required. No worker job was created.'));
  const names=review.tool==='npm'?['Original package tarballs','Candidate package tarballs']:
    review.tool==='pip'?['Wheels for both graphs']:['Approved local Maven repository'];
  const panel=details('Prepare offline resolution',note('Select only approved material. The browser saves a private job with the original manifests and review. npm also includes the package archives. Keep the job in protected storage.'));
  const status=note(''),save=el('button','Prepare private job','quiet'),fields=el('fieldset');
  status.setAttribute('role','status');
  const inputs=names.map(name=>{
    const label=el('label',name),input=el('input');
    input.type='file';
    if(review.tool==='Maven')input.webkitdirectory=true;
    else{input.multiple=true;input.accept=review.tool==='npm'?'.tgz':'.whl';}
    input.onchange=()=>{status.replaceChildren();};
    label.append(input);
    fields.append(label);
    return input;
  });
  save.type='button';
  save.onclick=async()=>{
    fields.disabled=true;
    status.textContent='Checking fingerprints locally…';
    try{
      const {bytes,digest}=await resolutionJob(review,files,inputs.map(i=>Array.from(i.files)),current);
      if(!current())return;
      const link=el('a'),url=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
      link.href=url;
      link.download='job.json';
      link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      status.replaceChildren(note('Send this fingerprint for separate operator review. No build has been authorized.'),el('code',digest),
        constructionPanel({review,digest,current,el,details,note}));
    }catch(error){status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  fields.append(save);
  panel.append(fields,status);
  return panel;
}

async function constructionScope(review,digest,source,runtime,base,entry){
  if(!resolutionSupported(review)||!resolutionCurrent(review)||!/^[a-f0-9]{64}$/.test(digest))throw Error('Start with a current job.');
  if(!/^sha256:[a-f0-9]{64}$/.test(base))throw Error('Enter the approved platform manifest digest including sha256:.');
  if(!(source?.size>=1536&&source.size<=5*1024*1024&&runtime?.size>=1536&&runtime.size<=64*1024*1024)||
     source.size%512||runtime.size%512)throw Error('Select both uncompressed tar archives within the stated limits.');
  const main=review.tool==='Maven',ext=review.tool==='npm'?/\.(?:js|mjs|cjs)$/:/\.py$/;
  if(entry.length>180||!(main?/^[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*$/.test(entry):
    entry.split('/').every(part=>/^[a-zA-Z0-9_][\w.-]{0,89}$/.test(part))&&ext.test(entry)))throw Error('Enter a supported application entry.');
  const data={schema:'krino.build/v1',job_sha256:digest,source_sha256:await materialDigest(await source.arrayBuffer()),
    runtime_sha256:await materialDigest(await runtime.arrayBuffer()),base_manifest:base,entry,
    expires:review.expires,nonce:await materialDigest(crypto.getRandomValues(new Uint8Array(32)))};
  if(!resolutionCurrent(review))throw Error('The review expired. Start again.');
  const bytes=new TextEncoder().encode(JSON.stringify(data));
  return {bytes,digest:await materialDigest(bytes)};
}

function constructionPanel({review,digest,current,el,details,note}){
  const box=details('Prepare a candidate build',note('Use approved files only. The archives stay on this device. The isolated worker checks their contents after operator staging.'));
  const fields=el('fieldset'),status=el('div'),save=el('button','Save build request','quiet');
  const field=(name,archive=false)=>{
    const label=el('label',name),input=el('input');
    if(archive){input.type='file';input.accept='.tar';}
    input.oninput=()=>status.replaceChildren();
    label.append(input);fields.append(label);
    return input;
  };
  const source=field('Source tar · 5 MiB maximum',true),runtime=field('OCI runtime tar · 64 MiB maximum',true),
    base=field('Base image manifest digest'),entry=field(review.tool==='Maven'?'Fully qualified main class':'Relative application entry file');
  save.type='button';
  status.setAttribute('role','status');
  save.onclick=async()=>{
    fields.disabled=true;
    status.textContent='Checking build inputs locally…';
    try{
      const request=await constructionScope(review,digest,source.files[0],runtime.files[0],base.value.trim(),entry.value.trim());
      if(!current()||!box.isConnected)return;
      const link=el('a'),url=URL.createObjectURL(new Blob([request.bytes],{type:'application/json'}));
      link.href=url;link.download='build.json';link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      status.replaceChildren(note('Build fingerprint · Obtain separate approval before staging.'),el('code',request.digest));
    }catch(error){status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  fields.append(save);box.append(fields,status);
  return box;
}
