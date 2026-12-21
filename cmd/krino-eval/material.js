'use strict';

// Material is intentionally selected outside the upload form. No file or
// package identifiers cross the network. An operator still authorizes bytes.
function resolutionSupported(r) {
  return (r.kind==='pypi'&&r.tool==='pip'&&(Object.hasOwn(r.inputs,'pyproject.toml')||
    (r.compared_packages>0&&Object.hasOwn(r.inputs,'requirements.in')&&
      (Object.hasOwn(r.inputs,'requirements.lock')||Object.hasOwn(r.inputs,'requirements.txt')))))||
    (r.kind==='npm'&&['npm','pnpm','yarn'].includes(r.tool))||
    (r.kind==='maven'&&r.tool==='Gradle'&&r.gradle_import===true)||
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
async function resolutionJob(review,files,groups,current,prepareGradle=false){
  const check=(ok,message)=>{if(!ok)throw Error(message);};
  const guard=()=>check(current()&&resolutionCurrent(review),'Review changed or expired. Start a new review.');
  guard();
  check(resolutionSupported(review)&&Object.keys(files).length===Object.keys(review.inputs).length,'Unsupported resolution request.');
  for(const [name,sha] of Object.entries(review.inputs)){
    check(Object.hasOwn(files,name)&&sourceName(name)&&await materialDigest(Uint8Array.from(atob(files[name]),c=>c.charCodeAt(0)))===sha,'Original file fingerprint mismatch.');
  }
  const job={review,files};
  const npm=['npm','pnpm','yarn'].includes(review.tool),java=['Maven','Gradle'].includes(review.tool),gradle=review.tool==='Gradle';
  const budget=(npm?22:java?48:128)*1024*1024;
  const limit=java?1024:npm?256:128;
  let total=0;
  check(!prepareGradle||gradle,'Lock preparation requires a supported Gradle project.');
  check(groups.length===(npm||(gradle&&!prepareGradle)?2:1),'Select the required material.');
  for(const [i,list] of groups.entries()){
    check(list.length&&list.length<=limit,'Select between one and '+limit+' files in each group.');
    if(gradle&&i===1){
      const [lock]=list;
      check(list.length===1&&lock.name==='gradle.lockfile'&&lock.size>0&&lock.size<=96*1024,'Select the regenerated gradle.lockfile up to 96 KiB.');
      const bytes=new Uint8Array(await lock.arrayBuffer());
      let raw='';
      for(let j=0;j<bytes.length;j+=8192)raw+=String.fromCharCode(...bytes.subarray(j,j+8192));
      job.candidate_lock=btoa(raw);
      guard();
      continue;
    }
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
  const names=['npm','pnpm','yarn'].includes(review.tool)?['Original package tarballs','Candidate package tarballs']:
    review.tool==='pip'?['Wheels for both graphs']:review.tool==='Gradle'?['Approved local Maven repository','Separately regenerated gradle.lockfile']:['Approved local Maven repository'];
  const panel=details(review.tool==='Gradle'?'Verify an external Gradle lock':'Prepare offline resolution',note('Select only approved material. The browser saves a private job with the original manifests and review. Node.js also includes the package archives. Keep the job in protected storage.'));
  if(review.tool==='Gradle')panel.append(note('Include the exact POM and JAR for every direct and transitive dependency in both locks. The builder rejects missing packages, version conflicts and unreviewed changes.'));
  const status=note(''),save=el('button','Prepare private job','quiet'),fields=el('fieldset');
  status.setAttribute('role','status');
  const inputs=names.map((name,index)=>{
    const label=el('label',name),input=el('input');
    input.type='file';
    if(review.tool==='Gradle'&&index===1)input.accept='.lockfile';
    else if(['Maven','Gradle'].includes(review.tool))input.webkitdirectory=true;
    else{input.multiple=true;input.accept=['npm','pnpm','yarn'].includes(review.tool)?'.tgz':'.whl';}
    input.onchange=()=>{status.replaceChildren();};
    label.append(input);
    fields.append(label);
    return input;
  });
  const prepare=async native=>{
    fields.disabled=true;
    status.textContent='Checking fingerprints locally…';
    try{
      const {bytes,digest}=await resolutionJob(review,files,(native?inputs.slice(0,1):inputs).map(i=>Array.from(i.files)),current,native);
      if(!current())return;
      const link=el('a'),url=URL.createObjectURL(new Blob([bytes],{type:'application/json'}));
      link.href=url;
      link.download=native?'gradle-request.json':'job.json';
      link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      if(native){
        status.replaceChildren(note('Send this request and the approved repository to your offline operator. Compare the fingerprint separately.'),
          el('code','./quickstart.sh gradle-lock --from-dir "$STAGED" --approved-image "$IMAGE_ID" --request-pin '+digest),
          note('Review the returned gradle.lockfile, select it above, then prepare the private job.'));
        return;
      }
      status.replaceChildren(note('Send this fingerprint for separate operator review. No build has been authorized.'),el('code',digest),
        constructionPanel({review,digest,current,el,details,note}));
    }catch(error){status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  if(review.tool==='Gradle'){
    const request=el('button','Request offline Gradle locks','quiet');
    request.type='button';
    request.onclick=()=>prepare(true);
    fields.append(request);
  }
  save.type='button';
  save.onclick=()=>prepare(false);
  fields.append(save);
  panel.append(fields,status);
  return panel;
}

async function constructionScope(review,digest,source,runtime,base,entry,original='',
                                 {minutes=0,sourcePin='',runtimePin=''}={}){
  if(!resolutionSupported(review)||!resolutionCurrent(review)||!/^[a-f0-9]{64}$/.test(digest))throw Error('Start with a current job.');
  if(!/^sha256:[a-f0-9]{64}$/.test(base))throw Error('Enter the approved platform manifest digest including sha256:.');
  if(!(source?.size>=1536&&source.size<=5*1024*1024&&runtime?.size>=1536&&runtime.size<=64*1024*1024)||
     source.size%512||runtime.size%512)throw Error('Select both uncompressed tar archives within the stated limits.');
  const main=['Maven','Gradle'].includes(review.tool),ext=['npm','pnpm','yarn'].includes(review.tool)?/\.(?:js|mjs|cjs)$/:/\.py$/;
  if(entry.length>180||!(main?/^[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)*$/.test(entry):
    entry.split('/').every(part=>/^[a-zA-Z0-9_][\w.-]{0,89}$/.test(part))&&ext.test(entry)))throw Error('Enter a supported application entry.');
  if(original&&(!/^sha256:[a-f0-9]{64}$/.test(original)||original===base))
    throw Error('Use the original application manifest digest. It must differ from the runtime base.');
  if(![0,30,120,480].includes(minutes))throw Error('Select a supported build time limit.');
  const deadline=Date.now()+minutes*60000;
  const expires=minutes&&deadline<Date.parse(review.expires)?new Date(deadline).toISOString():review.expires;
  const data={schema:'krino.build/v1',job_sha256:digest,source_sha256:await materialDigest(await source.arrayBuffer()),
    runtime_sha256:await materialDigest(await runtime.arrayBuffer()),base_manifest:base,entry,
    expires,nonce:await materialDigest(crypto.getRandomValues(new Uint8Array(32)))};
  if(sourcePin&&sourcePin!==data.source_sha256)throw Error('Source archive differs from the expected SHA-256.');
  if(runtimePin&&runtimePin!==data.runtime_sha256)throw Error('Runtime archive differs from the expected SHA-256.');
  if(original)data.original_manifest=original;
  const bytes=new TextEncoder().encode(JSON.stringify(data));
  const pin=await materialDigest(bytes);
  if(!resolutionCurrent(review)||Date.parse(expires)<=Date.now())throw Error('The build request expired. Start again.');
  return {bytes,digest:pin,expires};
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
    base=field('Base image manifest digest'),original=field('Original application manifest digest (optional for source-only builds)'),
    entry=field(['Maven','Gradle'].includes(review.tool)?'Fully qualified main class':'Relative application entry file');
  const validateFolder=localSources({el,note,details,review,current,source,entry,fields,status});
  const settings=details('Build limits and archive checks',
    note('Optionally compare the tar files with separately approved lowercase SHA-256 values. The build deadline cannot extend the research review.'));
  const duration=el('select'),label=el('label','Build deadline from now');
  for(const [minutes,text] of [[0,'When the review expires'],[30,'30 minutes'],[120,'2 hours'],[480,'8 hours']])
    duration.append(new Option(text,String(minutes)));
  duration.onchange=()=>status.replaceChildren();
  label.append(duration);
  const sourcePin=field('Expected source tar SHA-256'),runtimePin=field('Expected runtime tar SHA-256');
  settings.append(label,sourcePin.closest('label'),runtimePin.closest('label'));
  fields.append(settings);
  save.type='button';
  status.setAttribute('role','status');
  save.onclick=async()=>{
    fields.disabled=true;
    status.textContent='Checking build inputs locally…';
    try{
      validateFolder();
      const limits={minutes:Number(duration.value),sourcePin:sourcePin.value.trim(),runtimePin:runtimePin.value.trim()};
      const request=await constructionScope(review,digest,source.files[0],runtime.files[0],base.value.trim(),entry.value.trim(),original.value.trim(),limits);
      if(!current()||!box.isConnected)return;
      const link=el('a'),url=URL.createObjectURL(new Blob([request.bytes],{type:'application/json'}));
      link.href=url;link.download='build.json';link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      status.replaceChildren(note('Build fingerprint · Obtain separate approval before staging.'),el('code',request.digest),
        note('Build deadline · '+new Date(request.expires).toLocaleString()),
        note('Send the fingerprints separately. The operator can check the private directory offline with'),
        el('code','./quickstart.sh project-media --from-dir "$STAGED" --project-pin '+digest+' --build-pin '+request.digest),
        note('This checks the handoff only. A separate reviewer still approves construction under Remediation.'));
    }catch(error){status.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  fields.append(save);box.append(fields,status);
  return box;
}

// Only inspect names and sizes until the operator has reviewed the selection.
// The root folder, ignored files and credentials never enter a build request.
function projectSourceList(files,tool){
  const ext={pip:/\.py$/,npm:/\.(js|mjs|cjs)$/,pnpm:/\.(js|mjs|cjs)$/,yarn:/\.(js|mjs|cjs)$/,Maven:/\.java$/,Gradle:/\.java$/}[tool];
  if(!ext||!files.length||files.length>10000)throw Error('Choose a project folder with up to 10,000 entries.');
  const skip=new Set(['node_modules','__pycache__','venv','target','build','dist','vendor','coverage','out','site-packages']);
  const seen=new Set(),list=[];
  let root;
  for(const file of files){
    const parts=file.webkitRelativePath.split('/'),top=parts.shift(),path=parts.join('/');
    if(!top||(root&&root!==top)||parts.at(-1)!==file.name)throw Error('Choose files from one project root.');
    root=top;
    if(!ext.test(path)||parts.some(p=>p.startsWith('.')||skip.has(p.toLowerCase())))continue;
    if(!sourceName(path)||parts.some(p=>p.length>90)||seen.has(path.toLowerCase()))
      throw Error('Unsupported or duplicate source path. Use a clean project folder.');
    seen.add(path.toLowerCase());
    list.push({path,file});
  }
  if(!list.length||list.length>512)throw Error('Choose a smaller folder containing 1–512 supported source files.');
  return list.sort((a,b)=>a.path<b.path?-1:1);
}

// Byte-stable ustar, regular files only, ASCII names, no timestamps or host metadata.
async function sourceArchive(list,current){
  if(!list.length||list.length>512||list.some(x=>x.file.size>1048576)||
      list.reduce((n,x)=>n+x.file.size,0)>4194304)
    throw Error('Choose 1–512 files, at most 1 MiB each and 4 MiB total.');
  const parts=[],enc=new TextEncoder();
  for(const {path,file} of list){
    if(!current())throw Error('Selection changed. Review the files again.');
    const header=new Uint8Array(512);
    const put=(offset,value)=>header.set(enc.encode(value),offset);
    const oct=(offset,width,value)=>put(offset,value.toString(8).padStart(width-1,'0'));
    const split=path.length<=100?-1:path.lastIndexOf('/',155);
    if(path.length-split-1>100)throw Error('Shorten the source path before packaging.');
    put(0,path.slice(split+1));
    if(split>0)put(345,path.slice(0,split));
    oct(100,8,384);oct(108,8,0);oct(116,8,0);oct(124,12,file.size);oct(136,12,0);
    header.fill(32,148,156);header[156]=48;
    put(257,'ustar');put(263,'00');
    oct(148,7,header.reduce((n,v)=>n+v,0));header[154]=0;
    const data=new Uint8Array(await file.arrayBuffer());
    if(data.length!==file.size||!current())throw Error('Source changed. Select the folder again.');
    parts.push(header,data,new Uint8Array((512-data.length%512)%512));
  }
  parts.push(new Uint8Array(1024));
  return new File(parts,'source.tar',{type:'application/x-tar'});
}

function localSources({el,note,details,review,current,source,entry,fields,status}){
  const box=details('Use a local source folder',note('Select a reviewed checkout. Only checked source files are read. Dependencies, hidden files and build directories are excluded. Review for secrets first.'));
  const label=el('label','Project folder'),folder=el('input'),choices=el('div'),summary=note('');
  folder.type='file';folder.webkitdirectory=true;
  label.append(folder);
  const all=el('button','Select all listed files','quiet'),pack=el('button','Save and use source.tar','quiet');
  all.type=pack.type='button';
  let epoch=0,rows=[];
  function reset(){
    epoch++;rows=[];choices.replaceChildren();summary.textContent='';
    status.replaceChildren();all.hidden=pack.hidden=true;
  }
  function change(){
    epoch++;source.value='';status.replaceChildren();
    const checked=rows.filter(x=>x.input.checked);
    summary.textContent=checked.length+' of '+rows.length+' files selected · '+checked.reduce((n,x)=>n+x.file.size,0).toLocaleString()+' bytes';
    all.textContent=checked.length===rows.length?'Clear selection':'Select all listed files';
    pack.disabled=!checked.length;
  }
  source.onchange=()=>{folder.value='';reset();box.open=false;};
  folder.onchange=()=>{
    source.value='';reset();
    try{
      for(const item of projectSourceList(folder.files,review.tool)){
        const label=el('label'),input=el('input');
        input.type='checkbox';input.onchange=change;
        label.append(input,document.createTextNode(item.path));
        rows.push({...item,input});choices.append(label);
      }
      all.hidden=pack.hidden=false;change();
    }catch(error){summary.textContent=error.message;}
  };
  all.onclick=()=>{
    const enable=rows.some(x=>!x.input.checked);
    for(const r of rows)r.input.checked=enable;
    change();
  };
  pack.onclick=async()=>{
    const version=epoch,valid=()=>epoch===version&&box.isConnected&&current()&&resolutionCurrent(review);
    fields.disabled=true;
    try{
      const selected=rows.filter(x=>x.input.checked);
      const file=await sourceArchive(selected,valid),hash=await materialDigest(await file.arrayBuffer());
      if(!valid())return;
      const transfer=new DataTransfer();
      transfer.items.add(file);source.files=transfer.files;
      if(!['Maven','Gradle'].includes(review.tool)&&!entry.value&&selected.length===1)entry.value=selected[0].path;
      const link=el('a'),url=URL.createObjectURL(file);
      link.href=url;link.download=file.name;link.click();
      setTimeout(()=>URL.revokeObjectURL(url),30000);
      summary.replaceChildren(note(selected.length+' files saved. Stage this exact archive.'),el('code',hash));
      status.replaceChildren();
    }catch(error){summary.textContent=error.message;}
    finally{fields.disabled=false;}
  };
  reset();summary.setAttribute('role','status');
  box.append(label,summary,all,choices,pack);
  source.closest('label').after(box);
  return ()=>{
    if(!folder.files.length)return;
    if(!source.files.length)throw Error('Save your selected source files before preparing the request.');
    if(!['Maven','Gradle'].includes(review.tool)&&!rows.some(r=>r.input.checked&&r.path===entry.value.trim()&&r.file.size))
      throw Error('Choose a nonempty application entry in the saved source files.');
  };
}
