'use strict';
// Discovery inspects names only. Never send the top-level folder name, a
// repository, credentials, caches or general source files to the processor.
function sourceFolders({el,$,choose,reset}) {
  const folder=$('projectFolder'), choices=$('projectChoices');
  const clear=()=>{folder.value='';choices.replaceChildren();$('projectDiscover').open=false;};
  folder.onchange=()=>{
    const selected=Array.from(folder.files);
    reset();
    $('projectDiscover').open=true;
    const say=t=>choices.append(el('p',t));
    if(selected.length>20000)return say('Pick a smaller folder with at most 20,000 files.');
    const byPath=new Map();
    for(const file of selected){
      const parts=file.webkitRelativePath.split('/').slice(1);
      if(!parts.length||parts.some(p=>!p||p.startsWith('.')||/^(node_modules|target|build|vendor|dist|out|__pycache__|venv)$/i.test(p)))continue;
      const name=parts.at(-1);
      if(!/^(pom\.xml|(build|settings)\.gradle(\.kts)?|gradle\.lockfile|libs\.versions\.toml|package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|npm-shrinkwrap\.json|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock|requirements\.(in|txt|lock)|constraints\.txt|Containerfile|Dockerfile)$/.test(name))continue;
      byPath.set(parts.join('/'),file);
    }
    const paths=[...byPath.keys()].sort();
    if(paths.length>512)return say('Pick a smaller project folder.');
    const seen=new Set();
    for(const path of paths){
      const prefix=path.slice(0,path.lastIndexOf('/')+1);
      const name=path.slice(prefix.length);
      let title,kind,accept;
      if(name==='pom.xml'){
        title='Maven'; kind='maven'; accept=/(^|\/)pom\.xml$/;
      }else if(/^(build|settings)\.gradle/.test(name)){
        title='Gradle'; kind='maven';accept=/(^|\/)((build|settings)\.gradle(\.kts)?|gradle\.lockfile|gradle\/libs\.versions\.toml)$/;
      }else if(name==='package.json'){
        title=byPath.has(prefix+'pnpm-lock.yaml')?'pnpm':byPath.has(prefix+'yarn.lock')?'Yarn Classic':'npm';
        kind='npm';accept=/^(.*\/)?(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock)$/;
      }else if(/^(requirements\.(in|txt)|pyproject\.toml)$/.test(name)){
        title='Python';kind='pypi';
        accept=byPath.has(prefix+'pyproject.toml')?/^(pyproject\.toml|requirements\.lock|constraints\.txt)$/:/^(requirements\.(in|txt|lock)|constraints\.txt)$/;
      }else if(['Containerfile','Dockerfile'].includes(name)){
        title=name;kind='linux';accept={test:n=>n===name};
      }else continue;
      const label=title+' · '+(prefix||'Project root');
      if(seen.has(label))continue;
      seen.add(label);
      const matched=paths.filter(p=>p.startsWith(prefix)&&accept.test(p.slice(prefix.length)));
      if(kind==='npm'&&(matched.filter(p=>!p.endsWith('/package.json')&&p!=='package.json').length!==1||
          !['package-lock.json','pnpm-lock.yaml','yarn.lock'].some(lock=>byPath.has(prefix+lock))||
          (title!=='npm'&&matched.length!==2)||
          paths.some(p=>p.startsWith(prefix)&&/(^|\/)npm-shrinkwrap\.json$/.test(p)))){
        say(label+' needs one supported root lock. Only npm supports multiple manifests.');continue;
      }
      if(kind==='pypi'&&byPath.has(prefix+'pyproject.toml')&&(!byPath.has(prefix+'requirements.lock')||['uv','pdm','poetry'].some(t=>byPath.has(prefix+t+'.lock')))){
        say(label+' needs a supported requirements.lock.');continue;
      }
      if(matched.length>32||matched.some(p=>!sourceName(p.slice(prefix.length)))){
        say(label+' needs a smaller scope or supported relative paths.');continue;
      }
      const pick=el('button',label+' ('+matched.length+')','quiet');
      pick.type='button';
      pick.onclick=()=>{
        const transfer=new DataTransfer();
        for(const p of matched)transfer.items.add(byPath.get(p));
        choose(kind,transfer.files,matched.map(p=>p.slice(prefix.length)));
      };
      choices.append(pick);
    }
    if(!seen.size)say('No supported project manifests found. You can still select files individually.');
  };
  return clear;
}

function sourceName(name){
  return typeof name==='string'&&name.length<=180&&!name.includes('..')&&name.split('/').every(
    p=>/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(p)&&!p.endsWith('.')&&!/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(p));
}

// Replay edits only against the bytes the analyst chose. An outdated response
// can neither substitute another source nor choose an arbitrary archive path.
async function sourceCopies(body,r){
  const enc=new TextEncoder();
  const digest=async bytes=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
  const check=ok=>{if(!ok)throw Error('Source or proposal changed. Review the files again.');};
  const entries=[], paths=new Set();
  check(r.files.length>0&&r.files.length<=32&&!r.matches?.some(m=>m.conflicts?.length));
  for(const f of r.files){
    check(sourceName(f.name)&&Object.hasOwn(body.files,f.name)&&!paths.has(f.name.toLowerCase()));
    paths.add(f.name.toLowerCase());
    const src=Uint8Array.from(atob(body.files[f.name]),x=>x.charCodeAt(0));
    check(f.sha256===r.inputs[f.name]&&f.sha256===body.hashes[f.name]&&await digest(src)===f.sha256);
    const parts=[];
    let end=0;
    for(const e of [...f.edits].sort((a,b)=>a.byte_offset-b.byte_offset)){
      const i=e.byte_offset, before=enc.encode(e.before);
      check(e.name===f.name&&e.sha256===f.sha256&&Number.isInteger(i)&&i>=end&&before.length&&before.every((v,j)=>src[i+j]===v));
      parts.push(src.subarray(end,i),enc.encode(e.after));
      end=i+before.length;
    }
    parts.push(src.subarray(end));
    const bytes=new Uint8Array(await new Blob(parts).arrayBuffer());
    check(await digest(bytes)===f.candidate_sha256);
    entries.push(['draft/'+f.name,bytes]);
  }
  entries.push(['review.json',enc.encode(JSON.stringify(r,null,2))]);
  return draftZIP(entries);
}

// ZIP, stored entries only. Scope is at most 32 small UTF-8 manifests and a
// review. There are no permissions, symlinks, executable entries or timestamps.
function draftZIP(entries){
  const body=[], directory=[];
  let offset=0,size=0;
  for(const [filename,bytes] of entries){
    const name=new TextEncoder().encode(filename);
    let crc=-1;
    for(const byte of bytes){
      crc^=byte;
      for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);
    }
    const head=new DataView(new ArrayBuffer(30));
    head.setUint32(0,0x04034b50,true);
    head.setUint16(4,20,true);
    head.setUint16(12,33,true);
    head.setUint32(14,~crc,true);
    head.setUint32(18,bytes.length,true);
    head.setUint32(22,bytes.length,true);
    head.setUint16(26,name.length,true);
    body.push(head,name,bytes);
    const central=new DataView(new ArrayBuffer(46));
    central.setUint32(0,0x02014b50,true);
    central.setUint16(4,20,true);
    new Uint8Array(central.buffer,6,26).set(new Uint8Array(head.buffer,4));
    central.setUint32(42,offset,true);
    directory.push(central,name);
    offset+=30+name.length+bytes.length;
    size+=46+name.length;
  }
  const end=new DataView(new ArrayBuffer(22));
  end.setUint32(0,0x06054b50,true);
  end.setUint16(8,entries.length,true);
  end.setUint16(10,entries.length,true);
  end.setUint32(12,size,true);
  end.setUint32(16,offset,true);
  return new Blob([...body,...directory,end],{type:'application/zip'});
}
