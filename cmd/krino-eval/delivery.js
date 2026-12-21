// Verify the two independent delivery manifests entirely in the browser.
// No archives, operator paths, keys or kit data are sent to a server.
function deliveryReview({el,$}){
  const panel=$('offlineReview'),form=$('offlineKit'),status=$('kitNote'),output=$('kitResult');
  let epoch=0,expiry;
  const pin=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
  const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&
    Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
  const sorted=value=>value&&typeof value==='object'&&!Array.isArray(value)?
    Object.fromEntries(Object.keys(value).sort().map(k=>[k,sorted(value[k])])):value;
  async function sha(bytes){
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),x=>x.toString(16).padStart(2,'0')).join('');
  }
  function check(value,error='Unexpected delivery format. Check both approved manifests.'){
    if(!value)throw new Error(error);
  }
  async function signed(files,stem,manifest,signer){
    check(files.length===3,'Select the manifest, signature and public key for each set.');
    const read=async(name,n)=>{
      const f=files.find(x=>x.name===name);
      check(f&&f.size>0&&f.size<=n,'Check the names and sizes of the three '+stem+' files.');
      return f.arrayBuffer();
    };
    const data=await read(stem+'.json',16384),der=await read('signer.der',44),sig=await read(stem+'.sig',64);
    check(pin(manifest)&&pin(signer)&&await sha(data)===manifest&&await sha(der)===signer,
          'A document or signer differs from the approval. No request prepared.');
    let valid=false;
    try{
      const key=await crypto.subtle.importKey('spki',der,'Ed25519',false,['verify']);
      valid=der.byteLength===44&&sig.byteLength===64&&await crypto.subtle.verify('Ed25519',key,sig,data);
    }catch{}
    check(valid,'Signature verification failed. Use a browser with Ed25519 support and check the signed files.');
    const raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(data),doc=JSON.parse(raw);
    check(raw===JSON.stringify(sorted(doc)));
    return doc;
  }
  function clear(){
    clearTimeout(expiry);++epoch;
    output.replaceChildren();status.textContent='';$('kitEntry').hidden=false;
  }
  function current(t,limit){
    if(t!==epoch||panel.hidden)return false;
    if(Date.now()>=limit){clear();status.textContent='Review expired. Check the signed delivery again.';return false;}
    return true;
  }
  function decisionCheck(t,doc,approval,valid){
    const section=el('details'),review=el('form'),message=el('p'),controls=[];
    section.append(el('summary','Check a signed retirement or recovery'),review,message);
    review.autocomplete='off';
    message.setAttribute('role','status');
    let pass=0,until;
    function reset(){pass++;clearTimeout(until);message.replaceChildren();}
    review.oninput=reset;
    for(const title of ['decision.json, decision.sig and signer.der','Approved decision SHA-256','Trusted decision signer SHA-256']){
      const label=el('label',title),field=el('input');
      if(!controls.length){field.type='file';field.multiple=true;}
      else{field.maxLength=64;field.pattern='[0-9a-f]{64}';field.spellcheck=false;}
      field.required=true;label.append(field);review.append(label);controls.push(field);
    }
    review.append(el('button','Verify decision','quiet'));
    review.onsubmit=async e=>{
      e.preventDefault();reset();
      const n=pass,[files,digest,signer]=controls;
      try{
        check(signer.value!==approval.signer&&signer.value!==approval.kit_signer,
              'A separate custodian must sign the decision.');
        const v=await signed([...files.files],'decision',digest.value,signer.value);
        if(n!==pass||t!==epoch)return;
        const issued=Date.parse(v.issued),expires=Date.parse(v.expires);
        check(exact(v,['schema','revision','recipient','delivery','installation','sequence','previous',
          'operation','issued','expires','nonce'])&&v.schema==='krino.delivery-decision/v1'&&
          v.revision===doc.revision&&v.recipient===doc.recipient&&v.delivery===approval.manifest&&
          pin(v.installation)&&pin(v.nonce)&&pin(v.previous)&&(v.sequence!==1||v.previous===v.installation)&&
          Number.isSafeInteger(v.sequence)&&v.sequence>0&&v.sequence<=33&&
          v.operation===(v.sequence%2?'retire':'recover')&&(valid||v.operation==='retire')&&
          issued<=Date.now()&&expires-issued===900000&&Date.now()<expires,
          'Expired, inconsistent or unrelated decision. Review the installation and signed scope.');
        message.append(el('strong',v.operation==='recover'?'Recovery signature verified':'Retirement signature verified'),
          el('br'),el('span','Decision '+v.sequence+' · expires '+new Date(expires).toLocaleTimeString()),
          el('br'),el('span','Installation '+v.installation),el('br'),
          el('span','No change applied. The receiving host checks the installed generation and prior approvals.'));
        until=setTimeout(()=>{if(n===pass)message.textContent='The decision has expired.';},expires-Date.now());
      }catch(err){
        if(n===pass&&t===epoch)message.textContent=err.constructor===Error?err.message:'Invalid signed decision.';
      }
    };
    return section;
  }

  function show(t,doc,kit,approval){
    const {records,pins,services,revision,recipient}=doc;
    check(exact(doc,['schema','revision','recipient','services','pins','records'])&&
      doc.schema==='krino.private-inputs/v2'&&typeof revision==='string'&&/^[0-9a-f]{40}$/.test(revision)&&
      typeof recipient==='string'&&/^[a-z0-9][a-z0-9._-]{0,62}$/.test(recipient));
    check(exact(kit,['images','revision','schema'])&&kit.schema==='krino.console-images/v1'&&kit.revision===revision);
    const inputs=['scanner','project'].filter(k=>Object.hasOwn(records,k));
    const tags=['db','processor','web'],hasScan=inputs.includes('scanner'),hasProject=inputs.includes('project');
    check(inputs.length&&exact(records,inputs)&&exact(services,['manifest','signer','include'])&&
      ['demo','registry','scanner'].includes(services.include)&&hasScan===(services.include!=='demo'));
    const required=hasScan?['audit','media']:[];
    if(hasProject){required.push('project');if(Object.hasOwn(pins,'build'))required.push('build');}
    check(exact(pins,required)&&Object.values(pins).every(pin));
    if(hasScan)tags.push('audit');
    if(services.include==='registry')tags.push('transfer');
    const trial=kit.images['krino-eval-trial']?.id??null;
    if(trial){check(hasProject);tags.push('trial');}
    check(exact(kit.images,tags.map(tag=>'krino-eval-'+tag)));
    for(const [name,item] of Object.entries(kit.images)){
      check(exact(item,['id','tag','sha256','bytes'])&&pin(item.id)&&pin(item.sha256)&&
        Number.isSafeInteger(item.bytes)&&item.bytes>0&&item.bytes<=512*1024**2&&
        item.tag===(name==='krino-eval-trial'?item.id:'localhost/'+name+':local'));
    }
    const now=Math.floor(Date.now()/1000);
    let valid=true;
    let deadline=now+900;
    const summary=el('div');
    summary.append(el('h3','Receiving site · '+recipient));
    for(const k of inputs){
      const r=records[k],end=Date.parse(r.expires);
      check(exact(r,['expires','bytes','sha256'])&&pin(r.sha256)&&Number.isSafeInteger(r.bytes)&&
        r.bytes>0&&r.bytes<=12*1024**3&&typeof r.expires==='string'&&Number.isFinite(end));
      if(end<=Date.now())valid=false;
      deadline=Math.min(deadline,Math.floor(end/1000));
      summary.append(el('p',(k==='scanner'?'Scanner media':pins.build?'Candidate build':'Dependency resolution')+
        ' · '+r.bytes.toLocaleString()+' bytes · expires '+new Date(end).toLocaleString()));
    }
    if(!valid)deadline=now+900;
    if(!current(t,deadline*1000))return;
    const detail=el('details');
    detail.append(el('summary','Review identities'),el('p','Source revision · '+revision));
    for(const [k,v] of Object.entries(pins))detail.append(el('p',k+' · '+v));
    for(const [k,v] of Object.entries(kit.images))detail.append(el('p',k+' · '+v.id));
    const action=el('select'),label=el('label','Operator action'),save=el('button','Save request'),receipt=el('p');
    if(valid){
    action.add(new Option('Verify all files','verify'));
    action.add(new Option('Install without starting','install'));
    if(hasScan)action.add(new Option('Start scanner with installed media','scanner'));
    if(trial)action.add(new Option('Start installed project worker','project'));
    }
    action.add(new Option('Request retirement','retire'));
    if(valid)action.add(new Option('Request recovery','recover'));
    label.append(action);save.type='button';
    let selection=0;
    const help=el('p');
    action.onchange=()=>{
      selection++;receipt.replaceChildren();save.disabled=false;
      help.textContent=({
        verify:'Check the signed archives on the receiving host without installing them.',
        install:'Install this generation on the receiving host. Services stay stopped.',
        scanner:'Request the installed scanner. Image selection and scan approval remain separate.',
        project:'Request the installed project worker. Construction still requires separate authorization.',
        retire:'Prepare a decision to block future launches. Existing records are retained.',
        recover:'Prepare a decision to allow this kit again. Check the age of the databases before use.'
      })[action.value];
    };
    action.onchange();
    save.onclick=async()=>{
      const picked=++selection;
      if(!current(t,deadline*1000))return;
      save.disabled=true;
      try{
        const body=JSON.stringify({schema:'krino.operator-request/v1',operation:action.value,recipient,revision,
          ...approval,include:services.include,trial,pins,created:now,deadline});
        const fingerprint=await sha(new TextEncoder().encode(body));
        if(!current(t,deadline*1000)||picked!==selection)return;
        const a=el('a'),url=URL.createObjectURL(new Blob([body],{type:'application/json'}));
        a.href=url;a.download='krino-'+action.value+'-request.json';a.click();
        setTimeout(()=>URL.revokeObjectURL(url),1000);
        receipt.textContent='Request SHA-256 · '+fingerprint+' · Use before '+new Date(deadline*1000).toLocaleTimeString()+
          '. The receiving operator must approve these exact bytes using quickstart.sh delivery-request. Nothing has run.';
      }catch{receipt.textContent='Could not save this request. Retry in a secure browser.';}
      finally{save.disabled=false;}
    };
    receipt.setAttribute('role','status');
    const edit=el('button','Change delivery','quiet');
    edit.type='button';edit.onclick=()=>{clear();$('kitInputs').focus();};
    $('kitEntry').hidden=true;
    output.append(summary,detail,label,help,save,receipt,edit,decisionCheck(t,doc,approval,valid));
    action.focus();
    status.textContent='Both manifest signatures verified. The receiving host checks the archives and permissions before taking action.';
    if(!valid)status.textContent='Signatures verified. An input has expired. Only retirement is available.';
    expiry=setTimeout(()=>current(t,deadline*1000),Math.max(1,deadline*1000-Date.now()+1));
  }
  form.oninput=clear;form.onreset=clear;
  form.onsubmit=async e=>{
    e.preventDefault();clear();if(panel.hidden)return;
    const t=epoch;
    status.textContent='Checking signatures…';
    try{
      const [manifest,signer,kit,kit_signer]=['kitInputPin','kitInputKey','kitServicePin','kitServiceKey'].map(k=>$(k).value.trim());
      const [doc,services]=await Promise.all([signed([...$('kitInputs').files],'inputs',manifest,signer),
        signed([...$('kitImages').files],'images',kit,kit_signer)]);
      if(t!==epoch||panel.hidden)return;
      check(doc.services?.manifest===kit&&doc.services?.signer===kit_signer,'The approved input set identifies a different service kit.');
      show(t,doc,services,{manifest,signer,kit,kit_signer});
    }catch(err){
      if(t===epoch){clear();status.textContent=err.constructor===Error?err.message:'Check the delivery files and use a secure browser.';}
    }
  };
  return enabled=>{
    if(!enabled&&!panel.hidden){form.reset();clear();panel.open=false;}
    panel.hidden=!enabled;
  };
}
