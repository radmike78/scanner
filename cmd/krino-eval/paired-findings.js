'use strict';

// Unlike the same-asset History view, the held build spans different immutable
// images. Keep exact instances and engine attribution, including negative space.
function compareScanEvidence(snapshot,reports,inventory,now=Date.now()){
  const require=value=>{if(!value)throw Error('The reports do not match the selected scan records. Keep both images on hold.');};
  const pin=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
  const phases=snapshot.phases,engines=Object.keys(snapshot.feed_declarations);
  require(phases.length===reports.length&&[2,3].includes(phases.length)&&engines.length&&
    new Set(phases.map(p=>p.job)).size===phases.length&&new Set(phases.map(p=>p.scan_id)).size===phases.length&&
    inventory.ticket===snapshot.ticket&&inventory.build_sha256===snapshot.build_sha256&&
    inventory.receipt_sha256===snapshot.receipt_sha256&&inventory.state==='held'&&pin(snapshot.policy));
  const observations=new Map(),coverage=[],warnings=new Set();
  const items=new Map();
  for(const [i,report] of reports.entries()){
    const {manifest,phase,job}=phases[i];
    require(phase===['original','candidate','repeat'][i]&&manifest===inventory.inputs[i===1?'candidate':'original'].manifest&&
      pin(report.snapshot_sha256)&&report.coverage.length===engines.length&&
      phases[i].state==='submitted'&&job&&Number.isFinite(Date.parse(report.captured_at)));
    const seen=new Set();
    for(const run of report.coverage){
      const name=run.engine,declared=snapshot.feed_declarations[name];
      const status=phases[i].engines[name];
      require(engines.includes(name)&&!seen.has(name)&&run.asset===manifest&&run.kind==='container'&&
        run.application===snapshot.application&&run.status===(status==='insufficient_resources'?'unavailable':status));
      const prefix=snapshot.platform+' '+snapshot.mode+' policy='+snapshot.policy+' inventory=';
      require(run.lineage.startsWith(prefix));
      const [digest,...rest]=run.lineage.slice(prefix.length).split(' ');
      const expiry=rest.at(-1);
      require(pin(digest)&&expiry.startsWith('expires=')&&Number.isFinite(Date.parse(expiry.slice(8))));
      const expired=Date.parse(expiry.slice(8))<=now;
      if(expired)warnings.add(name+' · expired evidence');
      if(status!=='partial')warnings.add(name+' · '+phase+' '+status.replaceAll('_',' '));
      if(!declared||declared.basis!=='evaluation')warnings.add(name+' · '+(declared?.basis||'unconfirmed feed origin'));
      if(status==='partial'){
        require(pin(run.source_sha256)&&pin(run.feed)&&run.version);
        if(!declared||declared.sha256!==run.feed||declared.reader!==run.version)
          warnings.add(name+' · reader or feed differs from declaration');
      }
      const previous=coverage.find(r=>r.engine===name);
      if(previous&&(previous.version!==run.version||previous.feed!==run.feed))
        warnings.add(name+' · reader or database differs between images');
      if(i===2&&previous.inventory!==digest)warnings.add(name+' · repeat inventory differs');
      coverage.push({phase,job,manifest,engine:name,status,inventory:digest,version:run.version,feed:run.feed,
        source:run.source_sha256,snapshot:report.snapshot_sha256,captured:report.captured_at,
        expires:expiry.slice(8),observations:status==='partial'?run.observations:null});
      seen.add(name);
      observations.set(phase+'/'+name,0);
    }
    for(const [index,item] of (report.instances||[]).entries()){
      require(item.asset===manifest&&item.kind==='container'&&item.application===snapshot.application&&
        item.reporting_engines.length&&item.evidence.length);
      const key=JSON.stringify([item.advisory,item.component,item.installed]);
      if(!items.has(key))items.set(key,{advisory:item.advisory,component:item.component,installed:item.installed});
      const row=items.get(key);
      require(!row[phase]);
      const reporters=new Set();
      for(const evidence of item.evidence){
        const engine=evidence.engine;
        require(seen.has(engine)&&phases[i].engines[engine]==='partial');
        reporters.add(engine);
        const id=phase+'/'+engine;
        observations.set(id,observations.get(id)+1);
      }
      require(reporters.size===item.reporting_engines.length&&[...reporters].every(e=>item.reporting_engines.includes(e)));
      row[phase]={index,engines:[...reporters],conflicts:item.overlap.disagreements||[],
        conflicting_fixes:item.conflicting_proposals,priority:item.review_priority.level,
        evidence:item.evidence.map(e=>({engine:e.engine,ordinal:e.ordinal,source_advisory:e.source_advisory,
          proposal:e.proposal,severity:e.severity,disposition:e.disposition}))};
    }
  }
  for(const c of coverage)require((c.observations??0)===observations.get(c.phase+'/'+c.engine));
  const findings=[...items.values()];
  for(const row of findings){
    row.result=row.candidate?(row.original?'Observed on both':'Candidate only'):row.original?'Original only':'Repeat only';
    if(row.original&&!row.candidate)row.rollback='May return with the original image';
    if(row.repeat)row.repeated=!!row.original;
  }
  return {schema:'krino.paired-findings/v1',as_of:new Date(now).toISOString(),queue:snapshot,inventory,
    decision:'Held · partial coverage. No verified closure or recovery.',warnings:[...warnings],coverage,findings};
}

function pairedFindingsPanel({el,api,panel,snapshot,inventory,repeat}){
  function button(label,action){
    const b=el('button',label,'quiet');b.type='button';b.onclick=action;return b;
  }
  function save(data,type){
    const a=el('a'),url=URL.createObjectURL(new Blob([data],{type:type==='json'?'application/json':'text/csv'}));
    a.href=url;a.download='scan-evidence.'+type;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
  }
  const box=el('div','','pairedDifferences'),status=el('p');
  status.setAttribute('role','status');
  const review=button('Compare findings',async()=>{
    review.disabled=true;box.replaceChildren();status.textContent='Loading the captured assessments…';
    try{
      // The local processor bounds simultaneous report generation.
      const reports=[];
      for(const phase of snapshot.phases){
        if(!panel.contains(review))return;
        reports.push(await api('report/'+phase.job+'/assessment.json'));
      }
      if(!panel.contains(review))return;
      const report=compareScanEvidence(snapshot,reports,inventory);
      const {coverage,findings}=report;
      const groups=['Candidate only','Observed on both','Original only','Repeat only'];
      const title=el('h3','Observed differences · '+snapshot.application);
      const counts=el('p',findings.length?findings.length+(findings.length===1?' distinct advisory and package record':' distinct advisory and package records'):'No observations to compare. Coverage remains unknown.');
      const warnings=el('p',report.warnings.join(' · '));
      const summary=el('div');
      summary.append(title,counts,el('p',report.decision),warnings);
      const basis=el('details');
      basis.append(el('summary','Scanner evidence and inventory'));
      for(const c of coverage){
        const line=el('a',c.phase+' · '+c.engine+' · '+c.status.replaceAll('_',' '));
        line.href='/local/report/'+c.job+'/view';
        basis.append(line,el('p','Reader '+(c.version||'unknown')+' · Feed '+(c.feed||'unavailable')),
          el('code','Snapshot '+c.snapshot),el('code','Inventory '+c.inventory));
      }
      summary.append(basis);
      const actions=el('div','','actions');
      actions.append(button('Save evidence JSON',()=>save(JSON.stringify(report,null,2),'json')),
        button('Save coverage CSV',()=>save(fleetCSV({as_of:report.as_of,scope:{build:snapshot.build_sha256,
          ticket:snapshot.ticket,policy:snapshot.policy},coverage:report.decision,tasks:coverage}),'csv')),
        button('Print comparison',()=>{
          const sheet=el('article','','fleetPrint');
          sheet.append(summary.cloneNode(true),el('code','Build '+snapshot.build_sha256));
          for(const d of sheet.querySelectorAll('details'))d.open=true;
          for(const f of findings)sheet.append(el('p',f.result+' · '+f.advisory+' · '+f.component+' '+f.installed));
          document.body.append(sheet);document.body.classList.add('fleetPrinting');
          try{window.print();}finally{document.body.classList.remove('fleetPrinting');sheet.remove();}
        }));
      box.append(summary,actions);
      for(const name of groups){
        const rows=findings.filter(f=>f.result===name);
        if(!rows.length)continue;
        const detail=el('details'),list=el('div');
        detail.append(el('summary',name+' · '+rows.length));
        if(name==='Original only')detail.append(el('p','These observations may return on rollback. Missing candidate reports cannot establish a fix.'));
        if(name==='Candidate only')detail.append(el('p','Review these observations before accepting the change. Different coverage may explain the difference.'));
        let index=0;
        const more=button('Show more',()=>{
          for(const row of rows.slice(index,index+20)){
            const item=el('article');
            item.append(el('strong',row.advisory),el('p',row.component+' · '+row.installed));
            for(const {phase,job} of snapshot.phases){
              const x=row[phase];if(!x)continue;
              const a=el('a',phase+' · '+x.priority+' · '+x.engines.join(', '));
              a.href=fleetTaskPath(job,x.index);item.append(a);
              if(x.conflicts.length||x.conflicting_fixes)item.append(el('p','Disagreement · '+(x.conflicts.join(', ')||'conflicting changes')));
            }
            list.append(item);
          }
          index+=20;more.hidden=index>=rows.length;
        });
        detail.append(list,more);box.append(detail);more.click();
      }
      if(repeat)box.append(el('p','Recheck the original bytes under the same policy. This does not restore a service.'),
        button('Rescan original image',async e=>{
          const b=e.currentTarget;b.disabled=true;
          try{await repeat();}catch(err){status.textContent=err.message+' Check History before retrying.';b.disabled=false;}
        }));
      status.textContent='Exact advisory, component and version matches only. Review any changed versions separately.';
    }catch(err){status.textContent='Comparison unavailable. '+err.message;}
    finally{review.disabled=false;}
  });
  panel.append(review,status,box);
}
