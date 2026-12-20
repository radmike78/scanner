'use strict';

// Keep historical tasks separate. Closure is a review state, never a scanner verdict.
function fleetReport({rows,as_of,saved,other,total}) {
  const owners = new Map();
  const totals = () => ({tasks:0,active:0,overdue:0,urgent:0,on_hold:0,undated:0});
  const summary = totals();
  const tasks = rows.map(row => {
    const owner = row.owner || null;
    if (!owners.has(owner)) owners.set(owner,{owner,...totals()});
    for (const group of [summary,owners.get(owner)]) {
      group.tasks++;
      if (row.state==='close') continue;
      group.active++;
      if (row.overdue) group.overdue++;
      if (row.priority==='Urgent') group.urgent++;
      if (row.held) group.on_hold++;
      if (!row.due) group.undated++;
    }
    // Only fields exposed in the task card. Never serialize the whole API response.
    return {
      job:row.job,index:row.index,captured:row.captured,origin:row.origin,
      application:row.application,asset:row.asset,advisory:row.advisory,
      component:row.component,installed:row.installed,
      ecosystem:row.package_scope?.ecosystem,distribution:row.package_scope?.distribution,
      platform:row.package_scope?.platform,stream:row.package_scope?.stream,
      priority:row.priority,state:row.state,owner,due:row.due,overdue:row.overdue,
      exception_end:row.until,recurrence:row.recurrence,action:row.action,
      change_risk:row.change,wave:row.wave,held:row.held
    };
  });
  return {
    schema:'krino.campaign-report/v1',as_of,
    scope:{saved_assessments:saved,jobs_without_results:other,all_tasks:total,matching_tasks:rows.length},
    coverage:'Historical task counts can include repeated findings. Check each assessment for scanner coverage and security evidence. A closed task does not prove a fix.',
    summary,owners:[...owners.values()].sort((a,b)=> b.overdue-a.overdue || b.active-a.active ||
      (a.owner||'').localeCompare(b.owner||'')),tasks
  };
}

function fleetCSV(report) {
  // Quoted fields still need protection against spreadsheet formulas.
  function cell(value) {
    let text = String(value ?? '');
    if (/^[\s\u0000-\u001f]*[=+@＝＋－＠-]/u.test(text)||/^[\t\r\n]/.test(text)) text="'"+text;
    return '"'+text.replaceAll('"','""')+'"';
  }
  const columns = Object.keys(report.tasks[0]);
  const metadata = {as_of:report.as_of,...report.scope,coverage:report.coverage};
  const line = values => values.map(cell).join(',')+'\r\n';
  return line([...Object.keys(metadata),...columns])+
    report.tasks.map(t=>line([...Object.values(metadata),...columns.map(c=>t[c])])).join('');
}

function fleetExport({el,rows,as_of,saved,other,total}) {
  const panel=el('details','','fleetExport');
  panel.append(el('summary','Campaign report'));
  // Rendering on demand keeps search responsive even for large histories.
  panel.ontoggle=()=>{
    if(!panel.open || panel.children.length>1) return;
    const report=fleetReport({rows,as_of,saved,other,total});
    const s=report.summary;
    const scope=el('p',rows.length+' of '+total+' tasks match the current filters, across all pages. '+
      saved+' saved assessments · '+other+' jobs without results in history. Updated '+as_of);
    const status=el('strong',s.active+' active · '+s.overdue+' overdue · '+s.urgent+' urgent · '+s.on_hold+' held · '+s.undated+' without a due date');
    const note=el('p',report.coverage);
    panel.append(scope,status,note);
    const actions=el('div','','actions');
    function action(label,run) {
      const b=el('button',label,'quiet');
      b.type='button';
      b.onclick=run;
      actions.append(b);
    }
    function save(content,format) {
      const a=el('a');
      a.download='krino-campaigns.'+format;
      const type=(format==='csv'?'text/csv':'application/json')+';charset=utf-8';
      const url=URL.createObjectURL(new Blob([content],{type}));
      a.href=url;
      try{a.click();}finally{setTimeout(()=>URL.revokeObjectURL(url),10000);}
    }
    if(rows.length) {
      const list=el('ol','','fleetOwners');
      for(const item of report.owners) {
        const entry=el('li');
        entry.append(el('strong',item.owner?'Owner · '+item.owner:'Unassigned'),
          el('span',item.active+' active · '+item.overdue+' overdue · '+item.urgent+' urgent'));
        list.append(entry);
      }
      panel.append(list);
      action('Save tasks CSV',()=>save(fleetCSV(report),'csv'));
    }
    action('Save report JSON',()=>save(JSON.stringify(report),'json'));
    action('Print summary',()=>{
      const sheet=el('article','','fleetPrint');
      sheet.append(el('h1','Krino · Campaign report'));
      for(const item of [scope,status,note,panel.querySelector('ol')]){
        if(item)sheet.append(item.cloneNode(true));
      }
      document.body.append(sheet);
      try{window.print();}finally{sheet.remove();}
    });
    panel.append(actions);
  };
  return panel;
}
